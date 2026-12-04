//! Bounded incremental PCAPNG reader for an Apple capture stream.
use crate::{epb_direction, pktap, rate, Interface, Observation, PacketDirection};
use pcap_file::{
    pcapng::{
        blocks::{interface_description::InterfaceDescriptionOption, Block},
        PcapNgParser,
    },
    Endianness,
};
use std::io::{ErrorKind, Read};

const MAX_BLOCK: usize = 16 * 1024 * 1024;
const MAX_INTERFACES: usize = 1024;
const MAX_PROCESSES: usize = 4096;
const MAX_PROCESS_NAMES: usize = 1024 * 1024;
const MAX_INTERFACE_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone, Debug)]
pub struct ObservedFrame {
    pub observation: Observation,
    pub attribution: Option<pktap::ProcessAttribution>,
    pub direction: Option<PacketDirection>,
}

pub struct PktapStream<R> {
    reader: R,
    parser: Option<PcapNgParser>,
    interfaces: Vec<Interface>,
    processes: Vec<Option<pktap::ProcessIdentity>>,
    process_name_bytes: usize,
    interface_bytes: usize,
    section: u32,
    failed: bool,
    recorded_metadata: Option<(
        crate::SourceMetadata,
        crate::StopReason,
        crate::Knowledge<u64>,
        crate::Knowledge<u64>,
        crate::Knowledge<u64>,
    )>,
    recorded_subset: bool,
    multiple_sections: bool,
}

impl<R: Read> PktapStream<R> {
    pub fn new(reader: R) -> Self {
        Self {
            reader,
            parser: None,
            interfaces: Vec::new(),
            processes: Vec::new(),
            process_name_bytes: 0,
            interface_bytes: 0,
            section: 0,
            failed: false,
            recorded_metadata: None,
            recorded_subset: false,
            multiple_sections: false,
        }
    }

    pub(crate) fn recorded_metadata(
        &self,
    ) -> Option<(
        crate::SourceMetadata,
        crate::StopReason,
        crate::Knowledge<u64>,
        crate::Knowledge<u64>,
        crate::Knowledge<u64>,
    )> {
        if self.multiple_sections {
            return None;
        }
        self.recorded_metadata
            .clone()
            .map(|(source, stop, dropped, app, filtered)| {
                if self.recorded_subset {
                    (
                        source,
                        stop,
                        crate::Knowledge::Unknown,
                        crate::Knowledge::Unknown,
                        crate::Knowledge::Unknown,
                    )
                } else {
                    (source, stop, dropped, app, filtered)
                }
            })
    }

    /// Read the next recorded packet. EOF at a block boundary returns None;
    /// partial blocks, invalid metadata and resource-limit violations return Err.
    pub fn next_frame(&mut self) -> Result<Option<ObservedFrame>, String> {
        if self.failed {
            return Err("capture stream is no longer usable after an error".into());
        }
        let result = self.next_frame_inner();
        if result.is_err() {
            self.failed = true;
        }
        result
    }

    fn next_frame_inner(&mut self) -> Result<Option<ObservedFrame>, String> {
        loop {
            let mut header = [0u8; 12];
            loop {
                match self.reader.read(&mut header[..1]) {
                    Ok(0) => return Ok(None),
                    Ok(_) => break,
                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(e) => return Err(format!("capture stream read: {e}")),
                }
            }
            self.reader
                .read_exact(&mut header[1..])
                .map_err(|e| format!("truncated PCAPNG block header: {e}"))?;
            let is_section = header[..4] == [0x0a, 0x0d, 0x0d, 0x0a];
            let endian = if is_section {
                match &header[8..12] {
                    [0x4d, 0x3c, 0x2b, 0x1a] => Endianness::Little,
                    [0x1a, 0x2b, 0x3c, 0x4d] => Endianness::Big,
                    _ => return Err("invalid PCAPNG section byte-order magic".into()),
                }
            } else {
                self.parser
                    .as_ref()
                    .ok_or("PCAPNG stream missing section header")?
                    .section()
                    .endianness
            };
            let u32word = |b: &[u8]| {
                let a: [u8; 4] = b.try_into().unwrap();
                match endian {
                    Endianness::Little => u32::from_le_bytes(a),
                    Endianness::Big => u32::from_be_bytes(a),
                }
            };
            let size = u32word(&header[4..8]) as usize;
            if !(12..=MAX_BLOCK).contains(&size) || size % 4 != 0 {
                return Err("invalid or oversized PCAPNG block".into());
            }
            if is_section && size > 65536 {
                return Err("oversized PCAPNG section header".into());
            }
            if !is_section && u32word(&header[..4]) == 1 {
                self.interface_bytes = self
                    .interface_bytes
                    .checked_add(size)
                    .ok_or("interface metadata too large")?;
                if self.interface_bytes > MAX_INTERFACE_BYTES {
                    return Err("interface metadata too large".into());
                }
            }
            let mut bytes = vec![0u8; size];
            bytes[..12].copy_from_slice(&header);
            self.reader
                .read_exact(&mut bytes[12..])
                .map_err(|e| format!("truncated PCAPNG block: {e}"))?;
            if u32word(&bytes[size - 4..]) as usize != size {
                return Err("PCAPNG block length mismatch".into());
            }
            if is_section {
                let (remaining, parser) = PcapNgParser::new(&bytes).map_err(|e| e.to_string())?;
                if !remaining.is_empty() {
                    return Err("invalid section block".into());
                }
                if self.parser.is_none() {
                    for option in &parser.section().options {
                        if let pcap_file::pcapng::blocks::section_header::SectionHeaderOption::Comment(comment) = option {
                            self.recorded_subset |= comment == crate::capture_subset::SUBSET_COMMENT;
                            if let Some(metadata) = crate::parse_metadata(comment) { self.recorded_metadata = Some(metadata); }
                        }
                    }
                }
                if self.parser.is_some() {
                    self.multiple_sections = true;
                    self.section = self.section.checked_add(1).ok_or("too many sections")?;
                }
                self.parser = Some(parser);
                self.interfaces.clear();
                self.processes.clear();
                self.process_name_bytes = 0;
                self.interface_bytes = 0;
                continue;
            }
            let direction_info = epb_direction(&bytes, endian);
            if let Some((_, bad, _)) = &direction_info {
                for offset in bad {
                    bytes[*offset..*offset + 2].copy_from_slice(&[0xff, 0xff]);
                }
            }
            let parser = self.parser.as_mut().unwrap();
            // Reject before parser stores an owned copy of another interface.
            if u32word(&bytes[..4]) == 1 && self.interfaces.len() >= MAX_INTERFACES {
                return Err("too many PCAPNG interfaces".into());
            }
            let (remaining, block) = parser.next_block(&bytes).map_err(|e| e.to_string())?;
            if !remaining.is_empty() {
                return Err("unexpected bytes after block".into());
            }
            match block {
                Block::InterfaceDescription(i) => {
                    let mut resolution = 6;
                    let mut offset = 0;
                    for option in i.options {
                        match option {
                            InterfaceDescriptionOption::IfTsResol(x) => resolution = x,
                            InterfaceDescriptionOption::IfTsOffset(x) => offset = x as i64,
                            _ => {}
                        }
                    }
                    if rate(resolution).is_none() {
                        return Err("unsupported timestamp resolution".into());
                    }
                    self.interfaces.push(Interface {
                        linktype: u32::from(i.linktype),
                        snaplen: i.snaplen,
                        resolution,
                        offset,
                    });
                }
                Block::Unknown(block) if block.type_ == pktap::APPLE_PIB_BLOCK => {
                    if self.processes.len() >= MAX_PROCESSES {
                        return Err("too many process blocks".into());
                    }
                    let process = pktap::parse_pib(&block.value, endian == Endianness::Little);
                    self.process_name_bytes = self
                        .process_name_bytes
                        .checked_add(
                            process
                                .as_ref()
                                .and_then(|p| p.name.as_ref())
                                .map_or(0, |s| s.len()),
                        )
                        .ok_or("process names too large")?;
                    if self.process_name_bytes > MAX_PROCESS_NAMES {
                        return Err("process names too large".into());
                    }
                    self.processes.push(process);
                }
                Block::EnhancedPacket(p) => {
                    let iface = self
                        .interfaces
                        .get(p.interface_id as usize)
                        .ok_or("packet references unknown interface")?;
                    if p.data.len() > p.original_len as usize {
                        return Err("captured length exceeds original length".into());
                    }
                    let ticks =
                        ((u32word(&bytes[12..16]) as u64) << 32) | u32word(&bytes[16..20]) as u64;
                    let attribution = pktap::resolve_epb(
                        &p.options,
                        &self.processes,
                        endian == Endianness::Little,
                    )
                    .or_else(|| {
                        (iface.linktype == pktap::DLT_PKTAP)
                            .then(|| pktap::parse_record(&p.data))
                            .flatten()
                    });
                    let direction = match direction_info.map(|v| v.0) {
                        Some(1) => Some(PacketDirection::Inbound),
                        Some(2) => Some(PacketDirection::Outbound),
                        _ => None,
                    };
                    return Ok(Some(ObservedFrame {
                        observation: Observation {
                            timestamp_ticks: Some(ticks),
                            ticks_per_second: rate(iface.resolution),
                            timestamp_offset_seconds: Some(iface.offset),
                            interface_id: p.interface_id,
                            section: self.section,
                            linktype: iface.linktype,
                            original_len: p.original_len,
                            data: p.data.into_owned(),
                        },
                        attribution,
                        direction,
                    }));
                }
                Block::SimplePacket(_) | Block::Packet(_) => {
                    return Err("unsupported PCAPNG packet block in capture stream".into())
                }
                _ => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Capture, Knowledge, SourceMetadata, StopReason};
    use std::io::{Cursor, Read};

    struct Chunked<R>(R);
    impl<R: Read> Read for Chunked<R> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = buf.len().min(1);
            self.0.read(&mut buf[..n])
        }
    }
    fn fixture(big: bool) -> Vec<u8> {
        let u16b = |v: u16| {
            if big {
                v.to_be_bytes()
            } else {
                v.to_le_bytes()
            }
        };
        let u32b = |v: u32| {
            if big {
                v.to_be_bytes()
            } else {
                v.to_le_bytes()
            }
        };
        let block = |t: u32, body: &[u8]| {
            let len = (body.len() + 12) as u32;
            let mut b = Vec::new();
            b.extend(u32b(t));
            b.extend(u32b(len));
            b.extend(body);
            b.extend(u32b(len));
            b
        };
        let option = |b: &mut Vec<u8>, typ: u16, val: &[u8]| {
            b.extend(u16b(typ));
            b.extend(u16b(val.len() as u16));
            b.extend(val);
            while b.len() % 4 != 0 {
                b.push(0);
            }
        };
        let mut sh = Vec::new();
        sh.extend(u32b(0x1a2b3c4d));
        sh.extend(u16b(1));
        sh.extend(u16b(0));
        sh.extend([255; 8]);
        let mut idb = Vec::new();
        idb.extend(u16b(101));
        idb.extend(u16b(0));
        idb.extend(u32b(65535));
        option(&mut idb, 9, &[9]);
        idb.extend([0; 4]);
        let pib = |pid| {
            let mut b = u32b(pid).to_vec();
            option(&mut b, 2, b"app");
            b
        };
        let mut epb = Vec::new();
        epb.extend(u32b(0));
        epb.extend(u32b(0));
        epb.extend(u32b(7));
        epb.extend(u32b(0));
        epb.extend(u32b(0));
        option(&mut epb, 2, &u32b(2));
        option(&mut epb, pktap::APPLE_EPB_PIB_INDEX, &u32b(0));
        option(&mut epb, pktap::APPLE_EPB_EFFECTIVE_PIB_INDEX, &u32b(1));
        epb.extend([0; 4]);
        let mut result = block(0x0a0d0d0a, &sh);
        result.extend(block(1, &idb));
        result.extend(block(pktap::APPLE_PIB_BLOCK, &pib(123)));
        result.extend(block(pktap::APPLE_PIB_BLOCK, &pib(456)));
        result.extend(block(6, &epb));
        result
    }
    #[test]
    fn streams_chunked_mixed_sections_and_appends_metadata() {
        let mut bytes = fixture(false);
        bytes.extend(fixture(true));
        let mut stream = PktapStream::new(Chunked(Cursor::new(bytes)));
        let first = stream.next_frame().unwrap().unwrap();
        assert_eq!(first.observation.timestamp_ticks, Some(7));
        assert_eq!(first.observation.ticks_per_second, Some(1_000_000_000));
        assert_eq!(first.direction, Some(PacketDirection::Outbound));
        let attr = first.attribution.as_ref().unwrap();
        assert_eq!(attr.process.as_ref().unwrap().pid, Some(123));
        assert_eq!(attr.effective_process.as_ref().unwrap().pid, Some(456));
        let mut cap = Capture::from_observations(
            Vec::new(),
            SourceMetadata {
                backend: "test".into(),
                interface: None,
                clock: None,
            },
            StopReason::UserStopped,
            Knowledge::Unknown,
            Knowledge::Unknown,
        )
        .unwrap();
        cap.append_observed_frame(first).unwrap();
        let second = stream.next_frame().unwrap().unwrap();
        assert_eq!(second.observation.section, 1);
        cap.append_observed_frame(second).unwrap();
        assert!(stream.next_frame().unwrap().is_none());
        assert_eq!(cap.packet_direction(0), Some(PacketDirection::Outbound));
        assert_eq!(cap.packet_direction(1), Some(PacketDirection::Outbound));
        assert_eq!(
            cap.attribution(1).unwrap().effective_process.unwrap().pid,
            Some(456)
        );
        let plain = Observation {
            timestamp_ticks: None,
            ticks_per_second: None,
            timestamp_offset_seconds: None,
            interface_id: 0,
            section: 0,
            linktype: 101,
            original_len: 0,
            data: vec![],
        };
        cap.append_live_observations(vec![plain]).unwrap();
        assert_eq!(cap.packet_direction(2), None);
    }
    #[test]
    fn rejects_truncated_and_oversized_blocks_without_unbounded_read() {
        let bytes = fixture(false);
        for end in 1..bytes.len() {
            let mut stream = PktapStream::new(Chunked(Cursor::new(&bytes[..end])));
            match stream.next_frame() {
                Err(_) => {}
                Ok(None) => {
                    // EOF exactly on a complete metadata-block boundary is valid.
                    let mut pos = 0;
                    while pos < end && pos + 8 <= end {
                        let n = u32::from_le_bytes(bytes[pos + 4..pos + 8].try_into().unwrap())
                            as usize;
                        if pos + n > end {
                            break;
                        }
                        pos += n;
                    }
                    assert_eq!(pos, end);
                }
                Ok(Some(_)) => panic!("truncated frame accepted at {end}"),
            }
        }
        let mut huge = fixture(false);
        huge[4..8].copy_from_slice(&((MAX_BLOCK as u32) + 4).to_le_bytes());
        let mut stream = PktapStream::new(Cursor::new(huge));
        assert!(stream.next_frame().is_err());
        assert!(stream.next_frame().is_err());
    }
    #[test]
    #[ignore = "requires PA_REAL_PKTAP_CAPTURE pointing to the private verified sample"]
    fn streams_real_sample() {
        let file = std::fs::File::open(
            std::env::var_os("PA_REAL_PKTAP_CAPTURE").expect("set real sample path"),
        )
        .unwrap();
        let mut stream = PktapStream::new(Chunked(file));
        let mut total = 0;
        let mut incoming = 0;
        let mut outgoing = 0;
        let mut direct = 0;
        while let Some(frame) = stream.next_frame().unwrap() {
            total += 1;
            incoming += usize::from(frame.direction == Some(PacketDirection::Inbound));
            outgoing += usize::from(frame.direction == Some(PacketDirection::Outbound));
            direct += usize::from(frame.attribution.and_then(|a| a.process).is_some());
        }
        assert_eq!((total, incoming, outgoing, direct), (48, 24, 24, 46));
    }
}
