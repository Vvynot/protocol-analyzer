//! Offline packet observations shared by the desktop and CLI.
use pcap_file::{
    pcap::PcapReader,
    pcapng::{
        blocks::{interface_description::InterfaceDescriptionOption, Block},
        PcapNgParser,
    },
    Endianness, TsResolution,
};

mod capture_subset;
pub use capture_subset::{
    export_pcapng_selection_by, export_recording_selection, CaptureSubset, PcapngRecordView,
};
mod dns;
mod packet_decode;
mod transport;
pub use dns::{inspect_dns, DnsKey, DnsResponse, DnsStatus, DnsTracker, DNS_WINDOW_NS};
pub use transport::{
    inspect_transport, inspect_transport_layers, ObservedTransport, TransportData,
    TransportFlowKey, TransportProtocol,
};
pub mod pktap;
pub mod pktap_stream;
pub use pktap_stream::{ObservedFrame, PktapStream};
mod file_stream;
pub use file_stream::{FileCaptureStream, FileStreamError, FileStreamMetadata};
use std::{
    fs,
    io::{Cursor, Write},
    path::Path,
    sync::Arc,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Knowledge<T> {
    Known(T),
    Unknown,
}
#[derive(Clone, Debug)]
pub struct Quality {
    pub dropped: Knowledge<u64>,
    pub filtered: Knowledge<u64>,
    pub application_dropped: Knowledge<u64>,
    pub truncated: u64,
}
#[derive(Clone, Debug)]
pub struct Field {
    pub name: String,
    pub value: String,
    pub offset: usize,
    pub len: usize,
}

/// Stable protocol identity for filters and structured packet inspection.
/// `Packet::protocol` remains the existing display label for compatibility.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ProtocolKind {
    Ethernet,
    Vlan,
    Loopback,
    Arp,
    Ipv4,
    Ipv6,
    Icmpv4,
    Icmpv6,
    Tcp,
    Udp,
    Other,
    LinkType,
    Pktap,
    Malformed,
}

/// The ICMPv4 message type, retaining unlisted wire values without guessing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Icmpv4Kind {
    EchoReply,
    DestinationUnreachable,
    EchoRequest,
    TimeExceeded,
    Other(u8),
}

impl Icmpv4Kind {
    pub const fn from_type_number(value: u8) -> Self {
        match value {
            0 => Self::EchoReply,
            3 => Self::DestinationUnreachable,
            8 => Self::EchoRequest,
            11 => Self::TimeExceeded,
            other => Self::Other(other),
        }
    }

    pub const fn type_number(self) -> u8 {
        match self {
            Self::EchoReply => 0,
            Self::DestinationUnreachable => 3,
            Self::EchoRequest => 8,
            Self::TimeExceeded => 11,
            Self::Other(value) => value,
        }
    }
}

/// A bit range within a field's raw bytes. `bit_offset` is counted from the
/// most significant bit of the first byte, across the field's byte span.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BitField {
    pub name: String,
    pub field_index: usize,
    pub bit_offset: u8,
    pub bit_len: u8,
}

/// One protocol header or payload layer within the captured frame.
/// `field_indices` point into `Packet::fields`; offsets are always frame-relative.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProtocolLayer {
    pub protocol: ProtocolKind,
    pub parent: Option<usize>,
    pub offset: usize,
    pub captured_len: usize,
    pub declared_len: Option<usize>,
    pub header_len: Option<usize>,
    pub field_indices: Vec<usize>,
    pub bit_fields: Vec<BitField>,
}

#[derive(Clone, Debug)]
pub struct Packet {
    pub arrival: usize,
    pub timestamp_ns: Option<i128>,
    pub timestamp_ticks: Option<u64>,
    pub ticks_per_second: Option<u64>,
    pub timestamp_offset_seconds: Option<i64>,
    pub interface_id: u32,
    pub section: u32,
    pub linktype: u32,
    pub original_len: u32,
    pub data: Vec<u8>,
    pub protocol: String,
    /// Typed form of the most specific protocol recognized from this frame.
    pub protocol_kind: ProtocolKind,
    /// Present when a captured outer ICMPv4 type byte is available.
    pub icmpv4_kind: Option<Icmpv4Kind>,
    pub summary: String,
    pub fields: Vec<Field>,
}
#[derive(Clone, Debug)]
pub struct Observation {
    pub timestamp_ticks: Option<u64>,
    pub ticks_per_second: Option<u64>,
    pub timestamp_offset_seconds: Option<i64>,
    pub interface_id: u32,
    pub section: u32,
    pub linktype: u32,
    pub original_len: u32,
    pub data: Vec<u8>,
}
#[derive(Clone, Debug)]
pub struct SourceMetadata {
    pub backend: String,
    pub interface: Option<String>,
    pub clock: Option<String>,
}
#[derive(Clone, Debug)]
pub enum StopReason {
    Completed,
    UserStopped,
    Failed(String),
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MetadataOrigin {
    LiveBackend,
    RecordedInFile,
}
/// Direction recorded by the capture interface, not inferred from addresses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PacketDirection {
    Inbound,
    Outbound,
}
#[derive(Clone, Debug)]
pub struct Capture {
    pub packets: Vec<Packet>,
    pub quality: Quality,
    pub format: &'static str,
    pub source: Option<SourceMetadata>,
    pub metadata_origin: Option<MetadataOrigin>,
    pub stop_reason: Option<StopReason>,
    original: Option<Arc<Vec<u8>>>,
    attributions: Vec<Option<pktap::ProcessAttribution>>,
    directions: Option<Vec<u8>>,
}

// Inspect bounded raw EPB options. Invalid flag lengths must remain unknown;
// pcap-file otherwise rejects the entire block before exposing its options.
fn epb_direction(bytes: &[u8], endian: Endianness) -> Option<(u8, Vec<usize>, usize)> {
    let u16_at = |i: usize| -> Option<u16> {
        let a: [u8; 2] = bytes.get(i..i.checked_add(2)?)?.try_into().ok()?;
        Some(match endian {
            Endianness::Little => u16::from_le_bytes(a),
            Endianness::Big => u16::from_be_bytes(a),
        })
    };
    let u32_at = |i: usize| -> Option<u32> {
        let a: [u8; 4] = bytes.get(i..i.checked_add(4)?)?.try_into().ok()?;
        Some(match endian {
            Endianness::Little => u32::from_le_bytes(a),
            Endianness::Big => u32::from_be_bytes(a),
        })
    };
    if u32_at(0)? != 6 {
        return None;
    }
    let size = u32_at(4)? as usize;
    if size < 32 || size % 4 != 0 || size > bytes.len() {
        return None;
    }
    let caplen = u32_at(20)? as usize;
    let mut pos = 28usize.checked_add(caplen.checked_add(3)? & !3)?;
    let end = size.checked_sub(4)?;
    if pos > end {
        return None;
    }
    let mut value = None;
    let mut invalid = false;
    let mut bad_offsets = Vec::new();
    while pos < end {
        let code = u16_at(pos)?;
        let len = u16_at(pos.checked_add(2)?)? as usize;
        let data = pos.checked_add(4)?;
        let next = data.checked_add(len.checked_add(3)? & !3)?;
        if next > end {
            return None;
        }
        if code == 0 {
            break;
        }
        if code == 2 {
            if len != 4 {
                invalid = true;
                bad_offsets.push(pos);
            } else {
                let direction = (u32_at(data)? & 3) as u8;
                if direction != 1 && direction != 2 {
                    invalid = true;
                }
                if let Some(previous) = value {
                    if previous != direction {
                        invalid = true;
                    }
                }
                value = Some(direction);
            }
        }
        pos = next;
    }
    Some((
        if invalid { 0 } else { value.unwrap_or(0) },
        bad_offsets,
        size,
    ))
}
fn write_new(path: impl AsRef<Path>, bytes: &[u8]) -> Result<(), String> {
    let path = path.as_ref();
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(err)?;
    file.write_all(bytes).map_err(|e| {
        format!(
            "write failed; partial file retained at {}: {e}",
            path.display()
        )
    })?;
    file.flush()
        .map_err(|e| format!("flush failed; file retained at {}: {e}", path.display()))
}
#[derive(Clone)]
struct Interface {
    linktype: u32,
    snaplen: u32,
    resolution: u8,
    offset: i64,
}
fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}
fn rate(res: u8) -> Option<u64> {
    if res & 128 != 0 {
        2u64.checked_pow((res & 127) as u32)
    } else {
        10u64.checked_pow(res as u32)
    }
}
fn time(ticks: u64, r: u64, offset: i64) -> i128 {
    (ticks as i128 * 1_000_000_000 / r as i128) + (offset as i128 * 1_000_000_000)
}
fn hex(s: &str) -> String {
    s.as_bytes().iter().map(|b| format!("{b:02x}")).collect()
}
fn unhex(s: &str) -> Option<String> {
    if s.len() % 2 != 0 {
        return None;
    }
    let b = (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect::<Option<Vec<_>>>()?;
    String::from_utf8(b).ok()
}
fn optional_hex(s: Option<&str>) -> String {
    s.map(hex).unwrap_or_else(|| "-".into())
}
fn count_text(k: &Knowledge<u64>) -> String {
    match k {
        Knowledge::Known(n) => n.to_string(),
        Knowledge::Unknown => "?".into(),
    }
}
fn parse_count(s: &str) -> Option<Knowledge<u64>> {
    if s == "?" {
        Some(Knowledge::Unknown)
    } else {
        s.parse().ok().map(Knowledge::Known)
    }
}
fn parse_metadata(
    text: &str,
) -> Option<(
    SourceMetadata,
    StopReason,
    Knowledge<u64>,
    Knowledge<u64>,
    Knowledge<u64>,
)> {
    let mut lines = text.lines();
    if lines.next()? != "protocol-analyzer-session-v1" {
        return None;
    }
    let values = lines
        .map(|l| l.split_once('='))
        .collect::<Option<std::collections::HashMap<_, _>>>()?;
    let optional = |key| -> Option<Option<String>> {
        let x = *values.get(key)?;
        if x == "-" {
            Some(None)
        } else {
            Some(Some(unhex(x)?))
        }
    };
    let source = SourceMetadata {
        backend: unhex(values.get("backend")?)?,
        interface: optional("interface")?,
        clock: optional("clock")?,
    };
    let stop = match *values.get("stop")? {
        "completed" => StopReason::Completed,
        "user" => StopReason::UserStopped,
        "failed" => StopReason::Failed(unhex(values.get("failure")?)?),
        _ => return None,
    };
    Some((
        source,
        stop,
        parse_count(values.get("kernel_dropped")?)?,
        parse_count(values.get("application_dropped")?)?,
        parse_count(values.get("filtered")?)?,
    ))
}
impl Capture {
    /// Append one stream observation and its recorded metadata in arrival order.
    pub fn append_observed_frame(&mut self, frame: ObservedFrame) -> Result<(), String> {
        self.append_live_observations(vec![frame.observation])?;
        let index = self.packets.len() - 1;
        self.attributions[index] = frame.attribution;
        let direction = match frame.direction {
            Some(PacketDirection::Inbound) => 1,
            Some(PacketDirection::Outbound) => 2,
            None => 0,
        };
        if direction != 0 && self.directions.is_none() {
            self.directions = Some(vec![0; index + 1]);
        }
        if let Some(directions) = &mut self.directions {
            directions[index] = direction;
        }
        Ok(())
    }
    /// Direction explicitly recorded in a PCAPNG enhanced packet block.
    pub fn packet_direction(&self, packet_index: usize) -> Option<PacketDirection> {
        self.packets.get(packet_index)?;
        match *self.directions.as_ref()?.get(packet_index)? {
            1 => Some(PacketDirection::Inbound),
            2 => Some(PacketDirection::Outbound),
            _ => None,
        }
    }
    /// Return process attribution recorded in a supported Apple PKTAP packet.
    /// Other link types and malformed or truncated PKTAP headers remain unknown.
    pub fn attribution(&self, packet_index: usize) -> Option<pktap::ProcessAttribution> {
        let packet = self.packets.get(packet_index)?;
        self.attributions
            .get(packet_index)
            .and_then(Clone::clone)
            .or_else(|| {
                (packet.linktype == pktap::DLT_PKTAP)
                    .then(|| pktap::parse_record(&packet.data))
                    .flatten()
            })
    }

    pub fn open(path: impl AsRef<Path>) -> Result<Self, String> {
        Self::from_bytes(fs::read(path).map_err(err)?)
    }
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, String> {
        let mut packets = Vec::new();
        let mut attributions = Vec::new();
        let mut directions: Option<Vec<u8>> = None;
        let format;
        let mut session_metadata = None;
        let mut recorded_subset = false;
        let mut multiple_sections = false;
        if bytes.starts_with(&[0x0a, 0x0d, 0x0d, 0x0a]) {
            format = "pcapng";
            let (mut remaining, mut parser) = PcapNgParser::new(&bytes).map_err(err)?;
            for option in &parser.section().options {
                if let pcap_file::pcapng::blocks::section_header::SectionHeaderOption::Comment(c) =
                    option
                {
                    recorded_subset |= c == capture_subset::SUBSET_COMMENT;
                    if let Some(m) = parse_metadata(c) {
                        session_metadata = Some(m);
                    }
                }
            }
            let mut interfaces: Vec<Interface> = Vec::new();
            let mut process_blocks: Vec<Option<pktap::ProcessIdentity>> = Vec::new();
            let mut section = 0;
            while !remaining.is_empty() {
                let before = remaining;
                let endian = parser.section().endianness;
                let direction_info = epb_direction(before, endian);
                let rewritten = direction_info.as_ref().and_then(|(_, offsets, size)| {
                    if offsets.is_empty() {
                        return None;
                    }
                    let mut block = before[..*size].to_vec();
                    for offset in offsets {
                        block[*offset..*offset + 2].copy_from_slice(&[0xff, 0xff]);
                    }
                    Some(block)
                });
                let input = rewritten.as_deref().unwrap_or(before);
                let (rest, block) = parser.next_block(input).map_err(err)?;
                let consumed = input.len() - rest.len();
                remaining = &before[consumed..];
                match block {
                    Block::SectionHeader(_) => {
                        interfaces.clear();
                        process_blocks.clear();
                        section += 1;
                        multiple_sections = true;
                    }
                    Block::InterfaceDescription(i) => {
                        let mut resolution = 6;
                        let mut offset = 0;
                        for o in i.options {
                            match o {
                                InterfaceDescriptionOption::IfTsResol(x) => resolution = x,
                                InterfaceDescriptionOption::IfTsOffset(x) => offset = x as i64,
                                _ => {}
                            }
                        }
                        interfaces.push(Interface {
                            linktype: u32::from(i.linktype),
                            snaplen: i.snaplen,
                            resolution,
                            offset,
                        });
                    }
                    Block::EnhancedPacket(p) => {
                        let i = interfaces
                            .get(p.interface_id as usize)
                            .ok_or("packet references unknown interface")?;
                        // EPB bytes 12..20 are the raw high/low timestamp words.
                        // pcap-file validates the block; do not interpret its Duration as a clock value.
                        let word = |b: &[u8]| -> u32 {
                            let a: [u8; 4] = b.try_into().unwrap();
                            match endian {
                                Endianness::Little => u32::from_le_bytes(a),
                                Endianness::Big => u32::from_be_bytes(a),
                            }
                        };
                        let ticks =
                            ((word(&before[12..16]) as u64) << 32) | word(&before[16..20]) as u64;
                        let r = rate(i.resolution).ok_or("unsupported timestamp resolution")?;
                        let is_little_endian = endian == Endianness::Little;
                        let attribution =
                            pktap::resolve_epb(&p.options, &process_blocks, is_little_endian);
                        push(
                            &mut packets,
                            Some(time(ticks, r, i.offset)),
                            Some(ticks),
                            Some(r),
                            Some(i.offset),
                            p.interface_id,
                            section,
                            i.linktype,
                            p.original_len,
                            p.data.into_owned(),
                        )?;
                        attributions.push(attribution);
                        let value = direction_info.as_ref().map_or(0, |x| x.0);
                        if value != 0 && directions.is_none() {
                            directions = Some(vec![0; packets.len() - 1]);
                        }
                        if let Some(directions) = &mut directions {
                            directions.push(value);
                        }
                    }
                    Block::SimplePacket(p) => {
                        let i = interfaces
                            .first()
                            .ok_or("simple packet references missing interface")?;
                        let captured = if i.snaplen == 0 {
                            p.original_len
                        } else {
                            p.original_len.min(i.snaplen)
                        } as usize;
                        if p.data.len() < captured {
                            return Err("incomplete simple packet".into());
                        }
                        push(
                            &mut packets,
                            None,
                            None,
                            None,
                            None,
                            0,
                            section,
                            i.linktype,
                            p.original_len,
                            p.data[..captured].to_vec(),
                        )?;
                        attributions.push(None);
                        if let Some(directions) = &mut directions {
                            directions.push(0);
                        }
                    }
                    Block::Unknown(block) if block.type_ == pktap::APPLE_PIB_BLOCK => {
                        process_blocks.push(pktap::parse_pib(
                            &block.value,
                            parser.section().endianness == Endianness::Little,
                        ));
                    }
                    Block::Packet(_) => {
                        return Err("obsolete PCAPNG packet blocks are not yet supported".into())
                    }
                    _ => {}
                }
            }
        } else {
            format = "pcap";
            let mut reader = PcapReader::new(Cursor::new(&bytes)).map_err(err)?;
            let h = reader.header();
            let linktype = u32::from(h.datalink);
            let resolution = match h.ts_resolution {
                TsResolution::MicroSecond => 1_000_000,
                TsResolution::NanoSecond => 1_000_000_000,
            };
            while let Some(p) = reader.next_packet() {
                let p = p.map_err(err)?;
                let n = p.timestamp.as_nanos();
                let ticks = u64::try_from(n / (1_000_000_000 / resolution) as u128).map_err(err)?;
                push(
                    &mut packets,
                    Some(n as i128),
                    Some(ticks),
                    Some(resolution),
                    Some(0),
                    0,
                    0,
                    linktype,
                    p.orig_len,
                    p.data.into_owned(),
                )?;
                attributions.push(None);
            }
        }
        let truncated = packets
            .iter()
            .filter(|p| p.data.len() < p.original_len as usize)
            .count() as u64;
        let (source, stop_reason, dropped, application_dropped, filtered) =
            match session_metadata.filter(|_| !multiple_sections) {
                Some((s, t, d, a, f)) => {
                    let (d, a, f) = if recorded_subset {
                        (Knowledge::Unknown, Knowledge::Unknown, Knowledge::Unknown)
                    } else {
                        (d, a, f)
                    };
                    (Some(s), Some(t), d, a, f)
                }
                None => (
                    None,
                    None,
                    Knowledge::Unknown,
                    Knowledge::Unknown,
                    Knowledge::Unknown,
                ),
            };
        Ok(Self {
            packets,
            quality: Quality {
                dropped,
                filtered,
                application_dropped,
                truncated,
            },
            format,
            metadata_origin: source.as_ref().map(|_| MetadataOrigin::RecordedInFile),
            source,
            stop_reason,
            original: Some(Arc::new(bytes)),
            attributions,
            directions,
        })
    }
    /// Construct a live session; observations keep arrival order and exact timestamp components.
    pub fn from_observations(
        observations: Vec<Observation>,
        source: SourceMetadata,
        stop_reason: StopReason,
        dropped: Knowledge<u64>,
        filtered: Knowledge<u64>,
    ) -> Result<Self, String> {
        let mut capture = Self {
            packets: Vec::with_capacity(observations.len()),
            quality: Quality {
                dropped,
                filtered,
                application_dropped: Knowledge::Unknown,
                truncated: 0,
            },
            format: "live",
            source: Some(source),
            metadata_origin: Some(MetadataOrigin::LiveBackend),
            stop_reason: Some(stop_reason),
            original: None,
            attributions: Vec::with_capacity(observations.len()),
            directions: None,
        };
        capture.append_live_observations(observations)?;
        Ok(capture)
    }
    /// Append already-drained observations to a live session without rebuilding old frames.
    pub fn append_live_observations(
        &mut self,
        observations: Vec<Observation>,
    ) -> Result<(), String> {
        if self.format != "live" || self.metadata_origin != Some(MetadataOrigin::LiveBackend) {
            return Err("observations can only be appended to a live session".into());
        }
        self.packets.reserve(observations.len());
        for o in observations {
            if o.ticks_per_second == Some(0) {
                return Err("timestamp frequency must be nonzero".into());
            }
            let ns = match (
                o.timestamp_ticks,
                o.ticks_per_second,
                o.timestamp_offset_seconds,
            ) {
                (Some(t), Some(r), Some(offset)) => Some(time(t, r, offset)),
                _ => None,
            };
            let truncated = o.data.len() < o.original_len as usize;
            push(
                &mut self.packets,
                ns,
                o.timestamp_ticks,
                o.ticks_per_second,
                o.timestamp_offset_seconds,
                o.interface_id,
                o.section,
                o.linktype,
                o.original_len,
                o.data,
            )?;
            self.attributions.push(None);
            if let Some(directions) = &mut self.directions {
                directions.push(0);
            }
            self.quality.truncated += u64::from(truncated);
        }
        Ok(())
    }
    /// Export a single-interface live session to PCAPNG without overwriting a destination.
    /// A timestamp and representable tick rate must be known for every packet.
    pub fn export_live_pcapng(&self, path: impl AsRef<Path>) -> Result<(), String> {
        use pcap_file::{
            pcapng::{
                blocks::{
                    enhanced_packet::EnhancedPacketBlock,
                    interface_description::{
                        InterfaceDescriptionBlock, InterfaceDescriptionOption,
                    },
                    section_header::{SectionHeaderBlock, SectionHeaderOption},
                    Block,
                },
                PcapNgWriter,
            },
            DataLink,
        };
        use std::{borrow::Cow, time::Duration};
        if self.format != "live" {
            return Err("live PCAPNG export requires a live session".into());
        }
        let first = self
            .packets
            .first()
            .ok_or("empty live session has no known interface format")?;
        let frequency = first
            .ticks_per_second
            .ok_or("timestamp frequency unknown")?;
        let resolution = (0u8..=19)
            .find(|&e| 10u64.checked_pow(e as u32) == Some(frequency))
            .or_else(|| {
                (0u8..=63)
                    .find(|&e| 2u64.checked_pow(e as u32) == Some(frequency))
                    .map(|e| 0x80 | e)
            })
            .ok_or("timestamp frequency cannot be represented in PCAPNG")?;
        let offset = first
            .timestamp_offset_seconds
            .ok_or("timestamp offset unknown")?;
        for p in &self.packets {
            if p.data.len() > p.original_len as usize || p.data.len() > u32::MAX as usize {
                return Err("invalid captured or original length".into());
            }
            if p.section != first.section
                || p.interface_id != first.interface_id
                || p.linktype != first.linktype
                || p.ticks_per_second != Some(frequency)
                || p.timestamp_offset_seconds != Some(offset)
                || p.timestamp_ticks.is_none()
            {
                return Err(
                    "live export requires one interface and known, consistent timestamp metadata"
                        .into(),
                );
            }
        }
        if first.linktype > u16::MAX as u32 {
            return Err("linktype cannot be represented in PCAPNG".into());
        }
        let source = self.source.as_ref().ok_or("capture source unknown")?;
        let stop = self
            .stop_reason
            .as_ref()
            .ok_or("capture stop reason unknown")?;
        let (stop_text, failure) = match stop {
            StopReason::Completed => ("completed", String::new()),
            StopReason::UserStopped => ("user", String::new()),
            StopReason::Failed(e) => ("failed", hex(e)),
        };
        let comment=format!("protocol-analyzer-session-v1\nbackend={}\ninterface={}\nclock={}\nstop={}\nfailure={}\nkernel_dropped={}\napplication_dropped={}\nfiltered={}",hex(&source.backend),optional_hex(source.interface.as_deref()),optional_hex(source.clock.as_deref()),stop_text,failure,count_text(&self.quality.dropped),count_text(&self.quality.application_dropped),count_text(&self.quality.filtered));
        let comments = vec![SectionHeaderOption::Comment(Cow::Owned(comment))];
        let section = SectionHeaderBlock {
            options: comments,
            ..Default::default()
        };
        let mut bytes = Vec::new();
        let mut writer = PcapNgWriter::with_section_header(&mut bytes, section).map_err(err)?;
        let mut options = vec![
            InterfaceDescriptionOption::IfTsResol(resolution),
            InterfaceDescriptionOption::IfTsOffset(offset as u64),
        ];
        if let Some(name) = &source.interface {
            options.push(InterfaceDescriptionOption::IfName(Cow::Borrowed(name)));
        }
        let idb = InterfaceDescriptionBlock {
            linktype: DataLink::from(first.linktype),
            snaplen: 0,
            options,
        };
        writer
            .write_block(&Block::InterfaceDescription(idb))
            .map_err(err)?;
        for p in &self.packets {
            // pcap-file uses Duration's nanosecond storage as a raw EPB tick container.
            let epb = EnhancedPacketBlock {
                interface_id: 0,
                timestamp: Duration::from_nanos(p.timestamp_ticks.unwrap()),
                original_len: p.original_len,
                data: Cow::Borrowed(&p.data),
                options: vec![],
            };
            writer
                .write_block(&Block::EnhancedPacket(epb))
                .map_err(err)?;
        }
        drop(writer);
        write_new(path, &bytes)
    }
    /// Returns matching packet indices in file arrival order; packets with unknown time are excluded.
    pub fn query_time(&self, start_ns: i128, end_ns: i128) -> Vec<usize> {
        self.packets
            .iter()
            .filter(|p| p.timestamp_ns.is_some_and(|t| t >= start_ns && t < end_ns))
            .map(|p| p.arrival)
            .collect()
    }
    /// Restrict a query to a section when clock domains must not be combined.
    pub fn query_time_in_section(&self, section: u32, start_ns: i128, end_ns: i128) -> Vec<usize> {
        self.packets
            .iter()
            .filter(|p| {
                p.section == section && p.timestamp_ns.is_some_and(|t| t >= start_ns && t < end_ns)
            })
            .map(|p| p.arrival)
            .collect()
    }
    /// Freeze source arrival indices and share the immutable original bytes for
    /// export from a background worker. The writer validates the original stream.
    pub fn plan_export_selection(&self, indices: Vec<usize>) -> Result<CaptureSubset, String> {
        let original = self
            .original
            .clone()
            .ok_or("subset export requires an original recording")?;
        CaptureSubset::new(original, indices)
    }

    /// Export raw PCAP or supported PCAPNG records in original arrival order.
    pub fn export_selection(
        &self,
        indices: &[usize],
        path: impl AsRef<Path>,
    ) -> Result<(), String> {
        let original = self
            .original
            .as_ref()
            .ok_or("subset export requires an original recording")?;
        export_recording_selection(original.as_slice(), indices, path)
    }
    pub fn time_range(&self) -> Option<(i128, i128)> {
        let mut it = self.packets.iter().filter_map(|p| p.timestamp_ns);
        let first = it.next()?;
        Some(it.fold((first, first), |(a, b), v| (a.min(v), b.max(v))))
    }
    /// Exact original capture, including metadata and unknown blocks. No format conversion.
    pub fn export_original(&self, path: impl AsRef<Path>) -> Result<(), String> {
        write_new(
            path,
            self.original
                .as_ref()
                .map(|bytes| bytes.as_slice())
                .ok_or("no original file for live capture")?,
        )
    }
}
#[allow(clippy::too_many_arguments)]
fn push(
    packets: &mut Vec<Packet>,
    timestamp_ns: Option<i128>,
    timestamp_ticks: Option<u64>,
    ticks_per_second: Option<u64>,
    timestamp_offset_seconds: Option<i64>,
    interface_id: u32,
    section: u32,
    linktype: u32,
    original_len: u32,
    data: Vec<u8>,
) -> Result<(), String> {
    if data.len() > original_len as usize {
        return Err("captured length exceeds original length".into());
    }
    let (protocol, summary, fields) = decode(linktype, &data);
    let protocol_kind = packet_decode::protocol_kind(&protocol);
    let icmpv4_kind = if protocol == "ICMP" {
        packet_decode::icmpv4_kind(linktype, &data)
    } else {
        None
    };
    packets.push(Packet {
        arrival: packets.len(),
        timestamp_ns,
        timestamp_ticks,
        ticks_per_second,
        timestamp_offset_seconds,
        interface_id,
        section,
        linktype,
        original_len,
        data,
        protocol,
        protocol_kind,
        icmpv4_kind,
        summary,
        fields,
    });
    Ok(())
}
fn decode(linktype: u32, data: &[u8]) -> (String, String, Vec<Field>) {
    packet_decode::decode(linktype, data)
}

/// Decode protocol-layer grouping for a selected frame. This is deliberately
/// separate from capture ingestion so large captures do not retain per-frame
/// layer vectors or pay their allocation cost until a frame is inspected.
pub fn inspect_frame_layers(linktype: u32, raw: &[u8], fields: &[Field]) -> Vec<ProtocolLayer> {
    packet_decode::protocol_metadata(linktype, raw, fields).2
}

/// Additional UDP fields for a selected frame, paired with their protocol layer.
/// Use the layers from `inspect_frame_layers` for the same captured bytes.
pub fn inspect_udp_fields(raw: &[u8], layers: &[ProtocolLayer]) -> Option<(usize, Vec<Field>)> {
    packet_decode::inspect_udp_fields(raw, layers)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires PA_REAL_PKTAP_CAPTURE pointing to the private verified sample"]
    fn real_pktap_pcapng_records_both_directions() {
        let path = std::env::var_os("PA_REAL_PKTAP_CAPTURE")
            .expect("set PA_REAL_PKTAP_CAPTURE to the verified real sample");
        let capture = Capture::open(path).unwrap();
        assert_eq!(capture.packets.len(), 48);
        assert_eq!(
            (0..48)
                .filter(|&i| capture.packet_direction(i) == Some(PacketDirection::Inbound))
                .count(),
            24
        );
        assert_eq!(
            (0..48)
                .filter(|&i| capture.packet_direction(i) == Some(PacketDirection::Outbound))
                .count(),
            24
        );
        assert_eq!(capture.packet_direction(48), None);
    }

    #[test]
    fn epb_directions_are_section_aware_and_ambiguous_flags_are_unknown() {
        fn section(big: bool, flags: &[Vec<Vec<u8>>]) -> Vec<u8> {
            let u16b = |x: u16| {
                if big {
                    x.to_be_bytes()
                } else {
                    x.to_le_bytes()
                }
            };
            let u32b = |x: u32| {
                if big {
                    x.to_be_bytes()
                } else {
                    x.to_le_bytes()
                }
            };
            let block = |kind: u32, body: &[u8]| {
                let len = (body.len() + 12) as u32;
                let mut v = Vec::new();
                v.extend(u32b(kind));
                v.extend(u32b(len));
                v.extend(body);
                v.extend(u32b(len));
                v
            };
            let mut sh = Vec::new();
            sh.extend(u32b(0x1a2b3c4d));
            sh.extend(u16b(1));
            sh.extend(u16b(0));
            sh.extend([0xff; 8]);
            let mut idb = Vec::new();
            idb.extend(u16b(101));
            idb.extend(u16b(0));
            idb.extend(u32b(65535));
            let mut out = block(0x0a0d0d0a, &sh);
            out.extend(block(1, &idb));
            for values in flags {
                let mut body = vec![0; 20];
                for value in values {
                    body.extend(u16b(2));
                    body.extend(u16b(value.len() as u16));
                    body.extend(value);
                    while body.len() % 4 != 0 {
                        body.push(0);
                    }
                }
                body.extend([0; 4]);
                out.extend(block(6, &body));
            }
            out
        }
        for big in [false, true] {
            let val = |n: u32| {
                if big {
                    n.to_be_bytes().to_vec()
                } else {
                    n.to_le_bytes().to_vec()
                }
            };
            let bytes = section(
                big,
                &[
                    vec![],
                    vec![val(1)],
                    vec![val(2)],
                    vec![val(0)],
                    vec![val(3)],
                    vec![val(1), val(1)],
                    vec![val(1), val(2)],
                    vec![vec![1, 0, 0]],
                    vec![val(1), vec![0]],
                ],
            );
            let c = Capture::from_bytes(bytes).unwrap();
            assert_eq!(
                (0..9).map(|i| c.packet_direction(i)).collect::<Vec<_>>(),
                vec![
                    None,
                    Some(PacketDirection::Inbound),
                    Some(PacketDirection::Outbound),
                    None,
                    None,
                    Some(PacketDirection::Inbound),
                    None,
                    None,
                    None
                ]
            );
        }
        let mut joined = section(false, &[vec![1u32.to_le_bytes().to_vec()]]);
        joined.extend(section(true, &[vec![2u32.to_be_bytes().to_vec()]]));
        let capture = Capture::from_bytes(joined).unwrap();
        assert_eq!(capture.packet_direction(0), Some(PacketDirection::Inbound));
        assert_eq!(capture.packet_direction(1), Some(PacketDirection::Outbound));
        let no_flags =
            Capture::from_bytes(section(false, &[vec![], vec![0u32.to_le_bytes().to_vec()]]))
                .unwrap();
        assert!(no_flags.directions.is_none());
    }
    fn test_ng(resolution: u8, offset: i64, ticks: u64) -> Vec<u8> {
        fn block(kind: u32, body: &[u8]) -> Vec<u8> {
            let n = (12 + body.len()) as u32;
            let mut b = Vec::new();
            b.extend(kind.to_le_bytes());
            b.extend(n.to_le_bytes());
            b.extend(body);
            b.extend(n.to_le_bytes());
            b
        }
        let mut sh = Vec::new();
        sh.extend(0x1a2b3c4du32.to_le_bytes());
        sh.extend(1u16.to_le_bytes());
        sh.extend(0u16.to_le_bytes());
        sh.extend((-1i64).to_le_bytes());
        let mut idb = Vec::new();
        idb.extend(1u16.to_le_bytes());
        idb.extend(0u16.to_le_bytes());
        idb.extend(65535u32.to_le_bytes());
        idb.extend(9u16.to_le_bytes());
        idb.extend(1u16.to_le_bytes());
        idb.extend([resolution, 0, 0, 0]);
        idb.extend(14u16.to_le_bytes());
        idb.extend(8u16.to_le_bytes());
        idb.extend(offset.to_le_bytes());
        idb.extend([0, 0, 0, 0]);
        let mut epb = Vec::new();
        epb.extend(0u32.to_le_bytes());
        epb.extend(((ticks >> 32) as u32).to_le_bytes());
        epb.extend((ticks as u32).to_le_bytes());
        epb.extend(0u32.to_le_bytes());
        epb.extend(0u32.to_le_bytes());
        let mut result = block(0x0a0d0d0a, &sh);
        result.extend(block(1, &idb));
        result.extend(block(6, &epb));
        result
    }

    fn pktap_pcapng(frame: &[u8]) -> Vec<u8> {
        fn block(kind: u32, body: &[u8]) -> Vec<u8> {
            let mut body = body.to_vec();
            while body.len() % 4 != 0 {
                body.push(0);
            }
            let n = (body.len() + 12) as u32;
            let mut out = Vec::new();
            out.extend(kind.to_le_bytes());
            out.extend(n.to_le_bytes());
            out.extend(body);
            out.extend(n.to_le_bytes());
            out
        }
        let mut sh = Vec::new();
        sh.extend(0x1a2b3c4du32.to_le_bytes());
        sh.extend(1u16.to_le_bytes());
        sh.extend(0u16.to_le_bytes());
        sh.extend((-1i64).to_le_bytes());
        let mut idb = Vec::new();
        idb.extend(258u16.to_le_bytes());
        idb.extend(0u16.to_le_bytes());
        idb.extend(65535u32.to_le_bytes());
        let mut epb = Vec::new();
        epb.extend(0u32.to_le_bytes());
        epb.extend(0u32.to_le_bytes());
        epb.extend(9u32.to_le_bytes());
        epb.extend((frame.len() as u32).to_le_bytes());
        epb.extend((frame.len() as u32).to_le_bytes());
        epb.extend(frame);
        let mut out = block(0x0a0d0d0a, &sh);
        out.extend(block(1, &idb));
        out.extend(block(6, &epb));
        out
    }

    fn pktap_pcap(frame: &[u8]) -> Vec<u8> {
        pktap_pcap_lengths(frame, frame.len() as u32)
    }

    fn pktap_pcap_lengths(frame: &[u8], original_len: u32) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend([0xd4, 0xc3, 0xb2, 0xa1]);
        out.extend(2u16.to_le_bytes());
        out.extend(4u16.to_le_bytes());
        out.extend(0u32.to_le_bytes());
        out.extend(0u32.to_le_bytes());
        out.extend(65535u32.to_le_bytes());
        out.extend(258u32.to_le_bytes());
        out.extend(1u32.to_le_bytes());
        out.extend(0u32.to_le_bytes());
        out.extend((frame.len() as u32).to_le_bytes());
        out.extend(original_len.to_le_bytes());
        out.extend(frame);
        out
    }

    fn apple_process_pcapng(frame: &[u8], big_endian: bool) -> Vec<u8> {
        fn u16_bytes(value: u16, big_endian: bool) -> [u8; 2] {
            if big_endian {
                value.to_be_bytes()
            } else {
                value.to_le_bytes()
            }
        }
        fn u32_bytes(value: u32, big_endian: bool) -> [u8; 4] {
            if big_endian {
                value.to_be_bytes()
            } else {
                value.to_le_bytes()
            }
        }
        fn block(kind: u32, body: &[u8], big_endian: bool) -> Vec<u8> {
            let mut body = body.to_vec();
            while body.len() % 4 != 0 {
                body.push(0);
            }
            let n = (body.len() + 12) as u32;
            let mut out = Vec::new();
            out.extend(u32_bytes(kind, big_endian));
            out.extend(u32_bytes(n, big_endian));
            out.extend(body);
            out.extend(u32_bytes(n, big_endian));
            out
        }
        fn option(code: u16, value: &[u8], big_endian: bool, out: &mut Vec<u8>) {
            out.extend(u16_bytes(code, big_endian));
            out.extend(u16_bytes(value.len() as u16, big_endian));
            out.extend(value);
            while out.len() % 4 != 0 {
                out.push(0);
            }
        }

        let mut sh = Vec::new();
        sh.extend(u32_bytes(0x1a2b3c4d, big_endian));
        sh.extend(u16_bytes(1, big_endian));
        sh.extend(u16_bytes(0, big_endian));
        sh.extend(if big_endian {
            (-1i64).to_be_bytes()
        } else {
            (-1i64).to_le_bytes()
        });
        let mut idb = Vec::new();
        idb.extend(u16_bytes(101, big_endian));
        idb.extend(u16_bytes(0, big_endian));
        idb.extend(u32_bytes(65535, big_endian));

        let mut process = u32_bytes(1234, big_endian).to_vec();
        option(2, b"curl", big_endian, &mut process);
        process.extend([0, 0, 0, 0]);
        let mut effective = u32_bytes(77, big_endian).to_vec();
        option(2, b"helper", big_endian, &mut effective);
        effective.extend([0, 0, 0, 0]);

        let mut epb = Vec::new();
        epb.extend(u32_bytes(0, big_endian));
        epb.extend(u32_bytes(0, big_endian));
        epb.extend(u32_bytes(1, big_endian));
        epb.extend(u32_bytes(frame.len() as u32, big_endian));
        epb.extend(u32_bytes(frame.len() as u32, big_endian));
        epb.extend(frame);
        while epb.len() % 4 != 0 {
            epb.push(0);
        }
        option(
            pktap::APPLE_EPB_PIB_INDEX,
            &u32_bytes(0, big_endian),
            big_endian,
            &mut epb,
        );
        option(
            pktap::APPLE_EPB_EFFECTIVE_PIB_INDEX,
            &u32_bytes(1, big_endian),
            big_endian,
            &mut epb,
        );
        epb.extend([0, 0, 0, 0]);

        let mut out = block(0x0a0d0d0a, &sh, big_endian);
        out.extend(block(1, &idb, big_endian));
        out.extend(block(pktap::APPLE_PIB_BLOCK, &process, big_endian));
        out.extend(block(pktap::APPLE_PIB_BLOCK, &effective, big_endian));
        out.extend(block(6, &epb, big_endian));
        out
    }

    #[test]
    fn recorded_pcap_and_pcapng_keep_pktap_bytes_and_expose_attribution() {
        let mut frame = vec![0; 112];
        frame[0..4].copy_from_slice(&112u32.to_le_bytes());
        frame[4..8].copy_from_slice(&1u32.to_le_bytes());
        frame[52..56].copy_from_slice(&123i32.to_le_bytes());
        frame[56..60].copy_from_slice(b"curl");
        frame[84..88].copy_from_slice(&456i32.to_le_bytes());
        frame[88..92].copy_from_slice(b"ssh\0");
        for bytes in [pktap_pcap(&frame), pktap_pcapng(&frame)] {
            let cap = Capture::from_bytes(bytes.clone()).unwrap();
            assert_eq!(cap.packets[0].linktype, pktap::DLT_PKTAP);
            assert_eq!(cap.packets[0].data, frame);
            let attr = cap.attribution(0).unwrap();
            assert_eq!(attr.process.unwrap().pid, Some(123));
            assert_eq!(attr.effective_process.unwrap().name.as_deref(), Some("ssh"));
            assert!(cap.attribution(4).is_none());
            assert_eq!(
                cap.original.as_ref().map(|b| b.as_slice()),
                Some(bytes.as_slice())
            );
        }

        let truncated =
            Capture::from_bytes(pktap_pcap_lengths(&frame[..60], frame.len() as u32)).unwrap();
        assert!(truncated.attribution(0).is_none());
        assert_eq!(truncated.packets[0].data, frame[..60]);

        let mut ordinary_pcap = pktap_pcap(&frame);
        ordinary_pcap[20..24].copy_from_slice(&1u32.to_le_bytes());
        let ordinary = Capture::from_bytes(ordinary_pcap).unwrap();
        assert!(ordinary.attribution(0).is_none());
    }

    #[test]
    fn apple_pcapng_pib_indices_resolve_process_and_effective_process() {
        let frame = [0x45, 0, 0, 0];
        for big_endian in [false, true] {
            let bytes = apple_process_pcapng(&frame, big_endian);
            let cap = Capture::from_bytes(bytes).unwrap();
            assert_eq!(cap.packets[0].linktype, 101);
            assert_eq!(cap.packets[0].data, frame);
            let attr = cap.attribution(0).unwrap();
            let process = attr.process.unwrap();
            assert_eq!(process.pid, Some(1234));
            assert_eq!(process.name.as_deref(), Some("curl"));
            let effective = attr.effective_process.unwrap();
            assert_eq!(effective.pid, Some(77));
            assert_eq!(effective.name.as_deref(), Some("helper"));
        }
    }
    #[test]
    fn raw_pcapng_ticks_resolution_and_signed_offset() {
        let cases = [
            (6, 0, 2_000_000, 1_000_000, 2_000_000_000),
            (0x80 | 10, -2, 1536, 1024, -500_000_000),
            (9, 1, 4_294_967_419, 1_000_000_000, 5_294_967_419),
        ];
        for (res, offset, ticks, rate, ns) in cases {
            let c = Capture::from_bytes(test_ng(res, offset, ticks)).unwrap();
            let p = &c.packets[0];
            assert_eq!(p.timestamp_ticks, Some(ticks));
            assert_eq!(p.ticks_per_second, Some(rate));
            assert_eq!(p.timestamp_offset_seconds, Some(offset));
            assert_eq!(p.timestamp_ns, Some(ns));
        }
        assert!(Capture::from_bytes(test_ng(20, 0, 1))
            .unwrap_err()
            .contains("unsupported timestamp resolution"));
        fn block_be(kind: u32, body: &[u8]) -> Vec<u8> {
            let n = (body.len() + 12) as u32;
            let mut b = Vec::new();
            b.extend(kind.to_be_bytes());
            b.extend(n.to_be_bytes());
            b.extend(body);
            b.extend(n.to_be_bytes());
            b
        }
        let mut sh = Vec::new();
        sh.extend(0x1a2b3c4du32.to_be_bytes());
        sh.extend(1u16.to_be_bytes());
        sh.extend(0u16.to_be_bytes());
        sh.extend((-1i64).to_be_bytes());
        let mut id = Vec::new();
        id.extend(1u16.to_be_bytes());
        id.extend(0u16.to_be_bytes());
        id.extend(65535u32.to_be_bytes());
        let mut ep = Vec::new();
        ep.extend(0u32.to_be_bytes());
        ep.extend(1u32.to_be_bytes());
        ep.extend(123u32.to_be_bytes());
        ep.extend(0u32.to_be_bytes());
        ep.extend(0u32.to_be_bytes());
        let mut bytes = block_be(0x0a0d0d0a, &sh);
        bytes.extend(block_be(1, &id));
        bytes.extend(block_be(6, &ep));
        let c = Capture::from_bytes(bytes).unwrap();
        assert_eq!(c.packets[0].timestamp_ticks, Some(4_294_967_419));
        assert_eq!(c.packets[0].timestamp_ns, Some(4_294_967_419_000));
    }
    #[test]
    fn live_append_counts_truncation_per_successful_frame_across_batches() {
        let observation = |captured: usize, original_len| Observation {
            timestamp_ticks: None,
            ticks_per_second: None,
            timestamp_offset_seconds: None,
            interface_id: 0,
            section: 0,
            linktype: 101,
            original_len,
            data: vec![0; captured],
        };
        let mut capture = Capture::from_observations(
            vec![observation(1, 2)],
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
        capture
            .append_live_observations(vec![observation(2, 2), observation(1, 3)])
            .unwrap();
        assert_eq!(capture.quality.truncated, 2);
        assert!(capture
            .append_live_observations(vec![observation(1, 3), observation(3, 2)])
            .is_err());
        assert_eq!(capture.packets.len(), 4);
        assert_eq!(capture.quality.truncated, 3);
        capture
            .append_live_observations(vec![observation(1, 1)])
            .unwrap();
        assert_eq!(capture.quality.truncated, 3);
    }

    #[test]
    fn live_session_preserves_metadata_and_never_overwrites() {
        let frame = Observation {
            timestamp_ticks: Some(1500),
            ticks_per_second: Some(1000),
            timestamp_offset_seconds: Some(-1),
            interface_id: 4,
            section: 0,
            linktype: 101,
            original_len: 5,
            data: vec![1, 2, 3],
        };
        let cap = Capture::from_observations(
            vec![frame],
            SourceMetadata {
                backend: "test".into(),
                interface: Some("test0".into()),
                clock: None,
            },
            StopReason::UserStopped,
            Knowledge::Known(2),
            Knowledge::Unknown,
        )
        .unwrap();
        assert_eq!(cap.packets[0].timestamp_ns, Some(500_000_000));
        assert_eq!(cap.quality.truncated, 1);
        assert_eq!(cap.quality.dropped, Knowledge::Known(2));
        let path = std::env::temp_dir().join(format!("protocol-live-{}", std::process::id()));
        assert!(cap.export_original(&path).is_err());
        assert!(!path.exists());
        let data = include_bytes!("../../../fixtures/demo_traffic.pcap");
        let file = Capture::from_bytes(data.to_vec()).unwrap();
        std::fs::write(&path, b"keep").unwrap();
        assert!(file.export_original(&path).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"keep");
        std::fs::remove_file(path).unwrap();
    }
    #[test]
    fn live_pcapng_roundtrip_and_exclusive_creation() {
        let frame = Observation {
            timestamp_ticks: Some(4_294_967_419),
            ticks_per_second: Some(1_000_000),
            timestamp_offset_seconds: Some(-1),
            interface_id: 0,
            section: 0,
            linktype: 1,
            original_len: 6,
            data: vec![1, 2, 3],
        };
        let mut capture = Capture::from_observations(
            vec![frame],
            SourceMetadata {
                backend: "test backend".into(),
                interface: Some("test0".into()),
                clock: Some("realtime".into()),
            },
            StopReason::UserStopped,
            Knowledge::Unknown,
            Knowledge::Unknown,
        )
        .unwrap();
        capture.quality.application_dropped = Knowledge::Known(7);
        let path =
            std::env::temp_dir().join(format!("pa-live-export-{}.pcapng", std::process::id()));
        capture.export_live_pcapng(&path).unwrap();
        let bytes = std::fs::read(&path).unwrap();
        let imported = Capture::from_bytes(bytes.clone()).unwrap();
        let p = &imported.packets[0];
        assert_eq!(
            (
                p.timestamp_ticks,
                p.ticks_per_second,
                p.timestamp_offset_seconds
            ),
            (Some(4_294_967_419), Some(1_000_000), Some(-1))
        );
        assert_eq!(
            (p.data.as_slice(), p.original_len, p.linktype),
            (&[1, 2, 3][..], 6, 1)
        );
        assert_eq!(p.timestamp_ns, Some(4_293_967_419_000));
        let (_, parser) = PcapNgParser::new(&bytes).unwrap();
        let comments = format!("{:?}", parser.section().options);
        assert!(comments.contains("application_dropped=7"));
        assert!(comments.contains("kernel_dropped=?"));
        assert!(comments.contains("stop=user"));
        assert!(comments.contains("interface=7465737430"));
        assert_eq!(
            imported.metadata_origin,
            Some(MetadataOrigin::RecordedInFile)
        );
        assert_eq!(imported.quality.application_dropped, Knowledge::Known(7));
        assert_eq!(imported.quality.dropped, Knowledge::Unknown);
        assert_eq!(
            imported.source.as_ref().unwrap().interface.as_deref(),
            Some("test0")
        );
        assert!(capture.export_live_pcapng(&path).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
        std::fs::remove_file(&path).unwrap();
        capture.packets[0].ticks_per_second = None;
        assert!(capture.export_live_pcapng(&path).is_err());
        assert!(!path.exists());
    }
    #[test]
    fn pcapng_preserves_order_interfaces_and_truncation() {
        let data = include_bytes!("../../../fixtures/timeline_edge_cases.pcapng");
        let cap = Capture::from_bytes(data.to_vec()).unwrap();
        assert_eq!(cap.packets.len(), 4);
        assert_eq!(cap.quality.truncated, 1);
        assert_eq!(cap.packets[0].timestamp_ticks, Some(2_000_000));
        assert_eq!(cap.packets[0].ticks_per_second, Some(1_000_000));
        assert_eq!(
            cap.packets
                .iter()
                .map(|p| p.timestamp_ns.unwrap())
                .collect::<Vec<_>>(),
            vec![2_000_000_000, 2_000_000_000, 1_500_000_000, 1_700_000_123]
        );
        assert_eq!(cap.query_time(1_500_000_000, 2_000_000_000), vec![2, 3]);
        assert_eq!(
            (
                cap.packets[3].section,
                cap.packets[3].linktype,
                cap.packets[3].data.len(),
                cap.packets[3].original_len
            ),
            (1, 101, 25, 44)
        );
        assert_eq!(
            cap.original.as_ref().map(|b| b.as_slice()),
            Some(data.as_slice())
        );
    }
    #[test]
    fn classic_pcap_subset_export_roundtrip() {
        let cap =
            Capture::from_bytes(include_bytes!("../../../fixtures/demo_traffic.pcap").to_vec())
                .unwrap();
        let path =
            std::env::temp_dir().join(format!("protocol-selection-{}.pcap", std::process::id()));
        cap.export_selection(&[1, 5], &path).unwrap();
        let copy = Capture::open(&path).unwrap();
        std::fs::remove_file(path).unwrap();
        assert_eq!(copy.packets.len(), 2);
        assert_eq!(copy.packets[0].data, cap.packets[1].data);
        assert_eq!(copy.packets[1].timestamp_ns, cap.packets[5].timestamp_ns);
    }
    #[test]
    fn synthetic_coursework_capture_exposes_protocols_and_two_process_groups() {
        let cap = Capture::from_bytes(
            include_bytes!("../../../fixtures/coursework_attribution.pcapng").to_vec(),
        )
        .unwrap();
        assert_eq!(
            cap.packets
                .iter()
                .map(|p| p.protocol.as_str())
                .collect::<Vec<_>>(),
            vec!["TCP", "UDP", "ICMP", "ICMP", "ICMP", "ICMP", "ARP"]
        );
        assert!(cap.packets[2].summary.contains("Echo request"));
        assert!(cap.packets[3].summary.contains("Echo reply"));
        assert!(cap.packets[4].summary.contains("Time exceeded"));
        assert!(cap.packets[5].summary.contains("Destination unreachable"));
        for index in [0, 1] {
            let process = cap.attribution(index).unwrap().process.unwrap();
            assert_eq!(process.pid, Some(41001));
            assert_eq!(process.name.as_deref(), Some("demo-curl"));
        }
        for index in 2..6 {
            let process = cap.attribution(index).unwrap().process.unwrap();
            assert_eq!(process.pid, Some(42002));
            assert_eq!(process.name.as_deref(), Some("demo-ping"));
        }
        assert!(cap.attribution(6).is_none());
        assert!(cap.packets[5]
            .fields
            .iter()
            .any(|field| field.name == "ICMP quoted UDP destination port"));
        assert_eq!(
            cap.packets[5]
                .fields
                .iter()
                .filter(|field| field.name == "IPv4 source")
                .count(),
            1
        );
        assert_eq!(
            cap.packets[2..6]
                .iter()
                .map(|packet| packet.icmpv4_kind)
                .collect::<Vec<_>>(),
            vec![
                Some(Icmpv4Kind::EchoRequest),
                Some(Icmpv4Kind::EchoReply),
                Some(Icmpv4Kind::TimeExceeded),
                Some(Icmpv4Kind::DestinationUnreachable),
            ]
        );
        assert!(cap.packets[2..6]
            .iter()
            .all(|packet| packet.protocol_kind == ProtocolKind::Icmpv4));
    }

    #[test]
    fn synthetic_protocol_layers_are_lazy_grouped_and_frame_relative() {
        let cap = Capture::from_bytes(
            include_bytes!("../../../fixtures/protocol_decode_cases.pcapng").to_vec(),
        )
        .unwrap();
        assert_eq!(cap.packets.len(), 8);
        assert_eq!(cap.quality.truncated, 2);
        assert_eq!(
            cap.packets
                .iter()
                .map(|packet| packet.linktype)
                .collect::<Vec<_>>(),
            vec![1, 1, 1, 1, 1, 1, 1, 101]
        );
        assert_eq!(
            cap.packets
                .iter()
                .map(|packet| packet.icmpv4_kind)
                .collect::<Vec<_>>(),
            vec![
                Some(Icmpv4Kind::EchoRequest),
                Some(Icmpv4Kind::EchoReply),
                Some(Icmpv4Kind::TimeExceeded),
                Some(Icmpv4Kind::DestinationUnreachable),
                None,
                None,
                None,
                Some(Icmpv4Kind::EchoRequest),
            ]
        );

        for packet in &cap.packets {
            let layers = inspect_frame_layers(packet.linktype, &packet.data, &packet.fields);
            let mut ownership_count = vec![0u8; packet.fields.len()];
            for (layer_index, layer) in layers.iter().enumerate() {
                assert!(layer.offset <= packet.data.len());
                assert!(layer.offset.saturating_add(layer.captured_len) <= packet.data.len());
                assert!(layer.parent.is_none_or(|parent| parent < layer_index));
                for &field_index in &layer.field_indices {
                    ownership_count[field_index] += 1;
                    let field = &packet.fields[field_index];
                    assert!(field.offset.checked_add(field.len).unwrap() <= packet.data.len());
                    assert!(field.offset >= layer.offset);
                    assert!(
                        field.offset + field.len
                            <= layer.offset + layer.header_len.unwrap_or(usize::MAX)
                    );
                }
                for bit in &layer.bit_fields {
                    let field = &packet.fields[bit.field_index];
                    assert!(
                        u16::from(bit.bit_offset) + u16::from(bit.bit_len)
                            <= (field.len * 8) as u16
                    );
                }
            }
            assert!(ownership_count.iter().all(|count| *count == 1));
        }

        let vlan = inspect_frame_layers(
            cap.packets[4].linktype,
            &cap.packets[4].data,
            &cap.packets[4].fields,
        );
        let vlan_index = vlan
            .iter()
            .position(|layer| layer.protocol == ProtocolKind::Vlan)
            .unwrap();
        assert_eq!(vlan[vlan_index].offset, 14);
        assert_eq!(vlan[vlan_index].parent, Some(0));
        let ip_index = vlan
            .iter()
            .position(|layer| layer.protocol == ProtocolKind::Ipv4)
            .unwrap();
        assert_eq!(vlan[ip_index].offset, 18);
        assert_eq!(vlan[ip_index].parent, Some(vlan_index));
        let udp_index = vlan
            .iter()
            .position(|layer| layer.protocol == ProtocolKind::Udp)
            .unwrap();
        assert_eq!(vlan[udp_index].offset, 38);
        assert_eq!(vlan[udp_index].parent, Some(ip_index));

        let time_exceeded = &cap.packets[2];
        let layers = inspect_frame_layers(
            time_exceeded.linktype,
            &time_exceeded.data,
            &time_exceeded.fields,
        );
        let outer_ip = layers
            .iter()
            .position(|layer| layer.protocol == ProtocolKind::Ipv4)
            .unwrap();
        let icmp = layers
            .iter()
            .position(|layer| layer.protocol == ProtocolKind::Icmpv4)
            .unwrap();
        let quoted_ip = layers
            .iter()
            .enumerate()
            .skip(outer_ip + 1)
            .find(|(_, layer)| layer.protocol == ProtocolKind::Ipv4 && layer.parent == Some(icmp))
            .map(|(index, _)| index)
            .unwrap();
        let quoted_udp = layers
            .iter()
            .position(|layer| layer.protocol == ProtocolKind::Udp)
            .unwrap();
        assert_eq!(layers[icmp].parent, Some(outer_ip));
        assert_eq!(layers[quoted_ip].parent, Some(icmp));
        assert_eq!(layers[quoted_ip].offset, 42);
        assert_eq!(layers[quoted_udp].parent, Some(quoted_ip));
        let quoted_source_index = time_exceeded
            .fields
            .iter()
            .position(|field| field.name == "ICMP quoted IPv4 source")
            .unwrap();
        assert!(layers[quoted_ip]
            .field_indices
            .contains(&quoted_source_index));
        assert!(!layers[outer_ip]
            .field_indices
            .contains(&quoted_source_index));

        let ipv4 = &layers[outer_ip];
        let version = ipv4
            .bit_fields
            .iter()
            .find(|bit| bit.name == "IPv4 version")
            .unwrap();
        assert_eq!(
            (version.field_index, version.bit_offset, version.bit_len),
            (3, 0, 4)
        );
        let fragment = ipv4
            .bit_fields
            .iter()
            .find(|bit| bit.name == "IPv4 fragment offset")
            .unwrap();
        assert_eq!((fragment.bit_offset, fragment.bit_len), (3, 13));

        let short_ethernet = &cap.packets[5];
        let layers = inspect_frame_layers(
            short_ethernet.linktype,
            &short_ethernet.data,
            &short_ethernet.fields,
        );
        assert_eq!(layers[0].protocol, ProtocolKind::Ethernet);
        assert_eq!(
            (layers[0].captured_len, layers[0].header_len),
            (10, Some(14))
        );
        assert_eq!(short_ethernet.original_len, 60);

        let short_ipv4 = &cap.packets[6];
        let layers =
            inspect_frame_layers(short_ipv4.linktype, &short_ipv4.data, &short_ipv4.fields);
        let ip = layers
            .iter()
            .find(|layer| layer.protocol == ProtocolKind::Ipv4)
            .unwrap();
        assert_eq!(
            (ip.offset, ip.captured_len, ip.declared_len, ip.header_len),
            (14, 14, Some(28), Some(20))
        );
        assert_eq!(short_ipv4.original_len, 42);

        assert_eq!(cap.packets[7].linktype, 101);
        let raw_layers = inspect_frame_layers(
            cap.packets[7].linktype,
            &cap.packets[7].data,
            &cap.packets[7].fields,
        );
        assert_eq!(raw_layers[0].protocol, ProtocolKind::Ipv4);
        assert_eq!(raw_layers[0].offset, 0);
    }

    #[test]
    fn protocol_fixture_checks_exact_bytes_and_optional_bit_slices() {
        fn field_bytes<'a>(packet: &'a Packet, name: &str) -> (usize, &'a [u8]) {
            let field = packet
                .fields
                .iter()
                .find(|field| field.name == name)
                .unwrap();
            (
                field.offset,
                &packet.data[field.offset..field.offset + field.len],
            )
        }
        fn bits(bytes: &[u8], start: u8, width: u8) -> u32 {
            (0..width).fold(0u32, |value, bit| {
                let position = usize::from(start + bit);
                (value << 1) | u32::from((bytes[position / 8] >> (7 - position % 8)) & 1)
            })
        }

        let cap = Capture::from_bytes(
            include_bytes!("../../../fixtures/protocol_decode_cases.pcapng").to_vec(),
        )
        .unwrap();
        let kind_numbers = [8, 0, 11, 3];
        for (index, number) in kind_numbers.into_iter().enumerate() {
            let packet = &cap.packets[index];
            assert_eq!(packet.protocol_kind, ProtocolKind::Icmpv4);
            assert_eq!(packet.icmpv4_kind.unwrap().type_number(), number);
            assert_eq!(
                field_bytes(packet, "Ethernet destination"),
                (0, &[0x02, 0, 0, 0, 0, 0x24][..])
            );
            assert_eq!(field_bytes(packet, "EtherType"), (12, &[0x08, 0x00][..]));
            assert_eq!(
                field_bytes(packet, "IPv4 source"),
                (26, &[192, 0, 2, 10][..])
            );
            assert_eq!(field_bytes(packet, "ICMP type"), (34, &[number][..]));
            assert_eq!(
                field_bytes(packet, "ICMP code"),
                (35, &[if number == 3 { 3 } else { 0 }][..])
            );
            assert_eq!(field_bytes(packet, "ICMP checksum"), (36, &[0, 0][..]));
            if matches!(number, 0 | 8) {
                assert_eq!(
                    field_bytes(packet, "ICMP identifier"),
                    (38, &[0x12, 0x34][..])
                );
                assert_eq!(field_bytes(packet, "ICMP sequence"), (40, &[0, 1][..]));
            } else {
                assert_eq!(
                    field_bytes(packet, "ICMP quoted IPv4 source"),
                    (54, &[192, 0, 2, 10][..])
                );
                assert_eq!(
                    field_bytes(packet, "ICMP quoted IPv4 destination"),
                    (58, &[203, 0, 113, 53][..])
                );
                assert_eq!(
                    field_bytes(packet, "ICMP quoted IPv4 protocol"),
                    (51, &[17][..])
                );
                assert_eq!(
                    field_bytes(packet, "ICMP quoted UDP source port"),
                    (62, &[0xab, 0xe0][..])
                );
                assert_eq!(
                    field_bytes(packet, "ICMP quoted UDP destination port"),
                    (64, &[0x82, 0x9a][..])
                );
            }
        }

        let vlan_packet = &cap.packets[4];
        assert_eq!(
            field_bytes(vlan_packet, "VLAN tag 1"),
            (14, &[0, 42, 0x08, 0][..])
        );
        assert_eq!(
            field_bytes(vlan_packet, "IPv4 source"),
            (30, &[192, 0, 2, 10][..])
        );
        assert_eq!(
            field_bytes(vlan_packet, "UDP source port"),
            (38, &[0xcf, 0x08][..])
        );
        assert_eq!(
            field_bytes(vlan_packet, "UDP destination port"),
            (40, &[0, 53][..])
        );

        let icmp_layers = inspect_frame_layers(
            cap.packets[0].linktype,
            &cap.packets[0].data,
            &cap.packets[0].fields,
        );
        let ip_index = icmp_layers
            .iter()
            .position(|layer| layer.protocol == ProtocolKind::Ipv4)
            .unwrap();
        let ip = &icmp_layers[ip_index];
        let raw_first = field_bytes(&cap.packets[0], "IPv4 version and header length").1;
        let version = ip
            .bit_fields
            .iter()
            .find(|bit| bit.name == "IPv4 version")
            .unwrap();
        assert_eq!(bits(raw_first, version.bit_offset, version.bit_len), 4);
        let ihl = ip
            .bit_fields
            .iter()
            .find(|bit| bit.name == "IPv4 header length")
            .unwrap();
        assert_eq!(bits(raw_first, ihl.bit_offset, ihl.bit_len), 5);
        let raw_flags = field_bytes(&cap.packets[0], "IPv4 flags and fragment offset").1;
        let flags = ip
            .bit_fields
            .iter()
            .find(|bit| bit.name == "IPv4 flags")
            .unwrap();
        assert_eq!(bits(raw_flags, flags.bit_offset, flags.bit_len), 2);
        let fragment = ip
            .bit_fields
            .iter()
            .find(|bit| bit.name == "IPv4 fragment offset")
            .unwrap();
        assert_eq!(bits(raw_flags, fragment.bit_offset, fragment.bit_len), 0);
    }

    #[test]
    fn pcap_decodes_protocol_and_field_offsets() {
        let cap =
            Capture::from_bytes(include_bytes!("../../../fixtures/demo_traffic.pcap").to_vec())
                .unwrap();
        assert_eq!(cap.packets.len(), 9);
        assert_eq!(cap.packets[0].protocol, "ARP");
        assert_eq!(cap.packets[1].protocol, "ICMP");
        let p = &cap.packets[5];
        assert_eq!(p.protocol, "UDP");
        let f = p
            .fields
            .iter()
            .find(|f| f.name == "UDP destination port")
            .unwrap();
        assert_eq!(&p.data[f.offset..f.offset + f.len], &[0, 53]);
    }
}

#[cfg(target_os = "linux")]
pub mod linux;

#[cfg(target_os = "macos")]
pub mod macos;
