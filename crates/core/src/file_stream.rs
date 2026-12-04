//! Bounded classic PCAP and PCAPNG import. The caller retains the original
//! recording independently of this reader.
use crate::{
    Knowledge, MetadataOrigin, Observation, ObservedFrame, PktapStream, Quality, SourceMetadata,
    StopReason,
};
use pcap_file::{pcap::PcapReader, TsResolution};
use std::io::{self, Cursor, Read};

#[derive(Debug)]
pub enum FileStreamError {
    /// Reopen the same immutable source using the existing full-file decoder.
    Unsupported(&'static str),
    Invalid(String),
}
impl std::fmt::Display for FileStreamError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unsupported(message) => write!(f, "unsupported streaming import: {message}"),
            Self::Invalid(message) => write!(f, "invalid capture: {message}"),
        }
    }
}
impl std::error::Error for FileStreamError {}

#[derive(Clone, Debug)]
pub struct FileStreamMetadata {
    pub format: &'static str,
    pub source: Option<SourceMetadata>,
    pub metadata_origin: Option<MetadataOrigin>,
    pub stop_reason: Option<StopReason>,
    pub quality: Quality,
}

type WithMagic<R> = io::Chain<Cursor<[u8; 4]>, R>;

enum CaptureReader<R: Read> {
    Classic(PcapReader<WithMagic<R>>),
    Pcapng(PktapStream<WithMagic<R>>),
}

pub struct FileCaptureStream<R: Read> {
    stream: CaptureReader<R>,
    truncated: u64,
    finished: bool,
    failed: bool,
}
impl<R: Read> FileCaptureStream<R> {
    pub fn new(mut reader: R) -> Result<Self, FileStreamError> {
        let mut magic = [0; 4];
        reader
            .read_exact(&mut magic)
            .map_err(|e| FileStreamError::Invalid(format!("capture header: {e}")))?;
        let prefixed = Cursor::new(magic).chain(reader);
        let stream = match magic {
            [0x0a, 0x0d, 0x0d, 0x0a] => CaptureReader::Pcapng(PktapStream::new(prefixed)),
            [0xd4, 0xc3, 0xb2, 0xa1]
            | [0xa1, 0xb2, 0xc3, 0xd4]
            | [0x4d, 0x3c, 0xb2, 0xa1]
            | [0xa1, 0xb2, 0x3c, 0x4d] => CaptureReader::Classic(
                PcapReader::new(prefixed)
                    .map_err(|e| FileStreamError::Invalid(format!("PCAP header: {e}")))?,
            ),
            _ => {
                return Err(FileStreamError::Invalid(
                    "unrecognized capture format".into(),
                ))
            }
        };
        Ok(Self {
            stream,
            truncated: 0,
            finished: false,
            failed: false,
        })
    }
    /// Return validated frames in source arrival order. On Unsupported, discard
    /// all partial output before reopening the original with the eager decoder.
    pub fn next_frame(&mut self) -> Result<Option<ObservedFrame>, FileStreamError> {
        if self.failed {
            return Err(FileStreamError::Invalid("stream already failed".into()));
        }
        if self.finished {
            return Ok(None);
        }
        let frame = match &mut self.stream {
            CaptureReader::Classic(reader) => next_classic_frame(reader),
            CaptureReader::Pcapng(reader) => reader.next_frame().map_err(pcapng_error),
        };
        match frame {
            Ok(Some(frame)) => {
                if frame.observation.data.len() < frame.observation.original_len as usize {
                    self.truncated += 1;
                }
                Ok(Some(frame))
            }
            Ok(None) => {
                self.finished = true;
                Ok(None)
            }
            Err(error) => {
                self.failed = true;
                Err(error)
            }
        }
    }
    /// File-level metadata is authoritative only after a successful EOF.
    pub fn metadata(&self) -> Option<FileStreamMetadata> {
        if !self.finished || self.failed {
            return None;
        }
        let (format, recorded) = match &self.stream {
            CaptureReader::Classic(_) => ("pcap", None),
            CaptureReader::Pcapng(reader) => ("pcapng", reader.recorded_metadata()),
        };
        let (source, stop_reason, dropped, application_dropped, filtered) = recorded.map_or(
            (
                None,
                None,
                Knowledge::Unknown,
                Knowledge::Unknown,
                Knowledge::Unknown,
            ),
            |(source, stop, dropped, app, filtered)| {
                (Some(source), Some(stop), dropped, app, filtered)
            },
        );
        Some(FileStreamMetadata {
            format,
            metadata_origin: source.as_ref().map(|_| MetadataOrigin::RecordedInFile),
            source,
            stop_reason,
            quality: Quality {
                dropped,
                application_dropped,
                filtered,
                truncated: self.truncated,
            },
        })
    }
}

fn next_classic_frame(
    reader: &mut PcapReader<impl Read>,
) -> Result<Option<ObservedFrame>, FileStreamError> {
    let header = reader.header();
    let Some(packet) = reader
        .next_packet()
        .transpose()
        .map_err(|e| FileStreamError::Invalid(format!("PCAP record: {e}")))?
    else {
        return Ok(None);
    };
    let frequency = match header.ts_resolution {
        TsResolution::MicroSecond => 1_000_000,
        TsResolution::NanoSecond => 1_000_000_000,
    };
    // Classic record seconds are u32, so the exact tick count fits in u64.
    let ticks = packet.timestamp.as_secs() * frequency
        + u64::from(packet.timestamp.subsec_nanos()) / (1_000_000_000 / frequency);
    let linktype = u32::from(header.datalink);
    let attribution = if linktype == crate::pktap::DLT_PKTAP {
        crate::pktap::parse_record(&packet.data)
    } else {
        None
    };
    Ok(Some(ObservedFrame {
        observation: Observation {
            timestamp_ticks: Some(ticks),
            ticks_per_second: Some(frequency),
            timestamp_offset_seconds: Some(0),
            interface_id: 0,
            section: 0,
            linktype,
            original_len: packet.orig_len,
            data: packet.data.into_owned(),
        },
        attribution,
        direction: None,
    }))
}

fn pcapng_error(error: String) -> FileStreamError {
    match error.as_str() {
        "unsupported PCAPNG packet block in capture stream" => {
            FileStreamError::Unsupported("PCAPNG simple or obsolete packet block")
        }
        "unsupported timestamp resolution"
        | "invalid or oversized PCAPNG block"
        | "oversized PCAPNG section header"
        | "too many PCAPNG interfaces"
        | "too many process blocks"
        | "process names too large"
        | "interface metadata too large" => {
            FileStreamError::Unsupported("stream reader limit or feature")
        }
        _ => FileStreamError::Invalid(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Capture;
    use pcap_file::pcap::{PcapHeader, PcapWriter, RawPcapPacket};
    use pcap_file::{DataLink, Endianness};
    use std::io::{Cursor, Read};

    // Force short reads, as a stream need not fill the caller's buffer.
    struct Chunked<R>(R);
    impl<R: Read> Read for Chunked<R> {
        fn read(&mut self, data: &mut [u8]) -> io::Result<usize> {
            let cap = data.len().min(7);
            self.0.read(&mut data[..cap])
        }
    }
    fn compare(bytes: &[u8]) {
        let expected = Capture::from_bytes(bytes.to_vec()).unwrap();
        let mut stream = FileCaptureStream::new(Chunked(Cursor::new(bytes))).unwrap();
        assert!(stream.metadata().is_none());
        for (id, packet) in expected.packets.iter().enumerate() {
            let frame = stream.next_frame().unwrap().expect("matching stream frame");
            let o = frame.observation;
            assert_eq!(o.data, packet.data, "id {id}");
            assert_eq!(
                (
                    o.timestamp_ticks,
                    o.ticks_per_second,
                    o.timestamp_offset_seconds
                ),
                (
                    packet.timestamp_ticks,
                    packet.ticks_per_second,
                    packet.timestamp_offset_seconds
                ),
                "id {id}"
            );
            assert_eq!(
                (o.section, o.interface_id, o.linktype, o.original_len),
                (
                    packet.section,
                    packet.interface_id,
                    packet.linktype,
                    packet.original_len
                ),
                "id {id}"
            );
            assert_eq!(frame.attribution, expected.attribution(id), "id {id}");
            assert_eq!(frame.direction, expected.packet_direction(id), "id {id}");
        }
        assert!(stream.next_frame().unwrap().is_none());
        let meta = stream.metadata().unwrap();
        assert_eq!(meta.format, expected.format);
        assert_eq!(meta.metadata_origin, expected.metadata_origin);
        assert_eq!(
            format!("{:?}", meta.source),
            format!("{:?}", expected.source)
        );
        assert_eq!(
            format!("{:?}", meta.stop_reason),
            format!("{:?}", expected.stop_reason)
        );
        assert_eq!(meta.quality.dropped, expected.quality.dropped);
        assert_eq!(
            meta.quality.application_dropped,
            expected.quality.application_dropped
        );
        assert_eq!(meta.quality.filtered, expected.quality.filtered);
        assert_eq!(meta.quality.truncated, expected.quality.truncated);
    }
    #[test]
    fn coursework_and_protocol_fixtures_match_eager_decoder() {
        compare(include_bytes!(
            "../../../fixtures/coursework_attribution.pcapng"
        ));
        compare(include_bytes!(
            "../../../fixtures/protocol_decode_cases.pcapng"
        ));
        compare(include_bytes!(
            "../../../fixtures/timeline_edge_cases.pcapng"
        ));
    }

    fn classic_fixture(order: Endianness, resolution: TsResolution) -> Vec<u8> {
        let header = PcapHeader {
            endianness: order,
            ts_resolution: resolution,
            datalink: DataLink::LINUX_SLL,
            ts_correction: -3_600,
            ts_accuracy: 5,
            snaplen: 128,
            ..Default::default()
        };
        let mut writer = PcapWriter::with_header(Vec::new(), header).unwrap();
        let last_tick = match resolution {
            TsResolution::MicroSecond => 999_999,
            TsResolution::NanoSecond => 999_999_999,
        };
        // Preserve arrival order across early, equal and high timestamps.
        for (id, ts_sec, ts_frac, orig_len) in [
            (0, 5, last_tick, 6),
            (1, 0, 0, 3),
            (2, 5, last_tick, 3),
            (3, u32::MAX, last_tick, 3),
        ] {
            writer
                .write_raw_packet(&RawPcapPacket {
                    ts_sec,
                    ts_frac,
                    incl_len: 3,
                    orig_len,
                    data: [1, id, 3].to_vec().into(),
                })
                .unwrap();
        }
        writer.into_writer()
    }

    #[test]
    fn classic_stream_matches_eager_endianness_resolution_and_lengths() {
        compare(include_bytes!("../../../fixtures/demo_traffic.pcap"));
        for order in [Endianness::Big, Endianness::Little] {
            for resolution in [TsResolution::MicroSecond, TsResolution::NanoSecond] {
                compare(&classic_fixture(order, resolution));
            }
        }
        let empty = classic_fixture(Endianness::Little, TsResolution::MicroSecond);
        compare(&empty[..24]);
    }

    #[test]
    fn classic_stream_preserves_recorded_pktap_identity() {
        let header = PcapHeader {
            datalink: DataLink::from(crate::pktap::DLT_PKTAP),
            ..Default::default()
        };
        let mut writer = PcapWriter::with_header(Vec::new(), header).unwrap();
        let mut frame = vec![0; 112];
        frame[0..4].copy_from_slice(&112u32.to_le_bytes());
        frame[4..8].copy_from_slice(&1u32.to_le_bytes());
        frame[52..56].copy_from_slice(&123i32.to_le_bytes());
        frame[56..60].copy_from_slice(b"curl");
        for capture in [&frame[..], &frame[..60]] {
            writer
                .write_raw_packet(&RawPcapPacket {
                    ts_sec: 8,
                    ts_frac: 14,
                    incl_len: capture.len() as u32,
                    orig_len: frame.len() as u32,
                    data: capture.into(),
                })
                .unwrap();
        }
        compare(&writer.into_writer());
    }

    #[test]
    fn classic_stream_requires_complete_and_valid_records() {
        let bytes = classic_fixture(Endianness::Little, TsResolution::MicroSecond);
        assert!(matches!(
            FileCaptureStream::new(Chunked(Cursor::new(&bytes[..23]))),
            Err(FileStreamError::Invalid(_))
        ));
        for mut invalid in [
            bytes[..bytes.len() - 1].to_vec(),
            bytes[..bytes.len() - 4].to_vec(),
            bytes.clone(),
        ] {
            if invalid.len() == bytes.len() {
                invalid[28..32].copy_from_slice(&1_000_000u32.to_le_bytes());
            }
            assert!(Capture::from_bytes(invalid.clone()).is_err());
            let mut stream = FileCaptureStream::new(Chunked(Cursor::new(invalid))).unwrap();
            let failure = loop {
                match stream.next_frame() {
                    Ok(Some(_)) => continue,
                    other => break other,
                }
            };
            assert!(matches!(failure, Err(FileStreamError::Invalid(_))));
            assert!(matches!(
                stream.next_frame(),
                Err(FileStreamError::Invalid(_))
            ));
            assert!(stream.metadata().is_none());
        }
    }

    #[test]
    fn saved_capture_retains_recorded_metadata_and_exact_clock() {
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
            Knowledge::Known(4),
            Knowledge::Unknown,
        )
        .unwrap();
        capture.quality.application_dropped = Knowledge::Known(7);
        let path =
            std::env::temp_dir().join(format!("pa-stream-v26-{}.pcapng", std::process::id()));
        capture.export_live_pcapng(&path).unwrap();
        let bytes = std::fs::read(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        compare(&bytes);
        let mut multisection = bytes.clone();
        multisection.extend_from_slice(&bytes);
        compare(&multisection);
        crate::export_recording_selection(Cursor::new(&bytes), &[0], &path).unwrap();
        let subset = std::fs::read(&path).unwrap();
        std::fs::remove_file(path).unwrap();
        compare(&subset);
    }
    #[test]
    fn malformed_and_unsupported_are_distinct_and_never_publish_summary() {
        assert!(matches!(
            FileCaptureStream::new(Cursor::new(b"bad")),
            Err(FileStreamError::Invalid(_))
        ));
        let bytes = include_bytes!("../../../fixtures/coursework_attribution.pcapng");
        let mut truncated = FileCaptureStream::new(Cursor::new(&bytes[..bytes.len() - 1])).unwrap();
        let failure = loop {
            match truncated.next_frame() {
                Ok(Some(_)) => continue,
                other => break other,
            }
        };
        assert!(matches!(failure, Err(FileStreamError::Invalid(_))));
        assert!(truncated.metadata().is_none());

        // A valid Simple Packet Block is supported by the eager decoder but
        // not yet this bounded adapter. Its output must be discarded on fallback.
        let mut simple = bytes.to_vec();
        simple.extend_from_slice(&[3, 0, 0, 0, 16, 0, 0, 0, 0, 0, 0, 0, 16, 0, 0, 0]);
        assert!(Capture::from_bytes(simple.clone()).is_ok());
        let mut stream = FileCaptureStream::new(Cursor::new(simple)).unwrap();
        let failure = loop {
            match stream.next_frame() {
                Ok(Some(_)) => continue,
                other => break other,
            }
        };
        assert!(matches!(failure, Err(FileStreamError::Unsupported(_))));
        assert!(stream.metadata().is_none());
    }
}
