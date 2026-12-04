use super::*;
use crate::{Capture, Knowledge, PacketDirection};
use pcap_file::pcapng::PcapNgParser;

const MIXED: &[u8] = include_bytes!("../../../../fixtures/timeline_edge_cases.pcapng");
const COURSEWORK: &[u8] = include_bytes!("../../../../fixtures/coursework_attribution.pcapng");

fn test_root() -> std::path::PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!("pa-test-subset-{}-{n}", std::process::id()));
    fs::create_dir(&path).unwrap();
    path
}

fn file_projection(bytes: &[u8], indices: &[usize]) -> Vec<u8> {
    let dir = test_root();
    let dest = dir.join("subset.pcapng");
    export_recording_selection(bytes, indices, &dest).unwrap();
    let output = fs::read(&dest).unwrap();
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
    fs::remove_dir_all(dir).unwrap();
    output
}

// Test projection against the canonical reader's raw block boundaries and its
// typed packet observations as two independent checks of the writer.
fn assert_raw_projection(source: &[u8], output: &[u8], indices: &[usize]) {
    let (mut remaining, mut parser) = PcapNgParser::new(source).unwrap();
    let mut expected = source[..source.len() - remaining.len()].to_vec();
    let mut id = 0;
    while !remaining.is_empty() {
        let before = remaining;
        let (rest, raw) = parser.next_raw_block(remaining).unwrap();
        if matches!(raw.type_, ENHANCED_PACKET_BLOCK | SIMPLE_PACKET_BLOCK) {
            if indices.contains(&id) {
                expected.extend_from_slice(&before[..before.len() - rest.len()]);
            }
            id += 1;
        } else {
            expected.extend_from_slice(&before[..before.len() - rest.len()]);
        }
        remaining = rest;
    }
    assert_eq!(output, expected.as_slice());
}

fn assert_observations(source: &[u8], output: Vec<u8>, indices: &[usize]) -> Capture {
    let original = Capture::from_bytes(source.to_vec()).unwrap();
    let copy = Capture::from_bytes(output).unwrap();
    assert_eq!(copy.packets.len(), indices.len());
    for (id, &original_id) in indices.iter().enumerate() {
        let got = &copy.packets[id];
        let want = &original.packets[original_id];
        assert_eq!(got.arrival, id);
        assert_eq!(got.timestamp_ns, want.timestamp_ns);
        assert_eq!(got.timestamp_ticks, want.timestamp_ticks);
        assert_eq!(got.ticks_per_second, want.ticks_per_second);
        assert_eq!(got.timestamp_offset_seconds, want.timestamp_offset_seconds);
        assert_eq!(got.section, want.section);
        assert_eq!(got.interface_id, want.interface_id);
        assert_eq!(got.linktype, want.linktype);
        assert_eq!(got.original_len, want.original_len);
        assert_eq!(got.data, want.data);
        assert_eq!(copy.attribution(id), original.attribution(original_id));
        assert_eq!(
            copy.packet_direction(id),
            original.packet_direction(original_id)
        );
    }
    copy
}

#[test]
fn mixed_pcapng_range_excludes_end_and_preserves_section_isolation() {
    let mut capture = Capture::from_bytes(MIXED.to_vec()).unwrap();
    let (start, end) = (1_500_000_000, 2_000_000_000);
    assert_eq!(capture.query_time(start, end), vec![2, 3]);
    let first = capture.query_time_in_section(0, start, end);
    let second = capture.query_time_in_section(1, start, end);
    assert_eq!(first, [2]);
    assert_eq!(second, [3]);
    let first_output = file_projection(MIXED, &first);
    assert_raw_projection(MIXED, &first_output, &first);
    assert_observations(MIXED, first_output, &first);

    // Desktop stores displayed packets independently. The task must remain
    // valid after the source Capture was drained and dropped.
    capture.packets.clear();
    let plan = capture.plan_export_selection(second.clone()).unwrap();
    drop(capture);
    let dir = test_root();
    let dest = dir.join("offline.pcapng");
    std::thread::spawn(move || {
        plan.write_new(&dest).unwrap();
        fs::read(dest).unwrap()
    })
    .join()
    .map(|output| {
        assert_raw_projection(MIXED, &output, &second);
        let reopened = assert_observations(MIXED, output, &second);
        assert_eq!(reopened.packets[0].section, 1);
        assert_eq!(reopened.quality.truncated, 1);
    })
    .unwrap();
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn apple_process_pcapng_keeps_section_tables_and_selected_refs() {
    let selection = [0, 2, 5];
    let output = file_projection(COURSEWORK, &selection);
    assert_raw_projection(COURSEWORK, &output, &selection);
    let copy = assert_observations(COURSEWORK, output, &selection);
    assert!(copy.attribution(0).is_some());
}

#[test]
#[ignore = "requires PA_REAL_PKTAP_CAPTURE pointing to an approved recorded local sample"]
fn recorded_apple_subset_preserves_options_and_processes() {
    let file = std::env::var_os("PA_REAL_PKTAP_CAPTURE").expect("set approved fixture path");
    let source = fs::read(&file).unwrap();
    let before = Capture::from_bytes(source.clone()).unwrap();
    let chosen: Vec<_> = before
        .packets
        .iter()
        .enumerate()
        .filter(|(id, _)| id % 3 == 1)
        .map(|(id, _)| id)
        .collect();
    let dir = test_root();
    let dest = dir.join("recorded-subset.pcapng");
    export_recording_selection(fs::File::open(&file).unwrap(), &chosen, &dest).unwrap();
    let output = fs::read(dest).unwrap();
    assert!(output.len() < source.len());
    assert_raw_projection(&source, &output, &chosen);
    let copy = assert_observations(&source, output, &chosen);
    assert!((0..copy.packets.len()).any(|id| copy.attribution(id).is_some()));
    assert!((0..copy.packets.len())
        .any(|id| copy.packet_direction(id) == Some(PacketDirection::Inbound)));
    assert!((0..copy.packets.len())
        .any(|id| copy.packet_direction(id) == Some(PacketDirection::Outbound)));
    fs::remove_dir_all(dir).unwrap();
}

fn block(kind: u32, body: &[u8], endian: Endianness) -> Vec<u8> {
    assert_eq!(body.len() % 4, 0);
    let length = encoded_word((body.len() + 12) as u32, endian);
    [
        encoded_word(kind, endian).as_slice(),
        &length,
        body,
        &length,
    ]
    .concat()
}

fn option(code: u16, bytes: &[u8], endian: Endianness) -> Vec<u8> {
    let encoded = |value: u16| match endian {
        Endianness::Big => value.to_be_bytes(),
        Endianness::Little => value.to_le_bytes(),
    };
    let mut result = [
        encoded(code).as_slice(),
        &encoded(bytes.len() as u16),
        bytes,
    ]
    .concat();
    result.resize((result.len() + 3) & !3, 0);
    result
}

fn section(endian: Endianness, mut opts: Vec<u8>) -> Vec<u8> {
    let major_minor = match endian {
        Endianness::Little => [1, 0, 0, 0],
        Endianness::Big => [0, 1, 0, 0],
    };
    if !opts.is_empty() {
        opts.extend_from_slice(&[0; 4]);
    }
    let body = [
        encoded_word(0x1a2b3c4d, endian).as_slice(),
        &major_minor,
        &[0xff; 8],
        &opts,
    ]
    .concat();
    block(SECTION_HEADER_BLOCK, &body, endian)
}

fn interface(
    endian: Endianness,
    linktype: u16,
    snaplen: u32,
    resolution: u8,
    offset: i64,
) -> Vec<u8> {
    let (linktype, offset) = match endian {
        Endianness::Little => (linktype.to_le_bytes(), offset.to_le_bytes()),
        Endianness::Big => (linktype.to_be_bytes(), offset.to_be_bytes()),
    };
    let body = [
        linktype.as_slice(),
        &[0; 2],
        &encoded_word(snaplen, endian),
        &option(9, &[resolution], endian),
        &option(14, &offset, endian),
        &[0; 4],
    ]
    .concat();
    block(INTERFACE_DESCRIPTION_BLOCK, &body, endian)
}

fn epb(endian: Endianness, iface: u32, ticks: u64, data: &[u8], opts: &[u8]) -> Vec<u8> {
    let body = [
        iface,
        (ticks >> 32) as u32,
        ticks as u32,
        data.len() as u32,
        data.len() as u32,
    ];
    let mut body: Vec<_> = body
        .into_iter()
        .flat_map(|n| encoded_word(n, endian))
        .collect();
    body.extend(data);
    body.resize((body.len() + 3) & !3, 0);
    if !opts.is_empty() {
        body.extend(opts);
        body.extend_from_slice(&[0; 4]);
    }
    block(ENHANCED_PACKET_BLOCK, &body, endian)
}

#[test]
fn mixed_endianness_exact_ticks_untimed_and_duplicate_packets() {
    let le = Endianness::Little;
    let be = Endianness::Big;
    let mut bytes = section(le, vec![]);
    bytes.extend(interface(le, 1, 3, 6, 0));
    // An untimed, truncated simple packet, including its original padding.
    let simple = block(SIMPLE_PACKET_BLOCK, &[9, 0, 0, 0, 1, 2, 3, 0], le);
    bytes.extend(&simple);
    bytes.extend(section(be, vec![]));
    bytes.extend(interface(be, 1, 0, 6, 0));
    bytes.extend(interface(be, 101, 63, 0x80 | 10, -37));
    let dir_option = option(2, &2u32.to_be_bytes(), be);
    let ticks = (u64::MAX / 2) + 123;
    let duplicate = epb(be, 1, ticks, &[1, 2, 3], &dir_option);
    bytes.extend(&duplicate);
    bytes.extend(epb(be, 1, ticks - 1, &[4, 5, 6], &[]));
    bytes.extend(&duplicate);
    let selection = [0, 1, 3];
    let output = file_projection(&bytes, &selection);
    assert_raw_projection(&bytes, &output, &selection);
    let reopened = assert_observations(&bytes, output, &selection);
    assert_eq!(reopened.packets[0].timestamp_ns, None);
    assert_eq!(reopened.packets[0].original_len, 9);
    assert_eq!(reopened.packets[0].data, [1, 2, 3]);
    assert_eq!(reopened.packets[1].timestamp_ticks, Some(ticks));
    assert_eq!(reopened.packets[1].ticks_per_second, Some(1024));
    assert_eq!(reopened.packets[1].timestamp_offset_seconds, Some(-37));
    assert_eq!(reopened.packets[1].interface_id, 1);
    assert_eq!(reopened.packets[1].linktype, 101);
    assert_eq!(
        reopened.packet_direction(1),
        Some(PacketDirection::Outbound)
    );
    assert_eq!(reopened.packets[2].data, reopened.packets[1].data);
    assert_eq!(
        reopened.packets[2].timestamp_ticks,
        reopened.packets[1].timestamp_ticks
    );
}

#[test]
fn native_session_metadata_count_scope_is_explicit_and_marker_is_idempotent() {
    for endian in [Endianness::Little, Endianness::Big] {
        let session = b"protocol-analyzer-session-v1\nbackend=74657374\ninterface=-\nclock=-\nstop=completed\nfailure=\nkernel_dropped=3\napplication_dropped=1\nfiltered=4";
        let mut source = section(endian, option(1, session, endian));
        source.extend(interface(endian, 1, 0, 9, 0));
        source.extend(epb(endian, 0, 8, &[], &[]));
        source.extend(epb(endian, 0, 9, &[], &[]));
        let original = Capture::from_bytes(source.clone()).unwrap();
        assert_eq!(original.quality.dropped, Knowledge::Known(3));
        assert_eq!(original.quality.application_dropped, Knowledge::Known(1));
        assert_eq!(original.quality.filtered, Knowledge::Known(4));
        let out = file_projection(&source, &[1]);
        assert!(out.windows(session.len()).any(|value| value == session));
        let selected = assert_observations(&source, out.clone(), &[1]);
        assert_eq!(selected.source.unwrap().backend, "test");
        assert_eq!(selected.quality.dropped, Knowledge::Unknown);
        assert_eq!(selected.quality.application_dropped, Knowledge::Unknown);
        assert_eq!(selected.quality.filtered, Knowledge::Unknown);
        assert_eq!(file_projection(&out, &[0]), out);
    }
}

#[test]
fn unsupported_and_malformed_sources_never_publish_partial_files() {
    let dir = test_root();
    let dest = dir.join("refused.pcapng");
    let refuse = |bytes: &[u8], selected: &[usize], reason: &str| {
        let error = export_recording_selection(bytes, selected, &dest).unwrap_err();
        assert!(error.contains(reason), "{error:?} lacks {reason:?}");
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
    };
    let le = Endianness::Little;
    let mut finite = MIXED.to_vec();
    finite[16..24].copy_from_slice(&0i64.to_le_bytes());
    refuse(&finite, &[0], "unspecified section length");
    let mut mismatch = MIXED.to_vec();
    *mismatch.last_mut().unwrap() ^= 0xff;
    refuse(&mismatch, &[0], "length mismatch");
    refuse(&MIXED[..MIXED.len() - 1], &[0], "Cannot read PCAPNG block");
    refuse(MIXED, &[2, 2], "unique");
    refuse(MIXED, &[2, 0], "arrival order");
    refuse(MIXED, &[0, 4], "outside the original");
    let empty = file_projection(MIXED, &[]);
    assert_raw_projection(MIXED, &empty, &[]);
    assert!(Capture::from_bytes(empty).unwrap().packets.is_empty());

    for (kind, reason) in [
        (PACKET_BLOCK, "obsolete"),
        (NAME_RESOLUTION_BLOCK, "name-resolution"),
        (INTERFACE_STATISTIC_BLOCK, "interface statistics"),
        (SYSTEMD_JOURNAL_EXPORT_BLOCK, "journal records"),
        (0xa, "decryption secrets"),
        (0xbad, "unsupported PCAPNG block"),
        (0x4000_0bad, "unsupported PCAPNG block"),
        (0x8000_0002, "unsupported PCAPNG block"),
    ] {
        let mut source = MIXED.to_vec();
        source.extend(block(kind, &[], le));
        refuse(&source, &[0], reason);
    }

    let mut base = section(le, vec![]);
    base.extend(interface(le, 1, 2, 9, 0));
    let mut missing_interface = base.clone();
    missing_interface.extend(epb(le, 1, 3, &[], &[]));
    refuse(&missing_interface, &[0], "unknown interface");
    let mut invalid_length = base.clone();
    invalid_length.extend(epb(le, 0, 3, &[1, 2, 3], &[]));
    refuse(&invalid_length, &[0], "enhanced packet length");
    let mut unknown = base.clone();
    unknown.extend(epb(le, 0, 3, &[], &option(0xff00, &[0; 4], le)));
    refuse(&unknown, &[0], "option 0xff00");
    refuse(&unknown, &[], "option 0xff00");
    let mut scoped = base.clone();
    scoped.extend(epb(le, 0, 3, &[], &option(4, &[0; 8], le)));
    refuse(&scoped, &[0], "preceding original packet");
    let mut invalid_end = base.clone();
    let mut malformed_option = option(0, &[0; 4], le);
    malformed_option.extend(option(0xff00, &[], le));
    invalid_end.extend(epb(le, 0, 3, &[], &malformed_option));
    refuse(&invalid_end, &[0], "end-of-options");
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn classic_big_endian_nanosecond_records_are_byte_exact() {
    let mut source = [0xa1, 0xb2, 0x3c, 0x4d, 0, 2, 0, 4].to_vec();
    source.extend([0; 8]);
    source.extend(65_535u32.to_be_bytes());
    source.extend(1u32.to_be_bytes());
    let header = source.clone();
    for (index, payload) in [b"skip", b"keep"].into_iter().enumerate() {
        source.extend(7u32.to_be_bytes());
        source.extend((123_456_700 + index as u32).to_be_bytes());
        source.extend(4u32.to_be_bytes());
        source.extend(13u32.to_be_bytes());
        source.extend(payload);
    }
    let out = file_projection(&source, &[1]);
    assert_eq!(out, [header.as_slice(), &source[44..]].concat());
    let capture = assert_observations(&source, out, &[1]);
    assert_eq!(capture.packets[0].timestamp_ticks, Some(7_123_456_701));
    assert_eq!(capture.packets[0].ticks_per_second, Some(1_000_000_000));
    assert_eq!(capture.quality.truncated, 1);
}

#[test]
fn oversized_block_is_rejected_before_payload_is_read() {
    let dir = test_root();
    let dest = dir.join("oversized.pcapng");
    let le = Endianness::Little;
    let mut source = section(le, vec![]);
    source.extend(ENHANCED_PACKET_BLOCK.to_le_bytes());
    source.extend(((MAX_BLOCK_SIZE + 4) as u32).to_le_bytes());
    let err = export_recording_selection(source.as_slice(), &[0], &dest).unwrap_err();
    assert!(err.contains("oversized PCAPNG block length"), "{err}");
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn destination_appearing_during_scan_is_never_overwritten() {
    struct RacingCapture<'a> {
        source: &'a [u8],
        destination: &'a Path,
    }
    impl Read for RacingCapture<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.source.len() == MIXED.len() {
                fs::write(self.destination, b"concurrent file")?;
            }
            self.source.read(buf)
        }
    }
    let dir = test_root();
    let dest = dir.join("exists.pcapng");
    let error = export_recording_selection(
        RacingCapture {
            source: MIXED,
            destination: &dest,
        },
        &[1],
        &dest,
    )
    .unwrap_err();
    assert!(error.contains("choose a new filename"), "{error}");
    assert_eq!(fs::read(&dest).unwrap(), b"concurrent file");
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
    assert!(export_recording_selection(MIXED, &[1], &dest).is_err());
    assert_eq!(fs::read(&dest).unwrap(), b"concurrent file");
    fs::remove_dir_all(dir).unwrap();
}
