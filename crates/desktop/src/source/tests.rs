use super::*;

#[test]
fn packed_timeline_keeps_late_zero_ticks_and_untimed_counts_across_scopes() {
    use packet_filter::{
        FilterCondition, FilterMode, FilterPredicate, FilterRelation, PacketFilterSet,
    };
    use protocol_analyzer_core::{Observation, SourceMetadata};
    use session_worker::{FrameQuery, PageScope, ProtocolQuery};

    let bytes = sample().raw(0).unwrap();
    let mut session = Session::new_live(SourceMetadata {
        backend: "packed timeline regression".into(),
        interface: None,
        clock: None,
    })
    .unwrap();
    let frame = |ticks| Observation {
        timestamp_ticks: ticks,
        ticks_per_second: Some(1),
        timestamp_offset_seconds: Some(0),
        interface_id: 0,
        section: 0,
        linktype: 1,
        original_len: bytes.len() as u32,
        data: bytes.clone(),
    };
    session
        .append_live(vec![frame(Some(10)), frame(None)])
        .unwrap();
    let all_lengths = PacketFilterSet::new(
        FilterMode::All,
        vec![FilterCondition {
            relation: FilterRelation::Is,
            predicate: FilterPredicate::CapturedLength(0..=100),
        }],
    )
    .unwrap();
    session.set_custom_track(7, all_lengths.clone());
    assert!(session.prepare_custom_tracks(Instant::now() + Duration::from_secs(1)));
    let mut query = FrameQuery {
        section: 0,
        scope: PageScope::Overall,
        protocol: ProtocolQuery::All,
        filter: all_lengths,
        text: String::new(),
    };
    assert_eq!(
        session.with_frame_range(&query, -11.0, 1.0, |range| range.latest(3)),
        [0]
    );

    session
        .append_live(vec![frame(Some(0)), frame(Some(0))])
        .unwrap();
    assert!(session.prepare_custom_tracks(Instant::now() + Duration::from_secs(1)));
    assert_eq!(session.untimed_indices(0), [1]);
    assert_eq!(session.packet_timestamp_ns(1), None);
    assert_eq!(session.packet_timestamp_ns(2), Some(0));
    assert_eq!(session.packet_timestamp_ns(3), Some(0));
    for scope in [
        PageScope::Overall,
        PageScope::Protocol("UDP".into()),
        PageScope::Application(None),
        PageScope::Custom(7),
    ] {
        query.scope = scope.clone();
        session.with_frame_range(&query, -10.0, 0.0, |range| {
            assert_eq!(range.ids().collect::<Vec<_>>(), [2, 3]);
            assert_eq!(
                range.step(-10.0, Some((-10.0, 2)), true, |_| true),
                Some((-10.0, 3))
            );
        });
        let view = session.track_view(0, &scope, -10.0, 1.0, 2, 0);
        assert_eq!(view.total, 3);
        assert_eq!(
            view.protocol_totals
                .iter()
                .map(|(_, count)| count)
                .sum::<usize>(),
            4
        );
        assert_eq!(view.protocol_bins[0].1, [2, 1]);
    }
    assert_eq!(session.replay_next(0, Some((-10.0, 3))), Some((0.0, 0)));
    assert_eq!(session.replay_previous(0, Some((0.0, 0))), Some((-10.0, 3)));
}
#[test]
fn evidenced_stream_roundtrip_preserves_recorded_metadata_and_exact_bytes() {
    use protocol_analyzer_core::{Capture, Knowledge, PktapStream, SourceMetadata, StopReason};
    let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/coursework_attribution.pcapng");
    let original = std::fs::read(&fixture).unwrap();
    let reference = Capture::from_bytes(original.clone()).unwrap();
    let mut reader = PktapStream::new(std::io::Cursor::new(original.clone()));
    let mut frames = Vec::new();
    while let Some(frame) = reader.next_frame().unwrap() {
        frames.push(frame);
    }
    assert_eq!(frames.len(), reference.packets.len());
    assert!(!frames.is_empty());
    let mut session = Session::new_live(SourceMetadata {
        backend: "witnessed test".into(),
        interface: None,
        clock: None,
    })
    .unwrap();
    assert!(session
        .set_original_recording(std::fs::File::open(&fixture).unwrap())
        .is_err());
    let split = frames.len() / 2;
    assert_eq!(
        session
            .append_live_evidenced(frames[..split].to_vec())
            .unwrap(),
        0..split
    );
    assert_eq!(
        session
            .append_live_evidenced(frames[split..].to_vec())
            .unwrap(),
        split..frames.len()
    );
    for i in 0..frames.len() {
        assert_eq!(session.attribution(i), reference.attribution(i));
        assert_eq!(session.packet_direction(i), reference.packet_direction(i));
        assert_eq!(session.raw(i).unwrap(), reference.packets[i].data);
    }
    let output =
        std::env::temp_dir().join(format!("pa-evidenced-output-{}.pcapng", std::process::id()));
    let witness = std::env::temp_dir().join(format!(
        "pa-evidenced-witness-{}.pcapng",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&output);
    let _ = std::fs::remove_file(&witness);
    session.finish_live(
        StopReason::UserStopped,
        Knowledge::Unknown,
        Knowledge::Known(0),
        Knowledge::Unknown,
    );
    assert!(session
        .save_new(&output)
        .unwrap_err()
        .contains("verified original"));
    assert!(!output.exists());
    std::fs::write(&witness, &original).unwrap();
    let file = std::fs::File::open(&witness).unwrap();
    session.set_original_recording(file).unwrap();
    #[cfg(unix)]
    std::fs::remove_file(&witness).unwrap();
    session.save_new(&output).unwrap();
    assert_eq!(std::fs::read(&output).unwrap(), original);
    assert!(session.save_new(&output).is_err());
    assert!(session.append_live_evidenced(frames).is_err());
    let reopened = Capture::open(&output).unwrap();
    for i in 0..reopened.packets.len() {
        assert_eq!(reopened.attribution(i), reference.attribution(i));
        assert_eq!(reopened.packet_direction(i), reference.packet_direction(i));
    }
    std::fs::remove_file(output).unwrap();
    let _ = std::fs::remove_file(witness);
}
#[test]
fn complete_recording_recovers_packets_dropped_by_display_queue() {
    use protocol_analyzer_core::{Capture, Knowledge, PktapStream, SourceMetadata, StopReason};
    let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/coursework_attribution.pcapng");
    let original = std::fs::read(&fixture).unwrap();
    let mut stream = PktapStream::new(std::io::Cursor::new(&original));
    let mut frames = Vec::new();
    while let Some(frame) = stream.next_frame().unwrap() {
        frames.push(frame);
    }
    assert!(frames.len() >= 2);
    let recorded_count = frames.len();
    frames.pop();
    let mut session = Session::new_live(SourceMetadata {
        backend: "test".into(),
        interface: None,
        clock: None,
    })
    .unwrap();
    session.append_live_evidenced(frames).unwrap();
    session.finish_live(
        StopReason::UserStopped,
        Knowledge::Unknown,
        Knowledge::Known(1),
        Knowledge::Unknown,
    );
    assert!(session.provenance().contains("queue dropped 1"));
    session
        .set_original_recording(std::fs::File::open(&fixture).unwrap())
        .unwrap();
    let path =
        std::env::temp_dir().join(format!("pa-queue-recovery-{}.pcapng", std::process::id()));
    let _ = std::fs::remove_file(&path);
    session.save_new(&path).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), original);
    let reopened = Capture::open(&path).unwrap();
    assert_eq!(session.packets.len(), recorded_count - 1);
    assert_eq!(reopened.packets.len(), recorded_count);
    std::fs::remove_file(path).unwrap();
}
#[test]
fn recording_attachment_rejects_unknown_or_failed_ingestion() {
    use protocol_analyzer_core::{Knowledge, Observation, SourceMetadata, StopReason};
    let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/coursework_attribution.pcapng");
    let create = || {
        Session::new_live(SourceMetadata {
            backend: "test".into(),
            interface: None,
            clock: None,
        })
        .unwrap()
    };
    let mut unknown = create();
    unknown.finish_live(
        StopReason::UserStopped,
        Knowledge::Unknown,
        Knowledge::Unknown,
        Knowledge::Unknown,
    );
    assert!(unknown
        .set_original_recording(std::fs::File::open(&fixture).unwrap())
        .is_err());
    let mut failed = create();
    failed.finish_live(
        StopReason::Failed("failed stream".into()),
        Knowledge::Unknown,
        Knowledge::Known(0),
        Knowledge::Unknown,
    );
    assert!(failed
        .set_original_recording(std::fs::File::open(&fixture).unwrap())
        .is_err());
    let mut rejected = create();
    assert!(rejected
        .append_live(vec![Observation {
            timestamp_ticks: Some(1),
            ticks_per_second: Some(1_000_000),
            timestamp_offset_seconds: Some(0),
            interface_id: 0,
            section: 0,
            linktype: 1,
            original_len: 1,
            data: vec![0; 2]
        }])
        .is_err());
    rejected.finish_live(
        StopReason::UserStopped,
        Knowledge::Unknown,
        Knowledge::Known(0),
        Knowledge::Unknown,
    );
    assert!(rejected
        .set_original_recording(std::fs::File::open(&fixture).unwrap())
        .is_err());
}
#[test]
fn spooled_lazy_fields_match_original_and_preserve_capture_file() {
    let root =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/demo_traffic.pcap");
    // Exercise the resident-to-spool transition independently of file import,
    // which already streams this fixture to a private spool.
    let mut session = from_capture(Capture::open(&root).unwrap());
    assert!(!session.has_spooled_raw());
    let field_contents = |fields: Vec<Field>| {
        fields
            .into_iter()
            .map(|f| (f.name, f.value, f.offset, f.len))
            .collect::<Vec<_>>()
    };
    let raw = session.raw(0).unwrap();
    let expected = field_contents(session.fields(0).unwrap());
    assert!(!expected.is_empty());
    session.spill_to_disk(&[]).unwrap();
    let dir = session.raw_store.as_ref().unwrap().directory.to_path_buf();
    assert_eq!(session.raw(0).unwrap(), raw);
    assert_eq!(field_contents(session.fields(0).unwrap()), expected);
    assert!(session.has_spooled_raw());
    let path = std::env::temp_dir().join(format!("pa-lazy-spool-{}.pcap", std::process::id()));
    let _ = std::fs::remove_file(&path);
    session.save_new(&path).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), std::fs::read(&root).unwrap());
    drop(session);
    assert!(!dir.exists());
    std::fs::remove_file(path).unwrap();
}
#[test]
#[ignore = "controlled synthetic memory assay"]
fn synthetic_live_memory_assay() {
    use protocol_analyzer_core::{Observation, SourceMetadata};
    let count = std::env::var("PA_RSS_COUNT")
        .unwrap_or_else(|_| "500000".into())
        .parse::<u64>()
        .unwrap();
    let frame_len = std::env::var("PA_RSS_SIZE")
        .unwrap_or_else(|_| "512".into())
        .parse::<usize>()
        .unwrap();
    assert!(frame_len >= 42);
    let mut frame = sample().raw(0).unwrap();
    frame.resize(frame_len, 0);
    let mut session = Session::new_live(SourceMetadata {
        backend: "synthetic memory assay".into(),
        interface: None,
        clock: None,
    })
    .unwrap();
    let started = std::time::Instant::now();
    for base in (0..count).step_by(4096) {
        session
            .append_live(
                (base..(base + 4096).min(count))
                    .map(|t| Observation {
                        timestamp_ticks: Some(t),
                        ticks_per_second: Some(1_000_000),
                        timestamp_offset_seconds: Some(0),
                        interface_id: 0,
                        section: 0,
                        linktype: 1,
                        original_len: frame_len as u32,
                        data: frame.clone(),
                    })
                    .collect(),
            )
            .unwrap();
    }
    assert_eq!(session.packets.len(), count as usize);
    assert_eq!(session.raw(0).unwrap(), frame);
    assert_eq!(session.raw(count as usize - 1).unwrap(), frame);
    assert!(session
        .fields(0)
        .unwrap()
        .iter()
        .any(|f| f.name == "IPv4 source"));
    eprintln!(
        "synthetic capture: frames={count}, bytes/frame={frame_len}, raw bytes={}, elapsed={:?}",
        count * frame_len as u64,
        started.elapsed()
    );
}
#[test]
fn protocol_curve_cache_reuses_results_and_tracks_relevant_append() {
    use protocol_analyzer_core::{Observation, SourceMetadata};
    let mut session = Session::new_live(SourceMetadata {
        backend: "test".into(),
        interface: None,
        clock: None,
    })
    .unwrap();
    let frame = sample().raw(0).unwrap();
    let obs = |t, section, data: Vec<u8>| Observation {
        timestamp_ticks: Some(t),
        ticks_per_second: Some(1_000_000),
        timestamp_offset_seconds: Some(0),
        interface_id: 0,
        section,
        linktype: 1,
        original_len: data.len() as u32,
        data,
    };
    session
        .append_live(vec![obs(1_000_000, 0, frame.clone())])
        .unwrap();
    let expected = session.protocol_bins(0, 0.0, 1.0, 20);
    let mut cache = ProtocolBinCache::default();
    assert_eq!(
        session.cached_protocol_bins(&mut cache, 0, 0.0, 1.0, 20, 0),
        &expected
    );
    session.cached_protocol_bins(&mut cache, 0, 0.0, 1.0, 20, 0);
    assert_eq!((cache.hits, cache.rebuilds), (1, 1));
    session
        .append_live(vec![obs(3_000_000, 0, frame.clone())])
        .unwrap();
    session.cached_protocol_bins(&mut cache, 0, 0.0, 1.0, 20, 0);
    assert_eq!((cache.hits, cache.rebuilds), (2, 1));
    session.append_live(vec![obs(1_500_000, 0, frame)]).unwrap();
    let expected = session.protocol_bins(0, 0.0, 1.0, 20);
    assert_eq!(
        session.cached_protocol_bins(&mut cache, 0, 0.0, 1.0, 20, 0),
        &expected
    );
    assert_eq!((cache.hits, cache.rebuilds), (2, 2));
    session.cached_protocol_bins(&mut cache, 0, 0.0, 1.0, 20, 1);
    assert_eq!(cache.rebuilds, 3);
    let other = sample();
    session.cached_protocol_bins(&mut cache, 0, 0.0, 1.0, 20, 1);
    other.cached_protocol_bins(&mut cache, 0, 0.0, 1.0, 20, 1);
    assert_eq!(cache.rebuilds, 4);
}
#[test]
fn scoped_range_nearest_and_density_cache_invalidate_only_on_relevant_changes() {
    use protocol_analyzer_core::{Observation, SourceMetadata};
    let mut session = Session::new_live(SourceMetadata {
        backend: "test".into(),
        interface: None,
        clock: None,
    })
    .unwrap();
    let frame = sample().raw(0).unwrap();
    let obs = |t, section, data: Vec<u8>| Observation {
        timestamp_ticks: Some(t),
        ticks_per_second: Some(1_000_000),
        timestamp_offset_seconds: Some(0),
        interface_id: 0,
        section,
        linktype: 1,
        original_len: data.len() as u32,
        data,
    };
    session
        .append_live(vec![
            obs(1_000_000, 0, frame.clone()),
            obs(2_000_000, 0, frame.clone()),
            obs(2_000_000, 0, frame.clone()),
        ])
        .unwrap();
    let rev = session.data_revision();
    let mut address = session
        .address_match_index(0, "192.0.2.0/24".parse().unwrap(), AddressDirection::Either)
        .unwrap();
    let range = session
        .track_range(0, TrackScope::Address(&address), 0.0, 2.0)
        .unwrap();
    assert_eq!(range.count(), 3);
    assert_eq!(range.ids().collect::<Vec<_>>(), vec![0, 1, 2]);
    assert_eq!(range.nearest(0.5, 1.0), Some(0));
    assert_eq!(range.nearest(1.0, 0.0), Some(1));
    assert_eq!(range.nearest(0.5, 0.1), None);
    assert_eq!(range.latest(2), vec![2, 1]);
    let unknown = session
        .track_range(0, TrackScope::Application(None), 0.0, 2.0)
        .unwrap();
    assert_eq!(unknown.count(), 3);
    let mut bins = TimeBinCache::default();
    assert_eq!(
        session.cached_time_bins(&mut bins, 0, 0.0, 2.0, 2, 0),
        &[1, 2]
    );
    session.cached_time_bins(&mut bins, 0, 0.0, 2.0, 2, 0);
    assert_eq!((bins.hits, bins.rebuilds), (1, 1));
    session
        .append_live(vec![
            obs(4_000_000, 0, frame.clone()),
            obs(1_500_000, 1, frame.clone()),
        ])
        .unwrap();
    assert!(!session
        .track_changed_since(rev, 0, TrackScope::Address(&address), 0.0, 2.0)
        .unwrap());
    session.cached_time_bins(&mut bins, 0, 0.0, 2.0, 2, 0);
    assert_eq!((bins.hits, bins.rebuilds), (2, 1));
    assert!(session
        .track_range(0, TrackScope::Address(&address), 0.0, 2.0)
        .is_err());
    session.update_address_match_index(&mut address).unwrap();
    session.append_live(vec![obs(1_500_000, 0, frame)]).unwrap();
    assert!(session
        .track_changed_since(rev, 0, TrackScope::Address(&address), 0.0, 2.0)
        .unwrap());
    assert_eq!(
        session.cached_time_bins(&mut bins, 0, 0.0, 2.0, 2, 0),
        &[2, 2]
    );
    assert_eq!(bins.rebuilds, 2);
    session.update_address_match_index(&mut address).unwrap();
    assert_eq!(
        session
            .track_range(0, TrackScope::Address(&address), 0.0, 2.0)
            .unwrap()
            .count(),
        4
    );
    session.cached_time_bins(&mut bins, 0, 0.0, 2.0, 2, 1);
    assert_eq!(bins.rebuilds, 3);
    let different = Session::new_live(SourceMetadata {
        backend: "other".into(),
        interface: None,
        clock: None,
    })
    .unwrap();
    assert!(different
        .track_changed_since(rev, 0, TrackScope::Overall, 0.0, 2.0)
        .unwrap());
    assert!(different
        .track_range(0, TrackScope::Address(&address), 0.0, 2.0)
        .is_err());
}
#[test]
fn pktap_inner_addresses_and_incremental_cidr_snapshot() {
    use protocol_analyzer_core::{Observation, SourceMetadata};
    let mut session = Session::new_live(SourceMetadata {
        backend: "test".into(),
        interface: None,
        clock: None,
    })
    .unwrap();
    let frame = sample().raw(0).unwrap();
    let mut v1 = vec![0u8; 108];
    v1[..4].copy_from_slice(&108u32.to_le_bytes());
    v1[4..8].copy_from_slice(&1u32.to_le_bytes());
    v1[8..12].copy_from_slice(&1u32.to_le_bytes());
    v1.extend_from_slice(&frame);
    let mut v2 = vec![0u8; 40];
    v2[0] = 40;
    v2[6..8].copy_from_slice(&1u16.to_le_bytes());
    v2[36..40].copy_from_slice(&0x0008_0000u32.to_le_bytes());
    v2.extend_from_slice(&frame);
    let obs = |t, data: Vec<u8>| Observation {
        timestamp_ticks: Some(t),
        ticks_per_second: Some(1_000_000),
        timestamp_offset_seconds: Some(0),
        interface_id: 0,
        section: 0,
        linktype: protocol_analyzer_core::pktap::DLT_PKTAP,
        original_len: data.len() as u32,
        data,
    };
    session
        .append_live(vec![obs(2_000_000, v1.clone())])
        .unwrap();
    let fields_before = session
        .fields(0)
        .unwrap()
        .into_iter()
        .map(|f| (f.name, f.value, f.offset, f.len))
        .collect::<Vec<_>>();
    session.spill_to_disk(&[]).unwrap();
    assert_eq!(
        session
            .fields(0)
            .unwrap()
            .into_iter()
            .map(|f| (f.name, f.value, f.offset, f.len))
            .collect::<Vec<_>>(),
        fields_before
    );
    let mut matched = session
        .address_match_index(0, "192.0.2.0/24".parse().unwrap(), AddressDirection::Either)
        .unwrap();
    assert_eq!(matched.total(), 1);
    assert_eq!(session.packet_endpoints(0).0, "192.0.2.1:5000");
    assert_eq!(
        session.address_total(
            0,
            &"02:00:00:00:00:01".parse().unwrap(),
            AddressDirection::Source
        ),
        1
    );
    let mut invalid = v1.clone();
    invalid[..4].copy_from_slice(&1000u32.to_le_bytes());
    session
        .append_live(vec![obs(1_000_000, v2), obs(3_000_000, invalid)])
        .unwrap();
    session.update_address_match_index(&mut matched).unwrap();
    assert_eq!(matched.indexed_packets, 3);
    assert_eq!(matched.total(), 2);
    assert_eq!(matched.indices(-2.0, 2.0).collect::<Vec<_>>(), vec![1, 0]);
    assert_eq!(session.packet_endpoints(2).0, "未知");
    let rebuilt = session
        .address_match_index(0, "192.0.2.0/24".parse().unwrap(), AddressDirection::Either)
        .unwrap();
    assert_eq!(
        rebuilt.indices(-2.0, 2.0).collect::<Vec<_>>(),
        matched.indices(-2.0, 2.0).collect::<Vec<_>>()
    );
    let another = Session::new_live(SourceMetadata {
        backend: "different".into(),
        interface: None,
        clock: None,
    })
    .unwrap();
    assert!(another.update_address_match_index(&mut matched).is_err());
}
#[test]
#[ignore = "500k synthetic Ethernet/IP address index benchmark"]
fn synthetic_500k_address_index() {
    use protocol_analyzer_core::{Observation, SourceMetadata};
    let mut session = Session::new_live(SourceMetadata {
        backend: "synthetic address benchmark".into(),
        interface: None,
        clock: None,
    })
    .unwrap();
    let frame = sample().raw(0).unwrap();
    let start = std::time::Instant::now();
    for base in (0..500_000u64).step_by(4096) {
        session
            .append_live(
                (base..(base + 4096).min(500_000))
                    .map(|t| Observation {
                        timestamp_ticks: Some(t),
                        ticks_per_second: Some(1_000_000),
                        timestamp_offset_seconds: Some(0),
                        interface_id: 0,
                        section: 0,
                        linktype: 1,
                        original_len: frame.len() as u32,
                        data: frame.clone(),
                    })
                    .collect(),
            )
            .unwrap();
    }
    let ingest = start.elapsed();
    let full_scan = std::time::Instant::now();
    for _ in 0..20 {
        assert_eq!(
            session
                .packets
                .iter()
                .filter(|p| p.section == 0 && p.time.is_finite() && p.time >= 0.0 && p.time < 0.5)
                .count(),
            500_000
        );
    }
    let full_scan_time = full_scan.elapsed();
    let mut cache = TimeBinCache::default();
    let cached = std::time::Instant::now();
    for _ in 0..1000 {
        assert_eq!(
            session
                .cached_time_bins(&mut cache, 0, 0.0, 0.5, 500, 0)
                .iter()
                .sum::<usize>(),
            500_000
        );
    }
    let cached_time = cached.elapsed();
    assert_eq!((cache.hits, cache.rebuilds), (999, 1));
    let mut protocol_cache = ProtocolBinCache::default();
    let protocol_started = std::time::Instant::now();
    for _ in 0..1000 {
        assert_eq!(
            session
                .cached_protocol_bins(&mut protocol_cache, 0, 0.0, 0.5, 500, 0)
                .values()
                .flat_map(|counts| counts.iter())
                .sum::<usize>(),
            500_000
        );
    }
    eprintln!(
        "500k: 1000 cached protocol curves={:?}",
        protocol_started.elapsed()
    );
    assert_eq!((protocol_cache.hits, protocol_cache.rebuilds), (999, 1));
    let scoped = std::time::Instant::now();
    for _ in 0..1000 {
        let r = session
            .track_range(0, TrackScope::Overall, 0.0, 0.5)
            .unwrap();
        assert_eq!(r.count(), 500_000);
        assert!(r.nearest(0.25, 0.001).is_some());
    }
    eprintln!(
        "500k: 20 full scans={full_scan_time:?}; 1000 cached bins={cached_time:?}; 1000 scoped counts/nearest={:?}",
        scoped.elapsed()
    );
    let ip: Address = "192.0.2.1".parse().unwrap();
    assert_eq!(
        session.address_total(0, &ip, AddressDirection::Source),
        500_000
    );
    let query = std::time::Instant::now();
    for _ in 0..1000 {
        assert_eq!(
            session
                .address_bins(0, &ip, AddressDirection::Either, 0.0, 0.5, 500)
                .iter()
                .sum::<usize>(),
            500_000
        );
    }
    let build_started = std::time::Instant::now();
    let mut cidr = session
        .address_match_index(0, "192.0.2.0/24".parse().unwrap(), AddressDirection::Either)
        .unwrap();
    let build = build_started.elapsed();
    assert_eq!(cidr.total(), 500_000);
    let selected = std::time::Instant::now();
    for _ in 0..1000 {
        assert_eq!(cidr.latest(0.0, 0.5, 100).len(), 100);
    }
    eprintln!(
        "500k CIDR: snapshot build={build:?}; 1000 latest-100 selections={:?}",
        selected.elapsed()
    );
    session
        .append_live(
            (500_000..504_096u64)
                .map(|t| Observation {
                    timestamp_ticks: Some(t),
                    ticks_per_second: Some(1_000_000),
                    timestamp_offset_seconds: Some(0),
                    interface_id: 0,
                    section: 0,
                    linktype: 1,
                    original_len: frame.len() as u32,
                    data: frame.clone(),
                })
                .collect(),
        )
        .unwrap();
    let after_append = std::time::Instant::now();
    session.cached_time_bins(&mut cache, 0, 0.0, 0.5, 500, 0);
    assert_eq!((cache.hits, cache.rebuilds), (1000, 1));
    session.cached_protocol_bins(&mut protocol_cache, 0, 0.0, 0.5, 500, 0);
    assert_eq!((protocol_cache.hits, protocol_cache.rebuilds), (1000, 1));
    eprintln!(
        "500k: ignore 4096 newly appended frames outside viewport={:?}",
        after_append.elapsed()
    );
    let update_start = std::time::Instant::now();
    session.update_address_match_index(&mut cidr).unwrap();
    eprintln!(
        "500k CIDR: incremental update of 4096 frames={:?}",
        update_start.elapsed()
    );
    assert_eq!(cidr.total(), 504_096);
    eprintln!(
        "500k synthetic Ethernet/IP: ingest={ingest:?}; 1000 x 500 address bins={:?}",
        query.elapsed()
    );
}
#[test]
fn address_comparison_outer_headers_arp_truncation_and_late_append() {
    use protocol_analyzer_core::{Observation, SourceMetadata};
    use std::str::FromStr;
    let mut session = Session::new_live(SourceMetadata {
        backend: "address test".into(),
        interface: None,
        clock: None,
    })
    .unwrap();
    let obs = |tick: Option<u64>, linktype, data: Vec<u8>| Observation {
        timestamp_ticks: tick,
        ticks_per_second: tick.map(|_| 1_000_000),
        timestamp_offset_seconds: tick.map(|_| 0),
        interface_id: 0,
        section: 0,
        linktype,
        original_len: data.len() as u32,
        data,
    };
    let mac = [1, 2, 3, 4, 5, 6];
    let mut ipv4 = vec![0u8; 14 + 20 + 8 + 20];
    ipv4[..6].copy_from_slice(&mac);
    ipv4[6..12].copy_from_slice(&mac);
    ipv4[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    ipv4[14] = 0x45;
    ipv4[16..18].copy_from_slice(&48u16.to_be_bytes());
    ipv4[23] = 1;
    ipv4[26..30].copy_from_slice(&[192, 0, 2, 1]);
    ipv4[30..34].copy_from_slice(&[192, 0, 2, 2]);
    // ICMP contains a different inner IPv4 header: it is not a packet endpoint.
    ipv4[42] = 0x45;
    ipv4[44..46].copy_from_slice(&20u16.to_be_bytes());
    ipv4[54..58].copy_from_slice(&[203, 0, 113, 9]);
    let mut arp = vec![0u8; 42];
    arp[..6].copy_from_slice(&[7, 7, 7, 7, 7, 7]);
    arp[6..12].copy_from_slice(&mac);
    arp[12..14].copy_from_slice(&0x0806u16.to_be_bytes());
    arp[14..16].copy_from_slice(&1u16.to_be_bytes());
    arp[16..18].copy_from_slice(&0x0800u16.to_be_bytes());
    arp[18] = 6;
    arp[19] = 4;
    arp[20..22].copy_from_slice(&1u16.to_be_bytes());
    arp[22..28].copy_from_slice(&mac);
    arp[28..32].copy_from_slice(&[192, 0, 2, 1]);
    arp[32..38].copy_from_slice(&[8, 8, 8, 8, 8, 8]);
    arp[38..42].copy_from_slice(&[192, 0, 2, 3]);
    let mut ipv6 = vec![0u8; 40];
    ipv6[0] = 0x60;
    ipv6[6] = 59;
    ipv6[8..24].copy_from_slice(&std::net::Ipv6Addr::LOCALHOST.octets());
    ipv6[24..40].copy_from_slice(&std::net::Ipv6Addr::LOCALHOST.octets());
    session
        .append_live(vec![
            obs(Some(2_000_000), 1, ipv4.clone()),
            obs(Some(3_000_000), 1, arp.clone()),
            obs(None, 101, ipv6),
        ])
        .unwrap();
    let reopened_style = from_capture(
        Capture::from_observations(
            vec![
                obs(Some(2_000_000), 1, ipv4.clone()),
                obs(None, 1, arp.clone()),
            ],
            SourceMetadata {
                backend: "file decode test".into(),
                interface: None,
                clock: None,
            },
            protocol_analyzer_core::StopReason::Completed,
            protocol_analyzer_core::Knowledge::Unknown,
            protocol_analyzer_core::Knowledge::Unknown,
        )
        .unwrap(),
    );
    let source = Address::from_str("192.0.2.1").unwrap();
    let target = Address::from_str("192.0.2.3").unwrap();
    let same_mac = Address::from_str("01:02:03:04:05:06").unwrap();
    assert_eq!(
        session.address_total(0, &source, AddressDirection::Source),
        2
    );
    assert_eq!(
        reopened_style.address_total(0, &source, AddressDirection::Source),
        2
    );
    assert_eq!(
        session.address_total(0, &target, AddressDirection::Destination),
        1
    );
    assert_eq!(
        session.address_total(0, &same_mac, AddressDirection::Either),
        2
    );
    assert_eq!(
        session.address_total(
            0,
            &Address::from_str("::1").unwrap(),
            AddressDirection::Either
        ),
        1
    );
    assert_eq!(
        session.address_total(
            0,
            &Address::from_str("203.0.113.9").unwrap(),
            AddressDirection::Either
        ),
        0
    );
    assert_eq!(
        session.address_bins(0, &source, AddressDirection::Source, 0.0, 2.0, 2),
        vec![1, 1]
    );
    assert_eq!(
        session.address_count(0, &source, AddressDirection::Either, 0.0, 1.0),
        1
    );
    assert_eq!(
        session
            .address_indices(0, &same_mac, AddressDirection::Either, 0.0, 2.0)
            .collect::<Vec<_>>(),
        vec![0, 1]
    );
    // Transport bytes are truncated but the complete outer IP header is available.
    ipv4.truncate(34);
    session
        .append_live(vec![obs(Some(1_000_000), 1, ipv4)])
        .unwrap();
    assert_eq!(
        session.address_total(0, &source, AddressDirection::Either),
        3
    );
    assert_eq!(
        session.address_bins(0, &source, AddressDirection::Source, -1.0, 2.0, 3),
        vec![1, 1, 1]
    );
    assert_eq!(
        session.address_total(1, &source, AddressDirection::Either),
        0
    );
    let mut other_section = obs(Some(2_000_000), 1, arp.clone());
    other_section.section = 1;
    session
        .append_live(vec![
            obs(Some(2_000_000), 1, arp.clone()),
            other_section,
            obs(None, 1, arp),
        ])
        .unwrap();
    assert_eq!(
        session
            .address_indices(0, &source, AddressDirection::Either, -1.0, 2.0)
            .collect::<Vec<_>>(),
        vec![3, 0, 4, 1]
    );
    assert_eq!(
        session
            .address_indices(1, &source, AddressDirection::Either, -1.0, 2.0)
            .collect::<Vec<_>>(),
        vec![5]
    );
    assert!(Address::from_str("01:02:03:04:05").is_err());
    assert!(Address::from_str("192.0.2.999").is_err());
    let query = session
        .address_match_index(
            0,
            "192.0.2.255/24".parse().unwrap(),
            AddressDirection::Either,
        )
        .unwrap();
    assert_eq!(query.total(), 5); // Both ends in subnet still count one frame.
    assert_eq!(
        query.indices(-2.0, 2.0).collect::<Vec<_>>(),
        vec![3, 0, 4, 1]
    );
    assert_eq!(query.latest(-2.0, 2.0, 2), vec![1, 4]);
    assert_eq!(query.untimed_indices(), &[6]);
    let ipv6_query = session
        .address_match_index(0, "::/0".parse().unwrap(), AddressDirection::Either)
        .unwrap();
    assert_eq!(ipv6_query.total(), 1);
    assert_eq!(ipv6_query.untimed_indices(), &[2]);
    let all_v4 = session
        .address_match_index(0, "0.0.0.0/0".parse().unwrap(), AddressDirection::Either)
        .unwrap();
    assert_eq!(all_v4.total(), 5);
    let only_host = session
        .address_match_index(
            0,
            "192.0.2.3/32".parse().unwrap(),
            AddressDirection::Destination,
        )
        .unwrap();
    assert_eq!(only_host.total(), 3);
    assert!("192.0.2.1/33".parse::<AddressMatcher>().is_err());
    assert!("::1/129".parse::<AddressMatcher>().is_err());
    assert!("01:02:03:04:05:06/24".parse::<AddressMatcher>().is_err());
    assert_eq!(session.replay_next(0, None), Some((-1.0, 3)));
    assert_eq!(session.replay_next(0, Some((0.0, 0))), Some((0.0, 4)));
    assert_eq!(session.replay_previous(0, None), Some((1.0, 1)));
    assert_eq!(session.recent_indices(0, -2.0, 2.0, 2), vec![1, 4]);
    assert_eq!(session.untimed_indices(0), &[2, 6]);
}
#[test]
fn replay_index_steps_within_scope_in_time_and_arrival_order() {
    use super::session_worker::PageScope;
    use protocol_analyzer_core::{
        pktap::ProcessIdentity, Observation, ObservedFrame, SourceMetadata,
    };

    let mut session = Session::new_live(SourceMetadata {
        backend: "synthetic replay index".into(),
        interface: None,
        clock: None,
    })
    .unwrap();
    let udp = sample().raw(0).unwrap();
    let mut echo = udp.clone();
    echo[23] = 1;
    echo[34..42].copy_from_slice(&[8, 0, 0, 0, 0, 1, 0, 1]);
    let process = ProcessIdentity {
        pid: Some(101),
        name: Some("sender".into()),
    };
    let frame =
        |timestamp_ticks: Option<u64>, section, data: &[u8], attributed: bool| ObservedFrame {
            observation: Observation {
                timestamp_ticks,
                ticks_per_second: timestamp_ticks.map(|_| 1),
                timestamp_offset_seconds: Some(0),
                interface_id: 0,
                section,
                linktype: 1,
                original_len: data.len() as u32,
                data: data.to_vec(),
            },
            attribution: attributed.then(|| ProcessAttribution {
                process: Some(process.clone()),
                effective_process: Some(process.clone()),
            }),
            direction: None,
        };
    session
        .append_live_evidenced(vec![
            frame(Some(10), 0, &udp, true),
            frame(Some(11), 0, &echo, true),
            frame(None, 0, &udp, false),
            frame(Some(10), 1, &udp, true),
        ])
        .unwrap();
    let prior = session
        .replay_range(0, &PageScope::Overall, None, -1.0, 1.0_f64.next_up())
        .step(1.0, None, true, |_| true);
    assert_eq!(prior, Some((1.0, 1)));
    session
        .append_live_evidenced(vec![
            frame(Some(9), 0, &udp, true),
            frame(Some(11), 0, &udp, true),
            frame(Some(11), 0, &udp, false),
            frame(Some(10), 0, &udp, false),
        ])
        .unwrap();

    let overall = PageScope::Overall;
    let full = session.replay_range(0, &overall, None, -1.0, 1.0_f64.next_up());
    assert_eq!(full.ids().collect::<Vec<_>>(), [4, 0, 7, 1, 5, 6]);
    assert_eq!(session.untimed_indices(0), [2]);
    assert_eq!(full.step(1.0, prior, true, |_| true), Some((1.0, 5)));
    assert_eq!(full.step(1.0, prior, false, |_| true), Some((0.0, 7)));
    assert_eq!(full.step(1.0, None, false, |_| true), Some((1.0, 6)));
    assert_eq!(full.step(-1.0, None, false, |_| true), Some((-1.0, 4)));
    assert_eq!(full.step(-1.0, Some((-1.0, 4)), false, |_| true), None);
    assert_eq!(full.step(1.0, Some((1.0, 6)), true, |_| true), None);
    assert_eq!(full.through(1.0, prior).count(), 4);
    assert_eq!(full.through(0.0, None).latest(2), [7, 0]);
    assert_eq!(
        session
            .replay_range(0, &overall, None, 0.0, 1.0)
            .ids()
            .collect::<Vec<_>>(),
        [0, 7]
    );
    assert_eq!(session.replay_range(0, &overall, None, 1.0, 1.0).count(), 0);
    assert_eq!(
        session
            .replay_range(1, &overall, None, 0.0, 1.0)
            .ids()
            .collect::<Vec<_>>(),
        [3]
    );

    let udp_filter = |id: usize| session.packets[id].protocol == "UDP";
    let address = "192.0.2.1".parse().unwrap();
    let options = [
        (overall, vec![4, 0, 7, 5, 6]),
        (PageScope::Application(None), vec![7, 6]),
        (
            PageScope::Application(Some(AppKey {
                effective: false,
                pid: process.pid,
                name: process.name.clone(),
            })),
            vec![4, 0, 5],
        ),
        (
            PageScope::Application(Some(AppKey {
                effective: true,
                pid: process.pid,
                name: process.name,
            })),
            vec![4, 0, 5],
        ),
        (
            PageScope::Address(address, AddressDirection::Source),
            vec![4, 0, 7, 5, 6],
        ),
        (
            PageScope::Address("192.0.2.1".parse().unwrap(), AddressDirection::Destination),
            Vec::new(),
        ),
        (PageScope::Protocol("UDP".into()), vec![4, 0, 7, 5, 6]),
    ];
    for (scope, expected) in options {
        let range = session.replay_range(0, &scope, Some("UDP"), -1.0, 1.0_f64.next_up());
        for (forward, ids) in [
            (true, expected.clone()),
            (false, expected.into_iter().rev().collect()),
        ] {
            let playhead = if forward { -1.0 } else { 1.0 };
            let mut cursor = None;
            for id in ids {
                cursor = range.step(playhead, cursor, forward, udp_filter);
                assert_eq!(cursor, Some((session.packets[id].time, id)));
            }
            assert_eq!(range.step(playhead, cursor, forward, udp_filter), None);
        }
    }
    let icmp = session.replay_range(0, &PageScope::Overall, Some("ICMP"), -1.0, 2.0);
    let echo_request = |id| session.packet_icmpv4_kind(id) == Some(Icmpv4Kind::EchoRequest);
    assert_eq!(icmp.step(0.0, None, true, echo_request), Some((1.0, 1)));
    assert_eq!(
        icmp.step(0.0, None, true, |id| {
            session.packet_icmpv4_kind(id) == Some(Icmpv4Kind::EchoReply)
        }),
        None
    );
}

#[test]
fn display_labels_share_and_survive_bounded_cache_eviction() {
    let mut labels = DisplayLabelCache::default();
    let first = labels.get(7, 101);
    assert!(Arc::ptr_eq(&first, &labels.get(7, 101)));
    assert_eq!((&*first.source, &*first.destination), ("if 7", "link 101"));
    for interface in 0..4097 {
        labels.get(interface, 1);
    }
    assert!(labels.values.len() <= 4096);
    assert_eq!((&*first.source, &*first.destination), ("if 7", "link 101"));
    let recreated = labels.get(7, 101);
    assert_eq!(
        (&*recreated.source, &*recreated.destination),
        ("if 7", "link 101")
    );
}

#[test]
fn replay_index_visits_only_local_candidates_and_matches_page_text() {
    let entries: Vec<_> = (0..4096).map(|id| (3.0, id)).collect();
    let range = TrackRange {
        entries: OrderedTimes::Pairs(&entries),
    };
    let mut visits = Vec::new();
    assert_eq!(
        range.step(3.0, Some((3.0, 2000)), false, |id| {
            visits.push(id);
            id == 1997
        }),
        Some((3.0, 1997))
    );
    assert_eq!(visits, [1999, 1998, 1997]);
    assert_eq!(range.step(3.0, None, true, |_| true), Some((3.0, 0)));
    assert_eq!(range.step(3.0, None, false, |_| true), Some((3.0, 4095)));

    let session = sample();
    let packet = &session.packets[0];
    let display = Arc::new(PacketDisplay {
        protocol: packet.protocol.clone(),
        labels: Arc::clone(&packet.display.labels),
        info: "ÉCHO 结尾".into(),
        endpoints: packet.endpoints.clone(),
        ports: packet.ports,
    });
    let unicode = Packet {
        time: packet.time,
        section: packet.section,
        original_len: 0,
        display,
    };
    let mut scratch = String::new();
    for packet in [packet, &unicode, packet] {
        let expected = format!(
            "{} {} {} {}",
            packet.protocol, packet.source, packet.destination, packet.info
        )
        .to_lowercase();
        for query in ["", "udp if 0", "if 0 link 1", "1 écho", "结尾", "missing"] {
            assert_eq!(
                packet.matches_text(query, &mut scratch),
                expected.contains(query),
                "{query:?}"
            );
        }
    }
}

#[test]
fn spool_io_failure_and_capacity_leave_prior_packets_intact() {
    use protocol_analyzer_core::{Observation, SourceMetadata};
    let mut session = Session::new_live(SourceMetadata {
        backend: "test".into(),
        interface: None,
        clock: None,
    })
    .unwrap();
    let packet = |t, data: Vec<u8>| Observation {
        timestamp_ticks: Some(t),
        ticks_per_second: Some(1_000_000),
        timestamp_offset_seconds: Some(0),
        interface_id: 0,
        section: 0,
        linktype: 101,
        original_len: data.len() as u32,
        data,
    };
    session.append_live(vec![packet(0, vec![1, 2, 3])]).unwrap();
    let mut store = RawStore::new().unwrap();
    store
        .append_resident(
            session
                .resident_frames
                .iter()
                .map(|frame| frame.data.as_slice()),
        )
        .unwrap();
    session.resident_frames = Vec::new();
    let path = store.directory.join("frames");
    *store.file.get_mut().unwrap() = std::fs::File::open(&path).unwrap();
    session.raw_store = Some(store);
    session.raw_memory_bytes = 0;
    let error = session
        .append_live(vec![packet(1, vec![4, 5])])
        .unwrap_err();
    assert!(error.contains("Cannot write private frame store"));
    assert_eq!(session.packets.len(), 1);
    assert_eq!(session.raw(0).unwrap(), vec![1, 2, 3]);
    assert_eq!(session.raw_capacity().0, 3);
    let store = session.raw_store.as_mut().unwrap();
    *store.file.get_mut().unwrap() = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    store.size = RAW_STORAGE_LIMIT;
    let error = session
        .append_live(vec![packet(1, vec![4, 5])])
        .unwrap_err();
    assert_eq!(
        error,
        "采集帧数据达到 4 GiB 上限；当前批次未写入，既有数据已保留。"
    );
    assert_eq!(session.packets.len(), 1);
    assert_eq!(session.raw(0).unwrap(), vec![1, 2, 3]);
    session.raw_store.as_mut().unwrap().size = 3;
    assert_eq!(
        session.append_live(vec![packet(1, vec![4, 5])]).unwrap(),
        1..2
    );
    assert_eq!(session.raw(1).unwrap(), vec![4, 5]);
}

#[test]
fn private_locators_are_published_with_the_raw_batch_and_recover_the_stopped_prefix() {
    use protocol_analyzer_core::{Knowledge, Observation, SourceMetadata, StopReason};
    let mut session = Session::new_live_indexed(SourceMetadata {
        backend: "private locator test".into(),
        interface: None,
        clock: None,
    })
    .unwrap();
    let observation = |ticks, data: Vec<u8>| Observation {
        timestamp_ticks: ticks,
        ticks_per_second: Some(1_000_000),
        timestamp_offset_seconds: Some(-5),
        interface_id: 3,
        section: 2,
        linktype: 147,
        original_len: data.len() as u32 + 7,
        data,
    };
    session
        .append_live(vec![observation(Some(0), vec![])])
        .unwrap();
    assert_eq!(
        session
            .raw_store
            .as_ref()
            .unwrap()
            .index
            .as_ref()
            .unwrap()
            .len(),
        1
    );
    let data = vec![0xa5; RAW_MEMORY_LIMIT + 1];
    assert_eq!(
        session
            .append_live(vec![
                observation(Some(u64::MAX), data.clone()),
                observation(None, vec![4, 5]),
            ])
            .unwrap(),
        1..3
    );
    assert_eq!(session.captured_len(0), Some(0));
    assert_eq!(session.raw(1).unwrap(), data);
    assert_eq!(session.raw(2).unwrap(), vec![4, 5]);
    assert_eq!(session.captured_len(3), None);
    assert_eq!(
        session.indexed_checkpoint_status(),
        IndexedCheckpointStatus::Capturing
    );
    session.finish_live(
        StopReason::UserStopped,
        Knowledge::Known(1),
        Knowledge::Known(0),
        Knowledge::Unknown,
    );
    wait_for_indexed_checkpoint(&session);
    let spool = session.raw_store.as_ref().unwrap();
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(spool.directory.join("frame-index"))
        .unwrap();
    let (index, recovery) = RecordingIndex::recover(file, spool.size).unwrap();
    assert_eq!(recovery.retained_records, 3);
    assert_eq!(recovery.discarded_bytes, 0);
    assert_eq!(
        index.get(1).unwrap(),
        Some(FrameLocator {
            raw_offset: 0,
            captured_len: data.len() as u32,
            original_len: data.len() as u32 + 7,
            section: 2,
            interface: 3,
            linktype: 147,
            ticks: Some(u64::MAX),
            frequency: Some(1_000_000),
            timestamp_offset_seconds: Some(-5),
        })
    );
    let untimed = index.get(2).unwrap().unwrap();
    assert_eq!(untimed.raw_offset, data.len() as u64);
    assert_eq!(untimed.ticks, None);
    assert_eq!(index.get(0).unwrap().unwrap().captured_len, 0);
    assert!(index.get(3).unwrap().is_none());
}

fn wait_for_indexed_checkpoint(session: &Session) {
    use std::time::{Duration, Instant};
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match session.indexed_checkpoint_status() {
            IndexedCheckpointStatus::Ready => return,
            IndexedCheckpointStatus::Pending if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(1));
            }
            status => panic!("expected completed index checkpoint, got {status:?}"),
        }
    }
}

#[test]
fn disk_pages_keep_exact_section_time_boundaries_and_observed_arrival_ids() {
    let mut session = checkpoint_test_session();
    let frames: Vec<_> = (0..193)
        .map(|id| protocol_analyzer_core::Observation {
            timestamp_ticks: (id % 7 != 0).then_some((id % 3) as u64),
            ticks_per_second: Some(1_000_000_000),
            timestamp_offset_seconds: Some(-5),
            interface_id: 3,
            section: (id % 2) as u32,
            linktype: 147,
            original_len: 300,
            data: vec![id as u8; 300],
        })
        .collect();
    let expected: Vec<_> = frames
        .iter()
        .enumerate()
        .filter_map(|(id, frame)| {
            (frame.section == 1
                && frame
                    .timestamp_ticks
                    .is_some_and(|time| time >= 1 && time < 2))
            .then_some(id)
        })
        .collect();
    session.append_live(frames).unwrap();
    let first = Instant::now();
    session.service_indexed_checkpoint(first);
    session.service_indexed_checkpoint(first + Duration::from_secs(3));
    wait_for_periodic_prefix(&session, 193);
    let indexed = IndexedRecording::open_recovered(session.indexed_cache_path().unwrap()).unwrap();
    let page = indexed.page(64, None, || false).unwrap();
    assert_eq!(page.total, 193);
    assert_eq!(page.rows.len(), INDEX_PAGE_ROWS);
    assert_eq!(page.rows.first().unwrap().id, 64);
    assert_eq!(page.rows.last().unwrap().id, 127);
    let range = IndexedTimeRange {
        section: 1,
        start_ns: -4_999_999_999,
        end_ns: -4_999_999_998,
    };
    let matched = indexed.page(2, Some(range), || false).unwrap();
    assert_eq!(matched.total, expected.len());
    assert_eq!(
        matched.rows.iter().map(|row| row.id).collect::<Vec<_>>(),
        expected[2..]
    );
    assert!(matched
        .rows
        .iter()
        .all(|row| row.section == 1 && row.timestamp_ns == Some(range.start_ns)));
    let id = matched.rows[0].id;
    assert_eq!(
        indexed.read_frame_preview(id, 256).unwrap().bytes,
        [id as u8; 256]
    );
    let polls = std::cell::Cell::new(0);
    assert!(indexed
        .page(0, Some(range), || {
            polls.set(polls.get() + 1);
            polls.get() >= 3
        })
        .is_err());
    assert_eq!(polls.get(), 3);
}

fn checkpoint_test_session() -> Session {
    Session::new_live_indexed(protocol_analyzer_core::SourceMetadata {
        backend: "synthetic periodic checkpoint".into(),
        interface: None,
        clock: None,
    })
    .unwrap()
}

fn checkpoint_test_frames(first: u8, last: u8) -> Vec<protocol_analyzer_core::Observation> {
    (first..=last)
        .map(|marker| protocol_analyzer_core::Observation {
            timestamp_ticks: Some(u64::from(marker) * 3),
            ticks_per_second: Some(1_000_000),
            timestamp_offset_seconds: Some(-5),
            interface_id: 3,
            section: 2,
            linktype: 147,
            original_len: 3,
            data: vec![marker, marker + 1],
        })
        .collect()
}

fn wait_for_periodic_prefix(session: &Session, count: usize) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while session.indexed_durable_frames() < count {
        assert_eq!(
            session.indexed_checkpoint_status(),
            IndexedCheckpointStatus::Capturing
        );
        assert!(
            Instant::now() < deadline,
            "periodic checkpoint did not publish"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(session.indexed_durable_frames(), count);
}

#[test]
fn v30_indexed_live_session_checkpoints_reopens_seeks_and_exports_same_raw_frames() {
    use protocol_analyzer_core::{Knowledge, PktapStream, SourceMetadata, StopReason};
    use std::{fs, io::Cursor};

    // Keep this acceptance tied to the repository's small attribution PCAPNG
    // fixture, while assigning deterministic live arrival timestamps below.
    let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/coursework_attribution.pcapng");
    let fixture_bytes = fs::read(&fixture).unwrap();
    let mut stream = PktapStream::new(Cursor::new(fixture_bytes));
    let mut observations = Vec::new();
    while let Some(frame) = stream.next_frame().unwrap() {
        observations.push(frame.observation);
    }
    assert_eq!(observations.len(), 7);
    let arrival_ticks = [4, 2, 2, 8, 5, 2, 4];
    for (observation, ticks) in observations.iter_mut().zip(arrival_ticks) {
        observation.timestamp_ticks = Some(ticks);
        observation.ticks_per_second = Some(1_000_000_000);
        observation.timestamp_offset_seconds = Some(0);
    }
    let expected_raw: Vec<_> = observations
        .iter()
        .map(|frame| frame.data.clone())
        .collect();
    let section = observations[0].section;

    let mut session = Session::new_live_indexed(SourceMetadata {
        backend: "v30 synthetic indexed acceptance".into(),
        interface: None,
        clock: None,
    })
    .unwrap();
    assert_eq!(
        session.append_live(observations[..4].to_vec()).unwrap(),
        0..4
    );
    let first_dirty = Instant::now();
    session.service_indexed_checkpoint(first_dirty);
    session.service_indexed_checkpoint(first_dirty + INDEX_DIRTY_LIMIT);
    wait_for_periodic_prefix(&session, 4);

    // These later arrivals contain older timestamps and a tie; stable row IDs
    // remain arrival order while range lookup orders by timestamp as needed.
    assert_eq!(
        session.append_live(observations[4..].to_vec()).unwrap(),
        4..7
    );
    // Keep synthetic service times monotonic across the test's real worker wait.
    let second_dirty = first_dirty + INDEX_DIRTY_LIMIT * 2;
    session.service_indexed_checkpoint(second_dirty);
    session.service_indexed_checkpoint(second_dirty + INDEX_DIRTY_LIMIT);
    wait_for_periodic_prefix(&session, 7);

    session.finish_live(
        StopReason::UserStopped,
        Knowledge::Unknown,
        Knowledge::Known(0),
        Knowledge::Unknown,
    );
    wait_for_indexed_checkpoint(&session);

    let workspace = RawStore::new().unwrap();
    let snapshot_dir = workspace.directory.join("v30-session.paindex");
    session.save_indexed_snapshot_new(&snapshot_dir).unwrap();
    let expected_ids = vec![0, 1, 2, 5, 6];
    let saved_index = IndexedRecording::open(&snapshot_dir).unwrap();
    let capture_path = saved_index.capture_path().unwrap().to_owned();
    drop(saved_index);
    let saved_session = open(&capture_path).unwrap();
    let export_plan = saved_session
        .selection_export_source(expected_ids.clone())
        .unwrap();
    let subset_path = workspace.directory.join("selected.pcapng");
    export_plan.write_new(&subset_path).unwrap();
    drop(saved_session);
    drop(session);

    let indexed = IndexedRecording::open(&snapshot_dir).unwrap();
    assert_eq!(indexed.len(), 7);
    assert_eq!(
        indexed.saved_capture(),
        Some(SavedCapture::DeliveredSession)
    );
    let before_query: Vec<_> = fs::read_dir(&snapshot_dir)
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            (entry.file_name(), entry.metadata().unwrap().len())
        })
        .collect();
    let range = IndexedTimeRange {
        section,
        start_ns: 2,
        end_ns: 5,
    };
    let page = indexed.page(0, Some(range), || false).unwrap();
    assert_eq!(page.total, expected_ids.len());
    assert_eq!(
        page.rows.iter().map(|row| row.id).collect::<Vec<_>>(),
        expected_ids
    );
    for row in &page.rows {
        let frame = indexed.read_frame(row.id).unwrap();
        assert_eq!(frame.bytes, expected_raw[row.id]);
    }
    drop(indexed);
    let full_capture = protocol_analyzer_core::Capture::open(&capture_path).unwrap();
    assert_eq!(full_capture.packets.len(), expected_raw.len());
    for (packet, expected) in full_capture.packets.iter().zip(&expected_raw) {
        assert_eq!(&packet.data, expected);
    }
    let subset = open(&subset_path).unwrap();
    assert_eq!(subset.packets.len(), expected_ids.len());
    for (position, id) in expected_ids.iter().enumerate() {
        assert_eq!(subset.raw(position).unwrap(), expected_raw[*id]);
    }
    let after_query: Vec<_> = fs::read_dir(&snapshot_dir)
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            (entry.file_name(), entry.metadata().unwrap().len())
        })
        .collect();
    assert_eq!(
        before_query, after_query,
        "reopen/query must not rewrite snapshot"
    );
}

#[test]
fn v31_delivered_indexed_range_export_is_bounded_and_refuses_mismatch_or_unsupported_scope() {
    use protocol_analyzer_core::{Knowledge, PktapStream, SourceMetadata, StopReason};
    use std::{fs, io::Cursor};

    let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/coursework_attribution.pcapng");
    let fixture_bytes = fs::read(&fixture).unwrap();
    let mut stream = PktapStream::new(Cursor::new(fixture_bytes));
    let mut observations = Vec::new();
    while let Some(frame) = stream.next_frame().unwrap() {
        observations.push(frame.observation);
    }
    assert_eq!(observations.len(), 7);
    let ticks = [4, 2, 2, 8, 5, 2, 4];
    for (frame, time) in observations.iter_mut().zip(ticks) {
        frame.timestamp_ticks = Some(time);
        frame.ticks_per_second = Some(1_000_000_000);
        frame.timestamp_offset_seconds = Some(0);
    }
    let raw: Vec<_> = observations
        .iter()
        .map(|frame| frame.data.clone())
        .collect();
    let section = observations[0].section;
    let source = || SourceMetadata {
        backend: "v31 synthetic indexed range export".into(),
        interface: Some("fixture".into()),
        clock: None,
    };
    let workspace = RawStore::new().unwrap();

    let mut session = Session::new_live_indexed(source()).unwrap();
    session.append_live(observations.clone()).unwrap();
    session.finish_live(
        StopReason::UserStopped,
        Knowledge::Unknown,
        Knowledge::Known(0),
        Knowledge::Unknown,
    );
    wait_for_indexed_checkpoint(&session);
    let delivered_dir = workspace.directory.join("delivered.paindex");
    session.save_indexed_snapshot_new(&delivered_dir).unwrap();
    drop(session);

    let indexed = IndexedRecording::open(&delivered_dir).unwrap();
    let range = IndexedTimeRange {
        section,
        start_ns: 2,
        end_ns: 5,
    };
    let output = workspace.directory.join("range.pcapng");
    assert_eq!(indexed.export_time_range_new(&output, range).unwrap(), 5);
    let subset = Capture::open(&output).unwrap();
    let ids = [0usize, 1, 2, 5, 6];
    assert_eq!(subset.packets.len(), ids.len());
    for (position, id) in ids.iter().enumerate() {
        assert_eq!(subset.packets[position].data, raw[*id]);
        assert_eq!(
            subset.packets[position].timestamp_ns,
            Some(i128::from(ticks[*id]))
        );
    }

    let occupied = workspace.directory.join("existing.pcapng");
    fs::write(&occupied, b"keep existing bytes").unwrap();
    assert!(indexed.export_time_range_new(&occupied, range).is_err());
    assert_eq!(fs::read(&occupied).unwrap(), b"keep existing bytes");

    // Alter a packet body without changing file size. Per-record byte checks
    // must fail before the new output path becomes visible.
    let capture_path = indexed.capture_path().unwrap().to_owned();
    let mut changed = fs::read(&capture_path).unwrap();
    let at = changed
        .windows(raw[0].len())
        .position(|bytes| bytes == raw[0])
        .unwrap();
    changed[at] ^= 1;
    fs::write(&capture_path, changed).unwrap();
    let rejected = workspace.directory.join("mismatched.pcapng");
    assert!(indexed.export_time_range_new(&rejected, range).is_err());
    assert!(!rejected.exists());
    drop(indexed);

    // An authoritative PCAPNG can contain frames missing from delivered IDs.
    // This API refuses it instead of treating delivered IDs as source ordinals.
    let mut authoritative = Session::new_live_indexed(source()).unwrap();
    authoritative.append_live(observations.clone()).unwrap();
    authoritative.finish_live(
        StopReason::UserStopped,
        Knowledge::Unknown,
        Knowledge::Known(0),
        Knowledge::Unknown,
    );
    wait_for_indexed_checkpoint(&authoritative);
    authoritative
        .set_original_recording(fs::File::open(&fixture).unwrap())
        .unwrap();
    let authoritative_dir = workspace.directory.join("authoritative.paindex");
    authoritative
        .save_indexed_snapshot_new(&authoritative_dir)
        .unwrap();
    drop(authoritative);
    let authoritative = IndexedRecording::open(&authoritative_dir).unwrap();
    assert_eq!(
        authoritative.saved_capture(),
        Some(SavedCapture::AuthoritativePcapng)
    );
    let authoritative_out = workspace.directory.join("authoritative-range.pcapng");
    assert!(authoritative
        .export_time_range_new(&authoritative_out, range)
        .unwrap_err()
        .contains("原始记录序号映射"));
    assert!(!authoritative_out.exists());

    // An interrupted private cache has no full saved capture and is also
    // explicitly unavailable to range export.
    let mut recovering = Session::new_live_indexed(source()).unwrap();
    recovering.append_live(observations).unwrap();
    let started = Instant::now();
    recovering.service_indexed_checkpoint(started);
    recovering.service_indexed_checkpoint(started + INDEX_DIRTY_LIMIT);
    wait_for_periodic_prefix(&recovering, 7);
    let cache_path = recovering.indexed_cache_path().unwrap().to_owned();
    let recovered = IndexedRecording::open_recovered(&cache_path).unwrap();
    let recovered_out = workspace.directory.join("recovered-range.pcapng");
    assert!(recovered
        .export_time_range_new(&recovered_out, range)
        .unwrap_err()
        .contains("恢复缓存"));
    assert!(!recovered_out.exists());
}

#[test]
fn periodic_index_checkpoint_waits_for_dirty_progress_and_never_resubmits_idle() {
    use protocol_analyzer_core::{Knowledge, StopReason};
    let mut session = checkpoint_test_session();
    let started = Instant::now();
    session.service_indexed_checkpoint(started);
    assert!(session
        .raw_store
        .as_ref()
        .unwrap()
        .checkpoints
        .as_ref()
        .unwrap()
        .worker
        .is_none());
    session.append_live(checkpoint_test_frames(1, 2)).unwrap();
    let dirty = started + Duration::from_secs(1);
    session.service_indexed_checkpoint(dirty);
    session.service_indexed_checkpoint(dirty + INDEX_DIRTY_LIMIT - Duration::from_millis(1));
    assert_eq!(session.indexed_durable_frames(), 0);
    session.service_indexed_checkpoint(dirty + INDEX_DIRTY_LIMIT);
    wait_for_periodic_prefix(&session, 2);
    let submitted_at = |session: &Session| {
        session
            .raw_store
            .as_ref()
            .unwrap()
            .checkpoints
            .as_ref()
            .unwrap()
            .submitted_at
    };
    let first = submitted_at(&session);
    for seconds in 4..8 {
        session.service_indexed_checkpoint(started + Duration::from_secs(seconds));
    }
    assert_eq!(submitted_at(&session), first);
    session.append_live(checkpoint_test_frames(3, 4)).unwrap();
    let dirty_again = started + Duration::from_secs(8);
    session.service_indexed_checkpoint(dirty_again);
    session.service_indexed_checkpoint(dirty_again + INDEX_DIRTY_LIMIT);
    wait_for_periodic_prefix(&session, 4);
    let last = submitted_at(&session);
    assert_ne!(last, first);
    session.finish_live(
        StopReason::UserStopped,
        Knowledge::Unknown,
        Knowledge::Known(0),
        Knowledge::Unknown,
    );
    wait_for_indexed_checkpoint(&session);
    assert_eq!(
        submitted_at(&session),
        last,
        "stop reused the already durable final prefix"
    );
    assert_eq!(session.raw(3).unwrap(), [4, 5]);
}

#[test]
fn periodic_index_checkpoint_coalesces_busy_batches_and_queues_the_exact_final_prefix() {
    use protocol_analyzer_core::{Knowledge, StopReason};
    let mut session = checkpoint_test_session();
    let submitted = Instant::now();
    let progress = Arc::new(CheckpointProgress::default());
    let (send, tickets) = mpsc::sync_channel(2);
    let (finish, waiting) = mpsc::sync_channel::<()>(1);
    let checkpoints = session
        .raw_store
        .as_mut()
        .unwrap()
        .checkpoints
        .as_mut()
        .unwrap();
    assert!(checkpoints.live_due(1, INDEX_DIRTY_BYTES, submitted));
    checkpoints.worker = Some(CheckpointWorker {
        send: Some(send),
        progress,
        thread: std::thread::spawn(move || {
            let _ = waiting.recv();
        }),
    });
    session.append_live(checkpoint_test_frames(1, 1)).unwrap();
    session.service_indexed_checkpoint(submitted + INDEX_DIRTY_LIMIT);
    session.append_live(checkpoint_test_frames(2, 5)).unwrap();
    session.service_indexed_checkpoint(submitted + INDEX_DIRTY_LIMIT * 3);
    session.append_live(checkpoint_test_frames(6, 9)).unwrap();
    session.service_indexed_checkpoint(submitted + INDEX_DIRTY_LIMIT * 4);
    session.finish_live(
        StopReason::UserStopped,
        Knowledge::Unknown,
        Knowledge::Known(0),
        Knowledge::Unknown,
    );
    assert_eq!(
        session.indexed_checkpoint_status(),
        IndexedCheckpointStatus::Pending
    );
    assert_eq!(
        tickets.try_iter().map(|(_, rows)| rows).collect::<Vec<_>>(),
        [1, 9]
    );
    assert!(session
        .raw_store
        .as_ref()
        .unwrap()
        .checkpoints
        .as_ref()
        .unwrap()
        .worker
        .as_ref()
        .unwrap()
        .send
        .is_none());
    finish.send(()).unwrap();
}

#[test]
fn periodic_index_checkpoint_failure_stops_retries_without_discarding_observed_frames() {
    use protocol_analyzer_core::{Knowledge, StopReason};
    let mut session = checkpoint_test_session();
    session.append_live(checkpoint_test_frames(1, 1)).unwrap();
    let store = session.raw_store.as_ref().unwrap();
    // Keep the existing live index descriptor valid, but make worker startup fail.
    let index_path = store.directory.join("frame-index");
    std::fs::rename(&index_path, store.directory.join("retained-index")).unwrap();
    let _cleanup = TicketFailureCleanup(store.directory.join("retained-index"));
    let now = Instant::now();
    session.service_indexed_checkpoint(now);
    session.service_indexed_checkpoint(now + INDEX_DIRTY_LIMIT);
    let deadline = Instant::now() + Duration::from_secs(5);
    let problem = loop {
        if let IndexedCheckpointStatus::Failed(error) = session.indexed_checkpoint_status() {
            break error;
        }
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(1));
    };
    assert!(problem.contains("Cannot checkpoint private frame store"));
    session.append_live(checkpoint_test_frames(2, 2)).unwrap();
    session.service_indexed_checkpoint(now + INDEX_DIRTY_LIMIT * 3);
    session.finish_live(
        StopReason::UserStopped,
        Knowledge::Unknown,
        Knowledge::Known(0),
        Knowledge::Unknown,
    );
    assert_eq!(
        session.indexed_checkpoint_status(),
        IndexedCheckpointStatus::Failed(problem)
    );
    assert_eq!(session.indexed_durable_frames(), 0);
    assert_eq!(session.raw(0).unwrap(), [1, 2]);
    assert_eq!(session.raw(1).unwrap(), [2, 3]);
    let regular = session
        .raw_store
        .as_ref()
        .unwrap()
        .directory
        .join("fallback.pcapng");
    let _regular_cleanup = TicketFailureCleanup(regular.clone());
    session.save_new(&regular).unwrap();
    let reopened = open(&regular).unwrap();
    assert_eq!(reopened.packets.len(), 2);
    assert_eq!(reopened.raw(1).unwrap(), [2, 3]);
}

struct TicketFailureCleanup(std::path::PathBuf);
impl Drop for TicketFailureCleanup {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[test]
#[ignore = "worker process for periodic_index_checkpoint_survives_abrupt_process_exit"]
fn periodic_checkpoint_crash_writer() {
    let Some(ready) = std::env::var_os("PA_PERIODIC_CHECKPOINT_CRASH_READY") else {
        return;
    };
    let mut session = checkpoint_test_session();
    let begin = Instant::now();
    session.append_live(checkpoint_test_frames(1, 1)).unwrap();
    session.service_indexed_checkpoint(begin);
    session.service_indexed_checkpoint(begin + INDEX_DIRTY_LIMIT);
    wait_for_periodic_prefix(&session, 1);
    session.append_live(checkpoint_test_frames(2, 2)).unwrap();
    session.service_indexed_checkpoint(begin + INDEX_DIRTY_LIMIT * 2);
    session.service_indexed_checkpoint(begin + INDEX_DIRTY_LIMIT * 3);
    wait_for_periodic_prefix(&session, 2);
    session.append_live(checkpoint_test_frames(3, 3)).unwrap();
    let directory = &session.raw_store.as_ref().unwrap().directory;
    let ready = std::path::PathBuf::from(ready);
    let temporary = ready.with_extension("pending");
    std::fs::write(&temporary, directory.to_str().unwrap()).unwrap();
    std::fs::rename(temporary, ready).unwrap();
    loop {
        std::thread::park();
    }
}

#[test]
fn periodic_index_checkpoint_survives_abrupt_process_exit() {
    use std::process::{Child, Command, Stdio};
    struct KillOnDrop(Child);
    impl Drop for KillOnDrop {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let witness = RawStore::new().unwrap();
    let ready = witness.directory.join("ready");
    let mut child = KillOnDrop(
        Command::new(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "source::tests::periodic_checkpoint_crash_writer",
            ])
            .env("PA_PERIODIC_CHECKPOINT_CRASH_READY", &ready)
            .stdout(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(5);
    let directory = loop {
        if let Ok(path) = std::fs::read_to_string(&ready) {
            break SpoolDirectory(
                path.into(),
                true,
                #[cfg(any(target_os = "macos", target_os = "linux"))]
                None,
            );
        }
        assert!(
            child.0.try_wait().unwrap().is_none(),
            "child exited before writing stable prefix"
        );
        assert!(
            Instant::now() < deadline,
            "child did not write stable prefix"
        );
        std::thread::sleep(Duration::from_millis(2));
    };
    std::fs::remove_file(ready).unwrap();
    child.0.kill().unwrap();
    let status = child.0.wait().unwrap();
    assert!(!status.success());
    let raw_path = directory.join("frames");
    let index_path = directory.join("frame-index");
    let old_raw = std::fs::read(&raw_path).unwrap();
    let old_index = std::fs::read(&index_path).unwrap();
    assert_eq!(old_raw.len(), 6, "uncommitted raw tail was written");
    let reader = IndexedRecording::open_recovered(&directory).unwrap();
    assert_eq!(reader.len(), 2);
    assert_eq!(reader.capture_path(), None);
    assert_eq!(reader.saved_capture(), None);
    assert!(reader.read_frame_preview(2, 256).is_err());
    for marker in [1u8, 2] {
        let row = reader
            .read_frame_preview(usize::from(marker - 1), 1)
            .unwrap();
        assert_eq!(row.locator.ticks, Some(u64::from(marker) * 3));
        assert_eq!(row.locator.timestamp_offset_seconds, Some(-5));
        assert_eq!(row.locator.captured_len, 2);
        assert_eq!(row.bytes, [marker]);
    }
    assert_eq!(std::fs::read(&raw_path).unwrap(), old_raw);
    assert_eq!(std::fs::read(&index_path).unwrap(), old_index);
}

#[test]
fn failed_locator_write_rolls_back_raw_bytes_and_leaves_old_ids_readable() {
    use protocol_analyzer_core::{Observation, SourceMetadata};
    use std::fs::{File, OpenOptions};
    let mut session = Session::new_live_indexed(SourceMetadata {
        backend: "private locator write failure".into(),
        interface: None,
        clock: None,
    })
    .unwrap();
    let observation = |data: Vec<u8>| Observation {
        timestamp_ticks: Some(0),
        ticks_per_second: Some(1),
        timestamp_offset_seconds: Some(0),
        interface_id: 0,
        section: 0,
        linktype: 147,
        original_len: data.len() as u32,
        data,
    };
    let original = vec![0xa5; RAW_MEMORY_LIMIT + 1];
    assert_eq!(
        session
            .append_live(vec![observation(original.clone())])
            .unwrap(),
        0..1
    );
    let spool = session.raw_store.as_mut().unwrap();
    let index_path = spool.directory.join("frame-index");
    let raw_path = spool.directory.join("frames");
    let raw_len = spool.size;
    spool.file.get_mut().unwrap().sync_data().unwrap();
    spool.index.as_mut().unwrap().sync_data().unwrap();
    spool.index = Some(
        RecordingIndex::recover(File::open(&index_path).unwrap(), raw_len)
            .unwrap()
            .0,
    );
    let error = session
        .append_live(vec![observation(vec![1, 2, 3])])
        .unwrap_err();
    assert!(error.contains("Cannot write private frame index"));
    assert_eq!(session.packets.len(), 1);
    assert_eq!(std::fs::metadata(raw_path).unwrap().len(), raw_len);
    assert_eq!(session.raw(0).unwrap(), original);
    assert!(session.raw(1).is_err());
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(index_path)
        .unwrap();
    session.raw_store.as_mut().unwrap().index =
        Some(RecordingIndex::recover(file, raw_len).unwrap().0);
    assert_eq!(
        session.append_live(vec![observation(vec![4, 5])]).unwrap(),
        1..2
    );
    assert_eq!(session.raw(1).unwrap(), [4, 5]);
}

#[test]
fn ordinary_spool_leaves_the_optional_recording_index_disabled() {
    let spool = RawStore::new().unwrap();
    assert!(spool.index.is_none());
    assert!(!spool.directory.join("frame-index").exists());
}

#[test]
fn indexed_snapshot_reopens_after_close_and_keeps_frames_missing_from_the_gui() {
    use protocol_analyzer_core::{Capture, Knowledge, PktapStream, SourceMetadata, StopReason};
    use std::fs::File;
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/coursework_attribution.pcapng");
    let original = std::fs::read(&path).unwrap();
    let reference = Capture::from_bytes(original.clone()).unwrap();
    let mut reader = PktapStream::new(original.as_slice());
    let mut delivered = Vec::new();
    let mut omitted = false;
    while let Some(frame) = reader.next_frame().unwrap() {
        if delivered.len() == 1 && !omitted {
            omitted = true;
        } else {
            delivered.push(frame);
        }
    }
    assert!(omitted);
    assert_eq!(delivered.len() + 1, reference.packets.len());
    let metadata = SourceMetadata {
        backend: "offline authoritative witness".into(),
        interface: Some("loopback".into()),
        clock: None,
    };
    let mut session = Session::new_live_indexed(metadata).unwrap();
    let workspace = RawStore::new().unwrap();
    let folder = workspace.directory.join("capture-index");
    assert!(session.save_indexed_snapshot_new(&folder).is_err());
    assert!(!folder.exists());
    session.append_live_evidenced(delivered.clone()).unwrap();
    session.finish_live(
        StopReason::UserStopped,
        Knowledge::Unknown,
        Knowledge::Known(1),
        Knowledge::Unknown,
    );
    wait_for_indexed_checkpoint(&session);
    assert!(session.save_indexed_snapshot_new(&folder).is_err());
    assert!(!folder.exists());
    session
        .set_original_recording(File::open(&path).unwrap())
        .unwrap();
    let job = session.prepare_indexed_snapshot_save().unwrap();
    let repeat = session.prepare_indexed_snapshot_save().unwrap();
    let private_spool = session.raw_store.as_ref().unwrap().directory.to_path_buf();
    drop(session);
    assert!(private_spool.exists());
    let destination = folder.clone();
    std::thread::spawn(move || job.write_new(&destination))
        .join()
        .unwrap()
        .unwrap();
    assert!(repeat.write_new(&folder).is_err());
    assert!(!private_spool.exists());
    let recording = IndexedRecording::open(&folder).unwrap();
    assert_eq!(
        recording.saved_capture(),
        Some(SavedCapture::AuthoritativePcapng)
    );
    assert_eq!(
        std::fs::read(recording.capture_path().unwrap()).unwrap(),
        original
    );
    assert_eq!(recording.len(), delivered.len());
    let complete = Capture::open(recording.capture_path().unwrap()).unwrap();
    assert_eq!(complete.packets.len(), delivered.len() + 1);
    for id in 0..complete.packets.len() {
        assert_eq!(complete.packets[id].data, reference.packets[id].data);
        assert_eq!(complete.attribution(id), reference.attribution(id));
        assert_eq!(
            complete.packet_direction(id),
            reference.packet_direction(id)
        );
    }
    for (id, expected) in delivered.iter().enumerate() {
        let frame = recording.read_frame(id).unwrap();
        let observation = &expected.observation;
        assert_eq!(frame.id, id);
        assert_eq!(frame.bytes, observation.data);
        assert_eq!(frame.locator.captured_len as usize, observation.data.len());
        assert_eq!(frame.locator.original_len, observation.original_len);
        assert_eq!(frame.locator.section, observation.section);
        assert_eq!(frame.locator.interface, observation.interface_id);
        assert_eq!(frame.locator.linktype, observation.linktype);
        assert_eq!(frame.locator.ticks, observation.timestamp_ticks);
        assert_eq!(frame.locator.frequency, observation.ticks_per_second);
        assert_eq!(
            frame.locator.timestamp_offset_seconds,
            observation.timestamp_offset_seconds
        );
    }
    assert!(recording.read_frame(recording.len()).is_err());
    drop(recording);
    let data = std::fs::OpenOptions::new()
        .write(true)
        .open(folder.join("frames"))
        .unwrap();
    data.set_len(1).unwrap();
    assert!(IndexedRecording::open(&folder).is_err());
    assert_eq!(data.metadata().unwrap().len(), 1);
    drop(data);
    std::fs::remove_dir_all(folder).unwrap();
}

#[test]
fn detached_delivered_snapshot_matches_existing_save_and_reads_only_preview_bytes() {
    use protocol_analyzer_core::{Knowledge, Observation, SourceMetadata, StopReason};
    let mut session = Session::new_live_indexed(SourceMetadata {
        backend: "detached delivered snapshot".into(),
        interface: Some("test interface".into()),
        clock: None,
    })
    .unwrap();
    let bytes = vec![0x5a; 4096];
    session
        .append_live(vec![Observation {
            timestamp_ticks: Some(12345),
            ticks_per_second: Some(1_000_000),
            timestamp_offset_seconds: Some(-3),
            interface_id: 0,
            section: 0,
            linktype: 147,
            original_len: 4100,
            data: bytes.clone(),
        }])
        .unwrap();
    session.finish_live(
        StopReason::UserStopped,
        Knowledge::Unknown,
        Knowledge::Known(0),
        Knowledge::Unknown,
    );
    wait_for_indexed_checkpoint(&session);
    let workspace = RawStore::new().unwrap();
    let expected_capture = workspace.directory.join("ordinary.pcapng");
    session.save_new(&expected_capture).unwrap();
    let job = session.prepare_indexed_snapshot_save().unwrap();
    drop(session);
    let folder = workspace.directory.join("detached");
    let destination = folder.clone();
    std::thread::spawn(move || job.write_new(&destination))
        .join()
        .unwrap()
        .unwrap();
    let reopened = IndexedRecording::open(&folder).unwrap();
    assert_eq!(
        reopened.saved_capture(),
        Some(SavedCapture::DeliveredSession)
    );
    assert_eq!(
        std::fs::read(reopened.capture_path().unwrap()).unwrap(),
        std::fs::read(&expected_capture).unwrap()
    );
    let first = reopened.read_frame(0).unwrap();
    assert_eq!(first.bytes, bytes);
    std::fs::OpenOptions::new()
        .write(true)
        .open(folder.join("frames"))
        .unwrap()
        .set_len(256)
        .unwrap();
    let preview = reopened.read_frame_preview(0, 256).unwrap();
    assert_eq!(preview.locator, first.locator);
    assert_eq!(preview.bytes, bytes[..256]);
    assert!(reopened.read_frame_preview(0, 0).unwrap().bytes.is_empty());
    assert!(reopened.read_frame(0).is_err());
    assert!(reopened.read_frame_preview(1, 256).is_err());
    drop(reopened);
    std::fs::remove_dir_all(folder).unwrap();
    std::fs::remove_file(expected_capture).unwrap();
}
#[test]
fn attribution_and_series_survive_incremental_save_and_reopen() {
    use protocol_analyzer_core::{Knowledge, Observation, SourceMetadata, StopReason};
    let mut session = Session::new_live(SourceMetadata {
        backend: "test".into(),
        interface: None,
        clock: None,
    })
    .unwrap();
    let mut frame = vec![0u8; 112];
    frame[0..4].copy_from_slice(&112u32.to_le_bytes());
    frame[4..8].copy_from_slice(&1u32.to_le_bytes());
    frame[52..56].copy_from_slice(&123i32.to_le_bytes());
    frame[56..60].copy_from_slice(b"curl");
    frame[84..88].copy_from_slice(&456i32.to_le_bytes());
    frame[88..91].copy_from_slice(b"ssh");
    let packet = |ticks, data: Vec<u8>| Observation {
        timestamp_ticks: Some(ticks),
        ticks_per_second: Some(1_000_000),
        timestamp_offset_seconds: Some(0),
        interface_id: 0,
        section: 0,
        linktype: protocol_analyzer_core::pktap::DLT_PKTAP,
        original_len: data.len() as u32,
        data,
    };
    session
        .append_live(vec![packet(2_000_000, frame.clone())])
        .unwrap();
    session
        .append_live(vec![packet(1_000_000, vec![0; 4])])
        .unwrap();
    assert_eq!(
        session
            .attribution(0)
            .unwrap()
            .process
            .unwrap()
            .name
            .as_deref(),
        Some("curl")
    );
    assert!(session.attribution(1).is_none());
    assert_eq!(
        session
            .protocol_bins(0, -1.0, 1.0, 2)
            .values()
            .map(|v| v.iter().sum::<usize>())
            .sum::<usize>(),
        2
    );
    let apps = session.app_bins(0, -1.0, 1.0, 2);
    assert_eq!(apps.len(), 2);
    let process_key = AppKey {
        effective: false,
        pid: Some(123),
        name: Some("curl".into()),
    };
    let selected = session
        .track_range(0, TrackScope::Application(Some(&process_key)), -1.0, 1.0)
        .unwrap();
    assert_eq!(selected.count(), 1);
    assert_eq!(selected.nearest(-1.0, 1.0), Some(0));
    assert_eq!(
        session
            .app_indices(0, Some(&process_key), -1.0, 1.0)
            .collect::<Vec<_>>(),
        vec![0]
    );
    assert_eq!(
        session.app_indices(0, None, -1.0, 1.0).collect::<Vec<_>>(),
        vec![1]
    );
    assert_eq!(session.unknown_app_bins(0, -1.0, 1.0, 2), vec![1, 0]);
    assert_eq!(
        apps.get(&AppKey {
            effective: false,
            pid: Some(123),
            name: Some("curl".into())
        }),
        Some(&vec![0, 1])
    );
    assert_eq!(
        apps.get(&AppKey {
            effective: true,
            pid: Some(456),
            name: Some("ssh".into())
        }),
        Some(&vec![0, 1])
    );
    session.finish_live(
        StopReason::UserStopped,
        Knowledge::Unknown,
        Knowledge::Known(0),
        Knowledge::Unknown,
    );
    let path = std::env::temp_dir().join(format!("pa-pktap-session-{}.pcapng", std::process::id()));
    let _ = std::fs::remove_file(&path);
    assert!(session
        .save_new(&path)
        .unwrap_err()
        .contains("verified original"));
    assert!(!path.exists());
    // Internal writer check only: public export intentionally requires the witnessed stream.
    session.write_live_pcapng(&path).unwrap();
    let reopened = open(&path).unwrap();
    assert_eq!(reopened.attribution(0), session.attribution(0));
    assert!(reopened.attribution(1).is_none());
    assert_eq!(
        reopened
            .app_indices(0, Some(&process_key), 0.0, 2.0)
            .collect::<Vec<_>>(),
        vec![0]
    );
    assert_eq!(
        reopened.app_indices(0, None, 0.0, 2.0).collect::<Vec<_>>(),
        vec![1]
    );
    assert_eq!(reopened.raw(0).unwrap(), frame);
    std::fs::remove_file(path).unwrap();
}
#[test]
fn app_indices_keep_same_timestamp_arrival_order_and_section() {
    use protocol_analyzer_core::{Observation, SourceMetadata};
    let mut session = Session::new_live(SourceMetadata {
        backend: "test".into(),
        interface: None,
        clock: None,
    })
    .unwrap();
    let mut frame = vec![0u8; 112];
    frame[..4].copy_from_slice(&112u32.to_le_bytes());
    frame[4..8].copy_from_slice(&1u32.to_le_bytes());
    frame[52..56].copy_from_slice(&123i32.to_le_bytes());
    frame[56..60].copy_from_slice(b"curl");
    let obs = |section, data: Vec<u8>| Observation {
        timestamp_ticks: Some(10),
        ticks_per_second: Some(1_000_000),
        timestamp_offset_seconds: Some(0),
        interface_id: 0,
        section,
        linktype: protocol_analyzer_core::pktap::DLT_PKTAP,
        original_len: data.len() as u32,
        data,
    };
    session
        .append_live(vec![obs(0, frame.clone()), obs(0, vec![0; 4])])
        .unwrap();
    session
        .append_live(vec![obs(0, frame.clone()), obs(1, frame)])
        .unwrap();
    let key = AppKey {
        effective: false,
        pid: Some(123),
        name: Some("curl".into()),
    };
    assert_eq!(
        session
            .app_indices(0, Some(&key), 0.0, 1.0)
            .collect::<Vec<_>>(),
        vec![0, 2]
    );
    assert_eq!(
        session
            .app_indices(1, Some(&key), 0.0, 1.0)
            .collect::<Vec<_>>(),
        vec![3]
    );
    assert_eq!(
        session.app_indices(0, None, 0.0, 1.0).collect::<Vec<_>>(),
        vec![1]
    );
    assert!(session
        .app_indices(0, Some(&key), 0.0, 0.0)
        .next()
        .is_none());
}
#[test]
#[ignore = "synthetic 500k packet performance and round-trip check"]
fn synthetic_500k_index_and_stream_roundtrip() {
    use protocol_analyzer_core::{Knowledge, Observation, SourceMetadata, StopReason};
    fn frame(i: u64) -> Vec<u8> {
        let mut data = vec![i as u8; 512];
        if i % 4 == 0 {
            data[..112].fill(0);
            data[0..4].copy_from_slice(&112u32.to_le_bytes());
            data[4..8].copy_from_slice(&1u32.to_le_bytes());
            data[52..56].copy_from_slice(&123i32.to_le_bytes());
            data[56..60].copy_from_slice(b"curl");
            data[84..88].copy_from_slice(&456i32.to_le_bytes());
            data[88..91].copy_from_slice(b"ssh");
        }
        data
    }
    let started = std::time::Instant::now();
    let mut session = Session::new_live(SourceMetadata {
        backend: "synthetic benchmark".into(),
        interface: Some("test".into()),
        clock: Some("test".into()),
    })
    .unwrap();
    for chunk in (0..500_000u64).collect::<Vec<_>>().chunks(4096) {
        session
            .append_live(
                chunk
                    .iter()
                    .map(|&i| Observation {
                        timestamp_ticks: Some(i),
                        ticks_per_second: Some(1_000_000),
                        timestamp_offset_seconds: Some(0),
                        interface_id: 0,
                        section: 0,
                        linktype: protocol_analyzer_core::pktap::DLT_PKTAP,
                        original_len: 512,
                        data: frame(i),
                    })
                    .collect(),
            )
            .unwrap();
    }
    let ingest = started.elapsed();
    assert!(session.raw_store.is_some());
    assert_eq!(session.raw(0).unwrap(), frame(0));
    assert_eq!(session.raw(499_999).unwrap(), frame(499_999));
    assert_eq!(session.captured_len(0), Some(512));
    assert_eq!(session.time_indices(0, 0.1, 0.2).count(), 100_000);
    let query_start = std::time::Instant::now();
    for _ in 0..1000 {
        assert_eq!(
            session.time_bins(0, 0.0, 0.5, 500).iter().sum::<usize>(),
            500_000
        );
    }
    let query = query_start.elapsed();
    let app_key = AppKey {
        effective: false,
        pid: Some(123),
        name: Some("curl".into()),
    };
    let app_start = std::time::Instant::now();
    for _ in 0..1000 {
        let total = session.time_bins(0, 0.0, 0.5, 500);
        let apps = session.app_bins(0, 0.0, 0.5, 500);
        let known = apps.get(&app_key).unwrap();
        assert_eq!(known.iter().sum::<usize>(), 125_000);
        assert_eq!(
            total.iter().zip(known).map(|(a, b)| a - b).sum::<usize>(),
            375_000
        );
    }
    let app_query = app_start.elapsed();
    session.finish_live(
        StopReason::UserStopped,
        Knowledge::Unknown,
        Knowledge::Known(0),
        Knowledge::Unknown,
    );
    let path = std::env::temp_dir().join(format!("pa-500k-{}.pcapng", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let save_start = std::time::Instant::now();
    assert!(session
        .save_new(&path)
        .unwrap_err()
        .contains("verified original"));
    session.write_live_pcapng(&path).unwrap();
    let save = save_start.elapsed();
    let reopened = Capture::open(&path).unwrap();
    assert_eq!(reopened.packets.len(), 500_000);
    assert_eq!(reopened.packets[0].data, frame(0));
    assert_eq!(reopened.packets.last().unwrap().data, frame(499_999));
    assert_eq!(
        reopened.packets.last().unwrap().timestamp_ticks,
        Some(499_999)
    );
    std::fs::remove_file(path).unwrap();
    eprintln!(
        "500k synthetic 512-byte packets: ingest={ingest:?}; 1000 x 500 bins={query:?}; 1000 x app/unknown bins={app_query:?}; save={save:?}"
    );
}
#[test]
fn incremental_live_batches_keep_ids_and_handle_earlier_timestamps() {
    use protocol_analyzer_core::{Knowledge, Observation, SourceMetadata, StopReason};
    let mut session = Session::new_live(SourceMetadata {
        backend: "test".into(),
        interface: None,
        clock: None,
    })
    .unwrap();
    let packet = |ticks, data: Vec<u8>| Observation {
        timestamp_ticks: Some(ticks),
        ticks_per_second: Some(1_000_000),
        timestamp_offset_seconds: Some(0),
        interface_id: 0,
        section: 0,
        linktype: 1,
        original_len: 4,
        data,
    };
    assert_eq!(
        session
            .append_live(vec![packet(2_000_000, vec![1, 2])])
            .unwrap(),
        0..1
    );
    assert_eq!(
        session
            .append_live(vec![packet(1_000_000, vec![3, 4, 5, 6])])
            .unwrap(),
        1..2
    );
    assert_eq!(session.packets[0].time, 0.0);
    assert_eq!(session.packets[1].time, -1.0);
    assert_eq!(session.time_bounds(0), Some((-1.0, 0.0)));
    assert_eq!(
        session.time_indices(0, -1.0, 0.1).collect::<Vec<_>>(),
        vec![1, 0]
    );
    assert_eq!(session.time_bins(0, -1.0, 1.0, 2), vec![1, 1]);
    assert_eq!(
        session.protocol_counts(0).unwrap().values().sum::<usize>(),
        2
    );
    assert_eq!(session.duration(), 0.0);
    assert_eq!(session.raw(0).unwrap(), vec![1, 2]);
    assert_eq!(session.raw(1).unwrap(), vec![3, 4, 5, 6]);
    assert_eq!(session.metadata[0].recorded_ticks(), Some(2_000_000));
    assert_eq!(session.metadata[1].recorded_ticks(), Some(1_000_000));
    assert!(session
        .append_live(vec![packet(3_000_000, vec![0; 5])])
        .is_err());
    assert_eq!(session.packets.len(), 2);
    session.finish_live(
        StopReason::UserStopped,
        Knowledge::Unknown,
        Knowledge::Known(3),
        Knowledge::Unknown,
    );
    assert!(session.provenance().contains("queue dropped 3"));
    let path = std::env::temp_dir().join(format!("pa-live-batches-{}.pcapng", std::process::id()));
    let _ = std::fs::remove_file(&path);
    session.save_new(&path).unwrap();
    let reopened = Capture::open(&path).unwrap();
    assert_eq!(
        reopened
            .packets
            .iter()
            .map(|p| p.timestamp_ticks)
            .collect::<Vec<_>>(),
        vec![Some(2_000_000), Some(1_000_000)]
    );
    assert_eq!(reopened.packets[0].data, vec![1, 2]);
    assert_eq!(reopened.quality.truncated, 1);
    assert_eq!(reopened.quality.application_dropped, Knowledge::Known(3));
    std::fs::remove_file(path).unwrap();
}
#[test]
fn sample_uses_shared_capture_decoder() {
    let session = sample();
    assert_eq!(session.packets.len(), 180);
    assert!((session.duration() - 17.9).abs() < 0.000001);
    assert_eq!(session.captured_len(0), Some(42));
    assert!(!session.fields(0).unwrap().is_empty());
    assert_eq!(session.packet_endpoints(0).0, "192.0.2.1:5000");
    assert_eq!(session.packet_endpoints(0).1, "192.0.2.2:53");
}
#[test]
fn save_new_preserves_original_and_refuses_existing_file() {
    let root =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/demo_traffic.pcap");
    let session = open(&root).unwrap();
    let target = std::env::temp_dir().join(format!("pa-desktop-save-{}.pcap", std::process::id()));
    let _ = std::fs::remove_file(&target);
    session.save_new(&target).unwrap();
    assert_eq!(
        std::fs::read(&target).unwrap(),
        std::fs::read(&root).unwrap()
    );
    assert!(session.save_new(&target).is_err());
    assert_eq!(
        std::fs::read(&target).unwrap(),
        std::fs::read(&root).unwrap()
    );
    std::fs::remove_file(target).unwrap();
}
struct ImportTestFolder(std::path::PathBuf);
impl ImportTestFolder {
    fn new() -> Self {
        let store = RawStore::new().unwrap();
        let path = store.directory.join("import-tests");
        std::fs::create_dir(&path).unwrap();
        // Keep this independently named dataset outside the sessions under test.
        let explicit = store.directory.with_extension("import-tests");
        std::fs::rename(path, &explicit).unwrap();
        Self(explicit)
    }
}
impl Drop for ImportTestFolder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn streamed_import_matches_eager_details_origins_and_query_order() {
    for name in [
        "timeline_edge_cases.pcapng",
        "coursework_attribution.pcapng",
        "protocol_decode_cases.pcapng",
        "demo_traffic.pcap",
    ] {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures")
            .join(name);
        let loaded = open(&path).unwrap();
        let expected = from_capture(Capture::open(&path).unwrap());
        assert!(loaded.imported_original.is_some(), "{name}");
        assert_eq!(loaded.format(), expected.format());
        assert_eq!(loaded.provenance(), expected.provenance());
        assert_eq!(loaded.sections, expected.sections);
        assert_eq!(loaded.active_section, expected.active_section);
        assert_eq!(loaded.packets.len(), expected.packets.len());
        for &section in &loaded.sections {
            assert_eq!(
                loaded.section_origin_ns(section),
                expected.section_origin_ns(section)
            );
            assert_eq!(
                loaded.protocol_counts(section),
                expected.protocol_counts(section)
            );
            let ids = |session: &Session| {
                session
                    .time_indices(section, 0.0, f64::MAX)
                    .collect::<Vec<_>>()
            };
            assert_eq!(ids(&loaded), ids(&expected));
            assert_eq!(
                loaded.untimed_indices(section),
                expected.untimed_indices(section)
            );
            for protocol in ["TCP", "UDP", "ARP"] {
                let frames = |session: &Session| {
                    session
                        .protocol_indices(section, protocol, 0.0, f64::MAX)
                        .collect::<Vec<_>>()
                };
                assert_eq!(frames(&loaded), frames(&expected));
            }
            let apps = |session: &Session| {
                session
                    .application_catalog_keys(section)
                    .cloned()
                    .collect::<std::collections::BTreeSet<_>>()
            };
            assert_eq!(apps(&loaded), apps(&expected));
            for key in apps(&expected) {
                let frames = |session: &Session| {
                    session
                        .app_indices(section, key.as_ref(), 0.0, f64::MAX)
                        .collect::<Vec<_>>()
                };
                assert_eq!(frames(&loaded), frames(&expected));
            }
        }
        for id in 0..loaded.packets.len() {
            let got = &loaded.packets[id];
            let want = &expected.packets[id];
            assert_eq!(got.time.to_bits(), want.time.to_bits(), "{name} #{id}");
            assert_eq!(got.section, want.section);
            assert_eq!(got.original_len, want.original_len);
            assert_eq!(got.protocol, want.protocol);
            assert_eq!(loaded.packet_endpoints(id), expected.packet_endpoints(id));
            assert_eq!(
                loaded.packet_timestamp_ns(id),
                expected.packet_timestamp_ns(id)
            );
            assert_eq!(loaded.packet_linktype(id), expected.packet_linktype(id));
            assert_eq!(loaded.attribution(id), expected.attribution(id));
            assert_eq!(loaded.packet_direction(id), expected.packet_direction(id));
            assert_eq!(loaded.raw(id).unwrap(), expected.raw(id).unwrap());
            let got = loaded
                .fields(id)
                .unwrap()
                .into_iter()
                .map(|field| (field.name, field.value, field.offset, field.len))
                .collect::<Vec<_>>();
            let want = expected
                .fields(id)
                .unwrap()
                .into_iter()
                .map(|field| (field.name, field.value, field.offset, field.len))
                .collect::<Vec<_>>();
            assert_eq!(got, want, "{name} #{id}");
        }
    }
}

#[test]
fn imported_disk_lease_keeps_exact_exports_across_path_changes_and_session_drop() {
    let fixture = include_bytes!("../../../../fixtures/coursework_attribution.pcapng");
    let side = ImportTestFolder::new();
    let incoming = side.0.join("original.pcapng");
    std::fs::write(&incoming, fixture).unwrap();
    let session = open(&incoming).unwrap();
    assert!(session.imported_original.is_some());
    assert!(session.has_spooled_raw());
    let private = session
        .raw_store
        .as_ref()
        .unwrap()
        .directory
        .join(IMPORT_ORIGINAL);
    std::fs::write(&incoming, b"new contents at same inode").unwrap();
    let replacement = side.0.join("replacement");
    std::fs::write(&replacement, b"a different file at the selected path").unwrap();
    std::fs::rename(replacement, &incoming).unwrap();
    let whole = side.0.join("whole.pcapng");
    session.save_new(&whole).unwrap();
    assert_eq!(std::fs::read(&whole).unwrap(), fixture);
    assert!(session.save_new(&whole).is_err());
    assert!(session.selection_export_source(vec![2, 1]).is_err());
    let expected = Capture::from_bytes(fixture.to_vec()).unwrap();
    let expected_subset = side.0.join("expected-subset.pcapng");
    expected
        .export_selection(&[1, 3], &expected_subset)
        .unwrap();
    let plan = session.selection_export_source(vec![1, 3]).unwrap();
    drop(session);
    assert!(private.exists());
    let subset = side.0.join("subset.pcapng");
    plan.write_new(&subset).unwrap();
    assert_eq!(
        std::fs::read(&subset).unwrap(),
        std::fs::read(expected_subset).unwrap()
    );
    drop(plan);
    assert!(!private.exists());
    let reopened = open(&subset).unwrap();
    assert_eq!(reopened.packets.len(), 2);
    assert_eq!(reopened.attribution(0), expected.attribution(1));
    assert_eq!(reopened.packet_direction(1), expected.packet_direction(3));
    assert_eq!(
        reopened.packet_timestamp_ns(1),
        expected.packets[3].timestamp_ns
    );
}

#[test]
fn unsupported_stream_falls_back_without_partial_commit_and_invalid_stream_stays_error() {
    let fixture = include_bytes!("../../../../fixtures/coursework_attribution.pcapng");
    let side = ImportTestFolder::new();
    let simple = side.0.join("simple.pcapng");
    let mut bytes = fixture.to_vec();
    bytes.extend_from_slice(&[3, 0, 0, 0, 16, 0, 0, 0, 0, 0, 0, 0, 16, 0, 0, 0]);
    std::fs::write(&simple, &bytes).unwrap();
    let expected = Capture::from_bytes(bytes.clone()).unwrap();
    let session = open(&simple).unwrap();
    assert!(session.imported_original.is_none());
    assert_eq!(session.packets.len(), expected.packets.len());
    assert_eq!(session.packets.len(), 8);
    assert_eq!(session.packet_timestamp_ns(7), None);
    let saved = side.0.join("fallback.pcapng");
    session.save_new(&saved).unwrap();
    assert_eq!(std::fs::read(saved).unwrap(), bytes);
    let invalid = side.0.join("truncated.pcapng");
    std::fs::write(&invalid, &fixture[..fixture.len() - 1]).unwrap();
    assert!(open(&invalid)
        .err()
        .unwrap()
        .starts_with("invalid capture:"));
}

#[test]
fn fallback_preflight_bounds_packet_count_before_full_decode() {
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/demo_traffic.pcap");
    let mut file = std::fs::File::open(path).unwrap();
    let error = preflight_fallback(&mut file, 1).unwrap_err();
    assert!(error.contains("1 frame import limit"), "{error}");
}

#[test]
fn import_snapshot_limit_fails_before_copy_and_leaves_no_original_file() {
    let folder = ImportTestFolder::new();
    let input = folder.0.join("input.pcapng");
    std::fs::write(
        &input,
        include_bytes!("../../../../fixtures/coursework_attribution.pcapng"),
    )
    .unwrap();
    let store = RawStore::new().unwrap();
    let error = match ImportedOriginal::snapshot_limit(&input, &store.directory, 1) {
        Ok(_) => panic!("snapshot unexpectedly exceeded its configured limit"),
        Err(error) => error,
    };
    assert!(error.contains("source-file limit"), "{error}");
    assert!(!store.directory.join(IMPORT_ORIGINAL).exists());
}

#[test]
fn streamed_import_caps_cumulative_frame_bytes() {
    let folder = ImportTestFolder::new();
    let input = folder.0.join("input.pcapng");
    std::fs::write(
        &input,
        include_bytes!("../../../../fixtures/coursework_attribution.pcapng"),
    )
    .unwrap();
    let store = RawStore::new().unwrap();
    let original = ImportedOriginal::snapshot(&input, &store.directory).unwrap();
    let result = open_streamed_with_limits(&original, store, 1, IMPORT_FRAME_COUNT_LIMIT);
    match result {
        Ok(_) => panic!("streamed import unexpectedly exceeded its configured byte limit"),
        Err(FileStreamError::Invalid(message)) => {
            assert!(message.contains("1-byte cumulative captured-frame import limit"));
        }
        Err(error) => panic!("unexpected streamed import error: {error}"),
    }

    let store = RawStore::new().unwrap();
    let original = ImportedOriginal::snapshot(&input, &store.directory).unwrap();
    let result = open_streamed_with_limits(&original, store, IMPORT_FRAME_BYTES_LIMIT, 1);
    match result {
        Ok(_) => panic!("streamed import unexpectedly exceeded its configured frame limit"),
        Err(FileStreamError::Invalid(message)) => {
            assert!(message.contains("1 frame import limit"));
        }
        Err(error) => panic!("unexpected streamed import error: {error}"),
    }
}

#[test]
fn live_frame_count_limit_rejects_whole_batch_and_marks_session_incomplete() {
    use protocol_analyzer_core::{Observation, SourceMetadata};
    let source = SourceMetadata {
        backend: "live frame quota test".into(),
        interface: Some("test0".into()),
        clock: Some("synthetic".into()),
    };
    let data = sample().raw(0).unwrap();
    let observation = |ticks| Observation {
        timestamp_ticks: Some(ticks),
        ticks_per_second: Some(1_000_000),
        timestamp_offset_seconds: Some(0),
        interface_id: 0,
        section: 0,
        linktype: 1,
        original_len: data.len() as u32,
        data: data.clone(),
    };
    let mut session = Session::new_live(source.clone()).unwrap();
    session.append_live(vec![observation(1)]).unwrap();
    let before_bytes = session.raw_capacity().0;
    let prepared = PreparedLiveBatch::plain(source, vec![observation(2), observation(3)]).unwrap();
    let error = session
        .commit_prepared_with_limits(prepared, RAW_STORAGE_LIMIT, 2)
        .unwrap_err();
    assert!(error.contains("2 帧安全上限"), "{error}");
    assert_eq!(session.packets.len(), 1, "a rejected batch must be atomic");
    assert_eq!(session.raw_capacity().0, before_bytes);
    assert!(session.ingest_incomplete);
}

#[test]
fn pcapng_unknown_block_refuses_subset_and_preserves_original_save() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/timeline_edge_cases.pcapng");
    let mut original = std::fs::read(path).unwrap();
    for word in [0x0bad_0042u32, 12, 12] {
        original.extend_from_slice(&word.to_le_bytes());
    }
    let work = ImportTestFolder::new();
    let input = work.0.join("unknown-block-input.pcapng");
    let target = work.0.join("pcapng-original.pcapng");
    let subset = work.0.join("pcapng-subset.pcapng");
    std::fs::write(&input, &original).unwrap();
    let session = open(&input).unwrap();
    assert!(session.imported_original.is_some());
    assert!(session
        .selection_export_source(vec![0])
        .unwrap()
        .write_new(&subset)
        .unwrap_err()
        .contains("unsupported PCAPNG block"));
    assert!(!subset.exists());
    session.save_new(&target).unwrap();
    assert_eq!(std::fs::read(&target).unwrap(), original);
    let reopened = open(&target).unwrap();
    assert_eq!(reopened.packets.len(), session.packets.len());
    assert_eq!(reopened.sections, session.sections);
    std::fs::remove_file(target).unwrap();
}
#[test]
fn simulated_capture_save_reopen_preserves_frames_and_unknown_quality() {
    use protocol_analyzer_core::{Knowledge, Observation, SourceMetadata, StopReason};
    let observations = vec![Observation {
        timestamp_ticks: Some(1_700_000_001_123_456),
        ticks_per_second: Some(1_000_000),
        timestamp_offset_seconds: Some(0),
        interface_id: 0,
        section: 0,
        linktype: 1,
        original_len: 6,
        data: vec![1, 2, 3, 4],
    }];
    let mut capture = Capture::from_observations(
        observations,
        SourceMetadata {
            backend: "simulated".into(),
            interface: Some("fake0".into()),
            clock: Some("synthetic".into()),
        },
        StopReason::UserStopped,
        Knowledge::Unknown,
        Knowledge::Unknown,
    )
    .unwrap();
    capture.quality.application_dropped = Knowledge::Known(2);
    let session = from_capture(capture);
    assert!(session.provenance().contains("kernel dropped unknown"));
    assert!(session.provenance().contains("queue dropped 2"));
    let path = std::env::temp_dir().join(format!("pa-live-save-{}.pcapng", std::process::id()));
    let _ = std::fs::remove_file(&path);
    session.save_new(&path).unwrap();
    let reopened = Capture::open(&path).unwrap();
    assert_eq!(reopened.packets[0].data, vec![1, 2, 3, 4]);
    assert_eq!(reopened.packets[0].original_len, 6);
    assert_eq!(
        reopened.packets[0].timestamp_ticks,
        Some(1_700_000_001_123_456)
    );
    assert_eq!(reopened.packets[0].ticks_per_second, Some(1_000_000));
    assert_eq!(reopened.quality.dropped, Knowledge::Unknown);
    assert_eq!(reopened.quality.application_dropped, Knowledge::Known(2));
    assert!(matches!(
        reopened.metadata_origin,
        Some(protocol_analyzer_core::MetadataOrigin::RecordedInFile)
    ));
    assert!(session.save_new(&path).is_err());
    std::fs::remove_file(path).unwrap();
}
#[test]
fn shared_project_fixtures_open() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures");
    for file in ["demo_traffic.pcap", "timeline_edge_cases.pcapng"] {
        let session = open(&root.join(file)).unwrap_or_else(|e| panic!("{file}: {e}"));
        assert!(!session.packets.is_empty(), "{file}");
        assert!(
            (0..session.packets.len())
                .any(|id| session.captured_len(id).is_some_and(|len| len > 0)),
            "{file}"
        );
    }
}

#[test]
fn packet_metadata_accessors_retain_typed_values_after_live_append() {
    use protocol_analyzer_core::{Icmpv4Kind, Observation, SourceMetadata};
    let mut raw = sample().raw(0).unwrap();
    raw[23] = 1; // IPv4 protocol: ICMP
    raw[34] = 8; // Echo Request
    raw[35] = 0;
    let mut session = Session::new_live(SourceMetadata {
        backend: "metadata test".into(),
        interface: None,
        clock: None,
    })
    .unwrap();
    session
        .append_live(vec![Observation {
            timestamp_ticks: Some(0),
            ticks_per_second: Some(1),
            timestamp_offset_seconds: Some(0),
            interface_id: 0,
            section: 0,
            linktype: 1,
            original_len: raw.len() as u32,
            data: raw,
        }])
        .unwrap();
    assert_eq!(session.packet_linktype(0), Some(1));
    assert_eq!(session.packet_icmpv4_kind(0), Some(Icmpv4Kind::EchoRequest));
    assert_eq!(session.packet_linktype(1), None);
    assert_eq!(session.packet_icmpv4_kind(1), None);
    assert_eq!(sample().packet_icmpv4_kind(0), None);
}

#[test]
fn compact_spool_preserves_empty_frames_and_exact_recorded_timestamps() {
    use protocol_analyzer_core::{Knowledge, Observation, SourceMetadata, StopReason};

    let source = SourceMetadata {
        backend: "spool precision test".into(),
        interface: Some("synthetic".into()),
        clock: Some("recorded ticks".into()),
    };
    let mut session = Session::new_live(source.clone()).unwrap();
    let base = u64::MAX - 5;
    let frequency = 1u64 << 20;
    let offset = -17;
    let packet = |delta, data: Vec<u8>, original_len| Observation {
        timestamp_ticks: Some(base + delta),
        ticks_per_second: Some(frequency),
        timestamp_offset_seconds: Some(offset),
        interface_id: 0,
        section: 0,
        linktype: 147,
        original_len,
        data,
    };
    let payload = vec![0xA5; RAW_MEMORY_LIMIT];
    session
        .append_live(vec![packet(2, Vec::new(), 0), packet(3, vec![1, 2], 3)])
        .unwrap();
    assert!(session.raw_store.is_none());
    let first_fields = session.fields(1).unwrap();
    session
        .append_live(vec![
            packet(0, Vec::new(), 0),
            packet(1, payload.clone(), RAW_MEMORY_LIMIT as u32),
        ])
        .unwrap();
    session
        .append_live(vec![packet(4, Vec::new(), 0), packet(5, vec![3, 4], 2)])
        .unwrap();
    assert_eq!(session.raw_capacity().0, payload.len() as u64 + 4);
    assert!(session.has_spooled_raw());
    assert_eq!(session.capture.packets.capacity(), 0);
    assert_eq!(
        session.time_indices(0, -0.001, 0.001).collect::<Vec<_>>(),
        vec![2, 3, 0, 1, 4, 5]
    );
    let expected = [vec![], vec![1, 2], vec![], payload, vec![], vec![3, 4]];
    for (i, bytes) in expected.iter().enumerate() {
        assert_eq!(session.captured_len(i), Some(bytes.len()));
        assert_eq!(&session.raw(i).unwrap(), bytes);
        assert_eq!(session.packet_linktype(i), session.packet_linktype(0));
        assert_eq!(session.packet_interface(i), session.packet_interface(0));
    }
    assert_eq!(
        format!("{:?}", session.fields(1).unwrap()),
        format!("{first_fields:?}")
    );
    session.finish_live(
        StopReason::UserStopped,
        Knowledge::Unknown,
        Knowledge::Known(0),
        Knowledge::Unknown,
    );
    let path = session
        .raw_store
        .as_ref()
        .unwrap()
        .directory
        .join("export.pcapng");
    session.save_new(&path).unwrap();
    let reopened = Capture::open(&path).unwrap();
    let reopened_source = reopened.source.unwrap();
    assert_eq!(reopened_source.backend, source.backend);
    assert_eq!(reopened_source.interface, source.interface);
    assert_eq!(reopened_source.clock, source.clock);
    assert_eq!(reopened.quality.truncated, 1);
    for (i, ((packet, bytes), delta)) in reopened
        .packets
        .iter()
        .zip(&expected)
        .zip([2, 3, 0, 1, 4, 5])
        .enumerate()
    {
        assert_eq!(packet.arrival, i);
        assert_eq!(packet.timestamp_ticks, Some(base + delta));
        assert_eq!(session.packet_timestamp_ns(i), packet.timestamp_ns);
        assert_eq!(packet.ticks_per_second, Some(frequency));
        assert_eq!(packet.timestamp_offset_seconds, Some(offset));
        assert_eq!(packet.linktype, 147);
        assert_eq!(&packet.data, bytes);
    }
    std::fs::remove_file(path).unwrap();
}

#[test]
fn singleton_address_promotes_without_changing_direction_protocol_or_order() {
    use session_worker::{FrameQuery, PageScope, ProtocolQuery};
    let source = protocol_analyzer_core::SourceMetadata {
        backend: "synthetic directional address".into(),
        interface: None,
        clock: None,
    };
    let mut session = Session::new_live(source).unwrap();
    let base = sample().raw(0).unwrap();
    let address = "192.0.2.41".parse::<Address>().unwrap();
    let frame = |ticks, source_matches: bool, destination_matches: bool, icmp: bool| {
        let mut data = base.clone();
        if source_matches {
            data[29] = 41;
        }
        if destination_matches {
            data[33] = 41;
        }
        if icmp {
            data[23] = 1;
            data[34] = 8;
            data[35] = 0;
        }
        protocol_analyzer_core::Observation {
            timestamp_ticks: ticks,
            ticks_per_second: Some(1),
            timestamp_offset_seconds: Some(0),
            interface_id: 0,
            section: 0,
            linktype: 1,
            original_len: data.len() as u32,
            data,
        }
    };
    session
        .append_live(vec![frame(None, true, true, false)])
        .unwrap();
    for direction in ADDRESS_DIRECTIONS {
        let view = session.track_view(
            0,
            &PageScope::Address(address.clone(), direction),
            -2.0,
            2.0,
            2,
            9,
        );
        assert_eq!(view.total, 0);
        assert_eq!(&*view.protocol_totals, &[("UDP".to_owned(), 1)]);
        let snapshot = session
            .address_match_index(0, AddressMatcher::Exact(address.clone()), direction)
            .unwrap();
        assert_eq!(snapshot.untimed_indices(), &[0]);
    }

    session
        .append_live(vec![frame(Some(9), false, true, false)])
        .unwrap();
    let AddressSeries::Many(series) = &session.index[&0].addresses[&address] else {
        panic!("address with two hits must have a series");
    };
    assert!(series.either.is_none());
    assert_eq!(series.count(AddressDirection::Either), 2);
    assert_eq!(
        series
            .series(AddressDirection::Either)
            .view(&session.packets)
            .iter()
            .collect::<Vec<_>>(),
        &[(0.0, 1)]
    );

    session
        .append_live(vec![
            frame(Some(9), false, true, false),
            frame(Some(8), true, false, true),
            frame(Some(9), true, true, false),
        ])
        .unwrap();
    for (direction, expected, udp) in [
        (AddressDirection::Source, vec![3, 4], 2usize),
        (AddressDirection::Destination, vec![1, 2, 4], 4),
        (AddressDirection::Either, vec![3, 1, 2, 4], 4),
    ] {
        let scope = PageScope::Address(address.clone(), direction);
        assert_eq!(
            session
                .address_indices(0, &address, direction, -1.0, 1.0)
                .collect::<Vec<_>>(),
            expected,
        );
        assert_eq!(
            session.address_total(0, &address, direction),
            expected.len() + 1
        );
        let first_bin_count = if direction == AddressDirection::Source {
            1
        } else {
            3
        };
        assert_eq!(
            session.address_bins(0, &address, direction, 0.0, 0.5, 2),
            vec![first_bin_count, 0]
        );
        let view = session.track_view(0, &scope, -1.0, 1.0, 2, 9);
        assert_eq!(view.total, expected.len());
        assert_eq!(
            view.protocol_totals
                .iter()
                .find(|(name, _)| name == "UDP")
                .unwrap()
                .1,
            udp,
        );
        let query = FrameQuery {
            section: 0,
            scope,
            protocol: ProtocolQuery::Exact("ICMP"),
            filter: packet_filter::PacketFilterSet::default(),
            text: String::new(),
        };
        let icmp =
            session.with_frame_range(&query, -1.0, 1.0, |range| range.ids().collect::<Vec<_>>());
        assert_eq!(
            icmp,
            if direction == AddressDirection::Destination {
                vec![]
            } else {
                vec![3]
            }
        );
    }
}

#[test]
fn recorded_tick_presence_distinguishes_zero_from_unknown_time() {
    use protocol_analyzer_core::{Observation, SourceMetadata};
    let mut session = Session::new_live(SourceMetadata {
        backend: "timestamp presence test".into(),
        interface: None,
        clock: None,
    })
    .unwrap();
    let bytes = sample().raw(0).unwrap();
    let observe = |timestamp_ticks, ticks_per_second| Observation {
        timestamp_ticks,
        ticks_per_second,
        timestamp_offset_seconds: Some(0),
        interface_id: 0,
        section: 0,
        linktype: 1,
        original_len: bytes.len() as u32,
        data: bytes.clone(),
    };
    session
        .append_live(vec![
            observe(Some(0), Some(1_000_000)),
            observe(None, Some(1_000_000)),
            observe(Some(u64::MAX), None),
        ])
        .unwrap();

    assert_eq!(session.metadata[0].recorded_ticks(), Some(0));
    assert_eq!(session.metadata[1].recorded_ticks(), None);
    assert_eq!(session.metadata[2].recorded_ticks(), Some(u64::MAX));
    assert_eq!(session.packet_timestamp_ns(0), Some(0));
    assert_eq!(session.packet_timestamp_ns(1), None);
    assert_eq!(session.packet_timestamp_ns(2), None);
    assert_eq!(session.section_origin_ns(0), Some(0));
    assert_eq!(session.section_origin_ns(1), None);
    assert_eq!(session.time_bounds(0), Some((0.0, 0.0)));
    assert_eq!(session.untimed_indices(0), &[1, 2]);
    assert_eq!(session.replay_next(0, None), Some((0.0, 0)));
    for id in 0..3 {
        assert_eq!(session.raw(id).unwrap(), bytes);
    }
}

#[test]
fn address_comparison_ipv4_shorthand_validates_decimal_octets() {
    assert_eq!(
        " 10.99 ".parse::<AddressMatcher>().unwrap(),
        "10.99.0.0/16".parse().unwrap()
    );
    assert_eq!(
        "10.99.42".parse::<AddressMatcher>().unwrap(),
        "10.99.42.0/24".parse().unwrap()
    );
    for host in ["10.99.42.8", "::ffff:10.99.0.1", "02:00:00:00:00:01"] {
        assert_eq!(
            host.parse::<AddressMatcher>().unwrap(),
            AddressMatcher::Exact(host.parse().unwrap())
        );
    }
    for invalid in [
        "",
        "10",
        "10..99",
        "10.99.",
        "10.256",
        "+10.99",
        "10.099",
        "10.99.01",
        "10.99/16",
        "10.99.42.256",
        "１０.99",
        "10. 99",
    ] {
        assert!(invalid.parse::<AddressMatcher>().is_err(), "{invalid:?}");
    }
}

#[test]
fn shorthand_address_tracks_page_filter_and_replay_exact_typed_matches() {
    use protocol_analyzer_core::{Observation, SourceMetadata};
    use session_worker::{FrameQuery, PageQuery, PageScope, ProtocolQuery};

    let mut session = Session::new_live(SourceMetadata {
        backend: "prefix comparison".into(),
        interface: None,
        clock: None,
    })
    .unwrap();
    let base = sample().raw(0).unwrap();
    let inside = [10, 99, 42, 7];
    let other_inside = [10, 99, 0, 99];
    let outside = [10, 100, 42, 7];
    let other_outside = [10, 98, 1, 9];
    let v4 = |timestamp_ticks, section, source: [u8; 4], dest: [u8; 4]| {
        let mut data = base.clone();
        data[26..30].copy_from_slice(&source);
        data[30..34].copy_from_slice(&dest);
        Observation {
            timestamp_ticks,
            ticks_per_second: Some(1),
            timestamp_offset_seconds: Some(0),
            interface_id: 0,
            section,
            linktype: 1,
            original_len: data.len() as u32,
            data,
        }
    };
    let mut v6 = v4(Some(103), 0, inside, other_inside);
    v6.linktype = 101;
    v6.data = vec![0; 48];
    v6.original_len = 48;
    v6.data[0] = 0x60;
    v6.data[5] = 8;
    v6.data[6] = 17;
    v6.data[8..24].copy_from_slice(
        &"::ffff:10.99.0.1"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets(),
    );
    v6.data[24..40].copy_from_slice(
        &"2001:db8::1"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets(),
    );
    v6.data[45] = 8;
    session
        .append_live(vec![
            v4(Some(100), 0, inside, outside),
            v4(Some(101), 0, outside, other_inside),
            v4(Some(101), 0, inside, other_inside),
            v4(Some(102), 0, outside, other_outside),
            v4(None, 0, inside, other_inside),
            v6,
            v4(Some(104), 1, inside, outside),
        ])
        .unwrap();

    let matcher: AddressMatcher = "10.99".parse().unwrap();
    for (direction, ids) in [
        (AddressDirection::Source, vec![0, 2]),
        (AddressDirection::Destination, vec![1, 2]),
        (AddressDirection::Either, vec![0, 1, 2]),
    ] {
        session.set_address_comparison(&matcher, direction).unwrap();
        let scope = PageScope::address_match(matcher.clone(), direction);
        let page = session.packet_page(&PageQuery {
            section: 0,
            scope: scope.clone(),
            start: -1.0,
            end: 4.0,
            text: "10.99".to_owned(),
            offset: 0,
            limit: 10,
        });
        assert_eq!(page.rows.iter().map(|row| row.id).collect::<Vec<_>>(), ids);
        let view = session.track_view(0, &scope, -1.0, 4.0, 5, 10);
        assert_eq!(view.total, ids.len());
        assert_eq!(&*view.protocol_totals, &[("UDP".to_owned(), ids.len() + 1)]);
        let query = FrameQuery {
            section: 0,
            scope: scope.clone(),
            protocol: ProtocolQuery::Exact("UDP"),
            filter: packet_filter::PacketFilterSet::default(),
            text: String::new(),
        };
        assert_eq!(
            session.with_frame_range(&query, -1.0, 4.0, |range| range.ids().collect::<Vec<_>>()),
            ids
        );
        assert_eq!(session.replay_range(1, &scope, None, -1.0, 4.0).count(), 0);
    }
    let scope = PageScope::address_match(matcher.clone(), AddressDirection::Either);
    session
        .append_live(vec![v4(Some(98), 0, inside, other_inside)])
        .unwrap();
    assert_eq!(
        session
            .replay_range(0, &scope, None, -2.0, 3.0)
            .ids()
            .collect::<Vec<_>>(),
        vec![7, 0, 1, 2]
    );
    session.select_section(1);
    assert_eq!(
        session
            .replay_range(1, &scope, None, -1.0, 1.0)
            .ids()
            .collect::<Vec<_>>(),
        vec![6]
    );
    session.select_section(0);
    let ipv6_matcher = "::ffff:a63:0/112".parse::<AddressMatcher>().unwrap();
    session
        .set_address_comparison(&ipv6_matcher, AddressDirection::Source)
        .unwrap();
    let ipv6_scope = PageScope::address_match(ipv6_matcher, AddressDirection::Source);
    assert_eq!(
        session
            .replay_range(0, &ipv6_scope, None, -2.0, 4.0)
            .ids()
            .collect::<Vec<_>>(),
        vec![5]
    );
    session.clear_address_comparison();
    assert_eq!(
        session
            .replay_range(0, &ipv6_scope, None, -2.0, 4.0)
            .count(),
        0
    );
}

#[test]
fn raw_end_offsets_keep_a_compact_prefix_across_the_wide_boundary() {
    let mut offsets = RawEndOffsets::default();
    let boundary = u64::from(u32::MAX);
    offsets.append(vec![0, 0, boundary]);
    assert!(offsets.wide.is_empty());
    offsets.append(vec![boundary, boundary + 1]);
    offsets.append(vec![boundary + 8]);
    assert_eq!(offsets.compact, [0, 0, u32::MAX, u32::MAX]);
    assert_eq!(offsets.wide, [boundary + 1, boundary + 8]);
    assert_eq!(
        (0..7).map(|id| offsets.get(id)).collect::<Vec<_>>(),
        [
            Some(0),
            Some(0),
            Some(boundary),
            Some(boundary),
            Some(boundary + 1),
            Some(boundary + 8),
            None,
        ]
    );
}

#[test]
fn optional_frame_facts_preserve_unknown_gaps_across_sparse_pages() {
    let mut facts = OptionalFrameFacts::default();
    let distant = 500_001;
    assert!(facts.0.is_empty());
    assert_eq!(facts.get(distant), None);
    facts.record(distant, "last");
    facts.record(0, "first");
    facts.record(distant + 1, "next");
    assert_eq!(facts.0.iter().filter(|page| page.is_some()).count(), 2);
    assert_eq!(facts.get(0), Some(&"first"));
    assert_eq!(facts.get(FRAME_FACT_PAGE), None);
    assert_eq!(facts.get(distant - 1), None);
    assert_eq!(facts.get(distant), Some(&"last"));
    assert_eq!(facts.get(distant + 1), Some(&"next"));
    assert_eq!(facts.get(distant + 2), None);
}

#[test]
fn address_match_times_reuse_capacity_and_merge_late_ties() {
    let mut times = AddressMatchTimes::default();
    times.times.reserve(2048);
    let ptr = times.times.as_ptr();
    let mut expected = Vec::new();
    for first in (0..1024usize).step_by(31) {
        let batch: Vec<_> = (first..(first + 31).min(1024))
            .map(|id| (((id * 37) % 29) as f64, id))
            .collect();
        expected.extend(batch.iter().copied());
        expected.sort_unstable_by(|a, b| a.0.total_cmp(&b.0).then(a.1.cmp(&b.1)));
        times.append(batch);
        assert_eq!(times.times, expected);
        assert_eq!(times.times.as_ptr(), ptr);
    }
    times.append(Vec::new());
    assert_eq!(times.times, expected);
    assert_eq!(
        times.range(3.0, 4.0),
        &expected[expected.partition_point(|x| x.0 < 3.0)..expected.partition_point(|x| x.0 < 4.0)]
    );
}

#[test]
fn address_match_times_bounded_growth_when_late_batch_exceeds_capacity() {
    let mut times = AddressMatchTimes::default();
    times.times = (0..1000).map(|id| (id as f64, id)).collect();
    times.times.shrink_to_fit();
    let previous_capacity = times.times.capacity();
    let entries = vec![(0.0, 1000), (0.0, 1001), (500.0, 1002)];
    times.append(entries);
    assert_eq!(times.times.len(), 1003);
    assert!(times.times.capacity() <= previous_capacity + 3 + 1000 / 16);
    assert!(times.times.windows(2).all(|w| w[0]
        .0
        .total_cmp(&w[1].0)
        .then(w[0].1.cmp(&w[1].1))
        .is_le()));
    assert_eq!(&times.times[..3], &[(0.0, 0), (0.0, 1000), (0.0, 1001)]);
}

#[test]
fn recorded_formats_preserve_all_fields_after_lookup_eviction() {
    use protocol_analyzer_core::{Observation, SourceMetadata};
    let raw = sample().raw(0).unwrap();
    let mut session = Session::new_live(SourceMetadata {
        backend: "format eviction test".into(),
        interface: None,
        clock: None,
    })
    .unwrap();
    let frame = |i: u32| Observation {
        interface_id: i,
        linktype: 1,
        timestamp_ticks: Some(u64::from(i)),
        ticks_per_second: Some(1_000_000),
        timestamp_offset_seconds: Some(-i64::from(i)),
        section: 0,
        original_len: raw.len() as u32,
        data: raw.clone(),
    };
    session
        .append_live(
            (0..4_100)
                .map(frame)
                .chain(std::iter::once(frame(0)))
                .collect(),
        )
        .unwrap();
    for i in 0..4_100 {
        assert_eq!(session.packet_interface(i), Some(i as u32));
        assert_eq!(session.packet_linktype(i), Some(1));
        assert_eq!(
            session.packet_timestamp_ns(i),
            Some(i as i128 * 1_000 - i as i128 * 1_000_000_000)
        );
        assert_eq!(session.raw(i).unwrap(), raw);
    }
    assert_eq!(session.packet_interface(4_100), Some(0));
    assert_eq!(session.packet_timestamp_ns(4_100), Some(0));
}

#[test]
fn mixed_sections_interfaces_and_clocks_survive_import_save_and_selection() {
    use packet_filter::{PacketFilterSet, TextMatchMemo};
    fn block(file: &mut Vec<u8>, kind: u32, body: &[u8]) {
        assert_eq!(body.len() % 4, 0);
        let length = (body.len() + 12) as u32;
        file.extend_from_slice(&kind.to_le_bytes());
        file.extend_from_slice(&length.to_le_bytes());
        file.extend_from_slice(body);
        file.extend_from_slice(&length.to_le_bytes());
    }
    fn section(file: &mut Vec<u8>) {
        let mut body = Vec::new();
        body.extend_from_slice(&0x1a2b3c4du32.to_le_bytes());
        body.extend_from_slice(&1u16.to_le_bytes());
        body.extend_from_slice(&0u16.to_le_bytes());
        body.extend_from_slice(&(-1i64).to_le_bytes());
        block(file, 0x0a0d0d0a, &body);
    }
    fn interface(file: &mut Vec<u8>, linktype: u16, resolution: u8, offset: i64) {
        let mut body = Vec::new();
        body.extend_from_slice(&linktype.to_le_bytes());
        body.extend_from_slice(&0u16.to_le_bytes());
        body.extend_from_slice(&65535u32.to_le_bytes());
        body.extend_from_slice(&9u16.to_le_bytes());
        body.extend_from_slice(&1u16.to_le_bytes());
        body.extend_from_slice(&[resolution, 0, 0, 0]);
        body.extend_from_slice(&14u16.to_le_bytes());
        body.extend_from_slice(&8u16.to_le_bytes());
        body.extend_from_slice(&offset.to_le_bytes());
        body.extend_from_slice(&0u32.to_le_bytes());
        block(file, 1, &body);
    }
    fn frame(file: &mut Vec<u8>, interface: u32, ticks: u64, raw: &[u8]) {
        let mut body = Vec::new();
        body.extend_from_slice(&interface.to_le_bytes());
        body.extend_from_slice(&((ticks >> 32) as u32).to_le_bytes());
        body.extend_from_slice(&(ticks as u32).to_le_bytes());
        body.extend_from_slice(&(raw.len() as u32).to_le_bytes());
        body.extend_from_slice(&(raw.len() as u32).to_le_bytes());
        body.extend_from_slice(raw);
        body.resize((body.len() + 3) & !3, 0);
        block(file, 6, &body);
    }
    let raw = sample().raw(0).unwrap();
    let mut input = Vec::new();
    section(&mut input);
    interface(&mut input, 1, 6, -3);
    interface(&mut input, 147, 9, 10);
    frame(&mut input, 0, 1_000_000, &raw);
    frame(&mut input, 1, 2_000_000_000, &raw);
    section(&mut input);
    interface(&mut input, 1, 3, 4);
    frame(&mut input, 0, 3_000, &raw);
    let folder = ImportTestFolder::new();
    let original = folder.0.join("mixed.pcapng");
    let saved = folder.0.join("saved.pcapng");
    let selected = folder.0.join("selected.pcapng");
    std::fs::write(&original, &input).unwrap();
    let session = open(&original).unwrap();
    assert_eq!(session.packets.len(), 3);
    assert_eq!(
        session
            .packets
            .iter()
            .map(|p| p.section)
            .collect::<Vec<_>>(),
        [0, 0, 1]
    );
    assert_eq!(
        (
            session.packet_interface(0),
            session.packet_interface(1),
            session.packet_interface(2)
        ),
        (Some(0), Some(1), Some(0))
    );
    assert_eq!(
        (
            session.packet_linktype(0),
            session.packet_linktype(1),
            session.packet_linktype(2)
        ),
        (Some(1), Some(147), Some(1))
    );
    assert_eq!(
        (
            session.packet_timestamp_ns(0),
            session.packet_timestamp_ns(1),
            session.packet_timestamp_ns(2)
        ),
        (
            Some(-2_000_000_000),
            Some(12_000_000_000),
            Some(7_000_000_000)
        )
    );
    let flow = protocol_analyzer_core::inspect_transport(1, &raw)
        .unwrap()
        .flow_key(0, 0);
    let filter = PacketFilterSet::for_transport_flow(flow);
    let mut text = TextMatchMemo::default();
    assert_eq!(
        (0..3)
            .filter(|&id| filter.matches(&session, id, &mut text))
            .collect::<Vec<_>>(),
        [0]
    );
    session.save_new(&saved).unwrap();
    assert_eq!(std::fs::read(&saved).unwrap(), input);
    let reopened = open(&saved).unwrap();
    for id in 0..3 {
        assert_eq!(reopened.raw(id).unwrap(), session.raw(id).unwrap());
        assert_eq!(reopened.packet_linktype(id), session.packet_linktype(id));
        assert_eq!(reopened.packet_interface(id), session.packet_interface(id));
        assert_eq!(
            reopened.packet_timestamp_ns(id),
            session.packet_timestamp_ns(id)
        );
        assert_eq!(
            format!("{:?}", reopened.fields(id).unwrap()),
            format!("{:?}", session.fields(id).unwrap())
        );
    }
    session
        .selection_export_source(vec![0, 2])
        .unwrap()
        .write_new(&selected)
        .unwrap();
    let subset = open(&selected).unwrap();
    assert_eq!(subset.packets.len(), 2);
    assert_eq!(subset.raw(0).unwrap(), raw);
    assert_eq!(subset.raw(1).unwrap(), raw);
    assert_eq!(subset.packet_timestamp_ns(0), Some(-2_000_000_000));
    assert_eq!(subset.packet_timestamp_ns(1), Some(7_000_000_000));
}

#[test]
fn endpoint_side_keeps_inline_overflow_and_wide_ids_in_original_order() {
    use std::collections::BTreeMap;
    let addresses: Vec<Address> = [
        "02:00:00:00:00:01",
        "192.0.2.1",
        "2001:db8::1",
        "198.51.100.10",
    ]
    .iter()
    .map(|value| value.parse().unwrap())
    .collect();
    let mut ids = BTreeMap::new();
    let mut interned = Vec::new();
    let row = intern_endpoints(
        &(addresses.clone(), addresses.clone()),
        &mut ids,
        &mut interned,
    );
    assert_eq!(row.source.ids().collect::<Vec<_>>(), [0, 1, 2, 3]);
    assert_eq!(row.destination.ids().collect::<Vec<_>>(), [0, 1, 2, 3]);
    assert_eq!(interned, addresses);
    assert!(row.source.overflow.is_some());
    assert!(row
        .source
        .contains_range(&interned, &addresses[2], &addresses[2]));
    let mut far = BTreeMap::new();
    far.insert(addresses[0].clone(), u32::MAX as usize);
    let row = intern_endpoints(
        &(vec![addresses[0].clone()], Vec::new()),
        &mut far,
        &mut Vec::new(),
    );
    assert_eq!(row.source.ids().collect::<Vec<_>>(), [u32::MAX as usize]);
}

#[test]
fn unknown_application_postings_share_then_materialize_per_section() {
    use protocol_analyzer_core::{
        pktap::ProcessIdentity, Observation, ObservedFrame, SourceMetadata,
    };
    use session_worker::PageScope;

    let mut session = Session::new_live(SourceMetadata {
        backend: "unknown postings".into(),
        interface: None,
        clock: None,
    })
    .unwrap();
    let udp = sample().raw(0).unwrap();
    let mut icmp = udp.clone();
    icmp[23] = 1;
    icmp[34..42].copy_from_slice(&[8, 0, 0, 0, 0, 1, 0, 1]);
    let process = ProcessIdentity {
        pid: Some(101),
        name: Some("sender".into()),
    };
    // 0: unknown; 1: effective only; 2: primary.
    let frame = |time: Option<u64>, section, data: &[u8], kind| ObservedFrame {
        observation: Observation {
            timestamp_ticks: time,
            ticks_per_second: time.map(|_| 1),
            timestamp_offset_seconds: Some(0),
            interface_id: 0,
            section,
            linktype: 1,
            original_len: data.len() as u32,
            data: data.to_vec(),
        },
        attribution: match kind {
            1 => Some(ProcessAttribution {
                process: None,
                effective_process: Some(process.clone()),
            }),
            2 => Some(ProcessAttribution {
                process: Some(process.clone()),
                effective_process: None,
            }),
            _ => None,
        },
        direction: None,
    };
    session
        .append_live_evidenced(vec![
            frame(Some(10), 0, &udp, 0),
            frame(Some(11), 0, &icmp, 0),
            frame(Some(12), 0, &udp, 0),
            frame(Some(13), 0, &icmp, 1),
            frame(None, 0, &udp, 2),
            frame(Some(10), 1, &udp, 0),
        ])
        .unwrap();
    let idx = &session.index[&0];
    assert!(!idx.unknown_materialized);
    assert!(std::ptr::eq(idx.unknown_app_times(), &idx.times));
    let protocols = idx.application_protocol_times(&None).unwrap();
    assert!(std::ptr::eq(protocols, &idx.protocol_times));
    assert!(std::ptr::eq(&protocols["UDP"], &idx.protocol_times["UDP"]));
    assert!(matches!(&idx.protocol_times["UDP"], TimePostings::Compact(ids) if ids.len() == 2));
    assert_eq!(idx.unknown_apps.len(), 0);
    assert!(!idx.app_protocol_times.contains_key(&None));
    assert_eq!(
        session
            .app_indices(0, None, -100.0, 100.0)
            .collect::<Vec<_>>(),
        [0, 1, 2, 3]
    );
    assert_eq!(session.untimed_indices(0), [4]);
    let effective = AppKey {
        effective: true,
        pid: Some(101),
        name: Some("sender".into()),
    };
    assert_eq!(
        session
            .app_indices(0, Some(&effective), -100.0, 100.0)
            .collect::<Vec<_>>(),
        [3]
    );
    assert_eq!(
        session
            .replay_range(0, &PageScope::Application(None), Some("UDP"), -100.0, 100.0)
            .ids()
            .collect::<Vec<_>>(),
        [0, 2]
    );

    // One batch contains a late unknown, then the first timed primary, then
    // another unknown. Earlier section data must be copied exactly once.
    session
        .append_live_evidenced(vec![
            frame(Some(9), 0, &udp, 0),
            frame(Some(8), 0, &icmp, 2),
            frame(Some(14), 0, &udp, 0),
            frame(Some(11), 1, &icmp, 0),
        ])
        .unwrap();
    let idx = &session.index[&0];
    assert!(idx.unknown_materialized);
    assert!(!std::ptr::eq(idx.unknown_app_times(), &idx.times));
    assert_eq!(
        session
            .app_indices(0, None, -100.0, 100.0)
            .collect::<Vec<_>>(),
        [6, 0, 1, 2, 3, 8]
    );
    assert_eq!(
        session
            .replay_range(0, &PageScope::Application(None), Some("UDP"), -100.0, 100.0)
            .ids()
            .collect::<Vec<_>>(),
        [6, 0, 2, 8]
    );
    let primary = AppKey {
        effective: false,
        pid: Some(101),
        name: Some("sender".into()),
    };
    assert_eq!(
        session
            .app_indices(0, Some(&primary), -100.0, 100.0)
            .collect::<Vec<_>>(),
        [7]
    );
    let other = &session.index[&1];
    assert!(!other.unknown_materialized);
    assert!(std::ptr::eq(other.unknown_app_times(), &other.times));
    assert_eq!(
        session
            .app_indices(1, None, -100.0, 100.0)
            .collect::<Vec<_>>(),
        [5, 9]
    );
}

#[test]
fn imported_unknown_protocol_postings_share_global_indexes() {
    use protocol_analyzer_core::{Capture, Knowledge, Observation, SourceMetadata, StopReason};
    let udp = sample().raw(0).unwrap();
    let mut icmp = udp.clone();
    icmp[23] = 1;
    icmp[34..42].copy_from_slice(&[8, 0, 0, 0, 0, 1, 0, 1]);
    let observations = [udp.clone(), icmp, udp]
        .into_iter()
        .enumerate()
        .map(|(i, data)| Observation {
            timestamp_ticks: Some((3 - i) as u64),
            ticks_per_second: Some(1),
            timestamp_offset_seconds: Some(0),
            interface_id: 0,
            section: 0,
            linktype: 1,
            original_len: data.len() as u32,
            data,
        })
        .collect();
    let capture = Capture::from_observations(
        observations,
        SourceMetadata {
            backend: "import fixture".into(),
            interface: None,
            clock: None,
        },
        StopReason::Completed,
        Knowledge::Unknown,
        Knowledge::Unknown,
    )
    .unwrap();
    let session = from_capture(capture);
    let idx = &session.index[&0];
    assert!(!idx.unknown_materialized);
    assert!(std::ptr::eq(idx.unknown_app_times(), &idx.times));
    assert!(std::ptr::eq(
        idx.application_protocol_times(&None).unwrap(),
        &idx.protocol_times
    ));
    assert_eq!(
        session.app_indices(0, None, 0.0, 5.0).collect::<Vec<_>>(),
        [2, 1, 0]
    );
}
