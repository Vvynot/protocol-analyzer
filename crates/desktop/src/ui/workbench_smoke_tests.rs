use super::*;

#[test]
fn recorded_names_are_exact_and_exclude_unattributed_and_effective_only() {
    let key = |name: Option<&str>, pid, effective| {
        Some(source::AppKey {
            name: name.map(str::to_owned),
            pid,
            effective,
        })
    };
    let names = recorded_process_names(&[
        None,
        key(None, Some(4), false),
        key(Some(""), Some(5), false),
        key(Some("browser"), Some(10), false),
        key(Some("browser"), Some(11), false),
        key(Some("Browser"), Some(12), false),
        key(Some("other"), Some(13), true),
    ]);
    assert_eq!(
        names.into_iter().collect::<Vec<_>>(),
        vec!["Browser", "browser"]
    );
    let portable = PacketFilterSet::new(
        FilterMode::All,
        vec![FilterCondition {
            relation: FilterRelation::Is,
            predicate: FilterPredicate::ProcessName("browser".into()),
        }],
    )
    .unwrap();
    assert!(!recording_bound_filter(&portable));
    let pid = PacketFilterSet::new(
        FilterMode::All,
        vec![FilterCondition {
            relation: FilterRelation::Is,
            predicate: FilterPredicate::ProcessId(10),
        }],
    )
    .unwrap();
    assert!(recording_bound_filter(&pid));
}

#[test]
fn matching_overlay_keeps_original_indexed_timeline_and_respects_replay_cutoff() {
    let session = source::sample();
    let section = session.active_section;
    let bounds = session
        .time_bounds(section)
        .expect("sample has timed frames");
    let end = bounds.1.next_up();
    let scope = PageScope::Overall;
    let before = session.track_view(section, &scope, bounds.0, end, 40, 100);
    let filter = PacketFilterSet::new(
        FilterMode::All,
        vec![FilterCondition {
            relation: FilterRelation::Is,
            predicate: FilterPredicate::Protocol("UDP".into()),
        }],
    )
    .unwrap();
    let query = FrameQuery {
        section,
        scope: scope.clone(),
        protocol: ProtocolQuery::All,
        text: String::new(),
        filter,
    };
    let frames = session.with_frame_range(&query, bounds.0, end, |range| {
        range.ids().collect::<Vec<_>>()
    });
    assert!(!frames.is_empty());
    let first = frames[0];
    let time = session.packets[first].time;
    let selected = session.with_frame_range(&query, bounds.0, end, |range| {
        range
            .through(time, Some((time, first)))
            .ids()
            .collect::<Vec<_>>()
    });
    assert_eq!(selected.last(), Some(&first));
    let ctx = egui::Context::default();
    let output = ctx.run(
        egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(800.0, 300.0))),
            ..Default::default()
        },
        |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                let row = Rect::from_min_size(ui.min_rect().min, Vec2::new(600.0, 100.0));
                paint_filter_overlay(
                    ui,
                    &session,
                    &query,
                    row,
                    (bounds.0, end),
                    None,
                    20.0,
                    Some(IndexedReplay {
                        playhead: time,
                        cursor: Some((time, first)),
                    }),
                );
            });
        },
    );
    assert!(output.shapes.iter().any(
        |shape| matches!(&shape.shape, egui::Shape::Text(text) if text.galley.text() == "筛选匹配")
    ));
    let after = session.track_view(section, &scope, bounds.0, end, 40, 100);
    assert_eq!(
        before.protocol_bins, after.protocol_bins,
        "overlay must not replace the original timeline"
    );
    assert_eq!(before.total, after.total);
}

#[test]
fn name_summary_matches_indexed_members_and_its_exact_scope() {
    let capture = protocol_analyzer_core::Capture::from_bytes(
        include_bytes!("../../../../fixtures/coursework_attribution.pcapng").to_vec(),
    )
    .unwrap();
    let mut session = source::from_capture(capture);
    let section = session.active_section;
    let keys: Vec<_> = session.application_catalog_keys(section).cloned().collect();
    let name = recorded_process_names(&keys)
        .into_iter()
        .next()
        .expect("fixture has named process");
    let members: Vec<_> = keys
        .into_iter()
        .filter(|key| {
            key.as_ref()
                .is_some_and(|key| !key.effective && key.name.as_deref() == Some(&name))
        })
        .collect();
    let bounds = session.time_bounds(section).unwrap();
    let range = (bounds.0, bounds.1.next_up());
    let summary = recorded_name_view(&session, &members, range, 32).unwrap();
    let expected: usize = members
        .iter()
        .map(|key| {
            session.track_view_count(
                section,
                &PageScope::Application(key.clone()),
                range.0,
                range.1,
            )
        })
        .sum();
    assert_eq!(summary.total, expected);
    let name_filter = PacketFilterSet::new(
        FilterMode::All,
        vec![FilterCondition {
            relation: FilterRelation::Is,
            predicate: FilterPredicate::ProcessName(name),
        }],
    )
    .unwrap();
    session.set_custom_track(17, name_filter);
    session.set_custom_track_demand([17]);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    while !session.custom_track_ready(17) && std::time::Instant::now() < deadline {
        session.prepare_custom_tracks(
            std::time::Instant::now() + std::time::Duration::from_millis(10),
        );
    }
    assert!(session.custom_track_ready(17));
    let exact = session.track_view(section, &PageScope::Custom(17), range.0, range.1, 32, 1024);
    assert_eq!(summary.total, exact.total);
    assert_eq!(summary.protocol_bins, exact.protocol_bins);
}
