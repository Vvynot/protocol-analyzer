use super::*;

fn test_packet_page(ctx: &egui::Context, app: &Analyzer) {
    ctx.style_mut(|style| style.animation_time = 0.0);
    workbench_integration::set_packets(ctx, app.session_generation, true);
    ctx.data_mut(|data| {
        data.insert_temp(
            egui::Id::new(("workbench-initial-page", app.session_generation)),
            true,
        )
    });
}

fn test_expand_process_names(ctx: &egui::Context, app: &Analyzer) {
    for key in app
        .session
        .application_catalog_keys(app.session.active_section)
        .flatten()
    {
        if let Some(name) = &key.name {
            ctx.data_mut(|data| {
                data.insert_temp(
                    egui::Id::new(("recorded-name-expanded", app.session_generation, name)),
                    true,
                )
            });
        }
    }
}

fn visible_pid_lane(output: &egui::FullOutput, minimum_width: f32) -> Rect {
    let pid_rows: Vec<_> = output
        .shapes
        .iter()
        .filter_map(|shape| match &shape.shape {
            egui::Shape::Text(text)
                if text.galley.text().starts_with("PID ") && shape.clip_rect.contains(text.pos) =>
            {
                Some(text.pos)
            }
            _ => None,
        })
        .collect();
    output
        .shapes
        .iter()
        .find_map(|shape| match &shape.shape {
            egui::Shape::Rect(rect)
                if (rect.rect.height() - TRACK_ROW_HEIGHT).abs() < 0.1
                    && rect.rect.width() > minimum_width
                    && pid_rows.iter().any(|point| rect.rect.contains(*point)) =>
            {
                let visible = rect.rect.intersect(shape.clip_rect);
                (visible.height() > 20.0).then_some(visible)
            }
            _ => None,
        })
        .expect("visible expanded PID lane")
}

fn test_text_filter(app: &mut Analyzer, text: &str) {
    let mut conditions = app
        .packet_filters
        .conditions()
        .iter()
        .filter(|c| !matches!(c.predicate, FilterPredicate::TextContains(_)))
        .cloned()
        .collect::<Vec<_>>();
    if !text.trim().is_empty() {
        conditions.push(FilterCondition {
            relation: FilterRelation::Is,
            predicate: FilterPredicate::TextContains(text.into()),
        });
    }
    app.packet_filters = PacketFilterSet::new(FilterMode::All, conditions).unwrap();
}

fn test_protocol_filter(app: &mut Analyzer, predicate: FilterPredicate) {
    let mut conditions = app
        .packet_filters
        .conditions()
        .iter()
        .filter(|c| {
            !matches!(
                c.predicate,
                FilterPredicate::Protocol(_) | FilterPredicate::Icmpv4(_)
            )
        })
        .cloned()
        .collect::<Vec<_>>();
    conditions.push(FilterCondition {
        relation: FilterRelation::Is,
        predicate,
    });
    app.packet_filters = PacketFilterSet::new(FilterMode::All, conditions).unwrap();
}

fn add_address_test_track(
    app: &mut Analyzer,
    name: &str,
    matcher: &str,
    direction: source::AddressDirection,
) -> u64 {
    let filter = PacketFilterSet::from_rows(vec![vec![FilterCondition {
        relation: FilterRelation::Is,
        predicate: FilterPredicate::Address {
            direction,
            matcher: matcher.parse().unwrap(),
        },
    }]])
    .unwrap();
    let id = app.add_custom_track(name.into(), filter);
    assert!(app
        .session
        .prepare_custom_tracks(Instant::now() + std::time::Duration::from_secs(1)));
    id
}

fn settle_test_query(app: &mut Analyzer) {
    for _ in 0..30 {
        if !app.packet_query_pending() {
            return;
        }
        app.advance_frame_query(&egui::Context::default());
    }
    panic!("small fixture filter did not settle");
}

#[test]
fn idle_track_visibility_preserves_selected_pinned_unknown_and_toggle_states() {
    assert!(!show_track_for_view(false, false, false, Some(0)));
    assert!(show_track_for_view(true, false, false, Some(0)));
    assert!(show_track_for_view(false, true, false, Some(0)));
    assert!(show_track_for_view(false, false, true, Some(0)));
    assert!(show_track_for_view(false, false, false, None));
    assert!(show_track_for_view(false, false, false, Some(1)));
}

#[test]
fn indexed_track_activity_uses_scope_and_half_open_viewport_bounds() {
    let mut session = source::sample();
    let overall = PageScope::Overall;
    let udp = PageScope::Protocol("UDP".into());
    assert_eq!(session.track_view_count(0, &overall, 0.0, 0.1), 1);
    assert_eq!(session.track_view_count(0, &overall, 0.1, 0.1), 0);
    assert_eq!(session.track_view_count(0, &udp, 0.0, 0.1), 1);
    assert_eq!(session.track_view_count(0, &udp, 0.1, 0.2), 1);

    let custom_id = 77;
    session.set_custom_track(custom_id, PacketFilterSet::default());
    assert!(session.prepare_custom_tracks(Instant::now() + std::time::Duration::from_secs(1)));
    let custom = PageScope::Custom(custom_id);
    assert_eq!(session.track_view_count(0, &custom, 0.0, 0.1), 1);
    assert_eq!(session.track_view_count(0, &custom, 0.1, 0.2), 1);
}

#[test]
fn display_activity_range_includes_rightmost_packets_without_reaching_offscreen() {
    let mut session = source::sample();
    let coverage = session.time_bounds(0);
    let scope = PageScope::Overall;

    let one_frame = track_activity_range((0.0, 0.0), coverage).unwrap();
    assert_eq!(
        session.track_view_count(0, &scope, one_frame.0, one_frame.1),
        1
    );

    let exact_right = track_activity_range((0.0, 0.1), coverage).unwrap();
    assert_eq!(
        session.track_view_count(0, &scope, exact_right.0, exact_right.1),
        2
    );

    let latest = coverage.unwrap().1;
    let latest_frame = track_activity_range((latest, latest), coverage).unwrap();
    assert_eq!(
        session.track_view_count(0, &scope, latest_frame.0, latest_frame.1),
        1
    );

    assert!(track_activity_range((latest.next_up(), latest + 1.0), coverage).is_none());
}

#[test]
fn visible_idle_custom_track_keeps_its_ready_index_demanded() {
    let mut app = test_app();
    app.session = source::sample();
    app.view = (0.0, 1.0);
    let filter = PacketFilterSet::from_rows(vec![vec![FilterCondition {
        relation: FilterRelation::Is,
        predicate: FilterPredicate::Address {
            direction: source::AddressDirection::Either,
            matcher: "203.0.113.1".parse().unwrap(),
        },
    }]])
    .unwrap();
    let id = app.add_custom_track("空轨道".into(), filter);
    assert!(app
        .session
        .prepare_custom_tracks(Instant::now() + std::time::Duration::from_secs(1)));
    assert!(app.session.custom_track_ready(id));
    assert_eq!(
        app.session
            .track_view_count(0, &PageScope::Custom(id), 0.0, 1.0),
        0
    );

    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    let mut frame = eframe::Frame::_new_kittest();
    ctx.run(
        egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(780.0, 560.0))),
            ..Default::default()
        },
        |ctx| eframe::App::update(&mut app, ctx, &mut frame),
    );

    assert!(app
        .indexed_lanes
        .iter()
        .any(|lane| lane.scope == PageScope::Custom(id)));
    assert!(app.session.custom_track_ready(id));
}

fn attributed_test_frame(
    observation: protocol_analyzer_core::Observation,
) -> protocol_analyzer_core::ObservedFrame {
    use protocol_analyzer_core::pktap::{ProcessAttribution, ProcessIdentity};
    protocol_analyzer_core::ObservedFrame {
        observation,
        attribution: Some(ProcessAttribution {
            process: Some(ProcessIdentity {
                pid: Some(141),
                name: Some("test-process".into()),
            }),
            effective_process: None,
        }),
        direction: None,
    }
}

#[test]
fn workspace_header_switches_remote_without_resetting_local_state() {
    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    let mut app = test_app();
    app.view = (1.0, 5.0);
    app.selection = Some((2.0, 3.0));
    app.track_scope = TrackScope::App(None);
    app.drawer_open = true;
    app.show_settings = true;
    let render = |app: &mut Analyzer, events| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(780.0, 560.0))),
                events,
                ..Default::default()
            },
            |ctx| app.workspace_header(ctx),
        )
    };
    let pointer = |pos, pressed| egui::Event::PointerButton {
        pos,
        button: egui::PointerButton::Primary,
        pressed,
        modifiers: egui::Modifiers::NONE,
    };
    for (label, remote) in [("远端", true), ("本机", false)] {
        let output = render(&mut app, vec![]);
        let label_x = |wanted: &str| {
            output
                .shapes
                .iter()
                .find_map(|shape| match &shape.shape {
                    egui::Shape::Text(text) if text.galley.text() == wanted => Some(text.pos.x),
                    _ => None,
                })
                .expect("visible navigation label")
        };
        assert!(label_x("本机") < label_x("远端") && label_x("远端") < label_x("设置"));
        let pos = output
            .shapes
            .iter()
            .find_map(|shape| match &shape.shape {
                egui::Shape::Text(text) if text.galley.text() == label => {
                    Some(text.galley.rect.translate(text.pos.to_vec2()).center())
                }
                _ => None,
            })
            .expect("header switch");
        render(
            &mut app,
            vec![egui::Event::PointerMoved(pos), pointer(pos, true)],
        );
        render(&mut app, vec![pointer(pos, false)]);
        assert_eq!(app.remote.open, remote);
        assert!(!app.drawer_open);
        assert!(!app.show_settings);
        let after = render(&mut app, vec![]);
        let has_text = |wanted: &str| {
            after.shapes.iter().any(|shape| matches!(&shape.shape, egui::Shape::Text(text) if text.galley.text() == wanted))
        };
        assert!(has_text("文件"));
        assert_eq!(app.view, (1.0, 5.0));
        assert_eq!(app.selection, Some((2.0, 3.0)));
        assert!(matches!(app.track_scope, TrackScope::App(None)));
    }
}

#[test]
fn separate_source_rules_survive_switches_and_preference_roundtrip() {
    let filter = |name: &str| PacketFilterSet::new(FilterMode::All, vec![FilterCondition {
        relation: FilterRelation::Is,
        predicate: FilterPredicate::TextContains(name.into()),
    }]).unwrap();
    let mut local = test_app();
    let mut remote = test_app();
    remote.remote.open = true;
    remote.workspace_remote = true;
    let mut local_prefs = workbench_preferences::WorkbenchPreferences::default();
    let mut remote_prefs = workbench_preferences::WorkbenchPreferences::default();
    local.add_custom_track("本机已有".into(), filter("local"));
    local.merge_portable_preferences(&mut local_prefs);
    let local_before = workbench_preferences::encode(&local_prefs).unwrap();
    remote.merge_portable_preferences(&mut remote_prefs);
    assert_eq!(workbench_preferences::encode(&local_prefs).unwrap(), local_before);
    remote.add_custom_track("远端新增".into(), filter("remote"));
    remote.merge_portable_preferences(&mut remote_prefs);
    local.add_custom_track("本机新增".into(), filter("more"));
    local.merge_portable_preferences(&mut local_prefs);
    let local_reopened = workbench_preferences::decode(&workbench_preferences::encode(&local_prefs).unwrap()).unwrap();
    let remote_reopened = workbench_preferences::decode(&workbench_preferences::encode(&remote_prefs).unwrap()).unwrap();
    assert_eq!(local_reopened.rules.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(), vec!["本机已有", "本机新增"]);
    assert_eq!(remote_reopened.rules.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(), vec!["远端新增"]);
}

#[test]
fn remote_terminal_quality_and_stop_reason_survive_pcapng_export() {
    use protocol_analyzer_core::{Capture, Knowledge, Observation, SourceMetadata, StopReason};
    let cases = [
        ("stopped", None, None, Knowledge::Unknown, StopReason::Completed, true),
        ("stopped", Some(0), Some("requested"), Knowledge::Known(0), StopReason::UserStopped, true),
        ("stopped", Some(7), Some("limit"), Knowledge::Known(7), StopReason::Completed, true),
        ("failed", Some(3), Some("requested"), Knowledge::Known(3), StopReason::Failed("远端会话状态：failed".into()), false),
        ("interrupted", None, None, Knowledge::Unknown, StopReason::Failed("远端会话状态：interrupted".into()), false),
    ];
    for (index, (state, kernel, reason, expected, stop, complete)) in cases.into_iter().enumerate() {
        let metadata = SourceMetadata { backend: "fixture remote".into(), interface: Some("lo".into()), clock: None };
        let mut session = Session::new_live(metadata).unwrap();
        let data = source::sample().raw(0).unwrap();
        session.append_live(vec![Observation {
            timestamp_ticks: Some(42), ticks_per_second: Some(1_000_000),
            timestamp_offset_seconds: Some(0), interface_id: 0, section: 0,
            linktype: 1, original_len: data.len() as u32 + 1, data,
        }]).unwrap();
        let stats = crate::remote::RemoteCaptureStats {
            kernel_dropped: kernel, truncated: Some(1), observed_uncommitted: Some(2),
            stop_reason: reason.map(str::to_owned),
        };
        let (actual_complete, status) = finish_remote_snapshot(&mut session, state, Some(&stats));
        assert_eq!(actual_complete, complete);
        assert_eq!(session.capture_quality().dropped, expected);
        assert_eq!(session.capture_quality().application_dropped, Knowledge::Unknown);
        assert_eq!(session.capture_quality().filtered, Knowledge::Unknown);
        assert_eq!(session.capture_quality().truncated, 1);
        assert!(status.contains("已读取帧截断 1") && status.contains("已观测但未提交 2 帧"));
        if kernel == Some(0) { assert!(status.contains("内核丢包 0")); }
        if kernel.is_none() { assert!(status.contains("内核丢包未知")); }
        let path = std::env::temp_dir().join(format!("pa-remote-quality-{}-{index}.pcapng", std::process::id()));
        session.save_new(&path).unwrap();
        let reopened = Capture::open(&path).unwrap();
        assert_eq!(reopened.quality.dropped, expected);
        assert_eq!(reopened.quality.application_dropped, Knowledge::Unknown);
        assert_eq!(reopened.quality.filtered, Knowledge::Unknown);
        assert_eq!(format!("{:?}", reopened.stop_reason), format!("{:?}", Some(stop)));
        std::fs::remove_file(path).unwrap();
    }
    assert!(!remote_snapshot_ready(Some(false), 1, 1, false));
    assert!(!remote_snapshot_ready(None, 1, 1, false));
    assert!(!remote_snapshot_ready(Some(true), 2, 1, false));
    assert!(!remote_snapshot_ready(Some(true), 1, 1, true));
    assert!(remote_snapshot_ready(Some(true), 1, 1, false));
    let mut app = test_app();
    app.status = "远端连接中断；已完整读取的已停止会话仍可离线查看和保存".into();
    let mut needs_restore = true;
    restore_frozen_remote_status(&mut app, true, Some("远端会话已停止；内核丢包 0"), &mut needs_restore);
    assert!(app.remote_complete && app.status.contains("内核丢包 0"));
    assert!(!needs_restore);
    for message in ["保存成功", "保存失败"] {
        app.status = message.into();
        // Saving may occur while disconnected, before the next reconnect.
        needs_restore = true;
        restore_frozen_remote_status(&mut app, true, Some("远端会话已停止；内核丢包 0"), &mut needs_restore);
        assert_eq!(app.status, message);
    }
    needs_restore = true;
    app.status = "未选择有效远端会话；当前显示上一次读取的数据".into();
    restore_frozen_remote_status(&mut app, false, Some("远端会话异常结束"), &mut needs_restore);
    assert!(!app.remote_complete && app.status.contains("异常结束"));
}

#[test]
fn remote_batch_frame_budget_limits_work_without_starving_first_batch() {
    use std::time::Duration;
    assert!(may_drain_remote_batch(0, Duration::from_millis(20)));
    assert!(may_drain_remote_batch(1, Duration::from_micros(3_999)));
    assert!(!may_drain_remote_batch(1, Duration::from_millis(4)));
    assert!(!may_drain_remote_batch(2, Duration::ZERO));
}

#[test]
fn remote_appending_disables_replay_without_changing_local_capture_state() {
    let mut app = test_app();
    assert!(!app.capture_busy());
    app.remote_appending = true;
    assert!(app.view_is_appending());
    assert!(!app.can_replay());
    assert!(!app.capture_busy());
    app.remote_appending = false;
    assert!(!app.view_is_appending());
}

#[test]
fn compact_protocol_legend_stays_inside_pane_and_track_matches_main_chart() {
    let ctx = egui::Context::default();
    ctx.set_pixels_per_point(1.3);
    theme::install_numeric_font(&ctx);
    let fixture =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/coursework_attribution.pcapng");
    let original = source::open(&fixture).unwrap();
    let mut session = Session::new_live(protocol_analyzer_core::SourceMetadata {
        backend: "legend fixture".into(),
        interface: None,
        clock: None,
    })
    .unwrap();
    let make = |bytes: Vec<u8>, tick| {
        attributed_test_frame(protocol_analyzer_core::Observation {
            timestamp_ticks: Some(tick),
            ticks_per_second: Some(1),
            timestamp_offset_seconds: Some(0),
            interface_id: 0,
            section: 0,
            linktype: 1,
            original_len: bytes.len() as u32,
            data: bytes,
        })
    };
    let mut frames: Vec<_> = (0..original.packets.len())
        .map(|i| make(original.raw(i).unwrap(), i as u64))
        .collect();
    let mut ipv6 = vec![0u8; 14 + 40 + 8];
    ipv6[12..14].copy_from_slice(&[0x86, 0xdd]);
    ipv6[14] = 0x60;
    ipv6[18..20].copy_from_slice(&8u16.to_be_bytes());
    ipv6[20] = 58;
    ipv6[21] = 64;
    ipv6[54] = 128;
    frames.push(make(ipv6, 7));
    session.append_live_evidenced(frames).unwrap();
    let mut app = test_app();
    app.load(session, "legend fixture".into());
    let counts = app
        .session
        .protocol_counts(app.session.active_section)
        .unwrap()
        .clone();
    for name in ["TCP", "UDP", "ICMP", "ICMPv6", "ARP"] {
        assert!(
            counts.get(name).copied().unwrap_or(0) > 0,
            "fixture missing {name}"
        );
    }
    let mut pane_right = 0.0;
    let mut render = || {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(780.0, 560.0))),
                ..Default::default()
            },
            |ctx| {
                let pane = egui::Frame::new().inner_margin(egui::Margin::same(12));
                egui::SidePanel::right("compact-legend-results")
                    .exact_width(780.0 * 0.382)
                    .resizable(false)
                    .frame(pane)
                    .show(ctx, |_| {});
                egui::CentralPanel::default().frame(pane).show(ctx, |ui| {
                    pane_right = ui.max_rect().right();
                    app.timeline(ui, false);
                    app.timeline_tracks(ui);
                });
            },
        )
    };
    let _ = render();
    let output = render();
    for name in ["TCP", "UDP", "ICMP", "ICMPv6", "ARP"] {
        if counts.get(name).copied().unwrap_or(0) == 0 {
            continue;
        }
        let wanted = format!("● {name}");
        let (bounds, clip) = output
            .shapes
            .iter()
            .find_map(|shape| match &shape.shape {
                egui::Shape::Text(text) if text.galley.text() == wanted => Some((
                    text.galley.rect.translate(text.pos.to_vec2()),
                    shape.clip_rect,
                )),
                _ => None,
            })
            .unwrap_or_else(|| panic!("missing legend {name}"));
        assert!(
            clip.expand(0.6).contains_rect(bounds) && bounds.right() <= pane_right + 0.6,
            "clipped legend {name}: {bounds:?}, {clip:?}"
        );
    }
    let main = output
        .shapes
        .iter()
        .find_map(|shape| match &shape.shape {
            egui::Shape::Rect(rect)
                if rect.fill == TIMELINE_BG && (rect.rect.height() - 62.0 + 20.0).abs() < 1.0 =>
            {
                Some(rect.rect)
            }
            _ => None,
        })
        .expect("main chart");
    let row = output
        .shapes
        .iter()
        .find_map(|shape| match &shape.shape {
            egui::Shape::Rect(rect)
                if rect.fill == TIMELINE_BG
                    && (rect.rect.height() - TRACK_ROW_HEIGHT).abs() < 0.1
                    && rect.rect.width() > main.width() =>
            {
                Some(rect.rect)
            }
            _ => None,
        })
        .expect("application row");
    let chart_left = row.left() + timeline_ui::track_gutter(row.width());
    assert!(
        (chart_left - main.left()).abs() < 0.6,
        "track {row:?}, main {main:?}"
    );
    assert!((row.right() - main.right()).abs() < 0.6 && row.right() <= pane_right + 0.6);
}

#[test]
fn compact_name_rows_expand_and_filter_without_spending_header_rows() {
    use protocol_analyzer_core::{Observation, SourceMetadata};
    let bytes = source::sample().raw(0).unwrap();
    let mut session = Session::new_live(SourceMetadata {
        backend: "compact fixture".into(),
        interface: None,
        clock: None,
    })
    .unwrap();
    let frames = (0..5)
        .flat_map(|name| (0..2).map(move |pid| (name, pid)))
        .map(|(name, pid)| {
            let mut frame = attributed_test_frame(Observation {
                timestamp_ticks: Some((name * 2 + pid) as u64),
                ticks_per_second: Some(1),
                timestamp_offset_seconds: Some(0),
                interface_id: 0,
                section: 0,
                linktype: 1,
                original_len: bytes.len() as u32,
                data: bytes.clone(),
            });
            let process = frame
                .attribution
                .as_mut()
                .unwrap()
                .process
                .as_mut()
                .unwrap();
            process.name = Some(format!("app-{name}"));
            process.pid = Some(100 + name * 2 + pid);
            frame
        })
        .collect();
    session.append_live_evidenced(frames).unwrap();
    let ctx = egui::Context::default();
    ctx.set_pixels_per_point(1.3);
    theme::install_numeric_font(&ctx);
    let mut app = test_app();
    app.load(session, "compact fixture".into());
    app.selection = Some((1.0, 4.0));
    let view = app.view;
    let render = |app: &mut Analyzer, events| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(780.0, 560.0))),
                events,
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    ui.set_max_width(470.0);
                    ui.set_max_height(280.0);
                    app.timeline_tracks(ui);
                });
            },
        )
    };
    let text_pos = |output: &egui::FullOutput, label: &str| {
        output
            .shapes
            .iter()
            .find_map(|shape| match &shape.shape {
                egui::Shape::Text(text)
                    if text.galley.text() == label && shape.clip_rect.contains(text.pos) =>
                {
                    Some(text.pos)
                }
                _ => None,
            })
            .unwrap_or_else(|| panic!("missing visible {label}"))
    };
    let first = render(&mut app, vec![]);
    let top = text_pos(&first, "app-0");
    let fourth = text_pos(&first, "app-3");
    assert!(
        (3.0 * TRACK_ROW_HEIGHT..=3.0 * (TRACK_ROW_HEIGHT + 4.0)).contains(&(fourth.y - top.y)),
        "top {top:?} fourth {fourth:?}"
    );
    let button = egui::pos2(top.x - 15.0, top.y + 5.0);
    let pointer = |pos, pressed| egui::Event::PointerButton {
        pos,
        button: egui::PointerButton::Primary,
        pressed,
        modifiers: egui::Modifiers::NONE,
    };
    render(
        &mut app,
        vec![egui::Event::PointerMoved(button), pointer(button, true)],
    );
    let expanded = render(&mut app, vec![pointer(button, false)]);
    let expanded = if expanded
        .shapes
        .iter()
        .any(|s| matches!(&s.shape, egui::Shape::Text(t) if t.galley.text() == "PID 100"))
    {
        expanded
    } else {
        render(&mut app, vec![])
    };
    text_pos(&expanded, "PID 100");
    assert!(matches!(app.track_scope, TrackScope::Overall));
    let label = text_pos(&expanded, "app-0") + egui::vec2(8.0, 5.0);
    render(
        &mut app,
        vec![egui::Event::PointerMoved(label), pointer(label, true)],
    );
    render(&mut app, vec![pointer(label, false)]);
    assert!(matches!(&app.track_scope, TrackScope::RecordedName(_, name) if name == "app-0"));
    assert_eq!(app.selection, None); // Existing scope changes clear the old scope's selection.
    assert_eq!(app.view, view);
}

#[test]
fn right_filter_keeps_live_tracks_and_history_view_independent() {
    use protocol_analyzer_core::{Observation, SourceMetadata};
    for (width, height, scale) in [(780.0, 560.0, 1.3), (1280.0, 800.0, 1.0)] {
        let bytes = source::sample().raw(0).unwrap();
        let packet = |tick| {
            attributed_test_frame(Observation {
                timestamp_ticks: Some(tick),
                ticks_per_second: Some(1),
                timestamp_offset_seconds: Some(0),
                interface_id: 0,
                section: 0,
                linktype: 1,
                original_len: bytes.len() as u32,
                data: bytes.clone(),
            })
        };
        let mut session = Session::new_live(SourceMetadata {
            backend: "filter fixture".into(),
            interface: None,
            clock: None,
        })
        .unwrap();
        session
            .append_live_evidenced((0..=10).map(packet).collect())
            .unwrap();
        let ctx = egui::Context::default();
        ctx.set_pixels_per_point(scale);
        theme::install_numeric_font(&ctx);
        let mut app = test_app();
        app.initial_placement_pending = false;
        app.load(session, "filter fixture".into());
        app.begin_live_follow(8.0, 16.0);
        let mut frame = eframe::Frame::_new_kittest();
        let mut render = |app: &mut Analyzer| {
            ctx.run(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(width, height))),
                    ..Default::default()
                },
                |ctx| eframe::App::update(app, ctx, &mut frame),
            )
        };
        render(&mut app);
        workbench_integration::set_packets(&ctx, app.session_generation, false);
        let before = app.view;
        let empty = PacketFilterSet::new(
            FilterMode::All,
            vec![FilterCondition {
                relation: FilterRelation::Is,
                predicate: FilterPredicate::Protocol("TCP".into()),
            }],
        )
        .unwrap();
        app.apply_packet_filters(empty);
        let output = render(&mut app);
        assert_eq!(app.filtered_len(), 0);
        assert_eq!(app.view, before);
        assert!(app.follow_live);
        assert!(app.track_scope == TrackScope::Overall);
        assert!(output.shapes.iter().any(|shape| matches!(&shape.shape,
            egui::Shape::Text(text) if text.galley.text() == "test-process")));
        assert!(!output.shapes.iter().any(|shape| matches!(&shape.shape,
            egui::Shape::Text(text) if text.galley.text() == "筛选匹配")));
        app.session.append_live_evidenced(vec![packet(11)]).unwrap();
        app.publish_live_frame();
        app.rebuild_filter();
        let after_append = render(&mut app);
        assert!(app.view.1 > before.1);
        assert!(after_append
            .shapes
            .iter()
            .any(|shape| matches!(&shape.shape,
            egui::Shape::Text(text) if text.galley.text() == "test-process")));
        app.follow_live = false;
        let history = navigation::end_at_most(app.view, app.navigation_end());
        app.view = history;
        app.apply_packet_filters(PacketFilterSet::default());
        render(&mut app);
        assert_eq!(app.view, history);
        assert!(!app.follow_live);
    }
}

#[test]
fn indexed_lane_invalidates_when_section_changes_with_same_session_revision() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/timeline_edge_cases.pcapng");
    let mut session = source::open(&path).unwrap();
    assert_eq!(session.sections.len(), 2);
    let sections = session.sections.clone();
    let mut lanes = Vec::new();
    let scope = source::session_worker::PageScope::Overall;
    let first = indexed_lane(&mut lanes, &session, scope.clone(), (0.0, 10.0), 16).section;
    session.select_section(sections[1]);
    let second = indexed_lane(&mut lanes, &session, scope, (0.0, 10.0), 16).section;
    assert_eq!(first, sections[0]);
    assert_eq!(second, sections[1]);
}

#[test]
fn large_selection_uses_indexed_pages_with_exact_half_open_bounds() {
    let mut app = test_app();
    let bytes = source::sample().raw(0).unwrap();
    let mut session = Session::new_live(protocol_analyzer_core::SourceMetadata {
        backend: "synthetic".into(),
        interface: None,
        clock: None,
    })
    .unwrap();
    let observations = (0..1200u64)
        .map(|i| protocol_analyzer_core::Observation {
            timestamp_ticks: Some(i * 1000),
            ticks_per_second: Some(1_000_000),
            timestamp_offset_seconds: Some(0),
            interface_id: 0,
            section: 0,
            linktype: 1,
            original_len: bytes.len() as u32,
            data: bytes.clone(),
        })
        .map(attributed_test_frame)
        .collect();
    session.append_live_evidenced(observations).unwrap();
    app.load(session, String::new());
    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    test_expand_process_names(&ctx, &app);
    let _ = ctx.run(Default::default(), |ctx| {
        egui::CentralPanel::default().show(ctx, |ui| app.timeline_tracks(ui));
    });
    assert!(
        app.track_cache.is_none(),
        "production rendering must not build the legacy packet vectors"
    );
    let lane = app
        .indexed_lanes
        .iter()
        .find(|lane| {
            lane.scope
                == source::session_worker::PageScope::Application(packet_app_key(&app.session, 0))
        })
        .unwrap();
    assert_eq!(lane.view.total, 1200);
    assert!(
        lane.view.points.is_none(),
        "dense lane must not copy per-packet points"
    );
    app.selection = Some((0.1, 1.1));
    app.rebuild_filter();
    assert!(app.indexed_filter.is_some());
    assert!(app.filtered.is_empty());
    assert_eq!(app.filtered_len(), 1000);
    assert_eq!(app.filtered_page(497, 4), vec![597, 598, 599, 600]);
    assert!(app.filtered_contains(100));
    assert!(!app.filtered_contains(1100));
    let text = app.session.packets[100].protocol.to_lowercase();
    test_text_filter(&mut app, &text);
    app.rebuild_filter();
    assert!(app.indexed_filter.is_some());
    assert_eq!(app.filtered_len(), 1000);
    assert_eq!(app.filtered_page(497, 4), vec![597, 598, 599, 600]);
    test_text_filter(&mut app, "");
    test_protocol_filter(&mut app, FilterPredicate::Protocol("UDP".into()));
    app.rebuild_filter();
    assert!(app.indexed_filter.is_some());
    assert!(app.filtered.is_empty());
    assert_eq!(app.filtered_len(), 1000);
    assert_eq!(app.filtered_page(497, 4), vec![597, 598, 599, 600]);
}

#[test]
fn paced_repaint_respects_requested_interval_after_egui_prediction() {
    let ctx = egui::Context::default();
    for _ in 0..3 {
        let _ = ctx.run(Default::default(), |_| {});
    }
    let output = ctx.run(Default::default(), |ctx| request_paced_repaint(ctx, 16));
    let delay = output.viewport_output[&egui::ViewportId::ROOT].repaint_delay;
    assert!(
        delay >= std::time::Duration::from_millis(15),
        "unexpected immediate repaint: {delay:?}"
    );
}

#[test]
fn unsaved_decision_cannot_be_replaced_by_another_action() {
    let mut app = test_app();
    app.unsaved = true;
    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    app.request_action(Action::Start, &ctx);
    app.request_action(Action::Demo, &ctx);
    assert!(matches!(app.pending, Some(Action::Start)));
    assert!(app.unsaved);
}

#[cfg(target_os = "macos")]
#[test]
fn pktap_phase_gives_stop_precedence_over_late_readiness() {
    use platform::CapturePhase;
    assert_eq!(
        CapturePhase::from_pktap(false, false),
        CapturePhase::Starting
    );
    assert_eq!(
        CapturePhase::from_pktap(false, true),
        CapturePhase::Capturing
    );
    assert_eq!(
        CapturePhase::from_pktap(true, false),
        CapturePhase::Stopping
    );
    assert_eq!(CapturePhase::from_pktap(true, true), CapturePhase::Stopping);
}

#[test]
fn failed_or_empty_capture_retains_existing_session() {
    let mut app = test_app();
    let count = app.session.packets.len();
    app.unsaved = true;
    app.finish_capture(
        protocol_analyzer_core::StopReason::Failed("授权取消".into()),
        protocol_analyzer_core::Knowledge::Unknown,
        0,
        Some(None),
    );
    assert_eq!(app.session.packets.len(), count);
    assert!(app.unsaved);
    app.finish_capture(
        protocol_analyzer_core::StopReason::UserStopped,
        protocol_analyzer_core::Knowledge::Unknown,
        0,
        Some(None),
    );
    assert_eq!(app.session.packets.len(), count);
    assert!(app.unsaved);
}

#[test]
fn recorded_interface_direction_reaches_detail_snapshot() {
    fn block(kind: u32, body: &[u8]) -> Vec<u8> {
        let size = (body.len() + 12) as u32;
        [
            kind.to_le_bytes().as_slice(),
            size.to_le_bytes().as_slice(),
            body,
            size.to_le_bytes().as_slice(),
        ]
        .concat()
    }
    let mut header = 0x1a2b3c4du32.to_le_bytes().to_vec();
    header.extend(1u16.to_le_bytes());
    header.extend(0u16.to_le_bytes());
    header.extend([0xff; 8]);
    let mut idb = 101u16.to_le_bytes().to_vec();
    idb.extend(0u16.to_le_bytes());
    idb.extend(65535u32.to_le_bytes());
    let mut bytes = block(0x0a0d0d0a, &header);
    bytes.extend(block(1, &idb));
    for flag in [1u32, 2] {
        let mut epb = vec![0; 20];
        epb.extend(2u16.to_le_bytes());
        epb.extend(4u16.to_le_bytes());
        epb.extend(flag.to_le_bytes());
        epb.extend([0; 4]);
        bytes.extend(block(6, &epb));
    }
    let mut app = test_app();
    app.session = source::from_capture(protocol_analyzer_core::Capture::from_bytes(bytes).unwrap());
    assert_eq!(
        app.session.packet_direction(0),
        Some(protocol_analyzer_core::PacketDirection::Inbound)
    );
    assert_eq!(
        app.session.packet_direction(1),
        Some(protocol_analyzer_core::PacketDirection::Outbound)
    );
    assert_eq!(app.session.packet_direction(2), None);
    app.selected = Some(1);
    app.drawer_open = true;
    app.detail_snapshot = None;
    app.refresh_detail_snapshot();
    assert_eq!(
        app.detail_snapshot.as_ref().unwrap().direction,
        Some(protocol_analyzer_core::PacketDirection::Outbound)
    );
}

#[test]
fn process_capture_start_failure_and_empty_stop_have_clear_status() {
    let mut app = test_app();
    app.capture_session_started = false;
    app.handle_capture_event(platform::CaptureEvent::FinishedRecording {
        reason: protocol_analyzer_core::StopReason::Failed(
            "已取消系统授权；原有数据保持不变".into(),
        ),
        kernel_dropped: protocol_analyzer_core::Knowledge::Unknown,
        queue_dropped: 0,
        recording: Ok(None),
    });
    assert!(app.status.starts_with("已取消系统授权"));
    app.handle_capture_event(platform::CaptureEvent::FinishedRecording {
        reason: protocol_analyzer_core::StopReason::UserStopped,
        kernel_dropped: protocol_analyzer_core::Knowledge::Unknown,
        queue_dropped: 0,
        recording: Ok(None),
    });
    assert!(app.status.contains("没有收到报文"));
    assert!(app.status.contains("显示和保存的仍是原有数据"));
    app.handle_capture_event(platform::CaptureEvent::FinishedRecording {
        reason: protocol_analyzer_core::StopReason::UserStopped,
        kernel_dropped: protocol_analyzer_core::Knowledge::Unknown,
        queue_dropped: 3,
        recording: Ok(None),
    });
    assert!(app.status.contains("界面没有收到报文"));
    assert!(app.status.contains("丢弃 3 帧"));
    app.handle_capture_event(platform::CaptureEvent::FinishedRecording {
        reason: protocol_analyzer_core::StopReason::UserStopped,
        kernel_dropped: protocol_analyzer_core::Knowledge::Unknown,
        queue_dropped: 0,
        recording: Err("test open error".into()),
    });
    assert!(app.status.contains("test open error"));
}

#[test]
#[ignore = "requires PA_REAL_PKTAP_CAPTURE pointing to the verified real sample"]
fn recorded_pktap_stream_populates_live_process_tracks() {
    let path = std::env::var_os("PA_REAL_PKTAP_CAPTURE").expect("set PA_REAL_PKTAP_CAPTURE");
    let mut stream = protocol_analyzer_core::PktapStream::new(std::fs::File::open(&path).unwrap());
    let mut frames = Vec::new();
    while let Some(frame) = stream.next_frame().unwrap() {
        frames.push(frame);
    }
    assert_eq!(frames.len(), 48);
    let mut app = test_app();
    app.handle_capture_event(platform::CaptureEvent::BatchWithEvidence {
        source: protocol_analyzer_core::SourceMetadata {
            backend: "recorded test".into(),
            interface: Some("lo0".into()),
            clock: None,
        },
        frames,
    });
    wait_for_preparation(&mut app);
    assert_eq!(app.session.packets.len(), 48);
    assert_eq!(
        (0..48)
            .filter(|&i| app.session.attribution(i).and_then(|a| a.process).is_some())
            .count(),
        46
    );
    assert_eq!(
        (0..48)
            .filter(|&i| app.session.packet_direction(i).is_some())
            .count(),
        48
    );
    app.follow_latest();
    app.ensure_tracks();
    let groups = &app.track_cache.as_ref().unwrap().groups;
    assert!(groups.iter().any(|group| group.label.contains("Python")));
    assert!(groups.iter().any(|group| group.label == "进程未知"));
    app.handle_capture_event(platform::CaptureEvent::FinishedRecording {
        reason: protocol_analyzer_core::StopReason::UserStopped,
        kernel_dropped: protocol_analyzer_core::Knowledge::Unknown,
        queue_dropped: 0,
        recording: Ok(Some(std::fs::File::open(&path).unwrap())),
    });
    wait_for_preparation(&mut app);
    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let output = std::env::temp_dir().join(format!(
        "pa-ui-recording-{}-{unique}.pcapng",
        std::process::id()
    ));
    app.session.save_new(&output).unwrap();
    assert_eq!(
        std::fs::read(&output).unwrap(),
        std::fs::read(&path).unwrap()
    );
    let reopened = source::open(&output).unwrap();
    assert_eq!(reopened.packets.len(), 48);
    assert_eq!(
        (0..48)
            .filter(|&i| reopened.attribution(i).and_then(|a| a.process).is_some())
            .count(),
        46
    );
    std::fs::remove_file(output).unwrap();
}

#[test]
fn chart_grid_keeps_absolute_bin_edges_when_view_slides() {
    let first = plot_ui::stable_grid((10.02, 19.88), 100);
    let shifted = plot_ui::stable_grid((10.03, 19.89), 100);
    assert_eq!(first, shifted);
    let sample = 15.123;
    assert_eq!(
        ((sample - first.start) / first.step).floor(),
        ((sample - shifted.start) / shifted.step).floor()
    );
    let moved = plot_ui::stable_grid((10.24, 20.10), 100);
    assert_eq!(first.step, moved.step);
    let first_absolute_edge =
        first.start + ((sample - first.start) / first.step).floor() * first.step;
    let moved_absolute_edge =
        moved.start + ((sample - moved.start) / moved.step).floor() * moved.step;
    assert!((first_absolute_edge - moved_absolute_edge).abs() < 1e-9);
}

#[test]
fn absolute_bins_preserve_empty_time_intervals_and_frame_counts() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/coursework_attribution.pcapng");
    let session = source::open(&path).unwrap();
    let grid = plot_ui::stable_grid((0.0, 1.4), 28);
    let counts = session.time_bins(
        session.active_section,
        grid.start,
        grid.start + grid.step * grid.bins as f64,
        grid.bins,
    );
    assert_eq!(counts.iter().sum::<usize>(), 7);
    assert!(counts.iter().any(|count| *count == 0));
}

#[test]
fn chart_reuses_prepared_geometry_for_selection_and_animation_repaints() {
    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    let mut app = test_app();
    app.view = (2.02, 11.98);
    let render = |app: &mut Analyzer| {
        let input = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(1000.0, 400.0))),
            ..Default::default()
        };
        let _ = ctx.run(input, |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| app.timeline(ui, false));
        });
    };
    render(&mut app);
    let (builds, _) = app.plot_detail.stats();
    assert_eq!(builds, 1);
    app.selection = Some((4.0, 6.0));
    for _ in 0..5 {
        render(&mut app);
    }
    let (after, hits) = app.plot_detail.stats();
    assert_eq!(after, builds);
    assert!(hits >= 5);
    app.view = (2.03, 11.99);
    render(&mut app);
    assert_eq!(
        app.plot_detail.stats().0,
        builds,
        "moving within the same absolute bins reuses geometry"
    );
    app.chart_style = ChartStyle::Line;
    render(&mut app);
    assert_eq!(app.plot_detail.stats().0, builds + 1);
}

#[test]
fn ruler_ticks_adapt_to_width_and_chevrons_track_context_edges() {
    use super::timeline_ui::{clipped_sides, ruler_ticks};
    assert_eq!(ruler_ticks((0.0, 10.0), 640.0, true), vec![0.0, 5.0, 10.0]);
    assert_eq!(
        ruler_ticks((0.0, 10.0), 640.0, false),
        vec![0.0, 2.0, 4.0, 6.0, 8.0, 10.0]
    );
    assert_eq!(ruler_ticks((-2.0, 8.0), 80.0, true), vec![0.0, 5.0]);
    assert_eq!(clipped_sides((2.0, 8.0), (0.0, 10.0)), (false, false));
    assert_eq!(clipped_sides((-1.0, 8.0), (0.0, 10.0)), (true, false));
    assert_eq!(clipped_sides((12.0, 4.0), (0.0, 10.0)), (false, true));
    assert_eq!(clipped_sides((-1.0, 11.0), (0.0, 10.0)), (true, true));
}

#[test]
fn overview_hit_testing_and_zoom_match_frame_geometry() {
    use super::timeline_ui::{overview_part, zoom_context};
    let band = Rect::from_min_size(egui::pos2(100.0, 20.0), egui::vec2(800.0, 22.0));
    let context = (0.0, 10.0);
    let view = (2.0, 6.0);
    assert_eq!(
        overview_part(egui::pos2(120.0, 30.0), band, context, view),
        Some(OverviewPart::Background)
    );
    assert_eq!(
        overview_part(egui::pos2(261.0, 30.0), band, context, view),
        Some(OverviewPart::Left)
    );
    assert_eq!(
        overview_part(egui::pos2(500.0, 30.0), band, context, view),
        Some(OverviewPart::Frame)
    );
    assert_eq!(
        overview_part(egui::pos2(579.0, 30.0), band, context, view),
        Some(OverviewPart::Right)
    );
    assert_eq!(
        overview_part(egui::pos2(500.0, 10.0), band, context, view),
        None
    );
    assert_eq!(zoom_context(context, 2.5, 0.5), (1.25, 6.25));
    assert_eq!(zoom_context((1.25, 6.25), 2.5, 2.0), context);
}

#[test]
fn overview_context_wheel_does_not_change_view_or_follow() {
    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    let mut app = test_app();
    app.overview_context = Some((0.0, 20.0));
    app.follow_live = true;
    let view = app.view;
    let selection = app.selection;
    let mut run = |events| {
        let input = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(1000.0, 400.0))),
            events,
            ..Default::default()
        };
        let _ = ctx.run(input, |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| app.timeline(ui, true));
        });
    };
    run(vec![]);
    run(vec![
        egui::Event::PointerMoved(egui::pos2(500.0, 35.0)),
        egui::Event::Zoom(2.0),
    ]);
    assert_eq!(app.view, view);
    assert_eq!(app.selection, selection);
    assert!(app.follow_live);
    let context = app.overview_context.unwrap();
    assert!((context.1 - context.0 - 10.0).abs() < 1e-9);
}

#[test]
fn overview_background_frame_and_edges_have_separate_effects() {
    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    let mut app = test_app();
    app.overview_context = Some((0.0, 16.0));
    app.view = (4.0, 8.0);
    app.follow_live = true;
    let selection = app.selection;
    let mut run = |app: &mut Analyzer, events| {
        let input = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(1000.0, 400.0))),
            events,
            ..Default::default()
        };
        let _ = ctx.run(input, |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| app.timeline(ui, true));
        });
    };
    let event = |position, pressed| egui::Event::PointerButton {
        pos: position,
        button: egui::PointerButton::Primary,
        pressed,
        modifiers: egui::Modifiers::default(),
    };
    run(&mut app, vec![]);
    let chart_left = 8.0 + timeline_ui::track_gutter(984.0);
    let start = egui::pos2(chart_left + 10.0, 38.0);
    let end = egui::pos2(chart_left + 110.0, 38.0);
    run(
        &mut app,
        vec![egui::Event::PointerMoved(start), event(start, true)],
    );
    run(&mut app, vec![egui::Event::PointerMoved(end)]);
    run(
        &mut app,
        vec![egui::Event::PointerMoved(end), event(end, false)],
    );
    assert_eq!(app.view, (4.0, 8.0));
    assert!(app.follow_live);
    assert!(app.overview_context.unwrap().0 < 0.0);
    assert_eq!(app.selection, selection);
    app.overview_context = Some((0.0, 16.0));
    let start = egui::pos2(chart_left + (992.0 - chart_left) * 0.375, 38.0);
    let end = start + egui::vec2(45.0, 0.0);
    run(
        &mut app,
        vec![egui::Event::PointerMoved(start), event(start, true)],
    );
    run(&mut app, vec![egui::Event::PointerMoved(end)]);
    run(
        &mut app,
        vec![egui::Event::PointerMoved(end), event(end, false)],
    );
    assert!(app.view.0 > 4.0 && (app.view.1 - app.view.0 - 4.0).abs() < 1e-9);
    assert_eq!(app.overview_context, Some((0.0, 16.0)));
    assert!(!app.follow_live);
    assert_eq!(app.selection, selection);
    app.view = (4.0, 8.0);
    let chart_left = 8.0 + timeline_ui::track_gutter(984.0);
    let left_handle = chart_left + (992.0 - chart_left) * 0.25 + 3.0;
    let start = egui::pos2(left_handle, 38.0);
    let end = egui::pos2(left_handle + 42.0, 38.0);
    run(
        &mut app,
        vec![egui::Event::PointerMoved(start), event(start, true)],
    );
    run(&mut app, vec![egui::Event::PointerMoved(end)]);
    run(
        &mut app,
        vec![egui::Event::PointerMoved(end), event(end, false)],
    );
    assert!(app.view.0 > 4.0);
    assert_eq!(app.view.1, 8.0);
    assert_eq!(app.selection, selection);
}

#[test]
fn track_click_only_hits_nearby_observed_frames() {
    let entries = vec![(7, 1.0, "TCP".into()), (42, 2.0, "UDP".into())];
    assert_eq!(nearest_track_frame(&entries, 1.05, 0.1), Some(7));
    assert_eq!(nearest_track_frame(&entries, 1.5, 0.1), None);
    assert_eq!(nearest_track_frame(&[], 1.0, 0.1), None);
    let duplicates = vec![
        (7, 1.0, "TCP".into()),
        (8, 1.0, "UDP".into()),
        (9, 2.0, "ARP".into()),
    ];
    assert_eq!(nearest_track_frame(&duplicates, 1.0, 0.0), Some(7));
    assert_eq!(nearest_track_frame(&duplicates, 1.5, 1.0), Some(7));
}

#[test]
fn application_track_pointer_click_and_drag_use_the_same_time_axis() {
    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    let group = TrackGroup {
        label: "example".into(),
        entries: vec![(4, 5.0, "TCP".into())],
        density_cache: Default::default(),
        geometry_cache: Default::default(),
    };
    let mut actions = Vec::new();
    let mut run = |events| {
        let input = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(1000.0, 400.0))),
            events,
            ..Default::default()
        };
        let _ = ctx.run(input, |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                if let Some(action) = draw_traffic_row(
                    ui,
                    &group,
                    (0.0, 10.0),
                    None,
                    false,
                    TrackScope::App(Some(source::AppKey {
                        effective: false,
                        pid: None,
                        name: Some("example".into()),
                    })),
                    100,
                    ChartStyle::Bars,
                ) {
                    actions.push(action);
                }
            });
        });
    };
    let press = |position, pressed| egui::Event::PointerButton {
        pos: position,
        button: egui::PointerButton::Primary,
        pressed,
        modifiers: egui::Modifiers::default(),
    };
    let center = egui::pos2((8.0 + timeline_ui::track_gutter(984.0) + 992.0) * 0.5, 50.0);
    run(vec![]);
    run(vec![egui::Event::PointerMoved(center), press(center, true)]);
    run(vec![
        egui::Event::PointerMoved(center),
        press(center, false),
    ]);
    let start = egui::pos2(280.0, 50.0);
    let end = egui::pos2(720.0, 50.0);
    run(vec![egui::Event::PointerMoved(start), press(start, true)]);
    run(vec![egui::Event::PointerMoved(end)]);
    run(vec![egui::Event::PointerMoved(end), press(end, false)]);
    drop(run);
    assert!(actions.iter().any(|a| a.clicked && a.frame == Some(4)));
    assert!(actions.iter().any(|a| a.drag_start.is_some()));
    assert!(actions
        .iter()
        .any(|a| a.drag_finished && a.drag_time.is_some()));
}

#[test]
fn indexed_lane_drag_detaches_follow_and_preserves_absolute_range_during_append() {
    let frame = source::sample().raw(0).unwrap();
    let capture_source = protocol_analyzer_core::SourceMetadata {
        backend: "synthetic".into(),
        interface: None,
        clock: None,
    };
    let observation = |second: u64| protocol_analyzer_core::Observation {
        timestamp_ticks: Some(second * 1_000_000),
        ticks_per_second: Some(1_000_000),
        timestamp_offset_seconds: Some(0),
        interface_id: 0,
        section: 0,
        linktype: 1,
        original_len: frame.len() as u32,
        data: frame.clone(),
    };
    let mut session = Session::new_live(capture_source.clone()).unwrap();
    session
        .append_live_evidenced(
            (10..=60)
                .map(observation)
                .map(attributed_test_frame)
                .collect(),
        )
        .unwrap();
    let mut app = test_app();
    app.load(session, "synthetic".into());
    app.capture_session_started = true;
    app.follow_latest();
    let scope = TrackScope::App(packet_app_key(&app.session, 0));
    app.set_scope(scope.clone());
    let live_view = app.view;
    let latest = app
        .session
        .time_bounds(app.session.active_section)
        .unwrap()
        .1;
    let history_view = navigation::end_at_most(live_view, latest);
    assert!(live_view.1 > latest, "fixture needs a live tail");
    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    test_expand_process_names(&ctx, &app);
    let render = |app: &mut Analyzer, events| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(1000.0, 400.0))),
                events,
                ..Default::default()
            },
            |ctx| {
                app.update_capture(ctx);
                egui::CentralPanel::default().show(ctx, |ui| app.timeline_tracks(ui));
            },
        )
    };
    let first = render(&mut app, Vec::new());
    let lane = visible_pid_lane(&first, 900.0);
    let start = egui::pos2(lane.left() + 260.0, lane.center().y);
    let end = egui::pos2(lane.left() + 690.0, lane.center().y);
    let event = |pos, pressed| egui::Event::PointerButton {
        pos,
        button: egui::PointerButton::Primary,
        pressed,
        modifiers: egui::Modifiers::NONE,
    };
    render(
        &mut app,
        vec![egui::Event::PointerMoved(start), event(start, true)],
    );
    assert!(app.follow_live, "a press alone does not leave follow");
    render(&mut app, vec![egui::Event::PointerMoved(end)]);
    assert!(
        !app.follow_live,
        "dragging the indexed lane detaches follow"
    );
    assert_eq!(app.view, history_view);
    assert_eq!(app.view.1, latest);
    assert!(((app.view.1 - app.view.0) - (live_view.1 - live_view.0)).abs() < 1e-9);
    assert!(app.track_scope == scope);
    let selection = app.selection.expect("visible range during drag");

    app.handle_capture_event(platform::CaptureEvent::Batch {
        source: capture_source,
        observations: vec![observation(70), observation(9)],
    });
    wait_for_preparation(&mut app);
    render(&mut app, Vec::new());
    assert_eq!(app.session.duration(), 60.0);
    assert_eq!(app.session.packets.last().unwrap().time, -1.0);
    assert_eq!(app.view, history_view);
    assert_eq!(app.selection, Some(selection));

    render(
        &mut app,
        vec![egui::Event::PointerMoved(end), event(end, false)],
    );
    assert!(!app.follow_live && app.track_drag_start.is_none());
    let committed = app.selection.unwrap();
    assert!((committed.0 - selection.0).abs() < 1e-9);
    assert!((committed.1 - selection.1).abs() < 1e-9);
    let expected = app
        .session
        .time_indices(app.session.active_section, committed.0, committed.1)
        .collect::<Vec<_>>();
    assert!(!expected.is_empty());
    assert_eq!(app.filtered_page(0, expected.len()), expected);
}

#[test]
fn timeline_packet_click_inspects_without_changing_replay_or_view() {
    let mut app = test_app();
    app.view = (0.0, app.session.duration());
    app.selection = None;
    app.replay_active = true;
    app.playing = true;
    let time = app.session.packets[10].time;
    app.playhead = time * 0.5;
    app.selected = None;
    let view = app.view;
    let playhead = app.playhead;
    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    let render = |app: &mut Analyzer, events| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(1000.0, 400.0))),
                events,
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| app.timeline(ui, false));
            },
        )
    };
    let first = render(&mut app, Vec::new());
    let plot = first
        .shapes
        .iter()
        .find_map(|shape| match &shape.shape {
            egui::Shape::Rect(r) if r.fill == TIMELINE_BG => Some(r.rect),
            _ => None,
        })
        .expect("primary timeline plot");
    let pos = egui::pos2(
        plot.left() + plot.width() * (time / view.1) as f32,
        plot.center().y,
    );
    let event = |pressed| egui::Event::PointerButton {
        pos,
        button: egui::PointerButton::Primary,
        pressed,
        modifiers: egui::Modifiers::NONE,
    };
    render(&mut app, vec![egui::Event::PointerMoved(pos), event(true)]);
    render(&mut app, vec![egui::Event::PointerMoved(pos), event(false)]);
    assert!(app.drawer_open && app.playing);
    assert_eq!(app.selected, Some(10));
    assert_eq!(app.playhead, playhead);
    assert_eq!(app.view, view);
    assert_eq!(app.selection, None);
}

fn render_main_timeline(
    app: &mut Analyzer,
    ctx: &egui::Context,
    events: Vec<egui::Event>,
) -> egui::FullOutput {
    ctx.run(
        egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(1000.0, 400.0))),
            events,
            ..Default::default()
        },
        |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| app.timeline(ui, false));
        },
    )
}

fn timeline_test_context() -> egui::Context {
    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    ctx
}

fn main_timeline_rect(output: &egui::FullOutput) -> Rect {
    output
        .shapes
        .iter()
        .find_map(|shape| match &shape.shape {
            egui::Shape::Rect(r) if r.fill == TIMELINE_BG => Some(r.rect),
            _ => None,
        })
        .expect("main timeline chart")
}

fn timeline_pointer(pos: Pos2, button: egui::PointerButton, pressed: bool) -> Vec<egui::Event> {
    vec![
        egui::Event::PointerMoved(pos),
        egui::Event::PointerButton {
            pos,
            button,
            pressed,
            modifiers: egui::Modifiers::NONE,
        },
    ]
}

#[test]
fn timeline_ruler_drag_pauses_and_clamps_even_when_crossing_into_content() {
    let mut app = test_app();
    app.set_scope(TrackScope::App(None));
    app.selection = Some((3.0, 5.0));
    app.playing = true;
    app.replay_active = true;
    app.playhead = 3.2;
    app.replay_cursor = Some((3.2, 32));
    app.selected_field = Some((0, 4));
    app.drawer_open = true;
    let selected = app.selected;
    let view = app.view;
    let ctx = timeline_test_context();
    let chart = main_timeline_rect(&render_main_timeline(&mut app, &ctx, vec![]));
    let point = |time: f64, y| {
        egui::pos2(
            chart.left() + chart.width() * ((time - view.0) / (view.1 - view.0)) as f32,
            y,
        )
    };
    let start = point(3.1, chart.top() - 8.0);
    let inside = point(4.25, chart.center().y);
    let beyond = point(5.5, chart.center().y);
    let final_position = point(4.75, chart.center().y);
    let primary = egui::PointerButton::Primary;

    render_main_timeline(&mut app, &ctx, timeline_pointer(start, primary, true));
    assert!((app.playhead - 3.1).abs() < 1e-6);
    assert!(!app.playing);
    assert_eq!(app.replay_cursor, None);
    let during = render_main_timeline(&mut app, &ctx, vec![egui::Event::PointerMoved(inside)]);
    assert!((app.playhead - 4.25).abs() < 1e-6);
    assert!(during.shapes.iter().any(|shape| match &shape.shape {
        egui::Shape::LineSegment { points, stroke } if stroke.color == PURPLE => {
            (points[0].x - inside.x).abs() < 0.01 && (points[1].x - inside.x).abs() < 0.01
        }
        _ => false,
    }));
    render_main_timeline(&mut app, &ctx, vec![egui::Event::PointerMoved(beyond)]);
    assert_eq!(app.playhead, 5.0);
    assert!(app
        .filtered
        .iter()
        .all(|&id| app.session.packets[id].time >= 3.0 && app.session.packets[id].time < 5.0));
    let mut release = timeline_pointer(final_position, primary, false);
    release.push(egui::Event::PointerMoved(beyond));
    render_main_timeline(&mut app, &ctx, release);
    let stopped = app.playhead;
    assert!((stopped - 4.75).abs() < 1e-6);
    render_main_timeline(&mut app, &ctx, vec![egui::Event::PointerMoved(beyond)]);
    assert_eq!(app.playhead, stopped);
    assert!(app.replay_active && !app.playing);
    assert!(app.timeline_press.is_none());
    assert_eq!(app.selection, Some((3.0, 5.0)));
    assert_eq!(app.view, view);
    assert!(app.track_scope == TrackScope::App(None));
    assert_eq!(app.selected, selected);
    assert_eq!(app.selected_field, Some((0, 4)));
    assert!(app.drawer_open);
    app.replay_start();
    assert_eq!(app.playhead, stopped, "explicit play resumes from the seek");
}

#[test]
fn timeline_ruler_click_and_content_drag_keep_their_press_targets() {
    let mut app = test_app();
    app.selection = None;
    app.replay_start();
    app.replay_active = true;
    app.playing = false;
    let ctx = timeline_test_context();
    let chart = main_timeline_rect(&render_main_timeline(&mut app, &ctx, vec![]));
    let primary = egui::PointerButton::Primary;
    let content = egui::pos2(chart.left() + 120.0, chart.top() + 1.0);
    let ruler = egui::pos2(content.x, chart.top() - 1.0);
    render_main_timeline(&mut app, &ctx, timeline_pointer(ruler, primary, true));
    render_main_timeline(&mut app, &ctx, timeline_pointer(content, primary, false));
    let playhead = Analyzer::x_time(chart, ruler.x, app.view);
    assert_eq!(app.playhead, playhead);
    assert!(app.replay_active && !app.playing);
    assert!(!app.drawer_open);

    let end = egui::pos2(chart.right() - 130.0, ruler.y);
    render_main_timeline(&mut app, &ctx, timeline_pointer(content, primary, true));
    render_main_timeline(&mut app, &ctx, vec![egui::Event::PointerMoved(end)]);
    render_main_timeline(&mut app, &ctx, timeline_pointer(end, primary, false));
    let selection = (playhead, Analyzer::x_time(chart, end.x, app.view));
    assert_eq!(app.selection, Some(selection));
    assert_eq!(app.playhead, playhead);
    assert!(!app.playing);
}

#[test]
fn timeline_ruler_preserves_pointer_anchored_zoom_and_secondary_pan() {
    let mut app = test_app();
    let ctx = timeline_test_context();
    let chart = main_timeline_rect(&render_main_timeline(&mut app, &ctx, vec![]));
    let pos = egui::pos2(chart.center().x, chart.top() - 7.0);
    let anchor = Analyzer::x_time(chart, pos.x, app.view);
    render_main_timeline(
        &mut app,
        &ctx,
        vec![egui::Event::PointerMoved(pos), egui::Event::Zoom(1.25)],
    );
    let zoomed = app.view;
    assert!((zoomed.1 - zoomed.0 - 8.0).abs() < 1e-9);
    assert!((Analyzer::x_time(chart, pos.x, zoomed) - anchor).abs() < 1e-9);

    let end = egui::pos2(pos.x + 70.0, chart.center().y);
    let secondary = egui::PointerButton::Secondary;
    render_main_timeline(&mut app, &ctx, timeline_pointer(pos, secondary, true));
    assert_eq!(app.view, zoomed);
    render_main_timeline(&mut app, &ctx, vec![egui::Event::PointerMoved(end)]);
    render_main_timeline(&mut app, &ctx, timeline_pointer(end, secondary, false));
    let settled = app.view;
    assert!(settled.0 < zoomed.0);
    assert!((settled.1 - settled.0 - (zoomed.1 - zoomed.0)).abs() < 1e-9);
    render_main_timeline(&mut app, &ctx, vec![egui::Event::PointerMoved(pos)]);
    assert_eq!(app.view, settled);
    assert_eq!(app.selection, Some((3.0, 5.0)));
    assert!(!app.replay_active);
}

#[test]
fn timeline_ruler_is_inert_during_live_capture_finalization() {
    let mut app = test_app();
    let frame = app.session.raw(0).unwrap();
    let mut session = Session::new_live(protocol_analyzer_core::SourceMetadata {
        backend: "synthetic".into(),
        interface: None,
        clock: None,
    })
    .unwrap();
    session
        .append_live(
            [0, 10]
                .map(|seconds| protocol_analyzer_core::Observation {
                    timestamp_ticks: Some(seconds),
                    ticks_per_second: Some(1),
                    timestamp_offset_seconds: Some(0),
                    interface_id: 0,
                    section: 0,
                    linktype: 1,
                    original_len: frame.len() as u32,
                    data: frame.clone(),
                })
                .into(),
        )
        .unwrap();
    app.load(session, "synthetic".into());
    app.follow_latest();
    app.prepare_outstanding = 1;
    let view = app.view;
    let playhead = app.playhead;
    let ctx = timeline_test_context();
    let chart = main_timeline_rect(&render_main_timeline(&mut app, &ctx, vec![]));
    let midpoint = 5.0;
    let fraction = ((midpoint - view.0) / (view.1 - view.0)) as f32;
    let ruler = egui::pos2(chart.left() + chart.width() * fraction, chart.top() - 8.0);
    let content = egui::pos2(chart.center().x, chart.center().y);
    let primary = egui::PointerButton::Primary;
    render_main_timeline(&mut app, &ctx, timeline_pointer(ruler, primary, true));
    render_main_timeline(&mut app, &ctx, vec![egui::Event::PointerMoved(content)]);
    render_main_timeline(&mut app, &ctx, timeline_pointer(content, primary, false));
    assert!(!app.replay_active && !app.playing);
    assert!(app.follow_live);
    assert_eq!(app.view, view);
    assert_eq!(app.playhead, playhead);
    assert_eq!(app.selection, None);

    app.prepare_outstanding = 0;
    app.replay_start();
    app.replay_active = true;
    app.playing = false;
    render_main_timeline(&mut app, &ctx, timeline_pointer(ruler, primary, true));
    render_main_timeline(&mut app, &ctx, timeline_pointer(ruler, primary, false));
    assert!(app.replay_active && !app.playing);
    assert!(app.playhead < playhead);
}

#[test]
#[ignore = "synthetic performance assay"]
fn synthetic_track_pan_cost() {
    let mut app = test_app();
    let frame = source::sample().raw(0).unwrap();
    let metadata = protocol_analyzer_core::SourceMetadata {
        backend: "synthetic".into(),
        interface: None,
        clock: None,
    };
    let mut session = Session::new_live(metadata).unwrap();
    for chunk in 0..10u64 {
        let observations = (0..3000u64)
            .map(|i| protocol_analyzer_core::Observation {
                timestamp_ticks: Some((chunk * 3000 + i) * 1000),
                ticks_per_second: Some(1_000_000),
                timestamp_offset_seconds: Some(0),
                interface_id: 0,
                section: 0,
                linktype: 1,
                original_len: frame.len() as u32,
                data: frame.clone(),
            })
            .collect();
        session.append_live(observations).unwrap();
    }
    app.session = session;
    app.follow_live = false;
    app.view = (5.0, 15.0);
    app.ensure_tracks();
    app.view = (5.1, 15.1);
    app.track_cache.as_mut().unwrap().updated = Instant::now() - std::time::Duration::from_secs(1);
    let started = Instant::now();
    app.ensure_tracks();
    let incremental = started.elapsed();
    app.track_cache = None;
    let started = Instant::now();
    app.ensure_tracks();
    let rebuild = started.elapsed();
    eprintln!(
        "synthetic_track_pan packets=30000 visible=10000 incremental_us={} rebuild_us={}",
        incremental.as_micros(),
        rebuild.as_micros()
    );
}

#[test]
fn background_capture_commits_batches_before_terminal_barrier_and_save() {
    let mut app = test_app();
    app.capture_session_started = false;
    let frame = source::sample().raw(0).unwrap();
    let metadata = protocol_analyzer_core::SourceMetadata {
        backend: "test".into(),
        interface: None,
        clock: None,
    };
    for i in 0..12u64 {
        app.handle_capture_event(platform::CaptureEvent::Batch {
            source: metadata.clone(),
            observations: vec![protocol_analyzer_core::Observation {
                timestamp_ticks: Some(i * 1_000),
                ticks_per_second: Some(1_000_000),
                timestamp_offset_seconds: Some(0),
                interface_id: 0,
                section: 0,
                linktype: 1,
                original_len: frame.len() as u32,
                data: frame.clone(),
            }],
        });
    }
    app.handle_capture_event(platform::CaptureEvent::Finished {
        reason: protocol_analyzer_core::StopReason::UserStopped,
        kernel_dropped: protocol_analyzer_core::Knowledge::Unknown,
        queue_dropped: 0,
    });
    assert!(app.capture_busy());
    let deadline = Instant::now() + std::time::Duration::from_secs(5);
    while app.capture_busy() && Instant::now() < deadline {
        app.drain_preparations();
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    assert!(!app.capture_busy());
    assert!(!app.capture_ingest_failed);
    assert_eq!(app.session.packets.len(), 12);
    assert!(app.unsaved);
    let path = std::env::temp_dir().join(format!(
        "pa-background-{}-{}.pcapng",
        std::process::id(),
        Instant::now().elapsed().as_nanos()
    ));
    app.session.save_new(&path).unwrap();
    let reopened = source::open(&path).unwrap();
    assert_eq!(reopened.packets.len(), 12);
    for i in 0..12 {
        assert_eq!(reopened.raw(i).unwrap(), frame);
    }
    std::fs::remove_file(path).unwrap();
}

#[test]
fn late_or_failed_open_does_not_replace_current_session() {
    let mut app = test_app();
    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    let (tx, rx) = std::sync::mpsc::channel();
    app.open_rx = Some(rx);
    let old_generation = app.session_generation;
    app.load(source::sample(), "newer".into());
    tx.send((
        old_generation,
        "old.pcap".into(),
        OpenKind::Capture,
        Ok(OpenedData::Capture(source::sample())),
    ))
    .unwrap();
    app.poll_open(&ctx);
    assert_eq!(app.status, "newer");
    let generation = app.session_generation;
    let (tx, rx) = std::sync::mpsc::channel();
    app.open_rx = Some(rx);
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/coursework_attribution.pcapng");
    tx.send((
        generation,
        path.clone(),
        OpenKind::Capture,
        Err("invalid".into()),
    ))
    .unwrap();
    app.poll_open(&ctx);
    assert_eq!(app.session_generation, generation);
    assert!(app.status.contains("invalid"));

    app.unsaved = true;
    app.request_action(Action::RetryOpen, &ctx);
    assert!(matches!(app.pending, Some(Action::RetryOpen)));
    assert!(app.open_issue.is_some() && app.open_rx.is_none());
    app.pending = None;
    app.unsaved = false;
    app.request_action(Action::RetryOpen, &ctx);
    let deadline = Instant::now() + std::time::Duration::from_secs(5);
    while app.open_rx.is_some() {
        app.poll_open(&ctx);
        assert!(Instant::now() < deadline, "retry did not return");
        std::thread::yield_now();
    }
    assert!(app.open_issue.is_none());
    assert!(matches!(&app.viewed_source, ViewedSource::File(opened) if opened == &path));
    assert_eq!(app.session.packets.len(), 7);
}

#[test]
fn indexed_capture_opens_the_archived_packet_domain_and_exports_a_gui_dropped_frame() {
    use protocol_analyzer_core::{Capture, Knowledge, PktapStream, SourceMetadata, StopReason};
    use std::{fs::File, time::Duration};

    struct ArchiveDirectory(PathBuf);
    impl Drop for ArchiveDirectory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let work = ArchiveDirectory(std::env::temp_dir().join(format!(
        "pa-indexed-workspace-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    )));
    std::fs::create_dir(&work.0).unwrap();
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/coursework_attribution.pcapng");
    let bytes = std::fs::read(&fixture).unwrap();
    let original = Capture::from_bytes(bytes.clone()).unwrap();
    let mut input = PktapStream::new(bytes.as_slice());
    let mut delivered = Vec::new();
    while let Some(frame) = input.next_frame().unwrap() {
        delivered.push(frame);
    }
    let dropped = 1;
    delivered.remove(dropped);

    let ctx = egui::Context::default();
    let mut app = test_app();
    assert!(!app.index_next_capture);
    assert_eq!(
        app.session.indexed_checkpoint_status(),
        source::IndexedCheckpointStatus::Disabled
    );
    app.capture_index_requested = true;
    app.append_capture_batch(
        SourceMetadata {
            backend: "synthetic indexed fixture".into(),
            interface: None,
            clock: None,
        },
        CaptureBatch::Evidenced(delivered),
    );
    assert_eq!(
        app.session.indexed_checkpoint_status(),
        source::IndexedCheckpointStatus::Capturing
    );
    app.handle_capture_event(platform::CaptureEvent::FinishedRecording {
        reason: StopReason::UserStopped,
        kernel_dropped: Knowledge::Unknown,
        queue_dropped: 1,
        recording: Ok(Some(File::open(&fixture).unwrap())),
    });
    wait_for_preparation(&mut app);
    let deadline = Instant::now() + Duration::from_secs(5);
    while app.session.indexed_checkpoint_status() == source::IndexedCheckpointStatus::Pending
        && Instant::now() < deadline
    {
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(
        app.session.indexed_checkpoint_status(),
        source::IndexedCheckpointStatus::Ready
    );
    let archive_path = work.0.join("coursework.paindex");
    let wait_for_save = |app: &mut Analyzer| {
        let deadline = Instant::now() + Duration::from_secs(5);
        while app.indexed_save_rx.is_some() && Instant::now() < deadline {
            app.poll_indexed_save();
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(app.indexed_save_rx.is_none());
    };
    app.start_indexed_save(archive_path.clone(), &ctx);
    assert!(app.indexed_save_rx.is_some());
    assert!(app.unsaved);
    wait_for_save(&mut app);
    assert!(!app.unsaved);
    assert!(app.status.contains("已保存索引会话"));
    assert!(archive_path.join("snapshot").is_file());
    app.unsaved = true;
    app.start_indexed_save(archive_path.clone(), &ctx);
    wait_for_save(&mut app);
    assert!(app.unsaved);
    assert!(app.status.contains("无法另存索引会话"));

    let wait_for_open = |app: &mut Analyzer| {
        let deadline = Instant::now() + Duration::from_secs(5);
        while app.open_rx.is_some() && Instant::now() < deadline {
            app.poll_open(&ctx);
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(app.open_rx.is_none());
    };
    let previous = app.session_generation;
    let observed = app.session.packets.len();
    app.start_open(archive_path, OpenKind::SavedIndex, &ctx);
    wait_for_open(&mut app);
    assert_eq!(app.session_generation, previous);
    assert_eq!(app.session.packets.len(), observed);
    assert!(app.unsaved);
    theme::install_numeric_font(&ctx);
    app.initial_placement_pending = false;
    let mut eframe = eframe::Frame::_new_kittest();
    let mut render = |app: &mut Analyzer| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(780.0, 560.0))),
                ..Default::default()
            },
            |ctx| eframe::App::update(app, ctx, &mut eframe),
        )
    };
    render(&mut app);
    let shown = render(&mut app);
    for label in ["实收报文索引 6 条", "读取报文", "打开完整抓包"] {
        assert!(
            shown.shapes.iter().any(|shape| matches!(
                &shape.shape, egui::Shape::Text(text) if text.galley.text() == label
                    && shape.clip_rect.intersects(Rect::from_min_size(text.pos, text.galley.size()))
            )),
            "missing archive control {label}"
        );
    }
    assert_eq!(app.session_generation, previous);
    let archive = app.opened_index.as_mut().unwrap();
    assert_eq!(
        archive.capture_scope(),
        Some(source::SavedCapture::AuthoritativePcapng)
    );
    assert_eq!(archive.len(), observed);
    assert!(app.status.contains("实收报文索引 6 条"));
    archive.request_frame(dropped + 1, &ctx);
    let deadline = Instant::now() + Duration::from_secs(5);
    let preview = loop {
        if let Some(preview) = archive.poll_frame() {
            break preview;
        }
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(1));
    };
    assert_eq!(preview.number, dropped + 1);
    assert_eq!(
        preview.length as usize,
        app.session.raw(dropped).unwrap().len()
    );
    assert_eq!(preview.bytes.as_ref(), app.session.raw(dropped).unwrap());
    assert_ne!(preview.bytes.as_ref(), original.packets[dropped].data);
    app.request_action(Action::OpenArchiveCapture, &ctx);
    assert!(matches!(app.pending, Some(Action::OpenArchiveCapture)));
    assert!(app.open_rx.is_none());
    app.pending = None;
    app.execute_action(Action::OpenArchiveCapture, &ctx);
    wait_for_open(&mut app);
    assert!(app.opened_index.is_none());
    assert_eq!(app.session.packets.len(), observed + 1);
    assert_eq!(
        app.session.raw(dropped).unwrap(),
        original.packets[dropped].data
    );
    let subset = work.0.join("full-capture-ordinal.pcapng");
    app.session
        .selection_export_source(vec![dropped])
        .unwrap()
        .write_new(&subset)
        .unwrap();
    let reopened = source::open(&subset).unwrap();
    assert_eq!(reopened.packets.len(), 1);
    assert_eq!(reopened.raw(0).unwrap(), original.packets[dropped].data);

    let previous = app.session_generation;
    app.start_open(work.0.join("invalid.paindex"), OpenKind::SavedIndex, &ctx);
    wait_for_open(&mut app);
    assert_eq!(app.session_generation, previous);
    assert!(app.opened_index.is_none());
    assert!(app.status.contains("invalid.paindex"));
}

#[test]
fn recovered_index_preserves_current_session_and_offers_only_committed_preview() {
    use protocol_analyzer_core::{Observation, SourceMetadata};
    use std::time::Duration;
    let mut app = test_app();
    let mut session = Session::new_live_indexed(SourceMetadata {
        backend: "synthetic private index fixture".into(),
        interface: None,
        clock: None,
    })
    .unwrap();
    let row = |marker| Observation {
        timestamp_ticks: Some(u64::from(marker) * 1_000_000),
        ticks_per_second: Some(1_000_000),
        timestamp_offset_seconds: Some(0),
        interface_id: 0,
        section: 0,
        linktype: 147,
        original_len: 512,
        data: vec![marker; 512],
    };
    session.append_live(vec![row(1)]).unwrap();
    let begin = Instant::now();
    session.service_indexed_checkpoint(begin);
    session.service_indexed_checkpoint(begin + Duration::from_secs(3));
    let deadline = Instant::now() + Duration::from_secs(5);
    while session.indexed_durable_frames() == 0 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(session.indexed_durable_frames(), 1);
    session.append_live(vec![row(2)]).unwrap();
    let path = session.indexed_cache_path().unwrap().to_owned();
    app.load(session, "synthetic live".into());
    app.unsaved = true;
    app.initial_placement_pending = false;
    let generation = app.session_generation;
    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    let mut frame = eframe::Frame::_new_kittest();
    let mut render = |app: &mut Analyzer, events| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(780.0, 560.0))),
                events,
                ..Default::default()
            },
            |ctx| eframe::App::update(app, ctx, &mut frame),
        )
    };
    let bounds = |output: &egui::FullOutput, label: &str| {
        output.shapes.iter().find_map(|shape| match &shape.shape {
            egui::Shape::Text(text) if text.galley.text() == label => {
                let rect =
                    Rect::from_min_size(text.pos, text.galley.size()).intersect(shape.clip_rect);
                rect.is_positive().then_some(rect.center())
            }
            _ => None,
        })
    };
    render(&mut app, vec![]);
    let start = render(&mut app, vec![]);
    let settings = bounds(&start, "设置").unwrap();
    render(
        &mut app,
        timeline_pointer(settings, egui::PointerButton::Primary, true),
    );
    render(
        &mut app,
        timeline_pointer(settings, egui::PointerButton::Primary, false),
    );
    let settings_view = render(&mut app, vec![]);
    let advanced = bounds(&settings_view, "高级诊断").unwrap();
    render(
        &mut app,
        timeline_pointer(advanced, egui::PointerButton::Primary, true),
    );
    render(
        &mut app,
        timeline_pointer(advanced, egui::PointerButton::Primary, false),
    );
    // Diagnostics expand below the scrollable settings viewport. Exercise the
    // same scroll a user needs before looking for the copy action.
    render(
        &mut app,
        vec![
            egui::Event::PointerMoved(advanced),
            egui::Event::MouseWheel {
                unit: egui::MouseWheelUnit::Point,
                delta: egui::vec2(0.0, -360.0),
                modifiers: egui::Modifiers::NONE,
            },
        ],
    );
    let mut menu = render(&mut app, vec![]);
    for _ in 0..24 {
        if bounds(&menu, "复制索引缓存路径").is_some() {
            break;
        }
        menu = render(&mut app, vec![]);
    }
    let copy = bounds(&menu, "复制索引缓存路径").unwrap();
    render(
        &mut app,
        timeline_pointer(copy, egui::PointerButton::Primary, true),
    );
    let copied = render(
        &mut app,
        timeline_pointer(copy, egui::PointerButton::Primary, false),
    );
    app.show_settings = false;
    assert!(copied
        .platform_output
        .commands
        .iter()
        .any(|command| matches!(
            command, egui::OutputCommand::CopyText(text) if text == path.to_str().unwrap()
        )));

    app.start_open(path, OpenKind::RecoveredIndex, &ctx);
    let deadline = Instant::now() + Duration::from_secs(5);
    while app.open_rx.is_some() && Instant::now() < deadline {
        app.poll_open(&ctx);
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(app.session_generation, generation);
    assert!(app.unsaved);
    assert_eq!(app.session.packets.len(), 2);
    assert!(app.status.contains("已提交的实收报文 1 条"));
    render(&mut app, vec![]);
    let viewer = render(&mut app, vec![]);
    assert!(bounds(&viewer, "已提交的实收报文 1 条").is_some());
    assert!(bounds(&viewer, "打开完整抓包").is_none());
    assert!(bounds(&viewer, "打开已保存抓包").is_none());
    let read = bounds(&viewer, "读取报文").unwrap();
    render(
        &mut app,
        timeline_pointer(read, egui::PointerButton::Primary, true),
    );
    render(
        &mut app,
        timeline_pointer(read, egui::PointerButton::Primary, false),
    );
    let index = app.opened_index.as_mut().unwrap();
    assert!(index.capture_path().is_none());
    let deadline = Instant::now() + Duration::from_secs(5);
    let preview = loop {
        if let Some(preview) = index.poll_frame() {
            break preview;
        }
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(1));
    };
    assert_eq!(preview.number, 1);
    assert_eq!(preview.length, 512);
    assert_eq!(preview.bytes.as_ref(), [1u8; 256]);

    let current = render(&mut app, vec![]);
    let enter = bounds(&current, "在工作台分页查看").unwrap();
    render(
        &mut app,
        timeline_pointer(enter, egui::PointerButton::Primary, true),
    );
    render(
        &mut app,
        timeline_pointer(enter, egui::PointerButton::Primary, false),
    );
    assert!(matches!(app.pending, Some(Action::OpenIndexWorkbench)));
    assert_eq!(app.session_generation, generation);
    app.pending = None;
    app.execute_action(Action::OpenIndexWorkbench, &ctx);
    assert!(app.opened_index.as_ref().unwrap().workbench);
    assert_ne!(app.session_generation, generation);
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let workspace = render(&mut app, vec![]);
        if bounds(&workspace, "实收顺序 · 共 1 条").is_some() {
            assert!(bounds(&workspace, "打开完整抓包").is_none());
            assert!(bounds(&workspace, "另存完整抓包…").is_none());
            break;
        }
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(1));
    }
}

#[test]
fn appearance_choice_applies_on_next_pass_without_writable_preferences() {
    let mut app = test_app();
    app.initial_placement_pending = false;
    app.show_settings = true;
    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    ctx.data_mut(|data| {
        data.insert_temp(
            egui::Id::new("workbench-preferences"),
            WorkbenchPreferenceState {
                value: workbench_preferences::WorkbenchPreferences::default(),
                writable: false,
            },
        )
    });
    let mut frame = eframe::Frame::_new_kittest();
    let mut render = |events| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1280.0, 800.0))),
                events,
                ..Default::default()
            },
            |ctx| eframe::App::update(&mut app, ctx, &mut frame),
        )
    };
    let _ = render(vec![]);
    let output = render(vec![]);
    let point = output
        .shapes
        .iter()
        .find_map(|shape| match &shape.shape {
            egui::Shape::Text(text) if text.galley.text() == "130%" => {
                Some(Rect::from_min_size(text.pos, text.galley.size()).center())
            }
            _ => None,
        })
        .expect("appearance size choice");
    let _ = render(timeline_pointer(point, egui::PointerButton::Primary, true));
    let _ = render(timeline_pointer(point, egui::PointerButton::Primary, false));
    let _ = render(vec![]);
    assert!((ctx.zoom_factor() - 1.3).abs() < 0.001);
    let prefs = ctx
        .data(|data| {
            data.get_temp::<WorkbenchPreferenceState>(egui::Id::new("workbench-preferences"))
        })
        .unwrap();
    assert_eq!(prefs.value.interface_scale, 130);
    assert!(!prefs.writable);
}

#[test]
fn compact_window_setting_requests_main_viewport_size_only() {
    let mut app = test_app();
    app.initial_placement_pending = false;
    app.show_settings = true;
    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    let mut frame = eframe::Frame::_new_kittest();
    let mut render = |events| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1280.0, 800.0))),
                events,
                ..Default::default()
            },
            |ctx| eframe::App::update(&mut app, ctx, &mut frame),
        )
    };
    render(vec![]);
    let settings = render(vec![]);
    let point = settings
        .shapes
        .iter()
        .find_map(|shape| match &shape.shape {
            egui::Shape::Text(text) if text.galley.text() == "使用紧凑窗口" => {
                Some(Rect::from_min_size(text.pos, text.galley.size()).center())
            }
            _ => None,
        })
        .expect("compact window settings button");
    render(timeline_pointer(point, egui::PointerButton::Primary, true));
    let clicked = render(timeline_pointer(point, egui::PointerButton::Primary, false));
    let commands = &clicked.viewport_output[&egui::ViewportId::ROOT].commands;
    assert!(commands.iter().any(|command| matches!(command, egui::ViewportCommand::InnerSize(size) if *size == Vec2::new(780.0, 560.0))));
    assert!(!commands
        .iter()
        .any(|command| matches!(command, egui::ViewportCommand::Resizable(_))));
}

#[test]
fn overlapping_track_pan_matches_a_fresh_rebuild() {
    let mut incremental = test_app();
    add_address_test_track(
        &mut incremental,
        "192.0.2.2",
        "192.0.2.2",
        source::AddressDirection::Either,
    );
    incremental.view = (2.0, 8.0);
    incremental.ensure_tracks();
    for view in [(3.0, 9.0), (1.0, 7.0), (2.5, 5.5)] {
        incremental.view = view;
        incremental.track_cache.as_mut().unwrap().updated =
            Instant::now() - std::time::Duration::from_millis(100);
        incremental.ensure_tracks();
        let actual = incremental.track_cache.as_ref().unwrap();
        let snapshot = |groups: &[TrackGroup]| {
            groups
                .iter()
                .map(|g| (g.label.clone(), g.entries.clone()))
                .collect::<Vec<_>>()
        };
        let actual_groups = snapshot(&actual.groups);
        let actual_derived = snapshot(&actual.derived);
        incremental.track_cache = None;
        incremental.ensure_tracks();
        let fresh = incremental.track_cache.as_ref().unwrap();
        assert_eq!(actual_groups, snapshot(&fresh.groups));
        assert_eq!(actual_derived, snapshot(&fresh.derived));
    }
}

#[test]
fn course_sample_protocol_subtypes_are_exact_and_combine_with_scope() {
    let mut app = test_app();
    let bytes = include_bytes!("../../../fixtures/coursework_attribution.pcapng");
    app.load(
        source::from_capture(protocol_analyzer_core::Capture::from_bytes(bytes.to_vec()).unwrap()),
        "课程样例".into(),
    );
    assert_eq!(app.session.packets.len(), 7);
    app.selected = Some(0);
    app.drawer_open = true;
    app.refresh_detail_snapshot();
    let detail = app.detail_snapshot.as_ref().unwrap();
    assert!(detail.source.contains("192.0.2.10"));
    assert!(detail.destination.contains("203.0.113.24"));
    assert!(!detail.layers.is_empty());
    assert!(detail
        .layers
        .iter()
        .any(|layer| layer.protocol == protocol_analyzer_core::ProtocolKind::Tcp));
    for (filter, expected) in [
        (FilterPredicate::Protocol("ICMP".into()), vec![2, 3, 4, 5]),
        (
            FilterPredicate::Icmpv4(protocol_analyzer_core::Icmpv4Kind::EchoRequest),
            vec![2],
        ),
        (
            FilterPredicate::Icmpv4(protocol_analyzer_core::Icmpv4Kind::EchoReply),
            vec![3],
        ),
        (
            FilterPredicate::Icmpv4(protocol_analyzer_core::Icmpv4Kind::TimeExceeded),
            vec![4],
        ),
        (
            FilterPredicate::Icmpv4(protocol_analyzer_core::Icmpv4Kind::DestinationUnreachable),
            vec![5],
        ),
        (FilterPredicate::Protocol("ARP".into()), vec![6]),
    ] {
        test_protocol_filter(&mut app, filter);
        app.rebuild_filter();
        assert_eq!(app.filtered, expected);
    }
    app.set_scope(TrackScope::App(packet_app_key(&app.session, 2)));
    test_protocol_filter(
        &mut app,
        FilterPredicate::Icmpv4(protocol_analyzer_core::Icmpv4Kind::EchoRequest),
    );
    app.rebuild_filter();
    assert_eq!(app.filtered, vec![2]);
}

#[test]
fn unified_filter_uses_one_condition_set_for_match_modes_replay_and_export() {
    let mut app = test_app();
    let bytes = include_bytes!("../../../fixtures/coursework_attribution.pcapng");
    app.load(
        source::from_capture(protocol_analyzer_core::Capture::from_bytes(bytes.to_vec()).unwrap()),
        "filter fixture".into(),
    );
    add_address_test_track(
        &mut app,
        "IP · 任一",
        "0.0.0.0/0",
        source::AddressDirection::Either,
    );
    app.set_scope(TrackScope::Custom(0));
    let end = app.session.duration();
    app.selection = Some((0.0, end));
    app.rebuild_filter();
    let unfiltered = app.filtered_page(0, 20);
    assert!(unfiltered.contains(&0) && unfiltered.contains(&2));
    assert!(!unfiltered.contains(&6), "the selected range is half-open");

    app.activate_frame(0);
    let conditions = vec![
        FilterCondition {
            relation: FilterRelation::Is,
            predicate: FilterPredicate::Protocol("TCP".into()),
        },
        FilterCondition {
            relation: FilterRelation::Is,
            predicate: FilterPredicate::TextContains("ICMP".into()),
        },
    ];
    app.apply_packet_filters(PacketFilterSet::new(FilterMode::All, conditions.clone()).unwrap());
    assert_eq!(app.filtered_len(), 0);
    assert_eq!(app.selected, Some(0));
    assert!(app.selection.is_some() && app.drawer_open);

    let either = PacketFilterSet::new(FilterMode::Any, conditions).unwrap();
    app.apply_packet_filters(either.clone());
    let expected = unfiltered
        .iter()
        .copied()
        .filter(|&id| matches!(app.session.packets[id].protocol.as_str(), "TCP" | "ICMP"))
        .collect::<Vec<_>>();
    assert!(expected.len() > 1 && expected.len() < unfiltered.len());
    assert_eq!(app.filtered_page(0, 20), expected);
    app.replay_seek(0.0);
    app.replay_cursor = None;
    for &id in &expected {
        app.replay_step(true);
        assert_eq!(app.replay_cursor.map(|(_, id)| id), Some(id));
    }
    app.replay_active = false;
    let request = app.prepare_selection_export().unwrap();
    assert_eq!(request.selection.filters, either);
    assert_eq!(request.selection.count, expected.len());
    let (_, mut exported) = app.selection_snapshot().unwrap();
    exported.sort_unstable();
    let mut expected = expected;
    expected.sort_unstable();
    assert_eq!(exported, expected);

    app.apply_packet_filters(PacketFilterSet::default());
    assert_eq!(app.filtered_page(0, 20), unfiltered);
    assert_eq!(app.selection, Some((0.0, end)));
    assert!(app.track_scope == TrackScope::Custom(0));
    assert_eq!(app.selected, Some(0));
    assert_eq!(request.selection.filters.mode(), FilterMode::Any);
}

#[test]
fn workspace_has_one_filter_entry_and_applies_and_clears_content_without_losing_selection() {
    use egui::{Event, Key, Modifiers, PointerButton};
    let mut app = test_app();
    let raw = include_bytes!("../../../fixtures/coursework_attribution.pcapng");
    app.initial_placement_pending = false;
    app.load(
        source::from_capture(protocol_analyzer_core::Capture::from_bytes(raw.to_vec()).unwrap()),
        "filter controls".into(),
    );
    let selection = Some((0.0, app.session.duration()));
    app.selection = selection;
    app.rebuild_filter();
    let all = app.filtered_page(0, 20);
    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    let mut frame = eframe::Frame::_new_kittest();
    let mut run = |app: &mut Analyzer, events| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(1280.0, 850.0))),
                events,
                ..Default::default()
            },
            |ctx| eframe::App::update(app, ctx, &mut frame),
        )
    };
    let bounds = |output: &egui::FullOutput, label: &str| {
        output
            .shapes
            .iter()
            .filter_map(|shape| match &shape.shape {
                egui::Shape::Text(text) if text.galley.text() == label => {
                    let rect = text.galley.rect.translate(text.pos.to_vec2());
                    shape
                        .clip_rect
                        .expand(1.0)
                        .contains_rect(rect)
                        .then_some(rect.center())
                }
                _ => None,
            })
            .collect::<Vec<_>>()
    };
    let key = |key, modifiers| Event::Key {
        key,
        physical_key: None,
        pressed: true,
        repeat: false,
        modifiers,
    };
    let first = run(&mut app, vec![]);
    let entries = bounds(&first, "筛选");
    assert_eq!(entries.len(), 1);
    for old_entry in ["筛选报文", "条件 ▾", "所有协议", "筛选协议、地址或摘要"]
    {
        assert!(
            bounds(&first, old_entry).is_empty(),
            "duplicate entry {old_entry}"
        );
    }
    let advanced = bounds(&first, "高级筛选…");
    assert_eq!(advanced.len(), 1, "one advanced filter action");
    let pos = advanced[0];
    run(
        &mut app,
        timeline_pointer(pos, PointerButton::Primary, true),
    );
    run(
        &mut app,
        timeline_pointer(pos, PointerButton::Primary, false),
    );
    let open = run(&mut app, vec![]);
    assert!(
        !bounds(&open, "应用").is_empty(),
        "the single entry opens the builder"
    );
    run(&mut app, vec![key(Key::Escape, Modifiers::NONE)]);
    run(&mut app, vec![key(Key::K, Modifiers::COMMAND)]);
    let reopened = run(&mut app, vec![]);
    assert!(
        !bounds(&reopened, "应用").is_empty(),
        "Cmd+K uses the same builder"
    );
    run(&mut app, vec![Event::Text("icmp".into())]);
    assert!(app.packet_filters.is_empty());
    assert_eq!(app.filtered_page(0, 20), all);
    let edit = run(&mut app, vec![]);
    let apply = bounds(&edit, "应用")[0];
    run(
        &mut app,
        timeline_pointer(apply, PointerButton::Primary, true),
    );
    run(
        &mut app,
        timeline_pointer(apply, PointerButton::Primary, false),
    );
    let result = run(&mut app, vec![]);
    assert_eq!(
        app.packet_filters.conditions(),
        &[FilterCondition {
            relation: FilterRelation::Is,
            predicate: FilterPredicate::TextContains("icmp".into()),
        }]
    );
    assert_eq!(app.filtered_page(0, 20), [2, 3, 4, 5]);
    assert_eq!(app.selection, selection);
    let clear = bounds(&result, "清除高级条件 ×")[0];
    run(
        &mut app,
        timeline_pointer(clear, PointerButton::Primary, true),
    );
    run(
        &mut app,
        timeline_pointer(clear, PointerButton::Primary, false),
    );
    assert!(app.packet_filters.is_empty());
    assert_eq!(app.filtered_page(0, 20), all);
    assert_eq!(app.selection, selection);
}

#[test]
fn narrow_workspace_creates_named_track_through_the_grouped_editor() {
    use egui::{Event, PointerButton};
    let mut app = test_app();
    app.initial_placement_pending = false;
    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    let mut frame = eframe::Frame::_new_kittest();
    let mut render = |app: &mut Analyzer, events| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(780.0, 560.0))),
                events,
                ..Default::default()
            },
            |ctx| eframe::App::update(app, ctx, &mut frame),
        )
    };
    let text_center = |output: &egui::FullOutput, wanted: &str| {
        output
            .shapes
            .iter()
            .find_map(|shape| match &shape.shape {
                egui::Shape::Text(text) if text.galley.text() == wanted => {
                    let rect = Rect::from_min_size(text.pos, text.galley.size())
                        .intersect(shape.clip_rect);
                    rect.is_positive().then_some(rect.center())
                }
                _ => None,
            })
            .unwrap_or_else(|| panic!("missing control {wanted:?}"))
    };
    let start = render(&mut app, vec![]);
    let mut click = |app: &mut Analyzer, display: &egui::FullOutput, label, text: Option<&str>| {
        let point = text_center(display, label);
        render(app, timeline_pointer(point, PointerButton::Primary, true));
        render(app, timeline_pointer(point, PointerButton::Primary, false));
        render(
            app,
            text.map(|text| Event::Text(text.to_owned()))
                .into_iter()
                .collect(),
        )
    };
    let editor = click(&mut app, &start, "＋ 新建", None);
    let named = click(&mut app, &editor, "轨道名称", Some("验证轨道"));
    let ready = click(
        &mut app,
        &named,
        "输入要匹配的地址、协议或摘要",
        Some("udp"),
    );
    let saved = click(&mut app, &ready, "应用", None);
    assert_eq!(app.custom_tracks.len(), 1);
    let track = &app.custom_tracks[0];
    assert_eq!(track.name, "验证轨道");
    assert_eq!(
        packet_filter_ui::filter_label(&track.filter),
        "内容 包含 udp"
    );
    assert!(app.session.custom_track_ready(track.id));
    let manager = click(&mut app, &saved, "轨道管理", None);
    assert!(app.show_custom_tracks);
    assert!(text_center(&manager, "编辑").x < 780.0);
}

#[test]
fn live_custom_tracks_keep_exact_grouped_membership_and_stable_identity_across_lifecycle() {
    use protocol_analyzer_core::{Observation, SourceMetadata};
    use source::AddressDirection::{Destination, Either, Source};

    let metadata = SourceMetadata {
        backend: "custom-rails".into(),
        interface: None,
        clock: None,
    };
    let template = source::sample().raw(0).unwrap();
    let observation = |ticks, src, dst| {
        let mut data = template.clone();
        data[26..30].copy_from_slice(&[10, 0, 0, src]);
        data[30..34].copy_from_slice(&[10, 0, 0, dst]);
        Observation {
            timestamp_ticks: Some(ticks),
            ticks_per_second: Some(2),
            timestamp_offset_seconds: Some(0),
            interface_id: 0,
            section: 0,
            linktype: 1,
            original_len: data.len() as u32,
            data,
        }
    };
    let mut session = Session::new_live(metadata.clone()).unwrap();
    session
        .append_live(vec![
            observation(100, 1, 9),
            observation(102, 2, 3),
            observation(104, 2, 9),
            observation(106, 1, 9),
            observation(108, 4, 3),
        ])
        .unwrap();
    let address = |direction, octet| FilterCondition {
        relation: FilterRelation::Is,
        predicate: FilterPredicate::Address {
            direction,
            matcher: format!("10.0.0.{octet}").parse().unwrap(),
        },
    };
    let a = PacketFilterSet::from_rows(vec![vec![address(Either, 1)]]).unwrap();
    let bc = PacketFilterSet::from_rows(vec![vec![address(Source, 2), address(Destination, 3)]])
        .unwrap();
    let combined = PacketFilterSet::from_rows(vec![
        vec![address(Either, 1)],
        vec![address(Source, 2), address(Destination, 3)],
    ])
    .unwrap();

    let mut app = test_app();
    app.initial_placement_pending = false;
    app.load(session, "test".into());
    assert!(app.quick_custom_tracks().is_empty());
    app.selected = Some(1);
    let quick = app.quick_custom_tracks();
    assert_eq!(quick.len(), 3);
    assert_eq!(quick[2].1, "10.0.0.2 → 10.0.0.3");
    assert_eq!(quick[2].2, bc);
    app.selected = None;
    let a_id = app.add_custom_track("A".into(), a.clone());
    let bc_id = app.add_custom_track("B→C".into(), bc.clone());
    let combined_id = app.add_custom_track("A 或 B→C".into(), combined);
    app.follow_latest();
    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    let mut frame = eframe::Frame::_new_kittest();
    let mut render = |app: &mut Analyzer| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(780.0, 560.0))),
                ..Default::default()
            },
            |ctx| eframe::App::update(app, ctx, &mut frame),
        )
    };
    let first = render(&mut app);
    assert!(first.shapes.iter().any(
        |shape| matches!(&shape.shape, egui::Shape::Text(text) if text.galley.text() == "轨道管理")
    ));
    assert!(!first.shapes.iter().any(|shape| matches!(&shape.shape, egui::Shape::Text(text) if text.galley.text() == "地址对照" || text.galley.text() == "平滑")));
    let ids = |app: &Analyzer, id| {
        app.indexed_lanes
            .iter()
            .find(|lane| lane.scope == PageScope::Custom(id))
            .unwrap()
            .view
            .points
            .as_ref()
            .unwrap()
            .iter()
            .map(|point| point.id)
            .collect::<Vec<_>>()
    };
    for _ in 0..3 {
        render(&mut app);
    }
    assert_eq!(ids(&app, a_id), [0, 3]);
    assert_eq!(ids(&app, bc_id), [1]);
    assert_eq!(ids(&app, combined_id), [0, 1, 3]);

    app.set_scope(TrackScope::Custom(bc_id));
    app.selection = Some((0.0, 4.0));
    app.rebuild_filter();
    assert_eq!(app.filtered_page(0, 8), [1]);
    app.commit_capture_batch(
        source::PreparedLiveBatch::plain(
            metadata,
            vec![
                observation(103, 2, 3),
                observation(107, 2, 9),
                observation(109, 1, 9),
                observation(110, 9, 1),
            ],
        )
        .unwrap(),
    );
    assert!(app.packet_query_pending());
    assert!(matches!(
        app.selection_snapshot(),
        Err("筛选中，请等当前查询完成后再导出。")
    ));
    for _ in 0..3 {
        render(&mut app);
    }
    assert_eq!(ids(&app, a_id), [0, 3, 7, 8]);
    assert_eq!(ids(&app, bc_id), [1, 5]);
    assert_eq!(ids(&app, combined_id), [0, 1, 5, 3, 7, 8]);
    assert_eq!(app.selection_snapshot().unwrap().1, [1, 5]);

    app.update_custom_track(bc_id, "更名".into(), bc);
    assert!(
        app.session.custom_track_ready(bc_id),
        "rename retains the exact postings"
    );
    for n in 0..12 {
        app.add_custom_track(format!("额外 {n}"), a.clone());
    }
    app.move_custom_track(bc_id, 13);
    render(&mut app);
    render(&mut app);
    assert!(!app
        .indexed_lanes
        .iter()
        .any(|lane| lane.scope == PageScope::Custom(bc_id)));
    assert!(
        app.session.custom_track_ready(bc_id),
        "offscreen selected track remains demanded"
    );
    assert_eq!(app.track_scope_label(), "更名");
    assert_eq!(app.selection_snapshot().unwrap().1, [1, 5]);

    app.update_custom_track(bc_id, "更名".into(), a);
    assert!(app.packet_query_pending());
    for _ in 0..3 {
        render(&mut app);
    }
    assert!(app.track_scope == TrackScope::Custom(bc_id));
    assert_eq!(app.selection, Some((0.0, 4.0)));
    assert_eq!(app.selection_snapshot().unwrap().1, [0, 3]);
    app.set_custom_track_visible(bc_id, false);
    assert!(app.track_scope == TrackScope::Overall);
    assert_eq!(app.selection, None);
    assert!(!app.session.custom_track_ready(bc_id));
    app.set_custom_track_visible(bc_id, true);
    assert!(app.custom_track(bc_id).unwrap().visible);
    app.delete_custom_track(bc_id);
    assert!(app.custom_track(bc_id).is_none());
    assert!(app.custom_track(a_id).is_some() && app.custom_track(combined_id).is_some());
    app.load(source::sample(), "new session".into());
    assert!(app.custom_track(a_id).is_some() && app.custom_track(combined_id).is_some());
    render(&mut app);
    assert!(app.session.custom_track_ready(a_id));
}

#[test]
fn selection_belongs_to_its_application_scope() {
    let mut app = test_app();
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/coursework_attribution.pcapng");
    app.session = source::open(&path).unwrap();
    app.view = (0.0, 1.2);
    let name = packet_app_name(&app.session, 0);
    assert!(name.contains("demo-curl"));
    app.set_scope(TrackScope::App(packet_app_key(&app.session, 0)));
    app.selection = Some((0.0, 0.2));
    app.rebuild_filter();
    assert_eq!(app.filtered, vec![0, 1]);
    assert_eq!(app.selection, Some((0.0, 0.2)));
    app.set_scope(TrackScope::App(None));
    assert_eq!(app.filtered, vec![6]);
    assert_eq!(app.selection, None);
}

#[test]
fn narrow_packet_row_keeps_direction_and_opens_frame_without_seeking() {
    let mut app = test_app();
    let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/coursework_attribution.pcapng");
    app.load(source::open(&fixture).unwrap(), "synthetic".into());
    app.filtered = vec![0];
    app.playing = true;
    app.replay_active = true;
    app.selected_field = Some((14, 1));
    let playhead = app.playhead;
    let view = app.view;
    let selection = app.selection;
    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    let run = |app: &mut Analyzer, events| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(292.0, 380.0))),
                events,
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| app.packet_list(ui));
            },
        )
    };
    let first = run(&mut app, Vec::new());
    let text_shape = |label: &str| {
        first.shapes.iter().find_map(|shape| match &shape.shape {
            egui::Shape::Text(text) if text.galley.text() == label => Some(text.pos),
            _ => None,
        })
    };
    let arrow = text_shape("→").expect("compact row retains the endpoint direction");
    let source =
        text_shape("192.0.2.10:51514").expect("compact row retains the source address and port");
    let destination = text_shape("203.0.113.24:443")
        .expect("compact row retains the destination address and port");
    let frame = text_shape("#1").expect("visible source frame number");
    assert!(source.x < arrow.x && arrow.x < destination.x && destination.x < frame.x);
    let pos = frame + egui::vec2(2.0, 4.0);
    let pointer = |pressed| egui::Event::PointerButton {
        pos,
        button: egui::PointerButton::Primary,
        pressed,
        modifiers: egui::Modifiers::NONE,
    };
    run(
        &mut app,
        vec![egui::Event::PointerMoved(pos), pointer(true)],
    );
    run(&mut app, vec![pointer(false)]);
    assert_eq!(app.selected, Some(0));
    assert_eq!(app.selected_field, None);
    assert!(app.drawer_open && app.playing);
    assert_eq!(app.playhead, playhead);
    assert_eq!(app.view, view);
    assert_eq!(app.selection, selection);

    app.drawer_open = false;
    run(
        &mut app,
        vec![egui::Event::Key {
            key: egui::Key::Enter,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::NONE,
        }],
    );
    assert!(app.drawer_open, "a focused packet opens with Enter");

    run(
        &mut app,
        vec![egui::Event::Key {
            key: egui::Key::F,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::COMMAND,
        }],
    );
    run(&mut app, vec![egui::Event::Text("udp".into())]);
    assert!(
        app.packet_filters.is_empty(),
        "typing a draft must not change the applied list"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn narrow_chrome_keeps_document_capture_and_feedback_distinct() {
    let ctx = egui::Context::default();
    let mut style = (*ctx.style()).clone();
    theme::configure(&mut style);
    ctx.set_style(style);
    let screen = Rect::from_min_size(Pos2::ZERO, egui::vec2(780.0, 560.0));
    let mut app = test_app();
    let long_name = format!("{}-course.pcapng", "segment-".repeat(40));
    let path = PathBuf::from("private-capture-directory").join(&long_name);
    app.load_file(source::sample(), path.clone());
    app.status = "已刷新网卡".into();
    app.capture.interface = "lo0".into();
    let input = || egui::RawInput {
        screen_rect: Some(screen),
        ..Default::default()
    };
    let _ = ctx.run(input(), |ctx| app.workspace_header(ctx));
    let output = ctx.run(input(), |ctx| app.workspace_header(ctx));
    let text_rect = |wanted: &str| {
        output
            .shapes
            .iter()
            .find_map(|shape| match &shape.shape {
                egui::Shape::Text(text) if text.galley.text() == wanted => {
                    Some(text.visual_bounding_rect())
                }
                _ => None,
            })
            .unwrap_or_else(|| panic!("missing {wanted}"))
    };
    let source = text_rect("抓包文件");
    let settings = text_rect("设置");
    let file = text_rect("文件");
    let start = text_rect("开始采集");
    let status = text_rect("已刷新网卡");
    assert!(source.left() < file.left() && file.right() < start.left());
    assert!((file.center().y - start.center().y).abs() < 3.0);
    assert!(settings.right() <= screen.right() && start.right() < settings.left());
    assert!(status.top() > screen.bottom() - 32.0);
    for moved in ["远端工作台", "lo0", "采集条件", "另存抓包…", "轨道显示"] {
        assert!(
            output.shapes.iter().all(|shape| !matches!(&shape.shape,
            egui::Shape::Text(text) if text.galley.text() == moved)),
            "unexpected top-level action {moved}"
        );
    }
    assert!(matches!(&app.viewed_source, ViewedSource::File(file) if file == &path));
    assert!(output.shapes.iter().all(|shape| !matches!(&shape.shape,
        egui::Shape::Text(text) if text.galley.text().contains("private-capture-directory"))));
}

#[test]
fn narrow_result_picker_routes_a_real_connection_without_changing_scope() {
    use inspector_ui::AnalysisMode;

    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    let mut app = test_app();
    let fixture =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/coursework_attribution.pcapng");
    app.load_file(source::open(&fixture).unwrap(), fixture);
    app.selection = Some((0.0, 0.5));
    app.rebuild_filter();
    let original_range = app.selection;
    let original_ids = app.filtered_page(0, 10);
    let render = |app: &mut Analyzer, events| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(290.0, 550.0))),
                events,
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| app.packet_list(ui));
            },
        )
    };
    let point = |output: &egui::FullOutput, wanted: &str| {
        output
            .shapes
            .iter()
            .find_map(|shape| {
                let egui::Shape::Text(text) = &shape.shape else {
                    return None;
                };
                if text.galley.text() != wanted {
                    return None;
                }
                let rect = text
                    .galley
                    .rect
                    .translate(text.pos.to_vec2())
                    .intersect(shape.clip_rect);
                rect.is_positive().then(|| rect.center())
            })
            .unwrap_or_else(|| panic!("missing visible {wanted}"))
    };
    let click = |app: &mut Analyzer, point| {
        render(
            app,
            timeline_pointer(point, egui::PointerButton::Primary, true),
        );
        render(
            app,
            timeline_pointer(point, egui::PointerButton::Primary, false),
        );
        render(app, vec![])
    };
    let start = render(&mut app, vec![]);
    let menu = click(&mut app, point(&start, "报文"));
    for item in ["双向连接", "进程", "协议事务", "诊断事件"] {
        point(&menu, item);
    }
    click(&mut app, point(&menu, "双向连接"));
    let page = app.analysis_page(&ctx, AnalysisMode::Connections);
    assert!(!page.pending && !page.rows.is_empty());
    let results = render(&mut app, vec![]);
    point(&results, "连接");
    let row = &page.rows[0];
    let selected = click(&mut app, point(&results, &row.primary));
    assert!(app.analysis_row_active(&ctx, row));
    assert!(app.drawer_open);
    assert_eq!(app.selection, original_range);
    assert_eq!(app.filtered_page(0, 10), original_ids);
    let menu = click(&mut app, point(&selected, "连接"));
    click(&mut app, point(&menu, "报文"));
    let packets = render(&mut app, vec![]);
    point(&packets, "#1");
    assert_eq!(app.selection, original_range);
}

#[test]
fn wide_result_modes_select_a_current_range_with_one_click() {
    use inspector_ui::AnalysisMode;

    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    let mut app = test_app();
    let range = app.selection;
    let render = |app: &mut Analyzer, events| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(520.0, 450.0))),
                events,
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| app.packet_list(ui));
            },
        )
    };
    let out = render(&mut app, vec![]);
    let center = |label| {
        out.shapes
            .iter()
            .find_map(|s| {
                let egui::Shape::Text(t) = &s.shape else {
                    return None;
                };
                (t.galley.text() == label && !t.galley.elided)
                    .then(|| t.galley.rect.translate(t.pos.to_vec2()).center())
            })
            .unwrap_or_else(|| panic!("missing analysis mode {label}"))
    };
    let y = center("报文").y;
    for label in ["双向连接", "进程", "协议事务", "诊断事件"] {
        assert!((center(label).y - y).abs() < 1.0);
    }
    let process = center("进程");
    render(
        &mut app,
        timeline_pointer(process, egui::PointerButton::Primary, true),
    );
    render(
        &mut app,
        timeline_pointer(process, egui::PointerButton::Primary, false),
    );
    assert_eq!(
        ctx.data(|d| d.get_temp::<AnalysisMode>(egui::Id::new((
            "workspace-result-mode",
            app.session_generation
        )))),
        Some(AnalysisMode::Processes)
    );
    assert_eq!(app.selection, range);
}

#[test]
fn process_results_keep_unattributed_frames_selectable_after_named_processes() {
    use inspector_ui::AnalysisMode;
    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    let mut app = test_app();
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/coursework_attribution.pcapng");
    app.load_file(source::open(&path).unwrap(), path);
    ctx.data_mut(|data| {
        data.insert_temp(
            egui::Id::new(("workspace-result-mode", app.session_generation)),
            AnalysisMode::Processes,
        )
    });
    let render = |app: &mut Analyzer, events| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(290.0, 560.0))),
                events,
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| app.packet_list(ui));
            },
        )
    };
    let deadline = Instant::now() + std::time::Duration::from_secs(2);
    let page = loop {
        let _ = render(&mut app, vec![]);
        let page = app.analysis_page(&ctx, AnalysisMode::Processes);
        if !page.pending {
            break page;
        }
        assert!(Instant::now() < deadline);
    };
    let output = render(&mut app, vec![]);
    let center = |label: &str| {
        output
            .shapes
            .iter()
            .find_map(|shape| {
                let egui::Shape::Text(text) = &shape.shape else {
                    return None;
                };
                (text.galley.text() == label && !text.galley.elided)
                    .then(|| text.galley.rect.translate(text.pos.to_vec2()).center())
            })
            .unwrap_or_else(|| panic!("missing process row: {label}"))
    };
    let curl = center("demo-curl · 41001");
    let ping = center("demo-ping · 42002");
    let unknown = center("归属未知");
    assert!(unknown.y > curl.y && unknown.y > ping.y);
    let missing = page
        .rows
        .iter()
        .find(|row| row.primary == "归属未知")
        .unwrap();
    assert_eq!(missing.evidence_count, 1);
    render(
        &mut app,
        timeline_pointer(unknown, egui::PointerButton::Primary, true),
    );
    render(
        &mut app,
        timeline_pointer(unknown, egui::PointerButton::Primary, false),
    );
    assert!(app.analysis_row_active(&ctx, missing));

    let process = page
        .rows
        .iter()
        .find(|row| row.primary == "demo-curl · 41001")
        .unwrap();
    app.activate_analysis_row(&ctx, process);
    let detail = ctx.run(egui::RawInput::default(), |ctx| {
        egui::CentralPanel::default().show(ctx, |ui| {
            assert!(app.show_analysis_inspector(ui));
        });
    });
    let labels: Vec<_> = detail
        .shapes
        .iter()
        .filter_map(|shape| {
            if let egui::Shape::Text(text) = &shape.shape {
                Some(text.galley.text())
            } else {
                None
            }
        })
        .collect();
    assert_eq!(
        labels
            .iter()
            .filter(|label| label.contains("捕获记录的进程"))
            .count(),
        1
    );
    assert!(labels.contains(&"#1 · TCP"));
    assert!(labels.contains(&"#2 · UDP"));
    let clock = capture_clock::format_local(app.session.packet_timestamp_ns(1), 3, false).unwrap();
    assert!(labels.iter().any(|label| label.starts_with(clock.as_str())));
}

fn test_app() -> Analyzer {
    Analyzer {
        remote: crate::remote::Remote::default(),
        remote_complete: false,
        remote_appending: false,
        workspace_remote: false,
        remote_range_mode: false,
        remote_range: None,
        viewport_provider: None,
        remote_download_open: false,
        session: source::sample(),
        viewed_source: ViewedSource::Example("测试数据"),
        view: (2.0, 12.0),
        previous_view: None,
        focused_selection: None,
        selection: Some((3.0, 5.0)),
        drag_start: None,
        drag_handle: None,
        timeline_press: None,
        chart_style: ChartStyle::Bars,
        inspector_tab: InspectorTab::Packet,
        selected_journey_event: None,
        link_cache: None,
        journey_finder: journey::JourneyFinder::default(),
        detail_snapshot: None,
        session_generation: 0,
        retis: None,
        follow_live: false,
        plot_detail: plot_ui::PlotCache::default(),
        plot_overview: plot_ui::PlotCache::default(),
        show_settings: false,
        show_comparison_guides: true,
        show_idle_tracks: false,
        index_next_capture: false,
        capture_index_requested: false,
        #[cfg(target_os = "macos")]
        managed_config: None,
        #[cfg(target_os = "macos")]
        pending_managed_open: None,
        #[cfg(target_os = "macos")]
        managed_open_scope: None,
        #[cfg(target_os = "macos")]
        storage_preferences_path: None,
        #[cfg(target_os = "macos")]
        storage_preferences_error: None,
        #[cfg(target_os = "macos")]
        storage_draft: crate::recording_storage_view::RecordingStorageDraft::default(),
        #[cfg(target_os = "macos")]
        storage_auto_pending_config: None,
        #[cfg(target_os = "macos")]
        storage_status: None,
        #[cfg(target_os = "macos")]
        storage_preview: None,
        #[cfg(target_os = "macos")]
        storage_inspection: None,
        #[cfg(target_os = "macos")]
        storage_release_review_rx: None,
        #[cfg(target_os = "macos")]
        storage_release_exec_rx: None,
        #[cfg(target_os = "macos")]
        storage_reviewed_release: None,
        #[cfg(target_os = "macos")]
        storage_release_notice: None,
        #[cfg(target_os = "macos")]
        storage_keep_rx: None,
        #[cfg(target_os = "macos")]
        storage_keep_target: None,
        #[cfg(target_os = "macos")]
        managed_reserved: None,
        #[cfg(target_os = "macos")]
        managed_auto_policy: None,
        #[cfg(target_os = "macos")]
        managed_finishing: false,
        #[cfg(target_os = "macos")]
        managed_seal_rx: None,
        live_window_seconds: 30.0,
        pan_origin: None,
        overview_drag: None,
        overview_context: None,
        live_frame: None,
        track_drag_start: None,
        track_drag_projection: None,
        capture_filter_dirty: false,
        capture_filter_updated: Instant::now(),
        preparation: None,
        prepare_pending: std::collections::VecDeque::new(),
        prepare_outstanding: 0,
        prepare_next: 0,
        prepare_expected: 0,
        capture_finish_pending: None,
        prepare_barrier_required: false,
        journey: None,
        journey_rx: None,
        packet_filters: PacketFilterSet::default(),
        pending_pinned_filter: None,
        filtered: Vec::new(),
        indexed_filter: None,
        pending_frame_query: None,
        selected: Some(10),
        packet_from_analysis: false,
        selected_field: None,
        drawer_open: false,
        drawer_dismissal: DrawerDismissal::default(),
        drawer_motion: drawer_motion::Motion::default(),
        drawer_presenter: drawer_presentation::Presenter::default(),
        drawer_alive: false,
        drawer_ready: false,
        drawer_fallback: false,
        drawer_initial_size: None,
        initial_placement_pending: true,
        native_probe: None,
        custom_tracks: Vec::new(),
        next_custom_track: 0,
        show_custom_tracks: false,
        reveal_custom_track: None,
        track_scope: TrackScope::Overall,
        packet_list_request: None,
        track_cache: None,
        indexed_catalog: None,
        indexed_lanes: Vec::new(),
        playing: false,
        playback_list_follow: true,
        replay_active: false,
        playhead: 17.9,
        replay_cursor: None,
        last_frame: Instant::now(),
        status: String::new(),
        probe: None,
        unsaved: false,
        pending: None,
        open_rx: None,
        open_test_gate: None,
        open_issue: None,
        opened_index: None,
        indexed_save_rx: None,
        pending_selection_export: None,
        selection_export_rx: None,
        capture: platform::CaptureController::default(),
        capture_session_started: false,
        capture_ingest_failed: false,
    }
}

fn wait_for_preparation(app: &mut Analyzer) {
    let deadline = Instant::now() + std::time::Duration::from_secs(5);
    while app.capture_busy() && Instant::now() < deadline {
        app.drain_preparations();
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    assert!(!app.capture_busy(), "capture preparation did not finish");
}
#[test]
fn egui_events_only_navigate_when_pointer_is_on_timeline() {
    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    let mut app = test_app();
    app.follow_live = true;
    let run = |app: &mut Analyzer, events: Vec<egui::Event>| {
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(1000.0, 600.0),
            )),
            events,
            ..Default::default()
        };
        let _ = ctx.run(input, |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| app.timeline(ui, false));
        });
    };
    run(
        &mut app,
        vec![
            egui::Event::PointerMoved(egui::pos2(100.0, 500.0)),
            egui::Event::Zoom(1.25),
        ],
    );
    assert_eq!(app.view, (2.0, 12.0));
    assert!(
        app.follow_live,
        "gesture outside timeline must not disable follow"
    );
    run(
        &mut app,
        vec![
            egui::Event::PointerMoved(egui::pos2(250.0, 40.0)),
            egui::Event::Zoom(1.25),
            egui::Event::MouseWheel {
                unit: egui::MouseWheelUnit::Point,
                delta: egui::vec2(0.0, 50.0),
                modifiers: egui::Modifiers::default(),
            },
        ],
    );
    assert!(
        ((app.view.1 - app.view.0) - 8.0).abs() < 1e-6,
        "pinch and wheel must not double zoom: {:?}",
        app.view
    );
    assert!(!app.follow_live, "timeline pinch exits follow");
    let old_view = app.view;
    run(
        &mut app,
        vec![
            egui::Event::PointerMoved(egui::pos2(250.0, 40.0)),
            egui::Event::MouseWheel {
                unit: egui::MouseWheelUnit::Point,
                delta: egui::vec2(40.0, 0.0),
                modifiers: egui::Modifiers::default(),
            },
        ],
    );
    assert!(app.view.0 < old_view.0);
    assert!(((app.view.1 - app.view.0) - (old_view.1 - old_view.0)).abs() < 1e-9);
    assert_eq!(app.selection, Some((3.0, 5.0)));
    assert_eq!(app.selected, Some(10));
}
#[test]
fn unsaved_data_blocks_start() {
    let mut app = test_app();
    app.unsaved = true;
    app.request_action(Action::Start, &egui::Context::default());
    assert!(matches!(app.pending, Some(Action::Start)));
    assert!(!app.capture.capabilities().active);
}
#[test]
fn detail_snapshot_survives_session_replacement_until_close() {
    let mut app = test_app();
    app.selected = Some(10);
    app.drawer_open = true;
    app.refresh_detail_snapshot();
    assert_eq!(app.detail_snapshot.as_ref().unwrap().index, 10);
    let generation = app.detail_snapshot.as_ref().unwrap().generation;
    app.load(source::sample(), "replacement".into());
    app.refresh_detail_snapshot();
    assert_eq!(app.detail_snapshot.as_ref().unwrap().generation, generation);
    assert_eq!(
        app.detail_snapshot
            .as_ref()
            .unwrap()
            .raw
            .as_ref()
            .unwrap()
            .len(),
        42
    );
}

#[test]
fn detail_snapshot_uses_on_demand_fields_after_live_spool() {
    let mut app = test_app();
    let mut session = Session::new_live(protocol_analyzer_core::SourceMetadata {
        backend: "synthetic".into(),
        interface: None,
        clock: None,
    })
    .unwrap();
    let raw = source::sample().raw(0).unwrap();
    let batch = (0..26_000u64)
        .map(|i| protocol_analyzer_core::Observation {
            timestamp_ticks: Some(i * 1_000),
            ticks_per_second: Some(1_000_000),
            timestamp_offset_seconds: Some(0),
            interface_id: 0,
            section: 0,
            linktype: 1,
            original_len: raw.len() as u32,
            data: raw.clone(),
        })
        .collect();
    session.append_live(batch).unwrap();
    assert!(
        session.has_spooled_raw(),
        "fixture must exercise spooled frames"
    );
    app.session = session;
    app.selected = Some(0);
    app.drawer_open = true;
    app.detail_snapshot = None;
    app.refresh_detail_snapshot();
    let detail = app.detail_snapshot.as_ref().unwrap();
    assert_eq!(detail.raw.as_ref().unwrap(), &raw);
    assert!(!detail.fields.as_ref().unwrap().is_empty());
}
#[test]
fn following_uses_one_publication_and_preserves_both_current_spans() {
    use protocol_analyzer_core::{Observation, SourceMetadata};
    let mut app = test_app();
    let source = SourceMetadata {
        backend: "coherent follow fixture".into(),
        interface: None,
        clock: None,
    };
    let mut session = Session::new_live(source.clone()).unwrap();
    let data = source::sample().raw(0).unwrap();
    let observation = |timestamp_ticks| Observation {
        timestamp_ticks: Some(timestamp_ticks),
        ticks_per_second: Some(1_000_000),
        timestamp_offset_seconds: Some(0),
        interface_id: 0,
        section: 0,
        linktype: 1,
        original_len: data.len() as u32,
        data: data.clone(),
    };
    let append = |app: &mut Analyzer, times: &[u64]| {
        let observations = times.iter().copied().map(observation).collect();
        app.commit_capture_batch(
            source::PreparedLiveBatch::plain(source.clone(), observations).unwrap(),
        );
    };
    session
        .append_live(
            [1_000_000, 41_000_000]
                .into_iter()
                .map(observation)
                .collect(),
        )
        .unwrap();
    app.load(session, "synthetic".into());
    app.view = (7.0, 23.0);
    app.overview_context = Some((0.0, 38.0));
    app.return_to_latest();
    let assert_anchor = |range: navigation::Range, end: f64, span: f64| {
        assert!(((range.1 - range.0) - span).abs() < 1e-9);
        assert!(((end - range.0) / span - 0.8).abs() < 1e-9);
    };
    let ranges = (app.view, app.overview_range());
    assert_anchor(ranges.0, 40.0, 16.0);
    assert_anchor(ranges.1, 40.0, 38.0);
    let detail_step = plot_ui::stable_grid(ranges.0, 64).step;
    let overview_step = plot_ui::stable_grid(ranges.1, 64).step;
    append(&mut app, &[42_000_000, 43_000_000]);
    append(&mut app, &[45_000_000, 46_000_000]);
    assert_eq!(app.session.duration(), 45.0);
    assert!(app.capture_filter_dirty);
    assert_eq!(app.live_follow_endpoint(), Some(40.0));
    assert_eq!(app.overview_latest_endpoint(), Some(40.0));
    assert_eq!((app.view, app.overview_range()), ranges);
    let ctx = egui::Context::default();
    app.update_capture(&ctx);
    for step in 45..185 {
        append(&mut app, &[(step + 1) * 1_000_000 + 371]);
        app.update_capture(&ctx);
        let end = app.session.duration();
        assert_eq!(app.live_follow_endpoint(), Some(end));
        assert_eq!(app.overview_latest_endpoint(), Some(end));
        assert_anchor(app.view, end, 16.0);
        assert_anchor(app.overview_range(), end, 38.0);
        assert_eq!(plot_ui::stable_grid(app.view, 64).step, detail_step);
        assert_eq!(
            plot_ui::stable_grid(app.overview_range(), 64).step,
            overview_step
        );
    }
    let ranges = (app.view, app.overview_range());
    append(&mut app, &[500_000, 103_001_000]);
    app.update_capture(&ctx);
    assert_eq!(app.session.time_bounds(0).unwrap().0, -0.5);
    assert_eq!(
        (app.view, app.overview_range()),
        ranges,
        "late arrivals cannot move the live edge"
    );

    app.follow_live = false;
    append(&mut app, &[901_000_000]);
    app.update_capture(&ctx);
    assert_eq!((app.view, app.overview_range()), ranges);
    assert_eq!(app.live_follow_endpoint(), None);
    assert_eq!(app.overview_latest_endpoint(), Some(900.0));
    app.return_to_latest();
    assert_anchor(app.view, 900.0, 16.0);
    assert_anchor(app.overview_range(), 900.0, 38.0);
    app.zoom_view(app.view.1, 0.5, true);
    append(&mut app, &[902_000_000]);
    app.update_capture(&ctx);
    assert_anchor(app.view, 901.0, 8.0);
    assert_anchor(app.overview_range(), 901.0, 38.0);
}

#[test]
fn startup_latest_paints_a_fixed_anchor_and_only_real_time_is_selectable() {
    use protocol_analyzer_core::{Observation, SourceMetadata};

    let source = SourceMetadata {
        backend: "synthetic startup".into(),
        interface: None,
        clock: None,
    };
    let bytes = source::sample().raw(0).unwrap();
    let mut app = test_app();
    app.initial_placement_pending = false;
    app.load(Session::new_live(source.clone()).unwrap(), "startup".into());
    app.follow_latest();
    let append = |app: &mut Analyzer, ticks| {
        app.commit_capture_batch(
            source::PreparedLiveBatch::plain(
                source.clone(),
                vec![Observation {
                    timestamp_ticks: ticks,
                    ticks_per_second: ticks.map(|_| 1_000_000),
                    timestamp_offset_seconds: ticks.map(|_| 0),
                    interface_id: 0,
                    section: 0,
                    linktype: 1,
                    original_len: bytes.len() as u32,
                    data: bytes.clone(),
                }],
            )
            .unwrap(),
        );
    };

    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    let mut frame = eframe::Frame::_new_kittest();
    let mut run = |app: &mut Analyzer, events| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(1280.0, 850.0))),
                events,
                ..Default::default()
            },
            |ctx| eframe::App::update(app, ctx, &mut frame),
        )
        .shapes
    };
    let plot_rect = |shapes: &[egui::epaint::ClippedShape]| {
        shapes
            .iter()
            .filter_map(|s| match &s.shape {
                egui::Shape::Rect(r) if r.fill == TIMELINE_BG && r.rect.height() > 30.0 => {
                    Some(r.rect)
                }
                _ => None,
            })
            .max_by(|a, b| a.height().total_cmp(&b.height()))
            .expect("main plot")
    };
    let latest_x = |shapes: &[egui::epaint::ClippedShape], plot: Rect| {
        shapes.iter().find_map(|s| match &s.shape {
            egui::Shape::LineSegment {
                points: [a, b],
                stroke,
            } if stroke.color == TEAL
                && a.x == b.x
                && a.y == plot.top() + 2.0
                && b.y == plot.bottom() - 2.0 =>
            {
                Some(a.x)
            }
            _ => None,
        })
    };
    append(&mut app, None);
    let empty = run(&mut app, vec![]);
    assert_eq!(app.live_follow_endpoint(), None);
    assert!(latest_x(&empty, plot_rect(&empty)).is_none());

    for (ticks, end) in [(5_000_000, 0.0), (5_250_000, 0.25), (13_000_000, 8.0)] {
        append(&mut app, Some(ticks));
        let shapes = run(&mut app, vec![]);
        let plot = plot_rect(&shapes);
        assert_eq!(app.live_follow_endpoint(), Some(end));
        assert_eq!(app.session.duration(), end);
        assert!((app.view.1 - app.view.0 - 30.0).abs() < 1e-9);
        let x = latest_x(&shapes, plot).expect("Latest marker");
        assert!((x - (plot.left() + 0.8 * plot.width())).abs() <= 1.0 / ctx.pixels_per_point());
        assert!(shapes.iter().all(|s| match &s.shape {
            egui::Shape::Text(t) => {
                let label = t.galley.text();
                !label.starts_with('-') || !label.ends_with(" s")
            }
            _ => true,
        }));
    }

    // The reordered frame has a legitimate timestamp before the origin. It
    // remains indexed and selectable, while the area before it is empty.
    append(&mut app, Some(4_500_000));
    let shapes = run(&mut app, vec![]);
    assert_eq!(app.session.time_bounds(0), Some((-0.5, 8.0)));
    assert_eq!(app.live_follow_endpoint(), Some(8.0));
    assert_eq!(
        app.session.time_indices(0, -0.5, 8.0).collect::<Vec<_>>(),
        [4, 1, 2]
    );
    assert!(app.filtered_contains(4));
    let plot = plot_rect(&shapes);
    let at = |fraction| egui::pos2(plot.left() + plot.width() * fraction, plot.center().y);
    let blank = at(0.15);
    let data = at(0.75);
    let button = |pos, pressed| egui::Event::PointerButton {
        pos,
        button: egui::PointerButton::Primary,
        pressed,
        modifiers: egui::Modifiers::NONE,
    };
    run(
        &mut app,
        vec![egui::Event::PointerMoved(blank), button(blank, true)],
    );
    run(&mut app, vec![button(blank, false)]);
    run(&mut app, vec![button(blank, true)]);
    run(&mut app, vec![egui::Event::PointerMoved(data)]);
    run(&mut app, vec![button(data, false)]);
    assert_eq!(app.selected, None);
    assert_eq!(app.selection, None);
    assert!(app.follow_live);

    run(&mut app, vec![button(data, true)]);
    run(&mut app, vec![egui::Event::PointerMoved(blank)]);
    run(&mut app, vec![button(blank, false)]);
    let saved = app.view;
    assert!(!app.follow_live);
    let (snapshot, ids) = app.selection_snapshot().unwrap();
    assert_eq!(snapshot.range.0, -0.5);
    assert!((snapshot.range.1 - 6.5).abs() < 0.0001);
    assert_eq!(ids, [1, 2, 4]);
    app.focus_selection();
    assert_eq!(app.view, snapshot.range);
    app.previous_view();
    assert_eq!(app.view, saved);
    assert!(!app.follow_live);
    app.return_to_latest();
    append(&mut app, Some(29_000_000));
    run(&mut app, vec![]);
    assert_eq!(app.view, (0.0, 30.0));
}

#[test]
fn workspace_projects_clock_selection_and_keeps_manual_overview_until_return() {
    use protocol_analyzer_core::{Observation, SourceMetadata};
    let origin = 1_699_488_567_123_456_789_u64;
    let bytes = source::sample().raw(0).unwrap();
    let observe = |ticks| Observation {
        timestamp_ticks: ticks,
        ticks_per_second: ticks.map(|_| 1_000_000_000),
        timestamp_offset_seconds: ticks.map(|_| 0),
        interface_id: 0,
        section: 0,
        linktype: 1,
        original_len: bytes.len() as u32,
        data: bytes.clone(),
    };
    let mut session = Session::new_live(SourceMetadata {
        backend: "clock witness".into(),
        interface: None,
        clock: None,
    })
    .unwrap();
    session.append_live(vec![observe(None)]).unwrap();
    session
        .append_live_evidenced(vec![
            attributed_test_frame(observe(Some(origin))),
            attributed_test_frame(observe(Some(origin + 8_000_000_000))),
        ])
        .unwrap();
    session
        .append_live(vec![observe(Some(origin + 4_000_000_000))])
        .unwrap();

    let mut app = test_app();
    app.initial_placement_pending = false;
    app.load(session, "test".into());
    app.return_to_latest();
    app.prepare_outstanding = 1; // Exercise the live controls without a backend.
    app.selection = Some((2.0, 7.0));
    app.track_scope = TrackScope::App(packet_app_key(&app.session, 1));
    let view = app.view;
    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    let mut frame = eframe::Frame::_new_kittest();
    let mut run = |app: &mut Analyzer, events| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(1200.0, 750.0))),
                events,
                ..Default::default()
            },
            |ctx| eframe::App::update(app, ctx, &mut frame),
        )
    };
    let first = run(&mut app, vec![]);
    assert_eq!(app.clock_origin(), Some(origin as i128));
    assert_eq!(app.session.packet_timestamp_ns(0), None);
    assert_eq!(app.session.packet_timestamp_ns(1), Some(origin as i128));
    assert_eq!(app.indexed_catalog.as_ref().unwrap().keys.len(), 1);
    assert_eq!(
        app.session.time_indices(0, 0.0, 9.0).collect::<Vec<_>>(),
        [1, 3, 2]
    );
    assert_eq!(
        app.filtered_len(),
        0,
        "the unknown frame belongs only to the overall track"
    );
    let (overview, main) = first
        .shapes
        .iter()
        .filter_map(|shape| match &shape.shape {
            egui::Shape::Rect(r) if r.fill == TIMELINE_BG && r.rect.height() <= 24.0 => {
                Some(r.rect)
            }
            _ => None,
        })
        .next()
        .zip(
            first
                .shapes
                .iter()
                .filter_map(|shape| match &shape.shape {
                    egui::Shape::Rect(r) if r.fill == TIMELINE_BG && r.rect.height() > 65.0 => {
                        Some(r.rect)
                    }
                    _ => None,
                })
                .next(),
        )
        .unwrap();
    let anchor = |output: &egui::FullOutput, rect: Rect| {
        output
            .shapes
            .iter()
            .find_map(|shape| match &shape.shape {
                egui::Shape::LineSegment {
                    points: [a, b],
                    stroke,
                } if stroke.color == TEAL
                    && a.x == b.x
                    && a.y == rect.top() + 2.0
                    && b.y == rect.bottom() - 2.0 =>
                {
                    Some(a.x)
                }
                _ => None,
            })
            .expect("latest in viewport")
    };
    for rect in [overview, main] {
        assert!((anchor(&first, rect) - (rect.left() + 0.8 * rect.width())).abs() <= 1.0);
    }
    let range = app.timeline_range(true);
    let overview_x =
        |t| overview.left() + ((t - range.0) / (range.1 - range.0)) as f32 * overview.width();
    assert!(
        first.shapes.iter().any(|shape| matches!(&shape.shape,
            egui::Shape::Rect(band) if band.fill == with_alpha(TIME_SELECTION, 58)
            && band.rect.y_range() == overview.y_range()
            && (band.rect.left() - overview_x(2.0)).abs() < 0.01
            && (band.rect.right() - overview_x(7.0)).abs() < 0.01
        )),
        "selection from an application is visible in overview"
    );
    let first_visible_ns = capture_clock::relative_ns(Some(origin as i128), app.view.0).unwrap();
    let bin_aligned = ((first_visible_ns / 2_000_000_000) + 1) * 2_000_000_000;
    let expected_clock = capture_clock::format_local(Some(bin_aligned), 0, false).unwrap();
    assert!(
        first.shapes.iter().any(|shape| matches!(&shape.shape,
            egui::Shape::Text(text) if text.galley.text() == expected_clock
        )),
        "the ruler labels actual capture epoch ticks"
    );

    let point = overview.center();
    run(
        &mut app,
        vec![egui::Event::PointerMoved(point), egui::Event::Zoom(1.25)],
    );
    let manual = app.overview_context.expect("manual overview context");
    assert_ne!(manual, range);
    assert_eq!(app.view, view);
    assert!(app.follow_live);
    assert_eq!(app.selection, Some((2.0, 7.0)));
    let latest = run(&mut app, vec![])
        .shapes
        .iter()
        .find_map(|shape| match &shape.shape {
            egui::Shape::Text(t) if t.galley.text() == "回到最新" => {
                Some(t.pos + t.galley.rect.center().to_vec2())
            }
            _ => None,
        })
        .expect("manual overview exposes return action");
    app.session
        .append_live(vec![observe(Some(origin + 8_250_000_000))])
        .unwrap();
    assert_eq!(app.timeline_range(true), manual);
    run(
        &mut app,
        timeline_pointer(latest, egui::PointerButton::Primary, true),
    );
    let output = run(
        &mut app,
        timeline_pointer(latest, egui::PointerButton::Primary, false),
    );
    assert!(app.follow_live && app.overview_context.is_none());
    assert!(((app.view.1 - app.view.0) - (view.1 - view.0)).abs() < 1e-9);
    let resumed = app.overview_range();
    assert!(((resumed.1 - resumed.0) - (manual.1 - manual.0)).abs() < 1e-9);
    assert_eq!(app.selection, Some((2.0, 7.0)));
    assert!((anchor(&output, overview) - (overview.left() + 0.8 * overview.width())).abs() <= 1.0);
    assert!((anchor(&output, main) - (main.left() + 0.8 * main.width())).abs() <= 1.0);
}

#[test]
fn live_track_cache_advances_with_appended_packets_and_trims_departed() {
    let mut app = test_app();
    let mut session = Session::new_live(protocol_analyzer_core::SourceMetadata {
        backend: "synthetic".into(),
        interface: None,
        clock: None,
    })
    .unwrap();
    let frame = source::sample().raw(0).unwrap();
    let make = |seconds: u64| protocol_analyzer_core::Observation {
        timestamp_ticks: Some(seconds * 1_000_000),
        ticks_per_second: Some(1_000_000),
        timestamp_offset_seconds: Some(0),
        interface_id: 0,
        section: 0,
        linktype: 1,
        original_len: frame.len() as u32,
        data: frame.clone(),
    };
    session.append_live(vec![make(0), make(40)]).unwrap();
    app.load(session, "synthetic".into());
    app.live_window_seconds = 30.0;
    app.follow_latest();
    app.ensure_tracks();
    assert_eq!(
        app.track_cache.as_ref().unwrap().groups[0]
            .entries
            .iter()
            .map(|p| p.0)
            .collect::<Vec<_>>(),
        vec![1]
    );
    app.session.append_live(vec![make(45)]).unwrap();
    app.follow_latest();
    app.track_cache.as_mut().unwrap().updated = Instant::now() - std::time::Duration::from_secs(1);
    app.ensure_tracks();
    assert_eq!(
        app.track_cache.as_ref().unwrap().groups[0]
            .entries
            .iter()
            .map(|p| p.0)
            .collect::<Vec<_>>(),
        vec![1, 2]
    );
    app.session.append_live(vec![make(80)]).unwrap();
    app.follow_latest();
    app.track_cache.as_mut().unwrap().updated = Instant::now() - std::time::Duration::from_secs(1);
    app.ensure_tracks();
    assert_eq!(
        app.track_cache.as_ref().unwrap().groups[0]
            .entries
            .iter()
            .map(|p| p.0)
            .collect::<Vec<_>>(),
        vec![3]
    );
    // The old historical cache never saw the already-present packet at 80 s.
    app.follow_live = false;
    app.view = (0.0, 50.0);
    app.ensure_tracks();
    app.follow_latest();
    app.track_cache.as_mut().unwrap().updated = Instant::now() - std::time::Duration::from_secs(1);
    app.ensure_tracks();
    assert_eq!(
        app.track_cache.as_ref().unwrap().groups[0]
            .entries
            .iter()
            .map(|p| p.0)
            .collect::<Vec<_>>(),
        vec![3]
    );
}
#[test]
fn physical_pixel_bins_share_edges_and_preserve_density() {
    for ppp in [1.0_f32, 1.25, 1.5, 2.0, 3.0] {
        let left = 37.2;
        let width = 353.7;
        let bins = density_bins(width, ppp);
        assert!(bins >= 1 && bins <= 440);
        for i in 0..bins {
            let a = pixel_edge(left + i as f32 * width / bins as f32, ppp);
            let b = pixel_edge(left + (i + 1) as f32 * width / bins as f32, ppp);
            assert!(b > a, "non-positive pixel width at scale {ppp}");
            assert!((a * ppp - (a * ppp).round()).abs() < 0.0001);
            if i + 1 < bins {
                assert_eq!(
                    b,
                    pixel_edge(left + (i + 1) as f32 * width / bins as f32, ppp)
                );
            }
        }
    }
    assert!(density_bins(600.0, 2.0) > density_bins(600.0, 1.0));
}
#[test]
fn bar_contour_and_fill_are_translucent_and_share_their_boundary() {
    let mut mesh = egui::epaint::Mesh::default();
    add_chart_band(
        &mut mesh,
        Rect::from_min_max(Pos2::new(2.0, 3.0), Pos2::new(8.0, 8.0)),
        BLUE,
        2.0,
    );
    assert_eq!(mesh.vertices.len(), 8);
    assert!(mesh.vertices.iter().all(|v| v.color.a() < 255));
    assert_eq!(
        mesh.vertices[..4]
            .iter()
            .map(|v| v.pos.y)
            .fold(f32::NEG_INFINITY, f32::max),
        mesh.vertices[4..]
            .iter()
            .map(|v| v.pos.y)
            .fold(f32::INFINITY, f32::min)
    );
}
#[test]
fn protocol_bars_and_packet_rows_share_colors() {
    for name in [
        "TCP", "UDP", "ARP", "ICMP", "ICMPv6", "DNS", "HTTP", "HTTPS", "TLS", "unknown",
    ] {
        assert_eq!(
            bucket_color(protocol_bucket(name)),
            protocol_color(name),
            "{name}"
        );
    }
}
#[test]
fn unfiltered_live_list_publishes_complete_view_in_time_order() {
    let mut app = test_app();
    let mut session = Session::new_live(protocol_analyzer_core::SourceMetadata {
        backend: "synthetic".into(),
        interface: None,
        clock: None,
    })
    .unwrap();
    let frame = source::sample().raw(0).unwrap();
    let observations = (0..600u64)
        .map(|t| protocol_analyzer_core::Observation {
            timestamp_ticks: Some(t * 1000),
            ticks_per_second: Some(1_000_000),
            timestamp_offset_seconds: Some(0),
            interface_id: 0,
            section: 0,
            linktype: 1,
            original_len: frame.len() as u32,
            data: frame.clone(),
        })
        .collect();
    session.append_live(observations).unwrap();
    app.load(session, "synthetic".into());
    app.follow_latest();
    app.rebuild_filter();
    assert_eq!(app.filtered_len(), 600);
    assert_eq!(app.filtered_page(0, 600), (0..600).collect::<Vec<_>>());
}
#[test]
fn ascii_and_field_ranges_match_hex_bytes() {
    assert_eq!(printable_ascii(b'A'), 'A');
    assert_eq!(printable_ascii(0), '.');
    assert_eq!(printable_ascii(0x7f), '.');
    assert!(!byte_in_field(1, Some((2, 3))));
    assert!(byte_in_field(2, Some((2, 3))));
    assert!(byte_in_field(4, Some((2, 3))));
    assert!(!byte_in_field(5, Some((2, 3))));
}
#[test]
fn track_scope_clears_range_and_closes_unrelated_frame_drawer() {
    let mut app = test_app();
    app.selection = Some((3.0, 5.0));
    app.selected = Some(0);
    app.drawer_open = true;
    add_address_test_track(
        &mut app,
        "192.0.2.2",
        "192.0.2.2",
        source::AddressDirection::Either,
    );
    app.set_scope(TrackScope::Custom(0));
    assert_eq!(app.selection, None);
    assert_eq!(app.selected, Some(0));
    assert!(!app.drawer_open);
    assert!(!app.filtered.is_empty());
    app.set_scope(TrackScope::Overall);
    assert!(!app.filtered.is_empty());
    assert_eq!(app.selection, None);
}
#[test]
fn pcapng_sections_are_never_mixed_in_matching_view() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/timeline_edge_cases.pcapng");
    let mut session = source::open(&root).unwrap();
    assert_eq!(session.sections, vec![0, 1]);
    assert_eq!(matching_indices(&session, "", None, None), vec![0, 1, 2]);
    assert_eq!(
        matching_indices(&session, "", Some((0.0, 0.5)), None),
        vec![2]
    );
    assert!((session.duration() - 0.5).abs() < 1e-9);
    session.select_section(1);
    assert_eq!(matching_indices(&session, "", None, None), vec![3]);
    assert_eq!(session.duration(), 0.0);
}
#[test]
fn time_selection_filter_and_replay_share_original_packet_indices() {
    let session = source::sample();
    assert_eq!(
        matching_indices(&session, "udp", Some((1.0, 2.0)), None),
        (10..20).collect::<Vec<_>>()
    );
    assert_eq!(
        matching_indices(&session, "udp", Some((2.0, 1.0)), Some(1.3)),
        (10..=13).collect::<Vec<_>>()
    );
    assert!(matching_indices(&session, "nonexistent", None, None).is_empty());
}

#[cfg(target_os = "macos")]
fn pointer_capture_control(app: &mut Analyzer, ctx: &egui::Context, stop: bool) {
    let mut rects = (None, None);
    let mut frame = |app: &mut Analyzer, events| {
        let input = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(1000.0, 400.0))),
            events,
            ..Default::default()
        };
        let _ = ctx.run(input, |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                rects = app.capture_action(ui, ctx);
            });
        });
        rects
    };
    let rects = frame(app, vec![]);
    let pos = if stop { rects.1 } else { rects.0 }
        .expect("capture button")
        .center();
    let event = |pressed| egui::Event::PointerButton {
        pos,
        button: egui::PointerButton::Primary,
        pressed,
        modifiers: egui::Modifiers::default(),
    };
    frame(app, vec![egui::Event::PointerMoved(pos), event(true)]);
    frame(app, vec![egui::Event::PointerMoved(pos), event(false)]);
}

#[cfg(target_os = "macos")]
#[test]
fn pointer_start_without_interface_explains_how_to_proceed() {
    let mut app = test_app();
    app.capture.interface.clear();
    pointer_capture_control(&mut app, &egui::Context::default(), false);
    assert!(app.status.contains("请先选择网卡"), "{}", app.status);
    assert!(!app.capture.capabilities().active);
}

/// Explicit, opt-in real capture through egui pointer events.
/// Set PA_QA_PORT to an unused high UDP port; authorization is interactive.
#[cfg(target_os = "macos")]
#[test]
#[ignore = "real lo0 capture; requires PA_QA_PORT and interactive authorization"]
fn live_ui_capture_save_reload_smoke() {
    use std::io::Write;
    use std::net::UdpSocket;
    use std::time::Duration;

    let port: u16 = std::env::var("PA_QA_PORT")
        .expect("set PA_QA_PORT explicitly")
        .parse()
        .expect("PA_QA_PORT must be a valid UDP port");
    assert!(port >= 1024, "PA_QA_PORT must be an unprivileged port");
    let receiver = UdpSocket::bind(("127.0.0.1", port)).expect("QA port must be unused");
    receiver.set_nonblocking(true).unwrap();
    let sender = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
    let marker = format!("pa-live-qa-{}-{port}", std::process::id());
    let output = std::env::var_os("PA_QA_OUTPUT")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::env::temp_dir().join(format!("{marker}.pcapng")));
    assert!(!output.exists(), "QA output must not already exist");

    let mut app = test_app();
    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    app.capture.refresh().expect("enumerate capture interfaces");
    assert!(app.capture.interfaces.iter().any(|i| i == "lo0"));
    app.capture.interface = "lo0".into();
    app.capture.filter = format!("port {port}");
    app.capture.process_capture = true;
    app.unsaved = false;
    pointer_capture_control(&mut app, &ctx, false);
    assert!(
        app.capture.capabilities().active,
        "start failed: {}",
        app.status
    );

    let deadline = Instant::now() + Duration::from_secs(90);
    let mut ready = false;
    while Instant::now() < deadline && app.capture.capabilities().active {
        app.update_capture(&ctx);
        if app.status.starts_with("采集中 |") {
            ready = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(40));
    }
    if ready {
        println!("PA_QA_READY port={port} pid={}", std::process::id());
        std::io::stdout().flush().unwrap();
        for _ in 0..8 {
            sender
                .send_to(marker.as_bytes(), ("127.0.0.1", port))
                .unwrap();
            let mut buf = [0u8; 512];
            let _ = receiver.recv_from(&mut buf);
            app.update_capture(&ctx);
            std::thread::sleep(Duration::from_millis(80));
        }
        let until = Instant::now() + Duration::from_secs(3);
        while Instant::now() < until && app.capture.capabilities().active {
            app.update_capture(&ctx);
            std::thread::sleep(Duration::from_millis(40));
        }
    }
    // This also interrupts a pending sudo authentication after the deadline.
    if app.capture.capabilities().active {
        pointer_capture_control(&mut app, &ctx, true);
    }
    let stop_deadline = Instant::now() + Duration::from_secs(8);
    while app.capture.capabilities().active && Instant::now() < stop_deadline {
        app.update_capture(&ctx);
        std::thread::sleep(Duration::from_millis(40));
    }
    wait_for_preparation(&mut app);
    assert!(
        !app.capture.capabilities().active,
        "stop timed out: {}",
        app.status
    );
    assert!(ready, "capture never became ready: {}", app.status);
    assert!(
        app.capture_session_started,
        "no capture data: {}",
        app.status
    );
    assert!(
        app.status.contains("可以保存原始记录"),
        "recording incomplete: {}",
        app.status
    );

    let expected_pid = std::process::id() as i32;
    let matching = |session: &Session| {
        (0..session.packets.len())
            .filter(|&i| {
                let payload_matches = session
                    .raw(i)
                    .is_ok_and(|bytes| bytes.windows(marker.len()).any(|w| w == marker.as_bytes()));
                let pid_matches = session.attribution(i).is_some_and(|a| {
                    a.process.and_then(|p| p.pid) == Some(expected_pid)
                        || a.effective_process.and_then(|p| p.pid) == Some(expected_pid)
                });
                payload_matches && pid_matches
            })
            .count()
    };
    let live_matches = matching(&app.session);
    assert!(live_matches > 0, "no own UDP frame with recorded PID");
    app.session
        .save_new(&output)
        .expect("save exact original recording");
    let reopened = source::open(&output).expect("reopen saved capture");
    app.load(reopened, "QA reopened".into());
    let reopened_matches = matching(&app.session);
    assert!(
        reopened_matches >= live_matches,
        "own frames/PID lost on reopen"
    );
    println!(
        "PA_QA_RESULT output={} live_matches={live_matches} reopened_matches={reopened_matches}",
        output.display()
    );
}

/// Explicit opt-in cancellation check: never supplies a credential.
#[cfg(target_os = "macos")]
#[test]
#[ignore = "real lo0 authorization prompt; requires PA_QA_PORT and interactive terminal"]
fn capture_cancel_before_auth() {
    use std::net::UdpSocket;
    use std::time::Duration;

    let port: u16 = std::env::var("PA_QA_PORT")
        .expect("set PA_QA_PORT explicitly")
        .parse()
        .expect("PA_QA_PORT must be a valid UDP port");
    assert!(port >= 1024, "PA_QA_PORT must be an unprivileged port");
    let _socket = UdpSocket::bind(("127.0.0.1", port)).expect("QA port must be unused");
    let mut app = test_app();
    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    app.capture.refresh().expect("enumerate capture interfaces");
    assert!(app.capture.interfaces.iter().any(|i| i == "lo0"));
    app.capture.interface = "lo0".into();
    app.capture.filter = format!("port {port}");
    app.capture.process_capture = true;
    app.unsaved = false;
    let old_count = app.session.packets.len();
    assert!(old_count > 0, "preflight requires an existing session");
    let old_first = app.session.raw(0).unwrap();
    let old_generation = app.session_generation;

    app.request_action(Action::Start, &ctx);
    assert!(
        app.capture.capabilities().active,
        "start failed: {}",
        app.status
    );
    let pre_cancel = Instant::now() + Duration::from_millis(800);
    while Instant::now() < pre_cancel && app.capture.capabilities().active {
        app.update_capture(&ctx);
        std::thread::sleep(Duration::from_millis(40));
    }
    let waiting = app.capture.capabilities().active && app.status.starts_with("等待授权或采集启动");
    // Always stop before asserting: the test must not leave a pending prompt.
    if app.capture.capabilities().active {
        app.capture.stop();
    }
    let deadline = Instant::now() + Duration::from_secs(8);
    while app.capture.capabilities().active && Instant::now() < deadline {
        app.update_capture(&ctx);
        std::thread::sleep(Duration::from_millis(40));
    }
    assert!(
        !app.capture.capabilities().active,
        "cancel timed out: {}",
        app.status
    );
    assert!(
        waiting,
        "did not remain pending before cancel: {}",
        app.status
    );
    assert!(
        app.status.contains("已取消授权或采集启动"),
        "unexpected status: {}",
        app.status
    );
    assert!(
        app.status.contains("显示和保存的仍是原有数据"),
        "unexpected status: {}",
        app.status
    );
    assert!(!app.capture_session_started);
    assert_eq!(app.session_generation, old_generation);
    assert_eq!(app.session.packets.len(), old_count);
    assert_eq!(app.session.raw(0).unwrap(), old_first);
    println!(
        "PA_QA_CANCELLED old_packets={old_count} status={}",
        app.status
    );
}

#[test]
fn replay_selection_limits_start_seek_and_advance() {
    let mut app = test_app();
    app.selection = Some((3.0, 5.0));
    app.replay_active = false;
    app.replay_start();
    assert_eq!(app.playhead, 3.0);
    assert!(app.playing);
    app.replay_active = true;
    app.replay_advance(10.0);
    assert_eq!(app.playhead, 5.0);
    assert!(!app.playing);
    assert!(app
        .filtered
        .iter()
        .all(|&id| app.session.packets[id].time < 5.0));
    app.replay_seek(99.0);
    assert_eq!(app.playhead, 5.0);
    app.replay_start();
    assert_eq!(app.playhead, 3.0);
    app.replay_seek(-1.0);
    assert_eq!(app.playhead, 3.0);
}

#[test]
fn replay_step_orders_duplicates_and_respects_exclusive_end() {
    let mut app = test_app();
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/timeline_edge_cases.pcapng");
    app.session = source::open(&path).unwrap();
    app.view = (0.0, 0.5);
    app.selection = Some((0.0, 0.5));
    app.track_scope = TrackScope::Overall;
    test_text_filter(&mut app, "");
    app.replay_seek(0.0);
    app.replay_step(true);
    assert_eq!(app.replay_cursor.map(|x| x.1), Some(2));
    app.replay_step(true);
    assert_eq!(
        app.replay_cursor.map(|x| x.1),
        Some(2),
        "right endpoint is excluded"
    );
    app.selection = None;
    app.replay_seek(0.0);
    app.replay_step(true);
    assert_eq!(app.replay_cursor.map(|x| x.1), Some(2));
    app.replay_step(true);
    assert_eq!(app.replay_cursor.map(|x| x.1), Some(0));
    assert!(app.filtered.contains(&0) && !app.filtered.contains(&1));
    app.replay_step(true);
    assert_eq!(app.replay_cursor.map(|x| x.1), Some(1));
    assert!(app.filtered.contains(&0) && app.filtered.contains(&1));
    app.replay_step(false);
    assert_eq!(app.replay_cursor.map(|x| x.1), Some(0));
    app.replay_step(false);
    assert_eq!(app.replay_cursor.map(|x| x.1), Some(2));
}

#[test]
fn replay_full_session_and_query_scoped_stepping() {
    let mut app = test_app();
    app.selection = None;
    test_text_filter(&mut app, "udp");
    app.replay_active = false;
    app.replay_start();
    assert_eq!(app.playhead, 0.0);
    app.replay_active = true;
    app.replay_step(true);
    let id = app.replay_cursor.unwrap().1;
    assert_eq!(app.session.packets[id].protocol, "UDP");
    assert!(!app.playing);
    app.replay_advance(100.0);
    assert_eq!(app.playhead, app.session.duration());
}

#[test]
fn replay_full_session_steps_application_and_address_scopes() {
    let mut app = test_app();
    app.selection = None;
    app.view = (0.0, 17.9);
    app.track_scope = TrackScope::App(None);
    app.replay_seek(17.9);
    app.replay_step(false);
    assert_eq!(app.replay_cursor.map(|x| x.1), Some(179));
    add_address_test_track(
        &mut app,
        "192.0.2.1",
        "192.0.2.1",
        source::AddressDirection::Source,
    );
    app.track_scope = TrackScope::Custom(0);
    app.replay_seek(17.9);
    app.replay_step(false);
    assert_eq!(app.replay_cursor.map(|x| x.1), Some(179));
}

#[test]
fn replay_list_pages_complete_selected_and_visible_prefixes() {
    use protocol_analyzer_core::{
        pktap::{ProcessAttribution, ProcessIdentity},
        Observation, ObservedFrame, SourceMetadata,
    };

    let udp = source::sample().raw(0).unwrap();
    let mut other_address = udp.clone();
    other_address[29] = 3;
    let mut icmp = udp.clone();
    icmp[23] = 1;
    icmp[34..42].copy_from_slice(&[8, 0, 0, 0, 0, 1, 0, 1]);
    let process = ProcessIdentity {
        pid: Some(101),
        name: Some("sender".into()),
    };
    let mut session = Session::new_live(SourceMetadata {
        backend: "synthetic".into(),
        interface: None,
        clock: None,
    })
    .unwrap();
    session
        .append_live_evidenced(
            (0..1440)
                .map(|id| {
                    let data = match id % 4 {
                        0 | 1 => &udp,
                        2 => &other_address,
                        _ => &icmp,
                    };
                    ObservedFrame {
                        observation: Observation {
                            timestamp_ticks: Some(id / 4),
                            ticks_per_second: Some(1),
                            timestamp_offset_seconds: Some(0),
                            interface_id: 0,
                            section: 0,
                            linktype: 1,
                            original_len: data.len() as u32,
                            data: data.clone(),
                        },
                        attribution: (id % 4 < 2).then(|| ProcessAttribution {
                            process: Some(process.clone()),
                            effective_process: Some(process.clone()),
                        }),
                        direction: None,
                    }
                })
                .collect(),
        )
        .unwrap();

    let mut app = test_app();
    app.load(session, String::new());
    add_address_test_track(
        &mut app,
        "192.0.2.1",
        "192.0.2.1",
        source::AddressDirection::Source,
    );
    let process = packet_app_key(&app.session, 0).expect("attributed synthetic frame");
    assert!(packet_app_key(&app.session, 2).is_none());
    let scopes = [
        (TrackScope::Overall, &[0, 1, 2, 3][..]),
        (TrackScope::App(Some(process)), &[0, 1][..]),
        (TrackScope::Custom(0), &[0, 1, 3][..]),
    ];

    for (scope, residues) in scopes {
        app.set_scope(scope);
        app.selection = Some((10.0, 310.0));
        app.replay_seek(280.0);
        app.replay_step(true);
        assert_eq!(app.replay_cursor, Some((280.0, 1120)));
        let expected = (40..=1120)
            .filter(|id| residues.contains(&(id % 4)))
            .collect::<Vec<_>>();
        assert!(app.indexed_filter.is_some() && app.filtered.is_empty());
        assert_eq!(app.filtered_len(), expected.len());
        assert_eq!(
            app.filtered_page(expected.len() - 4, 10),
            expected[expected.len() - 4..]
        );
        assert!(app.filtered_contains(1120));
        assert!(!app.filtered_contains(1121));

        app.replay_step(true);
        assert_eq!(app.replay_cursor, Some((280.0, 1121)));
        assert_eq!(app.filtered_len(), expected.len() + 1);
        assert!(app.filtered_contains(1121));
        app.replay_step(false);
        assert_eq!(app.replay_cursor, Some((280.0, 1120)));
        assert_eq!(app.filtered_len(), expected.len());
        app.replay_seek(310.0);
        assert_eq!(app.filtered_len(), 300 * residues.len());
        assert!(!app.filtered_contains(1240));
        assert!(app.filtered_page(300 * residues.len(), 10).is_empty());

        app.selection = None;
        app.view = (20.0, 330.0);
        app.replay_seek(280.0);
        app.replay_step(true);
        let expected = (80..=1120)
            .filter(|id| residues.contains(&(id % 4)))
            .collect::<Vec<_>>();
        assert_eq!(app.filtered_len(), expected.len());
        assert_eq!(app.filtered_page(0, expected.len()), expected);
    }

    app.selection = Some((10.0, 310.0));
    test_protocol_filter(&mut app, FilterPredicate::Protocol("UDP".into()));
    app.replay_seek(280.0);
    assert!(
        app.indexed_filter.is_some() && app.filtered.is_empty(),
        "address/protocol intersection publishes a paged replay prefix"
    );
    let expected = (40..1124).filter(|id| id % 4 < 2).collect::<Vec<_>>();
    assert_eq!(app.filtered_page(0, expected.len() + 5), expected);
    app.set_scope(TrackScope::Overall);
    app.selection = Some((10.0, 310.0));
    app.rebuild_filter();
    assert!(
        app.indexed_filter.is_some(),
        "overall UDP uses the protocol index"
    );
    let count = app.filtered_len();
    assert_eq!(count, 271 * 3);
    assert_eq!(app.filtered_page(count - 4, 10), [1118, 1120, 1121, 1122]);
    assert!(app.filtered_contains(1122));
    assert!(!app.filtered_contains(1123));

    app.set_scope(TrackScope::Custom(0));
    app.selection = Some((10.0, 310.0));
    test_text_filter(&mut app, " UDP IF 0 LINK 1 ");
    app.rebuild_filter();
    let before = app.filtered_page(0, usize::MAX);
    assert_eq!(
        before,
        (40..1124).filter(|id| id % 4 < 2).collect::<Vec<_>>()
    );
    let appended = app.session.packets.len();
    app.session
        .append_live(
            [
                (Some(10), &udp),
                (Some(280), &udp),
                (Some(10), &other_address),
                (None, &udp),
            ]
            .into_iter()
            .map(|(timestamp_ticks, bytes)| Observation {
                timestamp_ticks,
                ticks_per_second: timestamp_ticks.map(|_| 1),
                timestamp_offset_seconds: Some(0),
                interface_id: 0,
                section: 0,
                linktype: 1,
                original_len: bytes.len() as u32,
                data: bytes.clone(),
            })
            .collect(),
        )
        .unwrap();
    assert!(app.packet_query_pending());
    assert!(app.selection_snapshot().is_err());
    assert!(!app.filtered_contains(appended));
    settle_test_query(&mut app);
    app.rebuild_filter();
    assert_eq!(app.filtered_len(), before.len() + 2);
    assert_eq!(app.filtered_page(0, 4), [40, 41, appended, 44]);
    assert!(app.filtered_contains(appended));
    assert!(app.filtered_contains(appended + 1));
    assert!(!app.filtered_contains(appended + 2));
    assert!(!app.filtered_contains(appended + 3));
    app.replay_step(false);
    assert_eq!(app.replay_cursor, Some((280.0, appended + 1)));
    app.replay_step(false);
    assert_eq!(app.replay_cursor, Some((280.0, 1121)));
    assert!(!app.filtered_contains(appended + 1));

    test_protocol_filter(
        &mut app,
        FilterPredicate::Icmpv4(protocol_analyzer_core::Icmpv4Kind::EchoRequest),
    );
    test_text_filter(&mut app, "ICMP IF 0");
    app.replay_seek(270.0);
    app.replay_step(true);
    assert_eq!(app.replay_cursor, Some((270.0, 1083)));
    assert_eq!(app.filtered_len(), 261);
    assert!(app.filtered_contains(1083));
    assert!(!app.filtered_contains(1081));

    let ctx = timeline_test_context();
    let chart = main_timeline_rect(&render_main_timeline(&mut app, &ctx, vec![]));
    let primary = egui::PointerButton::Primary;
    let point = |fraction| egui::pos2(chart.left() + chart.width() * fraction, chart.top() - 8.0);
    let anchor = point(0.50);
    let current = point(0.70);
    render_main_timeline(&mut app, &ctx, timeline_pointer(anchor, primary, true));
    render_main_timeline(&mut app, &ctx, vec![egui::Event::PointerMoved(current)]);
    render_main_timeline(&mut app, &ctx, timeline_pointer(current, primary, false));
    let expected = (10..310)
        .filter(|&t| t as f64 <= app.playhead)
        .map(|t| t * 4 + 3)
        .collect::<Vec<_>>();
    assert_eq!(app.replay_cursor, None);
    assert_eq!(app.filtered_page(0, usize::MAX), expected);
    assert_eq!(app.filtered_len(), expected.len());
}

#[test]
fn replay_list_restores_live_newest_first_scroll_position() {
    use protocol_analyzer_core::{Observation, SourceMetadata};

    let packet = source::sample().raw(0).unwrap();
    let mut session = Session::new_live(SourceMetadata {
        backend: "synthetic".into(),
        interface: None,
        clock: None,
    })
    .unwrap();
    session
        .append_live(
            (0..1200)
                .map(|id| Observation {
                    timestamp_ticks: Some(id),
                    ticks_per_second: Some(1),
                    timestamp_offset_seconds: Some(0),
                    interface_id: 0,
                    section: 0,
                    linktype: 1,
                    original_len: packet.len() as u32,
                    data: packet.clone(),
                })
                .collect(),
        )
        .unwrap();
    let mut app = test_app();
    app.load(session, String::new());
    app.selection = Some((10.0, 100.0));
    app.selected = Some(2);
    app.drawer_open = true;
    app.rebuild_filter();
    settle_test_query(&mut app);

    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    let render = |app: &mut Analyzer, events| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(274.0, 460.0))),
                events,
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| app.packet_list(ui));
            },
        )
    };
    let visible_frame_labels = |output: &egui::FullOutput| {
        output
            .shapes
            .iter()
            .filter_map(|shape| {
                let egui::Shape::Text(text) = &shape.shape else {
                    return None;
                };
                let label = text.galley.text();
                if !label.starts_with('#') {
                    return None;
                }
                let rect = text
                    .galley
                    .rect
                    .translate(text.pos.to_vec2())
                    .intersect(shape.clip_rect);
                rect.is_positive().then(|| label.to_owned())
            })
            .collect::<Vec<_>>()
    };

    let first_output = render(&mut app, Vec::new());
    let first_live = visible_frame_labels(&first_output);
    assert!(first_live.iter().any(|label| label == "#100"));
    let live_scroll_id = ctx.data(|data| {
        data.get_temp::<(bool, egui::Id)>(egui::Id::new("test-packet-list-scroll-id"))
            .filter(|(replay, _)| !replay)
            .map(|(_, id)| id)
            .expect("the live packet-list ScrollArea is mounted")
    });
    let mut live_scroll = egui::scroll_area::State::default();
    live_scroll.offset.y = 720.0;
    live_scroll.store(&ctx, live_scroll_id);
    let mut browse_output = render(&mut app, Vec::new());
    for _ in 0..5 {
        browse_output = render(&mut app, Vec::new());
    }
    let browse_live = visible_frame_labels(&browse_output);
    assert!(
        !browse_live.iter().any(|label| label == "#100"),
        "the seeded live offset should move the newest row out of view: {browse_live:?}"
    );
    assert!(
        egui::scroll_area::State::load(&ctx, live_scroll_id)
            .is_some_and(|state| state.offset.y > 0.0),
        "the live browse position is persisted"
    );

    app.replay_seek(100.0);
    app.playback_list_follow = true;
    settle_test_query(&mut app);
    assert_eq!(app.filtered_len(), 90);
    let mut replay_output = render(&mut app, Vec::new());
    for _ in 0..20 {
        replay_output = render(&mut app, Vec::new());
    }
    let replay_labels = visible_frame_labels(&replay_output);
    let (replay_mode, replay_scroll_id) = ctx
        .data(|data| data.get_temp::<(bool, egui::Id)>(egui::Id::new("test-packet-list-scroll-id")))
        .expect("the replay packet-list ScrollArea is mounted");
    assert!(replay_mode);
    let replay_offset =
        egui::scroll_area::State::load(&ctx, replay_scroll_id).map(|state| state.offset.y);
    assert!(
        replay_labels.iter().any(|label| label == "#100"),
        "replay-follow should show the current last frame; visible={replay_labels:?}, count={}, page={:?}, offset={replay_offset:?}",
        app.filtered_len(),
        app.filtered_page(80, 10)
    );
    assert!(
        replay_offset.is_some_and(|offset| offset > 0.0),
        "replay-follow reaches a nonzero offset at the current playhead"
    );
    assert!(app.replay_active);
    app.dismiss_timeline_replay();
    let returned_live = visible_frame_labels(&render(&mut app, Vec::new()));

    assert_eq!(
        returned_live, browse_live,
        "restore the user's live browse position"
    );
    assert_eq!(app.selection, Some((10.0, 100.0)));
    assert_eq!(app.selected, Some(2));
    assert!(app.drawer_open, "replay exit must leave the Inspector open");
}

#[test]
fn filtered_replay_save_stays_a_whole_recording() {
    let mut app = test_app();
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/demo_traffic.pcap");
    let original = std::fs::read(&path).unwrap();
    app.load(source::open(&path).unwrap(), String::new());
    let end = app.session.duration();
    app.selection = Some((0.0, end));
    test_text_filter(&mut app, "UDP");
    app.replay_seek(end);
    let recording_count = app.session.packets.len();
    assert!(app.filtered_len() < recording_count);
    let target = std::env::temp_dir().join(format!(
        "pa-filtered-replay-whole-save-{}.pcap",
        std::process::id()
    ));
    app.session.save_new(&target).unwrap();
    assert_eq!(std::fs::read(&target).unwrap(), original);
    assert_eq!(
        source::open(&target).unwrap().packets.len(),
        recording_count
    );
    std::fs::remove_file(target).unwrap();
}

#[test]
fn indexed_pages_preserve_published_replay_order_across_live_appends() {
    use protocol_analyzer_core::{Observation, SourceMetadata};

    let raw = source::sample().raw(0).unwrap();
    let packet = |time: u64| Observation {
        timestamp_ticks: Some(10_000 + time),
        ticks_per_second: Some(1),
        timestamp_offset_seconds: Some(0),
        interface_id: 0,
        section: 0,
        linktype: 1,
        original_len: raw.len() as u32,
        data: raw.clone(),
    };
    let mut session = Session::new_live(SourceMetadata {
        backend: "published page test".into(),
        interface: None,
        clock: None,
    })
    .unwrap();
    session
        .append_live((0..1200).map(packet).collect())
        .unwrap();
    let mut app = test_app();
    app.load(session, String::new());
    app.selection = Some((100.0, 1100.0));
    app.replay_seek(900.0);
    app.replay_step(true);
    assert_eq!(app.replay_cursor, Some((900.0, 900)));
    assert!(app.indexed_filter.is_some());
    let published = (100..=900).collect::<Vec<_>>();
    assert_eq!(app.filtered_page(0, usize::MAX), published);
    assert!(app.filtered_page(usize::MAX, 1).is_empty());

    app.session.append_live(vec![packet(1300)]).unwrap();
    assert_eq!(app.filtered_page(790, 30), published[790..]);

    // A newly arrived frame sorts into the middle of an old page. A frame
    // at the replay cursor's timestamp remains beyond that cursor.
    app.session
        .append_live(vec![packet(200), packet(900)])
        .unwrap();
    assert_eq!(app.filtered_page(99, 4), [199, 200, 201, 202]);
    assert_eq!(app.filtered_page(790, 30), published[790..]);
    assert!(!app.filtered_contains(1201));
    assert!(!app.filtered_contains(1202));
    app.rebuild_filter();
    assert_eq!(app.filtered_page(99, 4), [199, 200, 1201, 201]);
    assert!(!app.filtered_contains(1202));
    app.replay_step(true);
    assert_eq!(app.replay_cursor, Some((900.0, 1202)));
    assert_eq!(app.filtered_page(app.filtered_len() - 2, 2), [900, 1202]);
}

#[test]
fn selection_export_freezes_latest_scoped_replay_before_file_choice() {
    use protocol_analyzer_core::Capture;

    let mut bytes = vec![
        0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 1, 0, 0, 0,
    ];
    let mut frame = source::sample().raw(0).unwrap();
    for id in 0..1400u32 {
        // Pairwise-reversed time groups. Each group still includes ties and
        // unique original bytes to check both selection and capture order.
        let seconds = id / 4 ^ 1;
        frame[29] = if id % 4 == 3 { 3 } else { 1 };
        frame[34..36].copy_from_slice(&(1024 + id as u16).to_be_bytes());
        bytes.extend_from_slice(&seconds.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&frame);
    }
    let original = Capture::from_bytes(bytes.clone()).unwrap();
    let mut app = test_app();
    app.load(
        source::from_capture(Capture::from_bytes(bytes).unwrap()),
        String::new(),
    );
    add_address_test_track(
        &mut app,
        "192.0.2.1 · 源",
        "192.0.2.1",
        source::AddressDirection::Source,
    );
    app.view = (19.0, 20.0);
    app.selection = Some((305.0, 10.0));
    app.rebuild_filter();
    // Deliberately do not refresh the published list after changing the scope
    // and filter. The click must submit these values and the current tie.
    app.track_scope = TrackScope::Custom(0);
    test_protocol_filter(&mut app, FilterPredicate::Protocol("UDP".into()));
    test_text_filter(&mut app, " UDP IF 0 ");
    app.replay_active = true;
    app.playhead = 280.0;
    let stop_id = 4 * (280 ^ 1) + 1;
    app.replay_cursor = Some((280.0, stop_id));
    let request = app.prepare_selection_export().unwrap();
    let selected = &request.selection;
    let start = capture_clock::format_local(Some(10_000_000_000), 9, true).unwrap();
    let end = capture_clock::format_local(Some(305_000_000_000), 9, false).unwrap();
    assert_eq!(selected.range_label(), format!("段 0 · [{start}, {end})"));
    assert_eq!(selected.track, "192.0.2.1 · 源");
    assert_eq!(
        selected.filters.conditions(),
        app.packet_filters.conditions()
    );
    let time = capture_clock::format_local(Some(280_000_000_000), 9, true).unwrap();
    assert_eq!(
        selected.replay_label(),
        Some(format!("回放截止 · {time}，含原记录 #{}", stop_id + 1))
    );
    let expected: Vec<_> = (0..1400usize)
        .filter(|&id| {
            let seconds = id / 4 ^ 1;
            id % 4 != 3 && (10..=280).contains(&seconds) && (seconds < 280 || id <= stop_id)
        })
        .collect();
    let mut actual = app.filtered_page(0, app.filtered_len());
    actual.sort_unstable();
    assert_eq!(actual, expected);
    assert!(actual.len() > 500);
    assert_eq!(selected.count, actual.len());
    assert!(!actual.contains(&(stop_id + 1)));

    // A different text rule in a thin window takes the cold local path.
    // Export still uses original arrival order and the same replay tie.
    app.selection = Some((278.0, 281.0));
    test_text_filter(&mut app, "UDP");
    let thin = app.prepare_selection_export().unwrap();
    let thin_ids: Vec<_> = expected
        .iter()
        .copied()
        .filter(|&id| id / 4 ^ 1 >= 278)
        .collect();
    let mut thin_time_order = thin_ids.clone();
    thin_time_order.sort_by_key(|&id| (id / 4 ^ 1, id));
    assert_eq!(app.filtered_page(0, usize::MAX), thin_time_order);
    assert_eq!(thin.selection.count, thin_ids.len());
    let thin_output = std::env::temp_dir().join(format!(
        "pa-desktop-thin-selection-{}.pcap",
        std::process::id()
    ));
    thin.source.write_new(&thin_output).unwrap();
    let reopened = Capture::open(&thin_output).unwrap();
    std::fs::remove_file(thin_output).unwrap();
    assert_eq!(reopened.packets.len(), thin_ids.len());
    for (written, id) in reopened.packets.iter().zip(thin_ids) {
        assert_eq!(
            written.timestamp_ticks,
            original.packets[id].timestamp_ticks
        );
        assert_eq!(written.data, original.packets[id].data);
    }

    // The destination is supplied after replacing the active session and
    // editing the query, as if they changed after the snapshot was made.
    app.load(source::sample(), String::new());
    test_text_filter(&mut app, "unrelated");
    app.unsaved = true;
    let output =
        std::env::temp_dir().join(format!("pa-desktop-selection-{}.pcap", std::process::id()));
    app.start_selection_export(request, output.clone(), &egui::Context::default());
    let status = app
        .selection_export_rx
        .take()
        .unwrap()
        .recv_timeout(std::time::Duration::from_secs(5))
        .unwrap();
    assert!(
        status.starts_with(&format!("已导出 {} 条", expected.len())),
        "{status}"
    );
    assert!(app.unsaved);
    let reopened = Capture::open(&output).unwrap();
    assert_eq!(reopened.packets.len(), expected.len());
    for (written, id) in reopened.packets.iter().zip(expected) {
        let wanted = &original.packets[id];
        assert_eq!(written.timestamp_ticks, wanted.timestamp_ticks);
        assert_eq!(written.ticks_per_second, wanted.ticks_per_second);
        assert_eq!(written.linktype, wanted.linktype);
        assert_eq!(written.original_len, wanted.original_len);
        assert_eq!(written.data, wanted.data);
    }

    app.selection = Some((0.0, 1.0));
    test_text_filter(&mut app, "");
    let request = app.prepare_selection_export().unwrap();
    app.start_selection_export(request, output.clone(), &egui::Context::default());
    assert!(app.selection_export_rx.is_none());
    assert!(app.status.contains("目标已存在"));
    assert_eq!(
        Capture::open(&output).unwrap().packets.len(),
        reopened.packets.len()
    );
    std::fs::remove_file(output).unwrap();
}

#[test]
fn selection_export_button_confirms_scope_and_reports_blocked_queries() {
    let mut app = test_app();
    app.selection = None;
    assert!(app
        .prepare_selection_export()
        .err()
        .unwrap()
        .contains("框选"));
    app.selection = Some((0.0, 0.5));
    test_protocol_filter(&mut app, FilterPredicate::Protocol("UDP".into()));
    test_text_filter(&mut app, " UDP IF 0 ");
    app.rebuild_filter();
    app.pending_frame_query = Some(app.frame_query(PageScope::Overall));
    assert!(app
        .prepare_selection_export()
        .err()
        .unwrap()
        .contains("筛选中"));
    app.pending_frame_query = None;
    app.drag_handle = Some(true);
    assert!(app
        .prepare_selection_export()
        .err()
        .unwrap()
        .contains("拖动"));
    app.drag_handle = None;
    app.prepare_outstanding = 1;
    assert!(app
        .prepare_selection_export()
        .err()
        .unwrap()
        .contains("采集"));
    app.prepare_outstanding = 0;

    let ctx = timeline_test_context();
    let draw = |app: &mut Analyzer, events| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(400.0, 500.0))),
                events,
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| app.packet_list(ui));
                app.show_selection_export(ctx);
            },
        )
    };
    let output = draw(&mut app, vec![]);
    let position = output
        .shapes
        .iter()
        .find_map(|shape| match &shape.shape {
            egui::Shape::Text(text) if text.galley.text() == "导出选区…" => {
                Some(text.pos + text.galley.rect.center().to_vec2())
            }
            _ => None,
        })
        .expect("selection export button");
    let primary = egui::PointerButton::Primary;
    draw(&mut app, timeline_pointer(position, primary, true));
    draw(&mut app, timeline_pointer(position, primary, false));
    assert_eq!(
        app.pending_selection_export
            .as_ref()
            .expect("selection confirmation")
            .selection
            .count,
        5
    );
    let output = draw(&mut app, vec![]);
    let range_label = app
        .pending_selection_export
        .as_ref()
        .unwrap()
        .selection
        .range_label();
    for wanted in [
        "5 条报文 · PCAP",
        range_label.as_str(),
        "总体",
        "列表筛选 · 协议 等于 UDP 且 内容 包含 udp if 0",
    ] {
        assert!(
            output.shapes.iter().any(|shape| matches!(
                &shape.shape, egui::Shape::Text(text) if text.galley.text() == wanted
            )),
            "{wanted}"
        );
    }
    assert!(app.selection_export_rx.is_none());
    app.pending_selection_export = None;
    test_text_filter(&mut app, "unmatched");
    assert!(app
        .prepare_selection_export()
        .err()
        .unwrap()
        .contains("没有"));

    app.session = Session::new_live(protocol_analyzer_core::SourceMetadata {
        backend: "synthetic".into(),
        interface: None,
        clock: None,
    })
    .unwrap();
    assert!(app
        .prepare_selection_export()
        .err()
        .unwrap()
        .contains("另存完整抓包"));
}

#[test]
fn selection_export_reopens_only_the_chosen_pcapng_clock_domain() {
    use protocol_analyzer_core::Capture;

    let bytes = include_bytes!("../../../fixtures/timeline_edge_cases.pcapng");
    let mut app = test_app();
    app.load(
        source::from_capture(Capture::from_bytes(bytes.to_vec()).unwrap()),
        String::new(),
    );
    app.selection = Some((0.0, 0.5));
    let first = app.prepare_selection_export().unwrap();
    app.session.select_section(1);
    let second = app.prepare_selection_export().unwrap();
    let original = Capture::from_bytes(bytes.to_vec()).unwrap();
    for (export, id) in [(first, 2), (second, 3)] {
        assert_eq!(export.selection.count, 1);
        assert_eq!(export.source.extension(), "pcapng");
        let output = std::env::temp_dir().join(format!(
            "pa-desktop-selection-ng-{}-{id}.pcapng",
            std::process::id()
        ));
        export.source.write_new(&output).unwrap();
        let reopened = Capture::open(&output).unwrap();
        std::fs::remove_file(output).unwrap();
        assert_eq!(reopened.packets.len(), 1);
        let written = &reopened.packets[0];
        let wanted = &original.packets[id];
        assert_eq!(written.section, wanted.section);
        assert_eq!(written.interface_id, wanted.interface_id);
        assert_eq!(written.timestamp_ticks, wanted.timestamp_ticks);
        assert_eq!(written.ticks_per_second, wanted.ticks_per_second);
        assert_eq!(written.linktype, wanted.linktype);
        assert_eq!(written.original_len, wanted.original_len);
        assert_eq!(written.data, wanted.data);
    }
}

#[test]
fn replay_controls_fit_narrow_workspace() {
    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    let mut app = test_app();
    app.replay_active = true;
    app.replay_cursor = Some((3.0, 30));
    let render = |app: &mut Analyzer| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(460.0, 200.0))),
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| app.replay_controls(ui));
            },
        )
    };
    let label = |out: &egui::FullOutput, wanted: &str| {
        out.shapes
            .iter()
            .find_map(|shape| match &shape.shape {
                egui::Shape::Text(text) if text.galley.text() == wanted && !text.galley.elided => {
                    let bounds = text.galley.rect.translate(text.pos.to_vec2());
                    (shape.clip_rect.expand(0.5).contains_rect(bounds)
                        && bounds.right() <= 460.0
                        && bounds.bottom() <= 200.0)
                        .then_some(bounds)
                }
                _ => None,
            })
            .unwrap_or_else(|| panic!("replay control {wanted} must fit"))
    };
    let first_clock = app.clock_span((app.playhead, app.replay_bounds().1), 3, false, " / ");
    let first = render(&mut app);
    label(&first, &first_clock);
    let start = label(&first, "从头");
    let exit = label(&first, "退出回放");
    label(&first, "#31");
    app.replay_cursor = Some((3.0, 999_999));
    app.playhead += 0.1;
    let later_clock = app.clock_span((app.playhead, app.replay_bounds().1), 3, false, " / ");
    let later = render(&mut app);
    label(&later, &later_clock);
    assert_eq!(label(&later, "从头"), start);
    assert_eq!(label(&later, "退出回放"), exit);
    label(&later, "#1000000");
}

#[test]
fn scoped_track_cache_distinguishes_unrelated_appends_totals_and_late_points() {
    use protocol_analyzer_core::{
        pktap::{ProcessAttribution, ProcessIdentity},
        Observation, ObservedFrame, SourceMetadata,
    };
    use source::{session_worker::PageScope, AddressDirection};
    let udp = source::sample().raw(0).unwrap();
    let mut icmp = udp.clone();
    icmp[23] = 1;
    icmp[34..42].copy_from_slice(&[8, 0, 0, 0, 0, 1, 0, 1]);
    let packet =
        |time: Option<u64>, pid: i32, effective: i32, mut data: Vec<u8>, source: u8, section| {
            data[29] = source;
            let process = |pid| ProcessIdentity {
                pid: Some(pid),
                name: Some(format!("app-{pid}")),
            };
            ObservedFrame {
                observation: Observation {
                    timestamp_ticks: time,
                    ticks_per_second: time.map(|_| 1),
                    timestamp_offset_seconds: Some(0),
                    interface_id: 0,
                    section,
                    linktype: 1,
                    original_len: data.len() as u32,
                    data,
                },
                attribution: Some(ProcessAttribution {
                    process: Some(process(pid)),
                    effective_process: Some(process(effective)),
                }),
                direction: None,
            }
        };
    let source = SourceMetadata {
        backend: "test".into(),
        interface: None,
        clock: None,
    };
    let mut session = Session::new_live(source.clone()).unwrap();
    session
        .append_live_evidenced(vec![
            packet(Some(10), 2, 2, udp.clone(), 1, 0),
            packet(Some(11), 3, 3, udp.clone(), 3, 0),
        ])
        .unwrap();
    let first_app = packet_app_key(&session, 0).unwrap();
    let app_scope = PageScope::Application(Some(first_app.clone()));
    let address_scope = PageScope::Address("192.0.2.1".parse().unwrap(), AddressDirection::Source);
    let scopes = [app_scope, address_scope];
    let range = (-2.0, 2.0);
    let mut lanes = Vec::new();
    let mut catalog = None;
    IndexedCatalog::refresh(&mut catalog, &session);
    let catalog_revision = catalog.as_ref().unwrap().revision;
    let catalog_ptr = catalog.as_ref().unwrap().keys.as_ptr();
    let initial = scopes
        .iter()
        .map(|scope| {
            let view = &indexed_lane(&mut lanes, &session, scope.clone(), range, 4).view;
            (
                view.revision,
                view.protocol_bins.clone(),
                view.points.clone().unwrap(),
                view.protocol_totals.clone(),
            )
        })
        .collect::<Vec<_>>();

    session
        .append_live_evidenced(vec![
            packet(Some(11), 3, 99, udp.clone(), 3, 0),
            packet(Some(1), 2, 2, icmp.clone(), 1, 1),
        ])
        .unwrap();
    IndexedCatalog::refresh(&mut catalog, &session);
    assert_eq!(catalog.as_ref().unwrap().revision, catalog_revision);
    assert_eq!(catalog.as_ref().unwrap().keys.as_ptr(), catalog_ptr);
    for (scope, (revision, bins, points, totals)) in scopes.iter().zip(&initial) {
        let view = &indexed_lane(&mut lanes, &session, scope.clone(), range, 4).view;
        assert_eq!(view.revision, *revision);
        assert!(std::sync::Arc::ptr_eq(&view.protocol_bins, bins));
        assert!(std::sync::Arc::ptr_eq(
            view.points.as_ref().unwrap(),
            points
        ));
        assert!(std::sync::Arc::ptr_eq(&view.protocol_totals, totals));
    }

    // Out-of-window and untimed arrivals can change the ordered full-track
    // totals without affecting the timestamp list or any displayed bin.
    session
        .append_live_evidenced(vec![
            packet(Some(12), 2, 2, icmp.clone(), 1, 0),
            packet(None, 2, 2, icmp.clone(), 1, 0),
        ])
        .unwrap();
    for (scope, (_, bins, points, totals)) in scopes.iter().zip(&initial) {
        let view = &indexed_lane(&mut lanes, &session, scope.clone(), range, 4).view;
        assert!(std::sync::Arc::ptr_eq(&view.protocol_bins, bins));
        assert!(std::sync::Arc::ptr_eq(
            view.points.as_ref().unwrap(),
            points
        ));
        assert!(!std::sync::Arc::ptr_eq(&view.protocol_totals, totals));
        assert_eq!(
            view.protocol_totals.as_ref(),
            &[("ICMP".to_owned(), 2), ("UDP".to_owned(), 1)]
        );
    }

    // A late frame before the opening timestamp must keep earlier entries at
    // their old coordinates, so it lands exactly on the second half-open bin.
    session
        .append_live_evidenced(vec![packet(Some(9), 2, 2, icmp, 1, 0)])
        .unwrap();
    for scope in &scopes {
        let view = &indexed_lane(&mut lanes, &session, scope.clone(), range, 4).view;
        assert_eq!(
            view.protocol_bins.as_ref(),
            &[
                ("ICMP".to_owned(), vec![0, 1, 0, 0]),
                ("UDP".to_owned(), vec![0, 0, 1, 0]),
            ]
        );
        assert_eq!(
            view.points
                .as_ref()
                .unwrap()
                .iter()
                .map(|p| (p.id, p.time))
                .collect::<Vec<_>>(),
            [(6, -1.0), (0, 0.0)]
        );
        let shifted = &indexed_lane(&mut lanes, &session, scope.clone(), (0.0, 3.0), 3).view;
        assert_eq!(
            shifted
                .points
                .as_ref()
                .unwrap()
                .iter()
                .map(|p| p.id)
                .collect::<Vec<_>>(),
            [0, 4]
        );
    }

    session
        .append_live_evidenced(vec![packet(Some(20), 1, 1, udp.clone(), 3, 0)])
        .unwrap();
    IndexedCatalog::refresh(&mut catalog, &session);
    let keys = &catalog.as_ref().unwrap().keys;
    assert_eq!(
        keys.iter()
            .map(|k| k.as_ref().unwrap().pid)
            .collect::<Vec<_>>(),
        [Some(1), Some(2), Some(3)]
    );
    assert_eq!(keys[1].as_ref(), Some(&first_app));

    let mut replacement = Session::new_live(source).unwrap();
    replacement
        .append_live_evidenced(vec![packet(Some(60), 2, 2, udp, 1, 0)])
        .unwrap();
    for scope in &scopes {
        let view = &indexed_lane(&mut lanes, &replacement, scope.clone(), (0.0, 3.0), 3).view;
        assert_eq!(view.total, 1);
        assert_eq!(view.points.as_ref().unwrap()[0].id, 0);
    }
}

#[test]
fn focusing_a_retained_live_selection_restores_prior_view_within_data_without_refollowing() {
    use protocol_analyzer_core::{Observation, SourceMetadata};
    let source = SourceMetadata {
        backend: "synthetic".into(),
        interface: None,
        clock: None,
    };
    let bytes = source::sample().raw(0).unwrap();
    let packet = |seconds| Observation {
        timestamp_ticks: Some(seconds),
        ticks_per_second: Some(1),
        timestamp_offset_seconds: Some(0),
        interface_id: 0,
        section: 0,
        linktype: 1,
        original_len: bytes.len() as u32,
        data: bytes.clone(),
    };
    let mut session = Session::new_live(source.clone()).unwrap();
    session
        .append_live(vec![packet(0), packet(22), packet(100)])
        .unwrap();
    let mut app = test_app();
    app.load(session, String::new());
    app.capture_session_started = true;
    app.set_scope(TrackScope::App(None));
    app.selection = Some((20.0, 25.0));
    app.rebuild_filter();
    app.follow_latest();
    let saved = app.view;
    assert!(saved.1 > app.session.duration());
    app.focus_selection();
    assert_eq!(app.view, (20.0, 25.0));
    assert!(!app.follow_live);
    assert_eq!(app.previous_view, Some(saved));

    app.handle_capture_event(platform::CaptureEvent::Batch {
        source,
        observations: vec![packet(23), packet(102)],
    });
    wait_for_preparation(&mut app);
    app.update_capture(&egui::Context::default());
    assert_eq!(app.session.duration(), 102.0);
    assert_eq!(app.view, (20.0, 25.0));
    assert_eq!(app.selection_snapshot().unwrap().1, [1, 3]);

    app.previous_view();
    assert_eq!(app.view, navigation::end_at_most(saved, 102.0));
    assert_eq!(app.selection, Some((20.0, 25.0)));
    assert!(app.track_scope == TrackScope::App(None));
    assert!(!app.follow_live);
    app.follow_latest();
    assert!(app.follow_live);
    assert_ne!(app.view, saved);
}

#[test]
fn process_lane_gestures_share_the_detail_view_and_leave_scroll_and_selection_owned() {
    use egui::{Event, Modifiers, MouseWheelUnit, PointerButton};
    use protocol_analyzer_core::{Observation, SourceMetadata};
    let raw = source::sample().raw(0).unwrap();
    let mut session = Session::new_live(SourceMetadata {
        backend: "gesture fixture".into(),
        interface: None,
        clock: None,
    })
    .unwrap();
    session
        .append_live_evidenced(
            (0..120)
                .map(|t| {
                    let mut frame = attributed_test_frame(Observation {
                        timestamp_ticks: Some(t),
                        ticks_per_second: Some(1),
                        timestamp_offset_seconds: Some(0),
                        interface_id: 0,
                        section: 0,
                        linktype: 1,
                        original_len: raw.len() as u32,
                        data: raw.clone(),
                    });
                    let process = frame
                        .attribution
                        .as_mut()
                        .unwrap()
                        .process
                        .as_mut()
                        .unwrap();
                    process.name = Some(format!("process-{:02}", t % 16));
                    process.pid = Some((100 + t % 16) as i32);
                    frame
                })
                .collect(),
        )
        .unwrap();
    let mut app = test_app();
    app.initial_placement_pending = false;
    app.load(session, "test".into());
    app.view = (40.0, 90.0);
    app.overview_context = Some((20.0, 120.0));
    app.selection = Some((60.0, 70.0));
    let span = app.view.1 - app.view.0;
    let overview = app.overview_range();
    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    test_expand_process_names(&ctx, &app);
    let mut frame = eframe::Frame::_new_kittest();
    let mut run = |app: &mut Analyzer, events| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(1000.0, 640.0))),
                events,
                ..Default::default()
            },
            |ctx| eframe::App::update(app, ctx, &mut frame),
        )
    };
    let chart = |output: &egui::FullOutput| {
        let full = visible_pid_lane(output, 300.0);
        Rect::from_min_max(
            egui::pos2(
                full.left() + timeline_ui::track_gutter(full.width()),
                full.top(),
            ),
            full.max,
        )
    };
    let wheel = |x, y| Event::MouseWheel {
        unit: MouseWheelUnit::Point,
        delta: egui::vec2(x, y),
        modifiers: Modifiers::NONE,
    };
    let first = run(&mut app, vec![]);
    let initial_page: Vec<_> = app
        .indexed_lanes
        .iter()
        .map(|lane| lane.scope.clone())
        .collect();
    let point = chart(&first).center();
    run(
        &mut app,
        vec![Event::PointerMoved(point), wheel(0.0, -140.0)],
    );
    for _ in 0..5 {
        run(&mut app, vec![]);
    }
    let after_scroll = run(&mut app, vec![]);
    assert_eq!(app.view, (40.0, 90.0));
    assert!(
        app.indexed_lanes
            .iter()
            .any(|lane| !initial_page.contains(&lane.scope)),
        "vertical wheel scrolls process rows"
    );
    let plot = chart(&after_scroll);
    let at = |fraction| egui::pos2(plot.left() + plot.width() * fraction, plot.center().y);
    let pointer = at(0.45);
    let anchor = Analyzer::x_time(plot, pointer.x, app.view);
    run(
        &mut app,
        vec![Event::PointerMoved(pointer), Event::Zoom(1.25)],
    );
    assert!((app.view.1 - app.view.0 - span / 1.25).abs() < 1e-6);
    assert!((Analyzer::x_time(plot, pointer.x, app.view) - anchor).abs() < 1e-5);
    let zoomed = app.view;
    run(&mut app, vec![wheel(35.0, 0.0)]);
    assert!(app.view.0 < zoomed.0);
    assert_eq!(app.selection, Some((60.0, 70.0)));
    assert_eq!(app.overview_range(), overview);

    let old = app.view;
    run(
        &mut app,
        timeline_pointer(pointer, PointerButton::Secondary, true),
    );
    let drag_to = at(0.66);
    run(&mut app, vec![Event::PointerMoved(drag_to)]);
    run(
        &mut app,
        timeline_pointer(drag_to, PointerButton::Secondary, false),
    );
    assert!(app.view.0 < old.0);
    assert!(app.pan_origin.is_none());
    let old = app.view;
    let end = at(0.30);
    run(
        &mut app,
        timeline_pointer(pointer, PointerButton::Primary, true),
    );
    run(&mut app, vec![Event::PointerMoved(end)]);
    assert!(app.selection_editing());
    run(&mut app, vec![Event::Zoom(1.25)]);
    run(
        &mut app,
        timeline_pointer(end, PointerButton::Primary, false),
    );
    assert_eq!(app.view, old);
    let (a, b) = app.selection.unwrap();
    assert!((a - Analyzer::x_time(plot, end.x, old)).abs() < 1e-5);
    assert!((b - Analyzer::x_time(plot, pointer.x, old)).abs() < 1e-5);
    let scope = app.indexed_scope().unwrap();
    let exact = app
        .session
        .with_frame_range(&app.frame_query(scope), a, b, |frames| {
            frames.ids().collect::<Vec<_>>()
        });
    assert_eq!(app.filtered_page(0, 20), exact);

    let custom = app.add_custom_track(
        "Shared custom track".to_owned(),
        PacketFilterSet::from_rows(vec![vec![FilterCondition {
            relation: FilterRelation::Is,
            predicate: FilterPredicate::Protocol(app.session.packets[0].protocol.clone()),
        }]])
        .unwrap(),
    );
    app.reveal_custom_track = Some(custom);
    let shown = run(&mut app, vec![]);
    let custom_label = shown
        .shapes
        .iter()
        .find_map(|shape| match &shape.shape {
            egui::Shape::Text(text)
                if text.galley.text() == "Shared custom track"
                    && shape.clip_rect.contains(text.pos) =>
            {
                Some(text.pos)
            }
            _ => None,
        })
        .expect("custom track label");
    let custom_row = shown
        .shapes
        .iter()
        .find_map(|shape| match &shape.shape {
            egui::Shape::Rect(rect)
                if rect.rect.contains(custom_label)
                    && (rect.rect.height() - TRACK_ROW_HEIGHT).abs() < 0.1 =>
            {
                Some(rect.rect.intersect(shape.clip_rect))
            }
            _ => None,
        })
        .expect("custom track row");
    let custom_chart = Rect::from_min_max(
        egui::pos2(
            custom_row.left() + timeline_ui::track_gutter(custom_row.width()),
            custom_row.top(),
        ),
        custom_row.max,
    );
    assert!(shown.shapes.iter().any(|shape| matches!(&shape.shape,
        egui::Shape::Text(text)
            if text.galley.text() == "Shared custom track"
                && custom_chart.y_range().contains(text.pos.y)
    )));
    let before_custom = app.view;
    let delta = f64::from(28.0_f32 / custom_chart.width()) * (before_custom.1 - before_custom.0);
    run(
        &mut app,
        vec![
            Event::PointerMoved(custom_chart.center()),
            wheel(-28.0, 0.0),
        ],
    );
    assert!((app.view.0 - before_custom.0 - delta).abs() < 1e-9);
    assert!((app.view.1 - before_custom.1 - delta).abs() < 1e-9);
    assert_eq!(app.overview_range(), overview);
    assert_eq!(app.selection, Some((a, b)));
    assert!(matches!(app.track_scope, TrackScope::App(_)));
    assert_eq!(app.filtered_page(0, 20), exact);

    let updated = run(&mut app, vec![]);
    for time in [a, b] {
        let expected_x = pixel_edge(
            custom_chart.left()
                + ((time - app.view.0) / (app.view.1 - app.view.0)) as f32 * custom_chart.width(),
            ctx.pixels_per_point(),
        );
        let guide_rows: Vec<_> = updated
            .shapes
            .iter()
            .filter_map(|shape| match &shape.shape {
                egui::Shape::LineSegment { points, stroke }
                    if stroke.color == with_alpha(TIME_SELECTION, 160)
                        && points[0].x == expected_x
                        && points[1].x == expected_x =>
                {
                    Some((points[0].y, points[1].y))
                }
                _ => None,
            })
            .collect();
        assert!(guide_rows.contains(&(custom_chart.top(), custom_chart.bottom())));
        assert!(
            guide_rows
                .iter()
                .any(|(top, bottom)| *bottom < custom_chart.top()
                    && *bottom - *top > TRACK_ROW_HEIGHT)
        );
    }
}

#[test]
fn workspace_publishes_exact_packet_rows_in_the_pointer_pass_for_chart_and_track_drags() {
    use protocol_analyzer_core::{Observation, SourceMetadata};
    let bytes = source::sample().raw(0).unwrap();
    let mut session = Session::new_live(SourceMetadata {
        backend: "test".into(),
        interface: None,
        clock: None,
    })
    .unwrap();
    session
        .append_live_evidenced(
            (0..3000)
                .map(|id| Observation {
                    timestamp_ticks: Some(id),
                    ticks_per_second: Some(40),
                    timestamp_offset_seconds: Some(0),
                    interface_id: 0,
                    section: 0,
                    linktype: 1,
                    original_len: bytes.len() as u32,
                    data: bytes.clone(),
                })
                .map(attributed_test_frame)
                .collect(),
        )
        .unwrap();

    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    let mut app = test_app();
    app.initial_placement_pending = false;
    app.load(session, "test".into());
    test_protocol_filter(&mut app, FilterPredicate::Protocol("UDP".into()));
    test_packet_page(&ctx, &app);
    test_expand_process_names(&ctx, &app);
    let mut frame = eframe::Frame::_new_kittest();
    let mut run = |app: &mut Analyzer, events| {
        let output = ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(1280.0, 850.0))),
                events,
                ..Default::default()
            },
            |ctx| eframe::App::update(app, ctx, &mut frame),
        );
        output.shapes
    };
    let output = run(&mut app, vec![]);
    let plot = output
        .iter()
        .filter_map(|s| match &s.shape {
            egui::Shape::Rect(r) if r.fill == TIMELINE_BG && r.rect.width() > 440.0 => Some(r.rect),
            _ => None,
        })
        .max_by(|a, b| a.height().total_cmp(&b.height()))
        .expect("main plot");
    let from = egui::pos2(plot.left() + plot.width() * 0.15, plot.center().y);
    let to = egui::pos2(plot.left() + plot.width() * 0.72, from.y);
    let button = |pos, pressed| egui::Event::PointerButton {
        pos,
        button: egui::PointerButton::Primary,
        pressed,
        modifiers: egui::Modifiers::NONE,
    };
    let assert_exact = |app: &Analyzer, output: &[egui::epaint::ClippedShape]| {
        let (a, b) = app.selection.expect("the active selection");
        let expected = app
            .session
            .time_indices(0, a.min(b), a.max(b))
            .collect::<Vec<_>>();
        assert_eq!(app.filtered_len(), expected.len());
        assert!(expected.len() > 500 && app.filtered.is_empty());
        assert_eq!(app.filtered_page(0, 4), expected[..4]);
        assert_eq!(
            app.filtered_page(expected.len() - 4, 4),
            expected[expected.len() - 4..]
        );
        let labels = output
            .iter()
            .filter_map(|s| match &s.shape {
                egui::Shape::Text(t) => Some(t.galley.text()),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert!(labels.contains(&format!("{} 条", expected.len()).as_str()));
        assert!(labels.contains(&format!("#{}", expected[expected.len() - 1] + 1).as_str()));
    };

    let _ = run(
        &mut app,
        vec![egui::Event::PointerMoved(from), button(from, true)],
    );
    let output = run(&mut app, vec![egui::Event::PointerMoved(to)]);
    assert!(app.selection_editing());
    assert!(matches!(
        app.selection_snapshot(),
        Err("请先完成选区拖动。")
    ));
    assert_exact(&app, &output);

    let _ = run(&mut app, vec![button(to, false)]);
    let selection = app.selection.unwrap();
    let _ = run(
        &mut app,
        vec![egui::Event::PointerMoved(to), button(to, true)],
    );
    let extended = to + egui::vec2(plot.width() * 0.08, 0.0);
    let output = run(&mut app, vec![egui::Event::PointerMoved(extended)]);
    assert!(app.selection_editing());
    assert_eq!(app.selection.unwrap().0, selection.0);
    assert!(app.selection.unwrap().1 > selection.1);
    assert_exact(&app, &output);

    let output = run(&mut app, vec![button(extended, false)]);
    assert!(!app.selection_editing());
    assert_exact(&app, &output);

    let pid = output
        .iter()
        .find_map(|shape| match &shape.shape {
            egui::Shape::Text(text)
                if text.galley.text() == "PID 141" && shape.clip_rect.contains(text.pos) =>
            {
                Some(text.pos)
            }
            _ => None,
        })
        .expect("expanded process label");
    let lane = output
        .iter()
        .find_map(|shape| match &shape.shape {
            egui::Shape::Rect(r)
                if r.rect.contains(pid)
                    && r.rect.top() > plot.bottom()
                    && (r.rect.height() - TRACK_ROW_HEIGHT).abs() < 0.1 =>
            {
                Some(r.rect.intersect(shape.clip_rect))
            }
            _ => None,
        })
        .expect("visible application lane");
    let lane_chart_left = lane.left() + timeline_ui::track_gutter(lane.width());
    let lane_chart_width = lane.right() - lane_chart_left;
    let from = egui::pos2(lane_chart_left + lane_chart_width * 0.24, lane.center().y);
    let to = egui::pos2(lane_chart_left + lane_chart_width * 0.75, from.y);
    let _ = run(
        &mut app,
        vec![egui::Event::PointerMoved(from), button(from, true)],
    );
    let output = run(&mut app, vec![egui::Event::PointerMoved(to)]);
    assert!(app.track_drag_start.is_some());
    assert!(app.track_scope == TrackScope::App(packet_app_key(&app.session, 0)));
    assert_exact(&app, &output);
}

#[test]
fn workspace_dismisses_details_only_on_a_root_click_outside_both_panes() {
    use egui::{Event, Modifiers, PointerButton};

    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    ctx.set_embed_viewports(false);
    let child = egui::Context::default();
    theme::install_numeric_font(&child);
    let child_events = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let events = child_events.clone();
    let detail_ids = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let reported_ids = detail_ids.clone();
    egui::Context::set_immediate_viewport_renderer(move |_, mut viewport| {
        reported_ids.borrow_mut().push(viewport.ids.this);
        let mut input = egui::RawInput {
            viewport_id: viewport.ids.this,
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(360.0, 640.0))),
            events: events.take(),
            ..Default::default()
        };
        input.viewports.entry(viewport.ids.this).or_default();
        let _ = child.run(input, |ctx| (viewport.viewport_ui_cb)(ctx));
    });

    let screen = Rect::from_min_size(Pos2::ZERO, egui::vec2(1280.0, 850.0));
    let mut app = test_app();
    app.initial_placement_pending = false;
    app.drawer_fallback = true;
    app.selection = None;
    app.view = (0.0, app.session.duration());
    app.rebuild_filter();
    test_packet_page(&ctx, &app);
    test_expand_process_names(&ctx, &app);
    let mut frame = eframe::Frame::_new_kittest();
    let mut time = 0.0;
    let mut run = |app: &mut Analyzer, focused, events| {
        time += 0.02;
        ctx.run(
            egui::RawInput {
                screen_rect: Some(screen),
                time: Some(time),
                focused,
                events,
                ..Default::default()
            },
            |ctx| eframe::App::update(app, ctx, &mut frame),
        )
    };
    let pointer = |pos, button, pressed| Event::PointerButton {
        pos,
        button,
        pressed,
        modifiers: Modifiers::NONE,
    };
    let primary = |pos, pressed| pointer(pos, PointerButton::Primary, pressed);
    let click = |pos| {
        vec![
            Event::PointerMoved(pos),
            primary(pos, true),
            primary(pos, false),
        ]
    };
    let label = |output: &egui::FullOutput, name: &str| {
        output.shapes.iter().find_map(|shape| match &shape.shape {
            egui::Shape::Text(text) if text.galley.text() == name => {
                Some(text.pos + text.galley.size() * 0.5)
            }
            _ => None,
        })
    };

    let _ = run(&mut app, true, vec![]);
    let output = run(&mut app, true, vec![]);
    let plot = output
        .shapes
        .iter()
        .filter_map(|shape| match &shape.shape {
            egui::Shape::Rect(r) if r.fill == TIMELINE_BG && r.rect.width() > 420.0 => {
                Some(r.rect.intersect(shape.clip_rect))
            }
            _ => None,
        })
        .max_by(|a, b| a.height().total_cmp(&b.height()))
        .expect("main plot");
    let frame_time = app.session.packets[20].time;
    let position = egui::pos2(
        plot.left() + (frame_time / app.view.1) as f32 * plot.width(),
        plot.center().y,
    );
    let _ = run(&mut app, true, click(position));
    assert!(app.drawer_open, "the plot click opens its packet");
    assert_eq!(app.selected, Some(20));

    // A row click in the list changes packets and leaves the drawer open.
    let output = run(&mut app, true, vec![]);
    let clicked_id = app.filtered_page(app.filtered_len() - 1, 1)[0];
    let row = label(&output, &format!("#{}", clicked_id + 1)).expect("visible newest row");
    let _ = run(&mut app, true, click(row));
    assert!(app.drawer_open && app.selected == Some(clicked_id));
    let _ = run(&mut app, true, vec![]);
    let ids = detail_ids.borrow();
    let expected_id = egui::ViewportId::from_hash_of("packet-details");
    assert!(
        ids.len() >= 2 && ids.iter().all(|&id| id == expected_id),
        "switching frames must reuse the detail viewport"
    );
    drop(ids);
    app.selected_field = Some((0, 1));

    // The child receives and processes its input separately from the root.
    *child_events.borrow_mut() = click(egui::pos2(250.0, 300.0));
    let _ = run(&mut app, true, vec![]);
    assert!(app.drawer_open);
    let selected_field = app.selected_field;
    assert!(selected_field.is_some());
    assert_eq!(app.selected, Some(clicked_id), "after child click");

    let empty_list = egui::pos2(
        screen.right() - 200.0,
        label(&output, "报文").expect("packet pane heading").y,
    );
    let _ = run(&mut app, true, click(empty_list));
    assert_eq!(app.selected, Some(clicked_id));
    assert!(
        app.drawer_open,
        "empty space in the packet pane is protected"
    );

    let outside = egui::pos2(340.0, screen.bottom() - 64.0);
    let _ = run(&mut app, false, click(outside));
    assert!(
        app.drawer_open,
        "an unfocused root cannot dismiss the drawer"
    );

    let _ = run(
        &mut app,
        true,
        vec![
            Event::PointerMoved(outside),
            Event::MouseWheel {
                unit: egui::MouseWheelUnit::Point,
                delta: egui::vec2(12.0, 0.0),
                modifiers: Modifiers::NONE,
            },
        ],
    );
    assert!(app.drawer_open, "wheel motion is not a primary click");
    assert_eq!(app.selected, Some(clicked_id), "after wheel");
    let pan = plot.center();
    let _ = run(
        &mut app,
        true,
        vec![
            Event::PointerMoved(pan),
            pointer(pan, PointerButton::Middle, true),
        ],
    );
    let panned = pan + egui::vec2(85.0, 0.0);
    let _ = run(&mut app, true, vec![Event::PointerMoved(panned)]);
    let _ = run(
        &mut app,
        true,
        vec![pointer(panned, PointerButton::Middle, false)],
    );
    assert!(app.drawer_open, "chart panning leaves the drawer open");
    assert_eq!(app.selected, Some(clicked_id), "after pan");
    let _ = run(&mut app, true, vec![primary(outside, true)]);
    let far = outside + egui::vec2(85.0, 0.0);
    let _ = run(
        &mut app,
        true,
        vec![Event::PointerMoved(far), primary(far, false)],
    );
    assert!(app.drawer_open, "an outside drag must not dismiss");
    assert_eq!(app.selected, Some(clicked_id), "after outside drag");

    // The timeline includes the actual gutter. Short movements crossing its
    // outer edge are still clicks to egui, but neither pair owns a dismissal.
    let timeline_gutter = egui::pos2(13.0, plot.center().y);
    let beside_gutter = egui::pos2(11.0, timeline_gutter.y);
    for (start, end) in [
        (timeline_gutter, beside_gutter),
        (beside_gutter, timeline_gutter),
    ] {
        let _ = run(
            &mut app,
            true,
            vec![Event::PointerMoved(start), primary(start, true)],
        );
        let _ = run(
            &mut app,
            true,
            vec![Event::PointerMoved(end), primary(end, false)],
        );
        assert!(app.drawer_open, "both ends must be outside the timeline");
        assert_eq!(
            app.selected,
            Some(clicked_id),
            "after crossing the timeline gutter"
        );
    }

    // The confirmation backdrop takes ownership, even over a packet row or
    // over otherwise-dismissable workspace background.
    app.pending = Some(Action::Start);
    let _ = run(&mut app, true, vec![]);
    let output = run(&mut app, true, vec![]);
    let cancel = label(&output, "取消").expect("confirmation cancel button");
    assert_eq!(app.selected, Some(clicked_id), "before backdrop clicks");
    let _ = run(&mut app, true, click(row));
    assert_eq!(
        app.selected,
        Some(clicked_id),
        "after the backdrop over the packet pane"
    );
    let _ = run(&mut app, true, click(outside));
    assert!(
        app.drawer_open,
        "the confirmation backdrop keeps the drawer open"
    );
    assert_eq!(
        app.selected,
        Some(clicked_id),
        "the confirmation backdrop owns the click"
    );
    let _ = run(&mut app, true, click(cancel));
    assert!(app.pending.is_none());
    assert!(app.drawer_open, "the cancel click does not fall through");

    let _ = run(&mut app, true, vec![]);
    let _ = run(&mut app, true, vec![primary(outside, true)]);
    assert!(app.drawer_open, "a press alone does not close the drawer");
    let _ = run(&mut app, true, vec![primary(outside, false)]);
    assert!(!app.drawer_open);
    assert_eq!(app.selected, Some(clicked_id));
    assert_eq!(app.selected_field, selected_field);

    app.drawer_fallback = true;
    let _ = run(&mut app, true, click(row));
    assert!(app.drawer_open && app.selected == Some(clicked_id));
    let output = run(&mut app, true, vec![]);
    let settings = label(&output, "设置").expect("outside settings toolbar button");
    let _ = run(&mut app, true, click(settings));
    assert!(
        app.show_settings,
        "the outside click still runs the toolbar action"
    );
    assert!(
        !app.drawer_open,
        "a workspace toolbar click dismisses details"
    );
    assert_eq!(app.selected, Some(clicked_id));
    app.show_settings = false;
    let _ = run(&mut app, true, vec![]);
    let _ = run(&mut app, true, vec![]);
    app.drawer_fallback = true;
    let _ = run(&mut app, true, click(row));
    assert!(app.drawer_open && app.selected == Some(clicked_id));
    *child_events.borrow_mut() = vec![Event::Key {
        key: egui::Key::Escape,
        physical_key: None,
        pressed: true,
        repeat: false,
        modifiers: Modifiers::NONE,
    }];
    let _ = run(&mut app, true, vec![]);
    assert!(
        !app.drawer_open,
        "the detail window still handles explicit closing"
    );
}

#[test]
fn left_track_new_button_opens_shared_editor_in_narrow_workspace() {
    use egui::{Event, PointerButton};
    let mut app = test_app();
    app.initial_placement_pending = false;
    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    let mut frame = eframe::Frame::_new_kittest();
    let mut render = |app: &mut Analyzer, events| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(780.0, 560.0))),
                events,
                ..Default::default()
            },
            |ctx| eframe::App::update(app, ctx, &mut frame),
        )
    };
    let center = |output: &egui::FullOutput, wanted: &str| {
        output
            .shapes
            .iter()
            .find_map(|shape| match &shape.shape {
                egui::Shape::Text(text) if text.galley.text() == wanted => {
                    let rect = Rect::from_min_size(text.pos, text.galley.size())
                        .intersect(shape.clip_rect);
                    rect.is_positive().then_some(rect.center())
                }
                _ => None,
            })
            .unwrap_or_else(|| panic!("missing control {wanted:?}"))
    };
    let initial = render(&mut app, vec![]);
    let mut click = |app: &mut Analyzer, output: &egui::FullOutput, label, text: Option<&str>| {
        let point = center(output, label);
        render(app, timeline_pointer(point, PointerButton::Primary, true));
        render(app, timeline_pointer(point, PointerButton::Primary, false));
        render(
            app,
            text.map(|value| Event::Text(value.to_owned()))
                .into_iter()
                .collect(),
        )
    };
    let editor = click(&mut app, &initial, "＋ 新建", None);
    let named = click(&mut app, &editor, "轨道名称", Some("自定义测试轨"));
    let ready = click(
        &mut app,
        &named,
        "输入要匹配的地址、协议或摘要",
        Some("udp"),
    );
    click(&mut app, &ready, "应用", None);
    assert_eq!(app.custom_tracks.len(), 1);
    assert_eq!(app.custom_tracks[0].name, "自定义测试轨");
    assert_eq!(
        packet_filter_ui::filter_label(&app.custom_tracks[0].filter),
        "内容 包含 udp"
    );
}

#[test]
fn existing_address_track_opens_and_roundtrips_shared_editor() {
    use egui::PointerButton;
    let mut app = test_app();
    app.initial_placement_pending = false;
    let filter = PacketFilterSet::from_rows(vec![vec![FilterCondition {
        relation: FilterRelation::Is,
        predicate: FilterPredicate::Address {
            direction: source::AddressDirection::Either,
            matcher: "10.99".parse().unwrap(),
        },
    }]])
    .unwrap();
    let id = app.add_custom_track("地址轨".into(), filter.clone());
    app.show_custom_tracks = true;
    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    let mut frame = eframe::Frame::_new_kittest();
    let mut render = |app: &mut Analyzer, events| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(780.0, 560.0))),
                events,
                ..Default::default()
            },
            |ctx| eframe::App::update(app, ctx, &mut frame),
        )
    };
    let center = |output: &egui::FullOutput, wanted: &str| {
        output
            .shapes
            .iter()
            .find_map(|shape| match &shape.shape {
                egui::Shape::Text(text) if text.galley.text() == wanted => {
                    let rect = Rect::from_min_size(text.pos, text.galley.size())
                        .intersect(shape.clip_rect);
                    rect.is_positive().then_some(rect.center())
                }
                _ => None,
            })
            .unwrap_or_else(|| panic!("missing control {wanted:?}"))
    };
    render(&mut app, vec![]);
    let manager = render(&mut app, vec![]);
    let mut click = |app: &mut Analyzer, output: &egui::FullOutput, label| {
        let point = center(output, label);
        render(app, timeline_pointer(point, PointerButton::Primary, true));
        render(app, timeline_pointer(point, PointerButton::Primary, false));
        render(app, vec![])
    };
    let editor = click(&mut app, &manager, "编辑");
    click(&mut app, &editor, "应用");
    assert_eq!(app.custom_track(id).unwrap().name, "地址轨");
    assert_eq!(app.custom_track(id).unwrap().filter, filter);
}

#[test]
fn chart_style_defaults_to_smooth_and_keeps_session_choice_on_load() {
    let ctx = egui::Context::default();
    let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
    assert!(matches!(app.chart_style, ChartStyle::Smooth));
    app.chart_style = ChartStyle::Line;
    app.load(source::sample(), "替换会话".into());
    assert!(matches!(app.chart_style, ChartStyle::Line));
    app.show_settings = true;
    app.initial_placement_pending = false;
    // egui receives logical points after display scaling. Exercise the settings page at
    // the actual logical size of a 780 × 560 window using the largest supported scale.
    ctx.set_zoom_factor(1.3);
    let viewport = Rect::from_min_size(Pos2::ZERO, egui::vec2(780.0, 560.0) / 1.3);
    let mut frame = eframe::Frame::_new_kittest();
    let mut render = |events| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(viewport),
                events,
                ..Default::default()
            },
            |ctx| eframe::App::update(&mut app, ctx, &mut frame),
        )
    };
    let bounds = |output: &egui::FullOutput, label: &str| {
        // Settings render above the main workspace, whose timeline also has a title.
        output.shapes.iter().rev().find_map(|shape| {
            let egui::Shape::Text(text) = &shape.shape else {
                return None;
            };
            if text.galley.text() != label {
                return None;
            }
            let rect = Rect::from_min_size(text.pos, text.galley.size());
            (viewport.contains_rect(rect) && shape.clip_rect.expand(1.0).contains_rect(rect))
                .then_some(rect)
        })
    };
    let _ = render(vec![]);
    let appearance = render(vec![]);
    for label in [
        "外观",
        "时间轴",
        "采集与存储",
        "高级诊断",
        "90%",
        "100%",
        "110%",
        "120%",
        "130%",
        "使用紧凑窗口",
    ] {
        assert!(
            bounds(&appearance, label).is_some(),
            "clipped appearance control {label}"
        );
    }
    assert!(
        (bounds(&appearance, "恢复默认").unwrap().center().y
            - bounds(&appearance, "110%").unwrap().center().y)
            .abs()
            < 2.0,
        "the reset action shares the scale control row"
    );
    assert!(bounds(&appearance, "打开 Retis 报告…").is_none());
    // Rendered text "时间轴" also identifies the underlying workspace. Use its position
    // relative to sibling settings tabs to activate the correct control.
    let nav_y = bounds(&appearance, "高级诊断").unwrap().center().y;
    let tab = appearance
        .shapes
        .iter()
        .find_map(|shape| match &shape.shape {
            egui::Shape::Text(text) if text.galley.text() == "时间轴" => {
                let point = Rect::from_min_size(text.pos, text.galley.size()).center();
                ((point.y - nav_y).abs() < 2.0).then_some(point)
            }
            _ => None,
        })
        .expect("timeline settings tab");
    let _ = render(timeline_pointer(tab, egui::PointerButton::Primary, true));
    let _ = render(timeline_pointer(tab, egui::PointerButton::Primary, false));
    let timeline = render(vec![]);
    for label in [
        "柱状",
        "折线",
        "平滑",
        "跨轨标记选区两端",
        "显示无活动轨道",
        "当前会话",
        "新会话默认",
    ] {
        assert!(
            bounds(&timeline, label).is_some(),
            "clipped timeline control {label}"
        );
    }
    let recording_tab = bounds(&timeline, "采集与存储").unwrap().center();
    let _ = render(timeline_pointer(
        recording_tab,
        egui::PointerButton::Primary,
        true,
    ));
    let _ = render(timeline_pointer(
        recording_tab,
        egui::PointerButton::Primary,
        false,
    ));
    let recording = render(vec![]);
    #[cfg(target_os = "macos")]
    for label in [
        "网卡",
        "刷新网卡",
        "采集条件",
        "采集进程归属（macOS）",
        "实时保存索引",
    ] {
        assert!(
            bounds(&recording, label).is_some(),
            "clipped recording control {label}"
        );
    }
    assert!(bounds(&recording, "远端工作台").is_none());
    assert!(bounds(&recording, "打开 Retis 报告…").is_none());
    let key = |key, pressed| egui::Event::Key {
        key,
        physical_key: None,
        pressed,
        repeat: false,
        modifiers: egui::Modifiers::NONE,
    };
    let advanced = bounds(&recording, "高级诊断").unwrap().center();
    let focused = || {
        ctx.memory(|m| m.focused())
            .and_then(|id| ctx.read_response(id))
            .is_some_and(|r| {
                r.layer_id.id == egui::Id::new("workbench-settings")
                    && r.sense.senses_click()
                    && r.rect.height() < 40.0
                    && r.rect.contains(advanced)
            })
    };
    for _ in 0..64 {
        if focused() {
            break;
        }
        let _ = render(vec![key(egui::Key::Tab, true), key(egui::Key::Tab, false)]);
    }
    assert!(focused(), "diagnostics tab is reachable by keyboard");
    let _ = render(vec![key(egui::Key::Enter, true)]);
    let _ = render(vec![key(egui::Key::Enter, false)]);
    let diagnostics = render(vec![]);
    assert!(bounds(&diagnostics, "打开 Retis 报告…").is_some());
}

#[test]
fn narrow_filter_body_scrolls_without_moving_footer_or_timeline() {
    use protocol_analyzer_core::{Observation, SourceMetadata};
    let base = source::sample().raw(0).unwrap();
    let mut session = Session::new_live(SourceMetadata {
        backend: "scroll fixture".into(),
        interface: None,
        clock: None,
    })
    .unwrap();
    let frames = (1..=16)
        .map(|n| {
            let mut data = base.clone();
            data[29] = n as u8;
            Observation {
                timestamp_ticks: Some(n),
                ticks_per_second: Some(1),
                timestamp_offset_seconds: Some(0),
                interface_id: 0,
                section: 0,
                linktype: 1,
                original_len: data.len() as u32,
                data,
            }
        })
        .collect();
    session.append_live(frames).unwrap();
    let unique_sources = (0..session.packets.len())
        .map(|index| session.packet_endpoints(index).0)
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(
        unique_sources.len(),
        16,
        "fixture must produce at least eight distinct source IPs"
    );
    let ctx = egui::Context::default();
    ctx.set_pixels_per_point(1.3);
    ctx.style_mut(|style| style.animation_time = 0.0);
    theme::install_numeric_font(&ctx);
    let mut app = test_app();
    app.initial_placement_pending = false;
    app.load(session, "scroll fixture".into());
    ctx.data_mut(|data| {
        data.insert_temp(
            egui::Id::new(("workbench-initial-page", app.session_generation)),
            true,
        )
    });
    workbench_integration::set_packets(&ctx, app.session_generation, false);
    let mut frame = eframe::Frame::_new_kittest();
    let mut render = |app: &mut Analyzer, events| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(780.0, 560.0))),
                events,
                ..Default::default()
            },
            |ctx| eframe::App::update(app, ctx, &mut frame),
        )
    };
    render(&mut app, vec![]);
    let before = render(&mut app, vec![]);
    let footer = |out: &egui::FullOutput| {
        out.shapes
            .iter()
            .find_map(|shape| match &shape.shape {
                egui::Shape::Text(text)
                    if text.galley.text().starts_with("查看 ")
                        && text.galley.text().ends_with(" 帧") =>
                {
                    Some(text.visual_bounding_rect())
                }
                _ => None,
            })
            .expect("fixed packet footer")
    };
    let plot = |out: &egui::FullOutput| {
        out.shapes
            .iter()
            .find_map(|shape| match &shape.shape {
                egui::Shape::Rect(rect)
                    if rect.fill == TIMELINE_BG && rect.rect.width() > 200.0 =>
                {
                    Some(rect.rect)
                }
                _ => None,
            })
            .expect("left timeline")
    };
    let before_footer = footer(&before);
    let before_plot = plot(&before);
    let (anchor_label, anchor_before, content_clip) = ["两端", "IP", "筛选", "当前条件"]
        .into_iter()
        .find_map(|label| {
            before.shapes.iter().find_map(|shape| match &shape.shape {
                egui::Shape::Text(text) if text.galley.text() == label => {
                    let bounds = text.visual_bounding_rect();
                    (bounds.left() > 780.0 * 0.55 && shape.clip_rect.contains_rect(bounds))
                        .then_some((label, bounds, shape.clip_rect))
                }
                _ => None,
            })
        })
        .unwrap_or_else(|| {
            let visible: Vec<_> = before
                .shapes
                .iter()
                .filter_map(|shape| match &shape.shape {
                    egui::Shape::Text(text) if text.visual_bounding_rect().left() > 400.0 => {
                        Some((
                            text.galley.text().to_owned(),
                            text.visual_bounding_rect(),
                            shape.clip_rect,
                        ))
                    }
                    _ => None,
                })
                .collect();
            panic!("a visible category anchor inside the filter pane: {visible:?}")
        });
    let anchor_top = |out: &egui::FullOutput| {
        out.shapes.iter().find_map(|shape| match &shape.shape {
            egui::Shape::Text(text) if text.galley.text() == anchor_label => {
                Some(text.visual_bounding_rect().top())
            }
            _ => None,
        })
    };
    let pointer = egui::pos2(
        content_clip.center().x,
        (anchor_before.bottom() + 40.0).min(before_footer.top() - 20.0),
    );
    assert!(
        content_clip.contains(pointer),
        "wheel must target the actual filter content"
    );
    render(&mut app, vec![egui::Event::PointerMoved(pointer)]);
    let mut visible = false;
    let mut moved = false;
    for _ in 0..8 {
        render(
            &mut app,
            vec![egui::Event::MouseWheel {
                unit: egui::MouseWheelUnit::Point,
                delta: egui::vec2(0.0, -150.0),
                modifiers: egui::Modifiers::NONE,
            }],
        );
        let after = render(&mut app, vec![]);
        assert_eq!(footer(&after), before_footer);
        assert_eq!(plot(&after), before_plot);
        moved |= anchor_top(&after).is_none_or(|top| (top - anchor_before.top()).abs() > 2.0);
        visible |= after.shapes.iter().any(|shape| match &shape.shape {
            egui::Shape::Text(text) if text.galley.text().starts_with("更多（") => shape
                .clip_rect
                .expand(1.0)
                .contains_rect(text.visual_bounding_rect()),
            _ => false,
        });
        if visible && moved {
            break;
        }
    }
    assert!(moved, "the right filter content actually scrolls");
    assert!(visible, "the More control becomes visible after scrolling");
}

#[test]
fn filtered_packet_page_has_one_return_and_no_inline_filter_button() {
    for (width, height) in [(780.0, 560.0), (1280.0, 800.0)] {
        let ctx = egui::Context::default();
        theme::install_numeric_font(&ctx);
        let mut app = test_app();
        app.initial_placement_pending = false;
        app.load(source::sample(), "sample".into());
        app.apply_packet_filters(
            PacketFilterSet::from_rows(vec![vec![FilterCondition {
                relation: FilterRelation::Is,
                predicate: FilterPredicate::Protocol("UDP".into()),
            }]])
            .unwrap(),
        );
        test_packet_page(&ctx, &app);
        let mut frame = eframe::Frame::_new_kittest();
        let output = ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(width, height))),
                ..Default::default()
            },
            |ctx| eframe::App::update(&mut app, ctx, &mut frame),
        );
        let labels: Vec<_> = output
            .shapes
            .iter()
            .filter_map(|shape| match &shape.shape {
                egui::Shape::Text(text) => Some(text.galley.text()),
                _ => None,
            })
            .collect();
        assert_eq!(
            labels.iter().filter(|&&label| label == "返回条件").count(),
            1
        );
        assert!(!labels.contains(&"筛选"));
        assert!(!labels.iter().any(|label| label.starts_with("筛选 ")));
        ctx.data_mut(|data| {
            data.insert_temp(
                egui::Id::new(("show-all-packets", app.session_generation)),
                true,
            )
        });
        let raw = ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(width, height))),
                ..Default::default()
            },
            |ctx| eframe::App::update(&mut app, ctx, &mut frame),
        );
        let raw_labels: Vec<_> = raw
            .shapes
            .iter()
            .filter_map(|shape| match &shape.shape {
                egui::Shape::Text(text) => Some(text.galley.text()),
                _ => None,
            })
            .collect();
        assert_eq!(
            raw_labels
                .iter()
                .filter(|&&label| label == "返回筛选结果")
                .count(),
            1
        );
        assert!(!raw_labels.contains(&"筛选"));
    }
}

#[test]
fn pinned_track_reentry_edits_intersections_without_duplicate_temporary_filter() {
    let mut app = test_app();
    app.load(source::sample(), "sample".into());
    let condition = |protocol: &str| FilterCondition {
        relation: FilterRelation::Is,
        predicate: FilterPredicate::Protocol(protocol.into()),
    };
    let base = PacketFilterSet::from_rows(vec![vec![condition("UDP")]]).unwrap();
    let parent = app.add_custom_track("parent".into(), base.clone());
    app.choose_custom_track(parent);
    let facets =
        PacketFilterSet::from_rows(vec![vec![condition("UDP")], vec![condition("TCP")]]).unwrap();
    app.apply_packet_filters(facets.clone());
    app.pin_applied_filter().unwrap();
    let child = app.custom_tracks.last().unwrap().id;
    let original = base.intersect(&facets);
    assert_eq!(app.custom_track(child).unwrap().filter, original);
    app.set_scope(TrackScope::Overall);
    app.choose_custom_track(child);
    assert!(
        app.packet_filters.is_empty(),
        "pinned criteria must not remain as a second filter"
    );
    assert_eq!(app.custom_track(parent).unwrap().filter, base);
    assert!(app
        .session
        .prepare_custom_tracks(Instant::now() + std::time::Duration::from_secs(2)));
    let ctx = egui::Context::default();
    ctx.style_mut(|style| style.animation_time = 0.0);
    theme::install_numeric_font(&ctx);
    app.initial_placement_pending = false;
    ctx.data_mut(|data| {
        data.insert_temp(
            egui::Id::new(("workbench-initial-page", app.session_generation)),
            true,
        )
    });
    workbench_integration::set_packets(&ctx, app.session_generation, false);
    let mut frame = eframe::Frame::_new_kittest();
    let output = ctx.run(
        egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(1280.0, 800.0))),
            ..Default::default()
        },
        |ctx| eframe::App::update(&mut app, ctx, &mut frame),
    );
    for text in ["轨道条件", "协议 等于 UDP", "协议 等于 TCP"] {
        assert!(
            output.shapes.iter().any(|shape| matches!(&shape.shape,
            egui::Shape::Text(label) if label.galley.text() == text)),
            "missing pinned condition {text}"
        );
    }
    let count = |app: &Analyzer, scope, filter| {
        let query = FrameQuery {
            section: app.session.active_section,
            scope,
            protocol: ProtocolQuery::All,
            text: String::new(),
            filter,
        };
        app.session
            .with_frame_range(&query, 0.0, f64::INFINITY, |range| range.ids().count())
    };
    assert_eq!(
        count(&app, PageScope::Custom(child), PacketFilterSet::default()),
        count(&app, PageScope::Overall, original.clone())
    );
    let revised_block = PacketFilterSet::from_rows(vec![vec![condition("TCP")]]).unwrap();
    let revised =
        packet_filter_ui::replace_track_filter_group(&original, 1, &revised_block).unwrap();
    let name = app.custom_track(child).unwrap().name.clone();
    app.update_custom_track(child, name.clone(), revised.clone());
    assert!(app
        .session
        .prepare_custom_tracks(Instant::now() + std::time::Duration::from_secs(2)));
    assert_eq!(
        count(&app, PageScope::Custom(child), PacketFilterSet::default()),
        0
    );
    assert_eq!(
        count(&app, PageScope::Custom(child), PacketFilterSet::default()),
        count(&app, PageScope::Overall, revised.clone())
    );
    assert_eq!(app.custom_track(parent).unwrap().filter, base);
    let removed =
        packet_filter_ui::replace_track_filter_group(&revised, 1, &PacketFilterSet::default())
            .unwrap();
    app.update_custom_track(child, name.clone(), removed.clone());
    assert!(app
        .session
        .prepare_custom_tracks(Instant::now() + std::time::Duration::from_secs(2)));
    assert_eq!(
        count(&app, PageScope::Custom(child), PacketFilterSet::default()),
        count(&app, PageScope::Overall, base.clone())
    );
    assert!(count(&app, PageScope::Custom(child), PacketFilterSet::default()) > 0);
    app.apply_packet_filters(facets.clone());
    app.pin_applied_filter().unwrap();
    let nested = app.custom_tracks.last().unwrap().id;
    app.set_scope(TrackScope::Overall);
    app.choose_custom_track(nested);
    assert!(app.packet_filters.is_empty());
    assert_eq!(app.custom_track(child).unwrap().filter, removed);
    assert_eq!(
        app.custom_track(nested).unwrap().filter,
        removed.intersect(&facets)
    );
    let temporary = PacketFilterSet::from_rows(vec![vec![condition("ICMP")]]).unwrap();
    app.apply_packet_filters(temporary.clone());
    app.set_scope(TrackScope::Overall);
    app.choose_custom_track(parent);
    assert_eq!(
        app.packet_filters, temporary,
        "unrelated temporary conditions survive a scope change"
    );
    let mut prefs = workbench_preferences::WorkbenchPreferences::default();
    prefs.rules.push(workbench_preferences::SavedRule {
        name,
        filter: revised.clone(),
        visible: true,
        scope: workbench_preferences::RuleScope::Portable,
    });
    let decoded =
        workbench_preferences::decode(&workbench_preferences::encode(&prefs).unwrap()).unwrap();
    assert_eq!(decoded.rules[0].filter, revised);
}

#[test]
fn pin_applied_filter_is_one_step_scoped_stable_and_deduplicated() {
    use egui::PointerButton;
    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    let mut app = test_app();
    app.load(
        source::from_capture(
            protocol_analyzer_core::Capture::from_bytes(
                include_bytes!("../../../fixtures/coursework_attribution.pcapng").to_vec(),
            )
            .unwrap(),
        ),
        "fixture".into(),
    );
    app.initial_placement_pending = false;
    app.selection = Some((0.0, 4.0));
    app.selected = None;
    let old_filter = PacketFilterSet::from_rows(vec![vec![FilterCondition {
        relation: FilterRelation::Is,
        predicate: FilterPredicate::Protocol("UDP".into()),
    }]])
    .unwrap();
    let old_id = app.add_custom_track("原有轨".into(), old_filter.clone());
    app.track_scope = TrackScope::Custom(old_id);
    let mut frame = eframe::Frame::_new_kittest();
    let mut render = |app: &mut Analyzer, events| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(780.0, 560.0))),
                events,
                ..Default::default()
            },
            |ctx| eframe::App::update(app, ctx, &mut frame),
        )
    };
    let center = |output: &egui::FullOutput| {
        output.shapes.iter().find_map(|shape| match &shape.shape {
            egui::Shape::Text(text) if text.galley.text() == "添加为轨道" => {
                let full = Rect::from_min_size(text.pos, text.galley.size());
                assert!(
                    shape.clip_rect.contains_rect(full),
                    "button text must not be clipped"
                );
                Some(full.center())
            }
            _ => None,
        })
    };
    let initial = render(&mut app, vec![]);
    assert!(
        center(&initial).is_some(),
        "the filter panel exposes the track action"
    );
    assert!(app.pin_applied_filter().is_none());
    assert_eq!(
        app.custom_tracks.len(),
        1,
        "empty filter cannot create a track"
    );
    let condition = |relation, name: &str| FilterCondition {
        relation,
        predicate: FilterPredicate::Protocol(name.into()),
    };
    let rule = PacketFilterSet::from_rows(vec![
        vec![condition(FilterRelation::Is, "TCP")],
        vec![
            condition(FilterRelation::IsNot, "UDP"),
            condition(FilterRelation::Is, "ICMP"),
        ],
    ])
    .unwrap();
    app.apply_packet_filters(rule.clone());
    let ready = render(&mut app, vec![]);
    let point = center(&ready).expect("applied condition exposes pin action");
    let prior_selection = app.selection;
    render(
        &mut app,
        timeline_pointer(point, PointerButton::Primary, true),
    );
    render(
        &mut app,
        timeline_pointer(point, PointerButton::Primary, false),
    );
    let created = render(&mut app, vec![]);
    assert_eq!(app.custom_tracks.len(), 2);
    let new_id = app.custom_tracks[1].id;
    let combined = old_filter.intersect(&rule);
    assert_eq!(app.custom_tracks[1].filter, combined);
    assert_eq!(app.custom_tracks[0].filter, old_filter);
    assert!(app.track_scope == TrackScope::Custom(old_id));
    assert_eq!(app.selection, prior_selection);
    assert_eq!(app.packet_filters, rule);
    assert!(app.status.starts_with("已添加轨道"));
    let point = center(&created).expect("pin remains available after creation");
    render(
        &mut app,
        timeline_pointer(point, PointerButton::Primary, true),
    );
    render(
        &mut app,
        timeline_pointer(point, PointerButton::Primary, false),
    );
    assert_eq!(
        app.custom_tracks.len(),
        2,
        "same applied rule reuses the existing track"
    );
    assert!(app.status.starts_with("已添加轨道"));
    app.session
        .prepare_custom_tracks(Instant::now() + std::time::Duration::from_secs(1));
    let ids = |scope, filter| {
        let query = FrameQuery {
            section: app.session.active_section,
            scope,
            protocol: ProtocolQuery::All,
            text: String::new(),
            filter,
        };
        app.session
            .with_frame_range(&query, 0.0, f64::INFINITY, |range| {
                range.ids().collect::<Vec<_>>()
            })
    };
    let expected = ids(PageScope::Overall, combined.clone());
    assert!(
        expected.is_empty(),
        "contradictory composed conditions make a valid empty lane"
    );
    assert_eq!(
        ids(PageScope::Custom(new_id), PacketFilterSet::default()),
        expected
    );
    app.apply_packet_filters(PacketFilterSet::default());
    assert_eq!(
        app.custom_track(new_id).unwrap().filter,
        combined,
        "track owns an independent rule snapshot"
    );
    app.set_custom_track_visible(new_id, false);
    app.apply_packet_filters(rule.clone());
    let ready = render(&mut app, vec![]);
    let point = center(&ready).expect("applied condition exposes pin action");
    render(
        &mut app,
        timeline_pointer(point, PointerButton::Primary, true),
    );
    render(
        &mut app,
        timeline_pointer(point, PointerButton::Primary, false),
    );
    assert_eq!(app.custom_tracks.len(), 2);
    assert!(app.custom_track(new_id).unwrap().visible);
    assert!(app.status.starts_with("已添加轨道"));
    assert!(app.track_scope == TrackScope::Custom(old_id));
    assert_eq!(app.selection, prior_selection);
}

#[test]
fn track_management_has_one_create_path_and_explicit_lifecycle_actions() {
    use egui::{Event, Key, Modifiers, PointerButton};
    let mut app = test_app();
    app.initial_placement_pending = false;
    app.selected = None;
    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    let mut frame = eframe::Frame::_new_kittest();
    let mut render = |app: &mut Analyzer, events: Vec<Event>| {
        let modifiers = events
            .iter()
            .find_map(|event| match event {
                Event::Key { modifiers, .. } => Some(*modifiers),
                _ => None,
            })
            .unwrap_or_default();
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(780.0, 560.0))),
                events,
                modifiers,
                ..Default::default()
            },
            |ctx| eframe::App::update(app, ctx, &mut frame),
        )
    };
    let center = |output: &egui::FullOutput, wanted: &str| {
        output
            .shapes
            .iter()
            .rev()
            .find_map(|shape| match &shape.shape {
                egui::Shape::Text(text) if text.galley.text() == wanted => {
                    let rect = Rect::from_min_size(text.pos, text.galley.size())
                        .intersect(shape.clip_rect);
                    rect.is_positive().then_some(rect.center())
                }
                _ => None,
            })
            .unwrap_or_else(|| panic!("missing control {wanted:?}"))
    };
    let initial = render(&mut app, vec![]);
    macro_rules! click {
        ($output:expr, $label:expr) => {{
            let point = center($output, $label);
            render(
                &mut app,
                timeline_pointer(point, PointerButton::Primary, true),
            );
            render(
                &mut app,
                timeline_pointer(point, PointerButton::Primary, false),
            );
            render(&mut app, vec![])
        }};
    }
    let empty = click!(&initial, "轨道管理");
    center(&empty, "还没有自定义轨道");
    assert!(!empty.shapes.iter().any(
        |shape| matches!(&shape.shape, egui::Shape::Text(text) if text.galley.text() == "新增轨道")
    ));
    let filter = PacketFilterSet::from_rows(vec![vec![FilterCondition {
        relation: FilterRelation::Is,
        predicate: FilterPredicate::Protocol("TCP".into()),
    }]])
    .unwrap();
    let id = app.add_custom_track("实验轨".into(), filter.clone());
    let populated = render(&mut app, vec![]);
    let hidden = click!(&populated, "隐藏");
    assert!(!app.custom_track(id).unwrap().visible);
    center(&hidden, "（已隐藏）实验轨");
    let visible = click!(&hidden, "显示");
    assert!(app.custom_track(id).unwrap().visible);
    let editor = click!(&visible, "编辑");
    center(&editor, "应用");
    click!(&editor, "实验轨");
    let select_all = || Event::Key {
        key: Key::A,
        physical_key: None,
        pressed: true,
        repeat: false,
        modifiers: Modifiers::COMMAND,
    };
    render(&mut app, vec![select_all(), Event::Text("取消名".into())]);
    render(
        &mut app,
        vec![Event::Key {
            key: Key::Escape,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: Modifiers::NONE,
        }],
    );
    let cancelled = render(&mut app, vec![]);
    assert_eq!(app.custom_track(id).unwrap().filter, filter);
    assert_eq!(app.custom_track(id).unwrap().name, "实验轨");
    let editor = click!(&cancelled, "编辑");
    click!(&editor, "取消名");
    let renamed = render(&mut app, vec![select_all(), Event::Text("更名轨".into())]);
    let applied = click!(&renamed, "应用");
    assert_eq!(app.custom_track(id).unwrap().filter, filter);
    assert_eq!(app.custom_track(id).unwrap().name, "更名轨");
    click!(&applied, "删除");
    assert!(app.custom_track(id).is_none());
}

#[test]
fn long_track_name_keeps_management_actions_accessible_in_narrow_window() {
    let mut app = test_app();
    app.initial_placement_pending = false;
    let filter = PacketFilterSet::from_rows(vec![vec![FilterCondition {
        relation: FilterRelation::Is,
        predicate: FilterPredicate::Protocol("TCP".into()),
    }]])
    .unwrap();
    let id = app.add_custom_track("这是一个很长的轨道名称".repeat(100), filter);
    app.show_custom_tracks = true;
    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    let mut frame = eframe::Frame::_new_kittest();
    let mut out = None;
    for _ in 0..3 {
        out = Some(ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(780.0, 560.0))),
                ..Default::default()
            },
            |ctx| eframe::App::update(&mut app, ctx, &mut frame),
        ));
    }
    let out = out.unwrap();
    let name = out
        .shapes
        .iter()
        .filter_map(|shape| match &shape.shape {
            egui::Shape::Text(text)
                if text.galley.text().starts_with("这是一个") && text.pos.x > 60.0 =>
            {
                Some(text)
            }
            _ => None,
        })
        .next()
        .expect("management name");
    assert!(name.galley.size().y < 25.0, "name must stay on one line");
    for wanted in ["隐藏", "编辑", "删除"] {
        let rect = out
            .shapes
            .iter()
            .rev()
            .find_map(|shape| match &shape.shape {
                egui::Shape::Text(text) if text.galley.text() == wanted => Some(
                    Rect::from_min_size(text.pos, text.galley.size()).intersect(shape.clip_rect),
                ),
                _ => None,
            })
            .unwrap_or_else(|| panic!("missing {wanted}"));
        assert!(
            rect.is_positive() && rect.right() <= 780.0 && rect.bottom() <= 560.0,
            "{wanted} must remain visible: {rect:?}"
        );
    }
    let hide = out
        .shapes
        .iter()
        .rev()
        .find_map(|shape| match &shape.shape {
            egui::Shape::Text(text) if text.galley.text() == "隐藏" => {
                Some(Rect::from_min_size(text.pos, text.galley.size()).center())
            }
            _ => None,
        })
        .unwrap();
    for pressed in [true, false] {
        let _ = ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(780.0, 560.0))),
                events: timeline_pointer(hide, egui::PointerButton::Primary, pressed),
                ..Default::default()
            },
            |ctx| eframe::App::update(&mut app, ctx, &mut frame),
        );
    }
    assert!(!app.custom_track(id).unwrap().visible);
    let hidden_output = ctx.run(
        egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(780.0, 560.0))),
            ..Default::default()
        },
        |ctx| eframe::App::update(&mut app, ctx, &mut frame),
    );
    assert!(hidden_output
        .shapes
        .iter()
        .any(|shape| matches!(&shape.shape,
        egui::Shape::Text(text) if text.galley.text().starts_with("（已隐藏）这是一个"))));
}

#[test]
fn common_workbench_local_and_remote_mirror_share_render_filter_and_frame_details() {
    use egui::{Event, Modifiers, PointerButton};
    use protocol_analyzer_core::{Capture, Knowledge, Observation, StopReason};
    use serde_json::json;
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/coursework_attribution.pcapng");
    let capture = Capture::open(&path).unwrap();
    assert_eq!(capture.packets.len(), 7);
    let first = capture.packets.iter().filter_map(|p| p.timestamp_ns).min().unwrap();
    let last = capture.packets.iter().filter_map(|p| p.timestamp_ns).max().unwrap();
    let status = json!({"session_id":"mirror-ab-test","interface":"fixture","packets":"7",
        "first_ns":first.to_string(),"last_ns":last.to_string(),"state":"stopped"});
    let mut control = crate::remote::Remote::test_range_source(status, None).unwrap();
    control.open = false;
    let identity = control.selected_source().unwrap().0;
    let observations = capture.packets.iter().map(|p| Observation {
        timestamp_ticks: p.timestamp_ticks, ticks_per_second: p.ticks_per_second,
        timestamp_offset_seconds: p.timestamp_offset_seconds, interface_id: p.interface_id,
        section: p.section, linktype: p.linktype, original_len: p.original_len, data: p.data.clone(),
    }).collect();
    let mut mirror = Session::new_live_indexed(identity.metadata()).unwrap();
    mirror.append_live(observations).unwrap();
    mirror.finish_live(StopReason::UserStopped, Knowledge::Unknown, Knowledge::Unknown, Knowledge::Unknown);
    let ctx = egui::Context::default();
    let cc = eframe::CreationContext::_new_kittest(ctx.clone());
    let mut app = SharedAnalyzer::new(&cc);
    app.local.initial_placement_pending = false;
    app.remote.initial_placement_pending = false;
    app.local.load_file(source::open(&path).unwrap(), path);
    app.remote.load_source(mirror, "远端镜像已完成".into(), ViewedSource::Remote("fixture".into()));
    app.local.remote = control;
    app.identity = Some(identity);
    app.source_ready = true;
    app.finished = Some((7, true));
    app.finished_status = Some("远端镜像已完成".into());
    app.remote.remote_complete = true;
    let mut frame = eframe::Frame::_new_kittest();
    fn run(ctx: &egui::Context, app: &mut SharedAnalyzer, frame: &mut eframe::Frame, events: Vec<Event>) -> egui::FullOutput {
        ctx.run(egui::RawInput { time: Some(ctx.input(|i| i.time) + 0.1), screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1280.0,850.0))), events, ..Default::default() }, |ctx| eframe::App::update(app, ctx, frame))
    }
    fn click(ctx: &egui::Context, app: &mut SharedAnalyzer, frame: &mut eframe::Frame, label: &str) {
        let output = run(ctx, app, frame, Vec::new());
        let point = output.shapes.iter().find_map(|shape| match &shape.shape {
            egui::Shape::Text(text) if text.galley.text() == label => {
                let rect = text.galley.rect.translate(text.pos.to_vec2()).intersect(shape.clip_rect);
                rect.is_positive().then_some(rect.center())
            }
            _ => None,
        }).unwrap_or_else(|| panic!("missing visible {label}"));
        let pointer = |pressed| Event::PointerButton { pos: point, button: PointerButton::Primary, pressed, modifiers: Modifiers::NONE };
        let _ = run(ctx, app, frame, vec![Event::PointerMoved(point)]);
        let _ = run(ctx, app, frame, vec![pointer(true)]);
        let _ = run(ctx, app, frame, vec![pointer(false)]);
    }
    fn filter_and_open(ctx: &egui::Context, app: &mut SharedAnalyzer, frame: &mut eframe::Frame, remote: bool) -> Vec<u8> {
        let output = run(ctx, app, frame, Vec::new());
        for label in ["时间轴", "总览", "高级筛选…"] {
            assert!(output.shapes.iter().any(|shape| matches!(&shape.shape, egui::Shape::Text(text) if text.galley.text() == label)), "missing common workbench control {label}");
        }
        click(ctx, app, frame, "高级筛选…");
        let _ = run(ctx, app, frame, vec![Event::Text("icmp".into())]);
        click(ctx, app, frame, "应用");
        let active = if remote { &mut app.remote } else { &mut app.local };
        assert_eq!(active.filtered_page(0, 20), vec![2, 3, 4, 5]);
        assert!(active.packet_filters.conditions().iter().any(|c| matches!(&c.predicate, FilterPredicate::TextContains(text) if text == "icmp")));
        click(ctx, app, frame, "查看 4 帧");
        let _ = run(ctx, app, frame, Vec::new());
        click(ctx, app, frame, "#3");
        let active = if remote { &mut app.remote } else { &mut app.local };
        assert_eq!(active.selected, Some(2));
        active.refresh_detail_snapshot();
        let detail = active.detail_snapshot.as_ref().expect("same Inspector snapshot");
        assert_eq!(detail.index, 2);
        assert!(!detail.fields.as_ref().unwrap().is_empty());
        detail.raw.as_ref().unwrap().clone()
    }
    let local_raw = filter_and_open(&ctx, &mut app, &mut frame, false);
    click(&ctx, &mut app, &mut frame, "远端");
    let _ = run(&ctx, &mut app, &mut frame, Vec::new());
    assert!(!app.remote.remote_range_mode && app.feed.is_none());
    assert!(app.remote.packet_filters.is_empty(), "source filters must stay independent");
    let remote_raw = filter_and_open(&ctx, &mut app, &mut frame, true);
    assert_eq!(remote_raw, local_raw);
    assert_eq!(remote_raw, capture.packets[2].data);
    click(&ctx, &mut app, &mut frame, "本机");
    let _ = run(&ctx, &mut app, &mut frame, Vec::new());
    assert_eq!(app.local.filtered_page(0, 20), vec![2, 3, 4, 5]);
}

#[test]
fn range_capable_remote_defaults_to_shared_analyzer_while_hidden() {
    use serde_json::json;
    let status = json!({"session_id":"common-renderer-test","interface":"fixture","packets":"100",
        "first_ns":"1000000000","last_ns":"101000000000","state":"stopped"});
    let ctx = egui::Context::default();
    let cc = eframe::CreationContext::_new_kittest(ctx.clone());
    let mut app = SharedAnalyzer::new(&cc);
    let mut source = crate::remote::Remote::test_range_source(status, None).unwrap();
    // A hidden source does not launch a reader, keeping this test offline.
    source.open = false;
    app.local.remote = source;
    app.sync_remote(&ctx);
    assert!(!app.remote.remote_range_mode);
    assert!(app.remote.remote_range.is_none());
    assert!(app.feed.is_none());
    assert!(app.remote.session.packets.is_empty());
    assert!(app.remote.status.contains("正在读取远端帧"));
    assert!(!app.remote.remote_complete);
}

#[test]
fn explicit_qa_range_page_does_not_eagerly_load_frames_or_spool() {
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};
    use serde_json::{json, Value};
    let seen = Arc::new(Mutex::new(Vec::<String>::new()));
    let recorded = Arc::clone(&seen);
    let rpc = Arc::new(move |request: Value| {
        let op = request["op"].as_str().unwrap().to_owned();
        recorded.lock().unwrap().push(op.clone());
        let snapshot = request["through_id"].clone();
        match op.as_str() {
            "range_buckets" => Ok(json!({"buckets":[],"next_after_id":null,"snapshot_last_id":snapshot})),
            "range_rows" => Ok(json!({"rows":[{"packet_id":"10","time_ns":"100000000000","linktype":1,"captured_len":2,"original_len":2,"protocol":"UDP","summary":"fixture","source_mac":null,"destination_mac":null,"source_ip":null,"destination_ip":null}],"next_before_id":null,"snapshot_last_id":snapshot})),
            _ => Err(format!("unexpected operation {op}")),
        }
    });
    let status = json!({"session_id":"range-test","interface":"fixture","packets":"100",
        "first_ns":"1000000000","last_ns":"101000000000","state":"stopped"});
    let ctx = egui::Context::default();
    let cc = eframe::CreationContext::_new_kittest(ctx.clone());
    let mut app = SharedAnalyzer::new(&cc);
    // This exercises the retired independent range page as an explicit QA
    // fixture; production defaults to the shared Analyzer renderer.
    app.range_page_qa_override = true;
    app.local.remote = crate::remote::Remote::test_range_source(status, Some(rpc)).unwrap();
    let mut frame = eframe::Frame::_new_kittest();
    let deadline = Instant::now() + Duration::from_secs(4);
    loop {
        let output = ctx.run(egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1280.0, 800.0))),
            ..Default::default()
        }, |ctx| eframe::App::update(&mut app, ctx, &mut frame));
        assert!(app.feed.is_none(), "range capability must not launch the full frame feed");
        assert!(app.remote.remote_range_mode);
        assert!(app.remote.session.packets.is_empty());
        assert!(app.remote.session.indexed_cache_path().is_none(), "range source must not allocate an indexed spool");
        if output.shapes.iter().any(|shape| matches!(&shape.shape, egui::Shape::Text(text) if text.galley.text() == "#10  UDP  fixture")) {
            break;
        }
        assert!(Instant::now() < deadline, "range row did not render: {:?}", seen.lock().unwrap());
        std::thread::sleep(Duration::from_millis(3));
    }
    let ops = seen.lock().unwrap();
    assert!(ops.iter().any(|op| op == "range_rows"));
    assert!(!ops.iter().any(|op| op == "frames"));
}

#[test]
fn startup_capture_loads_after_window_update_and_handles_errors_and_stale_results() {
    use std::sync::mpsc;
    use std::time::{Duration, Instant};
    let ctx = egui::Context::default();
    theme::install_numeric_font(&ctx);
    let mut app = test_app();
    let mut frame = eframe::Frame::_new_kittest();
    app.initial_placement_pending = false;
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/coursework_attribution.pcapng");
    let wait_open = |app: &mut Analyzer| {
        let deadline = Instant::now() + Duration::from_secs(5);
        while app.open_rx.is_some() && Instant::now() < deadline {
            app.poll_open(&ctx);
            std::thread::sleep(Duration::from_millis(2));
        }
        assert!(app.open_rx.is_none(), "startup open worker did not finish");
    };
    app.start_startup_capture(["--remote-preview-v4".into()], &ctx);
    assert!(app.open_rx.is_none(), "preview flag alone must not open a file");

    let (ready_tx, ready_rx) = mpsc::sync_channel(1);
    let (resume_tx, resume_rx) = mpsc::sync_channel(1);
    app.open_test_gate = Some((ready_tx, resume_rx));
    let previous_generation = app.session_generation;
    app.start_startup_capture(["--remote-preview-v4".into(), fixture.clone().into_os_string()], &ctx);
    ready_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert!(app.open_rx.is_some());
    let output = ctx.run(egui::RawInput {
        screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(780.0, 560.0))),
        ..Default::default()
    }, |ctx| eframe::App::update(&mut app, ctx, &mut frame));
    assert!(!output.shapes.is_empty(), "window must render while the open worker is blocked");
    assert!(app.open_rx.is_some());
    assert_eq!(app.session_generation, previous_generation);
    resume_tx.send(()).unwrap();
    wait_open(&mut app);
    assert_eq!(app.session_generation, previous_generation.wrapping_add(2));
    assert_eq!(app.session.packets.len(), 7);
    assert!(matches!(&app.viewed_source, ViewedSource::File(path) if path == &fixture));
    assert!(app.open_issue.is_none());

    let (ready_tx, ready_rx) = mpsc::sync_channel(1);
    let (resume_tx, resume_rx) = mpsc::sync_channel(1);
    app.open_test_gate = Some((ready_tx, resume_rx));
    app.start_startup_capture([fixture.clone().into_os_string()], &ctx);
    ready_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    app.load(source::sample(), "用户已切换会话".into());
    let replacement_generation = app.session_generation;
    resume_tx.send(()).unwrap();
    wait_open(&mut app);
    assert_eq!(app.session_generation, replacement_generation);
    assert_eq!(app.session.packets.len(), 180);
    assert_eq!(app.status, "用户已切换会话");

    let missing = std::env::temp_dir().join(format!("pa-startup-open-missing-{}-{}.pcap", std::process::id(), previous_generation));
    assert!(!missing.exists());
    app.start_startup_capture([missing.clone().into_os_string()], &ctx);
    wait_open(&mut app);
    assert_eq!(app.session_generation, replacement_generation);
    assert_eq!(app.session.packets.len(), 180);
    assert!(app.open_issue.as_ref().is_some_and(|issue| issue.path == missing));
    assert!(app.status.contains("无法打开"));
}

#[test]
fn opening_waits_without_repaint_polling_and_worker_wakes_on_result_or_panic() {
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };
    let ctx = egui::Context::default();
    let wakes = Arc::new(AtomicUsize::new(0));
    let count = wakes.clone();
    ctx.set_request_repaint_callback(move |_| {
        count.fetch_add(1, Ordering::SeqCst);
    });
    let mut app = test_app();
    let (send, receive) = std::sync::mpsc::sync_channel(1);
    app.open_rx = Some(receive);
    for _ in 0..3 {
        let _ = ctx.run(Default::default(), |_| {});
    }
    wakes.store(0, Ordering::SeqCst);
    for _ in 0..100 {
        let _ = ctx.run(Default::default(), |ctx| app.poll_open(ctx));
    }
    assert_eq!(
        wakes.load(Ordering::SeqCst),
        0,
        "empty open queue must not schedule repeated frames"
    );
    let baseline = egui::Context::default();
    let baseline_wakes = Arc::new(AtomicUsize::new(0));
    let baseline_count = baseline_wakes.clone();
    baseline.set_request_repaint_callback(move |_| {
        baseline_count.fetch_add(1, Ordering::SeqCst);
    });
    for _ in 0..3 {
        let _ = baseline.run(Default::default(), |_| {});
    }
    baseline_wakes.store(0, Ordering::SeqCst);
    for _ in 0..100 {
        let _ = baseline.run(Default::default(), |ctx| request_paced_repaint(ctx, 33));
    }
    eprintln!(
        "100 empty-queue UI passes: old timer callbacks={} new callbacks={}",
        baseline_wakes.load(Ordering::SeqCst),
        wakes.load(Ordering::SeqCst)
    );
    assert!(baseline_wakes.load(Ordering::SeqCst) > 0);
    let worker_ctx = ctx.clone();
    let generation = app.session_generation;
    std::thread::spawn(move || {
        let sender = OpenWorkerSender {
            sender: Some(send),
            wake: worker_ctx,
        };
        sender
            .sender
            .as_ref()
            .unwrap()
            .send((
                generation,
                PathBuf::from("sample"),
                OpenKind::Capture,
                Ok(OpenedData::Capture(source::sample())),
            ))
            .unwrap();
    })
    .join()
    .unwrap();
    assert!(
        wakes.load(Ordering::SeqCst) > 0,
        "completed worker wakes the UI"
    );
    app.poll_open(&ctx);
    assert!(app.open_rx.is_none());
    assert!(app.status.contains("已打开抓包文件"));
    assert!(matches!(&app.viewed_source, ViewedSource::File(path) if path == Path::new("sample")));

    for _ in 0..3 {
        let _ = ctx.run(Default::default(), |_| {});
    }
    wakes.store(0, Ordering::SeqCst);

    let (send, receive) = std::sync::mpsc::sync_channel::<OpenReply>(1);
    app.open_rx = Some(receive);
    let worker_ctx = ctx.clone();
    let result = std::thread::spawn(move || {
        let _sender = OpenWorkerSender {
            sender: Some(send),
            wake: worker_ctx,
        };
        panic!("simulated open worker failure");
    })
    .join();
    assert!(result.is_err());
    assert!(
        wakes.load(Ordering::SeqCst) > 0,
        "panicking worker wakes the UI after disconnecting"
    );
    app.poll_open(&ctx);
    assert!(app.open_rx.is_none());
    assert!(app.status.contains("后台任务意外结束"));
}

#[test]
fn document_toolbar_keeps_one_row_at_compact_width_and_preserves_point_geometry() {
    for (width, pixels) in [
        (780.0 / 1.3, 1.0),
        (780.0, 1.0),
        (780.0, 2.0),
        (1120.0, 1.0),
        (1140.0, 2.0),
        (1440.0, 1.0),
        (1440.0, 2.0),
    ] {
        let ctx = egui::Context::default();
        let mut style = (*ctx.style()).clone();
        theme::configure(&mut style);
        crate::platform::configure_fonts(
            &eframe::CreationContext::_new_kittest(ctx.clone()),
            &mut style,
        );
        ctx.set_style(style);
        let mut app = test_app();
        app.load_file(source::sample(), PathBuf::from("test.pcapng"));
        app.capture.interface = "en0".into();
        let input = || {
            let mut input = egui::RawInput::default();
            input.screen_rect = Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(width, 560.0)));
            input
                .viewports
                .get_mut(&egui::ViewportId::ROOT)
                .unwrap()
                .native_pixels_per_point = Some(pixels);
            input
        };
        let _ = ctx.run(input(), |ctx| app.workspace_header(ctx));
        let output = ctx.run(input(), |ctx| app.workspace_header(ctx));
        let rect = |wanted: &str| {
            output
                .shapes
                .iter()
                .find_map(|shape| {
                    let egui::Shape::Text(text) = &shape.shape else {
                        return None;
                    };
                    let r = text.galley.rect.translate(text.pos.to_vec2());
                    (text.galley.text() == wanted
                        && !text.galley.elided
                        && shape.clip_rect.expand(0.6).contains_rect(r))
                    .then_some(r)
                })
                .unwrap_or_else(|| panic!("missing {wanted} at {width} / {pixels}"))
        };
        let doc = rect("test.pcapng");
        let file = rect("文件");
        let record = rect("开始采集");
        let settings = rect("设置");
        assert!(file.left() > doc.right() && file.left() - doc.right() < 45.0);
        assert!(
            record.left() > file.right()
                && record.right() < settings.left()
                && settings.right() < width
        );
        assert!((file.center().y - record.center().y).abs() < 3.0);
        assert!((settings.center().y - record.center().y).abs() < 3.0);
    }
}

#[test]
fn remote_listen_action_fits_compact_header_without_starting_capture() {
    let ctx = egui::Context::default();
    let mut style = (*ctx.style()).clone();
    theme::configure(&mut style);
    crate::platform::configure_fonts(
        &eframe::CreationContext::_new_kittest(ctx.clone()),
        &mut style,
    );
    ctx.set_style(style);
    let mut app = test_app();
    app.remote.open = true;
    app.workspace_remote = true;
    let width = 780.0 / 1.3;
    let input = || egui::RawInput {
        screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(width, 560.0 / 1.3))),
        ..Default::default()
    };
    let _ = ctx.run(input(), |ctx| app.workspace_header(ctx));
    let output = ctx.run(input(), |ctx| app.workspace_header(ctx));
    let rect = |wanted: &str| {
        output.shapes.iter().find_map(|shape| {
            let egui::Shape::Text(text) = &shape.shape else { return None; };
            let rect = text.galley.rect.translate(text.pos.to_vec2());
            (text.galley.text() == wanted && !text.galley.elided
                && shape.clip_rect.expand(0.6).contains_rect(rect))
                .then_some(rect)
        }).unwrap_or_else(|| panic!("missing or clipped {wanted} in compact remote header"))
    };
    let file = rect("文件");
    let listen = rect("开始监听");
    let local = rect("本机");
    let remote = rect("远端");
    let settings = rect("设置");
    assert!(file.right() < listen.left());
    assert!(listen.right() < local.left());
    assert!(local.right() < remote.left() && remote.right() < settings.left());
    assert!(settings.right() < width);
    assert!((file.center().y - listen.center().y).abs() < 3.0);
    assert!((settings.center().y - listen.center().y).abs() < 3.0);
    assert!(!app.capture_busy());
    assert!(app.remote.selected_source().is_none());
}

#[test]
fn document_menu_shortcut_and_missing_interface_use_guarded_actions() {
    let ctx = egui::Context::default();
    let mut app = test_app();
    app.unsaved = true;
    let render = |app: &mut Analyzer, events| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(600.0, 430.0))),
                events,
                ..Default::default()
            },
            |ctx| app.workspace_header(ctx),
        )
    };
    let control = |out: &egui::FullOutput, label: &str| {
        out.shapes.iter().find_map(|shape| {
            let egui::Shape::Text(text) = &shape.shape else {
                return None;
            };
            let rect = Rect::from_min_size(text.pos, text.galley.size());
            (text.galley.text() == label && shape.clip_rect.expand(1.0).contains_rect(rect))
                .then_some(rect.center())
        })
    };
    let _ = render(&mut app, vec![]);
    let header = render(&mut app, vec![]);
    let file = control(&header, "文件").unwrap();
    let click = |app: &mut Analyzer, point| {
        let _ = render(
            app,
            timeline_pointer(point, egui::PointerButton::Primary, true),
        );
        let _ = render(
            app,
            timeline_pointer(point, egui::PointerButton::Primary, false),
        );
        render(app, vec![])
    };
    let menu = click(&mut app, file);
    for name in [
        "打开抓包文件…",
        "打开索引会话…",
        "恢复索引缓存…",
        "另存抓包…",
        "课程样例（7 帧）",
        "演示数据",
    ] {
        assert!(
            control(&menu, name).is_some(),
            "missing file command {name}"
        );
    }
    assert!(control(&menu, "另存索引会话…").is_none());
    // The unsaved decision intercepts the actual open action before any native dialog.
    let _ = click(&mut app, control(&menu, "打开抓包文件…").unwrap());
    assert!(matches!(app.pending, Some(Action::Open)));
    app.pending = None;
    let key = || egui::Event::Key {
        key: egui::Key::O,
        physical_key: None,
        pressed: true,
        repeat: false,
        modifiers: egui::Modifiers::COMMAND,
    };
    app.prepare_outstanding = 1;
    let _ = render(&mut app, vec![key()]);
    assert!(
        app.pending.is_none(),
        "busy capture cannot open another source"
    );
    app.prepare_outstanding = 0;
    let _ = render(&mut app, vec![key()]);
    assert!(matches!(app.pending, Some(Action::Open)));
    app.pending = None;
    #[cfg(target_os = "macos")]
    {
        app.capture.interface.clear();
        let out = render(&mut app, vec![]);
        let start = control(&out, "开始采集").unwrap();
        let _ = render(
            &mut app,
            timeline_pointer(start, egui::PointerButton::Primary, true),
        );
        let _ = render(
            &mut app,
            timeline_pointer(start, egui::PointerButton::Primary, false),
        );
        assert!(app.show_settings && app.pending.is_none());
        assert!(
            ctx.data(|d| d.get_temp::<settings::Topic>(egui::Id::new("settings-topic")))
                == Some(settings::Topic::Recording)
        );
    }
}

#[test]
fn current_track_visibility_and_new_session_defaults_are_independent() {
    let ctx = egui::Context::default();
    let mut app = test_app();
    let pref_id = egui::Id::new("workbench-preferences");
    ctx.data_mut(|d| {
        d.insert_temp(
            pref_id,
            WorkbenchPreferenceState {
                value: Default::default(),
                writable: false,
            },
        )
    });
    let draw = |app: &mut Analyzer, events| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(700.0, 700.0))),
                events,
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| app.timeline_settings(ui));
            },
        )
    };
    let _ = draw(&mut app, vec![]);
    let view = draw(&mut app, vec![]);
    let mut choices: Vec<_> = view
        .shapes
        .iter()
        .filter_map(|shape| match &shape.shape {
            egui::Shape::Text(text) if text.galley.text() == "应用汇总" => {
                Some(text.galley.rect.translate(text.pos.to_vec2()).center())
            }
            _ => None,
        })
        .collect();
    choices.sort_by(|a, b| a.y.total_cmp(&b.y));
    assert_eq!(choices.len(), 2);
    let click = |app: &mut Analyzer, point| {
        let _ = draw(
            app,
            timeline_pointer(point, egui::PointerButton::Primary, true),
        );
        let _ = draw(
            app,
            timeline_pointer(point, egui::PointerButton::Primary, false),
        );
    };
    app.track_scope = TrackScope::RecordedName(8, "owned".into());
    click(&mut app, choices[1]); // future sessions only
    assert_eq!(app.session_track_visibility(&ctx), (true, true));
    assert!(matches!(app.track_scope, TrackScope::RecordedName(_, _)));
    click(&mut app, choices[0]); // hide the active track in this session
    assert_eq!(app.session_track_visibility(&ctx), (false, true));
    assert!(matches!(app.track_scope, TrackScope::Overall));
    click(&mut app, choices[0]);
    assert_eq!(app.session_track_visibility(&ctx), (true, true));
    app.load(source::sample(), "next".into());
    assert_eq!(app.session_track_visibility(&ctx), (false, true));
}

#[test]
fn zoom_controls_and_timeline_fit_compact_high_scale_pane() {
    let ctx = egui::Context::default();
    let mut style = (*ctx.style()).clone();
    theme::configure(&mut style);
    platform::configure_fonts(
        &eframe::CreationContext::_new_kittest(ctx.clone()),
        &mut style,
    );
    theme::install_numeric_font(&ctx);
    ctx.set_style(style);
    ctx.set_zoom_factor(1.3);
    let fixture =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/coursework_attribution.pcapng");
    let mut app = test_app();
    app.load_file(source::open(&fixture).unwrap(), fixture);
    let mut right_edge = 0.0_f32;
    let mut chart_width = 0.0_f32;
    let mut clip_width = 0.0_f32;
    let mut input = egui::RawInput {
        screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(600.0, 430.0))),
        ..Default::default()
    };
    input
        .viewports
        .get_mut(&egui::ViewportId::ROOT)
        .unwrap()
        .native_pixels_per_point = Some(2.0);
    let mut render = || {
        ctx.run(input.clone(), |ctx| {
            let pane = egui::Frame::new().inner_margin(egui::Margin::same(12));
            egui::SidePanel::right("compact-zoom-results")
                .exact_width(600.0 * 0.382)
                .resizable(false)
                .frame(pane)
                .show(ctx, |ui| {
                    right_edge = ui.max_rect().left() - 12.0;
                });
            egui::CentralPanel::default().frame(pane).show(ctx, |ui| {
                app.timeline_controls(ui);
                chart_width = ui.available_width();
                clip_width = ui.clip_rect().right() - ui.min_rect().left();
                app.timeline(ui, true);
                app.timeline(ui, false);
            });
        })
    };
    let _ = render();
    let output = render();
    for wanted in ["−", "+"] {
        let (bounds, clip) = output
            .shapes
            .iter()
            .find_map(|shape| match &shape.shape {
                egui::Shape::Text(text) if text.galley.text() == wanted => Some((
                    text.galley.rect.translate(text.pos.to_vec2()),
                    shape.clip_rect,
                )),
                _ => None,
            })
            .unwrap_or_else(|| panic!("missing zoom control {wanted}"));
        assert!(
            clip.expand(0.6).contains_rect(bounds) && bounds.right() <= right_edge,
            "zoom control {wanted} is clipped: {bounds:?}, clip {clip:?}, pane {right_edge}"
        );
    }
    assert!(
        chart_width <= clip_width + 0.6,
        "chart width {chart_width} exceeds clip width {clip_width}"
    );
    assert!((ctx.pixels_per_point() - 2.6).abs() < 0.001);
}

#[test]
fn workbench_control_rows_use_aligned_type_at_compact_and_wide_sizes() {
    for (width, height) in [(780.0, 560.0), (1440.0, 900.0)] {
        let ctx = egui::Context::default();
        let mut style = (*ctx.style()).clone();
        theme::configure(&mut style);
        platform::configure_fonts(
            &eframe::CreationContext::_new_kittest(ctx.clone()),
            &mut style,
        );
        theme::install_numeric_font(&ctx);
        ctx.set_style(style);

        let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/coursework_attribution.pcapng");
        let mut app = test_app();
        app.load_file(source::open(&fixture).unwrap(), fixture);
        let render = |app: &mut Analyzer, events| {
            ctx.run(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(width, height))),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    app.workspace_header(ctx);
                    let pane = egui::Frame::new().inner_margin(egui::Margin::same(12));
                    egui::SidePanel::right("geometry-results")
                        .exact_width(width * 0.382)
                        .resizable(false)
                        .frame(pane)
                        .show(ctx, |ui| app.packet_list(ui));
                    egui::CentralPanel::default().frame(pane).show(ctx, |ui| {
                        app.timeline_controls(ui);
                        app.timeline(ui, true);
                        app.timeline(ui, false);
                        app.timeline_tracks(ui);
                    });
                },
            )
        };
        let _ = render(&mut app, Vec::new());
        let output = render(&mut app, Vec::new());
        let label = |wanted: &str| {
            output
                .shapes
                .iter()
                .find_map(|shape| {
                    let egui::Shape::Text(text) = &shape.shape else {
                        return None;
                    };
                    let bounds = text.galley.rect.translate(text.pos.to_vec2());
                    (text.galley.text() == wanted
                        && !text.galley.elided
                        && shape.clip_rect.expand(0.6).contains_rect(bounds))
                    .then(|| (bounds, text.galley.job.sections[0].format.font_id.size))
                })
                .unwrap_or_else(|| panic!("missing visible label {wanted} at {width} pt"))
        };
        let (file, _) = label("文件");
        let (record, _) = label("开始采集");
        let (settings, _) = label("设置");
        let (minus, minus_size) = label("−");
        let (plus, plus_size) = label("+");
        let (replay, replay_size) = label("回放");
        let (packets, packets_size) = label("报文");
        let (tracks, tracks_size) = label("轨道管理");
        let (create, create_size) = label("＋ 新建");
        for (name, size) in [
            ("zoom out", minus_size),
            ("zoom in", plus_size),
            ("replay", replay_size),
            ("result mode", packets_size),
            ("manage", tracks_size),
            ("create", create_size),
        ] {
            assert_eq!(size, theme::CONTROL_TEXT_SIZE, "{name} at {width} pt");
        }
        assert!(record.left() > file.right() && settings.left() > record.right());
        for (first, second) in [
            (file, record),
            (file, settings),
            (minus, plus),
            (minus, replay),
            (replay, packets),
            (create, tracks),
        ] {
            assert!(
                (first.center().y - second.center().y).abs() <= 1.0,
                "controls must share a row at {width} pt: {first:?}, {second:?}"
            );
        }
        assert!(tracks.top() > replay.bottom());
        if width > 1000.0 {
            assert_eq!(label("双向连接").1, theme::CONTROL_TEXT_SIZE);
        }

        let control_frame = |out: &egui::FullOutput, text: Rect, fills: &[Color32]| {
            out.shapes
                .iter()
                .filter_map(|shape| match &shape.shape {
                    egui::Shape::Rect(frame)
                        if fills.contains(&frame.fill)
                            && frame.rect.expand(0.5).contains_rect(text)
                            && shape.clip_rect.expand(0.5).contains_rect(frame.rect) =>
                    {
                        Some(frame.rect)
                    }
                    _ => None,
                })
                .min_by(|a, b| a.area().total_cmp(&b.area()))
                .unwrap_or_else(|| panic!("missing button frame around {text:?} at {width} pt"))
        };
        let inactive = [theme::PANEL, theme::SELECTION];
        for (name, text, peer) in [("＋ 新建", create, tracks)] {
            let frame = control_frame(&output, text, &[theme::PANEL]);
            let peer_frame = control_frame(&output, peer, &inactive);
            assert!(
                frame.height() >= theme::CONTROL_HEIGHT - 0.5,
                "{name} {frame:?}"
            );
            assert!((frame.height() - peer_frame.height()).abs() <= 0.5);
            assert!((frame.center().y - peer_frame.center().y).abs() <= 0.5);
            assert!(frame.width() - text.width() >= 15.0);
            eprintln!("{width} pt {name}: {frame:?}; peer: {peer_frame:?}");

            // This point is inside the full button but outside the old thin hit area.
            let edge = Pos2::new(frame.center().x, frame.top() + 2.0);
            for pressed in [true, false] {
                let _ = render(
                    &mut app,
                    timeline_pointer(edge, egui::PointerButton::Primary, pressed),
                );
            }
            let opened = render(&mut app, Vec::new());
            assert!(opened.shapes.iter().any(|s| matches!(&s.shape,
                egui::Shape::Text(t) if t.galley.text() == "应用")));
            assert_eq!(control_frame(&opened, text, &[theme::SELECTION]), frame);

            let _ = render(
                &mut app,
                vec![
                    egui::Event::PointerMoved(Pos2::new(width - 1.0, height - 1.0)),
                    egui::Event::Key {
                        key: egui::Key::Escape,
                        physical_key: None,
                        pressed: true,
                        repeat: false,
                        modifiers: egui::Modifiers::NONE,
                    },
                ],
            );
            // Escape returns focus to the opener; clear that focus so its own
            // highlight cannot mask whether the closed popup is still selected.
            ctx.memory_mut(|memory| {
                if let Some(id) = memory.focused() {
                    memory.surrender_focus(id);
                }
            });
            let closed = render(&mut app, Vec::new());
            assert!(!closed.shapes.iter().any(|s| matches!(&s.shape,
                egui::Shape::Text(t) if t.galley.text() == "应用")));
            assert_eq!(control_frame(&closed, text, &[theme::PANEL]), frame);
        }
    }
}

#[test]
fn ordinary_workspace_hides_empty_diagnostics_and_keeps_capture_facts_and_failures_reachable() {
    let ctx = egui::Context::default();
    ctx.style_mut(|style| style.animation_time = 0.0);
    theme::install_numeric_font(&ctx);
    let mut app = test_app();
    let fixture =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/coursework_attribution.pcapng");
    app.load_file(source::open(&fixture).unwrap(), fixture);
    let render = |app: &mut Analyzer, events| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(780.0, 560.0))),
                events,
                ..Default::default()
            },
            |ctx| {
                app.workspace_header(ctx);
                egui::CentralPanel::default().show(ctx, |ui| app.evidence_section(ui));
            },
        )
    };
    let at = |out: &egui::FullOutput, label: &str| {
        out.shapes.iter().find_map(|s| {
            let egui::Shape::Text(t) = &s.shape else {
                return None;
            };
            (t.galley.text() == label).then(|| t.galley.rect.translate(t.pos.to_vec2()).center())
        })
    };
    let normal = render(&mut app, vec![]);
    for hidden in [
        "来源与统计",
        "本机链路与证据",
        "高级诊断",
        "打开应用事件…",
        "复制索引缓存路径",
        "已打开抓包文件，共 7 条报文。",
    ] {
        assert!(at(&normal, hidden).is_none(), "{hidden}");
    }
    let state = at(&normal, "离线查看").expect("state retains its plain menu label");
    let arrow = normal
        .shapes
        .iter()
        .find_map(|shape| {
            let egui::Shape::Path(path) = &shape.shape else {
                return None;
            };
            if path.closed && path.fill == theme::MUTED && path.points.len() == 3 {
                let center = Rect::from_points(&path.points).center();
                if (center.y - state.y).abs() < 4.0 && center.x > state.x {
                    return Some(center);
                }
            }
            None
        })
        .expect("geometry-based menu indicator");
    render(
        &mut app,
        timeline_pointer(arrow, egui::PointerButton::Primary, true),
    );
    render(
        &mut app,
        timeline_pointer(arrow, egui::PointerButton::Primary, false),
    );
    let facts = render(&mut app, vec![]);
    assert!(at(&facts, "内核丢包  未知").is_some());
    let expected_truncated = format!("截断报文  {} 条", app.session.capture_quality().truncated);
    assert!(at(&facts, &expected_truncated).is_some());

    app.open_issue = Some(OpenIssue {
        path: PathBuf::from("missing.pcap"),
        kind: OpenKind::Capture,
        message: "文件不存在".into(),
    });
    let failed = render(&mut app, vec![]);
    assert!(at(&failed, "打开失败").is_some() && at(&failed, "重试").is_some());

    app.retis = Some(journey::RetisReport {
        mode: "file".into(),
        nonce: "diagnostic-test".into(),
        capture_reported_lost: None,
        kernel_reported_lost: None,
        cases: vec![],
    });
    assert!(app.observed_report().is_none());
    app.retis.as_mut().unwrap().kernel_reported_lost = Some(0);
    let report = render(&mut app, vec![]);
    let toggle = at(&report, "内核报告 · 丢包统计").unwrap();
    render(
        &mut app,
        timeline_pointer(toggle, egui::PointerButton::Primary, true),
    );
    render(
        &mut app,
        timeline_pointer(toggle, egui::PointerButton::Primary, false),
    );
    let expanded = render(&mut app, vec![]);
    let details = at(&expanded, "查看内核报告").unwrap();
    render(
        &mut app,
        timeline_pointer(details, egui::PointerButton::Primary, true),
    );
    render(
        &mut app,
        timeline_pointer(details, egui::PointerButton::Primary, false),
    );
    assert!(app.drawer_open && app.inspector_tab == InspectorTab::Retis);
    let losses = ctx.run(egui::RawInput::default(), |ctx| {
        egui::CentralPanel::default().show(ctx, |ui| app.inspector(ui));
    });
    assert!(at(&losses, "捕获丢失：未知 · 内核丢失：0").is_some());
    assert!(at(&losses, "标识：diagnostic-test").is_none());

    app.retis = None;
    app.inspector_tab = InspectorTab::Retis;
    app.activate_frame(0);
    app.refresh_detail_snapshot();
    let inspector = ctx.run(egui::RawInput::default(), |ctx| {
        egui::CentralPanel::default().show(ctx, |ui| app.inspector(ui));
    });
    assert!(at(&inspector, "内核报告").is_none() && at(&inspector, "应用事件").is_none());
    assert!(at(&inspector, "捕获信息").is_some());
}

#[test]
fn connection_pins_are_deduplicated_and_bound_to_the_source_session() {
    use protocol_analyzer_core::{TransportFlowKey, TransportProtocol};
    let mut app = test_app();
    let key = TransportFlowKey {
        section: 0,
        interface: 7,
        protocol: TransportProtocol::Tcp,
        a: "192.0.2.10:443".parse().unwrap(),
        b: "192.0.2.11:50000".parse().unwrap(),
    };
    let id = app.pin_connection_track(key);
    assert_eq!(app.pin_connection_track(key), id);
    assert_eq!(app.custom_tracks.len(), 1);
    assert_eq!(
        app.custom_tracks[0].filter,
        PacketFilterSet::for_transport_flow(key)
    );
    assert_eq!(app.custom_tracks[0].flow_key, Some(key));
    let mut different_interface = key;
    different_interface.interface += 1;
    assert_ne!(app.pin_connection_track(different_interface), id);
    let normal = app.add_custom_track("普通轨道".into(), PacketFilterSet::default());
    app.load(source::sample(), "new session".into());
    assert_eq!(app.custom_tracks.len(), 1);
    assert_eq!(app.custom_tracks[0].id, normal);
    assert!(app.custom_tracks[0].flow_key.is_none());
}

#[test]
fn packet_display_order_keeps_storage_and_replay_order_unchanged() {
    let mut app = test_app();
    app.selection = Some((3.0, 5.0));
    app.rebuild_filter();
    let chronological = app.filtered_page(0, usize::MAX);
    assert!(chronological.len() > 3);
    let mut reversed = chronological.clone();
    reversed.reverse();
    assert_eq!(app.displayed_packet_page(0, usize::MAX, true), reversed);
    assert_eq!(app.displayed_packet_page(1, 2, true), reversed[1..3]);
    assert_eq!(
        app.displayed_packet_page(usize::MAX, 2, true),
        Vec::<usize>::new()
    );
    assert_eq!(
        app.displayed_packet_page(0, usize::MAX, false),
        chronological
    );
    assert_eq!(app.filtered_page(0, usize::MAX), chronological);
}

#[cfg(target_os = "macos")]
#[test]
fn managed_capture_event_pipeline_seals_and_reopens_selected_folder() {
    use crate::recording_staging::{ManagedCaptureKind, RecordingStorageConfig, RetentionPolicy};
    use protocol_analyzer_core::{Knowledge, Observation, SourceMetadata, StopReason};
    let parent = std::env::temp_dir().join(format!("pa-managed-analyzer-{}", std::process::id()));
    std::fs::create_dir(&parent).unwrap();
    let config = RecordingStorageConfig {
        selected_parent: parent.clone(),
        retention: RetentionPolicy::default(),
        automatic_retention: false,
    };
    let reserved = config.reserve(ManagedCaptureKind::Bpf).unwrap();
    let id = reserved.id.clone();
    let directory = reserved.directory.clone();
    let mut app = test_app();
    app.managed_reserved = Some(reserved);
    app.capture_index_requested = true;
    let raw = source::sample().raw(0).unwrap();
    app.handle_capture_event(platform::CaptureEvent::Batch {
        source: SourceMetadata {
            backend: "synthetic BPF".into(),
            interface: Some("fixture".into()),
            clock: None,
        },
        observations: vec![Observation {
            timestamp_ticks: Some(42),
            ticks_per_second: Some(1_000_000),
            timestamp_offset_seconds: Some(0),
            interface_id: 0,
            section: 0,
            linktype: 1,
            original_len: raw.len() as u32,
            data: raw.clone(),
        }],
    });
    app.handle_capture_event(platform::CaptureEvent::Finished {
        reason: StopReason::UserStopped,
        kernel_dropped: Knowledge::Known(2),
        queue_dropped: 3,
    });
    let ctx = egui::Context::default();
    let deadline = Instant::now() + std::time::Duration::from_secs(10);
    loop {
        app.drain_preparations();
        app.poll_managed_seal(&ctx);
        if !app.capture_busy() {
            break;
        }
        assert!(Instant::now() < deadline, "timed out: {}", app.status);
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    assert!(app.status.contains("录制已保存"), "{}", app.status);
    let opened = source::IndexedRecording::open(&directory).unwrap();
    assert_eq!(opened.read_frame(0).unwrap().bytes, raw);
    assert_eq!(
        opened.managed_metadata().unwrap()["quality"]["application_dropped"].as_u64(),
        Some(3)
    );
    assert_eq!(
        opened.managed_metadata().unwrap()["quality"]["kernel_dropped"].as_u64(),
        Some(2)
    );
    drop(opened);
    app.managed_config = Some(config.clone());
    let wait_open = |app: &mut Analyzer| {
        let deadline = Instant::now() + std::time::Duration::from_secs(10);
        while app.open_rx.is_some() && Instant::now() < deadline {
            app.poll_open(&ctx);
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        assert!(app.open_rx.is_none(), "open worker did not finish");
    };
    app.request_managed_open(id.clone(), directory.clone(), &ctx);
    wait_open(&mut app);
    assert!(app.opened_index.is_some(), "{}", app.status);
    assert!(app.status.contains("已打开索引会话"));
    // Drop the original live session lease. The archive is now the only UI
    // owner; gate its actual background import before source::open begins.
    app.session = source::sample();
    let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel(1);
    let (resume_tx, resume_rx) = std::sync::mpsc::sync_channel(1);
    app.open_test_gate = Some((ready_tx, resume_rx));
    app.request_action(Action::OpenArchiveCapture, &ctx);
    ready_rx
        .recv_timeout(std::time::Duration::from_secs(5))
        .unwrap();
    app.opened_index = None;
    let exclusive =
        || crate::source::managed_lease::ManagedRecordLease::exclusive(&parent, &id, |_, _| Ok(()));
    assert!(
        exclusive().is_err(),
        "background handoff must retain the archive lease"
    );
    resume_tx.send(()).unwrap();
    wait_open(&mut app);
    assert!(app.status.contains("已打开抓包文件"), "{}", app.status);
    assert!(
        exclusive().is_ok(),
        "exclusive access returns after independent import finishes"
    );
    app.opened_index = None;
    app.request_managed_open("capture-wrong".into(), directory.clone(), &ctx);
    wait_open(&mut app);
    assert!(app.opened_index.is_none());
    assert!(app.status.contains("列表已变化"));
    assert!(
        app.open_issue.is_none(),
        "retry must not bypass scope verification"
    );
    app.request_managed_open(id.clone(), directory.clone(), &ctx);
    app.managed_config = None;
    wait_open(&mut app);
    assert!(app.opened_index.is_none());
    assert!(app.status.contains("保存位置已改变"));
    app.managed_config = Some(config);
    app.unsaved = true;
    app.request_managed_open(id.clone(), directory.clone(), &ctx);
    assert!(matches!(app.pending, Some(Action::OpenManaged)));
    assert!(app.open_rx.is_none());
    app.pending = None;
    app.pending_managed_open = None;
    app.unsaved = false;
    std::fs::remove_file(directory.join(".sealed-v1")).unwrap();
    app.request_managed_open(id, directory.clone(), &ctx);
    wait_open(&mut app);
    assert!(app.opened_index.is_none());
    assert!(app.status.contains("尚未封存"));
    drop(app);
    std::fs::remove_dir_all(parent).unwrap();
}

#[cfg(target_os = "macos")]
#[test]
fn managed_capture_failed_limit_is_left_unsealed() {
    use crate::recording_staging::{ManagedCaptureKind, RecordingStorageConfig, RetentionPolicy};
    use protocol_analyzer_core::{Knowledge, SourceMetadata, StopReason};
    let parent = std::env::temp_dir().join(format!("pa-managed-limit-{}", std::process::id()));
    std::fs::create_dir(&parent).unwrap();
    let reserved = RecordingStorageConfig {
        selected_parent: parent.clone(),
        retention: RetentionPolicy::default(),
        automatic_retention: false,
    }
    .reserve(ManagedCaptureKind::Pktap)
    .unwrap();
    let directory = reserved.directory.clone();
    let mut app = test_app();
    app.session = Session::new_live_managed(
        SourceMetadata {
            backend: "synthetic".into(),
            interface: None,
            clock: None,
        },
        &reserved,
    )
    .unwrap();
    app.managed_reserved = Some(reserved);
    app.capture_session_started = true;
    app.finish_capture(
        StopReason::Failed("capture reached 4 GiB recording limit".into()),
        Knowledge::Unknown,
        0,
        Some(None),
    );
    assert!(!app.managed_finishing);
    assert!(!directory.join(".sealed-v1").exists());
    assert!(directory.join(".active-v1").exists());
    assert!(app.status.contains("未完成录制保留"));
    drop(app);
    std::fs::remove_dir_all(parent).unwrap();
}

#[cfg(target_os = "macos")]
#[test]
fn automatic_retention_is_scheduled_once_only_after_a_successful_seal() {
    use crate::recording_library::auto::{AutoPolicy, AutomaticRetention};
    use std::sync::atomic::{AtomicUsize, Ordering};

    let snapshot = || ManagedAutoPolicySnapshot {
        parent: std::path::PathBuf::from("/tmp/managed-recordings"),
        policy: AutoPolicy {
            automatic: AutomaticRetention::AfterSuccessfulSeal,
            retain_seconds: Some(86_400),
            max_recognized_bytes: None,
            max_records: 16,
        },
    };
    let receipt = || source::ManagedSealReceipt {
        path: std::path::PathBuf::from("/tmp/managed-recordings/record"),
        authoritative_capture: true,
        reconstructed_input_bytes: 0,
        capture_bytes: 1,
        elapsed: std::time::Duration::ZERO,
    };
    let scheduled = AtomicUsize::new(0);
    let (saved, work) = after_successful_managed_seal(Some(snapshot()), Ok(receipt()), |_, _| {
        scheduled.fetch_add(1, Ordering::SeqCst);
    })
    .unwrap();
    assert_eq!(saved.capture_bytes, 1);
    assert_eq!(work, Some(()));
    assert_eq!(scheduled.load(Ordering::SeqCst), 1);

    let scheduled = AtomicUsize::new(0);
    let failed: Result<source::ManagedSealReceipt, String> = Err("seal failed".into());
    assert!(
        after_successful_managed_seal(Some(snapshot()), failed, |_, _| {
            scheduled.fetch_add(1, Ordering::SeqCst);
        })
        .is_err()
    );
    assert_eq!(scheduled.load(Ordering::SeqCst), 0);
}

#[test]
fn shared_analyzer_viewport_provider_reads_verified_snapshot_without_mirroring() {
    use crate::remote::{range_view::Filter, shared_view::TimeBounds};
    use serde_json::{json, Value};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};
    let seen = Arc::new(Mutex::new(Vec::<Value>::new()));
    let calls = Arc::clone(&seen);
    let row = json!({"packet_id":"2","time_ns":"150","linktype":1,"captured_len":2,
        "original_len":2,"protocol":"UDP","summary":"test","source_mac":null,
        "destination_mac":null,"source_ip":null,"destination_ip":null});
    let server_row = row.clone();
    let rpc = Arc::new(move |request: Value| {
        calls.lock().unwrap().push(request.clone());
        let snapshot = request["through_id"].clone();
        match request["op"].as_str().unwrap() {
            "range_buckets" => Ok(json!({"buckets":[{"start_ns":request["start_ns"],"count":1,
                "protocol_counts":{"UDP":1}}],"next_after_id":null,"snapshot_last_id":snapshot})),
            "range_rows" => Ok(json!({"rows":[server_row.clone()],"next_before_id":null,"snapshot_last_id":snapshot})),
            "packet" => Ok(json!({"row":server_row.clone(),"raw_hex":"beef","fields":[],"truncated_fields":false})),
            op => Err(format!("unexpected operation {op}")),
        }
    });
    let status = json!({"session_id":"provider-test","interface":"fixture","packets":"2",
        "first_ns":"100","last_ns":"200","state":"stopped","range_bucket_protocols":1});
    let ctx = egui::Context::default();
    let cc = eframe::CreationContext::_new_kittest(ctx.clone());
    let mut app = SharedAnalyzer::new(&cc);
    app.local.remote = crate::remote::Remote::test_range_source(status, Some(rpc)).unwrap();
    let (identity, count, _) = app.local.remote.selected_source().unwrap();
    let bounds = TimeBounds::new(100, 200).unwrap();
    let scope = bounds.scope(count, 0.0, 0.000000101, Filter::default()).unwrap();
    app.remote.prepare_viewport_provider(&app.local.remote).unwrap();
    let provider = app.remote.viewport_provider.as_mut().unwrap();
    assert_eq!(provider.source, identity);
    provider.histogram(viewport_provider::Chart::Overview, scope.clone(), 101).unwrap();
    provider.histogram(viewport_provider::Chart::Viewport, scope.clone(), 101).unwrap();
    provider.page(scope, None).unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    while !provider.idle() {
        provider.poll(&ctx);
        assert!(Instant::now() < deadline, "provider timed out: {:?}", provider.error);
        assert!(provider.error.is_none(), "provider failed: {:?}", provider.error);
        std::thread::sleep(Duration::from_millis(2));
    }
    assert_eq!(provider.overview.as_ref().unwrap().protocols[0].1, vec![1]);
    assert_eq!(provider.viewport.as_ref().unwrap().protocols[0].1, vec![1]);
    assert_eq!(provider.rows[0].packet_id, 2);
    let selected = provider.rows[0].clone();
    provider.select(&selected).unwrap();
    while !provider.idle() {
        provider.poll(&ctx);
        assert!(Instant::now() < deadline, "detail timed out: {:?}", provider.error);
        assert!(provider.error.is_none(), "detail failed: {:?}", provider.error);
        std::thread::sleep(Duration::from_millis(2));
    }
    assert_eq!(provider.detail.as_ref().unwrap().raw, [0xbe, 0xef]);
    assert!(app.remote.session.packets.is_empty());
    let calls = seen.lock().unwrap();
    assert_eq!(calls.iter().filter(|v| v["op"] == "range_buckets").count(), 2);
    assert!(calls.iter().any(|v| v["op"] == "packet"));
    assert!(!calls.iter().any(|v| v["op"] == "frames"));
}

#[test]
fn shared_workspace_renders_remote_viewport_and_opens_verified_detail() {
    use egui::{Event, Modifiers, PointerButton};
    use serde_json::{json, Value};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};
    let calls = Arc::new(Mutex::new(Vec::<Value>::new()));
    let recorded = calls.clone();
    let row = json!({"packet_id":"2","time_ns":"1500000000","linktype":1,"captured_len":2,
        "original_len":2,"protocol":"UDP","summary":"fixture","source_mac":null,
        "destination_mac":null,"source_ip":null,"destination_ip":null});
    let rpc = Arc::new(move |request: Value| {
        recorded.lock().unwrap().push(request.clone());
        let snapshot = request["through_id"].clone();
        match request["op"].as_str().unwrap() {
            "range_buckets" => Ok(json!({"buckets":[],"next_after_id":null,"snapshot_last_id":snapshot})),
            "range_rows" => Ok(json!({"rows":[row.clone()],"next_before_id":null,"snapshot_last_id":snapshot})),
            "packet" => Ok(json!({"row":row.clone(),"raw_hex":"beef","fields":[],"truncated_fields":false})),
            op => Err(format!("unexpected {op}")),
        }
    });
    let status = json!({"session_id":"shared-view-test","interface":"fixture","packets":"2",
        "first_ns":"1000000000","last_ns":"2000000000","state":"stopped","range_bucket_protocols":1});
    let ctx = egui::Context::default();
    // The application deliberately closes its inspector when egui only offers
    // embedded viewports. Supply a child renderer as the native window does,
    // so the asynchronous remote detail can arrive while the inspector is open.
    ctx.set_embed_viewports(false);
    let child = egui::Context::default();
    theme::install_numeric_font(&child);
    egui::Context::set_immediate_viewport_renderer(move |_, mut viewport| {
        let mut input = egui::RawInput {
            viewport_id: viewport.ids.this,
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(360.0, 640.0))),
            ..Default::default()
        };
        input.viewports.entry(viewport.ids.this).or_default();
        let _ = child.run(input, |ctx| (viewport.viewport_ui_cb)(ctx));
    });
    let cc = eframe::CreationContext::_new_kittest(ctx.clone());
    let mut app = SharedAnalyzer::new(&cc);
    app.shared_viewport_qa = true;
    app.local.remote = crate::remote::Remote::test_range_source(status, Some(rpc.clone())).unwrap();
    let mut frame = eframe::Frame::_new_kittest();
    fn draw(ctx: &egui::Context, app: &mut SharedAnalyzer, frame: &mut eframe::Frame, events: Vec<Event>) -> egui::FullOutput {
        ctx.run(egui::RawInput { time: Some(ctx.input(|i| i.time) + 0.1), screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1280.0, 850.0))), events, ..Default::default() }, |ctx| eframe::App::update(app, ctx, frame))
    }
    let deadline = Instant::now() + Duration::from_secs(4);
    loop {
        let _ = draw(&ctx, &mut app, &mut frame, vec![]);
        let ready = app.remote.viewport_provider.as_ref().is_some_and(|p| p.overview.is_some() && p.viewport.is_some() && !p.rows.is_empty());
        if ready { break; }
        assert!(Instant::now() < deadline, "remote workspace timed out: {:?}", app.remote.viewport_provider.as_ref().and_then(|p| p.error.as_ref()));
        std::thread::sleep(Duration::from_millis(2));
    }
    let output = draw(&ctx, &mut app, &mut frame, vec![]);
    let button = output.shapes.iter().find_map(|shape| match &shape.shape {
        egui::Shape::Text(text) if text.galley.text() == "查看当前页 1 帧" => {
            let rect = text.galley.rect.translate(text.pos.to_vec2()).intersect(shape.clip_rect);
            rect.is_positive().then_some(rect.center())
        }
        _ => None,
    }).expect("shared filter page opens current remote page");
    let press = |pressed| Event::PointerButton { pos: button, button: PointerButton::Primary, pressed, modifiers: Modifiers::NONE };
    let _ = draw(&ctx, &mut app, &mut frame, vec![Event::PointerMoved(button)]);
    let _ = draw(&ctx, &mut app, &mut frame, vec![press(true)]);
    let _ = draw(&ctx, &mut app, &mut frame, vec![press(false)]);
    for _ in 0..4 { let _ = draw(&ctx, &mut app, &mut frame, vec![]); }
    let output = draw(&ctx, &mut app, &mut frame, vec![]);
    let point = output.shapes.iter().find_map(|shape| match &shape.shape {
        egui::Shape::Text(text) if text.galley.text() == "#2" => {
            let rect = text.galley.rect.translate(text.pos.to_vec2()).intersect(shape.clip_rect);
            rect.is_positive().then_some(rect.center())
        }
        _ => None,
    }).expect("shared packet row is visible");
    let pointer = |pressed| Event::PointerButton { pos: point, button: PointerButton::Primary, pressed, modifiers: Modifiers::NONE };
    let _ = draw(&ctx, &mut app, &mut frame, vec![Event::PointerMoved(point)]);
    let _ = draw(&ctx, &mut app, &mut frame, vec![pointer(true)]);
    let _ = draw(&ctx, &mut app, &mut frame, vec![pointer(false)]);
    loop {
        let _ = draw(&ctx, &mut app, &mut frame, vec![]);
        if app.remote.detail_snapshot.as_ref().is_some_and(|d| d.index == 1 && d.raw.as_ref().is_ok_and(|raw| raw == &[0xbe, 0xef])) { break; }
        assert!(Instant::now() < deadline, "inspector did not open selected remote row: selected={:?}, open={}, provider_error={:?}, detail_received={}, requests={:?}", app.remote.selected, app.remote.drawer_open, app.remote.viewport_provider.as_ref().and_then(|p| p.error.as_ref()), app.remote.viewport_provider.as_ref().is_some_and(|p| p.detail.is_some()), calls.lock().unwrap().iter().map(|v| v["op"].clone()).collect::<Vec<_>>());
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(app.remote.session.packets.is_empty());
    app.remote.selection = Some((0.4, 0.6));
    loop {
        let _ = draw(&ctx, &mut app, &mut frame, vec![]);
        if calls.lock().unwrap().iter().any(|v| v["op"] == "range_rows" && v["start_ns"] == "1400000000" && v["end_ns"] == "1600000000") { break; }
        assert!(Instant::now() < deadline, "selection did not request the real interval");
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(!calls.lock().unwrap().iter().any(|v| v["op"] == "frames"));
    app.local.remote.open = false;
    let _ = draw(&ctx, &mut app, &mut frame, vec![]);
    assert!(ctx.data(|d| d.get_temp::<Option<timeline_ui::RemoteTimelineFrame>>(egui::Id::new("shared-remote-timeline"))).flatten().is_none());
    let replacement = json!({"session_id":"replacement","interface":"fixture","packets":"2",
        "first_ns":"1000000000","last_ns":"2000000000","state":"stopped","range_bucket_protocols":1});
    app.local.remote = crate::remote::Remote::test_range_source(replacement, Some(rpc)).unwrap();
    let _ = draw(&ctx, &mut app, &mut frame, vec![]);
    assert_eq!(app.remote.viewport_provider.as_ref().unwrap().source.session, "replacement");
    assert!(app.remote.detail_snapshot.is_none());
    assert!(app.remote.selection.is_none());
}

#[test]
fn initial_stopped_remote_fits_like_file_only_when_view_is_untouched() {
    let ctx = egui::Context::default();
    let cc = eframe::CreationContext::_new_kittest(ctx);
    let mut app = SharedAnalyzer::new(&cc);
    app.remote.load(source::sample(), "remote fixture".into());
    let expected = (0.0, app.remote.session.duration().max(0.001));
    app.remote.follow_latest();
    app.initial_stopped_fit = app.remote.live_frame.map(|frame| (frame.detail_span, frame.overview_span));
    app.fit_initial_stopped_view_if_untouched();
    assert_eq!(app.remote.view, expected);
    assert!(!app.remote.follow_live);
    assert!(app.remote.live_frame.is_none());

    app.remote.follow_latest();
    app.initial_stopped_fit = app.remote.live_frame.map(|frame| (frame.detail_span, frame.overview_span));
    app.remote.selection = Some((0.1, 0.2));
    let view = app.remote.view;
    app.fit_initial_stopped_view_if_untouched();
    assert_eq!(app.remote.view, view);
    assert_eq!(app.remote.selection, Some((0.1, 0.2)));
    app.remote.selection = None;
    app.remote.follow_live = false;
    app.remote.view = (0.3, 0.8);
    app.fit_initial_stopped_view_if_untouched();
    assert_eq!(app.remote.view, (0.3, 0.8));

    app.remote.follow_latest();
    app.initial_stopped_fit = None; // A session selected while running never requests offline fit.
    let live_view = app.remote.view;
    app.fit_initial_stopped_view_if_untouched();
    assert_eq!(app.remote.view, live_view);
    assert!(app.remote.follow_live);
}
