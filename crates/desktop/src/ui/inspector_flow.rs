use super::*;
use protocol_analyzer_core::{
    inspect_transport, inspect_transport_layers, ObservedTransport, TransportData,
    TransportFlowKey, TransportProtocol,
};
use std::time::{Duration, Instant};

const NEIGHBORS_PER_SIDE: usize = 128;
const MAX_RAW_BYTES: usize = 4 * 1024 * 1024;
const MAX_FRAME_BYTES: usize = 128 * 1024;
const FRAMES_PER_PASS: usize = 16;

#[derive(Clone, PartialEq)]
struct Scope {
    query: FrameQuery,
    range: (f64, f64),
    selection: bool,
    revision: source::DataRevision,
    replay: Option<IndexedReplay>,
}

impl From<&PacketListRequest> for Scope {
    fn from(request: &PacketListRequest) -> Self {
        Self {
            query: request.query.clone(),
            range: request.range,
            selection: request.selection,
            revision: request.revision,
            replay: request.replay,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FlowUnavailable {
    Waiting,
    OutsideList,
    UnsupportedFrame,
}

impl FlowUnavailable {
    fn message(self) -> &'static str {
        match self {
            Self::Waiting => "等待当前报文列表更新。",
            Self::OutsideList => "此报文已不在当前列表。调整时间范围或筛选后可查看同流报文。",
            Self::UnsupportedFrame => {
                "无法核实此报文的完整 TCP 或 UDP 端点。分片和暂不支持的扩展头也会跳过。"
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FlowDirection {
    Forward,
    Reverse,
    SameEndpoint,
}

impl FlowDirection {
    fn label(self) -> &'static str {
        match self {
            Self::Forward => "A → B",
            Self::Reverse => "B → A",
            Self::SameEndpoint => "同一端点",
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct Evidence {
    id: usize,
    direction: FlowDirection,
    tcp_flags: Option<u8>,
}

impl Evidence {
    fn observed(id: usize, frame: ObservedTransport<'_>, key: TransportFlowKey) -> Self {
        Self {
            id,
            direction: if frame.source == frame.destination {
                FlowDirection::SameEndpoint
            } else if frame.source == key.a {
                FlowDirection::Forward
            } else {
                FlowDirection::Reverse
            },
            tcp_flags: match frame.data {
                TransportData::Tcp { flags } => Some(flags),
                TransportData::Udp { .. } => None,
            },
        }
    }
}

#[derive(Clone)]
struct Scan {
    key: TransportFlowKey,
    candidates: Vec<usize>,
    total: usize,
    examined: usize,
    skipped: usize,
    bytes: usize,
    byte_limit: bool,
    evidence: Vec<Evidence>,
}

impl Scan {
    fn done(&self) -> bool {
        self.byte_limit || self.examined >= self.candidates.len()
    }

    fn advance(&mut self, session: &Session) {
        let deadline = Instant::now() + Duration::from_millis(3);
        for _ in 0..FRAMES_PER_PASS {
            if self.done() || Instant::now() >= deadline {
                return;
            }
            let id = self.candidates[self.examined];
            self.examined += 1;
            let Some(packet) = session.packets.get(id) else {
                continue;
            };
            if packet.section != self.key.section
                || session.packet_interface(id) != Some(self.key.interface)
                || packet.protocol != self.key.protocol.label()
            {
                continue;
            }
            // Quickly exclude different endpoints using the packet list's
            // decoded facts. Every displayed result is then checked against
            // its captured bytes and the shared CLI transport parser.
            let endpoints = session.packet_socket_endpoints(id);
            if !matches!(endpoints, Some((src, dst)) if
                (src, dst) == (self.key.a, self.key.b) || (dst, src) == (self.key.a, self.key.b))
            {
                continue;
            }
            let (Some(len), Some(link)) = (session.captured_len(id), session.packet_linktype(id))
            else {
                self.skipped += 1;
                continue;
            };
            if len > MAX_FRAME_BYTES {
                self.skipped += 1;
                continue;
            }
            if len > MAX_RAW_BYTES.saturating_sub(self.bytes) {
                self.examined -= 1;
                self.byte_limit = true;
                return;
            }
            self.bytes += len;
            let Some(evidence) = session.raw(id).ok().and_then(|raw| {
                let frame = inspect_transport(link, &raw)?;
                let key = frame.flow_key(packet.section, self.key.interface);
                (key == self.key).then(|| Evidence::observed(id, frame, key))
            }) else {
                self.skipped += 1;
                continue;
            };
            self.evidence.push(evidence);
        }
    }
}

#[derive(Clone, Default)]
struct FlowPane {
    anchor: Option<(u64, usize)>,
    scope: Option<Scope>,
    result: Option<Result<Scan, FlowUnavailable>>,
}

impl Analyzer {
    fn flow_window(
        &self,
        anchor: usize,
        when: f64,
    ) -> Result<(Vec<usize>, usize), FlowUnavailable> {
        if self.packet_query_pending() {
            return Err(FlowUnavailable::Waiting);
        }
        if let Some(filter) = &self.indexed_filter {
            // A revision mismatch can require re-preparing the underlying
            // filter index. Wait for the workbench's next published result.
            if filter.revision != self.session.data_revision() {
                return Err(FlowUnavailable::Waiting);
            }
            return self.with_indexed_filter(filter, |range| {
                let prefix = range.through(when, Some((when, anchor)));
                if prefix.ids().next_back() != Some(anchor) {
                    return Err(FlowUnavailable::OutsideList);
                }
                let position = prefix.count() - 1;
                let window = neighbor_window(position, range.count());
                Ok((
                    range.page_ids(window.start, window.len()).collect(),
                    range.count(),
                ))
            });
        }
        let position = self
            .filtered
            .iter()
            .position(|&id| id == anchor)
            .ok_or(FlowUnavailable::OutsideList)?;
        let total = self.filtered.len();
        let mut ids = self.filtered[neighbor_window(position, total)].to_vec();
        // With no time selection the displayed list is newest first.
        ids.sort_unstable_by(|&a, &b| {
            self.session.packets[a]
                .time
                .total_cmp(&self.session.packets[b].time)
                .then(a.cmp(&b))
        });
        Ok((ids, total))
    }

    fn start_flow_scan(&self, packet: &DetailSnapshot) -> Result<Scan, FlowUnavailable> {
        let (candidates, total) = self.flow_window(packet.index, packet.relative_time)?;
        let raw = packet
            .raw
            .as_ref()
            .map_err(|_| FlowUnavailable::UnsupportedFrame)?;
        let interface = self
            .session
            .packet_interface(packet.index)
            .ok_or(FlowUnavailable::UnsupportedFrame)?;
        let transport = inspect_transport_layers(raw, &packet.layers)
            .ok_or(FlowUnavailable::UnsupportedFrame)?;
        let key = transport.flow_key(packet.section, interface);
        let candidates = nearest_first(&candidates, packet.index);
        Ok(Scan {
            key,
            candidates,
            total,
            examined: 1,
            skipped: 0,
            bytes: 0,
            byte_limit: false,
            evidence: vec![Evidence::observed(packet.index, transport, key)],
        })
    }

    pub(super) fn inspector_flow(&self, ui: &mut Ui, packet: &DetailSnapshot) -> Option<usize> {
        if !matches!(packet.protocol.as_str(), "TCP" | "UDP") {
            return None;
        }
        let disclosure_id = ui.make_persistent_id("same-flow-disclosure");
        let pane_id = ui.make_persistent_id("same-flow-pane");
        if ui
            .data(|data| data.get_temp::<bool>(disclosure_id))
            .is_none()
        {
            ui.data_mut(|data| data.insert_temp(disclosure_id, false));
        }
        if !disclosure(
            ui,
            disclosure_id,
            "同流报文",
            &packet.protocol,
            26.0,
            true,
            true,
        ) {
            ui.data_mut(|data| data.remove_temp::<FlowPane>(pane_id));
            return None;
        }
        let mut pane = ui
            .data_mut(|data| data.remove_temp::<FlowPane>(pane_id))
            .unwrap_or_default();
        let anchor = Some((packet.generation, packet.index));
        let scope = self.packet_list_request.as_ref().map(Scope::from);
        let outside = pane.anchor == anchor && pane.scope != scope;
        let mut clicked = None;
        let mut reset_evidence_scroll = false;
        egui::Frame::new()
            .inner_margin(egui::Margin::symmetric(14, 3))
            .show(ui, |ui| {
                if outside && !matches!(pane.result, Some(Err(FlowUnavailable::Waiting))) {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            egui::RichText::new("报文列表范围已更新")
                                .small()
                                .color(theme::MUTED),
                        );
                        if ui.small_button("重新查看").clicked() {
                            pane.anchor = None;
                            ui.ctx().request_repaint();
                        }
                    });
                    return;
                }
                if pane.anchor != anchor
                    || matches!(pane.result, Some(Err(FlowUnavailable::Waiting)))
                {
                    reset_evidence_scroll = pane.anchor != anchor;
                    pane.anchor = anchor;
                    pane.scope = scope;
                    pane.result = Some(self.start_flow_scan(packet));
                }
                match pane
                    .result
                    .as_mut()
                    .expect("flow attempt for current frame")
                {
                    Ok(scan) => {
                        scan.advance(&self.session);
                        if !scan.done() {
                            request_paced_repaint(ui.ctx(), 16);
                        }
                        clicked = render_scan(
                            ui,
                            scan,
                            packet,
                            &self.session,
                            self.selection.is_some(),
                            reset_evidence_scroll,
                        );
                    }
                    Err(reason) => {
                        ui.add(
                            egui::Label::new(
                                egui::RichText::new(reason.message())
                                    .small()
                                    .color(theme::MUTED),
                            )
                            .wrap(),
                        );
                    }
                }
            });
        ui.data_mut(|data| data.insert_temp(pane_id, pane));
        clicked
    }
}

pub(super) fn clear_state(ui: &mut Ui) {
    let pane_id = ui.make_persistent_id("same-flow-pane");
    ui.data_mut(|data| data.remove_temp::<FlowPane>(pane_id));
}

fn neighbor_window(position: usize, total: usize) -> Range<usize> {
    position.saturating_sub(NEIGHBORS_PER_SIDE)..(position + NEIGHBORS_PER_SIDE + 1).min(total)
}

fn nearest_first(window: &[usize], anchor: usize) -> Vec<usize> {
    let center = window
        .iter()
        .position(|&id| id == anchor)
        .expect("anchor belongs to its window");
    let mut ids = Vec::with_capacity(window.len());
    ids.push(anchor);
    for offset in 1..=NEIGHBORS_PER_SIDE {
        if let Some(before) = center.checked_sub(offset) {
            ids.push(window[before]);
        }
        if let Some(&after) = window.get(center + offset) {
            ids.push(after);
        }
    }
    ids
}

fn render_scan(
    ui: &mut Ui,
    scan: &Scan,
    anchor: &DetailSnapshot,
    session: &Session,
    selection: bool,
    reset_scroll: bool,
) -> Option<usize> {
    let mut chosen = None;
    let message = if scan.done() {
        format!(
            "{} 条同流 / 已查看 {} 条",
            scan.evidence.len(),
            scan.examined
        )
    } else {
        format!(
            "正在核对 {} / {} 条报文",
            scan.examined,
            scan.candidates.len()
        )
    };
    let scope = if selection {
        "选区列表"
    } else {
        "视窗列表"
    };
    ui.horizontal_wrapped(|ui| {
        ui.label(egui::RichText::new(message).small());
        ui.label(
            egui::RichText::new(format!("{scope} · 接口 {}", scan.key.interface))
                .small()
                .color(theme::MUTED),
        );
    });
    let note = if scan.key.protocol == TransportProtocol::Tcp {
        "端口复用可能包含多次 TCP 连接"
    } else {
        "按双向 IP 和端口归组"
    };
    let mut detail = format!(
        "A  {}\nB  {}\n{note}\n{scope}内共 {} 条候选报文",
        scan.key.a, scan.key.b, scan.total
    );
    if scan.candidates.len() < scan.total {
        detail.push_str("，最多查看选中帧前后各 128 条");
    }
    if scan.byte_limit {
        detail.push_str("\n已达到 4 MiB 原始字节读取上限");
    }
    if scan.skipped != 0 {
        detail.push_str(&format!("\n{} 条候选无法核实原始字节", scan.skipped));
    }
    ui.add(egui::Label::new(egui::RichText::new(note).small().color(theme::MUTED)).wrap())
        .on_hover_text(detail);
    if scan.candidates.len() < scan.total || scan.byte_limit || scan.skipped != 0 {
        let message = if scan.byte_limit {
            "已达到 4 MiB 读取上限"
        } else if scan.candidates.len() < scan.total {
            "最多查看选中帧前后各 128 条"
        } else {
            "部分报文的原始字节无法核实"
        };
        ui.add(egui::Label::new(egui::RichText::new(message).small().color(theme::MUTED)).wrap());
    }
    let max_height = (ui.available_height() * 0.22).clamp(22.0, 100.0);
    let mut evidence_scroll = egui::ScrollArea::vertical()
        .id_salt("same-flow-evidence")
        .max_height(max_height)
        .auto_shrink([false, true]);
    if reset_scroll {
        evidence_scroll = evidence_scroll.vertical_scroll_offset(0.0);
    }
    let output = evidence_scroll.show(ui, |ui| {
        for entry in &scan.evidence {
            let label = format!("#{}   {}", entry.id + 1, entry.direction.label());
            ui.horizontal(|ui| {
                let response = ui.selectable_label(entry.id == anchor.index, label);
                if entry.id != anchor.index && response.clicked() {
                    chosen = Some(entry.id);
                }
                if let Some(flags) = entry.tcp_flags {
                    ui.label(
                        egui::RichText::new(tcp_flag_label(flags))
                            .small()
                            .color(theme::MUTED),
                    );
                }
                if let Some(packet) = session.packets.get(entry.id) {
                    response.on_hover_ui(|ui| {
                        let (source, destination) = session.packet_endpoints(entry.id);
                        ui.label(format!(
                            "{source} → {destination} · {:+.6} s",
                            packet.time - anchor.relative_time
                        ));
                    });
                }
            });
        }
    });
    #[cfg(test)]
    ui.ctx().data_mut(|data| {
        data.insert_temp(Id::new("test-same-flow-evidence-scroll-id"), output.id);
    });
    let _ = output.id;
    chosen
}

fn tcp_flag_label(flags: u8) -> String {
    const FLAGS: [&str; 8] = ["FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR"];
    let names = FLAGS
        .into_iter()
        .enumerate()
        .filter_map(|(index, name)| (flags & (1 << index) != 0).then_some(name))
        .collect::<Vec<_>>();
    if names.is_empty() {
        "0x00".into()
    } else {
        names.join(" · ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use protocol_analyzer_core::{Observation, SourceMetadata};

    fn tcp_frame(reverse: bool, flags: u8, sequence: u32, acknowledgment: u32) -> Vec<u8> {
        let mut bytes = vec![0; 54];
        bytes[12..14].copy_from_slice(&0x0800_u16.to_be_bytes());
        bytes[14] = 0x45;
        bytes[16..18].copy_from_slice(&40_u16.to_be_bytes());
        bytes[22] = 64;
        bytes[23] = 6;
        let a = ([192, 0, 2, 10], 50100_u16);
        let b = ([203, 0, 113, 24], 443_u16);
        let (source, destination) = if reverse { (b, a) } else { (a, b) };
        bytes[26..30].copy_from_slice(&source.0);
        bytes[30..34].copy_from_slice(&destination.0);
        bytes[34..36].copy_from_slice(&source.1.to_be_bytes());
        bytes[36..38].copy_from_slice(&destination.1.to_be_bytes());
        bytes[38..42].copy_from_slice(&sequence.to_be_bytes());
        bytes[42..46].copy_from_slice(&acknowledgment.to_be_bytes());
        bytes[46] = 0x50;
        bytes[47] = flags;
        bytes
    }

    fn observation(ticks: u64, section: u32, interface: u32, raw: Vec<u8>) -> Observation {
        Observation {
            timestamp_ticks: Some(ticks),
            ticks_per_second: Some(1000),
            timestamp_offset_seconds: Some(0),
            interface_id: interface,
            section,
            linktype: 1,
            original_len: 54,
            data: raw,
        }
    }

    fn app(ctx: &egui::Context, frames: Vec<Observation>) -> Analyzer {
        let mut session = Session::new_live(SourceMetadata {
            backend: "flow evidence fixture".into(),
            interface: None,
            clock: None,
        })
        .unwrap();
        session.append_live(frames).unwrap();
        let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
        app.load(session, "合成同流报文".to_owned());
        app.follow_live = false;
        app.selection = Some((-1.0, 60.0));
        app.rebuild_filter();
        app
    }

    fn show_frame(app: &mut Analyzer, id: usize) -> &DetailSnapshot {
        app.activate_frame(id);
        app.refresh_detail_snapshot();
        app.detail_snapshot.as_ref().unwrap()
    }

    #[test]
    fn flow_evidence_preserves_two_handshakes_and_excludes_other_interfaces_and_sections() {
        let mut bad = tcp_frame(true, 0x12, 400, 101);
        bad.truncate(47);
        let frames = vec![
            observation(1, 0, 7, tcp_frame(false, 0x02, 100, 0)),
            observation(2, 1, 7, tcp_frame(true, 0x12, 999, 101)),
            observation(3, 0, 9, tcp_frame(true, 0x12, 999, 101)),
            observation(4, 0, 7, tcp_frame(true, 0x12, 500, 101)),
            observation(5, 0, 7, tcp_frame(false, 0x10, 101, 501)),
            observation(6, 0, 7, tcp_frame(false, 0x02, 900, 0)),
            observation(7, 0, 7, tcp_frame(true, 0x12, 600, 901)),
            observation(8, 0, 7, tcp_frame(false, 0x10, 901, 601)),
            observation(9, 0, 7, bad),
        ];
        let ctx = egui::Context::default();
        let mut app = app(&ctx, frames);
        show_frame(&mut app, 0);
        let mut scan = app
            .start_flow_scan(app.detail_snapshot.as_ref().unwrap())
            .unwrap();
        while !scan.done() {
            scan.advance(&app.session);
        }
        let seen: Vec<_> = scan
            .evidence
            .iter()
            .map(|row| (row.id, row.direction, row.tcp_flags))
            .collect();
        use FlowDirection::{Forward, Reverse};
        assert_eq!(
            seen,
            vec![
                (0, Forward, Some(0x02)),
                (3, Reverse, Some(0x12)),
                (4, Forward, Some(0x10)),
                (5, Forward, Some(0x02)),
                (6, Reverse, Some(0x12)),
                (7, Forward, Some(0x10)),
            ]
        );
        assert_eq!(scan.key.interface, 7);
        assert_eq!(scan.key.section, 0);
        assert_eq!(app.session.raw(5).unwrap()[38..42], 900_u32.to_be_bytes());
        assert_eq!(app.session.raw(7).unwrap()[42..46], 601_u32.to_be_bytes());

        show_frame(&mut app, 3);
        let reverse = app
            .start_flow_scan(app.detail_snapshot.as_ref().unwrap())
            .unwrap();
        assert_eq!(reverse.key, scan.key);
        assert_eq!(reverse.evidence[0].direction, Reverse);

        show_frame(&mut app, 8);
        assert!(matches!(
            app.start_flow_scan(app.detail_snapshot.as_ref().unwrap()),
            Err(FlowUnavailable::UnsupportedFrame)
        ));
        app.selection = Some((1.0, 2.0));
        app.rebuild_filter();
        assert!(matches!(
            app.start_flow_scan(app.detail_snapshot.as_ref().unwrap()),
            Err(FlowUnavailable::OutsideList)
        ));
    }

    #[test]
    fn indexed_flow_scan_seeks_by_timestamp_and_arrival_id_and_stays_bounded() {
        let ctx = egui::Context::default();
        let mut app = app(
            &ctx,
            (0..600)
                .map(|i| observation(i / 2, 0, 0, tcp_frame(i % 2 == 1, 0x10, i as u32, 20)))
                .collect(),
        );
        assert!(app.indexed_filter.is_some());
        show_frame(&mut app, 300);
        let mut scan = app
            .start_flow_scan(app.detail_snapshot.as_ref().unwrap())
            .unwrap();
        assert_eq!(scan.total, 600);
        let mut candidates = scan.candidates.clone();
        candidates.sort_unstable();
        assert_eq!(candidates, (172..429).collect::<Vec<_>>());
        assert_eq!(&scan.candidates[..5], &[300, 299, 301, 298, 302]);
        scan.advance(&app.session);
        assert!(scan.examined <= FRAMES_PER_PASS + 1);
        while !scan.done() {
            scan.advance(&app.session);
        }
        assert_eq!(scan.evidence.len(), 257);
        assert_eq!(scan.evidence[0].id, 300);
        assert_eq!(scan.evidence[2].id, 301);
        assert_eq!(scan.evidence[2].direction, FlowDirection::Reverse);
        assert_eq!(scan.bytes, 54 * 256);

        app.apply_packet_filters(
            PacketFilterSet::new(
                FilterMode::All,
                vec![FilterCondition {
                    relation: FilterRelation::Is,
                    predicate: FilterPredicate::Port {
                        direction: source::AddressDirection::Destination,
                        range: 443..=443,
                    },
                }],
            )
            .unwrap(),
        );
        let mut filtered = app
            .start_flow_scan(app.detail_snapshot.as_ref().unwrap())
            .unwrap();
        while !filtered.done() {
            filtered.advance(&app.session);
        }
        assert_eq!(filtered.total, 300);
        assert_eq!(filtered.evidence.len(), 257);
        assert!(filtered
            .evidence
            .iter()
            .all(|row| row.direction == FlowDirection::Forward));
    }

    #[test]
    fn clicking_flow_evidence_keeps_drawer_and_replaces_the_original_frame() {
        let ctx = egui::Context::default();
        let request = tcp_frame(false, 0x02, 100, 0);
        let answer = tcp_frame(true, 0x12, 900, 101);
        let mut app = app(
            &ctx,
            vec![
                observation(1, 0, 0, request),
                observation(2, 0, 0, answer.clone()),
            ],
        );
        show_frame(&mut app, 0);
        app.selected_field = Some((0, 6));
        let render = |app: &mut Analyzer, events| {
            ctx.run(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(360.0, 610.0))),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default()
                        .frame(panel_frame())
                        .show(ctx, |ui| {
                            let id = ui.make_persistent_id("same-flow-disclosure");
                            ui.data_mut(|data| data.insert_temp(id, true));
                            app.inspector(ui);
                        });
                },
            )
        };
        let initial = render(&mut app, Vec::new());
        let pointer = initial
            .shapes
            .iter()
            .find_map(|shape| {
                if let egui::Shape::Text(text) = &shape.shape {
                    if text.galley.text() == "#2   B → A" {
                        return Some(Rect::from_min_size(text.pos, text.galley.size()).center());
                    }
                }
                None
            })
            .expect("reverse packet is a rendered evidence row");
        let button = |pressed| egui::Event::PointerButton {
            pos: pointer,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        render(
            &mut app,
            vec![egui::Event::PointerMoved(pointer), button(true)],
        );
        render(&mut app, vec![button(false)]);
        let next = render(&mut app, Vec::new());
        assert!(app.drawer_open);
        assert_eq!(app.selected, Some(1));
        assert_eq!(app.selected_field, None);
        assert_eq!(
            app.detail_snapshot.as_ref().unwrap().raw.as_ref().unwrap(),
            &answer
        );
        assert!(next.shapes.iter().any(
            |shape| matches!(&shape.shape, egui::Shape::Text(text) if text.galley.text() == "#2")
        ));
    }

    #[test]
    fn closing_inspector_releases_derived_caches_but_preserves_frame_selection() {
        let ctx = egui::Context::default();
        let mut app = app(
            &ctx,
            vec![
                observation(1, 0, 0, tcp_frame(false, 0x02, 100, 0)),
                observation(2, 0, 0, tcp_frame(true, 0x12, 900, 101)),
            ],
        );
        show_frame(&mut app, 0);
        let render = |app: &mut Analyzer| {
            let mut states = None;
            ctx.run(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(360.0, 610.0))),
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default()
                        .frame(panel_frame())
                        .show(ctx, |ui| {
                            let disclosure = ui.make_persistent_id("same-flow-disclosure");
                            let packet = ui.make_persistent_id("packet-inspector-state");
                            let pane = ui.make_persistent_id("same-flow-pane");
                            ui.data_mut(|data| data.insert_temp(disclosure, true));
                            app.inspector(ui);
                            states = Some((
                                ui.data(|data| data.get_temp::<PacketInspector>(packet)),
                                ui.data(|data| data.get_temp::<FlowPane>(pane)),
                            ));
                        });
                },
            );
            states.unwrap()
        };

        app.selected_field = Some((34, 2));
        let (packet_state, flow_state) = render(&mut app);
        assert!(packet_state
            .as_ref()
            .is_some_and(|state| state.index.is_some()));
        assert!(packet_state
            .as_ref()
            .is_some_and(|state| state.span == Some((34, 2))));
        assert!(flow_state.is_some());

        app.drawer_open = false;
        let (packet_state, flow_state) = render(&mut app);
        assert!(packet_state
            .as_ref()
            .is_some_and(|state| state.index.is_none()));
        assert!(packet_state
            .as_ref()
            .is_some_and(|state| state.frame == Some((app.session_generation, 0))));
        assert!(packet_state
            .as_ref()
            .is_some_and(|state| state.span == Some((34, 2))));
        assert!(flow_state.is_none());

        app.drawer_open = true;
        let (packet_state, _) = render(&mut app);
        assert!(packet_state
            .as_ref()
            .is_some_and(|state| state.index.is_some()));
        assert!(packet_state
            .as_ref()
            .is_some_and(|state| state.span == Some((34, 2))));
        assert_eq!(app.selected, Some(0));
    }

    #[test]
    fn changing_anchor_resets_scroll_to_the_new_frame_evidence() {
        let ctx = egui::Context::default();
        let frames = (0..300)
            .map(|i| observation(i as u64 + 1, 0, 0, tcp_frame(false, 0x10, i, 0)))
            .collect();
        let mut app = app(&ctx, frames);
        show_frame(&mut app, 150);
        let render = |app: &mut Analyzer, events| {
            ctx.run(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(360.0, 610.0))),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default()
                        .frame(panel_frame())
                        .show(ctx, |ui| {
                            let id = ui.make_persistent_id("same-flow-disclosure");
                            ui.data_mut(|data| data.insert_temp(id, true));
                            app.inspector(ui);
                        });
                },
            )
        };
        let anchor_row = "#151   A → B";
        let mut output = render(&mut app, Vec::new());
        for _ in 0..20 {
            output = render(&mut app, Vec::new());
        }
        let scroll_id = ctx.data(|data| {
            data.get_temp::<Id>(Id::new("test-same-flow-evidence-scroll-id"))
                .expect("the evidence ScrollArea is mounted")
        });
        let mut scroll = egui::scroll_area::State::default();
        scroll.offset.y = 720.0;
        scroll.store(&ctx, scroll_id);
        output = render(&mut app, Vec::new());
        assert!(
            egui::scroll_area::State::load(&ctx, scroll_id)
                .is_some_and(|state| state.offset.y > 0.0),
            "the old report has a real nonzero persisted scroll offset"
        );
        assert!(
            !output.shapes.iter().any(
                |shape| matches!(&shape.shape, egui::Shape::Text(text) if text.galley.text() == anchor_row)
            ),
            "a nonzero evidence offset hides the selected row in the old report"
        );

        show_frame(&mut app, 280);
        output = render(&mut app, Vec::new());
        for _ in 0..20 {
            output = render(&mut app, Vec::new());
        }
        assert!(
            output.shapes.iter().any(
                |shape| matches!(&shape.shape, egui::Shape::Text(text) if text.galley.text() == "#281   A → B")
            ),
            "the new frame starts at the top of its same-flow evidence"
        );
    }

    #[test]
    fn optional_capture_metadata_does_not_move_protocol_pane_at_compact_or_common_width() {
        use protocol_analyzer_core::{
            pktap::{ProcessAttribution, ProcessIdentity},
            ObservedFrame, PacketDirection,
        };

        let ctx = egui::Context::default();
        let raw = tcp_frame(false, 0x02, 100, 0);
        let identity = ProcessIdentity {
            name: Some("capture-process".into()),
            pid: Some(42),
        };
        let mut session = Session::new_live(SourceMetadata {
            backend: "metadata layout fixture".into(),
            interface: None,
            clock: None,
        })
        .unwrap();
        session
            .append_live_evidenced(vec![
                ObservedFrame {
                    observation: observation(1, 0, 0, raw.clone()),
                    attribution: None,
                    direction: None,
                },
                ObservedFrame {
                    observation: observation(2, 1, 0, raw),
                    attribution: Some(ProcessAttribution {
                        process: Some(identity.clone()),
                        effective_process: Some(identity),
                    }),
                    direction: Some(PacketDirection::Outbound),
                },
            ])
            .unwrap();
        let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
        app.load(session, "metadata layout fixture".into());

        let heading_y = |app: &mut Analyzer, width: f32, id| {
            app.activate_frame(id);
            app.refresh_detail_snapshot();
            let output = ctx.run(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(width, 610.0))),
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default()
                        .frame(panel_frame())
                        .show(ctx, |ui| app.inspector(ui));
                },
            );
            output.shapes.iter().find_map(|shape| match &shape.shape {
                egui::Shape::Text(text) if text.galley.text() == "协议字段" => Some(text.pos.y),
                _ => None,
            })
        };

        for width in [360.0, 780.0] {
            let no_attribution = heading_y(&mut app, width, 0).expect("protocol pane is shown");
            let attributed = heading_y(&mut app, width, 1).expect("protocol pane is shown");
            assert!(
                (no_attribution - attributed).abs() < 0.5,
                "metadata changed protocol-pane y at width {width}: {no_attribution} -> {attributed}"
            );
        }
    }
}
