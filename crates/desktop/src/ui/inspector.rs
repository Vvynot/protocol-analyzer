use super::*;
use crate::theme;
use egui::{Align, Align2, FontId, Id, Response, Ui, WidgetInfo, WidgetType};
use protocol_analyzer_core::{BitField, ProtocolKind, ProtocolLayer};
use std::{cmp::Reverse, collections::BTreeSet, ops::Range, sync::Arc};

#[path = "inspector_analysis.rs"]
mod inspector_analysis;
#[path = "inspector_flow.rs"]
mod inspector_flow;
pub(super) use inspector_analysis::AnalysisMode;

const EDGE: f32 = 14.0;
const FIELD_HEIGHT: f32 = 22.0;
const GROUP_HEIGHT: f32 = 25.0;
const HEX_HEIGHT: f32 = 19.0;
const SPLITTER_HEIGHT: f32 = 9.0;

#[derive(Clone, Default)]
struct PacketInspector {
    frame: Option<(u64, usize)>,
    field: Option<usize>,
    field_focus: Option<(usize, Id)>,
    related: Vec<usize>,
    span: Option<(usize, usize)>,
    byte_selection: Option<ByteSelection>,
    byte_drag: Option<ByteDrag>,
    byte_layout: Option<ByteHitLayout>,
    index: Option<Arc<FieldIndex>>,
    first_byte: usize,
    row_width: usize,
}

impl PacketInspector {
    fn select_bytes(&mut self, selection: ByteSelection, index: &FieldIndex) -> Option<usize> {
        let field = index.field_at(selection.head);
        self.field = field;
        self.related = index.in_span(selection.span());
        self.byte_selection = Some(selection);
        field
    }

    fn select_field(&mut self, field: Option<usize>) {
        self.field = field;
        self.related.clear();
        self.byte_selection = None;
        self.byte_drag = None;
    }
}

#[derive(Clone, Copy)]
struct ByteSelection {
    anchor: usize,
    head: usize,
}

impl ByteSelection {
    fn span(self) -> (usize, usize) {
        (
            self.anchor.min(self.head),
            self.anchor.abs_diff(self.head) + 1,
        )
    }
}

#[derive(Clone, Copy)]
struct ByteDrag {
    lane: ByteLane,
    manual: bool,
}

struct ByteInput {
    selection: ByteSelection,
    whole_field: bool,
    follow: Option<usize>,
}

struct FieldSegment {
    bytes: Range<usize>,
    owner: usize,
}

struct FieldIndex {
    extra: Vec<source::Field>,
    gaps: Vec<source::Field>,
    segments: Vec<FieldSegment>,
    group_fields: Vec<Vec<usize>>,
}

impl FieldIndex {
    fn new(fields: &[source::Field], layers: &[ProtocolLayer], raw: &[u8]) -> Self {
        let raw_len = raw.len();
        let mut owners = vec![None; fields.len()];
        let mut depths = Vec::with_capacity(layers.len());
        for (index, layer) in layers.iter().enumerate() {
            let depth = layer
                .parent
                .filter(|&parent| parent < index)
                .map_or(1, |parent| depths[parent] + 1);
            depths.push(depth);
            for &field in &layer.field_indices {
                if let Some(owner) = owners.get_mut(field) {
                    if owner.is_none_or(|previous| depth > depths[previous]) {
                        *owner = Some(index);
                    }
                }
            }
        }
        let (udp_group, extra) = protocol_analyzer_core::inspect_udp_fields(raw, layers).unzip();
        let extra = extra.unwrap_or_default();
        owners.resize(fields.len() + extra.len(), udp_group);
        let mut group_fields = vec![Vec::new(); layers.len() + 2];
        let mut events = Vec::new();
        for (field_index, field) in fields.iter().chain(&extra).enumerate() {
            let owner = owners[field_index];
            group_fields[owner.unwrap_or(layers.len())].push(field_index);
            if let Some((start, len)) = capture_span(Some((field.offset, field.len)), raw_len) {
                // A byte hit has no bit coordinate. Equal spans in the same layer
                // resolve to the first row, while direct row clicks keep their identity.
                let rank = (
                    Reverse(owner.map_or(0, |layer| depths[layer])),
                    field.len,
                    field_index,
                );
                events.push((start, true, rank));
                events.push((start + len, false, rank));
            }
        }
        events.sort_unstable();
        let mut active = BTreeSet::new();
        let mut gaps = Vec::new();
        let mut segments: Vec<FieldSegment> = Vec::new();
        let mut start = 0;
        let mut intervals = events.into_iter().peekable();
        loop {
            let end = intervals
                .peek()
                .map_or(raw_len, |(position, _, _)| *position);
            if end > start {
                let owner = active
                    .first()
                    .map(|&(_, _, field)| field)
                    .unwrap_or_else(|| {
                        let index = owners.len() + gaps.len();
                        gaps.push(source::Field {
                            name: "未解析字节".into(),
                            value: "—".into(),
                            offset: start,
                            len: end - start,
                        });
                        group_fields[layers.len() + 1].push(index);
                        index
                    });
                if let Some(previous) = segments
                    .last_mut()
                    .filter(|previous| previous.owner == owner)
                {
                    previous.bytes.end = end;
                } else {
                    segments.push(FieldSegment {
                        bytes: start..end,
                        owner,
                    });
                }
            }
            if end == raw_len {
                break;
            }
            while let Some((_, entering, rank)) = intervals.next_if(|event| event.0 == end) {
                if entering {
                    active.insert(rank);
                } else {
                    active.remove(&rank);
                }
            }
            start = end;
        }
        Self {
            extra,
            gaps,
            segments,
            group_fields,
        }
    }

    fn field_at(&self, byte: usize) -> Option<usize> {
        let index = self
            .segments
            .partition_point(|segment| segment.bytes.end <= byte);
        self.segments.get(index).map(|segment| segment.owner)
    }

    fn in_span(&self, (start, len): (usize, usize)) -> Vec<usize> {
        let index = self
            .segments
            .partition_point(|segment| segment.bytes.end <= start);
        let mut fields: Vec<_> = self.segments[index..]
            .iter()
            .take_while(|segment| segment.bytes.start < start + len)
            .map(|segment| segment.owner)
            .collect();
        fields.sort_unstable();
        fields.dedup();
        fields
    }
}

pub(super) fn panel_frame() -> egui::Frame {
    egui::Frame::new().fill(theme::PAPER)
}

impl Analyzer {
    pub(super) fn inspector(&mut self, ui: &mut Ui) {
        let cache_released_id = ui.make_persistent_id("inspector-cache-released");
        if !self.drawer_open {
            if !ui.data(|data| data.get_temp::<bool>(cache_released_id).unwrap_or(false)) {
                let state_id = ui.make_persistent_id("packet-inspector-state");
                let has_frame_cache = ui.data(|data| {
                    data.get_temp::<PacketInspector>(state_id)
                        .is_some_and(|state| state.index.is_some())
                });
                if has_frame_cache {
                    let mut state = ui
                        .data_mut(|data| data.remove_temp::<PacketInspector>(state_id))
                        .expect("the frame cache was just observed");
                    state.index = None;
                    state.byte_layout = None;
                    state.byte_drag = None;
                    ui.data_mut(|data| data.insert_temp(state_id, state));
                }
                inspector_flow::clear_state(ui);
                ui.data_mut(|data| data.insert_temp(cache_released_id, true));
            }
            return;
        }
        ui.data_mut(|data| data.remove_temp::<bool>(cache_released_id));
        ui.painter().rect_filled(ui.max_rect(), 0, theme::PAPER);
        ui.spacing_mut().item_spacing.y = 0.0;
        let has_events = self.journey.as_ref().is_some_and(|j| !j.events.is_empty());
        let has_report = self.observed_report().is_some();
        if (self.inspector_tab == InspectorTab::Journey && !has_events)
            || (self.inspector_tab == InspectorTab::Retis && !has_report)
        {
            self.inspector_tab = InspectorTab::Packet;
        }
        if self.show_analysis_inspector(ui) {
            return;
        }
        if self.inspector_tab == InspectorTab::Packet {
            if self.analysis_return(ui) {
                return;
            }
            packet_summary(ui, self.detail_snapshot.as_ref());
        } else {
            let (title, summary) = match self.inspector_tab {
                InspectorTab::Journey => ("应用事件", "本机进程记录 · 系统时钟"),
                InspectorTab::Retis => ("内核报告", "Retis 观测记录"),
                InspectorTab::Packet => unreachable!(),
            };
            summary_header(ui, title, summary, None);
        }
        if has_events || has_report {
            inspector_tabs(ui, &mut self.inspector_tab, has_events, has_report);
        }
        if self.inspector_tab != InspectorTab::Packet {
            egui::Frame::new()
                .inner_margin(egui::Margin::symmetric(14, 10))
                .show(ui, |ui| {
                    ui.spacing_mut().item_spacing = Vec2::new(8.0, 5.0);
                    self.inspector_evidence(ui);
                });
            return;
        }
        let Some(packet) = &self.detail_snapshot else {
            ui.add_space(12.0);
            pane_message(ui, "从工作台的报文列表选择一条记录。", false);
            return;
        };
        packet_metadata(ui, packet, self.packet_from_analysis);
        let related = self.inspector_flow(ui, packet);
        self.packet_inspector_panes(ui);
        if let Some(id) = related {
            self.open_inspector_frame(id, self.packet_from_analysis);
            self.refresh_detail_snapshot();
            ui.ctx().request_repaint();
        }
    }

    fn inspector_evidence(&self, ui: &mut Ui) {
        if self.inspector_tab == InspectorTab::Journey {
            if let Some(journey) = &self.journey {
                ui.label("本机进程记录 · 系统时钟");
                if let Some(i) = self.selected_journey_event {
                    if let Some(event) = journey.events.get(i) {
                        ui.label(format!("事件：{}", event.source));
                        ui.label(format!("进程 PID：{}", event.pid));
                        ui.label(format!("Unix 时间：{} ns", event.unix_ns));
                    }
                } else {
                    ui.label("点击应用事件时间轴上的节点查看详情。");
                }
            } else {
                ui.label("尚无应用事件。可运行本机演示或打开事件文件。");
            }
            return;
        }
        if self.inspector_tab == InspectorTab::Retis {
            if let Some(report) = &self.retis {
                ui.label(format!("来源标记：{}（由报告提供）", report.mode));
                ui.label(format!(
                    "捕获丢失：{} · 内核丢失：{}",
                    report
                        .capture_reported_lost
                        .map_or("未知".into(), |x| x.to_string()),
                    report
                        .kernel_reported_lost
                        .map_or("未知".into(), |x| x.to_string())
                ));
                ui.label("以下为报告内记录；未与报文或应用时钟关联。");
                egui::ScrollArea::vertical().show(ui, |ui| {
                    for (i, case) in report.cases.iter().enumerate() {
                        ui.collapsing(format!("案例 {} · {}", i + 1, case.link), |ui| {
                            ui.label(format!("发送案例：{:?}", case.send_cases));
                            ui.label(format!("基线：{}", case.baseline));
                            ui.label(format!("诊断：{}", case.diagnosis));
                            for event in &case.events {
                                ui.separator();
                                ui.label(format!(
                                    "行 {} · {} · {}",
                                    event.source_line, event.probe, event.decode
                                ));
                                ui.label(format!(
                                    "内核时间：{} ns",
                                    event
                                        .kernel_timestamp_ns
                                        .map_or("未知".into(), |x| x.to_string())
                                ));
                                if let Some(reason) = &event.reason {
                                    ui.label(format!(
                                        "原因：{} {}",
                                        event.reason_subsystem.as_deref().unwrap_or(""),
                                        reason
                                    ));
                                }
                            }
                        });
                    }
                });
            } else {
                ui.label("尚未打开报告。");
            }
            return;
        }
    }

    fn packet_inspector_panes(&mut self, ui: &mut Ui) {
        let Some(packet) = &self.detail_snapshot else {
            return;
        };
        let state_id = ui.make_persistent_id("packet-inspector-state");
        let mut state = ui
            .data(|d| d.get_temp::<PacketInspector>(state_id))
            .unwrap_or_default();
        let frame = Some((packet.generation, packet.index));
        let changed_frame = frame != state.frame;
        if changed_frame {
            state = PacketInspector {
                frame,
                ..Default::default()
            };
        }
        let (_, rect) = ui.allocate_space(ui.available_size_before_wrap());
        let total = (rect.height() - SPLITTER_HEIGHT).max(0.0);
        let split_id = ui.make_persistent_id("detail-pane-split");
        let ratio = ui.data(|d| d.get_temp::<f32>(split_id)).unwrap_or(0.64);
        let min_tree = (total * 0.48).min(90.0);
        let min_bytes = (total * 0.48).min(115.0);
        let tree_height = (total * ratio).clamp(min_tree, (total - min_bytes).max(min_tree));
        let cutter = Rect::from_min_size(
            Pos2::new(rect.left(), rect.top() + tree_height),
            Vec2::new(rect.width(), SPLITTER_HEIGHT),
        );
        let grip = ui.interact(cutter, split_id, Sense::drag());
        let held = grip.hovered() || grip.dragged();
        if let Some(pointer) = grip.interact_pointer_pos().filter(|_| grip.dragged()) {
            if total > 0.0 {
                let adjusted = (pointer.y - rect.top() - SPLITTER_HEIGHT / 2.0) / total;
                ui.data_mut(|d| d.insert_temp(split_id, adjusted.clamp(0.10, 0.90)));
                ui.ctx().request_repaint();
            }
        }
        if held {
            ui.ctx().set_cursor_icon(egui::CursorIcon::ResizeVertical);
        }
        let p = ui.painter_at(cutter);
        p.hline(
            cutter.x_range(),
            cutter.center().y,
            Stroke::new(1.0_f32, theme::HAIRLINE),
        );
        p.rect_filled(
            Rect::from_center_size(cutter.center(), Vec2::new(26.0, 3.0)),
            1.5,
            if held { theme::ACCENT } else { theme::HAIRLINE },
        );

        let tree_rect = Rect::from_min_max(rect.min, Pos2::new(rect.right(), cutter.top()));
        let byte_rect = Rect::from_min_max(Pos2::new(rect.left(), cutter.bottom()), rect.max);
        let mut tree = clipped_child(ui, "protocol-tree", tree_rect);
        let mut bytes = clipped_child(ui, "raw-bytes", byte_rect);
        inspect_packet(
            &mut tree,
            &mut bytes,
            &packet.fields,
            &packet.layers,
            &packet.raw,
            changed_frame,
            &mut state,
            &mut self.selected_field,
        );
        ui.data_mut(|d| d.insert_temp(state_id, state));
    }
}

#[allow(clippy::too_many_arguments)]
fn inspect_packet(
    tree: &mut Ui,
    bytes: &mut Ui,
    fields: &Result<Vec<source::Field>, String>,
    layers: &[ProtocolLayer],
    raw: &Result<Vec<u8>, String>,
    frame_changed: bool,
    state: &mut PacketInspector,
    selected_span: &mut Option<(usize, usize)>,
) {
    let decoded = fields.as_deref().unwrap_or_default();
    let captured = raw.as_deref().unwrap_or_default();
    let raw_len = captured.len();
    let index = Arc::clone(
        state
            .index
            .get_or_insert_with(|| Arc::new(FieldIndex::new(decoded, layers, captured))),
    );
    let external_selection = *selected_span != state.span;
    if external_selection {
        let field = selected_span.and_then(|span| {
            decoded
                .iter()
                .position(|field| (field.offset, field.len) == span)
        });
        state.select_field(field);
    }

    let input_id = bytes.make_persistent_id("select-raw-bytes");
    // egui resolves input against the previous frame's widget geometry.
    // Reading it here lets both panes reflect the same input before painting.
    let (reveal, follow_byte) = if let Some(input) = byte_input(bytes, input_id, raw_len, state) {
        let reveal = state.select_bytes(input.selection, &index);
        *selected_span = if input.whole_field {
            reveal.and_then(|field| {
                let row = indexed_field(decoded, &index, field);
                capture_span(Some((row.offset, row.len)), raw_len)
            })
        } else {
            Some(input.selection.span())
        };
        (reveal, input.follow.map(ByteScroll::Reveal))
    } else {
        (external_selection.then_some(state.field).flatten(), None)
    };
    let picked = field_tree(
        tree,
        fields,
        layers,
        captured,
        &index,
        state,
        reveal,
        frame_changed,
    );
    let mut target_byte = follow_byte;
    if let Some(field) = picked {
        let row = indexed_field(decoded, &index, field);
        *selected_span = Some((row.offset, row.len));
        state.select_field(Some(field));
        tree.ctx().request_repaint();
        target_byte =
            capture_span(*selected_span, raw_len).map(|(start, _)| ByteScroll::StartAt(start));
    } else if external_selection {
        target_byte = target_byte.or_else(|| {
            capture_span(*selected_span, raw_len).map(|(start, _)| ByteScroll::StartAt(start))
        });
    }
    raw_bytes(
        bytes,
        raw,
        *selected_span,
        frame_changed,
        target_byte,
        input_id,
        state,
    );
    state.span = *selected_span;
}

fn clipped_child(ui: &mut Ui, id: &'static str, rect: Rect) -> Ui {
    let mut child = ui.new_child(egui::UiBuilder::new().id_salt(id).max_rect(rect));
    child.set_clip_rect(ui.clip_rect().intersect(rect));
    child
}

fn strip(ui: &mut Ui, height: f32) -> (Rect, egui::Painter) {
    let (_, rect) = ui.allocate_space(Vec2::new(ui.available_width(), height));
    (rect, ui.painter_at(rect))
}

fn lane(rect: Rect, left: f32, right: f32) -> Rect {
    Rect::from_min_max(Pos2::new(left, rect.top()), Pos2::new(right, rect.bottom()))
}

fn line_bottom(p: &egui::Painter, rect: Rect) {
    p.hline(
        rect.x_range(),
        rect.bottom() - 0.5,
        Stroke::new(1.0_f32, theme::HAIRLINE),
    );
}

fn label(p: &egui::Painter, rect: Rect, value: &str, size: f32, color: Color32) {
    theme::line(
        p,
        rect,
        value,
        FontId::proportional(size),
        color,
        Align::Min,
    );
}

fn figure(p: &egui::Painter, rect: Rect, value: &str, size: f32, color: Color32, align: Align) {
    theme::line(p, rect, value, theme::numeric(size), color, align);
}

fn packet_summary(ui: &mut Ui, packet: Option<&DetailSnapshot>) {
    let Some(packet) = packet else {
        summary_header(ui, "报文详情", "尚未选择报文", None);
        return;
    };
    let title = format!("#{}", packet.index + 1);
    let captured = packet.raw.as_ref().ok().map(Vec::len);
    let bytes = match captured {
        Some(n) if n == packet.original_len as usize => format!("{n}"),
        Some(n) => format!("{n} / {}", packet.original_len),
        None => "—".into(),
    };
    summary_header(
        ui,
        &packet.protocol,
        "",
        Some((
            &title,
            &bytes,
            protocol_color(&packet.protocol),
            captured.is_some_and(|n| n < packet.original_len as usize),
        )),
    );
    summary_endpoints(ui, &packet.source, &packet.destination);
}

/// Frame identity and byte counts stay separate from the wrapping endpoints.
fn summary_header(
    ui: &mut Ui,
    title: &str,
    subtitle: &str,
    packet: Option<(&str, &str, Color32, bool)>,
) {
    let (rect, p) = strip(ui, if packet.is_some() { 60.0 } else { 70.0 });
    p.rect_filled(rect, 0, theme::PANEL);
    let left = rect.left() + EDGE;
    let right = rect.right() - EDGE;
    let text_left = left + 44.0;
    let tint = packet.map_or(theme::ACCENT, |(_, _, color, _)| color);
    summary_icon(&p, Pos2::new(left, rect.top() + 11.0), tint);

    let top = Rect::from_min_max(
        Pos2::new(text_left, rect.top() + 8.0),
        Pos2::new(right, rect.top() + 40.0),
    );
    let bottom = Rect::from_min_max(
        Pos2::new(text_left, rect.top() + 41.0),
        Pos2::new(right, rect.bottom() - 1.0),
    );
    if let Some((frame, bytes, tint, truncated)) = packet {
        let compact = rect.width() < 320.0;
        let frame_size = if compact { 24.0 } else { 27.0 };
        let count_size = if compact { 19.0 } else { 22.0 };
        let frame_width = p
            .layout_no_wrap(frame.to_string(), theme::numeric(frame_size), theme::INK)
            .size()
            .x
            .ceil();
        let count_width = p
            .layout_no_wrap(bytes.to_string(), theme::numeric(count_size), theme::INK)
            .size()
            .x
            .ceil();
        let count_left = right - count_width - 4.0;
        let protocol_left = text_left + frame_width + 9.0;
        let protocol_font = theme::SECTION_TITLE_SIZE;
        let protocol_width = p
            .layout_no_wrap(title.to_owned(), FontId::proportional(protocol_font), tint)
            .size()
            .x
            .ceil();
        let badge_width = (protocol_width + 14.0).min((count_left - protocol_left - 8.0).max(0.0));
        let protocol_right = if badge_width >= 22.0 {
            let badge = Rect::from_center_size(
                Pos2::new(protocol_left + badge_width / 2.0, top.center().y),
                Vec2::new(badge_width, 25.0),
            );
            p.rect_filled(badge, 6.0, theme::CANVAS);
            theme::line(
                &p,
                badge.shrink2(Vec2::new(5.0, 1.0)),
                title,
                FontId::proportional(protocol_font),
                tint,
                Align::Center,
            );
            badge.right()
        } else {
            protocol_left
        };
        let frame_target = lane(top, text_left, protocol_right - 8.0);
        figure(&p, frame_target, frame, frame_size, theme::INK, Align::Min);
        figure(
            &p,
            lane(top, count_left, right),
            bytes,
            count_size,
            theme::INK,
            Align::Max,
        );
        let units = lane(bottom, right - 116.0, right);
        theme::line(
            &p,
            units,
            if truncated {
                "捕获 / 原始字节"
            } else {
                "字节"
            },
            FontId::proportional(theme::CAPTION_TEXT_SIZE),
            theme::MUTED,
            Align::Max,
        );
        let summary = ui.interact(
            rect,
            ui.make_persistent_id("packet-summary"),
            Sense::hover(),
        );
        let visible_summary = if truncated {
            format!("{title} · {frame} · 捕获 / 原始 {bytes} 字节（截断）")
        } else {
            format!("{title} · {frame} · {bytes} 字节")
        };
        summary.widget_info(|| WidgetInfo::labeled(WidgetType::Label, true, &visible_summary));
        summary.on_hover_text(visible_summary);
    } else {
        label(&p, top, title, 22.0, theme::INK);
        label(&p, bottom, subtitle, 12.0, theme::MUTED);
        line_bottom(&p, rect);
    }
}

fn summary_icon(p: &egui::Painter, origin: Pos2, tint: Color32) {
    let icon = Rect::from_min_size(origin, Vec2::splat(38.0));
    p.rect_filled(icon, 8.0, theme::CANVAS);
    p.rect_stroke(
        icon,
        8.0,
        Stroke::new(1.0_f32, theme::HAIRLINE),
        egui::StrokeKind::Inside,
    );
    let stroke = Stroke::new(1.1_f32, tint);
    let front = Rect::from_center_size(icon.center() + Vec2::new(1.5, -1.5), Vec2::new(15.0, 12.0));
    p.rect_stroke(front, 2.5, stroke, egui::StrokeKind::Inside);
    p.line(
        vec![
            front.left_center() + Vec2::new(-3.0, -1.0),
            front.left_bottom() + Vec2::new(-3.0, 2.0),
            front.right_bottom() + Vec2::new(-4.0, 2.0),
        ],
        stroke,
    );
    p.hline(
        (front.left() + 4.0)..=(front.right() - 4.0),
        front.center().y,
        stroke,
    );
}

fn summary_endpoints(ui: &mut Ui, source: &str, destination: &str) {
    egui::Frame::new()
        .fill(theme::PANEL)
        .inner_margin(egui::Margin::symmetric(18, 6))
        .show(ui, |ui| {
            let width = ui.available_width();
            ui.set_min_width(width);
            for (direction, value) in [("源", source), ("目的", destination)] {
                ui.horizontal(|ui| {
                    ui.add_sized(
                        Vec2::new(34.0, theme::CAPTION_TEXT_SIZE + 4.0),
                        egui::Label::new(
                            egui::RichText::new(direction)
                                .size(theme::CAPTION_TEXT_SIZE)
                                .color(theme::MUTED),
                        ),
                    );
                    let response = ui.add(
                        egui::Label::new(
                            egui::RichText::new(value)
                                .font(FontId::monospace(theme::CONTROL_TEXT_SIZE))
                                .color(theme::INK),
                        )
                        .wrap()
                        .selectable(true),
                    );
                    response.context_menu(|ui| {
                        for (label, value) in
                            [("复制源地址", source), ("复制目的地址", destination)]
                        {
                            if ui.button(label).clicked() {
                                ui.ctx().copy_text(value.to_owned());
                                ui.close_menu();
                            }
                        }
                    });
                });
            }
        });
    let (rect, p) = strip(ui, 1.0);
    line_bottom(&p, rect);
}

fn inspector_tabs(ui: &mut Ui, tab: &mut InspectorTab, has_events: bool, has_report: bool) {
    let (rect, p) = strip(ui, 31.0);
    line_bottom(&p, rect);
    let mut left = rect.left() + EDGE;
    for (next, title, width) in [
        (InspectorTab::Packet, "报文", 49.0),
        (InspectorTab::Journey, "应用事件", 70.0),
        (InspectorTab::Retis, "内核报告", 75.0),
    ] {
        if next == InspectorTab::Journey && !has_events
            || next == InspectorTab::Retis && !has_report
        {
            continue;
        }
        let r = lane(rect, left, left + width);
        left += width + 3.0;
        let response = ui.interact(r, ui.make_persistent_id(title), Sense::click());
        let selected = *tab == next;
        response.widget_info(|| {
            WidgetInfo::selected(WidgetType::SelectableLabel, true, selected, title)
        });
        if response.hovered() || response.has_focus() {
            p.rect_filled(r.shrink2(Vec2::new(1.0, 4.0)), 4.0, theme::ROLL_OVER);
        }
        if response.has_focus() {
            theme::focus(&p, r.shrink2(Vec2::new(1.0, 4.0)));
        }
        if selected {
            p.hline(
                r.shrink(5.0).x_range(),
                rect.bottom() - 1.0,
                Stroke::new(1.5_f32, theme::ACCENT),
            );
        }
        theme::line(
            &p,
            r,
            title,
            FontId::proportional(12.0),
            if selected {
                theme::ACCENT
            } else {
                theme::MUTED
            },
            Align::Center,
        );
        if response.clicked() {
            *tab = next;
        }
    }
}

fn chevron(p: &egui::Painter, center: Pos2, open: bool) {
    let s = Stroke::new(1.2_f32, theme::MUTED);
    let points = if open {
        [
            Vec2::new(-3.2, -1.6),
            Vec2::new(0.0, 1.7),
            Vec2::new(3.2, -1.6),
        ]
    } else {
        [
            Vec2::new(-1.6, -3.2),
            Vec2::new(1.7, 0.0),
            Vec2::new(-1.6, 3.2),
        ]
    };
    p.line_segment([center + points[0], center + points[1]], s);
    p.line_segment([center + points[1], center + points[2]], s);
}

fn disclosure(
    ui: &mut Ui,
    id: Id,
    title: &str,
    note: &str,
    height: f32,
    divider: bool,
    default_open: bool,
) -> bool {
    let (rect, p) = strip(ui, height);
    let response = ui.interact(rect, id, Sense::click());
    let mut open = ui.data(|d| d.get_temp::<bool>(id)).unwrap_or(default_open);
    if response.hovered() || response.has_focus() {
        p.rect_filled(rect, 0, theme::ROLL_OVER);
    }
    if response.has_focus() {
        theme::focus(&p, rect.shrink2(Vec2::new(3.0, 2.0)));
    }
    if response.clicked() {
        open = !open;
        ui.data_mut(|d| d.insert_temp(id, open));
    }
    response.widget_info(|| WidgetInfo::selected(WidgetType::CollapsingHeader, true, open, title));
    chevron(
        &p,
        Pos2::new(rect.left() + EDGE + 4.0, rect.center().y),
        open,
    );
    let right = rect.right() - EDGE;
    let note_width = if note.is_empty() { 0.0 } else { 85.0 };
    label(
        &p,
        lane(rect, rect.left() + EDGE + 15.0, right - note_width),
        title,
        theme::CAPTION_TEXT_SIZE,
        theme::INK,
    );
    theme::line(
        &p,
        lane(rect, right - note_width, right),
        note,
        FontId::proportional(theme::CAPTION_TEXT_SIZE),
        theme::MUTED,
        Align::Max,
    );
    if divider {
        line_bottom(&p, rect);
    }
    open
}

fn packet_metadata(ui: &mut Ui, packet: &DetailSnapshot, analysis_route: bool) {
    // Keep the route's same-flow evidence reachable in the native detail pane.
    // Capture metadata remains one click away and keeps its own disclosure state.
    let compact_analysis = analysis_route && ui.available_height() < 550.0;
    let id = ui.make_persistent_id(if compact_analysis {
        "capture-metadata-analysis-compact"
    } else {
        "capture-metadata"
    });
    let linktype = packet.linktype.map_or_else(
        || "链路类型未知".into(),
        |n| match n {
            1 => "以太网".into(),
            0 | 108 => "回环接口".into(),
            101 => "原始 IP".into(),
            _ => format!("链路类型 {n}"),
        },
    );
    if (ui.available_height() < 425.0 || compact_analysis)
        && ui.data(|data| data.get_temp::<bool>(id)).is_none()
    {
        ui.data_mut(|data| data.insert_temp(id, false));
    }
    if !disclosure(ui, id, "捕获信息", &linktype, 29.0, true, true) {
        return;
    }
    // Keep the metadata viewport the same size for every frame. Optional
    // attribution/direction fields used to make this section grow and shrink,
    // moving the protocol and byte panes while stepping through a capture.
    let available_height = ui.available_height().max(0.0);
    let target_height = (available_height * 0.16)
        .clamp(84.0, 128.0)
        .min(available_height);
    let visible_rows =
        ((target_height - CAPTURE_METADATA_TOP_PAD) / CAPTURE_METADATA_ROW_HEIGHT).floor();
    let row_aligned_height = CAPTURE_METADATA_TOP_PAD + visible_rows * CAPTURE_METADATA_ROW_HEIGHT;
    // egui expands vertical scroll clipping by this margin so antialiased
    // glyph edges are not cut. Inset the viewport by the same amount so that
    // this paint margin does not reveal part of the next metadata row.
    let max_height = (row_aligned_height - ui.visuals().clip_rect_margin)
        .max(0.0)
        .min(available_height);
    egui::ScrollArea::vertical()
        .id_salt("capture-metadata-scroll")
        .max_height(max_height)
        .auto_shrink([false, false])
        .show(ui, |ui| {
            ui.add_space(CAPTURE_METADATA_TOP_PAD);
            let capture_clock = crate::capture_clock::format_local(packet.timestamp_ns, 9, true);
            metadata_row(ui, "捕获时间", capture_clock.as_deref().unwrap_or("未知"));
            metadata_row(
                ui,
                "段内时间",
                &if packet.relative_time.is_finite() {
                    format!("{:.6} 秒", packet.relative_time)
                } else {
                    "未知".into()
                },
            );
            metadata_row(
                ui,
                "采集段",
                &if packet.section == 0 {
                    "默认段".into()
                } else {
                    packet.section.to_string()
                },
            );
            let direction = match packet.direction {
                Some(protocol_analyzer_core::PacketDirection::Inbound) => "入站",
                Some(protocol_analyzer_core::PacketDirection::Outbound) => "出站",
                None => "未知",
            };
            metadata_row(ui, "接口方向", direction);
            let attr = packet.attribution.as_ref();
            let process = attr.and_then(|a| a.process.as_ref());
            let effective = attr.and_then(|a| a.effective_process.as_ref());
            if let Some(identity) = process {
                metadata_row(
                    ui,
                    "进程",
                    &format!(
                        "{} · PID {}",
                        identity.name.as_deref().unwrap_or("未知"),
                        identity.pid.map_or("未知".into(), |p| p.to_string())
                    ),
                );
            } else {
                metadata_row(ui, "进程", "未知");
            }
            if let Some(identity) = effective {
                metadata_row(
                    ui,
                    "有效进程",
                    &format!(
                        "{} · PID {}",
                        identity.name.as_deref().unwrap_or("未知"),
                        identity.pid.map_or("未知".into(), |p| p.to_string())
                    ),
                );
            } else {
                metadata_row(ui, "有效进程", "未知");
            }
            let truncated = packet
                .raw
                .as_ref()
                .is_ok_and(|bytes| bytes.len() < packet.original_len as usize);
            metadata_row(ui, "捕获范围", if truncated { "截断" } else { "完整" });
            ui.add_space(5.0);
        });
    // ScrollArea expands its paint clip by `clip_rect_margin`. Keep the
    // following divider below that expanded row boundary: otherwise the
    // divider is painted over the final row's glyphs at the viewport edge.
    ui.add_space(ui.visuals().clip_rect_margin);
    let (rect, p) = strip(ui, 1.0);
    line_bottom(&p, rect);
}

fn metadata_row(ui: &mut Ui, key: &str, value: &str) {
    let (rect, p) = strip(ui, CAPTURE_METADATA_ROW_HEIGHT);
    let left = rect.left() + EDGE + 15.0;
    let key_rect = lane(rect, left, left + 64.0);
    let value_rect = lane(rect, left + 72.0, rect.right() - EDGE);
    label(&p, key_rect, key, theme::CAPTION_TEXT_SIZE, theme::MUTED);
    label(&p, value_rect, value, theme::CAPTION_TEXT_SIZE, theme::INK);
    let response = ui.interact(rect, ui.next_auto_id(), Sense::hover());
    response
        .widget_info(|| WidgetInfo::labeled(WidgetType::Label, true, format!("{key}：{value}")));
    response.on_hover_ui(|ui| {
        ui.set_max_width((rect.width() - 20.0).clamp(70.0, 310.0));
        ui.add(egui::Label::new(value).wrap());
    });
}

const CAPTURE_METADATA_TOP_PAD: f32 = 4.0;
const CAPTURE_METADATA_ROW_HEIGHT: f32 = 19.0;

/// Columns stay fixed for the whole tree so opening a layer never moves a value.
#[derive(Clone, Copy)]
struct FieldColumns {
    field: f32,
    value: f32,
    offset: f32,
    length: f32,
    right: f32,
}

impl FieldColumns {
    fn new(rect: Rect) -> Self {
        let field = rect.left() + EDGE + 15.0;
        let right = rect.right() - EDGE;
        let narrow = rect.width() < 420.0;
        let length = right - if narrow { 31.0 } else { 38.0 };
        let offset = length - if narrow { 42.0 } else { 52.0 };
        let text_width = offset - field;
        let value_width = if narrow {
            // Preserve a complete six-byte MAC or IPv4 value in the usual narrow window.
            (text_width * 0.5)
                .max(120.0)
                .min((text_width - 72.0).max(0.0))
        } else {
            text_width * 0.5
        };
        let value = offset - value_width;
        Self {
            field,
            value,
            offset,
            length,
            right,
        }
    }

    fn heading(self, p: &egui::Painter, rect: Rect) {
        label(
            p,
            lane(rect, self.field, self.value - 5.0),
            "字段",
            11.0,
            theme::MUTED,
        );
        label(
            p,
            lane(rect, self.value, self.offset - 5.0),
            "值",
            11.0,
            theme::MUTED,
        );
        for (left, right, name) in [
            (self.offset, self.length - 5.0, "偏移"),
            (self.length, self.right, "长度"),
        ] {
            theme::line(
                p,
                lane(rect, left, right),
                name,
                FontId::proportional(11.0),
                theme::MUTED,
                Align::Max,
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn paint(
        self,
        ui: &mut Ui,
        field: &source::Field,
        index: usize,
        layer: &str,
        selected: bool,
        related: bool,
        tree_has_focus: bool,
    ) -> Response {
        let (rect, p) = strip(ui, FIELD_HEIGHT);
        let row = rect.shrink2(Vec2::new(6.0, 0.5));
        let response = ui.interact(row, ui.make_persistent_id(("field", index)), Sense::click());
        response.widget_info(|| {
            WidgetInfo::selected(
                WidgetType::SelectableLabel,
                true,
                selected,
                format!(
                    "{}: {}，偏移 {}，长度 {}",
                    field.name, field.value, field.offset, field.len
                ),
            )
        });
        let color = if selected || related {
            theme::ACCENT
        } else {
            theme::INK
        };
        if selected || related || response.hovered() || response.has_focus() {
            p.rect_filled(
                row,
                3.0,
                if selected {
                    theme::SELECTION
                } else if related {
                    theme::BYTE_SELECTION
                } else {
                    theme::ROLL_OVER
                },
            );
        }
        if selected {
            let marker = Rect::from_min_size(
                Pos2::new(rect.left() + EDGE + 4.0, rect.top() + 5.0),
                Vec2::new(2.0, rect.height() - 10.0),
            );
            p.rect_filled(marker, 1.0, theme::ACCENT);
        }
        if response.has_focus() || (selected && tree_has_focus) {
            theme::focus(&p, row);
        }
        label(
            &p,
            lane(rect, self.field, self.value - 7.0),
            display_field_name(field, layer),
            theme::CAPTION_TEXT_SIZE,
            color,
        );
        theme::line(
            &p,
            lane(rect, self.value, self.offset - 6.0),
            &field.value,
            FontId::monospace(theme::CAPTION_TEXT_SIZE - 0.5),
            color,
            Align::Min,
        );
        figure(
            &p,
            lane(rect, self.offset, self.length - 5.0),
            &field.offset.to_string(),
            12.0,
            color,
            Align::Max,
        );
        figure(
            &p,
            lane(rect, self.length, self.right),
            &field.len.to_string(),
            12.0,
            color,
            Align::Max,
        );
        response
    }
}

fn layer_name(kind: ProtocolKind) -> String {
    use ProtocolKind::*;
    match kind {
        Ethernet => "Ethernet",
        Vlan => "VLAN",
        Loopback => "Loopback",
        Arp => "ARP",
        Ipv4 => "IPv4",
        Ipv6 => "IPv6",
        Icmpv4 => "ICMP",
        Icmpv6 => "ICMPv6",
        Tcp => "TCP",
        Udp => "UDP",
        Pktap => "PKTAP",
        Malformed => "部分解析",
        Other => "其他 IP 协议",
        LinkType => "其他链路类型",
    }
    .into()
}

fn quoted_layer(layers: &[ProtocolLayer], index: usize) -> bool {
    let mut index = index;
    while let Some(parent) = layers[index].parent.filter(|&parent| parent < index) {
        if matches!(
            layers[parent].protocol,
            ProtocolKind::Icmpv4 | ProtocolKind::Icmpv6
        ) {
            return true;
        }
        index = parent;
    }
    false
}

fn display_field_name<'a>(field: &'a source::Field, layer: &str) -> &'a str {
    let full = field.name.as_str();
    match full {
        "UDP length" => return "长度",
        "UDP checksum" => return "校验和",
        "UDP payload" => return "载荷",
        _ => {}
    }
    let prefix = full.strip_prefix("ICMP quoted ").unwrap_or(full);
    prefix
        .strip_prefix(layer)
        .and_then(|rest| rest.strip_prefix(' '))
        .unwrap_or(prefix)
}

fn indexed_field<'a>(
    fields: &'a [source::Field],
    index: &'a FieldIndex,
    field: usize,
) -> &'a source::Field {
    if let Some(field) = fields.get(field) {
        return field;
    }
    let field = field - fields.len();
    index
        .extra
        .get(field)
        .unwrap_or_else(|| &index.gaps[field - index.extra.len()])
}

fn default_field_group(groups: &[Vec<usize>], layers: &[ProtocolLayer]) -> Option<usize> {
    let has_fields = |index: usize| groups.get(index).is_some_and(|fields| !fields.is_empty());
    let nearest = |protocols: &[ProtocolKind]| {
        layers
            .iter()
            .enumerate()
            .rev()
            .find(|(index, layer)| {
                has_fields(*index)
                    && !quoted_layer(layers, *index)
                    && protocols.contains(&layer.protocol)
            })
            .map(|(index, _)| index)
    };
    nearest(&[ProtocolKind::Tcp, ProtocolKind::Udp])
        .or_else(|| nearest(&[ProtocolKind::Icmpv4, ProtocolKind::Icmpv6]))
        .or_else(|| groups.iter().position(|fields| !fields.is_empty()))
}

fn field_group_open_by_default(group: usize, preferred: Option<usize>) -> bool {
    Some(group) == preferred
}

#[allow(clippy::too_many_arguments)]
fn field_tree(
    ui: &mut Ui,
    result: &Result<Vec<source::Field>, String>,
    layers: &[ProtocolLayer],
    raw: &[u8],
    index: &FieldIndex,
    state: &mut PacketInspector,
    reveal: Option<usize>,
    frame_changed: bool,
) -> Option<usize> {
    let (rect, p) = strip(ui, 28.0);
    label(
        &p,
        lane(rect, rect.left() + EDGE, rect.right() - EDGE - 50.0),
        "协议字段",
        13.5,
        theme::INK,
    );
    let decoded = result.as_deref().unwrap_or_default();
    let field_count = decoded.len() + index.extra.len() + index.gaps.len();
    if let Err(error) = result {
        pane_message(ui, &format!("无法解析报文字段：{error}"), true);
    } else if field_count == 0 {
        pane_message(ui, "此报文没有可用的解析字段。", false);
    }
    if field_count == 0 {
        return None;
    }
    let tree_focus = ui.interact(
        rect,
        ui.make_persistent_id("field-tree-keyboard"),
        Sense::focusable_noninteractive(),
    );
    tree_focus.widget_info(|| {
        WidgetInfo::labeled(WidgetType::Label, true, "协议字段，使用上下方向键选择字段")
    });
    if tree_focus.has_focus() {
        ui.memory_mut(|memory| {
            memory.set_focus_lock_filter(
                tree_focus.id,
                egui::EventFilter {
                    vertical_arrows: true,
                    ..Default::default()
                },
            );
        });
        theme::focus(&p, rect.shrink2(Vec2::new(6.0, 3.0)));
    }
    figure(
        &p,
        lane(rect, rect.right() - 64.0, rect.right() - EDGE),
        &field_count.to_string(),
        12.0,
        theme::MUTED,
        Align::Max,
    );
    let (rect, p) = strip(ui, 22.0);
    let cols = FieldColumns::new(rect);
    p.rect_filled(rect, 0, theme::PANEL);
    cols.heading(&p, rect);
    line_bottom(&p, rect);

    let mut groups = Vec::new();
    // Start with one useful layer in view. The remaining protocol stack stays
    // visible as headers, while its fields are available on demand.
    let first_open_group = default_field_group(&index.group_fields, layers);
    for (group, fields) in index.group_fields.iter().enumerate() {
        if fields.is_empty() && group >= layers.len() {
            continue;
        }
        let (id, name, title) = if let Some(layer) = layers.get(group) {
            let name = layer_name(layer.protocol);
            let title = if quoted_layer(layers, group) {
                format!("引用 · {name}")
            } else {
                name.clone()
            };
            (
                ui.make_persistent_id(("layer", layer.protocol, group)),
                name,
                title,
            )
        } else if group == layers.len() {
            (
                ui.make_persistent_id("unassigned-fields"),
                String::new(),
                "未分组".into(),
            )
        } else {
            (
                ui.make_persistent_id("unparsed-bytes"),
                String::new(),
                "未解析范围".into(),
            )
        };
        if let Some(field) = reveal {
            if fields.binary_search(&field).is_ok()
                || fields
                    .iter()
                    .any(|field| state.related.binary_search(field).is_ok())
            {
                ui.data_mut(|data| data.insert_temp(id, true));
            }
        }
        let open = ui
            .data(|data| data.get_temp::<bool>(id))
            .unwrap_or_else(|| field_group_open_by_default(group, first_open_group));
        groups.push((id, name, title, fields, open));
    }

    let focused_row = state
        .field_focus
        .and_then(|(field, id)| ui.memory(|memory| memory.has_focus(id)).then_some(field));
    let keyboard = (tree_focus.has_focus() || focused_row.is_some())
        .then(|| {
            let key = ui.input_mut(|input| {
                [
                    egui::Key::ArrowUp,
                    egui::Key::ArrowDown,
                    egui::Key::Home,
                    egui::Key::End,
                ]
                .into_iter()
                .find(|&key| input.consume_key(egui::Modifiers::NONE, key))
            })?;
            let shown: Vec<_> = groups
                .iter()
                .filter(|(_, _, _, _, open)| *open)
                .flat_map(|(_, _, _, fields, _)| fields.iter().copied())
                .collect();
            let field = focused_row.or(state.field);
            let position = shown.iter().position(|&candidate| Some(candidate) == field);
            let last = shown.len().checked_sub(1)?;
            let successor = match key {
                egui::Key::ArrowUp => position.map_or(last, |p| p.saturating_sub(1)),
                egui::Key::ArrowDown => position.map_or(0, |p| (p + 1).min(last)),
                egui::Key::Home => 0,
                egui::Key::End => last,
                _ => unreachable!(),
            };
            Some(shown[successor])
        })
        .flatten();
    if let Some(field) = keyboard {
        state.select_field(Some(field));
        if !tree_focus.has_focus() {
            tree_focus.request_focus();
        }
    }
    if tree_focus.has_focus() && consume_copy(ui) {
        if let Some(field) = state
            .field
            .filter(|&field| field < decoded.len() + index.extra.len())
        {
            ui.ctx()
                .copy_text(indexed_field(decoded, index, field).value.clone());
        }
    }
    let reveal = keyboard.or(reveal);
    let mut content_height = 0.0;
    let mut target = None;
    for (_, _, _, fields, open) in &groups {
        content_height += GROUP_HEIGHT;
        if *open {
            if let Some(row) = reveal.and_then(|field| fields.binary_search(&field).ok()) {
                target = Some(content_height + FIELD_HEIGHT * row as f32);
            }
            content_height += FIELD_HEIGHT * fields.len() as f32;
        }
    }
    let available_height = ui.available_height().max(0.0);
    let mut scroll = egui::ScrollArea::vertical()
        .id_salt("field-rows")
        .max_height(available_height)
        .auto_shrink([false, false]);
    if let Some(y) = target {
        let previous =
            egui::scroll_area::State::load(ui.ctx(), ui.make_persistent_id(Id::new("field-rows")))
                .map_or(0.0, |scroll| scroll.offset.y);
        if frame_changed || y < previous || y + FIELD_HEIGHT > previous + available_height {
            scroll = scroll.vertical_scroll_offset(
                (y - (available_height - FIELD_HEIGHT) * 0.5)
                    .clamp(0.0, (content_height - available_height).max(0.0)),
            );
        }
    } else if frame_changed {
        scroll = scroll.vertical_scroll_offset(0.0);
    }
    scroll
        .show(ui, |ui| {
            let mut picked = keyboard;
            for (id, name, title, fields, open) in groups {
                if !disclosure(
                    ui,
                    id,
                    &title,
                    &fields.len().to_string(),
                    GROUP_HEIGHT,
                    true,
                    open,
                ) {
                    continue;
                }
                let top = ui.cursor().top();
                let clip = ui.clip_rect();
                let first =
                    (((clip.top() - top) / FIELD_HEIGHT).floor() as usize).min(fields.len());
                let end = (((clip.bottom() - top) / FIELD_HEIGHT).ceil() as usize)
                    .clamp(first, fields.len());
                ui.add_space(first as f32 * FIELD_HEIGHT);
                for &field in &fields[first..end] {
                    let row = indexed_field(decoded, index, field);
                    let response = cols.paint(
                        ui,
                        row,
                        field,
                        &name,
                        state.field == Some(field),
                        state.related.binary_search(&field).is_ok(),
                        tree_focus.has_focus(),
                    );
                    if response.clicked() || response.secondary_clicked() {
                        picked = Some(field);
                    }
                    if (response.is_pointer_button_down_on()
                        || response.clicked_by(egui::PointerButton::Primary)
                        || response.secondary_clicked())
                        && !tree_focus.has_focus()
                    {
                        tree_focus.request_focus();
                    }
                    let decoded_value = field < decoded.len() + index.extra.len();
                    if response.has_focus() {
                        state.field_focus = Some((field, response.id));
                        ui.memory_mut(|memory| {
                            memory.set_focus_lock_filter(
                                response.id,
                                egui::EventFilter {
                                    vertical_arrows: true,
                                    ..Default::default()
                                },
                            );
                        });
                        if consume_copy(ui) && decoded_value {
                            ui.ctx().copy_text(row.value.clone());
                        }
                    }
                    response.context_menu(|ui| field_copy_menu(ui, row, raw, decoded_value));
                    response.on_hover_ui(|ui| {
                        ui.set_max_width(290.0);
                        ui.strong(&row.name);
                        if decoded_value {
                            ui.monospace(&row.value);
                        }
                        if let Some(bytes) = selected_bytes(raw, Some((row.offset, row.len))) {
                            for bit in layers.iter().flat_map(|layer| &layer.bit_fields) {
                                if bit.field_index != field {
                                    continue;
                                }
                                if let Some(value) = bit_value(bytes, bit) {
                                    ui.label(format!("{} = {value} (0x{value:X})", bit.name));
                                }
                            }
                        }
                    });
                }
                ui.add_space((fields.len() - end) as f32 * FIELD_HEIGHT);
            }
            picked
        })
        .inner
}

fn pane_message(ui: &mut Ui, message: &str, error: bool) {
    let color = if error { theme::ERROR } else { theme::MUTED };
    egui::Frame::new()
        .inner_margin(egui::Margin::symmetric(14, 5))
        .show(ui, |ui| {
            ui.colored_label(color, message);
        });
}

/// Keep a common geometry for the header and rows, adapting only at widths at
/// which both hex and ASCII can fit side by side without losing columns.
#[derive(Clone, Copy)]
struct ByteColumns {
    width: usize,
    glyph: f32,
    offset_width: f32,
}

impl ByteColumns {
    fn new(p: &egui::Painter, viewport_width: f32, byte_len: usize) -> Self {
        let glyph = p
            .layout_no_wrap(
                "0".into(),
                FontId::monospace(theme::CAPTION_TEXT_SIZE - 0.5),
                theme::INK,
            )
            .size()
            .x
            .ceil();
        let offset_digits = format!("{:04X}", byte_len.saturating_sub(1)).len() as f32;
        let offset_width = offset_digits * glyph + 13.0;
        [16, 8, 4, 2, 1]
            .into_iter()
            .map(|width| Self {
                width,
                glyph,
                offset_width,
            })
            .find(|columns| columns.total_width() + 8.0 <= viewport_width)
            .unwrap_or(Self {
                width: 1,
                glyph,
                offset_width,
            })
    }

    fn hex_width(&self) -> f32 {
        self.width as f32 * self.glyph * 3.0 + 6.0
    }

    fn hex_left(&self, origin: f32) -> f32 {
        origin + EDGE + self.offset_width
    }

    fn ascii_left(&self, origin: f32) -> f32 {
        self.hex_left(origin) + self.hex_width() + 9.0
    }

    fn cell_left(&self, origin: f32, lane: ByteLane, column: usize) -> f32 {
        match lane {
            ByteLane::Hex => {
                self.hex_left(origin)
                    + column as f32 * self.glyph * 3.0
                    + if column >= 8 { 4.0 } else { 0.0 }
            }
            ByteLane::Ascii => self.ascii_left(origin) + column as f32 * self.glyph,
        }
    }

    fn total_width(&self) -> f32 {
        EDGE * 2.0 + self.offset_width + self.hex_width() + self.width as f32 * self.glyph + 10.0
    }

    fn heading(&self, ui: &mut Ui) {
        let (rect, p) = strip(ui, 21.0);
        let offset = rect.left() + EDGE;
        let hex = self.hex_left(rect.left());
        let ascii = self.ascii_left(rect.left());
        p.rect_filled(rect, 0, theme::PANEL);
        for (left, right, text) in [
            (offset, hex, "偏移"),
            (hex, ascii, "Hex"),
            (ascii, rect.right() - EDGE, "ASCII"),
        ] {
            label(
                &p,
                lane(rect, left, right),
                text,
                theme::CAPTION_TEXT_SIZE - 1.0,
                theme::MUTED,
            );
        }
        line_bottom(&p, rect);
    }

    fn row(&self, ui: &mut Ui, bytes: &[u8], offset: usize, selected: Option<(usize, usize)>) {
        let (_, rect) = ui.allocate_space(Vec2::new(
            self.total_width().max(ui.available_width()),
            HEX_HEIGHT,
        ));
        let p = ui.painter_at(rect);
        let left = rect.left() + EDGE;
        let divider = self.hex_left(rect.left()) + self.hex_width();
        let mono = FontId::monospace(theme::CAPTION_TEXT_SIZE - 0.5);
        let baseline = rect.center().y;
        p.text(
            Pos2::new(left, baseline),
            Align2::LEFT_CENTER,
            format!("{offset:04X}"),
            mono.clone(),
            theme::MUTED,
        );
        p.vline(
            divider,
            rect.y_range(),
            Stroke::new(1.0_f32, theme::HAIRLINE),
        );
        for (i, byte) in bytes.iter().enumerate() {
            let x = self.cell_left(rect.left(), ByteLane::Hex, i);
            let ascii_x = self.cell_left(rect.left(), ByteLane::Ascii, i);
            let selected = byte_in_field(offset + i, selected);
            if selected {
                for (x, w) in [(x - 1.0, self.glyph * 2.0 + 2.0), (ascii_x, self.glyph)] {
                    p.rect_filled(
                        Rect::from_min_size(
                            Pos2::new(x, rect.top() + 1.0),
                            Vec2::new(w, rect.height() - 2.0),
                        ),
                        1.0,
                        theme::BYTE_SELECTION,
                    );
                }
            }
            let text_color = if selected { theme::ACCENT } else { theme::INK };
            p.text(
                Pos2::new(x, baseline),
                Align2::LEFT_CENTER,
                format!("{byte:02X}"),
                mono.clone(),
                text_color,
            );
            let ascii = printable_ascii(*byte);
            p.text(
                Pos2::new(ascii_x, baseline),
                Align2::LEFT_CENTER,
                ascii,
                mono.clone(),
                if !selected && !(0x20..=0x7e).contains(byte) {
                    theme::MUTED
                } else {
                    text_color
                },
            );
        }
    }
}

fn capture_span(selected: Option<(usize, usize)>, raw_len: usize) -> Option<(usize, usize)> {
    selected
        .filter(|&(start, len)| start < raw_len && len > 0)
        .map(|(start, len)| (start, len.min(raw_len - start)))
}

fn selected_bytes(raw: &[u8], span: Option<(usize, usize)>) -> Option<&[u8]> {
    let (start, len) = capture_span(span, raw.len())?;
    Some(&raw[start..start + len])
}

fn bit_value(bytes: &[u8], bit: &BitField) -> Option<u64> {
    let start = usize::from(bit.bit_offset);
    let len = usize::from(bit.bit_len);
    let end = start + len;
    if len == 0 || len > 64 || end.div_ceil(8) > bytes.len() {
        return None;
    }
    Some((start..end).fold(0, |value, index| {
        (value << 1) | u64::from((bytes[index / 8] >> (7 - index % 8)) & 1)
    }))
}

fn consume_copy(ui: &Ui) -> bool {
    ui.input_mut(|input| {
        let mut copied = false;
        input.events.retain(|event| {
            let is_copy = matches!(event, egui::Event::Copy);
            copied |= is_copy;
            !is_copy
        });
        let shortcut = egui::KeyboardShortcut::new(egui::Modifiers::COMMAND, egui::Key::C);
        input.consume_shortcut(&shortcut) || copied
    })
}

fn hex_text(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut text = String::with_capacity(bytes.len().saturating_mul(3).saturating_sub(1));
    for (i, &byte) in bytes.iter().enumerate() {
        if i > 0 {
            text.push(' ');
        }
        text.push(char::from(HEX[(byte >> 4) as usize]));
        text.push(char::from(HEX[(byte & 15) as usize]));
    }
    text
}

fn copy_bytes_menu(ui: &mut Ui, bytes: Option<&[u8]>) {
    if ui
        .add_enabled(bytes.is_some(), egui::Button::new("复制 Hex"))
        .clicked()
    {
        if let Some(bytes) = bytes {
            ui.ctx().copy_text(hex_text(bytes));
            ui.close_menu();
        }
    }
    if ui
        .add_enabled(bytes.is_some(), egui::Button::new("复制 ASCII 视图"))
        .clicked()
    {
        if let Some(bytes) = bytes {
            ui.ctx()
                .copy_text(bytes.iter().map(|&byte| printable_ascii(byte)).collect());
            ui.close_menu();
        }
    }
}

fn field_copy_menu(ui: &mut Ui, field: &source::Field, raw: &[u8], decoded_value: bool) {
    if ui
        .add_enabled(decoded_value, egui::Button::new("复制字段值"))
        .clicked()
    {
        ui.ctx().copy_text(field.value.clone());
        ui.close_menu();
    }
    if ui
        .add_enabled(decoded_value, egui::Button::new("复制字段名和值"))
        .clicked()
    {
        ui.ctx()
            .copy_text(format!("{} = {}", field.name, field.value));
        ui.close_menu();
    }
    ui.separator();
    copy_bytes_menu(ui, selected_bytes(raw, Some((field.offset, field.len))));
}

#[derive(Clone, Copy)]
enum ByteLane {
    Hex,
    Ascii,
}

#[derive(Clone, Copy)]
struct ByteHitLayout {
    columns: ByteColumns,
    origin: Pos2,
    viewport: Rect,
}

impl ByteHitLayout {
    fn hit(
        self,
        pointer: Pos2,
        raw_len: usize,
        dragging: Option<ByteLane>,
    ) -> Option<(usize, ByteLane)> {
        let width = self.columns.width;
        if let Some(lane) = dragging {
            // Crossing the divider continues in the destination column. In
            // margins and the horizontal gap, use the nearest cell of this lane.
            let lane = self.lane(pointer.x).unwrap_or(lane);
            let column = (0..width).min_by(|&a, &b| {
                let center = |column| {
                    self.columns.cell_left(self.origin.x, lane, column)
                        + self.cell_width(lane) * 0.5
                };
                (center(a) - pointer.x)
                    .abs()
                    .total_cmp(&(center(b) - pointer.x).abs())
            })?;
            let bottom = (self.viewport.bottom() - 0.01).max(self.viewport.top());
            let row = self.row(pointer.y.clamp(self.viewport.top(), bottom));
            return Some(((row.saturating_mul(width) + column).min(raw_len - 1), lane));
        }
        if !self.viewport.contains(pointer) {
            return None;
        }
        let lane = self.lane(pointer.x)?;
        let column = (0..width).find(|&column| {
            let left = self.columns.cell_left(self.origin.x, lane, column);
            (left..left + self.cell_width(lane)).contains(&pointer.x)
        })?;
        let byte = self.row(pointer.y).saturating_mul(width) + column;
        (byte < raw_len).then_some((byte, lane))
    }

    fn row(self, y: f32) -> usize {
        ((y - self.origin.y) / HEX_HEIGHT).floor() as usize
    }

    fn cell_width(self, lane: ByteLane) -> f32 {
        self.columns.glyph
            * match lane {
                ByteLane::Hex => 2.0,
                ByteLane::Ascii => 1.0,
            }
    }

    fn lane(self, x: f32) -> Option<ByteLane> {
        [ByteLane::Hex, ByteLane::Ascii].into_iter().find(|&lane| {
            let left = self.columns.cell_left(self.origin.x, lane, 0);
            let right = self
                .columns
                .cell_left(self.origin.x, lane, self.columns.width - 1)
                + self.cell_width(lane);
            (left..right).contains(&x)
        })
    }
}

fn byte_input(
    ui: &mut Ui,
    id: Id,
    raw_len: usize,
    state: &mut PacketInspector,
) -> Option<ByteInput> {
    let layout = state.byte_layout?;
    if raw_len == 0 || !layout.viewport.intersects(ui.clip_rect()) {
        state.byte_drag = None;
        return None;
    }
    let response = ui.ctx().read_response(id)?;
    if response.secondary_clicked() {
        if let Some((head, _)) = response
            .interact_pointer_pos()
            .and_then(|pointer| layout.hit(pointer, raw_len, None))
        {
            response.request_focus();
            if !byte_in_field(head, capture_span(state.span, raw_len)) {
                return Some(ByteInput {
                    selection: ByteSelection { anchor: head, head },
                    whole_field: true,
                    follow: None,
                });
            }
        }
    }
    let primary = egui::PointerButton::Primary;
    let (press, pointer, released, down) = ui.input(|input| {
        let press = input.events.iter().find_map(|event| match event {
            egui::Event::PointerButton {
                pos,
                button,
                pressed: true,
                modifiers,
            } if *button == primary => Some((*pos, modifiers.shift)),
            _ => None,
        });
        (
            press,
            input.pointer.interact_pos(),
            input.pointer.primary_released(),
            input.pointer.primary_down(),
        )
    });
    let mut changed = None;
    if let Some((point, extend)) = press.filter(|_| {
        response.is_pointer_button_down_on()
            || response.clicked_by(primary)
            || response.drag_started_by(primary)
            || response.drag_stopped()
    }) {
        if let Some((head, lane)) = layout.hit(point, raw_len, None) {
            let anchor = if extend {
                state
                    .byte_selection
                    .map_or(head, |selection| selection.anchor)
            } else {
                head
            };
            state.byte_drag = Some(ByteDrag {
                lane,
                manual: extend,
            });
            changed = Some(ByteInput {
                selection: ByteSelection { anchor, head },
                whole_field: !extend,
                follow: None,
            });
            response.request_focus();
        }
    }
    if let (Some(drag), Some(pointer), Some(selection)) = (
        state.byte_drag,
        pointer,
        changed
            .as_ref()
            .map(|input| input.selection)
            .or(state.byte_selection),
    ) {
        if let Some((head, lane)) = layout.hit(pointer, raw_len, Some(drag.lane)) {
            let follow = if down && pointer.y < layout.viewport.top() {
                Some(head.saturating_sub(layout.columns.width))
            } else if down && pointer.y >= layout.viewport.bottom() {
                Some((head + layout.columns.width).min(raw_len - 1))
            } else {
                None
            };
            // Movement and release can share a frame without an intervening
            // egui drag event. A stationary press keeps its field.
            let moved = head != selection.anchor || follow.is_some();
            let manual = drag.manual
                || (moved
                    && (response.dragged_by(primary)
                        || response.drag_stopped_by(primary)
                        || (released && !response.clicked_by(primary))));
            if manual && (!drag.manual || head != selection.head || follow.is_some()) {
                state.byte_drag = Some(ByteDrag { lane, manual: true });
                changed = Some(ByteInput {
                    selection: ByteSelection { head, ..selection },
                    whole_field: false,
                    follow,
                });
            }
        }
    }
    if released || !down {
        state.byte_drag = None;
    }
    if changed.is_some() || !response.has_focus() || down {
        return changed;
    }

    let selection = state.byte_selection.unwrap_or_else(|| {
        let head = capture_span(state.span, raw_len)
            .map_or(state.first_byte.min(raw_len - 1), |(start, _)| start);
        ByteSelection { anchor: head, head }
    });
    let width = layout.columns.width;
    ui.input_mut(|input| {
        let extend = input.modifiers.shift;
        let modifiers = if extend {
            egui::Modifiers::SHIFT
        } else {
            egui::Modifiers::NONE
        };
        let head = if input.consume_key(modifiers, egui::Key::ArrowLeft) {
            selection.head.saturating_sub(1)
        } else if input.consume_key(modifiers, egui::Key::ArrowRight) {
            selection.head + 1
        } else if input.consume_key(modifiers, egui::Key::ArrowUp) {
            selection.head.saturating_sub(width)
        } else if input.consume_key(modifiers, egui::Key::ArrowDown) {
            selection.head + width
        } else if input.consume_key(modifiers, egui::Key::Home) {
            0
        } else if input.consume_key(modifiers, egui::Key::End) {
            raw_len - 1
        } else {
            return None;
        }
        .min(raw_len - 1);
        let anchor = if extend { selection.anchor } else { head };
        Some(ByteInput {
            selection: ByteSelection { anchor, head },
            whole_field: false,
            follow: Some(head),
        })
    })
}

enum ByteScroll {
    StartAt(usize),
    Reveal(usize),
}

fn raw_bytes(
    ui: &mut Ui,
    raw: &Result<Vec<u8>, String>,
    selected: Option<(usize, usize)>,
    frame_changed: bool,
    target: Option<ByteScroll>,
    input_id: Id,
    state: &mut PacketInspector,
) {
    let (rect, p) = strip(ui, 25.0);
    let left = rect.left() + EDGE;
    let right = rect.right() - EDGE;
    label(
        &p,
        lane(rect, left, right - 135.0),
        "原始字节",
        13.5,
        theme::INK,
    );
    let raw = match raw {
        Ok(bytes) if !bytes.is_empty() => bytes,
        Ok(_) => {
            pane_message(ui, "此报文没有捕获到字节。", false);
            return;
        }
        Err(error) => {
            pane_message(ui, &format!("无法读取原始报文：{error}"), true);
            return;
        }
    };
    let selected = capture_span(selected, raw.len());
    let selection = selected_bytes(raw, selected);
    let copy_rect = Rect::from_min_size(
        Pos2::new(right - 54.0, rect.top() + 2.5),
        Vec2::new(54.0, rect.height() - 5.0),
    );
    let mut copy = clipped_child(ui, "copy-raw-byte-selection", copy_rect);
    copy.spacing_mut().interact_size.y = copy_rect.height();
    copy.add_enabled_ui(selection.is_some(), |ui| {
        egui::menu::menu_custom_button(
            ui,
            egui::Button::new("复制 ▾").min_size(copy_rect.size()),
            |ui| copy_bytes_menu(ui, selection),
        )
        .response
        .on_hover_text("复制已选的字节范围");
    });
    if let Some((start, len)) = selected {
        let value = match len {
            1 => format!("0x{start:04X} · 1 B"),
            _ => format!("0x{start:04X}–{:04X} · {len} B", start + len - 1),
        };
        figure(
            &p,
            lane(rect, left + 58.0, copy_rect.left() - 8.0),
            &value,
            12.0,
            theme::ACCENT,
            Align::Max,
        );
    }
    let columns = ByteColumns::new(&p, rect.width(), raw.len());
    columns.heading(ui);
    let scroll = egui::ScrollArea::both()
        .id_salt("frame-byte-scroll")
        .max_height(ui.available_height().max(0.0))
        .drag_to_scroll(false)
        .auto_shrink([false, false]);
    let area = ui.available_rect_before_wrap().intersect(ui.clip_rect());
    let height = area.height().max(0.0);
    let count = raw.len().div_ceil(columns.width);
    let position = |byte| (byte / columns.width) as f32 * HEX_HEIGHT;
    let offset = match target {
        Some(ByteScroll::StartAt(byte)) => Some(position(byte)),
        Some(ByteScroll::Reveal(byte)) => {
            let top = position(byte);
            let old_offset = egui::scroll_area::State::load(
                ui.ctx(),
                ui.make_persistent_id(Id::new("frame-byte-scroll")),
            )
            .map_or(0.0, |scroll| scroll.offset.y);
            Some(old_offset.clamp((top + HEX_HEIGHT - height).min(top).max(0.0), top))
        }
        None if frame_changed => Some(0.0),
        None if state.row_width != columns.width => Some(position(state.first_byte)),
        None => None,
    };
    let scroll = offset.map_or(scroll.clone(), |offset| {
        scroll.vertical_scroll_offset(offset.min((count as f32 * HEX_HEIGHT - height).max(0.0)))
    });
    let scroll = scroll.show_rows(ui, HEX_HEIGHT, count, |ui, rows| {
        let origin = ui.cursor().min - Vec2::new(0.0, rows.start as f32 * HEX_HEIGHT);
        let viewport = Rect::from_min_size(
            origin,
            Vec2::new(columns.total_width(), count as f32 * HEX_HEIGHT),
        )
        .intersect(ui.clip_rect())
        .intersect(area);
        let layout = ByteHitLayout {
            columns,
            origin,
            viewport,
        };
        if !viewport.is_positive() {
            return layout;
        }
        let response = ui.interact(viewport, input_id, Sense::click_and_drag());
        response.widget_info(|| {
            let name = match selected {
                Some((start, len)) => format!("原始字节，偏移 {start}，选中 {len} 字节"),
                None => format!("原始字节，共 {} 字节", raw.len()),
            };
            WidgetInfo::labeled(WidgetType::SelectableLabel, true, name)
        });
        if response
            .hover_pos()
            .is_some_and(|pointer| layout.hit(pointer, raw.len(), None).is_some())
        {
            ui.ctx().set_cursor_icon(egui::CursorIcon::Text);
        }
        if response.context_menu_opened()
            || response
                .interact_pointer_pos()
                .is_some_and(|pointer| layout.hit(pointer, raw.len(), None).is_some())
        {
            response.context_menu(|ui| copy_bytes_menu(ui, selection));
        }
        for row in rows {
            let offset = row * columns.width;
            columns.row(
                ui,
                &raw[offset..raw.len().min(offset + columns.width)],
                offset,
                selected,
            );
        }
        if response.has_focus() {
            if consume_copy(ui) {
                if let Some(selection) = selection {
                    ui.ctx().copy_text(hex_text(selection));
                }
            }
            ui.memory_mut(|memory| {
                memory.set_focus_lock_filter(
                    input_id,
                    egui::EventFilter {
                        horizontal_arrows: true,
                        vertical_arrows: true,
                        ..Default::default()
                    },
                );
            });
            theme::focus(&ui.painter_at(viewport), viewport.shrink(1.0));
        }
        layout
    });
    state.row_width = columns.width;
    state.first_byte = (scroll.state.offset.y / HEX_HEIGHT).floor() as usize * columns.width;
    state.byte_layout = Some(scroll.inner);
    if state.byte_drag.is_some() && target.is_some() {
        ui.ctx()
            .request_repaint_after(std::time::Duration::from_millis(32));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_tree_defaults_to_payload_relevant_layer_and_keeps_chain_collapsed() {
        let groups = vec![vec![0], vec![1], vec![2]];
        let layer = |protocol, parent| ProtocolLayer {
            protocol,
            parent,
            offset: 0,
            captured_len: 1,
            declared_len: Some(1),
            header_len: Some(1),
            field_indices: vec![0],
            bit_fields: Vec::new(),
        };
        let layers = vec![
            layer(ProtocolKind::Ethernet, None),
            layer(ProtocolKind::Ipv4, Some(0)),
            layer(ProtocolKind::Udp, Some(1)),
        ];
        let initial = default_field_group(&groups, &layers);

        assert_eq!(initial, Some(2), "prefer the transport layer");
        assert!(field_group_open_by_default(2, initial));
        assert!(!field_group_open_by_default(1, initial));
        assert!(!field_group_open_by_default(0, initial));

        let tcp_layers = vec![
            layer(ProtocolKind::Ethernet, None),
            layer(ProtocolKind::Ipv4, Some(0)),
            layer(ProtocolKind::Tcp, Some(1)),
        ];
        assert_eq!(default_field_group(&groups, &tcp_layers), Some(2));
    }

    #[test]
    fn protocol_tree_falls_back_to_unquoted_outer_content() {
        let layer = |protocol, parent| ProtocolLayer {
            protocol,
            parent,
            offset: 0,
            captured_len: 1,
            declared_len: Some(1),
            header_len: Some(1),
            field_indices: vec![0],
            bit_fields: Vec::new(),
        };
        let groups = vec![vec![0], vec![1], vec![2], vec![3]];
        let layers = vec![
            layer(ProtocolKind::Ethernet, None),
            layer(ProtocolKind::Ipv4, Some(0)),
            layer(ProtocolKind::Icmpv4, Some(1)),
            layer(ProtocolKind::Tcp, Some(2)),
        ];

        assert_eq!(default_field_group(&groups, &layers), Some(2));
        assert_eq!(
            default_field_group(&[vec![0]], &[layer(ProtocolKind::Ethernet, None)]),
            Some(0)
        );
        assert_eq!(default_field_group(&[], &[]), None);
    }

    struct TestInspector {
        ctx: egui::Context,
        fields: Result<Vec<source::Field>, String>,
        layers: Vec<ProtocolLayer>,
        raw: Result<Vec<u8>, String>,
        state: PacketInspector,
        span: Option<(usize, usize)>,
        width: f32,
    }

    impl TestInspector {
        fn new(
            fields: Result<Vec<source::Field>, String>,
            layers: Vec<ProtocolLayer>,
            raw: Vec<u8>,
            width: f32,
        ) -> Self {
            let ctx = egui::Context::default();
            theme::install_numeric_font(&ctx);
            Self {
                ctx,
                fields,
                layers,
                raw: Ok(raw),
                state: PacketInspector::default(),
                span: None,
                width,
            }
        }

        fn render(&mut self, events: Vec<egui::Event>) -> egui::FullOutput {
            let window = Rect::from_min_size(Pos2::ZERO, Vec2::new(self.width, 355.0));
            let modifiers = events
                .iter()
                .find_map(|event| match event {
                    egui::Event::Key { modifiers, .. } => Some(*modifiers),
                    _ => None,
                })
                .unwrap_or_default();
            self.ctx.run(
                egui::RawInput {
                    screen_rect: Some(window),
                    events,
                    modifiers,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default()
                        .frame(panel_frame())
                        .show(ctx, |ui| {
                            ui.spacing_mut().item_spacing.y = 0.0;
                            let mut tree = clipped_child(
                                ui,
                                "test-tree",
                                Rect::from_min_max(Pos2::ZERO, Pos2::new(window.right(), 150.0)),
                            );
                            let mut bytes = clipped_child(
                                ui,
                                "test-bytes",
                                Rect::from_min_max(Pos2::new(0.0, 157.0), window.max),
                            );
                            inspect_packet(
                                &mut tree,
                                &mut bytes,
                                &self.fields,
                                &self.layers,
                                &self.raw,
                                false,
                                &mut self.state,
                                &mut self.span,
                            );
                        });
                },
            )
        }

        fn point(&self, offset: usize, lane: ByteLane) -> Pos2 {
            byte_point(self.state.byte_layout.unwrap(), offset, lane)
        }

        fn press(&mut self, point: Pos2) -> egui::FullOutput {
            self.render(vec![egui::Event::PointerMoved(point), button(point, true)])
        }

        fn release(&mut self, point: Pos2) -> egui::FullOutput {
            self.render(vec![button(point, false)])
        }

        fn key(&mut self, key: egui::Key, modifiers: egui::Modifiers) -> egui::FullOutput {
            self.render(vec![egui::Event::Key {
                key,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers,
            }])
        }
    }

    fn byte_point(layout: ByteHitLayout, offset: usize, lane: ByteLane) -> Pos2 {
        let row = offset / layout.columns.width;
        let column = offset % layout.columns.width;
        Pos2::new(
            layout.columns.cell_left(layout.origin.x, lane, column) + 2.0,
            layout.origin.y + (row as f32 + 0.5) * HEX_HEIGHT,
        )
    }

    fn button(pos: Pos2, pressed: bool) -> egui::Event {
        egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        }
    }

    fn field(name: &str, offset: usize, len: usize) -> source::Field {
        source::Field {
            name: name.into(),
            value: "00".into(),
            offset,
            len,
        }
    }

    fn layer(
        protocol: ProtocolKind,
        parent: Option<usize>,
        field_indices: Vec<usize>,
    ) -> ProtocolLayer {
        ProtocolLayer {
            protocol,
            parent,
            field_indices,
            offset: 0,
            captured_len: 0,
            declared_len: None,
            header_len: None,
            bit_fields: Vec::new(),
        }
    }

    #[test]
    fn byte_hit_prefers_nested_fields_and_splits_only_uncovered_captured_ranges() {
        let fields = [
            field("outer header", 1, 11),
            field("inner header", 3, 8),
            field("inner leaf", 6, 2),
            field("same bytes", 6, 2),
            field("empty", 14, 0),
            field("partially captured", 16, usize::MAX),
            field("uncaptured", 20, 1),
        ];
        let layers = [
            layer(ProtocolKind::Pktap, None, vec![0, 2]),
            layer(ProtocolKind::Udp, Some(0), vec![1, 2, 3, 900]),
        ];
        let index = FieldIndex::new(&fields, &layers, &[0; 18]);
        assert_eq!(index.group_fields[0], vec![0]);
        assert_eq!(index.group_fields[1], vec![1, 2, 3]);
        assert_eq!(
            index
                .gaps
                .iter()
                .map(|field| (field.offset, field.len))
                .collect::<Vec<_>>(),
            vec![(0, 1), (12, 4)]
        );
        assert_eq!(index.field_at(0), Some(7));
        assert_eq!(index.field_at(1), Some(0));
        assert_eq!(index.field_at(3), Some(1));
        assert_eq!(index.field_at(6), Some(2));
        assert_eq!(index.field_at(8), Some(1));
        assert_eq!(index.field_at(16), Some(5));
        assert_eq!(index.field_at(17), Some(5));
        assert_eq!(index.field_at(18), None);
        assert_eq!(index.in_span((6, 8)), vec![0, 1, 2, 8]);
    }

    #[test]
    fn bit_values_follow_core_msb_offsets_and_omit_incomplete_ranges() {
        let mut bit = BitField {
            name: "example".into(),
            field_index: 0,
            bit_offset: 6,
            bit_len: 4,
        };
        assert_eq!(bit_value(&[0b00000011, 0b10000000], &bit), Some(0b1110));
        assert_eq!(bit_value(&[0b00000011], &bit), None);
        bit.bit_len = 0;
        assert_eq!(bit_value(&[0xff], &bit), None);
    }

    #[test]
    fn hex_click_opens_group_and_ascii_drag_highlights_multiple_fields_in_the_input_frame() {
        let mut view = TestInspector::new(
            Ok(vec![
                field("IPv4 first", 0, 5),
                field("UDP first", 5, 5),
                field("UDP second", 10, 8),
            ]),
            vec![
                layer(ProtocolKind::Ipv4, None, vec![0]),
                layer(ProtocolKind::Udp, Some(0), vec![1, 2]),
            ],
            vec![b'X'; 25],
            360.0,
        );
        view.render(Vec::new());
        let header = Pos2::new(50.0, 108.0);
        view.press(header);
        view.release(header);
        let start = view.point(6, ByteLane::Hex);
        let clicked = view.press(start);
        assert_eq!(view.span, Some((5, 5)));
        assert_eq!(view.state.field, Some(1));
        assert_eq!(highlighted_byte_cells(&clicked), 10);
        assert!(
            has_visible_selection(&clicked),
            "the clicked byte expands and reveals its field immediately"
        );
        view.release(start);

        let start = view.point(3, ByteLane::Ascii);
        let end = view.point(13, ByteLane::Hex);
        view.press(start);
        let dragged = view.render(vec![egui::Event::PointerMoved(end)]);
        assert_eq!(view.span, Some((3, 11)));
        assert_eq!(view.state.field, Some(2));
        assert_eq!(view.state.related, vec![0, 1, 2]);
        assert!(has_visible_selection(&dragged));
        view.render(vec![egui::Event::PointerMoved(start)]);
        assert_eq!(
            view.span,
            Some((3, 1)),
            "a drag returning to its anchor keeps the manual span"
        );
        view.render(vec![egui::Event::PointerMoved(end)]);
        view.release(end);
        view.width = 660.0;
        view.render(Vec::new());
        assert_eq!(
            view.span,
            Some((3, 11)),
            "resizing and finishing the drag preserve the exact selection"
        );

        let start = view.point(4, ByteLane::Ascii);
        let end = view.point(12, ByteLane::Ascii);
        view.press(start);
        view.render(vec![egui::Event::PointerMoved(end), button(end, false)]);
        assert_eq!(
            view.span,
            Some((4, 9)),
            "movement and release can arrive together"
        );
    }

    fn has_visible_selection(output: &egui::FullOutput) -> bool {
        output.shapes.iter().any(|clipped| {
            matches!(&clipped.shape, egui::Shape::Rect(rect)
                if rect.fill == theme::SELECTION && clipped.clip_rect.intersects(rect.rect))
        })
    }

    fn highlighted_byte_cells(output: &egui::FullOutput) -> usize {
        output
            .shapes
            .iter()
            .filter(|clipped| {
                matches!(&clipped.shape, egui::Shape::Rect(rect)
                if rect.fill == theme::BYTE_SELECTION && rect.rect.height() < HEX_HEIGHT)
            })
            .count()
    }

    fn has_copied_text(output: &egui::FullOutput, expected: &str) -> bool {
        output.platform_output.commands.iter().any(
            |command| matches!(command, egui::OutputCommand::CopyText(text) if text == expected),
        )
    }

    fn rendered_text_center(output: &egui::FullOutput, expected: &str) -> Pos2 {
        output
            .shapes
            .iter()
            .find_map(|shape| {
                let egui::Shape::Text(text) = &shape.shape else {
                    return None;
                };
                let rect = Rect::from_min_size(text.pos, text.galley.size());
                (text.galley.text() == expected && shape.clip_rect.contains(rect.center()))
                    .then(|| rect.center())
            })
            .unwrap_or_else(|| panic!("missing visible text: {expected}"))
    }

    #[test]
    fn field_keyboard_scrolls_and_copy_routes_to_the_focused_pane() {
        let mut fields: Vec<_> = (0..24)
            .map(|offset| field(&format!("Field {offset}"), offset, 1))
            .collect();
        fields[23].value = "decoded tail".into();
        let mut view = TestInspector::new(Ok(fields), Vec::new(), (0x20..0x38).collect(), 300.0);
        let output = view.render(Vec::new());
        let pointer = rendered_text_center(&output, "Field 0");
        view.press(pointer);
        view.release(pointer);
        view.key(egui::Key::ArrowDown, egui::Modifiers::NONE);
        assert_eq!(view.span, Some((1, 1)));
        let tail = view.key(egui::Key::End, egui::Modifiers::NONE);
        assert!(has_visible_selection(&tail));
        assert_eq!(view.span, Some((23, 1)));
        let field_copy = view.render(vec![egui::Event::Copy]);
        assert!(has_copied_text(&field_copy, "decoded tail"));
        view.key(egui::Key::Home, egui::Modifiers::NONE);
        assert_eq!(view.span, Some((0, 1)));

        let pointer = view.point(4, ByteLane::Ascii);
        view.press(pointer);
        view.release(pointer);
        let raw_copy = view.key(egui::Key::C, egui::Modifiers::COMMAND);
        assert!(has_copied_text(&raw_copy, "24"));
        view.key(egui::Key::ArrowRight, egui::Modifiers::SHIFT);
        let range_copy = view.render(vec![egui::Event::Copy]);
        assert!(has_copied_text(&range_copy, "24 25"));
    }

    #[test]
    fn context_copy_uses_only_captured_bytes_and_keeps_the_range_on_a_secondary_click() {
        let mut view = TestInspector::new(
            Ok(vec![field("truncated", 1, 20)]),
            Vec::new(),
            vec![0, b'A', 0x80, b'Z'],
            250.0,
        );
        view.render(Vec::new());
        let first = view.point(1, ByteLane::Hex);
        let second = view.point(2, ByteLane::Ascii);
        view.press(first);
        view.render(vec![egui::Event::PointerMoved(second)]);
        view.release(second);
        assert_eq!(view.span, Some((1, 2)));

        let secondary = |pos, pressed| egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Secondary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        view.render(vec![
            egui::Event::PointerMoved(second),
            secondary(second, true),
        ]);
        view.render(vec![secondary(second, false)]);
        let menu = view.render(Vec::new());
        let ascii = rendered_text_center(&menu, "复制 ASCII 视图");
        view.press(ascii);
        assert!(has_copied_text(&view.release(ascii), "A."));
        assert_eq!(view.span, Some((1, 2)));

        let pane = view.render(Vec::new());
        let copy = rendered_text_center(&pane, "复制 ▾");
        view.press(copy);
        view.release(copy);
        let menu = view.render(Vec::new());
        let hex = rendered_text_center(&menu, "复制 Hex");
        view.press(hex);
        assert!(has_copied_text(&view.release(hex), "41 80"));

        let pane = view.render(Vec::new());
        let tree_row = rendered_text_center(&pane, "truncated");
        view.render(vec![
            egui::Event::PointerMoved(tree_row),
            secondary(tree_row, true),
        ]);
        view.render(vec![secondary(tree_row, false)]);
        let menu = view.render(Vec::new());
        let hex = rendered_text_center(&menu, "复制 Hex");
        view.press(hex);
        assert!(has_copied_text(&view.release(hex), "41 80 5A"));
    }

    #[test]
    fn capture_metadata_initial_viewport_ends_on_complete_rows_at_detail_size() {
        let ctx = egui::Context::default();
        let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
        let session = source::from_capture(
            protocol_analyzer_core::Capture::from_bytes(
                include_bytes!("../../../cli/fixtures/analysis-demo.pcap").to_vec(),
            )
            .expect("the six-frame DNS fixture is valid"),
        );
        assert_eq!(session.packets.len(), 6, "use the native six-frame fixture");
        app.load(session, String::new());
        app.activate_frame(2);
        app.refresh_detail_snapshot();
        app.drawer_open = true;

        let render = |app: &mut Analyzer, events| {
            let mut metadata_scroll_id = None;
            let mut input = egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(360.0, 592.0))),
                events,
                ..Default::default()
            };
            input
                .viewports
                .entry(egui::ViewportId::ROOT)
                .or_default()
                .native_pixels_per_point = Some(2.0);
            let output = ctx.run(input, |ctx| {
                egui::CentralPanel::default()
                    .frame(panel_frame())
                    .show(ctx, |ui| {
                        metadata_scroll_id =
                            Some(ui.make_persistent_id(egui::Id::new("capture-metadata-scroll")));
                        app.inspector(ui);
                    });
            });
            (
                output,
                metadata_scroll_id.expect("capture metadata scroll area was rendered"),
            )
        };
        let (output, scroll_id) = render(&mut app, Vec::new());

        let metadata_keys = [
            "捕获时间",
            "段内时间",
            "采集段",
            "接口方向",
            "进程",
            "有效进程",
            "捕获范围",
        ];
        let mut visible_keys = Vec::new();
        for clipped in &output.shapes {
            let egui::Shape::Text(text) = &clipped.shape else {
                continue;
            };
            let key = text.galley.text();
            if !metadata_keys.contains(&key) {
                continue;
            }
            let bounds = text.galley.rect.translate(text.pos.to_vec2());
            if clipped.clip_rect.intersects(bounds) {
                assert!(
                    clipped.clip_rect.contains_rect(bounds),
                    "initial metadata row {key:?} is clipped at the viewport boundary: {bounds:?} vs {:?}",
                    clipped.clip_rect
                );
                visible_keys.push(key);
            }
        }
        visible_keys.sort_unstable();
        visible_keys.dedup();
        assert!(
            visible_keys.len() >= 4,
            "the bounded metadata viewport should retain several full rows: {visible_keys:?}"
        );
        let text_bounds = |needle: &str| {
            output.shapes.iter().find_map(|shape| match &shape.shape {
                egui::Shape::Text(text) if text.galley.text() == needle => {
                    Some(text.galley.rect.translate(text.pos.to_vec2()))
                }
                _ => None,
            })
        };
        let direction_bottom = text_bounds("接口方向")
            .expect("selected frame #3 exposes its interface metadata")
            .bottom();
        let flow_header_top = text_bounds("同流报文")
            .expect("the same-flow section is present")
            .top();
        let divider_y = output
            .shapes
            .iter()
            .filter_map(|shape| match &shape.shape {
                egui::Shape::LineSegment { points, .. }
                    if (points[0].y - points[1].y).abs() < f32::EPSILON
                        && (points[1].x - points[0].x).abs() > 300.0
                        && points[0].y >= direction_bottom
                        && points[0].y <= flow_header_top =>
                {
                    Some(points[0].y)
                }
                _ => None,
            })
            .min_by(f32::total_cmp)
            .expect("same-flow divider lies between metadata and its header");
        assert!(
            direction_bottom + 1.0 <= divider_y,
            "the divider must leave a clean gap below the final visible row: row bottom {direction_bottom}, divider {divider_y}"
        );
        assert!(
            output.shapes.iter().any(|shape| matches!(&shape.shape, egui::Shape::Text(text) if text.galley.text() == "捕获范围")),
            "later metadata remains in the scrollable content"
        );
        let mut scroll = egui::scroll_area::State::load(&ctx, scroll_id)
            .expect("capture metadata scroll state is persisted");
        scroll.offset.y = 60.0;
        scroll.store(&ctx, scroll_id);
        let (scrolled, _) = render(&mut app, Vec::new());
        assert!(
            scrolled.shapes.iter().any(|shape| match &shape.shape {
                egui::Shape::Text(text) if text.galley.text() == "捕获范围" => {
                    let bounds = text.galley.rect.translate(text.pos.to_vec2());
                    shape.clip_rect.contains_rect(bounds)
                }
                _ => false,
            }),
            "the last metadata row remains reachable by scrolling"
        );
    }

    #[test]
    fn narrow_selected_app_keeps_controls_and_long_ipv6_detail_inside_panes() {
        use protocol_analyzer_core::{
            pktap::{ProcessAttribution, ProcessIdentity},
            Observation, ObservedFrame, SourceMetadata,
        };
        let ctx = egui::Context::default();
        let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
        let mut session = Session::new_live(SourceMetadata {
            backend: "synthetic IPv6".into(),
            interface: None,
            clock: Some("realtime".into()),
        })
        .unwrap();
        let a = "2001:db8:1234:5678:abcd:ef01:2345:6789";
        let b = "2001:db8:5555:6666:aaaa:bbbb:cccc:dddd";
        let mut raw = vec![0x60, 0, 0, 0, 0, 8, 17, 64];
        for address in [a, b] {
            raw.extend(address.parse::<std::net::Ipv6Addr>().unwrap().octets());
        }
        raw.extend([0xFF, 0xFE, 0xD4, 0x31, 0, 8, 0, 0]);
        let application = ProcessIdentity {
            name: Some("com.example.very-long-network-process.for.selection-layout".into()),
            pid: Some(12345),
        };
        session
            .append_live_evidenced(
                (0..24)
                    .map(|ordinal| ObservedFrame {
                        observation: Observation {
                            timestamp_ticks: Some(1_700_000_000_321 + ordinal * 10),
                            ticks_per_second: Some(1000),
                            timestamp_offset_seconds: Some(0),
                            interface_id: 0,
                            section: 0,
                            linktype: 101,
                            original_len: raw.len() as u32,
                            data: raw.clone(),
                        },
                        attribution: Some(ProcessAttribution {
                            process: Some(application.clone()),
                            effective_process: None,
                        }),
                        direction: None,
                    })
                    .collect(),
            )
            .unwrap();
        app.load(session, String::new());
        app.set_scope(TrackScope::App(packet_app_key(&app.session, 0)));
        app.selection = Some((0.0, 0.999));
        app.rebuild_filter();
        app.activate_frame(0);
        app.refresh_detail_snapshot();
        assert_eq!(app.filtered_len(), 24);
        let render = |app: &mut Analyzer, width, details, events| {
            ctx.run(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(width, 460.0))),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default()
                        .frame(panel_frame())
                        .show(ctx, |ui| {
                            if details {
                                app.inspector(ui);
                            } else {
                                app.packet_list(ui);
                            }
                        });
                },
            )
        };
        let list_width = 274.0;
        let list = render(&mut app, list_width, false, Vec::new());
        let exact_text_box = |output: &egui::FullOutput, value: &str| {
            output.shapes.iter().find_map(|shape| match &shape.shape {
                egui::Shape::Text(text) if text.galley.text() == value && !text.galley.elided => {
                    let rect = text.galley.rect.translate(text.pos.to_vec2());
                    shape
                        .clip_rect
                        .expand(1.0)
                        .contains_rect(rect)
                        .then_some(rect)
                }
                _ => None,
            })
        };
        for label in ["导出选区…", "清除", "捕获时间", "帧号", "#24"] {
            let rect = exact_text_box(&list, label).unwrap_or_else(|| panic!("{label} must fit"));
            assert!(rect.right() <= list_width);
        }
        let recorded = Some(1_700_000_000_321_000_000);
        let (start, end) =
            crate::capture_clock::range_labels(recorded, (0.0, 0.999), 3, false).unwrap();
        let selected_range = exact_text_box(&list, &format!("{start}–{end}"))
            .expect("both selected bounds are visible");
        assert!(selected_range.right() <= list_width);
        let newest_recorded = app.session.packet_timestamp_ns(23);
        let clock = crate::capture_clock::format_local(newest_recorded, 3, false).unwrap();
        let time =
            exact_text_box(&list, &clock).expect("the captured local clock fits the data row");
        let frame = exact_text_box(&list, "#24").unwrap();
        assert!(time.right() < frame.left());
        assert!((time.center().y - frame.center().y).abs() < 1.0);

        // Render the actual deferred right panel at the application's compact
        // window size. The range spans two dates and is wider than two times.
        let root_range = (0.0, 86_400.999);
        let (root_start, root_end) =
            crate::capture_clock::range_labels(recorded, root_range, 3, false).unwrap();
        app.selection = Some(root_range);
        app.rebuild_filter();
        app.drawer_open = false;
        app.drawer_alive = false;
        app.initial_placement_pending = false;
        ctx.style_mut(|style| style.animation_time = 0.0);
        super::super::workbench_integration::set_packets(&ctx, app.session_generation, true);
        ctx.data_mut(|data| {
            data.insert_temp(
                egui::Id::new(("workbench-initial-page", app.session_generation)),
                true,
            )
        });
        let mut frame = eframe::Frame::_new_kittest();
        let screen = Rect::from_min_size(Pos2::ZERO, egui::vec2(780.0, 560.0));
        let root = ctx.run(
            egui::RawInput {
                screen_rect: Some(screen),
                ..Default::default()
            },
            |ctx| eframe::App::update(&mut app, ctx, &mut frame),
        );
        assert!(
            exact_text_box(&root, "返回条件").is_some(),
            "return to filter conditions must fit"
        );
        let right_area = Rect::from_min_max(egui::pos2(481.0, 0.0), screen.max);
        let scope_label = app.track_scope_label();
        let scope = root
            .shapes
            .iter()
            .find_map(|shape| match &shape.shape {
                egui::Shape::Text(text) if text.galley.text() == scope_label => {
                    let bounds = text.galley.rect.translate(text.pos.to_vec2());
                    (right_area.contains_rect(bounds)
                        && shape.clip_rect.expand(0.5).contains_rect(bounds))
                    .then_some(bounds)
                }
                _ => None,
            })
            .expect("there is a usable application scope caption in the right pane");
        assert!(
            scope.width() >= 70.0,
            "application scope squeezed to {scope:?}"
        );
        let locate_selection = exact_text_box(&root, "定位选区")
            .expect("selection focus action is shown in the timeline toolbar");
        assert!(
            locate_selection.right() < right_area.left(),
            "selection focus action should stay in the left timeline area: {locate_selection:?}"
        );
        for label in ["返回条件", "导出选区…", "清除", "捕获时间", "帧号", "#24"]
        {
            let bounds = exact_text_box(&root, label)
                .unwrap_or_else(|| panic!("missing {label} in the actual 780pt workspace"));
            assert!(right_area.contains_rect(bounds), "{label} {bounds:?}");
        }
        if let Some(bounds) = exact_text_box(&root, &format!("{root_start}–{root_end}")) {
            assert!(right_area.contains_rect(bounds));
        } else {
            for label in [&root_start, &root_end] {
                let bounds = exact_text_box(&root, label)
                    .unwrap_or_else(|| panic!("missing full selected bound: {label}"));
                assert!(right_area.contains_rect(bounds), "{label} {bounds:?}");
            }
        }
        assert_eq!(app.selection, Some(root_range));
        assert_eq!(app.filtered_len(), 24);
        app.selection = Some((0.0, 0.999));
        app.rebuild_filter();

        let wheel = egui::Event::MouseWheel {
            unit: egui::MouseWheelUnit::Point,
            delta: Vec2::new(0.0, -140.0),
            modifiers: egui::Modifiers::NONE,
        };
        render(
            &mut app,
            list_width,
            false,
            vec![egui::Event::PointerMoved(Pos2::new(130.0, 400.0)), wheel],
        );
        let scrolled = render(&mut app, list_width, false, Vec::new());
        assert!(exact_text_box(&scrolled, "#24").is_none());
        assert!(exact_text_box(&scrolled, "#15").is_some());

        let detail_width = 250.0;
        app.drawer_open = true;
        let detail = render(&mut app, detail_width, true, Vec::new());
        let source_endpoint = format!("[{a}]:65534");
        let destination_endpoint = format!("[{b}]:54321");
        let source_bounds = exact_text_box(&detail, &source_endpoint)
            .expect("the complete source endpoint remains readable");
        let destination_bounds = exact_text_box(&detail, &destination_endpoint)
            .expect("the complete destination endpoint remains readable");
        assert!(source_bounds.right() <= detail_width);
        assert!(destination_bounds.right() <= detail_width);
        assert!(
            destination_bounds.top() > source_bounds.top(),
            "source and destination remain separate, ordered rows"
        );
        assert!(source_bounds.height() > 14.0 || destination_bounds.height() > 14.0);
        let pointer = destination_bounds.center();
        let secondary = |pressed| egui::Event::PointerButton {
            pos: pointer,
            button: egui::PointerButton::Secondary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        render(
            &mut app,
            detail_width,
            true,
            vec![egui::Event::PointerMoved(pointer), secondary(true)],
        );
        render(&mut app, detail_width, true, vec![secondary(false)]);
        let menu = render(&mut app, detail_width, true, Vec::new());
        let copy = exact_text_box(&menu, "复制目的地址").expect("the endpoint copy menu fits");
        let pointer = copy.center();
        render(
            &mut app,
            detail_width,
            true,
            vec![egui::Event::PointerMoved(pointer), button(pointer, true)],
        );
        let copied = render(&mut app, detail_width, true, vec![button(pointer, false)]);
        assert!(copied.platform_output.commands.iter().any(|command| {
            matches!(command, egui::OutputCommand::CopyText(text) if text == &format!("[{b}]:54321"))
        }), "the clipboard gets the full address and port");
    }

    #[test]
    fn keyboard_and_sparse_tail_hit_use_captured_bytes_when_decoding_has_failed() {
        let mut view = TestInspector::new(
            Err("fixture decode failure".into()),
            Vec::new(),
            vec![b'X'; 1003],
            300.0,
        );
        view.render(Vec::new());
        let head = view.point(0, ByteLane::Hex);
        view.press(head);
        view.release(head);
        assert_eq!(view.span, Some((0, 1003)));
        let arrow = view.key(egui::Key::ArrowRight, egui::Modifiers::NONE);
        assert!(has_visible_selection(&arrow));
        assert_eq!(view.span, Some((1, 1)));
        let ending = view.key(egui::Key::End, egui::Modifiers::NONE);
        assert!(has_visible_selection(&ending));
        assert_eq!(view.span, Some((1002, 1)));
        assert!(view.state.first_byte > 900);
        let gap = &view.state.index.as_ref().unwrap().gaps[0];
        assert_eq!(
            (&gap.name[..], gap.offset, gap.len),
            ("未解析字节", 0, 1003)
        );
        let blank = view.point(1003, ByteLane::Ascii);
        view.press(blank);
        view.release(blank);
        assert_eq!(
            view.span,
            Some((1002, 1)),
            "blank cells in the final row do not hit a byte"
        );
        let tail = view.point(1001, ByteLane::Ascii);
        view.press(tail);
        view.release(tail);
        assert_eq!(view.span, Some((0, 1003)));
        assert_eq!(view.state.field, Some(0));
        view.key(egui::Key::ArrowLeft, egui::Modifiers::SHIFT);
        assert_eq!(
            view.span,
            Some((1000, 2)),
            "keyboard extension starts at the clicked byte"
        );
    }

    #[test]
    fn truncated_capture_detail_selects_only_bytes_present_in_the_file() {
        let ctx = egui::Context::default();
        let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
        let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/protocol_decode_cases.pcapng");
        app.load(source::open(&fixture).unwrap(), "合成截断样例".into());
        app.drawer_open = true;
        let run = |app: &mut Analyzer, events| {
            let mut state = None;
            let output = ctx.run(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(360.0, 480.0))),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default()
                        .frame(panel_frame())
                        .show(ctx, |ui| {
                            let state_id = ui.make_persistent_id("packet-inspector-state");
                            app.inspector(ui);
                            state = ui.data(|data| data.get_temp::<PacketInspector>(state_id));
                        });
                },
            );
            (output, state.unwrap())
        };
        for (index, captured, original, unknown_start, lane) in [
            (5, 10, 60, 6, ByteLane::Hex),
            (6, 28, 42, 26, ByteLane::Ascii),
        ] {
            app.selected = Some(index);
            app.selected_field = None;
            app.refresh_detail_snapshot();
            let detail = app.detail_snapshot.as_ref().unwrap();
            assert_eq!(detail.index, index);
            assert_eq!(detail.raw.as_ref().unwrap().len(), captured);
            assert_eq!(detail.original_len, original);

            let (output, state) = run(&mut app, Vec::new());
            let summary = format!("{captured} / {original}");
            assert!(
                output.shapes.iter().any(|shape| {
                    matches!(&shape.shape, egui::Shape::Text(text)
                    if text.galley.text() == summary && !text.galley.elided)
                }),
                "the detail header displays both byte counts"
            );
            let layout = state.byte_layout.unwrap();
            let byte_glyphs = output.shapes.iter().filter(|shape| {
                matches!(&shape.shape, egui::Shape::Text(text)
                    if text.pos.y >= layout.viewport.top()
                        && text.galley.text().chars().count() <= 2
                        && text.galley.job.sections[0].format.font_id.family == egui::FontFamily::Monospace)
            }).count();
            assert_eq!(
                byte_glyphs,
                captured * 2,
                "Hex and ASCII draw only the captured bytes"
            );

            let last = byte_point(layout, captured - 1, lane);
            let (clicked, state) = run(
                &mut app,
                vec![egui::Event::PointerMoved(last), button(last, true)],
            );
            assert!(
                has_visible_selection(&clicked),
                "the clicked byte expands and reveals its field immediately"
            );
            let unknown_span = (unknown_start, captured - unknown_start);
            assert_eq!(app.selected_field, Some(unknown_span));
            assert_eq!(highlighted_byte_cells(&clicked), unknown_span.1 * 2);
            let detail = app.detail_snapshot.as_ref().unwrap();
            let row = indexed_field(
                detail.fields.as_deref().unwrap(),
                state.index.as_ref().unwrap(),
                state.field.unwrap(),
            );
            assert_eq!(
                (row.name.as_str(), row.offset, row.len),
                ("未解析字节", unknown_start, captured - unknown_start)
            );
            run(&mut app, vec![button(last, false)]);
            let missing = byte_point(layout, captured, lane);
            run(
                &mut app,
                vec![egui::Event::PointerMoved(missing), button(missing, true)],
            );
            run(&mut app, vec![button(missing, false)]);
            assert_eq!(
                app.selected_field,
                Some(unknown_span),
                "an uncaptured offset cannot take the selection"
            );
        }
    }

    #[test]
    fn drag_at_viewport_edge_keeps_its_anchor_while_virtual_rows_scroll() {
        let mut view = TestInspector::new(
            Ok(vec![field("first", 0, 2)]),
            Vec::new(),
            vec![b'X'; 1003],
            300.0,
        );
        view.render(Vec::new());
        let first = view.point(1, ByteLane::Hex);
        view.press(first);
        let outside = Pos2::new(
            first.x,
            view.state.byte_layout.unwrap().viewport.bottom() + 8.0,
        );
        view.render(vec![egui::Event::PointerMoved(outside)]);
        let first_after_scroll = view.state.first_byte;
        let selected_length = view.span.unwrap().1;
        view.render(Vec::new());
        assert!(view.state.first_byte > first_after_scroll);
        assert!(view.span.unwrap().1 > selected_length);
        view.release(outside);
        let span = view.span;
        assert_eq!(span.unwrap().0, 1);
        view.render(Vec::new());
        assert_eq!(view.span, span);
        assert!(view.state.byte_drag.is_none());
    }

    #[test]
    fn udp_payload_and_uncertain_tail_have_distinct_selectable_rows() {
        let mut raw = 2u32.to_ne_bytes().to_vec();
        raw.extend([0x45, 0, 0, 50, 0, 0, 0x40, 0, 64, 17, 0, 0]);
        raw.extend([127, 0, 0, 1, 127, 0, 0, 1]);
        raw.extend([0x12, 0x34, 0, 53, 0, 30, 0xAB, 0xCD]);
        raw.extend([b'X'; 22]);
        raw.extend([0; 2]); // Bytes after the declared IPv4/UDP end.
        let fields = vec![
            field("UDP source port", 24, 2),
            field("UDP destination port", 26, 2),
        ];
        let layers = protocol_analyzer_core::inspect_frame_layers(0, &raw, &fields);
        let mut view = TestInspector::new(Ok(fields), layers, raw, 360.0);
        view.render(Vec::new());
        for (offset, name, expected_span) in [
            (28, "UDP length", (28, 2)),
            (31, "UDP checksum", (30, 2)),
            (53, "UDP payload", (32, 22)),
            (54, "未解析字节", (54, 2)),
        ] {
            let point = view.point(offset, ByteLane::Ascii);
            let selected = view.press(point);
            assert!(has_visible_selection(&selected));
            view.release(point);
            let decoded = view.fields.as_deref().unwrap();
            let index = view.state.index.as_ref().unwrap();
            let field = indexed_field(decoded, index, view.state.field.unwrap());
            assert_eq!(field.name, name);
            assert_eq!((field.offset, field.len), expected_span);
            assert_eq!(view.span, Some(expected_span));
            assert_eq!(highlighted_byte_cells(&selected), expected_span.1 * 2);
        }
    }

    #[test]
    fn selecting_a_field_reveals_its_hex_and_ascii_bytes() {
        let mut view = TestInspector::new(
            Ok(vec![field("UDP first", 128, 3), field("UDP alias", 128, 3)]),
            vec![layer(ProtocolKind::Udp, None, vec![0, 1])],
            vec![b'X'; 512],
            360.0,
        );
        view.render(Vec::new());
        let point = Pos2::new(105.0, 108.0);
        view.press(point);
        let jumped = view.release(point);
        view.width = 660.0;
        let resized = view.render(Vec::new());
        assert_eq!(view.span, Some((128, 3)));
        assert_eq!(
            view.state.field,
            Some(1),
            "the two rows share a span, but only the clicked row owns selection"
        );
        assert_eq!(view.state.row_width, 16);
        assert_eq!(
            view.state.first_byte, 128,
            "resizing preserves the visible byte anchor"
        );
        assert_eq!(
            highlighted_byte_cells(&jumped),
            6,
            "the narrow layout paints both copies of the selected span"
        );
        assert_eq!(
            highlighted_byte_cells(&resized),
            6,
            "the wide layout paints both copies of the selected span"
        );
        let hit = view.point(129, ByteLane::Ascii);
        view.press(hit);
        view.release(hit);
        assert_eq!(view.span, Some((128, 3)));
        assert_eq!(
            view.state.field,
            Some(0),
            "byte hits choose a stable row when aliases share the same byte span"
        );
    }
}
