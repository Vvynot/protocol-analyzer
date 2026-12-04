//! On-demand remote data; no local Session is synthesised for unloaded frames.
use super::*;
use crate::remote::range_view::{self, Data, Failure, Filter, Request, Scope};
use std::collections::{BTreeMap, VecDeque};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind { Overview, View, Rows, Detail }

#[derive(Default)]
struct Histogram {
    counts: BTreeMap<i128, u64>,
    next: Option<u64>,
    request: Option<Request>,
    received: bool,
}

pub(super) struct State {
    worker: range_view::RangeView,
    source: crate::remote::feed::SourceId,
    bounds: (i128, i128),
    view: (i128, i128),
    selection: Option<(i128, i128)>,
    draft_selection: Option<i128>,
    through: u64,
    latest_bounds: (i128, i128),
    latest_count: u64,
    following: bool,
    live: bool,
    connected: bool,
    protocol: String,
    src_ip: String,
    dst_ip: String,
    src_mac: String,
    dst_mac: String,
    applied: Filter,
    overview: Histogram,
    detail_graph: Histogram,
    rows: Vec<range_view::Row>,
    next_before: Option<u64>,
    before: Option<u64>,
    history: Vec<Option<u64>>,
    selected: Option<range_view::Row>,
    selected_snapshot: Option<u64>,
    detail: Option<range_view::Detail>,
    pan_origin: Option<(egui::Id, f32, (f64, f64))>,
    queue: VecDeque<(Kind, Request)>,
    inflight: Option<(Kind, Request)>,
    dirty: Option<Instant>,
    error: Option<String>,
}

impl State {
    pub(super) fn new(worker: range_view::RangeView, first: u64, last: u64, through: u64, live: bool) -> Result<Self, String> {
        if last < first { return Err("远端会话时间范围无效".into()); }
        let bounds = (i128::from(first), i128::from(last) + 1);
        let view = ((bounds.1 - 30_000_000_000).max(bounds.0), bounds.1);
        let source = worker.source().clone();
        Ok(Self { worker, source, bounds, view, selection: None, draft_selection: None,
            through, latest_bounds: bounds, latest_count: through, following: live, live, connected: true, protocol: String::new(), src_ip: String::new(),
            dst_ip: String::new(), src_mac: String::new(), dst_mac: String::new(), applied: Filter::default(),
            overview: Histogram::default(), detail_graph: Histogram::default(), rows: Vec::new(), next_before: None,
            before: None, history: Vec::new(), selected: None, selected_snapshot: None, detail: None,
            pan_origin: None, queue: VecDeque::new(),
            inflight: None, dirty: Some(Instant::now() - Duration::from_millis(250)), error: None })
    }
    pub(super) fn source(&self) -> &crate::remote::feed::SourceId { &self.source }
    pub(super) fn connected(&mut self, connected: bool) { self.connected = connected; }
    pub(super) fn refresh_source(&mut self, first: u64, last: u64, count: u64, live: bool) {
        if last < first { return; }
        let new_bounds = (i128::from(first), i128::from(last) + 1);
        if count < self.through {
            self.connected = false;
            self.error = Some("远端已提交帧数回退，保留此前快照；请重新加载来源。".into());
            return;
        }
        self.latest_bounds = new_bounds;
        self.latest_count = count;
        self.live = live;
        if self.following && self.inflight.is_none()
            && self.queue.is_empty() && self.dirty.is_none()
            && (count != self.through || new_bounds != self.bounds) {
            let span = self.view.1 - self.view.0;
            self.bounds = new_bounds;
            self.view = ((new_bounds.1 - span).max(new_bounds.0), new_bounds.1);
            self.through = count;
            self.invalidate(true);
        }
    }
    fn mark_dirty(&mut self) {
        self.invalidate(false);
    }
    fn histogram_matches(histogram: &Histogram, expected: &Request) -> bool {
        matches!((&histogram.request, expected),
            (Some(Request::Buckets { scope: old_scope, width_ns: old_width, .. }),
             Request::Buckets { scope, width_ns, .. }) if old_scope == scope && old_width == width_ns)
    }
    fn invalidate(&mut self, preserve_evidence: bool) {
        self.dirty = Some(Instant::now());
        self.rows.clear();
        if !preserve_evidence { self.selected = None; self.selected_snapshot = None; self.detail = None; }
        if !Self::histogram_matches(&self.overview, &self.buckets(self.bounds)) { self.overview = Histogram::default(); }
        if !Self::histogram_matches(&self.detail_graph, &self.buckets(self.view)) { self.detail_graph = Histogram::default(); }
        self.before = None; self.next_before = None; self.history.clear();
        self.queue.clear(); self.error = None;
    }
    fn scope(&self, range: (i128, i128)) -> Scope {
        Scope { through_id: self.through, start_ns: range.0, end_ns: range.1, filter: self.applied.clone() }
    }
    fn buckets(&self, range: (i128, i128)) -> Request {
        Request::Buckets { scope: self.scope(range), width_ns: ((range.1 - range.0 + 127) / 128).max(1), after_id: None }
    }
    fn rows_request(&self) -> Request {
        Request::Rows { scope: self.scope(self.selection.unwrap_or(self.view)), before_id: self.before, limit: 64 }
    }
    fn submit(&mut self, kind: Kind, request: Request, ctx: &egui::Context) {
        match self.worker.submit(request.clone(), ctx) {
            Ok(_) => self.inflight = Some((kind, request)),
            Err(error) => { self.inflight = None; self.error = Some(error); }
        }
    }
    fn schedule(&mut self, ctx: &egui::Context) {
        self.queue.clear();
        let view = self.buckets(self.view);
        if !self.detail_graph.received || !Self::histogram_matches(&self.detail_graph, &view) {
            self.queue.push_back((Kind::View, view));
        }
        self.queue.push_back((Kind::Rows, self.rows_request()));
        let overview = self.buckets(self.bounds);
        if !self.overview.received || !Self::histogram_matches(&self.overview, &overview) {
            self.queue.push_back((Kind::Overview, overview));
        }
        if let Some((kind, request)) = self.queue.pop_front() { self.submit(kind, request, ctx); }
        self.dirty = None;
    }
    fn poll(&mut self, ctx: &egui::Context) {
        if let Some(page) = self.worker.take() {
            let Some((kind, request)) = self.inflight.take() else { return; };
            if page.source != self.source || page.request != request || self.dirty.is_some() { return; }
            match page.result {
                Err(Failure::Unsupported) => { self.error = Some("远端未能执行范围查询；没有自动读取完整录制。".into()); self.queue.clear(); }
                Err(Failure::Failed(error)) => { self.error = Some(error); self.queue.clear(); }
                Ok(Data::Buckets(data)) if matches!(kind, Kind::Overview | Kind::View) => {
                    let histogram = if kind == Kind::Overview { &mut self.overview } else { &mut self.detail_graph };
                    if let Request::Buckets { after_id: None, .. } = &request { histogram.counts.clear(); }
                    for bucket in data.buckets {
                        let total = histogram.counts.entry(bucket.start_ns).or_default();
                        let Some(next) = total.checked_add(bucket.count) else {
                            self.error = Some("远端时间桶计数溢出，未显示为完整结果。".into());
                            self.queue.clear();
                            return;
                        };
                        *total = next;
                    }
                    histogram.next = data.next_after_id; histogram.received = true; histogram.request = Some(request);
                }
                Ok(Data::Rows(data)) if kind == Kind::Rows => {
                    self.rows = data.rows; self.next_before = data.next_before_id;
                }
                Ok(Data::Detail(detail)) if kind == Kind::Detail => {
                    let request_matches = matches!(&request, Request::Detail { through_id, packet_id }
                        if self.selected_snapshot == Some(*through_id)
                            && self.selected.as_ref().is_some_and(|row| row.packet_id == *packet_id));
                    let valid = self.selected.as_ref().is_some_and(|row| {
                        request_matches && row.packet_id == detail.row.packet_id && row.time_ns == detail.row.time_ns
                            && row.linktype == detail.row.linktype && row.captured_len == detail.row.captured_len
                            && row.original_len == detail.row.original_len && detail.raw.len() == row.captured_len as usize
                    });
                    if valid { self.detail = Some(detail); } else { self.detail = None; self.error = Some("远端详情与所选快照不一致，未显示原始字节。".into()); }
                }
                _ => { self.error = Some("远端响应类型与请求不符。".into()); self.queue.clear(); }
            }
            if self.inflight.is_none() { if let Some((kind, request)) = self.queue.pop_front() { self.submit(kind, request, ctx); } }
        }
        if self.connected && self.dirty.is_some_and(|since| since.elapsed() >= Duration::from_millis(180)) {
            self.schedule(ctx);
        } else if self.connected && self.dirty.is_some() {
            ctx.request_repaint_after(Duration::from_millis(180));
        }
    }
    fn seconds(&self, ns: i128) -> f64 { (ns - self.bounds.0) as f64 / 1e9 }
    fn range_seconds(&self, range: (i128, i128)) -> (f64, f64) { (self.seconds(range.0), self.seconds(range.1)) }
    fn from_seconds(&self, range: (f64, f64)) -> (i128, i128) {
        let start = (self.bounds.0 + (range.0 * 1e9).round() as i128).clamp(self.bounds.0, self.bounds.1 - 1);
        let end = self.bounds.0 + (range.1 * 1e9).round() as i128;
        (start, end.clamp(start + 1, self.bounds.1))
    }
    fn chart(&mut self, ui: &mut egui::Ui, overview: bool) {
        let (rect, response) = ui.allocate_exact_size(egui::vec2(ui.available_width(), if overview { 88.0 } else { 150.0 }), egui::Sense::click_and_drag());
        let painter = ui.painter_at(rect); painter.rect_filled(rect, 4, theme::PAPER);
        let range = if overview { self.bounds } else { self.view };
        let histogram = if overview { &self.overview } else { &self.detail_graph };
        let max = histogram.counts.values().copied().max().unwrap_or(1).max(1) as f32;
        let span = (range.1 - range.0).max(1) as f64;
        for (&t, &count) in &histogram.counts {
            let x = rect.left() + ((t - range.0) as f64 / span) as f32 * rect.width();
            let h = (count as f32 / max) * (rect.height() - 24.0);
            painter.line_segment([egui::pos2(x, rect.bottom() - 8.0), egui::pos2(x, rect.bottom() - 8.0 - h)], Stroke::new(2.0, theme::ACCENT));
        }
        let caption = if !histogram.received { "等待范围数据" } else if histogram.next.is_some() { "部分时间桶 · 尚未扫描完全" } else { "报文总量 · 已扫描该快照" };
        painter.text(rect.left_top() + egui::vec2(8.0, 6.0), egui::Align2::LEFT_TOP, caption, egui::FontId::proportional(12.0), theme::MUTED);
        if overview {
            let x = |t: i128| rect.left() + ((t - range.0) as f64 / span) as f32 * rect.width();
            painter.rect_stroke(Rect::from_min_max(egui::pos2(x(self.view.0), rect.top()), egui::pos2(x(self.view.1), rect.bottom())), 0, Stroke::new(1.5, theme::ACCENT), egui::StrokeKind::Inside);
            if response.clicked() { if let Some(pos) = response.interact_pointer_pos() {
                let center = range.0 + (f64::from((pos.x - rect.left()) / rect.width()).clamp(0.0, 1.0) * span) as i128;
                let width = self.view.1 - self.view.0; let left = (center - width / 2).clamp(self.bounds.0, (self.bounds.1 - width).max(self.bounds.0));
                self.view = (left, (left + width).min(self.bounds.1)); self.following = false; self.mark_dirty();
            }}
        } else {
            if let Some((a,b)) = self.selection {
                let x = |t: i128| rect.left() + ((t - range.0) as f64 / span) as f32 * rect.width();
                let left = x(a.max(range.0)).clamp(rect.left(), rect.right()); let right = x(b.min(range.1)).clamp(rect.left(), rect.right());
                if right > left { painter.rect_filled(Rect::from_min_max(egui::pos2(left,rect.top()),egui::pos2(right,rect.bottom())), 0, theme::SELECTION); }
            }
            let to_time = |x: f32| range.0 + (f64::from((x - rect.left()) / rect.width()).clamp(0.0,1.0) * span) as i128;
            if response.drag_started_by(egui::PointerButton::Primary) {
                self.draft_selection = ui.input(|input| input.pointer.press_origin()).map(|p| to_time(p.x));
            }
            if response.drag_stopped_by(egui::PointerButton::Primary) {
                if let (Some(a), Some(p)) = (self.draft_selection.take(), response.interact_pointer_pos()) {
                    let b = to_time(p.x); self.selection = (a != b).then_some((a.min(b),a.max(b))); self.following = false; self.mark_dirty();
                }
            }
            if self.draft_selection.is_none() {
                let bounds = (0.0, self.seconds(self.bounds.1)); let view = self.range_seconds(self.view);
                let next = timeline_ui::detail_navigation_input(ui, &response, rect, true).and_then(|gesture| match gesture {
                    DetailGesture::Zoom { fraction, factor } if self.pan_origin.is_none() => {
                        let anchor = view.0 + fraction * (view.1 - view.0);
                        Some(navigation::zoom(view, anchor, factor, bounds))
                    }
                    DetailGesture::Pan { fraction } if self.pan_origin.is_none() =>
                        Some(navigation::pan_in(view, fraction * (view.1 - view.0), bounds)),
                    DetailGesture::Drag { owner, start_x, x, width, released } => {
                        if let Some(start) = start_x { self.pan_origin = Some((owner, start, view)); }
                        let next = self.pan_origin.filter(|(id, _, _)| *id == owner).and_then(|(_, start, initial)| {
                            x.filter(|_| width.is_finite() && width > 0.0).map(|x| {
                                let delta = -f64::from(x - start) / f64::from(width) * (initial.1 - initial.0);
                                navigation::pan_in(initial, delta, bounds)
                            })
                        });
                        if released { self.pan_origin = None; }
                        next
                    }
                    _ => None,
                });
                if let Some(next) = next { let mapped = self.from_seconds(next); if mapped != self.view { self.view = mapped; self.following = false; self.mark_dirty(); } }
            }
        }
    }
    fn continue_histogram(&mut self, kind: Kind, ctx: &egui::Context) {
        let histogram = if kind == Kind::Overview { &self.overview } else { &self.detail_graph };
        if let (Some(cursor), Some(Request::Buckets { scope, width_ns, .. })) = (histogram.next, histogram.request.clone()) {
            self.queue.clear(); self.submit(kind, Request::Buckets { scope, width_ns, after_id: Some(cursor) }, ctx);
        }
    }
    pub(super) fn show(&mut self, ctx: &egui::Context) {
        self.poll(ctx);
        let width = ctx.available_rect().width();
        egui::SidePanel::right("remote-range-results").resizable(false).exact_width(width * 0.382)
            .frame(egui::Frame::new().fill(theme::PAPER).inner_margin(egui::Margin::symmetric(12,12)))
            .show(ctx, |ui| {
                theme::section_title(ui, "筛选与报文");
                ui.label("筛选条件为精确匹配");
                egui::Grid::new("remote-range-filter").num_columns(2).show(ui, |ui| {
                    for (label, value) in [("协议", &mut self.protocol), ("源 IP", &mut self.src_ip), ("目标 IP", &mut self.dst_ip), ("源 MAC", &mut self.src_mac), ("目标 MAC", &mut self.dst_mac)] {
                        ui.label(label); if ui.add(egui::TextEdit::singleline(value).desired_width(ui.available_width().min(200.0))).changed() { self.following = false; } ui.end_row();
                    }
                });
                ui.horizontal(|ui| {
                    if ui.button("应用筛选").clicked() {
                        let optional = |v: &str| { let s = v.trim(); (!s.is_empty()).then(|| s.to_owned()) };
                        self.applied = Filter { protocol: optional(&self.protocol), source_ip: optional(&self.src_ip), destination_ip: optional(&self.dst_ip), source_mac: optional(&self.src_mac), destination_mac: optional(&self.dst_mac) };
                        self.mark_dirty();
                    }
                    if ui.button("清除").clicked() {
                        self.protocol.clear(); self.src_ip.clear(); self.dst_ip.clear(); self.src_mac.clear(); self.dst_mac.clear(); self.applied = Filter::default(); self.mark_dirty();
                    }
                });
                ui.separator(); ui.label("报文 · 按采集序号倒序");
                let mut chosen = None;
                egui::ScrollArea::vertical().id_salt("remote-range-rows").max_height((ui.available_height() * 0.53).max(80.0))
                    .show_rows(ui, 22.0, self.rows.len(), |ui, visible| {
                        for i in visible {
                            let row = &self.rows[i];
                            let response = ui.selectable_label(self.selected.as_ref().is_some_and(|s| s.packet_id == row.packet_id), format!("#{}  {}  {}", row.packet_id, row.protocol, row.summary));
                            #[cfg(test)]
                            {
                                let hit = (response.rect.intersect(ui.clip_rect()), response.hovered(), response.clicked(), response.enabled());
                                ui.ctx().data_mut(|data| data.insert_temp(egui::Id::new(("remote-range-row-hit", row.packet_id)), hit));
                            }
                            if response.clicked() {
                                chosen = Some(i);
                            }
                        }
                    });
                if let Some(i) = chosen {
                    let row = self.rows[i].clone();
                    let packet_id = row.packet_id;
                    self.selected = Some(row); self.selected_snapshot = Some(self.through); self.detail = None;
                    if let Some((kind, request)) = self.inflight.take() {
                        if kind != Kind::Detail { self.queue.push_front((kind, request)); }
                    }
                    self.submit(Kind::Detail, Request::Detail { through_id: self.through, packet_id }, ctx);
                }
                ui.horizontal(|ui| {
                    if ui.add_enabled(!self.history.is_empty(), egui::Button::new("上一页")).clicked() {
                        self.following = false; self.before = self.history.pop().unwrap(); self.rows.clear(); self.submit(Kind::Rows, self.rows_request(), ctx);
                    }
                    if ui.add_enabled(self.next_before.is_some(), egui::Button::new("下一页")).clicked() {
                        self.following = false;
                        if self.history.len() == 64 { self.history.remove(0); }
                        self.history.push(self.before); self.before = self.next_before; self.rows.clear(); self.submit(Kind::Rows, self.rows_request(), ctx);
                    }
                });
                if let Some(detail) = &self.detail {
                    ui.separator();
                    if let Some(snapshot) = self.selected_snapshot {
                        ui.strong(format!("报文 #{} · {} 字节 · 快照至 #{snapshot}", detail.row.packet_id, detail.raw.len()));
                    } else {
                        ui.strong(format!("报文 #{} · {} 字节 · 快照信息不可用", detail.row.packet_id, detail.raw.len()));
                    }
                    if detail.truncated_fields { ui.label("字段列表不完整"); }
                    egui::ScrollArea::vertical().id_salt("remote-range-fields").max_height(110.0).show(ui, |ui| {
                        for field in &detail.fields { ui.label(format!("{} · 偏移 {} · 长度 {}", field.name, field.offset, field.len)); }
                    });
                    let lines = detail.raw.len().div_ceil(16);
                    egui::ScrollArea::vertical().id_salt("remote-range-hex").max_height(160.0)
                        .show_rows(ui, 18.0, lines, |ui, visible| {
                            use std::fmt::Write as _;
                            for row in visible {
                                let offset = row * 16;
                                let mut line = String::with_capacity(64);
                                let _ = write!(line, "{offset:06x}  ");
                                for byte in &detail.raw[offset..(offset + 16).min(detail.raw.len())] {
                                    let _ = write!(line, "{byte:02x} ");
                                }
                                ui.monospace(line);
                            }
                        });
                }
            });
        egui::CentralPanel::default().frame(egui::Frame::new().fill(theme::CANVAS).inner_margin(egui::Margin::symmetric(12,12))).show(ctx, |ui| {
            ui.horizontal(|ui| {
                theme::section_title(ui, "远端时间轴");
                ui.label(format!("快照至 #{}", self.through));
                if self.live && ui.selectable_label(self.following, "跟随最新").clicked() {
                    self.following = true;
                    let span = self.view.1 - self.view.0;
                    self.bounds = self.latest_bounds;
                    self.through = self.latest_count;
                    self.view = ((self.bounds.1 - span).max(self.bounds.0), self.bounds.1);
                    self.selection = None;
                    self.mark_dirty();
                }
                if self.selection.is_some() && ui.button("清除选区").clicked() { self.selection = None; self.mark_dirty(); }
            });
            if !self.connected { ui.colored_label(theme::ALERT, "连接中断 · 保留上次已读取的快照"); }
            if let Some(error) = &self.error { ui.colored_label(theme::ERROR, error); }
            ui.label(format!("总览 · {:.3}–{:.3} 秒", self.seconds(self.bounds.0), self.seconds(self.bounds.1)));
            self.chart(ui, true);
            if self.overview.next.is_some() && ui.button("继续读取总览统计").clicked() { self.continue_histogram(Kind::Overview, ctx); }
            ui.add_space(8.0);
            ui.label(format!("视窗 · {:.3}–{:.3} 秒", self.seconds(self.view.0), self.seconds(self.view.1)));
            self.chart(ui, false);
            if self.detail_graph.next.is_some() && ui.button("继续读取视窗统计").clicked() { self.continue_histogram(Kind::View, ctx); }
            ui.weak("统计按报文总量展示；拖动视窗框选范围，横向滚动平移，滚轮或双指缩放。");
        });
        if self.dirty.is_some() && self.connected { ctx.request_repaint_after(Duration::from_millis(180)); }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use serde_json::{json, Value};

    fn mock_row(id: u64) -> Value {
        json!({"packet_id":id.to_string(),"time_ns":"100000000000", "linktype":1,
            "captured_len":2,"original_len":2,"protocol":"UDP","summary":"fixture",
            "source_mac":null,"destination_mac":null,"source_ip":"192.0.2.1","destination_ip":"192.0.2.2"})
    }
    fn mock_state() -> (State, Arc<Mutex<Vec<Value>>>) {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let out = Arc::clone(&seen);
        let rpc = Arc::new(move |value: Value| {
            let op = value["op"].as_str().unwrap().to_owned();
            out.lock().unwrap().push(value.clone());
            let snapshot = value["through_id"].clone();
            match op.as_str() {
                "range_buckets" => Ok(json!({"buckets":[], "next_after_id":null, "snapshot_last_id":snapshot})),
                "range_rows" if value["before_id"].is_null() => Ok(json!({"rows":(37..=100).rev().map(mock_row).collect::<Vec<_>>(), "next_before_id":"37", "snapshot_last_id":snapshot})),
                "range_rows" => Ok(json!({"rows":(1..37).rev().map(mock_row).collect::<Vec<_>>(), "next_before_id":null, "snapshot_last_id":snapshot})),
                "packet" => { let id = value["packet_id"].as_str().unwrap().parse::<u64>().unwrap(); Ok(json!({"row":mock_row(id),"raw_hex":"beef","fields":[{"name":"fixture","offset":0,"len":2}],"truncated_fields":false})) },
                _ => Err("unexpected request".into()),
            }
        });
        let source = crate::remote::feed::SourceId { host: "test".into(), profile: "正式", session: "s1".into(), interface: "fixture".into() };
        let worker = range_view::RangeView::mock(source, rpc).unwrap();
        (State::new(worker, 1_000_000_000, 101_000_000_000, 100, true).unwrap(), seen)
    }

    #[test]
    fn normal_range_render_uses_only_bounded_requests_and_recent_view() {
        let (mut state, seen) = mock_state();
        assert_eq!(state.view, (71_000_000_001, 101_000_000_001));
        let ctx = egui::Context::default();
        let until = Instant::now() + Duration::from_secs(3);
        loop {
            let _ = ctx.run(egui::RawInput { screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1280.0,800.0))), ..Default::default() }, |ctx| state.show(ctx));
            if seen.lock().unwrap().len() >= 3 && state.inflight.is_none() && state.queue.is_empty() { break; }
            assert!(Instant::now() < until, "bounded mock queries did not complete: {:?}", state.error);
            std::thread::sleep(Duration::from_millis(2));
        }
        let ops = seen.lock().unwrap();
        assert_eq!(ops.iter().filter(|v| v["op"] == "range_buckets").count(), 2);
        assert_eq!(ops.iter().filter(|v| v["op"] == "range_rows").count(), 1);
        assert!(!ops.iter().any(|v| v["op"] == "frames"));
        assert!(state.overview.received && state.detail_graph.received);
    }

    #[test]
    fn range_filters_paging_and_verified_detail_use_bounded_requests() {
        fn frame(ctx: &egui::Context, state: &mut State, events: Vec<egui::Event>) -> egui::FullOutput {
            ctx.run(egui::RawInput { screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1280.0,800.0))), events, ..Default::default() }, |ctx| state.show(ctx))
        }
        fn click(ctx: &egui::Context, state: &mut State, text: &str) {
            let output = frame(ctx, state, Vec::new());
            let row_id = text.strip_prefix('#').and_then(|s| s.split_whitespace().next()).and_then(|s| s.parse::<u64>().ok());
            let row_state = |number| ctx.data(|data| data.get_temp::<(Rect, bool, bool, bool)>(egui::Id::new(("remote-range-row-hit", number))));
            let point = if let Some(number) = row_id {
                let (rect, _, _, enabled) = row_state(number)
                    .unwrap_or_else(|| panic!("missing visible row {number}"));
                assert!(rect.is_positive(), "row {number} must have an unclipped hit target");
                assert!(enabled, "row {number} must be enabled");
                rect.center()
            } else {
                output.shapes.iter().find_map(|shape| {
                    let egui::Shape::Text(label) = &shape.shape else { return None; };
                    let rect = label.galley.rect.translate(label.pos.to_vec2());
                    (label.galley.text() == text && shape.clip_rect.contains(rect.center())).then(|| rect.center())
                }).unwrap_or_else(|| panic!("missing visible control {text}"))
            };
            let event = |pressed| egui::Event::PointerButton { pos: point, button: egui::PointerButton::Primary, pressed, modifiers: egui::Modifiers::NONE };
            let _ = frame(ctx, state, vec![egui::Event::PointerMoved(point)]);
            if let Some(number) = row_id {
                let (rect, hovered, clicked, enabled) = row_state(number).unwrap();
                assert!(hovered, "row {number} not hovered at {point:?}: rect={rect:?}, clicked={clicked}, enabled={enabled}");
            }
            let _ = frame(ctx, state, vec![event(true)]);
            let _ = frame(ctx, state, vec![event(false)]);
            if let Some(number) = row_id {
                let (rect, hovered, clicked, enabled) = row_state(number).unwrap();
                assert!(clicked, "row {number} did not click at {point:?}: rect={rect:?}, hovered={hovered}, enabled={enabled}");
            }
        }
        fn wait(ctx: &egui::Context, state: &mut State, stage: &str, done: impl Fn(&State) -> bool) {
            let deadline = Instant::now() + Duration::from_secs(3);
            loop {
                let _ = frame(ctx, state, Vec::new());
                if done(state) { break; }
                assert!(Instant::now() < deadline, "mock UI timeout at {stage}: error={:?}, rows={}, next={:?}, selected={:?}, pending={}, queued={}, dirty={}",
                    state.error, state.rows.len(), state.next_before, state.selected.as_ref().map(|row| row.packet_id),
                    state.inflight.is_some(), state.queue.len(), state.dirty.is_some());
                std::thread::sleep(Duration::from_millis(2));
            }
        }
        let (mut state, seen) = mock_state();
        let ctx = egui::Context::default();
        wait(&ctx, &mut state, "initial rows", |s| s.rows.len() == 64 && s.inflight.is_none() && s.queue.is_empty());
        state.protocol = "UDP".into(); state.src_ip = "192.0.2.1".into(); state.dst_ip = "192.0.2.2".into();
        click(&ctx, &mut state, "应用筛选");
        wait(&ctx, &mut state, "filtered rows", |s| s.rows.len() == 64 && s.inflight.is_none() && s.queue.is_empty() && s.dirty.is_none());
        assert!(seen.lock().unwrap().iter().any(|v| v["op"] == "range_rows" && v["filter"]["protocol"] == "UDP" && v["filter"]["source_ip"] == "192.0.2.1" && v["filter"]["destination_ip"] == "192.0.2.2"));
        click(&ctx, &mut state, "下一页");
        wait(&ctx, &mut state, "next page", |s| s.rows.first().is_some_and(|row| row.packet_id == 36));
        click(&ctx, &mut state, "#36  UDP  fixture");
        wait(&ctx, &mut state, "verified detail", |s| s.detail.is_some());
        assert_eq!(state.detail.as_ref().unwrap().raw, [0xbe, 0xef]);
        assert_eq!(state.selected_snapshot, Some(100));
        assert!(!seen.lock().unwrap().iter().any(|v| v["op"] == "frames"));
    }

    #[test]
    fn pan_and_selection_preserve_matching_histograms_and_live_detail() {
        let (mut state, _) = mock_state();
        state.dirty = None;
        state.overview.received = true;
        state.overview.request = Some(state.buckets(state.bounds));
        state.detail_graph.received = true;
        state.detail_graph.request = Some(state.buckets(state.view));
        state.selection = Some((state.view.0, state.view.1 - 1));
        state.mark_dirty();
        assert!(state.overview.received && state.detail_graph.received, "selection changes only row scope");
        state.view.0 += 1_000_000_000;
        state.mark_dirty();
        assert!(state.overview.received && !state.detail_graph.received, "pan retains only the unchanged overview");
        state.dirty = None;
        state.selection = None;
        let row = range_view::Row { packet_id: 99, time_ns: 100_000_000_000, linktype: 1, captured_len: 1, original_len: 1,
            protocol: "UDP".into(), summary: "fixture".into(), source_mac: None, destination_mac: None, source_ip: None, destination_ip: None };
        state.selected = Some(row.clone()); state.selected_snapshot = Some(100);
        state.detail = Some(range_view::Detail { row, raw: vec![42], fields: Vec::new(), truncated_fields: false });
        state.refresh_source(1_000_000_000, 102_000_000_000, 101, true);
        assert_eq!(state.through, 101);
        assert_eq!(state.selected_snapshot, Some(100));
        assert_eq!(state.detail.as_ref().unwrap().raw, [42]);
        assert!(state.following);
    }

    #[test]
    fn nanosecond_boundary_clamps_without_panicking() {
        let (mut state, _) = mock_state();
        state.bounds = (50, 51);
        assert_eq!(state.from_seconds((100.0, 200.0)), (50, 51));
        assert_eq!(state.from_seconds((-100.0, -50.0)), (50, 51));
    }
}
