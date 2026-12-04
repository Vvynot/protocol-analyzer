use super::*;
use protocol_analyzer_core::{inspect_transport, DnsKey, DnsStatus, DnsTracker, TransportFlowKey};
use std::{collections::BTreeMap, time::Duration};

const FRAME_LIMIT: usize = 512;
const BYTE_LIMIT: usize = 4 * 1024 * 1024;
const FRAME_BYTES: usize = 128 * 1024;
const EVIDENCE_LIMIT: usize = 64;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(in crate::analyzer) enum AnalysisMode {
    #[default]
    Packets,
    Connections,
    Processes,
    Transactions,
    Diagnostics,
}

impl AnalysisMode {
    pub(in crate::analyzer) fn label(self) -> &'static str {
        match self {
            Self::Packets => "报文",
            Self::Connections => "连接",
            Self::Processes => "进程",
            Self::Transactions => "事务",
            Self::Diagnostics => "诊断",
        }
    }
}

#[derive(Clone, Default)]
pub(in crate::analyzer) struct AnalysisPage {
    pub(in crate::analyzer) rows: Arc<[AnalysisRow]>,
    pub(in crate::analyzer) examined: usize,
    pub(in crate::analyzer) total: usize,
    pub(in crate::analyzer) pending: bool,
    pub(in crate::analyzer) limited: bool,
    pub(in crate::analyzer) through: Option<usize>,
}

#[derive(Clone, PartialEq)]
struct Scope {
    generation: u64,
    query: FrameQuery,
    range: (f64, f64),
    selected_range: bool,
    revision: source::DataRevision,
    replay: Option<IndexedReplay>,
}

impl Scope {
    fn new(generation: u64, request: &PacketListRequest) -> Self {
        Self {
            generation,
            query: request.query.clone(),
            range: request.range,
            selected_range: request.selection,
            revision: request.revision,
            replay: request.replay,
        }
    }
}

#[derive(Clone)]
pub(in crate::analyzer) struct AnalysisRow {
    pub(in crate::analyzer) primary: String,
    pub(in crate::analyzer) secondary: String,
    pub(in crate::analyzer) evidence_count: usize,
    payload: Arc<AnalysisObject>,
}

#[derive(PartialEq, Eq)]
enum ObjectId {
    Flow(TransportFlowKey),
    Process(Option<source::AppKey>),
    Dns(usize),
    Diagnostic(usize, &'static str),
}

struct AnalysisObject {
    id: ObjectId,
    mode: AnalysisMode,
    scope: Arc<Scope>,
    detail: String,
    evidence: Vec<(usize, &'static str)>,
}

#[derive(Default)]
struct Group {
    count: usize,
    evidence: Vec<(usize, &'static str)>,
    last_process_id: Option<usize>,
    process_roles: u8,
}

impl Group {
    fn note(&mut self, id: usize, kind: &'static str) {
        self.count += 1;
        if self.evidence.len() < EVIDENCE_LIMIT {
            self.evidence.push((id, kind));
        }
    }

    fn note_process(&mut self, id: usize, effective: bool) {
        self.process_roles |= if effective { 2 } else { 1 };
        if self.last_process_id == Some(id) {
            if let Some(last) = self.evidence.last_mut().filter(|row| row.0 == id) {
                last.1 = "捕获及有效进程归属";
            }
        } else {
            self.note(
                id,
                if effective {
                    "有效进程归属"
                } else {
                    "捕获进程归属"
                },
            );
            self.last_process_id = Some(id);
        }
    }
}

#[derive(Default)]
struct Connection {
    forward: usize,
    reverse: usize,
    same_endpoint: usize,
    group: Group,
}

struct DnsEvent {
    key: DnsKey,
    focus: usize,
    status: Option<DnsStatus>,
    evidence: Vec<(usize, &'static str)>,
}

struct Diagnostic {
    id: usize,
    label: &'static str,
    detail: String,
}

struct Scan {
    candidates: Vec<usize>,
    examined: usize,
    bytes: usize,
    skipped_raw: usize,
    connections: BTreeMap<TransportFlowKey, Connection>,
    processes: BTreeMap<Option<source::AppKey>, Group>,
    dns: DnsTracker,
    transactions: Vec<DnsEvent>,
    diagnostics: Vec<Diagnostic>,
}

impl Scan {
    fn new(mut ids: Vec<usize>) -> Self {
        // DNS tracking uses the same arrival order as the CLI, even when
        // the workbench lists by timestamp or newest first.
        ids.sort_unstable();
        Self {
            candidates: ids,
            examined: 0,
            bytes: 0,
            skipped_raw: 0,
            connections: BTreeMap::new(),
            processes: BTreeMap::new(),
            dns: DnsTracker::new(FRAME_LIMIT),
            transactions: Vec::new(),
            diagnostics: Vec::new(),
        }
    }

    fn advance(&mut self, session: &Session) -> bool {
        let deadline = std::time::Instant::now() + Duration::from_millis(3);
        for _ in 0..32 {
            let Some(&id) = self.candidates.get(self.examined) else {
                return true;
            };
            if std::time::Instant::now() >= deadline {
                return false;
            }
            self.examined += 1;
            self.observe(session, id);
        }
        self.examined == self.candidates.len()
    }

    fn observe(&mut self, session: &Session, id: usize) {
        let Some(packet) = session.packets.get(id) else {
            return;
        };
        let attribution = session.attribution(id).unwrap_or_default();
        let mut known = false;
        for (effective, identity) in [
            (false, attribution.process),
            (true, attribution.effective_process),
        ] {
            if let Some(identity) =
                identity.filter(|identity| identity.pid.is_some() || identity.name.is_some())
            {
                known = true;
                let key = source::AppKey {
                    effective: false,
                    pid: identity.pid,
                    name: identity.name,
                };
                self.processes
                    .entry(Some(key))
                    .or_default()
                    .note_process(id, effective);
            }
        }
        if !known {
            self.processes.entry(None).or_default().note(id, "归属未知");
        }
        let captured = session.captured_len(id);
        if let Some(len) = captured.filter(|&len| len < packet.original_len as usize) {
            self.diagnostics.push(Diagnostic {
                id,
                label: "捕获截断",
                detail: format!(
                    "已捕获 {len} 字节，记录原始长度为 {} 字节。",
                    packet.original_len
                ),
            });
        }
        if packet.protocol.starts_with("Malformed") {
            self.diagnostics.push(Diagnostic {
                id,
                label: "协议部分解析",
                detail: packet.info.to_string(),
            });
        }
        if !matches!(packet.protocol.as_str(), "TCP" | "UDP") {
            return;
        }
        let Some(len) = captured else {
            self.skipped_raw += 1;
            return;
        };
        if len > FRAME_BYTES || len > BYTE_LIMIT.saturating_sub(self.bytes) {
            self.skipped_raw += 1;
            return;
        }
        self.bytes += len;
        let Ok(raw) = session.raw(id) else {
            self.skipped_raw += 1;
            self.diagnostics.push(Diagnostic {
                id,
                label: "原始报文读取失败",
                detail: "无法读取这条记录的捕获字节。".into(),
            });
            return;
        };
        let Some((linktype, interface)) = session
            .packet_linktype(id)
            .zip(session.packet_interface(id))
        else {
            return;
        };
        let Some(transport) = inspect_transport(linktype, &raw) else {
            return;
        };
        let key = transport.flow_key(packet.section, interface);
        let flow = self.connections.entry(key).or_default();
        let direction = if transport.source == transport.destination {
            flow.same_endpoint += 1;
            "同一端点"
        } else if transport.source == key.a {
            flow.forward += 1;
            "A → B"
        } else {
            flow.reverse += 1;
            "B → A"
        };
        flow.group.note(id, direction);
        if let Some(result) = self.dns.observe(
            transport,
            id,
            packet.section,
            interface,
            session.packet_timestamp_ns(id),
        ) {
            let mut evidence = vec![(result.response, "响应")];
            evidence.extend(result.requests.into_iter().map(|frame| (frame, "请求候选")));
            self.transactions.push(DnsEvent {
                key: result.key,
                focus: result.response,
                status: Some(result.status),
                evidence,
            });
        }
    }

    fn finish(mut self, scope: &Arc<Scope>, session: &Session) -> Pages {
        for (key, id) in self.dns.pending_requests() {
            self.transactions.push(DnsEvent {
                key: key.clone(),
                focus: id,
                status: None,
                evidence: vec![(id, "请求")],
            });
        }
        let connections = self
            .connections
            .into_iter()
            .map(|(key, flow)| {
                let label = format!("{} · 接口 {}", key.protocol.label(), key.interface);
                let note = if key.protocol.label() == "TCP" {
                    "\n端口复用可能包含多次 TCP 连接。"
                } else {
                    ""
                };
                let detail = format!(
                    "A  {}\nB  {}\nA → B  {}   B → A  {}   同一端点  {}{note}",
                    key.a, key.b, flow.forward, flow.reverse, flow.same_endpoint
                );
                row(
                    scope,
                    AnalysisMode::Connections,
                    ObjectId::Flow(key),
                    format!("{} ↔ {}", key.a, key.b),
                    label,
                    detail,
                    flow.group.count,
                    flow.group.evidence,
                )
            })
            .collect();
        let unknown = self.processes.remove_entry(&None);
        let processes = self
            .processes
            .into_iter()
            .chain(unknown)
            .map(|(key, group)| {
                let (title, kind) = key.as_ref().map_or_else(
                    || ("归属未知".to_owned(), "捕获记录没有进程标识"),
                    |key| {
                        (
                            app_key_name(key),
                            match group.process_roles {
                                1 => "捕获记录的进程",
                                2 => "捕获记录的有效进程",
                                _ => "捕获记录的进程及有效进程",
                            },
                        )
                    },
                );
                row(
                    scope,
                    AnalysisMode::Processes,
                    ObjectId::Process(key),
                    title,
                    kind.into(),
                    kind.into(),
                    group.count,
                    group.evidence,
                )
            })
            .collect();
        self.transactions.sort_by_key(|event| event.focus);
        let mut diagnostics: Vec<_> = self
            .diagnostics
            .into_iter()
            .map(|event| {
                row(
                    scope,
                    AnalysisMode::Diagnostics,
                    ObjectId::Diagnostic(event.id, event.label),
                    event.label.into(),
                    format!("报文 #{}", event.id + 1),
                    event.detail,
                    1,
                    vec![(event.id, "捕获记录")],
                )
            })
            .collect();
        let transactions = self.transactions.into_iter().map(|event| {
            let status = dns_label(event.status);
            let question = if event.key.name.is_empty() { "." } else { event.key.name.as_str() };
            let title = format!("DNS · {question}");
            let timestamp = session.packet_timestamp_ns(event.focus);
            let frame = event.focus + 1;
            let clock = crate::capture_clock::format_local(timestamp, 0, false)
                .unwrap_or_else(|| "时间未知".into());
            let exact_clock = crate::capture_clock::format_local(timestamp, 9, true)
                .unwrap_or_else(|| "时间未知".into());
            let detail = format!("{} → {}\n捕获时间 {exact_clock} · 报文 #{frame}\n事务 ID 0x{:04X} · 类型 {} · 类别 {}\n采集段 {} · 接口 {} · 10 秒候选窗口\n{status}。结果限于已检查报文。", event.key.client, event.key.server, event.key.id, event.key.qtype, event.key.qclass, event.key.section, event.key.interface);
            let count = event.evidence.len();
            if event.status != Some(DnsStatus::Unique) {
                diagnostics.push(row(scope, AnalysisMode::Diagnostics, ObjectId::Diagnostic(event.focus, status), status.into(), format!("{clock} · #{frame} · {title}"), detail.clone(), count, event.evidence.clone()));
            }
            row(scope, AnalysisMode::Transactions, ObjectId::Dns(event.focus), title, format!("{clock} · #{frame} · {status}"), detail, count, event.evidence)
        }).collect();
        Pages {
            connections,
            processes,
            transactions,
            diagnostics: diagnostics.into(),
            skipped_raw: self.skipped_raw,
        }
    }
}

fn dns_label(status: Option<DnsStatus>) -> &'static str {
    match status {
        Some(DnsStatus::Unique) => "唯一请求候选",
        Some(DnsStatus::Ambiguous) => "多个请求候选",
        Some(DnsStatus::Unmatched) => "无请求候选",
        Some(DnsStatus::MissingResponseTime | DnsStatus::MissingRequestTime) => "时间信息不足",
        Some(DnsStatus::PendingLimit) => "候选数达到上限",
        None => "无可配对响应",
    }
}

#[allow(clippy::too_many_arguments)]
fn row(
    scope: &Arc<Scope>,
    mode: AnalysisMode,
    id: ObjectId,
    primary: String,
    secondary: String,
    detail: String,
    evidence_count: usize,
    mut evidence: Vec<(usize, &'static str)>,
) -> AnalysisRow {
    evidence.truncate(EVIDENCE_LIMIT);
    AnalysisRow {
        primary,
        secondary,
        evidence_count,
        payload: Arc::new(AnalysisObject {
            id,
            mode,
            scope: Arc::clone(scope),
            detail,
            evidence,
        }),
    }
}

struct Pages {
    connections: Arc<[AnalysisRow]>,
    processes: Arc<[AnalysisRow]>,
    transactions: Arc<[AnalysisRow]>,
    diagnostics: Arc<[AnalysisRow]>,
    skipped_raw: usize,
}

impl Pages {
    fn rows(&self, mode: AnalysisMode) -> Arc<[AnalysisRow]> {
        match mode {
            AnalysisMode::Packets => Arc::default(),
            AnalysisMode::Connections => Arc::clone(&self.connections),
            AnalysisMode::Processes => Arc::clone(&self.processes),
            AnalysisMode::Transactions => Arc::clone(&self.transactions),
            AnalysisMode::Diagnostics => Arc::clone(&self.diagnostics),
        }
    }
}

#[derive(Default)]
struct AnalysisCache {
    scope: Option<Arc<Scope>>,
    scan: Option<Scan>,
    pages: Option<Pages>,
    total: usize,
    examined: usize,
    through: Option<usize>,
    completed_at: Option<std::time::Instant>,
    completed_total: usize,
    completed_examined: usize,
    completed_through: Option<usize>,
}

const CACHE_ID: &str = "local-inspect-workspace-cache";
const OBJECT_ID: &str = "local-inspect-workspace-selection";

impl Analyzer {
    fn analysis_scope(&self) -> Option<Scope> {
        self.packet_list_request
            .as_ref()
            .map(|request| Scope::new(self.session_generation, request))
    }

    fn accepts_analysis_snapshot(&self, old: &Scope) -> bool {
        self.analysis_scope().is_some_and(|now| {
            old.generation == now.generation
                && old.query == now.query
                && old.selected_range == now.selected_range
                && old.replay == now.replay
                && old.revision.is_prefix_of(now.revision)
                && (old.range == now.range || (self.follow_live && !now.selected_range))
                && self
                    .indexed_scope()
                    .is_some_and(|scope| self.frame_query(scope) == now.query)
                && !self.selection_editing()
        })
    }

    pub(in crate::analyzer) fn analysis_page(
        &self,
        ctx: &egui::Context,
        mode: AnalysisMode,
    ) -> AnalysisPage {
        if mode == AnalysisMode::Packets {
            return AnalysisPage::default();
        }
        let total = self.filtered_len();
        let Some(scope) = self.analysis_scope() else {
            return AnalysisPage::default();
        };
        let key = egui::Id::new(CACHE_ID);
        let cache = ctx.data_mut(|data| {
            data.get_temp_mut_or_default::<Arc<std::sync::Mutex<AnalysisCache>>>(key)
                .clone()
        });
        let mut cache = cache.lock().unwrap_or_else(|p| p.into_inner());
        let compatible = |old: &Scope, new: &Scope| {
            old.generation == new.generation
                && old.query == new.query
                && old.selected_range == new.selected_range
                && old.replay == new.replay
                && old.revision.is_prefix_of(new.revision)
                && (old.range == new.range || (self.follow_live && !new.selected_range))
        };
        if cache
            .scope
            .as_deref()
            .is_some_and(|old| !compatible(old, &scope))
        {
            *cache = AnalysisCache::default();
        }
        // Do not publish an old filter while the user is changing the scope.
        let query_matches = self
            .indexed_scope()
            .is_some_and(|s| self.frame_query(s) == scope.query);
        if self.selection_editing() || !query_matches {
            return AnalysisPage {
                total,
                pending: true,
                ..Default::default()
            };
        }
        let ready = !self.packet_query_pending() && scope.revision == self.session.data_revision();
        let refresh_due = cache
            .completed_at
            .is_none_or(|t| t.elapsed() >= Duration::from_millis(250));
        if cache.scan.is_none()
            && ready
            && (cache.scope.as_deref() != Some(&scope) || cache.pages.is_none())
            && refresh_due
        {
            let ids = self.filtered_page(0, FRAME_LIMIT);
            cache.through = ids.iter().copied().max();
            cache.scope = Some(Arc::new(scope));
            cache.scan = Some(Scan::new(ids));
            cache.total = total;
            cache.examined = 0;
        }
        if let Some(mut scan) = cache.scan.take() {
            let done = scan.advance(&self.session);
            cache.examined = scan.examined;
            if done {
                let scope = cache.scope.as_ref().expect("analysis cache scope");
                cache.pages = Some(scan.finish(scope, &self.session));
                cache.completed_total = cache.total;
                cache.completed_examined = cache.examined;
                cache.completed_through = cache.through;
                cache.completed_at = Some(std::time::Instant::now());
            } else {
                cache.scan = Some(scan);
                request_paced_repaint(ctx, 16);
            }
        }
        if !ready
            || (cache.scan.is_none() && cache.scope.as_deref() != self.analysis_scope().as_ref())
        {
            request_paced_repaint(ctx, 250);
        }
        AnalysisPage {
            rows: cache
                .pages
                .as_ref()
                .map_or_else(Arc::default, |pages| pages.rows(mode)),
            examined: if cache.pages.is_some() {
                cache.completed_examined
            } else {
                cache.examined
            },
            total: if cache.pages.is_some() {
                cache.completed_total
            } else {
                cache.total
            },
            pending: cache.scan.is_some() || cache.pages.is_none(),
            limited: cache.completed_total > FRAME_LIMIT
                || (mode != AnalysisMode::Processes
                    && cache
                        .pages
                        .as_ref()
                        .is_some_and(|pages| pages.skipped_raw != 0)),
            through: cache.completed_through,
        }
    }

    fn analysis_selection(&self, ctx: &egui::Context) -> Option<AnalysisRow> {
        ctx.data(|data| data.get_temp::<AnalysisRow>(egui::Id::new(OBJECT_ID)))
            .filter(|row| row.payload.scope.generation == self.session_generation)
    }

    pub(in crate::analyzer) fn clear_analysis_origin(&mut self, ctx: &egui::Context) {
        if self.selected.is_none()
            && self.inspector_tab == InspectorTab::Packet
            && self.analysis_selection(ctx).is_some()
        {
            self.drawer_open = false;
        }
        self.packet_from_analysis = false;
        ctx.data_mut(|data| data.remove::<AnalysisRow>(egui::Id::new(OBJECT_ID)));
    }

    pub(in crate::analyzer) fn analysis_row_active(
        &self,
        ctx: &egui::Context,
        row: &AnalysisRow,
    ) -> bool {
        self.drawer_open
            && self.inspector_tab == InspectorTab::Packet
            && (self.selected.is_none() || self.packet_from_analysis)
            && self.analysis_selection(ctx).is_some_and(|selected| {
                selected.payload.id == row.payload.id && selected.payload.scope == row.payload.scope
            })
    }

    pub(in crate::analyzer) fn activate_analysis_row(
        &mut self,
        ctx: &egui::Context,
        row: &AnalysisRow,
    ) {
        if !self.accepts_analysis_snapshot(&row.payload.scope) {
            return;
        }
        ctx.data_mut(|data| data.insert_temp(egui::Id::new(OBJECT_ID), row.clone()));
        self.selected = None;
        self.packet_from_analysis = false;
        self.selected_field = None;
        self.detail_snapshot = None;
        self.inspector_tab = InspectorTab::Packet;
        self.drawer_open = true;
        self.drawer_dismissal.frame_activated = true;
        ctx.request_repaint();
    }

    pub(in crate::analyzer) fn analysis_return(&mut self, ui: &mut Ui) -> bool {
        if !self.packet_from_analysis || self.selected.is_none() || self.packet_query_pending() {
            return false;
        }
        let Some(row) = self.analysis_selection(ui.ctx()) else {
            return false;
        };
        if !self.accepts_analysis_snapshot(&row.payload.scope) {
            return false;
        }

        let action = format!("← 返回{}详情", row.payload.mode.label());
        let target = match &row.payload.id {
            ObjectId::Dns(frame) | ObjectId::Diagnostic(frame, _) => {
                format!("#{} · {}", frame + 1, row.primary)
            }
            ObjectId::Flow(_) => format!("{} · {}", row.secondary, row.primary),
            ObjectId::Process(_) => row.primary.clone(),
        };
        let accessible_label = format!("{action}，{target}");
        let (rect, painter) = strip(ui, 28.0);
        let response = ui.interact(
            rect,
            ui.make_persistent_id("analysis-return"),
            Sense::click(),
        );
        response.widget_info(|| WidgetInfo::labeled(WidgetType::Button, true, &accessible_label));

        let hover_rect = rect.shrink2(Vec2::new(4.0, 2.0));
        if response.hovered() || response.has_focus() {
            painter.rect_filled(hover_rect, 4.0, theme::ROLL_OVER);
        }
        if response.has_focus() {
            theme::focus(&painter, hover_rect);
        }
        let left = rect.left() + EDGE;
        let right = rect.right() - EDGE;
        let action_font = FontId::proportional(theme::CONTROL_TEXT_SIZE);
        let action_width = painter
            .layout_no_wrap(action.clone(), action_font.clone(), theme::ACCENT)
            .size()
            .x
            .ceil();
        let target_left = (left + action_width + 10.0).min(right);
        theme::line(
            &painter,
            lane(rect, left, target_left),
            &action,
            action_font,
            theme::ACCENT,
            Align::Min,
        );
        label(
            &painter,
            lane(rect, target_left, right),
            &target,
            theme::CAPTION_TEXT_SIZE,
            theme::MUTED,
        );
        let response = response
            .on_hover_cursor(egui::CursorIcon::PointingHand)
            .on_hover_ui(|ui| {
                ui.strong(&row.primary);
                ui.label(&row.secondary);
            });
        if response.clicked() {
            self.activate_analysis_row(ui.ctx(), &row);
        }
        response.clicked()
    }

    pub(in crate::analyzer) fn show_analysis_inspector(&mut self, ui: &mut Ui) -> bool {
        if self.selected.is_some() || self.inspector_tab != InspectorTab::Packet {
            return false;
        }
        let Some(row) = self.analysis_selection(ui.ctx()) else {
            return false;
        };
        let current = self.accepts_analysis_snapshot(&row.payload.scope);
        let mut clicked = None;
        let mut pin = None;
        egui::Frame::new()
            .inner_margin(egui::Margin::symmetric(14, 13))
            .show(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 7.0;
                ui.label(
                    egui::RichText::new(row.payload.mode.label())
                        .small()
                        .color(theme::MUTED),
                );
                ui.add(
                    egui::Label::new(egui::RichText::new(&row.primary).strong().size(20.0)).wrap(),
                );
                let process = row.payload.mode == AnalysisMode::Processes;
                if !process {
                    ui.add(egui::Label::new(&row.secondary).wrap());
                }
                ui.add(egui::Label::new(&row.payload.detail).wrap());
                if !current {
                    ui.colored_label(theme::MUTED, "列表范围已更新，请从当前结果重新选择。");
                    return;
                }
                if let ObjectId::Flow(key) = &row.payload.id {
                    if ui
                        .button("固定为连接轨道")
                        .on_hover_text(format!(
                            "精确双向连接：段 {} · 接口 {} · {} · {} ↔ {}",
                            key.section,
                            key.interface,
                            key.protocol.label(),
                            key.a,
                            key.b,
                        ))
                        .clicked()
                    {
                        pin = Some(*key);
                    }
                }
                ui.separator();
                let shown = row.payload.evidence.len();
                if shown == row.evidence_count {
                    ui.strong(format!("原始报文 · {shown} 条"));
                } else {
                    ui.strong(format!(
                        "原始报文 · 显示 {shown} / {} 条",
                        row.evidence_count
                    ));
                }
                egui::ScrollArea::vertical()
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        for &(id, evidence) in &row.payload.evidence {
                            let Some(packet) = self.session.packets.get(id) else {
                                continue;
                            };
                            if process {
                                let clock = crate::capture_clock::format_local(
                                    self.session.packet_timestamp_ns(id),
                                    3,
                                    false,
                                )
                                .unwrap_or_else(|| "时间未知".into());
                                use protocol_analyzer_core::PacketDirection;
                                let metadata = match self.session.packet_direction(id) {
                                    Some(PacketDirection::Inbound) => format!("{clock} · 入站"),
                                    Some(PacketDirection::Outbound) => format!("{clock} · 出站"),
                                    None => clock,
                                };
                                ui.horizontal(|ui| {
                                    if ui
                                        .link(format!("#{} · {}", id + 1, packet.protocol))
                                        .clicked()
                                    {
                                        clicked = Some(id);
                                    }
                                    ui.label(
                                        egui::RichText::new(metadata).small().color(theme::MUTED),
                                    );
                                });
                            } else if ui
                                .link(format!("#{} · {evidence} · {}", id + 1, packet.protocol))
                                .clicked()
                            {
                                clicked = Some(id);
                            }
                        }
                    });
            });
        if let Some(key) = pin {
            self.pin_connection_track(key);
            ui.ctx().request_repaint();
        }
        if let Some(id) = clicked.filter(|&id| self.filtered_contains(id)) {
            self.open_inspector_frame(id, true);
            self.refresh_detail_snapshot();
            ui.ctx().request_repaint();
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn open(ctx: &egui::Context, path: &str) -> Analyzer {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(path);
        let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
        app.load(source::open(&path).unwrap(), "fixture".into());
        app.selection = Some((-1.0, 60.0));
        app.rebuild_filter();
        app
    }

    fn page(app: &Analyzer, ctx: &egui::Context, mode: AnalysisMode) -> AnalysisPage {
        for _ in 0..200 {
            let page = app.analysis_page(ctx, mode);
            if !page.pending {
                return page;
            }
        }
        panic!("bounded analysis page did not finish");
    }

    #[test]
    fn process_roles_count_the_same_frame_once() {
        let mut group = Group::default();
        group.note_process(1298658, false);
        group.note_process(1298658, true);
        group.note_process(1298659, true);
        assert_eq!(group.count, 2);
        assert_eq!(group.process_roles, 3);
        assert_eq!(
            group.evidence,
            [(1298658, "捕获及有效进程归属"), (1298659, "有效进程归属")]
        );
    }

    #[test]
    fn same_captured_and_effective_identity_is_one_process_row() {
        use protocol_analyzer_core::{
            pktap::{ProcessAttribution, ProcessIdentity},
            Observation, ObservedFrame, SourceMetadata,
        };
        let ctx = egui::Context::default();
        let bytes = source::sample().raw(0).unwrap();
        let identity = ProcessIdentity {
            pid: Some(42),
            name: Some("same".into()),
        };
        let frame = ObservedFrame {
            observation: Observation {
                timestamp_ticks: Some(1),
                ticks_per_second: Some(1),
                timestamp_offset_seconds: Some(0),
                interface_id: 0,
                section: 0,
                linktype: 1,
                original_len: bytes.len() as u32,
                data: bytes,
            },
            attribution: Some(ProcessAttribution {
                process: Some(identity.clone()),
                effective_process: Some(identity),
            }),
            direction: None,
        };
        let mut session = Session::new_live(SourceMetadata {
            backend: "synthetic".into(),
            interface: None,
            clock: None,
        })
        .unwrap();
        session.append_live_evidenced(vec![frame]).unwrap();
        let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
        app.load(session, "test".into());
        app.selection = Some((0.0, 10.0));
        app.rebuild_filter();
        let result = page(&app, &ctx, AnalysisMode::Processes);
        assert_eq!(result.rows.len(), 1);
        assert_eq!(result.rows[0].evidence_count, 1);
        assert_eq!(result.rows[0].payload.evidence, [(0, "捕获及有效进程归属")]);
        assert!(result.rows[0].secondary.contains("有效进程"));
    }

    #[test]
    fn continuous_appends_complete_a_bounded_snapshot_and_keep_it_during_refresh() {
        use protocol_analyzer_core::{Observation, SourceMetadata};
        let ctx = egui::Context::default();
        let bytes = source::sample().raw(0).unwrap();
        let observation = || Observation {
            timestamp_ticks: Some(1),
            ticks_per_second: Some(1),
            timestamp_offset_seconds: Some(0),
            interface_id: 0,
            section: 0,
            linktype: 1,
            original_len: bytes.len() as u32,
            data: bytes.clone(),
        };
        let mut session = Session::new_live(SourceMetadata {
            backend: "synthetic".into(),
            interface: None,
            clock: None,
        })
        .unwrap();
        session
            .append_live((0..600).map(|_| observation()).collect())
            .unwrap();
        let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
        app.load(session, "test".into());
        app.selection = Some((0.0, 10.0));
        app.rebuild_filter();
        let initial = app.analysis_page(&ctx, AnalysisMode::Processes);
        assert!(initial.pending);
        let mut complete = None;
        for _ in 0..200 {
            app.session.append_live(vec![observation()]).unwrap();
            app.rebuild_filter();
            let result = app.analysis_page(&ctx, AnalysisMode::Processes);
            if !result.pending {
                complete = Some(result);
                break;
            }
        }
        let result = complete.expect("continuous appends must not restart the scan");
        assert_eq!(result.examined, FRAME_LIMIT);
        assert_eq!(result.through, Some(FRAME_LIMIT - 1));
        assert!(!result.rows.is_empty());
        let cache = ctx.data_mut(|data| {
            data.get_temp_mut_or_default::<Arc<std::sync::Mutex<AnalysisCache>>>(egui::Id::new(
                CACHE_ID,
            ))
            .clone()
        });
        cache.lock().unwrap().completed_at =
            Some(std::time::Instant::now() - Duration::from_secs(1));
        let refreshing = app.analysis_page(&ctx, AnalysisMode::Processes);
        assert!(refreshing.pending);
        assert_eq!(refreshing.through, result.through);
        assert_eq!(refreshing.rows.len(), result.rows.len());
    }

    #[test]
    fn dns_modes_match_existing_offline_evidence_and_inspector_opens_the_same_raw_frame() {
        let ctx = egui::Context::default();
        let mut app = open(&ctx, "../cli/fixtures/analysis-demo.pcap");
        let tx = page(&app, &ctx, AnalysisMode::Transactions);
        assert_eq!((tx.examined, tx.total, tx.limited), (6, 6, false));
        let expected = [
            ("唯一请求候选", vec![(1, "响应"), (0, "请求候选")]),
            (
                "多个请求候选",
                vec![(4, "响应"), (2, "请求候选"), (3, "请求候选")],
            ),
            ("无请求候选", vec![(5, "响应")]),
        ];
        assert_eq!(tx.rows.len(), expected.len());
        for (row, (label, evidence)) in tx.rows.iter().zip(expected) {
            assert_eq!(row.primary, "DNS · www.example.com");
            let frame_id = evidence[0].0;
            let clock = crate::capture_clock::format_local(
                app.session.packet_timestamp_ns(frame_id),
                0,
                false,
            )
            .unwrap();
            assert_eq!(
                row.secondary,
                format!("{clock} · #{} · {label}", frame_id + 1)
            );
            assert_eq!(row.payload.evidence, evidence);
        }
        let diagnostics = page(&app, &ctx, AnalysisMode::Diagnostics);
        assert_eq!(diagnostics.rows.len(), 2);
        let flows = page(&app, &ctx, AnalysisMode::Connections);
        assert_eq!(flows.rows.len(), 1);
        assert!(flows.rows[0].payload.detail.contains("A → B  3   B → A  3"));
        assert_eq!(flows.rows[0].evidence_count, 6);
        let processes = page(&app, &ctx, AnalysisMode::Processes);
        assert_eq!(processes.rows.len(), 1);
        assert_eq!(processes.rows[0].primary, "归属未知");

        app.activate_analysis_row(&ctx, &tx.rows[0]);
        assert!(app.analysis_row_active(&ctx, &tx.rows[0]));
        let run = |app: &mut Analyzer, events| {
            ctx.run(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(360.0, 620.0))),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default()
                        .frame(panel_frame())
                        .show(ctx, |ui| app.inspector(ui));
                },
            )
        };
        let out = run(&mut app, Vec::new());
        let cursor = out
            .shapes
            .iter()
            .find_map(|shape| {
                if let egui::Shape::Text(text) = &shape.shape {
                    if text.galley.text() == "#2 · 响应 · UDP" {
                        return Some(Rect::from_min_size(text.pos, text.galley.size()).center());
                    }
                }
                None
            })
            .expect("response is a rendered link");
        let click = |pressed| egui::Event::PointerButton {
            pos: cursor,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        run(
            &mut app,
            vec![egui::Event::PointerMoved(cursor), click(true)],
        );
        run(&mut app, vec![click(false)]);
        assert_eq!(app.selected, Some(1));
        assert!(app.drawer_open);
        assert_eq!(
            app.detail_snapshot.as_ref().unwrap().raw.as_ref().unwrap(),
            &app.session.raw(1).unwrap()
        );

        app.selection = Some((20.0, 25.0));
        app.rebuild_filter();
        app.activate_analysis_row(&ctx, &tx.rows[0]);
        assert_eq!(
            app.selected,
            Some(1),
            "a stale result cannot overwrite frame selection"
        );
    }

    #[test]
    fn inspector_returns_to_original_dns_object_after_opening_a_same_flow_frame() {
        let ctx = egui::Context::default();
        ctx.style_mut(|style| style.animation_time = 0.0);
        let mut app = open(&ctx, "../cli/fixtures/analysis-demo.pcap");
        let transactions = page(&app, &ctx, AnalysisMode::Transactions);
        let origin = &transactions.rows[0];
        assert_eq!(origin.payload.evidence, vec![(1, "响应"), (0, "请求候选")]);
        let selection = app.selection;
        let view = app.view;
        let list = app.filtered_page(0, 20);
        let run = |app: &mut Analyzer, events| {
            ctx.run(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(360.0, 620.0))),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default()
                        .frame(panel_frame())
                        .show(ctx, |ui| app.inspector(ui));
                },
            )
        };
        let position = |out: &egui::FullOutput, prefix: &str| {
            out.shapes.iter().find_map(|shape| {
                let egui::Shape::Text(t) = &shape.shape else {
                    return None;
                };
                let r = t.galley.rect.translate(t.pos.to_vec2());
                (t.galley.text().starts_with(prefix) && shape.clip_rect.contains(r.center()))
                    .then(|| r.center())
            })
        };
        let click = |app: &mut Analyzer, label: &str| {
            let out = run(app, vec![]);
            let pos = position(&out, label).unwrap_or_else(|| panic!("missing visible {label}"));
            let down = |pressed| egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: egui::Modifiers::NONE,
            };
            run(app, vec![egui::Event::PointerMoved(pos), down(true)]);
            run(app, vec![down(false)]);
        };

        app.activate_analysis_row(&ctx, origin);
        click(&mut app, "#2 · 响应");
        assert_eq!(app.selected, Some(1));
        assert!(app.analysis_row_active(&ctx, origin));
        click(&mut app, "同流报文");
        click(&mut app, "#3   ");
        assert_eq!(
            app.selected,
            Some(2),
            "same flow, outside the selected transaction evidence"
        );
        assert_eq!(
            app.detail_snapshot.as_ref().unwrap().raw.as_ref().unwrap(),
            &app.session.raw(2).unwrap()
        );
        assert!(app.analysis_row_active(&ctx, origin));
        assert!(!app.analysis_row_active(&ctx, &transactions.rows[1]));
        let frame = run(&mut app, vec![]);
        let back = position(&frame, "← 返回事务详情").unwrap();
        let target = position(&frame, "#2 · DNS · www.example.com").unwrap();
        assert!(back.x < target.x && (back.y - target.y).abs() < 1.0);
        assert!(!frame.shapes.iter().any(|shape| {
            matches!(&shape.shape, egui::Shape::Text(text)
                if text.galley.text() == "#2 · DNS · www.example.com" && text.galley.elided)
        }));
        click(&mut app, "#2 · DNS · www.example.com");
        assert!(app.analysis_row_active(&ctx, origin));
        assert_eq!(app.selection, selection);
        assert_eq!(app.view, view);
        assert_eq!(app.filtered_page(0, 20), list);

        app.activate_frame(1);
        app.refresh_detail_snapshot();
        assert!(!app.analysis_row_active(&ctx, origin));
        assert!(
            position(&run(&mut app, vec![]), "← 返回事务详情").is_none(),
            "opening the same frame directly from the workbench starts a new route"
        );

        app.activate_analysis_row(&ctx, origin);
        click(&mut app, "#2 · 响应");
        app.selection = None;
        app.rebuild_filter();
        assert!(
            position(&run(&mut app, vec![]), "← 返回事务详情").is_none(),
            "clearing the selection invalidates the original analysis scope"
        );
        assert_eq!(app.selected, Some(1));

        app.selection = selection;
        app.rebuild_filter();
        let transactions = page(&app, &ctx, AnalysisMode::Transactions);
        app.activate_analysis_row(&ctx, &transactions.rows[0]);
        click(&mut app, "#2 · 响应");
        let mode_id = egui::Id::new(("workspace-result-mode", app.session_generation));
        ctx.data_mut(|data| data.insert_temp(mode_id, AnalysisMode::Transactions));
        let modes = |app: &mut Analyzer, events| {
            ctx.run(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(550.0, 560.0))),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| app.packet_list(ui));
                },
            )
        };
        let controls = modes(&mut app, vec![]);
        let process = position(&controls, "进程").unwrap();
        for pressed in [true, false] {
            modes(
                &mut app,
                vec![
                    egui::Event::PointerMoved(process),
                    egui::Event::PointerButton {
                        pos: process,
                        button: egui::PointerButton::Primary,
                        pressed,
                        modifiers: egui::Modifiers::NONE,
                    },
                ],
            );
        }
        assert_eq!(
            ctx.data(|d| d.get_temp::<AnalysisMode>(mode_id)),
            Some(AnalysisMode::Processes)
        );
        assert_eq!(
            app.selected,
            Some(1),
            "changing result mode preserves the raw frame"
        );
        assert!(app.drawer_open);
        assert!(position(&run(&mut app, vec![]), "← 返回事务详情").is_none());
        assert!(app.analysis_selection(&ctx).is_none());

        let processes = page(&app, &ctx, AnalysisMode::Processes);
        app.activate_analysis_row(&ctx, &processes.rows[0]);
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/coursework_attribution.pcapng");
        app.load_file(source::open(&path).unwrap(), path);
        app.activate_frame(1);
        app.refresh_detail_snapshot();
        app.activate_analysis_row(&ctx, &processes.rows[0]);
        assert_eq!(app.selected, Some(1));
        assert!(app.analysis_selection(&ctx).is_none());
        assert!(position(&run(&mut app, vec![]), "← 返回").is_none());
    }

    #[test]
    fn process_and_diagnostic_rows_follow_documented_capture_facts() {
        let ctx = egui::Context::default();
        let app = open(&ctx, "../../fixtures/coursework_attribution.pcapng");
        let processes = page(&app, &ctx, AnalysisMode::Processes);
        assert_eq!(processes.total, 7);
        assert!(processes
            .rows
            .iter()
            .any(|row| row.primary.contains("demo-curl")));
        assert!(processes
            .rows
            .iter()
            .any(|row| row.primary.contains("demo-ping")));
        assert!(processes
            .rows
            .iter()
            .flat_map(|row| &row.payload.evidence)
            .all(|&(id, _)| app.filtered_contains(id)));

        let diagnostics_ctx = egui::Context::default();
        let app = open(
            &diagnostics_ctx,
            "../../fixtures/protocol_decode_cases.pcapng",
        );
        let diagnostics = page(&app, &diagnostics_ctx, AnalysisMode::Diagnostics);
        let truncated = diagnostics
            .rows
            .iter()
            .find(|row| row.primary == "捕获截断")
            .expect("fixture contains a truncated record");
        let id = truncated.payload.evidence[0].0;
        assert!(app.session.raw(id).unwrap().len() < app.session.packets[id].original_len as usize);
    }

    #[test]
    fn connection_and_process_frames_keep_a_visible_origin() {
        let ctx = egui::Context::default();
        let mut app = open(&ctx, "../../fixtures/coursework_attribution.pcapng");
        let routes = [
            (
                AnalysisMode::Connections,
                "192.0.2.10:51514 ↔ 203.0.113.24:443",
                "← 返回连接详情",
                "TCP · 接口 0 · 192.0.2.10:51514 ↔ 203.0.113.24:443",
            ),
            (
                AnalysisMode::Processes,
                "demo-curl · 41001",
                "← 返回进程详情",
                "demo-curl · 41001",
            ),
        ];
        for (mode, primary, back, identity) in routes {
            let results = page(&app, &ctx, mode);
            let origin = results
                .rows
                .iter()
                .find(|row| row.primary == primary)
                .unwrap();
            let (frame, _) = origin.payload.evidence[0];
            assert_eq!(frame, 0);
            app.activate_analysis_row(&ctx, origin);
            app.open_inspector_frame(frame, true);
            app.refresh_detail_snapshot();
            assert!(app.analysis_row_active(&ctx, origin));
            let out = ctx.run(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(360.0, 620.0))),
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default()
                        .frame(panel_frame())
                        .show(ctx, |ui| app.inspector(ui));
                },
            );
            for expected in [back, identity] {
                assert!(out.shapes.iter().any(|shape| {
                    matches!(&shape.shape, egui::Shape::Text(text) if text.galley.text() == expected)
                }), "missing {expected}");
            }
        }
    }

    #[test]
    fn analysis_exposes_a_partial_page_with_bounded_evidence_and_preserves_filters() {
        use protocol_analyzer_core::{Observation, SourceMetadata};
        let ctx = egui::Context::default();
        let mut app = open(&ctx, "../cli/fixtures/analysis-demo.pcap");
        let raw = app.session.raw(0).unwrap();
        let mut session = Session::new_live(SourceMetadata {
            backend: "analysis cap test".into(),
            interface: None,
            clock: None,
        })
        .unwrap();
        session
            .append_live(
                (0..600)
                    .map(|i| Observation {
                        timestamp_ticks: Some(i),
                        ticks_per_second: Some(1000),
                        timestamp_offset_seconds: Some(0),
                        interface_id: 0,
                        section: 0,
                        linktype: 1,
                        original_len: raw.len() as u32,
                        data: raw.clone(),
                    })
                    .collect(),
            )
            .unwrap();
        app.load(session, "600 synthetic frames".into());
        app.selection = Some((-1.0, 2.0));
        app.rebuild_filter();
        let flows = page(&app, &ctx, AnalysisMode::Connections);
        assert_eq!(
            (flows.examined, flows.total, flows.limited),
            (512, 600, true)
        );
        assert_eq!(flows.rows[0].evidence_count, 512);
        assert_eq!(flows.rows[0].payload.evidence.len(), EVIDENCE_LIMIT);
        app.apply_packet_filters(
            PacketFilterSet::new(
                FilterMode::All,
                vec![FilterCondition {
                    relation: FilterRelation::Is,
                    predicate: FilterPredicate::Protocol("TCP".into()),
                }],
            )
            .unwrap(),
        );
        let filtered = page(&app, &ctx, AnalysisMode::Connections);
        assert_eq!((filtered.examined, filtered.total), (0, 0));
        assert!(filtered.rows.is_empty());
    }
}
