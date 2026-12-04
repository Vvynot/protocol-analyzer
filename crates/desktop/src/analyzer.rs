use eframe::egui::{self, Color32, Pos2, Rect, Sense, Stroke, Vec2};
use std::{
    path::{Path, PathBuf},
    time::Instant,
};

use crate::{
    drawer_motion, drawer_presentation, journey, navigation, packet_list, platform, source, theme,
};
use source::packet_filter::{
    FilterCondition, FilterMode, FilterPredicate, FilterRelation, PacketFilterSet,
};
use source::session_worker::{FrameQuery, PageScope, ProtocolQuery, INLINE_PACKET_LIST_ROWS};
use source::Session;
#[path = "ui/indexed_archive.rs"]
mod indexed_archive;
#[path = "ui/inspector.rs"]
mod inspector_ui;
use indexed_archive::{ArchiveAction, IndexedArchive};
#[path = "ui/plot.rs"]
mod plot_ui;
#[path = "ui/settings.rs"]
mod settings;
#[path = "ui/timeline.rs"]
mod timeline_ui;
#[path = "ui/visual_filter.rs"]
mod visual_filter;
#[path = "ui/workbench_integration.rs"]
mod workbench_integration;
#[path = "ui/workbench_preferences.rs"]
mod workbench_preferences;
#[path = "memory_probe.rs"]
mod memory_probe;
#[path = "ui/remote_range.rs"]
mod remote_range;
#[path = "viewport_provider.rs"]
mod viewport_provider;
#[cfg(test)]
#[path = "ui/workbench_smoke_tests.rs"]
mod workbench_smoke_tests;
use crate::{capture_clock, packet_filter_ui};
use timeline_ui::draw_traffic_row;
use timeline_ui::{draw_indexed_traffic_row, IndexedTrackGeometry, LaneOverlays, TRACK_ROW_HEIGHT};

const BLUE: Color32 = Color32::from_rgb(0, 87, 184);
const PURPLE: Color32 = Color32::from_rgb(162, 59, 114);
const TEAL: Color32 = Color32::from_rgb(44, 137, 130);
const OCHRE: Color32 = Color32::from_rgb(140, 109, 14);
const GRAPHITE: Color32 = Color32::from_rgb(117, 117, 117);
const TIME_SELECTION: Color32 = Color32::from_rgb(94, 75, 159);
const TIMELINE_BG: Color32 = Color32::from_rgb(246, 247, 249);
const LIVE_TAIL_FRACTION: f64 = 0.20;

// egui subtracts predicted_dt from delayed repaint requests. Compensate so
// a 16 ms animation cadence cannot collapse into a zero-delay busy loop.
#[track_caller]
fn request_paced_repaint(ctx: &egui::Context, target_ms: u64) {
    let predicted = ctx.input(|input| input.predicted_dt);
    let predicted = if predicted.is_finite() {
        predicted.clamp(0.0, 0.1)
    } else {
        0.0
    };
    ctx.request_repaint_after(
        std::time::Duration::from_millis(target_ms) + std::time::Duration::from_secs_f32(predicted),
    );
}

fn reduce_workbench_motion(ctx: &egui::Context) -> bool {
    if ctx.style().animation_time <= 0.0 {
        return true;
    }
    #[cfg(target_os = "macos")]
    {
        if objc2::MainThreadMarker::new().is_some() {
            return objc2_app_kit::NSWorkspace::sharedWorkspace()
                .accessibilityDisplayShouldReduceMotion();
        }
    }
    false
}

#[cfg(target_os = "macos")]
fn automatic_report_label(
    result: Result<crate::recording_library::auto::AutoReport, String>,
) -> String {
    use crate::recording_library::release::ReleaseOutcome;
    match result {
        Err(error) => format!("自动清理未执行：{error}"),
        Ok(report) => {
            let mut details = Vec::new();
            if !report.released.is_empty() {
                details.push(format!("释放 {} 条旧记录", report.released.len()));
            }
            if !report.busy_or_changed.is_empty() {
                details.push(format!(
                    "跳过 {} 条占用或已变化记录",
                    report.busy_or_changed.len()
                ));
            }
            if report.unknown_entries > 0 {
                details.push(format!("另有 {} 项内容无法识别", report.unknown_entries));
            }
            if let Some(ReleaseOutcome::Incomplete {
                record_moved,
                quarantine_present,
                record_present,
                error,
                ..
            }) = report.incomplete
            {
                details.push(format!(
                    "释放未完成（记录已移入隔离区：{record_moved}，隔离区仍在：{quarantine_present}，原记录仍在：{record_present}）：{error}"
                ));
            }
            if let Some(error) = report.stopped_error {
                details.push(format!("后续清理已停止：{error}"));
            }
            if report.hit_work_limit {
                details.push("达到本次处理数量上限，后续录制时再检查".into());
            }
            if details.is_empty() {
                "自动清理完成，没有记录符合规则".into()
            } else {
                format!("自动清理：{}", details.join("；"))
            }
        }
    }
}

#[cfg(target_os = "macos")]
fn after_successful_managed_seal<T>(
    snapshot: Option<ManagedAutoPolicySnapshot>,
    sealed: Result<source::ManagedSealReceipt, String>,
    schedule: impl FnOnce(ManagedAutoPolicySnapshot, &source::ManagedSealReceipt) -> T,
) -> Result<(source::ManagedSealReceipt, Option<T>), String> {
    let receipt = sealed?;
    let work = snapshot
        .filter(|snapshot| {
            snapshot.policy.automatic
                == crate::recording_library::auto::AutomaticRetention::AfterSuccessfulSeal
        })
        .map(|snapshot| schedule(snapshot, &receipt));
    Ok((receipt, work))
}

// Close the channel before waking so even an unwinding worker is observed as
// disconnected on the first repaint, without a periodic polling timer.
struct OpenWorkerSender<T> {
    sender: Option<std::sync::mpsc::SyncSender<T>>,
    wake: egui::Context,
}

impl<T> Drop for OpenWorkerSender<T> {
    fn drop(&mut self) {
        drop(self.sender.take());
        self.wake.request_repaint();
    }
}

#[cfg(target_os = "macos")]
#[derive(Clone)]
struct ManagedAutoPolicySnapshot {
    parent: PathBuf,
    policy: crate::recording_library::auto::AutoPolicy,
}

struct Analyzer {
    remote: crate::remote::Remote,
    remote_complete: bool,
    remote_appending: bool,
    workspace_remote: bool,
    remote_range_mode: bool,
    remote_range: Option<remote_range::State>,
    viewport_provider: Option<viewport_provider::ViewportProvider>,
    remote_download_open: bool,
    session: Session,
    viewed_source: ViewedSource,
    view: (f64, f64),
    previous_view: Option<(f64, f64)>,
    focused_selection: Option<(f64, f64)>,
    selection: Option<(f64, f64)>,
    drag_start: Option<f64>,
    drag_handle: Option<bool>,
    timeline_press: Option<TimelinePress>,
    chart_style: ChartStyle,
    inspector_tab: InspectorTab,
    selected_journey_event: Option<usize>,
    link_cache: Option<(usize, [journey::PacketLink; 2])>,
    journey_finder: journey::JourneyFinder,
    detail_snapshot: Option<DetailSnapshot>,
    session_generation: u64,
    retis: Option<journey::RetisReport>,
    follow_live: bool,
    plot_detail: plot_ui::PlotCache,
    plot_overview: plot_ui::PlotCache,
    show_settings: bool,
    show_comparison_guides: bool,
    show_idle_tracks: bool,
    index_next_capture: bool,
    capture_index_requested: bool,
    #[cfg(target_os = "macos")]
    managed_config: Option<crate::recording_staging::RecordingStorageConfig>,
    #[cfg(target_os = "macos")]
    pending_managed_open: Option<(String, PathBuf, PathBuf)>,
    #[cfg(target_os = "macos")]
    managed_open_scope: Option<PathBuf>,
    #[cfg(target_os = "macos")]
    storage_preferences_path: Option<PathBuf>,
    #[cfg(target_os = "macos")]
    storage_preferences_error: Option<String>,
    #[cfg(target_os = "macos")]
    storage_draft: crate::recording_storage_view::RecordingStorageDraft,
    #[cfg(target_os = "macos")]
    storage_auto_pending_config: Option<crate::recording_staging::RecordingStorageConfig>,
    #[cfg(target_os = "macos")]
    storage_status: Option<crate::recording_storage_view::RecordingStorageStatus>,
    #[cfg(target_os = "macos")]
    storage_preview: Option<crate::recording_storage_view::ReclaimPreviewSummary>,
    #[cfg(target_os = "macos")]
    storage_inspection: Option<crate::recording_storage_view::InspectionReceiver>,
    #[cfg(target_os = "macos")]
    storage_release_review_rx: Option<crate::recording_storage_view::ReleaseReviewReceiver>,
    #[cfg(target_os = "macos")]
    storage_release_exec_rx: Option<crate::recording_storage_view::ReleaseExecutionReceiver>,
    #[cfg(target_os = "macos")]
    storage_reviewed_release: Option<crate::recording_library::release::ReviewedRecord>,
    #[cfg(target_os = "macos")]
    storage_release_notice: Option<String>,
    #[cfg(target_os = "macos")]
    storage_keep_rx: Option<crate::recording_storage_view::KeepUpdateReceiver>,
    #[cfg(target_os = "macos")]
    storage_keep_target: Option<(PathBuf, String, bool)>,
    #[cfg(target_os = "macos")]
    managed_reserved: Option<crate::recording_staging::ReservedCapture>,
    #[cfg(target_os = "macos")]
    managed_auto_policy: Option<ManagedAutoPolicySnapshot>,
    #[cfg(target_os = "macos")]
    managed_finishing: bool,
    #[cfg(target_os = "macos")]
    managed_seal_rx: Option<
        std::sync::mpsc::Receiver<
            Result<
                (
                    source::ManagedSealReceipt,
                    Option<Result<crate::recording_library::auto::AutoReport, String>>,
                ),
                String,
            >,
        >,
    >,
    live_window_seconds: f64,
    pan_origin: Option<DetailPan>,
    overview_context: Option<(f64, f64)>,
    live_frame: Option<LiveFrame>,
    overview_drag: Option<OverviewDrag>,
    track_drag_start: Option<f64>,
    track_drag_projection: Option<(f64, f64)>,
    journey: Option<journey::Journey>,
    journey_rx: Option<std::sync::mpsc::Receiver<Result<journey::Journey, String>>>,
    packet_filters: PacketFilterSet,
    pending_pinned_filter: Option<(u64, PacketFilterSet)>,
    filtered: Vec<usize>,
    indexed_filter: Option<IndexedFilter>,
    pending_frame_query: Option<FrameQuery>,
    selected: Option<usize>,
    packet_from_analysis: bool,
    selected_field: Option<(usize, usize)>,
    drawer_open: bool,
    drawer_dismissal: DrawerDismissal,
    drawer_motion: drawer_motion::Motion,
    drawer_presenter: drawer_presentation::Presenter,
    drawer_alive: bool,
    drawer_ready: bool,
    drawer_fallback: bool,
    drawer_initial_size: Option<Vec2>,
    initial_placement_pending: bool,
    native_probe: Option<NativeProbe>,
    custom_tracks: Vec<CustomTrack>,
    next_custom_track: u64,
    show_custom_tracks: bool,
    reveal_custom_track: Option<u64>,
    track_scope: TrackScope,
    packet_list_request: Option<PacketListRequest>,
    track_cache: Option<TrackCache>,
    indexed_catalog: Option<IndexedCatalog>,
    indexed_lanes: Vec<IndexedLane>,
    playing: bool,
    playback_list_follow: bool,
    replay_active: bool,
    playhead: f64,
    replay_cursor: Option<(f64, usize)>,
    last_frame: Instant,
    status: String,
    probe: Option<Probe>,
    unsaved: bool,
    pending: Option<Action>,
    open_rx: Option<std::sync::mpsc::Receiver<OpenReply>>,
    #[cfg(test)]
    open_test_gate: Option<(
        std::sync::mpsc::SyncSender<()>,
        std::sync::mpsc::Receiver<()>,
    )>,
    open_issue: Option<OpenIssue>,
    opened_index: Option<IndexedArchive>,
    indexed_save_rx: Option<std::sync::mpsc::Receiver<IndexedSaveResult>>,
    pending_selection_export: Option<SelectionExport>,
    selection_export_rx: Option<std::sync::mpsc::Receiver<String>>,
    capture: platform::CaptureController,
    capture_session_started: bool,
    capture_ingest_failed: bool,
    capture_filter_dirty: bool,
    capture_filter_updated: Instant,
    preparation: Option<source::session_worker::PreparationWorker>,
    prepare_pending: std::collections::VecDeque<source::session_worker::PrepareCommand>,
    prepare_outstanding: usize,
    prepare_next: u64,
    prepare_expected: u64,
    capture_finish_pending: Option<platform::CaptureEvent>,
    prepare_barrier_required: bool,
}

#[derive(Default)]
struct DrawerDismissal {
    press_outside: bool,
    frame_activated: bool,
}

#[derive(Clone)]
struct WorkbenchPreferenceState {
    value: workbench_preferences::WorkbenchPreferences,
    writable: bool,
}

#[derive(Clone, Hash, PartialEq, Eq)]
enum TrackScope {
    Overall,
    Custom(u64),
    App(Option<source::AppKey>),
    RecordedName(u64, String),
}

enum TimelineTrackRow<'a> {
    Custom(&'a CustomTrack),
    Application(&'a Option<source::AppKey>),
    NameSummary(u64, &'a str, &'a [Option<source::AppKey>]),
}

fn show_track_for_view(
    show_idle: bool,
    selected: bool,
    explicitly_pinned: bool,
    activity_count: Option<usize>,
) -> bool {
    show_idle || selected || explicitly_pinned || activity_count.is_none_or(|count| count > 0)
}

fn recording_bound_filter(filter: &PacketFilterSet) -> bool {
    filter.groups().flatten().flatten().any(|condition| {
        matches!(
            condition.predicate,
            FilterPredicate::TransportFlow(_)
                | FilterPredicate::Application(_)
                | FilterPredicate::ProcessId(_)
                | FilterPredicate::Interface { .. }
        )
    })
}

fn recorded_process_names(keys: &[Option<source::AppKey>]) -> std::collections::BTreeSet<String> {
    keys.iter()
        .filter_map(Option::as_ref)
        .filter(|key| !key.effective)
        .filter_map(|key| key.name.as_ref())
        .filter(|name| !name.trim().is_empty())
        .cloned()
        .collect()
}

fn track_activity_range(view: (f64, f64), coverage: Option<(f64, f64)>) -> Option<(f64, f64)> {
    let (covered_start, covered_end) = coverage?;
    if view.1 < covered_start || view.0 > covered_end {
        return None;
    }
    let start = view.0.max(covered_start);
    let display_end = view.1.min(covered_end);
    // Activity visibility follows rendered pixels: include the exact right
    // edge while leaving selection and filter ranges half-open.
    (start <= display_end).then(|| (start, display_end.next_up()))
}

#[derive(Clone)]
struct CustomTrack {
    id: u64,
    name: String,
    filter: PacketFilterSet,
    visible: bool,
    flow_key: Option<protocol_analyzer_core::TransportFlowKey>,
}
impl CustomTrack {
    fn connection_name(key: protocol_analyzer_core::TransportFlowKey) -> String {
        format!(
            "{} · {} ↔ {} · 接口 {}",
            key.protocol.label(),
            key.a,
            key.b,
            key.interface
        )
    }

    fn lane_label(&self) -> String {
        match self.flow_key {
            Some(key) if self.name == Self::connection_name(key) => {
                timeline_ui::connection_lane_label(
                    &format!("{} · {}", key.protocol.label(), key.a),
                    &format!("{} · 接口 {}", key.b, key.interface),
                )
            }
            _ => self.name.clone(),
        }
    }

    fn scope(&self) -> PageScope {
        PageScope::Custom(self.id)
    }

    #[cfg(test)]
    fn query(&self, section: u32) -> FrameQuery {
        FrameQuery {
            section,
            scope: self.scope(),
            protocol: ProtocolQuery::All,
            text: String::new(),
            filter: PacketFilterSet::default(),
        }
    }
}
struct TrackCache {
    section: u32,
    range: (f64, f64),
    count: usize,
    data_end: f64,
    updated: Instant,
    groups: Vec<TrackGroup>,
    derived: Vec<TrackGroup>,
}
#[derive(PartialEq)]
struct PacketListRequest {
    query: FrameQuery,
    range: (f64, f64),
    selection: bool,
    revision: source::DataRevision,
    replay: Option<IndexedReplay>,
}
struct IndexedFilter {
    query: FrameQuery,
    start: f64,
    end: f64,
    count: usize,
    revision: source::DataRevision,
    replay: Option<IndexedReplay>,
}
#[derive(Clone, Copy, PartialEq)]
struct IndexedReplay {
    playhead: f64,
    cursor: Option<(f64, usize)>,
}
struct SelectionSnapshot {
    count: usize,
    section: u32,
    range: (f64, f64),
    clock_origin: Option<i128>,
    track: String,
    track_filter: Option<PacketFilterSet>,
    filters: PacketFilterSet,
    replay: Option<IndexedReplay>,
}
struct SelectionExport {
    selection: SelectionSnapshot,
    source: source::SelectionSource,
}
impl SelectionSnapshot {
    fn range_label(&self) -> String {
        let range = capture_clock::range_labels(self.clock_origin, self.range, 9, true)
            .map_or_else(|| "采集时间未知".to_owned(), |(a, b)| format!("[{a}, {b})"));
        format!("段 {} · {range}", self.section)
    }

    fn replay_label(&self) -> Option<String> {
        self.replay.map(|replay| {
            let time = capture_clock::format_local(
                capture_clock::relative_ns(self.clock_origin, replay.playhead),
                9,
                true,
            )
            .unwrap_or_else(|| "采集时间未知".to_owned());
            match replay.cursor {
                Some((_, id)) => format!("回放截止 · {time}，含原记录 #{}", id + 1),
                None => format!("回放截止 · {time}，含同刻帧"),
            }
        })
    }
}
struct IndexedCatalog {
    section: u32,
    revision: (u64, usize),
    keys: Vec<Option<source::AppKey>>,
}
impl IndexedCatalog {
    fn refresh(cache: &mut Option<Self>, session: &Session) {
        let section = session.active_section;
        let revision = session.application_catalog_revision(section);
        if cache
            .as_ref()
            .is_none_or(|catalog| catalog.section != section || catalog.revision != revision)
        {
            *cache = Some(Self {
                section,
                revision,
                keys: session
                    .application_catalog_keys(section)
                    .filter(|key| key.is_some())
                    .cloned()
                    .collect(),
            });
        }
    }
}
struct IndexedLane {
    scope: source::session_worker::PageScope,
    section: u32,
    view: source::session_worker::TrackView,
    geometry: IndexedTrackGeometry,
}
struct TrackGroup {
    label: String,
    entries: Vec<(usize, f64, String)>,
    density_cache: std::cell::RefCell<Option<((u64, u64, usize), Vec<[u32; 7]>)>>,
    geometry_cache: std::cell::RefCell<Option<(plot_ui::GroupKey, egui::Shape)>>,
}
#[derive(Clone, Copy)]
struct LiveFrame {
    end: Option<f64>,
    detail_span: f64,
    overview_span: f64,
    overview: navigation::Range,
}

struct DetailPan {
    owner: egui::Id,
    start_x: f32,
    view: navigation::Range,
}

#[derive(Clone, Copy)]
enum DetailGesture {
    Zoom {
        fraction: f64,
        factor: f64,
    },
    Pan {
        fraction: f64,
    },
    Drag {
        owner: egui::Id,
        start_x: Option<f32>,
        x: Option<f32>,
        width: f32,
        released: bool,
    },
}

struct TrackAction {
    gesture: Option<DetailGesture>,
    scope: TrackScope,
    clicked: bool,
    frame: Option<usize>,
    drag_start: Option<f64>,
    drag_time: Option<f64>,
    drag_finished: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OverviewPart {
    Background,
    Frame,
    Left,
    Right,
}
#[derive(Clone, Copy)]
struct OverviewDrag {
    part: OverviewPart,
    x: f32,
    context: (f64, f64),
    view: (f64, f64),
}

#[derive(Clone, Copy)]
enum TimelinePress {
    Ruler,
    Content(Pos2, (f64, f64)),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum InspectorTab {
    Packet,
    Journey,
    Retis,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ChartStyle {
    Bars,
    Line,
    Smooth,
}

#[derive(Clone, Copy)]
enum Action {
    Open,
    RetryOpen,
    OpenIndex,
    RecoverIndex,
    OpenIndexWorkbench,
    OpenArchiveCapture,
    #[cfg(target_os = "macos")]
    OpenManaged,
    Demo,
    Coursework,
    Close,
    Start,
}

/// Identity of the data on the canvas. The next capture interface is independent.
enum ViewedSource {
    File(PathBuf),
    Example(&'static str),
    Capture(String),
    Remote(String),
    Index,
    Evidence(PathBuf),
}

impl ViewedSource {
    fn heading(&self) -> (&'static str, std::borrow::Cow<'_, str>) {
        match self {
            Self::File(path) | Self::Evidence(path) => {
                let kind = if matches!(self, Self::File(_)) {
                    "抓包文件"
                } else {
                    "证据包"
                };
                (
                    kind,
                    path.file_name()
                        .unwrap_or(path.as_os_str())
                        .to_string_lossy(),
                )
            }
            Self::Example(name) => ("内置样例", (*name).into()),
            Self::Capture(interface) => ("本机记录", interface.as_str().into()),
            Self::Remote(interface) => ("远端记录", interface.as_str().into()),
            Self::Index => ("索引会话", "实收报文".into()),
        }
    }
}

struct IndexedSaveResult {
    generation: u64,
    destination: PathBuf,
    result: Result<(), String>,
}

#[derive(Clone, Copy)]
enum OpenKind {
    Capture,
    SavedIndex,
    RecoveredIndex,
}

type OpenReply = (u64, PathBuf, OpenKind, Result<OpenedData, String>);

struct OpenIssue {
    path: PathBuf,
    kind: OpenKind,
    message: String,
}

enum OpenedData {
    Capture(Session),
    Index(source::IndexedRecording),
}

enum CaptureBatch {
    Plain(Vec<protocol_analyzer_core::Observation>),
    Evidenced(Vec<protocol_analyzer_core::ObservedFrame>),
}

struct DetailSnapshot {
    generation: u64,
    index: usize,
    protocol: String,
    original_len: u32,
    section: u32,
    relative_time: f64,
    timestamp_ns: Option<i128>,
    linktype: Option<u32>,
    source: String,
    destination: String,
    fields: Result<Vec<source::Field>, String>,
    layers: Vec<protocol_analyzer_core::ProtocolLayer>,
    attribution: Option<protocol_analyzer_core::pktap::ProcessAttribution>,
    direction: Option<protocol_analyzer_core::PacketDirection>,
    raw: Result<Vec<u8>, String>,
}
struct NativeProbe {
    started: Instant,
    step: u8,
    busy: bool,
    long: bool,
    cycle: u64,
    appended: usize,
    last_batch: Instant,
    initial_outer: Option<Rect>,
    initial_view: Option<(f64, f64)>,
    initial_selection: Option<(f64, f64)>,
    first_index: usize,
    last_status: String,
}
struct Probe {
    path: std::path::PathBuf,
    started: Instant,
    requested: bool,
    detail: bool,
}
impl Analyzer {
    /// Create a separate bounded data provider for the currently selected
    /// remote snapshot. This does not replace or modify the local Session.
    fn prepare_viewport_provider(&mut self, remote: &crate::remote::Remote) -> Result<(), String> {
        let (identity, count, connected) = remote.selected_source().ok_or("未选择远端会话")?;
        if !connected || !remote.supports_range_view() {
            return Err("远端按需视窗不可用".into());
        }
        let (first, last) = remote.selected_time_bounds().ok_or("远端时间范围尚不可用")?;
        let bounds = crate::remote::shared_view::TimeBounds::new(first, last)?;
        let worker = remote.start_range_view()?;
        if worker.source() != &identity {
            return Err("远端视窗来源已变化".into());
        }
        self.viewport_provider = Some(viewport_provider::ViewportProvider::new(worker, bounds, count));
        Ok(())
    }
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        Self::new_with_mode(cc, false)
    }

    fn new_with_mode(cc: &eframe::CreationContext<'_>, dormant: bool) -> Self {
        if !dormant {
        cc.egui_ctx.set_theme(egui::Theme::Light);
        // Keep the selected size and the displayed preference in sync.
        cc.egui_ctx
            .options_mut(|options| options.zoom_with_keyboard = false);
        let mut style = (*cc.egui_ctx.style()).clone();
        style.visuals = egui::Visuals::light();
        platform::configure_fonts(cc, &mut style);
        theme::configure(&mut style);
        theme::install_numeric_font(&cc.egui_ctx);
        cc.egui_ctx.set_style(style);
        if let Ok(value) = std::env::var("PROTOCOL_ANALYZER_PROBE_SCALE") {
            if let Ok(scale) = value.parse::<f32>() {
                if scale.is_finite() && (0.5..=4.0).contains(&scale) {
                    cc.egui_ctx.set_pixels_per_point(scale);
                }
            }
        }
        if std::env::var_os("PROTOCOL_ANALYZER_PROBE_PPM").is_some() {
            eprintln!(
                "heading font {:?}, override {:?}",
                cc.egui_ctx
                    .style()
                    .text_styles
                    .get(&egui::TextStyle::Heading),
                cc.egui_ctx.style().override_font_id
            );
        }
        }
        let session = source::sample();
        let end = session.duration().max(0.001);
        #[cfg(target_os = "macos")]
        let (storage_preferences_path, managed_config, storage_preferences_error, storage_draft) = if dormant {
            (None, None, None, crate::recording_storage_view::RecordingStorageDraft::default())
        } else {
            let path = crate::recording_storage_preferences::application_path().ok();
            let loaded = path
                .as_deref()
                .map(crate::recording_storage_preferences::load);
            let (config, error) = match loaded {
                Some(Ok(config)) => (config, None),
                Some(Err(error)) => (None, Some(format!("本机录制存储设置无法读取：{error}"))),
                None => (None, Some("本机录制存储设置路径不可用。".into())),
            };
            let mut draft = crate::recording_storage_view::RecordingStorageDraft::default();
            if let Some(config) = &config {
                draft.enabled = true;
                draft.selected_parent = Some(config.selected_parent.clone());
                draft.retain_days_enabled = config.retention.retain_days.is_some();
                draft.retain_days_text = config
                    .retention
                    .retain_days
                    .map_or_else(String::new, |v| v.get().to_string());
                draft.max_bytes_enabled = config.retention.max_bytes.is_some();
                draft.max_gb_text = config.retention.max_bytes.map_or_else(String::new, |v| {
                    format!("{:.3}", v.get() as f64 / 1_000_000_000.0)
                });
                draft.automatic_retention = config.automatic_retention;
            }
            (path, config, error, draft)
        };
        let mut app = Self {
            remote: crate::remote::Remote::default(),
            remote_complete: false,
            remote_appending: false,
            workspace_remote: dormant,
            remote_range_mode: false,
            remote_range: None,
            viewport_provider: None,
            remote_download_open: false,
            session,
            viewed_source: ViewedSource::Example("演示流量"),
            view: (0.0, end),
            previous_view: None,
            focused_selection: None,
            selection: None,
            drag_start: None,
            drag_handle: None,
            timeline_press: None,
            chart_style: ChartStyle::Smooth,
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
            managed_config: managed_config.clone(),
            #[cfg(target_os = "macos")]
            pending_managed_open: None,
            #[cfg(target_os = "macos")]
            managed_open_scope: None,
            #[cfg(target_os = "macos")]
            storage_preferences_path,
            #[cfg(target_os = "macos")]
            storage_preferences_error,
            #[cfg(target_os = "macos")]
            storage_draft,
            #[cfg(target_os = "macos")]
            storage_auto_pending_config: None,
            #[cfg(target_os = "macos")]
            storage_status: None,
            #[cfg(target_os = "macos")]
            storage_preview: None,
            #[cfg(target_os = "macos")]
            storage_inspection: managed_config.map(|config| {
                crate::recording_storage_view::inspect_async(cc.egui_ctx.clone(), config, false)
            }),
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
            selected: None,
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
            playhead: end,
            replay_cursor: None,
            last_frame: Instant::now(),
            status: "演示数据 · 可打开抓包文件查看真实报文".into(),
            probe: None,
            unsaved: false,
            pending: None,
            open_rx: None,
            #[cfg(test)]
            open_test_gate: None,
            open_issue: None,
            opened_index: None,
            indexed_save_rx: None,
            pending_selection_export: None,
            selection_export_rx: None,
            capture: platform::CaptureController::default(),
            capture_session_started: false,
            capture_ingest_failed: false,
        };
        if dormant {
            return app;
        }
        let preference_id = egui::Id::new("workbench-preferences");
        let settings_probe = std::env::var_os("PROTOCOL_ANALYZER_PROBE_PPM").is_some()
            && std::env::var_os("PROTOCOL_ANALYZER_PROBE_SETTINGS").is_some();
        #[cfg(not(test))]
        let loaded = if settings_probe {
            Ok(None)
        } else {
            workbench_preferences::load_application()
        };
        #[cfg(test)]
        let loaded: std::io::Result<Option<workbench_preferences::WorkbenchPreferences>> = Ok(None);
        let (preferences, writable) = match loaded {
            Ok(value) => (value.unwrap_or_default(), !cfg!(test) && !settings_probe),
            Err(error) => {
                app.status = format!("工作台设置读取失败，已保留原文件：{error}");
                (Default::default(), false)
            }
        };
        #[cfg(not(test))]
        cc.egui_ctx
            .set_zoom_factor(f32::from(preferences.interface_scale) / 100.0);
        for rule in preferences
            .rules
            .iter()
            .filter(|rule| rule.applies_to(None))
        {
            let id = app.add_custom_track(rule.name.clone(), rule.filter.clone());
            if !rule.visible {
                app.set_custom_track_visible(id, false);
            }
        }
        cc.egui_ctx.data_mut(|data| {
            data.insert_temp(
                preference_id,
                WorkbenchPreferenceState {
                    value: preferences,
                    writable,
                },
            )
        });
        app.rebuild_filter();
        if app.capture.capabilities().available {
            if let Err(error) = app.capture.refresh() {
                app.status = format!("无法获取网卡：{error}。可在设置的“采集与存储”页刷新网卡。");
            } else if app.capture.interfaces.is_empty() {
                app.status =
                    "未找到可用网卡。请检查网络连接，再到设置的“采集与存储”页刷新网卡。".into();
            }
        }
        // The screenshot probe supplies its own deterministic dataset below.
        // Do not let a startup import race that probe and replace its state.
        // Unit tests pass explicit startup arguments to this same helper; the
        // test runner's own command-line flags are not capture paths.
        #[cfg(not(test))]
        if std::env::var_os("PROTOCOL_ANALYZER_PROBE_PPM").is_none()
            && std::env::var_os("PROTOCOL_ANALYZER_PROBE_MEMORY_MODE").is_none() {
            if std::env::var_os("PROTOCOL_ANALYZER_NATIVE_PROBE").is_some() {
                // This opt-in renderer diagnostic configures selections from
                // the supplied file during construction, so retain its old
                // synchronous setup instead of racing that configuration.
                if let Some(path) = startup_capture_path(std::env::args_os().skip(1)) {
                    match source::open(&path) {
                        Ok(session) => app.load_file(session, path),
                        Err(error) => app.report_open_issue(path, OpenKind::Capture, error),
                    }
                }
            } else {
                app.start_startup_capture(std::env::args_os().skip(1), &cc.egui_ctx);
            }
        }
        // Explicitly opted-in diagnostic: synthetic state, a renderer screenshot, then exit.
        if let Some(path) = std::env::var_os("PROTOCOL_ANALYZER_PROBE_PPM")
            .filter(|_| std::env::var_os("PROTOCOL_ANALYZER_PROBE_MEMORY_MODE").is_none()) {
            if std::env::var_os("PROTOCOL_ANALYZER_PROBE_REMOTE").is_some() {
                app.remote.open = true;
            }
            app.show_settings = settings_probe;
            if settings_probe {
                let topic = match std::env::var("PROTOCOL_ANALYZER_PROBE_SETTINGS").as_deref() {
                    Ok("timeline") => settings::Topic::Timeline,
                    Ok("recording") => settings::Topic::Recording,
                    Ok("diagnostics") => settings::Topic::Diagnostics,
                    _ => settings::Topic::Appearance,
                };
                cc.egui_ctx
                    .data_mut(|data| data.insert_temp(egui::Id::new("settings-topic"), topic));
            }
            let fixture = std::env::var_os("PROTOCOL_ANALYZER_PROBE_FIXTURE")
                .map(PathBuf::from)
                .and_then(|path| source::open(&path).ok().map(|session| (path, session)));
            let is_fixture = fixture.is_some();
            if let Some((path, session)) = fixture {
                app.load_file(session, path);
            } else {
                app.load_source(
                    source::sample(),
                    "演示数据".into(),
                    ViewedSource::Example("演示流量"),
                );
            }
            if !is_fixture {
                app.packet_filters = PacketFilterSet::new(
                    FilterMode::All,
                    vec![FilterCondition {
                        relation: FilterRelation::Is,
                        predicate: FilterPredicate::TextContains("udp".into()),
                    }],
                )
                .expect("fixed probe filter");
                app.selection = Some((1.0, 5.0));
                app.replay_active = true;
                app.playhead = 3.0;
                app.playing = true;
                app.selected = Some(10);
            }
            app.drawer_open = std::env::var_os("PROTOCOL_ANALYZER_PROBE_DRAWER").is_some();
            let detail_probe = std::env::var_os("PROTOCOL_ANALYZER_PROBE_DETAIL").is_some();
            if is_fixture && app.drawer_open && detail_probe {
                app.selected = (0..app.session.packets.len()).find(|&index| {
                    app.session
                        .attribution(index)
                        .and_then(|a| a.process)
                        .is_some()
                });
            }
            if std::env::var_os("PROTOCOL_ANALYZER_PROBE_COMPARISON").is_some() {
                let address = if is_fixture {
                    "192.0.2.10"
                } else {
                    "192.0.2.2"
                };
                let filter = PacketFilterSet::new(
                    FilterMode::All,
                    vec![FilterCondition {
                        relation: FilterRelation::Is,
                        predicate: FilterPredicate::Address {
                            direction: source::AddressDirection::Either,
                            matcher: address.parse().expect("probe IP"),
                        },
                    }],
                )
                .expect("fixed probe condition");
                app.add_custom_track(format!("{address} · 任一"), filter);
            }
            app.selected_field = app
                .selected
                .and_then(|i| app.session.fields(i).ok())
                .and_then(|fields| fields.first().map(|f| (f.offset, f.len)));
            app.rebuild_filter();
            if std::env::var_os("PROTOCOL_ANALYZER_PROBE_JOURNEY").is_some() {
                match journey::run() {
                    Ok(journey) => {
                        app.journey = Some(journey);
                        app.selected_journey_event = Some(0);
                        app.inspector_tab = InspectorTab::Journey;
                    }
                    Err(error) => app.status = format!("Journey probe failed: {error}"),
                }
            }
            app.probe = Some(Probe {
                path: path.into(),
                started: Instant::now(),
                requested: false,
                detail: detail_probe,
            });
        }
        if let Some(mode) = std::env::var_os("PROTOCOL_ANALYZER_NATIVE_PROBE")
            .filter(|_| std::env::var_os("PROTOCOL_ANALYZER_PROBE_MEMORY_MODE").is_none()) {
            let long = mode == "busy500k";
            let busy = mode == "busy" || long;
            if busy {
                let frame = source::sample().raw(0).expect("probe sample bytes");
                let source = protocol_analyzer_core::SourceMetadata {
                    backend: "synthetic-probe".into(),
                    interface: None,
                    clock: Some("synthetic".into()),
                };
                if let Ok(mut session) = Session::new_live(source) {
                    let count = if long { 500_000u64 } else { 4096u64 };
                    let started = Instant::now();
                    let mut ok = true;
                    for base in (0..count).step_by(4096) {
                        let limit = (base + 4096).min(count);
                        let observations = (base..limit)
                            .map(|i| protocol_analyzer_core::Observation {
                                timestamp_ticks: Some(i * 1000),
                                ticks_per_second: Some(1_000_000),
                                timestamp_offset_seconds: Some(0),
                                interface_id: 0,
                                section: 0,
                                linktype: 1,
                                original_len: frame.len() as u32,
                                data: frame.clone(),
                            })
                            .collect();
                        if let Err(error) = session.append_live(observations) {
                            eprintln!("NATIVE_PROBE preload failed: {error}");
                            ok = false;
                            break;
                        }
                    }
                    eprintln!(
                        "NATIVE_PROBE preload frames={} elapsed_ms={} synthetic=true",
                        session.packets.len(),
                        started.elapsed().as_millis()
                    );
                    if ok {
                        app.load_source(
                            session,
                            "合成繁忙视图 · 未采集网络".into(),
                            ViewedSource::Example("合成流量"),
                        );
                        app.follow_latest();
                    }
                }
            }
            let end = app.session.duration();
            app.selection = Some(if busy {
                (end - 5.0, end - 1.0)
            } else {
                (1.0, 5.0)
            });
            app.rebuild_filter();
            let first_index = if busy {
                app.session.packets.len().saturating_sub(3000)
            } else {
                10.min(app.session.packets.len().saturating_sub(2))
            };
            app.native_probe = Some(NativeProbe {
                started: Instant::now(),
                step: 0,
                busy,
                long,
                cycle: 0,
                appended: 0,
                last_batch: Instant::now(),
                initial_outer: None,
                initial_view: None,
                initial_selection: None,
                first_index,
                last_status: String::new(),
            });
        }
        if std::env::var_os("PROTOCOL_ANALYZER_PROBE_DENIED").is_some() {
            app.capture.permission_denied = true;
            app.status = "模拟无采集权限；可打开 PCAP 文件，程序不会自动申请管理员权限。".into();
        }
        app
    }
    #[cfg(test)]
    fn load(&mut self, session: Session, status: String) {
        self.load_source(session, status, ViewedSource::Example("测试数据"));
    }
    fn sync_workbench_preferences(&mut self, ctx: &egui::Context) {
        let id = egui::Id::new(if self.workspace_remote { "remote-workbench-preferences" } else { "workbench-preferences" });
        let Some(mut state) = ctx.data(|data| data.get_temp::<WorkbenchPreferenceState>(id)) else {
            return;
        };
        if !state.writable {
            return;
        }
        let mut next = state.value.clone();
        self.merge_portable_preferences(&mut next);
        if next != state.value {
            let path = if self.workspace_remote { workbench_preferences::remote_application_path() } else { workbench_preferences::application_path() };
            match path
                .and_then(|path| workbench_preferences::store(&path, &next))
            {
                Ok(()) => state.value = next,
                Err(error) => {
                    state.writable = false;
                    self.status = format!("工作台设置未保存：{error}");
                }
            }
            ctx.data_mut(|data| data.insert_temp(id, state));
        }
    }

    fn merge_portable_preferences(&self, next: &mut workbench_preferences::WorkbenchPreferences) {
        // Recording-bound rules require a verified stable recording identity.
        // Keep any such saved rules intact instead of rebinding them by path.
        let rules = &mut next.rules;
        rules
            .retain(|rule| !matches!(rule.scope, workbench_preferences::RuleScope::Portable));
        for track in &self.custom_tracks {
            let bound = recording_bound_filter(&track.filter);
            if !bound && !track.filter.is_empty() {
                rules.push(workbench_preferences::SavedRule {
                    name: track.name.clone(),
                    filter: track.filter.clone(),
                    visible: track.visible,
                    scope: workbench_preferences::RuleScope::Portable,
                });
            }
        }
    }

    fn load_file(&mut self, session: Session, path: PathBuf) {
        let status = format!("已打开抓包文件，共 {} 条报文。", session.packets.len());
        self.load_source(session, status, ViewedSource::File(path));
    }

    fn load_source(&mut self, session: Session, status: String, source: ViewedSource) {
        self.remote_complete = false;
        self.viewed_source = source;
        self.open_issue = None;
        self.pending_frame_query = None;
        self.pending_selection_export = None;
        self.opened_index = None;
        self.session = session;
        self.session_generation = self.session_generation.wrapping_add(2);
        self.unsaved = false;
        let end = self.session.duration().max(0.001);
        self.view = (0.0, end);
        self.previous_view = None;
        self.focused_selection = None;
        self.selection = None;
        self.selected = None;
        self.packet_from_analysis = false;
        self.selected_field = None;
        self.track_cache = None;
        self.indexed_catalog = None;
        self.indexed_lanes.clear();
        self.show_custom_tracks = false;
        self.reveal_custom_track = None;
        // Interface and section identifiers belong to a particular capture.
        self.custom_tracks.retain(|track| track.flow_key.is_none());
        for track in self.custom_tracks.iter().filter(|track| track.visible) {
            self.session
                .set_custom_track(track.id, track.filter.clone());
        }
        self.track_scope = TrackScope::Overall;
        self.packet_list_request = None;
        self.packet_filters = PacketFilterSet::default();
        self.pending_pinned_filter = None;
        self.drawer_open = false;
        self.drawer_dismissal = DrawerDismissal::default();
        self.link_cache = None;
        self.journey_finder.reset();
        self.playing = false;
        self.replay_active = false;
        self.timeline_press = None;
        self.drag_start = None;
        self.drag_handle = None;
        self.follow_live = false;
        self.pan_origin = None;
        self.overview_context = None;
        self.live_frame = None;
        self.overview_drag = None;
        self.track_drag_start = None;
        self.track_drag_projection = None;
        self.playhead = end;
        self.replay_cursor = None;
        self.status = status;
        self.rebuild_filter();
    }
    fn request_action(&mut self, action: Action, ctx: &egui::Context) {
        #[cfg(target_os = "macos")]
        if matches!(action, Action::Start) && self.storage_preferences_error.is_some() {
            self.status = "本机录制存储设置无法读取。请在设置中重新选择位置并应用，或应用关闭长期保存后再开始采集。".into();
            return;
        }
        if self.pending.is_some() {
            return;
        }
        if self.capture_busy() {
            self.status = "请先停止采集并等待数据处理完成。".into();
            return;
        }
        if self.indexed_save_rx.is_some() {
            self.status = "正在保存索引会话，请稍候。".into();
            return;
        }
        if self.open_rx.is_some() && !matches!(action, Action::Close) {
            self.status = "正在打开抓包文件，请稍候。".into();
            return;
        }
        if self.unsaved {
            self.pending = Some(action);
        } else {
            self.execute_action(action, ctx);
        }
    }
    fn execute_action(&mut self, action: Action, ctx: &egui::Context) {
        match action {
            #[cfg(target_os = "macos")]
            Action::OpenManaged => {
                if let Some((id, directory, parent)) = self.pending_managed_open.take() {
                    if self.storage_preferences_error.is_some()
                        || self
                            .managed_config
                            .as_ref()
                            .map(|config| &config.selected_parent)
                            != Some(&parent)
                    {
                        self.status = "录制保存位置已改变，请刷新列表后重试。".into();
                    } else {
                        self.start_open_checked(
                            directory,
                            OpenKind::SavedIndex,
                            ctx,
                            Some((parent, id)),
                            None,
                        );
                    }
                }
            }
            Action::RetryOpen => {
                if let Some(issue) = self.open_issue.take() {
                    self.start_open(issue.path, issue.kind, ctx);
                }
            }
            Action::Open | Action::OpenIndex | Action::RecoverIndex => {
                let dialog = rfd::FileDialog::new();
                let (kind, path) = match action {
                    Action::OpenIndex => (
                        OpenKind::SavedIndex,
                        dialog.set_title("打开索引会话目录").pick_folder(),
                    ),
                    Action::RecoverIndex => (
                        OpenKind::RecoveredIndex,
                        dialog
                            .set_title("选择要恢复的索引缓存目录")
                            .set_directory(std::env::temp_dir())
                            .pick_folder(),
                    ),
                    _ => (
                        OpenKind::Capture,
                        dialog
                            .add_filter("抓包文件", &["pcap", "pcapng"])
                            .pick_file(),
                    ),
                };
                if let Some(path) = path {
                    self.start_open(path, kind, ctx);
                }
            }
            Action::OpenIndexWorkbench => {
                if let Some(mut archive) = self.opened_index.take() {
                    self.load_source(
                        source::sample(),
                        "按实收顺序分页查看".into(),
                        ViewedSource::Index,
                    );
                    self.plot_detail = plot_ui::PlotCache::default();
                    self.plot_overview = plot_ui::PlotCache::default();
                    self.detail_snapshot = None;
                    self.filtered.shrink_to_fit();
                    archive.workbench = true;
                    self.opened_index = Some(archive);
                }
            }
            Action::OpenArchiveCapture => {
                if let Some((path, owner)) = self
                    .opened_index
                    .as_ref()
                    .and_then(IndexedArchive::capture_with_owner)
                {
                    self.start_open_checked(path, OpenKind::Capture, ctx, None, Some(owner));
                }
            }
            Action::Demo => self.load_source(
                source::sample(),
                "演示数据".into(),
                ViewedSource::Example("演示流量"),
            ),
            Action::Coursework => {
                match protocol_analyzer_core::Capture::from_bytes(
                    include_bytes!("../../../fixtures/coursework_attribution.pcapng").to_vec(),
                ) {
                    Ok(capture) => self.load_source(
                        source::from_capture(capture),
                        "已载入 7 条合成报文。".into(),
                        ViewedSource::Example("课程报文"),
                    ),
                    Err(error) => self.status = format!("课程样例无法打开：{error}"),
                }
            }
            Action::Start => {
                self.capture_index_requested = self.index_next_capture;
                self.capture_session_started = false;
                self.capture_ingest_failed = false;
                self.preparation = None;
                self.prepare_next = 0;
                self.prepare_expected = 0;
                #[cfg(target_os = "macos")]
                {
                    self.managed_auto_policy = None;
                }
                #[cfg(target_os = "macos")]
                let result = if let Some(config) = self.managed_config.as_ref() {
                    self.capture_index_requested = true;
                    self.capture
                        .start_managed(config)
                        .map(|(reserved, status)| {
                            let retain_seconds = config
                                .retention
                                .retain_days
                                .map(|days| u64::from(days.get()).saturating_mul(86_400));
                            self.managed_auto_policy = Some(ManagedAutoPolicySnapshot {
                                parent: config.selected_parent.clone(),
                                policy: crate::recording_library::auto::AutoPolicy {
                                    automatic: if config.automatic_retention {
                                        crate::recording_library::auto::AutomaticRetention::AfterSuccessfulSeal
                                    } else {
                                        crate::recording_library::auto::AutomaticRetention::Off
                                    },
                                    retain_seconds,
                                    max_recognized_bytes: config.retention.max_bytes.map(|v| v.get()),
                                    max_records: 16,
                                },
                            });
                            self.managed_reserved = Some(reserved);
                            status
                        })
                } else if self.capture.process_capture {
                    self.capture.start_pktap()
                } else {
                    self.capture.start(true)
                };
                #[cfg(not(target_os = "macos"))]
                let result = if self.capture.process_capture {
                    self.capture.start_pktap()
                } else {
                    self.capture.start(true)
                };
                self.status = match result {
                    Ok(status) => format!("{status}；当前显示原有数据。"),
                    Err(error) => format!("采集未启动：{error}；原有数据保留。"),
                };
            }
            Action::Close => {
                self.drawer_presenter.shutdown();
                self.drawer_alive = false;
                self.drawer_open = false;
                self.unsaved = false;
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
        }
    }
    fn save_dialog(&mut self) -> bool {
        let Some(path) = rfd::FileDialog::new()
            .set_file_name(if matches!(self.session.format(), "pcapng" | "live") {
                "capture.pcapng"
            } else {
                "capture.pcap"
            })
            .save_file()
        else {
            return false;
        };
        match self.session.save_new(&path) {
            Ok(()) => {
                self.unsaved = false;
                self.status = format!("已保存完整抓包至 {}", path.display());
                true
            }
            Err(e) => {
                self.status = format!("保存失败：{e}");
                false
            }
        }
    }

    fn indexed_save_dialog(&mut self, ctx: &egui::Context) {
        if let Some(path) = rfd::FileDialog::new()
            .set_title("另存索引会话为新目录")
            .set_file_name("capture.paindex")
            .save_file()
        {
            self.start_indexed_save(path, ctx);
        }
    }

    fn start_indexed_save(&mut self, destination: PathBuf, ctx: &egui::Context) {
        if self.indexed_save_rx.is_some() || self.capture_busy() {
            return;
        }
        let job = match self.session.prepare_indexed_snapshot_save() {
            Ok(job) => job,
            Err(error) => {
                self.status = format!("无法另存索引会话：{error}");
                return;
            }
        };
        let generation = self.session_generation;
        let (send, receive) = std::sync::mpsc::sync_channel(1);
        let wake = ctx.clone();
        match std::thread::Builder::new()
            .name("save-indexed-capture".into())
            .spawn(move || {
                let result = job.write_new(&destination);
                let _ = send.send(IndexedSaveResult {
                    generation,
                    destination,
                    result,
                });
                wake.request_repaint();
            }) {
            Ok(_) => {
                self.indexed_save_rx = Some(receive);
                self.status = "正在保存索引会话…".into();
                ctx.request_repaint();
            }
            Err(error) => self.status = format!("无法启动索引会话保存任务：{error}"),
        }
    }

    fn poll_indexed_save(&mut self) {
        let Some(receive) = &self.indexed_save_rx else {
            return;
        };
        use std::sync::mpsc::TryRecvError;
        match receive.try_recv() {
            Ok(IndexedSaveResult {
                generation,
                destination,
                result,
            }) => {
                if generation == self.session_generation {
                    self.status = match result {
                        Ok(()) => {
                            self.unsaved = false;
                            format!("已保存索引会话到 {}", destination.display())
                        }
                        Err(error) => format!("无法另存索引会话：{error}"),
                    };
                }
            }
            Err(TryRecvError::Empty) => return,
            Err(TryRecvError::Disconnected) => self.status = "索引会话保存已中断。".into(),
        }
        self.indexed_save_rx = None;
    }

    fn selection_editing(&self) -> bool {
        self.drag_start.is_some() || self.drag_handle.is_some() || self.track_drag_start.is_some()
    }

    fn track_scope_label(&self) -> String {
        match &self.track_scope {
            TrackScope::Overall => "总体".into(),
            TrackScope::Custom(id) => self
                .custom_tracks
                .iter()
                .find(|track| track.id == *id)
                .map_or("自定义轨道".into(), |track| track.name.clone()),
            TrackScope::App(key) => key.as_ref().map_or_else(|| "进程未知".into(), app_key_name),
            TrackScope::RecordedName(_, name) => format!("按记录名称汇总 · {name}"),
        }
    }

    fn selection_snapshot(&mut self) -> Result<(SelectionSnapshot, Vec<usize>), &'static str> {
        let (a, b) = self.selection.ok_or("请先框选要导出的时间范围。")?;
        if !a.is_finite() || !b.is_finite() || a == b {
            return Err("当前选区没有有效的时间范围。");
        }
        if self.selection_editing() {
            return Err("请先完成选区拖动。");
        }
        self.rebuild_filter();
        if self.packet_query_pending() {
            return Err("筛选中，请等当前查询完成后再导出。");
        }
        let count = self.filtered_len();
        if count == 0 {
            return Err("当前选区内没有符合条件的报文。");
        }
        // Explicit selections use the full result, including rows outside the
        // visible list and viewport. Keep the IDs owned before opening a dialog.
        let mut ids = self.filtered_page(0, count);
        if ids.len() != count {
            return Err("筛选结果已变化，请重新导出。");
        }
        ids.sort_unstable();
        Ok((
            SelectionSnapshot {
                count,
                section: self.session.active_section,
                range: (a.min(b), a.max(b)),
                clock_origin: self.clock_origin(),
                track: self.track_scope_label(),
                track_filter: if let TrackScope::Custom(id) = self.track_scope {
                    self.custom_tracks
                        .iter()
                        .find(|track| track.id == id)
                        .map(|track| track.filter.clone())
                } else {
                    None
                },
                filters: self.packet_filters.clone(),
                replay: self.replay_active.then_some(IndexedReplay {
                    playhead: self.playhead,
                    cursor: self.replay_cursor,
                }),
            },
            ids,
        ))
    }

    fn selection_export_blocker(&self) -> Option<&'static str> {
        if self.remote.open && !self.remote_complete {
            return Some("远端分析视图可能尚未同步完整，请使用远端录制下载原始数据。");
        }
        if self.selection.is_none() {
            return Some("请先框选要导出的时间范围。");
        }
        if self.capture_busy() {
            return Some("请先停止采集并等待数据处理完成。");
        }
        if self.open_rx.is_some() || self.pending.is_some() {
            return Some("请先完成当前文件操作。");
        }
        if self.selection_export_rx.is_some() || self.pending_selection_export.is_some() {
            return Some("已有一个选区导出正在处理。");
        }
        if self.selection_editing() {
            return Some("请先完成选区拖动。");
        }
        if self.packet_query_pending() {
            return Some("筛选中，请等当前查询完成后再导出。");
        }
        self.session.selection_export_blocker()
    }

    fn prepare_selection_export(&mut self) -> Result<SelectionExport, String> {
        if let Some(reason) = self.selection_export_blocker() {
            return Err(reason.into());
        }
        let (selection, ids) = self.selection_snapshot()?;
        let source = self.session.selection_export_source(ids)?;
        Ok(SelectionExport { selection, source })
    }

    fn show_selection_export(&mut self, ctx: &egui::Context) {
        let Some(export) = &self.pending_selection_export else {
            return;
        };
        let response = egui::Modal::new(egui::Id::new("export-selection")).show(ctx, |ui| {
            ui.set_width(360.0);
            ui.heading("导出选区");
            ui.label(format!(
                "{} 条报文 · {}",
                export.selection.count,
                export.source.format_label()
            ));
            ui.label(export.selection.range_label());
            ui.label(&export.selection.track);
            if export
                .selection
                .track_filter
                .as_ref()
                .is_some_and(|filter| !filter.is_empty())
                || !export.selection.filters.is_empty()
            {
                egui::ScrollArea::vertical()
                    .max_height(116.0)
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        if let Some(filter) = export
                            .selection
                            .track_filter
                            .as_ref()
                            .filter(|filter| !filter.is_empty())
                        {
                            ui.add(
                                egui::Label::new(format!(
                                    "轨道条件 · {}",
                                    packet_filter_ui::filter_label(filter)
                                ))
                                .wrap(),
                            );
                        }
                        if !export.selection.filters.is_empty() {
                            ui.add(
                                egui::Label::new(format!(
                                    "列表筛选 · {}",
                                    packet_filter_ui::filter_label(&export.selection.filters)
                                ))
                                .wrap(),
                            );
                        }
                    });
            }
            if let Some(cutoff) = export.selection.replay_label() {
                ui.label(cutoff);
            }
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                let cancel = ui.button("取消").clicked();
                let choose = ui.button("选择保存位置…").clicked();
                (cancel, choose)
            })
            .inner
        });
        if response.inner.0 || response.should_close() {
            self.pending_selection_export = None;
            return;
        }
        if response.inner.1 {
            let Some(export) = self.pending_selection_export.take() else {
                return;
            };
            let extension = export.source.extension();
            let path = rfd::FileDialog::new()
                .add_filter(export.source.format_label(), &[extension])
                .set_file_name(format!("selection.{extension}"))
                .save_file();
            if let Some(path) = path {
                self.start_selection_export(export, path, ctx);
            }
        }
    }

    fn start_selection_export(
        &mut self,
        export: SelectionExport,
        path: std::path::PathBuf,
        ctx: &egui::Context,
    ) {
        let extension = export.source.extension();
        let path = if path.extension().is_none() {
            path.with_extension(extension)
        } else if path
            .extension()
            .is_some_and(|actual| actual.eq_ignore_ascii_case(extension))
        {
            path
        } else {
            self.status = format!("请使用 .{extension} 扩展名导出此选区。");
            return;
        };
        if path.symlink_metadata().is_ok() {
            self.status = "目标已存在，请为选区选择新文件名。".into();
            return;
        }
        let count = export.selection.count;
        let (send, receive) = std::sync::mpsc::sync_channel(1);
        let wake = ctx.clone();
        let worker = std::thread::Builder::new()
            .name("selection-export".into())
            .spawn(move || {
                let message = match export.source.write_new(&path) {
                    Ok(()) => format!("已导出 {count} 条报文至 {}", path.display()),
                    Err(error) => format!("无法导出选区：{error}"),
                };
                let _ = send.send(message);
                wake.request_repaint();
            });
        match worker {
            Ok(_) => {
                self.selection_export_rx = Some(receive);
                self.status = format!("正在导出 {count} 条报文…");
            }
            Err(error) => self.status = format!("无法启动选区导出：{error}"),
        }
    }

    fn poll_selection_export(&mut self) {
        let Some(receive) = &self.selection_export_rx else {
            return;
        };
        use std::sync::mpsc::TryRecvError;
        self.status = match receive.try_recv() {
            Ok(message) => message,
            Err(TryRecvError::Empty) => return,
            Err(TryRecvError::Disconnected) => "选区导出中断。".into(),
        };
        self.selection_export_rx = None;
    }
    fn report_open_issue(&mut self, path: PathBuf, kind: OpenKind, message: String) {
        let name = path
            .file_name()
            .unwrap_or(path.as_os_str())
            .to_string_lossy();
        self.status = format!("无法打开 {name}：{message}");
        self.open_issue = Some(OpenIssue {
            path,
            kind,
            message,
        });
    }

    #[cfg(target_os = "macos")]
    fn request_managed_open(&mut self, id: String, directory: PathBuf, ctx: &egui::Context) {
        if self.pending.is_some()
            || self.capture_busy()
            || self.indexed_save_rx.is_some()
            || self.open_rx.is_some()
        {
            self.status = "请先完成当前操作，再打开本机录制。".into();
            return;
        }
        if self.storage_preferences_error.is_some() {
            self.status = "本机录制存储设置无法读取，请先重新应用设置。".into();
            return;
        }
        let Some(parent) = self
            .managed_config
            .as_ref()
            .map(|config| config.selected_parent.clone())
        else {
            self.status = "请先应用录制保存位置，再打开本机录制。".into();
            return;
        };
        self.pending_managed_open = Some((id, directory, parent));
        self.request_action(Action::OpenManaged, ctx);
    }

    fn start_open(&mut self, path: PathBuf, kind: OpenKind, ctx: &egui::Context) {
        self.start_open_checked(path, kind, ctx, None, None);
    }

    fn start_startup_capture(
        &mut self,
        args: impl IntoIterator<Item = std::ffi::OsString>,
        ctx: &egui::Context,
    ) {
        if let Some(path) = startup_capture_path(args) {
            self.start_open(path, OpenKind::Capture, ctx);
        }
    }

    fn start_open_checked(
        &mut self,
        path: PathBuf,
        kind: OpenKind,
        ctx: &egui::Context,
        managed: Option<(PathBuf, String)>,
        archive_owner: Option<std::sync::Arc<source::IndexedRecording>>,
    ) {
        #[cfg(target_os = "macos")]
        {
            self.managed_open_scope = managed.as_ref().map(|(parent, _)| parent.clone());
        }
        let (send, receive) = std::sync::mpsc::sync_channel(1);
        let generation = self.session_generation;
        self.open_issue = None;
        let name = path
            .file_name()
            .unwrap_or(path.as_os_str())
            .to_string_lossy();
        self.status = format!("正在打开 {name}…");
        let wake = ctx.clone();
        #[cfg(test)]
        let open_test_gate = self.open_test_gate.take();
        match std::thread::Builder::new()
            .name("open-capture".into())
            .spawn(move || {
                let sender = OpenWorkerSender {
                    sender: Some(send),
                    wake,
                };
                // Holding the archive across the whole import removes the gap
                // before source::open acquires its own lease and snapshots bytes.
                let _archive_owner = archive_owner;
                #[cfg(test)]
                if let Some((ready, resume)) = open_test_gate {
                    let _ = ready.send(());
                    let _ = resume.recv_timeout(std::time::Duration::from_secs(10));
                }
                let result = match managed {
                    Some((parent, id)) => (|| {
                        let parent = parent
                            .canonicalize()
                            .map_err(|error| format!("无法核对本机录制：{error}"))?;
                        let expected = parent
                            .join(crate::recording_library::LIBRARY_DIR)
                            .join("captures")
                            .join(&id);
                        if path != expected
                            || path.file_name().and_then(|name| name.to_str()) != Some(id.as_str())
                        {
                            return Err("录制列表已变化或该记录尚未封存，请刷新列表后重试。".into());
                        }
                        let recording = source::IndexedRecording::open(&path)
                            .map_err(|error| format!("录制列表已变化或该记录尚未封存：{error}"))?;
                        // The returned recording retains a shared lease while the
                        // existing validator checks just this record's exact shape.
                        crate::recording_library::read_record(&path, &id)
                            .map_err(|error| format!("录制列表已变化或该记录尚未封存：{error}"))?;
                        Ok(OpenedData::Index(recording))
                    })(),
                    None => match kind {
                        OpenKind::Capture => source::open(&path).map(OpenedData::Capture),
                        OpenKind::SavedIndex => {
                            source::IndexedRecording::open(&path).map(OpenedData::Index)
                        }
                        OpenKind::RecoveredIndex => {
                            source::IndexedRecording::open_recovered(&path).map(OpenedData::Index)
                        }
                    },
                };
                let _ = sender
                    .sender
                    .as_ref()
                    .unwrap()
                    .send((generation, path, kind, result));
            }) {
            Ok(_) => self.open_rx = Some(receive),
            Err(error) => {
                #[cfg(target_os = "macos")]
                {
                    self.managed_open_scope = None;
                }
                self.status = format!("无法启动打开任务：{error}");
            }
        }
        ctx.request_repaint();
    }

    fn poll_open(&mut self, _ctx: &egui::Context) {
        if let Some(receiver) = &self.open_rx {
            match receiver.try_recv() {
                Ok((generation, path, kind, result)) => {
                    self.open_rx = None;
                    #[cfg(target_os = "macos")]
                    let managed_scope = self.managed_open_scope.take();
                    #[cfg(not(target_os = "macos"))]
                    let managed_scope: Option<PathBuf> = None;
                    #[cfg(target_os = "macos")]
                    if let Some(parent) = &managed_scope {
                        if self.storage_preferences_error.is_some()
                            || self
                                .managed_config
                                .as_ref()
                                .map(|config| &config.selected_parent)
                                != Some(parent)
                        {
                            self.status = "录制保存位置已改变，请刷新列表后重试。".into();
                            return;
                        }
                    }
                    if generation != self.session_generation {
                        return;
                    }
                    match result {
                        Ok(OpenedData::Capture(session)) => {
                            self.load_file(session, path);
                        }
                        Ok(OpenedData::Index(index)) => {
                            self.status = if index.saved_capture().is_some() {
                                format!("已打开索引会话 · 实收报文索引 {} 条", index.len())
                            } else {
                                format!("未封存 · 只读恢复 · 已提交的实收报文 {} 条", index.len())
                            };
                            if let Some(metadata) = index.managed_metadata() {
                                let dropped = metadata["quality"]["application_dropped"]
                                    .as_u64()
                                    .map_or("未知".to_owned(), |n| n.to_string());
                                self.status
                                    .push_str(&format!(" · 预览队列丢弃 {dropped} 条"));
                            }
                            self.opened_index = Some(IndexedArchive::new(index));
                        }
                        Err(error) if managed_scope.is_some() => {
                            self.status = format!("无法打开本机录制：{error}");
                        }
                        Err(error) => self.report_open_issue(path, kind, error),
                    }
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {}
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    self.open_rx = None;
                    #[cfg(target_os = "macos")]
                    {
                        self.managed_open_scope = None;
                    }
                    self.status = "打开文件失败：后台任务意外结束。".into();
                }
            }
        }
    }
    fn append_capture_batch(
        &mut self,
        source: protocol_analyzer_core::SourceMetadata,
        batch: CaptureBatch,
    ) {
        if !self.capture_session_started {
            #[cfg(target_os = "macos")]
            let result = if let Some(reserved) = &self.managed_reserved {
                Session::new_live_managed(source.clone(), reserved)
            } else if self.capture_index_requested {
                Session::new_live_indexed(source.clone())
            } else {
                Session::new_live(source.clone())
            };
            #[cfg(not(target_os = "macos"))]
            let result = if self.capture_index_requested {
                Session::new_live_indexed(source.clone())
            } else {
                Session::new_live(source.clone())
            };
            match result {
                Ok(session) => {
                    let interface = source.interface.as_deref().unwrap_or("网卡未知").to_owned();
                    self.load_source(session, "采集中".into(), ViewedSource::Capture(interface));
                    self.capture_session_started = true;
                    self.follow_latest();
                }
                Err(error) => {
                    self.capture_ingest_failed = true;
                    self.status = format!("无法建立会话：{error}");
                    self.capture.stop();
                    return;
                }
            }
        }
        use source::session_worker::{PreparationWorker, PrepareCommand};
        let worker = self
            .preparation
            .get_or_insert_with(|| PreparationWorker::start(4));
        let sequence = self.prepare_next;
        self.prepare_next = self.prepare_next.wrapping_add(1);
        let command = match batch {
            CaptureBatch::Plain(observations) => PrepareCommand::Plain {
                sequence,
                source,
                observations,
            },
            CaptureBatch::Evidenced(frames) => PrepareCommand::Evidenced {
                sequence,
                source,
                frames,
            },
        };
        self.prepare_outstanding += 1;
        if !self.prepare_pending.is_empty() {
            self.prepare_pending.push_back(command);
        } else if let Err((_reason, command)) = worker.try_send(command) {
            self.prepare_pending.push_back(command);
        }
    }
    fn commit_capture_batch(&mut self, prepared: source::PreparedLiveBatch) {
        let old_reference = self
            .session
            .time_indices(
                self.session.active_section,
                f64::NEG_INFINITY,
                f64::INFINITY,
            )
            .next()
            .map(|index| (index, self.session.packets[index].time));
        let appended = self.session.commit_prepared(prepared);
        match appended {
            Ok(_) => {
                if let Some((index, old_time)) = old_reference {
                    let delta = self.session.packets[index].time - old_time;
                    if delta != 0.0 {
                        self.track_cache = None;
                        self.plot_detail = plot_ui::PlotCache::default();
                        self.plot_overview = plot_ui::PlotCache::default();
                        if let Some((a, b)) = self.selection {
                            self.selection = Some((a + delta, b + delta));
                        }
                        if let Some(start) = &mut self.track_drag_start {
                            *start += delta;
                        }
                        if let Some(projection) = &mut self.track_drag_projection {
                            projection.0 += delta;
                            projection.1 += delta;
                        }
                        if let Some(start) = &mut self.drag_start {
                            *start += delta;
                        }
                        if let Some(TimelinePress::Content(_, projection)) =
                            &mut self.timeline_press
                        {
                            projection.0 += delta;
                            projection.1 += delta;
                        }
                        self.playhead += delta;
                        if !self.follow_live {
                            self.view = (self.view.0 + delta, self.view.1 + delta);
                        }
                    }
                }
                if !self.replay_active {
                    self.playhead = self.session.duration();
                }
                self.unsaved = true;
                self.capture_filter_dirty = true;
            }
            Err(error) => {
                self.capture_ingest_failed = true;
                self.status = format!("无法加入采集数据：{error}");
                self.capture.stop();
            }
        }
    }
    fn capture_busy(&self) -> bool {
        self.capture.capabilities().active
            || self.prepare_outstanding > 0
            || self.capture_finish_pending.is_some()
            || self.managed_capture_busy()
    }
    #[cfg(target_os = "macos")]
    fn persist_storage_config(
        &mut self,
        config: Option<crate::recording_staging::RecordingStorageConfig>,
        ctx: &egui::Context,
    ) {
        let result = self
            .storage_preferences_path
            .as_deref()
            .ok_or_else(|| std::io::Error::other("preference path unavailable"))
            .and_then(|path| crate::recording_storage_preferences::store(path, config.as_ref()));
        match result {
            Ok(()) => {
                self.managed_config = config.clone();
                self.storage_preferences_error = None;
                self.storage_preview = None;
                self.storage_release_notice = None;
                self.storage_status = None;
                self.storage_inspection = config.map(|config| {
                    crate::recording_storage_view::inspect_async(ctx.clone(), config, false)
                });
                self.status = "本机录制存储设置已应用到之后开始的录制。".into();
            }
            Err(error) => {
                self.storage_preferences_error = Some(format!("无法保存本机录制存储设置：{error}"));
            }
        }
    }
    #[cfg(target_os = "macos")]
    fn refresh_storage_inventory(&mut self, ctx: &egui::Context) {
        self.storage_preview = None;
        self.storage_status = None;
        self.storage_inspection = self
            .managed_config
            .clone()
            .map(|config| crate::recording_storage_view::inspect_async(ctx.clone(), config, false));
    }
    fn managed_capture_busy(&self) -> bool {
        #[cfg(target_os = "macos")]
        {
            self.managed_finishing || self.managed_seal_rx.is_some()
        }
        #[cfg(not(target_os = "macos"))]
        {
            false
        }
    }
    fn drain_preparations(&mut self) {
        use source::session_worker::{PrepareEvent, SubmitError};
        loop {
            let result = match self.preparation.as_ref() {
                Some(worker) => worker.try_recv(),
                None => break,
            };
            match result {
                Ok(PrepareEvent::Prepared { sequence, result }) => {
                    self.prepare_outstanding = self.prepare_outstanding.saturating_sub(1);
                    if sequence != self.prepare_expected {
                        self.capture_ingest_failed = true;
                        self.session.mark_ingest_incomplete();
                        self.status = "采集处理顺序异常，无法保存完整记录。".into();
                        self.capture.stop();
                    } else {
                        self.prepare_expected = self.prepare_expected.wrapping_add(1);
                        match result {
                            Ok(batch) => self.commit_capture_batch(batch),
                            Err(error) => {
                                self.capture_ingest_failed = true;
                                self.session.mark_ingest_incomplete();
                                self.status = format!("无法处理采集数据：{error}");
                                self.capture.stop();
                            }
                        }
                    }
                }
                Ok(PrepareEvent::Barrier { sequence }) => {
                    self.prepare_outstanding = self.prepare_outstanding.saturating_sub(1);
                    if sequence != self.prepare_expected {
                        self.capture_ingest_failed = true;
                        self.session.mark_ingest_incomplete();
                        self.status = "采集处理顺序异常，无法保存完整记录。".into();
                    } else {
                        self.prepare_expected = self.prepare_expected.wrapping_add(1);
                    }
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => break,
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    self.capture_ingest_failed = true;
                    self.session.mark_ingest_incomplete();
                    self.status = "采集处理线程意外结束，无法保存完整记录。".into();
                    self.capture.stop();
                    self.prepare_pending.clear();
                    self.prepare_outstanding = 0;
                    self.prepare_barrier_required = false;
                    self.preparation = None;
                    break;
                }
            }
        }
        while let Some(command) = self.prepare_pending.pop_front() {
            if let Some(worker) = &self.preparation {
                if let Err((reason, command)) = worker.try_send(command) {
                    match reason {
                        SubmitError::Busy => {
                            self.prepare_pending.push_front(command);
                            break;
                        }
                        SubmitError::Closed => {
                            self.prepare_outstanding = self.prepare_outstanding.saturating_sub(1);
                            self.capture_ingest_failed = true;
                            self.session.mark_ingest_incomplete();
                            self.status = "采集处理线程不可用，无法保存完整记录。".into();
                            self.capture.stop();
                        }
                    }
                }
            }
        }
        if self.prepare_barrier_required && self.prepare_pending.is_empty() {
            let sequence = self.prepare_next;
            self.prepare_next = self.prepare_next.wrapping_add(1);
            self.prepare_outstanding += 1;
            self.prepare_barrier_required = false;
            let command = source::session_worker::PrepareCommand::Barrier { sequence };
            if let Some(worker) = &self.preparation {
                if let Err((_reason, command)) = worker.try_send(command) {
                    self.prepare_pending.push_back(command);
                }
            }
        }
        if self.prepare_outstanding == 0
            && !self.prepare_barrier_required
            && self.prepare_pending.is_empty()
        {
            if let Some(event) = self.capture_finish_pending.take() {
                self.preparation = None;
                self.handle_capture_event(event);
            }
        }
    }
    fn finish_capture(
        &mut self,
        reason: protocol_analyzer_core::StopReason,
        kernel_dropped: protocol_analyzer_core::Knowledge<u64>,
        queue_dropped: u64,
        recording: Option<Option<std::fs::File>>,
    ) {
        let failure = match &reason {
            protocol_analyzer_core::StopReason::Failed(error) => Some(error.clone()),
            _ => None,
        };
        if self.capture_session_started {
            self.session.finish_live(
                reason,
                kernel_dropped,
                protocol_analyzer_core::Knowledge::Known(queue_dropped),
                protocol_analyzer_core::Knowledge::Unknown,
            );
            if recording.is_none() {
                self.status = if self.capture_ingest_failed {
                    "采集数据未完整加入会话；仅可保存已收到的数据。".into()
                } else {
                    match &failure {
                        Some(error) => format!("采集失败：{error}；已收到的数据可以保存。"),
                        None => "采集已结束，可以保存已收到的数据。".into(),
                    }
                };
            }
            if let Some(recording) = recording {
                if self.capture_ingest_failed {
                    self.status = "采集数据未完整加入会话，无法保存为完整记录。".into();
                } else if let Some(recording) = recording {
                    match self.session.set_original_recording(recording) {
                        Ok(()) => {
                            self.status = if let Some(error) = &failure {
                                format!("采集失败：{error}；已收到的数据可以保存。")
                            } else if queue_dropped == 0 {
                                "采集已停止，可以保存原始记录。".into()
                            } else {
                                format!("采集已停止；显示队列丢弃 {queue_dropped} 帧，保存的原始记录可包含这些帧。")
                            }
                        }
                        Err(error) => self.status = format!("无法保存完整原始记录：{error}"),
                    }
                } else {
                    self.status = format!(
                        "原始录制不完整，无法保存为完整记录。{}",
                        failure.as_deref().unwrap_or("")
                    );
                }
            }
        } else if let Some(error) = &failure {
            self.status = if error.contains("已取消系统授权") {
                "已取消系统授权；当前显示和保存的仍是原有数据。".into()
            } else {
                format!("采集未启动或失败：{error}；当前显示和保存的仍是原有数据。")
            };
        } else {
            self.status = if queue_dropped == 0 {
                "本次采集已结束，界面没有收到报文；当前显示和保存的仍是原有数据。".into()
            } else {
                format!("本次采集已结束，界面没有收到报文，显示队列丢弃 {queue_dropped} 帧；当前显示和保存的仍是原有数据。")
            };
        }
        #[cfg(target_os = "macos")]
        if let Some(reserved) = &self.managed_reserved {
            if self.capture_session_started && failure.is_none() && !self.capture_ingest_failed {
                self.managed_finishing = true;
                self.status = format!("正在完成录制索引：{}", reserved.directory.display());
            } else {
                self.status = format!(
                    "{}；未完成录制保留在 {}",
                    self.status,
                    reserved.directory.display()
                );
                self.managed_reserved = None;
                self.managed_auto_policy = None;
            }
        }
    }
    #[cfg(target_os = "macos")]
    fn poll_managed_seal(&mut self, ctx: &egui::Context) {
        use std::sync::mpsc::TryRecvError;
        if let Some(rx) = &self.managed_seal_rx {
            match rx.try_recv() {
                Ok(result) => {
                    self.managed_seal_rx = None;
                    self.managed_reserved = None;
                    self.managed_finishing = false;
                    self.status = match result {
                        Ok((receipt, automatic)) => {
                            self.unsaved = false;
                            if automatic.is_some() {
                                self.refresh_storage_inventory(ctx);
                            }
                            let mut message = format!("录制已保存：{}", receipt.path.display());
                            if let Some(report) = automatic {
                                message.push_str("；");
                                message.push_str(&automatic_report_label(report));
                            }
                            message
                        }
                        Err(error) => format!("录制封存失败：{error}"),
                    };
                }
                Err(TryRecvError::Empty) => request_paced_repaint(ctx, 50),
                Err(TryRecvError::Disconnected) => {
                    self.managed_seal_rx = None;
                    self.managed_finishing = false;
                    let path = self
                        .managed_reserved
                        .take()
                        .map(|r| r.directory.display().to_string())
                        .unwrap_or_default();
                    self.status = format!("录制封存线程中断；未完成录制保留在 {path}");
                }
            }
            return;
        }
        if !self.managed_finishing {
            return;
        }
        match self.session.indexed_checkpoint_status() {
            source::IndexedCheckpointStatus::Pending => {
                request_paced_repaint(ctx, 33);
                return;
            }
            source::IndexedCheckpointStatus::Ready => (),
            status => {
                self.managed_finishing = false;
                self.managed_auto_policy = None;
                let path = self
                    .managed_reserved
                    .take()
                    .map(|r| r.directory.display().to_string())
                    .unwrap_or_default();
                self.status = format!("录制索引未完成（{status:?}）；未完成录制保留在 {path}");
                return;
            }
        }
        let Some(reserved) = self.managed_reserved.as_ref().cloned() else {
            self.managed_finishing = false;
            self.managed_auto_policy = None;
            return;
        };
        let path = reserved.directory.display().to_string();
        let job = match self.session.prepare_indexed_snapshot_save() {
            Ok(job) => job,
            Err(error) => {
                self.managed_finishing = false;
                self.managed_reserved = None;
                self.managed_auto_policy = None;
                self.status = format!("无法封存录制：{error}；未完成录制保留在 {path}");
                return;
            }
        };
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let wake = ctx.clone();
        let automatic = self.managed_auto_policy.take();
        let spawn = std::thread::Builder::new()
            .name("seal-managed-capture".into())
            .spawn(move || {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|v| v.as_secs())
                    .map_err(|e| e.to_string());
                let seal_time = now.as_ref().ok().copied();
                let sealed = now.and_then(|now| job.publish_managed(reserved, now));
                let result =
                    after_successful_managed_seal(automatic, sealed, |snapshot, receipt| {
                        crate::recording_library::auto::LibraryMutationGuard::try_acquire(
                            &snapshot.parent,
                        )
                        .and_then(|guard| {
                            crate::recording_library::auto::run_after_seal(
                                &guard,
                                snapshot.policy,
                                seal_time.expect("successful seal requires a timestamp"),
                                receipt,
                            )
                        })
                        .map_err(|error| error.to_string())
                    })
                    .map_err(|error| format!("{error}；未完成录制保留在 {path}"));
                let _ = tx.send(result);
                wake.request_repaint();
            });
        match spawn {
            Ok(_) => {
                self.managed_seal_rx = Some(rx);
                self.status = "正在封存录制…".into();
                request_paced_repaint(ctx, 50);
            }
            Err(error) => {
                self.managed_finishing = false;
                self.managed_auto_policy = None;
                let path = self
                    .managed_reserved
                    .take()
                    .map(|r| r.directory.display().to_string())
                    .unwrap_or_default();
                self.status = format!("无法启动封存：{error}；未完成录制保留在 {path}");
            }
        }
    }
    fn handle_capture_event(&mut self, event: platform::CaptureEvent) {
        if matches!(
            event,
            platform::CaptureEvent::Finished { .. }
                | platform::CaptureEvent::FinishedRecording { .. }
        ) && self.preparation.is_some()
        {
            self.capture_finish_pending = Some(event);
            self.prepare_barrier_required = true;
            return;
        }
        match event {
            platform::CaptureEvent::Batch {
                source,
                observations,
            } => {
                self.append_capture_batch(source, CaptureBatch::Plain(observations));
            }
            platform::CaptureEvent::BatchWithEvidence { source, frames } => {
                self.append_capture_batch(source, CaptureBatch::Evidenced(frames));
            }
            platform::CaptureEvent::Finished {
                reason,
                kernel_dropped,
                queue_dropped,
            } => {
                self.finish_capture(reason, kernel_dropped, queue_dropped, None);
            }
            platform::CaptureEvent::FinishedRecording {
                reason,
                kernel_dropped,
                queue_dropped,
                recording,
            } => {
                let (recording, open_error) = match recording {
                    Ok(file) => (file, None),
                    Err(error) => (None, Some(error)),
                };
                self.finish_capture(reason, kernel_dropped, queue_dropped, Some(recording));
                if let Some(error) = open_error {
                    self.status = format!("无法读取原始录制，不能保存完整记录：{error}");
                }
            }
            platform::CaptureEvent::Status(status) => {
                if self.capture_ingest_failed {
                    return;
                }
                self.status = if self.capture_session_started {
                    status
                } else {
                    format!("{status}；当前仍显示原有数据。")
                };
            }
        }
    }
    fn update_capture(&mut self, ctx: &egui::Context) {
        self.drain_preparations();
        if self.prepare_outstanding > 0 || self.capture_finish_pending.is_some() {
            request_paced_repaint(ctx, 16);
            if ctx.input(|i| i.viewport().close_requested()) {
                ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
                self.status = "正在处理最后的采集数据，请稍后关闭窗口。".into();
            }
        }
        if !self.capture.capabilities().active {
            self.publish_live_frame();
            if self.capture_filter_dirty {
                self.rebuild_filter();
                self.capture_filter_dirty = false;
            }
            return;
        }
        let events = if self.prepare_pending.is_empty() {
            self.capture.poll()
        } else {
            Vec::new()
        };
        for event in events {
            self.handle_capture_event(event);
        }
        if self.prepare_outstanding > 0 || self.capture_finish_pending.is_some() {
            request_paced_repaint(ctx, 16);
        }
        self.publish_live_frame();
        if self.capture_filter_dirty
            && (self.capture_filter_updated.elapsed().as_millis() >= 100
                || !self.capture.capabilities().active)
        {
            self.rebuild_filter();
            self.capture_filter_dirty = false;
            self.capture_filter_updated = Instant::now();
        }
        if self.capture.capabilities().active {
            request_paced_repaint(ctx, 33);
            if ctx.input(|i| i.viewport().close_requested()) {
                ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
                self.status = match self.capture.phase() {
                    platform::CapturePhase::Starting => "请先取消授权或启动，再关闭窗口。",
                    platform::CapturePhase::Stopping => "正在停止，请稍后关闭窗口。",
                    _ => "请先停止采集，再关闭窗口。",
                }
                .into();
            }
        }
    }
    fn document_actions(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &egui::Context,
        can_change: bool,
        indexed_workbench: bool,
    ) {
        let shortcut = egui::KeyboardShortcut::new(egui::Modifiers::COMMAND, egui::Key::O);
        let can_open_from_keyboard = can_change
            && self.pending.is_none()
            && self.pending_selection_export.is_none()
            && !self.show_settings
            && !self.remote.open
            && ctx.memory(|memory| memory.top_modal_layer().is_none() && !memory.any_popup_open());
        if can_open_from_keyboard && ctx.input_mut(|input| input.consume_shortcut(&shortcut)) {
            self.request_action(Action::Open, ctx);
        }
        ui.add_enabled_ui(can_change, |ui| {
            let padding = ui.spacing().button_padding.x;
            ui.spacing_mut().button_padding.x = padding.max(13.0);
            let menu = ui
                .menu_button("文件", |ui| {
                    ui.spacing_mut().button_padding.x = padding;
                    let open = egui::Button::new("打开抓包文件…")
                        .shortcut_text(ctx.format_shortcut(&shortcut));
                    if ui.add(open).clicked() {
                        self.request_action(Action::Open, ctx);
                        ui.close_menu();
                    }
                    if ui.button("打开索引会话…").clicked() {
                        self.execute_action(Action::OpenIndex, ctx);
                        ui.close_menu();
                    }
                    if ui.button("恢复索引缓存…").clicked() {
                        self.execute_action(Action::RecoverIndex, ctx);
                        ui.close_menu();
                    }
                    let save_capture = !indexed_workbench
                        && (!self.session.packets.is_empty()
                            || matches!(
                                self.viewed_source,
                                ViewedSource::File(_)
                                    | ViewedSource::Evidence(_)
                                    | ViewedSource::Capture(_)
                            ));
                    let save_index = self.session.indexed_checkpoint_status()
                        == source::IndexedCheckpointStatus::Ready;
                    if save_capture || save_index {
                        ui.separator();
                        if save_capture
                            && ui
                                .button("另存抓包…")
                                .on_hover_text("将完整抓包另存为新文件")
                                .clicked()
                        {
                            self.save_dialog();
                            ui.close_menu();
                        }
                        if save_index && ui.button("另存索引会话…").clicked() {
                            self.indexed_save_dialog(ctx);
                            ui.close_menu();
                        }
                    }
                    ui.separator();
                    if ui.button("课程样例（7 帧）").clicked() {
                        self.request_action(Action::Coursework, ctx);
                        ui.close_menu();
                    }
                    if ui.button("演示数据").clicked() {
                        self.request_action(Action::Demo, ctx);
                        ui.close_menu();
                    }
                })
                .response
                .on_hover_text("打开抓包、另存当前记录或载入样例");
            let center = egui::pos2(menu.rect.right() - 6.5, menu.rect.center().y);
            ui.painter().add(egui::Shape::convex_polygon(
                vec![
                    center + Vec2::new(-3.5, -1.75),
                    center + Vec2::new(3.5, -1.75),
                    center + Vec2::new(0.0, 2.25),
                ],
                ui.visuals().weak_text_color(),
                Stroke::NONE,
            ));
        });
    }

    fn document_identity(&self, ui: &mut egui::Ui, width: f32) {
        let (kind, title) = self.viewed_source.heading();
        let kind = if self.unsaved {
            format!("{kind} · 未保存")
        } else {
            kind.to_owned()
        };
        let title_font = egui::FontId::proportional(theme::SECTION_TITLE_SIZE);
        let measured = ui
            .painter()
            .layout_no_wrap(title.to_string(), title_font.clone(), theme::INK)
            .size()
            .x;
        let kind_width = ui
            .painter()
            .layout_no_wrap(
                kind.clone(),
                egui::FontId::proportional(theme::CAPTION_TEXT_SIZE),
                theme::MUTED,
            )
            .size()
            .x;
        let identity_width = (measured.max(kind_width).ceil() + 3.0).min(width);
        let (rect, response) =
            ui.allocate_exact_size(egui::vec2(identity_width, 34.0), egui::Sense::hover());
        let painter = ui.painter_at(rect);
        let top = Rect::from_min_max(rect.min, egui::pos2(rect.right(), rect.top() + 14.0));
        let bottom = Rect::from_min_max(egui::pos2(rect.left(), top.bottom()), rect.max);
        theme::line(
            &painter,
            top,
            &kind,
            egui::FontId::proportional(theme::CAPTION_TEXT_SIZE),
            theme::MUTED,
            egui::Align::Min,
        );
        theme::line(
            &painter,
            bottom,
            title.as_ref(),
            title_font,
            theme::INK,
            egui::Align::Min,
        );
        response.widget_info(|| {
            egui::WidgetInfo::labeled(egui::WidgetType::Label, true, format!("{kind} · {title}"))
        });
        if let ViewedSource::File(path) | ViewedSource::Evidence(path) = &self.viewed_source {
            response.on_hover_ui(|ui| {
                ui.label(path.to_string_lossy());
            });
        }
    }

    fn workspace_header(&mut self, ctx: &egui::Context) {
        let indexed_workbench = self
            .opened_index
            .as_ref()
            .is_some_and(|index| index.workbench);
        let can_change =
            !self.capture_busy() && self.open_rx.is_none() && self.indexed_save_rx.is_none();
        let capture_available = self.capture.capabilities().available;
        egui::TopBottomPanel::top("source-heading")
            .frame(
                egui::Frame::new()
                    .fill(theme::TOOLBAR)
                    .inner_margin(egui::Margin::symmetric(12, 4)),
            )
            .show_separator_line(true)
            .show(ctx, |ui| {
                theme::control_row(ui);
                let spacing = ui.spacing().item_spacing.x;
                let capture_width = if self.remote.open {
                    // The remote action includes a compact interface selector.
                    190.0 + spacing
                } else if capture_available {
                    theme::control_width(ui, "正在处理…") + spacing
                } else {
                    0.0
                };
                let available = ui.available_width()
                    - capture_width
                    - theme::control_width(ui, "文件")
                    - theme::control_width(ui, "设置")
                    - theme::control_width(ui, "本机")
                    - theme::control_width(ui, "远端")
                    - 6.0 * spacing;
                ui.horizontal(|ui| {
                    if self.remote.open {
                        self.document_identity(ui, available.clamp(1.0, 560.0));
                        ui.menu_button("文件", |ui| {
                            ui.set_max_width((ctx.screen_rect().width() - 32.0).clamp(180.0, 500.0));
                            ui.strong("远端来源");
                            self.remote.show_controls(ui, ctx);
                            if self.remote_range_mode && ui.button("管理与下载完整录制…").clicked() {
                                self.remote_download_open = true;
                                ui.close_menu();
                            }
                            if self.remote_range_mode && ui.button("完整加载到本机…").clicked() {
                                ctx.data_mut(|data| data.insert_temp(egui::Id::new("remote-load-full"), true));
                                ui.close_menu();
                            }
                            if self.remote_complete && ui.button("另存抓包…").clicked() {
                                self.save_dialog();
                                ui.close_menu();
                            }
                            if ui.button("重新加载当前会话").clicked() {
                                ctx.data_mut(|data| data.insert_temp(egui::Id::new("remote-reload"), true));
                                ui.close_menu();
                            }
                        });
                    } else {
                        self.document_identity(ui, available.clamp(1.0, 560.0));
                        self.document_actions(ui, ctx, can_change, indexed_workbench);
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if theme::header_action(ui, "设置", self.show_settings).clicked() {
                            self.show_settings = true;
                        }
                        if theme::header_action(ui, "远端", self.remote.open).clicked() {
                            if !self.remote.open {
                                self.show_settings = false;
                            }
                            self.remote.open = true;
                            self.drawer_open = false;
                            ctx.request_repaint();
                        }
                        if theme::header_action(ui, "本机", !self.remote.open).clicked() {
                            if self.remote.open {
                                self.show_settings = false;
                            }
                            self.remote.open = false;
                            ctx.request_repaint();
                        }
                        if self.remote.open {
                            self.remote.show_listen_action(ui, ctx);
                        } else if capture_available {
                            self.capture_action(ui, ctx);
                        }
                    });
                });
            });

        if let Some(issue) = self.open_issue.as_ref().filter(|_| !self.remote.open) {
            let mut retry = false;
            let mut dismiss = false;
            egui::TopBottomPanel::top("open-error")
                .frame(
                    egui::Frame::new()
                        .fill(theme::ERROR_SURFACE)
                        .inner_margin(egui::Margin::symmetric(14, 4)),
                )
                .show(ctx, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(egui::RichText::new("打开失败").color(theme::ERROR).strong());
                        let name = issue
                            .path
                            .file_name()
                            .unwrap_or(issue.path.as_os_str())
                            .to_string_lossy();
                        let description = format!("{name} · {}", issue.message);
                        let width = (ui.available_width() - 102.0).max(36.0);
                        ui.allocate_ui_with_layout(
                            egui::vec2(width, 22.0),
                            egui::Layout::left_to_right(egui::Align::Center),
                            |ui| {
                                ui.add(egui::Label::new(description).truncate())
                                    .on_hover_ui(|ui| {
                                        ui.label(issue.path.to_string_lossy());
                                        ui.label(&issue.message);
                                    });
                            },
                        );
                        retry = ui
                            .add_enabled(can_change, theme::control_button("重试"))
                            .clicked();
                        dismiss = ui.add(theme::control_button("关闭提示")).clicked();
                    });
                });
            if retry {
                if matches!(issue.kind, OpenKind::Capture) {
                    self.request_action(Action::RetryOpen, ctx);
                } else {
                    self.execute_action(Action::RetryOpen, ctx);
                }
            } else if dismiss {
                self.open_issue = None;
            }
        }
        if self.remote.open {
            egui::TopBottomPanel::bottom("remote-workspace-status")
                .frame(egui::Frame::new().fill(theme::PANEL).inner_margin(egui::Margin::symmetric(12, 2)))
                .show(ctx, |ui| { ui.label(self.remote.listen_feedback().unwrap_or(&self.status)); });
        } else {
            self.workspace_footer(ctx, indexed_workbench);
        }
    }

    fn workspace_footer(&mut self, ctx: &egui::Context, indexed_workbench: bool) {
        use platform::CapturePhase;

        egui::TopBottomPanel::bottom("workspace-status")
            .frame(
                egui::Frame::new()
                    .fill(theme::PANEL)
                    .inner_margin(egui::Margin::symmetric(12, 2)),
            )
            .show_separator_line(true)
            .show(ctx, |ui| {
                ui.spacing_mut().interact_size.y = 22.0;
                ui.horizontal(|ui| {
                    let (mode, indicator) = match self.capture.phase() {
                        CapturePhase::Starting => ("等待采集", theme::ALERT),
                        CapturePhase::Capturing => ("实时采集", theme::ACTIVE),
                        CapturePhase::Stopping => ("正在停止", theme::ALERT),
                        CapturePhase::Idle if self.capture_busy() => ("正在处理", theme::ALERT),
                        CapturePhase::Idle if self.open_rx.is_some() => ("读取文件", theme::ACCENT),
                        CapturePhase::Idle if self.session.format() == "live" => {
                            ("录制结束", theme::MUTED)
                        }
                        CapturePhase::Idle if indexed_workbench => ("索引工作台", theme::MUTED),
                        CapturePhase::Idle => ("离线查看", theme::MUTED),
                    };
                    let (_, mark) = ui.allocate_space(Vec2::splat(8.0));
                    if indicator == theme::MUTED {
                        ui.painter().circle_stroke(
                            mark.center(),
                            3.0,
                            Stroke::new(1.25_f32, indicator),
                        );
                    } else {
                        ui.painter().circle_filled(mark.center(), 3.2, indicator);
                    }
                    let padding = ui.spacing().button_padding.x;
                    let indicator_slot = padding.max(13.0);
                    ui.spacing_mut().button_padding.x = indicator_slot;
                    let menu = ui
                        .menu_button(
                            egui::RichText::new(mode)
                                .strong()
                                .color(indicator)
                                .size(theme::CAPTION_TEXT_SIZE),
                            |ui| {
                                ui.spacing_mut().button_padding.x = padding;
                                let (kind, title) = self.viewed_source.heading();
                                ui.strong(format!("{kind} · {title}"));
                                if indexed_workbench {
                                    ui.label("正在浏览已保存的报文索引。");
                                    return;
                                }
                                if let Some(interface) = self
                                    .session
                                    .capture_source()
                                    .and_then(|s| s.interface.as_deref())
                                {
                                    ui.label(format!("采集网卡 {interface}"));
                                }
                                let quality = self.session.capture_quality();
                                let count = |v: &protocol_analyzer_core::Knowledge<u64>| match v {
                                    protocol_analyzer_core::Knowledge::Known(n) => {
                                        format!("{n} 条")
                                    }
                                    protocol_analyzer_core::Knowledge::Unknown => "未知".into(),
                                };
                                ui.separator();
                                for (label, value) in [
                                    ("内核丢包", count(&quality.dropped)),
                                    ("队列丢包", count(&quality.application_dropped)),
                                    ("采集过滤", count(&quality.filtered)),
                                    ("截断报文", format!("{} 条", quality.truncated)),
                                ] {
                                    ui.label(format!("{label}  {value}"));
                                }
                            },
                        )
                        .response
                        .on_hover_text("查看采集来源、丢包与截断统计");
                    ui.spacing_mut().button_padding.x = padding;
                    let center = egui::pos2(
                        menu.rect.right() - indicator_slot * 0.5,
                        menu.rect.center().y,
                    );
                    ui.painter().add(egui::Shape::convex_polygon(
                        vec![
                            center + Vec2::new(-3.5, -1.75),
                            center + Vec2::new(3.5, -1.75),
                            center + Vec2::new(0.0, 2.25),
                        ],
                        indicator,
                        Stroke::NONE,
                    ));
                    match self.session.indexed_checkpoint_status() {
                        source::IndexedCheckpointStatus::Pending => {
                            ui.label(
                                egui::RichText::new("正在保存索引")
                                    .color(theme::ALERT)
                                    .size(theme::CAPTION_TEXT_SIZE),
                            );
                        }
                        source::IndexedCheckpointStatus::Failed(error) => {
                            let durable = self.session.indexed_durable_frames();
                            let title = if durable == 0 {
                                "索引保存失败".into()
                            } else {
                                format!("索引保存失败 · 已保存 {durable} 条")
                            };
                            ui.label(
                                egui::RichText::new(title)
                                    .color(theme::ERROR)
                                    .size(theme::CAPTION_TEXT_SIZE),
                            )
                            .on_hover_text(error);
                        }
                        _ => {}
                    }
                    if self.unsaved {
                        ui.label(
                            egui::RichText::new("未保存")
                                .color(theme::ALERT)
                                .size(theme::CAPTION_TEXT_SIZE),
                        );
                    }
                    if self.status.starts_with("已打开抓包文件，共 ") || self.status.is_empty()
                    {
                        return;
                    }
                    ui.separator();
                    let feedback =
                        if self.open_issue.is_some() && self.status.starts_with("无法打开 ") {
                            "保留当前查看的数据"
                        } else {
                            &self.status
                        };
                    ui.add(
                        egui::Label::new(
                            egui::RichText::new(feedback)
                                .color(theme::INK)
                                .size(theme::CAPTION_TEXT_SIZE),
                        )
                        .truncate(),
                    )
                    .on_hover_text(&self.status);
                });
            });
    }

    fn timeline_controls(&mut self, ui: &mut egui::Ui) {
        ui.horizontal_wrapped(|ui| {
            theme::control_row(ui);
            ui.label(
                egui::RichText::new("时间轴")
                    .size(theme::SECTION_TITLE_SIZE)
                    .strong(),
            );
            let section_count = self
                .session
                .protocol_counts(self.session.active_section)
                .map_or(0, |counts| counts.values().sum());
            let count_text = format!(
                "{} 条 · {}",
                section_count,
                format_duration(self.session.duration())
            );
            let count_font = egui::FontId::proportional(theme::CAPTION_TEXT_SIZE);
            let count_width = ui
                .fonts(|fonts| {
                    ["99999999 条 · 9999.9 分", count_text.as_str()]
                        .iter()
                        .map(|text| {
                            fonts
                                .layout_no_wrap(
                                    (*text).to_owned(),
                                    count_font.clone(),
                                    theme::MUTED,
                                )
                                .size()
                                .x
                        })
                        .fold(0.0_f32, f32::max)
                })
                .ceil();
            ui.add_sized(
                [count_width, theme::CONTROL_HEIGHT],
                egui::Label::new(
                    egui::RichText::new(count_text)
                        .color(theme::MUTED)
                        .size(theme::CAPTION_TEXT_SIZE),
                ),
            );
            if self.session.sections.len() > 1 {
                let mut selected = self.session.active_section;
                egui::ComboBox::from_id_salt("capture-section")
                    .width(62.0)
                    .selected_text(format!("段 {selected}"))
                    .show_ui(ui, |ui| {
                        for section in &self.session.sections {
                            ui.selectable_value(&mut selected, *section, format!("段 {section}"));
                        }
                    })
                    .response
                    .on_hover_text("每个捕获段使用独立时钟");
                if selected != self.session.active_section {
                    self.session.select_section(selected);
                    self.overview_context = None;
                    self.selection = None;
                    self.selected = None;
                    self.selected_field = None;
                    self.playing = false;
                    self.replay_active = false;
                    self.timeline_press = None;
                    self.drag_start = None;
                    self.drag_handle = None;
                    self.playhead = self.session.duration();
                    if self.follow_live {
                        self.publish_live_frame_in_section();
                    } else {
                        self.live_frame = None;
                        self.view = (0.0, self.session.duration().max(0.001));
                    }
                    self.previous_view = None;
                    self.rebuild_filter();
                }
            }
            let center = (self.view.0 + self.view.1) / 2.0;
            let font = egui::FontId::proportional(theme::CONTROL_TEXT_SIZE);
            let caption_width = ui
                .fonts(|fonts| {
                    fonts
                        .layout_no_wrap("视窗 9999.9 分".into(), font, theme::INK)
                        .size()
                        .x
                })
                .ceil();
            let button_width = theme::control_width(ui, "−")
                .max(theme::control_width(ui, "+"))
                .max(25.0);
            let group_width =
                4.0 + button_width * 2.0 + caption_width + ui.spacing().item_spacing.x * 3.0;
            ui.allocate_ui_with_layout(
                egui::vec2(group_width, theme::CONTROL_HEIGHT),
                egui::Layout::left_to_right(egui::Align::Center),
                |ui| {
                    ui.add_space(4.0);
                    let zoom_button = |label| {
                        theme::control_button(label)
                            .min_size(egui::vec2(25.0, theme::CONTROL_HEIGHT))
                    };
                    if ui
                        .add(zoom_button("−"))
                        .on_hover_text("扩大时间范围")
                        .clicked()
                    {
                        self.zoom_view(center, 1.25, true);
                    }
                    let view_caption =
                        format!("视窗 {}", format_duration(self.view.1 - self.view.0));
                    ui.add_sized(
                        [caption_width, theme::CONTROL_HEIGHT],
                        egui::Label::new(
                            egui::RichText::new(view_caption).size(theme::CONTROL_TEXT_SIZE),
                        )
                        .truncate(),
                    )
                    .on_hover_text(self.clock_span(
                        (self.view.0.max(self.timeline_support_start()), self.view.1),
                        6,
                        true,
                        " – ",
                    ));
                    if ui
                        .add(zoom_button("+"))
                        .on_hover_text("缩小时间范围")
                        .clicked()
                    {
                        self.zoom_view(center, 0.8, true);
                    }
                },
            );
            self.timeline_selection_navigation(ui);
            if self.session.format() == "live" && self.view_is_appending() {
                let both_following = self.follow_live && self.overview_context.is_none();
                if !both_following {
                    ui.label(
                        egui::RichText::new(if self.follow_live {
                            "总览已固定"
                        } else {
                            "历史视窗"
                        })
                        .color(theme::MUTED)
                        .size(theme::CAPTION_TEXT_SIZE),
                    );
                }
                if ui
                    .selectable_label(
                        both_following,
                        if both_following {
                            "跟随最新"
                        } else {
                            "回到最新"
                        },
                    )
                    .on_hover_text(if both_following {
                        "固定主视窗，继续后台采集"
                    } else {
                        "主图和总览回到最新报文"
                    })
                    .clicked()
                {
                    if both_following {
                        self.follow_live = false;
                    } else {
                        self.return_to_latest();
                    }
                }
            } else if ui
                .add_enabled(
                    self.can_replay(),
                    theme::control_button(if self.playing { "暂停" } else { "回放" }),
                )
                .clicked()
            {
                if self.playing {
                    self.playing = false;
                } else {
                    self.replay_start();
                }
                self.replay_active = true;
                self.rebuild_filter();
            }
            let span = self.view.1 - self.view.0;
            let end = self.navigation_end();
            if end > span {
                let mut start = self.view.0;
                if ui
                    .add(egui::Slider::new(&mut start, 0.0..=end - span).show_value(false))
                    .on_hover_text("平移当前时间视窗")
                    .changed()
                {
                    self.follow_live = false;
                    self.view = navigation::clamp((start, start + span), end);
                }
            }
        });
    }

    fn can_replay(&self) -> bool {
        !self.view_is_appending()
            && self
                .session
                .time_bounds(self.session.active_section)
                .is_some()
    }

    fn view_is_appending(&self) -> bool {
        self.capture_busy() || self.remote_appending
    }

    // Selection is half-open for packets; the end itself is a valid stopped
    // playhead position so playback can reach the end without including it.
    fn replay_bounds(&self) -> (f64, f64) {
        let (first, last) = self
            .session
            .time_bounds(self.session.active_section)
            .unwrap_or((0.0, self.session.duration()));
        self.selection
            .map_or((first, last), |(a, b)| (a.min(b), a.max(b)))
    }

    fn replay_start(&mut self) {
        let (start, end) = self.replay_bounds();
        if !self.replay_active || self.playhead < start || self.playhead >= end {
            self.playhead = start;
        }
        self.replay_cursor = None;
        self.follow_live = false;
        self.playback_list_follow = true;
        self.playing = true;
    }

    fn replay_seek(&mut self, time: f64) -> bool {
        let (start, end) = self.replay_bounds();
        let time = time.clamp(start, end);
        let was_playing = std::mem::replace(&mut self.playing, false);
        if self.replay_active && self.playhead == time && self.replay_cursor.is_none() {
            return was_playing;
        }
        self.playhead = time;
        self.replay_cursor = None;
        self.replay_active = true;
        self.rebuild_filter();
        true
    }

    fn replay_advance(&mut self, dt: f64) {
        let (start, end) = self.replay_bounds();
        self.playhead = (self.playhead.clamp(start, end) + dt.max(0.0)).min(end);
        self.replay_cursor = None;
        if self.playhead >= end {
            self.playing = false;
        }
        self.rebuild_filter();
    }

    fn replay_step(&mut self, forward: bool) {
        if self.packet_query_pending() {
            return;
        }
        let (start, end) = self.replay_bounds();
        let end_exclusive = if self.selection.is_some() {
            end
        } else {
            end.next_up()
        };
        if self.playhead < start || self.playhead > end {
            self.playhead = self.playhead.clamp(start, end);
            self.replay_cursor = None;
        }
        let found = self.indexed_scope().and_then(|scope| {
            let query = self.frame_query(scope);
            self.session
                .with_frame_range(&query, start, end_exclusive, |range| {
                    range.step(self.playhead, self.replay_cursor, forward, |_| true)
                })
        });
        self.playing = false;
        self.replay_active = true;
        self.follow_live = false;
        if let Some(cursor) = found {
            self.playhead = cursor.0;
            self.replay_cursor = Some(cursor);
        }
        self.rebuild_filter();
    }

    fn replay_controls(&mut self, ui: &mut egui::Ui) {
        let (start, end) = self.replay_bounds();
        ui.horizontal_wrapped(|ui| {
            theme::control_row(ui);
            if ui.add(theme::control_button("从头")).clicked() {
                self.replay_seek(start);
                ui.ctx().request_repaint();
            }
            let step_ready = !self.packet_query_pending();
            if ui
                .add_enabled(step_ready, theme::control_button("◀"))
                .on_hover_text("上一帧")
                .clicked()
            {
                self.replay_step(false);
                ui.ctx().request_repaint();
            }
            if ui
                .add_enabled(step_ready, theme::control_button("▶"))
                .on_hover_text("下一帧")
                .clicked()
            {
                self.replay_step(true);
                ui.ctx().request_repaint();
            }
            let clock = self.clock_span((self.playhead, end), 3, false, " / ");
            let font = egui::FontId::proportional(theme::CAPTION_TEXT_SIZE);
            let measure = |text: &str| {
                ui.fonts(|fonts| {
                    fonts
                        .layout_no_wrap(text.to_owned(), font.clone(), theme::MUTED)
                        .size()
                        .x
                })
                .ceil()
            };
            let available = ui.available_size_before_wrap().x;
            let cross_date = capture_clock::spans_dates(
                capture_clock::relative_ns(self.clock_origin(), start),
                capture_clock::relative_ns(self.clock_origin(), end),
            );
            let clock_width = measure(if cross_date {
                "9999-12-31 23:59:59.999 / 9999-12-31 23:59:59.999"
            } else {
                "23:59:59.999 / 23:59:59.999"
            });
            let frame_width = measure("#9999999999");
            ui.spacing_mut().slider_width = if available >= 650.0 {
                160.0
            } else if available >= 450.0 {
                100.0
            } else {
                44.0
            };
            let mut time = self.playhead.clamp(start, end);
            let playhead = egui::Slider::new(&mut time, start..=end.max(start + f64::EPSILON))
                .show_value(false)
                .trailing_fill(true);
            if ui
                .add_enabled(end > start, playhead)
                .on_hover_text("拖动调整回放位置")
                .changed()
            {
                self.replay_seek(time);
                ui.ctx().request_repaint();
            }
            ui.add_sized(
                [clock_width, theme::CONTROL_HEIGHT],
                egui::Label::new(
                    egui::RichText::new(&clock)
                        .size(theme::CAPTION_TEXT_SIZE)
                        .color(theme::MUTED),
                )
                .truncate(),
            )
            .on_hover_text(clock);
            let frame = self
                .replay_cursor
                .map_or_else(String::new, |(_, id)| format!("#{}", id + 1));
            ui.add_sized(
                [frame_width, theme::CONTROL_HEIGHT],
                egui::Label::new(egui::RichText::new(frame).size(theme::CAPTION_TEXT_SIZE))
                    .truncate(),
            );
            if ui.add(theme::control_button("退出回放")).clicked() {
                self.dismiss_timeline_replay();
                ui.ctx().request_repaint();
            }
        });
    }

    fn capture_action(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &egui::Context,
    ) -> (Option<Rect>, Option<Rect>) {
        if !self.capture.capabilities().available {
            return (None, None);
        }
        let busy = self.capture_busy();
        let phase = self.capture.phase();
        let mut start_rect = None;
        let mut stop_rect = None;
        let primary_color = if phase == platform::CapturePhase::Idle {
            theme::ACCENT
        } else {
            theme::ERROR
        };
        let label = match phase {
            platform::CapturePhase::Idle if busy => "正在处理…",
            platform::CapturePhase::Starting => "取消启动",
            platform::CapturePhase::Capturing => "停止采集",
            _ => phase.button(),
        };
        let primary = theme::prominent_action(
            ui,
            label,
            phase != platform::CapturePhase::Stopping
                && (phase != platform::CapturePhase::Idle || (!busy && self.open_rx.is_none())),
            primary_color,
        );
        if phase == platform::CapturePhase::Idle {
            primary.clone().on_hover_ui(|ui| {
                ui.label(if self.capture.interface.is_empty() {
                    "先在设置中选择采集网卡".into()
                } else {
                    format!("采集网卡：{}", self.capture.interface)
                });
                if !self.capture.filter.trim().is_empty() {
                    ui.label(format!("采集条件：{}", self.capture.filter));
                }
            });
            start_rect = Some(primary.rect);
        } else {
            stop_rect = Some(primary.rect);
        }
        if primary.clicked() {
            match phase {
                platform::CapturePhase::Idle if self.capture.interface.is_empty() => {
                    ctx.data_mut(|data| {
                        data.insert_temp(
                            egui::Id::new("settings-topic"),
                            settings::Topic::Recording,
                        )
                    });
                    self.show_settings = true;
                    self.status = "请先选择网卡；若列表为空，可刷新网卡。".into();
                }
                platform::CapturePhase::Idle => self.request_action(Action::Start, ctx),
                platform::CapturePhase::Starting | platform::CapturePhase::Capturing => {
                    self.capture.stop()
                }
                platform::CapturePhase::Stopping => {}
            }
        }
        (start_rect, stop_rect)
    }

    fn refresh_detail_snapshot(&mut self) {
        if !self.drawer_open {
            return;
        }
        let Some(index) = self.selected else { return };
        if let Some(provider) = self.viewport_provider.as_ref() {
            if let Some(detail) = provider.detail.as_ref().filter(|d| usize::try_from(d.row.packet_id - 1).ok() == Some(index)) {
                use protocol_analyzer_core::{Capture, Knowledge, Observation, StopReason};
                let row = &detail.row;
                let observation = Observation { timestamp_ticks: Some(row.time_ns), ticks_per_second: Some(1_000_000_000), timestamp_offset_seconds: Some(0), interface_id: 0, section: 0, linktype: row.linktype, original_len: row.original_len, data: detail.raw.clone() };
                let capture = Capture::from_observations(vec![observation], provider.source.metadata(), StopReason::Completed, Knowledge::Unknown, Knowledge::Unknown);
                if let Ok(capture) = capture {
                    let fields = capture.packets[0].fields.clone();
                    let layers = protocol_analyzer_core::inspect_frame_layers(row.linktype, &detail.raw, &fields);
                    let endpoints = provider.bounds.packet_row(row);
                    if let Ok(packet) = endpoints {
                        self.detail_snapshot = Some(DetailSnapshot { generation: self.session_generation, index, protocol: row.protocol.clone(), original_len: row.original_len, section: 0, relative_time: packet.time, timestamp_ns: Some(i128::from(row.time_ns)), linktype: Some(row.linktype), source: packet.source, destination: packet.destination, fields: Ok(fields), layers, attribution: None, direction: None, raw: Ok(detail.raw.clone()) });
                    }
                }
            }
            return;
        }
        if self
            .detail_snapshot
            .as_ref()
            .is_some_and(|p| p.index == index && p.generation == self.session_generation)
        {
            return;
        }
        let Some(packet) = self.session.packets.get(index) else {
            return;
        };
        let fields = self.session.fields(index);
        let raw = self.session.raw(index);
        let linktype = self.session.packet_linktype(index);
        let layers = match (linktype, &raw, &fields) {
            (Some(linktype), Ok(raw), Ok(fields)) => {
                protocol_analyzer_core::inspect_frame_layers(linktype, raw, fields)
            }
            _ => Vec::new(),
        };
        let (source, destination) = self.session.packet_endpoints(index);
        self.detail_snapshot = Some(DetailSnapshot {
            generation: self.session_generation,
            index,
            protocol: packet.protocol.clone(),
            original_len: packet.original_len,
            section: packet.section,
            relative_time: packet.time,
            timestamp_ns: self.session.packet_timestamp_ns(index),
            linktype,
            source,
            destination,
            fields,
            layers,
            attribution: self.session.attribution(index),
            direction: self.session.packet_direction(index),
            raw,
        });
    }

    fn viewport_packet_list(&mut self, ui: &mut egui::Ui) {
        let provider = self.viewport_provider.as_mut().unwrap();
        ui.horizontal(|ui| {
            theme::control_row(ui);
            ui.label("报文");
            ui.label(format!("当前页 {} 帧 · 按帧号倒序", provider.rows.len()));
        });
        if let Some(error) = &provider.error { ui.label(error); }
        let columns = packet_list::ColumnWidths::new(ui, usize::try_from(provider.through_id).unwrap_or(usize::MAX));
        packet_list::headings(ui, &columns);
        let mut clicked = None;
        egui::ScrollArea::vertical().id_salt(("remote-common-rows", self.session_generation)).show_rows(ui, columns.row_height(), provider.rows.len(), |ui, visible| {
            for row in &provider.rows[visible] {
                if let Ok(packet) = provider.bounds.packet_row(row) {
                    let clock = capture_clock::format_local(Some(i128::from(row.time_ns)), 3, false);
                    if packet_list::page_row(ui, &packet, self.selected == Some(packet.id), protocol_color(&packet.protocol), clock.as_deref(), Some(row.captured_len as usize), &columns) {
                        clicked = Some(row.clone());
                    }
                }
            }
        });
        if let Some(row) = clicked {
            if provider.select(&row).is_ok() {
                let index = usize::try_from(row.packet_id - 1).unwrap();
                self.detail_snapshot = None;
                self.activate_frame(index);
            }
        }
    }

    fn packet_list(&mut self, ui: &mut egui::Ui) {
        if self.viewport_provider.is_some() {
            self.viewport_packet_list(ui);
            return;
        }
        use inspector_ui::AnalysisMode;
        let mode_id = egui::Id::new(("workspace-result-mode", self.session_generation));
        let mut mode = ui
            .ctx()
            .data(|data| data.get_temp::<AnalysisMode>(mode_id))
            .unwrap_or_default();
        let previous_mode = mode;
        let already_filtered = !self.packet_filters.is_empty();
        ui.horizontal_wrapped(|ui| {
            theme::control_row(ui);
            ui.spacing_mut().item_spacing.x = 6.0;
            let modes = [
                (AnalysisMode::Packets, "报文"),
                (AnalysisMode::Connections, "双向连接"),
                (AnalysisMode::Processes, "进程"),
                (AnalysisMode::Transactions, "协议事务"),
                (AnalysisMode::Diagnostics, "诊断事件"),
            ];
            if ui.available_width() >= 475.0 {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 2.0;
                    for (value, label) in modes {
                        let response = ui.selectable_value(&mut mode, value, label);
                        if mode == value {
                            ui.painter().hline(
                                response.rect.shrink(4.0).x_range(),
                                response.rect.bottom() - 1.0,
                                Stroke::new(2.0_f32, theme::ACCENT),
                            );
                        }
                        if response.has_focus() {
                            theme::focus(ui.painter(), response.rect);
                        }
                    }
                });
            } else {
                egui::ComboBox::from_id_salt("workspace-result-kind")
                    .width(76.0)
                    .selected_text(mode.label())
                    .show_ui(ui, |ui| {
                        for (value, label) in modes {
                            ui.selectable_value(&mut mode, value, label);
                        }
                    })
                    .response
                    .on_hover_text("切换当前范围的分析结果");
            }
            if mode != previous_mode {
                self.clear_analysis_origin(ui.ctx());
                ui.ctx().data_mut(|data| data.insert_temp(mode_id, mode));
            }
            let count = self.filtered_len();
            let caption = if self.packet_query_pending() {
                "筛选中…".to_owned()
            } else {
                format!("{count} 条")
            };
            if mode == AnalysisMode::Packets {
                ui.label(
                    egui::RichText::new(caption)
                        .size(theme::CAPTION_TEXT_SIZE)
                        .color(theme::MUTED),
                )
                .on_hover_text("当前轨道、时间范围与列表条件内的全部报文。");
            }
            let feedback_id = egui::Id::new(("pin-filter-feedback", self.session_generation));
            if already_filtered
                && ui
                    .add(theme::control_button("添加为轨道"))
                    .on_hover_text("将当前轨道条件与列表筛选组合为独立轨道，不包含时间选区")
                    .clicked()
            {
                if let Some((name, existed, hidden)) = self.pin_applied_filter() {
                    let message = if existed {
                        if hidden {
                            "已恢复轨道"
                        } else {
                            "已有轨道"
                        }
                    } else {
                        "已创建轨道"
                    };
                    self.status = format!("{message}：{name}");
                    let until = ui.input(|input| input.time) + 3.0;
                    ui.ctx().data_mut(|data| {
                        data.insert_temp(feedback_id, (until, message.to_owned()))
                    });
                    ui.ctx()
                        .request_repaint_after(std::time::Duration::from_secs(3));
                }
            }
            if let Some((until, message)) = ui
                .ctx()
                .data(|data| data.get_temp::<(f64, String)>(feedback_id))
            {
                if ui.input(|input| input.time) < until && ui.available_width() >= 55.0 {
                    ui.label(
                        egui::RichText::new(message)
                            .size(theme::CAPTION_TEXT_SIZE)
                            .color(theme::MUTED),
                    );
                }
            }
        });
        let scope = self.track_scope_label();
        let has_scope = self.track_scope != TrackScope::Overall;
        let selection = self.selection;
        let range_name = if self.selection_editing() {
            "正在框选"
        } else if selection.is_some() {
            "时间选区"
        } else {
            "当前视窗"
        };
        let scope_title = if has_scope {
            scope.clone()
        } else {
            range_name.to_owned()
        };
        let (subtitle, tooltip, color, buttons): (String, String, Color32, &[&str]) =
            if let Some((a, b)) = selection {
                let bounds = (a.min(b), a.max(b));
                (
                    self.clock_span(bounds, 3, false, "–"),
                    format!(
                        "{scope} · 选区 {}（左闭右开）",
                        self.clock_span(bounds, 9, true, " – ")
                    ),
                    TIME_SELECTION,
                    &["导出选区…", "清除"],
                )
            } else {
                let bounds = (self.view.0.max(self.timeline_support_start()), self.view.1);
                (
                    self.clock_span(bounds, 3, false, "–"),
                    format!("{scope} · {}", self.clock_span(bounds, 6, true, " – ")),
                    theme::MUTED,
                    if has_scope { &["总体"] } else { &[] },
                )
            };
        packet_list::scope_controls(
            ui,
            &scope_title,
            &subtitle,
            color,
            &tooltip,
            buttons,
            |ui| {
                if selection.is_some() {
                    let blocker = self.selection_export_blocker().or_else(|| {
                        (self.filtered_len() == 0).then_some("当前选区内没有符合条件的报文。")
                    });
                    let export =
                        ui.add_enabled(blocker.is_none(), theme::control_button("导出选区…"));
                    if let Some(reason) = blocker {
                        export.on_disabled_hover_text(reason);
                    } else if export.clicked() {
                        match self.prepare_selection_export() {
                            Ok(request) => self.pending_selection_export = Some(request),
                            Err(reason) => self.status = reason,
                        }
                    }
                    if ui.add(theme::control_button("清除")).clicked() {
                        self.selection = None;
                        self.rebuild_filter();
                    }
                } else if has_scope
                    && ui
                        .add(theme::control_button("总体"))
                        .on_hover_text("切回总体轨")
                        .clicked()
                {
                    self.set_scope(TrackScope::Overall);
                }
            },
        );
        ui.add_space(3.0);
        if self.packet_query_pending() && mode == AnalysisMode::Packets {
            return;
        }
        if mode != AnalysisMode::Packets {
            let page = self.analysis_page(ui.ctx(), mode);
            if page.pending && page.through.is_none() {
                ui.weak(format!(
                    "正在检查报文 · {} / {} 帧",
                    page.examined, page.total
                ));
            } else {
                let coverage = if page.examined < page.total {
                    format!("已检查 {} / {} 帧", page.examined, page.total)
                } else {
                    format!("已检查 {} 帧", page.examined)
                };
                let partial = if page.limited { "部分结果 · " } else { "" };
                let watermark = page
                    .through
                    .map_or_else(String::new, |id| format!(" · 快照最大报文 #{}", id + 1));
                let updating = if page.pending { " · 正在更新" } else { "" };
                let summary = format!(
                    "{} 项 · {partial}{coverage}{watermark}{updating}",
                    page.rows.len()
                );
                ui.label(egui::RichText::new(summary).size(12.0).color(theme::MUTED));
                if page.rows.is_empty() {
                    let empty = match mode {
                        AnalysisMode::Connections => "已检查的报文中未识别出连接",
                        AnalysisMode::Processes => "已检查的报文中没有进程记录",
                        AnalysisMode::Transactions => "已检查的报文中未识别出协议事务",
                        AnalysisMode::Diagnostics => "已检查的报文中没有诊断事件",
                        AnalysisMode::Packets => unreachable!(),
                    };
                    ui.add_space(6.0);
                    ui.label(egui::RichText::new(empty).color(theme::INK));
                } else {
                    ui.spacing_mut().item_spacing.y = 0.0;
                    egui::ScrollArea::vertical()
                        .id_salt(("analysis-rows", self.session_generation, mode.label()))
                        .auto_shrink([false, false])
                        .show_rows(
                            ui,
                            packet_list::ANALYSIS_ROW_HEIGHT,
                            page.rows.len(),
                            |ui, rows| {
                                for ordinal in rows {
                                    let row = &page.rows[ordinal];
                                    let selected = self.analysis_row_active(ui.ctx(), row);
                                    if packet_list::analysis_row(
                                        ui,
                                        ordinal,
                                        &row.primary,
                                        &row.secondary,
                                        row.evidence_count,
                                        selected,
                                    ) {
                                        self.activate_analysis_row(ui.ctx(), row);
                                    }
                                }
                            },
                        );
                }
            }
            return;
        }
        if self.drawer_open {
            if let Some(index) = self
                .selected
                .filter(|&index| !self.filtered_contains(index))
            {
                ui.label(
                    egui::RichText::new(format!("报文 #{} 不在当前列表", index + 1))
                        .small()
                        .color(theme::MUTED),
                );
            }
        }
        let count = self.filtered_len();
        if count == 0 {
            let message = if self.session.packets.is_empty() {
                if self.capture.phase() == platform::CapturePhase::Capturing {
                    "正在等待首条报文"
                } else {
                    "此来源没有报文"
                }
            } else if !self.packet_filters.is_empty() {
                "没有符合筛选条件的报文"
            } else if self.replay_active {
                "当前回放位置尚无匹配报文"
            } else if selection.is_some() {
                "时间选区内没有报文"
            } else {
                "当前视窗内没有报文"
            };
            ui.add_space(8.0);
            ui.label(egui::RichText::new(message).strong().color(theme::INK));
            if !self.packet_filters.is_empty() {
                ui.label(
                    egui::RichText::new("清除筛选会保留轨道和时间范围。")
                        .small()
                        .color(theme::MUTED),
                );
            } else if !self.session.packets.is_empty() && !self.replay_active && selection.is_none()
            {
                let entire = (0.0, self.session.duration().max(navigation::MIN_SPAN));
                if (self.view.0 > entire.0 || self.view.1 < entire.1)
                    && ui.small_button("查看完整时段").clicked()
                {
                    self.previous_view = Some(self.view);
                    self.view = entire;
                    self.follow_live = false;
                    self.rebuild_filter();
                }
            }
            return;
        }
        if self.replay_active
            && ui
                .selectable_label(self.playback_list_follow, "跟随回放")
                .clicked()
        {
            self.playback_list_follow = true;
        }
        ui.scope(|ui| {
            ui.spacing_mut().item_spacing.y = 0.0;
            let columns = packet_list::ColumnWidths::new(ui, self.session.packets.len());
            packet_list::headings(ui, &columns);
            ui.push_id(self.session_generation, |ui| {
                if self.replay_active
                    && ui.rect_contains_pointer(ui.max_rect())
                    && ui.input(|input| {
                        input.raw_scroll_delta.y != 0.0 || input.pointer.any_pressed()
                    })
                {
                    self.playback_list_follow = false;
                }
                let newest_first = !self.replay_active;
                let mut scroll = egui::ScrollArea::vertical()
                    .id_salt(if self.replay_active {
                        "packets-replay"
                    } else {
                        "packets-live"
                    })
                    .auto_shrink([false, false]);
                if self.replay_active
                    && self.playback_list_follow
                    && count as f32 * columns.row_height() > ui.available_height()
                {
                    let max_offset =
                        (count as f32 * columns.row_height() - ui.available_height()).max(0.0);
                    scroll = scroll.vertical_scroll_offset(max_offset);
                }
                let output = scroll.show_rows(ui, columns.row_height(), count, |ui, rows| {
                    let ids = self.displayed_packet_page(rows.start, rows.len(), newest_first);
                    for (ordinal, index) in (rows.start..).zip(ids) {
                        let p = &self.session.packets[index];
                        let capture_clock = capture_clock::format_local(
                            self.session.packet_timestamp_ns(index),
                            3,
                            false,
                        );
                        let (source, destination) = self.session.packet_endpoints(index);
                        if packet_list::row(
                            ui,
                            p,
                            (&source, &destination),
                            index,
                            ordinal,
                            self.selected == Some(index),
                            protocol_color(&p.protocol),
                            capture_clock.as_deref(),
                            self.session.captured_len(index),
                            &columns,
                        ) {
                            self.activate_frame(index);
                        }
                    }
                });
                #[cfg(test)]
                ui.ctx().data_mut(|data| {
                    data.insert_temp(
                        egui::Id::new("test-packet-list-scroll-id"),
                        (self.replay_active, output.id),
                    );
                });
                let _ = output.id;
            });
        });
    }
    fn all_packet_list(&mut self, ui: &mut egui::Ui) {
        let id = egui::Id::new((
            "all-packets-index",
            self.session_generation,
            self.session.active_section,
        ));
        let revision = self.session.data_revision();
        type AllIndex = std::sync::Arc<std::sync::Mutex<(source::DataRevision, usize, Vec<usize>)>>;
        let shared = ui.ctx().data_mut(|data| {
            data.get_temp_mut_or_insert_with(id, || {
                std::sync::Arc::new(std::sync::Mutex::new((revision, 0, Vec::new())))
            })
            .clone()
        });
        let _: &AllIndex = &shared;
        let mut cache = shared.lock().expect("all packet index lock");
        if !cache.0.is_prefix_of(revision) {
            cache.1 = 0;
            cache.2.clear();
        }
        let scanned = cache.1.min(self.session.packets.len());
        cache.2.extend(
            self.session
                .packets
                .iter()
                .enumerate()
                .skip(scanned)
                .filter_map(|(id, packet)| {
                    (packet.section == self.session.active_section).then_some(id)
                }),
        );
        cache.0 = revision;
        cache.1 = self.session.packets.len();
        let ids = &cache.2;
        ui.label(
            egui::RichText::new(format!("全部报文 · 当前记录段已保留 · {} 帧", ids.len())).strong(),
        );
        ui.label(
            egui::RichText::new(
                "包含当前记录段内无时间戳的帧；不应用轨道、时间或筛选条件。未保留的帧不在列表中。",
            )
            .small()
            .color(theme::MUTED),
        );
        let columns = packet_list::ColumnWidths::new(ui, self.session.packets.len());
        packet_list::headings(ui, &columns);
        ui.spacing_mut().item_spacing.y = 0.0;
        egui::ScrollArea::vertical()
            .id_salt(("all-packet-rows", self.session_generation))
            .auto_shrink([false, false])
            .show_rows(ui, columns.row_height(), ids.len(), |ui, rows| {
                for ordinal in rows {
                    let index = ids[ids.len() - 1 - ordinal];
                    let p = &self.session.packets[index];
                    let clock = capture_clock::format_local(
                        self.session.packet_timestamp_ns(index),
                        3,
                        false,
                    );
                    let (source, destination) = self.session.packet_endpoints(index);
                    if packet_list::row(
                        ui,
                        p,
                        (&source, &destination),
                        index,
                        ordinal,
                        self.selected == Some(index),
                        protocol_color(&p.protocol),
                        clock.as_deref(),
                        self.session.captured_len(index),
                        &columns,
                    ) {
                        self.activate_frame(index);
                    }
                }
            });
    }

    fn filtered_len(&self) -> usize {
        self.indexed_filter
            .as_ref()
            .map_or(self.filtered.len(), |filter| filter.count)
    }
    fn with_indexed_filter<R>(
        &self,
        filter: &IndexedFilter,
        consume: impl FnOnce(source::TrackRange<'_>) -> R,
    ) -> R {
        self.session
            .with_frame_range(&filter.query, filter.start, filter.end, |range| {
                if let Some(replay) = filter.replay {
                    consume(range.through(replay.playhead, replay.cursor))
                } else {
                    consume(range)
                }
            })
    }
    fn filtered_page(&self, start: usize, count: usize) -> Vec<usize> {
        if let Some(filter) = &self.indexed_filter {
            let count = count.min(filter.count.saturating_sub(start));
            if count == 0 {
                return Vec::new();
            }
            let current = self.session.data_revision();
            self.with_indexed_filter(filter, |range| {
                // The query and its replay cutoff are fixed in the published
                // filter. Equal counts after append imply the same members.
                if current == filter.revision
                    || (filter.revision.is_prefix_of(current) && range.count() == filter.count)
                {
                    range.page_ids(start, count).collect()
                } else {
                    // A live append may insert a late frame before this page.
                    // Keep the published membership until the next rebuild.
                    range
                        .ids()
                        .filter(|&id| filter.revision.includes(id))
                        .skip(start)
                        .take(count)
                        .collect()
                }
            })
        } else {
            self.filtered
                .iter()
                .skip(start)
                .take(count)
                .copied()
                .collect()
        }
    }
    fn displayed_packet_page(&self, start: usize, count: usize, newest_first: bool) -> Vec<usize> {
        let total = self.filtered_len();
        let end = start.saturating_add(count).min(total);
        if start >= end {
            return Vec::new();
        }
        if newest_first {
            let mut ids = self.filtered_page(total - end, end - start);
            ids.reverse();
            ids
        } else {
            self.filtered_page(start, end - start)
        }
    }

    fn filtered_contains(&self, index: usize) -> bool {
        if let Some(filter) = &self.indexed_filter {
            filter.revision.includes(index)
                && self.session.packets.get(index).is_some_and(|packet| {
                    self.with_indexed_filter(filter, |range| range.contains(packet.time, index))
                })
        } else {
            self.filtered.contains(&index)
        }
    }
    fn indexed_scope(&self) -> Option<PageScope> {
        match &self.track_scope {
            TrackScope::Overall => Some(PageScope::Overall),
            TrackScope::App(key) => Some(PageScope::Application(key.clone())),
            TrackScope::RecordedName(id, _) => Some(PageScope::Custom(*id)),
            TrackScope::Custom(id) => self
                .custom_track(*id)
                .filter(|track| track.visible)
                .map(CustomTrack::scope),
        }
    }

    fn custom_track(&self, id: u64) -> Option<&CustomTrack> {
        self.custom_tracks.iter().find(|track| track.id == id)
    }

    fn frame_query(&self, scope: PageScope) -> FrameQuery {
        FrameQuery {
            section: self.session.active_section,
            scope,
            protocol: ProtocolQuery::All,
            text: String::new(),
            filter: self.packet_filters.clone(),
        }
    }

    fn custom_track_preparing(&self) -> bool {
        matches!(self.track_scope, TrackScope::Custom(id) | TrackScope::RecordedName(id, _) if !self.session.custom_track_ready(id))
    }

    fn packet_query_pending(&self) -> bool {
        self.pending_frame_query.is_some() || self.custom_track_preparing()
    }

    fn apply_packet_filters(&mut self, filters: PacketFilterSet) {
        if self.packet_filters != filters {
            self.pending_pinned_filter = None;
            self.packet_filters = filters;
            self.rebuild_filter();
        }
    }

    fn cancel_pending_frame_query(&mut self) {
        self.pending_frame_query = None;
        self.session.cancel_frame_query();
    }

    fn defer_frame_query(&mut self, query: &FrameQuery, start: f64, end: f64) -> bool {
        self.session.cancel_frame_query_except(Some(query));
        if self.session.should_prepare_frame_query(query, start, end) {
            if self.pending_frame_query.as_ref() != Some(query) {
                self.pending_frame_query = Some(query.clone());
            }
            self.filtered.clear();
            true
        } else {
            // Stop scheduling work while the current range can be answered
            // inline. The session retains a compatible partial scan.
            self.pending_frame_query = None;
            false
        }
    }

    fn advance_frame_query(&mut self, ctx: &egui::Context) {
        let deadline = Instant::now() + std::time::Duration::from_millis(4);
        if self.custom_tracks.iter().any(|track| track.visible)
            && !self.session.prepare_custom_tracks(deadline)
        {
            request_paced_repaint(ctx, 16);
        }
        if !self.custom_track_preparing() && Instant::now() < deadline {
            if let Some(query) = self.pending_frame_query.as_ref() {
                if self.session.prepare_frame_query(query, deadline) {
                    self.pending_frame_query = None;
                    self.packet_list_request = None;
                    self.rebuild_filter();
                }
            }
        }
    }

    fn rebuild_filter(&mut self) {
        if self.custom_track_preparing() {
            let query = self.indexed_scope().map(|scope| self.frame_query(scope));
            self.session.cancel_frame_query_except(query.as_ref());
            self.pending_frame_query = None;
            self.packet_list_request = None;
            self.indexed_filter = None;
            self.filtered.clear();
            return;
        }
        let Some(scope) = self.indexed_scope() else {
            self.packet_list_request = None;
            self.indexed_filter = None;
            self.cancel_pending_frame_query();
            self.filtered.clear();
            return;
        };
        let selection = self.selection.is_some();
        let (a, b) = self.selection.unwrap_or(self.view);
        let (start, end) = (a.min(b), a.max(b));
        let end = if selection {
            end
        } else {
            (end + 1e-9).max(end.next_up())
        };
        let request = PacketListRequest {
            query: self.frame_query(scope),
            range: (start, end),
            selection,
            revision: self.session.data_revision(),
            replay: self.replay_active.then_some(IndexedReplay {
                playhead: self.playhead,
                cursor: self.replay_cursor,
            }),
        };
        if self.packet_list_request.as_ref() == Some(&request) {
            return;
        }
        self.indexed_filter = None;
        if !self.defer_frame_query(&request.query, start, end) {
            let (count, rows) =
                self.session
                    .with_frame_range(&request.query, start, end, |range| {
                        let range = if let Some(replay) = request.replay {
                            range.through(replay.playhead, replay.cursor)
                        } else {
                            range
                        };
                        let count = range.count();
                        let rows = if count > INLINE_PACKET_LIST_ROWS {
                            None
                        } else {
                            Some(range.ids().collect())
                        };
                        (count, rows)
                    });
            if let Some(rows) = rows {
                self.filtered = rows;
            } else {
                self.filtered.clear();
                self.indexed_filter = Some(IndexedFilter {
                    query: request.query.clone(),
                    start,
                    end,
                    count,
                    revision: request.revision,
                    replay: request.replay,
                });
            }
        }
        self.packet_list_request = Some(request);
    }

    fn set_scope(&mut self, scope: TrackScope) {
        let transfer = matches!((&scope, &self.pending_pinned_filter),
            (TrackScope::Custom(id), Some((pinned, filters))) if id == pinned && *filters == self.packet_filters);
        if transfer {
            self.packet_filters = PacketFilterSet::default();
            self.pending_pinned_filter = None;
        }
        if self.track_scope != scope {
            self.track_scope = scope;
            self.selection = None;
            self.track_drag_start = None;
            self.track_drag_projection = None;
            self.rebuild_filter();
            if !self.packet_query_pending()
                && self
                    .selected
                    .is_some_and(|selected| !self.filtered_contains(selected))
            {
                self.drawer_open = false;
            }
        } else if transfer {
            self.rebuild_filter();
        }
    }
    fn activate_frame(&mut self, index: usize) {
        self.open_inspector_frame(index, false);
    }

    fn open_inspector_frame(&mut self, index: usize, from_analysis: bool) {
        self.selected = Some(index);
        self.packet_from_analysis = from_analysis;
        self.selected_field = None;
        self.inspector_tab = InspectorTab::Packet;
        self.drawer_open = true;
        self.drawer_dismissal = DrawerDismissal {
            frame_activated: true,
            ..Default::default()
        };
    }

    fn drawer_dismissal_blocked(&self, ctx: &egui::Context) -> bool {
        self.pending.is_some()
            || self.pending_selection_export.is_some()
            || self.capture.phase() == platform::CapturePhase::Starting
            || ctx.memory(|memory| memory.top_modal_layer().is_some() || memory.any_popup_open())
    }

    fn dismiss_drawer_from_workspace(
        &mut self,
        ctx: &egui::Context,
        blocked_at_start: bool,
        timeline: Rect,
        packet_list: Rect,
    ) {
        if !self.drawer_open
            || self.drawer_dismissal.frame_activated
            || blocked_at_start
            || self.drawer_dismissal_blocked(ctx)
            || ctx.viewport_id() != egui::ViewportId::ROOT
        {
            self.drawer_dismissal.press_outside = false;
            return;
        }

        let (focused, press, release, clicked, interrupted) = ctx.input(|input| {
            let mut press = None;
            let mut release = None;
            let mut interrupted = input.raw_scroll_delta != Vec2::ZERO;
            for event in &input.events {
                match event {
                    egui::Event::PointerButton {
                        button: egui::PointerButton::Primary,
                        pressed: true,
                        pos,
                        ..
                    } => {
                        press = Some(*pos);
                        release = None;
                    }
                    egui::Event::PointerButton {
                        button: egui::PointerButton::Primary,
                        pressed: false,
                        pos,
                        ..
                    } => release = Some(*pos),
                    egui::Event::PointerGone if release.is_none() => interrupted = true,
                    egui::Event::Zoom(_) | egui::Event::WindowFocused(false) => interrupted = true,
                    _ => {}
                }
            }
            (
                input.focused,
                press,
                release,
                input.pointer.button_clicked(egui::PointerButton::Primary),
                interrupted,
            )
        });
        if !focused || interrupted {
            self.drawer_dismissal.press_outside = false;
            return;
        }

        let outside = |pos: Pos2| {
            ctx.screen_rect().contains(pos)
                && !timeline.contains(pos)
                && !packet_list.contains(pos)
                && ctx
                    .layer_id_at(pos)
                    .is_none_or(|layer| layer.order == egui::Order::Background)
        };
        if let Some(pos) = press {
            self.drawer_dismissal.press_outside = outside(pos);
        }
        if let Some(pos) = release {
            let started_outside = std::mem::take(&mut self.drawer_dismissal.press_outside);
            if started_outside && clicked && outside(pos) {
                self.drawer_open = false;
                // The existing presenter starts its closing animation next pass.
                ctx.request_repaint();
            }
        }
    }

    fn overview_end(&self) -> f64 {
        let end = self.session.duration().max(0.001);
        if self.session.format() == "live" {
            self.navigation_end()
                .max(self.view.1)
                .max(self.view.1 - self.view.0)
                .max(end)
        } else {
            end.max(self.view.1)
        }
    }
    fn navigation_end(&self) -> f64 {
        self.session
            .time_bounds(self.session.active_section)
            .map_or(navigation::MIN_SPAN, |(_, end)| end)
    }
    fn captured_latest_endpoint(&self) -> Option<f64> {
        if self.session.format() != "live" {
            return None;
        }
        self.session
            .time_bounds(self.session.active_section)
            .map(|(_, end)| end)
    }

    fn live_follow_endpoint(&self) -> Option<f64> {
        if self.follow_live {
            self.overview_latest_endpoint()
        } else {
            None
        }
    }

    fn overview_latest_endpoint(&self) -> Option<f64> {
        self.live_frame
            .map_or_else(|| self.captured_latest_endpoint(), |frame| frame.end)
    }

    fn overview_range(&self) -> navigation::Range {
        let range = self
            .overview_context
            .or(self.live_frame.map(|frame| frame.overview))
            .unwrap_or_else(|| (0.0, self.overview_end()));
        if self.follow_live {
            range
        } else {
            navigation::end_at_most(range, self.navigation_end())
        }
    }

    fn return_to_latest(&mut self) {
        let overview = self.overview_range();
        self.begin_live_follow(self.view.1 - self.view.0, overview.1 - overview.0);
    }

    fn begin_live_follow(&mut self, detail_span: f64, overview_span: f64) {
        let detail_span = detail_span.max(navigation::MIN_SPAN);
        let overview_span = overview_span.max(navigation::MIN_SPAN);
        let end = self.captured_latest_endpoint();
        self.follow_live = true;
        self.overview_context = None;
        self.view = navigation::latest(end.unwrap_or(0.0), detail_span, LIVE_TAIL_FRACTION);
        self.live_frame = Some(LiveFrame {
            end,
            detail_span,
            overview_span,
            overview: navigation::latest(end.unwrap_or(0.0), overview_span, LIVE_TAIL_FRACTION),
        });
    }

    fn publish_live_frame_in_section(&mut self) {
        if let Some(frame) = self.live_frame {
            self.begin_live_follow(frame.detail_span, frame.overview_span);
        } else {
            self.follow_latest();
        }
    }

    fn publish_live_frame(&mut self) {
        let Some(mut frame) = self.live_frame else {
            return;
        };
        let end = self.captured_latest_endpoint();
        if frame.end == end {
            return;
        }
        frame.end = end;
        if self.follow_live {
            let end = end.unwrap_or(0.0);
            self.view = navigation::latest(end, frame.detail_span, LIVE_TAIL_FRACTION);
            frame.overview = navigation::latest(end, frame.overview_span, LIVE_TAIL_FRACTION);
        }
        self.live_frame = Some(frame);
    }

    fn clock_origin(&self) -> Option<i128> {
        self.session.section_origin_ns(self.session.active_section)
    }

    fn clock_span(
        &self,
        range: (f64, f64),
        decimals: u8,
        show_date: bool,
        separator: &str,
    ) -> String {
        capture_clock::range_labels(self.clock_origin(), range, decimals, show_date).map_or_else(
            || "采集时间未知".to_owned(),
            |(a, b)| format!("{a}{separator}{b}"),
        )
    }

    fn timeline_support_start(&self) -> f64 {
        self.session
            .time_bounds(self.session.active_section)
            .map_or(0.0, |(start, _)| start.min(0.0))
    }

    fn follow_latest(&mut self) {
        self.begin_live_follow(self.live_window_seconds, self.live_window_seconds * 2.0);
    }
    fn zoom_view(&mut self, anchor: f64, factor: f64, preserve_live_anchor: bool) {
        let span = self.view.1 - self.view.0;
        if preserve_live_anchor && self.follow_live {
            let new_span =
                (span * factor).clamp(navigation::MIN_SPAN, navigation::MAX_SPAN.max(span));
            if let Some(frame) = &mut self.live_frame {
                frame.detail_span = new_span;
            }
            self.view = navigation::latest(
                self.overview_latest_endpoint().unwrap_or(0.0),
                new_span,
                LIVE_TAIL_FRACTION,
            );
        } else {
            let end = self.navigation_end();
            let anchor = if self.view.0 < 0.0 {
                anchor.max(self.timeline_support_start())
            } else {
                anchor
            };
            self.view = navigation::zoom(self.view, anchor, factor, (self.view.0.min(0.0), end));
        }
    }
    fn apply_detail_gesture(&mut self, gesture: DetailGesture) -> bool {
        let old = self.view;
        if self.timeline_press.is_some() || self.track_drag_start.is_some() {
            return false;
        }
        match gesture {
            DetailGesture::Zoom { fraction, factor } if self.pan_origin.is_none() => {
                let anchor = old.0 + fraction.clamp(0.0, 1.0) * (old.1 - old.0);
                self.zoom_view(anchor, factor, false);
            }
            DetailGesture::Pan { fraction } if self.pan_origin.is_none() => {
                self.view = navigation::pan_in(
                    old,
                    fraction * (old.1 - old.0),
                    (old.0.min(0.0), self.navigation_end()),
                );
            }
            DetailGesture::Drag {
                owner,
                start_x,
                x,
                width,
                released,
            } => {
                if let Some(start_x) = start_x {
                    self.pan_origin = Some(DetailPan {
                        owner,
                        start_x,
                        view: old,
                    });
                }
                if let Some(pan) = self.pan_origin.as_ref().filter(|pan| pan.owner == owner) {
                    if let Some(x) = x.filter(|_| width.is_finite() && width > 0.0) {
                        let delta = -f64::from(x - pan.start_x) / f64::from(width)
                            * (pan.view.1 - pan.view.0);
                        if delta != 0.0 || self.view != pan.view {
                            self.view = navigation::pan_in(
                                pan.view,
                                delta,
                                (pan.view.0.min(0.0), self.navigation_end()),
                            );
                        }
                    }
                    if released {
                        self.pan_origin = None;
                    }
                }
            }
            _ => {}
        }
        if self.view != old {
            self.follow_live = false;
            true
        } else {
            false
        }
    }

    fn focus_selection(&mut self) {
        let bounds = (self.timeline_support_start(), self.session.duration());
        if let Some(target) = self.selection.and_then(|s| navigation::focus(s, bounds)) {
            if self.focused_selection == self.selection
                && self.previous_view.is_some()
                && self.view == target
            {
                return;
            }
            self.follow_live = false;
            self.previous_view = Some(self.view);
            self.focused_selection = self.selection;
            self.view = target;
        }
    }
    fn previous_view(&mut self) {
        if let Some(view) = self.previous_view.take() {
            self.focused_selection.take();
            let limit = self.navigation_end();
            self.follow_live = false;
            self.view = navigation::end_at_most(view, limit);
        }
    }
    fn x_time(rect: Rect, x: f32, range: (f64, f64)) -> f64 {
        range.0 + ((x - rect.left()) / rect.width()).clamp(0.0, 1.0) as f64 * (range.1 - range.0)
    }
    #[cfg(test)]
    fn ensure_tracks(&mut self) {
        let stale = self.track_cache.as_ref().is_none_or(|cache| {
            cache.section != self.session.active_section
                || (cache.range != self.view && cache.updated.elapsed().as_millis() >= 80)
                || cache.derived.len() != self.custom_tracks.len()
                || (cache.count != self.session.packets.len()
                    && cache.updated.elapsed().as_millis() >= 300)
        });
        if !stale {
            return;
        }
        // A pan across an overlapping interval only changes the two edge
        // slices. Keep the existing groups and their allocations instead of
        // recreating every point in the visible window on each wheel tick.
        let can_slide = self.track_cache.as_ref().is_some_and(|cache| {
            cache.section == self.session.active_section
                && cache.count == self.session.packets.len()
                && cache.derived.len() == self.custom_tracks.len()
                && cache.range.0 < self.view.1
                && self.view.0 < cache.range.1
                && cache.range != self.view
        });
        if can_slide {
            let cache = self.track_cache.as_mut().expect("checked above");
            let old = cache.range;
            let mut ranges = Vec::with_capacity(2);
            if self.view.0 < old.0 {
                ranges.push((self.view.0, old.0));
            }
            if self.view.1 > old.1 {
                ranges.push((old.1 + 1e-9, self.view.1 + 1e-9));
            }
            for group in cache.groups.iter_mut().chain(cache.derived.iter_mut()) {
                let first = group.entries.partition_point(|entry| entry.1 < self.view.0);
                let last = group
                    .entries
                    .partition_point(|entry| entry.1 <= self.view.1);
                group.entries.truncate(last);
                group.entries.drain(..first);
                group.density_cache.get_mut().take();
                group.geometry_cache.get_mut().take();
            }
            for &(start, end) in &ranges {
                for index in self
                    .session
                    .time_indices(self.session.active_section, start, end)
                {
                    let packet = &self.session.packets[index];
                    let name = packet_app_name(&self.session, index);
                    let position = cache
                        .groups
                        .binary_search_by(|group| group.label.cmp(&name));
                    let position = match position {
                        Ok(i) => i,
                        Err(i) => {
                            cache.groups.insert(
                                i,
                                TrackGroup {
                                    label: name,
                                    entries: Vec::new(),
                                    density_cache: Default::default(),
                                    geometry_cache: Default::default(),
                                },
                            );
                            i
                        }
                    };
                    let entries = &mut cache.groups[position].entries;
                    let position =
                        entries.partition_point(|entry| (entry.1, entry.0) < (packet.time, index));
                    entries.insert(position, (index, packet.time, packet.protocol.clone()));
                }
                for (track, group) in self.custom_tracks.iter().zip(cache.derived.iter_mut()) {
                    let query = track.query(self.session.active_section);
                    self.session.with_frame_range(&query, start, end, |range| {
                        for index in range.ids() {
                            let packet = &self.session.packets[index];
                            let position = group
                                .entries
                                .partition_point(|entry| (entry.1, entry.0) < (packet.time, index));
                            group
                                .entries
                                .insert(position, (index, packet.time, packet.protocol.clone()));
                        }
                    });
                }
            }
            cache.groups.retain(|group| !group.entries.is_empty());
            cache.range = self.view;
            cache.updated = Instant::now();
            return;
        }
        // In live follow, the right edge advances with the newest packet and
        // cannot expose an older packet that was outside the previous view.
        // Trim departed entries and add only the appended tail instead of
        // rebuilding every group from the whole live window.
        let can_advance = self.follow_live
            && self.custom_tracks.is_empty()
            && self.track_cache.as_ref().is_some_and(|cache| {
                cache.section == self.session.active_section
                    && cache.derived.is_empty()
                    && cache.count <= self.session.packets.len()
                    // If cached from a historical view, packets already in
                    // the session may lie beyond the cached right edge.
                    && cache.range.1 + 1e-9 >= cache.data_end
                    && cache.range.0 <= self.view.0
                    && cache.range.1 <= self.view.1
            });
        if can_advance {
            let cache = self.track_cache.as_mut().expect("checked above");
            for group in &mut cache.groups {
                let first = group.entries.partition_point(|entry| entry.1 < self.view.0);
                group.entries.drain(..first);
                group.density_cache.get_mut().take();
                group.geometry_cache.get_mut().take();
            }
            cache.groups.retain(|group| !group.entries.is_empty());
            for index in cache.count..self.session.packets.len() {
                let packet = &self.session.packets[index];
                if packet.section != self.session.active_section
                    || !packet.time.is_finite()
                    || packet.time < self.view.0
                    || packet.time > self.view.1
                {
                    continue;
                }
                let name = packet_app_name(&self.session, index);
                let position = cache
                    .groups
                    .binary_search_by(|group| group.label.cmp(&name));
                let position = match position {
                    Ok(i) => i,
                    Err(i) => {
                        cache.groups.insert(
                            i,
                            TrackGroup {
                                label: name,
                                entries: Vec::new(),
                                density_cache: Default::default(),
                                geometry_cache: Default::default(),
                            },
                        );
                        i
                    }
                };
                let entries = &mut cache.groups[position].entries;
                let position = entries.partition_point(|entry| entry.1 <= packet.time);
                entries.insert(position, (index, packet.time, packet.protocol.clone()));
            }
            cache.range = self.view;
            cache.count = self.session.packets.len();
            cache.data_end = self.session.duration();
            cache.updated = Instant::now();
            return;
        }
        let mut groups = std::collections::BTreeMap::<String, Vec<(usize, f64, String)>>::new();
        let derived = self
            .custom_tracks
            .iter()
            .map(|track| {
                let query = track.query(self.session.active_section);
                let entries = self.session.with_frame_range(
                    &query,
                    self.view.0,
                    self.view.1 + 1e-9,
                    |range| {
                        range
                            .ids()
                            .map(|index| {
                                let p = &self.session.packets[index];
                                (index, p.time, p.protocol.clone())
                            })
                            .collect()
                    },
                );
                TrackGroup {
                    label: track.lane_label(),
                    entries,
                    density_cache: Default::default(),
                    geometry_cache: Default::default(),
                }
            })
            .collect::<Vec<_>>();
        for index in
            self.session
                .time_indices(self.session.active_section, self.view.0, self.view.1 + 1e-9)
        {
            let packet = &self.session.packets[index];
            let name = packet_app_name(&self.session, index);
            groups
                .entry(name)
                .or_default()
                .push((index, packet.time, packet.protocol.clone()));
        }
        self.track_cache = Some(TrackCache {
            section: self.session.active_section,
            range: self.view,
            count: self.session.packets.len(),
            data_end: self.session.duration(),
            updated: Instant::now(),
            groups: groups
                .into_iter()
                .map(|(label, entries)| TrackGroup {
                    label,
                    entries,
                    density_cache: Default::default(),
                    geometry_cache: Default::default(),
                })
                .collect(),
            derived,
        });
    }
    /// Fix the active scope and applied rule as a new, independent lane.
    fn pin_applied_filter(&mut self) -> Option<(String, bool, bool)> {
        if self.packet_filters.is_empty() {
            return None;
        }
        let filter = match self.track_scope {
            TrackScope::Custom(id) => self
                .custom_track(id)
                .map(|track| track.filter.intersect(&self.packet_filters))
                .unwrap_or_else(|| self.packet_filters.clone()),
            TrackScope::App(ref key) => PacketFilterSet::new(
                FilterMode::All,
                vec![FilterCondition {
                    relation: FilterRelation::Is,
                    predicate: FilterPredicate::Application(key.clone()),
                }],
            )
            .expect("application scope is valid")
            .intersect(&self.packet_filters),
            TrackScope::RecordedName(_, ref name) => PacketFilterSet::new(
                FilterMode::All,
                vec![FilterCondition {
                    relation: FilterRelation::Is,
                    predicate: FilterPredicate::ProcessName(name.clone()),
                }],
            )
            .expect("recorded process name is valid")
            .intersect(&self.packet_filters),
            _ => self.packet_filters.clone(),
        };
        if let Some((id, name, hidden)) = self
            .custom_tracks
            .iter()
            .find(|track| track.filter == filter)
            .map(|track| (track.id, track.name.clone(), !track.visible))
        {
            self.pending_pinned_filter = Some((id, self.packet_filters.clone()));
            if hidden {
                self.set_custom_track_visible(id, true);
            }
            self.reveal_custom_track = Some(id);
            return Some((name, true, hidden));
        }
        let condition_name = packet_filter_ui::filter_label(&self.packet_filters);
        let name = if self.track_scope == TrackScope::Overall {
            condition_name
        } else {
            format!("{} · {}", self.track_scope_label(), condition_name)
        };
        let id = self.add_custom_track(name.clone(), filter);
        self.pending_pinned_filter = Some((id, self.packet_filters.clone()));
        self.reveal_custom_track = Some(id);
        Some((name, false, false))
    }

    fn add_custom_track(&mut self, name: String, filter: PacketFilterSet) -> u64 {
        let id = self.next_custom_track;
        self.next_custom_track += 1;
        self.session.set_custom_track(id, filter.clone());
        self.custom_tracks.push(CustomTrack {
            id,
            name,
            filter,
            visible: true,
            flow_key: None,
        });
        self.track_cache = None;
        id
    }

    fn pin_connection_track(&mut self, mut key: protocol_analyzer_core::TransportFlowKey) -> u64 {
        if key.a > key.b {
            std::mem::swap(&mut key.a, &mut key.b);
        }
        if let Some(id) = self
            .custom_tracks
            .iter()
            .find(|track| track.flow_key == Some(key))
            .map(|track| track.id)
        {
            self.choose_custom_track(id);
            return id;
        }
        let name = CustomTrack::connection_name(key);
        let id = self.add_custom_track(name, PacketFilterSet::for_transport_flow(key));
        if let Some(track) = self.custom_tracks.iter_mut().find(|track| track.id == id) {
            track.flow_key = Some(key);
        }
        self.choose_custom_track(id);
        id
    }

    fn update_custom_track(&mut self, id: u64, name: String, filter: PacketFilterSet) {
        let Some(track) = self.custom_tracks.iter_mut().find(|track| track.id == id) else {
            return;
        };
        track.name = name;
        if track.filter != filter {
            track.filter = filter;
            if track.visible {
                self.session.set_custom_track(id, track.filter.clone());
                self.invalidate_custom_track(id);
            }
        }
    }

    fn invalidate_custom_track(&mut self, id: u64) {
        self.indexed_lanes
            .retain(|lane| lane.scope != PageScope::Custom(id));
        self.track_cache = None;
        if self.track_scope == TrackScope::Custom(id) {
            self.cancel_pending_frame_query();
            self.packet_list_request = None;
            self.rebuild_filter();
        }
    }

    fn set_custom_track_visible(&mut self, id: u64, visible: bool) {
        let Some(track) = self.custom_tracks.iter_mut().find(|track| track.id == id) else {
            return;
        };
        if track.visible == visible {
            return;
        }
        track.visible = visible;
        if visible {
            self.session.set_custom_track(id, track.filter.clone());
        } else {
            self.session.remove_custom_track(id);
            if self.track_scope == TrackScope::Custom(id) {
                self.set_scope(TrackScope::Overall);
            }
        }
        self.invalidate_custom_track(id);
    }

    fn delete_custom_track(&mut self, id: u64) {
        self.set_custom_track_visible(id, false);
        self.custom_tracks.retain(|track| track.id != id);
        self.track_cache = None;
    }

    fn move_custom_track(&mut self, id: u64, offset: isize) {
        let Some(index) = self.custom_tracks.iter().position(|track| track.id == id) else {
            return;
        };
        if let Some(other) = index
            .checked_add_signed(offset)
            .filter(|&n| n < self.custom_tracks.len())
        {
            self.custom_tracks.swap(index, other);
        }
    }

    fn choose_custom_track(&mut self, id: u64) {
        self.set_custom_track_visible(id, true);
        self.set_scope(TrackScope::Custom(id));
        if !self
            .indexed_lanes
            .iter()
            .any(|lane| lane.scope == PageScope::Custom(id))
        {
            self.reveal_custom_track = Some(id);
        }
    }

    #[cfg(test)]
    fn quick_custom_tracks(&self) -> Vec<(&'static str, String, PacketFilterSet)> {
        let Some(index) = self.selected.filter(|&id| {
            self.session
                .packets
                .get(id)
                .is_some_and(|packet| packet.section == self.session.active_section)
        }) else {
            return Vec::new();
        };
        let address = |text: &str| {
            text.parse::<source::Address>().ok().or_else(|| {
                text.parse::<std::net::SocketAddr>()
                    .ok()
                    .map(|socket| source::Address::Ip(socket.ip()))
            })
        };
        let label = |address: &source::Address| match address {
            source::Address::Ip(ip) => ip.to_string(),
            source::Address::Mac(bytes) => bytes
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<Vec<_>>()
                .join(":"),
        };
        let condition = |direction, address| FilterCondition {
            relation: FilterRelation::Is,
            predicate: FilterPredicate::Address {
                direction,
                matcher: source::AddressMatcher::Exact(address),
            },
        };
        let rules = |row| PacketFilterSet::from_rows(vec![row]).expect("parsed source address");
        let (source_endpoint, destination_endpoint) = self.session.packet_endpoints(index);
        let source = address(&source_endpoint);
        let destination = address(&destination_endpoint);
        let mut choices = Vec::with_capacity(3);
        if let Some(source) = &source {
            choices.push((
                "当前报文的源地址",
                format!("源 {}", label(source)),
                rules(vec![condition(
                    source::AddressDirection::Source,
                    source.clone(),
                )]),
            ));
        }
        if let Some(destination) = &destination {
            choices.push((
                "当前报文的目的地址",
                format!("目的 {}", label(destination)),
                rules(vec![condition(
                    source::AddressDirection::Destination,
                    destination.clone(),
                )]),
            ));
        }
        if let (Some(source), Some(destination)) = (source, destination) {
            choices.push((
                "当前报文的源和目的",
                format!("{} → {}", label(&source), label(&destination)),
                rules(vec![
                    condition(source::AddressDirection::Source, source),
                    condition(source::AddressDirection::Destination, destination),
                ]),
            ));
        }
        choices
    }

    fn show_custom_track_manager(&mut self, ctx: &egui::Context, anchor: Pos2) {
        if !self.show_custom_tracks {
            return;
        }
        let mut open = true;
        egui::Window::new("自定义轨道")
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .default_pos(anchor)
            .default_width(282.0)
            .show(ctx, |ui| {
                if self.custom_tracks.is_empty() {
                    ui.label(egui::RichText::new("还没有自定义轨道").color(theme::MUTED));
                }
                egui::ScrollArea::vertical()
                    .max_height(300.0)
                    .show(ui, |ui| {
                        let tracks = self.custom_tracks.clone();
                        for (index, track) in tracks.iter().enumerate() {
                            ui.push_id((self.session_generation, track.id), |ui| {
                                let selected = self.track_scope == TrackScope::Custom(track.id);
                                let label = if track.visible {
                                    track.name.clone()
                                } else {
                                    format!("（已隐藏）{}", track.name)
                                };
                                if ui
                                    .add(egui::Button::new(&label).selected(selected).truncate())
                                    .on_hover_text(&track.name)
                                    .clicked()
                                {
                                    self.choose_custom_track(track.id);
                                }
                                ui.horizontal_wrapped(|ui| {
                                    if ui
                                        .small_button(if track.visible {
                                            "隐藏"
                                        } else {
                                            "显示"
                                        })
                                        .clicked()
                                    {
                                        self.set_custom_track_visible(track.id, !track.visible);
                                    }
                                    if ui
                                        .add_enabled(index > 0, egui::Button::new("↑").small())
                                        .on_hover_text("上移")
                                        .clicked()
                                    {
                                        self.move_custom_track(track.id, -1);
                                    }
                                    if ui
                                        .add_enabled(
                                            index + 1 < tracks.len(),
                                            egui::Button::new("↓").small(),
                                        )
                                        .on_hover_text("下移")
                                        .clicked()
                                    {
                                        self.move_custom_track(track.id, 1);
                                    }
                                    if track.flow_key.is_none() {
                                        if let Some((name, filter)) = packet_filter_ui::show_named(
                                            ui,
                                            "编辑",
                                            &track.name,
                                            &track.filter,
                                        ) {
                                            self.update_custom_track(track.id, name, filter);
                                        }
                                    }
                                    if ui.small_button("删除").clicked() {
                                        self.delete_custom_track(track.id);
                                    }
                                });
                                if let Some(key) = track.flow_key {
                                    let mut name = track.name.clone();
                                    ui.horizontal(|ui| {
                                        ui.label("名称");
                                        if ui.text_edit_singleline(&mut name).changed() {
                                            self.update_custom_track(
                                                track.id,
                                                name,
                                                track.filter.clone(),
                                            );
                                        }
                                    });
                                    ui.weak(format!(
                                        "连接条件只读 · 段 {} · 接口 {} · {} · {} ↔ {}",
                                        key.section,
                                        key.interface,
                                        key.protocol.label(),
                                        key.a,
                                        key.b
                                    ));
                                }
                            });
                            if index + 1 < tracks.len() {
                                ui.separator();
                            }
                        }
                    });
            });
        self.show_custom_tracks = open;
    }

    fn session_track_visibility(&self, ctx: &egui::Context) -> (bool, bool) {
        let id = egui::Id::new(("session-track-visibility", self.session_generation));
        ctx.data_mut(|data| {
            if let Some(pair) = data.get_temp::<(bool, bool)>(id) {
                return pair;
            }
            let pair = data
                .get_temp::<WorkbenchPreferenceState>(egui::Id::new("workbench-preferences"))
                .map_or((true, true), |p| {
                    (p.value.auto_apps, p.value.auto_processes)
                });
            data.insert_temp(id, pair);
            pair
        })
    }

    fn timeline_tracks(&mut self, ui: &mut egui::Ui) {
        let (apps_enabled, processes_enabled) = self.session_track_visibility(ui.ctx());
        ui.add_space(3.0);
        let mut manager_anchor = ui.next_widget_position();
        ui.horizontal_wrapped(|ui| {
            theme::control_row(ui);
            if let Some((name, filter)) = ui
                .push_id(("left-new-custom-track", self.session_generation), |ui| {
                    packet_filter_ui::show_named(ui, "＋ 新建", "", &PacketFilterSet::default())
                })
                .inner
            {
                let id = self.add_custom_track(name, filter);
                self.choose_custom_track(id);
                ui.ctx().request_repaint();
            }
            let manager = ui.add(theme::control_button("轨道管理"));
            manager_anchor = manager.rect.left_bottom();
            if manager.clicked() {
                self.show_custom_tracks = true;
            }
            ui.separator();
            let present = self.session.protocol_counts(self.session.active_section);
            for name in ["TCP", "UDP", "ICMP", "ICMPv6", "ARP"] {
                if present.is_some_and(|counts| counts.get(name).copied().unwrap_or(0) > 0) {
                    ui.label(
                        egui::RichText::new(format!("● {name}"))
                            .size(theme::CAPTION_TEXT_SIZE)
                            .color(protocol_color(name)),
                    );
                }
            }
        });
        self.show_custom_track_manager(ui.ctx(), manager_anchor);
        let pixel_bins = density_bins(
            (ui.available_width() - timeline_ui::track_gutter(ui.available_width())).max(1.0),
            ui.ctx().pixels_per_point(),
        );
        let grid = plot_ui::stable_grid(self.view, pixel_bins);
        let data_range = grid.range();
        let activity_range = track_activity_range(
            self.view,
            self.session.time_bounds(self.session.active_section),
        );
        IndexedCatalog::refresh(&mut self.indexed_catalog, &self.session);
        let catalog = self.indexed_catalog.as_ref().expect("catalog initialized");
        let names_cache_id = egui::Id::new(("recorded-name-catalog", self.session_generation));
        let cached = ui.ctx().data(|data| {
            data.get_temp::<(u32, (u64, usize), std::collections::BTreeSet<String>)>(names_cache_id)
        });
        let names_here = match cached {
            Some((section, revision, names))
                if section == catalog.section && revision == catalog.revision =>
            {
                names
            }
            _ => {
                let names = recorded_process_names(&catalog.keys);
                ui.ctx().data_mut(|data| {
                    data.insert_temp(
                        names_cache_id,
                        (catalog.section, catalog.revision, names.clone()),
                    )
                });
                names
            }
        };
        let registry_id = egui::Id::new(("recorded-name-track-ids", self.session_generation));
        let mut registry = ui
            .ctx()
            .data(|data| data.get_temp::<std::collections::BTreeMap<String, u64>>(registry_id))
            .unwrap_or_default();
        if apps_enabled {
            for name in names_here.iter().cloned() {
                if !registry.contains_key(&name) {
                    let id = u64::MAX - registry.len() as u64;
                    let filter = PacketFilterSet::new(
                        FilterMode::All,
                        vec![FilterCondition {
                            relation: FilterRelation::Is,
                            predicate: FilterPredicate::ProcessName(name.clone()),
                        }],
                    )
                    .expect("nonempty process name");
                    self.session.set_custom_track(id, filter);
                    registry.insert(name, id);
                }
            }
            ui.ctx()
                .data_mut(|data| data.insert_temp(registry_id, registry.clone()));
        }
        let keys = &self
            .indexed_catalog
            .as_ref()
            .expect("catalog initialized")
            .keys;
        let selected_custom = match self.track_scope {
            TrackScope::Custom(id) => Some(id),
            _ => None,
        };
        let custom: Vec<_> = self
            .custom_tracks
            .iter()
            .filter(|track| track.visible)
            .filter(|track| {
                let ready = self.session.custom_track_ready(track.id);
                let activity = if ready {
                    activity_range.map(|range| {
                        self.session.track_view_count(
                            self.session.active_section,
                            &PageScope::Custom(track.id),
                            range.0,
                            range.1,
                        )
                    })
                } else {
                    None
                };
                show_track_for_view(
                    self.show_idle_tracks,
                    selected_custom == Some(track.id),
                    true,
                    activity,
                )
            })
            .collect();
        let selected_app = match &self.track_scope {
            TrackScope::App(key) => Some(key),
            _ => None,
        };
        let application_keys: Vec<_> = keys
            .iter()
            .filter(|_| processes_enabled)
            .filter(|key| {
                key.as_ref()
                    .is_some_and(|key| !key.effective && key.pid.is_some())
            })
            .filter(|key| {
                show_track_for_view(
                    self.show_idle_tracks,
                    selected_app.is_some_and(|selected| selected == *key),
                    false,
                    Some(activity_range.map_or(0, |range| {
                        self.session.track_view_count(
                            self.session.active_section,
                            &PageScope::Application((*key).clone()),
                            range.0,
                            range.1,
                        )
                    })),
                )
            })
            .cloned()
            .collect();
        let mut memberships =
            std::collections::BTreeMap::<String, Vec<Option<source::AppKey>>>::new();
        if apps_enabled {
            for key in keys
                .iter()
                .filter_map(Option::as_ref)
                .filter(|key| !key.effective)
            {
                if let Some(name) = key.name.as_ref().filter(|name| !name.trim().is_empty()) {
                    memberships
                        .entry(name.clone())
                        .or_default()
                        .push(Some(key.clone()));
                }
            }
        }
        let name_groups: Vec<_> = if apps_enabled {
            registry.iter().filter(|(name, _)| names_here.contains(*name)).filter_map(|(name, &id)| {
                let active = matches!(&self.track_scope, TrackScope::RecordedName(selected, _) if *selected == id)
                    || matches!(&self.track_scope, TrackScope::App(Some(key)) if key.name.as_deref() == Some(name.as_str()));
                let members = memberships.remove(name).unwrap_or_default();
                let count = Some(activity_range.map_or(0, |range| members.iter().map(|key| self.session.track_view_count(self.session.active_section, &PageScope::Application(key.clone()), range.0, range.1)).sum()));
                show_track_for_view(self.show_idle_tracks, active, false, count).then_some((name.clone(), id, members))
            }).collect()
        } else {
            Vec::new()
        };
        let displayed_processes: std::collections::BTreeSet<_> =
            application_keys.iter().cloned().collect();
        let reveal_track = self.reveal_custom_track.take();
        let mut layout_rows = Vec::new();
        layout_rows.extend(custom.iter().map(|track| TimelineTrackRow::Custom(track)));
        if apps_enabled {
            for (name, id, members) in &name_groups {
                layout_rows.push(TimelineTrackRow::NameSummary(*id, name, members));
                let expanded = ui.ctx().data(|data| data.get_temp::<bool>(egui::Id::new(("recorded-name-expanded", self.session_generation, name)))).unwrap_or_else(|| matches!(&self.track_scope, TrackScope::App(Some(key)) if key.name.as_deref() == Some(name.as_str())));
                if expanded {
                    layout_rows.extend(
                        members
                            .iter()
                            .filter(|key| displayed_processes.contains(*key))
                            .map(TimelineTrackRow::Application),
                    );
                }
            }
        } else {
            layout_rows.extend(application_keys.iter().map(TimelineTrackRow::Application));
        }
        let mut track_action = None;
        let mut visible = Vec::new();
        let range = self.view;
        let nearest_range = (range.0, (range.1 + 1e-9).max(range.1.next_up()));
        let overlays = LaneOverlays {
            guides: self.selection.filter(|_| self.show_comparison_guides),
            follow_end: self.live_follow_endpoint(),
            support_start: self.timeline_support_start(),
            clock_origin: self.clock_origin(),
            preparing: false,
        };
        let session = &self.session;
        let lanes = &mut self.indexed_lanes;
        let reveal_row = reveal_track.and_then(|id| {
            layout_rows.iter().position(|row| match row {
                TimelineTrackRow::Custom(track) => track.id == id,
                _ => false,
            })
        });
        ui.scope(|ui| {
            let scroll = &mut ui.style_mut().spacing.scroll;
            scroll.floating = true;
            scroll.floating_allocated_width = 0.0;
            let mut area = egui::ScrollArea::vertical()
                .id_salt(("timeline-tracks", self.session_generation))
                .max_height((ui.available_height() - 32.0).max(TRACK_ROW_HEIGHT))
                .auto_shrink([false, true]);
            if let Some(row) = reveal_row {
                area = area.vertical_scroll_offset(
                    row as f32 * (TRACK_ROW_HEIGHT + ui.spacing().item_spacing.y),
                );
            }
            area.show_rows(
                ui,
                TRACK_ROW_HEIGHT,
                layout_rows.len(),
                |ui, visible_rows| {
                    for row in visible_rows {
                        match &layout_rows[row] {
                            TimelineTrackRow::NameSummary(id, name, members) => {
                                let children = members.iter().filter(|key| displayed_processes.contains(*key)).count();
                                let expansion_id = egui::Id::new(("recorded-name-expanded", self.session_generation, *name));
                                let expanded = ui.ctx().data(|data| data.get_temp::<bool>(expansion_id)).unwrap_or_else(|| matches!(&self.track_scope, TrackScope::App(Some(key)) if key.name.as_deref() == Some(*name)));
                                let row_start = ui.next_widget_position();
                                draw_recorded_name_row(ui, session, lanes, *id, name, members, range, data_range, grid,
                                    self.selection, &self.track_scope, self.chart_style, overlays, nearest_range,
                                    &mut visible, &mut track_action);
                                if children > 0 {
                                    let button = Rect::from_min_size(row_start + egui::vec2(2.0, (TRACK_ROW_HEIGHT - 20.0) * 0.5), egui::vec2(20.0, 20.0));
                                    let response = ui.interact(button, expansion_id.with("button"), egui::Sense::click())
                                        .on_hover_text(format!("{}进程详情（{children} 个可见进程）", if expanded { "折叠" } else { "展开" }));
                                    response.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, ui.is_enabled(), if expanded { "折叠进程详情" } else { "展开进程详情" }));
                                    let mut icon = response.clone();
                                    icon.rect = Rect::from_center_size(button.center(), egui::vec2(9.0, 9.0));
                                    egui::collapsing_header::paint_default_icon(ui, if expanded { 1.0 } else { 0.0 }, &icon);
                                    if response.clicked() { ui.ctx().data_mut(|data| data.insert_temp(expansion_id, !expanded)); }
                                }
                            }
                            TimelineTrackRow::Custom(track) => {
                                draw_track_row(
                                    ui,
                                    session,
                                    lanes,
                                    track.scope(),
                                    track.lane_label(),
                                    TrackScope::Custom(track.id),
                                    !session.custom_track_ready(track.id),
                                    range,
                                    data_range,
                                    grid,
                                    self.selection,
                                    &self.track_scope,
                                    self.chart_style,
                                    overlays,
                                    nearest_range,
                                    &mut visible,
                                    &mut track_action,
                                );
                            }
                            TimelineTrackRow::Application(key) => {
                                draw_track_row(
                                    ui,
                                    session,
                                    lanes,
                                    PageScope::Application((*key).clone()),
                                    key.as_ref().map_or_else(|| "进程未知".into(), app_key_name),
                                    TrackScope::App((*key).clone()),
                                    false,
                                    range,
                                    data_range,
                                    grid,
                                    self.selection,
                                    &self.track_scope,
                                    self.chart_style,
                                    overlays,
                                    nearest_range,
                                    &mut visible,
                                    &mut track_action,
                                );
                            }
                        }
                    }
                },
            );
        });
        if keys.is_empty() && custom.is_empty() && !self.session.packets.is_empty() {
            ui.label(
                egui::RichText::new("当前会话没有已归属的应用报文")
                    .small()
                    .weak(),
            );
        } else if !keys.is_empty() && application_keys.is_empty() && custom.is_empty() {
            ui.label(egui::RichText::new("视窗内没有活动轨道").small().weak());
        }
        self.indexed_lanes
            .retain(|lane| visible.contains(&lane.scope));
        let retained_idle_custom = self
            .custom_tracks
            .iter()
            .filter(|track| track.visible)
            .filter(|track| !custom.iter().any(|shown| shown.id == track.id))
            .filter(|track| self.session.custom_track_ready(track.id))
            .map(|track| track.id)
            .collect::<Vec<_>>();
        let selected = match self.track_scope {
            TrackScope::Custom(id) | TrackScope::RecordedName(id, _) => Some(id),
            _ => None,
        };
        self.session.set_custom_track_demand(
            visible
                .iter()
                .filter_map(|scope| {
                    if let PageScope::Custom(id) = scope {
                        (!registry.values().any(|registered| registered == id)).then_some(*id)
                    } else {
                        None
                    }
                })
                .chain(retained_idle_custom)
                .chain(selected),
        );
        if let Some(action) = track_action {
            let previous_view = self.view;
            if action
                .gesture
                .is_some_and(|gesture| self.apply_detail_gesture(gesture))
            {
                ui.ctx().request_repaint();
            }
            let prior_selection = self.selection;
            let scope_changed =
                (action.drag_start.is_some() || action.clicked) && self.track_scope != action.scope;
            if let Some(start) = action.drag_start {
                self.follow_live = false;
                self.view = navigation::end_at_most(self.view, self.navigation_end());
                self.set_scope(action.scope);
                self.track_drag_start = self
                    .session
                    .time_bounds(self.session.active_section)
                    .map(|(first, last)| start.clamp(first, last));
                self.track_drag_projection = self.track_drag_start.map(|_| range);
            } else if action.clicked {
                self.set_scope(action.scope);
            }
            let pointer_moved = ui.input(|input| input.pointer.delta() != Vec2::ZERO);
            if let (Some(start), Some(end), true) = (
                self.track_drag_start,
                action.drag_time,
                action.drag_start.is_some() || pointer_moved,
            ) {
                if let Some((first, last)) = self.session.time_bounds(self.session.active_section) {
                    let start = start.clamp(first, last);
                    let end = self.track_drag_projection.map_or(end, |projection| {
                        let fraction = (end - range.0) / (range.1 - range.0);
                        projection.0 + fraction * (projection.1 - projection.0)
                    });
                    let end = end.clamp(first, last);
                    self.selection = Some((start.min(end), start.max(end)));
                }
            }
            if action.drag_finished && self.track_drag_start.take().is_some() {
                self.track_drag_projection = None;
                self.rebuild_filter();
            }
            if let Some(index) = action.frame {
                self.activate_frame(index);
            }
            if scope_changed || self.selection != prior_selection || self.view != previous_view {
                // The main plot and other lanes may already have painted.
                ui.ctx().request_repaint();
            }
        }
        // A virtualized lane can leave the viewport before seeing the release.
        if !ui.input(|input| input.pointer.primary_down()) && self.track_drag_start.take().is_some()
        {
            self.track_drag_projection = None;
            self.rebuild_filter();
        }
    }
    fn diagnostic_tools(&mut self, ui: &mut egui::Ui) {
        theme::section_title(ui, "证据文件");
        ui.horizontal_wrapped(|ui| {
            if ui.button("打开证据包…").clicked() {
                if let Some(path) = rfd::FileDialog::new().pick_file() {
                    match journey::open_bundle(&path) {
                        Ok((session, journey)) => {
                            self.load_source(
                                session,
                                "已打开证据包".into(),
                                ViewedSource::Evidence(path),
                            );
                            self.journey = Some(journey);
                            self.link_cache = None;
                            self.journey_finder.reset();
                        }
                        Err(e) => self.status = format!("证据包打开失败：{e}"),
                    }
                }
            }
            if let Some(journey) = &self.journey {
                if ui
                    .add_enabled(
                        matches!(self.session.format(), "pcapng" | "live"),
                        egui::Button::new("保存证据包…"),
                    )
                    .on_hover_text("保存 PCAPNG 与应用事件；不会覆盖已有文件")
                    .clicked()
                {
                    if let Some(path) = rfd::FileDialog::new()
                        .set_file_name("journey.pab")
                        .save_file()
                    {
                        self.status = match journey::save_bundle_new(&self.session, journey, &path)
                        {
                            Ok(()) => format!("已保存证据包 {}", path.display()),
                            Err(e) => format!("证据包保存失败：{e}"),
                        };
                    }
                }
            }
            if ui.button("打开 Retis 报告…").clicked() {
                if let Some(path) = rfd::FileDialog::new().pick_file() {
                    match journey::load_retis_report(&path) {
                        Ok(report) => {
                            self.retis = Some(report);
                            self.inspector_tab = InspectorTab::Retis;
                            self.status = format!("已打开 Retis 报告 {}", path.display());
                        }
                        Err(e) => self.status = format!("报告打开失败：{e}"),
                    }
                }
            }
        });
        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(self.journey_rx.is_none(), egui::Button::new("运行本机演示"))
                .clicked()
            {
                let (tx, rx) = std::sync::mpsc::channel();
                std::thread::spawn(move || {
                    let _ = tx.send(journey::run());
                });
                self.journey_rx = Some(rx);
                self.status = "正在运行本机链路演示…".into();
            }
            if ui.button("打开应用事件…").clicked() {
                if let Some(path) = rfd::FileDialog::new().pick_file() {
                    match journey::Journey::open(&path) {
                        Ok(journey) => {
                            self.journey = Some(journey);
                            self.link_cache = None;
                            self.journey_finder.reset();
                            self.status = format!("已打开应用事件 {}", path.display());
                        }
                        Err(e) => self.status = format!("应用事件打开失败：{e}"),
                    }
                }
            }
            if let Some(journey) = &self.journey {
                if ui.button("保存应用事件…").clicked() {
                    if let Some(path) = rfd::FileDialog::new()
                        .set_file_name("journey.paj")
                        .save_file()
                    {
                        self.status = match journey.save_new(&path) {
                            Ok(()) => format!("已保存应用事件 {}", path.display()),
                            Err(e) => format!("应用事件保存失败：{e}"),
                        };
                    }
                }
            }
        });
        ui.add_space(8.0);
        theme::section_title(ui, "采集诊断");
        if ui
            .button("复制采集诊断")
            .on_hover_text("复制采集来源、时钟与报文统计")
            .clicked()
        {
            ui.ctx().copy_text(self.session.provenance());
            self.status = "已复制采集诊断".into();
        }
        if let Some(report) = &self.retis {
            ui.label(format!("报告标识 {}", report.nonce));
        }
        if let Some(meta) = self.session.capture_source() {
            ui.label(format!("采集后端 {}", meta.backend));
            if let Some(clock) = &meta.clock {
                ui.label(format!("采集时钟 {clock}"));
            }
        }
        if let Some(path) = self.session.indexed_cache_path() {
            ui.label(format!(
                "已写入索引的报文：{} 条",
                self.session.indexed_durable_frames()
            ));
            if ui
                .button("复制索引缓存路径")
                .on_hover_text("恢复已写入的报文时使用")
                .clicked()
            {
                ui.ctx().copy_text(path.to_string_lossy().into_owned());
                self.status = "已复制索引缓存路径".into();
            }
        }
    }

    fn observed_report(&self) -> Option<&journey::RetisReport> {
        self.retis.as_ref().filter(|r| {
            !r.cases.is_empty()
                || r.capture_reported_lost.is_some()
                || r.kernel_reported_lost.is_some()
        })
    }

    fn evidence_section(&mut self, ui: &mut egui::Ui) {
        let events = self.journey.as_ref().map_or(0, |j| j.events.len());
        let report = self.observed_report();
        let title = match (events, report) {
            (0, None) => return,
            (n, None) => format!("应用事件 · {n} 条"),
            (0, Some(r)) if r.cases.is_empty() => "内核报告 · 丢包统计".to_owned(),
            (0, Some(r)) => format!("内核报告 · {} 项", r.cases.len()),
            (n, Some(_)) => format!("应用事件 {n} 条 · 内核报告"),
        };
        egui::CollapsingHeader::new(title)
            .id_salt(("local-evidence", self.session_generation))
            .show(ui, |ui| {
                self.journey_lane(ui);
                if self.observed_report().is_some() {
                    self.retis_lane(ui);
                    if ui.link("查看内核报告").clicked() {
                        self.inspector_tab = InspectorTab::Retis;
                        self.drawer_open = true;
                        self.drawer_dismissal.frame_activated = true;
                    }
                }
                if let Some(journey) = &self.journey {
                    ui.label(
                        egui::RichText::new(
                            "应用事件来自本机进程；报文链接要求标记和端口唯一匹配。",
                        )
                        .small()
                        .weak(),
                    );
                    for event in &journey.events {
                        let time = i128::try_from(event.unix_ns)
                            .ok()
                            .and_then(|t| capture_clock::format_local(Some(t), 6, true))
                            .unwrap_or_else(|| "时间未知".into());
                        ui.label(format!("{} · PID {} · {time}", event.source, event.pid));
                    }
                    if ui
                        .button("匹配抓包证据")
                        .on_hover_text("按端口与唯一标记搜索原始报文；大型会话可能需要一些时间")
                        .clicked()
                    {
                        self.journey_finder.reset();
                        self.link_cache = Some((
                            self.session.packets.len(),
                            self.journey_finder.update(journey, &self.session),
                        ));
                    }
                    if let Some((count, links)) = &self.link_cache {
                        if *count != self.session.packets.len() {
                            ui.label("捕获数据已增加；请重新匹配。");
                        }
                        for (hop, link) in links.iter().enumerate() {
                            ui.horizontal(|ui| {
                                ui.label(if hop == 0 {
                                    "Worker → service A"
                                } else {
                                    "Service A → service B"
                                });
                                match link {
                                    journey::PacketLink::Unique(index) => {
                                        if ui
                                            .add_enabled(
                                                *count == self.session.packets.len(),
                                                egui::Link::new(format!("报文 {}", index + 1)),
                                            )
                                            .clicked()
                                        {
                                            self.selected = Some(*index);
                                            self.packet_from_analysis = false;
                                            self.selected_field = None;
                                            self.inspector_tab = InspectorTab::Packet;
                                            self.drawer_open = true;
                                            self.drawer_dismissal.frame_activated = true;
                                        }
                                    }
                                    journey::PacketLink::Missing => {
                                        ui.label("未找到匹配报文");
                                    }
                                    journey::PacketLink::Unavailable(reason) => {
                                        ui.label(format!("无法匹配：{reason}"));
                                    }
                                    journey::PacketLink::Ambiguous(n) => {
                                        ui.label(format!("{n} 条候选，无法唯一匹配"));
                                    }
                                }
                            });
                        }
                    }
                }
            });
    }

    fn journey_lane(&mut self, ui: &mut egui::Ui) {
        let Some(journey) = &self.journey else { return };
        if journey.events.is_empty() {
            return;
        }
        ui.label(
            egui::RichText::new("应用事件 · 独立系统时钟（未与抓包时间轴对齐）")
                .small()
                .weak(),
        );
        let (rect, response) =
            ui.allocate_exact_size(Vec2::new(ui.available_width(), 48.0), Sense::click());
        let painter = ui.painter_at(rect);
        painter.rect_filled(rect, 4.0, TIMELINE_BG);
        let left = rect.left() + 96.0_f32.min(rect.width() * 0.2);
        let width = (rect.right() - left - 8.0).max(1.0);
        let min = journey.events.iter().map(|e| e.unix_ns).min().unwrap();
        let max = journey.events.iter().map(|e| e.unix_ns).max().unwrap();
        let span = (max - min).max(1);
        painter.line_segment(
            [
                Pos2::new(left, rect.center().y),
                Pos2::new(left + width, rect.center().y),
            ],
            Stroke::new(1.0_f32, Color32::LIGHT_GRAY),
        );
        for (i, event) in journey.events.iter().enumerate() {
            let x = left + (event.unix_ns.saturating_sub(min) as f64 / span as f64) as f32 * width;
            let y = rect.center().y + if i % 2 == 0 { -5.0 } else { 5.0 };
            let hit = Rect::from_center_size(Pos2::new(x, y), Vec2::splat(14.0));
            let r = ui.interact(hit, ui.id().with(("journey-event", i)), Sense::click());
            painter.circle_filled(
                Pos2::new(x, y),
                if self.selected_journey_event == Some(i) {
                    5.0
                } else {
                    3.5
                },
                if i < 3 { TEAL } else { OCHRE },
            );
            if r.clicked() {
                self.selected_journey_event = Some(i);
                self.inspector_tab = InspectorTab::Journey;
                self.drawer_open = true;
                self.drawer_dismissal.frame_activated = true;
            }
            r.on_hover_text(format!(
                "{} · PID {} · {} ns",
                event.source, event.pid, event.unix_ns
            ));
        }
        response.on_hover_text(format!(
            "从首个事件起经过 {:.3} ms；与抓包无时间关联",
            span as f64 / 1_000_000.0
        ));
    }
    fn retis_lane(&mut self, ui: &mut egui::Ui) {
        let Some(report) = &self.retis else { return };
        let timestamps: Vec<u64> = report
            .cases
            .iter()
            .flat_map(|case| case.events.iter().filter_map(|e| e.kernel_timestamp_ns))
            .collect();
        ui.label(
            egui::RichText::new(format!(
                "Retis 报告 · {}（来源自报） · 独立内核时钟",
                report.mode
            ))
            .small()
            .weak(),
        );
        if timestamps.is_empty() {
            ui.label("报告没有可用的内核时间。");
            return;
        }
        let min = *timestamps.iter().min().unwrap();
        let max = *timestamps.iter().max().unwrap();
        let duration = max.saturating_sub(min).max(1);
        let (rect, response) =
            ui.allocate_exact_size(Vec2::new(ui.available_width(), 30.0), Sense::click());
        let painter = ui.painter_at(rect);
        painter.rect_filled(rect, 4.0, TIMELINE_BG);
        let left = rect.left() + 96.0_f32.min(rect.width() * 0.2);
        let width = (rect.right() - left - 8.0).max(1.0);
        painter.line_segment(
            [
                Pos2::new(left, rect.center().y),
                Pos2::new(left + width, rect.center().y),
            ],
            Stroke::new(1.0_f32, Color32::LIGHT_GRAY),
        );
        for timestamp in timestamps {
            let x = left + (timestamp.saturating_sub(min) as f64 / duration as f64) as f32 * width;
            painter.circle_filled(Pos2::new(x, rect.center().y), 2.5, GRAPHITE);
        }
        if response.clicked() {
            self.inspector_tab = InspectorTab::Retis;
            self.drawer_open = true;
            self.drawer_dismissal.frame_activated = true;
        }
        response.on_hover_text("报告内的内核时间；没有与抓包或应用事件对齐");
    }
}

// Quantize all adjacent edges from the same continuous coordinate system.
fn pixel_edge(value: f32, pixels_per_point: f32) -> f32 {
    (value * pixels_per_point).round() / pixels_per_point
}
fn pixel_floor(value: f32, pixels_per_point: f32) -> f32 {
    (value * pixels_per_point).floor() / pixels_per_point
}
fn density_bins(width: f32, pixels_per_point: f32) -> usize {
    ((width.max(0.0) * pixels_per_point / 6.0).floor() as usize).clamp(1, 440)
}

fn with_alpha(color: Color32, alpha: u8) -> Color32 {
    Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), alpha)
}
fn add_chart_band(
    mesh: &mut egui::epaint::Mesh,
    rect: Rect,
    color: Color32,
    pixels_per_point: f32,
) {
    if rect.width() <= 0.0 || rect.height() <= 0.0 {
        return;
    }
    let contour_bottom = (rect.top() + 1.0 / pixels_per_point).min(rect.bottom());
    mesh.add_colored_rect(
        Rect::from_min_max(rect.min, Pos2::new(rect.right(), contour_bottom)),
        with_alpha(color, 180),
    );
    if contour_bottom < rect.bottom() {
        mesh.add_colored_rect(
            Rect::from_min_max(Pos2::new(rect.left(), contour_bottom), rect.max),
            with_alpha(color, 70),
        );
    }
}
fn timeline_label(seconds: f64) -> String {
    if seconds.abs() < 60.0 {
        format!("{seconds:.1} s")
    } else {
        let minutes = (seconds / 60.0).floor() as i64;
        let remainder = seconds - minutes as f64 * 60.0;
        format!("{minutes}:{remainder:04.1}")
    }
}

fn format_duration(seconds: f64) -> String {
    if seconds < 1.0 {
        format!("{:.0} 毫秒", seconds * 1000.0)
    } else if seconds < 60.0 {
        format!("{seconds:.1} 秒")
    } else {
        format!("{:.1} 分", seconds / 60.0)
    }
}

fn smooth_points(points: &[Pos2]) -> Vec<Pos2> {
    if points.len() < 3 {
        return points.to_vec();
    }
    let mut out = Vec::with_capacity(points.len() * 4);
    for i in 0..points.len() - 1 {
        let p0 = points[i.saturating_sub(1)];
        let p1 = points[i];
        let p2 = points[i + 1];
        let p3 = points[(i + 2).min(points.len() - 1)];
        for step in 0..4 {
            let t = step as f32 / 4.0;
            let t2 = t * t;
            let t3 = t2 * t;
            let y = 0.5
                * ((2.0 * p1.y)
                    + (-p0.y + p2.y) * t
                    + (2.0 * p0.y - 5.0 * p1.y + 4.0 * p2.y - p3.y) * t2
                    + (-p0.y + 3.0 * p1.y - 3.0 * p2.y + p3.y) * t3);
            out.push(Pos2::new(p1.x + (p2.x - p1.x) * t, y));
        }
    }
    if let Some(last) = points.last() {
        out.push(*last);
    }
    out
}

fn byte_in_field(index: usize, field: Option<(usize, usize)>) -> bool {
    field.is_some_and(|(start, len)| index >= start && index < start.saturating_add(len))
}
fn printable_ascii(byte: u8) -> char {
    if (0x20..=0x7e).contains(&byte) {
        byte as char
    } else {
        '.'
    }
}
/// Draw the matching rate on the same clock and logarithmic scale as the
/// existing density chart. A pending indexed query is never shown as zero.
#[cfg(test)]
fn paint_filter_overlay(
    ui: &egui::Ui,
    session: &Session,
    query: &FrameQuery,
    row: Rect,
    range: (f64, f64),
    selection: Option<(f64, f64)>,
    ruler: f32,
    replay: Option<IndexedReplay>,
) {
    if query.filter.is_empty() {
        return;
    }
    let left = row.left() + timeline_ui::track_gutter(row.width());
    let chart = Rect::from_min_max(Pos2::new(left, row.top() + ruler), row.max);
    if chart.width() <= 1.0 || chart.height() <= 1.0 {
        return;
    }
    let start = selection.map_or(range.0, |(a, b)| range.0.max(a.min(b)));
    let end = selection.map_or(range.1.next_up(), |(a, b)| range.1.next_up().min(a.max(b)));
    if end <= start || session.should_prepare_frame_query(query, start, end) {
        return;
    }
    let grid = plot_ui::stable_grid(
        range,
        density_bins(chart.width(), ui.ctx().pixels_per_point()),
    );
    let counts = session.with_frame_range(query, start, end, |items| {
        let items = if let Some(replay) = replay {
            items.through(replay.playhead, replay.cursor)
        } else {
            items
        };
        (0..grid.bins)
            .map(|i| items.lower_bound(grid.edge(i + 1)) - items.lower_bound(grid.edge(i)))
            .collect::<Vec<_>>()
    });
    let span = (range.1 - range.0).max(1e-9);
    let points: Vec<_> = counts
        .iter()
        .enumerate()
        .map(|(i, &count)| {
            let time = (grid.edge(i) + grid.edge(i + 1)) * 0.5;
            let x = chart.left() + ((time - range.0) / span) as f32 * chart.width();
            let y = chart.bottom() - plot_ui::rate_height(count as f64 / grid.step, chart.height());
            Pos2::new(x, y)
        })
        .collect();
    let painter = ui.painter().with_clip_rect(ui.clip_rect().intersect(chart));
    if points.len() > 1 {
        painter.add(egui::Shape::line(
            points,
            Stroke::new(1.5_f32, Color32::from_rgb(177, 48, 109)),
        ));
    }
    painter.text(
        chart.right_top() + egui::vec2(-4.0, 2.0),
        egui::Align2::RIGHT_TOP,
        "筛选匹配",
        egui::FontId::proportional(10.0),
        Color32::from_rgb(150, 36, 90),
    );
}
fn packet_app_key(session: &Session, index: usize) -> Option<source::AppKey> {
    session
        .attribution(index)
        .and_then(|a| a.process)
        .map(|p| source::AppKey {
            effective: false,
            name: p.name,
            pid: p.pid,
        })
}
#[allow(clippy::too_many_arguments)]
fn draw_track_row(
    ui: &mut egui::Ui,
    session: &Session,
    lanes: &mut Vec<IndexedLane>,
    scope: PageScope,
    label: String,
    track_scope: TrackScope,
    preparing: bool,
    range: (f64, f64),
    data_range: (f64, f64),
    grid: plot_ui::StableGrid,
    selection: Option<(f64, f64)>,
    selected_scope: &TrackScope,
    chart_style: ChartStyle,
    overlays: LaneOverlays,
    nearest_range: (f64, f64),
    visible: &mut Vec<PageScope>,
    track_action: &mut Option<TrackAction>,
) {
    let row_id = egui::Id::new((session.active_section, &track_scope));
    visible.push(scope.clone());
    let lane = indexed_lane(lanes, session, scope.clone(), data_range, grid.bins);
    ui.push_id(row_id, |ui| {
        let active = *selected_scope == track_scope;
        let action = draw_indexed_traffic_row(
            ui,
            &label,
            &lane.view,
            range,
            selection,
            active,
            track_scope,
            grid,
            chart_style,
            LaneOverlays {
                preparing,
                ..overlays
            },
            &mut lane.geometry,
            |target, tolerance| {
                if matches!(scope, PageScope::Custom(id) if !session.custom_track_ready(id)) {
                    None
                } else {
                    nearest_indexed_frame(session, &scope, nearest_range, target, tolerance)
                }
            },
        );
        if action.is_some() {
            *track_action = action;
        }
    });
}

/// A recorded process has one PID identity per frame, so summing these
/// existing per-process indexes yields the exact name-scoped time series.
fn recorded_name_view(
    session: &Session,
    members: &[Option<source::AppKey>],
    data_range: (f64, f64),
    bins: usize,
) -> Option<source::session_worker::TrackView> {
    let mut views: Vec<_> = members
        .iter()
        .map(|key| {
            session.track_view(
                session.active_section,
                &PageScope::Application(key.clone()),
                data_range.0,
                data_range.1,
                bins,
                1024,
            )
        })
        .collect();
    if views.is_empty() {
        return None;
    }
    let mut combined = views.remove(0);
    let mut totals = std::collections::BTreeMap::<String, usize>::new();
    let mut per_protocol = std::collections::BTreeMap::<String, Vec<usize>>::new();
    let mut total = 0usize;
    let mut last: Option<f64> = None;
    let mut points = Some(Vec::new());
    for view in std::iter::once(&combined).chain(views.iter()) {
        total = total.saturating_add(view.total);
        last = match (last, view.last_time) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        };
        for (protocol, count) in view.protocol_totals.iter() {
            *totals.entry(protocol.clone()).or_default() += count;
        }
        for (protocol, counts) in view.protocol_bins.iter() {
            let result = per_protocol
                .entry(protocol.clone())
                .or_insert_with(|| vec![0; bins]);
            for (out, count) in result.iter_mut().zip(counts) {
                *out += count;
            }
        }
        match (&mut points, &view.points) {
            (Some(all), Some(add)) if all.len().saturating_add(add.len()) <= 1024 => {
                all.extend(add.iter().cloned())
            }
            _ => points = None,
        }
    }
    if let Some(points) = &mut points {
        points.sort_by(|a, b| a.time.total_cmp(&b.time).then(a.id.cmp(&b.id)));
    }
    combined.revision = session.data_revision();
    combined.total = total;
    combined.protocol_totals = totals.into_iter().collect::<Vec<_>>().into();
    combined.protocol_bins = per_protocol.into_iter().collect::<Vec<_>>().into();
    combined.points = points.map(Into::into);
    combined.last_time = last;
    Some(combined)
}

#[allow(clippy::too_many_arguments)]
fn draw_recorded_name_row(
    ui: &mut egui::Ui,
    session: &Session,
    lanes: &mut Vec<IndexedLane>,
    id: u64,
    name: &str,
    members: &[Option<source::AppKey>],
    range: (f64, f64),
    data_range: (f64, f64),
    grid: plot_ui::StableGrid,
    selection: Option<(f64, f64)>,
    selected_scope: &TrackScope,
    chart_style: ChartStyle,
    overlays: LaneOverlays,
    nearest_range: (f64, f64),
    visible: &mut Vec<PageScope>,
    track_action: &mut Option<TrackAction>,
) {
    let Some(view) = recorded_name_view(session, members, data_range, grid.bins) else {
        return;
    };
    let scope = PageScope::Custom(id);
    let track = TrackScope::RecordedName(id, name.to_owned());
    let active = *selected_scope == track;
    visible.push(scope.clone());
    let pos = lanes
        .iter()
        .position(|lane| lane.scope == scope)
        .unwrap_or_else(|| {
            lanes.push(IndexedLane {
                section: session.active_section,
                scope: scope.clone(),
                view: session.track_view(
                    session.active_section,
                    &scope,
                    data_range.0,
                    data_range.1,
                    grid.bins,
                    1024,
                ),
                geometry: Default::default(),
            });
            lanes.len() - 1
        });
    let lane = &mut lanes[pos];
    if lane.section != session.active_section {
        lane.section = session.active_section;
        lane.geometry = Default::default();
    }
    lane.view = view;
    ui.push_id(("recorded-name", id), |ui| {
        let action = draw_indexed_traffic_row(
            ui,
            name,
            &lane.view,
            range,
            selection,
            active,
            track,
            grid,
            chart_style,
            overlays,
            &mut lane.geometry,
            |target, tolerance| {
                if session.custom_track_ready(id) {
                    nearest_indexed_frame(session, &scope, nearest_range, target, tolerance)
                } else {
                    None
                }
            },
        );
        if action.is_some() {
            *track_action = action;
        }
    });
}

fn indexed_lane<'a>(
    lanes: &'a mut Vec<IndexedLane>,
    session: &Session,
    scope: source::session_worker::PageScope,
    range: (f64, f64),
    bins: usize,
) -> &'a mut IndexedLane {
    let position = lanes.iter().position(|lane| lane.scope == scope);
    let position = match position {
        Some(position) => position,
        None => {
            lanes.push(IndexedLane {
                view: session.track_view(
                    session.active_section,
                    &scope,
                    range.0,
                    range.1,
                    bins,
                    1024,
                ),
                scope,
                section: session.active_section,
                geometry: IndexedTrackGeometry::default(),
            });
            lanes.len() - 1
        }
    };
    let lane = &mut lanes[position];
    if lane.section != session.active_section {
        lane.geometry = IndexedTrackGeometry::default();
        lane.view = session.track_view(
            session.active_section,
            &lane.scope,
            range.0,
            range.1,
            bins,
            1024,
        );
        lane.section = session.active_section;
    } else {
        lane.view.refresh(session, range, bins);
    }
    lane
}

fn nearest_indexed_frame(
    session: &Session,
    scope: &source::session_worker::PageScope,
    range: (f64, f64),
    target: f64,
    tolerance: f64,
) -> Option<usize> {
    let query = FrameQuery {
        section: session.active_section,
        scope: scope.clone(),
        protocol: ProtocolQuery::All,
        text: String::new(),
        filter: PacketFilterSet::default(),
    };
    session.with_frame_range(&query, range.0, range.1, |slice| {
        slice.nearest(target, tolerance)
    })
}
fn packet_app_name(session: &Session, index: usize) -> String {
    packet_app_key(session, index)
        .as_ref()
        .map_or_else(|| "进程未知".into(), app_key_name)
}

fn app_key_name(key: &source::AppKey) -> String {
    format!(
        "{}{}",
        key.name.as_deref().unwrap_or("未命名进程"),
        key.pid.map_or(String::new(), |pid| format!(" · {pid}"))
    )
}

fn nearest_track_frame(
    entries: &[(usize, f64, String)],
    target: f64,
    tolerance: f64,
) -> Option<usize> {
    if !target.is_finite() || !tolerance.is_finite() || tolerance < 0.0 {
        return None;
    }
    let i = entries.partition_point(|entry| entry.1 < target);
    let after = entries.get(i);
    let before = i.checked_sub(1).and_then(|j| entries.get(j)).map(|entry| {
        let first = entries.partition_point(|candidate| candidate.1 < entry.1);
        &entries[first]
    });
    let nearest = match (before, after) {
        (Some(a), Some(b)) if target - a.1 <= b.1 - target => Some(a),
        (Some(_), Some(b)) => Some(b),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };
    nearest
        .filter(|entry| (entry.1 - target).abs() <= tolerance)
        .map(|entry| entry.0)
}

fn protocol_bucket(name: &str) -> usize {
    match name {
        "TCP" => 0,
        "UDP" => 1,
        "ARP" => 2,
        "ICMP" | "ICMPv6" => 3,
        "DNS" => 4,
        "HTTP" | "HTTPS" | "TLS" => 5,
        _ => 6,
    }
}
fn bucket_color(bucket: usize) -> Color32 {
    [
        BLUE,
        PURPLE,
        OCHRE,
        Color32::from_rgb(46, 125, 50),
        TEAL,
        OCHRE,
        GRAPHITE,
    ][bucket.min(6)]
}
fn protocol_color(name: &str) -> Color32 {
    match name {
        "TCP" => BLUE,
        "UDP" => PURPLE,
        "DNS" => TEAL,
        "HTTP" | "HTTPS" | "TLS" => OCHRE,
        "ARP" => OCHRE,
        "ICMP" | "ICMPv6" => Color32::from_rgb(46, 125, 50),
        _ => GRAPHITE,
    }
}

#[cfg(test)]
fn matching_indices(
    session: &Session,
    query: &str,
    selection: Option<(f64, f64)>,
    replay: Option<f64>,
) -> Vec<usize> {
    matching_indices_from(session, query, selection, replay, 0)
}
#[cfg(test)]
fn matching_indices_from(
    session: &Session,
    query: &str,
    selection: Option<(f64, f64)>,
    replay: Option<f64>,
    start: usize,
) -> Vec<usize> {
    let q = query.trim().to_lowercase();
    session
        .packets
        .iter()
        .enumerate()
        .skip(start)
        .filter_map(|(i, p)| {
            let in_range = selection.map_or(true, |(a, b)| p.time >= a.min(b) && p.time < a.max(b));
            let text = q.is_empty()
                || format!("{} {} {} {}", p.protocol, p.source, p.destination, p.info)
                    .to_lowercase()
                    .contains(&q);
            (p.section == session.active_section
                && in_range
                && text
                && replay.map_or(true, |end| p.time.is_finite() && p.time <= end))
            .then_some(i)
        })
        .collect()
}

impl eframe::App for Analyzer {
    fn update(&mut self, ctx: &egui::Context, frame: &mut eframe::Frame) {
        self.drawer_dismissal.frame_activated = false;
        let drawer_was_open = self.drawer_open;
        let dismissal_blocked = self.drawer_dismissal_blocked(ctx);
        let capture_phase = self.capture.phase();
        self.poll_open(ctx);
        #[cfg(target_os = "macos")]
        if let Some(receiver) = self.storage_release_review_rx.take() {
            match receiver.try_recv() {
                Ok(Ok(reviewed)) => {
                    self.storage_reviewed_release = Some(reviewed);
                    self.storage_release_notice = None;
                }
                Ok(Err(error)) => {
                    self.storage_reviewed_release = None;
                    self.storage_release_notice = Some(format!(
                        "未能复核这条录制，未释放空间：{error}。已重新盘点。"
                    ));
                    self.refresh_storage_inventory(ctx);
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {
                    self.storage_release_review_rx = Some(receiver);
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    self.storage_release_notice =
                        Some("复核任务意外结束，未执行释放。已重新盘点。".into());
                    self.refresh_storage_inventory(ctx);
                }
            }
        }
        #[cfg(target_os = "macos")]
        if let Some(receiver) = self.storage_release_exec_rx.take() {
            match receiver.try_recv() {
                Ok(Ok(crate::recording_library::release::ReleaseOutcome::Released { .. })) => {
                    self.storage_release_notice =
                        Some("已释放所选的一条录制。记录列表正在更新。".into());
                    self.refresh_storage_inventory(ctx);
                }
                Ok(Ok(crate::recording_library::release::ReleaseOutcome::Incomplete {
                    quarantine,
                    record_moved,
                    quarantine_present,
                    record_present,
                    removed,
                    error,
                })) => {
                    self.storage_release_notice = Some(format!(
                        "释放未完整完成：{error}。已移入隔离目录：{record_moved}；隔离目录仍在：{quarantine_present}；记录仍在：{record_present}；已移除 {} 项。检查并保留恢复位置：{}。记录列表将重新盘点。",
                        removed.len(), quarantine.display()
                    ));
                    self.refresh_storage_inventory(ctx);
                }
                Ok(Err(error)) => {
                    self.storage_release_notice = Some(format!(
                        "释放未执行：{error}。记录仍可能存在或已改变；请检查列表与保存位置。已重新盘点。"
                    ));
                    self.refresh_storage_inventory(ctx);
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {
                    self.storage_release_exec_rx = Some(receiver);
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    self.storage_release_notice =
                        Some("释放任务意外结束；请检查保存位置。已重新盘点。".into());
                    self.refresh_storage_inventory(ctx);
                }
            }
        }
        #[cfg(target_os = "macos")]
        if let Some(receiver) = self.storage_keep_rx.take() {
            match receiver.try_recv() {
                Ok(Ok(())) => {
                    let notice = match self.storage_keep_target.as_ref() {
                        Some((_, _, true)) => "已保留这条录制。记录列表正在更新。",
                        Some((_, _, false)) => "已取消保留。记录列表正在更新。",
                        None => "保留状态已更新。记录列表正在更新。",
                    };
                    self.storage_release_notice = Some(notice.into());
                    self.storage_keep_target = None;
                    self.refresh_storage_inventory(ctx);
                }
                Ok(Err(error)) => {
                    self.storage_release_notice = Some(format!(
                        "保留状态未能更新：{error}。记录可能已变化；已重新盘点。"
                    ));
                    self.storage_keep_target = None;
                    self.refresh_storage_inventory(ctx);
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {
                    self.storage_keep_rx = Some(receiver);
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    self.storage_release_notice =
                        Some("保留状态任务意外结束；已重新盘点记录。".into());
                    self.storage_keep_target = None;
                    self.refresh_storage_inventory(ctx);
                }
            }
        }
        #[cfg(target_os = "macos")]
        if let Some(receiver) = self.storage_inspection.as_ref() {
            match receiver.try_recv() {
                Ok(Ok((status, preview))) => {
                    self.storage_status = Some(status);
                    self.storage_preview = preview;
                    self.storage_inspection = None;
                }
                Ok(Err(error)) => {
                    self.storage_status =
                        Some(crate::recording_storage_view::RecordingStorageStatus {
                            note: Some(format!("本机存储盘点失败：{error}")),
                            ..Default::default()
                        });
                    self.storage_preview = None;
                    self.storage_inspection = None;
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    self.storage_status =
                        Some(crate::recording_storage_view::RecordingStorageStatus {
                            note: Some("本机存储盘点任务意外结束。".into()),
                            ..Default::default()
                        });
                    self.storage_inspection = None;
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {}
            }
        }
        if let Some(probe) = &self.probe {
            let screenshot = ctx.input(|input| {
                input.events.iter().find_map(|event| {
                    if let egui::Event::Screenshot { image, .. } = event {
                        Some(image.clone())
                    } else {
                        None
                    }
                })
            });
            if let Some(image) = screenshot {
                let mut ppm =
                    format!("P6\n{} {}\n255\n", image.size[0], image.size[1]).into_bytes();
                for pixel in &image.pixels {
                    ppm.extend_from_slice(&pixel.to_array()[..3]);
                }
                let result = std::fs::write(&probe.path, ppm);
                eprintln!("probe screenshot={result:?} pixels={}x{} pixels_per_point={:.3} packets={} filtered={} selected={:?} field={:?} playhead={:.3}",image.size[0],image.size[1],ctx.pixels_per_point(),self.session.packets.len(), self.filtered_len(), self.selected, self.selected_field, self.playhead);
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                return;
            }
        }
        // Opt-in renderer probe: inspect a real selected frame in isolation.
        if self.probe.as_ref().is_some_and(|probe| probe.detail) {
            self.refresh_detail_snapshot();
            egui::CentralPanel::default()
                .frame(inspector_ui::panel_frame())
                .show(ctx, |ui| self.inspector(ui));
            if let Some(probe) = self.probe.as_mut() {
                if !probe.requested && probe.started.elapsed().as_secs_f64() >= 0.5 {
                    probe.requested = true;
                    ctx.send_viewport_cmd(egui::ViewportCommand::Screenshot(Default::default()));
                }
            }
            request_paced_repaint(ctx, 16);
            return;
        }
        if self.initial_placement_pending {
            let geometry = ctx.input(|i| (i.viewport().outer_rect, i.viewport().monitor_size));
            if let (Some(rect), Some(screen)) = geometry {
                self.initial_placement_pending = false;
                if rect.left() >= 0.0 && rect.right() <= screen.x && rect.top() >= 0.0 {
                    let shift = (rect.right() + 368.0 - screen.x)
                        .max(0.0)
                        .min(rect.left().max(0.0));
                    if shift > 0.0 {
                        ctx.send_viewport_cmd(egui::ViewportCommand::OuterPosition(Pos2::new(
                            rect.left() - shift,
                            rect.top(),
                        )));
                    }
                }
            }
        }
        if let Some(mut probe) = self.native_probe.take() {
            let elapsed = probe.started.elapsed().as_secs_f32();
            let cycle = if probe.long {
                (elapsed / 7.0) as u64
            } else {
                0
            };
            if cycle != probe.cycle {
                probe.cycle = cycle;
                probe.step = 1;
            }
            let cycle_elapsed = if probe.long { elapsed % 7.0 } else { elapsed };
            let outer = ctx.input(|input| input.viewport().outer_rect);
            if probe.step == 0 && cycle_elapsed >= 0.35 {
                probe.initial_outer = outer;
                probe.initial_view = Some(self.view);
                probe.initial_selection = self.selection;
                probe.step = 1;
                eprintln!(
                    "NATIVE_PROBE baseline outer={outer:?} root={:?} selected={:?} rows={} view={:?} selection={:?}",
                    ctx.viewport_id(),
                    self.selected,
                    self.filtered_len(), self.view, self.selection
                );
            }
            if probe.step == 1 && cycle_elapsed >= 1.0 {
                self.selected = Some(probe.first_index);
                self.selected_field = None;
                self.inspector_tab = InspectorTab::Packet;
                self.drawer_open = true;
                probe.step = 2;
                eprintln!(
                    "NATIVE_PROBE open outer={outer:?} frame={} viewport={:?} view={:?} selection={:?}",
                    probe.first_index+1, egui::ViewportId::from_hash_of("packet-details"), self.view, self.selection
                );
            }
            if probe.step == 2 && cycle_elapsed >= 3.0 {
                let next =
                    (probe.first_index + 1).min(self.session.packets.len().saturating_sub(1));
                self.selected = Some(next);
                self.selected_field = None;
                self.drawer_open = true;
                probe.step = 3;
                eprintln!(
                    "NATIVE_PROBE switch outer={outer:?} frame={} viewport={:?} view={:?} selection={:?}",
                    next + 1, egui::ViewportId::from_hash_of("packet-details"), self.view, self.selection
                );
            }
            if probe.step == 3 && cycle_elapsed >= 5.0 {
                self.drawer_open = false;
                probe.step = 4;
                eprintln!(
                    "NATIVE_PROBE close outer={outer:?} selected={:?}",
                    self.selected
                );
            }
            if probe.busy
                && self.session.format() == "live"
                && (probe.long || probe.appended < 16000)
                && probe.last_batch.elapsed().as_millis() >= 120
            {
                if let Ok(frame) = self.session.raw(0) {
                    let n = 250u64;
                    let base = self.session.packets.len() as u64;
                    let batch = (0..n)
                        .map(|i| protocol_analyzer_core::Observation {
                            timestamp_ticks: Some((base + i) * 1000),
                            ticks_per_second: Some(1_000_000),
                            timestamp_offset_seconds: Some(0),
                            interface_id: 0,
                            section: 0,
                            linktype: 1,
                            original_len: frame.len() as u32,
                            data: frame.clone(),
                        })
                        .collect();
                    let batch_started = Instant::now();
                    if self.session.append_live(batch).is_ok() {
                        probe.appended += n as usize;
                        self.publish_live_frame();
                        self.rebuild_filter();
                        if probe.long && probe.appended % 2500 == 0 {
                            eprintln!(
                                "NATIVE_PROBE append total={} batch_ms={} rows={} phase={:?}",
                                probe.appended,
                                batch_started.elapsed().as_millis(),
                                self.filtered_len(),
                                self.drawer_motion.phase
                            );
                        }
                    }
                }
                probe.last_batch = Instant::now();
            }
            if probe.step == 4 && cycle_elapsed >= 6.0 {
                probe.step = 5;
                eprintln!("NATIVE_PROBE final outer={outer:?} initial={:?} same={} selected={:?} appended={} rows={} selection={:?} selection_same={} view={:?} view_same={} latest_at_right={}",probe.initial_outer,outer==probe.initial_outer,self.selected,probe.appended,self.filtered_len(),self.selection,self.selection==probe.initial_selection,self.view,Some(self.view)==probe.initial_view,(self.view.1-self.session.duration()).abs()<1e-7);
            }
            if elapsed >= if probe.long { 65.0 } else { 7.0 } {
                self.drawer_presenter.shutdown();
                self.drawer_alive = false;
                self.drawer_open = false;
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                return;
            } else {
                request_paced_repaint(ctx, 16);
            }
            self.native_probe = Some(probe);
        }
        self.update_capture(ctx);
        #[cfg(target_os = "macos")]
        self.poll_managed_seal(ctx);
        if self.capture_index_requested && self.capture_session_started {
            self.session.service_indexed_checkpoint(Instant::now());
        }
        if self.session.indexed_checkpoint_status() == source::IndexedCheckpointStatus::Pending {
            request_paced_repaint(ctx, 33);
        }
        self.poll_selection_export();
        self.poll_indexed_save();
        let capture_active = self.capture_busy();
        let close_requested = ctx.input(|i| i.viewport().close_requested());
        if close_requested && self.managed_capture_busy() {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            self.status = "正在完成录制，请等待封存结束。".into();
        }
        if close_requested && self.selection_export_rx.is_some() {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            self.status = "正在导出选区，请等待完成。".into();
        }
        if close_requested && self.indexed_save_rx.is_some() {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            self.status = "正在保存索引会话，请等待完成。".into();
        }
        let close_ready = close_requested
            && self.selection_export_rx.is_none()
            && self.indexed_save_rx.is_none()
            && !capture_active;
        if close_ready && !self.unsaved {
            self.drawer_presenter.shutdown();
            self.drawer_open = false;
            self.drawer_alive = false;
        }
        if close_ready && self.unsaved {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            self.pending_selection_export = None;
            if self.pending.is_none() {
                self.pending = Some(Action::Close);
            }
        }
        if let Some(action) = self.pending {
            egui::Modal::new(egui::Id::new("unsaved-capture")).show(ctx, |ui| {
                ui.heading("抓包尚未保存");
                ui.label(match action {
                    Action::Start => "开始新采集前，是否保存当前抓包？",
                    Action::Close => "关闭前，是否保存当前抓包？",
                    _ => "替换当前数据前，是否保存抓包？",
                });
                ui.horizontal(|ui| {
                    if ui.button("另存抓包…").clicked() && self.save_dialog() {
                        self.pending = None;
                        self.execute_action(action, ctx);
                    }
                    if ui.button("不保存").clicked() {
                        self.pending = None;
                        self.execute_action(action, ctx);
                    }
                    if ui.button("取消").clicked() {
                        self.pending = None;
                        #[cfg(target_os = "macos")]
                        {
                            self.pending_managed_open = None;
                        }
                    }
                });
            });
        }
        if let Some(rx) = &self.journey_rx {
            if let Ok(result) = rx.try_recv() {
                self.journey_rx = None;
                match result {
                    Ok(journey) => {
                        self.journey = Some(journey);
                        self.link_cache = None;
                        self.status = "本机链路演示已完成，可展开应用事件。".into();
                    }
                    Err(e) => self.status = format!("本机链路演示失败：{e}"),
                }
            } else {
                request_paced_repaint(ctx, 100);
            }
        }
        let now = Instant::now();
        let dt = (now - self.last_frame).as_secs_f64();
        self.last_frame = now;
        self.drawer_motion
            .advance(self.drawer_open, dt.min(0.1) as f32);
        if self.drawer_motion.animating() {
            request_paced_repaint(ctx, 16);
        }
        self.advance_frame_query(ctx);
        if self.playing {
            self.replay_advance(dt);
            request_paced_repaint(ctx, 16);
        }
        if let Some(probe) = &mut self.probe {
            let remote_probe = std::env::var_os("PROTOCOL_ANALYZER_PROBE_REMOTE").is_some();
            let delay = if remote_probe { 8.0 } else { 0.5 };
            if !probe.detail && !probe.requested && probe.started.elapsed().as_secs_f64() >= delay {
                probe.requested = true;
                ctx.send_viewport_cmd(egui::ViewportCommand::Screenshot(Default::default()));
            }
            request_paced_repaint(ctx, 16);
        }
        self.workspace_header(ctx);
        self.remote.show(ctx);
        self.remote.drive_save_dialog(ctx, frame);
        let can_open_archive_capture =
            !self.capture_busy() && self.open_rx.is_none() && self.indexed_save_rx.is_none();
        let local_workspace = !self.remote.open;
        if let Some(index) = self
            .opened_index
            .as_mut()
            .filter(|index| local_workspace && !index.workbench)
        {
            match index.show(ctx, can_open_archive_capture) {
                ArchiveAction::Keep => {}
                ArchiveAction::Close => self.opened_index = None,
                ArchiveAction::OpenCapture => self.request_action(Action::OpenArchiveCapture, ctx),
                ArchiveAction::OpenWorkbench => {
                    self.request_action(Action::OpenIndexWorkbench, ctx)
                }
            }
        }
        if self
            .link_cache
            .as_ref()
            .is_some_and(|(count, _)| *count != self.session.packets.len())
        {
            if let Some(journey) = &self.journey {
                self.link_cache = Some((
                    self.session.packets.len(),
                    self.journey_finder.update(journey, &self.session),
                ));
            }
        }
        if self.show_settings {
            let mut follow_requested = false;
            #[cfg(target_os = "macos")]
            let mut storage_intent = None;
            #[cfg(target_os = "macos")]
            let capture_busy = self.capture_busy();
            let mut settings_open = self.show_settings;
            settings::show_window(ctx, &mut settings_open, |ui, topic| match topic {
                settings::Topic::Appearance => self.appearance_settings(ui),
                settings::Topic::Timeline => follow_requested = self.timeline_settings(ui),
                settings::Topic::Recording => {
                    if self.remote.open {
                        ui.label("切换到本机后可设置本机采集与录制存储。");
                    } else {
                        self.capture_settings(ui);
                        #[cfg(target_os = "macos")]
                        {
                            storage_intent = self.recording_settings(ui);
                        }
                    }
                }
                settings::Topic::Diagnostics => {
                    if self.remote.open { ui.label("切换到本机后可使用本机诊断工具。"); }
                    else { self.diagnostic_tools(ui); }
                }
            });
            self.show_settings = settings_open;
            #[cfg(target_os = "macos")]
            let storage_intent = crate::recording_storage_view::show_confirmations(
                ctx,
                &self.storage_draft,
                self.storage_reviewed_release.as_ref(),
                capture_busy,
                self.storage_release_review_rx.is_some()
                    || self.storage_release_exec_rx.is_some()
                    || self.storage_keep_rx.is_some(),
            )
            .or(storage_intent);
            #[cfg(target_os = "macos")]
            if let Some(intent) = storage_intent {
                use crate::recording_storage_view::RecordingStorageIntent;
                match intent {
                    RecordingStorageIntent::ChooseParent => {
                        if let Some(path) = rfd::FileDialog::new()
                            .set_title("选择本机录制保存文件夹")
                            .pick_folder()
                        {
                            self.storage_draft.selected_parent = Some(path);
                            self.storage_status = None;
                            self.storage_preview = None;
                            self.storage_release_notice = None;
                            self.storage_preferences_error = None;
                            self.storage_inspection = self
                                .storage_draft
                                .configuration()
                                .ok()
                                .flatten()
                                .map(|config| {
                                    crate::recording_storage_view::inspect_async(
                                        ctx.clone(),
                                        config,
                                        false,
                                    )
                                });
                        }
                    }
                    RecordingStorageIntent::ClearParent => {
                        self.storage_draft.selected_parent = None;
                        self.storage_status = None;
                        self.storage_preview = None;
                        self.storage_release_notice = None;
                    }
                    RecordingStorageIntent::Apply(config) => {
                        let enabling = config.as_ref().is_some_and(|next| {
                            next.automatic_retention
                                && !self
                                    .managed_config
                                    .as_ref()
                                    .is_some_and(|current| current.automatic_retention)
                        });
                        if enabling {
                            self.storage_auto_pending_config = config;
                            self.storage_draft.automatic_confirmation_pending = true;
                        } else {
                            self.persist_storage_config(config, ctx);
                        }
                    }
                    RecordingStorageIntent::ConfirmAutomaticRetention => {
                        self.storage_draft.automatic_confirmation_pending = false;
                        if let Some(config) = self.storage_auto_pending_config.take() {
                            self.persist_storage_config(Some(config), ctx);
                        }
                    }
                    RecordingStorageIntent::CancelAutomaticRetention => {
                        self.storage_auto_pending_config = None;
                        self.storage_draft.automatic_confirmation_pending = false;
                        self.storage_draft.automatic_retention = self
                            .managed_config
                            .as_ref()
                            .is_some_and(|config| config.automatic_retention);
                        self.storage_release_notice = Some("已取消；自动清理保持原设置。".into());
                    }
                    RecordingStorageIntent::Open { id, directory } => {
                        self.request_managed_open(id, directory, ctx);
                    }
                    RecordingStorageIntent::Preview => {
                        if let Ok(Some(config)) = self.storage_draft.configuration() {
                            self.storage_preview = None;
                            self.storage_inspection =
                                Some(crate::recording_storage_view::inspect_async(
                                    ctx.clone(),
                                    config,
                                    true,
                                ));
                        }
                    }
                    RecordingStorageIntent::SetKept {
                        parent,
                        record,
                        desired,
                    } => {
                        let snapshot_matches =
                            crate::recording_storage_view::current_inventory_contains_record(
                                self.managed_config.as_ref(),
                                self.storage_status.as_ref(),
                                &parent,
                                &record,
                            );
                        let desired_matches_snapshot = if record.keep_needs_attention {
                            desired
                        } else if record.kept {
                            !desired
                        } else {
                            desired && record.release_eligible
                        };
                        if !capture_busy
                            && self.storage_keep_rx.is_none()
                            && self.storage_release_review_rx.is_none()
                            && self.storage_release_exec_rx.is_none()
                            && self.storage_reviewed_release.is_none()
                            && snapshot_matches
                            && desired_matches_snapshot
                        {
                            let parent_for_worker = parent.clone();
                            let target = record.id.clone();
                            let ctx = ctx.clone();
                            let (tx, rx) = std::sync::mpsc::sync_channel(1);
                            std::thread::spawn(move || {
                                let result = crate::recording_library::keep::set_kept(
                                    &parent, &record, desired,
                                )
                                .map_err(|error| error.to_string());
                                let _ = tx.send(result);
                                ctx.request_repaint();
                            });
                            self.storage_keep_target = Some((parent_for_worker, target, desired));
                            self.storage_keep_rx = Some(rx);
                            self.storage_release_notice =
                                Some("正在后台更新所选录制的保留状态…".into());
                        } else {
                            self.storage_release_notice = Some(
                                "列表或保存位置已改变，或当前记录状态不允许此操作；未修改保留标记。正在重新盘点。".into(),
                            );
                            self.refresh_storage_inventory(ctx);
                        }
                    }
                    RecordingStorageIntent::ReviewRelease(record) => {
                        let snapshot_matches = self.managed_config.as_ref().is_some_and(|config| {
                            crate::recording_storage_view::current_inventory_contains_record(
                                Some(config),
                                self.storage_status.as_ref(),
                                &config.selected_parent,
                                &record,
                            )
                        });
                        if !capture_busy
                            && self.storage_release_review_rx.is_none()
                            && self.storage_release_exec_rx.is_none()
                            && self.storage_reviewed_release.is_none()
                            && record.release_eligible
                            && snapshot_matches
                        {
                            if let Some(config) = self.managed_config.as_ref() {
                                let parent = config.selected_parent.clone();
                                let ctx = ctx.clone();
                                let (tx, rx) = std::sync::mpsc::sync_channel(1);
                                std::thread::spawn(move || {
                                    let result =
                                        crate::recording_library::release::review(&parent, &record)
                                            .map_err(|error| error.to_string());
                                    let _ = tx.send(result);
                                    ctx.request_repaint();
                                });
                                self.storage_release_review_rx = Some(rx);
                                self.storage_release_notice =
                                    Some("正在后台复核所选的已完成录制…".into());
                            }
                        } else {
                            self.storage_release_notice = Some(
                                "列表已改变、该记录不可释放或当前有操作进行；未执行释放。正在重新盘点。".into(),
                            );
                            self.refresh_storage_inventory(ctx);
                        }
                    }
                    RecordingStorageIntent::CancelRelease => {
                        self.storage_reviewed_release = None;
                        self.storage_release_notice = Some("已取消；没有释放录制。".into());
                    }
                    RecordingStorageIntent::ConfirmRelease => {
                        if !capture_busy && self.storage_release_exec_rx.is_none() {
                            if let Some(reviewed) = self.storage_reviewed_release.take() {
                                let ctx = ctx.clone();
                                let (tx, rx) = std::sync::mpsc::sync_channel(1);
                                std::thread::spawn(move || {
                                    let result =
                                        crate::recording_library::release::release(reviewed)
                                            .map_err(|error| error.to_string());
                                    let _ = tx.send(result);
                                    ctx.request_repaint();
                                });
                                self.storage_release_exec_rx = Some(rx);
                                self.storage_release_notice =
                                    Some("正在后台释放这一条录制…".into());
                            }
                        }
                    }
                }
            }
            if follow_requested {
                self.return_to_latest();
            }
        }
        self.refresh_detail_snapshot();
        if self.drawer_open {
            if !self.drawer_alive {
                let height =
                    ctx.input(|i| i.viewport().inner_rect.map_or(720.0, |rect| rect.height()));
                self.drawer_initial_size = Some(Vec2::new(360.0, height.max(480.0)));
            }
            self.drawer_alive = true;
        }
        if self.drawer_alive {
            let id = egui::ViewportId::from_hash_of("packet-details");
            let use_native = self.drawer_presenter.native_animation() && !self.drawer_fallback;
            let title = if use_native {
                self.drawer_presenter.title().to_owned()
            } else {
                "报文详情".to_owned()
            };
            let builder = egui::ViewportBuilder::default()
                .with_title(title)
                .with_visible(!use_native)
                .with_inner_size(self.drawer_initial_size.unwrap_or(Vec2::new(360.0, 720.0)))
                .with_min_inner_size([250.0, 280.0])
                .with_resizable(true);
            let mut unsupported = false;
            let mut painted = false;
            ctx.show_viewport_immediate(id, builder, |child, class| {
                if class == egui::ViewportClass::Embedded {
                    unsupported = true;
                    return;
                }
                if child.input(|i| i.viewport().close_requested()) {
                    child.send_viewport_cmd(egui::ViewportCommand::CancelClose);
                    self.drawer_open = false;
                }
                if child.input(|i| i.key_pressed(egui::Key::Escape)) {
                    self.drawer_open = false;
                }
                egui::CentralPanel::default()
                    .frame(inspector_ui::panel_frame())
                    .show(child, |ui| self.inspector(ui));
                painted = true;
            });
            self.drawer_ready |= painted;
            if unsupported {
                self.drawer_open = false;
                self.drawer_alive = false;
                self.drawer_ready = false;
                self.status = "当前环境不支持独立详情窗口。".into();
            } else if use_native {
                let presentation =
                    self.drawer_presenter
                        .update(frame, self.drawer_open, self.drawer_ready);
                if let Some(probe) = self.native_probe.as_mut() {
                    let text = format!("{presentation:?}");
                    if text != probe.last_status {
                        eprintln!(
                            "NATIVE_PROBE presentation={text} ready={}",
                            self.drawer_ready
                        );
                        probe.last_status = text;
                    }
                }
                match presentation {
                    drawer_presentation::Status::Waiting
                    | drawer_presentation::Status::Animating => request_paced_repaint(ctx, 16),
                    drawer_presentation::Status::Open => {}
                    drawer_presentation::Status::Closed => {
                        self.drawer_alive = false;
                        self.drawer_ready = false;
                        self.drawer_fallback = false;
                        self.detail_snapshot = None;
                    }
                    drawer_presentation::Status::Fallback(_reason) => {}
                    drawer_presentation::Status::Unavailable(reason) => {
                        self.drawer_presenter.shutdown();
                        self.drawer_fallback = true;
                        self.status = format!("使用独立详情窗口：{reason}");
                        ctx.request_repaint();
                    }
                }
            } else if !self.drawer_open {
                self.drawer_alive = false;
                self.drawer_ready = false;
                self.drawer_fallback = false;
                self.detail_snapshot = None;
            }
        }
        if self.remote.open && self.remote_range_mode {
            if self.remote_download_open {
                let mut open = self.remote_download_open;
                egui::Window::new("远端录制与下载")
                    .open(&mut open)
                    .default_width(720.0)
                    .vscroll(true)
                    .show(ctx, |ui| self.remote.show_content(ui, ctx));
                self.remote_download_open = open;
            }
            if let Some(range) = self.remote_range.as_mut() {
                range.show(ctx);
            } else {
                egui::CentralPanel::default().show(ctx, |ui| {
                    ui.label(&self.status);
                });
            }
            return;
        }
        if let Some(index) = self.opened_index.as_mut().filter(|index| index.workbench) {
            match index.show_workbench(ctx, can_open_archive_capture) {
                ArchiveAction::Close => {
                    self.opened_index = None;
                    self.status = "演示数据".into();
                }
                ArchiveAction::OpenCapture => self.request_action(Action::OpenArchiveCapture, ctx),
                _ => {}
            }
            return;
        }
        if memory_probe::suppress_workspace_content(ctx) {
            let content_width = ctx.available_rect().width();
            egui::SidePanel::right(egui::Id::new(("packet-list", self.session_generation & 1)))
                .resizable(false)
                .exact_width(content_width * 0.382)
                .frame(egui::Frame::new().fill(theme::PAPER).inner_margin(egui::Margin::symmetric(12, 12)))
                .show(ctx, |ui| {
                    let edge = ui.max_rect().left() - 12.0;
                    ui.painter().vline(edge, ui.clip_rect().y_range(), Stroke::new(1.0_f32, theme::HAIRLINE));
                });
            egui::CentralPanel::default()
                .frame(egui::Frame::new().fill(theme::CANVAS).inner_margin(egui::Margin::symmetric(12, 12)))
                .show(ctx, |_| {});
            return;
        }
        let content_width = ctx.available_rect().width();
        // Reserve the pane before the central layout. Draw its contents
        // after the charts have applied this pass's pointer input.
        let packet_panel = egui::SidePanel::right(egui::Id::new(("packet-list", self.session_generation & 1)))
            .resizable(false)
            .exact_width(content_width * 0.382)
            .frame(
                egui::Frame::new()
                    .fill(theme::PAPER)
                    .inner_margin(egui::Margin::symmetric(12, 12)),
            )
            .show(ctx, |ui| {
                let edge = ui.max_rect().left() - 12.0;
                ui.painter().vline(
                    edge,
                    ui.clip_rect().y_range(),
                    Stroke::new(1.0_f32, theme::HAIRLINE),
                );
                ui.new_child(egui::UiBuilder::new().id_salt("packet-list-content"))
            });
        let packet_list_region = packet_panel.response.rect;
        let mut packet_list_ui = packet_panel.inner;
        if !ctx.wants_keyboard_input()
            && ctx.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::F))
        {
            self.focus_selection();
        }
        let timeline_region = egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .fill(theme::CANVAS)
                    .inner_margin(egui::Margin::symmetric(12, 12)),
            )
            .show(ctx, |ui| {
                let available = ui.available_rect_before_wrap();
                let viewport_before = self.view;
                let selection_before = self.selection;
                let overview_before = self.overview_context;
                self.timeline_controls(ui);
                self.timeline(ui, true);
                self.timeline(ui, false);
                if self.replay_active && self.can_replay() {
                    self.replay_controls(ui);
                }
                self.timeline_tracks(ui);
                if self.view != viewport_before
                    || self.selection != selection_before
                    || self.overview_context != overview_before
                {
                    // The overview may have painted before chart input changed its projection.
                    ui.ctx().request_repaint();
                }
                self.evidence_section(ui);
                let timeline_region = Rect::from_min_max(
                    available.min,
                    Pos2::new(available.right(), ui.cursor().top()),
                )
                .intersect(ui.clip_rect());
                timeline_region
            })
            .inner;
        self.rebuild_filter();
        self.sync_workbench_preferences(ctx);
        let initial_page_id = egui::Id::new(("workbench-initial-page", self.session_generation));
        if !ctx
            .data(|d| d.get_temp::<bool>(initial_page_id))
            .unwrap_or(false)
        {
            let packets = ctx
                .data(|d| {
                    d.get_temp::<WorkbenchPreferenceState>(egui::Id::new("workbench-preferences"))
                })
                .is_some_and(|state| state.value.right_page == "packets");
            workbench_integration::set_packets(ctx, self.session_generation, packets);
            ctx.data_mut(|d| d.insert_temp(initial_page_id, true));
        }
        let all_id = egui::Id::new(("show-all-packets", self.session_generation));
        let mut show_all = ctx.data(|d| d.get_temp::<bool>(all_id)).unwrap_or(false);
        let filter_shortcut = ctx.input(|input| {
            input.modifiers.command
                && (input.key_pressed(egui::Key::K) || input.key_pressed(egui::Key::F))
        });
        if filter_shortcut {
            show_all = false;
            workbench_integration::set_packets(ctx, self.session_generation, false);
        }
        let packets_page = workbench_integration::packets(ctx, self.session_generation);
        let full = packet_list_ui.available_rect_before_wrap();
        let bottom = Rect::from_min_max(
            egui::pos2(full.left(), (full.bottom() - 48.0).max(full.top())),
            full.max,
        );
        let content = Rect::from_min_max(full.min, egui::pos2(full.right(), bottom.top()));
        let reduced = reduce_workbench_motion(ctx);
        let progress = if reduced {
            if packets_page {
                1.0
            } else {
                0.0
            }
        } else {
            ctx.animate_bool_with_time(
                egui::Id::new(("right-pane-motion", self.session_generation)),
                packets_page,
                0.18,
            )
        };
        let sliding = !show_all && progress > 0.0 && progress < 1.0;
        if sliding {
            request_paced_repaint(ctx, 16);
        }
        let dx = if show_all || reduced {
            0.0
        } else if packets_page {
            (1.0 - progress) * content.width().min(100.0)
        } else {
            -progress * content.width().min(100.0)
        };
        if show_all || packets_page {
            let mut body = packet_list_ui.new_child(
                egui::UiBuilder::new()
                    .max_rect(content.translate(egui::vec2(dx, 0.0)))
                    .id_salt("packet-body"),
            );
            body.set_clip_rect(packet_list_ui.clip_rect().intersect(content));
            if sliding {
                body.set_enabled(false);
            }
            if show_all {
                self.all_packet_list(&mut body);
            } else {
                self.packet_list(&mut body);
            }
            let mut footer = packet_list_ui.new_child(
                egui::UiBuilder::new()
                    .max_rect(bottom)
                    .id_salt("packet-footer"),
            );
            footer.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let text = if show_all {
                    "返回筛选结果"
                } else {
                    "返回条件"
                };
                if theme::prominent_action(ui, text, true, theme::ACCENT).clicked() {
                    if show_all {
                        show_all = false;
                    } else {
                        workbench_integration::set_packets(ctx, self.session_generation, false);
                    }
                }
                if !show_all && ui.add(theme::control_button("全部报文")).clicked() {
                    show_all = true;
                }
            });
        } else if let Some(scope) = self.indexed_scope() {
            if let TrackScope::Custom(id) = self.track_scope {
                if let Some(track) = self.custom_track(id) {
                    let revision_id =
                        egui::Id::new(("facet-custom-definition", self.session_generation, id));
                    let previous = ctx.data(|data| data.get_temp::<PacketFilterSet>(revision_id));
                    if previous.as_ref().is_some_and(|old| *old != track.filter) {
                        workbench_integration::invalidate(ctx, self.session_generation);
                    }
                    ctx.data_mut(|data| data.insert_temp(revision_id, track.filter.clone()));
                }
            }
            let mut filter_ui = packet_list_ui.new_child(
                egui::UiBuilder::new()
                    .max_rect(content.translate(egui::vec2(dx, 0.0)))
                    .id_salt("filter-body"),
            );
            filter_ui.set_clip_rect(packet_list_ui.clip_rect().intersect(content));
            if sliding {
                filter_ui.set_enabled(false);
            }
            egui::ScrollArea::vertical()
                .id_salt(("right-filter-scroll", self.session_generation))
                .max_height(content.height())
                .auto_shrink([false, false])
                .show(&mut filter_ui, |filter_ui| {
                    let bounds = self.selection.unwrap_or(self.view);
                    let range = (
                        bounds.0.min(bounds.1),
                        if self.selection.is_some() {
                            bounds.0.max(bounds.1)
                        } else {
                            bounds.0.max(bounds.1).next_up()
                        },
                    );
                    filter_ui.label(
                        egui::RichText::new(format!(
                            "{} · {}",
                            self.track_scope_label(),
                            self.clock_span(range, 3, false, "–")
                        ))
                        .small()
                        .color(theme::MUTED),
                    );
                    if filter_ui.add(theme::control_button("全部报文")).clicked() {
                        show_all = true;
                    }
                    let track_context = match self.track_scope {
                        TrackScope::Custom(id) => self.custom_track(id).map(|track| {
                            (
                                id,
                                track.name.clone(),
                                track.filter.clone(),
                                track.flow_key.is_none(),
                            )
                        }),
                        _ => None,
                    };
                    {
                        let replay = self
                            .replay_active
                            .then_some((self.playhead, self.replay_cursor));
                        let result = workbench_integration::show_replay_with_track_filters(
                            filter_ui,
                            self.session_generation,
                            &self.session,
                            self.frame_query(scope),
                            range,
                            &self.packet_filters,
                            replay,
                            track_context.as_ref().map(|(_, _, filter, _)| filter),
                        );
                        if let (Some((id, name, _, true)), Some(updated)) =
                            (&track_context, result.track_filter)
                        {
                            self.update_custom_track(*id, name.clone(), updated);
                            workbench_integration::invalidate(ctx, self.session_generation);
                            ctx.request_repaint();
                        }
                        if let Some(filter) = result.filter {
                            self.apply_packet_filters(filter);
                        }
                        if result.add_track {
                            if let Some((name, _, _)) = self.pin_applied_filter() {
                                let bound = self.custom_tracks.iter().any(|track| {
                                    track.name == name && recording_bound_filter(&track.filter)
                                });
                                self.status = if bound {
                                    format!(
                                        "已添加轨道：{name}；关联当前录制的规则尚不能跨会话保存"
                                    )
                                } else {
                                    format!("已添加轨道：{name}")
                                };
                            }
                        }
                        if result.packets {
                            ctx.request_repaint();
                        }
                    }
                });
            let mut footer = packet_list_ui.new_child(
                egui::UiBuilder::new()
                    .max_rect(bottom)
                    .id_salt("filter-footer"),
            );
            footer.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let pending = self.packet_query_pending();
                let remote_rows = self.viewport_provider.as_ref().map(|p| p.rows.len());
                let label = if let Some(rows) = remote_rows {
                    format!("查看当前页 {rows} 帧")
                } else if pending {
                    "筛选中…".to_owned()
                } else {
                    format!("查看 {} 帧", self.filtered_len())
                };
                if theme::prominent_action(
                    ui,
                    label,
                    remote_rows.map_or(!pending && self.filtered_len() > 0, |rows| rows > 0),
                    theme::ACCENT,
                )
                .clicked()
                {
                    workbench_integration::set_packets(ctx, self.session_generation, true);
                }
            });
        }
        ctx.data_mut(|d| d.insert_temp(all_id, show_all));
        if self.pan_origin.is_some()
            && !ctx.input(|input| {
                input.pointer.button_down(egui::PointerButton::Secondary)
                    || input.pointer.button_down(egui::PointerButton::Middle)
            })
        {
            self.pan_origin = None;
        }
        if self.pending_frame_query.is_some() {
            request_paced_repaint(ctx, 16);
        }
        self.show_selection_export(ctx);
        self.dismiss_drawer_from_workspace(
            ctx,
            !drawer_was_open || dismissal_blocked || capture_phase != self.capture.phase(),
            timeline_region,
            packet_list_region,
        );
    }
}
fn startup_capture_path(args: impl IntoIterator<Item = std::ffi::OsString>) -> Option<PathBuf> {
    args.into_iter()
        .find(|arg| arg != "--remote-preview-v4")
        .map(PathBuf::from)
}

#[cfg(test)]
mod preview_launch_tests {
    use super::*;

    #[test]
    fn preview_flag_does_not_hide_or_become_a_capture_path() {
        assert_eq!(startup_capture_path(["--remote-preview-v4".into()]), None);
        assert_eq!(
            startup_capture_path(["--remote-preview-v4".into(), "first.pcap".into()]),
            Some(PathBuf::from("first.pcap"))
        );
        assert_eq!(
            startup_capture_path(["first.pcap".into(), "--remote-preview-v4".into()]),
            Some(PathBuf::from("first.pcap"))
        );
        assert_eq!(
            startup_capture_path(["first.pcap".into(), "second.pcap".into()]),
            Some(PathBuf::from("first.pcap"))
        );
    }
}
/// Each source owns its complete Analyzer state; both use the same rendering path.
fn remote_snapshot_ready(terminal: Option<bool>, expected: u64, actual: usize, failed: bool) -> bool {
    !failed && terminal == Some(true) && u64::try_from(actual).ok() == Some(expected)
}

const REMOTE_BATCHES_PER_FRAME: usize = 2;
const REMOTE_BATCH_UI_BUDGET: std::time::Duration = std::time::Duration::from_millis(4);

fn may_drain_remote_batch(processed: usize, elapsed: std::time::Duration) -> bool {
    processed < REMOTE_BATCHES_PER_FRAME && (processed == 0 || elapsed < REMOTE_BATCH_UI_BUDGET)
}

fn restore_frozen_remote_status(app: &mut Analyzer, complete: bool, status: Option<&str>, needs_restore: &mut bool) {
    app.remote_complete = complete;
    if *needs_restore && matches!(app.status.as_str(),
        "未选择有效远端会话；当前显示上一次读取的数据"
        | "远端连接中断；已完整读取的已停止会话仍可离线查看和保存"
        | "远端连接中断；当前显示此前已读取的数据") {
        if let Some(status) = status {
            app.status = status.to_owned();
        }
    }
    *needs_restore = false;
}

fn finish_remote_snapshot(
    session: &mut Session,
    state: &str,
    stats: Option<&crate::remote::RemoteCaptureStats>,
) -> (bool, String) {
    use protocol_analyzer_core::{Knowledge, StopReason};
    let complete = state == "stopped";
    let reason = if !complete {
        StopReason::Failed(format!("远端会话状态：{state}"))
    } else if stats.and_then(|s| s.stop_reason.as_deref()) == Some("requested") {
        StopReason::UserStopped
    } else {
        StopReason::Completed
    };
    let dropped = stats.and_then(|s| s.kernel_dropped).map_or(Knowledge::Unknown, Knowledge::Known);
    session.finish_live(reason, dropped.clone(), Knowledge::Unknown, Knowledge::Unknown);
    let count = session.packets.len();
    let mut status = if complete {
        format!("远端会话已停止，已读取全部 {count} 条已提交帧")
    } else {
        format!("远端会话异常结束（{state}），已读取 {count} 条已提交帧；录制完整性未知")
    };
    match dropped {
        Knowledge::Known(n) => status.push_str(&format!("；内核丢包 {n}")),
        Knowledge::Unknown => status.push_str("；内核丢包未知"),
    }
    let actual_truncated = session.capture_quality().truncated;
    status.push_str(&format!("；已读取帧截断 {actual_truncated}"));
    if let Some(reported) = stats.and_then(|s| s.truncated) {
        if reported != actual_truncated {
            status.push_str(&format!("；远端报告截断 {reported}"));
        }
    }
    match stats.and_then(|s| s.observed_uncommitted) {
        Some(n) if n > 0 => status.push_str(&format!("；已观测但未提交 {n} 帧")),
        None => status.push_str("；已观测但未提交帧数未知"),
        _ => {}
    }
    (complete, status)
}

struct SharedAnalyzer {
    local: Analyzer,
    remote: Analyzer,
    identity: Option<crate::remote::feed::SourceId>,
    feed: Option<crate::remote::feed::RemoteFeed>,
    feed_error: Option<String>,
    finished: Option<(u64, bool)>,
    finished_status: Option<String>,
    status_needs_reconnect_restore: bool,
    finalized_conflict: bool,
    source_ready: bool,
    last_remote: bool,
    explicit_full_source: Option<crate::remote::feed::SourceId>,
    initial_stopped_fit: Option<(f64, f64)>,
    memory_probe: Option<memory_probe::Probe>,
    memory_probe_error: Option<String>,
    #[cfg(test)]
    range_page_qa_override: bool,
    #[cfg(test)]
    shared_viewport_qa: bool,
}

impl SharedAnalyzer {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        let (mut memory_probe, memory_probe_error) = match memory_probe::Probe::from_env() {
            Ok(probe) => (probe, None),
            Err(error) => (None, Some(error)),
        };
        let mut local = Analyzer::new(cc);
        let mut remote = Analyzer::new_with_mode(cc, true);
        #[cfg(not(test))]
        let remote_loaded = workbench_preferences::remote_application_path().and_then(|path| workbench_preferences::load(&path));
        #[cfg(test)]
        let remote_loaded: std::io::Result<Option<workbench_preferences::WorkbenchPreferences>> = Ok(None);
        let (remote_preferences, remote_writable) = match remote_loaded {
            Ok(value) => (value.unwrap_or_default(), !cfg!(test)),
            Err(error) => { remote.status = format!("远端工作台设置读取失败，已保留原文件：{error}"); (Default::default(), false) }
        };
        for rule in remote_preferences.rules.iter().filter(|rule| rule.applies_to(None)) {
                let id = remote.add_custom_track(rule.name.clone(), rule.filter.clone());
                if !rule.visible { remote.set_custom_track_visible(id, false); }
        }
        cc.egui_ctx.data_mut(|data| data.insert_temp(egui::Id::new("remote-workbench-preferences"), WorkbenchPreferenceState { value: remote_preferences, writable: remote_writable }));
        if std::env::var_os("PROTOCOL_ANALYZER_PROBE_REMOTE").is_some() {
            remote.probe = local.probe.take();
        }
        // Even and odd generations keep egui's source-specific transient IDs apart.
        remote.session_generation = 1;
        let session = Session::new_live(protocol_analyzer_core::SourceMetadata {
            backend: "远端未选择会话".into(), interface: None, clock: None,
        }).expect("empty remote session is valid");
        remote.load_source(session, "选择远端会话后显示数据".into(), ViewedSource::Remote("尚未选择会话".into()));
        if let Some(probe) = memory_probe.as_mut() { probe.start(&mut local, &cc.egui_ctx); }
        let last_remote = local.remote.open;
        Self { local, remote, identity: None, feed: None, feed_error: None, finished: None, finished_status: None, status_needs_reconnect_restore: false, finalized_conflict: false, source_ready: false, last_remote, explicit_full_source: None, initial_stopped_fit: None, memory_probe, memory_probe_error,
            #[cfg(test)] range_page_qa_override: false,
            #[cfg(test)] shared_viewport_qa: false }
    }

    fn initial_stopped_view_untouched(&self) -> bool {
        let Some((detail_span, overview_span)) = self.initial_stopped_fit else { return false; };
        let Some(frame) = self.remote.live_frame else { return false; };
        self.remote.follow_live && self.remote.selection.is_none()
            && self.remote.overview_context.is_none()
            && frame.detail_span == detail_span && frame.overview_span == overview_span
            && self.remote.view == navigation::latest(frame.end.unwrap_or(0.0), detail_span, LIVE_TAIL_FRACTION)
    }
    fn fit_initial_stopped_view_if_untouched(&mut self) {
        if self.initial_stopped_view_untouched() {
            self.remote.view = (0.0, self.remote.session.duration().max(0.001));
            self.remote.follow_live = false;
            self.remote.live_frame = None;
            self.remote.overview_context = None;
        }
    }
    fn sync_remote(&mut self, ctx: &egui::Context) {
        self.remote.remote_appending = false;
        #[cfg(test)]
        if self.shared_viewport_qa {
            if let Some((identity, count, connected)) = self.local.remote.selected_source() {
                let changed = self.remote.viewport_provider.as_ref().is_none_or(|p| p.source != identity || p.through_id != count);
                if changed && connected {
                    self.remote.viewport_provider = None;
                    self.remote.detail_snapshot = None;
                    self.remote.selected = None;
                    self.remote.selection = None;
                    match self.remote.prepare_viewport_provider(&self.local.remote) {
                        Ok(()) => {
                            let duration = self.remote.viewport_provider.as_ref().unwrap().frame.bounds.1;
                            self.remote.view = (0.0, duration);
                            self.identity = Some(identity);
                        }
                        Err(error) => self.remote.status = error,
                    }
                }
            } else {
                self.remote.viewport_provider = None;
                self.identity = None;
            }
            self.feed = None;
            return;
        }
        if ctx.data_mut(|data| data.remove_temp::<bool>(egui::Id::new("remote-load-full"))).unwrap_or(false) {
            self.explicit_full_source = self.identity.clone();
            self.feed = None;
            self.identity = None;
            self.feed_error = None;
            self.finished = None;
            self.finished_status = None;
            self.source_ready = false;
            self.remote.remote_range_mode = false;
            self.remote.remote_range = None;
        }
        if ctx.data_mut(|data| data.remove_temp::<bool>(egui::Id::new("remote-reload"))).unwrap_or(false) {
            self.explicit_full_source = None;
            self.feed = None;
            self.identity = None;
            self.feed_error = None;
            self.finished = None;
            self.finished_status = None;
            self.status_needs_reconnect_restore = false;
            self.finalized_conflict = false;
            self.source_ready = false;
        }
        let Some((identity, count, connected)) = self.local.remote.selected_source() else {
            self.feed = None;
            if let Some(range) = self.remote.remote_range.as_mut() { range.connected(false); }
            self.remote.remote_complete = false;
            if self.identity.is_some() {
                if !self.status_needs_reconnect_restore {
                    self.remote.status = "未选择有效远端会话；当前显示上一次读取的数据".into();
                    self.status_needs_reconnect_restore = true;
                }
            } else {
                self.remote.status = self.local.remote.source_status().into();
            }
            return;
        };
        if self.explicit_full_source.as_ref().is_some_and(|source| source != &identity) {
            self.explicit_full_source = None;
        }
        let same_range = self.remote.remote_range_mode && self.identity.as_ref() == Some(&identity);
        // The former independent view is reachable only from unit tests.
        // Release builds always use the same Analyzer renderer as local.
        #[cfg(not(test))]
        let range_page_qa = false;
        #[cfg(test)]
        let range_page_qa = self.range_page_qa_override;
        if range_page_qa && self.explicit_full_source.as_ref() != Some(&identity)
            && (self.local.remote.supports_range_view() || same_range) {
            // Capability negotiation precedes all eager-frame setup. A dropped
            // connection must retain the existing range state, not downgrade.
            self.feed = None;
            if !same_range {
                self.remote.remote_range = None;
                self.remote.remote_download_open = false;
                self.remote.remote_range_mode = true;
                self.identity = Some(identity.clone());
                self.finished = None;
                self.finished_status = None;
                self.finalized_conflict = false;
                self.feed_error = None;
                let empty = Session::new_live(identity.metadata()).expect("empty remote source is valid");
                self.remote.load_source(empty, "按需读取远端视窗".into(), ViewedSource::Remote(format!("{} · {}", identity.host, identity.interface)));
            }
            let available = connected && self.local.remote.supports_range_view();
            if let Some(range) = self.remote.remote_range.as_mut() { range.connected(available); }
            if available {
                let live = matches!(self.local.remote.selected_source_state(), Some("running" | "stopping"));
                if let Some((first, last)) = self.local.remote.selected_time_bounds() {
                    if let Some(range) = self.remote.remote_range.as_mut() {
                        range.refresh_source(first, last, count, live);
                    } else if self.feed_error.is_none() {
                        match self.local.remote.start_range_view().and_then(|worker| remote_range::State::new(worker, first, last, count, live)) {
                            Ok(range) => self.remote.remote_range = Some(range),
                            Err(error) => { self.remote.status = format!("无法打开远端视窗：{error}"); self.feed_error = Some(error); }
                        }
                    }
                } else {
                    self.remote.status = "等待远端会话中带时间戳的报文".into();
                }
            } else {
                self.remote.status = "远端连接中断，保留已读取的视窗".into();
            }
            return;
        }
        if self.remote.remote_range_mode {
            self.remote.remote_range_mode = false;
            self.remote.remote_range = None;
            self.remote.remote_download_open = false;
            self.identity = None;
        }
        if self.identity.as_ref() != Some(&identity) {
            self.initial_stopped_fit = None;
            self.feed = None;
            self.feed_error = None;
            self.finished = None;
            self.finished_status = None;
            self.status_needs_reconnect_restore = false;
            self.finalized_conflict = false;
            self.source_ready = false;
            self.remote.capture_ingest_failed = false;
            match Session::new_live_indexed(identity.metadata()) {
                Ok(session) => {
                    self.remote.load_source(session, "正在读取远端帧".into(), ViewedSource::Remote(format!("{} · {}", identity.host, identity.interface)));
                    self.remote.follow_latest();
                    if self.local.remote.selected_source_state() == Some("stopped") {
                        self.initial_stopped_fit = self.remote.live_frame.map(|f| (f.detail_span, f.overview_span));
                    }
                    self.identity = Some(identity.clone());
                    self.source_ready = true;
                }
                Err(error) => {
                    let session = Session::new_live(identity.metadata()).expect("empty remote session is valid");
                    self.remote.load_source(session, format!("无法创建远端索引：{error}；请重新加载会话"), ViewedSource::Remote(format!("{} · {}", identity.host, identity.interface)));
                    self.feed_error = Some(error);
                    self.identity = Some(identity.clone());
                    return;
                }
            }
        }
        if !self.source_ready { return; }
        self.remote.remote_appending = self.local.remote.open && connected
            && self.feed_error.is_none()
            && matches!(self.local.remote.selected_source_state(), Some("running" | "stopping"));
        if !self.local.remote.open || !connected {
            self.feed = None;
            if !connected && !self.status_needs_reconnect_restore {
                self.remote.status = if self.finished.is_some_and(|(_, complete)| complete) {
                    "远端连接中断；已完整读取的已停止会话仍可离线查看和保存".into()
                } else { "远端连接中断；当前显示此前已读取的数据".into() };
                self.status_needs_reconnect_restore = true;
            }
            return;
        }
        let current = self.remote.session.packets.len() as u64;
        if let Some((frozen, complete)) = self.finished {
            self.feed = None;
            if count != frozen { self.finalized_conflict = true; }
            if self.finalized_conflict {
                self.remote.remote_complete = false;
                self.remote.status = format!("远端帧数从 {frozen} 变为 {count}；保留原视图，请重新选择会话加载");
            } else {
                restore_frozen_remote_status(&mut self.remote, complete, self.finished_status.as_deref(), &mut self.status_needs_reconnect_restore);
            }
            return;
        }
        self.status_needs_reconnect_restore = false;
        if count < current {
            self.feed = None;
            self.feed_error = Some("远端已提交帧数回退，已停止读取".into());
        }
        if self.feed.is_none() && self.feed_error.is_none() && !self.remote.remote_complete {
            match self.local.remote.start_feed(ctx, current) {
                Ok(feed) => self.feed = Some(feed),
                Err(error) => self.feed_error = Some(error),
            }
        }
        if let Some(feed) = &self.feed {
            feed.update_count(count);
            let started = Instant::now();
            let mut processed = 0;
            let mut committed_any = false;
            while may_drain_remote_batch(processed, started.elapsed()) {
                let Some(update) = feed.take_update() else { break; };
                processed += 1;
                match update {
                    crate::remote::feed::Update::Batch(batch) => {
                        let before = self.remote.session.packets.len() as u64;
                        let valid = batch.source == identity && before.checked_add(1) == Some(batch.start) && batch.end >= batch.start && batch.end <= count;
                        if valid { self.remote.commit_capture_batch(batch.prepared); }
                        let success = valid && self.remote.session.packets.len() as u64 == batch.end && !self.remote.capture_ingest_failed;
                        let ack = feed.commit(batch.end, success);
                        self.remote.unsaved = false;
                        if success {
                            committed_any = true;
                            self.remote.status = format!("远端已读取 {} / {} 帧", batch.end, count);
                            if let Err(error) = ack {
                                self.feed_error = Some(format!("已读取至第 {} 帧，但远端提交确认失败：{error}", batch.end));
                                break;
                            }
                        } else {
                            self.feed_error = Some(if self.remote.capture_ingest_failed {
                                self.remote.status.clone()
                            } else {
                                "远端帧序号或提交结果不一致，已停止读取".into()
                            });
                            break;
                        }
                    }
                    crate::remote::feed::Update::Error(error) => {
                        self.feed_error = Some(error);
                        break;
                    }
                }
            }
            if committed_any {
                self.remote.publish_live_frame();
                // A second prepared batch can already be queued when this pass
                // hits its count or time limit; do not wait for a new arrival.
                ctx.request_repaint();
            }
        }
        if remote_snapshot_ready(self.local.remote.selected_source_finished(), count,
            self.remote.session.packets.len(), self.feed_error.is_some()) && !self.remote.remote_complete {
            let state = self.local.remote.selected_source_state().unwrap_or("");
            let stats = self.local.remote.selected_terminal_capture_stats();
            let (complete, status) = finish_remote_snapshot(&mut self.remote.session, state, stats.as_ref());
            if complete { self.fit_initial_stopped_view_if_untouched(); }
            self.initial_stopped_fit = None;
            self.remote.remote_complete = complete;
            self.finished = Some((count, complete));
            self.feed = None;
            self.finished_status = Some(status.clone());
            self.remote.status = status;
        }
        if let Some(error) = &self.feed_error {
            self.feed = None;
            self.remote.remote_complete = false;
            self.remote.status = format!("远端读取中断：{error}；切换到本机后重新进入可重试");
        }
    }
}

impl eframe::App for SharedAnalyzer {
    fn update(&mut self, ctx: &egui::Context, frame: &mut eframe::Frame) {
        if let Some(error) = self.memory_probe_error.take() {
            eprintln!("MEMORY_PROBE_ERROR mode=invalid reason={error}");
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            return;
        }
        if let Some(probe) = self.memory_probe.as_mut() { probe.before_update(&mut self.local, ctx); }
        let now_remote = self.local.remote.open;
        if now_remote != self.last_remote {
            let outgoing = if now_remote { &mut self.local } else { &mut self.remote };
            outgoing.drawer_presenter.shutdown();
            outgoing.drawer_open = false;
            outgoing.drawer_alive = false;
            outgoing.drawer_ready = false;
            outgoing.drawer_fallback = false;
            outgoing.drawer_motion = drawer_motion::Motion::default();
            outgoing.drawer_dismissal = DrawerDismissal::default();
            ctx.send_viewport_cmd_to(egui::ViewportId::from_hash_of("packet-details"), egui::ViewportCommand::Close);
            self.last_remote = now_remote;
        }
        if self.local.remote.open { self.local.remote.enter_view(ctx); }
        else if self.source_ready { self.feed_error = None; }
        self.sync_remote(ctx);
        if self.local.remote.open {
            if let Some(provider) = self.remote.viewport_provider.as_mut() {
                match crate::remote::shared_view::provider_route(true, &self.remote.packet_filters) {
                    crate::remote::shared_view::ProviderRoute::Range(filter) => {
                        if let Err(error) = provider.sync_scopes(self.remote.view, self.remote.selection, filter) { provider.error = Some(error); }
                        provider.poll(ctx);
                        provider.frame.overview = provider.overview.clone();
                        provider.frame.detail = provider.viewport.clone();
                        timeline_ui::set_remote_timeline_frame(ctx, Some(provider.frame.clone()));
                    }
                    crate::remote::shared_view::ProviderRoute::FullSession { reason } => { provider.error = Some(reason); timeline_ui::set_remote_timeline_frame(ctx, None); }
                }
            } else { timeline_ui::set_remote_timeline_frame(ctx, None); }
            self.local.update_capture(ctx);
            #[cfg(target_os = "macos")]
            self.local.poll_managed_seal(ctx);
            if self.local.capture_index_requested && self.local.capture_session_started {
                self.local.session.service_indexed_checkpoint(Instant::now());
            }
            if ctx.input(|i| i.viewport().close_requested()) && (self.local.capture_busy() || self.local.unsaved) {
                ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
                self.local.remote.open = false;
                if self.local.unsaved && !self.local.capture_busy() { self.local.pending = Some(Action::Close); }
                self.local.update(ctx, frame);
                return;
            }
            std::mem::swap(&mut self.local.remote, &mut self.remote.remote);
            self.remote.update(ctx, frame);
            std::mem::swap(&mut self.local.remote, &mut self.remote.remote);
            if self.initial_stopped_fit.is_some() && !self.initial_stopped_view_untouched() {
                self.initial_stopped_fit = None;
            }
        } else {
            timeline_ui::set_remote_timeline_frame(ctx, None);
            self.local.update(ctx, frame);
        }
        if let Some(probe) = self.memory_probe.as_mut() { probe.after_update(&self.local, ctx); }
    }
}

pub(crate) fn run() -> eframe::Result {
    if let Some(result) = journey::child_entry() {
        if let Err(e) = result {
            eprintln!("{e}");
            std::process::exit(1);
        }
        return Ok(());
    }
    if std::env::args().nth(1).as_deref() == Some("--journey-smoke") {
        match journey::run() {
            Ok(j) => {
                for e in j.events {
                    println!("{} pid={} unix_ns={}", e.source, e.pid, e.unix_ns);
                }
                return Ok(());
            }
            Err(e) => {
                eprintln!("{e}");
                std::process::exit(1);
            }
        }
    }
    let detail_probe = std::env::var_os("PROTOCOL_ANALYZER_PROBE_DETAIL").is_some();
    let narrow_probe = std::env::var_os("PROTOCOL_ANALYZER_PROBE_NARROW").is_some();
    let probe_size = if detail_probe && narrow_probe {
        [360.0, 560.0]
    } else if detail_probe {
        [480.0, 560.0]
    } else if narrow_probe {
        [780.0, 560.0]
    } else {
        [1280.0, 800.0]
    };
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size(probe_size)
            .with_min_inner_size(if detail_probe {
                [250.0, 280.0]
            } else {
                [780.0, 560.0]
            }),
        ..Default::default()
    };
    eframe::run_native(
        "Protocol Analyzer",
        options,
        Box::new(|cc| Ok(Box::new(SharedAnalyzer::new(cc)))),
    )
}

#[cfg(test)]
#[path = "analyzer_tests.rs"]
mod tests;

#[cfg(test)]
mod filter_dispatch_tests {
    use super::*;
    use protocol_analyzer_core::{Observation, SourceMetadata};

    #[test]
    fn narrow_ranges_pause_the_current_scan_and_wide_ranges_publish_current_rows() {
        let context = egui::Context::default();
        let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(context.clone()));
        let frame = source::sample().raw(0).unwrap();
        let observe = |ticks| Observation {
            timestamp_ticks: Some(ticks),
            ticks_per_second: Some(1),
            timestamp_offset_seconds: Some(0),
            interface_id: 0,
            section: 0,
            linktype: 1,
            original_len: frame.len() as u32,
            data: frame.clone(),
        };
        let total = 260_000u64;
        let mut session = Session::new_live(SourceMetadata {
            backend: "synthetic".into(),
            interface: None,
            clock: None,
        })
        .unwrap();
        for start in (0..total).step_by(4096) {
            session
                .append_live((start..(start + 4096).min(total)).map(observe).collect())
                .unwrap();
        }
        app.load(session, "test".into());
        let filter = |text: &str| {
            PacketFilterSet::from_rows(vec![vec![FilterCondition {
                relation: FilterRelation::Is,
                predicate: FilterPredicate::TextContains(text.into()),
            }]])
            .unwrap()
        };
        // More than the 128k candidates allowed in a local projection, but
        // less than half the session so the candidate limit alone decides.
        let wide_end = 129_000;
        let wide = Some((0.0, f64::from(wide_end)));
        let narrow = Some((1.0, 501.0));
        app.selection = wide;
        app.apply_packet_filters(filter("udp"));
        assert!(app.packet_query_pending());
        assert_eq!(app.filtered_len(), 0);
        let query = app.frame_query(PageScope::Overall);
        assert!(!app.session.prepare_frame_query(&query, Instant::now()));

        app.selection = narrow;
        app.rebuild_filter();
        // A late arrival belongs to the wide range, outside the narrow one.
        app.session.append_live(vec![observe(0)]).unwrap();
        let mut completed = false;
        for _ in 0..270 {
            app.selection = narrow;
            app.rebuild_filter();
            assert!(!app.packet_query_pending());
            assert_eq!(app.filtered_len(), INLINE_PACKET_LIST_ROWS);
            assert_eq!(app.filtered_page(0, 3), [1, 2, 3]);
            app.advance_frame_query(&context);
            assert!(!app.packet_query_pending());

            app.selection = wide;
            app.rebuild_filter();
            assert!(app.packet_query_pending());
            assert_eq!(app.filtered_len(), 0);
            // An already expired deadline permits exactly one scan block.
            // Event scheduling and processor speed cannot hide a restart.
            if app.session.prepare_frame_query(&query, Instant::now()) {
                app.advance_frame_query(&context);
                completed = true;
                break;
            }
        }
        assert!(completed, "same-key wide ranges must eventually publish");
        assert!(!app.packet_query_pending());
        assert_eq!(app.filtered_len(), wide_end as usize + 1);
        assert_eq!(app.filtered_page(0, 4), [0, total as usize, 1, 2]);

        app.apply_packet_filters(filter("missing test content"));
        assert!(app.packet_query_pending());
        assert!(app.filtered_page(0, 4).is_empty());
        let other = app.frame_query(PageScope::Overall);
        assert!(!app.session.prepare_frame_query(&other, Instant::now()));
        app.selection = narrow;
        app.rebuild_filter();
        assert!(!app.packet_query_pending());
        assert_eq!(app.filtered_len(), 0);

        app.load(source::sample(), "another session".into());
        app.advance_frame_query(&context);
        assert!(!app.packet_query_pending());
        assert_eq!(app.filtered_len(), app.session.packets.len());
        assert!(app
            .filtered_page(0, 4)
            .iter()
            .all(|id| *id < app.session.packets.len()));
    }
}
