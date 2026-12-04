//! Bounded, on-demand remote workbench. SSH carries only a fixed bridge command;
//! all user-supplied values travel inside the JSON protocol.
use eframe::egui;
use serde_json::{json, Value};
use std::{
    sync::mpsc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

fn valid_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 255
        && !host.starts_with('-')
        && host
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-@".contains(&c))
}

mod download;
pub mod feed;
pub mod range_view;
mod save_dialog;
pub mod shared_view;
mod transport;
mod view;

use download::{Archive, Download, Progress, Segment};
use transport::{Client, Error, Profile, Reply};

const POLL_INTERVAL: Duration = Duration::from_secs(3);
const STALE_INTERVAL: Duration = Duration::from_secs(10);
const PAGE_LIMIT: u64 = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RowNav {
    First,
    Previous,
    Next,
    Latest,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Op {
    Hello,
    ServiceStart,
    HostInterfaces,
    Interfaces,
    Sessions { append: bool },
    Start,
    Status,
    Stop,
    Rows(RowNav),
    Packet,
    Segments,
    Download,
    Buckets { append: bool },
}

impl Op {
    fn wire(self) -> &'static str {
        match self {
            Self::Hello => "hello",
            Self::ServiceStart => "service_start",
            Self::HostInterfaces => "host_interfaces",
            Self::Interfaces => "interfaces",
            Self::Sessions { .. } => "sessions",
            Self::Start => "start",
            Self::Status => "status",
            Self::Stop => "stop",
            Self::Rows(_) => "rows",
            Self::Packet => "packet",
            Self::Segments => "segments",
            Self::Download => "export_chunk",
            Self::Buckets { .. } => "buckets",
        }
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Link {
    #[default]
    Disconnected,
    Connecting,
    Available,
    Lost,
}

#[cfg(test)]
type FixtureBridge = fn(&str, Value) -> Reply;

struct Pending {
    op: Op,
    args: Value,
}

#[derive(Default)]
struct RowPage {
    rows: Vec<Value>,
    signature: String,
    snapshot: Option<String>,
    next: Option<String>,
    cursor: Option<String>,
    previous: Vec<Option<String>>,
    latest: bool,
}

#[derive(Default)]
struct Buckets {
    counts: Vec<Value>,
    signature: String,
    next: Option<String>,
    snapshot: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RemoteCaptureStats {
    pub kernel_dropped: Option<u64>,
    pub truncated: Option<u64>,
    pub observed_uncommitted: Option<u64>,
    pub stop_reason: Option<String>,
}

pub struct Remote {
    pub open: bool,
    entered: bool,
    host: String,
    source: String,
    server: String,
    max_frames: usize,
    range_view_version: u64,
    range_bucket_protocols: bool,
    link: Link,
    last_rx: Option<Instant>,
    client: Option<Client>,
    #[cfg(test)]
    fixture_bridge: Option<FixtureBridge>,
    #[cfg(test)]
    range_fixture: Option<std::sync::Arc<dyn Fn(Value) -> Result<Value, String> + Send + Sync>>,
    pending: Option<Pending>,
    tx: mpsc::SyncSender<Reply>,
    rx: mpsc::Receiver<Reply>,
    error: Option<(Op, String)>,
    notice: Option<String>,
    profile: Profile,
    one_click: bool,
    one_click_booted: bool,
    one_click_pages: usize,
    interfaces: Vec<Value>,
    interface: String,
    sessions: Vec<Value>,
    sessions_next: Option<String>,
    session: String,
    status: Value,
    recording: Value,
    recording_checked: Option<Instant>,
    idle_checked: Option<Instant>,
    discovery: bool,
    verify: std::collections::VecDeque<String>,
    pending_start: Option<(String, String)>,
    last_poll: Instant,
    page: RowPage,
    packet: Value,
    archive: Archive,
    save_dialog: Option<save_dialog::SaveDialog>,
    save_intent: Option<Segment>,
    download: Option<Progress>,
    raw_bytes: Vec<u8>,
    field: Option<usize>,
    focus_row: Option<(usize, bool)>,
    buckets: Buckets,
    auto_buckets_attempted: bool,
    bucket_start: String,
    bucket_end: String,
    bucket_width: String,
    filter_protocol: String,
    source_ip: String,
    destination_ip: String,
    source_mac: String,
    destination_mac: String,
    row_start: String,
    row_end: String,
    relative_start: String,
    relative_end: String,
    follow_rows: bool,
}

impl Default for Remote {
    fn default() -> Self {
        let (tx, rx) = mpsc::sync_channel(1);
        Self {
            open: false,
            entered: false,
            host: String::new(),
            source: String::new(),
            server: String::new(),
            max_frames: 7,
            range_view_version: 0,
            range_bucket_protocols: false,
            link: Link::Disconnected,
            last_rx: None,
            client: None,
            #[cfg(test)]
            fixture_bridge: None,
            #[cfg(test)]
            range_fixture: None,
            pending: None,
            tx,
            rx,
            error: None,
            notice: None,
            profile: transport::initial_profile(),
            one_click: false,
            one_click_booted: false,
            one_click_pages: 0,
            interfaces: Vec::new(),
            interface: String::new(),
            sessions: Vec::new(),
            sessions_next: None,
            session: String::new(),
            status: Value::Null,
            recording: Value::Null,
            recording_checked: None,
            idle_checked: None,
            discovery: false,
            verify: Default::default(),
            pending_start: None,
            last_poll: Instant::now(),
            page: RowPage::default(),
            packet: Value::Null,
            archive: Archive::default(),
            save_dialog: None,
            save_intent: None,
            download: None,
            raw_bytes: Vec::new(),
            field: None,
            focus_row: None,
            buckets: Buckets::default(),
            auto_buckets_attempted: false,
            bucket_start: String::new(),
            bucket_end: String::new(),
            bucket_width: String::new(),
            filter_protocol: String::new(),
            source_ip: String::new(),
            destination_ip: String::new(),
            source_mac: String::new(),
            destination_mac: String::new(),
            row_start: String::new(),
            row_end: String::new(),
            relative_start: String::new(),
            relative_end: String::new(),
            follow_rows: false,
        }
    }
}

impl Remote {
    /// Concise action feedback for the shared workspace footer.
    pub fn listen_feedback(&self) -> Option<&str> {
        if self.pending_start.is_some() {
            return Some(
                if self.pending.as_ref().is_some_and(|p| p.op == Op::Start) {
                    "正在开始监听…"
                } else {
                    "开始请求结果待确认，请在来源菜单核对或重试同一请求"
                },
            );
        }
        if let Some((op, message)) = &self.error {
            if matches!(op, Op::ServiceStart | Op::Start | Op::Stop) {
                return Some(if message.contains("unit_missing") {
                    "正式监听服务尚未部署，请联系管理员"
                } else if message.contains("start_permission") {
                    "管理员尚未授予当前账号启动服务的权限"
                } else if message.contains("permission_denied") {
                    "远端服务已响应，但没有所选网卡的采集权限"
                } else if message.contains("invalid_interface") {
                    "所选网卡不可用，请重新选择"
                } else if *op == Op::ServiceStart {
                    "服务启动结果未确认，请连接并核对远端状态"
                } else if *op == Op::Stop {
                    "停止结果未确认，请在来源菜单核对远端状态"
                } else {
                    "监听未能开始，请在来源菜单查看详情"
                });
            }
        }
        if let Some(pending) = &self.pending {
            if matches!(pending.op, Op::ServiceStart | Op::Start | Op::Stop) {
                return Some("正在准备…");
            }
        }
        if self.one_click {
            return Some("正在准备…");
        }
        None
    }

    /// Compact connection and discovery status for the common workspace footer.
    /// Detailed errors remain available in the remote source controls.
    pub fn source_status(&self) -> &'static str {
        match self.link {
            Link::Connecting => "正在连接远端",
            Link::Disconnected => "远端未连接",
            Link::Lost => {
                if self
                    .error
                    .as_ref()
                    .is_some_and(|(_, message)| *message == Error::ServiceUnavailable.to_string())
                {
                    match self.profile {
                        Profile::Official => "正式远端服务不可用或尚未启动",
                        Profile::PreviewV4 => "远端预览服务不可用或尚未启动",
                    }
                } else {
                    "远端连接失效，请检查来源设置"
                }
            }
            Link::Available
                if self.discovery
                    || self
                        .pending
                        .as_ref()
                        .is_some_and(|p| matches!(p.op, Op::Interfaces | Op::Sessions { .. })) =>
            {
                "已连接，正在读取远端会话"
            }
            Link::Available
                if self
                    .error
                    .as_ref()
                    .is_some_and(|(op, _)| matches!(op, Op::Interfaces | Op::Sessions { .. })) =>
            {
                "远端会话读取失败，请查看来源设置"
            }
            Link::Available if self.sessions.is_empty() && self.session.is_empty() => {
                "已连接，暂无远端会话"
            }
            Link::Available if self.session.is_empty() => "已连接，请选择远端会话",
            Link::Available => "远端已连接",
        }
    }

    /// The selected identity persists across a temporary disconnect so the
    /// analyzer can keep the already committed view without misattribution.
    pub fn selected_source(&self) -> Option<(feed::SourceId, u64, bool)> {
        if self.session.is_empty()
            || self.status["session_id"].as_str() != Some(self.session.as_str())
        {
            return None;
        }
        let count = unsigned(&self.status["packets"])?;
        let interface = self.status["interface"].as_str()?.to_owned();
        let profile = match self.profile {
            Profile::Official => "正式",
            Profile::PreviewV4 => "v4 预览",
        };
        Some((
            feed::SourceId {
                host: self.source.clone(),
                profile,
                session: self.session.clone(),
                interface,
            },
            count,
            self.link == Link::Available,
        ))
    }
    /// Last observed bounds for the identified session, inclusive. A stale
    /// disconnected status is not a fresh server confirmation.
    pub fn selected_time_bounds(&self) -> Option<(u64, u64)> {
        let (_, count, _) = self.selected_source()?;
        if count == 0 {
            return None;
        }
        let first = unsigned(&self.status["first_ns"])?;
        let last = unsigned(&self.status["last_ns"])?;
        (last >= first).then_some((first, last))
    }

    /// The last observed selected-session state. A disconnected connection
    /// makes its freshness uncertain, as reported separately by selected_source.
    pub fn selected_source_state(&self) -> Option<&str> {
        self.selected_source()?;
        self.status["state"].as_str()
    }

    pub fn selected_source_finished(&self) -> Option<bool> {
        match self.selected_source_state()? {
            "running" | "stopping" => Some(false),
            "stopped" | "failed" | "interrupted" => Some(true),
            _ => None,
        }
    }

    /// Statistics belong only to the selected, identified terminal session.
    pub(crate) fn selected_terminal_capture_stats(&self) -> Option<RemoteCaptureStats> {
        let (source, _, available) = self.selected_source()?;
        if !available
            || source.host.is_empty()
            || source.interface.is_empty()
            || self.selected_source_finished() != Some(true)
        {
            return None;
        }
        Some(RemoteCaptureStats {
            kernel_dropped: unsigned(&self.status["kernel_dropped"]),
            truncated: unsigned(&self.status["truncated"]),
            observed_uncommitted: unsigned(&self.status["observed_uncommitted"]),
            stop_reason: string(&self.status["stop_reason"]),
        })
    }

    /// Capability is advertised by the currently connected agent; absence is
    /// an explicit signal to keep the legacy full-frame source.
    pub fn supports_range_view(&self) -> bool {
        self.link == Link::Available && self.range_view_version == 1
    }

    pub fn start_range_view(&self) -> Result<range_view::RangeView, String> {
        let (source, _, connected) = self.selected_source().ok_or("未选择有效远端会话")?;
        if !connected {
            return Err("远端连接未建立".into());
        }
        if !self.supports_range_view() {
            return Err("远端不支持按视窗查询；请使用兼容读取".into());
        }
        #[cfg(test)]
        if let Some(rpc) = &self.range_fixture {
            return range_view::RangeView::mock_with_protocols(
                source,
                std::sync::Arc::clone(rpc),
                self.range_bucket_protocols,
            );
        }
        range_view::RangeView::new(source, self.profile, self.range_bucket_protocols)
    }

    /// Synthetic selected source for Analyzer tests; no SSH is ever launched.
    #[cfg(test)]
    pub(crate) fn test_range_source(
        status: Value,
        rpc: Option<std::sync::Arc<dyn Fn(Value) -> Result<Value, String> + Send + Sync>>,
    ) -> Result<Self, String> {
        fn refuse_network(_: &str, _: Value) -> Reply {
            Err(Error::Transport("test fixture has no legacy agent".into()))
        }
        let session = status["session_id"]
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or("test session_id missing")?
            .to_owned();
        let rpc = rpc.unwrap_or_else(|| {
            std::sync::Arc::new(|_| Err("test range response unavailable".into()))
        });
        let range_bucket_protocols = unsigned(&status["range_bucket_protocols"]) == Some(1);
        let remote = Self {
            range_bucket_protocols,
            source: "capture-host".into(),
            host: "capture-host".into(),
            session,
            status,
            link: Link::Available,
            entered: true,
            open: true,
            range_view_version: 1,
            fixture_bridge: Some(refuse_network),
            range_fixture: Some(rpc),
            ..Self::default()
        };
        remote
            .selected_source()
            .ok_or("test source status invalid")?;
        Ok(remote)
    }

    /// `resume_after` must equal the number of frames already committed to
    /// this exact identity; zero creates a fresh view.
    pub fn start_feed(
        &self,
        ctx: &egui::Context,
        resume_after: u64,
    ) -> Result<feed::RemoteFeed, String> {
        let (id, count, connected) = self.selected_source().ok_or("未选择有效远端会话")?;
        if !connected {
            return Err("远端连接未建立".into());
        }
        if resume_after > count {
            return Err("本地帧数超过远端已提交范围".into());
        }
        feed::RemoteFeed::start(
            id,
            self.profile,
            count,
            resume_after,
            self.max_frames,
            ctx.clone(),
        )
    }
    fn ready(&self) -> bool {
        self.link == Link::Available && self.pending.is_none()
    }

    fn request(&mut self, op: Op, args: Value, ctx: &egui::Context) -> bool {
        if self.pending.is_some() || (op != Op::Hello && self.link != Link::Available) {
            return false;
        }
        if self
            .error
            .as_ref()
            .is_some_and(|(failed, _)| failed.wire() == op.wire())
        {
            self.error = None;
        }
        let mut request = args.clone();
        request["v"] = json!(1);
        request["id"] = json!("1");
        request["op"] = json!(op.wire());
        match self.submit(request, ctx) {
            Ok(()) => {
                self.pending = Some(Pending { op, args });
                true
            }
            Err(error) => {
                if matches!(error, Error::Transport(_)) {
                    self.lose_link();
                }
                self.error = Some((op, error.to_string()));
                false
            }
        }
    }

    fn submit(&mut self, request: Value, ctx: &egui::Context) -> Result<(), Error> {
        #[cfg(test)]
        if let Some(bridge) = self.fixture_bridge {
            self.tx.try_send(bridge(&self.source, request)).unwrap();
            ctx.request_repaint();
            return Ok(());
        }
        let reply = self.tx.clone();
        let wake = ctx.clone();
        self.client()?
            .submit(request, reply, move || wake.request_repaint())
    }

    fn client(&mut self) -> Result<&Client, Error> {
        if self.client.is_none() {
            self.client = Some(Client::new(self.source.clone(), self.profile)?);
        }
        Ok(self.client.as_ref().unwrap())
    }

    fn start_download(
        &mut self,
        segment: Segment,
        destination: std::path::PathBuf,
        ctx: &egui::Context,
    ) {
        if !self.ready() || self.session.is_empty() {
            return;
        }
        let destination = if destination.extension().is_none() {
            destination.with_extension("pcap")
        } else if destination
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("pcap"))
        {
            destination
        } else {
            self.error = Some((Op::Download, "请选择 .pcap 文件名".into()));
            return;
        };
        let task = Download::new(self.session.clone(), segment, destination);
        let progress = task.progress.clone();
        let reply = self.tx.clone();
        let wake = ctx.clone();
        let result = self
            .client()
            .and_then(|client| client.submit_download(task, reply, move || wake.request_repaint()));
        match result {
            Ok(()) => {
                self.pending = Some(Pending {
                    op: Op::Download,
                    args: Value::Null,
                });
                self.download = Some(progress);
                self.error = None;
                self.notice = None;
            }
            Err(error) => {
                if matches!(error, Error::Transport(_)) {
                    self.lose_link();
                }
                self.error = Some((Op::Download, error.to_string()));
            }
        }
    }

    fn lose_link(&mut self) {
        self.link = Link::Lost;
        self.client = None;
        self.save_dialog = None;
        self.save_intent = None;
        self.discovery = false;
        self.verify.clear();
        self.follow_rows = false;
    }

    fn connect(&mut self, ctx: &egui::Context) {
        if self.pending.is_some() {
            return;
        }
        let host = self.host.trim().to_owned();
        if !valid_host(&host) {
            self.error = Some((Op::Hello, "SSH 主机别名格式无效".into()));
            return;
        }
        if self.source != host && self.pending_start.is_some() {
            self.error = Some((
                Op::Hello,
                format!("请先核对 {} 的开始请求，再切换主机", self.source),
            ));
            return;
        }
        if self.source != host {
            let open = self.open;
            let entered = self.entered;
            let profile = self.profile;
            let one_click = self.one_click;
            let one_click_booted = self.one_click_booted;
            #[cfg(test)]
            let fixture_bridge = self.fixture_bridge;
            #[cfg(test)]
            let range_fixture = self.range_fixture.clone();
            *self = Self {
                open,
                entered,
                #[cfg(test)]
                fixture_bridge,
                #[cfg(test)]
                range_fixture,
                host: host.clone(),
                source: host,
                profile,
                one_click,
                one_click_booted,
                ..Self::default()
            };
        }
        self.link = Link::Connecting;
        self.client = None;
        self.recording_checked = None;
        self.idle_checked = None;
        self.error = None;
        self.notice = None;
        if !self.request(Op::Hello, json!({}), ctx) {
            self.lose_link();
        }
    }

    fn disconnect(&mut self) {
        if matches!(self.link, Link::Available | Link::Connecting) {
            self.link = Link::Disconnected;
            self.client = None;
            self.save_dialog = None;
            self.save_intent = None;
            self.discovery = false;
            self.verify.clear();
            self.follow_rows = false;
            self.error = None;
            self.notice = match self.pending.as_ref().map(|p| p.op) {
                Some(Op::ServiceStart) => Some("启动结果未确认；请重新连接检查服务状态".into()),
                Some(Op::Start) => Some("录制请求结果待确认；请重新连接核对原会话".into()),
                _ => None,
            };
            self.one_click = false;
        }
    }

    fn start_isolated_service(&mut self, _ctx: &egui::Context) {
        self.one_click = false;
        self.error = Some((Op::ServiceStart, "请先在远端自行启动代理服务".into()));
    }

    fn read_host_interfaces(&mut self, ctx: &egui::Context) {
        if self.pending.is_some() || self.profile != Profile::Official || !valid_host(&self.source)
        {
            return;
        }
        #[cfg(test)]
        if let Some(bridge) = self.fixture_bridge {
            self.pending = Some(Pending {
                op: Op::HostInterfaces,
                args: Value::Null,
            });
            self.tx
                .try_send(bridge(
                    &self.source,
                    json!({"v":1,"id":"1","op":"host_interfaces"}),
                ))
                .unwrap();
            return;
        }
        let reply = self.tx.clone();
        let wake = ctx.clone();
        match self
            .client()
            .and_then(|c| c.submit_host_interfaces(reply, move || wake.request_repaint()))
        {
            Ok(()) => {
                self.pending = Some(Pending {
                    op: Op::HostInterfaces,
                    args: Value::Null,
                })
            }
            Err(e) => self.error = Some((Op::HostInterfaces, e.to_string())),
        }
    }

    fn begin_listening(&mut self, ctx: &egui::Context) {
        if self.pending.is_some()
            || self.pending_start.is_some()
            || self.one_click
            || self.profile != Profile::Official
            || !valid_host(&self.source)
            || self.host.trim() != self.source
            || self.link != Link::Available
            || !self.interfaces.iter().any(|x| {
                x["supported"] == true && x["name"].as_str() == Some(self.interface.as_str())
            })
        {
            return;
        }
        if self
            .error
            .as_ref()
            .is_some_and(|(op, _)| matches!(op, Op::Start | Op::ServiceStart))
        {
            self.error = None;
        }
        self.one_click = true;
        self.one_click_booted = false;
        self.one_click_pages = 0;
        if self.link == Link::Available {
            self.discover(ctx);
        } else {
            self.start_isolated_service(ctx);
        }
    }

    fn poll(&mut self, ctx: &egui::Context) {
        if let Ok(result) = self.rx.try_recv() {
            if let Some(request) = self.pending.take() {
                // SSH requests already sent can complete independently of viewing.
                // Keep the old view and reconcile mutations on the next connection.
                if request.op == Op::Download
                    || request.op == Op::HostInterfaces
                    || self.link == Link::Available
                    || (self.link == Link::Connecting
                        && matches!(request.op, Op::Hello | Op::ServiceStart))
                {
                    self.receive(request, result, ctx);
                }
            }
        }
    }

    fn receive(&mut self, request: Pending, result: Reply, ctx: &egui::Context) {
        let op = request.op;
        if op == Op::HostInterfaces {
            match result {
                Ok(v) if v["interfaces"].is_array() => {
                    self.interfaces = array(&v["interfaces"]);
                    self.interface.clear();
                    self.notice = Some("远端服务尚未就绪；请选择接口后开始监听".into());
                }
                Ok(_) => self.error = Some((op, "远端接口列表不完整".into())),
                Err(e) => self.error = Some((op, e.to_string())),
            }
            return;
        }
        if op == Op::ServiceStart {
            self.client = None;
            self.link = Link::Disconnected;
            match result {
                Ok(_) => self.connect(ctx),
                Err(error) => {
                    self.one_click = false;
                    self.error = Some((op, error.to_string()));
                    self.notice = Some("请重新连接检查远端状态，避免重复启动".into());
                }
            }
            return;
        }
        if op == Op::Download {
            self.download = None;
            match result {
                Ok(value) => {
                    self.notice = Some(format!(
                        "已保存 {} · {} B",
                        s(&value["filename"]),
                        s(&value["bytes"])
                    ))
                }
                Err(Error::Cancelled) => self.notice = Some("片段下载已取消".into()),
                Err(error) => {
                    if matches!(error, Error::Transport(_)) && self.link == Link::Available {
                        self.lose_link();
                    }
                    self.error = Some((op, error.to_string()));
                }
            }
            return;
        }
        let target = request.args["session_id"].as_str().unwrap_or_default();
        let v = match result {
            Ok(v) => {
                self.last_rx = Some(Instant::now());
                v
            }
            Err(Error::ServiceUnavailable) => {
                self.lose_link();
                self.error = Some((op, Error::ServiceUnavailable.to_string()));
                if op == Op::Hello
                    && self.one_click
                    && !self.one_click_booted
                    && self.profile == Profile::PreviewV4
                {
                    self.start_isolated_service(ctx);
                } else if op == Op::Hello && self.profile == Profile::Official && !self.one_click {
                    self.read_host_interfaces(ctx);
                } else {
                    self.one_click = false;
                    if op == Op::Start && self.pending_start.is_some() {
                        self.connect(ctx);
                        self.notice = Some("录制请求结果待确认，正在核对原会话".into());
                    }
                }
                return;
            }
            Err(error @ (Error::Transport(_) | Error::Cancelled)) => {
                self.lose_link();
                self.one_click = false;
                self.error = Some((op, error.to_string()));
                if op == Op::Start
                    && self.pending_start.is_some()
                    && !matches!(error, Error::Cancelled)
                {
                    self.connect(ctx);
                    self.notice = Some("录制请求结果待确认，正在核对原会话".into());
                }
                return;
            }
            Err(error @ (Error::InvalidRequest(_) | Error::LocalIo(_))) => {
                self.one_click = false;
                self.error = Some((op, error.to_string()));
                return;
            }
            Err(error @ Error::Remote { .. }) => {
                self.last_rx = Some(Instant::now());
                if op == Op::Start
                    && matches!(&error, Error::Remote { code, .. } if code == "permission_denied" || code == "invalid_interface")
                {
                    self.one_click = false;
                    self.pending_start = None;
                    self.error = Some((op, error.to_string()));
                    return;
                }
                if self.one_click && op == Op::Status {
                    self.one_click = false;
                    self.discovery = false;
                    self.error = Some((op, error.to_string()));
                    return;
                }
                if op == Op::Start {
                    self.one_click = false;
                }
                if self.one_click && !matches!(op, Op::Start | Op::Status) {
                    self.one_click = false;
                    self.discovery = false;
                    self.error = Some((op, error.to_string()));
                    return;
                }
                // A valid error response confirms the bridge. An absent session can
                // also resolve a previously selected ID after a service restart.
                if op == Op::Status
                    && matches!(&error, Error::Remote { code, .. } if code == "not_found")
                {
                    if self.session == target {
                        self.select_session("");
                        self.notice = Some("原会话在远端已不可用".into());
                    }
                    if self.recording["session_id"].as_str() == Some(target) {
                        self.recording = Value::Null;
                        self.recording_checked = None;
                    }
                    if self
                        .pending_start
                        .as_ref()
                        .is_some_and(|(_, id)| id == target)
                    {
                        self.notice = Some("远端未找到上次开始请求，可用同一会话编号重试".into());
                    }
                } else {
                    self.error = Some((op, error.to_string()));
                }
                match op {
                    Op::Hello => self.lose_link(),
                    Op::Interfaces => {
                        self.request(Op::Sessions { append: false }, json!({"limit":32}), ctx);
                    }
                    Op::Sessions { append: false } if self.discovery => {
                        self.continue_discovery(ctx)
                    }
                    Op::Status if self.discovery => self.continue_discovery(ctx),
                    Op::Start => self.request_status(target, ctx),
                    Op::Rows(_) => self.follow_rows = false,
                    _ => {}
                }
                return;
            }
        };
        if op == Op::Hello
            && self.profile == Profile::PreviewV4
            && v["capture_interfaces"] != json!(["pa21a"])
        {
            self.lose_link();
            self.one_click = false;
            self.error = Some((op, "v4 预览未确认唯一隔离接口 pa21a，未开始录制".into()));
            return;
        }
        if matches!(op, Op::Start | Op::Status | Op::Stop)
            && (target.is_empty()
                || v["session_id"].as_str() != Some(target)
                || (matches!(op, Op::Start | Op::Status)
                    && self.pending_start.as_ref().is_some_and(|(iface, id)| {
                        id == target && v["interface"].as_str() != Some(iface.as_str())
                    }))
                || (self.profile == Profile::PreviewV4 && v["interface"] != "pa21a"))
        {
            self.one_click = false;
            self.discovery = false;
            self.recording_checked = None;
            self.error = Some((op, "远端返回的会话或接口不匹配；录制结果待核对".into()));
            if matches!(op, Op::Start | Op::Stop) && !target.is_empty() {
                self.request_status(target, ctx);
            }
            return;
        }
        match op {
            Op::ServiceStart | Op::HostInterfaces => {
                unreachable!("handled before ordinary RPC replies")
            }
            Op::Hello => {
                self.link = Link::Available;
                self.server = string(&v["host"]).unwrap_or_default();
                self.range_view_version = unsigned(&v["range_view"]).unwrap_or(0);
                self.range_bucket_protocols = unsigned(&v["range_bucket_protocols"]) == Some(1);
                self.max_frames = unsigned(&v["max_frames"])
                    .and_then(|n| usize::try_from(n).ok())
                    .filter(|n| *n > 0)
                    .unwrap_or(7)
                    .min(128);
                self.discover(ctx);
            }
            Op::Interfaces => {
                if self.one_click && !v["interfaces"].is_array() {
                    self.one_click = false;
                    self.discovery = false;
                    self.error = Some((op, "远端接口列表不完整，未开始录制".into()));
                    return;
                }
                self.interfaces = array(&v["interfaces"]);
                if self.profile == Profile::PreviewV4 {
                    self.interfaces.retain(|x| x["name"] == "pa21a");
                }
                if !self.interfaces.iter().any(|x| {
                    x["supported"] == true && x["name"].as_str() == Some(self.interface.as_str())
                }) {
                    self.interface.clear();
                }
                self.request(Op::Sessions { append: false }, json!({"limit":32}), ctx);
            }
            Op::Sessions { append } => {
                if self.one_click {
                    let valid = v["sessions"].as_array().is_some_and(|items| {
                        items.iter().all(|item| {
                            item["session_id"].as_str().is_some_and(|id| !id.is_empty())
                                && matches!(
                                    item["state"].as_str(),
                                    Some(
                                        "running"
                                            | "stopping"
                                            | "stopped"
                                            | "failed"
                                            | "interrupted"
                                    )
                                )
                        })
                    }) && v.get("next_after_session_id").is_some_and(|cursor| {
                        cursor.is_null() || cursor.as_str().is_some_and(|s| !s.is_empty())
                    });
                    if !valid {
                        self.one_click = false;
                        self.discovery = false;
                        self.error = Some((op, "远端会话状态不完整，未开始录制".into()));
                        return;
                    }
                    self.one_click_pages += 1;
                }
                let incoming = array(&v["sessions"]);
                if !append {
                    self.sessions.clear();
                }
                for entry in &incoming {
                    let pending_id = self.pending_start.as_ref().map(|(_, id)| id.as_str());
                    if !(self.discovery
                        && entry["session_id"].as_str() == pending_id
                        && pending_id.is_some())
                    {
                        self.observe_session(entry, false);
                    }
                }
                for entry in incoming {
                    self.upsert_session(&entry);
                }
                self.sessions_next = string(&v["next_after_session_id"]);
                if self.sessions_next.is_none() && !is_active(&self.recording) {
                    self.idle_checked = Some(Instant::now());
                }
                if self.one_click && self.sessions_next.is_some() {
                    let cursor = self.sessions_next.clone().unwrap();
                    let previous = request.args["after_session_id"].as_str().unwrap_or("");
                    if self.one_click_pages >= 8 || cursor.as_str() <= previous {
                        self.one_click = false;
                        self.discovery = false;
                        self.error = Some((op, "远端会话列表未完整读取，未开始录制".into()));
                    } else {
                        self.request(
                            Op::Sessions { append: true },
                            json!({"limit":32,"after_session_id":cursor}),
                            ctx,
                        );
                    }
                } else if self.one_click && self.discovery {
                    self.continue_discovery(ctx);
                } else if !append && self.discovery {
                    self.continue_discovery(ctx);
                } else if self.session.is_empty() {
                    self.select_preferred_session();
                }
            }
            Op::Start | Op::Status | Op::Stop => {
                let resolves_start = matches!(op, Op::Start | Op::Status)
                    && self
                        .pending_start
                        .as_ref()
                        .is_some_and(|(_, id)| id == target);
                if resolves_start
                    && matches!(
                        self.notice.as_deref(),
                        Some(
                            "正在开始 v4 隔离录制"
                                | "正在开始监听…"
                                | "录制请求结果待确认，正在核对原会话"
                        )
                    )
                {
                    self.notice = None;
                }
                let following = self.follow_rows && self.packet.is_null() && self.session == target;
                self.observe_session(&v, op == Op::Start);
                self.upsert_session(&v);
                if op == Op::Start {
                    self.pending_start = None;
                    self.one_click = false;
                }
                if op == Op::Status && self.discovery {
                    self.continue_discovery(ctx);
                } else if matches!(op, Op::Stop | Op::Status)
                    && following
                    && self.page.snapshot.as_deref() != v["packets"].as_str()
                {
                    self.query_rows(RowNav::Latest, ctx);
                }
            }
            Op::Rows(nav) => {
                match nav {
                    RowNav::First | RowNav::Latest => self.page.previous.clear(),
                    RowNav::Next => {
                        if self.page.previous.len() == 128 {
                            self.page.previous.remove(0);
                        }
                        self.page.previous.push(self.page.cursor.clone());
                    }
                    RowNav::Previous => {
                        self.page.previous.pop();
                    }
                }
                self.page.rows = array(&v["rows"]);
                self.page.next = string(&v["next_after_id"]);
                self.page.snapshot = string(&v["snapshot_last_id"]);
                self.page.cursor = string(&request.args["after_id"]);
                self.page.signature = self.row_signature();
                if matches!(nav, RowNav::First | RowNav::Latest) {
                    self.page.latest = nav == RowNav::Latest;
                }
                self.focus_row = None;
                if !self.packet.is_null()
                    && !self
                        .page
                        .rows
                        .iter()
                        .any(|row| row["packet_id"] == self.packet["row"]["packet_id"])
                {
                    self.clear_packet();
                }
            }
            Op::Packet => {
                self.raw_bytes = hex_bytes(v["raw_hex"].as_str().unwrap_or_default());
                self.packet = v;
                self.field = None;
            }
            Op::Segments => match Archive::from_reply(&v) {
                Ok(archive) => self.archive = archive,
                Err(error) => {
                    self.lose_link();
                    self.error = Some((op, error.to_string()));
                }
            },
            Op::Download => unreachable!("download reply handled above"),
            Op::Buckets { append } => {
                if !append {
                    self.buckets = Buckets {
                        signature: self.bucket_signature(),
                        ..Buckets::default()
                    };
                }
                for item in array(&v["buckets"]) {
                    if let Some(old) = self
                        .buckets
                        .counts
                        .iter_mut()
                        .find(|old| old["start_ns"] == item["start_ns"])
                    {
                        old["count"] =
                            json!(number(&old["count"]).saturating_add(number(&item["count"])));
                    } else if self.buckets.counts.len() < 256 {
                        self.buckets.counts.push(item);
                    }
                }
                self.buckets.next = string(&v["next_after_id"]);
                self.buckets.snapshot = string(&v["snapshot_last_id"]);
            }
        }
    }

    fn discover(&mut self, ctx: &egui::Context) {
        if self.request(Op::Interfaces, json!({}), ctx) {
            self.discovery = true;
            self.idle_checked = None;
            self.verify.clear();
            // Keep pinned session IDs even when the refreshed first page doesn't contain them.
            for id in [
                self.pending_start.as_ref().map(|(_, id)| id.as_str()),
                self.recording["session_id"]
                    .as_str()
                    .filter(|_| is_active(&self.recording)),
                Some(self.session.as_str()).filter(|id| !id.is_empty()),
            ]
            .into_iter()
            .flatten()
            {
                if !self.verify.iter().any(|existing| existing == id) {
                    self.verify.push_back(id.to_owned());
                }
            }
        }
    }

    fn continue_discovery(&mut self, ctx: &egui::Context) {
        if let Some(id) = self.verify.pop_front() {
            self.request_status(&id, ctx);
            return;
        }
        self.discovery = false;
        if self.one_click {
            self.one_click = false;
            if self.pending_start.is_some() {
                self.notice = Some("上次录制请求仍待确认；不会重复开始".into());
                return;
            }
            if is_active(&self.recording) {
                if let Some(id) = string(&self.recording["session_id"]) {
                    self.select_session(&id);
                    self.notice = Some("已打开现有远端录制".into());
                    self.request_status(&id, ctx);
                }
                return;
            }
            let desired = if self.profile == Profile::PreviewV4 {
                "pa21a".to_owned()
            } else {
                self.interface.clone()
            };
            if !self
                .interfaces
                .iter()
                .any(|x| x["name"].as_str() == Some(desired.as_str()) && x["supported"] == true)
            {
                self.error = Some((Op::Interfaces, "所选接口不可用，未开始监听".into()));
                return;
            }
            let n = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            let id = format!("gui-{}-{n}", std::process::id());
            if self.request(
                Op::Start,
                json!({"interface":desired, "session_id":id}),
                ctx,
            ) {
                self.pending_start = Some((desired, id));
                self.notice = Some("正在开始监听…".into());
            }
            return;
        }
        if self.session.is_empty() {
            self.select_preferred_session();
        }
        if !self.supports_range_view()
            && self.page.snapshot.is_none()
            && number(&self.status["packets"]) > 0
        {
            self.query_rows(RowNav::First, ctx);
        }
    }

    fn select_preferred_session(&mut self) {
        let preferred = if is_active(&self.recording) {
            string(&self.recording["session_id"])
        } else {
            self.sessions
                .iter()
                .max_by_key(|item| number(&item["started_ns"]))
                .and_then(|item| string(&item["session_id"]))
        };
        if let Some(id) = preferred {
            self.select_session(&id);
        }
    }

    fn select_session(&mut self, id: &str) {
        if self.session == id {
            return;
        }
        self.session = id.into();
        self.status = Value::Null;
        self.page = RowPage::default();
        self.archive = Archive::default();
        self.focus_row = None;
        self.clear_packet();
        self.buckets = Buckets::default();
        self.auto_buckets_attempted = false;
        self.bucket_start.clear();
        self.bucket_end.clear();
        self.bucket_width.clear();
        self.row_start.clear();
        self.row_end.clear();
        self.relative_start.clear();
        self.relative_end.clear();
        self.follow_rows = false;
        if let Some(status) = self
            .sessions
            .iter()
            .chain(std::iter::once(&self.recording))
            .find(|item| item["session_id"].as_str() == Some(id))
            .cloned()
        {
            self.set_status(&status);
        }
    }

    fn set_status(&mut self, v: &Value) {
        if self
            .page
            .snapshot
            .as_deref()
            .and_then(|s| s.parse::<u64>().ok())
            .zip(unsigned(&v["packets"]))
            .is_some_and(|(snapshot, committed)| snapshot > committed)
        {
            self.page = RowPage::default();
            self.clear_packet();
            self.buckets = Buckets::default();
            self.notice = Some("远端已提交帧数少于原快照，请重新查询".into());
        }
        self.status = v.clone();
        if self.bucket_start.is_empty()
            && self.bucket_end.is_empty()
            && self.bucket_width.is_empty()
        {
            if let Some((first, last)) = unsigned(&v["first_ns"]).zip(unsigned(&v["last_ns"])) {
                let span = last.saturating_sub(first).saturating_add(1);
                self.bucket_start = first.to_string();
                self.bucket_end = (u128::from(last) + 1).to_string();
                self.bucket_width = span.div_ceil(64).to_string();
            }
        }
    }

    fn observe_session(&mut self, v: &Value, select: bool) {
        let Some(id) = v["session_id"].as_str() else {
            return;
        };
        self.verify.retain(|probe| probe != id);
        let matched_start = self
            .pending_start
            .as_ref()
            .is_some_and(|(_, pending_id)| pending_id == id);
        if matched_start {
            self.pending_start = None;
        }
        if is_active(v) || self.recording["session_id"].as_str() == Some(id) {
            self.recording = v.clone();
            self.recording_checked = Some(Instant::now());
            self.last_poll = Instant::now();
            if is_active(v) {
                self.idle_checked = None;
            } else {
                self.idle_checked = Some(Instant::now());
            }
        }
        if select || matched_start {
            self.select_session(id);
        }
        if self.session == id {
            if !is_active(v) {
                self.follow_rows = false;
            }
            self.set_status(v);
        }
    }

    fn upsert_session(&mut self, v: &Value) {
        let Some(id) = v["session_id"].as_str() else {
            return;
        };
        if let Some(item) = self
            .sessions
            .iter_mut()
            .find(|item| item["session_id"].as_str() == Some(id))
        {
            *item = v.clone();
        } else {
            if self.sessions.len() == 256 {
                self.sessions.remove(0);
            }
            self.sessions.push(v.clone());
        }
    }

    fn request_status(&mut self, id: &str, ctx: &egui::Context) {
        self.request(Op::Status, json!({"session_id":id}), ctx);
    }

    fn schedule(&mut self, ctx: &egui::Context) {
        if !self.open {
            return;
        }
        if self.ready() && is_active(&self.recording) && self.last_poll.elapsed() >= POLL_INTERVAL {
            if let Some(id) = string(&self.recording["session_id"]) {
                self.last_poll = Instant::now();
                self.request_status(&id, ctx);
            }
        }
        if self.pending.is_none() {
            if let Some(last_rx) = self.last_rx {
                let delay = if self.link == Link::Available && is_active(&self.recording) {
                    POLL_INTERVAL
                        .saturating_sub(self.last_poll.elapsed())
                        .min(Duration::from_secs(1))
                } else {
                    match last_rx.elapsed().as_secs() {
                        0..=59 => Duration::from_secs(1),
                        60..=3599 => Duration::from_secs(60),
                        _ => Duration::from_secs(3600),
                    }
                };
                ctx.request_repaint_after(delay);
            }
        }
    }

    fn clear_packet(&mut self) {
        self.packet = Value::Null;
        self.raw_bytes.clear();
        self.field = None;
    }

    fn query_rows(&mut self, nav: RowNav, ctx: &egui::Context) {
        if !self.ready() || self.session.is_empty() {
            return;
        }
        let mut args = json!({"session_id":self.session,"limit":PAGE_LIMIT});
        self.apply_row_filter(&mut args);
        match nav {
            RowNav::Previous | RowNav::Next => {
                if self.page.signature != self.row_signature() {
                    return;
                }
                let cursor = if nav == RowNav::Previous {
                    let Some(cursor) = self.page.previous.last() else {
                        return;
                    };
                    cursor.as_ref()
                } else {
                    let Some(cursor) = &self.page.next else {
                        return;
                    };
                    Some(cursor)
                };
                if let Some(cursor) = cursor {
                    args["after_id"] = json!(cursor);
                }
                if let Some(snapshot) = &self.page.snapshot {
                    args["through_id"] = json!(snapshot);
                }
            }
            RowNav::Latest => {
                let Some(count) = unsigned(&self.status["packets"]) else {
                    return;
                };
                args["after_id"] = json!(count.saturating_sub(PAGE_LIMIT).to_string());
                args["through_id"] = json!(count.to_string());
            }
            RowNav::First => {}
        }
        if nav != RowNav::Latest {
            self.follow_rows = false;
        }
        self.request(Op::Rows(nav), args, ctx);
    }

    fn query_buckets(&mut self, append: bool, ctx: &egui::Context) {
        let mut args = json!({
            "session_id":self.session,"start_ns":self.bucket_start,
            "end_ns":self.bucket_end,"width_ns":self.bucket_width
        });
        if append {
            if self.buckets.signature != self.bucket_signature() {
                return;
            }
            let Some(cursor) = &self.buckets.next else {
                return;
            };
            args["after_id"] = json!(cursor);
            if let Some(snapshot) = &self.buckets.snapshot {
                args["through_id"] = json!(snapshot);
            }
        }
        self.request(Op::Buckets { append }, args, ctx);
    }

    fn apply_row_filter(&self, req: &mut Value) {
        if !self.row_start.trim().is_empty() {
            req["start_ns"] = json!(self.row_start.trim());
        }
        if !self.row_end.trim().is_empty() {
            req["end_ns"] = json!(self.row_end.trim());
        }
        let mut filter = serde_json::Map::new();
        for (key, value) in [
            ("protocol", &self.filter_protocol),
            ("source_ip", &self.source_ip),
            ("destination_ip", &self.destination_ip),
            ("source_mac", &self.source_mac),
            ("destination_mac", &self.destination_mac),
        ] {
            if !value.trim().is_empty() {
                filter.insert(key.into(), json!(value.trim()));
            }
        }
        if !filter.is_empty() {
            req["filter"] = Value::Object(filter);
        }
    }

    fn row_signature(&self) -> String {
        [
            self.session.as_str(),
            &self.row_start,
            &self.row_end,
            &self.filter_protocol,
            &self.source_ip,
            &self.destination_ip,
            &self.source_mac,
            &self.destination_mac,
        ]
        .map(str::trim)
        .join("\0")
    }

    fn bucket_signature(&self) -> String {
        [
            self.session.as_str(),
            &self.bucket_start,
            &self.bucket_end,
            &self.bucket_width,
        ]
        .join("\0")
    }

    fn set_relative_range(&mut self) -> Result<(), String> {
        let convert = |input: &str| -> Result<String, String> {
            if input.trim().is_empty() {
                return Ok(String::new());
            }
            let base = unsigned(&self.status["first_ns"]).ok_or("会话尚无带时间戳的包")?;
            let offset = relative_ns(input).ok_or("相对时间应为非负秒数，最多九位小数")?;
            Ok(base
                .checked_add(offset)
                .ok_or("相对时间超出范围")?
                .to_string())
        };
        let start = convert(&self.relative_start)?;
        let end = convert(&self.relative_end)?;
        if let (Ok(start), Ok(end)) = (start.parse::<u64>(), end.parse::<u64>()) {
            if start >= end {
                return Err("结束时间必须大于起始时间".into());
            }
        }
        self.row_start = start;
        self.row_end = end;
        Ok(())
    }
}

fn is_active(v: &Value) -> bool {
    matches!(v["state"].as_str(), Some("running" | "stopping"))
}

fn unsigned(v: &Value) -> Option<u64> {
    v.as_u64()
        .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
}

fn hex_bytes(hex: &str) -> Vec<u8> {
    if !hex.is_ascii() || hex.len() % 2 != 0 {
        return Vec::new();
    }
    (0..hex.len())
        .step_by(2)
        .map(|n| u8::from_str_radix(&hex[n..n + 2], 16).ok())
        .collect::<Option<_>>()
        .unwrap_or_default()
}
fn array(v: &Value) -> Vec<Value> {
    v.as_array().cloned().unwrap_or_default()
}
fn string(v: &Value) -> Option<String> {
    v.as_str().map(str::to_owned)
}
fn s(v: &Value) -> String {
    if v.is_null() {
        "未知".into()
    } else if let Some(v) = v.as_str() {
        v.to_owned()
    } else {
        v.to_string()
    }
}

fn relative_label(base: &Value, time: &Value) -> String {
    match (
        base.as_str().and_then(|s| s.parse::<u64>().ok()),
        time.as_str().and_then(|s| s.parse::<u64>().ok()),
    ) {
        (Some(base), Some(time)) if time >= base => {
            let delta = time - base;
            format!(
                "+{}.{:06} 秒",
                delta / 1_000_000_000,
                delta % 1_000_000_000 / 1_000
            )
        }
        _ => format!("{} ns", s(time)),
    }
}
fn relative_ns(input: &str) -> Option<u64> {
    let input = input.trim();
    let (whole, frac) = input.split_once('.').unwrap_or((input, ""));
    if whole.is_empty()
        || !whole.bytes().all(|c| c.is_ascii_digit())
        || frac.len() > 9
        || !frac.bytes().all(|c| c.is_ascii_digit())
    {
        return None;
    }
    let seconds = whole.parse::<u64>().ok()?.checked_mul(1_000_000_000)?;
    let fraction = if frac.is_empty() {
        0
    } else {
        frac.parse::<u64>()
            .ok()?
            .checked_mul(10u64.pow((9 - frac.len()) as u32))?
    };
    seconds.checked_add(fraction)
}

fn number(v: &Value) -> u64 {
    v.as_u64()
        .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn selected_time_bounds_reject_missing_reversed_or_wrong_session() {
        let mut remote = Remote::default();
        remote.source = "capture-host".into();
        remote.session = "one".into();
        remote.status = json!({"session_id":"one","interface":"eth0","packets":"1", "first_ns":"10", "last_ns":"10"});
        assert_eq!(remote.selected_time_bounds(), Some((10, 10)));
        remote.status["last_ns"] = json!("9");
        assert_eq!(remote.selected_time_bounds(), None);
        remote.status["last_ns"] = Value::Null;
        assert_eq!(remote.selected_time_bounds(), None);
        remote.status["last_ns"] = json!("11");
        remote.status["session_id"] = json!("other");
        assert_eq!(remote.selected_time_bounds(), None);
        remote.status["session_id"] = json!("one");
        remote.status["packets"] = json!("0");
        assert_eq!(remote.selected_time_bounds(), None);
    }

    #[test]
    fn relative_time_is_exact_and_half_open() {
        assert_eq!(relative_ns("1.000000001"), Some(1_000_000_001));
        for bad in ["-1", "1.0000000001", ".5", "1e4", "18446744074"] {
            assert_eq!(relative_ns(bad), None);
        }
        let mut remote = Remote::default();
        remote.status = json!({"first_ns":"1700000000000000000"});
        remote.relative_start = "0.5".into();
        remote.relative_end = "2".into();
        remote.set_relative_range().unwrap();
        assert_eq!(remote.row_start, "1700000000500000000");
        assert_eq!(remote.row_end, "1700000002000000000");
        remote.relative_end = "0.5".into();
        assert!(remote.set_relative_range().is_err());
    }
    fn fixture_remote() -> Remote {
        fn local_only(_: &str, request: Value) -> Reply {
            assert_eq!(request["id"], "1");
            assert_eq!(request["v"], 1);
            Ok(request)
        }
        Remote {
            source: "capture-host".into(),
            host: "capture-host".into(),
            link: Link::Available,
            fixture_bridge: Some(local_only),
            ..Remote::default()
        }
    }

    #[test]
    fn terminal_capture_stats_require_same_available_identified_session() {
        let mut r = fixture_remote();
        r.session = "chosen".into();
        r.status = json!({"session_id":"chosen", "interface":"eth0", "state":"stopped",
            "packets":"9", "kernel_dropped":"0", "truncated":"2",
            "observed_uncommitted":"3", "stop_reason":"requested"});
        assert_eq!(
            r.selected_terminal_capture_stats(),
            Some(RemoteCaptureStats {
                kernel_dropped: Some(0),
                truncated: Some(2),
                observed_uncommitted: Some(3),
                stop_reason: Some("requested".into())
            })
        );
        r.status["kernel_dropped"] = Value::Null;
        r.status.as_object_mut().unwrap().remove("truncated");
        r.status["observed_uncommitted"] = json!("invalid");
        r.status["stop_reason"] = Value::Null;
        assert_eq!(
            r.selected_terminal_capture_stats(),
            Some(RemoteCaptureStats {
                kernel_dropped: None,
                truncated: None,
                observed_uncommitted: None,
                stop_reason: None
            })
        );
        r.status["session_id"] = json!("other");
        assert_eq!(r.selected_terminal_capture_stats(), None);
        r.status["session_id"] = json!("chosen");
        r.status["state"] = json!("running");
        assert_eq!(r.selected_terminal_capture_stats(), None);
        r.status["state"] = json!("interrupted");
        r.link = Link::Lost;
        assert_eq!(r.selected_terminal_capture_stats(), None);
    }

    fn finish(remote: &mut Remote, ctx: &egui::Context, op: Op, result: Reply) {
        let pending = remote.pending.take().expect("outstanding operation");
        assert_eq!(pending.op, op);
        let outgoing = remote
            .rx
            .recv_timeout(Duration::from_secs(2))
            .unwrap()
            .unwrap();
        assert_eq!(outgoing["op"], op.wire());
        remote.receive(pending, result, ctx);
    }

    fn session(id: &str, state: &str, packets: u64) -> Value {
        json!({
            "session_id":id, "state":state, "interface":"pa21a",
            "packets":packets.to_string(), "started_ns":"1000000000",
            "first_ns":"1000000005", "last_ns":"2000000000", "kernel_dropped":null,
            "project_used_bytes":"24576", "project_quota_bytes":"1048576"
        })
    }

    fn detail() -> Value {
        json!({
            "row":{
                "packet_id":"1", "protocol":"UDP", "captured_len":6, "original_len":6
            },
            "fields":[{"name":"Ethernet destination","offset":0,"len":6,"hex":"010203046986"}],
            "raw_hex":"010203046986"
        })
    }

    #[test]
    fn formal_listen_requires_selection_and_scans_before_single_start() {
        let ctx = egui::Context::default();
        let mut r = fixture_remote();
        r.profile = Profile::Official;
        r.interfaces = vec![json!({"name":"eth0","supported":true})];
        r.link = Link::Disconnected;
        r.interface = "eth0".into();
        r.begin_listening(&ctx);
        assert!(r.pending.is_none());
        r.link = Link::Available;
        r.interface.clear();
        r.begin_listening(&ctx);
        assert!(r.pending.is_none());
        r.interface = "eth0".into();
        r.begin_listening(&ctx);
        r.begin_listening(&ctx);
        finish(
            &mut r,
            &ctx,
            Op::Interfaces,
            Ok(json!({"interfaces":[{"name":"eth0","supported":true}]})),
        );
        finish(
            &mut r,
            &ctx,
            Op::Sessions { append: false },
            Ok(json!({"sessions":[],"next_after_session_id":null})),
        );
        assert_eq!(r.pending.as_ref().unwrap().op, Op::Start);
        assert_eq!(r.pending.as_ref().unwrap().args["interface"], "eth0");
        let id = r.pending.as_ref().unwrap().args["session_id"]
            .as_str()
            .unwrap()
            .to_owned();
        finish(
            &mut r,
            &ctx,
            Op::Start,
            Err(Error::Remote {
                code: "permission_denied".into(),
                message: "no capability".into(),
            }),
        );
        assert!(r.pending.is_none());
        assert!(r.pending_start.is_none());
        assert!(r.error.as_ref().unwrap().1.contains("permission_denied"));
        assert!(!id.is_empty());
    }

    #[test]
    fn listen_feedback_distinguishes_setup_permission_and_uncertain_requests() {
        let mut r = fixture_remote();
        for (op, code, expected) in [
            (Op::ServiceStart, "unit_missing", "尚未部署"),
            (Op::ServiceStart, "start_permission", "尚未授予"),
            (Op::Start, "permission_denied", "采集权限"),
        ] {
            r.error = Some((op, code.into()));
            assert!(r.listen_feedback().unwrap().contains(expected));
        }
        r.pending_start = Some(("eth0".into(), "id".into()));
        assert!(r.listen_feedback().unwrap().contains("重试同一请求"));
    }

    #[test]
    fn connected_formal_bridge_supports_other_valid_hosts() {
        let ctx = egui::Context::default();
        let mut r = fixture_remote();
        r.profile = Profile::Official;
        r.host = "other-host".into();
        r.source = r.host.clone();
        r.interfaces = vec![json!({"name":"eth0","supported":true})];
        r.interface = "eth0".into();
        r.begin_listening(&ctx);
        assert_eq!(r.pending.as_ref().map(|p| p.op), Some(Op::Interfaces));
    }

    #[test]
    fn discovery_without_click_never_starts_service_or_capture() {
        let ctx = egui::Context::default();
        let mut r = fixture_remote();
        r.profile = Profile::Official;
        r.connect(&ctx);
        finish(&mut r, &ctx, Op::Hello, Err(Error::ServiceUnavailable));
        assert_eq!(r.pending.as_ref().unwrap().op, Op::HostInterfaces);
        finish(
            &mut r,
            &ctx,
            Op::HostInterfaces,
            Ok(json!({"interfaces":[{"name":"eth0","supported":true}]})),
        );
        assert!(r.pending.is_none());
        assert!(r.interface.is_empty());
        assert!(r.pending_start.is_none());
    }

    #[test]
    fn discovery_skips_legacy_rows_only_when_range_is_advertised() {
        let ctx = egui::Context::default();
        let mut remote = fixture_remote();
        remote.link = Link::Available;
        remote.session = "existing".into();
        remote.status = json!({"session_id":"existing", "packets":"3", "interface":"eth0"});
        remote.range_view_version = 1;
        remote.continue_discovery(&ctx);
        assert!(remote.pending.is_none());
        remote.range_view_version = 0;
        remote.continue_discovery(&ctx);
        assert_eq!(
            remote.pending.as_ref().map(|p| p.op),
            Some(Op::Rows(RowNav::First))
        );
    }

    #[test]
    fn one_click_start_notice_clears_on_confirmed_start_and_stop() {
        let ctx = egui::Context::default();
        let mut remote = fixture_remote();
        remote.profile = Profile::PreviewV4;
        remote.pending_start = Some(("pa21a".into(), "own".into()));
        remote.notice = Some("正在开始 v4 隔离录制".into());
        remote.request(
            Op::Start,
            json!({"interface":"pa21a", "session_id":"own"}),
            &ctx,
        );
        finish(
            &mut remote,
            &ctx,
            Op::Start,
            Ok(session("own", "running", 0)),
        );
        assert!(remote.pending_start.is_none());
        assert!(remote.notice.is_none());
        remote.request(Op::Stop, json!({"session_id":"own"}), &ctx);
        finish(
            &mut remote,
            &ctx,
            Op::Stop,
            Ok(session("own", "stopped", 12)),
        );
        assert_eq!(remote.recording["state"], "stopped");
        assert!(remote.notice.is_none());
    }

    #[test]
    fn resolved_start_status_clears_only_its_transient_notice() {
        for (notice, expected) in [
            ("正在开始 v4 隔离录制", None),
            ("正在开始监听…", None),
            ("录制请求结果待确认，正在核对原会话", None),
            ("片段下载已取消", Some("片段下载已取消")),
        ] {
            let ctx = egui::Context::default();
            let mut remote = fixture_remote();
            remote.profile = Profile::PreviewV4;
            remote.pending_start = Some(("pa21a".into(), "own".into()));
            remote.notice = Some(notice.into());
            remote.request_status("own", &ctx);
            finish(
                &mut remote,
                &ctx,
                Op::Status,
                Ok(session("own", "running", 0)),
            );
            assert!(remote.pending_start.is_none());
            assert_eq!(remote.notice.as_deref(), expected);
        }
    }

    #[test]
    fn preview_rejects_unverified_hello_and_mismatched_mutation_results() {
        let ctx = egui::Context::default();
        let mut remote = fixture_remote();
        remote.profile = Profile::PreviewV4;
        remote.link = Link::Connecting;
        remote.one_click = true;
        remote.receive(
            Pending {
                op: Op::Hello,
                args: json!({}),
            },
            Ok(json!({"host":"capture-host","capture_interfaces":["pa21a","eth0"]})),
            &ctx,
        );
        assert!(remote.link == Link::Lost);
        assert!(remote.pending.is_none());
        assert!(!remote.one_click);

        remote.link = Link::Available;
        remote.pending_start = Some(("pa21a".into(), "expected".into()));
        remote.receive(
            Pending {
                op: Op::Start,
                args: json!({"session_id":"expected"}),
            },
            Ok(session("wrong", "running", 0)),
            &ctx,
        );
        assert_eq!(remote.pending_start.as_ref().unwrap().1, "expected");
        assert_eq!(remote.pending.as_ref().map(|p| p.op), Some(Op::Status));
        assert_eq!(
            remote.pending.as_ref().unwrap().args["session_id"],
            "expected"
        );
        let mut wrong_interface = session("expected", "running", 0);
        wrong_interface["interface"] = json!("eth0");
        finish(&mut remote, &ctx, Op::Status, Ok(wrong_interface));
        assert!(remote.pending_start.is_some());
        assert!(remote.pending.is_none());
    }

    #[test]
    fn preview_one_click_fails_closed_on_incomplete_session_list() {
        let ctx = egui::Context::default();
        let mut remote = fixture_remote();
        remote.profile = Profile::PreviewV4;
        remote.one_click = true;
        remote.discovery = true;
        remote.receive(
            Pending {
                op: Op::Sessions { append: false },
                args: json!({}),
            },
            Ok(json!({"sessions":[]})),
            &ctx,
        );
        assert!(!remote.one_click);
        assert!(!remote.discovery);
        assert!(remote.pending_start.is_none());
        assert!(remote.pending.is_none());
        assert!(remote
            .error
            .as_ref()
            .is_some_and(|(_, msg)| msg.contains("未开始录制")));
    }

    #[test]
    fn egui_renders_responsive_remote_workspace_with_bounded_page_and_details() {
        for (w, h, dark) in [(1440.0, 900.0, false), (730.0, 520.0, true)] {
            let ctx = egui::Context::default();
            ctx.set_visuals(if dark {
                egui::Visuals::dark()
            } else {
                egui::Visuals::light()
            });
            let mut remote = fixture_remote();
            remote.open = true;
            remote.entered = true;
            remote.auto_buckets_attempted = true;
            remote.observe_session(&session("fixture", "running", 1), true);
            remote.page.rows = vec![
                json!({"packet_id":"1","time_ns":"1500000000","protocol":"UDP","summary":"synthetic"}),
            ];
            remote.page.snapshot = Some("1".into());
            remote.packet = detail();
            remote.raw_bytes = hex_bytes(remote.packet["raw_hex"].as_str().unwrap());
            remote.field = Some(0);
            if w < 790.0 {
                let detail_route =
                    egui::Id::new(("remote-detail-route", &remote.source, &remote.session));
                ctx.data_mut(|d| d.insert_temp(detail_route, "1".to_owned()));
            }
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(w, h),
                )),
                ..Default::default()
            };
            let output = ctx.run(input, |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| remote.show_content(ui, ctx));
            });
            assert!(!output.shapes.is_empty());
            assert_eq!(remote.page.rows.len(), 1);
            assert_eq!(remote.raw_bytes, [1, 2, 3, 4, 0x69, 0x86]);
            assert_eq!(
                view::byte_range(&remote.packet["fields"][0], remote.raw_bytes.len()),
                Some(0..6)
            );
            assert_eq!(view::byte_range(&remote.packet["fields"][0], 5), None);
            assert!(!remote.follow_rows);
        }
    }

    #[test]
    fn reconnect_checks_the_same_active_session_outside_first_page_and_keeps_details() {
        let ctx = egui::Context::default();
        let mut remote = fixture_remote();
        remote.observe_session(&session("current", "running", 130), true);
        remote.last_rx = Some(Instant::now());
        remote.page.snapshot = Some("130".into());
        remote.page.next = Some("121".into());
        remote.packet = detail();
        remote.field = Some(0);
        remote.disconnect();
        assert!(remote.link == Link::Disconnected);
        assert_eq!(remote.session, "current");
        assert!(is_active(&remote.recording));
        assert!(!remote.request(Op::Stop, json!({"session_id":"current"}), &ctx));

        remote.connect(&ctx);
        finish(
            &mut remote,
            &ctx,
            Op::Hello,
            Ok(json!({"host":"capture-host"})),
        );
        finish(
            &mut remote,
            &ctx,
            Op::Interfaces,
            Ok(json!({
                "interfaces":[{"name":"pa21a","supported":true}]
            })),
        );
        finish(
            &mut remote,
            &ctx,
            Op::Sessions { append: false },
            Ok(json!({
                "sessions":[session("archived", "stopped", 300)], "next_after_session_id":"archived"
            })),
        );
        assert_eq!(
            remote.pending.as_ref().unwrap().args["session_id"],
            "current"
        );
        finish(
            &mut remote,
            &ctx,
            Op::Status,
            Ok(session("current", "running", 160)),
        );
        assert!(remote.ready());
        assert_eq!(remote.session, "current");
        assert_eq!(remote.status["packets"], "160");
        assert_eq!(remote.page.snapshot.as_deref(), Some("130"));
        assert_eq!(remote.page.next.as_deref(), Some("121"));
        assert_eq!(remote.packet, detail());
        assert_eq!(remote.field, Some(0));
        assert!(remote.recording_checked.is_some());
        assert!(remote.last_rx.is_some());
    }

    #[test]
    fn active_recording_is_independent_from_history_and_transport_age() {
        let ctx = egui::Context::default();
        let mut remote = fixture_remote();
        remote.observe_session(&session("live", "running", 20), true);
        remote.upsert_session(&session("old", "stopped", 42));
        remote.select_session("old");
        remote.open = true;
        remote.last_poll = Instant::now() - Duration::from_secs(12);
        remote.schedule(&ctx);
        remote.schedule(&ctx);
        assert_eq!(remote.pending.as_ref().unwrap().args["session_id"], "live");
        assert!(!remote.request(Op::Stop, json!({"session_id":"old"}), &ctx));
        finish(
            &mut remote,
            &ctx,
            Op::Status,
            Ok(session("live", "running", 30)),
        );
        assert_eq!(remote.session, "old");
        assert_eq!(remote.status["packets"], "42");
        assert_eq!(remote.recording["packets"], "30");
        assert!(remote.ready());

        remote.request_status("live", &ctx);
        finish(
            &mut remote,
            &ctx,
            Op::Status,
            Err(Error::Transport("SSH 超时".into())),
        );
        assert!(remote.link == Link::Lost);
        assert_eq!(remote.recording["state"], "running");
        assert_eq!(remote.status["state"], "stopped");
        assert!(remote.last_rx.is_some());
        remote.schedule(&ctx);
        assert!(remote.pending.is_none());
    }

    #[test]
    fn cancelled_view_ignores_already_arrived_hello_and_stop_replies() {
        let ctx = egui::Context::default();
        let mut remote = fixture_remote();
        remote.connect(&ctx);
        assert!(remote.link == Link::Connecting);
        remote.disconnect();
        remote.poll(&ctx);
        assert!(remote.link == Link::Disconnected);
        assert!(remote.pending.is_none());

        remote.link = Link::Available;
        remote.observe_session(&session("running", "running", 12), true);
        remote.request(Op::Stop, json!({"session_id":"running"}), &ctx);
        remote.disconnect();
        remote.poll(&ctx);
        assert!(remote.link == Link::Disconnected);
        assert!(remote.pending.is_none());
        assert_eq!(remote.recording["state"], "running");
        assert_eq!(remote.session, "running");
    }

    #[test]
    fn pending_start_uses_one_id_and_reconnect_discovers_it_without_another_start() {
        let ctx = egui::Context::default();
        let mut remote = fixture_remote();
        remote.pending_start = Some(("pa21a".into(), "new".into()));
        remote.request(
            Op::Start,
            json!({"session_id":"new","interface":"pa21a"}),
            &ctx,
        );
        assert!(!remote.request(Op::Start, json!({"session_id":"other"}), &ctx));
        finish(
            &mut remote,
            &ctx,
            Op::Start,
            Err(Error::Transport("SSH 超时".into())),
        );
        assert_eq!(remote.pending_start.as_ref().unwrap().1, "new");
        assert_eq!(remote.pending.as_ref().map(|p| p.op), Some(Op::Hello));
        finish(
            &mut remote,
            &ctx,
            Op::Hello,
            Ok(json!({"host":"capture-host"})),
        );
        finish(
            &mut remote,
            &ctx,
            Op::Interfaces,
            Ok(json!({"interfaces":[]})),
        );
        finish(
            &mut remote,
            &ctx,
            Op::Sessions { append: false },
            Ok(json!({
                "sessions":[session("new", "running", 0)], "next_after_session_id":null
            })),
        );
        assert_eq!(remote.pending.as_ref().map(|p| p.op), Some(Op::Status));
        assert_eq!(remote.pending.as_ref().unwrap().args["session_id"], "new");
        finish(
            &mut remote,
            &ctx,
            Op::Status,
            Ok(session("new", "running", 0)),
        );
        assert!(remote.pending.is_none());
        assert!(remote.pending_start.is_none());
        assert_eq!(remote.session, "new");
    }

    #[test]
    fn row_navigation_keeps_the_snapshot_across_empty_pages_and_failed_reloads() {
        let ctx = egui::Context::default();
        let mut remote = fixture_remote();
        remote.observe_session(&session("live", "running", 380), true);
        remote.query_rows(RowNav::First, &ctx);
        finish(
            &mut remote,
            &ctx,
            Op::Rows(RowNav::First),
            Ok(json!({
                "rows":[], "next_after_id":"128", "snapshot_last_id":"300"
            })),
        );
        remote.query_rows(RowNav::Next, &ctx);
        let args = &remote.pending.as_ref().unwrap().args;
        assert_eq!(args["after_id"], "128");
        assert_eq!(args["through_id"], "300");
        finish(
            &mut remote,
            &ctx,
            Op::Rows(RowNav::Next),
            Ok(json!({
                "rows":[{"packet_id":"129"}], "next_after_id":"256", "snapshot_last_id":"300"
            })),
        );
        remote.query_rows(RowNav::Previous, &ctx);
        let args = &remote.pending.as_ref().unwrap().args;
        assert_eq!(args["after_id"], Value::Null);
        assert_eq!(args["through_id"], "300");
        finish(
            &mut remote,
            &ctx,
            Op::Rows(RowNav::Previous),
            Err(Error::Remote {
                code: "busy".into(),
                message: "retry".into(),
            }),
        );
        assert_eq!(remote.page.cursor.as_deref(), Some("128"));
        assert_eq!(remote.page.rows[0]["packet_id"], "129");
        assert_eq!(remote.page.previous, vec![None]);

        remote.filter_protocol = "UDP".into();
        remote.query_rows(RowNav::Next, &ctx);
        assert!(remote.pending.is_none());
        remote.query_rows(RowNav::Latest, &ctx);
        let args = &remote.pending.as_ref().unwrap().args;
        assert_eq!(args["after_id"], "252");
        assert_eq!(args["through_id"], "380");
        assert_eq!(args["filter"]["protocol"], "UDP");
        finish(
            &mut remote,
            &ctx,
            Op::Rows(RowNav::Latest),
            Ok(json!({
                "rows":[], "next_after_id":"320", "snapshot_last_id":"380"
            })),
        );
        remote.query_rows(RowNav::Next, &ctx);
        assert_eq!(remote.pending.as_ref().unwrap().args["through_id"], "380");
        finish(
            &mut remote,
            &ctx,
            Op::Rows(RowNav::Next),
            Ok(json!({
                "rows":[], "next_after_id":null, "snapshot_last_id":"380"
            })),
        );
        assert!(remote.page.latest);
    }

    #[test]
    fn ssh_alias_cannot_become_an_option_or_shell_expression() {
        assert!(valid_host("capture-host"));
        assert!(valid_host("user@host.example"));
        for invalid in [
            "",
            "-F",
            "host;touch /tmp/x",
            "host name",
            "$(id)",
            "host\n",
        ] {
            assert!(!valid_host(invalid));
        }
    }
    #[test]
    fn query_uses_explicit_half_open_bounds_and_combined_filters() {
        let mut remote = Remote::default();
        remote.row_start = "100".into();
        remote.row_end = "200".into();
        remote.source_ip = "192.0.2.1".into();
        remote.filter_protocol = "ICMP".into();
        let mut q = json!({"session_id":"s", "limit":128});
        remote.apply_row_filter(&mut q);
        assert_eq!(q["start_ns"], "100");
        assert_eq!(q["end_ns"], "200");
        assert_eq!(
            q["filter"],
            json!({"source_ip":"192.0.2.1", "protocol":"ICMP"})
        );
    }
}
