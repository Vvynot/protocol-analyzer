#[cfg(any(target_os = "linux", test))]
use crate::storage::Store;
use crate::{
    query,
    storage::{Reader, StoreError},
    wire::{self, valid_id},
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
#[cfg(any(target_os = "linux", test))]
use std::time::{SystemTime, UNIX_EPOCH};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex, MutexGuard,
    },
    thread::JoinHandle,
};
#[cfg(target_os = "linux")]
use std::{
    os::unix::ffi::OsStrExt,
    thread,
    time::{Duration, Instant},
};

const SESSION_BUDGET: u64 = 8192;
#[cfg(all(test, target_os = "linux"))]
static TEST_PAUSE_PENDING: AtomicBool = AtomicBool::new(false);
#[cfg(all(test, target_os = "linux"))]
static TEST_PENDING_REACHED: AtomicBool = AtomicBool::new(false);
#[cfg(all(test, target_os = "linux"))]
static TEST_COMMIT_ROUTE: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);
const MAX_SESSIONS: usize = 256;
const MAX_SESSION_PAGE: usize = 32;
#[cfg(target_os = "linux")]
const MIN_FREE_BYTES: u64 = 128 * 1024 * 1024;
const MIN_SEGMENT: u64 = 65_600;
#[cfg(target_os = "linux")]
const MAX_INTERFACES: usize = 512;
#[cfg(target_os = "linux")]
const CAPTURE_RCVBUF: i32 = 256 * 1024;

#[derive(Clone, Copy)]
pub struct Limits {
    pub quota: u64,
    pub segment: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            quota: 512 * 1024 * 1024,
            segment: 32 * 1024 * 1024,
        }
    }
}

impl Limits {
    pub fn validate(self) -> Result<(), RpcError> {
        if self.quota < SESSION_BUDGET + MIN_SEGMENT
            || self.segment < MIN_SEGMENT
            || self.segment > self.quota - SESSION_BUDGET
        {
            return Err(RpcError::invalid(format!("segment must be at least {MIN_SEGMENT} bytes and leave {SESSION_BUDGET} bytes for session metadata within the quota")));
        }
        Ok(())
    }
}

#[derive(Debug)]
pub struct RpcError {
    pub code: &'static str,
    pub message: String,
}

impl RpcError {
    pub fn new(code: &'static str, message: impl ToString) -> Self {
        Self {
            code,
            message: message.to_string(),
        }
    }

    pub fn invalid(message: impl ToString) -> Self {
        Self::new("invalid_request", message)
    }
}

impl std::fmt::Display for RpcError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}: {}", self.code, self.message)
    }
}
impl std::error::Error for RpcError {}

impl From<StoreError> for RpcError {
    fn from(error: StoreError) -> Self {
        match error {
            StoreError::Quota => Self::new("quota", error),
            StoreError::Io(ref io_error) if io_error.raw_os_error() == Some(libc::ENOSPC) => {
                Self::new("disk_full", error)
            }
            _ => Self::new("storage_error", error),
        }
    }
}

impl From<io::Error> for RpcError {
    fn from(error: io::Error) -> Self {
        if error.raw_os_error() == Some(libc::ENOSPC) {
            return Self::new("disk_full", error);
        }
        Self::new("storage_error", error)
    }
}

#[derive(Clone, Copy, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum State {
    Running,
    Stopping,
    Stopped,
    Failed,
    Interrupted,
}

impl State {
    fn active(self) -> bool {
        matches!(self, Self::Running | Self::Stopping)
    }
}

#[derive(Clone, Deserialize, Serialize)]
pub struct Session {
    pub session_id: String,
    interface: String,
    state: State,
    stop_reason: Option<String>,
    message: Option<String>,
    started_ns: u64,
    ended_ns: Option<u64>,
    first_ns: Option<u64>,
    last_ns: Option<u64>,
    pub packets: u64,
    truncated: Option<u64>,
    kernel_dropped: Option<u32>,
    observed_uncommitted: Option<u64>,
    kernel_buffer_bytes: Option<u32>,
    used_bytes: Option<u64>,
    recovery_state: Option<RecoveryState>,
    quota_bytes: u64,
    pub sealed_segments: u64,
}

impl Session {
    #[cfg(any(target_os = "linux", test))]
    fn running(
        session_id: String,
        interface: String,
        quota_bytes: u64,
        kernel_buffer_bytes: Option<u32>,
    ) -> Self {
        Self {
            session_id,
            interface,
            state: State::Running,
            stop_reason: None,
            message: None,
            started_ns: now_ns(),
            ended_ns: None,
            first_ns: None,
            last_ns: None,
            packets: 0,
            truncated: Some(0),
            kernel_dropped: None,
            observed_uncommitted: Some(0),
            kernel_buffer_bytes,
            used_bytes: Some(0),
            recovery_state: None,
            quota_bytes,
            sealed_segments: 0,
        }
    }

    fn wire(&self, project_used: Option<u64>, project_quota: u64) -> Value {
        json!({
            "session_id": self.session_id, "interface": self.interface, "backend": "linux-af-packet",
            "state": self.state, "stop_reason": self.stop_reason, "message": self.message,
            "started_ns": self.started_ns.to_string(), "ended_ns": self.ended_ns.map(|n| n.to_string()),
            "first_ns": self.first_ns.map(|n| n.to_string()), "last_ns": self.last_ns.map(|n| n.to_string()),
            "packets": self.packets.to_string(), "truncated": self.truncated.map(|n| n.to_string()),
            "kernel_dropped": self.kernel_dropped.map(|n| n.to_string()),
            "observed_uncommitted": self.observed_uncommitted.map(|n| n.to_string()),
            "kernel_buffer_bytes": self.kernel_buffer_bytes.map(|n| n.to_string()),
            "used_bytes": self.used_bytes.map(|n| n.to_string()), "quota_bytes": self.quota_bytes.to_string(),
            "storage_usage_basis": match self.used_bytes {
                None => "unknown",
                Some(_) if self.state.active() => "capture_checkpoint",
                Some(_) => "filesystem_snapshot",
            },
            "recovery_state": self.recovery_state,
            "project_used_bytes": project_used.map(|n| n.to_string()), "project_quota_bytes": project_quota.to_string(),
            "linktype": 1, "snaplen": 65_535, "timestamp_source": "kernel-so-timestampns-realtime",
        })
    }
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum RecoveryState {
    Checkpoint,
    Unavailable,
    ReceiptNotPersisted,
}

struct Active {
    id: String,
    cancel: Arc<AtomicBool>,
    worker: JoinHandle<()>,
}

struct Registry {
    sessions: BTreeMap<String, Session>,
    active: Option<Active>,
    detached_usage: Option<u64>,
    shutting_down: bool,
}

impl Registry {
    fn usage(&self) -> Option<u64> {
        self.sessions
            .values()
            .try_fold(self.detached_usage?, |total, session| {
                total
                    .checked_add(SESSION_BUDGET)?
                    .checked_add(session.used_bytes?)
            })
    }

    #[cfg(any(target_os = "linux", test))]
    fn available_capture_quota(
        &mut self,
        root: &Path,
        project_quota: u64,
    ) -> Result<u64, RpcError> {
        // Invalidate the displayed total before auditing. A failed audit provides no safe budget.
        self.detached_usage = None;
        let disk = inventory(root)?;
        if self.sessions.keys().any(|id| !disk.contains_key(id)) {
            return Err(RpcError::new(
                "storage_error",
                "registered session directory is missing",
            ));
        }
        let mut other = 0;
        for (id, usage) in &disk {
            if let Some(session) = self.sessions.get_mut(id) {
                session.used_bytes = Some(usage.records);
                other = add_bytes(other, usage.receipts - SESSION_BUDGET)?;
            } else {
                other = add_bytes(other, add_bytes(usage.records, usage.receipts)?)?;
            }
        }
        self.detached_usage = Some(other);
        if disk.len() >= MAX_SESSIONS {
            return Err(RpcError::new(
                "quota",
                "retained session count limit reached",
            ));
        }
        let charged = self
            .usage()
            .ok_or_else(|| RpcError::new("storage_error", "cannot total retained capture files"))?;
        let remaining = project_quota
            .saturating_sub(charged)
            .saturating_sub(SESSION_BUDGET);
        if remaining < MIN_SEGMENT {
            return Err(RpcError::new("quota", "project capture quota reached"));
        }
        Ok(remaining)
    }
}

pub struct Agent {
    root: PathBuf,
    limits: Limits,
    capture_interfaces: Vec<String>,
    host: String,
    registry: Arc<Mutex<Registry>>,
    // Keep queries serialized across clients. No unbounded wait queue.
    query: Mutex<()>,
}

impl Agent {
    pub fn open(
        state_dir: &Path,
        limits: Limits,
        capture_interfaces: Vec<String>,
    ) -> Result<Self, RpcError> {
        let root = state_dir.join("sessions");
        private_dir(&root)?;
        let mut sessions = BTreeMap::new();
        let mut detached_usage = 0u64;
        for (id, usage) in inventory(&root)? {
            match load_session(&root.join(&id), &id, usage.records) {
                Ok(session) => {
                    detached_usage = add_bytes(detached_usage, usage.receipts - SESSION_BUDGET)?;
                    sessions.insert(id, session);
                }
                Err(error) => {
                    // Preserve and charge orphaned files even without a usable receipt.
                    detached_usage =
                        add_bytes(detached_usage, add_bytes(usage.records, usage.receipts)?)?;
                    eprintln!("session {id} unavailable: {error}");
                }
            }
        }
        Ok(Self {
            root,
            limits,
            capture_interfaces,
            host: hostname(),
            query: Mutex::new(()),
            registry: Arc::new(Mutex::new(Registry {
                sessions,
                active: None,
                detached_usage: Some(detached_usage),
                shutting_down: false,
            })),
        })
    }

    pub fn dispatch(&self, op: &str, args: Map<String, Value>) -> Result<Value, RpcError> {
        match op {
            "hello" => {
                from_args::<NoArgs>(args)?;
                Ok(json!({
                    "platform": std::env::consts::OS, "host": self.host,
                    "live_capture": cfg!(target_os = "linux"),
                    "backend": cfg!(target_os = "linux").then_some("linux-af-packet"),
                    "max_rows": query::MAX_ROWS, "max_buckets": query::MAX_BUCKETS,
                    "max_frames": query::MAX_FRAMES,
                    "range_view": 1,
                    "range_bucket_protocols": 1,
                    "max_request_bytes": wire::MAX_REQUEST, "max_response_bytes": wire::MAX_RESPONSE,
                    "control_traffic": "captured_if_observed", "capture_interfaces": self.capture_interfaces,
                    "kernel_drops_during_capture": "unknown_until_stop",
                }))
            }
            "interfaces" => {
                from_args::<NoArgs>(args)?;
                self.interfaces()
            }
            "sessions" => self.sessions(from_args(args)?),
            "start" => self.start(from_args(args)?),
            "status" => self.status(from_args(args)?),
            "stop" => self.stop(from_args(args)?),
            "rows" | "buckets" | "packet" | "frames" | "range_buckets" | "range_rows"
            | "segments" | "export_chunk" => {
                let id = args
                    .get("session_id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| RpcError::invalid("missing session ID"))?;
                let session = self.session(id)?;
                let path = self.capture_path(id);
                let _worker = self
                    .query
                    .try_lock()
                    .map_err(|_| RpcError::new("busy", "another data query is active; retry"))?;
                query::dispatch(op, args, &path, &session)
            }
            _ => Err(RpcError::new("unsupported", "unknown operation")),
        }
    }

    fn capture_path(&self, id: &str) -> PathBuf {
        self.root.join(id).join("records")
    }

    #[cfg(not(target_os = "linux"))]
    fn interfaces(&self) -> Result<Value, RpcError> {
        Ok(json!({"interfaces": []}))
    }

    #[cfg(target_os = "linux")]
    fn interfaces(&self) -> Result<Value, RpcError> {
        let interfaces = protocol_analyzer_core::linux::list_interfaces()
            .map_err(|error| RpcError::new("capture_error", error))?;
        let more_interfaces = interfaces.len() > MAX_INTERFACES;
        let interfaces: Vec<_> = interfaces.into_iter().take(MAX_INTERFACES).map(|interface| {
            let supported = interface.supported && self.allowed_interface(&interface.name);
            json!({"name": interface.name, "hardware_type": interface.hardware_type, "state": interface.state, "supported": supported})
        }).collect();
        Ok(json!({"interfaces": interfaces, "more_interfaces": more_interfaces}))
    }

    #[cfg(target_os = "linux")]
    fn allowed_interface(&self, name: &str) -> bool {
        valid_interface(name)
            && (self.capture_interfaces.is_empty()
                || self
                    .capture_interfaces
                    .iter()
                    .any(|allowed| allowed == name))
    }

    fn sessions(&self, args: SessionPage) -> Result<Value, RpcError> {
        let after = args.after_session_id.as_deref().unwrap_or("");
        if !after.is_empty() && !valid_id(after) {
            return Err(RpcError::invalid("invalid session cursor"));
        }
        let limit = bounded(args.limit, MAX_SESSION_PAGE)?;
        let registry = lock(&self.registry)?;
        let mut sessions: Vec<_> = registry
            .sessions
            .iter()
            .filter(|(id, _)| id.as_str() > after)
            .take(limit + 1)
            .collect();
        let next = if sessions.len() > limit {
            sessions.pop();
            sessions.last().map(|(id, _)| id.as_str())
        } else {
            None
        };
        let usage = registry.usage();
        let sessions: Vec<_> = sessions
            .into_iter()
            .map(|(_, session)| session.wire(usage, self.limits.quota))
            .collect();
        Ok(json!({"sessions": sessions, "next_after_session_id": next}))
    }

    fn status(&self, args: SessionArgs) -> Result<Value, RpcError> {
        let registry = lock(&self.registry)?;
        Ok(find(&registry, &args.session_id)?.wire(registry.usage(), self.limits.quota))
    }

    fn session(&self, id: &str) -> Result<Session, RpcError> {
        Ok(find(&*lock(&self.registry)?, id)?.clone())
    }

    #[cfg(not(target_os = "linux"))]
    fn start(&self, args: StartArgs) -> Result<Value, RpcError> {
        let _ = (args.session_id, args.interface);
        Err(RpcError::new(
            "unsupported",
            "live capture requires Linux AF_PACKET",
        ))
    }

    #[cfg(target_os = "linux")]
    fn start(&self, args: StartArgs) -> Result<Value, RpcError> {
        use protocol_analyzer_core::linux::PacketSocket;
        if !valid_id(&args.session_id) || !valid_interface(&args.interface) {
            return Err(RpcError::invalid("invalid session ID or interface name"));
        }
        let mut registry = lock(&self.registry)?;
        if let Some(existing) = registry.sessions.get(&args.session_id) {
            return if existing.interface == args.interface {
                Ok(existing.wire(registry.usage(), self.limits.quota))
            } else {
                Err(RpcError::new(
                    "conflict",
                    "session ID already belongs to another interface",
                ))
            };
        }
        if registry.shutting_down {
            return Err(RpcError::new("busy", "agent is stopping"));
        }
        if let Some(active) = &registry.active {
            if find(&registry, &active.id)?.state.active() || !active.worker.is_finished() {
                return Err(RpcError::new("busy", "another capture is active"));
            }
        }
        if let Some(completed) = registry.active.take() {
            completed
                .worker
                .join()
                .map_err(|_| RpcError::new("capture_error", "previous capture worker panicked"))?;
        }
        let quota = registry.available_capture_quota(&self.root, self.limits.quota)?;
        if !self.allowed_interface(&args.interface) {
            return Err(RpcError::new(
                "unsupported",
                "interface is outside the service capture scope",
            ));
        }
        let known = protocol_analyzer_core::linux::list_interfaces()
            .map_err(|error| RpcError::new("capture_error", error))?;
        if !known
            .iter()
            .any(|interface| interface.name == args.interface && interface.supported)
        {
            return Err(RpcError::new(
                "unsupported",
                "selected interface is unavailable or has an unsupported link type",
            ));
        }
        ensure_free(&self.root)?;
        let source =
            PacketSocket::open(&args.interface, Some(CAPTURE_RCVBUF)).map_err(|error| {
                if error.kind() == io::ErrorKind::PermissionDenied {
                    RpcError::new(
                        "permission_denied",
                        format!("AF_PACKET capture requires permission: {error}"),
                    )
                } else {
                    RpcError::new("capture_error", format!("AF_PACKET: {error}"))
                }
            })?;
        let id = args.session_id;
        let session = Session::running(
            id.clone(),
            args.interface,
            quota,
            source.receive_buffer_bytes().ok(),
        );
        let path = self.root.join(&id);
        // Exclusively create the ID. A damaged/orphaned ID remains reserved for inspection.
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .map_err(|error| {
                if error.kind() == io::ErrorKind::AlreadyExists {
                    RpcError::new("conflict", "session ID is already reserved on disk")
                } else {
                    error.into()
                }
            })?;
        if let Err(error) = persist(&path, &session) {
            registry.detached_usage = registry
                .detached_usage
                .and_then(|used| used.checked_add(SESSION_BUDGET));
            return Err(error);
        }
        registry.sessions.insert(id.clone(), session.clone());
        let store = match Store::open(path.join("records"), quota, self.limits.segment.min(quota)) {
            Ok(store) => store,
            Err(error) => {
                let error = RpcError::from(error);
                fail_start(&path, &mut registry, &id, &error);
                return Err(error);
            }
        };
        let cancel = Arc::new(AtomicBool::new(false));
        let worker_cancel = Arc::clone(&cancel);
        let worker_registry = Arc::clone(&self.registry);
        let worker_path = path.clone();
        let worker_session = session.clone();
        let worker = match thread::Builder::new()
            .name("agent-capture".into())
            .spawn(move || {
                capture(
                    worker_path,
                    worker_session,
                    store,
                    source,
                    worker_cancel,
                    worker_registry,
                );
            }) {
            Ok(worker) => worker,
            Err(error) => {
                let error = RpcError::new(
                    "capture_error",
                    format!("cannot start capture worker: {error}"),
                );
                fail_start(&path, &mut registry, &id, &error);
                return Err(error);
            }
        };
        registry.active = Some(Active { id, cancel, worker });
        Ok(session.wire(registry.usage(), self.limits.quota))
    }

    fn stop(&self, args: SessionArgs) -> Result<Value, RpcError> {
        let mut registry = lock(&self.registry)?;
        if find(&registry, &args.session_id)?.state.active() {
            let active = registry
                .active
                .as_ref()
                .filter(|active| active.id == args.session_id)
                .ok_or_else(|| RpcError::new("capture_error", "capture worker no longer exists"))?;
            active.cancel.store(true, Ordering::Release);
            registry.sessions.get_mut(&args.session_id).unwrap().state = State::Stopping;
        }
        Ok(find(&registry, &args.session_id)?.wire(registry.usage(), self.limits.quota))
    }

    pub fn shutdown(&self) -> Result<(), RpcError> {
        let worker = {
            let mut registry = lock(&self.registry)?;
            registry.shutting_down = true;
            registry.active.take()
        };
        if let Some(active) = worker {
            active.cancel.store(true, Ordering::Release);
            active
                .worker
                .join()
                .map_err(|_| RpcError::new("capture_error", "capture worker panicked"))?;
        }
        Ok(())
    }
}

fn lock(registry: &Mutex<Registry>) -> Result<MutexGuard<'_, Registry>, RpcError> {
    registry
        .lock()
        .map_err(|_| RpcError::new("capture_error", "session manager unavailable"))
}

fn find<'a>(registry: &'a Registry, id: &str) -> Result<&'a Session, RpcError> {
    if !valid_id(id) {
        return Err(RpcError::invalid("invalid session ID"));
    }
    registry
        .sessions
        .get(id)
        .ok_or_else(|| RpcError::new("not_found", "session not found"))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NoArgs {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionPage {
    after_session_id: Option<String>,
    limit: Option<usize>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionArgs {
    session_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StartArgs {
    session_id: String,
    interface: String,
}

pub fn from_args<T: serde::de::DeserializeOwned>(args: Map<String, Value>) -> Result<T, RpcError> {
    serde_json::from_value(Value::Object(args)).map_err(RpcError::invalid)
}

pub fn bounded(value: Option<usize>, max: usize) -> Result<usize, RpcError> {
    let value = value.unwrap_or(max);
    if value == 0 || value > max {
        return Err(RpcError::invalid(format!("limit must be in 1..={max}")));
    }
    Ok(value)
}

pub fn valid_interface(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 15
        && !matches!(value, "." | "..")
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

fn private_dir(path: &Path) -> io::Result<()> {
    match fs::DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => Ok(()),
        Err(error)
            if error.kind() == io::ErrorKind::AlreadyExists
                && fs::symlink_metadata(path)?.is_dir() =>
        {
            Ok(())
        }
        Err(error) => Err(error),
    }
}

#[cfg(any(target_os = "linux", test))]
fn now_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|duration| u64::try_from(duration.as_nanos()).ok())
        .unwrap_or_default()
}

fn hostname() -> String {
    let mut bytes = [0u8; 256];
    if unsafe { libc::gethostname(bytes.as_mut_ptr().cast(), bytes.len()) } != 0 {
        return "unknown".into();
    }
    let end = bytes
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

#[cfg(target_os = "linux")]
fn ensure_free(path: &Path) -> Result<(), RpcError> {
    let name = std::ffi::CString::new(path.as_os_str().as_bytes()).map_err(RpcError::invalid)?;
    let mut stats = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    if unsafe { libc::statvfs(name.as_ptr(), stats.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    let stats = unsafe { stats.assume_init() };
    let free = (stats.f_bavail as u128).saturating_mul(stats.f_frsize as u128);
    if free < u128::from(MIN_FREE_BYTES) {
        return Err(RpcError::new(
            "disk_full",
            "filesystem free-space reserve reached",
        ));
    }
    Ok(())
}

fn persist(path: &Path, session: &Session) -> Result<(), RpcError> {
    let bytes =
        serde_json::to_vec(session).map_err(|error| RpcError::new("storage_error", error))?;
    if bytes.len() > (SESSION_BUDGET / 2) as usize {
        return Err(RpcError::new(
            "storage_error",
            "session metadata exceeds its reserve",
        ));
    }
    let pending = path.join("session.pending");
    let mut file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&pending)?;
    file.write_all(&bytes)?;
    file.sync_data()?;
    fs::rename(&pending, path.join("session.json"))?;
    File::open(path)?.sync_all()?;
    Ok(())
}

fn add_bytes(a: u64, b: u64) -> Result<u64, RpcError> {
    a.checked_add(b)
        .ok_or_else(|| RpcError::new("storage_error", "capture storage size overflow"))
}

fn checked_directory(path: &Path) -> io::Result<()> {
    if !fs::symlink_metadata(path)?.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "capture path is not a directory",
        ));
    }
    Ok(())
}

fn record_usage(path: &Path) -> Result<u64, RpcError> {
    checked_directory(path)?;
    fs::read_dir(path)?.try_fold(0, |bytes, item| {
        let metadata = item?.metadata()?;
        if !metadata.is_file() {
            return Err(RpcError::new(
                "storage_error",
                "unexpected entry in capture files",
            ));
        }
        add_bytes(bytes, metadata.len())
    })
}

struct SessionUsage {
    records: u64,
    receipts: u64,
}

fn inventory(root: &Path) -> Result<BTreeMap<String, SessionUsage>, RpcError> {
    checked_directory(root)?;
    let mut sessions = BTreeMap::new();
    for (index, entry) in fs::read_dir(root)?.enumerate() {
        if index >= MAX_SESSIONS {
            return Err(RpcError::new(
                "storage_error",
                "session directory exceeds capacity",
            ));
        }
        let entry = entry?;
        let path = entry.path();
        let name = entry.file_name();
        let id = name
            .to_str()
            .filter(|id| valid_id(id))
            .ok_or_else(|| RpcError::new("storage_error", "invalid session directory ID"))?;
        checked_directory(&path)?;
        let mut receipt_bytes = 0;
        let mut other_bytes = 0;
        let mut records = 0;
        for item in fs::read_dir(&path)? {
            let item = item?;
            let name = item.file_name();
            if name == "records" {
                records = record_usage(&item.path())?;
            } else {
                let metadata = item.metadata()?;
                if !metadata.is_file() {
                    return Err(RpcError::new(
                        "storage_error",
                        "unexpected entry in session directory",
                    ));
                }
                if name == "session.json" || name == "session.pending" {
                    receipt_bytes = add_bytes(receipt_bytes, metadata.len())?;
                } else {
                    other_bytes = add_bytes(other_bytes, metadata.len())?;
                }
            }
        }
        sessions.insert(
            id.to_owned(),
            SessionUsage {
                records,
                receipts: add_bytes(receipt_bytes.max(SESSION_BUDGET), other_bytes)?,
            },
        );
    }
    Ok(sessions)
}

fn load_session(path: &Path, id: &str, records_bytes: u64) -> Result<Session, RpcError> {
    let mut bytes = Vec::new();
    let receipt = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path.join("session.json"))?;
    if !receipt.metadata()?.is_file() {
        return Err(RpcError::new(
            "storage_error",
            "session receipt is not a regular file",
        ));
    }
    receipt
        .take(SESSION_BUDGET / 2 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > (SESSION_BUDGET / 2) as usize {
        return Err(RpcError::new("storage_error", "session metadata too large"));
    }
    let mut session: Session =
        serde_json::from_slice(&bytes).map_err(|error| RpcError::new("storage_error", error))?;
    if session.session_id != id || !valid_interface(&session.interface) {
        return Err(RpcError::new(
            "storage_error",
            "session metadata does not match its storage",
        ));
    }
    session.used_bytes = Some(records_bytes);
    if session.state.active() {
        session.state = State::Interrupted;
        session.stop_reason = Some("interrupted".into());
        session.observed_uncommitted = None;
        session.recovery_state = Some(RecoveryState::Checkpoint);
        session.message = Some("recorder exited without a final receipt; only the last acknowledged checkpoint is available".into());
        // Never extend the queryable prefix using index length. A complete extra entry
        // can have reached the file even when its append or sync returned an error.
        if let Err(error) = reopen_checkpoint(&path.join("records"), &mut session) {
            session.state = State::Failed;
            session.stop_reason = Some("recovery_error".into());
            session.recovery_state = Some(RecoveryState::Unavailable);
            session.message = Some(format!("last checkpoint cannot be reopened: {error}"));
            session.packets = 0;
            session.sealed_segments = 0;
            session.first_ns = None;
            session.last_ns = None;
            session.truncated = None;
        }
        // An interrupted receipt remains queryable even if the filesystem is full/read-only.
        if let Err(error) = persist(path, &session) {
            eprintln!("session {id} recovery receipt could not be persisted: {error}");
        }
    }
    Ok(session)
}

fn reopen_checkpoint(path: &Path, session: &mut Session) -> Result<(), RpcError> {
    if session.packets == 0 {
        return Ok(());
    }
    let mut reader = Reader::open(path, session.packets)?;
    reader.packet(session.packets - 1)?;
    // At most the active segment was unsealed at the last checkpoint. The reader
    // limits its export to acknowledged records, leaving any raw tail untouched.
    if reader.segment(session.sealed_segments).is_ok() {
        session.sealed_segments += 1;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn fail_start(path: &Path, registry: &mut Registry, id: &str, error: &RpcError) {
    if let Some(session) = registry.sessions.get_mut(id) {
        session.state = State::Failed;
        session.stop_reason = Some(error.code.into());
        session.message = Some(error.message.clone());
        session.ended_ns = Some(now_ns());
        session.used_bytes = record_usage(&path.join("records")).ok();
        let _ = persist(path, session);
    }
}

#[cfg(target_os = "linux")]
fn capture(
    path: PathBuf,
    mut session: Session,
    mut store: Store,
    mut source: protocol_analyzer_core::linux::PacketSocket,
    cancel: Arc<AtomicBool>,
    registry: Arc<Mutex<Registry>>,
) {
    let mut published = Instant::now();
    let mut batch_started = Instant::now();
    let mut pending_bytes = 0usize;
    let mut committed = session.clone();
    let mut published_count = 0u64;
    let mut storage_failed = false;
    let mut next_free_check = Instant::now() + Duration::from_secs(1);
    let mut reason = loop {
        if cancel.load(Ordering::Acquire) {
            break Ok("requested");
        }
        let now = Instant::now();
        if now >= next_free_check {
            if let Err(error) = ensure_free(&path) {
                break Err(error);
            }
            next_free_check = now + Duration::from_secs(1);
        }
        let receive_timeout = if store.pending_count() == 0 {
            Duration::from_millis(100)
        } else {
            Duration::from_millis(100).saturating_sub(batch_started.elapsed())
        };
        match source.receive(receive_timeout) {
            Ok(Some(frame)) => {
                let Ok(timestamp) = u64::try_from(frame.timestamp.as_nanos()) else {
                    session.observed_uncommitted = Some(1);
                    break Err(RpcError::new(
                        "capture_error",
                        "packet timestamp outside supported range",
                    ));
                };
                if store.pending_count() > 0 && store.would_rotate(frame.data.len()) {
                    if let Err(error) = commit_batch(&mut store, &mut session, &mut committed) {
                        storage_failed = true;
                        session.observed_uncommitted = Some(store.pending_count() as u64 + 1);
                        break Err(error);
                    }
                    pending_bytes = 0;
                    batch_started = Instant::now();
                }
                if let Err(error) = store.append_buffered(timestamp, frame.original_len, frame.data)
                {
                    if matches!(error, StoreError::Quota) && store.pending_count() > 0 {
                        if let Err(commit_error) =
                            commit_batch(&mut store, &mut session, &mut committed)
                        {
                            storage_failed = true;
                            session.observed_uncommitted = Some(store.pending_count() as u64 + 1);
                            break Err(commit_error);
                        }
                    } else if !matches!(error, StoreError::Quota) {
                        storage_failed = true;
                    }
                    session.observed_uncommitted = Some(store.pending_count() as u64 + 1);
                    break Err(error.into());
                }
                pending_bytes += frame.data.len() + 16;
                session.first_ns =
                    Some(session.first_ns.map_or(timestamp, |old| old.min(timestamp)));
                session.last_ns = Some(session.last_ns.map_or(timestamp, |old| old.max(timestamp)));
                let truncated = u64::from(frame.data.len() < frame.original_len as usize);
                session.truncated = session.truncated.map(|count| count + truncated);
                #[cfg(test)]
                if TEST_PAUSE_PENDING.load(Ordering::SeqCst) {
                    TEST_PENDING_REACHED.store(true, Ordering::SeqCst);
                    let until = Instant::now() + Duration::from_secs(5);
                    while TEST_PAUSE_PENDING.load(Ordering::SeqCst) && Instant::now() < until {
                        thread::sleep(Duration::from_millis(1));
                    }
                }
            }
            Ok(None) => (),
            Err(error) => {
                session.observed_uncommitted = None;
                break Err(RpcError::new("capture_error", error));
            }
        }
        // A stop received while a frame was being processed belongs to the
        // terminal flush path, after the socket has been closed.
        if cancel.load(Ordering::Acquire) {
            break Ok("requested");
        }
        if store.pending_count() > 0
            && (store.pending_count() >= 256
                || pending_bytes >= 1_048_576
                || batch_started.elapsed() >= Duration::from_millis(100))
        {
            #[cfg(test)]
            TEST_COMMIT_ROUTE.store(1, Ordering::SeqCst);
            if let Err(error) = commit_batch(&mut store, &mut session, &mut committed) {
                storage_failed = true;
                session.observed_uncommitted = Some(store.pending_count() as u64);
                break Err(error);
            }
            pending_bytes = 0;
            batch_started = Instant::now();
        }
        if published.elapsed() >= Duration::from_millis(500) && committed.packets != published_count
        {
            // Only a committed prefix is published; a new batch may be in flight.
            let pending = store.pending_count() as u64;
            let mut snapshot = committed.clone();
            snapshot.observed_uncommitted = Some(pending);
            if let Err(error) = persist(&path, &snapshot) {
                break Err(error);
            }
            publish(&registry, &snapshot);
            published_count = snapshot.packets;
            published = Instant::now();
        }
    };
    // Stop observing before terminal disk I/O so final kernel stats do not
    // include arrivals while the final batch is being synced.
    let final_kernel_dropped = source.dropped();
    drop(source);
    let ended_ns = now_ns();
    let observed_at_break = session.observed_uncommitted;
    if !storage_failed && store.pending_count() > 0 {
        #[cfg(test)]
        TEST_COMMIT_ROUTE.store(2, Ordering::SeqCst);
        if let Err(error) = commit_batch(&mut store, &mut session, &mut committed) {
            storage_failed = true;
            session.observed_uncommitted =
                observed_at_break.and_then(|n| n.checked_add(store.pending_count() as u64));
            reason = Err(error);
        } else {
            session.observed_uncommitted = observed_at_break;
        }
    }
    if storage_failed {
        let uncommitted = session.observed_uncommitted;
        session = committed;
        session.observed_uncommitted = uncommitted;
    }
    session.kernel_dropped = final_kernel_dropped;
    session.ended_ns = Some(ended_ns);
    let sealed = if storage_failed {
        Ok(())
    } else {
        store.seal().map_err(RpcError::from)
    };
    if !storage_failed {
        update_storage(&mut session, &store);
    }
    if storage_failed {
        reason = recover_failed_prefix(&path, &mut session, reason);
    }
    finalize_capture(&path, &mut session, sealed.and(reason));
    if let Err(error) = persist(&path, &session) {
        eprintln!(
            "session {} final receipt failed: {error}",
            session.session_id
        );
        session.state = State::Failed;
        session.stop_reason = Some(error.code.into());
        session.recovery_state = Some(RecoveryState::ReceiptNotPersisted);
        session.message = Some(format!(
            "final receipt could not be persisted: {}",
            error.message
        ));
    }
    publish(&registry, &session);
}

#[cfg(any(target_os = "linux", test))]
fn recover_failed_prefix(
    path: &Path,
    session: &mut Session,
    reason: Result<&'static str, RpcError>,
) -> Result<&'static str, RpcError> {
    // Do not retry the failed sync. A failure to validate the newest prefix
    // must not erase independently sealed earlier segment IDs.
    if let Err(recovery_error) = reopen_checkpoint(&path.join("records"), session) {
        return Err(match reason {
            Err(previous) => RpcError::new(
                previous.code,
                format!(
                    "{}; committed prefix unavailable: {}",
                    previous.message, recovery_error.message
                ),
            ),
            Ok(_) => recovery_error,
        });
    }
    reason
}

#[cfg(target_os = "linux")]
fn commit_batch(
    store: &mut Store,
    session: &mut Session,
    committed: &mut Session,
) -> Result<(), RpcError> {
    store.commit().map_err(RpcError::from)?;
    update_storage(session, store);
    session.observed_uncommitted = Some(0);
    *committed = session.clone();
    Ok(())
}

#[cfg(target_os = "linux")]
fn update_storage(session: &mut Session, store: &Store) {
    session.packets = store.count();
    session.used_bytes = Some(store.used_bytes());
    session.sealed_segments = store.sealed_segments();
}

#[cfg(any(target_os = "linux", test))]
fn finalize_capture(path: &Path, session: &mut Session, result: Result<&str, RpcError>) {
    let result = match record_usage(&path.join("records")) {
        Ok(bytes) => {
            session.used_bytes = Some(bytes);
            result
        }
        Err(error) => {
            session.used_bytes = None;
            let message = match result {
                Ok(_) => format!("could not audit retained capture files: {}", error.message),
                Err(previous) => format!(
                    "{}; could not audit retained capture files: {}",
                    previous.message, error.message
                ),
            };
            Err(RpcError::new(error.code, message))
        }
    };
    match result {
        Ok(reason) => {
            session.state = State::Stopped;
            session.stop_reason = Some(reason.into());
        }
        Err(error) => {
            session.state = if error.code == "quota" && session.used_bytes.is_some() {
                State::Stopped
            } else {
                State::Failed
            };
            session.stop_reason = Some(error.code.into());
            session.message = Some(error.message);
        }
    }
}

#[cfg(target_os = "linux")]
fn publish(registry: &Mutex<Registry>, session: &Session) {
    if let Ok(mut registry) = registry.lock() {
        if let Some(old) = registry.sessions.get_mut(&session.session_id) {
            let was_stopping = old.state == State::Stopping;
            *old = session.clone();
            if was_stopping && old.state == State::Running {
                old.state = State::Stopping;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use protocol_analyzer_core::Capture;

    fn request(agent: &Agent, op: &str, args: Value) -> Result<Value, RpcError> {
        agent.dispatch(op, args.as_object().unwrap().clone())
    }

    #[test]
    fn failed_newest_prefix_preserves_prior_sealed_segment() {
        let temp = std::env::temp_dir().join(format!(
            "pa-older-sealed-{}-{}",
            std::process::id(),
            now_ns()
        ));
        private_dir(&temp).unwrap();
        let root = temp.join("sessions");
        let path = root.join("older");
        private_dir(&root).unwrap();
        private_dir(&path).unwrap();
        let limits = Limits {
            quota: 300_000,
            segment: MIN_SEGMENT,
        };
        let mut store = Store::open(
            path.join("records"),
            limits.quota - SESSION_BUDGET,
            limits.segment,
        )
        .unwrap();
        store.append(1, 40_000, &[1; 40_000]).unwrap();
        store.append(2, 40_000, &[2; 40_000]).unwrap();
        assert_eq!(store.sealed_segments(), 1);
        let mut session = Session::running(
            "older".into(),
            "lo".into(),
            limits.quota - SESSION_BUDGET,
            None,
        );
        session.packets = store.count();
        session.sealed_segments = store.sealed_segments();
        drop(store);
        let broken = path.join("records/segment-0000000000000001.pcap");
        let len = fs::metadata(&broken).unwrap().len();
        OpenOptions::new()
            .write(true)
            .open(broken)
            .unwrap()
            .set_len(len - 1)
            .unwrap();
        let reason = recover_failed_prefix(
            &path,
            &mut session,
            Err(RpcError::new("storage_error", "original failure")),
        );
        assert_eq!(session.sealed_segments, 1);
        let error = reason.unwrap_err();
        assert_eq!(error.code, "storage_error");
        assert!(error.message.contains("original failure"));
        assert!(error.message.contains("committed prefix unavailable"));
        finalize_capture(&path, &mut session, Err(error));
        persist(&path, &session).unwrap();
        let agent = Agent::open(&temp, limits, Vec::new()).unwrap();
        let segments = request(&agent, "segments", json!({"session_id":"older"})).unwrap();
        assert_eq!(segments["segments"].as_array().unwrap().len(), 1);
        let old = request(
            &agent,
            "export_chunk",
            json!({"session_id":"older","segment":1,"offset":"0","limit":31}),
        )
        .unwrap();
        assert_eq!(old["offset"], "0");
        assert!(request(
            &agent,
            "segments",
            json!({"session_id":"older", "after_segment":1})
        )
        .unwrap()["segments"]
            .as_array()
            .unwrap()
            .is_empty());
        agent.shutdown().unwrap();
        fs::remove_dir_all(temp).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires an isolated network namespace with loopback and packet socket permission"]
    fn stop_with_pending_index_sync_failure_preserves_checkpoint_on_restart() {
        sync_failure_preserves_checkpoint(true);
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires an isolated network namespace with loopback and packet socket permission"]
    fn running_index_sync_failure_preserves_checkpoint_on_restart() {
        sync_failure_preserves_checkpoint(false);
    }

    #[cfg(target_os = "linux")]
    fn sync_failure_preserves_checkpoint(stop_first: bool) {
        use std::net::UdpSocket;
        let temp =
            std::env::temp_dir().join(format!("pa-stop-fault-{}-{}", std::process::id(), now_ns()));
        private_dir(&temp).unwrap();
        let limits = Limits {
            quota: 1_048_576,
            segment: 65_600,
        };
        let agent = Agent::open(&temp, limits, vec!["lo".into()]).unwrap();
        let args = json!({"session_id":"stop-fault"});
        let listener = UdpSocket::bind("127.0.0.1:0").unwrap();
        let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
        request(
            &agent,
            "start",
            json!({"session_id":"stop-fault","interface":"lo"}),
        )
        .unwrap();
        sender
            .send_to(b"committed-before-failure", listener.local_addr().unwrap())
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if request(&agent, "status", args.clone()).unwrap()["packets"]
                .as_str()
                .unwrap()
                .parse::<u64>()
                .unwrap()
                > 0
            {
                break;
            }
            assert!(Instant::now() < deadline, "no committed baseline");
            thread::sleep(Duration::from_millis(10));
        }
        thread::sleep(Duration::from_millis(700));
        let baseline = request(&agent, "status", args.clone()).unwrap();
        let watermark = baseline["packets"]
            .as_str()
            .unwrap()
            .parse::<u64>()
            .unwrap();
        let record_dir = temp.join("sessions/stop-fault/records");
        let before_bytes = record_usage(&record_dir).unwrap();
        let original_index = fs::read(record_dir.join("index")).unwrap();
        let original_segment = fs::read(record_dir.join("segment-0000000000000000.pcap")).unwrap();
        let original_packet = request(
            &agent,
            "packet",
            json!({"session_id":"stop-fault","packet_id":"1"}),
        )
        .unwrap()["raw_hex"]
            .clone();
        TEST_PENDING_REACHED.store(false, Ordering::SeqCst);
        TEST_COMMIT_ROUTE.store(0, Ordering::SeqCst);
        TEST_PAUSE_PENDING.store(true, Ordering::SeqCst);
        sender
            .send_to(b"pending-stop-failure", listener.local_addr().unwrap())
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while !TEST_PENDING_REACHED.load(Ordering::SeqCst) {
            assert!(Instant::now() < deadline, "pending hook not reached");
            thread::sleep(Duration::from_millis(1));
        }
        crate::storage::TEST_FAIL_INDEX_SYNC.store(true, Ordering::SeqCst);
        if stop_first {
            assert_eq!(
                request(&agent, "stop", args.clone()).unwrap()["state"],
                "stopping"
            );
        }
        TEST_PAUSE_PENDING.store(false, Ordering::SeqCst);
        let deadline = Instant::now() + Duration::from_secs(5);
        let failed = loop {
            let status = request(&agent, "status", args.clone()).unwrap();
            if status["state"] == "failed" {
                break status;
            }
            assert!(
                Instant::now() < deadline,
                "capture failed to stop: {status}"
            );
            thread::sleep(Duration::from_millis(5));
        };
        crate::storage::TEST_FAIL_INDEX_SYNC.store(false, Ordering::SeqCst);
        assert_eq!(
            TEST_COMMIT_ROUTE.load(Ordering::SeqCst),
            if stop_first { 2 } else { 1 }
        );
        assert_eq!(failed["stop_reason"], "storage_error");
        assert!(failed["message"]
            .as_str()
            .unwrap()
            .contains("injected index sync failure"));
        assert_eq!(failed["packets"], watermark.to_string());
        assert!(
            failed["observed_uncommitted"]
                .as_str()
                .unwrap()
                .parse::<u64>()
                .unwrap()
                >= 1
        );
        assert!(record_usage(&record_dir).unwrap() > before_bytes);
        let retained_bytes = record_usage(&record_dir).unwrap();
        assert_eq!(failed["used_bytes"], retained_bytes.to_string());
        assert_eq!(
            failed["project_used_bytes"],
            (retained_bytes + SESSION_BUDGET).to_string()
        );
        assert!(fs::read(record_dir.join("index"))
            .unwrap()
            .starts_with(&original_index));
        assert!(fs::read(record_dir.join("segment-0000000000000000.pcap"))
            .unwrap()
            .starts_with(&original_segment));
        assert_eq!(
            request(
                &agent,
                "packet",
                json!({"session_id":"stop-fault","packet_id":"1"})
            )
            .unwrap()["raw_hex"],
            original_packet
        );
        assert!(request(
            &agent,
            "packet",
            json!({"session_id":"stop-fault","packet_id":(watermark+1).to_string()})
        )
        .is_err());
        let segments = request(&agent, "segments", args.clone()).unwrap();
        assert_eq!(
            segments["segments"][0]["bytes"],
            original_segment.len().to_string()
        );
        let mut bytes = Vec::new();
        let mut offset = Some("0".to_string());
        while let Some(next) = offset {
            let chunk = request(
                &agent,
                "export_chunk",
                json!({"session_id":"stop-fault","segment":1,"offset":next,"limit":31}),
            )
            .unwrap();
            for pair in chunk["bytes_hex"]
                .as_str()
                .unwrap()
                .as_bytes()
                .chunks_exact(2)
            {
                bytes.push(u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap());
            }
            offset = chunk["next_offset"].as_str().map(str::to_owned);
        }
        assert_eq!(bytes, original_segment);
        agent.shutdown().unwrap();
        drop(agent);
        let recovered = Agent::open(&temp, limits, vec!["lo".into()]).unwrap();
        let after = request(&recovered, "status", args).unwrap();
        assert_eq!(after["state"], "failed");
        assert_eq!(after["packets"], watermark.to_string());
        assert_eq!(
            request(
                &recovered,
                "packet",
                json!({"session_id":"stop-fault","packet_id":"1"})
            )
            .unwrap()["raw_hex"],
            original_packet
        );
        assert!(
            after["used_bytes"]
                .as_str()
                .unwrap()
                .parse::<u64>()
                .unwrap()
                > before_bytes
        );
        assert_eq!(after["used_bytes"], retained_bytes.to_string());
        assert_eq!(
            after["project_used_bytes"],
            (retained_bytes + SESSION_BUDGET).to_string()
        );
        assert!(request(
            &recovered,
            "packet",
            json!({"session_id":"stop-fault","packet_id":(watermark+1).to_string()})
        )
        .is_err());
        let restored_segments =
            request(&recovered, "segments", json!({"session_id":"stop-fault"})).unwrap();
        assert_eq!(
            restored_segments["segments"][0]["bytes"],
            original_segment.len().to_string()
        );
        let full = request(
            &recovered,
            "export_chunk",
            json!({"session_id":"stop-fault","segment":1,"offset":"0","limit":32768}),
        )
        .unwrap();
        let restored: Vec<u8> = full["bytes_hex"]
            .as_str()
            .unwrap()
            .as_bytes()
            .chunks_exact(2)
            .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
            .collect();
        assert_eq!(restored, original_segment);
        eprintln!("fault stop_first={stop_first} watermark={watermark} before_bytes={before_bytes} failed_used={} observed_uncommitted={} restart_state={} restart_packets={} restart_used={} beyond=not_found prefix_export=equal", failed["used_bytes"], failed["observed_uncommitted"], after["state"], after["packets"], after["used_bytes"]);
        recovered.shutdown().unwrap();
        fs::remove_dir_all(temp).unwrap();
    }

    #[test]
    fn interrupted_recording_reopens_with_stable_ids_filters_and_lossless_segment_download() {
        let temp =
            std::env::temp_dir().join(format!("pa-agent-test-{}-{}", std::process::id(), now_ns()));
        private_dir(&temp).unwrap();
        let limits = Limits {
            quota: 160_000,
            segment: MIN_SEGMENT,
        };
        let session_dir = temp.join("sessions").join("fixture");
        private_dir(&temp.join("sessions")).unwrap();
        private_dir(&session_dir).unwrap();
        let fixture =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/demo_traffic.pcap");
        let original = Capture::open(fixture).unwrap();
        let mut session = Session::running(
            "fixture".into(),
            "test0".into(),
            limits.quota - SESSION_BUDGET,
            None,
        );
        let mut store = Store::open(
            session_dir.join("records"),
            session.quota_bytes,
            limits.segment,
        )
        .unwrap();
        for packet in &original.packets {
            store
                .append(
                    packet.timestamp_ns.unwrap() as u64,
                    packet.original_len,
                    &packet.data,
                )
                .unwrap();
        }
        session.packets = store.count();
        session.used_bytes = Some(store.used_bytes());
        persist(&session_dir, &session).unwrap();
        drop(store);
        let agent = Agent::open(&temp, limits, Vec::new()).unwrap();
        let status = request(&agent, "status", json!({"session_id":"fixture"})).unwrap();
        assert_eq!(status["state"], "interrupted");
        assert!(status["kernel_dropped"].is_null());
        assert_eq!(status["packets"], original.packets.len().to_string());
        let rows = request(&agent, "rows", json!({"session_id":"fixture","limit":2})).unwrap();
        assert_eq!(rows["rows"][0]["packet_id"], "1");
        assert_eq!(rows["next_after_id"], "2");
        let rows = request(
            &agent,
            "rows",
            json!({
                "session_id":"fixture", "after_id":"1", "through_id": rows["snapshot_last_id"],
                "filter":{"protocol":"icmpv4"}
            }),
        )
        .unwrap();
        assert!(rows["rows"]
            .as_array()
            .unwrap()
            .iter()
            .all(|row| row["protocol"] == "ICMP"));
        assert!(!rows["rows"].as_array().unwrap().is_empty());
        let packet = request(
            &agent,
            "packet",
            json!({"session_id":"fixture","packet_id":"1"}),
        )
        .unwrap();
        assert_eq!(
            packet["raw_hex"].as_str().unwrap().len(),
            original.packets[0].data.len() * 2
        );
        assert_eq!(
            packet["row"]["time_ns"],
            original.packets[0].timestamp_ns.unwrap().to_string()
        );
        let first = original
            .packets
            .iter()
            .filter_map(|p| p.timestamp_ns)
            .min()
            .unwrap();
        let last = original
            .packets
            .iter()
            .filter_map(|p| p.timestamp_ns)
            .max()
            .unwrap();
        let bins = request(&agent, "buckets", json!({
            "session_id":"fixture", "start_ns": first.to_string(), "end_ns": (last+1).to_string(),
            "width_ns": (last-first+1).to_string()
        })).unwrap();
        assert_eq!(bins["buckets"][0]["count"], original.packets.len());
        let segments = request(&agent, "segments", json!({"session_id":"fixture"})).unwrap();
        assert_eq!(segments["segments"][0]["format"], "pcap");
        let mut exported = Vec::new();
        let mut offset = Some("0".to_owned());
        while let Some(next) = offset {
            let result = request(
                &agent,
                "export_chunk",
                json!({"session_id":"fixture","segment":1,"offset":next,"limit":31}),
            )
            .unwrap();
            for pair in result["bytes_hex"]
                .as_str()
                .unwrap()
                .as_bytes()
                .chunks_exact(2)
            {
                exported.push(u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap());
            }
            offset = result["next_offset"].as_str().map(str::to_owned);
        }
        let copy = temp.join("download.pcap");
        fs::write(&copy, exported).unwrap();
        let reopened = Capture::open(copy).unwrap();
        assert_eq!(reopened.packets.len(), original.packets.len());
        for (expected, actual) in original.packets.iter().zip(&reopened.packets) {
            assert_eq!(actual.timestamp_ns, expected.timestamp_ns);
            assert_eq!(actual.original_len, expected.original_len);
            assert_eq!(actual.data, expected.data);
        }
        fs::remove_dir_all(temp).unwrap();
    }

    #[test]
    fn frames_batch_reads_only_the_fixed_committed_prefix_with_exact_metadata() {
        let temp = std::env::temp_dir().join(format!(
            "pa-frames-fixture-{}-{}",
            std::process::id(),
            now_ns()
        ));
        private_dir(&temp).unwrap();
        let session_dir = temp.join("sessions").join("frame-fixture");
        private_dir(&temp.join("sessions")).unwrap();
        private_dir(&session_dir).unwrap();
        let fixture =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/demo_traffic.pcap");
        let original = Capture::open(fixture).unwrap();
        let mut session =
            Session::running("frame-fixture".into(), "fixture0".into(), 100_000_000, None);
        let mut store = Store::open(session_dir.join("records"), 100_000_000, MIN_SEGMENT).unwrap();
        for packet in &original.packets {
            store
                .append(
                    packet.timestamp_ns.unwrap() as u64,
                    packet.original_len,
                    &packet.data,
                )
                .unwrap();
        }
        session.packets = store.count();
        session.used_bytes = Some(store.used_bytes());
        session.sealed_segments = store.sealed_segments();
        let snapshot = session.packets;
        persist(&session_dir, &session).unwrap();

        // The recovered (interrupted) session and an explicitly stopped session
        // use the same committed count. Appending after this cursor cannot leak in.
        let agent = Agent::open(&temp, Limits::default(), Vec::new()).unwrap();
        let first_batch = request(
            &agent,
            "frames",
            json!({"session_id":"frame-fixture", "limit":2}),
        )
        .unwrap();
        assert_eq!(first_batch["snapshot_last_id"], snapshot.to_string());
        assert_eq!(first_batch["next_after_id"], "2");
        for (ordinal, actual) in first_batch["frames"].as_array().unwrap().iter().enumerate() {
            let expected = &original.packets[ordinal];
            assert_eq!(actual["packet_id"], (ordinal + 1).to_string());
            assert_eq!(
                actual["time_ns"],
                expected.timestamp_ns.unwrap().to_string()
            );
            assert_eq!(actual["linktype"], 1);
            assert_eq!(actual["captured_len"], expected.data.len());
            assert_eq!(actual["original_len"], expected.original_len);
            let expected_hex: String = expected.data.iter().map(|b| format!("{b:02x}")).collect();
            assert_eq!(actual["raw_hex"], expected_hex);
        }
        let tail = request(&agent, "frames", json!({
            "session_id":"frame-fixture", "after_id":"1", "through_id":snapshot.to_string(), "limit":2
        })).unwrap();
        assert_eq!(tail["frames"][0]["packet_id"], "2");
        assert_eq!(tail["snapshot_last_id"], snapshot.to_string());
        let ordinary = request(
            &agent,
            "frames",
            json!({"session_id":"frame-fixture", "limit":query::MAX_FRAMES}),
        )
        .unwrap();
        assert_eq!(
            ordinary["frames"].as_array().unwrap().len(),
            original.packets.len()
        );
        assert_eq!(ordinary["next_after_id"], Value::Null);
        assert!(request(
            &agent,
            "frames",
            json!({"session_id":"frame-fixture", "after_id":u64::MAX.to_string()})
        )
        .is_err());
        assert!(request(
            &agent,
            "frames",
            json!({"session_id":"frame-fixture", "after_id":"2", "through_id":"1"})
        )
        .is_err());
        assert!(request(
            &agent,
            "frames",
            json!({"session_id":"frame-fixture", "through_id":(snapshot + 1).to_string()})
        )
        .is_err());
        assert!(request(
            &agent,
            "frames",
            json!({"session_id":"frame-fixture", "limit":129})
        )
        .is_err());
        let empty = request(&agent, "frames", json!({
            "session_id":"frame-fixture", "after_id":snapshot.to_string(), "through_id":snapshot.to_string()
        })).unwrap();
        assert!(empty["frames"].as_array().unwrap().is_empty());

        // An append after the session's published count is invisible, and a
        // repeat request against the same explicit endpoint is byte stable.
        let _ = store.append(999_999_999, 1, &[0xaa]).unwrap();
        let repeated = request(&agent, "frames", json!({
            "session_id":"frame-fixture", "after_id":"0", "through_id":snapshot.to_string(), "limit":2
        })).unwrap();
        assert_eq!(repeated, first_batch);
        let mut active_view = agent.session("frame-fixture").unwrap().clone();
        active_view.state = State::Running;
        let mut stopped_view = active_view.clone();
        stopped_view.state = State::Stopped;
        let args = json!({"session_id":"frame-fixture", "limit":2})
            .as_object()
            .unwrap()
            .clone();
        let active_result = query::dispatch(
            "frames",
            args.clone(),
            &session_dir.join("records"),
            &active_view,
        )
        .unwrap();
        let stopped_result =
            query::dispatch("frames", args, &session_dir.join("records"), &stopped_view).unwrap();
        assert_eq!(active_result, stopped_result);

        let response_bytes = serde_json::to_vec(&first_batch).unwrap().len();
        assert!(response_bytes + 256 < wire::MAX_RESPONSE);
        agent.shutdown().unwrap();
        drop(store);
        fs::remove_dir_all(temp).unwrap();
    }

    #[test]
    fn frames_batch_caps_worst_case_hex_before_v1_response_limit() {
        let temp =
            std::env::temp_dir().join(format!("pa-frames-max-{}-{}", std::process::id(), now_ns()));
        private_dir(&temp).unwrap();
        let session_dir = temp.join("sessions").join("max-fixture");
        private_dir(&temp.join("sessions")).unwrap();
        private_dir(&session_dir).unwrap();
        let mut session =
            Session::running("max-fixture".into(), "fixture0".into(), 10_000_000, None);
        let mut store = Store::open(session_dir.join("records"), 10_000_000, 500_000).unwrap();
        let bytes = vec![0x5a; 65_535];
        for i in 0..(query::MAX_FRAMES + 1) {
            store
                .append(1_700_000_000_000_000_000 + i as u64, 65_535, &bytes)
                .unwrap();
        }
        session.packets = store.count();
        session.used_bytes = Some(store.used_bytes());
        session.sealed_segments = store.sealed_segments();
        persist(&session_dir, &session).unwrap();
        drop(store);
        let agent = Agent::open(&temp, Limits::default(), Vec::new()).unwrap();
        let result = request(
            &agent,
            "frames",
            json!({"session_id":"max-fixture", "limit":query::MAX_FRAMES}),
        )
        .unwrap();
        let returned = result["frames"].as_array().unwrap().len();
        assert!(returned > 0 && returned < query::MAX_FRAMES);
        assert_eq!(result["next_after_id"], returned.to_string());
        assert!(serde_json::to_vec(&result).unwrap().len() + 256 < wire::MAX_RESPONSE);
        assert!(
            request(
                &agent,
                "packet",
                json!({"session_id":"max-fixture", "packet_id":"1"})
            )
            .unwrap()["raw_hex"]
                .as_str()
                .unwrap()
                .len()
                < wire::MAX_RESPONSE
        );
        agent.shutdown().unwrap();
        fs::remove_dir_all(temp).unwrap();
    }

    #[test]
    fn range_views_preserve_snapshot_time_range_and_reverse_cursors() {
        let temp = std::env::temp_dir().join(format!(
            "pa-range-fixture-{}-{}",
            std::process::id(),
            now_ns()
        ));
        private_dir(&temp).unwrap();
        let session_dir = temp.join("sessions").join("range-fixture");
        private_dir(&temp.join("sessions")).unwrap();
        private_dir(&session_dir).unwrap();
        let fixture =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/demo_traffic.pcap");
        let original = Capture::open(fixture).unwrap();
        let mut session =
            Session::running("range-fixture".into(), "fixture0".into(), 100_000_000, None);
        let mut store = Store::open(session_dir.join("records"), 100_000_000, MIN_SEGMENT).unwrap();
        for packet in &original.packets {
            store
                .append(
                    packet.timestamp_ns.unwrap() as u64,
                    packet.original_len,
                    &packet.data,
                )
                .unwrap();
        }
        session.packets = store.count();
        session.used_bytes = Some(store.used_bytes());
        session.sealed_segments = store.sealed_segments();
        let snapshot = session.packets;
        persist(&session_dir, &session).unwrap();
        drop(store);

        let agent = Agent::open(&temp, Limits::default(), Vec::new()).unwrap();
        let hello = request(&agent, "hello", json!({})).unwrap();
        assert_eq!(hello["range_view"], 1);
        assert_eq!(hello["range_bucket_protocols"], 1);

        let times: Vec<i128> = original
            .packets
            .iter()
            .map(|packet| i128::from(packet.timestamp_ns.unwrap()))
            .collect();
        let start = *times.iter().min().unwrap();
        let end = *times.iter().max().unwrap() + 1;
        let span = end - start;
        let width = (span + 2) / 3;
        let range = json!({
            "session_id":"range-fixture", "through_id":snapshot.to_string(),
            "start_ns":start.to_string(), "end_ns":end.to_string()
        });
        // Derive the oracle from the source fixture. The legacy `rows` API is
        // independently capped and may return only its first page, so it
        // cannot establish complete coverage for this paginated range query.
        let expected_desc: Vec<String> = (1..=snapshot).rev().map(|id| id.to_string()).collect();

        let mut before = (snapshot + 1).to_string();
        let mut actual_desc = Vec::new();
        let mut page_count = 0;
        loop {
            page_count += 1;
            assert!(page_count < 10);
            let result = request(
                &agent,
                "range_rows",
                json!({
                    "session_id":"range-fixture", "through_id":snapshot.to_string(),
                    "start_ns":start.to_string(), "end_ns":end.to_string(),
                    "before_id":before, "limit":3
                }),
            )
            .unwrap();
            assert_eq!(result["snapshot_last_id"], snapshot.to_string());
            for row in result["rows"].as_array().unwrap() {
                actual_desc.push(row["packet_id"].as_str().unwrap().to_owned());
                let id = row["packet_id"].as_str().unwrap().parse::<usize>().unwrap();
                assert_eq!(
                    row["time_ns"],
                    original.packets[id - 1].timestamp_ns.unwrap().to_string()
                );
            }
            match result["next_before_id"].as_str() {
                Some(next) => {
                    assert!(next.parse::<u64>().unwrap() < before.parse::<u64>().unwrap());
                    before = next.to_owned();
                }
                None => break,
            }
        }
        assert_eq!(actual_desc, expected_desc);

        let filtered_actual = request(
            &agent,
            "range_rows",
            json!({
                "session_id":"range-fixture", "through_id":snapshot.to_string(),
                "start_ns":start.to_string(), "end_ns":end.to_string(),
                "limit":128, "filter":{"protocol":"icmpv4"}
            }),
        )
        .unwrap();
        let filtered_expected_desc: Vec<_> = original
            .packets
            .iter()
            .enumerate()
            .filter(|(_, packet)| packet.protocol == "ICMP")
            .map(|(index, _)| json!((index + 1).to_string()))
            .rev()
            .collect();
        let filtered_actual_ids: Vec<_> = filtered_actual["rows"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row["packet_id"].clone())
            .collect();
        assert_eq!(filtered_actual_ids, filtered_expected_desc);

        let range_bucket_args = json!({
            "session_id":"range-fixture", "through_id":snapshot.to_string(),
            "start_ns":start.to_string(), "end_ns":end.to_string(),
            "width_ns":width.to_string(), "filter":{"protocol":"icmpv4"}
        });
        let old_buckets = request(
            &agent,
            "buckets",
            json!({
                "session_id":"range-fixture", "start_ns":start.to_string(),
                "end_ns":end.to_string(), "width_ns":width.to_string(),
                "filter":{"protocol":"icmpv4"}
            }),
        )
        .unwrap();
        let range_buckets = request(&agent, "range_buckets", range_bucket_args.clone()).unwrap();
        assert_eq!(range_buckets["buckets"], old_buckets["buckets"]);
        assert!(range_buckets["next_after_id"].is_null());
        let old_unfiltered = request(
            &agent,
            "buckets",
            json!({
                "session_id":"range-fixture", "start_ns":start.to_string(),
                "end_ns":end.to_string(), "width_ns":width.to_string()
            }),
        )
        .unwrap();
        let new_unfiltered = request(
            &agent,
            "range_buckets",
            json!({
                "session_id":"range-fixture", "start_ns":start.to_string(),
                "end_ns":end.to_string(), "width_ns":width.to_string()
            }),
        )
        .unwrap();
        assert_eq!(new_unfiltered["buckets"], old_unfiltered["buckets"]);
        let with_protocols = request(
            &agent,
            "range_buckets",
            json!({
                "session_id":"range-fixture", "through_id":snapshot.to_string(),
                "start_ns":start.to_string(), "end_ns":end.to_string(),
                "width_ns":width.to_string(), "include_protocols":true
            }),
        )
        .unwrap();
        assert!(with_protocols["next_after_id"].is_null());
        for bucket in with_protocols["buckets"].as_array().unwrap() {
            let bucket_start = bucket["start_ns"]
                .as_str()
                .unwrap()
                .parse::<i128>()
                .unwrap();
            let mut expected = std::collections::BTreeMap::<String, u64>::new();
            for packet in &original.packets {
                let time = i128::from(packet.timestamp_ns.unwrap());
                if time >= bucket_start && time < (bucket_start + width).min(end) {
                    *expected.entry(packet.protocol.clone()).or_default() += 1;
                }
            }
            let actual = bucket["protocol_counts"].as_object().unwrap();
            assert_eq!(
                actual.values().map(|v| v.as_u64().unwrap()).sum::<u64>(),
                bucket["count"].as_u64().unwrap()
            );
            assert_eq!(bucket["protocol_counts"], json!(expected));
        }
        assert!(new_unfiltered["buckets"]
            .as_array()
            .unwrap()
            .iter()
            .all(|b| b.get("protocol_counts").is_none()));
        let filtered_protocols = request(
            &agent,
            "range_buckets",
            json!({
                "session_id":"range-fixture", "through_id":snapshot.to_string(),
                "start_ns":start.to_string(), "end_ns":end.to_string(),
                "width_ns":width.to_string(), "include_protocols":true,
                "filter":{"protocol":"icmpv4"}
            }),
        )
        .unwrap();
        for bucket in filtered_protocols["buckets"].as_array().unwrap() {
            assert_eq!(bucket["protocol_counts"], json!({"ICMP":bucket["count"]}));
        }
        let explicit_false = request(
            &agent,
            "range_buckets",
            json!({
                "session_id":"range-fixture", "through_id":snapshot.to_string(),
                "start_ns":start.to_string(), "end_ns":end.to_string(),
                "width_ns":width.to_string(), "include_protocols":false
            }),
        )
        .unwrap();
        assert_eq!(explicit_false["buckets"], new_unfiltered["buckets"]);

        let after_first = request(
            &agent,
            "range_buckets",
            json!({
                "session_id":"range-fixture", "through_id":snapshot.to_string(),
                "after_id":"1", "start_ns":start.to_string(), "end_ns":end.to_string(),
                "width_ns":width.to_string(), "filter":{"protocol":"icmpv4"}
            }),
        )
        .unwrap();
        let old_after_first = request(
            &agent,
            "buckets",
            json!({
                "session_id":"range-fixture", "after_id":"1", "through_id":snapshot.to_string(),
                "start_ns":start.to_string(), "end_ns":end.to_string(),
                "width_ns":width.to_string(), "filter":{"protocol":"icmpv4"}
            }),
        )
        .unwrap();
        assert_eq!(after_first["buckets"], old_after_first["buckets"]);
        assert!(after_first["next_after_id"].is_null());

        let empty_start = end + 100;
        let empty = request(
            &agent,
            "range_buckets",
            json!({
                "session_id":"range-fixture", "start_ns":empty_start.to_string(),
                "end_ns":(empty_start + 10).to_string(), "width_ns":"10"
            }),
        )
        .unwrap();
        assert!(empty["buckets"].as_array().unwrap().is_empty());
        assert!(empty["next_after_id"].is_null());
        let empty_protocols = request(
            &agent,
            "range_buckets",
            json!({
                "session_id":"range-fixture", "start_ns":empty_start.to_string(),
                "end_ns":(empty_start + 10).to_string(), "width_ns":"10",
                "include_protocols":true
            }),
        )
        .unwrap();
        assert!(empty_protocols["buckets"].as_array().unwrap().is_empty());
        assert!(empty_protocols["next_after_id"].is_null());
        assert!(request(
            &agent,
            "range_buckets",
            json!({
                "session_id":"range-fixture", "start_ns":start.to_string(),
                "end_ns":end.to_string(), "width_ns":width.to_string(), "include_protocols":"true"
            })
        )
        .is_err());
        assert!(request(
            &agent,
            "range_rows",
            json!({"session_id":"range-fixture", "before_id":"0", "start_ns":start.to_string(), "end_ns":end.to_string()})
        )
        .is_err());
        assert!(request(
            &agent,
            "range_rows",
            json!({"session_id":"range-fixture", "limit":129, "start_ns":start.to_string(), "end_ns":end.to_string()})
        )
        .is_err());
        assert!(request(
            &agent,
            "range_buckets",
            json!({"session_id":"range-fixture", "through_id":(snapshot + 1).to_string(), "start_ns":start.to_string(), "end_ns":end.to_string(), "width_ns":width.to_string()})
        )
        .is_err());
        assert!(request(&agent, "range_buckets", range).is_err());
        agent.shutdown().unwrap();
        fs::remove_dir_all(temp).unwrap();
    }

    #[test]
    fn range_views_do_not_skip_reverse_tail_at_non_aligned_work_budget_or_raw_cap() {
        let temp = std::env::temp_dir().join(format!(
            "pa-range-budget-{}-{}",
            std::process::id(),
            now_ns()
        ));
        private_dir(&temp).unwrap();
        let session_dir = temp.join("sessions").join("range-budget");
        private_dir(&temp.join("sessions")).unwrap();
        private_dir(&session_dir).unwrap();
        let mut session =
            Session::running("range-budget".into(), "fixture0".into(), 100_000_000, None);
        let mut store = Store::open(session_dir.join("records"), 100_000_000, 500_000).unwrap();
        let base = 1_700_000_000_000_000_000u64;
        let small_frame = [0u8; 64];
        for i in 0..600u64 {
            // Non-monotonic timestamp order exercises arrival-ID versus time order.
            let timestamp = base + ((i * 73) % 600) * 1_000;
            store
                .append(timestamp, small_frame.len() as u32, &small_frame)
                .unwrap();
        }
        let large_frame = vec![0u8; 20_000];
        for i in 0..128u64 {
            store
                .append(
                    base + 1_000_000_000 + i * 1_000,
                    large_frame.len() as u32,
                    &large_frame,
                )
                .unwrap();
        }
        session.packets = store.count();
        session.used_bytes = Some(store.used_bytes());
        session.sealed_segments = store.sealed_segments();
        let snapshot = session.packets;
        persist(&session_dir, &session).unwrap();
        drop(store);
        let agent = Agent::open(&temp, Limits::default(), Vec::new()).unwrap();

        // The 520-entry test budget is deliberately not page-aligned. Empty
        // intervals must advance through skipped pages without losing the
        // high tail of a partially budgeted reverse page.
        let quiet_start = base + 2_000_000_000;
        let quiet_end = quiet_start + 1_000_000;
        let first_empty = request(
            &agent,
            "range_rows",
            json!({
                "session_id":"range-budget", "before_id":(snapshot + 1).to_string(),
                "start_ns":quiet_start.to_string(), "end_ns":quiet_end.to_string()
            }),
        )
        .unwrap();
        assert!(first_empty["rows"].as_array().unwrap().is_empty());
        assert_eq!(first_empty["next_before_id"], "209");
        let second_empty = request(
            &agent,
            "range_rows",
            json!({
                "session_id":"range-budget", "before_id":"209",
                "start_ns":quiet_start.to_string(), "end_ns":quiet_end.to_string()
            }),
        )
        .unwrap();
        assert!(second_empty["rows"].as_array().unwrap().is_empty());
        assert!(second_empty["next_before_id"].is_null());

        let first_empty_buckets = request(
            &agent,
            "range_buckets",
            json!({
                "session_id":"range-budget", "start_ns":quiet_start.to_string(),
                "end_ns":quiet_end.to_string(), "width_ns":"1000000"
            }),
        )
        .unwrap();
        assert!(first_empty_buckets["buckets"]
            .as_array()
            .unwrap()
            .is_empty());
        assert_eq!(first_empty_buckets["next_after_id"], "520");
        let second_empty_buckets = request(
            &agent,
            "range_buckets",
            json!({
                "session_id":"range-budget", "after_id":"520",
                "through_id":snapshot.to_string(), "start_ns":quiet_start.to_string(),
                "end_ns":quiet_end.to_string(), "width_ns":"1000000"
            }),
        )
        .unwrap();
        assert!(second_empty_buckets["buckets"]
            .as_array()
            .unwrap()
            .is_empty());
        assert!(second_empty_buckets["next_after_id"].is_null());

        // Protocol buckets are page contributions at one fixed snapshot. The
        // first range has out-of-order timestamps; the second hits the raw cap.
        for (range_start, range_end, expected) in [
            (base, base + 600_000, 600u64),
            (base + 1_000_000_000, base + 1_000_128_000, 128u64),
        ] {
            let mut cursor = "0".to_owned();
            let mut total = 0u64;
            let mut pages = 0;
            loop {
                pages += 1;
                assert!(pages < 10);
                let result = request(&agent, "range_buckets", json!({
                    "session_id":"range-budget", "through_id":snapshot.to_string(),
                    "after_id":cursor, "start_ns":range_start.to_string(),
                    "end_ns":range_end.to_string(), "width_ns":(range_end-range_start).to_string(),
                    "include_protocols":true
                })).unwrap();
                assert_eq!(result["snapshot_last_id"], snapshot.to_string());
                for bucket in result["buckets"].as_array().unwrap() {
                    let n = bucket["count"].as_u64().unwrap();
                    assert_eq!(
                        bucket["protocol_counts"]
                            .as_object()
                            .unwrap()
                            .values()
                            .map(|v| v.as_u64().unwrap())
                            .sum::<u64>(),
                        n
                    );
                    total += n;
                }
                if let Some(next) = result["next_after_id"].as_str() {
                    assert!(next.parse::<u64>().unwrap() > cursor.parse::<u64>().unwrap());
                    cursor = next.to_owned();
                } else {
                    break;
                }
            }
            assert!(pages > 1);
            assert_eq!(total, expected);
        }

        // 2 MiB permits 104 of these 20,000-byte frames; the unconsumed packet
        // remains behind next_before_id, then pagination returns every ID once.
        let large_start = base + 1_000_000_000;
        let large_end = large_start + 128_000;
        let mut before = (snapshot + 1).to_string();
        let mut ids = Vec::new();
        let mut pages = 0;
        loop {
            pages += 1;
            assert!(pages <= 10);
            let page = request(
                &agent,
                "range_rows",
                json!({
                    "session_id":"range-budget", "before_id":before,
                    "start_ns":large_start.to_string(), "end_ns":large_end.to_string()
                }),
            )
            .unwrap();
            for row in page["rows"].as_array().unwrap() {
                ids.push(row["packet_id"].as_str().unwrap().parse::<u64>().unwrap());
                assert_eq!(row["captured_len"], large_frame.len());
            }
            match page["next_before_id"].as_str() {
                Some(next) => {
                    assert!(next.parse::<u64>().unwrap() < before.parse::<u64>().unwrap());
                    before = next.to_owned();
                }
                None => break,
            }
        }
        let expected: Vec<u64> = (601..=728).rev().collect();
        assert_eq!(ids, expected);
        agent.shutdown().unwrap();
        fs::remove_dir_all(temp).unwrap();
    }

    #[test]
    fn fresh_quota_accounts_raw_tail_and_recovery_preserves_only_acknowledged_packets() {
        let temp = std::env::temp_dir().join(format!(
            "pa-agent-failed-{}-{}",
            std::process::id(),
            now_ns()
        ));
        private_dir(&temp).unwrap();
        let limits = Limits {
            quota: 160_000,
            segment: MIN_SEGMENT,
        };
        let root = temp.join("sessions");
        let session_dir = root.join("fault");
        let records = session_dir.join("records");
        private_dir(&root).unwrap();
        private_dir(&session_dir).unwrap();
        let mut session = Session::running(
            "fault".into(),
            "test0".into(),
            limits.quota - SESSION_BUDGET,
            None,
        );
        let mut store = Store::open(&records, session.quota_bytes, limits.segment).unwrap();
        store.append(1, 16, &[1; 16]).unwrap();
        session.packets = store.count();
        session.used_bytes = Some(store.used_bytes());
        persist(&session_dir, &session).unwrap();
        let agent = Agent::open(&temp, limits, Vec::new()).unwrap();
        assert!(lock(&agent.registry)
            .unwrap()
            .available_capture_quota(&root, limits.quota)
            .is_ok());

        // Model an index fdatasync failure after all bytes reached the filesystem.
        // The storage can be read physically, but no second packet ACK was delivered.
        let raw = records.join("segment-0000000000000000.pcap");
        let acknowledged_bytes = fs::metadata(&raw).unwrap().len();
        store.append(2, 16, &[2; 16]).unwrap();
        drop(store);
        OpenOptions::new()
            .append(true)
            .open(&raw)
            .unwrap()
            .write_all(&[3; 90_000])
            .unwrap();
        let actual =
            fs::metadata(&raw).unwrap().len() + fs::metadata(records.join("index")).unwrap().len();
        assert_eq!(
            lock(&agent.registry)
                .unwrap()
                .available_capture_quota(&root, limits.quota)
                .unwrap_err()
                .code,
            "quota"
        );
        let status = request(&agent, "status", json!({"session_id":"fault"})).unwrap();
        assert_eq!(status["used_bytes"], actual.to_string());
        assert_eq!(
            status["project_used_bytes"],
            (actual + SESSION_BUDGET).to_string()
        );

        // Re-run from the pre-failure checkpoint to simulate loss of the final receipt.
        persist(&session_dir, &session).unwrap();
        let recovered = Agent::open(&temp, limits, Vec::new()).unwrap();
        let status = request(&recovered, "status", json!({"session_id":"fault"})).unwrap();
        assert_eq!(status["recovery_state"], "checkpoint");
        assert_eq!(status["packets"], "1");
        assert_eq!(status["used_bytes"], actual.to_string());
        assert_eq!(
            request(
                &recovered,
                "packet",
                json!({"session_id":"fault","packet_id":"2"})
            )
            .unwrap_err()
            .code,
            "not_found"
        );
        let segments = request(&recovered, "segments", json!({"session_id":"fault"})).unwrap();
        assert_eq!(
            segments["segments"][0]["bytes"],
            acknowledged_bytes.to_string()
        );

        // An explicitly failed receipt also retains its packet watermark across restart.
        finalize_capture(
            &session_dir,
            &mut session,
            Err(RpcError::new(
                "storage_error",
                "injected index sync failure",
            )),
        );
        assert_eq!(session.used_bytes, Some(actual));
        assert_eq!(session.packets, 1);
        persist(&session_dir, &session).unwrap();
        let failed = Agent::open(&temp, limits, Vec::new()).unwrap();
        let status = request(&failed, "status", json!({"session_id":"fault"})).unwrap();
        assert_eq!(status["state"], "failed");
        assert_eq!(status["packets"], "1");
        assert_eq!(status["storage_usage_basis"], "filesystem_snapshot");
        assert_eq!(
            fs::metadata(&raw).unwrap().len() + fs::metadata(records.join("index")).unwrap().len(),
            actual
        );
        fs::remove_dir_all(temp).unwrap();
    }

    #[test]
    fn quota_audit_rejects_symlinks_and_marks_totals_unknown() {
        let temp = std::env::temp_dir().join(format!(
            "pa-agent-audit-{}-{}",
            std::process::id(),
            now_ns()
        ));
        private_dir(&temp).unwrap();
        let limits = Limits::default();
        let agent = Agent::open(&temp, limits, Vec::new()).unwrap();
        let session_dir = agent.root.join("orphan");
        private_dir(&session_dir).unwrap();
        let records = session_dir.join("records");
        std::os::unix::fs::symlink(&temp, &records).unwrap();
        let mut registry = lock(&agent.registry).unwrap();
        assert_eq!(
            registry
                .available_capture_quota(&agent.root, limits.quota)
                .unwrap_err()
                .code,
            "storage_error"
        );
        assert!(registry.usage().is_none());
        let mut session = Session::running("orphan".into(), "test0".into(), limits.quota, None);
        finalize_capture(
            &session_dir,
            &mut session,
            Err(RpcError::new("quota", "requested quota reached")),
        );
        assert_eq!(
            session.wire(registry.usage(), limits.quota)["storage_usage_basis"],
            "unknown"
        );
        assert!(session.used_bytes.is_none());
        assert!(matches!(session.state, State::Failed));
        fs::remove_dir_all(temp).unwrap();
    }

    #[test]
    fn hostile_or_out_of_range_query_arguments_fail_before_storage_reads() {
        let temp = std::env::temp_dir().join(format!(
            "pa-agent-bounds-{}-{}",
            std::process::id(),
            now_ns()
        ));
        private_dir(&temp).unwrap();
        let agent = Agent::open(&temp, Limits::default(), Vec::new()).unwrap();
        assert_eq!(
            request(
                &agent,
                "packet",
                json!({"session_id":"../name", "packet_id":"1"})
            )
            .unwrap_err()
            .code,
            "invalid_request"
        );
        assert_eq!(
            request(&agent, "hello", json!({"extra":true}))
                .unwrap_err()
                .code,
            "invalid_request"
        );
        assert_eq!(
            request(&agent, "sessions", json!({"limit":33}))
                .unwrap_err()
                .code,
            "invalid_request"
        );
        fs::remove_dir_all(temp).unwrap();
    }
}
