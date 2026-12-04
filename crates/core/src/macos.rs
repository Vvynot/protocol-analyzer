//! macOS capture through the system libpcap, with the caller's existing permissions.
//! No permission request, privileged subprocess, interface configuration, or injection.

use crate::{Observation, SourceMetadata};
use std::{
    ffi::{c_char, c_int, CStr, CString},
    fmt,
    ptr::{self, NonNull},
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        mpsc::{self, Receiver, SyncSender, TrySendError},
        Arc, Mutex,
    },
    thread,
    time::Duration,
};

#[path = "macos_authopen.rs"]
mod authopen;

pub use authopen::with_descriptor_spawn_guard;

const SNAPLEN: usize = 65_535;
// The queue holds at most 2048 observations and 32 MiB of Vec allocation.
// Per-observation/channel overhead and the single frame being read are extra.
const QUEUE_CAPACITY: usize = 2_048;
const QUEUE_BYTES: usize = 32 * 1024 * 1024;
const MAX_FILTER: usize = 4_096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ErrorKind {
    PermissionDenied,
    Cancelled,
    InvalidInput,
    Unavailable,
    Stream,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CaptureError {
    pub kind: ErrorKind,
    pub message: String,
}

impl CaptureError {
    fn new(kind: ErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }
}

impl fmt::Display for CaptureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for CaptureError {}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum State {
    Starting,
    Running,
    Stopping,
    Finished(Outcome),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Outcome {
    UserStopped,
    Completed,
    Failed(CaptureError),
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Stats {
    pub decoded: u64,
    pub queue_dropped: u64,
    /// The application queue counter is never used as a kernel counter.
    pub kernel_dropped: Option<u64>,
}

struct Progress {
    stop: AtomicBool,
    state: Mutex<State>,
    decoded: AtomicU64,
    queue_dropped: AtomicU64,
}

pub struct MacCapture {
    interface: String,
    backend: &'static str,
    rx: Receiver<Observation>,
    queued_bytes: Arc<AtomicUsize>,
    progress: Arc<Progress>,
    worker: thread::JoinHandle<()>,
}

impl MacCapture {
    /// Open the requested interface asynchronously, with the caller's effective privileges.
    pub fn start(interface: &str, bpf_filter: &str) -> Result<Self, CaptureError> {
        let (device, filter) = capture_input(interface, bpf_filter)?;
        if unsafe { os::getuid() == 0 || os::geteuid() != os::getuid() } {
            return Err(CaptureError::new(
                ErrorKind::PermissionDenied,
                "Run the desktop as an ordinary user; it does not request administrator access.",
            ));
        }
        begin(interface, QUEUE_CAPACITY, move || {
            Native::open(&device, &filter)
        })
    }

    /// Request a read-only BPF descriptor from Apple's authopen for this session.
    /// Call only in response to explicit user action. Never retries authorization.
    pub fn start_authorized(interface: &str, bpf_filter: &str) -> Result<Self, CaptureError> {
        let (device, filter) = capture_input(interface, bpf_filter)?;
        if unsafe { os::getuid() == 0 || os::geteuid() != os::getuid() } {
            return Err(CaptureError::new(
                ErrorKind::PermissionDenied,
                "Run the desktop as an ordinary user.",
            ));
        }
        begin_with_progress(
            interface,
            "macOS Apple authopen / BPF",
            QUEUE_CAPACITY,
            move |progress| authopen::open(&device, &filter, progress),
        )
    }

    pub fn state(&self) -> State {
        self.progress.state.lock().unwrap().clone()
    }

    /// Take at most `limit` observations without waiting for a packet.
    pub fn drain(&self, limit: usize) -> Vec<Observation> {
        self.rx
            .try_iter()
            .take(limit)
            .map(|frame| {
                self.queued_bytes
                    .fetch_sub(frame.data.capacity(), Ordering::AcqRel);
                frame
            })
            .collect()
    }

    /// Allocated frame bytes reserved for queued or in-flight sends.
    pub fn queued_bytes(&self) -> usize {
        self.queued_bytes.load(Ordering::Acquire)
    }

    pub fn stop(&self) {
        let mut state = self.progress.state.lock().unwrap();
        if !matches!(*state, State::Finished(_)) {
            self.progress.stop.store(true, Ordering::Release);
            *state = State::Stopping;
            self.worker.thread().unpark();
        }
    }

    pub fn stats(&self) -> Stats {
        Stats {
            decoded: self.progress.decoded.load(Ordering::Relaxed),
            queue_dropped: self.progress.queue_dropped.load(Ordering::Relaxed),
            kernel_dropped: None,
        }
    }

    pub fn source(&self) -> SourceMetadata {
        SourceMetadata {
            backend: self.backend.to_owned(),
            interface: Some(self.interface.clone()),
            clock: Some(
                "macOS capture epoch timestamp; integer precision set per observation".to_owned(),
            ),
        }
    }
}

impl Drop for MacCapture {
    fn drop(&mut self) {
        self.stop();
    }
}

fn supported_device(interface: &str) -> bool {
    // Apple's default packet capture may use a dynamically created pktap.
    // Bind only already-present named Ethernet/loopback interfaces in phase one.
    interface.len() < 16
        && ["en", "lo"].iter().any(|prefix| {
            interface
                .strip_prefix(prefix)
                .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        })
}

fn capture_input(interface: &str, filter: &str) -> Result<(CString, CString), CaptureError> {
    if !supported_device(interface) {
        return Err(CaptureError::new(
            ErrorKind::InvalidInput,
            "Select an existing macOS Ethernet (enN) or loopback (loN) interface.",
        ));
    }
    if filter.len() > MAX_FILTER {
        return Err(CaptureError::new(
            ErrorKind::InvalidInput,
            "Capture filter exceeds 4096 bytes.",
        ));
    }
    let device = CString::new(interface).expect("validated interface name");
    let filter = CString::new(filter)
        .map_err(|_| CaptureError::new(ErrorKind::InvalidInput, "Capture filter contains NUL."))?;
    if unsafe { os::if_nametoindex(device.as_ptr()) } == 0 {
        return Err(CaptureError::new(
            ErrorKind::InvalidInput,
            "Selected interface does not exist.",
        ));
    }
    Ok((device, filter))
}

/// Enumerate the OS interface names without opening a capture handle.
pub fn list_interfaces() -> Result<Vec<String>, CaptureError> {
    struct Names(NonNull<os::IfNameIndex>);
    impl Drop for Names {
        fn drop(&mut self) {
            unsafe { os::if_freenameindex(self.0.as_ptr()) };
        }
    }

    let names = Names(NonNull::new(unsafe { os::if_nameindex() }).ok_or_else(|| {
        CaptureError::new(
            ErrorKind::Unavailable,
            std::io::Error::last_os_error().to_string(),
        )
    })?);
    let mut out = Vec::new();
    let mut cur = names.0.as_ptr();
    loop {
        // Darwin guarantees an allocated array ending with a zero index and a null name.
        let item = unsafe { &*cur };
        if item.index == 0 || item.name.is_null() {
            break;
        }
        if let Ok(name) = unsafe { CStr::from_ptr(item.name) }.to_str() {
            if supported_device(name) {
                out.push(name.to_owned());
            }
        }
        cur = unsafe { cur.add(1) };
    }
    out.sort_unstable();
    out.dedup();
    Ok(out)
}

enum Next {
    Idle,
    Frame(Observation),
    End,
}

trait Input {
    fn next(&mut self) -> Result<Next, CaptureError>;
}

fn begin<S: Input, F: FnOnce() -> Result<S, CaptureError> + Send + 'static>(
    interface: &str,
    capacity: usize,
    open: F,
) -> Result<MacCapture, CaptureError> {
    begin_with_progress(interface, "macOS system libpcap", capacity, |_| open())
}

fn begin_with_progress<
    S: Input,
    F: FnOnce(&Progress) -> Result<S, CaptureError> + Send + 'static,
>(
    interface: &str,
    backend: &'static str,
    capacity: usize,
    open: F,
) -> Result<MacCapture, CaptureError> {
    begin_with_limits(interface, backend, capacity, QUEUE_BYTES, open)
}

fn begin_with_limits<S: Input, F: FnOnce(&Progress) -> Result<S, CaptureError> + Send + 'static>(
    interface: &str,
    backend: &'static str,
    capacity: usize,
    byte_limit: usize,
    open: F,
) -> Result<MacCapture, CaptureError> {
    let (tx, rx) = mpsc::sync_channel(capacity);
    let queued_bytes = Arc::new(AtomicUsize::new(0));
    let bg_bytes = Arc::clone(&queued_bytes);
    let progress = Arc::new(Progress {
        stop: AtomicBool::new(false),
        state: Mutex::new(State::Starting),
        decoded: AtomicU64::new(0),
        queue_dropped: AtomicU64::new(0),
    });
    let bg = Arc::clone(&progress);
    let worker = thread::Builder::new()
        .name("macos-pcap".into())
        .spawn(move || {
            let outcome = read_input(&bg, &tx, &bg_bytes, byte_limit, open);
            // read_input already released the native capture handle.
            *bg.state.lock().unwrap() = State::Finished(outcome);
        })
        .map_err(|e| CaptureError::new(ErrorKind::Unavailable, e.to_string()))?;
    Ok(MacCapture {
        interface: interface.to_owned(),
        backend,
        rx,
        queued_bytes,
        progress,
        worker,
    })
}

fn reserve_bytes(bytes: &AtomicUsize, weight: usize, limit: usize) -> bool {
    let mut current = bytes.load(Ordering::Acquire);
    loop {
        let Some(next) = current.checked_add(weight).filter(|next| *next <= limit) else {
            return false;
        };
        match bytes.compare_exchange_weak(current, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return true,
            Err(actual) => current = actual,
        }
    }
}

fn read_input<S: Input>(
    progress: &Progress,
    tx: &SyncSender<Observation>,
    queued_bytes: &AtomicUsize,
    byte_limit: usize,
    open: impl FnOnce(&Progress) -> Result<S, CaptureError>,
) -> Outcome {
    if progress.stop.load(Ordering::Acquire) {
        return Outcome::UserStopped;
    }
    let mut source = match open(progress) {
        Ok(s) => s,
        Err(e) => {
            return if e.kind == ErrorKind::Cancelled || progress.stop.load(Ordering::Acquire) {
                Outcome::UserStopped
            } else {
                Outcome::Failed(e)
            };
        }
    };
    {
        let mut state = progress.state.lock().unwrap();
        if progress.stop.load(Ordering::Acquire) {
            return Outcome::UserStopped;
        }
        *state = State::Running;
    }

    while !progress.stop.load(Ordering::Acquire) {
        match source.next() {
            Ok(Next::Idle) => thread::park_timeout(Duration::from_millis(10)),
            Ok(Next::End) => return Outcome::Completed,
            Ok(Next::Frame(frame)) => {
                progress.decoded.fetch_add(1, Ordering::Relaxed);
                let weight = frame.data.capacity();
                if !reserve_bytes(queued_bytes, weight, byte_limit) {
                    progress.queue_dropped.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                match tx.try_send(frame) {
                    Ok(()) => {}
                    Err(TrySendError::Full(_)) => {
                        queued_bytes.fetch_sub(weight, Ordering::AcqRel);
                        progress.queue_dropped.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(TrySendError::Disconnected(_)) => {
                        queued_bytes.fetch_sub(weight, Ordering::AcqRel);
                        progress.queue_dropped.fetch_add(1, Ordering::Relaxed);
                        return Outcome::UserStopped;
                    }
                }
            }
            Err(e) => return Outcome::Failed(e),
        }
    }
    Outcome::UserStopped
}

struct Native {
    pcap: NonNull<os::Pcap>,
    linktype: u32,
    rate: u64,
    snaplen: usize,
}

impl Drop for Native {
    fn drop(&mut self) {
        unsafe { os::pcap_close(self.pcap.as_ptr()) };
    }
}

impl Native {
    fn error(&self, kind: ErrorKind, action: &str) -> CaptureError {
        let message = unsafe { os::pcap_geterr(self.pcap.as_ptr()) };
        let detail = if message.is_null() {
            String::new()
        } else {
            unsafe { CStr::from_ptr(message) }
                .to_string_lossy()
                .into_owned()
        };
        CaptureError::new(kind, format!("{action}: {}", detail.trim()))
    }

    fn open(device: &CStr, filter: &CStr) -> Result<Self, CaptureError> {
        let mut err = [0 as c_char; os::ERRBUF];
        let pcap = NonNull::new(unsafe { os::pcap_create(device.as_ptr(), err.as_mut_ptr()) })
            .ok_or_else(|| buffer_error(&err, ErrorKind::Unavailable, "Create capture"))?;
        // The owner exists before any setters, so all early exits close the handle.
        let mut s = Self {
            pcap,
            linktype: 0,
            rate: 0,
            snaplen: SNAPLEN,
        };
        let p = s.pcap.as_ptr();
        if unsafe {
            os::pcap_set_snaplen(p, SNAPLEN as c_int) != 0
                || os::pcap_set_promisc(p, 0) != 0
                || os::pcap_set_timeout(p, 50) != 0
        } {
            return Err(s.error(ErrorKind::Unavailable, "Configure capture"));
        }
        // Immediate mode plus a nonblocking read means stopping cannot wait for a first packet.
        if unsafe { os::pcap_set_immediate_mode(p, 1) } != 0 {
            return Err(s.error(ErrorKind::Unavailable, "Configure capture responsiveness"));
        }
        let status = unsafe { os::pcap_activate(p) };
        if status < 0 {
            return Err(s.error(
                if status == os::PERM_DENIED {
                    ErrorKind::PermissionDenied
                } else {
                    ErrorKind::Unavailable
                },
                "Open BPF using current privileges",
            ));
        }
        if unsafe { os::pcap_setnonblock(p, 1, err.as_mut_ptr()) } != 0 {
            return Err(buffer_error(
                &err,
                ErrorKind::Unavailable,
                "Make capture nonblocking",
            ));
        }
        // Install the filter before any observations leave this thread. An empty expression
        // means all frames on the explicitly selected interface.
        let mut program = os::BpfProgram {
            count: 0,
            code: ptr::null_mut(),
        };
        if unsafe { os::pcap_compile(p, &mut program, filter.as_ptr(), 1, u32::MAX) } != 0 {
            return Err(s.error(ErrorKind::InvalidInput, "Compile capture filter"));
        }
        let installed = unsafe { os::pcap_setfilter(p, &mut program) };
        unsafe { os::pcap_freecode(&mut program) };
        if installed != 0 {
            return Err(s.error(ErrorKind::Unavailable, "Install capture filter"));
        }
        s.linktype = portable_linktype(unsafe { os::pcap_datalink(p) })?;
        s.rate = timestamp_rate(unsafe { os::pcap_get_tstamp_precision(p) })?;
        Ok(s)
    }
}

fn buffer_error(err: &[c_char; os::ERRBUF], kind: ErrorKind, action: &str) -> CaptureError {
    // Limit reads to the caller-owned buffer even if a producer writes no terminator.
    let bytes: Vec<_> = err
        .iter()
        .copied()
        .take_while(|&b| b != 0)
        .map(|b| b as u8)
        .collect();
    CaptureError::new(
        kind,
        format!("{action}: {}", String::from_utf8_lossy(&bytes).trim()),
    )
}

fn portable_linktype(dlt: c_int) -> Result<u32, CaptureError> {
    // Deliberate allowlist rather than guessing that an arbitrary Darwin DLT is a
    // portable LINKTYPE. Darwin DLT_RAW = 12 while the file LINKTYPE_RAW = 101.
    match dlt {
        0 | 1 | 105 | 108 | 127 | 228 | 229 => Ok(dlt as u32),
        12 => Ok(101),
        _ => Err(CaptureError::new(
            ErrorKind::Unavailable,
            format!("macOS datalink {dlt} is not supported for live capture."),
        )),
    }
}

fn timestamp_rate(precision: c_int) -> Result<u64, CaptureError> {
    match precision {
        0 => Ok(1_000_000),
        1 => Ok(1_000_000_000),
        _ => Err(CaptureError::new(
            ErrorKind::Stream,
            "Unknown capture timestamp precision.",
        )),
    }
}

impl Input for Native {
    fn next(&mut self) -> Result<Next, CaptureError> {
        let mut header = ptr::null_mut();
        let mut bytes = ptr::null();
        let status = unsafe { os::pcap_next_ex(self.pcap.as_ptr(), &mut header, &mut bytes) };
        match status {
            0 => Ok(Next::Idle),
            -2 => Ok(Next::End),
            1 => {
                // Pointers are borrowed from this handle and valid only until the
                // next libpcap operation. Copy bytes before they escape this call.
                let h = unsafe { header.as_ref() }.ok_or_else(|| {
                    CaptureError::new(ErrorKind::Stream, "Capture supplied no frame header.")
                })?;
                let ticks = checked_frame(h, self.snaplen, self.rate)?;
                let data = if h.caplen == 0 {
                    Vec::new()
                } else if bytes.is_null() {
                    return Err(CaptureError::new(
                        ErrorKind::Stream,
                        "Capture supplied no frame bytes.",
                    ));
                } else {
                    unsafe { std::slice::from_raw_parts(bytes, h.caplen as usize) }.to_vec()
                };
                Ok(Next::Frame(Observation {
                    timestamp_ticks: Some(ticks),
                    ticks_per_second: Some(self.rate),
                    timestamp_offset_seconds: Some(0),
                    interface_id: 0,
                    section: 0,
                    linktype: self.linktype,
                    original_len: h.len,
                    data,
                }))
            }
            _ => Err(self.error(ErrorKind::Stream, "Read packet")),
        }
    }
}

fn checked_frame(h: &os::PacketHeader, snaplen: usize, rate: u64) -> Result<u64, CaptureError> {
    if h.caplen > h.len || h.caplen as usize > snaplen {
        return Err(CaptureError::new(
            ErrorKind::Stream,
            "Invalid captured and original frame lengths.",
        ));
    }
    let invalid = || CaptureError::new(ErrorKind::Stream, "Invalid capture timestamp.");
    let sec = u64::try_from(h.ts.sec).map_err(|_| invalid())?;
    let fraction = u64::try_from(h.ts.fraction).map_err(|_| invalid())?;
    if fraction >= rate {
        return Err(invalid());
    }
    sec.checked_mul(rate)
        .and_then(|x| x.checked_add(fraction))
        .ok_or_else(invalid)
}

mod os {
    use std::ffi::{c_char, c_int, c_long, c_uint, c_void};

    pub const ERRBUF: usize = 256;
    pub const PERM_DENIED: c_int = -8;
    pub enum Pcap {}

    #[repr(C)]
    pub struct IfNameIndex {
        pub index: c_uint,
        pub name: *mut c_char,
    }

    #[repr(C)]
    pub struct TimeVal {
        pub sec: c_long,
        pub fraction: i32,
    }

    #[repr(C)]
    pub struct PacketHeader {
        pub ts: TimeVal,
        pub caplen: u32,
        pub len: u32,
        // Apple's unified SDK adds this after the packet-length fields.
        pub comment: [c_char; 256],
    }

    #[repr(C)]
    pub struct BpfProgram {
        pub count: c_uint,
        pub code: *mut c_void,
    }

    extern "C" {
        pub fn getuid() -> c_uint;
        pub fn geteuid() -> c_uint;
        pub fn if_nameindex() -> *mut IfNameIndex;
        pub fn if_freenameindex(names: *mut IfNameIndex);
        pub fn if_nametoindex(name: *const c_char) -> c_uint;
    }

    #[link(name = "pcap")]
    extern "C" {
        pub fn pcap_open_dead(dlt: c_int, snaplen: c_int) -> *mut Pcap;
        pub fn pcap_create(device: *const c_char, err: *mut c_char) -> *mut Pcap;
        pub fn pcap_close(p: *mut Pcap);
        pub fn pcap_set_snaplen(p: *mut Pcap, len: c_int) -> c_int;
        pub fn pcap_set_promisc(p: *mut Pcap, flag: c_int) -> c_int;
        pub fn pcap_set_timeout(p: *mut Pcap, timeout_ms: c_int) -> c_int;
        pub fn pcap_set_immediate_mode(p: *mut Pcap, flag: c_int) -> c_int;
        pub fn pcap_activate(p: *mut Pcap) -> c_int;
        pub fn pcap_setnonblock(p: *mut Pcap, flag: c_int, err: *mut c_char) -> c_int;
        pub fn pcap_compile(
            p: *mut Pcap,
            prog: *mut BpfProgram,
            filter: *const c_char,
            optimize: c_int,
            mask: u32,
        ) -> c_int;
        pub fn pcap_setfilter(p: *mut Pcap, prog: *mut BpfProgram) -> c_int;
        pub fn pcap_freecode(prog: *mut BpfProgram);
        pub fn pcap_datalink(p: *mut Pcap) -> c_int;
        pub fn pcap_get_tstamp_precision(p: *mut Pcap) -> c_int;
        pub fn pcap_geterr(p: *mut Pcap) -> *mut c_char;
        pub fn pcap_next_ex(
            p: *mut Pcap,
            header: *mut *mut PacketHeader,
            bytes: *mut *const u8,
        ) -> c_int;
        #[cfg(test)]
        pub fn pcap_open_offline(path: *const c_char, err: *mut c_char) -> *mut Pcap;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{collections::VecDeque, sync::atomic::AtomicUsize, time::Instant};

    struct Fake {
        frames: VecDeque<Result<Next, CaptureError>>,
        idle: bool,
        destroyed: Arc<AtomicBool>,
    }
    impl Drop for Fake {
        fn drop(&mut self) {
            self.destroyed.store(true, Ordering::Release);
        }
    }
    impl Input for Fake {
        fn next(&mut self) -> Result<Next, CaptureError> {
            self.frames
                .pop_front()
                .unwrap_or(Ok(if self.idle { Next::Idle } else { Next::End }))
        }
    }

    fn wait_until(mut target: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(3);
        while !target() {
            assert!(Instant::now() < deadline, "capture worker state timed out");
            thread::sleep(Duration::from_millis(3));
        }
    }
    fn finish(s: &MacCapture) -> Outcome {
        let mut result = None;
        wait_until(|| {
            if let State::Finished(outcome) = s.state() {
                result = Some(outcome);
                true
            } else {
                false
            }
        });
        result.unwrap()
    }
    fn test_frame(value: u8) -> Next {
        Next::Frame(Observation {
            timestamp_ticks: Some(u64::from(value)),
            ticks_per_second: Some(1_000_000),
            timestamp_offset_seconds: Some(0),
            interface_id: 0,
            section: 0,
            linktype: 0,
            original_len: 8,
            data: vec![value],
        })
    }

    #[test]
    fn queue_is_bounded_and_remaining_frames_survive_stop() {
        let destroyed = Arc::new(AtomicBool::new(false));
        let mark = Arc::clone(&destroyed);
        let s = begin("lo0", 2, move || {
            Ok(Fake {
                frames: (0..5).map(|i| Ok(test_frame(i))).collect(),
                idle: true,
                destroyed: mark,
            })
        })
        .unwrap();
        wait_until(|| s.stats().queue_dropped == 3);
        assert_eq!(s.state(), State::Running);
        assert_eq!(
            s.stats(),
            Stats {
                decoded: 5,
                queue_dropped: 3,
                kernel_dropped: None
            }
        );
        s.stop();
        assert_eq!(finish(&s), Outcome::UserStopped);
        assert!(destroyed.load(Ordering::Acquire));
        assert_eq!(s.queued_bytes(), 2);
        assert_eq!(s.drain(1)[0].data, vec![0]);
        assert_eq!(s.queued_bytes(), 1);
        assert_eq!(s.drain(100)[0].data, vec![1]);
        assert_eq!(s.queued_bytes(), 0);
        assert!(s.drain(100).is_empty());
        assert_eq!(s.stats().decoded, 2 + s.stats().queue_dropped);
        s.stop();
        assert_eq!(s.state(), State::Finished(Outcome::UserStopped));
    }

    #[test]
    fn practical_queue_keeps_a_burst_larger_than_old_limit() {
        let s = begin("lo0", QUEUE_CAPACITY, move || {
            Ok(Fake {
                frames: (0..1024).map(|i| Ok(test_frame(i as u8))).collect(),
                idle: false,
                destroyed: Arc::new(AtomicBool::new(false)),
            })
        })
        .unwrap();
        assert_eq!(finish(&s), Outcome::Completed);
        assert_eq!(s.stats().decoded, 1024);
        assert_eq!(s.stats().queue_dropped, 0);
        assert_eq!(s.queued_bytes(), 1024);
        assert_eq!(s.drain(usize::MAX).len(), 1024);
        assert_eq!(s.queued_bytes(), 0);
    }

    #[test]
    fn byte_budget_drops_large_frames_and_is_released_by_drain() {
        const FRAME_BYTES: usize = 65_535;
        let s = begin_with_limits("lo0", "synthetic", 8, 2 * FRAME_BYTES, |_| {
            let frames = (0..3)
                .map(|i| {
                    Ok(Next::Frame(Observation {
                        timestamp_ticks: None,
                        ticks_per_second: None,
                        timestamp_offset_seconds: None,
                        interface_id: 0,
                        section: 0,
                        linktype: 1,
                        original_len: FRAME_BYTES as u32,
                        data: vec![i; FRAME_BYTES],
                    }))
                })
                .collect();
            Ok(Fake {
                frames,
                idle: false,
                destroyed: Arc::new(AtomicBool::new(false)),
            })
        })
        .unwrap();
        assert_eq!(finish(&s), Outcome::Completed);
        assert_eq!(s.stats().decoded, 3);
        assert_eq!(s.stats().queue_dropped, 1);
        assert_eq!(s.queued_bytes(), 2 * FRAME_BYTES);
        assert_eq!(s.drain(1)[0].data.len(), FRAME_BYTES);
        assert_eq!(s.queued_bytes(), FRAME_BYTES);
        assert_eq!(s.drain(8).len(), 1);
        assert_eq!(s.queued_bytes(), 0);
    }

    #[test]
    fn draining_releases_budget_for_later_frames() {
        struct Gated(Receiver<Next>, Arc<AtomicUsize>);
        impl Input for Gated {
            fn next(&mut self) -> Result<Next, CaptureError> {
                self.1.fetch_add(1, Ordering::Release);
                Ok(self
                    .0
                    .recv_timeout(Duration::from_secs(3))
                    .unwrap_or(Next::End))
            }
        }
        let (send, receive) = mpsc::channel();
        let entered = Arc::new(AtomicUsize::new(0));
        let worker_entered = Arc::clone(&entered);
        let capture = begin_with_limits("lo0", "synthetic", 2, 1, |_| {
            Ok(Gated(receive, worker_entered))
        })
        .unwrap();
        send.send(test_frame(1)).unwrap();
        wait_until(|| entered.load(Ordering::Acquire) >= 2);
        assert_eq!(capture.drain(1)[0].data, vec![1]);
        assert_eq!(capture.queued_bytes(), 0);
        send.send(test_frame(2)).unwrap();
        drop(send);
        assert_eq!(finish(&capture), Outcome::Completed);
        assert_eq!(capture.drain(2)[0].data, vec![2]);
        assert_eq!(capture.queued_bytes(), 0);
        assert_eq!(capture.stats().decoded, 2);
        assert_eq!(capture.stats().queue_dropped, 0);
    }

    #[test]
    fn cancellation_during_start_does_not_transfer_late_source() {
        let destroyed = Arc::new(AtomicBool::new(false));
        let entered = Arc::new(AtomicUsize::new(0));
        let (release, unblock) = mpsc::sync_channel(1);
        let late_flag = Arc::clone(&destroyed);
        let flag = Arc::clone(&entered);
        let s = begin("lo0", 2, move || {
            flag.fetch_add(1, Ordering::Release);
            unblock.recv_timeout(Duration::from_secs(3)).unwrap();
            Ok(Fake {
                frames: [Ok(test_frame(5))].into(),
                idle: false,
                destroyed: late_flag,
            })
        })
        .unwrap();
        wait_until(|| entered.load(Ordering::Acquire) == 1);
        s.stop();
        assert_eq!(s.state(), State::Stopping);
        release.send(()).unwrap();
        assert_eq!(finish(&s), Outcome::UserStopped);
        assert!(destroyed.load(Ordering::Acquire));
        assert_eq!(s.stats(), Stats::default());
        assert!(s.drain(100).is_empty());
    }

    #[test]
    fn denied_and_stream_error_are_distinct_and_keep_delivered_frames() {
        let denial = CaptureError::new(ErrorKind::PermissionDenied, "simulated refusal");
        let returned = denial.clone();
        let capture = begin::<Fake, _>("lo0", 1, move || Err(denial)).unwrap();
        assert_eq!(finish(&capture), Outcome::Failed(returned));
        let truncated = CaptureError::new(ErrorKind::Stream, "simulated malformed packet");
        let returned = truncated.clone();
        let capture = begin("lo0", 1, move || {
            Ok(Fake {
                frames: [Ok(test_frame(5)), Err(truncated)].into(),
                idle: false,
                destroyed: Arc::new(AtomicBool::new(false)),
            })
        })
        .unwrap();
        assert_eq!(finish(&capture), Outcome::Failed(returned));
        assert_eq!(capture.drain(1)[0].data, vec![5]);
        assert_eq!(capture.stats().kernel_dropped, None);
    }

    #[test]
    fn invalid_lengths_and_times_never_become_observations() {
        let mut h = os::PacketHeader {
            ts: os::TimeVal {
                sec: 1_717_636_013,
                fraction: 123_456,
            },
            caplen: 24,
            len: 60,
            comment: [0; 256],
        };
        assert_eq!(
            checked_frame(&h, 64, 1_000_000).unwrap(),
            1_717_636_013_123_456
        );
        h.caplen = 61;
        assert_eq!(
            checked_frame(&h, 64, 1_000_000).unwrap_err().kind,
            ErrorKind::Stream
        );
        h.caplen = 24;
        assert!(checked_frame(&h, 23, 1_000_000).is_err());
        h.ts.fraction = 1_000_000;
        assert!(checked_frame(&h, 64, 1_000_000).is_err());
        assert_eq!(
            checked_frame(&h, 64, 1_000_000_000).unwrap(),
            1_717_636_013_001_000_000
        );
        h.ts.sec = -1;
        assert!(checked_frame(&h, 64, 1_000_000_000).is_err());
        assert_eq!(portable_linktype(0).unwrap(), 0);
        assert_eq!(portable_linktype(1).unwrap(), 1);
        assert_eq!(portable_linktype(12).unwrap(), 101);
        assert!(portable_linktype(999).is_err());
        assert!(supported_device("lo0") && supported_device("en4"));
        for unsupported in ["pktap", "pktap0", "iptap", "any", "en", "en0,en1", "en0\0"] {
            assert!(!supported_device(unsupported));
        }
    }

    #[test]
    fn macos_libpcap_offline_agrees_with_core_and_no_privileges() {
        use std::os::unix::ffi::OsStrExt;
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/demo_traffic.pcap");
        let expected = crate::Capture::open(&path).unwrap();
        let raw_path = CString::new(path.as_os_str().as_bytes()).unwrap();
        let s = begin("offline-fixture", QUEUE_CAPACITY, move || {
            let mut err = [0 as c_char; os::ERRBUF];
            let pcap =
                NonNull::new(unsafe { os::pcap_open_offline(raw_path.as_ptr(), err.as_mut_ptr()) })
                    .ok_or_else(|| {
                        buffer_error(&err, ErrorKind::Unavailable, "Open offline fixture")
                    })?;
            let mut input = Native {
                pcap,
                linktype: 0,
                rate: 0,
                snaplen: SNAPLEN,
            };
            input.linktype = portable_linktype(unsafe { os::pcap_datalink(pcap.as_ptr()) })?;
            input.rate = timestamp_rate(unsafe { os::pcap_get_tstamp_precision(pcap.as_ptr()) })?;
            Ok(input)
        })
        .unwrap();
        assert_eq!(finish(&s), Outcome::Completed);
        let native = s.drain(32);
        assert_eq!(native.len(), expected.packets.len());
        for (actual, expected) in native.iter().zip(expected.packets) {
            assert_eq!(actual.data, expected.data);
            assert_eq!(actual.original_len, expected.original_len);
            assert_eq!(actual.linktype, expected.linktype);
            assert_eq!(actual.ticks_per_second, expected.ticks_per_second);
            assert_eq!(actual.timestamp_ticks, expected.timestamp_ticks);
        }
        assert!(list_interfaces().unwrap().iter().any(|x| x == "lo0"));
    }
}
