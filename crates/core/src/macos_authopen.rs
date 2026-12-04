//! Only the fixed Apple authopen executable may open an existing read-only BPF
//! device. The caller has no general file or command authorization interface.
use super::{
    os, portable_linktype, CaptureError, ErrorKind, Input, Next, Observation, Progress, SNAPLEN,
};
use std::{
    ffi::{c_int, c_ulong, CStr},
    fs::{self, File, Metadata},
    io::{self, Read},
    mem,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
        unix::{
            fs::{FileTypeExt, MetadataExt},
            net::UnixStream,
        },
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    ptr,
    sync::{atomic::Ordering, Mutex},
    thread,
    time::{Duration, Instant},
};

const APPLE_AUTHOPEN: &str = "/usr/libexec/authopen";
const TIMEOUT: Duration = Duration::from_secs(120);
const MAX_MINOR: u32 = 1023;
const DEVICE_BUFFER: usize = 256 * 1024;
const MAX_DEVICE_BUFFER: usize = 1024 * 1024;
const BPF_PREFIX: usize = 18;

// Darwin has no public MSG_CMSG_CLOEXEC. Make the short recvmsg/fcntl window
// mutually exclusive with subprocess creation in the desktop and this module.
static SPAWN_GUARD: Mutex<()> = Mutex::new(());
pub fn with_descriptor_spawn_guard<T>(action: impl FnOnce() -> T) -> T {
    let _guard = SPAWN_GUARD
        .lock()
        .unwrap_or_else(|poison| poison.into_inner());
    action()
}

fn error(kind: ErrorKind, context: &str) -> CaptureError {
    CaptureError::new(kind, context)
}

fn sys_error(context: &str) -> CaptureError {
    CaptureError::new(
        ErrorKind::Unavailable,
        format!("{context}: {}", io::Error::last_os_error()),
    )
}

fn cancelled() -> CaptureError {
    error(
        ErrorKind::Cancelled,
        "macOS capture authorization cancelled.",
    )
}

struct Node {
    path: PathBuf,
    metadata: Metadata,
}

fn device_minor(name: &str) -> Option<u32> {
    let suffix = name.strip_prefix("bpf")?;
    if suffix.is_empty() || suffix.len() > 4 || !suffix.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let n = suffix.parse::<u32>().ok()?;
    (n <= MAX_MINOR && suffix == n.to_string()).then_some(n)
}

fn is_device(metadata: &Metadata, minor: u32) -> bool {
    metadata.file_type().is_char_device()
        && metadata.uid() == 0
        && metadata.rdev() & 0x00ff_ffff == u64::from(minor)
}

fn newest_node() -> Result<Node, CaptureError> {
    let root = Path::new("/dev");
    let root_meta = fs::symlink_metadata(root)
        .map_err(|e| CaptureError::new(ErrorKind::Unavailable, e.to_string()))?;
    let anchor = fs::symlink_metadata(root.join("bpf0"))
        .ok()
        .filter(|a| is_device(a, 0) && a.dev() == root_meta.dev())
        .ok_or_else(|| {
            error(
                ErrorKind::Unavailable,
                "The macOS BPF device directory is unavailable.",
            )
        })?;
    if !root_meta.is_dir() || root_meta.uid() != 0 || root_meta.mode() & 0o022 != 0 {
        return Err(error(
            ErrorKind::Unavailable,
            "Unexpected macOS device directory identity.",
        ));
    }
    let mut best = Node {
        path: root.join("bpf0"),
        metadata: anchor,
    };
    let mut highest = 0;
    let entries =
        fs::read_dir(root).map_err(|e| CaptureError::new(ErrorKind::Unavailable, e.to_string()))?;
    for e in entries.flatten() {
        let name = e.file_name();
        let n = match name.to_str().and_then(device_minor) {
            Some(n) if n > highest => n,
            _ => continue,
        };
        let path = root.join(format!("bpf{n}"));
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if is_device(&meta, n)
            && meta.dev() == root_meta.dev()
            && (meta.rdev() >> 24) == (best.metadata.rdev() >> 24)
        {
            highest = n;
            best = Node {
                path,
                metadata: meta,
            };
        }
    }
    Ok(best)
}

fn matches_node(a: &Metadata, b: &Metadata) -> bool {
    a.file_type().is_char_device()
        && a.uid() == 0
        && (a.dev(), a.ino(), a.rdev()) == (b.dev(), b.ino(), b.rdev())
}

fn verified_file(fd: OwnedFd, node: &Node) -> Result<File, CaptureError> {
    let file = File::from(fd);
    let meta = file
        .metadata()
        .map_err(|e| CaptureError::new(ErrorKind::Unavailable, e.to_string()))?;
    if !matches_node(&meta, &node.metadata) {
        return Err(error(
            ErrorKind::Unavailable,
            "Authorization returned a descriptor for another device.",
        ));
    }
    let raw = file.as_raw_fd();
    let flags = unsafe { sys::fcntl(raw, sys::F_GETFL) };
    if flags < 0 {
        return Err(sys_error("Inspect authorized descriptor"));
    }
    if flags & sys::O_ACCMODE != 0 {
        return Err(error(
            ErrorKind::Unavailable,
            "Authorization did not return a read-only descriptor.",
        ));
    }
    Ok(file)
}

enum Handoff {
    Pending,
    Closed,
    Descriptor(OwnedFd),
}

fn receive_fd(sock: &UnixStream) -> Result<Handoff, CaptureError> {
    with_descriptor_spawn_guard(|| {
        let mut payload = [0u8; 1];
        // Stack buffer aligned for Darwin cmsghdr and sized for multiple fds,
        // so malformed/multiple transfers can be closed rather than leaked.
        let mut control = [0u32; 32];
        let mut iov = sys::IoVec {
            base: payload.as_mut_ptr().cast(),
            len: payload.len(),
        };
        let mut msg = sys::Message {
            name: ptr::null_mut(),
            name_len: 0,
            iov: &mut iov,
            iov_len: 1,
            control: control.as_mut_ptr().cast(),
            control_len: mem::size_of_val(&control) as u32,
            flags: 0,
        };
        let n = unsafe { sys::recvmsg(sock.as_raw_fd(), &mut msg, 0) };
        if n < 0 {
            return match io::Error::last_os_error().kind() {
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted => Ok(Handoff::Pending),
                _ => Err(sys_error("Read macOS authorization reply")),
            };
        }
        if n == 0 && msg.control_len == 0 {
            return Ok(Handoff::Closed);
        }
        let returned = (msg.control_len as usize).min(mem::size_of_val(&control));
        let mut pos = 0;
        let mut fds = Vec::new();
        let mut invalid = n != 1 || msg.flags & (sys::MSG_CTRUNC | sys::MSG_TRUNC) != 0;
        while returned.saturating_sub(pos) >= 12 {
            let h = &control[pos / 4..];
            let len = h[0] as usize;
            if len < 12 || len > returned - pos {
                invalid = true;
                break;
            }
            if h[1] == sys::SOL_SOCKET && h[2] == sys::SCM_RIGHTS && (len - 12) & 3 == 0 {
                for &value in &h[3..len / 4] {
                    let fd = value as RawFd;
                    if fd < 0 {
                        invalid = true;
                        continue;
                    }
                    // Only SCM_RIGHTS from a successful recvmsg owns these fds.
                    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
                    if unsafe { sys::fcntl(fd, sys::F_SETFD, sys::FD_CLOEXEC) } < 0 {
                        invalid = true;
                    }
                    fds.push(owned);
                }
            } else {
                invalid = true;
            }
            pos += (len + 3) & !3;
        }
        if invalid || fds.len() != 1 {
            return Err(error(
                ErrorKind::Unavailable,
                "Invalid descriptor reply from macOS authorization.",
            ));
        }
        Ok(Handoff::Descriptor(fds.pop().unwrap()))
    })
}

struct Broker(Option<Child>);
impl Drop for Broker {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            if child.try_wait().is_ok_and(|x| x.is_some()) {
                return;
            }
            let _ = child.kill();
            // On systems that deny signaling their authorization broker, keep
            // reaping off the capture thread. The reply socket is already gone.
            let _ = thread::Builder::new()
                .name("macos-authopen-reap".into())
                .spawn(move || {
                    let _ = child.wait();
                });
        }
    }
}

fn launcher_error(stderr: &str) -> CaptureError {
    let lower = stderr.to_ascii_lowercase();
    if lower.contains("(-60006)") || lower.contains("canceled") || lower.contains("cancelled") {
        cancelled()
    } else if lower.contains("busy") {
        error(ErrorKind::Unavailable, "The selected BPF device became busy. Start again to retry; authorization is never repeated automatically.")
    } else {
        let detail: String = stderr
            .lines()
            .find(|s| !s.trim().is_empty())
            .unwrap_or("")
            .chars()
            .take(240)
            .collect();
        if lower.contains("(-60005)")
            || lower.contains("not authorized")
            || lower.contains("denied")
        {
            CaptureError::new(
                ErrorKind::PermissionDenied,
                format!("macOS did not grant capture access. {detail}"),
            )
        } else if detail.is_empty() {
            error(
                ErrorKind::Unavailable,
                "The macOS authorization utility exited without a capture descriptor.",
            )
        } else {
            CaptureError::new(
                ErrorKind::Unavailable,
                format!("macOS capture authorization failed: {detail}"),
            )
        }
    }
}

fn await_fd(
    sock: UnixStream,
    child: &mut Child,
    stop: &std::sync::atomic::AtomicBool,
    timeout: Duration,
) -> Result<OwnedFd, CaptureError> {
    let deadline = Instant::now() + timeout;
    let mut candidate = None;
    loop {
        if stop.load(Ordering::Acquire) {
            return Err(cancelled());
        }
        if Instant::now() >= deadline {
            return Err(error(
                ErrorKind::Unavailable,
                "macOS capture authorization timed out.",
            ));
        }
        if candidate.is_none() {
            if let Handoff::Descriptor(fd) = receive_fd(&sock)? {
                candidate = Some(fd);
            }
        }
        if let Some(exit) = child
            .try_wait()
            .map_err(|e| CaptureError::new(ErrorKind::Unavailable, e.to_string()))?
        {
            if stop.load(Ordering::Acquire) {
                return Err(cancelled());
            }
            if exit.success() {
                // An earlier poll may precede the child's send, even when
                // try_wait subsequently observes a successful exit.
                if candidate.is_none() {
                    if let Handoff::Descriptor(fd) = receive_fd(&sock)? {
                        candidate = Some(fd);
                    }
                }
                return candidate.ok_or_else(|| launcher_error(""));
            }
            let mut text = Vec::new();
            if let Some(stderr) = child.stderr.take() {
                // Avoid blocking on diagnostics if another OS process retains
                // a writer after the broker has exited.
                let raw = stderr.as_raw_fd();
                let flags = unsafe { sys::fcntl(raw, sys::F_GETFL) };
                if flags >= 0
                    && unsafe { sys::fcntl(raw, sys::F_SETFL, flags | sys::O_NONBLOCK) } >= 0
                {
                    let _ = stderr.take(4096).read_to_end(&mut text);
                }
            }
            return Err(launcher_error(&String::from_utf8_lossy(&text)));
        }
        thread::park_timeout(Duration::from_millis(15));
    }
}

pub(super) fn open(
    interface: &CStr,
    filter: &CStr,
    progress: &Progress,
) -> Result<AuthorizedBpf, CaptureError> {
    fs::symlink_metadata(APPLE_AUTHOPEN)
        .ok()
        .filter(|m| m.is_file() && m.uid() == 0 && m.mode() & 0o4022 == 0o4000)
        .ok_or_else(|| {
            error(
                ErrorKind::Unavailable,
                "This macOS installation does not expose the expected authopen utility.",
            )
        })?;
    let node = newest_node()?;
    // Check common DLT syntax before any dialog. Normal EN interfaces expose
    // Ethernet, and normal loopback exposes BSD NULL. A different actual DLT
    // is checked and, if supported, compiled again before reading any packet.
    let assumed_dlt = if interface.to_bytes().starts_with(b"lo") {
        0
    } else {
        1
    };
    let candidate = compile_filter(assumed_dlt, filter)?;
    let (reader, writer) =
        UnixStream::pair().map_err(|e| CaptureError::new(ErrorKind::Unavailable, e.to_string()))?;
    reader
        .set_nonblocking(true)
        .map_err(|e| CaptureError::new(ErrorKind::Unavailable, e.to_string()))?;
    let child = {
        let _stage = progress.state.lock().unwrap();
        if progress.stop.load(Ordering::Acquire) {
            return Err(cancelled());
        }
        let stdout = OwnedFd::from(writer);
        with_descriptor_spawn_guard(|| {
            Command::new(APPLE_AUTHOPEN)
                .arg("-stdoutpipe")
                .arg(&node.path)
                .env_clear()
                .env("PATH", "/usr/bin:/bin")
                .env("LC_ALL", "C")
                .stdin(Stdio::null())
                .stdout(Stdio::from(stdout))
                .stderr(Stdio::piped())
                .spawn()
        })
        .map_err(|e| {
            CaptureError::new(
                ErrorKind::Unavailable,
                format!("Start macOS authorization: {e}"),
            )
        })?
    };
    let mut broker = Broker(Some(child));
    let fd = await_fd(reader, broker.0.as_mut().unwrap(), &progress.stop, TIMEOUT)?;
    drop(broker);
    let file = verified_file(fd, &node)?;
    AuthorizedBpf::configure(file, interface, filter, candidate, progress)
}

#[repr(C)]
struct Version {
    major: u16,
    minor: u16,
}

#[repr(C)]
struct IfRequest {
    name: [u8; 16],
    other: [u8; 16],
}

#[repr(C)]
struct Instruction {
    code: u16,
    yes: u8,
    no: u8,
    value: u32,
}

fn ioctl<T>(file: &File, request: c_ulong, value: &mut T, label: &str) -> Result<(), CaptureError> {
    if unsafe { sys::ioctl(file.as_raw_fd(), request, value as *mut T) } < 0 {
        return Err(sys_error(label));
    }
    Ok(())
}

struct Compiled {
    dlt: c_int,
    code: os::BpfProgram,
}

impl Drop for Compiled {
    fn drop(&mut self) {
        unsafe { os::pcap_freecode(&mut self.code) };
    }
}

fn compile_filter(dlt: c_int, filter: &CStr) -> Result<Compiled, CaptureError> {
    // Pin the mature system libpcap compiler, but never ask it to reopen a
    // capture interface. The broker transferred the only live descriptor.
    let p = unsafe { os::pcap_open_dead(dlt, SNAPLEN as c_int) };
    if p.is_null() {
        return Err(error(
            ErrorKind::Unavailable,
            "Could not create a filter compiler.",
        ));
    }
    struct Dead(*mut os::Pcap);
    impl Drop for Dead {
        fn drop(&mut self) {
            unsafe { os::pcap_close(self.0) }
        }
    }
    let _p = Dead(p);
    let mut code = os::BpfProgram {
        count: 0,
        code: ptr::null_mut(),
    };
    if unsafe { os::pcap_compile(p, &mut code, filter.as_ptr(), 1, u32::MAX) } != 0 {
        let s = unsafe { os::pcap_geterr(p) };
        let reason = if s.is_null() {
            "invalid filter".into()
        } else {
            unsafe { CStr::from_ptr(s) }.to_string_lossy()
        };
        return Err(CaptureError::new(
            ErrorKind::InvalidInput,
            format!("BPF filter: {reason}"),
        ));
    }
    Ok(Compiled { dlt, code })
}

pub(super) struct AuthorizedBpf {
    file: File,
    linktype: u32,
    buffer: Vec<u8>,
    count: usize,
    offset: usize,
}

impl AuthorizedBpf {
    fn configure(
        file: File,
        interface: &CStr,
        filter: &CStr,
        candidate: Compiled,
        progress: &Progress,
    ) -> Result<Self, CaptureError> {
        let mut version = Version { major: 0, minor: 0 };
        let mut size = DEVICE_BUFFER as u32;
        let mut dlt = 0i32;
        let mut immediate = 1u32;
        {
            // This bounded commit has no I/O read or dialog. Stop and bind
            // are linearized on the same state lock. A late fd only gets closed.
            let _commit = progress.state.lock().unwrap();
            if progress.stop.load(Ordering::Acquire) {
                return Err(cancelled());
            }
            let raw = file.as_raw_fd();
            let flags = unsafe { sys::fcntl(raw, sys::F_GETFL) };
            if flags < 0 || unsafe { sys::fcntl(raw, sys::F_SETFL, flags | sys::O_NONBLOCK) } < 0 {
                return Err(sys_error("Make authorized descriptor nonblocking"));
            }
            ioctl(&file, sys::BIOCVERSION, &mut version, "Read BPF version")?;
            if version.major != 1 || version.minor < 1 {
                return Err(error(
                    ErrorKind::Unavailable,
                    "Unsupported macOS BPF version.",
                ));
            }
            ioctl(&file, sys::BIOCSBLEN, &mut size, "Configure BPF buffer")?;
            let mut reject = Instruction {
                code: 6,
                yes: 0,
                no: 0,
                value: 0,
            }; // BPF_RET | BPF_K
            let mut reject_all = os::BpfProgram {
                count: 1,
                code: (&mut reject as *mut Instruction).cast(),
            };
            ioctl(
                &file,
                sys::BIOCSETF,
                &mut reject_all,
                "Set reject-all startup filter",
            )?;
            let mut request = IfRequest {
                name: [0; 16],
                other: [0; 16],
            };
            let name = interface.to_bytes_with_nul();
            request.name[..name.len()].copy_from_slice(name);
            ioctl(
                &file,
                sys::BIOCSETIF,
                &mut request,
                "Bind capture interface",
            )?;
            ioctl(
                &file,
                sys::BIOCGDLT,
                &mut dlt,
                "Read capture data-link type",
            )?;
            ioctl(
                &file,
                sys::BIOCIMMEDIATE,
                &mut immediate,
                "Configure BPF immediate mode",
            )?;
            ioctl(&file, sys::BIOCGBLEN, &mut size, "Read BPF buffer length")?;
        }
        let linktype = portable_linktype(dlt)?;
        let size = size as usize;
        if !(BPF_PREFIX..=MAX_DEVICE_BUFFER).contains(&size) {
            return Err(error(ErrorKind::Unavailable, "Invalid BPF buffer length."));
        }
        let mut program = if candidate.dlt == dlt {
            candidate
        } else {
            compile_filter(dlt, filter)?
        };
        {
            let _commit = progress.state.lock().unwrap();
            if progress.stop.load(Ordering::Acquire) {
                return Err(cancelled());
            }
            ioctl(
                &file,
                sys::BIOCSETF,
                &mut program.code,
                "Install capture filter",
            )?;
        }
        Ok(Self {
            file,
            linktype,
            buffer: vec![0; size],
            count: 0,
            offset: 0,
        })
    }
}

impl Input for AuthorizedBpf {
    fn next(&mut self) -> Result<Next, CaptureError> {
        if self.offset >= self.count {
            match self.file.read(&mut self.buffer) {
                Ok(0) => return Err(error(ErrorKind::Stream, "Authorized BPF returned EOF.")),
                Ok(n) => {
                    self.count = n;
                    self.offset = 0;
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) =>
                {
                    return Ok(Next::Idle)
                }
                Err(e) => {
                    return Err(CaptureError::new(
                        ErrorKind::Stream,
                        format!("Read authorized BPF: {e}"),
                    ))
                }
            }
        }
        let (frame, consumed) =
            decode_record(&self.buffer[self.offset..self.count], self.linktype)?;
        self.offset += consumed;
        Ok(Next::Frame(frame))
    }
}

fn decode_record(bytes: &[u8], linktype: u32) -> Result<(Observation, usize), CaptureError> {
    let invalid = || error(ErrorKind::Stream, "Invalid macOS BPF capture record.");
    if bytes.len() < BPF_PREFIX {
        return Err(invalid());
    }
    let word = |n: usize| u32::from_ne_bytes(bytes[n..n + 4].try_into().unwrap());
    let sec = i32::from_ne_bytes(bytes[..4].try_into().unwrap());
    let micros = word(4);
    let caplen = word(8) as usize;
    let original_len = word(12);
    let head = u16::from_ne_bytes(bytes[16..18].try_into().unwrap()) as usize;
    let end = head.checked_add(caplen).ok_or_else(invalid)?;
    if sec < 0
        || micros >= 1_000_000
        || caplen > SNAPLEN
        || caplen > original_len as usize
        || head < BPF_PREFIX
        || end > bytes.len()
    {
        return Err(invalid());
    }
    let ticks = sec as u64 * 1_000_000 + u64::from(micros);
    let aligned = (end + 3) & !3;
    if aligned > bytes.len() && end != bytes.len() {
        return Err(invalid());
    }
    Ok((
        Observation {
            timestamp_ticks: Some(ticks),
            ticks_per_second: Some(1_000_000),
            timestamp_offset_seconds: Some(0),
            interface_id: 0,
            section: 0,
            linktype,
            original_len,
            data: bytes[head..end].to_vec(),
        },
        aligned.min(bytes.len()),
    ))
}

// Darwin public SDK layout, checked against C in docs/evidence/macos-live.
mod sys {
    use std::ffi::{c_int, c_ulong, c_void};
    #[cfg(test)]
    pub const F_GETFD: c_int = 1;
    pub const F_SETFD: c_int = 2;
    pub const F_GETFL: c_int = 3;
    pub const F_SETFL: c_int = 4;
    pub const FD_CLOEXEC: c_int = 1;
    pub const O_ACCMODE: c_int = 3;
    pub const O_NONBLOCK: c_int = 4;
    pub const SOL_SOCKET: u32 = 0xffff;
    pub const SCM_RIGHTS: u32 = 1;
    pub const MSG_TRUNC: c_int = 0x10;
    pub const MSG_CTRUNC: c_int = 0x20;
    pub const BIOCGBLEN: c_ulong = 0x4004_4266;
    pub const BIOCSBLEN: c_ulong = 0xc004_4266;
    pub const BIOCSETF: c_ulong = 0x8010_4267;
    pub const BIOCGDLT: c_ulong = 0x4004_426a;
    pub const BIOCSETIF: c_ulong = 0x8020_426c;
    pub const BIOCIMMEDIATE: c_ulong = 0x8004_4270;
    pub const BIOCVERSION: c_ulong = 0x4004_4271;
    #[repr(C)]
    pub struct IoVec {
        pub base: *mut c_void,
        pub len: usize,
    }
    #[repr(C)]
    pub struct Message {
        pub name: *mut c_void,
        pub name_len: u32,
        pub iov: *mut IoVec,
        pub iov_len: c_int,
        pub control: *mut c_void,
        pub control_len: u32,
        pub flags: c_int,
    }
    extern "C" {
        pub fn fcntl(fd: c_int, cmd: c_int, ...) -> c_int;
        pub fn ioctl(fd: c_int, cmd: c_ulong, ...) -> c_int;
        pub fn recvmsg(fd: c_int, msg: *mut Message, flags: c_int) -> isize;
        #[cfg(test)]
        pub fn sendmsg(fd: c_int, msg: *const Message, flags: c_int) -> isize;
    }
}

#[cfg(test)]
mod tests {
    use super::super::State;
    use super::*;
    use std::io::Write as _;
    use std::sync::atomic::AtomicBool;
    use std::sync::Mutex;

    fn pair() -> (UnixStream, UnixStream) {
        let (parent, child) = UnixStream::pair().unwrap();
        parent.set_nonblocking(true).unwrap();
        (parent, child)
    }

    fn transfer(writer: &UnixStream, fds: &[RawFd]) {
        assert!(!fds.is_empty() && fds.len() < 20);
        let mut payload = [0x55u8];
        let mut control = vec![0u32; 3 + fds.len()];
        let mut iov = sys::IoVec {
            base: payload.as_mut_ptr().cast(),
            len: 1,
        };
        let length = (4 * control.len()) as u32;
        control[..3].copy_from_slice(&[length, sys::SOL_SOCKET, sys::SCM_RIGHTS]);
        for (slot, &fd) in control[3..].iter_mut().zip(fds) {
            *slot = fd as u32;
        }
        let msg = sys::Message {
            name: ptr::null_mut(),
            name_len: 0,
            iov: &mut iov,
            iov_len: 1,
            control: control.as_mut_ptr().cast(),
            control_len: length,
            flags: 0,
        };
        assert_eq!(unsafe { sys::sendmsg(writer.as_raw_fd(), &msg, 0) }, 1);
    }

    fn stop_state(stopped: bool) -> Progress {
        Progress {
            stop: AtomicBool::new(stopped),
            state: Mutex::new(if stopped {
                State::Stopping
            } else {
                State::Starting
            }),
            decoded: Default::default(),
            queue_dropped: Default::default(),
        }
    }

    #[test]
    fn synthetic_descriptor_transfer_requires_one_and_sets_cloexec() {
        let (parent, writer) = pair();
        assert!(matches!(receive_fd(&parent).unwrap(), Handoff::Pending));
        let file = File::open("/dev/null").unwrap();
        transfer(&writer, &[file.as_raw_fd()]);
        let Handoff::Descriptor(fd) = receive_fd(&parent).unwrap() else {
            panic!("expected one fd")
        };
        let flags = unsafe { sys::fcntl(fd.as_raw_fd(), sys::F_GETFD) };
        assert_eq!(flags & sys::FD_CLOEXEC, sys::FD_CLOEXEC);
        assert_eq!(
            File::from(fd).metadata().unwrap().rdev(),
            file.metadata().unwrap().rdev()
        );
        transfer(&writer, &[file.as_raw_fd(), file.as_raw_fd()]);
        assert!(receive_fd(&parent).is_err());
        (&writer).write_all(b"no_fd").unwrap();
        assert!(receive_fd(&parent).is_err());
    }

    #[test]
    fn synthetic_refusal_cancel_and_pending_timeout() {
        let (parent, writer) = pair();
        let file = File::open("/dev/null").unwrap();
        transfer(&writer, &[file.as_raw_fd()]);
        let mut successful = Command::new("/usr/bin/true").spawn().unwrap();
        assert!(await_fd(
            parent,
            &mut successful,
            &AtomicBool::new(false),
            Duration::from_secs(2)
        )
        .is_ok());
        let (parent, writer) = pair();
        transfer(&writer, &[file.as_raw_fd()]);
        let mut unsuccessful = Command::new("/usr/bin/false").spawn().unwrap();
        assert_eq!(
            await_fd(
                parent,
                &mut unsuccessful,
                &AtomicBool::new(false),
                Duration::from_secs(2)
            )
            .unwrap_err()
            .kind,
            ErrorKind::Unavailable
        );
        let (parent, writer) = pair();
        drop(writer);
        let child = Command::new("/bin/sh")
            .args(["-c", "printf 'Authorization canceled (-60006)' >&2; exit 1"])
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut broker = Broker(Some(child));
        assert_eq!(
            await_fd(
                parent,
                broker.0.as_mut().unwrap(),
                &AtomicBool::new(false),
                Duration::from_secs(2)
            )
            .unwrap_err()
            .kind,
            ErrorKind::Cancelled
        );
        let (parent, writer) = pair();
        let file = File::open("/dev/null").unwrap();
        transfer(&writer, &[file.as_raw_fd()]);
        let child = Command::new("/bin/sleep").arg("30").spawn().unwrap();
        let mut broker = Broker(Some(child));
        assert_eq!(
            await_fd(
                parent,
                broker.0.as_mut().unwrap(),
                &AtomicBool::new(true),
                Duration::from_secs(2)
            )
            .unwrap_err()
            .kind,
            ErrorKind::Cancelled
        );
        // The real configuration routine must return before any ioctl on a
        // descriptor delivered at the point where cancellation has won.
        let compiled = compile_filter(0, c"udp").unwrap();
        let file = File::open("/dev/null").unwrap();
        let result = AuthorizedBpf::configure(file, c"lo0", c"udp", compiled, &stop_state(true));
        assert!(matches!(
            result,
            Err(CaptureError {
                kind: ErrorKind::Cancelled,
                ..
            })
        ));
        let (parent, _writer) = pair();
        assert!(await_fd(
            parent,
            broker.0.as_mut().unwrap(),
            &AtomicBool::new(false),
            Duration::from_millis(1)
        )
        .unwrap_err()
        .message
        .contains("timed out"));
        assert_eq!(
            launcher_error("not authorized").kind,
            ErrorKind::PermissionDenied
        );
        assert!(launcher_error("Resource busy")
            .message
            .contains("never repeated automatically"));
    }

    #[test]
    fn device_validation_never_uses_user_input_or_another_descriptor() {
        let node = newest_node().unwrap(); // stat only, no BPF open
        let basename = node.path.file_name().unwrap().to_str().unwrap();
        assert!(node.path.starts_with("/dev") && device_minor(basename).is_some());
        assert!(!matches_node(
            &File::open("/dev/null").unwrap().metadata().unwrap(),
            &node.metadata
        ));
        for bad in ["bpf", "bpf01", "bpf1024", "../bpf0", "bpf1 a", "en0"] {
            assert_eq!(device_minor(bad), None);
        }
        assert!(compile_filter(0, c"ip and udp dst port 49187").is_ok());
        assert_eq!(
            compile_filter(1, c"this is not a filter")
                .err()
                .unwrap()
                .kind,
            ErrorKind::InvalidInput
        );
    }

    #[test]
    fn synthetic_bpf_record_follows_kernel_prefix_not_struct_padding() {
        let mut b = Vec::new();
        b.extend_from_slice(&1_700_000_000i32.to_ne_bytes());
        b.extend_from_slice(&12345u32.to_ne_bytes());
        b.extend_from_slice(&3u32.to_ne_bytes());
        b.extend_from_slice(&10u32.to_ne_bytes());
        b.extend_from_slice(&18u16.to_ne_bytes()); // wire header is 18, struct is 20
        b.extend_from_slice(b"abc");
        let (o, end) = decode_record(&b, 0).unwrap();
        assert_eq!(end, 21);
        assert_eq!(
            (o.data.as_slice(), o.original_len, o.linktype),
            (&b"abc"[..], 10, 0)
        );
        assert_eq!(o.timestamp_ticks, Some(1_700_000_000_012_345));
        b.extend_from_slice(&[0, 0, 0]);
        assert_eq!(decode_record(&b, 1).unwrap().1, 24);
        b.truncate(20);
        assert_eq!(decode_record(&b, 0).unwrap_err().kind, ErrorKind::Stream);
    }
}
