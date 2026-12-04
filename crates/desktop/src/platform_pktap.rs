//! One-shot PKTAP capture. The GUI remains unprivileged; a fixed system
//! supervisor owns exactly one tcpdump and watches the lifetime pipe.
use protocol_analyzer_core::{ObservedFrame, PktapStream, SourceMetadata};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::{
        fs::{DirBuilderExt, OpenOptionsExt},
        io::AsRawFd,
        net::{UnixListener, UnixStream},
    },
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        mpsc::{self, Receiver, SyncSender, TrySendError},
        Arc, Mutex,
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const LIMIT: u64 = 4 * 1024 * 1024 * 1024;
const QUEUE: usize = 4096;
const QUEUE_BYTES: usize = 32 * 1024 * 1024;
const POLL_BYTES: usize = 4 * 1024 * 1024;
const STDERR_LIMIT: usize = 16 * 1024;
// Only fixed code is passed to perl. User data are separate argv elements.
// The child cannot retain the control pipe. EOF or a byte requests SIGTERM;
// after five seconds SIGKILL bounds a stalled child and reports failure.
const WATCHDOG: &str = r#"use strict; use warnings; use POSIX ':sys_wait_h'; use IO::Select; my $pid=fork(); defined($pid) or die 'fork'; if (!$pid) { $SIG{INT}='DEFAULT'; $SIG{TERM}='DEFAULT'; my $signals=POSIX::SigSet->new(POSIX::SIGINT,POSIX::SIGTERM); POSIX::sigprocmask(POSIX::SIG_UNBLOCK,$signals)==0 or die 'signal mask'; open STDIN, '<', '/dev/null' or die 'stdin'; my @args=('-i', $ARGV[0], '--immediate-mode', '-U', '-w', '-'); push @args, ('--', $ARGV[1]) if length $ARGV[1]; exec '/usr/sbin/tcpdump', @args or die 'exec'; } close STDOUT; my $s=IO::Select->new(\*STDIN); my $stop=0; my $when=0; while (1) { my $r=waitpid($pid,WNOHANG); if ($r==$pid) { exit(($? & 127) ? 128+($? & 127) : ($? >> 8)); } if (!$stop && $s->can_read(0.1)) { my $n=sysread(STDIN,my $b,1); $stop=1; $when=time(); kill 'TERM',$pid; } if ($stop && time()-$when>=5) { kill 'KILL',$pid; waitpid($pid,0); exit 124; } select undef,undef,undef,0.05; }"#;

// The shell receives only fixed code and individually quoted argv values.
const SOCKET_SETUP: &str = r#"use IO::Socket::UNIX; use Socket qw(SOCK_STREAM); my $path=shift @ARGV; my $d=IO::Socket::UNIX->new(Type=>SOCK_STREAM,Peer=>$path) or die 'data socket'; syswrite($d,'D',1)==1 or die 'data handshake'; my $e=IO::Socket::UNIX->new(Type=>SOCK_STREAM,Peer=>$path) or die 'diagnostic socket'; syswrite($e,'E',1)==1 or die 'diagnostic handshake'; use IO::Select; use Time::HiRes qw(time); my $deadline=time()+10; my $sel=IO::Select->new($d); my $go=''; while (1) { my $left=$deadline-time(); last if $left<=0; my @r=$sel->can_read($left); next unless @r; my $n=sysread($d,$go,1); if (!defined $n) { next if $!{EINTR} || $!{EAGAIN} || $!{EWOULDBLOCK}; die 'start handshake read failed'; } die 'start canceled' if $n==0; last; } $go eq 'G' or die 'start canceled or timed out'; open STDIN,'<&',$d or die 'stdin'; open STDOUT,'>&',$d or die 'stdout'; open STDERR,'>&',$e or die 'stderr'; close $d; close $e; "#;
const APPLESCRIPT: &str =
    "on run argv\n do shell script (item 1 of argv) with administrator privileges\nend run";

fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}
fn privileged_command(path: &str, interface: &str, filter: &str) -> String {
    let code = format!("{SOCKET_SETUP}{WATCHDOG}");
    [
        "/usr/bin/env",
        "-i",
        "PATH=/usr/bin:/bin:/usr/sbin:/sbin",
        "/usr/bin/perl",
        "-e",
        &code,
        "--",
        path,
        interface,
        filter,
    ]
    .into_iter()
    .map(shell_quote)
    .collect::<Vec<_>>()
    .join(" ")
}
fn read_marker(peer: &mut UnixStream) -> io::Result<u8> {
    // Darwin can inherit O_NONBLOCK from the listener. A timeout alone does
    // not clear it, and would let delayed PCAPNG headers fail with EAGAIN.
    peer.set_nonblocking(false)?;
    peer.set_read_timeout(Some(Duration::from_secs(2)))?;
    let mut marker = [0];
    peer.read_exact(&mut marker)?;
    peer.set_read_timeout(None)?;
    Ok(marker[0])
}

struct SocketDir(PathBuf);
impl Drop for SocketDir {
    fn drop(&mut self) {
        let _ = fs::remove_file(self.0.join("s"));
        let _ = fs::remove_dir(&self.0);
    }
}
fn socket_listener() -> io::Result<(SocketDir, UnixListener)> {
    for i in 0..100u32 {
        let n = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = PathBuf::from(format!("/tmp/pa-{}-{n:x}-{i}", std::process::id()));
        match fs::DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => {
                let guard = SocketDir(dir);
                let listener = UnixListener::bind(guard.0.join("s"))?;
                listener.set_nonblocking(true)?;
                return Ok((guard, listener));
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "socket directory unavailable",
    ))
}
fn root_peer(stream: &UnixStream) -> bool {
    unsafe extern "C" {
        fn getpeereid(fd: i32, uid: *mut u32, gid: *mut u32) -> i32;
    }
    let (mut uid, mut gid) = (u32::MAX, u32::MAX);
    unsafe { getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) == 0 && uid == 0 }
}

#[derive(Debug)]
pub(crate) struct Recording {
    dir: PathBuf,
    pub path: PathBuf,
    managed: bool,
}
impl Drop for Recording {
    fn drop(&mut self) {
        if self.managed {
            return;
        }
        let _ = fs::remove_file(&self.path);
        let _ = fs::remove_dir(&self.dir);
    }
}
fn recording() -> io::Result<(Arc<Recording>, File)> {
    let base = std::env::temp_dir();
    for i in 0..100u32 {
        let t = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = base.join(format!(
            "protocol-analyzer-pktap-{}-{t}-{i}",
            std::process::id()
        ));
        match fs::DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => {
                let path = dir.join("capture.pcapng");
                match OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&path)
                {
                    Ok(f) => {
                        return Ok((
                            Arc::new(Recording {
                                dir,
                                path,
                                managed: false,
                            }),
                            f,
                        ))
                    }
                    Err(e) => {
                        let _ = fs::remove_dir(&dir);
                        return Err(e);
                    }
                }
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "cannot allocate private capture directory",
    ))
}
fn valid_interface(s: &str) -> bool {
    ["en", "lo"].iter().any(|p| {
        s.strip_prefix(p)
            .is_some_and(|n| !n.is_empty() && n.len() <= 4 && n.bytes().all(|b| b.is_ascii_digit()))
    })
}
fn validate(interface: &str, filter: &str, interfaces: &[String]) -> Result<(), String> {
    if !valid_interface(interface) || !interfaces.iter().any(|s| s == interface) {
        return Err("请选择已枚举的 enN 或 loN 接口".into());
    }
    let f = filter.trim();
    if f.len() > 1024 || f.starts_with('-') || f.bytes().any(|b| b == 0 || b.is_ascii_control()) {
        return Err("BPF 过滤表达式不能超过 1024 字节，也不能以短横线开头或包含控制字符".into());
    }
    Ok(())
}
struct Tee<R> {
    inner: R,
    file: File,
    written: u64,
}
impl<R: Read> Read for Tee<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.written >= LIMIT {
            return Err(io::Error::other("capture reached 4 GiB recording limit"));
        }
        let remaining = (LIMIT - self.written).min(buf.len() as u64) as usize;
        let n = self.inner.read(&mut buf[..remaining])?;
        self.file.write_all(&buf[..n])?;
        self.written += n as u64;
        Ok(n)
    }
}

enum WorkerEvent {
    Frame(ObservedFrame, usize),
    End(Result<(), String>),
}
pub(super) struct Run {
    child: Child,
    events: Receiver<WorkerEvent>,
    dropped: Arc<AtomicU64>,
    queued_bytes: Arc<AtomicUsize>,
    pub recording: Arc<Recording>,
    pub source: SourceMetadata,
    pub count: usize,
    pub stopping: bool,
    end: Option<Result<(), String>>,
    diagnostic_rx: Receiver<Vec<u8>>,
    diagnostic: Option<Vec<u8>>,
    exit_seen: Option<Instant>,
    ready: Arc<AtomicBool>,
    cancelled: Arc<AtomicBool>,
    control: Arc<Mutex<Option<UnixStream>>>,
    capture_diagnostic: Arc<Mutex<Vec<u8>>>,
}
fn managed_recording(
    reserved: &crate::recording_staging::ReservedCapture,
) -> io::Result<(Arc<Recording>, File)> {
    reserved.validate_active()?;
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&reserved.capture_pcapng)?;
    Ok((
        Arc::new(Recording {
            dir: reserved.directory.clone(),
            path: reserved.capture_pcapng.clone(),
            managed: true,
        }),
        file,
    ))
}
impl Run {
    pub fn start(interface: &str, filter: &str, interfaces: &[String]) -> Result<Self, String> {
        Self::start_inner(interface, filter, interfaces, None)
    }
    pub fn start_managed(
        interface: &str,
        filter: &str,
        interfaces: &[String],
        reserved: &crate::recording_staging::ReservedCapture,
    ) -> Result<Self, String> {
        Self::start_inner(interface, filter, interfaces, Some(reserved))
    }
    fn start_inner(
        interface: &str,
        filter: &str,
        interfaces: &[String],
        reserved: Option<&crate::recording_staging::ReservedCapture>,
    ) -> Result<Self, String> {
        validate(interface, filter, interfaces)?;
        let (recording, file) = match reserved {
            Some(reserved) => managed_recording(reserved),
            None => recording(),
        }
        .map_err(|e| format!("无法创建私有采集文件：{e}"))?;
        let (socket_dir, listener) =
            socket_listener().map_err(|e| format!("无法创建采集连接：{e}"))?;
        let path = socket_dir.0.join("s");
        let command = privileged_command(
            path.to_str().ok_or("无效采集连接路径")?,
            &format!("pktap,{interface}"),
            filter.trim(),
        );
        let mut cmd = Command::new("/usr/bin/osascript");
        cmd.args(["-e", APPLESCRIPT, "--", &command])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        let mut child =
            super::spawn_child(&mut cmd).map_err(|e| format!("无法启动系统授权：{e}"))?;
        let stderr = child.stderr.take().ok_or("无法读取系统授权结果")?;
        let (diagnostic_tx, diagnostic_rx) = mpsc::sync_channel(1);
        thread::spawn(move || {
            let _ = diagnostic_tx.send(drain_diagnostics_with_ready(
                stderr,
                &AtomicBool::new(false),
            ));
        });
        let (tx, events) = mpsc::sync_channel(QUEUE);
        let dropped = Arc::new(AtomicU64::new(0));
        let queued_bytes = Arc::new(AtomicUsize::new(0));
        let ready = Arc::new(AtomicBool::new(false));
        let cancelled = Arc::new(AtomicBool::new(false));
        let control = Arc::new(Mutex::new(None));
        let capture_diagnostic = Arc::new(Mutex::new(Vec::new()));
        let (cancel_worker, control_worker, ready_worker, diagnostic_worker, drops, bytes) = (
            Arc::clone(&cancelled),
            Arc::clone(&control),
            Arc::clone(&ready),
            Arc::clone(&capture_diagnostic),
            Arc::clone(&dropped),
            Arc::clone(&queued_bytes),
        );
        thread::spawn(move || {
            let _guard = socket_dir;
            let mut data = None;
            let mut diag = None;
            while !cancel_worker.load(Ordering::Acquire) && (data.is_none() || diag.is_none()) {
                match listener.accept() {
                    Ok((mut peer, _)) if root_peer(&peer) => match read_marker(&mut peer) {
                        Ok(b'D') if data.is_none() => data = Some(peer),
                        Ok(b'E') if diag.is_none() => diag = Some(peer),
                        _ => (),
                    },
                    Ok(_) => (),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(25))
                    }
                    Err(_) => break,
                }
            }
            if cancel_worker.load(Ordering::Acquire) || data.is_none() || diag.is_none() {
                let _ = tx.send(WorkerEvent::End(Ok(())));
                return;
            }
            let data = data.unwrap();
            {
                let mut slot = control_worker.lock().unwrap();
                if cancel_worker.load(Ordering::Acquire) {
                    let _ = tx.send(WorkerEvent::End(Ok(())));
                    return;
                }
                *slot = data.try_clone().ok();
                if slot.is_none() {
                    let _ = tx.send(WorkerEvent::End(Err("无法控制采集进程".into())));
                    return;
                }
                // Start only after both authenticated channels are connected.
                if cancel_worker.load(Ordering::Acquire)
                    || slot.as_mut().unwrap().write_all(b"G").is_err()
                {
                    slot.take();
                    let _ = tx.send(WorkerEvent::End(Err("采集启动已取消或连接失败".into())));
                    return;
                }
            }
            thread::spawn(move || {
                let result = drain_diagnostics_with_ready(diag.unwrap(), &ready_worker);
                *diagnostic_worker.lock().unwrap() = result;
            });
            read_stream(
                Tee {
                    inner: data,
                    file,
                    written: 0,
                },
                tx,
                drops,
                bytes,
            );
        });
        Ok(Self {
            child,
            events,
            dropped,
            queued_bytes,
            recording,
            source: SourceMetadata {
                backend: "Apple PKTAP / tcpdump".into(),
                interface: Some(interface.into()),
                clock: None,
            },
            count: 0,
            stopping: false,
            end: None,
            diagnostic_rx,
            diagnostic: None,
            exit_seen: None,
            ready,
            cancelled,
            control,
            capture_diagnostic,
        })
    }
    /// True only after tcpdump reports that it opened the selected capture.
    pub fn ready(&self) -> bool {
        self.ready.load(Ordering::Acquire)
    }
    pub fn stop(&mut self) {
        self.stopping = true;
        self.cancelled.store(true, Ordering::Release);
        if let Some(mut socket) = self.control.lock().unwrap().take() {
            let _ = socket.write_all(&[1]);
        }
        if !self.ready() {
            // Closing the listener prevents a late authorization from starting capture.
            let _ = self.child.kill();
        }
    }
    pub fn poll(&mut self) -> (Vec<ObservedFrame>, Option<Result<(), String>>, u64) {
        let mut frames = Vec::new();
        let mut batch_bytes = 0usize;
        while frames.len() < 4096 && batch_bytes < POLL_BYTES {
            match self.events.try_recv() {
                Ok(WorkerEvent::Frame(f, size)) => {
                    self.queued_bytes.fetch_sub(size, Ordering::AcqRel);
                    batch_bytes = batch_bytes.saturating_add(size);
                    frames.push(f);
                }
                Ok(WorkerEvent::End(r)) => {
                    self.end = Some(r);
                    break;
                }
                Err(_) => break,
            }
        }
        self.count += frames.len();
        if self.end.as_ref().is_some_and(Result::is_err) {
            self.stop();
        }
        let exit = match self.child.try_wait() {
            Ok(x) => x,
            Err(e) => {
                self.stop();
                self.end = Some(Err(format!("无法等待采集进程：{e}")));
                None
            }
        };
        if exit.is_some() && self.exit_seen.is_none() {
            self.cancelled.store(true, Ordering::Release);
            self.exit_seen = Some(Instant::now());
        }
        if self.diagnostic.is_none() {
            match self.diagnostic_rx.try_recv() {
                Ok(bytes) => self.diagnostic = Some(bytes),
                Err(mpsc::TryRecvError::Disconnected) => self.diagnostic = Some(Vec::new()),
                Err(mpsc::TryRecvError::Empty) => {}
            }
        }
        // Never block the UI on stderr. Normally EOF arrives with child exit;
        // tolerate a leaked inherited descriptor by continuing without stderr.
        let diagnostic_ready = self.diagnostic.is_some()
            || self
                .exit_seen
                .is_some_and(|t| t.elapsed() >= Duration::from_secs(1));
        let finished = if exit.is_some() && self.end.is_some() && diagnostic_ready {
            let status = exit.unwrap();
            let result = self.end.take().unwrap();
            let mut combined = self.capture_diagnostic.lock().unwrap().clone();
            combined.extend_from_slice(self.diagnostic.as_deref().unwrap_or_default());
            let process_ok = status.success();
            Some(match result {
                Err(error) => Err(classify_failure(
                    &combined,
                    Some(&error),
                    &status.to_string(),
                )),
                Ok(()) if process_ok => Ok(()),
                Ok(()) => Err(classify_failure(&combined, None, &status.to_string())),
            })
        } else {
            None
        };
        (frames, finished, self.dropped.load(Ordering::Relaxed))
    }
}
impl Drop for Run {
    fn drop(&mut self) {
        self.cancelled.store(true, Ordering::Release);
        if let Some(mut socket) = self.control.lock().unwrap().take() {
            let _ = socket.write_all(&[1]);
        }
        if !self.ready() {
            let _ = self.child.kill();
        }
    }
}
// Keep draining even after the cap so stderr backpressure cannot stall tcpdump.
#[cfg(test)]
fn drain_diagnostics<R: Read>(reader: R) -> Vec<u8> {
    drain_diagnostics_with_ready(reader, &AtomicBool::new(false))
}

fn drain_diagnostics_with_ready<R: Read>(mut reader: R, ready: &AtomicBool) -> Vec<u8> {
    let mut retained = Vec::new();
    let mut line = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                for &byte in &buf[..n] {
                    if byte == b'\n' {
                        if line
                            .windows(b"listening on ".len())
                            .any(|w| w == b"listening on ")
                        {
                            ready.store(true, Ordering::Release);
                        }
                        line.clear();
                    } else if line.len() < STDERR_LIMIT {
                        line.push(byte);
                    }
                }
                let keep = n.min(STDERR_LIMIT.saturating_sub(retained.len()));
                retained.extend_from_slice(&buf[..keep]);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    retained
}

fn classify_failure(stderr: &[u8], stream_error: Option<&str>, status: &str) -> String {
    let text = String::from_utf8_lossy(stderr);
    let summary: String = text
        .chars()
        .filter(|c| !c.is_control() || *c == '\n')
        .take(1024)
        .collect();
    let lower = text.to_ascii_lowercase();
    if lower.contains("user canceled")
        || lower.contains("user cancelled")
        || lower.contains("(-128)")
    {
        return "已取消系统授权；原有数据保持不变".into();
    }
    if lower.contains("not authorized")
        || lower.contains("authorization denied")
        || lower.contains("authorization failed")
        || lower.contains("(-60005)")
    {
        return format!(
            "系统管理员授权未获通过：{}。请重新开始采集并完成系统认证。",
            summary.trim()
        );
    }
    let detail = if summary.trim().is_empty() {
        format!("进程状态：{status}")
    } else {
        summary.trim().to_string()
    };
    if let Some(error) = stream_error {
        format!(
            "原始采集流不完整：{error}；{detail}。已有报文仍可查看，原始录制不可作为完整文件保存。"
        )
    } else {
        format!("PKTAP 启动或过滤失败：{detail}。请检查接口、系统支持和 BPF 表达式。")
    }
}

fn frame_bytes(frame: &ObservedFrame) -> usize {
    let names = frame.attribution.as_ref().map_or(0, |a| {
        [&a.process, &a.effective_process]
            .into_iter()
            .filter_map(|p| p.as_ref().and_then(|p| p.name.as_ref()))
            .map(String::capacity)
            .sum::<usize>()
    });
    std::mem::size_of::<ObservedFrame>() + frame.observation.data.capacity() + names
}

fn enqueue_frame(
    frame: ObservedFrame,
    tx: &SyncSender<WorkerEvent>,
    drops: &AtomicU64,
    queued_bytes: &AtomicUsize,
) -> bool {
    let size = frame_bytes(&frame);
    if queued_bytes
        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
            n.checked_add(size).filter(|&v| v <= QUEUE_BYTES)
        })
        .is_err()
    {
        drops.fetch_add(1, Ordering::Relaxed);
        return true;
    }
    match tx.try_send(WorkerEvent::Frame(frame, size)) {
        Ok(()) => true,
        Err(TrySendError::Full(_)) => {
            queued_bytes.fetch_sub(size, Ordering::AcqRel);
            drops.fetch_add(1, Ordering::Relaxed);
            true
        }
        Err(TrySendError::Disconnected(_)) => {
            queued_bytes.fetch_sub(size, Ordering::AcqRel);
            false
        }
    }
}

fn read_stream<R: Read>(
    reader: R,
    tx: SyncSender<WorkerEvent>,
    drops: Arc<AtomicU64>,
    queued_bytes: Arc<AtomicUsize>,
) {
    let mut stream = PktapStream::new(reader);
    let result = loop {
        match stream.next_frame() {
            Ok(Some(frame)) => {
                if !enqueue_frame(frame, &tx, &drops, &queued_bytes) {
                    break Err("capture receiver closed".into());
                }
            }
            Ok(None) => break Ok(()),
            Err(e) => break Err(e),
        }
    };
    let _ = tx.send(WorkerEvent::End(result));
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn watchdog_passes_immediate_mode_and_preserves_literal_filter() {
        let watchdog = WATCHDOG.replace(
            "exec '/usr/sbin/tcpdump', @args or die 'exec'",
            "print join(qq(\\x1f), @args); exit 0",
        );
        assert_ne!(watchdog, WATCHDOG);
        for filter in ["", "udp port 54321 or host '$(not-a-command)'"] {
            let mut child = Command::new("/usr/bin/perl")
                .args(["-e", &watchdog, "--", "pktap,lo0", filter])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            let mut output = String::new();
            child
                .stdout
                .take()
                .unwrap()
                .read_to_string(&mut output)
                .unwrap();
            assert!(child.wait().unwrap().success());
            let mut expected = vec!["-i", "pktap,lo0", "--immediate-mode", "-U", "-w", "-"];
            if !filter.is_empty() {
                expected.extend(["--", filter]);
            }
            assert_eq!(output.split('\x1f').collect::<Vec<_>>(), expected);
        }
    }

    #[test]
    fn shell_arguments_are_literal_and_supervisor_compiles() {
        let hostile = "one ' $(printf bad) `printf bad` ; *";
        let command = format!("/usr/bin/printf %s {}", shell_quote(hostile));
        let output = Command::new("/bin/sh")
            .args(["-c", &command])
            .output()
            .unwrap();
        assert!(output.status.success());
        assert_eq!(output.stdout, hostile.as_bytes());
        let generated = privileged_command("/tmp/x", "pktap,lo0", hostile);
        assert!(generated.starts_with(
            "'/usr/bin/env' '-i' 'PATH=/usr/bin:/bin:/usr/sbin:/sbin' '/usr/bin/perl'"
        ));
        let clean = Command::new("/usr/bin/env")
            .args([
                "-i",
                "PATH=/usr/bin:/bin:/usr/sbin:/sbin",
                "/usr/bin/perl",
                "-e",
                "print exists $ENV{PERL5OPT} ? 'bad' : 'clean'",
            ])
            .env("PERL5OPT", "-MDefinitelyMissingUserModule")
            .output()
            .unwrap();
        assert!(clean.status.success());
        assert_eq!(clean.stdout, b"clean");
        let code = format!("{SOCKET_SETUP}{WATCHDOG}");
        let output = Command::new("/usr/bin/perl")
            .args(["-c", "-e", &code])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    #[test]
    fn private_socket_is_short_and_non_root_peer_is_rejected() {
        use std::os::unix::fs::PermissionsExt;
        let (dir, listener) = socket_listener().unwrap();
        assert_eq!(
            fs::metadata(&dir.0).unwrap().permissions().mode() & 0o777,
            0o700
        );
        let path = dir.0.join("s");
        assert!(path.as_os_str().len() < 100);
        let _client = UnixStream::connect(&path).unwrap();
        let (server, _) = listener.accept().unwrap();
        unsafe extern "C" {
            fn geteuid() -> u32;
        }
        assert_eq!(root_peer(&server), unsafe { geteuid() } == 0);
        drop(listener);
        drop(dir);
        assert!(!path.exists());
    }
    #[test]
    fn accepted_nonblocking_socket_handles_delayed_marker_and_stream() {
        unsafe extern "C" {
            fn fcntl(fd: i32, cmd: i32, ...) -> i32;
        }
        const F_GETFL: i32 = 3;
        const O_NONBLOCK: i32 = 4; // Darwin
        let (dir, listener) = socket_listener().unwrap();
        let mut client = UnixStream::connect(dir.0.join("s")).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        let inherited = unsafe { fcntl(server.as_raw_fd(), F_GETFL) };
        assert_ne!(
            inherited & O_NONBLOCK,
            0,
            "Darwin accepted socket did not inherit O_NONBLOCK"
        );
        let writer = thread::spawn(move || {
            thread::sleep(Duration::from_millis(60));
            client.write_all(b"D").unwrap();
            thread::sleep(Duration::from_millis(60));
            client.write_all(b"header").unwrap();
        });
        assert_eq!(read_marker(&mut server).unwrap(), b'D');
        let flags = unsafe { fcntl(server.as_raw_fd(), F_GETFL) };
        assert_eq!(flags & O_NONBLOCK, 0);
        assert_eq!(server.read_timeout().unwrap(), None);
        let mut payload = [0; 6];
        server.read_exact(&mut payload).unwrap();
        assert_eq!(&payload, b"header");
        writer.join().unwrap();
    }
    #[test]
    fn supervisor_handshake_requires_explicit_start() {
        for allow in [false, true] {
            let (dir, listener) = socket_listener().unwrap();
            listener.set_nonblocking(false).unwrap();
            let code = format!("{SOCKET_SETUP} exit 77;");
            let mut child = Command::new("/usr/bin/env")
                .args([
                    "-i",
                    "PATH=/usr/bin:/bin:/usr/sbin:/sbin",
                    "/usr/bin/perl",
                    "-e",
                    &code,
                    "--",
                    dir.0.join("s").to_str().unwrap(),
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            let (mut data, _) = listener.accept().unwrap();
            assert_eq!(read_marker(&mut data).unwrap(), b'D');
            let (mut diagnostic, _) = listener.accept().unwrap();
            assert_eq!(read_marker(&mut diagnostic).unwrap(), b'E');
            if allow {
                data.write_all(b"G").unwrap();
            } else {
                drop(data);
            }
            let status = child.wait().unwrap();
            assert_eq!(status.code() == Some(77), allow);
        }
    }
    #[test]
    fn watchdog_unblocks_inherited_signals_and_requires_graceful_exit() {
        use std::io::{BufRead, BufReader};
        let watchdog = WATCHDOG.replace(
            "exec '/usr/sbin/tcpdump', @args",
            "exec '/usr/bin/perl', '-e', $ARGV[0]",
        );
        let wrapper = "use POSIX; $SIG{INT}='IGNORE'; $SIG{TERM}='IGNORE'; my $s=POSIX::SigSet->new(POSIX::SIGINT,POSIX::SIGTERM); POSIX::sigprocmask(POSIX::SIG_BLOCK,$s)==0 or die 'block'; exec '/usr/bin/perl','-e',$ARGV[0],'--',$ARGV[1] or die 'exec';";
        for (standin, expected, short_timeout) in [
            ("$|=1; $SIG{TERM}=sub { print qq(clean\n); exit 0 }; print qq(ready\n); while (1) { sleep 1 }", 0, false),
            ("$|=1; $SIG{TERM}='IGNORE'; print qq(ready\n); while (1) { sleep 1 }", 124, true),
        ] {
            let code = if short_timeout { watchdog.replace("time()-$when>=5", "time()-$when>=1") } else { watchdog.clone() };
            let mut child = Command::new("/usr/bin/perl")
                .args(["-e", wrapper, "--", &code, standin])
                .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped())
                .spawn().unwrap();
            let mut out = BufReader::new(child.stdout.take().unwrap());
            let mut line = String::new();
            out.read_line(&mut line).unwrap();
            assert_eq!(line, "ready\n");
            child.stdin.take().unwrap().write_all(&[1]).unwrap();
            let status = child.wait().unwrap();
            let mut remaining = String::new();
            out.read_to_string(&mut remaining).unwrap();
            assert_eq!(status.code(), Some(expected));
            if expected == 0 { assert_eq!(remaining, "clean\n"); }
        }
    }
    struct Chunks<R>(R);
    impl<R: Read> Read for Chunks<R> {
        fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
            let n = b.len().min(7);
            self.0.read(&mut b[..n])
        }
    }
    #[test]
    #[ignore = "requires PA_REAL_PKTAP_CAPTURE containing the local real fixture"]
    fn real_fixture_chunked_tee_preserves_bytes_and_evidence() {
        let bytes =
            fs::read(std::env::var_os("PA_REAL_PKTAP_CAPTURE").expect("set PA_REAL_PKTAP_CAPTURE"))
                .unwrap();
        let (recording, file) = recording().unwrap();
        let (tx, rx) = mpsc::sync_channel(QUEUE);
        read_stream(
            Tee {
                inner: Chunks(&bytes[..]),
                file,
                written: 0,
            },
            tx,
            Arc::new(AtomicU64::new(0)),
            Arc::new(AtomicUsize::new(0)),
        );
        let mut frames = 0;
        let mut attributed = 0;
        loop {
            match rx.recv().unwrap() {
                WorkerEvent::Frame(f, _) => {
                    frames += 1;
                    if f.attribution.is_some() {
                        attributed += 1
                    }
                }
                WorkerEvent::End(result) => {
                    result.unwrap();
                    break;
                }
            }
        }
        assert_eq!(frames, 48);
        assert!(attributed >= 46);
        assert_eq!(fs::read(&recording.path).unwrap(), bytes);
        let path = recording.path.clone();
        drop(recording);
        assert!(!path.exists());
    }
    #[test]
    fn readiness_waits_for_tcpdump_listening_line() {
        let ready = AtomicBool::new(false);
        drain_diagnostics_with_ready(&b"Password: \ntcpdump: syntax error\n"[..], &ready);
        assert!(!ready.load(Ordering::Acquire));
        drain_diagnostics_with_ready(
            Chunks(&b"tcpdump: listening on pktap,lo0, link-type PKTAP\n"[..]),
            &ready,
        );
        assert!(ready.load(Ordering::Acquire));
    }
    #[test]
    fn stderr_is_bounded_and_failure_classes_preserve_stream_error() {
        let input = vec![b'x'; STDERR_LIMIT * 3];
        let mut reader = std::io::Cursor::new(&input);
        assert_eq!(drain_diagnostics(&mut reader).len(), STDERR_LIMIT);
        assert_eq!(reader.position() as usize, input.len());
        assert!(
            classify_failure(b"execution error: not authorized (-60005)", None, "exit 1")
                .contains("系统管理员授权")
        );
        assert!(
            classify_failure(b"execution error: User canceled. (-128)", None, "exit 1")
                .contains("取消系统授权")
        );
        assert!(classify_failure(b"tcpdump: syntax error", None, "exit 1").contains("过滤失败"));
        let error = classify_failure(
            b"tcpdump: read error",
            Some("truncated PCAPNG block"),
            "exit 1",
        );
        assert!(error.contains("不完整") && error.contains("truncated PCAPNG block"));
    }
    #[test]
    fn queue_drops_do_not_remove_frames_from_original_recording() {
        let input = include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fixtures/coursework_attribution.pcapng"
        ));
        let (recording, file) = recording().unwrap();
        let mut stream = PktapStream::new(Tee {
            inner: Chunks(&input[..]),
            file,
            written: 0,
        });
        let (tx, rx) = mpsc::sync_channel(1);
        let drops = AtomicU64::new(0);
        let queued_bytes = AtomicUsize::new(0);
        let mut frames = 0;
        while let Some(frame) = stream.next_frame().unwrap() {
            frames += 1;
            assert!(enqueue_frame(frame, &tx, &drops, &queued_bytes));
        }
        drop(stream);
        assert!(frames > 1);
        assert_eq!(drops.load(Ordering::Relaxed), frames - 1);
        assert!(matches!(rx.try_recv(), Ok(WorkerEvent::Frame(_, _))));
        assert_eq!(fs::read(&recording.path).unwrap(), input);
        let mut replay = PktapStream::new(&input[..]);
        let mut recovered = 0;
        while replay.next_frame().unwrap().is_some() {
            recovered += 1;
        }
        assert_eq!(recovered, frames);
    }
    #[test]
    fn managed_queue_drops_leave_authoritative_original_intact() {
        use crate::recording_staging::{
            ManagedCaptureKind, RecordingStorageConfig, RetentionPolicy,
        };
        let root =
            std::env::temp_dir().join(format!("pa-managed-pktap-test-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let config = RecordingStorageConfig {
            selected_parent: root.clone(),
            retention: RetentionPolicy::default(),
            automatic_retention: false,
        };
        let reservation = config.reserve(ManagedCaptureKind::Pktap).unwrap();
        let input = include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fixtures/coursework_attribution.pcapng"
        ));
        let (recording, file) = managed_recording(&reservation).unwrap();
        let mut stream = PktapStream::new(Tee {
            inner: Chunks(&input[..]),
            file,
            written: 0,
        });
        let (tx, rx) = mpsc::sync_channel(1);
        let drops = AtomicU64::new(0);
        let queued = AtomicUsize::new(0);
        let mut count = 0;
        while let Some(frame) = stream.next_frame().unwrap() {
            count += 1;
            assert!(enqueue_frame(frame, &tx, &drops, &queued));
        }
        drop(stream);
        assert_eq!(count, 7);
        assert_eq!(drops.load(Ordering::Relaxed), 6);
        let delivered = match rx.try_recv().unwrap() {
            WorkerEvent::Frame(frame, _) => frame,
            WorkerEvent::End(_) => panic!("unexpected end"),
        };
        let source = SourceMetadata {
            backend: "synthetic pktap".into(),
            interface: Some("fixture".into()),
            clock: None,
        };
        let mut session = crate::source::Session::new_live_managed(source, &reservation).unwrap();
        session.append_live_evidenced(vec![delivered]).unwrap();
        session.finish_live(
            protocol_analyzer_core::StopReason::UserStopped,
            protocol_analyzer_core::Knowledge::Unknown,
            protocol_analyzer_core::Knowledge::Known(6),
            protocol_analyzer_core::Knowledge::Unknown,
        );
        session
            .set_original_recording(File::open(&reservation.capture_pcapng).unwrap())
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match session.indexed_checkpoint_status() {
                crate::source::IndexedCheckpointStatus::Ready => break,
                crate::source::IndexedCheckpointStatus::Pending if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(1))
                }
                status => panic!("checkpoint unavailable: {status:?}"),
            }
        }
        let capture_path = reservation.capture_pcapng.clone();
        let record_dir = reservation.directory.clone();
        assert_eq!(fs::read(&reservation.capture_pcapng).unwrap(), input);
        drop(recording);
        assert_eq!(fs::read(&reservation.capture_pcapng).unwrap(), input);
        let receipt = session
            .prepare_indexed_snapshot_save()
            .unwrap()
            .publish_managed(reservation, 100)
            .unwrap();
        assert!(receipt.authoritative_capture);
        assert_eq!(receipt.reconstructed_input_bytes, 0);
        assert_eq!(fs::read(capture_path).unwrap(), input);
        let index = crate::source::IndexedRecording::open(&record_dir).unwrap();
        assert_eq!(index.len(), 1);
        assert_eq!(
            index.managed_metadata().unwrap()["quality"]["application_dropped"].as_u64(),
            Some(6)
        );
        assert_eq!(
            index.managed_metadata().unwrap()["delivered_frames"].as_u64(),
            Some(1)
        );
        assert_eq!(
            index.managed_metadata().unwrap()["source"]["backend"].as_str(),
            Some("synthetic pktap")
        );
        assert_eq!(
            index.saved_capture(),
            Some(crate::source::SavedCapture::AuthoritativePcapng)
        );
        drop(index);
        drop(session);
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn queue_full_gaps_preserve_arrival_order_and_complete_original() {
        let input = include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fixtures/coursework_attribution.pcapng"
        ));
        let mut expected_stream = PktapStream::new(&input[..]);
        let mut expected = Vec::new();
        while let Some(frame) = expected_stream.next_frame().unwrap() {
            expected.push(frame);
        }
        assert_eq!(expected.len(), 7);

        let (recording, file) = recording().unwrap();
        let mut stream = PktapStream::new(Tee {
            inner: Chunks(&input[..]),
            file,
            written: 0,
        });
        let (tx, rx) = mpsc::sync_channel(1);
        let drops = AtomicU64::new(0);
        let queued_bytes = AtomicUsize::new(0);
        let mut delivered = Vec::new();
        for index in 0..expected.len() {
            let frame = stream.next_frame().unwrap().expect("source frame");
            assert!(enqueue_frame(frame, &tx, &drops, &queued_bytes));
            // Each odd frame meets a full queue; draining immediately after it
            // permits the following even frame to be admitted.
            if index % 2 == 1 || index + 1 == expected.len() {
                match rx.try_recv().unwrap() {
                    WorkerEvent::Frame(frame, size) => {
                        queued_bytes.fetch_sub(size, Ordering::AcqRel);
                        delivered.push(frame);
                    }
                    WorkerEvent::End(_) => panic!("unexpected terminal event"),
                }
            }
        }
        assert!(stream.next_frame().unwrap().is_none());
        drop(stream);
        assert_eq!(drops.load(Ordering::Acquire), 3);
        assert_eq!(queued_bytes.load(Ordering::Acquire), 0);
        assert_eq!(delivered.len(), 4);
        for (actual, original_index) in delivered.iter().zip([0, 2, 4, 6]) {
            let wanted = &expected[original_index];
            assert_eq!(actual.observation.data, wanted.observation.data);
            assert_eq!(
                actual.observation.timestamp_ticks,
                wanted.observation.timestamp_ticks
            );
            assert_eq!(
                actual.observation.interface_id,
                wanted.observation.interface_id
            );
            assert_eq!(actual.direction, wanted.direction);
            assert_eq!(actual.attribution, wanted.attribution);
        }
        assert_eq!(fs::read(&recording.path).unwrap(), input);
    }
    #[test]
    fn truncated_stream_and_recording_limit_report_failure() {
        let bytes = include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fixtures/coursework_attribution.pcapng"
        ));
        let (_recording, file) = recording().unwrap();
        let (tx, rx) = mpsc::sync_channel(QUEUE);
        read_stream(
            Tee {
                inner: &bytes[..bytes.len() - 1],
                file,
                written: 0,
            },
            tx,
            Arc::new(AtomicU64::new(0)),
            Arc::new(AtomicUsize::new(0)),
        );
        loop {
            match rx.recv().unwrap() {
                WorkerEvent::Frame(_, _) => {}
                WorkerEvent::End(result) => {
                    assert!(result.is_err());
                    break;
                }
            }
        }
        let (_recording, file) = recording().unwrap();
        let mut tee = Tee {
            inner: &bytes[..],
            file,
            written: LIMIT,
        };
        assert!(tee.read(&mut [0; 1]).is_err());
    }
    #[test]
    fn byte_budget_and_channel_backpressure_release_reservations() {
        let mut frame = PktapStream::new(
            &include_bytes!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../fixtures/coursework_attribution.pcapng"
            ))[..],
        )
        .next_frame()
        .unwrap()
        .unwrap();
        let (tx, rx) = mpsc::sync_channel(1);
        let drops = AtomicU64::new(0);
        let bytes = AtomicUsize::new(0);
        assert!(enqueue_frame(frame.clone(), &tx, &drops, &bytes));
        let used = bytes.load(Ordering::Acquire);
        assert!(used > 0);
        assert!(enqueue_frame(frame.clone(), &tx, &drops, &bytes));
        assert_eq!(bytes.load(Ordering::Acquire), used);
        assert_eq!(drops.load(Ordering::Relaxed), 1);
        match rx.recv().unwrap() {
            WorkerEvent::Frame(_, size) => {
                bytes.fetch_sub(size, Ordering::AcqRel);
            }
            _ => panic!("expected frame"),
        }
        assert_eq!(bytes.load(Ordering::Acquire), 0);
        frame.observation.data = vec![0; QUEUE_BYTES];
        assert!(enqueue_frame(frame, &tx, &drops, &bytes));
        assert_eq!(drops.load(Ordering::Relaxed), 2);
        assert_eq!(bytes.load(Ordering::Acquire), 0);
    }
    #[test]
    fn requires_enumerated_interface_and_valid_optional_filter() {
        let interfaces = vec!["lo0".into(), "en0".into(), "awdl0".into()];
        assert!(validate("lo0", "tcp port 12345", &interfaces).is_ok());
        assert!(validate("lo1", "tcp", &interfaces).is_err());
        assert!(validate("awdl0", "tcp", &interfaces).is_err());
        assert!(validate("lo0", "", &interfaces).is_ok());
        assert!(validate("lo0", "-i en0", &interfaces).is_err());
        assert!(validate("lo0", "tcp\n-i en0", &interfaces).is_err());
    }
}
