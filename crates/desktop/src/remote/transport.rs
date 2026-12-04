//! One owned SSH bridge per viewer, using the existing sequential line protocol.
use serde_json::Value;
use std::{
    ffi::{OsStr, OsString},
    fmt,
    io::{BufRead, BufReader, Read, Write},
    process::{Child, Command, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc,
    },
    thread,
    time::{Duration, Instant},
};

use super::{download::Download, valid_host};

const BRIDGE: &str = r#"if command -v protocol-analyzer-agent >/dev/null 2>&1; then exec protocol-analyzer-agent bridge --state-dir "$HOME/.local/state/protocol-analyzer"; else exec "$HOME/.cargo/bin/protocol-analyzer-agent" bridge --state-dir "$HOME/.local/state/protocol-analyzer"; fi"#;
const HOST_INTERFACES_COMMAND: &str = "/usr/sbin/ip -j link show";
const HOST_INTERFACES_LIMIT: u64 = 256 * 1024;
const HOST_INTERFACES_TIMEOUT: Duration = Duration::from_secs(12);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Profile {
    Official,
    PreviewV4,
}

pub(super) fn initial_profile() -> Profile {
    Profile::Official
}
impl Profile {
    fn bridge(self) -> &'static str {
        BRIDGE
    }
    fn permits_host(self, host: &str) -> bool {
        valid_host(host) && self == Self::Official
    }
}
const MAX_REPLY: u64 = 1024 * 1024;

const IDLE_TIMEOUT: Duration = Duration::from_secs(15);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(18);
const CANCEL_CHECK: Duration = Duration::from_millis(25);
const MAX_REQUEST: usize = 8192;
const MAX_DIAGNOSTICS: usize = 4096;

pub(super) type Reply = Result<Value, Error>;

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Error {
    Remote { code: String, message: String },
    Transport(String),
    ServiceUnavailable,
    InvalidRequest(String),
    LocalIo(String),
    Cancelled,
}

impl Error {
    fn transport(error: impl fmt::Display) -> Self {
        Self::Transport(error.to_string())
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Remote { code, message } => write!(f, "远端：{code}: {message}"),
            Self::ServiceUnavailable => {
                f.write_str("远端代理所需文件或服务套接字不存在；服务可能未启动。")
            }
            Self::Transport(message) | Self::InvalidRequest(message) | Self::LocalIo(message) => {
                f.write_str(message)
            }
            Self::Cancelled => f.write_str("远端查看已中断"),
        }
    }
}

struct Frame {
    id: String,
    bytes: Vec<u8>,
}

impl Frame {
    fn new(request: Value) -> Result<Self, Error> {
        let id = request["id"]
            .as_str()
            .filter(|id| {
                !id.is_empty()
                    && id.len() <= 64
                    && id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
            })
            .ok_or_else(|| Error::InvalidRequest("请求 ID 无效".into()))?
            .to_owned();
        let mut bytes =
            serde_json::to_vec(&request).map_err(|e| Error::InvalidRequest(e.to_string()))?;
        if bytes.len() >= MAX_REQUEST {
            return Err(Error::InvalidRequest("请求过大".into()));
        }
        bytes.push(b'\n');
        Ok(Self { id, bytes })
    }
}

pub(super) struct Client {
    jobs: mpsc::SyncSender<Job>,
    cancelled: Arc<AtomicBool>,
}

enum Work {
    Rpc(Frame),
    Download(Download),
    StartService,
    HostInterfaces,
}

impl Work {
    fn run(self, peer: &BridgeProcess, timeout: Duration, cancelled: &AtomicBool) -> Reply {
        match self {
            Self::Rpc(frame) => peer.query(frame, timeout, cancelled),
            Self::Download(download) => download.save(
                |request| peer.query(Frame::new(request)?, timeout, cancelled),
                cancelled,
            ),
            Self::StartService | Self::HostInterfaces => {
                unreachable!("fixed commands use their own SSH process")
            }
        }
    }
}

struct Job {
    work: Work,
    reply: mpsc::SyncSender<Reply>,
    completed: Box<dyn FnOnce() + Send>,
}

impl Client {
    pub(super) fn new(host: String, profile: Profile) -> Result<Self, Error> {
        Self::with_profile(host, "ssh".into(), IDLE_TIMEOUT, REQUEST_TIMEOUT, profile)
    }

    pub(super) fn with_program(
        host: String,
        program: OsString,
        idle: Duration,
        timeout: Duration,
    ) -> Result<Self, Error> {
        Self::with_profile(host, program, idle, timeout, Profile::Official)
    }

    fn with_profile(
        host: String,
        program: OsString,
        idle: Duration,
        timeout: Duration,
        profile: Profile,
    ) -> Result<Self, Error> {
        if !profile.permits_host(&host) {
            return Err(Error::InvalidRequest("SSH 主机别名格式无效".into()));
        }
        let (jobs, pending) = mpsc::sync_channel::<Job>(1);
        let cancelled = Arc::new(AtomicBool::new(false));
        let worker_cancel = Arc::clone(&cancelled);
        thread::Builder::new()
            .name("remote-ssh".into())
            .spawn(move || {
                run(
                    &host,
                    &program,
                    profile,
                    idle,
                    timeout,
                    pending,
                    worker_cancel,
                )
            })
            .map_err(|err| Error::transport(format!("启动远端请求线程失败：{err}")))?;
        Ok(Self { jobs, cancelled })
    }

    pub(super) fn submit(
        &self,
        request: Value,
        reply: mpsc::SyncSender<Reply>,
        completed: impl FnOnce() + Send + 'static,
    ) -> Result<(), Error> {
        self.submit_work(Work::Rpc(Frame::new(request)?), reply, completed)
    }

    pub(super) fn submit_download(
        &self,
        download: Download,
        reply: mpsc::SyncSender<Reply>,
        completed: impl FnOnce() + Send + 'static,
    ) -> Result<(), Error> {
        self.submit_work(Work::Download(download), reply, completed)
    }

    pub(super) fn submit_service_start(
        &self,
        reply: mpsc::SyncSender<Reply>,
        completed: impl FnOnce() + Send + 'static,
    ) -> Result<(), Error> {
        self.submit_work(Work::StartService, reply, completed)
    }

    pub(super) fn submit_host_interfaces(
        &self,
        reply: mpsc::SyncSender<Reply>,
        completed: impl FnOnce() + Send + 'static,
    ) -> Result<(), Error> {
        self.submit_work(Work::HostInterfaces, reply, completed)
    }

    fn submit_work(
        &self,
        work: Work,
        reply: mpsc::SyncSender<Reply>,
        completed: impl FnOnce() + Send + 'static,
    ) -> Result<(), Error> {
        self.jobs
            .try_send(Job {
                work,
                reply,
                completed: Box::new(completed),
            })
            .map_err(|_| Error::transport("远端请求线程不可用"))
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        self.cancelled.store(true, Ordering::Release);
    }
}

fn run(
    host: &str,
    program: &OsStr,
    profile: Profile,
    idle: Duration,
    timeout: Duration,
    pending: mpsc::Receiver<Job>,
    cancelled: Arc<AtomicBool>,
) {
    let mut bridge = None::<BridgeProcess>;
    loop {
        let job = if bridge.is_some() {
            match pending.recv_timeout(idle) {
                Ok(job) => job,
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    bridge = None;
                    continue;
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        } else {
            let Ok(job) = pending.recv() else { break };
            job
        };
        // An already exited child can be replaced before dispatch. After writing,
        // even an interrupted mutation might have taken effect on the remote host.
        if bridge
            .as_mut()
            .is_some_and(|peer| peer.child.try_wait().ok().flatten().is_some())
        {
            bridge = None;
        }
        let response = if cancelled.load(Ordering::Acquire) {
            Err(Error::Cancelled)
        } else if matches!(job.work, Work::StartService) {
            bridge = None;
            start_isolated_service(host, program, profile, &cancelled)
        } else if matches!(job.work, Work::HostInterfaces) {
            host_interfaces(host, program, profile, &cancelled)
        } else if let Some(peer) = &bridge {
            job.work.run(peer, timeout, &cancelled)
        } else {
            match BridgeProcess::start(host, program, profile) {
                Ok(peer) => {
                    let result = job.work.run(&peer, timeout, &cancelled);
                    bridge = Some(peer);
                    result
                }
                Err(error) => Err(error),
            }
        };
        let response = match response {
            Err(Error::Transport(error)) => {
                let diagnostic = bridge.take().and_then(|mut peer| peer.stop());
                match classify_transport_error(&error, diagnostic.as_deref()) {
                    Some(error) => Err(error),
                    None => Err(Error::Transport(describe_transport_error(
                        &error,
                        diagnostic.as_deref(),
                    ))),
                }
            }
            Err(Error::Cancelled) => {
                bridge = None;
                Err(Error::Cancelled)
            }
            reply => reply,
        };
        if job.reply.try_send(response).is_err() {
            break;
        }
        (job.completed)();
    }
}

fn classify_transport_error(error: &str, diagnostic: Option<&str>) -> Option<Error> {
    match diagnostic {
        // This is the agent's own diagnostic, not the shell's missing-command
        // error. ENOENT alone does not prove which file is missing.
        Some("protocol-analyzer-agent: No such file or directory (os error 2)")
            if error == "远端连接已关闭，未收到响应"
                || error == "SSH 响应通道已关闭"
                || error.contains("Broken pipe") =>
        {
            Some(Error::ServiceUnavailable)
        }
        _ => None,
    }
}

fn describe_transport_error(error: &str, diagnostic: Option<&str>) -> String {
    match diagnostic {
        Some(d) if d.contains("Permission denied (publickey") => format!("SSH 认证失败：{d}"),
        Some(d)
            if d.contains("protocol-analyzer-agent")
                && (d.ends_with("No such file or directory") || d.ends_with("not found")) =>
        {
            format!("远端代理程序无法启动，请检查路径与执行环境：{d}")
        }
        Some(d) if !d.is_empty() => format!("{error}: {d}"),
        _ => error.to_owned(),
    }
}

struct IoChannels {
    requests: mpsc::SyncSender<Frame>,
    replies: mpsc::Receiver<Reply>,
    diagnostics: mpsc::Receiver<String>,
}

struct BridgeProcess {
    child: Child,
    io: IoChannels,
}

fn ssh_command(program: &OsStr, host: &str, command: &str) -> Command {
    let mut ssh = Command::new(program);
    ssh.args([
        "-T",
        "-o",
        "BatchMode=yes",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        "ControlMaster=no",
        "-o",
        "ControlPath=none",
        "-o",
        "ConnectTimeout=8",
        "-o",
        "ServerAliveInterval=5",
        "-o",
        "ServerAliveCountMax=2",
        host,
        command,
    ]);
    ssh
}

fn start_isolated_service(
    _host: &str,
    _program: &OsStr,
    _profile: Profile,
    _cancelled: &AtomicBool,
) -> Reply {
    Err(Error::InvalidRequest("请先在远端自行启动代理服务".into()))
}

/// A fixed read-only SSH query. It is independent of the agent and cannot
/// start either a service or a capture.
fn host_interfaces(host: &str, program: &OsStr, profile: Profile, cancelled: &AtomicBool) -> Reply {
    if profile != Profile::Official || !valid_host(host) {
        return Err(Error::InvalidRequest("SSH 主机别名格式无效".into()));
    }
    let mut child = ssh_command(program, host, HOST_INTERFACES_COMMAND)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| Error::transport(format!("启动 SSH: {e}")))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| Error::transport("SSH stdout 不可用"))?;
    let (tx, rx) = mpsc::sync_channel(1);
    if let Err(error) = thread::Builder::new()
        .name("remote-interface-output".into())
        .spawn(move || {
            let mut bytes = Vec::new();
            let result = stdout
                .take(HOST_INTERFACES_LIMIT + 1)
                .read_to_end(&mut bytes)
                .map(|_| bytes);
            let _ = tx.try_send(result);
        })
    {
        let _ = child.kill();
        let _ = child.wait();
        return Err(Error::transport(format!("启动网卡查询线程失败：{error}")));
    }
    let start = Instant::now();
    loop {
        if cancelled.load(Ordering::Acquire) || start.elapsed() >= HOST_INTERFACES_TIMEOUT {
            let _ = child.kill();
            let _ = child.wait();
            return if cancelled.load(Ordering::Acquire) {
                Err(Error::Cancelled)
            } else {
                Err(Error::transport("远端网卡查询超时"))
            };
        }
        match child.try_wait() {
            Ok(Some(status)) if status.success() => {
                let data = rx
                    .recv_timeout(Duration::from_millis(200))
                    .map_err(|_| Error::transport("远端网卡响应不完整"))?
                    .map_err(|_| Error::transport("读取远端网卡响应失败"))?;
                return parse_host_interfaces(&data);
            }
            Ok(Some(_)) => {
                return Err(Error::transport(
                    "无法读取远端宿主网卡，请检查 SSH 或 ip 命令",
                ))
            }
            Ok(None) => thread::sleep(CANCEL_CHECK),
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(Error::transport("远端网卡查询失败"));
            }
        }
    }
}

fn parse_host_interfaces(data: &[u8]) -> Reply {
    if data.len() as u64 > HOST_INTERFACES_LIMIT {
        return Err(Error::transport("远端网卡响应超过大小限制"));
    }
    let value: Value =
        serde_json::from_slice(data).map_err(|_| Error::transport("远端网卡响应格式无效"))?;
    let items = value
        .as_array()
        .filter(|items| items.len() <= 512)
        .ok_or_else(|| Error::transport("远端网卡响应格式无效或网卡过多"))?;
    let mut seen = std::collections::HashSet::new();
    let mut interfaces = Vec::with_capacity(items.len());
    for item in items {
        let name = item["ifname"]
            .as_str()
            .filter(|name| {
                !name.is_empty()
                    && name.len() <= 15
                    && !matches!(*name, "." | "..")
                    && name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            })
            .ok_or_else(|| Error::transport("远端网卡名称无效"))?;
        if !seen.insert(name) {
            return Err(Error::transport("远端网卡名称重复"));
        }
        let state = item["operstate"]
            .as_str()
            .filter(|s| {
                !s.is_empty()
                    && s.len() <= 32
                    && s.bytes().all(|b| b.is_ascii_alphabetic() || b == b'_')
            })
            .ok_or_else(|| Error::transport("远端网卡状态无效"))?
            .to_ascii_lowercase();
        let hardware_type = match item["link_type"].as_str() {
            Some("ether") => Some(1u32),
            Some("loopback") => Some(772u32),
            _ => None,
        };
        interfaces.push(
            serde_json::json!({"name":name,"supported":hardware_type.is_some(),
            "hardware_type":hardware_type,"state":state}),
        );
    }
    interfaces.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
    Ok(serde_json::json!({"interfaces":interfaces,"capture_permission":"unknown"}))
}

impl BridgeProcess {
    fn start(host: &str, program: &OsStr, profile: Profile) -> Result<Self, Error> {
        let mut child = ssh_command(program, host, profile.bridge())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| Error::transport(format!("启动 SSH: {e}")))?;

        match set_up_io(&mut child) {
            Ok(io) => Ok(Self { child, io }),
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                Err(error)
            }
        }
    }

    fn query(&self, frame: Frame, timeout: Duration, cancelled: &AtomicBool) -> Reply {
        if cancelled.load(Ordering::Acquire) {
            return Err(Error::Cancelled);
        }
        self.io
            .requests
            .try_send(frame)
            .map_err(|_| Error::transport("SSH 请求通道已关闭"))?;
        let start = Instant::now();
        loop {
            if cancelled.load(Ordering::Acquire) {
                return Err(Error::Cancelled);
            }
            let remaining = timeout.saturating_sub(start.elapsed());
            if remaining.is_zero() {
                return Err(Error::transport("SSH 超时；请检查主机身份、认证与远端服务"));
            }
            match self.io.replies.recv_timeout(remaining.min(CANCEL_CHECK)) {
                Ok(reply) => return reply,
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(Error::transport("SSH 响应通道已关闭"))
                }
            }
        }
    }

    fn stop(&mut self) -> Option<String> {
        self.reap();
        self.io
            .diagnostics
            .recv_timeout(Duration::from_millis(150))
            .ok()
            .filter(|s| !s.is_empty())
    }

    fn reap(&mut self) {
        if !matches!(self.child.try_wait(), Ok(Some(_))) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

impl Drop for BridgeProcess {
    fn drop(&mut self) {
        self.reap();
    }
}

fn set_up_io(child: &mut Child) -> Result<IoChannels, Error> {
    let mut input = child
        .stdin
        .take()
        .ok_or_else(|| Error::transport("SSH stdin 不可用"))?;
    let output = child
        .stdout
        .take()
        .ok_or_else(|| Error::transport("SSH stdout 不可用"))?;
    let mut error = child
        .stderr
        .take()
        .ok_or_else(|| Error::transport("SSH stderr 不可用"))?;
    let (requests, pending) = mpsc::sync_channel(1);
    let (send, replies) = mpsc::sync_channel(1);
    let (diagnostic, diagnostics) = mpsc::sync_channel(1);
    thread::Builder::new()
        .name("remote-ssh-stderr".into())
        .spawn(move || {
            let mut bytes = Vec::new();
            let mut block = [0; 1024];
            while let Ok(n) = error.read(&mut block) {
                if n == 0 {
                    break;
                }
                bytes.extend_from_slice(
                    &block[..n.min(MAX_DIAGNOSTICS.saturating_sub(bytes.len()))],
                );
            }
            let _ = diagnostic.send(String::from_utf8_lossy(&bytes).trim().to_owned());
        })
        .map_err(|e| Error::transport(format!("启动 SSH 日志线程失败：{e}")))?;
    thread::Builder::new()
        .name("remote-ssh-stdio".into())
        .spawn(move || {
            let mut output = BufReader::new(output);
            while let Ok(frame) = pending.recv() {
                let response = exchange(&mut input, &mut output, frame);
                let failed = matches!(response, Err(Error::Transport(_)));
                if send.send(response).is_err() || failed {
                    break;
                }
            }
        })
        .map_err(|e| Error::transport(format!("启动 SSH 输入输出线程失败：{e}")))?;
    Ok(IoChannels {
        requests,
        replies,
        diagnostics,
    })
}

fn exchange(stdin: &mut impl Write, stdout: &mut impl BufRead, frame: Frame) -> Reply {
    stdin
        .write_all(&frame.bytes)
        .and_then(|_| stdin.flush())
        .map_err(Error::transport)?;
    let mut bytes = Vec::new();
    stdout
        .take(MAX_REPLY + 1)
        .read_until(b'\n', &mut bytes)
        .map_err(Error::transport)?;
    if bytes.len() as u64 > MAX_REPLY {
        return Err(Error::transport("远端响应超过大小限制"));
    }
    if bytes.is_empty() {
        return Err(Error::transport("远端连接已关闭，未收到响应"));
    }
    if !bytes.ends_with(b"\n") {
        return Err(Error::transport("远端响应不完整"));
    }
    let value: Value =
        serde_json::from_slice(&bytes).map_err(|e| Error::transport(format!("无效响应: {e}")))?;
    if value["v"] != 1 || value["id"] != frame.id {
        return Err(Error::transport("协议版本或请求 ID 不匹配"));
    }
    match value["ok"].as_bool() {
        Some(true) if value.get("result").is_some() => Ok(value["result"].clone()),
        Some(false) => Err(Error::Remote {
            code: value["error"]["code"]
                .as_str()
                .unwrap_or("error")
                .to_owned(),
            message: value["error"]["message"]
                .as_str()
                .unwrap_or("远端错误")
                .to_owned(),
        }),
        _ => Err(Error::transport("响应缺少有效的操作状态")),
    }
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    #[test]
    fn bridge_uses_path_then_cargo_fallback_with_fixed_state_directory() {
        use std::{fs, os::unix::fs::PermissionsExt, process::Command};
        let root = std::env::temp_dir().join(format!(
            "pa-bridge-command-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let home = root.join("home with spaces");
        let cargo_bin = home.join(".cargo/bin");
        let path_bin = root.join("bin");
        fs::create_dir_all(&cargo_bin).unwrap();
        fs::create_dir_all(&path_bin).unwrap();
        let install = |path: &std::path::Path, marker: &str| {
            fs::write(
                path,
                format!("#!/bin/sh\nprintf '%s\\n' '{}' \"$@\"\n", marker),
            )
            .unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
        };
        install(&cargo_bin.join("protocol-analyzer-agent"), "fallback");
        let run = || {
            let output = Command::new("/bin/sh")
                .args(["-c", BRIDGE])
                .env("HOME", &home)
                .env("PATH", &path_bin)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            String::from_utf8(output.stdout).unwrap()
        };
        let expected_args = format!(
            "bridge\n--state-dir\n{}\n",
            home.join(".local/state/protocol-analyzer").display()
        );
        assert_eq!(run(), format!("fallback\n{expected_args}"));
        install(&path_bin.join("protocol-analyzer-agent"), "path");
        assert_eq!(run(), format!("path\n{expected_args}"));
        fs::remove_dir_all(root).unwrap();
    }

    use super::*;
    use serde_json::json;
    use std::io::Cursor;

    #[test]
    fn wire_bounds_and_envelope_guards_fail_closed() {
        let prefix = serde_json::to_vec(&json!({"id":"1","value":""}))
            .unwrap()
            .len();
        let largest =
            Frame::new(json!({"id":"1","value":"A".repeat(MAX_REQUEST - prefix - 1)})).unwrap();
        assert_eq!(largest.bytes.len(), MAX_REQUEST);
        assert!(matches!(
            Frame::new(json!({"id":"1","value":"A".repeat(MAX_REQUEST - prefix)})),
            Err(Error::InvalidRequest(_))
        ));
        assert!(matches!(
            Frame::new(json!({"id":"x;"})),
            Err(Error::InvalidRequest(_))
        ));
        let request = || Frame::new(json!({"id":"1","v":1,"op":"status"})).unwrap();
        let mut written = Vec::new();
        let oversized = vec![b'X'; MAX_REPLY as usize + 1];
        let malformed = [
            oversized.as_slice(),
            b"{\"id\":\"2\",\"v\":1,\"ok\":true,\"result\":{}}\n",
            b"{\"id\":\"1\",\"v\":2,\"ok\":true,\"result\":{}}\n",
            b"{\"id\":\"1\",\"v\":1,\"ok\":true,\"result\":{}}",
            b"{\"id\":\"1\",\"v\":1,\"ok\":true}\n",
        ];
        for response in malformed {
            assert!(matches!(
                exchange(&mut written, &mut Cursor::new(response), request()),
                Err(Error::Transport(_))
            ));
        }
        let mut stream = BufReader::new(Cursor::new(
            b"{\"id\":\"1\",\"v\":1,\"ok\":false,\"error\":{\"code\":\"not_found\",\"message\":\"missing\"}}\n{\"id\":\"1\",\"v\":1,\"ok\":true,\"result\":{\"bytes_hex\":\"0102ff\"}}\n"
        ));
        assert_eq!(
            exchange(&mut written, &mut stream, request()),
            Err(Error::Remote {
                code: "not_found".into(),
                message: "missing".into()
            })
        );
        assert_eq!(
            exchange(&mut written, &mut stream, request()).unwrap()["bytes_hex"],
            "0102ff"
        );
    }

    #[test]
    fn eof_truncation_and_oversize_are_distinct() {
        let request = || Frame::new(json!({"id":"1","v":1,"op":"hello"})).unwrap();
        let mut written = Vec::new();
        for (bytes, expected) in [
            (Vec::new(), "远端连接已关闭，未收到响应"),
            (b"{\"v\":1".to_vec(), "远端响应不完整"),
            (vec![b'x'; MAX_REPLY as usize + 1], "远端响应超过大小限制"),
        ] {
            assert_eq!(
                exchange(&mut written, &mut Cursor::new(bytes), request()),
                Err(Error::Transport(expected.into()))
            );
        }
    }

    #[test]
    fn agent_missing_path_is_not_confused_with_missing_executable_or_ssh_failure() {
        let eof = "远端连接已关闭，未收到响应";
        let agent = "protocol-analyzer-agent: No such file or directory (os error 2)";
        assert_eq!(
            classify_transport_error(eof, Some(agent)),
            Some(Error::ServiceUnavailable)
        );
        assert_eq!(
            classify_transport_error("远端响应超过大小限制", Some(agent)),
            None
        );
        assert_eq!(
            describe_transport_error("远端响应超过大小限制", Some(agent)),
            format!("远端响应超过大小限制: {agent}")
        );
        let shell = "sh: protocol-analyzer-agent: No such file or directory";
        assert_eq!(classify_transport_error(eof, Some(shell)), None);
        assert!(describe_transport_error(eof, Some(shell)).contains("远端代理程序无法启动"));
        let ssh = "Permission denied (publickey).";
        assert_eq!(classify_transport_error(eof, Some(ssh)), None);
        assert!(describe_transport_error(eof, Some(ssh)).contains("SSH 认证失败"));
        assert_eq!(describe_transport_error(eof, None), eof);
    }

    #[test]
    fn host_interface_response_is_bounded_and_never_claims_permission() {
        let v = parse_host_interfaces(br#"[{"ifname":"eth0","operstate":"UP","link_type":"ether"},{"ifname":"lo","operstate":"UNKNOWN","link_type":"loopback"}]"#).unwrap();
        assert_eq!(v["interfaces"][0]["name"], "eth0");
        assert_eq!(v["interfaces"][0]["hardware_type"], 1);
        assert_eq!(v["interfaces"][1]["hardware_type"], 772);
        assert_eq!(v["capture_permission"], "unknown");
        assert!(parse_host_interfaces(br#"[{"ifname":"eth0;bad","operstate":"UP"}]"#).is_err());
        assert!(parse_host_interfaces(&vec![b' '; HOST_INTERFACES_LIMIT as usize + 1]).is_err());
        assert!(parse_host_interfaces(
            br#"[{"ifname":"eth0","operstate":"UP"},{"ifname":"eth0","operstate":"DOWN"}]"#
        )
        .is_err());
        assert!(!HOST_INTERFACES_COMMAND.contains("start"));
    }

    #[cfg(unix)]
    mod fake {
        use super::*;
        use std::{
            fs,
            os::unix::fs::PermissionsExt,
            path::PathBuf,
            time::{SystemTime, UNIX_EPOCH},
        };

        struct Fixture(PathBuf);

        impl Fixture {
            fn new(preamble: &str) -> Self {
                Self::with_bridge(preamble, BRIDGE)
            }

            fn with_bridge(preamble: &str, bridge: &str) -> Self {
                let path = std::env::temp_dir().join(format!(
                    "pa-ssh-fixture-{}-{}",
                    std::process::id(),
                    SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap()
                        .as_nanos(),
                ));
                fs::create_dir(&path).unwrap();
                let script = path.join("ssh");
                let quoted_bridge = format!("'{}'", bridge.replace('\'', "'\\''"));
                let source = format!(
                    r##"#!/bin/sh
journal="${{0%/*}}/journal"
strict=0 batch=0 alias=0 control=0
for last do
  case "$last" in
  StrictHostKeyChecking=yes) strict=1;;
  BatchMode=yes) batch=1;;
  capture-host) alias=1;;
  ControlPath=none) control=1;;
  esac
done
[ "$strict$batch$alias$control" = 1111 ] && [ "$last" = {} ] || exit 20
{}
printf 'boot %s\n' "$$" >> "$journal"
while IFS= read -r message; do
  case "$message" in
    *'"op":"start"'*) printf 'start\n' >> "$journal"; exit 2;;
    *'"op":"stop"'*) printf 'stop\n' >> "$journal"; exit 3;;
    *'"op":"stall"'*) printf 'stall\n' >> "$journal"; IFS= read -r wait_for_pipe_close; exit 4;;
    *'"op":"missing"'*) printf '%s\n' '{{"v":1,"id":"1","ok":false,"error":{{"code":"not_found","message":"fixture"}}}}';;
    *) printf '{{"v":1,"id":"1","ok":true,"result":{{"pid":%s,"packets":"24","session_id":"same","state":"running"}}}}\n' "$$";;
  esac
done
"##,
                    quoted_bridge, preamble
                );
                fs::write(&script, source).unwrap();
                fs::set_permissions(&script, fs::Permissions::from_mode(0o700)).unwrap();
                Self(path)
            }

            fn client(&self, idle: Duration, timeout: Duration) -> Client {
                Client::with_program(
                    "capture-host".into(),
                    self.0.join("ssh").into_os_string(),
                    idle,
                    timeout,
                )
                .unwrap()
            }

            fn journal(&self) -> String {
                fs::read_to_string(self.0.join("journal")).unwrap_or_default()
            }

            fn boots(&self) -> Vec<i32> {
                self.journal()
                    .lines()
                    .filter_map(|line| line.strip_prefix("boot "))
                    .filter_map(|pid| pid.parse().ok())
                    .collect()
            }

            fn wait_until(&self, predicate: impl Fn() -> bool) {
                let start = Instant::now();
                while !predicate() {
                    assert!(
                        start.elapsed() < Duration::from_secs(15),
                        "journal: {}",
                        self.journal()
                    );
                    thread::sleep(Duration::from_millis(10));
                }
            }
        }

        impl Drop for Fixture {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        fn local_job(client: &Client, op: &str) -> mpsc::Receiver<Reply> {
            let (tx, rx) = mpsc::sync_channel(1);
            client
                .submit(json!({"v":1,"id":"1","op":op}), tx, || {})
                .unwrap();
            rx
        }

        fn rpc(client: &Client, op: &str) -> Reply {
            local_job(client, op)
                .recv_timeout(Duration::from_secs(20))
                .unwrap()
        }

        fn is_exited(pid: i32) -> bool {
            // Only used with the PID recorded by this test's own bridge.
            unsafe {
                libc::kill(pid, 0) == -1
                    && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
            }
        }

        #[test]
        fn bridge_reuses_one_child_after_success_and_after_remote_error() {
            let fixture = Fixture::new("");
            let client = fixture.client(IDLE_TIMEOUT, REQUEST_TIMEOUT);
            let first = rpc(&client, "hello").unwrap();
            assert!(
                matches!(rpc(&client, "missing"), Err(Error::Remote { code, .. }) if code == "not_found")
            );
            let second = rpc(&client, "status").unwrap();
            assert_eq!(first["pid"], second["pid"]);
            assert_eq!(fixture.boots().len(), 1);
            drop(client);
            fixture.wait_until(|| is_exited(fixture.boots()[0]));
        }

        #[test]
        fn closed_agent_bridge_preserves_the_actionable_missing_path_diagnostic() {
            let fixture = Fixture::new(
                "IFS= read -r request; printf '%s\\n' 'protocol-analyzer-agent: No such file or directory (os error 2)' >&2; exit 1",
            );
            let client = fixture.client(IDLE_TIMEOUT, REQUEST_TIMEOUT);
            assert!(matches!(
                rpc(&client, "hello"),
                Err(Error::ServiceUnavailable)
            ));
        }

        #[test]
        fn lost_mutation_reply_cannot_replay_start_or_stop() {
            let fixture = Fixture::new("");
            let client = fixture.client(IDLE_TIMEOUT, REQUEST_TIMEOUT);
            for mutation in ["start", "stop"] {
                assert!(matches!(rpc(&client, mutation), Err(Error::Transport(_))));
                let status = rpc(&client, "status").unwrap();
                assert_eq!(status["session_id"], "same");
                assert_eq!(
                    fixture
                        .journal()
                        .lines()
                        .filter(|line| *line == mutation)
                        .count(),
                    1
                );
            }
            let last = *fixture.boots().last().unwrap();
            drop(client);
            fixture.wait_until(|| is_exited(last));
        }

        #[test]
        fn cancellation_and_deadline_reap_the_owned_bridge_before_reply() {
            for cancel in [true, false] {
                let fixture = Fixture::new("");
                let timeout = if cancel {
                    REQUEST_TIMEOUT
                } else {
                    Duration::from_secs(8)
                };
                let client = fixture.client(IDLE_TIMEOUT, timeout);
                let pid = rpc(&client, "hello").unwrap()["pid"].as_i64().unwrap() as i32;
                let response = local_job(&client, "stall");
                fixture.wait_until(|| fixture.journal().lines().any(|line| line == "stall"));
                let before = Instant::now();
                if cancel {
                    drop(client);
                    assert_eq!(
                        response.recv_timeout(Duration::from_secs(10)).unwrap(),
                        Err(Error::Cancelled)
                    );
                } else {
                    assert!(
                        matches!(response.recv_timeout(Duration::from_secs(12)).unwrap(), Err(Error::Transport(error)) if error.contains("超时"))
                    );
                    drop(client);
                }
                assert!(is_exited(pid), "owned bridge {pid} remained after response");
                assert_eq!(fixture.boots().len(), 1);
                eprintln!(
                    "{} after fixture logged request: {}ms",
                    if cancel { "cancel" } else { "deadline" },
                    before.elapsed().as_millis()
                );
            }
        }

        #[test]
        fn idle_bridge_reaps_and_only_reopens_for_the_next_read() {
            let fixture = Fixture::new("");
            let client = fixture.client(Duration::from_millis(80), REQUEST_TIMEOUT);
            let first = rpc(&client, "hello").unwrap();
            let pid = first["pid"].as_i64().unwrap() as i32;
            fixture.wait_until(|| is_exited(pid));
            assert_eq!(fixture.boots(), vec![pid]);
            let second = rpc(&client, "status").unwrap();
            let pid2 = second["pid"].as_i64().unwrap() as i32;
            assert_ne!(pid, pid2);
            assert_eq!(fixture.boots(), vec![pid, pid2]);
            drop(client);
            fixture.wait_until(|| is_exited(pid2));
        }
    }
}
