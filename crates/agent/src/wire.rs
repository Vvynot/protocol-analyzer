use crate::service::{self, Agent, Limits};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    env,
    error::Error,
    fs::{self, DirBuilder, OpenOptions},
    io::{self, BufRead, BufReader, Write},
    os::{
        fd::AsRawFd,
        unix::{
            fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt},
            net::{UnixListener, UnixStream},
        },
    },
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc,
    },
    thread,
    time::Duration,
};

pub const VERSION: u64 = 1;
pub const MAX_REQUEST: usize = 8192;
pub const MAX_RESPONSE: usize = 1024 * 1024;
const MAX_BRIDGES: usize = 4;
const CONNECTION_IDLE: Duration = Duration::from_secs(60);
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const SOCKET_NAME: &str = "agent.sock";
const USAGE: &str = "usage: protocol-analyzer-agent serve --state-dir <absolute directory> [--quota-bytes <n>] [--segment-bytes <n>] [--capture-interface <name>] | bridge --state-dir <absolute directory>";
static TERMINATE: AtomicBool = AtomicBool::new(false);

pub fn run() -> Result<(), Box<dyn Error>> {
    let mut args = env::args_os().skip(1);
    let mode = args.next().ok_or(USAGE)?;
    if mode == "--help" || mode == "-h" {
        println!("{USAGE}");
        return Ok(());
    }
    if args.next().as_deref() != Some(std::ffi::OsStr::new("--state-dir")) {
        return Err(USAGE.into());
    }
    let state_dir = PathBuf::from(args.next().ok_or(USAGE)?);
    if !state_dir.is_absolute() {
        return Err("state directory must be absolute".into());
    }
    if mode == "bridge" && args.next().is_none() {
        return Ok(bridge(&state_dir)?);
    }
    if mode != "serve" {
        return Err(USAGE.into());
    }
    let mut limits = Limits::default();
    let mut capture_interfaces = Vec::new();
    while let Some(flag) = args.next() {
        let value = args.next().ok_or(USAGE)?;
        let value = value.to_str().ok_or(USAGE)?;
        match flag.to_str() {
            Some("--quota-bytes") => limits.quota = value.parse()?,
            Some("--segment-bytes") => limits.segment = value.parse()?,
            Some("--capture-interface")
                if capture_interfaces.len() < 16 && service::valid_interface(value) =>
            {
                capture_interfaces.push(value.to_owned());
            }
            _ => return Err(USAGE.into()),
        }
    }
    limits.validate()?;
    serve(&state_dir, limits, capture_interfaces)
}

fn ensure_private_dir(path: &Path, create: bool) -> io::Result<()> {
    if create {
        match DirBuilder::new().mode(0o700).create(path) {
            Ok(()) => (),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => (),
            Err(error) => return Err(error),
        }
    }
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_dir()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o777 != 0o700
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "state directory must be an owned directory with mode 0700",
        ));
    }
    Ok(())
}

extern "C" fn stop_signal(_: libc::c_int) {
    TERMINATE.store(true, Ordering::Relaxed);
}

fn serve(
    state_dir: &Path,
    limits: Limits,
    capture_interfaces: Vec<String>,
) -> Result<(), Box<dyn Error>> {
    // No process threads exist yet. All subsequently created files start private.
    unsafe { libc::umask(0o077) };
    ensure_private_dir(state_dir, true)?;
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(state_dir.join("agent.lock"))?;
    if !lock.metadata()?.is_file() {
        return Err("agent lock path must be a regular file".into());
    }
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(format!(
            "state directory already in use: {}",
            io::Error::last_os_error()
        )
        .into());
    }
    let path = state_dir.join(SOCKET_NAME);
    match fs::symlink_metadata(&path) {
        Ok(metadata)
            if metadata.file_type().is_socket() && metadata.uid() == unsafe { libc::geteuid() } =>
        {
            fs::remove_file(&path)?
        }
        Ok(_) => return Err("unexpected existing agent socket path".into()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
        Err(error) => return Err(error.into()),
    }
    let listener = UnixListener::bind(&path)?;
    let _socket = SocketPath(path.clone());
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    if unsafe { libc::listen(listener.as_raw_fd(), MAX_BRIDGES as i32) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    listener.set_nonblocking(true)?;
    let agent = Arc::new(Agent::open(state_dir, limits, capture_interfaces)?);
    unsafe {
        libc::signal(
            libc::SIGTERM,
            stop_signal as *const () as libc::sighandler_t,
        );
        libc::signal(libc::SIGINT, stop_signal as *const () as libc::sighandler_t);
    }
    let clients = Arc::new(AtomicUsize::new(0));
    let result = listen(listener, &agent, &clients);
    agent.shutdown()?;
    result.map_err(Into::into)
}

struct SocketPath(PathBuf);
impl Drop for SocketPath {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn listen(
    listener: UnixListener,
    agent: &Arc<Agent>,
    clients: &Arc<AtomicUsize>,
) -> io::Result<()> {
    let mut watch = libc::pollfd {
        fd: listener.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    while !TERMINATE.load(Ordering::Relaxed) {
        if unsafe { libc::poll(&mut watch, 1, 100) } < 0 {
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
        match listener.accept() {
            Ok((stream, _)) if clients.load(Ordering::Relaxed) < MAX_BRIDGES => {
                clients.fetch_add(1, Ordering::Relaxed);
                let permit = ClientPermit(Arc::clone(clients));
                let agent = Arc::clone(agent);
                thread::Builder::new()
                    .name("agent-client".into())
                    .spawn(move || {
                        let _permit = permit;
                        let _ = serve_client(stream, &agent);
                    })?;
            }
            Ok(_) => (),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) =>
            {
                ()
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

struct ClientPermit(Arc<AtomicUsize>);
impl Drop for ClientPermit {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

pub fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

#[derive(Deserialize)]
struct Envelope {
    v: u64,
    id: String,
    op: String,
    #[serde(flatten)]
    args: serde_json::Map<String, Value>,
}

fn failure(id: &str, code: &str, message: &str) -> Value {
    json!({"v": VERSION, "id": id, "ok": false, "error": {"code": code, "message": message}})
}

fn answer(line: &[u8], agent: &Agent) -> Vec<u8> {
    let response = match serde_json::from_slice::<Envelope>(line) {
        Ok(envelope) if !valid_id(&envelope.id) => {
            failure("", "invalid_request", "invalid request ID")
        }
        Ok(envelope) if envelope.v != VERSION => failure(
            &envelope.id,
            "unsupported_version",
            "supported protocol version is 1",
        ),
        Ok(envelope) => match agent.dispatch(&envelope.op, envelope.args) {
            Ok(result) => json!({"v": VERSION, "id": envelope.id, "ok": true, "result": result}),
            Err(error) => failure(&envelope.id, error.code, &error.message),
        },
        Err(_) => failure("", "invalid_request", "invalid request envelope"),
    };
    let mut bytes = serde_json::to_vec(&response).expect("JSON response");
    if bytes.len() >= MAX_RESPONSE {
        bytes = serde_json::to_vec(&failure(
            response["id"].as_str().unwrap_or_default(),
            "response_limit",
            "response exceeds limit",
        ))
        .expect("JSON error response");
    }
    bytes.push(b'\n');
    bytes
}

fn serve_client(mut stream: UnixStream, agent: &Agent) -> io::Result<()> {
    // The private directory and 0600 socket already ensure same filesystem UID.
    // A bridge may be in a different network/user namespace.
    // On BSD, an accepted stream can inherit the listener's nonblocking flag.
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(CONNECTION_IDLE))?;
    stream.set_write_timeout(Some(WRITE_TIMEOUT))?;
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut bytes = Vec::new();
    while !TERMINATE.load(Ordering::Relaxed) {
        if !frame(&mut reader, &mut bytes, MAX_REQUEST)? {
            break;
        }
        stream.write_all(&answer(&bytes, agent))?;
    }
    Ok(())
}

fn bridge(state_dir: &Path) -> io::Result<()> {
    ensure_private_dir(state_dir, false)?;
    let path = state_dir.join(SOCKET_NAME);
    let metadata = fs::symlink_metadata(&path)?;
    if !metadata.file_type().is_socket()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o777 != 0o600
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "invalid agent socket ownership or mode",
        ));
    }
    let mut stream = UnixStream::connect(path)?;
    stream.set_read_timeout(Some(WRITE_TIMEOUT))?;
    stream.set_write_timeout(Some(WRITE_TIMEOUT))?;
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut stdin = io::stdin().lock();
    let mut stdout = io::stdout().lock();
    let mut bytes = Vec::new();
    while frame(&mut stdin, &mut bytes, MAX_REQUEST)? {
        stream.write_all(&bytes)?;
        if !frame(&mut reader, &mut bytes, MAX_RESPONSE)? {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "agent closed the bridge",
            ));
        }
        stdout.write_all(&bytes)?;
        stdout.flush()?;
    }
    Ok(())
}

fn frame(reader: &mut impl BufRead, bytes: &mut Vec<u8>, limit: usize) -> io::Result<bool> {
    bytes.clear();
    loop {
        let block = reader.fill_buf()?;
        if block.is_empty() {
            return if bytes.is_empty() {
                Ok(false)
            } else {
                Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "missing frame terminator",
                ))
            };
        }
        let end = block.iter().position(|byte| *byte == b'\n');
        let count = end.map_or(block.len(), |at| at + 1);
        if bytes.len() + count > limit {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "frame exceeds byte limit",
            ));
        }
        bytes.extend_from_slice(&block[..count]);
        reader.consume(count);
        if end.is_some() {
            return Ok(true);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::frame;
    use std::io::{BufReader, Cursor, ErrorKind};

    #[test]
    fn frames_have_explicit_bounds_and_require_terminators() {
        let mut reader = BufReader::with_capacity(2, Cursor::new(b"abc\nx\nincomplete"));
        let mut bytes = Vec::new();
        assert!(frame(&mut reader, &mut bytes, 4).unwrap());
        assert_eq!(bytes, b"abc\n");
        assert!(frame(&mut reader, &mut bytes, 4).unwrap());
        assert_eq!(bytes, b"x\n");
        assert_eq!(
            frame(&mut reader, &mut bytes, 12).unwrap_err().kind(),
            ErrorKind::UnexpectedEof
        );
        let mut reader = BufReader::with_capacity(2, Cursor::new(b"abcd\n"));
        assert_eq!(
            frame(&mut reader, &mut bytes, 4).unwrap_err().kind(),
            ErrorKind::InvalidData
        );
        assert!(bytes.len() <= 4);
    }
}
