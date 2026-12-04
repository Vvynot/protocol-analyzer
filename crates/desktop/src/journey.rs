//! Localhost application observations. These records are not packet capture or kernel trace.
use std::{
    io::{BufRead, BufReader, Write},
    net::{Ipv4Addr, SocketAddrV4, UdpSocket},
    path::Path,
    process::{Child, Command, Stdio},
    sync::{
        atomic::{AtomicU64, Ordering},
        mpsc,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const PREFIX: &str = "PAJ1-";
const TIMEOUT: Duration = Duration::from_secs(4);
static NEXT: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Event {
    pub source: String,
    pub pid: u32,
    pub unix_ns: u128,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Journey {
    pub marker: String,
    pub worker_port: u16,
    pub service_a_port: u16,
    pub service_b_port: u16,
    pub events: Vec<Event>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PacketLink {
    Unique(usize),
    Missing,
    Ambiguous(usize),
    Unavailable(String),
}

/// Incremental matching for an append-only Session. Reset whenever the UI
/// replaces/reorders a session, including replacement with an equal length.
/// The Journey marker/port tuple is detected automatically. A failed raw read
/// is retried on the next update without losing already processed matches.
#[derive(Default)]
pub struct JourneyFinder {
    key: Option<(String, u16, u16, u16)>,
    checked: usize,
    first: [Option<usize>; 2],
    counts: [usize; 2],
}
impl JourneyFinder {
    pub fn reset(&mut self) {
        *self = Self::default();
    }
    pub fn update(
        &mut self,
        journey: &Journey,
        session: &crate::source::Session,
    ) -> [PacketLink; 2] {
        if journey.validate().is_err() {
            self.reset();
            return [PacketLink::Missing, PacketLink::Missing];
        }
        let key = (
            journey.marker.clone(),
            journey.worker_port,
            journey.service_a_port,
            journey.service_b_port,
        );
        if self.key.as_ref() != Some(&key) || self.checked > session.packets.len() {
            self.reset();
            self.key = Some(key);
        }
        while self.checked < session.packets.len() {
            let index = self.checked;
            let packet = &session.packets[index];
            let Some(len) = session.captured_len(index) else {
                let reason = format!("Missing frame metadata for packet {}", index + 1);
                return [
                    PacketLink::Unavailable(reason.clone()),
                    PacketLink::Unavailable(reason),
                ];
            };
            if len == packet.original_len as usize && len >= 28 + journey.marker.len() {
                let data = match session.raw(index) {
                    Ok(data) => data,
                    Err(e) => {
                        let reason = format!("Cannot read packet {}: {e}", index + 1);
                        return [
                            PacketLink::Unavailable(reason.clone()),
                            PacketLink::Unavailable(reason),
                        ];
                    }
                };
                if data.len() != len {
                    let reason = format!("Inconsistent length for packet {}", index + 1);
                    return [
                        PacketLink::Unavailable(reason.clone()),
                        PacketLink::Unavailable(reason),
                    ];
                }
                if let Some((src, dst, payload)) = udp_payload(&data, &packet.destination) {
                    if payload == journey.marker.as_bytes() {
                        for (hop, (expected_src, expected_dst)) in [
                            (journey.worker_port, journey.service_a_port),
                            (journey.service_a_port, journey.service_b_port),
                        ]
                        .iter()
                        .enumerate()
                        {
                            if src == *expected_src && dst == *expected_dst {
                                self.counts[hop] += 1;
                                self.first[hop].get_or_insert(index);
                            }
                        }
                    }
                }
            }
            self.checked += 1;
        }
        std::array::from_fn(|hop| match self.counts[hop] {
            0 => PacketLink::Missing,
            1 => PacketLink::Unique(self.first[hop].expect("one match has an index")),
            n => PacketLink::Ambiguous(n),
        })
    }
}

fn now() -> Result<u128, String> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .map_err(|e| format!("System clock before Unix epoch: {e}"))
}
fn loopback(port: u16) -> SocketAddrV4 {
    SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)
}
fn event(source: &str) -> Result<Event, String> {
    Ok(Event {
        source: source.into(),
        pid: std::process::id(),
        unix_ns: now()?,
    })
}

/// Call before opening the GUI. Returns None for normal invocation.
/// The private child protocol accepts only loopback port numbers and a fixed-format marker.
pub fn child_entry() -> Option<Result<(), String>> {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) != Some("--journey-child") {
        return None;
    }
    Some((|| {
        if args.len() != 5 || !matches!(args[2].as_str(), "a" | "b") || !valid_marker(&args[4]) {
            return Err("Invalid journey child arguments".into());
        }
        let next: u16 = args[3].parse().map_err(|_| "Invalid child port")?;
        if (args[2] == "a") != (next != 0) {
            return Err("Invalid child route".into());
        }
        let socket = UdpSocket::bind(loopback(0)).map_err(|e| e.to_string())?;
        socket
            .set_read_timeout(Some(TIMEOUT))
            .map_err(|e| e.to_string())?;
        println!(
            "READY {}",
            socket.local_addr().map_err(|e| e.to_string())?.port()
        );
        std::io::stdout().flush().map_err(|e| e.to_string())?;
        let mut buffer = [0; 2048];
        let (n, peer) = socket
            .recv_from(&mut buffer)
            .map_err(|e| format!("Child receive: {e}"))?;
        if !peer.ip().is_loopback() || &buffer[..n] != args[4].as_bytes() {
            return Err("Unexpected datagram".into());
        }
        let recv = event(if args[2] == "a" {
            "service_a_receive"
        } else {
            "service_b_receive"
        })?;
        println!("EVENT {} {} {}", recv.source, recv.pid, recv.unix_ns);
        if next != 0 {
            socket
                .send_to(&buffer[..n], loopback(next))
                .map_err(|e| format!("Child forward: {e}"))?;
            let sent = event("service_a_send")?;
            println!("EVENT {} {} {}", sent.source, sent.pid, sent.unix_ns);
        }
        Ok(())
    })())
}
fn valid_marker(s: &str) -> bool {
    s.len() == PREFIX.len() + 64
        && s.starts_with(PREFIX)
        && s[PREFIX.len()..]
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}
struct Guard(Child);
impl Drop for Guard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn spawn(
    role: &str,
    next: u16,
    marker: &str,
    tx: mpsc::Sender<String>,
) -> Result<(Guard, u16), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let mut command = Command::new(exe);
    command
        .args(["--journey-child", role, &next.to_string(), marker])
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = crate::platform::spawn_child(&mut command)
        .map_err(|e| format!("Cannot start service {role}: {e}"))?;
    let output = child.stdout.take().ok_or("Cannot read child output")?;
    let (ready_tx, ready_rx) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(output).lines() {
            match line {
                Ok(line) if line.starts_with("READY ") => {
                    let _ = ready_tx.send(line);
                }
                Ok(line) => {
                    let _ = tx.send(line);
                }
                Err(_) => break,
            }
        }
    });
    let guard = Guard(child);
    let ready = ready_rx
        .recv_timeout(TIMEOUT)
        .map_err(|e| format!("Service {role} did not become ready: {e}"))?;
    let port = ready
        .strip_prefix("READY ")
        .ok_or("Invalid ready message")?
        .parse::<u16>()
        .map_err(|_| "Invalid ready port")?;
    if port == 0 {
        return Err("Invalid ready port".into());
    }
    Ok((guard, port))
}
/// Blocking bounded operation; call on a background thread. Starts two owned copies of this binary.
pub fn run() -> Result<Journey, String> {
    let marker = format!(
        "{PREFIX}{:032x}{:08x}{:024x}",
        now()?,
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    );
    if !valid_marker(&marker) {
        return Err("Cannot construct marker".into());
    }
    let mut events = vec![event("main_start")?];
    let (tx, rx) = mpsc::channel();
    let (_b, b_port) = spawn("b", 0, &marker, tx.clone())?;
    let (_a, a_port) = spawn("a", b_port, &marker, tx)?;
    let worker_marker = marker.clone();
    let (worker_port, worker_events) =
        std::thread::spawn(move || -> Result<(u16, Vec<Event>), String> {
            let start = event("worker_start")?;
            let sock = UdpSocket::bind(loopback(0)).map_err(|e| e.to_string())?;
            let port = sock.local_addr().map_err(|e| e.to_string())?.port();
            sock.send_to(worker_marker.as_bytes(), loopback(a_port))
                .map_err(|e| e.to_string())?;
            Ok((port, vec![start, event("worker_send")?]))
        })
        .join()
        .map_err(|_| "Worker panicked")??;
    events.extend(worker_events);
    for _ in 0..3 {
        let line = rx
            .recv_timeout(TIMEOUT)
            .map_err(|e| format!("Incomplete application observations: {e}"))?;
        let parts: Vec<_> = line.split_whitespace().collect();
        if parts.len() != 4 || parts[0] != "EVENT" {
            return Err("Invalid child event".into());
        }
        events.push(Event {
            source: parts[1].into(),
            pid: parts[2].parse().map_err(|_| "Invalid PID")?,
            unix_ns: parts[3].parse().map_err(|_| "Invalid clock")?,
        });
    }
    let journey = Journey {
        marker,
        worker_port,
        service_a_port: a_port,
        service_b_port: b_port,
        events,
    };
    journey.validate()?;
    Ok(journey)
}
impl Journey {
    pub fn validate(&self) -> Result<(), String> {
        if !valid_marker(&self.marker)
            || self.worker_port == 0
            || self.service_a_port == 0
            || self.service_b_port == 0
            || self.worker_port == self.service_a_port
            || self.service_a_port == self.service_b_port
            || self.worker_port == self.service_b_port
        {
            return Err("Invalid marker or ports".into());
        }
        let names = [
            "main_start",
            "worker_start",
            "worker_send",
            "service_a_receive",
            "service_a_send",
            "service_b_receive",
        ];
        if self.events.len() != names.len()
            || names.iter().any(|n| {
                self.events
                    .iter()
                    .filter(|e| e.source == *n && e.pid != 0 && e.unix_ns != 0)
                    .count()
                    != 1
            })
        {
            return Err("Missing, duplicated, or unknown event source".into());
        }
        let pid = |s: &str| self.events.iter().find(|e| e.source == s).unwrap().pid;
        if pid("main_start") != pid("worker_start")
            || pid("main_start") != pid("worker_send")
            || pid("service_a_receive") != pid("service_a_send")
            || pid("service_a_receive") == pid("service_b_receive")
            || pid("main_start") == pid("service_a_receive")
            || pid("main_start") == pid("service_b_receive")
        {
            return Err("Inconsistent process identities".into());
        }
        Ok(())
    }
    /// Versioned, clock-labelled sidecar. Does not claim clocks are monotonic or synchronized.
    pub fn save_new(&self, path: &Path) -> Result<(), String> {
        self.validate()?;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(|e| e.to_string())?;
        let result = (|| -> std::io::Result<()> {
            writeln!(
                file,
                "PAJOURNEY\t1\tapplication_observation\tunix_system_time_ns"
            )?;
            writeln!(
                file,
                "trace\t{}\t{}\t{}\t{}",
                self.marker, self.worker_port, self.service_a_port, self.service_b_port
            )?;
            for e in &self.events {
                writeln!(file, "event\t{}\t{}\t{}", e.source, e.pid, e.unix_ns)?;
            }
            file.sync_all()
        })();
        if let Err(e) = result {
            drop(file);
            let _ = std::fs::remove_file(path);
            return Err(e.to_string());
        }
        Ok(())
    }
    pub fn open(path: &Path) -> Result<Self, String> {
        let bytes = read_bounded(path, 65536)?;
        Self::from_sidecar_bytes(&bytes)
    }
    fn from_sidecar_bytes(bytes: &[u8]) -> Result<Self, String> {
        let s = std::str::from_utf8(bytes).map_err(|e| e.to_string())?;
        let mut lines = s.lines();
        if lines.next() != Some("PAJOURNEY\t1\tapplication_observation\tunix_system_time_ns") {
            return Err("Unsupported sidecar version or clock".into());
        }
        let t: Vec<_> = lines.next().ok_or("Missing trace")?.split('\t').collect();
        if t.len() != 5 || t[0] != "trace" {
            return Err("Invalid trace".into());
        }
        let mut j = Journey {
            marker: t[1].into(),
            worker_port: t[2].parse().map_err(|_| "Invalid port")?,
            service_a_port: t[3].parse().map_err(|_| "Invalid port")?,
            service_b_port: t[4].parse().map_err(|_| "Invalid port")?,
            events: vec![],
        };
        for line in lines {
            let v: Vec<_> = line.split('\t').collect();
            if v.len() != 4 || v[0] != "event" {
                return Err("Invalid event".into());
            }
            j.events.push(Event {
                source: v[1].into(),
                pid: v[2].parse().map_err(|_| "Invalid PID")?,
                unix_ns: v[3].parse().map_err(|_| "Invalid timestamp")?,
            });
        }
        j.validate()?;
        Ok(j)
    }
    /// `hop` is 0 (worker to A) or 1 (A to B). Indices refer to the supplied current session.
    pub fn packet_link(&self, session: &crate::source::Session, hop: usize) -> PacketLink {
        if self.validate().is_err() || hop > 1 {
            return PacketLink::Missing;
        }
        let (src, dst) = if hop == 0 {
            (self.worker_port, self.service_a_port)
        } else {
            (self.service_a_port, self.service_b_port)
        };
        let mut matches = Vec::new();
        for (index, packet) in session.packets.iter().enumerate() {
            let Some(captured_len) = session.captured_len(index) else {
                return PacketLink::Unavailable(format!(
                    "Missing frame metadata for packet {}",
                    index + 1
                ));
            };
            if captured_len != packet.original_len as usize || captured_len < 28 + self.marker.len()
            {
                continue;
            }
            let data = match session.raw(index) {
                Ok(data) => data,
                Err(e) => {
                    return PacketLink::Unavailable(format!(
                        "Cannot read packet {}: {e}",
                        index + 1
                    ))
                }
            };
            if data.len() != captured_len {
                return PacketLink::Unavailable(format!(
                    "Inconsistent length for packet {}",
                    index + 1
                ));
            }
            if udp_payload(&data, &packet.destination).is_some_and(|(s, d, payload)| {
                s == src && d == dst && payload == self.marker.as_bytes()
            }) {
                matches.push(index);
            }
        }
        match matches.len() {
            0 => PacketLink::Missing,
            1 => PacketLink::Unique(matches[0]),
            n => PacketLink::Ambiguous(n),
        }
    }
}
fn udp_payload<'a>(frame: &'a [u8], link: &str) -> Option<(u16, u16, &'a [u8])> {
    let linktype = link.strip_prefix("link ")?.parse::<u32>().ok()?;
    let ip = match linktype {
        0 | 108 => {
            if frame.len() < 4 {
                return None;
            }
            let af = &frame[..4];
            if af != [2, 0, 0, 0] && af != [0, 0, 0, 2] {
                return None;
            }
            &frame[4..]
        }
        1 => {
            if frame.len() < 14 || frame[12..14] != [8, 0] {
                return None;
            }
            &frame[14..]
        }
        101 => frame,
        _ => return None,
    };
    if ip.len() < 20
        || ip[0] >> 4 != 4
        || ip[9] != 17
        || ip[6] & 0x3f != 0
        || ip[7] != 0
        || ip[12..16] != [127, 0, 0, 1]
        || ip[16..20] != [127, 0, 0, 1]
    {
        return None;
    }
    let ihl = ((ip[0] & 15) as usize) * 4;
    let total = u16::from_be_bytes([ip[2], ip[3]]) as usize;
    if ihl < 20 || total > ip.len() || total < ihl + 8 {
        return None;
    }
    let udp = &ip[ihl..total];
    let n = u16::from_be_bytes([udp[4], udp[5]]) as usize;
    if n < 8 || n != udp.len() {
        return None;
    }
    Some((
        u16::from_be_bytes([udp[0], udp[1]]),
        u16::from_be_bytes([udp[2], udp[3]]),
        &udp[8..],
    ))
}

#[path = "journey_json.rs"]
mod json;
const REPORT_LIMIT: usize = 2_000_000;
const CAPTURE_LIMIT: usize = 256 * 1024 * 1024;
const BUNDLE_MAGIC: &[u8] = b"PAJOURNEY-BUNDLE\0\x01";
fn read_bounded(path: &Path, limit: usize) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let file = std::fs::File::open(path).map_err(|e| e.to_string())?;
    let mut bytes = Vec::new();
    file.take((limit as u64) + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() > limit {
        return Err(format!("File exceeds {limit} byte limit"));
    }
    Ok(bytes)
}

#[derive(Debug, Clone)]
pub struct RetisEvent {
    pub source_line: u64,
    pub probe: String,
    pub decode: String,
    pub kernel_timestamp_ns: Option<u64>,
    pub reason: Option<String>,
    pub reason_subsystem: Option<String>,
}
#[derive(Debug, Clone)]
pub struct RetisCase {
    pub send_cases: Vec<u64>,
    pub baseline: String,
    pub link: String,
    pub diagnosis: String,
    pub events: Vec<RetisEvent>,
}
#[derive(Debug, Clone)]
pub struct RetisReport {
    /// The producer-declared mode, not independently verified by this viewer.
    pub mode: String,
    pub nonce: String,
    pub capture_reported_lost: Option<u64>,
    pub kernel_reported_lost: Option<u64>,
    pub cases: Vec<RetisCase>,
}
/// Reads the existing `journey.py score` JSON schema. This is a reported result,
/// not verified raw Retis data. Its case links belong to that report only and
/// never join this module's application journey, capture, or different clocks.
pub fn load_retis_report(path: &Path) -> Result<RetisReport, String> {
    let bytes = read_bounded(path, REPORT_LIMIT)?;
    let s = std::str::from_utf8(&bytes).map_err(|e| e.to_string())?;
    let root = json::parse(s)?;
    let mode = root.get("mode")?.string()?.to_owned();
    if !matches!(mode.as_str(), "synthetic_fixture" | "live_loopback") {
        return Err("Unsupported report mode".into());
    }
    let nonce = root.get("nonce")?.string()?.to_owned();
    if nonce.len() != 32
        || !nonce
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err("Invalid report nonce".into());
    }
    let capture_reported_lost = root.get("capture_reported_lost")?.opt_uint()?;
    let kernel_reported_lost = root.get("kernel_reported_lost")?.opt_uint()?;
    // Require the two quality/count collections to be present; leave their
    // values in the original report rather than inventing unknown statistics.
    root.get("capture_input")?;
    root.get("kernel_input")?;
    root.get("link_counts")?;
    let mut cases = Vec::new();
    let mut ids = std::collections::BTreeSet::new();
    for case in root.get("cases")?.array()? {
        let mut send_cases = Vec::new();
        for send in case.get("sends")?.array()? {
            if send.get("record")?.string()? != "send" {
                return Err("Invalid send record".into());
            }
            let id = send.get("case")?.uint()?;
            if id == 0 || !ids.insert(id) {
                return Err("Duplicate or invalid case ID".into());
            }
            send_cases.push(id);
        }
        if send_cases.is_empty() {
            return Err("Case has no sends".into());
        }
        let link = case.get("link")?.string()?.to_owned();
        if !matches!(
            link.as_str(),
            "ambiguous_occurrence"
                | "capture_not_observed"
                | "kernel_not_collected"
                | "kernel_not_observed"
                | "marker_joined"
        ) {
            return Err("Unknown report link".into());
        }
        let mut events = Vec::new();
        for e in case.get("kernel_candidates")?.array()? {
            let probe = e.get("probe")?.string()?.to_owned();
            if !matches!(
                probe.as_str(),
                "net:net_dev_start_xmit" | "net:netif_receive_skb" | "skb:kfree_skb"
            ) {
                return Err("Unsupported Retis probe".into());
            }
            let line = e.get("line")?.uint()?;
            if line < 2 {
                return Err("Invalid Retis line number".into());
            }
            events.push(RetisEvent {
                source_line: line,
                probe,
                decode: e.get("decode")?.string()?.to_owned(),
                kernel_timestamp_ns: e.get("kernel_timestamp_ns")?.opt_uint()?,
                reason: e.get("reason")?.opt_string()?,
                reason_subsystem: e.get("reason_subsystem")?.opt_string()?,
            });
        }
        cases.push(RetisCase {
            send_cases,
            baseline: case.get("baseline")?.string()?.to_owned(),
            link,
            diagnosis: case.get("diagnosis")?.string()?.to_owned(),
            events,
        });
    }
    if cases.is_empty() {
        return Err("No scored cases".into());
    }
    Ok(RetisReport {
        mode,
        nonce,
        capture_reported_lost,
        kernel_reported_lost,
        cases,
    })
}
/// Backward-compatible raw inspection. Validate supported schema before display.
pub fn read_retis_report(path: &Path) -> Result<String, String> {
    let _ = load_retis_report(path)?;
    String::from_utf8(read_bounded(path, REPORT_LIMIT)?).map_err(|e| e.to_string())
}

/// Atomically publish a single versioned bundle containing exact PCAPNG bytes
/// and the journey sidecar. Uses sibling staging and hard-link no-replace;
/// unsupported filesystems return an error without overwriting the destination.
/// Classic PCAP is rejected rather than silently changing its format.
pub fn save_bundle_new(
    session: &crate::source::Session,
    journey: &Journey,
    destination: &Path,
) -> Result<(), String> {
    journey.validate()?;
    let parent = destination
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let dir = parent.join(format!(
        ".pa-journey-bundle-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    create_stage(&dir)?;
    let capture = dir.join("capture.pcapng");
    let sidecar = dir.join("journey.paj");
    let bundle = dir.join("bundle");
    let result = (|| -> Result<(), String> {
        session.save_new(&capture)?;
        journey.save_new(&sidecar)?;
        let capture_bytes = read_bounded(&capture, CAPTURE_LIMIT)?;
        if !capture_bytes.starts_with(&[0x0a, 0x0d, 0x0d, 0x0a]) {
            return Err(
                "Bundle requires a live or PCAPNG session; classic PCAP is not converted".into(),
            );
        }
        let sidecar_bytes = read_bounded(&sidecar, 65536)?;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&bundle)
            .map_err(|e| e.to_string())?;
        file.write_all(BUNDLE_MAGIC)
            .and_then(|_| file.write_all(&(capture_bytes.len() as u64).to_le_bytes()))
            .and_then(|_| file.write_all(&(sidecar_bytes.len() as u64).to_le_bytes()))
            .and_then(|_| file.write_all(&capture_bytes))
            .and_then(|_| file.write_all(&sidecar_bytes))
            .and_then(|_| file.sync_all())
            .map_err(|e| e.to_string())?;
        std::fs::hard_link(&bundle, destination)
            .map_err(|e| format!("Cannot publish new bundle: {e}"))?;
        Ok(())
    })();
    let _ = std::fs::remove_file(capture);
    let _ = std::fs::remove_file(sidecar);
    let _ = std::fs::remove_file(bundle);
    let _ = std::fs::remove_dir(dir);
    result
}
fn create_stage(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut b = std::fs::DirBuilder::new();
        b.mode(0o700);
        b.create(path).map_err(|e| e.to_string())
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir(path).map_err(|e| e.to_string())
    }
}
/// Reopens both components after bounds, format, sidecar and capture validation.
pub fn open_bundle(path: &Path) -> Result<(crate::source::Session, Journey), String> {
    let bytes = read_bounded(path, CAPTURE_LIMIT + 65536 + BUNDLE_MAGIC.len() + 16)?;
    if !bytes.starts_with(BUNDLE_MAGIC) || bytes.len() < BUNDLE_MAGIC.len() + 16 {
        return Err("Unsupported or incomplete bundle".into());
    }
    let at = BUNDLE_MAGIC.len();
    let capture_len = u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
    let sidecar_len = u64::from_le_bytes(bytes[at + 8..at + 16].try_into().unwrap());
    if capture_len > CAPTURE_LIMIT as u64 || sidecar_len > 65536 {
        return Err("Bundle component too large".into());
    }
    let begin = at + 16;
    let end = begin
        .checked_add(capture_len as usize)
        .ok_or("Invalid bundle length")?;
    if end.checked_add(sidecar_len as usize) != Some(bytes.len()) {
        return Err("Invalid bundle length".into());
    }
    if !bytes[begin..end].starts_with(&[0x0a, 0x0d, 0x0d, 0x0a]) {
        return Err("Bundle capture is not PCAPNG".into());
    }
    let journey = Journey::from_sidecar_bytes(&bytes[end..])?;
    let capture = protocol_analyzer_core::Capture::from_bytes(bytes[begin..end].to_vec())?;
    Ok((crate::source::from_capture(capture), journey))
}

#[cfg(test)]
mod incremental_tests {
    use super::*;
    use protocol_analyzer_core::{Observation, SourceMetadata};
    fn journey() -> Journey {
        Journey {
            marker: format!("PAJ1-{}", "0".repeat(64)),
            worker_port: 1001,
            service_a_port: 1002,
            service_b_port: 1003,
            events: [
                "main_start",
                "worker_start",
                "worker_send",
                "service_a_receive",
                "service_a_send",
                "service_b_receive",
            ]
            .into_iter()
            .enumerate()
            .map(|(i, source)| Event {
                source: source.into(),
                pid: if i < 3 {
                    1
                } else if i < 5 {
                    2
                } else {
                    3
                },
                unix_ns: 1,
            })
            .collect(),
        }
    }
    fn frame(j: &Journey, truncated: bool) -> Observation {
        let total = (28 + j.marker.len()) as u16;
        let mut data = vec![0u8; 28];
        data[0] = 0x45;
        data[2..4].copy_from_slice(&total.to_be_bytes());
        data[9] = 17;
        data[12..16].copy_from_slice(&[127, 0, 0, 1]);
        data[16..20].copy_from_slice(&[127, 0, 0, 1]);
        data[20..22].copy_from_slice(&j.worker_port.to_be_bytes());
        data[22..24].copy_from_slice(&j.service_a_port.to_be_bytes());
        data[24..26].copy_from_slice(&(total - 20).to_be_bytes());
        data.extend_from_slice(j.marker.as_bytes());
        Observation {
            timestamp_ticks: Some(1),
            ticks_per_second: Some(1),
            timestamp_offset_seconds: Some(0),
            interface_id: 0,
            section: 0,
            linktype: 101,
            original_len: data.len() as u32 + u32::from(truncated),
            data,
        }
    }
    fn session() -> crate::source::Session {
        crate::source::Session::new_live(SourceMetadata {
            backend: "synthetic test".into(),
            interface: None,
            clock: None,
        })
        .unwrap()
    }
    #[test]
    fn incremental_append_truncation_duplicate_and_explicit_session_reset() {
        let j = journey();
        let mut s = session();
        let mut finder = JourneyFinder::default();
        s.append_live(vec![frame(&j, true)]).unwrap();
        assert_eq!(finder.update(&j, &s)[0], PacketLink::Missing);
        s.append_live(vec![frame(&j, false)]).unwrap();
        assert_eq!(finder.update(&j, &s)[0], PacketLink::Unique(1));
        s.append_live(vec![frame(&j, false)]).unwrap();
        assert_eq!(finder.update(&j, &s)[0], PacketLink::Ambiguous(2));
        let mut replacement = session();
        replacement
            .append_live(vec![frame(&j, true), frame(&j, true), frame(&j, false)])
            .unwrap();
        finder.reset();
        assert_eq!(finder.update(&j, &replacement)[0], PacketLink::Unique(2));
    }
}
