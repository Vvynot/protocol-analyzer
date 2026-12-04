//! Bounded, ordered reader for the shared analyzer. Only committed raw records
//! cross this boundary; no process attribution or loss count is inferred.
use super::{
    transport::{Client, Error, Profile},
    unsigned,
};
use crate::source::PreparedLiveBatch;
use eframe::egui;
use protocol_analyzer_core::{Observation, SourceMetadata};
use serde_json::{json, Value};
use std::{
    collections::VecDeque,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc, Arc,
    },
    thread,
    time::Duration,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceId {
    pub host: String,
    pub profile: &'static str,
    pub session: String,
    pub interface: String,
}
impl SourceId {
    pub fn metadata(&self) -> SourceMetadata {
        SourceMetadata {
            backend: format!("远端 {} / {} / {}", self.host, self.profile, self.session),
            interface: Some(self.interface.clone()),
            clock: Some("远端采集时钟（纳秒）".into()),
        }
    }
}

pub struct Batch {
    pub source: SourceId,
    /// One-based inclusive IDs; committed analyzer indices must be start - 1..end.
    pub start: u64,
    pub end: u64,
    pub prepared: PreparedLiveBatch,
}
pub enum Update {
    Batch(Batch),
    Error(String),
}
enum Command {
    Commit { end: u64, success: bool },
    Wake,
    Stop,
}

const MAX_OUTSTANDING: usize = 2;

/// Two bounded batches at most, including the one being fetched or prepared.
pub struct RemoteFeed {
    commands: mpsc::SyncSender<Command>,
    count: Arc<AtomicU64>,
    wake_queued: Arc<AtomicBool>,
    updates: mpsc::Receiver<Update>,
    errors: mpsc::Receiver<String>,
}
impl RemoteFeed {
    pub(super) fn start(
        id: SourceId,
        profile: Profile,
        committed: u64,
        resume_after: u64,
        limit: usize,
        ctx: egui::Context,
    ) -> Result<Self, String> {
        let (commands, rx) = mpsc::sync_channel(MAX_OUTSTANDING + 1);
        let count_shared = Arc::new(AtomicU64::new(committed));
        let worker_count = Arc::clone(&count_shared);
        let wake_queued = Arc::new(AtomicBool::new(false));
        let worker_wake = Arc::clone(&wake_queued);
        let (tx, updates) = mpsc::sync_channel(MAX_OUTSTANDING);
        let (error_tx, errors) = mpsc::sync_channel(1);
        thread::Builder::new()
            .name("remote-analyzer-reader".into())
            .spawn(move || {
                if let Err(error) = run_reader(
                    &id,
                    profile,
                    resume_after,
                    limit,
                    &worker_count,
                    &worker_wake,
                    &rx,
                    &tx,
                    &ctx,
                ) {
                    let _ = error_tx.try_send(error);
                    ctx.request_repaint();
                }
            })
            .map_err(|e| e.to_string())?;
        Ok(Self {
            commands,
            count: count_shared,
            wake_queued,
            updates,
            errors,
        })
    }
    pub fn update_count(&self, count: u64) {
        if self.count.swap(count, Ordering::AcqRel) != count
            && !self.wake_queued.swap(true, Ordering::AcqRel)
            && self.commands.try_send(Command::Wake).is_err()
        {
            self.wake_queued.store(false, Ordering::Release);
        }
    }
    pub fn take_update(&self) -> Option<Update> {
        // Independent error channel prevents an error from disappearing behind
        // a full batch queue. An error supersedes any speculative batch.
        self.errors
            .try_recv()
            .ok()
            .map(Update::Error)
            .or_else(|| self.updates.try_recv().ok())
    }
    /// Acknowledgement must identify the oldest committed batch exactly.
    pub fn commit(&self, end: u64, success: bool) -> Result<(), String> {
        self.commands
            .try_send(Command::Commit { end, success })
            .map_err(|_| "远端提交确认队列不可用".to_owned())
    }
}
impl Drop for RemoteFeed {
    fn drop(&mut self) {
        let _ = self.commands.try_send(Command::Stop);
    }
}

/// Pending tracks all published but not yet confirmed batches. A fetch only
/// starts when it will fit in the two-batch budget.
struct Window {
    read: u64,
    confirmed: u64,
    pending: VecDeque<u64>,
}
impl Window {
    fn new(resume_after: u64) -> Self {
        Self {
            read: resume_after,
            confirmed: resume_after,
            pending: VecDeque::new(),
        }
    }
    fn can_fetch(&self, count: u64) -> Result<bool, String> {
        if count < self.read {
            return Err("远端已提交帧数回退，读取已停止".into());
        }
        Ok(self.read < count && self.pending.len() < MAX_OUTSTANDING)
    }
    fn publish(&mut self, end: u64) -> Result<(), String> {
        if self.pending.len() >= MAX_OUTSTANDING || end <= self.read {
            return Err("远端读取批次超出窗口或序号无效".into());
        }
        self.read = end;
        self.pending.push_back(end);
        Ok(())
    }
    fn command(&mut self, command: Command, wake_queued: &AtomicBool) -> Result<bool, String> {
        match command {
            Command::Stop => Ok(false),
            Command::Wake => {
                wake_queued.store(false, Ordering::Release);
                Ok(true)
            }
            Command::Commit { end, success } => {
                if self.pending.front().copied() != Some(end) {
                    return Err("远端提交确认序号不连续".into());
                }
                if !success {
                    return Err("分析视图提交帧失败，远端读取已停止".into());
                }
                self.pending.pop_front();
                self.confirmed = end;
                Ok(true)
            }
        }
    }
}

fn run_reader(
    id: &SourceId,
    profile: Profile,
    resume_after: u64,
    limit: usize,
    count_shared: &AtomicU64,
    wake_queued: &AtomicBool,
    commands: &mpsc::Receiver<Command>,
    updates: &mpsc::SyncSender<Update>,
    ctx: &egui::Context,
) -> Result<(), String> {
    let client = Client::new(id.host.clone(), profile).map_err(|e| e.to_string())?;
    let mut window = Window::new(resume_after);
    let mut batch_supported = true;
    let mut busy_retries = 0u8;
    loop {
        loop {
            match commands.try_recv() {
                Ok(command) => {
                    if !window.command(command, wake_queued)? {
                        return Ok(());
                    }
                }
                Err(mpsc::TryRecvError::Disconnected) => return Ok(()),
                Err(mpsc::TryRecvError::Empty) => break,
            }
        }
        let count = count_shared.load(Ordering::Acquire);
        if !window.can_fetch(count)? {
            match commands.recv_timeout(Duration::from_millis(500)) {
                Ok(command) => {
                    if !window.command(command, wake_queued)? {
                        return Ok(());
                    }
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => return Ok(()),
                Err(mpsc::RecvTimeoutError::Timeout) => {}
            }
            continue;
        }
        let start = window.read + 1; // read < count
        let request = if batch_supported {
            json!({"v":1,"id":"feed","op":"frames","session_id":id.session,
                "after_id":window.read.to_string(),"through_id":count.to_string(),"limit":limit})
        } else {
            json!({"v":1,"id":"feed","op":"packet","session_id":id.session,"packet_id":start.to_string()})
        };
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        client
            .submit(request, reply_tx, || {})
            .map_err(|e| e.to_string())?;
        let reply = loop {
            loop {
                match commands.try_recv() {
                    Ok(command) => {
                        if !window.command(command, wake_queued)? {
                            return Ok(());
                        }
                    }
                    Err(mpsc::TryRecvError::Disconnected) => return Ok(()),
                    Err(mpsc::TryRecvError::Empty) => break,
                }
            }
            match reply_rx.recv_timeout(Duration::from_millis(50)) {
                Ok(reply) => break reply,
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return Err("远端读取线程已退出".into())
                }
            }
        };
        let mut reply = match reply {
            Ok(value) => {
                busy_retries = 0;
                value
            }
            Err(Error::Remote { code, .. }) if code == "busy" && busy_retries < 5 => {
                busy_retries += 1;
                match commands.recv_timeout(Duration::from_millis(200)) {
                    Ok(command) => {
                        if !window.command(command, wake_queued)? {
                            return Ok(());
                        }
                    }
                    Err(mpsc::RecvTimeoutError::Disconnected) => return Ok(()),
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                }
                continue;
            }
            Err(Error::Remote { code, .. }) if batch_supported && code == "unsupported" => {
                batch_supported = false;
                continue;
            }
            Err(error) => return Err(error.to_string()),
        };
        let values: Vec<Value> = if batch_supported {
            if unsigned(&reply["snapshot_last_id"]) != Some(count) {
                return Err("远端帧快照不匹配".into());
            }
            reply
                .get_mut("frames")
                .and_then(Value::as_array_mut)
                .filter(|v| !v.is_empty() && v.len() <= limit)
                .map(std::mem::take)
                .ok_or("远端帧批次为空或格式错误")?
        } else {
            let mut row = reply.get_mut("row").map(Value::take).ok_or("远端帧缺失")?;
            if !row.is_object() {
                return Err("远端帧格式错误".into());
            }
            row["raw_hex"] = reply
                .get_mut("raw_hex")
                .map(Value::take)
                .unwrap_or(Value::Null);
            vec![row]
        };
        let end = window
            .read
            .checked_add(u64::try_from(values.len()).map_err(|_| "帧序号溢出")?)
            .ok_or("帧序号溢出")?;
        if end > count {
            return Err("远端帧超出已提交范围".into());
        }
        if batch_supported {
            let next = &reply["next_after_id"];
            if (end < count && unsigned(next) != Some(end)) || (end == count && !next.is_null()) {
                return Err("远端帧续读位置不连续".into());
            }
        }
        let mut observations = Vec::with_capacity(values.len());
        for (offset, value) in values.iter().enumerate() {
            observations.push(parse_frame(value, start + offset as u64)?);
        }
        let prepared = PreparedLiveBatch::plain(id.metadata(), observations)?;
        window.publish(end)?;
        updates
            .try_send(Update::Batch(Batch {
                source: id.clone(),
                start,
                end,
                prepared,
            }))
            .map_err(|_| "远端读取队列不可用".to_owned())?;
        ctx.request_repaint();
    }
}

fn parse_frame(value: &Value, expected: u64) -> Result<Observation, String> {
    if unsigned(&value["packet_id"]) != Some(expected) {
        return Err("远端帧序号缺失或不连续".into());
    }
    let timestamp = unsigned(&value["time_ns"]).ok_or("远端帧时标无效")?;
    let linktype = unsigned(&value["linktype"])
        .and_then(|n| u32::try_from(n).ok())
        .ok_or("远端帧链路类型无效")?;
    let original_len = unsigned(&value["original_len"])
        .and_then(|n| u32::try_from(n).ok())
        .ok_or("远端帧原始长度无效")?;
    let captured = unsigned(&value["captured_len"])
        .and_then(|n| usize::try_from(n).ok())
        .ok_or("远端帧捕获长度无效")?;
    let hex = value["raw_hex"].as_str().ok_or("远端原始帧缺失")?;
    if hex.len() != captured.checked_mul(2).ok_or("远端帧长度溢出")?
        || captured > original_len as usize
        || !hex.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err("远端原始帧长度或内容无效".into());
    }
    let data = hex
        .as_bytes()
        .chunks_exact(2)
        .map(|v| u8::from_str_radix(std::str::from_utf8(v).unwrap(), 16).unwrap())
        .collect();
    Ok(Observation {
        timestamp_ticks: Some(timestamp),
        ticks_per_second: Some(1_000_000_000),
        timestamp_offset_seconds: Some(0),
        interface_id: 0,
        section: 0,
        linktype,
        original_len,
        data,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn two_deep_window_preserves_order_and_confirmed_cursor() {
        let wake = AtomicBool::new(false);
        let mut window = Window::new(10);
        assert!(window.can_fetch(100).unwrap());
        window.publish(20).unwrap();
        assert!(window.can_fetch(100).unwrap());
        window.publish(30).unwrap();
        assert!(!window.can_fetch(100).unwrap());
        assert!(window.publish(40).is_err());
        assert_eq!(window.confirmed, 10);
        assert!(window
            .command(
                Command::Commit {
                    end: 30,
                    success: true
                },
                &wake
            )
            .is_err());
        assert_eq!(window.confirmed, 10);
        assert!(window
            .command(
                Command::Commit {
                    end: 20,
                    success: true
                },
                &wake
            )
            .unwrap());
        assert_eq!(window.confirmed, 20);
        assert!(window.can_fetch(100).unwrap());
        window.publish(40).unwrap();
        assert!(window
            .command(
                Command::Commit {
                    end: 30,
                    success: false
                },
                &wake
            )
            .is_err());
        assert_eq!(window.confirmed, 20);
        assert!(window.can_fetch(39).is_err());
        assert!(!window.command(Command::Stop, &wake).unwrap());
    }

    #[test]
    fn wake_is_bounded_and_error_precedes_buffered_batch() {
        let (commands, command_rx) = mpsc::sync_channel(3);
        let (tx, updates) = mpsc::sync_channel(2);
        let (error_tx, errors) = mpsc::sync_channel(1);
        let feed = RemoteFeed {
            commands,
            count: Arc::new(AtomicU64::new(0)),
            wake_queued: Arc::new(AtomicBool::new(false)),
            updates,
            errors,
        };
        for count in 1..=100 {
            feed.update_count(count);
        }
        assert!(matches!(command_rx.try_recv(), Ok(Command::Wake)));
        assert!(matches!(
            command_rx.try_recv(),
            Err(mpsc::TryRecvError::Empty)
        ));
        let source = SourceId {
            host: "fixture".into(),
            profile: "正式",
            session: "one".into(),
            interface: "eth0".into(),
        };
        let prepared = PreparedLiveBatch::plain(source.metadata(), vec![]).unwrap();
        tx.send(Update::Batch(Batch {
            source,
            start: 1,
            end: 1,
            prepared,
        }))
        .ok()
        .unwrap();
        error_tx.send("failure".into()).unwrap();
        assert!(matches!(feed.take_update(), Some(Update::Error(e)) if e == "failure"));
        assert!(matches!(feed.take_update(), Some(Update::Batch(_))));
    }

    #[test]
    fn parses_exact_raw_frame_and_rejects_gaps_or_truncation_errors() {
        let frame = json!({"packet_id":"2", "time_ns":"1234567890123456789", "linktype":1,
            "captured_len":2,"original_len":5,"raw_hex":"00fF"});
        let observation = parse_frame(&frame, 2).unwrap();
        assert_eq!(observation.data, vec![0, 255]);
        assert_eq!(observation.original_len, 5);
        assert_eq!(observation.timestamp_ticks, Some(1234567890123456789));
        assert!(parse_frame(&frame, 1).is_err());
        let mut corrupt = frame.clone();
        corrupt["captured_len"] = json!(3);
        assert!(parse_frame(&corrupt, 2).is_err());
        corrupt = frame;
        corrupt["raw_hex"] = json!("zzff");
        assert!(parse_frame(&corrupt, 2).is_err());
    }
}
