//! On-demand, bounded viewport queries against an explicitly advertised agent.
//! Each view is bound to one source identity; replace it on source change.
use super::{
    feed::SourceId,
    transport::{Client, Error, Profile},
    unsigned,
};
use eframe::egui;
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    sync::{
        atomic::{AtomicU64, Ordering},
        mpsc, Arc, Condvar, Mutex,
    },
    thread,
    time::Duration,
};

const MAX_BUCKETS: usize = 256;
const MAX_ROWS: usize = 128;
const MAX_PAGES: usize = 16;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Filter {
    pub source_mac: Option<String>,
    pub destination_mac: Option<String>,
    pub source_ip: Option<String>,
    pub destination_ip: Option<String>,
    pub protocol: Option<String>,
}
impl Filter {
    fn wire(&self) -> Result<Value, String> {
        let mut map = serde_json::Map::new();
        for (key, value) in [
            ("source_mac", &self.source_mac),
            ("destination_mac", &self.destination_mac),
            ("source_ip", &self.source_ip),
            ("destination_ip", &self.destination_ip),
            ("protocol", &self.protocol),
        ] {
            if let Some(v) = value {
                if v.is_empty()
                    || v.len() > 64
                    || !v.bytes().all(|c| c.is_ascii_graphic() || c == b' ')
                {
                    return Err("远端筛选条件无效".into());
                }
                map.insert(key.into(), json!(v));
            }
        }
        Ok(Value::Object(map))
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scope {
    pub through_id: u64,
    pub start_ns: i128,
    pub end_ns: i128,
    pub filter: Filter,
}
impl Scope {
    fn validate(&self) -> Result<(), String> {
        if self.start_ns < 0 || self.end_ns <= self.start_ns {
            return Err("远端视窗时间范围无效".into());
        }
        self.filter.wire()?;
        Ok(())
    }
    fn args(&self, source: &SourceId) -> Result<Value, String> {
        self.validate()?;
        Ok(
            json!({"session_id":source.session,"through_id":self.through_id.to_string(),
            "start_ns":self.start_ns.to_string(),"end_ns":self.end_ns.to_string(),"filter":self.filter.wire()?}),
        )
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Request {
    Buckets {
        scope: Scope,
        width_ns: i128,
        after_id: Option<u64>,
    },
    ProtocolBuckets {
        scope: Scope,
        width_ns: i128,
        after_id: Option<u64>,
    },
    Rows {
        scope: Scope,
        before_id: Option<u64>,
        limit: usize,
    },
    Detail {
        through_id: u64,
        packet_id: u64,
    },
}
impl Request {
    fn validate(&self) -> Result<(), String> {
        match self {
            Self::Buckets {
                scope,
                width_ns,
                after_id,
            }
            | Self::ProtocolBuckets {
                scope,
                width_ns,
                after_id,
            } => {
                scope.validate()?;
                if *width_ns <= 0
                    || scope
                        .end_ns
                        .checked_sub(scope.start_ns)
                        .and_then(|n| n.checked_sub(1))
                        .map(|n| n / *width_ns + 1)
                        .is_none_or(|n| n > MAX_BUCKETS as i128)
                    || after_id.is_some_and(|n| n > scope.through_id)
                {
                    return Err("远端时间桶参数无效".into());
                }
            }
            Self::Rows {
                scope,
                before_id,
                limit,
            } => {
                scope.validate()?;
                if *limit == 0
                    || *limit > MAX_ROWS
                    || before_id
                        .is_some_and(|n| n == 0 || u128::from(n) > u128::from(scope.through_id) + 1)
                {
                    return Err("远端报文页参数无效".into());
                }
            }
            Self::Detail {
                through_id,
                packet_id,
            } => {
                if *packet_id == 0 || packet_id > through_id {
                    return Err("远端详情帧不在快照内".into());
                }
            }
        }
        Ok(())
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row {
    pub packet_id: u64,
    pub time_ns: u64,
    pub linktype: u32,
    pub captured_len: u32,
    pub original_len: u32,
    pub protocol: String,
    pub summary: String,
    pub source_mac: Option<String>,
    pub destination_mac: Option<String>,
    pub source_ip: Option<String>,
    pub destination_ip: Option<String>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bucket {
    pub start_ns: i128,
    pub count: u64,
}
#[derive(Clone, Debug)]
pub struct Buckets {
    pub buckets: Vec<Bucket>,
    pub next_after_id: Option<u64>,
    pub snapshot: u64,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProtocolBucket {
    pub start_ns: i128,
    pub count: u64,
    pub protocols: BTreeMap<String, u64>,
}
#[derive(Clone, Debug)]
pub struct ProtocolBucketPage {
    pub buckets: Vec<ProtocolBucket>,
    pub next_after_id: Option<u64>,
    pub snapshot: u64,
}

#[derive(Clone, Debug)]
pub struct Rows {
    pub rows: Vec<Row>,
    pub next_before_id: Option<u64>,
    pub snapshot: u64,
}
#[derive(Clone, Debug)]
pub struct Field {
    pub name: String,
    pub offset: usize,
    pub len: usize,
}
#[derive(Clone, Debug)]
pub struct Detail {
    pub row: Row,
    pub raw: Vec<u8>,
    pub fields: Vec<Field>,
    pub truncated_fields: bool,
}
#[derive(Clone, Debug)]
pub enum Data {
    Buckets(Buckets),
    ProtocolBuckets(ProtocolBucketPage),
    Rows(Rows),
    Detail(Detail),
}
#[derive(Clone, Debug)]
pub enum Failure {
    Unsupported,
    Failed(String),
}
#[derive(Clone, Debug)]
pub struct ResultPage {
    pub source: SourceId,
    pub generation: u64,
    pub request: Request,
    pub result: Result<Data, Failure>,
}
struct Job {
    generation: u64,
    request: Request,
    ctx: egui::Context,
}
struct Shared {
    pending: Option<Job>,
    result: Option<ResultPage>,
    closed: bool,
}

/// Latest request wins. Only one job is in flight, with at most one replacement
/// and one result held in memory. Cancelled generations never reach the UI.
pub struct RangeView {
    source: SourceId,
    shared: Arc<(Mutex<Shared>, Condvar)>,
    generation: Arc<AtomicU64>,
    protocol_capable: bool,
}
impl RangeView {
    pub(super) fn new(
        source: SourceId,
        profile: Profile,
        protocol_capable: bool,
    ) -> Result<Self, String> {
        Self::start(source, profile, None, protocol_capable)
    }
    #[cfg(test)]
    pub(crate) fn mock(
        source: SourceId,
        rpc: Arc<dyn Fn(Value) -> Result<Value, String> + Send + Sync>,
    ) -> Result<Self, String> {
        Self::start(source, Profile::Official, Some(rpc), false)
    }
    #[cfg(test)]
    pub(crate) fn mock_with_protocols(
        source: SourceId,
        rpc: Arc<dyn Fn(Value) -> Result<Value, String> + Send + Sync>,
        protocol_capable: bool,
    ) -> Result<Self, String> {
        Self::start(source, Profile::Official, Some(rpc), protocol_capable)
    }
    fn start(
        source: SourceId,
        profile: Profile,
        mock: Option<Arc<dyn Fn(Value) -> Result<Value, String> + Send + Sync>>,
        protocol_capable: bool,
    ) -> Result<Self, String> {
        let shared = Arc::new((
            Mutex::new(Shared {
                pending: None,
                result: None,
                closed: false,
            }),
            Condvar::new(),
        ));
        let generation = Arc::new(AtomicU64::new(0));
        let worker_shared = Arc::clone(&shared);
        let worker_gen = Arc::clone(&generation);
        let worker_source = source.clone();
        thread::Builder::new()
            .name("remote-viewport".into())
            .spawn(move || {
                let mut client = None;
                loop {
                    let job = {
                        let (lock, signal) = &*worker_shared;
                        let mut state = lock.lock().unwrap_or_else(|e| e.into_inner());
                        while state.pending.is_none() && !state.closed {
                            state = signal.wait(state).unwrap_or_else(|e| e.into_inner());
                        }
                        if state.closed {
                            break;
                        }
                        state.pending.take().unwrap()
                    };
                    let answer = execute(
                        &worker_source,
                        profile,
                        &job.request,
                        job.generation,
                        &worker_gen,
                        mock.as_ref(),
                        &mut client,
                    );
                    if worker_gen.load(Ordering::Acquire) != job.generation {
                        continue;
                    }
                    let (lock, _) = &*worker_shared;
                    let mut state = lock.lock().unwrap_or_else(|e| e.into_inner());
                    if !state.closed && worker_gen.load(Ordering::Acquire) == job.generation {
                        state.result = Some(ResultPage {
                            source: worker_source.clone(),
                            generation: job.generation,
                            request: job.request,
                            result: answer,
                        });
                        job.ctx.request_repaint();
                    }
                }
            })
            .map_err(|e| e.to_string())?;
        Ok(Self {
            source,
            shared,
            generation,
            protocol_capable,
        })
    }
    pub fn supports_protocol_buckets(&self) -> bool {
        self.protocol_capable
    }
    pub fn source(&self) -> &SourceId {
        &self.source
    }
    pub fn submit(&self, request: Request, ctx: &egui::Context) -> Result<u64, String> {
        request.validate()?;
        if matches!(request, Request::ProtocolBuckets { .. }) && !self.protocol_capable {
            return Err("远端未声明分协议时间桶能力".into());
        }
        let (lock, signal) = &*self.shared;
        let mut state = lock.lock().unwrap_or_else(|e| e.into_inner());
        if state.closed {
            return Err("远端视窗已关闭".into());
        }
        let generation = self
            .generation
            .fetch_add(1, Ordering::AcqRel)
            .wrapping_add(1);
        state.result = None;
        state.pending = Some(Job {
            generation,
            request,
            ctx: ctx.clone(),
        });
        signal.notify_one();
        Ok(generation)
    }
    pub fn take(&self) -> Option<ResultPage> {
        let mut state = self.shared.0.lock().unwrap_or_else(|e| e.into_inner());
        state
            .result
            .take()
            .filter(|v| v.generation == self.generation.load(Ordering::Acquire))
    }
}
impl Drop for RangeView {
    fn drop(&mut self) {
        self.generation.fetch_add(1, Ordering::AcqRel);
        let (lock, signal) = &*self.shared;
        let mut state = lock.lock().unwrap_or_else(|e| e.into_inner());
        state.closed = true;
        state.pending = None;
        state.result = None;
        signal.notify_one();
    }
}

fn execute(
    source: &SourceId,
    profile: Profile,
    request: &Request,
    generation: u64,
    current: &AtomicU64,
    mock: Option<&Arc<dyn Fn(Value) -> Result<Value, String> + Send + Sync>>,
    client: &mut Option<Client>,
) -> Result<Data, Failure> {
    let mut rpc = |mut args: Value, op: &str| -> Result<Value, Failure> {
        if current.load(Ordering::Acquire) != generation {
            return Err(Failure::Failed("视窗查询已取消".into()));
        }
        args["v"] = json!(1);
        args["id"] = json!("viewport");
        args["op"] = json!(op);
        if let Some(mock) = mock {
            return mock(args).map_err(Failure::Failed);
        }
        if client.is_none() {
            *client = Some(
                Client::new(source.host.clone(), profile)
                    .map_err(|e| Failure::Failed(e.to_string()))?,
            );
        }
        for attempt in 0..=4 {
            let (tx, rx) = mpsc::sync_channel(1);
            client
                .as_ref()
                .unwrap()
                .submit(args.clone(), tx, || {})
                .map_err(|e| Failure::Failed(e.to_string()))?;
            let reply = loop {
                if current.load(Ordering::Acquire) != generation {
                    // Dropping the client cancels and reaps its in-flight SSH bridge.
                    *client = None;
                    return Err(Failure::Failed("视窗查询已取消".into()));
                }
                match rx.recv_timeout(Duration::from_millis(50)) {
                    Ok(reply) => break reply,
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                    Err(mpsc::RecvTimeoutError::Disconnected) => {
                        return Err(Failure::Failed("远端视窗连接已关闭".into()))
                    }
                }
            };
            match reply {
                Ok(value) => return Ok(value),
                Err(Error::Remote { code, .. }) if code == "unsupported" => {
                    return Err(Failure::Unsupported)
                }
                Err(Error::Remote { code, .. }) if code == "busy" && attempt < 4 => {
                    for _ in 0..2 {
                        if current.load(Ordering::Acquire) != generation {
                            return Err(Failure::Failed("视窗查询已取消".into()));
                        }
                        thread::sleep(Duration::from_millis(50));
                    }
                }
                Err(error) => return Err(Failure::Failed(error.to_string())),
            }
        }
        Err(Failure::Failed("远端查询繁忙".into()))
    };
    let invalid = |s: &str| Failure::Failed(s.into());
    match request {
        Request::Buckets {
            scope,
            width_ns,
            after_id,
        }
        | Request::ProtocolBuckets {
            scope,
            width_ns,
            after_id,
        } => {
            let include_protocols = matches!(request, Request::ProtocolBuckets { .. });
            let mut protocols = BTreeMap::<i128, BTreeMap<String, u64>>::new();
            let mut cursor = *after_id;
            let mut counts = BTreeMap::<i128, u64>::new();
            for _ in 0..MAX_PAGES {
                let previous = cursor.unwrap_or(0);
                let mut args = scope.args(source).map_err(Failure::Failed)?;
                args["width_ns"] = json!(width_ns.to_string());
                if include_protocols {
                    args["include_protocols"] = json!(true);
                }
                if let Some(n) = cursor {
                    args["after_id"] = json!(n.to_string());
                }
                let v = rpc(args, "range_buckets")?;
                if unsigned(&v["snapshot_last_id"]) != Some(scope.through_id) {
                    return Err(invalid("远端时间桶快照不匹配"));
                }
                let buckets = v["buckets"]
                    .as_array()
                    .filter(|b| b.len() <= MAX_BUCKETS)
                    .ok_or_else(|| invalid("远端时间桶格式无效"))?;
                let mut seen = std::collections::BTreeSet::new();
                let mut page_total = 0u64;
                for b in buckets {
                    let start = decimal_i128(&b["start_ns"])
                        .ok_or_else(|| invalid("远端时间桶时标无效"))?;
                    let count = unsigned(&b["count"])
                        .filter(|n| *n > 0)
                        .ok_or_else(|| invalid("远端时间桶计数无效"))?;
                    if start < scope.start_ns
                        || start >= scope.end_ns
                        || (start - scope.start_ns) % width_ns != 0
                        || !seen.insert(start)
                    {
                        return Err(invalid("远端时间桶越界或重复"));
                    }
                    if include_protocols {
                        let fields = b
                            .get("protocol_counts")
                            .and_then(Value::as_object)
                            .filter(|fields| !fields.is_empty() && fields.len() <= 64)
                            .ok_or_else(|| invalid("远端协议桶格式无效"))?;
                        let mut sum = 0u64;
                        for (name, value) in fields {
                            if name.is_empty() || name.chars().count() > 64 {
                                return Err(invalid("远端协议名称无效"));
                            }
                            let n = unsigned(value)
                                .filter(|n| *n > 0)
                                .ok_or_else(|| invalid("远端协议计数无效"))?;
                            sum = sum
                                .checked_add(n)
                                .ok_or_else(|| invalid("远端协议计数溢出"))?;
                            let total = protocols
                                .entry(start)
                                .or_default()
                                .entry(name.clone())
                                .or_default();
                            *total = total
                                .checked_add(n)
                                .ok_or_else(|| invalid("远端协议计数溢出"))?;
                        }
                        if sum != count {
                            return Err(invalid("远端协议分项与时间桶总数不一致"));
                        }
                    }
                    page_total = page_total
                        .checked_add(count)
                        .ok_or_else(|| invalid("远端时间桶计数溢出"))?;
                    let total = counts.entry(start).or_default();
                    *total = total
                        .checked_add(count)
                        .ok_or_else(|| invalid("远端时间桶计数溢出"))?;
                }
                let observed = counts
                    .values()
                    .try_fold(0u64, |sum, n| sum.checked_add(*n))
                    .ok_or_else(|| invalid("远端时间桶计数溢出"))?;
                if observed > scope.through_id {
                    return Err(invalid("远端时间桶计数超过快照"));
                }
                cursor = cursor_field(&v, "next_after_id").map_err(Failure::Failed)?;
                if let Some(next) = cursor {
                    if next > scope.through_id || next <= previous {
                        return Err(invalid("远端时间桶续页无效"));
                    }
                }
                let scanned_end = cursor.unwrap_or(scope.through_id);
                if page_total > scanned_end - previous {
                    return Err(invalid("远端时间桶计数超过本页扫描帧数"));
                }
                if cursor.is_none() {
                    break;
                }
            }
            if include_protocols {
                Ok(Data::ProtocolBuckets(ProtocolBucketPage {
                    buckets: counts
                        .into_iter()
                        .map(|(start_ns, count)| ProtocolBucket {
                            start_ns,
                            count,
                            protocols: protocols.remove(&start_ns).unwrap_or_default(),
                        })
                        .collect(),
                    next_after_id: cursor,
                    snapshot: scope.through_id,
                }))
            } else {
                Ok(Data::Buckets(Buckets {
                    buckets: counts
                        .into_iter()
                        .map(|(start_ns, count)| Bucket { start_ns, count })
                        .collect(),
                    next_after_id: cursor,
                    snapshot: scope.through_id,
                }))
            }
        }
        Request::Rows {
            scope,
            before_id,
            limit,
        } => {
            let mut cursor = *before_id;
            let mut rows = Vec::new();
            for _ in 0..MAX_PAGES {
                let previous = cursor
                    .map(u128::from)
                    .unwrap_or(u128::from(scope.through_id) + 1);
                let mut args = scope.args(source).map_err(Failure::Failed)?;
                args["limit"] = json!(*limit - rows.len());
                if let Some(n) = cursor {
                    args["before_id"] = json!(n.to_string());
                }
                let v = rpc(args, "range_rows")?;
                if unsigned(&v["snapshot_last_id"]) != Some(scope.through_id) {
                    return Err(invalid("远端报文快照不匹配"));
                }
                let items = v["rows"]
                    .as_array()
                    .filter(|x| x.len() <= *limit - rows.len())
                    .ok_or_else(|| invalid("远端报文页格式无效"))?;
                let mut last = previous;
                for value in items {
                    let row = parse_row(value).map_err(Failure::Failed)?;
                    if row.packet_id == 0
                        || row.packet_id > scope.through_id
                        || u128::from(row.packet_id) >= last
                        || i128::from(row.time_ns) < scope.start_ns
                        || i128::from(row.time_ns) >= scope.end_ns
                    {
                        return Err(invalid("远端报文页顺序或范围无效"));
                    }
                    last = u128::from(row.packet_id);
                    rows.push(row);
                }
                cursor = cursor_field(&v, "next_before_id").map_err(Failure::Failed)?;
                if let Some(next) = cursor {
                    if next == 0 || u128::from(next) >= previous || u128::from(next) > last {
                        return Err(invalid("远端报文续页无效"));
                    }
                } else {
                    break;
                }
                if rows.len() == *limit {
                    break;
                }
            }
            Ok(Data::Rows(Rows {
                rows,
                next_before_id: cursor,
                snapshot: scope.through_id,
            }))
        }
        Request::Detail {
            through_id: _,
            packet_id,
        } => {
            let v = rpc(
                json!({"session_id":source.session,"packet_id":packet_id.to_string()}),
                "packet",
            )?;
            let row = parse_row(&v["row"]).map_err(Failure::Failed)?;
            if row.packet_id != *packet_id {
                return Err(invalid("远端详情帧不匹配"));
            }
            let hex = v["raw_hex"]
                .as_str()
                .ok_or_else(|| invalid("远端详情字节缺失"))?;
            if hex.len() != row.captured_len as usize * 2
                || !hex.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return Err(invalid("远端详情字节无效"));
            }
            let raw = hex
                .as_bytes()
                .chunks_exact(2)
                .map(|b| u8::from_str_radix(std::str::from_utf8(b).unwrap(), 16).unwrap())
                .collect::<Vec<_>>();
            let fields = v["fields"]
                .as_array()
                .filter(|f| f.len() <= 256)
                .ok_or_else(|| invalid("远端详情字段无效"))?
                .iter()
                .map(|f| {
                    let name = limited_text(&f["name"], 128)?;
                    let offset = unsigned(&f["offset"])
                        .and_then(|x| usize::try_from(x).ok())
                        .ok_or("远端字段偏移无效")?;
                    let len = unsigned(&f["len"])
                        .and_then(|x| usize::try_from(x).ok())
                        .ok_or("远端字段长度无效")?;
                    if offset.checked_add(len).is_none_or(|n| n > raw.len()) {
                        return Err("远端字段越界".to_string());
                    }
                    Ok(Field { name, offset, len })
                })
                .collect::<Result<Vec<_>, String>>()
                .map_err(Failure::Failed)?;
            let truncated_fields = v["truncated_fields"]
                .as_bool()
                .ok_or_else(|| invalid("远端详情截断状态无效"))?;
            Ok(Data::Detail(Detail {
                row,
                raw,
                fields,
                truncated_fields,
            }))
        }
    }
}

fn decimal_i128(v: &Value) -> Option<i128> {
    v.as_str()?.parse().ok().filter(|n| *n >= 0)
}
fn cursor_field(v: &Value, name: &str) -> Result<Option<u64>, String> {
    match v.get(name) {
        Some(Value::Null) => Ok(None),
        Some(v) => unsigned(v)
            .map(Some)
            .ok_or_else(|| "远端续页格式无效".into()),
        None => Err("远端续页缺失".into()),
    }
}
fn limited_text(v: &Value, max_chars: usize) -> Result<String, String> {
    let s = v.as_str().ok_or("远端文本字段无效")?;
    if s.chars().count() > max_chars {
        return Err("远端文本字段过长".into());
    }
    Ok(s.to_owned())
}
fn optional_text(v: &Value, max_chars: usize) -> Result<Option<String>, String> {
    if v.is_null() {
        Ok(None)
    } else {
        limited_text(v, max_chars).map(Some)
    }
}
fn parse_row(value: &Value) -> Result<Row, String> {
    let packet_id = unsigned(&value["packet_id"])
        .filter(|n| *n > 0)
        .ok_or("远端帧序号无效")?;
    let time_ns = unsigned(&value["time_ns"]).ok_or("远端帧时标无效")?;
    let linktype = unsigned(&value["linktype"])
        .and_then(|n| u32::try_from(n).ok())
        .ok_or("远端链路类型无效")?;
    let captured_len = unsigned(&value["captured_len"])
        .and_then(|n| u32::try_from(n).ok())
        .ok_or("远端捕获长度无效")?;
    let original_len = unsigned(&value["original_len"])
        .and_then(|n| u32::try_from(n).ok())
        .ok_or("远端原始长度无效")?;
    if captured_len > original_len {
        return Err("远端帧长度无效".into());
    }
    Ok(Row {
        packet_id,
        time_ns,
        linktype,
        captured_len,
        original_len,
        protocol: limited_text(&value["protocol"], 64)?,
        summary: limited_text(&value["summary"], 256)?,
        source_mac: optional_text(value.get("source_mac").ok_or("远端地址字段缺失")?, 32)?,
        destination_mac: optional_text(
            value.get("destination_mac").ok_or("远端地址字段缺失")?,
            32,
        )?,
        source_ip: optional_text(value.get("source_ip").ok_or("远端地址字段缺失")?, 64)?,
        destination_ip: optional_text(value.get("destination_ip").ok_or("远端地址字段缺失")?, 64)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn source() -> SourceId {
        SourceId {
            host: "capture-host".into(),
            profile: "正式",
            session: "fixture".into(),
            interface: "eth0".into(),
        }
    }
    fn scope() -> Scope {
        Scope {
            through_id: 10,
            start_ns: 100,
            end_ns: 200,
            filter: Filter::default(),
        }
    }
    fn row(id: u64, time: u64) -> Value {
        json!({"packet_id":id.to_string(),"time_ns":time.to_string(), "linktype":1,"captured_len":2,"original_len":2,"protocol":"UDP","summary":"test","source_mac":null,"destination_mac":null,"source_ip":null,"destination_ip":null})
    }
    fn run(
        request: &Request,
        rpc: Arc<dyn Fn(Value) -> Result<Value, String> + Send + Sync>,
    ) -> Result<Data, Failure> {
        execute(
            &source(),
            Profile::Official,
            request,
            1,
            &AtomicU64::new(1),
            Some(&rpc),
            &mut None,
        )
    }
    #[test]
    fn bucket_pages_accumulate_with_snapshot_and_strict_progress() {
        let request = Request::Buckets {
            scope: scope(),
            width_ns: 50,
            after_id: None,
        };
        let rpc = Arc::new(|v: Value| {
            Ok(if v["after_id"].is_null() {
                json!({"buckets":[{"start_ns":"100","count":2}],"next_after_id":"5","snapshot_last_id":"10"})
            } else {
                json!({"buckets":[{"start_ns":"100","count":1},{"start_ns":"150","count":4}],"next_after_id":null,"snapshot_last_id":"10"})
            })
        });
        let Data::Buckets(b) = run(&request, rpc).unwrap() else {
            panic!()
        };
        assert_eq!(
            b.buckets,
            vec![
                Bucket {
                    start_ns: 100,
                    count: 3
                },
                Bucket {
                    start_ns: 150,
                    count: 4
                }
            ]
        );
        assert_eq!(b.next_after_id, None);
        let bad = Arc::new(|_: Value| {
            Ok(json!({"buckets":[],"next_after_id":"0","snapshot_last_id":"10"}))
        });
        assert!(matches!(run(&request, bad), Err(Failure::Failed(_))));
    }
    #[test]
    fn protocol_bucket_pages_merge_once_and_validate_per_bucket() {
        let request = Request::ProtocolBuckets {
            scope: scope(),
            width_ns: 50,
            after_id: None,
        };
        let rpc = Arc::new(|v: Value| {
            assert_eq!(v["include_protocols"], true);
            Ok(if v["after_id"].is_null() {
                json!({"buckets":[{"start_ns":"100","count":2,"protocol_counts":{"TCP":1,"UDP":1}}],"next_after_id":"5","snapshot_last_id":"10"})
            } else {
                json!({"buckets":[{"start_ns":"100","count":2,"protocol_counts":{"TCP":2}}],"next_after_id":null,"snapshot_last_id":"10"})
            })
        });
        let Data::ProtocolBuckets(page) = run(&request, rpc).unwrap() else {
            panic!()
        };
        assert_eq!(page.buckets[0].count, 4);
        assert_eq!(page.buckets[0].protocols["TCP"], 3);
        assert_eq!(page.buckets[0].protocols["UDP"], 1);
        let bad = Arc::new(|_: Value| {
            Ok(
                json!({"buckets":[{"start_ns":"100","count":2,"protocol_counts":{"UDP":1}}],"next_after_id":null,"snapshot_last_id":"10"}),
            )
        });
        assert!(matches!(run(&request, bad), Err(Failure::Failed(_))));
    }

    #[test]
    fn bucket_page_cannot_claim_more_than_scanned_records() {
        let request = Request::Buckets {
            scope: scope(),
            width_ns: 50,
            after_id: None,
        };
        let bad = Arc::new(|_: Value| {
            Ok(
                json!({"buckets":[{"start_ns":"100","count":4}], "next_after_id":"3", "snapshot_last_id":"10"}),
            )
        });
        assert!(
            matches!(run(&request, bad), Err(Failure::Failed(message)) if message.contains("扫描帧数"))
        );
    }

    #[cfg(unix)]
    #[test]
    fn normal_viewport_jobs_reuse_one_ssh_bridge() {
        use std::{
            fs,
            os::unix::fs::PermissionsExt,
            time::{SystemTime, UNIX_EPOCH},
        };
        let path = std::env::temp_dir().join(format!(
            "pa-range-reuse-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&path).unwrap();
        let program = path.join("ssh");
        fs::write(&program, r##"#!/bin/sh
printf x >> "${0%/*}/boots"
while IFS= read -r request; do
  printf '%s\n' '{"v":1,"id":"viewport","ok":true,"result":{"rows":[],"next_before_id":null,"snapshot_last_id":"10"}}'
done
"##).unwrap();
        fs::set_permissions(&program, fs::Permissions::from_mode(0o700)).unwrap();
        let mut client = Some(
            Client::with_program(
                "capture-host".into(),
                program.into_os_string(),
                Duration::from_secs(15),
                Duration::from_secs(5),
            )
            .unwrap(),
        );
        let request = Request::Rows {
            scope: scope(),
            before_id: None,
            limit: 1,
        };
        let generation = AtomicU64::new(1);
        for _ in 0..2 {
            assert!(matches!(
                execute(
                    &source(),
                    Profile::Official,
                    &request,
                    1,
                    &generation,
                    None,
                    &mut client
                ),
                Ok(Data::Rows(_))
            ));
        }
        assert_eq!(fs::read(path.join("boots")).unwrap(), b"x");
        drop(client);
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn rows_are_descending_bounded_and_snapshot_checked() {
        let request = Request::Rows {
            scope: scope(),
            before_id: None,
            limit: 2,
        };
        let rpc = Arc::new(|v: Value| {
            Ok(if v["before_id"].is_null() {
                json!({"rows":[row(10,101)],"next_before_id":"8","snapshot_last_id":"10"})
            } else {
                json!({"rows":[row(7,102)],"next_before_id":"7","snapshot_last_id":"10"})
            })
        });
        let Data::Rows(page) = run(&request, rpc).unwrap() else {
            panic!()
        };
        assert_eq!(
            page.rows.iter().map(|r| r.packet_id).collect::<Vec<_>>(),
            vec![10, 7]
        );
        assert_eq!(page.next_before_id, Some(7));
        let bad = Arc::new(|_: Value| {
            Ok(
                json!({"rows":[row(9,101),row(10,102)],"next_before_id":null,"snapshot_last_id":"10"}),
            )
        });
        assert!(matches!(run(&request, bad), Err(Failure::Failed(_))));
    }
    #[test]
    fn latest_generation_supersedes_blocked_response() {
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let gate2 = gate.clone();
        let rpc = Arc::new(move |v: Value| {
            if v["start_ns"] == "100" {
                let (lock, cond) = &*gate2;
                let mut open = lock.lock().unwrap();
                while !*open {
                    open = cond.wait(open).unwrap();
                }
            }
            Ok(json!({"rows":[],"next_before_id":null,"snapshot_last_id":"10"}))
        });
        let view = RangeView::mock(source(), rpc).unwrap();
        let ctx = egui::Context::default();
        view.submit(
            Request::Rows {
                scope: scope(),
                before_id: None,
                limit: 1,
            },
            &ctx,
        )
        .unwrap();
        let mut other = scope();
        other.start_ns = 101;
        let generation = view
            .submit(
                Request::Rows {
                    scope: other,
                    before_id: None,
                    limit: 1,
                },
                &ctx,
            )
            .unwrap();
        {
            let (lock, cond) = &*gate;
            *lock.lock().unwrap() = true;
            cond.notify_all();
        }
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        loop {
            if let Some(result) = view.take() {
                assert_eq!(result.generation, generation);
                break;
            }
            assert!(std::time::Instant::now() < deadline);
            thread::yield_now();
        }
    }
}
