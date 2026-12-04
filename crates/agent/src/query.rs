use crate::{
    service::{bounded, from_args, RpcError, Session},
    storage::{IndexedRecord, Reader, Record},
};
use protocol_analyzer_core::{
    Capture, Field, Knowledge, Observation, Packet, SourceMetadata, StopReason,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::Path,
    time::{Duration, Instant},
};

pub const MAX_ROWS: usize = 128;
/// Bound per-call record work; the encoded-byte guard below allows more small
/// frames while stopping large frames before the v1 transport ceiling.
pub const MAX_FRAMES: usize = 128;
const FRAME_RESPONSE_OVERHEAD: usize = 512;
pub const MAX_BUCKETS: usize = 256;
const MAX_SEGMENTS: usize = 32;
const MAX_CHUNK: usize = 32 * 1024;
const MAX_FIELDS: usize = 256;
const MAX_RAW_SCAN_BYTES: usize = 2 * 1024 * 1024;
const MAX_SCAN_ROWS: u64 = 2048;
const SCAN_TIME_BUDGET: Duration = Duration::from_millis(100);
const MAX_RANGE_ROWS: usize = 128;
const RANGE_INDEX_PAGE: usize = 256;
#[cfg(not(test))]
const MAX_RANGE_INDEX_ENTRIES: u64 = 1_000_000;
// Deliberately not a multiple of the page size: cursor tests exercise a
// partially consumed reverse page at the hard work boundary.
#[cfg(test)]
const MAX_RANGE_INDEX_ENTRIES: u64 = 520;
const MAX_RANGE_INDEX_BYTES: u64 = MAX_RANGE_INDEX_ENTRIES * 32;
const MAX_RANGE_RAW_BYTES: usize = 2 * 1024 * 1024;
const RANGE_TIME_BUDGET: Duration = Duration::from_millis(750);

pub fn dispatch(
    op: &str,
    args: Map<String, Value>,
    path: &Path,
    session: &Session,
) -> Result<Value, RpcError> {
    match op {
        "rows" => rows(from_args(args)?, path, session),
        "buckets" => buckets(from_args(args)?, path, session),
        "packet" => packet(from_args(args)?, path, session),
        "frames" => frames(from_args(args)?, path, session),
        "range_buckets" => range_buckets(from_args(args)?, path, session),
        "range_rows" => range_rows(from_args(args)?, path, session),
        "segments" => segments(from_args(args)?, path, session),
        "export_chunk" => export_chunk(from_args(args)?, path, session),
        _ => Err(RpcError::new("unsupported", "unknown query operation")),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RowsArgs {
    #[serde(rename = "session_id")]
    _session_id: String,
    after_id: Option<String>,
    through_id: Option<String>,
    limit: Option<usize>,
    start_ns: Option<String>,
    end_ns: Option<String>,
    filter: Option<FilterArgs>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BucketsArgs {
    #[serde(rename = "session_id")]
    _session_id: String,
    after_id: Option<String>,
    through_id: Option<String>,
    start_ns: String,
    end_ns: String,
    width_ns: String,
    filter: Option<FilterArgs>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PacketArgs {
    #[serde(rename = "session_id")]
    _session_id: String,
    packet_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FramesArgs {
    #[serde(rename = "session_id")]
    _session_id: String,
    after_id: Option<String>,
    through_id: Option<String>,
    limit: Option<usize>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RangeBucketsArgs {
    #[serde(rename = "session_id")]
    _session_id: String,
    through_id: Option<String>,
    start_ns: String,
    end_ns: String,
    width_ns: String,
    after_id: Option<String>,
    filter: Option<FilterArgs>,
    #[serde(default)]
    include_protocols: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RangeRowsArgs {
    #[serde(rename = "session_id")]
    _session_id: String,
    through_id: Option<String>,
    start_ns: String,
    end_ns: String,
    before_id: Option<String>,
    limit: Option<usize>,
    filter: Option<FilterArgs>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SegmentsArgs {
    #[serde(rename = "session_id")]
    _session_id: String,
    after_segment: Option<u32>,
    limit: Option<usize>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChunkArgs {
    #[serde(rename = "session_id")]
    _session_id: String,
    segment: u32,
    offset: Option<String>,
    limit: Option<usize>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct FilterArgs {
    source_mac: Option<String>,
    destination_mac: Option<String>,
    source_ip: Option<String>,
    destination_ip: Option<String>,
    protocol: Option<String>,
}

#[derive(Default)]
struct Filter {
    source_mac: Option<String>,
    destination_mac: Option<String>,
    source_ip: Option<String>,
    destination_ip: Option<String>,
    protocol: Option<String>,
}

impl Filter {
    fn new(value: Option<FilterArgs>) -> Result<Self, RpcError> {
        let FilterArgs {
            source_mac,
            destination_mac,
            source_ip,
            destination_ip,
            protocol,
        } = value.unwrap_or_default();
        let protocol = protocol
            .map(|value| {
                if value.is_empty()
                    || value.len() > 64
                    || !value.bytes().all(|b| b.is_ascii_graphic() || b == b' ')
                {
                    return Err(RpcError::invalid("invalid protocol filter"));
                }
                Ok(if value.eq_ignore_ascii_case("icmpv4") {
                    "ICMP".into()
                } else {
                    value
                })
            })
            .transpose()?;
        Ok(Self {
            source_mac: source_mac.as_deref().map(normalize_mac).transpose()?,
            destination_mac: destination_mac.as_deref().map(normalize_mac).transpose()?,
            source_ip: source_ip.as_deref().map(normalize_ip).transpose()?,
            destination_ip: destination_ip.as_deref().map(normalize_ip).transpose()?,
            protocol,
        })
    }

    fn is_empty(&self) -> bool {
        self.source_mac.is_none()
            && self.destination_mac.is_none()
            && self.source_ip.is_none()
            && self.destination_ip.is_none()
            && self.protocol.is_none()
    }

    fn matches(&self, row: &Row) -> bool {
        self.source_mac
            .as_ref()
            .is_none_or(|value| row.source_mac.as_ref() == Some(value))
            && self
                .destination_mac
                .as_ref()
                .is_none_or(|value| row.destination_mac.as_ref() == Some(value))
            && self
                .source_ip
                .as_ref()
                .is_none_or(|value| row.source_ip.as_ref() == Some(value))
            && self
                .destination_ip
                .as_ref()
                .is_none_or(|value| row.destination_ip.as_ref() == Some(value))
            && self
                .protocol
                .as_ref()
                .is_none_or(|value| row.protocol.eq_ignore_ascii_case(value))
    }
}

fn normalize_ip(text: &str) -> Result<String, RpcError> {
    text.parse::<IpAddr>()
        .map(|value| value.to_string())
        .map_err(|_| RpcError::invalid("invalid IP address filter"))
}

fn normalize_mac(text: &str) -> Result<String, RpcError> {
    let delimiter = if text.as_bytes().get(2) == Some(&b'-') {
        '-'
    } else {
        ':'
    };
    let mut address = [0u8; 6];
    let mut fields = text.split(delimiter);
    for byte in &mut address {
        *byte = fields
            .next()
            .filter(|part| part.len() == 2 && part.bytes().all(|b| b.is_ascii_hexdigit()))
            .and_then(|part| u8::from_str_radix(part, 16).ok())
            .ok_or_else(|| RpcError::invalid("invalid MAC address filter"))?;
    }
    if fields.next().is_some() {
        return Err(RpcError::invalid("invalid MAC address filter"));
    }
    Ok(mac_text(&address))
}

fn mac_text(bytes: &[u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]
    )
}

fn decimal<T: std::str::FromStr>(text: &str, label: &str) -> Result<T, RpcError> {
    let digits = text.strip_prefix('-').unwrap_or(text);
    if digits.is_empty() || digits.len() > 39 || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(RpcError::invalid(format!("invalid {label}")));
    }
    text.parse()
        .map_err(|_| RpcError::invalid(format!("invalid {label}")))
}

struct Scan {
    next: u64,
    snapshot: u64,
    scan_end: u64,
    deadline: Instant,
    raw_bytes: usize,
}

impl Scan {
    fn new(after: Option<&str>, through: Option<&str>, packets: u64) -> Result<Self, RpcError> {
        let next = after
            .map(|id| decimal(id, "packet cursor"))
            .transpose()?
            .unwrap_or(0);
        let snapshot = through
            .map(|id| decimal(id, "snapshot endpoint"))
            .transpose()?
            .unwrap_or(packets);
        if next > snapshot || snapshot > packets {
            return Err(RpcError::invalid(
                "packet cursor is outside the available snapshot",
            ));
        }
        Ok(Self {
            next,
            snapshot,
            scan_end: next.saturating_add(MAX_SCAN_ROWS).min(snapshot),
            deadline: Instant::now() + SCAN_TIME_BUDGET,
            raw_bytes: 0,
        })
    }

    fn can_continue(&self) -> bool {
        self.next < self.scan_end
            && self.raw_bytes < MAX_RAW_SCAN_BYTES
            && Instant::now() < self.deadline
    }

    fn continuation(&self) -> Option<String> {
        (self.next < self.snapshot).then(|| self.next.to_string())
    }
}

fn rows(args: RowsArgs, path: &Path, session: &Session) -> Result<Value, RpcError> {
    let limit = bounded(args.limit, MAX_ROWS)?;
    let mut scan = Scan::new(
        args.after_id.as_deref(),
        args.through_id.as_deref(),
        session.packets,
    )?;
    let start = args
        .start_ns
        .as_deref()
        .map(|value| decimal(value, "start time"))
        .transpose()?
        .unwrap_or(i128::MIN);
    let end = args
        .end_ns
        .as_deref()
        .map(|value| decimal(value, "end time"))
        .transpose()?
        .unwrap_or(i128::MAX);
    validate_range(start, end)?;
    let filter = Filter::new(args.filter)?;
    let mut rows = Vec::with_capacity(limit);
    if scan.next < scan.snapshot {
        let mut reader = Reader::open(path, scan.snapshot)?;
        while rows.len() < limit && scan.can_continue() {
            let index = scan.next;
            scan.next += 1;
            let time = i128::from(reader.timestamp(index)?);
            if !(start..end).contains(&time) {
                continue;
            }
            let record = reader.packet(index)?;
            scan.raw_bytes += record.data.len();
            let (_, row) = decode(record)?;
            if filter.matches(&row) {
                rows.push(row);
            }
        }
    }
    Ok(
        json!({"rows": rows, "next_after_id": scan.continuation(), "snapshot_last_id": scan.snapshot.to_string()}),
    )
}

fn buckets(args: BucketsArgs, path: &Path, session: &Session) -> Result<Value, RpcError> {
    let mut scan = Scan::new(
        args.after_id.as_deref(),
        args.through_id.as_deref(),
        session.packets,
    )?;
    let start = decimal::<i128>(&args.start_ns, "start time")?;
    let end = decimal::<i128>(&args.end_ns, "end time")?;
    let width = decimal::<i128>(&args.width_ns, "width")?;
    validate_range(start, end)?;
    if width <= 0 {
        return Err(RpcError::invalid("bucket width must be positive"));
    }
    let span = end
        .checked_sub(start)
        .ok_or_else(|| RpcError::invalid("bucket interval is too large"))?;
    let bucket_count = (span - 1) / width + 1;
    if bucket_count > MAX_BUCKETS as i128 {
        return Err(RpcError::invalid("too many time buckets"));
    }
    let filter = Filter::new(args.filter)?;
    let mut counts = vec![0u32; bucket_count as usize];
    if scan.next < scan.snapshot {
        let mut reader = Reader::open(path, scan.snapshot)?;
        while scan.can_continue() {
            let index = scan.next;
            scan.next += 1;
            let time = i128::from(reader.timestamp(index)?);
            if !(start..end).contains(&time) {
                continue;
            }
            if !filter.is_empty() {
                let record = reader.packet(index)?;
                scan.raw_bytes += record.data.len();
                let (_, row) = decode(record)?;
                if !filter.matches(&row) {
                    continue;
                }
            }
            counts[((time - start) / width) as usize] += 1;
        }
    }
    let buckets: Vec<_> = counts
        .into_iter()
        .enumerate()
        .filter_map(|(index, count)| {
            (count > 0).then(
                || json!({"start_ns": (start + width * index as i128).to_string(), "count": count}),
            )
        })
        .collect();
    Ok(
        json!({"buckets": buckets, "next_after_id": scan.continuation(), "snapshot_last_id": scan.snapshot.to_string()}),
    )
}

fn range_buckets(
    args: RangeBucketsArgs,
    path: &Path,
    session: &Session,
) -> Result<Value, RpcError> {
    let snapshot = range_snapshot(args.through_id.as_deref(), session.packets)?;
    let mut cursor = args
        .after_id
        .as_deref()
        .map(|id| decimal(id, "packet cursor"))
        .transpose()?
        .unwrap_or(0);
    if cursor > snapshot {
        return Err(RpcError::invalid(
            "packet cursor is outside the available snapshot",
        ));
    }
    let start = decimal::<i128>(&args.start_ns, "start time")?;
    let end = decimal::<i128>(&args.end_ns, "end time")?;
    let width = decimal::<i128>(&args.width_ns, "width")?;
    validate_range(start, end)?;
    if width <= 0 {
        return Err(RpcError::invalid("bucket width must be positive"));
    }
    let span = end
        .checked_sub(start)
        .ok_or_else(|| RpcError::invalid("bucket interval is too large"))?;
    let bucket_count = (span - 1) / width + 1;
    if bucket_count > MAX_BUCKETS as i128 {
        return Err(RpcError::invalid("too many time buckets"));
    }
    let include_protocols = args.include_protocols;
    let filter = Filter::new(args.filter)?;
    let mut counts = vec![0u64; bucket_count as usize];
    let mut protocol_counts = include_protocols
        .then(|| vec![std::collections::BTreeMap::<String, u64>::new(); bucket_count as usize]);
    let deadline = Instant::now() + RANGE_TIME_BUDGET;
    let mut scanned = 0u64;
    let mut raw_bytes = 0usize;
    let max_index_entries = MAX_RANGE_INDEX_ENTRIES.min(MAX_RANGE_INDEX_BYTES / 32);
    if cursor < snapshot {
        let mut reader = Reader::open(path, snapshot)?;
        let mut pages = 0usize;
        while cursor < snapshot
            && scanned < max_index_entries
            && (pages == 0 || Instant::now() < deadline)
        {
            let page_limit = (snapshot - cursor)
                .min(max_index_entries - scanned)
                .min(RANGE_INDEX_PAGE as u64) as usize;
            let page = reader.index_page(cursor, page_limit)?;
            if page.is_empty() {
                break;
            }
            pages += 1;
            let page_min = page.iter().map(|entry| entry.timestamp_ns).min().unwrap();
            let page_max = page.iter().map(|entry| entry.timestamp_ns).max().unwrap();
            if i128::from(page_max) >= start && i128::from(page_min) < end {
                let mut stopped = false;
                for indexed in &page {
                    let time = i128::from(indexed.timestamp_ns);
                    if !(start..end).contains(&time) {
                        cursor += 1;
                        scanned += 1;
                        continue;
                    }
                    if (include_protocols || !filter.is_empty())
                        && raw_bytes.saturating_add(indexed.captured_len as usize)
                            > MAX_RANGE_RAW_BYTES
                    {
                        stopped = true;
                        break;
                    }
                    let mut protocol = None;
                    let keep = if include_protocols || !filter.is_empty() {
                        let record = reader.packet_from_index(*indexed)?;
                        raw_bytes = raw_bytes.saturating_add(record.data.len());
                        let (packet, row) = decode(record)?;
                        let keep = filter.matches(&row);
                        if include_protocols && keep {
                            protocol = Some(packet.protocol);
                        }
                        keep
                    } else {
                        true
                    };
                    if keep {
                        let index = ((time - start) / width) as usize;
                        counts[index] = counts[index].checked_add(1).ok_or_else(|| {
                            RpcError::new("storage_error", "bucket count overflow")
                        })?;
                        if let Some(protocol_counts) = &mut protocol_counts {
                            let name = protocol.expect("decoded matched packet has protocol");
                            let count = protocol_counts[index].entry(name).or_default();
                            *count = count.checked_add(1).ok_or_else(|| {
                                RpcError::new("storage_error", "protocol count overflow")
                            })?;
                        }
                    }
                    cursor += 1;
                    scanned += 1;
                }
                if stopped {
                    break;
                }
            } else {
                cursor += page.len() as u64;
                scanned += page.len() as u64;
            }
            if raw_bytes >= MAX_RANGE_RAW_BYTES {
                break;
            }
        }
    }
    let buckets: Vec<_> = counts
        .into_iter()
        .enumerate()
        .filter_map(|(index, count)| {
            (count > 0).then(|| {
                let mut bucket = json!({"start_ns": (start + width * index as i128).to_string(), "count": count});
                if let Some(protocol_counts) = &protocol_counts {
                    bucket["protocol_counts"] = json!(protocol_counts[index]);
                }
                bucket
            })
        })
        .collect();
    Ok(json!({
        "buckets": buckets,
        "next_after_id": (cursor < snapshot).then(|| cursor.to_string()),
        "snapshot_last_id": snapshot.to_string(),
    }))
}

fn range_rows(args: RangeRowsArgs, path: &Path, session: &Session) -> Result<Value, RpcError> {
    let limit = bounded(args.limit, MAX_RANGE_ROWS)?;
    let snapshot = range_snapshot(args.through_id.as_deref(), session.packets)?;
    let mut before_id = args
        .before_id
        .as_deref()
        .map(|id| decimal(id, "packet cursor"))
        .transpose()?
        .unwrap_or_else(|| snapshot.saturating_add(1));
    if before_id == 0 || before_id > snapshot.saturating_add(1) {
        return Err(RpcError::invalid(
            "packet cursor is outside the available snapshot",
        ));
    }
    let start = decimal::<i128>(&args.start_ns, "start time")?;
    let end = decimal::<i128>(&args.end_ns, "end time")?;
    validate_range(start, end)?;
    let filter = Filter::new(args.filter)?;
    let mut rows = Vec::with_capacity(limit);
    let deadline = Instant::now() + RANGE_TIME_BUDGET;
    let mut scanned = 0u64;
    let mut raw_bytes = 0usize;
    let max_index_entries = MAX_RANGE_INDEX_ENTRIES.min(MAX_RANGE_INDEX_BYTES / 32);
    if before_id > 1 && snapshot > 0 {
        let mut reader = Reader::open(path, snapshot)?;
        let mut pages = 0usize;
        while before_id > 1
            && rows.len() < limit
            && scanned < max_index_entries
            && (pages == 0 || Instant::now() < deadline)
        {
            let last_ordinal = before_id - 2;
            let aligned_start = (last_ordinal / RANGE_INDEX_PAGE as u64) * RANGE_INDEX_PAGE as u64;
            let available = last_ordinal - aligned_start + 1;
            let page_len = available
                .min(max_index_entries - scanned)
                .min(RANGE_INDEX_PAGE as u64) as usize;
            let page_start = last_ordinal + 1 - page_len as u64;
            let page = reader.index_page(page_start, page_len)?;
            if page.is_empty() {
                break;
            }
            pages += 1;
            let page_min = page.iter().map(|entry| entry.timestamp_ns).min().unwrap();
            let page_max = page.iter().map(|entry| entry.timestamp_ns).max().unwrap();
            if i128::from(page_max) < start || i128::from(page_min) >= end {
                before_id = page_start + 1;
                scanned += page.len() as u64;
                continue;
            }
            let mut stopped = false;
            for indexed in page.iter().rev() {
                if indexed.id + 1 >= before_id {
                    continue;
                }
                let time = i128::from(indexed.timestamp_ns);
                if (start..end).contains(&time) {
                    if raw_bytes.saturating_add(indexed.captured_len as usize) > MAX_RANGE_RAW_BYTES
                    {
                        stopped = true;
                        break;
                    }
                    let record = reader.packet_from_index(*indexed)?;
                    raw_bytes = raw_bytes.saturating_add(record.data.len());
                    let (_, row) = decode(record)?;
                    if filter.matches(&row) {
                        rows.push(row);
                    }
                }
                before_id = indexed.id + 1;
                scanned += 1;
                if rows.len() >= limit || scanned >= max_index_entries {
                    stopped = true;
                    break;
                }
            }
            if stopped || raw_bytes >= MAX_RANGE_RAW_BYTES {
                break;
            }
        }
    }
    Ok(json!({
        "rows": rows,
        "next_before_id": (before_id > 1).then(|| before_id.to_string()),
        "snapshot_last_id": snapshot.to_string(),
    }))
}

fn range_snapshot(through: Option<&str>, packets: u64) -> Result<u64, RpcError> {
    let snapshot = through
        .map(|id| decimal(id, "snapshot endpoint"))
        .transpose()?
        .unwrap_or(packets);
    if snapshot > packets {
        return Err(RpcError::invalid(
            "snapshot endpoint is outside the available data",
        ));
    }
    Ok(snapshot)
}

fn validate_range(start: i128, end: i128) -> Result<(), RpcError> {
    if end <= start {
        return Err(RpcError::invalid("time range must have start < end"));
    }
    Ok(())
}

fn packet(args: PacketArgs, path: &Path, session: &Session) -> Result<Value, RpcError> {
    let id = decimal::<u64>(&args.packet_id, "packet ID")?;
    if id == 0 || id > session.packets {
        return Err(RpcError::new("not_found", "packet not found"));
    }
    let record = Reader::open(path, session.packets)?.packet(id - 1)?;
    let (packet, row) = decode(record)?;
    let fields: Vec<_> = packet
        .fields
        .iter()
        .take(MAX_FIELDS)
        .map(|field| {
            json!({
                "name": field.name,
                "offset": field.offset,
                "len": field.len,
                "hex": hex(field_bytes(&packet.data, field).unwrap_or_default()),
            })
        })
        .collect();
    Ok(json!({
        "row": row, "raw_hex": hex(&packet.data), "fields": fields,
        "truncated_fields": packet.fields.len() > MAX_FIELDS
    }))
}

/// Return original committed Ethernet records in ordinal order. `after_id` is
/// an exclusive zero-based ordinal cursor; `through_id` is the exclusive fixed
/// snapshot count (matching rows/buckets). Returned `packet_id`s remain the
/// established one-based UI IDs. The byte guard includes JSON encoding and a
/// conservative allowance for the v1 response envelope and request ID.
fn frames(args: FramesArgs, path: &Path, session: &Session) -> Result<Value, RpcError> {
    let limit = bounded(args.limit, MAX_FRAMES)?;
    let mut scan = Scan::new(
        args.after_id.as_deref(),
        args.through_id.as_deref(),
        session.packets,
    )?;
    let mut frames = Vec::with_capacity(limit);
    let mut encoded_bytes = 0usize;
    if scan.next < scan.snapshot {
        let mut reader = Reader::open(path, scan.snapshot)?;
        while frames.len() < limit && scan.next < scan.snapshot {
            let record = reader.packet(scan.next)?;
            let encoded = json!({
                "packet_id": (record.id + 1).to_string(),
                "time_ns": record.timestamp_ns.to_string(),
                "linktype": 1,
                "captured_len": record.data.len(),
                "original_len": record.original_len,
                "raw_hex": hex(&record.data),
            });
            let frame_bytes = serde_json::to_vec(&encoded)
                .map_err(|error| RpcError::new("storage_error", error))?
                .len();
            let next_encoded_bytes = encoded_bytes
                .checked_add(frame_bytes)
                .and_then(|bytes| bytes.checked_add(if frames.is_empty() { 0 } else { 1 }))
                .ok_or_else(|| RpcError::new("storage_error", "frames response size overflow"))?;
            // The frames are counted once as encoded JSON. Reserve 512 bytes
            // for result metadata, the v1 envelope, and the request ID.
            if next_encoded_bytes
                .checked_add(FRAME_RESPONSE_OVERHEAD)
                .map_or(true, |bytes| bytes >= crate::wire::MAX_RESPONSE)
            {
                break;
            }
            encoded_bytes = next_encoded_bytes;
            frames.push(encoded);
            scan.next = record.id + 1;
        }
    }
    Ok(json!({
        "frames": frames,
        "next_after_id": (scan.next < scan.snapshot).then(|| scan.next.to_string()),
        "snapshot_last_id": scan.snapshot.to_string(),
    }))
}

fn segment_file(path: &Path, id: u32, session: &Session) -> Result<(File, u64), RpcError> {
    if id == 0 || u64::from(id) > session.sealed_segments {
        return Err(RpcError::new("not_found", "sealed segment not found"));
    }
    Reader::open(path, session.packets)?
        .segment(u64::from(id) - 1)
        .map_err(Into::into)
}

fn segments(args: SegmentsArgs, path: &Path, session: &Session) -> Result<Value, RpcError> {
    let limit = bounded(args.limit, MAX_SEGMENTS)?;
    let after = args.after_segment.unwrap_or(0);
    let end = u64::from(after)
        .saturating_add(limit as u64)
        .min(session.sealed_segments);
    let mut segments = Vec::new();
    for id in u64::from(after) + 1..=end {
        let id = u32::try_from(id)
            .map_err(|_| RpcError::new("storage_error", "segment ID exceeds supported range"))?;
        let (_, bytes) = segment_file(path, id, session)?;
        segments.push(json!({"segment": id, "bytes": bytes.to_string(), "format": "pcap"}));
    }
    let next = (end < session.sealed_segments).then_some(end);
    Ok(json!({"segments": segments, "next_after_segment": next}))
}

fn export_chunk(args: ChunkArgs, path: &Path, session: &Session) -> Result<Value, RpcError> {
    let limit = bounded(args.limit, MAX_CHUNK)?;
    let offset = args
        .offset
        .as_deref()
        .map(|offset| decimal::<u64>(offset, "export offset"))
        .transpose()?
        .unwrap_or(0);
    let (mut file, length) = segment_file(path, args.segment, session)?;
    if offset > length {
        return Err(RpcError::invalid("export offset exceeds segment length"));
    }
    file.seek(SeekFrom::Start(offset))?;
    let count = (length - offset).min(limit as u64) as usize;
    let mut bytes = vec![0u8; count];
    file.read_exact(&mut bytes)?;
    let next = offset + count as u64;
    Ok(
        json!({"offset": offset.to_string(), "next_offset": (next < length).then(|| next.to_string()), "bytes_hex": hex(&bytes)}),
    )
}

#[derive(Serialize)]
struct Row {
    packet_id: String,
    time_ns: String,
    linktype: u32,
    captured_len: usize,
    original_len: u32,
    protocol: String,
    summary: String,
    source_mac: Option<String>,
    destination_mac: Option<String>,
    source_ip: Option<String>,
    destination_ip: Option<String>,
}

fn decode(record: Record) -> Result<(Packet, Row), RpcError> {
    let mut capture = Capture::from_observations(
        vec![Observation {
            timestamp_ticks: Some(record.timestamp_ns),
            ticks_per_second: Some(1_000_000_000),
            timestamp_offset_seconds: Some(0),
            interface_id: 0,
            section: 0,
            linktype: 1,
            original_len: record.original_len,
            data: record.data,
        }],
        SourceMetadata {
            backend: "linux-af-packet".into(),
            interface: None,
            clock: None,
        },
        StopReason::Completed,
        Knowledge::Unknown,
        Knowledge::Unknown,
    )
    .map_err(|error| RpcError::new("storage_error", error))?;
    let packet = capture
        .packets
        .pop()
        .ok_or_else(|| RpcError::new("storage_error", "decoded frame missing"))?;
    let find = |name: &str| {
        packet
            .fields
            .iter()
            .find(|field| field.name == name)
            .and_then(|field| field_bytes(&packet.data, field))
    };
    let mac = |name| {
        find(name)
            .and_then(|bytes| <&[u8; 6]>::try_from(bytes).ok())
            .map(mac_text)
    };
    let ip = |names: &[&str]| {
        names.iter().find_map(|name| match find(name)? {
            value if value.len() == 4 => <[u8; 4]>::try_from(value)
                .ok()
                .map(|bytes| Ipv4Addr::from(bytes).to_string()),
            value if value.len() == 16 => <[u8; 16]>::try_from(value)
                .ok()
                .map(|bytes| Ipv6Addr::from(bytes).to_string()),
            _ => None,
        })
    };
    let row = Row {
        packet_id: (record.id + 1).to_string(),
        time_ns: record.timestamp_ns.to_string(),
        linktype: packet.linktype,
        captured_len: packet.data.len(),
        original_len: packet.original_len,
        protocol: packet.protocol.chars().take(64).collect(),
        summary: packet.summary.chars().take(256).collect(),
        source_mac: mac("Ethernet source"),
        destination_mac: mac("Ethernet destination"),
        source_ip: ip(&["IPv4 source", "IPv6 source"]),
        destination_ip: ip(&["IPv4 destination", "IPv6 destination"]),
    };
    Ok((packet, row))
}

fn field_bytes<'a>(data: &'a [u8], field: &Field) -> Option<&'a [u8]> {
    data.get(field.offset..field.offset.checked_add(field.len)?)
}

fn hex(data: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut string = String::with_capacity(data.len() * 2);
    for byte in data {
        string.push(DIGITS[(byte >> 4) as usize] as char);
        string.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    string
}
