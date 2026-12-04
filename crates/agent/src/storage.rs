//! Bounded, single-writer capture storage. Each segment is an ordinary
//! nanosecond-resolution Ethernet PCAP; `index` contains fixed 32-byte entries.
//! IDs are zero-based index ordinals and remain stable after reopening.
//!
//! The caller must serialize all writers and account for external exports in
//! their destination budget. No files are ever rolled over or deleted here.
use std::{
    fs::{self, File, OpenOptions},
    io::{self, BufReader, Read, Seek, SeekFrom, Write},
    os::unix::fs::FileExt,
    path::{Path, PathBuf},
};

const ENTRY: u64 = 32;
const HEADER: u64 = 24;
const MAX_FRAME: usize = 65_535;
#[cfg(all(test, target_os = "linux"))]
pub(crate) static TEST_FAIL_INDEX_SYNC: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
#[cfg(test)]
const MAX_SCAN: u64 = 4096;
#[cfg(test)]
const MAX_PAGE: usize = 256;

#[derive(Debug)]
pub enum StoreError {
    Io(io::Error),
    Quota,
    Invalid(&'static str),
}
impl From<io::Error> for StoreError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}
impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "{e}"),
            Self::Quota => write!(f, "capture disk quota reached"),
            Self::Invalid(s) => write!(f, "{s}"),
        }
    }
}
impl std::error::Error for StoreError {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub id: u64,
    pub timestamp_ns: u64,
    pub original_len: u32,
    pub data: Vec<u8>,
}
#[cfg(test)]
#[derive(Debug)]
struct Page {
    pub records: Vec<Record>,
    pub next: Option<u64>,
}
#[cfg(test)]
#[derive(Debug)]
struct Buckets {
    pub counts: Vec<u64>,
    pub next: Option<u64>,
}
#[derive(Clone, Copy)]
struct Entry {
    segment: u64,
    offset: u64,
    timestamp_ns: u64,
    caplen: u32,
    origlen: u32,
}

#[derive(Clone, Copy)]
pub(crate) struct IndexedRecord {
    pub(crate) id: u64,
    pub(crate) timestamp_ns: u64,
    pub(crate) captured_len: u32,
    entry: Entry,
}
impl Entry {
    fn encode(self) -> [u8; 32] {
        let mut b = [0; 32];
        b[0..8].copy_from_slice(&self.segment.to_le_bytes());
        b[8..16].copy_from_slice(&self.offset.to_le_bytes());
        b[16..24].copy_from_slice(&self.timestamp_ns.to_le_bytes());
        b[24..28].copy_from_slice(&self.caplen.to_le_bytes());
        b[28..32].copy_from_slice(&self.origlen.to_le_bytes());
        b
    }
    fn decode(b: [u8; 32]) -> Self {
        Self {
            segment: u64::from_le_bytes(b[0..8].try_into().unwrap()),
            offset: u64::from_le_bytes(b[8..16].try_into().unwrap()),
            timestamp_ns: u64::from_le_bytes(b[16..24].try_into().unwrap()),
            caplen: u32::from_le_bytes(b[24..28].try_into().unwrap()),
            origlen: u32::from_le_bytes(b[28..32].try_into().unwrap()),
        }
    }
}
fn directory_bytes(path: &Path) -> Result<u64, StoreError> {
    let mut sum = 0u64;
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        let ty = entry.file_type()?;
        if !ty.is_file() {
            return Err(StoreError::Invalid(
                "unexpected non-file in capture directory",
            ));
        }
        sum = sum
            .checked_add(entry.metadata()?.len())
            .ok_or(StoreError::Invalid("size overflow"))?;
    }
    Ok(sum)
}
fn segment_path(dir: &Path, n: u64) -> PathBuf {
    dir.join(format!("segment-{n:016x}.pcap"))
}

// The index is authoritative, but a complete entry is not necessarily a
// valid entry after an interrupted or failed write. Validate every locator
// and packet header without reading packet bodies into memory. Unindexed raw
// tails remain untouched. Segment IDs can skip orphaned segments.
fn validate_prefix(dir: &Path, index: &File, count: u64) -> Result<(), StoreError> {
    let mut entries = BufReader::new(index.try_clone()?);
    entries.seek(SeekFrom::Start(0))?;
    let mut current: Option<(u64, File, u64, u64)> = None;
    for _ in 0..count {
        let mut bytes = [0; 32];
        entries.read_exact(&mut bytes)?;
        let e = Entry::decode(bytes);
        if e.caplen as usize > MAX_FRAME || e.caplen > e.origlen {
            return Err(StoreError::Invalid("corrupt index length"));
        }
        if current.as_ref().map(|x| x.0) != Some(e.segment) {
            if current.as_ref().is_some_and(|x| e.segment <= x.0) || e.offset != HEADER {
                return Err(StoreError::Invalid("corrupt index segment order"));
            }
            let mut file = File::open(segment_path(dir, e.segment))?;
            let len = file.metadata()?.len();
            let mut h = [0; 24];
            file.read_exact(&mut h)?;
            if h != header() {
                return Err(StoreError::Invalid("invalid segment header"));
            }
            current = Some((e.segment, file, len, HEADER));
        }
        let (_, file, len, next) = current.as_mut().unwrap();
        let end = e
            .offset
            .checked_add(16 + u64::from(e.caplen))
            .ok_or(StoreError::Invalid("corrupt index offset"))?;
        if e.offset != *next || end > *len {
            return Err(StoreError::Invalid(
                "index points outside committed packet prefix",
            ));
        }
        file.seek(SeekFrom::Start(e.offset))?;
        let mut p = [0u8; 16];
        file.read_exact(&mut p)?;
        let sec = u32::from_le_bytes(p[0..4].try_into().unwrap()) as u64;
        let sub = u32::from_le_bytes(p[4..8].try_into().unwrap()) as u64;
        let cap = u32::from_le_bytes(p[8..12].try_into().unwrap());
        let orig = u32::from_le_bytes(p[12..16].try_into().unwrap());
        if sub >= 1_000_000_000
            || sec * 1_000_000_000 + sub != e.timestamp_ns
            || cap != e.caplen
            || orig != e.origlen
        {
            return Err(StoreError::Invalid("index and packet disagree"));
        }
        *next = end;
    }
    Ok(())
}

fn sync_dir(dir: &Path) -> Result<(), StoreError> {
    File::open(dir)?.sync_all()?;
    Ok(())
}
fn header() -> [u8; 24] {
    let mut h = [0u8; 24];
    h[0..4].copy_from_slice(&[0x4d, 0x3c, 0xb2, 0xa1]);
    h[4..6].copy_from_slice(&2u16.to_le_bytes());
    h[6..8].copy_from_slice(&4u16.to_le_bytes());
    h[16..20].copy_from_slice(&(MAX_FRAME as u32).to_le_bytes());
    h[20..24].copy_from_slice(&1u32.to_le_bytes());
    h
}

pub struct Store {
    dir: PathBuf,
    index: File,
    quota: u64,
    segment_limit: u64,
    count: u64,
    segment: u64,
    active: Option<File>,
    active_len: u64,
    used: u64,
    sealed: u64,
    pending: Vec<Entry>,
    #[cfg(test)]
    fault: Option<u8>,
}
impl Store {
    /// Create an empty session, or reopen an existing one. Segment sizes and quota
    /// include the index and every regular file in this directory. This requires
    /// exclusive application-level ownership of the session directory.
    pub fn open(dir: impl AsRef<Path>, quota: u64, segment_limit: u64) -> Result<Self, StoreError> {
        let dir = dir.as_ref().to_path_buf();
        let new_dir = !dir.exists();
        fs::create_dir_all(&dir)?;
        if new_dir {
            if let Some(parent) = dir.parent() {
                sync_dir(parent)?;
            }
        }
        if segment_limit < HEADER + 16 || quota < HEADER + ENTRY + 16 {
            return Err(StoreError::Invalid("quota or segment limit too small"));
        }
        let mut used = directory_bytes(&dir)?;
        let index_path = dir.join("index");
        let new_index = !index_path.exists();
        if new_index {
            for entry in fs::read_dir(&dir)? {
                if entry?.file_name().to_string_lossy().starts_with("segment-") {
                    return Err(StoreError::Invalid("segments exist without index"));
                }
            }
        }
        let index = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .open(index_path)?;
        if new_index {
            index.sync_all()?;
            sync_dir(&dir)?;
        }
        let len = index.metadata()?.len();
        let count = len / ENTRY;
        validate_prefix(&dir, &index, count)?;
        // A process may die while writing the last fixed-size index entry. Only
        // whole entries are committed. No capture data is discarded on recovery.
        if len % ENTRY != 0 {
            index.set_len(len - len % ENTRY)?;
            index.sync_all()?;
            used -= len % ENTRY;
        }
        let mut highest = None;
        for item in fs::read_dir(&dir)? {
            let name = item?.file_name();
            let name = name.to_string_lossy();
            if let Some(hex) = name
                .strip_prefix("segment-")
                .and_then(|s| s.strip_suffix(".pcap"))
            {
                if hex.len() == 16 {
                    if let Ok(n) = u64::from_str_radix(hex, 16) {
                        highest = Some(highest.map_or(n, |h: u64| h.max(n)));
                    }
                }
            }
        }
        // Always begin a fresh segment after reopen: unindexed tail bytes from an
        // interrupted write remain intact and charged to the quota.
        let segment = match highest {
            Some(n) => n
                .checked_add(1)
                .ok_or(StoreError::Invalid("segment id overflow"))?,
            None => 0,
        };
        let sealed = if count == 0 {
            0
        } else {
            read_entry(&index, count, count - 1)?
                .segment
                .checked_add(1)
                .ok_or(StoreError::Invalid("segment id overflow"))?
        };
        Ok(Self {
            dir,
            index,
            quota,
            segment_limit,
            count,
            segment,
            active: None,
            active_len: 0,
            used,
            sealed,
            pending: Vec::new(),
            #[cfg(test)]
            fault: None,
        })
    }
    pub fn count(&self) -> u64 {
        self.count
    }
    pub fn used_bytes(&self) -> u64 {
        self.used
    }
    pub fn sealed_segments(&self) -> u64 {
        self.sealed
    }

    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    pub fn would_rotate(&self, len: usize) -> bool {
        self.active.is_some()
            && self.active_len.saturating_add(16 + len as u64) > self.segment_limit
    }

    /// Commit raw bytes before publishing any buffered index entries.
    /// On error the caller must stop and never retry on this Store.
    pub fn commit(&mut self) -> Result<(), StoreError> {
        if self.pending.is_empty() {
            return Ok(());
        }
        #[cfg(test)]
        if self.fault == Some(1) {
            return Err(StoreError::Io(io::Error::other(
                "injected data sync failure",
            )));
        }
        self.active
            .as_mut()
            .ok_or(StoreError::Invalid("missing active segment"))?
            .sync_data()?;
        self.index.seek(SeekFrom::Start(self.count * ENTRY))?;
        let mut encoded = Vec::with_capacity(self.pending.len() * ENTRY as usize);
        for entry in &self.pending {
            encoded.extend_from_slice(&entry.encode());
        }
        self.index.write_all(&encoded)?;
        #[cfg(all(test, target_os = "linux"))]
        if TEST_FAIL_INDEX_SYNC.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(StoreError::Io(io::Error::other(
                "injected index sync failure",
            )));
        }
        #[cfg(test)]
        if self.fault == Some(2) {
            return Err(StoreError::Io(io::Error::other(
                "injected index sync failure",
            )));
        }
        self.index.sync_data()?;
        self.count += self.pending.len() as u64;
        self.pending.clear();
        Ok(())
    }

    pub fn seal(&mut self) -> Result<(), StoreError> {
        self.commit()?;
        if let Some(active) = self.active.take() {
            active.sync_data()?;
        }
        self.index.sync_data()?;
        self.used = directory_bytes(&self.dir)?;
        if self.count != 0 {
            self.sealed = read_entry(&self.index, self.count, self.count - 1)?
                .segment
                .checked_add(1)
                .ok_or(StoreError::Invalid("segment id overflow"))?;
        }
        Ok(())
    }

    /// On success the packet and its index entry have both been synced. A write
    /// failure must cause the caller to stop capturing and reopen before reuse.
    pub fn append(
        &mut self,
        timestamp_ns: u64,
        original_len: u32,
        data: &[u8],
    ) -> Result<u64, StoreError> {
        self.append_buffered(timestamp_ns, original_len, data)?;
        self.commit()?;
        Ok(self.count - 1)
    }

    pub fn append_buffered(
        &mut self,
        timestamp_ns: u64,
        original_len: u32,
        data: &[u8],
    ) -> Result<(), StoreError> {
        if data.len() > MAX_FRAME || data.len() > original_len as usize {
            return Err(StoreError::Invalid("invalid captured length"));
        }
        let sec = timestamp_ns / 1_000_000_000;
        if sec > u32::MAX as u64 {
            return Err(StoreError::Invalid("timestamp outside PCAP range"));
        }
        let packet = 16u64 + data.len() as u64;
        if HEADER + packet > self.segment_limit {
            return Err(StoreError::Invalid("packet exceeds segment limit"));
        }
        let new_segment = self.active.is_none() || self.active_len + packet > self.segment_limit;
        if new_segment && !self.pending.is_empty() {
            return Err(StoreError::Invalid(
                "commit pending records before segment rotation",
            ));
        }
        let extra = packet + ENTRY + if new_segment { HEADER } else { 0 };
        if self
            .used
            .checked_add(extra)
            .filter(|n| *n <= self.quota)
            .is_none()
        {
            return Err(StoreError::Quota);
        }
        if new_segment {
            if self.active.is_some() {
                self.segment = self
                    .segment
                    .checked_add(1)
                    .ok_or(StoreError::Invalid("segment id overflow"))?;
                self.sealed = self.segment;
            }
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(segment_path(&self.dir, self.segment))?;
            f.write_all(&header())?;
            f.sync_all()?;
            // Publish the segment's directory entry before an index entry can
            // refer to it. No power-loss guarantee is inferred from this alone.
            sync_dir(&self.dir)?;
            self.active = Some(f);
            self.active_len = HEADER;
        }
        let offset = self.active_len;
        let mut ph = [0u8; 16];
        ph[0..4].copy_from_slice(&(sec as u32).to_le_bytes());
        ph[4..8].copy_from_slice(&((timestamp_ns % 1_000_000_000) as u32).to_le_bytes());
        ph[8..12].copy_from_slice(&(data.len() as u32).to_le_bytes());
        ph[12..16].copy_from_slice(&original_len.to_le_bytes());
        let f = self.active.as_mut().unwrap();
        f.write_all(&ph)?;
        f.write_all(data)?;
        let e = Entry {
            segment: self.segment,
            offset,
            timestamp_ns,
            caplen: data.len() as u32,
            origlen: original_len,
        };
        self.pending.push(e);
        self.active_len += packet;
        self.used += extra;
        Ok(())
    }
    #[cfg(test)]
    fn entry(&mut self, id: u64) -> Result<Entry, StoreError> {
        read_entry(&self.index, self.count, id)
    }

    #[cfg(test)]
    pub fn packet(&mut self, id: u64) -> Result<Record, StoreError> {
        Reader::open(&self.dir, self.count)?.packet(id)
    }
    /// Bounded scan, half-open time range, caller-supplied filter; use `next`
    /// until None. Filter receives only validated, on-demand packet bytes.
    #[cfg(test)]
    pub fn page<F: FnMut(&Record) -> bool>(
        &mut self,
        cursor: u64,
        start: u64,
        end: u64,
        limit: usize,
        mut filter: F,
    ) -> Result<Page, StoreError> {
        if start >= end || limit == 0 || limit > MAX_PAGE || cursor > self.count {
            return Err(StoreError::Invalid("invalid page request"));
        }
        let stop = cursor.saturating_add(MAX_SCAN).min(self.count);
        let mut i = cursor;
        let mut records = Vec::new();
        while i < stop && records.len() < limit {
            let e = self.entry(i)?;
            if e.timestamp_ns >= start && e.timestamp_ns < end {
                let r = self.packet(i)?;
                if filter(&r) {
                    records.push(r);
                }
            }
            i += 1;
        }
        Ok(Page {
            records,
            next: (i < self.count).then_some(i),
        })
    }
    /// Count a bounded batch into at most 1024 time buckets. Sum the returned
    /// arrays across continuations; timestamp order need not match arrival order.
    #[cfg(test)]
    pub fn buckets(
        &mut self,
        cursor: u64,
        start: u64,
        end: u64,
        width: u64,
    ) -> Result<Buckets, StoreError> {
        if start >= end || width == 0 || cursor > self.count {
            return Err(StoreError::Invalid("invalid bucket request"));
        }
        let n = (end - start - 1) / width + 1;
        if n > 1024 {
            return Err(StoreError::Invalid("too many buckets"));
        }
        let mut counts = vec![0; n as usize];
        let stop = cursor.saturating_add(MAX_SCAN).min(self.count);
        for id in cursor..stop {
            let t = self.entry(id)?.timestamp_ns;
            if t >= start && t < end {
                counts[((t - start) / width) as usize] += 1;
            }
        }
        Ok(Buckets {
            counts,
            next: (stop < self.count).then_some(stop),
        })
    }
}

fn read_entry(index: &File, count: u64, id: u64) -> Result<Entry, StoreError> {
    if id >= count {
        return Err(StoreError::Invalid("packet id outside snapshot"));
    }
    let offset = id
        .checked_mul(ENTRY)
        .ok_or(StoreError::Invalid("index offset overflow"))?;
    let mut bytes = [0; 32];
    index.read_exact_at(&mut bytes, offset)?;
    Ok(Entry::decode(bytes))
}

/// Read-only view of a previously published packet prefix. The writer may append
/// more records, but the view never observes beyond its fixed count.
pub struct Reader {
    dir: PathBuf,
    index: File,
    count: u64,
    active: Option<(u64, File)>,
}

impl Reader {
    pub fn open(dir: &Path, count: u64) -> Result<Self, StoreError> {
        let index = File::open(dir.join("index"))?;
        if count > index.metadata()?.len() / ENTRY {
            return Err(StoreError::Invalid(
                "published index is shorter than snapshot",
            ));
        }
        Ok(Self {
            dir: dir.to_path_buf(),
            index,
            count,
            active: None,
        })
    }

    pub fn timestamp(&self, id: u64) -> Result<u64, StoreError> {
        Ok(read_entry(&self.index, self.count, id)?.timestamp_ns)
    }

    /// Read a bounded, ordinal-aligned index page. The on-disk entry format is
    /// unchanged; callers may use returned timestamps to select packet bodies.
    pub(crate) fn index_page(
        &self,
        first: u64,
        limit: usize,
    ) -> Result<Vec<IndexedRecord>, StoreError> {
        const MAX_INDEX_PAGE: usize = 256;
        if limit == 0 || limit > MAX_INDEX_PAGE {
            return Err(StoreError::Invalid("invalid index page size"));
        }
        if first >= self.count {
            return if first == self.count {
                Ok(Vec::new())
            } else {
                Err(StoreError::Invalid("packet id outside snapshot"))
            };
        }
        let count = usize::try_from((self.count - first).min(limit as u64))
            .map_err(|_| StoreError::Invalid("index page length overflow"))?;
        let offset = first
            .checked_mul(ENTRY)
            .ok_or(StoreError::Invalid("index offset overflow"))?;
        let byte_len = count
            .checked_mul(ENTRY as usize)
            .ok_or(StoreError::Invalid("index page length overflow"))?;
        let mut bytes = vec![0u8; byte_len];
        self.index.read_exact_at(&mut bytes, offset)?;
        Ok(bytes
            .chunks_exact(ENTRY as usize)
            .enumerate()
            .map(|(offset, bytes)| {
                let entry = Entry::decode(bytes.try_into().expect("aligned index page"));
                IndexedRecord {
                    id: first + offset as u64,
                    timestamp_ns: entry.timestamp_ns,
                    captured_len: entry.caplen,
                    entry,
                }
            })
            .collect())
    }

    pub(crate) fn packet_from_index(
        &mut self,
        indexed: IndexedRecord,
    ) -> Result<Record, StoreError> {
        if indexed.id >= self.count {
            return Err(StoreError::Invalid("packet id outside snapshot"));
        }
        self.packet_entry(indexed.id, indexed.entry)
    }

    pub fn packet(&mut self, id: u64) -> Result<Record, StoreError> {
        let entry = read_entry(&self.index, self.count, id)?;
        self.packet_entry(id, entry)
    }

    fn packet_entry(&mut self, id: u64, entry: Entry) -> Result<Record, StoreError> {
        if entry.caplen as usize > MAX_FRAME
            || entry.caplen > entry.origlen
            || entry.offset < HEADER
        {
            return Err(StoreError::Invalid("corrupt index"));
        }
        if self.active.as_ref().map(|(segment, _)| *segment) != Some(entry.segment) {
            self.active = Some((entry.segment, self.open_segment(entry.segment)?));
        }
        let file = &self.active.as_ref().unwrap().1;
        let mut packet = [0u8; 16];
        file.read_exact_at(&mut packet, entry.offset)?;
        let sec = u32::from_le_bytes(packet[0..4].try_into().unwrap()) as u64;
        let sub = u32::from_le_bytes(packet[4..8].try_into().unwrap()) as u64;
        let cap = u32::from_le_bytes(packet[8..12].try_into().unwrap());
        let orig = u32::from_le_bytes(packet[12..16].try_into().unwrap());
        if sub >= 1_000_000_000
            || sec * 1_000_000_000 + sub != entry.timestamp_ns
            || cap != entry.caplen
            || orig != entry.origlen
        {
            return Err(StoreError::Invalid("index and packet disagree"));
        }
        let offset = entry
            .offset
            .checked_add(16)
            .ok_or(StoreError::Invalid("packet offset overflow"))?;
        let mut data = vec![0; cap as usize];
        file.read_exact_at(&mut data, offset)?;
        Ok(Record {
            id,
            timestamp_ns: entry.timestamp_ns,
            original_len: orig,
            data,
        })
    }

    /// Return the exact indexed prefix of a sealed file. Interrupted writes may
    /// have left additional raw bytes on disk. These remain preserved but are not exported.
    pub fn segment(&self, segment: u64) -> Result<(File, u64), StoreError> {
        let mut start = 0;
        let mut end = self.count;
        while start < end {
            let middle = start + (end - start) / 2;
            if read_entry(&self.index, self.count, middle)?.segment <= segment {
                start = middle + 1;
            } else {
                end = middle;
            }
        }
        if start == 0 {
            return Err(StoreError::Invalid("segment contains no indexed data"));
        }
        let last = read_entry(&self.index, self.count, start - 1)?;
        if last.segment != segment || last.caplen as usize > MAX_FRAME || last.caplen > last.origlen
        {
            return Err(StoreError::Invalid(
                "segment contains no valid indexed data",
            ));
        }
        let bytes = last
            .offset
            .checked_add(16 + u64::from(last.caplen))
            .ok_or(StoreError::Invalid("segment length overflow"))?;
        let file = self.open_segment(segment)?;
        if bytes > file.metadata()?.len() {
            return Err(StoreError::Invalid(
                "segment shorter than its committed prefix",
            ));
        }
        Ok((file, bytes))
    }

    fn open_segment(&self, segment: u64) -> Result<File, StoreError> {
        let file = File::open(segment_path(&self.dir, segment))?;
        let mut bytes = [0u8; HEADER as usize];
        file.read_exact_at(&mut bytes, 0)?;
        if bytes != header() {
            return Err(StoreError::Invalid("invalid segment header"));
        }
        Ok(file)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};
    static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);
    struct Temp(PathBuf);
    impl Temp {
        fn new() -> Self {
            let p = std::env::temp_dir().join(format!(
                "pa-storage-{}-{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos(),
                NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }
    #[test]
    fn segments_quota_and_reopen_preserve_packets() {
        let dir = Temp::new();
        let mut s = Store::open(&dir.0, 300, 48).unwrap();
        for n in 0..3u64 {
            assert_eq!(s.append(1_000_000_000 + n, 8, &[n as u8; 8]).unwrap(), n);
        }
        assert_eq!(s.used_bytes(), 240);
        assert!(matches!(
            s.append(2_000_000_000, 8, &[9; 8]),
            Err(StoreError::Quota)
        ));
        drop(s);
        let mut s = Store::open(&dir.0, 300, 48).unwrap();
        assert_eq!(s.count(), 3);
        assert_eq!(s.packet(1).unwrap().data, vec![1; 8]);
        assert_eq!(s.packet(2).unwrap().timestamp_ns, 1_000_000_002);
        let p = s
            .page(0, 1_000_000_000, 1_000_000_003, 1, |r| r.data[0] > 0)
            .unwrap();
        assert_eq!(p.records[0].id, 1);
        assert_eq!(p.next, Some(2));
        assert_eq!(
            s.buckets(0, 1_000_000_000, 1_000_000_003, 1)
                .unwrap()
                .counts,
            vec![1, 1, 1]
        );
        let raw = fs::read(segment_path(&dir.0, 0)).unwrap();
        assert_eq!(&raw[..24], &header());
        assert_eq!(&raw[40..], &[0; 8]);
    }

    #[test]
    fn interrupted_tail_is_charged_and_partial_index_discarded() {
        let dir = Temp::new();
        let mut s = Store::open(&dir.0, 1000, 200).unwrap();
        s.append(3, 4, &[1, 2, 3, 4]).unwrap();
        drop(s);
        OpenOptions::new()
            .append(true)
            .open(segment_path(&dir.0, 0))
            .unwrap()
            .write_all(&[7; 11])
            .unwrap();
        OpenOptions::new()
            .append(true)
            .open(dir.0.join("index"))
            .unwrap()
            .write_all(&[8; 5])
            .unwrap();
        let mut s = Store::open(&dir.0, 1000, 200).unwrap();
        assert_eq!(s.count(), 1);
        assert_eq!(s.used_bytes(), 87);
        assert_eq!(s.packet(0).unwrap().data, vec![1, 2, 3, 4]);
        assert_eq!(s.append(4, 1, &[9]).unwrap(), 1);
        assert!(segment_path(&dir.0, 1).exists());
    }

    #[test]
    fn buffered_records_are_not_visible_until_commit_and_rotation_is_guarded() {
        let dir = Temp::new();
        let mut s = Store::open(&dir.0, 1000, 68).unwrap();
        s.append_buffered(3, 4, &[1, 2, 3, 4]).unwrap();
        s.append_buffered(4, 4, &[5, 6, 7, 8]).unwrap();
        assert_eq!(s.count(), 0);
        assert_eq!(s.pending_count(), 2);
        assert!(s.would_rotate(4));
        assert!(s.append_buffered(5, 4, &[9; 4]).is_err());
        s.commit().unwrap();
        assert_eq!(s.count(), 2);
        s.append_buffered(5, 4, &[9; 4]).unwrap();
        s.seal().unwrap();
        assert_eq!(s.count(), 3);
        assert_eq!(s.sealed_segments(), 2);
        assert_eq!(s.packet(2).unwrap().data, vec![9; 4]);
        drop(s);
        assert_eq!(Store::open(&dir.0, 1000, 68).unwrap().count(), 3);
    }

    #[test]
    fn failed_index_commit_never_advances_committed_count() {
        let dir = Temp::new();
        let mut s = Store::open(&dir.0, 1000, 200).unwrap();
        s.append(1, 1, &[1]).unwrap();
        s.append_buffered(2, 1, &[2]).unwrap();
        s.index = File::open(dir.0.join("index")).unwrap();
        assert!(s.commit().is_err());
        assert_eq!(s.count(), 1);
        assert_eq!(s.pending_count(), 1);
        let mut reader = Reader::open(&dir.0, 1).unwrap();
        assert_eq!(reader.packet(0).unwrap().data, vec![1]);
        assert!(reader.packet(1).is_err());
    }

    #[test]
    fn interrupted_batch_tail_cannot_extend_checkpoint() {
        let dir = Temp::new();
        let mut s = Store::open(&dir.0, 1000, 200).unwrap();
        s.append(1, 1, &[1]).unwrap();
        s.append_buffered(2, 1, &[2]).unwrap();
        let pending = s.pending[0].encode();
        // Simulate partial index publication after raw data reached the file.
        s.index.seek(SeekFrom::End(0)).unwrap();
        s.index.write_all(&pending[..11]).unwrap();
        drop(s);
        let mut checkpoint = Reader::open(&dir.0, 1).unwrap();
        assert_eq!(checkpoint.packet(0).unwrap().data, vec![1]);
        assert!(checkpoint.packet(1).is_err());
        let (mut segment, len) = checkpoint.segment(0).unwrap();
        assert_eq!(len, HEADER + 17);
        let mut bytes = Vec::new();
        segment.take(len).read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes.len() as u64, len);
        assert!(fs::metadata(segment_path(&dir.0, 0)).unwrap().len() > len);
    }

    #[test]
    fn injected_sync_failures_never_promote_pending_entries() {
        for fault in [1, 2] {
            let dir = Temp::new();
            let mut s = Store::open(&dir.0, 1000, 200).unwrap();
            s.append(1, 1, &[1]).unwrap();
            s.append_buffered(2, 1, &[2]).unwrap();
            s.fault = Some(fault);
            assert!(s.commit().is_err());
            assert_eq!(s.count(), 1);
            assert_eq!(s.pending_count(), 1);
            drop(s);
            let mut reader = Reader::open(&dir.0, 1).unwrap();
            assert_eq!(reader.packet(0).unwrap().data, vec![1]);
            assert!(reader.packet(1).is_err());
        }
    }
    #[test]
    fn corrupt_index_is_not_returned_as_packet() {
        let dir = Temp::new();
        let mut s = Store::open(&dir.0, 1000, 200).unwrap();
        s.append(5, 1, &[1]).unwrap();
        drop(s);
        let mut f = OpenOptions::new()
            .write(true)
            .open(dir.0.join("index"))
            .unwrap();
        f.seek(SeekFrom::Start(24)).unwrap();
        f.write_all(&u32::MAX.to_le_bytes()).unwrap();
        drop(f);
        assert!(matches!(
            Store::open(&dir.0, 1000, 200),
            Err(StoreError::Invalid(_))
        ));
    }

    #[test]
    fn complete_mispointed_index_and_truncated_raw_fail_closed() {
        let dir = Temp::new();
        let mut s = Store::open(&dir.0, 1000, 200).unwrap();
        s.append(5, 2, &[1, 2]).unwrap();
        drop(s);
        // Simulate a full-sized, but not valid, publication after a crash.
        let mut index = OpenOptions::new()
            .append(true)
            .open(dir.0.join("index"))
            .unwrap();
        index
            .write_all(
                &Entry {
                    segment: 0,
                    offset: 999,
                    timestamp_ns: 6,
                    caplen: 1,
                    origlen: 1,
                }
                .encode(),
            )
            .unwrap();
        drop(index);
        assert!(matches!(
            Store::open(&dir.0, 1000, 200),
            Err(StoreError::Invalid(_))
        ));
        // Failed validation must not truncate a complete entry.
        assert_eq!(fs::metadata(dir.0.join("index")).unwrap().len(), 64);
        OpenOptions::new()
            .write(true)
            .open(dir.0.join("index"))
            .unwrap()
            .set_len(32)
            .unwrap();
        OpenOptions::new()
            .write(true)
            .open(segment_path(&dir.0, 0))
            .unwrap()
            .set_len(41)
            .unwrap();
        assert!(matches!(
            Store::open(&dir.0, 1000, 200),
            Err(StoreError::Invalid(_))
        ));
    }

    #[test]
    fn missing_index_never_silently_replaces_existing_capture() {
        let dir = Temp::new();
        let mut s = Store::open(&dir.0, 1000, 200).unwrap();
        s.append(1, 1, &[1]).unwrap();
        drop(s);
        fs::remove_file(dir.0.join("index")).unwrap();
        assert!(matches!(
            Store::open(&dir.0, 1000, 200),
            Err(StoreError::Invalid(_))
        ));
        assert!(!dir.0.join("index").exists());
    }

    #[test]
    #[ignore = "optional small synthetic per-packet sync timing"]
    fn small_sync_timing() {
        let dir = Temp::new();
        let mut s = Store::open(&dir.0, 2_000_000, 1_000_000).unwrap();
        let start = std::time::Instant::now();
        for i in 0..1000 {
            s.append(i, 128, &[7; 128]).unwrap();
        }
        eprintln!(
            "1000 packets x 128 bytes: {} logical bytes, {:?}",
            s.used_bytes(),
            start.elapsed()
        );
        drop(s);
        let start = std::time::Instant::now();
        let s = Store::open(&dir.0, 2_000_000, 1_000_000).unwrap();
        eprintln!("reopen {} packets: {:?}", s.count(), start.elapsed());
    }
}
