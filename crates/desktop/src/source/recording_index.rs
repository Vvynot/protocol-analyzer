//! Private spool frame locators. Offsets are never original PCAPNG offsets.
//! The owner writes raw bytes before append_batch; for durable publication it
//! must sync raw data first and call sync_data on this index afterwards.
use std::fs::File;
use std::io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

const MAGIC: &[u8; 8] = b"PAIDX001";
const VERSION: u32 = 1;
const HEADER: u64 = 80;
const STRIDE: u64 = 64;
const BUFFER: usize = 64 * 1024;
const PAGE_ROWS: usize = 64;

struct Reader {
    file: File,
    page: Option<Box<RowPage>>,
}

struct RowPage {
    first: usize,
    rows: usize,
    bytes: [u8; PAGE_ROWS * STRIDE as usize],
}

impl Reader {
    fn new(file: File) -> Self {
        Self { file, page: None }
    }

    fn get(&mut self, id: usize, known_rows: usize) -> io::Result<Record> {
        let page = self.page.get_or_insert_with(|| {
            Box::new(RowPage {
                first: 0,
                rows: 0,
                bytes: [0; PAGE_ROWS * STRIDE as usize],
            })
        });
        if id < page.first || id - page.first >= page.rows {
            let first = id / PAGE_ROWS * PAGE_ROWS;
            let rows = PAGE_ROWS.min(known_rows - first);
            page.rows = 0;
            read_exact_at(
                &mut self.file,
                &mut page.bytes[..rows * STRIDE as usize],
                row_position(first)?,
            )?;
            page.first = first;
            page.rows = rows;
        }
        let start = (id - page.first) * STRIDE as usize;
        let row = page.bytes[start..start + STRIDE as usize]
            .try_into()
            .unwrap();
        decode(id, row)
    }
}

pub(super) fn read_exact_at(file: &mut File, buffer: &mut [u8], offset: u64) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        return file.read_exact_at(buffer, offset);
    }
    #[cfg(not(unix))]
    {
        file.seek(SeekFrom::Start(offset))?;
        file.read_exact(buffer)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Record {
    pub raw_offset: u64,
    pub captured_len: u32,
    pub original_len: u32,
    pub section: u32,
    pub interface: u32,
    pub linktype: u32,
    pub ticks: Option<u64>,
    pub frequency: Option<u64>,
    pub timestamp_offset_seconds: Option<i64>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Recovery {
    /// Bytes outside the verified prefix; read-only opening leaves them intact.
    pub discarded_bytes: u64,
    pub retained_records: usize,
}

pub struct RecordingIndex {
    file: Mutex<Reader>,
    count: usize,
    raw_end: u64,
    poisoned: bool,
    read_only: bool,
    checkpoints: Arc<CheckpointState>,
    writer: Arc<Mutex<()>>,
}

struct CheckpointState {
    issued: AtomicU64,
    durable: Mutex<u64>,
}

pub(super) struct Checkpoint {
    generation: u64,
    count: usize,
    raw_end: u64,
    checkpoints: Arc<CheckpointState>,
    writer: Arc<Mutex<()>>,
}

impl Checkpoint {
    /// Synchronize the frozen private spool prefix before its index marker.
    /// Tickets can complete out of order: a stale ticket never overwrites a
    /// newer durable marker. Separate handles keep appends independent.
    pub(super) fn persist(&self, raw: &File, file: &mut File) -> io::Result<()> {
        self.persist_inner(Some(raw), file)
    }

    fn persist_inner(&self, raw: Option<&File>, file: &mut File) -> io::Result<()> {
        let mut durable = self
            .checkpoints
            .durable
            .lock()
            .map_err(|_| io::Error::other("checkpoint lock poisoned"))?;
        if self.generation <= *durable {
            return Ok(());
        }
        if let Some(raw) = raw {
            if raw.metadata()?.len() < self.raw_end {
                return Err(invalid("raw spool is shorter than checkpoint"));
            }
            raw.sync_data()?;
        }
        if file.metadata()?.len() < row_position(self.count)? {
            return Err(invalid("index is shorter than checkpoint"));
        }
        file.sync_data()?;
        let mut slot = [0u8; 32];
        slot[..8].copy_from_slice(&self.generation.to_le_bytes());
        slot[8..16].copy_from_slice(&(self.count as u64).to_le_bytes());
        slot[16..24].copy_from_slice(&self.raw_end.to_le_bytes());
        let sum = checksum(0, &slot[..24]);
        slot[24..32].copy_from_slice(&sum.to_le_bytes());
        {
            let _writer = self
                .writer
                .lock()
                .map_err(|_| io::Error::other("index writer lock poisoned"))?;
            write_all_at(file, &slot, 16 + (self.generation % 2) * 32)?;
        }
        file.sync_data()?;
        *durable = self.generation;
        Ok(())
    }
}

fn write_all_at(file: &mut File, bytes: &[u8], offset: u64) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        file.write_all_at(bytes, offset)
    }
    #[cfg(not(unix))]
    {
        file.seek(SeekFrom::Start(offset))?;
        file.write_all(bytes)
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
fn checksum(id: usize, bytes: &[u8]) -> u64 {
    (id as u64)
        .to_le_bytes()
        .into_iter()
        .chain(bytes.iter().copied())
        .fold(0xcbf29ce484222325, |hash, byte| {
            (hash ^ u64::from(byte)).wrapping_mul(0x100000001b3)
        })
}
fn row_position(id: usize) -> io::Result<u64> {
    u64::try_from(id)
        .ok()
        .and_then(|n| n.checked_mul(STRIDE))
        .and_then(|n| HEADER.checked_add(n))
        .ok_or_else(|| invalid("record position overflow"))
}
fn encode(id: usize, record: Record) -> [u8; 64] {
    let mut row = [0; 64];
    row[0..8].copy_from_slice(&record.raw_offset.to_le_bytes());
    for (i, n) in [
        record.captured_len,
        record.original_len,
        record.section,
        record.interface,
        record.linktype,
    ]
    .into_iter()
    .enumerate()
    {
        row[8 + i * 4..12 + i * 4].copy_from_slice(&n.to_le_bytes());
    }
    let flags = u32::from(record.ticks.is_some())
        | (u32::from(record.frequency.is_some()) << 1)
        | (u32::from(record.timestamp_offset_seconds.is_some()) << 2);
    row[28..32].copy_from_slice(&flags.to_le_bytes());
    row[32..40].copy_from_slice(&record.ticks.unwrap_or_default().to_le_bytes());
    row[40..48].copy_from_slice(&record.frequency.unwrap_or_default().to_le_bytes());
    row[48..56].copy_from_slice(
        &record
            .timestamp_offset_seconds
            .unwrap_or_default()
            .to_le_bytes(),
    );
    let sum = checksum(id, &row[..56]);
    row[56..64].copy_from_slice(&sum.to_le_bytes());
    row
}
fn decode(id: usize, row: [u8; 64]) -> io::Result<Record> {
    let word = |at: usize| u32::from_le_bytes(row[at..at + 4].try_into().unwrap());
    let wide = |at: usize| u64::from_le_bytes(row[at..at + 8].try_into().unwrap());
    if checksum(id, &row[..56]) != wide(56) {
        return Err(invalid("locator checksum mismatch"));
    }
    let flags = word(28);
    if flags & !7 != 0 {
        return Err(invalid("unknown locator flags"));
    }
    Ok(Record {
        raw_offset: wide(0),
        captured_len: word(8),
        original_len: word(12),
        section: word(16),
        interface: word(20),
        linktype: word(24),
        ticks: (flags & 1 != 0).then(|| wide(32)),
        frequency: (flags & 2 != 0).then(|| wide(40)),
        timestamp_offset_seconds: (flags & 4 != 0)
            .then(|| i64::from_le_bytes(row[48..56].try_into().unwrap())),
    })
}
fn record_end(record: Record, expected: u64) -> io::Result<u64> {
    if record.raw_offset != expected {
        return Err(invalid("non-contiguous raw locator"));
    }
    expected
        .checked_add(u64::from(record.captured_len))
        .ok_or_else(|| invalid("raw locator overflow"))
}
impl RecordingIndex {
    /// Initialize a new, empty file. Do not use this to reopen an existing index.
    pub fn new(mut file: File) -> io::Result<Self> {
        if file.metadata()?.len() != 0 {
            return Err(invalid("index file must be empty"));
        }
        file.seek(SeekFrom::Start(0))?;
        let write = (|| {
            file.write_all(MAGIC)?;
            file.write_all(&VERSION.to_le_bytes())?;
            file.write_all(&(STRIDE as u32).to_le_bytes())?;
            file.write_all(&[0; 64])
        })();
        if let Err(error) = write {
            let _ = file.set_len(0);
            return Err(error);
        }
        Ok(Self {
            file: Mutex::new(Reader::new(file)),
            count: 0,
            raw_end: 0,
            poisoned: false,
            read_only: false,
            checkpoints: Arc::new(CheckpointState {
                issued: AtomicU64::new(0),
                durable: Mutex::new(0),
            }),
            writer: Arc::new(Mutex::new(())),
        })
    }
    /// Verify a continuous prefix against the available private raw spool.
    /// A torn final record is discarded; interior corruption falls back to a
    /// verified older checkpoint, or returns an error if none is valid.
    pub fn recover(file: File, raw_len: u64) -> io::Result<(Self, Recovery)> {
        Self::recover_impl(file, raw_len, false)
    }

    /// Open only a verified committed prefix without changing the index file.
    /// The returned index rejects appends and checkpoints, even if the caller
    /// passed a writable descriptor. `discarded_bytes` remain on disk.
    pub fn open_committed_prefix(file: File, raw_len: u64) -> io::Result<(Self, Recovery)> {
        Self::recover_impl(file, raw_len, true)
    }

    fn recover_impl(mut file: File, raw_len: u64, read_only: bool) -> io::Result<(Self, Recovery)> {
        let length = file.metadata()?.len();
        if length < HEADER {
            return Err(invalid("incomplete index header"));
        }
        file.seek(SeekFrom::Start(0))?;
        let mut header = [0; 16];
        file.read_exact(&mut header)?;
        if &header[..8] != MAGIC
            || u32::from_le_bytes(header[8..12].try_into().unwrap()) != VERSION
            || u32::from_le_bytes(header[12..16].try_into().unwrap()) != STRIDE as u32
        {
            return Err(invalid("invalid index header or version"));
        }
        let mut slots = [0u8; 64];
        file.read_exact(&mut slots)?;
        let mut candidates = Vec::with_capacity(2);
        for slot in slots.chunks_exact(32) {
            let v = |at: usize| u64::from_le_bytes(slot[at..at + 8].try_into().unwrap());
            let generation = v(0);
            if generation > 0
                && v(24) == checksum(0, &slot[..24])
                && v(8) <= (length - HEADER) / STRIDE
            {
                candidates.push((generation, v(8), v(16)));
            }
        }
        candidates.sort_unstable_by(|a, b| b.0.cmp(&a.0));
        if candidates.is_empty() {
            if slots.iter().any(|&byte| byte != 0) {
                return Err(invalid("no valid checkpoint marker"));
            }
            candidates.push((0, 0, 0));
        }
        let highest_generation = candidates[0].0;
        let mut selected = None;
        let mut failure = None;
        for best in candidates {
            file.seek(SeekFrom::Start(HEADER))?;
            let complete = best.1;
            let mut count = 0usize;
            let mut raw_end = 0u64;
            let mut records = BufReader::with_capacity(BUFFER, &mut file);
            let mut corrupt = None;
            for n in 0..complete {
                let mut row = [0; 64];
                records.read_exact(&mut row)?;
                match decode(count, row).and_then(|record| record_end(record, raw_end)) {
                    Ok(end) if end <= raw_len => {
                        count = count
                            .checked_add(1)
                            .ok_or_else(|| invalid("record count overflow"))?;
                        raw_end = end;
                    }
                    Ok(_) => break,
                    Err(_) if n + 1 == complete => break,
                    Err(error) => {
                        corrupt = Some(error);
                        break;
                    }
                }
            }
            drop(records);
            // Read-only inspection publishes an actual complete checkpoint,
            // not an uncheckpointed subset of a damaged newer one.
            if read_only && count as u64 != complete && corrupt.is_none() {
                corrupt = Some(invalid("checkpoint prefix is incomplete"));
            }
            if count as u64 == complete && raw_end != best.2 {
                corrupt = Some(invalid("checkpoint raw end mismatch"));
            }
            if let Some(error) = corrupt {
                failure = Some(error);
                continue;
            }
            selected = Some((best, count, raw_end));
            break;
        }
        let (best, count, raw_end) =
            selected.ok_or_else(|| failure.unwrap_or_else(|| invalid("no valid checkpoint")))?;
        let good_length = row_position(count)?;
        let discarded_bytes = length - good_length;
        if discarded_bytes != 0 && !read_only {
            file.set_len(good_length)?;
        }
        file.seek(SeekFrom::Start(good_length))?;
        let mut index = Self {
            file: Mutex::new(Reader::new(file)),
            count,
            raw_end,
            poisoned: false,
            read_only,
            checkpoints: Arc::new(CheckpointState {
                issued: AtomicU64::new(highest_generation),
                durable: Mutex::new(highest_generation),
            }),
            writer: Arc::new(Mutex::new(())),
        };
        if !read_only && (discarded_bytes != 0 || best.0 != highest_generation) {
            index.sync_data()?;
        }
        Ok((
            index,
            Recovery {
                discarded_bytes,
                retained_records: count,
            },
        ))
    }

    #[cfg(test)]
    pub fn append_batch(&mut self, records: &[Record]) -> io::Result<()> {
        let end = records
            .iter()
            .try_fold(self.raw_end, |end, &record| record_end(record, end))?;
        self.append_records(records.iter().copied(), end)
    }

    pub fn append_records(
        &mut self,
        records: impl IntoIterator<Item = Record>,
        raw_end: u64,
    ) -> io::Result<()> {
        if self.read_only {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "index opened read-only",
            ));
        }
        if self.poisoned {
            return Err(invalid("index needs recovery after failed rollback"));
        }
        let mut next_end = self.raw_end;
        let mut count = self.count;
        let original = row_position(count)?;
        let _writer = self
            .writer
            .lock()
            .map_err(|_| io::Error::other("index writer lock poisoned"))?;
        let file = &mut self
            .file
            .get_mut()
            .map_err(|_| io::Error::other("index lock poisoned"))?
            .file;
        let result = (|| {
            file.seek(SeekFrom::Start(original))?;
            let mut writer = BufWriter::with_capacity(BUFFER, &mut *file);
            for record in records {
                next_end = record_end(record, next_end)?;
                if next_end > raw_end {
                    return Err(invalid("index extends beyond written raw data"));
                }
                writer.write_all(&encode(count, record))?;
                count = count
                    .checked_add(1)
                    .ok_or_else(|| invalid("record count overflow"))?;
            }
            if next_end != raw_end {
                return Err(invalid("written raw data and locators disagree"));
            }
            writer.flush()
        })();
        if let Err(error) = result {
            if file
                .set_len(original)
                .and_then(|_| file.seek(SeekFrom::Start(original)).map(|_| ()))
                .is_err()
            {
                self.poisoned = true;
            }
            return Err(error);
        }
        self.raw_end = next_end;
        self.count = count;
        Ok(())
    }
    pub fn get(&self, id: usize) -> io::Result<Option<Record>> {
        if id >= self.count {
            return Ok(None);
        }
        let mut file = self
            .file
            .lock()
            .map_err(|_| io::Error::other("index lock poisoned"))?;
        file.get(id, self.count).map(Some)
    }
    pub fn len(&self) -> usize {
        self.count
    }
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }
    pub(super) fn raw_end(&self) -> u64 {
        self.raw_end
    }
    pub(super) fn checkpoint(&self) -> io::Result<Checkpoint> {
        if self.read_only {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "index opened read-only",
            ));
        }
        if self.poisoned {
            return Err(invalid("index needs recovery after failed rollback"));
        }
        let generation = self
            .checkpoints
            .issued
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |generation| {
                generation.checked_add(1)
            })
            .map_err(|_| invalid("checkpoint generation exhausted"))?
            + 1;
        Ok(Checkpoint {
            generation,
            count: self.count,
            raw_end: self.raw_end,
            checkpoints: Arc::clone(&self.checkpoints),
            writer: Arc::clone(&self.writer),
        })
    }

    /// The owner must synchronize raw data first.
    pub fn sync_data(&mut self) -> io::Result<()> {
        let checkpoint = self.checkpoint()?;
        let file = &mut self
            .file
            .get_mut()
            .map_err(|_| io::Error::other("index lock poisoned"))?
            .file;
        checkpoint.persist_inner(None, file)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::OpenOptions;
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn read_only_open_ignores_tail_and_rejects_all_writes() {
        let fixture = Fixture::new();
        let mut index = RecordingIndex::new(fixture.file()).unwrap();
        index
            .append_batch(&[record(0, 3, Some(1), Some(1000), None)])
            .unwrap();
        index.sync_data().unwrap();
        index
            .append_batch(&[record(3, 5, Some(2), Some(1000), None)])
            .unwrap();
        drop(index);
        let mut tail = fixture.file();
        tail.seek(SeekFrom::End(0)).unwrap();
        tail.write_all(&[8; 13]).unwrap();
        drop(tail);
        let before = std::fs::read(&fixture.0).unwrap();
        // A writable handle must still produce a strictly read-only object.
        let (mut index, report) = RecordingIndex::open_committed_prefix(fixture.file(), 8).unwrap();
        assert_eq!(
            (index.len(), index.raw_end(), report.discarded_bytes),
            (1, 3, STRIDE + 13)
        );
        assert_eq!(index.get(0).unwrap().unwrap().ticks, Some(1));
        assert_eq!(index.get(1).unwrap(), None);
        assert_eq!(
            index
                .append_batch(&[record(3, 5, None, None, None)])
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        assert!(index.checkpoint().is_err());
        assert!(index.sync_data().is_err());
        drop(index);
        assert_eq!(std::fs::read(&fixture.0).unwrap(), before);
        let readonly = OpenOptions::new().read(true).open(&fixture.0).unwrap();
        assert_eq!(
            RecordingIndex::open_committed_prefix(readonly, 8)
                .unwrap()
                .0
                .len(),
            1
        );
        assert_eq!(std::fs::read(&fixture.0).unwrap(), before);
    }

    #[test]
    fn read_only_open_uses_older_complete_checkpoint_and_preserves_bytes() {
        let fixture = Fixture::new();
        let mut index = RecordingIndex::new(fixture.file()).unwrap();
        index
            .append_batch(&[record(0, 2, Some(1), Some(1000), None)])
            .unwrap();
        index.sync_data().unwrap();
        index
            .append_batch(&[record(2, 2, Some(2), Some(1000), None)])
            .unwrap();
        index.sync_data().unwrap();
        drop(index);
        let mut file = fixture.file();
        file.seek(SeekFrom::Start(row_position(1).unwrap() + 4))
            .unwrap();
        file.write_all(&[0xaa]).unwrap();
        drop(file);
        let before = std::fs::read(&fixture.0).unwrap();
        let file = OpenOptions::new().read(true).open(&fixture.0).unwrap();
        let (index, report) = RecordingIndex::open_committed_prefix(file, 4).unwrap();
        assert_eq!(
            (index.len(), index.raw_end(), report.discarded_bytes),
            (1, 2, STRIDE)
        );
        assert_eq!(index.get(1).unwrap(), None);
        drop(index);
        assert_eq!(std::fs::read(&fixture.0).unwrap(), before);
    }

    #[test]
    fn read_only_open_rejects_incomplete_only_checkpoint_without_changing_file() {
        let fixture = Fixture::new();
        let mut index = RecordingIndex::new(fixture.file()).unwrap();
        index
            .append_batch(&[record(0, 3, None, None, None)])
            .unwrap();
        index.sync_data().unwrap();
        drop(index);
        let before = std::fs::read(&fixture.0).unwrap();
        assert!(RecordingIndex::open_committed_prefix(fixture.file(), 2).is_err());
        assert_eq!(std::fs::read(&fixture.0).unwrap(), before);
    }

    #[test]
    fn read_only_open_falls_back_when_newer_marker_is_torn() {
        let fixture = Fixture::new();
        let mut index = RecordingIndex::new(fixture.file()).unwrap();
        index
            .append_batch(&[record(0, 2, Some(1), Some(1000), None)])
            .unwrap();
        index.sync_data().unwrap();
        index
            .append_batch(&[record(2, 2, Some(2), Some(1000), None)])
            .unwrap();
        index.sync_data().unwrap();
        drop(index);
        let mut file = fixture.file();
        file.seek(SeekFrom::Start(16 + 24)).unwrap();
        file.write_all(&[0xff]).unwrap();
        drop(file);
        let before = std::fs::read(&fixture.0).unwrap();
        let (index, _) = RecordingIndex::open_committed_prefix(fixture.file(), 4).unwrap();
        assert_eq!((index.len(), index.raw_end()), (1, 2));
        drop(index);
        assert_eq!(std::fs::read(&fixture.0).unwrap(), before);
    }

    #[test]
    fn frozen_tickets_never_backdate_newer_durable_prefix() {
        let fixture = Fixture::new();
        let raw_fixture = Fixture::new();
        let raw = raw_fixture.file();
        raw.set_len(8).unwrap();
        let mut index = RecordingIndex::new(fixture.file()).unwrap();
        index
            .append_batch(&[record(0, 4, Some(1), Some(1000), None)])
            .unwrap();
        let old = index.checkpoint().unwrap();
        index
            .append_batch(&[record(4, 4, Some(2), Some(1000), None)])
            .unwrap();
        let _intermediate = index.checkpoint().unwrap();
        let final_ticket = index.checkpoint().unwrap();
        let mut file = fixture.file();
        final_ticket.persist(&raw, &mut file).unwrap();
        old.persist(&raw, &mut file).unwrap();
        drop((index, file));
        let (recovered, _) = RecordingIndex::recover(fixture.file(), 8).unwrap();
        assert_eq!(recovered.len(), 2);
        assert_eq!(recovered.get(1).unwrap().unwrap().ticks, Some(2));
    }

    #[test]
    fn background_checkpoint_and_append_preserve_frozen_prefix() {
        let fixture = Fixture::new();
        let raw_fixture = Fixture::new();
        let raw = raw_fixture.file();
        raw.set_len(8).unwrap();
        let mut index = RecordingIndex::new(fixture.file()).unwrap();
        index
            .append_batch(&[record(0, 4, Some(1), Some(1000), None)])
            .unwrap();
        let ticket = index.checkpoint().unwrap();
        // A cloned descriptor shares a seek position on Unix. The checkpoint
        // must not move the append writer's cursor.
        let mut file = index.file.lock().unwrap().file.try_clone().unwrap();
        let worker = std::thread::spawn(move || ticket.persist(&raw, &mut file));
        index
            .append_batch(&[record(4, 4, Some(2), Some(1000), None)])
            .unwrap();
        worker.join().unwrap().unwrap();
        assert_eq!(index.get(1).unwrap().unwrap().ticks, Some(2));
        drop(index);
        let (recovered, _) = RecordingIndex::recover(fixture.file(), 8).unwrap();
        assert_eq!(recovered.len(), 1);
    }

    #[test]
    fn checkpoint_rejects_short_raw_spool_without_publishing() {
        let fixture = Fixture::new();
        let raw_fixture = Fixture::new();
        let raw = raw_fixture.file();
        raw.set_len(3).unwrap();
        let mut index = RecordingIndex::new(fixture.file()).unwrap();
        index
            .append_batch(&[record(0, 4, None, None, None)])
            .unwrap();
        let ticket = index.checkpoint().unwrap();
        assert!(ticket.persist(&raw, &mut fixture.file()).is_err());
        drop(index);
        assert_eq!(
            RecordingIndex::recover(fixture.file(), 4).unwrap().0.len(),
            0
        );
    }

    #[test]
    fn cached_partial_page_refreshes_after_append_and_cross_page_reads() {
        let fixture = Fixture::new();
        let mut index = RecordingIndex::new(fixture.file()).unwrap();
        let rows = (0..PAGE_ROWS + 2)
            .map(|id| record(id as u64, 1, Some(id as u64), Some(1), Some(-3)))
            .collect::<Vec<_>>();
        index.append_batch(&rows[..PAGE_ROWS - 1]).unwrap();
        assert_eq!(index.get(PAGE_ROWS - 2).unwrap(), Some(rows[PAGE_ROWS - 2]));
        assert_eq!(index.get(PAGE_ROWS - 1).unwrap(), None);
        index.append_batch(&rows[PAGE_ROWS - 1..]).unwrap();
        for id in [PAGE_ROWS - 1, PAGE_ROWS, PAGE_ROWS + 1, PAGE_ROWS - 2, 0] {
            assert_eq!(index.get(id).unwrap(), Some(rows[id]));
        }
        assert_eq!(index.get(rows.len()).unwrap(), None);
    }
    #[test]
    fn corrupted_newer_prefix_falls_back_to_verified_older_checkpoint() {
        let fixture = Fixture::new();
        let mut index = RecordingIndex::new(fixture.file()).unwrap();
        index
            .append_batch(&[record(0, 1, Some(0), Some(1000), None)])
            .unwrap();
        index.sync_data().unwrap();
        index
            .append_batch(&[
                record(1, 1, Some(1), Some(1000), None),
                record(2, 1, Some(2), Some(1000), None),
            ])
            .unwrap();
        index.sync_data().unwrap();
        drop(index);
        let mut file = fixture.file();
        file.seek(SeekFrom::Start(row_position(1).unwrap() + 3))
            .unwrap();
        file.write_all(&[0xaa]).unwrap();
        drop(file);
        let (index, report) = RecordingIndex::recover(fixture.file(), 3).unwrap();
        assert_eq!(index.len(), 1);
        assert_eq!(report.discarded_bytes, 2 * STRIDE);
        drop(index);
        assert_eq!(
            RecordingIndex::recover(fixture.file(), 3).unwrap().0.len(),
            1
        );
    }

    #[test]
    fn corrupt_only_marker_does_not_truncate_index() {
        let fixture = Fixture::new();
        let mut index = RecordingIndex::new(fixture.file()).unwrap();
        index
            .append_batch(&[record(0, 1, None, None, None)])
            .unwrap();
        index.sync_data().unwrap();
        drop(index);
        let mut file = fixture.file();
        let length = file.metadata().unwrap().len();
        file.seek(SeekFrom::Start(16 + 32 + 24)).unwrap();
        file.write_all(&[0xff]).unwrap();
        drop(file);
        assert!(RecordingIndex::recover(fixture.file(), 1).is_err());
        assert_eq!(fixture.file().metadata().unwrap().len(), length);
    }

    struct Fixture(std::path::PathBuf);
    impl Fixture {
        fn new() -> Self {
            Self(std::env::temp_dir().join(format!(
                "pa-locator-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            )))
        }
        fn file(&self) -> File {
            OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .open(&self.0)
                .unwrap()
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
    fn record(
        raw_offset: u64,
        captured_len: u32,
        tick: Option<u64>,
        hz: Option<u64>,
        offset: Option<i64>,
    ) -> Record {
        Record {
            raw_offset,
            captured_len,
            original_len: captured_len + 2,
            section: 3,
            interface: 4,
            linktype: 149,
            ticks: tick,
            frequency: hz,
            timestamp_offset_seconds: offset,
        }
    }
    #[test]
    fn batch_roundtrip_variable_ticks_and_stable_ids() {
        let f = Fixture::new();
        let rows = [
            record(0, 3, Some(0), Some(1_000), Some(-7)),
            record(3, 0, None, Some(0), None),
            record(3, 8, Some(u64::MAX), Some(1_000_000_000), Some(i64::MIN)),
        ];
        let mut index = RecordingIndex::new(f.file()).unwrap();
        index.append_batch(&rows).unwrap();
        for (id, row) in rows.into_iter().enumerate() {
            assert_eq!(index.get(id).unwrap(), Some(row));
        }
        assert_eq!(index.get(3).unwrap(), None);
        index.sync_data().unwrap();
        drop(index);
        let (index, report) = RecordingIndex::recover(f.file(), 11).unwrap();
        assert_eq!(
            report,
            Recovery {
                discarded_bytes: 0,
                retained_records: 3
            }
        );
        assert_eq!(index.get(2).unwrap(), Some(rows[2]));
    }
    #[test]
    fn uncheckpointed_and_torn_tail_recover_last_synced_prefix() {
        let f = Fixture::new();
        let mut index = RecordingIndex::new(f.file()).unwrap();
        index
            .append_batch(&[record(0, 4, Some(1), Some(1000), None)])
            .unwrap();
        index.sync_data().unwrap();
        index
            .append_batch(&[record(4, 4, Some(2), Some(10), None)])
            .unwrap();
        drop(index);
        let mut file = f.file();
        file.seek(SeekFrom::End(0)).unwrap();
        file.write_all(&[9; 13]).unwrap();
        drop(file);
        let (index, report) = RecordingIndex::recover(f.file(), 8).unwrap();
        assert_eq!(index.len(), 1);
        assert_eq!(report.discarded_bytes, 77);
        drop(index);
        let (again, report) = RecordingIndex::recover(f.file(), 8).unwrap();
        assert_eq!(again.len(), 1);
        assert_eq!(report.discarded_bytes, 0);
    }
    #[test]
    fn invalid_batch_does_not_publish_and_retry_works() {
        let f = Fixture::new();
        let mut index = RecordingIndex::new(f.file()).unwrap();
        index
            .append_batch(&[record(0, 3, None, None, None)])
            .unwrap();
        assert!(index
            .append_batch(&[
                record(3, 4, None, None, None),
                record(8, 1, None, None, None)
            ])
            .is_err());
        assert_eq!(index.len(), 1);
        assert_eq!(index.get(1).unwrap(), None);
        index
            .append_batch(&[record(3, 4, None, None, None)])
            .unwrap();
        assert_eq!(index.len(), 2);
        index.sync_data().unwrap();
    }
    #[test]
    fn damaged_final_row_is_trimmed_but_middle_corruption_is_rejected() {
        for corrupt_id in [1, 2] {
            let f = Fixture::new();
            let mut index = RecordingIndex::new(f.file()).unwrap();
            index
                .append_batch(&[
                    record(0, 1, None, None, None),
                    record(1, 1, None, None, None),
                    record(2, 1, None, None, None),
                ])
                .unwrap();
            index.sync_data().unwrap();
            drop(index);
            let mut file = f.file();
            file.seek(SeekFrom::Start(row_position(corrupt_id).unwrap() + 3))
                .unwrap();
            file.write_all(&[0xaa]).unwrap();
            drop(file);
            let result = RecordingIndex::recover(f.file(), 3);
            if corrupt_id == 1 {
                assert!(result.is_err());
            } else {
                let (index, report) = result.unwrap();
                assert_eq!(index.len(), 2);
                assert_eq!(report.discarded_bytes, STRIDE);
                drop(index);
                assert_eq!(RecordingIndex::recover(f.file(), 3).unwrap().0.len(), 2);
            }
        }
    }
    #[test]
    fn missing_raw_tail_and_bad_header_are_not_published() {
        let f = Fixture::new();
        let mut index = RecordingIndex::new(f.file()).unwrap();
        index
            .append_batch(&[
                record(0, 4, None, None, None),
                record(4, 4, None, None, None),
            ])
            .unwrap();
        index.sync_data().unwrap();
        drop(index);
        assert_eq!(RecordingIndex::recover(f.file(), 4).unwrap().0.len(), 1);
        let mut file = f.file();
        file.seek(SeekFrom::Start(0)).unwrap();
        file.write_all(b"X").unwrap();
        drop(file);
        assert!(RecordingIndex::recover(f.file(), 8).is_err());
    }
    #[test]
    fn readonly_write_failure_requires_reopen_and_retry() {
        let f = Fixture::new();
        let mut index = RecordingIndex::new(f.file()).unwrap();
        index
            .append_batch(&[record(0, 3, Some(1), Some(1000), None)])
            .unwrap();
        index.sync_data().unwrap();
        drop(index);
        let readonly = OpenOptions::new().read(true).open(&f.0).unwrap();
        let (mut index, _) = RecordingIndex::recover(readonly, 3).unwrap();
        assert!(index
            .append_batch(&[record(3, 2, Some(2), Some(1000), None)])
            .is_err());
        assert_eq!(index.len(), 1);
        assert!(index
            .append_batch(&[record(3, 2, Some(2), Some(1000), None)])
            .is_err());
        drop(index);
        let (mut index, _) = RecordingIndex::recover(f.file(), 5).unwrap();
        index
            .append_batch(&[record(3, 2, Some(2), Some(1000), None)])
            .unwrap();
        index.sync_data().unwrap();
        assert_eq!(index.len(), 2);
    }
    #[test]
    fn torn_new_checkpoint_falls_back_to_previous_slot() {
        let f = Fixture::new();
        let mut index = RecordingIndex::new(f.file()).unwrap();
        index
            .append_batch(&[record(0, 3, None, None, None)])
            .unwrap();
        index.sync_data().unwrap();
        index
            .append_batch(&[record(3, 4, None, None, None)])
            .unwrap();
        index.sync_data().unwrap();
        drop(index);
        let mut file = f.file();
        file.seek(SeekFrom::Start(16 + 24)).unwrap();
        file.write_all(&[0xff]).unwrap();
        drop(file);
        let (index, report) = RecordingIndex::recover(f.file(), 7).unwrap();
        assert_eq!(index.len(), 1);
        assert_eq!(report.discarded_bytes, STRIDE);
    }
}
