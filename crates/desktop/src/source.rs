use protocol_analyzer_core::{
    pktap::ProcessAttribution, Capture, FileCaptureStream, FileStreamError, Icmpv4Kind,
    Packet as DecodedPacket, ProtocolKind,
};
use std::collections::{BTreeMap, HashSet};
use std::hash::{Hash, Hasher};
use std::num::NonZeroU32;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, OnceLock};
use std::time::{Duration, Instant};

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[path = "managed_lease.rs"]
pub(crate) mod managed_lease;

#[path = "source/index.rs"]
mod index;
#[path = "source/time_postings.rs"]
mod time_postings;
use index::OrderedTimes;
use time_postings::TimePostings;
#[path = "source/indexed_snapshot.rs"]
mod indexed_snapshot;
#[path = "source/recording_index.rs"]
mod recording_index;
#[cfg(unix)]
pub use indexed_snapshot::ManagedSealReceipt;
pub use indexed_snapshot::{
    locator_time, IndexedPage, IndexedRangePages, IndexedRecording, IndexedSnapshotSave,
    IndexedTimeRange, SavedCapture, INDEX_PAGE_ROWS,
};
use recording_index::{Checkpoint, Record as FrameLocator, RecordingIndex};
#[path = "packet_filter.rs"]
pub mod packet_filter;
#[path = "session_worker.rs"]
pub mod session_worker;
#[path = "ui/visual_filter_data.rs"]
pub mod visual_filter_data;
pub use index::{DataRevision, ProtocolBinCache, TimeBinCache, TrackRange, TrackScope};

// Live raw frames stay in RAM up to this limit, then move into a private spool.
const RAW_MEMORY_LIMIT: usize = 1024 * 1024;
const RAW_STORAGE_LIMIT: u64 = 4 * 1024 * 1024 * 1024;
const LIVE_FRAME_COUNT_LIMIT: usize = 2_000_000;
// Import limits are independent: the original-file snapshot and decoded frame
// spool coexist on disk, while the packet cap bounds per-frame indexes/metadata.
const IMPORT_SOURCE_LIMIT: u64 = 4 * 1024 * 1024 * 1024;
const IMPORT_FRAME_BYTES_LIMIT: u64 = 4 * 1024 * 1024 * 1024;
const IMPORT_FRAME_COUNT_LIMIT: usize = 2_000_000;
// Legacy fallback retains both the complete input Vec and decoded packet data.
const IMPORT_FALLBACK_LIMIT: u64 = 64 * 1024 * 1024;
const INDEX_DIRTY_LIMIT: Duration = Duration::from_secs(2);
const INDEX_SYNC_INTERVAL: Duration = Duration::from_secs(1);
const INDEX_DIRTY_BYTES: u64 = 16 * 1024 * 1024;
const IMPORT_ORIGINAL: &str = "original-recording";
const IMPORT_BATCH_FRAMES: usize = 256;
const IMPORT_BATCH_BYTES: usize = 16 * 1024 * 1024;

fn byte_limit_label(bytes: u64) -> String {
    const KIB: u64 = 1024;
    const MIB: u64 = KIB * 1024;
    const GIB: u64 = MIB * 1024;
    if bytes >= GIB && bytes % GIB == 0 {
        format!("{} GiB", bytes / GIB)
    } else if bytes >= MIB && bytes % MIB == 0 {
        format!("{} MiB", bytes / MIB)
    } else if bytes >= KIB && bytes % KIB == 0 {
        format!("{} KiB", bytes / KIB)
    } else {
        format!("{bytes} 字节")
    }
}

struct RawStore {
    file: std::sync::Mutex<std::fs::File>,
    ends: RawEndOffsets,
    index: Option<RecordingIndex>,
    indexed_lengths: Vec<u32>,
    size: u64,
    checkpoints: Option<IndexedCheckpoints>,
    directory: Arc<SpoolDirectory>,
}

// Raw end offsets are monotone. Keep the prefix that fits in u32 compact
// even when a large import crosses 4 GiB. Indexed recording uses its own
// on-disk locators.
#[derive(Default)]
struct RawEndOffsets {
    compact: Vec<u32>,
    wide: Vec<u64>,
}

impl RawEndOffsets {
    fn append(&mut self, ends: Vec<u64>) {
        if self.wide.is_empty() && ends.last().is_none_or(|&end| u32::try_from(end).is_ok()) {
            self.compact.extend(ends.into_iter().map(|end| end as u32));
        } else if self.wide.is_empty() {
            let split = ends.partition_point(|&end| u32::try_from(end).is_ok());
            self.compact
                .extend(ends[..split].iter().map(|&end| end as u32));
            self.wide.extend_from_slice(&ends[split..]);
        } else {
            self.wide.extend(ends);
        }
    }

    fn get(&self, index: usize) -> Option<u64> {
        if index < self.compact.len() {
            Some(u64::from(self.compact[index]))
        } else {
            self.wide.get(index - self.compact.len()).copied()
        }
    }
}

struct SpoolDirectory(
    std::path::PathBuf,
    bool,
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    Option<Arc<managed_lease::ManagedRecordLease>>,
);

impl std::ops::Deref for SpoolDirectory {
    type Target = std::path::Path;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

#[derive(Clone)]
struct ImportedOriginal {
    input: Arc<std::sync::Mutex<std::fs::File>>,
    _directory: Arc<SpoolDirectory>,
}

impl ImportedOriginal {
    fn snapshot(path: &Path, directory: &Arc<SpoolDirectory>) -> Result<Self, String> {
        Self::snapshot_limit(path, directory, IMPORT_SOURCE_LIMIT)
    }

    fn snapshot_limit(
        path: &Path,
        directory: &Arc<SpoolDirectory>,
        source_limit: u64,
    ) -> Result<Self, String> {
        use std::{
            fs::{File, OpenOptions},
            io::{self, Read, Write},
        };
        let mut source = File::open(path).map_err(|error| error.to_string())?;
        let mut copy = || -> io::Result<File> {
            let before = source.metadata()?;
            if !before.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Capture must be a regular file",
                ));
            }
            if before.len() > source_limit {
                return Err(io::Error::other(format!(
                    "Capture import exceeds the {source_limit}-byte source-file limit ({})",
                    before.len(),
                )));
            }
            let path = directory.join(IMPORT_ORIGINAL);
            let mut output = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)?;
            let bytes = io::copy(&mut (&mut source).take(before.len()), &mut output)?;
            output.flush()?;
            drop(output);
            let after = source.metadata()?;
            let changed = bytes != before.len()
                || before.len() != after.len()
                || before.modified()? != after.modified()?;
            #[cfg(unix)]
            let changed = {
                use std::os::unix::fs::MetadataExt;
                changed
                    || (before.ctime(), before.ctime_nsec()) != (after.ctime(), after.ctime_nsec())
            };
            if changed {
                return Err(io::Error::other("Source capture changed while opening it"));
            }
            File::open(path)
        };
        let input = copy().map_err(|e| format!("Cannot snapshot original capture: {e}"))?;
        Ok(Self {
            input: Arc::new(std::sync::Mutex::new(input)),
            _directory: Arc::clone(directory),
        })
    }

    fn read<T>(&self, read: impl FnOnce(&mut std::fs::File) -> T) -> Result<T, String> {
        use std::io::{Seek, SeekFrom};
        let mut file = self
            .input
            .lock()
            .map_err(|_| "original file lock poisoned")?;
        file.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
        Ok(read(&mut file))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IndexedCheckpointStatus {
    Disabled,
    Capturing,
    Pending,
    Ready,
    Failed(String),
}

#[derive(Default)]
struct IndexedCheckpoints {
    worker: Option<CheckpointWorker>,
    submit_error: Option<String>,
    submitted_rows: usize,
    submitted_bytes: u64,
    submitted_at: Option<Instant>,
    dirty_since: Option<Instant>,
    final_rows: Option<usize>,
}

#[derive(Default)]
struct CheckpointProgress {
    durable_rows: AtomicUsize,
    error: OnceLock<String>,
}

struct CheckpointWorker {
    send: Option<mpsc::SyncSender<(Checkpoint, usize)>>,
    progress: Arc<CheckpointProgress>,
    thread: std::thread::JoinHandle<()>,
}

impl CheckpointWorker {
    fn start(directory: Arc<SpoolDirectory>) -> std::io::Result<Self> {
        // There can be one periodic ticket and one final ticket. The latter
        // must be queueable at stop even if the worker has not started yet.
        let (send, receive) = mpsc::sync_channel::<(Checkpoint, usize)>(2);
        let progress = Arc::new(CheckpointProgress::default());
        let publish = Arc::clone(&progress);
        let thread = std::thread::Builder::new()
            .name("indexed-checkpoint".into())
            .spawn(move || {
                let run = || -> std::io::Result<()> {
                    let open = |name: &str| {
                        std::fs::OpenOptions::new()
                            .read(true)
                            .write(true)
                            .open(directory.join(name))
                    };
                    let raw = open("frames")?;
                    let mut locators = open("frame-index")?;
                    for (ticket, rows) in &receive {
                        ticket.persist(&raw, &mut locators)?;
                        #[cfg(unix)]
                        if publish.durable_rows.load(Ordering::Relaxed) == 0 {
                            std::fs::File::open(&**directory)?.sync_all()?;
                            if let Some(parent) = directory.parent() {
                                std::fs::File::open(parent)?.sync_all()?;
                            }
                        }
                        publish.durable_rows.store(rows, Ordering::Release);
                    }
                    Ok(())
                };
                // In particular, do not switch parity and submit a later
                // ticket after an uncertain failure to publish a slot.
                if let Err(error) = run() {
                    let _ = publish
                        .error
                        .set(format!("Cannot checkpoint private frame store: {error}"));
                }
            })?;
        Ok(Self {
            send: Some(send),
            progress,
            thread,
        })
    }
}

impl IndexedCheckpoints {
    fn durable_rows(&self) -> usize {
        self.worker.as_ref().map_or(0, |worker| {
            worker.progress.durable_rows.load(Ordering::Acquire)
        })
    }

    fn failure(&self) -> Option<&str> {
        let worker = self.worker.as_ref();
        worker
            .and_then(|worker| worker.progress.error.get().map(String::as_str))
            .or(self.submit_error.as_deref())
            .or_else(|| {
                (worker?.thread.is_finished() && self.durable_rows() < self.submitted_rows)
                    .then_some(
                        "Index checkpoint worker ended before the submitted prefix was ready",
                    )
            })
    }

    fn live_due(&mut self, rows: usize, raw_bytes: u64, now: Instant) -> bool {
        if rows <= self.submitted_rows {
            return false;
        }
        let dirty_since = *self.dirty_since.get_or_insert(now);
        self.durable_rows() == self.submitted_rows
            && self
                .submitted_at
                .is_none_or(|last| now.saturating_duration_since(last) >= INDEX_SYNC_INTERVAL)
            && (now.saturating_duration_since(dirty_since) >= INDEX_DIRTY_LIMIT
                || raw_bytes.saturating_sub(self.submitted_bytes) >= INDEX_DIRTY_BYTES)
    }

    fn service(
        &mut self,
        index: &RecordingIndex,
        directory: &Arc<SpoolDirectory>,
        raw_bytes: u64,
        now: Instant,
        finish: bool,
    ) {
        if self.final_rows.is_some() {
            return;
        }
        let rows = index.len();
        if finish {
            self.final_rows = Some(rows);
        }
        let due = if finish {
            rows > self.submitted_rows
        } else {
            self.live_due(rows, raw_bytes, now)
        };
        if due && self.failure().is_none() {
            let submit = (|| -> Result<(), String> {
                if self.worker.is_none() {
                    self.worker = Some(
                        CheckpointWorker::start(Arc::clone(directory))
                            .map_err(|e| e.to_string())?,
                    );
                }
                let ticket = index.checkpoint().map_err(|e| e.to_string())?;
                self.worker
                    .as_ref()
                    .and_then(|worker| worker.send.as_ref())
                    .ok_or("Checkpoint worker is closed")?
                    .try_send((ticket, rows))
                    .map_err(|e| e.to_string())?;
                Ok(())
            })();
            if let Err(error) = submit {
                self.submit_error = Some(format!("Cannot start private frame checkpoint: {error}"));
            } else {
                self.submitted_rows = rows;
                self.submitted_bytes = raw_bytes;
                self.submitted_at = Some(now);
                self.dirty_since = None;
            }
        }
        if finish {
            if let Some(worker) = &mut self.worker {
                worker.send = None;
            }
        }
    }

    fn status(&self) -> IndexedCheckpointStatus {
        if let Some(error) = self.failure() {
            return IndexedCheckpointStatus::Failed(error.to_owned());
        }
        match self.final_rows {
            None => IndexedCheckpointStatus::Capturing,
            Some(rows) if self.durable_rows() >= rows => IndexedCheckpointStatus::Ready,
            Some(_) => IndexedCheckpointStatus::Pending,
        }
    }
}

struct SpoolFrame<'a> {
    data: &'a [u8],
    locator: FrameLocator,
}

impl<'a> SpoolFrame<'a> {
    fn decoded(packet: &'a DecodedPacket) -> Self {
        Self {
            data: &packet.data,
            locator: FrameLocator {
                raw_offset: 0,
                captured_len: packet.data.len() as u32,
                original_len: packet.original_len,
                section: packet.section,
                interface: packet.interface_id,
                linktype: packet.linktype,
                ticks: packet.timestamp_ticks,
                frequency: packet.ticks_per_second,
                timestamp_offset_seconds: packet.timestamp_offset_seconds,
            },
        }
    }
}
impl RawStore {
    fn new() -> Result<Self, String> {
        Self::create(false)
    }

    fn create(indexed: bool) -> Result<Self, String> {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(0);
        for _ in 0..128 {
            let id = NEXT.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir()
                .join(format!("protocol-analyzer-raw-{}-{id}", std::process::id()));
            match create_private_dir(&dir) {
                Ok(()) => {
                    let create = |name| {
                        std::fs::OpenOptions::new()
                            .read(true)
                            .write(true)
                            .create_new(true)
                            .open(dir.join(name))
                    };
                    let result = (|| {
                        let file = create("frames")?;
                        let index = if indexed {
                            Some(RecordingIndex::new(create("frame-index")?)?)
                        } else {
                            None
                        };
                        Ok::<_, std::io::Error>((file, index))
                    })();
                    return match result {
                        Ok((file, index)) => Ok(Self {
                            directory: Arc::new(SpoolDirectory(
                                dir,
                                true,
                                #[cfg(any(target_os = "macos", target_os = "linux"))]
                                None,
                            )),
                            file: std::sync::Mutex::new(file),
                            ends: RawEndOffsets::default(),
                            index,
                            indexed_lengths: Vec::new(),
                            size: 0,
                            checkpoints: indexed.then(IndexedCheckpoints::default),
                        }),
                        Err(e) => {
                            let _ = std::fs::remove_file(dir.join("frames"));
                            let _ = std::fs::remove_file(dir.join("frame-index"));
                            let _ = std::fs::remove_dir(dir);
                            Err(format!("Cannot create private frame store: {e}"))
                        }
                    };
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(format!("Cannot create private frame store: {e}")),
            }
        }
        Err("Cannot allocate a private frame store".into())
    }
    #[cfg(unix)]
    fn create_managed(
        reserved: &crate::recording_staging::ReservedCapture,
    ) -> Result<Self, String> {
        use std::os::unix::fs::OpenOptionsExt;
        reserved.validate_active().map_err(|e| e.to_string())?;
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        let lease = managed_lease::shared_managed_directory(&reserved.directory, |path, _| {
            crate::recording_staging::ReservedCapture::open_active(path).map(|_| ())
        })
        .map_err(|e| e.to_string())?
        .ok_or("managed reservation is outside its library")?;
        let create = |path: &Path| {
            std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)
        };
        // Never remove partial managed state on error. It remains unpublished.
        let file = create(&reserved.frames).map_err(|e| e.to_string())?;
        let index_file = create(&reserved.frame_index).map_err(|e| e.to_string())?;
        let index = RecordingIndex::new(index_file).map_err(|e| e.to_string())?;
        Ok(Self {
            directory: Arc::new(SpoolDirectory(
                reserved.directory.clone(),
                false,
                #[cfg(any(target_os = "macos", target_os = "linux"))]
                Some(Arc::new(lease)),
            )),
            file: std::sync::Mutex::new(file),
            ends: RawEndOffsets::default(),
            index: Some(index),
            indexed_lengths: Vec::new(),
            size: 0,
            checkpoints: Some(IndexedCheckpoints::default()),
        })
    }

    fn append_resident<'a>(
        &mut self,
        packets: impl Iterator<Item = &'a [u8]>,
    ) -> Result<(), String> {
        use std::io::{Seek, SeekFrom, Write};
        let file = self
            .file
            .get_mut()
            .map_err(|_| "Frame store lock poisoned")?;
        let original_size = self.size;
        let mut position = original_size;
        let mut ends = Vec::new();
        let result = (|| -> std::io::Result<()> {
            file.seek(SeekFrom::Start(original_size))?;
            let mut output = std::io::BufWriter::new(&mut *file);
            for data in packets {
                position = position
                    .checked_add(data.len() as u64)
                    .ok_or_else(|| std::io::Error::other("frame store too large"))?;
                output.write_all(data)?;
                ends.push(position);
            }
            output.flush()
        })();
        if let Err(error) = result {
            let _ = file.set_len(original_size);
            return Err(format!("Cannot write private frame store: {error}"));
        }
        self.size = position;
        self.ends.append(ends);
        Ok(())
    }

    fn append_indexed<'a>(
        &mut self,
        packets: impl Iterator<Item = SpoolFrame<'a>> + Clone,
    ) -> Result<(), String> {
        use std::io::{Seek, SeekFrom, Write};
        let file = self
            .file
            .get_mut()
            .map_err(|_| "Frame store lock poisoned")?;
        let original_size = self.size;
        let mut position = original_size;
        let mut lengths = Vec::new();
        let result = (|| -> std::io::Result<()> {
            file.seek(SeekFrom::Start(original_size))?;
            let mut output = std::io::BufWriter::new(&mut *file);
            for frame in packets.clone() {
                let len = u32::try_from(frame.data.len()).map_err(|_| {
                    std::io::Error::other(
                        "Captured frame length exceeds the recording format limit",
                    )
                })?;
                position = position
                    .checked_add(frame.data.len() as u64)
                    .ok_or_else(|| std::io::Error::other("frame store too large"))?;
                output.write_all(frame.data)?;
                lengths.push(len);
            }
            output.flush()
        })();
        if let Err(e) = result {
            let _ = file.set_len(original_size);
            return Err(format!("Cannot write private frame store: {e}"));
        }
        // The second pass only encodes locators. Keeping the iterator lazy
        // also bounds temporary storage when a large import first spills.
        let mut offset = original_size;
        let locators = packets.map(|mut frame| {
            frame.locator.raw_offset = offset;
            offset += frame.data.len() as u64;
            frame.locator
        });
        let index = self.index.as_mut().expect("indexed raw store");
        if let Err(e) = index.append_records(locators, position) {
            let rollback = file.set_len(original_size);
            return Err(match rollback {
                Ok(()) => format!("Cannot write private frame index: {e}"),
                Err(rollback) => format!(
                    "Cannot write private frame index: {e}; raw tail rollback failed: {rollback}"
                ),
            });
        }
        self.size = position;
        self.indexed_lengths.extend(lengths);
        Ok(())
    }

    fn service_checkpoint(&mut self, now: Instant, finish: bool) {
        if let (Some(index), Some(checkpoints)) = (&self.index, &mut self.checkpoints) {
            checkpoints.service(index, &self.directory, self.size, now, finish);
        }
    }

    fn span(&self, index: usize) -> Option<(u64, usize)> {
        let end = self.ends.get(index)?;
        let start = match index.checked_sub(1) {
            Some(prior) => self.ends.get(prior)?,
            None => 0,
        };
        Some((start, (end - start) as usize))
    }

    fn read(&self, index: usize) -> Result<Vec<u8>, String> {
        use std::io::{Read, Seek, SeekFrom};
        if let Some(locators) = &self.index {
            let locator = locators
                .get(index)
                .map_err(|e| format!("Cannot read private frame index: {e}"))?
                .ok_or("Frame index out of range")?;
            let mut file = self.file.lock().map_err(|_| "Frame store lock poisoned")?;
            let mut result = vec![0; locator.captured_len as usize];
            recording_index::read_exact_at(&mut file, &mut result, locator.raw_offset)
                .map_err(|e| e.to_string())?;
            return Ok(result);
        }
        let (offset, len) = self.span(index).ok_or("Frame index out of range")?;
        let mut file = self.file.lock().map_err(|_| "Frame store lock poisoned")?;
        file.seek(SeekFrom::Start(offset))
            .map_err(|e| e.to_string())?;
        let mut result = vec![0; len];
        file.read_exact(&mut result).map_err(|e| e.to_string())?;
        Ok(result)
    }
}
impl Drop for SpoolDirectory {
    fn drop(&mut self) {
        if !self.1 {
            return;
        }
        let _ = std::fs::remove_file(self.join("frame-index"));
        let _ = std::fs::remove_file(self.join("frames"));
        let _ = std::fs::remove_file(self.join(IMPORT_ORIGINAL));
        let _ = std::fs::remove_dir(&self.0);
    }
}
#[derive(Default)]
struct SectionIndex {
    // Sorted by relative timestamp and then arrival ID. Unknown timestamps are excluded.
    times: TimePostings,
    untimed: Vec<usize>,
    protocols: BTreeMap<String, usize>,
    protocol_times: BTreeMap<String, TimePostings>,
    app_times: BTreeMap<AppKey, TimePostings>,
    app_protocol_counts: BTreeMap<Option<AppKey>, BTreeMap<String, usize>>,
    visible_app_count: usize,
    app_protocol_times: BTreeMap<Option<AppKey>, BTreeMap<String, TimePostings>>,
    unknown_apps: TimePostings,
    unknown_materialized: bool,
    addresses: BTreeMap<Address, AddressSeries>,
    // At least one valid transport frame cannot be safely located through
    // both decoded endpoint postings; retain a conservative fallback.
    flow_seed_unsafe: bool,
}
impl SectionIndex {
    fn unknown_app_times(&self) -> &TimePostings {
        if self.unknown_materialized {
            &self.unknown_apps
        } else {
            &self.times
        }
    }

    fn application_protocol_times(
        &self,
        key: &Option<AppKey>,
    ) -> Option<&BTreeMap<String, TimePostings>> {
        if key.is_none() && !self.unknown_materialized {
            Some(&self.protocol_times)
        } else {
            self.app_protocol_times.get(key)
        }
    }

    /// Until a timed primary process is observed, unknown postings are exactly
    /// the section's global postings. Clone once before adding the first one.
    fn materialize_unknown(&mut self) {
        if !self.unknown_materialized {
            self.unknown_apps = self.times.clone();
            self.app_protocol_times
                .insert(None, self.protocol_times.clone());
            self.unknown_materialized = true;
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Address {
    Mac([u8; 6]),
    Ip(std::net::IpAddr),
}
// Packet endpoint identities are interned once per session. A typical frame
// has at most one MAC and one IP per side; extra IDs use the cold overflow.
#[derive(Clone, Default, Eq, Hash, PartialEq)]
struct EndpointSide {
    ids: [Option<NonZeroU32>; 2],
    overflow: Option<Box<Vec<usize>>>,
}
impl EndpointSide {
    fn ids(&self) -> impl Iterator<Item = usize> + '_ {
        self.ids
            .iter()
            .flatten()
            .map(|id| (id.get() - 1) as usize)
            .chain(self.overflow.iter().flat_map(|v| v.iter().copied()))
    }

    fn contains_range(&self, addresses: &[Address], low: &Address, high: &Address) -> bool {
        self.ids()
            .any(|id| &addresses[id] >= low && &addresses[id] <= high)
    }
}
#[derive(Clone, Default, Eq, Hash, PartialEq)]
struct EndpointIds {
    source: EndpointSide,
    destination: EndpointSide,
}
impl EndpointIds {
    fn side(&self, direction: AddressDirection) -> &EndpointSide {
        match direction {
            AddressDirection::Source => &self.source,
            AddressDirection::Destination => &self.destination,
            AddressDirection::Either => unreachable!("an endpoint side is source or destination"),
        }
    }
}

#[derive(Clone, Copy, Default, Eq, Hash, PartialEq)]
struct TransportPorts {
    source: Option<u16>,
    destination: Option<u16>,
}

impl TransportPorts {
    fn get(self, direction: AddressDirection) -> Option<u16> {
        match direction {
            AddressDirection::Source => self.source,
            AddressDirection::Destination => self.destination,
            AddressDirection::Either => unreachable!("a transport port is source or destination"),
        }
    }
}

fn intern_endpoints(
    endpoints: &(Vec<Address>, Vec<Address>),
    ids: &mut BTreeMap<Address, usize>,
    addresses: &mut Vec<Address>,
) -> EndpointIds {
    fn side(
        values: &[Address],
        ids: &mut BTreeMap<Address, usize>,
        addresses: &mut Vec<Address>,
    ) -> EndpointSide {
        let mut result = EndpointSide::default();
        let mut overflow = Vec::new();
        for value in values {
            let id = match ids.get(value) {
                Some(id) => *id,
                None => {
                    let id = addresses.len();
                    addresses.push(value.clone());
                    ids.insert(value.clone(), id);
                    id
                }
            };
            let compact = u32::try_from(id)
                .ok()
                .and_then(|id| id.checked_add(1))
                .and_then(NonZeroU32::new);
            if let Some((value, slot)) =
                compact.zip(result.ids.iter_mut().find(|slot| slot.is_none()))
            {
                *slot = Some(value);
            } else {
                // Preserve extra addresses and IDs too large for the inline slots.
                overflow.push(id);
            }
        }
        if !overflow.is_empty() {
            result.overflow = Some(Box::new(overflow));
        }
        result
    }
    EndpointIds {
        source: side(&endpoints.0, ids, addresses),
        destination: side(&endpoints.1, ids, addresses),
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AddressMatcher {
    Exact(Address),
    Cidr {
        network: std::net::IpAddr,
        prefix: u8,
    },
}
impl std::str::FromStr for AddressMatcher {
    type Err = String;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let value = value.trim();
        let Some((ip, prefix)) = value.split_once('/') else {
            return match value.parse() {
                Ok(address) => Ok(Self::Exact(address)),
                Err(exact_error) => ipv4_shorthand(value).ok_or(exact_error),
            };
        };
        let ip: std::net::IpAddr = ip.parse().map_err(|_| "Invalid CIDR IP address")?;
        let prefix: u8 = prefix.parse().map_err(|_| "Invalid CIDR prefix")?;
        let (low, _) = cidr_bounds(ip, prefix).ok_or("CIDR prefix exceeds address width")?;
        Ok(Self::Cidr {
            network: low,
            prefix,
        })
    }
}
fn ipv4_shorthand(value: &str) -> Option<AddressMatcher> {
    let mut octets = [0; 4];
    let mut count = 0;
    for part in value.split('.') {
        if count == 3
            || part.is_empty()
            || part.len() > 3
            || (part.len() > 1 && part.starts_with('0'))
            || !part.bytes().all(|byte| byte.is_ascii_digit())
        {
            return None;
        }
        octets[count] = part.parse().ok()?;
        count += 1;
    }
    (count >= 2).then_some(AddressMatcher::Cidr {
        network: std::net::Ipv4Addr::from(octets).into(),
        prefix: (8 * count) as u8,
    })
}

fn cidr_bounds(ip: std::net::IpAddr, prefix: u8) -> Option<(std::net::IpAddr, std::net::IpAddr)> {
    match ip {
        std::net::IpAddr::V4(ip) if prefix <= 32 => {
            let mask = u32::MAX.checked_shl((32 - prefix) as u32).unwrap_or(0);
            let low = u32::from(ip) & mask;
            Some((
                std::net::Ipv4Addr::from(low).into(),
                std::net::Ipv4Addr::from(low | !mask).into(),
            ))
        }
        std::net::IpAddr::V6(ip) if prefix <= 128 => {
            let mask = u128::MAX.checked_shl((128 - prefix) as u32).unwrap_or(0);
            let low = u128::from(ip) & mask;
            Some((
                std::net::Ipv6Addr::from(low).into(),
                std::net::Ipv6Addr::from(low | !mask).into(),
            ))
        }
        _ => None,
    }
}
impl std::str::FromStr for Address {
    type Err = String;
    fn from_str(input: &str) -> Result<Self, Self::Err> {
        let input = input.trim();
        if let Ok(ip) = input.parse::<std::net::IpAddr>() {
            return Ok(Self::Ip(ip));
        }
        let delimiter = if input.contains(':') { ':' } else { '-' };
        let parts: Vec<_> = input.split(delimiter).collect();
        if parts.len() != 6
            || parts
                .iter()
                .any(|p| p.len() != 2 || !p.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return Err("Enter a valid IPv4, IPv6, or six-octet MAC address".into());
        }
        let mut mac = [0; 6];
        for (i, part) in parts.iter().enumerate() {
            mac[i] = u8::from_str_radix(part, 16).map_err(|_| "Invalid MAC address")?;
        }
        Ok(Self::Mac(mac))
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum AddressDirection {
    Source,
    Destination,
    Either,
}
#[derive(Clone, Copy)]
struct AddressHit {
    entry: (f64, usize),
    source: bool,
    destination: bool,
}
impl AddressHit {
    fn matches(self, direction: AddressDirection) -> bool {
        match direction {
            AddressDirection::Source => self.source,
            AddressDirection::Destination => self.destination,
            AddressDirection::Either => true,
        }
    }
}

// A one-frame address has no per-direction heap allocations. Its protocol
// is available from the immutable packet row, including for an untimed frame.
enum AddressSeries {
    One(AddressHit),
    Many(Box<ManyAddressSeries>),
}
impl AddressSeries {
    fn timed<'a>(&'a self, direction: AddressDirection, packets: &'a [Packet]) -> OrderedTimes<'a> {
        match self {
            Self::One(hit) if hit.matches(direction) && hit.entry.0.is_finite() => {
                OrderedTimes::Pairs(std::slice::from_ref(&hit.entry))
            }
            Self::Many(series) => series.series(direction).view(packets),
            Self::One(_) => OrderedTimes::EMPTY,
        }
    }
    fn untimed(&self, direction: AddressDirection) -> &[usize] {
        match self {
            Self::One(hit) if hit.matches(direction) && !hit.entry.0.is_finite() => {
                std::slice::from_ref(&hit.entry.1)
            }
            Self::Many(series) => series.untimed(direction),
            Self::One(_) => &[],
        }
    }
    fn count(&self, direction: AddressDirection) -> usize {
        match self {
            Self::One(hit) => usize::from(hit.matches(direction)),
            Self::Many(series) => series.count(direction),
        }
    }
}
#[derive(Clone, Default)]
enum AddressProtocolCounts {
    #[default]
    Empty,
    // Stable arrival ID of the first packet seen in this direction. Its
    // immutable display row owns the exact protocol spelling.
    One(usize),
    Few(Box<[(String, usize)]>),
    Many(Box<BTreeMap<String, usize>>),
}

#[derive(Clone, Default)]
struct DirectionAddressSeries {
    timed: TimePostings,
    untimed: Vec<usize>,
    protocol_counts: AddressProtocolCounts,
    count: usize,
}
impl DirectionAddressSeries {
    fn note(&mut self, hit: AddressHit, protocol: &str, prior_packets: &[Packet]) {
        match &mut self.protocol_counts {
            AddressProtocolCounts::Empty => {
                self.protocol_counts = AddressProtocolCounts::One(hit.entry.1);
            }
            AddressProtocolCounts::One(first) => {
                let first = &prior_packets[*first].protocol;
                if first != protocol {
                    let old = (first.clone(), self.count);
                    let new = (protocol.to_owned(), 1);
                    let counts = if first.as_str() < protocol {
                        [old, new]
                    } else {
                        [new, old]
                    };
                    self.protocol_counts = AddressProtocolCounts::Few(Box::new(counts));
                }
            }
            AddressProtocolCounts::Few(counts) => {
                match counts.binary_search_by(|(name, _)| name.as_str().cmp(protocol)) {
                    Ok(slot) => counts[slot].1 += 1,
                    Err(slot) if counts.len() < 4 => {
                        let mut next = std::mem::take(counts).into_vec();
                        next.insert(slot, (protocol.to_owned(), 1));
                        *counts = next.into_boxed_slice();
                    }
                    Err(_) => {
                        let mut next: BTreeMap<_, _> =
                            std::mem::take(counts).into_vec().into_iter().collect();
                        next.insert(protocol.to_owned(), 1);
                        self.protocol_counts = AddressProtocolCounts::Many(Box::new(next));
                    }
                }
            }
            AddressProtocolCounts::Many(counts) => note_address_protocol(counts, protocol),
        }
        self.count += 1;
        if !hit.entry.0.is_finite() {
            self.untimed.push(hit.entry.1);
        }
    }
}

#[derive(Default)]
struct ManyAddressSeries {
    source: DirectionAddressSeries,
    destination: DirectionAddressSeries,
    // While one direction covers every hit, it also answers Either queries.
    // Materialize the union only when both source-only and destination-only
    // hits have been seen.
    either: Option<Box<DirectionAddressSeries>>,
}
impl ManyAddressSeries {
    fn covering_direction(&self) -> AddressDirection {
        if self.source.count >= self.destination.count {
            AddressDirection::Source
        } else {
            AddressDirection::Destination
        }
    }
    fn for_direction(&self, direction: AddressDirection) -> &DirectionAddressSeries {
        match direction {
            AddressDirection::Source => &self.source,
            AddressDirection::Destination => &self.destination,
            AddressDirection::Either => self
                .either
                .as_deref()
                .unwrap_or_else(|| self.for_direction(self.covering_direction())),
        }
    }
    fn recorded_direction_mut(
        &mut self,
        direction: AddressDirection,
    ) -> Option<&mut DirectionAddressSeries> {
        match direction {
            AddressDirection::Source => Some(&mut self.source),
            AddressDirection::Destination => Some(&mut self.destination),
            AddressDirection::Either => self.either.as_deref_mut(),
        }
    }
    fn needs_union(&self, hit: AddressHit) -> bool {
        self.either.is_none()
            && self.source.count != self.destination.count
            && !hit.matches(self.covering_direction())
    }
    fn series(&self, direction: AddressDirection) -> &TimePostings {
        &self.for_direction(direction).timed
    }
    fn count(&self, direction: AddressDirection) -> usize {
        self.for_direction(direction).count
    }
    fn untimed(&self, direction: AddressDirection) -> &[usize] {
        &self.for_direction(direction).untimed
    }
}
const ADDRESS_DIRECTIONS: [AddressDirection; 3] = [
    AddressDirection::Source,
    AddressDirection::Destination,
    AddressDirection::Either,
];

fn flow_seed_needs_fallback(
    time: f64,
    endpoints: &(Vec<Address>, Vec<Address>),
    ports: TransportPorts,
    packet: &DecodedPacket,
) -> bool {
    let has_ip = |side: &[Address]| side.iter().any(|address| matches!(address, Address::Ip(_)));
    if !time.is_finite()
        || (ports.source.is_some()
            && ports.destination.is_some()
            && has_ip(&endpoints.0)
            && has_ip(&endpoints.1))
    {
        return false;
    }
    // A missing projected socket is ambiguous, so consult the same parser
    // that defines the exact predicate while raw capture bytes are available.
    // ARP, ICMP, truncated and unsupported frames cannot become true matches.
    protocol_analyzer_core::inspect_transport(packet.linktype, &packet.data).is_some()
}

fn index_addresses(
    index: &mut SectionIndex,
    pending: &mut BTreeMap<(u32, Address, AddressDirection), Vec<(f64, usize)>>,
    id: usize,
    packet: &Packet,
    endpoints: &(Vec<Address>, Vec<Address>),
    prior_packets: &[Packet],
) {
    use std::collections::btree_map::Entry;

    let (source, destination) = endpoints;
    let mut all = source.clone();
    all.extend(
        destination
            .iter()
            .filter(|address| !source.contains(address))
            .cloned(),
    );
    for address in all {
        let hit = AddressHit {
            entry: (packet.time, id),
            source: source.contains(&address),
            destination: destination.contains(&address),
        };
        let entry = match index.addresses.entry(address.clone()) {
            Entry::Vacant(entry) => {
                entry.insert(AddressSeries::One(hit));
                continue;
            }
            Entry::Occupied(entry) => entry.into_mut(),
        };
        if let AddressSeries::One(prior) = entry {
            let mut promoted = Box::<ManyAddressSeries>::default();
            let protocol = &prior_packets[prior.entry.1].protocol;
            for direction in [AddressDirection::Source, AddressDirection::Destination] {
                if prior.matches(direction) {
                    let side = promoted.recorded_direction_mut(direction).unwrap();
                    side.note(*prior, protocol, prior_packets);
                    if prior.entry.0.is_finite() {
                        side.timed.push(prior.entry.1);
                    }
                }
            }
            *entry = AddressSeries::Many(promoted);
        }
        let AddressSeries::Many(series) = entry else {
            unreachable!("an occupied address has been promoted")
        };
        if series.needs_union(hit) {
            let prior_direction = series.covering_direction();
            series.either = Some(Box::new(series.for_direction(prior_direction).clone()));
            // Earlier hits in this batch may still await their sorted merge.
            if let Some(prior_times) = pending
                .get(&(packet.section, address.clone(), prior_direction))
                .cloned()
            {
                pending.insert(
                    (packet.section, address.clone(), AddressDirection::Either),
                    prior_times,
                );
            }
        }
        for direction in ADDRESS_DIRECTIONS {
            if !hit.matches(direction) {
                continue;
            }
            if let Some(side) = series.recorded_direction_mut(direction) {
                side.note(hit, &packet.protocol, prior_packets);
                if packet.time.is_finite() {
                    pending
                        .entry((packet.section, address.clone(), direction))
                        .or_default()
                        .push(hit.entry);
                }
            }
        }
    }
}

fn append_address_times(
    index: &mut BTreeMap<u32, SectionIndex>,
    pending: BTreeMap<(u32, Address, AddressDirection), Vec<(f64, usize)>>,
    packets: &[Packet],
) {
    for ((section, address, direction), times) in pending {
        let series = &mut index.get_mut(&section).unwrap().addresses;
        let AddressSeries::Many(postings) = series.get_mut(&address).unwrap() else {
            unreachable!("only repeated addresses have pending timestamps")
        };
        postings
            .recorded_direction_mut(direction)
            .unwrap()
            .timed
            .append(packets, times);
    }
}
#[derive(Clone, Default)]
struct AddressMatchTimes {
    times: Vec<(f64, usize)>,
}
#[derive(Clone, Debug, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub struct AppKey {
    pub effective: bool,
    pub pid: Option<i32>,
    pub name: Option<String>,
}
fn note_app_protocols(
    index: &mut SectionIndex,
    attribution: Option<&protocol_analyzer_core::pktap::ProcessAttribution>,
    protocol: &str,
) {
    fn note(index: &mut SectionIndex, key: Option<AppKey>, protocol: &str) {
        let visible = key.as_ref().is_none_or(|key| !key.effective);
        let protocols = index.app_protocol_counts.entry(key).or_insert_with(|| {
            index.visible_app_count += usize::from(visible);
            BTreeMap::new()
        });
        *protocols.entry(protocol.to_owned()).or_default() += 1;
    }
    let mut process_present = false;
    if let Some(attribution) = attribution {
        for (effective, identity) in [
            (false, &attribution.process),
            (true, &attribution.effective_process),
        ] {
            if let Some(identity) = identity {
                if !effective {
                    process_present = true;
                }
                let key = AppKey {
                    effective,
                    pid: identity.pid,
                    name: identity.name.clone(),
                };
                note(index, Some(key), protocol);
            }
        }
    }
    if !process_present {
        note(index, None, protocol);
    }
}
/// Snapshot built once per matcher/section; rebuild after `indexed_packets` changes.
pub struct AddressMatchIndex {
    session_id: u64,
    pub section: u32,
    pub indexed_packets: usize,
    pub matcher: AddressMatcher,
    pub direction: AddressDirection,
    timed: AddressMatchTimes,
    untimed: Vec<usize>,
    protocols: BTreeMap<String, usize>,
}
impl AddressMatchIndex {
    pub fn total(&self) -> usize {
        self.timed.times.len() + self.untimed.len()
    }
    pub fn indices(&self, start: f64, end: f64) -> impl DoubleEndedIterator<Item = usize> + '_ {
        self.timed.range(start, end).iter().map(|p| p.1)
    }
    pub fn latest(&self, start: f64, end: f64, limit: usize) -> Vec<usize> {
        self.indices(start, end).rev().take(limit).collect()
    }
    pub fn bins(&self, start: f64, end: f64, bins: usize) -> Vec<usize> {
        indexed_time_bins(OrderedTimes::Pairs(&self.timed.times), start, end, bins)
    }
    pub fn untimed_indices(&self) -> &[usize] {
        &self.untimed
    }
}
fn note_address_protocol(counts: &mut BTreeMap<String, usize>, protocol: &str) {
    if let Some(count) = counts.get_mut(protocol) {
        *count += 1;
    } else {
        counts.insert(protocol.to_owned(), 1);
    }
}

fn time_slice(entries: &[(f64, usize)], start: f64, end: f64) -> &[(f64, usize)] {
    if !start.is_finite() || !end.is_finite() || end <= start {
        return &[];
    }
    let first = entries.partition_point(|p| p.0 < start);
    let last = entries.partition_point(|p| p.0 < end);
    &entries[first..last]
}

impl AddressMatchTimes {
    fn range(&self, start: f64, end: f64) -> &[(f64, usize)] {
        time_slice(&self.times, start, end)
    }

    fn append(&mut self, mut incoming: Vec<(f64, usize)>) {
        incoming.sort_unstable_by(|a, b| a.0.total_cmp(&b.0).then(a.1.cmp(&b.1)));
        if self
            .times
            .last()
            .zip(incoming.first())
            .is_none_or(|(a, b)| a.0.total_cmp(&b.0).then(a.1.cmp(&b.1)).is_le())
        {
            self.times.extend(incoming);
            return;
        }
        // Merge from the end. Each disjoint old suffix moves at most once,
        // and an existing allocation with enough capacity can be reused.
        let mut old_end = self.times.len();
        let mut result_end = old_end + incoming.len();
        if result_end > self.times.capacity() {
            // Avoid doubling a large index when one late frame exhausts it.
            // A small reserve amortizes future appends without retaining a
            // second full-size table after this merge.
            self.times
                .reserve_exact(incoming.len().saturating_add(old_end / 16));
        }
        self.times.resize(result_end, (0.0, 0));
        for &entry in incoming.iter().rev() {
            let split = self.times[..old_end]
                .partition_point(|old| old.0.total_cmp(&entry.0).then(old.1.cmp(&entry.1)).is_le());
            result_end -= old_end - split;
            self.times.copy_within(split..old_end, result_end);
            result_end -= 1;
            self.times[result_end] = entry;
            old_end = split;
        }
    }
}

fn indexed_time_bins(times: OrderedTimes<'_>, start: f64, end: f64, bins: usize) -> Vec<usize> {
    if bins == 0 || !start.is_finite() || !end.is_finite() || end <= start {
        return vec![];
    }
    let lower = |x| times.partition_point(|p| p.0 < x);
    let mut previous = lower(start);
    let mut counts = Vec::with_capacity(bins);
    for index in 1..=bins {
        let next = lower(time_bin_edge(start, end, bins, index));
        counts.push(next.saturating_sub(previous));
        previous = next;
    }
    counts
}
fn time_bin_edge(start: f64, end: f64, bins: usize, index: usize) -> f64 {
    if index == bins {
        end
    } else {
        start + (end - start) * index as f64 / bins as f64
    }
}

/// Entries are already clipped to the half-open track window.
fn timestamp_bins(entries: OrderedTimes<'_>, start: f64, end: f64, bins: usize) -> Vec<usize> {
    let mut previous = 0;
    let mut counts = Vec::with_capacity(bins);
    for i in 1..bins {
        let edge = time_bin_edge(start, end, bins, i);
        let next = previous
            + entries
                .slice(previous..entries.len())
                .partition_point(|p| p.0 < edge);
        counts.push(next - previous);
        previous = next;
    }
    counts.push(entries.len() - previous);
    counts
}
pub use protocol_analyzer_core::Field;
/// Keep a bounded lookup table for recently seen values. Clearing the lookup
/// never invalidates packet references, and unique values do not grow the table.
struct SharedValues<T>(HashSet<Arc<T>>);
impl<T> Default for SharedValues<T> {
    fn default() -> Self {
        Self(HashSet::new())
    }
}
impl<T: Eq + Hash> SharedValues<T> {
    const CAPACITY: usize = 4096;

    fn intern(&mut self, value: T) -> Arc<T> {
        if let Some(existing) = self.0.get(&value) {
            return Arc::clone(existing);
        }
        if self.0.len() == Self::CAPACITY {
            self.0.clear();
        }
        let value = Arc::new(value);
        self.0.insert(Arc::clone(&value));
        value
    }
}

#[derive(Eq, Hash, PartialEq)]
pub struct PacketDisplay {
    pub protocol: String,
    labels: Arc<DisplayLabels>,
    pub info: Box<str>,
    endpoints: EndpointIds,
    ports: TransportPorts,
}

#[derive(Eq, Hash, PartialEq)]
pub struct DisplayLabels {
    pub source: String,
    pub destination: String,
}

impl std::ops::Deref for PacketDisplay {
    type Target = DisplayLabels;

    fn deref(&self) -> &Self::Target {
        &self.labels
    }
}

/// Labels depend only on recorded interface and link type. Limit the lookup
/// separately from the rows, which keep their own references after eviction.
#[derive(Default)]
struct DisplayLabelCache {
    values: BTreeMap<(u32, u32), Arc<DisplayLabels>>,
    last: Option<((u32, u32), Arc<DisplayLabels>)>,
}
impl DisplayLabelCache {
    fn get(&mut self, interface_id: u32, linktype: u32) -> Arc<DisplayLabels> {
        let key = (interface_id, linktype);
        if let Some((last_key, value)) = &self.last {
            if *last_key == key {
                return Arc::clone(value);
            }
        }
        let value = if let Some(value) = self.values.get(&key) {
            Arc::clone(value)
        } else {
            if self.values.len() == 4096 {
                self.values.clear();
            }
            let value = Arc::new(DisplayLabels {
                source: format!("if {interface_id}"),
                destination: format!("link {linktype}"),
            });
            self.values.insert(key, Arc::clone(&value));
            value
        };
        self.last = Some((key, Arc::clone(&value)));
        value
    }
}

#[derive(Clone, Eq, Hash, PartialEq)]
struct RecordedFormat {
    interface_id: u32,
    linktype: u32,
    ticks_per_second: Option<u64>,
    timestamp_offset_seconds: Option<i64>,
}

/// Stable format IDs avoid an eight-byte reference in every packet metadata row.
/// The bounded lookup may be cleared; previously assigned IDs remain valid.
#[derive(Default)]
struct RecordedFormats {
    values: Vec<RecordedFormat>,
    recent: std::collections::HashMap<RecordedFormat, u32>,
}
impl RecordedFormats {
    fn intern(&mut self, value: RecordedFormat) -> u32 {
        if let Some(&id) = self.recent.get(&value) {
            return id;
        }
        // Both live and file import are capped at two million frames, so an
        // accepted session cannot create more than two million formats.
        let id = u32::try_from(self.values.len()).expect("recorded format index exceeds u32");
        if self.recent.len() == SharedValues::<RecordedFormat>::CAPACITY {
            self.recent.clear();
        }
        self.values.push(value.clone());
        self.recent.insert(value, id);
        id
    }

    fn get(&self, id: u32) -> &RecordedFormat {
        &self.values[id as usize]
    }
}

/// Recorded facts not present in the display row. Keep the original ticks
/// and clock encoding exact; derived nanoseconds are only needed at ingestion.
struct PacketMetadata {
    ticks: u64,
    format: u32,
    has_ticks: bool,
    protocol_kind: ProtocolKind,
    icmpv4_kind: Option<Icmpv4Kind>,
}
impl PacketMetadata {
    fn new(packet: &DecodedPacket, formats: &mut RecordedFormats) -> Self {
        Self {
            ticks: packet.timestamp_ticks.unwrap_or_default(),
            format: formats.intern(RecordedFormat {
                interface_id: packet.interface_id,
                linktype: packet.linktype,
                ticks_per_second: packet.ticks_per_second,
                timestamp_offset_seconds: packet.timestamp_offset_seconds,
            }),
            has_ticks: packet.timestamp_ticks.is_some(),
            protocol_kind: packet.protocol_kind,
            icmpv4_kind: packet.icmpv4_kind,
        }
    }

    fn recorded_ticks(&self) -> Option<u64> {
        self.has_ticks.then_some(self.ticks)
    }
}

#[derive(Eq, PartialEq)]
struct Attribution(ProcessAttribution);
impl Hash for Attribution {
    fn hash<H: Hasher>(&self, state: &mut H) {
        for identity in [&self.0.process, &self.0.effective_process] {
            identity.as_ref().map(|p| (p.pid, &p.name)).hash(state);
        }
    }
}

pub struct Packet {
    pub time: f64,
    pub section: u32,
    pub original_len: u32,
    display: Arc<PacketDisplay>,
}
impl std::ops::Deref for Packet {
    type Target = PacketDisplay;

    fn deref(&self) -> &Self::Target {
        &self.display
    }
}
impl Packet {
    /// Search the same metadata shown by the packet filter. Reuses a buffer
    /// across candidate frames and accepts the already normalized query.
    pub fn matches_text(&self, text: &str, scratch: &mut String) -> bool {
        if text.is_empty() {
            return true;
        }
        scratch.clear();
        for field in [&self.protocol, &self.source, &self.destination] {
            scratch.push_str(field);
            scratch.push(' ');
        }
        scratch.push_str(&self.info);
        if scratch.is_ascii() {
            scratch.make_ascii_lowercase();
            scratch.contains(text)
        } else {
            scratch.to_lowercase().contains(text)
        }
    }
}
// A small session keeps these together by arrival ID. Once the spool exists,
// the complete column is released; packet rows carry no empty buffer headers.
struct ResidentFrame {
    data: Vec<u8>,
    fields: Vec<Field>,
}
// Each page stays unallocated until it contains a recorded fact. Arrival IDs
// and unknown values remain exact even when long ranges have no evidence.
const FRAME_FACT_PAGE: usize = 256;

struct OptionalFrameFacts<T>(Vec<Option<Box<[Option<T>; FRAME_FACT_PAGE]>>>);

impl<T> Default for OptionalFrameFacts<T> {
    fn default() -> Self {
        Self(Vec::new())
    }
}

impl<T> OptionalFrameFacts<T> {
    fn record(&mut self, id: usize, fact: T) {
        let page = id / FRAME_FACT_PAGE;
        if page >= self.0.len() {
            self.0.resize_with(page + 1, || None);
        }
        let values = self.0[page].get_or_insert_with(|| Box::new(std::array::from_fn(|_| None)));
        values[id % FRAME_FACT_PAGE] = Some(fact);
    }

    fn get(&self, id: usize) -> Option<&T> {
        self.0.get(id / FRAME_FACT_PAGE)?.as_ref()?[id % FRAME_FACT_PAGE].as_ref()
    }
}

pub struct Session {
    pub packets: Vec<Packet>,
    duration: f64,
    capture: Capture,
    pub sections: Vec<u32>,
    pub active_section: u32,
    synthetic: bool,
    origins: std::collections::BTreeMap<u32, i128>,
    index: BTreeMap<u32, SectionIndex>,
    metadata: Vec<PacketMetadata>,
    displays: SharedValues<PacketDisplay>,
    display_labels: DisplayLabelCache,
    formats: RecordedFormats,
    attribution_values: SharedValues<Attribution>,
    attributions: OptionalFrameFacts<Arc<Attribution>>,
    resident_frames: Vec<ResidentFrame>,
    directions: OptionalFrameFacts<protocol_analyzer_core::PacketDirection>,
    live_finished: bool,
    ingest_incomplete: bool,
    exact_recording_required: bool,
    original_recording: Option<Arc<std::sync::Mutex<std::fs::File>>>,
    imported_original: Option<ImportedOriginal>,
    raw_store: Option<RawStore>,
    raw_memory_bytes: usize,
    session_id: u64,
    endpoint_ids: BTreeMap<Address, usize>,
    endpoint_addresses: Vec<Address>,
    address_comparison: Option<AddressMatchIndex>,
    frame_query_cache: std::sync::Mutex<Option<session_worker::FrameQueryCache>>,
    frame_window_cache: std::sync::Mutex<Vec<session_worker::FrameWindowCache>>,
    custom_tracks: BTreeMap<u64, session_worker::CustomTrackIndex>,
    custom_track_prepare_after: u64,
}

/// Owns selected arrival IDs and an immutable share of the original recording.
/// Writing can finish independently of the active desktop session.
pub struct SelectionSource {
    subset: SelectionRecording,
    extension: &'static str,
}

enum SelectionRecording {
    Resident(protocol_analyzer_core::CaptureSubset),
    Imported {
        original: ImportedOriginal,
        ids: Vec<usize>,
    },
}

impl SelectionSource {
    pub fn extension(&self) -> &'static str {
        self.extension
    }

    pub fn format_label(&self) -> &'static str {
        match self.extension {
            "pcapng" => "PCAPNG",
            _ => "PCAP",
        }
    }

    pub fn write_new(&self, destination: &Path) -> Result<(), String> {
        match &self.subset {
            SelectionRecording::Resident(subset) => subset.write_new(destination),
            SelectionRecording::Imported { original, ids } => original.read(|file| {
                protocol_analyzer_core::export_recording_selection(file, ids, destination)
            })?,
        }
    }
}

/// Owned, decoded live batch. Preparation does not touch the session; commit
/// establishes stable arrival IDs and the session-relative time origin.
pub struct PreparedLiveBatch {
    capture: Capture,
    displays: Vec<PacketDisplay>,
    addresses: Vec<(Vec<Address>, Vec<Address>)>,
    attributions: Vec<Option<protocol_analyzer_core::pktap::ProcessAttribution>>,
    directions: Vec<Option<protocol_analyzer_core::PacketDirection>>,
    exact_required: bool,
    raw_bytes: usize,
}
impl PreparedLiveBatch {
    pub fn plain(
        source: protocol_analyzer_core::SourceMetadata,
        observations: Vec<protocol_analyzer_core::Observation>,
    ) -> Result<Self, String> {
        Self::prepare(source, observations, None)
    }
    pub fn evidenced(
        source: protocol_analyzer_core::SourceMetadata,
        frames: Vec<protocol_analyzer_core::ObservedFrame>,
    ) -> Result<Self, String> {
        let mut observations = Vec::with_capacity(frames.len());
        let mut evidence = Vec::with_capacity(frames.len());
        for frame in frames {
            observations.push(frame.observation);
            evidence.push((frame.attribution, frame.direction));
        }
        Self::prepare(source, observations, Some(evidence))
    }
    fn prepare(
        source: protocol_analyzer_core::SourceMetadata,
        observations: Vec<protocol_analyzer_core::Observation>,
        evidence: Option<
            Vec<(
                Option<protocol_analyzer_core::pktap::ProcessAttribution>,
                Option<protocol_analyzer_core::PacketDirection>,
            )>,
        >,
    ) -> Result<Self, String> {
        use protocol_analyzer_core::{Knowledge, StopReason};
        let exact_required = !observations.is_empty()
            && (evidence.is_some()
                || observations
                    .iter()
                    .any(|o| o.linktype == protocol_analyzer_core::pktap::DLT_PKTAP));
        let mut capture = Capture::from_observations(
            observations,
            source,
            StopReason::UserStopped,
            Knowledge::Unknown,
            Knowledge::Unknown,
        )?;
        let (attributions, directions) = match evidence {
            Some(records) => records.into_iter().unzip(),
            None => (
                (0..capture.packets.len())
                    .map(|i| capture.attribution(i))
                    .collect(),
                (0..capture.packets.len())
                    .map(|i| capture.packet_direction(i))
                    .collect(),
            ),
        };
        let addresses: Vec<_> = capture.packets.iter().map(endpoints).collect();
        let mut raw_bytes = 0usize;
        let mut labels = DisplayLabelCache::default();
        let displays = capture
            .packets
            .iter_mut()
            .map(|packet| {
                raw_bytes = raw_bytes.saturating_add(packet.data.len());
                packet_display(packet, &mut labels)
            })
            .collect();
        Ok(Self {
            capture,
            displays,
            addresses,
            attributions,
            directions,
            exact_required,
            raw_bytes,
        })
    }
}
impl Session {
    /// Publish the spool only once both the retained and new bytes are written.
    fn spill_to_disk(&mut self, incoming: &[DecodedPacket]) -> Result<(), String> {
        let mut store = RawStore::new()?;
        store.append_resident(
            self.resident_frames
                .iter()
                .map(|frame| frame.data.as_slice())
                .chain(incoming.iter().map(|frame| frame.data.as_slice())),
        )?;
        self.resident_frames = Vec::new();
        self.raw_store = Some(store);
        self.raw_memory_bytes = 0;
        Ok(())
    }
    /// Create an empty live session. Packet indices remain stable as batches arrive.
    pub fn new_live(source: protocol_analyzer_core::SourceMetadata) -> Result<Self, String> {
        use protocol_analyzer_core::{Knowledge, StopReason};
        Capture::from_observations(
            Vec::new(),
            source,
            StopReason::UserStopped,
            Knowledge::Unknown,
            Knowledge::Unknown,
        )
        .map(from_capture)
    }

    /// Opt in before capture starts. The index records the delivered session
    /// separately from a possible authoritative original recording.
    pub fn new_live_indexed(
        source: protocol_analyzer_core::SourceMetadata,
    ) -> Result<Self, String> {
        let mut session = Self::new_live(source)?;
        session.raw_store = Some(RawStore::create(true)?);
        Ok(session)
    }

    /// Use a pre-authentication reservation on the user-selected volume.
    #[cfg(unix)]
    pub fn new_live_managed(
        source: protocol_analyzer_core::SourceMetadata,
        reserved: &crate::recording_staging::ReservedCapture,
    ) -> Result<Self, String> {
        let mut session = Self::new_live(source)?;
        session.raw_store = Some(RawStore::create_managed(reserved)?);
        Ok(session)
    }

    /// Synchronous compatibility wrapper; background callers should prepare
    /// off-thread and call `commit_prepared` in capture order.
    pub fn append_live(
        &mut self,
        observations: Vec<protocol_analyzer_core::Observation>,
    ) -> Result<std::ops::Range<usize>, String> {
        let result = self
            .capture
            .source
            .clone()
            .ok_or_else(|| "live source unknown".to_owned())
            .and_then(|source| PreparedLiveBatch::plain(source, observations))
            .and_then(|batch| self.commit_prepared_impl(batch, true));
        if result.is_err() {
            self.ingest_incomplete = true;
        }
        result
    }
    pub fn append_live_evidenced(
        &mut self,
        frames: Vec<protocol_analyzer_core::ObservedFrame>,
    ) -> Result<std::ops::Range<usize>, String> {
        let result = self
            .capture
            .source
            .clone()
            .ok_or_else(|| "live source unknown".to_owned())
            .and_then(|source| PreparedLiveBatch::evidenced(source, frames))
            .and_then(|batch| self.commit_prepared_impl(batch, true));
        if result.is_err() {
            self.ingest_incomplete = true;
        }
        result
    }
    /// Mark a failed background preparation as missing from this capture.
    pub fn mark_ingest_incomplete(&mut self) {
        self.ingest_incomplete = true;
    }
    /// Commit exactly once and in input order. Failure marks the capture as
    /// incomplete so exact-recording attachment cannot mask missing frames.
    pub fn commit_prepared(
        &mut self,
        prepared: PreparedLiveBatch,
    ) -> Result<std::ops::Range<usize>, String> {
        self.commit_prepared_with_limits(prepared, RAW_STORAGE_LIMIT, LIVE_FRAME_COUNT_LIMIT)
    }
    fn commit_prepared_with_limits(
        &mut self,
        prepared: PreparedLiveBatch,
        max_bytes: u64,
        max_frames: usize,
    ) -> Result<std::ops::Range<usize>, String> {
        let result = self.commit_prepared_impl_with_limits(prepared, true, max_bytes, max_frames);
        if result.is_err() {
            self.ingest_incomplete = true;
        }
        result
    }
    fn commit_prepared_impl(
        &mut self,
        prepared: PreparedLiveBatch,
        live_storage_limit: bool,
    ) -> Result<std::ops::Range<usize>, String> {
        self.commit_prepared_impl_with_limits(
            prepared,
            live_storage_limit,
            RAW_STORAGE_LIMIT,
            LIVE_FRAME_COUNT_LIMIT,
        )
    }
    fn commit_prepared_impl_with_limits(
        &mut self,
        prepared: PreparedLiveBatch,
        live_storage_limit: bool,
        max_bytes: u64,
        max_frames: usize,
    ) -> Result<std::ops::Range<usize>, String> {
        if self.capture.format != "live" {
            return Err("cannot append to a file session".into());
        }
        if self.original_recording.is_some() {
            return Err("cannot append after the original recording has been attached".into());
        }
        if self.live_finished
            && self
                .raw_store
                .as_ref()
                .is_some_and(|store| store.index.is_some())
        {
            return Err("cannot append after the indexed session has stopped".into());
        }
        let PreparedLiveBatch {
            capture: mut batch,
            displays,
            addresses: batch_addresses,
            attributions,
            directions: batch_directions,
            exact_required,
            raw_bytes: new_bytes,
        } = prepared;
        let start = self.packets.len();
        let batch_attributions = attributions;
        let used = self.raw_capacity().0;
        if live_storage_limit {
            if used
                .checked_add(new_bytes as u64)
                .is_none_or(|n| n > max_bytes)
            {
                return Err(format!(
                    "采集帧数据达到 {} 上限；当前批次未写入，既有数据已保留。",
                    byte_limit_label(max_bytes)
                ));
            }
            if start
                .checked_add(batch.packets.len())
                .is_none_or(|n| n > max_frames)
            {
                return Err(format!(
                    "采集达到 {max_frames} 帧安全上限；当前批次未写入，既有数据已保留。"
                ));
            }
        }
        if self.raw_store.is_none()
            && self.raw_memory_bytes.saturating_add(new_bytes) > RAW_MEMORY_LIMIT
        {
            self.spill_to_disk(&batch.packets)?;
        } else if let Some(store) = &mut self.raw_store {
            if store.index.is_some() {
                store.append_indexed(batch.packets.iter().map(SpoolFrame::decoded))?;
            } else {
                store.append_resident(batch.packets.iter().map(|frame| frame.data.as_slice()))?;
            }
        } else {
            self.raw_memory_bytes = self.raw_memory_bytes.saturating_add(new_bytes);
        }
        for p in &batch.packets {
            if !self.sections.contains(&p.section) {
                self.sections.push(p.section);
            }
            if let Some(t) = p.timestamp_ns {
                self.origins.entry(p.section).or_insert(t);
            }
        }
        if start == 0 {
            self.active_section = self.sections.first().copied().unwrap_or(0);
        }
        // Prepare the complete affected sections before accumulating this batch.
        // This includes unknown frames preceding a known frame in the same batch.
        for (packet, attribution) in batch.packets.iter().zip(&batch_attributions) {
            if packet.timestamp_ns.is_some()
                && attribution
                    .as_ref()
                    .and_then(|a| a.process.as_ref())
                    .is_some()
            {
                self.index
                    .entry(packet.section)
                    .or_default()
                    .materialize_unknown();
            }
        }
        let mut incoming = BTreeMap::<u32, Vec<(f64, usize)>>::new();
        let mut protocol_incoming = BTreeMap::<(u32, String), Vec<(f64, usize)>>::new();
        let mut app_incoming = BTreeMap::<(u32, AppKey), Vec<(f64, usize)>>::new();
        let mut unknown_incoming = BTreeMap::<u32, Vec<(f64, usize)>>::new();
        let mut app_protocol_incoming =
            BTreeMap::<(u32, Option<AppKey>, String), Vec<(f64, usize)>>::new();
        let mut address_incoming = BTreeMap::new();
        for (offset, (mut p, mut display)) in batch.packets.drain(..).zip(displays).enumerate() {
            let id = start + offset;
            display.labels = self.display_labels.get(p.interface_id, p.linktype);
            display.endpoints = intern_endpoints(
                &batch_addresses[offset],
                &mut self.endpoint_ids,
                &mut self.endpoint_addresses,
            );
            let metadata = PacketMetadata::new(&p, &mut self.formats);
            let time = relative_time(p.timestamp_ns, p.section, &self.origins);
            let unsafe_flow_seed =
                flow_seed_needs_fallback(time, &batch_addresses[offset], display.ports, &p);
            if self.raw_store.is_none() {
                self.resident_frames.push(ResidentFrame {
                    data: std::mem::take(&mut p.data),
                    fields: std::mem::take(&mut p.fields),
                });
            }
            let view = Packet {
                time,
                section: p.section,
                original_len: p.original_len,
                display: self.displays.intern(display),
            };
            if view.section == self.active_section && view.time.is_finite() {
                self.duration = self.duration.max(view.time);
            }
            let entry = self.index.entry(view.section).or_default();
            entry.flow_seed_unsafe |= unsafe_flow_seed;
            index_addresses(
                entry,
                &mut address_incoming,
                id,
                &view,
                &batch_addresses[offset],
                &self.packets,
            );
            *entry.protocols.entry(view.protocol.clone()).or_default() += 1;
            note_app_protocols(
                entry,
                batch_attributions.get(offset).and_then(Option::as_ref),
                &view.protocol,
            );
            if view.time.is_finite() {
                incoming
                    .entry(view.section)
                    .or_default()
                    .push((view.time, id));
                protocol_incoming
                    .entry((view.section, view.protocol.clone()))
                    .or_default()
                    .push((view.time, id));
                if let Some(attr) = batch_attributions.get(offset).and_then(Option::as_ref) {
                    for (effective, identity) in
                        [(false, &attr.process), (true, &attr.effective_process)]
                    {
                        if let Some(identity) = identity {
                            let key = AppKey {
                                effective,
                                pid: identity.pid,
                                name: identity.name.clone(),
                            };
                            app_protocol_incoming
                                .entry((view.section, Some(key.clone()), view.protocol.clone()))
                                .or_default()
                                .push((view.time, id));
                            app_incoming
                                .entry((view.section, key))
                                .or_default()
                                .push((view.time, id));
                        }
                    }
                }
                if entry.unknown_materialized
                    && batch_attributions
                        .get(offset)
                        .and_then(Option::as_ref)
                        .and_then(|a| a.process.as_ref())
                        .is_none()
                {
                    app_protocol_incoming
                        .entry((view.section, None, view.protocol.clone()))
                        .or_default()
                        .push((view.time, id));
                    unknown_incoming
                        .entry(view.section)
                        .or_default()
                        .push((view.time, id));
                }
            } else {
                entry.untimed.push(id);
            }
            self.packets.push(view);
            self.metadata.push(metadata);
        }
        for (section, entries) in incoming {
            self.index
                .entry(section)
                .or_default()
                .times
                .append(&self.packets, entries);
        }
        for ((section, protocol), entries) in protocol_incoming {
            self.index
                .entry(section)
                .or_default()
                .protocol_times
                .entry(protocol)
                .or_default()
                .append(&self.packets, entries);
        }
        for ((section, app), entries) in app_incoming {
            self.index
                .entry(section)
                .or_default()
                .app_times
                .entry(app)
                .or_default()
                .append(&self.packets, entries);
        }
        for ((section, app, protocol), entries) in app_protocol_incoming {
            self.index
                .entry(section)
                .or_default()
                .app_protocol_times
                .entry(app)
                .or_default()
                .entry(protocol)
                .or_default()
                .append(&self.packets, entries);
        }
        for (section, entries) in unknown_incoming {
            self.index
                .entry(section)
                .or_default()
                .unknown_apps
                .append(&self.packets, entries);
        }
        append_address_times(&mut self.index, address_incoming, &self.packets);
        for (offset, attribution) in batch_attributions.into_iter().enumerate() {
            if let Some(attribution) = attribution {
                let attribution = self.attribution_values.intern(Attribution(attribution));
                self.attributions.record(start + offset, attribution);
            }
        }
        for (offset, direction) in batch_directions.into_iter().enumerate() {
            if let Some(direction) = direction {
                self.directions.record(start + offset, direction);
            }
        }
        self.exact_recording_required |= exact_required;
        self.capture.quality.truncated += batch.quality.truncated;
        self.refresh_address_comparison();
        Ok(start..self.packets.len())
    }

    /// Update the final source statistics after the capture backend has finished and drained.
    pub fn finish_live(
        &mut self,
        reason: protocol_analyzer_core::StopReason,
        dropped: protocol_analyzer_core::Knowledge<u64>,
        application_dropped: protocol_analyzer_core::Knowledge<u64>,
        filtered: protocol_analyzer_core::Knowledge<u64>,
    ) {
        self.capture.stop_reason = Some(reason);
        self.capture.quality.dropped = dropped;
        self.capture.quality.application_dropped = application_dropped;
        self.capture.quality.filtered = filtered;
        self.live_finished = true;
        if let Some(store) = &mut self.raw_store {
            store.service_checkpoint(Instant::now(), true);
        }
    }

    /// Schedule a committed private-spool prefix after draining prepared live frames.
    pub fn service_indexed_checkpoint(&mut self, now: Instant) {
        if !self.live_finished {
            if let Some(store) = &mut self.raw_store {
                store.service_checkpoint(now, false);
            }
        }
    }

    pub fn indexed_checkpoint_status(&self) -> IndexedCheckpointStatus {
        self.raw_store
            .as_ref()
            .and_then(|store| store.checkpoints.as_ref())
            .map_or(
                IndexedCheckpointStatus::Disabled,
                IndexedCheckpoints::status,
            )
    }

    pub fn indexed_durable_frames(&self) -> usize {
        self.raw_store
            .as_ref()
            .and_then(|store| store.checkpoints.as_ref())
            .map_or(0, IndexedCheckpoints::durable_rows)
    }
    pub fn indexed_cache_path(&self) -> Option<&Path> {
        self.raw_store
            .as_ref()
            .filter(|store| store.checkpoints.is_some())
            .map(|store| &**store.directory)
    }

    pub fn duration(&self) -> f64 {
        self.duration
    }
    pub fn data_revision(&self) -> DataRevision {
        DataRevision {
            session_id: self.session_id,
            packet_count: self.packets.len(),
        }
    }
    /// A borrowed indexed slice, constrained by both track and half-open selection.
    pub fn track_range<'a>(
        &'a self,
        section: u32,
        scope: TrackScope<'a>,
        start: f64,
        end: f64,
    ) -> Result<TrackRange<'a>, String> {
        if !start.is_finite() || !end.is_finite() || end < start {
            return Err("Invalid time range".into());
        }
        let entries: OrderedTimes<'a> = match scope {
            TrackScope::Overall => self
                .index
                .get(&section)
                .map_or(OrderedTimes::EMPTY, |idx| idx.times.view(&self.packets)),
            TrackScope::Application(key) => self
                .index
                .get(&section)
                .and_then(|idx| match key {
                    Some(k) => idx.app_times.get(k),
                    None => Some(idx.unknown_app_times()),
                })
                .map_or(OrderedTimes::EMPTY, |s| s.view(&self.packets)),
            TrackScope::Address(index) => {
                if index.session_id != self.session_id || index.section != section {
                    return Err("Address index belongs to a different session or section".into());
                }
                if index.indexed_packets != self.packets.len() {
                    return Err("Address index must be updated after packets are appended".into());
                }
                OrderedTimes::Pairs(&index.timed.times)
            }
        };
        Ok(TrackRange::between(entries, start, end))
    }
    /// Whether an appended, timed frame changes this track in this range.
    /// Replacing a session invalidates every revision, even if packet counts match.
    pub fn track_changed_since(
        &self,
        revision: DataRevision,
        section: u32,
        scope: TrackScope<'_>,
        start: f64,
        end: f64,
    ) -> Result<bool, String> {
        if !start.is_finite() || !end.is_finite() || end < start {
            return Err("Invalid time range".into());
        }
        if let TrackScope::Address(index) = scope {
            if index.session_id != self.session_id || index.section != section {
                return Err("Address index belongs to a different session or section".into());
            }
        }
        if revision.session_id != self.session_id || revision.packet_count > self.packets.len() {
            return Ok(true);
        }
        let address_bounds = match scope {
            TrackScope::Address(index) => Some(match &index.matcher {
                AddressMatcher::Exact(address) => (address.clone(), address.clone()),
                AddressMatcher::Cidr { network, prefix } => {
                    let (a, b) = cidr_bounds(*network, *prefix)
                        .ok_or("CIDR prefix exceeds address width")?;
                    (Address::Ip(a), Address::Ip(b))
                }
            }),
            _ => None,
        };
        for id in revision.packet_count..self.packets.len() {
            let p = &self.packets[id];
            if p.section != section || !p.time.is_finite() || p.time < start || p.time >= end {
                continue;
            }
            let matches = match scope {
                TrackScope::Overall => true,
                TrackScope::Application(key) => match key {
                    None => self
                        .attribution_ref(id)
                        .and_then(|a| a.process.as_ref())
                        .is_none(),
                    Some(key) => self
                        .attribution_ref(id)
                        .and_then(|a| {
                            if key.effective {
                                a.effective_process.as_ref()
                            } else {
                                a.process.as_ref()
                            }
                        })
                        .is_some_and(|p| p.pid == key.pid && p.name == key.name),
                },
                TrackScope::Address(index) => {
                    let (low, high) = address_bounds.as_ref().unwrap();
                    let endpoints = &p.endpoints;
                    let has = |side: &EndpointSide| {
                        side.contains_range(&self.endpoint_addresses, low, high)
                    };
                    match index.direction {
                        AddressDirection::Source => has(&endpoints.source),
                        AddressDirection::Destination => has(&endpoints.destination),
                        AddressDirection::Either => {
                            has(&endpoints.source) || has(&endpoints.destination)
                        }
                    }
                }
            };
            if matches {
                return Ok(true);
            }
        }
        Ok(false)
    }
    /// Return cached density counts; unchanged or irrelevant appended data avoids rebinning.
    pub fn cached_time_bins<'a>(
        &self,
        cache: &'a mut TimeBinCache,
        section: u32,
        start: f64,
        end: f64,
        bins: usize,
        style_key: u64,
    ) -> &'a [usize] {
        let key = (section, start.to_bits(), end.to_bits(), bins, style_key);
        let unchanged = cache.key == Some(key)
            && cache.revision.is_some_and(|r| {
                !self
                    .track_changed_since(r, section, TrackScope::Overall, start, end)
                    .unwrap_or(true)
            });
        if unchanged {
            cache.hits += 1;
        } else {
            cache.values = self.time_bins(section, start, end, bins);
            cache.key = Some(key);
            cache.rebuilds += 1;
        }
        cache.revision = Some(self.data_revision());
        &cache.values
    }
    /// Indexed range in timestamp order; bounds are relative seconds, [start, end).
    pub fn time_indices(
        &self,
        section: u32,
        start: f64,
        end: f64,
    ) -> impl Iterator<Item = usize> + '_ {
        self.index.get(&section).into_iter().flat_map(move |idx| {
            let times = idx.times.view(&self.packets);
            let a = times.partition_point(|p| p.0 < start);
            let b = times.partition_point(|p| p.0 < end).max(a);
            times.slice(a..b).ids()
        })
    }
    /// Up to `limit` most recent IDs in a time range, newest first.
    pub fn recent_indices(&self, section: u32, start: f64, end: f64, limit: usize) -> Vec<usize> {
        let Some(idx) = self.index.get(&section) else {
            return vec![];
        };
        if !start.is_finite() || !end.is_finite() || end <= start {
            return vec![];
        }
        TrackRange::between(idx.times.view(&self.packets), start, end).latest(limit)
    }
    /// Advance over known timestamps; identical timestamps advance by arrival ID.
    pub fn replay_next(
        &self,
        section: u32,
        previous: Option<(f64, usize)>,
    ) -> Option<(f64, usize)> {
        let times = self.index.get(&section)?.times.view(&self.packets);
        let at = match previous {
            None => 0,
            Some((t, id)) if t.is_finite() => {
                times.partition_point(|p| p.0.total_cmp(&t).then(p.1.cmp(&id)).is_le())
            }
            _ => return None,
        };
        times.get(at)
    }
    pub fn replay_previous(
        &self,
        section: u32,
        next: Option<(f64, usize)>,
    ) -> Option<(f64, usize)> {
        let times = self.index.get(&section)?.times.view(&self.packets);
        let at = match next {
            None => times.len(),
            Some((t, id)) if t.is_finite() => {
                times.partition_point(|p| p.0.total_cmp(&t).then(p.1.cmp(&id)).is_lt())
            }
            _ => return None,
        };
        at.checked_sub(1).and_then(|i| times.get(i))
    }
    pub fn untimed_indices(&self, section: u32) -> &[usize] {
        self.index
            .get(&section)
            .map_or(&[], |idx| idx.untimed.as_slice())
    }
    /// Min/max relative seconds; live captures can have negative times from clock reordering.
    pub fn time_bounds(&self, section: u32) -> Option<(f64, f64)> {
        let times = self.index.get(&section)?.times.view(&self.packets);
        Some((times.get(0)?.0, times.last()?.0))
    }
    /// Exact counts for equally sized half-open bins, using indexed binary searches.
    pub fn time_bins(&self, section: u32, start: f64, end: f64, bins: usize) -> Vec<usize> {
        let times = self
            .index
            .get(&section)
            .map_or(OrderedTimes::EMPTY, |idx| idx.times.view(&self.packets));
        indexed_time_bins(times, start, end, bins)
    }
    pub fn protocol_counts(&self, section: u32) -> Option<&BTreeMap<String, usize>> {
        self.index.get(&section).map(|idx| &idx.protocols)
    }
    /// Entire section, including frames with unknown timestamps. Either counts a frame once.
    pub fn address_total(
        &self,
        section: u32,
        address: &Address,
        direction: AddressDirection,
    ) -> usize {
        self.index
            .get(&section)
            .and_then(|i| i.addresses.get(address))
            .map_or(0, |s| s.count(direction))
    }
    /// Number of matched frames in a half-open relative-time interval.
    pub fn address_count(
        &self,
        section: u32,
        address: &Address,
        direction: AddressDirection,
        start: f64,
        end: f64,
    ) -> usize {
        if !start.is_finite() || !end.is_finite() || end <= start {
            return 0;
        }
        self.index
            .get(&section)
            .and_then(|i| i.addresses.get(address))
            .map_or(0, |s| {
                let times = s.timed(direction, &self.packets);
                times.partition_point(|p| p.0 < end) - times.partition_point(|p| p.0 < start)
            })
    }
    pub fn address_bins(
        &self,
        section: u32,
        address: &Address,
        direction: AddressDirection,
        start: f64,
        end: f64,
        bins: usize,
    ) -> Vec<usize> {
        if bins == 0 || !start.is_finite() || !end.is_finite() || end <= start {
            return vec![];
        }
        self.index
            .get(&section)
            .and_then(|i| i.addresses.get(address))
            .map_or_else(
                || vec![0; bins],
                |s| {
                    timestamp_bins(
                        TrackRange::between(s.timed(direction, &self.packets), start, end).entries,
                        start,
                        end,
                        bins,
                    )
                },
            )
    }
    /// Matching arrival IDs in timestamp order, with arrival ID as the tie-breaker.
    pub fn address_indices(
        &self,
        section: u32,
        address: &Address,
        direction: AddressDirection,
        start: f64,
        end: f64,
    ) -> impl Iterator<Item = usize> + '_ {
        self.index
            .get(&section)
            .filter(|_| end.is_finite())
            .and_then(|i| i.addresses.get(address))
            .map_or(OrderedTimes::EMPTY, |s| {
                TrackRange::between(s.timed(direction, &self.packets), start, end).entries
            })
            .iter()
            .map(|p| p.1)
    }
    /// Build an indexed snapshot for a typed exact address or CIDR matcher.
    pub fn address_match_index(
        &self,
        section: u32,
        matcher: AddressMatcher,
        direction: AddressDirection,
    ) -> Result<AddressMatchIndex, String> {
        let mut result = AddressMatchIndex {
            session_id: self.session_id,
            section,
            indexed_packets: self.packets.len(),
            matcher,
            direction,
            timed: AddressMatchTimes::default(),
            untimed: Vec::new(),
            protocols: BTreeMap::new(),
        };
        let bounds = match &result.matcher {
            AddressMatcher::Exact(address) => (address.clone(), address.clone()),
            AddressMatcher::Cidr { network, prefix } => {
                let (low, high) =
                    cidr_bounds(*network, *prefix).ok_or("CIDR prefix exceeds address width")?;
                (Address::Ip(low), Address::Ip(high))
            }
        };
        if let Some(index) = self.index.get(&section) {
            for (_, series) in index.addresses.range(bounds.0..=bounds.1) {
                result
                    .timed
                    .times
                    .extend(series.timed(direction, &self.packets).iter());
                result.untimed.extend_from_slice(series.untimed(direction));
            }
        }
        result
            .timed
            .times
            .sort_unstable_by(|a, b| a.0.total_cmp(&b.0).then(a.1.cmp(&b.1)));
        result.timed.times.dedup_by_key(|p| p.1);
        result.untimed.sort_unstable();
        result.untimed.dedup();
        for id in result
            .timed
            .times
            .iter()
            .map(|entry| entry.1)
            .chain(result.untimed.iter().copied())
        {
            note_address_protocol(&mut result.protocols, &self.packets[id].protocol);
        }
        Ok(result)
    }
    /// Append new packet IDs to an existing query snapshot without rebuilding old results.
    pub fn update_address_match_index(&self, cache: &mut AddressMatchIndex) -> Result<(), String> {
        if cache.session_id != self.session_id || cache.indexed_packets > self.packets.len() {
            return Err("Address match index belongs to a different session".into());
        }
        let bounds = match &cache.matcher {
            AddressMatcher::Exact(address) => (address.clone(), address.clone()),
            AddressMatcher::Cidr { network, prefix } => {
                let (low, high) =
                    cidr_bounds(*network, *prefix).ok_or("CIDR prefix exceeds address width")?;
                (Address::Ip(low), Address::Ip(high))
            }
        };
        let matches = |side: &EndpointSide| {
            side.contains_range(&self.endpoint_addresses, &bounds.0, &bounds.1)
        };
        let mut timed = Vec::new();
        for id in cache.indexed_packets..self.packets.len() {
            let p = &self.packets[id];
            if p.section != cache.section {
                continue;
            }
            let endpoints = &p.endpoints;
            let matched = match cache.direction {
                AddressDirection::Source => matches(&endpoints.source),
                AddressDirection::Destination => matches(&endpoints.destination),
                AddressDirection::Either => {
                    matches(&endpoints.source) || matches(&endpoints.destination)
                }
            };
            if matched {
                note_address_protocol(&mut cache.protocols, &p.protocol);
                if p.time.is_finite() {
                    timed.push((p.time, id));
                } else {
                    cache.untimed.push(id);
                }
            }
        }
        cache.timed.append(timed);
        cache.indexed_packets = self.packets.len();
        Ok(())
    }
    /// A single address comparison belongs to the current section. Host
    /// comparisons already have their own postings, so only prefixes are cached.
    pub fn set_address_comparison(
        &mut self,
        matcher: &AddressMatcher,
        direction: AddressDirection,
    ) -> Result<(), String> {
        self.address_comparison = match matcher {
            AddressMatcher::Exact(_) => None,
            AddressMatcher::Cidr { .. } => {
                if self
                    .comparison_index(self.active_section, matcher, direction)
                    .is_some()
                {
                    return Ok(());
                }
                Some(self.address_match_index(self.active_section, matcher.clone(), direction)?)
            }
        };
        Ok(())
    }

    pub fn clear_address_comparison(&mut self) {
        self.address_comparison = None;
    }

    fn comparison_index(
        &self,
        section: u32,
        matcher: &AddressMatcher,
        direction: AddressDirection,
    ) -> Option<&AddressMatchIndex> {
        self.address_comparison.as_ref().filter(|index| {
            index.section == section && &index.matcher == matcher && index.direction == direction
        })
    }

    fn refresh_address_comparison(&mut self) {
        if let Some(mut comparison) = self.address_comparison.take() {
            if comparison.section == self.active_section {
                self.update_address_match_index(&mut comparison)
                    .expect("address comparison belongs to this session");
                self.address_comparison = Some(comparison);
            } else {
                self.set_address_comparison(&comparison.matcher, comparison.direction)
                    .expect("address comparison was already validated");
            }
        }
    }

    /// `None` selects frames without an explicitly recorded process identity.
    pub fn app_indices(
        &self,
        section: u32,
        key: Option<&AppKey>,
        start: f64,
        end: f64,
    ) -> impl Iterator<Item = usize> + '_ {
        self.index
            .get(&section)
            .and_then(|i| match key {
                Some(key) => i.app_times.get(key),
                None => Some(i.unknown_app_times()),
            })
            .filter(|_| end.is_finite())
            .map_or(OrderedTimes::EMPTY, |s| {
                TrackRange::between(s.view(&self.packets), start, end).entries
            })
            .ids()
    }
    /// Indexed protocol IDs in timestamp and arrival order, excluding untimed frames.
    pub fn protocol_indices(
        &self,
        section: u32,
        protocol: &str,
        start: f64,
        end: f64,
    ) -> impl Iterator<Item = usize> + '_ {
        self.index
            .get(&section)
            .and_then(|idx| idx.protocol_times.get(protocol))
            .filter(|_| end.is_finite())
            .map_or(OrderedTimes::EMPTY, |s| {
                TrackRange::between(s.view(&self.packets), start, end).entries
            })
            .ids()
    }
    pub fn unknown_app_bins(&self, section: u32, start: f64, end: f64, bins: usize) -> Vec<usize> {
        if bins == 0 || !start.is_finite() || !end.is_finite() || end <= start {
            return vec![];
        }
        self.index.get(&section).map_or_else(
            || vec![0; bins],
            |idx| {
                indexed_time_bins(
                    idx.unknown_app_times().view(&self.packets),
                    start,
                    end,
                    bins,
                )
            },
        )
    }
    /// Return only attribution explicitly recorded in a supported PKTAP frame.
    pub fn attribution(&self, index: usize) -> Option<ProcessAttribution> {
        self.attribution_ref(index).cloned()
    }
    fn attribution_ref(&self, index: usize) -> Option<&ProcessAttribution> {
        self.attributions
            .get(index)
            .map(|attribution| &attribution.0)
    }
    /// Return only direction recorded by the capture interface.
    pub fn packet_direction(
        &self,
        index: usize,
    ) -> Option<protocol_analyzer_core::PacketDirection> {
        self.directions.get(index).copied()
    }
    /// Absolute packet time reconstructed with Core's integer clock conversion.
    pub fn packet_timestamp_ns(&self, index: usize) -> Option<i128> {
        let metadata = self.metadata.get(index)?;
        let ticks = i128::from(metadata.recorded_ticks()?);
        let format = self.formats.get(metadata.format);
        let frequency = i128::from(format.ticks_per_second?);
        let offset = i128::from(format.timestamp_offset_seconds?);
        Some((ticks * 1_000_000_000).checked_div(frequency)? + offset * 1_000_000_000)
    }

    pub fn section_origin_ns(&self, section: u32) -> Option<i128> {
        self.origins.get(&section).copied()
    }

    /// Recorded link-layer type, available without reading frame bytes.
    pub fn packet_linktype(&self, index: usize) -> Option<u32> {
        self.metadata
            .get(index)
            .map(|packet| self.formats.get(packet.format).linktype)
    }
    /// Recorded interface within the frame's section. Interface numbers can be
    /// reused across sections and must be compared together with the section.
    pub fn packet_interface(&self, index: usize) -> Option<u32> {
        self.metadata
            .get(index)
            .map(|packet| self.formats.get(packet.format).interface_id)
    }
    /// Decoded outer ICMPv4 subtype, if the type byte was captured.
    pub fn packet_icmpv4_kind(&self, index: usize) -> Option<Icmpv4Kind> {
        self.metadata
            .get(index)
            .and_then(|packet| packet.icmpv4_kind)
    }
    fn display_address<'a>(&'a self, side: &EndpointSide) -> Option<&'a Address> {
        let mut addresses = side.ids().map(|id| &self.endpoint_addresses[id]);
        let first = addresses.next()?;
        if matches!(first, Address::Ip(_)) {
            Some(first)
        } else {
            addresses
                .find(|address| matches!(address, Address::Ip(_)))
                .or(Some(first))
        }
    }

    /// Project the already decoded addresses and ports for one visible row.
    /// This uses the existing metadata and performs no spool reads or decoding.
    pub fn packet_endpoints(&self, index: usize) -> (String, String) {
        let packet = &self.packets[index];
        (
            format_endpoint(
                self.display_address(&packet.endpoints.source),
                packet.ports.source,
            ),
            format_endpoint(
                self.display_address(&packet.endpoints.destination),
                packet.ports.destination,
            ),
        )
    }

    /// Socket endpoints for connection comparison, using the same precedence as
    /// display projection while avoiding a format-and-parse round trip.
    pub fn packet_socket_endpoints(
        &self,
        index: usize,
    ) -> Option<(std::net::SocketAddr, std::net::SocketAddr)> {
        fn socket(address: Option<&Address>, port: Option<u16>) -> Option<std::net::SocketAddr> {
            let Address::Ip(ip) = address? else {
                return None;
            };
            Some(std::net::SocketAddr::new(*ip, port?))
        }
        let packet = &self.packets[index];
        socket(
            self.display_address(&packet.endpoints.source),
            packet.ports.source,
        )
        .zip(socket(
            self.display_address(&packet.endpoints.destination),
            packet.ports.destination,
        ))
    }

    /// Test a bidirectional flow using inexpensive decoded facts first, then
    /// confirm possible matches against the captured bytes. A failed spool
    /// read or incomplete transport observation is unknown, not a match.
    fn matches_transport_flow(
        &self,
        id: usize,
        key: &protocol_analyzer_core::TransportFlowKey,
    ) -> Option<bool> {
        let packet = self.packets.get(id)?;
        if packet.section != key.section || self.packet_interface(id)? != key.interface {
            return Some(false);
        }
        let kind = self.metadata.get(id)?.protocol_kind;
        let expected = match key.protocol {
            protocol_analyzer_core::TransportProtocol::Tcp => {
                protocol_analyzer_core::ProtocolKind::Tcp
            }
            protocol_analyzer_core::TransportProtocol::Udp => {
                protocol_analyzer_core::ProtocolKind::Udp
            }
        };
        if matches!(
            kind,
            protocol_analyzer_core::ProtocolKind::Tcp | protocol_analyzer_core::ProtocolKind::Udp
        ) && kind != expected
        {
            return Some(false);
        }
        if let Some((source, destination)) = self.packet_socket_endpoints(id) {
            if (source, destination) != (key.a, key.b) && (destination, source) != (key.a, key.b) {
                return Some(false);
            }
        }
        let linktype = self.packet_linktype(id)?;
        let raw = self.raw(id).ok()?;
        let observed = protocol_analyzer_core::inspect_transport(linktype, &raw)?;
        Some(observed.flow_key(packet.section, key.interface) == *key)
    }

    /// Retrieve captured bytes by stable arrival ID. May read from the private spool.
    pub fn raw(&self, index: usize) -> Result<Vec<u8>, String> {
        match &self.raw_store {
            Some(store) => store.read(index),
            None => self
                .resident_frames
                .get(index)
                .map(|frame| frame.data.clone())
                .ok_or_else(|| "Frame index out of range".into()),
        }
    }
    #[cfg(test)]
    pub fn has_spooled_raw(&self) -> bool {
        self.raw_store.is_some() && self.resident_frames.is_empty()
    }
    /// Re-decode one selected packet from its original captured bytes if needed.
    pub fn fields(&self, index: usize) -> Result<Vec<Field>, String> {
        use protocol_analyzer_core::{Knowledge, Observation, SourceMetadata, StopReason};

        let p = self.packets.get(index).ok_or("Frame index out of range")?;
        if let Some(frame) = self.resident_frames.get(index) {
            return Ok(frame.fields.clone());
        }
        let mut capture = Capture::from_observations(
            vec![Observation {
                timestamp_ticks: None,
                ticks_per_second: None,
                timestamp_offset_seconds: None,
                interface_id: 0,
                section: 0,
                linktype: self.formats.get(self.metadata[index].format).linktype,
                original_len: p.original_len,
                data: self.raw(index)?,
            }],
            SourceMetadata {
                backend: "detail decode".into(),
                interface: None,
                clock: None,
            },
            StopReason::Completed,
            Knowledge::Unknown,
            Knowledge::Unknown,
        )?;
        Ok(std::mem::take(&mut capture.packets[0].fields))
    }
    pub fn captured_len(&self, index: usize) -> Option<usize> {
        match &self.raw_store {
            Some(store) if store.index.is_some() => store
                .indexed_lengths
                .get(index)
                .copied()
                .map(|len| len as usize),
            Some(store) => store.span(index).map(|(_, len)| len),
            None => self
                .resident_frames
                .get(index)
                .map(|frame| frame.data.len()),
        }
    }
    /// Current captured frame bytes and the configured live-session byte quota.
    pub fn raw_capacity(&self) -> (u64, u64) {
        (
            self.raw_store
                .as_ref()
                .map_or(self.raw_memory_bytes as u64, |store| store.size),
            RAW_STORAGE_LIMIT,
        )
    }
    /// Counts per protocol and half-open time bin; unknown timestamps are excluded.
    pub fn protocol_bins(
        &self,
        section: u32,
        start: f64,
        end: f64,
        bins: usize,
    ) -> BTreeMap<String, Vec<usize>> {
        self.index
            .get(&section)
            .map(|idx| {
                idx.protocol_times
                    .iter()
                    .map(|(name, series)| {
                        (
                            name.clone(),
                            indexed_time_bins(series.view(&self.packets), start, end, bins),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default()
    }
    /// Cached per-protocol chart series; one cache instance per chart/range.
    pub fn cached_protocol_bins<'a>(
        &self,
        cache: &'a mut ProtocolBinCache,
        section: u32,
        start: f64,
        end: f64,
        bins: usize,
        style_key: u64,
    ) -> &'a BTreeMap<String, Vec<usize>> {
        let key = (section, start.to_bits(), end.to_bits(), bins, style_key);
        let unchanged = cache.key == Some(key)
            && cache.revision.is_some_and(|r| {
                !self
                    .track_changed_since(r, section, TrackScope::Overall, start, end)
                    .unwrap_or(true)
            });
        if unchanged {
            cache.hits += 1;
        } else {
            cache.values = self.protocol_bins(section, start, end, bins);
            cache.key = Some(key);
            cache.rebuilds += 1;
        }
        cache.revision = Some(self.data_revision());
        &cache.values
    }
    /// Explicit PKTAP identities only; process and effective process are kept distinct.
    pub fn app_bins(
        &self,
        section: u32,
        start: f64,
        end: f64,
        bins: usize,
    ) -> BTreeMap<AppKey, Vec<usize>> {
        self.index
            .get(&section)
            .map(|idx| {
                idx.app_times
                    .iter()
                    .map(|(key, series)| {
                        (
                            key.clone(),
                            indexed_time_bins(series.view(&self.packets), start, end, bins),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default()
    }
    pub fn select_section(&mut self, section: u32) {
        self.active_section = section;
        self.refresh_address_comparison();
        self.duration = self
            .packets
            .iter()
            .filter(|p| p.section == section && p.time.is_finite())
            .fold(0.0_f64, |a, p| a.max(p.time));
    }
    pub fn capture_source(&self) -> Option<&protocol_analyzer_core::SourceMetadata> {
        self.capture.source.as_ref()
    }

    pub fn capture_quality(&self) -> &protocol_analyzer_core::Quality {
        &self.capture.quality
    }

    pub fn provenance(&self) -> String {
        use protocol_analyzer_core::Knowledge;
        fn count(value: &Knowledge<u64>) -> String {
            match value {
                Knowledge::Known(n) => n.to_string(),
                Knowledge::Unknown => "unknown".into(),
            }
        }
        let source = self
            .capture
            .source
            .as_ref()
            .map(|s| {
                format!(
                    "{} | interface {} | clock {}",
                    s.backend,
                    s.interface.as_deref().unwrap_or("unknown"),
                    s.clock.as_deref().unwrap_or("unknown")
                )
            })
            .unwrap_or_else(|| {
                if self.synthetic {
                    "Synthetic demo".into()
                } else {
                    format!("{} file", self.capture.format)
                }
            });
        let origin = match self.capture.metadata_origin {
            Some(protocol_analyzer_core::MetadataOrigin::LiveBackend) => "live source",
            Some(protocol_analyzer_core::MetadataOrigin::RecordedInFile) => {
                "metadata recorded in file"
            }
            None => "no source metadata",
        };
        let mut summary = format!(
            "{} | {} | kernel dropped {} | queue dropped {} | filtered {} | truncated {}",
            source,
            origin,
            count(&self.capture.quality.dropped),
            count(&self.capture.quality.application_dropped),
            count(&self.capture.quality.filtered),
            self.capture.quality.truncated
        );
        if matches!(
            self.indexed_checkpoint_status(),
            IndexedCheckpointStatus::Failed(_)
        ) {
            summary.push_str(" | 私有报文索引检查点写入失败");
        }
        summary
    }
    pub fn format(&self) -> &str {
        self.capture.format
    }
    pub fn selection_export_blocker(&self) -> Option<&'static str> {
        match self.capture.format {
            "pcap" | "pcapng" => None,
            "live" => Some("请先另存完整抓包，再打开保存的文件以导出选区。"),
            _ => Some("此格式无法保真导出选区，请使用另存完整抓包。"),
        }
    }

    pub fn selection_export_source(&self, ids: Vec<usize>) -> Result<SelectionSource, String> {
        if let Some(reason) = self.selection_export_blocker() {
            return Err(reason.into());
        }
        if ids.last().is_some_and(|&id| id >= self.packets.len()) {
            return Err("选区包含无效的原记录编号。".into());
        }
        let subset = if let Some(original) = &self.imported_original {
            if ids.windows(2).any(|pair| pair[0] >= pair[1]) {
                return Err(
                    "selection indices must be unique and in original arrival order".into(),
                );
            }
            SelectionRecording::Imported {
                original: original.clone(),
                ids,
            }
        } else {
            SelectionRecording::Resident(self.capture.plan_export_selection(ids)?)
        };
        Ok(SelectionSource {
            subset,
            extension: self.capture.format,
        })
    }
    /// Attach an already-open, completed and runtime-verified PCAPNG recording.
    /// The caller must verify the recording is complete, contains all delivered
    /// frames and any frames dropped by the UI queue, and cannot be modified after
    /// this call. The session owns the handle and never resolves a path or follows
    /// a symlink. Reopening it can recover frames not present in the live view.
    pub fn set_original_recording(&mut self, mut recording: std::fs::File) -> Result<(), String> {
        use std::io::{Read, Seek, SeekFrom};
        if self.capture.format != "live" || !self.live_finished {
            return Err("original recording requires a finished live session".into());
        }
        if self.ingest_incomplete
            || !matches!(
                self.capture.quality.application_dropped,
                protocol_analyzer_core::Knowledge::Known(_)
            )
            || matches!(
                self.capture.stop_reason,
                Some(protocol_analyzer_core::StopReason::Failed(_))
            )
        {
            return Err("original recording cannot be attached: complete ingestion and a known queue-drop count are required".into());
        }
        if self.original_recording.is_some() {
            return Err("original recording already attached".into());
        }
        if !recording.metadata().map_err(|e| e.to_string())?.is_file() {
            return Err("original recording must be a regular file".into());
        }
        recording
            .seek(SeekFrom::Start(0))
            .map_err(|e| e.to_string())?;
        let mut magic = [0u8; 4];
        recording
            .read_exact(&mut magic)
            .map_err(|e| format!("cannot read original recording: {e}"))?;
        if magic != [0x0a, 0x0d, 0x0d, 0x0a] {
            return Err("original recording is not PCAPNG".into());
        }
        recording
            .seek(SeekFrom::Start(0))
            .map_err(|e| e.to_string())?;
        self.original_recording = Some(Arc::new(std::sync::Mutex::new(recording)));
        Ok(())
    }
    fn write_live_pcapng(&self, path: &Path) -> Result<(), String> {
        if self.metadata.len() != self.packets.len() {
            return Err("live packet metadata mismatch".into());
        }
        LiveExportInfo::from_session(self)?.write_live_pcapng(
            path,
            self.packets.len(),
            |id| {
                let packet = &self.packets[id];
                let metadata = &self.metadata[id];
                let format = self.formats.get(metadata.format);
                let len = self.captured_len(id).ok_or("live frame missing")?;
                Ok(FrameLocator {
                    raw_offset: 0,
                    captured_len: u32::try_from(len)
                        .map_err(|_| "invalid captured or original length")?,
                    original_len: packet.original_len,
                    section: packet.section,
                    interface: format.interface_id,
                    linktype: format.linktype,
                    ticks: metadata.recorded_ticks(),
                    frequency: format.ticks_per_second,
                    timestamp_offset_seconds: format.timestamp_offset_seconds,
                })
            },
            |id, _| self.raw(id),
        )
    }
    /// Save exact original bytes to a new path. Existing files are never overwritten.
    pub fn save_new(&self, destination: &Path) -> Result<(), String> {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let parent = destination
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = parent.join(format!(
            ".protocol-analyzer-{}-{id}.tmp",
            std::process::id()
        ));
        create_private_dir(&dir).map_err(|e| format!("Cannot create temporary directory: {e}"))?;
        let tmp = dir.join("capture");
        let result = (|| {
            if let Some(original) = &self.imported_original {
                original.read(|file| copy_original(file, &tmp))??;
            } else if self.capture.format == "live" {
                if let Some(recording) = &self.original_recording {
                    use std::io::{Seek, SeekFrom};
                    let mut input = recording
                        .lock()
                        .map_err(|_| "original recording lock poisoned")?;
                    input.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
                    copy_original(&mut input, &tmp)?;
                } else if self.exact_recording_required {
                    return Err("Saving this capture requires its verified original PCAPNG recording; reconstructing it could lose recorded metadata".into());
                } else {
                    self.write_live_pcapng(&tmp)?;
                }
            } else {
                self.capture.export_original(&tmp)?;
            }
            std::fs::File::open(&tmp)
                .and_then(|f| f.sync_all())
                .map_err(|e| format!("Cannot sync temporary file: {e}"))?;
            std::fs::hard_link(&tmp, destination)
                .map_err(|e| format!("Cannot create destination (choose a new filename): {e}"))?;
            Ok(())
        })();
        let _ = std::fs::remove_file(&tmp);
        let _ = std::fs::remove_dir(&dir);
        result
    }
}
struct LiveExportInfo<'a> {
    source: &'a protocol_analyzer_core::SourceMetadata,
    stop: &'a protocol_analyzer_core::StopReason,
    quality: &'a protocol_analyzer_core::Quality,
}

impl<'a> LiveExportInfo<'a> {
    fn from_session(session: &'a Session) -> Result<Self, String> {
        Ok(Self {
            source: session
                .capture
                .source
                .as_ref()
                .ok_or("capture source unknown")?,
            stop: session
                .capture
                .stop_reason
                .as_ref()
                .ok_or("capture stop reason unknown")?,
            quality: &session.capture.quality,
        })
    }

    fn write_live_pcapng(
        self,
        path: &Path,
        count_frames: usize,
        facts: impl Fn(usize) -> Result<FrameLocator, String>,
        mut read_raw: impl FnMut(usize, FrameLocator) -> Result<Vec<u8>, String>,
    ) -> Result<(), String> {
        use protocol_analyzer_core::{Knowledge, StopReason};
        use std::io::{BufWriter, Write};
        fn hex(s: &str) -> String {
            s.as_bytes().iter().map(|b| format!("{b:02x}")).collect()
        }
        fn optional(s: Option<&str>) -> String {
            s.map(hex).unwrap_or_else(|| "-".into())
        }
        fn count(k: &Knowledge<u64>) -> String {
            match k {
                Knowledge::Known(n) => n.to_string(),
                Knowledge::Unknown => "?".into(),
            }
        }
        fn option(out: &mut Vec<u8>, kind: u16, data: &[u8]) -> Result<(), String> {
            let len = u16::try_from(data.len()).map_err(|_| "PCAPNG option too long")?;
            out.extend_from_slice(&kind.to_le_bytes());
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(data);
            out.resize((out.len() + 3) & !3, 0);
            Ok(())
        }
        fn block(w: &mut impl Write, kind: u32, body: &[u8]) -> Result<(), String> {
            let size = u32::try_from(body.len().checked_add(12).ok_or("PCAPNG block too large")?)
                .map_err(|_| "PCAPNG block too large")?;
            w.write_all(&kind.to_le_bytes())
                .and_then(|_| w.write_all(&size.to_le_bytes()))
                .and_then(|_| w.write_all(body))
                .and_then(|_| w.write_all(&size.to_le_bytes()))
                .map_err(|e| e.to_string())
        }
        if count_frames == 0 {
            return Err("empty live session has no known interface format".into());
        }
        let first = facts(0)?;
        let frequency = first.frequency.ok_or("timestamp frequency unknown")?;
        let resolution = (0u8..=19)
            .find(|&e| 10u64.checked_pow(e as u32) == Some(frequency))
            .or_else(|| {
                (0u8..=63)
                    .find(|&e| 2u64.checked_pow(e as u32) == Some(frequency))
                    .map(|e| 0x80 | e)
            })
            .ok_or("timestamp frequency cannot be represented in PCAPNG")?;
        let offset = first
            .timestamp_offset_seconds
            .ok_or("timestamp offset unknown")?;
        if first.linktype > u16::MAX as u32 {
            return Err("linktype cannot be represented in PCAPNG".into());
        }
        let validate = |record: FrameLocator| -> Result<(), String> {
            if record.captured_len > record.original_len {
                return Err("invalid captured or original length".into());
            }
            if record.section != first.section
                || record.interface != first.interface
                || record.linktype != first.linktype
                || record.frequency != first.frequency
                || record.timestamp_offset_seconds != first.timestamp_offset_seconds
                || record.ticks.is_none()
            {
                return Err(
                    "live export requires one interface and known, consistent timestamp metadata"
                        .into(),
                );
            }
            Ok(())
        };
        for id in 0..count_frames {
            validate(facts(id)?)?;
        }
        let source = self.source;
        let (stop, failure) = match self.stop {
            StopReason::Completed => ("completed", String::new()),
            StopReason::UserStopped => ("user", String::new()),
            StopReason::Failed(e) => ("failed", hex(e)),
        };
        let q = self.quality;
        let comment = format!(
            "protocol-analyzer-session-v1\nbackend={}\ninterface={}\nclock={}\nstop={}\nfailure={}\nkernel_dropped={}\napplication_dropped={}\nfiltered={}",
            hex(&source.backend),
            optional(source.interface.as_deref()),
            optional(source.clock.as_deref()),
            stop,
            failure,
            count(&q.dropped),
            count(&q.application_dropped),
            count(&q.filtered)
        );
        let mut shb = Vec::new();
        shb.extend_from_slice(&0x1a2b3c4du32.to_le_bytes());
        shb.extend_from_slice(&1u16.to_le_bytes());
        shb.extend_from_slice(&0u16.to_le_bytes());
        shb.extend_from_slice(&(-1i64).to_le_bytes());
        option(&mut shb, 1, comment.as_bytes())?;
        option(&mut shb, 0, &[])?;
        let mut idb = Vec::new();
        idb.extend_from_slice(&(first.linktype as u16).to_le_bytes());
        idb.extend_from_slice(&0u16.to_le_bytes());
        idb.extend_from_slice(&0u32.to_le_bytes());
        option(&mut idb, 9, &[resolution])?;
        option(&mut idb, 14, &offset.to_le_bytes())?;
        if let Some(name) = &source.interface {
            option(&mut idb, 2, name.as_bytes())?;
        }
        option(&mut idb, 0, &[])?;
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options.open(path).map_err(|e| e.to_string())?;
        let mut writer = BufWriter::new(file);
        block(&mut writer, 0x0a0d0d0a, &shb)?;
        block(&mut writer, 1, &idb)?;
        for id in 0..count_frames {
            let record = facts(id)?;
            validate(record)?;
            let data = read_raw(id, record)?;
            if data.len() != record.captured_len as usize {
                return Err("live frame bytes do not match the captured length".into());
            }
            let ticks = record.ticks.unwrap();
            let mut body = Vec::with_capacity(20 + data.len().saturating_add(3) / 4 * 4);
            body.extend_from_slice(&0u32.to_le_bytes());
            body.extend_from_slice(&((ticks >> 32) as u32).to_le_bytes());
            body.extend_from_slice(&(ticks as u32).to_le_bytes());
            body.extend_from_slice(&(data.len() as u32).to_le_bytes());
            body.extend_from_slice(&record.original_len.to_le_bytes());
            body.extend_from_slice(&data);
            body.resize((body.len() + 3) & !3, 0);
            block(&mut writer, 6, &body)?;
        }
        writer.flush().map_err(|e| e.to_string())
    }
}
fn copy_original(input: &mut std::fs::File, destination: &Path) -> Result<(), String> {
    use std::io::{BufWriter, Write};
    let output = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(destination)
        .map_err(|e| e.to_string())?;
    let mut output = BufWriter::new(output);
    std::io::copy(input, &mut output).map_err(|e| e.to_string())?;
    output.flush().map_err(|e| e.to_string())
}

fn relative_time(
    t: Option<i128>,
    section: u32,
    origins: &std::collections::BTreeMap<u32, i128>,
) -> f64 {
    t.map(|t| (t - origins.get(&section).copied().unwrap_or(t)) as f64 / 1e9)
        .unwrap_or(f64::NAN)
}
fn packet_display(p: &mut DecodedPacket, labels: &mut DisplayLabelCache) -> PacketDisplay {
    let ports = transport_ports(p);
    let mut info = std::mem::take(&mut p.summary);
    if info.contains('→') {
        info = info.replace('→', "->");
    }
    PacketDisplay {
        protocol: std::mem::take(&mut p.protocol),
        labels: labels.get(p.interface_id, p.linktype),
        info: info.into_boxed_str(),
        endpoints: EndpointIds::default(),
        ports,
    }
}
fn format_endpoint(address: Option<&Address>, port: Option<u16>) -> String {
    match (address, port) {
        (Some(Address::Ip(ip)), Some(port)) => std::net::SocketAddr::new(*ip, port).to_string(),
        (Some(Address::Ip(ip)), None) => ip.to_string(),
        (Some(Address::Mac(mac)), _) => format!(
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            mac[0], mac[1], mac[2], mac[3], mac[4], mac[5],
        ),
        (None, _) => "未知".into(),
    }
}
// Core emits transport fields only for captured outer TCP/UDP port bytes.
fn transport_ports(packet: &DecodedPacket) -> TransportPorts {
    let names = match packet.protocol.as_str() {
        "TCP" => ["TCP source port", "TCP destination port"],
        "UDP" => ["UDP source port", "UDP destination port"],
        _ => return TransportPorts::default(),
    };
    let port = |name| {
        let field = packet
            .fields
            .iter()
            .find(|field| field.name == name && field.len == 2)?;
        let bytes = packet
            .data
            .get(field.offset..field.offset.checked_add(2)?)?;
        Some(u16::from_be_bytes(bytes.try_into().ok()?))
    };
    TransportPorts {
        source: port(names[0]),
        destination: port(names[1]),
    }
}
// Only inspect addresses in the outer link/network headers. Never search payload bytes.
fn endpoints(p: &protocol_analyzer_core::Packet) -> (Vec<Address>, Vec<Address>) {
    fn add(out: &mut Vec<Address>, address: Address) {
        if !out.contains(&address) {
            out.push(address);
        }
    }
    fn ip(bytes: &[u8]) -> Option<Address> {
        match bytes.len() {
            4 => Some(Address::Ip(
                std::net::Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]).into(),
            )),
            16 => Some(Address::Ip(
                std::net::Ipv6Addr::from(<[u8; 16]>::try_from(bytes).ok()?).into(),
            )),
            _ => None,
        }
    }
    let mut source = Vec::new();
    let mut destination = Vec::new();
    for f in &p.fields {
        let Some(bytes) = f
            .offset
            .checked_add(f.len)
            .and_then(|end| p.data.get(f.offset..end))
        else {
            continue;
        };
        let target = match f.name.as_str() {
            "Ethernet source" | "IPv4 source" | "IPv6 source" => &mut source,
            "Ethernet destination" | "IPv4 destination" | "IPv6 destination" => &mut destination,
            _ => continue,
        };
        let address = if f.name.starts_with("Ethernet") {
            <[u8; 6]>::try_from(bytes).ok().map(Address::Mac)
        } else {
            ip(bytes)
        };
        if let Some(address) = address {
            add(target, address);
        }
    }
    let (linktype, data) = if p.linktype == protocol_analyzer_core::pktap::DLT_PKTAP {
        let Some(inner) = protocol_analyzer_core::pktap::inner_frame_view(&p.data) else {
            return (source, destination);
        };
        let Some(bytes) = p.data.get(inner.payload_offset..) else {
            return (source, destination);
        };
        (inner.linktype, bytes)
    } else {
        (p.linktype, p.data.as_slice())
    };
    let (kind, off) = if linktype == 1 {
        if data.len() < 14 {
            return (source, destination);
        }
        add(
            &mut destination,
            Address::Mac(data[0..6].try_into().unwrap()),
        );
        add(&mut source, Address::Mac(data[6..12].try_into().unwrap()));
        let mut kind = u16::from_be_bytes([data[12], data[13]]);
        let mut off = 14usize;
        while matches!(kind, 0x8100 | 0x88a8 | 0x9100) {
            let Some(tag) = data.get(off..off + 4) else {
                return (source, destination);
            };
            kind = u16::from_be_bytes([tag[2], tag[3]]);
            off += 4;
        }
        (kind, off)
    } else if linktype == 101 {
        match data.first().map(|v| v >> 4) {
            Some(4) => (0x0800, 0),
            Some(6) => (0x86dd, 0),
            _ => return (source, destination),
        }
    } else {
        return (source, destination);
    };
    let Some(payload) = data.get(off..) else {
        return (source, destination);
    };
    match kind {
        0x0800 if payload.len() >= 20 && payload[0] >> 4 == 4 => {
            let ihl = ((payload[0] & 15) as usize) * 4;
            let total = u16::from_be_bytes([payload[2], payload[3]]) as usize;
            if ihl >= 20 && payload.len() >= ihl && total >= ihl {
                add(&mut source, ip(&payload[12..16]).unwrap());
                add(&mut destination, ip(&payload[16..20]).unwrap());
            }
        }
        0x86dd if payload.len() >= 40 && payload[0] >> 4 == 6 => {
            add(&mut source, ip(&payload[8..24]).unwrap());
            add(&mut destination, ip(&payload[24..40]).unwrap());
        }
        0x0806 if payload.len() >= 8 => {
            let htype = u16::from_be_bytes([payload[0], payload[1]]);
            let ptype = u16::from_be_bytes([payload[2], payload[3]]);
            let hlen = payload[4] as usize;
            let plen = payload[5] as usize;
            if let Some(end) = 8usize
                .checked_add(hlen.saturating_mul(2))
                .and_then(|x| x.checked_add(plen.saturating_mul(2)))
            {
                if payload.len() >= end {
                    let sha = &payload[8..8 + hlen];
                    let spa = &payload[8 + hlen..8 + hlen + plen];
                    let tha = &payload[8 + hlen + plen..8 + hlen + plen + hlen];
                    let tpa = &payload[8 + hlen + plen + hlen..end];
                    if htype == 1 && hlen == 6 {
                        add(&mut source, Address::Mac(sha.try_into().unwrap()));
                        add(&mut destination, Address::Mac(tha.try_into().unwrap()));
                    }
                    if (ptype == 0x0800 && plen == 4) || (ptype == 0x86dd && plen == 16) {
                        add(&mut source, ip(spa).unwrap());
                        add(&mut destination, ip(tpa).unwrap());
                    }
                }
            }
        }
        _ => {}
    }
    (source, destination)
}
#[cfg(unix)]
fn create_private_dir(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new().mode(0o700).create(path)
}
#[cfg(not(unix))]
fn create_private_dir(path: &Path) -> std::io::Result<()> {
    std::fs::create_dir(path)
}
pub fn from_capture(mut capture: Capture) -> Session {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT_SESSION: AtomicU64 = AtomicU64::new(0);
    let raw_memory_bytes = capture
        .packets
        .iter()
        .fold(0usize, |n, p| n.saturating_add(p.data.len()));
    let live_finished = capture.format == "live" && !capture.packets.is_empty();
    let exact_recording_required = capture.format == "live"
        && capture
            .packets
            .iter()
            .any(|p| p.linktype == protocol_analyzer_core::pktap::DLT_PKTAP);
    let mut origins = std::collections::BTreeMap::<u32, i128>::new();
    let mut sections = Vec::new();
    for p in &capture.packets {
        if !sections.contains(&p.section) {
            sections.push(p.section);
        }
        if let Some(t) = p.timestamp_ns {
            origins
                .entry(p.section)
                .and_modify(|old| *old = (*old).min(t))
                .or_insert(t);
        }
    }
    let active_section = sections.first().copied().unwrap_or(0);
    let mut attribution_values = SharedValues::default();
    let mut attributions = OptionalFrameFacts::default();
    let mut directions = OptionalFrameFacts::default();
    for id in 0..capture.packets.len() {
        if let Some(attribution) = capture.attribution(id) {
            attributions.record(id, attribution_values.intern(Attribution(attribution)));
        }
        if let Some(direction) = capture.packet_direction(id) {
            directions.record(id, direction);
        }
    }
    let decoded = std::mem::take(&mut capture.packets);
    // A failed spool creation leaves the imported bytes accessible in memory.
    let raw_store = if raw_memory_bytes > RAW_MEMORY_LIMIT {
        RawStore::new()
            .and_then(|mut store| {
                store.append_resident(decoded.iter().map(|frame| frame.data.as_slice()))?;
                Ok(store)
            })
            .ok()
    } else {
        None
    };
    let mut displays = SharedValues::default();
    let mut display_labels = DisplayLabelCache::default();
    let mut formats = RecordedFormats::default();
    let mut packets = Vec::with_capacity(decoded.len());
    let mut metadata = Vec::with_capacity(decoded.len());
    let mut resident_frames = if raw_store.is_some() {
        Vec::new()
    } else {
        Vec::with_capacity(decoded.len())
    };
    let mut endpoint_ids = BTreeMap::new();
    let mut endpoint_addresses = Vec::new();
    let mut index = BTreeMap::<u32, SectionIndex>::new();
    let mut address_incoming = BTreeMap::new();
    for (id, mut p) in decoded.into_iter().enumerate() {
        let addresses = endpoints(&p);
        let mut display = packet_display(&mut p, &mut display_labels);
        display.endpoints =
            intern_endpoints(&addresses, &mut endpoint_ids, &mut endpoint_addresses);
        let display = displays.intern(display);
        let facts = PacketMetadata::new(&p, &mut formats);
        let t = relative_time(p.timestamp_ns, p.section, &origins);
        let attr = attributions.get(id).map(|attribution| &attribution.0);
        let idx = index.entry(p.section).or_default();
        idx.flow_seed_unsafe |= flow_seed_needs_fallback(t, &addresses, display.ports, &p);
        *idx.protocols.entry(display.protocol.clone()).or_default() += 1;
        note_app_protocols(idx, attr, &display.protocol);
        if t.is_finite() {
            if attr.and_then(|a| a.process.as_ref()).is_some() {
                idx.materialize_unknown();
            }
            idx.times.push(id);
            idx.protocol_times
                .entry(display.protocol.clone())
                .or_default()
                .push(id);
            if let Some(attr) = attr {
                for (effective, identity) in
                    [(false, &attr.process), (true, &attr.effective_process)]
                {
                    if let Some(identity) = identity {
                        let key = AppKey {
                            effective,
                            pid: identity.pid,
                            name: identity.name.clone(),
                        };
                        idx.app_protocol_times
                            .entry(Some(key.clone()))
                            .or_default()
                            .entry(display.protocol.clone())
                            .or_default()
                            .push(id);
                        idx.app_times.entry(key).or_default().push(id);
                    }
                }
            }
            if idx.unknown_materialized && attr.and_then(|a| a.process.as_ref()).is_none() {
                idx.app_protocol_times
                    .entry(None)
                    .or_default()
                    .entry(display.protocol.clone())
                    .or_default()
                    .push(id);
                idx.unknown_apps.push(id);
            }
        } else {
            idx.untimed.push(id);
        }
        metadata.push(facts);
        if raw_store.is_none() {
            resident_frames.push(ResidentFrame {
                data: p.data,
                fields: p.fields,
            });
        }
        let packet = Packet {
            time: t,
            section: p.section,
            original_len: p.original_len,
            display,
        };
        index_addresses(
            idx,
            &mut address_incoming,
            id,
            &packet,
            &addresses,
            &packets,
        );
        packets.push(packet);
    }
    append_address_times(&mut index, address_incoming, &packets);
    for idx in index.values_mut() {
        idx.times.sort(&packets);
        idx.unknown_apps.sort(&packets);
        for series in idx
            .protocol_times
            .values_mut()
            .chain(idx.app_times.values_mut())
        {
            series.sort(&packets);
        }
        for series in idx
            .app_protocol_times
            .values_mut()
            .flat_map(BTreeMap::values_mut)
        {
            series.sort(&packets);
        }
    }
    let mut session = Session {
        packets,
        duration: 0.0,
        capture,
        sections,
        active_section,
        synthetic: false,
        origins,
        index,
        metadata,
        displays,
        display_labels,
        formats,
        attribution_values,
        attributions,
        resident_frames,
        directions,
        live_finished,
        ingest_incomplete: false,
        exact_recording_required,
        original_recording: None,
        imported_original: None,
        raw_memory_bytes: if raw_store.is_some() {
            0
        } else {
            raw_memory_bytes
        },
        raw_store,
        session_id: NEXT_SESSION.fetch_add(1, Ordering::Relaxed),
        endpoint_ids,
        endpoint_addresses,
        address_comparison: None,
        frame_query_cache: std::sync::Mutex::new(None),
        frame_window_cache: std::sync::Mutex::new(Vec::new()),
        custom_tracks: BTreeMap::new(),
        custom_track_prepare_after: 0,
    };
    session.select_section(active_section);
    session
}
pub fn open(path: &Path) -> Result<Session, String> {
    use std::io::Read;
    // Keep a managed recording leased until its independent import snapshot
    // is complete, even when the archive UI closes during this background job.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    let _managed_capture_lease = {
        let resolved = path.canonicalize().map_err(|e| e.to_string())?;
        let directory = resolved.parent().ok_or("capture parent missing")?;
        managed_lease::shared_managed_directory(directory, |path, _| {
            crate::recording_staging::ReservedCapture::validate_sealed_directory(path)
        })
        .map_err(|e| format!("无法锁定原始录制：{e}"))?
    };
    let store = RawStore::new()?;
    let original = ImportedOriginal::snapshot(path, &store.directory)?;
    match open_streamed(&original, store) {
        Ok(session) => Ok(session),
        Err(FileStreamError::Unsupported(reason)) => original.read(|file| {
            let size = file.metadata().map_err(|e| e.to_string())?.len();
            if size > IMPORT_FALLBACK_LIMIT {
                return Err(format!(
                    "Capture requires the legacy fallback ({reason}), limited to 64 MiB; file is {size} bytes"
                ));
            }
            preflight_fallback(file, IMPORT_FRAME_COUNT_LIMIT)?;
            use std::io::{Seek, SeekFrom};
            file.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
            let mut bytes = Vec::new();
            file.take(IMPORT_FALLBACK_LIMIT + 1)
                .read_to_end(&mut bytes)
                .map_err(|e| e.to_string())?;
            if bytes.len() as u64 > IMPORT_FALLBACK_LIMIT {
                return Err("Capture grew beyond the 64 MiB legacy fallback limit while opening".into());
            }
            let capture = Capture::from_bytes(bytes).map_err(|e| e.to_string())?;
            if capture.packets.len() > IMPORT_FRAME_COUNT_LIMIT {
                return Err("Capture exceeds the 2,000,000 frame import limit".into());
            }
            Ok(from_capture(capture))
        })?,
        Err(error) => Err(error.to_string()),
    }
}

/// Count records before the legacy decoder allocates a Vec for every packet.
/// This is deliberately a bounded structural scan; the normal decoder remains
/// responsible for full format validation.
fn preflight_fallback(file: &mut std::fs::File, max_frames: usize) -> Result<(), String> {
    use std::io::{Read, Seek, SeekFrom};
    file.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
    let mut magic = [0; 4];
    file.read_exact(&mut magic).map_err(|e| e.to_string())?;
    let mut count = 0usize;
    if matches!(
        magic,
        [0xd4, 0xc3, 0xb2, 0xa1]
            | [0xa1, 0xb2, 0xc3, 0xd4]
            | [0x4d, 0x3c, 0xb2, 0xa1]
            | [0xa1, 0xb2, 0x3c, 0x4d]
    ) {
        let little = matches!(magic, [0xd4, 0xc3, 0xb2, 0xa1] | [0x4d, 0x3c, 0xb2, 0xa1]);
        file.seek(SeekFrom::Start(24)).map_err(|e| e.to_string())?;
        let len = file.metadata().map_err(|e| e.to_string())?.len();
        loop {
            let mut header = [0; 16];
            match file.read(&mut header[..1]) {
                Ok(0) => break,
                Ok(1) => file
                    .read_exact(&mut header[1..])
                    .map_err(|e| e.to_string())?,
                Ok(_) => unreachable!(),
                Err(e) => return Err(e.to_string()),
            }
            let word = |bytes: [u8; 4]| {
                if little {
                    u32::from_le_bytes(bytes)
                } else {
                    u32::from_be_bytes(bytes)
                }
            };
            let captured_len = u64::from(word(header[8..12].try_into().unwrap()));
            let end = file
                .stream_position()
                .map_err(|e| e.to_string())?
                .checked_add(captured_len)
                .ok_or("PCAP record length overflow")?;
            if end > len {
                return Err("Truncated PCAP record in fallback preflight".into());
            }
            file.seek(SeekFrom::Start(end)).map_err(|e| e.to_string())?;
            count = count.checked_add(1).ok_or("Capture frame count overflow")?;
            if count > max_frames {
                return Err(format!(
                    "Capture exceeds the {max_frames} frame import limit"
                ));
            }
        }
        return Ok(());
    }
    // PCAPNG unsupported-block fallback. Count packet-bearing blocks while
    // validating lengths sufficiently to guarantee forward progress.
    if magic != [0x0a, 0x0d, 0x0d, 0x0a] {
        return Err("Unrecognized capture format in fallback preflight".into());
    }
    file.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
    let len = file.metadata().map_err(|e| e.to_string())?.len();
    let (mut pos, mut little) = (0u64, true);
    while pos < len {
        let mut head = [0; 12];
        file.read_exact(&mut head).map_err(|e| e.to_string())?;
        if head[..4] == [0x0a, 0x0d, 0x0d, 0x0a] {
            little = match &head[8..12] {
                [0x4d, 0x3c, 0x2b, 0x1a] => true,
                [0x1a, 0x2b, 0x3c, 0x4d] => false,
                _ => return Err("Invalid PCAPNG byte-order magic".into()),
            };
        }
        let word = |bytes: [u8; 4]| {
            if little {
                u32::from_le_bytes(bytes)
            } else {
                u32::from_be_bytes(bytes)
            }
        };
        let block_type = word(head[..4].try_into().unwrap());
        let block_len = u64::from(word(head[4..8].try_into().unwrap()));
        if block_len < 12
            || block_len % 4 != 0
            || pos.checked_add(block_len).is_none_or(|end| end > len)
        {
            return Err("Invalid PCAPNG block length in fallback preflight".into());
        }
        if matches!(block_type, 2 | 3 | 6) {
            count = count.checked_add(1).ok_or("Capture frame count overflow")?;
            if count > max_frames {
                return Err(format!(
                    "Capture exceeds the {max_frames} frame import limit"
                ));
            }
        }
        file.seek(SeekFrom::Start(pos + block_len))
            .map_err(|e| e.to_string())?;
        pos += block_len;
    }
    Ok(())
}

fn open_streamed(original: &ImportedOriginal, store: RawStore) -> Result<Session, FileStreamError> {
    open_streamed_with_limits(
        original,
        store,
        IMPORT_FRAME_BYTES_LIMIT,
        IMPORT_FRAME_COUNT_LIMIT,
    )
}

fn open_streamed_with_limits(
    original: &ImportedOriginal,
    store: RawStore,
    max_frame_bytes: u64,
    max_frames: usize,
) -> Result<Session, FileStreamError> {
    use std::io::BufReader;
    let invalid = FileStreamError::Invalid;
    let (metadata, origins) = original
        .read(|file| {
            let mut stream = FileCaptureStream::new(BufReader::with_capacity(64 * 1024, file))?;
            let mut origins = BTreeMap::<u32, i128>::new();
            while let Some(frame) = stream.next_frame()? {
                let observation = frame.observation;
                if let (Some(ticks), Some(rate), Some(offset)) = (
                    observation.timestamp_ticks,
                    observation.ticks_per_second,
                    observation.timestamp_offset_seconds,
                ) {
                    let ns = (i128::from(ticks) * 1_000_000_000)
                        .checked_div(i128::from(rate))
                        .ok_or_else(|| invalid("timestamp frequency must be nonzero".into()))?
                        + i128::from(offset) * 1_000_000_000;
                    origins
                        .entry(observation.section)
                        .and_modify(|old| *old = (*old).min(ns))
                        .or_insert(ns);
                }
            }
            let metadata = stream
                .metadata()
                .ok_or_else(|| invalid("capture metadata missing after EOF".into()))?;
            Ok::<_, FileStreamError>((metadata, origins))
        })
        .map_err(invalid)??;
    // Reuse the existing batched index builders. The source may have no saved
    // metadata; use temporary metadata only while building, then install EOF facts.
    let preparing = protocol_analyzer_core::SourceMetadata {
        backend: "file import".into(),
        interface: None,
        clock: None,
    };
    let mut session = Session::new_live(preparing.clone()).map_err(invalid)?;
    session.raw_store = Some(store);
    session.origins = origins;
    let mut cumulative_bytes = 0u64;
    let mut cumulative_frames = 0usize;
    let mut append = |frames: Vec<protocol_analyzer_core::ObservedFrame>| {
        let batch_bytes = frames
            .iter()
            .map(|frame| frame.observation.data.len() as u64)
            .sum::<u64>();
        cumulative_bytes = cumulative_bytes
            .checked_add(batch_bytes)
            .ok_or_else(|| invalid("capture byte count overflow".into()))?;
        cumulative_frames = cumulative_frames
            .checked_add(frames.len())
            .ok_or_else(|| invalid("capture frame count overflow".into()))?;
        if cumulative_bytes > max_frame_bytes {
            return Err(invalid(format!(
                "capture exceeds the {max_frame_bytes}-byte cumulative captured-frame import limit"
            )));
        }
        if cumulative_frames > max_frames {
            return Err(invalid(format!(
                "capture exceeds the {max_frames} frame import limit"
            )));
        }
        let batch = PreparedLiveBatch::evidenced(preparing.clone(), frames).map_err(invalid)?;
        session
            .commit_prepared_impl(batch, false)
            .map_err(invalid)?;
        Ok::<_, FileStreamError>(())
    };
    original
        .read(|file| {
            let mut stream = FileCaptureStream::new(BufReader::with_capacity(64 * 1024, file))?;
            let mut frames = Vec::with_capacity(IMPORT_BATCH_FRAMES);
            let mut bytes = 0usize;
            while let Some(frame) = stream.next_frame()? {
                let length = frame.observation.data.len();
                if !frames.is_empty()
                    && (frames.len() >= IMPORT_BATCH_FRAMES
                        || bytes.saturating_add(length) > IMPORT_BATCH_BYTES)
                {
                    append(std::mem::take(&mut frames))?;
                    bytes = 0;
                }
                frames.push(frame);
                bytes += length;
            }
            if !frames.is_empty() {
                append(frames)?;
            }
            Ok::<_, FileStreamError>(())
        })
        .map_err(invalid)??;
    session.capture.format = metadata.format;
    session.capture.source = metadata.source;
    session.capture.metadata_origin = metadata.metadata_origin;
    session.capture.stop_reason = metadata.stop_reason;
    session.capture.quality = metadata.quality;
    session.exact_recording_required = false;
    session.imported_original = Some(original.clone());
    session.select_section(session.active_section);
    Ok(session)
}

pub fn sample() -> Session {
    // A valid little-endian PCAP, parsed by the same core as user files.
    let mut bytes = vec![
        0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 1, 0, 0, 0,
    ];
    for i in 0..180u32 {
        let frame: [u8; 42] = [
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 2, 0, 0, 0, 0, 1, 8, 0, 0x45, 0, 0, 28, 0, 0, 0, 0,
            64, 17, 0, 0, 192, 0, 2, 1, 192, 0, 2, 2, 0x13, 0x88, 0, 53, 0, 8, 0, 0,
        ];
        bytes.extend_from_slice(&(i / 10).to_le_bytes());
        bytes.extend_from_slice(&((i % 10) * 100_000).to_le_bytes());
        bytes.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&frame);
    }
    let mut session = from_capture(Capture::from_bytes(bytes).expect("built-in PCAP fixture"));
    session.synthetic = true;
    session
}

#[cfg(test)]
#[path = "source/tests.rs"]
mod tests;
