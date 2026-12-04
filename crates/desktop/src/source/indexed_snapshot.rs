//! Opt-in persistent snapshot of the delivered frame index and saved capture.
//! The delivered frame IDs and original PCAPNG ordinals are separate domains.
use super::{
    create_private_dir, recording_index::Record, IndexedCheckpointStatus, LiveExportInfo,
    RecordingIndex, Session, SpoolDirectory, LIVE_FRAME_COUNT_LIMIT,
};
use protocol_analyzer_core::{export_pcapng_selection_by, Quality, SourceMetadata, StopReason};
use std::fs::{File, OpenOptions};
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

const MAGIC: &[u8; 8] = b"PAIDXB01";
const CAPTURE: &str = "capture.pcapng";
const FRAMES: &str = "frames";
const INDEX: &str = "frame-index";
const MANIFEST: &str = "snapshot";
const PENDING_MANIFEST: &str = "snapshot.pending";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SavedCapture {
    DeliveredSession,
    AuthoritativePcapng,
}

pub struct IndexedRecording {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    _managed_lease: Option<Arc<super::managed_lease::ManagedRecordLease>>,
    capture: Option<(SavedCapture, PathBuf)>,
    capture_len: u64,
    managed_metadata: Option<serde_json::Value>,
    frames: Mutex<File>,
    index: RecordingIndex,
}

pub struct IndexedFrame {
    pub id: usize,
    pub locator: Record,
    pub bytes: Vec<u8>,
}

pub const INDEX_PAGE_ROWS: usize = 64;
const RANGE_WRITE_BYTES: usize = 64 * 1024;
const CANCELLED: &str = "索引查询已取消。";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IndexedTimeRange {
    pub section: u32,
    pub start_ns: i128,
    pub end_ns: i128,
}

impl IndexedTimeRange {
    fn validate(self) -> Result<(), String> {
        if self.end_ns <= self.start_ns {
            return Err("时间范围的终点必须晚于起点。".into());
        }
        Ok(())
    }

    fn contains(self, record: Record) -> bool {
        record.section == self.section
            && locator_time(record).is_some_and(|time| (self.start_ns..self.end_ns).contains(&time))
    }
}

pub struct IndexedRow {
    pub id: usize,
    pub section: u32,
    pub captured_len: u32,
    pub timestamp_ns: Option<i128>,
}

pub struct IndexedPage {
    pub offset: usize,
    pub total: usize,
    pub rows: Vec<IndexedRow>,
}

/// One ephemeral arrival-ordered match list, bound to the opened index prefix.
pub struct IndexedRangePages<'a> {
    recording: &'a IndexedRecording,
    range: IndexedTimeRange,
    matches: MatchFile,
    total: usize,
}

impl IndexedRangePages<'_> {
    pub fn range(&self) -> IndexedTimeRange {
        self.range
    }

    pub fn page(&mut self, offset: usize) -> Result<IndexedPage, String> {
        let count = self.total.saturating_sub(offset).min(INDEX_PAGE_ROWS);
        let mut rows = Vec::with_capacity(count);
        if count != 0 {
            let mut bytes = [0; INDEX_PAGE_ROWS * size_of::<u32>()];
            let bytes = &mut bytes[..count * size_of::<u32>()];
            super::recording_index::read_exact_at(
                &mut self.matches.file,
                bytes,
                offset as u64 * size_of::<u32>() as u64,
            )
            .map_err(|error| format!("无法读取时段分页缓存：{error}"))?;
            for id in bytes.chunks_exact(size_of::<u32>()) {
                let id = u32::from_le_bytes(id.try_into().unwrap()) as usize;
                rows.push(IndexedRow::from_locator(id, self.recording.locator(id)?));
            }
        }
        Ok(IndexedPage {
            offset,
            total: self.total,
            rows,
        })
    }
}

pub fn locator_time(record: Record) -> Option<i128> {
    let ns =
        (i128::from(record.ticks?) * 1_000_000_000).checked_div(i128::from(record.frequency?))?;
    Some(ns + i128::from(record.timestamp_offset_seconds?) * 1_000_000_000)
}

impl IndexedRow {
    fn from_locator(id: usize, record: Record) -> Self {
        Self {
            id,
            section: record.section,
            captured_len: record.captured_len,
            timestamp_ns: locator_time(record),
        }
    }
}

pub struct IndexedSnapshotSave {
    frames: File,
    index: File,
    capture: CaptureLease,
    frame_count: usize,
    frames_size: u64,
    _directory: Arc<SpoolDirectory>,
    managed_metadata: serde_json::Value,
}

enum CaptureLease {
    Original(Arc<Mutex<File>>),
    Delivered {
        source: SourceMetadata,
        stop: StopReason,
        quality: Quality,
    },
}

impl Session {
    /// Take fixed-size ownership of a completed snapshot on the UI thread.
    /// All data verification, encoding, copying and synchronization run in write_new.
    pub fn prepare_indexed_snapshot_save(&self) -> Result<IndexedSnapshotSave, String> {
        let store = self
            .raw_store
            .as_ref()
            .filter(|_| self.live_finished)
            .ok_or("Stop the indexed capture before saving its snapshot")?;
        let index = store
            .index
            .as_ref()
            .ok_or("This capture did not enable the frame index")?;
        match self.indexed_checkpoint_status() {
            IndexedCheckpointStatus::Ready => (),
            IndexedCheckpointStatus::Failed(error) => return Err(error),
            _ => return Err("The indexed capture checkpoint is still pending".into()),
        }
        if index.len() != self.packets.len() {
            return Err("Frame index count does not match the delivered session".into());
        }
        let capture = if let Some(recording) = &self.original_recording {
            CaptureLease::Original(Arc::clone(recording))
        } else if self.exact_recording_required {
            return Err("Saving this capture requires its verified original PCAPNG recording; reconstructing it could lose recorded metadata".into());
        } else {
            let info = LiveExportInfo::from_session(self)?;
            // Strings will be encoded into a PCAPNG option whose length is u16.
            // Check an inexpensive upper bound before cloning control metadata.
            let lengths = [
                info.source.backend.len(),
                info.source.interface.as_ref().map_or(0, String::len),
                info.source.clock.as_ref().map_or(0, String::len),
                match info.stop {
                    StopReason::Failed(reason) => reason.len(),
                    _ => 0,
                },
            ];
            if lengths.into_iter().fold(0usize, usize::saturating_add) > u16::MAX as usize {
                return Err("PCAPNG option too long".into());
            }
            CaptureLease::Delivered {
                source: info.source.clone(),
                stop: info.stop.clone(),
                quality: info.quality.clone(),
            }
        };
        let open = |name| File::open(store.directory.join(name)).map_err(|e| e.to_string());
        let info = LiveExportInfo::from_session(self)?;
        let knowledge = |v: &protocol_analyzer_core::Knowledge<u64>| match v {
            protocol_analyzer_core::Knowledge::Known(n) => serde_json::json!(n),
            protocol_analyzer_core::Knowledge::Unknown => serde_json::Value::Null,
        };
        let (stop, failure) = match info.stop {
            StopReason::Completed => ("completed", None),
            StopReason::UserStopped => ("user_stopped", None),
            StopReason::Failed(error) => ("failed", Some(error.as_str())),
        };
        let managed_metadata = serde_json::json!({
            "version": 1, "delivered_frames": index.len(),
            "authoritative": matches!(&capture, CaptureLease::Original(_)),
            "source": {"backend": info.source.backend, "interface": info.source.interface, "clock": info.source.clock},
            "stop": stop, "failure": failure,
            "quality": {"kernel_dropped": knowledge(&info.quality.dropped),
                "application_dropped": knowledge(&info.quality.application_dropped),
                "filtered": knowledge(&info.quality.filtered), "truncated": info.quality.truncated}
        });
        Ok(IndexedSnapshotSave {
            managed_metadata,
            frames: open(FRAMES)?,
            index: open(INDEX)?,
            capture,
            frame_count: index.len(),
            frames_size: store.size,
            _directory: Arc::clone(&store.directory),
        })
    }

    pub fn save_indexed_snapshot_new(&self, destination: &Path) -> Result<(), String> {
        self.prepare_indexed_snapshot_save()?.write_new(destination)
    }
}

#[cfg(unix)]
pub struct ManagedSealReceipt {
    pub path: PathBuf,
    pub authoritative_capture: bool,
    pub reconstructed_input_bytes: u64,
    pub capture_bytes: u64,
    pub elapsed: std::time::Duration,
}

#[cfg(unix)]
impl IndexedSnapshotSave {
    /// Seal the already-written spool in its original managed directory.
    /// No managed files are deleted on failure; incomplete stages stay visible
    /// to recovery and excluded from automatic retention candidates.
    pub fn publish_managed(
        mut self,
        reserved: crate::recording_staging::ReservedCapture,
        closed_unix_seconds: u64,
    ) -> Result<ManagedSealReceipt, String> {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let started = std::time::Instant::now();
        let already_sealed = reserved.directory.join(".sealed-v1").exists();
        if already_sealed {
            reserved.validate_location()
        } else {
            reserved.validate_active()
        }
        .map_err(|e| e.to_string())?;
        if self._directory.1 || self._directory.0 != reserved.directory {
            return Err("indexed spool does not belong to the reserved capture".into());
        }
        for (file, path) in [
            (&self.frames, &reserved.frames),
            (&self.index, &reserved.frame_index),
        ] {
            let a = file.metadata().map_err(|e| e.to_string())?;
            let b = std::fs::symlink_metadata(path).map_err(|e| e.to_string())?;
            if !b.file_type().is_file() || (a.dev(), a.ino()) != (b.dev(), b.ino()) {
                return Err("managed spool identity changed".into());
            }
        }
        use crate::recording_staging::ManagedCaptureKind;
        match (&self.capture, reserved.kind) {
            (CaptureLease::Original(_), ManagedCaptureKind::Pktap)
            | (CaptureLease::Delivered { .. }, ManagedCaptureKind::Bpf) => (),
            _ => return Err("capture provenance does not match the reserved backend".into()),
        }
        // Resume only after metadata and a complete manifest (or its synced
        // pending name) were written. Earlier partial encodes stay untouched.
        let manifest = reserved.directory.join(MANIFEST);
        let pending_manifest = reserved.directory.join(PENDING_MANIFEST);
        if manifest.exists() || pending_manifest.exists() || already_sealed {
            if let CaptureLease::Original(recording) = &self.capture {
                let file = recording
                    .lock()
                    .map_err(|_| "original recording lock poisoned")?;
                let original = file.metadata().map_err(|e| e.to_string())?;
                let path = std::fs::symlink_metadata(&reserved.capture_pcapng)
                    .map_err(|e| e.to_string())?;
                if !path.file_type().is_file()
                    || (original.dev(), original.ino()) != (path.dev(), path.ino())
                {
                    return Err("authoritative recording is not the reserved original".into());
                }
            }
            let mut metadata_file = open_file(&reserved.directory.join("capture-metadata.json"))
                .map_err(|e| e.to_string())?;
            if metadata_file.metadata().map_err(|e| e.to_string())?.len() > 65536 {
                return Err("Capture metadata is too large".into());
            }
            let mut contents = Vec::new();
            metadata_file
                .read_to_end(&mut contents)
                .map_err(|e| e.to_string())?;
            let stored: serde_json::Value =
                serde_json::from_slice(&contents).map_err(|e| e.to_string())?;
            if stored != self.managed_metadata {
                return Err("Stored capture metadata does not match session".into());
            }
            let capture_len = std::fs::metadata(&reserved.capture_pcapng)
                .map_err(|e| e.to_string())?
                .len();
            if !manifest.exists() {
                let mut expected = MAGIC.to_vec();
                for field in [
                    u64::from(matches!(&self.capture, CaptureLease::Original(_))),
                    self.frame_count as u64,
                    self.frames_size,
                    capture_len,
                ] {
                    expected.extend_from_slice(&field.to_le_bytes());
                }
                let mut pending = open_file(&pending_manifest).map_err(|e| e.to_string())?;
                let mut actual = Vec::new();
                pending
                    .take(41)
                    .read_to_end(&mut actual)
                    .map_err(|e| e.to_string())?;
                if actual != expected {
                    return Err("Pending snapshot manifest does not match session".into());
                }
                std::fs::hard_link(&pending_manifest, &manifest).map_err(|e| e.to_string())?;
                sync_directory(&reserved.directory).map_err(|e| e.to_string())?;
            }
            let snapshot = IndexedRecording::open_for_publication(&reserved.directory)?;
            if snapshot.len() != self.frame_count
                || snapshot.managed_metadata() != Some(&self.managed_metadata)
            {
                return Err("Stored snapshot does not match session".into());
            }
            // A leftover pending name must still contain exactly the committed
            // manifest; preserve any unexpected file for manual recovery.
            if pending_manifest.exists() {
                let mut pending = open_file(&pending_manifest).map_err(|e| e.to_string())?;
                let mut committed = open_file(&manifest).map_err(|e| e.to_string())?;
                let mut a = Vec::new();
                let mut b = Vec::new();
                Read::by_ref(&mut pending)
                    .take(41)
                    .read_to_end(&mut a)
                    .map_err(|e| e.to_string())?;
                Read::by_ref(&mut committed)
                    .take(41)
                    .read_to_end(&mut b)
                    .map_err(|e| e.to_string())?;
                if a != b || a.len() != 40 {
                    return Err("Pending snapshot differs from committed snapshot".into());
                }
            }
            match std::fs::remove_file(&pending_manifest) {
                Ok(()) => (),
                Err(e) if e.kind() == io::ErrorKind::NotFound => (),
                Err(e) => return Err(e.to_string()),
            }
            let path = reserved
                .publish(closed_unix_seconds)
                .map_err(|e| e.to_string())?;
            return Ok(ManagedSealReceipt {
                path,
                authoritative_capture: matches!(&self.capture, CaptureLease::Original(_)),
                reconstructed_input_bytes: 0,
                capture_bytes: capture_len,
                elapsed: started.elapsed(),
            });
        }
        let (authoritative, reconstructed_input_bytes) = match &self.capture {
            CaptureLease::Original(recording) => {
                let file = recording
                    .lock()
                    .map_err(|_| "original recording lock poisoned")?;
                let original = file.metadata().map_err(|e| e.to_string())?;
                let path = std::fs::symlink_metadata(&reserved.capture_pcapng)
                    .map_err(|e| e.to_string())?;
                if !path.file_type().is_file()
                    || (original.dev(), original.ino()) != (path.dev(), path.ino())
                {
                    return Err("authoritative recording is not the reserved original".into());
                }
                file.sync_all().map_err(|e| e.to_string())?;
                (true, 0)
            }
            CaptureLease::Delivered {
                source,
                stop,
                quality,
            } => {
                let index = self.index.try_clone().map_err(|e| e.to_string())?;
                let (locators, recovery) =
                    RecordingIndex::open_committed_prefix(index, self.frames_size)
                        .map_err(|e| format!("Cannot read checkpointed frame index: {e}"))?;
                if recovery.discarded_bytes != 0 || locators.len() != self.frame_count {
                    return Err("Frame index does not match the prepared snapshot".into());
                }
                LiveExportInfo {
                    source,
                    stop,
                    quality,
                }
                .write_live_pcapng(
                    &reserved.capture_pcapng,
                    self.frame_count,
                    |id| {
                        locators
                            .get(id)
                            .map_err(|e| e.to_string())?
                            .ok_or("Indexed live frame missing".into())
                    },
                    |_, record| read_frame_bytes(&mut self.frames, record, usize::MAX),
                )?;
                File::open(&reserved.capture_pcapng)
                    .and_then(|f| f.sync_all())
                    .map_err(|e| e.to_string())?;
                (false, self.frames_size)
            }
        };
        let metadata_path = reserved.directory.join("capture-metadata.json");
        let mut metadata_file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&metadata_path)
            .map_err(|e| e.to_string())?;
        serde_json::to_writer(&mut metadata_file, &self.managed_metadata)
            .map_err(|e| e.to_string())?;
        metadata_file.sync_all().map_err(|e| e.to_string())?;
        let capture_len = std::fs::metadata(&reserved.capture_pcapng)
            .map_err(|e| e.to_string())?
            .len();
        let pending = reserved.directory.join(PENDING_MANIFEST);
        let mut manifest = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&pending)
            .map_err(|e| e.to_string())?;
        manifest.write_all(MAGIC).map_err(|e| e.to_string())?;
        for field in [
            u64::from(authoritative),
            self.frame_count as u64,
            self.frames_size,
            capture_len,
        ] {
            manifest
                .write_all(&field.to_le_bytes())
                .map_err(|e| e.to_string())?;
        }
        manifest.sync_all().map_err(|e| e.to_string())?;
        std::fs::hard_link(&pending, reserved.directory.join(MANIFEST))
            .map_err(|e| e.to_string())?;
        std::fs::remove_file(&pending).map_err(|e| e.to_string())?;
        sync_directory(&reserved.directory).map_err(|e| e.to_string())?;
        let path = reserved
            .publish(closed_unix_seconds)
            .map_err(|e| e.to_string())?;
        Ok(ManagedSealReceipt {
            path,
            authoritative_capture: authoritative,
            reconstructed_input_bytes,
            capture_bytes: capture_len,
            elapsed: started.elapsed(),
        })
    }
}

impl IndexedSnapshotSave {
    pub fn write_new(mut self, destination: &Path) -> Result<(), String> {
        create_private_dir(destination)
            .map_err(|error| format!("Cannot create a new indexed snapshot directory: {error}"))?;
        let mut write = || -> Result<(), String> {
            let capture_path = destination.join(CAPTURE);
            let authoritative = match &self.capture {
                CaptureLease::Original(recording) => {
                    let mut input = recording
                        .lock()
                        .map_err(|_| "original recording lock poisoned")?;
                    copy_synced(&mut input, &capture_path).map_err(|e| e.to_string())?;
                    true
                }
                CaptureLease::Delivered {
                    source,
                    stop,
                    quality,
                } => {
                    let read_index = self.index.try_clone().map_err(|e| e.to_string())?;
                    let (locators, recovery) =
                        RecordingIndex::recover(read_index, self.frames_size)
                            .map_err(|e| format!("Cannot read checkpointed frame index: {e}"))?;
                    if recovery.discarded_bytes != 0 || locators.len() != self.frame_count {
                        return Err("Frame index does not match the prepared snapshot".into());
                    }
                    LiveExportInfo {
                        source,
                        stop,
                        quality,
                    }
                    .write_live_pcapng(
                        &capture_path,
                        self.frame_count,
                        |id| {
                            locators
                                .get(id)
                                .map_err(|e| e.to_string())?
                                .ok_or("Indexed live frame missing".into())
                        },
                        |_, record| read_frame_bytes(&mut self.frames, record, usize::MAX),
                    )?;
                    File::open(&capture_path)
                        .and_then(|capture| capture.sync_all())
                        .map_err(|e| e.to_string())?;
                    false
                }
            };
            copy_synced(&mut self.frames, &destination.join(FRAMES)).map_err(|e| e.to_string())?;
            copy_synced(&mut self.index, &destination.join(INDEX)).map_err(|e| e.to_string())?;
            let capture_len = std::fs::metadata(&capture_path)
                .map_err(|e| e.to_string())?
                .len();
            let fields = [
                u64::from(authoritative),
                self.frame_count as u64,
                self.frames_size,
                capture_len,
            ];
            let pending = destination.join(PENDING_MANIFEST);
            let mut manifest = create_file(&pending).map_err(|e| e.to_string())?;
            manifest.write_all(MAGIC).map_err(|e| e.to_string())?;
            for field in fields {
                manifest
                    .write_all(&field.to_le_bytes())
                    .map_err(|e| e.to_string())?;
            }
            manifest.sync_all().map_err(|e| e.to_string())?;
            std::fs::rename(&pending, destination.join(MANIFEST)).map_err(|e| e.to_string())?;
            sync_directory(destination).map_err(|e| e.to_string())?;
            let parent = destination
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            sync_directory(parent).map_err(|e| e.to_string())?;
            Ok(())
        };
        let result = write();
        if result.is_err() {
            for name in [MANIFEST, PENDING_MANIFEST, INDEX, FRAMES, CAPTURE] {
                let _ = std::fs::remove_file(destination.join(name));
            }
            let _ = std::fs::remove_dir(destination);
        }
        result
    }
}

impl IndexedRecording {
    /// Open a published snapshot read-only and require every manifest record.
    pub fn open(directory: &Path) -> Result<Self, String> {
        let active = directory.join(".active-v1");
        let sealed = directory.join(".sealed-v1");
        if (std::fs::symlink_metadata(&active).is_ok()
            || std::fs::symlink_metadata(directory.join("capture-metadata.json")).is_ok())
            && std::fs::symlink_metadata(&sealed).is_err()
        {
            return Err("此录制尚未封存；请使用恢复索引缓存打开已提交前缀。".into());
        }
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        let managed_lease = super::managed_lease::shared_managed_directory(directory, |path, _| {
            crate::recording_staging::ReservedCapture::validate_sealed_directory(path)
        })
        .map_err(|e| format!("无法锁定已封存录制：{e}"))?
        .map(Arc::new);
        #[cfg(unix)]
        if std::fs::symlink_metadata(directory.join("capture-metadata.json")).is_ok()
            || std::fs::symlink_metadata(&active).is_ok()
        {
            crate::recording_staging::ReservedCapture::validate_sealed_directory(directory)
                .map_err(|e| format!("无法验证已封存录制：{e}"))?;
        }
        let mut opened = Self::open_for_publication(directory)?;
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        {
            opened._managed_lease = managed_lease;
        }
        Ok(opened)
    }

    /// Validate a sealed managed recording while its caller already holds a
    /// shared or exclusive lease. This must not acquire a second flock: an
    /// exclusive reclaimer would conflict with its own shared reacquisition.
    /// This checks snapshot and managed metadata, not the inventory's exact
    /// file allowlist. Reclaim must separately validate that allowlist under
    /// the same exclusive lease before it can proceed.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    pub(crate) fn validate_sealed_with_lease(
        lease: &super::managed_lease::ManagedRecordLease,
    ) -> Result<(), String> {
        lease.verify_record_identity().map_err(|e| e.to_string())?;
        crate::recording_staging::ReservedCapture::validate_sealed_directory(lease.directory())
            .map_err(|e| e.to_string())?;
        let snapshot = Self::open_for_publication(lease.directory())?;
        if snapshot.managed_metadata.is_none() {
            return Err("Managed capture metadata is missing".into());
        }
        lease.verify_record_identity().map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Internal verification before committing the managed sealed marker.
    pub(crate) fn open_for_publication(directory: &Path) -> Result<Self, String> {
        let mut manifest = open_file(&directory.join(MANIFEST)).map_err(|e| e.to_string())?;
        let mut header = [0u8; 40];
        if manifest.metadata().map_err(|e| e.to_string())?.len() != header.len() as u64 {
            return Err("Invalid indexed snapshot manifest length".into());
        }
        manifest
            .read_exact(&mut header)
            .map_err(|e| e.to_string())?;
        if &header[..8] != MAGIC {
            return Err("Unknown indexed snapshot format".into());
        }
        let field = |offset| u64::from_le_bytes(header[offset..offset + 8].try_into().unwrap());
        let saved_capture = match field(8) {
            0 => SavedCapture::DeliveredSession,
            1 => SavedCapture::AuthoritativePcapng,
            _ => return Err("Invalid indexed snapshot capture scope".into()),
        };
        let count = field(16);
        let frames_len = field(24);
        let capture_len = field(32);
        let frames = open_file(&directory.join(FRAMES)).map_err(|e| e.to_string())?;
        let capture = directory.join(CAPTURE);
        let mut capture_file = open_file(&capture).map_err(|e| e.to_string())?;
        if frames.metadata().map_err(|e| e.to_string())?.len() != frames_len
            || capture_file.metadata().map_err(|e| e.to_string())?.len() != capture_len
        {
            return Err("Indexed snapshot has an incomplete capture or frame file".into());
        }
        let mut magic = [0u8; 4];
        capture_file
            .read_exact(&mut magic)
            .map_err(|e| e.to_string())?;
        if magic != [0x0a, 0x0d, 0x0d, 0x0a] {
            return Err("Indexed snapshot capture is not PCAPNG".into());
        }
        let file = open_file(&directory.join(INDEX)).map_err(|e| e.to_string())?;
        let (index, recovery) = RecordingIndex::open_committed_prefix(file, frames_len)
            .map_err(|e| format!("Cannot open the stopped frame index: {e}"))?;
        let end = index
            .len()
            .checked_sub(1)
            .map(|id| index.get(id))
            .transpose()
            .map_err(|e| e.to_string())?
            .flatten()
            .map_or(0, |record| {
                record.raw_offset + u64::from(record.captured_len)
            });
        if recovery.discarded_bytes != 0 || index.len() as u64 != count || end != frames_len {
            return Err("Indexed snapshot frames do not match the committed index".into());
        }
        let metadata_path = directory.join("capture-metadata.json");
        let managed_metadata = match open_file(&metadata_path) {
            Ok(mut file) => {
                if file.metadata().map_err(|e| e.to_string())?.len() > 65536 {
                    return Err("Capture metadata is too large".into());
                }
                let mut bytes = Vec::new();
                file.read_to_end(&mut bytes).map_err(|e| e.to_string())?;
                let value: serde_json::Value =
                    serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
                let source = &value["source"];
                let q = &value["quality"];
                let optional_text = |v: &serde_json::Value| v.is_null() || v.is_string();
                let optional_count = |v: &serde_json::Value| v.is_null() || v.as_u64().is_some();
                if value["version"].as_u64() != Some(1)
                    || value["delivered_frames"].as_u64() != Some(count)
                    || value["authoritative"].as_bool()
                        != Some(saved_capture == SavedCapture::AuthoritativePcapng)
                    || source["backend"].as_str().is_none()
                    || !optional_text(&source["interface"])
                    || !optional_text(&source["clock"])
                    || !matches!(
                        value["stop"].as_str(),
                        Some("completed" | "user_stopped" | "failed")
                    )
                    || !optional_text(&value["failure"])
                    || q["truncated"].as_u64().is_none()
                    || !optional_count(&q["kernel_dropped"])
                    || !optional_count(&q["application_dropped"])
                    || !optional_count(&q["filtered"])
                {
                    return Err("Invalid managed capture metadata".into());
                }
                Some(value)
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(error.to_string()),
        };
        if managed_metadata.is_none() && directory.join(".sealed-v1").exists() {
            return Err("Managed capture metadata is missing".into());
        }
        Ok(Self {
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            _managed_lease: None,
            managed_metadata,
            capture: Some((saved_capture, capture)),
            capture_len: capture_len,
            frames: Mutex::new(frames),
            index,
        })
    }

    /// Open only the committed prefix of a private cache selected by the user.
    /// The open read-only handles bind the raw bytes and index to that folder.
    pub fn open_recovered(directory: &Path) -> Result<Self, String> {
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        let managed_lease = super::managed_lease::shared_managed_directory(directory, |path, _| {
            if std::fs::symlink_metadata(path.join(".sealed-v1")).is_ok() {
                crate::recording_staging::ReservedCapture::validate_sealed_directory(path)
            } else {
                crate::recording_staging::ReservedCapture::open_active(path).map(|_| ())
            }
        })
        .map_err(|e| format!("无法锁定录制缓存：{e}"))?
        .map(Arc::new);
        #[cfg(unix)]
        let managed_unsealed = if std::fs::symlink_metadata(directory.join(".active-v1")).is_ok() {
            crate::recording_staging::ReservedCapture::open_active(directory)
                .map_err(|e| format!("无法验证未封存录制：{e}"))?;
            true
        } else {
            false
        };
        #[cfg(not(unix))]
        let managed_unsealed = false;
        let (frames, file) = open_private_spool(directory, managed_unsealed)
            .map_err(|e| format!("无法打开索引缓存：{e}"))?;
        let raw_len = frames.metadata().map_err(|e| e.to_string())?.len();
        let (index, _) = RecordingIndex::open_committed_prefix(file, raw_len)
            .map_err(|e| format!("无法读取已提交的索引缓存：{e}"))?;
        if index.len() == 0 {
            return Err("这份缓存没有已提交的报文。".into());
        }
        Ok(Self {
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            _managed_lease: managed_lease,
            capture: None,
            capture_len: 0,
            managed_metadata: None,
            frames: Mutex::new(frames),
            index,
        })
    }

    pub fn len(&self) -> usize {
        self.index.len()
    }

    pub fn managed_metadata(&self) -> Option<&serde_json::Value> {
        self.managed_metadata.as_ref()
    }

    pub fn saved_capture(&self) -> Option<SavedCapture> {
        self.capture.as_ref().map(|(scope, _)| *scope)
    }

    pub fn capture_path(&self) -> Option<&Path> {
        self.capture.as_ref().map(|(_, path)| path.as_path())
    }

    /// Export every delivered-session frame whose indexed timestamp falls in
    /// the requested half-open range. This is deliberately unavailable for an
    /// authoritative source PCAPNG because its packet ordinals need not match
    /// delivered-session IDs, and for recovery-only caches with no full saved
    /// capture. The stream is validated against the compact index and raw spool
    /// before the no-clobber output is published.
    pub fn export_time_range_new(
        &self,
        destination: &Path,
        range: IndexedTimeRange,
    ) -> Result<usize, String> {
        range.validate()?;
        let Some((scope, path)) = &self.capture else {
            return Err("范围导出需要已保存的完整索引会话；恢复缓存不能作为完整原始记录。".into());
        };
        if *scope != SavedCapture::DeliveredSession {
            return Err("无法按交付帧 ID 导出原始 PCAPNG：缺少原始记录序号映射。".into());
        }
        let capture = open_file(path).map_err(|e| e.to_string())?;
        if capture.metadata().map_err(|e| e.to_string())?.len() != self.capture_len {
            return Err("索引会话 PCAPNG 长度已改变；拒绝导出。".into());
        }
        if self.len() == 0 {
            return Err("空索引会话没有可导出的报文。".into());
        }
        let first = self
            .index
            .get(0)
            .map_err(|e| e.to_string())?
            .ok_or("Indexed frame missing")?;
        export_pcapng_selection_by(capture, self.len(), destination, |id, packet| {
            let record = self
                .index
                .get(id)
                .map_err(|e| e.to_string())?
                .ok_or("PCAPNG record count exceeds its indexed session")?;
            if packet.section != 0
                || packet.interface_id != 0
                || packet.linktype != record.linktype
                || record.section != first.section
                || record.interface != first.interface
                || packet.ticks != record.ticks.ok_or("Saved indexed timestamp is unknown")?
                || packet.frequency
                    != record
                        .frequency
                        .ok_or("Saved indexed frequency is unknown")?
                || packet.timestamp_offset_seconds
                    != record
                        .timestamp_offset_seconds
                        .ok_or("Saved indexed timestamp offset is unknown")?
                || packet.captured_len != record.captured_len
                || packet.original_len != record.original_len
            {
                return Err(format!(
                    "Saved PCAPNG record {id} does not match its delivered frame locator"
                ));
            }
            // Hold the shared spool cursor only for one locator read. Long
            // exports must not starve the inspector's bounded frame previews.
            let raw = {
                let mut frames = self
                    .frames
                    .lock()
                    .map_err(|_| "Frame store lock poisoned")?;
                read_frame_bytes(&mut frames, record, usize::MAX)?
            };
            if packet.data != raw {
                return Err(format!(
                    "Saved PCAPNG record {id} does not match its raw frame"
                ));
            }
            Ok(range.contains(record))
        })
    }

    pub fn range_pages(
        &self,
        range: IndexedTimeRange,
        cancelled: impl Fn() -> bool,
    ) -> Result<IndexedRangePages<'_>, String> {
        range.validate()?;
        if cancelled() {
            return Err(CANCELLED.into());
        }
        let mut matches =
            temporary_matches().map_err(|error| format!("无法创建时段分页缓存：{error}"))?;
        let mut writer = BufWriter::with_capacity(RANGE_WRITE_BYTES, &mut matches.file);
        let mut total = 0;
        for id in 0..self.len() {
            if id % INDEX_PAGE_ROWS == 0 && cancelled() {
                return Err(CANCELLED.into());
            }
            if range.contains(self.locator(id)?) {
                if total == LIVE_FRAME_COUNT_LIMIT {
                    return Err("时段分页缓存最多容纳 200 万条匹配报文。".into());
                }
                let id = u32::try_from(id).map_err(|_| "报文编号超出时段分页缓存范围。")?;
                writer
                    .write_all(&id.to_le_bytes())
                    .map_err(|error| format!("无法写入时段分页缓存：{error}"))?;
                total += 1;
            }
        }
        if cancelled() {
            return Err(CANCELLED.into());
        }
        writer
            .flush()
            .map_err(|error| format!("无法写入时段分页缓存：{error}"))?;
        drop(writer);
        Ok(IndexedRangePages {
            recording: self,
            range,
            matches,
            total,
        })
    }

    fn locator(&self, id: usize) -> Result<Record, String> {
        self.index
            .get(id)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "Missing indexed frame".into())
    }

    /// Return a bounded locator page in observed-arrival order. Time windows
    /// use one section and exact half-open nanosecond bounds, without raw I/O.
    pub fn page(
        &self,
        offset: usize,
        range: Option<IndexedTimeRange>,
        cancelled: impl Fn() -> bool,
    ) -> Result<IndexedPage, String> {
        if cancelled() {
            return Err(CANCELLED.into());
        }
        let mut rows = Vec::with_capacity(INDEX_PAGE_ROWS);
        let total = if let Some(range) = range {
            range.validate()?;
            let mut matched = 0;
            for id in 0..self.len() {
                if id % INDEX_PAGE_ROWS == 0 && cancelled() {
                    return Err(CANCELLED.into());
                }
                let record = self.locator(id)?;
                if range.contains(record) {
                    if matched >= offset && rows.len() < INDEX_PAGE_ROWS {
                        rows.push(IndexedRow::from_locator(id, record));
                    }
                    matched += 1;
                }
            }
            matched
        } else {
            for id in offset..offset.saturating_add(INDEX_PAGE_ROWS).min(self.len()) {
                rows.push(IndexedRow::from_locator(id, self.locator(id)?));
            }
            self.len()
        };
        Ok(IndexedPage {
            offset,
            total,
            rows,
        })
    }

    /// Fetch one complete delivered frame by its snapshot-local ID.
    pub fn read_frame(&self, id: usize) -> Result<IndexedFrame, String> {
        self.read_frame_preview(id, usize::MAX)
    }

    /// Read no more than limit bytes while retaining the exact original locator.
    pub fn read_frame_preview(&self, id: usize, limit: usize) -> Result<IndexedFrame, String> {
        let locator = self
            .index
            .get(id)
            .map_err(|e| e.to_string())?
            .ok_or("Frame ID outside the indexed snapshot")?;
        let mut frames = self
            .frames
            .lock()
            .map_err(|_| "Frame store lock poisoned")?;
        let bytes = read_frame_bytes(&mut frames, locator, limit)?;
        Ok(IndexedFrame { id, locator, bytes })
    }
}

struct MatchFile {
    file: File,
    _directory: MatchDirectory,
}

struct MatchDirectory(PathBuf);

impl Drop for MatchDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(self.0.join("matches"));
        let _ = std::fs::remove_dir(&self.0);
    }
}

fn temporary_matches() -> io::Result<MatchFile> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    for _ in 0..128 {
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "protocol-analyzer-range-{}-{id}",
            std::process::id()
        ));
        match create_private_dir(&path) {
            Ok(()) => {
                let directory = MatchDirectory(path);
                let path = directory.0.join("matches");
                let file = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create_new(true)
                    .open(&path)?;
                // Release file data even if the process exits without running Drop.
                #[cfg(unix)]
                std::fs::remove_file(&path)?;
                return Ok(MatchFile {
                    file,
                    _directory: directory,
                });
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "range cache directory",
    ))
}

fn require_private_spool(
    open: impl Fn(&str) -> io::Result<File>,
    managed_unsealed: bool,
) -> io::Result<(File, File)> {
    for marker in [MANIFEST, PENDING_MANIFEST] {
        if managed_unsealed {
            continue;
        }
        match open(marker) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            Err(error) => return Err(error),
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "请选择私有缓存目录；保存的目录可通过‘打开索引会话’查看。",
                ));
            }
        }
    }
    Ok((open(FRAMES)?, open(INDEX)?))
}

#[cfg(unix)]
fn open_private_spool(directory: &Path, managed_unsealed: bool) -> io::Result<(File, File)> {
    use std::{
        ffi::CString,
        os::{
            fd::{AsRawFd, FromRawFd},
            unix::fs::OpenOptionsExt,
        },
    };
    let directory = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(directory)?;
    require_private_spool(
        |name| {
            let name = CString::new(name).map_err(io::Error::other)?;
            // The selected folder handle stays open and all member names are fixed.
            // NOFOLLOW prevents a member symlink substitution. NONBLOCK prevents a
            // substituted pipe from blocking before the descriptor type check.
            let fd = unsafe {
                libc::openat(
                    directory.as_raw_fd(),
                    name.as_ptr(),
                    libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK,
                )
            };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            // A successful openat returned a file descriptor owned by this call.
            let file = unsafe { File::from_raw_fd(fd) };
            if !file.metadata()?.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Index cache member is not a regular file",
                ));
            }
            Ok(file)
        },
        managed_unsealed,
    )
}

#[cfg(not(unix))]
fn open_private_spool(directory: &Path, managed_unsealed: bool) -> io::Result<(File, File)> {
    if !std::fs::symlink_metadata(directory)?.file_type().is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Index cache is not a directory",
        ));
    }
    require_private_spool(
        |name| {
            let file = open_file(&directory.join(name))?;
            if !file.metadata()?.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Index cache member is not a regular file",
                ));
            }
            Ok(file)
        },
        managed_unsealed,
    )
}

fn read_frame_bytes(frames: &mut File, locator: Record, limit: usize) -> Result<Vec<u8>, String> {
    let count = (locator.captured_len as usize).min(limit);
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(count)
        .map_err(|_| "Cannot allocate the indexed frame")?;
    bytes.resize(count, 0);
    super::recording_index::read_exact_at(frames, &mut bytes, locator.raw_offset)
        .map_err(|e| e.to_string())?;
    Ok(bytes)
}

fn create_file(path: &Path) -> io::Result<File> {
    OpenOptions::new().write(true).create_new(true).open(path)
}

fn open_file(path: &Path) -> io::Result<File> {
    if !std::fs::symlink_metadata(path)?.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Snapshot member is not a regular file",
        ));
    }
    File::open(path)
}

fn copy_synced(input: &mut File, destination: &Path) -> io::Result<()> {
    input.seek(SeekFrom::Start(0))?;
    let mut output = create_file(destination)?;
    io::copy(input, &mut output)?;
    output.sync_all()
}

fn sync_directory(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    File::open(path)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

#[cfg(test)]
mod range_page_tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn range_cache_pages_exact_committed_arrival_ids_and_releases_disk() {
        let mut store = super::super::RawStore::create(true).unwrap();
        let record = |id: usize, section, ticks| Record {
            raw_offset: id as u64,
            captured_len: 1,
            original_len: 1,
            section,
            interface: 0,
            linktype: 147,
            ticks,
            frequency: Some(1_000_000_000),
            timestamp_offset_seconds: Some(-7),
        };
        let prefix = (0..160)
            .map(|id| {
                let (section, ticks) = match id % 8 {
                    0 => (1, Some(8)),
                    1 => (1, Some(4)),
                    2 => (1, Some(7)),
                    3 => (1, Some(4)),
                    4 => (1, None),
                    5 => (2, Some(4)),
                    6 => (1, Some(3)),
                    _ => (1, Some(7)),
                };
                record(id, section, ticks)
            })
            .collect::<Vec<_>>();
        {
            let mut raw = store.file.lock().unwrap();
            let index = store.index.as_mut().unwrap();
            raw.write_all(&(0..160).collect::<Vec<u8>>()).unwrap();
            raw.sync_data().unwrap();
            index.append_batch(&prefix).unwrap();
            index.sync_data().unwrap();
            raw.write_all(&[160]).unwrap();
            index.append_batch(&[record(160, 1, Some(4))]).unwrap();
        }
        let indexed = IndexedRecording::open_recovered(&store.directory).unwrap();
        assert_eq!(indexed.len(), 160);
        let range = IndexedTimeRange {
            section: 1,
            start_ns: -7_000_000_000 + 4,
            end_ns: -7_000_000_000 + 8,
        };
        let checks = Cell::new(0);
        assert_eq!(
            indexed
                .range_pages(range, || {
                    checks.set(checks.get() + 1);
                    checks.get() == 3
                })
                .err()
                .as_deref(),
            Some(CANCELLED),
        );
        let mut pages = indexed.range_pages(range, || false).unwrap();
        let directory = pages.matches._directory.0.clone();
        let metadata = pages.matches.file.metadata().unwrap();
        assert_eq!(metadata.len(), 80 * 4);
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            assert_eq!(metadata.nlink(), 0);
        }
        let first = pages.page(0).unwrap();
        let second = pages.page(64).unwrap();
        let ids = first
            .rows
            .iter()
            .chain(&second.rows)
            .map(|row| row.id)
            .collect::<Vec<_>>();
        let expected = (0..160)
            .filter(|id| matches!(id % 8, 1 | 2 | 3 | 7))
            .collect::<Vec<_>>();
        assert_eq!(ids, expected);
        assert_eq!(first.total, 80);
        assert_eq!(second.total, 80);
        assert!(pages.page(128).unwrap().rows.is_empty());
        assert_eq!(
            indexed.read_frame_preview(ids[64], 1).unwrap().bytes,
            [ids[64] as u8]
        );
        drop(pages);
        assert!(!directory.exists());

        let empty = IndexedTimeRange {
            section: 3,
            ..range
        };
        let mut pages = indexed.range_pages(empty, || false).unwrap();
        assert_eq!(pages.page(0).unwrap().total, 0);
        assert_eq!(pages.matches.file.metadata().unwrap().len(), 0);
        drop(pages);
        store.file.lock().unwrap().sync_data().unwrap();
        store.index.as_mut().unwrap().sync_data().unwrap();
        let newly_opened = IndexedRecording::open_recovered(&store.directory).unwrap();
        assert_eq!(
            indexed
                .range_pages(range, || false)
                .unwrap()
                .page(0)
                .unwrap()
                .total,
            80
        );
        assert_eq!(
            newly_opened
                .range_pages(range, || false)
                .unwrap()
                .page(64)
                .unwrap()
                .rows
                .last()
                .unwrap()
                .id,
            160
        );
    }
}
