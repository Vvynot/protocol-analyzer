//! Read-only inventory and advisory reclaim plans for an explicitly selected library.
//!
//! Inventory and planning are read-only and never authorize deletion. The
//! separate `release` leaf operates on one explicitly reviewed record after
//! taking an exclusive lease and revalidating its identity and contents.

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[cfg(any(target_os = "macos", target_os = "linux"))]
#[path = "recording_auto.rs"]
pub(super) mod auto;

#[path = "recording_keep.rs"]
pub(super) mod keep;
#[cfg(any(target_os = "macos", target_os = "linux"))]
#[path = "recording_release.rs"]
pub(super) mod release;

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, Metadata},
    io::{self, Read},
    path::{Path, PathBuf},
};

pub(super) const LIBRARY_DIR: &str = ".protocol-analyzer-library-v1";
pub(super) const LIBRARY_MARKER: &str = ".library-v1";
pub(super) const RECORD_MARKER: &str = ".sealed-v1";
pub(super) const KEEP_MARKER: &str = ".keep-v1";
pub(super) const KEEP_PENDING: &str = ".keep-pending-v1";
pub(super) const LIBRARY_MAGIC: &[u8] = b"protocol-analyzer-library-v1\n";
const RECORD_MAGIC: &str = "protocol-analyzer-sealed-v1";
const MAX_MARKER_BYTES: u64 = 256;
pub(super) const RECORD_FILES: [&str; 6] = [
    RECORD_MARKER,
    "snapshot",
    "capture-metadata.json",
    "frames",
    "frame-index",
    "capture.pcapng",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct SealedRecord {
    pub id: String,
    pub directory: PathBuf,
    pub closed_unix_seconds: u64,
    pub bytes: u64,
    pub frames: u64,
    pub authoritative_capture: bool,
    /// False while a verified seal still has in-flight publication markers.
    pub release_eligible: bool,
    /// A final or interrupted keep marker protects this record from release.
    pub kept: bool,
    /// Interrupted publication or invalid marker: preserve, show, and request repair.
    pub keep_needs_attention: bool,
}

#[derive(Debug)]
pub(super) struct Inventory {
    pub library: PathBuf,
    pub records: Vec<SealedRecord>,
    pub recognized_bytes: u64,
    /// Entries not recognized as completely published records. Their sizes
    /// are deliberately not inspected or included in recognized_bytes.
    pub unrecognized_entries: usize,
}

impl Inventory {
    /// Age of the oldest recognized completed record, excluding future clocks.
    pub fn oldest_age_seconds(&self, now: u64) -> Option<u64> {
        self.records
            .iter()
            .filter_map(|record| now.checked_sub(record.closed_unix_seconds))
            .max()
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct RetentionPolicy {
    /// No value means no age-based reclamation.
    pub retain_seconds: Option<u64>,
    /// No value means no size-based reclamation. The budget concerns only
    /// recognized records, not unrecognized entries or filesystem free space.
    pub max_recognized_bytes: Option<u64>,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct ReclaimCandidate {
    pub id: String,
    pub bytes: u64,
    pub age_expired: bool,
    pub size_pressure: bool,
}

#[derive(Debug)]
pub(super) struct ReclaimPlan {
    pub candidates: Vec<ReclaimCandidate>,
    pub recognized_bytes_after: u64,
    pub recognized_limit_met: bool,
    /// False means the plan cannot establish the library's total disk usage.
    pub total_library_usage_known: bool,
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn regular(path: &Path) -> io::Result<Metadata> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.file_type().is_file() {
        return Err(invalid("expected a regular file without a symlink"));
    }
    Ok(meta)
}

fn directory(path: &Path) -> io::Result<()> {
    if !fs::symlink_metadata(path)?.file_type().is_dir() {
        return Err(invalid("expected a directory without a symlink"));
    }
    Ok(())
}

fn small_file(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    let meta = regular(path)?;
    if meta.len() > limit {
        return Err(invalid("marker is too large"));
    }
    let mut data = Vec::new();
    File::open(path)?.take(limit + 1).read_to_end(&mut data)?;
    if data.len() as u64 != meta.len() || data.len() as u64 > limit {
        return Err(invalid("file changed during inventory"));
    }
    Ok(data)
}

/// The publisher may write this marker only after the snapshot is durably
/// sealed and validated. This helper itself performs no filesystem writes.
pub(super) fn keep_marker(id: &str) -> io::Result<Vec<u8>> {
    if !valid_id(id) {
        return Err(invalid("invalid managed record name"));
    }
    Ok(format!("protocol-analyzer-keep-v1\n{id}\n").into_bytes())
}

pub(super) fn sealed_marker(id: &str, closed_unix_seconds: u64) -> io::Result<Vec<u8>> {
    if !valid_id(id) {
        return Err(invalid("invalid managed record name"));
    }
    Ok(format!("{RECORD_MAGIC}\n{id}\n{closed_unix_seconds}\n").into_bytes())
}

fn valid_id(id: &str) -> bool {
    (9..=80).contains(&id.len())
        && id.starts_with("capture-")
        && id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
}

pub(super) fn read_record(path: &Path, id: &str) -> io::Result<SealedRecord> {
    let snapshot = crate::source::IndexedRecording::open(path).map_err(io::Error::other)?;
    read_record_with_snapshot(path, id, snapshot, false)
}

/// Reuse inventory's record validation while holding an existing exclusive
/// lease. Do not reacquire a shared lease (that conflicts with our own lock).
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub(super) fn read_record_with_lease(
    lease: &crate::source::managed_lease::ManagedRecordLease,
    id: &str,
) -> io::Result<SealedRecord> {
    if !lease.is_exclusive() {
        return Err(invalid("exclusive lease required"));
    }
    lease.verify_record_identity()?;
    crate::source::IndexedRecording::validate_sealed_with_lease(lease).map_err(io::Error::other)?;
    let snapshot = crate::source::IndexedRecording::open_for_publication(lease.directory())
        .map_err(io::Error::other)?;
    let result = read_record_with_snapshot(lease.directory(), id, snapshot, true)?;
    lease.verify_record_identity()?;
    Ok(result)
}

fn read_record_with_snapshot(
    path: &Path,
    id: &str,
    snapshot: crate::source::IndexedRecording,
    reject_inflight: bool,
) -> io::Result<SealedRecord> {
    if !valid_id(id) {
        return Err(invalid("invalid managed record name"));
    }
    directory(path)?;
    let marker = small_file(&path.join(RECORD_MARKER), MAX_MARKER_BYTES)?;
    let marker = std::str::from_utf8(&marker).map_err(|_| invalid("invalid record marker"))?;
    let mut lines = marker.lines();
    if lines.next() != Some(RECORD_MAGIC) || lines.next() != Some(id) {
        return Err(invalid("record marker does not match directory"));
    }
    let closed_unix_seconds = lines
        .next()
        .ok_or_else(|| invalid("missing close time"))?
        .parse::<u64>()
        .map_err(|_| invalid("invalid close time"))?;
    if lines.next().is_some() || !marker.ends_with('\n') {
        return Err(invalid("invalid record marker fields"));
    }
    let mut names = BTreeSet::new();
    let mut bytes = 0u64;
    let mut release_eligible = true;
    let mut kept = false;
    let mut keep_needs_attention = false;
    for item in fs::read_dir(path)? {
        let item = item?;
        let name = item
            .file_name()
            .into_string()
            .map_err(|_| invalid("non-UTF-8 record file"))?;
        if reject_inflight && (name == ".sealed-pending-v1" || name == ".active-v1") {
            return Err(invalid("record publication is not finished"));
        }
        if name == KEEP_MARKER || name == KEEP_PENDING {
            // Even a malformed or incomplete marker must fail closed. Do not
            // follow a symlink and do not remove unknown data automatically.
            let meta = fs::symlink_metadata(item.path())?;
            if !meta.file_type().is_file() {
                return Err(invalid("keep marker is not a regular file"));
            }
            kept = true;
            release_eligible = false;
            if name == KEEP_PENDING
                || small_file(&item.path(), MAX_MARKER_BYTES).ok().as_deref()
                    != Some(keep_marker(id)?.as_slice())
            {
                keep_needs_attention = true;
            }
        } else if name == ".sealed-pending-v1" {
            release_eligible = false;
            if small_file(&item.path(), MAX_MARKER_BYTES)? != marker.as_bytes() {
                return Err(invalid("pending marker mismatch"));
            }
        } else if name == ".active-v1" {
            release_eligible = false;
            let active = small_file(&item.path(), MAX_MARKER_BYTES)?;
            let pktap = format!("protocol-analyzer-active-v1\n{id}\npktap\n");
            let bpf = format!("protocol-analyzer-active-v1\n{id}\nbpf\n");
            if active != pktap.as_bytes() && active != bpf.as_bytes() {
                return Err(invalid("active marker mismatch"));
            }
        } else if !RECORD_FILES.contains(&name.as_str()) || !names.insert(name) {
            return Err(invalid("unexpected record contents"));
        }
        bytes = bytes
            .checked_add(regular(&item.path())?.len())
            .ok_or_else(|| invalid("record size overflow"))?;
    }
    if names.len() != RECORD_FILES.len() {
        return Err(invalid("incomplete record"));
    }
    if snapshot.managed_metadata().is_none() {
        return Err(invalid("managed metadata missing"));
    }
    let frames = u64::try_from(snapshot.len()).map_err(|_| invalid("frame count overflow"))?;
    let authoritative_capture = matches!(
        snapshot.saved_capture(),
        Some(crate::source::SavedCapture::AuthoritativePcapng)
    );
    Ok(SealedRecord {
        id: id.to_owned(),
        directory: path.to_path_buf(),
        closed_unix_seconds,
        bytes,
        frames,
        authoritative_capture,
        release_eligible,
        kept,
        keep_needs_attention,
    })
}

/// Inspect only the fixed managed namespace under the selected parent. The
/// selected parent itself, other directories and their contents are not scanned.
/// Snapshot validation may be expensive and belongs off the UI thread.
/// The returned listing is not a lease or authority to delete any record.
pub(super) fn inventory(selected_parent: &Path) -> io::Result<Inventory> {
    let parent = selected_parent.canonicalize()?;
    directory(&parent)?;
    let library = parent.join(LIBRARY_DIR);
    directory(&library)?;
    if library.canonicalize()?.parent() != Some(parent.as_path()) {
        return Err(invalid("managed library is outside selected parent"));
    }
    if small_file(&library.join(LIBRARY_MARKER), MAX_MARKER_BYTES)? != LIBRARY_MAGIC {
        return Err(invalid("managed library marker mismatch"));
    }
    let captures = library.join("captures");
    directory(&captures)?;
    if captures.canonicalize()?.parent() != Some(library.as_path()) {
        return Err(invalid("managed captures directory is redirected"));
    }
    let mut records = Vec::new();
    let mut unrecognized_entries = 0usize;
    for item in fs::read_dir(&library)? {
        let name = item?.file_name();
        if name != LIBRARY_MARKER && name != "captures" {
            unrecognized_entries += 1;
        }
    }
    let mut recognized_bytes = 0u64;
    for item in fs::read_dir(captures)? {
        let item = item?;
        let Some(id) = item.file_name().to_str().map(str::to_owned) else {
            unrecognized_entries += 1;
            continue;
        };
        match read_record(&item.path(), &id) {
            Ok(record) => {
                recognized_bytes = recognized_bytes
                    .checked_add(record.bytes)
                    .ok_or_else(|| invalid("library size overflow"))?;
                records.push(record);
            }
            Err(_) => unrecognized_entries += 1,
        }
    }
    records.sort_by(|a, b| (a.closed_unix_seconds, &a.id).cmp(&(b.closed_unix_seconds, &b.id)));
    Ok(Inventory {
        library,
        records,
        recognized_bytes,
        unrecognized_entries,
    })
}

/// Plans are advisory only. `protected_ids` is a caller-supplied hint and is
/// not a cross-process lease or proof that another process is not using a file.
pub(super) fn plan_reclaim(
    inventory: &Inventory,
    policy: RetentionPolicy,
    now: u64,
    protected_ids: &BTreeSet<String>,
) -> ReclaimPlan {
    let mut after = inventory.recognized_bytes;
    let mut selected = BTreeSet::new();
    let mut candidates = Vec::new();
    for record in &inventory.records {
        if !record.release_eligible
            || protected_ids.contains(&record.id)
            || record.closed_unix_seconds > now
        {
            continue;
        }
        let age_expired = policy
            .retain_seconds
            .is_some_and(|age| now.saturating_sub(record.closed_unix_seconds) >= age);
        if age_expired {
            selected.insert(record.id.clone());
            after = after.saturating_sub(record.bytes);
            candidates.push(ReclaimCandidate {
                id: record.id.clone(),
                bytes: record.bytes,
                age_expired: true,
                size_pressure: false,
            });
        }
    }
    if let Some(limit) = policy.max_recognized_bytes {
        for record in &inventory.records {
            if after <= limit {
                break;
            }
            if !record.release_eligible
                || protected_ids.contains(&record.id)
                || record.closed_unix_seconds > now
                || selected.contains(&record.id)
            {
                continue;
            }
            after = after.saturating_sub(record.bytes);
            candidates.push(ReclaimCandidate {
                id: record.id.clone(),
                bytes: record.bytes,
                age_expired: false,
                size_pressure: true,
            });
        }
    }
    // Age and size conditions may nominate records in different passes.
    let positions: BTreeMap<&str, usize> = inventory
        .records
        .iter()
        .enumerate()
        .map(|(position, record)| (record.id.as_str(), position))
        .collect();
    candidates.sort_by_key(|candidate| {
        positions
            .get(candidate.id.as_str())
            .copied()
            .unwrap_or(usize::MAX)
    });
    ReclaimPlan {
        candidates,
        recognized_bytes_after: after,
        recognized_limit_met: policy
            .max_recognized_bytes
            .is_none_or(|limit| after <= limit),
        total_library_usage_known: inventory.unrecognized_entries == 0,
    }
}
