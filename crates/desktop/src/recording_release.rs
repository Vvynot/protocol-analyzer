//! Explicit, single-record release. Never invoked automatically.
//!
//! Every app instance must cooperate with the managed-record flock. The same
//! OS user can still modify these private directories outside that protocol.
use super::{read_record, read_record_with_lease, SealedRecord, LIBRARY_DIR, RECORD_FILES};
use crate::source::managed_lease::ManagedRecordLease;
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::{CString, OsStr},
    fs::File,
    io,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{ffi::OsStrExt, fs::MetadataExt},
    },
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
fn c_name(name: &OsStr) -> io::Result<CString> {
    CString::new(name.as_bytes()).map_err(|_| invalid("invalid path component"))
}
fn open_child(parent: &File, name: &OsStr, directory: bool) -> io::Result<File> {
    let name = c_name(name)?;
    let flags = libc::O_RDONLY
        | libc::O_CLOEXEC
        | libc::O_NOFOLLOW
        | if directory { libc::O_DIRECTORY } else { 0 };
    let fd = unsafe { libc::openat(parent.as_raw_fd(), name.as_ptr(), flags) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}
fn private_dir(file: &File, device: Option<u64>) -> io::Result<()> {
    let meta = file.metadata()?;
    if !meta.is_dir()
        || meta.uid() != unsafe { libc::geteuid() }
        || meta.mode() & 0o077 != 0
        || device.is_some_and(|d| d != meta.dev())
    {
        return Err(invalid("unowned, non-private, or cross-volume directory"));
    }
    Ok(())
}
#[derive(Clone, Debug, PartialEq, Eq)]
struct Fingerprint {
    dev: u64,
    ino: u64,
    len: u64,
    modified: i64,
    modified_ns: i64,
    changed: i64,
    changed_ns: i64,
}
fn fingerprint(file: &File) -> io::Result<Fingerprint> {
    let meta = file.metadata()?;
    Ok(Fingerprint {
        dev: meta.dev(),
        ino: meta.ino(),
        len: meta.len(),
        modified: meta.mtime(),
        modified_ns: meta.mtime_nsec(),
        changed: meta.ctime(),
        changed_ns: meta.ctime_nsec(),
    })
}
#[derive(Clone, Debug, PartialEq, Eq)]
struct RecordFingerprint {
    directory: Fingerprint,
    files: BTreeMap<String, Fingerprint>,
}
fn record_fingerprint(path: &Path, directory: &File, device: u64) -> io::Result<RecordFingerprint> {
    private_dir(directory, Some(device))?;
    let before = fingerprint(directory)?;
    let allowed: BTreeSet<_> = RECORD_FILES.iter().map(|n| (*n).to_string()).collect();
    let read_names = || -> io::Result<BTreeSet<String>> {
        std::fs::read_dir(path)?
            .map(|e| {
                e?.file_name()
                    .into_string()
                    .map_err(|_| invalid("non-UTF-8 file name"))
            })
            .collect()
    };
    if read_names()? != allowed {
        return Err(invalid("active, incomplete, or unknown record files"));
    }
    let mut files = BTreeMap::new();
    for name in RECORD_FILES {
        let file = open_child(directory, OsStr::new(name), false)?;
        let meta = file.metadata()?;
        if !meta.is_file()
            || meta.uid() != unsafe { libc::geteuid() }
            || meta.mode() & 0o077 != 0
            || meta.dev() != device
            || meta.nlink() != 1
        {
            return Err(invalid("unsafe managed record file"));
        }
        files.insert(name.to_owned(), fingerprint(&file)?);
    }
    if fingerprint(directory)? != before || read_names()? != allowed {
        return Err(invalid("record changed while checking"));
    }
    Ok(RecordFingerprint {
        directory: before,
        files,
    })
}
fn parent_of_record(lease: &ManagedRecordLease) -> io::Result<PathBuf> {
    lease
        .directory()
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .ok_or_else(|| invalid("invalid managed location"))
}
fn open_context(parent: &Path, id: &str) -> io::Result<(File, File, File)> {
    let parent = File::open(parent)?;
    let root = open_child(&parent, OsStr::new(LIBRARY_DIR), true)?;
    private_dir(&root, None)?;
    let device = root.metadata()?.dev();
    let captures = open_child(&root, OsStr::new("captures"), true)?;
    private_dir(&captures, Some(device))?;
    let record = open_child(&captures, OsStr::new(id), true)?;
    private_dir(&record, Some(device))?;
    Ok((root, captures, record))
}

/// A specific record and on-disk identity reviewed before confirmation.
/// This is not deletion authority; `release` revalidates it under an exclusive lock.
pub(crate) struct ReviewedRecord {
    parent: PathBuf,
    record: SealedRecord,
    identity: RecordFingerprint,
}
impl ReviewedRecord {
    pub(crate) fn record(&self) -> &SealedRecord {
        &self.record
    }
}
/// Run off the UI thread after selecting one item from the existing inventory.
pub(crate) fn review(parent: &Path, selected: &SealedRecord) -> io::Result<ReviewedRecord> {
    if selected.kept {
        return Err(invalid("record is protected; remove protection first"));
    }
    if !selected.release_eligible {
        return Err(invalid("record publication is not finished"));
    }
    let parent = parent.canonicalize()?;
    let lease = ManagedRecordLease::shared(&parent, &selected.id, |path, _| {
        crate::recording_staging::ReservedCapture::validate_sealed_directory(path)
    })?;
    let record = read_record(lease.directory(), &selected.id)?;
    if &record != selected {
        return Err(invalid("selected recording changed since inventory"));
    }
    let (root, _, directory) = open_context(&parent, &selected.id)?;
    lease.verify_record_identity()?;
    let identity = record_fingerprint(lease.directory(), &directory, root.metadata()?.dev())?;
    Ok(ReviewedRecord {
        parent,
        record,
        identity,
    })
}

/// An error after quarantine identifies the partial remains; `removed` is a
/// precise list of successfully unlinked files, not a promise of recovery.
#[derive(Debug)]
pub(crate) enum ReleaseOutcome {
    Released {
        id: String,
    },
    Incomplete {
        quarantine: PathBuf,
        record_moved: bool,
        quarantine_present: bool,
        record_present: bool,
        removed: Vec<String>,
        error: String,
    },
}
fn mkdir_child(parent: &File, name: &OsStr) -> io::Result<()> {
    let name = c_name(name)?;
    if unsafe { libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), 0o700) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
fn unlink_child(parent: &File, name: &OsStr, directory: bool) -> io::Result<()> {
    let name = c_name(name)?;
    if unsafe {
        libc::unlinkat(
            parent.as_raw_fd(),
            name.as_ptr(),
            if directory { libc::AT_REMOVEDIR } else { 0 },
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
fn rename_no_replace(from: &File, name: &OsStr, to: &File) -> io::Result<()> {
    let name = c_name(name)?;
    let target = c_name(OsStr::new("record"))?;
    #[cfg(target_os = "macos")]
    let result = unsafe {
        libc::renameatx_np(
            from.as_raw_fd(),
            name.as_ptr(),
            to.as_raw_fd(),
            target.as_ptr(),
            libc::RENAME_EXCL,
        )
    };
    #[cfg(target_os = "linux")]
    let result = unsafe {
        libc::renameat2(
            from.as_raw_fd(),
            name.as_ptr(),
            to.as_raw_fd(),
            target.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
/// Explicit user action only, one reviewed record. Never call on an automatic timer.
pub(crate) fn release(reviewed: ReviewedRecord) -> io::Result<ReleaseOutcome> {
    let guard = super::auto::LibraryMutationGuard::try_acquire(&reviewed.parent)?;
    release_with_guard(&guard, reviewed)
}

/// Internal entry when the caller already holds this library's coordinator.
pub(super) fn release_with_guard(
    guard: &super::auto::LibraryMutationGuard,
    reviewed: ReviewedRecord,
) -> io::Result<ReleaseOutcome> {
    guard.verify()?;
    if guard.parent() != reviewed.parent.as_path() {
        return Err(invalid("coordinator belongs to another library"));
    }
    release_inner(reviewed, |_| Ok(()))
}

#[cfg(test)]
pub(super) fn release_with_guard_injected(
    guard: &super::auto::LibraryMutationGuard,
    reviewed: ReviewedRecord,
    before_unlink: impl FnMut(&str) -> io::Result<()>,
) -> io::Result<ReleaseOutcome> {
    guard.verify()?;
    if guard.parent() != reviewed.parent.as_path() {
        return Err(invalid("coordinator belongs to another library"));
    }
    release_inner(reviewed, before_unlink)
}
fn release_inner(
    reviewed: ReviewedRecord,
    mut before_unlink: impl FnMut(&str) -> io::Result<()>,
) -> io::Result<ReleaseOutcome> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let id = reviewed.record.id.clone();
    let lease = ManagedRecordLease::exclusive(&reviewed.parent, &id, |path, _| {
        crate::recording_staging::ReservedCapture::validate_sealed_directory(path)
    })?;
    if parent_of_record(&lease)? != reviewed.parent {
        return Err(invalid("record moved to another library"));
    }
    if read_record_with_lease(&lease, &id)? != reviewed.record {
        return Err(invalid("record differs from review"));
    }
    let (root, captures, directory) = open_context(&reviewed.parent, &id)?;
    let dev = root.metadata()?.dev();
    lease.verify_record_identity()?;
    let current = record_fingerprint(lease.directory(), &directory, dev)?;
    if current != reviewed.identity {
        return Err(invalid("record changed since review"));
    }
    let ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| invalid("invalid clock"))?
        .as_nanos();
    let name = format!(
        ".reclaim-{}-{ns}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    );
    let quarantine_path = reviewed.parent.join(LIBRARY_DIR).join(&name);
    mkdir_child(&root, OsStr::new(&name))?;
    let mut removed = Vec::new();
    let mut record_moved = false;
    let result = (|| -> io::Result<()> {
        let quarantine = open_child(&root, OsStr::new(&name), true)?;
        private_dir(&quarantine, Some(dev))?;
        root.sync_all()?;
        rename_no_replace(&captures, OsStr::new(&id), &quarantine)?;
        record_moved = true;
        captures.sync_all()?;
        quarantine.sync_all()?;
        let moved = open_child(&quarantine, OsStr::new("record"), true)?;
        let moved_identity = fingerprint(&moved)?;
        if (moved_identity.dev, moved_identity.ino)
            != (
                reviewed.identity.directory.dev,
                reviewed.identity.directory.ino,
            )
        {
            return Err(invalid("quarantined a different directory"));
        }
        let moved_path = quarantine_path.join("record");
        let moved_record = record_fingerprint(&moved_path, &moved, dev)?;
        if moved_record.files != reviewed.identity.files {
            return Err(invalid("quarantined files changed"));
        }
        // Marker first ensures interrupted work is never inventoried as complete.
        for name in [
            ".sealed-v1",
            "snapshot",
            "capture-metadata.json",
            "capture.pcapng",
            "frame-index",
            "frames",
        ] {
            before_unlink(name)?;
            let file = open_child(&moved, OsStr::new(name), false)?;
            if Some(&fingerprint(&file)?) != reviewed.identity.files.get(name) {
                return Err(invalid("file changed during release"));
            }
            unlink_child(&moved, OsStr::new(name), false)?;
            removed.push(name.to_owned());
        }
        moved.sync_all()?;
        unlink_child(&quarantine, OsStr::new("record"), true)?;
        quarantine.sync_all()?;
        unlink_child(&root, OsStr::new(&name), true)?;
        root.sync_all()?;
        Ok(())
    })();
    Ok(match result {
        Ok(()) => ReleaseOutcome::Released { id },
        Err(error) => {
            let quarantine_present = std::fs::symlink_metadata(&quarantine_path).is_ok();
            let record_present = std::fs::symlink_metadata(quarantine_path.join("record")).is_ok();
            ReleaseOutcome::Incomplete {
                quarantine: quarantine_path,
                record_moved,
                quarantine_present,
                record_present,
                removed,
                error: error.to_string(),
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        recording_library,
        recording_staging::{ManagedCaptureKind, RecordingStorageConfig, RetentionPolicy},
        source::{self, IndexedCheckpointStatus, IndexedRecording, Session},
    };
    use protocol_analyzer_core::{Knowledge, Observation, SourceMetadata, StopReason};
    use std::{
        fs,
        os::unix::fs::symlink,
        process::{Command, Stdio},
        time::{Duration, Instant},
    };

    struct Temp(PathBuf);
    impl Temp {
        fn new() -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let path = std::env::temp_dir().join(format!(
                "pa-release-test-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
        fn sealed(&self) -> SealedRecord {
            let config = RecordingStorageConfig {
                selected_parent: self.0.clone(),
                retention: RetentionPolicy::default(),
                automatic_retention: false,
            };
            let reserved = config.reserve(ManagedCaptureKind::Bpf).unwrap();
            let source_info = SourceMetadata {
                backend: "release fixture".into(),
                interface: None,
                clock: None,
            };
            let mut session = Session::new_live_managed(source_info, &reserved).unwrap();
            let bytes = source::sample().raw(0).unwrap();
            session
                .append_live(vec![Observation {
                    timestamp_ticks: Some(42),
                    ticks_per_second: Some(1000),
                    timestamp_offset_seconds: Some(0),
                    interface_id: 0,
                    section: 0,
                    linktype: 1,
                    original_len: bytes.len() as u32,
                    data: bytes,
                }])
                .unwrap();
            session.finish_live(
                StopReason::UserStopped,
                Knowledge::Unknown,
                Knowledge::Known(0),
                Knowledge::Unknown,
            );
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                match session.indexed_checkpoint_status() {
                    IndexedCheckpointStatus::Ready => break,
                    IndexedCheckpointStatus::Pending if Instant::now() < deadline => {
                        std::thread::sleep(Duration::from_millis(10))
                    }
                    status => panic!("checkpoint: {status:?}"),
                }
            }
            session
                .prepare_indexed_snapshot_save()
                .unwrap()
                .publish_managed(reserved, 100)
                .unwrap();
            drop(session);
            let mut records = recording_library::inventory(&self.0).unwrap().records;
            assert_eq!(records.len(), 1);
            let record = records.remove(0);
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                match ManagedRecordLease::exclusive(&self.0, &record.id, |path, _| {
                    crate::recording_staging::ReservedCapture::validate_sealed_directory(path)
                }) {
                    Ok(lease) => {
                        drop(lease);
                        break;
                    }
                    Err(error) if Instant::now() >= deadline => {
                        panic!("lease remained busy: {error}")
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(10)),
                }
            }
            record
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }
    fn wait_review(temp: &Temp, record: &SealedRecord) -> ReviewedRecord {
        review(&temp.0, record).unwrap()
    }
    fn release_eventually(reviewed: ReviewedRecord) -> io::Result<ReleaseOutcome> {
        // Session checkpoint workers may briefly hold their last Arc after stop.
        // Tests wait for those worker threads to release before creating review.
        release(reviewed)
    }
    #[test]
    fn releases_one_real_sealed_record_only() {
        let temp = Temp::new();
        let record = temp.sealed();
        let other = temp.0.join("unmanaged");
        fs::write(&other, b"untouched").unwrap();
        let reviewed = wait_review(&temp, &record);
        let deadline = Instant::now() + Duration::from_secs(5);
        while ManagedRecordLease::exclusive(&temp.0, &record.id, |p, _| {
            crate::recording_staging::ReservedCapture::validate_sealed_directory(p)
        })
        .is_err()
        {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(10));
        }
        match release_eventually(reviewed).unwrap() {
            ReleaseOutcome::Released { id } => assert_eq!(id, record.id),
            other => panic!("{other:?}"),
        }
        assert!(!record.directory.exists());
        assert_eq!(fs::read(other).unwrap(), b"untouched");
        assert!(recording_library::inventory(&temp.0)
            .unwrap()
            .records
            .is_empty());
    }
    #[test]
    fn cancelled_confirmation_keeps_snapshot_and_confirmed_action_releases_it() {
        let temp = Temp::new();
        let record = temp.sealed();
        let reviewed = wait_review(&temp, &record);
        assert_eq!(reviewed.record(), &record);

        // The UI's Cancel intent drops this reviewed token. No release call is made.
        drop(reviewed);
        let after_cancel = recording_library::inventory(&temp.0).unwrap();
        assert_eq!(after_cancel.records, vec![record.clone()]);
        assert!(record.directory.exists());

        // Confirm creates the same one-record reviewed token, then executes it.
        let reviewed = wait_review(&temp, &after_cancel.records[0]);
        match release_eventually(reviewed).unwrap() {
            ReleaseOutcome::Released { id } => assert_eq!(id, record.id),
            other => panic!("{other:?}"),
        }
        assert!(!record.directory.exists());
        assert!(recording_library::inventory(&temp.0)
            .unwrap()
            .records
            .is_empty());
    }
    #[test]
    fn rejects_changed_file_unknown_extra_and_symlink() {
        let temp = Temp::new();
        let record = temp.sealed();
        let reviewed = wait_review(&temp, &record);
        fs::write(record.directory.join("extra"), b"unknown").unwrap();
        assert!(release_eventually(reviewed).is_err());
        assert!(record.directory.join("frames").exists());
        fs::remove_file(record.directory.join("extra")).unwrap();
        let reviewed = wait_review(&temp, &record);
        let frame = record.directory.join("frames");
        let original = temp.0.join("frames-backup");
        fs::rename(&frame, &original).unwrap();
        symlink("snapshot", &frame).unwrap();
        assert!(release_eventually(reviewed).is_err());
        assert!(original.exists());
    }
    #[test]
    fn same_length_modified_frame_data_is_rejected() {
        let temp = Temp::new();
        let record = temp.sealed();
        let reviewed = wait_review(&temp, &record);
        let path = record.directory.join("frames");
        let mut bytes = fs::read(&path).unwrap();
        bytes[0] ^= 0xff;
        fs::write(&path, &bytes).unwrap();
        assert!(release_eventually(reviewed).is_err());
        assert_eq!(fs::read(path).unwrap(), bytes);
    }
    #[test]
    fn sealed_record_with_active_marker_cannot_be_reviewed() {
        let temp = Temp::new();
        let record = temp.sealed();
        fs::write(
            record.directory.join(".active-v1"),
            format!("protocol-analyzer-active-v1\n{}\nbpf\n", record.id),
        )
        .unwrap();
        assert!(review(&temp.0, &record).is_err());
        assert!(record.directory.join("frames").exists());
    }
    #[test]
    fn pending_and_active_records_remain_visible_but_never_reclaim_candidates() {
        for pending in [false, true] {
            let temp = Temp::new();
            let record = temp.sealed();
            let (name, bytes) = if pending {
                (
                    ".sealed-pending-v1",
                    fs::read(record.directory.join(".sealed-v1")).unwrap(),
                )
            } else {
                (
                    ".active-v1",
                    format!("protocol-analyzer-active-v1\n{}\nbpf\n", record.id).into_bytes(),
                )
            };
            crate::recording_staging::new_private_file(&record.directory.join(name), &bytes)
                .unwrap();
            let inventory = recording_library::inventory(&temp.0).unwrap();
            assert_eq!(inventory.records.len(), 1);
            let row = &inventory.records[0];
            assert_eq!(row.id, record.id);
            assert!(!row.release_eligible);
            let plan = recording_library::plan_reclaim(
                &inventory,
                recording_library::RetentionPolicy {
                    retain_seconds: Some(1),
                    max_recognized_bytes: Some(0),
                },
                1000,
                &BTreeSet::new(),
            );
            assert!(plan.candidates.is_empty());
            assert!(!plan.recognized_limit_met);
            assert!(review(&temp.0, row).is_err());
            assert!(row.directory.join("frames").exists());
        }
    }
    #[test]
    fn keep_survives_restart_excludes_policy_and_invalidates_old_confirmation() {
        let temp = Temp::new();
        let record = temp.sealed();
        let old_confirmation = wait_review(&temp, &record);
        super::super::keep::set_kept(&temp.0, &record, true).unwrap();
        assert!(release(old_confirmation).is_err());
        let inventory = recording_library::inventory(&temp.0).unwrap();
        let kept = &inventory.records[0];
        assert!(kept.kept && !kept.release_eligible && !kept.keep_needs_attention);
        assert!(inventory.recognized_bytes >= record.bytes);
        let plan = recording_library::plan_reclaim(
            &inventory,
            recording_library::RetentionPolicy {
                retain_seconds: Some(1),
                max_recognized_bytes: Some(0),
            },
            1000,
            &BTreeSet::new(),
        );
        assert!(plan.candidates.is_empty());
        assert!(!plan.recognized_limit_met);
        let output = Command::new(std::env::current_exe().unwrap())
            .args(["keep_restart_child", "--ignored", "--test-threads=1"])
            .env("PA_KEEP_PARENT", &temp.0)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        super::super::keep::set_kept(&temp.0, kept, false).unwrap();
        let refreshed = recording_library::inventory(&temp.0).unwrap();
        assert!(!refreshed.records[0].kept && refreshed.records[0].release_eligible);
    }
    #[test]
    #[ignore]
    fn keep_restart_child() {
        let parent = PathBuf::from(std::env::var_os("PA_KEEP_PARENT").unwrap());
        let inventory = recording_library::inventory(&parent).unwrap();
        assert_eq!(inventory.records.len(), 1);
        assert!(inventory.records[0].kept && !inventory.records[0].release_eligible);
    }
    #[test]
    fn malformed_or_interrupted_keep_fails_closed() {
        let temp = Temp::new();
        let record = temp.sealed();
        crate::recording_staging::new_private_file(
            &record.directory.join(".keep-pending-v1"),
            b"partial",
        )
        .unwrap();
        let inventory = recording_library::inventory(&temp.0).unwrap();
        let protected = &inventory.records[0];
        assert!(protected.kept && protected.keep_needs_attention && !protected.release_eligible);
        assert!(super::super::keep::set_kept(&temp.0, protected, false).is_err());
        assert!(protected.directory.join(".keep-pending-v1").exists());
        assert!(protected.directory.join("frames").exists());
    }
    #[test]
    fn malformed_final_and_symlink_markers_never_enter_retention() {
        for symlink_marker in [false, true] {
            let temp = Temp::new();
            let record = temp.sealed();
            let marker = record.directory.join(".keep-v1");
            if symlink_marker {
                symlink("snapshot", &marker).unwrap();
            } else {
                crate::recording_staging::new_private_file(&marker, b"foreign").unwrap();
            }
            let inventory = recording_library::inventory(&temp.0).unwrap();
            if symlink_marker {
                assert!(inventory.records.is_empty());
                assert_eq!(inventory.unrecognized_entries, 1);
            } else {
                let row = &inventory.records[0];
                assert!(row.kept && row.keep_needs_attention && !row.release_eligible);
                assert!(super::super::keep::set_kept(&temp.0, row, false).is_err());
            }
            let plan = recording_library::plan_reclaim(
                &inventory,
                recording_library::RetentionPolicy {
                    retain_seconds: Some(1),
                    max_recognized_bytes: Some(0),
                },
                1000,
                &BTreeSet::new(),
            );
            assert!(plan.candidates.is_empty());
            assert!(record.directory.join("frames").exists());
        }
    }

    #[test]
    fn keep_then_unkeep_invalidates_existing_release_confirmation() {
        let temp = Temp::new();
        let record = temp.sealed();
        let reviewed = wait_review(&temp, &record);
        super::super::keep::set_kept(&temp.0, &record, true).unwrap();
        let protected = recording_library::inventory(&temp.0)
            .unwrap()
            .records
            .remove(0);
        super::super::keep::set_kept(&temp.0, &protected, false).unwrap();
        assert!(release(reviewed).is_err());
        assert!(record.directory.join("frames").exists());
    }

    #[test]
    fn live_archive_reader_blocks_keep_changes() {
        let temp = Temp::new();
        let record = temp.sealed();
        let archive = IndexedRecording::open(&record.directory).unwrap();
        assert!(super::super::keep::set_kept(&temp.0, &record, true).is_err());
        drop(archive);
        super::super::keep::set_kept(&temp.0, &record, true).unwrap();
        assert!(recording_library::inventory(&temp.0).unwrap().records[0].kept);
    }

    #[test]
    #[ignore]
    fn keep_real_crash_child() {
        let parent = PathBuf::from(std::env::var_os("PA_KEEP_CRASH_PARENT").unwrap());
        let row = recording_library::inventory(&parent)
            .unwrap()
            .records
            .remove(0);
        let _ = super::super::keep::set_kept_with_checkpoint(&parent, &row, || {
            // Real process death after the pending file and directory are synced.
            unsafe {
                libc::kill(libc::getpid(), libc::SIGKILL);
            }
        });
        panic!("child did not terminate");
    }

    #[test]
    fn killed_keep_writer_leaves_pending_protected_and_resumable() {
        let temp = Temp::new();
        let record = temp.sealed();
        let status = Command::new(std::env::current_exe().unwrap())
            .args(["keep_real_crash_child", "--ignored", "--test-threads=1"])
            .env("PA_KEEP_CRASH_PARENT", &temp.0)
            .stdout(Stdio::null())
            .status()
            .unwrap();
        assert!(!status.success());
        assert!(record.directory.join(".keep-pending-v1").exists());
        let interrupted = recording_library::inventory(&temp.0)
            .unwrap()
            .records
            .remove(0);
        assert!(
            interrupted.kept && interrupted.keep_needs_attention && !interrupted.release_eligible
        );
        super::super::keep::set_kept(&temp.0, &interrupted, true).unwrap();
        let recovered = recording_library::inventory(&temp.0)
            .unwrap()
            .records
            .remove(0);
        assert!(recovered.kept && !recovered.keep_needs_attention && !recovered.release_eligible);
        assert!(recovered.directory.join("frames").exists());
    }

    #[test]
    fn stale_inode_is_rejected_without_removing_either_directory() {
        let temp = Temp::new();
        let record = temp.sealed();
        let reviewed = wait_review(&temp, &record);
        let old = record.directory.with_file_name("old-record");
        fs::rename(&record.directory, &old).unwrap();
        fs::create_dir(&record.directory).unwrap();
        assert!(release_eventually(reviewed).is_err());
        assert!(old.join("frames").exists());
        assert!(record.directory.exists());
    }
    #[test]
    fn partial_failure_reports_quarantine_and_remaining_files() {
        let temp = Temp::new();
        let record = temp.sealed();
        let reviewed = wait_review(&temp, &record);
        let deadline = Instant::now() + Duration::from_secs(5);
        while ManagedRecordLease::exclusive(&temp.0, &record.id, |p, _| {
            crate::recording_staging::ReservedCapture::validate_sealed_directory(p)
        })
        .is_err()
        {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(10));
        }
        let result = release_inner(reviewed, |name| {
            if name == "snapshot" {
                Err(invalid("injected failure"))
            } else {
                Ok(())
            }
        })
        .unwrap();
        match result {
            ReleaseOutcome::Incomplete {
                quarantine,
                record_moved,
                quarantine_present,
                record_present,
                removed,
                error,
            } => {
                assert!(record_moved);
                assert!(quarantine_present && record_present);
                assert_eq!(removed, vec![".sealed-v1"]);
                assert!(error.contains("injected"));
                assert!(quarantine.join("record/frames").exists());
            }
            other => panic!("{other:?}"),
        }
    }
    #[test]
    #[ignore]
    fn managed_release_reader_child() {
        let path = PathBuf::from(std::env::var_os("PA_RELEASE_RECORD").unwrap());
        let signal = PathBuf::from(std::env::var_os("PA_RELEASE_SIGNAL").unwrap());
        let opened = IndexedRecording::open(&path).unwrap();
        assert_eq!(opened.len(), 1);
        fs::write(signal.join("ready"), b"ready").unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while !signal.join("stop").exists() {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(!opened.read_frame(0).unwrap().bytes.is_empty());
    }
    #[test]
    fn another_process_reader_prevents_release() {
        let temp = Temp::new();
        let record = temp.sealed();
        let reviewed = wait_review(&temp, &record);
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "managed_release_reader_child",
                "--ignored",
                "--test-threads=1",
            ])
            .env("PA_RELEASE_RECORD", &record.directory)
            .env("PA_RELEASE_SIGNAL", &temp.0)
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while !temp.0.join("ready").exists() {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(super::super::keep::set_kept(&temp.0, &record, true).is_err());
        assert!(!record.directory.join(".keep-v1").exists());
        assert!(release_eventually(reviewed).is_err());
        assert!(record.directory.join("frames").exists());
        fs::write(temp.0.join("stop"), b"stop").unwrap();
        assert!(child.wait().unwrap().success());
    }
}
