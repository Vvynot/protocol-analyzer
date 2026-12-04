//! Explicitly enabled, one-pass background retention for managed recordings.
//!
//! Integration invariant: EVERY release entry point, including manual release,
//! must first hold `LibraryMutationGuard` for the same parent. Automatic
//! retention must not be wired until that invariant is true across app instances.
//! This module never runs from startup or rendering and does not spawn a daemon.
use super::{inventory, plan_reclaim, release, RetentionPolicy, LIBRARY_DIR};
use std::{
    collections::BTreeSet,
    fs::{File, OpenOptions},
    io,
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
};

/// Distinct persisted opt-in; legacy preview-only preferences must map to Off.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AutomaticRetention {
    Off,
    AfterSuccessfulSeal,
}

/// Capture these values once when a recording begins, not from a mutable draft.
#[derive(Clone, Copy, Debug)]
pub(crate) struct AutoPolicy {
    pub automatic: AutomaticRetention,
    pub retain_seconds: Option<u64>,
    pub max_recognized_bytes: Option<u64>,
    /// Hard per-run bound. Zero means no work.
    pub max_records: usize,
}

#[derive(Debug, Default)]
pub(crate) struct AutoReport {
    pub released: Vec<String>,
    pub busy_or_changed: Vec<String>,
    pub unknown_entries: usize,
    pub recognized_bytes: u64,
    pub recognized_limit_met: Option<bool>,
    pub hit_work_limit: bool,
    pub incomplete: Option<release::ReleaseOutcome>,
    /// Failure before or after earlier successful releases; preserve the report.
    pub stopped_error: Option<String>,
}

/// The lock is on the private library directory itself, shared by every app
/// process that can release records. It creates no files and is nonblocking.
pub(crate) struct LibraryMutationGuard {
    root: File,
    root_path: PathBuf,
    parent: PathBuf,
}
impl LibraryMutationGuard {
    pub(crate) fn try_acquire(parent: &Path) -> io::Result<Self> {
        let parent = parent.canonicalize()?;
        let root_path = parent.join(LIBRARY_DIR);
        let root = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&root_path)?;
        let meta = root.metadata()?;
        if !meta.is_dir() || meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o077 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "library is not private and owned",
            ));
        }
        if unsafe { libc::flock(root.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let guard = Self {
            root,
            root_path,
            parent,
        };
        guard.verify()?;
        // Existing inventory validates library marker and fixed namespace.
        inventory(&guard.parent)?;
        guard.verify()?;
        Ok(guard)
    }
    pub(super) fn verify(&self) -> io::Result<()> {
        let fd = self.root.metadata()?;
        let path = std::fs::symlink_metadata(&self.root_path)?;
        if !path.file_type().is_dir() || (fd.dev(), fd.ino()) != (path.dev(), path.ino()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "managed library identity changed",
            ));
        }
        Ok(())
    }
    pub(crate) fn parent(&self) -> &Path {
        &self.parent
    }
}

/// Run in a background worker after a confirmed successful seal. The caller
/// supplies a separately persisted explicit opt-in and a bounded work limit.
/// `guard` must also be used by manual release, or size accounting is unsafe.
pub(crate) fn run_after_seal(
    guard: &LibraryMutationGuard,
    policy: AutoPolicy,
    now: u64,
    sealed: &crate::source::ManagedSealReceipt,
) -> io::Result<AutoReport> {
    run_with_release(guard, policy, now, sealed, release::release_with_guard)
}

fn run_with_release(
    guard: &LibraryMutationGuard,
    policy: AutoPolicy,
    now: u64,
    sealed: &crate::source::ManagedSealReceipt,
    mut release_one: impl FnMut(
        &LibraryMutationGuard,
        release::ReviewedRecord,
    ) -> io::Result<release::ReleaseOutcome>,
) -> io::Result<AutoReport> {
    let mut report = AutoReport::default();
    if policy.automatic == AutomaticRetention::Off || policy.max_records == 0 {
        return Ok(report);
    }
    guard.verify()?;
    let current = inventory(guard.parent())?;
    let trigger_id = current
        .records
        .iter()
        .find(|record| record.directory == sealed.path)
        .map(|record| record.id.clone())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "sealed trigger does not belong to the current library",
            )
        })?;
    guard.verify()?;
    // The just-sealed record is never a release candidate in this pass,
    // even if no view holds its lease and it alone exceeds the byte limit.
    let mut skipped = BTreeSet::from([trigger_id]);
    // Bound both successful removals and skipped/raced candidates.
    let max_attempts = policy.max_records.min(128);
    for _ in 0..max_attempts {
        if let Err(error) = guard.verify() {
            report.stopped_error = Some(error.to_string());
            return Ok(report);
        }
        let listing = match inventory(guard.parent()) {
            Ok(listing) => listing,
            Err(error) => {
                report.stopped_error = Some(error.to_string());
                return Ok(report);
            }
        };
        if let Err(error) = guard.verify() {
            report.stopped_error = Some(error.to_string());
            return Ok(report);
        }
        report.unknown_entries = listing.unrecognized_entries;
        report.recognized_bytes = listing.recognized_bytes;
        report.recognized_limit_met = policy
            .max_recognized_bytes
            .map(|limit| listing.recognized_bytes <= limit);
        // Unknown entries have unknown size. Never use a partial total to make
        // size-pressure decisions; the independent age rule remains usable.
        let effective = RetentionPolicy {
            retain_seconds: policy.retain_seconds,
            max_recognized_bytes: if listing.unrecognized_entries == 0 {
                policy.max_recognized_bytes
            } else {
                None
            },
        };
        let plan = plan_reclaim(&listing, effective, now, &skipped);
        let Some(candidate) = plan.candidates.first() else {
            return Ok(report);
        };
        let Some(selected) = listing.records.iter().find(|r| r.id == candidate.id) else {
            report.stopped_error = Some("candidate absent from inventory".into());
            return Ok(report);
        };
        let id = selected.id.clone();
        let reviewed = match release::review(guard.parent(), selected) {
            Ok(reviewed) => reviewed,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::NotFound
                        | io::ErrorKind::InvalidData
                ) =>
            {
                skipped.insert(id.clone());
                report.busy_or_changed.push(id);
                continue;
            }
            Err(error) => {
                report.stopped_error = Some(error.to_string());
                return Ok(report);
            }
        };
        if let Err(error) = guard.verify() {
            report.stopped_error = Some(error.to_string());
            return Ok(report);
        }
        match release_one(guard, reviewed) {
            Ok(release::ReleaseOutcome::Released { id }) => report.released.push(id),
            Ok(incomplete @ release::ReleaseOutcome::Incomplete { .. }) => {
                report.incomplete = Some(incomplete);
                return Ok(report);
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::NotFound
                        | io::ErrorKind::InvalidData
                ) =>
            {
                skipped.insert(id.clone());
                report.busy_or_changed.push(id);
            }
            Err(error) => {
                report.stopped_error = Some(error.to_string());
                return Ok(report);
            }
        }
    }
    if let Err(error) = guard.verify() {
        report.stopped_error = Some(error.to_string());
        return Ok(report);
    }
    let listing = match inventory(guard.parent()) {
        Ok(listing) => listing,
        Err(error) => {
            report.stopped_error = Some(error.to_string());
            return Ok(report);
        }
    };
    if let Err(error) = guard.verify() {
        report.stopped_error = Some(error.to_string());
        return Ok(report);
    }
    report.unknown_entries = listing.unrecognized_entries;
    report.recognized_bytes = listing.recognized_bytes;
    report.recognized_limit_met = policy
        .max_recognized_bytes
        .map(|limit| listing.recognized_bytes <= limit);
    let effective = RetentionPolicy {
        retain_seconds: policy.retain_seconds,
        max_recognized_bytes: if listing.unrecognized_entries == 0 {
            policy.max_recognized_bytes
        } else {
            None
        },
    };
    report.hit_work_limit = !plan_reclaim(&listing, effective, now, &skipped)
        .candidates
        .is_empty();
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        recording_library::{self, keep},
        recording_staging::{
            ManagedCaptureKind, RecordingStorageConfig, RetentionPolicy as StoragePolicy,
        },
        source::{self, IndexedCheckpointStatus, IndexedRecording, Session},
    };
    use protocol_analyzer_core::{Knowledge, Observation, SourceMetadata, StopReason};
    use std::{
        fs,
        sync::atomic::{AtomicU64, Ordering},
        time::{Duration, Instant},
    };

    struct Temp(PathBuf);
    impl Temp {
        fn new() -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let p = std::env::temp_dir().join(format!(
                "pa-auto-retention-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&p).unwrap();
            Self(p)
        }
        fn sealed(&self, time: u64) -> (String, crate::source::ManagedSealReceipt) {
            let config = RecordingStorageConfig {
                selected_parent: self.0.clone(),
                retention: StoragePolicy::default(),
                automatic_retention: false,
            };
            let reserved = config.reserve(ManagedCaptureKind::Bpf).unwrap();
            let id = reserved.id.clone();
            let mut session = Session::new_live_managed(
                SourceMetadata {
                    backend: "auto retention fixture".into(),
                    interface: None,
                    clock: None,
                },
                &reserved,
            )
            .unwrap();
            let raw = source::sample().raw(0).unwrap();
            session
                .append_live(vec![Observation {
                    timestamp_ticks: Some(42),
                    ticks_per_second: Some(1000),
                    timestamp_offset_seconds: Some(0),
                    interface_id: 0,
                    section: 0,
                    linktype: 1,
                    original_len: raw.len() as u32,
                    data: raw,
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
                        std::thread::sleep(Duration::from_millis(2))
                    }
                    state => panic!("checkpoint {state:?}"),
                }
            }
            let receipt = session
                .prepare_indexed_snapshot_save()
                .unwrap()
                .publish_managed(reserved, time)
                .unwrap();
            drop(session);
            (id, receipt)
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }
    fn policy() -> AutoPolicy {
        AutoPolicy {
            automatic: AutomaticRetention::AfterSuccessfulSeal,
            retain_seconds: None,
            max_recognized_bytes: None,
            max_records: 16,
        }
    }

    #[test]
    fn opt_in_byte_cap_rechecks_after_each_real_release() {
        let temp = Temp::new();
        let (first, _) = temp.sealed(10);
        let (second, _) = temp.sealed(20);
        let (third, trigger) = temp.sealed(30);
        let before = inventory(&temp.0).unwrap();
        let oldest = before.records.iter().find(|r| r.id == first).unwrap().bytes;
        let guard = LibraryMutationGuard::try_acquire(&temp.0).unwrap();
        let off = run_after_seal(
            &guard,
            AutoPolicy {
                automatic: AutomaticRetention::Off,
                max_recognized_bytes: Some(0),
                ..policy()
            },
            100,
            &trigger,
        )
        .unwrap();
        assert!(off.released.is_empty());
        assert_eq!(inventory(&temp.0).unwrap().records.len(), 3);
        let report = run_after_seal(
            &guard,
            AutoPolicy {
                max_recognized_bytes: Some(before.recognized_bytes - oldest),
                ..policy()
            },
            100,
            &trigger,
        )
        .unwrap();
        assert_eq!(report.released, vec![first]);
        assert_eq!(report.recognized_limit_met, Some(true));
        let after = inventory(&temp.0).unwrap();
        assert_eq!(
            after
                .records
                .iter()
                .map(|r| r.id.clone())
                .collect::<Vec<_>>(),
            vec![second, third]
        );
    }
    #[test]
    fn new_capture_over_quota_is_protected_even_without_a_reader() {
        let temp = Temp::new();
        let (id, trigger) = temp.sealed(10);
        let initial = inventory(&temp.0).unwrap();
        let row = initial.records.iter().find(|r| r.id == id).unwrap();
        assert!(row.bytes > 0);
        // Prove there is no outstanding shared record lease.
        let exclusive =
            crate::source::managed_lease::ManagedRecordLease::exclusive(&temp.0, &id, |path, _| {
                crate::recording_staging::ReservedCapture::validate_sealed_directory(path)
            })
            .unwrap();
        drop(exclusive);
        let guard = LibraryMutationGuard::try_acquire(&temp.0).unwrap();
        let report = run_after_seal(
            &guard,
            AutoPolicy {
                retain_seconds: Some(1),
                max_recognized_bytes: Some(0),
                ..policy()
            },
            100,
            &trigger,
        )
        .unwrap();
        assert!(report.released.is_empty());
        assert_eq!(report.recognized_bytes, row.bytes);
        assert_eq!(report.recognized_limit_met, Some(false));
        assert!(row.directory.exists());
        assert_eq!(inventory(&temp.0).unwrap().records.len(), 1);
    }
    #[test]
    fn busy_kept_and_unknown_are_not_removed() {
        let temp = Temp::new();
        let (busy, _) = temp.sealed(10);
        let (kept, _) = temp.sealed(20);
        let (eligible, _) = temp.sealed(30);
        let (_new_capture, trigger) = temp.sealed(90);
        let row = inventory(&temp.0)
            .unwrap()
            .records
            .into_iter()
            .find(|r| r.id == kept)
            .unwrap();
        keep::set_kept(&temp.0, &row, true).unwrap();
        let path = inventory(&temp.0)
            .unwrap()
            .records
            .into_iter()
            .find(|r| r.id == busy)
            .unwrap()
            .directory;
        let _reader = IndexedRecording::open(&path).unwrap();
        let config = RecordingStorageConfig {
            selected_parent: temp.0.clone(),
            retention: StoragePolicy::default(),
            automatic_retention: false,
        };
        let active = config.reserve(ManagedCaptureKind::Bpf).unwrap();
        let guard = LibraryMutationGuard::try_acquire(&temp.0).unwrap();
        let report = run_after_seal(
            &guard,
            AutoPolicy {
                retain_seconds: Some(50),
                max_recognized_bytes: Some(0),
                ..policy()
            },
            100,
            &trigger,
        )
        .unwrap();
        assert_eq!(report.released, vec![eligible]);
        assert!(report.busy_or_changed.contains(&busy));
        assert!(report.unknown_entries > 0);
        assert!(active.directory.exists());
        let remaining = inventory(&temp.0).unwrap();
        assert!(remaining.records.iter().any(|r| r.id == busy));
        assert!(remaining.records.iter().any(|r| r.id == kept && r.kept));
    }
    #[test]
    fn manual_release_is_serialized_with_automatic_pass() {
        let temp = Temp::new();
        let (id, _) = temp.sealed(10);
        let selected = inventory(&temp.0)
            .unwrap()
            .records
            .into_iter()
            .find(|r| r.id == id)
            .unwrap();
        let reviewed = release::review(&temp.0, &selected).unwrap();
        let guard = LibraryMutationGuard::try_acquire(&temp.0).unwrap();
        assert!(
            release::release(reviewed).is_err(),
            "manual release must not bypass the auto coordinator"
        );
        assert!(selected.directory.exists());
        drop(guard);
        let reviewed = release::review(&temp.0, &selected).unwrap();
        assert!(matches!(
            release::release(reviewed).unwrap(),
            release::ReleaseOutcome::Released { .. }
        ));
        assert!(!selected.directory.exists());
    }
    #[test]
    fn partial_real_quarantine_stops_before_the_next_record() {
        let temp = Temp::new();
        let (first, _) = temp.sealed(10);
        let (next, trigger) = temp.sealed(20);
        let next_path = inventory(&temp.0)
            .unwrap()
            .records
            .into_iter()
            .find(|r| r.id == next)
            .unwrap()
            .directory;
        let guard = LibraryMutationGuard::try_acquire(&temp.0).unwrap();
        let report = run_with_release(
            &guard,
            AutoPolicy {
                retain_seconds: Some(1),
                ..policy()
            },
            100,
            &trigger,
            |guard, reviewed| {
                release::release_with_guard_injected(guard, reviewed, |name| {
                    if name == "snapshot" {
                        Err(io::Error::other("injected after first unlink"))
                    } else {
                        Ok(())
                    }
                })
            },
        )
        .unwrap();
        assert!(report.released.is_empty());
        match report.incomplete {
            Some(release::ReleaseOutcome::Incomplete {
                record_moved,
                removed,
                quarantine_present,
                record_present,
                error,
                ..
            }) => {
                assert!(record_moved && quarantine_present && record_present);
                assert_eq!(removed, vec![".sealed-v1"]);
                assert!(error.contains("injected"));
            }
            other => panic!("expected partial outcome: {other:?}"),
        }
        assert!(next_path.exists(), "later record must not be touched");
        assert!(!inventory(&temp.0)
            .unwrap()
            .records
            .iter()
            .any(|r| r.id == first));
        assert!(inventory(&temp.0)
            .unwrap()
            .records
            .iter()
            .any(|r| r.id == next));
    }
    #[test]
    #[ignore]
    fn auto_lock_child() {
        let path = std::env::var_os("PA_AUTO_LOCK_PARENT").unwrap();
        assert!(LibraryMutationGuard::try_acquire(Path::new(&path)).is_err());
    }
    #[test]
    fn two_processes_cannot_run_release_plans_together() {
        let temp = Temp::new();
        temp.sealed(10);
        let _guard = LibraryMutationGuard::try_acquire(&temp.0).unwrap();
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "recording_library::auto::tests::auto_lock_child",
            ])
            .env("PA_AUTO_LOCK_PARENT", &temp.0)
            .status()
            .unwrap();
        assert!(status.success());
    }
}
