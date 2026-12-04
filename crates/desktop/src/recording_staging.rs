//! Private macOS/Unix staging prototype. Not wired into the application.
use super::recording_library::{self, LIBRARY_DIR, LIBRARY_MAGIC, LIBRARY_MARKER};
use std::{
    fs::{self, DirBuilder, File, OpenOptions},
    io::{self, Write},
    num::{NonZeroU32, NonZeroU64},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct RetentionPolicy {
    pub retain_days: Option<NonZeroU32>,
    pub max_bytes: Option<NonZeroU64>,
}
#[derive(Clone, Debug)]
pub(super) struct RecordingStorageConfig {
    pub selected_parent: PathBuf,
    pub retention: RetentionPolicy,
    /// Requires a separate explicit opt-in; legacy retention values stay off.
    pub automatic_retention: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ManagedCaptureKind {
    Pktap,
    Bpf,
}
impl ManagedCaptureKind {
    fn marker(self) -> &'static str {
        match self {
            Self::Pktap => "pktap",
            Self::Bpf => "bpf",
        }
    }
}
#[derive(Clone, Debug)]
pub(super) struct ReservedCapture {
    pub id: String,
    pub kind: ManagedCaptureKind,
    pub directory: PathBuf,
    pub frames: PathBuf,
    pub frame_index: PathBuf,
    pub capture_pcapng: PathBuf,
}
const ACTIVE: &str = ".active-v1";
const SEAL_TEMP: &str = ".sealed-pending-v1";
unsafe extern "C" {
    fn geteuid() -> u32;
}
fn invalid(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}
fn private_directory(path: &Path, device: u64) -> io::Result<()> {
    let m = fs::symlink_metadata(path)?;
    if !m.file_type().is_dir()
        || m.uid() != unsafe { geteuid() }
        || m.mode() & 0o077 != 0
        || m.dev() != device
    {
        return Err(invalid(
            "directory is not a private, owned, same-volume directory",
        ));
    }
    Ok(())
}
fn sync_dir(path: &Path) -> io::Result<()> {
    File::open(path)?.sync_all()
}
fn new_private_dir(path: &Path) -> io::Result<()> {
    DirBuilder::new().mode(0o700).create(path)
}
pub(super) fn new_private_file(path: &Path, data: &[u8]) -> io::Result<()> {
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(data)?;
    f.sync_all()
}
fn check_marker(root: &Path) -> io::Result<()> {
    let path = root.join(LIBRARY_MARKER);
    let metadata = fs::symlink_metadata(&path)?;
    if !metadata.file_type().is_file()
        || metadata.uid() != unsafe { geteuid() }
        || metadata.mode() & 0o077 != 0
        || metadata.len() != LIBRARY_MAGIC.len() as u64
        || fs::read(path)? != LIBRARY_MAGIC
    {
        return Err(invalid("library marker is missing or invalid"));
    }
    Ok(())
}

// The fully initialized namespace is published atomically without replacing
// any existing folder. Interrupted private initializers are never adopted.
fn rename_new(from: &Path, to: &Path) -> io::Result<()> {
    use std::{ffi::CString, os::unix::ffi::OsStrExt};
    let from = CString::new(from.as_os_str().as_bytes()).map_err(|_| invalid("invalid path"))?;
    let to = CString::new(to.as_os_str().as_bytes()).map_err(|_| invalid("invalid path"))?;
    #[cfg(target_os = "macos")]
    let result = unsafe {
        unsafe extern "C" {
            fn renamex_np(
                from: *const libc::c_char,
                to: *const libc::c_char,
                flags: libc::c_uint,
            ) -> libc::c_int;
        }
        renamex_np(from.as_ptr(), to.as_ptr(), libc::RENAME_EXCL)
    };
    #[cfg(target_os = "linux")]
    let result = unsafe {
        libc::renameat2(
            libc::AT_FDCWD,
            from.as_ptr(),
            libc::AT_FDCWD,
            to.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    let result = {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "atomic namespace publication unavailable",
        ));
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}
fn initialize_library(
    parent: &Path,
    mut checkpoint: impl FnMut(u8) -> io::Result<()>,
) -> io::Result<()> {
    static INIT: AtomicU64 = AtomicU64::new(0);
    let ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| invalid("invalid system clock"))?
        .as_nanos();
    let stage = parent.join(format!(
        ".protocol-analyzer-init-{}-{ns}-{}",
        std::process::id(),
        INIT.fetch_add(1, Ordering::Relaxed)
    ));
    new_private_dir(&stage)?;
    checkpoint(0)?;
    new_private_dir(&stage.join("captures"))?;
    checkpoint(1)?;
    new_private_file(&stage.join(LIBRARY_MARKER), LIBRARY_MAGIC)?;
    sync_dir(&stage)?;
    checkpoint(2)?;
    match rename_new(&stage, &parent.join(LIBRARY_DIR)) {
        Ok(()) => sync_dir(parent),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Err(error) => Err(error),
    }
}

impl RecordingStorageConfig {
    /// Reserves a private same-volume directory. On errors or process exit,
    /// already created staging is retained and must never enter reclaim plans.
    pub fn reserve(&self, kind: ManagedCaptureKind) -> io::Result<ReservedCapture> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let parent = self.selected_parent.canonicalize()?;
        let meta = fs::metadata(&parent)?;
        if !meta.is_dir() {
            return Err(invalid("selected parent is not a directory"));
        }
        let device = meta.dev();
        let root = parent.join(LIBRARY_DIR);
        match fs::symlink_metadata(&root) {
            Ok(_) => (),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                initialize_library(&parent, |_| Ok(()))?
            }
            Err(error) => return Err(error),
        }
        private_directory(&root, device)?;
        if root.canonicalize()?.parent() != Some(parent.as_path()) {
            return Err(invalid("library redirected"));
        }
        check_marker(&root)?;
        let captures = root.join("captures");
        private_directory(&captures, device)?;
        if captures.canonicalize()?.parent() != Some(root.as_path()) {
            return Err(invalid("captures redirected"));
        }
        for _ in 0..128 {
            let n = NEXT.fetch_add(1, Ordering::Relaxed);
            let ns = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| invalid("invalid system clock"))?
                .as_nanos();
            let id = format!("capture-{}-{ns}-{n}", std::process::id());
            let directory = captures.join(&id);
            match new_private_dir(&directory) {
                Ok(()) => {
                    new_private_file(
                        &directory.join(ACTIVE),
                        format!("protocol-analyzer-active-v1\n{id}\n{}\n", kind.marker())
                            .as_bytes(),
                    )?;
                    sync_dir(&directory)?;
                    sync_dir(&captures)?;
                    return Ok(ReservedCapture {
                        id,
                        kind,
                        frames: directory.join("frames"),
                        frame_index: directory.join("frame-index"),
                        capture_pcapng: directory.join("capture.pcapng"),
                        directory,
                    });
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "cannot reserve unique capture",
        ))
    }
}

impl ReservedCapture {
    /// Reconstruct only an owned, still-active reservation. No file is changed.
    pub(super) fn open_active(directory: &Path) -> io::Result<Self> {
        let id = directory
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| invalid("invalid capture name"))?
            .to_owned();
        let marker = directory.join(ACTIVE);
        let meta = fs::symlink_metadata(&marker)?;
        if !meta.file_type().is_file()
            || meta.uid() != unsafe { geteuid() }
            || meta.mode() & 0o077 != 0
            || meta.len() > 256
        {
            return Err(invalid("invalid active marker"));
        }
        let bytes = fs::read(marker)?;
        let pktap = format!("protocol-analyzer-active-v1\n{id}\npktap\n");
        let bpf = format!("protocol-analyzer-active-v1\n{id}\nbpf\n");
        let kind = if bytes == pktap.as_bytes() {
            ManagedCaptureKind::Pktap
        } else if bytes == bpf.as_bytes() {
            ManagedCaptureKind::Bpf
        } else {
            return Err(invalid("active marker identity mismatch"));
        };
        let reservation = Self {
            id,
            kind,
            directory: directory.to_path_buf(),
            frames: directory.join("frames"),
            frame_index: directory.join("frame-index"),
            capture_pcapng: directory.join("capture.pcapng"),
        };
        reservation.validate_active()?;
        Ok(reservation)
    }
    pub(super) fn validate_location(&self) -> io::Result<()> {
        let parent = self
            .directory
            .parent()
            .ok_or_else(|| invalid("capture parent missing"))?;
        let root = parent
            .parent()
            .ok_or_else(|| invalid("library parent missing"))?;
        if root.file_name().and_then(|n| n.to_str()) != Some(LIBRARY_DIR)
            || parent.file_name().and_then(|n| n.to_str()) != Some("captures")
            || self.directory.file_name().and_then(|n| n.to_str()) != Some(self.id.as_str())
            || self.frames != self.directory.join("frames")
            || self.frame_index != self.directory.join("frame-index")
            || self.capture_pcapng != self.directory.join("capture.pcapng")
        {
            return Err(invalid("reserved paths changed"));
        }
        let device = fs::metadata(
            root.parent()
                .ok_or_else(|| invalid("selected parent missing"))?,
        )?
        .dev();
        private_directory(root, device)?;
        private_directory(parent, device)?;
        private_directory(&self.directory, device)?;
        check_marker(root)?;
        Ok(())
    }
    pub fn validate_active(&self) -> io::Result<()> {
        self.validate_location()?;
        let active = self.directory.join(ACTIVE);
        let m = fs::symlink_metadata(&active)?;
        if !m.file_type().is_file()
            || m.uid() != unsafe { geteuid() }
            || m.mode() & 0o077 != 0
            || m.len() > 256
            || fs::read(active)?
                != format!(
                    "protocol-analyzer-active-v1\n{}\n{}\n",
                    self.id,
                    self.kind.marker()
                )
                .as_bytes()
            || self
                .directory
                .join(recording_library::RECORD_MARKER)
                .exists()
        {
            return Err(invalid("capture is not an active reservation"));
        }
        Ok(())
    }

    /// Validate a published marker and its owned namespace without modifying it.
    pub(super) fn validate_sealed_directory(directory: &Path) -> io::Result<()> {
        let id = directory
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| invalid("invalid capture name"))?
            .to_owned();
        let reservation = Self {
            id,
            kind: ManagedCaptureKind::Bpf,
            directory: directory.to_path_buf(),
            frames: directory.join("frames"),
            frame_index: directory.join("frame-index"),
            capture_pcapng: directory.join("capture.pcapng"),
        };
        reservation.validate_location()?;
        let path = directory.join(recording_library::RECORD_MARKER);
        let meta = fs::symlink_metadata(&path)?;
        if !meta.file_type().is_file()
            || meta.uid() != unsafe { geteuid() }
            || meta.mode() & 0o077 != 0
            || meta.len() > 256
        {
            return Err(invalid("invalid seal marker file"));
        }
        reservation.valid_seal_marker(&fs::read(path)?)
    }
    fn valid_seal_marker(&self, bytes: &[u8]) -> io::Result<()> {
        let text = std::str::from_utf8(bytes).map_err(|_| invalid("invalid seal marker"))?;
        let mut lines = text.lines();
        if lines.next() != Some("protocol-analyzer-sealed-v1")
            || lines.next() != Some(self.id.as_str())
        {
            return Err(invalid("seal marker identity mismatch"));
        }
        let time = lines
            .next()
            .ok_or_else(|| invalid("seal time missing"))?
            .parse::<u64>()
            .map_err(|_| invalid("seal time invalid"))?;
        if lines.next().is_some() || recording_library::sealed_marker(&self.id, time)? != bytes {
            return Err(invalid("invalid seal marker"));
        }
        Ok(())
    }
    fn finish_published(&self) -> io::Result<()> {
        self.validate_location()?;
        let sealed = self.directory.join(recording_library::RECORD_MARKER);
        let meta = fs::symlink_metadata(&sealed)?;
        if !meta.file_type().is_file()
            || meta.uid() != unsafe { geteuid() }
            || meta.mode() & 0o077 != 0
            || meta.len() > 256
        {
            return Err(invalid("invalid seal marker file"));
        }
        let bytes = fs::read(&sealed)?;
        self.valid_seal_marker(&bytes)?;
        let snapshot =
            crate::source::IndexedRecording::open(&self.directory).map_err(io::Error::other)?;
        if snapshot.managed_metadata().is_none() {
            return Err(invalid("managed metadata missing"));
        }
        for name in [ACTIVE, SEAL_TEMP] {
            let path = self.directory.join(name);
            match fs::symlink_metadata(&path) {
                Ok(meta) => {
                    if !meta.file_type().is_file()
                        || meta.uid() != unsafe { geteuid() }
                        || meta.mode() & 0o077 != 0
                        || meta.len() > 256
                    {
                        return Err(invalid("invalid temporary marker"));
                    }
                    let actual = fs::read(&path)?;
                    let expected = if name == ACTIVE {
                        format!(
                            "protocol-analyzer-active-v1\n{}\n{}\n",
                            self.id,
                            self.kind.marker()
                        )
                        .into_bytes()
                    } else {
                        bytes.clone()
                    };
                    if actual != expected {
                        return Err(invalid("temporary marker mismatch"));
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => (),
                Err(error) => return Err(error),
            }
        }
        // Only fixed, validated marker files from this reservation are removed.
        for name in [ACTIVE, SEAL_TEMP] {
            match fs::remove_file(self.directory.join(name)) {
                Ok(()) => (),
                Err(error) if error.kind() == io::ErrorKind::NotFound => (),
                Err(error) => return Err(error),
            }
        }
        sync_dir(&self.directory)
    }

    /// Illustrates seal ordering; caller must first drain capture, sync the
    /// raw/index checkpoint, finish PCAPNG and quality, and write `snapshot`.
    /// The existing index opener validates the complete snapshot. No deletion
    /// or cleanup is attempted on error; unfinished files remain.
    pub fn publish(self, closed_unix_seconds: u64) -> io::Result<PathBuf> {
        self.validate_location()?;
        if self
            .directory
            .join(recording_library::RECORD_MARKER)
            .exists()
        {
            self.finish_published()?;
            return Ok(self.directory);
        }
        self.validate_active()?;
        let parent = self
            .directory
            .parent()
            .ok_or_else(|| invalid("capture parent missing"))?;
        let device = fs::metadata(parent)?.dev();
        private_directory(&self.directory, device)?;
        if self.directory.file_name().and_then(|n| n.to_str()) != Some(self.id.as_str()) {
            return Err(invalid("capture identity changed"));
        }
        for name in [
            "frames",
            "frame-index",
            "capture.pcapng",
            "snapshot",
            "capture-metadata.json",
        ] {
            let path = self.directory.join(name);
            let meta = fs::symlink_metadata(&path)?;
            if !meta.file_type().is_file()
                || meta.uid() != unsafe { geteuid() }
                || meta.mode() & 0o077 != 0
                || meta.dev() != device
            {
                return Err(invalid("capture file is not private and same-volume"));
            }
            File::open(path)?.sync_all()?;
        }
        crate::source::IndexedRecording::open_for_publication(&self.directory)
            .map_err(io::Error::other)?;
        let pending = self.directory.join(SEAL_TEMP);
        let marker = match fs::symlink_metadata(&pending) {
            Ok(meta) => {
                if !meta.file_type().is_file()
                    || meta.uid() != unsafe { geteuid() }
                    || meta.mode() & 0o077 != 0
                    || meta.len() > 256
                {
                    return Err(invalid("invalid pending seal marker"));
                }
                let bytes = fs::read(&pending)?;
                self.valid_seal_marker(&bytes)?;
                bytes
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                recording_library::sealed_marker(&self.id, closed_unix_seconds)?
            }
            Err(error) => return Err(error),
        };
        let active = self.directory.join(ACTIVE);
        let meta = fs::symlink_metadata(&active)?;
        if !meta.file_type().is_file()
            || fs::read(&active)?
                != format!(
                    "protocol-analyzer-active-v1\n{}\n{}\n",
                    self.id,
                    self.kind.marker()
                )
                .as_bytes()
        {
            return Err(invalid("active marker mismatch"));
        }
        if !pending.exists() {
            new_private_file(&pending, &marker)?;
        }
        // link(2) is no-clobber; both names are in the same directory/device.
        fs::hard_link(
            &pending,
            self.directory.join(recording_library::RECORD_MARKER),
        )?;
        sync_dir(&self.directory)?;
        self.finish_published()?;
        Ok(self.directory)
    }
}

#[cfg(test)]
mod managed_tests {
    use super::*;
    use crate::source::{self, IndexedCheckpointStatus, IndexedRecording, SavedCapture, Session};
    use protocol_analyzer_core::{Knowledge, Observation, SourceMetadata, StopReason};
    use std::sync::atomic::{AtomicU64, Ordering};

    struct Temp(PathBuf);
    impl Temp {
        fn new() -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let path = std::env::temp_dir().join(format!(
                "pa-managed-real-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
        fn config(&self) -> RecordingStorageConfig {
            RecordingStorageConfig {
                selected_parent: self.0.clone(),
                retention: RetentionPolicy::default(),
                automatic_retention: false,
            }
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }
    fn source() -> SourceMetadata {
        SourceMetadata {
            backend: "synthetic managed BPF".into(),
            interface: Some("fixture".into()),
            clock: None,
        }
    }
    fn wait(session: &Session) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            match session.indexed_checkpoint_status() {
                IndexedCheckpointStatus::Ready => return,
                IndexedCheckpointStatus::Pending if std::time::Instant::now() < deadline => {
                    std::thread::sleep(std::time::Duration::from_millis(1))
                }
                status => panic!("checkpoint unavailable: {status:?}"),
            }
        }
    }
    fn stop(session: &mut Session) {
        session.finish_live(
            StopReason::UserStopped,
            Knowledge::Unknown,
            Knowledge::Known(0),
            Knowledge::Unknown,
        );
        wait(session);
    }
    fn frame() -> Observation {
        let raw = source::sample().raw(0).unwrap();
        Observation {
            timestamp_ticks: Some(42),
            ticks_per_second: Some(1_000_000),
            timestamp_offset_seconds: Some(0),
            interface_id: 0,
            section: 0,
            linktype: 1,
            original_len: raw.len() as u32,
            data: raw,
        }
    }
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn wait_exclusive(
        parent: &Path,
        id: &str,
        validate: impl Fn(&Path, &str) -> io::Result<()>,
    ) -> crate::source::managed_lease::ManagedRecordLease {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            match crate::source::managed_lease::ManagedRecordLease::exclusive(parent, id, &validate)
            {
                Ok(lease) => return lease,
                Err(error) if std::time::Instant::now() >= deadline => {
                    panic!("lease not released: {error}")
                }
                Err(_) => std::thread::sleep(std::time::Duration::from_millis(10)),
            }
        }
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    #[ignore]
    fn managed_lease_recovery_child() {
        let directory = PathBuf::from(std::env::var_os("PA_LEASE_RECOVERY_RECORD").unwrap());
        let signal = PathBuf::from(std::env::var_os("PA_LEASE_RECOVERY_SIGNAL").unwrap());
        let recording = IndexedRecording::open_recovered(&directory).unwrap();
        assert_eq!(recording.len(), 1);
        fs::write(signal.join("ready"), b"ready").unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !signal.join("stop").exists() {
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(!recording.read_frame(0).unwrap().bytes.is_empty());
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn managed_lease_unsealed_reader_in_another_process_blocks_exclusive() {
        use std::process::{Command, Stdio};
        let temp = Temp::new();
        let reserved = temp.config().reserve(ManagedCaptureKind::Bpf).unwrap();
        let mut session = Session::new_live_managed(source(), &reserved).unwrap();
        session.append_live(vec![frame()]).unwrap();
        stop(&mut session);
        drop(session);
        let validate = |path: &Path, _: &str| ReservedCapture::open_active(path).map(|_| ());
        let exclusive = wait_exclusive(&temp.0, &reserved.id, validate);
        drop(exclusive);
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "managed_lease_recovery_child",
                "--ignored",
                "--test-threads=1",
            ])
            .env("PA_LEASE_RECOVERY_RECORD", &reserved.directory)
            .env("PA_LEASE_RECOVERY_SIGNAL", &temp.0)
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !temp.0.join("ready").exists() {
            assert!(
                std::time::Instant::now() < deadline,
                "child failed to acquire reader"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(crate::source::managed_lease::ManagedRecordLease::exclusive(
            &temp.0,
            &reserved.id,
            validate,
        )
        .is_err());
        fs::write(temp.0.join("stop"), b"stop").unwrap();
        assert!(child.wait().unwrap().success());
        let exclusive = wait_exclusive(&temp.0, &reserved.id, validate);
        drop(exclusive);
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn managed_lease_sealed_archive_holds_shared_until_dropped() {
        let temp = Temp::new();
        let reserved = temp.config().reserve(ManagedCaptureKind::Bpf).unwrap();
        let mut session = Session::new_live_managed(source(), &reserved).unwrap();
        session.append_live(vec![frame()]).unwrap();
        stop(&mut session);
        session
            .prepare_indexed_snapshot_save()
            .unwrap()
            .publish_managed(reserved.clone(), 100)
            .unwrap();
        drop(session);
        let recording = IndexedRecording::open(&reserved.directory).unwrap();
        let validate = |path: &Path, _: &str| ReservedCapture::validate_sealed_directory(path);
        assert!(crate::source::managed_lease::ManagedRecordLease::exclusive(
            &temp.0,
            &reserved.id,
            validate,
        )
        .is_err());
        drop(recording);
        let exclusive = wait_exclusive(&temp.0, &reserved.id, validate);
        IndexedRecording::validate_sealed_with_lease(&exclusive).unwrap();
        assert!(IndexedRecording::open(&reserved.directory).is_err());
        assert!(source::open(&reserved.capture_pcapng).is_err());
        drop(exclusive);
        let imported = source::open(&reserved.capture_pcapng).unwrap();
        assert!(!imported.raw(0).unwrap().is_empty());
    }

    #[test]
    fn interrupted_library_initialization_never_claims_final_name_and_retries() {
        for interrupted in 0..=2 {
            let temp = Temp::new();
            let result = initialize_library(&temp.0, |step| {
                if step == interrupted {
                    Err(io::Error::other("injected interruption"))
                } else {
                    Ok(())
                }
            });
            assert!(result.is_err());
            assert!(!temp.0.join(LIBRARY_DIR).exists());
            let reserved = temp.config().reserve(ManagedCaptureKind::Bpf).unwrap();
            assert!(reserved.directory.join(ACTIVE).exists());
            assert_eq!(
                fs::read(temp.0.join(LIBRARY_DIR).join(LIBRARY_MARKER)).unwrap(),
                LIBRARY_MAGIC
            );
        }
    }
    #[test]
    fn bpf_managed_spool_is_in_selected_directory_and_real_index_seals() {
        let temp = Temp::new();
        let reserved = temp.config().reserve(ManagedCaptureKind::Bpf).unwrap();
        let directory = reserved.directory.clone();
        let mut session = Session::new_live_managed(source(), &reserved).unwrap();
        assert!(reserved.frames.exists() && reserved.frame_index.exists());
        assert!(!reserved.capture_pcapng.exists());
        let original = frame();
        session
            .append_live(vec![original.clone(), original.clone()])
            .unwrap();
        assert_eq!(
            fs::metadata(&reserved.frames).unwrap().len(),
            (original.data.len() * 2) as u64
        );
        stop(&mut session);
        let receipt = session
            .prepare_indexed_snapshot_save()
            .unwrap()
            .publish_managed(reserved, 100)
            .unwrap();
        assert!(!receipt.authoritative_capture);
        assert_eq!(
            receipt.reconstructed_input_bytes,
            (original.data.len() * 2) as u64
        );
        assert!(receipt.capture_bytes > receipt.reconstructed_input_bytes);
        let index = IndexedRecording::open(&directory).unwrap();
        assert_eq!(index.len(), 2);
        assert_eq!(index.saved_capture(), Some(SavedCapture::DeliveredSession));
        assert_eq!(index.read_frame(0).unwrap().bytes, original.data);
        drop(session);
        drop(index);
        assert!(directory.join("frames").exists());
        let inventory = crate::recording_library::inventory(&temp.0).unwrap();
        assert_eq!(inventory.records.len(), 1);
        assert_eq!(inventory.records[0].frames, 2);
    }
    #[test]
    fn managed_fresh_open_recovers_only_verified_unsealed_prefix() {
        for pending in [true, false] {
            let temp = Temp::new();
            let reserved = temp.config().reserve(ManagedCaptureKind::Bpf).unwrap();
            let mut session = Session::new_live_managed(source(), &reserved).unwrap();
            let original = frame();
            session.append_live(vec![original.clone()]).unwrap();
            stop(&mut session);
            let directory = reserved.directory.clone();
            session
                .prepare_indexed_snapshot_save()
                .unwrap()
                .publish_managed(reserved.clone(), 100)
                .unwrap();
            let saved = IndexedRecording::open(&directory).unwrap();
            assert_eq!(saved.saved_capture(), Some(SavedCapture::DeliveredSession));
            assert_eq!(saved.read_frame(0).unwrap().bytes, original.data);
            drop(saved);
            let marker_path = directory.join(recording_library::RECORD_MARKER);
            let valid_marker = fs::read(&marker_path).unwrap();
            fs::write(&marker_path, b"invalid marker\n").unwrap();
            assert!(
                IndexedRecording::open(&directory).is_err(),
                "corrupt sealed marker must not classify record as published"
            );
            fs::write(&marker_path, valid_marker).unwrap();
            fs::remove_file(marker_path).unwrap();
            new_private_file(
                &directory.join(ACTIVE),
                format!("protocol-analyzer-active-v1\n{}\nbpf\n", reserved.id).as_bytes(),
            )
            .unwrap();
            if pending {
                fs::rename(
                    directory.join("snapshot"),
                    directory.join("snapshot.pending"),
                )
                .unwrap();
            }
            drop(session);
            drop(reserved);
            let before: Vec<_> = [
                "frames",
                "frame-index",
                "capture.pcapng",
                "capture-metadata.json",
                ".active-v1",
                if pending {
                    "snapshot.pending"
                } else {
                    "snapshot"
                },
            ]
            .into_iter()
            .map(|name| (name, fs::read(directory.join(name)).unwrap()))
            .collect();
            let error = match IndexedRecording::open(&directory) {
                Ok(_) => panic!("unsealed snapshot opened as published"),
                Err(error) => error,
            };
            assert!(error.contains("尚未封存"));
            let recovered = IndexedRecording::open_recovered(&directory).unwrap();
            assert_eq!(recovered.len(), 1);
            assert!(recovered.saved_capture().is_none());
            assert!(recovered.capture_path().is_none());
            assert_eq!(recovered.read_frame(0).unwrap().bytes, original.data);
            drop(recovered);
            for (name, bytes) in before {
                assert_eq!(fs::read(directory.join(name)).unwrap(), bytes);
            }
            assert!(!directory.join(recording_library::RECORD_MARKER).exists());
        }
    }
    #[test]
    #[ignore]
    fn managed_recovery_child_reader() {
        let directory = PathBuf::from(
            std::env::var_os("PA_MANAGED_RECOVERY_CHILD").expect("fixture directory"),
        );
        let recovered = IndexedRecording::open_recovered(&directory).unwrap();
        assert_eq!(recovered.len(), 1);
        assert!(recovered.saved_capture().is_none());
        assert!(recovered.capture_path().is_none());
        assert!(!recovered.read_frame(0).unwrap().bytes.is_empty());
        assert!(IndexedRecording::open(&directory).is_err());
    }
    #[test]
    fn managed_pending_fresh_process_preserves_pktap_original() {
        use std::process::{Command, Stdio};
        let temp = Temp::new();
        let reserved = temp.config().reserve(ManagedCaptureKind::Pktap).unwrap();
        let directory = reserved.directory.clone();
        let input = include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fixtures/coursework_attribution.pcapng"
        ));
        new_private_file(&reserved.capture_pcapng, input).unwrap();
        let mut stream = protocol_analyzer_core::PktapStream::new(&input[..]);
        let original = stream.next_frame().unwrap().unwrap();
        let mut session = Session::new_live_managed(source(), &reserved).unwrap();
        session.append_live_evidenced(vec![original]).unwrap();
        stop(&mut session);
        session
            .set_original_recording(File::open(&reserved.capture_pcapng).unwrap())
            .unwrap();
        session
            .prepare_indexed_snapshot_save()
            .unwrap()
            .publish_managed(reserved.clone(), 100)
            .unwrap();
        fs::remove_file(directory.join(recording_library::RECORD_MARKER)).unwrap();
        fs::rename(
            directory.join("snapshot"),
            directory.join("snapshot.pending"),
        )
        .unwrap();
        new_private_file(
            &directory.join(ACTIVE),
            format!("protocol-analyzer-active-v1\n{}\npktap\n", reserved.id).as_bytes(),
        )
        .unwrap();
        drop(session);
        drop(reserved);
        let names = [
            "frames",
            "frame-index",
            "capture.pcapng",
            "capture-metadata.json",
            "snapshot.pending",
            ACTIVE,
        ];
        let before: Vec<_> = names
            .iter()
            .map(|name| fs::read(directory.join(name)).unwrap())
            .collect();
        let status = Command::new(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "recording_staging::managed_tests::managed_recovery_child_reader",
            ])
            .env("PA_MANAGED_RECOVERY_CHILD", &directory)
            .stdout(Stdio::null())
            .status()
            .unwrap();
        assert!(status.success());
        for (name, bytes) in names.iter().zip(before) {
            assert_eq!(fs::read(directory.join(name)).unwrap(), bytes);
        }
        assert_eq!(fs::read(directory.join("capture.pcapng")).unwrap(), input);
        assert!(!directory.join(recording_library::RECORD_MARKER).exists());
    }
    #[test]
    fn managed_recovery_rejects_absent_boundary_corruption_and_foreign_marker() {
        let temp = Temp::new();
        let reserved = temp.config().reserve(ManagedCaptureKind::Bpf).unwrap();
        let mut session = Session::new_live_managed(source(), &reserved).unwrap();
        session.append_live(vec![frame()]).unwrap();
        new_private_file(
            &reserved.directory.join("snapshot.pending"),
            b"incomplete manifest",
        )
        .unwrap();
        assert!(
            IndexedRecording::open_recovered(&reserved.directory).is_err(),
            "uncheckpointed data cannot be recovered"
        );
        stop(&mut session);
        assert_eq!(
            IndexedRecording::open_recovered(&reserved.directory)
                .unwrap()
                .len(),
            1
        );
        drop(session);
        let original_index = fs::read(&reserved.frame_index).unwrap();
        let mut corrupt = original_index.clone();
        corrupt[0] ^= 0xff;
        fs::write(&reserved.frame_index, &corrupt).unwrap();
        assert!(
            IndexedRecording::open_recovered(&reserved.directory).is_err(),
            "corrupt index header cannot be recovered"
        );
        assert_eq!(fs::read(&reserved.frame_index).unwrap(), corrupt);
        fs::write(&reserved.frame_index, &original_index).unwrap();
        fs::write(reserved.directory.join(ACTIVE), b"foreign marker\n").unwrap();
        assert!(
            IndexedRecording::open_recovered(&reserved.directory).is_err(),
            "foreign marker cannot authorize pending cache"
        );
        assert_eq!(
            fs::read(reserved.directory.join("snapshot.pending")).unwrap(),
            b"incomplete manifest"
        );
    }
    #[test]
    fn interrupted_seal_marker_and_snapshot_publication_retry_in_place() {
        let temp = Temp::new();
        let reserved = temp.config().reserve(ManagedCaptureKind::Bpf).unwrap();
        let mut session = Session::new_live_managed(source(), &reserved).unwrap();
        session.append_live(vec![frame()]).unwrap();
        stop(&mut session);
        let directory = reserved.directory.clone();
        session
            .prepare_indexed_snapshot_save()
            .unwrap()
            .publish_managed(reserved.clone(), 100)
            .unwrap();
        let capture = fs::read(&reserved.capture_pcapng).unwrap();
        let frames = fs::read(&reserved.frames).unwrap();
        let metadata = fs::read(directory.join("capture-metadata.json")).unwrap();
        let marker = fs::read(directory.join(recording_library::RECORD_MARKER)).unwrap();
        fs::remove_file(directory.join(recording_library::RECORD_MARKER)).unwrap();
        fs::rename(
            directory.join("snapshot"),
            directory.join("snapshot.pending"),
        )
        .unwrap();
        new_private_file(
            &directory.join(ACTIVE),
            format!("protocol-analyzer-active-v1\n{}\nbpf\n", reserved.id).as_bytes(),
        )
        .unwrap();
        new_private_file(&directory.join(SEAL_TEMP), &marker).unwrap();
        session
            .prepare_indexed_snapshot_save()
            .unwrap()
            .publish_managed(reserved.clone(), 200)
            .unwrap();
        assert_eq!(fs::read(&reserved.capture_pcapng).unwrap(), capture);
        assert_eq!(fs::read(&reserved.frames).unwrap(), frames);
        assert_eq!(
            fs::read(directory.join("capture-metadata.json")).unwrap(),
            metadata
        );
        assert_eq!(
            fs::read(directory.join(recording_library::RECORD_MARKER)).unwrap(),
            marker
        );
        // Crash after authoritative marker publication, before owned marker cleanup.
        new_private_file(
            &directory.join(ACTIVE),
            format!("protocol-analyzer-active-v1\n{}\nbpf\n", reserved.id).as_bytes(),
        )
        .unwrap();
        new_private_file(&directory.join(SEAL_TEMP), &marker).unwrap();
        assert_eq!(
            crate::recording_library::inventory(&temp.0)
                .unwrap()
                .records
                .len(),
            1
        );
        session
            .prepare_indexed_snapshot_save()
            .unwrap()
            .publish_managed(reserved, 300)
            .unwrap();
        assert!(!directory.join(ACTIVE).exists());
        assert!(!directory.join(SEAL_TEMP).exists());
        assert_eq!(
            fs::read(directory.join(recording_library::RECORD_MARKER)).unwrap(),
            marker
        );
        assert_eq!(fs::read(directory.join("capture.pcapng")).unwrap(), capture);
    }
    #[test]
    fn failed_final_index_validation_preserves_incomplete_stage_without_marker() {
        let temp = Temp::new();
        let reserved = temp.config().reserve(ManagedCaptureKind::Bpf).unwrap();
        let directory = reserved.directory.clone();
        let mut session = Session::new_live_managed(source(), &reserved).unwrap();
        session.append_live(vec![frame()]).unwrap();
        stop(&mut session);
        let job = session.prepare_indexed_snapshot_save().unwrap();
        let file = OpenOptions::new()
            .write(true)
            .open(&reserved.frame_index)
            .unwrap();
        file.set_len(file.metadata().unwrap().len() - 1).unwrap();
        assert!(job.publish_managed(reserved, 100).is_err());
        assert!(directory.join(".active-v1").exists());
        assert!(!directory.join(".sealed-v1").exists());
        assert!(directory.join("frames").exists());
        let inventory = crate::recording_library::inventory(&temp.0).unwrap();
        assert!(inventory.records.is_empty());
        assert_eq!(inventory.unrecognized_entries, 1);
    }
    #[test]
    fn cancelled_empty_reservation_remains_visible_and_cannot_be_sealed() {
        let temp = Temp::new();
        let reserved = temp.config().reserve(ManagedCaptureKind::Pktap).unwrap();
        let directory = reserved.directory.clone();
        drop(reserved);
        assert!(directory.join(".active-v1").exists());
        let inventory = crate::recording_library::inventory(&temp.0).unwrap();
        assert!(inventory.records.is_empty());
        assert_eq!(inventory.unrecognized_entries, 1);
    }
    #[test]
    fn pktap_reservation_never_silently_reconstructs_without_original() {
        let temp = Temp::new();
        let reserved = temp.config().reserve(ManagedCaptureKind::Pktap).unwrap();
        let directory = reserved.directory.clone();
        let mut session = Session::new_live_managed(source(), &reserved).unwrap();
        session.append_live(vec![frame()]).unwrap();
        stop(&mut session);
        let error = match session
            .prepare_indexed_snapshot_save()
            .unwrap()
            .publish_managed(reserved, 100)
        {
            Ok(_) => panic!("missing original accepted"),
            Err(error) => error,
        };
        assert!(error.contains("provenance"));
        assert!(directory.join(".active-v1").exists());
        assert!(!directory.join(".sealed-v1").exists());
    }
}
