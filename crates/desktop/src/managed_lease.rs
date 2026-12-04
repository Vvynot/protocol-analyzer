//! Cooperative macOS/Linux lease for an already managed record. No deletion policy.
//! Every in-app opener and reclaimer must use this same directory flock.
//! Call the production record validator inside `validate` while the lease is held.
#![cfg(any(target_os = "macos", target_os = "linux"))]
use std::{
    ffi::{c_char, CString},
    fs::File,
    io,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::MetadataExt,
    },
    path::{Path, PathBuf},
};

#[cfg(target_os = "macos")]
const O_NOFOLLOW: i32 = 0x100;
#[cfg(target_os = "macos")]
const O_DIRECTORY: i32 = 0x100000;
#[cfg(target_os = "macos")]
const O_CLOEXEC: i32 = 0x1000000;
#[cfg(target_os = "linux")]
const O_NOFOLLOW: i32 = 0x20000;
#[cfg(target_os = "linux")]
const O_DIRECTORY: i32 = 0x10000;
#[cfg(target_os = "linux")]
const O_CLOEXEC: i32 = 0x80000;
const LOCK_SH: i32 = 1;
const LOCK_EX: i32 = 2;
const LOCK_NB: i32 = 4;
use crate::recording_library::LIBRARY_DIR;

#[cfg(test)]
mod recording_library {
    pub(crate) const LIBRARY_DIR: &str = ".protocol-analyzer-library-v1";
}
unsafe extern "C" {
    fn openat(fd: i32, path: *const c_char, flags: i32, ...) -> i32;
    fn flock(fd: i32, op: i32) -> i32;
    fn geteuid() -> u32;
}
fn invalid(s: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, s)
}
fn child(parent: &File, name: &str) -> io::Result<File> {
    let name = CString::new(name).map_err(|_| invalid("invalid name"))?;
    let fd = unsafe {
        openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}
fn private_dir(file: &File, device: Option<u64>) -> io::Result<()> {
    let m = file.metadata()?;
    if !m.is_dir()
        || m.uid() != unsafe { geteuid() }
        || m.mode() & 0o077 != 0
        || device.is_some_and(|d| d != m.dev())
    {
        return Err(invalid(
            "managed directory is not private, owned, or same-volume",
        ));
    }
    Ok(())
}
fn same(a: &File, b: &File) -> io::Result<bool> {
    let a = a.metadata()?;
    let b = b.metadata()?;
    Ok((a.dev(), a.ino()) == (b.dev(), b.ino()))
}
fn valid_component(id: &str) -> bool {
    (9..=80).contains(&id.len())
        && id.starts_with("capture-")
        && id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
}

/// Acquire a managed record lease when `directory` belongs to the fixed library
/// namespace. Other existing directories return `None`; the validator must
/// verify the correct active or sealed state under the lease.
pub(crate) fn shared_managed_directory(
    directory: &Path,
    validate: impl FnOnce(&Path, &str) -> io::Result<()>,
) -> io::Result<Option<ManagedRecordLease>> {
    let dir = directory.canonicalize()?;
    let Some(captures) = dir.parent() else {
        return Ok(None);
    };
    let Some(root) = captures.parent() else {
        return Ok(None);
    };
    if captures.file_name().and_then(|s| s.to_str()) != Some("captures")
        || root.file_name().and_then(|s| s.to_str()) != Some(LIBRARY_DIR)
    {
        return Ok(None);
    }
    let parent = root
        .parent()
        .ok_or_else(|| invalid("managed library has no parent"))?;
    let id = dir
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| invalid("invalid managed recording id"))?;
    ManagedRecordLease::shared(parent, id, validate).map(Some)
}

/// Retain via `Arc` until all session, archive, and asynchronous jobs finish.
/// Holding this lease does not validate the archive or authorize deletion.
pub(crate) struct ManagedRecordLease {
    _root: File,
    _captures: File,
    record: File,
    path: PathBuf,
    exclusive: bool,
}
impl ManagedRecordLease {
    /// `validate` must call the existing production library validation and either
    /// active-reservation validation or sealed-record/index validation as appropriate,
    /// without recursively acquiring a lease.
    /// It runs after locking and before the opened record identity is rechecked.
    pub(crate) fn shared(
        parent: &Path,
        id: &str,
        validate: impl FnOnce(&Path, &str) -> io::Result<()>,
    ) -> io::Result<Self> {
        Self::acquire(parent, id, false, validate)
    }
    /// Nonblocking. Only a future explicit cleanup action may request this.
    pub(crate) fn exclusive(
        parent: &Path,
        id: &str,
        validate: impl FnOnce(&Path, &str) -> io::Result<()>,
    ) -> io::Result<Self> {
        Self::acquire(parent, id, true, validate)
    }
    fn acquire(
        parent: &Path,
        id: &str,
        exclusive: bool,
        validate: impl FnOnce(&Path, &str) -> io::Result<()>,
    ) -> io::Result<Self> {
        if !valid_component(id) {
            return Err(invalid("invalid managed recording id"));
        }
        let parent = parent.canonicalize()?;
        let parent_fd = File::open(&parent)?;
        let root = child(&parent_fd, LIBRARY_DIR)?;
        private_dir(&root, None)?;
        let device = root.metadata()?.dev();
        let captures = child(&root, "captures")?;
        private_dir(&captures, Some(device))?;
        let record = child(&captures, id)?;
        private_dir(&record, Some(device))?;
        if unsafe {
            flock(
                record.as_raw_fd(),
                (if exclusive { LOCK_EX } else { LOCK_SH }) | LOCK_NB,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        let path = parent.join(LIBRARY_DIR).join("captures").join(id);
        validate(&path, id)?;
        // Ensure validation saw the same path identities as the descriptors we hold.
        let root_now = child(&parent_fd, LIBRARY_DIR)?;
        let captures_now = child(&root_now, "captures")?;
        let record_now = child(&captures_now, id)?;
        if !same(&root, &root_now)?
            || !same(&captures, &captures_now)?
            || !same(&record, &record_now)?
        {
            return Err(invalid("managed path changed while acquiring lease"));
        }
        Ok(Self {
            _root: root,
            _captures: captures,
            record,
            path,
            exclusive,
        })
    }
    pub(crate) fn directory(&self) -> &Path {
        &self.path
    }
    pub(crate) fn is_exclusive(&self) -> bool {
        self.exclusive
    }
    /// Recheck named-directory identity after waiting or before further action.
    pub(crate) fn verify_record_identity(&self) -> io::Result<()> {
        let now = child(
            &self._captures,
            self.path
                .file_name()
                .and_then(|s| s.to_str())
                .ok_or_else(|| invalid("bad name"))?,
        )?;
        if !same(&self.record, &now)? {
            return Err(invalid("managed record replaced"));
        }
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        os::unix::fs::{symlink, DirBuilderExt},
        process::{Command, Stdio},
        time::{Duration, Instant},
    };
    fn dir(p: &Path) {
        let mut b = fs::DirBuilder::new();
        b.mode(0o700).create(p).unwrap()
    }
    fn fixture() -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "pa-managed-lease-leaf-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        dir(&p);
        dir(&p.join(LIBRARY_DIR));
        dir(&p.join(LIBRARY_DIR).join("captures"));
        dir(&p.join(LIBRARY_DIR).join("captures/capture-1"));
        p
    }
    fn validator(_: &Path, _: &str) -> io::Result<()> {
        Ok(())
    } // Validator behavior belongs to production tests, not this leaf.
    #[test]
    fn child_holds_reader() {
        let Ok(p) = std::env::var("PA_LEAF_CHILD") else {
            return;
        };
        let p = PathBuf::from(p);
        let _lease = ManagedRecordLease::shared(&p, "capture-1", validator).unwrap();
        fs::write(p.join("ready"), b"x").unwrap();
        let end = Instant::now() + Duration::from_secs(10);
        while !p.join("stop").exists() {
            assert!(Instant::now() < end);
            std::thread::sleep(Duration::from_millis(10))
        }
    }
    #[test]
    fn process_reader_blocks_writer() {
        let p = fixture();
        let mut c = Command::new(std::env::current_exe().unwrap())
            .args(["child_holds_reader"])
            .env("PA_LEAF_CHILD", &p)
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let end = Instant::now() + Duration::from_secs(5);
        while !p.join("ready").exists() {
            assert!(Instant::now() < end);
            std::thread::sleep(Duration::from_millis(10))
        }
        assert!(ManagedRecordLease::exclusive(&p, "capture-1", validator).is_err());
        fs::write(p.join("stop"), b"x").unwrap();
        assert!(c.wait().unwrap().success());
        let w = ManagedRecordLease::exclusive(&p, "capture-1", validator).unwrap();
        assert!(w.is_exclusive());
        w.verify_record_identity().unwrap();
        drop(w);
        fs::remove_dir_all(p).unwrap()
    }
    #[test]
    fn validate_and_identity_change_fail_closed() {
        let p = fixture();
        let err = ManagedRecordLease::shared(&p, "capture-1", |_, _| {
            Err(invalid("manifest not recognized"))
        });
        assert!(err.is_err());
        let r = ManagedRecordLease::shared(&p, "capture-1", |path, _| {
            let old = path.with_file_name("old");
            fs::rename(path, old)?;
            dir(path);
            Ok(())
        });
        assert!(r.is_err());
        fs::remove_dir_all(p).unwrap()
    }
    #[test]
    fn rejects_untrusted_component_and_symlink() {
        let p = fixture();
        assert!(ManagedRecordLease::shared(&p, "../capture-1", validator).is_err());
        let rec = p.join(LIBRARY_DIR).join("captures/capture-1");
        fs::rename(&rec, rec.with_file_name("old")).unwrap();
        symlink("old", &rec).unwrap();
        assert!(ManagedRecordLease::shared(&p, "capture-1", validator).is_err());
        fs::remove_dir_all(p).unwrap()
    }
}
