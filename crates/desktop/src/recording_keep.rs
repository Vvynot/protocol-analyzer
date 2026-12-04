//! Persistent opt-in protection for one existing managed record. No cleanup.
use super::{keep_marker, read_record_with_lease, SealedRecord, KEEP_MARKER, KEEP_PENDING};
use crate::source::managed_lease::ManagedRecordLease;
use std::{
    ffi::CString,
    fs::File,
    io::{self, Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{ffi::OsStrExt, fs::MetadataExt},
    },
    path::Path,
};
fn invalid(s: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, s)
}
fn name(s: &str) -> CString {
    CString::new(s).expect("constant marker name")
}
fn open_dir(path: &Path) -> io::Result<File> {
    let p = CString::new(path.as_os_str().as_bytes()).map_err(|_| invalid("invalid path"))?;
    let fd = unsafe {
        libc::open(
            p.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}
fn marker(dir: &File, n: &str, expected: &[u8]) -> io::Result<bool> {
    let n = name(n);
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            n.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let e = io::Error::last_os_error();
        return if e.kind() == io::ErrorKind::NotFound {
            Ok(false)
        } else {
            Err(e)
        };
    }
    let mut file = unsafe { File::from_raw_fd(fd) };
    let m = file.metadata()?;
    if !m.is_file()
        || m.uid() != unsafe { libc::geteuid() }
        || m.mode() & 0o077 != 0
        || m.dev() != dir.metadata()?.dev()
        || m.len() != expected.len() as u64
        || m.nlink() > 2
    {
        return Err(invalid(
            "invalid protection marker; manual recovery required",
        ));
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    if bytes != expected {
        return Err(invalid(
            "invalid protection marker; manual recovery required",
        ));
    }
    Ok(true)
}
fn create_pending(dir: &File, data: &[u8]) -> io::Result<()> {
    let n = name(KEEP_PENDING);
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            n.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut file = unsafe { File::from_raw_fd(fd) };
    file.write_all(data)?;
    file.sync_all()?;
    dir.sync_all()
}
fn link_final(dir: &File) -> io::Result<()> {
    let (a, b) = (name(KEEP_PENDING), name(KEEP_MARKER));
    if unsafe { libc::linkat(dir.as_raw_fd(), a.as_ptr(), dir.as_raw_fd(), b.as_ptr(), 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    dir.sync_all()
}
fn remove(dir: &File, n: &str) -> io::Result<()> {
    let n = name(n);
    if unsafe { libc::unlinkat(dir.as_raw_fd(), n.as_ptr(), 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    dir.sync_all()
}
/// Explicit user intent. `selected` must be an up-to-date inventory row.
/// The exclusive lease serializes protection changes with release. An error
/// after I/O means outcome may have changed: always refresh inventory.
pub(crate) fn set_kept(parent: &Path, selected: &SealedRecord, desired: bool) -> io::Result<()> {
    set_kept_inner(parent, selected, desired, || {})
}

fn set_kept_inner(
    parent: &Path,
    selected: &SealedRecord,
    desired: bool,
    after_pending: impl FnOnce(),
) -> io::Result<()> {
    let lease = ManagedRecordLease::exclusive(parent, &selected.id, |path, _| {
        crate::recording_staging::ReservedCapture::validate_sealed_directory(path)
    })?;
    if &read_record_with_lease(&lease, &selected.id)? != selected {
        return Err(invalid("record changed since selection"));
    }
    let dir = open_dir(lease.directory())?;
    let a = dir.metadata()?;
    let b = std::fs::symlink_metadata(lease.directory())?;
    if !a.is_dir() || (a.dev(), a.ino()) != (b.dev(), b.ino()) {
        return Err(invalid("record identity changed"));
    }
    lease.verify_record_identity()?;
    let expected = keep_marker(&selected.id)?;
    let mut final_exists = marker(&dir, KEEP_MARKER, &expected)?;
    let mut pending_exists = marker(&dir, KEEP_PENDING, &expected)?;
    if desired {
        if !final_exists && !pending_exists {
            create_pending(&dir, &expected)?;
            after_pending();
            pending_exists = true;
        }
        if !final_exists {
            link_final(&dir)?;
            final_exists = true;
        }
        if pending_exists {
            remove(&dir, KEEP_PENDING)?;
        }
    } else {
        if pending_exists {
            remove(&dir, KEEP_PENDING)?;
        }
        if final_exists {
            remove(&dir, KEEP_MARKER)?;
        }
    }
    let _ = final_exists;
    lease.verify_record_identity()?;
    Ok(())
}

#[cfg(test)]
pub(super) fn set_kept_with_checkpoint(
    parent: &Path,
    selected: &SealedRecord,
    after_pending: impl FnOnce(),
) -> io::Result<()> {
    set_kept_inner(parent, selected, true, after_pending)
}
