//! Validate a private snapshot before publishing an exact, no-clobber copy.
use protocol_analyzer_core::{Capture, FileCaptureStream};
use std::{
    fs::{self, File, Metadata, OpenOptions},
    io::{self, BufReader, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

static NEXT: AtomicU64 = AtomicU64::new(0);

struct Snapshot {
    path: PathBuf,
    directory: PathBuf,
}
impl Drop for Snapshot {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
        let _ = fs::remove_dir(&self.directory);
    }
}

fn snapshot(destination: &Path) -> io::Result<(Snapshot, File)> {
    let parent = destination
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    for _ in 0..100 {
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let name = format!(
            ".pa-export-{}-{}-{}.tmp",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos(),
            n
        );
        let directory = parent.join(name);
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        match builder.create(&directory) {
            Ok(()) => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    if let Err(error) =
                        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))
                    {
                        let _ = fs::remove_dir(&directory);
                        return Err(error);
                    }
                }
                let path = directory.join("capture");
                // Keep in-progress packet bytes hidden by the 0700 directory.
                // The file mode itself remains umask-derived, as with the old
                // create_new export, so the published hard link keeps that mode.
                match OpenOptions::new()
                    .write(true)
                    .read(true)
                    .create_new(true)
                    .open(&path)
                {
                    Ok(file) => return Ok((Snapshot { path, directory }, file)),
                    Err(error) => {
                        let _ = fs::remove_dir(&directory);
                        return Err(error);
                    }
                }
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "cannot reserve export snapshot",
    ))
}

fn ensure_source_unchanged(source: &File, before: &Metadata, copied: u64) -> io::Result<()> {
    let after = source.metadata()?;
    let mut changed = copied != before.len()
        || after.len() != before.len()
        || before.modified()? != after.modified()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        changed |= (before.ctime(), before.ctime_nsec()) != (after.ctime(), after.ctime_nsec());
    }
    // Size detects append/truncate; mtime plus Unix ctime detects ordinary
    // in-place rewrites. Filesystems/platforms with coarse or unreliable time
    // metadata cannot prove that same-length bytes stayed unchanged.
    if changed {
        return Err(io::Error::other("source capture changed while copying"));
    }
    Ok(())
}

pub fn export(input: &str, output: &str) -> Result<(), Box<dyn std::error::Error>> {
    let mut input = File::open(input)?;
    let before = input.metadata()?;
    let output = Path::new(output);
    let (snapshot, mut file) = snapshot(output)?;
    let copied = io::copy(&mut input, &mut file)?;
    ensure_source_unchanged(&input, &before, copied)?;
    file.flush()?;
    file.seek(SeekFrom::Start(0))?;
    let mut magic = [0u8; 4];
    let classic = file.read_exact(&mut magic).is_ok()
        && matches!(
            magic,
            [0xd4, 0xc3, 0xb2, 0xa1]
                | [0xa1, 0xb2, 0xc3, 0xd4]
                | [0x4d, 0x3c, 0xb2, 0xa1]
                | [0xa1, 0xb2, 0x3c, 0x4d]
        );
    file.seek(SeekFrom::Start(0))?;
    if !classic {
        drop(file);
        // PCAPNG and unrecognized input retain the original decoder semantics.
        drop(Capture::open(&snapshot.path)?);
    } else {
        let mut reader = FileCaptureStream::new(BufReader::new(file))?;
        while let Some(frame) = reader.next_frame()? {
            if frame.observation.data.len() > frame.observation.original_len as usize {
                return Err("captured length exceeds original length".into());
            }
        }
        drop(reader);
    }
    // The snapshot and destination share a directory/filesystem. hard_link is
    // atomic and fails if the destination exists, including a dangling link.
    fs::hard_link(&snapshot.path, output)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_bytes_and_rejects_invalid_or_existing_destinations() {
        let root = std::env::temp_dir().join(format!("pa-cli-export-test-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let input = root.join("input");
        let output = root.join("output");
        let data = include_bytes!("../../../fixtures/demo_traffic.pcap");
        fs::write(&input, data).unwrap();
        let paths = || (input.to_str().unwrap(), output.to_str().unwrap());
        assert!(export(paths().0, paths().0).is_err());
        assert_eq!(fs::read(&input).unwrap(), data);
        export(paths().0, paths().1).unwrap();
        assert_eq!(fs::read(&output).unwrap(), data);
        assert!(export(paths().0, paths().1).is_err());
        assert_eq!(fs::read(&output).unwrap(), data);
        fs::remove_file(&output).unwrap();
        fs::write(&input, &data[..data.len() - 1]).unwrap();
        assert!(export(paths().0, paths().1).is_err());
        assert!(!output.exists());
        assert_eq!(fs::read_dir(&root).unwrap().count(), 1);
        fs::write(
            &input,
            include_bytes!("../../../fixtures/timeline_edge_cases.pcapng"),
        )
        .unwrap();
        export(paths().0, paths().1).unwrap();
        assert_eq!(fs::read(&input).unwrap(), fs::read(&output).unwrap());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn rejects_source_mutation_and_removes_private_snapshot() {
        let root =
            std::env::temp_dir().join(format!("pa-cli-export-mutation-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let input = root.join("input.pcap");
        let output = root.join("output.pcap");
        fs::write(
            &input,
            include_bytes!("../../../fixtures/demo_traffic.pcap"),
        )
        .unwrap();
        let source = File::open(&input).unwrap();
        let before = source.metadata().unwrap();
        let mut changed = OpenOptions::new().append(true).open(&input).unwrap();
        changed.write_all(b"changed").unwrap();
        drop(changed);
        assert!(ensure_source_unchanged(&source, &before, before.len()).is_err());

        assert!(export(input.to_str().unwrap(), output.to_str().unwrap()).is_err());
        assert!(!output.exists());
        assert_eq!(fs::read_dir(&root).unwrap().count(), 1);
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn snapshot_directory_is_private_and_cleanup_removes_it() {
        use std::os::unix::fs::PermissionsExt;
        let root =
            std::env::temp_dir().join(format!("pa-cli-export-private-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let destination = root.join("output.pcap");
        let (snapshot, _file) = super::snapshot(&destination).unwrap();
        assert_eq!(
            fs::metadata(&snapshot.directory)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        drop(snapshot);
        assert_eq!(fs::read_dir(&root).unwrap().count(), 0);
        fs::remove_dir(root).unwrap();
    }
}
