//! Private, explicit preferences for local recording storage.
//! Missing means the existing temporary workflow; malformed or unsafe state
//! is surfaced to the user rather than replaced by defaults.
use super::recording_staging::{RecordingStorageConfig, RetentionPolicy};
use serde_json::{json, Value};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    num::{NonZeroU32, NonZeroU64},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

const SCHEMA_V1: &str = "protocol-analyzer-recording-storage-v1";
const SCHEMA_V2: &str = "protocol-analyzer-recording-storage-v2";
const MAX_BYTES: u64 = 16 * 1024;
static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
fn unsafe_target(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message)
}

/// The returned path is only read at startup. Its directory is created on an
/// explicit Apply action, never merely by opening Settings.
pub(super) fn application_path() -> io::Result<PathBuf> {
    let home = std::env::var_os("HOME")
        .filter(|value| !value.is_empty())
        .ok_or_else(|| invalid("HOME is unavailable"))?;
    Ok(PathBuf::from(home)
        .join("Library/Application Support/Protocol Analyzer/recording-storage.json"))
}

pub(super) fn load(path: &Path) -> io::Result<Option<RecordingStorageConfig>> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    if !metadata.file_type().is_file()
        || metadata.uid() != unsafe { geteuid() }
        || metadata.mode() & 0o077 != 0
    {
        return Err(unsafe_target(
            "preferences file must be an owner-private regular file",
        ));
    }
    if metadata.len() > MAX_BYTES {
        return Err(invalid("preferences file exceeds size limit"));
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    File::open(path)?
        .take(MAX_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 != metadata.len() || bytes.len() as u64 > MAX_BYTES {
        return Err(invalid("preferences changed while reading"));
    }
    decode(&bytes)
}

pub(super) fn store(path: &Path, config: Option<&RecordingStorageConfig>) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| invalid("preferences path needs a parent directory"))?;
    ensure_private_parent(parent)?;
    validate_target(path)?;
    let bytes = encode(config)?;
    let name = path
        .file_name()
        .ok_or_else(|| invalid("preferences path has no file name"))?
        .to_string_lossy();
    for _ in 0..32 {
        let sequence = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
        let temporary = parent.join(format!(".{name}.{}.{}.tmp", std::process::id(), sequence));
        let mut file = match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)
        {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        };
        let result = (|| {
            file.write_all(&bytes)?;
            file.sync_all()?;
            drop(file);
            validate_target(path)?;
            fs::rename(&temporary, path)?;
            File::open(parent)?.sync_all()
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        return result;
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "cannot allocate preferences temp file",
    ))
}

fn ensure_private_parent(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata)
            if metadata.file_type().is_dir()
                && metadata.uid() == unsafe { geteuid() }
                && metadata.mode() & 0o077 == 0 =>
        {
            Ok(())
        }
        Ok(_) => Err(unsafe_target("preferences directory must be owner-private")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            fs::create_dir_all(path)?;
            fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
            let metadata = fs::symlink_metadata(path)?;
            if !metadata.file_type().is_dir()
                || metadata.uid() != unsafe { geteuid() }
                || metadata.mode() & 0o077 != 0
            {
                return Err(unsafe_target(
                    "created preferences directory is not private",
                ));
            }
            Ok(())
        }
        Err(error) => Err(error),
    }
}
fn validate_target(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata)
            if !metadata.file_type().is_file()
                || metadata.uid() != unsafe { geteuid() }
                || metadata.mode() & 0o077 != 0 =>
        {
            Err(unsafe_target(
                "preferences target is not a private regular file",
            ))
        }
        Ok(_) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}
fn encode(config: Option<&RecordingStorageConfig>) -> io::Result<Vec<u8>> {
    let value = match config {
        None => Value::Null,
        Some(config) => {
            let path = config
                .selected_parent
                .to_str()
                .filter(|_| config.selected_parent.is_absolute())
                .ok_or_else(|| invalid("selected directory must be an absolute UTF-8 path"))?;
            json!({"selected_parent":path,
                "retain_days":config.retention.retain_days.map(NonZeroU32::get),
                "max_bytes":config.retention.max_bytes.map(NonZeroU64::get),
                "automatic_retention":config.automatic_retention})
        }
    };
    serde_json::to_vec(&json!({"schema":SCHEMA_V2,"config":value})).map_err(json_error)
}
fn decode(bytes: &[u8]) -> io::Result<Option<RecordingStorageConfig>> {
    let value: Value = serde_json::from_slice(bytes).map_err(json_error)?;
    let root = value
        .as_object()
        .ok_or_else(|| invalid("preferences root must be an object"))?;
    let schema = root.get("schema").and_then(Value::as_str);
    if root.len() != 2 || !matches!(schema, Some(SCHEMA_V1 | SCHEMA_V2)) {
        return Err(invalid("unsupported preferences schema"));
    }
    let value = root
        .get("config")
        .ok_or_else(|| invalid("missing preferences config"))?;
    if value.is_null() {
        return Ok(None);
    }
    let object = value
        .as_object()
        .ok_or_else(|| invalid("config must be an object or null"))?;
    let automatic_retention = match (schema, object.get("automatic_retention")) {
        (Some(SCHEMA_V1), None) => false,
        (Some(SCHEMA_V2), Some(Value::Bool(enabled))) => *enabled,
        _ => return Err(invalid("invalid automatic_retention preference")),
    };
    if object.len() != if schema == Some(SCHEMA_V1) { 3 } else { 4 } {
        return Err(invalid("config has unknown or missing fields"));
    }
    let path = object
        .get("selected_parent")
        .and_then(Value::as_str)
        .filter(|p| !p.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| invalid("invalid selected directory"))?;
    if !path.is_absolute() {
        return Err(invalid("selected directory must be absolute"));
    }
    let days = match object.get("retain_days") {
        Some(Value::Null) => None,
        Some(v) => Some(
            NonZeroU32::new(
                v.as_u64()
                    .filter(|n| *n <= u32::MAX as u64)
                    .ok_or_else(|| invalid("invalid retain_days"))? as u32,
            )
            .ok_or_else(|| invalid("retain_days must be positive"))?,
        ),
        None => return Err(invalid("missing retain_days")),
    };
    let bytes = match object.get("max_bytes") {
        Some(Value::Null) => None,
        Some(v) => Some(
            NonZeroU64::new(v.as_u64().ok_or_else(|| invalid("invalid max_bytes"))?)
                .ok_or_else(|| invalid("max_bytes must be positive"))?,
        ),
        None => return Err(invalid("missing max_bytes")),
    };
    if automatic_retention && days.is_none() && bytes.is_none() {
        return Err(invalid("automatic retention needs at least one limit"));
    }
    Ok(Some(RecordingStorageConfig {
        selected_parent: path,
        retention: RetentionPolicy {
            retain_days: days,
            max_bytes: bytes,
        },
        automatic_retention,
    }))
}
fn json_error(error: serde_json::Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}
unsafe extern "C" {
    fn geteuid() -> u32;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        num::{NonZeroU32, NonZeroU64},
        os::unix::fs::PermissionsExt,
        sync::atomic::{AtomicU64, Ordering},
    };
    static NEXT: AtomicU64 = AtomicU64::new(0);
    struct Temp(PathBuf);
    impl Temp {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "pa-storage-prefs-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
            Self(path)
        }
        fn prefs(&self) -> PathBuf {
            self.0.join("prefs/recording-storage.json")
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn config(temp: &Temp) -> RecordingStorageConfig {
        RecordingStorageConfig {
            selected_parent: temp.0.clone(),
            retention: RetentionPolicy {
                retain_days: Some(NonZeroU32::new(30).unwrap()),
                max_bytes: Some(NonZeroU64::new(50_000_000_000).unwrap()),
            },
            automatic_retention: false,
        }
    }
    #[test]
    fn explicit_apply_restart_and_backend_reservation_use_selected_directory() {
        let temp = Temp::new();
        let path = temp.prefs();
        let selected = config(&temp);
        store(&path, Some(&selected)).unwrap();
        let after_restart = load(&path).unwrap().unwrap();
        assert_eq!(after_restart.selected_parent, selected.selected_parent);
        assert_eq!(after_restart.retention, selected.retention);
        assert!(!after_restart.automatic_retention);
        let reserved = after_restart
            .reserve(super::super::recording_staging::ManagedCaptureKind::Pktap)
            .unwrap();
        assert!(reserved
            .directory
            .starts_with(&temp.0.canonicalize().unwrap()));
        assert!(reserved.directory.join(".active-v1").is_file());
    }
    #[test]
    fn missing_disabled_manual_and_invalid_preferences_are_distinct() {
        let temp = Temp::new();
        let path = temp.prefs();
        assert!(load(&path).unwrap().is_none());
        let mut manual = config(&temp);
        manual.retention = RetentionPolicy::default();
        store(&path, Some(&manual)).unwrap();
        assert!(load(&path)
            .unwrap()
            .unwrap()
            .retention
            .retain_days
            .is_none());
        store(&path, None).unwrap();
        assert!(load(&path).unwrap().is_none());
        fs::write(&path, br#"{"schema":"bad","config":null}"#).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(load(&path).is_err());
    }

    #[test]
    fn v1_limits_migrate_off_and_v2_requires_explicit_opt_in() {
        let temp = Temp::new();
        let path = temp.prefs();
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::set_permissions(path.parent().unwrap(), fs::Permissions::from_mode(0o700)).unwrap();
        let legacy = br#"{"schema":"protocol-analyzer-recording-storage-v1","config":{"selected_parent":"/tmp/recordings","retain_days":7,"max_bytes":5000000}}"#;
        fs::write(&path, legacy).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let migrated = load(&path).unwrap().unwrap();
        assert_eq!(migrated.retention.retain_days.unwrap().get(), 7);
        assert!(!migrated.automatic_retention);

        let mut enabled = config(&temp);
        enabled.automatic_retention = true;
        store(&path, Some(&enabled)).unwrap();
        let reloaded = load(&path).unwrap().unwrap();
        assert!(reloaded.automatic_retention);
        let reserved = reloaded
            .reserve(super::super::recording_staging::ManagedCaptureKind::Bpf)
            .unwrap();
        assert!(reserved
            .directory
            .starts_with(&temp.0.canonicalize().unwrap()));

        let invalid = br#"{"schema":"protocol-analyzer-recording-storage-v2","config":{"selected_parent":"/tmp/recordings","retain_days":null,"max_bytes":null,"automatic_retention":true}}"#;
        fs::write(&path, invalid).unwrap();
        assert!(load(&path).is_err());
    }
}
