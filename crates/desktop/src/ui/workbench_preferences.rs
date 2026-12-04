//! Private workbench preferences. Session-bound rules require an explicit,
//! stable recording identity supplied and checked by the caller.
use crate::source::packet_filter::{codec, FilterPredicate, PacketFilterSet};
use serde_json::{json, Value};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};
const SCHEMA_V1: &str = "protocol-analyzer-workbench-v1";
const SCHEMA: &str = "protocol-analyzer-workbench-v2";
pub const DEFAULT_INTERFACE_SCALE: u16 = 110;
const MAX_BYTES: usize = 1024 * 1024;
const MAX_RULES: usize = 256;
static NEXT: AtomicU64 = AtomicU64::new(0);
fn invalid(s: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, s)
}
fn unsafe_file(s: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, s)
}
unsafe extern "C" {
    fn geteuid() -> u32;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RuleScope {
    Portable,
    Recording(String),
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SavedRule {
    pub name: String,
    pub filter: PacketFilterSet,
    pub visible: bool,
    pub scope: RuleScope,
}
impl SavedRule {
    /// Only use a recording-scoped rule when the same verified identity is open.
    pub fn applies_to(&self, recording_identity: Option<&str>) -> bool {
        match &self.scope {
            RuleScope::Portable => true,
            RuleScope::Recording(id) => recording_identity == Some(id.as_str()),
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkbenchPreferences {
    pub interface_scale: u16,
    pub auto_apps: bool,
    pub auto_processes: bool,
    pub right_page: String,
    pub rules: Vec<SavedRule>,
}
impl Default for WorkbenchPreferences {
    fn default() -> Self {
        Self {
            interface_scale: DEFAULT_INTERFACE_SCALE,
            auto_apps: true,
            auto_processes: true,
            right_page: "filter".into(),
            rules: Vec::new(),
        }
    }
}
fn session_bound(set: &PacketFilterSet) -> bool {
    set.groups().flatten().flatten().any(|c| {
        matches!(
            c.predicate,
            FilterPredicate::TransportFlow(_)
                | FilterPredicate::Application(_)
                | FilterPredicate::ProcessId(_)
                | FilterPredicate::Interface { .. }
        )
    })
}
fn validate(p: &WorkbenchPreferences) -> io::Result<()> {
    if !(90..=130).contains(&p.interface_scale)
        || p.interface_scale % 10 != 0
        || p.rules.len() > MAX_RULES
        || !matches!(
            p.right_page.as_str(),
            "filter" | "packets" | "details" | "analysis"
        )
    {
        return Err(invalid("invalid workbench preferences"));
    }
    for r in &p.rules {
        if r.name.trim().is_empty() || r.name.len() > 512 || r.filter.is_empty() {
            return Err(invalid("invalid saved rule"));
        }
        match &r.scope {
            RuleScope::Portable if session_bound(&r.filter) => {
                return Err(invalid(
                    "recording-bound rule requires a recording identity",
                ))
            }
            RuleScope::Recording(id) if id.is_empty() || id.len() > 512 => {
                return Err(invalid("invalid recording identity"))
            }
            _ => {}
        }
        // Also enforce codec complexity limits on writes.
        codec::decode(&codec::encode(&r.filter)).map_err(|_| invalid("invalid saved filter"))?;
    }
    Ok(())
}
pub fn application_path() -> io::Result<PathBuf> {
    if let Some(path) = std::env::var_os("PROTOCOL_ANALYZER_WORKBENCH_PREFERENCES") {
        return override_path(path);
    }
    Ok(PathBuf::from(
        std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .ok_or_else(|| invalid("HOME unavailable"))?,
    )
    .join("Library/Application Support/Protocol Analyzer/workbench-v2.json"))
}

/// Remote rules live beside the local preferences, preserving the original
/// schema and file for older application versions and explicit overrides.
pub fn remote_application_path() -> io::Result<PathBuf> {
    let path = application_path()?;
    let mut name = path.as_os_str().to_os_string();
    name.push(".remote");
    Ok(PathBuf::from(name))
}

/// The override is a complete, isolated path; only the normal application
/// location may fall back to the older application's file.
pub fn load_application() -> io::Result<Option<WorkbenchPreferences>> {
    let path = application_path()?;
    let legacy = std::env::var_os("PROTOCOL_ANALYZER_WORKBENCH_PREFERENCES")
        .is_none()
        .then(|| path.with_file_name("workbench.json"));
    load_with_legacy(&path, legacy.as_deref())
}

fn load_with_legacy(
    path: &Path,
    legacy: Option<&Path>,
) -> io::Result<Option<WorkbenchPreferences>> {
    match load(path)? {
        Some(preferences) => Ok(Some(preferences)),
        None => match legacy {
            Some(path) => load(path),
            None => Ok(None),
        },
    }
}
fn override_path(path: std::ffi::OsString) -> io::Result<PathBuf> {
    let path = PathBuf::from(path);
    if !path.is_absolute() || path.file_name().is_none() {
        return Err(invalid(
            "workbench preferences override must be an absolute file path",
        ));
    }
    Ok(path)
}
pub fn encode(p: &WorkbenchPreferences) -> io::Result<Vec<u8>> {
    validate(p)?;
    let rules: Vec<Value> = p.rules.iter().map(|r| json!({"name":r.name,"filter":codec::encode(&r.filter),"visible":r.visible,"recording":match &r.scope { RuleScope::Portable => None, RuleScope::Recording(id) => Some(id) }})).collect();
    let bytes=serde_json::to_vec(&json!({"schema":SCHEMA,"interface_scale":p.interface_scale,"auto_apps":p.auto_apps,"auto_processes":p.auto_processes,"right_page":p.right_page,"rules":rules})).map_err(|_| invalid("cannot encode preferences"))?;
    if bytes.len() > MAX_BYTES {
        return Err(invalid("preferences too large"));
    }
    Ok(bytes)
}
pub fn decode(bytes: &[u8]) -> io::Result<WorkbenchPreferences> {
    if bytes.len() > MAX_BYTES {
        return Err(invalid("preferences too large"));
    }
    let root: Value =
        serde_json::from_slice(bytes).map_err(|_| invalid("invalid preferences JSON"))?;
    let o = root
        .as_object()
        .filter(|o| {
            matches!(
                (o.get("schema").and_then(Value::as_str), o.len()),
                (Some(SCHEMA_V1), 5) | (Some(SCHEMA), 6)
            )
        })
        .ok_or_else(|| invalid("unsupported preferences schema"))?;
    let rules = o
        .get("rules")
        .and_then(Value::as_array)
        .filter(|a| a.len() <= MAX_RULES)
        .ok_or_else(|| invalid("invalid rules"))?;
    let mut out = Vec::with_capacity(rules.len());
    for r in rules {
        let r = r
            .as_object()
            .filter(|r| r.len() == 4)
            .ok_or_else(|| invalid("invalid rule"))?;
        let scope = match r.get("recording") {
            Some(Value::Null) => RuleScope::Portable,
            Some(Value::String(id)) => RuleScope::Recording(id.clone()),
            _ => return Err(invalid("invalid rule scope")),
        };
        out.push(SavedRule {
            name: r
                .get("name")
                .and_then(Value::as_str)
                .ok_or_else(|| invalid("invalid rule name"))?
                .into(),
            filter: codec::decode(r.get("filter").ok_or_else(|| invalid("missing filter"))?)
                .map_err(|_| invalid("invalid filter"))?,
            visible: r
                .get("visible")
                .and_then(Value::as_bool)
                .ok_or_else(|| invalid("invalid visibility"))?,
            scope,
        });
    }
    let p = WorkbenchPreferences {
        interface_scale: if o.get("schema").and_then(Value::as_str) == Some(SCHEMA_V1) {
            DEFAULT_INTERFACE_SCALE
        } else {
            o.get("interface_scale")
                .and_then(Value::as_u64)
                .and_then(|n| u16::try_from(n).ok())
                .ok_or_else(|| invalid("invalid interface scale"))?
        },
        auto_apps: o
            .get("auto_apps")
            .and_then(Value::as_bool)
            .ok_or_else(|| invalid("invalid auto apps"))?,
        auto_processes: o
            .get("auto_processes")
            .and_then(Value::as_bool)
            .ok_or_else(|| invalid("invalid auto processes"))?,
        right_page: o
            .get("right_page")
            .and_then(Value::as_str)
            .ok_or_else(|| invalid("invalid page"))?
            .into(),
        rules: out,
    };
    validate(&p)?;
    Ok(p)
}
fn target(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(m)
            if m.file_type().is_file()
                && m.uid() == unsafe { geteuid() }
                && m.mode() & 0o077 == 0 =>
        {
            Ok(())
        }
        Ok(_) => Err(unsafe_file("preferences target must be owner-private")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}
pub fn load(path: &Path) -> io::Result<Option<WorkbenchPreferences>> {
    target(path)?;
    let file = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let m = file.metadata()?;
    if !m.file_type().is_file() || m.uid() != unsafe { geteuid() } || m.mode() & 0o077 != 0 {
        return Err(unsafe_file("preferences file must be owner-private"));
    }
    if m.len() > MAX_BYTES as u64 {
        return Err(invalid("preferences too large"));
    }
    let mut bytes = Vec::new();
    file.take(MAX_BYTES as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 != m.len() {
        return Err(invalid("preferences changed while reading"));
    }
    decode(&bytes).map(Some)
}
/// Writes atomically only after validating any existing file; callers must not
/// call this after load failed, so corrupt input remains available for recovery.
pub fn store(path: &Path, p: &WorkbenchPreferences) -> io::Result<()> {
    let bytes = encode(p)?;
    let parent = path
        .parent()
        .ok_or_else(|| invalid("missing preferences directory"))?;
    match fs::symlink_metadata(parent) {
        Ok(m)
            if m.file_type().is_dir()
                && m.uid() == unsafe { geteuid() }
                && m.mode() & 0o077 == 0 =>
        {
            ()
        }
        Ok(_) => return Err(unsafe_file("preferences directory must be private")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            fs::create_dir_all(parent)?;
            fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
        }
        Err(e) => return Err(e),
    }
    target(path)?;
    if path.exists() {
        load(path)?;
    }
    let name = path
        .file_name()
        .ok_or_else(|| invalid("missing filename"))?
        .to_string_lossy();
    for _ in 0..32 {
        let tmp = parent.join(format!(
            ".{name}.{}.{}.tmp",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let mut f = match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
        {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        };
        let result = (|| {
            f.write_all(&bytes)?;
            f.sync_all()?;
            drop(f);
            target(path)?;
            fs::rename(&tmp, path)?;
            File::open(parent)?.sync_all()
        })();
        if result.is_err() {
            let _ = fs::remove_file(tmp);
        }
        return result;
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "cannot allocate temporary preferences",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn appearance_migrates_v1_and_rejects_invalid_values() {
        let old = br#"{"schema":"protocol-analyzer-workbench-v1","auto_apps":true,"auto_processes":false,"right_page":"packets","rules":[]}"#;
        let mut prefs = decode(old).unwrap();
        assert_eq!(prefs.interface_scale, 110);
        assert!(!prefs.auto_processes);
        prefs.interface_scale = 130;
        assert_eq!(decode(&encode(&prefs).unwrap()).unwrap(), prefs);
        prefs.interface_scale = 135;
        assert!(encode(&prefs).is_err());
        let invalid = br#"{"schema":"protocol-analyzer-workbench-v2","interface_scale":140,"auto_apps":true,"auto_processes":true,"right_page":"filter","rules":[]}"#;
        assert!(decode(invalid).is_err());
        let extra = br#"{"schema":"protocol-analyzer-workbench-v1","interface_scale":110,"auto_apps":true,"auto_processes":true,"right_page":"filter","rules":[]}"#;
        assert!(decode(extra).is_err());
    }

    #[test]
    fn appearance_scale_persists_to_private_scratch_file() {
        let parent = std::env::temp_dir().join(format!(
            "pa-appearance-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&parent).unwrap();
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).unwrap();
        let file = parent.join("settings.json");
        let prefs = WorkbenchPreferences {
            interface_scale: 130,
            ..Default::default()
        };
        store(&file, &prefs).unwrap();
        assert_eq!(load(&file).unwrap(), Some(prefs));
        fs::remove_dir_all(parent).unwrap();
    }

    #[test]
    fn legacy_is_read_only_and_new_file_takes_precedence() {
        let parent = std::env::temp_dir().join(format!(
            "pa-migration-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&parent).unwrap();
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).unwrap();
        let old = parent.join("workbench.json");
        let new = parent.join("workbench-v2.json");
        let old_bytes = br#"{"schema":"protocol-analyzer-workbench-v1","auto_apps":false,"auto_processes":true,"right_page":"packets","rules":[]}"#;
        fs::write(&old, old_bytes).unwrap();
        fs::set_permissions(&old, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(load_with_legacy(&new, None).unwrap().is_none());
        let mut prefs = load_with_legacy(&new, Some(&old)).unwrap().unwrap();
        assert!(!prefs.auto_apps);
        prefs.interface_scale = 130;
        store(&new, &prefs).unwrap();
        assert_eq!(load_with_legacy(&new, Some(&old)).unwrap(), Some(prefs));
        assert_eq!(fs::read(&old).unwrap(), old_bytes);
        fs::write(&new, b"corrupt").unwrap();
        assert!(load_with_legacy(&new, Some(&old)).is_err());
        fs::remove_dir_all(parent).unwrap();
    }
    use crate::source::packet_filter::{FilterCondition, FilterMode, FilterRelation};
    #[test]
    fn persisted_rules_preserve_scope_and_bad_files_are_not_overwritten() {
        let filter = PacketFilterSet::new(
            FilterMode::All,
            vec![FilterCondition {
                relation: FilterRelation::Is,
                predicate: FilterPredicate::ProcessId(17),
            }],
        )
        .unwrap();
        let mut p = WorkbenchPreferences::default();
        p.rules.push(SavedRule {
            name: "recorded process".into(),
            filter,
            visible: true,
            scope: RuleScope::Portable,
        });
        assert!(encode(&p).is_err());
        p.rules[0].scope = RuleScope::Recording("verified-recording".into());
        assert!(!p.rules[0].applies_to(Some("other")));
        assert!(p.rules[0].applies_to(Some("verified-recording")));
        assert_eq!(decode(&encode(&p).unwrap()).unwrap(), p);
        let flow = protocol_analyzer_core::TransportFlowKey {
            section: 0,
            interface: 2,
            protocol: protocol_analyzer_core::TransportProtocol::Tcp,
            a: "192.0.2.1:443".parse().unwrap(),
            b: "192.0.2.2:50000".parse().unwrap(),
        };
        let mut flow_rule = SavedRule {
            name: "flow".into(),
            filter: PacketFilterSet::for_transport_flow(flow),
            visible: true,
            scope: RuleScope::Portable,
        };
        p.rules.push(flow_rule.clone());
        assert!(encode(&p).is_err());
        flow_rule.scope = RuleScope::Recording("verified-recording".into());
        *p.rules.last_mut().unwrap() = flow_rule;
        assert_eq!(decode(&encode(&p).unwrap()).unwrap(), p);
        assert!(!p.rules.last().unwrap().applies_to(None));
        let parent = std::env::temp_dir().join(format!(
            "pa-workbench-prefs-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&parent).unwrap();
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).unwrap();
        let file = parent.join("settings.json");
        fs::write(&file, b"corrupt").unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(store(&file, &p).is_err());
        assert_eq!(fs::read(&file).unwrap(), b"corrupt");
        fs::remove_dir_all(parent).unwrap();
    }

    #[test]
    fn test_override_requires_an_absolute_file_path() {
        assert!(override_path("relative/file.json".into()).is_err());
        assert!(override_path("".into()).is_err());
        assert_eq!(
            override_path("/tmp/workbench.json".into()).unwrap(),
            PathBuf::from("/tmp/workbench.json")
        );
    }

    #[test]
    fn exact_process_name_rule_is_portable_but_app_key_is_not() {
        let rule = |predicate| {
            PacketFilterSet::new(
                FilterMode::All,
                vec![FilterCondition {
                    relation: FilterRelation::Is,
                    predicate,
                }],
            )
            .unwrap()
        };
        let mut prefs = WorkbenchPreferences::default();
        prefs.rules.push(SavedRule {
            name: "Recorded name".into(),
            filter: rule(FilterPredicate::ProcessName("example".into())),
            visible: true,
            scope: RuleScope::Portable,
        });
        assert_eq!(decode(&encode(&prefs).unwrap()).unwrap(), prefs);
        prefs.rules[0].filter = rule(FilterPredicate::Application(Some(crate::source::AppKey {
            effective: false,
            pid: Some(17),
            name: Some("example".into()),
        })));
        assert!(encode(&prefs).is_err());
    }
}
