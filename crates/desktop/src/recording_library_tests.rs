use super::*;
use std::sync::atomic::{AtomicU64, Ordering};

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "pa-library-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
    fn setup(&self) -> PathBuf {
        let library = self.0.join(LIBRARY_DIR);
        fs::create_dir(&library).unwrap();
        fs::write(library.join(LIBRARY_MARKER), LIBRARY_MAGIC).unwrap();
        fs::create_dir(library.join("captures")).unwrap();
        library
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn record(root: &Path, id: &str, closed: u64, raw_len: usize) -> PathBuf {
    let path = root.join("captures").join(id);
    fs::create_dir(&path).unwrap();
    let mut snapshot = Vec::from(SNAPSHOT_MAGIC.as_slice());
    for value in [0u64, 1, raw_len as u64, 4] {
        snapshot.extend_from_slice(&value.to_le_bytes());
    }
    let mut index = vec![0u8; 144];
    index[..8].copy_from_slice(b"PAIDX001");
    index[8..12].copy_from_slice(&1u32.to_le_bytes());
    index[12..16].copy_from_slice(&64u32.to_le_bytes());
    fs::write(path.join("snapshot"), snapshot).unwrap();
    fs::write(path.join("frame-index"), index).unwrap();
    fs::write(path.join("frames"), vec![0; raw_len]).unwrap();
    fs::write(path.join("capture.pcapng"), [0x0a, 0x0d, 0x0d, 0x0a]).unwrap();
    fs::write(path.join(RECORD_MARKER), sealed_marker(id, closed).unwrap()).unwrap();
    path
}

#[test]
fn only_marked_namespace_and_closed_structural_records_are_seen() {
    let f = Fixture::new();
    fs::create_dir(f.0.join("unmanaged")).unwrap();
    fs::write(f.0.join("unmanaged").join("data"), b"untouched").unwrap();
    assert!(inventory(&f.0, |_| Ok(())).is_err());
    let root = f.setup();
    let valid = record(&root, "capture-one", 100, 7);
    let incomplete = record(&root, "capture-incomplete", 99, 3);
    fs::remove_file(incomplete.join("snapshot")).unwrap();
    let mismatch = record(&root, "capture-mismatch", 98, 3);
    fs::write(
        mismatch.join(RECORD_MARKER),
        sealed_marker("capture-other", 98).unwrap(),
    )
    .unwrap();
    let extra = record(&root, "capture-extra", 97, 3);
    fs::write(extra.join("unknown-user-file"), b"do not touch").unwrap();
    fs::create_dir(root.join("captures").join("active-staging")).unwrap();
    let list = inventory(&f.0, |_| Ok(())).unwrap();
    assert_eq!(list.records.len(), 1);
    assert_eq!(list.records[0].id, "capture-one");
    assert_eq!(list.records[0].frames, 1);
    assert_eq!(list.records[0].directory, valid.canonicalize().unwrap());
    assert_eq!(list.unrecognized_entries, 4);
    assert_eq!(
        fs::read(f.0.join("unmanaged").join("data")).unwrap(),
        b"untouched"
    );
    assert!(
        !plan_reclaim(&list, RetentionPolicy::default(), 1_000, &BTreeSet::new())
            .total_library_usage_known
    );
}

#[test]
fn default_keep_and_age_size_plans_are_stable_and_protect_open_records() {
    let f = Fixture::new();
    let root = f.setup();
    record(&root, "capture-a", 100, 10);
    record(&root, "capture-b", 100, 20);
    record(&root, "capture-c", 200, 30);
    record(&root, "capture-future", 2_000, 40);
    let list = inventory(&f.0, |_| Ok(())).unwrap();
    assert_eq!(
        list.records
            .iter()
            .map(|r| r.id.as_str())
            .collect::<Vec<_>>(),
        ["capture-a", "capture-b", "capture-c", "capture-future"]
    );
    let none = plan_reclaim(&list, RetentionPolicy::default(), 1_000, &BTreeSet::new());
    assert!(none.candidates.is_empty());
    assert_eq!(none.recognized_bytes_after, list.recognized_bytes);
    assert!(none.total_library_usage_known);
    assert_eq!(list.oldest_age_seconds(1_000), Some(900));
    let protected = BTreeSet::from(["capture-a".to_owned()]);
    let age = plan_reclaim(
        &list,
        RetentionPolicy {
            retain_seconds: Some(850),
            max_recognized_bytes: None,
        },
        1_000,
        &protected,
    );
    assert_eq!(
        age.candidates
            .iter()
            .map(|x| x.id.as_str())
            .collect::<Vec<_>>(),
        ["capture-b"]
    );
    assert!(age.candidates[0].age_expired);
    let limit = list.recognized_bytes - list.records[1].bytes - list.records[2].bytes;
    let size = plan_reclaim(
        &list,
        RetentionPolicy {
            retain_seconds: None,
            max_recognized_bytes: Some(limit),
        },
        1_000,
        &protected,
    );
    assert_eq!(
        size.candidates
            .iter()
            .map(|x| x.id.as_str())
            .collect::<Vec<_>>(),
        ["capture-b", "capture-c"]
    );
    assert!(size.candidates.iter().all(|c| c.size_pressure));
    assert!(size.recognized_limit_met);
    let impossible = plan_reclaim(
        &list,
        RetentionPolicy {
            retain_seconds: None,
            max_recognized_bytes: Some(0),
        },
        1_000,
        &protected,
    );
    assert!(!impossible.recognized_limit_met);
    assert!(impossible
        .candidates
        .iter()
        .all(|c| c.id != "capture-future"));
}

#[test]
fn invalid_or_incomplete_snapshots_are_never_candidates() {
    let f = Fixture::new();
    let root = f.setup();
    let path = record(&root, "capture-bad", 1, 4);
    fs::write(path.join("capture.pcapng"), b"bad!").unwrap();
    let list = inventory(&f.0, |_| Ok(())).unwrap();
    assert_eq!(list.unrecognized_entries, 1);
    assert!(list.records.is_empty());
    assert!(plan_reclaim(
        &list,
        RetentionPolicy {
            retain_seconds: Some(0),
            max_recognized_bytes: Some(0)
        },
        100,
        &BTreeSet::new()
    )
    .candidates
    .is_empty());
    assert!(sealed_marker("../external", 0).is_err());
}

#[cfg(unix)]
#[test]
fn symlinks_are_not_traversed_or_recommended() {
    use std::os::unix::fs::symlink;
    let f = Fixture::new();
    let root = f.setup();
    let outside = f.0.join("outside");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("keep"), b"untouched").unwrap();
    symlink(&outside, root.join("captures").join("capture-link")).unwrap();
    let file_link = record(&root, "capture-file-link", 1, 4);
    fs::remove_file(file_link.join("frames")).unwrap();
    symlink(outside.join("keep"), file_link.join("frames")).unwrap();
    let list = inventory(&f.0, |_| Ok(())).unwrap();
    assert_eq!(list.unrecognized_entries, 2);
    assert!(list.records.is_empty());
    assert_eq!(fs::read(outside.join("keep")).unwrap(), b"untouched");
    fs::rename(root.join("captures"), root.join("old-captures")).unwrap();
    symlink(&outside, root.join("captures")).unwrap();
    assert!(inventory(&f.0, |_| Ok(())).is_err());
}

#[test]
fn required_verifier_can_reject_a_structurally_complete_record() {
    let f = Fixture::new();
    let root = f.setup();
    record(&root, "capture-a", 100, 10);
    record(&root, "capture-b", 200, 20);
    let mut checked = Vec::new();
    let list = inventory(&f.0, |path| {
        let id = path.file_name().unwrap().to_str().unwrap().to_owned();
        checked.push(id.clone());
        if id == "capture-a" {
            Err(invalid("unverified snapshot"))
        } else {
            Ok(())
        }
    })
    .unwrap();
    checked.sort();
    assert_eq!(checked, ["capture-a", "capture-b"]);
    assert_eq!(list.records.len(), 1);
    assert_eq!(list.records[0].id, "capture-b");
    assert_eq!(list.unrecognized_entries, 1);
    assert!(
        !plan_reclaim(&list, RetentionPolicy::default(), 500, &BTreeSet::new())
            .total_library_usage_known
    );
}
