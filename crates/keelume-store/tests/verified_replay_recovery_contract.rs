mod common;

use std::{fs, io::Write, os::unix::fs::MetadataExt, path::Path};

use keelume_model::artifact::ArtifactRef;
use keelume_store::{Store, StoreErrorCode, StoreRoot, replay::RuntimeDiagnosticCategory};
use serde_json::{Value, json};

#[test]
fn verified_replay_recovery_contract() {
    assert_failure(Corruption::Partial, StoreErrorCode::RecoveryRequired, None);
    assert_failure(Corruption::Middle, StoreErrorCode::CorruptLedger, Some(0));
    assert_failure(Corruption::Root, StoreErrorCode::CorruptLedger, Some(0));
    assert_failure(
        Corruption::Artifact,
        StoreErrorCode::MissingOrCorruptArtifact,
        Some(0),
    );
    assert_failure(Corruption::Project, StoreErrorCode::ReadSourceChanged, None);
    assert_path_set_drift();

    let (temp, root, _) = current_project_store();
    let stale = Store::open(root.clone()).unwrap();
    let second = Store::open(root.clone()).unwrap();
    let mut lease = second.acquire_writer().unwrap();
    let survey = second
        .publish_and_append(
            &mut lease,
            common::survey_draft(1),
            common::event_number(2, "publish_survey"),
        )
        .unwrap()
        .0
        .artifact_ref()
        .clone();
    drop(lease);
    let cache = temp.path().join(".keelume/.runtime/index.json");
    let stale_cache = fs::read(&cache).unwrap();
    let observed = stale.verified_replay_view().unwrap();
    assert_eq!(
        observed.referenced_artifacts().get(&survey.path),
        Some(&survey)
    );
    assert_eq!(observed.referenced_artifacts().len(), 2);
    assert_eq!(fs::read(cache).unwrap(), stale_cache);
}

#[derive(Clone, Copy, Debug)]
enum Corruption {
    Partial,
    Middle,
    Root,
    Artifact,
    Project,
}

fn assert_failure(corruption: Corruption, code: StoreErrorCode, offset: Option<u64>) {
    let (temp, root, artifact) = if matches!(corruption, Corruption::Artifact) {
        current_artifact_store(common::survey_draft(1))
    } else {
        current_project_store()
    };
    let opened = Store::open(root).unwrap();
    let cache = temp.path().join(".keelume/.runtime/index.json");
    let cache_before = fs::read(&cache).unwrap();
    let ledger = temp.path().join(".keelume/events.jsonl");
    let changed_path = match corruption {
        Corruption::Artifact | Corruption::Project => temp.path().join(&artifact.path),
        Corruption::Partial | Corruption::Middle | Corruption::Root => ledger.clone(),
    };
    let before = file_stamp(&changed_path);
    match corruption {
        Corruption::Partial => {
            fs::OpenOptions::new()
                .append(true)
                .open(&ledger)
                .unwrap()
                .write_all(b"{")
                .unwrap();
        }
        Corruption::Middle => {
            let value = String::from_utf8(fs::read(&ledger).unwrap()).unwrap();
            let changed = value.replacen("publish_project", "xublish_project", 1);
            assert_ne!(changed, value);
            assert_eq!(changed.len(), value.len());
            fs::write(&ledger, changed).unwrap();
        }
        Corruption::Root => {
            let bytes = fs::read(&ledger).unwrap();
            let line = bytes.strip_suffix(b"\n").unwrap();
            let mut event: Value = serde_json::from_slice(line).unwrap();
            event["event_digest"] = json!(format!("sha256:{}", "0".repeat(64)));
            let mut changed = keelume_model::canonicalize_json_value_v1(&event).unwrap();
            changed.push(b'\n');
            assert_eq!(changed.len(), bytes.len());
            fs::write(&ledger, changed).unwrap();
        }
        Corruption::Artifact | Corruption::Project => {
            let path = temp.path().join(&artifact.path);
            let mut bytes = fs::read(&path).unwrap();
            let index = bytes.iter().rposition(|byte| *byte != b'\n').unwrap();
            bytes[index] = b'\0';
            fs::write(path, bytes).unwrap();
        }
    }
    let after = file_stamp(&changed_path);
    assert_ne!(before, after, "{corruption:?} must change the V3 stamp");
    if !matches!(corruption, Corruption::Partial) {
        assert_eq!(before.length, after.length, "{corruption:?} is same-length");
        assert!(
            before.modified_ns != after.modified_ns
                || before.changed_ns != after.changed_ns
                || before.device_id != after.device_id
                || before.inode != after.inode,
            "{corruption:?} must change high-resolution metadata or identity"
        );
    }
    let before_refusal = common::tree_manifest(temp.path());
    let error = opened.verified_replay_view().unwrap_err();
    assert_eq!(error.code, code, "{corruption:?}: {error}");
    assert_eq!(error.offset, offset, "{corruption:?}: {error}");
    match corruption {
        Corruption::Partial => assert_eq!(
            error.detail,
            "ledger ends with a non-newline partial suffix"
        ),
        Corruption::Middle => assert_eq!(
            error.detail,
            "stored draft digest does not match event fields"
        ),
        Corruption::Root => assert_eq!(
            error.detail,
            "event digest does not match its canonical preimage"
        ),
        Corruption::Artifact => assert!(!error.detail.is_empty()),
        Corruption::Project => assert_eq!(
            error.detail,
            "complete Project binding changed after Store acquisition"
        ),
    }
    assert_eq!(fs::read(cache).unwrap(), cache_before);
    assert_eq!(common::tree_manifest(temp.path()), before_refusal);
}

fn assert_path_set_drift() {
    let (temp, root, _) = current_project_store();
    let artifacts = temp.path().join(".keelume/artifacts");
    let added = artifacts.join("path-a");
    let renamed = artifacts.join("path-b");
    let stale = Store::open(root.clone()).unwrap();
    let cache = temp.path().join(".keelume/.runtime/index.json");
    let cache_before = fs::read(&cache).unwrap();
    fs::create_dir(&added).unwrap();
    assert_cache_stale(&stale);
    assert_eq!(
        stale
            .verified_replay_view()
            .unwrap()
            .referenced_artifacts()
            .len(),
        1
    );
    assert_eq!(fs::read(&cache).unwrap(), cache_before);

    let current = Store::open(root.clone()).unwrap();
    let snapshot = current.replay_authority().unwrap();
    let mut lease = current.acquire_writer().unwrap();
    current.rebuild_cache(&mut lease, &snapshot).unwrap();
    drop(lease);
    let stale = Store::open(root).unwrap();
    let cache_before = fs::read(&cache).unwrap();
    fs::rename(&added, &renamed).unwrap();
    assert_cache_stale(&stale);
    assert_eq!(
        stale
            .verified_replay_view()
            .unwrap()
            .referenced_artifacts()
            .len(),
        1
    );
    fs::remove_dir(&renamed).unwrap();
    assert_cache_stale(&stale);
    assert_eq!(
        stale
            .verified_replay_view()
            .unwrap()
            .referenced_artifacts()
            .len(),
        1
    );
    assert_eq!(fs::read(cache).unwrap(), cache_before);
}

fn assert_cache_stale(store: &Store) {
    assert!(
        store
            .inspect()
            .unwrap()
            .runtime_diagnostics
            .iter()
            .any(|diagnostic| {
                diagnostic.category == RuntimeDiagnosticCategory::CacheStale
                    && diagnostic.stable_detail_key == "authority_mismatch"
            })
    );
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct FileStamp {
    device_id: u64,
    inode: u64,
    length: u64,
    modified_ns: u64,
    changed_ns: u64,
}

fn file_stamp(path: &Path) -> FileStamp {
    let metadata = path.symlink_metadata().unwrap();
    FileStamp {
        device_id: metadata.dev(),
        inode: metadata.ino(),
        length: metadata.size(),
        modified_ns: timestamp(metadata.mtime(), metadata.mtime_nsec()),
        changed_ns: timestamp(metadata.ctime(), metadata.ctime_nsec()),
    }
}

fn timestamp(seconds: i64, nanoseconds: i64) -> u64 {
    assert!(seconds >= 0);
    assert!((0..1_000_000_000).contains(&nanoseconds));
    (seconds as u64) * 1_000_000_000 + nanoseconds as u64
}

fn current_project_store() -> (tempfile::TempDir, StoreRoot, ArtifactRef) {
    current_artifact_store(common::initial_project())
}

fn current_artifact_store(
    draft: keelume_store::artifact::ArtifactDraft,
) -> (tempfile::TempDir, StoreRoot, ArtifactRef) {
    let temp = tempfile::tempdir().unwrap();
    let root = StoreRoot::new(temp.path().to_owned());
    let (store, mut lease) = Store::initialize(root.clone(), common::initial_project()).unwrap();
    let artifact = store
        .publish_and_append(
            &mut lease,
            draft,
            common::event_number(1, "publish_project"),
        )
        .unwrap()
        .0
        .artifact_ref()
        .clone();
    let snapshot = store.replay_authority().unwrap();
    store.rebuild_cache(&mut lease, &snapshot).unwrap();
    drop(lease);
    (temp, root, artifact)
}
