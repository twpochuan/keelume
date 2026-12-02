mod common;

use std::{
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt, symlink},
    path::{Path, PathBuf},
};

use keelume_store::{Store, StoreErrorCode, StoreRoot};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const EMPTY_V2: &str = "{\"artifact_digests\":{},\"authority_prefix_digest\":\"sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\",\"cache_version\":2,\"index_digest\":\"sha256:8c3377a07919ebc5c09aecfde2e2f397a5681a501d9f833b5c55995c7b8f0f1c\",\"last_digest\":null,\"last_sequence\":0,\"ledger_len\":0,\"referenced_artifacts\":{}}";
// Synthetic filesystem coordinates, but the complete new-format Project
// reference and bytes are included in the independently hashed preimage.
const SYNTHETIC_V3_PREIMAGE: &str = r#"{"artifact_digests":{".keelume/project.md":{"content_digest":"sha256:28cc3b4df06d6677e4f437344fd357270970dac1584455bddda97645221ccc63","generation_id":"sha256:0000000000000000000000000000000000000000000000000000000000000000","path":".keelume/project.md","protocol":"keelume/1","raw_digest":"sha256:a4d972c83075d54922832a5bf3f65182fc08c6b1847c16acf76009189486629a","semantic_digest":"sha256:a50596c869c707c1fc9f5396abdc349b69b9cd7bf810e2629f35a922c2875938"}},"authority_file_stamps":[{"changed_ns":5,"device_id":1,"file_kind":"directory","inode":2,"length":3,"modified_ns":4,"relative_path":".keelume/artifacts"},{"changed_ns":10,"device_id":6,"file_kind":"file","inode":7,"length":0,"modified_ns":9,"relative_path":".keelume/events.jsonl"},{"changed_ns":15,"device_id":11,"file_kind":"file","inode":12,"length":670,"modified_ns":14,"relative_path":".keelume/project.md"}],"authority_prefix_digest":"sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","cache_version":3,"digest_kind":"keelume_verified_replay_index_v3","generation_id":"sha256:0000000000000000000000000000000000000000000000000000000000000000","last_digest":null,"last_sequence":0,"ledger_len":0,"protocol":"keelume/1","referenced_artifacts":{}}"#;
const SYNTHETIC_V3_ROOT: &str =
    r#"sha256:6f8f3b1c51b4b5a7a6c10d4cb6b98025f2717709e4dfca3c57635a54bb27d126"#;
const SYNTHETIC_V3_FULL: &str = r#"{"artifact_digests":{".keelume/project.md":{"content_digest":"sha256:28cc3b4df06d6677e4f437344fd357270970dac1584455bddda97645221ccc63","generation_id":"sha256:0000000000000000000000000000000000000000000000000000000000000000","path":".keelume/project.md","protocol":"keelume/1","raw_digest":"sha256:a4d972c83075d54922832a5bf3f65182fc08c6b1847c16acf76009189486629a","semantic_digest":"sha256:a50596c869c707c1fc9f5396abdc349b69b9cd7bf810e2629f35a922c2875938"}},"authority_file_stamps":[{"changed_ns":5,"device_id":1,"file_kind":"directory","inode":2,"length":3,"modified_ns":4,"relative_path":".keelume/artifacts"},{"changed_ns":10,"device_id":6,"file_kind":"file","inode":7,"length":0,"modified_ns":9,"relative_path":".keelume/events.jsonl"},{"changed_ns":15,"device_id":11,"file_kind":"file","inode":12,"length":670,"modified_ns":14,"relative_path":".keelume/project.md"}],"authority_prefix_digest":"sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","cache_version":3,"generation_id":"sha256:0000000000000000000000000000000000000000000000000000000000000000","index_digest":"sha256:6f8f3b1c51b4b5a7a6c10d4cb6b98025f2717709e4dfca3c57635a54bb27d126","last_digest":null,"last_sequence":0,"ledger_len":0,"protocol":"keelume/1","referenced_artifacts":{}}"#;

#[test]
fn verified_replay_index_contract() {
    assert_eq!(sha256(SYNTHETIC_V3_PREIMAGE.as_bytes()), SYNTHETIC_V3_ROOT);
    let synthetic: Value = serde_json::from_str(SYNTHETIC_V3_FULL).unwrap();
    assert_eq!(
        keelume_model::canonicalize_json_value_v1(&synthetic).unwrap(),
        SYNTHETIC_V3_FULL.as_bytes()
    );

    let temp = tempfile::tempdir().unwrap();
    let root = StoreRoot::new(temp.path().to_owned());
    let (store, lease) = Store::initialize(root.clone(), common::initial_project()).unwrap();
    drop(lease);
    let index = temp.path().join(".keelume/.runtime/index.json");
    let initial = fs::read(&index).unwrap();
    assert_live_v3(temp.path(), &initial);

    let opened = Store::open(root.clone()).unwrap();
    assert!(
        opened
            .verified_replay_view()
            .unwrap()
            .referenced_artifacts()
            .is_empty()
    );
    assert_eq!(fs::read(&index).unwrap(), initial);

    for mutation in [
        CacheMutation::MissingNullable,
        CacheMutation::MissingStampField,
        CacheMutation::UnknownField,
        CacheMutation::UnknownVersion,
        CacheMutation::WrongRoot,
        CacheMutation::WrongKind,
        CacheMutation::Noncanonical,
        CacheMutation::V1,
        CacheMutation::V2,
    ] {
        fs::write(&index, mutation.bytes(&initial)).unwrap();
        let before = fs::read(&index).unwrap();
        let fallback = Store::open(root.clone()).unwrap();
        assert!(
            fallback
                .verified_replay_view()
                .unwrap()
                .referenced_artifacts()
                .is_empty()
        );
        assert_eq!(fs::read(&index).unwrap(), before, "{mutation:?}");
    }

    fs::remove_file(&index).unwrap();
    let missing = Store::open(root.clone()).unwrap();
    assert!(
        missing
            .verified_replay_view()
            .unwrap()
            .referenced_artifacts()
            .is_empty()
    );
    assert!(
        !index.exists(),
        "read path must not rebuild a missing cache"
    );

    let mut lease = store.acquire_writer().unwrap();
    let empty = store.replay_authority().unwrap();
    store.rebuild_cache(&mut lease, &empty).unwrap();
    drop(lease);
    let same_store = Store::open(root.clone()).unwrap();
    let mut lease = same_store.acquire_writer().unwrap();
    let project_outcome = same_store
        .publish_and_append(
            &mut lease,
            common::project_draft("CPB Next", "# Project\n"),
            common::event_number(1, "publish_project"),
        )
        .unwrap()
        .0;
    let project = project_outcome.artifact_ref().clone();
    drop(lease);
    let cache_before = fs::read(&index).unwrap();
    assert_eq!(
        same_store
            .verified_replay_view()
            .unwrap()
            .referenced_artifacts()
            .get(&project.path),
        Some(&project),
        "same-Store append must invalidate the candidate at consumption"
    );
    assert_eq!(fs::read(&index).unwrap(), cache_before);

    let stale_open = Store::open(root.clone()).unwrap();
    let second_writer = Store::open(root.clone()).unwrap();
    let mut lease = second_writer.acquire_writer().unwrap();
    let survey_outcome = second_writer
        .publish_and_append(
            &mut lease,
            common::survey_draft(1),
            common::event_number(2, "publish_survey"),
        )
        .unwrap()
        .0;
    let survey = survey_outcome.artifact_ref().clone();
    drop(lease);
    let observed = stale_open.verified_replay_view().unwrap();
    assert_eq!(
        observed.referenced_artifacts().get(&project.path),
        Some(&project)
    );
    assert_eq!(
        observed.referenced_artifacts().get(&survey.path),
        Some(&survey)
    );
    assert_eq!(observed.referenced_artifacts().len(), 2);

    let current = second_writer.replay_authority().unwrap();
    let mut lease = second_writer.acquire_writer().unwrap();
    second_writer.rebuild_cache(&mut lease, &current).unwrap();
    drop(lease);
    let rebuilt = Store::open(root).unwrap();
    assert_eq!(
        rebuilt
            .verified_replay_view()
            .unwrap()
            .referenced_artifacts(),
        &current.referenced_artifacts
    );

    let nonregular = temp
        .path()
        .join(".keelume/artifacts/nonregular-observation");
    let foreign = tempfile::tempdir().unwrap();
    let foreign_file = foreign.path().join("foreign.bin");
    fs::write(&foreign_file, [0, 255, 10, 128]).unwrap();
    fs::set_permissions(&foreign_file, fs::Permissions::from_mode(0o640)).unwrap();
    for target in [PathBuf::from("missing-target"), foreign_file] {
        symlink(&target, &nonregular).unwrap();
        let authority_before = common::tree_manifest(temp.path());
        let foreign_before = common::tree_manifest(foreign.path());
        let unavailable = Store::open(StoreRoot::new(temp.path().to_owned())).unwrap_err();
        assert_eq!(
            unavailable.code,
            StoreErrorCode::AlreadyInitializedDifferently
        );
        assert_eq!(unavailable.path.as_deref(), Some(nonregular.as_path()));
        // A retained referenced view does not acquire an unrelated symlink as
        // a dependency. It neither grants membership nor repairs that entry.
        let retained = rebuilt.verified_replay_view().unwrap();
        assert_eq!(
            retained.referenced_artifacts(),
            &current.referenced_artifacts
        );
        assert!(
            !retained
                .referenced_artifacts()
                .contains_key(".keelume/artifacts/nonregular-observation")
        );
        assert_eq!(
            rebuilt.acquire_writer().unwrap_err().code,
            StoreErrorCode::AlreadyInitializedDifferently
        );
        assert_eq!(
            common::tree_manifest(temp.path()),
            authority_before,
            "linked descendant refusal preserves authority bytes, modes and link target"
        );
        assert_eq!(
            common::tree_manifest(foreign.path()),
            foreign_before,
            "linked descendant refusal never mutates the foreign target"
        );
        fs::remove_file(&nonregular).unwrap();
    }
    // A genuinely required artifact must still be read with no-follow, even
    // when a link points to byte-identical content. This is independent of the
    // intentionally ignored unreferenced link above.
    let required = temp.path().join(&survey.path);
    let parked = temp.path().join("parked-survey.md");
    fs::rename(&required, &parked).unwrap();
    let foreign_required = foreign.path().join("survey-copy.md");
    fs::write(&foreign_required, fs::read(&parked).unwrap()).unwrap();
    for target in [PathBuf::from("missing-required"), foreign_required] {
        symlink(&target, &required).unwrap();
        let authority_before = common::tree_manifest(temp.path());
        let foreign_before = common::tree_manifest(foreign.path());
        let error = rebuilt.verified_replay_view().unwrap_err();
        assert_eq!(error.code, StoreErrorCode::MissingOrCorruptArtifact);
        assert_eq!(
            error.path.as_deref(),
            Some(temp.path().join(".keelume/events.jsonl").as_path())
        );
        assert!(Store::open(StoreRoot::new(temp.path().to_owned())).is_err());
        assert!(rebuilt.acquire_writer().is_err());
        assert_eq!(common::tree_manifest(temp.path()), authority_before);
        assert_eq!(common::tree_manifest(foreign.path()), foreign_before);
        fs::remove_file(&required).unwrap();
    }
    fs::rename(&parked, &required).unwrap();
    let converged = Store::open(StoreRoot::new(temp.path().to_owned())).unwrap();
    assert_eq!(
        converged
            .verified_replay_view()
            .unwrap()
            .referenced_artifacts(),
        &current.referenced_artifacts
    );
}

#[derive(Clone, Copy, Debug)]
enum CacheMutation {
    MissingNullable,
    MissingStampField,
    UnknownField,
    UnknownVersion,
    WrongRoot,
    WrongKind,
    Noncanonical,
    V1,
    V2,
}

impl CacheMutation {
    fn bytes(self, current: &[u8]) -> Vec<u8> {
        if matches!(self, Self::V1) {
            return keelume_model::canonicalize_json_value_v1(&json!({
                "artifact_digests":{},
                "authority_prefix_digest":"sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                "cache_version":1,
                "last_digest":null,
                "last_sequence":0,
                "ledger_len":0,
                "operation_offsets":{}
            }))
            .unwrap();
        }
        if matches!(self, Self::V2) {
            return EMPTY_V2.as_bytes().to_vec();
        }
        if matches!(self, Self::Noncanonical) {
            let mut bytes = current.to_vec();
            bytes.push(b'\n');
            return bytes;
        }
        let mut value: Value = serde_json::from_slice(current).unwrap();
        let object = value.as_object_mut().unwrap();
        match self {
            Self::MissingNullable => {
                object.remove("last_digest");
            }
            Self::MissingStampField => {
                object["authority_file_stamps"][0]
                    .as_object_mut()
                    .unwrap()
                    .remove("changed_ns");
            }
            Self::UnknownField => {
                object.insert("unexpected".into(), json!(true));
            }
            Self::UnknownVersion => {
                object.insert("cache_version".into(), json!(4));
            }
            Self::WrongRoot => {
                object.insert(
                    "index_digest".into(),
                    json!(format!("sha256:{}", "0".repeat(64))),
                );
            }
            Self::WrongKind => {
                object["authority_file_stamps"][0]["file_kind"] = json!("symlink");
            }
            Self::Noncanonical | Self::V1 | Self::V2 => unreachable!(),
        }
        keelume_model::canonicalize_json_value_v1(&value).unwrap()
    }
}

fn assert_live_v3(root: &Path, bytes: &[u8]) {
    let value: Value = serde_json::from_slice(bytes).unwrap();
    assert_eq!(value["cache_version"], json!(3));
    assert_eq!(
        value["artifact_digests"][".keelume/project.md"]["protocol"],
        json!(keelume_model::NG_PROTOCOL)
    );
    assert_eq!(
        value["artifact_digests"][".keelume/project.md"]["generation_id"],
        json!(common::fixture_generation())
    );
    assert_eq!(value["authority_file_stamps"], test_owned_stamps(root));
    let root = value["index_digest"].as_str().unwrap();
    let mut preimage = value.clone();
    let object = preimage.as_object_mut().unwrap();
    object.remove("index_digest");
    object.insert(
        "digest_kind".into(),
        json!("keelume_verified_replay_index_v3"),
    );
    let preimage = keelume_model::canonicalize_json_value_v1(&preimage).unwrap();
    assert_eq!(sha256(&preimage), root);
    assert_eq!(
        keelume_model::canonicalize_json_value_v1(&value).unwrap(),
        bytes
    );
}

fn test_owned_stamps(root: &Path) -> Value {
    let authority = root.join(".keelume");
    let mut paths = vec![authority.join("events.jsonl"), authority.join("artifacts")];
    walk(&authority.join("artifacts"), &mut paths);
    let project = authority.join("project.md");
    if project.symlink_metadata().is_ok() {
        paths.push(project);
    }
    for namespace in ["surveys", "plans", "work_packages"] {
        let path = authority.join(namespace);
        if path.symlink_metadata().is_ok() {
            paths.push(path.clone());
            walk(&path, &mut paths);
        }
    }
    paths.sort_by(|left, right| {
        left.as_os_str()
            .as_encoded_bytes()
            .cmp(right.as_os_str().as_encoded_bytes())
    });
    paths.dedup();
    let mut stamps = paths
        .into_iter()
        .map(|path| {
            let metadata = path.symlink_metadata().unwrap();
            json!({
                "changed_ns": timestamp(metadata.ctime(), metadata.ctime_nsec()),
                "device_id": metadata.dev(),
                "file_kind": if metadata.is_dir() { "directory" } else { "file" },
                "inode": metadata.ino(),
                "length": metadata.size(),
                "modified_ns": timestamp(metadata.mtime(), metadata.mtime_nsec()),
                "relative_path": path.strip_prefix(root).unwrap().to_str().unwrap(),
            })
        })
        .collect::<Vec<_>>();
    stamps.sort_by(|left, right| {
        left["relative_path"]
            .as_str()
            .unwrap()
            .as_bytes()
            .cmp(right["relative_path"].as_str().unwrap().as_bytes())
    });
    Value::Array(stamps)
}

fn walk(root: &Path, paths: &mut Vec<PathBuf>) {
    let mut pending = vec![root.to_owned()];
    while let Some(directory) = pending.pop() {
        let mut entries = fs::read_dir(&directory)
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        entries.sort_by_key(|entry| entry.path());
        for entry in entries {
            let path = entry.path();
            let kind = entry.file_type().unwrap();
            assert!(!kind.is_symlink());
            paths.push(path.clone());
            if kind.is_dir() {
                pending.push(path);
            }
        }
    }
}

fn timestamp(seconds: i64, nanoseconds: i64) -> u64 {
    assert!(seconds >= 0);
    assert!((0..1_000_000_000).contains(&nanoseconds));
    (seconds as u64) * 1_000_000_000 + nanoseconds as u64
}

fn sha256(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    format!("sha256:{digest:x}")
}
