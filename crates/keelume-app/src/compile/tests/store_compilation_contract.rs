#[path = "../../../../keelume-engine/src/compile/tests/support.rs"]
mod support;

use super::verified_replay_support;

use std::{fs, io::Write, os::unix::fs::MetadataExt, path::Path};

#[cfg(not(debug_assertions))]
use std::{process::Command, time::Instant};

use keelume_engine::{
    ActiveSelection, ActiveView, CompilationStats, Compiler, Engine, EngineErrorCode,
    HistoryFilter, HistoryView, Query, QueryResult,
};
use keelume_model::artifact::ArtifactRef;
use keelume_model::canonical::{CanonicalJson, CanonicalPayload};
use keelume_model::declaration::DeclarationPayload;
use keelume_model::{
    DeclarationState, DeclaredRef, NG_PROTOCOL, ObjectRef, PlanId, Revision, Sha256Digest,
    SurveyId, ValidatedText,
};
use keelume_store::{
    Store, StoreErrorCode, StoreRoot, artifact::ArtifactDraft, ledger::EventDraft,
};
use serde::Serialize;
use sha2::{Digest, Sha256};

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
struct CompiledRootSetV1 {
    active: ActiveView,
    history: HistoryView,
    stats: CompilationStats,
}

#[test]
fn verified_replay_equivalence_contract() {
    let small = Engine::from_input(support::base_input()).unwrap();
    let small_roots = compiled_root_set(&small);
    let small_bytes = canonical_bytes(&small_roots);
    let small_root = format!("sha256:{:x}", Sha256::digest(&small_bytes));
    // This golden includes Keelume's serialized WorkPackage names and hash domains.
    assert_eq!(
        small_root,
        "sha256:4b45ab3894ffef55698f061ef3b9d3a18b9d6d9e448808c6ce433e3a5d5264e9"
    );

    let fixture = verified_replay_support::scale_store();
    let root = StoreRoot::new(fixture.path().to_owned());
    let selection = verified_replay_support::scale_selection();
    let current_store = Store::open(root).unwrap();
    let current = crate::compile::from_store(&current_store, selection).unwrap();
    let current_roots = compiled_root_set(&current);

    assert_eq!(current_roots.history.entries.len(), 4);
    assert_eq!(current_roots.active.topological_work_packages.len(), 1_000);
    assert_eq!(current_roots.stats.work_packages_indexed, 1_000);
    assert_eq!(current_roots.stats.dependency_edges_indexed, 999);
}

#[test]
fn verified_replay_failure_mapping_contract() {
    let (temp, root, _) = current_project_store();
    let same_store = Store::open(root.clone()).unwrap();
    let mut lease = same_store.acquire_writer().unwrap();
    publish(
        &same_store,
        &mut lease,
        DeclarationPayload::Survey(keelume_model::SurveyDraftRevision {
            schema_version: keelume_model::ModelSchemaVersion::V1,
            id: SurveyId::new("S-CURRENT").unwrap(),
            project_id: keelume_model::ProjectId::new("P").unwrap(),
            revision: Revision::new(1).unwrap(),
            state: DeclarationState::Draft,
            body: support::text("same Store"),
            sources: Vec::new(),
        }),
        2,
    );
    drop(lease);
    let same_store_roots =
        compiled_root_set(&crate::compile::from_store(&same_store, none()).unwrap());
    let cache = temp.path().join(".keelume/.runtime/index.json");
    fs::remove_file(&cache).unwrap();
    let fresh = Store::open(root.clone()).unwrap();
    let fresh_roots = compiled_root_set(&crate::compile::from_store(&fresh, none()).unwrap());
    assert_eq!(same_store_roots, fresh_roots);

    let snapshot = fresh.replay_authority().unwrap();
    let mut lease = fresh.acquire_writer().unwrap();
    fresh.rebuild_cache(&mut lease, &snapshot).unwrap();
    drop(lease);
    let stale = Store::open(root.clone()).unwrap();
    let second_writer = Store::open(root.clone()).unwrap();
    let mut lease = second_writer.acquire_writer().unwrap();
    publish(
        &second_writer,
        &mut lease,
        DeclarationPayload::Plan(support::plan_with_edge(
            None,
            Revision::new(1).unwrap(),
            DeclarationState::Draft,
        )),
        3,
    );
    drop(lease);
    let stale_roots = compiled_root_set(&crate::compile::from_store(&stale, none()).unwrap());
    fs::remove_file(&cache).unwrap();
    let fresh = Store::open(root).unwrap();
    let fresh_roots = compiled_root_set(&crate::compile::from_store(&fresh, none()).unwrap());
    assert_eq!(stale_roots, fresh_roots);

    for (corruption, detail) in [
        (
            Corruption::Partial,
            "recovery_required: ledger ends with a non-newline partial suffix",
        ),
        (
            Corruption::Middle,
            "corrupt_ledger: stored draft digest does not match event fields",
        ),
        (
            Corruption::Root,
            "corrupt_ledger: event digest does not match its canonical preimage",
        ),
        (
            Corruption::Artifact,
            "missing_or_corrupt_artifact: artifact body must be NUL-free",
        ),
    ] {
        let (temp, root, artifact) = if matches!(corruption, Corruption::Artifact) {
            current_referenced_survey_store()
        } else {
            current_project_store()
        };
        let opened = Store::open(root).unwrap();
        corrupt(temp.path(), &artifact, corruption);
        let error = crate::compile::from_store(&opened, none()).unwrap_err();
        assert_eq!(
            error.code(),
            EngineErrorCode::Store.as_str(),
            "{corruption:?}"
        );
        assert_eq!(error.detail(), detail, "{corruption:?}");
        assert_eq!(error.stage(), Some("compile_store_acquisition"));
        let cause = error
            .cause()
            .expect("Store refusal must survive compile mapping");
        assert_eq!(cause.source_kind(), crate::error::AppErrorSource::Store);
        assert!(
            cause
                .original_source()
                .unwrap()
                .is::<keelume_store::StoreError>()
        );
        if matches!(corruption, Corruption::Artifact) {
            assert_full_acquisition_causes_and_current_project_boundary(
                &opened,
                temp.path(),
                &artifact,
            );
        }
    }
    assert_project_binding_tamper_precedes_compilation();
}

fn assert_full_acquisition_causes_and_current_project_boundary(
    opened: &Store,
    root: &Path,
    artifact: &ArtifactRef,
) {
    let artifact_path = root.join(&artifact.path);
    let ledger_path = root.join(".keelume/events.jsonl");
    let artifact_before = fs::read(&artifact_path).unwrap();
    let ledger_before = fs::read(&ledger_path).unwrap();
    let lines = ledger_before
        .split_inclusive(|byte| *byte == b'\n')
        .collect::<Vec<_>>();
    assert_eq!(
        lines.len(),
        2,
        "Project genesis followed by the referenced Survey"
    );
    let artifact_offset = lines[0].len() as u64;
    let referenced_event: serde_json::Value = serde_json::from_slice(lines[1]).unwrap();
    assert_eq!(
        referenced_event["artifacts"][0],
        serde_json::to_value(artifact).unwrap()
    );
    let artifact_error = opened.read_artifact(artifact).unwrap_err();
    assert_eq!(
        artifact_error.path.as_deref(),
        Some(artifact_path.as_path())
    );
    assert_eq!(artifact_error.detail, "artifact body must be NUL-free");
    // The full Store compiler still consumes this Survey dependency. Preserve
    // its exact underlying path/offset and serialized cause; current Bootstrap
    // acquisition must not replay unsupported historical owners to reproduce it.
    let compiled = crate::compile::from_store(opened, none()).unwrap_err();
    assert_eq!(compiled.code(), EngineErrorCode::Store.as_str());
    assert_eq!(compiled.stage(), Some("compile_store_acquisition"));
    let error = compiled.cause().unwrap();
    assert_eq!(error.source_kind(), crate::error::AppErrorSource::Store);
    assert_eq!(error.code(), "missing_or_corrupt_artifact");
    assert_eq!(error.stage(), None);
    // Full replay locates the required Survey at its actual second-event offset
    // and preserves the artifact-reader detail through the App cause chain.
    assert_eq!(error.object()["path"], serde_json::json!(ledger_path));
    assert_eq!(error.object()["offset"], artifact_offset);
    assert_eq!(error.detail(), artifact_error.detail);
    let original = error
        .original_source()
        .unwrap()
        .downcast_ref::<keelume_store::StoreError>()
        .unwrap();
    assert_eq!(original.code, StoreErrorCode::MissingOrCorruptArtifact);
    assert_eq!(original.path.as_deref(), Some(ledger_path.as_path()));
    assert_eq!(original.offset, Some(artifact_offset));
    assert_eq!(original.detail, error.detail());
    assert!(
        std::error::Error::source(error)
            .unwrap()
            .is::<keelume_store::StoreError>()
    );
    let wire = serde_json::to_value(error).unwrap();
    assert_eq!(wire["source"], "store");
    assert_eq!(wire["code"], "missing_or_corrupt_artifact");
    assert_eq!(wire["stage"], serde_json::Value::Null);
    assert_eq!(wire["object"]["path"], serde_json::json!(ledger_path));
    assert_eq!(wire["object"]["offset"], artifact_offset);
    assert_eq!(wire["detail"], original.detail);
    assert_eq!(wire["committed"], serde_json::Value::Null);
    assert_eq!(wire["write_observation"], serde_json::Value::Null);
    // This full-Store fixture uses events.jsonl and has no segmented-current
    // layout. Current acquisition first opens segments-v1, before pointer
    // recovery or owner replay; preserve that exact lower-level refusal.
    let segments = root.join(".keelume/segments-v1");
    let pointer = root.join(".keelume/current-v3/pointer.json");
    for path in [&segments, &pointer] {
        assert_eq!(
            fs::symlink_metadata(path).unwrap_err().kind(),
            std::io::ErrorKind::NotFound
        );
    }
    let current_store_error = Store::open_current_v2(
        StoreRoot::new(root.to_owned()),
        &crate::read_view::acquisition::current_profile(),
    )
    .err()
    .unwrap();
    assert_eq!(current_store_error.code, StoreErrorCode::Io);
    assert_eq!(
        current_store_error.path.as_deref(),
        Some(segments.as_path())
    );
    assert_eq!(current_store_error.offset, None);
    let current_error = crate::project::status(crate::OpenRequest {
        canonical_root: root.to_owned(),
        implementation_root: root.to_owned(),
    })
    .unwrap_err();
    assert_eq!(
        current_error.source_kind(),
        crate::error::AppErrorSource::Store
    );
    assert_eq!(current_error.code(), "io");
    let original = current_error
        .original_source()
        .unwrap()
        .downcast_ref::<keelume_store::StoreError>()
        .unwrap();
    assert_eq!(original.code, current_store_error.code);
    assert_eq!(original.path, current_store_error.path);
    assert_eq!(original.offset, current_store_error.offset);
    assert_eq!(original.detail, current_store_error.detail);
    assert_eq!(current_error.detail(), current_store_error.detail);
    let wire = serde_json::to_value(&current_error).unwrap();
    assert_eq!(wire["source"], "store");
    assert_eq!(wire["code"], "io");
    assert_eq!(
        wire["object"],
        serde_json::json!({
            "path": current_store_error.path,
            "offset": current_store_error.offset,
        })
    );
    assert_eq!(wire["detail"], current_store_error.detail);
    assert_eq!(wire["committed"], serde_json::Value::Null);
    assert_eq!(wire["write_observation"], serde_json::Value::Null);
    for path in [&segments, &pointer] {
        assert_eq!(
            fs::symlink_metadata(path).unwrap_err().kind(),
            std::io::ErrorKind::NotFound
        );
    }
    assert_eq!(fs::read(&artifact_path).unwrap(), artifact_before);
    assert_eq!(fs::read(&ledger_path).unwrap(), ledger_before);
}

fn assert_project_binding_tamper_precedes_compilation() {
    let (temp, root, artifact) = current_project_store();
    let opened = Store::open(root).unwrap();
    corrupt(temp.path(), &artifact, Corruption::Artifact);
    let project_path = temp.path().join(&artifact.path);
    let project_before = fs::read(&project_path).unwrap();
    let ledger_path = temp.path().join(".keelume/events.jsonl");
    let ledger_before = fs::read(&ledger_path).unwrap();
    let error = crate::compile::from_store(&opened, none()).unwrap_err();
    assert_eq!(error.code(), EngineErrorCode::Store.as_str());
    assert_eq!(error.stage(), Some("compile_store_acquisition"));
    let original = error
        .cause()
        .unwrap()
        .original_source()
        .unwrap()
        .downcast_ref::<keelume_store::StoreError>()
        .unwrap();
    assert_eq!(original.code, StoreErrorCode::ReadSourceChanged);
    assert_eq!(original.path.as_deref(), Some(project_path.as_path()));
    assert_eq!(
        original.detail,
        "complete Project binding changed after Store acquisition"
    );
    // A fresh public open decodes the damaged Project before acquiring a ledger.
    let reopened = crate::project::status(crate::OpenRequest {
        canonical_root: temp.path().to_owned(),
        implementation_root: temp.path().to_owned(),
    })
    .unwrap_err();
    assert_eq!(reopened.source_kind(), crate::error::AppErrorSource::Store);
    assert_eq!(reopened.code(), "artifact_corrupt");
    assert_eq!(reopened.detail(), "artifact body must be NUL-free");
    let original = reopened
        .original_source()
        .unwrap()
        .downcast_ref::<keelume_store::StoreError>()
        .unwrap();
    assert_eq!(original.code, StoreErrorCode::ArtifactCorrupt);
    // The Project decoder has no ledger location; preserve its absent metadata.
    assert_eq!(original.path, None);
    assert_eq!(original.offset, None);
    assert_eq!(reopened.object()["path"], serde_json::json!(original.path));
    assert_eq!(
        reopened.object()["offset"],
        serde_json::json!(original.offset)
    );
    let wire = serde_json::to_value(&reopened).unwrap();
    assert_eq!(wire["source"], "store");
    assert_eq!(wire["code"], "artifact_corrupt");
    assert_eq!(wire["object"]["path"], serde_json::json!(original.path));
    assert_eq!(wire["object"]["offset"], serde_json::Value::Null);
    assert_eq!(wire["detail"], reopened.detail());
    assert_eq!(wire["committed"], serde_json::Value::Null);
    assert_eq!(wire["write_observation"], serde_json::Value::Null);
    assert!(
        reopened
            .original_source()
            .unwrap()
            .is::<keelume_store::StoreError>()
    );
    assert_eq!(fs::read(project_path).unwrap(), project_before);
    assert_eq!(fs::read(ledger_path).unwrap(), ledger_before);
}

#[cfg(not(debug_assertions))]
#[test]
fn cold_compile_runtime_contract() {
    assert_eq!(std::env::consts::OS, "macos");
    assert_eq!(std::env::consts::ARCH, "aarch64");
    let rustc = Command::new("rustc").arg("--version").output().unwrap();
    assert!(rustc.status.success());
    let rustc = String::from_utf8(rustc.stdout).unwrap();
    assert!(rustc.starts_with("rustc 1.97.1 "), "{rustc}");

    let fixture = verified_replay_support::scale_store();
    let root = StoreRoot::new(fixture.path().to_owned());
    let selection = verified_replay_support::scale_selection();
    let cache = fixture.path().join(".keelume/.runtime/index.json");
    assert!(cache.is_file());

    let samples = (0..5)
        .map(|_| {
            let started = Instant::now();
            let store = Store::open(root.clone()).unwrap();
            let engine = crate::compile::from_store(&store, selection.clone()).unwrap();
            assert_eq!(engine.compiled().stats.work_packages_indexed, 1_000);
            assert_eq!(engine.compiled().stats.dependency_edges_indexed, 999);
            let elapsed = started.elapsed().as_nanos();
            drop(engine);
            drop(store);
            elapsed
        })
        .collect::<Vec<_>>();
    eprintln!(
        "COLD_COMPILE_EVIDENCE={{\"schema_version\":1,\"environment\":{{\"os\":\"macos\",\"arch\":\"aarch64\",\"rustc\":\"{}\",\"profile\":\"release\",\"test_threads\":1,\"os_filesystem_page_cache_controlled\":false}},\"fixture\":{{\"work_packages\":1000,\"events\":100000,\"referenced_declarations\":4}},\"cold_open_compile_ns\":{samples:?}}}",
        rustc.trim()
    );
}

fn compiled_root_set(engine: &Engine) -> CompiledRootSetV1 {
    let QueryResult::Active(active) = engine.query(Query::Active).unwrap() else {
        panic!("active query returned wrong variant")
    };
    let QueryResult::History(history) = engine.query(Query::History(HistoryFilter::All)).unwrap()
    else {
        panic!("history query returned wrong variant")
    };
    CompiledRootSetV1 {
        active,
        history,
        stats: engine.compiled().stats.clone(),
    }
}

fn canonical_bytes(value: &impl Serialize) -> Vec<u8> {
    keelume_model::canonicalize_json_value_v1(&serde_json::to_value(value).unwrap()).unwrap()
}

#[derive(Clone, Copy, Debug)]
enum Corruption {
    Partial,
    Middle,
    Root,
    Artifact,
}

fn current_project_store() -> (tempfile::TempDir, StoreRoot, ArtifactRef) {
    let temp = tempfile::tempdir().unwrap();
    let root = StoreRoot::new(temp.path().to_owned());
    let (store, mut lease) =
        verified_replay_support::initialized_project(root.clone(), support::project(), 1);
    let artifact = store.project_artifact().reference.clone();
    let snapshot = store.replay_authority().unwrap();
    store.rebuild_cache(&mut lease, &snapshot).unwrap();
    drop(lease);
    (temp, root, artifact)
}

fn current_referenced_survey_store() -> (tempfile::TempDir, StoreRoot, ArtifactRef) {
    let (temp, root, _) = current_project_store();
    let store = Store::open(root.clone()).unwrap();
    let mut lease = store.acquire_writer().unwrap();
    let artifact = publish(
        &store,
        &mut lease,
        DeclarationPayload::Survey(keelume_model::SurveyDraftRevision {
            schema_version: keelume_model::ModelSchemaVersion::V1,
            id: SurveyId::new("S-CORRUPT").unwrap(),
            project_id: support::project().id,
            revision: Revision::new(1).unwrap(),
            state: DeclarationState::Draft,
            body: support::text("Referenced artifact corruption witness"),
            sources: Vec::new(),
        }),
        2,
    );
    let snapshot = store.replay_authority().unwrap();
    store.rebuild_cache(&mut lease, &snapshot).unwrap();
    drop(lease);
    (temp, root, artifact)
}

fn corrupt(root: &std::path::Path, artifact: &ArtifactRef, corruption: Corruption) {
    let ledger = root.join(".keelume/events.jsonl");
    let changed_path = match corruption {
        Corruption::Artifact => root.join(&artifact.path),
        Corruption::Partial | Corruption::Middle | Corruption::Root => ledger.clone(),
    };
    let before = file_stamp(&changed_path);
    match corruption {
        Corruption::Partial => fs::OpenOptions::new()
            .append(true)
            .open(&ledger)
            .unwrap()
            .write_all(b"{")
            .unwrap(),
        Corruption::Middle => {
            let value = String::from_utf8(fs::read(&ledger).unwrap()).unwrap();
            let changed = value.replacen(
                "keelume.project.initialized.v1",
                "xeelume.project.initialized.v1",
                1,
            );
            assert_ne!(changed, value);
            assert_eq!(changed.len(), value.len());
            fs::write(&ledger, changed).unwrap();
        }
        Corruption::Root => {
            let bytes = fs::read(&ledger).unwrap();
            let mut value: serde_json::Value =
                serde_json::from_slice(bytes.strip_suffix(b"\n").unwrap()).unwrap();
            value["event_digest"] = serde_json::json!(format!("sha256:{}", "0".repeat(64)));
            let mut changed = keelume_model::canonicalize_json_value_v1(&value).unwrap();
            changed.push(b'\n');
            assert_eq!(changed.len(), bytes.len());
            fs::write(&ledger, changed).unwrap();
        }
        Corruption::Artifact => {
            let path = root.join(&artifact.path);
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

#[test]
fn store_compilation_contract() {
    let temp = tempfile::tempdir().unwrap();
    let (store, mut lease) = verified_replay_support::initialized_project(
        StoreRoot::new(temp.path().to_owned()),
        support::project(),
        1,
    );
    let orphan = keelume_model::SurveyDraftRevision {
        schema_version: keelume_model::ModelSchemaVersion::V1,
        id: SurveyId::new("ORPHAN").unwrap(),
        project_id: keelume_model::ProjectId::new("P").unwrap(),
        revision: Revision::new(1).unwrap(),
        state: DeclarationState::Draft,
        body: support::text("ORPHAN_SENTINEL"),
        sources: Vec::new(),
    };
    let orphan_payload = DeclarationPayload::Survey(orphan);
    let orphan_semantic = Compiler::semantic_projection(&orphan_payload).unwrap();
    store
        .publish_artifact(
            &mut lease,
            ArtifactDraft {
                protocol: NG_PROTOCOL.to_owned(),
                generation_id: store.generation_id().clone(),
                work_package_candidate_publication: None,
                plan_candidate_publication: None,
                project_init: None,
                payload: orphan_payload,
                semantic_json: CanonicalJson::new(orphan_semantic).unwrap(),
                markdown_body: "# orphan\n".to_owned(),
            },
        )
        .unwrap();
    drop(lease);
    fs::write(
        temp.path().join(".keelume/.runtime/index.json"),
        b"corrupt cache",
    )
    .unwrap();

    let engine = crate::compile::from_store(&store, none()).unwrap();
    let QueryResult::History(history) = engine.query(Query::History(HistoryFilter::All)).unwrap()
    else {
        panic!("History query returned wrong variant");
    };
    assert_eq!(
        history.entries.len(),
        1,
        "orphan declaration must not enter input"
    );
    assert!(!format!("{history:?}").contains("ORPHAN_SENTINEL"));

    let mut lease = store.acquire_writer().unwrap();
    let second_project = keelume_model::Project {
        schema_version: keelume_model::ModelSchemaVersion::V1,
        id: keelume_model::ProjectId::new("Q").unwrap(),
        name: support::text("Other"),
    };
    let payload = DeclarationPayload::Project(second_project);
    let semantic = Compiler::semantic_projection(&payload).unwrap();
    let error = store
        .publish_artifact(
            &mut lease,
            ArtifactDraft {
                protocol: NG_PROTOCOL.to_owned(),
                generation_id: store.generation_id().clone(),
                // Same namespace deliberately reaches immutable-path conflict;
                // this is not a valid second Project genesis.
                work_package_candidate_publication: None,
                plan_candidate_publication: None,
                project_init: store.project_artifact().project_init.clone(),
                payload,
                semantic_json: CanonicalJson::new(semantic).unwrap(),
                markdown_body: "# other\n".to_owned(),
            },
        )
        .unwrap_err();
    assert_eq!(error.code, StoreErrorCode::ArtifactConflict);
    drop(lease);

    let missing = tempfile::tempdir().unwrap();
    let (missing_store, lease, prepared) = verified_replay_support::pending_project(
        StoreRoot::new(missing.path().to_owned()),
        support::project(),
        1,
    );
    drop(lease);
    let pending = missing_store.replay_authority().unwrap();
    assert!(pending.events.is_empty());
    assert!(pending.referenced_artifacts.is_empty());
    assert_eq!(
        pending.orphan_artifacts,
        vec![missing_store.project_artifact().reference.clone()]
    );
    assert!(
        prepared
            .probe_operation(
                missing_store.generation_id(),
                &pending.events,
                &pending.referenced_artifacts,
                &pending.orphan_artifacts,
                missing_store.project_artifact(),
            )
            .unwrap()
            .is_none()
    );
    // The compiler consumes referenced membership, never the orphan Project.
    assert_eq!(
        crate::compile::from_store(&missing_store, none())
            .unwrap_err()
            .code(),
        EngineErrorCode::MissingProject.as_str()
    );

    let mismatch = tempfile::tempdir().unwrap();
    let (mismatch_store, mut lease) = verified_replay_support::initialized_project(
        StoreRoot::new(mismatch.path().to_owned()),
        support::project(),
        10,
    );
    let plan = support::plan_with_edge(
        Some("feeds"),
        Revision::new(1).unwrap(),
        DeclarationState::Approved,
    );
    mismatch_store
        .publish_and_append(
            &mut lease,
            ArtifactDraft {
                protocol: NG_PROTOCOL.to_owned(),
                generation_id: mismatch_store.generation_id().clone(),
                work_package_candidate_publication: None,
                plan_candidate_publication: None,
                project_init: None,
                payload: DeclarationPayload::Plan(plan),
                semantic_json: CanonicalJson::new(b"{}".to_vec()).unwrap(),
                markdown_body: "# mismatched\n".to_owned(),
            },
            event(
                &mismatch_store,
                11,
                ObjectRef::PlanRevision {
                    plan_id: PlanId::new("PLAN").unwrap(),
                    revision: Revision::new(1).unwrap(),
                },
            ),
        )
        .unwrap();
    drop(lease);
    assert_eq!(
        crate::compile::from_store(&mismatch_store, none())
            .unwrap_err()
            .code(),
        EngineErrorCode::SemanticProjectionMismatch.as_str()
    );

    let corrupt = tempfile::tempdir().unwrap();
    let (corrupt_store, lease) = verified_replay_support::initialized_project(
        StoreRoot::new(corrupt.path().to_owned()),
        support::project(),
        1,
    );
    drop(lease);
    fs::OpenOptions::new()
        .append(true)
        .open(corrupt.path().join(".keelume/events.jsonl"))
        .unwrap()
        .write_all(b"not-json\n")
        .unwrap();
    assert_eq!(
        crate::compile::from_store(&corrupt_store, none())
            .unwrap_err()
            .code(),
        EngineErrorCode::Store.as_str()
    );
}

fn publish(
    store: &Store,
    lease: &mut keelume_store::lock::WriterLease,
    payload: DeclarationPayload,
    operation: u64,
) -> ArtifactRef {
    let semantic = Compiler::semantic_projection(&payload).unwrap();
    let subject = match &payload {
        DeclarationPayload::Project(_) => unreachable!("Project must use Bootstrap preparation"),
        DeclarationPayload::Survey(survey) => ObjectRef::Project {
            project_id: survey.project_id.clone(),
        },
        DeclarationPayload::Plan(plan) => ObjectRef::PlanRevision {
            plan_id: plan.id.clone(),
            revision: plan.revision,
        },
        DeclarationPayload::WorkPackageSpec(spec) => ObjectRef::WorkPackageSpecRevision {
            work_package_id: spec.work_package_id.clone(),
            revision: spec.revision,
        },
    };
    // Explicit synthetic compiler input, not live owner admission.
    store
        .publish_and_append(
            lease,
            ArtifactDraft {
                protocol: NG_PROTOCOL.to_owned(),
                generation_id: store.generation_id().clone(),
                work_package_candidate_publication: None,
                plan_candidate_publication: None,
                project_init: None,
                payload,
                semantic_json: CanonicalJson::new(semantic).unwrap(),
                markdown_body: "# declaration\n".to_owned(),
            },
            event(store, operation, subject),
        )
        .unwrap()
        .0
        .artifact_ref()
        .clone()
}

fn event(store: &Store, operation: u64, subject: ObjectRef) -> EventDraft {
    EventDraft {
        protocol: NG_PROTOCOL.to_owned(),
        generation_id: store.generation_id().clone(),
        operation_id: Sha256Digest::new(format!("sha256:{operation:064x}")).unwrap(),
        actor: DeclaredRef::new("store-test").unwrap(),
        action: ValidatedText::new("publish").unwrap(),
        subjects: vec![subject],
        artifacts: Vec::new(),
        payload: CanonicalPayload::new(b"{}".to_vec()).unwrap(),
    }
}

fn none() -> ActiveSelection {
    ActiveSelection {
        selected_plan: None,
        work_package_specs: Vec::new(),
    }
}
