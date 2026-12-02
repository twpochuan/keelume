//! Current Evidence recovery uses actual controlled runs. Legacy EvidenceHistory
//! pagination, 300-input fragments and indexed fallback have no current route.
//! Exact, WriterBusy, retirement/clone and each-original witnesses remain in
//! controlled_run_contract; these entrypoints retain cold/tail and corruption checks.
use crate::{
    evidence::{
        controlled_run_contract::ControlledFixture,
        run::{self, EvidenceRunCancellation, VerificationRunRequestV1},
    },
    recovery::mutation::{RecoveryMutationV1, RecoverySessionV1},
    work_package_spec::live_candidate_contract::Fixture,
};
use keelume_model::{Sha256Digest, canonical::ContentRefV1, canonicalize_json_value_v1};
use keelume_store::{Store, StoreRoot};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

#[test]
fn evidence_recovery_contract() {
    let f = ControlledFixture::with_contract(false, "// implemented\n", 3, 1, None);
    let request = f.prepare("recovery-run")["request_template"].clone();
    let first = f.execute(&request);
    let expected = run::current(f.fixture.roots()).unwrap().as_json().clone();
    assert_eq!(expected["runs"].as_array().unwrap().len(), 1);
    assert_eq!(expected["runs"][0]["completion"], "known");
    assert_eq!(expected["runs"][0]["pending"], false);
    assert_eq!(expected["write_authorized"], false);
    let root = f.fixture.root.path();
    let runtime = root.join(".keelume/.runtime");
    let cold = snapshot(&root.join(".keelume"));
    assert_eq!(
        run::current(f.fixture.roots()).unwrap().as_json(),
        &expected
    );
    assert_eq!(
        crate::project::validate(f.fixture.roots())
            .unwrap()
            .as_json()["valid"],
        true
    );
    assert_eq!(f.prepare("cold-read")["current_facts"]["satisfied"], true);
    crate::recovery::inspect(root).unwrap();
    assert_eq!(snapshot(&root.join(".keelume")), cold);

    // Missing derived locators require explicit reconstruction, never silent
    // reader repair. Recovery needs canonical facts even when Git is absent.
    if runtime.exists() {
        fs::remove_dir_all(&runtime).unwrap();
    }
    assert!(!runtime.exists());
    let canonical = canonical_snapshot(root);
    let detached_git = root.join("detached-git");
    fs::rename(root.join(".git"), &detached_git).unwrap();
    let rebuild = json!({
        "protocol":"keelume/1", "generation_id":expected["generation_id"],
        "expected_last_sequence":expected["source_cut"]["sequence"],
        "expected_last_digest":expected["source_cut"]["event_digest"],
        "confirmation":"rebuild_cache"
    });
    let rebuilt = RecoverySessionV1::open(root)
        .unwrap()
        .execute(RecoveryMutationV1::CacheRebuild, &Fixture::bytes(&rebuild))
        .unwrap();
    assert_eq!(rebuilt.as_json()["domain_mutation"], false);
    assert_eq!(rebuilt.as_json()["write_authorized"], false);
    assert_eq!(canonical_snapshot(root), canonical);
    fs::rename(detached_git, root.join(".git")).unwrap();
    let recovered = snapshot(&root.join(".keelume"));
    assert_eq!(
        run::current(f.fixture.roots()).unwrap().as_json(),
        &expected
    );
    crate::project::validate(f.fixture.roots()).unwrap();
    assert_eq!(
        f.prepare("recovered-read")["current_facts"]["satisfied"],
        true
    );
    let mut canonical_request = request.clone();
    canonical_request
        .as_object_mut()
        .unwrap()
        .remove("raw_output_directory");
    let queried = crate::planning::api::query_operation_json(
        f.fixture.roots(),
        &Fixture::bytes(&canonical_request),
    )
    .unwrap();
    assert_eq!(queried.as_json()["outcome"], "exact");
    assert_eq!(queried.as_json()["receipt"], first["receipt"]);
    assert_eq!(snapshot(&root.join(".keelume")), recovered);

    // The same operation with another actor or canonical identity cannot
    // recover the old run, create raw output, or start either process again.
    for (field, replacement, code) in [
        (
            "actor_reference",
            json!("other-worker"),
            "operation_conflict",
        ),
        ("project_id", json!("OTHER-PROJECT"), "generation_mismatch"),
        (
            "generation_id",
            json!(format!("sha256:{}", "f".repeat(64))),
            "generation_mismatch",
        ),
    ] {
        let mut wrong = request.clone();
        wrong[field] = replacement;
        let raw = f.execution.path().join(format!("wrong-{field}"));
        wrong["raw_output_directory"] = json!(raw);
        let before = snapshot(&root.join(".keelume"));
        let error = run::execute(
            f.fixture.roots(),
            VerificationRunRequestV1::from_json_v1(&Fixture::bytes(&wrong)).unwrap(),
            &EvidenceRunCancellation::new(),
        )
        .unwrap_err();
        assert_eq!(error.code(), code, "{field}");
        assert_eq!(snapshot(&root.join(".keelume")), before, "{field}");
        assert!(!raw.exists(), "{field}");
        assert_eq!((f.launches("native"), f.launches("adapter")), (1, 1));
    }

    // Current reads refuse a physical partial suffix; only an explicit repair
    // of the observed tail may restore these already completed run facts.
    let ledger = active_segment(root);
    let committed = fs::read(&ledger).unwrap();
    let mut partial = committed.clone();
    partial.extend_from_slice(br#"{"partial":true"#);
    fs::write(&ledger, partial).unwrap();
    let before = snapshot(&root.join(".keelume"));
    for error in [
        run::current(f.fixture.roots()).unwrap_err(),
        crate::project::validate(f.fixture.roots()).unwrap_err(),
    ] {
        assert_eq!(error.code(), "recovery_required");
    }
    assert_eq!(snapshot(&root.join(".keelume")), before);
    let mut repair = RecoverySessionV1::open(root)
        .unwrap()
        .tail_plan()
        .unwrap()
        .as_json()
        .clone();
    assert_eq!(snapshot(&root.join(".keelume")), before);
    assert!(
        RecoverySessionV1::open(root)
            .unwrap()
            .execute(RecoveryMutationV1::TailApply, &Fixture::bytes(&repair))
            .is_err()
    );
    assert_eq!(snapshot(&root.join(".keelume")), before);
    repair["confirmation"] = json!(format!(
        "apply_tail_repair:{}",
        repair["plan_digest"].as_str().unwrap()
    ));
    let repaired = RecoverySessionV1::open(root)
        .unwrap()
        .execute(RecoveryMutationV1::TailApply, &Fixture::bytes(&repair))
        .unwrap();
    assert_eq!(repaired.as_json()["outcome"], "applied");
    assert_eq!(fs::read(&ledger).unwrap(), committed);
    assert_eq!(
        run::current(f.fixture.roots()).unwrap().as_json(),
        &expected
    );
    assert_eq!((f.launches("native"), f.launches("adapter")), (1, 1));
}

#[test]
fn batch_scoped_query_rejects_corrupt_other_verification_before_selection() {
    let f = ControlledFixture::with_contract(false, "// implemented\n", 3, 2, None);
    for (name, selected) in [("selected-b", "V-B"), ("unselected-a", "V-A")] {
        let input = preparation(&f, name, selected);
        let request = run::prepare(f.fixture.roots(), &Fixture::bytes(&input))
            .unwrap()
            .as_json()["request_template"]
            .clone();
        f.execute(&request);
    }
    let input = preparation(&f, "read-b", "V-B");
    let healthy = run::prepare(f.fixture.roots(), &Fixture::bytes(&input)).unwrap();
    assert_eq!(healthy.as_json()["current_facts"]["satisfied"], true);
    assert_eq!(
        healthy.as_json()["request_template"]["selected_verification_ids"],
        json!(["V-B"])
    );
    let current = run::current(f.fixture.roots()).unwrap();
    assert_eq!(current.as_json()["runs"].as_array().unwrap().len(), 2);
    crate::project::validate(f.fixture.roots()).unwrap();

    // Alter the unselected run's final adapter identity, retaining every
    // original and recomputing phase, owner, body, draft and event commitments.
    // Physical acceptance below separates this from a missing/hash-bad chunk.
    let root = f.fixture.root.path();
    corrupt_last_adapter_identity(root);
    let runtime = root.join(".keelume/.runtime");
    if runtime.exists() {
        fs::remove_dir_all(runtime).unwrap();
    }
    let (store, physical) = Store::open_current_v2(
        StoreRoot::new(root.to_owned()),
        &crate::read_view::acquisition::current_profile(),
    )
    .unwrap();
    assert_eq!(
        physical.cut().last_sequence,
        current.as_json()["source_cut"]["sequence"]
            .as_u64()
            .unwrap()
    );
    // The physical locator is derived from the newly rehashed event chain.
    // Rebuild it directly so missing/stale lookup data cannot mask this witness.
    let writer = store.acquire_current_writer_v2(physical.profile()).unwrap();
    store
        .rebuild_current_locator_v2(&writer, &physical)
        .unwrap();
    drop(writer);
    let before = snapshot(&root.join(".keelume"));
    for consumer in ["current", "validate", "scoped-preparation"] {
        let error = match consumer {
            "current" => run::current(f.fixture.roots()).unwrap_err(),
            "validate" => crate::project::validate(f.fixture.roots()).unwrap_err(),
            _ => run::prepare(f.fixture.roots(), &Fixture::bytes(&input)).unwrap_err(),
        };
        assert_eq!(error.code(), "observation_mismatch");
        assert_eq!(error.detail(), "adapter capture belongs to another launch");
        assert_eq!(snapshot(&root.join(".keelume")), before);
    }
    assert!(!f.execution.path().join("read-b").exists());
    assert_eq!((f.launches("native"), f.launches("adapter")), (2, 2));
}

fn preparation(f: &ControlledFixture, name: &str, selected: &str) -> Value {
    json!({
        "protocol":"keelume/1", "schema_version":1, "kind":"evidence_run_preparation",
        "actor_reference":"worker", "attempt_id":f.attempt,
        "operation_id":f.fixture.operation(), "manifest_path":"fixtures/manifest.json",
        "selected_verification_ids":[selected],
        "raw_output_directory":f.execution.path().join(name)
    })
}

fn snapshot(root: &Path) -> BTreeMap<PathBuf, Option<Vec<u8>>> {
    fn visit(root: &Path, path: &Path, result: &mut BTreeMap<PathBuf, Option<Vec<u8>>>) {
        for entry in fs::read_dir(path).unwrap() {
            let path = entry.unwrap().path();
            let relative = path.strip_prefix(root).unwrap().to_owned();
            if path.is_dir() {
                result.insert(relative, None);
                visit(root, &path, result);
            } else {
                result.insert(relative, Some(fs::read(path).unwrap()));
            }
        }
    }
    let mut result = BTreeMap::new();
    visit(root, root, &mut result);
    result
}

fn canonical_snapshot(root: &Path) -> BTreeMap<PathBuf, Option<Vec<u8>>> {
    let mut result = snapshot(&root.join(".keelume"));
    result.retain(|path, _| !path.starts_with(".runtime"));
    result
}

fn active_segment(root: &Path) -> PathBuf {
    let head: Value =
        serde_json::from_slice(&fs::read(root.join(".keelume/segments-v1/head.json")).unwrap())
            .unwrap();
    let ordinal = head["active"]["ordinal"].as_u64().unwrap();
    root.join(format!(".keelume/segments-v1/{ordinal:020}.jsonl"))
}

fn content_path(root: &Path, reference: &Value) -> PathBuf {
    assert_eq!(reference["chunk_count"], 1);
    root.join(".keelume/content-v1")
        .join(&reference["digest"].as_str().unwrap()[7..])
        .join("00000000000000000000.raw")
}

fn write_content(root: &Path, value: &Value) -> Value {
    let bytes = canonicalize_json_value_v1(value).unwrap();
    let reference =
        serde_json::to_value(ContentRefV1::new(digest(&bytes), bytes.len() as u64).unwrap())
            .unwrap();
    let path = content_path(root, &reference);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, bytes).unwrap();
    reference
}

fn corrupt_last_adapter_identity(root: &Path) {
    let ledger = active_segment(root);
    let bytes = fs::read(&ledger).unwrap();
    let mut events = bytes
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
        .map(|line| serde_json::from_slice::<Value>(line).unwrap())
        .collect::<Vec<_>>();
    let event = events.last_mut().unwrap();
    assert_eq!(event["action"], "evidence_run_final");
    let mut body: Value =
        serde_json::from_slice(&fs::read(content_path(root, &event["payload"]["body"])).unwrap())
            .unwrap();
    let mut phase: Value = serde_json::from_slice(
        &fs::read(content_path(root, &body["deltas"][0]["payload"]["phase"])).unwrap(),
    )
    .unwrap();
    let request: Value = serde_json::from_slice(
        &fs::read(content_path(
            root,
            &body["first_result"]["request_reference"],
        ))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(request["selected_verification_ids"], json!(["V-A"]));
    assert_eq!(phase["data"]["phase"], "final");
    assert!(phase["data"]["adapter"].is_object());
    assert_ne!(
        phase["data"]["adapter"]["launch"]["executable"],
        "/fixture/another-adapter"
    );
    phase["data"]["adapter"]["launch"]["executable"] = json!("/fixture/another-adapter");
    let phase_reference = write_content(root, &phase);
    body["deltas"][0]["payload"]["phase"] = phase_reference.clone();
    body["first_result"]["phase_root"] = phase_reference["digest"].clone();
    let previous_root = event["payload"]["before_roots"]["roots"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["owner"] == "evidence")
        .unwrap()["root"]
        .clone();
    let next_root = digest(
        &canonicalize_json_value_v1(&json!({
            "domain":"keelume.evidence.append.v1", "previous_root":previous_root,
            "operation":phase["operation"], "sequence":phase["sequence"],
            "phase":phase_reference
        }))
        .unwrap(),
    );
    event["payload"]["after_roots"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|row| row["owner"] == "evidence")
        .unwrap()["root"] = json!(next_root);
    event["payload"]["body"] = write_content(root, &body);
    event["draft_digest"] = json!(tagged(
        json!({
            "schema_version":1, "protocol":event["protocol"],
            "generation_id":event["generation_id"], "actor":event["actor"],
            "action":event["action"], "subjects":event["subjects"],
            "artifacts":event["artifacts"], "payload":event["payload"]
        }),
        "keelume_event_draft_v1",
    ));
    let mut preimage = event.clone();
    preimage.as_object_mut().unwrap().remove("event_digest");
    event["event_digest"] = json!(tagged(preimage, "keelume_stored_event_v1"));
    let mut replaced = Vec::new();
    for event in events {
        replaced.extend(canonicalize_json_value_v1(&event).unwrap());
        replaced.push(b'\n');
    }
    fs::write(ledger, replaced).unwrap();
}

fn digest(bytes: &[u8]) -> Sha256Digest {
    Sha256Digest::new(format!("sha256:{:x}", Sha256::digest(bytes))).unwrap()
}

fn tagged(mut value: Value, tag: &str) -> Sha256Digest {
    value["digest_kind"] = json!(tag);
    digest(&canonicalize_json_value_v1(&value).unwrap())
}
