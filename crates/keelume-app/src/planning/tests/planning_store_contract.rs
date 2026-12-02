// NG fixture adaptation: literal DeclaredRef values label raw Store test inputs,
// not owner provenance. Original owner/replay/success and cost assertions remain
// pending NG-002/NG-003; an unsupported refusal is not their successful result.

use crate::test_support::planning as support;

use std::{fs, io::Write};

use crate::planning::service::PlanningService;
use keelume_engine::{Compiler, PlanningErrorCode};
use keelume_model::canonical::{CanonicalJson, CanonicalPayload};
use keelume_model::declaration::DeclarationPayload;
use keelume_store::{Store, StoreRoot, artifact::ArtifactDraft, ledger::EventDraft};
use serde_json::{Value, json};

#[test]
fn planning_select_and_revise_request_wire_vectors() {
    assert_eq!(
        support::digest_bytes(SELECT_REQUEST_PREIMAGE).as_str(),
        "sha256:bb658b7fb59da7d76425c506a714808926c40bd3f582281af69ab64ddfe3c085"
    );
    assert_eq!(
        support::digest_bytes(REVISE_REQUEST_PREIMAGE).as_str(),
        "sha256:c3936c97cc68135b66409d034edab6e85bc5afdee85682560bbb296817f00e3d"
    );

    let select_value: Value = serde_json::from_slice(SELECT_REQUEST_PREIMAGE).unwrap();
    let revise_value: Value = serde_json::from_slice(REVISE_REQUEST_PREIMAGE).unwrap();
    for mutated in mutate_select_fields(select_value) {
        let bytes = keelume_model::canonicalize_json_value_v1(&mutated).unwrap();
        assert_ne!(
            support::digest_bytes(&bytes),
            support::digest_bytes(SELECT_REQUEST_PREIMAGE)
        );
    }
    for mutated in mutate_revise_fields(revise_value) {
        let bytes = keelume_model::canonicalize_json_value_v1(&mutated).unwrap();
        assert_ne!(
            support::digest_bytes(&bytes),
            support::digest_bytes(REVISE_REQUEST_PREIMAGE)
        );
    }
}

#[test]
fn unknown_planning_action_is_rejected_during_replay() {
    let mut unknown = support::Fixture::new();
    unknown
        .store
        .append_event(
            &mut unknown.lease,
            EventDraft {
                protocol: keelume_model::NG_PROTOCOL.to_owned(),
                generation_id: unknown.store.generation_id().clone(),
                operation_id: support::digest_number(100),
                actor: keelume_model::DeclaredRef::new("app-owner-test-observation").unwrap(),
                action: support::text("keelume.planning.future.v1"),
                subjects: vec![],
                artifacts: vec![],
                payload: CanonicalPayload::new(b"{}".to_vec()).unwrap(),
            },
        )
        .unwrap();
    assert_eq!(
        PlanningService::load(&unknown.store).unwrap_err().code(),
        PlanningErrorCode::UnknownPlanningAction.as_str()
    );
}

#[test]
fn planning_replay_ignores_artifact_orphans_and_rejects_partial_tails() {
    let mut orphan = support::Fixture::new();
    let before = orphan.state();
    orphan
        .store
        .append_event(
            &mut orphan.lease,
            EventDraft {
                protocol: keelume_model::NG_PROTOCOL.to_owned(),
                generation_id: orphan.store.generation_id().clone(),
                operation_id: support::digest_number(102),
                actor: keelume_model::DeclaredRef::new("app-owner-test-observation").unwrap(),
                action: support::text("fixture.unrelated.v1"),
                subjects: vec![],
                artifacts: vec![],
                payload: CanonicalPayload::new(b"{}".to_vec()).unwrap(),
            },
        )
        .unwrap();
    assert_eq!(PlanningService::load(&orphan.store).unwrap(), before);
    let survey = support::survey("ORPHAN", 1, "Unreferenced", vec![]);
    let declaration = DeclarationPayload::Survey(survey);
    let semantic = Compiler::semantic_projection(&declaration).unwrap();
    orphan
        .store
        .publish_artifact(
            &mut orphan.lease,
            ArtifactDraft {
                protocol: keelume_model::NG_PROTOCOL.to_owned(),
                generation_id: orphan.store.generation_id().clone(),
                work_package_candidate_publication: None,
                plan_candidate_publication: None,
                project_init: None,
                payload: declaration,
                semantic_json: CanonicalJson::new(semantic).unwrap(),
                markdown_body: "# Orphan\n".into(),
            },
        )
        .unwrap();
    assert_eq!(PlanningService::load(&orphan.store).unwrap(), before);
    assert_eq!(
        orphan
            .store
            .inspect()
            .unwrap()
            .authority
            .orphan_artifacts
            .len(),
        1
    );
    fs::write(
        orphan.root.join(".keelume/.runtime/index.json"),
        b"corrupt cache",
    )
    .unwrap();
    assert_eq!(PlanningService::load(&orphan.store).unwrap(), before);

    let root = orphan.root.clone();
    drop(orphan.lease);
    let reopened = Store::open(StoreRoot::new(root.clone())).unwrap();
    assert_eq!(PlanningService::load(&reopened).unwrap(), before);
    let mut ledger = fs::OpenOptions::new()
        .append(true)
        .open(root.join(".keelume/events.jsonl"))
        .unwrap();
    ledger.write_all(b"{\"partial\":").unwrap();
    ledger.sync_all().unwrap();
    assert!(matches!(
        PlanningService::load(&reopened).unwrap_err().code(),
        "store"
    ));
}

fn mutate_select_fields(value: Value) -> Vec<Value> {
    let mut values = Vec::new();
    let mut previous = value.clone();
    previous["command"]["previous_selection"] = json!({"plan_id":"P","revision":1});
    values.push(previous);
    let mut selected = value.clone();
    selected["command"]["selected_plan"]["revision"] = json!(3);
    values.push(selected);
    mutate_common_fields(value, &mut values);
    values
}

fn mutate_revise_fields(value: Value) -> Vec<Value> {
    let mut values = Vec::new();
    for (field, replacement) in [
        ("changes_requested_review_root", support::digest_digit('5')),
        ("finding_batch_root", support::digest_digit('5')),
        ("previous_semantic_digest", support::digest_digit('5')),
        ("replacement_semantic_digest", support::digest_digit('5')),
        ("workspace_binding_digest", support::digest_digit('5')),
    ] {
        let mut mutated = value.clone();
        mutated["command"]["authorization"][field] = json!(replacement);
        values.push(mutated);
    }
    let mut previous = value.clone();
    previous["command"]["authorization"]["previous_frozen"]["revision"] = json!(1);
    values.push(previous);
    let mut candidate = value.clone();
    candidate["command"]["candidate"]["goal"] = json!("Different");
    values.push(candidate);
    let mut markdown = value.clone();
    markdown["command"]["markdown_body"] = json!("Different\n");
    values.push(markdown);
    mutate_common_fields(value, &mut values);
    values
}

fn mutate_common_fields(value: Value, output: &mut Vec<Value>) {
    let mut actor = value.clone();
    actor["actor"]["session_id"] = json!("session-B");
    output.push(actor);
    let mut confirmation_actor = value.clone();
    confirmation_actor["confirmation"]["actor"]["session_id"] = json!("session-B");
    output.push(confirmation_actor);
    let mut confirmation = value.clone();
    confirmation["confirmation"]["statement"] = json!("Different confirmation");
    output.push(confirmation);
    let mut expected = value.clone();
    expected["expected_root"] = json!(support::digest_digit('2'));
    output.push(expected);
    let mut binding = value;
    binding["workspace_binding_digest"] = json!(support::digest_digit('2'));
    output.push(binding);
}

const SELECT_REQUEST_PREIMAGE: &[u8] = br#"{"actor":{"agent_id":null,"session_id":"session-A"},"algorithm":"keelume-planning-request-v1","command":{"kind":"select_plan","previous_selection":null,"selected_plan":{"plan_id":"P","revision":2}},"confirmation":{"actor":{"agent_id":null,"session_id":"session-A"},"statement":"Select P@2"},"expected_root":"sha256:0000000000000000000000000000000000000000000000000000000000000000","workspace_binding_digest":"sha256:1111111111111111111111111111111111111111111111111111111111111111"}"#;

const REVISE_REQUEST_PREIMAGE: &[u8] = br#"{"actor":{"agent_id":null,"session_id":"session-A"},"algorithm":"keelume-planning-request-v1","command":{"authorization":{"changes_requested_review_root":"sha256:2222222222222222222222222222222222222222222222222222222222222222","finding_batch_root":"sha256:3333333333333333333333333333333333333333333333333333333333333333","previous_frozen":{"plan_id":"P","revision":2},"previous_semantic_digest":"sha256:4444444444444444444444444444444444444444444444444444444444444444","replacement_semantic_digest":"sha256:2f3bff177813a55eb60846084be46ad0c91a64c8f6c23b2ae2432ef441a7d670","workspace_binding_digest":"sha256:1111111111111111111111111111111111111111111111111111111111111111"},"candidate":{"assumptions":[],"constraints":[],"execution_dependencies":[],"goal":"Corrected","id":"P","milestones":[],"non_goals":[],"observable_success":[],"project_id":"PROJECT","requirements":[],"revision":3,"schema_version":1,"selected_frontier":[],"sources":[],"state":"frozen","unacceptable_failures":[]},"kind":"revise_frozen_plan","markdown_body":"Corrected plan\n"},"confirmation":{"actor":{"agent_id":null,"session_id":"session-A"},"statement":"Correct P@2"},"expected_root":"sha256:0000000000000000000000000000000000000000000000000000000000000000","workspace_binding_digest":"sha256:1111111111111111111111111111111111111111111111111111111111111111"}"#;
