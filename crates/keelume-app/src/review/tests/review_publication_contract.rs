use crate::planning::service::PlanningService;
use crate::test_support::{planning, review as support};
use keelume_engine::{Compiler, PlanningErrorCode};
use keelume_model::canonical::{CanonicalJson, CanonicalPayload};
use keelume_model::declaration::DeclarationPayload;
use keelume_model::{DeclarationState, ObjectRef, PlanId, PlanRef, Revision};
use keelume_store::{artifact::ArtifactDraft, ledger::EventDraft};
use serde_json::{Value, json};

const REVISE_COMMAND: &str = r#"{"authorization":{"changes_requested_review_root":"sha256:2222222222222222222222222222222222222222222222222222222222222222","finding_batch_root":"sha256:3333333333333333333333333333333333333333333333333333333333333333","previous_frozen":{"plan_id":"P","revision":2},"previous_semantic_digest":"sha256:4444444444444444444444444444444444444444444444444444444444444444","replacement_semantic_digest":"sha256:c6f0b754797b3237075043d4a88f5aa39dfc1d96cd59f0f0ff1feb6571b8dfd3","workspace_binding_digest":"sha256:1111111111111111111111111111111111111111111111111111111111111111"},"candidate":{"assumptions":[],"constraints":[],"execution_dependencies":[],"goal":"Corrected","id":"P","milestones":[],"non_goals":[],"observable_success":[],"project_id":"PROJECT","requirements":[],"revision":3,"schema_version":1,"selected_frontier":[],"sources":[],"state":"frozen","unacceptable_failures":[]},"kind":"revise_frozen_plan","markdown_body":"Corrected plan\n"}"#;
const REVISE_REQUEST: &str = r#"{"actor":{"agent_id":null,"session_id":"session-A"},"algorithm":"keelume-planning-request-v1","command":{"authorization":{"changes_requested_review_root":"sha256:2222222222222222222222222222222222222222222222222222222222222222","finding_batch_root":"sha256:3333333333333333333333333333333333333333333333333333333333333333","previous_frozen":{"plan_id":"P","revision":2},"previous_semantic_digest":"sha256:4444444444444444444444444444444444444444444444444444444444444444","replacement_semantic_digest":"sha256:c6f0b754797b3237075043d4a88f5aa39dfc1d96cd59f0f0ff1feb6571b8dfd3","workspace_binding_digest":"sha256:1111111111111111111111111111111111111111111111111111111111111111"},"candidate":{"assumptions":[],"constraints":[],"execution_dependencies":[],"goal":"Corrected","id":"P","milestones":[],"non_goals":[],"observable_success":[],"project_id":"PROJECT","requirements":[],"revision":3,"schema_version":1,"selected_frontier":[],"sources":[],"state":"frozen","unacceptable_failures":[]},"kind":"revise_frozen_plan","markdown_body":"Corrected plan\n"},"confirmation":{"actor":{"agent_id":null,"session_id":"session-A"},"statement":"Correct P@2"},"expected_root":"sha256:0000000000000000000000000000000000000000000000000000000000000000","workspace_binding_digest":"sha256:1111111111111111111111111111111111111111111111111111111111111111"}"#;
const REVISE_EVENT: &str = r#"{"authorization_workspace_binding_digest":"sha256:1111111111111111111111111111111111111111111111111111111111111111","candidate":{"plan_id":"P","revision":3},"candidate_semantic_digest":"sha256:c6f0b754797b3237075043d4a88f5aa39dfc1d96cd59f0f0ff1feb6571b8dfd3","changes_requested_review_root":"sha256:2222222222222222222222222222222222222222222222222222222222222222","confirmation":{"actor":{"agent_id":null,"session_id":"session-A"},"statement":"Correct P@2"},"expected_planning_root":"sha256:0000000000000000000000000000000000000000000000000000000000000000","finding_batch_root":"sha256:3333333333333333333333333333333333333333333333333333333333333333","previous":{"plan_id":"P","revision":2},"previous_semantic_digest":"sha256:4444444444444444444444444444444444444444444444444444444444444444","request_digest":"sha256:b84d9c0306d79fdde405d858ef7d298f113c89e31b24c98f466aefc9894b3c53","resulting_planning_root":"sha256:0000000000000000000000000000000000000000000000000000000000000000","resulting_selected_plan":null,"schema_version":1,"transition":"revise_frozen","workspace_binding_digest":"sha256:1111111111111111111111111111111111111111111111111111111111111111"}"#;

fn independent_canonical(value: Value) -> Vec<u8> {
    keelume_model::canonicalize_json_value_v1(&value).unwrap()
}

#[test]
fn current_revision_wire_binds_plan_semantics_and_refuses_legacy_replay() {
    let mut fixture = planning::Fixture::new();
    let candidate = planning::plan("P", 3, DeclarationState::Frozen, "Corrected", None, None);
    let markdown = "Corrected plan\n";
    let statement = "Correct P@2";
    let declaration = DeclarationPayload::Plan(candidate.clone());
    let semantic = Compiler::semantic_projection(&declaration).unwrap();
    let artifact = fixture
        .store
        .publish_artifact(
            &mut fixture.lease,
            ArtifactDraft {
                protocol: keelume_model::NG_PROTOCOL.to_owned(),
                generation_id: fixture.store.generation_id().clone(),
                work_package_candidate_publication: None,
                plan_candidate_publication: None,
                project_init: None,
                payload: declaration,
                semantic_json: CanonicalJson::new(semantic).unwrap(),
                markdown_body: markdown.into(),
            },
        )
        .unwrap()
        .artifact_ref()
        .clone();
    let zero = support::digest('0');
    let one = support::digest('1');
    let previous = planning::plan_ref("P", 2);
    let confirmation = json!({
        "actor": planning::actor(),
        "statement": statement,
    });
    let authorization = json!({
        "changes_requested_review_root": support::digest('2'),
        "finding_batch_root": support::digest('3'),
        "previous_frozen": previous,
        "previous_semantic_digest": support::digest('4'),
        "replacement_semantic_digest": artifact.semantic_digest,
        "workspace_binding_digest": one,
    });
    let command = json!({
        "authorization": authorization,
        "candidate": candidate,
        "kind": "revise_frozen_plan",
        "markdown_body": markdown,
    });
    let request = json!({
        "actor": planning::actor(),
        "algorithm": "keelume-planning-request-v1",
        "command": command,
        "confirmation": confirmation,
        "expected_root": zero,
        "workspace_binding_digest": one,
    });
    let mut event = json!({
        "authorization_workspace_binding_digest": one,
        "candidate": PlanRef {
            plan_id: candidate.id.clone(),
            revision: candidate.revision,
        },
        "candidate_semantic_digest": artifact.semantic_digest,
        "confirmation": confirmation,
        "expected_planning_root": zero,
        "previous": previous,
        "request_digest": zero,
        "resulting_planning_root": zero,
        "resulting_selected_plan": null,
        "schema_version": 1,
        "transition": "revise_frozen",
        "workspace_binding_digest": one,
    });
    event["changes_requested_review_root"] = json!(support::digest('2'));
    event["finding_batch_root"] = json!(support::digest('3'));
    event["previous_semantic_digest"] = json!(support::digest('4'));
    let request_bytes = independent_canonical(request);
    event["request_digest"] = json!(planning::digest_bytes(&request_bytes));
    let command_bytes = independent_canonical(command);
    let event_bytes = independent_canonical(event);
    assert_eq!(command_bytes, REVISE_COMMAND.as_bytes());
    assert_eq!(request_bytes, REVISE_REQUEST.as_bytes());
    assert_eq!(event_bytes, REVISE_EVENT.as_bytes());
    fixture
        .store
        .append_event(
            &mut fixture.lease,
            EventDraft {
                protocol: keelume_model::NG_PROTOCOL.to_owned(),
                generation_id: fixture.store.generation_id().clone(),
                operation_id: planning::digest_number(200),
                actor: keelume_model::DeclaredRef::new("app-owner-test-observation").unwrap(),
                action: support::text("keelume.planning.plan.revision_published.v1"),
                subjects: vec![ObjectRef::PlanRevision {
                    plan_id: PlanId::new("P").unwrap(),
                    revision: Revision::new(3).unwrap(),
                }],
                artifacts: vec![artifact],
                payload: CanonicalPayload::new(event_bytes).unwrap(),
            },
        )
        .unwrap();
    let before_load = fixture.durable_manifest();
    let error = PlanningService::load(&fixture.store).unwrap_err();
    assert_eq!(error.code(), PlanningErrorCode::InvalidEvent.as_str());
    assert_eq!(
        serde_json::to_value(error).unwrap()["detail"],
        "not_yet_migrated: Planning event binding belongs to NG-002/NG-003"
    );
    assert_eq!(fixture.durable_manifest(), before_load);
}
