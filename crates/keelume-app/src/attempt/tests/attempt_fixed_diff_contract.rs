use crate::attempt::service::AttemptService;
use crate::test_support::planning as planning_support;

use keelume_engine::{
    AttemptCommandEnvelopeV1, AttemptCommandV1, AttemptErrorCodeV1, AttemptObjectKeyV1,
};
use keelume_model::{AttemptId, canonicalize_json_value_v1};
use sha2::{Digest, Sha256};

#[test]
fn pre_rename_fixed_diff_and_review_receipt_vectors() {
    const FIXED: &[u8] = b"{\"algorithm\":\"cpb-attempt-fixed-diff-root-v1\",\"attempt_id\":\"A-1\",\"base_commit\":\"0000000000000000000000000000000000000001\",\"changed_paths\":[\"src/lib.rs\"],\"implementation_commit\":\"0000000000000000000000000000000000000002\",\"plan_ref\":{\"plan_id\":\"P\",\"revision\":1},\"project_id\":\"PJT\",\"task_spec_readiness_root\":\"sha256:0000000000000000000000000000000000000000000000000000000000000000\",\"task_spec_ref\":{\"revision\":1,\"task_id\":\"T\"},\"workspace_receipt_root\":\"sha256:0000000000000000000000000000000000000000000000000000000000000000\"}";
    const REVIEW: &[u8] = b"{\"algorithm\":\"cpb-attempt-review-receipt-root-v1\",\"attempt_id\":\"A-1\",\"fixed_diff_root\":\"sha256:2833428c2dc00f6da35f498f36a70c5666737f9d127dde5febacea18390e6688\",\"reviewer\":{\"agent_id\":null,\"session_id\":\"REV\"},\"sequence\":1,\"summary\":\"pass\",\"verdict\":\"pass\"}";
    assert_eq!(
        format!("sha256:{:x}", Sha256::digest(FIXED)),
        "sha256:2833428c2dc00f6da35f498f36a70c5666737f9d127dde5febacea18390e6688"
    );
    assert_eq!(
        format!("sha256:{:x}", Sha256::digest(REVIEW)),
        "sha256:b10e7ce56458a2296a8d1993c1c1d10c8347ecea2748dd042467e3a560740cda"
    );
}

#[test]
fn fixed_diff_and_review_receipt_v1_vectors() {
    let literal = serde_json::json!({
        "algorithm": "keelume-attempt-fixed-diff-root-v1",
        "attempt_id": "A-1",
        "project_id": "PJT",
        "plan_ref": {"plan_id": "P", "revision": 1},
        "work_package_spec_ref": {"work_package_id": "T", "revision": 1},
        "work_package_spec_readiness_root": format!("sha256:{}", "0".repeat(64)),
        "workspace_receipt_root": format!("sha256:{}", "0".repeat(64)),
        "base_commit": "0000000000000000000000000000000000000001",
        "implementation_commit": "0000000000000000000000000000000000000002",
        "changed_paths": ["src/lib.rs"],
    });
    let bytes = canonicalize_json_value_v1(&literal).unwrap();
    assert_eq!(
        String::from_utf8(bytes.clone()).unwrap(),
        "{\"algorithm\":\"keelume-attempt-fixed-diff-root-v1\",\"attempt_id\":\"A-1\",\"base_commit\":\"0000000000000000000000000000000000000001\",\"changed_paths\":[\"src/lib.rs\"],\"implementation_commit\":\"0000000000000000000000000000000000000002\",\"plan_ref\":{\"plan_id\":\"P\",\"revision\":1},\"project_id\":\"PJT\",\"work_package_spec_readiness_root\":\"sha256:0000000000000000000000000000000000000000000000000000000000000000\",\"work_package_spec_ref\":{\"revision\":1,\"work_package_id\":\"T\"},\"workspace_receipt_root\":\"sha256:0000000000000000000000000000000000000000000000000000000000000000\"}"
    );
    assert_eq!(
        format!("sha256:{:x}", Sha256::digest(&bytes)),
        "sha256:16dc5bbe04640b0399edf4234a319638dde84e84c1773840b58d595da27ec14d"
    );
    let review_literal = serde_json::json!({
        "algorithm": "keelume-attempt-review-receipt-root-v1",
        "attempt_id": "A-1",
        "sequence": 1,
        "reviewer": {"session_id": "REV", "agent_id": null},
        "verdict": "pass",
        "fixed_diff_root": "sha256:16dc5bbe04640b0399edf4234a319638dde84e84c1773840b58d595da27ec14d",
        "summary": "pass",
    });
    let review_bytes = canonicalize_json_value_v1(&review_literal).unwrap();
    assert_eq!(
        String::from_utf8(review_bytes.clone()).unwrap(),
        "{\"algorithm\":\"keelume-attempt-review-receipt-root-v1\",\"attempt_id\":\"A-1\",\"fixed_diff_root\":\"sha256:16dc5bbe04640b0399edf4234a319638dde84e84c1773840b58d595da27ec14d\",\"reviewer\":{\"agent_id\":null,\"session_id\":\"REV\"},\"sequence\":1,\"summary\":\"pass\",\"verdict\":\"pass\"}"
    );
    assert_eq!(
        format!("sha256:{:x}", Sha256::digest(&review_bytes)),
        "sha256:8e8f4a1c4217073291811d72f136e457905d4cf85bcfb1790be9a74b11dd3af7"
    );
}

#[test]
fn missing_attempt_submit_has_no_receipt_or_append() {
    let fixture = planning_support::Fixture::new();
    let initial = AttemptService::load(&fixture.store, &fixture.authority).unwrap();
    let attempt_id = AttemptId::new("MISSING").unwrap();
    let source = fixture.store.acquire_read().unwrap();
    let replay = keelume_engine::attempt::replay::AttemptReplayV1::replay(
        planning_support::project_id(),
        &source.snapshot().events,
    )
    .unwrap();
    let keelume_engine::attempt::command::AttemptCommandOpeningV1::Missing(prepared) = replay
        .open_command(AttemptCommandEnvelopeV1 {
            modern: None,
            operation_id: planning_support::digest_number(81_001),
            actor: fixture.actor.clone(),
            expected_state_root: initial.state_root().clone(),
            command: AttemptCommandV1::Submit {
                attempt_id: attempt_id.clone(),
            },
        })
        .unwrap()
    else {
        panic!("unused operation must open as Missing");
    };
    let error = prepared.current_record().unwrap_err();
    assert_eq!(error.code, AttemptErrorCodeV1::IllegalTransition);
    assert_eq!(
        error.object,
        Some(AttemptObjectKeyV1::Attempt(Some(attempt_id)))
    );
    // Exercise the ordinary writer on a publicly initialized generation. A real
    // Store cut before and after the refusal checks that no receipt was appended.
    let repo = tempfile::tempdir().unwrap();
    planning_support::init_repo(repo.path());
    let roots = crate::OpenRequest {
        canonical_root: repo.path().to_owned(),
        implementation_root: repo.path().to_owned(),
    };
    let init = serde_json::json!({
        "protocol":keelume_model::NG_PROTOCOL,"schema_version":2,"generation_id":null,
        "operation_epoch":null,"operation_id":planning_support::digest_number(81002),
        "project":{"schema_version":1,"id":"PROJECT","name":"Missing Attempt"},
        "actor_reference":"worker","markdown_body":"# Missing Attempt\n","provenance":[]
    });
    crate::project_bootstrap::initialize(
        roots.clone(),
        crate::project_bootstrap::BootstrapRequest::from_json(&serde_json::to_vec(&init).unwrap())
            .unwrap(),
    )
    .unwrap();
    let open = || crate::planning::service::CurrentPlanSourceV2::acquire_for_read(&roots).unwrap();
    let before = open();
    let cut = before.view.source.cut().clone();
    let owners = before.view.initialized().unwrap();
    let expected = keelume_engine::attempt::live::AttemptCurrentCutV1::from_roots(
        before.view.source.profile(),
        cut.last_sequence,
        cut.last_digest.clone().unwrap(),
        &owners.roots(),
    )
    .unwrap();
    let untrusted = planning_support::digest_number(81003);
    let request = serde_json::json!({
        "protocol":keelume_model::NG_PROTOCOL,"schema_version":2,"action":"submit",
        "generation_id":before.store.generation_id(),"operation_epoch":owners.bootstrap.operation_epoch(),
        "project_id":"PROJECT","operation_id":planning_support::digest_number(81004),
        "actor_reference":"worker","attempt_id":"MISSING","expected":expected,
        "expected_record_root":untrusted,"expected_binding_root":untrusted,
        "workspace_binding":before.authority.binding(),"statement":"Submit missing Attempt"
    });
    drop(before);
    let refused = crate::attempt::mutation::execute_current_json(
        roots.clone(),
        "submit",
        &serde_json::to_vec(&request).unwrap(),
    )
    .unwrap_err();
    assert_eq!(refused.code(), "unknown_attempt");
    assert_eq!(open().view.source.cut(), &cut);
}
