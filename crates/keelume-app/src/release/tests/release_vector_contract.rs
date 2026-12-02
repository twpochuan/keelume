use keelume_engine::{
    ReleaseBlockReasonV1, ReleaseErrorCodeV1, ReleaseErrorObjectV1, ReleaseErrorV1,
    ReleaseEvidenceStatusV1, ReleaseHumanApprovalV1, ReleaseReconcileRequestV1,
    ReleaseReviewConfirmationV1,
};
use keelume_model::{
    ActorId, ActorRef, AttemptId, EvidenceId, PlanId, PlanRef, ProjectId, RequirementId, Revision,
    Sha256Digest, ValidatedText, VerificationId, WorkPackageId,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const BASIS_PREIMAGE: &str = r#"{"algorithm":"keelume-release-basis-root-v1","capabilities":[{"row_root":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","work_package_id":"T-001"}],"requirements":[{"requirement_id":"R-001","row_root":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}],"target_active_root":"sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"}"#;
const REVIEW_PREIMAGE: &str = r#"{"actor":{"agent_id":"reviewer-1","session_id":"session-r"},"algorithm":"keelume-release-review-confirmation-root-v1","observed_snapshot_root":"sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee","release_basis_root":"sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd","schema_version":1,"statement":"Reviewed semantic release basis"}"#;
const CAPABILITY_MISSING_WIRE: &str = r#"{"active_plan_blocker_roots":[],"active_work_package_blocker_roots":[],"behavior_evidence_roots":[],"block_reasons":["capability_missing"],"dependency_ready":false,"dependency_work_package_ids":[],"effective_row_root":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","release_eligible":false,"row_root":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","source":null,"test_evidence_roots":[],"verification_rows":[],"work_package_id":"T-001"}"#;
const REQUIREMENT_MISSING_SOURCE_WIRE: &str = r#"{"acceptance_ids":["AC-001"],"behavior_evidence_roots":[],"block_reasons":["capability_missing"],"capability_row_root":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","kind":"governance","owner_work_package_id":"T-001","release_eligible":false,"requirement_id":"R-001","row_root":"sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","source_root":null,"test_evidence_roots":[],"title":"Requirement","verification_ids":["V-001"]}"#;
const SOURCE_PROOF_WIRE: &str = r#"{"accepted_record_root":"sha256:1111111111111111111111111111111111111111111111111111111111111111","attempt_id":"ATTEMPT-1","attempt_readiness_root":"sha256:2222222222222222222222222222222222222222222222222222222222222222","effective_mode":"direct","effective_work_package_spec_root":"sha256:3333333333333333333333333333333333333333333333333333333333333333","fixed_diff_root":"sha256:4444444444444444444444444444444444444444444444444444444444444444","implementation_commit":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","pass_review_root":"sha256:5555555555555555555555555555555555555555555555555555555555555555","source_root":"sha256:6666666666666666666666666666666666666666666666666666666666666666","work_package_id":"T-001","work_package_spec_ref":{"revision":1,"work_package_id":"T-001"},"work_package_spec_semantic_digest":"sha256:7777777777777777777777777777777777777777777777777777777777777777"}"#;
const STATE_EMPTY_WIRE: &str = r#"{"project_id":"P-1","record_roots":[],"records":[],"schema_version":1,"state_root":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#;
const HISTORY_EMPTY_WIRE: &str = r#"{"history_root":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","project_id":"P-1","record_roots":[],"records":[],"schema_version":1}"#;
const SNAPSHOT_EMPTY_WIRE: &str = r#"{"attempt_state_root":"sha256:1111111111111111111111111111111111111111111111111111111111111111","authority_last_event_digest":"sha256:2222222222222222222222222222222222222222222222222222222222222222","authority_last_sequence":9,"capability_rows":[],"effective_projection_root":"sha256:3333333333333333333333333333333333333333333333333333333333333333","evidence_state_root":"sha256:4444444444444444444444444444444444444444444444444444444444444444","project_id":"P-1","ready_for_reconciliation":false,"release_basis_root":"sha256:5555555555555555555555555555555555555555555555555555555555555555","requirement_rows":[],"schema_version":1,"snapshot_root":"sha256:6666666666666666666666666666666666666666666666666666666666666666","target_active_root":"sha256:7777777777777777777777777777777777777777777777777777777777777777","target_plan_ref":{"plan_id":"PLAN-1","revision":1}}"#;
const CURRENT_EMPTY_WIRE: &str = r#"{"current_root":"sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","current_snapshot":{"attempt_state_root":"sha256:1111111111111111111111111111111111111111111111111111111111111111","authority_last_event_digest":"sha256:2222222222222222222222222222222222222222222222222222222222222222","authority_last_sequence":9,"capability_rows":[],"effective_projection_root":"sha256:3333333333333333333333333333333333333333333333333333333333333333","evidence_state_root":"sha256:4444444444444444444444444444444444444444444444444444444444444444","project_id":"P-1","ready_for_reconciliation":false,"release_basis_root":"sha256:5555555555555555555555555555555555555555555555555555555555555555","requirement_rows":[],"schema_version":1,"snapshot_root":"sha256:6666666666666666666666666666666666666666666666666666666666666666","target_active_root":"sha256:7777777777777777777777777777777777777777777777777777777777777777","target_plan_ref":{"plan_id":"PLAN-1","revision":1}},"latest_record":null,"project_id":"P-1","schema_version":1,"semantic_current":false}"#;
const RECEIPT_WIRE: &str = r#"{"event_digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","event_sequence":7,"human_approval_root":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","project_id":"P-1","record_root":"sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","release_basis_root":"sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd","request_digest":"sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee","resulting_state_root":"sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff","review_confirmation_root":"sha256:1111111111111111111111111111111111111111111111111111111111111111","schema_version":1,"snapshot_root":"sha256:2222222222222222222222222222222222222222222222222222222222222222","target_plan_ref":{"plan_id":"PLAN-1","revision":1}}"#;
const ERROR_WIRE: &str = r#"{"code":"release_incomplete","detail":"release_incomplete","object":{"kind":"requirement","requirement_id":"R-001"},"schema_version":1}"#;
const EMPTY_PLAN_ERROR_WIRE: &str = r#"{"code":"release_incomplete","detail":"release_incomplete","object":{"kind":"project","project_id":"P-1"},"schema_version":1}"#;

#[test]
fn spec_literals_are_canonical() {
    for literal in [
        BASIS_PREIMAGE,
        REVIEW_PREIMAGE,
        CAPABILITY_MISSING_WIRE,
        REQUIREMENT_MISSING_SOURCE_WIRE,
        SOURCE_PROOF_WIRE,
        STATE_EMPTY_WIRE,
        HISTORY_EMPTY_WIRE,
        SNAPSHOT_EMPTY_WIRE,
        CURRENT_EMPTY_WIRE,
        RECEIPT_WIRE,
        ERROR_WIRE,
        EMPTY_PLAN_ERROR_WIRE,
    ] {
        let value: Value = serde_json::from_str(literal).unwrap();
        assert_eq!(canonical(&value), literal.as_bytes());
    }

    for (name, preimage, expected) in root_vectors() {
        let actual = format!("sha256:{:x}", Sha256::digest(canonical(&preimage)));
        assert_eq!(actual, expected, "{name}");
    }
}

#[test]
fn closed_inventories() {
    assert_eq!(
        [
            ReleaseBlockReasonV1::CapabilityMissing,
            ReleaseBlockReasonV1::CapabilityBlocked,
            ReleaseBlockReasonV1::DependencyNotReady,
            ReleaseBlockReasonV1::AcceptedIdentityMismatch,
            ReleaseBlockReasonV1::VerificationEvidenceMissing,
            ReleaseBlockReasonV1::VerificationEvidenceRejected,
            ReleaseBlockReasonV1::MissingTestEvidence,
            ReleaseBlockReasonV1::MissingBehaviorEvidence,
        ]
        .map(|value| serde_json::to_value(value).unwrap()),
        [
            "capability_missing",
            "capability_blocked",
            "dependency_not_ready",
            "accepted_identity_mismatch",
            "verification_evidence_missing",
            "verification_evidence_rejected",
            "missing_test_evidence",
            "missing_behavior_evidence",
        ]
        .map(Value::from)
    );
    assert_eq!(
        [
            ReleaseEvidenceStatusV1::Proven,
            ReleaseEvidenceStatusV1::Missing,
            ReleaseEvidenceStatusV1::Rejected,
        ]
        .map(|value| serde_json::to_value(value).unwrap()),
        ["proven", "missing", "rejected"].map(Value::from)
    );
}

#[test]
fn strict_inputs_and_input_roots() {
    let review_json = REVIEW_PREIMAGE.replace(
        r#""algorithm":"keelume-release-review-confirmation-root-v1","#,
        "",
    );
    let review: ReleaseReviewConfirmationV1 = serde_json::from_str(&review_json).unwrap();
    assert_eq!(
        review.root().unwrap().as_str(),
        "sha256:80806a6669c5fb77c34189b8e5fac08a6a6456fb4e93ae8788a5ee8461ccf589"
    );
    assert_eq!(
        review.root().unwrap().as_str(),
        independent_digest(REVIEW_PREIMAGE)
    );

    let human = ReleaseHumanApprovalV1 {
        schema_version: 1,
        actor: actor("session-h", None),
        observed_snapshot_root: digest('a'),
        release_basis_root: review.release_basis_root.clone(),
        review_confirmation_root: review.root().unwrap(),
        statement: ValidatedText::new("Approve release").unwrap(),
    };
    let request = ReleaseReconcileRequestV1 {
        command_intent_digest: None,
        schema_version: 1,
        project_id: ProjectId::new("P-1").unwrap(),
        expected_release_state_root: digest('b'),
        release_basis_root: review.release_basis_root.clone(),
        review: review.clone(),
        human_approval: human.clone(),
    };
    assert_eq!(
        review.root().unwrap().as_str(),
        root_from_serialized(&review, "keelume-release-review-confirmation-root-v1", &[])
    );
    assert_eq!(
        human.root().unwrap().as_str(),
        root_from_serialized(&human, "keelume-release-human-approval-root-v1", &[])
    );
    assert_eq!(
        request.root().unwrap().as_str(),
        root_from_serialized(&request, "keelume-release-reconcile-request-root-v1", &[])
    );

    let encoded = serde_json::to_string(&request).unwrap();
    assert_eq!(
        serde_json::from_str::<ReleaseReconcileRequestV1>(&encoded).unwrap(),
        request
    );
    let reordered = json!({
        "human_approval": human,
        "review": review,
        "release_basis_root": digest('d'),
        "expected_release_state_root": digest('b'),
        "project_id": "P-1",
        "schema_version": 1,
    });
    assert!(serde_json::from_value::<ReleaseReconcileRequestV1>(reordered).is_ok());

    for mutation in [
        encoded.replace("\"schema_version\":1", "\"schema_version\":2"),
        encoded.replacen("\"schema_version\":1", "\"schema_version\":0", 1),
        encoded.replace("sha256:eeeeeeee", "SHA256:EEEEEEEE"),
        encoded.replace(
            &format!("sha256:{}", "a".repeat(64)),
            &format!("sha256:{}", "a".repeat(63)),
        ),
        encoded.replace(
            &format!("sha256:{}", "b".repeat(64)),
            &format!("sha256:{}", "b".repeat(65)),
        ),
        encoded.replace("\"statement\":", "\"extra\":true,\"statement\":"),
        encoded.replace(",\"agent_id\":null", ""),
    ] {
        assert!(
            serde_json::from_str::<ReleaseReconcileRequestV1>(&mutation).is_err(),
            "unexpectedly accepted {mutation}"
        );
    }
}

#[test]
fn error_wires() {
    let project = ProjectId::new("P-1").unwrap();
    let plan = PlanRef {
        plan_id: PlanId::new("PLAN-1").unwrap(),
        revision: Revision::new(1).unwrap(),
    };
    let actor = actor("session-error", Some("agent-error"));
    let cases = vec![
        (ReleaseErrorCodeV1::CanonicalizationFailure, None),
        (ReleaseErrorCodeV1::InvalidEvent, store_object()),
        (ReleaseErrorCodeV1::StoreUnavailable, store_object()),
        (ReleaseErrorCodeV1::WorkspaceMismatch, workspace_object()),
        (ReleaseErrorCodeV1::WorkspaceChanged, workspace_object()),
        (
            ReleaseErrorCodeV1::UpstreamAuthority,
            Some(ReleaseErrorObjectV1::WorkPackage {
                work_package_id: WorkPackageId::new("T-001").unwrap(),
            }),
        ),
        (
            ReleaseErrorCodeV1::NoCurrentSelection,
            Some(ReleaseErrorObjectV1::Project {
                project_id: project.clone(),
            }),
        ),
        (ReleaseErrorCodeV1::SnapshotChanged, store_object()),
        (
            ReleaseErrorCodeV1::ReleaseIncomplete,
            Some(ReleaseErrorObjectV1::Requirement {
                requirement_id: RequirementId::new("R-001").unwrap(),
            }),
        ),
        (
            ReleaseErrorCodeV1::StaleState,
            Some(ReleaseErrorObjectV1::Project {
                project_id: project.clone(),
            }),
        ),
        (
            ReleaseErrorCodeV1::StaleBasis,
            Some(ReleaseErrorObjectV1::Snapshot {
                snapshot_root: digest('8'),
            }),
        ),
        (
            ReleaseErrorCodeV1::ReviewerNotFresh,
            Some(ReleaseErrorObjectV1::Actor {
                actor: actor.clone(),
            }),
        ),
        (
            ReleaseErrorCodeV1::ReviewConfirmationMismatch,
            Some(ReleaseErrorObjectV1::Actor {
                actor: actor.clone(),
            }),
        ),
        (
            ReleaseErrorCodeV1::HumanApprovalMismatch,
            Some(ReleaseErrorObjectV1::Actor { actor }),
        ),
        (
            ReleaseErrorCodeV1::OperationConflict,
            Some(ReleaseErrorObjectV1::Operation {
                operation_id: digest('9'),
            }),
        ),
        (ReleaseErrorCodeV1::StatsOverflow, None),
    ];
    for (code, object) in cases {
        let error = ReleaseErrorV1 {
            schema_version: 1,
            code,
            object,
            detail: code.as_str().to_owned(),
        };
        let value = serde_json::to_value(&error).unwrap();
        assert_eq!(value["schema_version"], 1);
        assert_eq!(value["code"], code.as_str());
        assert_eq!(value["detail"], code.as_str());
        assert_eq!(error.to_canonical_json_v1().unwrap(), canonical(&value));
    }
    let error = ReleaseErrorV1 {
        schema_version: 1,
        code: ReleaseErrorCodeV1::ReleaseIncomplete,
        object: Some(ReleaseErrorObjectV1::Requirement {
            requirement_id: RequirementId::new("R-001").unwrap(),
        }),
        detail: "release_incomplete".to_owned(),
    };
    assert_eq!(error.to_canonical_json_v1().unwrap(), ERROR_WIRE.as_bytes());
    let empty = ReleaseErrorV1 {
        schema_version: 1,
        code: ReleaseErrorCodeV1::ReleaseIncomplete,
        object: Some(ReleaseErrorObjectV1::Project {
            project_id: project,
        }),
        detail: "release_incomplete".to_owned(),
    };
    assert_eq!(
        empty.to_canonical_json_v1().unwrap(),
        EMPTY_PLAN_ERROR_WIRE.as_bytes()
    );
    let _all_object_kinds = [
        serde_json::to_value(ReleaseErrorObjectV1::Plan { plan_ref: plan }).unwrap(),
        serde_json::to_value(ReleaseErrorObjectV1::Verification {
            verification_id: VerificationId::new("V-001").unwrap(),
        })
        .unwrap(),
        serde_json::to_value(ReleaseErrorObjectV1::Attempt {
            attempt_id: AttemptId::new("ATTEMPT-1").unwrap(),
        })
        .unwrap(),
        serde_json::to_value(ReleaseErrorObjectV1::Evidence {
            evidence_id: EvidenceId::new("E-001").unwrap(),
        })
        .unwrap(),
    ];
}

fn root_vectors() -> Vec<(&'static str, Value, &'static str)> {
    let source: Value = serde_json::from_str(SOURCE_PROOF_WIRE).unwrap();
    let capability: Value = serde_json::from_str(CAPABILITY_MISSING_WIRE).unwrap();
    let requirement: Value = serde_json::from_str(REQUIREMENT_MISSING_SOURCE_WIRE).unwrap();
    let snapshot: Value = serde_json::from_str(SNAPSHOT_EMPTY_WIRE).unwrap();
    let review: Value = serde_json::from_str(REVIEW_PREIMAGE).unwrap();
    let human = json!({
        "schema_version": 1,
        "actor": {"session_id": "session-h", "agent_id": null},
        "observed_snapshot_root": digest('a'),
        "release_basis_root": digest('d'),
        "review_confirmation_root": digest('e'),
        "statement": "Approve exact release basis",
    });
    let request = json!({
        "schema_version": 1,
        "project_id": "P-1",
        "expected_release_state_root": digest('b'),
        "release_basis_root": digest('d'),
        "review": without_algorithm(review.clone()),
        "human_approval": human.clone(),
    });
    let record = json!({
        "schema_version": 1,
        "snapshot": snapshot.clone(),
        "request_digest": digest('8'),
        "review": without_algorithm(review),
        "review_confirmation_root": digest('e'),
        "human_approval": human,
        "human_approval_root": digest('9'),
        "record_root": digest('0'),
    });
    let verification = json!({
        "work_package_id": "T-001", "verification_id": "V-001", "acceptance_ids": ["AC-001"],
        "tier": "targeted", "obligation_root": null, "evidence_status": "missing",
        "evidence_class": null, "evidence_record_root": null, "evidence_manifest_root": null,
        "block_reason": "verification_evidence_missing", "row_root": digest('8'),
    });
    let state = json!({"project_id": "P-1", "record_roots": [digest('1')]});
    let current = json!({
        "project_id": "P-1", "latest_record_root": digest('1'),
        "current_snapshot_root": digest('2'), "current_release_basis_root": digest('3'),
        "semantic_current": true,
    });
    let payload = json!({
        "record_root": digest('1'), "previous_state_root": digest('2'),
        "resulting_state_root": digest('3'),
    });
    vec![
        vector(
            "source",
            source,
            "keelume-release-source-proof-root-v1",
            &["source_root"],
            "sha256:adab9a1cdafd8eb97ca0b1de03ff5ab527a33610fe31f5ed0df3c1d0e57f8b8e",
        ),
        vector(
            "verification",
            verification,
            "keelume-release-verification-row-root-v1",
            &["row_root"],
            "sha256:48c74392be8ac79b8c6567c97bb723f09ae53a85a161489850625a49efbd4f8c",
        ),
        vector(
            "capability",
            capability,
            "keelume-release-capability-row-root-v1",
            &["row_root"],
            "sha256:0c60486d3c2b6f0d83d0b97322795c2bb85ce6a7ae7f6286a856479c9d58a16d",
        ),
        vector(
            "requirement",
            requirement,
            "keelume-release-requirement-row-root-v1",
            &["row_root"],
            "sha256:9a972a67daad23aa88e352181c96b8330402c3de0be42fc779f795c848d11d58",
        ),
        (
            "basis",
            serde_json::from_str(BASIS_PREIMAGE).unwrap(),
            "sha256:4b2805edbc1030eb1bd5eb0c2819d49858eb30649e05deca056c234607728504",
        ),
        vector(
            "snapshot",
            snapshot,
            "keelume-release-snapshot-root-v1",
            &["snapshot_root"],
            "sha256:8d479f63a0ae62d2205933b8845a1885842b2f55842f73c298f079ffaf336d3c",
        ),
        (
            "review",
            serde_json::from_str(REVIEW_PREIMAGE).unwrap(),
            "sha256:80806a6669c5fb77c34189b8e5fac08a6a6456fb4e93ae8788a5ee8461ccf589",
        ),
        vector(
            "human",
            request["human_approval"].clone(),
            "keelume-release-human-approval-root-v1",
            &[],
            "sha256:da267ffe7fa6dd8ca23548e6dbb1e596b01189bd7892eeb0b950e1cab76a7b82",
        ),
        vector(
            "request",
            request,
            "keelume-release-reconcile-request-root-v1",
            &[],
            "sha256:ba8237ce0b39bea24e53304ebb008c4cfe3392b9ae70b6ce510e0d4cf81f64d9",
        ),
        vector(
            "record",
            record,
            "keelume-release-record-root-v1",
            &["record_root"],
            "sha256:a7142619bc263d7dcbe59b9f087d31b3a4a8b46344502cb86ef444c365df6a6c",
        ),
        vector(
            "state",
            state.clone(),
            "keelume-release-state-root-v1",
            &[],
            "sha256:ecb7aee886b66da720aa036aa0771f7571564a83e87b65a0098419051d621181",
        ),
        vector(
            "history",
            state,
            "keelume-release-history-root-v1",
            &[],
            "sha256:d6e3d362c1d7b4ff6e944e59482b7f57b86e132973aebf3e8c7a5e91f3025602",
        ),
        vector(
            "current",
            current,
            "keelume-release-current-root-v1",
            &[],
            "sha256:a9eb12d4bdf0098eccf7ce0bd75f5c52d5ec995422a650c0c5ff757d786bf761",
        ),
        vector(
            "payload",
            payload,
            "keelume-release-event-payload-root-v1",
            &[],
            "sha256:29c5f6a97dd5c8d8a9c7c485a821bfb90434abd50d6ff300eb129a439794034e",
        ),
    ]
}

fn vector(
    name: &'static str,
    mut value: Value,
    algorithm: &str,
    omit: &[&str],
    expected: &'static str,
) -> (&'static str, Value, &'static str) {
    let object = value.as_object_mut().unwrap();
    for field in omit {
        object.remove(*field);
    }
    object.insert("algorithm".to_owned(), Value::String(algorithm.to_owned()));
    (name, value, expected)
}

fn without_algorithm(mut value: Value) -> Value {
    value.as_object_mut().unwrap().remove("algorithm");
    value
}

fn root_from_serialized<T: serde::Serialize>(value: &T, algorithm: &str, omit: &[&str]) -> String {
    algorithm_root(&serde_json::to_value(value).unwrap(), algorithm, omit)
}

fn algorithm_root(value: &Value, algorithm: &str, omit: &[&str]) -> String {
    let mut value = value.clone();
    let object = value.as_object_mut().unwrap();
    for field in omit {
        object.remove(*field);
    }
    object.insert("algorithm".to_owned(), Value::String(algorithm.to_owned()));
    format!("sha256:{:x}", Sha256::digest(canonical(&value)))
}

fn independent_digest(canonical_preimage: &str) -> &'static str {
    Box::leak(
        format!("sha256:{:x}", Sha256::digest(canonical_preimage.as_bytes())).into_boxed_str(),
    )
}

fn canonical(value: &Value) -> Vec<u8> {
    let mut output = Vec::new();
    write_canonical(value, &mut output);
    output
}

fn write_canonical(value: &Value, output: &mut Vec<u8>) {
    match value {
        Value::Null => output.extend_from_slice(b"null"),
        Value::Bool(value) => output.extend_from_slice(if *value { b"true" } else { b"false" }),
        Value::Number(value) => output.extend_from_slice(value.to_string().as_bytes()),
        Value::String(value) => output.extend(serde_json::to_vec(value).unwrap()),
        Value::Array(values) => {
            output.push(b'[');
            for (index, value) in values.iter().enumerate() {
                if index > 0 {
                    output.push(b',');
                }
                write_canonical(value, output);
            }
            output.push(b']');
        }
        Value::Object(values) => {
            output.push(b'{');
            let mut keys = values.keys().collect::<Vec<_>>();
            keys.sort_by(|left, right| left.as_bytes().cmp(right.as_bytes()));
            for (index, key) in keys.into_iter().enumerate() {
                if index > 0 {
                    output.push(b',');
                }
                output.extend(serde_json::to_vec(key).unwrap());
                output.push(b':');
                write_canonical(&values[key], output);
            }
            output.push(b'}');
        }
    }
}

fn store_object() -> Option<ReleaseErrorObjectV1> {
    Some(ReleaseErrorObjectV1::Store {
        name: "release_store".to_owned(),
    })
}

fn workspace_object() -> Option<ReleaseErrorObjectV1> {
    Some(ReleaseErrorObjectV1::Workspace {
        name: "implementation_workspace".to_owned(),
    })
}

fn actor(session: &str, agent: Option<&str>) -> ActorRef {
    ActorRef {
        session_id: ActorId::new(session).unwrap(),
        agent_id: agent.map(|value| ActorId::new(value).unwrap()),
    }
}

fn digest(value: char) -> Sha256Digest {
    Sha256Digest::new(format!("sha256:{}", value.to_string().repeat(64))).unwrap()
}
