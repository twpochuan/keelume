use keelume_model::{
    ActorId, ActorRef, AttemptId, FindingId, PlanId, PlanRef, ProjectId, Revision, Sha256Digest,
    ValidatedText, WorkPackageId, WorkPackageSpecRef,
};
use serde_json::{Value as JsonValue, json};
use sha2::{Digest, Sha256};

use super::{
    CanonicalCommandIntentV1 as Intent, CanonicalCommandRouteV1 as Route,
    CommandExecutionEnvelopeV1, CommandExecutionFacadeErrorCodeV1 as Code,
    CommandExecutionFacadeErrorV1, CommandExecutionObjectKeyV1 as ObjectKey,
    CommandExecutionService, PlanIndexedFindingIntentV1, PlanPacketDispositionIntentV1,
    ReviewBasisIntentV1,
};
use keelume_engine::{EvidenceRecordRequestV1, PlanningStateRoot, ReleaseReconcileRequestV1};

fn digest(hex: char) -> Sha256Digest {
    Sha256Digest::new(format!("sha256:{}", hex.to_string().repeat(64))).unwrap()
}

fn actor(session: &str) -> ActorRef {
    ActorRef {
        session_id: ActorId::new(session).unwrap(),
        agent_id: None,
    }
}

fn plan(revision: u64) -> PlanRef {
    PlanRef {
        plan_id: PlanId::new("PLAN").unwrap(),
        revision: Revision::new(revision).unwrap(),
    }
}

fn work_package_spec() -> WorkPackageSpecRef {
    WorkPackageSpecRef {
        work_package_id: WorkPackageId::new("TASK-1").unwrap(),
        revision: Revision::new(1).unwrap(),
    }
}

fn text(value: &str) -> ValidatedText {
    ValidatedText::new(value).unwrap()
}

fn envelope(
    operation_id: Sha256Digest,
    route: Route,
    intent: Intent,
) -> CommandExecutionEnvelopeV1 {
    CommandExecutionEnvelopeV1 {
        schema_version: 1,
        project_id: ProjectId::new("CPBN").unwrap(),
        workspace_binding_digest: digest('2'),
        operation_id,
        actor: actor("vector-session"),
        route,
        request_digest: digest('0'),
        intent,
    }
}

fn independent_sha256(bytes: &[u8]) -> String {
    format!("sha256:{:x}", Sha256::digest(bytes))
}

#[test]
fn seal_contract() {
    let expected_routes = [
        "draft_survey_save",
        "draft_plan_save",
        "plan_freeze",
        "plan_revise",
        "plan_approve",
        "plan_select",
        "work_package_save",
        "work_package_freeze",
        "work_package_review_record",
        "work_package_review_correct",
        "work_package_revise",
        "work_package_approve",
        "attempt_start",
        "attempt_checkpoint",
        "attempt_submit",
        "attempt_review",
        "attempt_resume",
        "attempt_abort",
        "finding_record",
        "finding_disposition",
        "finding_reopen",
        "finding_link_corrective",
        "finding_resolve",
        "evidence_record",
        "release_reconcile",
        "attempt_recover",
    ];
    assert_eq!(
        Route::ALL.map(Route::as_str),
        expected_routes,
        "the production route catalog is the closed public V1 contract"
    );

    let planning_literal = r#"{"actor":{"agent_id":null,"session_id":"vector-session"},"algorithm":"keelume-command-execution-request-v1","intent":{"confirmation_statement":"select approved plan","expected_root":"sha256:3333333333333333333333333333333333333333333333333333333333333333","kind":"plan_select","previous_selection":null,"selected_plan":{"plan_id":"PLAN","revision":1}},"operation_id":"sha256:1111111111111111111111111111111111111111111111111111111111111111","project_id":"CPBN","route":"plan_select","schema_version":1,"workspace_binding_digest":"sha256:2222222222222222222222222222222222222222222222222222222222222222"}"#;
    let planning = envelope(
        digest('1'),
        Route::PlanSelect,
        Intent::PlanSelect {
            expected_root: PlanningStateRoot(digest('3')),
            confirmation_statement: text("select approved plan"),
            previous_selection: None,
            selected_plan: plan(1),
        },
    );
    assert_vector(
        &planning,
        planning_literal,
        "sha256:3489bf1b2ced9f0936237350ce93822188482b00ae10b7b5daa430628aa41d74",
    );

    let work_package_literal = r#"{"actor":{"agent_id":null,"session_id":"vector-session"},"algorithm":"keelume-command-execution-request-v1","intent":{"approved_plan_ref":{"plan_id":"PLAN","revision":1},"confirmation_statement":null,"expected_state_root":"sha256:5555555555555555555555555555555555555555555555555555555555555555","findings":[],"frozen_ref":{"revision":1,"work_package_id":"TASK-1"},"kind":"work_package_review_record","packet_index":0,"previous_frozen_ref":null},"operation_id":"sha256:4444444444444444444444444444444444444444444444444444444444444444","project_id":"CPBN","route":"work_package_review_record","schema_version":1,"workspace_binding_digest":"sha256:2222222222222222222222222222222222222222222222222222222222222222"}"#;
    let work_package = envelope(
        digest('4'),
        Route::WorkPackageReviewRecord,
        Intent::WorkPackageReviewRecord {
            review_source: None,
            expected_state_root: digest('5'),
            confirmation_statement: None,
            approved_plan_ref: Some(plan(1)),
            frozen_ref: work_package_spec(),
            previous_frozen_ref: None,
            packet_index: 0,
            findings: Vec::new(),
        },
    );
    assert_vector(
        &work_package,
        work_package_literal,
        "sha256:c8efd8fa17d4e3a1a1897b1cd74c56c06bd80d7ff96471669fcec2a9e336e95b",
    );

    let attempt_literal = r#"{"actor":{"agent_id":null,"session_id":"vector-session"},"algorithm":"keelume-command-execution-request-v1","intent":{"attempt_id":"A-1","expected_state_root":"sha256:7777777777777777777777777777777777777777777777777777777777777777","kind":"attempt_submit"},"operation_id":"sha256:6666666666666666666666666666666666666666666666666666666666666666","project_id":"CPBN","route":"attempt_submit","schema_version":1,"workspace_binding_digest":"sha256:2222222222222222222222222222222222222222222222222222222222222222"}"#;
    let attempt = envelope(
        digest('6'),
        Route::AttemptSubmit,
        Intent::AttemptSubmit {
            source: None,
            expected_state_root: digest('7'),
            attempt_id: AttemptId::new("A-1").unwrap(),
        },
    );
    assert_vector(
        &attempt,
        attempt_literal,
        "sha256:dbedf0939a924e718a3108d5a2c5a0033acc0ff7469ad4889c6293adb64844d4",
    );

    let finding_literal = r#"{"actor":{"agent_id":null,"session_id":"vector-session"},"algorithm":"keelume-command-execution-request-v1","intent":{"confirmation_statement":null,"expected_state_root":"sha256:9999999999999999999999999999999999999999999999999999999999999999","finding_id":"F-1","kind":"finding_reopen","note":"reopen for correction"},"operation_id":"sha256:8888888888888888888888888888888888888888888888888888888888888888","project_id":"CPBN","route":"finding_reopen","schema_version":1,"workspace_binding_digest":"sha256:2222222222222222222222222222222222222222222222222222222222222222"}"#;
    let finding = envelope(
        digest('8'),
        Route::FindingReopen,
        Intent::FindingReopen {
            expected_state_root: digest('9'),
            confirmation_statement: None,
            finding_id: FindingId::new("F-1").unwrap(),
            note: text("reopen for correction"),
        },
    );
    assert_vector(
        &finding,
        finding_literal,
        "sha256:99df93b5ea4a465d58369fc0b7c5c6126874a4ccef545d11d2adf2baee577e29",
    );

    let evidence_literal = r#"{"actor":{"agent_id":null,"session_id":"vector-session"},"algorithm":"keelume-command-execution-request-v1","intent":{"kind":"evidence_record","request":{"actor":{"agent_id":null,"session_id":"vector-session"},"attempt_id":"A-1","evidence_id":"E-1","expected_state_root":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","observation":{"declared_hermeticity":"hermetic","exit_code":0,"input_declaration":{"class":"targeted","external_inputs":[],"read_paths":[],"schema_version":1,"verification_id":"V-1"},"observation":null,"output_digest":"sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","result":"pass","schema_version":1},"project_id":"CPBN","schema_version":1,"verification_id":"V-1","work_package_id":"TASK-1"}},"operation_id":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","project_id":"CPBN","route":"evidence_record","schema_version":1,"workspace_binding_digest":"sha256:2222222222222222222222222222222222222222222222222222222222222222"}"#;
    let evidence_value: JsonValue = serde_json::from_str(evidence_literal).unwrap();
    let evidence_request: EvidenceRecordRequestV1 =
        serde_json::from_value(evidence_value["intent"]["request"].clone()).unwrap();
    let evidence = envelope(
        digest('a'),
        Route::EvidenceRecord,
        Intent::EvidenceRecord {
            request: evidence_request,
        },
    );
    assert_vector(
        &evidence,
        evidence_literal,
        "sha256:0b3e64ca31cf1cb64fc9ad6c978cc7a38433669d1f32e2c8f8ca5c4ba6b83d72",
    );

    let release_literal = r#"{"actor":{"agent_id":null,"session_id":"vector-session"},"algorithm":"keelume-command-execution-request-v1","intent":{"kind":"release_reconcile","request":{"expected_release_state_root":"sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee","human_approval":{"actor":{"agent_id":null,"session_id":"vector-session"},"observed_snapshot_root":"sha256:0000000000000000000000000000000000000000000000000000000000000000","release_basis_root":"sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff","review_confirmation_root":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","schema_version":1,"statement":"approve release"},"project_id":"CPBN","release_basis_root":"sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff","review":{"actor":{"agent_id":null,"session_id":"reviewer-session"},"observed_snapshot_root":"sha256:0000000000000000000000000000000000000000000000000000000000000000","release_basis_root":"sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff","schema_version":1,"statement":"review complete"},"schema_version":1}},"operation_id":"sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd","project_id":"CPBN","route":"release_reconcile","schema_version":1,"workspace_binding_digest":"sha256:2222222222222222222222222222222222222222222222222222222222222222"}"#;
    let release_value: JsonValue = serde_json::from_str(release_literal).unwrap();
    let release_request: ReleaseReconcileRequestV1 =
        serde_json::from_value(release_value["intent"]["request"].clone()).unwrap();
    let release = envelope(
        digest('d'),
        Route::ReleaseReconcile,
        Intent::ReleaseReconcile {
            review_source: None,
            request: release_request,
        },
    );
    assert_vector(
        &release,
        release_literal,
        "sha256:d30f1a1707d31bdb1ffa865a40c514f041421bdd50eb1c915f56f5c70973d76c",
    );

    let changed = CommandExecutionEnvelopeV1 {
        actor: actor("different-session"),
        ..planning.clone()
    };
    assert_ne!(
        CommandExecutionService::request_digest(&planning).unwrap(),
        CommandExecutionService::request_digest(&changed).unwrap()
    );

    assert_error_bytes();
    assert_intent_shape_and_leaf_identity();
    assert_noncanonical_arrays_rejected();
    let mut sourced = envelope(
        digest('1'),
        Route::PlanApprove,
        sample_intents()
            .into_iter()
            .find(|(route, _, _)| *route == Route::PlanApprove)
            .unwrap()
            .1,
    );
    let original = CommandExecutionService::request_digest(&sourced).unwrap();
    let Intent::PlanApprove { review, .. } = &mut sourced.intent else {
        unreachable!()
    };
    review.results = vec![PlanPacketDispositionIntentV1 {
        packet_index: 0,
        reviewer: actor("source-reviewer"),
        findings: Vec::new(),
        source: Some(crate::review_source::ReviewSourceClaimV3 {
            schema_version: 3,
            kind: "codex_native".into(),
            relative_path: "original.jsonl".into(),
            final_line: 2,
            metadata_digest: digest('2').as_str().into(),
            report_digest: digest('3').as_str().into(),
        }),
    }];
    let with_source = CommandExecutionService::request_digest(&sourced).unwrap();
    assert_ne!(original, with_source);
    let Intent::PlanApprove { review, .. } = &mut sourced.intent else {
        unreachable!()
    };
    review.results[0].source.as_mut().unwrap().report_digest = digest('4').as_str().into();
    assert_ne!(
        with_source,
        CommandExecutionService::request_digest(&sourced).unwrap(),
        "typed source claims are part of intent identity, not out-of-band authority"
    );
    assert_eq!(
        json!(planning.intent)["previous_selection"],
        JsonValue::Null,
        "nullable fields stay present and serialize as null"
    );
}

fn assert_noncanonical_arrays_rejected() {
    use keelume_engine::{
        MilestoneVerificationBindingDraftV1, WorkPackageSpecRiskDeclarationV1,
        WorkPackageSpecRiskFlagV1,
    };
    use keelume_model::{FindingSeverity, VerificationId};

    let review_packet = |packet_index| PlanPacketDispositionIntentV1 {
        source: None,
        packet_index,
        reviewer: actor("reviewer"),
        findings: Vec::new(),
    };
    let review_finding = |obligation_index| PlanIndexedFindingIntentV1 {
        obligation_index,
        severity: FindingSeverity::Blocking,
        summary: text("review finding"),
    };

    let review_packets = Intent::PlanRevise {
        participants: None,
        expected_root: PlanningStateRoot(digest('1')),
        confirmation_statement: text("revise plan"),
        review: ReviewBasisIntentV1 {
            frozen_ref: plan(2),
            results: vec![review_packet(1), review_packet(0)],
            previous: None,
        },
        candidate: crate::test_support::planning::plan(
            "PLAN",
            3,
            keelume_model::DeclarationState::Frozen,
            "revised",
            None,
            None,
        ),
        markdown_body: "# Revised\n".into(),
    };
    assert_canonicalization_failure(review_packets);

    let review_findings = Intent::PlanRevise {
        participants: None,
        expected_root: PlanningStateRoot(digest('1')),
        confirmation_statement: text("revise plan"),
        review: ReviewBasisIntentV1 {
            frozen_ref: plan(2),
            results: vec![PlanPacketDispositionIntentV1 {
                source: None,
                packet_index: 0,
                reviewer: actor("reviewer"),
                findings: vec![review_finding(1), review_finding(1)],
            }],
            previous: None,
        },
        candidate: crate::test_support::planning::plan(
            "PLAN",
            3,
            keelume_model::DeclarationState::Frozen,
            "revised",
            None,
            None,
        ),
        markdown_body: "# Revised\n".into(),
    };
    assert_canonicalization_failure(review_findings);

    let work_package_finding_flags = Intent::WorkPackageReviewRecord {
        review_source: None,
        expected_state_root: digest('1'),
        confirmation_statement: None,
        approved_plan_ref: Some(plan(3)),
        frozen_ref: work_package_spec(),
        previous_frozen_ref: None,
        packet_index: 0,
        findings: vec![super::WorkPackageReviewFindingIntentV1 {
            obligation_index: 0,
            severity: FindingSeverity::Blocking,
            summary: text("work_package review finding"),
            required_risk_flags: vec![
                WorkPackageSpecRiskFlagV1::Runtime,
                WorkPackageSpecRiskFlagV1::SecurityIntegrity,
            ],
        }],
    };
    assert_canonicalization_failure(work_package_finding_flags);

    let work_package_save = |risk, milestone_bindings| Intent::WorkPackageSave {
        participants: None,
        expected_state_root: digest('1'),
        confirmation_statement: None,
        plan_ref: plan(3),
        previous: None,
        candidate: crate::test_support::work_package_spec::candidate(
            1,
            keelume_model::DeclarationState::Draft,
        ),
        risk,
        milestone_bindings,
        markdown_body: "WorkPackage\n".into(),
    };
    assert_canonicalization_failure(work_package_save(
        WorkPackageSpecRiskDeclarationV1 {
            flags: vec![
                WorkPackageSpecRiskFlagV1::Runtime,
                WorkPackageSpecRiskFlagV1::SecurityIntegrity,
            ],
            rationale: text("noncanonical risk order"),
        },
        Vec::new(),
    ));

    let binding = |definition_id, verification_ids| MilestoneVerificationBindingDraftV1 {
        definition_id,
        verification_ids,
    };
    assert_canonicalization_failure(work_package_save(
        crate::test_support::work_package_spec::risk(),
        vec![
            binding(digest('2'), vec![VerificationId::new("V-2").unwrap()]),
            binding(digest('1'), vec![VerificationId::new("V-1").unwrap()]),
        ],
    ));
    assert_canonicalization_failure(work_package_save(
        crate::test_support::work_package_spec::risk(),
        vec![binding(
            digest('1'),
            vec![
                VerificationId::new("V-2").unwrap(),
                VerificationId::new("V-1").unwrap(),
            ],
        )],
    ));
}

fn assert_canonicalization_failure(intent: Intent) {
    let route = intent.route();
    let error =
        CommandExecutionService::request_digest(&envelope(digest('f'), route, intent)).unwrap_err();
    assert_eq!(error.code, Code::CanonicalizationFailure);
    assert!(error.object.is_none());
}

fn assert_vector(envelope: &CommandExecutionEnvelopeV1, literal: &str, expected: &str) {
    assert_eq!(independent_sha256(literal.as_bytes()), expected);
    assert_eq!(
        CommandExecutionService::request_digest(envelope)
            .unwrap()
            .as_str(),
        expected
    );
}

fn sample_intents() -> Vec<(Route, Intent, &'static [&'static str])> {
    use crate::test_support::planning as planning_support;
    use crate::test_support::work_package_spec as work_package_support;
    use keelume_model::{AcceptanceId, DeclarationState, FindingCategory, ReviewVerdict};

    let review = ReviewBasisIntentV1 {
        frozen_ref: plan(2),
        results: Vec::new(),
        previous: None,
    };
    let finding_draft = keelume_engine::FindingRecordDraftV1 {
        review_origin: None,
        acceptance_ids: vec![AcceptanceId::new("AC-1").unwrap()],
        category: FindingCategory::CurrentAcBlocker,
        finding_id: FindingId::new("F-1").unwrap(),
        origin_attempt_id: None,
        plan_ref: plan(1),
        summary: text("record a bounded finding"),
        work_package_spec_ref: work_package_spec(),
    };
    let evidence_request =
        static_evidence_request(ProjectId::new("CPBN").unwrap(), actor("vector-session"));
    let release_literal = r#"{"expected_release_state_root":"sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee","human_approval":{"actor":{"agent_id":null,"session_id":"vector-session"},"observed_snapshot_root":"sha256:0000000000000000000000000000000000000000000000000000000000000000","release_basis_root":"sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff","review_confirmation_root":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","schema_version":1,"statement":"approve release"},"project_id":"CPBN","release_basis_root":"sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff","review":{"actor":{"agent_id":null,"session_id":"reviewer-session"},"observed_snapshot_root":"sha256:0000000000000000000000000000000000000000000000000000000000000000","release_basis_root":"sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff","schema_version":1,"statement":"review complete"},"schema_version":1}"#;
    let release_request: ReleaseReconcileRequestV1 = serde_json::from_str(release_literal).unwrap();

    vec![
        (
            Route::DraftSurveySave,
            Intent::DraftSurveySave {
                expected_root: PlanningStateRoot(digest('1')),
                confirmation_statement: text("save survey"),
                previous: None,
                candidate: planning_support::survey("SURVEY", 1, "survey", Vec::new()),
                markdown_body: "# Survey\n".into(),
            },
            &[
                "candidate",
                "confirmation_statement",
                "expected_root",
                "kind",
                "markdown_body",
                "previous",
            ],
        ),
        (
            Route::DraftPlanSave,
            Intent::DraftPlanSave {
                participants: None,
                expected_root: PlanningStateRoot(digest('1')),
                confirmation_statement: text("save plan"),
                previous: None,
                candidate: planning_support::plan(
                    "PLAN",
                    1,
                    DeclarationState::Draft,
                    "goal",
                    None,
                    None,
                ),
                markdown_body: "# Plan\n".into(),
            },
            &[
                "candidate",
                "confirmation_statement",
                "expected_root",
                "kind",
                "markdown_body",
                "previous",
            ],
        ),
        (
            Route::PlanFreeze,
            Intent::PlanFreeze {
                participants: None,
                expected_root: PlanningStateRoot(digest('1')),
                confirmation_statement: text("freeze plan"),
                previous: plan(1),
                candidate: planning_support::plan(
                    "PLAN",
                    2,
                    DeclarationState::Frozen,
                    "goal",
                    None,
                    None,
                ),
                markdown_body: "# Frozen\n".into(),
            },
            &[
                "candidate",
                "confirmation_statement",
                "expected_root",
                "kind",
                "markdown_body",
                "previous",
            ],
        ),
        (
            Route::PlanRevise,
            Intent::PlanRevise {
                participants: None,
                expected_root: PlanningStateRoot(digest('1')),
                confirmation_statement: text("revise plan"),
                review: review.clone(),
                candidate: planning_support::plan(
                    "PLAN",
                    3,
                    DeclarationState::Frozen,
                    "revised",
                    None,
                    None,
                ),
                markdown_body: "# Revised\n".into(),
            },
            &[
                "candidate",
                "confirmation_statement",
                "expected_root",
                "kind",
                "markdown_body",
                "review",
            ],
        ),
        (
            Route::PlanApprove,
            Intent::PlanApprove {
                participants: None,
                expected_root: PlanningStateRoot(digest('1')),
                confirmation_statement: text("approve plan"),
                review,
                candidate: planning_support::plan(
                    "PLAN",
                    3,
                    DeclarationState::Approved,
                    "approved",
                    None,
                    None,
                ),
                markdown_body: "# Approved\n".into(),
                human_approval: super::PlanHumanApprovalIntentV1 {
                    actor: actor("human-reviewer"),
                    statement: text("publish plan"),
                },
            },
            &[
                "candidate",
                "confirmation_statement",
                "expected_root",
                "human_approval",
                "kind",
                "markdown_body",
                "review",
            ],
        ),
        (
            Route::PlanSelect,
            Intent::PlanSelect {
                expected_root: PlanningStateRoot(digest('1')),
                confirmation_statement: text("select plan"),
                previous_selection: None,
                selected_plan: plan(3),
            },
            &[
                "confirmation_statement",
                "expected_root",
                "kind",
                "previous_selection",
                "selected_plan",
            ],
        ),
        (
            Route::WorkPackageSave,
            Intent::WorkPackageSave {
                participants: None,
                expected_state_root: digest('1'),
                confirmation_statement: None,
                plan_ref: plan(3),
                previous: None,
                candidate: work_package_support::candidate(1, DeclarationState::Draft),
                risk: work_package_support::risk(),
                milestone_bindings: Vec::new(),
                markdown_body: "WorkPackage\n".into(),
            },
            &[
                "candidate",
                "confirmation_statement",
                "expected_state_root",
                "kind",
                "markdown_body",
                "milestone_bindings",
                "plan_ref",
                "previous",
                "risk",
            ],
        ),
        (
            Route::WorkPackageFreeze,
            Intent::WorkPackageFreeze {
                participants: None,
                expected_state_root: digest('1'),
                confirmation_statement: None,
                previous_draft: work_package_spec(),
                candidate: work_package_support::candidate(2, DeclarationState::Frozen),
                risk: work_package_support::risk(),
                milestone_bindings: Vec::new(),
                markdown_body: "Frozen\n".into(),
            },
            &[
                "candidate",
                "confirmation_statement",
                "expected_state_root",
                "kind",
                "markdown_body",
                "milestone_bindings",
                "previous_draft",
                "risk",
            ],
        ),
        (
            Route::WorkPackageReviewRecord,
            Intent::WorkPackageReviewRecord {
                review_source: None,
                expected_state_root: digest('1'),
                confirmation_statement: None,
                approved_plan_ref: Some(plan(3)),
                frozen_ref: work_package_spec(),
                previous_frozen_ref: None,
                packet_index: 0,
                findings: Vec::new(),
            },
            &[
                "approved_plan_ref",
                "confirmation_statement",
                "expected_state_root",
                "findings",
                "frozen_ref",
                "kind",
                "packet_index",
                "previous_frozen_ref",
            ],
        ),
        (
            Route::WorkPackageReviewCorrect,
            Intent::WorkPackageReviewCorrect {
                review_source: None,
                expected_state_root: digest('1'),
                confirmation_statement: None,
                approved_plan_ref: Some(plan(3)),
                frozen_ref: work_package_spec(),
                previous_frozen_ref: None,
                previous_result_root: digest('2'),
                correction_reason: text("Correct original finding"),
                packet_index: 0,
                findings: Vec::new(),
            },
            &[
                "approved_plan_ref",
                "confirmation_statement",
                "correction_reason",
                "expected_state_root",
                "findings",
                "frozen_ref",
                "kind",
                "packet_index",
                "previous_frozen_ref",
                "previous_result_root",
            ],
        ),
        (
            Route::WorkPackageRevise,
            Intent::WorkPackageRevise {
                participants: None,
                expected_state_root: digest('1'),
                confirmation_statement: None,
                previous_frozen: work_package_spec(),
                candidate: work_package_support::candidate(3, DeclarationState::Frozen),
                risk: work_package_support::risk(),
                milestone_bindings: Vec::new(),
                markdown_body: "Revised\n".into(),
            },
            &[
                "candidate",
                "confirmation_statement",
                "expected_state_root",
                "kind",
                "markdown_body",
                "milestone_bindings",
                "previous_frozen",
                "risk",
            ],
        ),
        (
            Route::WorkPackageApprove,
            Intent::WorkPackageApprove {
                participants: None,
                expected_state_root: digest('1'),
                confirmation_statement: None,
                frozen_ref: work_package_spec(),
                candidate: work_package_support::candidate(3, DeclarationState::Approved),
                markdown_body: "Approved\n".into(),
            },
            &[
                "candidate",
                "confirmation_statement",
                "expected_state_root",
                "frozen_ref",
                "kind",
                "markdown_body",
            ],
        ),
        (
            Route::AttemptStart,
            Intent::AttemptStart {
                continue_from: None,
                source: None,
                expected_state_root: digest('1'),
                attempt_id: AttemptId::new("A-1").unwrap(),
                work_package_id: WorkPackageId::new("TASK-1").unwrap(),
                codex_task_source: None,
                confirmation_statement: text("start attempt"),
            },
            &[
                "attempt_id",
                "codex_task_source",
                "confirmation_statement",
                "expected_state_root",
                "kind",
                "work_package_id",
            ],
        ),
        (
            Route::AttemptCheckpoint,
            Intent::AttemptCheckpoint {
                source: None,
                expected_state_root: digest('1'),
                attempt_id: AttemptId::new("A-1").unwrap(),
                summary: text("checkpoint"),
            },
            &["attempt_id", "expected_state_root", "kind", "summary"],
        ),
        (
            Route::AttemptSubmit,
            Intent::AttemptSubmit {
                source: None,
                expected_state_root: digest('1'),
                attempt_id: AttemptId::new("A-1").unwrap(),
            },
            &["attempt_id", "expected_state_root", "kind"],
        ),
        (
            Route::AttemptReview,
            Intent::AttemptReview {
                source: None,
                expected_state_root: digest('1'),
                attempt_id: AttemptId::new("A-1").unwrap(),
                fixed_diff_root: digest('2'),
                verdict: ReviewVerdict::ChangesRequested,
                summary: text("review"),
            },
            &[
                "attempt_id",
                "expected_state_root",
                "fixed_diff_root",
                "kind",
                "summary",
                "verdict",
            ],
        ),
        (
            Route::AttemptResume,
            Intent::AttemptResume {
                source: None,
                expected_state_root: digest('1'),
                attempt_id: AttemptId::new("A-1").unwrap(),
            },
            &["attempt_id", "expected_state_root", "kind"],
        ),
        (
            Route::AttemptAbort,
            Intent::AttemptAbort {
                source: None,
                expected_state_root: digest('1'),
                attempt_id: AttemptId::new("A-1").unwrap(),
                reason: text("abort"),
            },
            &["attempt_id", "expected_state_root", "kind", "reason"],
        ),
        (
            Route::FindingRecord,
            Intent::FindingRecord {
                expected_state_root: digest('1'),
                review_source: None,
                confirmation_statement: None,
                draft: finding_draft,
                origin_role: keelume_engine::FindingOriginRoleV1::Implementer,
            },
            &[
                "confirmation_statement",
                "draft",
                "expected_state_root",
                "kind",
                "origin_role",
            ],
        ),
        (
            Route::FindingDisposition,
            Intent::FindingDisposition {
                expected_state_root: digest('1'),
                confirmation_statement: None,
                finding_id: FindingId::new("F-1").unwrap(),
                decision: keelume_engine::FindingDispositionDraftV1::Defer {
                    note: text("later"),
                },
            },
            &[
                "confirmation_statement",
                "decision",
                "expected_state_root",
                "finding_id",
                "kind",
            ],
        ),
        (
            Route::FindingReopen,
            Intent::FindingReopen {
                expected_state_root: digest('1'),
                confirmation_statement: None,
                finding_id: FindingId::new("F-1").unwrap(),
                note: text("reopen"),
            },
            &[
                "confirmation_statement",
                "expected_state_root",
                "finding_id",
                "kind",
                "note",
            ],
        ),
        (
            Route::FindingLinkCorrective,
            Intent::FindingLinkCorrective {
                expected_state_root: digest('1'),
                confirmation_statement: None,
                finding_id: FindingId::new("F-1").unwrap(),
                target: keelume_engine::FindingCorrectiveTargetV1::Plan {
                    approved_plan_ref: plan(3),
                },
            },
            &[
                "confirmation_statement",
                "expected_state_root",
                "finding_id",
                "kind",
                "target",
            ],
        ),
        (
            Route::FindingResolve,
            Intent::FindingResolve {
                expected_state_root: digest('1'),
                confirmation_statement: None,
                finding_id: FindingId::new("F-1").unwrap(),
                proof: keelume_engine::FindingResolutionProofV1::ApprovedPlan { plan_ref: plan(3) },
            },
            &[
                "confirmation_statement",
                "expected_state_root",
                "finding_id",
                "kind",
                "proof",
            ],
        ),
        (
            Route::EvidenceRecord,
            Intent::EvidenceRecord {
                request: evidence_request,
            },
            &["kind", "request"],
        ),
        (
            Route::ReleaseReconcile,
            Intent::ReleaseReconcile {
                review_source: None,
                request: release_request,
            },
            &["kind", "request"],
        ),
        (
            Route::AttemptRecover,
            Intent::AttemptRecover {
                source: None,
                expected_state_root: digest('1'),
                request: keelume_engine::attempt::AttemptRecoveryRequestV1 {
                    schema_version: keelume_model::ModelSchemaVersion::V1,
                    project_id: keelume_model::ProjectId::new("CPBN").unwrap(),
                    attempt_id: keelume_model::AttemptId::new("A-1").unwrap(),
                    expected_authority_head: keelume_engine::attempt::AttemptRecoveryHeadV1 {
                        sequence: 1,
                        event_digest: digest('2'),
                    },
                    previous_binding_root: digest('3'),
                    reason: text("explicit exit"),
                    mode: keelume_engine::attempt::AttemptRecoveryModeV1::Abort,
                },
            },
            &["expected_state_root", "kind", "request"],
        ),
    ]
}

fn assert_intent_shape_and_leaf_identity() {
    let samples = sample_intents();
    assert_eq!(samples.len(), Route::ALL.len());
    for (route, intent, expected_keys) in samples {
        assert_eq!(intent.route(), route);
        let value = serde_json::to_value(&intent).unwrap();
        let object = value.as_object().unwrap();
        let mut keys = object.keys().map(String::as_str).collect::<Vec<_>>();
        keys.sort_unstable();
        assert_eq!(keys, expected_keys, "{} exact intent keys", route.as_str());

        let typed = envelope(digest('e'), route, intent);
        let production = CommandExecutionService::request_digest(&typed).unwrap();
        let algorithm = if route == Route::AttemptRecover {
            "keelume-command-execution-recovery-request-v1"
        } else {
            "keelume-command-execution-request-v1"
        };
        let mut preimage = serde_json::json!({
            "schema_version": typed.schema_version,
            "algorithm": algorithm,
            "project_id": &typed.project_id,
            "workspace_binding_digest": &typed.workspace_binding_digest,
            "operation_id": &typed.operation_id,
            "actor": &typed.actor,
            "route": typed.route,
            "intent": &typed.intent,
        });
        let independent = keelume_model::canonicalize_json_value_v1(&preimage).unwrap();
        assert_eq!(production.as_str(), independent_sha256(&independent));
        let base = independent_sha256(&independent);
        let mut paths = Vec::new();
        collect_leaf_paths(&preimage, &mut Vec::new(), &mut paths);
        for path in paths {
            let leaf = value_at_path_mut(&mut preimage, &path);
            mutate_leaf(leaf);
            let changed = keelume_model::canonicalize_json_value_v1(&preimage).unwrap();
            assert_ne!(
                independent_sha256(&changed),
                base,
                "{} leaf {path:?} participates in identity",
                route.as_str()
            );
            preimage = serde_json::json!({
                "schema_version": typed.schema_version,
                "algorithm": algorithm,
                "project_id": &typed.project_id,
                "workspace_binding_digest": &typed.workspace_binding_digest,
                "operation_id": &typed.operation_id,
                "actor": &typed.actor,
                "route": typed.route,
                "intent": &typed.intent,
            });
        }
    }
}

#[derive(Clone, Debug)]
enum JsonPathPart {
    Key(String),
    Index(usize),
}

fn collect_leaf_paths(
    value: &JsonValue,
    current: &mut Vec<JsonPathPart>,
    output: &mut Vec<Vec<JsonPathPart>>,
) {
    match value {
        JsonValue::Object(object) => {
            for (key, value) in object {
                current.push(JsonPathPart::Key(key.clone()));
                collect_leaf_paths(value, current, output);
                current.pop();
            }
        }
        JsonValue::Array(values) if values.is_empty() => output.push(current.clone()),
        JsonValue::Array(values) => {
            for (index, value) in values.iter().enumerate() {
                current.push(JsonPathPart::Index(index));
                collect_leaf_paths(value, current, output);
                current.pop();
            }
        }
        _ => output.push(current.clone()),
    }
}

fn value_at_path_mut<'a>(value: &'a mut JsonValue, path: &[JsonPathPart]) -> &'a mut JsonValue {
    let mut cursor = value;
    for part in path {
        cursor = match part {
            JsonPathPart::Key(key) => cursor.get_mut(key).unwrap(),
            JsonPathPart::Index(index) => cursor.get_mut(*index).unwrap(),
        };
    }
    cursor
}

fn mutate_leaf(value: &mut JsonValue) {
    *value = match value {
        JsonValue::Null => JsonValue::String("replacement".into()),
        JsonValue::Bool(value) => JsonValue::Bool(!*value),
        JsonValue::Number(value) => JsonValue::from(value.as_i64().unwrap_or_default() + 1),
        JsonValue::String(value) => JsonValue::String(format!("{value}-replacement")),
        JsonValue::Array(_) => JsonValue::Array(vec![JsonValue::String("replacement".into())]),
        JsonValue::Object(_) => unreachable!("objects are traversed"),
    };
}

fn assert_error_bytes() {
    let cases = [
        (
            Code::UnsupportedSchema,
            None,
            r#"{"code":"unsupported_schema","detail":"unsupported_schema","object":null,"schema_version":1}"#,
        ),
        (
            Code::CanonicalizationFailure,
            None,
            r#"{"code":"canonicalization_failure","detail":"canonicalization_failure","object":null,"schema_version":1}"#,
        ),
        (
            Code::ProjectMismatch,
            Some(ObjectKey::Project {
                project_id: Some(ProjectId::new("CPBN").unwrap()),
            }),
            r#"{"code":"project_mismatch","detail":"project_mismatch","object":{"kind":"project","project_id":"CPBN"},"schema_version":1}"#,
        ),
        (
            Code::WorkspaceMismatch,
            Some(ObjectKey::Workspace {
                workspace_binding_digest: Some(digest('2')),
            }),
            r#"{"code":"workspace_mismatch","detail":"workspace_mismatch","object":{"kind":"workspace","workspace_binding_digest":"sha256:2222222222222222222222222222222222222222222222222222222222222222"},"schema_version":1}"#,
        ),
        (
            Code::ActorMismatch,
            Some(ObjectKey::Actor {
                actor: Some(actor("vector-session")),
            }),
            r#"{"code":"actor_mismatch","detail":"actor_mismatch","object":{"actor":{"agent_id":null,"session_id":"vector-session"},"kind":"actor"},"schema_version":1}"#,
        ),
        (
            Code::RouteMismatch,
            Some(ObjectKey::Route {
                route: Some(Route::PlanSelect),
            }),
            r#"{"code":"route_mismatch","detail":"route_mismatch","object":{"kind":"route","route":"plan_select"},"schema_version":1}"#,
        ),
        (
            Code::RequestDigestMismatch,
            Some(ObjectKey::Request {
                request_digest: Some(digest('3')),
            }),
            r#"{"code":"request_digest_mismatch","detail":"request_digest_mismatch","object":{"kind":"request","request_digest":"sha256:3333333333333333333333333333333333333333333333333333333333333333"},"schema_version":1}"#,
        ),
        (
            Code::OperationConflict,
            Some(ObjectKey::Operation {
                operation_id: Some(digest('4')),
            }),
            r#"{"code":"operation_conflict","detail":"operation_conflict","object":{"kind":"operation","operation_id":"sha256:4444444444444444444444444444444444444444444444444444444444444444"},"schema_version":1}"#,
        ),
    ];
    for (code, object, expected) in cases {
        let error = CommandExecutionFacadeErrorV1::new(code, object);
        assert_eq!(canonical(&error), expected.as_bytes());
        let diagnostic = crate::error::AppError::from(error.clone());
        assert_eq!(diagnostic.code(), error.code.as_str());
        assert_eq!(
            diagnostic.object(),
            &serde_json::to_value(&error.object).unwrap()
        );
        assert_eq!(diagnostic.detail(), error.detail);
        assert_eq!(
            diagnostic
                .original_source()
                .unwrap()
                .downcast_ref::<CommandExecutionFacadeErrorV1>()
                .unwrap(),
            &error,
        );
        assert!(
            std::error::Error::source(&diagnostic)
                .unwrap()
                .is::<CommandExecutionFacadeErrorV1>()
        );
        assert!(diagnostic.committed_response().is_none());
    }
}

fn static_evidence_request(project_id: ProjectId, actor: ActorRef) -> EvidenceRecordRequestV1 {
    use keelume_engine::{
        EvidenceClassV1, EvidenceHermeticityV1, EvidenceInputDeclarationV1,
        EvidenceObservationInputV1,
    };
    use keelume_model::{EvidenceId, EvidenceResult, VerificationId};

    let verification_id = VerificationId::new("V-STATIC").unwrap();
    EvidenceRecordRequestV1 {
        schema_version: 1,
        actor,
        project_id,
        work_package_id: WorkPackageId::new("TASK-STATIC").unwrap(),
        verification_id: verification_id.clone(),
        attempt_id: AttemptId::new("ATTEMPT-STATIC").unwrap(),
        evidence_id: EvidenceId::new("E-STATIC").unwrap(),
        expected_state_root: digest('6'),
        observation: EvidenceObservationInputV1 {
            schema_version: 1,
            result: EvidenceResult::Pass,
            exit_code: Some(0),
            output_digest: digest('7'),
            observation: None,
            declared_hermeticity: EvidenceHermeticityV1::Hermetic,
            input_declaration: EvidenceInputDeclarationV1 {
                schema_version: 1,
                verification_id,
                class: EvidenceClassV1::Targeted,
                read_paths: Vec::new(),
                external_inputs: Vec::new(),
            },
        },
    }
}

fn canonical(value: &impl serde::Serialize) -> Vec<u8> {
    keelume_model::canonicalize_json_value_v1(&serde_json::to_value(value).unwrap()).unwrap()
}
