use keelume_model::{
    AcceptanceCriterion, AcceptanceId, AcceptanceScenario, ActorId, ActorRef, AllowedAction,
    AllowedActionKind, AllowedActionSet, AttemptId, AttemptState, GitCommitId, ModelSchemaVersion,
    ObjectRef, PlanId, PlanRef, ProjectId, RepoRelativePath, RequirementId, ReviewVerdict,
    Revision, Sha256Digest, ValidatedText, WorkPackageId, WorkPackageSpecRef,
};
use sha2::{Digest as _, Sha256};

use super::{
    AttemptContextV1, CapsuleErrorCodeV1, CapsuleErrorV1, CapsuleFreshnessV1, CapsuleSectionKeyV1,
    CapsuleSectionV1, CapsuleSectionsV1, CapsuleService, ExecutionActorContextV1,
    ExecutionCapsuleV1, ExecutionCommandIntentV1, ExecutionObjectKeyV1, ExecutionRoleV1, roots,
};

fn digest_literal(bytes: &[u8]) -> Sha256Digest {
    Sha256Digest::new(format!("sha256:{:x}", Sha256::digest(bytes))).unwrap()
}

fn digest(value: &str) -> Sha256Digest {
    Sha256Digest::new(value).unwrap()
}

fn revision(value: u64) -> Revision {
    Revision::new(value).unwrap()
}

fn text(value: &str) -> ValidatedText {
    ValidatedText::new(value).unwrap()
}

#[test]
fn capsule_vector_contract() {
    const SECTION: &[u8] = br#"{"algorithm":"keelume-execution-capsule-section-root-v1","plan_ref":{"plan_id":"P-1","revision":1},"section":"plan_goal","value":"ship","work_package_spec_ref":null}"#;
    const ACTION_CONTEXT: &[u8] = br#"{"active_root":"sha256:0000000000000000000000000000000000000000000000000000000000000000","actor_context":{"actor":{"agent_id":null,"session_id":"S-1"},"role":"implementer"},"algorithm":"keelume-execution-action-context-root-v1","attempt_context":{"attempt_id":"A-1","base_commit":"0000000000000000000000000000000000000001","kind":"pending_start","quote_root":"sha256:0000000000000000000000000000000000000000000000000000000000000000","readiness_root":"sha256:0000000000000000000000000000000000000000000000000000000000000000","workspace_receipt_root":"sha256:0000000000000000000000000000000000000000000000000000000000000000"},"freshness":{"selected_plan_current":true,"work_package_spec_current":true,"workspace_identity_current":true},"plan_claim_root":null,"plan_ref":{"plan_id":"P-1","revision":1},"plan_semantic_digest":"sha256:0000000000000000000000000000000000000000000000000000000000000000","project_id":"CPBN","work_package_claim_root":null,"work_package_spec_ref":{"revision":1,"work_package_id":"CPBN-010"},"work_package_spec_semantic_digest":"sha256:0000000000000000000000000000000000000000000000000000000000000000"}"#;
    const CAPSULE: &[u8] = br#"{"active_root":"sha256:0000000000000000000000000000000000000000000000000000000000000000","actor_context":{"actor":{"agent_id":null,"session_id":"S-1"},"role":"implementer"},"algorithm":"keelume-execution-capsule-root-v1","allowed_actions":{"actions":[{"kind":"start_attempt","subject":{"attempt_id":"A-1","kind":"attempt"}}],"actor":{"agent_id":null,"session_id":"S-1"},"context_digest":"sha256:2a9a9c6abdc1b09e299d5fcf1221dfef30e13aa08bb1644cff3f621f41c263d0","schema_version":1},"attempt_context":{"attempt_id":"A-1","base_commit":"0000000000000000000000000000000000000001","kind":"pending_start","quote_root":"sha256:0000000000000000000000000000000000000000000000000000000000000000","readiness_root":"sha256:0000000000000000000000000000000000000000000000000000000000000000","workspace_receipt_root":"sha256:0000000000000000000000000000000000000000000000000000000000000000"},"freshness":{"selected_plan_current":true,"work_package_spec_current":true,"workspace_identity_current":true},"plan_claim_root":null,"plan_ref":{"plan_id":"P-1","revision":1},"plan_semantic_digest":"sha256:0000000000000000000000000000000000000000000000000000000000000000","project_id":"CPBN","sections":{"acceptance":{"mode":"inline","section_root":"sha256:21e46597a2399ead4fc02c6a2c9913636135105bf06098619c151b45662465f8","value":[{"id":"AC-01","requirement_ids":["R-010"],"scenario":"success","statement":"works"}]},"allowed_paths":{"mode":"inline","section_root":"sha256:10ec5bcbe462c168e78f2ead46f59a21b041ea36a1f7a9c47785f66a50e14c14","value":["src"]},"plan_goal":{"mode":"inline","section_root":"sha256:79baea9e054005ddc5fc879c64811261f626ae0f08536542d0d558781d824fcd","value":"ship"},"plan_non_goals":{"mode":"inline","section_root":"sha256:b9dbb60843907aabca12ddb083585fd3a5186cabcf4dc46660a11b56f3c07c4d","value":["world"]},"stop_conditions":{"mode":"inline","section_root":"sha256:531dfae35e3622475ac78d7b3f86e7767e0bd6a2cbe724eb491bc67f13e07481","value":["stop"]},"work_package_in_scope":{"mode":"inline","section_root":"sha256:6c66ad6bf744f9508073f2dd16d37d15783bcf489ad35815e8668546ee85235f","value":["capsule"]},"work_package_out_of_scope":{"mode":"inline","section_root":"sha256:5428b4ea48f5f5d95272f7a13754ded65c4657204bef25a41a77582a9d09f7d4","value":["sandbox"]},"work_package_outcome":{"mode":"inline","section_root":"sha256:cc4aa780be9f53cc2fba4b25e6ba7a0cb077ff12b24cfa448b55670b164d694b","value":"guard"}},"work_package_claim_root":null,"work_package_spec_ref":{"revision":1,"work_package_id":"CPBN-010"},"work_package_spec_semantic_digest":"sha256:0000000000000000000000000000000000000000000000000000000000000000"}"#;
    const ERROR: &[u8] = br#"{"code":"lease_expired","detail":"lease expired","object":{"kind":"lease","lease_root":"sha256:e940fa1068d5f0f44064ecbd60749dd73da27b0b0926184f067de9c751703079"},"schema_version":1}"#;
    let zero = digest(&format!("sha256:{}", "0".repeat(64)));
    let plan_ref = PlanRef {
        plan_id: PlanId::new("P-1").unwrap(),
        revision: revision(1),
    };
    let work_package_spec_ref = WorkPackageSpecRef {
        work_package_id: WorkPackageId::new("CPBN-010").unwrap(),
        revision: revision(1),
    };
    let actor = ActorRef {
        session_id: ActorId::new("S-1").unwrap(),
        agent_id: None,
    };
    let actor_context = ExecutionActorContextV1::new(actor.clone(), ExecutionRoleV1::Implementer);
    let attempt_context = AttemptContextV1::pending_start(
        AttemptId::new("A-1").unwrap(),
        GitCommitId::new("0000000000000000000000000000000000000001").unwrap(),
        zero.clone(),
        zero.clone(),
        zero.clone(),
    );
    let freshness = CapsuleFreshnessV1::new(true, true, true);

    assert_eq!(
        digest_literal(SECTION).as_str(),
        "sha256:79baea9e054005ddc5fc879c64811261f626ae0f08536542d0d558781d824fcd"
    );
    assert_eq!(
        roots::section_root(
            &plan_ref,
            CapsuleSectionKeyV1::PlanGoal,
            None,
            &text("ship"),
        )
        .unwrap(),
        digest_literal(SECTION)
    );

    let sections = CapsuleSectionsV1 {
        workset_policy: None,
        acceptance: CapsuleSectionV1::inline(
            digest("sha256:21e46597a2399ead4fc02c6a2c9913636135105bf06098619c151b45662465f8"),
            vec![AcceptanceCriterion {
                id: AcceptanceId::new("AC-01").unwrap(),
                requirement_ids: vec![RequirementId::new("R-010").unwrap()],
                scenario: AcceptanceScenario::Success,
                statement: text("works"),
            }],
        ),
        allowed_paths: CapsuleSectionV1::inline(
            digest("sha256:10ec5bcbe462c168e78f2ead46f59a21b041ea36a1f7a9c47785f66a50e14c14"),
            vec![RepoRelativePath::new("src").unwrap()],
        ),
        plan_goal: CapsuleSectionV1::inline(digest_literal(SECTION), text("ship")),
        plan_non_goals: CapsuleSectionV1::inline(
            digest("sha256:b9dbb60843907aabca12ddb083585fd3a5186cabcf4dc46660a11b56f3c07c4d"),
            vec![text("world")],
        ),
        stop_conditions: CapsuleSectionV1::inline(
            digest("sha256:531dfae35e3622475ac78d7b3f86e7767e0bd6a2cbe724eb491bc67f13e07481"),
            vec![text("stop")],
        ),
        work_package_in_scope: CapsuleSectionV1::inline(
            digest("sha256:6c66ad6bf744f9508073f2dd16d37d15783bcf489ad35815e8668546ee85235f"),
            vec![text("capsule")],
        ),
        work_package_out_of_scope: CapsuleSectionV1::inline(
            digest("sha256:5428b4ea48f5f5d95272f7a13754ded65c4657204bef25a41a77582a9d09f7d4"),
            vec![text("sandbox")],
        ),
        work_package_outcome: CapsuleSectionV1::inline(
            digest("sha256:cc4aa780be9f53cc2fba4b25e6ba7a0cb077ff12b24cfa448b55670b164d694b"),
            text("guard"),
        ),
    };
    let mut capsule = ExecutionCapsuleV1 {
        schema_version: ModelSchemaVersion::V1,
        project_id: ProjectId::new("CPBN").unwrap(),
        actor_context,
        active_root: zero.clone(),
        plan_ref,
        plan_semantic_digest: zero.clone(),
        plan_claim_root: None,
        work_package_spec_ref,
        work_package_spec_semantic_digest: zero.clone(),
        work_package_claim_root: None,
        sections,
        attempt_context,
        freshness,
        allowed_actions: AllowedActionSet {
            schema_version: ModelSchemaVersion::V1,
            actor,
            context_digest: digest(
                "sha256:2a9a9c6abdc1b09e299d5fcf1221dfef30e13aa08bb1644cff3f621f41c263d0",
            ),
            actions: vec![AllowedAction {
                kind: AllowedActionKind::StartAttempt,
                subject: ObjectRef::Attempt {
                    attempt_id: AttemptId::new("A-1").unwrap(),
                },
            }],
        },
        capsule_digest: zero,
    };
    assert_eq!(
        digest_literal(ACTION_CONTEXT).as_str(),
        "sha256:2a9a9c6abdc1b09e299d5fcf1221dfef30e13aa08bb1644cff3f621f41c263d0"
    );
    assert_eq!(
        roots::action_context_root(&capsule).unwrap(),
        digest_literal(ACTION_CONTEXT)
    );
    assert_eq!(CAPSULE.len(), 2_614);
    assert_eq!(roots::capsule_preimage_bytes(&capsule).unwrap(), CAPSULE);
    capsule.capsule_digest = roots::capsule_root(&capsule).unwrap();
    assert_eq!(
        capsule.capsule_digest.as_str(),
        "sha256:12e86d558952af3975d27ed68cf280b1f5dac3fd4350d75e2c987845785eab13"
    );
    assert_closed_action_matrix(&capsule);

    let mut all_reference_oversized = capsule.clone();
    let repeated_action = all_reference_oversized.allowed_actions.actions[0].clone();
    all_reference_oversized.allowed_actions.actions = vec![repeated_action; 1_000];
    let oversized = super::generation::seal_with_compaction(all_reference_oversized).unwrap();
    assert!(
        CapsuleService::to_canonical_json_v1(&oversized)
            .unwrap()
            .len()
            > 32_768
    );
    assert_eq!(oversized.allowed_actions.actions.len(), 1_000);
    assert!(
        oversized
            .allowed_actions
            .actions
            .iter()
            .all(|action| action == &capsule.allowed_actions.actions[0])
    );
    assert_eq!(
        oversized.allowed_actions.actor,
        capsule.allowed_actions.actor
    );
    let original_sections = serde_json::to_value(&capsule.sections).unwrap();
    let compacted_sections = serde_json::to_value(&oversized.sections).unwrap();
    for (name, section) in original_sections.as_object().unwrap() {
        assert_eq!(compacted_sections[name]["mode"], "reference");
        assert_eq!(
            compacted_sections[name]["query"]["section_root"],
            section["section_root"]
        );
    }

    let mut invalid_digest = oversized.clone();
    invalid_digest.capsule_digest = Sha256Digest::zero();
    assert_eq!(
        CapsuleService::to_canonical_json_v1(&invalid_digest)
            .unwrap_err()
            .code(),
        CapsuleErrorCodeV1::AttemptMismatch
    );
    let mut invalid_context = oversized.clone();
    invalid_context.allowed_actions.context_digest = Sha256Digest::zero();
    invalid_context.capsule_digest = roots::capsule_root(&invalid_context).unwrap();
    assert_eq!(
        CapsuleService::to_canonical_json_v1(&invalid_context)
            .unwrap_err()
            .code(),
        CapsuleErrorCodeV1::AttemptMismatch
    );
    let mut invalid_actor = oversized;
    invalid_actor.allowed_actions.actor.session_id =
        keelume_model::ActorId::new("other-actor").unwrap();
    invalid_actor.capsule_digest = roots::capsule_root(&invalid_actor).unwrap();
    assert_eq!(
        CapsuleService::to_canonical_json_v1(&invalid_actor)
            .unwrap_err()
            .code(),
        CapsuleErrorCodeV1::AttemptMismatch
    );

    let error = CapsuleErrorV1::local(
        CapsuleErrorCodeV1::LeaseExpired,
        Some(ExecutionObjectKeyV1::Lease {
            lease_root: Some(digest(
                "sha256:e940fa1068d5f0f44064ecbd60749dd73da27b0b0926184f067de9c751703079",
            )),
        }),
    );
    assert_eq!(error.to_canonical_json_v1().unwrap(), ERROR);
    assert_eq!(
        digest_literal(ERROR).as_str(),
        "sha256:2c5c8f2530d0adc6fa560098898943775f7b2cd1c41ddb1e4239ec193e526be4"
    );

    let reference = br#"{"mode":"reference","query":{"plan_ref":{"plan_id":"P-1","revision":1},"section":"plan_goal","section_root":"sha256:79baea9e054005ddc5fc879c64811261f626ae0f08536542d0d558781d824fcd","work_package_spec_ref":null}}"#;
    let decoded = CapsuleService::decode_section_reference_v1(reference).unwrap();
    assert_eq!(decoded.section(), CapsuleSectionKeyV1::PlanGoal);
    assert_eq!(decoded.plan_ref().plan_id.as_str(), "P-1");
    assert!(decoded.work_package_spec_ref().is_none());
    assert_eq!(
        CapsuleService::decode_section_reference_v1(
            br#"{"mode":"reference","query":{"plan_ref":{"plan_id":"P-1","revision":1},"section":"plan_goal","section_root":"sha256:79baea9e054005ddc5fc879c64811261f626ae0f08536542d0d558781d824fcd"}}"#,
        )
        .unwrap_err()
        .code(),
        CapsuleErrorCodeV1::InvalidSectionReference
    );
    assert_eq!(
        CapsuleService::decode_section_reference_v1(
            br#"{"mode":"reference","query":{"extra":false,"plan_ref":{"plan_id":"P-1","revision":1},"section":"plan_goal","section_root":"sha256:79baea9e054005ddc5fc879c64811261f626ae0f08536542d0d558781d824fcd","work_package_spec_ref":null}}"#,
        )
        .unwrap_err()
        .code(),
        CapsuleErrorCodeV1::InvalidSectionReference
    );
}

fn assert_closed_action_matrix(seed: &ExecutionCapsuleV1) {
    let implementer = seed.actor_context.actor.clone();
    let independent_reviewer = ActorRef {
        session_id: ActorId::new("S-2").unwrap(),
        agent_id: None,
    };
    let wrong_implementer = ActorRef {
        session_id: ActorId::new("S-3").unwrap(),
        agent_id: None,
    };
    let roles = [
        (
            ExecutionActorContextV1::new(implementer.clone(), ExecutionRoleV1::Implementer),
            true,
            false,
        ),
        (
            ExecutionActorContextV1::new(wrong_implementer, ExecutionRoleV1::Implementer),
            false,
            false,
        ),
        (
            ExecutionActorContextV1::new(independent_reviewer, ExecutionRoleV1::Reviewer),
            false,
            true,
        ),
        (
            ExecutionActorContextV1::new(implementer.clone(), ExecutionRoleV1::Reviewer),
            false,
            false,
        ),
    ];
    let states = [
        AttemptState::InProgress,
        AttemptState::ReviewPending,
        AttemptState::ChangesRequested,
        AttemptState::Accepted,
        AttemptState::Aborted,
    ];
    let attempt_id = seed.attempt_context.attempt_id().clone();
    let zero = digest(&format!("sha256:{}", "0".repeat(64)));

    for state in states {
        for selected in [false, true] {
            for work_package in [false, true] {
                for workspace in [false, true] {
                    let freshness = CapsuleFreshnessV1::new(selected, work_package, workspace);
                    for (actor_context, exact_implementer, independent_reviewer) in &roles {
                        let attempt_context = AttemptContextV1::active(
                            attempt_id.clone(),
                            zero.clone(),
                            zero.clone(),
                            GitCommitId::new("0000000000000000000000000000000000000001").unwrap(),
                            None,
                            None,
                            state,
                            zero.clone(),
                            None,
                            None,
                            None,
                        );
                        let legacy = serde_json::to_value(&attempt_context).unwrap();
                        assert!(legacy.get("effective_binding").is_none());
                        assert!(legacy.get("effective_binding_root").is_none());
                        assert!(legacy.get("participant_basis_root").is_none());
                        let mut capsule = seed.clone();
                        capsule.actor_context = actor_context.clone();
                        capsule.attempt_context = attempt_context;
                        capsule.freshness = freshness.clone();
                        let context_digest = roots::action_context_root(&capsule).unwrap();
                        capsule.allowed_actions = super::policy::build_allowed_actions(
                            actor_context,
                            &capsule.attempt_context,
                            &freshness,
                            &implementer,
                            context_digest,
                        );
                        capsule.capsule_digest = roots::capsule_root(&capsule).unwrap();

                        let all_current = selected && work_package && workspace;
                        let expected_kinds = match state {
                            AttemptState::InProgress if *exact_implementer && all_current => vec![
                                AllowedActionKind::CheckpointAttempt,
                                AllowedActionKind::SubmitAttempt,
                                AllowedActionKind::RecoverProject,
                            ],
                            AttemptState::InProgress if *exact_implementer => {
                                vec![AllowedActionKind::RecoverProject]
                            }
                            AttemptState::ReviewPending if *independent_reviewer => {
                                vec![AllowedActionKind::FinalizeReview]
                            }
                            AttemptState::ChangesRequested if *exact_implementer => {
                                vec![AllowedActionKind::RecoverProject]
                            }
                            _ => Vec::new(),
                        };
                        assert_eq!(
                            capsule
                                .allowed_actions
                                .actions
                                .iter()
                                .map(|action| action.kind)
                                .collect::<Vec<_>>(),
                            expected_kinds
                        );
                        assert!(capsule.allowed_actions.actions.iter().all(|action| {
                            action.subject
                                == ObjectRef::Attempt {
                                    attempt_id: attempt_id.clone(),
                                }
                        }));

                        let intents = [
                            (
                                ExecutionCommandIntentV1::Start {
                                    attempt_id: attempt_id.clone(),
                                },
                                false,
                            ),
                            (
                                ExecutionCommandIntentV1::Checkpoint {
                                    attempt_id: attempt_id.clone(),
                                },
                                state == AttemptState::InProgress
                                    && *exact_implementer
                                    && all_current,
                            ),
                            (
                                ExecutionCommandIntentV1::Submit {
                                    attempt_id: attempt_id.clone(),
                                },
                                state == AttemptState::InProgress
                                    && *exact_implementer
                                    && all_current,
                            ),
                            (
                                ExecutionCommandIntentV1::RecordReview {
                                    attempt_id: attempt_id.clone(),
                                    verdict: ReviewVerdict::Pass,
                                },
                                state == AttemptState::ReviewPending
                                    && *independent_reviewer
                                    && all_current,
                            ),
                            (
                                ExecutionCommandIntentV1::RecordReview {
                                    attempt_id: attempt_id.clone(),
                                    verdict: ReviewVerdict::ChangesRequested,
                                },
                                state == AttemptState::ReviewPending && *independent_reviewer,
                            ),
                            (
                                ExecutionCommandIntentV1::Resume {
                                    attempt_id: attempt_id.clone(),
                                },
                                state == AttemptState::ChangesRequested
                                    && *exact_implementer
                                    && all_current,
                            ),
                            (
                                ExecutionCommandIntentV1::Abort {
                                    attempt_id: attempt_id.clone(),
                                },
                                matches!(
                                    state,
                                    AttemptState::InProgress | AttemptState::ChangesRequested
                                ) && *exact_implementer,
                            ),
                        ];
                        for (intent, allowed) in intents {
                            assert_eq!(
                                CapsuleService::authorize_attempt_command(
                                    &capsule,
                                    actor_context,
                                    &intent,
                                )
                                .is_ok(),
                                allowed,
                                "state={state:?} freshness={selected}/{work_package}/{workspace} role={actor_context:?} intent={intent:?}"
                            );
                        }
                    }
                }
            }
        }
    }
}
