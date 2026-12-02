//! Pure head, translation and defensive facts witnesses; no Store/Git fixtures.
use super::super::replay::require_same_authority_head;
use super::*;

#[test]
fn modern_release_exclusions_and_exact_source_binding() {
    use crate::identity::{ParticipantBasisV3, ReviewIdentityV3};
    use keelume_model::{
        ExecutorFactsV3, ExecutorSourceV3, ParticipantRoleV3, ParticipantV3, QualifiedExecutorV3,
        RepoRelativePath, ValidatedText,
    };
    use serde_json::json;
    fn facts(name: &str) -> ExecutorFactsV3 {
        ExecutorFactsV3 {
            schema_version: 3,
            actor: ActorRef {
                session_id: ActorId::new("shared").unwrap(),
                agent_id: Some(ActorId::new(name).unwrap()),
            },
            executor: QualifiedExecutorV3 {
                qualification_domain: digest('1'),
                namespace: ActorId::new("codex").unwrap(),
                executor_id: ActorId::new(name).unwrap(),
            },
            context_id: ActorId::new(name).unwrap(),
            parent_context_id: Some(ActorId::new("shared").unwrap()),
            source: ExecutorSourceV3 {
                relative_path: RepoRelativePath::new(format!("{name}.jsonl")).unwrap(),
                record_line: 2,
                metadata_digest: digest('2'),
                record_digest: digest('3'),
            },
        }
    }
    let implementer = facts("implementer");
    let pass = facts("pass-author");
    let reviewer = facts("release-author");
    let basis = ParticipantBasisV3::extend(
        None,
        digest('4'),
        &implementer.actor,
        vec![
            ParticipantV3 {
                actor: implementer.actor.clone(),
                role: ParticipantRoleV3::Implementer,
                executor: Some(implementer.clone()),
            },
            ParticipantV3 {
                actor: pass.actor.clone(),
                role: ParticipantRoleV3::Contributor,
                executor: Some(pass.clone()),
            },
        ],
    )
    .unwrap();
    // Narrow pure-rule facts, not a forged public ReleaseSnapshotContext.
    let snapshot = ReleaseSnapshotV1 {
        schema_version: 1,
        project_id: ProjectId::new("PURE").unwrap(),
        target_plan_ref: PlanRef {
            plan_id: keelume_model::PlanId::new("P").unwrap(),
            revision: keelume_model::Revision::new(1).unwrap(),
        },
        authority_last_sequence: 0,
        authority_last_event_digest: None,
        target_active_root: digest('5'),
        effective_projection_root: digest('6'),
        evidence_state_root: digest('7'),
        attempt_state_root: digest('8'),
        capability_rows: vec![],
        requirement_rows: vec![],
        release_basis_root: digest('4'),
        ready_for_reconciliation: false,
        snapshot_root: digest('9'),
        stats: Default::default(),
    };
    let make_review = |executor: ExecutorFactsV3, participants: &ParticipantBasisV3| {
        let mut review = ReleaseReviewConfirmationV1 {
            review_origin: None,
            schema_version: 3,
            actor: executor.actor.clone(),
            observed_snapshot_root: snapshot.snapshot_root.clone(),
            release_basis_root: snapshot.release_basis_root.clone(),
            statement: ValidatedText::new("Reviewed complete basis").unwrap(),
        };
        let identity = ReviewIdentityV3::from_json(json!({"schema_version":3,"executor":executor,
            "transmitter":{"session_id":"shared","agent_id":null},"owner_kind":"release",
            "candidate_root":snapshot.snapshot_root,"participant_basis_root":participants.root(),
            "disposition_digest":release_disposition(&review).unwrap(),"review_coverage_root":null,"packet_index":null})).unwrap();
        review.review_origin = Some(super::super::ReleaseReviewOriginV3 {
            schema_version: 3,
            identity,
            participants: participants.clone(),
        });
        review
    };
    let original = make_review(reviewer.clone(), &basis);
    let root = validate_modern_review(&original, &snapshot, &basis).unwrap();
    for mut excluded in [implementer, pass] {
        // Same qualified executor remains excluded under a new ActorRef alias.
        excluded.actor.agent_id = Some(ActorId::new("alias").unwrap());
        assert_eq!(
            validate_modern_review(&make_review(excluded, &basis), &snapshot, &basis)
                .unwrap_err()
                .code,
            ReleaseErrorCodeV1::ReviewerNotFresh
        );
    }
    let mut unknown = reviewer.clone();
    unknown.executor.qualification_domain = digest('a');
    assert!(validate_modern_review(&make_review(unknown, &basis), &snapshot, &basis).is_err());
    let mut rows = basis.participants().to_vec();
    rows.push(ParticipantV3 {
        actor: ActorRef {
            session_id: ActorId::new("unresolved").unwrap(),
            agent_id: None,
        },
        role: ParticipantRoleV3::Contributor,
        executor: None,
    });
    let unresolved = ParticipantBasisV3::extend(
        None,
        snapshot.release_basis_root.clone(),
        &rows[0].actor,
        rows.clone(),
    )
    .unwrap();
    assert!(
        validate_modern_review(&make_review(reviewer, &unresolved), &snapshot, &unresolved)
            .is_err()
    );
    let mut changed = original.clone();
    changed.statement = ValidatedText::new("Different disposition").unwrap();
    assert!(validate_modern_review(&changed, &snapshot, &basis).is_err());
    changed = original.clone();
    changed.observed_snapshot_root = digest('b');
    assert!(validate_modern_review(&changed, &snapshot, &basis).is_err());
    let mut human = ReleaseHumanApprovalV1 {
        schema_version: 1,
        actor: ActorRef {
            // Sharing a transport session with the child reviewer does not
            // turn a separately supplied human decision into self-review.
            session_id: ActorId::new("shared").unwrap(),
            agent_id: None,
        },
        observed_snapshot_root: snapshot.snapshot_root.clone(),
        release_basis_root: snapshot.release_basis_root.clone(),
        review_confirmation_root: root.clone(),
        statement: ValidatedText::new("Actual separate decision fixture").unwrap(),
    };
    validate_modern_human(&human, &original, &root, &snapshot).unwrap();
    // Audit freshness and semantic eligibility are distinct. Keep the exact
    // report and human observation; only the current snapshot has advanced.
    let mut audit = snapshot.clone();
    audit.snapshot_root = digest('c');
    assert_eq!(
        validate_modern_review(&original, &audit, &basis).unwrap(),
        root
    );
    validate_modern_human(&human, &original, &root, &audit).unwrap();
    audit.release_basis_root = digest('d');
    assert!(validate_modern_review(&original, &audit, &basis).is_err());
    assert!(validate_modern_human(&human, &original, &root, &audit).is_err());
    let mut wrong_confirmation = human.clone();
    wrong_confirmation.review_confirmation_root = digest('e');
    assert!(validate_modern_human(&wrong_confirmation, &original, &root, &snapshot).is_err());
    human.actor = original.actor.clone();
    assert!(validate_modern_human(&human, &original, &root, &snapshot).is_err());
    let mut wire = serde_json::to_value(&original).unwrap();
    wire["review_origin"] = serde_json::Value::Null;
    assert!(serde_json::from_value::<ReleaseReviewConfirmationV1>(wire).is_err());
}
use crate::{
    AttemptErrorV1, AttemptObjectKeyV1, EvidenceErrorObjectV1, EvidenceErrorV1,
    PlanTransitionErrorCodeV1, PlanTransitionErrorV1, PlanTransitionObjectKeyV1,
};
use keelume_model::{AttemptId, EvidenceId, PlanId, Revision, VerificationId, WorkPackageId};

#[test]
fn evidence_project_translation_contract() {
    let project = ProjectId::new("PROJECT").unwrap();
    let foreign_project = ProjectId::new("OTHER-EVIDENCE-PROJECT").unwrap();
    // Nonempty observed facts: the production wrapper scans every real record.
    assert!(validate_evidence_projects(&project, [&project].into_iter()).is_ok());
    let foreign_error =
        validate_evidence_projects(&foreign_project, [&project].into_iter()).unwrap_err();
    assert_eq!(
        foreign_error,
        map_evidence_error(EvidenceErrorV1::new(
            crate::EvidenceErrorCodeV1::WorkspaceMismatch,
            Some(EvidenceErrorObjectV1::Workspace("canonical".to_owned())),
        ))
    );
    // A matching first record must not hide a foreign later one.
    assert_eq!(
        validate_evidence_projects(&project, [&project, &foreign_project].into_iter()).unwrap_err(),
        foreign_error
    );
}

#[test]
fn accepted_identity_source_classification_contract() {
    let work_package_id = WorkPackageId::new("T0000").unwrap();
    let work_package_spec = WorkPackageSpecRef {
        work_package_id: work_package_id.clone(),
        revision: Revision::new(3).unwrap(),
    };
    let plan = PlanRef {
        plan_id: PlanId::new("PLAN").unwrap(),
        revision: Revision::new(3).unwrap(),
    };
    let attempt_id = AttemptId::new("A-1").unwrap();
    let project = ProjectId::new("PROJECT").unwrap();
    let commit = keelume_model::GitCommitId::new("1".repeat(40)).unwrap();
    let effective_root = digest('a');
    let record_root = digest('b');
    let fixed_root = digest('c');
    let semantic_digest = digest('d');
    let readiness_root = digest('e');
    let review_root = digest('f');
    let implementer = ActorRef {
        session_id: ActorId::new("IMPLEMENTER").unwrap(),
        agent_id: None,
    };
    let reviewer = ActorRef {
        session_id: ActorId::new("REVIEWER").unwrap(),
        agent_id: None,
    };
    // These are readonly policy inputs, not forged Attempt/WorkPackageSpec authorities.
    // The App test separately obtains real sealed owners and checks this wiring.
    let facts = SourceFacts {
        participants: None,
        review_source: None,
        work_package_id: &work_package_id,
        proof_work_package_id: &work_package_id,
        proof_mode: crate::EffectiveProofModeV1::Direct,
        accepted_mode: crate::EffectiveProofModeV1::Direct,
        proof_target_plan: &plan,
        accepted_target_plan: &plan,
        proof_work_package_spec: &work_package_spec,
        accepted_work_package_spec: &work_package_spec,
        proof_effective_root: &effective_root,
        accepted_effective_root: &effective_root,
        attempt_state: AttemptState::Accepted,
        attempt_id: &attempt_id,
        attempt_work_package_spec: &work_package_spec,
        attempt_plan: &plan,
        attempt_project: &project,
        attempt_implementation_commit: Some(&commit),
        accepted_attempt_id: &attempt_id,
        record_root: &record_root,
        accepted_record_root: &record_root,
        recorded_fixed_diff_root: Some(&fixed_root),
        fixed_diff_root: &fixed_root,
        fixed_attempt_id: &attempt_id,
        fixed_plan: &plan,
        accepted_source_plan: &plan,
        fixed_project: &project,
        fixed_work_package_spec: &work_package_spec,
        fixed_implementation_commit: &commit,
        review_verdict: ReviewVerdict::Pass,
        review_fixed_diff_root: &fixed_root,
        proof_semantic_digest: &semantic_digest,
        attempt_readiness_root: &readiness_root,
        review_root: &review_root,
        implementer: &implementer,
        reviewer: &reviewer,
    };
    let mut reasons = Vec::new();
    let positive = classify_source(source_from_facts(facts), &mut reasons).unwrap();
    assert!(reasons.is_empty());
    assert_eq!(positive.source.work_package_spec_ref(), &work_package_spec);
    assert_eq!(
        positive.source.source_root(),
        &roots::source(&positive.source).unwrap()
    );
    assert_eq!(
        (&positive.implementer, &positive.pass_reviewer),
        (&implementer, &reviewer)
    );

    let changed = WorkPackageSpecRef {
        work_package_id: work_package_id.clone(),
        revision: Revision::new(999).unwrap(),
    };
    // The same sole changed field as the old full-lifecycle private mutation.
    let rejected = source_from_facts(SourceFacts {
        accepted_work_package_spec: &changed,
        ..facts
    });
    let source = classify_source(rejected, &mut reasons);
    assert!(source.is_none());
    // build_capability subsequently records missing verification/test/behavior
    // evidence when source is absent, then uses this same normalization.
    reasons.extend([
        ReleaseBlockReasonV1::MissingBehaviorEvidence,
        ReleaseBlockReasonV1::VerificationEvidenceMissing,
        ReleaseBlockReasonV1::MissingTestEvidence,
        ReleaseBlockReasonV1::VerificationEvidenceMissing,
    ]);
    normalize_reasons(&mut reasons);
    assert_eq!(reasons[0], ReleaseBlockReasonV1::AcceptedIdentityMismatch);
    assert_eq!(
        reasons,
        vec![
            ReleaseBlockReasonV1::AcceptedIdentityMismatch,
            ReleaseBlockReasonV1::VerificationEvidenceMissing,
            ReleaseBlockReasonV1::MissingTestEvidence,
            ReleaseBlockReasonV1::MissingBehaviorEvidence,
        ]
    );
    // Preserve the inner fallible implementation-commit branch, not only
    // comparisons over present values.
    assert!(
        source_from_facts(SourceFacts {
            attempt_implementation_commit: None,
            ..facts
        })
        .is_err()
    );
}

fn digest(value: char) -> Sha256Digest {
    Sha256Digest::new(format!("sha256:{}", value.to_string().repeat(64))).unwrap()
}

fn snapshot(sequence: u64, digest: char) -> ReleaseSnapshotV1 {
    let zero = keelume_model::Sha256Digest::zero();
    ReleaseSnapshotV1 {
        schema_version: 1,
        project_id: ProjectId::new("P-1").unwrap(),
        target_plan_ref: PlanRef {
            plan_id: PlanId::new("PLAN-1").unwrap(),
            revision: Revision::new(1).unwrap(),
        },
        authority_last_sequence: sequence,
        authority_last_event_digest: Some(
            Sha256Digest::new(format!("sha256:{}", digest.to_string().repeat(64))).unwrap(),
        ),
        target_active_root: zero.clone(),
        effective_projection_root: zero.clone(),
        evidence_state_root: zero.clone(),
        attempt_state_root: zero.clone(),
        capability_rows: Vec::new(),
        requirement_rows: Vec::new(),
        release_basis_root: zero.clone(),
        ready_for_reconciliation: false,
        snapshot_root: zero,
        stats: ReleaseStatsV1::default(),
    }
}

#[test]
fn authority_head_guard_contract() {
    assert!(require_same_authority_head(7, &Some(digest('a')), &snapshot(7, 'a')).is_ok());
    for changed in [snapshot(8, 'a'), snapshot(7, 'b')] {
        let error = require_same_authority_head(7, &Some(digest('a')), &changed).unwrap_err();
        assert_eq!(error.code, ReleaseErrorCodeV1::SnapshotChanged);
        assert_eq!(
            error.object,
            Some(ReleaseErrorObjectV1::Store {
                name: "release_store".to_owned()
            })
        );
    }
}

#[test]
fn incomplete_and_error_translation_contract() {
    let mut shell_snapshot = snapshot(7, 'a');
    shell_snapshot.project_id = ProjectId::new("PROJECT").unwrap();
    // Plain policy values, not a releasable owner-produced snapshot.
    shell_snapshot.capability_rows.push(ReleaseCapabilityRowV1 {
        work_package_id: WorkPackageId::new("T0000").unwrap(),
        effective_row_root: digest('0'),
        source: None,
        verification_rows: vec![],
        active_work_package_blocker_roots: vec![],
        active_plan_blocker_roots: vec![],
        dependency_work_package_ids: vec![],
        dependency_ready: true,
        test_evidence_roots: vec![],
        behavior_evidence_roots: vec![],
        block_reasons: vec![],
        release_eligible: true,
        row_root: digest('0'),
    });
    shell_snapshot
        .requirement_rows
        .push(ReleaseRequirementRowV1 {
            requirement_id: keelume_model::RequirementId::new("R0000").unwrap(),
            title: keelume_model::ValidatedText::new("Requirement").unwrap(),
            kind: keelume_model::RequirementKind::Behavior,
            owner_work_package_id: WorkPackageId::new("T0000").unwrap(),
            acceptance_ids: vec![],
            verification_ids: vec![],
            source_root: None,
            test_evidence_roots: vec![],
            behavior_evidence_roots: vec![],
            capability_row_root: digest('0'),
            block_reasons: vec![],
            release_eligible: true,
            row_root: digest('0'),
        });
    let mut incomplete = shell_snapshot.clone();
    incomplete.requirement_rows[0].release_eligible = false;
    let requirement = release_incomplete(&incomplete);
    assert_eq!(
        String::from_utf8(requirement.to_canonical_json_v1().unwrap()).unwrap(),
        r#"{"code":"release_incomplete","detail":"release_incomplete","object":{"kind":"requirement","requirement_id":"R0000"},"schema_version":1}"#
    );
    incomplete.requirement_rows.clear();
    incomplete.capability_rows[0].release_eligible = false;
    let work_package = release_incomplete(&incomplete);
    assert_eq!(
        String::from_utf8(work_package.to_canonical_json_v1().unwrap()).unwrap(),
        r#"{"code":"release_incomplete","detail":"release_incomplete","object":{"kind":"work_package","work_package_id":"T0000"},"schema_version":1}"#
    );
    incomplete.capability_rows.clear();
    let project = release_incomplete(&incomplete);
    assert_eq!(
        String::from_utf8(project.to_canonical_json_v1().unwrap()).unwrap(),
        r#"{"code":"release_incomplete","detail":"release_incomplete","object":{"kind":"project","project_id":"PROJECT"},"schema_version":1}"#
    );
    let work_package_id = WorkPackageId::new("T-1").unwrap();
    let mapped = map_plan_transition_error(
        PlanTransitionErrorV1::new(
            PlanTransitionErrorCodeV1::EffectiveProofMismatch,
            Some(PlanTransitionObjectKeyV1::WorkPackage {
                work_package_id: Some(work_package_id.clone()),
            }),
        ),
        &ProjectId::new("P-1").unwrap(),
    );
    assert_eq!(
        mapped.object,
        Some(ReleaseErrorObjectV1::WorkPackage {
            work_package_id: work_package_id.clone()
        })
    );

    let attempt_id = AttemptId::new("A-1").unwrap();
    let mapped = map_attempt_error(AttemptErrorV1::local(
        crate::AttemptErrorCodeV1::CorruptAttemptEvent,
        Some(AttemptObjectKeyV1::Attempt(Some(attempt_id.clone()))),
    ));
    assert_eq!(
        mapped.object,
        Some(ReleaseErrorObjectV1::Attempt {
            attempt_id: attempt_id.clone()
        })
    );

    let evidence_id = EvidenceId::new("E-1").unwrap();
    let mapped = map_evidence_error(EvidenceErrorV1::new(
        crate::EvidenceErrorCodeV1::InvalidEvent,
        Some(EvidenceErrorObjectV1::Evidence(
            evidence_id.as_str().to_owned(),
        )),
    ));
    assert_eq!(
        mapped.object,
        Some(ReleaseErrorObjectV1::Evidence { evidence_id })
    );

    let mapped = map_evidence_error(EvidenceErrorV1::new(
        crate::EvidenceErrorCodeV1::InvalidEvent,
        Some(EvidenceErrorObjectV1::Verification("V-1".to_owned())),
    ));
    assert_eq!(
        mapped.object,
        Some(ReleaseErrorObjectV1::Verification {
            verification_id: VerificationId::new("V-1").unwrap()
        })
    );
}
