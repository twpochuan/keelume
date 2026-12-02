use crate::planning::coverage::test_data as coverage_support;

use keelume_model::{
    ActorId, ActorRef, DeclarationState, FindingSeverity, GitCommitId, GitHead, ModelValue,
    OpaqueLocator, ValidatedText, WorkspaceBinding,
};

use super::{initial_from_prepared, prepare_core_from_origin};
use crate::PlanningStateRoot;
use crate::review::{
    HumanPublicationApprovalV1, ReviewCompiler, ReviewErrorCodeV1 as Code, ReviewGate,
    ReviewIndexedFindingRequestV1, ReviewPacketDispositionRequestV1,
};
use keelume_model::Sha256Digest;

#[test]
fn binding_authorization_and_indexed_dispositions_are_complete_pure_gates() {
    let project = coverage_support::project();
    let candidate = coverage_support::corpus(DeclarationState::Frozen);
    let commit = GitCommitId::new("1".repeat(40)).unwrap();
    let binding = WorkspaceBinding {
        project_id: project.id.clone(),
        canonical_root: OpaqueLocator::new("/canonical").unwrap(),
        implementation_root: OpaqueLocator::new("/implementation").unwrap(),
        git_common_dir: OpaqueLocator::new("/common.git").unwrap(),
        head: GitHead::Detached {
            commit: commit.clone(),
        },
        base_commit: commit,
    };
    let binding_digest = crate::compile::sha256(&binding.to_canonical_json_v1().unwrap());
    let prepared = prepare_core_from_origin(
        &project,
        &candidate,
        (
            actor("author"),
            digest(1),
            PlanningStateRoot(digest(2)),
            binding_digest.clone(),
            binding_digest,
        ),
        None,
    )
    .unwrap();
    let matrix = initial_from_prepared(prepared, &candidate).unwrap();
    let requests = matrix
        .packets
        .iter()
        .enumerate()
        .map(|(index, _)| ReviewPacketDispositionRequestV1 {
            packet_index: index as u64,
            reviewer: actor(&format!("reviewer-{index}")),
            findings: Vec::new(),
        })
        .collect::<Vec<_>>();
    assert!(!requests.is_empty());
    let ready = ReviewCompiler::evaluate_dispositions(&matrix, &requests).unwrap();
    assert_eq!(
        ReviewCompiler::evaluate_dispositions(&matrix, &requests).unwrap(),
        ready
    );
    let approval = HumanPublicationApprovalV1 {
        actor: actor("human"),
        candidate_root: matrix.candidate.candidate_root.clone(),
        review_coverage_root: matrix.review_coverage_root.clone(),
        statement: text("approve"),
    };
    let authorized =
        ReviewGate::authorize_publication_for_binding(&matrix, &ready, &approval, &binding)
            .unwrap();
    assert_eq!(
        ReviewGate::authorize_publication_for_binding(&matrix, &ready, &approval, &binding)
            .unwrap(),
        authorized
    );

    let mut wrong_binding = binding.clone();
    wrong_binding.implementation_root = OpaqueLocator::new("/other").unwrap();
    assert_eq!(
        ReviewGate::authorize_publication_for_binding(&matrix, &ready, &approval, &wrong_binding)
            .unwrap_err()
            .code,
        Code::WorkspaceAuthority
    );
    let missing = ReviewGate::evaluate(&matrix, &[]).unwrap().evaluation;
    assert_eq!(
        ReviewGate::authorize_publication_for_binding(&matrix, &missing, &approval, &wrong_binding)
            .unwrap_err()
            .code,
        Code::MissingRequiredReview
    );
    let mut wrong_approval = approval.clone();
    wrong_approval.candidate_root = digest(9);
    assert_eq!(
        ReviewGate::authorize_publication_for_binding(&matrix, &ready, &wrong_approval, &binding)
            .unwrap_err()
            .code,
        Code::HumanApprovalMismatch
    );

    let mut with_finding = requests.clone();
    with_finding[0]
        .findings
        .push(ReviewIndexedFindingRequestV1 {
            obligation_index: 0,
            severity: FindingSeverity::Major,
            summary: text("material correction"),
        });
    let changes = ReviewCompiler::evaluate_dispositions(&matrix, &with_finding).unwrap();
    assert_eq!(
        ReviewGate::authorize_publication_for_binding(&matrix, &changes, &approval, &wrong_binding)
            .unwrap_err()
            .code,
        Code::OpenFinding
    );
    let correction =
        ReviewGate::authorize_revision_for_binding(&matrix, &changes, digest(8), &binding).unwrap();
    assert_eq!(
        ReviewGate::authorize_revision_for_binding(&matrix, &changes, digest(8), &binding).unwrap(),
        correction
    );
    assert_eq!(
        ReviewGate::authorize_revision_for_binding(
            &matrix,
            &changes,
            matrix.candidate.plan_semantic_digest.clone(),
            &binding
        )
        .unwrap_err()
        .code,
        Code::SemanticUnchangedCorrection
    );

    assert_eq!(
        ReviewCompiler::evaluate_dispositions(&matrix, &[])
            .unwrap_err()
            .code,
        Code::ResultCoverageMismatch
    );
    let mut wrong_packet = requests.clone();
    wrong_packet[0].packet_index = u64::MAX;
    assert_eq!(
        ReviewCompiler::evaluate_dispositions(&matrix, &wrong_packet)
            .unwrap_err()
            .code,
        Code::ResultPacketMismatch
    );
    let mut duplicate_finding = with_finding.clone();
    duplicate_finding[0]
        .findings
        .push(with_finding[0].findings[0].clone());
    assert_eq!(
        ReviewCompiler::evaluate_dispositions(&matrix, &duplicate_finding)
            .unwrap_err()
            .code,
        Code::FindingTargetMismatch
    );
    with_finding[0].findings[0].obligation_index = u64::MAX;
    assert_eq!(
        ReviewCompiler::evaluate_dispositions(&matrix, &with_finding)
            .unwrap_err()
            .code,
        Code::FindingTargetMismatch
    );
    // Typed inputs historically validate each result before the final gate
    // rejects repeated packets. Raw legacy decoding has its own earlier shape
    // check; sharing normalization must not change either public error order.
    assert!(requests.len() > 1);
    let mut repeated_packet = requests.clone();
    repeated_packet[1].packet_index = 0;
    repeated_packet[1].findings = with_finding[0].findings.clone();
    assert_eq!(
        ReviewCompiler::evaluate_dispositions(&matrix, &repeated_packet)
            .unwrap_err()
            .code,
        Code::FindingTargetMismatch
    );
    repeated_packet[1].findings.clear();
    repeated_packet[1].reviewer = matrix.candidate.author.clone();
    assert_eq!(
        ReviewCompiler::evaluate_dispositions(&matrix, &repeated_packet)
            .unwrap_err()
            .code,
        Code::ReviewerIsCandidateAuthor
    );
    repeated_packet[1].reviewer = requests[1].reviewer.clone();
    assert_eq!(
        ReviewCompiler::evaluate_dispositions(&matrix, &repeated_packet)
            .unwrap_err()
            .code,
        Code::ResultPacketMismatch
    );
}

fn actor(value: &str) -> ActorRef {
    ActorRef {
        session_id: ActorId::new(value).unwrap(),
        agent_id: None,
    }
}
fn text(value: &str) -> ValidatedText {
    ValidatedText::new(value).unwrap()
}
fn digest(value: u64) -> Sha256Digest {
    Sha256Digest::new(format!("sha256:{value:064x}")).unwrap()
}

#[test]
fn modern_executor_basis_preserves_authors_unknowns_and_source_qualification() {
    use crate::identity::{ExecutorRelationV3 as R, ParticipantBasisV3, executor_relation_v3};
    use keelume_model::{ExecutorFactsV3, ParticipantRoleV3 as Role, ParticipantV3};
    use serde_json::json;

    let source = |name: &str| {
        ExecutorFactsV3::from_json_v3(&serde_json::to_vec(&json!({
            "schema_version": 3, "actor": actor(name),
            "executor": {"qualification_domain": digest(17), "namespace": "codex", "executor_id": name},
            "context_id": name, "parent_context_id": null,
            "source": {"relative_path": format!("sessions/{name}.jsonl"), "record_line": 1,
                "metadata_digest": digest(18), "record_digest": digest(19)}
        })).unwrap()).unwrap()
    };
    let row = |facts: &ExecutorFactsV3, role| ParticipantV3 {
        actor: facts.actor.clone(),
        role,
        executor: Some(facts.clone()),
    };
    let primary = source("primary");
    let mut child = source("child");
    child.actor.session_id = primary.actor.session_id.clone();
    child.actor.agent_id = Some(ActorId::new("child").unwrap());
    child.parent_context_id = Some(primary.context_id.clone());
    let reviewer = source("independent");
    assert_eq!(executor_relation_v3(&primary, &child), R::Different);
    let mut alias = child.clone();
    alias.actor = actor("display-alias");
    assert_eq!(executor_relation_v3(&child, &alias), R::Same);
    let mut unqualified_hybrid = reviewer.clone();
    unqualified_hybrid.executor.namespace = ActorId::new("claude").unwrap();
    unqualified_hybrid.executor.qualification_domain = digest(55);
    assert_eq!(
        executor_relation_v3(&primary, &unqualified_hybrid),
        R::Unknown
    );
    // A typed fixture for a future trusted compound source producer, not proof
    // that any Claude/pi/OpenCode adapter is installed or can currently admit.
    unqualified_hybrid.executor.qualification_domain =
        primary.executor.qualification_domain.clone();
    assert_eq!(
        executor_relation_v3(&primary, &unqualified_hybrid),
        R::Different
    );

    let original = ParticipantBasisV3::extend(
        None,
        digest(20),
        &child.actor,
        vec![row(&child, Role::Contributor)],
    )
    .unwrap();
    let frozen = ParticipantBasisV3::extend(
        Some(&original),
        digest(21),
        &primary.actor,
        vec![row(&primary, Role::Preparer)],
    )
    .unwrap();
    assert_eq!(frozen.participants().len(), 2);
    assert_eq!(
        frozen.independence_of(&child),
        R::Same,
        "primary publication cannot erase child authorship"
    );
    assert_eq!(frozen.independence_of(&alias), R::Same);
    assert_eq!(frozen.independence_of(&reviewer), R::Different);
    let later = ParticipantBasisV3::extend(
        Some(&frozen),
        digest(22),
        &reviewer.actor,
        vec![row(&reviewer, Role::Contributor)],
    )
    .unwrap();
    assert_eq!(
        later.independence_of(&reviewer),
        R::Same,
        "new candidate may not carry this review"
    );
    assert_ne!(later.root(), frozen.root());
    assert_eq!(
        ParticipantBasisV3::from_json(json!(&frozen)).unwrap(),
        frozen
    );

    let unresolved = ParticipantV3 {
        actor: actor("known-unresolved"),
        role: Role::Implementer,
        executor: None,
    };
    let unknown = ParticipantBasisV3::extend(
        Some(&frozen),
        digest(23),
        &primary.actor,
        vec![row(&primary, Role::Preparer), unresolved],
    )
    .unwrap();
    let next = ParticipantBasisV3::extend(
        Some(&unknown),
        digest(24),
        &primary.actor,
        vec![row(&primary, Role::Preparer)],
    )
    .unwrap();
    assert_eq!(next.independence_of(&reviewer), R::Unknown);
    let mut conflicting = primary.clone();
    conflicting.executor.executor_id = ActorId::new("conflicting").unwrap();
    let conflict = ParticipantBasisV3::extend(
        Some(&frozen),
        digest(25),
        &primary.actor,
        vec![row(&conflicting, Role::Preparer)],
    )
    .unwrap();
    assert_eq!(conflict.independence_of(&reviewer), R::Unknown);
    assert!(
        ParticipantBasisV3::extend(
            None,
            digest(20),
            &primary.actor,
            vec![row(&child, Role::Contributor)]
        )
        .is_err()
    );
    let mut wrong_actor = row(&primary, Role::Preparer);
    wrong_actor.actor = child.actor.clone();
    assert!(ParticipantBasisV3::extend(None, digest(20), &child.actor, vec![wrong_actor]).is_err());

    for field in [
        "schema_version",
        "participants",
        "content_root",
        "root",
        "previous_root",
    ] {
        let mut changed = json!(&frozen);
        changed.as_object_mut().unwrap().remove(field);
        assert!(
            ParticipantBasisV3::from_json(changed).is_err(),
            "missing {field}"
        );
    }
    let mut changed = json!(&frozen);
    changed["participants"][0]["role"] = json!("reviewer");
    assert!(ParticipantBasisV3::from_json(changed).is_err());
    let mut changed = json!(&frozen);
    changed["content_root"] = json!(digest(99));
    assert!(ParticipantBasisV3::from_json(changed).is_err());
}

/// One owner-level review lifecycle. Native source, durable publication and
/// public operation-first admission are separate Application obligations.
#[test]
fn modern_plan_review_binds_participants_sources_correction_and_carry() {
    use crate::identity::{ParticipantBasisV3, ReviewIdentityV3};
    use crate::review::{
        ReviewPacketResultDraftV1, ReviewResultChainV1, StructuredReviewFindingDraftV1,
    };
    use keelume_model::{ExecutorFactsV3, ParticipantRoleV3, ParticipantV3};
    use serde_json::json;

    let project = coverage_support::project();
    let candidate = coverage_support::corpus(DeclarationState::Frozen);
    let facts = |name: &str| {
        ExecutorFactsV3::from_json_v3(&serde_json::to_vec(&json!({
        "schema_version":3,"actor":{"session_id":"shared-session","agent_id":name},
        "executor":{"qualification_domain":digest(70),"namespace":"codex","executor_id":name},
        "context_id":name,"parent_context_id":"shared-session",
        "source":{"relative_path":format!("sessions/{name}.jsonl"),"record_line":2,
            "metadata_digest":digest(71),"record_digest":digest(72)}
    })).unwrap()).unwrap()
    };
    let author = facts("author");
    let participant = |facts: &ExecutorFactsV3| ParticipantV3 {
        actor: facts.actor.clone(),
        role: ParticipantRoleV3::Preparer,
        executor: Some(facts.clone()),
    };
    let basis =
        ParticipantBasisV3::extend(None, digest(73), &author.actor, vec![participant(&author)])
            .unwrap();
    let prepare = |candidate: &keelume_model::PlanRevision, basis: Option<ParticipantBasisV3>| {
        prepare_core_from_origin(
            &project,
            candidate,
            (
                author.actor.clone(),
                digest(74),
                PlanningStateRoot(digest(75)),
                digest(76),
                digest(76),
            ),
            basis,
        )
        .unwrap()
    };
    let matrix =
        initial_from_prepared(prepare(&candidate, Some(basis.clone())), &candidate).unwrap();
    let legacy = initial_from_prepared(prepare(&candidate, None), &candidate).unwrap();
    assert_ne!(
        matrix.candidate().candidate_root(),
        legacy.candidate().candidate_root()
    );
    assert_eq!(matrix.schema_version(), 3);
    let pass = |packet: &crate::review::ReviewPacketV1, reviewer: &ExecutorFactsV3| {
        ReviewPacketResultDraftV1 {
            reviewer: reviewer.actor.clone(),
            sequence: 1,
            previous_result_root: None,
            passed_obligations: packet
                .obligations()
                .iter()
                .map(|item| item.key().clone())
                .collect(),
            findings: vec![],
        }
    };
    let identity = |index: usize,
                    reviewer: &ExecutorFactsV3,
                    previous: Option<&ReviewResultChainV1>,
                    draft: &ReviewPacketResultDraftV1| {
        let disposition = ReviewResultChainV1::disposition_digest(
            &matrix,
            &matrix.packets[index],
            previous,
            draft.clone(),
        )
        .unwrap();
        ReviewIdentityV3::from_json(json!({"schema_version":3,"executor":reviewer,
            "transmitter":actor("transmitting-primary"),"owner_kind":"plan",
            "candidate_root":matrix.candidate().candidate_root(),"participant_basis_root":basis.root(),
            "disposition_digest":disposition,"review_coverage_root":matrix.review_coverage_root(),"packet_index":index})).unwrap()
    };
    let reviewers = (0..matrix.packets.len())
        .map(|i| facts(&format!("reviewer-{i}")))
        .collect::<Vec<_>>();
    assert!(reviewers.len() > 1);
    let mut chains = Vec::new();
    for (index, packet) in matrix.packets.iter().enumerate() {
        let draft = pass(packet, &reviewers[index]);
        let source = identity(index, &reviewers[index], None, &draft);
        assert_eq!(ReviewIdentityV3::from_json(json!(&source)).unwrap(), source);
        assert_eq!(
            source.statement()["reviewer"],
            json!(reviewers[index].actor)
        );
        assert_eq!(
            ReviewResultChainV1::start(&matrix, packet, draft.clone())
                .unwrap_err()
                .code,
            Code::ReviewerIdentityUnproven
        );
        chains.push(
            ReviewResultChainV1::start_with_identity(&matrix, packet, draft, Some(source)).unwrap(),
        );
    }
    let original = chains.clone();
    let ready = ReviewGate::evaluate(&matrix, &chains).unwrap().evaluation;
    assert!(ready.ready_for_publication());

    // Different ActorRef spelling cannot turn a participant into a reviewer.
    let mut alias = author.clone();
    alias.actor = actor("alias-for-author");
    let draft = pass(&matrix.packets[0], &alias);
    let source = identity(0, &alias, None, &draft);
    assert_eq!(
        ReviewResultChainV1::start_with_identity(&matrix, &matrix.packets[0], draft, Some(source))
            .unwrap_err()
            .code,
        Code::ReviewerIsCandidateAuthor
    );
    // The same executor cannot fill two independent slots, even with aliases.
    let mut alias = reviewers[0].clone();
    alias.actor = actor("alias-for-reviewer");
    let draft = pass(&matrix.packets[1], &alias);
    let source = identity(1, &alias, None, &draft);
    let reused =
        ReviewResultChainV1::start_with_identity(&matrix, &matrix.packets[1], draft, Some(source))
            .unwrap();
    let mut duplicate = chains.clone();
    duplicate[1] = reused;
    assert_eq!(
        ReviewGate::evaluate(&matrix, &duplicate).unwrap_err().code,
        Code::ReviewerIdentityReuse
    );

    let packet = &matrix.packets[0];
    let old_root = chains[0].latest_result_root().clone();
    let mut correction = pass(packet, &reviewers[0]);
    correction.sequence = 2;
    correction.previous_result_root = Some(old_root.clone());
    let key = correction.passed_obligations.remove(0);
    correction.findings.push(StructuredReviewFindingDraftV1 {
        obligation_key: key,
        severity: FindingSeverity::Major,
        summary: text("withdraw false PASS"),
    });
    let source = identity(0, &reviewers[0], Some(&chains[0]), &correction);
    let mut wrong = json!(&source);
    wrong["disposition_digest"] = json!(digest(999));
    assert_eq!(
        chains[0]
            .append_with_identity(
                &matrix,
                correction.clone(),
                Some(ReviewIdentityV3::from_json(wrong).unwrap())
            )
            .unwrap_err()
            .code,
        Code::ReviewerIdentityUnproven
    );
    let mut changed_executor = reviewers[0].clone();
    changed_executor.executor.executor_id = ActorId::new("not-the-original-executor").unwrap();
    let wrong = identity(0, &changed_executor, Some(&chains[0]), &correction);
    assert_eq!(
        chains[0]
            .append_with_identity(&matrix, correction.clone(), Some(wrong))
            .unwrap_err()
            .code,
        Code::ResultChainBroken
    );
    chains[0] = chains[0]
        .append_with_identity(&matrix, correction, Some(source))
        .unwrap();
    assert_eq!(chains[0].results()[0].result_root(), &old_root);
    let changed = ReviewGate::evaluate(&matrix, &chains).unwrap().evaluation;
    assert!(!changed.ready_for_publication());
    assert_eq!(changed.open_findings().len(), 1);
    let mut corrected = pass(packet, &reviewers[0]);
    corrected.sequence = 3;
    corrected.previous_result_root = Some(chains[0].latest_result_root().clone());
    let source = identity(0, &reviewers[0], Some(&chains[0]), &corrected);
    chains[0] = chains[0]
        .append_with_identity(&matrix, corrected, Some(source))
        .unwrap();
    assert!(
        ReviewGate::evaluate(&matrix, &chains)
            .unwrap()
            .evaluation
            .ready_for_publication()
    );
    assert_eq!(chains[1..], original[1..]);

    let mut next = candidate.clone();
    next.revision = keelume_model::Revision::new(candidate.revision.get() + 1).unwrap();
    next.goal = text("Changed Plan, original independent reviewer now contributed");
    let next_basis = ParticipantBasisV3::extend(
        Some(&basis),
        digest(77),
        &author.actor,
        vec![participant(&author), participant(&reviewers[0])],
    )
    .unwrap();
    let comparison = crate::CoverageCompiler::compare(
        crate::CoverageInputV1 {
            project: project.clone(),
            candidate: candidate.clone(),
        },
        crate::CoverageInputV1 {
            project: project.clone(),
            candidate: next.clone(),
        },
    )
    .unwrap();
    let delta = super::delta_from_prepared(
        prepare(&next, Some(next_basis)),
        &next,
        &matrix,
        &ready,
        comparison.clone(),
    )
    .unwrap();
    assert!(
        !delta.carried().is_empty(),
        "unaffected independent proof remains reusable"
    );
    assert!(
        delta
            .carried()
            .iter()
            .all(|proof| proof.reviewer() != &reviewers[0].actor)
    );
    ReviewGate::evaluate(&delta, &[]).unwrap();
    let legacy_dispositions = legacy
        .packets
        .iter()
        .enumerate()
        .map(|(i, _)| ReviewPacketDispositionRequestV1 {
            packet_index: i as u64,
            reviewer: actor(&format!("legacy-{i}")),
            findings: vec![],
        })
        .collect::<Vec<_>>();
    let old_ready = ReviewCompiler::evaluate_dispositions(&legacy, &legacy_dispositions).unwrap();
    let upgraded = super::delta_from_prepared(
        prepare(&next, Some(basis.clone())),
        &next,
        &legacy,
        &old_ready,
        comparison,
    )
    .unwrap();
    assert!(
        upgraded.carried().is_empty(),
        "legacy PASS is not modern source proof"
    );

    let unknown = ParticipantBasisV3::extend(
        Some(&basis),
        digest(78),
        &author.actor,
        vec![
            participant(&author),
            ParticipantV3 {
                actor: actor("unverified-legacy"),
                role: ParticipantRoleV3::Contributor,
                executor: None,
            },
        ],
    )
    .unwrap();
    let unresolved = initial_from_prepared(prepare(&candidate, Some(unknown)), &candidate).unwrap();
    let draft = pass(&unresolved.packets[0], &reviewers[0]);
    assert_eq!(
        ReviewResultChainV1::start_with_identity(
            &unresolved,
            &unresolved.packets[0],
            draft,
            original[0].latest_result().identity().cloned()
        )
        .unwrap_err()
        .code,
        Code::ReviewerIdentityUnproven
    );
}

#[test]
fn synthetic_recorded_facts_remove_entire_normal_slot_and_preserve_finding() {
    use super::{PreviousRecordedCandidateFacts, RecordedOriginFacts, compile_recorded_facts};
    use crate::identity::DeclaredParticipantBasisV1;
    use crate::review::result::{RecordedResultFacts, validate_recorded_result_content};
    use crate::review::{
        PlanFindingDispositionV1, PlanReviewFindingDraftV1, PlanReviewOpenFindingV1,
        PlanReviewPassedObligationV1, ReviewLensV1, ReviewObligationRowV1, ReviewPacketV1,
        ReviewSlotKeyV1, ReviewSlotRoleV1, pure_test_support,
    };
    use keelume_model::{
        DeclaredRef, GenerationId, OperationEpoch, PlanRef, PlanRevision, Revision,
    };

    // Synthetic owner inputs only. Neither plan has a responsibility contract:
    // this is the retained pure model, NOT a modern admitted Planning origin.
    // No public candidate, risk declaration, responsibility or genuine review is
    // changed. These two existing owner functions supply all observed results.
    let project = pure_test_support::project();
    let before = pure_test_support::plan_with_work_packages(1, Some(1), Vec::new());
    assert!(before.responsibility_contract.is_none());
    let generation = GenerationId::new(digest(400).as_str()).unwrap();
    let participants =
        DeclaredParticipantBasisV1::extend(generation.clone(), None, digest(401), Vec::new())
            .unwrap();
    let candidate_root = |candidate: &PlanRevision| {
        crate::compile::sha256(
            &keelume_model::canonicalize_json_value_v1(&serde_json::json!(candidate)).unwrap(),
        )
    };
    let compile = |candidate: &PlanRevision,
                   previous: Option<(&PlanRevision, &[ReviewObligationRowV1])>,
                   open: &[PlanReviewOpenFindingV1]| {
        let root = candidate_root(candidate);
        let origin_root = digest(402 + candidate.revision.get());
        compile_recorded_facts(
            RecordedOriginFacts {
                project: &project,
                candidate,
                generation_id: &generation,
                candidate_root: &root,
                participant_basis: &participants,
                origin_root: &origin_root,
            },
            previous.map(|(candidate, obligations)| PreviousRecordedCandidateFacts {
                project: &project,
                candidate,
                obligations,
            }),
            &[],
            open,
        )
        .unwrap()
    };
    let reviewer = DeclaredRef::new("synthetic-owner-test-reviewer").unwrap();
    let operation = digest(410);
    let content = |candidate: &PlanRevision,
                   packet: &ReviewPacketV1,
                   passed: &[PlanReviewPassedObligationV1],
                   findings: &[PlanReviewFindingDraftV1],
                   predecessors: &[PlanReviewOpenFindingV1],
                   dispositions: &[PlanFindingDispositionV1]| {
        let reference = PlanRef {
            plan_id: candidate.id.clone(),
            revision: candidate.revision,
        };
        let root = candidate_root(candidate);
        validate_recorded_result_content(
            RecordedResultFacts {
                generation_id: &generation,
                candidate_ref: &reference,
                candidate_root: &root,
                operation_epoch: Some(OperationEpoch::new(1).unwrap()),
                operation_id: &operation,
                packet_root: packet.packet_root(),
                slot: packet.slot,
                reviewer_reference: &reviewer,
                passed_obligations: passed,
                findings,
                predecessor_dispositions: dispositions,
            },
            packet,
            predecessors,
        )
    };
    let slot = ReviewSlotKeyV1 {
        lens: ReviewLensV1::Adversarial,
        role: ReviewSlotRoleV1::Secondary,
    };
    let original = compile(&before, None, &[]);
    let source_packet = original
        .packets
        .iter()
        .find(|packet| packet.slot == slot)
        .unwrap();
    assert!(!source_packet.obligations.is_empty());
    assert!(
        original
            .obligations
            .iter()
            .any(|row| row.required_slots.contains(&slot))
    );
    let row = &source_packet.obligations[0];
    let drafts = [PlanReviewFindingDraftV1 {
        obligation_key: row.key.clone(),
        obligation_root: row.obligation_root.clone(),
        severity: FindingSeverity::Minor,
        summary: text("Synthetic owner-test question; no genuine reviewer judgment"),
    }];
    let passes = source_packet
        .obligations
        .iter()
        .skip(1)
        .map(|row| PlanReviewPassedObligationV1 {
            obligation_key: row.key.clone(),
            obligation_root: row.obligation_root.clone(),
        })
        .collect::<Vec<_>>();
    let open = content(&before, source_packet, &passes, &drafts, &[], &[]).unwrap();
    assert_eq!(open.len(), 1);
    let binding = open[0].binding();
    assert_eq!(binding.source_slot(), slot);
    assert_eq!(binding.disposition_slot(), slot);

    // The complete synthetic source semantics changes, rather than overriding
    // risk/slot rows. There is no mandatory modern contract to remove here.
    let mut after = before.clone();
    after.revision = Revision::new(before.revision.get() + 1).unwrap();
    after.requirements[0].kind = keelume_model::RequirementKind::Behavior;
    assert!(after.responsibility_contract.is_none());
    let successor = compile(&after, Some((&before, &original.obligations)), &open);
    assert!(
        successor
            .obligations
            .iter()
            .all(|row| !row.required_slots.contains(&slot))
    );
    let packet = successor
        .packets
        .iter()
        .find(|packet| packet.slot == slot)
        .unwrap();
    assert!(
        packet.obligations.is_empty(),
        "the entire normal slot must be absent"
    );
    assert_eq!(successor.predecessor_findings, open);
    let continuation = successor
        .continuations
        .iter()
        .find(|item| item.binding.finding_root() == binding.finding_root())
        .unwrap();
    assert_eq!(continuation.binding, binding);

    assert_eq!(
        content(&after, packet, &[], &[], &open, &[])
            .unwrap_err()
            .code,
        Code::FindingTargetMismatch
    );
    let keep_open = [PlanFindingDispositionV1::Open {
        binding: binding.clone(),
    }];
    assert_eq!(
        content(&after, packet, &[], &[], &open, &keep_open).unwrap(),
        open
    );
    let mut wrong_binding = binding.clone();
    wrong_binding.disposition_slot.role = ReviewSlotRoleV1::Primary;
    assert_eq!(
        content(
            &after,
            packet,
            &[],
            &[],
            &open,
            &[PlanFindingDispositionV1::Open {
                binding: wrong_binding
            }]
        )
        .unwrap_err()
        .code,
        Code::FindingTargetMismatch
    );
    let not_applicable = [PlanFindingDispositionV1::NotApplicable {
        binding: binding.clone(),
        applicability_reason: text("Synthetic source no longer includes this governance behavior"),
    }];
    assert!(
        content(&after, packet, &[], &[], &open, &not_applicable)
            .unwrap()
            .is_empty()
    );

    // Recompilation is deterministic; it is NOT durable replay/reopen or a
    // readiness/approval claim. Those require an admitted current origin.
    let rebuilt_original = compile(&before, None, &[]);
    let rebuilt_packet = rebuilt_original
        .packets
        .iter()
        .find(|packet| packet.slot == slot)
        .unwrap();
    let rebuilt_open = content(&before, rebuilt_packet, &passes, &drafts, &[], &[]).unwrap();
    assert_eq!(rebuilt_open, open);
    let rebuilt = compile(
        &after,
        Some((&before, &rebuilt_original.obligations)),
        &rebuilt_open,
    );
    assert_eq!(
        serde_json::to_value(&rebuilt).unwrap(),
        serde_json::to_value(&successor).unwrap()
    );
}
