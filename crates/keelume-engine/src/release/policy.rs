use std::collections::{BTreeMap, BTreeSet};

use keelume_model::{
    ActorId, ActorRef, AttemptId, AttemptState, EvidenceId, EvidenceResult, PlanRef, ProjectId,
    ReviewVerdict, Sha256Digest, VerificationId, VerificationTier, WorkPackageId,
    WorkPackageSpecRef,
};

use crate::{
    ActiveSelection, AttemptErrorV1, AttemptObjectKeyV1, CompilationInput,
    EffectiveWorkPackageRowV1, EvidenceClassV1, EvidenceErrorObjectV1, EvidenceErrorV1,
    EvidenceRecordV1, EvidenceStateV1, PlanTransitionErrorCodeV1, PlanTransitionErrorV1,
    PlanTransitionObjectKeyV1, PlanTransitionProjectionV1,
};

use super::{
    ReleaseBlockReasonV1, ReleaseCapabilityRowV1, ReleaseErrorCodeV1, ReleaseErrorObjectV1,
    ReleaseErrorV1, ReleaseEvidenceStatusV1, ReleaseHumanApprovalV1, ReleaseReconcileRequestV1,
    ReleaseRequirementRowV1, ReleaseReviewConfirmationV1, ReleaseSnapshotV1, ReleaseSourceProofV1,
    ReleaseStatsV1, ReleaseVerificationRowV1, roots,
};

pub(super) struct SourceContext {
    pub(super) source: ReleaseSourceProofV1,
    pub(super) implementer: ActorRef,
    pub(super) pass_reviewer: ActorRef,
    pub(super) participants: Vec<keelume_model::ParticipantV3>,
}

pub(super) fn validate_evidence_project(
    project_id: &ProjectId,
    evidence: &EvidenceStateV1,
) -> Result<(), ReleaseErrorV1> {
    validate_evidence_projects(
        project_id,
        evidence
            .records()
            .iter()
            .map(|record| record.manifest().project_id()),
    )
}

fn validate_evidence_projects<'a>(
    project_id: &ProjectId,
    mut observed_projects: impl Iterator<Item = &'a ProjectId>,
) -> Result<(), ReleaseErrorV1> {
    if observed_projects.any(|observed| observed != project_id) {
        // Same translation as EvidenceService's WorkspaceMismatch error.
        return Err(upstream_store());
    }
    Ok(())
}

pub(super) fn find_plan<'a>(
    input: &'a CompilationInput,
    reference: &PlanRef,
) -> Result<&'a keelume_model::PlanRevision, ReleaseErrorV1> {
    input
        .plans
        .iter()
        .find(|plan| plan.id == reference.plan_id && plan.revision == reference.revision)
        .ok_or_else(|| upstream_plan(reference.clone()))
}

pub(super) fn selected_specs(
    input: &CompilationInput,
    selection: &ActiveSelection,
) -> Result<BTreeMap<(WorkPackageId, u64), keelume_model::WorkPackageSpecRevision>, ReleaseErrorV1>
{
    let selected = selection
        .work_package_specs
        .iter()
        .map(spec_key)
        .collect::<BTreeSet<_>>();
    let result = input
        .work_package_specs
        .iter()
        .filter(|spec| selected.contains(&(spec.work_package_id.clone(), spec.revision.get())))
        .map(|spec| {
            (
                (spec.work_package_id.clone(), spec.revision.get()),
                spec.clone(),
            )
        })
        .collect::<BTreeMap<_, _>>();
    if result.len() != selected.len() {
        return Err(upstream_store());
    }
    Ok(result)
}

pub(super) fn spec_key(reference: &WorkPackageSpecRef) -> (WorkPackageId, u64) {
    (reference.work_package_id.clone(), reference.revision.get())
}

pub(super) fn require_work_package_sets(
    projection: &PlanTransitionProjectionV1,
    compiled_work_packages: &[WorkPackageId],
) -> Result<(), ReleaseErrorV1> {
    let projected = projection
        .rows()
        .iter()
        .map(|row| row.work_package_id().clone())
        .collect::<BTreeSet<_>>();
    let compiled = compiled_work_packages
        .iter()
        .cloned()
        .collect::<BTreeSet<_>>();
    if projected == compiled && projection.rows().len() == compiled_work_packages.len() {
        Ok(())
    } else {
        Err(upstream_store())
    }
}

/// Borrowed release-relevant observations. Both complete records and checked
/// Current descriptors enter the identical compatibility/selection policy.
#[derive(Clone, Copy)]
pub(super) struct EvidenceFacts<'a> {
    project: &'a ProjectId,
    work_package: &'a WorkPackageId,
    verification: &'a VerificationId,
    specification: &'a WorkPackageSpecRef,
    semantic: &'a Sha256Digest,
    attempt: &'a AttemptId,
    diff: &'a Sha256Digest,
    commit: &'a keelume_model::GitCommitId,
    class: EvidenceClassV1,
    result: EvidenceResult,
    obligation: &'a Sha256Digest,
    record_root: &'a Sha256Digest,
    manifest_root: &'a Sha256Digest,
}

impl<'a> EvidenceFacts<'a> {
    pub(super) fn from_record(record: &'a EvidenceRecordV1) -> Self {
        let manifest = record.manifest();
        Self {
            project: manifest.project_id(),
            work_package: manifest.work_package_id(),
            verification: manifest.verification_id(),
            specification: manifest.work_package_spec_ref(),
            semantic: manifest.work_package_spec_semantic_digest(),
            attempt: manifest.attempt_id(),
            diff: manifest.fixed_diff_root(),
            commit: manifest.implementation_commit(),
            class: manifest.class(),
            result: manifest.result(),
            obligation: manifest.obligation_root(),
            record_root: record.record_root(),
            manifest_root: record.manifest_root(),
        }
    }

    pub(super) fn from_summary(record: &'a crate::evidence::EvidenceRecordSummaryV1) -> Self {
        Self {
            project: record.project_id(),
            work_package: record.work_package_id(),
            verification: record.verification_id(),
            specification: record.work_package_spec_ref(),
            semantic: record.work_package_spec_semantic_digest(),
            attempt: record.attempt_id(),
            diff: record.fixed_diff_root(),
            commit: record.implementation_commit(),
            class: record.class(),
            result: record.result(),
            obligation: record.obligation_root(),
            record_root: record.record_root(),
            manifest_root: record.manifest_root(),
        }
    }
}

pub(super) type EvidenceIndex<'a> =
    BTreeMap<(WorkPackageId, VerificationId), Vec<EvidenceFacts<'a>>>;

pub(super) fn index_evidence<'a>(
    evidence: impl Iterator<Item = EvidenceFacts<'a>>,
    stats: &mut ReleaseStatsV1,
) -> Result<EvidenceIndex<'a>, ReleaseErrorV1> {
    let mut index = BTreeMap::new();
    for record in evidence {
        ReleaseStatsV1::increment(&mut stats.evidence_records_visited)?;
        index
            .entry((record.work_package.clone(), record.verification.clone()))
            .or_insert_with(Vec::new)
            .push(record);
    }
    Ok(index)
}

pub(super) fn build_capability(
    row: &EffectiveWorkPackageRowV1,
    work_package_spec: Option<&keelume_model::WorkPackageSpecRevision>,
    attempt: Option<&crate::attempt::AttemptRecordV1>,
    evidence_index: &EvidenceIndex<'_>,
    project_id: &ProjectId,
    stats: &mut ReleaseStatsV1,
) -> Result<(ReleaseCapabilityRowV1, Option<SourceContext>), ReleaseErrorV1> {
    let mut reasons = Vec::new();
    let source_context = match (row.work_package_spec(), row.accepted()) {
        (Some(work_package_proof), Some(accepted)) => classify_source(
            attempt
                .ok_or(())
                .and_then(|record| source_from_attempt(row, work_package_proof, accepted, record)),
            &mut reasons,
        ),
        _ => {
            reasons.push(ReleaseBlockReasonV1::CapabilityMissing);
            None
        }
    };
    if source_context.is_some()
        && (!row.accepted_usable()
            || !row.active_work_package_blocker_roots().is_empty()
            || !row.active_plan_blocker_roots().is_empty())
    {
        reasons.push(ReleaseBlockReasonV1::CapabilityBlocked);
    }
    if !row.dependency_ready() {
        reasons.push(ReleaseBlockReasonV1::DependencyNotReady);
    }

    let mut verification_rows = Vec::new();
    let mut test_evidence_roots = Vec::new();
    let mut behavior_evidence_roots = Vec::new();
    if let Some(work_package_spec) = work_package_spec {
        for definition in &work_package_spec.verifications {
            ReleaseStatsV1::increment(&mut stats.verifications_visited)?;
            let verification = build_verification(
                work_package_spec,
                definition,
                source_context.as_ref().map(|value| &value.source),
                evidence_index,
                project_id,
                stats,
            )?;
            if let Some(reason) = verification.block_reason {
                reasons.push(reason);
            }
            if verification.evidence_status == ReleaseEvidenceStatusV1::Proven
                && let (Some(class), Some(record_root)) = (
                    verification.evidence_class,
                    verification.evidence_record_root.clone(),
                )
            {
                match class {
                    EvidenceClassV1::Structural
                    | EvidenceClassV1::Targeted
                    | EvidenceClassV1::Regression => test_evidence_roots.push(record_root),
                    EvidenceClassV1::Runtime | EvidenceClassV1::Packaging => {
                        behavior_evidence_roots.push(record_root)
                    }
                }
            }
            verification_rows.push(verification);
        }
    }
    verification_rows.sort_by(|left, right| left.verification_id.cmp(&right.verification_id));
    roots::sort_digests(&mut test_evidence_roots);
    roots::sort_digests(&mut behavior_evidence_roots);
    if test_evidence_roots.is_empty() {
        reasons.push(ReleaseBlockReasonV1::MissingTestEvidence);
    }
    if behavior_evidence_roots.is_empty() {
        reasons.push(ReleaseBlockReasonV1::MissingBehaviorEvidence);
    }
    normalize_reasons(&mut reasons);
    let mut active_work_package_blocker_roots = row.active_work_package_blocker_roots().clone();
    let mut active_plan_blocker_roots = row.active_plan_blocker_roots().clone();
    roots::sort_digests(&mut active_work_package_blocker_roots);
    roots::sort_digests(&mut active_plan_blocker_roots);
    let mut dependency_work_package_ids = row.dependency_work_package_ids().clone();
    dependency_work_package_ids.sort();
    dependency_work_package_ids.dedup();
    let mut capability = ReleaseCapabilityRowV1 {
        work_package_id: row.work_package_id().clone(),
        effective_row_root: row.row_root().clone(),
        source: source_context.as_ref().map(|value| value.source.clone()),
        verification_rows,
        active_work_package_blocker_roots,
        active_plan_blocker_roots,
        dependency_work_package_ids,
        dependency_ready: row.dependency_ready(),
        test_evidence_roots,
        behavior_evidence_roots,
        release_eligible: reasons.is_empty(),
        block_reasons: reasons,
        row_root: Sha256Digest::zero(),
    };
    capability.row_root = roots::capability(&capability)?;
    Ok((capability, source_context))
}

pub(super) fn source_from_attempt(
    row: &EffectiveWorkPackageRowV1,
    work_package_proof: &crate::EffectiveWorkPackageSpecProofV1,
    accepted: &crate::EffectiveAcceptedCapabilityV1,
    record: &crate::attempt::AttemptRecordV1,
) -> Result<SourceContext, ()> {
    let fixed = record.fixed_diff().as_ref().ok_or(())?;
    let review = record.review_receipts().last().ok_or(())?;
    source_from_facts(SourceFacts {
        work_package_id: row.work_package_id(),
        proof_work_package_id: work_package_proof.work_package_id(),
        proof_mode: work_package_proof.mode(),
        accepted_mode: accepted.mode(),
        proof_target_plan: work_package_proof.target_plan_ref(),
        accepted_target_plan: accepted.target_plan_ref(),
        proof_work_package_spec: work_package_proof.work_package_spec_ref(),
        accepted_work_package_spec: accepted.work_package_spec_ref(),
        proof_effective_root: work_package_proof.effective_work_package_spec_root(),
        accepted_effective_root: accepted.effective_work_package_spec_root(),
        attempt_state: record.attempt().state,
        attempt_id: &record.attempt().id,
        attempt_work_package_spec: &record.attempt().work_package_spec,
        attempt_plan: &record.attempt().plan,
        attempt_project: &record.attempt().project_id,
        attempt_implementation_commit: record.attempt().implementation_commit.as_ref(),
        accepted_attempt_id: accepted.attempt_id(),
        record_root: record.record_root(),
        accepted_record_root: accepted.accepted_record_root(),
        recorded_fixed_diff_root: record.fixed_diff_root().as_ref(),
        fixed_diff_root: fixed.root(),
        fixed_attempt_id: fixed.attempt_id(),
        fixed_plan: fixed.plan_ref(),
        accepted_source_plan: accepted.source_plan_ref(),
        fixed_project: fixed.project_id(),
        fixed_work_package_spec: fixed.work_package_spec_ref(),
        fixed_implementation_commit: fixed.implementation_commit(),
        review_verdict: review.verdict(),
        review_fixed_diff_root: review.fixed_diff_root(),
        proof_semantic_digest: work_package_proof.work_package_spec_semantic_digest(),
        attempt_readiness_root: accepted.attempt_readiness_root(),
        review_root: review.root(),
        implementer: record.implementer(),
        reviewer: review.reviewer(),
        participants: record.participant_basis().as_ref(),
        review_source: review.review_source().as_ref(),
    })
}

// Private readonly projection of the existing source gate. These values cannot
// construct a public capability; the owner still obtains them from sealed rows.
#[derive(Clone, Copy)]
struct SourceFacts<'a> {
    work_package_id: &'a WorkPackageId,
    proof_work_package_id: &'a WorkPackageId,
    proof_mode: crate::EffectiveProofModeV1,
    accepted_mode: crate::EffectiveProofModeV1,
    proof_target_plan: &'a PlanRef,
    accepted_target_plan: &'a PlanRef,
    proof_work_package_spec: &'a WorkPackageSpecRef,
    accepted_work_package_spec: &'a WorkPackageSpecRef,
    proof_effective_root: &'a Sha256Digest,
    accepted_effective_root: &'a Sha256Digest,
    attempt_state: AttemptState,
    attempt_id: &'a AttemptId,
    attempt_work_package_spec: &'a WorkPackageSpecRef,
    attempt_plan: &'a PlanRef,
    attempt_project: &'a ProjectId,
    attempt_implementation_commit: Option<&'a keelume_model::GitCommitId>,
    accepted_attempt_id: &'a AttemptId,
    record_root: &'a Sha256Digest,
    accepted_record_root: &'a Sha256Digest,
    recorded_fixed_diff_root: Option<&'a Sha256Digest>,
    fixed_diff_root: &'a Sha256Digest,
    fixed_attempt_id: &'a AttemptId,
    fixed_plan: &'a PlanRef,
    accepted_source_plan: &'a PlanRef,
    fixed_project: &'a ProjectId,
    fixed_work_package_spec: &'a WorkPackageSpecRef,
    fixed_implementation_commit: &'a keelume_model::GitCommitId,
    review_verdict: ReviewVerdict,
    review_fixed_diff_root: &'a Sha256Digest,
    proof_semantic_digest: &'a Sha256Digest,
    attempt_readiness_root: &'a Sha256Digest,
    review_root: &'a Sha256Digest,
    implementer: &'a ActorRef,
    reviewer: &'a ActorRef,
    participants: Option<&'a crate::identity::ParticipantBasisV3>,
    review_source: Option<&'a crate::identity::ReviewIdentityV3>,
}

fn source_from_facts(facts: SourceFacts<'_>) -> Result<SourceContext, ()> {
    if facts.work_package_id != facts.proof_work_package_id
        || facts.proof_mode != facts.accepted_mode
        || facts.proof_target_plan != facts.accepted_target_plan
        || facts.proof_work_package_spec != facts.accepted_work_package_spec
        || facts.proof_effective_root != facts.accepted_effective_root
        || facts.attempt_state != AttemptState::Accepted
        || facts.attempt_id != facts.accepted_attempt_id
        || facts.attempt_work_package_spec != facts.accepted_work_package_spec
        || facts.record_root != facts.accepted_record_root
        || facts.recorded_fixed_diff_root != Some(facts.fixed_diff_root)
        || facts.fixed_attempt_id != facts.accepted_attempt_id
        || facts.fixed_plan != facts.accepted_source_plan
        || facts.attempt_plan != facts.accepted_source_plan
        || facts.fixed_project != facts.attempt_project
        || facts.fixed_work_package_spec != facts.accepted_work_package_spec
        || facts.fixed_implementation_commit
            != &facts.attempt_implementation_commit.cloned().ok_or(())?
        || facts.review_verdict != ReviewVerdict::Pass
        || facts.review_fixed_diff_root != facts.fixed_diff_root
    {
        return Err(());
    }
    let mut source = ReleaseSourceProofV1 {
        work_package_id: facts.work_package_id.clone(),
        effective_mode: facts.accepted_mode,
        work_package_spec_ref: facts.accepted_work_package_spec.clone(),
        work_package_spec_semantic_digest: facts.proof_semantic_digest.clone(),
        effective_work_package_spec_root: facts.accepted_effective_root.clone(),
        attempt_id: facts.accepted_attempt_id.clone(),
        attempt_readiness_root: facts.attempt_readiness_root.clone(),
        accepted_record_root: facts.accepted_record_root.clone(),
        fixed_diff_root: facts.fixed_diff_root.clone(),
        implementation_commit: facts.fixed_implementation_commit.clone(),
        pass_review_root: facts.review_root.clone(),
        source_root: Sha256Digest::zero(),
    };
    source.source_root = roots::source(&source).map_err(|_| ())?;
    Ok(SourceContext {
        source,
        implementer: facts.implementer.clone(),
        pass_reviewer: facts.reviewer.clone(),
        participants: {
            let mut rows = facts.participants.map_or_else(
                || {
                    vec![keelume_model::ParticipantV3 {
                        actor: facts.implementer.clone(),
                        role: keelume_model::ParticipantRoleV3::Implementer,
                        executor: None,
                    }]
                },
                |basis| basis.participants().to_vec(),
            );
            // A PASS author contributes to the release basis and is excluded
            // from its fresh reconciliation review, without becoming a writer.
            rows.push(keelume_model::ParticipantV3 {
                actor: facts.reviewer.clone(),
                role: keelume_model::ParticipantRoleV3::Contributor,
                executor: facts.review_source.map(|source| source.executor().clone()),
            });
            rows
        },
    })
}

// Keep the failure classification shared by every source failure (including
// missing records and root errors), not merely by the extracted identity check.
fn classify_source(
    result: Result<SourceContext, ()>,
    reasons: &mut Vec<ReleaseBlockReasonV1>,
) -> Option<SourceContext> {
    match result {
        Ok(source) => Some(source),
        Err(()) => {
            reasons.push(ReleaseBlockReasonV1::AcceptedIdentityMismatch);
            None
        }
    }
}

pub(super) fn build_verification(
    work_package_spec: &keelume_model::WorkPackageSpecRevision,
    definition: &keelume_model::VerificationDefinition,
    source: Option<&ReleaseSourceProofV1>,
    evidence_index: &EvidenceIndex<'_>,
    project_id: &ProjectId,
    stats: &mut ReleaseStatsV1,
) -> Result<ReleaseVerificationRowV1, ReleaseErrorV1> {
    let mut candidate = None;
    if let Some(source) = source
        && let Some(records) = evidence_index.get(&(
            work_package_spec.work_package_id.clone(),
            definition.id.clone(),
        ))
    {
        for record in records.iter().rev() {
            ReleaseStatsV1::increment(&mut stats.evidence_candidates_compared)?;
            if compatible(record, definition.tier, source, project_id) {
                candidate = Some(*record);
                break;
            }
        }
    }
    let (status, class, obligation, record_root, manifest_root, block_reason) = match candidate {
        None => (
            ReleaseEvidenceStatusV1::Missing,
            None,
            None,
            None,
            None,
            Some(ReleaseBlockReasonV1::VerificationEvidenceMissing),
        ),
        Some(record) if record.result == EvidenceResult::Pass => (
            ReleaseEvidenceStatusV1::Proven,
            Some(record.class),
            Some(record.obligation.clone()),
            Some(record.record_root.clone()),
            Some(record.manifest_root.clone()),
            None,
        ),
        Some(record) => (
            ReleaseEvidenceStatusV1::Rejected,
            Some(record.class),
            Some(record.obligation.clone()),
            Some(record.record_root.clone()),
            Some(record.manifest_root.clone()),
            Some(ReleaseBlockReasonV1::VerificationEvidenceRejected),
        ),
    };
    let mut acceptance_ids = definition.acceptance_ids.clone();
    acceptance_ids.sort();
    acceptance_ids.dedup();
    let mut row = ReleaseVerificationRowV1 {
        work_package_id: work_package_spec.work_package_id.clone(),
        verification_id: definition.id.clone(),
        acceptance_ids,
        tier: definition.tier,
        obligation_root: obligation,
        evidence_status: status,
        evidence_class: class,
        evidence_record_root: record_root,
        evidence_manifest_root: manifest_root,
        block_reason,
        row_root: Sha256Digest::zero(),
    };
    row.row_root = roots::verification(&row)?;
    Ok(row)
}

pub(super) fn compatible(
    record: &EvidenceFacts<'_>,
    tier: VerificationTier,
    source: &ReleaseSourceProofV1,
    project_id: &ProjectId,
) -> bool {
    record.project == project_id
        && record.work_package == source.work_package_id()
        && record.specification == source.work_package_spec_ref()
        && record.semantic == source.work_package_spec_semantic_digest()
        && record.attempt == source.attempt_id()
        && record.diff == source.fixed_diff_root()
        && record.commit == source.implementation_commit()
        && class_matches_tier(tier, record.class)
}

pub(super) fn class_matches_tier(tier: VerificationTier, class: EvidenceClassV1) -> bool {
    matches!(
        (tier, class),
        (
            VerificationTier::Targeted,
            EvidenceClassV1::Structural | EvidenceClassV1::Targeted
        ) | (VerificationTier::Regression, EvidenceClassV1::Regression)
            | (
                VerificationTier::Runtime,
                EvidenceClassV1::Runtime | EvidenceClassV1::Packaging
            )
    )
}

pub(super) fn build_requirement(
    requirement: &keelume_model::RequirementClaim,
    work_package_spec: Option<&keelume_model::WorkPackageSpecRevision>,
    capability: &ReleaseCapabilityRowV1,
) -> Result<ReleaseRequirementRowV1, ReleaseErrorV1> {
    let mut acceptance_ids = work_package_spec
        .into_iter()
        .flat_map(|spec| spec.acceptance.iter())
        .filter(|criterion| criterion.requirement_ids.contains(&requirement.id))
        .map(|criterion| criterion.id.clone())
        .collect::<Vec<_>>();
    acceptance_ids.sort();
    acceptance_ids.dedup();
    let acceptance_set = acceptance_ids.iter().cloned().collect::<BTreeSet<_>>();
    let mut verification_ids = work_package_spec
        .into_iter()
        .flat_map(|spec| spec.verifications.iter())
        .filter(|definition| {
            definition
                .acceptance_ids
                .iter()
                .any(|id| acceptance_set.contains(id))
        })
        .map(|definition| definition.id.clone())
        .collect::<Vec<_>>();
    verification_ids.sort();
    verification_ids.dedup();
    let verification_set = verification_ids.iter().cloned().collect::<BTreeSet<_>>();
    let mut test_evidence_roots = Vec::new();
    let mut behavior_evidence_roots = Vec::new();
    for row in &capability.verification_rows {
        if !verification_set.contains(&row.verification_id)
            || row.evidence_status != ReleaseEvidenceStatusV1::Proven
        {
            continue;
        }
        let Some(root) = row.evidence_record_root.clone() else {
            continue;
        };
        match row.evidence_class {
            Some(
                EvidenceClassV1::Structural
                | EvidenceClassV1::Targeted
                | EvidenceClassV1::Regression,
            ) => test_evidence_roots.push(root),
            Some(EvidenceClassV1::Runtime | EvidenceClassV1::Packaging) => {
                behavior_evidence_roots.push(root)
            }
            None => {}
        }
    }
    roots::sort_digests(&mut test_evidence_roots);
    roots::sort_digests(&mut behavior_evidence_roots);
    let mut block_reasons = capability.block_reasons.clone();
    if test_evidence_roots.is_empty() {
        block_reasons.push(ReleaseBlockReasonV1::MissingTestEvidence);
    }
    if behavior_evidence_roots.is_empty() {
        block_reasons.push(ReleaseBlockReasonV1::MissingBehaviorEvidence);
    }
    normalize_reasons(&mut block_reasons);
    let mut row = ReleaseRequirementRowV1 {
        requirement_id: requirement.id.clone(),
        title: requirement.title.clone(),
        kind: requirement.kind,
        owner_work_package_id: requirement.owner_work_package_id.clone(),
        acceptance_ids,
        verification_ids,
        source_root: capability
            .source
            .as_ref()
            .map(|source| source.source_root.clone()),
        test_evidence_roots,
        behavior_evidence_roots,
        capability_row_root: capability.row_root.clone(),
        release_eligible: block_reasons.is_empty(),
        block_reasons,
        row_root: Sha256Digest::zero(),
    };
    row.row_root = roots::requirement(&row)?;
    Ok(row)
}

pub(super) fn normalize_reasons(reasons: &mut Vec<ReleaseBlockReasonV1>) {
    reasons.sort_by_key(|reason| reason.rank());
    reasons.dedup();
}

pub(super) fn validate_review(
    review: &ReleaseReviewConfirmationV1,
    human: &ActorRef,
    snapshot: &ReleaseSnapshotV1,
    implementers: &BTreeSet<ActorId>,
    pass_reviewers: &BTreeSet<ActorId>,
) -> Result<Sha256Digest, ReleaseErrorV1> {
    if review.release_basis_root != snapshot.release_basis_root {
        return Err(actor_error(
            ReleaseErrorCodeV1::ReviewConfirmationMismatch,
            &review.actor,
        ));
    }
    if review.actor.session_id == human.session_id
        || implementers.contains(&review.actor.session_id)
        || pass_reviewers.contains(&review.actor.session_id)
    {
        return Err(actor_error(
            ReleaseErrorCodeV1::ReviewerNotFresh,
            &review.actor,
        ));
    }
    roots::review(review)
}

pub(super) fn validate_human(
    human: &ReleaseHumanApprovalV1,
    reviewer: &ActorRef,
    review_root: &Sha256Digest,
    snapshot: &ReleaseSnapshotV1,
) -> Result<Sha256Digest, ReleaseErrorV1> {
    if human.release_basis_root != snapshot.release_basis_root
        || &human.review_confirmation_root != review_root
        || human.actor.session_id == reviewer.session_id
    {
        return Err(actor_error(
            ReleaseErrorCodeV1::HumanApprovalMismatch,
            &human.actor,
        ));
    }
    roots::human(human)
}

pub(super) fn validate_request_schema(
    request: &ReleaseReconcileRequestV1,
) -> Result<(), ReleaseErrorV1> {
    if !matches!(request.schema_version, 1 | 3)
        || request.review.schema_version != request.schema_version
        || request.human_approval.schema_version != 1
        || (request.schema_version == 1
            && (request.review.review_origin.is_some() || request.command_intent_digest.is_some()))
    {
        return Err(ReleaseErrorV1::canonicalization());
    }
    Ok(())
}

pub(super) fn validate_modern_human(
    human: &ReleaseHumanApprovalV1,
    review: &ReleaseReviewConfirmationV1,
    review_root: &Sha256Digest,
    snapshot: &ReleaseSnapshotV1,
) -> Result<Sha256Digest, ReleaseErrorV1> {
    // The original observation remains in the human root. Eligibility follows
    // the exact reviewed semantic basis, not unrelated authority-head changes.
    if human.schema_version != 1
        || human.release_basis_root != snapshot.release_basis_root
        || &human.review_confirmation_root != review_root
        || human.actor == review.actor
    {
        return Err(actor_error(
            ReleaseErrorCodeV1::HumanApprovalMismatch,
            &human.actor,
        ));
    }
    roots::human(human)
}

pub(super) fn release_disposition(
    review: &ReleaseReviewConfirmationV1,
) -> Result<Sha256Digest, ReleaseErrorV1> {
    let mut unadmitted = review.clone();
    unadmitted.review_origin = None;
    roots::review(&unadmitted)
}

/// Shared new-write and durable-origin rule. Context production supplies the
/// actual exclusion basis; replay checks the exact persisted basis, not today.
/// Identity binds the report's original observation. A later audit-only cut
/// may differ, but cannot change that observation, disposition or participant set.
pub(super) fn validate_modern_review(
    review: &ReleaseReviewConfirmationV1,
    snapshot: &ReleaseSnapshotV1,
    participants: &crate::identity::ParticipantBasisV3,
) -> Result<Sha256Digest, ReleaseErrorV1> {
    use crate::identity::ExecutorRelationV3;
    let fail = || {
        actor_error(
            ReleaseErrorCodeV1::ReviewConfirmationMismatch,
            &review.actor,
        )
    };
    let origin = review.review_origin.as_ref().ok_or_else(fail)?;
    if review.schema_version != 3
        || origin.schema_version != 3
        || &origin.participants != participants
        || participants.content_root() != &snapshot.release_basis_root
        || participants.previous_root().is_some()
        || review.release_basis_root != snapshot.release_basis_root
        || !origin.identity.validates(
            "release",
            &review.actor,
            &review.observed_snapshot_root,
            participants,
            &release_disposition(review)?,
            None,
            None,
        )
    {
        return Err(fail());
    }
    if participants.independence_of(origin.identity.executor()) != ExecutorRelationV3::Different {
        return Err(actor_error(
            ReleaseErrorCodeV1::ReviewerNotFresh,
            &review.actor,
        ));
    }
    roots::review(review)
}

pub(super) fn release_incomplete(snapshot: &ReleaseSnapshotV1) -> ReleaseErrorV1 {
    if let Some(row) = snapshot
        .requirement_rows
        .iter()
        .filter(|row| !row.release_eligible)
        .min_by(|left, right| left.requirement_id.cmp(&right.requirement_id))
    {
        return ReleaseErrorV1::new(
            ReleaseErrorCodeV1::ReleaseIncomplete,
            Some(ReleaseErrorObjectV1::Requirement {
                requirement_id: row.requirement_id.clone(),
            }),
        );
    }
    if let Some(row) = snapshot
        .capability_rows
        .iter()
        .filter(|row| !row.release_eligible)
        .min_by(|left, right| left.work_package_id.cmp(&right.work_package_id))
    {
        return ReleaseErrorV1::new(
            ReleaseErrorCodeV1::ReleaseIncomplete,
            Some(ReleaseErrorObjectV1::WorkPackage {
                work_package_id: row.work_package_id.clone(),
            }),
        );
    }
    ReleaseErrorV1::new(
        ReleaseErrorCodeV1::ReleaseIncomplete,
        Some(ReleaseErrorObjectV1::Project {
            project_id: snapshot.project_id.clone(),
        }),
    )
}

pub(super) fn operation_conflict(operation_id: &Sha256Digest) -> ReleaseErrorV1 {
    ReleaseErrorV1::new(
        ReleaseErrorCodeV1::OperationConflict,
        Some(ReleaseErrorObjectV1::Operation {
            operation_id: operation_id.clone(),
        }),
    )
}

pub(super) fn actor_error(code: ReleaseErrorCodeV1, actor: &ActorRef) -> ReleaseErrorV1 {
    ReleaseErrorV1::new(
        code,
        Some(ReleaseErrorObjectV1::Actor {
            actor: actor.clone(),
        }),
    )
}

pub(super) fn map_plan_transition_error(
    error: PlanTransitionErrorV1,
    project_id: &ProjectId,
) -> ReleaseErrorV1 {
    if error.code() == PlanTransitionErrorCodeV1::NoCurrentSelection {
        return ReleaseErrorV1::new(
            ReleaseErrorCodeV1::NoCurrentSelection,
            Some(ReleaseErrorObjectV1::Project {
                project_id: project_id.clone(),
            }),
        );
    }
    let object = match error.object() {
        Some(PlanTransitionObjectKeyV1::Plan {
            plan_ref: Some(plan_ref),
        }) => Some(ReleaseErrorObjectV1::Plan {
            plan_ref: plan_ref.clone(),
        }),
        Some(PlanTransitionObjectKeyV1::WorkPackage {
            work_package_id: Some(work_package_id),
        }) => Some(ReleaseErrorObjectV1::WorkPackage {
            work_package_id: work_package_id.clone(),
        }),
        Some(PlanTransitionObjectKeyV1::WorkPackageSpec {
            work_package_spec_ref: Some(reference),
        }) => Some(ReleaseErrorObjectV1::WorkPackage {
            work_package_id: reference.work_package_id.clone(),
        }),
        Some(PlanTransitionObjectKeyV1::Attempt {
            attempt_id: Some(attempt_id),
        }) => Some(ReleaseErrorObjectV1::Attempt {
            attempt_id: attempt_id.clone(),
        }),
        _ => None,
    };
    upstream_object(object)
}

pub(super) fn map_attempt_error(error: AttemptErrorV1) -> ReleaseErrorV1 {
    let object = match error.object {
        Some(AttemptObjectKeyV1::Plan(Some(plan_ref))) => {
            Some(ReleaseErrorObjectV1::Plan { plan_ref })
        }
        Some(AttemptObjectKeyV1::WorkPackage(Some(work_package_id)))
        | Some(AttemptObjectKeyV1::Dependency(Some(work_package_id))) => {
            Some(ReleaseErrorObjectV1::WorkPackage { work_package_id })
        }
        Some(AttemptObjectKeyV1::WorkPackageSpec(Some(reference))) => {
            Some(ReleaseErrorObjectV1::WorkPackage {
                work_package_id: reference.work_package_id,
            })
        }
        Some(AttemptObjectKeyV1::Attempt(Some(attempt_id)))
        | Some(AttemptObjectKeyV1::Workspace(Some(attempt_id))) => {
            Some(ReleaseErrorObjectV1::Attempt { attempt_id })
        }
        _ => None,
    };
    upstream_object(object)
}

pub(super) fn map_evidence_error(error: EvidenceErrorV1) -> ReleaseErrorV1 {
    let object = match error.object {
        Some(EvidenceErrorObjectV1::Verification(id)) => VerificationId::new(id)
            .ok()
            .map(|verification_id| ReleaseErrorObjectV1::Verification { verification_id }),
        Some(EvidenceErrorObjectV1::Attempt(id)) => AttemptId::new(id)
            .ok()
            .map(|attempt_id| ReleaseErrorObjectV1::Attempt { attempt_id }),
        Some(EvidenceErrorObjectV1::Evidence(id)) => EvidenceId::new(id)
            .ok()
            .map(|evidence_id| ReleaseErrorObjectV1::Evidence { evidence_id }),
        Some(EvidenceErrorObjectV1::WorkPackageSpec(reference)) => reference
            .split_once('@')
            .and_then(|(work_package_id, _)| WorkPackageId::new(work_package_id).ok())
            .map(|work_package_id| ReleaseErrorObjectV1::WorkPackage { work_package_id }),
        _ => None,
    };
    upstream_object(object)
}

pub(super) fn upstream_object(object: Option<ReleaseErrorObjectV1>) -> ReleaseErrorV1 {
    ReleaseErrorV1::new(
        ReleaseErrorCodeV1::UpstreamAuthority,
        object.or_else(|| {
            Some(ReleaseErrorObjectV1::Store {
                name: "release_store".to_owned(),
            })
        }),
    )
}

pub(super) fn upstream_store() -> ReleaseErrorV1 {
    upstream_object(None)
}

pub(super) fn upstream_plan(plan_ref: PlanRef) -> ReleaseErrorV1 {
    ReleaseErrorV1::new(
        ReleaseErrorCodeV1::UpstreamAuthority,
        Some(ReleaseErrorObjectV1::Plan { plan_ref }),
    )
}

pub(super) fn upstream_work_package(work_package_id: WorkPackageId) -> ReleaseErrorV1 {
    ReleaseErrorV1::new(
        ReleaseErrorCodeV1::UpstreamAuthority,
        Some(ReleaseErrorObjectV1::WorkPackage { work_package_id }),
    )
}

#[cfg(test)]
#[path = "tests/policy_contract.rs"]
mod tests;
