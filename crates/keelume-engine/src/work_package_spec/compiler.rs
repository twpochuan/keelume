use std::collections::{BTreeMap, BTreeSet};

use keelume_model::{
    AcceptanceId, DeclarationState, RequirementKind, SemanticDecisionId, SemanticInventoryV1,
    SemanticPartitionId, Sha256Digest, VerificationId, VerificationTier, WorkPackageSpecRef,
    WorkPackageSpecRevision, canonicalize_json_value_v1,
};
use serde_json::{Value, json};

use super::{
    ComponentChangeRowV1, ComponentRootRowV1, MilestoneVerificationBindingDraftV1,
    ObligationAssignmentRowV1, ObligationChangeRowV1, ObligationRootRowV1,
    WorkPackageSpecCandidateV1, WorkPackageSpecComponentKeyV1, WorkPackageSpecComponentV1,
    WorkPackageSpecDeltaV1, WorkPackageSpecErrorCodeV1, WorkPackageSpecErrorV1,
    WorkPackageSpecMilestoneBindingV1, WorkPackageSpecReviewCoverageV1,
    WorkPackageSpecReviewEvaluationV1, WorkPackageSpecReviewObligationKeyV1,
    WorkPackageSpecReviewObligationV1, WorkPackageSpecReviewPacketV1,
    WorkPackageSpecReviewSatisfactionV1, WorkPackageSpecReviewSlotV1, WorkPackageSpecRiskClassV1,
    WorkPackageSpecRiskDeclarationV1, WorkPackageSpecRiskFlagV1, WorkPackageSpecStatsV1, gate,
    roots, state,
};

const REVIEW_ALGORITHM: &str = "keelume-work_package-spec-review-v1";

#[derive(Clone, Copy, Debug, Default)]
pub struct WorkPackageSpecCompiler;

pub(crate) struct Preflight {
    pub semantic_digest: Sha256Digest,
    pub risk: WorkPackageSpecRiskDeclarationV1,
    pub risk_root: Sha256Digest,
    pub risk_class: WorkPackageSpecRiskClassV1,
    pub required_slots: Vec<WorkPackageSpecReviewSlotV1>,
    pub bindings: Vec<WorkPackageSpecMilestoneBindingV1>,
    pub components: Vec<WorkPackageSpecComponentV1>,
    pub obligations: Vec<WorkPackageSpecReviewObligationV1>,
    pub(crate) semantic_witness_roots: BTreeMap<VerificationId, Vec<Sha256Digest>>,
    pub(crate) plan_dependency_roots: BTreeMap<VerificationId, super::VerificationPlanDependencyV1>,
    verification_acceptance_ids: BTreeMap<VerificationId, Vec<AcceptanceId>>,
}

struct PreparedRecord {
    candidate: WorkPackageSpecCandidateV1,
    preflight: Preflight,
    stats: WorkPackageSpecStatsV1,
}

/// A checked record and its original event identity. This is not a sparse
/// State: completeness of revision/root and review-tip acquisition belongs
/// to the owner producer. Metadata remains optional until its original check
/// after preflight, preserving error precedence on the complete path.
#[derive(Clone, Copy)]
pub(super) struct ReviewRecord<'a> {
    pub record: &'a super::WorkPackageSpecRevisionRecordV1,
    pub event: Option<&'a super::replay::RecordEventMeta>,
    pub artifact: &'a keelume_model::artifact::PublishedArtifact,
}

impl WorkPackageSpecCompiler {
    pub fn initial_artifact_reference<'a>(
        replay: &'a super::WorkPackageSpecReplayV1,
        context: &super::WorkPackageSpecPlanContextV1,
        reference: &WorkPackageSpecRef,
    ) -> Result<&'a keelume_model::artifact::ArtifactRef, WorkPackageSpecErrorV1> {
        replay.validate_context(context)?;
        initial_artifact_reference(&replay.state, context, reference)
    }
    pub fn prepare_initial_checked(
        replay: &super::WorkPackageSpecReplayV1,
        context: &super::WorkPackageSpecPlanContextV1,
        reference: &WorkPackageSpecRef,
        artifact: &keelume_model::artifact::PublishedArtifact,
    ) -> Result<WorkPackageSpecReviewCoverageV1, WorkPackageSpecErrorV1> {
        replay.validate_context(context)?;
        let matrix = prepare_initial_from_observations(
            &replay.state,
            &replay.record_events,
            context,
            reference,
            artifact,
        )?;
        // Keep checked-input errors ahead of this public mode restriction.
        // Delta proof construction uses its private full predecessor builder.
        if state::record(&replay.state, reference)?.revision_edge
            == super::WorkPackageSpecRevisionEdgeV1::CorrectFrozen
            && !replay.state.review_chains_by_candidate.values().any(|r| {
                r.review_identity.as_ref().is_some_and(|identity| {
                    identity.reviews_basis(
                        "work_package_spec",
                        &matrix.candidate.candidate_root,
                        &matrix.review_coverage_root,
                    )
                })
            })
        {
            let mut error =
                work_package_error(WorkPackageSpecErrorCodeV1::ReviewMatrixMismatch, reference);
            error.detail =
                "CorrectFrozen review requires previous_frozen_ref unless durable V2 binds full mode"
                    .into();
            return Err(error);
        }
        Ok(matrix)
    }
    pub fn delta_previous_artifact_reference<'a>(
        replay: &'a super::WorkPackageSpecReplayV1,
        context: &super::WorkPackageSpecPlanContextV1,
        previous: &WorkPackageSpecRef,
        next: &WorkPackageSpecRef,
    ) -> Result<&'a keelume_model::artifact::ArtifactRef, WorkPackageSpecErrorV1> {
        replay.validate_context(context)?;
        delta_previous_artifact_reference(&replay.state, context, previous, next)
    }
    pub fn delta_next_artifact_reference<'a>(
        replay: &'a super::WorkPackageSpecReplayV1,
        context: &super::WorkPackageSpecPlanContextV1,
        previous: &WorkPackageSpecRef,
        next: &WorkPackageSpecRef,
        previous_artifact: &keelume_model::artifact::PublishedArtifact,
    ) -> Result<&'a keelume_model::artifact::ArtifactRef, WorkPackageSpecErrorV1> {
        replay.validate_context(context)?;
        delta_next_artifact_reference(
            &replay.state,
            &replay.record_events,
            context,
            previous,
            next,
            previous_artifact,
        )
    }
    pub fn prepare_delta_checked(
        replay: &super::WorkPackageSpecReplayV1,
        context: &super::WorkPackageSpecPlanContextV1,
        previous: &WorkPackageSpecRef,
        next: &WorkPackageSpecRef,
        previous_artifact: &keelume_model::artifact::PublishedArtifact,
        next_artifact: &keelume_model::artifact::PublishedArtifact,
    ) -> Result<WorkPackageSpecReviewCoverageV1, WorkPackageSpecErrorV1> {
        replay.validate_context(context)?;
        let matrix = prepare_delta_from_observations(
            &replay.state,
            &replay.record_events,
            context,
            previous,
            next,
            previous_artifact,
            next_artifact,
        )?;
        let matrix = select_review_basis(matrix, &replay.state.review_chains_by_candidate, None)?;
        if matrix.delta.is_none() {
            let mut error =
                work_package_error(WorkPackageSpecErrorCodeV1::ReviewMatrixMismatch, next);
            error.detail = "Candidate durably binds full review; omit previous_frozen_ref".into();
            return Err(error);
        }
        Ok(matrix)
    }
}

pub(super) fn initial_artifact_reference<'a>(
    state: &'a super::WorkPackageSpecStateV1,
    context: &super::WorkPackageSpecPlanContextV1,
    reference: &WorkPackageSpecRef,
) -> Result<&'a keelume_model::artifact::ArtifactRef, WorkPackageSpecErrorV1> {
    if state.latest(&reference.work_package_id) != Some(reference) {
        return Err(work_package_error(
            WorkPackageSpecErrorCodeV1::WorkPackageSpecOriginMismatch,
            reference,
        ));
    }
    record_artifact_reference(state, context, reference)
}

fn record_artifact_reference<'a>(
    state: &'a super::WorkPackageSpecStateV1,
    context: &super::WorkPackageSpecPlanContextV1,
    reference: &WorkPackageSpecRef,
) -> Result<&'a keelume_model::artifact::ArtifactRef, WorkPackageSpecErrorV1> {
    let record = state::record(state, reference)?;
    checked_record_artifact_reference(&state.project_id, context, record)
}

fn checked_record_artifact_reference<'a>(
    project: &keelume_model::ProjectId,
    context: &super::WorkPackageSpecPlanContextV1,
    record: &'a super::WorkPackageSpecRevisionRecordV1,
) -> Result<&'a keelume_model::artifact::ArtifactRef, WorkPackageSpecErrorV1> {
    if project != &context.project.id {
        return Err(state::plan_error(
            WorkPackageSpecErrorCodeV1::PlanProvenanceMismatch,
            context.plan_ref(),
        ));
    }
    if record.state != DeclarationState::Frozen || &record.plan_ref != context.provenance.plan_ref()
    {
        return Err(work_package_error(
            WorkPackageSpecErrorCodeV1::UnsupportedWorkPackageSpecState,
            &record.work_package_spec_ref,
        ));
    }
    Ok(&record.artifact_ref)
}

pub(super) fn delta_previous_artifact_reference<'a>(
    state: &'a super::WorkPackageSpecStateV1,
    context: &super::WorkPackageSpecPlanContextV1,
    previous: &WorkPackageSpecRef,
    next: &WorkPackageSpecRef,
) -> Result<&'a keelume_model::artifact::ArtifactRef, WorkPackageSpecErrorV1> {
    if state.latest(&next.work_package_id) != Some(next) {
        return Err(work_package_error(
            WorkPackageSpecErrorCodeV1::WorkPackageSpecOriginMismatch,
            next,
        ));
    }
    let old = state::record(state, previous)?;
    let new = state::record(state, next)?;
    if old.state != DeclarationState::Frozen
        || new.state != DeclarationState::Frozen
        || new.previous.as_ref() != Some(previous)
    {
        return Err(work_package_error(
            WorkPackageSpecErrorCodeV1::RevisionLineageMismatch,
            next,
        ));
    }
    record_artifact_reference(state, context, previous)
}

pub(super) fn delta_next_artifact_reference<'a>(
    state: &'a super::WorkPackageSpecStateV1,
    record_events: &BTreeMap<(keelume_model::WorkPackageId, u64), super::replay::RecordEventMeta>,
    context: &super::WorkPackageSpecPlanContextV1,
    previous: &WorkPackageSpecRef,
    next: &WorkPackageSpecRef,
    previous_artifact: &keelume_model::artifact::PublishedArtifact,
) -> Result<&'a keelume_model::artifact::ArtifactRef, WorkPackageSpecErrorV1> {
    delta_previous_artifact_reference(state, context, previous, next)?;
    let previous = build_initial_matrix(prepare_record(
        state,
        record_events,
        context,
        previous,
        state.stats.clone(),
        previous_artifact,
    )?)?;
    gate::evaluate_matrix(state, &previous)?;
    record_artifact_reference(state, context, next)
}
pub(super) fn prepare_initial_from_observations(
    state: &super::WorkPackageSpecStateV1,
    record_events: &BTreeMap<(keelume_model::WorkPackageId, u64), super::replay::RecordEventMeta>,
    context: &super::context::WorkPackageSpecPlanContextV1,
    frozen_work_package_spec_ref: &WorkPackageSpecRef,
    artifact: &keelume_model::artifact::PublishedArtifact,
) -> Result<WorkPackageSpecReviewCoverageV1, WorkPackageSpecErrorV1> {
    if state.latest(&frozen_work_package_spec_ref.work_package_id)
        != Some(frozen_work_package_spec_ref)
    {
        return Err(work_package_error(
            WorkPackageSpecErrorCodeV1::WorkPackageSpecOriginMismatch,
            frozen_work_package_spec_ref,
        ));
    }
    let prepared = prepare_record(
        state,
        record_events,
        context,
        frozen_work_package_spec_ref,
        state.stats.clone(),
        artifact,
    )?;
    build_initial_matrix(prepared)
}

pub(super) fn prepare_delta_from_observations(
    state: &super::WorkPackageSpecStateV1,
    record_events: &BTreeMap<(keelume_model::WorkPackageId, u64), super::replay::RecordEventMeta>,
    context: &super::context::WorkPackageSpecPlanContextV1,
    previous_frozen_ref: &WorkPackageSpecRef,
    next_frozen_ref: &WorkPackageSpecRef,
    previous_artifact: &keelume_model::artifact::PublishedArtifact,
    next_artifact: &keelume_model::artifact::PublishedArtifact,
) -> Result<WorkPackageSpecReviewCoverageV1, WorkPackageSpecErrorV1> {
    if state.latest(&next_frozen_ref.work_package_id) != Some(next_frozen_ref) {
        return Err(work_package_error(
            WorkPackageSpecErrorCodeV1::WorkPackageSpecOriginMismatch,
            next_frozen_ref,
        ));
    }
    let previous_record = state::record(state, previous_frozen_ref)?;
    let next_record = state::record(state, next_frozen_ref)?;
    prepare_delta_from_records(
        &state.project_id,
        context,
        ReviewRecord {
            record: previous_record,
            event: record_events.get(&(
                previous_frozen_ref.work_package_id.clone(),
                previous_frozen_ref.revision.get(),
            )),
            artifact: previous_artifact,
        },
        ReviewRecord {
            record: next_record,
            event: record_events.get(&(
                next_frozen_ref.work_package_id.clone(),
                next_frozen_ref.revision.get(),
            )),
            artifact: next_artifact,
        },
        &state.review_chains_by_candidate,
        state.stats.clone(),
    )
}

/// Sole delta construction: previous full matrix, its evaluation, then next
/// preflight. Callers first check latest and acquire exact record identities.
pub(super) fn prepare_delta_from_records(
    project: &keelume_model::ProjectId,
    context: &super::WorkPackageSpecPlanContextV1,
    previous_record: ReviewRecord<'_>,
    next_record: ReviewRecord<'_>,
    results: &BTreeMap<(Sha256Digest, Sha256Digest), super::WorkPackageSpecReviewResultV1>,
    stats: WorkPackageSpecStatsV1,
) -> Result<WorkPackageSpecReviewCoverageV1, WorkPackageSpecErrorV1> {
    let previous_frozen_ref = &previous_record.record.work_package_spec_ref;
    let next_frozen_ref = &next_record.record.work_package_spec_ref;
    let old = previous_record.record;
    let new = next_record.record;
    if old.state != DeclarationState::Frozen
        || new.state != DeclarationState::Frozen
        || new.previous.as_ref() != Some(previous_frozen_ref)
    {
        return Err(work_package_error(
            WorkPackageSpecErrorCodeV1::RevisionLineageMismatch,
            next_frozen_ref,
        ));
    }
    let previous = prepare_initial_from_record(project, context, previous_record, stats)?;
    let previous_evaluation = gate::evaluate_review_results(results, &previous)?;
    let next = prepare_record_parts(
        project,
        context,
        next_record,
        previous_evaluation.stats.clone(),
    )?;
    let old_risk = previous
        .components
        .iter()
        .find(|item| item.key == WorkPackageSpecComponentKeyV1::RiskDeclaration)
        .map(|item| &item.component_root);
    let new_risk = next
        .preflight
        .components
        .iter()
        .find(|item| item.key == WorkPackageSpecComponentKeyV1::RiskDeclaration)
        .map(|item| &item.component_root);
    if previous.candidate.work_package_spec_semantic_digest
        == next.candidate.work_package_spec_semantic_digest
        && old_risk == new_risk
        && previous.milestone_bindings == next.preflight.bindings
    {
        return Err(work_package_error(
            WorkPackageSpecErrorCodeV1::SemanticUnchanged,
            next_frozen_ref,
        ));
    }
    build_delta_matrix(previous, previous_evaluation, next)
}
pub(crate) fn preflight(
    context: &super::context::WorkPackageSpecPlanContextV1,
    candidate: &WorkPackageSpecRevision,
    risk: &WorkPackageSpecRiskDeclarationV1,
    binding_drafts: &[MilestoneVerificationBindingDraftV1],
    stats: &mut WorkPackageSpecStatsV1,
) -> Result<Preflight, WorkPackageSpecErrorV1> {
    validate_candidate(context, candidate, stats)?;
    let (risk, risk_root, risk_class, required_slots) =
        validate_risk(context, candidate, risk, stats, true)?;
    validate_semantic_inventory(candidate, risk_class, stats)?;
    finish_preflight(
        context,
        candidate,
        risk,
        risk_root,
        risk_class,
        required_slots,
        binding_drafts,
        stats,
    )
}

/// New-generation WorkPackage owner uses the same formal candidate and responsibility
/// checks. Its behavior policy validates the distinct live contract before
/// calling here; this entry never translates it into a legacy inventory.
pub(super) fn live_formal_preflight(
    context: &super::WorkPackageSpecPlanContextV1,
    candidate: &WorkPackageSpecRevision,
    risk: &WorkPackageSpecRiskDeclarationV1,
    binding_drafts: &[MilestoneVerificationBindingDraftV1],
    maintenance: Option<&super::context::WorkPackageMaintenancePermitV1>,
) -> Result<Preflight, WorkPackageSpecErrorV1> {
    if candidate.behavior_contract.is_none() || candidate.semantic_inventory.is_some() {
        return Err(work_package_error(
            WorkPackageSpecErrorCodeV1::BasisMismatch,
            &work_package_ref(candidate),
        ));
    }
    let mut stats = WorkPackageSpecStatsV1::default();
    validate_candidate_with_maintenance(context, candidate, &mut stats, maintenance)?;
    let (risk, risk_root, risk_class, required_slots) =
        validate_risk(context, candidate, risk, &mut stats, true)?;
    finish_preflight(
        context,
        candidate,
        risk,
        risk_root,
        risk_class,
        required_slots,
        binding_drafts,
        &mut stats,
    )
}

#[allow(clippy::too_many_arguments)]
fn finish_preflight(
    context: &super::WorkPackageSpecPlanContextV1,
    candidate: &WorkPackageSpecRevision,
    risk: WorkPackageSpecRiskDeclarationV1,
    risk_root: Sha256Digest,
    risk_class: WorkPackageSpecRiskClassV1,
    required_slots: Vec<WorkPackageSpecReviewSlotV1>,
    binding_drafts: &[MilestoneVerificationBindingDraftV1],
    stats: &mut WorkPackageSpecStatsV1,
) -> Result<Preflight, WorkPackageSpecErrorV1> {
    let semantic_digest = roots::semantic_digest(candidate)?;
    let (mut components, bindings, semantic_witness_roots, plan_dependency_roots) =
        build_components(
            context,
            candidate,
            risk_class,
            &risk,
            &risk_root,
            binding_drafts,
            stats,
            true,
        )?;
    components.sort_by_cached_key(|item| canonical_key(&item.key));
    let obligations = build_obligations(&components, risk_class, stats)?;
    let assignment_count = obligations
        .iter()
        .flat_map(|item| item.required_slots.iter())
        .try_fold(0_u64, |value, _| value.checked_add(1))
        .ok_or_else(|| WorkPackageSpecErrorV1::upstream("stats_overflow"))?;
    if assignment_count == 0 || required_slots.len() > 4 {
        return Err(WorkPackageSpecErrorV1::upstream("review_topology"));
    }
    let verification_acceptance_ids = candidate
        .verifications
        .iter()
        .map(|item| (item.id.clone(), item.acceptance_ids.clone()))
        .collect();
    Ok(Preflight {
        semantic_digest,
        risk,
        risk_root,
        risk_class,
        required_slots,
        bindings,
        components,
        obligations,
        semantic_witness_roots,
        plan_dependency_roots,
        verification_acceptance_ids,
    })
}

fn prepare_record(
    state: &super::WorkPackageSpecStateV1,
    record_events: &BTreeMap<(keelume_model::WorkPackageId, u64), super::replay::RecordEventMeta>,
    context: &super::context::WorkPackageSpecPlanContextV1,
    reference: &WorkPackageSpecRef,
    stats: WorkPackageSpecStatsV1,
    artifact: &keelume_model::artifact::PublishedArtifact,
) -> Result<PreparedRecord, WorkPackageSpecErrorV1> {
    // Complete preparation repeats the selector's owner/phase checks.
    record_artifact_reference(state, context, reference)?;
    let record = state::record(state, reference)?;
    prepare_record_parts(
        &state.project_id,
        context,
        ReviewRecord {
            record,
            event: record_events
                .get(&(reference.work_package_id.clone(), reference.revision.get())),
            artifact,
        },
        stats,
    )
}

pub(super) fn prepare_initial_from_record(
    project: &keelume_model::ProjectId,
    context: &super::WorkPackageSpecPlanContextV1,
    record: ReviewRecord<'_>,
    stats: WorkPackageSpecStatsV1,
) -> Result<WorkPackageSpecReviewCoverageV1, WorkPackageSpecErrorV1> {
    build_initial_matrix(prepare_record_parts(project, context, record, stats)?)
}

fn prepare_record_parts(
    project: &keelume_model::ProjectId,
    context: &super::WorkPackageSpecPlanContextV1,
    input: ReviewRecord<'_>,
    mut stats: WorkPackageSpecStatsV1,
) -> Result<PreparedRecord, WorkPackageSpecErrorV1> {
    let ReviewRecord {
        record,
        event,
        artifact,
    } = input;
    let reference = &record.work_package_spec_ref;
    checked_record_artifact_reference(project, context, record)?;
    if artifact.reference != record.artifact_ref {
        return Err(work_package_error(
            WorkPackageSpecErrorCodeV1::ArtifactMismatch,
            reference,
        ));
    }
    let keelume_model::declaration::DeclarationPayload::WorkPackageSpec(candidate_revision) =
        &artifact.payload
    else {
        return Err(work_package_error(
            WorkPackageSpecErrorCodeV1::ArtifactMismatch,
            reference,
        ));
    };
    if work_package_ref(&candidate_revision) != *reference
        || candidate_revision.state != record.state
    {
        return Err(work_package_error(
            WorkPackageSpecErrorCodeV1::ArtifactMismatch,
            reference,
        ));
    }
    let drafts = record
        .milestone_bindings
        .iter()
        .map(|binding| MilestoneVerificationBindingDraftV1 {
            definition_id: binding.definition_id.clone(),
            verification_ids: binding.verification_ids.clone(),
        })
        .collect::<Vec<_>>();
    let preflight = preflight(
        context,
        &candidate_revision,
        &record.risk,
        &drafts,
        &mut stats,
    )?;
    if preflight.semantic_digest != record.semantic_digest
        || preflight.risk_root != record.risk_root
        || preflight.bindings != record.milestone_bindings
    {
        return Err(work_package_error(
            WorkPackageSpecErrorCodeV1::WorkPackageSpecOriginMismatch,
            reference,
        ));
    }
    let event = event.ok_or_else(|| {
        work_package_error(
            WorkPackageSpecErrorCodeV1::WorkPackageSpecOriginMismatch,
            reference,
        )
    })?;
    let candidate = candidate_identity(
        context,
        record,
        event,
        preflight.risk_class,
        &preflight.risk.flags,
    )?;
    stats.finish()?;
    Ok(PreparedRecord {
        candidate,
        preflight,
        stats,
    })
}

/// Identity only: no components, obligations, evaluation or next preflight.
/// Inputs must be owner-checked at the same source. In particular, event is
/// the original frozen event, never the current generation's root metadata.
pub(super) fn candidate_identity(
    context: &super::WorkPackageSpecPlanContextV1,
    record: &super::WorkPackageSpecRevisionRecordV1,
    event: &super::replay::RecordEventMeta,
    risk_class: WorkPackageSpecRiskClassV1,
    risk_flags: &[WorkPackageSpecRiskFlagV1],
) -> Result<WorkPackageSpecCandidateV1, WorkPackageSpecErrorV1> {
    let reference = &record.work_package_spec_ref;
    let preparer = record.preparer.clone().ok_or_else(|| {
        work_package_error(WorkPackageSpecErrorCodeV1::InvalidRecordPhase, reference)
    })?;
    let origin_root = roots::frozen_origin_root(
        context.provenance.root(),
        reference,
        &record.artifact_ref,
        &record.semantic_digest,
        &preparer,
        &record.risk_root,
        &record.binding_roots,
        &event.event_digest,
        &event.resulting_state_root,
        &record.event_workspace_binding_digest,
    )?;
    let mut candidate = WorkPackageSpecCandidateV1 {
        schema_version: if record.participant_basis.is_some() {
            3
        } else {
            1
        },
        participant_basis: record.participant_basis.clone(),
        project_id: context.project.id.clone(),
        work_package_id: reference.work_package_id.clone(),
        work_package_spec_ref: reference.clone(),
        plan_ref: context.provenance.plan_ref().clone(),
        plan_semantic_digest: context.provenance.plan_semantic_digest().clone(),
        plan_provenance_root: context.provenance.root().clone(),
        frozen_origin_root: origin_root,
        preparer,
        work_package_spec_semantic_digest: record.semantic_digest.clone(),
        risk_class,
        risk_flags: risk_flags.to_vec(),
        candidate_root: Sha256Digest::zero(),
    };
    candidate.candidate_root = roots::candidate_root(&candidate, &record.binding_roots)?;
    Ok(candidate)
}

fn build_initial_matrix(
    mut prepared: PreparedRecord,
) -> Result<WorkPackageSpecReviewCoverageV1, WorkPackageSpecErrorV1> {
    let packets = packets_for(
        &prepared.candidate.candidate_root,
        &prepared.preflight.obligations,
        None,
        &mut prepared.stats,
    )?;
    let mut matrix = WorkPackageSpecReviewCoverageV1 {
        schema_version: 1,
        algorithm: REVIEW_ALGORITHM,
        candidate: prepared.candidate,
        components: prepared.preflight.components,
        obligations: prepared.preflight.obligations,
        packets,
        milestone_bindings: prepared.preflight.bindings,
        carried: Vec::new(),
        delta: None,
        review_coverage_root: Sha256Digest::zero(),
        stats: prepared.stats,
    };
    matrix.review_coverage_root = coverage_root(&matrix)?;
    matrix.stats.finish()?;
    Ok(matrix)
}

fn build_delta_matrix(
    previous: WorkPackageSpecReviewCoverageV1,
    previous_evaluation: WorkPackageSpecReviewEvaluationV1,
    mut next: PreparedRecord,
) -> Result<WorkPackageSpecReviewCoverageV1, WorkPackageSpecErrorV1> {
    let old_components = previous
        .components
        .iter()
        .map(|item| (item.key.clone(), item))
        .collect::<BTreeMap<_, _>>();
    let new_components = next
        .preflight
        .components
        .iter()
        .map(|item| (item.key.clone(), item))
        .collect::<BTreeMap<_, _>>();
    let old_obligations = previous
        .obligations
        .iter()
        .map(|item| (item.key.clone(), item))
        .collect::<BTreeMap<_, _>>();
    let new_obligations = next
        .preflight
        .obligations
        .iter()
        .map(|item| (item.key.clone(), item))
        .collect::<BTreeMap<_, _>>();

    let mut changed_components = Vec::new();
    let mut changed_keys = BTreeSet::new();
    for (key, new_component) in &new_components {
        if let Some(old_component) = old_components.get(key)
            && old_component.component_root != new_component.component_root
        {
            changed_keys.insert(key.clone());
            changed_components.push(ComponentChangeRowV1 {
                component_key: key.clone(),
                old_component_root: old_component.component_root.clone(),
                new_component_root: new_component.component_root.clone(),
            });
        }
    }

    let mut affected_keys = BTreeSet::new();
    for key in &changed_keys {
        match key {
            WorkPackageSpecComponentKeyV1::Outcome => {
                affected_keys.insert(WorkPackageSpecReviewObligationKeyV1::ReviewOutcome);
            }
            WorkPackageSpecComponentKeyV1::Scope => {
                affected_keys.insert(WorkPackageSpecReviewObligationKeyV1::ReviewScope);
            }
            WorkPackageSpecComponentKeyV1::Acceptance { acceptance_id } => {
                affected_keys.insert(WorkPackageSpecReviewObligationKeyV1::ReviewAcceptance {
                    acceptance_id: acceptance_id.clone(),
                });
                for (verification_id, acceptance_ids) in &next.preflight.verification_acceptance_ids
                {
                    if acceptance_ids.contains(acceptance_id) {
                        affected_keys.insert(
                            WorkPackageSpecReviewObligationKeyV1::ReviewVerification {
                                verification_id: verification_id.clone(),
                            },
                        );
                        for binding in &next.preflight.bindings {
                            if binding.verification_ids.contains(verification_id) {
                                affected_keys.insert(
                                    WorkPackageSpecReviewObligationKeyV1::ReviewMilestoneBinding {
                                        definition_id: binding.definition_id.clone(),
                                    },
                                );
                            }
                        }
                    }
                }
            }
            WorkPackageSpecComponentKeyV1::Verification { verification_id } => {
                affected_keys.insert(WorkPackageSpecReviewObligationKeyV1::ReviewVerification {
                    verification_id: verification_id.clone(),
                });
                for binding in &next.preflight.bindings {
                    if binding.verification_ids.contains(verification_id) {
                        affected_keys.insert(
                            WorkPackageSpecReviewObligationKeyV1::ReviewMilestoneBinding {
                                definition_id: binding.definition_id.clone(),
                            },
                        );
                    }
                }
            }
            WorkPackageSpecComponentKeyV1::StopConditions => {
                affected_keys.insert(WorkPackageSpecReviewObligationKeyV1::ReviewStopConditions);
            }
            WorkPackageSpecComponentKeyV1::RiskDeclaration => {
                affected_keys.insert(WorkPackageSpecReviewObligationKeyV1::ReviewRiskDeclaration);
            }
            WorkPackageSpecComponentKeyV1::MilestoneBinding { definition_id } => {
                affected_keys.insert(
                    WorkPackageSpecReviewObligationKeyV1::ReviewMilestoneBinding {
                        definition_id: definition_id.clone(),
                    },
                );
            }
            WorkPackageSpecComponentKeyV1::SemanticApplicability => {
                affected_keys
                    .insert(WorkPackageSpecReviewObligationKeyV1::ReviewSemanticApplicability);
            }
            WorkPackageSpecComponentKeyV1::SemanticDecision { decision_id } => {
                affected_keys.insert(
                    WorkPackageSpecReviewObligationKeyV1::ReviewSemanticDecision {
                        decision_id: decision_id.clone(),
                    },
                );
            }
            WorkPackageSpecComponentKeyV1::SemanticPartition { partition_id } => {
                affected_keys.insert(
                    WorkPackageSpecReviewObligationKeyV1::ReviewSemanticPartition {
                        partition_id: partition_id.clone(),
                    },
                );
            }
            WorkPackageSpecComponentKeyV1::SemanticInteraction { interaction_id } => {
                affected_keys.insert(
                    WorkPackageSpecReviewObligationKeyV1::ReviewSemanticInteraction {
                        interaction_id: interaction_id.clone(),
                    },
                );
            }
        }
    }

    let mut affected_obligations = Vec::new();
    for key in &affected_keys {
        if let (Some(old), Some(new)) = (old_obligations.get(key), new_obligations.get(key)) {
            affected_obligations.push(ObligationChangeRowV1 {
                obligation_key: key.clone(),
                old_obligation_root: old.obligation_root.clone(),
                new_obligation_root: new.obligation_root.clone(),
            });
        }
    }
    let mut removed_obligations = Vec::new();
    for (key, old) in &old_obligations {
        if !new_obligations.contains_key(key) {
            removed_obligations.push(ObligationRootRowV1 {
                obligation_key: key.clone(),
                obligation_root: old.obligation_root.clone(),
            });
        }
    }

    let previous_satisfactions = previous_evaluation
        .satisfactions
        .iter()
        .map(|item| ((item.obligation_key.clone(), item.slot), item))
        .collect::<BTreeMap<_, _>>();
    let mut carried = Vec::new();
    let mut fresh = Vec::new();
    let mut used_reviewers = Vec::new();
    for obligation in &next.preflight.obligations {
        for slot in &obligation.required_slots {
            next.stats.satisfaction_visits = checked_inc(next.stats.satisfaction_visits)?;
            let assignment_affected = affected_keys.contains(&obligation.key)
                || old_obligations
                    .get(&obligation.key)
                    .is_none_or(|old| old.obligation_root != obligation.obligation_root)
                || old_obligations
                    .get(&obligation.key)
                    .is_none_or(|old| !old.required_slots.contains(slot));
            let old = previous_satisfactions.get(&(obligation.key.clone(), *slot));
            let carryable = old.is_some_and(|value| {
                let author = super::correction::ReviewAuthor::satisfaction(value);
                !assignment_affected
                    && value.obligation_root == obligation.obligation_root
                    && author.independent_of(&next.candidate)
                    && used_reviewers
                        .iter()
                        .all(|(other, used_slot)| used_slot == slot || author.distinct_from(*other))
            });
            if carryable {
                let old = *old.expect("carryable satisfaction exists");
                used_reviewers.push((super::correction::ReviewAuthor::satisfaction(old), *slot));
                let mut value = WorkPackageSpecReviewSatisfactionV1 {
                    review_source: old.review_source.clone(),
                    review_identity: old.review_identity.clone(),
                    obligation_key: obligation.key.clone(),
                    obligation_root: obligation.obligation_root.clone(),
                    slot: *slot,
                    reviewer: old.reviewer.clone(),
                    source_candidate_root: old.source_candidate_root.clone(),
                    source_result_root: old.source_result_root.clone(),
                    source_result_event_digest: old.source_result_event_digest.clone(),
                    mode: super::WorkPackageSpecSatisfactionModeV1::Carried,
                    satisfaction_root: Sha256Digest::zero(),
                };
                value.satisfaction_root = roots::satisfaction_root(&value)?;
                carried.push(value);
            } else {
                fresh.push(ObligationAssignmentRowV1 {
                    obligation_key: obligation.key.clone(),
                    obligation_root: obligation.obligation_root.clone(),
                    slot: *slot,
                });
            }
        }
    }

    sort_canonical(&mut changed_components);
    sort_canonical(&mut affected_obligations);
    sort_canonical(&mut fresh);
    sort_canonical(&mut removed_obligations);
    carried.sort_by_cached_key(|item| canonical_key(&item.satisfaction_root));
    let mut delta = WorkPackageSpecDeltaV1 {
        old_candidate_root: previous.candidate.candidate_root.clone(),
        new_candidate_root: next.candidate.candidate_root.clone(),
        changed_components,
        affected_obligations,
        fresh: fresh.clone(),
        carried_satisfaction_roots: carried
            .iter()
            .map(|item| item.satisfaction_root.clone())
            .collect(),
        removed_obligations,
        delta_root: Sha256Digest::zero(),
    };
    delta.delta_root = roots::delta_root(&delta)?;
    let fresh_set = fresh
        .iter()
        .map(|item| (item.obligation_key.clone(), item.slot))
        .collect::<BTreeSet<_>>();
    let packets = packets_for(
        &next.candidate.candidate_root,
        &next.preflight.obligations,
        Some(&fresh_set),
        &mut next.stats,
    )?;
    let mut matrix = WorkPackageSpecReviewCoverageV1 {
        schema_version: 1,
        algorithm: REVIEW_ALGORITHM,
        candidate: next.candidate,
        components: next.preflight.components,
        obligations: next.preflight.obligations,
        packets,
        milestone_bindings: next.preflight.bindings,
        carried,
        delta: Some(delta),
        review_coverage_root: Sha256Digest::zero(),
        stats: next.stats,
    };
    matrix.review_coverage_root = coverage_root(&matrix)?;
    matrix.stats.finish()?;
    Ok(matrix)
}

fn validate_candidate(
    context: &super::context::WorkPackageSpecPlanContextV1,
    candidate: &WorkPackageSpecRevision,
    stats: &mut WorkPackageSpecStatsV1,
) -> Result<(), WorkPackageSpecErrorV1> {
    validate_candidate_with_maintenance(context, candidate, stats, None)
}
fn validate_candidate_with_maintenance(
    context: &super::context::WorkPackageSpecPlanContextV1,
    candidate: &WorkPackageSpecRevision,
    stats: &mut WorkPackageSpecStatsV1,
    maintenance: Option<&super::context::WorkPackageMaintenancePermitV1>,
) -> Result<(), WorkPackageSpecErrorV1> {
    let reference = work_package_ref(candidate);
    let work_package_row = context
        .coverage
        .work_packages
        .iter()
        .find(|item| item.work_package_id == candidate.work_package_id)
        .ok_or_else(|| work_package_error(WorkPackageSpecErrorCodeV1::BasisMismatch, &reference))?;
    let current = context.coverage.frontier.iter().any(|item| {
        item.work_package_id == candidate.work_package_id
            && item.class == crate::planning::coverage::FrontierClassV1::Current
    });
    if !current && !maintenance.is_some_and(|permit| permit.matches(context, candidate)) {
        return Err(work_package_error(
            WorkPackageSpecErrorCodeV1::WorkPackageNotCurrent,
            &reference,
        ));
    }

    let mut owned = Vec::new();
    let mut governance = BTreeSet::new();
    for requirement in &context.plan.requirements {
        stats.requirement_inspections = checked_inc(stats.requirement_inspections)?;
        if requirement.owner_work_package_id == candidate.work_package_id {
            owned.push(requirement.id.clone());
            if requirement.kind == RequirementKind::Governance {
                governance.insert(requirement.id.clone());
            }
        }
    }
    sort_canonical(&mut owned);
    let mut candidate_owned = candidate.owned_requirements.clone();
    sort_canonical(&mut candidate_owned);
    if has_duplicate(&candidate.owned_requirements) || candidate_owned != owned {
        return Err(work_package_error(
            WorkPackageSpecErrorCodeV1::BasisMismatch,
            &reference,
        ));
    }
    match &work_package_row.basis {
        crate::planning::coverage::WorkPackageBasisV1::RequirementOwned { requirement_ids } => {
            let mut expected = requirement_ids.clone();
            sort_canonical(&mut expected);
            if expected != owned || candidate.integration_outcome.is_some() || owned.is_empty() {
                return Err(work_package_error(
                    WorkPackageSpecErrorCodeV1::BasisMismatch,
                    &reference,
                ));
            }
        }
        crate::planning::coverage::WorkPackageBasisV1::IntegrationShaped { .. } => {
            if !owned.is_empty()
                || !candidate.owned_requirements.is_empty()
                || candidate.integration_outcome.is_none()
            {
                return Err(work_package_error(
                    WorkPackageSpecErrorCodeV1::BasisMismatch,
                    &reference,
                ));
            }
        }
    }

    for values in [
        &candidate.in_scope,
        &candidate.out_of_scope,
        &candidate.stop_conditions,
    ] {
        if values.is_empty() {
            return Err(work_package_error(
                WorkPackageSpecErrorCodeV1::EmptyCollection,
                &reference,
            ));
        }
        if has_duplicate(values) {
            return Err(work_package_error(
                WorkPackageSpecErrorCodeV1::DuplicateValue,
                &reference,
            ));
        }
    }
    if candidate.allowed_paths.is_empty() {
        return Err(work_package_error(
            WorkPackageSpecErrorCodeV1::EmptyCollection,
            &reference,
        ));
    }
    if has_duplicate(&candidate.allowed_paths) {
        return Err(work_package_error(
            WorkPackageSpecErrorCodeV1::DuplicateValue,
            &reference,
        ));
    }
    let in_scope = candidate
        .in_scope
        .iter()
        .map(canonical_key)
        .collect::<BTreeSet<_>>();
    if candidate
        .out_of_scope
        .iter()
        .any(|item| in_scope.contains(&canonical_key(item)))
    {
        return Err(work_package_error(
            WorkPackageSpecErrorCodeV1::ScopeOverlap,
            &reference,
        ));
    }
    if candidate.acceptance.is_empty() || candidate.verifications.is_empty() {
        return Err(work_package_error(
            WorkPackageSpecErrorCodeV1::EmptyCollection,
            &reference,
        ));
    }

    let owned_set = owned.into_iter().collect::<BTreeSet<_>>();
    let mut acceptance_ids = BTreeSet::new();
    let mut covered_requirements = BTreeSet::new();
    for acceptance in &candidate.acceptance {
        stats.acceptance_visits = checked_inc(stats.acceptance_visits)?;
        if !acceptance_ids.insert(acceptance.id.clone()) {
            return Err(acceptance_error(
                WorkPackageSpecErrorCodeV1::DuplicateValue,
                &acceptance.id,
                &reference,
            ));
        }
        let mut seen = BTreeSet::new();
        for requirement_id in &acceptance.requirement_ids {
            stats.acceptance_reference_visits = checked_inc(stats.acceptance_reference_visits)?;
            if !seen.insert(requirement_id.clone()) || !owned_set.contains(requirement_id) {
                return Err(acceptance_error(
                    WorkPackageSpecErrorCodeV1::AcceptanceRequirementMismatch,
                    &acceptance.id,
                    &reference,
                ));
            }
            covered_requirements.insert(requirement_id.clone());
        }
        if !owned_set.is_empty() && acceptance.requirement_ids.is_empty() {
            return Err(acceptance_error(
                WorkPackageSpecErrorCodeV1::AcceptanceRequirementMismatch,
                &acceptance.id,
                &reference,
            ));
        }
        if owned_set.is_empty() && !acceptance.requirement_ids.is_empty() {
            return Err(acceptance_error(
                WorkPackageSpecErrorCodeV1::AcceptanceRequirementMismatch,
                &acceptance.id,
                &reference,
            ));
        }
    }
    if covered_requirements != owned_set {
        let offender = candidate.acceptance.first().map(|item| item.id.clone());
        return Err(WorkPackageSpecErrorV1::local(
            WorkPackageSpecErrorCodeV1::AcceptanceUncovered,
            offender.map(|id| super::WorkPackageSpecObjectKeyV1::Acceptance(Some(json_value(&id)))),
        ));
    }

    let mut verification_ids = BTreeSet::new();
    let mut covered_acceptance = BTreeSet::new();
    for verification in &candidate.verifications {
        stats.verification_visits = checked_inc(stats.verification_visits)?;
        if !verification_ids.insert(verification.id.clone()) {
            return Err(verification_error(
                WorkPackageSpecErrorCodeV1::DuplicateValue,
                &verification.id,
                &reference,
            ));
        }
        if verification.acceptance_ids.is_empty() {
            return Err(verification_error(
                WorkPackageSpecErrorCodeV1::VerificationReferenceMismatch,
                &verification.id,
                &reference,
            ));
        }
        let mut seen = BTreeSet::new();
        for acceptance_id in &verification.acceptance_ids {
            stats.verification_reference_visits = checked_inc(stats.verification_reference_visits)?;
            if !seen.insert(acceptance_id.clone()) || !acceptance_ids.contains(acceptance_id) {
                return Err(verification_error(
                    WorkPackageSpecErrorCodeV1::VerificationReferenceMismatch,
                    &verification.id,
                    &reference,
                ));
            }
            covered_acceptance.insert(acceptance_id.clone());
        }
    }
    if covered_acceptance != acceptance_ids {
        let offender = acceptance_ids
            .difference(&covered_acceptance)
            .next()
            .cloned()
            .expect("nonempty acceptance set has uncovered member");
        return Err(WorkPackageSpecErrorV1::local(
            WorkPackageSpecErrorCodeV1::AcceptanceUncovered,
            Some(super::WorkPackageSpecObjectKeyV1::Acceptance(Some(
                json_value(&offender),
            ))),
        ));
    }
    let _ = governance;
    Ok(())
}

fn validate_risk(
    context: &super::context::WorkPackageSpecPlanContextV1,
    candidate: &WorkPackageSpecRevision,
    declaration: &WorkPackageSpecRiskDeclarationV1,
    _stats: &mut WorkPackageSpecStatsV1,
    enforce_lower_bound: bool,
) -> Result<
    (
        WorkPackageSpecRiskDeclarationV1,
        Sha256Digest,
        WorkPackageSpecRiskClassV1,
        Vec<WorkPackageSpecReviewSlotV1>,
    ),
    WorkPackageSpecErrorV1,
> {
    if has_duplicate(&declaration.flags) {
        return Err(work_package_error(
            WorkPackageSpecErrorCodeV1::DuplicateValue,
            &work_package_ref(candidate),
        ));
    }
    let mut flags = declaration.flags.clone();
    sort_canonical(&mut flags);
    let mut derived = Vec::new();
    if context.plan.requirements.iter().any(|requirement| {
        requirement.owner_work_package_id == candidate.work_package_id
            && requirement.kind == RequirementKind::Governance
    }) {
        derived.push(WorkPackageSpecRiskFlagV1::Authority);
    }
    if candidate
        .verifications
        .iter()
        .any(|verification| verification.tier == VerificationTier::Runtime)
    {
        derived.push(WorkPackageSpecRiskFlagV1::Runtime);
    }
    sort_canonical(&mut derived);
    let (risk_class, required_slots) = risk_topology(&flags);
    let normalized = WorkPackageSpecRiskDeclarationV1 {
        flags,
        rationale: declaration.rationale.clone(),
    };
    let attempted_root = roots::risk_root(&normalized, &derived, risk_class, &required_slots)?;
    if enforce_lower_bound
        && derived
            .iter()
            .any(|required| !normalized.flags.contains(required))
    {
        return Err(WorkPackageSpecErrorV1::local(
            WorkPackageSpecErrorCodeV1::RiskUnderdeclared,
            Some(super::WorkPackageSpecObjectKeyV1::Risk(Some(json_value(
                &attempted_root,
            )))),
        ));
    }
    Ok((normalized, attempted_root, risk_class, required_slots))
}

/// Classification from normalized declared flags only. Required-flag and
/// candidate validation stays in validate_risk, in its original order.
pub(super) fn risk_topology(
    flags: &[WorkPackageSpecRiskFlagV1],
) -> (WorkPackageSpecRiskClassV1, Vec<WorkPackageSpecReviewSlotV1>) {
    let high = flags.iter().any(|flag| {
        matches!(
            flag,
            WorkPackageSpecRiskFlagV1::SecurityIntegrity
                | WorkPackageSpecRiskFlagV1::Migration
                | WorkPackageSpecRiskFlagV1::Authority
                | WorkPackageSpecRiskFlagV1::Packaging
                | WorkPackageSpecRiskFlagV1::FalseGreen
        )
    });
    if high {
        (
            WorkPackageSpecRiskClassV1::High,
            vec![
                WorkPackageSpecReviewSlotV1::DecompositionPrimary,
                WorkPackageSpecReviewSlotV1::VerificationPrimary,
                WorkPackageSpecReviewSlotV1::AdversarialPrimary,
                WorkPackageSpecReviewSlotV1::AdversarialSecondary,
            ],
        )
    } else if flags == [WorkPackageSpecRiskFlagV1::Runtime] {
        (
            WorkPackageSpecRiskClassV1::VerificationSensitive,
            vec![
                WorkPackageSpecReviewSlotV1::DecompositionPrimary,
                WorkPackageSpecReviewSlotV1::VerificationPrimary,
            ],
        )
    } else {
        (
            WorkPackageSpecRiskClassV1::Standard,
            vec![WorkPackageSpecReviewSlotV1::DecompositionPrimary],
        )
    }
}

fn validate_semantic_inventory(
    candidate: &WorkPackageSpecRevision,
    risk_class: WorkPackageSpecRiskClassV1,
    stats: &mut WorkPackageSpecStatsV1,
) -> Result<(), WorkPackageSpecErrorV1> {
    if risk_class != WorkPackageSpecRiskClassV1::High {
        return if candidate.semantic_inventory.is_none() {
            Ok(())
        } else {
            Err(WorkPackageSpecErrorV1::local(
                WorkPackageSpecErrorCodeV1::SemanticInventoryUnexpected,
                Some(super::WorkPackageSpecObjectKeyV1::SemanticInventory(None)),
            ))
        };
    }
    let Some(inventory) = &candidate.semantic_inventory else {
        return if candidate.state == DeclarationState::Draft {
            Ok(())
        } else {
            Err(WorkPackageSpecErrorV1::local(
                WorkPackageSpecErrorCodeV1::SemanticInventoryRequired,
                Some(super::WorkPackageSpecObjectKeyV1::SemanticInventory(None)),
            ))
        };
    };
    let acceptance_ids = candidate
        .acceptance
        .iter()
        .map(|item| item.id.clone())
        .collect::<BTreeSet<_>>();
    let verification_ids = candidate
        .verifications
        .iter()
        .map(|item| item.id.clone())
        .collect::<BTreeSet<_>>();
    match inventory {
        SemanticInventoryV1::NotApplicable {
            verification_witness_ids,
            ..
        } => {
            if verification_witness_ids.is_empty() {
                return Err(WorkPackageSpecErrorV1::local(
                    WorkPackageSpecErrorCodeV1::EmptyCollection,
                    Some(super::WorkPackageSpecObjectKeyV1::SemanticInventory(None)),
                ));
            }
            if let Some(offender) = smallest_duplicate(verification_witness_ids) {
                return Err(WorkPackageSpecErrorV1::local(
                    WorkPackageSpecErrorCodeV1::DuplicateValue,
                    Some(super::WorkPackageSpecObjectKeyV1::Verification(Some(
                        json_value(&offender),
                    ))),
                ));
            }
            let mut reference_offenders = BTreeSet::new();
            for verification_id in verification_witness_ids {
                stats.semantic_reference_visits = checked_inc(stats.semantic_reference_visits)?;
                if !verification_ids.contains(verification_id) {
                    reference_offenders.insert(verification_id.clone());
                }
            }
            if let Some(offender) = reference_offenders.into_iter().next() {
                return Err(WorkPackageSpecErrorV1::local(
                    WorkPackageSpecErrorCodeV1::SemanticInventoryReferenceMismatch,
                    Some(super::WorkPackageSpecObjectKeyV1::Verification(Some(
                        json_value(&offender),
                    ))),
                ));
            }
        }
        SemanticInventoryV1::Applicable {
            decisions,
            interactions,
            ..
        } => {
            if decisions.is_empty() || interactions.is_empty() {
                return Err(WorkPackageSpecErrorV1::local(
                    WorkPackageSpecErrorCodeV1::EmptyCollection,
                    Some(super::WorkPackageSpecObjectKeyV1::SemanticInventory(None)),
                ));
            }
            if let Some(offender) = smallest_duplicate_by(decisions, |item| item.id.clone()) {
                return Err(semantic_decision_error(
                    WorkPackageSpecErrorCodeV1::DuplicateValue,
                    &offender,
                ));
            }
            if let Some(offender) = smallest_duplicate_by(interactions, |item| item.id.clone()) {
                return Err(WorkPackageSpecErrorV1::local(
                    WorkPackageSpecErrorCodeV1::DuplicateValue,
                    Some(super::WorkPackageSpecObjectKeyV1::SemanticInteraction(
                        Some(json_value(&offender)),
                    )),
                ));
            }
            let mut empty_decisions = BTreeSet::new();
            let mut duplicate_effect_decisions = BTreeSet::new();
            for decision in decisions {
                stats.semantic_decision_visits = checked_inc(stats.semantic_decision_visits)?;
                if decision.material_effects.is_empty() || decision.partitions.is_empty() {
                    empty_decisions.insert(decision.id.clone());
                }
                if has_duplicate(&decision.material_effects) {
                    duplicate_effect_decisions.insert(decision.id.clone());
                }
            }
            if let Some(offender) = empty_decisions.into_iter().next() {
                return Err(semantic_decision_error(
                    WorkPackageSpecErrorCodeV1::EmptyCollection,
                    &offender,
                ));
            }
            if let Some(offender) = duplicate_effect_decisions.into_iter().next() {
                return Err(semantic_decision_error(
                    WorkPackageSpecErrorCodeV1::DuplicateValue,
                    &offender,
                ));
            }

            let mut partitions = BTreeMap::new();
            let mut duplicate_partitions = BTreeSet::new();
            let mut empty_partitions = BTreeSet::new();
            let mut duplicate_acceptance_partitions = BTreeSet::new();
            let mut acceptance_reference_offenders = BTreeSet::new();
            for decision in decisions {
                for partition in &decision.partitions {
                    stats.semantic_partition_visits = checked_inc(stats.semantic_partition_visits)?;
                    if partitions
                        .insert(partition.id.clone(), decision.id.clone())
                        .is_some()
                    {
                        duplicate_partitions.insert(partition.id.clone());
                    }
                    if partition.acceptance_ids.is_empty() {
                        empty_partitions.insert(partition.id.clone());
                    }
                    if smallest_duplicate(&partition.acceptance_ids).is_some() {
                        duplicate_acceptance_partitions.insert(partition.id.clone());
                    }
                    for acceptance_id in &partition.acceptance_ids {
                        stats.semantic_reference_visits =
                            checked_inc(stats.semantic_reference_visits)?;
                        if !acceptance_ids.contains(acceptance_id) {
                            acceptance_reference_offenders.insert(partition.id.clone());
                        }
                    }
                }
            }
            if let Some(offender) = duplicate_partitions.into_iter().next() {
                return Err(semantic_partition_error(
                    WorkPackageSpecErrorCodeV1::DuplicateValue,
                    &offender,
                ));
            }
            if let Some(offender) = empty_partitions.into_iter().next() {
                return Err(semantic_partition_error(
                    WorkPackageSpecErrorCodeV1::EmptyCollection,
                    &offender,
                ));
            }
            if let Some(offender) = duplicate_acceptance_partitions.into_iter().next() {
                return Err(semantic_partition_error(
                    WorkPackageSpecErrorCodeV1::DuplicateValue,
                    &offender,
                ));
            }
            if let Some(offender) = acceptance_reference_offenders.into_iter().next() {
                return Err(semantic_partition_error(
                    WorkPackageSpecErrorCodeV1::SemanticInventoryReferenceMismatch,
                    &offender,
                ));
            }

            let mut covered_decisions = BTreeSet::new();
            let mut empty_interactions = BTreeSet::new();
            let mut duplicate_reference_interactions = BTreeSet::new();
            let mut partition_reference_offenders = BTreeSet::new();
            let mut verification_reference_offenders = BTreeSet::new();
            for interaction in interactions {
                stats.semantic_interaction_visits = checked_inc(stats.semantic_interaction_visits)?;
                if interaction.participant_partition_ids.is_empty()
                    || interaction.verification_ids.is_empty()
                {
                    empty_interactions.insert(interaction.id.clone());
                }
                if smallest_duplicate(&interaction.participant_partition_ids).is_some()
                    || smallest_duplicate(&interaction.verification_ids).is_some()
                {
                    duplicate_reference_interactions.insert(interaction.id.clone());
                }
                for partition_id in &interaction.participant_partition_ids {
                    stats.semantic_reference_visits = checked_inc(stats.semantic_reference_visits)?;
                    if let Some(decision_id) = partitions.get(partition_id) {
                        covered_decisions.insert(decision_id.clone());
                    } else {
                        partition_reference_offenders.insert(interaction.id.clone());
                    }
                }
                for verification_id in &interaction.verification_ids {
                    stats.semantic_reference_visits = checked_inc(stats.semantic_reference_visits)?;
                    if !verification_ids.contains(verification_id) {
                        verification_reference_offenders.insert(interaction.id.clone());
                    }
                }
            }
            if let Some(offender) = empty_interactions.into_iter().next() {
                return Err(WorkPackageSpecErrorV1::local(
                    WorkPackageSpecErrorCodeV1::EmptyCollection,
                    Some(super::WorkPackageSpecObjectKeyV1::SemanticInteraction(
                        Some(json_value(&offender)),
                    )),
                ));
            }
            if let Some(offender) = duplicate_reference_interactions.into_iter().next() {
                return Err(WorkPackageSpecErrorV1::local(
                    WorkPackageSpecErrorCodeV1::DuplicateValue,
                    Some(super::WorkPackageSpecObjectKeyV1::SemanticInteraction(
                        Some(json_value(&offender)),
                    )),
                ));
            }
            if let Some(offender) = partition_reference_offenders.into_iter().next() {
                return Err(WorkPackageSpecErrorV1::local(
                    WorkPackageSpecErrorCodeV1::SemanticInventoryReferenceMismatch,
                    Some(super::WorkPackageSpecObjectKeyV1::SemanticInteraction(
                        Some(json_value(&offender)),
                    )),
                ));
            }
            if let Some(offender) = verification_reference_offenders.into_iter().next() {
                return Err(WorkPackageSpecErrorV1::local(
                    WorkPackageSpecErrorCodeV1::SemanticInventoryReferenceMismatch,
                    Some(super::WorkPackageSpecObjectKeyV1::SemanticInteraction(
                        Some(json_value(&offender)),
                    )),
                ));
            }
            if let Some(offender) = decisions
                .iter()
                .map(|item| item.id.clone())
                .filter(|id| !covered_decisions.contains(id))
                .min()
            {
                return Err(semantic_decision_error(
                    WorkPackageSpecErrorCodeV1::SemanticInventoryUncovered,
                    &offender,
                ));
            }
        }
    }
    Ok(())
}

type ComponentBuild = (
    Vec<WorkPackageSpecComponentV1>,
    Vec<WorkPackageSpecMilestoneBindingV1>,
    BTreeMap<VerificationId, Vec<Sha256Digest>>,
    BTreeMap<VerificationId, super::VerificationPlanDependencyV1>,
);

struct CheckedDefinition {
    id: Sha256Digest,
    root: Sha256Digest,
    verification_ids: Vec<VerificationId>,
    dependency: Option<Value>,
}

fn required_definition_roots<'a>(
    coverage: &'a crate::CoverageProofV1,
    work_package: &'a keelume_model::WorkPackageId,
) -> impl Iterator<Item = (&'a Sha256Digest, &'a Sha256Digest)> {
    required_definition_indexes(coverage, work_package).map(|index| {
        let definition = &coverage
            .responsibility_definitions
            .as_ref()
            .expect("known definitions")[index];
        (&definition.id, &definition.root)
    })
}

pub(super) fn required_definition_indexes<'a>(
    coverage: &'a crate::CoverageProofV1,
    work_package: &'a keelume_model::WorkPackageId,
) -> impl Iterator<Item = usize> + 'a {
    coverage
        .responsibility_definitions
        .iter()
        .flatten()
        .enumerate()
        .filter(move |(_, definition)| definition.scope.contains(work_package))
        .map(|(index, _)| index)
}

impl WorkPackageSpecCompiler {
    /// Request-local qualification only; never rewrite historical readiness or
    /// apply today's Plan while replaying an old approval. The caller supplies
    /// the same-cut selected declarations and effective approval references.
    pub(crate) fn current_responsibility_qualifications(
        project: &keelume_model::Project,
        plan: &keelume_model::PlanRevision,
        approvals: &BTreeMap<keelume_model::WorkPackageId, &super::WorkPackageSpecApprovalFact>,
    ) -> Result<
        BTreeMap<keelume_model::WorkPackageId, super::WorkPackageSpecResponsibilityQualificationV1>,
        WorkPackageSpecErrorV1,
    > {
        let coverage = crate::CoverageCompiler::compile(crate::CoverageInputV1 {
            project: project.clone(),
            candidate: plan.clone(),
        })
        .map_err(|_| WorkPackageSpecErrorV1::upstream("current_responsibility_coverage"))?;
        coverage
            .topological_work_packages
            .iter()
            .map(|work_package| {
                use super::WorkPackageSpecResponsibilityQualificationV1 as Qualification;
                let result = match (
                    coverage.responsibility_definitions.as_deref(),
                    approvals.get(work_package),
                ) {
                    (None, _) => Qualification::LegacyUnclassified,
                    (Some(_), None) => Qualification::MissingWorkPackageSpec,
                    (Some(_), Some(approval)) => {
                        let required =
                            required_definition_roots(&coverage, work_package).collect::<Vec<_>>();
                        let required_root = crate::compile::sha256(
                            &canonicalize_json_value_v1(&json!({
                                "algorithm":"keelume-work_package-current-responsibilities-v1", "work_package_id":work_package,
                                "definitions":required,
                            }))
                            .map_err(|_| {
                                WorkPackageSpecErrorV1::upstream("current_responsibility_root")
                            })?,
                        );
                        let Some(bound) = &approval.bound_responsibilities else {
                            return Ok((work_package.clone(), Qualification::LegacyUnclassified));
                        };
                        let mut missing_definition_ids = Vec::new();
                        let mut changed_definition_ids = Vec::new();
                        // The exact selected approval supplies only its actually
                        // bound source definitions. Plan-local declaration IDs
                        // establish correspondence, not permission or equality.
                        for definition in coverage
                            .responsibility_definitions
                            .iter()
                            .flatten()
                            .filter(|definition| definition.scope.contains(work_package))
                        {
                            match bound.get(&definition.declared_id) {
                                None => missing_definition_ids.push(definition.id.clone()),
                                Some(content) if content != &definition.exact_content => {
                                    changed_definition_ids.push(definition.id.clone())
                                }
                                Some(_) => {}
                            }
                        }
                        Qualification::Known {
                            required_root,
                            missing_definition_ids,
                            changed_definition_ids,
                        }
                    }
                };
                Ok((work_package.clone(), result))
            })
            .collect()
    }
}

fn checked_definitions(
    context: &super::context::WorkPackageSpecPlanContextV1,
    candidate: &WorkPackageSpecRevision,
    drafts: &[MilestoneVerificationBindingDraftV1],
    enforce: bool,
) -> Result<Vec<CheckedDefinition>, WorkPackageSpecErrorV1> {
    if has_duplicate_by(drafts, |d| canonical_key(&d.definition_id)) {
        return Err(work_package_error(
            WorkPackageSpecErrorCodeV1::DuplicateValue,
            &work_package_ref(candidate),
        ));
    }
    let modern = context.coverage.responsibility_definitions.as_deref();
    if enforce {
        for (required, _) in
            required_definition_roots(&context.coverage, &candidate.work_package_id)
        {
            if !drafts.iter().any(|b| &b.definition_id == required) {
                return Err(definition_error(required));
            }
        }
    }
    let mut checked = Vec::new();
    for draft in drafts {
        let (root, eligible, dependency, required_sources) = if let Some(definition) = modern
            .into_iter()
            .flatten()
            .find(|d| d.id == draft.definition_id)
        {
            (
                &definition.root,
                definition.scope.contains(&candidate.work_package_id),
                Some(json!({
                    "definition_id":definition.id,"precise_root":definition.root,
                    "role":if definition.owner_work_package_id == candidate.work_package_id { "owner" } else { "support" },
                    "scope":definition.scope,
                })),
                definition.source_refs.as_slice(),
            )
        } else {
            let definition = context
                .coverage
                .definitions
                .iter()
                .find(|d| d.id == draft.definition_id)
                .ok_or_else(|| definition_error(&draft.definition_id))?;
            (
                &definition.root,
                definition
                    .candidate_work_package_ids
                    .contains(&candidate.work_package_id),
                None,
                &[][..],
            )
        };
        if (enforce && !eligible)
            || draft.verification_ids.is_empty()
            || has_duplicate(&draft.verification_ids)
        {
            return Err(definition_error(&draft.definition_id));
        }
        let mut associated = BTreeSet::new();
        for id in &draft.verification_ids {
            let verification = candidate
                .verifications
                .iter()
                .find(|v| &v.id == id)
                .ok_or_else(|| definition_error(&draft.definition_id))?;
            if dependency.is_some() && verification.acceptance_ids.is_empty() {
                return Err(definition_error(&draft.definition_id));
            }
            for ac in &verification.acceptance_ids {
                let criterion = candidate
                    .acceptance
                    .iter()
                    .find(|a| &a.id == ac)
                    .ok_or_else(|| definition_error(&draft.definition_id))?;
                associated.extend(criterion.requirement_ids.iter().cloned());
            }
        }
        for source in required_sources {
            if let keelume_model::PlanResponsibilitySourceV1::Requirement { requirement_id } =
                source
            {
                if candidate.owned_requirements.contains(requirement_id)
                    && !associated.contains(requirement_id)
                {
                    return Err(definition_error(&draft.definition_id));
                }
            }
        }
        let mut ids = draft.verification_ids.clone();
        sort_canonical(&mut ids);
        checked.push(CheckedDefinition {
            id: draft.definition_id.clone(),
            root: root.clone(),
            verification_ids: ids,
            dependency,
        });
    }
    checked.sort_by_cached_key(|d| canonical_key(&d.id));
    Ok(checked)
}

#[allow(clippy::too_many_arguments)]
fn build_components(
    context: &super::context::WorkPackageSpecPlanContextV1,
    candidate: &WorkPackageSpecRevision,
    risk_class: WorkPackageSpecRiskClassV1,
    risk: &WorkPackageSpecRiskDeclarationV1,
    risk_root: &Sha256Digest,
    binding_drafts: &[MilestoneVerificationBindingDraftV1],
    stats: &mut WorkPackageSpecStatsV1,
    enforce_binding_candidate: bool,
) -> Result<ComponentBuild, WorkPackageSpecErrorV1> {
    // Required set and references precede Verification roots: no circular
    // dependency on binding/candidate roots and no WorkPackage-selected universe.
    let checked = checked_definitions(
        context,
        candidate,
        binding_drafts,
        enforce_binding_candidate,
    )?;
    let mut plan_dependency_roots = BTreeMap::new();
    for verification in &candidate.verifications {
        let dependency = if context.coverage.responsibility_definitions.is_some() {
            let mut dependencies = checked
                .iter()
                .filter(|d| d.verification_ids.contains(&verification.id))
                .filter_map(|d| d.dependency.clone())
                .collect::<Vec<_>>();
            dependencies.sort_by_cached_key(canonical_key);
            super::VerificationPlanDependencyV1::Known(crate::compile::sha256(&canonicalize_json_value_v1(&json!({
                "algorithm":"keelume-verification-plan-dependencies-v1", "dependencies":dependencies,
            })).map_err(|_| WorkPackageSpecErrorV1::upstream("plan_dependency_canonicalization"))?))
        } else {
            super::VerificationPlanDependencyV1::LegacyAbsent
        };
        plan_dependency_roots.insert(verification.id.clone(), dependency);
    }
    let mut components = Vec::new();
    let mut owned = candidate.owned_requirements.clone();
    sort_canonical(&mut owned);
    emit_component(
        &mut components,
        WorkPackageSpecComponentKeyV1::Outcome,
        json!({
            "goal": candidate.goal,
            "owned_requirement_ids": owned,
            "integration_outcome": candidate.integration_outcome,
        }),
        stats,
    )?;
    let mut in_scope = candidate.in_scope.clone();
    let mut out_of_scope = candidate.out_of_scope.clone();
    let mut allowed_paths = candidate.allowed_paths.clone();
    sort_canonical(&mut in_scope);
    sort_canonical(&mut out_of_scope);
    sort_canonical(&mut allowed_paths);
    let mut scope = json!({
        "in_scope": in_scope,
        "out_of_scope": out_of_scope,
        "allowed_paths": allowed_paths,
    });
    if let Some(policy) = &candidate.workset_policy {
        scope["workset_policy"] = json!(policy);
    }
    emit_component(
        &mut components,
        WorkPackageSpecComponentKeyV1::Scope,
        scope,
        stats,
    )?;

    let mut acceptance_roots = BTreeMap::new();
    let mut acceptance = candidate.acceptance.iter().collect::<Vec<_>>();
    acceptance.sort_by_cached_key(|item| canonical_key(&item.id));
    for criterion in acceptance {
        let key = WorkPackageSpecComponentKeyV1::Acceptance {
            acceptance_id: criterion.id.clone(),
        };
        let mut requirement_ids = criterion.requirement_ids.clone();
        sort_canonical(&mut requirement_ids);
        let value = json!({
            "id": criterion.id,
            "requirement_ids": requirement_ids,
            "scenario": criterion.scenario,
            "statement": criterion.statement,
        });
        let root = emit_component(&mut components, key, value, stats)?;
        acceptance_roots.insert(criterion.id.clone(), root);
    }

    let mut verification_roots = BTreeMap::new();
    let mut verifications = candidate.verifications.iter().collect::<Vec<_>>();
    verifications.sort_by_cached_key(|item| canonical_key(&item.id));
    for definition in verifications {
        let key = WorkPackageSpecComponentKeyV1::Verification {
            verification_id: definition.id.clone(),
        };
        let mut acceptance_ids = definition.acceptance_ids.clone();
        sort_canonical(&mut acceptance_ids);
        let referenced_roots = acceptance_ids
            .iter()
            .map(|id| {
                acceptance_roots.get(id).cloned().ok_or_else(|| {
                    verification_error(
                        WorkPackageSpecErrorCodeV1::VerificationReferenceMismatch,
                        &definition.id,
                        &work_package_ref(candidate),
                    )
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        let mut value = json!({
            "definition": {
                "id": definition.id,
                "acceptance_ids": acceptance_ids,
                "tier": definition.tier,
                "procedure": definition.procedure,
            },
            "acceptance_component_roots": referenced_roots,
        });
        if let super::VerificationPlanDependencyV1::Known(root) =
            &plan_dependency_roots[&definition.id]
        {
            value["plan_dependency_root"] = json!(root);
        }
        let root = emit_component(&mut components, key, value, stats)?;
        verification_roots.insert(definition.id.clone(), root);
    }

    let semantic_witness_roots = build_semantic_components(
        candidate,
        risk_class,
        &acceptance_roots,
        &verification_roots,
        &mut components,
        stats,
    )?;

    let mut stops = candidate.stop_conditions.clone();
    sort_canonical(&mut stops);
    emit_component(
        &mut components,
        WorkPackageSpecComponentKeyV1::StopConditions,
        json!({"values": stops}),
        stats,
    )?;
    emit_component(
        &mut components,
        WorkPackageSpecComponentKeyV1::RiskDeclaration,
        json!({"risk_root": risk_root}),
        stats,
    )?;

    let mut bindings = Vec::new();
    for definition in checked {
        stats.binding_visits = checked_inc(stats.binding_visits)?;
        let verification_ids = definition.verification_ids;
        let mut verification_component_roots = Vec::new();
        for verification_id in &verification_ids {
            stats.binding_reference_visits = checked_inc(stats.binding_reference_visits)?;
            verification_component_roots.push(
                verification_roots
                    .get(verification_id)
                    .cloned()
                    .ok_or_else(|| definition_error(&definition.id))?,
            );
        }
        let binding_root = roots::milestone_binding_root(
            &definition.id,
            &definition.root,
            &candidate.work_package_id,
            &verification_ids,
            &verification_component_roots,
        )?;
        let binding = WorkPackageSpecMilestoneBindingV1 {
            definition_id: definition.id.clone(),
            definition_root: definition.root.clone(),
            verification_ids,
            verification_component_roots,
            binding_root,
        };
        emit_component(
            &mut components,
            WorkPackageSpecComponentKeyV1::MilestoneBinding {
                definition_id: binding.definition_id.clone(),
            },
            json!({"binding_root": binding.binding_root}),
            stats,
        )?;
        bindings.push(binding);
    }
    sort_canonical(&mut bindings);
    let _ = risk;
    Ok((
        components,
        bindings,
        semantic_witness_roots,
        plan_dependency_roots,
    ))
}

pub(crate) fn draft_metadata(
    context: &super::context::WorkPackageSpecPlanContextV1,
    candidate: &WorkPackageSpecRevision,
    risk: &WorkPackageSpecRiskDeclarationV1,
    binding_drafts: &[MilestoneVerificationBindingDraftV1],
) -> Result<
    (
        Sha256Digest,
        WorkPackageSpecRiskDeclarationV1,
        Sha256Digest,
        Vec<WorkPackageSpecMilestoneBindingV1>,
    ),
    WorkPackageSpecErrorV1,
> {
    let mut stats = WorkPackageSpecStatsV1::default();
    let (risk, risk_root, risk_class, _) =
        validate_risk(context, candidate, risk, &mut stats, false)?;
    validate_semantic_inventory(candidate, risk_class, &mut stats)?;
    let semantic = roots::semantic_digest(candidate)?;
    let (_, bindings, _, _) = build_components(
        context,
        candidate,
        risk_class,
        &risk,
        &risk_root,
        binding_drafts,
        &mut stats,
        false,
    )?;
    Ok((semantic, risk, risk_root, bindings))
}

fn build_semantic_components(
    candidate: &WorkPackageSpecRevision,
    risk_class: WorkPackageSpecRiskClassV1,
    acceptance_roots: &BTreeMap<AcceptanceId, Sha256Digest>,
    verification_roots: &BTreeMap<VerificationId, Sha256Digest>,
    components: &mut Vec<WorkPackageSpecComponentV1>,
    stats: &mut WorkPackageSpecStatsV1,
) -> Result<BTreeMap<VerificationId, Vec<Sha256Digest>>, WorkPackageSpecErrorV1> {
    let mut witnesses = candidate
        .verifications
        .iter()
        .map(|item| (item.id.clone(), Vec::new()))
        .collect::<BTreeMap<_, _>>();
    if risk_class != WorkPackageSpecRiskClassV1::High {
        return Ok(witnesses);
    }
    let Some(inventory) = &candidate.semantic_inventory else {
        return Ok(witnesses);
    };
    match inventory {
        SemanticInventoryV1::NotApplicable {
            rationale,
            verification_witness_ids,
        } => {
            let mut ids = verification_witness_ids.clone();
            sort_canonical(&mut ids);
            let roots = ids
                .iter()
                .map(|id| {
                    verification_roots.get(id).cloned().ok_or_else(|| {
                        WorkPackageSpecErrorV1::local(
                            WorkPackageSpecErrorCodeV1::SemanticInventoryReferenceMismatch,
                            Some(super::WorkPackageSpecObjectKeyV1::Verification(Some(
                                json_value(id),
                            ))),
                        )
                    })
                })
                .collect::<Result<Vec<_>, _>>()?;
            let applicability_root = emit_component(
                components,
                WorkPackageSpecComponentKeyV1::SemanticApplicability,
                json!({
                    "kind": "not_applicable",
                    "rationale": rationale,
                    "verification_witness_ids": ids,
                    "verification_component_roots": roots,
                }),
                stats,
            )?;
            for id in verification_witness_ids {
                witnesses
                    .get_mut(id)
                    .expect("validated semantic witness exists")
                    .push(applicability_root.clone());
            }
        }
        SemanticInventoryV1::Applicable {
            decisions,
            interactions,
            interaction_selection_rationale,
        } => {
            emit_component(
                components,
                WorkPackageSpecComponentKeyV1::SemanticApplicability,
                json!({
                    "kind": "applicable",
                    "interaction_selection_rationale": interaction_selection_rationale,
                }),
                stats,
            )?;
            let mut partition_roots = BTreeMap::new();
            let mut acceptance_verifications = BTreeMap::<AcceptanceId, Vec<VerificationId>>::new();
            for verification in &candidate.verifications {
                for acceptance_id in &verification.acceptance_ids {
                    acceptance_verifications
                        .entry(acceptance_id.clone())
                        .or_default()
                        .push(verification.id.clone());
                }
            }
            let mut sorted_decisions = decisions.iter().collect::<Vec<_>>();
            sorted_decisions.sort_by_cached_key(|item| canonical_key(&item.id));
            for decision in sorted_decisions {
                let mut effects = decision.material_effects.clone();
                sort_canonical(&mut effects);
                emit_component(
                    components,
                    WorkPackageSpecComponentKeyV1::SemanticDecision {
                        decision_id: decision.id.clone(),
                    },
                    json!({"statement": decision.statement, "material_effects": effects}),
                    stats,
                )?;
                let mut partitions = decision.partitions.iter().collect::<Vec<_>>();
                partitions.sort_by_cached_key(|item| canonical_key(&item.id));
                for partition in partitions {
                    let mut acceptance_ids = partition.acceptance_ids.clone();
                    sort_canonical(&mut acceptance_ids);
                    let roots = acceptance_ids
                        .iter()
                        .map(|id| {
                            acceptance_roots.get(id).cloned().ok_or_else(|| {
                                semantic_partition_error(
                                    WorkPackageSpecErrorCodeV1::SemanticInventoryReferenceMismatch,
                                    &partition.id,
                                )
                            })
                        })
                        .collect::<Result<Vec<_>, _>>()?;
                    let root = emit_component(
                        components,
                        WorkPackageSpecComponentKeyV1::SemanticPartition {
                            partition_id: partition.id.clone(),
                        },
                        json!({
                            "decision_id": decision.id,
                            "statement": partition.statement,
                            "acceptance_ids": acceptance_ids,
                            "acceptance_component_roots": roots,
                        }),
                        stats,
                    )?;
                    for acceptance_id in &partition.acceptance_ids {
                        for verification_id in acceptance_verifications
                            .get(acceptance_id)
                            .into_iter()
                            .flatten()
                        {
                            witnesses
                                .get_mut(verification_id)
                                .expect("validated verification")
                                .push(root.clone());
                        }
                    }
                    partition_roots.insert(partition.id.clone(), root);
                }
            }
            let mut sorted_interactions = interactions.iter().collect::<Vec<_>>();
            sorted_interactions.sort_by_cached_key(|item| canonical_key(&item.id));
            for interaction in sorted_interactions {
                let mut participant_ids = interaction.participant_partition_ids.clone();
                let mut verification_ids = interaction.verification_ids.clone();
                sort_canonical(&mut participant_ids);
                sort_canonical(&mut verification_ids);
                let participant_roots = participant_ids
                    .iter()
                    .map(|id| {
                        partition_roots
                            .get(id)
                            .cloned()
                            .expect("validated partition")
                    })
                    .collect::<Vec<_>>();
                let referenced_verification_roots = verification_ids
                    .iter()
                    .map(|id| {
                        verification_roots
                            .get(id)
                            .cloned()
                            .expect("validated verification")
                    })
                    .collect::<Vec<_>>();
                let interaction_root = emit_component(
                    components,
                    WorkPackageSpecComponentKeyV1::SemanticInteraction {
                        interaction_id: interaction.id.clone(),
                    },
                    json!({
                        "statement": interaction.statement,
                        "participant_partition_ids": participant_ids,
                        "participant_partition_roots": participant_roots,
                        "verification_ids": verification_ids,
                        "verification_component_roots": referenced_verification_roots,
                    }),
                    stats,
                )?;
                for id in &interaction.verification_ids {
                    witnesses
                        .get_mut(id)
                        .expect("validated verification")
                        .push(interaction_root.clone());
                }
            }
        }
    }
    for roots in witnesses.values_mut() {
        sort_canonical(roots);
        roots.dedup();
    }
    Ok(witnesses)
}

fn build_obligations(
    components: &[WorkPackageSpecComponentV1],
    risk_class: WorkPackageSpecRiskClassV1,
    stats: &mut WorkPackageSpecStatsV1,
) -> Result<Vec<WorkPackageSpecReviewObligationV1>, WorkPackageSpecErrorV1> {
    let mut obligations = Vec::new();
    for component in components {
        let key = component_obligation(&component.key);
        let mut slots = vec![WorkPackageSpecReviewSlotV1::DecompositionPrimary];
        let verification_sensitive = matches!(
            component.key,
            WorkPackageSpecComponentKeyV1::Verification { .. }
                | WorkPackageSpecComponentKeyV1::MilestoneBinding { .. }
                | WorkPackageSpecComponentKeyV1::RiskDeclaration
                | WorkPackageSpecComponentKeyV1::SemanticApplicability
                | WorkPackageSpecComponentKeyV1::SemanticDecision { .. }
                | WorkPackageSpecComponentKeyV1::SemanticPartition { .. }
                | WorkPackageSpecComponentKeyV1::SemanticInteraction { .. }
        );
        if risk_class != WorkPackageSpecRiskClassV1::Standard && verification_sensitive {
            slots.push(WorkPackageSpecReviewSlotV1::VerificationPrimary);
        }
        if risk_class == WorkPackageSpecRiskClassV1::High {
            slots.push(WorkPackageSpecReviewSlotV1::AdversarialPrimary);
            slots.push(WorkPackageSpecReviewSlotV1::AdversarialSecondary);
        }
        let obligation_root = roots::obligation_root(&key, &component.component_root, &slots)?;
        stats.obligations_emitted = checked_inc(stats.obligations_emitted)?;
        obligations.push(WorkPackageSpecReviewObligationV1 {
            key,
            component_root: component.component_root.clone(),
            required_slots: slots,
            obligation_root,
        });
    }
    sort_canonical(&mut obligations);
    Ok(obligations)
}

fn packets_for(
    candidate_root: &Sha256Digest,
    obligations: &[WorkPackageSpecReviewObligationV1],
    include: Option<
        &BTreeSet<(
            WorkPackageSpecReviewObligationKeyV1,
            WorkPackageSpecReviewSlotV1,
        )>,
    >,
    stats: &mut WorkPackageSpecStatsV1,
) -> Result<Vec<WorkPackageSpecReviewPacketV1>, WorkPackageSpecErrorV1> {
    let slots = [
        WorkPackageSpecReviewSlotV1::DecompositionPrimary,
        WorkPackageSpecReviewSlotV1::VerificationPrimary,
        WorkPackageSpecReviewSlotV1::AdversarialPrimary,
        WorkPackageSpecReviewSlotV1::AdversarialSecondary,
    ];
    let mut packets = Vec::new();
    for slot in slots {
        let mut selected = Vec::new();
        for obligation in obligations {
            if obligation.required_slots.contains(&slot)
                && include.is_none_or(|set| set.contains(&(obligation.key.clone(), slot)))
            {
                stats.packet_assignments_emitted = checked_inc(stats.packet_assignments_emitted)?;
                selected.push(obligation.clone());
            }
        }
        if !selected.is_empty() {
            sort_canonical(&mut selected);
            packets.push(WorkPackageSpecReviewPacketV1 {
                slot,
                packet_root: roots::packet_root(candidate_root, slot, &selected)?,
                obligations: selected,
            });
        }
    }
    Ok(packets)
}

pub(crate) fn coverage_root(
    matrix: &WorkPackageSpecReviewCoverageV1,
) -> Result<Sha256Digest, WorkPackageSpecErrorV1> {
    let mut components = matrix
        .components
        .iter()
        .map(|item| ComponentRootRowV1 {
            component_key: item.key.clone(),
            component_root: item.component_root.clone(),
        })
        .collect::<Vec<_>>();
    let mut obligations = matrix
        .obligations
        .iter()
        .map(|item| ObligationRootRowV1 {
            obligation_key: item.key.clone(),
            obligation_root: item.obligation_root.clone(),
        })
        .collect::<Vec<_>>();
    let mut packet_roots = matrix
        .packets
        .iter()
        .map(|item| item.packet_root.clone())
        .collect::<Vec<_>>();
    let mut binding_roots = matrix
        .milestone_bindings
        .iter()
        .map(|item| item.binding_root.clone())
        .collect::<Vec<_>>();
    let mut carried_roots = matrix
        .carried
        .iter()
        .map(|item| item.satisfaction_root.clone())
        .collect::<Vec<_>>();
    sort_canonical(&mut components);
    sort_canonical(&mut obligations);
    sort_canonical(&mut packet_roots);
    sort_canonical(&mut binding_roots);
    sort_canonical(&mut carried_roots);
    roots::review_coverage_root(
        &matrix.candidate.candidate_root,
        &components,
        &obligations,
        &packet_roots,
        &binding_roots,
        &carried_roots,
        matrix.delta.as_ref().map(|item| &item.delta_root),
    )
}

fn emit_component(
    components: &mut Vec<WorkPackageSpecComponentV1>,
    key: WorkPackageSpecComponentKeyV1,
    semantic_value: Value,
    stats: &mut WorkPackageSpecStatsV1,
) -> Result<Sha256Digest, WorkPackageSpecErrorV1> {
    let component_root = roots::component_root(&key, semantic_value)?;
    stats.components_emitted = checked_inc(stats.components_emitted)?;
    components.push(WorkPackageSpecComponentV1 {
        key,
        component_root: component_root.clone(),
    });
    Ok(component_root)
}

fn component_obligation(
    key: &WorkPackageSpecComponentKeyV1,
) -> WorkPackageSpecReviewObligationKeyV1 {
    match key {
        WorkPackageSpecComponentKeyV1::Outcome => {
            WorkPackageSpecReviewObligationKeyV1::ReviewOutcome
        }
        WorkPackageSpecComponentKeyV1::Scope => WorkPackageSpecReviewObligationKeyV1::ReviewScope,
        WorkPackageSpecComponentKeyV1::Acceptance { acceptance_id } => {
            WorkPackageSpecReviewObligationKeyV1::ReviewAcceptance {
                acceptance_id: acceptance_id.clone(),
            }
        }
        WorkPackageSpecComponentKeyV1::Verification { verification_id } => {
            WorkPackageSpecReviewObligationKeyV1::ReviewVerification {
                verification_id: verification_id.clone(),
            }
        }
        WorkPackageSpecComponentKeyV1::StopConditions => {
            WorkPackageSpecReviewObligationKeyV1::ReviewStopConditions
        }
        WorkPackageSpecComponentKeyV1::RiskDeclaration => {
            WorkPackageSpecReviewObligationKeyV1::ReviewRiskDeclaration
        }
        WorkPackageSpecComponentKeyV1::MilestoneBinding { definition_id } => {
            WorkPackageSpecReviewObligationKeyV1::ReviewMilestoneBinding {
                definition_id: definition_id.clone(),
            }
        }
        WorkPackageSpecComponentKeyV1::SemanticApplicability => {
            WorkPackageSpecReviewObligationKeyV1::ReviewSemanticApplicability
        }
        WorkPackageSpecComponentKeyV1::SemanticDecision { decision_id } => {
            WorkPackageSpecReviewObligationKeyV1::ReviewSemanticDecision {
                decision_id: decision_id.clone(),
            }
        }
        WorkPackageSpecComponentKeyV1::SemanticPartition { partition_id } => {
            WorkPackageSpecReviewObligationKeyV1::ReviewSemanticPartition {
                partition_id: partition_id.clone(),
            }
        }
        WorkPackageSpecComponentKeyV1::SemanticInteraction { interaction_id } => {
            WorkPackageSpecReviewObligationKeyV1::ReviewSemanticInteraction {
                interaction_id: interaction_id.clone(),
            }
        }
    }
}

fn work_package_ref(candidate: &WorkPackageSpecRevision) -> WorkPackageSpecRef {
    WorkPackageSpecRef {
        work_package_id: candidate.work_package_id.clone(),
        revision: candidate.revision,
    }
}

fn work_package_error(
    code: WorkPackageSpecErrorCodeV1,
    reference: &WorkPackageSpecRef,
) -> WorkPackageSpecErrorV1 {
    WorkPackageSpecErrorV1::local(
        code,
        Some(super::WorkPackageSpecObjectKeyV1::WorkPackageSpec(Some(
            json_value(reference),
        ))),
    )
}

fn acceptance_error(
    code: WorkPackageSpecErrorCodeV1,
    acceptance_id: &AcceptanceId,
    reference: &WorkPackageSpecRef,
) -> WorkPackageSpecErrorV1 {
    if matches!(
        code,
        WorkPackageSpecErrorCodeV1::AcceptanceRequirementMismatch
            | WorkPackageSpecErrorCodeV1::AcceptanceUncovered
    ) {
        WorkPackageSpecErrorV1::local(
            code,
            Some(super::WorkPackageSpecObjectKeyV1::Acceptance(Some(
                json_value(acceptance_id),
            ))),
        )
    } else {
        work_package_error(code, reference)
    }
}

pub(crate) fn verification_error(
    code: WorkPackageSpecErrorCodeV1,
    verification_id: &VerificationId,
    reference: &WorkPackageSpecRef,
) -> WorkPackageSpecErrorV1 {
    if matches!(
        code,
        WorkPackageSpecErrorCodeV1::VerificationReferenceMismatch
            | WorkPackageSpecErrorCodeV1::VerificationUncovered
    ) {
        WorkPackageSpecErrorV1::local(
            code,
            Some(super::WorkPackageSpecObjectKeyV1::Verification(Some(
                json_value(verification_id),
            ))),
        )
    } else {
        work_package_error(code, reference)
    }
}

fn definition_error(definition_id: &Sha256Digest) -> WorkPackageSpecErrorV1 {
    WorkPackageSpecErrorV1::local(
        WorkPackageSpecErrorCodeV1::MilestoneBindingMismatch,
        Some(super::WorkPackageSpecObjectKeyV1::Definition(Some(
            json_value(definition_id),
        ))),
    )
}

fn semantic_decision_error(
    code: WorkPackageSpecErrorCodeV1,
    decision_id: &SemanticDecisionId,
) -> WorkPackageSpecErrorV1 {
    WorkPackageSpecErrorV1::local(
        code,
        Some(super::WorkPackageSpecObjectKeyV1::SemanticDecision(Some(
            json_value(decision_id),
        ))),
    )
}

fn semantic_partition_error(
    code: WorkPackageSpecErrorCodeV1,
    partition_id: &SemanticPartitionId,
) -> WorkPackageSpecErrorV1 {
    WorkPackageSpecErrorV1::local(
        code,
        Some(super::WorkPackageSpecObjectKeyV1::SemanticPartition(Some(
            json_value(partition_id),
        ))),
    )
}

fn checked_inc(value: u64) -> Result<u64, WorkPackageSpecErrorV1> {
    value
        .checked_add(1)
        .ok_or_else(|| WorkPackageSpecErrorV1::upstream("stats_overflow"))
}

fn json_value<T: serde::Serialize>(value: &T) -> Value {
    serde_json::to_value(value).expect("validated model value serializes")
}

fn canonical_key<T: serde::Serialize>(value: &T) -> Vec<u8> {
    canonicalize_json_value_v1(&json_value(value)).expect("validated model value canonicalizes")
}

fn sort_canonical<T: serde::Serialize>(values: &mut [T]) {
    values.sort_by_cached_key(canonical_key);
}

fn has_duplicate<T: serde::Serialize>(values: &[T]) -> bool {
    has_duplicate_by(values, canonical_key)
}

fn smallest_duplicate<T: Ord + Clone>(values: &[T]) -> Option<T> {
    smallest_duplicate_by(values, Clone::clone)
}

fn smallest_duplicate_by<T, K: Ord + Clone>(
    values: &[T],
    mut key: impl FnMut(&T) -> K,
) -> Option<K> {
    let mut seen = BTreeSet::new();
    let mut duplicates = BTreeSet::new();
    for item in values {
        let key = key(item);
        if !seen.insert(key.clone()) {
            duplicates.insert(key);
        }
    }
    duplicates.into_iter().next()
}

fn has_duplicate_by<T, F>(values: &[T], mut key: F) -> bool
where
    F: FnMut(&T) -> Vec<u8>,
{
    let mut seen = BTreeSet::new();
    values.iter().any(|item| !seen.insert(key(item)))
}

/// Replay reads the previous artifact after inserting the next record. Only
/// counters change before this read; the previous record/result lookup is unchanged.
pub(super) fn validate_replay_previous(
    state: &super::WorkPackageSpecStateV1,
    events: &BTreeMap<(keelume_model::WorkPackageId, u64), super::replay::RecordEventMeta>,
    context: &super::WorkPackageSpecPlanContextV1,
    reference: &WorkPackageSpecRef,
    stats: WorkPackageSpecStatsV1,
    artifact: &keelume_model::artifact::PublishedArtifact,
) -> Result<(), WorkPackageSpecErrorV1> {
    let matrix = build_initial_matrix(prepare_record(
        state, events, context, reference, stats, artifact,
    )?)?;
    gate::evaluate_matrix(state, &matrix)?;
    Ok(())
}

pub(super) fn matrix_from_observations(
    state: &super::WorkPackageSpecStateV1,
    events: &BTreeMap<(keelume_model::WorkPackageId, u64), super::replay::RecordEventMeta>,
    context: &super::WorkPackageSpecPlanContextV1,
    reference: &WorkPackageSpecRef,
    previous_artifact: Option<&keelume_model::artifact::PublishedArtifact>,
    artifact: &keelume_model::artifact::PublishedArtifact,
) -> Result<WorkPackageSpecReviewCoverageV1, WorkPackageSpecErrorV1> {
    let record = state::record(state, reference)?;
    let matrix = if record.revision_edge == super::WorkPackageSpecRevisionEdgeV1::CorrectFrozen {
        let previous = record.previous.as_ref().ok_or_else(|| {
            work_package_error(
                WorkPackageSpecErrorCodeV1::RevisionLineageMismatch,
                reference,
            )
        })?;
        let previous_artifact = previous_artifact.ok_or_else(|| {
            work_package_error(WorkPackageSpecErrorCodeV1::ArtifactMismatch, previous)
        })?;
        prepare_delta_from_observations(
            state,
            events,
            context,
            previous,
            reference,
            previous_artifact,
            artifact,
        )
    } else {
        prepare_initial_from_observations(state, events, context, reference, artifact)
    }?;
    select_review_basis(matrix, &state.review_chains_by_candidate, None)
}

/// Preserve the bounded governor's durable first-result basis selection.
/// Full V2 regenerates every packet from checked obligations, without carry.
/// Acquisition and source admission remain with the callers; this is pure.
pub(super) fn select_review_basis(
    matrix: WorkPackageSpecReviewCoverageV1,
    results: &BTreeMap<(Sha256Digest, Sha256Digest), super::WorkPackageSpecReviewResultV1>,
    pending: Option<&crate::identity::ReviewIdentityV2>,
) -> Result<WorkPackageSpecReviewCoverageV1, WorkPackageSpecErrorV1> {
    if matrix.delta.is_none() || matrix.candidate.participant_basis.is_some() {
        return Ok(matrix);
    }
    let identity = match results
        .values()
        .find(|r| r.candidate_root == matrix.candidate.candidate_root)
    {
        Some(recorded) => recorded.review_identity.as_ref(),
        None => pending,
    };
    let Some(identity) = identity else {
        return Ok(matrix);
    };
    let mut full = matrix.clone();
    full.packets = packets_for(
        &full.candidate.candidate_root,
        &full.obligations,
        None,
        &mut full.stats,
    )?;
    full.carried.clear();
    full.delta = None;
    full.review_coverage_root = coverage_root(&full)?;
    if identity.reviews_basis(
        "work_package_spec",
        &full.candidate.candidate_root,
        &full.review_coverage_root,
    ) {
        Ok(full)
    } else {
        Ok(matrix)
    }
}
