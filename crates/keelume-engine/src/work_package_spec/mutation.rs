//! Complete WorkPackageSpec mutation policy. Prepared values have no public raw constructor.
use super::{state::*, *};
use keelume_model::artifact::{ArtifactRef, PublishedArtifact};
use keelume_model::{
    ActorRef, DeclarationState, PlanRef, Sha256Digest, WorkPackageSpecRef, WorkPackageSpecRevision,
    validate_declaration_transition,
};

#[derive(Clone, Copy)]
pub struct WorkPackageSpecMutationFactsV1<'a> {
    pub context: Option<&'a WorkPackageSpecPlanContextV1>,
    pub review_context: Option<&'a WorkPackageSpecPlanContextV1>,
    pub previous_artifact: Option<&'a PublishedArtifact>,
    pub artifact: Option<&'a PublishedArtifact>,
}
pub struct WorkPackageSpecMutationV1;
impl WorkPackageSpecMutationV1 {
    /// Validate the supplied binding's canonical representation; this does not
    /// certify workspace paths, Git state, or cross-time freshness.
    pub fn validate_workspace_binding(
        binding: &keelume_model::WorkspaceBinding,
    ) -> Result<(), WorkPackageSpecErrorV1> {
        roots::workspace_binding_digest(binding)?;
        Ok(())
    }
    /// Ordered preflight only. `prepare_checked` repeats the complete gate
    /// after the application acquires the required context observations.
    pub fn validate_request_before_context(
        quote: &WorkPackageSpecMutationQuoteV1,
        envelope: &WorkPackageSpecCommandEnvelopeV1,
        binding: &keelume_model::WorkspaceBinding,
    ) -> Result<(), WorkPackageSpecErrorV1> {
        let confirmation_root = request_confirmation(quote, envelope)?;
        let binding = roots::workspace_binding_digest(binding)?;
        roots::request_digest(
            command_action(&envelope.command),
            &envelope.operation_id,
            &envelope.actor,
            &envelope.expected_state_root,
            &envelope.mutation_quote_root,
            confirmation_root.as_ref(),
            &envelope.command,
            &binding,
        )?;
        Ok(())
    }
    pub fn primary_context_reference(
        replay: &WorkPackageSpecReplayV1,
        command: &WorkPackageSpecCommandV1,
    ) -> Result<Option<PlanRef>, WorkPackageSpecErrorV1> {
        match command {
            WorkPackageSpecCommandV1::SaveDraft {
                plan_ref,
                previous,
                candidate,
                ..
            } => {
                require_state(candidate, DeclarationState::Draft)?;
                validate_next(&replay.state, previous.as_ref(), candidate)?;
                Ok(Some(plan_ref.clone()))
            }
            WorkPackageSpecCommandV1::Freeze {
                previous_draft,
                candidate,
                ..
            } => {
                let prior = freeze_predecessor(
                    replay.state.latest(&candidate.work_package_id),
                    record(&replay.state, previous_draft).ok(),
                    previous_draft,
                    candidate,
                )?;
                Ok(Some(prior.plan_ref.clone()))
            }
            WorkPackageSpecCommandV1::ReviseFrozen {
                previous_frozen,
                candidate,
                ..
            } => {
                let prior = correction_predecessor(
                    replay.state.latest(&candidate.work_package_id),
                    record(&replay.state, previous_frozen).ok(),
                    previous_frozen,
                    candidate,
                )?;
                Ok(Some(prior.plan_ref.clone()))
            }
            WorkPackageSpecCommandV1::RecordReviewResult { frozen_ref, .. }
            | WorkPackageSpecCommandV1::CorrectReviewResult { frozen_ref, .. } => {
                let prior = review_predecessor(
                    replay.state.latest(&frozen_ref.work_package_id),
                    record(&replay.state, frozen_ref).ok(),
                    frozen_ref,
                )?;
                Ok(Some(prior.plan_ref.clone()))
            }
            WorkPackageSpecCommandV1::Approve {
                frozen_ref,
                candidate,
                ..
            } => {
                approval_predecessor(
                    replay.state.latest(&candidate.work_package_id),
                    record(&replay.state, frozen_ref).ok(),
                    frozen_ref,
                    candidate,
                )?;
                Ok(None)
            }
        }
    }
    pub fn review_reference(command: &WorkPackageSpecCommandV1) -> Option<&WorkPackageSpecRef> {
        match command {
            WorkPackageSpecCommandV1::RecordReviewResult { frozen_ref, .. }
            | WorkPackageSpecCommandV1::CorrectReviewResult { frozen_ref, .. }
            | WorkPackageSpecCommandV1::Approve { frozen_ref, .. } => Some(frozen_ref),
            WorkPackageSpecCommandV1::ReviseFrozen {
                previous_frozen, ..
            } => Some(previous_frozen),
            _ => None,
        }
    }
    pub fn review_context_reference(
        replay: &WorkPackageSpecReplayV1,
        command: &WorkPackageSpecCommandV1,
        context: Option<&WorkPackageSpecPlanContextV1>,
        stats: &WorkPackageSpecStatsV1,
    ) -> Result<Option<PlanRef>, WorkPackageSpecErrorV1> {
        Self::primary_context_reference(replay, command)?;
        let reference = match command {
            WorkPackageSpecCommandV1::ReviseFrozen {
                previous_frozen,
                candidate,
                risk,
                milestone_bindings,
                ..
            } => {
                let prior = record(&replay.state, previous_frozen)?;
                let context = required_context(replay, &prior.plan_ref, context)?;
                let preflight = compiler::preflight(
                    context,
                    candidate,
                    risk,
                    milestone_bindings,
                    &mut stats.clone(),
                )?;
                if prior.semantic_digest == preflight.semantic_digest
                    && prior.risk_root == preflight.risk_root
                    && prior.binding_roots == binding_roots(&preflight.bindings)
                {
                    return Err(work_package_error(
                        WorkPackageSpecErrorCodeV1::SemanticUnchanged,
                        &work_package_ref(candidate),
                    ));
                }
                previous_frozen
            }
            WorkPackageSpecCommandV1::Approve { frozen_ref, .. } => frozen_ref,
            _ => return Ok(None),
        };
        if replay.state.latest(&reference.work_package_id) != Some(reference) {
            return Err(work_package_error(
                WorkPackageSpecErrorCodeV1::WorkPackageSpecOriginMismatch,
                reference,
            ));
        }
        let record = record(&replay.state, reference)?;
        // Gate's matrix selection checks a correction predecessor before its Plan read.
        if record.revision_edge == WorkPackageSpecRevisionEdgeV1::CorrectFrozen
            && record.previous.is_none()
        {
            return Err(work_package_error(
                WorkPackageSpecErrorCodeV1::RevisionLineageMismatch,
                reference,
            ));
        }
        Ok(Some(record.plan_ref.clone()))
    }
}
fn request_confirmation(
    quote: &WorkPackageSpecMutationQuoteV1,
    envelope: &WorkPackageSpecCommandEnvelopeV1,
) -> Result<Option<Sha256Digest>, WorkPackageSpecErrorV1> {
    if quote.mutation_quote_root != envelope.mutation_quote_root {
        return Err(WorkPackageSpecErrorV1::local(
            WorkPackageSpecErrorCodeV1::MutationQuoteMismatch,
            Some(WorkPackageSpecObjectKeyV1::MutationQuote(Some(json_value(
                &envelope.mutation_quote_root,
            )))),
        ));
    }
    let (_, confirmation_root) = super::quote::validate_confirmation(
        quote,
        envelope.confirmation.as_ref(),
        &envelope.actor,
    )?;
    Ok(confirmation_root)
}

fn required_context<'a>(
    replay: &WorkPackageSpecReplayV1,
    reference: &PlanRef,
    context: Option<&'a WorkPackageSpecPlanContextV1>,
) -> Result<&'a WorkPackageSpecPlanContextV1, WorkPackageSpecErrorV1> {
    let context = context.ok_or_else(|| {
        plan_error(
            WorkPackageSpecErrorCodeV1::PlanProvenanceMismatch,
            reference,
        )
    })?;
    replay.validate_context(context)?;
    if context.plan_ref() != reference || context.project.id != replay.state.project_id {
        return Err(plan_error(
            WorkPackageSpecErrorCodeV1::PlanProvenanceMismatch,
            reference,
        ));
    }
    Ok(context)
}
fn checked_matrix(
    replay: &WorkPackageSpecReplayV1,
    context: &WorkPackageSpecPlanContextV1,
    record: &WorkPackageSpecRevisionRecordV1,
    facts: WorkPackageSpecMutationFactsV1<'_>,
) -> Result<WorkPackageSpecReviewCoverageV1, WorkPackageSpecErrorV1> {
    let artifact = facts
        .artifact
        .ok_or_else(|| artifact_error(&record.artifact_ref))?;
    compiler::matrix_from_observations(
        &replay.state,
        &replay.record_events,
        context,
        &record.work_package_spec_ref,
        facts.previous_artifact,
        artifact,
    )
}

fn authorize_correction(
    replay: &WorkPackageSpecReplayV1,
    facts: WorkPackageSpecMutationFactsV1<'_>,
    binding: &Sha256Digest,
    reference: &WorkPackageSpecRef,
    replacement: &WorkPackageSpecReplacementIntentV1,
) -> Result<
    (
        WorkPackageSpecCandidateRevisionAuthorizationV1,
        Vec<WorkPackageSpecRiskFlagV1>,
    ),
    WorkPackageSpecErrorV1,
> {
    if replay.state.latest(&reference.work_package_id) != Some(reference)
        || &replacement.previous_frozen_ref != reference
    {
        return Err(work_package_error(
            WorkPackageSpecErrorCodeV1::WorkPackageSpecOriginMismatch,
            reference,
        ));
    }
    let record = record(&replay.state, reference)?;
    let context = required_context(replay, &record.plan_ref, facts.review_context)?;
    let matrix = checked_matrix(replay, context, record, facts)?;
    gate::correction_authorization_for_matrix(&replay.state, &matrix, binding, replacement)
}
fn authorize_approval(
    replay: &WorkPackageSpecReplayV1,
    facts: WorkPackageSpecMutationFactsV1<'_>,
    binding: &Sha256Digest,
    reference: &WorkPackageSpecRef,
) -> Result<
    (
        WorkPackageSpecApprovalAuthorizationV1,
        Vec<crate::identity::ReviewIdentityV3>,
    ),
    WorkPackageSpecErrorV1,
> {
    if replay.state.latest(&reference.work_package_id) != Some(reference) {
        return Err(work_package_error(
            WorkPackageSpecErrorCodeV1::WorkPackageSpecOriginMismatch,
            reference,
        ));
    }
    let record = record(&replay.state, reference)?;
    let context = required_context(replay, &record.plan_ref, facts.review_context)?;
    let matrix = checked_matrix(replay, context, record, facts)?;
    gate::approval_authorization_for_results(
        &replay.state.review_chains_by_candidate,
        &matrix,
        binding,
    )
}
struct RecordTemplate {
    participant_basis: Option<crate::identity::ParticipantBasisV3>,
    plan_ref: PlanRef,
    work_package_spec_ref: WorkPackageSpecRef,
    state: DeclarationState,
    semantic_digest: Sha256Digest,
    risk: super::WorkPackageSpecRiskDeclarationV1,
    risk_root: Sha256Digest,
    milestone_bindings: Vec<super::WorkPackageSpecMilestoneBindingV1>,
    binding_roots: Vec<Sha256Digest>,
    preparer: Option<ActorRef>,
    correction_authorization_root: Option<Sha256Digest>,
    approval_authorization_root: Option<Sha256Digest>,
    event_workspace_binding_digest: Sha256Digest,
    previous: Option<WorkPackageSpecRef>,
    revision_edge: WorkPackageSpecRevisionEdgeV1,
    human_confirmation_root: Option<Sha256Digest>,
}

pub(super) struct PreparedMutation {
    approval_reviewers: Vec<crate::identity::ReviewIdentityV3>,
    work_package_spec_ref: WorkPackageSpecRef,
    artifact: Option<(WorkPackageSpecRevision, String)>,
    record: Option<RecordTemplate>,
    result: Option<WorkPackageSpecReviewResultV1>,
    review_coverage_root: Option<Sha256Digest>,
    correction_authorization: Option<WorkPackageSpecCandidateRevisionAuthorizationV1>,
    approval_authorization: Option<WorkPackageSpecApprovalAuthorizationV1>,
    stats: WorkPackageSpecStatsV1,
}

pub(super) enum ParticipantInput<'a> {
    Legacy,
    Observed(&'a [keelume_model::ParticipantV3]),
}

/// Shared owner lineage policy. Current cannot guess original legacy authors.
pub(super) fn participant_basis(
    prior: Option<&WorkPackageSpecRevisionRecordV1>,
    command: &WorkPackageSpecCommandV1,
    actor: &ActorRef,
    input: ParticipantInput<'_>,
    legacy_authors: Option<&[ActorRef]>,
) -> Result<Option<crate::identity::ParticipantBasisV3>, WorkPackageSpecErrorV1> {
    let previous = prior.and_then(|row| row.participant_basis.as_ref());
    let mut observations = match input {
        ParticipantInput::Legacy => {
            return if previous.is_none() {
                Ok(None)
            } else {
                Err(WorkPackageSpecErrorV1::upstream(
                    "participant_successor_required",
                ))
            };
        }
        ParticipantInput::Observed(rows) => rows.to_vec(),
    };
    if !observations.iter().any(|row| {
        row.actor == *actor
            && row.role == keelume_model::ParticipantRoleV3::Preparer
            && row.executor.is_some()
    }) {
        return Err(WorkPackageSpecErrorV1::upstream(
            "participant_actor_source_required",
        ));
    }
    if prior.is_some() && previous.is_none() {
        if matches!(command, WorkPackageSpecCommandV1::Approve { .. }) {
            return Err(WorkPackageSpecErrorV1::upstream(
                "participant_fresh_review_required",
            ));
        }
        let authors = legacy_authors
            .filter(|rows| !rows.is_empty())
            .ok_or_else(|| {
                WorkPackageSpecErrorV1::upstream("participant_legacy_origins_required")
            })?;
        for author in authors {
            if !observations.iter().any(|row| {
                row.actor == *author && row.role == keelume_model::ParticipantRoleV3::Preparer
            }) {
                let executor = observations
                    .iter()
                    .find(|row| row.actor == *author && row.executor.is_some())
                    .and_then(|row| row.executor.clone());
                observations.push(keelume_model::ParticipantV3 {
                    actor: author.clone(),
                    role: keelume_model::ParticipantRoleV3::Preparer,
                    executor,
                });
            }
        }
    }
    let expected = crate::identity::ParticipantBasisV3::extend(
        previous,
        roots::participant_content_root(command)?,
        actor,
        observations,
    )
    .map_err(WorkPackageSpecErrorV1::upstream)?;
    Ok(Some(expected))
}

pub(super) fn preparation_predecessor(
    command: &WorkPackageSpecCommandV1,
) -> Option<&WorkPackageSpecRef> {
    match command {
        WorkPackageSpecCommandV1::SaveDraft { previous, .. } => previous.as_ref(),
        WorkPackageSpecCommandV1::Freeze { previous_draft, .. } => Some(previous_draft),
        WorkPackageSpecCommandV1::ReviseFrozen {
            previous_frozen, ..
        } => Some(previous_frozen),
        WorkPackageSpecCommandV1::Approve { frozen_ref, .. } => Some(frozen_ref),
        _ => None,
    }
}

impl PreparedMutation {
    pub(super) fn bind_preparation(
        &mut self,
        prior: Option<&WorkPackageSpecRevisionRecordV1>,
        command: &WorkPackageSpecCommandV1,
        actor: &ActorRef,
        modern: Option<&WorkPackageSpecModernMetadataV3>,
        legacy_authors: Option<&[ActorRef]>,
    ) -> Result<(), WorkPackageSpecErrorV1> {
        let Some(record) = &mut self.record else {
            return if modern.is_none()
                || matches!(
                    modern.map(|m| &m.admission),
                    Some(WorkPackageSpecAdmissionV3::Review { .. })
                ) {
                Ok(())
            } else {
                Err(WorkPackageSpecErrorV1::upstream(
                    "work_package_review_source_required",
                ))
            };
        };
        let input = match modern.map(|metadata| &metadata.admission) {
            None => ParticipantInput::Legacy,
            Some(WorkPackageSpecAdmissionV3::Preparation { participants }) => {
                ParticipantInput::Observed(participants)
            }
            Some(WorkPackageSpecAdmissionV3::Review { .. }) => {
                return Err(WorkPackageSpecErrorV1::upstream(
                    "participant_source_required",
                ));
            }
        };
        record.participant_basis = participant_basis(prior, command, actor, input, legacy_authors)?;
        correction::validate_approval_participants(
            record.participant_basis.as_ref(),
            &self.approval_reviewers,
        )?;
        Ok(())
    }
    pub(super) fn finalize(
        &self,
        artifact_ref: Option<&ArtifactRef>,
    ) -> Result<
        (
            Option<WorkPackageSpecRevisionRecordV1>,
            Option<WorkPackageSpecReviewResultV1>,
        ),
        WorkPackageSpecErrorV1,
    > {
        let record = self
            .record
            .as_ref()
            .map(|template| {
                let mut record = WorkPackageSpecRevisionRecordV1 {
                    participant_basis: template.participant_basis.clone(),
                    plan_ref: template.plan_ref.clone(),
                    work_package_spec_ref: template.work_package_spec_ref.clone(),
                    state: template.state,
                    artifact_ref: artifact_ref
                        .cloned()
                        .expect("record mutation publishes artifact"),
                    semantic_digest: template.semantic_digest.clone(),
                    risk: template.risk.clone(),
                    risk_root: template.risk_root.clone(),
                    milestone_bindings: template.milestone_bindings.clone(),
                    binding_roots: template.binding_roots.clone(),
                    preparer: template.preparer.clone(),
                    correction_authorization_root: template.correction_authorization_root.clone(),
                    approval_authorization_root: template.approval_authorization_root.clone(),
                    event_workspace_binding_digest: template.event_workspace_binding_digest.clone(),
                    previous: template.previous.clone(),
                    revision_edge: template.revision_edge,
                    human_confirmation_root: template.human_confirmation_root.clone(),
                    record_root: Sha256Digest::zero(),
                };
                record.record_root = roots::record_root(&record)?;
                Ok(record)
            })
            .transpose()?;
        Ok((record, self.result.clone()))
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn prepare_mutation(
    replay: &WorkPackageSpecReplayV1,
    facts: WorkPackageSpecMutationFactsV1<'_>,
    actor: &ActorRef,
    binding_digest: &Sha256Digest,
    confirmation_root: Option<Sha256Digest>,
    base_stats: &WorkPackageSpecStatsV1,
    command: &WorkPackageSpecCommandV1,
    modern: Option<&WorkPackageSpecModernMetadataV3>,
) -> Result<PreparedMutation, WorkPackageSpecErrorV1> {
    let mut stats = base_stats.clone();
    match command {
        WorkPackageSpecCommandV1::SaveDraft {
            plan_ref,
            previous,
            candidate,
            ..
        } => {
            require_state(candidate, DeclarationState::Draft)?;
            validate_next(&replay.state, previous.as_ref(), candidate)?;
            let context = required_context(replay, plan_ref, facts.context)?;
            prepare_draft_record(
                context,
                previous
                    .as_ref()
                    .and_then(|reference| record(&replay.state, reference).ok()),
                command,
                binding_digest,
                confirmation_root,
                stats,
            )
        }
        WorkPackageSpecCommandV1::Freeze {
            previous_draft,
            candidate,
            ..
        } => {
            let prior = freeze_predecessor(
                replay.state.latest(&candidate.work_package_id),
                record(&replay.state, previous_draft).ok(),
                previous_draft,
                candidate,
            )?;
            let context = required_context(replay, &prior.plan_ref, facts.context)?;
            prepare_frozen_record(
                context,
                prior,
                command,
                actor,
                binding_digest,
                confirmation_root,
                stats,
            )
        }
        WorkPackageSpecCommandV1::RecordReviewResult {
            frozen_ref, draft, ..
        }
        | WorkPackageSpecCommandV1::CorrectReviewResult {
            frozen_ref, draft, ..
        } => {
            let prior = review_predecessor(
                replay.state.latest(&frozen_ref.work_package_id),
                record(&replay.state, frozen_ref).ok(),
                frozen_ref,
            )?;
            let context = required_context(replay, &prior.plan_ref, facts.context)?;
            let matrix = checked_matrix(replay, context, prior, facts)?;
            let matrix = compiler::select_review_basis(
                matrix,
                &replay.state.review_chains_by_candidate,
                draft.review_identity.as_ref(),
            )?;
            prepare_review_result(
                &matrix,
                &replay.state.review_chains_by_candidate,
                actor,
                command,
                stats,
                modern,
            )
        }
        WorkPackageSpecCommandV1::ReviseFrozen {
            previous_frozen,
            candidate,
            ..
        } => {
            let prior = correction_predecessor(
                replay.state.latest(&candidate.work_package_id),
                record(&replay.state, previous_frozen).ok(),
                previous_frozen,
                candidate,
            )?;
            let context = required_context(replay, &prior.plan_ref, facts.context)?;
            let (preflight, intent) = correction_candidate(context, prior, command, &mut stats)?;
            let authorization =
                authorize_correction(replay, facts, binding_digest, previous_frozen, &intent)?;
            prepare_corrected_record(
                prior,
                command,
                preflight,
                authorization,
                actor,
                binding_digest,
                confirmation_root,
                stats,
            )
        }
        WorkPackageSpecCommandV1::Approve {
            frozen_ref,
            candidate,
            ..
        } => {
            let prior = approval_predecessor(
                replay.state.latest(&candidate.work_package_id),
                record(&replay.state, frozen_ref).ok(),
                frozen_ref,
                candidate,
            )?;
            let authorization = authorize_approval(replay, facts, binding_digest, frozen_ref)?;
            prepare_approved_record(
                prior,
                command,
                authorization,
                binding_digest,
                confirmation_root,
                stats,
            )
        }
    }
}

pub(super) fn review_predecessor<'a>(
    latest: Option<&WorkPackageSpecRef>,
    prior: Option<&'a WorkPackageSpecRevisionRecordV1>,
    reference: &WorkPackageSpecRef,
) -> Result<&'a WorkPackageSpecRevisionRecordV1, WorkPackageSpecErrorV1> {
    let prior = prior.ok_or_else(|| {
        work_package_error(
            WorkPackageSpecErrorCodeV1::WorkPackageSpecOriginMismatch,
            reference,
        )
    })?;
    if latest != Some(reference) || prior.state != DeclarationState::Frozen {
        return Err(work_package_error(
            WorkPackageSpecErrorCodeV1::UnsupportedWorkPackageSpecState,
            reference,
        ));
    }
    Ok(prior)
}

pub(super) fn correction_predecessor<'a>(
    latest: Option<&WorkPackageSpecRef>,
    prior: Option<&'a WorkPackageSpecRevisionRecordV1>,
    reference: &WorkPackageSpecRef,
    candidate: &WorkPackageSpecRevision,
) -> Result<&'a WorkPackageSpecRevisionRecordV1, WorkPackageSpecErrorV1> {
    require_state(candidate, DeclarationState::Frozen)?;
    validate_next_from_latest(latest, Some(reference), candidate)?;
    let prior = prior.ok_or_else(|| {
        work_package_error(
            WorkPackageSpecErrorCodeV1::WorkPackageSpecOriginMismatch,
            reference,
        )
    })?;
    if prior.state != DeclarationState::Frozen {
        return Err(work_package_error(
            WorkPackageSpecErrorCodeV1::InvalidTransition,
            &work_package_ref(candidate),
        ));
    }
    Ok(prior)
}

// Preflight precedes review acquisition in the Full path. Both representations
// use these rules without a callback or a fabricated partial replay state.
pub(super) fn correction_candidate(
    context: &WorkPackageSpecPlanContextV1,
    prior: &WorkPackageSpecRevisionRecordV1,
    command: &WorkPackageSpecCommandV1,
    stats: &mut WorkPackageSpecStatsV1,
) -> Result<(compiler::Preflight, WorkPackageSpecReplacementIntentV1), WorkPackageSpecErrorV1> {
    let WorkPackageSpecCommandV1::ReviseFrozen {
        previous_frozen,
        candidate,
        risk,
        milestone_bindings,
        ..
    } = command
    else {
        return Err(WorkPackageSpecErrorV1::local(
            WorkPackageSpecErrorCodeV1::InvalidEvent,
            None,
        ));
    };
    let preflight = compiler::preflight(context, candidate, risk, milestone_bindings, stats)?;
    let binding_roots = preflight
        .bindings
        .iter()
        .map(|item| item.binding_root.clone())
        .collect::<Vec<_>>();
    if prior.semantic_digest == preflight.semantic_digest
        && prior.risk_root == preflight.risk_root
        && prior.binding_roots == binding_roots
    {
        return Err(work_package_error(
            WorkPackageSpecErrorCodeV1::SemanticUnchanged,
            &work_package_ref(candidate),
        ));
    }
    let intent = WorkPackageSpecReplacementIntentV1 {
        previous_frozen_ref: previous_frozen.clone(),
        replacement_semantic_digest: preflight.semantic_digest.clone(),
        replacement_risk_root: preflight.risk_root.clone(),
        replacement_binding_roots: binding_roots,
    };
    Ok((preflight, intent))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn prepare_corrected_record(
    prior: &WorkPackageSpecRevisionRecordV1,
    command: &WorkPackageSpecCommandV1,
    preflight: compiler::Preflight,
    authorization: (
        WorkPackageSpecCandidateRevisionAuthorizationV1,
        Vec<WorkPackageSpecRiskFlagV1>,
    ),
    actor: &ActorRef,
    binding: &Sha256Digest,
    confirmation: Option<Sha256Digest>,
    stats: WorkPackageSpecStatsV1,
) -> Result<PreparedMutation, WorkPackageSpecErrorV1> {
    let WorkPackageSpecCommandV1::ReviseFrozen {
        previous_frozen,
        candidate,
        markdown_body,
        ..
    } = command
    else {
        return Err(WorkPackageSpecErrorV1::local(
            WorkPackageSpecErrorCodeV1::InvalidEvent,
            None,
        ));
    };
    let (authorization, required) = authorization;
    if required
        .iter()
        .any(|flag| !preflight.risk.flags.contains(flag))
    {
        return Err(WorkPackageSpecErrorV1::local(
            WorkPackageSpecErrorCodeV1::RiskUnderdeclared,
            Some(WorkPackageSpecObjectKeyV1::Risk(Some(json_value(
                &preflight.risk_root,
            )))),
        ));
    }
    Ok(record_mutation(
        prior.plan_ref.clone(),
        candidate.clone(),
        markdown_body.clone(),
        preflight.semantic_digest,
        preflight.risk,
        preflight.risk_root,
        preflight.bindings,
        Some(actor.clone()),
        Some(authorization.authorization_root.clone()),
        None,
        binding.clone(),
        Some(previous_frozen.clone()),
        WorkPackageSpecRevisionEdgeV1::CorrectFrozen,
        confirmation,
        stats,
    )
    .with_correction(authorization))
}

pub(super) fn approval_predecessor<'a>(
    latest: Option<&WorkPackageSpecRef>,
    prior: Option<&'a WorkPackageSpecRevisionRecordV1>,
    reference: &WorkPackageSpecRef,
    candidate: &WorkPackageSpecRevision,
) -> Result<&'a WorkPackageSpecRevisionRecordV1, WorkPackageSpecErrorV1> {
    require_state(candidate, DeclarationState::Approved)?;
    validate_declaration_transition(DeclarationState::Frozen, DeclarationState::Approved).map_err(
        |_| {
            work_package_error(
                WorkPackageSpecErrorCodeV1::InvalidTransition,
                &work_package_ref(candidate),
            )
        },
    )?;
    validate_next_from_latest(latest, Some(reference), candidate)?;
    let prior = prior.ok_or_else(|| {
        work_package_error(
            WorkPackageSpecErrorCodeV1::WorkPackageSpecOriginMismatch,
            reference,
        )
    })?;
    if prior.state != DeclarationState::Frozen {
        return Err(work_package_error(
            WorkPackageSpecErrorCodeV1::InvalidTransition,
            &work_package_ref(candidate),
        ));
    }
    Ok(prior)
}

/// Shared disposition policy. Callers prove current Frozen/context and the
/// completeness of every relevant tip before supplying these narrow inputs.
pub(super) fn prepare_review_result(
    matrix: &WorkPackageSpecReviewCoverageV1,
    results: &std::collections::BTreeMap<
        (Sha256Digest, Sha256Digest),
        WorkPackageSpecReviewResultV1,
    >,
    actor: &ActorRef,
    command: &WorkPackageSpecCommandV1,
    stats: WorkPackageSpecStatsV1,
    modern: Option<&WorkPackageSpecModernMetadataV3>,
) -> Result<PreparedMutation, WorkPackageSpecErrorV1> {
    let source = match modern.map(|m| &m.admission) {
        None => None,
        Some(WorkPackageSpecAdmissionV3::Review { source }) if source.transmitter() == actor => {
            Some(source)
        }
        _ => {
            return Err(WorkPackageSpecErrorV1::upstream(
                "work_package_review_source_binding",
            ));
        }
    };
    let reviewer = source.map_or(actor, |s| s.reviewer());
    let mut result = review_judgment(matrix, results, reviewer, command)?;
    let previous = results.get(&(result.candidate_root.clone(), result.packet_root.clone()));
    result.review_source = source.cloned();
    result.result_root = roots::result_root(&result)?;
    correction::validate_transition(previous, &result)?;
    correction::validate_identity(matrix, results, &result)?;
    Ok(PreparedMutation {
        approval_reviewers: Vec::new(),
        work_package_spec_ref: matrix.candidate.work_package_spec_ref.clone(),
        artifact: None,
        record: None,
        result: Some(result),
        review_coverage_root: Some(matrix.review_coverage_root.clone()),
        correction_authorization: None,
        approval_authorization: None,
        stats,
    })
}

/// One normalized judgment for native statement proposals and durable results.
fn review_judgment(
    matrix: &WorkPackageSpecReviewCoverageV1,
    results: &std::collections::BTreeMap<
        (Sha256Digest, Sha256Digest),
        WorkPackageSpecReviewResultV1,
    >,
    reviewer: &ActorRef,
    command: &WorkPackageSpecCommandV1,
) -> Result<WorkPackageSpecReviewResultV1, WorkPackageSpecErrorV1> {
    let (frozen_ref, matrix_root, packet_root, draft) = match command {
        WorkPackageSpecCommandV1::RecordReviewResult {
            frozen_ref,
            matrix_root,
            packet_root,
            draft,
        }
        | WorkPackageSpecCommandV1::CorrectReviewResult {
            frozen_ref,
            matrix_root,
            packet_root,
            draft,
            ..
        } => (frozen_ref, matrix_root, packet_root, draft),
        _ => {
            return Err(WorkPackageSpecErrorV1::local(
                WorkPackageSpecErrorCodeV1::InvalidEvent,
                None,
            ));
        }
    };
    if &matrix.review_coverage_root != matrix_root
        || &matrix.candidate.work_package_spec_ref != frozen_ref
    {
        return Err(WorkPackageSpecErrorV1::local(
            WorkPackageSpecErrorCodeV1::ReviewMatrixMismatch,
            Some(WorkPackageSpecObjectKeyV1::Component(Some(json_value(
                matrix_root,
            )))),
        ));
    }
    let packet = matrix
        .packets
        .iter()
        .find(|item| &item.packet_root == packet_root)
        .ok_or_else(|| {
            WorkPackageSpecErrorV1::local(
                WorkPackageSpecErrorCodeV1::ReviewPacketMismatch,
                Some(WorkPackageSpecObjectKeyV1::Packet(Some(json_value(
                    packet_root,
                )))),
            )
        })?;
    let mut result = correction::build_result(&matrix, packet, reviewer, draft)?;
    let previous = results.get(&(matrix.candidate.candidate_root.clone(), packet_root.clone()));
    if let WorkPackageSpecCommandV1::CorrectReviewResult {
        previous_result_root,
        correction_reason,
        ..
    } = command
    {
        let tip = previous.ok_or_else(|| {
            WorkPackageSpecErrorV1::local(WorkPackageSpecErrorCodeV1::ReviewChainBroken, None)
        })?;
        result.sequence = tip.sequence.checked_add(1).ok_or_else(|| {
            WorkPackageSpecErrorV1::local(WorkPackageSpecErrorCodeV1::ReviewChainBroken, None)
        })?;
        result.previous_result_root = Some(previous_result_root.clone());
        result.correction_reason = Some(correction_reason.clone());
    }
    result.result_root = roots::result_root(&result)?;
    correction::validate_disposition(packet, &result)?;
    Ok(result)
}

pub(super) fn review_statement(
    matrix: &WorkPackageSpecReviewCoverageV1,
    results: &std::collections::BTreeMap<
        (Sha256Digest, Sha256Digest),
        WorkPackageSpecReviewResultV1,
    >,
    reviewer: &ActorRef,
    transmitter: &ActorRef,
    command: &WorkPackageSpecCommandV1,
) -> Result<serde_json::Value, WorkPackageSpecErrorV1> {
    let result = review_judgment(matrix, results, reviewer, command)?;
    let basis = matrix
        .candidate
        .participant_basis
        .as_ref()
        .ok_or_else(|| WorkPackageSpecErrorV1::upstream("participant_fresh_review_required"))?;
    let packet_index = matrix
        .packets
        .iter()
        .position(|p| p.packet_root == result.packet_root)
        .expect("judgment checked packet");
    Ok(
        serde_json::json!({"schema_version":3,"reviewer":reviewer,"transmitter":transmitter,
        "owner_kind":"work_package_spec","candidate_root":result.candidate_root,
        "participant_basis_root":basis.root(),"disposition_digest":roots::review_disposition_digest(&result)?,
        "review_coverage_root":result.review_coverage_root,"packet_index":packet_index}),
    )
}

impl WorkPackageSpecMutationV1 {
    /// Validate declaration semantics before a contributor has emitted source.
    /// This returns only the proposed binding, never a publishable mutation or
    /// an admitted participant basis. The normal writer still admits sources.
    pub fn participant_basis_checked(
        replay: &WorkPackageSpecReplayV1,
        envelope: &WorkPackageSpecCommandEnvelopeV1,
        binding: &keelume_model::WorkspaceBinding,
        quote_facts: WorkPackageSpecQuoteFactsV1<'_>,
        facts: WorkPackageSpecMutationFactsV1<'_>,
    ) -> Result<(Option<Sha256Digest>, Sha256Digest), WorkPackageSpecErrorV1> {
        let command = normalize_command(envelope.command.clone())?;
        if !matches!(
            command,
            WorkPackageSpecCommandV1::SaveDraft { .. }
                | WorkPackageSpecCommandV1::Freeze { .. }
                | WorkPackageSpecCommandV1::ReviseFrozen { .. }
                | WorkPackageSpecCommandV1::Approve { .. }
        ) {
            return Err(WorkPackageSpecErrorV1::upstream(
                "participant_preparation_operation",
            ));
        }
        let quote = super::quote::quote_from_observations(
            &replay.state,
            quote_facts,
            envelope.actor.clone(),
            envelope.expected_state_root.clone(),
            &command,
        )?;
        let confirmation = request_confirmation(&quote, envelope)?;
        if binding.project_id != replay.state.project_id {
            return Err(workspace_error());
        }
        validate_workset_binding(&command, binding)?;
        // The four declaration branches share the real predecessor, coverage,
        // correction and approval policy, but do not yet bind participants.
        prepare_mutation(
            replay,
            facts,
            &envelope.actor,
            &roots::workspace_binding_digest(binding)?,
            confirmation,
            quote.stats(),
            &command,
            None,
        )?;
        let previous = preparation_predecessor(&command)
            .map(|reference| replay.revision(reference))
            .transpose()?
            .and_then(|record| record.participant_basis.as_ref())
            .map(|basis| basis.root().clone());
        Ok((previous, roots::participant_content_root(&command)?))
    }

    pub fn participant_content_root(
        command: &WorkPackageSpecCommandV1,
    ) -> Result<Sha256Digest, WorkPackageSpecErrorV1> {
        roots::participant_content_root(&normalize_command(command.clone())?)
    }
    pub fn preparation_predecessor(
        command: &WorkPackageSpecCommandV1,
    ) -> Option<&WorkPackageSpecRef> {
        preparation_predecessor(command)
    }
    /// Proposed input only, not source admission, independence or authority.
    pub fn review_statement_checked(
        replay: &WorkPackageSpecReplayV1,
        facts: WorkPackageSpecMutationFactsV1<'_>,
        command: &WorkPackageSpecCommandV1,
        reviewer: &ActorRef,
        transmitter: &ActorRef,
    ) -> Result<serde_json::Value, WorkPackageSpecErrorV1> {
        let reference = Self::review_reference(command).ok_or_else(|| {
            WorkPackageSpecErrorV1::upstream("work_package_review_command_required")
        })?;
        let record = record(&replay.state, reference)?;
        let context = required_context(replay, &record.plan_ref, facts.context)?;
        let matrix = checked_matrix(replay, context, record, facts)?;
        review_statement(
            &matrix,
            &replay.state.review_chains_by_candidate,
            reviewer,
            transmitter,
            command,
        )
    }
}

pub(super) fn prepare_approved_record(
    prior: &WorkPackageSpecRevisionRecordV1,
    command: &WorkPackageSpecCommandV1,
    authorization: (
        WorkPackageSpecApprovalAuthorizationV1,
        Vec<crate::identity::ReviewIdentityV3>,
    ),
    binding_digest: &Sha256Digest,
    confirmation_root: Option<Sha256Digest>,
    stats: WorkPackageSpecStatsV1,
) -> Result<PreparedMutation, WorkPackageSpecErrorV1> {
    let (authorization, reviewers) = authorization;
    let WorkPackageSpecCommandV1::Approve {
        frozen_ref,
        candidate,
        markdown_body,
    } = command
    else {
        return Err(WorkPackageSpecErrorV1::local(
            WorkPackageSpecErrorCodeV1::InvalidEvent,
            None,
        ));
    };
    let semantic = roots::semantic_digest(candidate)?;
    if semantic != prior.semantic_digest {
        return Err(WorkPackageSpecErrorV1::local(
            WorkPackageSpecErrorCodeV1::ApprovalMismatch,
            Some(WorkPackageSpecObjectKeyV1::Authorization(Some(json_value(
                &authorization.authorization_root,
            )))),
        ));
    }
    validate_approval_workspace(&authorization, binding_digest)?;
    Ok(record_mutation(
        prior.plan_ref.clone(),
        candidate.clone(),
        markdown_body.clone(),
        semantic,
        prior.risk.clone(),
        prior.risk_root.clone(),
        prior.milestone_bindings.clone(),
        prior.preparer.clone(),
        prior.correction_authorization_root.clone(),
        Some(authorization.authorization_root.clone()),
        binding_digest.clone(),
        Some(frozen_ref.clone()),
        WorkPackageSpecRevisionEdgeV1::ApproveFrozen,
        confirmation_root,
        stats,
    )
    .with_approval(authorization, reviewers))
}

pub(crate) fn validate_approval_workspace(
    authorization: &WorkPackageSpecApprovalAuthorizationV1,
    binding_digest: &Sha256Digest,
) -> Result<(), WorkPackageSpecErrorV1> {
    if authorization.current_workspace_binding_digest != *binding_digest {
        return Err(WorkPackageSpecErrorV1::local(
            WorkPackageSpecErrorCodeV1::WorkspaceAuthorizationMismatch,
            Some(WorkPackageSpecObjectKeyV1::Workspace(Some(json_value(
                binding_digest,
            )))),
        ));
    }
    Ok(())
}

impl PreparedMutation {
    fn with_correction(mut self, value: WorkPackageSpecCandidateRevisionAuthorizationV1) -> Self {
        self.correction_authorization = Some(value);
        self
    }
    fn with_approval(
        mut self,
        value: WorkPackageSpecApprovalAuthorizationV1,
        reviewers: Vec<crate::identity::ReviewIdentityV3>,
    ) -> Self {
        self.approval_reviewers = reviewers;
        self.review_coverage_root = Some(value.review_coverage_root.clone());
        self.approval_authorization = Some(value);
        self
    }
}

#[allow(clippy::too_many_arguments)]
fn record_mutation(
    plan_ref: PlanRef,
    candidate: WorkPackageSpecRevision,
    markdown_body: String,
    semantic_digest: Sha256Digest,
    risk: super::WorkPackageSpecRiskDeclarationV1,
    risk_root: Sha256Digest,
    milestone_bindings: Vec<super::WorkPackageSpecMilestoneBindingV1>,
    preparer: Option<ActorRef>,
    correction_authorization_root: Option<Sha256Digest>,
    approval_authorization_root: Option<Sha256Digest>,
    event_workspace_binding_digest: Sha256Digest,
    previous: Option<WorkPackageSpecRef>,
    revision_edge: WorkPackageSpecRevisionEdgeV1,
    human_confirmation_root: Option<Sha256Digest>,
    stats: WorkPackageSpecStatsV1,
) -> PreparedMutation {
    let work_package_spec_ref = work_package_ref(&candidate);
    let binding_roots = milestone_bindings
        .iter()
        .map(|item| item.binding_root.clone())
        .collect();
    PreparedMutation {
        approval_reviewers: Vec::new(),
        work_package_spec_ref: work_package_spec_ref.clone(),
        artifact: Some((candidate.clone(), markdown_body)),
        record: Some(RecordTemplate {
            participant_basis: None,
            plan_ref,
            work_package_spec_ref,
            state: candidate.state,
            semantic_digest,
            risk,
            risk_root,
            milestone_bindings,
            binding_roots,
            preparer,
            correction_authorization_root,
            approval_authorization_root,
            event_workspace_binding_digest,
            previous,
            revision_edge,
            human_confirmation_root,
        }),
        result: None,
        review_coverage_root: None,
        correction_authorization: None,
        approval_authorization: None,
        stats,
    }
}

/// Shared ordered Draft-to-Frozen validation, before acquiring Plan context.
pub(super) fn freeze_predecessor<'a>(
    latest: Option<&WorkPackageSpecRef>,
    prior: Option<&'a WorkPackageSpecRevisionRecordV1>,
    previous_draft: &WorkPackageSpecRef,
    candidate: &WorkPackageSpecRevision,
) -> Result<&'a WorkPackageSpecRevisionRecordV1, WorkPackageSpecErrorV1> {
    require_state(candidate, DeclarationState::Frozen)?;
    validate_declaration_transition(DeclarationState::Draft, DeclarationState::Frozen).map_err(
        |_| {
            work_package_error(
                WorkPackageSpecErrorCodeV1::InvalidTransition,
                &work_package_ref(candidate),
            )
        },
    )?;
    validate_next_from_latest(latest, Some(previous_draft), candidate)?;
    let prior = prior.ok_or_else(|| {
        work_package_error(
            WorkPackageSpecErrorCodeV1::WorkPackageSpecOriginMismatch,
            previous_draft,
        )
    })?;
    if prior.state != DeclarationState::Draft {
        return Err(work_package_error(
            WorkPackageSpecErrorCodeV1::InvalidTransition,
            &work_package_ref(candidate),
        ));
    }
    Ok(prior)
}

/// Full preflight is shared by complete replay and checked current publication.
/// This is deliberately not SaveDraft's permissive draft metadata path.
pub(super) fn prepare_frozen_record(
    context: &WorkPackageSpecPlanContextV1,
    prior: &WorkPackageSpecRevisionRecordV1,
    command: &WorkPackageSpecCommandV1,
    actor: &ActorRef,
    binding_digest: &Sha256Digest,
    confirmation_root: Option<Sha256Digest>,
    mut stats: WorkPackageSpecStatsV1,
) -> Result<PreparedMutation, WorkPackageSpecErrorV1> {
    let WorkPackageSpecCommandV1::Freeze {
        previous_draft,
        candidate,
        risk,
        milestone_bindings,
        markdown_body,
    } = command
    else {
        return Err(WorkPackageSpecErrorV1::local(
            WorkPackageSpecErrorCodeV1::InvalidEvent,
            None,
        ));
    };
    let preflight = compiler::preflight(context, candidate, risk, milestone_bindings, &mut stats)?;
    let binding_roots = preflight
        .bindings
        .iter()
        .map(|item| item.binding_root.clone())
        .collect::<Vec<_>>();
    if prior.semantic_digest != preflight.semantic_digest
        || prior.risk_root != preflight.risk_root
        || prior.binding_roots != binding_roots
    {
        return Err(work_package_error(
            WorkPackageSpecErrorCodeV1::InvalidTransition,
            &work_package_ref(candidate),
        ));
    }
    Ok(record_mutation(
        prior.plan_ref.clone(),
        candidate.clone(),
        markdown_body.clone(),
        preflight.semantic_digest,
        preflight.risk,
        preflight.risk_root,
        preflight.bindings,
        Some(actor.clone()),
        None,
        None,
        binding_digest.clone(),
        Some(previous_draft.clone()),
        WorkPackageSpecRevisionEdgeV1::PromoteDraft,
        confirmation_root,
        stats,
    ))
}

/// Shared SaveDraft metadata and edge policy. The caller has already checked
/// Draft phase, exact next revision and the requested Approved Plan context.
pub(super) fn prepare_draft_record(
    context: &WorkPackageSpecPlanContextV1,
    prior: Option<&WorkPackageSpecRevisionRecordV1>,
    command: &WorkPackageSpecCommandV1,
    binding_digest: &Sha256Digest,
    confirmation_root: Option<Sha256Digest>,
    stats: WorkPackageSpecStatsV1,
) -> Result<PreparedMutation, WorkPackageSpecErrorV1> {
    let WorkPackageSpecCommandV1::SaveDraft {
        plan_ref,
        previous,
        candidate,
        risk,
        milestone_bindings,
        markdown_body,
    } = command
    else {
        return Err(WorkPackageSpecErrorV1::local(
            WorkPackageSpecErrorCodeV1::InvalidEvent,
            None,
        ));
    };
    let (semantic, risk, risk_root, bindings) =
        compiler::draft_metadata(context, candidate, risk, milestone_bindings)?;
    let binding_roots = binding_roots(&bindings);
    let edge = match previous {
        None => WorkPackageSpecRevisionEdgeV1::Create,
        Some(reference) => {
            let prior = prior
                .filter(|prior| &prior.work_package_spec_ref == reference)
                .ok_or_else(|| {
                    work_package_error(
                        WorkPackageSpecErrorCodeV1::WorkPackageSpecOriginMismatch,
                        reference,
                    )
                })?;
            if prior.semantic_digest == semantic
                && prior.risk_root == risk_root
                && prior.binding_roots == binding_roots
            {
                return Err(work_package_error(
                    WorkPackageSpecErrorCodeV1::SemanticUnchanged,
                    &work_package_ref(candidate),
                ));
            }
            match prior.state {
                DeclarationState::Draft => WorkPackageSpecRevisionEdgeV1::ReviseDraft,
                DeclarationState::Approved => WorkPackageSpecRevisionEdgeV1::AmendApproved,
                _ => {
                    return Err(work_package_error(
                        WorkPackageSpecErrorCodeV1::InvalidTransition,
                        &work_package_ref(candidate),
                    ));
                }
            }
        }
    };
    Ok(record_mutation(
        plan_ref.clone(),
        candidate.clone(),
        markdown_body.clone(),
        semantic,
        risk,
        risk_root,
        bindings,
        None,
        None,
        None,
        binding_digest.clone(),
        previous.clone(),
        edge,
        confirmation_root,
        stats,
    ))
}

/// Fully checked mutation; adapters can publish its declaration but cannot
/// manufacture record/review/approval authorization or an event body.
pub struct PreparedWorkPackageSpecMutationV1<'a> {
    before: MutationBefore<'a>,
    envelope: WorkPackageSpecCommandEnvelopeV1,
    quote: WorkPackageSpecMutationQuoteV1,
    binding: Sha256Digest,
    request_digest: Sha256Digest,
    confirmation_root: Option<Sha256Digest>,
    prepared: PreparedMutation,
}
enum MutationBefore<'a> {
    Full(&'a WorkPackageSpecReplayV1),
    Publication(&'a WorkPackageSpecPublicationBeforeV1),
}
pub struct PreparedWorkPackageSpecEventV1 {
    operation_id: Sha256Digest,
    actor: ActorRef,
    action: keelume_model::ValidatedText,
    subjects: Vec<keelume_model::ObjectRef>,
    artifacts: Vec<ArtifactRef>,
    payload: keelume_model::canonical::CanonicalPayload,
}
impl WorkPackageSpecMutationV1 {
    pub fn prepare_checked<'a>(
        replay: &'a WorkPackageSpecReplayV1,
        envelope: &WorkPackageSpecCommandEnvelopeV1,
        binding: &keelume_model::WorkspaceBinding,
        quote_facts: WorkPackageSpecQuoteFactsV1<'_>,
        facts: WorkPackageSpecMutationFactsV1<'_>,
    ) -> Result<PreparedWorkPackageSpecMutationV1<'a>, WorkPackageSpecErrorV1> {
        let command = normalize_command(envelope.command.clone())?;
        let quote = super::quote::quote_from_observations(
            &replay.state,
            quote_facts,
            envelope.actor.clone(),
            envelope.expected_state_root.clone(),
            &command,
        )?;
        let confirmation_root = request_confirmation(&quote, envelope)?;
        if binding.project_id != replay.state.project_id {
            return Err(workspace_error());
        }
        validate_workset_binding(&command, binding)?;
        let binding = roots::workspace_binding_digest(binding)?;
        let request_digest = roots::request_digest(
            command_action(&command),
            &envelope.operation_id,
            &envelope.actor,
            &envelope.expected_state_root,
            &envelope.mutation_quote_root,
            confirmation_root.as_ref(),
            &command,
            &binding,
        )?;
        let request_digest = roots::sealed_request_digest(
            &request_digest,
            envelope.modern.as_ref().map(|m| &m.command_intent_digest),
        )?;
        let mut prepared = prepare_mutation(
            replay,
            facts,
            &envelope.actor,
            &binding,
            confirmation_root.clone(),
            quote.stats(),
            &command,
            envelope.modern.as_ref(),
        )?;
        let prior = preparation_predecessor(&command)
            .map(|reference| replay.revision(reference))
            .transpose()?;
        let authors = prior
            .filter(|row| envelope.modern.is_some() && row.participant_basis.is_none())
            .map(|row| replay.legacy_preparation_authors(&row.work_package_spec_ref))
            .transpose()?;
        prepared.bind_preparation(
            prior,
            &command,
            &envelope.actor,
            envelope.modern.as_ref(),
            authors.as_deref(),
        )?;
        let envelope = WorkPackageSpecCommandEnvelopeV1 {
            command,
            ..envelope.clone()
        };
        Ok(PreparedWorkPackageSpecMutationV1 {
            before: MutationBefore::Full(replay),
            envelope,
            quote,
            binding,
            request_digest,
            confirmation_root,
            prepared,
        })
    }

    pub fn prepare_publication_checked<'a>(
        before: &'a WorkPackageSpecPublicationBeforeV1,
        envelope: &WorkPackageSpecCommandEnvelopeV1,
        binding: &keelume_model::WorkspaceBinding,
        quote_facts: WorkPackageSpecQuoteFactsV1<'_>,
        context: Option<&WorkPackageSpecPlanContextV1>,
    ) -> Result<PreparedWorkPackageSpecMutationV1<'a>, WorkPackageSpecErrorV1> {
        let command = normalize_command(envelope.command.clone())?;
        if &command != before.command() {
            return Err(WorkPackageSpecErrorV1::local(
                WorkPackageSpecErrorCodeV1::InvalidEvent,
                None,
            ));
        }
        let quote = before.quote(
            envelope.actor.clone(),
            envelope.expected_state_root.clone(),
            quote_facts,
        )?;
        let confirmation_root = request_confirmation(&quote, envelope)?;
        if &binding.project_id != before.project_id() {
            return Err(workspace_error());
        }
        validate_workset_binding(&command, binding)?;
        let binding = roots::workspace_binding_digest(binding)?;
        let request_digest = roots::request_digest(
            command_action(&command),
            &envelope.operation_id,
            &envelope.actor,
            &envelope.expected_state_root,
            &envelope.mutation_quote_root,
            confirmation_root.as_ref(),
            &command,
            &binding,
        )?;
        let prepared = before.prepare_record(
            context,
            &envelope.actor,
            &binding,
            confirmation_root.clone(),
            quote.stats().clone(),
            envelope.modern.as_ref(),
        )?;
        let request_digest = roots::sealed_request_digest(
            &request_digest,
            envelope.modern.as_ref().map(|m| &m.command_intent_digest),
        )?;
        Ok(PreparedWorkPackageSpecMutationV1 {
            before: MutationBefore::Publication(before),
            envelope: WorkPackageSpecCommandEnvelopeV1 {
                command,
                ..envelope.clone()
            },
            quote,
            binding,
            request_digest,
            confirmation_root,
            prepared,
        })
    }
}
impl PreparedWorkPackageSpecMutationV1<'_> {
    /// Missing-only admission shared by both Application acquisition paths.
    /// Historical builders and Exact receipts retain their original contract.
    pub fn require_live_admission(&self) -> Result<(), WorkPackageSpecErrorV1> {
        let code = if self
            .prepared
            .record
            .as_ref()
            .is_some_and(|r| r.participant_basis.is_none())
        {
            Some(
                if matches!(
                    self.envelope.command,
                    WorkPackageSpecCommandV1::Approve { .. }
                ) {
                    WorkPackageSpecErrorCodeV1::ParticipantSuccessorRequired
                } else {
                    WorkPackageSpecErrorCodeV1::ParticipantSourceRequired
                },
            )
        } else if self
            .prepared
            .result
            .as_ref()
            .is_some_and(|r| r.review_source.is_none() && r.findings.is_empty())
        {
            Some(WorkPackageSpecErrorCodeV1::ParticipantSuccessorRequired)
        } else {
            None
        };
        match code {
            Some(code) => Err(work_package_error(
                code,
                &self.prepared.work_package_spec_ref,
            )),
            None => Ok(()),
        }
    }

    pub fn declaration(
        &self,
    ) -> Result<
        Option<(
            keelume_model::declaration::DeclarationPayload,
            keelume_model::canonical::CanonicalJson,
            String,
        )>,
        WorkPackageSpecErrorV1,
    > {
        self.prepared
            .artifact
            .as_ref()
            .map(|(candidate, markdown)| {
                let payload = keelume_model::declaration::DeclarationPayload::WorkPackageSpec(
                    candidate.clone(),
                );
                let semantic = crate::Compiler::semantic_projection(&payload).map_err(|_| {
                    WorkPackageSpecErrorV1::upstream("work_package_spec_semantic_projection")
                })?;
                let semantic =
                    keelume_model::canonical::CanonicalJson::new(semantic).map_err(|error| {
                        WorkPackageSpecErrorV1::upstream(format!("store_{}", error.code.as_str()))
                    })?;
                Ok((payload, semantic, markdown.clone()))
            })
            .transpose()
    }
    pub fn prepare_event(
        &self,
        publication: Option<&PublishedArtifact>,
    ) -> Result<PreparedWorkPackageSpecEventV1, WorkPackageSpecErrorV1> {
        match (self.declaration()?, publication) {
            (None, None) => {}
            (Some((payload, semantic, markdown)), Some(published))
                if published.payload == payload
                    && published.semantic_json == semantic
                    && published.markdown_body == markdown
                    && published.reference.semantic_digest
                        == self
                            .prepared
                            .record
                            .as_ref()
                            .expect("record declaration")
                            .semantic_digest => {}
            _ => {
                return Err(work_package_error(
                    WorkPackageSpecErrorCodeV1::ArtifactMismatch,
                    &self.prepared.work_package_spec_ref,
                ));
            }
        }
        let artifact_ref = publication.map(|publication| &publication.reference);
        let (record, result) = self.prepared.finalize(artifact_ref)?;
        let next_state_root = match &self.before {
            MutationBefore::Full(replay) => {
                let mut next = replay.state.clone();
                next.stats = self.prepared.stats.clone();
                if let Some(record) = &record {
                    apply_record(&mut next, record.clone())?;
                }
                if let Some(result) = &result {
                    apply_result(&mut next, result.clone())?;
                }
                recompute_state_root(&mut next)?;
                next.stats.finish()?;
                next.state_root
            }
            MutationBefore::Publication(before) => {
                let root = before.preview_root(record.as_ref(), result.as_ref())?;
                let mut stats = self.prepared.stats.clone();
                if record.is_some() {
                    stats.revision_records = checked_inc(stats.revision_records)?;
                }
                stats.finish()?;
                root
            }
        };
        let action = command_action(&self.envelope.command);
        let payload = wire::encode_payload(wire::PayloadParts {
            command_intent_digest: self
                .envelope
                .modern
                .as_ref()
                .map(|m| &m.command_intent_digest),
            action,
            operation_id: &self.envelope.operation_id,
            actor: &self.envelope.actor,
            request_digest: &self.request_digest,
            expected_state_root: &self.envelope.expected_state_root,
            resulting_state_root: &next_state_root,
            event_workspace_binding_digest: &self.binding,
            work_package_spec_ref: &self.prepared.work_package_spec_ref,
            artifact_ref,
            mutation_quote: &self.quote,
            human_confirmation: self.envelope.confirmation.as_ref(),
            human_confirmation_root: self.confirmation_root.as_ref(),
            record: record.as_ref(),
            review_coverage_root: result
                .as_ref()
                .map(|result| &result.review_coverage_root)
                .or(self.prepared.review_coverage_root.as_ref()),
            review_result: result.as_ref(),
            correction_authorization: self.prepared.correction_authorization.as_ref(),
            approval_authorization: self.prepared.approval_authorization.as_ref(),
        })?;
        Ok(PreparedWorkPackageSpecEventV1 {
            operation_id: self.envelope.operation_id.clone(),
            actor: self.envelope.actor.clone(),
            action: keelume_model::ValidatedText::new(action).expect("closed action"),
            subjects: vec![keelume_model::ObjectRef::WorkPackageSpecRevision {
                work_package_id: self.prepared.work_package_spec_ref.work_package_id.clone(),
                revision: self.prepared.work_package_spec_ref.revision,
            }],
            artifacts: artifact_ref.cloned().into_iter().collect(),
            payload,
        })
    }
}
impl PreparedWorkPackageSpecEventV1 {
    pub fn operation_id(&self) -> &Sha256Digest {
        &self.operation_id
    }
    pub fn actor(&self) -> &ActorRef {
        &self.actor
    }
    pub fn action(&self) -> &keelume_model::ValidatedText {
        &self.action
    }
    pub fn subjects(&self) -> &[keelume_model::ObjectRef] {
        &self.subjects
    }
    pub fn artifacts(&self) -> &[ArtifactRef] {
        &self.artifacts
    }
    pub fn payload(&self) -> &keelume_model::canonical::CanonicalPayload {
        &self.payload
    }
    pub fn finish(
        self,
        receipt: keelume_model::event::EventReceipt,
        replay: &WorkPackageSpecReplayV1,
    ) -> Result<WorkPackageSpecCommandReceiptV1, WorkPackageSpecErrorV1> {
        let event = replay
            .retained_event()
            .ok_or_else(|| WorkPackageSpecErrorV1::upstream("work_package_spec_replay_root"))?
            .event();
        self.finish_actual(receipt, event, &replay.state.state_root)
    }
    pub fn finish_publication(
        self,
        receipt: keelume_model::event::EventReceipt,
        successor: &WorkPackageSpecPublicationSuccessorV1,
    ) -> Result<WorkPackageSpecCommandReceiptV1, WorkPackageSpecErrorV1> {
        self.finish_actual(receipt, successor.event(), successor.root())
    }
    fn finish_actual(
        self,
        _receipt: keelume_model::event::EventReceipt,
        _event: &keelume_model::event::StoredEvent,
        _root: &Sha256Digest,
    ) -> Result<WorkPackageSpecCommandReceiptV1, WorkPackageSpecErrorV1> {
        // Retired event binding is not a DeclaredRef conversion or an Exact path.
        Err(wire::not_yet_migrated())
    }
}
