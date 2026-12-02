//! Pure scope quotation and exact confirmation identity.
use super::{state::*, *};
use keelume_model::artifact::PublishedArtifact;
use keelume_model::declaration::DeclarationPayload;
use keelume_model::{ActorRef, Sha256Digest, WorkPackageSpecRevision};
pub(super) fn command_candidate(
    state: &WorkPackageSpecStateV1,
    command: &WorkPackageSpecCommandV1,
    artifact: Option<&PublishedArtifact>,
) -> Result<WorkPackageSpecRevision, WorkPackageSpecErrorV1> {
    match command {
        WorkPackageSpecCommandV1::SaveDraft { candidate, .. }
        | WorkPackageSpecCommandV1::Freeze { candidate, .. }
        | WorkPackageSpecCommandV1::ReviseFrozen { candidate, .. }
        | WorkPackageSpecCommandV1::Approve { candidate, .. } => Ok(candidate.clone()),
        WorkPackageSpecCommandV1::RecordReviewResult { frozen_ref, .. }
        | WorkPackageSpecCommandV1::CorrectReviewResult { frozen_ref, .. } => {
            let record = record(state, frozen_ref)?;
            artifact_candidate(
                record,
                artifact.ok_or_else(|| artifact_error(&record.artifact_ref))?,
            )
        }
    }
}

pub(super) fn artifact_candidate(
    record: &WorkPackageSpecRevisionRecordV1,
    published: &PublishedArtifact,
) -> Result<WorkPackageSpecRevision, WorkPackageSpecErrorV1> {
    let DeclarationPayload::WorkPackageSpec(candidate) = &published.payload else {
        return Err(artifact_error(&record.artifact_ref));
    };
    if roots::semantic_digest(candidate)? != record.semantic_digest
        || candidate.state != record.state
        || published.reference != record.artifact_ref
        || work_package_ref(candidate) != record.work_package_spec_ref
        || published.reference.semantic_digest != record.semantic_digest
    {
        return Err(artifact_error(&record.artifact_ref));
    }
    Ok(candidate.clone())
}

#[derive(Clone, Copy)]
pub struct WorkPackageSpecQuoteFactsV1<'a> {
    pub candidate: Option<&'a PublishedArtifact>,
    pub approved_baseline: Option<&'a PublishedArtifact>,
    /// None also represents the original best-effort predecessor read failure.
    pub predecessor: Option<&'a PublishedArtifact>,
}
pub struct WorkPackageSpecQuoteV1;
impl WorkPackageSpecQuoteV1 {
    /// Validate confirmation at its ordered acquisition boundary without
    /// exporting the private confirmation root.
    pub fn validate_confirmation(
        quote: &WorkPackageSpecMutationQuoteV1,
        confirmation: Option<&WorkPackageSpecHumanConfirmationV1>,
        actor: &ActorRef,
    ) -> Result<(), WorkPackageSpecErrorV1> {
        validate_confirmation(quote, confirmation, actor)?;
        Ok(())
    }
    pub fn normalize(
        command: WorkPackageSpecCommandV1,
    ) -> Result<WorkPackageSpecCommandV1, WorkPackageSpecErrorV1> {
        normalize_command(command)
    }
    pub fn candidate_artifact_reference<'a>(
        replay: &'a WorkPackageSpecReplayV1,
        expected: &Sha256Digest,
        command: &WorkPackageSpecCommandV1,
    ) -> Result<Option<&'a keelume_model::artifact::ArtifactRef>, WorkPackageSpecErrorV1> {
        validate_expected(&replay.state, expected)?;
        match command {
            WorkPackageSpecCommandV1::RecordReviewResult { frozen_ref, .. }
            | WorkPackageSpecCommandV1::CorrectReviewResult { frozen_ref, .. } => {
                Ok(Some(&record(&replay.state, frozen_ref)?.artifact_ref))
            }
            _ => Ok(None),
        }
    }
    pub fn baseline_artifact_reference<'a>(
        replay: &'a WorkPackageSpecReplayV1,
        expected: &Sha256Digest,
        command: &WorkPackageSpecCommandV1,
        candidate: Option<&PublishedArtifact>,
    ) -> Result<Option<&'a keelume_model::artifact::ArtifactRef>, WorkPackageSpecErrorV1> {
        validate_expected(&replay.state, expected)?;
        let candidate = command_candidate(&replay.state, command, candidate)?;
        checked_inc(replay.state.stats.scope_baseline_lookups)?;
        replay
            .state
            .latest_approved_by_work_package
            .get(&candidate.work_package_id)
            .map(|reference| record(&replay.state, reference).map(|record| &record.artifact_ref))
            .transpose()
    }
    pub fn predecessor_artifact_reference<'a>(
        replay: &'a WorkPackageSpecReplayV1,
        _actor: ActorRef,
        expected: Sha256Digest,
        command: &WorkPackageSpecCommandV1,
        candidate: Option<&PublishedArtifact>,
        baseline: Option<&PublishedArtifact>,
    ) -> Result<Option<&'a keelume_model::artifact::ArtifactRef>, WorkPackageSpecErrorV1> {
        // Repeat the pre-read quote computation without changing any owner state.
        quote_before_predecessor(
            &replay.state,
            WorkPackageSpecQuoteFactsV1 {
                candidate,
                approved_baseline: baseline,
                predecessor: None,
            },
            expected,
            command,
        )?;
        Ok(command_predecessor(command)
            .and_then(|reference| record(&replay.state, reference).ok())
            .map(|record| &record.artifact_ref))
    }
    pub fn compile(
        replay: &WorkPackageSpecReplayV1,
        actor: ActorRef,
        expected: Sha256Digest,
        command: &WorkPackageSpecCommandV1,
        facts: WorkPackageSpecQuoteFactsV1<'_>,
    ) -> Result<WorkPackageSpecMutationQuoteV1, WorkPackageSpecErrorV1> {
        quote_from_observations(&replay.state, facts, actor, expected, command)
    }
}
fn validate_expected(
    state: &WorkPackageSpecStateV1,
    expected: &Sha256Digest,
) -> Result<(), WorkPackageSpecErrorV1> {
    if expected != &state.state_root {
        return Err(WorkPackageSpecErrorV1::local(
            WorkPackageSpecErrorCodeV1::StaleStateRoot,
            Some(WorkPackageSpecObjectKeyV1::State(Some(json_value(
                expected,
            )))),
        ));
    }
    Ok(())
}

pub(super) fn quote_from_observations(
    state: &WorkPackageSpecStateV1,
    facts: WorkPackageSpecQuoteFactsV1<'_>,
    actor: ActorRef,
    expected_state_root: Sha256Digest,
    command: &WorkPackageSpecCommandV1,
) -> Result<WorkPackageSpecMutationQuoteV1, WorkPackageSpecErrorV1> {
    let scope = quote_before_predecessor(state, facts, expected_state_root.clone(), command)?;
    scope.finish(
        actor,
        expected_state_root,
        command,
        command_predecessor(command).and_then(|reference| record(state, reference).ok()),
        facts.predecessor,
    )
}

/// The scope calculation has completed; predecessor I/O remains best-effort
/// and occurs only after that calculation. Both full and current-backed
/// callers supply checked records, never an alternate policy or sparse State.
pub(super) struct ScopeQuotation {
    candidate: WorkPackageSpecRevision,
    delta: WorkPackageSpecScopeDeltaV1,
    stats: WorkPackageSpecStatsV1,
}

impl ScopeQuotation {
    pub(super) fn finish(
        self,
        actor: ActorRef,
        expected_state_root: Sha256Digest,
        command: &WorkPackageSpecCommandV1,
        predecessor: Option<&WorkPackageSpecRevisionRecordV1>,
        predecessor_artifact: Option<&PublishedArtifact>,
    ) -> Result<WorkPackageSpecMutationQuoteV1, WorkPackageSpecErrorV1> {
        let Self {
            candidate,
            delta,
            stats,
        } = self;
        let candidate_ref = work_package_ref(&candidate);
        let candidate_scope_contract_root = delta.candidate_scope_contract_root.clone();
        let carried = predecessor.and_then(|record| {
            let previous = artifact_candidate(record, predecessor_artifact?).ok()?;
            (roots::scope_contract_root(&previous).ok()? == candidate_scope_contract_root)
                .then(|| record.human_confirmation_root.clone())
                .flatten()
        });
        let confirmation_status = if let Some(confirmation_root) = carried {
            WorkPackageSpecConfirmationStatusV1::Carried { confirmation_root }
        } else if delta.expands_scope {
            WorkPackageSpecConfirmationStatusV1::Required
        } else {
            WorkPackageSpecConfirmationStatusV1::NotRequired
        };
        let mut quote = WorkPackageSpecMutationQuoteV1 {
            actor,
            expected_state_root,
            command_kind: command_kind(command).to_owned(),
            work_package_id: candidate.work_package_id.clone(),
            candidate_ref,
            scope_delta: delta,
            confirmation_status,
            mutation_quote_root: Sha256Digest::zero(),
            stats,
        };
        quote.mutation_quote_root = roots::mutation_quote_root(&quote)?;
        quote.stats.finish()?;
        Ok(quote)
    }
}

fn quote_before_predecessor(
    state: &WorkPackageSpecStateV1,
    facts: WorkPackageSpecQuoteFactsV1<'_>,
    expected_state_root: Sha256Digest,
    command: &WorkPackageSpecCommandV1,
) -> Result<ScopeQuotation, WorkPackageSpecErrorV1> {
    validate_expected(state, &expected_state_root)?;
    let candidate = command_candidate(state, command, facts.candidate)?;
    let mut stats = state.stats.clone();
    stats.scope_baseline_lookups = checked_inc(stats.scope_baseline_lookups)?;
    let approved = state
        .latest_approved_by_work_package
        .get(&candidate.work_package_id)
        .map(|reference| record(&state, reference))
        .transpose()?;
    scope_for_candidate(candidate, approved, facts.approved_baseline, stats)
}

/// Sole scope-delta policy, independent of how its checked baseline was found.
/// Callers retain responsibility for stale-root and ordered selector checks.
pub(super) fn scope_for_candidate(
    candidate: WorkPackageSpecRevision,
    approved: Option<&WorkPackageSpecRevisionRecordV1>,
    approved_artifact: Option<&PublishedArtifact>,
    mut stats: WorkPackageSpecStatsV1,
) -> Result<ScopeQuotation, WorkPackageSpecErrorV1> {
    let (baseline, baseline_candidate) = if let Some(record) = approved {
        let candidate = artifact_candidate(
            record,
            approved_artifact.ok_or_else(|| artifact_error(&record.artifact_ref))?,
        )?;
        (
            WorkPackageSpecScopeBaselineV1::Approved {
                work_package_spec_ref: record.work_package_spec_ref.clone(),
                plan_ref: record.plan_ref.clone(),
                scope_contract_root: roots::scope_contract_root(&candidate)?,
            },
            Some(candidate),
        )
    } else {
        (WorkPackageSpecScopeBaselineV1::None, None)
    };
    let candidate_scope_contract_root = roots::scope_contract_root(&candidate)?;
    let (
        goal_changed,
        integration_outcome_changed,
        added_in_scope,
        removed_out_of_scope,
        added_allowed_paths,
        mut expands_scope,
    ) = scope_changes(baseline_candidate.as_ref(), &candidate, &mut stats)?;
    let previous_policy = baseline_candidate
        .as_ref()
        .and_then(|value| value.workset_policy.clone());
    let candidate_policy = candidate.workset_policy.clone();
    let workset_policy_delta = if previous_policy.is_some() || candidate_policy.is_some() {
        let changed = previous_policy != candidate_policy;
        expands_scope |= changed;
        Some(super::model::WorkPackageSpecWorksetPolicyDeltaV1 {
            version: keelume_model::ModelSchemaVersion::V1,
            previous: previous_policy,
            candidate: candidate_policy,
            changed,
        })
    } else {
        None
    };
    let mut delta = WorkPackageSpecScopeDeltaV1 {
        baseline,
        candidate_scope_contract_root: candidate_scope_contract_root.clone(),
        goal_changed,
        integration_outcome_changed,
        added_in_scope,
        removed_out_of_scope,
        added_allowed_paths,
        expands_scope,
        workset_policy_delta,
        scope_delta_root: Sha256Digest::zero(),
    };
    delta.scope_delta_root = roots::scope_delta_root(&delta)?;
    Ok(ScopeQuotation {
        candidate,
        delta,
        stats,
    })
}

#[allow(clippy::type_complexity)]
fn scope_changes(
    baseline: Option<&WorkPackageSpecRevision>,
    candidate: &WorkPackageSpecRevision,
    stats: &mut WorkPackageSpecStatsV1,
) -> Result<
    (
        bool,
        bool,
        Vec<keelume_model::ValidatedText>,
        Vec<keelume_model::ValidatedText>,
        Vec<keelume_model::RepoRelativePath>,
        bool,
    ),
    WorkPackageSpecErrorV1,
> {
    let Some(baseline) = baseline else {
        return Ok((false, false, Vec::new(), Vec::new(), Vec::new(), false));
    };
    stats.scope_values_compared = checked_inc(stats.scope_values_compared)?;
    let goal_changed = baseline.goal != candidate.goal;
    stats.scope_values_compared = checked_inc(stats.scope_values_compared)?;
    let integration_outcome_changed = baseline.integration_outcome != candidate.integration_outcome;
    let old_in = baseline
        .in_scope
        .iter()
        .map(json_bytes)
        .collect::<std::collections::BTreeSet<_>>();
    let new_in = candidate
        .in_scope
        .iter()
        .map(json_bytes)
        .collect::<std::collections::BTreeSet<_>>();
    let old_out = baseline
        .out_of_scope
        .iter()
        .map(json_bytes)
        .collect::<std::collections::BTreeSet<_>>();
    let new_out = candidate
        .out_of_scope
        .iter()
        .map(json_bytes)
        .collect::<std::collections::BTreeSet<_>>();
    let old_paths = baseline
        .allowed_paths
        .iter()
        .map(json_bytes)
        .collect::<std::collections::BTreeSet<_>>();
    let new_paths = candidate
        .allowed_paths
        .iter()
        .map(json_bytes)
        .collect::<std::collections::BTreeSet<_>>();
    let mut added_in_scope = Vec::new();
    for value in &candidate.in_scope {
        stats.scope_values_compared = checked_inc(stats.scope_values_compared)?;
        if !old_in.contains(&json_bytes(value)) {
            added_in_scope.push(value.clone());
        }
    }
    let mut removed_out_of_scope = Vec::new();
    for value in &baseline.out_of_scope {
        stats.scope_values_compared = checked_inc(stats.scope_values_compared)?;
        if !new_out.contains(&json_bytes(value)) {
            removed_out_of_scope.push(value.clone());
        }
    }
    let mut added_allowed_paths = Vec::new();
    for value in &candidate.allowed_paths {
        stats.allowed_paths_compared = checked_inc(stats.allowed_paths_compared)?;
        if !old_paths.contains(&json_bytes(value)) {
            added_allowed_paths.push(value.clone());
        }
    }
    for _ in &baseline.allowed_paths {
        stats.allowed_paths_compared = checked_inc(stats.allowed_paths_compared)?;
    }
    for _ in &baseline.in_scope {
        stats.scope_values_compared = checked_inc(stats.scope_values_compared)?;
    }
    for _ in &candidate.out_of_scope {
        stats.scope_values_compared = checked_inc(stats.scope_values_compared)?;
    }
    let _ = (new_in, old_out, new_paths);
    added_in_scope.sort_by_cached_key(json_bytes);
    removed_out_of_scope.sort_by_cached_key(json_bytes);
    added_allowed_paths.sort_by_cached_key(json_bytes);
    let expands_scope = goal_changed
        || integration_outcome_changed
        || !added_in_scope.is_empty()
        || !removed_out_of_scope.is_empty()
        || !added_allowed_paths.is_empty();
    Ok((
        goal_changed,
        integration_outcome_changed,
        added_in_scope,
        removed_out_of_scope,
        added_allowed_paths,
        expands_scope,
    ))
}

pub(super) fn validate_confirmation<'a>(
    quote: &WorkPackageSpecMutationQuoteV1,
    supplied: Option<&'a WorkPackageSpecHumanConfirmationV1>,
    actor: &ActorRef,
) -> Result<
    (
        Option<&'a WorkPackageSpecHumanConfirmationV1>,
        Option<Sha256Digest>,
    ),
    WorkPackageSpecErrorV1,
> {
    match &quote.confirmation_status {
        WorkPackageSpecConfirmationStatusV1::Required => {
            let supplied = supplied.ok_or_else(|| {
                WorkPackageSpecErrorV1::local(
                    WorkPackageSpecErrorCodeV1::MissingHumanConfirmation,
                    Some(WorkPackageSpecObjectKeyV1::HumanConfirmation(None)),
                )
            })?;
            let root = roots::human_confirmation_root(supplied)?;
            if &supplied.actor != actor || supplied.mutation_quote_root != quote.mutation_quote_root
            {
                return Err(WorkPackageSpecErrorV1::local(
                    WorkPackageSpecErrorCodeV1::HumanConfirmationMismatch,
                    Some(WorkPackageSpecObjectKeyV1::HumanConfirmation(Some(
                        json_value(&root),
                    ))),
                ));
            }
            Ok((Some(supplied), Some(root)))
        }
        WorkPackageSpecConfirmationStatusV1::Carried { confirmation_root } => {
            if let Some(supplied) = supplied {
                let root = roots::human_confirmation_root(supplied)?;
                return Err(WorkPackageSpecErrorV1::local(
                    WorkPackageSpecErrorCodeV1::UnexpectedHumanConfirmation,
                    Some(WorkPackageSpecObjectKeyV1::HumanConfirmation(Some(
                        json_value(&root),
                    ))),
                ));
            }
            Ok((None, Some(confirmation_root.clone())))
        }
        WorkPackageSpecConfirmationStatusV1::NotRequired => {
            if let Some(supplied) = supplied {
                let root = roots::human_confirmation_root(supplied)?;
                return Err(WorkPackageSpecErrorV1::local(
                    WorkPackageSpecErrorCodeV1::UnexpectedHumanConfirmation,
                    Some(WorkPackageSpecObjectKeyV1::HumanConfirmation(Some(
                        json_value(&root),
                    ))),
                ));
            }
            Ok((None, None))
        }
    }
}
