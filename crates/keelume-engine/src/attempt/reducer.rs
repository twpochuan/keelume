use std::collections::BTreeMap;

use keelume_model::{
    AttemptId, AttemptState, ProjectId, ReviewVerdict, Sha256Digest, WorkPackageId,
    validate_attempt_transition,
};

use super::{
    AttemptBaselineInventoryV1, AttemptCapsuleAuthorizationV1, AttemptCheckpointReceiptV1,
    AttemptErrorCodeV1, AttemptErrorV1, AttemptLifecycleActionV1, AttemptLifecycleReceiptV1,
    AttemptObjectKeyV1, AttemptRecordV1, AttemptReviewReceiptV1, AttemptStartConfirmationV1,
    AttemptStartQuoteV1, AttemptStateV1, FixedDiffV1, roots,
};

pub(crate) fn empty_state(project_id: ProjectId) -> Result<AttemptStateV1, AttemptErrorV1> {
    let mut state = AttemptStateV1 {
        project_id,
        records: BTreeMap::new(),
        current_by_work_package: BTreeMap::new(),
        last_terminal_by_work_package: BTreeMap::new(),
        fixed_commits: BTreeMap::new(),
        state_root: Sha256Digest::zero(),
        stats: super::AttemptStatsV1::default(),
    };
    recompute_state_root(&mut state)?;
    Ok(state)
}

pub(crate) fn recompute_state_root(state: &mut AttemptStateV1) -> Result<(), AttemptErrorV1> {
    state.state_root = roots::state_root(state)?;
    Ok(())
}

pub(crate) fn validate_record(record: &AttemptRecordV1) -> Result<(), AttemptErrorV1> {
    if let Some(predecessor) = &record.continue_from {
        if predecessor.attempt_id == record.attempt.id
            || record
                .workset_policy
                .as_ref()
                .is_none_or(|policy| policy.canonical_projection.is_none())
            || record.participant_basis.is_none()
            || super::workspace::head_commit(&record.baseline_inventory.accepted_head)
                != &record.attempt.base_commit
        {
            return Err(corrupt(&record.attempt.id));
        }
    }
    if let Some(tip) = &record.effective_binding {
        if tip.sequence == 0
            || tip.workspace_receipt.binding.project_id != record.attempt.project_id
            || roots::workspace_receipt_root(&tip.workspace_receipt)? != tip.workspace_receipt.root
        {
            return Err(corrupt(&record.attempt.id));
        }
    }
    if record.attempt.workspace != record.workspace_receipt.binding
        || record.attempt.project_id != record.workspace_receipt.binding.project_id
        || (record.continue_from.is_none()
            && record.attempt.base_commit != record.workspace_receipt.binding.base_commit)
        || roots::workspace_receipt_root(&record.workspace_receipt)?
            != record.workspace_receipt.root
        || record.workspace_receipt_root != record.workspace_receipt.root
        || roots::baseline_inventory_root(&record.baseline_inventory)?
            != record.baseline_inventory.root
        || record.baseline_inventory_root != record.baseline_inventory.root
    {
        return Err(corrupt(&record.attempt.id));
    }
    let checkpoint_roots = record
        .checkpoint_receipts
        .iter()
        .map(|receipt| {
            if receipt.attempt_id != record.attempt.id
                || roots::checkpoint_receipt_root(receipt)? != receipt.root
            {
                return Err(corrupt(&record.attempt.id));
            }
            Ok(receipt.root.clone())
        })
        .collect::<Result<Vec<_>, _>>()?;
    if checkpoint_roots != record.checkpoint_roots
        || record.attempt.checkpoint.as_ref()
            != record
                .checkpoint_receipts
                .last()
                .map(|receipt| &receipt.checkpoint)
    {
        return Err(corrupt(&record.attempt.id));
    }
    let fixed_root = record
        .fixed_diff
        .as_ref()
        .map(|fixed| {
            match (
                &fixed.canonical_projection,
                record
                    .workset_policy
                    .as_ref()
                    .and_then(|p| p.canonical_projection),
            ) {
                (Some(proof), Some(version))
                    if proof.version == version
                        && proof.validate(
                            &fixed.base_commit,
                            &fixed.implementation_commit,
                            &fixed.changed_paths,
                        ) => {}
                (None, None) => {}
                _ => return Err(corrupt(&record.attempt.id)),
            }
            if fixed.attempt_id != record.attempt.id
                || fixed.project_id != record.attempt.project_id
                || fixed.plan_ref != record.attempt.plan
                || fixed.work_package_spec_ref != record.attempt.work_package_spec
                || fixed.work_package_spec_readiness_root != record.work_package_spec_readiness_root
                || fixed.workspace_receipt_root != record.workspace_receipt_root
                || fixed.base_commit != record.attempt.base_commit
                || fixed.participant_basis != record.participant_basis
            {
                return Err(corrupt(&record.attempt.id));
            }
            let root = roots::fixed_diff_root(fixed)?;
            if root != fixed.root {
                return Err(corrupt(&record.attempt.id));
            }
            Ok(root)
        })
        .transpose()?;
    if fixed_root != record.fixed_diff_root
        || record.attempt.implementation_commit.as_ref()
            != record
                .fixed_diff
                .as_ref()
                .map(|fixed| &fixed.implementation_commit)
    {
        return Err(corrupt(&record.attempt.id));
    }
    let review_roots = record
        .review_receipts
        .iter()
        .enumerate()
        .map(|(index, receipt)| {
            if receipt.attempt_id != record.attempt.id
                || receipt.sequence
                    != u64::try_from(index + 1).map_err(|_| corrupt(&record.attempt.id))?
                || roots::review_receipt_root(receipt)? != receipt.root
            {
                return Err(corrupt(&record.attempt.id));
            }
            Ok(receipt.root.clone())
        })
        .collect::<Result<Vec<_>, _>>()?;
    if review_roots != record.review_roots {
        return Err(corrupt(&record.attempt.id));
    }
    let lifecycle_roots = record
        .lifecycle_receipts
        .iter()
        .map(|receipt| {
            if receipt.attempt_id != record.attempt.id
                || roots::lifecycle_receipt_root(receipt)? != receipt.root
            {
                return Err(corrupt(&record.attempt.id));
            }
            Ok(receipt.root.clone())
        })
        .collect::<Result<Vec<_>, _>>()?;
    if lifecycle_roots != record.lifecycle_roots
        || roots::record_root(record)? != record.record_root
    {
        return Err(corrupt(&record.attempt.id));
    }
    Ok(())
}

pub(crate) fn apply_start(
    state: &mut AttemptStateV1,
    record: AttemptRecordV1,
    quote: &AttemptStartQuoteV1,
    authorization: &AttemptCapsuleAuthorizationV1,
    confirmation: &AttemptStartConfirmationV1,
    baseline: &AttemptBaselineInventoryV1,
) -> Result<(), AttemptErrorV1> {
    let (current, root) = start_summary(
        &state.project_id,
        &state.current_by_work_package,
        state
            .records
            .iter()
            .map(|(id, record)| (id, &record.record_root)),
        &record,
        quote,
        authorization,
        confirmation,
        baseline,
        state.latest_record(&record.attempt.work_package_spec.work_package_id),
    )?;
    state.records.insert(record.attempt.id.clone(), record);
    state.current_by_work_package = current;
    state.state_root = root;
    Ok(())
}

/// One insertion rule for full replay and Current command preparation.
pub(super) fn start_summary<'a>(
    project: &ProjectId,
    current: &BTreeMap<WorkPackageId, AttemptId>,
    roots: impl Iterator<Item = (&'a AttemptId, &'a Sha256Digest)>,
    record: &AttemptRecordV1,
    quote: &AttemptStartQuoteV1,
    authorization: &AttemptCapsuleAuthorizationV1,
    confirmation: &AttemptStartConfirmationV1,
    baseline: &AttemptBaselineInventoryV1,
    latest: Option<&AttemptRecordV1>,
) -> Result<(BTreeMap<WorkPackageId, AttemptId>, Sha256Digest), AttemptErrorV1> {
    let predecessor = super::start::select_predecessor(
        project,
        &record.attempt.work_package_spec.work_package_id,
        &quote.actor,
        quote.workset_policy.as_ref(),
        quote
            .continue_from
            .as_ref()
            .map(|reference| &reference.attempt_id),
        latest,
    )?;
    if record.continue_from != quote.continue_from {
        return Err(corrupt(&record.attempt.id));
    }
    if let Some(prior) = predecessor {
        if quote
            .continue_from
            .as_ref()
            .map(|reference| &reference.record_root)
            != Some(&prior.record_root)
            || record.attempt.base_commit != prior.attempt.base_commit
            || record.baseline_inventory != prior.baseline_inventory
            || record.participant_basis.is_none()
        {
            return Err(corrupt(&record.attempt.id));
        }
    }
    if let Some(basis) = &record.participant_basis {
        basis
            .validate_successor(
                predecessor.and_then(|prior| prior.participant_basis.as_ref()),
                &quote.quote_root,
                &quote.actor,
            )
            .map_err(AttemptErrorV1::upstream)?;
    }
    let mut roots = roots
        .map(|(id, root)| (id.clone(), root.clone()))
        .collect::<BTreeMap<_, _>>();
    let attempt_id = record.attempt.id.clone();
    let work_package_id = record.attempt.work_package_spec.work_package_id.clone();
    if roots.contains_key(&attempt_id)
        || current.contains_key(&work_package_id)
        || record.attempt.state != AttemptState::InProgress
        || &record.attempt.project_id != project
        || record.implementer != quote.actor
        || record.attempt.id != quote.attempt_id
        || record.attempt.project_id != quote.project_id
        || record.attempt.plan != quote.plan_ref
        || record.attempt.work_package_spec != quote.work_package_spec_ref
        || record.plan_provenance_root != quote.plan_provenance_root
        || record.work_package_spec_readiness_root != quote.work_package_spec_readiness_root
        || record.workspace_receipt_root != quote.workspace_receipt_root
        || record.baseline_inventory_root != quote.baseline_inventory_root
        || record.baseline_inventory != *baseline
        || record.workset_policy != quote.workset_policy
        || record.effective_binding.is_some()
        || record.attempt.allowed_paths != quote.allowed_paths
        || record.attempt.codex_task_source != quote.codex_task_source
        || record.start_quote_root != quote.quote_root
        || authorization.start_quote_root != quote.quote_root
        || record.capsule_authorization_root != authorization.authorization_root
        || record.attempt.capsule_digest != authorization.capsule_digest
        || confirmation.actor != quote.actor
        || confirmation.start_quote_root != quote.quote_root
        || confirmation.capsule_authorization_root != authorization.authorization_root
        || record.confirmation_root != confirmation.confirmation_root
        || roots::start_quote_root(quote)? != quote.quote_root
        || roots::capsule_authorization_root(authorization)? != authorization.authorization_root
        || roots::confirmation_root(confirmation)? != confirmation.confirmation_root
        || !record.checkpoint_receipts.is_empty()
        || record.fixed_diff.is_some()
        || !record.historical_fixed_diff_roots.is_empty()
        || !record.review_receipts.is_empty()
        || !record.lifecycle_receipts.is_empty()
    {
        return Err(corrupt(&attempt_id));
    }
    validate_record(record)?;
    let mut current = current.clone();
    current.insert(work_package_id, attempt_id.clone());
    roots.insert(attempt_id, record.record_root.clone());
    let root = roots::state_root_from_summaries(project, &current, roots.iter())?;
    Ok((current, root))
}

pub(crate) fn apply_checkpoint(
    state: &mut AttemptStateV1,
    receipt: AttemptCheckpointReceiptV1,
    persisted: &AttemptRecordV1,
) -> Result<(), AttemptErrorV1> {
    let current = current_record(state, &receipt.attempt_id)?;
    let expected = checkpoint_record(current, &receipt)?;
    // Preserve persisted-record mismatch and validation before summary checks.
    if &expected != persisted {
        return Err(corrupt(&persisted.attempt.id));
    }
    validate_record(persisted)?;
    if current.attempt.project_id != state.project_id
        || state
            .current_by_work_package
            .get(&current.attempt.work_package_spec.work_package_id)
            != Some(&current.attempt.id)
    {
        return Err(corrupt(&current.attempt.id));
    }
    let (next_current, next_root) = replacement_summary(
        &state.project_id,
        &state.current_by_work_package,
        &state.state_root,
        state
            .records
            .iter()
            .map(|(id, record)| (id, &record.record_root)),
        current,
        persisted,
    )?;
    state
        .records
        .insert(persisted.attempt.id.clone(), persisted.clone());
    retain_history(state, persisted);
    state.current_by_work_package = next_current;
    state.state_root = next_root;
    Ok(())
}

/// One owner-local transition for command preparation and replay. The caller
/// still supplies a complete record; this is not a partial-state constructor.
pub(crate) fn checkpoint_record(
    current: &AttemptRecordV1,
    receipt: &AttemptCheckpointReceiptV1,
) -> Result<AttemptRecordV1, AttemptErrorV1> {
    if current.attempt.id != receipt.attempt_id
        || current.attempt.state != AttemptState::InProgress
        || receipt.checkpoint.sequence.get()
            != u64::try_from(current.checkpoint_receipts.len() + 1)
                .map_err(|_| corrupt(&receipt.attempt_id))?
        || receipt.checkpoint.commit.is_none()
    {
        return Err(corrupt(&receipt.attempt_id));
    }
    let mut expected = current.clone();
    expected.attempt.checkpoint = Some(receipt.checkpoint.clone());
    expected.checkpoint_roots.push(receipt.root.clone());
    expected.checkpoint_receipts.push(receipt.clone());
    expected.record_root = roots::record_root(&expected)?;
    Ok(expected)
}

pub(crate) fn apply_submit(
    state: &mut AttemptStateV1,
    fixed: FixedDiffV1,
    persisted: &AttemptRecordV1,
) -> Result<(), AttemptErrorV1> {
    let expected = submit_record(current_record(state, &fixed.attempt_id)?.clone(), fixed)?;
    replace_exact(state, expected, persisted)
}

/// Consume the caller's complete record without another history clone. Full
/// replay, command preparation and indexed replay share this owner transition.
pub(crate) fn submit_record(
    mut expected: AttemptRecordV1,
    fixed: FixedDiffV1,
) -> Result<AttemptRecordV1, AttemptErrorV1> {
    transition(
        &fixed.attempt_id,
        expected.attempt.state,
        AttemptState::ReviewPending,
    )?;
    if expected.fixed_diff.is_some() || roots::fixed_diff_root(&fixed)? != fixed.root {
        return Err(corrupt(&fixed.attempt_id));
    }
    if fixed.canonical_projection.as_ref().is_some_and(|proof| {
        proof.source.canonical_root()
            != &expected
                .effective_workspace_receipt()
                .binding
                .canonical_root
    }) {
        return Err(corrupt(&fixed.attempt_id));
    }
    match &fixed.participant_basis {
        Some(basis) => basis
            .validate_successor(
                expected.participant_basis.as_ref(),
                &roots::fixed_diff_content_root(&fixed)?,
                &expected.implementer,
            )
            .map_err(AttemptErrorV1::upstream)?,
        None if expected.participant_basis.is_some() => return Err(corrupt(&fixed.attempt_id)),
        None => {}
    }
    expected.participant_basis = fixed.participant_basis.clone();
    expected.attempt.state = AttemptState::ReviewPending;
    expected.attempt.implementation_commit = Some(fixed.implementation_commit.clone());
    expected.fixed_diff_root = Some(fixed.root.clone());
    expected
        .historical_fixed_diff_roots
        .push(fixed.root.clone());
    expected.fixed_diff = Some(fixed);
    expected.record_root = roots::record_root(&expected)?;
    Ok(expected)
}

pub(crate) fn apply_review(
    state: &mut AttemptStateV1,
    review: AttemptReviewReceiptV1,
    persisted: &AttemptRecordV1,
) -> Result<(), AttemptErrorV1> {
    let expected = review_record(current_record(state, &review.attempt_id)?.clone(), review)?;
    replace_exact(state, expected, persisted)
}

pub(crate) fn review_record(
    mut expected: AttemptRecordV1,
    review: AttemptReviewReceiptV1,
) -> Result<AttemptRecordV1, AttemptErrorV1> {
    let next = match review.verdict {
        ReviewVerdict::Pass => AttemptState::Accepted,
        ReviewVerdict::ChangesRequested => AttemptState::ChangesRequested,
    };
    transition(&review.attempt_id, expected.attempt.state, next)?;
    if expected.fixed_diff_root.as_ref() != Some(&review.fixed_diff_root)
        || review.sequence
            != u64::try_from(expected.review_receipts.len() + 1)
                .map_err(|_| corrupt(&review.attempt_id))?
        || roots::review_receipt_root(&review)? != review.root
    {
        return Err(corrupt(&review.attempt_id));
    }
    validate_review_identity(&review, &expected)?;
    expected.attempt.state = next;
    expected.review_roots.push(review.root.clone());
    expected.review_receipts.push(review);
    expected.record_root = roots::record_root(&expected)?;
    Ok(expected)
}

/// Historical V2 has one binding policy for Full/Current and preparation.
/// Live native-source authentication is Application's responsibility.
fn validate_review_identity(
    review: &AttemptReviewReceiptV1,
    record: &AttemptRecordV1,
) -> Result<(), AttemptErrorV1> {
    if let Some(source) = &review.review_source {
        if review.review_identity.is_some() || source.reviewer() != &review.reviewer {
            return Err(corrupt(&review.attempt_id));
        }
        return record.validate_review_source(
            source.transmitter(),
            source,
            &review.fixed_diff_root,
            review.verdict,
            &review.summary,
        );
    }
    if record.participant_basis.is_some() {
        return Err(corrupt(&review.attempt_id));
    }
    if let Some(identity) = &review.review_identity {
        identity
            .validate_binding(
                &review.reviewer,
                &record.implementer,
                "attempt",
                &serde_json::json!({
                    "attempt_id": review.attempt_id,
                    "fixed_diff_root": review.fixed_diff_root,
                    "verdict": review.verdict,
                    "summary": review.summary,
                }),
            )
            .map_err(AttemptErrorV1::upstream)?;
    }
    Ok(())
}

pub(super) fn review_disposition_digest(
    attempt_id: &AttemptId,
    verdict: ReviewVerdict,
    summary: &keelume_model::ValidatedText,
) -> Result<Sha256Digest, AttemptErrorV1> {
    roots::digest(&serde_json::json!({
        "algorithm":"keelume-attempt-review-disposition-v3",
        "attempt_id":attempt_id,"verdict":verdict,"summary":summary,
    }))
}

impl AttemptRecordV1 {
    /// Proposed native statement, not source authentication or write authority.
    pub fn review_statement(
        &self,
        reviewer: &keelume_model::ActorRef,
        transmitter: &keelume_model::ActorRef,
        verdict: ReviewVerdict,
        summary: &keelume_model::ValidatedText,
    ) -> Result<serde_json::Value, AttemptErrorV1> {
        let basis = self
            .participant_basis
            .as_ref()
            .ok_or_else(|| corrupt(&self.attempt.id))?;
        let fixed = self
            .fixed_diff_root
            .as_ref()
            .ok_or_else(|| corrupt(&self.attempt.id))?;
        if self.attempt.state != AttemptState::ReviewPending {
            return Err(corrupt(&self.attempt.id));
        }
        Ok(
            serde_json::json!({"schema_version":3,"reviewer":reviewer,"transmitter":transmitter,
            "owner_kind":"attempt","candidate_root":fixed,"participant_basis_root":basis.root(),
            "disposition_digest":review_disposition_digest(&self.attempt.id, verdict, summary)?,
            "review_coverage_root":null,"packet_index":null}),
        )
    }

    /// Same event-time decision for preparation, replay and downstream gates.
    /// Application authenticates the source first; no native I/O occurs here.
    pub fn validate_review_source(
        &self,
        transmitter: &keelume_model::ActorRef,
        source: &crate::identity::ReviewIdentityV3,
        fixed: &Sha256Digest,
        verdict: ReviewVerdict,
        summary: &keelume_model::ValidatedText,
    ) -> Result<(), AttemptErrorV1> {
        let basis = self
            .participant_basis
            .as_ref()
            .ok_or_else(|| corrupt(&self.attempt.id))?;
        if source.transmitter() != transmitter
            || basis.independence_of(source.executor())
                != crate::identity::ExecutorRelationV3::Different
        {
            return Err(AttemptErrorV1::local(
                AttemptErrorCodeV1::ReviewerNotIndependent,
                Some(AttemptObjectKeyV1::Actor(Some(source.reviewer().clone()))),
            ));
        }
        if self.fixed_diff_root.as_ref() != Some(fixed)
            || !source.validates(
                "attempt",
                source.reviewer(),
                fixed,
                basis,
                &review_disposition_digest(&self.attempt.id, verdict, summary)?,
                None,
                None,
            )
        {
            return Err(corrupt(&self.attempt.id));
        }
        Ok(())
    }
}

pub(crate) fn apply_lifecycle(
    state: &mut AttemptStateV1,
    lifecycle: AttemptLifecycleReceiptV1,
    persisted: &AttemptRecordV1,
) -> Result<(), AttemptErrorV1> {
    let expected = lifecycle_record(
        current_record(state, &lifecycle.attempt_id)?.clone(),
        lifecycle,
    )?;
    replace_exact(state, expected, persisted)
}

pub(crate) fn lifecycle_record(
    mut expected: AttemptRecordV1,
    lifecycle: AttemptLifecycleReceiptV1,
) -> Result<AttemptRecordV1, AttemptErrorV1> {
    let next = match lifecycle.action {
        AttemptLifecycleActionV1::Resume => AttemptState::InProgress,
        AttemptLifecycleActionV1::Abort => AttemptState::Aborted,
    };
    transition(&lifecycle.attempt_id, expected.attempt.state, next)?;
    match lifecycle.action {
        AttemptLifecycleActionV1::Resume if lifecycle.reason.is_some() => {
            return Err(corrupt(&lifecycle.attempt_id));
        }
        AttemptLifecycleActionV1::Abort if lifecycle.reason.is_none() => {
            return Err(corrupt(&lifecycle.attempt_id));
        }
        _ => {}
    }
    if lifecycle.actor != expected.implementer
        || roots::lifecycle_receipt_root(&lifecycle)? != lifecycle.root
    {
        return Err(corrupt(&lifecycle.attempt_id));
    }
    expected.attempt.state = next;
    expected.lifecycle_roots.push(lifecycle.root.clone());
    expected.lifecycle_receipts.push(lifecycle);
    if next == AttemptState::InProgress {
        expected.attempt.implementation_commit = None;
        expected.fixed_diff = None;
        expected.fixed_diff_root = None;
    }
    expected.record_root = roots::record_root(&expected)?;
    Ok(expected)
}

pub(super) fn recovery_lifecycle(
    recovery: &super::AttemptRecoveryReceiptV1,
) -> Result<Option<AttemptLifecycleReceiptV1>, AttemptErrorV1> {
    if !matches!(recovery.request.mode, super::AttemptRecoveryModeV1::Abort) {
        return Ok(None);
    }
    let mut lifecycle = AttemptLifecycleReceiptV1 {
        attempt_id: recovery.request.attempt_id.clone(),
        actor: recovery.actor.clone(),
        action: AttemptLifecycleActionV1::Abort,
        reason: Some(recovery.request.reason.clone()),
        root: Sha256Digest::zero(),
    };
    lifecycle.root = roots::lifecycle_receipt_root(&lifecycle)?;
    Ok(Some(lifecycle))
}

/// Shared by preparation, Full replay and Current replay. This new event alone
/// admits ReviewPending exit; ordinary Abort retains its legacy transition.
pub(super) fn recovery_record(
    mut record: AttemptRecordV1,
    recovery: &super::AttemptRecoveryReceiptV1,
    lifecycle: Option<&AttemptLifecycleReceiptV1>,
) -> Result<AttemptRecordV1, AttemptErrorV1> {
    use super::{AttemptEffectiveBindingV1, AttemptRecoveryModeV1};
    let request = &recovery.request;
    let id = &record.attempt.id;
    super::workspace::validate_recovery_subject(&record, &recovery.actor)?;
    if request.attempt_id != *id
        || request.project_id != record.attempt.project_id
        || recovery.previous_record_root != record.record_root
        || request.previous_binding_root != record.effective_binding_root()?
        || request.expected_authority_head.sequence == 0
        || roots::recovery_root(recovery)? != recovery.root
        || recovery_lifecycle(recovery)?.as_ref() != lifecycle
    {
        return Err(corrupt(id));
    }
    match (&request.mode, &recovery.target) {
        (AttemptRecoveryModeV1::Abort, None) => {
            let lifecycle = lifecycle.ok_or_else(|| corrupt(id))?.clone();
            record.attempt.state = AttemptState::Aborted;
            record.lifecycle_roots.push(lifecycle.root.clone());
            record.lifecycle_receipts.push(lifecycle);
        }
        (AttemptRecoveryModeV1::Rebind { target: requested }, Some(target)) => {
            let workspace = &target.workspace_receipt;
            let workset = &target.workset;
            if workspace.binding.project_id != record.attempt.project_id
                || requested.implementation_root != workspace.binding.implementation_root
                || requested.expected_head != workspace.binding.head
                || requested.prepared_binding_root != workspace.root
                || roots::workspace_receipt_root(workspace)? != workspace.root
                || requested.prepared_workset_root != workset.root
                || roots::workset_root(workset)? != workset.root
                || workset.attempt_id != *id
                || workset.workset_policy != record.workset_policy
                || workset.head != workspace.binding.base_commit
                || super::workspace::head_commit(&workspace.binding.head) != &workset.head
            {
                return Err(corrupt(id));
            }
            super::workspace::validate_recovery_binding_change(&record, workspace)?;
            let allowed = super::path_policy::AttemptPathPolicyV1 {
                allowed: record
                    .attempt
                    .allowed_paths
                    .iter()
                    .cloned()
                    .map(keelume_model::path::PathRule::Tree)
                    .collect(),
                protected: Vec::new(),
                ignored: keelume_model::path::IgnoredPolicy::Deny,
            };
            for path in target
                .cumulative_changed_paths
                .iter()
                .chain(super::workspace::paths_for(workset).iter())
            {
                allowed
                    .check_delivery_requested(path)
                    .map_err(|_| corrupt(id))?;
            }
            if record.attempt.state == AttemptState::ReviewPending {
                let fixed = record.fixed_diff.as_ref().ok_or_else(|| corrupt(id))?;
                if workset.head != fixed.implementation_commit
                    || target.cumulative_changed_paths != fixed.changed_paths
                {
                    return Err(corrupt(id));
                }
                super::workspace::require_clean_workset(workset, id)?;
            }
            let sequence = record
                .effective_binding
                .as_ref()
                .map_or(Some(1), |tip| tip.sequence.checked_add(1))
                .ok_or_else(|| corrupt(id))?;
            record.effective_binding = Some(AttemptEffectiveBindingV1 {
                schema_version: keelume_model::ModelSchemaVersion::V1,
                sequence,
                previous_binding_root: request.previous_binding_root.clone(),
                workspace_receipt: workspace.clone(),
                recovery_root: recovery.root.clone(),
            });
        }
        _ => return Err(corrupt(id)),
    }
    record.record_root = roots::record_root(&record)?;
    Ok(record)
}

pub(super) fn apply_recovery(
    state: &mut AttemptStateV1,
    recovery: &super::AttemptRecoveryReceiptV1,
    lifecycle: Option<&AttemptLifecycleReceiptV1>,
    persisted: &AttemptRecordV1,
) -> Result<(), AttemptErrorV1> {
    let expected = recovery_record(
        current_record(state, &recovery.request.attempt_id)?.clone(),
        recovery,
        lifecycle,
    )?;
    replace_exact(state, expected, persisted)
}

fn current_record<'a>(
    state: &'a AttemptStateV1,
    attempt_id: &AttemptId,
) -> Result<&'a AttemptRecordV1, AttemptErrorV1> {
    state
        .records
        .get(attempt_id)
        .ok_or_else(|| corrupt(attempt_id))
}

fn replace_exact(
    state: &mut AttemptStateV1,
    expected: AttemptRecordV1,
    persisted: &AttemptRecordV1,
) -> Result<(), AttemptErrorV1> {
    if &expected != persisted {
        return Err(corrupt(&persisted.attempt.id));
    }
    validate_record(persisted)?;
    let (next_current, next_root) = replacement_summary(
        &state.project_id,
        &state.current_by_work_package,
        &state.state_root,
        state
            .records
            .iter()
            .map(|(id, record)| (id, &record.record_root)),
        current_record(state, &persisted.attempt.id)?,
        persisted,
    )?;
    state
        .records
        .insert(persisted.attempt.id.clone(), persisted.clone());
    retain_history(state, persisted);
    state.current_by_work_package = next_current;
    state.state_root = next_root;
    Ok(())
}

fn retain_history(state: &mut AttemptStateV1, persisted: &AttemptRecordV1) {
    if !reserves_work_package(persisted.attempt.state) {
        state.last_terminal_by_work_package.insert(
            persisted.attempt.work_package_spec.work_package_id.clone(),
            persisted.attempt.id.clone(),
        );
    }
    if let Some(fixed) = &persisted.fixed_diff {
        state
            .fixed_commits
            .insert(fixed.root.clone(), fixed.implementation_commit.clone());
    }
}

pub(super) fn reserves_work_package(state: AttemptState) -> bool {
    match state {
        AttemptState::InProgress | AttemptState::ReviewPending | AttemptState::ChangesRequested => {
            true
        }
        AttemptState::Accepted | AttemptState::Aborted => false,
    }
}

/// Collection consequences shared by Full and Current after their respective
/// record/identity validation. Check the complete prior preimage before releasing
/// a reservation; terminal records remain in the root inventory. Nothing is
/// installed by the caller until both the map and final root are available.
pub(super) fn replacement_summary<'a>(
    project_id: &ProjectId,
    current_by_work_package: &BTreeMap<WorkPackageId, AttemptId>,
    checked_prior_root: &Sha256Digest,
    record_roots: impl Iterator<Item = (&'a AttemptId, &'a Sha256Digest)> + Clone,
    previous: &AttemptRecordV1,
    resulting: &'a AttemptRecordV1,
) -> Result<(BTreeMap<WorkPackageId, AttemptId>, Sha256Digest), AttemptErrorV1> {
    let mut root = roots::state_root_replacing_record(
        project_id,
        current_by_work_package,
        checked_prior_root,
        record_roots.clone(),
        &previous.attempt.id,
        &previous.record_root,
        &resulting.record_root,
    )?;
    let mut next_current = current_by_work_package.clone();
    if !reserves_work_package(resulting.attempt.state) {
        next_current.remove(&previous.attempt.work_package_spec.work_package_id);
        root = roots::state_root_from_summaries(
            project_id,
            &next_current,
            record_roots.map(|(id, old)| {
                (
                    id,
                    if id == &previous.attempt.id {
                        &resulting.record_root
                    } else {
                        old
                    },
                )
            }),
        )?;
    }
    Ok((next_current, root))
}

fn transition(
    attempt_id: &AttemptId,
    from: AttemptState,
    to: AttemptState,
) -> Result<(), AttemptErrorV1> {
    validate_attempt_transition(from, to).map_err(|_| {
        AttemptErrorV1::local(
            AttemptErrorCodeV1::CorruptAttemptEvent,
            Some(AttemptObjectKeyV1::Attempt(Some(attempt_id.clone()))),
        )
    })
}

pub(crate) fn corrupt(attempt_id: &AttemptId) -> AttemptErrorV1 {
    AttemptErrorV1::local(
        AttemptErrorCodeV1::CorruptAttemptEvent,
        Some(AttemptObjectKeyV1::Attempt(Some(attempt_id.clone()))),
    )
}
