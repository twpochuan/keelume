//! Pure WorkPackageSpec state transitions, canonical command rules and local errors.
use super::*;
use keelume_model::{
    DeclarationState, PlanRef, Sha256Digest, WorkPackageSpecRef, WorkPackageSpecRevision,
};
use std::collections::BTreeMap;

pub(crate) fn empty_state(
    project_id: keelume_model::ProjectId,
) -> Result<WorkPackageSpecStateV1, WorkPackageSpecErrorV1> {
    let mut state = WorkPackageSpecStateV1 {
        project_id,
        records_by_work_package: BTreeMap::new(),
        latest_revision_by_work_package: BTreeMap::new(),
        latest_approved_by_work_package: BTreeMap::new(),
        latest_approved_by_work_package_and_plan: Vec::new(),
        review_chains_by_candidate: BTreeMap::new(),
        state_root: Sha256Digest::zero(),
        stats: WorkPackageSpecStatsV1::default(),
    };
    recompute_state_root(&mut state)?;
    Ok(state)
}

pub(crate) fn apply_record(
    state: &mut WorkPackageSpecStateV1,
    record: WorkPackageSpecRevisionRecordV1,
) -> Result<(), WorkPackageSpecErrorV1> {
    validate_record_insertion(state, &record)?;
    let records = state
        .records_by_work_package
        .entry(record.work_package_spec_ref.work_package_id.clone())
        .or_default();
    state.stats.revision_records = checked_inc(state.stats.revision_records)?;
    update_record_indexes(
        &mut state.latest_revision_by_work_package,
        &mut state.latest_approved_by_work_package,
        &mut state.latest_approved_by_work_package_and_plan,
        &record,
    );
    records.push(record);
    Ok(())
}

pub(super) fn validate_record_insertion_parts(
    record: &WorkPackageSpecRevisionRecordV1,
    previous: Option<&WorkPackageSpecRef>,
    duplicate: bool,
) -> Result<(), WorkPackageSpecErrorV1> {
    validate_record_phase(record)?;
    if duplicate {
        return Err(work_package_error(
            WorkPackageSpecErrorCodeV1::RevisionMismatch,
            &record.work_package_spec_ref,
        ));
    }
    if record.previous.as_ref() != previous
        || record.work_package_spec_ref.revision.get()
            != previous.map_or(1, |value| value.revision.get() + 1)
    {
        return Err(work_package_error(
            WorkPackageSpecErrorCodeV1::RevisionLineageMismatch,
            &record.work_package_spec_ref,
        ));
    }
    Ok(())
}

pub(super) fn update_record_indexes(
    latest: &mut BTreeMap<keelume_model::WorkPackageId, WorkPackageSpecRef>,
    approved: &mut BTreeMap<keelume_model::WorkPackageId, WorkPackageSpecRef>,
    approved_by_plan: &mut Vec<WorkPackagePlanRevisionRowV1>,
    record: &WorkPackageSpecRevisionRecordV1,
) {
    latest.insert(
        record.work_package_spec_ref.work_package_id.clone(),
        record.work_package_spec_ref.clone(),
    );
    if record.state == DeclarationState::Approved {
        approved.insert(
            record.work_package_spec_ref.work_package_id.clone(),
            record.work_package_spec_ref.clone(),
        );
        approved_by_plan.retain(|row| {
            row.work_package_id != record.work_package_spec_ref.work_package_id
                || row.plan_ref != record.plan_ref
        });
        approved_by_plan.push(WorkPackagePlanRevisionRowV1 {
            work_package_id: record.work_package_spec_ref.work_package_id.clone(),
            plan_ref: record.plan_ref.clone(),
            work_package_spec_ref: record.work_package_spec_ref.clone(),
        });
        approved_by_plan.sort_by_cached_key(json_bytes);
    }
}

pub(crate) fn apply_result(
    state: &mut WorkPackageSpecStateV1,
    result: super::WorkPackageSpecReviewResultV1,
) -> Result<(), WorkPackageSpecErrorV1> {
    let key = (result.candidate_root.clone(), result.packet_root.clone());
    super::correction::validate_transition(state.review_chains_by_candidate.get(&key), &result)?;
    state.review_chains_by_candidate.insert(key, result);
    Ok(())
}

pub(crate) fn recompute_state_root(
    state: &mut WorkPackageSpecStateV1,
) -> Result<(), WorkPackageSpecErrorV1> {
    state.state_root = roots::state_root(state)?;
    Ok(())
}

pub(super) fn validate_record_phase(
    record: &WorkPackageSpecRevisionRecordV1,
) -> Result<(), WorkPackageSpecErrorV1> {
    let valid = match record.state {
        DeclarationState::Draft => {
            record.preparer.is_none()
                && record.correction_authorization_root.is_none()
                && record.approval_authorization_root.is_none()
        }
        DeclarationState::Frozen => {
            record.preparer.is_some() && record.approval_authorization_root.is_none()
        }
        DeclarationState::Approved => {
            record.preparer.is_some() && record.approval_authorization_root.is_some()
        }
        DeclarationState::Superseded => false,
    };
    if !valid || record.record_root == Sha256Digest::zero() {
        return Err(work_package_error(
            WorkPackageSpecErrorCodeV1::InvalidRecordPhase,
            &record.work_package_spec_ref,
        ));
    }
    Ok(())
}

pub(super) fn workspace_error() -> WorkPackageSpecErrorV1 {
    WorkPackageSpecErrorV1::local(
        WorkPackageSpecErrorCodeV1::WorkspaceAuthority,
        Some(WorkPackageSpecObjectKeyV1::Workspace(None)),
    )
}
pub(super) fn plan_error(
    code: WorkPackageSpecErrorCodeV1,
    reference: &PlanRef,
) -> WorkPackageSpecErrorV1 {
    WorkPackageSpecErrorV1::local(
        code,
        Some(WorkPackageSpecObjectKeyV1::Plan(Some(json_value(
            reference,
        )))),
    )
}
pub(super) fn work_package_error(
    code: WorkPackageSpecErrorCodeV1,
    reference: &WorkPackageSpecRef,
) -> WorkPackageSpecErrorV1 {
    WorkPackageSpecErrorV1::local(
        code,
        Some(WorkPackageSpecObjectKeyV1::WorkPackageSpec(Some(
            json_value(reference),
        ))),
    )
}
pub(super) fn artifact_error(
    reference: &keelume_model::artifact::ArtifactRef,
) -> WorkPackageSpecErrorV1 {
    WorkPackageSpecErrorV1::local(
        WorkPackageSpecErrorCodeV1::ArtifactMismatch,
        Some(WorkPackageSpecObjectKeyV1::Artifact(Some(json_value(
            reference,
        )))),
    )
}
pub(crate) fn correction_authorization_error(root: &Sha256Digest) -> WorkPackageSpecErrorV1 {
    WorkPackageSpecErrorV1::local(
        WorkPackageSpecErrorCodeV1::CorrectionAuthorizationMismatch,
        Some(WorkPackageSpecObjectKeyV1::Authorization(Some(json_value(
            root,
        )))),
    )
}
pub(super) fn json_value<T: serde::Serialize>(value: &T) -> serde_json::Value {
    serde_json::to_value(value).expect("validated value serializes")
}
pub(super) fn json_bytes<T: serde::Serialize>(value: &T) -> Vec<u8> {
    keelume_model::canonicalize_json_value_v1(&json_value(value))
        .expect("validated value canonicalizes")
}
pub(super) fn checked_inc(value: u64) -> Result<u64, WorkPackageSpecErrorV1> {
    value
        .checked_add(1)
        .ok_or_else(|| WorkPackageSpecErrorV1::upstream("stats_overflow"))
}

pub(crate) fn normalize_markdown(value: String) -> Result<String, WorkPackageSpecErrorV1> {
    if value.contains('\0') {
        return Err(WorkPackageSpecErrorV1::local(
            WorkPackageSpecErrorCodeV1::CanonicalizationFailure,
            None,
        ));
    }
    if value.ends_with('\n') {
        Ok(value)
    } else {
        Ok(format!("{value}\n"))
    }
}

pub(crate) fn normalize_command(
    mut command: WorkPackageSpecCommandV1,
) -> Result<WorkPackageSpecCommandV1, WorkPackageSpecErrorV1> {
    match &mut command {
        WorkPackageSpecCommandV1::SaveDraft { candidate, .. }
        | WorkPackageSpecCommandV1::Freeze { candidate, .. }
        | WorkPackageSpecCommandV1::ReviseFrozen { candidate, .. }
        | WorkPackageSpecCommandV1::Approve { candidate, .. } => {
            normalize_workset_policy(candidate)?
        }
        _ => {}
    }
    Ok(match command {
        WorkPackageSpecCommandV1::SaveDraft {
            plan_ref,
            previous,
            candidate,
            risk,
            milestone_bindings,
            markdown_body,
        } => WorkPackageSpecCommandV1::SaveDraft {
            plan_ref,
            previous,
            candidate: candidate.clone(),
            risk: normalize_risk(risk, &candidate)?,
            milestone_bindings: normalize_binding_drafts(milestone_bindings, &candidate)?,
            markdown_body: normalize_markdown(markdown_body)?,
        },
        WorkPackageSpecCommandV1::Freeze {
            previous_draft,
            candidate,
            risk,
            milestone_bindings,
            markdown_body,
        } => WorkPackageSpecCommandV1::Freeze {
            previous_draft,
            candidate: candidate.clone(),
            risk: normalize_risk(risk, &candidate)?,
            milestone_bindings: normalize_binding_drafts(milestone_bindings, &candidate)?,
            markdown_body: normalize_markdown(markdown_body)?,
        },
        WorkPackageSpecCommandV1::RecordReviewResult {
            frozen_ref,
            matrix_root,
            packet_root,
            mut draft,
        } => {
            draft.passed_obligations.sort_by_cached_key(json_bytes);
            if has_duplicate_by(&draft.passed_obligations, json_bytes) {
                return Err(work_package_error(
                    WorkPackageSpecErrorCodeV1::DuplicateValue,
                    &frozen_ref,
                ));
            }
            for finding in &mut draft.findings {
                finding.required_risk_flags.sort_by_cached_key(json_bytes);
                if has_duplicate_by(&finding.required_risk_flags, json_bytes) {
                    return Err(work_package_error(
                        WorkPackageSpecErrorCodeV1::DuplicateValue,
                        &frozen_ref,
                    ));
                }
            }
            draft.findings.sort_by_cached_key(json_bytes);
            WorkPackageSpecCommandV1::RecordReviewResult {
                frozen_ref,
                matrix_root,
                packet_root,
                draft,
            }
        }
        WorkPackageSpecCommandV1::CorrectReviewResult {
            frozen_ref,
            matrix_root,
            packet_root,
            previous_result_root,
            correction_reason,
            mut draft,
        } => {
            draft.passed_obligations.sort_by_cached_key(json_bytes);
            if has_duplicate_by(&draft.passed_obligations, json_bytes) {
                return Err(work_package_error(
                    WorkPackageSpecErrorCodeV1::DuplicateValue,
                    &frozen_ref,
                ));
            }
            for finding in &mut draft.findings {
                finding.required_risk_flags.sort_by_cached_key(json_bytes);
                if has_duplicate_by(&finding.required_risk_flags, json_bytes) {
                    return Err(work_package_error(
                        WorkPackageSpecErrorCodeV1::DuplicateValue,
                        &frozen_ref,
                    ));
                }
            }
            draft.findings.sort_by_cached_key(json_bytes);
            WorkPackageSpecCommandV1::CorrectReviewResult {
                frozen_ref,
                matrix_root,
                packet_root,
                previous_result_root,
                correction_reason,
                draft,
            }
        }
        WorkPackageSpecCommandV1::ReviseFrozen {
            previous_frozen,
            candidate,
            risk,
            milestone_bindings,
            markdown_body,
        } => WorkPackageSpecCommandV1::ReviseFrozen {
            previous_frozen,
            candidate: candidate.clone(),
            risk: normalize_risk(risk, &candidate)?,
            milestone_bindings: normalize_binding_drafts(milestone_bindings, &candidate)?,
            markdown_body: normalize_markdown(markdown_body)?,
        },
        WorkPackageSpecCommandV1::Approve {
            frozen_ref,
            candidate,
            markdown_body,
        } => WorkPackageSpecCommandV1::Approve {
            frozen_ref,
            candidate,
            markdown_body: normalize_markdown(markdown_body)?,
        },
    })
}

pub(super) fn normalize_workset_policy(
    candidate: &mut WorkPackageSpecRevision,
) -> Result<(), WorkPackageSpecErrorV1> {
    use keelume_model::{
        WorksetBasenameScopeV1 as Scope, WorksetProfileV1 as Profile, WorksetSelectorV1 as Rule,
    };
    let reference = work_package_ref(candidate);
    let Some(policy) = &mut candidate.workset_policy else {
        return Ok(());
    };
    let invalid =
        || work_package_error(WorkPackageSpecErrorCodeV1::InvalidWorksetPolicy, &reference);
    let literal = |value: &str| {
        !value.is_empty()
            && !matches!(value, "." | "..")
            && !value
                .chars()
                .any(|c| c.is_control() || "/\\*?[]{}".contains(c))
    };
    let path = |value: &keelume_model::RepoRelativePath| {
        value.as_str().split('/').all(literal)
            && !matches!(
                value.as_str().split('/').next(),
                Some(".git" | ".keelume" | ".runtime")
            )
    };
    let mut builtin = false;
    for rule in &policy.effective_rules {
        let valid = match rule {
            Rule::ExactFile { path: value } => path(value),
            Rule::Directory { path: value } => {
                path(value)
                    || (value.as_str().split('/').all(literal)
                        && crate::materials::is_auxiliary_material_directory(value))
            }
            Rule::Suffix { directory, suffix } => path(directory) && literal(suffix.as_str()),
            Rule::Basename {
                scope: Scope::Directory { path: value },
                name,
            } => path(value) && literal(name.as_str()),
            Rule::Basename {
                scope: Scope::ImplementationNonprotected,
                name,
            } => {
                let fixed = policy.profile == Profile::MinimalOsV1 && name.as_str() == ".DS_Store";
                builtin |= fixed;
                fixed
            }
        };
        if !valid {
            return Err(invalid());
        }
    }
    if policy.profile == Profile::MinimalOsV1 && !builtin {
        return Err(invalid());
    }
    policy.effective_rules.sort_by_cached_key(json_bytes);
    policy.effective_rules.dedup();
    Ok(())
}

/// Live Missing-mutation guard over the caller's verified root binding. It is
/// not run on historical Exact/replay with today's workspace topology.
pub(super) fn validate_workset_binding(
    command: &WorkPackageSpecCommandV1,
    binding: &keelume_model::WorkspaceBinding,
) -> Result<(), WorkPackageSpecErrorV1> {
    let candidate = match command {
        WorkPackageSpecCommandV1::SaveDraft { candidate, .. }
        | WorkPackageSpecCommandV1::Freeze { candidate, .. }
        | WorkPackageSpecCommandV1::ReviseFrozen { candidate, .. }
        | WorkPackageSpecCommandV1::Approve { candidate, .. } => candidate,
        _ => return Ok(()),
    };
    validate_candidate_workset_binding(candidate, binding)
}

/// Shared root-topology policy for historical commands and the live WorkPackage owner.
pub(super) fn validate_candidate_workset_binding(
    candidate: &WorkPackageSpecRevision,
    binding: &keelume_model::WorkspaceBinding,
) -> Result<(), WorkPackageSpecErrorV1> {
    use keelume_model::{WorksetBasenameScopeV1 as Scope, WorksetSelectorV1 as Rule};
    let Some(policy) = &candidate.workset_policy else {
        return Ok(());
    };
    let implementation = binding.implementation_root.as_str().trim_end_matches('/');
    let canonical = binding.canonical_root.as_str().trim_end_matches('/');
    if implementation == canonical {
        return Ok(());
    }
    let inside = |child: &str, parent: &str| {
        child == parent
            || child
                .strip_prefix(parent)
                .is_some_and(|tail| tail.starts_with('/'))
    };
    for rule in &policy.effective_rules {
        let (path, is_tree) = match rule {
            Rule::ExactFile { path } => (path, false),
            Rule::Directory { path }
            | Rule::Basename {
                scope: Scope::Directory { path },
                ..
            } => (path, true),
            Rule::Suffix { directory, .. } => (directory, true),
            // This fixed profile expressly subtracts protected/canonical paths
            // at evaluation. It is not an arbitrary root-wide user selector.
            Rule::Basename {
                scope: Scope::ImplementationNonprotected,
                ..
            } => continue,
        };
        let absolute = format!("{implementation}/{}", path.as_str());
        if inside(&absolute, canonical) || (is_tree && inside(canonical, &absolute)) {
            return Err(work_package_error(
                WorkPackageSpecErrorCodeV1::InvalidWorksetPolicy,
                &work_package_ref(candidate),
            ));
        }
    }
    Ok(())
}

pub(super) fn normalize_risk(
    mut risk: super::WorkPackageSpecRiskDeclarationV1,
    candidate: &WorkPackageSpecRevision,
) -> Result<super::WorkPackageSpecRiskDeclarationV1, WorkPackageSpecErrorV1> {
    risk.flags.sort_by_cached_key(json_bytes);
    if has_duplicate_by(&risk.flags, json_bytes) {
        return Err(work_package_error(
            WorkPackageSpecErrorCodeV1::DuplicateValue,
            &work_package_ref(candidate),
        ));
    }
    Ok(risk)
}

pub(super) fn normalize_binding_drafts(
    mut bindings: Vec<MilestoneVerificationBindingDraftV1>,
    candidate: &WorkPackageSpecRevision,
) -> Result<Vec<MilestoneVerificationBindingDraftV1>, WorkPackageSpecErrorV1> {
    for binding in &mut bindings {
        binding.verification_ids.sort_by_cached_key(json_bytes);
        if has_duplicate_by(&binding.verification_ids, json_bytes) {
            return Err(work_package_error(
                WorkPackageSpecErrorCodeV1::DuplicateValue,
                &work_package_ref(candidate),
            ));
        }
    }
    bindings.sort_by_cached_key(json_bytes);
    if has_duplicate_by(&bindings, |item| json_bytes(&item.definition_id)) {
        return Err(work_package_error(
            WorkPackageSpecErrorCodeV1::DuplicateValue,
            &work_package_ref(candidate),
        ));
    }
    Ok(bindings)
}

pub(crate) fn command_kind(command: &WorkPackageSpecCommandV1) -> &'static str {
    match command {
        WorkPackageSpecCommandV1::SaveDraft { .. } => "save_draft",
        WorkPackageSpecCommandV1::Freeze { .. } => "freeze",
        WorkPackageSpecCommandV1::RecordReviewResult { .. } => "record_review_result",
        WorkPackageSpecCommandV1::CorrectReviewResult { .. } => "correct_review_result",
        WorkPackageSpecCommandV1::ReviseFrozen { .. } => "revise_frozen",
        WorkPackageSpecCommandV1::Approve { .. } => "approve",
    }
}

pub(crate) fn command_action(command: &WorkPackageSpecCommandV1) -> &'static str {
    match command {
        WorkPackageSpecCommandV1::SaveDraft { .. } => wire::SAVE_DRAFT,
        WorkPackageSpecCommandV1::Freeze { .. } => wire::FREEZE,
        WorkPackageSpecCommandV1::RecordReviewResult { .. } => wire::RECORD_RESULT,
        WorkPackageSpecCommandV1::CorrectReviewResult { .. } => wire::CORRECT_RESULT,
        WorkPackageSpecCommandV1::ReviseFrozen { .. } => wire::REVISE_FROZEN,
        WorkPackageSpecCommandV1::Approve { .. } => wire::APPROVE,
    }
}

pub(crate) fn command_predecessor(
    command: &WorkPackageSpecCommandV1,
) -> Option<&WorkPackageSpecRef> {
    match command {
        WorkPackageSpecCommandV1::SaveDraft { previous, .. } => previous.as_ref(),
        WorkPackageSpecCommandV1::Freeze { previous_draft, .. } => Some(previous_draft),
        WorkPackageSpecCommandV1::RecordReviewResult { frozen_ref, .. }
        | WorkPackageSpecCommandV1::CorrectReviewResult { frozen_ref, .. } => Some(frozen_ref),
        WorkPackageSpecCommandV1::ReviseFrozen {
            previous_frozen, ..
        } => Some(previous_frozen),
        WorkPackageSpecCommandV1::Approve { frozen_ref, .. } => Some(frozen_ref),
    }
}

pub(crate) fn work_package_ref(candidate: &WorkPackageSpecRevision) -> WorkPackageSpecRef {
    WorkPackageSpecRef {
        work_package_id: candidate.work_package_id.clone(),
        revision: candidate.revision,
    }
}
pub(crate) fn record<'a>(
    state: &'a WorkPackageSpecStateV1,
    reference: &WorkPackageSpecRef,
) -> Result<&'a WorkPackageSpecRevisionRecordV1, WorkPackageSpecErrorV1> {
    state
        .records_by_work_package
        .get(&reference.work_package_id)
        .and_then(|records| {
            records
                .iter()
                .find(|record| &record.work_package_spec_ref == reference)
        })
        .ok_or_else(|| {
            work_package_error(
                WorkPackageSpecErrorCodeV1::WorkPackageSpecOriginMismatch,
                reference,
            )
        })
}

pub(super) fn has_duplicate_by<T, F>(values: &[T], mut key: F) -> bool
where
    F: FnMut(&T) -> Vec<u8>,
{
    let mut seen = std::collections::BTreeSet::new();
    values.iter().any(|item| !seen.insert(key(item)))
}

pub(super) fn binding_roots(
    bindings: &[super::WorkPackageSpecMilestoneBindingV1],
) -> Vec<Sha256Digest> {
    bindings
        .iter()
        .map(|binding| binding.binding_root.clone())
        .collect()
}

pub(super) fn validate_record_insertion(
    state: &WorkPackageSpecStateV1,
    record: &WorkPackageSpecRevisionRecordV1,
) -> Result<(), WorkPackageSpecErrorV1> {
    let records = state
        .records_by_work_package
        .get(&record.work_package_spec_ref.work_package_id)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    validate_record_insertion_parts(
        record,
        records.last().map(|item| &item.work_package_spec_ref),
        records
            .iter()
            .any(|item| item.work_package_spec_ref == record.work_package_spec_ref),
    )?;
    checked_inc(state.stats.revision_records)?;
    Ok(())
}

pub(super) fn validate_next(
    state: &WorkPackageSpecStateV1,
    previous: Option<&WorkPackageSpecRef>,
    candidate: &WorkPackageSpecRevision,
) -> Result<(), WorkPackageSpecErrorV1> {
    validate_next_from_latest(
        state.latest(&candidate.work_package_id),
        previous,
        candidate,
    )
}

pub(super) fn validate_next_from_latest(
    latest: Option<&WorkPackageSpecRef>,
    previous: Option<&WorkPackageSpecRef>,
    candidate: &WorkPackageSpecRevision,
) -> Result<(), WorkPackageSpecErrorV1> {
    let reference = work_package_ref(candidate);
    if latest != previous {
        return Err(work_package_error(
            WorkPackageSpecErrorCodeV1::RevisionLineageMismatch,
            &reference,
        ));
    }
    let expected = previous.map_or(1, |value| value.revision.get() + 1);
    if candidate.revision.get() != expected {
        return Err(work_package_error(
            WorkPackageSpecErrorCodeV1::RevisionMismatch,
            &reference,
        ));
    }
    Ok(())
}
pub(super) fn require_state(
    candidate: &WorkPackageSpecRevision,
    expected: DeclarationState,
) -> Result<(), WorkPackageSpecErrorV1> {
    if candidate.state != expected {
        Err(work_package_error(
            WorkPackageSpecErrorCodeV1::UnsupportedWorkPackageSpecState,
            &work_package_ref(candidate),
        ))
    } else {
        Ok(())
    }
}
pub(super) fn disposition_error(packet_root: &Sha256Digest) -> WorkPackageSpecErrorV1 {
    WorkPackageSpecErrorV1::local(
        WorkPackageSpecErrorCodeV1::ReviewDispositionMismatch,
        Some(WorkPackageSpecObjectKeyV1::Packet(Some(json_value(
            packet_root,
        )))),
    )
}
