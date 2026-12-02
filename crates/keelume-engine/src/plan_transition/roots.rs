use keelume_model::{ActorRef, PlanRef, Sha256Digest, WorkPackageId, canonicalize_json_value_v1};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::ChangeImpact;

use super::{
    EffectiveAcceptedCapabilityV1, EffectiveWorkPackageRowV1, EffectiveWorkPackageSpecProofV1,
    PlanTransitionCurrentV1, PlanTransitionErrorCodeV1, PlanTransitionErrorV1,
    PlanTransitionFoldV1, PlanTransitionPendingDecisionReceiptV1, PlanTransitionProjectionV1,
    SelectionHistoryV1, SelectionOccurrenceV1,
};

fn canonical(value: &Value) -> Result<Vec<u8>, PlanTransitionErrorV1> {
    canonicalize_json_value_v1(value).map_err(|_| {
        PlanTransitionErrorV1::new(PlanTransitionErrorCodeV1::CanonicalizationFailure, None)
    })
}

fn digest(value: Value) -> Result<Sha256Digest, PlanTransitionErrorV1> {
    let bytes = canonical(&value)?;
    let digest = Sha256::digest(bytes);
    Sha256Digest::new(format!("sha256:{digest:x}")).map_err(|_| {
        PlanTransitionErrorV1::new(PlanTransitionErrorCodeV1::CanonicalizationFailure, None)
    })
}

pub(crate) fn occurrence_root(
    value: &SelectionOccurrenceV1,
) -> Result<Sha256Digest, PlanTransitionErrorV1> {
    digest(json!({
        "algorithm": "keelume-plan-transition-selection-occurrence-root-v1",
        "event_digest": value.event_digest,
        "previous_selection": value.previous_selection,
        "selected_plan": value.selected_plan,
        "sequence": value.sequence,
    }))
}

pub(crate) fn history_root(
    value: &SelectionHistoryV1,
) -> Result<Sha256Digest, PlanTransitionErrorV1> {
    digest(json!({
        "algorithm": "keelume-plan-transition-selection-history-root-v1",
        "current_target": value.current_target,
        "latest_sequence": value.latest_sequence,
        "occurrences": value.occurrences,
        "project_id": value.project_id,
    }))
}

pub(crate) fn impact_root(impact: &ChangeImpact) -> Result<Sha256Digest, PlanTransitionErrorV1> {
    digest(json!({
        "affected": impact.affected,
        "algorithm": "keelume-plan-transition-change-impact-root-v1",
        "direct_changed": impact.direct_changed,
        "new_active_root": impact.new_active_root,
        "old_active_root": impact.old_active_root,
    }))
}

pub(crate) fn work_package_spec_root(
    value: &EffectiveWorkPackageSpecProofV1,
) -> Result<Sha256Digest, PlanTransitionErrorV1> {
    digest(json!({
        "algorithm": "keelume-plan-transition-effective-work_package-spec-root-v1",
        "approval_authorization_root": value.approval_authorization_root,
        "approved_record_root": value.approved_record_root,
        "carried_selection_sequences": value.carried_selection_sequences,
        "mode": value.mode,
        "provenance_plan_refs": value.provenance_plan_refs,
        "readiness_root": value.readiness_root,
        "source_event_sequence": value.source_event_sequence,
        "source_plan_ref": value.source_plan_ref,
        "source_selection_sequence": value.source_selection_sequence,
        "target_plan_ref": value.target_plan_ref,
        "work_package_id": value.work_package_id,
        "work_package_spec_ref": value.work_package_spec_ref,
        "work_package_spec_semantic_digest": value.work_package_spec_semantic_digest,
    }))
}

pub(crate) fn accepted_root(
    value: &EffectiveAcceptedCapabilityV1,
) -> Result<Sha256Digest, PlanTransitionErrorV1> {
    digest(json!({
        "accepted_record_root": value.accepted_record_root,
        "algorithm": "keelume-plan-transition-effective-accepted-root-v1",
        "attempt_id": value.attempt_id,
        "attempt_readiness_root": value.attempt_readiness_root,
        "carried_selection_sequences": value.carried_selection_sequences,
        "effective_work_package_spec_root": value.effective_work_package_spec_root,
        "mode": value.mode,
        "source_event_sequence": value.source_event_sequence,
        "source_plan_ref": value.source_plan_ref,
        "target_plan_ref": value.target_plan_ref,
        "work_package_spec_ref": value.work_package_spec_ref,
    }))
}

pub(crate) fn fold_root(
    value: &PlanTransitionFoldV1,
) -> Result<Sha256Digest, PlanTransitionErrorV1> {
    digest(json!({
        "algorithm": "keelume-plan-transition-fold-root-v1",
        "carried_work_package_ids": value.carried_work_package_ids,
        "change_impact_root": value.change_impact_root,
        "direct_work_package_ids": value.direct_work_package_ids,
        "invalidated_work_package_ids": value.invalidated_work_package_ids,
        "selection_occurrence_root": value.selection_occurrence_root,
        "selection_sequence": value.selection_sequence,
        "source_active_root": value.source_active_root,
        "source_effective_root": value.source_effective_root,
        "source_plan_ref": value.source_plan_ref,
        "target_candidate_active_root": value.target_candidate_active_root,
        "target_plan_ref": value.target_plan_ref,
    }))
}

pub(crate) fn head_overlay_root(
    target: &PlanRef,
    at_sequence: u64,
    approval_roots: &[Sha256Digest],
    accepted_roots: &[Sha256Digest],
) -> Result<Sha256Digest, PlanTransitionErrorV1> {
    digest(json!({
        "accepted_roots": accepted_roots,
        "algorithm": "keelume-plan-transition-head-overlay-root-v1",
        "approval_roots": approval_roots,
        "at_sequence": at_sequence,
        "target_plan_ref": target,
    }))
}

pub(crate) fn row_root(
    value: &EffectiveWorkPackageRowV1,
) -> Result<Sha256Digest, PlanTransitionErrorV1> {
    let mut body = json!({
        "accepted": value.accepted,
        "accepted_usable": value.accepted_usable,
        "active_plan_blocker_roots": value.active_plan_blocker_roots,
        "active_work_package_blocker_roots": value.active_work_package_blocker_roots,
        "algorithm": "keelume-plan-transition-effective-work_package-row-root-v1",
        "dependency_ready": value.dependency_ready,
        "dependency_work_package_ids": value.dependency_work_package_ids,
        "start_eligible": value.start_eligible,
        "work_package_id": value.work_package_id,
        "work_package_spec": value.work_package_spec,
    });
    if let Some(qualification) = &value.responsibility_qualification {
        body["algorithm"] = json!("keelume-plan-transition-effective-work_package-row-root-v2");
        body["responsibility_qualification"] = json!(qualification);
    }
    digest(body)
}

pub(crate) fn projection_root(
    value: &PlanTransitionProjectionV1,
) -> Result<Sha256Digest, PlanTransitionErrorV1> {
    projection_digest(
        ProjectionFields {
            active_plan_blocker_roots: &value.active_plan_blocker_roots,
            attempt_state_root: &value.attempt_state_root,
            finding_state_root: &value.finding_state_root,
            head_overlay_root: &value.head_overlay_root,
            latest_selection_event_digest: &value.latest_selection_event_digest,
            latest_selection_sequence: value.latest_selection_sequence,
            project_id: &value.project_id,
            selection_history_root: &value.selection_history.history_root,
            snapshot_last_event_digest: &value.snapshot_last_event_digest,
            snapshot_last_sequence: value.snapshot_last_sequence,
            target_active_root: &value.target_active_root,
            target_plan_ref: &value.target_plan_ref,
            work_package_spec_state_root: &value.work_package_spec_state_root,
        },
        &value.rows,
        value
            .folds
            .iter()
            .map(|fold| (fold.selection_sequence, &fold.fold_root)),
    )
}

/// The same V1 encoding accepts root-only history for a current observation.
/// No full projection, historical impacts or synthetic folds are constructed.
pub(crate) fn current_projection_root<'a>(
    value: &PlanTransitionCurrentV1,
    folds: impl IntoIterator<Item = (u64, &'a Sha256Digest)>,
) -> Result<Sha256Digest, PlanTransitionErrorV1> {
    projection_digest(
        ProjectionFields {
            active_plan_blocker_roots: value.active_plan_blocker_roots(),
            attempt_state_root: value.attempt_state_root(),
            finding_state_root: value.finding_state_root(),
            head_overlay_root: value.head_overlay_root(),
            latest_selection_event_digest: value.latest_selection_event_digest(),
            latest_selection_sequence: *value.latest_selection_sequence(),
            project_id: value.project_id(),
            selection_history_root: value.history_root(),
            snapshot_last_event_digest: value.snapshot_last_event_digest(),
            snapshot_last_sequence: *value.snapshot_last_sequence(),
            target_active_root: value.target_active_root(),
            target_plan_ref: value.target_plan_ref(),
            work_package_spec_state_root: value.work_package_spec_state_root(),
        },
        value.rows(),
        folds,
    )
}

#[derive(Serialize)]
struct ProjectionFields<'a> {
    active_plan_blocker_roots: &'a [Sha256Digest],
    attempt_state_root: &'a Sha256Digest,
    finding_state_root: &'a Sha256Digest,
    head_overlay_root: &'a Sha256Digest,
    latest_selection_event_digest: &'a Sha256Digest,
    latest_selection_sequence: u64,
    project_id: &'a keelume_model::ProjectId,
    selection_history_root: &'a Sha256Digest,
    snapshot_last_event_digest: &'a Option<Sha256Digest>,
    snapshot_last_sequence: u64,
    target_active_root: &'a Sha256Digest,
    target_plan_ref: &'a PlanRef,
    work_package_spec_state_root: &'a Sha256Digest,
}

fn projection_digest<'a>(
    fields: ProjectionFields<'_>,
    rows: &[EffectiveWorkPackageRowV1],
    folds: impl IntoIterator<Item = (u64, &'a Sha256Digest)>,
) -> Result<Sha256Digest, PlanTransitionErrorV1> {
    let mut fields = serde_json::to_value(fields).map_err(|_| root_encoding_error())?;
    let fields = fields
        .as_object_mut()
        .expect("projection fields serialize as an object");
    fields.insert(
        "algorithm".into(),
        json!("keelume-plan-transition-projection-root-v1"),
    );
    fields.insert("folds".into(), Value::Null);
    fields.insert(
        "rows".into(),
        Value::Array(
            rows.iter()
                .map(
                    |row| json!({"row_root": row.row_root, "work_package_id": row.work_package_id}),
                )
                .collect(),
        ),
    );
    let ordered = fields.iter().collect::<std::collections::BTreeMap<_, _>>();
    let mut hasher = Sha256::new();
    let mut folds = Some(folds);
    hasher.update(b"{");
    for (index, (key, value)) in ordered.into_iter().enumerate() {
        if index != 0 {
            hasher.update(b",");
        }
        hasher.update(canonical(&json!(key))?);
        hasher.update(b":");
        if key == "folds" {
            hash_fold_array(&mut hasher, folds.take().expect("one folds field"))?;
        } else {
            hasher.update(canonical(value)?);
        }
    }
    hasher.update(b"}");
    finish_hash(hasher)
}

pub(crate) fn fold_roots_digest<'a>(
    folds: impl IntoIterator<Item = (u64, &'a Sha256Digest)>,
) -> Result<Sha256Digest, PlanTransitionErrorV1> {
    let mut hasher = Sha256::new();
    hash_fold_array(&mut hasher, folds)?;
    finish_hash(hasher)
}

fn hash_fold_array<'a>(
    hasher: &mut Sha256,
    folds: impl IntoIterator<Item = (u64, &'a Sha256Digest)>,
) -> Result<(), PlanTransitionErrorV1> {
    hasher.update(b"[");
    for (index, (sequence, root)) in folds.into_iter().enumerate() {
        if index != 0 {
            hasher.update(b",");
        }
        hasher.update(canonical(
            &json!({"fold_root":root,"selection_sequence":sequence}),
        )?);
    }
    hasher.update(b"]");
    Ok(())
}

fn finish_hash(hasher: Sha256) -> Result<Sha256Digest, PlanTransitionErrorV1> {
    Sha256Digest::new(format!("sha256:{:x}", hasher.finalize())).map_err(|_| root_encoding_error())
}

fn root_encoding_error() -> PlanTransitionErrorV1 {
    PlanTransitionErrorV1::new(PlanTransitionErrorCodeV1::CanonicalizationFailure, None)
}

#[allow(clippy::too_many_arguments)]
#[allow(
    dead_code,
    reason = "the exact root domain is locked by the V-01 vector"
)]
pub(crate) fn start_authority_root(
    actor: &ActorRef,
    attempt_id: &keelume_model::AttemptId,
    projection_root: &Sha256Digest,
    finding_root: Option<&Sha256Digest>,
    row_root: &Sha256Digest,
    target: &PlanRef,
    workspace_binding_digest: &Sha256Digest,
) -> Result<Sha256Digest, PlanTransitionErrorV1> {
    digest(json!({
        "actor": actor,
        "algorithm": "keelume-plan-transition-start-authority-root-v1",
        "attempt_id": attempt_id,
        "effective_projection_root": projection_root,
        "finding_pending_authorization_root": finding_root,
        "row_root": row_root,
        "target_plan_ref": target,
        "workspace_binding_digest": workspace_binding_digest,
    }))
}

pub(crate) fn receipt_root(
    value: &PlanTransitionPendingDecisionReceiptV1,
) -> Result<Sha256Digest, PlanTransitionErrorV1> {
    digest(json!({
        "algorithm": "keelume-plan-transition-pending-decision-receipt-root-v1",
        "attempt_quote_root": value.attempt_quote_root,
        "capsule_authorization_root": value.capsule_authorization_root,
        "effective_projection_root": value.effective_projection_root,
        "effective_row_root": value.effective_row_root,
        "execution_capsule_digest": value.execution_capsule_digest,
        "finding_pending_authorization_root": value.finding_pending_authorization_root,
        "target_plan_ref": value.target_plan_ref,
        "work_package_spec_ref": value.work_package_spec_ref,
    }))
}

fn canonical_struct<T: Serialize>(value: &T) -> Result<Vec<u8>, PlanTransitionErrorV1> {
    let value = serde_json::to_value(value).map_err(|_| {
        PlanTransitionErrorV1::new(PlanTransitionErrorCodeV1::CanonicalizationFailure, None)
    })?;
    canonical(&value)
}

pub(crate) fn projection_bytes(
    value: &PlanTransitionProjectionV1,
) -> Result<Vec<u8>, PlanTransitionErrorV1> {
    verify_projection(value)?;
    canonical_struct(value)
}

pub(crate) fn receipt_bytes(
    value: &PlanTransitionPendingDecisionReceiptV1,
) -> Result<Vec<u8>, PlanTransitionErrorV1> {
    if receipt_root(value)? != value.decision_receipt_root {
        return Err(PlanTransitionErrorV1::new(
            PlanTransitionErrorCodeV1::EffectiveProofMismatch,
            None,
        ));
    }
    canonical_struct(value)
}

pub(crate) fn verify_projection(
    value: &PlanTransitionProjectionV1,
) -> Result<(), PlanTransitionErrorV1> {
    if history_root(&value.selection_history)? != value.selection_history.history_root
        || value
            .selection_history
            .occurrences
            .iter()
            .any(|item| occurrence_root(item).ok().as_ref() != Some(&item.occurrence_root))
        || value
            .folds
            .iter()
            .any(|item| fold_root(item).ok().as_ref() != Some(&item.fold_root))
        || value.rows.iter().any(|row| {
            row_root(row).ok().as_ref() != Some(&row.row_root)
                || row.work_package_spec.as_ref().is_some_and(|proof| {
                    work_package_spec_root(proof).ok().as_ref()
                        != Some(&proof.effective_work_package_spec_root)
                })
                || row.accepted.as_ref().is_some_and(|proof| {
                    accepted_root(proof).ok().as_ref() != Some(&proof.effective_accepted_root)
                })
        })
        || projection_root(value)? != value.projection_root
    {
        return Err(PlanTransitionErrorV1::new(
            PlanTransitionErrorCodeV1::EffectiveProofMismatch,
            None,
        ));
    }
    Ok(())
}

pub(crate) fn sort_work_package_ids(values: &mut Vec<WorkPackageId>) {
    values.sort_by_cached_key(canonical_sort_key);
    values.dedup();
}

pub(crate) fn sort_digests(values: &mut Vec<Sha256Digest>) {
    values.sort_by_cached_key(canonical_sort_key);
    values.dedup();
}

fn canonical_sort_key<T: Serialize>(value: &T) -> Vec<u8> {
    serde_json::to_value(value)
        .ok()
        .and_then(|value| canonicalize_json_value_v1(&value).ok())
        .unwrap_or_default()
}
