use std::collections::BTreeMap;

use keelume_model::{
    AttemptId, ProjectId, Sha256Digest, WorkPackageId, canonicalize_json_value_v1,
};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::{
    AttemptBaselineInventoryV1, AttemptCapsuleAuthorizationV1, AttemptCheckpointReceiptV1,
    AttemptCommandEnvelopeV1, AttemptErrorV1, AttemptLifecycleReceiptV1, AttemptReadinessV1,
    AttemptRecordV1, AttemptReviewReceiptV1, AttemptStartConfirmationV1, AttemptStartQuoteV1,
    AttemptStateV1, AttemptWorksetV1, AttemptWorkspaceReceiptV1, FixedDiffV1,
};

pub(crate) fn digest(value: &Value) -> Result<Sha256Digest, AttemptErrorV1> {
    let bytes = canonicalize_json_value_v1(value)
        .map_err(|error| AttemptErrorV1::canonicalization(error.to_string()))?;
    let digest = Sha256::digest(bytes);
    Sha256Digest::new(format!("sha256:{digest:x}"))
        .map_err(|error| AttemptErrorV1::canonicalization(error.to_string()))
}

fn value<T: Serialize>(item: &T) -> Result<Value, AttemptErrorV1> {
    serde_json::to_value(item).map_err(|error| AttemptErrorV1::canonicalization(error.to_string()))
}

pub(crate) fn workspace_receipt_root(
    receipt: &AttemptWorkspaceReceiptV1,
) -> Result<Sha256Digest, AttemptErrorV1> {
    let mut projection = json!({
        "algorithm": "keelume-attempt-workspace-receipt-root-v1",
        "binding": receipt.binding,
        "canonical_root_identity": receipt.canonical_root_identity,
        "implementation_root_identity": receipt.implementation_root_identity,
        "implementation_git_dir": receipt.implementation_git_dir,
        "implementation_git_dir_identity": receipt.implementation_git_dir_identity,
        "common_dir_identity": receipt.common_dir_identity,
    });
    if let Some(mount) = &receipt.durable_mount {
        projection["algorithm"] = if mount.common_dir_object_digest.is_some() {
            json!("keelume-attempt-workspace-receipt-root-v4")
        } else if mount.canonical_checkout_digest.is_some() {
            json!("keelume-attempt-workspace-receipt-root-v3")
        } else {
            json!("keelume-attempt-workspace-receipt-root-v2")
        };
        projection["durable_mount"] = value(mount)?;
    }
    digest(&projection)
}

pub(crate) fn baseline_inventory_root(
    inventory: &AttemptBaselineInventoryV1,
) -> Result<Sha256Digest, AttemptErrorV1> {
    digest(&json!({
        "algorithm": "keelume-attempt-baseline-inventory-root-v1",
        "accepted_head": inventory.accepted_head,
        "index_stamp": inventory.index_stamp,
        "untracked": inventory.untracked,
        "ignored": inventory.ignored,
    }))
}

pub(crate) fn start_quote_root(
    quote: &AttemptStartQuoteV1,
) -> Result<Sha256Digest, AttemptErrorV1> {
    let mut projection = json!({
        "algorithm": "keelume-attempt-start-quote-root-v1",
        "actor": quote.actor,
        "expected_state_root": quote.expected_state_root,
        "attempt_id": quote.attempt_id,
        "project_id": quote.project_id,
        "plan_ref": quote.plan_ref,
        "work_package_spec_ref": quote.work_package_spec_ref,
        "plan_provenance_root": quote.plan_provenance_root,
        "work_package_spec_readiness_root": quote.work_package_spec_readiness_root,
        "dependency_readiness_roots": quote.dependency_readiness_roots,
        "workspace_receipt_root": quote.workspace_receipt_root,
        "baseline_inventory_root": quote.baseline_inventory_root,
        "allowed_paths": quote.allowed_paths,
        "codex_task_source": quote.codex_task_source,
    });
    if let Some(policy) = &quote.workset_policy {
        projection["algorithm"] = json!("keelume-attempt-start-quote-root-v1-workset-policy-v1");
        projection["workset_policy"] = value(policy)?;
    }
    if let Some(predecessor) = &quote.continue_from {
        projection["algorithm"] = json!("keelume-attempt-start-quote-root-v1-continuation-v1");
        projection["continue_from"] = value(predecessor)?;
    }
    digest(&projection)
}

pub(crate) fn capsule_authorization_root(
    authorization: &AttemptCapsuleAuthorizationV1,
) -> Result<Sha256Digest, AttemptErrorV1> {
    digest(&json!({
        "algorithm": "keelume-attempt-capsule-authorization-root-v1",
        "start_quote_root": authorization.start_quote_root,
        "capsule_digest": authorization.capsule_digest,
    }))
}

pub(crate) fn confirmation_root(
    confirmation: &AttemptStartConfirmationV1,
) -> Result<Sha256Digest, AttemptErrorV1> {
    digest(&json!({
        "algorithm": "keelume-attempt-start-confirmation-root-v1",
        "actor": confirmation.actor,
        "start_quote_root": confirmation.start_quote_root,
        "capsule_authorization_root": confirmation.capsule_authorization_root,
        "statement": confirmation.statement,
    }))
}

pub(crate) fn workset_root(workset: &AttemptWorksetV1) -> Result<Sha256Digest, AttemptErrorV1> {
    let mut projection = json!({
        "algorithm": "keelume-attempt-workset-root-v1",
        "attempt_id": workset.attempt_id,
        "head": workset.head,
        "tracked_changes": workset.tracked_changes,
        "untracked_added": workset.untracked_added,
        "ignored_added": workset.ignored_added,
    });
    if let Some(policy) = &workset.workset_policy {
        projection["algorithm"] = json!("keelume-attempt-workset-root-v1-workset-policy-v1");
        projection["workset_policy"] = value(policy)?;
    }
    digest(&projection)
}

pub(crate) fn checkpoint_receipt_root(
    receipt: &AttemptCheckpointReceiptV1,
) -> Result<Sha256Digest, AttemptErrorV1> {
    digest(&json!({
        "algorithm": "keelume-attempt-checkpoint-receipt-root-v1",
        "attempt_id": receipt.attempt_id,
        "checkpoint": receipt.checkpoint,
        "workset_root": receipt.workset_root,
    }))
}

pub(crate) fn fixed_diff_root(fixed: &FixedDiffV1) -> Result<Sha256Digest, AttemptErrorV1> {
    if let Some(basis) = &fixed.participant_basis {
        return digest(&json!({
            "algorithm": "keelume-attempt-fixed-diff-root-v3",
            "content_root": fixed_diff_content_root(fixed)?,
            "participant_basis_root": basis.root(),
        }));
    }
    fixed_diff_content_root(fixed)
}

pub(super) fn fixed_diff_content_root(fixed: &FixedDiffV1) -> Result<Sha256Digest, AttemptErrorV1> {
    let mut projection = json!({
        "algorithm": "keelume-attempt-fixed-diff-root-v1",
        "attempt_id": fixed.attempt_id,
        "project_id": fixed.project_id,
        "plan_ref": fixed.plan_ref,
        "work_package_spec_ref": fixed.work_package_spec_ref,
        "work_package_spec_readiness_root": fixed.work_package_spec_readiness_root,
        "workspace_receipt_root": fixed.workspace_receipt_root,
        "base_commit": fixed.base_commit,
        "implementation_commit": fixed.implementation_commit,
        "changed_paths": fixed.changed_paths,
    });
    if let Some(canonical) = &fixed.canonical_projection {
        projection["algorithm"] = json!("keelume-attempt-fixed-diff-content-verified-authority-v1");
        projection["canonical_projection"] = value(canonical)?;
    }
    digest(&projection)
}

pub(crate) fn review_receipt_root(
    receipt: &AttemptReviewReceiptV1,
) -> Result<Sha256Digest, AttemptErrorV1> {
    if let Some(source) = &receipt.review_source {
        if receipt.review_identity.is_some() {
            return Err(AttemptErrorV1::upstream("mixed_review_identity"));
        }
        let mut legacy = receipt.clone();
        legacy.review_source = None;
        return digest(&json!({
            "algorithm": "keelume-attempt-review-receipt-root-v3",
            "legacy_receipt_root": review_receipt_root(&legacy)?,
            "review_source": source,
        }));
    }
    if let Some(identity) = &receipt.review_identity {
        let mut legacy = receipt.clone();
        legacy.review_identity = None;
        return digest(&json!({
            "algorithm": "keelume-attempt-review-receipt-root-v2",
            "legacy_receipt_root": review_receipt_root(&legacy)?,
            "review_identity": identity,
        }));
    }
    digest(&json!({
        "algorithm": "keelume-attempt-review-receipt-root-v1",
        "attempt_id": receipt.attempt_id,
        "sequence": receipt.sequence,
        "reviewer": receipt.reviewer,
        "verdict": receipt.verdict,
        "fixed_diff_root": receipt.fixed_diff_root,
        "summary": receipt.summary,
    }))
}

pub(crate) fn lifecycle_receipt_root(
    receipt: &AttemptLifecycleReceiptV1,
) -> Result<Sha256Digest, AttemptErrorV1> {
    digest(&json!({
        "algorithm": "keelume-attempt-lifecycle-receipt-root-v1",
        "attempt_id": receipt.attempt_id,
        "actor": receipt.actor,
        "action": receipt.action,
        "reason": receipt.reason,
    }))
}

pub(crate) fn record_root(record: &AttemptRecordV1) -> Result<Sha256Digest, AttemptErrorV1> {
    let mut projection = json!({
        "algorithm": "keelume-attempt-record-root-v1",
        "attempt": record.attempt,
        "implementer": record.implementer,
        "plan_provenance_root": record.plan_provenance_root,
        "work_package_spec_readiness_root": record.work_package_spec_readiness_root,
        "start_quote_root": record.start_quote_root,
        "capsule_authorization_root": record.capsule_authorization_root,
        "confirmation_root": record.confirmation_root,
        "workspace_receipt": record.workspace_receipt,
        "workspace_receipt_root": record.workspace_receipt_root,
        "baseline_inventory": record.baseline_inventory,
        "baseline_inventory_root": record.baseline_inventory_root,
        "checkpoint_receipts": record.checkpoint_receipts,
        "checkpoint_roots": record.checkpoint_roots,
        "fixed_diff": record.fixed_diff,
        "fixed_diff_root": record.fixed_diff_root,
        "historical_fixed_diff_roots": record.historical_fixed_diff_roots,
        "review_receipts": record.review_receipts,
        "review_roots": record.review_roots,
        "lifecycle_receipts": record.lifecycle_receipts,
        "lifecycle_roots": record.lifecycle_roots,
    });
    if let Some(basis) = &record.participant_basis {
        projection["participant_basis"] = value(basis)?;
    }
    if let Some(policy) = &record.workset_policy {
        projection["algorithm"] = json!("keelume-attempt-record-root-v1-workset-policy-v1");
        projection["workset_policy"] = value(policy)?;
    }
    if let Some(tip) = &record.effective_binding {
        projection["algorithm"] = json!("keelume-attempt-record-root-v1-effective-binding-v1");
        projection["effective_binding"] = value(tip)?;
    }
    if record.participant_basis.is_some() {
        projection["algorithm"] = json!("keelume-attempt-record-root-v3");
    }
    if let Some(predecessor) = &record.continue_from {
        projection["algorithm"] = json!("keelume-attempt-record-root-v3-continuation-v1");
        projection["continue_from"] = value(predecessor)?;
    }
    digest(&projection)
}

pub(super) fn effective_binding_root(
    tip: &super::AttemptEffectiveBindingV1,
) -> Result<Sha256Digest, AttemptErrorV1> {
    digest(&json!({"algorithm":"keelume-attempt-effective-binding-root-v1", "tip":tip}))
}

pub(super) fn recovery_root(
    receipt: &super::AttemptRecoveryReceiptV1,
) -> Result<Sha256Digest, AttemptErrorV1> {
    digest(&json!({
        "algorithm":"keelume-attempt-recovery-receipt-root-v1",
        "schema_version":receipt.schema_version,
        "request":receipt.request,
        "request_digest":receipt.request_digest,
        "actor":receipt.actor,
        "previous_record_root":receipt.previous_record_root,
        "target":receipt.target,
    }))
}

pub(crate) fn state_root(state: &AttemptStateV1) -> Result<Sha256Digest, AttemptErrorV1> {
    state_root_from_summaries(
        &state.project_id,
        &state.current_by_work_package,
        state
            .records
            .iter()
            .map(|(id, record)| (id, &record.record_root)),
    )
}

/// Stream the original canonical preimage without materializing another full
/// record-root map or JSON tree. Ordering is checked here; the owner must still
/// establish that its summaries and current map are complete for one version.
pub(super) fn state_root_from_summaries<'a>(
    project_id: &ProjectId,
    current_by_work_package: &BTreeMap<WorkPackageId, AttemptId>,
    record_roots: impl IntoIterator<Item = (&'a AttemptId, &'a Sha256Digest)>,
) -> Result<Sha256Digest, AttemptErrorV1> {
    let mut hash = StateRootHasher::new(project_id, current_by_work_package)?;
    for (attempt_id, record_root) in record_roots {
        hash.push(attempt_id, record_root)?;
    }
    hash.finish()
}

/// Verify all summaries against an independently checked prior owner root,
/// then replace exactly one record root. No historical record bodies are needed.
/// This is root arithmetic, not a cache/body validator or a mutation grant.
pub(super) fn state_root_replacing_record<'a>(
    project_id: &ProjectId,
    current_by_work_package: &BTreeMap<WorkPackageId, AttemptId>,
    checked_prior_root: &Sha256Digest,
    record_roots: impl IntoIterator<Item = (&'a AttemptId, &'a Sha256Digest)>,
    attempt_id: &AttemptId,
    previous_record_root: &Sha256Digest,
    resulting_record_root: &Sha256Digest,
) -> Result<Sha256Digest, AttemptErrorV1> {
    let corrupt = || {
        AttemptErrorV1::local(
            super::AttemptErrorCodeV1::CorruptAttemptEvent,
            Some(super::AttemptObjectKeyV1::Attempt(Some(attempt_id.clone()))),
        )
    };
    let mut before = StateRootHasher::new(project_id, current_by_work_package)?;
    let mut after = StateRootHasher::new(project_id, current_by_work_package)?;
    let mut found = false;
    for (id, root) in record_roots {
        before.push(id, root)?;
        let replacement = if id == attempt_id {
            if found || root != previous_record_root {
                return Err(corrupt());
            }
            found = true;
            resulting_record_root
        } else {
            root
        };
        after.push(id, replacement)?;
    }
    if !found || before.finish()? != *checked_prior_root {
        return Err(corrupt());
    }
    after.finish()
}

// Both paths use the exact original canonical framing. The two-hash replacement
// traverses summaries once, without collecting another map or cloning records.
struct StateRootHasher<'a> {
    hash: Sha256,
    previous: Option<&'a AttemptId>,
}

impl<'a> StateRootHasher<'a> {
    fn new(
        project_id: &ProjectId,
        current_by_work_package: &BTreeMap<WorkPackageId, AttemptId>,
    ) -> Result<Self, AttemptErrorV1> {
        let mut hash = Sha256::new();
        hash.update(
            b"{\"algorithm\":\"keelume-attempt-state-root-v1\",\"current_by_work_package\":",
        );
        hash.update(canonical_bytes(current_by_work_package)?);
        hash.update(b",\"project_id\":");
        hash.update(canonical_bytes(project_id)?);
        hash.update(b",\"record_roots\":{");
        Ok(Self {
            hash,
            previous: None,
        })
    }

    fn push(
        &mut self,
        attempt_id: &'a AttemptId,
        record_root: &Sha256Digest,
    ) -> Result<(), AttemptErrorV1> {
        if let Some(prior) = self.previous {
            if prior >= attempt_id {
                return Err(AttemptErrorV1::canonicalization(
                    "attempt root summaries must be strictly ordered by AttemptId",
                ));
            }
            self.hash.update(b",");
        }
        self.hash.update(canonical_bytes(attempt_id)?);
        self.hash.update(b":");
        self.hash.update(canonical_bytes(record_root)?);
        self.previous = Some(attempt_id);
        Ok(())
    }

    fn finish(mut self) -> Result<Sha256Digest, AttemptErrorV1> {
        self.hash.update(b"}}");
        let digest = self.hash.finalize();
        Sha256Digest::new(format!("sha256:{digest:x}"))
            .map_err(|error| AttemptErrorV1::canonicalization(error.to_string()))
    }
}

fn canonical_bytes(item: &impl Serialize) -> Result<Vec<u8>, AttemptErrorV1> {
    canonicalize_json_value_v1(&value(item)?)
        .map_err(|error| AttemptErrorV1::canonicalization(error.to_string()))
}

pub(crate) fn request_digest(
    envelope: &AttemptCommandEnvelopeV1,
) -> Result<Sha256Digest, AttemptErrorV1> {
    if let Some(modern) = &envelope.modern {
        let mut legacy = envelope.clone();
        legacy.modern = None;
        return digest(&json!({
            "algorithm": "keelume-attempt-request-digest-v3",
            "legacy_request_digest": request_digest(&legacy)?,
            "command_intent_digest": modern.command_intent_digest,
        }));
    }
    if let super::AttemptCommandV1::Recover { request } = &envelope.command {
        return digest(&json!({
            "algorithm":"keelume-attempt-recovery-request-digest-v1",
            "operation_id":envelope.operation_id,
            "actor":envelope.actor,
            "expected_state_root":envelope.expected_state_root,
            "request":request,
        }));
    }
    let action = match envelope.command {
        super::AttemptCommandV1::Recover { .. } => unreachable!("separate recovery domain"),
        super::AttemptCommandV1::Start { .. } => "start",
        super::AttemptCommandV1::Checkpoint { .. } => "checkpoint",
        super::AttemptCommandV1::Submit { .. } => "submit",
        super::AttemptCommandV1::RecordReview { .. } => "record_review",
        super::AttemptCommandV1::Resume { .. } => "resume",
        super::AttemptCommandV1::Abort { .. } => "abort",
    };
    digest(&json!({
        "algorithm": "keelume-attempt-request-digest-v1",
        "action": action,
        "operation_id": envelope.operation_id,
        "actor": envelope.actor,
        "expected_state_root": envelope.expected_state_root,
        "command": value(&envelope.command)?,
    }))
}

pub(crate) fn readiness_root(
    readiness: &AttemptReadinessV1,
) -> Result<Sha256Digest, AttemptErrorV1> {
    digest(&json!({
        "algorithm": "keelume-attempt-readiness-root-v1",
        "attempt_id": readiness.attempt_id,
        "project_id": readiness.project_id,
        "plan_ref": readiness.plan_ref,
        "work_package_spec_ref": readiness.work_package_spec_ref,
        "work_package_spec_readiness_root": readiness.work_package_spec_readiness_root,
        "workspace_receipt_root": readiness.workspace_receipt_root,
        "fixed_diff_root": readiness.fixed_diff_root,
        "pass_review_root": readiness.pass_review_root,
        "accepted_record_root": readiness.accepted_record_root,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::AttemptErrorCodeV1;

    #[test]
    fn streamed_state_root_matches_legacy_preimage_and_rejects_unordered_rows() {
        let project = ProjectId::new("P-ROOT").unwrap();
        let rows = ["A-1", "A-10", "A-2"]
            .into_iter()
            .enumerate()
            .map(|(index, id)| {
                (
                    AttemptId::new(id).unwrap(),
                    Sha256Digest::new(format!("sha256:{}", index.to_string().repeat(64))).unwrap(),
                )
            })
            .collect::<Vec<_>>();
        for count in [0, 1, rows.len()] {
            let mut current = BTreeMap::new();
            if count != 0 {
                current.insert(WorkPackageId::new("T-1").unwrap(), rows[0].0.clone());
                current.insert(
                    WorkPackageId::new("T-2").unwrap(),
                    rows[count - 1].0.clone(),
                );
            }
            // Independent legacy oracle: one complete canonical JSON value,
            // including its original sorted map, rather than stream framing.
            let original_rows = rows[..count].iter().cloned().collect::<BTreeMap<_, _>>();
            let expected = digest(&json!({
                "algorithm": "keelume-attempt-state-root-v1",
                "project_id": project,
                "record_roots": original_rows,
                "current_by_work_package": current,
            }))
            .unwrap();
            let mut visited = 0;
            let actual = state_root_from_summaries(
                &project,
                &current,
                rows[..count].iter().map(|(id, root)| {
                    visited += 1;
                    (id, root)
                }),
            )
            .unwrap();
            assert_eq!(actual, expected);
            assert_eq!(visited, count);
        }
        let empty_current = BTreeMap::new();
        for indexes in [[1, 0], [0, 0]] {
            let error = state_root_from_summaries(
                &project,
                &empty_current,
                indexes
                    .into_iter()
                    .map(|index| (&rows[index].0, &rows[index].1)),
            )
            .unwrap_err();
            assert_eq!(error.code, AttemptErrorCodeV1::CanonicalizationFailure);
        }
    }

    #[test]
    fn record_replacement_requires_complete_prior_summaries() {
        let project = ProjectId::new("P-ROOT").unwrap();
        let x = AttemptId::new("X-TERMINAL").unwrap();
        let y = AttemptId::new("Y-ACTIVE").unwrap();
        let old = Sha256Digest::zero();
        let new = digest(&json!("new Y checkpoint record")).unwrap();
        let rows = BTreeMap::from([(x.clone(), old.clone()), (y.clone(), old.clone())]);
        let current = BTreeMap::from([(WorkPackageId::new("T-Y").unwrap(), y.clone())]);
        // Root-only witness: no claim that these synthetic digests validate
        // record bodies. Existing transition/wire families cover that boundary.
        let legacy = |rows: &BTreeMap<AttemptId, Sha256Digest>| {
            digest(&json!({
                "algorithm": "keelume-attempt-state-root-v1",
                "project_id": project,
                "record_roots": rows,
                "current_by_work_package": current,
            }))
            .unwrap()
        };
        let prior = legacy(&rows);
        let mut expected_rows = rows.clone();
        expected_rows.insert(y.clone(), new.clone());
        let mut visited = 0;
        let actual = state_root_replacing_record(
            &project,
            &current,
            &prior,
            rows.iter().inspect(|_| visited += 1),
            &y,
            &old,
            &new,
        )
        .unwrap();
        assert_eq!(actual, legacy(&expected_rows));
        assert_eq!(visited, 2);
        assert_eq!(rows.get(&x), Some(&old));
        assert_eq!(rows.get(&y), Some(&old));

        for missing in [&x, &y] {
            let error = state_root_replacing_record(
                &project,
                &current,
                &prior,
                rows.iter().filter(|(id, _)| *id != missing),
                &y,
                &old,
                &new,
            )
            .unwrap_err();
            assert_eq!(error.code, AttemptErrorCodeV1::CorruptAttemptEvent);
        }
        for (basis, current_map, old_y) in [
            (&new, &current, &old),
            (&prior, &BTreeMap::new(), &old),
            (&prior, &current, &new),
        ] {
            assert_eq!(
                state_root_replacing_record(
                    &project,
                    current_map,
                    basis,
                    rows.iter(),
                    &y,
                    old_y,
                    &new,
                )
                .unwrap_err()
                .code,
                AttemptErrorCodeV1::CorruptAttemptEvent,
            );
        }
        for bad_rows in [[(&y, &old), (&x, &old)], [(&x, &old), (&x, &old)]] {
            assert_eq!(
                state_root_replacing_record(&project, &current, &prior, bad_rows, &y, &old, &new,)
                    .unwrap_err()
                    .code,
                AttemptErrorCodeV1::CanonicalizationFailure,
            );
        }
    }
}
