use keelume_model::{Sha256Digest, canonicalize_json_value_v1};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

use super::{CapsuleErrorCodeV1, CapsuleErrorV1, CapsuleSectionKeyV1, ExecutionCapsuleV1};

pub(super) fn canonical_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>, CapsuleErrorV1> {
    let value = serde_json::to_value(value).map_err(|_| canonicalization_error())?;
    canonicalize_json_value_v1(&value).map_err(|_| canonicalization_error())
}

pub(super) fn digest_bytes(bytes: &[u8]) -> Result<Sha256Digest, CapsuleErrorV1> {
    Sha256Digest::new(format!("sha256:{:x}", Sha256::digest(bytes)))
        .map_err(|_| canonicalization_error())
}

pub(super) fn digest_value(value: &Value) -> Result<Sha256Digest, CapsuleErrorV1> {
    digest_bytes(&canonical_bytes(value)?)
}

pub(super) fn section_root<T: Serialize>(
    plan_ref: &keelume_model::PlanRef,
    section: CapsuleSectionKeyV1,
    work_package_spec_ref: Option<&keelume_model::WorkPackageSpecRef>,
    value: &T,
) -> Result<Sha256Digest, CapsuleErrorV1> {
    digest_value(&json!({
        "algorithm": "keelume-execution-capsule-section-root-v1",
        "plan_ref": plan_ref,
        "section": section,
        "work_package_spec_ref": work_package_spec_ref,
        "value": value,
    }))
}

pub(super) fn action_context_root(
    capsule: &ExecutionCapsuleV1,
) -> Result<Sha256Digest, CapsuleErrorV1> {
    digest_value(&json!({
        "algorithm": if capsule.actor_context.review.is_some() {
            "keelume-execution-action-context-root-v3"
        } else { "keelume-execution-action-context-root-v1" },
        "project_id": capsule.project_id,
        "actor_context": capsule.actor_context,
        "active_root": capsule.active_root,
        "plan_ref": capsule.plan_ref,
        "plan_semantic_digest": capsule.plan_semantic_digest,
        "plan_claim_root": capsule.plan_claim_root,
        "work_package_spec_ref": capsule.work_package_spec_ref,
        "work_package_spec_semantic_digest": capsule.work_package_spec_semantic_digest,
        "work_package_claim_root": capsule.work_package_claim_root,
        "attempt_context": capsule.attempt_context,
        "freshness": capsule.freshness,
    }))
}

pub(super) fn capsule_root(capsule: &ExecutionCapsuleV1) -> Result<Sha256Digest, CapsuleErrorV1> {
    digest_bytes(&capsule_preimage_bytes(capsule)?)
}

pub(super) fn capsule_preimage_bytes(
    capsule: &ExecutionCapsuleV1,
) -> Result<Vec<u8>, CapsuleErrorV1> {
    canonical_bytes(&json!({
        "algorithm": if capsule.actor_context.review.is_some() {
            "keelume-execution-capsule-root-v3"
        } else { "keelume-execution-capsule-root-v1" },
        "project_id": capsule.project_id,
        "actor_context": capsule.actor_context,
        "active_root": capsule.active_root,
        "plan_ref": capsule.plan_ref,
        "plan_semantic_digest": capsule.plan_semantic_digest,
        "plan_claim_root": capsule.plan_claim_root,
        "work_package_spec_ref": capsule.work_package_spec_ref,
        "work_package_spec_semantic_digest": capsule.work_package_spec_semantic_digest,
        "work_package_claim_root": capsule.work_package_claim_root,
        "sections": capsule.sections,
        "attempt_context": capsule.attempt_context,
        "freshness": capsule.freshness,
        "allowed_actions": capsule.allowed_actions,
    }))
}

pub(super) fn verify_capsule(capsule: &ExecutionCapsuleV1) -> Result<(), CapsuleErrorV1> {
    let expected = capsule_root(capsule)?;
    if expected != capsule.capsule_digest {
        return Err(CapsuleErrorV1::local(
            CapsuleErrorCodeV1::AttemptMismatch,
            Some(super::ExecutionObjectKeyV1::Capsule {
                capsule_digest: Some(capsule.capsule_digest.clone()),
            }),
        ));
    }
    let action_context = action_context_root(capsule)?;
    if action_context != capsule.allowed_actions.context_digest
        || capsule.allowed_actions.actor != capsule.actor_context.actor
    {
        return Err(CapsuleErrorV1::local(
            CapsuleErrorCodeV1::AttemptMismatch,
            Some(super::ExecutionObjectKeyV1::Attempt {
                attempt_id: Some(capsule.attempt_context.attempt_id().clone()),
            }),
        ));
    }
    Ok(())
}

fn canonicalization_error() -> CapsuleErrorV1 {
    CapsuleErrorV1::local(CapsuleErrorCodeV1::CanonicalizationFailure, None)
}
