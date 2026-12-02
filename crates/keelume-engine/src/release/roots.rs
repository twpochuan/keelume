use keelume_model::{
    ProjectId, RequirementId, Sha256Digest, WorkPackageId, canonicalize_json_value_v1,
};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::{
    ReleaseCapabilityRowV1, ReleaseCurrentV1, ReleaseErrorV1, ReleaseHumanApprovalV1,
    ReleaseReconcileRequestV1, ReleaseRecordV1, ReleaseRequirementRowV1,
    ReleaseReviewConfirmationV1, ReleaseSnapshotV1, ReleaseSourceProofV1, ReleaseVerificationRowV1,
};

pub(crate) fn canonical(value: &impl Serialize) -> Result<Vec<u8>, ReleaseErrorV1> {
    let value = serde_json::to_value(value).map_err(|_| ReleaseErrorV1::canonicalization())?;
    canonicalize_json_value_v1(&value).map_err(|_| ReleaseErrorV1::canonicalization())
}

fn digest(bytes: &[u8]) -> Sha256Digest {
    Sha256Digest::new(format!("sha256:{:x}", Sha256::digest(bytes))).expect("SHA-256 is valid")
}

fn algorithm_root(
    algorithm: &str,
    value: &impl Serialize,
    omit: &[&str],
) -> Result<Sha256Digest, ReleaseErrorV1> {
    let mut value = serde_json::to_value(value).map_err(|_| ReleaseErrorV1::canonicalization())?;
    let object = value
        .as_object_mut()
        .ok_or_else(ReleaseErrorV1::canonicalization)?;
    for field in omit {
        object.remove(*field);
    }
    object.insert("algorithm".to_owned(), Value::String(algorithm.to_owned()));
    Ok(digest(
        &canonicalize_json_value_v1(&value).map_err(|_| ReleaseErrorV1::canonicalization())?,
    ))
}

pub(crate) fn source(value: &ReleaseSourceProofV1) -> Result<Sha256Digest, ReleaseErrorV1> {
    algorithm_root(
        "keelume-release-source-proof-root-v1",
        value,
        &["source_root"],
    )
}

pub(crate) fn verification(
    value: &ReleaseVerificationRowV1,
) -> Result<Sha256Digest, ReleaseErrorV1> {
    algorithm_root(
        "keelume-release-verification-row-root-v1",
        value,
        &["row_root"],
    )
}

pub(crate) fn capability(value: &ReleaseCapabilityRowV1) -> Result<Sha256Digest, ReleaseErrorV1> {
    algorithm_root(
        "keelume-release-capability-row-root-v1",
        value,
        &["row_root"],
    )
}

pub(crate) fn requirement(value: &ReleaseRequirementRowV1) -> Result<Sha256Digest, ReleaseErrorV1> {
    algorithm_root(
        "keelume-release-requirement-row-root-v1",
        value,
        &["row_root"],
    )
}

#[derive(Serialize)]
struct CapabilityIndex<'a> {
    work_package_id: &'a WorkPackageId,
    row_root: &'a Sha256Digest,
}

#[derive(Serialize)]
struct RequirementIndex<'a> {
    requirement_id: &'a RequirementId,
    row_root: &'a Sha256Digest,
}

pub(crate) fn basis(
    target_active_root: &Sha256Digest,
    capabilities: &[ReleaseCapabilityRowV1],
    requirements: &[ReleaseRequirementRowV1],
) -> Result<Sha256Digest, ReleaseErrorV1> {
    let capabilities = capabilities
        .iter()
        .map(|row| CapabilityIndex {
            work_package_id: &row.work_package_id,
            row_root: &row.row_root,
        })
        .collect::<Vec<_>>();
    let requirements = requirements
        .iter()
        .map(|row| RequirementIndex {
            requirement_id: &row.requirement_id,
            row_root: &row.row_root,
        })
        .collect::<Vec<_>>();
    algorithm_root(
        "keelume-release-basis-root-v1",
        &serde_json::json!({
            "target_active_root": target_active_root,
            "capabilities": capabilities,
            "requirements": requirements,
        }),
        &[],
    )
}

pub(crate) fn snapshot(value: &ReleaseSnapshotV1) -> Result<Sha256Digest, ReleaseErrorV1> {
    algorithm_root(
        "keelume-release-snapshot-root-v1",
        value,
        &["snapshot_root"],
    )
}

pub(crate) fn review(value: &ReleaseReviewConfirmationV1) -> Result<Sha256Digest, ReleaseErrorV1> {
    algorithm_root(
        if value.schema_version == 3 {
            "keelume-release-review-confirmation-root-v3"
        } else {
            "keelume-release-review-confirmation-root-v1"
        },
        value,
        &[],
    )
}

pub(crate) fn human(value: &ReleaseHumanApprovalV1) -> Result<Sha256Digest, ReleaseErrorV1> {
    algorithm_root("keelume-release-human-approval-root-v1", value, &[])
}

pub(crate) fn request(value: &ReleaseReconcileRequestV1) -> Result<Sha256Digest, ReleaseErrorV1> {
    algorithm_root(
        if value.schema_version == 3 {
            "keelume-release-reconcile-request-root-v3"
        } else {
            "keelume-release-reconcile-request-root-v1"
        },
        value,
        &[],
    )
}

pub(crate) fn record(value: &ReleaseRecordV1) -> Result<Sha256Digest, ReleaseErrorV1> {
    algorithm_root(
        if value.schema_version == 3 {
            "keelume-release-record-root-v3"
        } else {
            "keelume-release-record-root-v1"
        },
        value,
        &["record_root"],
    )
}

pub(crate) fn state(
    project_id: &ProjectId,
    record_roots: &[Sha256Digest],
) -> Result<Sha256Digest, ReleaseErrorV1> {
    algorithm_root(
        "keelume-release-state-root-v1",
        &serde_json::json!({"project_id": project_id, "record_roots": record_roots}),
        &[],
    )
}

pub(crate) fn history(
    project_id: &ProjectId,
    record_roots: &[Sha256Digest],
) -> Result<Sha256Digest, ReleaseErrorV1> {
    algorithm_root(
        "keelume-release-history-root-v1",
        &serde_json::json!({"project_id": project_id, "record_roots": record_roots}),
        &[],
    )
}

pub(crate) fn current(value: &ReleaseCurrentV1) -> Result<Sha256Digest, ReleaseErrorV1> {
    let latest_record_root = value
        .latest_record
        .as_ref()
        .map(|record| &record.record_root);
    algorithm_root(
        "keelume-release-current-root-v1",
        &serde_json::json!({
            "project_id": value.project_id,
            "latest_record_root": latest_record_root,
            "current_snapshot_root": value.current_snapshot.snapshot_root,
            "current_release_basis_root": value.current_snapshot.release_basis_root,
            "semantic_current": value.semantic_current,
        }),
        &[],
    )
}

pub(crate) fn sort_digests(values: &mut Vec<Sha256Digest>) {
    values.sort();
    values.dedup();
}
