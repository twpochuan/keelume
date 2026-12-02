use keelume_model::{Sha256Digest, canonicalize_json_value_v1};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::{
    EvidenceCommandEnvelopeV1, EvidenceCurrentRowV1, EvidenceEnvironmentV1, EvidenceErrorV1,
    EvidenceExternalInputV1, EvidenceInputEntryV1, EvidenceManifestV1, EvidenceObservationInputV1,
    EvidenceObservationV1, EvidenceQuoteV1, EvidenceRecordRequestV1, EvidenceRecordV1,
    EvidenceReuseDecisionV1, EvidenceToolchainV1, EvidenceVerificationObligationV1,
    EvidenceVerificationPlanV1,
};

pub(crate) fn digest(bytes: &[u8]) -> Sha256Digest {
    Sha256Digest::new(format!("sha256:{:x}", Sha256::digest(bytes))).expect("SHA-256 is valid")
}

pub(crate) fn tagged_root(
    tag: &str,
    value: &impl Serialize,
    omit: &[&str],
) -> Result<Sha256Digest, EvidenceErrorV1> {
    let mut value = serde_json::to_value(value).map_err(|_| EvidenceErrorV1::stats_overflow())?;
    let object = value
        .as_object_mut()
        .ok_or_else(EvidenceErrorV1::stats_overflow)?;
    for key in omit {
        object.remove(*key);
    }
    object.insert("digest_kind".to_owned(), Value::String(tag.to_owned()));
    Ok(digest(
        &canonicalize_json_value_v1(&value).map_err(|_| EvidenceErrorV1::stats_overflow())?,
    ))
}

pub(crate) fn procedure(procedure: &str) -> Result<Sha256Digest, EvidenceErrorV1> {
    tagged_root(
        "keelume_evidence_procedure_v1",
        &serde_json::json!({"schema_version": 1, "procedure": procedure}),
        &[],
    )
}

pub(crate) fn obligation(
    value: &EvidenceVerificationObligationV1,
) -> Result<Sha256Digest, EvidenceErrorV1> {
    super::model::validate_dependency_version(
        value.schema_version,
        value.dependency_basis.as_ref(),
    )?;
    let tag = if value.schema_version == 2 {
        "keelume_evidence_obligation_v2"
    } else {
        "keelume_evidence_obligation_v1"
    };
    tagged_root(tag, value, &["obligation_root"])
}

pub(crate) fn input_entry(value: &EvidenceInputEntryV1) -> Result<Sha256Digest, EvidenceErrorV1> {
    tagged_root(
        "keelume_evidence_input_entry_v1",
        &serde_json::json!({"schema_version": 1, "path": value.path, "git_mode": value.git_mode, "git_object_id": value.git_object_id, "content_digest": value.content_digest}),
        &[],
    )
}

pub(crate) fn external_input(
    value: &EvidenceExternalInputV1,
) -> Result<Sha256Digest, EvidenceErrorV1> {
    tagged_root(
        "keelume_evidence_external_input_v1",
        &serde_json::json!({"schema_version": 1, "kind": value.kind, "locator_digest": value.locator_digest, "observed_digest": value.observed_digest}),
        &[],
    )
}

pub(crate) fn read_set(
    input_entry_roots: &[Sha256Digest],
    external_input_roots: &[Sha256Digest],
) -> Result<Sha256Digest, EvidenceErrorV1> {
    tagged_root(
        "keelume_evidence_read_set_v1",
        &serde_json::json!({"schema_version": 1, "input_entry_roots": input_entry_roots, "external_input_roots": external_input_roots}),
        &[],
    )
}

pub(crate) fn environment(value: &EvidenceEnvironmentV1) -> Result<Sha256Digest, EvidenceErrorV1> {
    tagged_root(
        "keelume_evidence_environment_v1",
        &serde_json::json!({"schema_version": 1, "operating_system": value.operating_system, "architecture": value.architecture, "declared_environment": value.declared_environment}),
        &[],
    )
}

pub(crate) fn toolchain(value: &EvidenceToolchainV1) -> Result<Sha256Digest, EvidenceErrorV1> {
    tagged_root(
        "keelume_evidence_toolchain_v1",
        &serde_json::json!({"schema_version": 1, "git_version": value.git_version, "rust_release": value.rust_release, "rust_host": value.rust_host, "rust_llvm": value.rust_llvm, "cargo_version": value.cargo_version}),
        &[],
    )
}

pub(crate) fn policy() -> Result<Sha256Digest, EvidenceErrorV1> {
    tagged_root(
        "keelume_evidence_policy_v1",
        &serde_json::json!({"schema_version": 1, "approval_fresh": true, "packaging_fresh": true, "reusable_classes": ["structural", "targeted", "regression"], "runtime_fresh": true}),
        &[],
    )
}

pub(crate) fn input_closure(
    obligation_root: &Sha256Digest,
    read_set_root: &Sha256Digest,
    environment_root: &Sha256Digest,
    toolchain_root: &Sha256Digest,
    policy_root: &Sha256Digest,
) -> Result<Sha256Digest, EvidenceErrorV1> {
    tagged_root(
        "keelume_evidence_input_closure_v1",
        &serde_json::json!({"schema_version": 1, "obligation_root": obligation_root, "read_set_root": read_set_root, "environment_root": environment_root, "toolchain_root": toolchain_root, "policy_root": policy_root}),
        &[],
    )
}

pub(crate) fn observation_input(
    value: &EvidenceObservationInputV1,
) -> Result<Sha256Digest, EvidenceErrorV1> {
    tagged_root("keelume_evidence_observation_v1", value, &[])
}

pub(crate) fn observation(value: &EvidenceObservationV1) -> Result<Sha256Digest, EvidenceErrorV1> {
    tagged_root(
        "keelume_evidence_observation_v1",
        value,
        &["observation_root"],
    )
}

pub(crate) fn request(value: &EvidenceRecordRequestV1) -> Result<Sha256Digest, EvidenceErrorV1> {
    tagged_root("keelume_evidence_record_request_v1", value, &[])
}

pub(crate) fn command(value: &EvidenceCommandEnvelopeV1) -> Result<Sha256Digest, EvidenceErrorV1> {
    tagged_root("keelume_evidence_command_v1", value, &[])
}

pub(crate) fn quote(value: &EvidenceQuoteV1) -> Result<Sha256Digest, EvidenceErrorV1> {
    tagged_root("keelume_evidence_quote_v1", value, &["quote_root"])
}

pub(crate) fn manifest(value: &EvidenceManifestV1) -> Result<Sha256Digest, EvidenceErrorV1> {
    super::model::validate_dependency_version(
        value.schema_version,
        value.dependency_basis.as_ref(),
    )?;
    let tag = if value.schema_version == 2 {
        "keelume_evidence_manifest_v2"
    } else {
        "keelume_evidence_manifest_v1"
    };
    tagged_root(tag, value, &["manifest_root"])
}

pub(crate) fn record(value: &EvidenceRecordV1) -> Result<Sha256Digest, EvidenceErrorV1> {
    tagged_root(
        "keelume_evidence_record_v1",
        &serde_json::json!({"schema_version": 1, "command_root": value.command_root, "quote_root": value.quote_root, "manifest_root": value.manifest_root}),
        &[],
    )
}

pub(crate) fn state(record_roots: &[Sha256Digest]) -> Result<Sha256Digest, EvidenceErrorV1> {
    tagged_root(
        "keelume_evidence_state_v1",
        &serde_json::json!({"schema_version": 1, "record_roots": record_roots}),
        &[],
    )
}

pub(crate) fn current(rows: &[EvidenceCurrentRowV1]) -> Result<Sha256Digest, EvidenceErrorV1> {
    let rows = rows
        .iter()
        .map(|row| serde_json::json!({"work_package_id": row.work_package_id, "verification_id": row.verification_id, "record_root": row.record_root}))
        .collect::<Vec<_>>();
    tagged_root(
        "keelume_evidence_current_projection_v1",
        &serde_json::json!({"schema_version": 1, "rows": rows}),
        &[],
    )
}

pub(crate) fn history(record_roots: &[Sha256Digest]) -> Result<Sha256Digest, EvidenceErrorV1> {
    tagged_root(
        "keelume_evidence_history_projection_v1",
        &serde_json::json!({"schema_version": 1, "record_roots": record_roots}),
        &[],
    )
}

pub(crate) fn payload(
    record_root: &Sha256Digest,
    previous_state_root: &Sha256Digest,
    resulting_state_root: &Sha256Digest,
) -> Result<Sha256Digest, EvidenceErrorV1> {
    tagged_root(
        "keelume_evidence_event_payload_v1",
        &serde_json::json!({"schema_version": 1, "record_root": record_root, "previous_state_root": previous_state_root, "resulting_state_root": resulting_state_root}),
        &[],
    )
}

pub(crate) fn decision(value: &EvidenceReuseDecisionV1) -> Result<Sha256Digest, EvidenceErrorV1> {
    tagged_root(
        "keelume_evidence_reuse_decision_v1",
        value,
        &["decision_root"],
    )
}

pub(crate) fn plan(value: &EvidenceVerificationPlanV1) -> Result<Sha256Digest, EvidenceErrorV1> {
    tagged_root(
        "keelume_evidence_verification_plan_v1",
        value,
        &["plan_root", "stats"],
    )
}
