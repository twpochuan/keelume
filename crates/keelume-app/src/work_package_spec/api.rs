//! WorkPackage request decoding and application use cases; no domain handles escape.
use crate::read_view::WorkPackageReviewPacketRequest;
use crate::review::input::{
    WorkPackageIndexedFindingInput as IndexedFinding, WorkPackageReviewPacketInput,
    work_package_risk_flag as risk_flag,
};
use crate::{AppOutput, OpenRequest, error::AppError, wire};
use keelume_model::VerificationId;
use serde::Deserialize;
use serde_json::Value;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RiskInput {
    flags: Vec<String>,
    rationale: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BindingInput {
    definition_id: String,
    verification_ids: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SaveRequest {
    #[serde(default, deserialize_with = "present_value")]
    participants: Option<Value>,
    schema_version: u64,
    #[serde(rename = "operation_id")]
    _operation_id: String,
    #[serde(rename = "actor")]
    _actor: Value,
    expected_root: String,
    confirmation: Option<String>,
    plan_ref: Value,
    previous: Option<Value>,
    candidate: Value,
    risk: RiskInput,
    milestone_bindings: Vec<BindingInput>,
    markdown_body: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CandidateRequest {
    #[serde(default, deserialize_with = "present_value")]
    participants: Option<Value>,
    schema_version: u64,
    #[serde(rename = "operation_id")]
    _operation_id: String,
    #[serde(rename = "actor")]
    _actor: Value,
    expected_root: String,
    confirmation: Option<String>,
    previous_frozen: Option<Value>,
    previous_draft: Option<Value>,
    frozen_ref: Option<Value>,
    candidate: Value,
    risk: Option<RiskInput>,
    milestone_bindings: Option<Vec<BindingInput>>,
    markdown_body: String,
}

/// Decode only the read packet schema; reference gates remain after source open.
pub fn prepare_review_packet(bytes: &[u8]) -> Result<WorkPackageReviewPacketRequest, AppError> {
    let raw: WorkPackageReviewPacketInput = decode(bytes)?;
    matrix_request(raw)
}

pub fn prepare_preparation_context(
    bytes: &[u8],
) -> Result<crate::read_view::WorkPackagePreparationContextRequest, AppError> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Input {
        schema_version: u64,
        plan_ref: Value,
        work_package_id: String,
    }
    let input: Input = decode(bytes)?;
    crate::wire::require_schema_v1(input.schema_version)?;
    Ok(crate::read_view::WorkPackagePreparationContextRequest {
        plan_ref: wire::plan_ref(&input.plan_ref)?,
        work_package_id: keelume_model::WorkPackageId::new(input.work_package_id)
            .map_err(AppError::from)?,
    })
}

fn matrix_request(
    raw: WorkPackageReviewPacketInput,
) -> Result<WorkPackageReviewPacketRequest, AppError> {
    raw.validate_version()?;
    if raw.statement_request.is_some() {
        return Err(AppError::cli(
            "invalid_request",
            "statement_request requires the standalone work_package review-packet operation",
        ));
    }
    Ok(WorkPackageReviewPacketRequest(raw))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReviewRecordRequest {
    #[serde(default, deserialize_with = "present_value")]
    reviewer: Option<Value>,
    #[serde(default, deserialize_with = "present_value")]
    review_source: Option<Value>,
    schema_version: u64,
    #[serde(rename = "operation_id")]
    _operation_id: String,
    #[serde(rename = "actor")]
    _actor: Value,
    expected_root: String,
    confirmation: Option<String>,
    approved_plan_ref: Option<Value>,
    frozen_ref: Value,
    previous_frozen_ref: Option<Value>,
    packet_index: usize,
    findings: Vec<IndexedFinding>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReviewCorrectRequest {
    #[serde(default, deserialize_with = "present_value")]
    reviewer: Option<Value>,
    #[serde(default, deserialize_with = "present_value")]
    review_source: Option<Value>,
    schema_version: u64,
    #[serde(rename = "operation_id")]
    _operation_id: String,
    #[serde(rename = "actor")]
    _actor: Value,
    expected_root: String,
    confirmation: Option<String>,
    approved_plan_ref: Option<Value>,
    frozen_ref: Value,
    previous_frozen_ref: Option<Value>,
    previous_result_root: String,
    correction_reason: String,
    packet_index: usize,
    findings: Vec<IndexedFinding>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RefRequest {
    schema_version: u64,
    work_package_spec_ref: Option<Value>,
    plan_ref: Option<Value>,
}

#[derive(Clone, Copy, Debug)]
pub enum WorkPackageActionV1 {
    PreparationContext,
    Save,
    Freeze,
    ReviewPacket,
    ReviewRecord,
    ReviewCorrect,
    Revise,
    Approve,
    Readiness,
    Frontier,
    ParticipantStatement,
}

/// Carries successful V1 validation to the retired execution entry.
pub struct WorkPackageRequestV1(());

impl WorkPackageRequestV1 {
    pub fn from_json_v1(action: WorkPackageActionV1, bytes: &[u8]) -> Result<Self, AppError> {
        match action {
            WorkPackageActionV1::PreparationContext => {
                prepare_preparation_context(bytes)?;
            }
            WorkPackageActionV1::ParticipantStatement => {
                let request = crate::review_source::ParticipantStatementRequest::parse(bytes)?;
                request.check_fields(match request.operation.as_str() {
                    "save" => &[
                        "confirmation",
                        "plan_ref",
                        "previous",
                        "candidate",
                        "risk",
                        "milestone_bindings",
                        "markdown_body",
                    ],
                    "freeze" => &[
                        "confirmation",
                        "previous_draft",
                        "candidate",
                        "risk",
                        "milestone_bindings",
                        "markdown_body",
                    ],
                    "revise" => &[
                        "confirmation",
                        "previous_frozen",
                        "candidate",
                        "risk",
                        "milestone_bindings",
                        "markdown_body",
                    ],
                    "approve" => &["confirmation", "frozen_ref", "candidate", "markdown_body"],
                    _ => {
                        return Err(AppError::cli(
                            "invalid_request",
                            "unknown WorkPackage participant operation",
                        ));
                    }
                })?;
            }
            WorkPackageActionV1::Save => save(decode(bytes)?)?,
            WorkPackageActionV1::Freeze => {
                validate_candidate(decode(bytes)?, CandidateStep::Freeze)?
            }
            WorkPackageActionV1::Revise => {
                validate_candidate(decode(bytes)?, CandidateStep::Revise)?
            }
            WorkPackageActionV1::Approve => {
                validate_candidate(decode(bytes)?, CandidateStep::Approve)?
            }
            WorkPackageActionV1::ReviewRecord => review_record(decode(bytes)?)?,
            WorkPackageActionV1::ReviewCorrect => review_correct(decode(bytes)?)?,
            WorkPackageActionV1::ReviewPacket => {
                let raw: WorkPackageReviewPacketInput = decode(bytes)?;
                raw.validate_version()?;
            }
            WorkPackageActionV1::Readiness => {
                let raw: RefRequest = decode(bytes)?;
                crate::wire::require_schema_v1(raw.schema_version)?;
                raw.work_package_spec_ref.ok_or_else(|| {
                    AppError::cli(
                        "invalid_request",
                        "readiness requires work_package_spec_ref",
                    )
                })?;
            }
            WorkPackageActionV1::Frontier => {
                let raw: RefRequest = decode(bytes)?;
                crate::wire::require_schema_v1(raw.schema_version)?;
                raw.plan_ref.ok_or_else(|| {
                    AppError::cli("invalid_request", "frontier requires plan_ref")
                })?;
            }
        }
        Ok(Self(()))
    }
}

pub fn execute(_roots: OpenRequest, _request: WorkPackageRequestV1) -> Result<AppOutput, AppError> {
    Err(AppError::not_yet_migrated(
        "NG-002/NG-003",
        "work_package_spec/api.rs::execute",
    ))
}

fn save(raw: SaveRequest) -> Result<(), AppError> {
    preparation_claim(raw.schema_version, raw.participants)?;
    validate_common(raw.expected_root, raw.confirmation)?;
    wire::plan_ref(&raw.plan_ref)?;
    raw.previous
        .as_ref()
        .map(wire::work_package_spec_ref)
        .transpose()?;
    wire::work_package_spec(&raw.candidate)?;
    validate_risk(raw.risk)?;
    validate_bindings(raw.milestone_bindings)?;
    wire::markdown(raw.markdown_body)?;
    Ok(())
}

fn validate_common(expected_root: String, confirmation: Option<String>) -> Result<(), AppError> {
    wire::digest(expected_root)?;
    confirmation.map(wire::text).transpose()?;
    Ok(())
}

enum CandidateStep {
    Freeze,
    Revise,
    Approve,
}

fn validate_candidate(raw: CandidateRequest, step: CandidateStep) -> Result<(), AppError> {
    preparation_claim(raw.schema_version, raw.participants)?;
    validate_common(raw.expected_root, raw.confirmation)?;
    let (previous, missing_reference, risk_owner) = match step {
        CandidateStep::Freeze => (
            raw.previous_draft,
            "freeze requires previous_draft",
            Some("freeze"),
        ),
        CandidateStep::Revise => (
            raw.previous_frozen,
            "revise requires previous_frozen",
            Some("revise"),
        ),
        CandidateStep::Approve => (raw.frozen_ref, "approve requires frozen_ref", None),
    };
    let previous = previous.ok_or_else(|| AppError::cli("invalid_request", missing_reference))?;
    wire::work_package_spec_ref(&previous)?;
    wire::work_package_spec(&raw.candidate)?;
    if let Some(operation) = risk_owner {
        validate_risk(raw.risk.ok_or_else(|| {
            AppError::cli("invalid_request", format!("{operation} requires risk"))
        })?)?;
        validate_bindings(raw.milestone_bindings.ok_or_else(|| {
            AppError::cli(
                "invalid_request",
                format!("{operation} requires milestone_bindings"),
            )
        })?)?;
    }
    wire::markdown(raw.markdown_body)?;
    Ok(())
}

pub(crate) fn prepare_review_packet_value(
    value: Value,
) -> Result<WorkPackageReviewPacketRequest, AppError> {
    let raw: WorkPackageReviewPacketInput = serde_json::from_value(value)
        .map_err(|error| AppError::cli("invalid_request", error.to_string()))?;
    matrix_request(raw)
}

fn validate_review_refs(
    approved_plan_ref: Option<Value>,
    frozen_ref: Value,
    previous_frozen_ref: Option<Value>,
) -> Result<(), AppError> {
    approved_plan_ref.as_ref().map(wire::plan_ref).transpose()?;
    wire::work_package_spec_ref(&frozen_ref)?;
    previous_frozen_ref
        .as_ref()
        .map(wire::work_package_spec_ref)
        .transpose()?;
    Ok(())
}

fn review_record(raw: ReviewRecordRequest) -> Result<(), AppError> {
    review_claim(raw.schema_version, raw.reviewer, raw.review_source)?;
    validate_common(raw.expected_root, raw.confirmation)?;
    validate_review_refs(
        raw.approved_plan_ref,
        raw.frozen_ref,
        raw.previous_frozen_ref,
    )?;
    validate_findings(raw.packet_index, raw.findings)
}

fn review_correct(raw: ReviewCorrectRequest) -> Result<(), AppError> {
    review_claim(raw.schema_version, raw.reviewer, raw.review_source)?;
    validate_common(raw.expected_root, raw.confirmation)?;
    validate_review_refs(
        raw.approved_plan_ref,
        raw.frozen_ref,
        raw.previous_frozen_ref,
    )?;
    wire::digest(raw.previous_result_root)?;
    wire::text(raw.correction_reason)?;
    validate_findings(raw.packet_index, raw.findings)
}

fn validate_findings(packet_index: usize, findings: Vec<IndexedFinding>) -> Result<(), AppError> {
    u64::try_from(packet_index)
        .map_err(|_| AppError::cli("invalid_request", "packet_index is too large"))?;
    for finding in findings {
        finding.into_indexed()?;
    }
    Ok(())
}

fn validate_risk(input: RiskInput) -> Result<(), AppError> {
    for flag in input.flags {
        risk_flag(&flag)?;
    }
    wire::text(input.rationale)?;
    Ok(())
}

fn validate_bindings(inputs: Vec<BindingInput>) -> Result<(), AppError> {
    for input in inputs {
        for id in input.verification_ids {
            VerificationId::new(id)?;
        }
        wire::digest(input.definition_id)?;
    }
    Ok(())
}

fn present_value<'de, D: serde::Deserializer<'de>>(decoder: D) -> Result<Option<Value>, D::Error> {
    let value = Value::deserialize(decoder)?;
    if value.is_null() {
        return Err(serde::de::Error::custom("modern claim cannot be null"));
    }
    Ok(Some(value))
}

fn preparation_claim(version: u64, value: Option<Value>) -> Result<(), AppError> {
    match (version, value) {
        (1, None) => Ok(()),
        (3, Some(value)) => {
            let claim: crate::review_source::ParticipantSourceClaimV3 =
                serde_json::from_value(value)
                    .map_err(|error| AppError::cli("invalid_request", error.to_string()))?;
            claim.validate_version()?;
            Ok(())
        }
        _ => Err(AppError::cli(
            "invalid_request",
            "WorkPackage preparation version and participant claim must agree",
        )),
    }
}

fn review_claim(
    version: u64,
    reviewer: Option<Value>,
    source: Option<Value>,
) -> Result<(), AppError> {
    match (version, reviewer, source) {
        (1, None, None) => Ok(()),
        (3, Some(reviewer), Some(source)) => {
            let source: crate::review_source::ReviewSourceClaimV3 = serde_json::from_value(source)
                .map_err(|error| AppError::cli("invalid_request", error.to_string()))?;
            if source.schema_version != 3 {
                return Err(AppError::cli(
                    "invalid_request",
                    "WorkPackage review source version must be 3",
                ));
            }
            wire::actor(&reviewer)?;
            Ok(())
        }
        _ => Err(AppError::cli(
            "invalid_request",
            "WorkPackage review version, original reviewer and source must agree",
        )),
    }
}

fn decode<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, AppError> {
    serde_json::from_slice(bytes)
        .map_err(|error| AppError::cli("invalid_request", error.to_string()))
}
