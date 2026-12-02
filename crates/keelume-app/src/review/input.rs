//! Caller-supplied review basis; checked review authority is produced by Engine.
use crate::review_source::ReviewSourceClaimV3;
use crate::{error::AppError, wire};
use keelume_model::{ActorRef, FindingSeverity, PlanRef, ValidatedText};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub(crate) const SUBMISSION_BINDINGS: [&str; 7] = [
    "workspace_binding_digest",
    "candidate_root",
    "participant_basis_root",
    "review_coverage_root",
    "expected_planning_root",
    "expected_review_state_root",
    "predecessor_batch_root",
];

pub(crate) fn current_review_request(
    bytes: &[u8],
) -> Result<keelume_engine::review::PlanReviewRequestV2, AppError> {
    keelume_engine::review::PlanReviewRequestV2::from_json(bytes).map_err(Into::into)
}

pub(crate) struct PlanSubmissionPrepareIdentityV3 {
    pub(crate) generation_id: keelume_model::GenerationId,
    pub(crate) project_id: keelume_model::ProjectId,
    pub(crate) operation_epoch: keelume_model::OperationEpoch,
}

pub(crate) struct PlanSubmissionPrepareInputV1 {
    pub(crate) identity: Option<PlanSubmissionPrepareIdentityV3>,
    pub(crate) operation_id: keelume_model::Sha256Digest,
    pub(crate) candidate_ref: keelume_model::PlanRef,
    pub(crate) packet_root: keelume_model::Sha256Digest,
    pub(crate) request: serde_json::Map<String, Value>,
    pub(crate) bindings: serde_json::Map<String, Value>,
}

fn input_object<'a>(
    value: &'a Value,
    path: &str,
) -> Result<&'a serde_json::Map<String, Value>, AppError> {
    value
        .as_object()
        .ok_or_else(|| AppError::cli("invalid_request", format!("{path} must be an object")))
}

fn exact_fields(
    object: &serde_json::Map<String, Value>,
    fields: &[&str],
    path: &str,
) -> Result<(), AppError> {
    let missing = fields
        .iter()
        .filter(|field| !object.contains_key(**field))
        .map(|field| format!("{path}/{field}"))
        .collect::<Vec<_>>();
    if !missing.is_empty() {
        return Err(AppError::new(
            crate::error::AppErrorSource::Cli,
            "invalid_request",
            serde_json::json!({"missing_fields":missing}),
            "required input fields are absent",
        ));
    }
    if let Some(field) = object
        .keys()
        .find(|field| !fields.contains(&field.as_str()))
    {
        return Err(AppError::cli(
            "invalid_request",
            format!("unknown field {path}/{field}"),
        ));
    }
    Ok(())
}

fn input_string<'a>(value: &'a Value, path: &str) -> Result<&'a str, AppError> {
    value
        .as_str()
        .ok_or_else(|| AppError::cli("invalid_request", format!("{path} must be text")))
}

impl PlanSubmissionPrepareInputV1 {
    pub(crate) fn from_json(bytes: &[u8]) -> Result<Self, AppError> {
        let value = keelume_model::canonical::parse_json_strict(bytes)?;
        let object = input_object(&value, "")?;
        if object.get("protocol").and_then(Value::as_str) != Some(keelume_model::NG_PROTOCOL)
            || !matches!(
                object.get("schema_version").and_then(Value::as_u64),
                Some(3 | 4)
            )
        {
            return Err(AppError::cli(
                "invalid_request",
                "submission-prepare requires keelume/1 schema 3 or 4",
            ));
        }
        let explicit_identity = object["schema_version"] == 3;
        let mut envelope = vec!["protocol", "schema_version", "request", "bindings"];
        if explicit_identity {
            envelope.extend(["generation_id", "project_id"]);
        }
        exact_fields(object, &envelope, "")?;
        let request = input_object(&object["request"], "/request")?;
        let mut fields = vec![
            "operation_id",
            "route",
            "candidate_ref",
            "packet_root",
            "slot",
            "reviewer_reference",
            "courier_reference",
            "verdict",
            "summary",
            "passed_obligations",
            "findings",
            "predecessor_dispositions",
            "supporting_context",
        ];
        if explicit_identity {
            fields.push("operation_epoch");
        }
        if request.get("route").and_then(Value::as_str) == Some("plan_review_correct") {
            fields.extend(["previous_result_root", "correction_reason"]);
        }
        exact_fields(request, &fields, "/request")?;
        if !matches!(
            request["route"].as_str(),
            Some("plan_review_record" | "plan_review_correct")
        ) {
            return Err(AppError::cli(
                "invalid_request",
                "prepare supports only Plan review record/correct",
            ));
        }
        let bindings = input_object(&object["bindings"], "/bindings")?;
        exact_fields(bindings, &SUBMISSION_BINDINGS, "/bindings")?;
        for field in SUBMISSION_BINDINGS {
            if !bindings[field].is_null() {
                keelume_model::Sha256Digest::new(input_string(
                    &bindings[field],
                    &format!("/bindings/{field}"),
                )?)?;
            }
        }
        if request["route"] == "plan_review_correct" {
            keelume_model::Sha256Digest::new(input_string(
                &request["previous_result_root"],
                "/request/previous_result_root",
            )?)?;
            keelume_model::ValidatedText::new(input_string(
                &request["correction_reason"],
                "/request/correction_reason",
            )?)?;
        }
        let identity = if explicit_identity {
            Some(PlanSubmissionPrepareIdentityV3 {
                generation_id: keelume_model::GenerationId::new(input_string(
                    &object["generation_id"],
                    "/generation_id",
                )?)?,
                project_id: keelume_model::ProjectId::new(input_string(
                    &object["project_id"],
                    "/project_id",
                )?)?,
                operation_epoch: keelume_model::OperationEpoch::new(
                    request["operation_epoch"].as_u64().ok_or_else(|| {
                        AppError::cli(
                            "invalid_request",
                            "/request/operation_epoch must be a positive integer",
                        )
                    })?,
                )?,
            })
        } else {
            None
        };
        Ok(Self {
            identity,
            operation_id: keelume_model::Sha256Digest::new(input_string(
                &request["operation_id"],
                "/request/operation_id",
            )?)?,
            candidate_ref: wire::plan_ref(&request["candidate_ref"])?,
            packet_root: keelume_model::Sha256Digest::new(input_string(
                &request["packet_root"],
                "/request/packet_root",
            )?)?,
            request: request.clone(),
            bindings: bindings.clone(),
        })
    }
}

pub(crate) struct DeclaredPlanReadInput {
    pub(crate) generation_id: keelume_model::GenerationId,
    pub(crate) project_id: keelume_model::ProjectId,
    pub(crate) candidate_ref: keelume_model::PlanRef,
    pub(crate) packet_root: Option<keelume_model::Sha256Digest>,
}

impl DeclaredPlanReadInput {
    pub(crate) fn from_json(bytes: &[u8]) -> Result<Self, AppError> {
        let value = keelume_model::canonical::parse_json_strict(bytes)?;
        let object = input_object(&value, "")?;
        let mut fields = vec![
            "protocol",
            "schema_version",
            "generation_id",
            "project_id",
            "candidate_ref",
        ];
        if object.contains_key("packet_root") {
            fields.push("packet_root");
        }
        exact_fields(object, &fields, "")?;
        if object["protocol"] != keelume_model::NG_PROTOCOL
            || object["schema_version"].as_u64() != Some(1)
        {
            return Err(AppError::cli(
                "invalid_request",
                "Plan read requires keelume/1 schema 1",
            ));
        }
        let packet_root = object
            .get("packet_root")
            .map(|value| {
                keelume_model::Sha256Digest::new(input_string(value, "/packet_root")?)
                    .map_err(AppError::from)
            })
            .transpose()?;
        Ok(Self {
            generation_id: keelume_model::GenerationId::new(input_string(
                &object["generation_id"],
                "/generation_id",
            )?)?,
            project_id: keelume_model::ProjectId::new(input_string(
                &object["project_id"],
                "/project_id",
            )?)?,
            candidate_ref: wire::plan_ref(&object["candidate_ref"])?,
            packet_root,
        })
    }
}

/// Transport decoding only. Engine independently verifies the complete request,
/// original metadata, raw digest and every supporting-use binding.
pub(crate) fn original_bytes(request: &Value) -> Result<Vec<Vec<u8>>, AppError> {
    let originals = request
        .get("supporting_originals")
        .and_then(Value::as_array)
        .ok_or_else(|| AppError::cli("invalid_request", "supporting_originals must be an array"))?;
    let mut result = Vec::new();
    result.try_reserve_exact(originals.len()).map_err(|_| {
        AppError::cli(
            "invalid_request",
            "supporting-original list allocation failed",
        )
    })?;
    for original in originals {
        let length = original
            .get("byte_length")
            .and_then(Value::as_u64)
            .ok_or_else(|| AppError::cli("invalid_request", "original byte_length must be u64"))?;
        let length = usize::try_from(length).map_err(|_| {
            AppError::cli("invalid_request", "original byte_length does not fit usize")
        })?;
        let hex_length = length
            .checked_mul(2)
            .ok_or_else(|| AppError::cli("invalid_request", "original hex length overflow"))?;
        let encoded = original
            .get("content_hex")
            .and_then(Value::as_str)
            .ok_or_else(|| AppError::cli("invalid_request", "original content_hex must be text"))?;
        if original.get("encoding").and_then(Value::as_str) != Some("hex")
            || encoded.len() != hex_length
        {
            return Err(AppError::cli(
                "invalid_request",
                "original encoding/length mismatch",
            ));
        }
        let nibble = |byte: u8| match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            _ => None,
        };
        // Validate before allocating, including non-ASCII and uppercase bytes.
        if !encoded.bytes().all(|byte| nibble(byte).is_some()) {
            return Err(AppError::cli(
                "invalid_request",
                "original hex must be lowercase ASCII",
            ));
        }
        let mut raw = Vec::new();
        raw.try_reserve_exact(length)
            .map_err(|_| AppError::cli("invalid_request", "original byte allocation failed"))?;
        for pair in encoded.as_bytes().chunks_exact(2) {
            raw.push(
                (nibble(pair[0]).expect("validated hex") << 4)
                    | nibble(pair[1]).expect("validated hex"),
            );
        }
        use sha2::{Digest, Sha256};
        let declared = original
            .get("content_digest")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                AppError::cli(
                    "invalid_request",
                    "original content_digest must be a SHA256 digest",
                )
            })?;
        let declared = keelume_model::Sha256Digest::new(declared)?;
        if declared.as_str() != format!("sha256:{:x}", Sha256::digest(&raw)) {
            return Err(AppError::cli(
                "invalid_request",
                "original raw SHA256 differs from content_digest",
            ));
        }
        result.push(raw);
    }
    Ok(result)
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PlanIndexedFindingIntentV1 {
    pub obligation_index: u64,
    pub severity: FindingSeverity,
    pub summary: ValidatedText,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PlanPacketDispositionIntentV1 {
    pub packet_index: u64,
    pub reviewer: ActorRef,
    pub findings: Vec<PlanIndexedFindingIntentV1>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<crate::review_source::ReviewSourceClaimV3>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ReviewBasisIntentV1 {
    pub frozen_ref: PlanRef,
    pub results: Vec<PlanPacketDispositionIntentV1>,
    pub previous: Option<Box<ReviewBasisIntentV1>>,
}

// Wire schemas are caller data, not checked owner facts or mutation authority.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PlanIndexedFindingInput {
    pub(crate) obligation_index: usize,
    pub(crate) severity: String,
    pub(crate) summary: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PlanPacketDispositionInput {
    pub(crate) packet_index: usize,
    pub(crate) reviewer: Value,
    pub(crate) findings: Vec<PlanIndexedFindingInput>,
    #[serde(default, deserialize_with = "present_value")]
    pub(crate) source: Option<ReviewSourceClaimV3>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PlanReviewBasisInput {
    pub(crate) frozen_ref: Value,
    pub(crate) results: Vec<PlanPacketDispositionInput>,
    pub(crate) previous: Option<Box<PlanReviewBasisInput>>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PlanReviewPacketInput {
    pub(crate) schema_version: u64,
    pub(crate) frozen_ref: Value,
    pub(crate) previous: Option<Box<PlanReviewBasisInput>>,
    #[serde(default, deserialize_with = "present_value")]
    pub(crate) statement_request: Option<PlanReviewStatementInput>,
}

/// Proposed input only: no native source, admitted result or write authority.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PlanReviewStatementInput {
    pub(crate) transmitter: Value,
    pub(crate) disposition: PlanPacketDispositionInput,
}

// Absence preserves the legacy shape; an explicit null is not absence.
pub(crate) fn present_value<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

impl PlanPacketDispositionInput {
    pub(crate) fn validate_source(&self, modern: bool) -> Result<(), AppError> {
        match (&self.source, modern) {
            (None, false) => Ok(()),
            (Some(source), true) if source.schema_version == 3 => Ok(()),
            _ => Err(AppError::cli(
                "invalid_request",
                "review source must match the explicit request version",
            )),
        }
    }
}

impl PlanReviewBasisInput {
    pub(crate) fn validate_sources(&self, modern: bool) -> Result<(), AppError> {
        for result in &self.results {
            result.validate_source(modern)?;
        }
        if let Some(previous) = &self.previous {
            previous.validate_sources(modern)?;
        }
        Ok(())
    }
}

impl PlanReviewPacketInput {
    pub(crate) fn validate_version(&self) -> Result<(), AppError> {
        if !matches!(self.schema_version, 1 | 3)
            || (self.schema_version == 1 && self.statement_request.is_some())
        {
            return Err(AppError::cli(
                "invalid_request",
                "Plan packet requires explicit schema 1 or 3",
            ));
        }
        if let Some(previous) = &self.previous {
            previous.validate_sources(self.schema_version == 3)?;
        }
        if let Some(statement) = &self.statement_request {
            statement.disposition.validate_source(false)?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WorkPackageReviewPacketInput {
    pub(crate) schema_version: u64,
    pub(crate) approved_plan_ref: Option<Value>,
    pub(crate) frozen_ref: Value,
    pub(crate) previous_frozen_ref: Option<Value>,
    #[serde(default, deserialize_with = "present_value")]
    pub(crate) statement_request: Option<WorkPackageReviewStatementInput>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WorkPackageIndexedFindingInput {
    pub(crate) obligation_index: usize,
    pub(crate) severity: String,
    pub(crate) summary: String,
    pub(crate) required_risk_flags: Vec<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WorkPackageReviewStatementInput {
    pub(crate) reviewer: Value,
    pub(crate) transmitter: Value,
    pub(crate) packet_index: u64,
    pub(crate) findings: Vec<WorkPackageIndexedFindingInput>,
    pub(crate) correction: Option<WorkPackageReviewCorrectionInput>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WorkPackageReviewCorrectionInput {
    pub(crate) previous_result_root: String,
    pub(crate) correction_reason: String,
}

impl WorkPackageReviewPacketInput {
    pub(crate) fn validate_version(&self) -> Result<(), AppError> {
        if !matches!(self.schema_version, 1 | 3)
            || (self.schema_version == 1 && self.statement_request.is_some())
        {
            return Err(AppError::cli(
                "invalid_request",
                "WorkPackage packet requires explicit schema 1 or 3",
            ));
        }
        Ok(())
    }
}

impl WorkPackageIndexedFindingInput {
    pub(crate) fn into_indexed(
        self,
    ) -> Result<keelume_engine::work_package_spec::WorkPackageSpecIndexedFindingV1, AppError> {
        let mut required_risk_flags = self
            .required_risk_flags
            .iter()
            .map(|flag| work_package_risk_flag(flag))
            .collect::<Result<Vec<_>, _>>()?;
        required_risk_flags.sort();
        Ok(
            keelume_engine::work_package_spec::WorkPackageSpecIndexedFindingV1 {
                obligation_index: u64::try_from(self.obligation_index).map_err(|_| {
                    AppError::cli("invalid_request", "obligation_index is too large")
                })?,
                severity: match self.severity.as_str() {
                    "minor" => FindingSeverity::Minor,
                    "major" => FindingSeverity::Major,
                    "blocking" => FindingSeverity::Blocking,
                    _ => return Err(AppError::cli("invalid_request", "unknown finding severity")),
                },
                summary: wire::text(self.summary)?,
                required_risk_flags,
            },
        )
    }
}

pub(crate) fn work_package_risk_flag(
    value: &str,
) -> Result<keelume_engine::WorkPackageSpecRiskFlagV1, AppError> {
    use keelume_engine::WorkPackageSpecRiskFlagV1 as Flag;
    match value {
        "security_integrity" => Ok(Flag::SecurityIntegrity),
        "migration" => Ok(Flag::Migration),
        "authority" => Ok(Flag::Authority),
        "packaging" => Ok(Flag::Packaging),
        "runtime" => Ok(Flag::Runtime),
        "false_green" => Ok(Flag::FalseGreen),
        _ => Err(AppError::cli(
            "invalid_request",
            "unknown WorkPackageSpec risk flag",
        )),
    }
}
