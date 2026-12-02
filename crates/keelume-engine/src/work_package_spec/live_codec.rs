//! Shared primitives for the WorkPackage owner's finite strict wire formats.
use super::{WorkPackageSpecErrorCodeV1 as Code, WorkPackageSpecErrorV1 as Error};
use keelume_model::canonical::CanonicalPayload;
use keelume_model::{DeclaredRef, Sha256Digest, ValidatedText};
use serde_json::{Map, Value};
fn invalid(detail: impl Into<String>) -> Error {
    Error::live(Code::InvalidRequest, detail)
}
pub(super) fn bytes(value: &Value) -> Result<Vec<u8>, Error> {
    keelume_model::canonicalize_json_value_v1(value)
        .map(|bytes| {
            #[cfg(test)]
            super::live_policy::observe_work_package_canonical(bytes.len());
            bytes
        })
        .map_err(|e| invalid(e.to_string()))
}
pub(super) fn payload(value: &Value) -> Result<CanonicalPayload, Error> {
    CanonicalPayload::from_value(value.clone()).map_err(|e| invalid(e.to_string()))
}

pub(super) fn object<'a>(value: &'a Value, keys: &[&str]) -> Result<&'a Map<String, Value>, Error> {
    let map = value
        .as_object()
        .ok_or_else(|| invalid("expected object"))?;
    if map.len() != keys.len() || keys.iter().any(|key| !map.contains_key(*key)) {
        return Err(invalid("missing or unknown WorkPackage request field"));
    }
    Ok(map)
}
pub(super) fn string(value: &Value) -> Result<&str, Error> {
    value.as_str().ok_or_else(|| invalid("expected string"))
}
pub(super) fn array(value: &Value) -> Result<&[Value], Error> {
    value
        .as_array()
        .map(Vec::as_slice)
        .ok_or_else(|| invalid("expected array"))
}
pub(super) fn digest(value: &Value) -> Result<Sha256Digest, Error> {
    Sha256Digest::new(string(value)?).map_err(|e| invalid(e.to_string()))
}
pub(super) fn text(value: &Value) -> Result<ValidatedText, Error> {
    ValidatedText::new(string(value)?).map_err(|e| invalid(e.to_string()))
}
pub(super) fn reference(value: &Value) -> Result<DeclaredRef, Error> {
    DeclaredRef::new(string(value)?).map_err(|e| invalid(e.to_string()))
}
pub(super) fn number(value: &Value) -> Result<u64, Error> {
    value
        .as_u64()
        .ok_or_else(|| invalid("expected unsigned integer"))
}
pub(super) fn operation_epoch(value: &Value) -> Result<keelume_model::OperationEpoch, Error> {
    keelume_model::OperationEpoch::new(number(value)?).map_err(|error| invalid(error.to_string()))
}
pub(super) fn risk_flag(
    value: &serde_json::Value,
) -> Result<super::WorkPackageSpecRiskFlagV1, super::WorkPackageSpecErrorV1> {
    use super::WorkPackageSpecRiskFlagV1 as Flag;
    Ok(match string(value)? {
        "security_integrity" => Flag::SecurityIntegrity,
        "migration" => Flag::Migration,
        "authority" => Flag::Authority,
        "packaging" => Flag::Packaging,
        "runtime" => Flag::Runtime,
        "false_green" => Flag::FalseGreen,
        _ => {
            return Err(super::WorkPackageSpecErrorV1::live(
                super::WorkPackageSpecErrorCodeV1::InvalidRequest,
                "unknown WorkPackage risk flag",
            ));
        }
    })
}

pub(super) fn coordinate(
    value: &Value,
) -> Result<super::live::WorkPackageCurrentCoordinateV2, Error> {
    let row = object(value, &["operation_epoch", "operation_id", "sequence"])?;
    let sequence = number(&row["sequence"])?;
    if sequence < 2 {
        return Err(invalid(
            "WorkPackage coordinate must identify a non-genesis event",
        ));
    }
    Ok(super::live::WorkPackageCurrentCoordinateV2 {
        operation_epoch: operation_epoch(&row["operation_epoch"])?,
        operation_id: digest(&row["operation_id"])?,
        sequence,
    })
}
pub(super) fn risk(value: &Value) -> Result<super::WorkPackageSpecRiskDeclarationV1, Error> {
    let row = object(value, &["flags", "rationale"])?;
    let flags = array(&row["flags"])?
        .iter()
        .map(risk_flag)
        .collect::<Result<Vec<_>, _>>()?;
    if flags
        .iter()
        .collect::<std::collections::BTreeSet<_>>()
        .len()
        != flags.len()
    {
        return Err(invalid("duplicate WorkPackage risk flag"));
    }
    Ok(super::WorkPackageSpecRiskDeclarationV1 {
        flags,
        rationale: text(&row["rationale"])?,
    })
}
pub(super) fn bindings(
    value: &Value,
) -> Result<Vec<super::MilestoneVerificationBindingDraftV1>, Error> {
    array(value)?
        .iter()
        .map(|value| {
            let row = object(value, &["definition_id", "verification_ids"])?;
            Ok(super::MilestoneVerificationBindingDraftV1 {
                definition_id: digest(&row["definition_id"])?,
                verification_ids: array(&row["verification_ids"])?
                    .iter()
                    .map(|value| {
                        keelume_model::VerificationId::new(string(value)?)
                            .map_err(|error| invalid(error.to_string()))
                    })
                    .collect::<Result<Vec<_>, _>>()?,
            })
        })
        .collect()
}
