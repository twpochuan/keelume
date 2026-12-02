//! Evidence record decoding and execution without exposing domain or I/O handles.
use crate::{AppOutput, OpenRequest, error::AppError};
use keelume_engine::EvidenceRecordRequestV1 as RecordRequest;
use serde_json::Value;

pub struct EvidenceRecordRequestV1(());

impl EvidenceRecordRequestV1 {
    pub fn from_json_v1(bytes: &[u8]) -> Result<Self, AppError> {
        let mut value: Value = serde_json::from_slice(bytes)
            .map_err(|error| AppError::cli("invalid_request", error.to_string()))?;
        let object = value
            .as_object_mut()
            .ok_or_else(|| AppError::cli("invalid_request", "request must be an object"))?;
        object
            .remove("operation_id")
            .filter(Value::is_string)
            .ok_or_else(|| AppError::cli("invalid_request", "operation_id is required"))?;
        let record: RecordRequest = serde_json::from_value(value)
            .map_err(|error| AppError::cli("invalid_request", error.to_string()))?;
        if record.schema_version != 1 {
            return Err(AppError::cli("invalid_request", "schema_version must be 1"));
        }
        Ok(Self(()))
    }
}

pub fn execute(
    _roots: OpenRequest,
    _request: EvidenceRecordRequestV1,
) -> Result<AppOutput, AppError> {
    Err(AppError::not_yet_migrated(
        "NG-006",
        "evidence/mutation.rs::execute",
    ))
}
