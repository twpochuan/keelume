use keelume_model::{
    ActorRef, PlanRef, Sha256Digest, SourceRef, ValidatedText, WorkPackageSpecRef,
    WorkPackageSpecRevision, canonicalize_json_value_v1,
};
use serde_json::Value;

use crate::error::AppError;

pub fn actor(value: &Value) -> Result<ActorRef, AppError> {
    ActorRef::from_json_v1(&canonicalize_json_value_v1(value)?).map_err(Into::into)
}

pub fn plan_ref(value: &Value) -> Result<PlanRef, AppError> {
    PlanRef::from_json_v1(&canonicalize_json_value_v1(value)?).map_err(Into::into)
}

pub fn work_package_spec_ref(value: &Value) -> Result<WorkPackageSpecRef, AppError> {
    WorkPackageSpecRef::from_json_v1(&canonicalize_json_value_v1(value)?).map_err(Into::into)
}

pub fn source_ref(value: &Value) -> Result<SourceRef, AppError> {
    SourceRef::from_json_v1(&canonicalize_json_value_v1(value)?).map_err(Into::into)
}

pub fn work_package_spec(value: &Value) -> Result<WorkPackageSpecRevision, AppError> {
    WorkPackageSpecRevision::from_json_v1(&canonicalize_json_value_v1(value)?).map_err(Into::into)
}

pub fn digest(value: String) -> Result<Sha256Digest, AppError> {
    Sha256Digest::new(value).map_err(Into::into)
}

pub fn text(value: String) -> Result<ValidatedText, AppError> {
    ValidatedText::new(value).map_err(Into::into)
}

pub fn markdown(mut value: String) -> Result<String, AppError> {
    if value.contains('\0') || value.chars().all(char::is_whitespace) {
        return Err(AppError::cli(
            "invalid_request",
            "Markdown must be non-blank and contain no NUL",
        ));
    }
    if !value.ends_with('\n') {
        value.push('\n');
    }
    Ok(value)
}

/// Versions supported by the historical App request being decoded.
pub(crate) fn require_schema_v1(version: u64) -> Result<(), AppError> {
    if version == 1 {
        Ok(())
    } else {
        Err(AppError::cli("invalid_request", "schema_version must be 1"))
    }
}

pub(crate) fn require_schema_v1_or_v3(version: u64) -> Result<(), AppError> {
    if matches!(version, 1 | 3) {
        Ok(())
    } else {
        Err(AppError::cli(
            "invalid_request",
            "schema_version must be 1 or 3",
        ))
    }
}
