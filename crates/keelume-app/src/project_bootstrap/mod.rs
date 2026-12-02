pub(crate) mod read;
mod service;

use keelume_engine::{BootstrapInitRequest, ProjectBootstrapErrorCodeV1, ProjectBootstrapErrorV1};
use serde_json::Value;

use crate::{
    AppOutput, OpenRequest, binding,
    error::{AppError, AppErrorSource},
};

/// App-owned typed consumer input. Decoding does not create a bootstrap receipt.
#[derive(Clone, Debug)]
pub struct BootstrapRequest(BootstrapInitRequest);

impl BootstrapRequest {
    pub fn from_json(bytes: &[u8]) -> Result<Self, AppError> {
        BootstrapInitRequest::from_json(bytes)
            .map(Self)
            .map_err(bootstrap_error)
    }
}

pub fn initialize(roots: OpenRequest, request: BootstrapRequest) -> Result<AppOutput, AppError> {
    let request = request.0;
    let authority = binding::bind(request.project().id.clone(), &roots)?;
    let operation = request.operation_id().as_str().to_owned();
    let receipt = service::execute(&authority, request).map_err(|error| {
        let error = match error {
            crate::error::OwnerMutationError::Rejected(error) => bootstrap_error(error),
            other => other.into_app(),
        };
        error
            .with_operation(operation)
            .with_stage("project_bootstrap")
    })?;
    let value = serde_json::to_value(receipt).map_err(|error| {
        AppError::new(
            AppErrorSource::Cli,
            "output_encoding",
            Value::Null,
            error.to_string(),
        )
    })?;
    Ok(AppOutput::new(value))
}

/// Decode an exact retirement declaration and use the common transaction coordinator.
pub fn retire(roots: OpenRequest, bytes: &[u8]) -> Result<AppOutput, AppError> {
    crate::mutation::execute_current_plan(
        roots,
        crate::mutation::CurrentPlanMutationRequestV2::Retirement(
            keelume_engine::project_bootstrap::BootstrapRetirementRequestV1::from_json(bytes)?,
        ),
    )
}

/// Query the complete original init request without a writer or durability repair.
pub fn query_operation(
    roots: OpenRequest,
    request: BootstrapRequest,
) -> Result<AppOutput, AppError> {
    read::query_operation(roots, request.0)
}

pub(crate) fn status(roots: OpenRequest) -> Result<AppOutput, AppError> {
    read::status(roots)
}

fn bootstrap_error(error: ProjectBootstrapErrorV1) -> AppError {
    let source = match error.code {
        ProjectBootstrapErrorCodeV1::InvalidRequest => AppErrorSource::Cli,
        ProjectBootstrapErrorCodeV1::GitAuthority => AppErrorSource::Git,
        ProjectBootstrapErrorCodeV1::Store => AppErrorSource::Store,
        _ => AppErrorSource::Engine,
    };
    AppError::new(source, error.code.as_str(), Value::Null, error.detail)
}

#[cfg(test)]
#[path = "tests/project_bootstrap_contract.rs"]
mod contract;
#[cfg(test)]
#[path = "tests/project_bootstrap_negative_contract.rs"]
mod negative_contract;
#[cfg(test)]
#[path = "tests/project_bootstrap_recovery_contract.rs"]
mod recovery_contract;
#[cfg(test)]
#[path = "tests/support.rs"]
mod test_support;
#[cfg(test)]
#[path = "tests/project_bootstrap_workspace_contract.rs"]
mod workspace_contract;

/// Read only the default-preference stage named by the complete original init request.
pub fn inspect_defaults(
    roots: OpenRequest,
    request: BootstrapRequest,
) -> Result<AppOutput, AppError> {
    service::inspect_default_preferences(roots, request.0)
}

#[derive(Debug)]
pub struct DefaultsDiscardRequestV1 {
    original: BootstrapInitRequest,
    observed_binding: keelume_model::Sha256Digest,
}

impl DefaultsDiscardRequestV1 {
    pub fn from_json_v1(bytes: &[u8]) -> Result<Self, AppError> {
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            protocol: String,
            schema_version: u64,
            original_request: Value,
            observed_binding: String,
        }
        let raw: Wire = serde_json::from_value(keelume_model::canonical::parse_json_strict(bytes)?)
            .map_err(|error| AppError::cli("invalid_request", error.to_string()))?;
        if raw.protocol != keelume_model::NG_PROTOCOL || raw.schema_version != 1 {
            return Err(AppError::cli(
                "invalid_request",
                "defaults discard requires keelume/1 schema_version 1",
            ));
        }
        let original = BootstrapInitRequest::from_json(
            &keelume_model::canonicalize_json_value_v1(&raw.original_request)?,
        )?;
        Ok(Self {
            original,
            observed_binding: keelume_model::Sha256Digest::new(raw.observed_binding)?,
        })
    }
}

/// Explicit bounded cleanup; it never retries initialization or rebuilds preferences.
pub fn discard_defaults(
    roots: OpenRequest,
    request: DefaultsDiscardRequestV1,
) -> Result<AppOutput, AppError> {
    service::discard_default_preferences(roots, request.original, request.observed_binding)
}
