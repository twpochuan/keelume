use serde_json::Value;

use crate::{CliError, CommandLine, output, request};

pub fn initialize(command: &CommandLine) -> Result<Value, CliError> {
    let project_root = command.project_root()?;
    let implementation_root = command.implementation_root()?;
    let bytes = request::read_bytes(command.request.as_ref())?;
    let request = keelume_app::project_bootstrap::BootstrapRequest::from_json(&bytes)?;
    output::value(keelume_app::project_bootstrap::initialize(
        keelume_app::OpenRequest {
            canonical_root: project_root.to_path_buf(),
            implementation_root: implementation_root.to_path_buf(),
        },
        request,
    )?)
}

pub fn validate(command: &CommandLine) -> Result<Value, CliError> {
    output::value(keelume_app::project::validate(application_roots(command)?)?)
}

pub fn status(command: &CommandLine) -> Result<Value, CliError> {
    output::value(keelume_app::project::status(application_roots(command)?)?)
}

pub(crate) fn application_roots(
    command: &CommandLine,
) -> Result<keelume_app::OpenRequest, CliError> {
    Ok(keelume_app::OpenRequest {
        canonical_root: command.project_root()?.to_path_buf(),
        implementation_root: command.implementation_root()?.to_path_buf(),
    })
}

pub fn doctor(command: &CommandLine) -> Result<Value, CliError> {
    let root = command.project_root()?;
    output::value(keelume_app::recovery::inspect(root)?)
}

pub fn retire(command: &CommandLine) -> Result<Value, CliError> {
    let bytes = request::read_bytes(command.request.as_ref())?;
    output::value(keelume_app::project_bootstrap::retire(
        application_roots(command)?,
        &bytes,
    )?)
}

pub fn defaults(command: &CommandLine) -> Result<Value, CliError> {
    let roots = application_roots(command)?;
    let bytes = request::read_bytes(command.request.as_ref())?;
    let result = match command.action.as_str() {
        "defaults-inspect" => keelume_app::project_bootstrap::inspect_defaults(
            roots,
            keelume_app::project_bootstrap::BootstrapRequest::from_json(&bytes)?,
        ),
        "defaults-discard" => keelume_app::project_bootstrap::discard_defaults(
            roots,
            keelume_app::project_bootstrap::DefaultsDiscardRequestV1::from_json_v1(&bytes)?,
        ),
        _ => unreachable!("dispatch validated the defaults action"),
    }?;
    output::value(result)
}

pub fn privacy(command: &CommandLine) -> Result<Value, CliError> {
    let bytes = request::read_bytes(command.request.as_ref())?;
    output::value(keelume_app::project::privacy(
        application_roots(command)?,
        &bytes,
    )?)
}
