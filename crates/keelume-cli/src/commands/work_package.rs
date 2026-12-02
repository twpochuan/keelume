use super::project;
use crate::{CliError, CommandLine, output, request};
use serde_json::Value;

pub fn dispatch(command: &CommandLine) -> Result<Value, CliError> {
    output::value(keelume_app::work_package_spec::live::execute_json(
        project::application_roots(command)?,
        &command.action,
        &request::read_bytes(command.request.as_ref())?,
    )?)
}
