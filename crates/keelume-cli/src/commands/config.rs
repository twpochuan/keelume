use crate::{CliError, CommandLine, output, request};
use serde_json::Value;

pub fn dispatch(command: &CommandLine) -> Result<Value, CliError> {
    let bytes = request::read_bytes(command.request.as_ref())?;
    output::value(keelume_app::project::config_show_request(None, &bytes)?)
}
