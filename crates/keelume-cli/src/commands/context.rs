use keelume_app::context::{ContextActionV1, ContextRequestV1};
use serde_json::Value;

use crate::{CliError, CommandLine, output, request};

use super::project;

pub fn dispatch(command: &CommandLine) -> Result<Value, CliError> {
    if command.action == "display" {
        return display(command);
    }
    let action = match command.action.as_str() {
        "capsule" => ContextActionV1::Capsule,
        "section" => ContextActionV1::Section,
        "execution-handoff" => ContextActionV1::ExecutionHandoff,
        "review-handoff" => ContextActionV1::ReviewHandoff,
        _ => unreachable!("dispatch validated the context action"),
    };
    let bytes = request::read_bytes(command.request.as_ref())?;
    let request = ContextRequestV1::from_json_v1(action, &bytes)?;
    output::value(keelume_app::context::execute(
        project::application_roots(command)?,
        request,
    )?)
}

// Host input transport only. The App presents these supplied bytes without
// opening a project or treating the retained response as authority.
fn display(command: &CommandLine) -> Result<Value, CliError> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    if command.options.project_root.is_some() || command.options.implementation_root.is_some() {
        return Err(CliError::cli(
            "unexpected_root",
            "context display reads a saved observation, not a project root",
        ));
    }
    let bytes = request::read_bytes(command.request.as_ref())?;
    let input = keelume_app::output::SavedObservationDisplayRequestV1::from_json_v1(&bytes)?;
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(input.observation_file())
        .map_err(|error| CliError::io(error, "open saved observation"))?;
    if !file
        .metadata()
        .map_err(|error| CliError::io(error, "inspect saved observation"))?
        .is_file()
    {
        return Err(CliError::cli(
            "invalid_observation_file",
            "the saved observation must be a regular file",
        ));
    }
    let mut original = Vec::new();
    file.read_to_end(&mut original)
        .map_err(|error| CliError::io(error, "read saved observation"))?;
    output::value(keelume_app::output::display_observation_v1(
        input, &original,
    )?)
}
