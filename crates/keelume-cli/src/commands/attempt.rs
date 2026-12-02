use super::project;
use crate::{CliError, CommandLine, output, request};
use serde_json::Value;

pub fn dispatch(command: &CommandLine) -> Result<Value, CliError> {
    match command.action.as_str() {
        "resume-prepare" => output::value(keelume_app::attempt::mutation::resume_prepare(
            project::application_roots(command)?,
            &request::read_bytes(command.request.as_ref())?,
        )?),
        "start-prepare" | "checkpoint-prepare" | "submit-prepare" | "abort-prepare" => {
            output::value(keelume_app::attempt::mutation::operation_prepare(
                project::application_roots(command)?,
                command
                    .action
                    .strip_suffix("-prepare")
                    .expect("matched preparation route"),
                &request::read_bytes(command.request.as_ref())?,
            )?)
        }
        "save-prepare" => output::value(keelume_app::attempt::mutation::save_prepare(
            project::application_roots(command)?,
            &request::read_bytes(command.request.as_ref())?,
        )?),
        "continuation-prepare" => {
            output::value(keelume_app::attempt::mutation::continuation_prepare(
                project::application_roots(command)?,
                &request::read_bytes(command.request.as_ref())?,
            )?)
        }
        "current" => output::value(keelume_app::query::current_owner_json(
            project::application_roots(command)?,
            "attempt",
            &request::read_bytes(command.request.as_ref())?,
        )?),
        "history" => output::value(keelume_app::query::owner_history_json(
            project::application_roots(command)?,
            "attempt",
            &request::read_bytes(command.request.as_ref())?,
        )?),
        "start" | "checkpoint" | "submit" | "review" | "resume" | "abort" | "continue"
        | "recover" | "save" => mutate(command),
        _ => unreachable!("dispatch validated the attempt action"),
    }
}
fn mutate(command: &CommandLine) -> Result<Value, CliError> {
    output::value(keelume_app::attempt::mutation::execute_current_json(
        project::application_roots(command)?,
        &command.action,
        &request::read_bytes(command.request.as_ref())?,
    )?)
}
