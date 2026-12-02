use keelume_app::release::ReleaseReadV1;
use keelume_app::release::mutation::ReleaseReconcileRequestV1;
use serde_json::Value;

use crate::{CliError, CommandLine, output, request};

use super::project;

pub fn dispatch(command: &CommandLine) -> Result<Value, CliError> {
    match command.action.as_str() {
        "reconcile" => reconcile(command),
        "reconcile-prepare" => output::value(keelume_app::release::reconcile_preparation_json(
            project::application_roots(command)?,
            &request::read_bytes(command.request.as_ref())?,
        )?),
        "review-confirmation" => output::value(keelume_app::release::review_confirmation_json(
            project::application_roots(command)?,
            &request::read_bytes(command.request.as_ref())?,
        )?),
        "snapshot" | "current" | "history" => read(command),
        _ => unreachable!("dispatch validated the release action"),
    }
}

fn reconcile(command: &CommandLine) -> Result<Value, CliError> {
    let request =
        ReleaseReconcileRequestV1::from_json_v1(&request::read_bytes(command.request.as_ref())?)?;
    output::value(keelume_app::release::mutation::execute(
        project::application_roots(command)?,
        request,
    )?)
}

fn read(command: &CommandLine) -> Result<Value, CliError> {
    if command.action == "history" {
        return output::value(keelume_app::release::current_history_json(
            project::application_roots(command)?,
            &request::read_bytes(command.request.as_ref())?,
        )?);
    }
    if command.request.is_some() {
        return Err(CliError::cli(
            "unexpected_request",
            "this release action does not accept --request",
        ));
    }
    let kind = match command.action.as_str() {
        "snapshot" => ReleaseReadV1::Snapshot,
        "current" => ReleaseReadV1::Current,
        _ => unreachable!("history handled before request rejection"),
    };
    output::value(keelume_app::release::read(
        project::application_roots(command)?,
        kind,
    )?)
}
