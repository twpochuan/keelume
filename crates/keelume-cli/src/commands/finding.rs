use super::project;
use crate::{CliError, CommandLine, output, request};
use keelume_app::finding::api::{FindingActionV1, FindingRequestV1};
use serde_json::Value;

pub fn dispatch(command: &CommandLine) -> Result<Value, CliError> {
    if command.action == "record-prepare" {
        return output::value(keelume_app::finding::api::record_prepare_json(
            project::application_roots(command)?,
            &request::read_bytes(command.request.as_ref())?,
        )?);
    }
    if command.action == "query" {
        return output::value(keelume_app::finding::api::query_current_json(
            project::application_roots(command)?,
            &request::read_bytes(command.request.as_ref())?,
        )?);
    }
    if command.action == "current" {
        return output::value(keelume_app::query::current_owner_json(
            project::application_roots(command)?,
            "finding",
            &request::read_bytes(command.request.as_ref())?,
        )?);
    }
    if command.action == "history" {
        return output::value(keelume_app::query::owner_history_json(
            project::application_roots(command)?,
            "finding",
            &request::read_bytes(command.request.as_ref())?,
        )?);
    }
    if command.action == "record" {
        return output::value(keelume_app::finding::api::record_current_json(
            project::application_roots(command)?,
            &request::read_bytes(command.request.as_ref())?,
        )?);
    }
    let action = match command.action.as_str() {
        "disposition" => FindingActionV1::Disposition,
        "close-by-human" => FindingActionV1::CloseByHuman,
        "reopen-by-human" => FindingActionV1::ReopenByHuman,
        "link-corrective" => FindingActionV1::LinkCorrective,
        "resolve" => FindingActionV1::Resolve,
        _ => unreachable!("dispatch validated the finding action"),
    };
    let request =
        FindingRequestV1::from_json_v1(action, &request::read_bytes(command.request.as_ref())?)?;
    output::value(keelume_app::finding::api::execute(
        project::application_roots(command)?,
        request,
    )?)
}
