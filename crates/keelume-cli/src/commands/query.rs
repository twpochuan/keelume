use keelume_app::query::{QueryRequestV1, QuerySessionV1, ReadQueryV1};
use serde_json::Value;

use crate::{CliError, CommandLine, output, request};

pub fn dispatch(command: &CommandLine) -> Result<Value, CliError> {
    // Preserve the prior open-before-request-read/validation order.
    let roots = keelume_app::OpenRequest {
        canonical_root: command.project_root()?.to_path_buf(),
        implementation_root: command.implementation_root()?.to_path_buf(),
    };
    if command.action == "retirement-preview" {
        return output::value(keelume_app::retention::preview_json(
            roots,
            &request::read_bytes(command.request.as_ref())?,
        )?);
    }
    if command.action == "pending" {
        return output::value(keelume_app::query::pending_json(
            roots,
            &request::read_bytes(command.request.as_ref())?,
        )?);
    }
    if command.action == "operation" {
        return output::value(keelume_app::planning::api::query_operation_json(
            roots,
            &request::read_bytes(command.request.as_ref())?,
        )?);
    }
    if let Some(kind) = match command.action.as_str() {
        "plan" => Some("plan"),
        "work-package" => Some("work_package"),
        _ => None,
    } {
        return output::value(keelume_app::query::current_owner_json(
            roots,
            kind,
            &request::read_bytes(command.request.as_ref())?,
        )?);
    }
    if command.action == "history" {
        return output::value(keelume_app::query::history_json(
            roots,
            &request::read_bytes(command.request.as_ref())?,
        )?);
    }
    match command.action.as_str() {
        "active" => {
            let session = QuerySessionV1::open_active(roots)?;
            if command.request.is_some() {
                return Err(CliError::cli(
                    "unexpected_request",
                    "this query action does not accept --request",
                ));
            }
            output::value(session.execute(QueryRequestV1::read(ReadQueryV1::Active))?)
        }
        _ => unreachable!("dispatch validated the query action"),
    }
}
