use crate::{CliError, CommandLine, output, request};
use keelume_app::recovery::mutation::{RecoveryMutationV1, RecoverySessionV1};
use serde_json::Value;

pub fn dispatch(command: &CommandLine) -> Result<Value, CliError> {
    if command.action == "runtime-binding" {
        return output::value(keelume_app::recovery::runtime_binding(
            super::project::application_roots(command)?,
            &request::read_bytes(command.request.as_ref())?,
        )?);
    }
    let session = RecoverySessionV1::open(command.project_root()?)?;
    if command.action == "tail-plan" {
        return output::value(session.tail_plan()?);
    }
    let kind = match command.action.as_str() {
        "tail-apply" => RecoveryMutationV1::TailApply,
        "cache-rebuild" => RecoveryMutationV1::CacheRebuild,
        _ => unreachable!("dispatch validated the recovery action"),
    };
    output::value(session.execute(kind, &request::read_bytes(command.request.as_ref())?)?)
}

pub fn retirement(command: &CommandLine) -> Result<Value, CliError> {
    let bytes = request::read_bytes(command.request.as_ref())?;
    output::value(keelume_app::recovery::mutation::retirement(
        super::project::application_roots(command)?,
        &bytes,
    )?)
}
