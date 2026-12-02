use crate::{CliError, CommandLine, output, request};
use keelume_app::workspace_edit::{
    WorkspaceDiscardRequestV1, WorkspaceEditRequestV1, WorkspaceReadRequestV1,
};
use serde_json::Value;

pub fn dispatch(command: &CommandLine) -> Result<Value, CliError> {
    let roots = super::project::application_roots(command)?;
    let bytes = request::read_bytes(command.request.as_ref())?;
    let result = match command.action.as_str() {
        "issue-lease" => keelume_app::workspace_edit::issue_lease(roots, &bytes),
        "tool-directories" => {
            keelume_app::project_preferences::worktree_tool_directories(roots, &bytes)
        }
        "check" => {
            keelume_app::workspace_edit::check(roots, WorkspaceEditRequestV1::from_json_v1(&bytes)?)
        }
        "edit" => {
            keelume_app::workspace_edit::edit(roots, WorkspaceEditRequestV1::from_json_v1(&bytes)?)
        }
        "read" => {
            keelume_app::workspace_edit::read(roots, WorkspaceReadRequestV1::from_json_v1(&bytes)?)
        }
        "inspect" => keelume_app::workspace_edit::inspect(
            roots,
            WorkspaceEditRequestV1::from_json_v1(&bytes)?,
        ),
        "discard" => keelume_app::workspace_edit::discard(
            roots,
            WorkspaceDiscardRequestV1::from_json_v1(&bytes)?,
        ),
        _ => unreachable!("dispatch validated workspace action"),
    }?;
    output::value(result)
}
