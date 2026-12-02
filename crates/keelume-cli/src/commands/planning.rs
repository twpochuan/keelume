use keelume_app::planning::api::{PlanningActionV1, PlanningRequestV1};
use serde_json::Value;

use crate::{CliError, CommandLine, output, request};

use super::project;

pub fn dispatch(command: &CommandLine) -> Result<Value, CliError> {
    if command.group == "issue"
        && matches!(command.action.as_str(), "record-prepare" | "change-prepare")
    {
        return output::value(keelume_app::planning::api::issue_prepare_json(
            project::application_roots(command)?,
            command
                .action
                .strip_suffix("-prepare")
                .expect("matched Issue preparation"),
            &request::read_bytes(command.request.as_ref())?,
        )?);
    }
    let action = match (command.group.as_str(), command.action.as_str()) {
        ("draft", "plan-save") => PlanningActionV1::SavePlan,
        ("plan", "candidate-prepare") => PlanningActionV1::CandidatePrepare,
        ("plan", "freeze") => PlanningActionV1::Freeze,
        ("plan", "review-packet") => PlanningActionV1::ReviewPacket,
        ("plan", "review-record") => PlanningActionV1::ReviewRecord,
        ("plan", "review-correct") => PlanningActionV1::ReviewCorrect,
        ("plan", "submission-prepare") => PlanningActionV1::SubmissionPrepare,
        ("plan", "readiness") => PlanningActionV1::Readiness,
        ("plan", "revise") => PlanningActionV1::Revise,
        ("plan", "approve") => PlanningActionV1::Approve,
        ("plan", "select") => PlanningActionV1::Select,
        ("plan", "approval-prepare") => PlanningActionV1::ApprovalPrepare,
        ("plan", "selection-prepare") => PlanningActionV1::SelectionPrepare,
        ("plan", "commitment-prepare") => PlanningActionV1::CommitmentPrepare,
        ("issue", "record") => PlanningActionV1::IssueRecord,
        ("issue", "change") => PlanningActionV1::IssueChange,
        ("issue", "decision-prepare") => PlanningActionV1::IssueDecisionPrepare,
        ("issue", "current") => PlanningActionV1::IssueCurrent,
        ("issue", "list") => PlanningActionV1::IssueList,
        ("issue", "history") => PlanningActionV1::IssueHistory,
        _ => unreachable!("dispatch validated the planning action"),
    };
    let bytes = request::read_bytes(command.request.as_ref())?;
    let request = PlanningRequestV1::from_json_v1(action, &bytes)?;
    output::value(keelume_app::planning::api::execute(
        project::application_roots(command)?,
        request,
    )?)
}
