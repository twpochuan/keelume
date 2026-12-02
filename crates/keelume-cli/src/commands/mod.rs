mod attempt;
mod config;
mod context;
mod evidence;
mod finding;
mod materials;
mod planning;
mod project;
mod query;
mod recovery;
mod release;
mod work_package;
mod workspace;

use serde_json::Value;

use crate::{
    CliError, CommandLine,
    args::HelpTarget,
    output::{GLOBAL_OPTIONS, HelpPage},
};

#[derive(Clone, Copy)]
enum Arguments {
    Project,
    ProjectRequest,
    OptionalProjectRequest,
    LocalRequest,
}

struct Group {
    names: &'static [&'static str],
    summary: &'static str,
    actions: &'static [Action],
}

struct Action {
    name: &'static str,
    summary: &'static str,
    arguments: Arguments,
}

// Each entry contributes both a direct dispatch arm and its help text.
// Listing a command never calls its handler or acquires application resources.
macro_rules! public_commands {
    ($(
        $($group:literal)|+ => $purpose:literal {
            $(($arguments:ident, $handler:path) {
                $($action:literal => $summary:literal),+ $(,)?
            })+
        }
    )+) => {
        const GROUPS: &[Group] = &[$(Group {
            names: &[$($group),+],
            summary: $purpose,
            actions: &[$($(Action {
                name: $action,
                summary: $summary,
                arguments: Arguments::$arguments,
            },)+)+],
        },)+];

        pub fn dispatch(command: &CommandLine) -> Result<Value, CliError> {
            // Closed public surface: every unavailable command stops before request
            // file I/O, source/writer acquisition, installation or runtime publication.
            match command.group.as_str() {
                $($($group)|+ => match command.action.as_str() {
                    $($($action)|+ => $handler(command),)+
                    _ => Err(unavailable(&command.group, &command.action)),
                },)+
                _ => Err(unavailable(&command.group, &command.action)),
            }
        }
    };
}

public_commands! {
    "init" => "Initialize a Project." {
        (ProjectRequest, project::initialize) {
            "project" => "Create a Project generation from a bootstrap request.",
        }
    }
    "project" => "Manage Project defaults, privacy and retirement." {
        (ProjectRequest, project::privacy) {
            "privacy" => "Open a private Project, save a decision, or deliver selected source and excerpts.",
        }
        (ProjectRequest, project::retire) {
            "retire" => "Apply a prepared Project retirement request.",
        }
        (ProjectRequest, project::defaults) {
            "defaults-inspect" => "Inspect bootstrap defaults for the supplied request.",
            "defaults-discard" => "Discard the specified bootstrap defaults.",
        }
    }
    "validate" => "Check Project invariants." {
        (Project, project::validate) {
            "project" => "Validate the current Project and its workspace binding.",
        }
    }
    "status" => "Inspect the current Project." {
        (Project, project::status) {
            "project" => "Show the current Project status and selected Plan.",
        }
    }
    "doctor" => "Inspect Project recovery state." {
        (Project, project::doctor) {
            "project" => "Inspect the Project for recovery conditions.",
            "tail" => "Inspect the Project event tail for recovery conditions.",
        }
    }
    "recover" => "Plan or apply Project recovery." {
        (ProjectRequest, recovery::retirement) {
            "retirement" => "Recover the specified retirement operation.",
        }
        (Project, recovery::dispatch) {
            "tail-plan" => "Inspect the event tail and produce its recovery plan.",
        }
        (ProjectRequest, recovery::dispatch) {
            "runtime-binding" => "Inspect or confirm a revoked canonical runtime after a local remount.",
            "tail-apply" => "Apply a prepared event-tail recovery request.",
            "cache-rebuild" => "Rebuild the cache using a recovery request.",
        }
    }
    "draft" => "Save a Plan draft." {
        (ProjectRequest, planning::dispatch) {
            "plan-save" => "Save the supplied Plan draft.",
        }
    }
    "plan" => "Prepare, review, approve and select Plans." {
        (ProjectRequest, planning::dispatch) {
            "candidate-prepare" => "Prepare a Plan candidate request.",
            "freeze" => "Freeze a Plan revision for review.",
            "revise" => "Prepare a new Plan revision from an existing one.",
            "review-packet" => "Read the fixed Plan review packet.",
            "review-record" => "Record an independent Plan review.",
            "review-correct" => "Correct a recorded Plan review.",
            "submission-prepare" => "Prepare a Plan review submission.",
            "readiness" => "Inspect review readiness for a Plan.",
            "approve" => "Record approval of a Plan.",
            "select" => "Select an approved Plan.",
            "approval-prepare" => "Prepare a Plan approval request.",
            "selection-prepare" => "Prepare a Plan selection request.",
            "commitment-prepare" => "Prepare a Plan commitment.",
        }
    }
    "issue" => "Record, decide and inspect Issues." {
        (ProjectRequest, planning::dispatch) {
            "record" => "Record an Issue.",
            "change" => "Apply an Issue change.",
            "record-prepare" => "Prepare an Issue record request.",
            "change-prepare" => "Prepare an Issue change request.",
            "decision-prepare" => "Prepare an Issue decision.",
            "current" => "Read the current state of one Issue.",
            "list" => "List Issues for the supplied selector.",
            "history" => "Read the history of an Issue.",
        }
    }
    "work-package" => "Define, revise and review WorkPackages." {
        (ProjectRequest, work_package::dispatch) {
            "save" => "Save a WorkPackage draft.",
            "freeze" => "Freeze a WorkPackage revision for review.",
            "revise" => "Create a revised WorkPackage draft.",
            "revise-frozen" => "Revise a frozen WorkPackage.",
            "approve" => "Record approval of a WorkPackage.",
            "preparation-context" => "Read the context for WorkPackage preparation.",
            "review-packet" => "Read the WorkPackage review packet.",
            "review-record" => "Record a WorkPackage review.",
            "review-correct" => "Correct a recorded WorkPackage review.",
            "submission-prepare" => "Prepare a WorkPackage review submission.",
            "commitment-prepare" => "Prepare a WorkPackage commitment.",
            "candidate-prepare" => "Prepare a WorkPackage candidate request.",
            "approval-prepare" => "Prepare a WorkPackage approval request.",
            "rebase-prepare" => "Prepare to rebase WorkPackage responsibilities.",
            "readiness" => "Inspect the readiness of a WorkPackage.",
        }
    }
    "attempt" => "Execute and inspect WorkPackage Attempts." {
        (ProjectRequest, attempt::dispatch) {
            "start" => "Start an Attempt on a WorkPackage.",
            "checkpoint" => "Record a checkpoint for the active Attempt.",
            "submit" => "Submit the Attempt for review.",
            "review" => "Record an implementation review.",
            "resume" => "Resume an Attempt after a review or interruption.",
            "abort" => "Abort an Attempt.",
            "recover" => "Recover the specified Attempt.",
            "current" => "Read the current state of an Attempt.",
            "history" => "Read the history of an Attempt.",
            "resume-prepare" => "Prepare an Attempt resume request.",
            "start-prepare" => "Prepare an Attempt start request.",
            "checkpoint-prepare" => "Prepare an Attempt checkpoint request.",
            "submit-prepare" => "Prepare an Attempt submission request.",
            "abort-prepare" => "Prepare an Attempt abort request.",
            "save-prepare" => "Prepare an Attempt save request.",
            "save" => "Save the current work for an Attempt.",
            "continuation-prepare" => "Prepare to continue saved Attempt work.",
            "continue" => "Continue a saved Attempt.",
        }
    }
    "finding" => "Record and resolve Findings." {
        (ProjectRequest, finding::dispatch) {
            "record" => "Record a Finding.",
            "record-prepare" => "Prepare a Finding record request.",
            "current" => "Read the current state of a Finding.",
            "history" => "Read the history of a Finding.",
            "disposition" => "Set the disposition of a Finding.",
            "link-corrective" => "Link a Finding to corrective work.",
            "resolve" => "Record the resolution of a Finding.",
            "query" => "Query Findings with the supplied selector.",
            "close-by-human" => "Record a human decision to close a Finding.",
            "reopen-by-human" => "Record a human decision to reopen a Finding.",
        }
    }
    "evidence" => "Prepare and run verification and inspect its Evidence." {
        (ProjectRequest, evidence::dispatch) {
            "run" => "Run the specified controlled verification.",
            "verification-plan" => "Prepare the verification run.",
            "manifest-materialize" => "Materialize the verification manifest.",
        }
        (Project, evidence::dispatch) {
            "current" => "Read current verification Evidence.",
        }
    }
    "release" => "Inspect and reconcile Release state." {
        (Project, release::dispatch) {
            "snapshot" => "Read the current Release snapshot.",
            "current" => "Read current Release state.",
        }
        (ProjectRequest, release::dispatch) {
            "history" => "Read Release history.",
            "review-confirmation" => "Prepare a Release review confirmation.",
            "reconcile-prepare" => "Prepare a Release reconciliation request.",
            "reconcile" => "Record a Release reconciliation.",
        }
    }
    "materials" => "Read, write and recover Project materials." {
        (ProjectRequest, materials::dispatch) {
            "permission" => "Authorize, inspect or withdraw a local material permission.",
            "write" => "Publish a prepared material in its Project and implementation worktree.",
        }
        (OptionalProjectRequest, materials::dispatch) {
            "read" => "Read the selected Project material or a retained root- and content-bound original.",
            "inspect" => "Inspect an ordinary publication or the exact original in its compatible installation.",
        }
        (LocalRequest, materials::dispatch) {
            "discard" => "Discard only a previously inspected operation at its original compatible installation.",
        }
        (ProjectRequest, materials::dispatch) {
            "work-prepare" => "Prepare a Project work material request.",
        }
    }
    "workspace" => "Read and edit workspace files." {
        (ProjectRequest, workspace::dispatch) {
            "tool-directories" => "Inspect a worktree’s private choice, set a classification, authorize a named beneficiary or withdraw. Authorize takes expected_choice, directories, beneficiary and the developer’s original decision. A tool edit takes schema_version 2 and expected_tool_choice.",
            "issue-lease" => "Issue a fresh workspace lease for the current Attempt and its declared implementer.",
            "check" => "Check the complete workspace edit request under current rights and inspect the decision before file effects.",
            "edit" => "Apply a workspace edit request.",
            "read" => "Read a workspace file.",
            "inspect" => "Inspect a workspace operation.",
            "discard" => "Discard the specified workspace operation.",
        }
    }
    "config" => "Read retained configuration originals." {
        (LocalRequest, config::dispatch) {
            "show" => "Read the pinned original method identified in a saved request.",
        }
    }
    "context" => "Read execution and review context or display saved output." {
        (ProjectRequest, context::dispatch) {
            "capsule" => "Read the selected execution context capsule.",
            "section" => "Read a selected context section.",
            "execution-handoff" => "Prepare an execution handoff.",
            "review-handoff" => "Prepare a review handoff.",
        }
        (LocalRequest, context::dispatch) {
            "display" => "Display a saved public observation from a file.",
        }
    }
    "query" => "Read Project selection, operations and history." {
        (Project, query::dispatch) {
            "active" => "Read the active Project selection.",
        }
        (ProjectRequest, query::dispatch) {
            "operation" => "Look up the original operation.",
            "pending" => "Read pending work for the supplied selector.",
            "history" => "Read history for the supplied selector.",
            "plan" => "Read current facts for the Plan named in the request.",
            "work-package" => "Read current facts for the WorkPackage named in the request.",
            "retirement-preview" => "Preview the effects of a proposed retirement.",
        }
    }
}

fn unavailable(group: &str, action: &str) -> CliError {
    CliError::cli(
        "not_yet_migrated",
        format!("{group} {action} is not available in keelume/1"),
    )
}

pub(crate) fn help(target: &HelpTarget) -> Result<HelpPage, CliError> {
    const REQUEST: &str =
        "--request FILE|-   Read this operation's JSON request from FILE or standard input (-).";
    let name = match target {
        HelpTarget::Root => {
            return Ok(HelpPage {
                summary: "Keelume manages Project plans, work and verification.",
                usage: "keelume [GLOBAL OPTIONS] GROUP ACTION [COMMAND OPTIONS]\n       keelume [--json] help [GROUP [ACTION]]".into(),
                global_options: GLOBAL_OPTIONS,
                groups: GROUPS
                    .iter()
                    .flat_map(|group| group.names.iter().map(|&name| (name, group.summary)))
                    .collect(),
                examples: vec![
                    "keelume --json --version",
                    "keelume --project-root \"$PWD\" status project",
                    "keelume query plan --help",
                ],
                notes: vec![
                    "Run the status project example at the root of an initialized Project.",
                    "Use -h or --help alone, after GROUP or after GROUP ACTION.",
                    REQUEST,
                ],
                ..HelpPage::default()
            });
        }
        HelpTarget::Group(name) | HelpTarget::Command(name, _) => name,
    };
    let group = GROUPS
        .iter()
        .find(|group| group.names.contains(&name.as_str()))
        .ok_or_else(|| CliError::cli("unknown_group", format!("unknown command group {name}")))?;
    let mut page = HelpPage {
        summary: group.summary,
        group: Some(name.clone()),
        global_options: GLOBAL_OPTIONS,
        ..HelpPage::default()
    };
    let HelpTarget::Command(_, action_name) = target else {
        page.usage = format!("keelume [GLOBAL OPTIONS] {name} ACTION [COMMAND OPTIONS]");
        page.actions = group.actions.iter().map(|a| (a.name, a.summary)).collect();
        page.notes
            .push("Use GROUP ACTION --help for the exact invocation and required inputs.");
        return Ok(page);
    };
    let action = group
        .actions
        .iter()
        .find(|action| action.name == action_name)
        .ok_or_else(|| unavailable(name, action_name))?;
    page.action = Some(action_name.clone());
    page.summary = action.summary;
    let root = match action.arguments {
        Arguments::Project | Arguments::ProjectRequest => {
            " --project-root DIR [--implementation-root DIR]"
        }
        Arguments::OptionalProjectRequest => " [--project-root DIR [--implementation-root DIR]]",
        Arguments::LocalRequest => {
            page.global_options = &GLOBAL_OPTIONS[..1];
            ""
        }
    };
    let options = match action.arguments {
        Arguments::Project => "",
        Arguments::LocalRequest | Arguments::OptionalProjectRequest | Arguments::ProjectRequest => {
            " --request FILE|-"
        }
    };
    page.usage = format!("keelume [--json]{root} {name} {action_name}{options}");
    if !matches!(action.arguments, Arguments::Project) {
        page.notes.push(REQUEST);
    }
    if name == "materials" && action.name == "read" {
        page.notes.push("For a recipient excerpt, run in the named recipient checkout and select the enrolled ordinary checkout with --project-root.");
    }
    if name == "status" && action.name == "project" {
        page.notes
            .push("Run this example at the root of an initialized Project.");
        page.examples
            .push(r#"keelume --project-root "$PWD" status project"#);
    }
    Ok(page)
}
