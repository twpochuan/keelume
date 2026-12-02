#![allow(dead_code)]

#[path = "../../../../crates/keelume-cli/tests/support/mod.rs"]
pub mod cli_fixture;

use keelume_cli::CliError;
use serde_json::{Value, json};
use std::ffi::OsString;
use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::Command;

/// Run the complete exact test in one disposable native-source namespace.
/// Product calls in the child still use keelume_cli::run and preserve CliError.
/// The parent returns only after a real, nonzero successful child test.
pub fn run_in_process_child(test: &str, primary: &str) -> bool {
    if let Ok(child) = std::env::var("KEELUME_IN_PROCESS_TEST") {
        assert_eq!(child, test, "wrong whole-test child");
        assert_eq!(std::env::var("CODEX_THREAD_ID").unwrap(), primary);
        return false;
    }
    let host = tempfile::tempdir().expect("isolated test host");
    let home = fs::canonicalize(host.path()).unwrap();
    let output = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            test,
            "--nocapture",
            "--test-threads=1",
            "--color=never",
        ])
        .env("KEELUME_IN_PROCESS_TEST", test)
        .env("CODEX_HOME", &home)
        .env("CODEX_THREAD_ID", primary)
        .output()
        .expect("whole-test child");
    let stdout = String::from_utf8(output.stdout).unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    print!("{stdout}");
    eprint!("{stderr}");
    assert!(output.status.success(), "whole-test child failed: {test}");
    assert!(
        stdout.contains("running 1 test"),
        "child selected no exact test"
    );
    assert!(
        stdout.contains("1 passed; 0 failed; 0 ignored;"),
        "child did not complete: {test}"
    );
    true
}

pub fn primary() -> String {
    assert!(
        std::env::var("KEELUME_IN_PROCESS_TEST").is_ok(),
        "missing whole-test host"
    );
    std::env::var("CODEX_THREAD_ID").expect("explicit test primary")
}

fn sources(who: &str) -> cli_fixture::SyntheticSources {
    assert_eq!(who, primary(), "caller must name its actual transmitter");
    let home = std::env::var_os("CODEX_HOME").expect("disposable host");
    cli_fixture::SyntheticSources::in_home(Path::new(&home), who)
}

pub fn approved_fixture() -> tempfile::TempDir {
    let repository = approved_plan_fixture();
    approve_work_package_revision(repository.path(), 1, 2, 3, None, 20, false);
    repository
}

pub fn approved_plan_fixture() -> tempfile::TempDir {
    let (repository, _matrix, results) = frozen_plan_fixture_with_review();
    planning_mutation(
        repository.path(),
        &["plan", "approve"],
        12,
        &primary(),
        json!({
            "confirmation": "Approve reviewed Plan",
            "review": {"frozen_ref": plan_ref(2), "results": results, "previous": null},
            "candidate": plan(3, "approved"),
            "markdown_body": "# Plan approved",
            "human_approval": {
                "actor": actor("human-approver"),
                "statement": "Publish this reviewed Plan",
            },
        }),
    );
    planning_mutation(
        repository.path(),
        &["plan", "select"],
        13,
        "human-approver",
        json!({
            "confirmation": "Select approved Plan",
            "previous_selection": null,
            "selected_plan": plan_ref(3),
        }),
    );
    repository
}

pub fn frozen_plan_fixture_with_review() -> (tempfile::TempDir, Value, Vec<Value>) {
    let repository = tempfile::tempdir().expect("temporary Git fixture");
    init_repo(repository.path());
    keelume_request(
        repository.path(),
        &["init", "project"],
        &json!({
            "schema_version": 1,
            "project": {"schema_version": 1, "id": "V01", "name": "v0.1 historical replay"},
            "markdown_body": "# v0.1 historical replay",
            "actor": actor("bootstrap"),
            "operation_id": digest(1),
        }),
    );
    planning_mutation(
        repository.path(),
        &["draft", "plan-save"],
        10,
        &primary(),
        json!({
            "confirmation": "Save Plan draft",
            "previous": null,
            "candidate": plan(1, "draft"),
            "markdown_body": "# Plan draft",
        }),
    );
    planning_mutation(
        repository.path(),
        &["plan", "freeze"],
        11,
        &primary(),
        json!({
            "confirmation": "Freeze Plan",
            "previous": plan_ref(1),
            "candidate": plan(2, "frozen"),
            "markdown_body": "# Plan frozen",
        }),
    );
    let matrix = keelume_request(
        repository.path(),
        &["plan", "review-packet"],
        &json!({"schema_version": 3, "frozen_ref": plan_ref(2), "previous": null}),
    )["data"]
        .clone();
    assert_eq!(
        matrix["coverage"]["responsibility_definitions"][0]["id"],
        milestone_bindings(false)[1]["definition_id"]
    );
    let results = passing_plan_reviews(
        repository.path(),
        &matrix,
        &json!({"schema_version":3,"frozen_ref":plan_ref(2),"previous":null}),
        "plan-reviewer",
    );
    (repository, matrix, results)
}

pub fn approve_work_package_revision(
    root: &Path,
    draft_revision: u64,
    frozen_revision: u64,
    approved_revision: u64,
    previous: Option<u64>,
    operation: u64,
    high: bool,
) {
    approve_work_package_revision_for_plan(
        root,
        3,
        draft_revision,
        frozen_revision,
        approved_revision,
        previous,
        operation,
        high,
    );
}

pub fn approve_work_package_revision_for_plan(
    root: &Path,
    plan_revision: u64,
    draft_revision: u64,
    frozen_revision: u64,
    approved_revision: u64,
    previous: Option<u64>,
    operation: u64,
    high: bool,
) {
    let candidate: fn(u64, &str) -> Value = if high {
        high_work_package_spec
    } else {
        normal_work_package_spec
    };
    work_package_mutation(
        root,
        &["work-package", "save"],
        operation,
        &primary(),
        json!({
            "confirmation": previous.map(|_| "Approve corrective scope expansion"),
            "plan_ref": plan_ref(plan_revision),
            "previous": previous.map(work_package_ref),
            "candidate": candidate(draft_revision, "draft"),
            "risk": risk(high),
            "milestone_bindings": milestone_bindings(high),
            "markdown_body": format!("# WorkPackage draft {draft_revision}"),
        }),
    );
    work_package_mutation(
        root,
        &["work-package", "freeze"],
        operation + 1,
        &primary(),
        json!({
            "confirmation": null,
            "previous_frozen": null,
            "previous_draft": work_package_ref(draft_revision),
            "frozen_ref": null,
            "candidate": candidate(frozen_revision, "frozen"),
            "risk": risk(high),
            "milestone_bindings": milestone_bindings(high),
            "markdown_body": format!("# WorkPackage frozen {frozen_revision}"),
        }),
    );
    let matrix = keelume_request(
        root,
        &["work-package", "review-packet"],
        &json!({
            "schema_version": 1,
            "approved_plan_ref": plan_ref(plan_revision),
            "frozen_ref": work_package_ref(frozen_revision),
            "previous_frozen_ref": null,
        }),
    )["data"]
        .clone();
    for (index, _) in matrix["packets"]
        .as_array()
        .expect("WorkPackageSpec packets")
        .iter()
        .enumerate()
    {
        work_package_review(
            root,
            operation + 10 + index as u64,
            &format!("work_package-reviewer-{approved_revision}-{index}"),
            json!({
                "confirmation": null,
                "approved_plan_ref": plan_ref(plan_revision),
                "frozen_ref": work_package_ref(frozen_revision),
                "previous_frozen_ref": null,
                "packet_index": index,
                "findings": [],
            }),
        );
    }
    work_package_mutation(
        root,
        &["work-package", "approve"],
        operation + 20,
        &primary(),
        json!({
            "confirmation": null,
            "previous_frozen": null,
            "previous_draft": null,
            "frozen_ref": work_package_ref(frozen_revision),
            "candidate": candidate(approved_revision, "approved"),
            "risk": null,
            "milestone_bindings": null,
            "markdown_body": format!("# WorkPackage approved {approved_revision}"),
        }),
    );
}

pub fn planning_mutation(root: &Path, command: &[&str], operation: u64, who: &str, extra: Value) {
    let mut body = extra.as_object().expect("planning request").clone();
    if command == ["plan", "select"] {
        body.insert("schema_version".into(), json!(1));
    } else {
        body.insert("schema_version".into(), json!(3));
        body.insert("participants".into(), sources(who).participants());
    }
    body.insert("operation_id".into(), json!(digest(operation)));
    body.insert("actor".into(), actor(who));
    body.insert(
        "expected_root".into(),
        status(root)["planning_root"].clone(),
    );
    keelume_request(root, command, &Value::Object(body));
}

pub fn work_package_mutation(
    root: &Path,
    command: &[&str],
    operation: u64,
    who: &str,
    extra: Value,
) -> Value {
    keelume_request(
        root,
        command,
        &work_package_body(root, command, operation, who, extra),
    )
}

fn work_package_body(
    root: &Path,
    command: &[&str],
    operation: u64,
    who: &str,
    extra: Value,
) -> Value {
    let mut body = extra.as_object().expect("WorkPackageSpec request").clone();
    body.insert("schema_version".into(), json!(3));
    if matches!(
        command,
        ["work-package", "save" | "freeze" | "revise" | "approve"]
    ) {
        body.insert("participants".into(), sources(who).participants());
    }
    body.insert("operation_id".into(), json!(digest(operation)));
    body.insert("actor".into(), actor(who));
    body.insert(
        "expected_root".into(),
        status(root)["work_package_spec_state_root"].clone(),
    );
    Value::Object(body)
}

/// Only explicit review callers produce synthetic finals. Ordinary transports
/// never manufacture provenance or reinterpret the caller's actor.
pub fn work_package_review(root: &Path, operation: u64, reviewer: &str, mut body: Value) -> Value {
    let transmitter = primary();
    let sources = sources(&transmitter);
    let reviewer = actor(reviewer);
    let proposed = keelume_request(
        root,
        &["work-package", "review-packet"],
        &json!({
            "schema_version":3,"approved_plan_ref":body["approved_plan_ref"],
            "frozen_ref":body["frozen_ref"],"previous_frozen_ref":body["previous_frozen_ref"],
            "statement_request":{"reviewer":reviewer,"transmitter":actor(&transmitter),
                "packet_index":body["packet_index"],"findings":body["findings"],"correction":null}
        }),
    );
    assert_eq!(
        proposed["data"]["source_statement"]["status"],
        "proposed_input"
    );
    body["review_source"] = sources.review_source(
        &reviewer,
        &proposed["data"]["source_statement"]["statement"],
        &format!("work_package-{operation}.jsonl"),
    );
    body["reviewer"] = reviewer;
    work_package_mutation(
        root,
        &["work-package", "review-record"],
        operation,
        &transmitter,
        body,
    )
}

pub fn passing_plan_reviews(
    root: &Path,
    matrix: &Value,
    packet: &Value,
    prefix: &str,
) -> Vec<Value> {
    let transmitter = primary();
    let sources = sources(&transmitter);
    matrix["packets"]
        .as_array()
        .expect("Plan packets")
        .iter()
        .enumerate()
        .map(|(index, _)| {
            let mut disposition = json!({"packet_index":index,
            "reviewer":actor(&format!("{prefix}-{index}")),"findings":[]});
            let mut proposal = packet.clone();
            proposal["statement_request"] = json!({"transmitter":actor(&transmitter),
            "disposition":disposition});
            let proposed = keelume_request(root, &["plan", "review-packet"], &proposal);
            assert_eq!(
                proposed["data"]["source_statement"]["status"],
                "proposed_input"
            );
            disposition["source"] = sources.review_source(
                &disposition["reviewer"],
                &proposed["data"]["source_statement"]["statement"],
                &format!("{prefix}-{index}.jsonl"),
            );
            disposition
        })
        .collect()
}

pub fn status(root: &Path) -> Value {
    keelume(root, &["status", "project"])["data"].clone()
}

pub fn attempt_current(root: &Path) -> Value {
    keelume_request(
        root,
        &["attempt", "current"],
        &json!({"schema_version": 1, "work_package_id": "T-1"}),
    )["data"]
        .clone()
}

// These fixtures are deliberately small. A truncated page must fail the test,
// not silently turn an absent fragment into an empty legacy collection.
pub fn complete_fragment_items(value: &Value) -> &[Value] {
    let version = match value["kind"].as_str() {
        Some("attempt_current_page" | "attempt_history_page") => 2,
        Some("finding_current_page" | "finding_history_page" | "finding_eligibility_page") => 1,
        other => panic!("unexpected complete fragment family: {other:?}"),
    };
    assert_eq!(value["fragment_schema_version"], version, "{value}");
    assert_eq!(value.get("continuation"), Some(&Value::Null), "{value}");
    let page = &value["page"];
    assert_eq!(page.get("next_offset"), Some(&Value::Null), "{value}");
    assert_eq!(page["skipped_units"], 0, "{value}");
    let items = page["items"].as_array().expect("fragment items");
    assert_eq!(page["returned_units"], json!(items.len()), "{value}");
    assert_eq!(page["total_units"], json!(items.len()), "{value}");
    items
}

pub fn start_attempt(root: &Path, id: &str, operation: u64, work_package_revision: u64, who: &str) {
    let state_root = attempt_current(root)["state_root"].clone();
    let receipt = keelume_request(
        root,
        &["attempt", "start"],
        &json!({
            "schema_version": 3,
            "source": {"kind":"participation","participants":sources(who).participants()},
            "operation_id": digest(operation),
            "actor": actor(who),
            "expected_root": state_root,
            "attempt_id": id,
            "work_package_id": "T-1",
            "codex_task_source": null,
            "confirmation": format!("Start {id} on WorkPackageSpec revision {work_package_revision}"),
        }),
    );
    assert_eq!(receipt["data"]["commit"], "committed");
    assert!(receipt["data"]["receipt"]["attempt_record_root"].is_string());
    assert_eq!(
        attempt_current(root)["current"]["record"]["attempt"]["work_package_spec"],
        work_package_ref(work_package_revision)
    );
}

pub fn checkpoint(root: &Path, id: &str, operation: u64, who: &str, summary: &str) {
    keelume_request(
        root,
        &["attempt", "checkpoint"],
        &json!({
            "schema_version": 3,
            "source": {"kind":"continuation"},
            "operation_id": digest(operation),
            "actor": actor(who),
            "expected_root": attempt_current(root)["state_root"],
            "attempt_id": id,
            "summary": summary,
        }),
    );
}

pub fn submit(root: &Path, id: &str, operation: u64, who: &str) {
    keelume_request(
        root,
        &["attempt", "submit"],
        &json!({
            "schema_version": 3,
            "source": {"kind":"participation","participants":sources(who).participants()},
            "operation_id": digest(operation),
            "actor": actor(who),
            "expected_root": attempt_current(root)["state_root"],
            "attempt_id": id,
        }),
    );
}

pub fn review(root: &Path, id: &str, operation: u64, reviewer: &str, verdict: &str) -> Value {
    let current = attempt_current(root);
    let transmitter = primary();
    let sources = sources(&transmitter);
    let summary = if verdict == "pass" {
        "The fixed diff and evidence pass"
    } else {
        "The fixed diff requires a correction"
    };
    let proposed = keelume_request(
        root,
        &["context", "review-handoff"],
        &json!({
            "schema_version":3,"kind":"implementation","work_package_id":"T-1",
            "statement_request":{"reviewer":actor(reviewer),"transmitter":actor(&transmitter),
                "verdict":verdict,"summary":summary}
        }),
    );
    assert_eq!(
        proposed["data"]["source_statement"]["status"],
        "proposed_input"
    );
    let source = sources.review_source(
        &actor(reviewer),
        &proposed["data"]["source_statement"]["statement"],
        &format!("attempt-{operation}.jsonl"),
    );
    keelume_request(
        root,
        &["attempt", "review"],
        &json!({
            "schema_version": 3,
            "source": {"kind":"review","review":{"reviewer":actor(reviewer),"source":source}},
            "operation_id": digest(operation),
            "actor": actor(&transmitter),
            "expected_root": current["state_root"],
            "attempt_id": id,
            "fixed_diff_root": current["current"]["record"]["fixed_diff"]["root"],
            "verdict": verdict,
            "summary": summary,
        }),
    )
}

pub fn resume(root: &Path, id: &str, operation: u64, who: &str) -> Value {
    keelume_request(
        root,
        &["attempt", "resume"],
        &json!({
            "schema_version":3,
            "source":{"kind":"continuation"},
            "operation_id":digest(operation),
            "actor":actor(who),
            "expected_root":attempt_current(root)["state_root"],
            "attempt_id":id
        }),
    )
}

pub fn record_evidence(
    root: &Path,
    attempt_id: &str,
    evidence_id: &str,
    verification_id: &str,
    class: &str,
    hermetic: bool,
    operation: u64,
) -> Value {
    let state_root = keelume(root, &["evidence", "current"])["data"]["state_root"].clone();
    let read_path = if hermetic {
        "src/unrelated.rs"
    } else {
        "src/task.rs"
    };
    keelume_request(
        root,
        &["evidence", "record"],
        &json!({
            "schema_version": 1,
            "operation_id": digest(operation),
            "actor": actor("evidence-observer"),
            "project_id": "V01",
            "work_package_id": "T-1",
            "verification_id": verification_id,
            "attempt_id": attempt_id,
            "evidence_id": evidence_id,
            "expected_state_root": state_root,
            "observation": {
                "schema_version": 1,
                "result": "pass",
                "exit_code": 0,
                "output_digest": digest(operation + 1_000),
                "observation": null,
                "declared_hermeticity": if hermetic { "hermetic" } else { "non_hermetic" },
                "input_declaration": {
                    "schema_version": 1,
                    "verification_id": verification_id,
                    "class": class,
                    "read_paths": [read_path],
                    "external_inputs": [],
                },
            },
        }),
    )
}

pub fn keelume_request(root: &Path, command: &[&str], body: &Value) -> Value {
    keelume_request_result(root, command, body)
        .unwrap_or_else(|error| panic!("keelume {command:?} failed: {error}"))
}

pub fn keelume_request_result(
    root: &Path,
    command: &[&str],
    body: &Value,
) -> Result<Value, CliError> {
    let mut request = tempfile::NamedTempFile::new().expect("request file");
    request
        .write_all(&serde_json::to_vec(body).expect("request JSON"))
        .expect("write request");
    let mut args = vec![
        OsString::from("--json"),
        OsString::from("--project-root"),
        root.as_os_str().to_owned(),
    ];
    args.extend(command.iter().map(OsString::from));
    args.push(OsString::from("--request"));
    args.push(request.path().as_os_str().to_owned());
    keelume_cli::run(args)
        .map_err(|failure| failure.error)
        .and_then(|rendered| {
            serde_json::from_str(&rendered)
                .map_err(|error| CliError::cli("invalid_output", error.to_string()))
        })
}

pub fn keelume(root: &Path, command: &[&str]) -> Value {
    keelume_result(root, command)
        .unwrap_or_else(|error| panic!("keelume {command:?} failed: {error}"))
}

pub fn keelume_result(root: &Path, command: &[&str]) -> Result<Value, CliError> {
    let mut args = vec![
        OsString::from("--json"),
        OsString::from("--project-root"),
        root.as_os_str().to_owned(),
    ];
    args.extend(command.iter().map(OsString::from));
    keelume_cli::run(args)
        .map_err(|failure| failure.error)
        .and_then(|rendered| {
            serde_json::from_str(&rendered)
                .map_err(|error| CliError::cli("invalid_output", error.to_string()))
        })
}

pub fn git(root: &Path, args: &[&str]) {
    let output = Command::new("git")
        .args(args)
        .current_dir(root)
        .output()
        .expect("run Git");
    assert!(
        output.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn init_repo(root: &Path) {
    git(root, &["init", "-q"]);
    git(root, &["config", "user.name", "Keelume v0.1 Harness"]);
    git(
        root,
        &["config", "user.email", "keelume-v01@example.invalid"],
    );
    fs::create_dir_all(root.join("src")).expect("source directory");
    fs::write(root.join("src/task.rs"), "pub fn baseline() {}\n").expect("baseline source");
    fs::write(
        root.join("src/unrelated.rs"),
        "pub fn stable_unrelated_input() {}\n",
    )
    .expect("unrelated source");
    fs::write(root.join(".gitignore"), ".keelume/\n").expect("Git ignore");
    git(
        root,
        &["add", ".gitignore", "src/task.rs", "src/unrelated.rs"],
    );
    git(root, &["commit", "-q", "-m", "initial"]);
}

pub fn actor(id: &str) -> Value {
    json!({"session_id": id, "agent_id": null})
}

pub fn digest(value: u64) -> String {
    format!("sha256:{value:064x}")
}

pub fn plan_ref(revision: u64) -> Value {
    json!({"plan_id": "P", "revision": revision})
}

pub fn work_package_ref(revision: u64) -> Value {
    json!({"work_package_id": "T-1", "revision": revision})
}

pub fn plan(revision: u64, state: &str) -> Value {
    cli_fixture::with_responsibilities(json!({
        "schema_version": 1,
        "id": "P",
        "project_id": "V01",
        "revision": revision,
        "state": state,
        "goal": "Replay historical governance failures",
        "observable_success": ["One WorkPackage becomes release ready"],
        "non_goals": ["Do not add a meta WorkPackage"],
        "constraints": ["Use deterministic review"],
        "assumptions": ["The fixture is a Git repository"],
        "unacceptable_failures": ["Never select an unapproved Plan"],
        "requirements": [{
            "id": "R-1", "title": "Deliver one WorkPackage", "kind": "behavior", "owner_work_package_id": "T-1"
        }],
        "milestones": [{
            "id": "M-1", "title": "First milestone", "outcome": "The WorkPackage is execution ready",
            "exit_conditions": ["WorkPackageSpec is approved"], "work_package_ids": ["T-1"]
        }],
        "execution_dependencies": [],
        "selected_frontier": ["T-1"],
        "sources": []
    }))
}

pub fn normal_work_package_spec(revision: u64, state: &str) -> Value {
    let in_scope = if revision >= 4 {
        json!([
            "Implement the WorkPackage result",
            "Correct blocking Finding F-BLOCK"
        ])
    } else {
        json!(["Implement the WorkPackage result"])
    };
    json!({
        "schema_version": 1,
        "work_package_id": "T-1",
        "revision": revision,
        "state": state,
        "goal": "Produce one observable WorkPackage result",
        "in_scope": in_scope,
        "out_of_scope": ["Do not implement another WorkPackage"],
        "allowed_paths": ["src/task.rs", "src/unrelated.rs"],
        "owned_requirements": ["R-1"],
        "integration_outcome": null,
        "semantic_inventory": null,
        "acceptance": [{
            "id": "AC-1", "requirement_ids": ["R-1"], "scenario": "success",
            "statement": "The result is observable"
        }],
        "verifications": [
            {"id": "V-TEST", "acceptance_ids": ["AC-1"], "tier": "targeted", "procedure": "Run the targeted check"},
            {"id": "V-RUNTIME", "acceptance_ids": ["AC-1"], "tier": "runtime", "procedure": "Observe runtime behavior"}
        ],
        "stop_conditions": ["Stop if the contract conflicts"]
    })
}

pub fn high_work_package_spec(revision: u64, state: &str) -> Value {
    let mut candidate = normal_work_package_spec(revision, state);
    candidate["acceptance"] = json!([
        {"id":"AC-1","requirement_ids":["R-1"],"scenario":"success","statement":"Missing input is rejected"},
        {"id":"AC-2","requirement_ids":["R-1"],"scenario":"success","statement":"Applicable input is accepted"},
        {"id":"AC-3","requirement_ids":["R-1"],"scenario":"success","statement":"Not-applicable input has a witness"}
    ]);
    candidate["verifications"] = json!([
        {"id":"V-A","acceptance_ids":["AC-1"],"tier":"targeted","procedure":"Verify missing branch"},
        {"id":"V-B","acceptance_ids":["AC-2"],"tier":"targeted","procedure":"Verify applicable branch"},
        {"id":"V-C","acceptance_ids":["AC-3"],"tier":"targeted","procedure":"Verify not-applicable branch"}
    ]);
    candidate["semantic_inventory"] = applicable_inventory();
    candidate
}

pub fn applicable_inventory() -> Value {
    json!({
        "kind": "applicable",
        "decisions": [{
            "id": "SD-1",
            "statement": "Choose the closed semantic partition",
            "material_effects": ["gate", "error", "eligibility"],
            "partitions": [
                {"id":"SP-MISSING","statement":"Input is missing","acceptance_ids":["AC-1"]},
                {"id":"SP-APPLICABLE","statement":"Input applies","acceptance_ids":["AC-2"]},
                {"id":"SP-NOT-APPLICABLE","statement":"Input does not apply","acceptance_ids":["AC-3"]}
            ]
        }],
        "interactions": [
            {"id":"SI-1","statement":"Missing path is witnessed","participant_partition_ids":["SP-MISSING"],"verification_ids":["V-A"]},
            {"id":"SI-2","statement":"Applicable path is witnessed","participant_partition_ids":["SP-APPLICABLE"],"verification_ids":["V-B"]},
            {"id":"SI-3","statement":"Not-applicable path is witnessed","participant_partition_ids":["SP-NOT-APPLICABLE"],"verification_ids":["V-C"]}
        ],
        "interaction_selection_rationale": "All material branches have direct witnesses"
    })
}

pub fn risk(high: bool) -> Value {
    if high {
        json!({"flags":["runtime","false_green"],"rationale":"Runtime false-green risk is explicit"})
    } else {
        json!({"flags":["runtime"],"rationale":"Runtime behavior is verified"})
    }
}

pub fn milestone_bindings(high: bool) -> Value {
    let verification_ids = if high {
        json!(["V-A", "V-B", "V-C"])
    } else {
        json!(["V-TEST", "V-RUNTIME"])
    };
    json!([{
        "definition_id": "sha256:ea7dd7d3be06f9a1ef23d6ddfad7888328517506210cfedd5a5d5621ac98cc20",
        "verification_ids": verification_ids
    }, {
        "definition_id": "sha256:d8c20d92e5e35c80664bd849dbebe746c17eaf738dce2a1ea0056fe99e50a2ef",
        "verification_ids": verification_ids
    }])
}
