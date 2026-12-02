mod support;

use std::{fs, path::Path, process::Command};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

fn ng002_cli(root: &Path, group: &str, action: &str, request: Option<&Value>) -> (bool, Value) {
    use std::io::Write;
    let mut file = request.map(|value| {
        let mut file = tempfile::NamedTempFile::new().unwrap();
        file.write_all(&serde_json::to_vec(value).unwrap()).unwrap();
        file
    });
    let mut command = Command::new(env!("CARGO_BIN_EXE_keelume"));
    command
        .args(["--json", "--project-root"])
        .arg(root)
        .arg("--implementation-root")
        .arg(root)
        .args([group, action])
        .env_remove("CODEX_HOME")
        .env_remove("CODEX_THREAD_ID");
    if let Some(file) = &mut file {
        command.arg("--request").arg(file.path());
    }
    let output = command.output().unwrap();
    let value: Value = serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "{group} {action}: {error}; stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    });
    assert!(
        output.stderr.is_empty(),
        "{group} {action}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(value["command"], json!({"group":group,"action":action}));
    assert_eq!(value["ok"], json!(output.status.success()), "{value}");
    (output.status.success(), value)
}

fn ng002_cli_ok(root: &Path, group: &str, action: &str, request: Option<&Value>) -> Value {
    let (success, value) = ng002_cli(root, group, action, request);
    assert!(success, "{group} {action}: {value}");
    value["data"].clone()
}

fn ng002_cli_prepare_input(read: &Value, packet_root: &Value, operation: u64) -> Value {
    fn expand(value: &Value, root: &Value, depth: usize) -> Value {
        assert!(
            depth < 64,
            "cyclic or excessively deep response-local reference"
        );
        if let Some(pointer) = value
            .as_object()
            .filter(|map| map.len() == 1)
            .and_then(|map| map.get("$ref"))
            .and_then(Value::as_str)
        {
            return expand(
                root.pointer(pointer)
                    .expect("public bundle-local pointer resolves"),
                root,
                depth + 1,
            );
        }
        match value {
            Value::Array(rows) => Value::Array(
                rows.iter()
                    .map(|row| expand(row, root, depth + 1))
                    .collect(),
            ),
            Value::Object(rows) => Value::Object(
                rows.iter()
                    .map(|(key, value)| (key.clone(), expand(value, root, depth + 1)))
                    .collect(),
            ),
            _ => value.clone(),
        }
    }
    // Resolve only while deriving the semantic submission. The caller keeps
    // the actual public wire response for read-only and handoff assertions.
    let expanded = expand(read, read, 0);
    let read = &expanded;
    let facts = read["packets"]
        .as_array()
        .unwrap()
        .iter()
        .find(|facts| &facts["packet"]["packet_root"] == packet_root)
        .unwrap();
    let packet = &facts["packet"];
    let current = &facts["current_result"];
    let revision = read["candidate"]["artifact"]["model_json"]["revision"]
        .as_u64()
        .unwrap();
    let mut request = json!({
        "operation_id":digest(operation),"operation_epoch":read["operation_epoch"],"route":"plan_review_record",
        "candidate_ref":{"plan_id":"P","revision":revision},"packet_root":packet_root,
        "slot":packet["slot"],
        "reviewer_reference":format!("reviewer-{}-{}",packet["slot"]["lens"].as_str().unwrap(),packet["slot"]["role"].as_str().unwrap()),
        "courier_reference":"review-courier","verdict":"pass","summary":"Consider every assigned obligation",
        "passed_obligations":packet["obligations"].as_array().unwrap().iter().map(|row| json!({"obligation_key":row["key"],"obligation_root":row["obligation_root"]})).collect::<Vec<_>>(),
        "findings":[],
        "predecessor_dispositions":facts["predecessor_findings"].as_array().unwrap().iter().map(|finding| json!({
            "finding_root":finding["finding"]["finding_root"],"obligation_key":finding["finding"]["obligation_key"],
            "source_slot":finding["finding"]["source_slot"],"disposition_slot":finding["disposition_slot"],"decision":"open"
        })).collect::<Vec<_>>(),"supporting_context":[],
    });
    if !current.is_null() {
        request["route"] = json!("plan_review_correct");
        request["reviewer_reference"] = current["metadata"]["reviewer_reference"].clone();
        request["previous_result_root"] = current["result_root"].clone();
        request["correction_reason"] = json!("Reconsider the same recorded packet");
    }
    json!({"protocol":"keelume/1","schema_version":3,"generation_id":read["generation_id"],
        "project_id":"CLI","request":request,"bindings":{
            "workspace_binding_digest":null,"candidate_root":null,"participant_basis_root":null,
            "review_coverage_root":null,"expected_planning_root":null,
            "expected_review_state_root":null,"predecessor_batch_root":null}})
}

fn ng002_cli_active_segment(root: &Path) -> std::path::PathBuf {
    let head: Value =
        serde_json::from_slice(&fs::read(root.join(".keelume/segments-v1/head.json")).unwrap())
            .unwrap();
    let ordinal = head["active"]["ordinal"].as_u64().unwrap();
    root.join(format!(".keelume/segments-v1/{ordinal:020}.jsonl"))
}

#[test]
fn ng002_cli_complete_declared_plan_review_history_and_refusals() {
    let repository = tempfile::tempdir().unwrap();
    let root = repository.path();
    git(root, &["init", "-q"]);
    git(root, &["config", "user.name", "NG-002 CLI fixture"]);
    git(root, &["config", "user.email", "ng002@example.invalid"]);
    git(root, &["commit", "--allow-empty", "-q", "-m", "initial"]);
    let init = json!({"protocol":"keelume/1","schema_version":2,"generation_id":null,"operation_epoch":null,
        "operation_id":digest(990_000),"actor_reference":"initializer",
        "project":{"schema_version":1,"id":"CLI","name":"NG-002 CLI fixture"},
        "markdown_body":"# Project\n","provenance":[]});
    ng002_cli_ok(root, "init", "project", Some(&init));
    git(root, &["add", ".keelume"]);
    git(
        root,
        &["commit", "-q", "-m", "Save genuine current Project genesis"],
    );
    let initial = ng002_cli_ok(root, "validate", "project", None);
    assert_eq!(initial["valid"], true);
    assert!(initial["planning_root"].is_string());
    assert!(initial["review_state_root"].is_string());
    assert!(initial["workspace_binding_digest"].is_string());
    let generation = initial["generation_id"].clone();
    let success = "Both declared delivery steps are demonstrated";
    let non_goal = "No WorkPackage execution or approval is performed";
    let constraint = "Preserve deterministic owner roots";
    let assumption = "System Git is available";
    let failure = "Never report false readiness";
    let exit = "Delivery demonstrated";
    let mut candidate = json!({
        "schema_version":1,"id":"P","project_id":"CLI","revision":1,"state":"draft",
        "goal":"Deliver a complete public Plan","observable_success":[success],"non_goals":[non_goal],
        "constraints":[constraint],"assumptions":[assumption],"unacceptable_failures":[failure],
        "requirements":[
            {"id":"R1","title":"Prepare the complete input","kind":"behavior","owner_work_package_id":"T1"},
            {"id":"R2","title":"Deliver the complete result","kind":"behavior","owner_work_package_id":"T2"}],
        "milestones":[{"id":"M","title":"Delivery","outcome":"Complete delivery","exit_conditions":[exit],"work_package_ids":["T1","T2"]}],
        "execution_dependencies":[{"upstream_work_package_id":"T1","downstream_work_package_id":"T2","intent":"Deliver from the prepared complete input"}],
        "selected_frontier":["T1"],"sources":[],
        "responsibility_contract":{"version":1,"definitions":[
            {"id":"goal","source_refs":[{"kind":"goal"}],"owner_work_package_id":"T1","required_support":{"kind":"work_packages","work_package_ids":[]}},
            {"id":"delivery","source_refs":[
                {"kind":"text","section":"observable_success","text_digest":sha256(&canonical(&json!(success)))},
                {"kind":"text","section":"non_goals","text_digest":sha256(&canonical(&json!(non_goal)))},
                {"kind":"text","section":"constraints","text_digest":sha256(&canonical(&json!(constraint)))},
                {"kind":"text","section":"assumptions","text_digest":sha256(&canonical(&json!(assumption)))},
                {"kind":"text","section":"unacceptable_failures","text_digest":sha256(&canonical(&json!(failure)))},
                {"kind":"requirement","requirement_id":"R1"},{"kind":"requirement","requirement_id":"R2"},
                {"kind":"milestone_outcome","milestone_id":"M"},
                {"kind":"milestone_exit","milestone_id":"M","text_digest":sha256(&canonical(&json!(exit)))},
                {"kind":"dependency","upstream_work_package_id":"T1","downstream_work_package_id":"T2"}
            ],"owner_work_package_id":"T1","required_support":{"kind":"all_work_packages"}}
        ]}
    });
    let mut operation = 990_001;
    let mut saved = None;
    let mut candidate_receipts = Vec::new();
    for (revision, state, group, action, route) in [
        (1, "draft", "draft", "plan-save", "plan_save_draft"),
        (2, "frozen", "plan", "freeze", "plan_freeze"),
    ] {
        candidate["revision"] = json!(revision);
        candidate["state"] = json!(state);
        let cut = ng002_cli_ok(root, "validate", "project", None);
        let request = json!({"protocol":"keelume/1","schema_version":2,"generation_id":generation,
            "project_id":"CLI","operation_id":digest(operation),"operation_epoch":cut["operation_epoch"],"route":route,
            "actor_reference":"plan-courier","author_reference":"plan-author",
            "confirmation":{"actor_reference":"plan-courier","statement":"Publish this complete candidate"},
            "expected_planning_root":cut["planning_root"],"workspace_binding_digest":cut["workspace_binding_digest"],
            "previous":if revision==1 { Value::Null } else { json!({"plan_id":"P","revision":1}) },
            "candidate":candidate,"markdown_body":"# Complete CLI candidate\n","additional_contributions":[]});
        operation += 1;
        let before_crash = support::file_snapshot(&root.join(".keelume"));
        let ledger_path = ng002_cli_active_segment(root);
        let barrier_path = root.join(".keelume/.runtime/codex/revocation.json");
        let bundle_path = root.join(".keelume/.runtime/codex/bundle.json");
        let ledger_before = fs::read(&ledger_path).unwrap();
        let count_events = |bytes: &[u8]| {
            bytes
                .split(|byte| *byte == b'\n')
                .filter(|line| !line.is_empty())
                .count()
        };
        let event_count_before = count_events(&ledger_before);
        let crash_request = tempfile::NamedTempFile::new().unwrap();
        fs::write(crash_request.path(), serde_json::to_vec(&request).unwrap()).unwrap();
        let boundary = if revision == 1 {
            "after-revoke"
        } else {
            "after-owner-receipt"
        };
        let crashed = Command::new(env!("CARGO_BIN_EXE_keelume"))
            .args(["--json", "--project-root"])
            .arg(root)
            .arg("--implementation-root")
            .arg(root)
            .args([group, action, "--request"])
            .arg(crash_request.path())
            .env("KEELUME_NEXT_TEST_CRASH_BOUNDARY", boundary)
            .env_remove("CODEX_HOME")
            .env_remove("CODEX_THREAD_ID")
            .output()
            .unwrap();
        assert_eq!(crashed.status.code(), Some(86), "{boundary}: {crashed:?}");
        assert!(
            crashed.stdout.is_empty(),
            "crash cannot invent a completed JSON response"
        );
        assert!(crashed.stderr.is_empty(), "{boundary}: {crashed:?}");
        let after_crash = support::file_snapshot(&root.join(".keelume"));
        let barrier_bytes = after_crash
            .get(&barrier_path)
            .expect("each crash must leave a durable revocation barrier");
        assert_ne!(Some(barrier_bytes), before_crash.get(&barrier_path));
        let barrier: Value = serde_json::from_slice(barrier_bytes).unwrap();
        assert_eq!(barrier["revoked_context"]["state"], "revoked");
        if let Some(bundle_bytes) = after_crash.get(&bundle_path) {
            let bundle: Value = serde_json::from_slice(bundle_bytes).unwrap();
            assert_eq!(bundle.get("lease"), Some(&Value::Null));
        } else {
            assert_eq!(
                revision, 1,
                "the completed Draft publication must have left a bundle"
            );
        }
        assert_eq!(
            ng002_cli_active_segment(root),
            ledger_path,
            "the tiny crash fixture must not cross a segment rotation",
        );
        let ledger_after_crash = fs::read(&ledger_path).unwrap();
        if revision == 1 {
            let runtime_root = root.join(".keelume/.runtime");
            let canonical_before = before_crash
                .iter()
                .filter(|(path, _)| !path.starts_with(&runtime_root))
                .collect::<std::collections::BTreeMap<_, _>>();
            let canonical_after = after_crash
                .iter()
                .filter(|(path, _)| !path.starts_with(&runtime_root))
                .collect::<std::collections::BTreeMap<_, _>>();
            assert_eq!(canonical_after, canonical_before);
            assert_eq!(ledger_after_crash, ledger_before);
        } else {
            assert_eq!(count_events(&ledger_after_crash), event_count_before + 1);
        }
        let observed = ng002_cli_ok(root, "query", "operation", Some(&request));
        assert_eq!(
            observed["outcome"],
            if revision == 1 { "missing" } else { "exact" }
        );
        if revision == 1 {
            assert!(observed["receipt"].is_null());
        }
        assert_eq!(
            support::file_snapshot(&root.join(".keelume")),
            after_crash,
            "query must not repair the interrupted publication"
        );
        let committed = ng002_cli_ok(root, group, action, Some(&request));
        if revision == 2 {
            assert_eq!(committed["receipt"], observed["receipt"]);
            assert_eq!(
                support::file_snapshot(&root.join(".keelume")),
                after_crash,
                "historical Exact must not rewrite the barrier or republish the bundle"
            );
        }
        assert_eq!(
            ng002_cli_active_segment(root),
            ledger_path,
            "the retry must retain this fixture's observed segment",
        );
        assert_eq!(
            count_events(&fs::read(&ledger_path).unwrap()),
            event_count_before + 1
        );
        assert_eq!(committed["commit"], "committed");
        assert_eq!(
            committed["publication"],
            if revision == 1 {
                json!({"status":"not_needed","reason":"no_active_attempt"})
            } else {
                json!({"status":"historical"})
            }
        );
        candidate_receipts.push(committed["receipt"].clone());
        if revision == 1 {
            saved = Some((request, committed));
        }
    }
    let mut read_input = json!({"protocol":"keelume/1","schema_version":1,"generation_id":generation,
        "project_id":"CLI","candidate_ref":{"plan_id":"P","revision":2}});
    let read = ng002_cli_ok(root, "plan", "review-packet", Some(&read_input));
    assert_eq!(
        read["candidate"]["artifact"]["model_json"]["state"],
        "frozen"
    );
    assert_eq!(read["candidate"]["artifact"]["model_json"]["revision"], 2);
    assert_eq!(
        read["candidate"]["artifact"]["markdown_body"],
        "# Complete CLI candidate\n"
    );
    assert_eq!(read["readiness"]["ready"], false);
    let roots = read["packets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|facts| facts["packet"]["packet_root"].clone())
        .collect::<Vec<_>>();
    assert!(!roots.is_empty());
    let mut finding_packet = None;
    for packet_root in roots {
        let read = ng002_cli_ok(root, "plan", "review-packet", Some(&read_input));
        let mut input = ng002_cli_prepare_input(&read, &packet_root, operation);
        operation += 1;
        let passed = input["request"]["passed_obligations"]
            .as_array_mut()
            .unwrap();
        if finding_packet.is_none()
            && let Some(index) = passed
                .iter()
                .position(|row| row["obligation_key"]["kind"] == "review_goal_contract")
        {
            let row = passed.remove(index);
            input["request"]["verdict"] = json!("changes_requested");
            input["request"]["findings"] = json!([{"obligation_key":row["obligation_key"],
                "obligation_root":row["obligation_root"],"severity":"minor","summary":"Clarify the goal boundary"}]);
            finding_packet = Some(packet_root);
        }
        let before = support::file_snapshot(&root.join(".keelume"));
        let prepared = ng002_cli_ok(root, "plan", "submission-prepare", Some(&input));
        assert_eq!(prepared["status"], "prepared");
        assert_eq!(prepared["schema_version"], 3);
        assert_eq!(prepared["request_template"]["schema_version"], 3);
        assert_eq!(
            prepared["request_template"]["operation_epoch"],
            read["operation_epoch"],
        );
        assert_eq!(prepared["write_authorized"], false);
        for (key, value) in input["request"].as_object().unwrap() {
            assert_eq!(&prepared["request_template"][key], value);
        }
        let query = ng002_cli_ok(
            root,
            "query",
            "operation",
            Some(&prepared["request_template"]),
        );
        assert_eq!(query["outcome"], "missing");
        assert_eq!(support::file_snapshot(&root.join(".keelume")), before);
        let committed = ng002_cli_ok(
            root,
            "plan",
            "review-record",
            Some(&prepared["request_template"]),
        );
        assert_eq!(committed["commit"], "committed");
        let mut courier = prepared["request_template"].clone();
        courier["courier_reference"] = json!("replacement-courier");
        let query = ng002_cli_ok(root, "query", "operation", Some(&courier));
        assert_eq!(query["outcome"], "exact");
        assert_eq!(query["receipt"], committed["receipt"]);
        assert_eq!(query["audit_event"]["actor"], "review-courier");
        let before_exact = support::file_snapshot(&root.join(".keelume"));
        let exact = ng002_cli_ok(root, "plan", "review-record", Some(&courier));
        assert_eq!(exact["receipt"], committed["receipt"]);
        assert_eq!(exact["publication"], json!({"status":"historical"}));
        assert_eq!(support::file_snapshot(&root.join(".keelume")), before_exact);
    }
    let finding_packet = finding_packet.expect("complete coverage has a goal obligation");
    let read = ng002_cli_ok(root, "plan", "readiness", Some(&read_input));
    assert!(
        read["readiness"]["missing_packets"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        read["readiness"]["open_findings"].as_array().unwrap().len(),
        1
    );
    let input = ng002_cli_prepare_input(&read, &finding_packet, operation);
    operation += 1;
    assert_eq!(input["request"]["route"], "plan_review_correct");
    let prepared = ng002_cli_ok(root, "plan", "submission-prepare", Some(&input));
    ng002_cli_ok(
        root,
        "plan",
        "review-correct",
        Some(&prepared["request_template"]),
    );
    let read = ng002_cli_ok(root, "plan", "readiness", Some(&read_input));
    assert_eq!(
        read["readiness"]["ready"], false,
        "correction PASS cannot erase the open Finding"
    );
    candidate["revision"] = json!(3);
    candidate["goal"] = json!("Deliver the explicitly clarified complete public Plan");
    let cut = ng002_cli_ok(root, "validate", "project", None);
    let revise = json!({"protocol":"keelume/1","schema_version":2,"generation_id":generation,
        "project_id":"CLI","operation_id":digest(operation),"operation_epoch":cut["operation_epoch"],"route":"plan_revise",
        "actor_reference":"plan-courier","author_reference":"plan-author",
        "confirmation":{"actor_reference":"plan-courier","statement":"Publish the clarified candidate"},
        "expected_planning_root":cut["planning_root"],"workspace_binding_digest":cut["workspace_binding_digest"],
        "previous":{"plan_id":"P","revision":2},"candidate":candidate,
        "markdown_body":"# Clarified CLI candidate\n","additional_contributions":[],
        "revision_basis":{"expected_review_state_root":read["review_state_root"],
            "finding_batch_root":read["readiness"]["finding_batch_root"],
            "participant_basis_root":read["participant_basis"]["root"]}});
    operation += 1;
    ng002_cli_ok(root, "plan", "revise", Some(&revise));
    read_input["candidate_ref"]["revision"] = json!(3);
    let revised = ng002_cli_ok(root, "plan", "review-packet", Some(&read_input));
    assert!(
        !revised["coverage"]["carried"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    let roots = revised["packets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|facts| facts["packet"]["packet_root"].clone())
        .collect::<Vec<_>>();
    assert!(!roots.is_empty());
    for packet_root in roots {
        let read = ng002_cli_ok(root, "plan", "review-packet", Some(&read_input));
        let mut input = ng002_cli_prepare_input(&read, &packet_root, operation);
        operation += 1;
        for disposition in input["request"]["predecessor_dispositions"]
            .as_array_mut()
            .unwrap()
        {
            disposition["decision"] = json!("not_applicable");
            disposition["applicability_reason"] =
                json!("The clarified boundary removes the original ambiguity");
        }
        let prepared = ng002_cli_ok(root, "plan", "submission-prepare", Some(&input));
        ng002_cli_ok(
            root,
            "plan",
            "review-record",
            Some(&prepared["request_template"]),
        );
    }
    let before = support::file_snapshot(&root.join(".keelume"));
    let ready = ng002_cli_ok(root, "plan", "readiness", Some(&read_input));
    assert_eq!(ready["readiness"]["ready"], true);
    assert_eq!(ready["write_authorized"], false);
    let handoff = json!({"protocol":"keelume/1","schema_version":1,"kind":"plan","packet_request":read_input});
    assert_eq!(
        ng002_cli_ok(root, "context", "review-handoff", Some(&handoff))["packet"],
        ready
    );
    let history = json!({"protocol":"keelume/1","schema_version":1,"generation_id":generation,
        "project_id":"CLI","kind":"plan","limit":1,"continuation":null});
    let first = ng002_cli_ok(root, "query", "history", Some(&history));
    assert_eq!(first["continuation"]["schema_version"], 2);
    let mut next = history;
    next["continuation"] = first["continuation"].clone();
    let second = ng002_cli_ok(root, "query", "history", Some(&next));
    for (index, (page, revision, route)) in
        [(&first, 1, "plan_save_draft"), (&second, 2, "plan_freeze")]
            .into_iter()
            .enumerate()
    {
        assert_eq!(page["schema_version"], 2);
        assert_eq!(page["items"].as_array().unwrap().len(), 1);
        let row = &page["items"][0];
        let expected_receipt = &candidate_receipts[index];
        assert_eq!(row["route"], route);
        assert_eq!(
            row["conclusion"]["candidate_ref"],
            json!({"plan_id":"P","revision":revision})
        );
        let mut receipt = row["conclusion"].clone();
        receipt["event"] = row["event"].clone();
        assert_eq!(&receipt, expected_receipt);
        assert_eq!(row["artifacts"], json!([expected_receipt["artifact"]]));
        assert_eq!(row["judgment"]["kind"], "plan_candidate");
        assert_eq!(row["judgment"]["artifact"], expected_receipt["artifact"]);
        assert_eq!(row["support_outputs"], "not_retained");
        assert!(row["artifacts"][0].get("model_json").is_none());
        assert!(row["artifacts"][0].get("markdown_body").is_none());
    }
    let init_query = ng002_cli_ok(root, "query", "operation", Some(&init));
    assert_eq!(init_query["outcome"], "exact");
    assert_eq!(init_query["source_observation"], "settled");
    assert_eq!(support::file_snapshot(&root.join(".keelume")), before);
    // Delivered current decoders reject malformed requests; legacy Evidence
    // record remains unavailable. None may change this retained Plan history.
    for (group, action, code) in [
        ("attempt", "review", "corrupt_attempt_event"),
        ("attempt", "resume", "corrupt_attempt_event"),
        ("evidence", "record", "not_yet_migrated"),
        ("release", "reconcile", "invalid_event"),
    ] {
        let (success, result) = ng002_cli(root, group, action, Some(&json!({})));
        assert!(!success);
        assert_eq!(result["error"]["code"], code, "{group} {action}");
    }
    assert_eq!(support::file_snapshot(&root.join(".keelume")), before);
    let (saved, receipt) = saved.unwrap();
    assert_eq!(
        ng002_cli_ok(root, "draft", "plan-save", Some(&saved))["receipt"],
        receipt["receipt"]
    );
    assert_eq!(
        ng002_cli_ok(root, "validate", "project", None)["valid"],
        true
    );
}

fn git(root: &Path, args: &[&str]) {
    let output = Command::new("git")
        .args(args)
        .current_dir(root)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn digest(value: u64) -> String {
    format!("sha256:{value:064x}")
}

fn canonical(value: &Value) -> Vec<u8> {
    fn sorted(value: &Value) -> Value {
        match value {
            Value::Object(object) => {
                let mut keys = object.keys().collect::<Vec<_>>();
                keys.sort_unstable();
                let mut result = serde_json::Map::new();
                for key in keys {
                    result.insert(key.clone(), sorted(&object[key]));
                }
                Value::Object(result)
            }
            Value::Array(items) => Value::Array(items.iter().map(sorted).collect()),
            other => other.clone(),
        }
    }
    serde_json::to_vec(&sorted(value)).unwrap()
}

fn sha256(bytes: &[u8]) -> String {
    format!("sha256:{:x}", Sha256::digest(bytes))
}
