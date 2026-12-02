use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    os::unix::fs::MetadataExt,
    path::Path,
    process::{Command, Output, Stdio},
};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

fn repository() -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    for args in [
        vec!["init", "-q"],
        vec![
            "-c",
            "user.name=NG CLI",
            "-c",
            "user.email=ng-cli@example.invalid",
            "commit",
            "--allow-empty",
            "-q",
            "-m",
            "base",
        ],
    ] {
        let output = Command::new("git")
            .current_dir(root.path())
            .args(args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    root
}

fn cli_command(root: &Path, group: &str, action: &str) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_keelume"));
    command
        .args(["--json", "--project-root"])
        .arg(root)
        .arg("--implementation-root")
        .arg(root)
        .args([group, action])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

fn capture_cli(mut command: Command, input: Option<&[u8]>) -> Output {
    if input.is_some() {
        command.args(["--request", "-"]);
    }
    let mut child = command.spawn().unwrap();
    if let Some(bytes) = input {
        child.stdin.take().unwrap().write_all(bytes).unwrap();
    }
    child.wait_with_output().unwrap()
}

fn run_output(root: &Path, group: &str, action: &str, input: Option<&[u8]>) -> Output {
    capture_cli(cli_command(root, group, action), input)
}

fn run(root: &Path, group: &str, action: &str, input: Option<&[u8]>) -> (bool, Value) {
    let output = run_output(root, group, action, input);
    let value = serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "{error}; stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    });
    (output.status.success(), value)
}

fn help_command(directory: &Path, arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_keelume"))
        .current_dir(directory)
        .args(arguments)
        .output()
        .unwrap()
}

#[test]
fn cli_help_discovers_groups_and_actions_without_a_project() {
    let empty = tempfile::tempdir().unwrap();
    for alias in ["--help", "-h"] {
        let output = help_command(empty.path(), &[alias]);
        assert!(output.status.success(), "{output:?}");
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(text.contains("--project-root") && text.contains("work-package"));
    }
    let root = help_command(empty.path(), &["--json", "help"]);
    assert!(root.status.success(), "{root:?}");
    let root: Value = serde_json::from_slice(&root.stdout).unwrap();
    assert_eq!(root["ok"], true);
    assert!(
        root["data"]["groups"]["work-package"]
            .as_str()
            .is_some_and(|description| !description.trim().is_empty())
    );

    let group = help_command(empty.path(), &["help", "work-package"]);
    assert!(group.status.success(), "{group:?}");
    assert!(
        String::from_utf8(group.stdout)
            .unwrap()
            .contains("revise-frozen")
    );

    let action = help_command(empty.path(), &["--json", "init", "project", "--help"]);
    assert!(action.status.success(), "{action:?}");
    let action: Value = serde_json::from_slice(&action.stdout).unwrap();
    assert_eq!(action["ok"], true);
    assert_eq!(action["data"]["group"], "init");
    assert_eq!(action["data"]["action"], "project");
    assert!(
        action["data"]["usage"]
            .as_str()
            .unwrap()
            .contains("--request")
    );
    assert_eq!(fs::read_dir(empty.path()).unwrap().count(), 0);
}

#[test]
fn cli_help_preserves_strict_parsing_and_request_path_values() {
    let empty = tempfile::tempdir().unwrap();
    let unknown = help_command(
        empty.path(),
        &["--json", "init", "no-such-action", "--help"],
    );
    assert!(!unknown.status.success());
    let unknown: Value = serde_json::from_slice(&unknown.stdout).unwrap();
    assert_eq!(unknown["ok"], false);

    let duplicate = help_command(empty.path(), &["--json", "--json", "--help"]);
    assert!(!duplicate.status.success());
    let duplicate: Value = serde_json::from_slice(&duplicate.stdout).unwrap();
    assert_eq!(duplicate["error"]["code"], "duplicate_flag");

    let mut command = cli_command(empty.path(), "init", "project");
    command
        .current_dir(empty.path())
        .args(["--request", "--help"]);
    let missing_file = capture_cli(command, None);
    assert!(!missing_file.status.success());
    let missing_file: Value = serde_json::from_slice(&missing_file.stdout).unwrap();
    assert_eq!(missing_file["error"]["code"], "io");
}

#[path = "../../../fixtures/work-package/transport.rs"]
mod work_package_transport;
use work_package_transport::{
    expand_bundle as expand_cli_bundle, expand_work_package_facts_oracle,
    work_package_fixture_facts, work_package_responsibility_rows,
};

const CANONICAL_HANDOFF_ADD_ARGS: &[&str] =
    include!("../../../fixtures/pending-recovery/git-add-arguments.inc");

const CHECK_APPLICABILITY_ENCODING: bool = true;

fn fixture_assignment_root(preimage: &Value) -> Result<String, &'static str> {
    // Canonical V1 rejects floats; the independent byte oracle is general JSON.
    let mut pending = vec![preimage];
    while let Some(value) = pending.pop() {
        match value {
            Value::Number(number) if number.as_i64().is_none() && number.as_u64().is_none() => {
                return Err("assignment_root");
            }
            Value::Array(items) => pending.extend(items),
            Value::Object(object) => pending.extend(object.values()),
            _ => {}
        }
    }
    Ok(sha256(&canonical(preimage)))
}

fn fixture_source_key_matches(value: &Value, key: &str) -> bool {
    canonical(value) == key.as_bytes()
}

fn cli_fixture_data(group: &str, action: &str, mut data: Value) -> Value {
    if group == "plan" && matches!(action, "review-packet" | "readiness") {
        data = expand_cli_bundle(&data);
    }
    if group == "work-package" || (group == "query" && action == "work-package") {
        if let Some(facts) = data.get("facts") {
            data["facts"] = work_package_fixture_facts(facts);
        }
    }
    if group == "context" && action == "review-handoff" && data["packet"]["facts"].is_object() {
        data["packet"]["facts"] = work_package_fixture_facts(&data["packet"]["facts"]);
    }
    if let Some(facts) = data.get("current_work_package_applicability") {
        work_package_responsibility_rows(facts).expect("valid standalone grouped applicability");
    }
    if let Some(preview) = data.get("qualification_preview") {
        assert_eq!(
            preview["algorithm"],
            "keelume.work_package.plan-qualification-preview.v1"
        );
        work_package_responsibility_rows(preview)
            .expect("valid self-contained qualification preview");
    }
    data
}

fn cli_semantic_oracle_data(group: &str, action: &str, mut data: Value) -> Value {
    // Only semantic test assertions dereference; process timing/output bytes remain the actual wire.
    if group == "plan"
        && (matches!(action, "review-packet" | "readiness")
            || data.get("qualification_preview").is_some())
    {
        data = expand_cli_bundle(&data);
    }
    if group == "work-package" || (group == "query" && action == "work-package") {
        if let Some(facts) = data.get("facts") {
            let expanded = expand_work_package_facts_oracle(facts);
            data["facts"] = expanded;
        }
    }
    if group == "context" && action == "review-handoff" && data["packet"]["facts"].is_object() {
        data["packet"]["facts"] = expand_work_package_facts_oracle(&data["packet"]["facts"]);
    }
    if let Some(facts) = data.get("current_work_package_applicability") {
        let mut expanded = expand_work_package_facts_oracle(facts);
        expanded.as_object_mut().unwrap().remove("common");
        data["current_work_package_applicability"] = expanded;
    }
    data
}

fn cli_history_receipt(row: &Value) -> Value {
    let mut receipt = row["conclusion"].clone();
    receipt["event"] = row["event"].clone();
    receipt
}

fn ng003_cli_plan_sources<'a>(bundle: &'a Value, reference: &Value) -> &'a [Value] {
    use std::collections::{BTreeMap, BTreeSet};
    let hash = |value: &Value| json!(sha256(&canonical(value)));
    assert_eq!(bundle["encoding"], "plan-commitment-source-bundle-v3");
    assert_eq!(bundle.as_object().unwrap().len(), 3);
    let mut assignments = BTreeMap::new();
    let mut previous = None;
    for entry in bundle["assignments"].as_array().unwrap() {
        assert_eq!(entry.as_object().unwrap().len(), 2);
        let root = entry["assignment_root"].as_str().unwrap();
        assert!(previous.is_none_or(|previous| previous < root));
        previous = Some(root);
        let original = &entry["assignment"];
        assert_eq!(original.as_object().unwrap().len(), 3);
        assert_eq!(
            entry["assignment_root"],
            hash(&json!({"algorithm":"keelume.plan.source-assignment.v1",
            "owner_work_package_id":original["owner_work_package_id"],"required_support":original["required_support"],"scope":original["scope"]}))
        );
        assignments.insert(root, original);
    }
    let mut used = BTreeSet::new();
    let mut previous = None;
    for endpoint in bundle["endpoints"].as_array().unwrap() {
        assert_eq!(endpoint.as_object().unwrap().len(), 2);
        let root = endpoint["endpoint_root"].as_str().unwrap();
        assert!(previous.is_none_or(|previous| previous < root));
        previous = Some(root);
        let sources = endpoint["sources"].as_array().unwrap();
        assert!(
            sources
                .windows(2)
                .all(|pair| pair[0]["id"].as_str().unwrap() < pair[1]["id"].as_str().unwrap())
        );
        for source in sources {
            assert_eq!(source.as_object().unwrap().len(), 4);
            assert_eq!(
                source["id"],
                hash(
                    &json!({"algorithm":"keelume.plan.commitment-source-id.v1","key":source["key"]})
                )
            );
            assert_eq!(
                source["root"],
                hash(
                    &json!({"algorithm":"keelume.plan.commitment-source.v2","key":source["key"],"content":source["content"]})
                )
            );
            if source["key"]["kind"] == "responsibility_source" {
                assert_eq!(source["content"].as_object().unwrap().len(), 2);
                let assignment = source["content"]["assignment_ref"].as_str().unwrap();
                assert!(assignments.contains_key(assignment));
                used.insert(assignment);
            }
        }
        assert_eq!(
            endpoint["endpoint_root"],
            hash(
                &json!({"domain":"keelume/current/plan-commitment-endpoint/v4",
            "sources":sources.iter().map(|source| json!({"id":source["id"],"root":source["root"]})).collect::<Vec<_>>()})
            )
        );
    }
    assert!(used.iter().copied().eq(assignments.keys().copied()));
    assert_eq!(reference.as_object().unwrap().len(), 1);
    bundle["endpoints"]
        .as_array()
        .unwrap()
        .iter()
        .find(|endpoint| endpoint["endpoint_root"] == reference["endpoint_ref"])
        .expect("closed endpoint reference")["sources"]
        .as_array()
        .unwrap()
}

// Small transport-only literals exercise the CLI's own consumer before any
// process/lifecycle work. Product legality remains the genuine public flows.
#[test]
fn ng003_cli_current_work_package_bundle_relations_and_nested_preview_are_closed() {
    let literal = json!({"$ref":"/original-text-not-a-transport-target"});
    let source_ref = json!({"kind":"requirement","requirement_id":"R"});
    let usage = json!({"consumer_work_package_id":"T","consumer_definition":"consumer",
        "provider_work_package_id":"P","provider_definition":"provider","source_refs":[source_ref]});
    let mut use_key = usage.clone();
    use_key["kind"] = json!("guarantee_use");
    let document = json!({"kind":"other","locator":"fixture://normative",
        "observed_digest":format!("sha256:{}", "8".repeat(64))});
    let normative = json!({"source":document,"purpose":"normative","source_refs":[source_ref]});
    let normative_key = json!({"kind":"source_purpose","source":document});
    let originals = [
        json!({"key":use_key,"content":{"declaration":usage,
            "sources":[{"source_ref":source_ref,"content":literal}]}}),
        json!({"key":normative_key,"content":{"declaration":normative,
            "sources":[{"source_ref":source_ref,"content":literal}]}}),
        json!({"key":{"kind":"work_package_membership","work_package_id":"T"},"content":{"work_package_id":"T"}}),
    ];
    assert!(
        originals
            .windows(2)
            .all(|pair| canonical(&pair[0]["key"]) < canonical(&pair[1]["key"]))
    );
    let mut sources = originals.iter().map(|row| json!({
        "id":sha256(&canonical(&json!({"algorithm":"keelume.plan.commitment-source-id.v1","key":row["key"]}))),
        "key":row["key"],"content":row["content"],
        "root":sha256(&canonical(&json!({"algorithm":"keelume.plan.commitment-source.v2","key":row["key"],"content":row["content"]})))
    })).collect::<Vec<_>>();
    sources.sort_by(|a, b| a["id"].as_str().unwrap().cmp(b["id"].as_str().unwrap()));
    let facts = json!({"domain":"keelume/current/work_package-plan-facts/v4","facts_version":4,
        "work_package_ids":["T"],"responsibility_classification":"known","source_assignments":[],
        "source_review_bindings":[],"commitment_sources":sources,
        "responsibility_contract":{"version":2,"guarantee_uses":[usage],"source_document_roles":[normative]}});
    let facts_ref = sha256(&canonical(&facts));
    let mut expected_local = serde_json::Map::new();
    let rows = originals.iter().map(|row| {
        let index = sources.iter().position(|source| source["key"] == row["key"]).unwrap();
        let key = String::from_utf8(canonical(&row["key"])).unwrap();
        expected_local.insert(key.clone(), row["content"].clone());
        json!({"source_index":index,"key":key,
            "value":{"$ref":format!("/common/plan_facts/0/facts/commitment_sources/{index}/content")}})
    }).collect::<Vec<_>>();
    let responsibility = json!({"work_package":{"$ref":"/common/responsibility_projections/0/value"},
        "consumed_guarantees":[use_key],"normative_sources":[normative_key],"execution_dependencies":[]});
    let preview = json!({"algorithm":"keelume.work_package.plan-qualification-preview.v1",
        "facts_encoding":"work_package-facts-v5-with-bundle-json-pointers","reference_base":"this_bundle",
        "root_scheme":"keelume.work_package.composed-roots.v4",
        "common":{"plan_facts":[{"facts_root":facts_ref,"facts":facts}],
            "responsibility_rows":[{"facts_ref":facts_ref,"rows":rows}],
            "responsibility_projections":[{"facts_ref":facts_ref,"work_package_id":"T","purpose":"responsibility-local-v1",
                "present":true,"classification":"known","value":[0,1,2]}]},
        "work_packages":[{"work_package_id":"T","comparison":{"before":responsibility,"after":responsibility}}]});
    assert_eq!(work_package_responsibility_rows(&preview).unwrap().len(), 3);
    let expected = json!({"work_package":expected_local,"consumed_guarantees":[use_key],
        "normative_sources":[normative_key],"execution_dependencies":[]});
    let outer = json!({"qualification_preview":preview,"candidate_artifact":{"model_json":literal},
        "preparation":{"literal":literal},"common":preview["common"]});
    let ordinary = cli_fixture_data("plan", "commitment-prepare", outer.clone());
    assert_eq!(
        ordinary, outer,
        "ordinary consumer keeps the actual grouped wire"
    );
    let decoded = cli_semantic_oracle_data("plan", "commitment-prepare", outer.clone());
    for side in ["before", "after"] {
        assert_eq!(
            decoded["qualification_preview"]["work_packages"][0]["comparison"][side],
            expected
        );
    }
    assert_eq!(decoded["candidate_artifact"], outer["candidate_artifact"]);
    assert_eq!(decoded["preparation"], outer["preparation"]);
    assert_eq!(decoded["common"], outer["common"]);
    let mut applicability = preview.clone();
    applicability["algorithm"] = json!("keelume.work_package.current-applicability.v4");
    applicability["applicability_encoding"] =
        json!("work_package-applicability-v6-with-bundle-json-pointers");
    let status = cli_semantic_oracle_data(
        "status",
        "project",
        json!({"current_work_package_applicability":applicability}),
    );
    assert_eq!(
        status["current_work_package_applicability"]["work_packages"][0]["comparison"]["before"],
        expected
    );
    for (field, old) in [
        (
            "algorithm",
            json!("keelume.work_package.current-applicability.v3"),
        ),
        (
            "applicability_encoding",
            json!("work_package-applicability-v5-with-bundle-json-pointers"),
        ),
    ] {
        let mut wrong = applicability.clone();
        wrong[field] = old;
        assert_eq!(work_package_responsibility_rows(&wrong), Err("encoding"));
    }
    for row in [0, 1] {
        let mut wrong = preview.clone();
        let source = rows[row]["source_index"].as_u64().unwrap() as usize;
        wrong["common"]["responsibility_rows"][0]["rows"][row]["value"] = json!({
            "$ref":format!("/common/plan_facts/0/facts/commitment_sources/{}/content",(source+1)%sources.len())
        });
        assert_eq!(
            work_package_responsibility_rows(&wrong),
            Err("leaf_endpoint")
        );
    }
    for (field, value) in [
        (
            "facts_encoding",
            json!("work_package-facts-v4-with-bundle-json-pointers"),
        ),
        (
            "root_scheme",
            json!("keelume.work_package.composed-roots.v3"),
        ),
    ] {
        let mut old = preview.clone();
        old[field] = value;
        assert_eq!(work_package_responsibility_rows(&old), Err("encoding"));
    }
    let mut mixed = preview.clone();
    mixed["common"]["plan_facts"][0]["facts"]["facts_version"] = json!(3);
    assert_eq!(
        work_package_responsibility_rows(&mixed),
        Err("facts_version")
    );
    for field in ["guarantee_uses", "source_document_roles"] {
        let mut incomplete = preview.clone();
        incomplete["common"]["plan_facts"][0]["facts"]["responsibility_contract"]
            .as_object_mut()
            .unwrap()
            .remove(field);
        assert_eq!(
            work_package_responsibility_rows(&incomplete),
            Err("projection_classification")
        );
    }
    let mut missing_inner = outer.clone();
    let source = rows[0]["source_index"].as_u64().unwrap() as usize;
    missing_inner["qualification_preview"]["common"]["plan_facts"][0]["facts"]
        ["commitment_sources"][source]
        .as_object_mut()
        .unwrap()
        .remove("content");
    assert_eq!(
        work_package_responsibility_rows(&missing_inner["qualification_preview"]),
        Err("leaf_missing")
    );
    assert!(
        std::panic::catch_unwind(|| expand_cli_bundle(&missing_inner)).is_err(),
        "a complete outer table cannot rescue a missing inner leaf"
    );
    let mut wrong_preview = outer;
    wrong_preview["qualification_preview"]["facts_encoding"] =
        json!("work_package-facts-v4-with-bundle-json-pointers");
    assert!(std::panic::catch_unwind(|| expand_cli_bundle(&wrong_preview)).is_err());
}

#[test]
fn ng003_cli_current_plan_source_bundle_has_independent_roots_and_closed_refs() {
    let hash = |value: &Value| json!(sha256(&canonical(value)));
    let literal = json!({"$ref":"/opaque-plan-original"});
    let source_ref = json!({"kind":"requirement","requirement_id":"R"});
    let assignment = json!({"owner_work_package_id":"P","required_support":{"kind":"work_packages","work_package_ids":[]},"scope":["P"]});
    let assignment_root = hash(&json!({"algorithm":"keelume.plan.source-assignment.v1",
        "owner_work_package_id":assignment["owner_work_package_id"],"required_support":assignment["required_support"],"scope":assignment["scope"]}));
    let usage = json!({"consumer_work_package_id":"T","consumer_definition":"consumer",
        "provider_work_package_id":"P","provider_definition":"provider","source_refs":[source_ref]});
    let mut use_key = usage.clone();
    use_key["kind"] = json!("guarantee_use");
    let document =
        json!({"kind":"other","locator":"fixture://normative","observed_digest":hash(&literal)});
    let rows = [
        json!({"key":{"kind":"responsibility_source","source_ref":source_ref},
            "content":{"content":literal,"assignment_ref":assignment_root}}),
        json!({"key":use_key,"content":{"declaration":usage,"sources":[{"source_ref":source_ref,"content":literal}]}}),
        json!({"key":{"kind":"source_purpose","source":document},
            "content":{"declaration":{"source":document,"purpose":"normative","source_refs":[source_ref]},
                "sources":[{"source_ref":source_ref,"content":literal}]}}),
    ];
    let mut sources = rows.iter().map(|row| json!({
        "id":hash(&json!({"algorithm":"keelume.plan.commitment-source-id.v1","key":row["key"]})),
        "key":row["key"],"content":row["content"],
        "root":hash(&json!({"algorithm":"keelume.plan.commitment-source.v2","key":row["key"],"content":row["content"]}))
    })).collect::<Vec<_>>();
    sources.sort_by(|a, b| a["id"].as_str().unwrap().cmp(b["id"].as_str().unwrap()));
    let endpoint_root = hash(
        &json!({"domain":"keelume/current/plan-commitment-endpoint/v4",
        "sources":sources.iter().map(|source|json!({"id":source["id"],"root":source["root"]})).collect::<Vec<_>>()}),
    );
    let bundle = json!({"encoding":"plan-commitment-source-bundle-v3",
        "assignments":[{"assignment_root":assignment_root,"assignment":assignment}],
        "endpoints":[{"endpoint_root":endpoint_root,"sources":sources}]});
    let reference = json!({"endpoint_ref":endpoint_root});
    assert_eq!(
        ng003_cli_plan_sources(&bundle, &reference),
        sources.as_slice()
    );
    let rejected = |changed: &Value, reference: &Value| {
        assert!(
            std::panic::catch_unwind(|| {
                ng003_cli_plan_sources(changed, reference);
            })
            .is_err()
        );
    };
    let mut old = bundle.clone();
    old["encoding"] = json!("plan-commitment-source-bundle-v2");
    rejected(&old, &reference);
    let mut old_endpoint = bundle.clone();
    let old_root = hash(
        &json!({"domain":"keelume/current/plan-commitment-endpoint/v3",
        "sources":sources.iter().map(|source|json!({"id":source["id"],"root":source["root"]})).collect::<Vec<_>>()}),
    );
    old_endpoint["endpoints"][0]["endpoint_root"] = old_root.clone();
    rejected(&old_endpoint, &json!({"endpoint_ref":old_root}));
    let mut missing_assignment = bundle.clone();
    missing_assignment["assignments"] = json!([]);
    rejected(&missing_assignment, &reference);
    let mut corrupt = bundle.clone();
    corrupt["endpoints"][0]["sources"][0]["content"] = json!({"replacement":"unbound"});
    rejected(&corrupt, &reference);
    let mut unordered = bundle.clone();
    unordered["endpoints"][0]["sources"]
        .as_array_mut()
        .unwrap()
        .reverse();
    rejected(&unordered, &reference);
    rejected(
        &bundle,
        &json!({"endpoint_ref":format!("sha256:{}", "f".repeat(64))}),
    );
}

fn ng003_cli_data(root: &Path, group: &str, action: &str, input: Option<&Value>) -> Value {
    cli_fixture_data(
        group,
        action,
        ng003_cli_wire_data(root, group, action, input),
    )
}

fn ng003_cli_oracle_data(root: &Path, group: &str, action: &str, input: Option<&Value>) -> Value {
    cli_semantic_oracle_data(
        group,
        action,
        ng003_cli_wire_data(root, group, action, input),
    )
}

fn ng003_cli_wire_data(root: &Path, group: &str, action: &str, input: Option<&Value>) -> Value {
    let caller_started = std::time::Instant::now();
    let encoding_started = std::time::Instant::now();
    let bytes = input.map(canonical);
    let request_encode_ns = encoding_started.elapsed().as_nanos();
    let started = std::time::Instant::now();
    let output = run_output(root, group, action, bytes.as_deref());
    let process_ns = started.elapsed().as_nanos();
    let decoding_started = std::time::Instant::now();
    let decoded = serde_json::from_slice::<Value>(&output.stdout);
    let response_decode_ns = decoding_started.elapsed().as_nanos();
    // Preserve process observations even when JSON decoding is refused.
    let caller_call_ns = caller_started.elapsed().as_nanos();
    eprintln!(
        "NG003 CLI group={group} action={action} elapsed_ns={process_ns} status={:?} stdout_bytes={} stderr_bytes={} request_bytes={} request_encode_ns={request_encode_ns} response_decode_ns={response_decode_ns} caller_call_ns={caller_call_ns}",
        output.status.code(),
        output.stdout.len(),
        output.stderr.len(),
        bytes.as_ref().map_or(0, Vec::len)
    );
    // Test-harness caller boundary: before encoding through complete response
    // JSON decode, excluding diagnostic emission, assertions and data cloning.
    // elapsed_ns retains the original process/capture interval. Nested, not additive.
    let value = decoded.unwrap();
    assert!(output.stderr.is_empty(), "{group} {action}: {output:?}");
    assert!(output.status.success(), "{group} {action}: {value}");
    assert_eq!(value["ok"], true);
    assert_eq!(value["command"], json!({"group":group,"action":action}));
    value["data"].clone()
}

#[test]
fn ng005_cli_issue_intake_is_visible_without_work_package_and_queries_original_operations() {
    let repository = repository();
    let root = repository.path();
    ng003_cli_data(root, "init", "project", Some(&request()));
    let initial = ng003_cli_data(root, "validate", "project", None);
    let record = json!({"protocol":"keelume/1","schema_version":1,
        "project_id":"P","generation_id":initial["generation_id"],"operation_epoch":initial["operation_epoch"],
        "operation_id":sha256(b"ng005-cli-issue-original"),"actor_reference":"issue-courier",
        "confirmation":{"actor_reference":"issue-courier","statement":"Register the complete reported Issue"},
        "expected_planning_root":initial["planning_root"],"workspace_binding_digest":initial["workspace_binding_digest"],
        "route":"issue_record","decision":null,"observed_revocations":[],
        "record":{"kind":"general","source":{"kind":"implementer","original_proposer":"reporter",
            "registered_by":"issue-courier","relay":["relay-one"],"source_reference":"fixture://issue-intake"},
            "content":"A bounded follow-up with no WorkPackage yet","impact_bindings":[],"links":[]}});
    let prepare_input = json!({"protocol":"keelume/1","schema_version":1,"kind":"issue_operation_preparation",
        "operation_id":record["operation_id"],"actor_reference":record["actor_reference"],
        "confirmation":record["confirmation"]["statement"],"intent":{"action":"record","record":record["record"]},
        "decision":null,"observed_revocations":[]});
    let before_prepare = tree(root);
    let prepared = ng003_cli_data(root, "issue", "record-prepare", Some(&prepare_input));
    assert_eq!(prepared["request"], record);
    assert_eq!(tree(root), before_prepare);
    let record = prepared["request"].clone();
    let recorded = ng003_cli_data(root, "issue", "record", Some(&record));
    let (ok, known) = run(
        root,
        "issue",
        "record-prepare",
        Some(&canonical(&prepare_input)),
    );
    assert!(!ok);
    assert_eq!(known["error"]["code"], "prepare_operation_already_recorded");
    let id = recorded["receipt"]["issue_id"].clone();
    assert!(
        id.as_str()
            .is_some_and(|value| value.starts_with("sha256:"))
    );
    assert_eq!(recorded["commit"], "committed");
    let mut read = json!({"protocol":"keelume/1","schema_version":1,"kind":"issue_read",
        "project_id":"P","generation_id":initial["generation_id"],"expected_planning_root":null,
        "selection":{"mode":"current","issue_id":id}});
    let current = ng003_cli_data(root, "issue", "current", Some(&read));
    assert_eq!(current["facts"]["result"]["item"]["issue"]["id"], id);
    assert_eq!(
        current["facts"]["result"]["item"]["issue"]["source"]["original_proposer"],
        "reporter"
    );
    assert_eq!(
        current["facts"]["result"]["item"]["issue"]["body"]["fields"]["decision"],
        "pending"
    );
    let before = current_segment_snapshot(root);
    let exact = ng003_cli_data(root, "query", "operation", Some(&record));
    assert_eq!(exact["outcome"], "exact");
    assert_eq!(exact["receipt"], recorded["receipt"]);
    assert_eq!(
        ng003_cli_data(root, "issue", "record", Some(&record))["receipt"],
        recorded["receipt"]
    );
    let mut different = record.clone();
    different["record"]["content"] = json!("Different original under the same operation");
    assert_eq!(
        ng003_cli_data(root, "query", "operation", Some(&different))["outcome"],
        "conflict"
    );
    read["selection"] = json!({"mode":"history","issue_id":id,"limit":10,"after_sequence":null});
    let history = ng003_cli_data(root, "issue", "history", Some(&read));
    assert_eq!(history["facts"]["result"]["items"][0]["request"], record);
    read["selection"] = json!({"mode":"list","limit":10,"after":null});
    let list = ng003_cli_data(root, "issue", "list", Some(&read));
    assert_eq!(
        list["facts"]["result"]["items"].as_array().unwrap().len(),
        1
    );
    assert_eq!(current_segment_snapshot(root), before);
    let status = ng003_cli_data(root, "status", "project", None);
    assert!(status["selected_plan"].is_null());
    assert_eq!(status["issues"]["summary"]["total"], 1);

    // Complete public grant reuse and issuer revocation need no WorkPackage or Plan.
    let current = ng003_cli_data(root, "validate", "project", None);
    let mut change = record.clone();
    change.as_object_mut().unwrap().remove("record");
    change["route"] = json!("issue_change");
    change["issue_id"] = id.clone();
    change["operation_id"] = json!(sha256(b"ng005-cli-inline-decision"));
    change["actor_reference"] = json!("issue-delegate");
    change["confirmation"]["actor_reference"] = json!("issue-delegate");
    change["expected_planning_root"] = current["planning_root"].clone();
    change["change"] = json!({"kind":"general","change":{
        "fields":{"content":"A bounded follow-up with no WorkPackage yet","impact_bindings":[],
            "decision":"deferred","reason":"Wait for the agreed revisit",
            "revisit_conditions":["Next Plan"],"links":[]},
        "provenance_correction":null,"note":null}});
    change["decision"] = json!({"authority":"delegated","transport":"direct",
        "decision_id":sha256(b"ng005-cli-decision-original"),"decision_maker_reference":"issue-delegate",
        "subject_root":null,"statement":"Defer this exact Issue","source_reference":"fixture://issue-decision",
        "original_text":"I defer this exact Issue under the supplied grant.",
        "grant":{"kind":"inline","grant":{"protocol":"keelume/1","schema_version":1,
            "grant_id":sha256(b"ng005-cli-grant"),"issuer_reference":"issue-human",
            "delegate_reference":"issue-delegate","project_id":"P","generation_id":initial["generation_id"],
            "issue_id":id,"allowed_actions":["defer"],"maximum_revision":10,"not_before_unix_ms":null,
            "expires_at_unix_ms":null,"permitted_couriers":[],
            "statement":"Delegate deferral of this Issue","source_reference":"fixture://issue-grant",
            "original_text":"The named delegate may defer this Issue through revision ten."}}});
    let prepared = ng003_cli_data(root, "issue", "decision-prepare", Some(&change));
    let issue = ng003_cli_data(
        root,
        "issue",
        "current",
        Some(&json!({"protocol":"keelume/1","schema_version":1,
        "kind":"issue_read","project_id":"P","generation_id":initial["generation_id"],"expected_planning_root":null,
        "selection":{"mode":"current","issue_id":id}})),
    );
    let semantic = json!({"protocol":"keelume/1","schema_version":1,"kind":"issue_operation_preparation",
        "operation_id":change["operation_id"],"actor_reference":change["actor_reference"],
        "confirmation":change["confirmation"]["statement"],"decision":change["decision"],"observed_revocations":[],
        "intent":{"action":"change","subject":{"issue_id":id,"issue_root":issue["facts"]["result"]["item"]["issue"]["root"]},"change":change["change"]}});
    let complete = ng003_cli_data(root, "issue", "change-prepare", Some(&semantic));
    assert_eq!(
        complete["request"],
        prepared["preparation"]["request_template"]
    );
    let first = complete["request"].clone();
    let first_result = ng003_cli_data(root, "issue", "change", Some(&first));
    read["selection"] = json!({"mode":"history","issue_id":id,"limit":10,"after_sequence":null});
    let history = ng003_cli_data(root, "issue", "history", Some(&read));
    let binding = history["facts"]["result"]["items"][1]["recorded_grant"].clone();
    assert_eq!(binding["operation_id"], first["operation_id"]);
    assert_eq!(
        history["facts"]["result"]["items"][1]["resolved_grant"],
        first["decision"]["grant"]["grant"]
    );

    change["operation_id"] = json!(sha256(b"ng005-cli-recorded-decision"));
    change["expected_planning_root"] =
        ng003_cli_data(root, "validate", "project", None)["planning_root"].clone();
    change["change"]["change"]["note"] = json!("Retain the same deferral");
    change["decision"]["grant"] = binding.clone();
    let prepared = ng003_cli_data(root, "issue", "decision-prepare", Some(&change));
    ng003_cli_data(
        root,
        "issue",
        "change",
        Some(&prepared["preparation"]["request_template"]),
    );

    change["operation_id"] = json!(sha256(b"ng005-cli-revocation"));
    change["actor_reference"] = json!("issue-human");
    change["confirmation"]["actor_reference"] = json!("issue-human");
    change["expected_planning_root"] =
        ng003_cli_data(root, "validate", "project", None)["planning_root"].clone();
    change["decision"] = Value::Null;
    change["observed_revocations"] = json!([{
        "grant_root":binding["grant_root"],"effective_at_unix_ms":0,
        "original":{"decision_id":sha256(b"ng005-cli-revocation-original"),
            "actor_reference":"issue-human","subject_root":null,"statement":"Revoke this Issue grant",
            "source_reference":"fixture://revocation","original_text":"I revoke this exact Issue grant immediately.",
            "permitted_couriers":[]}}]);
    let prepared = ng003_cli_data(root, "issue", "decision-prepare", Some(&change));
    ng003_cli_data(
        root,
        "issue",
        "change",
        Some(&prepared["preparation"]["request_template"]),
    );
    assert_eq!(
        ng003_cli_data(root, "issue", "decision-prepare", Some(&first))["receipt"],
        first_result["receipt"]
    );

    let before = tree(&root.join(".keelume"));
    let mut unsupported = cli_command(&root.join("absent-canonical-root"), "issue", "approve");
    unsupported.args(["--request", "/ng005-absent-request"]);
    let output = capture_cli(unsupported, None);
    let refused: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(!output.status.success());
    assert_eq!(refused["error"]["code"], "not_yet_migrated");
    assert!(!root.join("absent-canonical-root").exists());
    assert_eq!(tree(&root.join(".keelume")), before);
}

// These lifecycle cases exercise ordinary governance without automatic model work.
fn init_governance_fixture(root: &Path) {
    ng003_cli_data(root, "init", "project", Some(&request()));
    fs::OpenOptions::new()
        .append(true)
        .open(root.join(".keelume/materials/preferences.toml"))
        .unwrap()
        .write_all(b"\n[assessment_triggers]\npolicy_nodes = false\nprimary_initiated = false\n")
        .unwrap();
}

#[test]
fn ng003_cli_genuine_approval_selection_preparation_and_original_recovery() {
    let repository = repository();
    let root = repository.path();
    let authority = root.join(".keelume");
    init_governance_fixture(root);
    for args in [
        vec!["add", ".keelume"],
        vec![
            "-c",
            "user.name=NG CLI",
            "-c",
            "user.email=ng-cli@example.invalid",
            "commit",
            "-q",
            "-m",
            "Save genuine current genesis",
        ],
    ] {
        let output = Command::new("git")
            .current_dir(root)
            .args(args)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
    }
    let initial = ng003_cli_data(root, "validate", "project", None);
    let generation = initial["generation_id"].clone();
    let operation_epoch = initial["operation_epoch"].clone();
    let next = std::cell::Cell::new(1_u64);
    let operation = || {
        let value = next.get();
        next.set(value + 1);
        sha256(format!("ng003-cli-operation-{value}").as_bytes())
    };
    let clauses = [
        ("observable_success", "Publish the reviewed Plan decision"),
        ("non_goals", "No Attempt behavior is exercised"),
        ("constraints", "Retain complete original decisions"),
        ("assumptions", "System Git is available"),
        (
            "unacceptable_failures",
            "Never invent approval or write permission",
        ),
    ];
    let exit = "The exact approved Plan can be selected";
    let mut sources = vec![
        json!({"kind":"goal"}),
        json!({"kind":"requirement","requirement_id":"R"}),
        json!({"kind":"milestone_outcome","milestone_id":"M"}),
        json!({"kind":"milestone_exit","milestone_id":"M","text_digest":sha256(&canonical(&json!(exit)))}),
    ];
    sources.extend(clauses.iter().map(|(section, text)| {
        json!({
            "kind":"text","section":section,"text_digest":sha256(&canonical(&json!(text)))
        })
    }));
    let mut candidate = json!({
        "schema_version":1,"id":"P","project_id":"P","revision":1,"state":"draft",
        "goal":"Deliver the declared Plan decision",
        "observable_success":[],"non_goals":[],"constraints":[],"assumptions":[],"unacceptable_failures":[],
        "requirements":[{"id":"R","title":"Publish the reviewed decision","kind":"behavior","owner_work_package_id":"T"}],
        "milestones":[{"id":"M","title":"Delivery","outcome":"A reviewed Plan is selected","exit_conditions":[exit],"work_package_ids":["T"]}],
        "execution_dependencies":[],"selected_frontier":["T"],"sources":[],
        "responsibility_contract":{"version":2,"guarantee_uses":[],"source_document_roles":[],"definitions":[{
            "id":"delivery","source_refs":sources,"owner_work_package_id":"T","required_support":{"kind":"all_work_packages"}
        }]}
    });
    for (section, text) in clauses {
        candidate[section] = json!([text]);
    }
    let mut selector = json!({"protocol":"keelume/1","schema_version":1,
        "generation_id":generation,"project_id":"P","candidate_ref":{"plan_id":"P","revision":1}});
    for (revision, state, group, action, route) in [
        (1, "draft", "draft", "plan-save", "plan_save_draft"),
        (2, "frozen", "plan", "freeze", "plan_freeze"),
    ] {
        candidate["revision"] = json!(revision);
        candidate["state"] = json!(state);
        let intent = json!({"protocol":"keelume/1","schema_version":1,"operation_id":operation(),"route":route,
            "actor_reference":"plan-courier","author_reference":"plan-author",
            "confirmation":{"actor_reference":"plan-courier","statement":"Publish this complete fixture candidate"},
            "previous":if revision == 1 {Value::Null} else {json!({"plan_id":"P","revision":1})},
            "candidate":candidate,"markdown_body":"# CLI Plan\n","additional_contributions":[]});
        let input = ng007_cli_candidate_request(root, "plan", &intent);
        assert_eq!(
            ng003_cli_data(root, group, action, Some(&input))["commit"],
            "committed"
        );
        if revision == 1 {
            let before = tree(&authority);
            let facts = ng003_cli_data(root, "plan", "commitment-prepare", Some(&selector));
            assert_eq!(facts["write_authorized"], false);
            assert_eq!(facts["candidate_artifact"]["model_json"], candidate);
            assert!(
                !ng003_cli_plan_sources(
                    &facts["preparation"]["source_bundle"],
                    &facts["preparation"]["after_sources"]
                )
                .is_empty()
            );
            assert_eq!(facts["preparation"]["baselines"], json!([]));
            assert_eq!(tree(&authority), before);
        }
    }
    selector["candidate_ref"]["revision"] = json!(2);
    let read = ng003_cli_data(root, "plan", "review-packet", Some(&selector));
    let packet_roots = read["packets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["packet"]["packet_root"].clone())
        .collect::<Vec<_>>();
    assert!(!packet_roots.is_empty());
    for packet_root in packet_roots {
        let read = ng003_cli_data(root, "plan", "review-packet", Some(&selector));
        let packet = &read["packets"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["packet"]["packet_root"] == packet_root)
            .unwrap()["packet"];
        let input = json!({"protocol":"keelume/1","schema_version":3,
            "generation_id":generation,"project_id":"P",
            "request":{"operation_epoch":operation_epoch,"operation_id":operation(),"route":"plan_review_record",
                "candidate_ref":selector["candidate_ref"],"packet_root":packet_root,"slot":packet["slot"],
                "reviewer_reference":format!("reviewer-{}-{}",packet["slot"]["lens"].as_str().unwrap(),packet["slot"]["role"].as_str().unwrap()),
                "courier_reference":"review-courier","verdict":"pass","summary":"Consider all assigned fixture obligations",
                "passed_obligations":packet["obligations"].as_array().unwrap().iter().map(|row| json!({"obligation_key":row["key"],"obligation_root":row["obligation_root"]})).collect::<Vec<_>>(),
                "findings":[],"predecessor_dispositions":[],"supporting_context":[]},
            "bindings":{"workspace_binding_digest":null,"candidate_root":null,"participant_basis_root":null,
                "review_coverage_root":null,"expected_planning_root":null,"expected_review_state_root":null,"predecessor_batch_root":null}});
        let before = tree(&authority);
        let prepared = ng003_cli_data(root, "plan", "submission-prepare", Some(&input));
        assert_eq!(prepared["write_authorized"], false);
        assert_eq!(tree(&authority), before);
        ng003_cli_data(
            root,
            "plan",
            "review-record",
            Some(&prepared["request_template"]),
        );
    }
    assert_eq!(
        ng003_cli_data(root, "plan", "readiness", Some(&selector))["readiness"]["ready"],
        true
    );
    let mut originals = Vec::new();
    for (revision, prepare_action, action) in [
        (2, "approval-prepare", "approve"),
        (3, "selection-prepare", "select"),
    ] {
        selector["candidate_ref"]["revision"] = json!(revision);
        let before = tree(&authority);
        let facts = ng003_cli_data(root, "plan", prepare_action, Some(&selector));
        assert_eq!(facts["status"], "facts_only");
        assert_eq!(facts["write_authorized"], false);
        let mut input = facts["bindings"].clone();
        input["operation_id"] = json!(operation());
        input["actor_reference"] = json!("decision-human");
        input["confirmation"] = json!({"actor_reference":"decision-human","statement":"Publish this exact fixture decision"});
        input["observed_revocations"] = json!([]);
        input["decision"] = json!({"authority":"human","transport":"direct","original":{
            "decision_id":operation(),"actor_reference":"decision-human","subject_root":null,
            "statement":"Accept the complete disclosed fixture commitments",
            "source_reference":"fixture://human-original",
            "original_text":"I accept this exact candidate, lineage, delta and all disclosed dispositions in the test fixture.",
            "permitted_couriers":null}});
        if action == "approve" {
            input["commitment_dispositions"] = json!([{
                "before_sources":[],"after_sources":facts["facts"]["preparation"]["delta"]["changed_after"],
                "relation":"add","reason":"Approve these initial fixture commitments","human_decision":null
            }]);
        } else {
            let reuse = facts["facts"]["preparation"]["reusable_approval_dispositions"].clone();
            assert!(!reuse.is_null());
            input["approved_disposition_source"] = reuse;
            input["commitment_dispositions"] = json!([]);
        }
        let mut proposal_input = selector.clone();
        proposal_input["request"] = input;
        let prepared = ng003_cli_data(root, "plan", prepare_action, Some(&proposal_input));
        assert_eq!(prepared["status"], "prepared");
        assert_eq!(prepared["write_authorized"], false);
        assert_eq!(prepared["proposal"]["status"], "proposed_input");
        let original = prepared["proposal"]["request_template"].clone();
        assert_eq!(
            original["decision"]["original"]["original_text"],
            proposal_input["request"]["decision"]["original"]["original_text"]
        );
        assert_eq!(
            ng003_cli_data(root, "query", "operation", Some(&original))["outcome"],
            "missing"
        );
        assert_eq!(tree(&authority), before);
        let mut missing = proposal_input.clone();
        missing["request"]["decision"]["original"]
            .as_object_mut()
            .unwrap()
            .remove("original_text");
        let (ok, rejected) = run(root, "plan", prepare_action, Some(&canonical(&missing)));
        assert!(!ok, "{rejected}");
        assert_eq!(tree(&authority), before);
        if action == "approve" {
            let mut changed = original.clone();
            changed["commitment_dispositions"][0]["reason"] = json!("Unbound replacement reason");
            let (ok, rejected) = run(root, "plan", action, Some(&canonical(&changed)));
            assert!(!ok, "{rejected}");
            assert_eq!(tree(&authority), before);
        }
        let committed = ng003_cli_data(root, "plan", action, Some(&original));
        assert_eq!(committed["commit"], "committed");
        assert_eq!(
            committed["publication"],
            json!({"status":"not_needed","reason":"no_active_attempt"})
        );
        let before = tree(&authority);
        let exact = ng003_cli_data(root, "query", "operation", Some(&original));
        assert_eq!(exact["outcome"], "exact");
        assert_eq!(exact["receipt"], committed["receipt"]);
        let mut changed = original.clone();
        changed["decision"]["original"]["original_text"] =
            json!("Different original under the same operation");
        assert_eq!(
            ng003_cli_data(root, "query", "operation", Some(&changed))["outcome"],
            "conflict"
        );
        assert_eq!(tree(&authority), before);
        originals.push((action, original, committed["receipt"].clone()));
    }
    let selected = json!({"plan_id":"P","revision":3});
    assert_eq!(
        ng003_cli_data(root, "status", "project", None)["selected_plan"],
        selected
    );
    let validation = ng003_cli_data(root, "validate", "project", None);
    assert_eq!(validation["valid"], true);
    assert_eq!(
        validation["current_work_package_applicability"]["selected_plan"],
        selected
    );
    let events = current_segment_snapshot(authority.parent().unwrap());
    for (action, original, receipt) in &originals {
        assert_eq!(
            ng003_cli_data(root, "plan", action, Some(original))["receipt"],
            *receipt
        );
        assert_eq!(
            current_segment_snapshot(authority.parent().unwrap()),
            events
        );
    }
    let history = ng003_cli_data(
        root,
        "query",
        "history",
        Some(&json!({
            "protocol":"keelume/1","schema_version":1,"generation_id":generation,
            "project_id":"P","kind":"plan","limit":100,"continuation":null
        })),
    );
    let decisions = history["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| matches!(row["route"].as_str(), Some("plan_approve" | "plan_select")))
        .collect::<Vec<_>>();
    assert_eq!(decisions.len(), 2);
    for (record, (_, original, receipt)) in decisions.into_iter().zip(&originals) {
        assert_eq!(record["judgment"]["decision"], original["decision"]);
        assert_eq!(
            record["judgment"]["commitment_dispositions"],
            original["commitment_dispositions"]
        );
        assert_eq!(&cli_history_receipt(record), receipt);
    }
    let approved = ng003_cli_wire_data(
        root,
        "query",
        "plan",
        Some(&json!({
        "protocol":"keelume/1","schema_version":1,"generation_id":generation,"project_id":"P","plan_id":"P"})),
    );
    let before = tree(&authority);
    let sources = ng003_cli_wire_data(
        root,
        "plan",
        "commitment-prepare",
        Some(&json!({"protocol":"keelume/1","schema_version":1,
            "generation_id":generation,"project_id":"P",
            "candidate_ref":approved["facts"]["latest_approval"]["reference"]})),
    );
    assert_eq!(sources["write_authorized"], false);
    assert_eq!(tree(&authority), before);
    let projection = &sources["preparation"];
    let baseline = projection["baselines"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["approved"] == approved["facts"]["latest_approval"])
        .unwrap();
    let goal_source = |reference: &Value| {
        ng003_cli_plan_sources(&projection["source_bundle"], reference)
            .iter()
            .find(|row| row["key"]["source_ref"]["kind"] == "goal")
            .unwrap()
            .clone()
    };
    let before_goal = goal_source(&baseline["before_sources"]);
    let after_goal = goal_source(&projection["after_sources"]);
    assert_eq!(before_goal, after_goal);
    let mut successor = approved["facts"]["artifact"]["model_json"].clone();
    successor["revision"] = json!(4);
    successor["state"] = json!("draft");
    // This Draft keeps the exact goal and assignment. Select its actual public
    // source IDs; an empty equivalence set is an illegal negative control.
    let correspondence = json!({"baseline_original":approved["facts"]["latest_approval"],
        "equivalences":[{"before_sources":[before_goal["id"]],"after_sources":[after_goal["id"]],
            "reason":"The exact goal, responsible owner and required support are unchanged"}]});
    let baseline_intent = json!({"protocol":"keelume/1","schema_version":1,"operation_id":operation(),
        "route":"plan_save_draft","actor_reference":"plan-courier","author_reference":"plan-author",
        "confirmation":{"actor_reference":"plan-courier","statement":"Publish this exact declared successor"},
        "previous":approved["facts"]["head"],"candidate":successor,"markdown_body":"# Proposed next Draft\r\n",
        "additional_contributions":[],"commitment_correspondence":[correspondence]});
    let prepared = ng007_cli_candidate_request(root, "plan", &baseline_intent);
    assert_eq!(
        prepared["commitment_correspondence"][0]["baseline_approved"],
        correspondence["baseline_original"]["reference"]
    );
    assert_eq!(
        prepared["commitment_correspondence"][0]["baseline_candidate_root"],
        correspondence["baseline_original"]["candidate_root"]
    );
    assert_eq!(
        prepared["commitment_correspondence"][0]["equivalences"],
        correspondence["equivalences"]
    );
    let before = tree(&authority);
    let mut empty = baseline_intent.clone();
    empty["commitment_correspondence"][0]["equivalences"] = json!([]);
    let (ok, rejected) = run(root, "plan", "candidate-prepare", Some(&canonical(&empty)));
    assert!(!ok, "{rejected}");
    assert_eq!(rejected["error"]["code"], "invalid_request");
    assert_eq!(tree(&authority), before);
    for pointer in [
        "/commitment_correspondence/0/baseline_original/candidate_root",
        "/commitment_correspondence/0/baseline_original/artifact/content_digest",
    ] {
        let mut wrong = baseline_intent.clone();
        *wrong.pointer_mut(pointer).unwrap() = json!(operation());
        assert!(!run(root, "plan", "candidate-prepare", Some(&canonical(&wrong))).0);
        assert_eq!(tree(&authority), before);
    }
    let saved = ng003_cli_data(root, "draft", "plan-save", Some(&prepared));
    assert_eq!(saved["commit"], "committed");
    let before = tree(&authority);
    let exact = ng003_cli_data(root, "query", "operation", Some(&prepared));
    assert_eq!(exact["outcome"], "exact");
    assert_eq!(exact["receipt"], saved["receipt"]);
    assert_eq!(tree(&authority), before);
    ng003_cli_work_package_approval(root, &generation, &operation);
}

// Continue the same genuine public Plan prerequisite through the compiled CLI.
// No Engine API, synthetic Approved record or legacy WorkPackage fixture is involved.
fn ng003_cli_work_package_approval(
    root: &Path,
    generation: &Value,
    operation: &impl Fn() -> String,
) {
    let authority = root.join(".keelume");
    let preparation_selector = json!({"protocol":"keelume/1","schema_version":1,
        "generation_id":generation,"project_id":"P","work_package_id":"T"});
    let preparation = ng003_cli_data(
        root,
        "work-package",
        "preparation-context",
        Some(&preparation_selector),
    );
    let sources = preparation["facts"]["required_sources"].as_array().unwrap();
    assert!(!sources.is_empty());
    let bindings = preparation["facts"]["formal_context"]["responsibilities"]["definitions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|definition| json!({"definition_id":definition["id"],"verification_ids":["V1"]}))
        .collect::<Vec<_>>();
    assert!(!bindings.is_empty());
    let candidate = json!({"schema_version":1,"work_package_id":"T","revision":1,"state":"draft",
        "goal":"Publish the reviewed WorkPackage decision",
        "in_scope":["Retain the exact reviewed WorkPackage commitments"],
        "out_of_scope":["No Attempt behavior is exercised"],"allowed_paths":["src/work_package.rs"],
        "owned_requirements":["R"],"integration_outcome":null,
        "acceptance":[{"id":"AC1","requirement_ids":["R"],"scenario":"success",
            "statement":"The reviewed WorkPackage decision is observable"}],
        "verifications":[{"id":"V1","acceptance_ids":["AC1"],"tier":"targeted",
            "procedure":"Verify public review, approval, refusal and original recovery"}],
        "stop_conditions":["Stop when the declared commitments conflict"],
        "behavior_contract":{"version":1,
            "scenarios":[{"id":"S1","preconditions":["Complete original inputs are retained"],
                "action":"Publish the reviewed WorkPackage decision","outcome":"The exact original decision remains observable",
                "basis":sources.iter().map(|source| json!({"kind":"plan_source","source_id":source["id"]})).collect::<Vec<_>>(),
                "acceptance_ids":["AC1"],"verification_ids":["V1"],"effects":["mutation","error","receipt"]}],
            "sources":sources.iter().map(|source| json!({"source_id":source["id"],
                "applicability":{"kind":"applicable","scenario_ids":["S1"]}})).collect::<Vec<_>>(),
            "decisions":{"kind":"applicable","decisions":[{"id":"D1","statement":"Preserve the original result",
                "partitions":[{"id":"P1","statement":"Original result","scenario_ids":["S1"]},
                    {"id":"P2","statement":"Retained result","scenario_ids":["S1"]}]}]},
            "interactions":{"kind":"applicable","selection_rationale":"The decision participates in the retained guarantee",
                "interactions":[{"id":"I1","statement":"The exact result remains observable",
                    "participant_partition_ids":["P1"],"scenario_ids":["S1"],"verification_ids":["V1"]}]},
            "external_bases":[],"existing_behavior_bases":[],"method_limits":[],"unfinished_capabilities":[]}});
    let selected = ng003_cli_wire_data(
        root,
        "query",
        "plan",
        Some(&json!({
        "protocol":"keelume/1","schema_version":1,"generation_id":generation,"project_id":"P","plan_id":"P"})),
    );
    let mut candidate_request = json!({"protocol":"keelume/1","schema_version":1,"actor_reference":"work_package-courier","author_reference":"work_package-author",
        "confirmation":{"actor_reference":"work_package-courier","statement":"Publish this complete WorkPackage candidate"},
        "selected_plan":selected["facts"]["selection"],
        "candidate":candidate,"risk":{"flags":["false_green"],"rationale":"The receipt guarantee retains its objective lower bound"},
        "milestone_bindings":bindings,"markdown_body":"# CLI WorkPackage\r\nRetain the original body.\n","additional_contributions":[]});
    for (revision, state, action, route) in [
        (1, "draft", "save", "work_package_save_draft"),
        (2, "frozen", "freeze", "work_package_freeze"),
    ] {
        candidate_request["operation_id"] = json!(operation());
        candidate_request["route"] = json!(route);
        candidate_request["candidate"]["revision"] = json!(revision);
        candidate_request["candidate"]["state"] = json!(state);
        candidate_request["previous"] = if revision == 1 {
            Value::Null
        } else {
            json!({"work_package_id":"T","revision":1})
        };
        let original = ng007_cli_candidate_request(root, "work-package", &candidate_request);
        assert_eq!(
            ng003_cli_data(root, "work-package", action, Some(&original))["commit"],
            "committed"
        );
    }
    let selector = json!({"protocol":"keelume/1","schema_version":1,
        "generation_id":generation,"project_id":"P","work_package_spec_ref":{"work_package_id":"T","revision":2}});
    let packets = ng003_cli_data(root, "work-package", "review-packet", Some(&selector));
    let slots = packets["facts"]["packets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["packet"]["slot"].as_str().unwrap().to_owned())
        .collect::<Vec<_>>();
    assert_eq!(slots.len(), 4);
    let mut review_originals = Vec::new();
    for (index, slot) in slots.iter().enumerate() {
        let packets = ng003_cli_data(root, "work-package", "review-packet", Some(&selector));
        let packet = &packets["facts"]["packets"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["packet"]["slot"].as_str() == Some(slot.as_str()))
            .unwrap()["packet"];
        let proposal = json!({"protocol":"keelume/1","schema_version":2,
            "generation_id":generation,"operation_epoch":packets["operation_epoch"],"project_id":"P","operation_id":operation(),"route":"work_package_review_record",
            "workspace_binding_digest":null,"candidate_ref":packet["candidate_ref"],"candidate_root":null,
            "participant_basis_root":null,"coverage_root":null,"packet_root":packet["packet_root"],"slot":slot,
            "reviewer_reference":format!("work_package-reviewer-{slot}"),"courier_reference":"work_package-review-courier",
            "expected_planning_root":null,"expected_work_package_root":null,"predecessor_batch_root":null,
            "verdict":"pass","summary":"Consider every assigned WorkPackage fixture obligation",
            "passed_obligations":packet["obligations"].as_array().unwrap().iter()
                .map(|row| json!({"obligation_key":row["key"],"obligation_root":row["obligation_root"]})).collect::<Vec<_>>(),
            "findings":[],"predecessor_dispositions":[],"supporting_originals":[]});
        let before = tree(&authority);
        let prepared = ng003_cli_data(root, "work-package", "submission-prepare", Some(&proposal));
        assert_eq!(prepared["write_authorized"], false);
        assert_eq!(prepared["facts"]["complete"], true);
        assert_eq!(tree(&authority), before);
        let original = prepared["facts"]["request"].clone();
        if index == 0 {
            let mut self_review = original.clone();
            self_review["reviewer_reference"] = json!("work_package-author");
            let (ok, failure) = run(
                root,
                "work-package",
                "review-record",
                Some(&canonical(&self_review)),
            );
            assert!(!ok, "{failure}");
            assert_ne!(failure["error"]["code"], "not_yet_migrated");
            assert_eq!(tree(&authority), before);
        }
        let interrupted = if index == 0 {
            let mut command = cli_command(root, "work-package", "review-record");
            command.env("KEELUME_NEXT_TEST_CRASH_BOUNDARY", "before-current-bundle");
            let output = capture_cli(command, Some(&canonical(&original)));
            assert_eq!(output.status.code(), Some(86), "{output:?}");
            let interrupted_tree = tree(&authority);
            let recovered = ng003_cli_data(root, "query", "operation", Some(&original));
            assert_eq!(recovered["outcome"], "exact");
            assert_eq!(
                tree(&authority),
                interrupted_tree,
                "lookup of a durable interrupted review cannot repair publication"
            );
            Some((
                recovered["receipt"].clone(),
                current_segment_snapshot(authority.parent().unwrap()),
                interrupted_tree,
            ))
        } else {
            None
        };
        let committed = ng003_cli_data(root, "work-package", "review-record", Some(&original));
        if let Some((receipt, ledger, interrupted_tree)) = interrupted {
            assert_eq!(
                committed["receipt"], receipt,
                "original retry preserves the durable review receipt"
            );
            assert_eq!(
                current_segment_snapshot(authority.parent().unwrap()),
                ledger,
                "historical Exact cannot append the review twice"
            );
            assert_eq!(committed["publication"], json!({"status":"historical"}));
            assert_eq!(
                tree(&authority),
                interrupted_tree,
                "historical Exact cannot rewrite the barrier or republish the bundle"
            );
            let bundle: Value = serde_json::from_slice(
                &fs::read(authority.join(".runtime/codex/bundle.json")).unwrap(),
            )
            .unwrap();
            assert_eq!(bundle.get("lease"), Some(&Value::Null));
        }
        assert_eq!(committed["commit"], "committed");
        review_originals.push((original, committed["receipt"].clone()));
    }
    let before = tree(&authority);
    assert_eq!(
        ng003_cli_data(root, "work-package", "readiness", Some(&selector))["facts"]["ready"],
        true
    );
    let mut approval_selector = selector.clone();
    approval_selector["request"] = Value::Null;
    let facts = ng003_cli_data(
        root,
        "work-package",
        "approval-prepare",
        Some(&approval_selector),
    );
    assert_eq!(facts["facts"]["complete"], false);
    let mut approval = facts["facts"]["request_template"].clone();
    approval["operation_id"] = json!(operation());
    approval["actor_reference"] = json!("work_package-decision-human");
    approval["confirmation"] = json!({"actor_reference":"work_package-decision-human","statement":"Publish this exact WorkPackage decision"});
    approval["approval"]["decision"] = json!({"authority":"human","transport":"direct","original":{
        "decision_id":operation(),"actor_reference":"work_package-decision-human","subject_root":null,
        "statement":"Approve these exact complete WorkPackage commitments","source_reference":"fixture://human-work_package-original",
        "original_text":"I approve this exact WorkPackage candidate and its complete reviewed obligations.\r\n",
        "permitted_couriers":null}});
    approval_selector["request"] = approval;
    let prepared = ng003_cli_data(
        root,
        "work-package",
        "approval-prepare",
        Some(&approval_selector),
    );
    assert_eq!(prepared["write_authorized"], false);
    assert_eq!(prepared["facts"]["complete"], true);
    let approval = prepared["facts"]["request"].clone();
    assert_eq!(
        ng003_cli_data(root, "query", "operation", Some(&approval))["outcome"],
        "missing"
    );
    assert_eq!(tree(&authority), before);
    for (pointer, value) in [
        (
            "/candidate/goal",
            json!("Unreviewed replacement commitment"),
        ),
        (
            "/approval/decision/original/subject_root",
            json!(operation()),
        ),
    ] {
        let mut wrong = approval.clone();
        *wrong.pointer_mut(pointer).unwrap() = value;
        let (ok, failure) = run(root, "work-package", "approve", Some(&canonical(&wrong)));
        assert!(!ok, "{failure}");
        assert_ne!(failure["error"]["code"], "not_yet_migrated");
        assert_eq!(tree(&authority), before);
    }
    let committed = ng003_cli_data(root, "work-package", "approve", Some(&approval));
    assert_eq!(committed["commit"], "committed");
    let before = tree(&authority);
    let exact = ng003_cli_data(root, "query", "operation", Some(&approval));
    assert_eq!(exact["outcome"], "exact");
    assert_eq!(exact["receipt"], committed["receipt"]);
    for (original, receipt) in &review_originals {
        let exact = ng003_cli_data(root, "query", "operation", Some(original));
        assert_eq!(exact["outcome"], "exact");
        assert_eq!(exact["receipt"], *receipt);
    }
    let mut conflict = approval.clone();
    conflict["approval"]["decision"]["original"]["original_text"] =
        json!("A different original decision");
    assert_eq!(
        ng003_cli_data(root, "query", "operation", Some(&conflict))["outcome"],
        "conflict"
    );
    let history = ng003_cli_data(
        root,
        "query",
        "history",
        Some(&json!({
            "protocol":"keelume/1","schema_version":1,"generation_id":generation,
            "project_id":"P","kind":"work_package","limit":100,"continuation":null
        })),
    );
    let rows = history["items"].as_array().unwrap();
    assert_eq!(rows.len(), 4 + review_originals.len());
    for (original, receipt) in &review_originals {
        let row = rows
            .iter()
            .find(|row| row["event"]["operation_id"] == original["operation_id"])
            .unwrap();
        assert_eq!(row["judgment"]["summary"], original["summary"]);
        assert_eq!(row["judgment"]["verdict"], original["verdict"]);
        assert_eq!(
            row["judgment"]["passed_obligations"],
            original["passed_obligations"]
        );
        assert_eq!(&cli_history_receipt(row), receipt);
    }
    let approved = rows
        .iter()
        .find(|row| row["event"]["operation_id"] == approval["operation_id"])
        .unwrap();
    assert_eq!(
        approved["judgment"]["approval_declaration"],
        approval["approval"]
    );
    assert_eq!(approved["judgment"]["state"], "approved");
    assert_eq!(cli_history_receipt(approved), committed["receipt"]);
    let current_query = ng003_cli_data(root, "query", "work-package", Some(&preparation_selector));
    assert_eq!(current_query["kind"], "work_package");
    assert_eq!(current_query["write_authorized"], false);
    assert_eq!(
        current_query["facts"]["candidate"]["metadata"]["candidate_ref"],
        committed["receipt"]["candidate_ref"]
    );
    assert_eq!(
        ng003_cli_data(root, "validate", "project", None)["valid"],
        true
    );
    assert_eq!(
        tree(&authority),
        before,
        "read-only operation queries, history and validation cannot publish effects"
    );
    let current = ng003_cli_data(
        root,
        "work-package",
        "preparation-context",
        Some(&preparation_selector),
    );
    let mut successor = approval.clone();
    successor.as_object_mut().unwrap().remove("approval");
    successor["operation_id"] = json!(operation());
    successor["route"] = json!("work_package_save_draft");
    successor["candidate"]["revision"] = json!(4);
    successor["candidate"]["state"] = json!("draft");
    successor["previous"] = json!({"work_package_id":"T","revision":3});
    successor["evolution"] =
        json!({"baseline_approved":{"work_package_id":"T","revision":3},"equivalences":[]});
    successor["expected_work_package_root"] = current["work_package_root"].clone();
    successor["expected_planning_root"] = current["planning_root"].clone();
    successor["workspace_binding_digest"] = current["workspace_binding_digest"].clone();
    let before_prepare = tree(&authority);
    let commitments = ng003_cli_data(root, "work-package", "commitment-prepare", Some(&successor));
    assert_eq!(commitments["write_authorized"], false);
    assert_eq!(
        commitments["facts"]["evolution"]["lineage"]["baseline_approved"]["reference"],
        successor["previous"]
    );
    assert_eq!(
        commitments["facts"]["evolution"]["commitment_delta"]["changed_before"],
        json!([])
    );
    assert!(
        !commitments["facts"]["evolution"]["carried"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        tree(&authority),
        before_prepare,
        "compiled commitment preparation cannot publish effects"
    );
    ng003_cli_work_package_exact_reconciliation(root, "approve", &approval, &committed["receipt"]);
    for (original, receipt) in &review_originals {
        ng003_cli_work_package_exact_reconciliation(root, "review-record", original, receipt);
    }
    ng003_cli_frozen_rebase(root, generation, operation, successor);
}

fn ng003_cli_frozen_rebase(
    root: &Path,
    generation: &Value,
    operation: &impl Fn() -> String,
    mut successor: Value,
) {
    let authority = root.join(".keelume");
    ng003_cli_data(root, "work-package", "save", Some(&successor));
    let preparation_selector = json!({"protocol":"keelume/1","schema_version":1,
        "generation_id":generation,"project_id":"P","work_package_id":"T"});
    let current = ng003_cli_data(
        root,
        "work-package",
        "preparation-context",
        Some(&preparation_selector),
    );
    successor["operation_id"] = json!(operation());
    successor["route"] = json!("work_package_freeze");
    successor["candidate"]["revision"] = json!(5);
    successor["candidate"]["state"] = json!("frozen");
    successor["previous"] = json!({"work_package_id":"T","revision":4});
    successor["expected_work_package_root"] = current["work_package_root"].clone();
    successor["expected_planning_root"] = current["planning_root"].clone();
    ng003_cli_data(root, "work-package", "freeze", Some(&successor));

    let selected_plan = ng003_cli_data(
        root,
        "query",
        "plan",
        Some(&json!({"protocol":"keelume/1","schema_version":1,
        "generation_id":generation,"project_id":"P","plan_id":"P"})),
    );
    let mut plan = selected_plan["facts"]["artifact"]["model_json"].clone();
    assert!(plan.is_object());
    plan["id"] = json!("Q");
    for (revision, state, group, action, route) in [
        (1, "draft", "draft", "plan-save", "plan_save_draft"),
        (2, "frozen", "plan", "freeze", "plan_freeze"),
    ] {
        plan["revision"] = json!(revision);
        plan["state"] = json!(state);
        let cut = ng003_cli_data(root, "validate", "project", None);
        let request = json!({"protocol":"keelume/1","schema_version":2,"generation_id":generation,
            "operation_epoch":cut["operation_epoch"],"project_id":"P","operation_id":operation(),"route":route,"actor_reference":"plan-courier","author_reference":"plan-author",
            "confirmation":{"actor_reference":"plan-courier","statement":"Publish the complete baseline replacement Plan"},
            "expected_planning_root":cut["planning_root"],"workspace_binding_digest":cut["workspace_binding_digest"],
            "previous":if revision==1 {Value::Null} else {json!({"plan_id":"Q","revision":1})},
            "candidate":plan,"markdown_body":"# CLI distinct Plan Q\r\n","additional_contributions":[]});
        ng003_cli_data(root, group, action, Some(&request));
    }
    let mut selector = json!({"protocol":"keelume/1","schema_version":1,
        "generation_id":generation,"project_id":"P","candidate_ref":{"plan_id":"Q","revision":2}});
    let packets = ng003_cli_data(root, "plan", "review-packet", Some(&selector))["packets"]
        .as_array()
        .unwrap()
        .clone();
    for facts in packets {
        let packet = &facts["packet"];
        let proposal = json!({"protocol":"keelume/1","schema_version":3,"generation_id":generation,"project_id":"P",
            "request":{"operation_epoch":current["operation_epoch"],"operation_id":operation(),"route":"plan_review_record","candidate_ref":selector["candidate_ref"],
                "packet_root":packet["packet_root"],"slot":packet["slot"],
                "reviewer_reference":format!("q-reviewer-{}-{}",packet["slot"]["lens"].as_str().unwrap(),packet["slot"]["role"].as_str().unwrap()),
                "courier_reference":"review-courier","verdict":"pass","summary":"Review all exact replacement Plan obligations",
                "passed_obligations":packet["obligations"].as_array().unwrap().iter()
                    .map(|row|json!({"obligation_key":row["key"],"obligation_root":row["obligation_root"]})).collect::<Vec<_>>(),
                "findings":[],"predecessor_dispositions":[],"supporting_context":[]},
            "bindings":{"workspace_binding_digest":null,"candidate_root":null,"participant_basis_root":null,
                "review_coverage_root":null,"expected_planning_root":null,"expected_review_state_root":null,"predecessor_batch_root":null}});
        let prepared = ng003_cli_data(root, "plan", "submission-prepare", Some(&proposal));
        ng003_cli_data(
            root,
            "plan",
            "review-record",
            Some(&prepared["request_template"]),
        );
    }
    for (revision, prepare, action) in [
        (2, "approval-prepare", "approve"),
        (3, "selection-prepare", "select"),
    ] {
        selector["candidate_ref"]["revision"] = json!(revision);
        selector.as_object_mut().unwrap().remove("request");
        let facts = ng003_cli_data(root, "plan", prepare, Some(&selector));
        let mut request = facts["bindings"].clone();
        request["operation_id"] = json!(operation());
        request["actor_reference"] = json!("plan-decision-human");
        request["confirmation"] = json!({"actor_reference":"plan-decision-human","statement":"Accept the exact replacement Plan"});
        request["observed_revocations"] = json!([]);
        request["decision"] = json!({"authority":"human","transport":"direct","original":{
            "decision_id":operation(),"actor_reference":"plan-decision-human","subject_root":null,
            "statement":"Accept the exact complete replacement commitments","source_reference":"fixture://q-plan-decision",
            "original_text":"I accept the disclosed complete replacement Plan, lineage and commitment dispositions.","permitted_couriers":null}});
        let preparation = &facts["facts"]["preparation"];
        let reuse = if action == "select" {
            preparation["reusable_approval_dispositions"].clone()
        } else {
            Value::Null
        };
        let before = preparation["delta"]["changed_before"].as_array().unwrap();
        let after = preparation["delta"]["changed_after"].as_array().unwrap();
        request["commitment_dispositions"] = if !reuse.is_null()
            || (before.is_empty() && after.is_empty())
        {
            json!([])
        } else {
            json!([{"before_sources":before,"after_sources":after,
                "relation":if before.is_empty() {"add"} else if after.is_empty() {"remove"} else {"change"},
                "reason":"The actual human original covers this complete disclosed commitment group","human_decision":null}])
        };
        if action == "select" {
            request["approved_disposition_source"] = reuse;
        }
        selector["request"] = request;
        let prepared = ng003_cli_data(root, "plan", prepare, Some(&selector));
        ng003_cli_data(
            root,
            "plan",
            action,
            Some(&prepared["proposal"]["request_template"]),
        );
    }
    let current = ng003_cli_data(
        root,
        "work-package",
        "preparation-context",
        Some(&preparation_selector),
    );
    let selected = ng003_cli_wire_data(
        root,
        "query",
        "plan",
        Some(&json!({
        "protocol":"keelume/1","schema_version":1,"generation_id":generation,"project_id":"P","plan_id":"Q"})),
    );
    let frozen_selector = json!({"protocol":"keelume/1","schema_version":1,"generation_id":generation,
        "project_id":"P","work_package_spec_ref":{"work_package_id":"T","revision":5}});
    let frozen = ng003_cli_data(
        root,
        "work-package",
        "review-packet",
        Some(&frozen_selector),
    );
    let frozen_packet = &frozen["facts"]["packets"][0]["packet"];
    let mut rebase = json!({"protocol":"keelume/1","schema_version":1,
        "actor_reference":"rebase-human","author_reference":successor["author_reference"],
        "confirmation":{"actor_reference":"rebase-human","statement":"Transmit exact baseline change"},
        "selected_plan":selected["facts"]["selection"],"candidate":successor["candidate"],
        "risk":successor["risk"],"evolution":successor["evolution"],
        "markdown_body":successor["markdown_body"],"additional_contributions":[],
        "revision_basis":{"work_package_spec_ref":frozen_selector["work_package_spec_ref"],"work_package_root":frozen["work_package_root"],
            "candidate_root":frozen_packet["candidate_root"],"participant_basis_root":frozen_packet["participant_basis_root"],
            "finding_batch_root":frozen["facts"]["readiness"]["finding_batch_root"]}});
    rebase["operation_id"] = json!(operation());
    rebase["route"] = json!("work_package_revise_frozen");
    rebase["candidate"]["revision"] = json!(6);
    rebase["previous"] = json!({"work_package_id":"T","revision":5});
    rebase["milestone_bindings"] = json!(
        current["facts"]["formal_context"]["responsibilities"]["definitions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|definition| json!({"definition_id":definition["id"],"verification_ids":["V1"]}))
            .collect::<Vec<_>>()
    );
    rebase["actor_reference"] = json!("rebase-human");
    rebase["confirmation"] =
        json!({"actor_reference":"rebase-human","statement":"Transmit exact baseline change"});
    rebase["baseline_change"] = json!({"bindings":null,"decision":{"authority":"human","transport":"direct","original":{
        "decision_id":operation(),"actor_reference":"rebase-human","subject_root":null,
        "statement":"Authorize this exact Frozen Plan baseline change","source_reference":"fixture://cli-rebase-decision",
        "original_text":"I authorize this exact Frozen replacement, both Plan contexts, selection lineage/cut, participants and retained Findings, without approving the WorkPackage.",
        "permitted_couriers":null}},"observed_revocations":[]});
    let request = ng007_cli_candidate_request(root, "work-package", &rebase);
    assert_eq!(
        request["candidate"]["behavior_contract"],
        successor["candidate"]["behavior_contract"]
    );
    assert_eq!(request["markdown_body"], successor["markdown_body"]);
    let saved = ng003_cli_data(root, "work-package", "revise-frozen", Some(&request));
    assert_eq!(
        saved["receipt"]["candidate_ref"],
        json!({"work_package_id":"T","revision":6})
    );
    assert_eq!(
        saved["publication"],
        json!({"status":"not_needed","reason":"no_active_attempt"})
    );
    let before = tree(&authority);
    let status = ng003_cli_oracle_data(root, "status", "project", None);
    let facts = &status["current_work_package_applicability"];
    let qualified = facts["work_packages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["work_package_id"] == "T")
        .unwrap();
    assert_eq!(qualified["qualified"], true);
    assert_eq!(
        qualified["proof"]["approved_ref"],
        json!({"work_package_id":"T","revision":3})
    );
    assert_eq!(
        qualified["latest_candidate_ref"],
        json!({"work_package_id":"T","revision":6})
    );
    assert_eq!(
        qualified["execution_ready"], false,
        "historical Approved responsibility proof cannot approve or start the latest Frozen candidate"
    );
    let readiness_selector = json!({"protocol":"keelume/1","schema_version":1,"generation_id":generation,
        "project_id":"P","work_package_spec_ref":{"work_package_id":"T","revision":6}});
    let readiness =
        ng003_cli_oracle_data(root, "work-package", "readiness", Some(&readiness_selector));
    assert_eq!(&readiness["facts"]["current_applicability"], facts);
    assert_eq!(readiness["facts"]["execution_ready"], false);
    let packets = ng003_cli_oracle_data(
        root,
        "work-package",
        "review-packet",
        Some(&readiness_selector),
    );
    assert_eq!(&packets["facts"]["current_applicability"], facts);
    let handoff = ng003_cli_oracle_data(
        root,
        "context",
        "review-handoff",
        Some(&json!({
        "protocol":"keelume/1","schema_version":1,"kind":"work_package","packet_request":readiness_selector})),
    );
    assert_eq!(&handoff["packet"]["facts"]["current_applicability"], facts);
    assert_eq!(
        ng003_cli_data(root, "query", "operation", Some(&request))["receipt"],
        saved["receipt"]
    );
    assert_eq!(tree(&authority), before);
    ng003_cli_work_package_exact_reconciliation(root, "revise-frozen", &request, &saved["receipt"]);
}

fn ng003_cli_work_package_exact_reconciliation(
    root: &Path,
    action: &str,
    original: &Value,
    receipt: &Value,
) {
    let authority = root.join(".keelume");
    let before = tree(&authority);
    let exact = ng003_cli_data(root, "work-package", action, Some(original));
    assert_eq!(exact["commit"], "committed");
    assert_eq!(
        &exact["receipt"], receipt,
        "Exact retains the original domain receipt"
    );
    assert_eq!(exact["publication"], json!({"status":"historical"}));
    assert_eq!(
        tree(&authority),
        before,
        "{action}: historical Exact preserves every canonical/runtime byte, path, mode and link count; it does not repair prior publication failure"
    );
}

// Minimal genuine CLI prerequisite for NG-004. This deliberately does not run
// NG-003's successor/rebase/recovery matrix merely to create one Approved WorkPackage.
fn ng004_cli_approved_work_package(root: &Path, operation: &impl Fn() -> String) -> (Value, Value) {
    ng004_cli_approved_work_package_with_continuation(root, operation, false)
}

fn ng004_cli_approved_work_package_with_continuation(
    root: &Path,
    operation: &impl Fn() -> String,
    continuation_lifecycle: bool,
) -> (Value, Value) {
    init_governance_fixture(root);
    let initial = ng003_cli_data(root, "validate", "project", None);
    let generation = initial["generation_id"].clone();
    let operation_epoch = initial["operation_epoch"].clone();
    let clauses = [
        (
            "observable_success",
            if continuation_lifecycle {
                "Retain continued work through correction, fresh Evidence, acceptance and Finding resolution"
            } else {
                "Retain cumulative work through Submit"
            },
        ),
        (
            "non_goals",
            if continuation_lifecycle {
                "No Release decision or repeated environment and recovery matrix"
            } else {
                "No post-review acceptance or release"
            },
        ),
        ("constraints", "Preserve original base and participation"),
        ("assumptions", "System Git is available"),
        ("unacceptable_failures", "Never revive a terminated lease"),
    ];
    let exit = if continuation_lifecycle {
        "The continued candidate is Accepted with its blocking review Finding formally resolved"
    } else {
        "The candidate is ReviewPending"
    };
    let mut sources = vec![
        json!({"kind":"goal"}),
        json!({"kind":"requirement","requirement_id":"R"}),
        json!({"kind":"milestone_outcome","milestone_id":"M"}),
        json!({"kind":"milestone_exit","milestone_id":"M","text_digest":sha256(&canonical(&json!(exit)))}),
    ];
    sources.extend(clauses.iter().map(|(section, text)| {
        json!({
        "kind":"text","section":section,"text_digest":sha256(&canonical(&json!(text)))})
    }));
    let mut plan = json!({"schema_version":1,"id":"P","project_id":"P","revision":1,"state":"draft",
        "goal":if continuation_lifecycle {
            "Deliver and accept a cumulative continued candidate"
        } else {
            "Deliver a cumulative pre-review candidate"
        },
        "observable_success":[],"non_goals":[],"constraints":[],"assumptions":[],"unacceptable_failures":[],
        "requirements":[{"id":"R","title":"Retain cumulative work","kind":"behavior","owner_work_package_id":"T"}],
        "milestones":[{"id":"M","title":"Delivery","outcome":"A reviewable candidate","exit_conditions":[exit],"work_package_ids":["T"]}],
        "execution_dependencies":[],"selected_frontier":["T"],"sources":[],
        "responsibility_contract":{"version":2,"guarantee_uses":[],"source_document_roles":[],"definitions":[{"id":"delivery","source_refs":sources,
            "owner_work_package_id":"T","required_support":{"kind":"all_work_packages"}}]}});
    for (section, text) in clauses {
        plan[section] = json!([text]);
    }
    for (revision, state, group, action, route) in [
        (1, "draft", "draft", "plan-save", "plan_save_draft"),
        (2, "frozen", "plan", "freeze", "plan_freeze"),
    ] {
        plan["revision"] = json!(revision);
        plan["state"] = json!(state);
        let cut = ng003_cli_data(root, "validate", "project", None);
        ng003_cli_data(
            root,
            group,
            action,
            Some(&json!({
            "protocol":"keelume/1","schema_version":2,"generation_id":generation,"project_id":"P",
            "operation_epoch":cut["operation_epoch"],"operation_id":operation(),"route":route,"actor_reference":"courier","author_reference":"author",
            "confirmation":{"actor_reference":"courier","statement":"Publish the synthetic Plan"},
            "expected_planning_root":cut["planning_root"],"workspace_binding_digest":cut["workspace_binding_digest"],
            "previous":if revision==1 {Value::Null} else {json!({"plan_id":"P","revision":1})},
            "candidate":plan,"markdown_body":"# NG-004 CLI fixture\n","additional_contributions":[]})),
        );
    }
    let mut selector = json!({"protocol":"keelume/1","schema_version":1,"generation_id":generation,
        "project_id":"P","candidate_ref":{"plan_id":"P","revision":2}});
    let packets = ng003_cli_data(root, "plan", "review-packet", Some(&selector));
    for row in packets["packets"].as_array().unwrap() {
        let packet = &row["packet"];
        let prepared = ng003_cli_data(
            root,
            "plan",
            "submission-prepare",
            Some(&json!({
            "protocol":"keelume/1","schema_version":3,"generation_id":generation,"project_id":"P",
            "request":{"operation_epoch":operation_epoch,"operation_id":operation(),"route":"plan_review_record","candidate_ref":selector["candidate_ref"],
                "packet_root":packet["packet_root"],"slot":packet["slot"],
                "reviewer_reference":format!("plan-reviewer-{}-{}",packet["slot"]["lens"].as_str().unwrap(),packet["slot"]["role"].as_str().unwrap()),
                "courier_reference":"review-courier","verdict":"pass","summary":"Synthetic review declaration",
                "passed_obligations":packet["obligations"].as_array().unwrap().iter().map(|row| json!({
                    "obligation_key":row["key"],"obligation_root":row["obligation_root"]})).collect::<Vec<_>>(),
                "findings":[],"predecessor_dispositions":[],"supporting_context":[]},
            "bindings":{"workspace_binding_digest":null,"candidate_root":null,"participant_basis_root":null,
                "review_coverage_root":null,"expected_planning_root":null,"expected_review_state_root":null,"predecessor_batch_root":null}})),
        );
        ng003_cli_data(
            root,
            "plan",
            "review-record",
            Some(&prepared["request_template"]),
        );
    }
    for (revision, prepare, action) in [
        (2, "approval-prepare", "approve"),
        (3, "selection-prepare", "select"),
    ] {
        selector["candidate_ref"]["revision"] = json!(revision);
        let facts = ng003_cli_data(root, "plan", prepare, Some(&selector));
        let mut input = facts["bindings"].clone();
        input["operation_id"] = json!(operation());
        input["actor_reference"] = json!("human");
        input["confirmation"] =
            json!({"actor_reference":"human","statement":"Publish this synthetic decision"});
        input["observed_revocations"] = json!([]);
        input["decision"] = json!({"authority":"human","transport":"direct","original":{
            "decision_id":operation(),"actor_reference":"human","subject_root":null,
            "statement":"Accept the complete fixture commitments","source_reference":"fixture://human",
            "original_text":"I accept this exact synthetic Plan and all disclosed dispositions.","permitted_couriers":null}});
        if action == "approve" {
            input["commitment_dispositions"] = json!([{"before_sources":[],
                "after_sources":facts["facts"]["preparation"]["delta"]["changed_after"],
                "relation":"add","reason":"Initial fixture commitments","human_decision":null}]);
        } else {
            input["approved_disposition_source"] =
                facts["facts"]["preparation"]["reusable_approval_dispositions"].clone();
            input["commitment_dispositions"] = json!([]);
        }
        let mut proposal = selector.clone();
        proposal["request"] = input;
        let prepared = ng003_cli_data(root, "plan", prepare, Some(&proposal));
        ng003_cli_data(
            root,
            "plan",
            action,
            Some(&prepared["proposal"]["request_template"]),
        );
    }
    let preparation_selector = json!({"protocol":"keelume/1","schema_version":1,
        "generation_id":generation,"project_id":"P","work_package_id":"T"});
    let preparation = ng003_cli_data(
        root,
        "work-package",
        "preparation-context",
        Some(&preparation_selector),
    );
    let sources = preparation["facts"]["required_sources"].as_array().unwrap();
    let bindings = preparation["facts"]["formal_context"]["responsibilities"]["definitions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| json!({"definition_id":row["id"],"verification_ids":["V1"]}))
        .collect::<Vec<_>>();
    let behavior = json!({"version":1,
        "scenarios":[{"id":"S1","preconditions":["Approved inputs"],
            "action":if continuation_lifecycle {
                "Continue cumulative work through Submit, CR, Resume, fresh Evidence and independent review"
            } else {"Submit cumulative work"},
            "outcome":if continuation_lifecycle {
                "Accepted with the blocking review Finding formally resolved"
            } else {"ReviewPending without acceptance"},
            "basis":sources.iter().map(|source|json!({"kind":"plan_source","source_id":source["id"]})).collect::<Vec<_>>(),
            "acceptance_ids":["AC1"],"verification_ids":["V1"],"effects":["mutation","error","receipt"]}],
        "sources":sources.iter().map(|source|json!({"source_id":source["id"],
            "applicability":{"kind":"applicable","scenario_ids":["S1"]}})).collect::<Vec<_>>(),
        "decisions":{"kind":"applicable","decisions":[{"id":"D1","statement":"Preserve cumulative work",
            "partitions":[{"id":"P1","statement":"Admit valid work","scenario_ids":["S1"]},
                {"id":"P2","statement":"Reject invalid work","scenario_ids":["S1"]}]}]},
        "interactions":{"kind":"applicable","selection_rationale":"Admission and retention share a fixed candidate",
            "interactions":[{"id":"I1","statement":"Retain the admitted result","participant_partition_ids":["P1"],
                "scenario_ids":["S1"],"verification_ids":["V1"]}]},
        "external_bases":[],"existing_behavior_bases":[],"method_limits":[],"unfinished_capabilities":[]});
    let mut work_package = json!({"protocol":"keelume/1","schema_version":2,"generation_id":generation,"project_id":"P",
        "operation_epoch":preparation["operation_epoch"],
        "actor_reference":"work_package-courier","author_reference":"work_package-author",
        "confirmation":{"actor_reference":"work_package-courier","statement":"Publish the synthetic WorkPackage"},
        "plan_ref":preparation["facts"]["plan_ref"],"selection_event_digest":preparation["facts"]["selection_event_digest"],
        "candidate":{"schema_version":1,"work_package_id":"T","revision":1,"state":"draft",
            "goal":"Retain cumulative work",
            "in_scope":if continuation_lifecycle {
                json!(["Pre-review execution", "Continued correction and Evidence through acceptance and Finding resolution"])
            } else {json!(["Pre-review execution"])},
            "out_of_scope":if continuation_lifecycle {
                json!(["Release decision", "Repeated environment and recovery matrix"])
            } else {json!(["Post-review acceptance"])},
            "allowed_paths":["src/work_package.rs"],"owned_requirements":["R"],"integration_outcome":null,
            "workset_policy":{"version":1,"profile":"none","effective_rules":[],"canonical_projection":"verified-authority-v1"},
            "acceptance":[{"id":"AC1","requirement_ids":["R"],"scenario":"success","statement":"The candidate is reviewable"}],
            "verifications":[{"id":"V1","acceptance_ids":["AC1"],"tier":"targeted","procedure":"Exercise the public lifecycle"}],
            "stop_conditions":["Stop on unauthorized effects"],
            "behavior_contract":behavior},
        "risk":{"flags":["false_green"],"rationale":"Do not invent reviewable work"},"milestone_bindings":bindings,
        "markdown_body":"# NG-004 CLI WorkPackage\n","additional_contributions":[]});
    for (revision, state, action, route) in [
        (1, "draft", "save", "work_package_save_draft"),
        (2, "frozen", "freeze", "work_package_freeze"),
    ] {
        let cut = ng003_cli_data(
            root,
            "work-package",
            "preparation-context",
            Some(&preparation_selector),
        );
        work_package["operation_id"] = json!(operation());
        work_package["operation_epoch"] = cut["operation_epoch"].clone();
        work_package["route"] = json!(route);
        work_package["candidate"]["revision"] = json!(revision);
        work_package["candidate"]["state"] = json!(state);
        for field in [
            "expected_work_package_root",
            "expected_planning_root",
            "workspace_binding_digest",
        ] {
            work_package[field] = cut[field.strip_prefix("expected_").unwrap_or(field)].clone();
        }
        work_package["previous"] = if revision == 1 {
            Value::Null
        } else {
            json!({"work_package_id":"T","revision":1})
        };
        ng003_cli_data(root, "work-package", action, Some(&work_package));
    }
    ng004_cli_review_and_approve_work_package(root, &generation, operation, 2, false);
    (generation, work_package)
}

fn ng004_cli_review_and_approve_work_package(
    root: &Path,
    generation: &Value,
    operation: &impl Fn() -> String,
    frozen_revision: u64,
    expect_publication_failure: bool,
) {
    let selector = json!({"protocol":"keelume/1","schema_version":1,"generation_id":generation,
        "project_id":"P","work_package_spec_ref":{"work_package_id":"T","revision":frozen_revision}});
    let packets = ng003_cli_data(root, "work-package", "review-packet", Some(&selector));
    for row in packets["facts"]["packets"].as_array().unwrap() {
        let packet = &row["packet"];
        let mut proposal = json!({
            "protocol":"keelume/1","schema_version":2,"generation_id":generation,"project_id":"P",
            "operation_epoch":packets["operation_epoch"],"operation_id":operation(),"route":"work_package_review_record","workspace_binding_digest":null,
            "candidate_ref":packet["candidate_ref"],"candidate_root":null,"participant_basis_root":null,"coverage_root":null,
            "packet_root":packet["packet_root"],"slot":packet["slot"],
            "reviewer_reference":format!("work_package-reviewer-{}",packet["slot"].as_str().unwrap()),"courier_reference":"review-courier",
            "expected_planning_root":null,"expected_work_package_root":null,"predecessor_batch_root":null,
            "verdict":"pass","summary":"Synthetic review declaration",
            "passed_obligations":packet["obligations"].as_array().unwrap().iter().map(|row|json!({
                "obligation_key":row["key"],"obligation_root":row["obligation_root"]})).collect::<Vec<_>>(),
            "findings":[],"predecessor_dispositions":[],"supporting_originals":[]});
        if let Some(evolution) = packet.get("evolution") {
            proposal["review_strategy"] = json!({"mode":"full", "interaction_dispositions":
                evolution["interactions"].as_array().unwrap().iter().map(|impact| json!({
                    "impact_root":impact["impact_root"], "judgment":"unknown",
                    "reason":"Fresh complete fixture review does not infer locality from equal roots"
                })).collect::<Vec<_>>()});
        }
        let prepared = ng003_cli_data(root, "work-package", "submission-prepare", Some(&proposal));
        ng003_cli_data(
            root,
            "work-package",
            "review-record",
            Some(&prepared["facts"]["request"]),
        );
    }
    let mut approval_selector = selector;
    approval_selector["request"] = Value::Null;
    let facts = ng003_cli_data(
        root,
        "work-package",
        "approval-prepare",
        Some(&approval_selector),
    );
    let mut approval = facts["facts"]["request_template"].clone();
    if let Some(evolution) = facts["facts"]
        .get("evolution")
        .filter(|value| !value.is_null())
    {
        let before = evolution["commitment_delta"]["changed_before"]
            .as_array()
            .unwrap();
        let after = evolution["commitment_delta"]["changed_after"]
            .as_array()
            .unwrap();
        approval["approval"]["evolution_basis"]["commitment_dispositions"] = if before.is_empty()
            && after.is_empty()
        {
            json!([])
        } else {
            json!([{"before_sources":before,"after_sources":after,
                    "relation":if before.is_empty() {"add"} else if after.is_empty() {"remove"} else {"change"},
                    "reason":"The synthetic human decision covers the complete disclosed successor delta",
                    "human_decision":null}])
        };
    }
    approval["operation_id"] = json!(operation());
    approval["actor_reference"] = json!("human");
    approval["confirmation"] = json!({"actor_reference":"human","statement":"Publish this synthetic WorkPackage decision"});
    approval["approval"]["decision"] = json!({"authority":"human","transport":"direct","original":{
        "decision_id":operation(),"actor_reference":"human","subject_root":null,"statement":"Approve the synthetic WorkPackage",
        "source_reference":"fixture://human-work_package","original_text":"I approve this exact synthetic WorkPackage and its reviewed obligations.",
        "permitted_couriers":null}});
    approval_selector["request"] = approval;
    let prepared = ng003_cli_data(
        root,
        "work-package",
        "approval-prepare",
        Some(&approval_selector),
    );
    let request = &prepared["facts"]["request"];
    if expect_publication_failure {
        let (ok, failure) = run(root, "work-package", "approve", Some(&canonical(request)));
        assert!(
            !ok,
            "successor approval unexpectedly kept the old binding writable: {failure}"
        );
        assert_eq!(
            failure["error"]["committed"]["publication"],
            "recovery_required"
        );
        assert_eq!(
            ng003_cli_data(root, "query", "operation", Some(request))["receipt"],
            failure["error"]["committed"]["receipt"]
        );
    } else {
        ng003_cli_data(root, "work-package", "approve", Some(request));
    }
}

fn ng004_cli_git(root: &Path, args: &[&str]) {
    let output = Command::new("git")
        .current_dir(root)
        .args([
            "-c",
            "user.name=NG CLI",
            "-c",
            "user.email=ng-cli@example.invalid",
        ])
        .args(args)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
}

// Complete legacy-shaped requests below are independent expected values for
// these contract tests. Only the actual public producer output reaches a normal
// writer. These adapters remove mechanical coordinates from the intent and
// compare them afterwards; they are test scaffolding, not product policy.
fn ng007_cli_attempt_prepared(root: &Path, expected: &Value, predecessor: Value) -> Value {
    let action = expected["action"].as_str().unwrap();
    let subject =
        json!({"attempt_id":expected["attempt_id"],"record_root":expected["expected_record_root"]});
    let mut input = json!({"protocol":"keelume/1","schema_version":1,
        "kind":"attempt_operation_preparation","operation_id":expected["operation_id"],
        "actor_reference":expected["actor_reference"]});
    let intent = match action {
        "start" => json!({"action":"start","attempt_id":expected["attempt_id"],
            "work_package_spec_ref":expected["work_package_spec_ref"],"implementer_reference":expected["implementer_reference"],
            "predecessor":predecessor,"statement":expected["statement"]}),
        "checkpoint" => {
            json!({"action":"checkpoint","subject":subject,"summary":expected["summary"],
            "unfinished_responsibilities":expected["unfinished_responsibilities"],"evidence_limits":expected["evidence_limits"],
            "contributions":expected["contributions"].as_array().unwrap().iter().map(|row|
                json!({"declared_reference":row["declared_reference"],"role":row["role"]})).collect::<Vec<_>>()})
        }
        "submit" => json!({"action":"submit","subject":subject,
            "candidate_commit":expected["workspace_binding"]["head"]["commit"],"statement":expected["statement"]}),
        "resume" => {
            input["kind"] = json!("attempt_resume_preparation");
            input["subject"] = json!({"attempt_id":expected["attempt_id"],"review_root":expected["expected_review_root"]});
            input["statement"] = expected["statement"].clone();
            Value::Null
        }
        _ => panic!("unexpected normal Attempt producer action {action}"),
    };
    if action != "resume" {
        input["intent"] = intent;
    }
    let prepared = ng003_cli_data(root, "attempt", &format!("{action}-prepare"), Some(&input));
    assert_eq!(prepared["write_authorized"], false);
    assert_eq!(prepared["publication"], "not_attempted");
    assert_eq!(prepared["request"], *expected);
    prepared["request"].clone()
}

fn ng007_cli_finding_prepared(root: &Path, expected: &Value, subject: Value) -> Value {
    let mut input = json!({"protocol":"keelume/1","schema_version":2,
        "kind":"finding_record_preparation","subject":subject});
    for field in [
        "operation_id",
        "actor_reference",
        "finding_id",
        "origin_role",
        "category",
        "acceptance_ids",
        "source_reference",
        "source_excerpt",
        "source_digest",
        "summary",
    ] {
        input[field] = expected[field].clone();
    }
    let prepared = ng003_cli_data(root, "finding", "record-prepare", Some(&input));
    assert_eq!(prepared["write_authorized"], false);
    assert_eq!(prepared["publication"], "not_attempted");
    assert_eq!(prepared["request"], *expected);
    prepared["request"].clone()
}

fn ng007_cli_resolve_prepared(root: &Path, expected: &Value) -> Value {
    let prepared = ng003_cli_data(
        root,
        "finding",
        "query",
        Some(&json!({
            "protocol":"keelume/1","schema_version":1,"kind":"finding_read",
            "generation_id":expected["generation_id"],"project_id":expected["project_id"],
            "selection":{"mode":"current","finding_id":expected["finding_id"],"expected_reading":null,
                "change_intent":{"operation_id":expected["operation_id"],"actor_reference":expected["actor_reference"],
                    "action":expected["action"],"note":expected["note"],"confirmation":expected["confirmation"]}}
        })),
    );
    assert_eq!(prepared["write_authorized"], false);
    assert_eq!(prepared["proposal_status"]["status"], "prepared");
    assert_eq!(prepared["change_proposal"], *expected);
    prepared["change_proposal"].clone()
}

// Keep the actual read subject whole between reading and preparation. The two
// calls are distinct fresh cuts; schema4 rejects a changed reviewed subject.
fn ng007_cli_bound_review_handoff(root: &Path, mut request: Value, mut intent: Value) -> Value {
    assert_eq!(request["schema_version"], 4);
    assert!(request["review_intent"].is_null());
    let reading = ng003_cli_data(root, "context", "review-handoff", Some(&request));
    assert_eq!(reading["schema_version"], 3);
    assert_eq!(reading["kind"], "implementation_review_overview");
    assert_eq!(reading["write_authorized"], false);
    assert_eq!(reading["publication"], "not_attempted");
    assert!(reading["review_proposal"].is_null());
    assert!(reading["review_subject"].is_object());
    intent["expected_subject"] = reading["review_subject"].clone();
    request["review_intent"] = intent;
    let prepared = ng003_cli_data(root, "context", "review-handoff", Some(&request));
    assert_eq!(prepared["write_authorized"], false);
    assert_eq!(prepared["publication"], "not_attempted");
    assert_eq!(prepared["gaps"], json!([]));
    assert_eq!(prepared["review_subject"], reading["review_subject"]);
    assert!(prepared["review_proposal"].is_object());
    prepared
}

fn ng007_cli_review_prepared(root: &Path, expected: &Value) -> Value {
    let request = json!({"protocol":"keelume/1","schema_version":4,"kind":"implementation",
        "generation_id":expected["generation_id"],"project_id":expected["project_id"],
        "attempt_id":expected["attempt_id"],"reviewer_reference":expected["reviewer_reference"],
        "projection":"overview","evidence_manifest_path":expected["evidence_selector"]["manifest_path"],
        "review_intent":null});
    let intent = json!({"operation_id":expected["operation_id"],"verdict":expected["verdict"],
        "findings":expected["findings"].as_array().unwrap().iter().map(|row|
            json!({"finding_id":row["finding_id"],"disposition":row["disposition"]})).collect::<Vec<_>>(),
        "statement":expected["statement"]});
    let prepared = ng007_cli_bound_review_handoff(root, request, intent);
    assert_eq!(
        prepared["review_subject"]["review_basis_root"],
        expected["expected_review_basis_root"]
    );
    assert_eq!(
        prepared["review_subject"]["evidence_selector"],
        expected["evidence_selector"]
    );
    assert_eq!(prepared["review_proposal"], *expected);
    prepared["review_proposal"].clone()
}

fn ng004_cli_cut(validation: &Value) -> Value {
    let mut result = json!({"sequence":validation["read_prefix"]["last_sequence"],
        "event_digest":validation["read_prefix"]["last_digest"]});
    for owner in ["planning", "work_package", "attempt", "finding"] {
        result[format!("{owner}_root")] = validation["owner_roots"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["owner"] == owner)
            .unwrap()["root"]
            .clone();
    }
    result
}

#[test]
fn ng004_cli_public_progress_abort_continuation_and_submit() {
    ng004_cli_public_delivery(0);
}

#[test]
fn ng006_cli_clears_both_environments_and_saves_signal_cancellation_distinct_from_timeout() {
    use std::time::{Duration, Instant};
    let repository = repository();
    let root = repository.path();
    let execution = tempfile::tempdir().unwrap();
    let next = std::cell::Cell::new(0_u64);
    let operation = || {
        let value = next.get();
        next.set(value + 1);
        sha256(format!("ng006-cli-{value}").as_bytes())
    };
    let (generation, mut work_package_original) = ng004_cli_approved_work_package(root, &operation);
    let python = [
        "/opt/homebrew/opt/python@3.12/bin/python3.12",
        "/usr/bin/python3",
        "/usr/local/bin/python3",
    ]
    .into_iter()
    .find_map(|path| fs::canonicalize(path).ok())
    .expect("fixture Python 3");
    let version = Command::new(&python)
        .args(["-c", "import platform; print(platform.python_version())"])
        .output()
        .unwrap();
    assert!(version.status.success());
    let version = String::from_utf8(version.stdout).unwrap().trim().to_owned();
    let native = br#"import json, os, pathlib, platform, shutil, sys, time
checks = [
    os.environ.get('NG006_PARENT_SENTINEL') is None,
    os.environ.get('NEEDED_VALUE') == 'native-required',
    os.environ.get('PATH') == '/ng006-no-tools',
    shutil.which('cargo') is None and shutil.which('rustc') is None,
    pathlib.Path('src/work_package.rs').read_text() == '// implemented\n',
]
directory = pathlib.Path(os.environ['TMPDIR'])
with (directory / 'native.launches').open('a') as marker:
    marker.write('launch\n')
print(json.dumps({'version':platform.python_version(),'executable':str(pathlib.Path(sys.executable).resolve()),
    'argv':sys.argv,'cwd':os.getcwd(),'assertions':len(checks),'passed':all(checks),
    'selected_environment':{key:os.environ.get(key) for key in ['PATH','NEEDED_VALUE','NG006_PARENT_SENTINEL']}}), flush=True)
if not all(checks):
    sys.exit(7)
if os.environ['MODE'] in ['wait', 'crash']:
    # Publish complete marker bytes before the parent can observe readiness.
    ready = directory / 'native.ready.tmp'
    ready.write_text(os.environ['MODE'])
    ready.replace(directory / 'native.ready')
    # Crash-mode effects are confined to this fixture and self-limit even if
    # the outer CLI dies. This is not a promise about arbitrary descendants.
    time.sleep(2 if os.environ['MODE'] == 'crash' else 30)
    sys.exit(88)
"#;
    let adapter = br#"import hashlib, json, os, pathlib, platform, shutil, sys, time
with (pathlib.Path(os.environ['TMPDIR']) / 'adapter.launches').open('a') as marker:
    marker.write('launch\n')
print(json.dumps({'executable':str(pathlib.Path(sys.executable).resolve()),'argv':sys.argv,'cwd':os.getcwd(),
    'selected_environment':{key:os.environ.get(key) for key in ['PATH','NEEDED_VALUE','NG006_PARENT_SENTINEL']}}), file=sys.stderr, flush=True)
assert os.environ.get('NG006_PARENT_SENTINEL') is None
assert os.environ.get('NEEDED_VALUE') == 'adapter-required'
assert os.environ.get('PATH') == '/ng006-no-tools'
assert shutil.which('cargo') is None and shutil.which('rustc') is None
if os.environ['MODE'] == 'adapter_crash':
    directory = pathlib.Path(os.environ['TMPDIR'])
    ready = directory / 'adapter.ready.tmp'
    ready.write_text('adapter_claimed')
    ready.replace(directory / 'adapter.ready')
    time.sleep(2)
    sys.exit(88)
header = json.loads(sys.stdin.buffer.readline())
stdout = sys.stdin.buffer.read(header['stdout_length'])
stderr = sys.stdin.buffer.read(header['stderr_length'])
assert len(stdout) == header['stdout_length'] and len(stderr) == header['stderr_length']
out_digest = 'sha256:' + hashlib.sha256(stdout).hexdigest()
err_digest = 'sha256:' + hashlib.sha256(stderr).hexdigest()
assert out_digest == header['native']['stdout']['digest']
assert err_digest == header['native']['stderr']['digest']
native = json.loads(stdout)
print(json.dumps({'protocol':'keelume/1','schema_version':1,'kind':'neutral_evidence_observation',
    'run_binding_root':header['run_binding_root'],'native_stdout_digest':out_digest,'native_stderr_digest':err_digest,
    'native_version':{'status':'observed','value':native['version'],'source':'native_self_report'},
    'adapter_version':{'status':'observed','value':platform.python_version(),'source':'adapter_self_report'},
    'tests':[{'verification_id':'V1','test_id':'fixture-native','termination':'passed' if native['passed'] else 'failed','assertions':native['assertions']}],
    'limitations':['Synthetic child self-report, not sandboxing or arbitrary adapter authentication.']}), flush=True)
"#;
    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(root.join("fixtures")).unwrap();
    fs::write(root.join("src/work_package.rs"), b"// original\n").unwrap();
    fs::write(root.join("fixtures/native.py"), native).unwrap();
    fs::write(root.join("fixtures/adapter.py"), adapter).unwrap();
    let executable_digest = sha256(&fs::read(&python).unwrap());
    // Observe the actual intended source while preparing, then restore the
    // initial delivery base. Normal implementation later supplies these bytes.
    fs::write(root.join("src/work_package.rs"), b"// implemented\n").unwrap();
    // A readable, fixed-digest file without execute permission reaches actual
    // Command::spawn failure after a durable claim; it is not a missing input.
    let nonexecutable = execution.path().join("nonexecutable");
    fs::write(&nonexecutable, b"synthetic nonexecutable tool\n").unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&nonexecutable, fs::Permissions::from_mode(0o600)).unwrap();
    }
    for (name, mode, timeout) in [
        ("normal", "normal", 10000),
        ("crash", "crash", 10000),
        ("cancel", "wait", 10000),
        ("timeout", "wait", 1000),
        ("native_missing", "normal", 10000),
        ("native_wrong", "normal", 10000),
        ("adapter_missing", "normal", 10000),
        ("adapter_wrong", "normal", 10000),
        ("spawn_failed", "normal", 10000),
        ("adapter_crash", "adapter_crash", 10000),
    ] {
        let command = |role: &str| {
            let mut declaration = json!({"executable":python,"argv":[format!("fixtures/{role}.py")],"cwd":".",
            "environment":{"PATH":"/ng006-no-tools","TMPDIR":execution.path(),"NEEDED_VALUE":format!("{role}-required"),"MODE":mode},
            "executable_digest":executable_digest,"declared_version":version});
            if name == format!("{role}_missing") {
                declaration["environment"]
                    .as_object_mut()
                    .unwrap()
                    .remove("NEEDED_VALUE");
            }
            if name == format!("{role}_wrong") {
                declaration["environment"]["NEEDED_VALUE"] = json!("wrong-synthetic-value");
            }
            if name == "spawn_failed" && role == "native" {
                declaration["executable"] = json!(nonexecutable);
                declaration["executable_digest"] =
                    json!(sha256(&fs::read(&nonexecutable).unwrap()));
            }
            declaration
        };
        let limits = json!({"max_stdout_bytes":262144,"max_stderr_bytes":262144,"timeout_ms":timeout,
            "termination_grace_ms":1000,"drain_timeout_ms":1000});
        let manifest = json!({"protocol":"keelume/1","schema_version":1,"kind":"controlled_verification_manifest",
            "native":command("native"),"adapter":command("adapter"),"native_limits":limits,"adapter_limits":limits,
            "read_set":[{"path":"fixtures/native.py","digest":sha256(native),"byte_length":native.len()},
                {"path":"fixtures/adapter.py","digest":sha256(adapter),"byte_length":adapter.len()},
                {"path":"src/work_package.rs","digest":sha256(b"// implemented\n"),"byte_length":b"// implemented\n".len()}],
            "verifications":[{"verification_id":"V1","test_ids":["fixture-native"],"class":"targeted",
                "max_age_ms":null,"resample_after_unix_ms":null,"prerequisites":[]}]});
        let bytes = if name == "normal" {
            // These are legitimate tracked Evidence inputs, not administrative
            // .git contents. Keep their original Submitted/run eligibility.
            let mut manifest = manifest.clone();
            for path in ["fixtures/.gitignore", "fixtures/.gitattributes"] {
                let content = b"# synthetic tracked Evidence input\n";
                fs::write(root.join(path), content).unwrap();
                manifest["read_set"].as_array_mut().unwrap().push(json!({
                    "path":path,"digest":sha256(content),"byte_length":content.len()
                }));
            }
            let mut selection = manifest.clone();
            selection["kind"] = json!("verification_manifest_selection");
            for role in ["native", "adapter"] {
                selection[role]
                    .as_object_mut()
                    .unwrap()
                    .remove("executable_digest");
            }
            for input in selection["read_set"].as_array_mut().unwrap() {
                input.as_object_mut().unwrap().remove("digest");
                input.as_object_mut().unwrap().remove("byte_length");
            }
            let before = tree(&root.join(".keelume"));
            let proposal =
                ng003_cli_data(root, "evidence", "manifest-materialize", Some(&selection));
            assert_eq!(proposal["stage"], "pre_submit_observation");
            assert_eq!(proposal["executed"], false);
            assert_eq!(proposal["write_authorized"], false);
            assert_eq!(
                proposal["manifest"], manifest,
                "independent fixture bytes/mapping oracle"
            );
            let bytes = proposal["manifest_text"]
                .as_str()
                .unwrap()
                .as_bytes()
                .to_vec();
            assert_eq!(proposal["manifest_digest"], json!(sha256(&bytes)));
            assert_eq!(proposal["manifest_byte_length"], json!(bytes.len()));
            for invalid in [
                {
                    let mut v = selection.clone();
                    v["read_set"][0]["digest"] = json!(sha256(b"wrong pin"));
                    v
                },
                {
                    let mut v = selection.clone();
                    v["read_set"][0]["byte_length"] = json!(0);
                    v
                },
                {
                    let mut v = selection.clone();
                    v["read_set"][0]["path"] = json!(".git/config");
                    v
                },
                {
                    let mut v = selection.clone();
                    v["native"]["executable_digest"] = json!(sha256(b"wrong executable"));
                    v
                },
                {
                    let mut v = selection.clone();
                    v["extra"] = json!(true);
                    v
                },
            ] {
                assert!(
                    !run(
                        root,
                        "evidence",
                        "manifest-materialize",
                        Some(&canonical(&invalid))
                    )
                    .0
                );
            }
            #[cfg(unix)]
            {
                let alias = root.join("fixtures/git-administrative-alias");
                std::os::unix::fs::symlink(root.join(".git"), &alias).unwrap();
                let mut selected_alias = selection.clone();
                selected_alias["read_set"][0]["path"] =
                    json!("fixtures/git-administrative-alias/config");
                assert!(
                    !run(
                        root,
                        "evidence",
                        "manifest-materialize",
                        Some(&canonical(&selected_alias))
                    )
                    .0
                );
                fs::remove_file(alias).unwrap();
            }
            let mut file_pin = selection.clone();
            file_pin["read_set"] = proposal["manifest"]["read_set"].clone();
            fs::write(
                root.join("src/work_package.rs"),
                b"// changed after proposal\n",
            )
            .unwrap();
            assert!(
                !run(
                    root,
                    "evidence",
                    "manifest-materialize",
                    Some(&canonical(&file_pin))
                )
                .0
            );
            fs::write(root.join("src/work_package.rs"), b"// implemented\n").unwrap();
            let mut selected_tool = selection.clone();
            selected_tool["native"]["executable"] = json!(nonexecutable);
            let tool_proposal = ng003_cli_data(
                root,
                "evidence",
                "manifest-materialize",
                Some(&selected_tool),
            );
            selected_tool["native"]["executable_digest"] =
                tool_proposal["manifest"]["native"]["executable_digest"].clone();
            fs::write(&nonexecutable, b"changed selected executable\n").unwrap();
            assert!(
                !run(
                    root,
                    "evidence",
                    "manifest-materialize",
                    Some(&canonical(&selected_tool))
                )
                .0
            );
            fs::write(&nonexecutable, b"synthetic nonexecutable tool\n").unwrap();
            let mut duplicate = canonical(&selection);
            duplicate.splice(1..1, b"\"schema_version\":1,".iter().copied());
            assert!(!run(root, "evidence", "manifest-materialize", Some(&duplicate)).0);
            assert_eq!(tree(&root.join(".keelume")), before);
            assert!(!execution.path().join("native.launches").exists());
            bytes
        } else {
            canonical(&manifest)
        };
        // Save exactly the public producer text, then use the unchanged Git,
        // Submit, verification-plan and run consumer below.
        fs::write(root.join(format!("fixtures/{name}.json")), bytes).unwrap();
    }
    fs::write(root.join("src/work_package.rs"), b"// original\n").unwrap();
    ng004_cli_git(
        root,
        &["add", "--", ".keelume", "src/work_package.rs", "fixtures"],
    );
    ng004_cli_git(
        root,
        &[
            "commit",
            "-qm",
            "Commit controlled CLI fixture prerequisites",
        ],
    );
    let cut = ng003_cli_data(root, "validate", "project", None);
    let mut start = json!({"protocol":"keelume/1","schema_version":3,"action":"start","operation_epoch":cut["operation_epoch"],
        "generation_id":generation,"project_id":"P","operation_id":operation(),"attempt_id":"A0",
        "work_package_spec_ref":{"work_package_id":"T","revision":3},"actor_reference":"worker","implementer_reference":"worker",
        "expected":ng004_cli_cut(&cut),"workspace_binding":cut["authority"],"expected_delivery_base":cut["authority"]["base_commit"],
        "continue_from":null,"statement":"Execute the controlled CLI fixture","implementation_successor_from":null});
    start = ng007_cli_attempt_prepared(root, &start, Value::Null);
    ng003_cli_data(root, "attempt", "start", Some(&start));
    let original_delivery_base = start["expected_delivery_base"].clone();
    // A genuine old-scope Save is interrupted after its actual Git effect.
    // The normal Abort/Start continuation keeps its unresolved operation in
    // Attempt while the new Attempt later creates independent Evidence work.
    work_package_original["candidate"]["allowed_paths"] = json!(["src/work_package.rs", "tests"]);
    work_package_original["evolution"] =
        json!({"baseline_approved":{"work_package_id":"T","revision":3},"equivalences":[]});
    for (revision, state, action, route) in [
        (4, "draft", "save", "work_package_save_draft"),
        (5, "frozen", "freeze", "work_package_freeze"),
    ] {
        let context = ng003_cli_data(
            root,
            "work-package",
            "preparation-context",
            Some(&json!({
            "protocol":"keelume/1","schema_version":1,"generation_id":generation,
            "project_id":"P","work_package_id":"T"})),
        );
        work_package_original["operation_id"] = json!(operation());
        work_package_original["operation_epoch"] = context["operation_epoch"].clone();
        work_package_original["route"] = json!(route);
        work_package_original["candidate"]["revision"] = json!(revision);
        work_package_original["candidate"]["state"] = json!(state);
        work_package_original["previous"] = json!({"work_package_id":"T","revision":revision-1});
        for field in [
            "expected_work_package_root",
            "expected_planning_root",
            "workspace_binding_digest",
        ] {
            work_package_original[field] =
                context[field.strip_prefix("expected_").unwrap_or(field)].clone();
        }
        ng003_cli_data(root, "work-package", action, Some(&work_package_original));
    }
    ng004_cli_review_and_approve_work_package(root, &generation, &operation, 5, true);
    fs::write(
        root.join("src/work_package.rs"),
        b"// unresolved old-scope Save\n",
    )
    .unwrap();
    let cut = ng003_cli_data(root, "validate", "project", None);
    let prepared_save = ng003_cli_data(
        root,
        "attempt",
        "save-prepare",
        Some(&json!({
            "protocol":"keelume/1","schema_version":3,"project_id":"P","generation_id":generation,
            "operation_epoch":cut["operation_epoch"],"operation_id":operation(),
            "actor_reference":"worker","attempt_id":"A0",
            "target_work_package_spec_ref":{"work_package_id":"T","revision":6},"paths":["src/work_package.rs"],
            "metadata":{"author":{"name":"Save witness","email":"save@example.invalid","seconds_since_epoch":1700000000,"utc_offset_minutes":0},
                "committer":{"name":"Save witness","email":"save@example.invalid","seconds_since_epoch":1700000000,"utc_offset_minutes":0},
                "message":"Preserve unresolved mixed-pending fixture work","intent_digest":{"kind":"intent_digest"}}
        })),
    );
    let mut save_input = prepared_save["save_input"].clone();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let authorization = &mut save_input["request"]["save_authorization"];
    authorization["original_text"] =
        json!("Save only this observed old-scope synthetic contribution.");
    authorization["source_locator"] = json!("fixture://mixed-pending-save");
    authorization["issuer_reference"] = json!("human-fixture");
    authorization["restrictions"]["original_text"] =
        json!("No expanded scope or ordinary write lease.");
    authorization["valid_from_ms"] = json!(now - 1000);
    authorization["expires_at_ms"] = json!(now + 300000);
    let save_request = save_input["request"].clone();
    let save_key = json!({"generation_id":generation,
        "operation_epoch":save_request["operation_epoch"],"operation_id":save_request["operation_id"]});
    let mut save_command = cli_command(root, "attempt", "save");
    save_command.env("KEELUME_NEXT_TEST_CRASH_BOUNDARY", "after-save-git");
    let save_crash = capture_cli(save_command, Some(&canonical(&save_input)));
    assert_eq!(save_crash.status.code(), Some(86), "{save_crash:?}");
    let save_observation = ng003_cli_data(root, "query", "operation", Some(&save_request));
    assert_eq!(save_observation["outcome"], "pending_recovery");
    assert!(save_observation["receipt"].is_null());
    assert!(save_observation["save_observation"]["saved_result"].is_null());
    assert_eq!(
        save_observation["save_observation"]["intent_receipt"]["operation_id"],
        save_request["operation_id"]
    );
    let previous = ng003_cli_data(
        root,
        "attempt",
        "current",
        Some(&json!({
        "protocol":"keelume/1","schema_version":1,"generation_id":generation,
        "project_id":"P","attempt_id":"A0"})),
    )["facts"]["record"]
        .clone();
    let cut = ng003_cli_data(root, "validate", "project", None);
    let aborted = ng003_cli_data(
        root,
        "attempt",
        "recover",
        Some(&json!({
            "protocol":"keelume/1","schema_version":2,"action":"abort",
            "operation_epoch":cut["operation_epoch"],"generation_id":generation,"project_id":"P",
            "operation_id":operation(),"attempt_id":"A0","actor_reference":"worker",
            "expected":ng004_cli_cut(&cut),"expected_record_root":previous["record_root"],
            "mode":"canonical_only_recovery","reason":"Continue while retaining unresolved Save recovery"
        })),
    );
    assert_eq!(aborted["commit"], "committed");
    let previous = ng003_cli_data(
        root,
        "attempt",
        "current",
        Some(&json!({
        "protocol":"keelume/1","schema_version":1,"generation_id":generation,
        "project_id":"P","attempt_id":"A0"})),
    )["facts"]["record"]
        .clone();
    assert_eq!(previous["state"], "aborted");
    let cut = ng003_cli_data(root, "validate", "project", None);
    start["operation_id"] = json!(operation());
    start["operation_epoch"] = cut["operation_epoch"].clone();
    start["attempt_id"] = json!("A1");
    start["work_package_spec_ref"] = json!({"work_package_id":"T","revision":6});
    start["expected"] = ng004_cli_cut(&cut);
    start["workspace_binding"] = cut["authority"].clone();
    start["continue_from"] = json!({"predecessor_id":"A0",
        "predecessor_record_root":previous["record_root"]});
    start = ng007_cli_attempt_prepared(root, &start, json!({"kind":"aborted","attempt_id":"A0"}));
    let assert_withheld = |request: &Value, committed: &Value| {
        assert_eq!(committed["commit"], "committed");
        assert_eq!(committed["receipt"]["attempt_id"], "A1");
        assert_eq!(
            committed["publication"],
            json!({"status":"not_needed","reason":"pending_save"})
        );
        let exact = ng003_cli_data(root, "query", "operation", Some(request));
        assert_eq!(exact["outcome"], "exact");
        assert_eq!(exact["receipt"], committed["receipt"]);
        let pending = ng003_cli_data(root, "query", "operation", Some(&save_request));
        assert_eq!(pending["outcome"], "pending_recovery");
        assert!(pending["receipt"].is_null());
        assert!(pending["save_observation"]["saved_result"].is_null());
        assert_eq!(
            pending["save_observation"]["intent_receipt"],
            save_observation["save_observation"]["intent_receipt"]
        );

        let runtime = root.join(".keelume/.runtime/codex");
        let bundle = fs::read(runtime.join("bundle.json")).unwrap();
        let state: Value = serde_json::from_slice(&bundle).unwrap();
        assert_eq!(state["context"]["state"], "revoked");
        assert_eq!(state["not_needed"], "pending_save");
        assert!(state["lease"].is_null());
        let file = root.join("src/work_package.rs");
        let before = fs::read_to_string(&file).unwrap();
        let snapshot = || {
            let head = Command::new("git")
                .current_dir(root)
                .args(["rev-parse", "HEAD"])
                .output()
                .unwrap();
            assert!(head.status.success());
            (
                head.stdout,
                fs::read(root.join(".git/index")).unwrap(),
                current_segment_snapshot(root),
                fs::read(runtime.join("revocation.json")).unwrap(),
                fs::read(runtime.join("bundle.json")).unwrap(),
                fs::read(&file).unwrap(),
            )
        };
        let held = snapshot();
        let issue = json!({"protocol":"keelume/1","schema_version":1,"project_id":"P",
            "generation_id":generation,"actor_reference":"worker","attempt_id":"A1","ttl_ms":60_000});
        let (ok, denied) = run(root, "workspace", "issue-lease", Some(&canonical(&issue)));
        assert!(!ok);
        assert_eq!(denied["error"]["code"], "context_revoked");
        assert_eq!(denied["error"]["stage"], "runtime_pending_save");

        let edit = json!({"protocol":"keelume/1","schema_version":1,"generation_id":generation,
            "actor_reference":"worker","attempt_id":"A1",
            "operation_id":sha256(format!("pending-lease-edit-{}", request["operation_id"]).as_bytes()),
            "path":"src/work_package.rs",
            "action":{"kind":"replace","old_text":before,"new_text":"replacement without a lease"}});
        let (ok, denied) = run(root, "workspace", "edit", Some(&canonical(&edit)));
        assert!(!ok);
        assert_eq!(denied["error"]["code"], "workspace_lease_missing");
        assert_eq!(snapshot(), held);
    };
    let started = ng003_cli_data(root, "attempt", "start", Some(&start));
    assert_withheld(&start, &started);
    let continued = ng003_cli_data(
        root,
        "attempt",
        "current",
        Some(&json!({
        "protocol":"keelume/1","schema_version":1,"generation_id":generation,
        "project_id":"P","attempt_id":"A1"})),
    )["facts"]["record"]
        .clone();
    assert_eq!(continued["delivery_base"], original_delivery_base);
    assert_eq!(continued["lineage_attempt_ids"], json!(["A0", "A1"]));
    // The following bytes are synthetic Evidence inputs supplied by the fixture.
    fs::write(root.join("src/work_package.rs"), b"// implemented\n").unwrap();
    ng004_cli_git(root, &["add", "--", "src/work_package.rs"]);
    ng004_cli_git(
        root,
        &["commit", "-qm", "Implement the controlled CLI fixture"],
    );
    let record = ng003_cli_data(
        root,
        "attempt",
        "current",
        Some(&json!({"protocol":"keelume/1","schema_version":1,
        "generation_id":generation,"project_id":"P","attempt_id":"A1"})),
    )["facts"]["record"]
        .clone();
    let cut = ng003_cli_data(root, "validate", "project", None);
    let submit = json!({"protocol":"keelume/1","schema_version":2,"action":"submit","operation_epoch":cut["operation_epoch"],
        "generation_id":generation,"project_id":"P","operation_id":operation(),"attempt_id":"A1","actor_reference":"worker",
        "expected":ng004_cli_cut(&cut),"expected_record_root":record["record_root"],"expected_binding_root":record["binding"]["root"],
        "workspace_binding":cut["authority"],"statement":"Submit actual controlled CLI candidate"});
    let submit = ng007_cli_attempt_prepared(root, &submit, Value::Null);
    ng003_cli_data(root, "attempt", "submit", Some(&submit));
    let prepare = |name: &str| {
        ng003_cli_data(root, "evidence", "verification-plan", Some(&json!({
        "protocol":"keelume/1","schema_version":1,"kind":"evidence_run_preparation","actor_reference":"worker",
        "attempt_id":"A1","operation_id":operation(),"manifest_path":format!("fixtures/{name}.json"),
        "selected_verification_ids":["V1"],"raw_output_directory":execution.path().join(name)})))["request_template"].clone()
    };
    let run_injected = |input: &Value| {
        let mut command = cli_command(root, "evidence", "run");
        command.env("NG006_PARENT_SENTINEL", "synthetic-parent-only");
        let output = capture_cli(command, Some(&canonical(input)));
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stdout)
        );
        serde_json::from_slice::<Value>(&output.stdout).unwrap()["data"].clone()
    };
    let find_run = |input: &Value| {
        let current = ng003_cli_data(root, "evidence", "current", None);
        assert_eq!(current["write_authorized"], false);
        current["runs"]
            .as_array()
            .unwrap()
            .iter()
            .find(|run| {
                run["operation"]["operation_id"] == input["operation_id"]
                    && run["operation"]["generation_id"] == input["generation_id"]
                    && run["operation"]["operation_epoch"] == input["operation_epoch"]
            })
            .unwrap()
            .clone()
    };
    // The exact outer CLI is interrupted only after its real native child
    // reaches a finite, synthetic barrier. Kill/wait of this handle says
    // nothing about arbitrary descendants; the persisted phase stays unknown.
    let crash = prepare("crash");
    let mut crash_canonical = crash.clone();
    crash_canonical
        .as_object_mut()
        .unwrap()
        .remove("raw_output_directory");
    let evidence_key = json!({"generation_id":generation,
        "operation_epoch":crash["operation_epoch"],"operation_id":crash["operation_id"]});
    let ready = execution.path().join("native.ready");
    assert!(!ready.exists());
    let mut command = cli_command(root, "evidence", "run");
    command.args(["--request", "-"]);
    let mut child = command.spawn().unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(&canonical(&crash))
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(45);
    while !ready.exists() {
        assert!(
            child.try_wait().unwrap().is_none(),
            "CLI exited before its native barrier"
        );
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("crash fixture did not reach the native barrier");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(fs::read_to_string(&ready).unwrap(), "crash");
    child.kill().unwrap();
    let killed = child.wait_with_output().unwrap();
    assert!(!killed.status.success());
    let unknown = find_run(&crash);
    assert_eq!(unknown["phase"], "native_claimed");
    assert_eq!(unknown["completion"], "unknown");
    assert_eq!(unknown["pending"], true);
    assert!(unknown["native"].is_null());
    assert!(unknown["adapter"].is_null());
    let pending_operation = ng003_cli_data(root, "query", "operation", Some(&crash_canonical));
    assert_eq!(pending_operation["outcome"], "pending_recovery");
    assert!(pending_operation["receipt"].is_null());
    assert!(pending_operation["phase_receipt"].is_object());
    assert_eq!(pending_operation["observation"], unknown);
    assert_eq!(pending_operation["spawn_authority"], false);
    let native_before_retry = fs::read_to_string(execution.path().join("native.launches")).unwrap();
    assert_eq!(native_before_retry.lines().count(), 1);
    let retry = run_injected(&crash);
    assert_eq!(retry["receipt"], pending_operation["phase_receipt"]);
    assert_eq!(
        fs::read_to_string(execution.path().join("native.launches")).unwrap(),
        native_before_retry
    );
    assert!(!execution.path().join("adapter.launches").exists());
    fs::remove_file(&ready).unwrap();

    let pending = |location: &Path, selection: Value| {
        ng003_cli_data(
            location,
            "query",
            "pending",
            Some(&json!({
                "protocol":"keelume/1","schema_version":2,"generation_id":generation,
                "project_id":"P","selection":selection
            })),
        )["result"]
            .clone()
    };
    let pending_navigation = ng003_cli_data(
        root,
        "query",
        "pending",
        Some(&json!({
            "protocol":"keelume/1","schema_version":3,"generation_id":generation,
            "project_id":"P","selection":{"mode":"list","limit":8,"continuation":null}
        })),
    );
    let navigation_before = tree(&root.join(".keelume"));
    for row in pending_navigation["result"]["pending"].as_array().unwrap() {
        // No reconstruction of owner, key, Project or generation in this consumer.
        let original = ng003_cli_data(
            root,
            "query",
            "pending",
            Some(&row["original_lookup_request"]),
        );
        let original = &original["result"];
        let expected = if row["kind"] == "save" {
            &save_request
        } else {
            &crash_canonical
        };
        assert_eq!(&original["request"], expected);
        assert_eq!(original["outcome"], "pending_recovery");
        let observed = ng003_cli_data(root, "query", "operation", Some(&original["request"]));
        assert_eq!(observed["outcome"], "pending_recovery");
        if row["kind"] == "evidence_run" {
            let saved: Value =
                serde_json::from_slice(&fs::read(root.join("fixtures/crash.json")).unwrap())
                    .unwrap();
            assert_eq!(original["manifest"], saved);
            assert_eq!(original["spawn_authority"], false);
        }
    }
    assert_eq!(tree(&root.join(".keelume")), navigation_before);
    assert_eq!(
        fs::read_to_string(execution.path().join("native.launches")).unwrap(),
        native_before_retry
    );
    // Corrupt actual navigation requests at this same mixed-pending cut.
    // Valid but absent owner/key combinations do not infer a historical result.
    let rows = pending_navigation["result"]["pending"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    let save_lookup =
        &rows.iter().find(|row| row["kind"] == "save").unwrap()["original_lookup_request"];
    let evidence_lookup = &rows
        .iter()
        .find(|row| row["kind"] == "evidence_run")
        .unwrap()["original_lookup_request"];
    assert_ne!(
        save_lookup["selection"]["operation"],
        evidence_lookup["selection"]["operation"]
    );
    let other_generation = json!(sha256(b"ng006-pending-other-generation"));
    assert_ne!(other_generation, generation);
    let mut wrong_generation = save_lookup.clone();
    wrong_generation["generation_id"] = other_generation.clone();
    let mut wrong_key_generation = evidence_lookup.clone();
    wrong_key_generation["selection"]["operation"]["generation_id"] = other_generation;
    let mut wrong_owner = save_lookup.clone();
    wrong_owner["selection"]["owner"] = json!("evidence");
    let mut wrong_epoch = evidence_lookup.clone();
    wrong_epoch["selection"]["operation"]["operation_epoch"] = json!(
        evidence_key["operation_epoch"]
            .as_u64()
            .unwrap()
            .checked_add(1)
            .unwrap()
    );
    let missing_id = json!(sha256(b"ng006-pending-absent-operation"));
    assert!(
        rows.iter()
            .all(|row| row["operation"]["operation_id"] != missing_id)
    );
    let mut wrong_id = save_lookup.clone();
    wrong_id["selection"]["operation"]["operation_id"] = missing_id;
    let lookup_before = tree(root);
    let execution_before = tree(execution.path());
    for (invalid, generation_mismatch) in [
        (wrong_generation, true),
        (wrong_key_generation, true),
        (wrong_owner, false),
        (wrong_epoch, false),
        (wrong_id, false),
    ] {
        let (ok, response) = run(root, "query", "pending", Some(&canonical(&invalid)));
        if generation_mismatch {
            assert!(!ok, "{invalid}: {response}");
            assert_eq!(response["error"]["code"], "generation_mismatch");
            assert!(response["data"].is_null());
        } else {
            assert!(ok, "{invalid}: {response}");
            let data = &response["data"];
            assert_eq!(data["result"]["outcome"], "not_pending");
            assert_eq!(data["result"]["historical_outcome"], "not_inferred");
            assert_eq!(data["result"]["owner"], invalid["selection"]["owner"]);
            assert_eq!(
                data["result"]["operation"],
                invalid["selection"]["operation"]
            );
            assert_eq!(data["publication"], "not_attempted");
            assert_eq!(data["write_authorized"], false);
        }
        let data = &response["data"];
        assert!(data["result"]["request"].is_null());
        assert!(data["result"]["manifest"].is_null());
        assert!(data["result"]["receipt"].is_null());
        assert_ne!(data["result"]["spawn_authority"], true);
        assert_ne!(data["spawn_authority"], true);
        assert_ne!(data["write_authorized"], true);
    }
    assert_eq!(tree(root), lookup_before);
    assert_eq!(tree(execution.path()), execution_before);
    let pending_save_selector = json!({"mode":"request","owner":"attempt","operation":save_key});
    let pending_evidence_selector =
        json!({"mode":"request","owner":"evidence","operation":evidence_key});
    let pending_save = pending(root, pending_save_selector.clone());
    assert_eq!(pending_save["request"], save_request);
    assert_eq!(pending_save["outcome"], "pending_recovery");
    assert!(pending_save["saved_result"].is_null());
    let pending_evidence = pending(root, pending_evidence_selector.clone());
    assert_eq!(pending_evidence["request"], crash_canonical);
    assert_eq!(pending_evidence["observation"], unknown);
    assert_eq!(pending_evidence["receipt_status"], "not_queried");
    assert!(pending_evidence["receipt"].is_null());
    assert_eq!(pending_evidence["spawn_authority"], false);
    assert_eq!(save_key["operation_epoch"], evidence_key["operation_epoch"]);
    let mut cursor = Value::Null;
    let mut mixed = Vec::new();
    let mut first_cursor = None;
    loop {
        let page = pending(root, json!({"mode":"list","limit":1,"continuation":cursor}));
        mixed.extend(page["pending"].as_array().unwrap().iter().cloned());
        let next = page["continuation"].clone();
        if first_cursor.is_none() {
            first_cursor = Some(next.clone());
        }
        if next.is_null() {
            break;
        }
        assert_ne!(next, cursor, "pending cursor did not advance");
        cursor = next;
    }
    assert_eq!(mixed.len(), 2);
    assert!(
        mixed
            .iter()
            .all(|row| row.get("original_lookup_request").is_none())
    );
    assert_eq!(mixed[0]["owner"], "attempt");
    assert_eq!(mixed[0]["operation"], save_key);
    assert_eq!(mixed[1]["owner"], "evidence");
    assert_eq!(mixed[1]["operation"], evidence_key);
    let original_pending_cursor = first_cursor.unwrap();
    assert!(!original_pending_cursor.is_null());

    // The complete key is shared across owners, even when neither owner has
    // a Public final receipt. Evidence cannot consume the pending Save key.
    let collision_tree = tree(&root.join(".keelume"));
    let collision_head = Command::new("git")
        .current_dir(root)
        .args(["rev-parse", "HEAD"])
        .output()
        .unwrap()
        .stdout;
    let mut conflicting_evidence = crash.clone();
    for field in ["generation_id", "operation_epoch", "operation_id"] {
        conflicting_evidence[field] = save_key[field].clone();
    }
    let collision_raw = execution.path().join("collision-must-not-exist");
    conflicting_evidence["raw_output_directory"] = json!(collision_raw);
    let (ok, refusal) = run(
        root,
        "evidence",
        "run",
        Some(&canonical(&conflicting_evidence)),
    );
    assert!(!ok);
    assert_eq!(refusal["error"]["code"], "operation_conflict");
    assert!(!collision_raw.exists());
    assert_eq!(tree(&root.join(".keelume")), collision_tree);
    assert_eq!(
        Command::new("git")
            .current_dir(root)
            .args(["rev-parse", "HEAD"])
            .output()
            .unwrap()
            .stdout,
        collision_head
    );
    assert_eq!(pending(root, pending_save_selector.clone()), pending_save);
    assert_eq!(
        pending(root, pending_evidence_selector.clone()),
        pending_evidence
    );

    let normal = prepare("normal");
    run_injected(&normal);
    let observed = find_run(&normal);
    let native_actual: Value =
        serde_json::from_slice(&fs::read(execution.path().join("normal/native.stdout")).unwrap())
            .unwrap();
    let adapter_actual: Value =
        serde_json::from_slice(&fs::read(execution.path().join("normal/adapter.stderr")).unwrap())
            .unwrap();
    for (process, actual, expected) in [
        (
            &observed["native"]["process"],
            &native_actual,
            "native-required",
        ),
        (&observed["adapter"], &adapter_actual, "adapter-required"),
    ] {
        assert_eq!(process["exit_code"], 0);
        assert_eq!(process["launch"]["executable"], actual["executable"]);
        assert_eq!(process["launch"]["argv"], actual["argv"]);
        assert_eq!(process["launch"]["cwd"], actual["cwd"]);
        assert_eq!(actual["selected_environment"]["NEEDED_VALUE"], expected);
        assert!(actual["selected_environment"]["NG006_PARENT_SENTINEL"].is_null());
        assert!(
            process["launch"]["environment"]
                .get("NG006_PARENT_SENTINEL")
                .is_none()
        );
    }
    let cancel = prepare("cancel");
    let mut command = cli_command(root, "evidence", "run");
    command
        .env("NG006_PARENT_SENTINEL", "synthetic-parent-only")
        .args(["--request", "-"]);
    let mut child = command.spawn().unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(&canonical(&cancel))
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(45);
    while !execution.path().join("native.ready").exists() {
        assert!(
            child.try_wait().unwrap().is_none(),
            "CLI exited before actual native barrier"
        );
        if Instant::now() >= deadline {
            let _ = child.kill();
            panic!("actual native barrier was not reached");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    // This is the exact child process launched above, after its native child
    // independently reported reaching the barrier. No parent env is mutated.
    assert_eq!(
        unsafe { libc::kill(i32::try_from(child.id()).unwrap(), libc::SIGTERM) },
        0
    );
    while child.try_wait().unwrap().is_none() {
        if Instant::now() >= deadline {
            let _ = child.kill();
            panic!("CLI did not persist cancellation and finish");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    let cancelled = find_run(&cancel);
    assert_eq!(cancelled["native"]["process"]["termination"], "cancelled");
    assert_eq!(cancelled["native"]["process"]["child_reaped"], true);
    assert!(
        cancelled["adapter"].is_null(),
        "cancellation started another adapter"
    );
    let timeout = prepare("timeout");
    run_injected(&timeout);
    let timed_out = find_run(&timeout);
    assert_eq!(timed_out["native"]["process"]["termination"], "timed_out");
    assert_eq!(timed_out["native"]["process"]["child_reaped"], true);
    assert!(timed_out["adapter"].is_null());
    let native_count = fs::read_to_string(execution.path().join("native.launches")).unwrap();
    let adapter_count = fs::read_to_string(execution.path().join("adapter.launches")).unwrap();
    assert_eq!(native_count.lines().count(), 4);
    assert_eq!(adapter_count.lines().count(), 1);
    run_injected(&cancel);
    assert_eq!(
        fs::read_to_string(execution.path().join("native.launches")).unwrap(),
        native_count
    );
    assert_eq!(
        fs::read_to_string(execution.path().join("adapter.launches")).unwrap(),
        adapter_count
    );
    assert!(execution.path().join("cancel/native.stdout").is_file());
    assert!(execution.path().join("normal/adapter.stderr").is_file());

    // Legal missing/wrong declarations are committed before Start/Submit.
    // Each real child observes the omission/value, independently asserts the
    // fixture requirement, and produces a non-PASS execution observation.
    for name in [
        "native_missing",
        "native_wrong",
        "adapter_missing",
        "adapter_wrong",
    ] {
        let input = prepare(name);
        let result = run_injected(&input);
        assert_eq!(result["runtime"]["at_commit"], "revoked_only");
        let observed = find_run(&input);
        assert_eq!(observed["phase"], "final");
        assert_eq!(observed["completion"], "known");
        let role = if name.starts_with("native") {
            "native"
        } else {
            "adapter"
        };
        let process = if role == "native" {
            &observed["native"]["process"]
        } else {
            &observed["adapter"]
        };
        assert!(process["launch"]["pid"].as_u64().is_some());
        assert!(matches!(
            process["termination"].as_str(),
            Some("exited" | "capture_error")
        ));
        assert!(process["exit_code"].as_i64().unwrap() != 0);
        assert_eq!(process["child_reaped"], true);
        let actual: Value = serde_json::from_slice(
            &fs::read(execution.path().join(name).join(if role == "native" {
                "native.stdout"
            } else {
                "adapter.stderr"
            }))
            .unwrap()
            .split(|byte| *byte == b'\n')
            .next()
            .unwrap(),
        )
        .unwrap();
        let expected = if name.ends_with("missing") {
            Value::Null
        } else {
            json!("wrong-synthetic-value")
        };
        assert_eq!(actual["selected_environment"]["NEEDED_VALUE"], expected);
        assert_eq!(
            process["launch"]["environment"]
                .get("NEEDED_VALUE")
                .cloned()
                .unwrap_or(Value::Null),
            expected
        );
        assert!(actual["selected_environment"]["NG006_PARENT_SENTINEL"].is_null());
        if role == "native" {
            assert_eq!(observed["native"]["process"]["exit_code"], 7);
            assert_eq!(
                observed["adapter"]["exit_code"], 0,
                "eligible adapter must parse native failure"
            );
            assert_eq!(observed["neutral"]["tests"][0]["termination"], "failed");
        } else {
            assert_eq!(observed["native"]["process"]["exit_code"], 0);
            assert!(observed["neutral"].is_null());
            assert!(
                fs::read_to_string(execution.path().join(name).join("adapter.stderr"))
                    .unwrap()
                    .contains("AssertionError")
            );
        }
        let evaluation = ng003_cli_data(
            root,
            "evidence",
            "verification-plan",
            Some(&json!({
                "protocol":"keelume/1","schema_version":1,"kind":"evidence_run_preparation",
                "actor_reference":"worker","attempt_id":"A1","operation_id":operation(),
                "manifest_path":format!("fixtures/{name}.json"),"selected_verification_ids":["V1"],
                "raw_output_directory":execution.path().join(format!("unused-{name}"))
            })),
        );
        assert_eq!(evaluation["current_facts"]["satisfied"], false);
    }
    let spawn_failure = prepare("spawn_failed");
    let before_failure = fs::read(execution.path().join("native.launches")).unwrap();
    let before_adapters = fs::read(execution.path().join("adapter.launches")).unwrap();
    let failure_result = run_injected(&spawn_failure);
    let failed = find_run(&spawn_failure);
    assert_eq!(failed["phase"], "final");
    assert_eq!(failed["completion"], "known");
    assert_eq!(failed["native"]["process"]["termination"], "spawn_failed");
    assert!(failed["native"]["process"]["launch"]["pid"].is_null());
    assert!(failed["native"]["process"]["launch"]["spawn_error"].is_string());
    assert_eq!(failed["native"]["process"]["child_reaped"], false);
    assert!(failed["adapter"].is_null());
    assert_eq!(
        run_injected(&spawn_failure)["receipt"],
        failure_result["receipt"]
    );
    assert_eq!(
        fs::read(execution.path().join("native.launches")).unwrap(),
        before_failure
    );
    assert_eq!(
        fs::read(execution.path().join("adapter.launches")).unwrap(),
        before_adapters
    );

    // The adapter itself proves the second fresh claim was crossed. A new
    // CLI process can query/retry this unknown run but cannot restart it.
    let adapter_crash = prepare("adapter_crash");
    let mut adapter_canonical = adapter_crash.clone();
    adapter_canonical
        .as_object_mut()
        .unwrap()
        .remove("raw_output_directory");
    let adapter_key = json!({"generation_id":generation,
        "operation_epoch":adapter_crash["operation_epoch"],"operation_id":adapter_crash["operation_id"]});
    let adapter_ready = execution.path().join("adapter.ready");
    let mut command = cli_command(root, "evidence", "run");
    command
        .env("NG006_PARENT_SENTINEL", "synthetic-parent-only")
        .args(["--request", "-"]);
    let mut child = command.spawn().unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(&canonical(&adapter_crash))
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(45);
    while !adapter_ready.exists() {
        assert!(
            child.try_wait().unwrap().is_none(),
            "CLI exited before actual adapter barrier"
        );
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("adapter fresh-claim barrier was not reached");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(
        fs::read_to_string(&adapter_ready).unwrap(),
        "adapter_claimed"
    );
    child.kill().unwrap();
    assert!(!child.wait_with_output().unwrap().status.success());
    let adapter_unknown = find_run(&adapter_crash);
    assert_eq!(adapter_unknown["phase"], "adapter_claimed");
    assert_eq!(adapter_unknown["completion"], "unknown");
    assert_eq!(adapter_unknown["pending"], true);
    assert_eq!(adapter_unknown["native"]["process"]["exit_code"], 0);
    assert!(adapter_unknown["adapter"].is_null());
    let observed = ng003_cli_data(root, "query", "operation", Some(&adapter_canonical));
    assert_eq!(observed["outcome"], "pending_recovery");
    assert_eq!(observed["observation"], adapter_unknown);
    assert_eq!(observed["spawn_authority"], false);
    assert!(observed["receipt"].is_null());
    assert!(observed["phase_receipt"].is_object());
    let cut_before_retry = current_segment_snapshot(root);
    let native_before = fs::read(execution.path().join("native.launches")).unwrap();
    let adapter_before = fs::read(execution.path().join("adapter.launches")).unwrap();
    assert_eq!(
        run_injected(&adapter_crash)["receipt"],
        observed["phase_receipt"]
    );
    assert_eq!(current_segment_snapshot(root), cut_before_retry);
    assert_eq!(
        fs::read(execution.path().join("native.launches")).unwrap(),
        native_before
    );
    assert_eq!(
        fs::read(execution.path().join("adapter.launches")).unwrap(),
        adapter_before
    );
    let pending_adapter_selector =
        json!({"mode":"request","owner":"evidence","operation":adapter_key});

    // Reuse the real approved WorkPackage, submitted candidate and child tools to
    // exercise the CLI's Review/Resume boundary without another setup corpus.
    let read_attempt = || {
        ng003_cli_data(
            root,
            "attempt",
            "current",
            Some(&json!({
        "protocol":"keelume/1","schema_version":1,"generation_id":generation,
        "project_id":"P","attempt_id":"A1"})),
        )["facts"]["record"]
            .clone()
    };
    let read_finding = || {
        ng003_cli_data(
            root,
            "finding",
            "current",
            Some(&json!({
        "protocol":"keelume/1","schema_version":1,"generation_id":generation,
        "project_id":"P","finding_id":"F-REVIEW"})),
        )["facts"]["finding"]
            .clone()
    };
    let dispositions = |disposition: &str| {
        let active = ng003_cli_data(root, "query", "active", None);
        let attempt = active["attempts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["record"]["attempt_id"] == "A1")
            .unwrap();
        let applicable = attempt["findings"]["applicable"].as_array().unwrap();
        assert_eq!(applicable.len(), 1);
        json!(applicable.iter().map(|row| json!({
            "finding_id":row["finding_id"],"finding_record_root":row["record_root"],
            "correction_lineage_root":row["correction_lineage_root"],"disposition":disposition,
        })).collect::<Vec<_>>())
    };
    let review = |verdict: &str| {
        let record = read_attempt();
        let cut = ng003_cli_data(root, "validate", "project", None);
        let evidence_root = cut["owner_roots"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["owner"] == "evidence")
            .unwrap()["root"]
            .clone();
        json!({"protocol":"keelume/1","schema_version":3,"action":"review",
            "operation_epoch":cut["operation_epoch"],"generation_id":generation,"project_id":"P",
            "operation_id":operation(),"attempt_id":"A1","actor_reference":"implementation-reviewer",
            "reviewer_reference":"implementation-reviewer","expected":ng004_cli_cut(&cut),
            "expected_record_root":record["record_root"],"expected_binding_root":record["binding"]["root"],
            "expected_submission_root":record["submission"]["root"],"expected_candidate_root":record["candidate"]["root"],
            "expected_review_basis_root":record["review_basis_root"],
            "expected_evidence_root":if verdict == "pass" { evidence_root } else { Value::Null },
            "evidence_selector":if verdict == "pass" { json!({"manifest_path":normal["manifest_path"],"manifest_digest":normal["manifest_digest"]}) } else { Value::Null },
            "verdict":verdict,"findings":dispositions(if verdict == "pass" { "resolved" } else { "open" }),
            "statement":"Independent review of this exact submitted CLI candidate"})
    };
    let record = read_attempt();
    let cut = ng003_cli_data(root, "validate", "project", None);
    let roots = ng004_cli_cut(&cut);
    let finding = json!({"protocol":"keelume/1","schema_version":2,
        "generation_id":generation,"project_id":"P","operation_id":operation(),
        "operation_epoch":cut["operation_epoch"],"actor_reference":"implementation-reviewer",
        "work_package_id":record["work_package_id"],"finding_id":"F-REVIEW",
        "expected_planning_root":roots["planning_root"],"expected_work_package_root":roots["work_package_root"],
        "expected_attempt_root":roots["attempt_root"],"expected_finding_root":roots["finding_root"],
        "work_package_qualification_root":record["binding"]["work_package_source"]["qualification_root"],
        "origin":{"attempt_id":"A1","attempt_record_root":record["record_root"],
            "binding_root":record["binding"]["root"],"candidate_root":record["candidate"]["root"]},
        "origin_role":"reviewer","category":"current_ac_blocker","acceptance_ids":["AC1"],
        "source_reference":"fixture://cli-review","source_excerpt":"Complete this reviewed candidate's evidence.",
        "source_digest":null,"summary":"Close the complete reviewed verification chain"});
    let finding = ng007_cli_finding_prepared(
        root,
        &finding,
        json!({"mode":"submitted",
        "attempt_id":"A1","submission_root":record["submission"]["root"]}),
    );
    ng003_cli_data(root, "finding", "record", Some(&finding));
    assert_eq!(read_finding()["state"], "open");
    let first_submission = read_attempt()["submission"].clone();
    let cr = ng007_cli_review_prepared(root, &review("changes_requested"));
    let cr_receipt = ng003_cli_data(root, "attempt", "review", Some(&cr))["receipt"].clone();
    let changed = read_attempt();
    assert_eq!(changed["state"], "changes_requested");
    assert_eq!(changed["submission"], first_submission);
    let cut = ng003_cli_data(root, "validate", "project", None);
    let resume = json!({"protocol":"keelume/1","schema_version":2,"action":"resume",
        "operation_epoch":cut["operation_epoch"],"generation_id":generation,"project_id":"P",
        "operation_id":operation(),"attempt_id":"A1","actor_reference":"worker","expected":ng004_cli_cut(&cut),
        "expected_record_root":changed["record_root"],"expected_binding_root":changed["binding"]["root"],
        "expected_review_root":changed["active_review"]["root"],"statement":"Resume this exact reviewed Attempt"});
    let resume = ng007_cli_attempt_prepared(root, &resume, Value::Null);
    let resumed = ng003_cli_data(root, "attempt", "resume", Some(&resume));
    assert_eq!(read_attempt()["state"], "in_progress");
    assert_withheld(&resume, &resumed);
    for action in ["checkpoint", "submit"] {
        let record = read_attempt();
        let cut = ng003_cli_data(root, "validate", "project", None);
        let mut progress = json!({"protocol":"keelume/1","schema_version":2,"action":action,
            "operation_epoch":cut["operation_epoch"],"generation_id":generation,"project_id":"P",
            "operation_id":operation(),"attempt_id":"A1","actor_reference":"worker","expected":ng004_cli_cut(&cut),
            "expected_record_root":record["record_root"],"expected_binding_root":record["binding"]["root"],
            "workspace_binding":cut["authority"]});
        if action == "checkpoint" {
            progress["summary"] = json!("Complete review follow-up and require fresh Evidence");
            progress["unfinished_responsibilities"] =
                json!(["Fresh Evidence and independent review"]);
            progress["evidence_limits"] = json!(["Not Accepted"]);
            progress["contributions"] = json!([]);
        } else {
            progress["statement"] = json!("Submit this new review cycle");
        }
        let progress = ng007_cli_attempt_prepared(root, &progress, Value::Null);
        ng003_cli_data(root, "attempt", action, Some(&progress));
    }
    assert_ne!(
        read_attempt()["submission"]["root"],
        first_submission["root"]
    );
    let stale_pass = review("pass");
    let (ok, rejected) = run(root, "attempt", "review", Some(&canonical(&stale_pass)));
    assert!(!ok, "previous submission's Evidence accepted: {rejected}");
    let mut new_evidence = prepare("normal");
    new_evidence["raw_output_directory"] = json!(execution.path().join("normal-after-resume"));
    // Review/Resume/Submit did not launch processes. This fresh run must add
    // exactly one native and one adapter to the last observed launch bytes.
    assert_eq!(
        fs::read(execution.path().join("native.launches")).unwrap(),
        native_before
    );
    assert_eq!(
        fs::read(execution.path().join("adapter.launches")).unwrap(),
        adapter_before
    );
    run_injected(&new_evidence);
    let mut native_after_fresh = native_before.clone();
    native_after_fresh.extend_from_slice(b"launch\n");
    let mut adapter_after_fresh = adapter_before.clone();
    adapter_after_fresh.extend_from_slice(b"launch\n");
    assert_eq!(
        fs::read(execution.path().join("native.launches")).unwrap(),
        native_after_fresh
    );
    assert_eq!(
        fs::read(execution.path().join("adapter.launches")).unwrap(),
        adapter_after_fresh
    );
    let pass = ng007_cli_review_prepared(root, &review("pass"));
    let accepted_receipt =
        ng003_cli_data(root, "attempt", "review", Some(&pass))["receipt"].clone();
    assert_eq!(read_attempt()["state"], "accepted");
    assert_eq!(
        read_finding()["state"],
        "open",
        "review disposition cannot itself resolve a Finding"
    );
    let record = read_attempt();
    let cut = ng003_cli_data(root, "validate", "project", None);
    let roots = ng004_cli_cut(&cut);
    let resolve = json!({"protocol":"keelume/1","schema_version":2,
        "generation_id":generation,"project_id":"P","operation_id":operation(),
        "operation_epoch":cut["operation_epoch"],"actor_reference":"implementation-reviewer",
        "work_package_id":record["work_package_id"],"finding_id":"F-REVIEW",
        "expected_planning_root":roots["planning_root"],"expected_work_package_root":roots["work_package_root"],
        "expected_attempt_root":roots["attempt_root"],"expected_finding_root":roots["finding_root"],
        "expected_record_root":read_finding()["record_root"],
        "work_package_qualification_root":record["binding"]["work_package_source"]["qualification_root"],
        "action":{"kind":"resolve_accepted","attempt_id":"A1"},
        "note":"Resolve from this exact accepted review","confirmation":null});
    let resolve = ng007_cli_resolve_prepared(root, &resolve);
    let resolved_receipt =
        ng003_cli_data(root, "finding", "resolve", Some(&resolve))["receipt"].clone();
    assert_eq!(read_finding()["state"], "resolved");
    let sequence = current_segment_snapshot(root);
    let bundle = fs::read(root.join(".keelume/.runtime/codex/bundle.json")).unwrap();
    assert!(serde_json::from_slice::<Value>(&bundle).unwrap()["lease"].is_null());
    for (request, receipt) in [
        (&cr, &cr_receipt),
        (&pass, &accepted_receipt),
        (&resolve, &resolved_receipt),
    ] {
        let exact = ng003_cli_data(root, "query", "operation", Some(request));
        assert_eq!(exact["outcome"], "exact");
        assert_eq!(&exact["receipt"], receipt);
    }
    assert_eq!(
        ng003_cli_data(root, "attempt", "review", Some(&pass))["receipt"],
        accepted_receipt
    );
    assert_eq!(current_segment_snapshot(root), sequence);
    assert_eq!(
        fs::read(root.join(".keelume/.runtime/codex/bundle.json")).unwrap(),
        bundle
    );
    assert_eq!(
        fs::read(execution.path().join("native.launches")).unwrap(),
        native_after_fresh
    );
    assert_eq!(
        fs::read(execution.path().join("adapter.launches")).unwrap(),
        adapter_after_fresh
    );
    let history = ng003_cli_data(
        root,
        "attempt",
        "history",
        Some(&json!({
        "protocol":"keelume/1","schema_version":1,"generation_id":generation,"project_id":"P",
        "kind":"attempt","limit":100,"continuation":null})),
    );
    for (route, count) in [
        ("attempt_review", 2),
        ("attempt_resume", 1),
        ("attempt_submit", 2),
    ] {
        assert_eq!(
            history["items"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|row| row["route"] == route)
                .count(),
            count
        );
    }

    // Postreview is a fresh read-only CLI reading, retaining the historical
    // Accepted original and every unresolved responsibility in its lineage.
    let accepted = read_attempt();
    let postreview = json!({"protocol":"keelume/1","schema_version":2,
        "generation_id":generation,"project_id":"P","actor_reference":"reading-observer",
        "attempt_id":accepted["attempt_id"],"mode":"postreview","role":"observer"});
    let read_cut = current_segment_snapshot(root);
    let read_runtime = fs::read(root.join(".keelume/.runtime/codex/bundle.json")).unwrap();
    let handoff = ng003_cli_data(root, "context", "execution-handoff", Some(&postreview));
    assert_eq!(handoff["kind"], "postreview_handoff");
    assert_eq!(handoff["capsule"]["role"], "observer");
    assert!(handoff.get("work_package_qualification").is_some());
    assert!(handoff.get("current_qualification").is_none());
    assert_eq!(
        handoff["startup"],
        json!({
            "plan_goal":handoff["selected_plan"]["declaration"]["goal"],
            "plan_non_goals":handoff["selected_plan"]["declaration"]["non_goals"],
            "work_package_outcome":handoff["approved_work_package"]["declaration"]["goal"],
            "work_package_out_of_scope":handoff["approved_work_package"]["declaration"]["out_of_scope"],
            "stop_conditions":handoff["approved_work_package"]["declaration"]["stop_conditions"],
        })
    );
    assert!(handoff["capsule"].get("context_digest").is_none());
    let mut h0 = handoff.clone();
    h0.as_object_mut()
        .unwrap()
        .remove("context_digest")
        .unwrap();
    assert_eq!(
        handoff["context_digest"],
        json!(sha256(&canonical(
            &json!({"domain":"keelume.postreview-reading.v2","handoff":h0})
        )))
    );
    h0.as_object_mut().unwrap().remove("startup").unwrap();
    assert_ne!(
        handoff["context_digest"],
        json!(sha256(&canonical(
            &json!({"domain":"keelume.postreview-reading.v2","handoff":h0})
        )))
    );
    assert_eq!(handoff["attempt"], accepted);
    assert_eq!(handoff["capsule"]["historical_accepted"], true);
    assert_eq!(handoff["capsule"]["lease"]["status"], "unknown");
    assert_eq!(handoff["capsule"]["ordinary_write_authorized"], false);
    assert_eq!(
        handoff["approved_work_package"]["reference"],
        accepted["binding"]["work_package_source"]["approved_ref"]
    );
    assert!(handoff["approved_work_package"]["markdown_body"].is_string());
    assert!(handoff["selected_plan"]["declaration"].is_object());
    assert!(
        handoff["pending_saves"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["operation"] == save_key)
    );
    assert!(
        handoff["evidence"]["pending_runs"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["operation"] == evidence_key)
    );
    let capsule = ng003_cli_data(root, "context", "capsule", Some(&postreview));
    assert_eq!(capsule["kind"], "postreview_capsule");
    assert_eq!(capsule["capsule"]["historical_accepted"], true);
    let mut overview_request = postreview.clone();
    overview_request["projection"] = json!("overview");
    let overview = ng003_cli_data(root, "context", "section", Some(&overview_request));
    assert_eq!(overview["startup"], handoff["startup"]);
    assert_eq!(overview["sections_request"]["role"], "observer");
    for pointer in ["/startup", "/work_package_qualification"] {
        assert!(
            overview["navigation"]
                .as_array()
                .unwrap()
                .contains(&json!(pointer))
        );
    }
    let assessment = overview["assessment"].as_array().unwrap();
    for row in assessment {
        let pointer = row["pointer"].as_str().unwrap();
        assert_eq!(row.as_object().unwrap().len(), 2);
        assert_eq!(
            row.get("value").expect("assessment value"),
            handoff.pointer(pointer).expect("assessment original")
        );
        assert!(!["/evidence", "/findings", "/release"].contains(&pointer));
    }
    for (pointer, expected) in [
        ("/attempt/state", json!("accepted")),
        ("/capsule/lease/status", json!("unknown")),
        ("/capsule/historical_accepted", json!(true)),
    ] {
        assert_eq!(
            assessment
                .iter()
                .find(|row| row["pointer"] == pointer)
                .unwrap()["value"],
            expected
        );
    }
    for (action, good, fields) in [
        (
            "capsule",
            &postreview,
            &["projection", "selectors", "expected_read_prefix"][..],
        ),
        (
            "execution-handoff",
            &postreview,
            &["projection", "selectors", "expected_read_prefix"][..],
        ),
        (
            "section",
            &overview_request,
            &["selectors", "expected_read_prefix"][..],
        ),
    ] {
        for role in ["reader", "implementer"] {
            let mut bad = good.clone();
            bad["role"] = json!(role);
            assert!(!run(root, "context", action, Some(&canonical(&bad))).0);
        }
        for field in fields {
            for value in [Value::Null, json!({})] {
                let mut bad = good.clone();
                bad[*field] = value;
                assert!(
                    !run(root, "context", action, Some(&canonical(&bad))).0,
                    "{action} accepted forbidden {field}: {bad}"
                );
            }
        }
    }
    let mut sections_request = overview["sections_request"].clone();
    sections_request["selectors"] = json!([
        "",
        "/evidence",
        "/capsule/lease",
        "/approved_work_package/markdown_body",
        "/startup",
        "/work_package_qualification"
    ]);
    let sections = ng003_cli_data(root, "context", "section", Some(&sections_request));
    assert_eq!(sections["kind"], "postreview_context_sections");
    assert_eq!(sections["read_prefix"], overview["read_prefix"]);
    let whole = &sections["sections"][0]["value"];
    assert_eq!(whole["context_digest"], sections["context_digest"]);
    for row in sections["sections"].as_array().unwrap().iter().skip(1) {
        assert_eq!(
            &row["value"],
            whole.pointer(row["pointer"].as_str().unwrap()).unwrap()
        );
    }
    let mut invalid_sections = sections_request.clone();
    invalid_sections["selectors"] = json!(["/evidence", "/~2"]);
    let (ok, rejected) = run(
        root,
        "context",
        "section",
        Some(&canonical(&invalid_sections)),
    );
    assert!(
        !ok,
        "a valid-plus-invalid selector batch returned partial success: {rejected}"
    );
    let mut old_prefix = sections_request.clone();
    old_prefix["expected_read_prefix"]["byte_boundary"] =
        json!(overview["read_prefix"]["byte_boundary"].as_u64().unwrap() + 1);
    let (ok, rejected) = run(root, "context", "section", Some(&canonical(&old_prefix)));
    assert!(
        !ok,
        "fresh sections accepted a different canonical cut: {rejected}"
    );
    assert_eq!(current_segment_snapshot(root), read_cut);
    assert_eq!(
        fs::read(root.join(".keelume/.runtime/codex/bundle.json")).unwrap(),
        read_runtime
    );

    // The installed Release routes use their current request and actual
    // independent/human declarations, sharing this complete accepted fixture.
    let snapshot = ng003_cli_data(root, "release", "snapshot", None);
    assert_eq!(snapshot["kind"], "release_current_snapshot");
    assert_eq!(snapshot["basis"]["ready"], true);
    let before_release = ng003_cli_data(root, "release", "current", None);
    assert_eq!(before_release["kind"], "release_current_read");
    assert_eq!(before_release["current_reconciliation"], false);
    let proposal = ng003_cli_data(
        root,
        "release",
        "review-confirmation",
        Some(&json!({
            "protocol":"keelume/1","schema_version":1,"kind":"release_review_confirmation_preparation",
            "generation_id":generation,"project_id":"P","reviewer_reference":"release-reviewer",
            "statement":"Review the full selected Plan and its current accepted evidence"
        })),
    );
    assert_eq!(proposal["write_authorized"], false);
    assert_eq!(current_segment_snapshot(root), read_cut);
    let cut = ng003_cli_data(root, "validate", "project", None);
    let release_request = json!({"protocol":"keelume/1","schema_version":2,"kind":"release_reconcile",
        "generation_id":generation,"project_id":"P","operation_epoch":cut["operation_epoch"],
        "operation_id":operation(),"actor_reference":"release-human",
        "expected":{"sequence":cut["read_prefix"]["last_sequence"],
            "event_digest":cut["read_prefix"]["last_digest"],"owner_roots":cut["owner_roots"]},
        "release_basis_root":proposal["review"]["release_basis_root"],"review":proposal["review"],
        "observed_snapshots":[proposal["snapshot"]],
        "human_approval":{"protocol":"keelume/1","schema_version":1,"kind":"human_release_approval",
            "generation_id":generation,"project_id":"P","issuer_reference":"release-human",
            "release_basis_root":proposal["review"]["release_basis_root"],
            "observed_snapshot_root":proposal["review"]["observed_snapshot_root"],
            "review_confirmation_root":proposal["review_confirmation_root"],
            "statement":"Approve this exact synthetic CLI Release basis",
            "source_reference":"fixture://human-cli-release",
            "original_text":"I approve this exact reviewed synthetic CLI Release basis."}});
    let mut wrong_observation = release_request.clone();
    wrong_observation["human_approval"]["observed_snapshot_root"] =
        json!(format!("sha256:{}", "f".repeat(64)));
    let (ok, rejected) = run(
        root,
        "release",
        "reconcile",
        Some(&canonical(&wrong_observation)),
    );
    assert!(
        !ok,
        "human observed root changed without its original: {rejected}"
    );
    assert_eq!(current_segment_snapshot(root), read_cut);
    // This is an explicit fixture reviewer confirmation after inspecting the
    // returned complete snapshot, not a real-user release authorization.
    assert_eq!(
        proposal["review"]["observed_snapshot_root"],
        proposal["snapshot"]["snapshot_root"]
    );
    assert_eq!(proposal["snapshot"]["basis"], snapshot["basis"]);
    let preparation = json!({"protocol":"keelume/1","schema_version":1,
        "kind":"release_reconcile_preparation","operation_id":release_request["operation_id"],
        "actor_reference":release_request["actor_reference"],"review":release_request["review"],
        "human_approval":release_request["human_approval"],
        "observed_snapshots":[proposal["snapshot"],proposal["snapshot"]]});
    let prepared = ng003_cli_data(root, "release", "reconcile-prepare", Some(&preparation));
    assert_eq!(prepared["request"], release_request);
    assert_eq!(prepared["write_authorized"], false);
    let release_request = prepared["request"].clone();
    for invalid in [
        {
            let mut v = preparation.clone();
            v["human_approval"]["issuer_reference"] = json!("other-human");
            v
        },
        {
            let mut v = preparation.clone();
            v["review"]["observed_snapshot_root"] = json!(sha256(b"wrong original"));
            v
        },
        {
            let mut v = preparation.clone();
            v["observed_snapshots"] = json!([]);
            v
        },
        {
            let mut v = preparation.clone();
            v["unknown"] = json!(true);
            v
        },
    ] {
        assert!(
            !run(
                root,
                "release",
                "reconcile-prepare",
                Some(&canonical(&invalid))
            )
            .0
        );
    }
    let mut duplicate = canonical(&preparation);
    duplicate.splice(1..1, b"\"schema_version\":1,".iter().copied());
    assert!(!run(root, "release", "reconcile-prepare", Some(&duplicate)).0);
    assert_eq!(current_segment_snapshot(root), read_cut);
    assert_eq!(
        fs::read(root.join(".keelume/.runtime/codex/bundle.json")).unwrap(),
        read_runtime
    );
    let released = ng003_cli_data(root, "release", "reconcile", Some(&release_request));
    assert!(
        !run(
            root,
            "release",
            "reconcile-prepare",
            Some(&canonical(&preparation))
        )
        .0
    );
    assert_eq!(released["commit"], "committed");
    let released_cut = current_segment_snapshot(root);
    let released_runtime = fs::read(root.join(".keelume/.runtime/codex/bundle.json")).unwrap();
    assert!(serde_json::from_slice::<Value>(&released_runtime).unwrap()["lease"].is_null());
    assert_eq!(
        ng003_cli_data(root, "release", "reconcile", Some(&release_request))["receipt"],
        released["receipt"]
    );
    let release_exact = ng003_cli_data(root, "query", "operation", Some(&release_request));
    assert_eq!(release_exact["outcome"], "exact");
    assert_eq!(release_exact["receipt"], released["receipt"]);
    assert_eq!(current_segment_snapshot(root), released_cut);
    assert_eq!(
        fs::read(root.join(".keelume/.runtime/codex/bundle.json")).unwrap(),
        released_runtime
    );
    assert_eq!(
        ng003_cli_data(root, "release", "current", None)["current_reconciliation"],
        true
    );
    let release_history = ng003_cli_data(
        root,
        "release",
        "history",
        Some(&json!({
            "protocol":"keelume/1","schema_version":1,"kind":"release",
            "generation_id":generation,"project_id":"P","limit":10,"continuation":null
        })),
    );
    assert_eq!(release_history["kind"], "release_current_history");
    assert_eq!(release_history["items"].as_array().unwrap().len(), 1);
    assert_eq!(read_attempt(), accepted);

    // Preserve both unresolved owners after the complete review chain. The
    // crash request keeps its original full operation key and unknown effect.
    let assert_mixed_requests = |location: &Path| {
        let saved = pending(location, pending_save_selector.clone());
        assert_eq!(saved["outcome"], "pending_recovery");
        assert_eq!(saved["request"], save_request);
        assert!(saved["saved_result"].is_null());
        assert_eq!(saved["intent_receipt"], pending_save["intent_receipt"]);
        let evidence = pending(location, pending_evidence_selector.clone());
        assert_eq!(evidence["outcome"], "pending_recovery");
        assert_eq!(evidence["request"], crash_canonical);
        assert_eq!(evidence["manifest"], pending_evidence["manifest"]);
        assert_eq!(evidence["observation"], unknown);
        assert!(evidence["receipt"].is_null());
        assert_eq!(evidence["receipt_status"], "not_queried");
        assert_eq!(evidence["spawn_authority"], false);
        let adapter = pending(location, pending_adapter_selector.clone());
        assert_eq!(adapter["outcome"], "pending_recovery");
        assert_eq!(adapter["request"], adapter_canonical);
        assert_eq!(adapter["observation"], adapter_unknown);
        assert_eq!(adapter["spawn_authority"], false);
        assert!(adapter["receipt"].is_null());
    };
    assert_mixed_requests(root);
    let native_count = fs::read_to_string(execution.path().join("native.launches")).unwrap();
    let adapter_count = fs::read_to_string(execution.path().join("adapter.launches")).unwrap();
    fs::remove_dir_all(execution.path().join("crash")).unwrap();
    let original_epoch = evidence_key["operation_epoch"].as_u64().unwrap();
    for through in [original_epoch - 1, original_epoch] {
        let cut = ng003_cli_data(root, "validate", "project", None);
        let old_segment = current_active_segment_path(root);
        let ordinal: u64 = old_segment
            .file_stem()
            .unwrap()
            .to_str()
            .unwrap()
            .parse()
            .unwrap();
        let preview = ng003_cli_data(
            root,
            "query",
            "retirement-preview",
            Some(&json!({
                "protocol":"keelume/1","schema_version":1,"project_id":"P","generation_id":generation,
                "expected_read_prefix":cut["read_prefix"],"history_start_ordinal":ordinal+1,
                "retired_through":through
            })),
        );
        let selected = &preview["result"];
        assert_eq!(selected["pending"].as_array().unwrap().len(), 1);
        assert_eq!(selected["pending"][0]["operation"], save_key);
        let pending_evidence = selected["pending_evidence"].as_array().unwrap();
        assert_eq!(pending_evidence.len(), 2);
        assert!(pending_evidence.contains(&unknown));
        assert!(pending_evidence.contains(&adapter_unknown));
        let retired = ng003_cli_data(
            root,
            "project",
            "retire",
            Some(&json!({
                "protocol":"keelume/1","schema_version":1,"project_id":"P","generation_id":generation,
                "operation_epoch":selected["subject"]["source_operation_epoch"],
                "operation_id":operation(),"actor_reference":"human-retirement",
                "subject":selected["subject"],
                "declaration":{"kind":"human","issuer_reference":"human-retirement",
                    "subject_root":selected["subject_root"],"source_reference":"fixture://mixed-retirement",
                    "original_text":"Retire exactly this synthetic preview and its listed cleanup."}
            })),
        );
        assert_eq!(retired["commit"], "committed");
        assert_eq!(retired["cleanup"]["complete"], true);
        assert!(
            !old_segment.exists(),
            "public cleanup did not delete its old segment"
        );
        assert_mixed_requests(root);
        let observed = ng003_cli_data(root, "query", "operation", Some(&crash_canonical));
        assert_eq!(observed["outcome"], "pending_recovery");
        assert_eq!(observed["observation"], unknown);
        assert!(observed["receipt"].is_null());
        assert!(
            observed["phase_receipt"].is_null(),
            "an internal claim retired out of H became a reconstructed receipt"
        );
        assert_eq!(observed["spawn_authority"], false);
        assert!(run_injected(&crash)["receipt"].is_null());
        assert_eq!(
            fs::read_to_string(execution.path().join("native.launches")).unwrap(),
            native_count
        );
        assert_eq!(
            fs::read_to_string(execution.path().join("adapter.launches")).unwrap(),
            adapter_count
        );
        assert!(!execution.path().join("crash").exists());
        let saved = ng003_cli_data(root, "query", "operation", Some(&save_request));
        assert_eq!(saved["outcome"], "pending_recovery");
        assert!(saved["receipt"].is_null());
        assert!(saved["save_observation"]["saved_result"].is_null());
    }
    let (ok, stale) = run(
        root,
        "query",
        "pending",
        Some(&canonical(&json!({
            "protocol":"keelume/1","schema_version":2,"project_id":"P","generation_id":generation,
            "selection":{"mode":"list","limit":1,"continuation":original_pending_cursor}
        }))),
    );
    assert!(!ok, "a pending cursor survived a different cut: {stale}");
    assert_eq!(stale["error"]["code"], "read_source_changed");

    // Clone only the canonical Git handoff, with no host runtime, raw output,
    // inherited file identity or private Save candidate ref.
    ng004_cli_git(root, CANONICAL_HANDOFF_ADD_ARGS);
    ng004_cli_git(
        root,
        &[
            "commit",
            "-qm",
            "Preserve mixed unresolved operations after cleanup",
        ],
    );
    let consumer = tempfile::tempdir().unwrap();
    let clone = consumer.path().join("clone");
    ng004_cli_git(
        root,
        &[
            "clone",
            "--no-local",
            "-q",
            root.to_str().unwrap(),
            clone.to_str().unwrap(),
        ],
    );
    for relative in ["", ".git", ".keelume"] {
        let original = fs::metadata(root.join(relative)).unwrap();
        let copied = fs::metadata(clone.join(relative)).unwrap();
        assert_ne!(
            (original.dev(), original.ino()),
            (copied.dev(), copied.ino())
        );
    }
    assert!(!clone.join(".keelume/.runtime").exists());
    let refs = Command::new("git")
        .current_dir(&clone)
        .args([
            "for-each-ref",
            "--format=%(refname)",
            "refs/cpb/save-candidates/",
        ])
        .output()
        .unwrap();
    assert!(refs.status.success());
    assert!(refs.stdout.is_empty());
    assert_mixed_requests(&clone);
    let cloned_release = ng003_cli_data(&clone, "release", "current", None);
    assert_eq!(
        cloned_release["latest"]["request"]["observed_snapshots"],
        release_request["observed_snapshots"],
        "retirement and a real clone lost the declared Release snapshot original"
    );
    let navigation = ng003_cli_data(
        &clone,
        "query",
        "pending",
        Some(&json!({
            "protocol":"keelume/1","schema_version":3,"generation_id":generation,"project_id":"P",
            "selection":{"mode":"list","limit":8,"continuation":null}
        })),
    );
    for row in navigation["result"]["pending"].as_array().unwrap() {
        let recovered = ng003_cli_data(
            &clone,
            "query",
            "pending",
            Some(&row["original_lookup_request"]),
        );
        let recovered = &recovered["result"];
        assert_eq!(recovered["outcome"], "pending_recovery");
        let observed = ng003_cli_data(&clone, "query", "operation", Some(&recovered["request"]));
        assert_eq!(observed["outcome"], "pending_recovery");
        assert!(observed["receipt"].is_null());
    }
    let cloned = pending(&clone, json!({"mode":"list","limit":8,"continuation":null}));
    let rows = cloned["pending"].as_array().unwrap();
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0]["owner"], "attempt");
    assert_eq!(rows[0]["operation"], save_key);
    // Pending list order is owner then full key, not native-claim order.
    assert_eq!(cloned["order"], "owner_then_full_operation_key");
    let mut evidence_keys = [evidence_key.clone(), adapter_key.clone()];
    evidence_keys.sort_by_key(|key| {
        (
            key["generation_id"].as_str().unwrap().to_owned(),
            key["operation_epoch"].as_u64().unwrap(),
            key["operation_id"].as_str().unwrap().to_owned(),
        )
    });
    for (row, key) in rows[1..].iter().zip(&evidence_keys) {
        assert_eq!(row["owner"], "evidence");
        assert_eq!(&row["operation"], key);
    }
    let observed = ng003_cli_data(&clone, "query", "operation", Some(&crash_canonical));
    assert_eq!(observed["outcome"], "pending_recovery");
    assert_eq!(observed["observation"], unknown);
    assert!(observed["receipt"].is_null());
    assert!(observed["phase_receipt"].is_null());
    assert_eq!(observed["spawn_authority"], false);
    assert!(!clone.join(".keelume/.runtime").exists());
    assert_eq!(
        fs::read_to_string(execution.path().join("native.launches")).unwrap(),
        native_count
    );
    assert_eq!(
        fs::read_to_string(execution.path().join("adapter.launches")).unwrap(),
        adapter_count
    );
    assert!(!execution.path().join("crash").exists());
}

#[test]
fn ng004_cli_controlled_save_then_separate_continue_and_submit() {
    ng004_cli_public_delivery(1);
}

#[test]
fn ng004_cli_saved_git_without_receipt_recovers_same_request() {
    ng004_cli_public_delivery(2);
}

fn ng004_cli_sections(root: &Path, capsule: &Value, handoff: &Value) -> Value {
    let before = tree(root);
    let mut request = capsule["execution_handoff_request"].clone();
    request["projection"] = json!("overview");
    request
        .as_object_mut()
        .unwrap()
        .remove("expected_context_digest");
    let overview = ng003_cli_data(root, "context", "section", Some(&request));
    assert_eq!(overview["context_digest"], handoff["context_digest"]);
    for key in [
        "plan_goal",
        "plan_non_goals",
        "work_package_outcome",
        "work_package_out_of_scope",
        "stop_conditions",
        "allowed_paths",
        "workset_policy",
        "rights",
        "write_authorized",
    ] {
        assert_eq!(overview["startup"][key], capsule["startup"][key], "{key}");
    }
    for key in ["delivery_base", "baseline_root", "lineage_attempt_ids"] {
        assert_eq!(
            overview["continuation"][key], handoff["attempt"][key],
            "{key}"
        );
    }
    assert_eq!(
        overview["continuation"]["checkpoint"],
        handoff["capsule"]["checkpoint"]
    );
    let bound = &overview["sections_request"];
    // Send the producer request unchanged. No caller-made digest or selector
    // reconstruction is needed to reach both complete large text arrays.
    let sections = ng003_cli_data(root, "context", "section", Some(bound));
    assert_eq!(sections["context_digest"], handoff["context_digest"]);
    assert_eq!(sections["sections"].as_array().unwrap().len(), 2);
    for entry in sections["sections"].as_array().unwrap() {
        assert_eq!(
            &entry["value"],
            handoff.pointer(entry["pointer"].as_str().unwrap()).unwrap()
        );
        assert!(
            overview["navigation"]
                .as_array()
                .unwrap()
                .contains(&entry["pointer"])
        );
    }
    let mut originals = bound.clone();
    originals["selectors"] = json!([
        "/selected_plan/declaration",
        "/selected_plan/markdown_body",
        "/approved_work_package/declaration",
        "/approved_work_package/markdown_body",
        "/approved_work_package/qualification",
        "/approved_work_package/original_provenance",
        "/attempt",
        "/capsule/checkpoint",
        "/context_digest"
    ]);
    let selected = ng003_cli_data(root, "context", "section", Some(&originals));
    for entry in selected["sections"].as_array().unwrap() {
        assert_eq!(
            &entry["value"],
            handoff.pointer(entry["pointer"].as_str().unwrap()).unwrap()
        );
    }
    assert_eq!(selected["write_authorized"], false);
    assert_eq!(selected["publication"], "not_attempted");
    eprintln!(
        "NG-004 CLI section data bytes: overview={} default={} selected={} full={}",
        canonical(&overview).len(),
        canonical(&sections).len(),
        canonical(&selected).len(),
        canonical(handoff).len()
    );
    assert_eq!(tree(root), before, "section reads changed project bytes");
    overview
}

fn ng006_cli_continuation_manifest(root: &Path, execution: &Path, expected_source: &str) {
    let python = [
        "/opt/homebrew/opt/python@3.12/bin/python3.12",
        "/usr/bin/python3",
        "/usr/local/bin/python3",
    ]
    .into_iter()
    .find_map(|path| fs::canonicalize(path).ok())
    .expect("fixture Python 3");
    let version = Command::new(&python)
        .args(["-c", "import platform; print(platform.python_version())"])
        .output()
        .unwrap();
    assert!(version.status.success());
    let version = String::from_utf8(version.stdout).unwrap().trim().to_owned();
    let native = r#"import json, os, pathlib, platform, sys
with (pathlib.Path(os.environ['TMPDIR']) / 'native.launches').open('a') as marker:
    marker.write('launch\n')
checks = [
    pathlib.Path('src/work_package.rs').read_text() == EXPECTED_SOURCE,
    pathlib.Path('tests/continued.rs').read_text() == '// authorized by Continue\n',
]
print(json.dumps({'passed':all(checks),'assertions':len(checks),'version':platform.python_version()}), flush=True)
sys.exit(0 if all(checks) else 7)
"#.replace("EXPECTED_SOURCE", &serde_json::to_string(expected_source).unwrap());
    let adapter = r#"import hashlib, json, os, pathlib, platform, sys
with (pathlib.Path(os.environ['TMPDIR']) / 'adapter.launches').open('a') as marker:
    marker.write('launch\n')
header = json.loads(sys.stdin.buffer.readline())
stdout = sys.stdin.buffer.read(header['stdout_length'])
stderr = sys.stdin.buffer.read(header['stderr_length'])
assert len(stdout) == header['stdout_length'] and len(stderr) == header['stderr_length']
out_digest = 'sha256:' + hashlib.sha256(stdout).hexdigest()
err_digest = 'sha256:' + hashlib.sha256(stderr).hexdigest()
assert out_digest == header['native']['stdout']['digest']
assert err_digest == header['native']['stderr']['digest']
native = json.loads(stdout)
assert native['assertions'] == 2
print(json.dumps({'protocol':'keelume/1','schema_version':1,'kind':'neutral_evidence_observation',
    'run_binding_root':header['run_binding_root'],'native_stdout_digest':out_digest,'native_stderr_digest':err_digest,
    'native_version':{'status':'observed','value':native['version'],'source':'native_self_report'},
    'adapter_version':{'status':'observed','value':platform.python_version(),'source':'adapter_self_report'},
    'tests':[{'verification_id':'V1','test_id':'continued-native','termination':'passed' if native['passed'] else 'failed','assertions':native['assertions']}],
    'limitations':['Real synthetic source assertions and capture; not a sandbox.']}), flush=True)
"#;
    let executable_digest = sha256(&fs::read(&python).unwrap());
    let command = |script: &str| {
        json!({
            "executable":python,"argv":["-c",script],"cwd":".",
            "environment":{"PATH":"/ng006-no-tools","TMPDIR":execution},
            "executable_digest":executable_digest,"declared_version":version
        })
    };
    let limits = json!({"max_stdout_bytes":262144,"max_stderr_bytes":262144,
        "timeout_ms":10000,"termination_grace_ms":1000,"drain_timeout_ms":1000});
    let manifest = json!({"protocol":"keelume/1","schema_version":1,"kind":"controlled_verification_manifest",
        "native":command(&native),"adapter":command(adapter),"native_limits":limits,"adapter_limits":limits,
        "read_set":[
            {"path":"src/work_package.rs","digest":sha256(expected_source.as_bytes()),"byte_length":expected_source.len()},
            {"path":"tests/continued.rs","digest":sha256(b"// authorized by Continue\n"),"byte_length":b"// authorized by Continue\n".len()}
        ],
        "verifications":[{"verification_id":"V1","test_ids":["continued-native"],"class":"targeted",
            "max_age_ms":null,"resample_after_unix_ms":null,"prerequisites":[]}]});
    fs::create_dir_all(root.join("fixtures")).unwrap();
    fs::write(
        root.join("fixtures/continued-evidence.json"),
        canonical(&manifest),
    )
    .unwrap();
}

// Both continuation entrances use this same real public postreview lifecycle.
// The existing environment/crash/retirement matrix is deliberately not repeated.
fn ng006_cli_review_continued_candidate(
    root: &Path,
    generation: &Value,
    operation: &impl Fn() -> String,
    execution: &Path,
    submitted: &Value,
) {
    let attempt_id = &submitted["attempt_id"];
    let read_attempt = || {
        ng003_cli_data(
            root,
            "attempt",
            "current",
            Some(&json!({
                "protocol":"keelume/1","schema_version":1,"generation_id":generation,
                "project_id":"P","attempt_id":attempt_id
            })),
        )["facts"]["record"]
            .clone()
    };
    let read_finding = |id: &str| {
        ng003_cli_data(
            root,
            "finding",
            "current",
            Some(&json!({
                "protocol":"keelume/1","schema_version":1,"generation_id":generation,
                "project_id":"P","finding_id":id
            })),
        )["facts"]["finding"]
            .clone()
    };
    let prepare = |name: &str| {
        ng003_cli_data(
            root,
            "evidence",
            "verification-plan",
            Some(&json!({
                "protocol":"keelume/1","schema_version":1,"kind":"evidence_run_preparation",
                "actor_reference":"worker","attempt_id":attempt_id,"operation_id":operation(),
                "manifest_path":"fixtures/continued-evidence.json","selected_verification_ids":["V1"],
                "raw_output_directory":execution.join(name)
            })),
        )
    };
    let initial = read_attempt();
    assert_eq!(&initial, submitted);
    assert_eq!(initial["state"], "review_pending");
    let deferred = read_finding("F1");
    assert_eq!(deferred["state"], "open");
    let missing = prepare("before-cr");
    assert_eq!(missing["current_facts"]["satisfied"], false);
    let manifest = &missing["request_template"];

    let finding_input = json!({"protocol":"keelume/1","schema_version":1,
        "kind":"finding_record_preparation","operation_id":operation(),
        "actor_reference":"continuation-reviewer",
        "subject":{"attempt_id":attempt_id,"submission_root":initial["submission"]["root"]},
        "finding_id":"F-CONTINUATION","origin_role":"reviewer",
        "category":"current_ac_blocker","acceptance_ids":["AC1"],
        "source_reference":"fixture://continuation-evidence",
        "source_excerpt":"The continued candidate has no completed required native and adapter Evidence.",
        "source_digest":null,"summary":"Complete the required verification of this continued candidate"});
    let before_finding_prepare = current_segment_snapshot(root);
    let finding_prepared = ng003_cli_data(root, "finding", "record-prepare", Some(&finding_input));
    assert_eq!(finding_prepared["write_authorized"], false);
    assert_eq!(current_segment_snapshot(root), before_finding_prepare);
    let finding = finding_prepared["request"].clone();
    ng003_cli_data(root, "finding", "record", Some(&finding));

    let review = |verdict: &str| {
        let record = read_attempt();
        let cut = ng003_cli_data(root, "validate", "project", None);
        let active = ng003_cli_data(root, "query", "active", None);
        let current = active["attempts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| &row["record"]["attempt_id"] == attempt_id)
            .unwrap();
        let applicable = current["findings"]["applicable"].as_array().unwrap();
        assert!(
            applicable
                .iter()
                .any(|row| row["finding_id"] == "F-CONTINUATION")
        );
        assert!(
            applicable
                .iter()
                .all(|row| row["finding_id"] == "F1" || row["finding_id"] == "F-CONTINUATION")
        );
        let findings = applicable
            .iter()
            .filter(|row| verdict == "pass" || row["review_reference_required"] == true)
            .map(|row| {
                json!({
                    "finding_id":row["finding_id"],"finding_record_root":row["record_root"],
                    "correction_lineage_root":row["correction_lineage_root"],
                    "disposition":if verdict != "pass" {"open"} else if row["finding_id"] == "F1" {
                        "not_applicable"
                    } else {"resolved"}
                })
            })
            .collect::<Vec<_>>();
        let evidence_root = cut["owner_roots"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["owner"] == "evidence")
            .unwrap()["root"]
            .clone();
        json!({"protocol":"keelume/1","schema_version":3,"action":"review",
            "generation_id":generation,"project_id":"P","operation_epoch":cut["operation_epoch"],
            "operation_id":operation(),"attempt_id":attempt_id,
            "actor_reference":"continuation-reviewer","reviewer_reference":"continuation-reviewer",
            "expected":ng004_cli_cut(&cut),"expected_record_root":record["record_root"],
            "expected_binding_root":record["binding"]["root"],
            "expected_submission_root":record["submission"]["root"],
            "expected_candidate_root":record["candidate"]["root"],
            "expected_review_basis_root":record["review_basis_root"],
            "expected_evidence_root":if verdict == "pass" {evidence_root} else {Value::Null},
            "evidence_selector":if verdict == "pass" {json!({
                "manifest_path":manifest["manifest_path"],"manifest_digest":manifest["manifest_digest"]
            })} else {Value::Null},
            "verdict":verdict,"findings":findings,
            "statement":"Review exact continued candidate; the original optional optimization remains deferred outside required AC."})
    };
    let cr = ng007_cli_review_prepared(root, &review("changes_requested"));
    let cr_receipt = ng003_cli_data(root, "attempt", "review", Some(&cr))["receipt"].clone();
    let changed = read_attempt();
    assert_eq!(changed["state"], "changes_requested");
    assert_eq!(changed["submission"], initial["submission"]);
    let resume_input = json!({"protocol":"keelume/1","schema_version":1,
        "kind":"attempt_resume_preparation","operation_id":operation(),
        "actor_reference":"worker","subject":{"attempt_id":attempt_id,"review_root":changed["active_review"]["root"]},
        "statement":"Complete the exact verification Finding on this continued lineage"});
    let before_resume_prepare = current_segment_snapshot(root);
    let resume_prepared = ng003_cli_data(root, "attempt", "resume-prepare", Some(&resume_input));
    assert_eq!(resume_prepared["write_authorized"], false);
    assert_eq!(current_segment_snapshot(root), before_resume_prepare);
    let resume = resume_prepared["request"].clone();
    ng003_cli_data(root, "attempt", "resume", Some(&resume));
    let resumed = read_attempt();
    assert_eq!(resumed["state"], "in_progress");
    for field in ["saved_candidates", "participant_basis", "checkpoint"] {
        assert_eq!(resumed[field], initial[field], "Resume changed {field}");
    }
    assert!(resumed["candidate"].is_null());
    assert!(resumed["submission"].is_null());
    let bundle: Value = serde_json::from_slice(
        &fs::read(root.join(".keelume/.runtime/codex/bundle.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(&bundle["lease"]["attempt_id"], attempt_id);

    // The real resumed lineage already has two applicable Open Findings.
    let before_finding_reads = tree(root);
    let active_selector = json!({"protocol":"keelume/1","schema_version":1,
        "generation_id":generation,"project_id":"P","actor_reference":"worker",
        "attempt_id":attempt_id,"mode":"active","role":"implementer"});
    let reading = ng003_cli_data(root, "context", "capsule", Some(&active_selector));
    let mut overview_request = reading["execution_handoff_request"].clone();
    overview_request["projection"] = json!("overview");
    overview_request
        .as_object_mut()
        .unwrap()
        .remove("expected_context_digest");
    let overview = ng003_cli_data(root, "context", "section", Some(&overview_request));
    assert_eq!(overview["reference_base"], "execution_handoff");
    let index = &overview["finding_index"];
    assert_eq!(index["reference_base"], "execution_finding_originals");
    let rows = index["records"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(
        rows.iter()
            .map(|row| row["finding_id"].as_str().unwrap())
            .collect::<Vec<_>>(),
        vec!["F-CONTINUATION", "F1"]
    );
    let bound_findings = index["sections_request"].clone();
    let first = ng003_cli_data(root, "context", "section", Some(&bound_findings));
    assert_eq!(first["kind"], "execution_finding_sections");
    assert_eq!(first["context_digest"], reading["context_digest"]);
    assert_eq!(first["sections"].as_array().unwrap().len(), 1);
    assert_eq!(
        first["sections"][0]["value"],
        read_finding("F-CONTINUATION")
    );
    let mut all_findings = bound_findings.clone();
    all_findings["selectors"] = json!(["", "/records/1/record/request/source_digest"]);
    let all = ng003_cli_data(root, "context", "section", Some(&all_findings));
    assert_eq!(
        all["sections"][0]["value"]["records"],
        json!([read_finding("F-CONTINUATION"), read_finding("F1")])
    );
    assert!(all["sections"][1]["value"].is_null());
    assert_eq!(all["write_authorized"], false);
    assert_eq!(all["publication"], "not_attempted");
    let mut invalid = bound_findings.clone();
    invalid["selectors"] = json!(["/records/0", "/records/1/not_present"]);
    let (ok, failure) = run(root, "context", "section", Some(&canonical(&invalid)));
    assert!(!ok, "partial Finding batch succeeded: {failure}");
    assert_eq!(failure["error"]["code"], "invalid_section_reference");
    let mut postreview_finding = bound_findings.clone();
    postreview_finding["schema_version"] = json!(2);
    postreview_finding["mode"] = json!("postreview");
    postreview_finding["role"] = json!("observer");
    postreview_finding
        .as_object_mut()
        .unwrap()
        .remove("expected_context_digest");
    let (ok, failure) = run(
        root,
        "context",
        "section",
        Some(&canonical(&postreview_finding)),
    );
    assert!(
        !ok,
        "postreview accepted active Finding projection: {failure}"
    );
    assert_eq!(failure["error"]["code"], "invalid_request");
    assert_eq!(
        tree(root),
        before_finding_reads,
        "Finding sections changed project bytes"
    );

    let mut checkpointed = Value::Null;
    let mut progress_requests = Vec::new();
    for action in ["checkpoint", "submit"] {
        let record = read_attempt();
        if action == "submit" {
            checkpointed = record.clone();
        }
        let cut = ng003_cli_data(root, "validate", "project", None);
        let mut progress = json!({"protocol":"keelume/1","schema_version":2,"action":action,
            "generation_id":generation,"project_id":"P","operation_epoch":cut["operation_epoch"],
            "operation_id":operation(),"attempt_id":attempt_id,"actor_reference":"worker",
            "expected":ng004_cli_cut(&cut),"expected_record_root":record["record_root"],
            "expected_binding_root":record["binding"]["root"],"workspace_binding":cut["authority"]});
        if action == "checkpoint" {
            progress["summary"] =
                json!("Retain the complete continued candidate for fresh required verification");
            progress["unfinished_responsibilities"] =
                json!(["Controlled Evidence and exact independent review"]);
            progress["evidence_limits"] = json!(["No completed required Evidence yet"]);
            progress["contributions"] = json!([]);
        } else {
            progress["statement"] =
                json!("Resubmit the complete continued candidate and its correction lineage");
        }
        let progress = ng007_cli_attempt_prepared(root, &progress, Value::Null);
        ng003_cli_data(root, "attempt", action, Some(&progress));
        if action == "checkpoint" {
            let before_stale = tree(root);
            let (ok, failure) = run(
                root,
                "context",
                "section",
                Some(&canonical(&bound_findings)),
            );
            assert!(!ok, "old Finding binding survived checkpoint: {failure}");
            assert_eq!(failure["error"]["code"], "execution_context_stale");
            assert_eq!(tree(root), before_stale);
        }
        progress_requests.push(progress);
    }
    let resubmitted = read_attempt();
    assert_eq!(resubmitted["state"], "review_pending");
    assert_ne!(
        resubmitted["submission"]["root"],
        initial["submission"]["root"]
    );
    // The delivery baseline and bindings are immutable across this correction
    // cycle. Progress retains old saves and adds its own exact checkpoint.
    for record in [&resumed, &checkpointed, &resubmitted] {
        for field in [
            "delivery_base",
            "baseline_root",
            "lineage_attempt_ids",
            "binding",
            "bindings",
        ] {
            assert_eq!(record[field], initial[field], "correction changed {field}");
        }
    }
    assert_eq!(checkpointed["state"], "in_progress");
    assert_eq!(checkpointed["checkpoint"]["request"], progress_requests[0]);
    assert_eq!(resubmitted["checkpoint"], checkpointed["checkpoint"]);
    assert_eq!(resubmitted["submission"]["request"], progress_requests[1]);
    let checkpoint_commit = &progress_requests[0]["workspace_binding"]["head"]["commit"];
    assert!(checkpoint_commit.is_string());
    let mut expected_saves = initial["saved_candidates"].as_array().unwrap().clone();
    expected_saves.push(json!({
        "candidate_root":checkpointed["checkpoint"]["root"],
        "commit":checkpoint_commit
    }));
    assert_eq!(checkpointed["saved_candidates"], json!(expected_saves));
    assert_eq!(
        resubmitted["saved_candidates"], checkpointed["saved_candidates"],
        "Submit added or changed a retained save"
    );
    assert_eq!(&resubmitted["candidate"]["commit"], checkpoint_commit);
    for field in ["base_commit", "commit", "changed_paths"] {
        assert_eq!(resubmitted["candidate"][field], initial["candidate"][field]);
    }
    assert_ne!(
        resubmitted["candidate"]["root"],
        initial["candidate"]["root"]
    );
    assert_eq!(
        resubmitted["candidate"]["participant_basis_root"],
        resubmitted["participant_basis"]["root"]
    );

    // Each real progress request adds exactly its own implementer declaration.
    // Existing production rows remain intact; no contributor is erased or
    // invented, even though the participant basis and candidate roots advance.
    let mut expected_participants = initial["participant_basis"]["participants"]
        .as_array()
        .unwrap()
        .clone();
    let mut previous_participant_root = initial["participant_basis"]["root"].clone();
    for (record, request, proof_field) in [
        (&checkpointed, &progress_requests[0], "checkpoint"),
        (&resubmitted, &progress_requests[1], "submission"),
    ] {
        expected_participants.push(json!({
            "declared_reference":request["actor_reference"],"role":"implementer",
            "source_operation_epoch":request["operation_epoch"],
            "source_operation_id":request["operation_id"],
            "target":{"kind":"attempt","attempt_id":attempt_id}
        }));
        expected_participants.sort_by_key(canonical);
        assert_eq!(
            record["participant_basis"]["participants"],
            json!(expected_participants)
        );
        assert_eq!(
            record["participant_basis"]["previous_root"],
            previous_participant_root
        );
        assert_eq!(
            record["participant_basis"]["content_root"],
            record[proof_field]["root"]
        );
        previous_participant_root = record["participant_basis"]["root"].clone();
    }
    let no_evidence = review("pass");
    let before = current_segment_snapshot(root);
    let (ok, refused) = run(root, "attempt", "review", Some(&canonical(&no_evidence)));
    assert!(
        !ok,
        "continued candidate accepted without required Evidence: {refused}"
    );
    assert_eq!(current_segment_snapshot(root), before);
    assert_eq!(read_attempt(), resubmitted);

    let positive_started = std::time::Instant::now();
    let prepared = prepare("after-resubmit");
    assert_eq!(prepared["current_facts"]["satisfied"], false);
    let run_request = &prepared["request_template"];
    let ran = ng003_cli_data(root, "evidence", "run", Some(run_request));
    assert_eq!(ran["runtime"]["at_commit"], "revoked_only");
    assert_eq!(ran["write_authorized"], false);
    let current = ng003_cli_data(root, "evidence", "current", None);
    let observed = current["runs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| {
            row["operation"]["generation_id"] == run_request["generation_id"]
                && row["operation"]["operation_epoch"] == run_request["operation_epoch"]
                && row["operation"]["operation_id"] == run_request["operation_id"]
        })
        .unwrap();
    assert_eq!(observed["native"]["process"]["exit_code"], 0);
    assert_eq!(observed["adapter"]["exit_code"], 0);
    assert_eq!(observed["neutral"]["tests"][0]["assertions"], 2);
    assert_eq!(
        prepare("read-only-after-run")["current_facts"]["satisfied"],
        true
    );
    let pass = ng007_cli_review_prepared(root, &review("pass"));
    let accepted_receipt =
        ng003_cli_data(root, "attempt", "review", Some(&pass))["receipt"].clone();
    let accepted = read_attempt();
    assert_eq!(accepted["state"], "accepted");
    for field in [
        "delivery_base",
        "baseline_root",
        "lineage_attempt_ids",
        "binding",
        "bindings",
        "saved_candidates",
        "checkpoint",
        "submission",
        "closed_review_cycles",
        "candidate",
        "participant_basis",
    ] {
        assert_eq!(
            accepted[field], resubmitted[field],
            "acceptance changed {field}"
        );
    }
    assert_eq!(read_finding("F-CONTINUATION")["state"], "open");
    assert_eq!(read_finding("F1"), deferred);
    assert_eq!(
        ng003_cli_data(root, "release", "snapshot", None)["basis"]["ready"],
        false,
        "Accepted alone removed the open blocking Finding's Release restriction"
    );

    let cut = ng003_cli_data(root, "validate", "project", None);
    let roots = ng004_cli_cut(&cut);
    let resolve = json!({"protocol":"keelume/1","schema_version":2,
        "generation_id":generation,"project_id":"P","operation_id":operation(),
        "operation_epoch":cut["operation_epoch"],"actor_reference":"continuation-reviewer",
        "work_package_id":accepted["work_package_id"],"finding_id":"F-CONTINUATION",
        "expected_planning_root":roots["planning_root"],"expected_work_package_root":roots["work_package_root"],
        "expected_attempt_root":roots["attempt_root"],"expected_finding_root":roots["finding_root"],
        "expected_record_root":read_finding("F-CONTINUATION")["record_root"],
        "work_package_qualification_root":accepted["binding"]["work_package_source"]["qualification_root"],
        "action":{"kind":"resolve_accepted","attempt_id":attempt_id},
        "note":"Resolve the required verification gap from this exact accepted continued candidate",
        "confirmation":null});
    let resolve = ng007_cli_resolve_prepared(root, &resolve);
    let resolved_receipt =
        ng003_cli_data(root, "finding", "resolve", Some(&resolve))["receipt"].clone();
    assert_eq!(read_finding("F-CONTINUATION")["state"], "resolved");
    assert_eq!(read_finding("F1"), deferred);
    let native_launches = fs::read(execution.join("native.launches")).unwrap();
    let adapter_launches = fs::read(execution.join("adapter.launches")).unwrap();
    assert_eq!(native_launches, b"launch\n");
    assert_eq!(adapter_launches, b"launch\n");
    let positive_workflow_ns = positive_started.elapsed().as_nanos();
    eprintln!(
        "NG006_C_CLI_POSITIVE_WORKFLOW {}",
        json!({
            "caller_workflow_ns":positive_workflow_ns,
            "scope":"Existing continued positive sequence: before after-resubmit preparation through Evidence, PASS, Resolve and terminal Finding/native-launch assertions; includes caller formation, readbacks and diagnostics. Excludes preceding negative controls, later Exact/history/human-decision matrix and human thinking time. Nested CLI intervals are not additive; this is not a complete C or D lifecycle."
        })
    );
    let before = current_segment_snapshot(root);
    let runtime = fs::read(root.join(".keelume/.runtime/codex/bundle.json")).unwrap();
    for (request, receipt) in [
        (&cr, &cr_receipt),
        (&pass, &accepted_receipt),
        (&resolve, &resolved_receipt),
    ] {
        let exact = ng003_cli_data(root, "query", "operation", Some(request));
        assert_eq!(exact["outcome"], "exact");
        assert_eq!(&exact["receipt"], receipt);
    }
    assert_eq!(
        ng003_cli_data(root, "attempt", "review", Some(&pass))["receipt"],
        accepted_receipt
    );
    assert_eq!(
        ng003_cli_data(root, "evidence", "run", Some(run_request))["receipt"],
        ran["receipt"]
    );
    assert_eq!(current_segment_snapshot(root), before);
    assert_eq!(
        fs::read(root.join(".keelume/.runtime/codex/bundle.json")).unwrap(),
        runtime
    );
    assert_eq!(
        fs::read(execution.join("native.launches")).unwrap(),
        native_launches
    );
    assert_eq!(
        fs::read(execution.join("adapter.launches")).unwrap(),
        adapter_launches
    );

    // The existing real Accepted fixture also carries a nonblocking unresolved
    // concern. Discover it through the public list and use its same-reading
    // proposal; the caller supplies a genuine decision, never owner roots.
    let list = json!({"protocol":"keelume/1","schema_version":1,"kind":"finding_read",
        "generation_id":generation,"project_id":"P",
        "selection":{"mode":"list","limit":100,"continuation":null}});
    let mut decisions = Vec::new();
    for (kind, command, state) in [
        ("close_by_human", "close-by-human", "decision_closed"),
        ("reopen_by_human", "reopen-by-human", "open"),
    ] {
        let page = ng003_cli_data(root, "finding", "query", Some(&list));
        let mut read = page["records"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["finding_id"] == "F1")
            .unwrap()["current_request"]
            .clone();
        read["selection"]["change_intent"] = json!({
            "operation_id":operation(),"actor_reference":"human-courier",
            "action":{"kind":kind},"note":format!("Exact human decision: {kind}"),
            "confirmation":null
        });
        let subject = ng003_cli_data(root, "finding", "query", Some(&read));
        assert_eq!(
            subject["proposal_status"]["status"],
            "human_confirmation_required"
        );
        assert!(subject["change_proposal"].is_null());
        let mut confirmation = subject["human_subject"].clone();
        confirmation["human_reference"] = json!("human-owner");
        confirmation["statement"] = json!(format!("Authorize {kind} for this exact concern."));
        confirmation["source_reference"] = json!(format!("fixture://human/{kind}"));
        confirmation["original_text"] = json!(format!(
            "My decision is {kind}; this does not assert a repair."
        ));
        read["selection"]["change_intent"]["confirmation"] = confirmation;
        let prepared = ng003_cli_data(root, "finding", "query", Some(&read));
        assert_eq!(prepared["proposal_status"]["status"], "prepared");
        let decision = prepared["change_proposal"].clone();
        assert!(decision["work_package_qualification_root"].is_null());
        let wrong_command = if kind == "close_by_human" {
            "reopen-by-human"
        } else {
            "close-by-human"
        };
        assert!(!run(root, "finding", wrong_command, Some(&canonical(&decision))).0);
        let receipt = ng003_cli_data(root, "finding", command, Some(&decision))["receipt"].clone();
        let exact = ng003_cli_data(root, "query", "operation", Some(&decision));
        assert_eq!(exact["outcome"], "exact");
        assert_eq!(exact["receipt"], receipt);
        assert_eq!(read_finding("F1")["state"], state);
        assert_ne!(read_finding("F1")["state"], "resolved");
        assert_eq!(
            read_attempt(),
            accepted,
            "Finding decision rewrote the accepted Attempt"
        );
        decisions.push((decision, receipt));
    }
    let before_exact = current_segment_snapshot(root);
    assert_eq!(
        ng003_cli_data(root, "query", "operation", Some(&decisions[0].0))["receipt"],
        decisions[0].1
    );
    assert_eq!(
        ng003_cli_data(root, "finding", "close-by-human", Some(&decisions[0].0))["receipt"],
        decisions[0].1
    );
    assert_eq!(read_finding("F1")["state"], "open");
    assert_eq!(current_segment_snapshot(root), before_exact);
    let page = ng003_cli_data(root, "finding", "query", Some(&list));
    let current = page["records"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["finding_id"] == "F1")
        .unwrap()["current_request"]
        .clone();
    let current = ng003_cli_data(root, "finding", "query", Some(&current));
    assert_eq!(current["change_index"].as_array().unwrap().len(), 2);
    for row in current["change_index"].as_array().unwrap() {
        let original = ng003_cli_data(root, "finding", "query", Some(&row["change_request"]));
        assert_eq!(original["change"]["record_root"], row["change_record_root"]);
        assert!(original["change"]["request"]["confirmation"]["original_text"].is_string());
    }
    assert_eq!(
        fs::read(execution.join("native.launches")).unwrap(),
        native_launches
    );
    assert_eq!(
        fs::read(execution.join("adapter.launches")).unwrap(),
        adapter_launches
    );
}

// Extend only the existing case-0 Accepted fixture. The App D witness retains
// its broader FAIL/unknown/CR/Abort, lost-ack, retention and corruption matrix.
fn ng006_cli_accepted_implementation_successor(
    root: &Path,
    generation: &Value,
    operation: &impl Fn() -> String,
    execution: &Path,
    work_package_original: &Value,
) {
    struct Observation<'a> {
        root: &'a Path,
        started: std::time::Instant,
        stage: &'static str,
        completed: bool,
        dimensions: Value,
    }
    impl Drop for Observation<'_> {
        fn drop(&mut self) {
            let elapsed = self.started.elapsed().as_nanos();
            eprintln!(
                "NG006_D_CLI_WORKFLOW {}",
                json!({
                    "fixture_root":self.root,"caller_workflow_ns":elapsed,
                    "stage":self.stage,"completed":self.completed && !std::thread::panicking(),
                    "dimensions":self.dimensions,
                    "scope":"Existing current Accepted prerequisite through fresh reads, real blocker/new Approved preparation, bounded negative controls, D Start, product/manifest authoring and Git, Submit, new native/adapter Evidence, independent Review, Accepted, Resolve and terminal Release/postreview/Exact consumers. Initial Plan/C fixture construction is excluded. Includes caller preparation, assertions and diagnostics; nested CLI process/caller intervals are not additive. Final observation serialization and human thinking time are excluded.",
                    "waiting_ns":null,"waiting_limit":"Process capture/wait is inside existing CLI intervals; CPU versus wait is not separately observed.",
                    "performance_acceptance":false
                })
            );
        }
    }
    let mut observation = Observation {
        root,
        started: std::time::Instant::now(),
        stage: "accepted_prerequisite",
        completed: false,
        dimensions: Value::Null,
    };
    eprintln!(
        "NG006_D_CLI_WORKFLOW_BEGIN {}",
        json!({
            "fixture_root":root,"predecessor_id":"A2","successor_id":"D-CLI",
            "status":"started_not_completed","scope":"Existing Accepted prerequisite through new Approved and complete D CLI journey"
        })
    );
    let read_attempt = |id: &str| {
        ng003_cli_data(
            root,
            "attempt",
            "current",
            Some(&json!({
                "protocol":"keelume/1","schema_version":1,"generation_id":generation,
                "project_id":"P","attempt_id":id
            })),
        )["facts"]["record"]
            .clone()
    };
    let read_finding = || {
        ng003_cli_data(
            root,
            "finding",
            "current",
            Some(&json!({
                "protocol":"keelume/1","schema_version":1,"generation_id":generation,
                "project_id":"P","finding_id":"F-D-CLI"
            })),
        )["facts"]["finding"]
            .clone()
    };
    let predecessor = read_attempt("A2");
    assert_eq!(predecessor["state"], "accepted");
    let initial_cut = ng003_cli_data(root, "validate", "project", None);
    let start_request = |target: Value| {
        let cut = ng003_cli_data(root, "validate", "project", None);
        json!({"protocol":"keelume/1","schema_version":3,"action":"start",
            "generation_id":generation,"project_id":"P","operation_epoch":cut["operation_epoch"],
            "operation_id":operation(),"attempt_id":"D-CLI","actor_reference":"successor-worker",
            "implementer_reference":"successor-worker","work_package_spec_ref":target,
            "expected":ng004_cli_cut(&cut),"workspace_binding":cut["authority"],
            "expected_delivery_base":predecessor["delivery_base"],"continue_from":null,
            "implementation_successor_from":{"predecessor_id":"A2","predecessor_record_root":predecessor["record_root"]},
            "statement":"Deliver the newly Approved source repair on the original cumulative base"})
    };
    let refuse_start = |input: &Value| {
        let before = current_segment_snapshot(root);
        let runtime = fs::read(root.join(".keelume/.runtime/codex/bundle.json")).unwrap();
        let (ok, refused) = run(root, "attempt", "start", Some(&canonical(input)));
        assert!(!ok, "invalid D Start was admitted: {refused}");
        assert!(refused["error"]["committed"].is_null());
        assert_eq!(current_segment_snapshot(root), before);
        assert_eq!(
            fs::read(root.join(".keelume/.runtime/codex/bundle.json")).unwrap(),
            runtime
        );
    };
    refuse_start(&start_request(json!({"work_package_id":"T","revision":6})));

    observation.stage = "blocker_and_new_approved";
    let cut = ng003_cli_data(root, "validate", "project", None);
    let roots = ng004_cli_cut(&cut);
    let finding_expected = json!({
        "protocol":"keelume/1","schema_version":2,"generation_id":generation,"project_id":"P",
        "operation_epoch":cut["operation_epoch"],"operation_id":operation(),
        "actor_reference":"human-work_package-observer","work_package_id":"T","finding_id":"F-D-CLI",
        "expected_planning_root":roots["planning_root"],"expected_work_package_root":roots["work_package_root"],
        "expected_attempt_root":roots["attempt_root"],"expected_finding_root":roots["finding_root"],
        "work_package_qualification_root":predecessor["binding"]["work_package_source"]["qualification_root"],
        "origin":null,"origin_role":"human","category":"current_ac_blocker","acceptance_ids":["AC1"],
        "source_reference":"fixture://d-cli-repair","source_excerpt":"Require the new source payload while retaining prior continuation work.",
        "source_digest":null,"summary":"Repair the exact source outcome through a newly Approved successor"
    });
    let finding = ng007_cli_finding_prepared(
        root,
        &finding_expected,
        json!({"mode":"work_package","work_package_spec_ref":predecessor["binding"]["work_package_source"]["approved_ref"]}),
    );
    ng003_cli_data(root, "finding", "record", Some(&finding));
    let mut work_package = work_package_original.clone();
    work_package["candidate"]["goal"] =
        json!("Repair the accepted source payload while retaining cumulative continued work");
    work_package["candidate"]["in_scope"] = json!([
        "Retain cumulative work",
        "Deliver the exact new source payload with fresh native verification"
    ]);
    work_package["candidate"]["allowed_paths"] = json!([
        "src/work_package.rs",
        "tests",
        "fixtures/continued-evidence.json"
    ]);
    // Preserve the complete original AC1 obligation bound by F-D-CLI.
    // The repair details refine the method/verification, not that acceptance basis.
    work_package["candidate"]["verifications"][0]["procedure"] = json!(
        "Run the exact successor payload and retained continuation assertions through native and adapter"
    );
    work_package["candidate"]["behavior_contract"]["scenarios"][0]["action"] = json!(
        "Implement the newly Approved source repair and independently verify its cumulative candidate"
    );
    work_package["candidate"]["behavior_contract"]["scenarios"][0]["outcome"] = json!(
        "The successor is Accepted on new Evidence and its exact blocker is formally Resolved"
    );
    work_package["evolution"] =
        json!({"baseline_approved":{"work_package_id":"T","revision":6},"equivalences":[]});
    for (revision, state, action, route) in [
        (7, "draft", "save", "work_package_save_draft"),
        (8, "frozen", "freeze", "work_package_freeze"),
    ] {
        let cut = ng003_cli_data(
            root,
            "work-package",
            "preparation-context",
            Some(&json!({
                "protocol":"keelume/1","schema_version":1,"generation_id":generation,"project_id":"P","work_package_id":"T"
            })),
        );
        work_package["operation_id"] = json!(operation());
        work_package["operation_epoch"] = cut["operation_epoch"].clone();
        work_package["route"] = json!(route);
        work_package["candidate"]["revision"] = json!(revision);
        work_package["candidate"]["state"] = json!(state);
        work_package["previous"] = json!({"work_package_id":"T","revision":revision-1});
        for field in [
            "expected_work_package_root",
            "expected_planning_root",
            "workspace_binding_digest",
        ] {
            work_package[field] = cut[field.strip_prefix("expected_").unwrap_or(field)].clone();
        }
        ng003_cli_data(root, "work-package", action, Some(&work_package));
    }
    ng004_cli_review_and_approve_work_package(root, generation, operation, 8, false);
    refuse_start(&start_request(json!({"work_package_id":"T","revision":9})));
    let proposed_link = ng003_cli_data(
        root,
        "finding",
        "query",
        Some(&json!({
            "protocol":"keelume/1","schema_version":1,"kind":"finding_read",
            "generation_id":generation,"project_id":"P",
            "selection":{"mode":"current","finding_id":"F-D-CLI","expected_reading":null,
                "change_intent":{"operation_id":operation(),"actor_reference":"human-work_package-observer",
                    "action":{"kind":"link_work_package","work_package_spec_ref":{"work_package_id":"T","revision":9}},
                    "note":"Link this exact newly Approved repair.","confirmation":null}}
        })),
    );
    assert_eq!(proposed_link["proposal_status"]["status"], "prepared");
    let link = proposed_link["change_proposal"].clone();
    assert_eq!(
        link["action"]["work_package_spec_ref"],
        json!({"work_package_id":"T","revision":9})
    );
    ng003_cli_data(root, "finding", "link-corrective", Some(&link));
    let start = start_request(json!({"work_package_id":"T","revision":9}));
    let mut both = start.clone();
    both["continue_from"] = start["implementation_successor_from"].clone();
    refuse_start(&both);
    let mut stale = start.clone();
    stale["implementation_successor_from"]["predecessor_record_root"] =
        start["expected"]["attempt_root"].clone();
    refuse_start(&stale);
    let start_intent = json!({"protocol":"keelume/1","schema_version":1,
        "kind":"attempt_operation_preparation","operation_id":start["operation_id"],
        "actor_reference":"successor-worker","intent":{"action":"start","attempt_id":"D-CLI",
            "work_package_spec_ref":start["work_package_spec_ref"],"implementer_reference":"successor-worker",
            "predecessor":{"kind":"accepted","attempt_id":"A2"},"statement":start["statement"]}});
    let before_prepare = current_segment_snapshot(root);
    let before_runtime = fs::read(root.join(".keelume/.runtime/codex/bundle.json")).unwrap();
    let prepared = ng003_cli_data(root, "attempt", "start-prepare", Some(&start_intent));
    assert_eq!(prepared["request"], start);
    assert_eq!(prepared["write_authorized"], false);
    assert_eq!(prepared["publication"], "not_attempted");
    assert_eq!(current_segment_snapshot(root), before_prepare);
    assert_eq!(
        fs::read(root.join(".keelume/.runtime/codex/bundle.json")).unwrap(),
        before_runtime
    );
    let start = prepared["request"].clone();
    observation.stage = "d_start";
    eprintln!(
        "NG006_D_CLI_REQUEST {}",
        json!({"stage":observation.stage,"request":start})
    );
    let started = ng003_cli_data(root, "attempt", "start", Some(&start));
    let successor = read_attempt("D-CLI");
    assert_eq!(successor["state"], "in_progress");
    assert_eq!(successor["implementer_reference"], "successor-worker");
    for field in ["candidate", "submission", "active_review"] {
        assert!(successor[field].is_null(), "{field}");
    }
    for field in ["delivery_base", "baseline_root"] {
        assert_eq!(successor[field], predecessor[field]);
    }
    let mut lineage = predecessor["lineage_attempt_ids"]
        .as_array()
        .unwrap()
        .clone();
    lineage.push(json!("D-CLI"));
    assert_eq!(successor["lineage_attempt_ids"], json!(lineage));
    assert!(
        successor["participant_basis"]["participants"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["declared_reference"] == "successor-worker")
    );
    for participant in predecessor["participant_basis"]["participants"]
        .as_array()
        .unwrap()
    {
        assert!(
            successor["participant_basis"]["participants"]
                .as_array()
                .unwrap()
                .contains(participant)
        );
    }
    let assert_current = |state: &str| {
        let reading = ng003_cli_data(
            root,
            "context",
            "execution-handoff",
            Some(&json!({
                "protocol":"keelume/1","schema_version":2,"generation_id":generation,"project_id":"P",
                "actor_reference":"d-reader","attempt_id":"A2","mode":"postreview","role":"observer"
            })),
        );
        assert_eq!(reading["capsule"]["historical_accepted"], true);
        assert_eq!(reading["capsule"]["current_source"]["attempt_id"], "D-CLI");
        assert_eq!(reading["capsule"]["current_source"]["state"], state);
        assert_eq!(
            reading["capsule"]["current_source"]["is_requested_attempt"],
            false
        );
        if state != "accepted" {
            assert!(reading["release"]["basis"]["work_packages"][0]["accepted"].is_null());
            assert_eq!(
                reading["release"]["basis"]["work_packages"][0]["ready"],
                false
            );
        }
        assert_eq!(read_attempt("A2"), predecessor);
        reading
    };
    let predecessor_reading = assert_current("in_progress");
    let mut noncurrent = start_request(json!({"work_package_id":"T","revision":9}));
    noncurrent["attempt_id"] = json!("D-NONCURRENT");
    refuse_start(&noncurrent);

    observation.stage = "author_and_submit";
    let native_before = fs::read(execution.join("native.launches")).unwrap();
    let adapter_before = fs::read(execution.join("adapter.launches")).unwrap();
    let source = format!(
        "{}// accepted successor repair\n",
        fs::read_to_string(root.join("src/work_package.rs")).unwrap()
    );
    fs::write(root.join("src/work_package.rs"), &source).unwrap();
    ng006_cli_continuation_manifest(root, execution, &source);
    ng004_cli_git(
        root,
        &[
            "add",
            "--",
            "src/work_package.rs",
            "fixtures/continued-evidence.json",
        ],
    );
    ng004_cli_git(
        root,
        &[
            "commit",
            "-qm",
            "Implement the newly Approved successor payload",
        ],
    );
    for action in ["checkpoint", "submit"] {
        let record = read_attempt("D-CLI");
        let cut = ng003_cli_data(root, "validate", "project", None);
        let mut progress = json!({"protocol":"keelume/1","schema_version":2,"action":action,
            "generation_id":generation,"project_id":"P","operation_epoch":cut["operation_epoch"],
            "operation_id":operation(),"attempt_id":"D-CLI","actor_reference":"successor-worker",
            "expected":ng004_cli_cut(&cut),"expected_record_root":record["record_root"],
            "expected_binding_root":record["binding"]["root"],"workspace_binding":cut["authority"]});
        if action == "checkpoint" {
            progress["summary"] = json!("Retain the real cumulative source repair");
            progress["unfinished_responsibilities"] =
                json!(["New Evidence, independent Review and exact Resolve"]);
            progress["evidence_limits"] =
                json!(["Prior Accepted Evidence does not verify the successor"]);
            progress["contributions"] = json!([]);
        } else {
            progress["statement"] = json!("Submit the complete original-base successor diff");
        }
        let progress = ng007_cli_attempt_prepared(root, &progress, Value::Null);
        ng003_cli_data(root, "attempt", action, Some(&progress));
    }
    let submitted = read_attempt("D-CLI");
    assert_eq!(
        submitted["candidate"]["base_commit"],
        predecessor["delivery_base"]
    );
    assert!(
        submitted["candidate"]["changed_paths"]
            .as_array()
            .unwrap()
            .contains(&json!("src/work_package.rs"))
    );
    assert!(
        submitted["candidate"]["changed_paths"]
            .as_array()
            .unwrap()
            .contains(&json!("tests/continued.rs"))
    );
    assert_current("review_pending");
    observation.stage = "new_evidence";
    let prepared = ng003_cli_data(
        root,
        "evidence",
        "verification-plan",
        Some(&json!({
            "protocol":"keelume/1","schema_version":1,"kind":"evidence_run_preparation",
            "actor_reference":"successor-worker","attempt_id":"D-CLI","operation_id":operation(),
            "manifest_path":"fixtures/continued-evidence.json","selected_verification_ids":["V1"],
            "raw_output_directory":execution.join("d-successor")
        })),
    );
    assert_eq!(prepared["current_facts"]["satisfied"], false);
    eprintln!(
        "NG006_D_CLI_REQUEST {}",
        json!({"stage":observation.stage,"request":prepared["request_template"]})
    );
    let evidence = ng003_cli_data(root, "evidence", "run", Some(&prepared["request_template"]));
    assert_eq!(evidence["kind"], "evidence_run_result");
    assert_eq!(evidence["receipt"]["phase"], "final");
    assert_eq!(evidence["receipt"]["completion"], "known");
    assert_eq!(evidence["receipt"]["pending"], false);
    for field in ["generation_id", "operation_epoch", "operation_id"] {
        assert_eq!(
            evidence["receipt"]["operation"][field],
            prepared["request_template"][field]
        );
    }
    let observed = ng003_cli_data(root, "evidence", "current", None);
    let completed_run = observed["runs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| {
            row["operation"]["operation_id"] == prepared["request_template"]["operation_id"]
                && row["operation"]["generation_id"]
                    == prepared["request_template"]["generation_id"]
                && row["operation"]["operation_epoch"]
                    == prepared["request_template"]["operation_epoch"]
        })
        .unwrap();
    assert_eq!(completed_run["native"]["process"]["exit_code"], 0);
    assert_eq!(completed_run["adapter"]["exit_code"], 0);
    assert_eq!(completed_run["neutral"]["tests"][0]["assertions"], 2);
    let mut native_expected = native_before;
    native_expected.extend_from_slice(b"launch\n");
    let mut adapter_expected = adapter_before;
    adapter_expected.extend_from_slice(b"launch\n");
    assert_eq!(
        fs::read(execution.join("native.launches")).unwrap(),
        native_expected
    );
    assert_eq!(
        fs::read(execution.join("adapter.launches")).unwrap(),
        adapter_expected
    );
    observation.stage = "independent_review";
    let active = ng003_cli_data(root, "query", "active", None);
    let applicable = &active["attempts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["record"]["attempt_id"] == "D-CLI")
        .unwrap()["findings"]["applicable"];
    let findings = applicable
        .as_array()
        .unwrap()
        .iter()
        .map(|row| {
            json!({
                "finding_id":row["finding_id"],
                "disposition":if row["finding_id"]=="F-D-CLI" {"resolved"} else {"not_applicable"}
            })
        })
        .collect::<Vec<_>>();
    assert!(
        submitted["participant_basis"]["participants"]
            .as_array()
            .unwrap()
            .iter()
            .all(|row| row["declared_reference"] != "d-independent-reviewer")
    );
    let handoff = ng007_cli_bound_review_handoff(
        root,
        json!({"protocol":"keelume/1","schema_version":4,"kind":"implementation",
            "generation_id":generation,"project_id":"P","attempt_id":"D-CLI",
            "reviewer_reference":"d-independent-reviewer","projection":"overview",
            "evidence_manifest_path":"fixtures/continued-evidence.json","review_intent":null}),
        json!({"operation_id":operation(),"verdict":"pass","findings":findings,
            "statement":"Review the complete successor candidate and its new native Evidence"}),
    );
    assert_eq!(handoff["gaps"], json!([]));
    assert_eq!(handoff["required_pass_finding_ids"], json!(["F-D-CLI"]));
    assert!(handoff["review_proposal"].is_object());
    eprintln!(
        "NG006_D_CLI_REQUEST {}",
        json!({"stage":observation.stage,"request":handoff["review_proposal"]})
    );
    let reviewed = ng003_cli_data(root, "attempt", "review", Some(&handoff["review_proposal"]));
    let accepted = read_attempt("D-CLI");
    assert_eq!(accepted["state"], "accepted");
    assert_eq!(read_finding()["state"], "open");
    assert_current("accepted");

    observation.stage = "resolve_and_terminal_consumers";
    let cut = ng003_cli_data(root, "validate", "project", None);
    let roots = ng004_cli_cut(&cut);
    let resolve = json!({"protocol":"keelume/1","schema_version":2,"generation_id":generation,"project_id":"P",
        "operation_epoch":cut["operation_epoch"],"operation_id":operation(),"actor_reference":"d-independent-reviewer",
        "work_package_id":"T","finding_id":"F-D-CLI","expected_planning_root":roots["planning_root"],
        "expected_work_package_root":roots["work_package_root"],"expected_attempt_root":roots["attempt_root"],
        "expected_finding_root":roots["finding_root"],"expected_record_root":read_finding()["record_root"],
        "work_package_qualification_root":accepted["binding"]["work_package_source"]["qualification_root"],
        "action":{"kind":"resolve_accepted","attempt_id":"D-CLI"},
        "note":"Resolve from this exact current Accepted successor and its new review.","confirmation":null});
    let mut old_proof = resolve.clone();
    old_proof["action"]["attempt_id"] = json!("A2");
    let before_old_proof = current_segment_snapshot(root);
    assert!(!run(root, "finding", "resolve", Some(&canonical(&old_proof))).0);
    assert_eq!(current_segment_snapshot(root), before_old_proof);
    let resolve = ng007_cli_resolve_prepared(root, &resolve);
    eprintln!(
        "NG006_D_CLI_REQUEST {}",
        json!({"stage":observation.stage,"request":resolve})
    );
    let resolved = ng003_cli_data(root, "finding", "resolve", Some(&resolve));
    assert_eq!(read_finding()["state"], "resolved");
    let release = ng003_cli_data(root, "release", "current", None);
    assert_eq!(
        release["snapshot"]["basis"]["work_packages"][0]["accepted"]["attempt_id"],
        "D-CLI"
    );
    let terminal = assert_current("accepted");
    assert_eq!(terminal["release"]["basis"], release["snapshot"]["basis"]);
    let current_reading = ng003_cli_data(
        root,
        "context",
        "execution-handoff",
        Some(&json!({
            "protocol":"keelume/1","schema_version":2,"generation_id":generation,"project_id":"P",
            "actor_reference":"d-reader","attempt_id":"D-CLI","mode":"postreview","role":"observer"
        })),
    );
    assert_eq!(
        current_reading["capsule"]["current_source"]["is_requested_attempt"],
        true
    );
    assert_eq!(
        current_reading["approved_work_package"]["reference"],
        json!({"work_package_id":"T","revision":9})
    );
    assert_eq!(
        current_reading["release"]["basis"],
        release["snapshot"]["basis"]
    );
    let before_exact = current_segment_snapshot(root);
    let runtime = fs::read(root.join(".keelume/.runtime/codex/bundle.json")).unwrap();
    for (request, receipt) in [
        (&start, &started["receipt"]),
        (&resolve, &resolved["receipt"]),
    ] {
        let queried = ng003_cli_data(root, "query", "operation", Some(request));
        assert_eq!(queried["outcome"], "exact");
        assert_eq!(&queried["receipt"], receipt);
    }
    assert_eq!(
        ng003_cli_data(root, "attempt", "start", Some(&start))["receipt"],
        started["receipt"]
    );
    assert_eq!(current_segment_snapshot(root), before_exact);
    assert_eq!(
        fs::read(root.join(".keelume/.runtime/codex/bundle.json")).unwrap(),
        runtime
    );
    let final_cut = ng003_cli_data(root, "validate", "project", None);
    let distinct_held_work_package_artifact_references = [
        &predecessor_reading["approved_work_package"]["artifact"],
        &current_reading["approved_work_package"]["artifact"],
    ]
    .into_iter()
    .map(canonical)
    .collect::<std::collections::BTreeSet<_>>()
    .len();
    observation.dimensions = json!({
        "work_packages":1,"predecessor_id":"A2","successor_id":"D-CLI","target_approved":{"work_package_id":"T","revision":9},
        "before_cut":initial_cut["read_prefix"],"after_cut":final_cut["read_prefix"],
        "lineage_attempts":accepted["lineage_attempt_ids"],"allowed_paths":accepted["binding"]["allowed_paths"],
        "participant_count":accepted["participant_basis"]["participants"].as_array().unwrap().len(),
        "distinct_held_delivery_bases":1,"delivery_base":accepted["delivery_base"],
        "regenerated_predecessor_record_bytes":canonical(&predecessor).len(),
        "regenerated_successor_record_bytes":canonical(&accepted).len(),
        "held_work_package_originals":[
            {"reference":predecessor_reading["approved_work_package"]["reference"],
             "artifact":predecessor_reading["approved_work_package"]["artifact"],
             "regenerated_declaration_bytes":canonical(&predecessor_reading["approved_work_package"]["declaration"]).len(),
             "markdown_body_bytes":predecessor_reading["approved_work_package"]["markdown_body"].as_str().unwrap().len()},
            {"reference":current_reading["approved_work_package"]["reference"],
             "artifact":current_reading["approved_work_package"]["artifact"],
             "regenerated_declaration_bytes":canonical(&current_reading["approved_work_package"]["declaration"]).len(),
             "markdown_body_bytes":current_reading["approved_work_package"]["markdown_body"].as_str().unwrap().len()}],
        "distinct_held_work_package_artifact_references":distinct_held_work_package_artifact_references,
        "new_native_runs":1,"new_adapter_runs":1,"evidence_receipt":evidence["receipt"],
        "review_receipt":reviewed["receipt"],"release_ready":release["snapshot"]["basis"]["ready"],
        "unknown":{"owner_state_and_physical_tail_bytes":"No additional owner dump or source open for metrics.",
            "complete_work_package_ancestry_and_canonical_closure_bytes":"Only public inputs/outputs held; do not equate regenerated JSON with acquired originals.",
            "all_retained_distinct_bases":"One equal base in these two records is not a complete retained-content inventory."},
        "declared_evidence_read_paths":2,
        "declared_evidence_source_bytes":source.len()+b"// authorized by Continue\n".len(),
        "regenerated_complete_evidence_current_bytes":canonical(&observed).len()
    });
    observation.stage = "terminal";
    observation.completed = true;
}

fn ng004_cli_public_delivery(save_case: u8) {
    let repository = repository();
    let root = repository.path();
    let next = std::cell::Cell::new(0_u64);
    let operation = || {
        let n = next.get();
        next.set(n + 1);
        sha256(format!("ng004-cli-{n}").as_bytes())
    };
    let (generation, mut work_package_original) =
        ng004_cli_approved_work_package_with_continuation(root, &operation, save_case < 2);
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(root.join("src/work_package.rs"), b"// original\n").unwrap();
    // The fixed manifest belongs to the original base; Continue still changes
    // exactly the two source paths asserted below. Case 2 keeps its original
    // Save recovery scope and does not repeat the postreview lifecycle.
    let continuation_execution = (save_case < 2).then(|| tempfile::tempdir().unwrap());
    if let Some(execution) = &continuation_execution {
        ng006_cli_continuation_manifest(
            root,
            execution.path(),
            if save_case == 0 {
                "// checkpoint work\n"
            } else {
                "// controlled old-scope save\n"
            },
        );
        ng004_cli_git(root, &["add", "--", "fixtures/continued-evidence.json"]);
    }
    ng004_cli_git(root, &["add", "--", ".keelume", "src/work_package.rs"]);
    ng004_cli_git(
        root,
        &["commit", "-qm", "Save genuine Approved prerequisite"],
    );
    let validate = || ng003_cli_data(root, "validate", "project", None);
    let read = |id: &str| {
        ng003_cli_data(root,"attempt","current",Some(&json!({
        "protocol":"keelume/1","schema_version":1,"generation_id":generation,"project_id":"P","attempt_id":id})))
        ["facts"]["record"].clone()
    };
    let runtime = || {
        let path = root.join(".keelume/.runtime/codex");
        (
            fs::read(path.join("revocation.json")).unwrap(),
            fs::read(path.join("bundle.json")).unwrap(),
        )
    };
    let cut = validate();
    let base = cut["authority"]["base_commit"].clone();
    let mut start = json!({"protocol":"keelume/1","schema_version":3,"action":"start",
        "operation_epoch":cut["operation_epoch"],
        "generation_id":generation,"project_id":"P","operation_id":operation(),"attempt_id":"A1",
        "work_package_spec_ref":{"work_package_id":"T","revision":3},"actor_reference":"worker","implementer_reference":"worker",
        "expected":ng004_cli_cut(&cut),"workspace_binding":cut["authority"],"expected_delivery_base":base,
        "continue_from":null,"statement":"Execute the approved synthetic WorkPackage","implementation_successor_from":null});
    let start_input = json!({"protocol":"keelume/1","schema_version":1,"kind":"attempt_operation_preparation",
        "operation_id":start["operation_id"],"actor_reference":"worker","intent":{"action":"start","attempt_id":"A1",
            "work_package_spec_ref":start["work_package_spec_ref"],"implementer_reference":"worker","predecessor":null,"statement":start["statement"]}});
    let before_prepare = tree(root);
    let prepared = ng003_cli_data(root, "attempt", "start-prepare", Some(&start_input));
    assert_eq!(prepared["request"], start);
    assert_eq!(tree(root), before_prepare);
    start = prepared["request"].clone();
    let started = ng003_cli_data(root, "attempt", "start", Some(&start));
    assert_eq!(started["publication"]["status"], "complete");
    let original_record = read("A1");
    assert_eq!(original_record["state"], "in_progress");
    let before_active = runtime();
    let active = ng003_cli_data(root, "query", "active", None);
    assert_eq!(active["attempts"][0]["eligibility"], "eligible");
    assert_eq!(
        active["attempts"][0]["record"]["binding"],
        original_record["binding"]
    );
    assert_eq!(active["write_authorized"], false);
    assert_eq!(runtime(), before_active);
    let capsule_selector = |id: &str| {
        json!({"protocol":"keelume/1","schema_version":1,
        "generation_id":generation,"project_id":"P","actor_reference":"worker",
        "attempt_id":id,"mode":"active","role":"implementer"})
    };
    let before = runtime();
    let capsule = ng003_cli_data(root, "context", "capsule", Some(&capsule_selector("A1")));
    assert_eq!(capsule["write_authorized"], false);
    assert_eq!(capsule["publication"], "not_attempted");
    assert_eq!(capsule["capsule"]["delivery_base"], base);
    let handoff = ng003_cli_data(
        root,
        "context",
        "execution-handoff",
        Some(&capsule["execution_handoff_request"]),
    );
    assert_eq!(handoff["context_digest"], capsule["context_digest"]);
    assert_eq!(handoff["capsule"], capsule["capsule"]);
    assert_eq!(
        handoff["approved_work_package"]["reference"],
        capsule["capsule"]["work_package_spec_ref"]
    );
    assert_eq!(
        handoff["approved_work_package"]["declaration"]["state"],
        "approved"
    );
    assert_eq!(handoff["selected_plan"]["declaration"]["state"], "approved");
    assert_eq!(
        handoff["approved_work_package"]["declaration"]["stop_conditions"],
        capsule["startup"]["stop_conditions"]
    );
    assert!(!handoff["approved_work_package"]["artifact"]["raw_digest"].is_null());
    let section_overview = ng004_cli_sections(root, &capsule, &handoff);
    assert!(section_overview["continuation"]["checkpoint"].is_null());
    for (field, value) in [
        ("actor_reference", json!("wrong-worker")),
        ("role", json!("reviewer")),
        ("mode", json!("pending")),
        ("eligibility", json!({"qualified":true})),
        ("expected_context_digest", serde_json::Value::Null),
    ] {
        let mut wrong = capsule_selector("A1");
        wrong[field] = value;
        let (ok, failure) = run(root, "context", "capsule", Some(&canonical(&wrong)));
        assert!(!ok, "invalid Capsule selector succeeded: {failure}");
    }
    assert_eq!(runtime(), before, "Capsule read changed runtime");
    let issue = json!({"protocol":"keelume/1","schema_version":1,"generation_id":generation,
        "project_id":"P","actor_reference":"worker","attempt_id":"A1"});
    let issued = ng003_cli_data(root, "workspace", "issue-lease", Some(&issue))["lease"].clone();
    assert!(!issued.is_null());
    let edit = |attempt: &str, path: &str, action: Value| {
        let request = json!({"protocol":"keelume/1","schema_version":1,"generation_id":generation,
            "actor_reference":"worker","attempt_id":attempt,"operation_id":operation(),"path":path,"action":action});
        let edited = ng003_cli_data(root, "workspace", "edit", Some(&request));
        assert_eq!(edited["operation_id"], request["operation_id"]);
        assert_eq!(edited["canonical_receipt"], false);
    };
    edit(
        "A1",
        "src/work_package.rs",
        json!({"kind":"replace","old_text":"// original\n","new_text":"// checkpoint work\n"}),
    );
    assert_eq!(
        fs::read(root.join("src/work_package.rs")).unwrap(),
        b"// checkpoint work\n"
    );
    let progress = |id: &str, action: &str| {
        let record = read(id);
        let cut = validate();
        let mut request = json!({"protocol":"keelume/1","schema_version":2,"action":action,
            "operation_epoch":cut["operation_epoch"],
            "generation_id":generation,"project_id":"P","operation_id":operation(),"attempt_id":id,
            "actor_reference":"worker","expected":ng004_cli_cut(&cut),"expected_record_root":record["record_root"],
            "expected_binding_root":record["binding"]["root"],"workspace_binding":cut["authority"]});
        if action == "checkpoint" {
            request["summary"] = json!("Retain cumulative work");
            request["unfinished_responsibilities"] = json!(["Review the candidate"]);
            request["evidence_limits"] = json!(["Not accepted"]);
            request["contributions"] = json!([{"declared_reference":"contributor","role":"contributor",
                "source_operation_epoch":request["operation_epoch"],"source_operation_id":request["operation_id"],
                "target":{"kind":"attempt","attempt_id":id}}]);
        } else {
            request["statement"] = json!("Submit cumulative work for review");
        }
        let mut intent = json!({"action":action,"subject":{"attempt_id":id,"record_root":record["record_root"]}});
        if action == "checkpoint" {
            for field in ["summary", "unfinished_responsibilities", "evidence_limits"] {
                intent[field] = request[field].clone();
            }
            intent["contributions"] =
                json!([{"declared_reference":"contributor","role":"contributor"}]);
        } else {
            intent["statement"] = request["statement"].clone();
            intent["candidate_commit"] = cut["authority"]["head"]["commit"].clone();
        }
        let semantic = json!({"protocol":"keelume/1","schema_version":1,"kind":"attempt_operation_preparation",
            "operation_id":request["operation_id"],"actor_reference":"worker","intent":intent});
        let prepared = ng003_cli_data(
            root,
            "attempt",
            &format!("{action}-prepare"),
            Some(&semantic),
        );
        assert_eq!(prepared["request"], request);
        prepared["request"].clone()
    };
    let checkpoint = progress("A1", "checkpoint");
    ng003_cli_data(root, "attempt", "checkpoint", Some(&checkpoint));
    let before_stale = tree(root);
    let (ok, stale) = run(
        root,
        "context",
        "section",
        Some(&canonical(&section_overview["sections_request"])),
    );
    assert!(!ok, "stale section request succeeded: {stale}");
    assert_eq!(stale["error"]["code"], "execution_context_stale");
    assert_eq!(tree(root), before_stale, "stale read changed project bytes");
    let bundle: Value = serde_json::from_slice(&runtime().1).unwrap();
    assert_eq!(bundle["lease"]["issued_at_ms"], issued["issued_at_ms"]);
    assert_eq!(bundle["lease"]["expires_at_ms"], issued["expires_at_ms"]);
    ng004_cli_git(root, &["add", "--", "src/work_package.rs"]);
    ng004_cli_git(
        root,
        &["commit", "-qm", "Preserve work before ordinary Abort"],
    );
    let record = read("A1");
    let cut = validate();
    let abort = json!({"protocol":"keelume/1","schema_version":2,"action":"abort",
        "operation_epoch":cut["operation_epoch"],
        "generation_id":generation,"project_id":"P","operation_id":operation(),"attempt_id":"A1",
        "actor_reference":"worker","expected":ng004_cli_cut(&cut),"expected_record_root":record["record_root"],
        "mode":"normal","reason":"Continue the preserved work under a new Attempt"});
    let abort_input = json!({"protocol":"keelume/1","schema_version":1,"kind":"attempt_operation_preparation",
        "operation_id":abort["operation_id"],"actor_reference":"worker","intent":{"action":"abort",
            "subject":{"attempt_id":"A1","record_root":record["record_root"]},"reason":abort["reason"]}});
    let prepared = ng003_cli_data(root, "attempt", "abort-prepare", Some(&abort_input));
    assert_eq!(prepared["request"], abort);
    let abort = prepared["request"].clone();
    let aborted = ng003_cli_data(root, "attempt", "abort", Some(&abort));
    let previous = read("A1");
    assert_eq!(previous["state"], "aborted");
    assert_eq!(previous["checkpoint"]["request"], checkpoint);
    let before_terminal_read = tree(root);
    let mut terminal_selector = capsule_selector("A1");
    terminal_selector["projection"] = json!("overview");
    let (ok, refusal) = run(
        root,
        "context",
        "section",
        Some(&canonical(&terminal_selector)),
    );
    assert!(!ok, "Aborted section read became active: {refusal}");
    assert_eq!(tree(root), before_terminal_read);
    let cut = validate();
    start["operation_id"] = json!(operation());
    start["operation_epoch"] = cut["operation_epoch"].clone();
    start["attempt_id"] = json!("A2");
    start["expected"] = ng004_cli_cut(&cut);
    start["workspace_binding"] = cut["authority"].clone();
    let before = runtime();
    let (ok, failure) = run(root, "attempt", "start", Some(&canonical(&start)));
    assert!(!ok, "{failure}");
    assert_eq!(failure["error"]["code"], "continuation_required");
    assert_eq!(runtime(), before);
    start["continue_from"] =
        json!({"predecessor_id":"A1","predecessor_record_root":previous["record_root"]});
    let continuation_input = json!({"protocol":"keelume/1","schema_version":1,"kind":"attempt_operation_preparation",
        "operation_id":start["operation_id"],"actor_reference":"worker","intent":{"action":"start","attempt_id":"A2",
            "work_package_spec_ref":start["work_package_spec_ref"],"implementer_reference":"worker",
            "predecessor":{"kind":"aborted","attempt_id":"A1"},"statement":start["statement"]}});
    let prepared = ng003_cli_data(root, "attempt", "start-prepare", Some(&continuation_input));
    assert_eq!(prepared["request"], start);
    start = prepared["request"].clone();
    ng003_cli_data(root, "attempt", "start", Some(&start));
    let current = read("A2");
    assert_eq!(current["delivery_base"], base);
    assert_eq!(current["baseline_root"], original_record["baseline_root"]);
    assert_eq!(current["lineage_attempt_ids"], json!(["A1", "A2"]));
    let inherited = ng003_cli_data(root, "context", "capsule", Some(&capsule_selector("A2")));
    let inherited_handoff = ng003_cli_data(
        root,
        "context",
        "execution-handoff",
        Some(&inherited["execution_handoff_request"]),
    );
    assert_eq!(inherited_handoff["capsule"], inherited["capsule"]);
    let inherited_overview = ng004_cli_sections(root, &inherited, &inherited_handoff);
    assert_eq!(inherited_overview["continuation"]["delivery_base"], base);
    assert_eq!(
        inherited_overview["continuation"]["baseline_root"],
        original_record["baseline_root"]
    );
    assert_eq!(
        inherited_overview["continuation"]["checkpoint"]["unfinished_responsibilities"],
        checkpoint["unfinished_responsibilities"]
    );
    assert_eq!(
        inherited_overview["continuation"]["checkpoint"]["evidence_limits"],
        checkpoint["evidence_limits"]
    );
    assert_eq!(
        inherited_handoff["attempt"]["lineage_attempt_ids"],
        json!(["A1", "A2"])
    );
    assert_eq!(
        inherited_handoff["attempt"]["participant_basis"],
        current["participant_basis"]
    );
    assert_eq!(
        inherited["capsule"]["latest_checkpoint_root"],
        previous["checkpoint"]["root"]
    );
    assert_eq!(inherited["capsule"]["checkpoint"]["attempt_id"], "A1");
    assert_eq!(
        inherited["capsule"]["checkpoint"]["operation_id"],
        checkpoint["operation_id"]
    );
    assert_eq!(
        inherited["capsule"]["checkpoint"]["unfinished_responsibilities"],
        checkpoint["unfinished_responsibilities"]
    );
    assert_eq!(
        inherited["capsule"]["checkpoint"]["evidence_limits"],
        checkpoint["evidence_limits"]
    );
    assert!(
        current["participant_basis"]["participants"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["declared_reference"] == "contributor")
    );
    let before = runtime();
    assert_eq!(
        ng003_cli_data(root, "attempt", "abort", Some(&abort))["receipt"],
        aborted["receipt"]
    );
    assert_eq!(
        runtime(),
        before,
        "historical Abort revoked the new Attempt"
    );
    // B1 is a separate public Continue, with a normally reviewed and Approved
    // scope-only successor. Continue is not Abort/Start or Submit-as-renewal.
    work_package_original["candidate"]["allowed_paths"] = json!(["src/work_package.rs", "tests"]);
    work_package_original["evolution"] =
        json!({"baseline_approved":{"work_package_id":"T","revision":3},"equivalences":[]});
    for (revision, state, action, route) in [
        (4, "draft", "save", "work_package_save_draft"),
        (5, "frozen", "freeze", "work_package_freeze"),
    ] {
        let cut = ng003_cli_data(
            root,
            "work-package",
            "preparation-context",
            Some(&json!({
            "protocol":"keelume/1","schema_version":1,"generation_id":generation,"project_id":"P","work_package_id":"T"})),
        );
        work_package_original["operation_id"] = json!(operation());
        work_package_original["operation_epoch"] = cut["operation_epoch"].clone();
        work_package_original["route"] = json!(route);
        work_package_original["candidate"]["revision"] = json!(revision);
        work_package_original["candidate"]["state"] = json!(state);
        work_package_original["previous"] = json!({"work_package_id":"T","revision":revision-1});
        for field in [
            "expected_work_package_root",
            "expected_planning_root",
            "workspace_binding_digest",
        ] {
            work_package_original[field] =
                cut[field.strip_prefix("expected_").unwrap_or(field)].clone();
        }
        ng003_cli_data(root, "work-package", action, Some(&work_package_original));
    }
    ng004_cli_review_and_approve_work_package(root, &generation, &operation, 5, true);
    if save_case != 0 {
        fs::write(
            root.join("src/work_package.rs"),
            b"// controlled old-scope save\n",
        )
        .unwrap();
        let before = read("A2");
        let before_prepare = tree(&root.join(".keelume"));
        let prepared = ng003_cli_data(
            root,
            "attempt",
            "save-prepare",
            Some(&json!({
                "protocol":"keelume/1", "schema_version":3, "project_id":"P", "generation_id":generation,
                "operation_epoch":cut["operation_epoch"],"operation_id":operation(),"actor_reference":"worker","attempt_id":"A2",
                "target_work_package_spec_ref":{"work_package_id":"T","revision":6},"paths":["src/work_package.rs"],
                "metadata":{"author":{"name":"Save witness","email":"save@example.invalid","seconds_since_epoch":1700000000,"utc_offset_minutes":0},
                    "committer":{"name":"Save witness","email":"save@example.invalid","seconds_since_epoch":1700000000,"utc_offset_minutes":0},
                    "message":"Save the observed old-scope contribution","intent_digest":{"kind":"intent_digest"}}
            })),
        );
        assert_eq!(prepared["write_authorized"], false);
        assert_eq!(tree(&root.join(".keelume")), before_prepare);
        let mut input = prepared["save_input"].clone();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let auth = &mut input["request"]["save_authorization"];
        auth["original_text"] = json!(
            "I authorize saving only the observed original-scope work for this synthetic fixture."
        );
        auth["source_locator"] = json!("fixture://save-declaration");
        auth["issuer_reference"] = json!("human-fixture");
        auth["restrictions"]["original_text"] =
            json!("No product edits, new scope, continuation or ordinary lease.");
        auth["valid_from_ms"] = json!(now - 1000);
        auth["expires_at_ms"] = json!(now + 300000);
        if save_case == 1 {
            let unchanged_canonical = tree(&root.join(".keelume"));
            let unchanged_git = tree(&root.join(".git"));
            let unchanged_runtime = runtime();
            let mut expired = input.clone();
            expired["request"]["save_authorization"]["expires_at_ms"] = json!(now);
            let (ok, rejected) = run(root, "attempt", "save", Some(&canonical(&expired)));
            assert!(!ok, "{rejected}");
            assert_eq!(tree(&root.join(".keelume")), unchanged_canonical);
            assert_eq!(tree(&root.join(".git")), unchanged_git);
            assert_eq!(runtime(), unchanged_runtime);

            let declarations = tempfile::tempdir().unwrap();
            let prohibition = declarations.path().join("prohibition.json");
            fs::write(&prohibition, canonical(&json!([{
                "issuer_reference":"human-fixture",
                "authorization_source_locator":"fixture://save-declaration",
                "generation_id":generation,"project_id":"P","attempt_id":"A2",
                "old_binding_root":input["request"]["proposal"]["old_binding_root"],
                "original_text":"Stop this controlled save.","source_locator":"fixture://prohibition"
            }]))).unwrap();
            let mut prohibited = input.clone();
            prohibited["prohibition_sources"] = json!([prohibition]);
            let (ok, rejected) = run(root, "attempt", "save", Some(&canonical(&prohibited)));
            assert!(!ok, "{rejected}");
            assert_eq!(tree(&root.join(".keelume")), unchanged_canonical);
            assert_eq!(tree(&root.join(".git")), unchanged_git);
            assert_eq!(runtime(), unchanged_runtime);
        }
        if save_case == 2 {
            let mut command = cli_command(root, "attempt", "save");
            command.env("KEELUME_NEXT_TEST_CRASH_BOUNDARY", "after-save-git");
            let failed = capture_cli(command, Some(&canonical(&input)));
            assert_eq!(
                failed.status.code(),
                Some(86),
                "{}",
                String::from_utf8_lossy(&failed.stdout)
            );
            assert_eq!(read("A2")["record_root"], before["record_root"]);
            let pending_tree = tree(&root.join(".keelume"));
            let observed = ng003_cli_data(root, "query", "operation", Some(&input["request"]));
            assert_eq!(observed["outcome"], "pending_recovery");
            // A candidate producer must not mint refreshed bindings for this
            // real pending Save key. Subject decoding is deliberately unreachable.
            for group in ["plan", "work-package"] {
                let (ok, refusal) = run(
                    root,
                    group,
                    "candidate-prepare",
                    Some(&canonical(&json!({
                    "protocol":"keelume/1","schema_version":2,
                    "operation_id":input["request"]["operation_id"]}))),
                );
                assert!(!ok);
                assert_eq!(
                    refusal["error"]["code"],
                    "prepare_operation_already_recorded"
                );
                assert_eq!(tree(&root.join(".keelume")), pending_tree);
            }

            assert!(observed["receipt"].is_null());
            assert!(observed["audit_event"].is_null());
            assert_eq!(observed["write_authorized"], false);
            let pending = &observed["save_observation"];
            assert!(pending["saved_result"].is_null());
            assert_eq!(pending["write_authorized"], false);
            assert_eq!(pending["effect_checks_still_required"], true);
            assert_eq!(
                pending["intent_receipt"]["operation_id"],
                input["request"]["operation_id"]
            );
            assert_eq!(
                pending["observed_effects"]["git"]["state"],
                "git_complete_needs_sync"
            );
            assert_eq!(
                pending["observed_effects"]["canonical_missing_proves_no_git_effects"],
                false
            );
            let recovered = ng003_cli_data(
                root,
                "query",
                "pending",
                Some(&json!({
                    "protocol":"keelume/1","schema_version":1,"project_id":"P","generation_id":generation,
                    "selection":{"mode":"request","operation":{
                        "generation_id":generation,"operation_epoch":input["request"]["operation_epoch"],
                        "operation_id":input["request"]["operation_id"]}}
                })),
            );
            assert_eq!(recovered["result"]["outcome"], "pending_recovery");
            assert_eq!(recovered["result"]["request"], input["request"]);
            assert_eq!(
                recovered["result"]["intent_receipt"],
                pending["intent_receipt"]
            );
            assert!(recovered["result"]["saved_result"].is_null());
            assert_eq!(tree(&root.join(".keelume")), pending_tree);
        }
        let saved = ng003_cli_data(root, "attempt", "save", Some(&input));
        assert_eq!(saved["commit"], "committed");
        assert_eq!(saved["publication"]["reason"], "controlled_save");
        assert_eq!(saved["receipt"]["ordinary_write_authorized"], false);
        let after = read("A2");
        assert_eq!(after["binding"], before["binding"]);
        assert_eq!(after["checkpoint"], before["checkpoint"]);
        assert_eq!(
            after["saved_candidates"].as_array().unwrap().len(),
            before["saved_candidates"].as_array().unwrap().len() + 1
        );
        let bundle: Value = serde_json::from_slice(&runtime().1).unwrap();
        assert!(bundle["lease"].is_null());
        let fixed = tree(&root.join(".keelume"));
        assert_eq!(
            ng003_cli_data(root, "attempt", "save", Some(&input))["receipt"],
            saved["receipt"]
        );
        let queried = ng003_cli_data(root, "query", "operation", Some(&input["request"]));
        assert_eq!(queried["outcome"], "exact");
        assert_eq!(queried["receipt"], saved["receipt"]);
        assert_eq!(queried["audit_event"]["projection"], "event_header");
        assert!(queried["audit_event"].get("payload").is_none());
        assert!(queried.get("save_observation").is_none());
        assert_eq!(tree(&root.join(".keelume")), fixed);
        let settled = ng003_cli_data(
            root,
            "query",
            "pending",
            Some(&json!({
                "protocol":"keelume/1","schema_version":1,"project_id":"P","generation_id":generation,
                "selection":{"mode":"request","operation":{
                    "generation_id":generation,"operation_epoch":input["request"]["operation_epoch"],
                    "operation_id":input["request"]["operation_id"]}}
            })),
        );
        assert_eq!(settled["result"]["outcome"], "not_pending");
        assert_eq!(settled["result"]["historical_outcome"], "not_inferred");
        assert_eq!(tree(&root.join(".keelume")), fixed);
        input["request"]["metadata"]["message"] = json!("different intent");
        let (ok, conflict) = run(root, "attempt", "save", Some(&canonical(&input)));
        assert!(!ok, "{conflict}");
        assert_eq!(conflict["error"]["code"], "operation_conflict");
        assert_eq!(tree(&root.join(".keelume")), fixed);
    }
    let before_prepare = tree(&root.join(".keelume"));
    let prepared = ng003_cli_data(
        root,
        "attempt",
        "continuation-prepare",
        Some(&json!({
        "protocol":"keelume/1","schema_version":3,"generation_id":generation,"project_id":"P",
        "operation_epoch":cut["operation_epoch"],"operation_id":operation(),"actor_reference":"worker","attempt_id":"A2",
        "target_work_package_spec_ref":{"work_package_id":"T","revision":6},"statement":"Continue with the same commitments and expanded scope"})),
    );
    assert_eq!(prepared["write_authorized"], false);
    assert_eq!(tree(&root.join(".keelume")), before_prepare);
    let continued = ng003_cli_data(root, "attempt", "continue", Some(&prepared["request"]));
    assert_eq!(continued["publication"]["status"], "complete");
    let before_exact = tree(&root.join(".keelume"));
    assert_eq!(
        ng003_cli_data(root, "query", "operation", Some(&prepared["request"]))["receipt"],
        continued["receipt"]
    );
    assert_eq!(
        ng003_cli_data(root, "attempt", "continue", Some(&prepared["request"]))["receipt"],
        continued["receipt"]
    );
    assert_eq!(tree(&root.join(".keelume")), before_exact);
    let effective = read("A2");
    assert_eq!(effective["binding"]["sequence"], 2);
    assert_eq!(effective["delivery_base"], base);
    let expanded = ng003_cli_data(root, "context", "capsule", Some(&capsule_selector("A2")));
    assert_eq!(
        expanded["capsule"]["work_package_spec_ref"],
        json!({"work_package_id":"T","revision":6})
    );
    edit(
        "A2",
        "tests/continued.rs",
        json!({"kind":"create","text":"// authorized by Continue\n"}),
    );
    assert_eq!(
        fs::read(root.join("tests/continued.rs")).unwrap(),
        b"// authorized by Continue\n"
    );
    ng004_cli_git(root, &["add", "--", "tests/continued.rs"]);
    ng004_cli_git(root, &["commit", "-qm", "Use the expanded binding"]);
    let submitted = ng003_cli_data(root, "attempt", "submit", Some(&progress("A2", "submit")));
    assert_eq!(submitted["commit"], "committed");
    let current = read("A2");
    assert_eq!(current["state"], "review_pending");
    let active = ng003_cli_data(root, "query", "active", None);
    assert_eq!(active["attempts"][0]["record"]["attempt_id"], "A2");
    assert_eq!(active["attempts"][0]["eligibility"], "not_in_progress");
    assert!(active["attempts"][0]["capsule"].is_null());
    let before = runtime();
    let (ok, failure) = run(
        root,
        "context",
        "capsule",
        Some(&canonical(&capsule_selector("A2"))),
    );
    assert!(!ok, "ReviewPending produced an active Capsule: {failure}");
    let mut terminal_selector = capsule_selector("A2");
    terminal_selector["projection"] = json!("overview");
    let (ok, failure) = run(
        root,
        "context",
        "section",
        Some(&canonical(&terminal_selector)),
    );
    assert!(!ok, "ReviewPending section read became active: {failure}");
    assert_eq!(runtime(), before);
    assert_eq!(current["candidate"]["base_commit"], base);
    assert_eq!(
        current["candidate"]["changed_paths"],
        json!(["src/work_package.rs", "tests/continued.rs"])
    );
    let cut = validate();
    let expected = ng004_cli_cut(&cut);
    let mut finding = json!({"protocol":"keelume/1","schema_version":2,"generation_id":generation,"project_id":"P",
        "operation_epoch":cut["operation_epoch"],"operation_id":operation(),"actor_reference":"contributor","work_package_id":"T","finding_id":"F1",
        "expected_planning_root":expected["planning_root"],"expected_work_package_root":expected["work_package_root"],
        "expected_attempt_root":expected["attempt_root"],"expected_finding_root":expected["finding_root"],
        "work_package_qualification_root":current["binding"]["work_package_source"]["qualification_root"],
        "origin":{"attempt_id":"A2","attempt_record_root":current["record_root"],
            "binding_root":current["binding"]["root"],"candidate_root":current["candidate"]["root"]},
        "origin_role":"reviewer","category":"optimization","acceptance_ids":[],"source_reference":"fixture://reviewer",
        "source_excerpt":"Nonblocking synthetic observation","source_digest":null,"summary":"Preserve a deferred observation"});
    let before = runtime();
    let (ok, failure) = run(root, "finding", "record", Some(&canonical(&finding)));
    assert!(!ok, "checkpoint contributor became independent: {failure}");
    assert_ne!(failure["error"]["code"], "not_yet_migrated");
    assert_eq!(runtime(), before);
    finding["actor_reference"] = json!("independent-reviewer");
    let finding = ng007_cli_finding_prepared(
        root,
        &finding,
        json!({"mode":"submitted",
        "attempt_id":"A2","submission_root":current["submission"]["root"]}),
    );
    ng003_cli_data(root, "finding", "record", Some(&finding));
    let bundle: Value = serde_json::from_slice(&runtime().1).unwrap();
    assert!(
        bundle["lease"].is_null(),
        "review-pending Finding issued write authority"
    );
    for (kind, count) in [
        ("attempt", if save_case == 0 { 6 } else { 8 }),
        ("finding", 1),
    ] {
        let history = ng003_cli_data(
            root,
            kind,
            "history",
            Some(&json!({"protocol":"keelume/1","schema_version":1,
            "generation_id":generation,"project_id":"P","kind":kind,"limit":100,"continuation":null})),
        );
        assert_eq!(history["items"].as_array().unwrap().len(), count);
        if kind == "attempt" {
            let rows = history["items"].as_array().unwrap();
            let intents = rows
                .iter()
                .filter(|row| row["route"] == "attempt_save_intent")
                .collect::<Vec<_>>();
            let saves = rows
                .iter()
                .filter(|row| row["route"] == "attempt_save")
                .collect::<Vec<_>>();
            let expected_saves = usize::from(save_case != 0);
            assert_eq!(intents.len(), expected_saves);
            assert_eq!(saves.len(), expected_saves);
            if let ([intent], [saved]) = (intents.as_slice(), saves.as_slice()) {
                assert_eq!(intent["conclusion"]["outcome"], "pending_recovery");
                assert!(intent["judgment"]["saved_result"].is_null());
                assert_eq!(intent["conclusion"]["ordinary_write_authorized"], false);
                assert_eq!(
                    intent["conclusion"]["operation"]["generation_id"],
                    saved["event"]["generation_id"]
                );
                assert_eq!(
                    intent["conclusion"]["operation"]["operation_epoch"],
                    saved["conclusion"]["operation_epoch"]
                );
                assert_eq!(
                    intent["conclusion"]["operation"]["operation_id"],
                    saved["event"]["operation_id"]
                );
                assert_eq!(
                    saved["event"]["sequence"].as_u64().unwrap(),
                    intent["event"]["sequence"].as_u64().unwrap() + 1
                );
                assert_ne!(
                    intent["event"]["event_digest"],
                    saved["event"]["event_digest"]
                );
            }
        }
    }
    if let Some(execution) = &continuation_execution {
        ng006_cli_review_continued_candidate(
            root,
            &generation,
            &operation,
            execution.path(),
            &current,
        );
        if save_case == 0 {
            ng006_cli_accepted_implementation_successor(
                root,
                &generation,
                &operation,
                execution.path(),
                &work_package_original,
            );
        }
    }
}

fn request() -> Value {
    json!({"protocol":"keelume/1", "schema_version":2, "generation_id":null,
        "operation_epoch":null,
        "operation_id":format!("sha256:{}", "1".repeat(64)),
        "actor_reference":"cli/worker", "project":{"schema_version":1,"id":"P","name":"P"},
        "markdown_body":"# CLI\r\n", "provenance":[]})
}

#[test]
fn tool_directory_choices_are_private_to_one_worktree_and_compare_the_selected_preimage() {
    let repo = repository();
    let root = repo.path();
    let peer = tempfile::tempdir().unwrap();
    assert!(
        Command::new("git")
            .current_dir(root)
            .args(["worktree", "add", "--quiet", "--detach"])
            .arg(peer.path())
            .status()
            .unwrap()
            .success()
    );
    let (ok, initialized) = run(root, "init", "project", Some(&canonical(&request())));
    assert!(ok, "{initialized}");
    let (ok, status) = run(root, "status", "project", None);
    assert!(ok, "{status}");
    let public_before = tree(&root.join(".keelume"));
    let select = |workspace: &Path, action: Value| {
        let input = json!({"protocol":"keelume/1","schema_version":1,"project_id":"P",
            "generation_id":status["data"]["generation_id"],"action":action});
        let mut command = Command::new(env!("CARGO_BIN_EXE_keelume"));
        command
            .args(["--json", "--project-root"])
            .arg(root)
            .arg("--implementation-root")
            .arg(workspace)
            .args(["workspace", "tool-directories"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let output = capture_cli(command, Some(&canonical(&input)));
        let value: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(
            output.status.success(),
            value["ok"].as_bool().unwrap(),
            "{value}"
        );
        value
    };
    let inspect = || json!({"kind":"inspect","path":".codegraph/index"});
    let initial = select(root, inspect());
    let peer_initial = select(peer.path(), inspect());
    let token = |v: &Value| v["data"]["choice_token"].as_str().unwrap().to_owned();
    assert_ne!(token(&initial), token(&peer_initial));
    let decision = json!({"developer_reference":"fixture/owner","source_locator":"fixture decision",
        "original_text":"Use my selected tool directories in this worktree."});
    let set = json!({"kind":"set","expected_choice":token(&initial),
        "directories":[".codegraph"],"decision":decision});
    assert_eq!(select(peer.path(), set.clone())["ok"], false);
    let active = select(root, set.clone());
    assert_eq!(select(root, set.clone()), active);
    let observed = select(root, inspect());
    assert_eq!(observed["data"]["matches_personal_choice"], true);
    assert_eq!(observed["data"]["write_authority"], "not_evaluated");
    assert!(observed["data"]["beneficiary"].is_null());
    let mut grant = json!({"kind":"authorize","expected_choice":token(&active),
        "directories":[".codegraph"],"beneficiary":"fixture/owner",
        "decision":{"developer_reference":"fixture/owner","source_locator":"fixture/tool-owner/grant",
        "original_text":"Permit fixture/tool-agent to write local tool configuration in .codegraph in this worktree."}});
    assert_eq!(select(root, grant.clone())["ok"], false);
    grant["beneficiary"] = json!("fixture/tool-agent");
    let granted = select(root, grant.clone());
    assert_eq!(granted["data"]["beneficiary"], "fixture/tool-agent");
    assert_ne!(token(&granted), token(&active));
    assert_eq!(select(root, grant.clone()), granted);
    assert_eq!(select(peer.path(), grant)["ok"], false);
    assert_eq!(
        select(root, inspect())["data"]["write_authority"],
        "not_evaluated"
    );
    let withdrawn = select(
        root,
        json!({"kind":"withdraw","expected_choice":token(&granted),"decision":decision}),
    );
    assert_eq!(withdrawn["data"]["directories"], json!([]));
    assert_eq!(select(root, set)["ok"], false);
    assert_eq!(select(peer.path(), inspect()), peer_initial);
    assert_eq!(
        select(root, inspect())["data"]["matches_personal_choice"],
        false
    );
    assert_eq!(tree(&root.join(".keelume")), public_before);
    assert!(!root.join(".codegraph").exists());
}

#[test]
fn cli_retirement_preview_is_read_only_cut_bound_and_strict() {
    // Genuine public genesis, with no synthetic Approved owner or maintenance
    // grant. Preview must neither issue authority nor publish its proposed B.
    let root = repository();
    let (ok, initialized) = run(root.path(), "init", "project", Some(&canonical(&request())));
    assert!(ok, "{initialized}");
    let (ok, status) = run(root.path(), "status", "project", None);
    assert!(ok, "{status}");
    let before = tree(&root.path().join(".keelume"));
    let input = json!({
        "protocol":"keelume/1","schema_version":1,"project_id":"P",
        "generation_id":status["data"]["generation_id"],
        "expected_read_prefix":status["data"]["read_prefix"],
        "history_start_ordinal":0,"retired_through":0
    });
    let preview = |input: &Value| {
        run(
            root.path(),
            "query",
            "retirement-preview",
            Some(&canonical(input)),
        )
    };
    let (ok, first) = preview(&input);
    assert!(ok, "{first}");
    let data = &first["data"];
    assert_eq!(data["publication"], "not_attempted");
    assert_eq!(data["write_authorized"], false);
    assert_eq!(data["read_prefix"], input["expected_read_prefix"]);
    assert_eq!(data["result"]["kind"], "retirement_preview");
    assert!(data["result"]["subject"].is_object());
    assert!(data["result"]["subject_root"].is_string());
    assert!(data["result"]["plan_reference"].is_object());
    let space = &data["result"]["space"];
    assert!(space["content_staging_peak_bytes"].as_u64().unwrap() > 0);
    assert!(space["publisher_temp_peak_bytes"].as_u64().unwrap() > 0);
    assert!(
        space["precommit_additional_bytes_upper_bound"]
            .as_u64()
            .unwrap()
            > space["planned_precommit_bytes"].as_u64().unwrap()
    );
    assert_eq!(space["overall_peak_bytes"], Value::Null);
    assert_eq!(space["decision_bytes"], Value::Null);
    assert_eq!(space["reservation"], false);
    assert_eq!(tree(&root.path().join(".keelume")), before);

    let (ok, repeated) = preview(&input);
    assert!(ok, "{repeated}");
    for field in ["subject_root", "plan_reference"] {
        assert_eq!(repeated["data"]["result"][field], data["result"][field]);
    }
    assert_eq!(tree(&root.path().join(".keelume")), before);

    let mut stale = input.clone();
    stale["expected_read_prefix"]["last_sequence"] = json!(99);
    let (ok, refused) = preview(&stale);
    assert!(!ok, "{refused}");
    assert_eq!(refused["error"]["code"], "read_source_changed");
    for change in ["missing_prefix", "unknown_field", "future_epoch"] {
        let mut invalid = input.clone();
        match change {
            "missing_prefix" => {
                invalid
                    .as_object_mut()
                    .unwrap()
                    .remove("expected_read_prefix");
            }
            "unknown_field" => invalid["grant_write_authority"] = json!(true),
            "future_epoch" => invalid["retired_through"] = json!(2),
            _ => unreachable!(),
        }
        let (ok, refused) = preview(&invalid);
        assert!(!ok, "{change}: {refused}");
        assert_ne!(refused["error"]["code"], "not_yet_migrated", "{change}");
        assert_eq!(tree(&root.path().join(".keelume")), before, "{change}");
    }
    assert_eq!(tree(&root.path().join(".keelume")), before);
}

#[test]
fn cli_retirement_executes_exact_original_and_recovers_without_another_event() {
    let root = repository();
    let (ok, initialized) = run(root.path(), "init", "project", Some(&canonical(&request())));
    assert!(ok, "{initialized}");
    let (ok, status) = run(root.path(), "status", "project", None);
    assert!(ok, "{status}");
    let selector = json!({
        "protocol":"keelume/1","schema_version":1,"project_id":"P",
        "generation_id":status["data"]["generation_id"],
        "expected_read_prefix":status["data"]["read_prefix"],
        "history_start_ordinal":1,"retired_through":1,
    });
    let (ok, preview) = run(
        root.path(),
        "query",
        "retirement-preview",
        Some(&canonical(&selector)),
    );
    assert!(ok, "{preview}");
    let subject = &preview["data"]["result"];
    let original = json!({
        "protocol":"keelume/1","schema_version":1,"project_id":"P",
        "generation_id":status["data"]["generation_id"],
        "operation_epoch":subject["subject"]["source_operation_epoch"],
        "operation_id":format!("sha256:{}", "c1".repeat(32)),"actor_reference":"cli/retirement",
        "subject":subject["subject"],
        "declaration":{"kind":"human","issuer_reference":"cli/retirement",
            "subject_root":subject["subject_root"],"source_reference":"fixture:cli/retirement",
            "original_text":"Retire this exact preview and its listed cleanup."},
    });
    let before = tree(&root.path().join(".keelume"));
    let (ok, missing) = run(
        root.path(),
        "recover",
        "retirement",
        Some(&canonical(&original)),
    );
    assert!(!ok, "{missing}");
    assert_eq!(missing["error"]["code"], "retirement_not_committed");
    assert_eq!(tree(&root.path().join(".keelume")), before);

    let (ok, executed) = run(
        root.path(),
        "project",
        "retire",
        Some(&canonical(&original)),
    );
    assert!(ok, "{executed}");
    let receipt = &executed["data"]["receipt"];
    assert_eq!(executed["data"]["commit"], "committed");
    assert_eq!(executed["data"]["cleanup"]["complete"], true);
    assert_eq!(executed["data"]["publication"]["status"], "revoked_only");
    assert_eq!(receipt["next_operation_epoch"], 2);
    assert_eq!(receipt["retired_through"], 1);
    let stable = tree(&root.path().join(".keelume"));
    for (group, action) in [
        ("query", "operation"),
        ("project", "retire"),
        ("recover", "retirement"),
    ] {
        let (ok, repeated) = run(root.path(), group, action, Some(&canonical(&original)));
        assert!(ok, "{group} {action}: {repeated}");
        assert_eq!(&repeated["data"]["receipt"], receipt);
        if group == "query" {
            assert_eq!(repeated["data"]["outcome"], "exact");
            assert_eq!(
                repeated["data"]["cleanup"]["current"]["durability"],
                "not_observed"
            );
        }
        if group == "recover" {
            assert_eq!(repeated["data"]["cleanup"]["complete"], true);
            assert_eq!(repeated["data"]["cleanup"]["unlinked_visible"], 0);
        }
        assert_eq!(tree(&root.path().join(".keelume")), stable);
    }
    let mut conflicting = original.clone();
    conflicting["declaration"]["original_text"] = json!("A different complete declaration.");
    let (ok, conflict) = run(
        root.path(),
        "project",
        "retire",
        Some(&canonical(&conflicting)),
    );
    assert!(!ok, "{conflict}");
    assert_eq!(conflict["error"]["code"], "operation_conflict");
    let mut malformed = original.clone();
    malformed.as_object_mut().unwrap().remove("subject");
    let (ok, invalid) = run(
        root.path(),
        "query",
        "operation",
        Some(&canonical(&malformed)),
    );
    assert!(!ok, "{invalid}");
    assert_eq!(invalid["error"]["code"], "invalid_request");
    let (ok, final_status) = run(root.path(), "status", "project", None);
    assert!(ok, "{final_status}");
    assert_eq!(final_status["data"]["read_prefix"]["last_sequence"], 2);
    assert_eq!(tree(&root.path().join(".keelume")), stable);
}

#[test]
fn cli_retirement_recovers_committed_e_before_base_installation() {
    let root = repository();
    let (ok, initialized) = run(root.path(), "init", "project", Some(&canonical(&request())));
    assert!(ok, "{initialized}");
    let (ok, status) = run(root.path(), "status", "project", None);
    assert!(ok, "{status}");
    let selector = json!({
        "protocol":"keelume/1","schema_version":1,"project_id":"P",
        "generation_id":status["data"]["generation_id"],
        "expected_read_prefix":status["data"]["read_prefix"],
        "history_start_ordinal":1,"retired_through":1,
    });
    let (ok, preview) = run(
        root.path(),
        "query",
        "retirement-preview",
        Some(&canonical(&selector)),
    );
    assert!(ok, "{preview}");
    let preview = &preview["data"]["result"];
    let original = json!({
        "protocol":"keelume/1","schema_version":1,"project_id":"P",
        "generation_id":status["data"]["generation_id"],
        "operation_epoch":preview["subject"]["source_operation_epoch"],
        "operation_id":format!("sha256:{}", "c2".repeat(32)),
        "actor_reference":"cli/retirement","subject":preview["subject"],
        "declaration":{"kind":"human","issuer_reference":"cli/retirement",
            "subject_root":preview["subject_root"],"source_reference":"fixture:cli/retirement-crash",
            "original_text":"Retire only this complete subject and cleanup."},
    });
    let mut command = cli_command(root.path(), "project", "retire");
    command.env("KEELUME_NEXT_TEST_CRASH_BOUNDARY", "after-owner-receipt");
    let crashed = capture_cli(command, Some(&canonical(&original)));
    assert_eq!(crashed.status.code(), Some(86), "{crashed:?}");
    let interrupted = tree(&root.path().join(".keelume"));
    let (ok, found) = run(
        root.path(),
        "query",
        "operation",
        Some(&canonical(&original)),
    );
    assert!(ok, "{found}");
    assert_eq!(found["data"]["outcome"], "exact");
    assert_eq!(
        found["data"]["cleanup"]["current"]["publication_required"],
        true
    );
    assert_eq!(
        found["data"]["cleanup"]["current"]["observed_complete"],
        false
    );
    let receipt = &found["data"]["receipt"];
    assert_eq!(receipt["event"]["sequence"], 2);
    assert_eq!(tree(&root.path().join(".keelume")), interrupted);

    // A repeated execute is Exact; only explicit recovery installs B and
    // executes the already committed cleanup. Neither path appends another E.
    let (ok, exact) = run(
        root.path(),
        "project",
        "retire",
        Some(&canonical(&original)),
    );
    assert!(ok, "{exact}");
    assert_eq!(&exact["data"]["receipt"], receipt);
    assert_eq!(
        exact["data"]["cleanup"]["current"]["publication_required"],
        true
    );
    assert_eq!(tree(&root.path().join(".keelume")), interrupted);
    let (ok, recovered) = run(
        root.path(),
        "recover",
        "retirement",
        Some(&canonical(&original)),
    );
    assert!(ok, "{recovered}");
    assert_eq!(&recovered["data"]["receipt"], receipt);
    assert_eq!(recovered["data"]["cleanup"]["complete"], true);
    let stable = tree(&root.path().join(".keelume"));
    let (ok, repeated) = run(
        root.path(),
        "recover",
        "retirement",
        Some(&canonical(&original)),
    );
    assert!(ok, "{repeated}");
    assert_eq!(&repeated["data"]["receipt"], receipt);
    assert_eq!(repeated["data"]["cleanup"]["unlinked_visible"], 0);
    let (ok, final_status) = run(root.path(), "status", "project", None);
    assert!(ok, "{final_status}");
    assert_eq!(final_status["data"]["read_prefix"]["last_sequence"], 2);
    assert_eq!(tree(&root.path().join(".keelume")), stable);
}

// Includes directory entries, bytes, modes and link counts: a refused request
// must not quietly publish a cache, scaffold or runtime capability.
fn tree(root: &Path) -> BTreeMap<std::path::PathBuf, (u32, u64, Vec<u8>)> {
    fn visit(
        root: &Path,
        path: &Path,
        out: &mut BTreeMap<std::path::PathBuf, (u32, u64, Vec<u8>)>,
    ) {
        let metadata = fs::symlink_metadata(path).unwrap();
        let bytes = if metadata.is_symlink() {
            fs::read_link(path)
                .unwrap()
                .as_os_str()
                .as_encoded_bytes()
                .to_vec()
        } else if metadata.is_file() {
            fs::read(path).unwrap()
        } else {
            Vec::new()
        };
        out.insert(
            path.strip_prefix(root).unwrap().to_owned(),
            (metadata.mode(), metadata.nlink(), bytes),
        );
        if metadata.is_dir() {
            for entry in fs::read_dir(path).unwrap() {
                visit(root, &entry.unwrap().path(), out);
            }
        }
    }
    let mut out = BTreeMap::new();
    visit(root, root, &mut out);
    out
}

fn assert_response(output: &Output, exit_code: i32, expected: &Value) {
    assert_eq!(
        output.status.code(),
        Some(exit_code),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stderr.is_empty(), "{:?}", output.stderr);
    let mut bytes = canonical(expected);
    bytes.push(b'\n');
    assert_eq!(
        output.stdout, bytes,
        "one canonical JSON envelope and one LF"
    );
}

fn app_diagnostic(source: &str, code: &str, detail: &str) -> Value {
    json!({
        "source": source, "code": code, "object": null, "detail": detail,
        "stage": null, "operation": null, "cause": null,
        "write_observation": null, "committed": null
    })
}

fn failure_envelope(group: Option<&str>, action: Option<&str>, error: Value) -> Value {
    json!({
        "schema_version": 1, "ok": false,
        "command": {"group": group, "action": action}, "error": error
    })
}

struct ExpectedGenesis {
    artifact_bytes: Vec<u8>,
    ledger_bytes: Vec<u8>,
    segment_seal_bytes: Vec<u8>,
    segment_head_bytes: Vec<u8>,
    event_body_path: String,
    event_body_bytes: Vec<u8>,
    receipt: Value,
}

// Deliberately independent of all cpb encoders and digest/Compiler APIs.
// The fixture's JSON strings contain no TOML escapes other than double quotes.
fn expected_genesis() -> ExpectedGenesis {
    let operation_id = format!("sha256:{}", "1".repeat(64));
    let project = json!({"schema_version": 1, "id": "P", "name": "P"});
    let original_request = json!({
        "protocol": "keelume/1", "schema_version": 2, "generation_id": null,
        "operation_epoch": null, "operation_id": operation_id, "actor_reference": "cli/worker",
        "project": project, "markdown_body": "# CLI\r\n", "provenance": []
    });
    let generation = sha256(&canonical(&json!({
        "algorithm": "keelume-generation-v1", "protocol": "keelume/1",
        "project_id": "P", "operation_id": operation_id
    })));
    let state = json!({"project":project,"provenance":[],"operation_epoch":1,"retired_through":0});
    let commitment_root = sha256(&canonical(&json!({
        "domain":"keelume/current/bootstrap/v3",
        "project_id":"P","generation_id":generation,"state":state
    })));
    let fingerprint = sha256(&canonical(&json!({
        "domain":"keelume/request/bootstrap/v3","route":"project_init",
        "generation_id":generation,"request":original_request
    })));
    let decision_authority = json!({"grants":{},"occurrences":{},"revocations":[]});
    let planning_state = json!({"plans":[],"approvals":[],"selection":null,"decision_authority":decision_authority,"issues":[]});
    let work_package_state = json!({"work_package_encoding":"work_package_track_facts_v8",
        "plan_facts":[],"work_packages":[],"selection":null,"decision_authority":decision_authority});
    let planning_root = sha256(&canonical(&json!({
        "domain":"keelume/current/planning/v6",
        "project_id":"P","generation_id":generation,
        "plans":[],"approvals":[],"selection":null,"decision_authority":decision_authority,"issues":[]
    })));
    let review_root = sha256(&canonical(&json!({
        "algorithm":"keelume/current/review/v3",
        "value":{"project_id":"P","generation_id":generation,"candidates":[]}
    })));
    let work_package_root = sha256(&canonical(&json!({
        "domain":"keelume/current/work_package/v8","state_version":8,"work_package_encoding":"work_package_track_facts_v8","project":project,
        "generation_id":generation,"plan_facts":[],"selection":null,"decision_authority":decision_authority,"tracks":[]
    })));
    let attempt_root = sha256(&canonical(&json!({
        "domain":"keelume.attempt.owner.v2", "project_id":"P",
        "generation_id":generation, "records":[], "pending_saves":[]
    })));
    let finding_root = sha256(&canonical(&json!({
        "domain":"keelume.finding.empty.v1", "project_id":"P",
        "generation_id":generation
    })));
    let evidence_root = sha256(&canonical(&json!({
        "domain":"keelume.evidence.empty.v1", "project_id":"P",
        "generation_id":generation
    })));
    let release_root = sha256(&canonical(&json!({
        "domain":"keelume.release.empty.v1", "project_id":"P",
        "generation_id":generation
    })));
    let payload = json!({
        "payload_version":3,
        "profile":{"state_format":3,"enabled_owners":["bootstrap","planning","review","work_package","attempt","finding","evidence","release"]},
        "operation_address":{"namespace":"public","operation":{
            "generation_id":generation,"operation_epoch":1,"operation_id":operation_id}},
        "route":"project_init","request_fingerprint":fingerprint,
        "before_roots":{"kind":"uninitialized"},
        "after_roots":[
            {"owner":"bootstrap","root":commitment_root},
            {"owner":"planning","root":planning_root},
            {"owner":"review","root":review_root},
            {"owner":"work_package","root":work_package_root},
            {"owner":"attempt","root":attempt_root},
            {"owner":"finding","root":finding_root},
            {"owner":"evidence","root":evidence_root},
            {"owner":"release","root":release_root}
        ],
        "deltas":[
            {"owner":"bootstrap","delta_version":3,"payload":state},
            {"owner":"planning","delta_version":6,"payload":planning_state},
            {"owner":"review","delta_version":3,"payload":{"candidates":[]}},
            {"owner":"work_package","delta_version":8,"payload":work_package_state},
            {"owner":"attempt","delta_version":4,"payload":{
                "encoding":"attempt_current_facts_v4", "project_id":"P",
                "generation_id":generation, "records":[], "pending_saves":[]
            }},
            {"owner":"finding","delta_version":4,"payload":{
                "schema_version":4, "project_id":"P",
                "generation_id":generation, "records":[], "changes":[]
            }},
            {"owner":"evidence","delta_version":1,"payload":{
                "schema_version":1, "kind":"evidence_current", "project_id":"P",
                "generation_id":generation, "runs":[]
            }},
            {"owner":"release","delta_version":2,"payload":{
                "schema_version":2, "kind":"release_current", "project_id":"P",
                "generation_id":generation, "records":[]
            }}
        ],
        "first_result":{"owner":"project_bootstrap","project_id":"P","commitment_root":commitment_root}
    });
    // Independent external-body oracle: only the durable event line has LF.
    // Every current event uses this wire shape, including a small genesis body.
    let event_body_bytes = canonical(&json!({
        "deltas":payload["deltas"], "first_result":payload["first_result"],
    }));
    let body_digest = sha256(&event_body_bytes);
    let body_length = event_body_bytes.len() as u64;
    let chunk_bytes = 4_194_304_u64;
    let chunk_count = body_length / chunk_bytes + u64::from(body_length % chunk_bytes != 0);
    assert_eq!(
        chunk_count, 1,
        "this independent genesis oracle has one body chunk"
    );
    let event_body_path = format!(
        ".keelume/content-v1/{}/00000000000000000000.raw",
        &body_digest[7..],
    );
    let mut payload = payload;
    payload.as_object_mut().unwrap().remove("deltas");
    payload.as_object_mut().unwrap().remove("first_result");
    payload["wire_version"] = json!(1);
    payload["body"] = json!({
        "version":1, "digest":body_digest, "byte_length":body_length,
        "chunk_bytes":chunk_bytes, "chunk_count":chunk_count,
    });
    let model = canonical(&project);
    let semantic = canonical(&json!({
        "algorithm": "keelume-declaration-semantic-v1", "kind": "project", "value": project
    }));
    let binding = canonical(&json!({
        "operation_id": operation_id, "actor_reference": "cli/worker", "provenance": []
    }));
    let content_digest = sha256(&model);
    let semantic_digest = sha256(&semantic);
    let mut artifact_bytes = format!(
        "+++\nschema_version = 1\nprotocol = \"keelume/1\"\ngeneration_id = \"{generation}\"\nproject_init_json = \"{}\"\nkind = \"project\"\nid = \"P\"\ncontent_digest = \"{content_digest}\"\nsemantic_digest = \"{semantic_digest}\"\nmodel_json = \"{}\"\nsemantic_json = \"{}\"\n+++\n\n",
        String::from_utf8(binding).unwrap().replace('"', "\\\""),
        String::from_utf8(model).unwrap().replace('"', "\\\""),
        String::from_utf8(semantic).unwrap().replace('"', "\\\""),
    )
    .into_bytes();
    artifact_bytes.extend_from_slice(b"# CLI\r\n");
    let artifact = json!({
        "protocol": "keelume/1", "generation_id": generation,
        "path": ".keelume/project.md", "raw_digest": sha256(&artifact_bytes),
        "content_digest": content_digest, "semantic_digest": semantic_digest
    });
    let subjects = json!([{"kind": "project", "project_id": "P"}]);
    let draft_digest = sha256(&canonical(&json!({
        "schema_version": 1, "protocol": "keelume/1", "generation_id": generation,
        "digest_kind": "keelume_event_draft_v1", "actor": "cli/worker",
        "action": "keelume.project.initialized.v1", "subjects": subjects,
        "artifacts": [artifact.clone()], "payload": payload
    })));
    let stored_preimage = json!({
        "schema_version": 1, "protocol": "keelume/1", "generation_id": generation,
        "sequence": 1, "previous_digest": null, "operation_id": operation_id,
        "draft_digest": draft_digest, "actor": "cli/worker",
        "action": "keelume.project.initialized.v1", "subjects": subjects,
        "artifacts": [artifact.clone()], "payload": payload,
        "digest_kind": "keelume_stored_event_v1"
    });
    let event_digest = sha256(&canonical(&stored_preimage));
    let mut event = stored_preimage;
    event.as_object_mut().unwrap().remove("digest_kind");
    event["event_digest"] = json!(event_digest);
    let mut ledger_bytes = canonical(&event);
    ledger_bytes.push(b'\n');
    let through = json!({
        "sequence":1, "event_digest":event_digest,
        "encoded_byte_count":ledger_bytes.len(),
    });
    let segment_seal_bytes = canonical(&json!({
        "schema_version":1, "protocol":"keelume/1", "generation_id":generation,
        "prefix":{
            "start":{"ordinal":0,"before":{"sequence":0,"event_digest":null,"encoded_byte_count":0},"previous_seal_digest":null},
            "through":through, "byte_length":ledger_bytes.len(), "bytes_digest":sha256(&ledger_bytes),
        },
    }));
    let segment_head_bytes = canonical(&json!({
        "schema_version":1, "protocol":"keelume/1", "generation_id":generation,
        "active":{"ordinal":1,"before":through,"previous_seal_digest":sha256(&segment_seal_bytes)},
    }));
    ExpectedGenesis {
        artifact_bytes,
        ledger_bytes,
        segment_seal_bytes,
        segment_head_bytes,
        event_body_path,
        event_body_bytes,
        receipt: json!({
            "schema_version": 1, "protocol": "keelume/1", "generation_id": generation,
            "owner": "project_bootstrap", "project_id": "P",
            "artifact": artifact,
            "event": {
                "protocol": "keelume/1", "generation_id": generation,
                "operation_id": operation_id, "sequence": 1,
                "draft_digest": draft_digest, "event_digest": event_digest
            },
            "commitment_root": commitment_root
        }),
    }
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

#[test]
fn public_cli_genesis_bytes_match_independent_oracle() {
    let root = repository();
    let expected = expected_genesis();
    let raw = request();
    let bytes = serde_json::to_vec(&raw).unwrap();
    let envelope = json!({
        "schema_version": 1, "ok": true,
        "command": {"group": "init", "action": "project"},
        "data": expected.receipt
    });
    let initial = run_output(root.path(), "init", "project", Some(&bytes));
    assert_response(&initial, 0, &envelope);
    assert_eq!(
        fs::read(root.path().join(".keelume/project.md")).unwrap(),
        expected.artifact_bytes
    );
    assert_eq!(
        fs::read(
            root.path()
                .join(".keelume/segments-v1/00000000000000000000.jsonl")
        )
        .unwrap(),
        expected.ledger_bytes
    );
    assert_eq!(
        fs::read(
            root.path()
                .join(".keelume/segments-v1/00000000000000000000.seal.json")
        )
        .unwrap(),
        expected.segment_seal_bytes
    );
    assert_eq!(
        fs::read(root.path().join(".keelume/segments-v1/head.json")).unwrap(),
        expected.segment_head_bytes
    );
    assert!(
        fs::read(
            root.path()
                .join(".keelume/segments-v1/00000000000000000001.jsonl")
        )
        .unwrap()
        .is_empty()
    );
    assert!(!root.path().join(".keelume/events.jsonl").exists());
    assert_eq!(
        fs::read(root.path().join(&expected.event_body_path)).unwrap(),
        expected.event_body_bytes,
        "the independent wire ContentRef names the complete canonical body",
    );
    let before = tree(root.path());
    let retry = run_output(root.path(), "init", "project", Some(&bytes));
    assert_response(&retry, 0, &envelope);
    assert_eq!(
        tree(root.path()),
        before,
        "Exact retains original bytes and receipt"
    );

    let mut changed = raw.clone();
    changed["actor_reference"] = json!("cli/other");
    let conflict = run_output(
        root.path(),
        "init",
        "project",
        Some(&serde_json::to_vec(&changed).unwrap()),
    );
    let mut diagnostic = app_diagnostic(
        "engine",
        "operation_conflict",
        "operation_id is not bound to this exact Project genesis request",
    );
    diagnostic["stage"] = json!("project_bootstrap");
    diagnostic["operation"] = raw["operation_id"].clone();
    assert_response(
        &conflict,
        6,
        &failure_envelope(Some("init"), Some("project"), diagnostic),
    );
    assert_eq!(
        tree(root.path()),
        before,
        "Conflict must not rewrite the original"
    );
    let retry = run_output(root.path(), "init", "project", Some(&bytes));
    assert_response(&retry, 0, &envelope);
    assert_eq!(tree(root.path()), before);
}

fn ng002_cli_data(root: &Path, group: &str, action: &str, input: Option<&Value>) -> Value {
    let bytes = input.map(canonical);
    let output = run_output(root, group, action, bytes.as_deref());
    let value: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(output.stderr.is_empty(), "{group} {action}: {output:?}");
    assert!(output.status.success(), "{group} {action}: {value}");
    assert_eq!(value["ok"], true);
    assert_eq!(value["command"], json!({"group":group,"action":action}));
    cli_fixture_data(group, action, value["data"].clone())
}

#[test]
fn ng002_cli_public_validate_to_review_readiness_and_original_history() {
    let repository = repository();
    let root = repository.path();
    let authority = root.join(".keelume");
    let init = ng002_cli_data(root, "init", "project", Some(&request()));
    for args in [
        vec!["add", ".keelume"],
        vec![
            "-c",
            "user.name=NG CLI",
            "-c",
            "user.email=ng-cli@example.invalid",
            "commit",
            "-q",
            "-m",
            "Save genuine current genesis",
        ],
    ] {
        let output = Command::new("git")
            .current_dir(root)
            .args(args)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
    }
    let next = std::cell::Cell::new(1_u64);
    let operation = || {
        let value = next.get();
        next.set(value + 1);
        sha256(format!("ng002-current-public-{value}").as_bytes())
    };
    let clauses = [
        (
            "observable_success",
            "Current Review reaches durable readiness",
        ),
        (
            "non_goals",
            "No Plan approval, WorkPackage or Attempt workflow",
        ),
        ("constraints", "Use public validate bindings"),
        (
            "assumptions",
            "The original saved Git genesis remains available",
        ),
        (
            "unacceptable_failures",
            "Never invent approval or a replacement receipt",
        ),
    ];
    let exit = "Every required current Review packet is durably satisfied";
    let mut sources = vec![
        json!({"kind":"goal"}),
        json!({"kind":"requirement","requirement_id":"R"}),
        json!({"kind":"milestone_outcome","milestone_id":"M"}),
        json!({"kind":"milestone_exit","milestone_id":"M","text_digest":sha256(&canonical(&json!(exit)))}),
    ];
    sources.extend(clauses.iter().map(|(section, text)| {
        json!({"kind":"text","section":section,"text_digest":sha256(&canonical(&json!(text)))})
    }));
    let mut candidate = json!({
        "schema_version":1,"id":"P","project_id":"P","revision":1,"state":"draft",
        "goal":"Deliver the current Plan and Review public flow",
        "observable_success":[],"non_goals":[],"constraints":[],"assumptions":[],
        "unacceptable_failures":[],
        "requirements":[{"id":"R","title":"Complete current Review","kind":"behavior","owner_work_package_id":"T"}],
        "milestones":[{"id":"M","title":"Review","outcome":"Current Review is durable",
            "exit_conditions":[exit],"work_package_ids":["T"]}],
        "execution_dependencies":[],"selected_frontier":["T"],"sources":[],
        "responsibility_contract":{"version":2,"guarantee_uses":[],"source_document_roles":[],"definitions":[{
            "id":"delivery","source_refs":sources,"owner_work_package_id":"T",
            "required_support":{"kind":"all_work_packages"}
        }]}
    });
    for (section, text) in clauses {
        candidate[section] = json!([text]);
    }
    let mut originals = Vec::new();
    for (revision, state, group, action, route) in [
        (1, "draft", "draft", "plan-save", "plan_save_draft"),
        (2, "frozen", "plan", "freeze", "plan_freeze"),
    ] {
        let current = ng002_cli_data(root, "validate", "project", None);
        for field in [
            "generation_id",
            "project_id",
            "planning_root",
            "review_state_root",
            "workspace_binding_digest",
        ] {
            assert!(current[field].is_string(), "{field}: {current}");
        }
        assert_eq!(current["write_authorized"], false);
        candidate["revision"] = json!(revision);
        candidate["state"] = json!(state);
        let input = json!({
            "protocol":"keelume/1","schema_version":2,
            "generation_id":current["generation_id"],"project_id":current["project_id"],
            "operation_epoch":current["operation_epoch"],"operation_id":operation(),"route":route,
            "actor_reference":"plan-courier","author_reference":"plan-author",
            "confirmation":{"actor_reference":"plan-courier","statement":"Publish the complete fixture candidate"},
            "expected_planning_root":current["planning_root"],
            "workspace_binding_digest":current["workspace_binding_digest"],
            "previous":if revision == 1 {Value::Null} else {json!({"plan_id":"P","revision":1})},
            "candidate":candidate,"markdown_body":"# Public CLI current Plan\n",
            "additional_contributions":[]
        });
        let committed = ng002_cli_data(root, group, action, Some(&input));
        assert_eq!(committed["commit"], "committed");
        originals.push((input, committed["receipt"].clone()));
    }
    let operation_epoch = originals.last().unwrap().0["operation_epoch"].clone();
    let selector = json!({
        "protocol":"keelume/1","schema_version":1,
        "generation_id":init["generation_id"],"project_id":"P",
        "candidate_ref":{"plan_id":"P","revision":2}
    });
    let read = ng002_cli_data(root, "plan", "review-packet", Some(&selector));
    let packet_roots = read["packets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|facts| facts["packet"]["packet_root"].clone())
        .collect::<Vec<_>>();
    assert!(!packet_roots.is_empty());
    for packet_root in &packet_roots {
        let read = ng002_cli_data(root, "plan", "review-packet", Some(&selector));
        let packet = &read["packets"]
            .as_array()
            .unwrap()
            .iter()
            .find(|facts| &facts["packet"]["packet_root"] == packet_root)
            .unwrap()["packet"];
        let input = json!({
            "protocol":"keelume/1","schema_version":3,
            "generation_id":init["generation_id"],"project_id":"P",
            "request":{
                "operation_epoch":operation_epoch,
                "operation_id":operation(),"route":"plan_review_record",
                "candidate_ref":selector["candidate_ref"],"packet_root":packet_root,
                "slot":packet["slot"],
                "reviewer_reference":format!("reviewer-{}-{}",
                    packet["slot"]["lens"].as_str().unwrap(),
                    packet["slot"]["role"].as_str().unwrap()),
                "courier_reference":"review-courier","verdict":"pass",
                "summary":"Independently consider the complete assigned obligations",
                "passed_obligations":packet["obligations"].as_array().unwrap().iter().map(|row| {
                    json!({"obligation_key":row["key"],"obligation_root":row["obligation_root"]})
                }).collect::<Vec<_>>(),
                "findings":[],"predecessor_dispositions":[],"supporting_context":[]
            },
            "bindings":{
                "workspace_binding_digest":null,"candidate_root":null,"participant_basis_root":null,
                "review_coverage_root":null,"expected_planning_root":null,
                "expected_review_state_root":null,"predecessor_batch_root":null
            }
        });
        let before = tree(&authority);
        let prepared = ng002_cli_data(root, "plan", "submission-prepare", Some(&input));
        assert_eq!(prepared["schema_version"], 3);
        assert_eq!(prepared["write_authorized"], false);
        assert_eq!(tree(&authority), before);
        let committed = ng002_cli_data(
            root,
            "plan",
            "review-record",
            Some(&prepared["request_template"]),
        );
        assert_eq!(committed["commit"], "committed");
        originals.push((
            prepared["request_template"].clone(),
            committed["receipt"].clone(),
        ));
    }
    let ready = ng002_cli_data(root, "plan", "readiness", Some(&selector));
    assert_eq!(ready["readiness"]["ready"], true);
    assert_eq!(ready["write_authorized"], false);
    assert_eq!(
        ng002_cli_data(root, "validate", "project", None)["valid"],
        true
    );
    for (original, receipt) in &originals {
        let before = tree(&authority);
        let queried = ng002_cli_data(root, "query", "operation", Some(original));
        assert_eq!(queried["outcome"], "exact");
        assert_eq!(&queried["receipt"], receipt);
        assert_eq!(tree(&authority), before);
    }
    let (last, receipt) = originals.last().unwrap();
    let mut retry = last.clone();
    retry["courier_reference"] = json!("later-courier");
    let before = tree(&authority);
    let exact = ng002_cli_data(root, "plan", "review-record", Some(&retry));
    assert_eq!(&exact["receipt"], receipt);
    assert_eq!(exact["publication"], json!({"status":"historical"}));
    assert_eq!(tree(&authority), before);
    let mut history = json!({
        "protocol":"keelume/1","schema_version":1,
        "generation_id":init["generation_id"],"project_id":"P","kind":"plan",
        "limit":1,"continuation":null
    });
    let mut rows = Vec::new();
    loop {
        let page = ng002_cli_data(root, "query", "history", Some(&history));
        assert_eq!(page["items"].as_array().unwrap().len(), 1);
        rows.extend(page["items"].as_array().unwrap().iter().cloned());
        if page["continuation"].is_null() {
            break;
        }
        history["continuation"] = page["continuation"].clone();
    }
    assert_eq!(rows.len(), 2 + packet_roots.len());
    assert_eq!(rows[0]["route"], "plan_save_draft");
    assert_eq!(rows[1]["route"], "plan_freeze");
    assert_eq!(&cli_history_receipt(rows.last().unwrap()), receipt);
    assert_eq!(tree(&authority), before);
}

#[test]
fn public_cli_supported_request_errors_preserve_transport_and_tree() {
    let root = repository();
    let raw = request();
    let mut trailing = canonical(&raw);
    trailing.extend_from_slice(b" false");
    let mut unknown = raw.clone();
    unknown["unexpected"] = json!(true);
    let mut protocol = raw.clone();
    protocol["protocol"] = json!("keelume-ng/2");
    let mut generation = raw.clone();
    generation["generation_id"] = json!(format!("sha256:{}", "2".repeat(64)));
    let mut missing_generation = raw.clone();
    missing_generation
        .as_object_mut()
        .unwrap()
        .remove("generation_id");
    let mut epoch = raw.clone();
    epoch["operation_epoch"] = json!(1);
    let mut missing_epoch = raw.clone();
    missing_epoch
        .as_object_mut()
        .unwrap()
        .remove("operation_epoch");
    let legacy = json!({
        "schema_version": 1,
        "actor": {"session_id": "legacy-session", "agent_id": null},
        "operation_id": raw["operation_id"], "project": raw["project"],
        "markdown_body": raw["markdown_body"]
    });
    let cases = [
        ("malformed", b"{".to_vec(), None),
        ("trailing_json", trailing, None),
        ("wrong_shape", b"[]".to_vec(), None),
        ("unknown_field", canonical(&unknown), None),
        ("legacy_wire", canonical(&legacy), None),
        ("missing_generation", canonical(&missing_generation), None),
        ("missing_epoch", canonical(&missing_epoch), None),
        (
            "wrong_protocol",
            canonical(&protocol),
            Some("bootstrap requires schema_version 2 and keelume/1"),
        ),
        (
            "non_null_generation",
            canonical(&generation),
            Some("bootstrap generation_id must be explicitly null"),
        ),
        (
            "non_null_epoch",
            canonical(&epoch),
            Some("bootstrap operation_epoch must be explicitly null"),
        ),
    ];
    let before = tree(root.path());
    for (group, action) in [("init", "project"), ("query", "operation")] {
        for (case, bytes, exact_detail) in &cases {
            let output = run_output(root.path(), group, action, Some(bytes));
            let result: Value = serde_json::from_slice(&output.stdout).unwrap();
            let detail = result["error"]["detail"].as_str().unwrap();
            assert!(!detail.is_empty(), "{case}: {result}");
            if let Some(expected) = exact_detail {
                assert_eq!(detail, *expected, "{case}");
            }
            // Parser wording is not pinned, but its full diagnostic shape,
            // exit status, framing and every filesystem effect are checked.
            assert_response(
                &output,
                2,
                &failure_envelope(
                    Some(group),
                    Some(action),
                    app_diagnostic("cli", "invalid_request", detail),
                ),
            );
            assert_eq!(tree(root.path()), before, "{group} {action}: {case}");
        }
        let missing = run_output(root.path(), group, action, None);
        assert_response(
            &missing,
            2,
            &failure_envelope(
                Some(group),
                Some(action),
                json!({
                    "source": "cli", "code": "missing_request", "object": null,
                    "detail": "--request is required"
                }),
            ),
        );
        assert_eq!(
            tree(root.path()),
            before,
            "{group} {action}: missing request"
        );
    }
    for (project, implementation, flag) in [
        (Path::new("relative-root"), root.path(), "--project-root"),
        (
            root.path(),
            Path::new("relative-root"),
            "--implementation-root",
        ),
    ] {
        // Keep even a regressed relative-root resolution inside the fixture.
        let output = Command::new(env!("CARGO_BIN_EXE_keelume"))
            .current_dir(root.path())
            .args(["--json", "--project-root"])
            .arg(project)
            .arg("--implementation-root")
            .arg(implementation)
            .args(["init", "project"])
            .output()
            .unwrap();
        assert_response(
            &output,
            2,
            &failure_envelope(
                None,
                None,
                json!({
                    "source": "cli", "code": "non_absolute_root", "object": null,
                    "detail": format!("{flag} must be absolute")
                }),
            ),
        );
        assert_eq!(tree(root.path()), before, "{flag}");
    }
    assert!(!root.path().join(".keelume").exists());
}

#[test]
fn public_cli_complete_corrupt_event_is_not_tail_repairable() {
    let root = repository();
    let bytes = serde_json::to_vec(&request()).unwrap();
    let (ok, original) = run(root.path(), "init", "project", Some(&bytes));
    assert!(ok, "{original}");
    let ledger_path = current_active_segment_path(root.path());
    assert!(fs::read(&ledger_path).unwrap().is_empty());
    // Genesis is sealed after its first materialization. Put a complete but
    // digest-invalid event in the actual current tail, rather than altering
    // history that a valid current base deliberately need not replay.
    let mut event: Value = serde_json::from_slice(
        &fs::read(
            root.path()
                .join(".keelume/segments-v1/00000000000000000000.jsonl"),
        )
        .unwrap(),
    )
    .unwrap();
    event["sequence"] = json!(2);
    event["previous_digest"] = original["data"]["event"]["event_digest"].clone();
    let mut corrupted = canonical(&event);
    corrupted.push(b'\n');
    let original_len = corrupted.len();
    let marker = b"\"event_digest\":\"sha256:";
    let position = corrupted
        .windows(marker.len())
        .position(|bytes| bytes == marker)
        .unwrap()
        + marker.len();
    corrupted[position] = if corrupted[position] == b'0' {
        b'1'
    } else {
        b'0'
    };
    assert_eq!(corrupted.len(), original_len);
    assert_eq!(corrupted.last(), Some(&b'\n'));
    let _: Value = serde_json::from_slice(&corrupted).unwrap();
    fs::write(&ledger_path, &corrupted).unwrap();
    let before = tree(root.path());
    for (group, action, input) in [
        ("status", "project", None),
        ("doctor", "tail", None),
        ("recover", "tail-plan", None),
        ("query", "operation", Some(bytes.as_slice())),
    ] {
        let output = run_output(root.path(), group, action, input);
        let result: Value = serde_json::from_slice(&output.stdout).unwrap();
        let detail = result["error"]["detail"].as_str().unwrap();
        assert!(detail.contains("digest"), "{group} {action}: {result}");
        // A complete digest-invalid current event requires recovery, never
        // tail truncation. The current provider does not attach a legacy
        // full-replay offset to this diagnostic.
        let mut diagnostic = app_diagnostic("store", "recovery_required", detail);
        diagnostic["object"] = json!({"path": null, "offset": null});
        assert_response(
            &output,
            4,
            &failure_envelope(Some(group), Some(action), diagnostic),
        );
        assert_eq!(
            tree(root.path()),
            before,
            "{group} {action}: no repair or cache publication"
        );
    }
    assert_eq!(fs::read(&ledger_path).unwrap(), corrupted);
}

#[test]
fn public_cli_compiled_binary_runs_with_git_only_path() {
    let root = repository();
    let inherited_path = std::env::var_os("PATH").expect("fixture requires Git on PATH");
    let git = std::env::split_paths(&inherited_path)
        .map(|directory| directory.join("git"))
        .find(|path| {
            fs::metadata(path)
                .is_ok_and(|metadata| metadata.is_file() && metadata.mode() & 0o111 != 0)
        })
        .expect("fixture requires an executable Git");
    let isolated_bin = tempfile::tempdir().unwrap();
    std::os::unix::fs::symlink(
        fs::canonicalize(git).unwrap(),
        isolated_bin.path().join("git"),
    )
    .unwrap();
    let entries = fs::read_dir(isolated_bin.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect::<Vec<_>>();
    assert_eq!(entries, [std::ffi::OsString::from("git")]);
    let git_probe = Command::new(isolated_bin.path().join("git"))
        .env("PATH", isolated_bin.path())
        .arg("--version")
        .output()
        .unwrap();
    assert!(git_probe.status.success(), "{:?}", git_probe);
    assert!(git_probe.stdout.starts_with(b"git version "));
    assert!(!root.path().join("Cargo.toml").exists());
    assert!(!root.path().join("tools").exists());

    let expected = expected_genesis();
    let bytes = serde_json::to_vec(&request()).unwrap();
    let invoke = |group, action, input: Option<&[u8]>| {
        let mut command = cli_command(root.path(), group, action);
        command
            .current_dir(root.path())
            .env("PATH", isolated_bin.path());
        capture_cli(command, input)
    };
    let init = invoke("init", "project", Some(&bytes));
    assert_response(
        &init,
        0,
        &json!({
            "schema_version": 1, "ok": true,
            "command": {"group": "init", "action": "project"},
            "data": expected.receipt
        }),
    );
    let before = tree(root.path());
    for (group, action, input) in [
        ("status", "project", None),
        ("query", "operation", Some(bytes.as_slice())),
    ] {
        let output = invoke(group, action, input);
        let result: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(result["schema_version"], 1);
        assert_eq!(result["ok"], true);
        assert_eq!(result["command"], json!({"group": group, "action": action}));
        assert_eq!(result["data"]["receipt"], expected.receipt);
        assert_eq!(
            result["data"]["generation_id"],
            expected.receipt["generation_id"]
        );
        assert_eq!(result["data"]["write_authorized"], false);
        if group == "query" {
            assert_eq!(result["data"]["outcome"], "exact");
        }
        assert_response(&output, 0, &result);
        assert_eq!(tree(root.path()), before, "{group} {action} is read-only");
    }
    assert_eq!(std::env::var_os("PATH").as_ref(), Some(&inherited_path));
}

#[test]
fn version_identifies_the_binary_outside_a_project() {
    let directory = tempfile::tempdir().unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_keelume"))
        .args(["--json", "--version"])
        .current_dir(directory.path())
        .output()
        .unwrap();
    assert!(output.status.success());
    let value: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["data"]["product"], "keelume");
    assert_eq!(value["data"]["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(
        value["data"]["source_commit"],
        json!(option_env!("KEELUME_RELEASE_COMMIT"))
    );
    assert!(fs::read_dir(directory.path()).unwrap().next().is_none());
}

#[test]
fn public_cli_genesis_status_exact_query_and_conflict() {
    let root = repository();
    let raw = request();
    let input = serde_json::to_vec(&raw).unwrap();
    let bytes = input.as_slice();

    // Check the pre-genesis boundary with a legacy directory and a retained note.
    let legacy = root.path().join(".cpb");
    fs::create_dir(&legacy).unwrap();
    fs::write(legacy.join("retained.txt"), b"fixture before handoff\n").unwrap();
    let before = tree(root.path());
    let (ok, refused) = run(root.path(), "init", "project", Some(bytes));
    assert!(!ok, "{refused}");
    assert_eq!(refused["error"]["code"], "already_initialized_differently");
    assert_eq!(tree(root.path()), before);

    let storage = tempfile::tempdir().unwrap();
    let parked = storage.path().join(".cpb");
    fs::rename(&legacy, &parked).unwrap();
    let without_legacy = tree(root.path());
    let (ok, absent) = run(root.path(), "status", "project", None);
    assert!(!ok, "{absent}");
    assert_eq!(absent["error"]["code"], "not_initialized");
    assert_eq!(tree(root.path()), without_legacy);

    // Returning the directory before genesis restores the original project tree.
    fs::rename(&parked, &legacy).unwrap();
    assert_eq!(tree(root.path()), before);
    fs::rename(&legacy, &parked).unwrap();
    let parked_before_init = tree(&parked);
    let (ok, first) = run(root.path(), "init", "project", Some(bytes));
    assert!(ok, "{first}");
    assert_eq!(first["data"]["event"]["sequence"], 1);
    let (ok, retry) = run(root.path(), "init", "project", Some(bytes));
    assert!(ok, "{retry}");
    assert_eq!(retry["data"], first["data"]);
    let ledger = current_segment_snapshot(root.path());
    let (ok, status) = run(root.path(), "status", "project", None);
    assert!(ok, "{status}");
    assert_eq!(
        status["data"]["generation_id"],
        first["data"]["generation_id"]
    );
    assert_eq!(status["data"]["write_authorized"], false);
    let (ok, query) = run(root.path(), "query", "operation", Some(bytes));
    assert!(ok, "{query}");
    assert_eq!(query["data"]["outcome"], "exact");
    assert_eq!(query["data"]["receipt"], first["data"]);
    // The live owner aliases read this actual eight-owner genesis, without a
    // legacy fallback, a workspace qualification or any runtime publication.
    for (kind, selector, id, missing) in [
        ("attempt", "attempt_id", "A1", "unknown_attempt"),
        ("finding", "finding_id", "F1", "unknown_finding"),
    ] {
        let mut current = json!({"protocol":"keelume/1","schema_version":1,
            "generation_id":first["data"]["generation_id"],"project_id":"PROJECT"});
        current["project_id"] = raw["project"]["id"].clone();
        current[selector] = json!(id);
        let (ok, absent) = run(
            root.path(),
            kind,
            "current",
            Some(&serde_json::to_vec(&current).unwrap()),
        );
        assert!(!ok, "{absent}");
        assert_eq!(absent["error"]["code"], missing);
        current["extra"] = Value::Null;
        let (ok, extra) = run(
            root.path(),
            kind,
            "current",
            Some(&serde_json::to_vec(&current).unwrap()),
        );
        assert!(!ok, "{extra}");
        assert_eq!(extra["error"]["code"], "invalid_request");
        let mut history = json!({"protocol":"keelume/1","schema_version":1,
            "generation_id":first["data"]["generation_id"],"project_id":raw["project"]["id"],
            "kind":kind,"limit":1,"continuation":null});
        let (ok, page) = run(
            root.path(),
            kind,
            "history",
            Some(&serde_json::to_vec(&history).unwrap()),
        );
        assert!(ok, "{page}");
        assert_eq!(page["data"]["items"], json!([]));
        assert_eq!(page["data"]["continuation"], Value::Null);
        assert_eq!(page["data"]["write_authorized"], false);
        history["kind"] = json!("work_package");
        let (ok, wrong_owner) = run(
            root.path(),
            kind,
            "history",
            Some(&serde_json::to_vec(&history).unwrap()),
        );
        assert!(!ok, "{wrong_owner}");
        assert_eq!(wrong_owner["error"]["code"], "invalid_request");
    }
    let mut changed = raw;
    changed["actor_reference"] = json!("cli/other");
    let (ok, conflict) = run(
        root.path(),
        "query",
        "operation",
        Some(&serde_json::to_vec(&changed).unwrap()),
    );
    assert!(ok, "{conflict}");
    assert_eq!(conflict["data"]["outcome"], "conflict");
    assert_eq!(current_segment_snapshot(root.path()), ledger);
    assert_eq!(tree(&parked), parked_before_init);
}

#[test]
fn public_cli_rejects_duplicate_nested_keys_and_retired_owner_before_creation() {
    let root = repository();
    let raw = serde_json::to_string(&request()).unwrap();
    let duplicate = raw.replacen("\"name\":", "\"name\":\"duplicate\",\"name\":", 1);
    let (ok, failure) = run(root.path(), "init", "project", Some(duplicate.as_bytes()));
    assert!(!ok, "{failure}");
    assert_eq!(failure["error"]["code"], "invalid_request");
    for (group, action) in [
        ("draft", "plan-save"),
        ("plan", "freeze"),
        ("plan", "review-record"),
        ("plan", "review-correct"),
        ("plan", "submission-prepare"),
        ("plan", "readiness"),
        ("work-package", "review-record"),
        ("context", "review-handoff"),
        ("query", "history"),
        ("attempt", "start"),
        ("attempt", "checkpoint"),
        ("attempt", "continue"),
        ("attempt", "continuation-prepare"),
        ("attempt", "submit"),
        ("attempt", "abort"),
        ("attempt", "recover"),
        ("attempt", "current"),
        ("attempt", "history"),
        ("context", "capsule"),
        ("context", "section"),
        ("finding", "record"),
        ("finding", "link-corrective"),
        ("finding", "resolve"),
        ("finding", "disposition"),
        ("finding", "query"),
        ("finding", "close-by-human"),
        ("finding", "reopen-by-human"),
        ("finding", "current"),
        ("finding", "history"),
        ("workspace", "issue-lease"),
        ("workspace", "edit"),
    ] {
        let (ok, result) = run(root.path(), group, action, Some(b"{}"));
        assert!(!ok, "{group} {action}: {result}");
        assert_ne!(result["error"]["code"], "not_yet_migrated", "{result}");
        assert!(!root.path().join(".keelume").exists());
    }
    for (group, action, code) in [
        ("attempt", "review", "corrupt_attempt_event"),
        ("attempt", "resume", "corrupt_attempt_event"),
        ("release", "reconcile", "invalid_event"),
    ] {
        let (ok, result) = run(root.path(), group, action, Some(b"{}"));
        assert!(!ok, "{group} {action}: {result}");
        assert_eq!(result["error"]["code"], code, "{result}");
        assert!(!root.path().join(".keelume").exists());
    }
}

#[test]
fn retired_cli_actions_reject_before_opening_request_or_project() {
    let private = tempfile::tempdir().unwrap();
    let root = private.path().join("missing-project");
    let missing_request = private.path().join("missing-request.json");
    for (group, action) in [
        ("attempt", "participant-statement"),
        ("attempt", "recovery-plan"),
        ("draft", "survey-save"),
        ("plan", "participant-statement"),
        ("query", "frontier"),
        ("query", "change-impact"),
        ("query", "ready"),
        ("query", "blocked"),
        ("query", "release"),
        ("query", "why"),
        ("query", "trace"),
        ("finding", "eligibility"),
        ("finding", "reopen"),
        ("work-package", "frontier"),
        ("hook", "revoke"),
        ("context", "source-reference"),
    ] {
        let output = cli_command(&root, group, action)
            .arg("--request")
            .arg(&missing_request)
            .output()
            .unwrap();
        let result: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(output.status.code(), Some(2), "{group} {action}: {result}");
        assert_eq!(result["error"]["code"], "not_yet_migrated", "{result}");
    }
    assert!(!root.exists());
}

#[test]
fn public_cli_recovery_preserves_original_receipt_and_rejects_stale_or_wrong_generation() {
    let root = repository();
    let raw = serde_json::to_vec(&request()).unwrap();
    let (ok, init) = run(root.path(), "init", "project", Some(&raw));
    assert!(ok, "{init}");
    let generation = init["data"]["generation_id"].clone();
    let authority = root.path().join(".keelume");
    let ledger_path = current_active_segment_path(root.path());
    let canonical = fs::read(&ledger_path).unwrap();
    let project = fs::read(authority.join("project.md")).unwrap();

    fs::write(
        authority.join(".runtime/operations-v3/manifest.json"),
        b"corrupt locator",
    )
    .unwrap();
    let before = tree(&authority);
    let (ok, inspection) = run(root.path(), "doctor", "tail", None);
    assert!(ok, "{inspection}");
    assert_eq!(inspection["data"]["generation_id"], generation);
    assert_eq!(inspection["data"]["locator"]["state"], "recovery_required");
    assert_eq!(
        inspection["data"]["recoverable_action"],
        "recover cache-rebuild"
    );
    assert_eq!(tree(&authority), before, "doctor is read-only");
    let proposal = &inspection["data"]["cache_rebuild_proposal"];
    assert_eq!(proposal["kind"], "cache_rebuild_proposal");
    assert_eq!(proposal["executed"], false);
    let mut cache = proposal["request"].clone();
    assert!(cache["confirmation"].is_null());
    // The caller's real confirmation is the only field this consumer fills.
    cache["confirmation"] = json!("rebuild_cache");
    for (field, value, expected) in [
        (
            "generation_id",
            json!(format!("sha256:{}", "f".repeat(64))),
            "generation_mismatch",
        ),
        ("expected_last_sequence", json!(99), "stale_snapshot"),
        ("confirmation", json!("wrong"), "confirmation_mismatch"),
    ] {
        let mut invalid = cache.clone();
        invalid[field] = value;
        let (ok, failure) = run(
            root.path(),
            "recover",
            "cache-rebuild",
            Some(&serde_json::to_vec(&invalid).unwrap()),
        );
        assert!(!ok, "{failure}");
        assert_eq!(failure["error"]["code"], expected, "{failure}");
        assert_eq!(tree(&authority), before);
    }
    let mut missing = cache.clone();
    missing
        .as_object_mut()
        .unwrap()
        .remove("expected_last_digest");
    let (ok, failure) = run(
        root.path(),
        "recover",
        "cache-rebuild",
        Some(&serde_json::to_vec(&missing).unwrap()),
    );
    assert!(!ok, "{failure}");
    assert_eq!(failure["error"]["code"], "invalid_request");
    assert_eq!(tree(&authority), before);
    let (ok, rebuilt) = run(
        root.path(),
        "recover",
        "cache-rebuild",
        Some(&serde_json::to_vec(&cache).unwrap()),
    );
    assert!(ok, "{rebuilt}");
    assert_eq!(rebuilt["data"]["generation_id"], generation);
    assert_eq!(rebuilt["data"]["locator"], "rebuilt");
    assert_eq!(fs::read(&ledger_path).unwrap(), canonical);
    assert_eq!(fs::read(authority.join("project.md")).unwrap(), project);
    assert!(!authority.join(".runtime/codex/lease.json").exists());

    let mut damaged = canonical.clone();
    damaged.extend_from_slice(b"{\"partial\":");
    fs::write(&ledger_path, &damaged).unwrap();
    let before = tree(&authority);
    let (ok, inspection) = run(root.path(), "doctor", "tail", None);
    assert!(ok, "{inspection}");
    let (ok, planned) = run(root.path(), "recover", "tail-plan", None);
    assert!(ok, "{planned}");
    assert!(inspection["data"]["cache_rebuild_proposal"].is_null());
    let mut plan = inspection["data"]["tail_repair_plan"].clone();
    plan["protocol"] = json!("keelume/1");
    assert_eq!(planned["data"], plan);
    assert_eq!(plan["generation_id"], generation);
    assert_eq!(
        tree(&authority),
        before,
        "both planning routes are read-only"
    );
    plan["confirmation"] = json!(format!(
        "apply_tail_repair:{}",
        plan["plan_digest"].as_str().unwrap()
    ));
    let mut wrong_generation = plan.clone();
    wrong_generation["generation_id"] = json!(format!("sha256:{}", "f".repeat(64)));
    let (ok, failure) = run(
        root.path(),
        "recover",
        "tail-apply",
        Some(&serde_json::to_vec(&wrong_generation).unwrap()),
    );
    assert!(!ok, "{failure}");
    assert_eq!(failure["error"]["code"], "generation_mismatch");
    assert_eq!(tree(&authority), before);

    let mut wrong_confirmation = plan.clone();
    wrong_confirmation["confirmation"] = json!("apply_tail_repair:wrong");
    let output = run_output(
        root.path(),
        "recover",
        "tail-apply",
        Some(&serde_json::to_vec(&wrong_confirmation).unwrap()),
    );
    assert_response(
        &output,
        2,
        &failure_envelope(
            Some("recover"),
            Some("tail-apply"),
            app_diagnostic(
                "cli",
                "confirmation_mismatch",
                "tail repair confirmation does not bind the plan digest",
            ),
        ),
    );
    assert_eq!(tree(&authority), before, "wrong confirmation is read-only");

    let mut newer_damage = damaged.clone();
    newer_damage.push(b' ');
    fs::write(&ledger_path, &newer_damage).unwrap();
    let newer = tree(&authority);
    let input = serde_json::to_vec(&plan).unwrap();
    let (ok, stale) = run(root.path(), "recover", "tail-apply", Some(&input));
    assert!(!ok, "{stale}");
    assert_eq!(stale["error"]["code"], "stale_recovery_plan", "{stale}");
    assert_eq!(tree(&authority), newer);
    fs::write(&ledger_path, damaged).unwrap();
    let restored = tree(&authority);
    let (ok, stale) = run(root.path(), "recover", "tail-apply", Some(&input));
    assert!(!ok, "{stale}");
    assert_eq!(stale["error"]["code"], "stale_recovery_plan", "{stale}");
    assert_eq!(tree(&authority), restored);
    let (ok, refreshed) = run(root.path(), "recover", "tail-plan", None);
    assert!(ok, "{refreshed}");
    assert_ne!(
        refreshed["data"]["active_source_digest"],
        plan["active_source_digest"]
    );
    plan = refreshed["data"].clone();
    plan["confirmation"] = json!(format!(
        "apply_tail_repair:{}",
        plan["plan_digest"].as_str().unwrap()
    ));
    let input = serde_json::to_vec(&plan).unwrap();
    for expected in ["applied", "already_applied"] {
        let (ok, result) = run(root.path(), "recover", "tail-apply", Some(&input));
        assert!(ok, "{result}");
        assert_eq!(result["data"]["outcome"], expected);
        assert_eq!(result["data"]["plan_digest"], plan["plan_digest"]);
        assert_eq!(result["data"]["generation_id"], generation);
        assert_eq!(fs::read(&ledger_path).unwrap(), canonical);
    }
    let before = tree(&authority);
    let (ok, query) = run(root.path(), "query", "operation", Some(&raw));
    assert!(ok, "{query}");
    assert_eq!(query["data"]["outcome"], "exact");
    assert_eq!(query["data"]["receipt"], init["data"]);
    assert_eq!(tree(&authority), before);
    assert_eq!(fs::read(authority.join("project.md")).unwrap(), project);
    assert!(!authority.join(".runtime/codex/lease.json").exists());
}

// Physical observation of this small disposable fixture, including rotation controls.
fn current_segment_snapshot(root: &std::path::Path) -> std::collections::BTreeMap<String, Vec<u8>> {
    std::fs::read_dir(root.join(".keelume/segments-v1"))
        .unwrap()
        .map(|entry| {
            let path = entry.unwrap().path();
            (
                path.file_name().unwrap().to_str().unwrap().to_owned(),
                std::fs::read(path).unwrap(),
            )
        })
        .collect()
}

fn current_active_segment_path(root: &std::path::Path) -> std::path::PathBuf {
    let head: serde_json::Value = serde_json::from_slice(
        &std::fs::read(root.join(".keelume/segments-v1/head.json")).unwrap(),
    )
    .unwrap();
    let ordinal = head["active"]["ordinal"].as_u64().unwrap();
    root.join(format!(".keelume/segments-v1/{ordinal:020}.jsonl"))
}

// This driver passes raw author intent only. The producer result is the actual
// writer input; no fixture fills any output binding before the consumer runs.
fn ng007_cli_candidate_request(root: &Path, group: &str, intent: &Value) -> Value {
    let before = tree(&root.join(".keelume"));
    let prepared = ng003_cli_wire_data(root, group, "candidate-prepare", Some(intent));
    assert_eq!(prepared["write_authorized"], false);
    assert_eq!(prepared["canonical_receipt"], false);
    assert_eq!(tree(&root.join(".keelume")), before);
    let request = prepared["request"].clone();
    assert_eq!(request["schema_version"], 2);
    for key in [
        "operation_id",
        "route",
        "actor_reference",
        "author_reference",
        "confirmation",
        "previous",
        "markdown_body",
        "risk",
        "milestone_bindings",
        "evolution",
    ] {
        assert_eq!(request.get(key), intent.get(key), "author field {key}");
    }
    // Independent output oracle, evaluated only after the real producer has
    // returned. It never supplies input hashes or decodes via product policy.
    let mut expected_candidate = intent["candidate"].clone();
    if group == "plan" && intent["schema_version"] == 2 {
        let contract = expected_candidate["responsibility_contract"]
            .as_object_mut()
            .unwrap();
        for collection in ["definitions", "guarantee_uses", "source_document_roles"] {
            let Some(rows) = contract.get_mut(collection).and_then(Value::as_array_mut) else {
                continue;
            };
            for row in rows.iter_mut() {
                let refs = row["source_refs"].as_array_mut().unwrap();
                for reference in refs.iter_mut() {
                    if matches!(reference["kind"].as_str(), Some("text" | "milestone_exit")) {
                        assert!(reference.get("text_digest").is_none());
                        let raw = reference.as_object_mut().unwrap().remove("text").unwrap();
                        reference["text_digest"] = json!(sha256(&canonical(&raw)));
                    }
                }
                if collection != "definitions" {
                    refs.sort_by_cached_key(canonical);
                }
            }
            if collection == "guarantee_uses" {
                rows.sort_by_cached_key(canonical);
            }
            if collection == "source_document_roles" {
                rows.sort_by_cached_key(|row| canonical(&row["source"]));
            }
        }
    }
    assert_eq!(
        request["candidate"], expected_candidate,
        "only raw source representation and required set order change"
    );
    let plan_target = if group == "plan" {
        let mut preimage = json!({"algorithm":"keelume.plan.candidate-content.v1", "protocol":"keelume/1",
            "generation_id":request["generation_id"],"project_id":request["project_id"],
            "candidate":request["candidate"],"markdown_body":request["markdown_body"]});
        if let Some(rows) = request.get("commitment_correspondence") {
            preimage["commitment_correspondence"] = rows.clone();
        }
        Some(json!({"kind":"candidate_content","content_root":sha256(&canonical(&preimage))}))
    } else {
        None
    };
    for (declared, bound) in intent["additional_contributions"]
        .as_array()
        .unwrap()
        .iter()
        .zip(request["additional_contributions"].as_array().unwrap())
    {
        assert_eq!(declared["declared_reference"], bound["declared_reference"]);
        assert_eq!(declared["role"], bound["role"]);
        if let Some(target) = &plan_target {
            assert_eq!(&bound["target"], target);
        }
        assert_eq!(bound["source_operation_id"], intent["operation_id"]);
        assert_eq!(bound["source_operation_epoch"], request["operation_epoch"]);
    }
    assert_eq!(
        request["additional_contributions"]
            .as_array()
            .unwrap()
            .len(),
        intent["additional_contributions"].as_array().unwrap().len()
    );
    request
}

#[test]
fn ng007_cli_raw_plan_intent_revision_uses_real_review_finding_and_original_writer() {
    let repository = repository();
    let root = repository.path();
    let authority = root.join(".keelume");
    let initialized = ng003_cli_wire_data(root, "init", "project", Some(&request()));
    let next = std::cell::Cell::new(0_u64);
    let operation = || {
        next.set(next.get() + 1);
        sha256(format!("ng007-plan-intent-{}", next.get()).as_bytes())
    };
    let clauses = [
        ("observable_success", "Keep \"raw\" \\ intent\r\noriginal 😀"),
        ("non_goals", "No release"),
        ("constraints", "Keep exact originals"),
        ("assumptions", "System Git exists"),
        ("unacceptable_failures", "Never invent author judgment"),
    ];
    let exit = "Save \"Frozen\" \\ correction\r\nverbatim é";
    let second_constraint = "Second independent constraint";
    let mut sources = vec![
        json!({"kind":"goal"}),
        json!({"kind":"requirement","requirement_id":"R"}),
        json!({"kind":"milestone_outcome","milestone_id":"M"}),
        json!({"kind":"text","section":"constraints","text":second_constraint}),
    ];
    sources.extend(
        clauses
            .iter()
            .filter(|(section, _)| *section != "observable_success")
            .map(|(section, text)| json!({"kind":"text","section":section,"text":text})),
    );
    let used_sources = json!([
        {"kind":"text","section":"observable_success","text":clauses[0].1},
        {"kind":"milestone_exit","milestone_id":"M","text":exit}
    ]);
    // Ordinary SourceRef observed_digest is an author's external content claim;
    // the producer must retain it without opening or hashing this locator.
    let document = json!({"kind":"file","locator":"not-acquired/original-◇.md", "observed_digest":format!("sha256:{}", "7".repeat(64))});
    let mut candidate = json!({"schema_version":1,"id":"P","project_id":"P","revision":1,"state":"draft",
    "goal":"Preserve author intent through Frozen correction", "observable_success":[],"non_goals":[],
    "constraints":[],"assumptions":[],"unacceptable_failures":[],
    "requirements":[{"id":"R","title":"Original request","kind":"behavior","owner_work_package_id":"T"}],
    "milestones":[{"id":"M","title":"Correction","outcome":"Exact Frozen correction","exit_conditions":[exit],"work_package_ids":["T"]}],
    "execution_dependencies":[],"selected_frontier":["T"],"sources":[document],
    "responsibility_contract":{"version":2,
        "guarantee_uses":[{"consumer_work_package_id":"T","consumer_definition":"delivery",
            "provider_work_package_id":"T","provider_definition":"clauses","source_refs":used_sources}],
        "source_document_roles":[{"source":document,"purpose":"normative","source_refs":used_sources}],
        "definitions":[
            {"id":"delivery","source_refs":sources,"owner_work_package_id":"T","required_support":{"kind":"all_work_packages"}},
            {"id":"clauses","source_refs":used_sources,"owner_work_package_id":"T","required_support":{"kind":"work_packages","work_package_ids":["T"]}}
        ]}});
    for (section, text) in clauses {
        candidate[section] = json!([text]);
    }
    candidate["constraints"]
        .as_array_mut()
        .unwrap()
        .push(json!(second_constraint));
    let mut intent = json!({"protocol":"keelume/1","schema_version":2,"operation_id":operation(),
        "route":"plan_save_draft","actor_reference":"courier","author_reference":"author",
        "confirmation":{"actor_reference":"courier","statement":"Publish my complete fixture intent"},
        "previous":null,"candidate":candidate,"markdown_body":"# Raw author body\r\nOriginal text — retained.\n",
        "additional_contributions":[{"declared_reference":"coauthor","role":"contributor"}]});
    let initial = ng007_cli_candidate_request(root, "plan", &intent);
    let before = tree(&authority);
    // The full writer and schema-1 preparation retain their complete-ref wire.
    let mut legacy_intent = intent.clone();
    legacy_intent["schema_version"] = json!(1);
    legacy_intent["candidate"] = initial["candidate"].clone();
    assert_eq!(
        ng007_cli_candidate_request(root, "plan", &legacy_intent),
        initial
    );
    let refuse = |wrong: &Value, detail: &str| {
        let (ok, response) = run(root, "plan", "candidate-prepare", Some(&canonical(wrong)));
        assert!(!ok, "{response}");
        assert!(response.to_string().contains(detail), "{response}");
        assert_eq!(tree(&authority), before);
    };
    let mut changed = intent.clone();
    changed["candidate"]["observable_success"][0] = json!("Author selected a changed clause");
    refuse(&changed, "missing or stale");
    // Re-select the actual changed clause in all three reference consumers.
    for collection in ["definitions", "guarantee_uses", "source_document_roles"] {
        for row in changed["candidate"]["responsibility_contract"][collection]
            .as_array_mut()
            .unwrap()
        {
            for reference in row["source_refs"].as_array_mut().unwrap() {
                if reference["kind"] == "text" && reference["section"] == "observable_success" {
                    reference["text"] = json!("Author selected a changed clause");
                }
            }
        }
    }
    let changed_request = ng007_cli_candidate_request(root, "plan", &changed);
    assert_ne!(
        changed_request["additional_contributions"][0]["target"],
        initial["additional_contributions"][0]["target"]
    );
    // Every secondary field independently rejects a stale selector; a correct
    // definition must not silently repair an author's different use or purpose.
    for collection in ["guarantee_uses", "source_document_roles"] {
        let mut wrong = intent.clone();
        wrong["candidate"]["responsibility_contract"][collection][0]["source_refs"][0]["text"] =
            json!("old clause");
        refuse(&wrong, "missing or stale");
    }
    let mut ambiguous = intent.clone();
    ambiguous["candidate"]["observable_success"]
        .as_array_mut()
        .unwrap()
        .push(json!(clauses[0].1));
    refuse(&ambiguous, "ambiguous");
    for (field, value) in [
        ("text", Value::Null),
        ("section", json!("constraints")),
        ("text_digest", json!(format!("sha256:{}", "0".repeat(64)))),
    ] {
        let mut wrong = intent.clone();
        wrong["candidate"]["responsibility_contract"]["definitions"][1]["source_refs"][0][field] =
            value;
        refuse(
            &wrong,
            if field == "section" {
                "missing or stale"
            } else {
                "exact text only"
            },
        );
    }
    let mut wrong_exit = intent.clone();
    wrong_exit["candidate"]["responsibility_contract"]["definitions"][1]["source_refs"][1]["milestone_id"] =
        json!("Other");
    refuse(&wrong_exit, "missing or stale");
    let mut missing = intent.clone();
    missing["candidate"]["responsibility_contract"]["definitions"][1]
        .as_object_mut()
        .unwrap()
        .remove("source_refs");
    refuse(&missing, "source_refs must be an array");
    let mut duplicate_source = intent.clone();
    duplicate_source["candidate"]["responsibility_contract"]["source_document_roles"][0]["source_refs"].as_array_mut().unwrap().push(used_sources[0].clone());
    refuse(&duplicate_source, "duplicates a source selector");
    let mut reordered = intent.clone();
    reordered["candidate"]["constraints"]
        .as_array_mut()
        .unwrap()
        .reverse();
    for collection in ["guarantee_uses", "source_document_roles"] {
        reordered["candidate"]["responsibility_contract"][collection][0]["source_refs"]
            .as_array_mut()
            .unwrap()
            .reverse();
    }
    let reordered_request = ng007_cli_candidate_request(root, "plan", &reordered);
    assert_eq!(
        reordered_request["candidate"]["responsibility_contract"],
        initial["candidate"]["responsibility_contract"]
    );
    // Commit the reordered exact clauses and preserve that selection at Freeze.
    intent = reordered;
    let save = reordered_request;
    let mut unknown = intent.clone();
    unknown["expected_planning_root"] = json!(operation());
    assert!(
        !run(
            root,
            "plan",
            "candidate-prepare",
            Some(&canonical(&unknown))
        )
        .0
    );
    let duplicate = String::from_utf8(canonical(&intent)).unwrap().replacen(
        "\"statement\":",
        "\"statement\":\"extra\",\"statement\":",
        1,
    );
    assert!(
        !run(
            root,
            "plan",
            "candidate-prepare",
            Some(duplicate.as_bytes())
        )
        .0
    );
    assert_eq!(tree(&authority), before);
    let saved = ng003_cli_wire_data(root, "draft", "plan-save", Some(&save));
    let before = tree(&authority);
    let (ok, known) = run(root, "plan", "candidate-prepare", Some(&canonical(&intent)));
    assert!(!ok);
    assert_eq!(known["error"]["code"], "prepare_operation_already_recorded");
    assert_eq!(tree(&authority), before);
    intent["operation_id"] = json!(operation());
    intent["route"] = json!("plan_freeze");
    intent["previous"] = json!({"plan_id":"P","revision":1});
    intent["candidate"]["revision"] = json!(2);
    intent["candidate"]["state"] = json!("frozen");
    let freeze = ng007_cli_candidate_request(root, "plan", &intent);
    ng003_cli_wire_data(root, "plan", "freeze", Some(&freeze));
    let selector = json!({"protocol":"keelume/1","schema_version":1,"generation_id":initialized["generation_id"],
        "project_id":"P","candidate_ref":{"plan_id":"P","revision":2}});
    let packets = ng003_cli_data(root, "plan", "review-packet", Some(&selector));
    for (index, row) in packets["packets"].as_array().unwrap().iter().enumerate() {
        let packet = &row["packet"];
        let obligations = packet["obligations"].as_array().unwrap();
        let finding = if index == 0 {
            Some(&obligations[0])
        } else {
            None
        };
        let proposal = json!({"protocol":"keelume/1","schema_version":3,"generation_id":initialized["generation_id"],"project_id":"P",
            "request":{"operation_epoch":freeze["operation_epoch"],"operation_id":operation(),"route":"plan_review_record",
                "candidate_ref":selector["candidate_ref"],"packet_root":packet["packet_root"],"slot":packet["slot"],
                "reviewer_reference":format!("reviewer-{index}"),"courier_reference":"review-courier",
                "verdict":if finding.is_some() {"changes_requested"} else {"pass"},"summary":"Review the complete assigned original",
                "passed_obligations":obligations.iter().filter(|row| finding != Some(*row))
                    .map(|row|json!({"obligation_key":row["key"],"obligation_root":row["obligation_root"]})).collect::<Vec<_>>(),
                "findings":finding.map(|row| vec![json!({"obligation_key":row["key"],"obligation_root":row["obligation_root"],
                    "severity":"minor","summary":"Clarify this declared fixture obligation"})]).unwrap_or_default(),
                "predecessor_dispositions":[],"supporting_context":[]},
            "bindings":{"workspace_binding_digest":null,"candidate_root":null,"participant_basis_root":null,
                "review_coverage_root":null,"expected_planning_root":null,"expected_review_state_root":null,"predecessor_batch_root":null}});
        let prepared = ng003_cli_data(root, "plan", "submission-prepare", Some(&proposal));
        ng003_cli_wire_data(
            root,
            "plan",
            "review-record",
            Some(&prepared["request_template"]),
        );
    }
    let read = ng003_cli_data(root, "plan", "review-packet", Some(&selector));
    assert!(
        !read["readiness"]["open_findings"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    intent["operation_id"] = json!(operation());
    intent["route"] = json!("plan_revise");
    intent["previous"] = selector["candidate_ref"].clone();
    intent["candidate"]["revision"] = json!(3);
    intent["revision_basis"] = json!({"expected_review_state_root":read["review_state_root"],
        "finding_batch_root":read["readiness"]["finding_batch_root"],"participant_basis_root":read["participant_basis"]["root"]});
    let before = tree(&authority);
    // A new revision number, operation and current basis do not constitute a
    // correction. Preserve that refusal before authoring a real clause change.
    let (ok, unchanged) = run(root, "plan", "candidate-prepare", Some(&canonical(&intent)));
    assert!(!ok, "{unchanged}");
    assert_eq!(unchanged["error"]["code"], "candidate_correction_unchanged");
    assert_eq!(tree(&authority), before);
    let corrected_clause = format!(
        "{}\r\nAfter Frozen correction, retrying the original Save returns its first receipt.",
        clauses[0].1
    );
    intent["candidate"]["observable_success"][0] = json!(corrected_clause);
    for collection in ["definitions", "guarantee_uses", "source_document_roles"] {
        for row in intent["candidate"]["responsibility_contract"][collection]
            .as_array_mut()
            .unwrap()
        {
            for reference in row["source_refs"].as_array_mut().unwrap() {
                if reference["kind"] == "text"
                    && reference["section"] == "observable_success"
                    && reference["text"] == clauses[0].1
                {
                    reference["text"] = json!(corrected_clause);
                }
            }
        }
    }
    let mut wrong = intent.clone();
    wrong["revision_basis"]["finding_batch_root"] = json!(operation());
    assert!(!run(root, "plan", "candidate-prepare", Some(&canonical(&wrong))).0);
    assert_eq!(tree(&authority), before);
    let revision = ng007_cli_candidate_request(root, "plan", &intent);
    assert_eq!(revision["revision_basis"], intent["revision_basis"]);
    assert_eq!(
        revision["candidate"]["observable_success"][0],
        corrected_clause
    );
    assert_ne!(
        revision["candidate"]["observable_success"],
        freeze["candidate"]["observable_success"]
    );
    let revised = ng003_cli_wire_data(root, "plan", "revise", Some(&revision));
    assert_eq!(revised["receipt"]["candidate_ref"]["revision"], 3);
    let current = ng003_cli_data(
        root,
        "plan",
        "review-packet",
        Some(&json!({"candidate_ref":{"plan_id":"P","revision":3},
        "protocol":"keelume/1","schema_version":1,"generation_id":initialized["generation_id"],"project_id":"P"})),
    );
    assert_eq!(
        current["candidate"]["artifact"]["markdown_body"],
        intent["markdown_body"]
    );
    // Old complete raw requests retain Exact, with their first receipt, even
    // after current eligibility has changed. Preparation is never mandatory.
    assert_eq!(
        ng003_cli_wire_data(root, "draft", "plan-save", Some(&save))["receipt"],
        saved["receipt"]
    );
    let before = tree(&authority);
    let mut conflict = revision.clone();
    conflict["markdown_body"] = json!("different original");
    assert!(!run(root, "plan", "revise", Some(&canonical(&conflict))).0);
    assert_eq!(tree(&authority), before);
}

#[test]
fn herdr_cli_refuses_retired_native_work_routes_for_both_hosts() {
    use std::os::unix::fs::PermissionsExt;

    let root = repository();
    let private = tempfile::tempdir().unwrap();
    let rootless = |group: &str, action: &str, bytes: &[u8]| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_keelume"));
        command
            .args(["--json", group, action])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        capture_cli(command, Some(bytes))
    };

    for host in ["codex", "claude"] {
        let output = Command::new(env!("CARGO_BIN_EXE_keelume"))
            .args(["--json", host, "unsupported-host-action", "--request"])
            .arg(private.path().join("missing-request.json"))
            .output()
            .unwrap();
        assert!(!output.status.success());
        let refused: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(refused["error"]["code"], "not_yet_migrated");

        let native = private.path().join(host);
        fs::write(
            &native,
            b"#!/bin/sh\nprintf unexpected > \"$0.unexpected\"\nexit 91\n",
        )
        .unwrap();
        fs::set_permissions(&native, fs::Permissions::from_mode(0o700)).unwrap();
        // Retired direct launch and observation routes do not probe or dispatch.
        let old_observe = json!({"protocol":"keelume/1","schema_version":1,"output_file":"/unused/original","format":if host=="codex"{"jsonl"}else{"json"},"capture_completeness":"complete"});
        assert!(
            !rootless(host, "observe", &serde_json::to_vec(&old_observe).unwrap())
                .status
                .success()
        );
        let doctor = json!({"protocol":"keelume/1","schema_version":2,"native_executable":native,
            "launch":{"kind":"new","prompt":"test the retired direct launch request",
                "model_preferences":{"model":"chosen-model","reasoning":"xhigh"}}});
        let refused = run_output(
            root.path(),
            host,
            "doctor",
            Some(&serde_json::to_vec(&doctor).unwrap()),
        );
        assert!(!refused.status.success());
        assert!(!private.path().join(format!("{host}.unexpected")).exists());
    }
    assert!(!root.path().join(".keelume").exists());
}

