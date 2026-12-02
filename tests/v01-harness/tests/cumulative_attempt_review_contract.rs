mod support;

use serde_json::Value;
use std::fs;
use std::path::Path;
use std::process::Command;

#[test]
fn cumulative_attempt_review_contract() {
    if support::run_in_process_child(
        "cumulative_attempt_review_contract",
        "cumulative-implementer",
    ) {
        return;
    }
    let fixture = support::approved_fixture();
    let root = fixture.path();
    let base_a = git_output(root, &["rev-parse", "HEAD"]);

    support::start_attempt(root, "A-CUMULATIVE", 700, 3, "cumulative-implementer");
    fs::write(root.join("src/task.rs"), "pub fn implementation_b() {}\n")
        .expect("write implementation B");
    support::checkpoint(
        root,
        "A-CUMULATIVE",
        701,
        "cumulative-implementer",
        "Implementation B",
    );
    support::git(root, &["add", "src/task.rs"]);
    support::git(root, &["commit", "-q", "-m", "implementation B"]);
    let implementation_b = git_output(root, &["rev-parse", "HEAD"]);
    support::submit(root, "A-CUMULATIVE", 702, "cumulative-implementer");
    let first_pending = attempt_page(root, "current");
    let first_fixed = attempt_header(&first_pending)["fixed_diff"].clone();
    assert_fixed_diff(&first_pending, "A-CUMULATIVE", &base_a, &implementation_b);

    support::review(
        root,
        "A-CUMULATIVE",
        703,
        "first-reviewer",
        "changes_requested",
    );
    let changes_requested = attempt_page(root, "current");
    assert_eq!(
        attempt_header(&changes_requested)["attempt"]["state"],
        "changes_requested"
    );
    assert_eq!(
        review_receipts(&changes_requested)[0]["fixed_diff_root"],
        first_fixed["root"]
    );

    support::resume(root, "A-CUMULATIVE", 704, "cumulative-implementer");
    assert_eq!(
        support::attempt_current(root)["current"]["record"]["attempt"]["state"],
        "in_progress"
    );
    fs::write(root.join("src/task.rs"), "pub fn implementation_c() {}\n")
        .expect("write implementation C");
    support::checkpoint(
        root,
        "A-CUMULATIVE",
        705,
        "cumulative-implementer",
        "Implementation C",
    );
    support::git(root, &["add", "src/task.rs"]);
    support::git(root, &["commit", "-q", "-m", "implementation C"]);
    let implementation_c = git_output(root, &["rev-parse", "HEAD"]);
    assert_ne!(implementation_b, implementation_c);
    support::submit(root, "A-CUMULATIVE", 706, "cumulative-implementer");

    let second_pending = attempt_page(root, "current");
    let second_pending_record = attempt_header(&second_pending);
    let second_fixed = second_pending_record["fixed_diff"].clone();
    let second_fixed_root = second_fixed["root"]
        .as_str()
        .expect("second FixedDiff root")
        .to_owned();
    let second_pending_record_root = second_pending_record["record_root"]
        .as_str()
        .expect("second pending record root")
        .to_owned();
    assert_fixed_diff(&second_pending, "A-CUMULATIVE", &base_a, &implementation_c);
    assert_eq!(
        fixed_diff_paths(&second_pending),
        Value::Array(
            git_output(
                root,
                &[
                    "diff",
                    "--no-renames",
                    "--name-only",
                    &base_a,
                    &implementation_c
                ]
            )
            .lines()
            .map(|path| Value::String(path.to_owned()))
            .collect()
        )
    );
    let historical_roots: Vec<_> = support::complete_fragment_items(&second_pending)
        .iter()
        .filter(|item| item["kind"] == "root" && item["field"] == "historical_fixed_diff_roots")
        .collect();
    assert_eq!(
        second_pending_record["counts"]["historical_fixed_diff_roots"],
        2
    );
    assert_eq!(historical_roots.len(), 2);
    for (index, expected) in [
        first_fixed["root"].clone(),
        serde_json::json!(second_fixed_root),
    ]
    .iter()
    .enumerate()
    {
        assert_eq!(historical_roots[index]["attempt_id"], "A-CUMULATIVE");
        assert_eq!(historical_roots[index]["index"], serde_json::json!(index));
        assert_eq!(&historical_roots[index]["root"], expected);
    }

    let evidence_result = support::record_evidence(
        root,
        "A-CUMULATIVE",
        "E-CUMULATIVE-TARGETED",
        "V-TEST",
        "targeted",
        true,
        710,
    );
    support::record_evidence(
        root,
        "A-CUMULATIVE",
        "E-CUMULATIVE-RUNTIME",
        "V-RUNTIME",
        "runtime",
        false,
        711,
    );
    let targeted_record_root = evidence_result["data"]["receipt"]["record_root"]
        .as_str()
        .expect("targeted evidence record root")
        .to_owned();

    support::review(root, "A-CUMULATIVE", 707, "second-reviewer", "pass");
    let accepted = attempt_page(root, "history");
    let accepted_record = attempt_header(&accepted);
    assert_eq!(accepted_record["attempt"]["state"], "accepted");
    assert_eq!(accepted_record["attempt"]["base_commit"], base_a);
    assert_eq!(
        accepted_record["attempt"]["implementation_commit"],
        implementation_c
    );
    assert_ne!(
        accepted_record["attempt"]["implementation_commit"],
        implementation_b
    );
    let reviews = review_receipts(&accepted);
    assert_eq!(reviews.len(), 2);
    assert_eq!(reviews[0]["fixed_diff_root"], first_fixed["root"]);
    assert_eq!(reviews[0]["verdict"], "changes_requested");
    let second_review = reviews[1];
    assert_eq!(second_review["attempt_id"], "A-CUMULATIVE");
    assert_eq!(second_review["reviewer"], support::actor("second-reviewer"));
    assert_eq!(second_review["verdict"], "pass");
    assert_eq!(second_review["fixed_diff_root"], second_fixed_root);
    assert_eq!(second_review["summary"], "The fixed diff and evidence pass");
    assert!(second_review["root"].as_str().is_some());

    let before_reopen_attempt = accepted.clone();
    let evidence_before = support::keelume(root, &["evidence", "current"])["data"].clone();
    let targeted = evidence_row(&evidence_before, "V-TEST");
    assert_eq!(targeted["record_root"], targeted_record_root);
    assert_eq!(
        targeted["record"]["manifest"]["fixed_attempt_record_root"],
        second_pending_record_root
    );
    assert_eq!(
        targeted["record"]["manifest"]["fixed_diff_root"],
        second_fixed_root
    );
    assert_eq!(
        targeted["record"]["manifest"]["implementation_commit"],
        implementation_c
    );
    assert_ne!(
        targeted["record"]["manifest"]["implementation_commit"],
        implementation_b
    );

    let runtime = root.join(".keelume/.runtime");
    if runtime.exists() {
        fs::remove_dir_all(&runtime).expect("drop runtime cache before fresh reopen");
    }
    let reopened_attempt = attempt_page(root, "history");
    let reopened_evidence = support::keelume(root, &["evidence", "current"])["data"].clone();
    assert_same_attempt_history(&reopened_attempt, &before_reopen_attempt);
    assert_eq!(reopened_evidence, evidence_before);
    let reopened_targeted = evidence_row(&reopened_evidence, "V-TEST");
    assert_eq!(
        reopened_targeted["record"]["manifest"]["fixed_attempt_record_root"],
        second_pending_record_root
    );
    assert_eq!(
        reopened_targeted["record"]["manifest"]["fixed_diff_root"],
        second_fixed_root
    );
    assert_eq!(
        reopened_targeted["record"]["manifest"]["implementation_commit"],
        implementation_c
    );
}

fn assert_fixed_diff(page: &Value, attempt_id: &str, base: &str, head: &str) {
    let value = &attempt_header(page)["fixed_diff"];
    assert_eq!(value["attempt_id"], attempt_id);
    assert_eq!(value["project_id"], "V01");
    assert_eq!(value["plan_ref"], support::plan_ref(3));
    assert_eq!(value["work_package_spec_ref"], support::work_package_ref(3));
    assert_eq!(value["base_commit"], base);
    assert_eq!(value["implementation_commit"], head);
    assert_eq!(fixed_diff_paths(page), serde_json::json!(["src/task.rs"]));
    assert!(value["work_package_spec_readiness_root"].as_str().is_some());
    assert!(value["workspace_receipt_root"].as_str().is_some());
    assert!(value["root"].as_str().is_some());
}

fn attempt_page(root: &Path, action: &str) -> Value {
    let value = support::keelume_request(
        root,
        &["attempt", action],
        &serde_json::json!({"schema_version":1,"work_package_id":"T-1","limit":1024}),
    )["data"]
        .clone();
    assert_eq!(value["kind"], format!("attempt_{action}_page"), "{value}");
    support::complete_fragment_items(&value);
    value
}

fn attempt_header(value: &Value) -> &Value {
    let headers: Vec<_> = support::complete_fragment_items(value)
        .iter()
        .filter(|item| item["kind"] == "record_header")
        .collect();
    assert_eq!(headers.len(), 1, "single Attempt fixture: {value}");
    let header = &headers[0]["header"];
    assert_eq!(header["attempt"]["id"], "A-CUMULATIVE");
    header
}

fn fixed_diff_paths(value: &Value) -> Value {
    let paths: Vec<_> = support::complete_fragment_items(value)
        .iter()
        .filter(|item| item["kind"] == "path" && item["field"] == "fixed_diff_changed_paths")
        .enumerate()
        .map(|(index, item)| {
            assert_eq!(item["attempt_id"], "A-CUMULATIVE");
            assert_eq!(item["index"], serde_json::json!(index));
            assert!(item["path"].is_string());
            item["path"].clone()
        })
        .collect();
    assert_eq!(
        attempt_header(value)["counts"]["fixed_diff_changed_paths"],
        serde_json::json!(paths.len())
    );
    Value::Array(paths)
}

fn review_receipts(value: &Value) -> Vec<&Value> {
    let receipts: Vec<_> = support::complete_fragment_items(value)
        .iter()
        .filter(|item| item["kind"] == "review_receipt")
        .enumerate()
        .map(|(index, item)| {
            assert_eq!(item["attempt_id"], "A-CUMULATIVE");
            assert_eq!(item["index"], serde_json::json!(index));
            &item["receipt"]
        })
        .collect();
    assert_eq!(
        attempt_header(value)["counts"]["review_receipts"],
        serde_json::json!(receipts.len())
    );
    receipts
}

fn assert_same_attempt_history(reopened: &Value, previous: &Value) {
    assert_eq!(
        support::complete_fragment_items(reopened),
        support::complete_fragment_items(previous)
    );
    for key in [
        "kind",
        "fragment_schema_version",
        "work_package_id",
        "state_root",
        "continuation",
    ] {
        assert!(reopened.get(key).is_some(), "missing {key}: {reopened}");
        assert_eq!(reopened[key], previous[key], "{key}");
    }
    for key in [
        "total_units",
        "skipped_units",
        "returned_units",
        "next_offset",
    ] {
        assert_eq!(reopened["page"][key], previous["page"][key], "{key}");
    }
    for key in ["project_id", "git"] {
        assert!(reopened["version"].get(key).is_some());
        assert_eq!(reopened["version"][key], previous["version"][key], "{key}");
    }
    // Full and Indexed prove the same canonical cut differently. Compare every
    // coordinate, not the cache path, raw-prefix SHA or producer work counters.
    for key in [
        "canonical_root",
        "authority_device",
        "authority_inode",
        "last_sequence",
        "last_digest",
        "byte_boundary",
    ] {
        assert!(reopened["version"]["prefix"].get(key).is_some());
        assert_eq!(
            reopened["version"]["prefix"][key], previous["version"]["prefix"][key],
            "{key}"
        );
    }
    for value in [previous, reopened] {
        let prefix = &value["version"]["prefix"];
        if prefix.get("validation").is_some() {
            assert_eq!(prefix["validation"], "indexed_chain");
            assert!(prefix.get("bytes_digest").is_none());
        } else {
            assert!(
                prefix["bytes_digest"]
                    .as_str()
                    .is_some_and(|digest| digest.starts_with("sha256:") && digest.len() == 71)
            );
        }
        assert_eq!(
            value["preparation"]["original_prefix_events"],
            prefix["last_sequence"]
        );
        assert_eq!(
            value["preparation"]["acquired_events"],
            prefix["last_sequence"]
        );
        assert!(value["page"]["producer_stats"].is_object());
    }
}

fn evidence_row<'a>(current: &'a Value, verification_id: &str) -> &'a Value {
    current["current"]["rows"]
        .as_array()
        .expect("Evidence current rows")
        .iter()
        .find(|row| row["verification_id"] == verification_id)
        .expect("Evidence current row")
}

fn git_output(root: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .args(args)
        .current_dir(root)
        .output()
        .expect("run Git oracle");
    assert!(
        output.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout)
        .expect("Git UTF-8 output")
        .trim()
        .to_owned()
}
