//! Compare the public protection of a behavior, not its TOML spelling or just the case count.
use super::fixture::*;
use serde_json::{Value, json};

fn with_cases(list: &str) -> String {
    format!(
        "{}cases = [{list}]\n",
        PROMISE.split_once("cases").unwrap().0
    )
}

fn removed_deny() -> Value {
    json!({"id":"INV-001/api", "check_id":"unit", "format":"junit", "case":["demo","deny"]})
}

#[test]
fn passing_remaining_tests_cannot_hide_a_removed_negative_case() {
    let repo = Repo::new();
    repo.write(INV, &with_cases("['demo','ok']"));
    let head = repo.commit("Remove the denial check");
    repo.write(
        "out/pass.xml",
        r#"<testsuite><testcase classname="demo" name="ok"/></testsuite>"#,
    );
    let report = repo.check(2, &PASS);
    assert_eq!(report["verdict"], "INCOMPLETE");
    assert_eq!(report["evidence_verdict"], "PASS");
    assert_eq!(report["comparison"]["head_sha"], head);
    assert_eq!(
        report["comparison"]["base_sha"],
        repo.git(&["rev-parse", "B"])
    );
    assert_eq!(report["impact"]["needs_review"], true);
    assert_eq!(report["impact"]["removed"], json!([removed_deny()]));
    assert_eq!(report["impact"]["added"], json!([]));
    let impact = repo.json(0, &IMPACT);
    for key in ["comparison", "impact"] {
        assert_eq!(impact[key], report[key]);
    }
    let text = repo.run(2, &["check", "--base", "B", PASS[0], PASS[1]]);
    let text = String::from_utf8(text.stdout).unwrap();
    for clue in [
        "INCOMPLETE",
        "Candidate evidence: PASS (1/1 requirement passed)",
        "Review required",
        "deny",
    ] {
        assert!(text.contains(clue), "{text}");
    }
    let missing = String::from_utf8(repo.run(2, &CHECK[..3]).stdout).unwrap();
    assert!(missing.contains("Missing report: unit (1 requirement)"));
    // A self-comparison is useful for candidate evidence but does not certify the change.
    let current = repo.run(0, &["check", "--base", "HEAD", PASS[0], PASS[1]]);
    let current = String::from_utf8(current.stdout).unwrap();
    assert!(
        current.contains("Same commit") && current.contains("Earlier removals cannot be detected")
    );
    assert!(!current.contains("No policy at the selected base"));
}

#[test]
fn replacing_a_case_or_moving_it_between_intents_is_visible() {
    let repo = Repo::new();
    repo.write(INV, &PROMISE.replace("deny", "refuse"));
    repo.write("out/pass.xml", &junit("").replace("deny", "refuse"));
    repo.commit("Rename the case");
    let report = repo.check(2, &PASS);
    assert_eq!(report["evidence_verdict"], "PASS");
    let delta = &report["impact"];
    assert_eq!(delta["removed"], json!([removed_deny()]));
    assert_eq!(delta["added"][0]["case"], json!(["demo", "refuse"]));
    let moved = with_cases("['demo','ok']")
        + "[verify.rejection]\ncheck = 'unit'\ncases = [['demo','deny']]\n";
    repo.write(INV, &moved);
    repo.commit("Split the negative intent out");
    let report = repo.json(0, &IMPACT);
    assert_eq!(report["impact"]["removed"], json!([removed_deny()]));
    assert_eq!(report["impact"]["added"][0]["id"], "INV-001/rejection");
    assert_eq!(
        report["impact"]["added"][0]["case"],
        json!(["demo", "deny"])
    );
}

#[test]
fn another_invariant_cannot_mask_a_loss_of_coverage() {
    let repo = Repo::new();
    repo.write(".keelume/invariants/INV-backup.toml", PROMISE);
    let before = repo.commit("A second promise also requires the same cases");
    repo.write(INV, &with_cases("['demo','ok']"));
    repo.commit("Drop a case from only the first");
    let report = repo.json(
        2,
        &[
            "check", "--format", "json", "--base", &before, PASS[0], PASS[1],
        ],
    );
    assert_eq!(report["impact"]["removed"], json!([removed_deny()]));
    assert_eq!(report["requirements"].as_array().unwrap().len(), 3);
}

#[test]
fn statement_rewrites_require_review_without_disclosing_the_text() {
    let repo = Repo::new();
    repo.write(
        INV,
        &PROMISE.replace("reject all others", "keelume-secret-canary"),
    );
    repo.commit("Rewrite the promise without altering its tests");
    let report = repo.check(2, &PASS);
    assert_eq!(report["evidence_verdict"], "PASS");
    assert_eq!(report["impact"]["changed_statements"], json!(["INV-001"]));
    assert_eq!(report["impact"]["removed"], json!([]));
    assert_eq!(report["impact"]["added"], json!([]));
    repo.run(0, &["impact", "--base", "B"]);
}

#[test]
fn changes_to_the_source_format_or_whole_check_are_not_renames() {
    let repo = Repo::new();
    repo.write(PROJECT, &CONFIG.replace("unit =", "integration ="));
    repo.write(INV, &PROMISE.replace("unit", "integration"));
    repo.commit("Move to a different source");
    let report = repo.check(2, &["--evidence", "integration=out/pass.xml"]);
    assert_eq!(report["impact"]["added"][0]["check_id"], "integration");
    assert_eq!(report["impact"]["removed"][0]["check_id"], "unit");
    assert_eq!(report["evidence_verdict"], "PASS");

    repo.write(PROJECT, &CONFIG.replace("junit", "go-test"));
    repo.write(INV, PROMISE);
    repo.commit("Change only the format");
    let report = repo.json(0, &IMPACT);
    assert_eq!(report["impact"]["added"][0]["format"], "go-test");
    assert_eq!(report["impact"]["removed"][0]["format"], "junit");
    assert_eq!(report["impact"]["needs_review"], true);

    repo.write(PROJECT, CONFIG);
    let text = PROMISE.split_once("cases =").unwrap().0.to_owned() + "all = true\n";
    repo.write(INV, &text);
    repo.commit("Check all present results");
    let report = repo.check(2, &PASS);
    assert_eq!(report["impact"]["added"][0]["case"], Value::Null);
    let reverse = repo.json(
        2,
        &[
            "check", "--format", "json", "--base", "HEAD", "--head", "B", PASS[0], PASS[1],
        ],
    );
    assert_eq!(reverse["impact"]["removed"], report["impact"]["added"]);
    assert_eq!(reverse["impact"]["added"], report["impact"]["removed"]);
}

#[test]
fn reordering_and_additive_coverage_preserve_success() {
    let repo = Repo::new();
    repo.write(
        INV,
        &(with_cases("['demo','deny'], ['demo','ok']") + "# A comment\n"),
    );
    repo.commit("Reorder, change quotes and comment");
    let unchanged = repo.check(0, &PASS);
    assert_eq!(unchanged["impact"]["needs_review"], false);
    assert_eq!(unchanged["impact"]["added"], json!([]));
    assert_eq!(unchanged["impact"]["removed"], json!([]));
    repo.write(
        ".keelume/invariants/INV-more.toml",
        &with_cases("['demo','third']"),
    );
    repo.commit("Protect an additional behavior");
    let gap = repo.check(2, &PASS);
    assert_eq!(gap["impact"]["added_invariants"], json!(["INV-more"]));
    assert_eq!(gap["impact"]["needs_review"], false);
    assert_eq!(
        gap["requirements"][2]["gaps"],
        json!(["missing_required_id"])
    );
    repo.write(
        "out/third.xml",
        r#"<testsuite><testcase classname="demo" name="third"/></testsuite>"#,
    );
    repo.check(0, &[PASS, ["--evidence", "unit=out/third.xml"]].concat());
}

#[test]
fn absence_first_adoption_and_removal_do_not_share_a_verdict() {
    let repo = Repo::new();
    repo.git(&["rm", "-q", INV]);
    repo.commit("Keep a configured project with no commitments");
    let empty = repo.check(2, &PASS);
    assert_eq!(empty["comparison"]["head_configured"], true);
    assert_eq!(empty["requirements"], json!([]));
    assert_eq!(empty["impact"]["removed_invariants"], json!(["INV-001"]));
    assert_eq!(empty["impact"]["removed"].as_array().unwrap().len(), 2);
    repo.run(2, &["check", "--base", "HEAD", PASS[0], PASS[1]]);
    repo.git(&["rm", "-q", PROJECT]);
    repo.commit("Remove the entire policy");
    let removed = repo.check(2, &[]);
    assert_eq!(removed["comparison"]["head_configured"], false);
    assert_eq!(removed["impact"], empty["impact"]);
    let missing = String::from_utf8(repo.run(2, &CHECK[..3]).stdout).unwrap();
    assert!(
        missing.contains("No candidate policy")
            && !missing.contains("No policy at the selected base")
    );
    repo.run(3, &[CHECK.as_slice(), &PASS].concat());
    let neither = repo.json(2, &["check", "--base", "HEAD", "--format", "json"]);
    assert_eq!(neither["comparison"]["project_id"], Value::Null);
    assert_eq!(neither["impact"]["needs_review"], false);
    let first = repo.json(
        0,
        &[
            "check", "--base", "HEAD", "--head", "B", "--format", "json", PASS[0], PASS[1],
        ],
    );
    assert_eq!(first["comparison"]["base_configured"], false);
    assert_eq!(first["comparison"]["head_configured"], true);
    assert_eq!(first["impact"]["added"], removed["impact"]["removed"]);
    assert_eq!(first["impact"]["needs_review"], false);
    let adopted = repo.run(0, &["impact", "--base", "HEAD", "--head", "B"]);
    let text = String::from_utf8(adopted.stdout).unwrap();
    assert!(text.contains("No policy at the selected base. Review the full candidate policy."));
    assert!(!text.contains("No candidate policy"));
}

#[test]
fn incomplete_evidence_and_review_do_not_hide_confirmed_failures() {
    let repo = Repo::new();
    repo.write(
        "out/pass.xml",
        r#"<testsuite><testcase classname="demo" name="ok"><failure/></testcase></testsuite>"#,
    );
    let mixed = repo.check(2, &PASS);
    assert_eq!(mixed["verdict"], "INCOMPLETE");
    assert_eq!(
        mixed["requirements"][0]["gaps"],
        json!(["missing_required_id"])
    );
    assert_eq!(mixed["requirements"][1]["verdict"], "VIOLATION");
    let summary = || {
        let out = repo.run(2, &[&CHECK[..3], &PASS].concat());
        let text = String::from_utf8(out.stdout).unwrap();
        assert_eq!(text.lines().nth(1), Some("Requirements with failures: 1"));
        text
    };
    assert!(summary().contains("missing_required_id"));
    repo.write(INV, &with_cases("['demo','ok']"));
    repo.commit("Remove the missing check");
    let review = repo.check(2, &PASS);
    assert_eq!(review["evidence_verdict"], "VIOLATION");
    assert_eq!(review["verdict"], "INCOMPLETE");
    assert_eq!(review["requirements"][0]["gaps"], json!(["failed_case"]));
    let text = summary();
    let first = text.lines().next().unwrap();
    assert!(first.contains("(0/1 requirement passed)"), "{first}");
    assert!(
        text.contains("failed_case") && text.contains("Review required"),
        "{text}"
    );
}
