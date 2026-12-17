//! A brief handoff must not lose failures behind a green subset or a large diff.
use super::fixture::*;
use serde_json::json;

#[test]
fn pass_counts_and_missing_reports_distinguish_partial_and_absent_evidence() {
    let repo = Repo::new();
    let check = |code, extra: &[&str], fraction: &str| {
        let out = repo.run(code, &[&CHECK[..3], extra].concat());
        let text = String::from_utf8(out.stdout).unwrap();
        let first = text.lines().next().unwrap();
        assert!(
            first.contains(&format!("({fraction} requirements passed)")),
            "{first}"
        );
        text
    };
    check(0, &PASS, "2/2");
    repo.write("out/pass.xml", &junit("<skipped/>"));
    let partial = check(2, &PASS, "1/2");
    assert!(!partial.contains("Missing report"));

    let missing = check(2, &[], "0/2");
    let groups: Vec<_> = missing
        .lines()
        .filter(|s| s.starts_with("Missing report:"))
        .collect();
    assert_eq!(groups, ["Missing report: unit (2 requirements)"]);
}

#[test]
fn unlisted_errors_are_visible_without_exposing_private_cases() {
    let repo = Repo::new();
    let other = |tag: &str| {
        junit("").replace(
            "</testsuite>",
            &format!(r#"<testcase name="keelume-secret-canary"><{tag}/></testcase></testsuite>"#),
        )
    };
    let args = ["check", "--base", "B", PASS[0], PASS[1]];
    repo.write("out/pass.xml", &other("skipped"));
    assert_eq!(repo.check(0, &PASS)["unlisted_failures"], json!([]));
    repo.write("out/pass.xml", &other("error"));
    assert_eq!(repo.check(0, &PASS)["unlisted_failures"], json!(["unit"]));
    let text = String::from_utf8(repo.run(0, &args).stdout).unwrap();
    let warning = "Unlisted failure or error in unit.";
    assert!(text.contains(warning) && !text.contains("Requirements with failures"));
    repo.write("out/more.xml", &other("failure"));
    let extra = ["--evidence", "unit=out/more.xml"];
    assert_eq!(
        repo.check(0, &[PASS, extra].concat())["unlisted_failures"],
        json!(["unit"])
    );
    let two = repo.run(0, &[&args[..], &extra].concat());
    assert_eq!(
        String::from_utf8(two.stdout)
            .unwrap()
            .matches(warning)
            .count(),
        1
    );

    repo.write("out/pass.xml", &junit("<error/>"));
    assert_eq!(repo.check(2, &PASS)["unlisted_failures"], json!([]));
}

#[test]
fn go_package_errors_do_not_disappear_behind_named_passes() {
    let repo = Repo::new();
    repo.write(PROJECT, &format!("{CONFIG}go='go-test'\n"));
    repo.write(
        INV,
        &format!("{PROMISE}[verify.go]\ncheck='go'\ncases=[['demo','TestOk']]\n"),
    );
    repo.commit("Require a Go test");
    let missing = String::from_utf8(repo.run(2, &CHECK[..3]).stdout).unwrap();
    assert!(missing.contains("Missing report: go (1 requirement)"));
    assert!(missing.contains("Missing report: unit (2 requirements)"));
    let events = r#"{"Action":"run","Package":"demo","Test":"TestOk"}
{"Action":"pass","Package":"demo","Test":"TestOk"}
{"Action":"fail","Package":"demo"}
"#;
    repo.write("out/go.json", events);
    let args = [PASS, ["--evidence", "go=out/go.json"]].concat();
    let report = repo.check(0, &args);
    assert_eq!(report["unlisted_failures"], json!(["go"]));
    assert_eq!(report["inputs"][0]["counts"]["errors"], 1);
    let text = repo.run(0, &[&["check", "--base", "B"][..], &args].concat());
    let text = String::from_utf8(text.stdout).unwrap();
    assert!(
        text.find("Unlisted failure or error in go.").unwrap() < text.find("+ INV-001/go").unwrap()
    );
    assert!(text.contains("Verify native job outcomes separately"));
}

#[test]
fn whole_report_matches_are_summaries_not_conflict_witnesses() {
    let repo = Repo::new();
    repo.write(
        INV,
        &format!("{PROMISE}[verify.suite]\ncheck='unit'\nall=true\n"),
    );
    repo.commit("Require all native results too");
    // The same native failure affects two requirements. A skipped case wins the
    // per-file summary, while exact identities still reveal the underlying conflict.
    let shard = |ok: &str| {
        junit(ok).replace(
            "</testsuite>",
            r#"<testcase name="keelume-secret-canary"><skipped/></testcase></testsuite>"#,
        )
    };
    repo.write("out/failed.xml", &shard("<failure/>"));
    repo.write("out/pass.xml", &shard(""));
    let failed = ["--evidence", "unit=out/failed.xml"];
    for (args, verdict) in [
        (failed.to_vec(), "INCOMPLETE"),
        ([PASS, failed].concat(), "CONFLICT"),
    ] {
        let report = repo.check(2, &args);
        assert_eq!(report["verdict"], verdict);
        assert_eq!(report["unlisted_failures"], json!([]));
        let all = &report["requirements"][2];
        assert_eq!(all["verdict"], verdict);
        assert!(
            all["gaps"]
                .as_array()
                .unwrap()
                .contains(&json!("failed_case"))
        );
        let matches = all["matches"].as_array().unwrap();
        assert_eq!(matches.len(), args.len() / 2);
        assert!(matches.iter().all(|m| m["outcome"] == "skip"));
        let text = repo.run(2, &[&["check", "--base", "B"][..], &args].concat());
        let text = String::from_utf8(text.stdout).unwrap();
        assert_eq!(text.lines().nth(1), Some("Requirements with failures: 2"));
    }
}

const HINT: &str = "Use --format json for all requirements and gaps.";
const FAILED: [&str; 2] = ["--evidence", "unit=out/failed.xml"];
const SPARSE: [&str; 2] = ["--evidence", "unit=out/sparse.xml"];

fn shared_cases() -> Repo {
    let repo = Repo::new();
    repo.write(PROJECT, &format!("{CONFIG}web='junit'\ndocs='junit'\n"));
    // Ten independent promises share a missing test. Only pass.xml supplies the eleventh case.
    let shared = r#"statement = "Protect both clients."
verify.unit = { check = "unit", cases = [["demo", "shared"]] }
verify.web = { check = "web", cases = [["demo", "shared"]] }
"#;
    for i in 1..=10 {
        repo.write(&format!(".keelume/invariants/INV-gap{i:02}.toml"), shared);
    }
    repo.write(INV, &shared.replace("shared", "deny"));
    repo.write(
        ".keelume/invariants/INV-last.toml",
        r#"statement = "Other gaps."
verify.api = { check = "unit", cases = [["demo", "ok"]] }
verify.docs = { check = "docs", all = true }
"#,
    );
    repo.commit("Move the API checks and add shared cases");
    repo.write("out/sparse.xml", &junit("").replace("deny", "other"));
    repo.write(
        "out/failed.xml",
        r#"<testsuite><testcase classname="demo" name="ok"><failure/></testcase>
        <testcase name="keelume-secret-canary"><error/></testcase></testsuite>"#,
    );
    repo
}

fn summary(repo: &Repo, base: &str, args: &[&str]) -> String {
    let command = ["check", "--base", base];
    String::from_utf8(repo.run(2, &[command.as_slice(), args].concat()).stdout).unwrap()
}

#[test]
fn missing_case_threshold_applies_to_each_check() {
    let repo = shared_cases();
    let base = repo.git(&["rev-parse", "HEAD"]);
    repo.write("readme.txt", "No change to required cases.");
    repo.commit("Edit documentation");
    let web = ["--evidence", "web=out/pass.xml"];
    let docs = ["--evidence", "docs=out/pass.xml"];
    let ten_each = summary(&repo, &base, &[PASS, docs, web].concat());
    assert_eq!(ten_each.matches("missing_required_id:").count(), 20);
    assert!(!ten_each.contains(HINT));
    let eleven_and_ten = summary(&repo, &base, &[SPARSE, docs, web].concat());
    assert!(
        eleven_and_ten
            .starts_with("INCOMPLETE | Candidate evidence: INCOMPLETE (3/24 requirements passed)")
    );
    assert!(eleven_and_ten.contains("No changes to declared commitments."));
    assert!(eleven_and_ten.contains("missing_required_id: unit (11 requirements, showing 3)"));
    assert_eq!(eleven_and_ten.matches("missing_required_id:").count(), 14);
    assert_eq!(eleven_and_ten.matches(HINT).count(), 1);
    for i in 1..=10 {
        let gap =
            format!(r#"missing_required_id: INV-gap{i:02}/web web (junit) ["demo", "shared"]"#);
        assert!(ten_each.contains(&gap) && eleven_and_ten.contains(&gap));
    }
    repo.write("out/empty.xml", "<testsuite/>");
    let empty = ["--evidence", "unit=out/empty.xml"];
    let twelve = summary(&repo, &base, &[empty, docs, web].concat());
    assert!(twelve.contains("missing_required_id: unit (12 requirements, showing 3)"));
}

#[test]
fn large_missing_groups_keep_other_gaps_and_complete_json() {
    let repo = shared_cases();
    let web = ["--evidence", "web=out/sparse.xml"];
    let args = [SPARSE, FAILED, web].concat();
    let text = summary(&repo, "B", &args);
    assert_eq!(text, summary(&repo, "B", &[web, FAILED, SPARSE].concat()));
    assert_eq!(text.matches(HINT).count(), 1);
    assert_eq!(text.matches("missing_required_id:").count(), 8);
    for check in ["unit", "web"] {
        let header = format!("missing_required_id: {check} (11 requirements, showing 3)");
        let mut lines = text.lines();
        assert!(lines.any(|s| s.trim() == header), "{text}");
        for (id, case) in [("001", "deny"), ("gap01", "shared"), ("gap02", "shared")] {
            let gap = format!(
                r#"missing_required_id: INV-{id}/{check} {check} (junit) ["demo", "{case}"]"#
            );
            assert_eq!(lines.next().map(str::trim), Some(gap.as_str()), "{text}");
        }
    }
    for detail in [
        "CONFLICT | Candidate evidence: CONFLICT (0/24 requirements passed)",
        "Requirements with failures: 1",
        "Unlisted failure or error in unit.",
        "Review required",
        r#"- INV-001/api unit (junit) ["demo", "ok"]"#,
        r#"+ INV-last/api unit (junit) ["demo", "ok"]"#,
        r#"contradictory_evidence, failed_case: INV-last/api unit (junit) ["demo", "ok"]"#,
        "Missing report: docs (1 requirement)",
    ] {
        assert!(text.contains(detail), "{detail} missing from {text}");
    }
    let report = repo.check(2, &args);
    let rows = report["requirements"].as_array().unwrap();
    assert_eq!(rows.len(), 24);
    for row in &rows[..22] {
        assert_eq!(row["gaps"], json!(["missing_required_id"]));
    }
    assert_eq!(rows[20]["id"], "INV-gap10/unit");
    assert_eq!(rows[21]["id"], "INV-gap10/web");
    assert_eq!(rows[22]["verdict"], "CONFLICT");
    assert_eq!(rows[23]["gaps"], json!(["no_evidence"]));
}
