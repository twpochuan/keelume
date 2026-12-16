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
