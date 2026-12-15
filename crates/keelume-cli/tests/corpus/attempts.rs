//! Cross-invocation behavior. Change ignored producer inputs while keeping the judged
//! tree, command, host and policy identical.

use super::fixture::{
    AS_OF, COPY, Demo, INV, PATH_CANARY, PROJECT, SECRET_CANARY, USER_CANARY, demo_files, edit,
    emit, junit, status, write,
};
use super::{
    STORED, WITH_PASS, codes, gaps, head, owed, receipt, receipts, reported, taken, with_run,
};
use serde_json::{Value, json};
use std::fs;

#[test]
fn p13a_reruns_replace_local_credit_without_destroying_history() {
    let demo = Demo::new("retry", false, |_| {});
    let root = demo.dir.join(".keelume");
    let input = demo.dir.join("out/pass.xml");
    let run = |xml: &str, code| {
        write(&input, xml);
        let current = with_run(&demo, &[]).report(code);
        let after = demo.check(&AS_OF).report(code);
        assert_eq!(current["counts"], after["counts"]);
        assert_eq!(current["obligations"], after["obligations"]);
        assert_eq!(taken(&demo), "emit.py\n");
        current
    };
    let pass = junit("");
    let failed = junit("<failure/>");
    assert_eq!(run(&pass, 0)["counts"]["passed"], 2);
    assert_eq!(run(&failed, 1)["counts"]["failed"], 1);
    let both = receipts(&root);
    assert_eq!(both.len(), 2);
    assert_eq!(run(&pass, 0)["counts"]["passed"], 2);
    assert_eq!(receipts(&root), both);
    assert_eq!(
        status(&demo, &["--compact", "--format", "json"]).report(0)["pending_count"],
        0
    );

    let partial = pass.replace(r#"<testcase name="deny" classname="demo"/>"#, "");
    let missing = owed("INCOMPLETE", &["missing_required_id unit:demo::deny"]);
    assert_eq!(gaps(&run(&partial, 2))[1], missing);
    write(&demo.dir.join("out/complete.xml"), &pass);
    let args = ["--evidence", "unit=out/complete.xml"];
    assert_eq!(gaps(&with_run(&demo, &args).report(2))[1], missing);
    // With no local receipt selected, an explicit input is still admissible.
    write(&input, "no report");
    with_run(&demo, &[]).report(2);
    assert_eq!(demo.check(&AS_OF).report(2)["counts"], Value::Null);
    assert_eq!(demo.check(&args).report(0)["counts"]["passed"], 2);
}

#[test]
fn no_auto_receipts_preserves_run_selection_and_explicit_conflicts() {
    let demo = Demo::new("no-auto-runs", false, |_| {});
    let flag = "--no-auto-receipts";
    let output = demo.dir.join("out/pass.xml");
    with_run(&demo, &[]).report(0);
    write(&output, &junit("<failure/>"));
    with_run(&demo, &[flag]).report(1);
    assert_eq!(demo.check(&[]).report(1)["counts"]["failed"], 1);
    assert_eq!(receipts(&demo.dir.join(".keelume")).len(), 2);

    write(&output, &junit(""));
    assert_eq!(demo.check(&WITH_PASS).report(2)["verdict"], "CONFLICT");
    let pass = [flag, "--evidence", "unit=out/pass.xml"];
    demo.check(&pass).report(0);
    let both = [&pass[..], &["--evidence", "unit=out/fail.xml"]].concat();
    assert_eq!(demo.check(&both).report(2)["verdict"], "CONFLICT");

    // A passed import cannot supply an entry missing from this run.
    write(&demo.dir.join("out/complete.xml"), &junit(""));
    write(
        &output,
        r#"<testsuite><testcase name="demo::ok"/></testsuite>"#,
    );
    let partial = with_run(&demo, &[flag, "--evidence", "unit=out/complete.xml"]).report(2);
    assert_eq!(
        gaps(&partial)[1],
        owed("INCOMPLETE", &["missing_required_id unit:demo::deny"])
    );
}

#[test]
fn no_auto_receipts_cannot_fall_back_to_history_when_execution_is_blocked() {
    let demo = Demo::new("no-auto-blocked", false, |_| {});
    with_run(&demo, &[]).report(0);
    let inv = demo_files(false)[INV].replace("unit:demo::ok", "unit:ok");
    write(&demo.dir.join(INV), &inv);
    let blocked = with_run(&demo, &["--no-auto-receipts"]).report(2);
    assert_eq!(codes(&blocked, "findings"), ["unauthorized_change INV-001"]);
    assert_eq!(blocked["counts"], Value::Null);
    let enabled = with_run(&demo, &[]).report(1);
    assert_eq!(enabled["counts"]["passed"], 2);
    for (report, auto) in [(blocked, false), (enabled, true)] {
        assert_eq!(
            report["execution"],
            json!({"run": "blocked", "auto_receipts_enabled": auto, "checks": []})
        );
    }
    assert_eq!(taken(&demo), "emit.py\n");
}

#[test]
fn a_timeout_clears_a_previous_pass_even_at_another_commit_of_the_same_tree() {
    let mut demo = Demo::new("retry-timeout", false, |files| {
        files
            .get_mut(PROJECT)
            .unwrap()
            .push_str("timeout_seconds = 5\n");
        let slow = "import os, time\nif os.path.exists('out/slow'):\n    time.sleep(60)\n";
        files.insert("emit.py", emit(&format!("{slow}{COPY}")));
    });
    with_run(&demo, &[]).report(0);
    demo.scratch
        .git(&demo.dir, &["commit", "-qm", "H2", "--allow-empty"]);
    let reused = demo.check(&[]).report(0);
    assert_eq!(reused["obligations"][0]["input_indices"], json!([0]));
    assert_eq!(reused["inputs"][0]["source"], "automatic_receipt");
    assert_eq!(reused["inputs"][0]["receipt_relation"], "other_commit");
    write(&demo.dir.join("out/slow"), "");
    let report = with_run(&demo, &[]).report(2);
    assert_eq!(codes(&report, "findings"), ["timeout unit"]);
    assert_eq!(report["counts"], Value::Null);
    assert_eq!(demo.check(&[]).report(2)["counts"], Value::Null);
    let renamed = demo.scratch.0.join("renamed");
    fs::rename(&demo.dir, &renamed).unwrap();
    demo.dir = renamed;
    assert_eq!(demo.check(&[]).report(2)["counts"], Value::Null);
    assert_eq!(
        status(&demo, &["--compact", "--format", "json"]).report(0)["pending_count"],
        2
    );
    fs::remove_file(demo.dir.join("out/slow")).unwrap();
    with_run(&demo, &[]).report(0);
    assert_eq!(demo.check(&[]).report(0)["counts"]["passed"], 2);
}

#[test]
fn p14a_only_declared_case_parts_are_public_on_every_output_channel() {
    let demo = Demo::new("private-cases", false, |files| {
        edit(INV, "unit:demo::ok", "unit:ok")(files);
        edit(INV, "unit:demo::deny", "unit")(files);
    });
    let private = format!("/{PATH_CANARY}/{USER_CANARY}/test[{SECRET_CANARY}]");
    let xml = |extra: &str| {
        format!(r#"<testsuite><testcase classname="{private}" name="ok"/>{extra}</testsuite>"#)
    };
    let failure = format!(r#"<testcase name="{private}"><failure/></testcase>"#);
    let shadow = r#"<testcase classname="other" name="ok"/>"#;
    let dir = demo.dir.join("out/reports");
    let root = demo.dir.join(".keelume");
    for (extra, code) in [("", 0), (&failure[..], 1), (shadow, 2)] {
        write(&demo.dir.join("out/pass.xml"), &xml(extra));
        let current = with_run(&demo, &["--report-dir", "out/reports"]).report(code);
        let after = demo.check(&WITH_PASS).report(code);
        assert_eq!(current["obligations"], after["obligations"]);
        assert_eq!(current["counts"], after["counts"]);
        if code == 2 {
            assert_eq!(
                gaps(&after)[0],
                owed("INCOMPLETE", &["ambiguous_locator unit:ok"])
            );
        }
        let mut texts = vec![
            reported(&dir, "keelume-report.json"),
            reported(&dir, "keelume-report.md"),
        ];
        for name in receipts(&root) {
            let text = reported(&root.join("evidence"), &name);
            assert!(text.contains("::ok"));
            texts.push(text);
        }
        for text in texts {
            for secret in [PATH_CANARY, USER_CANARY, SECRET_CANARY] {
                assert!(!text.contains(secret), "{text}");
            }
        }
    }
    // A raw supplied receipt is subject to the same output policy.
    let mut raw = receipt(current_tree(&demo).as_str(), &"0".repeat(40));
    raw["results"][1]["id"] = json!(private);
    raw["results"][1]["outcome"] = json!("fail");
    raw["counts"] = json!({"passed": 1, "failed": 1, "skipped": 0});
    write(&demo.dir.join("out/raw.json"), &raw.to_string());
    demo.check(&["--evidence", "receipt=out/raw.json"])
        .report(2);
}

fn current_tree(demo: &Demo) -> String {
    demo.check(&[]).report(2)["tree_sha"]
        .as_str()
        .unwrap()
        .to_owned()
}

#[test]
fn p15a_decoder_errors_do_not_echo_values() {
    let demo = Demo::new("private-fields", false, |_| {});
    let (tree, commit) = head(&demo);
    let mut raw = receipt(&tree, &commit);
    raw["results"][0]["outcome"] = json!(SECRET_CANARY);
    write(&demo.dir.join(STORED), &raw.to_string());
    assert_eq!(
        demo.check(&[]).config_error(),
        "evidence/EV-0123456789ab.json: invalid receipt"
    );
    let text = demo_files(false)[PROJECT].replace("junit", USER_CANARY);
    write(&demo.dir.join(PROJECT), &text);
    assert_eq!(
        demo.check(&[]).config_error(),
        "keelume.toml: invalid TOML record near line 11"
    );
}

#[test]
fn p08a_project_errors_locate_one_line_without_running_or_publishing() {
    let demo = Demo::new("project-lines", false, |_| {});
    let run = || with_run(&demo, &["--report-dir", "out/reports"]);
    assert_eq!(run().report(0)["verdict"], "PASS");
    assert_eq!(taken(&demo), "emit.py\n");
    let lookup = demo.check(&AS_OF).report(0);
    assert_eq!(lookup["inputs"][0]["source"], "automatic_receipt");

    let root = demo.dir.join(".keelume");
    let reports = demo.dir.join("out/reports");
    let saved = || {
        let names = receipts(&root);
        assert_eq!(names.len(), 1);
        let receipt = reported(&root.join("evidence"), &names[0]);
        let files = ["json", "md"].map(|ext| reported(&reports, &format!("keelume-report.{ext}")));
        (names, receipt, files)
    };
    let before = saved();
    let project = demo.dir.join(PROJECT);
    let valid = format!("{}# caf\u{e9}\n", demo_files(false)[PROJECT]);
    for fault in [
        format!("cwd = '/{PATH_CANARY}'"),
        format!("\"{USER_CANARY}\\n\\u001b\" = 1"),
        format!("timeout_seconds = '{SECRET_CANARY}'"),
        format!("format = '{SECRET_CANARY}'"),
        "bad = ]".to_owned(),
        "unfinished = [".to_owned(),
    ] {
        let text = format!("{valid}{fault}");
        for input in [text.replace('\n', "\r\n"), text] {
            write(&project, &input);
            assert_eq!(
                run().config_error(),
                "keelume.toml: invalid TOML record near line 14"
            );
            assert_eq!(taken(&demo), "");
            assert_eq!(saved(), before);
        }
    }
    write(&project, &valid.replace('\n', "\r\n"));
    assert_eq!(demo.check(&AS_OF).report(0), lookup);
}

#[test]
fn p08a_project_errors_keep_precedence_and_omit_unreliable_lines() {
    let demo = Demo::new("project-fallback", false, |_| {});
    let project = demo.dir.join(PROJECT);
    let check = |bytes: &[u8], reason: &str| {
        fs::write(&project, bytes).unwrap();
        assert_eq!(
            demo.check(&[]).config_error(),
            format!("keelume.toml: {reason}")
        );
    };
    let good = &demo_files(false)[PROJECT];
    let prefix = good.split_once("[checks.unit]").unwrap().0;
    let invalid = "invalid TOML record";
    for text in [
        good.replace("id = \"demo\"\n", ""),
        format!("checks.unit = {{\nformat = 'junit'\n}}\n{prefix}"),
        format!("status = false\n{good}"),
        format!("{good}bad = '''unfinished\n  "),
        good.replace("\"junit\"", "42\ncwd = '.'"),
    ] {
        check(text.as_bytes(), invalid);
    }
    let wrong_version = good.replace("schema_version = 1", "schema_version = 2");
    check(
        format!("{wrong_version}cwd = '.'").as_bytes(),
        "unsupported_schema_version",
    );
    check(
        b"schema_version = 2\nbad = ]",
        "invalid TOML record near line 2",
    );
    check(&[0xff], "the file is not UTF-8");
    check(&vec![0xff; 4 * 1024 * 1024 + 1], "the file is over 4 MiB");
    check(
        format!("{good}timeout_seconds = 3601").as_bytes(),
        "timeout_seconds is outside 1 to 3600",
    );

    write(&project, good);
    write(&demo.dir.join(INV), "bad = ]");
    assert_eq!(
        demo.check(&[]).config_error(),
        "invariants/INV-001.toml: invalid TOML record"
    );
}

#[test]
fn p08a_a_project_error_can_come_from_the_base() {
    let demo = Demo::new("project-base", false, edit(PROJECT, "junit", USER_CANARY));
    write(&demo.dir.join(PROJECT), &demo_files(false)[PROJECT]);
    demo.scratch
        .git(&demo.dir, &["commit", "-qam", "Repair the project"]);
    assert_eq!(
        demo.check(&[]).config_error(),
        "keelume.toml: invalid TOML record near line 11"
    );
    let impact = demo
        .keelume(&["impact", "B", "HEAD", "--format", "json"])
        .report(2);
    assert_eq!(impact["unknown_sides"], json!(["base"]));
}

#[test]
fn p12a_a_later_check_cannot_restore_an_index_flag_and_hide_an_intermediate_change() {
    let demo = Demo::new("hidden-mid-run", false, |files| {
        files.get_mut(PROJECT).unwrap().push_str(
            "[checks.verify_restore]\ncommand = [\"python3\", \"emit.py\", \"pass\"]\nformat = \"junit\"\noutput = \"out/unit.xml\"\n",
        );
        edit(INV, "unit:demo::deny", "verify_restore:demo::deny")(files);
        let set = "import subprocess\nflag = '--assume-unchanged' if len(sys.argv) == 1 else '--no-assume-unchanged'\nsubprocess.check_call(['git', 'update-index', flag, 'src/a.rs'])\n";
        files.insert("emit.py", emit(&format!("{set}{COPY}")));
    });
    let report = with_run(&demo, &[]).report(2);
    assert_eq!(codes(&report, "findings"), ["tree_changed unit"]);
    assert_eq!(report["counts"], Value::Null);
    assert_eq!(taken(&demo), "emit.py\n");
    assert!(receipts(&demo.dir.join(".keelume")).is_empty());
}
