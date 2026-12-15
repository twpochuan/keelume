//! Evidence regressions, committed record sizes and writer destinations.

use super::fixture::{
    AS_OF, COPY, DEC, Demo, GO_PASS, INV, PROJECT, Run, SECRET_CANARY, demo_files, edit, emit,
    junit, status, write,
};
use super::{WITH_PASS, codes, gaps, owed, planned, receipts, reported, taken, with_run};
use serde_json::json;
use std::fs;

fn extra_cases(outcome: &str) -> String {
    let extra = format!(
        r#"<testcase name="{SECRET_CANARY}">{outcome}</testcase>
<testcase name="other">{outcome}</testcase></testsuite>"#
    );
    junit("")
        .replace("tests=\"2\"", "tests=\"4\"")
        .replace("</testsuite>", &extra)
}

#[test]
fn p14c_a_partial_pass_reports_failures_in_every_format_and_on_reuse() {
    let demo = Demo::new("p14c", false, |files| {
        files.insert("emit.py", emit(&format!("{COPY}sys.exit(1)\n")));
        files.insert("out/pass.xml", extra_cases("<failure/>"));
    });
    let run = with_run(&demo, &["--report-dir", "out/r"]);
    let dir = demo.dir.join("out/r");
    assert_eq!(reported(&dir, "keelume-report.json"), run.stdout);
    let markdown = reported(&dir, "keelume-report.md");
    assert!(!markdown.contains(SECRET_CANARY));
    assert!(markdown.contains("unlisted_failed_case"));
    for report in [run.report(0), demo.check(&AS_OF).report(0)] {
        assert_eq!(report["verdict"], "PASS");
        assert_eq!(report["findings"], json!([]));
        assert_eq!(
            report["counts"],
            json!({"passed": 2, "failed": 2, "skipped": 0})
        );
        assert_eq!(codes(&report, "notices"), ["unlisted_failed_case unit"]);
    }
    let compact = status(&demo, &["--compact", "--format", "json"]).report(0);
    assert_eq!(compact["pending_count"], 0);
    assert_eq!(taken(&demo), "emit.py\n");
    for format in ["text", "markdown"] {
        for more in [&["--run"][..], &[]] {
            let run = demo.keelume(&[&["check", "--format", format][..], more].concat());
            assert_eq!((run.code, run.stderr.as_str()), (0, ""));
            assert_eq!(run.stdout.matches("unlisted_failed_case").count(), 1);
        }
        assert_eq!(taken(&demo), "emit.py\n");
    }
    let root = demo.dir.join(".keelume");
    let files = receipts(&root);
    assert_eq!(files.len(), 1);
    assert!(!reported(&root.join("evidence"), &files[0]).contains(SECRET_CANARY));

    // The same failed cases become blocking when the whole check is required.
    let bare = Demo::new("p14c-bare", false, edit(INV, "unit:demo::ok", "unit"));
    write(&bare.dir.join("out/pass.xml"), &extra_cases("<failure/>"));
    let report = bare.check(&WITH_PASS).report(1);
    assert_eq!(report["notices"], json!([]));
    let missing = report["obligations"][0]["missing"].as_array().unwrap();
    assert_eq!(missing.len(), 2);
    assert!(missing.iter().all(|gap| gap["code"] == "failed_case"));
    for format in ["text", "markdown"] {
        let args = [
            &["check", "--base", "B", "--format", format][..],
            &WITH_PASS,
        ]
        .concat();
        let run = bare.keelume(&args);
        assert_eq!(run.code, 1);
        let (opening, _) = run.stdout.split_once("\n\n").unwrap();
        assert!(opening.contains("violations: 1\n"));
        assert_eq!(opening.matches("failed_case: ").count(), 1);
    }
}

#[test]
fn p14c_notices_name_each_affected_check_once_on_a_pass_only() {
    let demo = Demo::new("p14c-inputs", false, |files| {
        let other = "\n[checks.other]\ncommand = [\"other\"]\nformat = \"junit\"\n";
        files.get_mut(PROJECT).unwrap().push_str(other);
        edit(INV, "unit:demo::deny", "other:demo::deny")(files);
        files.insert("out/mixed.xml", extra_cases("<failure/>"));
        files.insert("out/skip-extra.xml", extra_cases("<skipped/>"));
    });
    let unit = ["--evidence", "unit=out/mixed.xml"];
    let other = ["--evidence", "other=out/mixed.xml"];
    let skipped = ["--evidence", "other=out/skip-extra.xml"];
    let fail = ["--evidence", "unit=out/fail.xml"];
    let notices = |inputs: &[[&str; 2]], code| {
        let report = demo.check(&inputs.concat()).report(code);
        codes(&report, "notices")
    };
    assert_eq!(
        notices(&[unit, unit, other], 0),
        ["unlisted_failed_case other", "unlisted_failed_case unit"]
    );
    assert_eq!(notices(&[unit, skipped], 0), ["unlisted_failed_case unit"]);
    assert!(notices(&[WITH_PASS, skipped], 0).is_empty());
    assert!(notices(&[fail, other], 1).is_empty());
    assert!(notices(&[unit], 2).is_empty());
    assert!(notices(&[unit, fail, other], 2).is_empty());
}

#[test]
fn p14b_ambiguity_keeps_confirmed_gaps_for_bare_and_named_cases() {
    let demo = Demo::new("p14b", false, |files| {
        edit(INV, "unit:demo::deny", "unit")(files);
        let twice = junit("").replace(
            "</testsuite>",
            r#"<testcase name="ok" classname="demo"/></testsuite>"#,
        );
        files.insert("out/twice.xml", twice);
        files.insert("out/error.xml", junit("<error/>"));
    });
    let ambiguous = "ambiguous_locator unit:demo::ok";
    let failed = owed("INCOMPLETE", &[ambiguous, "failed_case unit:demo::ok"]);
    let skipped = owed("INCOMPLETE", &[ambiguous, "not_executed unit:demo::ok"]);
    let twice = ["--evidence", "unit=out/twice.xml"];
    for (file, expected) in [
        ("pass", owed("INCOMPLETE", &[ambiguous])),
        ("fail", failed.clone()),
        ("skip", skipped.clone()),
        ("error", skipped),
    ] {
        let spec = format!("unit=out/{file}.xml");
        let clear = ["--evidence", spec.as_str()];
        for inputs in [[clear, clear, twice], [twice, clear, clear]] {
            let report = demo.check(&inputs.concat()).report(2);
            assert_eq!(gaps(&report), [expected.clone(), expected.clone()]);
        }
    }
    // Only the run earns a receipt. Its failure stands alone on the next check.
    write(&demo.dir.join("out/pass.xml"), &junit("<failure/>"));
    assert_eq!(
        gaps(&with_run(&demo, &twice).report(2)),
        [failed.clone(), failed]
    );
    let failure = owed("VIOLATION", &["failed_case unit:demo::ok"]);
    assert_eq!(gaps(&demo.check(&[]).report(1)), [failure.clone(), failure]);
    assert_eq!(taken(&demo), "emit.py\n");
    assert_eq!(receipts(&demo.dir.join(".keelume")).len(), 1);
}

#[test]
fn p15c_go_rejects_a_blank_action_without_reviving_an_old_pass() {
    let demo = Demo::new("p15c", false, |files| {
        edit(PROJECT, "\"junit\"", "\"go-test\"")(files);
        edit(INV, "demo::ok", "TestOk")(files);
        edit(INV, "demo::deny", "TestOk")(files);
    });
    let input = demo.dir.join("out/pass.xml");
    let root = demo.dir.join(".keelume");
    let event = r#"{"Action":"future","Package":"q","Test":"TestY"}"#;
    let output = format!("{GO_PASS}{event}\n");
    write(&input, &output);
    with_run(&demo, &[]).report(0);
    let before = receipts(&root);
    assert_eq!(before.len(), 1);
    write(&input, &output.replace("future", "  "));
    assert_eq!(
        demo.check(&WITH_PASS).config_error(),
        "an evidence input is malformed"
    );
    demo.check(&[]).report(0);
    let report = with_run(&demo, &[]).report(2);
    assert_eq!(codes(&report, "findings"), ["not_run unit"]);
    assert_eq!(receipts(&root), before);
    let next = demo.check(&[]).report(2);
    assert!(next["counts"].is_null());
    assert_eq!(
        gaps(&next)[0],
        owed("INCOMPLETE", &["no_evidence unit:TestOk"])
    );
}

#[test]
fn p15d_only_unqualified_disabled_marks_a_junit_case_skipped() {
    let demo = Demo::new("p15d", false, |_| {});
    for (attrs, body, outcome, code) in [
        (
            "",
            "<properties><property name='status' value='disabled'/></properties>",
            "pass",
            0,
        ),
        (
            "status='run'",
            "<system-out>disabled</system-out>",
            "pass",
            0,
        ),
        ("status='Disabled'", "", "pass", 0),
        ("status='disabled '", "", "pass", 0),
        ("x:status='disabled'", "", "pass", 0),
        ("x:status='disabled' status='run'", "", "pass", 0),
        ("status='run' x:status='disabled'", "", "pass", 0),
        ("x:status='run' status='disabled'", "", "skip", 2),
        ("status='disabled' x:status='run'", "", "skip", 2),
        ("status='disab&#108;ed'", "", "skip", 2),
        ("status='run'", "<skipped/>", "skip", 2),
        ("status='disabled'", "<skipped/><error/>", "error", 2),
        ("status='disabled'", "<error/><failure/>", "fail", 1),
    ] {
        let xml = format!(
            r#"<testsuite xmlns:x="urn:demo" status="disabled">
            <testcase classname="demo" name="ok" {attrs}>{body}</testcase>
            <testcase classname="demo" name="deny"/></testsuite>"#
        );
        write(&demo.dir.join("out/case.xml"), &xml);
        let report = demo
            .check(&["--coverage", "--evidence", "unit=out/case.xml"])
            .report(code);
        let cases = &report["obligations"][0]["cases"];
        assert_eq!(cases[0]["matches"][0]["outcome"], outcome, "{xml}");
        assert_eq!(gaps(&report)[1], owed("PASS", &[]));
    }
}

#[test]
fn p15d_disabled_cases_stay_unexecuted_on_import_run_and_reuse() {
    let disabled = junit("").replace("name=\"ok\"", "name=\"ok\" status=\"disabled\"");
    let demo = Demo::new("p15d-run", false, |files| {
        files.insert("out/disabled.xml", disabled.clone());
        files.insert("out/error.xml", junit("<error/>"));
        files.insert(
            "out/twice.xml",
            disabled.replace(
                "</testsuite>",
                "<testcase name='ok' classname='demo'/></testsuite>",
            ),
        );
    });
    let import = ["--evidence", "unit=out/disabled.xml"];
    let conflict = demo.check(&[import, WITH_PASS].concat()).report(2);
    assert_eq!(conflict["verdict"], "CONFLICT");
    assert_eq!(
        gaps(&conflict)[0],
        owed("CONFLICT", &["contradictory_evidence unit:demo::ok"])
    );
    let twice = demo.check(&["--evidence", "unit=out/twice.xml"]).report(2);
    assert_eq!(
        gaps(&twice)[0],
        owed("INCOMPLETE", &["ambiguous_locator unit:demo::ok"])
    );
    let gap = owed("INCOMPLETE", &["not_executed unit:demo::ok"]);
    let error = demo
        .check(&[import, ["--evidence", "unit=out/error.xml"]].concat())
        .report(2);
    assert_eq!(gaps(&error)[0], gap);

    write(&demo.dir.join("out/pass.xml"), &disabled);
    for (run, source) in [
        (demo.check(&import), "unbound_import"),
        (with_run(&demo, &[]), "current_run"),
        (demo.check(&[]), "automatic_receipt"),
    ] {
        let report = run.report(2);
        assert_eq!(report["inputs"][0]["source"], source);
        assert_eq!(
            report["counts"],
            json!({"passed": 1, "failed": 0, "skipped": 1})
        );
        assert_eq!(gaps(&report), [gap.clone(), owed("PASS", &[])]);
    }
    assert_eq!(taken(&demo), "emit.py\n");
    assert_eq!(receipts(&demo.dir.join(".keelume")).len(), 1);
}

#[test]
fn p15d_disabled_cases_count_for_bare_checks_and_required_ids() {
    let xml = junit("").replace("name=\"ok\"", "name=\"ok\" status=\"disabled\"");
    let bare = Demo::new("p15d-bare", false, edit(INV, "unit:demo::ok", "unit"));
    write(&bare.dir.join("out/pass.xml"), &xml);
    let report = bare.check(&WITH_PASS).report(2);
    assert_eq!(
        report["obligations"][0]["missing"][0]["code"],
        "not_executed"
    );
    assert_eq!(gaps(&report)[1], owed("PASS", &[]));

    for required in [false, true] {
        let demo = Demo::new("p15d-required", false, |files| {
            edit(INV, "unit:demo::ok", "unit:demo::deny")(files);
            if required {
                files
                    .get_mut(PROJECT)
                    .unwrap()
                    .push_str("required_ids = [\"demo::ok\"]\n");
            }
        });
        write(&demo.dir.join("out/pass.xml"), &xml);
        let (code, expected) = if required {
            (2, owed("INCOMPLETE", &["not_executed unit:demo::ok"]))
        } else {
            (0, owed("PASS", &[]))
        };
        let report = demo.check(&WITH_PASS).report(code);
        assert_eq!(report["counts"]["skipped"], 1);
        assert_eq!(gaps(&report), [expected.clone(), expected]);
    }
}

#[test]
fn p08_committed_records_accept_four_mib_and_reject_the_next_byte_by_name() {
    let mut text = demo_files(true)[DEC].clone();
    text.push('#');
    text.push_str(&"x".repeat(4 * 1024 * 1024 - text.len()));
    let demo = Demo::new("p08-blob", true, |files| {
        files.insert(DEC, text.clone());
    });
    let at_head = [&AS_OF[..], &["--head", "HEAD"]].concat();
    demo.check(&at_head).report(0);
    let path = demo.dir.join(DEC);
    write(&path, &format!("{text}x"));
    demo.scratch
        .git(&demo.dir, &["commit", "-qam", "One byte over"]);
    // Keep the working copy valid. Only the committed record is oversized.
    write(&path, &text);
    demo.check(&AS_OF).report(0);
    let reason = "decisions/DEC-0001.toml: the file is over 4 MiB";
    assert_eq!(demo.check(&at_head).config_error(), reason);
    let run = demo.keelume(&["check", "--run", "--as-of", "2027-02-01"]);
    assert_eq!(run.config_error(), reason);
    assert_eq!(taken(&demo), "");
}

#[test]
fn p20_an_existing_project_id_reserves_its_decision_number() {
    let demo = Demo::new(
        "p20-reserved",
        false,
        edit(PROJECT, "id = \"demo\"", "id = \"DEC-0001\""),
    );
    assert_eq!(
        planned::decide(&demo, "approve", "INV-001", &[]),
        "DEC-0002"
    );
    demo.check(&WITH_PASS).report(0);
}

fn review_seat(demo: &Demo, seat: &str) -> Run {
    demo.keelume(&[
        "review",
        "--wp",
        "WP-001",
        "--seat",
        seat,
        "--by",
        "eve",
        "--requirement-coverage",
        "pass",
        "--verification-sufficiency",
        "pass",
    ])
}

#[test]
fn p21_a_case_alias_cannot_replace_another_seats_review() {
    let demo = planned::setup("p21-alias", |files| {
        edit(PROJECT, "security", "Review")(files);
        edit(planned::WP, "risk_tags = []", "risk_tags = [\"authority\"]")(files);
    });
    let dir = demo.dir.join(".keelume/reviews/WP-001");
    let first = dir.join("review.toml");
    let original = fs::read_to_string(&first).unwrap();
    let aliases = fs::metadata(dir.join("Review.toml")).is_ok();
    let run = review_seat(&demo, "Review");
    assert_eq!(fs::read_to_string(first).unwrap(), original);
    if aliases {
        run.config_error();
        let report = demo.check(&WITH_PASS).report(2);
        assert_eq!(codes(&report, "findings"), ["missing_seat WP-001/Review"]);
    } else {
        assert_eq!(run.code, 0, "{run:?}");
        demo.check(&WITH_PASS).report(0);
    }
}

#[test]
fn p20_and_p21_writers_never_publish_under_a_parent_case_alias() {
    let demo = planned::unreviewed("p20-parent-alias", |_| {});
    planned::pass_review(&demo, "PLAN-001");
    let root = demo.dir.join(".keelume");
    let attempt = |alias: &str, exact: &str, write: &dyn Fn() -> Run| {
        let dir = root.join(alias);
        fs::create_dir(&dir).unwrap();
        let aliases = fs::metadata(root.join(exact)).is_ok();
        let mut run = write();
        if aliases {
            run.config_error();
            fs::remove_dir(&dir).expect("the alias is still empty");
            run = write();
        }
        assert_eq!(run.code, 0, "{run:?}");
    };
    attempt("Decisions", "decisions", &|| {
        demo.keelume(&[
            "decide", "approve", "--target", "WP-001", "--by", "alice", "--reason", "r",
        ])
    });
    super::record(&demo, "DEC-0001");
    attempt("reviews/wp-001", "reviews/WP-001", &|| {
        review_seat(&demo, "review")
    });
    demo.check(&WITH_PASS).report(0);
}
