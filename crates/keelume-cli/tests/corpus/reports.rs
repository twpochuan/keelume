//! Report publication, evidence sources, comparison endpoints and visible violations.

use super::fixture::{
    AS_OF, CHECK, Demo, INV, SECRET_CANARY, USER_CANARY, demo_files, edit, init_text, put, status,
    write,
};
use super::planned::{PLAN, WP, commit, decide, pass_review, planned, second_wp, setup};
use super::{PASS_SHA256, UNCLEAN, UNWRITTEN, WITH_PASS, receipts, reported, taken, with_run};
use serde_json::json;
use std::{fs, process::Stdio, sync::mpsc, thread, time::Duration, time::Instant};

/// The `--format markdown` report of the fixture with `pass`.
fn markdown_with_pass(demo: &Demo) -> String {
    let args = [&CHECK[..3], &["--format", "markdown"], &AS_OF, &WITH_PASS].concat();
    let run = demo.keelume(&args);
    assert_eq!((run.code, run.stderr.as_str()), (0, ""), "{run:?}");
    run.stdout
}

#[test]
fn p11_run_runs_each_named_check_once_and_writes_the_reports() {
    let demo = Demo::new("p11", false, |_| {});
    // The run's output counts as the same bytes given by `--evidence` (R1.1), compared before
    // the run leaves its receipt.
    let supplied = demo.check(&[&AS_OF[..], &WITH_PASS].concat());
    let markdown = markdown_with_pass(&demo);
    let run = with_run(&demo, &["--report-dir", "out/r"]);
    let report = run.report(0);
    assert_eq!(taken(&demo), "emit.py\n");
    assert_eq!(run.stdout, supplied.stdout);
    assert_eq!(
        report["counts"],
        json!({"passed": 2, "failed": 0, "skipped": 0})
    );
    for obligation in report["obligations"].as_array().unwrap() {
        assert_eq!(obligation["evidence_method"], "direct");
        assert_eq!(obligation["evidence"], json!([PASS_SHA256]));
    }
    // R2.13: the `--format json` and `--format markdown` texts, in a directory created.
    let dir = demo.dir.join("out/r");
    assert_eq!(reported(&dir, "keelume-report.json"), run.stdout);
    let imported = "current_run=0 imported_report=1";
    let executed = "current_run=1 imported_report=0";
    assert!(markdown.contains(imported));
    assert_eq!(
        reported(&dir, "keelume-report.md"),
        markdown.replace(imported, executed)
    );
    // From now on the head side holds the run's receipt, of those bytes.
    assert_eq!(receipts(&demo.dir.join(".keelume")).len(), 1);
    let supplied = demo.check(&[&AS_OF[..], &WITH_PASS].concat());
    let markdown = markdown_with_pass(&demo);

    // T1b: started in `src/`, the command still runs at the top, and the report directory is
    // relative to the current directory.
    let args = [
        &CHECK[..],
        &AS_OF,
        &["--run", "--report-dir", "../out/t1b/nested"],
    ]
    .concat();
    let from_src = demo.scratch.keelume(&demo.dir.join("src"), &args, &[]);
    assert_eq!(from_src.stdout, supplied.stdout);
    assert_eq!(taken(&demo), "emit.py\n");
    let dir = demo.dir.join("out/t1b/nested");
    assert_eq!(reported(&dir, "keelume-report.json"), supplied.stdout);

    // Without `--run`, stdout follows `--format` and the files do not.
    let more = ["--report-dir", "out/r"];
    let args = [
        &CHECK[..3],
        &["--format", "text"],
        &AS_OF,
        &WITH_PASS,
        &more,
    ]
    .concat();
    let text = demo.keelume(&args);
    assert_eq!((text.code, text.stderr.as_str()), (0, ""), "{text:?}");
    assert!(!text.stdout.starts_with('{') && text.stdout != markdown);
    let dir = demo.dir.join("out/r");
    assert_eq!(reported(&dir, "keelume-report.json"), supplied.stdout);
    assert_eq!(reported(&dir, "keelume-report.md"), markdown);
    assert_eq!(taken(&demo), "");

    // R2.14: exit 3 writes no report, and a directory that cannot be written is exit 3.
    let refused = with_run(&demo, &["--head", "B", "--report-dir", "out/none"]);
    assert_eq!(refused.config_error(), UNCLEAN);
    assert!(fs::metadata(demo.dir.join("out/none")).is_err());
    let more = ["--report-dir", "out/pass.xml"];
    let reason = demo.check(&[&AS_OF[..], &WITH_PASS, &more].concat());
    assert_eq!(reason.config_error(), UNWRITTEN);

    // R1.7: Waived, nothing runs.
    let waived = Demo::new("p11-waived", true, |_| {});
    let report = with_run(&waived, &["--report-dir", "out/r"]).report(0);
    let saved = reported(&waived.dir.join("out/r"), "keelume-report.md");
    assert!(saved.contains("evidence_inputs: current_run=0 imported_report=0"));
    for obligation in report["obligations"].as_array().unwrap() {
        assert_eq!(obligation["evidence_method"], "none");
    }
    assert_eq!(taken(&waived), "");
}

#[test]
fn p26_report_counts_distinct_inputs_by_source_even_when_the_method_is_direct() {
    let demo = Demo::new("input-sources", false, |_| {});
    let check = |more: &[&str], exit, [run, native, same, other]: [usize; 4]| {
        let args = [&CHECK[..3], &AS_OF, more].concat();
        let result = demo.keelume(&args);
        assert_eq!(result.code, exit, "{result:?}");
        let line = format!(
            "evidence_inputs: current_run={run} imported_report={native} \
             same_commit_receipt={same} other_commit_receipt={other}"
        );
        assert!(result.stdout.lines().any(|l| l == line), "{result:?}");
        result.stdout
    };
    check(&[], 2, [0, 0, 0, 0]);
    check(&[WITH_PASS, WITH_PASS].concat(), 0, [0, 1, 0, 0]);
    let save = ["--format", "markdown", "--report-dir", "out/r"];
    let args = [&["--run"][..], &WITH_PASS, &save].concat();
    let markdown = demo.keelume(&[&CHECK[..3], &AS_OF, &args].concat());
    assert_eq!(markdown.code, 0);
    assert!(
        markdown
            .stdout
            .contains("- evidence_inputs: current_run=1 imported_report=0")
    );
    assert_eq!(
        reported(&demo.dir.join("out/r"), "keelume-report.md"),
        markdown.stdout
    );
    check(&[], 0, [0, 0, 1, 0]);
    check(&WITH_PASS, 0, [0, 1, 0, 0]);
    let conflict = check(&["--evidence", "unit=out/fail.xml"], 2, [0, 1, 1, 0]);
    assert!(conflict.contains("contradictory_evidence"));

    let name = &receipts(&demo.dir.join(".keelume"))[0];
    let spec = format!("receipt=.keelume/evidence/{name}");
    demo.scratch
        .git(&demo.dir, &["commit", "-qm", "H2", "--allow-empty"]);
    check(&["--head", "HEAD", "--evidence", &spec], 0, [0, 0, 0, 1]);
    fs::copy(demo.dir.join("out/fail.xml"), demo.dir.join("out/pass.xml")).unwrap();
    check(&["--run"], 1, [1, 0, 0, 0]);
    assert_eq!(taken(&demo), "emit.py\nemit.py\n");
}

#[test]
fn selection_distinguishes_a_done_wp_from_its_plan() {
    let demo = setup("selection-done", edit(WP, "active", "done"));
    let plan = ["--plan", "PLAN-001"];
    let wp = ["--wp", "WP-001"];
    let both = [plan, wp].concat();
    // All four judgments have the same obligations and identical JSON v1.
    let json = demo.check(&[&AS_OF[..], &WITH_PASS].concat());
    assert!(json.report(0).get("selection").is_none());
    for (selectors, mode, ids) in [
        (&[][..], "default", r#"["PLAN-001"]"#),
        (&plan, "explicit", r#"["PLAN-001"]"#),
        (&both, "explicit", r#"["PLAN-001","WP-001"]"#),
        (&wp, "explicit", r#"["WP-001"]"#),
    ] {
        let args = [&CHECK[..3], &AS_OF, &WITH_PASS, selectors].concat();
        let text = demo.keelume(&[&args[..], &["--report-dir", "out/r"]].concat());
        let md = demo.keelume(&[&args[..], &["--format", "markdown"]].concat());
        assert_eq!((text.code, md.code), (0, 0));
        let dir = demo.dir.join("out/r");
        assert_eq!(reported(&dir, "keelume-report.md"), md.stdout);
        assert_eq!(reported(&dir, "keelume-report.json"), json.stdout);
        for (report, line) in [
            (&text.stdout, format!("selection: {mode} {ids}")),
            (&md.stdout, format!("- selection: {mode} `{ids}`")),
        ] {
            assert_eq!(report.matches("selection: ").count(), 1, "{report}");
            assert!(report.contains(&format!(
                "other_commit_receipt=0\n{line}\n\nschema_version: 1\n"
            )));
        }
    }
}

#[test]
fn selection_lists_implicit_and_repeated_packages_once_in_id_order() {
    let demo = setup("selection-order", second_wp);
    pass_review(&demo, "WP-002");
    let plan = ["--plan", "PLAN-001"];
    let repeated = ["--wp", "WP-002", "--wp", "WP-001", "--wp", "WP-002"];
    let combined = [&repeated[..], &plan].concat();
    for selectors in [&plan[..], &combined] {
        let run = demo.keelume(&[&CHECK[..3], &WITH_PASS, selectors].concat());
        assert_eq!(run.code, 0, "{run:?}");
        let expected = r#"selection: explicit ["PLAN-001","WP-001","WP-002"]"#;
        assert!(run.stdout.lines().any(|line| line == expected), "{run:?}");
    }
}

#[test]
fn selection_shows_an_empty_set_only_when_work_exists() {
    let done = setup("selection-empty", |files| {
        edit(PLAN, "active", "done")(files);
        edit(WP, "active", "done")(files);
    });
    let inv = Demo::new("selection-inv", false, |_| {});
    let observed = Demo::new("selection-observed", false, |files| {
        files.retain(|path, _| !path.starts_with(".keelume/"));
    });
    for (format, empty) in [
        ("text", "selection: default []"),
        ("markdown", "- selection: default `[]`"),
    ] {
        let args = ["check", "--format", format];
        let configured = [&args[..], &WITH_PASS].concat();
        let run = done.keelume(&configured);
        assert_eq!(run.code, 0, "{run:?}");
        assert!(run.stdout.lines().any(|line| line == empty), "{run:?}");
        for run in [
            inv.keelume(&configured),
            observed.keelume(&[&args[..], &["--allow-unconfigured"]].concat()),
        ] {
            assert_eq!(run.code, 0, "{run:?}");
            assert!(!run.stdout.contains("selection:"));
        }
    }
}

#[test]
fn p11_a_root_locked_elsewhere_is_a_configuration_error_after_10_s() {
    let demo = Demo::new("p11-lock", false, |_| {});
    let root = demo.dir.join(".keelume");
    let lock = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(root.join(".keelume.lock"))
        .expect("the lock file opens");
    lock.lock().expect("the test takes the lock");
    // Another thread of the test process holds it until it is told to let go.
    let (release, held) = mpsc::channel::<()>();
    let holder = thread::spawn(move || {
        let _ = held.recv();
        drop(lock);
    });
    // Readers never take the lock, nor does a run that leaves no receipt: one of a work tree
    // that is not clean writes its report files at once.
    assert_eq!(demo.check(&AS_OF).report(2)["verdict"], "INCOMPLETE");
    status(&demo, &["--format", "json"]).report(0);
    let source = demo.dir.join("src/a.rs");
    write(&source, "pub fn a() {}\n");
    let report = with_run(&demo, &["--report-dir", "out/dirty"]).report(0);
    assert_eq!(report["verdict"], "PASS");
    assert_eq!(taken(&demo), "emit.py\n");
    assert!(fs::metadata(demo.dir.join("out/dirty/keelume-report.json")).is_ok());
    demo.scratch
        .git(&demo.dir, &["checkout", "-q", "--", "src/a.rs"]);
    assert_eq!(receipts(&root), Vec::<String>::new());

    // A clean run waits 10 s for the lock, then exits 3 having written nothing.
    let start = Instant::now();
    let locked = with_run(&demo, &["--report-dir", "out/r"]);
    let elapsed = start.elapsed();
    release.send(()).expect("the holder waits");
    holder.join().expect("the holder lets go");
    assert_eq!(locked.config_error(), "the governance root is locked");
    assert_eq!(taken(&demo), "emit.py\n");
    assert_eq!(receipts(&root), Vec::<String>::new());
    assert!(fs::metadata(demo.dir.join("out/r")).is_err());
    // Once it is free, the run writes both. The locked run took that long and its wait, which
    // is 10 s and under 12 s on a host of any speed.
    let start = Instant::now();
    assert_eq!(with_run(&demo, &["--report-dir", "out/r"]).code, 0);
    let free = start.elapsed();
    assert!(elapsed >= Duration::from_secs(10), "{elapsed:?}");
    assert!(elapsed < free + Duration::from_secs(12), "{elapsed:?}");
    assert_eq!(receipts(&root).len(), 1);
    assert!(fs::metadata(demo.dir.join("out/r/keelume-report.md")).is_ok());
}

#[test]
fn a_root_that_cannot_take_a_receipt_is_a_configuration_error_writing_nothing() {
    let demo = Demo::new("receipt-unwritable", false, |_| {});
    let root = demo.dir.join(".keelume");
    let unwritable = "the governance root cannot be written";
    // A lock file that cannot be opened.
    fs::create_dir_all(root.join(".keelume.lock")).unwrap();
    let reason = with_run(&demo, &["--report-dir", "out/r"]).config_error();
    assert_eq!(reason, unwritable);
    assert!(fs::metadata(demo.dir.join("out/r")).is_err());
    fs::remove_dir(root.join(".keelume.lock")).unwrap();
    // An `evidence` that is not a directory: no report file is written either, nor is one
    // left under a temporary name.
    write(&root.join("evidence"), "");
    let reason = with_run(&demo, &["--report-dir", "out/r"]).config_error();
    assert_eq!(reason, UNWRITTEN);
    assert_eq!(fs::read_dir(demo.dir.join("out/r")).unwrap().count(), 0);
    fs::remove_file(root.join("evidence")).unwrap();
    assert_eq!(taken(&demo), "emit.py\nemit.py\n");
    // Invalid report destinations prevent the command from starting.
    let reason = with_run(&demo, &["--report-dir", "out/pass.xml"]).config_error();
    assert_eq!(reason, UNWRITTEN);
    assert_eq!(receipts(&root), Vec::<String>::new());
    // Nor does a report file whose name a directory holds: the other one is not left alone.
    fs::create_dir_all(demo.dir.join("out/held/keelume-report.json")).unwrap();
    let reason = with_run(&demo, &["--report-dir", "out/held"]).config_error();
    assert_eq!(reason, UNWRITTEN);
    assert_eq!(fs::read_dir(demo.dir.join("out/held")).unwrap().count(), 1);
    assert_eq!(receipts(&root), Vec::<String>::new());
    assert_eq!(taken(&demo), "");
    assert_eq!(with_run(&demo, &[]).report(0)["verdict"], "PASS");
    assert_eq!(receipts(&root).len(), 1);
}

#[test]
fn checks_at_once_leave_whole_report_files() {
    let demo = Demo::new("report-at-once", false, |_| {});
    let alone = demo.check(&AS_OF).stdout;
    let with_pass = demo.check(&[&AS_OF[..], &WITH_PASS].concat()).stdout;
    // No receipt is due, so no lock is taken: each file is the report of one of the two.
    for round in 0..8 {
        let mut checks = Vec::new();
        for more in [&[][..], &WITH_PASS] {
            let keelume = env!("CARGO_BIN_EXE_keelume");
            let mut command = demo.scratch.command(keelume, &demo.dir);
            command.args([&CHECK[..], &AS_OF, more, &["--report-dir", "out/r"]].concat());
            command.stdout(Stdio::piped()).stderr(Stdio::piped());
            checks.push(command.spawn().expect("the binary starts"));
        }
        for check in checks {
            let output = check.wait_with_output().expect("the binary ends");
            assert!(output.stderr.is_empty(), "{round}: {output:?}");
        }
        let written = reported(&demo.dir.join("out/r"), "keelume-report.json");
        assert!(
            written == alone || written == with_pass,
            "{round}: {written}"
        );
        assert_eq!(fs::read_dir(demo.dir.join("out/r")).unwrap().count(), 2);
    }
}

#[test]
fn p24_comparison_identifies_resolved_endpoints() {
    let demo = Demo::new("p24", false, |_| {});
    let git = |args: &[&str]| demo.scratch.git(&demo.dir, args);
    let head = git(&["rev-parse", "HEAD"]).trim().to_owned();
    let base = git(&["rev-parse", "B"]).trim().to_owned();
    let local = demo.keelume(&["check"]);
    assert_eq!(local.code, 2);
    let expected = format!("comparison: HEAD ({head}) -> WORKTREE\n");
    assert!(local.stdout.starts_with(&expected));

    git(&["tag", SECRET_CANARY, "B"]);
    git(&["tag", USER_CANARY, "HEAD"]);
    let refs = ["check", "--base", SECRET_CANARY, "--head", USER_CANARY];
    let save = ["--format", "markdown", "--report-dir", "out/r"];
    let pinned = demo.keelume(&[&refs[..], &AS_OF, &save].concat());
    assert_eq!(pinned.code, 2);
    let expected = format!("- comparison: {base} -> {head}\n");
    assert!(pinned.stdout.starts_with(&expected));
    let dir = demo.dir.join("out/r");
    assert_eq!(reported(&dir, "keelume-report.md"), pinned.stdout);
    assert_eq!(
        reported(&dir, "keelume-report.json"),
        demo.check(&[&AS_OF[..], &["--head", "HEAD"]].concat())
            .stdout
    );
}

#[test]
fn p24_external_policy_has_its_own_baseline() {
    let demo = Demo::new("p24-external", false, |_| {});
    let root = demo.scratch.repo("governance");
    write(&root.join("keelume.toml"), &init_text());
    let args = ["check", "--base", "B", "--head", "HEAD"];
    let check = || {
        let run = demo
            .scratch
            .keelume(&demo.dir, &args, &[("KEELUME_DIR", &root)]);
        assert_eq!(run.code, 2);
        run.stdout
    };
    assert_eq!(
        check().lines().nth(1),
        Some("governance: no external base -> WORKTREE")
    );
    demo.scratch.git(
        &root,
        &["commit", "--allow-empty", "-qm", "Before adoption"],
    );
    assert_eq!(
        check().lines().nth(1),
        Some("governance: no external base -> WORKTREE")
    );
    demo.scratch.commit(&root, &Default::default(), "Adopt");
    assert_eq!(
        check().lines().nth(1),
        Some("governance: external HEAD -> WORKTREE")
    );
}

#[test]
fn p25_missing_evidence_does_not_hide_unauthorized_changes() {
    let demo = Demo::new("p25", false, |_| {});
    let plain = demo.keelume(&CHECK[..3]);
    assert_eq!(plain.code, 2);
    assert!(
        plain
            .stdout
            .contains("verdict: INCOMPLETE\nviolations: 0\nincomplete_obligations: 2\n")
    );

    put(
        &demo,
        INV,
        &demo_files(false)[INV].replace("revision = 1", "revision = 2"),
    );
    commit(&demo);
    let mixed = demo.keelume(&CHECK[..3]);
    assert_eq!(mixed.code, 2);
    let blocked = demo.keelume(&[&CHECK[..3], &["--run"]].concat());
    assert_eq!(blocked.stdout, mixed.stdout);
    assert!(blocked.stdout.contains("evidence_inputs: current_run=0"));
    assert_eq!(taken(&demo), "");
    assert!(mixed.stdout.lines().skip(1).take(4).eq([
        "verdict: INCOMPLETE",
        "violations: 1",
        "  unauthorized_change: \"INV-001\"",
        "incomplete_obligations: 2",
    ]));
    let save = ["--format", "markdown", "--report-dir", "out/r"];
    let md = demo.keelume(&[&CHECK[..3], &save].concat());
    assert_eq!(md.code, 2);
    assert!(md.stdout.lines().skip(1).take(4).eq([
        "- verdict: INCOMPLETE",
        "- violations: 1",
        "  - unauthorized_change: `\"INV-001\"`",
        "- incomplete_obligations: 2",
    ]));
    assert_eq!(
        reported(&demo.dir.join("out/r"), "keelume-report.md"),
        md.stdout
    );

    let pass = [&CHECK[..3], &WITH_PASS].concat();
    let conflict = demo.keelume(&[&pass[..], &["--evidence", "unit=out/fail.xml"]].concat());
    assert_eq!(conflict.code, 2);
    assert!(conflict.stdout.lines().skip(1).take(3).eq([
        "verdict: CONFLICT",
        "violations: 1",
        "  unauthorized_change: \"INV-001\"",
    ]));
    let violation = demo.keelume(&pass);
    assert_eq!(violation.code, 1);
    assert!(
        violation
            .stdout
            .contains("verdict: VIOLATION\nviolations: 1\n")
    );
    decide(&demo, "amend", "INV-001", &[]);
    let accepted = demo.keelume(&pass);
    assert_eq!(accepted.code, 0);
    assert!(
        accepted
            .stdout
            .contains("verdict: PASS\nviolations: 0\nincomplete_obligations: 0\n")
    );
}

#[test]
fn p25_a_failed_case_survives_an_incomplete_obligation() {
    let demo = Demo::new(
        "p25-mixed",
        false,
        edit(
            INV,
            r#""unit:demo::ok""#,
            r#""unit:demo::ok", "unit:demo::absent""#,
        ),
    );
    let run = demo.keelume(&["check", "--evidence", "unit=out/fail.xml"]);
    assert_eq!(run.code, 2);
    assert!(run.stdout.lines().skip(1).take(4).eq([
        "verdict: INCOMPLETE",
        "violations: 1",
        "  failed_case: \"INV-001/api\"",
        "incomplete_obligations: 1",
    ]));
    assert!(run.stdout.contains("missing_required_id"));
}

#[test]
fn p25_markdown_preserves_literal_paths_in_the_summary_and_findings() {
    let demo = planned("p25-markdown");
    let paths = [
        ("scripts/__init__.py", "`"),
        ("scripts/init.py", "`"),
        ("docs/[draft](intro).md", "`"),
        ("docs/two``ticks.md", "```"),
    ];
    for (path, _) in paths {
        put(&demo, path, "Outside the work package\n");
    }
    let args = [&CHECK[..3], &WITH_PASS].concat();
    let text = demo.keelume(&args);
    let save = ["--format", "markdown", "--report-dir", "out/r"];
    let md = demo.keelume(&[&args[..], &save].concat());
    assert_eq!((text.code, md.code), (1, 1));
    let dir = demo.dir.join("out/r");
    assert_eq!(reported(&dir, "keelume-report.md"), md.stdout);
    assert_eq!(
        reported(&dir, "keelume-report.json"),
        demo.check(&WITH_PASS).stdout
    );
    let (opening, details) = md.stdout.split_once("\n\n").unwrap();
    for (path, ticks) in paths {
        assert!(
            text.stdout
                .contains(&format!("  out_of_scope: \"{path}\"\n"))
        );
        assert!(opening.contains(&format!("- out_of_scope: {ticks}\"{path}\"{ticks}")));
        assert!(details.lines().any(|line| {
            line.starts_with(&format!("- {ticks}{{"))
                && line.ends_with(&format!("\"{path}\"}}{ticks}"))
        }));
    }
}
