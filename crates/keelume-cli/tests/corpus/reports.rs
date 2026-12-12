//! P11: writing reports, acquiring the root lock and handling publication errors.

use super::fixture::{AS_OF, CHECK, Demo, status, write};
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
    assert_eq!(reported(&dir, "keelume-report.md"), markdown);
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
    let report = with_run(&waived, &[]).report(0);
    for obligation in report["obligations"].as_array().unwrap() {
        assert_eq!(obligation["evidence_method"], "none");
    }
    assert_eq!(taken(&waived), "");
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
