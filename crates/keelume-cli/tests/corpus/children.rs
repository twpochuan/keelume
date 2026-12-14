//! P12: child process input, output, timeouts and failure modes.

use super::fixture::{AS_OF, CHECK, COPY, Demo, PROJECT, edit, emit, write};
use super::{codes, gaps, owed, receipts, reemit, reported, taken, with_run};
use serde_json::json;
use std::{collections::BTreeMap, fs, process::Stdio, time::Duration, time::Instant};

/// P12's control: the fixture with `timeout_seconds = 5`.
fn p12(test: &str) -> Demo {
    let limit = edit(PROJECT, "junit\"\n", "junit\"\ntimeout_seconds = 5\n");
    Demo::new(test, false, limit)
}

/// A run ending in INCOMPLETE `code` for `unit`: the obligations stay owed and no receipt is
/// written.
fn incomplete(demo: &Demo, code: &str) {
    let root = demo.dir.join(".keelume");
    let before = receipts(&root);
    let report = with_run(demo, &["--report-dir", "out/r"]).report(2);
    let saved = reported(&demo.dir.join("out/r"), "keelume-report.md");
    assert!(saved.contains("evidence_inputs: current_run=0"), "{code}");
    assert_eq!(codes(&report, "findings"), [format!("{code} unit")]);
    let outcome = if code == "tree_changed" {
        "voided"
    } else {
        code
    };
    assert_eq!(report["execution"], super::unit_run(outcome));
    assert_eq!(report["inputs"], json!([]));
    assert_eq!(report["findings"][0]["verdict"], "INCOMPLETE", "{code}");
    let owed_both = [
        owed("INCOMPLETE", &["no_evidence unit:demo::ok"]),
        owed("INCOMPLETE", &["no_evidence unit:demo::deny"]),
    ];
    assert_eq!(gaps(&report), owed_both, "{code}");
    assert_eq!(receipts(&root), before, "{code}");
}

/// An `emit.py` body that leaves a descendant holding its stdout for 8 s, 3 s past RUN-02's
/// bound, in the temp directory so that the scratch directory can go.
const LINGER: &str = "import subprocess\n\
    linger = \"import os, tempfile, time; os.chdir(tempfile.gettempdir()); time.sleep(8)\"\n\
    subprocess.Popen([sys.executable, \"-c\", linger], stdout=sys.stdout)\n";

/// An `emit.py` body that prints 5 MiB.
const LOUD: &str = "sys.stdout.write(\"x\" * (5 << 20))\n";

#[test]
fn p12_a_run_without_usable_evidence_credits_nothing() {
    let demo = p12("p12");
    assert_eq!(with_run(&demo, &[]).report(0)["verdict"], "PASS");
    assert_eq!(taken(&demo), "emit.py\n");
    // Its stderr goes nowhere, so a command that writes 1 MiB there never blocks on it.
    reemit(
        &demo,
        &format!("sys.stderr.write(\"x\" * (1 << 20))\n{COPY}"),
    );
    assert_eq!(with_run(&demo, &[]).report(0)["verdict"], "PASS");
    assert_eq!(taken(&demo), "emit.py\n");
    // The file is the evidence. Verbose logs do not count against its size limit.
    reemit(&demo, &format!("{LOUD}{COPY}"));
    assert_eq!(with_run(&demo, &[]).report(0)["verdict"], "PASS");
    assert_eq!(taken(&demo), "emit.py\n");
    let empty = "open(\"out/unit.xml\", \"w\").close()\n";
    let garbled = "open(\"out/unit.xml\", \"w\").write(\"not xml\")\n";
    let cases = [
        ("command_failed", "sys.exit(1)\n".to_owned()),
        ("command_failed", format!("{COPY}sys.exit(1)\n")),
        ("command_failed", format!("{garbled}sys.exit(1)\n")),
        (
            "tree_changed",
            format!("{COPY}open(\"src/n.rs\", \"w\").close()\n"),
        ),
        // T10: the output a former run left is deleted before this one.
        ("not_run", String::new()),
        ("not_run", empty.to_owned()),
        ("not_run", garbled.to_owned()),
    ];
    for (code, body) in cases {
        fs::copy(demo.dir.join("out/pass.xml"), demo.dir.join("out/unit.xml")).unwrap();
        reemit(&demo, &body);
        incomplete(&demo, code);
        assert_run_under(&demo, 10);
        assert_eq!(taken(&demo), "emit.py\n", "{code}");
        let _ = fs::remove_file(demo.dir.join("src/n.rs"));
    }

    // R2.9: a failed case outranks the nonzero exit that cargo-nextest gives it.
    reemit(
        &demo,
        "shutil.copy(\"out/fail.xml\", \"out/unit.xml\")\nsys.exit(100)\n",
    );
    let report = with_run(&demo, &[]).report(1);
    assert_eq!(report["findings"], json!([]));
    assert_eq!(report["execution"], super::unit_run("retained"));
    assert_eq!(report["inputs"][0]["source"], "current_run");
    assert_eq!(report["inputs"][0]["counts"]["failed"], 1);
    let failed = owed("VIOLATION", &["failed_case unit:demo::ok"]);
    assert_eq!(gaps(&report), [failed, owed("PASS", &[])]);

    // U2: a directory in place of an output is a configuration error before execution.
    fs::remove_file(demo.dir.join("out/unit.xml")).unwrap();
    fs::create_dir_all(demo.dir.join("out/unit.xml/d")).unwrap();
    taken(&demo);
    with_run(&demo, &[]).config_error();
    assert_eq!(taken(&demo), "");
    assert!(fs::metadata(demo.dir.join("out/unit.xml/d")).is_ok_and(|m| m.is_dir()));
}

#[test]
fn p12_a_command_that_cannot_start_or_a_limit_out_of_range() {
    let missing = edit(PROJECT, "[\"python3\", \"emit.py\"]", "[\"nosuch\"]");
    let demo = Demo::new("p12-nosuch", false, missing);
    incomplete(&demo, "not_run");
    let limit = edit(PROJECT, "junit\"\n", "junit\"\ntimeout_seconds = 3601\n");
    let demo = Demo::new("p12-3601", false, limit);
    let reason = with_run(&demo, &[]).config_error();
    assert!(reason.starts_with("keelume.toml: "), "{reason}");
    assert_eq!(taken(&demo), "");
}

#[test]
fn an_empty_output_is_no_evidence_though_go_test_reads_it_as_no_cases() {
    let go = edit(PROJECT, "format = \"junit\"", "format = \"go-test\"");
    let demo = Demo::new("run-empty", false, go);
    // The same file given by `--evidence` decodes.
    write(&demo.dir.join("out/empty.jsonl"), "");
    let more = ["--evidence", "unit=out/empty.jsonl"];
    demo.check(&[&AS_OF[..], &more].concat()).report(2);
    reemit(&demo, "open(\"out/unit.xml\", \"w\").close()\n");
    incomplete(&demo, "not_run");
    assert_eq!(taken(&demo), "emit.py\n");
}

#[test]
fn p12_a_timeout_kills_the_command() {
    let demo = p12("p12-timeout");
    reemit(&demo, "import time\ntime.sleep(60)\n");
    let start = Instant::now();
    incomplete(&demo, "timeout");
    let elapsed = start.elapsed();
    assert!(elapsed >= Duration::from_secs(5), "{elapsed:?}");
    assert_run_under(&demo, 10);
}

// Exclude setup and Git operations before the command starts on busy CI hosts.
fn assert_run_under(demo: &Demo, seconds: u64) {
    let started = fs::metadata(demo.dir.join("out/runs"))
        .unwrap()
        .modified()
        .unwrap();
    let elapsed = started.elapsed().unwrap();
    assert!(elapsed < Duration::from_secs(seconds), "{elapsed:?}");
}

#[test]
fn p12_a_descendant_holding_stdout_leaves_the_run_unreaped() {
    let demo = p12("p12-unreaped");
    reemit(&demo, &format!("{LINGER}{LOUD}{COPY}"));
    let start = Instant::now();
    incomplete(&demo, "unreaped");
    let elapsed = start.elapsed();
    assert!(elapsed >= Duration::from_secs(5), "{elapsed:?}");
    assert_run_under(&demo, 10);
    // Too much stdout evidence is known before EOF, even with a pipe still open.
    let printed = Demo::new(
        "p12-stdout",
        false,
        edit(PROJECT, "output = \"out/unit.xml\"\n", ""),
    );
    reemit(&printed, &format!("{LINGER}{LOUD}"));
    incomplete(&printed, "output_truncated");
    assert_run_under(&printed, 5);
    let large = "open(\"out/unit.xml\", \"w\").write(\"x\" * (5 << 20))\n";
    reemit(&demo, &format!("{LINGER}{large}"));
    let start = Instant::now();
    incomplete(&demo, "output_truncated");
    let elapsed = start.elapsed();
    assert!(elapsed >= Duration::from_secs(5), "{elapsed:?}");
    assert_run_under(&demo, 15);
}

#[cfg(unix)]
#[test]
fn p12_a_command_ended_by_a_signal_credits_nothing() {
    let demo = p12("p12-signal");
    reemit(
        &demo,
        "import os, signal\nos.kill(os.getpid(), signal.SIGTERM)\n",
    );
    incomplete(&demo, "signal");
    // Past 4 MiB the rest is drained, so no broken pipe ends a command that, unlike Python,
    // leaves `SIGPIPE` as it is.
    let piped = "import signal\nsignal.signal(signal.SIGPIPE, signal.SIG_DFL)\n";
    let printed = Demo::new(
        "p12-sigpipe",
        false,
        edit(PROJECT, "output = \"out/unit.xml\"\n", ""),
    );
    reemit(&printed, &format!("{piped}{LOUD}"));
    incomplete(&printed, "output_truncated");
}

#[test]
fn a_command_reads_an_empty_stdin_whatever_keelume_was_given() {
    use std::io::Write;
    let demo = Demo::new("t12", false, |_| {});
    reemit(&demo, &format!("if sys.stdin.read(1): sys.exit(1)\n{COPY}"));
    let mut command = demo
        .scratch
        .command(env!("CARGO_BIN_EXE_keelume"), &demo.dir);
    command.args([&CHECK[..], &AS_OF, &["--run"]].concat());
    command.stdin(Stdio::piped());
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut keelume = command.spawn().expect("the binary starts");
    // An inherited pipe would deliver this byte instead of EOF, without waiting for a timeout.
    keelume.stdin.take().unwrap().write_all(b"x").unwrap();
    let output = keelume.wait_with_output().expect("the binary ends");
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert_eq!(taken(&demo), "emit.py\n");
}

/// An `emit.py` body that pads `out/pass.xml` with spaces to the size in `out/size`.
const PADDED: &str = "data = open(\"out/pass.xml\", \"rb\").read()\n\
    padded = data + b\" \" * (int(open(\"out/size\").read()) - len(data))\n";

#[test]
fn evidence_of_4_mib_counts_and_one_byte_more_is_truncated() {
    // R1.12: without `output`, stdout is the evidence.
    let printed = format!("{PADDED}sys.stdout.buffer.write(padded)\n");
    let to_stdout = |files: &mut BTreeMap<&str, String>| {
        edit(PROJECT, "output = \"out/unit.xml\"\n", "")(files);
        files.insert("emit.py", emit(&printed));
    };
    let on_stdout = Demo::new("u1", false, to_stdout);
    let in_file = Demo::new("u1-file", false, |_| {});
    reemit(
        &in_file,
        &format!("{PADDED}open(\"out/unit.xml\", \"wb\").write(padded)\n"),
    );
    for demo in [&on_stdout, &in_file] {
        write(&demo.dir.join("out/size"), &(4 << 20).to_string());
        assert_eq!(with_run(demo, &[]).report(0)["verdict"], "PASS");
        // The receipt that the clean checkout of `on_stdout` got would credit the next run.
        let _ = fs::remove_dir_all(demo.dir.join(".keelume/evidence"));
        write(&demo.dir.join("out/size"), &((4 << 20) + 1).to_string());
        incomplete(demo, "output_truncated");
        assert_eq!(taken(demo), "emit.py\nemit.py\n");
    }
}

#[cfg(unix)]
#[test]
fn a_link_at_the_output_path_and_its_target_are_preserved() {
    let demo = Demo::new("u3", false, |_| {});
    let kept = super::fixture::junit("<failure/>");
    write(&demo.dir.join("out/kept.xml"), &kept);
    std::os::unix::fs::symlink("kept.xml", demo.dir.join("out/unit.xml")).unwrap();
    with_run(&demo, &[]).config_error();
    assert_eq!(taken(&demo), "");
    assert_eq!(
        fs::read_to_string(demo.dir.join("out/kept.xml")).unwrap(),
        kept
    );
    let output = fs::symlink_metadata(demo.dir.join("out/unit.xml")).unwrap();
    assert!(output.is_symlink());
}

/// An `emit.py` body that leaves a named pipe as the output. A descendant lets a reader of the
/// pipe go after 10 s, so that reading it fails a test where it would hang one.
#[cfg(unix)]
const PIPE: &str = "import os, subprocess\nos.mkfifo(\"out/unit.xml\")\n\
    hold = \"import os, time; os.open('out/unit.xml', os.O_RDWR); time.sleep(10)\"\n\
    subprocess.Popen([sys.executable, \"-c\", hold], stdout=subprocess.DEVNULL)\n";

#[cfg(unix)]
#[test]
fn an_output_that_is_no_regular_file_is_no_evidence_and_is_never_opened() {
    let demo = p12("run-pipe");
    reemit(&demo, PIPE);
    incomplete(&demo, "not_run");
    assert_run_under(&demo, 8);
}
