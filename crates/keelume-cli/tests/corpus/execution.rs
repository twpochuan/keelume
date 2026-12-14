//! Command, work tree and output preconditions for running checks.

use super::fixture::{
    AS_OF, CHECK, COPY, Demo, LINK_FAULT, PROJECT, edit, emit, junit, link, unlink, write,
};
use super::{UNCLEAN, UNWRITTEN, codes, gaps, owed, receipts, reemit, reported, taken, with_run};
use serde_json::Value;
use std::{collections::BTreeMap, fs, process::Stdio, thread, time::Duration, time::Instant};

#[test]
fn a_check_needs_a_nonempty_program_even_when_its_arguments_are_present() {
    let demo = Demo::new("empty-program", false, edit(PROJECT, "\"python3\"", "\"\""));
    let path = demo.dir.join("out/unit.xml");
    write(&path, "keep me");
    with_run(&demo, &[]).config_error();
    assert_eq!(fs::read_to_string(path).unwrap(), "keep me");
}

#[test]
fn a_run_never_deletes_source_or_tracked_outputs_even_under_gitignore() {
    let protected = |demo: &Demo, output: &str| {
        let path = demo.dir.join(output);
        write(&path, "local work");
        with_run(demo, &[]).config_error();
        assert_eq!(fs::read_to_string(path).unwrap(), "local work");
        assert_eq!(taken(demo), "");
        assert!(receipts(&demo.dir.join(".keelume")).is_empty());
    };
    let source = Demo::new(
        "source-output",
        false,
        edit(PROJECT, "out/unit.xml", "src/a.rs"),
    );
    protected(&source, "src/a.rs");

    for (tracked, output) in [
        ("out/unit.xml", "out/unit.xml"),
        ("OUT/unit.xml", "out/unit.xml"),
        ("out/\u{c9}.xml", "out/\u{e9}.xml"),
        ("out/\u{394}.xml", "out/\u{3b4}.xml"),
    ] {
        let demo = Demo::new(
            "staged-output",
            false,
            edit(PROJECT, "out/unit.xml", output),
        );
        let file = demo.dir.join(tracked);
        write(&file, "staged work");
        let alias = demo.dir.join(output);
        // ASCII spellings are protected on every host. Other spellings must alias on disk.
        if !tracked.is_ascii() && fs::metadata(&alias).is_err() {
            continue;
        }
        let git = |args: &[&str]| demo.scratch.git(&demo.dir, args);
        git(&["add", "-f", tracked]);
        protected(&demo, output);
        git(&["commit", "-qm", "Track the ignored output"]);
        protected(&demo, output);
        if !tracked.is_ascii() {
            // Git still records the old spelling after a case-only rename on disk.
            fs::rename(&file, demo.dir.join("out/temporary")).unwrap();
            fs::rename(demo.dir.join("out/temporary"), &alias).unwrap();
            protected(&demo, output);
        }
        git(&["rm", "-q", "--cached", tracked]);
        protected(&demo, output);
    }
}

#[test]
fn report_destinations_are_checked_before_any_command_or_write() {
    let demo = Demo::new("report-preflight", false, |_| {});
    let root = demo.dir.join(".keelume");
    for dir in [".keelume/evidence", "new/../.keelume/evidence"] {
        with_run(&demo, &["--report-dir", dir]).config_error();
    }
    assert!(fs::metadata(demo.dir.join("new")).is_err());
    assert!(fs::metadata(root.join("evidence")).is_err());
    let dir = demo.dir.join("out/held");
    fs::create_dir_all(dir.join("keelume-report.md")).unwrap();
    write(&dir.join("keelume-report.json"), "previous report");
    let failed = with_run(&demo, &["--report-dir", "out/held"]);
    assert_eq!(failed.config_error(), UNWRITTEN);
    assert_eq!(reported(&dir, "keelume-report.json"), "previous report");
    assert_eq!(fs::read_dir(dir).unwrap().count(), 2);
    assert!(receipts(&root).is_empty());
    assert_eq!(taken(&demo), "");
}

#[test]
fn a_second_run_in_the_same_checkout_cannot_compete_for_output() {
    let hold = r#"import os, time
if os.path.exists("out/wait"):
    os.rename("out/wait", "out/holding")
    while os.path.exists("out/holding"):
        time.sleep(0.02)
"#;
    let demo = Demo::new("run-lock", false, |files| {
        files.insert("emit.py", emit(&format!("{hold}{COPY}")));
        files.insert("out/wait", String::new());
    });
    let holding = demo.dir.join("out/holding");
    let mut first = demo
        .scratch
        .command(env!("CARGO_BIN_EXE_keelume"), &demo.dir)
        .args([&CHECK[..], &AS_OF, &["--run"]].concat())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let started = Instant::now();
    while fs::metadata(&holding).is_err() {
        assert!(
            first.try_wait().unwrap().is_none(),
            "first run exited early"
        );
        assert!(
            started.elapsed() < Duration::from_secs(30),
            "first run did not start"
        );
        thread::sleep(Duration::from_millis(20));
    }
    let second = with_run(&demo, &[]);
    fs::remove_file(holding).unwrap();
    let output = first.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    second.config_error();
    assert_eq!(taken(&demo), "emit.py\n");
    assert_eq!(receipts(&demo.dir.join(".keelume")).len(), 1);
}

#[test]
fn p11_nothing_runs_for_another_head_or_a_protected_path() {
    let demo = Demo::new("p11-n", false, |_| {});
    // An output that a run would delete first.
    let output = demo.dir.join("out/unit.xml");
    let stale = junit("<failure/>");
    write(&output, &stale);
    assert_eq!(with_run(&demo, &["--head", "B"]).config_error(), UNCLEAN);
    assert_eq!(fs::read_to_string(&output).unwrap(), stale);
    assert_eq!(taken(&demo), "");

    let added = BTreeMap::from([("src/.Keelume/x", "x\n".to_owned())]);
    demo.scratch
        .commit(&demo.dir, &added, "H adds a protected path");
    let report = with_run(&demo, &[]).report(2);
    assert_eq!(
        codes(&report, "findings"),
        ["protected_path src/.Keelume/x"]
    );
    assert_eq!(report["execution"]["run"], "blocked");
    let owed_both = [
        owed("INCOMPLETE", &["no_evidence unit:demo::ok"]),
        owed("INCOMPLETE", &["no_evidence unit:demo::deny"]),
    ];
    assert_eq!(gaps(&report), owed_both);
    assert_eq!(fs::read_to_string(&output).unwrap(), stale);
    assert_eq!(taken(&demo), "");
    assert!(receipts(&demo.dir.join(".keelume")).is_empty());
}

#[test]
fn p11c_unfinished_work_allows_evidence_but_a_scope_violation_blocks_execution() {
    use super::planned::{WP, second_wp, setup};
    let request = ["--wp", "WP-001"];
    for issue in [true, false] {
        let demo = setup("p11-repair", |files| {
            if issue {
                files.insert(
                    ".keelume/issues/ISS-001.toml",
                    r#"schema_version = 1
id = "ISS-001"
revision = 1
title = "Check the missing case"
status = "open"
origin_ref = "REQ-01"
user_origin = "Review"
current_binding = "REQ-01"
"#
                    .to_owned(),
                );
            } else {
                second_wp(files);
                edit(WP, "depends_on = []", "depends_on = [\"WP-002\"]")(files);
            }
        });
        let expected = if issue {
            "open_issue ISS-001"
        } else {
            "unmet_dependency WP-001"
        };
        let root = demo.dir.join(".keelume");
        let outside = demo.dir.join("src-old");
        write(&outside, "outside the work package");
        let blocked = with_run(&demo, &request).report(2);
        assert_eq!(blocked["execution"]["run"], "blocked");
        let findings = codes(&blocked, "findings");
        assert!(findings.iter().any(|f| f == "out_of_scope src-old"));
        assert!(findings.iter().any(|f| f == expected));
        assert_eq!(taken(&demo), "");
        assert!(receipts(&root).is_empty());
        fs::remove_file(outside).unwrap();
        let run = with_run(&demo, &request).report(1);
        assert_eq!(codes(&run, "findings"), [expected]);
        assert_eq!(run["execution"], super::unit_run("retained"));
        assert_eq!(run["counts"]["passed"], 2);
        assert_eq!(taken(&demo), "emit.py\n");
        assert_eq!(receipts(&root).len(), 1);
        let reread = demo.check(&request).report(1);
        assert_eq!(reread["findings"], run["findings"]);
        assert_eq!(reread["counts"], run["counts"]);
        assert_eq!(taken(&demo), "");
    }
}

#[test]
fn p11_a_run_never_deletes_through_an_output_link_into_git() {
    let demo = Demo::new("p11-link", false, |_| {});
    fs::remove_dir_all(demo.dir.join("out")).expect("the outputs can be removed");
    let marker = demo.dir.join(".git/unit.xml");
    write(&marker, "kept\n");
    link(".git", &demo.dir.join("out"));
    // Git ignores the link, so the work tree stays clean: only the disk's links, which count
    // under `--run` for a commit head too, though its own tree has none, keep the run off.
    write(&demo.dir.join(".git/info/exclude"), "out\n");
    for head in ["WORKTREE", "HEAD"] {
        let reason = with_run(&demo, &["--head", head]).config_error();
        assert_eq!(reason, LINK_FAULT, "{head}");
        assert_eq!(fs::read_to_string(&marker).unwrap(), "kept\n");
        assert!(fs::metadata(demo.dir.join(".git/runs")).is_err());
    }
    let at_head = demo.check(&[&AS_OF[..], &["--head", "HEAD"]].concat());
    assert_eq!(at_head.report(2)["verdict"], "INCOMPLETE");
    unlink(&demo.dir.join("out"));
}

#[test]
fn a_commit_head_runs_only_when_checked_out_and_clean() {
    let demo = Demo::new("run-head", false, |_| {});
    let git = |args: &[&str]| demo.scratch.git(&demo.dir, args);
    let commit = git(&["rev-parse", "HEAD"]);
    // R1.4: `HEAD` or any ref to its commit, clean but for ignored or locally ignored files.
    write(
        &demo.dir.join(".keelume-local.toml"),
        "ignore = [\"tmp\"]\n",
    );
    write(&demo.dir.join("tmp/x"), "scratch\n");
    for head in ["HEAD", commit.trim()] {
        assert_eq!(
            with_run(&demo, &["--head", head]).report(0)["verdict"],
            "PASS"
        );
        assert_eq!(taken(&demo), "emit.py\n", "{head}");
    }
    // Both leave the one receipt of that commit.
    let root = demo.dir.join(".keelume");
    let [name] = &receipts(&root)[..] else {
        panic!("one receipt");
    };
    let text = fs::read_to_string(root.join("evidence").join(name)).unwrap();
    let receipt: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(receipt["commit_sha"], commit.trim());
    // R1.3: another commit of the same tree, an unstaged edit, an untracked or staged file, or
    // an entry the index hides.
    let output = demo.dir.join("out/unit.xml");
    let stale = junit("<failure/>");
    let refused = |what: &str| {
        write(&output, &stale);
        let reason = with_run(&demo, &["--head", "HEAD"]).config_error();
        assert_eq!(reason, UNCLEAN, "{what}");
        assert_eq!(fs::read_to_string(&output).unwrap(), stale, "{what}");
        assert_eq!(taken(&demo), "", "{what}");
    };
    let twin = git(&["commit-tree", "HEAD^{tree}", "-p", "HEAD", "-m", "twin"]);
    write(&output, &stale);
    let reason = with_run(&demo, &["--head", twin.trim()]).config_error();
    assert_eq!(reason, UNCLEAN);
    assert_eq!(taken(&demo), "");
    let source = demo.dir.join("src/a.rs");
    write(&source, "pub fn a() {}\n");
    refused("unstaged");
    git(&["checkout", "-q", "--", "src/a.rs"]);
    write(&demo.dir.join("src/n.rs"), "pub fn n() {}\n");
    refused("untracked");
    git(&["add", "src/n.rs"]);
    refused("staged");
    git(&["rm", "-q", "-f", "src/n.rs"]);
    git(&["update-index", "--assume-unchanged", "src/a.rs"]);
    refused("hidden");
    git(&["update-index", "--no-assume-unchanged", "src/a.rs"]);
    // The work tree runs whatever it holds, leaving no receipt unless it is clean.
    write(&source, "pub fn a() {}\n");
    assert_eq!(with_run(&demo, &[]).report(0)["verdict"], "PASS");
    assert_eq!(taken(&demo), "emit.py\n");
    assert_eq!(receipts(&root).len(), 1);
}

/// RUN-01: where a regular file stands for the directory of an `output`, there is no output
/// to delete, so the command runs on every host; here it makes that directory.
#[test]
fn an_output_under_a_regular_file_is_absent_and_the_command_runs() {
    let body = "import os\nos.remove(\"out/dir\")\nos.mkdir(\"out/dir\")\n\
        shutil.copy(\"out/pass.xml\", \"out/dir/unit.xml\")\n";
    let demo = Demo::new("output-under-file", false, |files| {
        edit(PROJECT, "out/unit.xml", "out/dir/unit.xml")(files);
        files.insert("emit.py", emit(body));
    });
    write(&demo.dir.join("out/dir"), "a file\n");
    let report = with_run(&demo, &[]).report(0);
    assert_eq!(report["verdict"], "PASS");
    assert_eq!(taken(&demo), "emit.py\n");
}

#[test]
fn an_output_that_git_does_not_ignore_changes_the_tree() {
    let unignored = edit(
        PROJECT,
        "output = \"out/unit.xml\"",
        "output = \"src/unit.xml\"",
    );
    let demo = Demo::new("run-unignored", false, unignored);
    let copy = "shutil.copy(\"out/pass.xml\", \"src/unit.xml\")\n";
    reemit(&demo, copy);
    // The run leaves a file that the product tree did not hold.
    let report = with_run(&demo, &[]).report(2);
    assert_eq!(codes(&report, "findings"), ["tree_changed unit"]);
    assert_eq!(receipts(&demo.dir.join(".keelume")), Vec::<String>::new());
    assert_eq!(taken(&demo), "emit.py\n");
    // Once present, the unignored file is protected even though it is untracked.
    let path = demo.dir.join("src/unit.xml");
    write(&path, "keep me");
    with_run(&demo, &[]).config_error();
    assert_eq!(fs::read_to_string(path).unwrap(), "keep me");
    assert_eq!(taken(&demo), "");
}

#[test]
fn ignored_local_settings_are_never_disposable_output() {
    let local = ".keelume-local.toml";
    let demo = Demo::new("local-output", false, |files| {
        files
            .get_mut(".gitignore")
            .unwrap()
            .push_str(".keelume-local.toml\n");
        edit(PROJECT, "out/unit.xml", local)(files);
    });
    let settings = "ignore = [\"scratch\"]\n";
    write(&demo.dir.join(local), settings);
    with_run(&demo, &[]).config_error();
    assert_eq!(taken(&demo), "");
    assert_eq!(fs::read_to_string(demo.dir.join(local)).unwrap(), settings);
}

#[test]
fn a_new_output_symlink_cannot_reuse_an_existing_pass() {
    let demo = Demo::new("output-symlink", false, |files| {
        files.insert(
            "emit.py",
            emit("import os\nos.symlink('pass.xml', 'out/unit.xml')\n"),
        );
    });
    let report = with_run(&demo, &[]).report(2);
    assert_eq!(codes(&report, "findings"), ["not_run unit"]);
    assert!(receipts(&demo.dir.join(".keelume")).is_empty());
}

#[test]
fn a_new_parent_link_cannot_supply_stale_output() {
    let demo = Demo::new("parent-link", false, |files| {
        edit(PROJECT, "out/unit.xml", "out/latest/unit.xml")(files);
        files.insert("out/old/unit.xml", junit(""));
        files.insert(
            "emit.py",
            emit("import os\nos.symlink('old', 'out/latest', target_is_directory=True)\n"),
        );
    });
    let report = with_run(&demo, &[]).report(2);
    assert_eq!(codes(&report, "findings"), ["not_run unit"]);
    assert!(receipts(&demo.dir.join(".keelume")).is_empty());
    // The same link, now present before execution, must prevent any deletion or rerun.
    assert_eq!(with_run(&demo, &[]).config_error(), LINK_FAULT);
    assert_eq!(taken(&demo), "emit.py\n");
    assert_eq!(
        fs::read_to_string(demo.dir.join("out/old/unit.xml")).unwrap(),
        junit("")
    );
}

#[test]
fn a_command_cannot_redirect_report_publication_into_governance() {
    let demo = Demo::new("report-redirect", false, |files| {
        let link =
            "import os\nos.symlink('../.keelume', 'out/reports', target_is_directory=True)\n";
        files.insert("emit.py", emit(&format!("{COPY}{link}")));
    });
    let run = with_run(&demo, &["--report-dir", "out/reports/evidence"]);
    assert_eq!(run.config_error(), UNWRITTEN);
    assert_eq!(taken(&demo), "emit.py\n");
    assert!(receipts(&demo.dir.join(".keelume")).is_empty());
    assert_eq!(demo.check(&AS_OF).report(2)["counts"], Value::Null);
}
