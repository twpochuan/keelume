//! P10b and P10c: output removal and publication preserve the index selected by Git.

use super::fixture::{AS_OF, CHECK, Demo, INV, PROJECT, Run, edit, emit, put};
use super::{UNWRITTEN, WITH_PASS, files_under, receipts, reported, taken};
#[cfg(unix)]
use std::os::unix::fs::symlink as link_file;
#[cfg(windows)]
use std::os::windows::fs::symlink_file as link_file;
use std::{
    fs,
    path::{Path, PathBuf},
};

const CLASH: &str = "an output path conflicts with the Git index";
const JSON: &str = "keelume-report.json";
const MD: &str = "keelume-report.md";
const BOTH_RUNS: &str = "emit.py\nemit.py verify\n";
const SAVE: [&str; 3] = ["--run", "--report-dir", "out"];

fn git(demo: &Demo, index: &Path, args: &[&str]) -> Vec<u8> {
    let output = demo
        .scratch
        .command("git", &demo.dir)
        .env("GIT_INDEX_FILE", index)
        .args(args)
        .output()
        .unwrap();
    assert!(output.status.success(), "git {args:?}: {output:?}");
    output.stdout
}

/// Only the alternate index holds this version of src/a.rs.
fn staged(demo: &Demo, name: &str) -> PathBuf {
    let index = demo.dir.join("out").join(name);
    fs::copy(demo.dir.join(".git/index"), &index).unwrap();
    let source = demo.dir.join("src/a.rs");
    let original = fs::read(&source).unwrap();
    put(demo, "src/a.rs", "staged only");
    git(demo, &index, &["add", "src/a.rs"]);
    fs::write(source, original).unwrap();
    index
}

fn check(demo: &Demo, index: &Path, more: &[&str]) -> Run {
    check_ending_at(demo, index, index, more)
}

/// The first check may repoint the selected link to another index, even an absent one.
fn check_ending_at(demo: &Demo, index: &Path, target: &Path, more: &[&str]) -> Run {
    let before = fs::exists(target)
        .unwrap()
        .then(|| fs::read(target).unwrap());
    let args = [&CHECK[..], &AS_OF, more].concat();
    let run = demo
        .scratch
        .keelume(&demo.dir, &args, &[("GIT_INDEX_FILE", index)]);
    if let Some(before) = before {
        assert!(
            fs::read(index).is_ok_and(|bytes| bytes == before),
            "index changed on exit {} with {args:?}",
            run.code
        );
        assert_eq!(git(demo, index, &["show", ":src/a.rs"]), b"staged only");
    } else {
        assert!(git(demo, index, &["ls-files"]).is_empty());
        assert!(
            !fs::exists(index).unwrap(),
            "created a missing index on exit {}",
            run.code
        );
    }
    run
}

fn refused_before_run(demo: &Demo, index: &Path, args: &[&str]) {
    let out = demo.dir.join("out");
    let before = files_under(&out);
    assert_eq!(check(demo, index, args).config_error(), CLASH);
    assert_eq!(files_under(&out), before);
    assert_eq!(taken(demo), "");
    assert!(!fs::exists(demo.dir.join(".git/keelume")).unwrap());
    assert!(receipts(&demo.dir.join(".keelume")).is_empty());
}

#[test]
fn p10b_a_missing_producer_cannot_remove_an_ignored_index() {
    let demo = Demo::new(
        "index-missing",
        false,
        edit(PROJECT, "python3", "missing-keelume-producer"),
    );
    let index = staged(&demo, "unit.xml");
    check(&demo, &index, &WITH_PASS).report(0);
    refused_before_run(&demo, &index, &SAVE);
}

#[cfg(unix)]
#[test]
fn p10b_a_carriage_return_is_part_of_the_selected_index_name() {
    let demo = Demo::new("index-cr", false, |files| {
        edit(PROJECT, "unit.xml", "unit.xml\\r")(files);
        edit("emit.py", "unit.xml", "unit.xml\\r")(files);
    });
    let peer = staged(&demo, "unit.xml");
    let index = staged(&demo, "unit.xml\r");
    refused_before_run(&demo, &index, &["--run"]);
    check(&demo, &peer, &["--run"]).report(0);
}

#[test]
fn p10b_a_pinned_import_protects_the_index_link_target() {
    let demo = Demo::new("index-pinned", false, |_| {});
    let target = staged(&demo, MD);
    let live = demo.dir.join("out/live");
    link_file(target, &live).unwrap();
    let save = |dir| [["--head", "HEAD"], WITH_PASS, ["--report-dir", dir]].concat();
    check(&demo, &live, &save("out/safe")).report(0);
    refused_before_run(&demo, &live, &save("out"));
}

#[test]
fn p10b_reports_protect_the_index_even_without_a_policy() {
    let demo = Demo::new("index-bare", false, |files| {
        files.retain(|path, _| !path.starts_with(".keelume/"));
    });
    let index = staged(&demo, JSON);
    let save = |dir| ["--allow-unconfigured", "--report-dir", dir];
    let safe = check(&demo, &index, &save("out/safe")).report(0);
    assert_eq!(safe["verdict"], "OBSERVED");
    refused_before_run(&demo, &index, &save("out"));
}

#[test]
fn p10b_reports_may_replace_separate_links_but_not_the_index_entry() {
    let demo = Demo::new("index-links", false, |_| {});
    let index = staged(&demo, "index");
    let out = demo.dir.join("out");
    link_file(&index, out.join(JSON)).unwrap();
    fs::hard_link(&index, out.join(MD)).unwrap();
    refused_before_run(&demo, &out.join(JSON), &SAVE);
    let entry = out.join(format!("{JSON}/"));
    if fs::read(&entry).is_ok() {
        assert_eq!(git(&demo, &entry, &["show", ":src/a.rs"]), b"staged only");
        refused_before_run(&demo, &entry, &SAVE);
    }
    refused_before_run(&demo, &out.join(MD), &SAVE);
    assert!(fs::symlink_metadata(out.join(JSON)).unwrap().is_symlink());
    let run = check(&demo, &index, &SAVE);
    run.report(0);
    assert_eq!(reported(&out, JSON), run.stdout);
    assert!(reported(&out, MD).contains("- verdict: PASS"));
    assert_eq!(taken(&demo), "emit.py\n");
}

#[cfg(unix)]
fn moving_caller(name: &str) -> Demo {
    let demo = Demo::new(name, false, |files| {
        let body = "import os\nos.rename('out/wd', 'out/archive/wd')\n\
                    shutil.copy('out/pass.xml', 'out/unit.xml')\n";
        files.insert("emit.py", emit(body));
    });
    for dir in ["out/wd", "out/archive"] {
        fs::create_dir(demo.dir.join(dir)).unwrap();
    }
    demo
}

#[cfg(unix)]
#[test]
fn p10c_moving_the_caller_cannot_redirect_index_protection() {
    let demo = moving_caller("index-moved");
    let out = demo.dir.join("out");
    let index = staged(&demo, "index");
    let before = fs::read(&index).unwrap();
    let entry = Path::new("out/archive").join(JSON);
    link_file(&index, demo.dir.join(&entry)).unwrap();

    let args = [&CHECK[..], &AS_OF, &["--run", "--report-dir", ".."]].concat();
    let run = demo
        .scratch
        .keelume(&out.join("wd"), &args, &[("GIT_INDEX_FILE", &entry)]);
    assert_eq!(run.config_error(), CLASH);
    assert_eq!(taken(&demo), "emit.py\n");
    assert_eq!(fs::read_link(demo.dir.join(&entry)).unwrap(), index);
    assert_eq!(fs::read(index).unwrap(), before);
    assert_eq!(git(&demo, &entry, &["show", ":src/a.rs"]), b"staged only");
    assert!(!fs::exists(out.join("archive").join(MD)).unwrap());
    assert!(receipts(&demo.dir.join(".keelume")).is_empty());
}

#[cfg(unix)]
#[test]
fn p10c_moving_the_caller_cannot_select_an_unrelated_link() {
    let demo = moving_caller("index-neighbor");
    let out = demo.dir.join("out");
    let index = staged(&demo, "index");
    let before = fs::read(&index).unwrap();
    fs::copy(&index, out.join(JSON)).unwrap();
    link_file(out.join(JSON), out.join("archive/index")).unwrap();

    let args = [
        &CHECK[..],
        &AS_OF,
        &["--run", "--report-dir", out.to_str().unwrap()],
    ]
    .concat();
    let run = demo.scratch.keelume(
        &out.join("wd"),
        &args,
        &[("GIT_INDEX_FILE", Path::new("out/index"))],
    );
    run.report(0);
    assert_eq!(reported(&out, JSON), run.stdout);
    assert!(reported(&out, MD).contains("- verdict: PASS"));
    assert_eq!(fs::read(index).unwrap(), before);
    assert_eq!(receipts(&demo.dir.join(".keelume")).len(), 1);
}

#[test]
fn p10c_an_external_caller_keeps_its_relative_index_entry() {
    let demo = Demo::new("index-external", false, |_| {});
    let outside = demo.dir.with_file_name("outside");
    fs::create_dir(&outside).unwrap();
    let index = staged(&demo, "index");
    let entry = outside.join(JSON);
    link_file(&index, &entry).unwrap();
    let args = [&CHECK[..], &AS_OF, &["--head", "HEAD", "--report-dir", "."]].concat();
    let run = demo.scratch.keelume(
        &outside,
        &args,
        &[
            ("GIT_DIR", &demo.dir.join(".git")),
            ("GIT_WORK_TREE", &demo.dir),
            ("GIT_INDEX_FILE", Path::new(JSON)),
        ],
    );
    assert_eq!(run.config_error(), CLASH);
    assert_eq!(fs::read_link(&entry).unwrap(), index);
    assert_eq!(git(&demo, &entry, &["show", ":src/a.rs"]), b"staged only");
    assert!(!fs::exists(outside.join(MD)).unwrap());
}

#[test]
fn p10b_protects_a_direct_index_target_that_is_itself_a_link() {
    let demo = Demo::new("index-target-slash", false, |_| {});
    let index = staged(&demo, "index");
    let out = demo.dir.join("out");
    link_file(&index, out.join(JSON)).unwrap();
    // Some hosts can open a file through a symlink with a trailing slash.
    let trailing = format!("{JSON}/");
    let target = if fs::read(out.join(&trailing)).is_ok() {
        &trailing
    } else {
        JSON
    };
    let live = out.join("live");
    link_file(target, &live).unwrap();
    assert_eq!(git(&demo, &live, &["show", ":src/a.rs"]), b"staged only");
    refused_before_run(&demo, &live, &SAVE);
    assert!(fs::symlink_metadata(out.join(JSON)).unwrap().is_symlink());
}

fn two_checks(name: &str) -> Demo {
    Demo::new(name, false, |files| {
        files.get_mut(PROJECT).unwrap().push_str(
            "\n[checks.verify]\ncommand = [\"python3\", \"emit.py\", \"verify\"]\n\
             format = \"junit\"\noutput = \"out/verify.xml\"\n",
        );
        edit(INV, "unit:demo::deny", "verify:demo::deny")(files);
        edit(PROJECT, "out/unit.xml", "out/first/unit.xml")(files);
        let body = r#"import os
if len(sys.argv) == 1:
    os.makedirs("out/first", exist_ok=True)
    shutil.copy("out/pass.xml", "out/first/unit.xml")
else:
    shutil.copy("out/pass.xml", "out/verify.xml")
if os.path.islink("out/next"):
    os.replace("out/next", "out/live")
"#;
        files.insert("emit.py", emit(body));
    })
}

#[test]
fn p10b_the_second_output_is_checked_before_the_first_attempt() {
    let demo = two_checks("index-later");
    let index = staged(&demo, "verify.xml");
    refused_before_run(&demo, &index, &SAVE);
    let neighbor = demo.dir.join("out/index");
    fs::rename(index, &neighbor).unwrap();
    check(&demo, &neighbor, &SAVE).report(0);
    assert_eq!(taken(&demo), BOTH_RUNS);
}

fn switch_index(demo: &Demo, index: &Path, target: &Path, args: &[&str]) -> Run {
    let original = fs::read(index).unwrap();
    let out = demo.dir.join("out");
    let live = out.join("live");
    let next = out.join("next");
    link_file(index, &live).unwrap();
    link_file(target, &next).unwrap();
    let destination = fs::read_link(&next).unwrap();

    let run = check_ending_at(demo, &live, &out.join(target), args);
    assert_eq!(fs::read_link(&live).unwrap(), destination);
    assert_eq!(fs::read(index).unwrap(), original);
    assert_eq!(git(demo, index, &["show", ":src/a.rs"]), b"staged only");
    run
}

fn rotated_index(demo: &Demo, index: &Path, target: &Path, args: &[&str], expected: &str) {
    let out = demo.dir.join("out");
    let run = switch_index(demo, index, target, args);
    assert_eq!(run.config_error(), CLASH);
    assert_eq!(taken(demo), expected);
    assert!(!fs::exists(out.join(MD)).unwrap());
    if target.file_name().unwrap() != JSON {
        assert!(!fs::exists(out.join(JSON)).unwrap());
    }
    assert!(receipts(&demo.dir.join(".keelume")).is_empty());
    let markers = files_under(&demo.dir.join(".git/keelume"));
    assert_eq!(markers.len(), expected.lines().count());
    for marker in markers {
        assert_eq!(fs::read(marker).unwrap(), b"\n");
    }
}

fn rotate_to_output(test: &str, name: &str, expected: &str) {
    // The write would replace an existing index, create it or occupy its parent.
    let output = Path::new(name);
    for (target, present) in [
        (output, true),
        (output, false),
        (&output.join("index"), false),
    ] {
        let demo = two_checks(test);
        let index = staged(&demo, "index");
        let existing = demo.dir.join("out").join(output);
        let target = if present {
            fs::copy(&index, &existing).unwrap();
            &existing
        } else {
            target
        };
        rotated_index(&demo, &index, target, &SAVE, expected);
    }
}

#[test]
fn p10b_rechecks_the_index_before_the_second_producer() {
    rotate_to_output("index-rotate-run", "verify.xml", "emit.py\n");
}

#[test]
fn p10b_rechecks_the_index_before_publishing_reports() {
    let safe = two_checks("index-rotate-neighbor");
    let index = staged(&safe, "index");
    let sibling = Path::new("keelume-report.json-save").join("index");
    let run = switch_index(&safe, &index, &sibling, &SAVE);
    run.report(0);
    assert_eq!(taken(&safe), BOTH_RUNS);
    assert_eq!(reported(&safe.dir.join("out"), JSON), run.stdout);
    assert_eq!(receipts(&safe.dir.join(".keelume")).len(), 2);

    rotate_to_output("index-rotate-report", JSON, BOTH_RUNS);
    let demo = two_checks("index-rotate-alias");
    let index = staged(&demo, "index");
    let nested = Path::new("KEELUME-REPORT.MD").join("child").join("index");
    rotated_index(&demo, &index, &nested, &SAVE, BOTH_RUNS);
}

#[test]
fn p10b_pinned_reports_leave_missing_index_names_free() {
    let demo = Demo::new("index-absent", false, |_| {});
    let pinned = [["--head", "HEAD"], WITH_PASS].concat();
    let save = |dir| [&pinned[..], &["--report-dir", dir]].concat();
    let out = demo.dir.join("out");
    check(&demo, &out.join(JSON), &pinned).report(0);
    for (index, dir) in [
        (JSON, "out"),
        ("KEELUME-REPORT.JSON", "out"),
        ("NEW", "out/new/reports"),
        ("H\u{331}\u{302}", "out/h\u{331}\u{302}/reports"),
        ("\u{df}\u{301}", "out/ss\u{301}/reports"),
    ] {
        refused_before_run(&demo, &out.join(index), &save(dir));
    }
    // A snapshot can already have created the directory before publication.
    let before = files_under(&out);
    for (dir, name) in [("out/json", JSON), ("out/markdown", MD)] {
        let parent = demo.dir.join(dir).join(name);
        let reason = check(&demo, &parent.join("index"), &save(dir)).config_error();
        if reason != CLASH {
            assert_eq!(reason, UNWRITTEN);
            assert!(fs::metadata(parent).unwrap().is_dir());
        }
    }
    assert_eq!(files_under(&out), before);
    let safe = check(&demo, &out.join("NEW"), &save("out/news"));
    safe.report(0);
    assert_eq!(reported(&out.join("news"), JSON), safe.stdout);
}

#[test]
fn p10b_a_marker_preserves_the_index_link_even_under_a_case_alias() {
    let demo = Demo::new("index-attempt", false, |_| {});
    let index = staged(&demo, "index");
    // Learn the marker name from a real run, without duplicating the digest rules.
    check(&demo, &index, &["--run"]).report(0);
    assert_eq!(taken(&demo), "emit.py\n");
    let [marker] = &files_under(&demo.dir.join(".git/keelume"))[..] else {
        panic!("one attempt");
    };
    let root = demo.dir.join(".keelume");
    let before = receipts(&root);
    let out = demo.dir.join("out");
    fs::remove_file(marker).unwrap();
    link_file(&index, marker).unwrap();
    let upper = marker.with_file_name(marker.file_name().unwrap().to_ascii_uppercase());
    let alias = fs::symlink_metadata(&upper).is_ok_and(|m| m.is_symlink());
    let selected = if alias { &upper } else { marker };
    assert_eq!(check(&demo, selected, &SAVE).config_error(), CLASH);
    assert!(fs::symlink_metadata(marker).unwrap().is_symlink());
    assert_eq!(taken(&demo), "");
    assert_eq!(receipts(&root), before);
    assert!(!fs::exists(out.join(JSON)).unwrap() && !fs::exists(out.join(MD)).unwrap());

    if !alias {
        // On a case-sensitive volume the two links can coexist.
        link_file(&index, &upper).unwrap();
        check(&demo, &upper, &SAVE).report(0);
        assert!(fs::symlink_metadata(&upper).unwrap().is_symlink());
        fs::remove_file(marker).unwrap();
        link_file(&index, marker).unwrap();
    }
    check(&demo, &index, &SAVE).report(0);
    assert!(!fs::symlink_metadata(marker).unwrap().is_symlink());
}

#[test]
fn p10b_a_missing_index_is_rejected_before_the_run_lock_is_created() {
    let demo = Demo::new("index-lock", false, |_| {});
    let lock = demo.dir.join(".git/.keelume.lock");
    let ordinary = demo.dir.join(".git/index");
    let original = fs::read(&ordinary).unwrap();
    for (index, args) in [
        (&lock, &["--run"][..]),
        (&demo.dir.join("out/missing"), &["--run"]),
        // On Unix Git can resolve an existing index through a missing component.
        #[cfg(unix)]
        (&lock.join("../index"), &["--run", "--head", "HEAD"]),
    ] {
        assert!(git(&demo, index, &["ls-files"]).is_empty());
        let reason = check(&demo, index, args).config_error();
        assert_eq!(reason, "the Git index cannot be copied");
        assert!(!fs::exists(&lock).unwrap());
        assert_eq!(fs::read(&ordinary).unwrap(), original);
    }
    assert_eq!(taken(&demo), "");
    assert!(!fs::exists(demo.dir.join(".git/keelume")).unwrap());
    assert!(receipts(&demo.dir.join(".keelume")).is_empty());
    for valid in [staged(&demo, "index"), demo.dir.join("src/../out/index")] {
        check(&demo, &valid, &["--run"]).report(0);
        assert_eq!(taken(&demo), "emit.py\n");
    }
}

#[test]
fn p10b_receipt_lock_creation_cannot_claim_a_missing_index() {
    let nested = two_checks("index-receipt-parent");
    let index = staged(&nested, "index");
    let lock = nested.dir.join(".keelume/.keelume.lock");
    rotated_index(&nested, &index, &lock.join("index"), &["--run"], BOTH_RUNS);
    assert!(!fs::exists(&lock).unwrap());

    let demo = two_checks("index-receipt-lock");
    let index = staged(&demo, "index");
    let root = demo.dir.join(".keelume");
    let lock = root.join(".keelume.lock");
    rotated_index(&demo, &index, &lock, &["--run"], BOTH_RUNS);
    assert!(!fs::exists(&lock).unwrap());

    // Opening the same existing file for locking preserves its contents.
    fs::copy(&index, &lock).unwrap();
    check(&demo, &lock, &["--run"]).report(0);
    assert_eq!(taken(&demo), BOTH_RUNS);
    assert_eq!(receipts(&root).len(), 2);
}

fn passing_pair(name: &str) -> (Demo, PathBuf, Vec<String>) {
    let demo = two_checks(name);
    let index = staged(&demo, "index");
    check(&demo, &index, &["--run"]).report(0);
    assert_eq!(taken(&demo), BOTH_RUNS);
    let history = receipts(&demo.dir.join(".keelume"));
    assert_eq!(history.len(), 2);
    (demo, index, history)
}

#[test]
fn p10b_a_receipt_cannot_claim_a_missing_index_without_reports() {
    let (demo, index, history) = passing_pair("index-ev");
    let dir = demo.dir.join(".keelume/evidence");
    fs::rename(&dir, demo.dir.join("out/history")).unwrap();
    rotated_index(&demo, &index, &dir.join(&history[0]), &["--run"], BOTH_RUNS);
}

fn assert_only_verify_has_credit(
    demo: &Demo,
    index: &Path,
    history: &[String],
    retry: Run,
    unit_outcome: &str,
) {
    let report = retry.report(2);
    assert_eq!(
        report["execution"]["checks"],
        serde_json::json!([
            {"check_id": "unit", "outcome": unit_outcome},
            {"check_id": "verify", "outcome": "retained"}
        ])
    );
    let markers = files_under(&demo.dir.join(".git/keelume"));
    let empty = markers.iter().filter(|m| fs::read(m).unwrap() == b"\n");
    assert_eq!(empty.count(), 1);
    // Both receipts stay on disk. Only verify's receipt still counts.
    assert_eq!(receipts(&demo.dir.join(".keelume")), history);

    let reread = check(demo, index, &[]).report(2);
    let [input] = &reread["inputs"].as_array().unwrap()[..] else {
        panic!("one automatic receipt");
    };
    assert_eq!(input["check_id"], "verify");
    assert_eq!(input["source"], "automatic_receipt");
}

#[cfg(unix)]
#[test]
fn p10b_an_inaccessible_output_records_an_attempt_and_clears_old_credit() {
    use std::os::unix::fs::PermissionsExt;
    let (demo, index, history) = passing_pair("index-permissions");

    let first = demo.dir.join("out/first");
    let original = fs::metadata(&first).unwrap().permissions();
    fs::set_permissions(&first, fs::Permissions::from_mode(0o000)).unwrap();
    let retry = check(&demo, &index, &["--run"]);
    fs::set_permissions(&first, original).unwrap();

    assert_only_verify_has_credit(&demo, &index, &history, retry, "not_run");
    assert_eq!(taken(&demo), "emit.py verify\n");
}

#[test]
fn p10b_an_output_under_an_existing_index_still_records_a_failed_attempt() {
    let (demo, index, history) = passing_pair("index-parent");
    let first = demo.dir.join("out/first");
    // The regular index file now occupies the directory of unit's output.
    let previous = demo.dir.join("out/previous");
    fs::rename(&first, &previous).unwrap();
    fs::rename(&index, &first).unwrap();
    let retry = check(&demo, &first, &["--run"]);
    fs::rename(&first, &index).unwrap();
    fs::rename(previous, first).unwrap();

    assert_only_verify_has_credit(&demo, &index, &history, retry, "command_failed");
    assert_eq!(taken(&demo), BOTH_RUNS);
    check(&demo, &index, &["--run"]).report(0);
    check(&demo, &index, &[]).report(0);
}
