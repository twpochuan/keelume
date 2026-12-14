//! Git state, checkout layouts and failures that must leave the repository intact.

use super::fixture::{AS_OF, CHECK, Demo, write};
use super::{WITH_PASS, codes, files_under, receipts, snapshot, taken, with_run};
use std::{collections::BTreeMap, fs};

#[test]
fn the_local_ignore_file_must_stay_untracked() {
    let demo = Demo::new("local-tracked", false, |_| {});
    let file = ".keelume-local.toml";
    write(&demo.dir.join(file), "ignore = [\"scratch\"]\n");
    demo.check(&WITH_PASS).report(0);
    demo.scratch.git(&demo.dir, &["add", file]);
    demo.check(&WITH_PASS).config_error();
    demo.scratch
        .git(&demo.dir, &["commit", "-qm", "Track local settings"]);
    with_run(&demo, &[]).config_error();
    assert_eq!(taken(&demo), "");
    demo.scratch.git(&demo.dir, &["rm", "--cached", file]);
    demo.check(&WITH_PASS).config_error();
}

#[test]
fn submodule_edits_and_untracked_files_preclude_a_clean_receipt() {
    let demo = Demo::new("submodule", false, |_| {});
    let source = demo.scratch.repo("source");
    let files = BTreeMap::from([("file", "original\n".to_owned())]);
    demo.scratch.commit(&source, &files, "Initial content");
    let git = |args: &[&str]| demo.scratch.git(&demo.dir, args);
    git(&[
        "-c",
        "protocol.file.allow=always",
        "submodule",
        "add",
        "../source",
        "vendor lib",
    ]);
    git(&["commit", "-qm", "Add dependency"]);
    git(&["config", "submodule.vendor lib.ignore", "all"]);
    let clean = demo.check(&WITH_PASS).report(0);
    let before = snapshot(&demo.dir.join(".git"), "index");
    for path in ["vendor lib/new", "vendor lib/file"] {
        let file = demo.dir.join(path);
        write(&file, "changed\n");
        let dirty = demo.check(&WITH_PASS).report(2);
        assert_eq!(dirty["tree_sha"], clean["tree_sha"]);
        assert_eq!(codes(&dirty, "findings"), ["dirty_submodule vendor lib"]);
        assert_eq!(snapshot(&demo.dir.join(".git"), "index"), before);
        if path == "vendor lib/new" {
            fs::remove_file(file).unwrap();
        }
    }
    with_run(&demo, &["--head", "HEAD"]).config_error();
    assert_eq!(taken(&demo), "");
    with_run(&demo, &[]).report(2);
    assert!(receipts(&demo.dir.join(".keelume")).is_empty());
    write(&demo.dir.join("vendor lib/file"), "original\n");
    with_run(&demo, &["--head", "HEAD"]).report(0);
    assert_eq!(receipts(&demo.dir.join(".keelume")).len(), 1);
}

#[test]
fn a_split_index_gains_no_shared_files_during_judgment() {
    let demo = Demo::new("split-index", false, |_| {});
    let git = |args: &[&str]| demo.scratch.git(&demo.dir, args);
    git(&["config", "core.splitIndex", "true"]);
    git(&["update-index", "--split-index"]);
    let git_dir = demo.dir.join(".git");
    let before = snapshot(&git_dir, "index");
    write(&demo.dir.join("src/new.rs"), "pub fn b() {}\n");
    let work = demo.check(&WITH_PASS).report(0);
    let head = demo
        .check(&[WITH_PASS, ["--head", "HEAD"]].concat())
        .report(0);
    assert_ne!(work["tree_sha"], head["tree_sha"]);
    assert_eq!(snapshot(&git_dir, "index"), before);
}

#[cfg(unix)]
#[test]
fn a_git_command_that_fails_leaves_no_git_object() {
    use std::os::unix::fs::PermissionsExt;
    let demo = Demo::new("unreadable", true, |_| {});
    write(
        &demo.dir.join("src/a.rs"),
        "pub fn a() -> u32 {\n    3\n}\n",
    );
    write(&demo.dir.join("src/new.rs"), "pub fn b() {}\n");
    // `git add` takes the edit and the readable file, then fails on the unreadable one.
    let unreadable = demo.dir.join("src/secret.rs");
    write(&unreadable, "pub fn c() {}\n");
    let mode = fs::Permissions::from_mode(0o000);
    fs::set_permissions(&unreadable, mode).expect("the file mode can be set");
    let git_dir = demo.dir.join(".git");
    let before = files_under(&git_dir);
    let reason = demo.check(&AS_OF).config_error();
    assert_eq!(reason, "a Git command failed");
    assert_eq!(files_under(&git_dir), before);
}

#[test]
fn a_path_that_git_cannot_add_fails_under_any_setting_unless_the_root_holds_it() {
    let demo = Demo::new("unaddable", true, |_| {});
    let git = |args: &[&str]| demo.scratch.git(&demo.dir, args);
    let before = demo.check(&AS_OF).report(0);
    // `git add` cannot take a repository without a commit, on any host. Git is never asked
    // to add one that the root holds.
    git(&["init", "-q", ".keelume/vendor"]);
    write(&demo.dir.join(".keelume/vendor/tool.py"), "x = 1\n");
    assert_eq!(demo.check(&AS_OF).report(0), before);
    git(&["init", "-q", "vendor"]);
    write(&demo.dir.join("vendor/tool.py"), "x = 1\n");
    for skip in ["false", "true"] {
        // Under `add.ignoreErrors` Git would skip the path and exit 1, as it does for an
        // exclusion that it ignores itself.
        git(&["config", "add.ignoreErrors", skip]);
        let git_dir = demo.dir.join(".git");
        let files = files_under(&git_dir);
        let reason = demo.check(&AS_OF).config_error();
        assert_eq!(reason, "a Git command failed", "{skip}");
        assert_eq!(files_under(&git_dir), files, "{skip}");
    }
}

#[cfg(unix)]
#[test]
fn a_checkout_path_with_a_colon_a_space_and_a_quote_works() {
    use super::{fixture::status, status::P09_STATUS, waivers::p04_report};
    // Git would split an unquoted object directory there at the colon, and reads a backslash
    // or a quote in a quoted one as an escape.
    let demo = Demo::new("we ird:\"d\\ir", true, |_| {});
    for head in ["WORKTREE", "HEAD"] {
        let run = demo.check(&[&AS_OF[..], &["--head", head]].concat());
        assert_eq!(
            (run.code, run.stdout),
            (0, p04_report(&demo, Some(head))),
            "{head}"
        );
    }
    let run = status(&demo, &["--format", "json"]);
    assert_eq!((run.code, run.stdout.as_str()), (0, P09_STATUS));
}

#[test]
fn a_linked_work_tree_has_the_tree_of_the_main_one() {
    let demo = Demo::new("linked", true, |_| {});
    let linked = demo.scratch.0.join("linked");
    let add = [
        "worktree",
        "add",
        "--detach",
        linked.to_str().unwrap(),
        "HEAD",
    ];
    demo.scratch.git(&demo.dir, &add);
    // The linked work tree's index and objects live in the main one's Git directory.
    let git_dir = demo.dir.join(".git");
    let index = "worktrees/linked/index";
    let before = snapshot(&git_dir, index);
    let main = demo.check(&AS_OF).report(0);
    let args = [&CHECK[..], &AS_OF].concat();
    let report = demo.scratch.keelume(&linked, &args, &[]).report(0);
    assert_eq!(report["tree_sha"], main["tree_sha"]);
    assert_eq!(report, main);
    assert_eq!(snapshot(&git_dir, index), before, "the repository is kept");
}
