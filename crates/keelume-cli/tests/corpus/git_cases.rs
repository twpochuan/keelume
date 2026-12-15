//! Git state, checkout layouts and failures that must leave the repository intact.

use super::fixture::{AS_OF, CHECK, COPY, Demo, INV, PROJECT, edit, emit, junit, put, write};
use super::planned::{WP, pass_review, rebase_demo, second_wp, setup};
use super::{
    FAIL_SHA256, UNCLEAN, WITH_PASS, codes, files_under, receipts, snapshot, taken, with_run,
};
use serde_json::json;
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

pub(super) fn add_dependency(demo: &Demo) {
    let source = demo.scratch.repo("source");
    demo.scratch
        .commit(&source, &BTreeMap::new(), "Empty dependency");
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
}

#[test]
fn submodule_edits_and_untracked_files_preclude_a_clean_receipt() {
    let demo = Demo::new("submodule", false, |_| {});
    add_dependency(&demo);
    let git = |args: &[&str]| demo.scratch.git(&demo.dir, args);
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

    // Git runs status inside the submodule with its own untracked-file setting.
    git(&[
        "-C",
        "vendor lib",
        "config",
        "status.showUntrackedFiles",
        "no",
    ]);
    assert_eq!(taken(&demo), "emit.py\nemit.py\n");
    let before = snapshot(&demo.dir.join(".git"), "index");
    write(&demo.dir.join("vendor lib/new"), "changed\n");
    let dirty = demo.check(&[]).report(2);
    assert_eq!(codes(&dirty, "findings"), ["dirty_submodule vendor lib"]);
    with_run(&demo, &["--head", "HEAD"]).config_error();
    assert_eq!(taken(&demo), "");
    assert_eq!(snapshot(&demo.dir.join(".git"), "index"), before);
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

#[test]
fn p18_an_input_under_an_unselected_wp_cannot_replace_a_failure_with_a_pass() {
    let mut demo = setup("p18-peer", |files| {
        second_wp(files);
        files.insert("docs/lib/existing", "tracked\n".into());
        files
            .get_mut(".gitignore")
            .unwrap()
            .push_str("/docs/cache/\n");
        let test = "from pathlib import Path\n\
            if not Path('docs/lib/input').is_file():\n    sys.argv.append('fail')\n";
        files.insert("emit.py", emit(&format!("{test}{COPY}")));
    });
    pass_review(&demo, "WP-002");
    rebase_demo(&demo);
    let linked = demo.scratch.0.join("linked");
    let add = [
        "worktree",
        "add",
        "--detach",
        linked.to_str().unwrap(),
        "HEAD",
    ];
    demo.scratch.git(&demo.dir, &add);
    let private = demo.dir.join(".git/worktrees/linked");
    demo.dir = linked;
    put(&demo, "out/fail.xml", &junit("<failure/>"));
    put(&demo, "out/pass.xml", &junit(""));
    let broken = with_run(&demo, &[]).report(1);
    assert_eq!(broken["inputs"][0]["raw_sha256"], FAIL_SHA256);
    assert_eq!(taken(&demo), "emit.py\n");

    let root = demo.dir.join(".keelume");
    let state = || {
        let files = files_under(&private.join("keelume"))
            .into_iter()
            .chain(files_under(&root.join("evidence")));
        files
            .map(|p| (fs::read(&p).unwrap(), p))
            .collect::<Vec<_>>()
    };
    let initial = state();
    assert_eq!(initial.len(), 2);
    let index = private.join("index");
    let original = fs::read(&index).unwrap();
    let selected = ["--wp", "WP-001"];
    let pinned = ["--wp", "WP-001", "--head", "HEAD"];
    let blocked = || {
        let report = with_run(&demo, &selected).report(2);
        assert_eq!(report["selection"]["targets"], json!(["WP-001"]));
        assert_eq!(codes(&report, "findings"), ["out_of_scope docs/lib/input"]);
        assert_eq!(report["execution"]["run"], "blocked");
        assert_eq!(report["execution"]["checks"], json!([]));
        assert_eq!(report["inputs"], json!([]));
        report
    };

    // Git indexes the tracked directory's spelling on case-insensitive volumes.
    let alias = demo.dir.join("docs/Lib/existing");
    if fs::read(alias).is_ok_and(|bytes| bytes == b"tracked\n") {
        fs::rename(demo.dir.join("docs/lib"), demo.dir.join("temp")).unwrap();
        fs::rename(demo.dir.join("temp"), demo.dir.join("docs/Lib")).unwrap();
    }
    put(&demo, "docs/lib/input", "required\n");
    let visible = blocked();
    assert_ne!(visible["tree_sha"], broken["tree_sha"]);
    put(
        &demo,
        ".keelume-local.toml",
        "ignore = [\"docs\", \"scratch\"]\n",
    );
    put(&demo, "scratch/cache", "ignored locally");
    put(&demo, "docs/cache/temp", "ignored by Git");
    assert_eq!(blocked(), visible);
    let default = demo.check(&[]).report(2);
    assert_eq!(default["tree_sha"], visible["tree_sha"]);
    assert_eq!(codes(&default, "findings"), ["stale_review WP-002/review"]);
    let imported = with_run(&demo, &[&selected[..], &WITH_PASS].concat()).report(1);
    assert_eq!(
        codes(&imported, "findings"),
        ["out_of_scope docs/lib/input"]
    );
    assert_eq!(imported["execution"]["run"], "blocked");
    assert_eq!(imported["inputs"][0]["source"], "unbound_import");
    assert_eq!(imported["obligations"][2]["id"], "REQ-01/api");
    assert_eq!(imported["obligations"][2]["verdict"], "PASS");
    let committed = demo.check(&[&pinned[..], &WITH_PASS].concat()).report(0);
    assert_eq!(committed["tree_sha"], broken["tree_sha"]);
    assert_eq!(with_run(&demo, &pinned).config_error(), UNCLEAN);
    assert_eq!(fs::read(&index).unwrap(), original);
    demo.scratch.git(&demo.dir, &["add", "docs"]);
    let staged = fs::read(&index).unwrap();
    assert_eq!(blocked(), visible);
    assert_eq!(fs::read(&index).unwrap(), staged);
    assert_eq!(state(), initial);
    assert_eq!(taken(&demo), "");

    demo.scratch
        .git(&demo.dir, &["restore", "--staged", "docs"]);
    fs::remove_file(demo.dir.join("docs/lib/input")).unwrap();
    let lookup = demo.check(&[]).report(1);
    assert_eq!(lookup["tree_sha"], broken["tree_sha"]);
    assert_eq!(lookup["inputs"][0]["source"], "automatic_receipt");
    assert_eq!(lookup["inputs"][0]["raw_sha256"], FAIL_SHA256);
    let rerun = with_run(&demo, &["--no-auto-receipts"]).report(1);
    assert_eq!(rerun["inputs"], broken["inputs"]);
    assert_eq!(taken(&demo), "emit.py\n");
}

#[test]
fn p18_local_ignore_lifts_for_a_done_wp_only_when_named() {
    let demo = setup("p18-done-ignore", |files| {
        second_wp(files);
        edit(WP, "active", "done")(files);
    });
    pass_review(&demo, "WP-002");
    put(
        &demo,
        ".keelume-local.toml",
        "ignore = [\"src\", \"docs\"]\n",
    );
    let check = |selection: &[&str]| demo.check(&[&AS_OF[..], &WITH_PASS, selection].concat());
    let base = check(&[]).report(0);
    put(&demo, "src/cache", "local scratch\n");
    assert_eq!(check(&[]).report(0), base);
    let named = ["--wp", "WP-001"];
    let done = check(&named).report(2);
    assert_ne!(done["tree_sha"], base["tree_sha"]);
    assert_eq!(codes(&done, "findings"), ["stale_review WP-001/review"]);
    put(&demo, "docs/input", "changed\n");
    let both = check(&named).report(2);
    assert_ne!(both["tree_sha"], done["tree_sha"]);
    assert_eq!(
        codes(&both, "findings"),
        ["stale_review WP-001/review", "out_of_scope docs/input"]
    );
}

#[test]
fn p18_a_child_writing_under_an_unselected_wp_stops_the_schedule() {
    let demo = setup("p18-peer-child", |files| {
        second_wp(files);
        files.get_mut(PROJECT).unwrap().push_str(
            "\n[checks.verify]\ncommand = [\"python3\", \"emit.py\", \"verify\"]\nformat = \"junit\"\n"
        );
        edit(INV, "unit:demo::deny", "verify:demo::deny")(files);
        files.insert("docs/existing", "tracked\n".into());
        files.insert(
            "emit.py",
            emit(
                r#"from pathlib import Path
generated = Path("docs/generated")
if len(sys.argv) == 1:
    generated.touch()
    shutil.copy("out/pass.xml", "out/unit.xml")
else:
    generated.unlink()
    print(Path("out/pass.xml").read_text())
"#,
            ),
        );
    });
    put(&demo, ".keelume-local.toml", "ignore = [\"docs\"]\n");
    for head in [&[][..], &["--head", "HEAD"]] {
        let report = with_run(&demo, &[&["--wp", "WP-001"][..], head].concat()).report(2);
        assert_eq!(codes(&report, "findings"), ["tree_changed unit"]);
        assert_eq!(
            report["execution"]["checks"],
            json!([
                {"check_id": "unit", "outcome": "voided"},
                {"check_id": "verify", "outcome": "not_attempted"}
            ])
        );
        assert_eq!(report["inputs"], json!([]));
        assert_eq!(taken(&demo), "emit.py\n");
        assert!(receipts(&demo.dir.join(".keelume")).is_empty());
        fs::remove_file(demo.dir.join("docs/generated")).unwrap();
    }
}

fn add_ignored_dependency(demo: &Demo) {
    add_dependency(demo);
    let git = |args: &[&str]| demo.scratch.git(&demo.dir, args);
    git(&[
        "config",
        "-f",
        ".gitmodules",
        "submodule.vendor lib.ignore",
        "all",
    ]);
    rebase_demo(demo);
}

fn checkout_pin(demo: &Demo, pin: &str) {
    let args = ["-C", "vendor lib", "checkout", "-q", "--detach", pin];
    demo.scratch.git(&demo.dir, &args);
}

fn planned_gitlink(name: &str, allowed: bool) -> Demo {
    let demo = setup(name, |files| {
        if allowed {
            edit(WP, "\"src\"", "\"vendor lib\"")(files);
        }
    });
    add_ignored_dependency(&demo);
    if allowed {
        pass_review(&demo, "WP-001");
        rebase_demo(&demo);
    }
    let clean = demo.check(&WITH_PASS).report(0);
    checkout_pin(&demo, "HEAD^");
    let changed = demo.check(&WITH_PASS).report(if allowed { 2 } else { 1 });
    assert_ne!(changed["tree_sha"], clean["tree_sha"]);
    demo
}

fn stage_pin(demo: &Demo) -> String {
    let git = |args: &[&str]| demo.scratch.git(&demo.dir, args);
    let pin = git(&["-C", "vendor lib", "rev-parse", "HEAD"]);
    git(&["add", "-f", "--", "vendor lib"]);
    assert_eq!(git(&["rev-parse", ":vendor lib"]), pin);
    pin
}

#[test]
fn p18c_ignored_gitlink_updates_outside_the_wp_block_execution() {
    let demo = planned_gitlink("p18c-outside", false);
    let git = |args: &[&str]| demo.scratch.git(&demo.dir, args);
    let blocked = |dir: &std::path::Path, extra: &[&str]| {
        let args = [&CHECK[..], &AS_OF, &["--run"], &WITH_PASS, extra].concat();
        let index = dir.join(".git/index");
        let before = fs::read(&index).unwrap();
        let report = demo.scratch.keelume(dir, &args, &[]).report(1);
        assert_eq!(codes(&report, "findings"), ["out_of_scope vendor lib"]);
        assert_eq!(report["execution"]["run"], "blocked");
        assert_eq!(fs::read(&index).unwrap(), before);
        assert!(receipts(&dir.join(".keelume")).is_empty());
        report["tree_sha"].clone()
    };
    git(&["config", "submodule.vendor lib.ignore", "all"]);
    let tree = blocked(&demo.dir, &[]);
    let pin = ["--head", "HEAD"];
    assert_eq!(with_run(&demo, &pin).config_error(), UNCLEAN);
    let old = git(&["rev-parse", "HEAD:vendor lib"]);
    let next = stage_pin(&demo);
    assert_ne!(old, next);
    assert_eq!(blocked(&demo.dir, &[]), tree);

    // Staging a different pin and restoring the checkout gives no net product change.
    checkout_pin(&demo, old.trim());
    let index = demo.dir.join(".git/index");
    let staged = fs::read(&index).unwrap();
    let restored = demo.check(&WITH_PASS).report(0);
    let head = demo.check(&[WITH_PASS, pin].concat()).report(0);
    assert_eq!(restored["tree_sha"], head["tree_sha"]);
    assert_eq!(fs::read(index).unwrap(), staged);

    checkout_pin(&demo, next.trim());
    git(&["commit", "-qm", "Change the pinned commit"]);
    assert_eq!(git(&["rev-parse", "HEAD:vendor lib"]), next);
    assert_eq!(blocked(&demo.dir, &pin), tree);
    let missing = with_run(&demo, &pin).report(2);
    assert_eq!(codes(&missing, "findings"), ["out_of_scope vendor lib"]);
    assert_eq!(missing["execution"]["run"], "blocked");
    assert_eq!(taken(&demo), "");

    // A clean clone uses the committed ignore setting without a submodule checkout.
    git(&["clone", "-q", "--no-recurse-submodules", ".", "../reader"]);
    let reader = demo.scratch.0.join("reader");
    write(&reader.join("out/pass.xml"), &junit(""));
    assert_eq!(blocked(&reader, &pin), tree);
}

#[test]
fn p18c_an_authorized_gitlink_update_needs_a_current_review() {
    let demo = planned_gitlink("p18c-inside", true);
    let next = stage_pin(&demo);
    let git = |args: &[&str]| demo.scratch.git(&demo.dir, args);
    git(&["commit", "-qm", "Update the dependency"]);
    assert_eq!(git(&["rev-parse", "HEAD:vendor lib"]), next);
    let stale = demo.check(&WITH_PASS).report(2);
    assert_eq!(codes(&stale, "findings"), ["stale_review WP-001/review"]);
    pass_review(&demo, "WP-001");
    demo.check(&WITH_PASS).report(0);
}

#[test]
fn p18c_a_child_moving_an_ignored_pin_cannot_leave_a_passing_receipt() {
    let demo = Demo::new("p18c-child", false, |files| {
        let body = r#"import subprocess
from pathlib import Path
if Path("out/move").exists():
    subprocess.run(["git", "-C", "vendor lib", "checkout", "-q", "--detach", "HEAD^"], check=True)
result = "fail" if Path("vendor lib/file").exists() else "pass"
shutil.copy(f"out/{result}.xml", "out/unit.xml")
"#;
        files.insert("emit.py", emit(body));
    });
    add_ignored_dependency(&demo);
    let git = |args: &[&str]| demo.scratch.git(&demo.dir, args);
    let pin = git(&["rev-parse", "HEAD:vendor lib"]);
    let saved = || receipts(&demo.dir.join(".keelume"));
    let before = fs::read(demo.dir.join(".git/index")).unwrap();
    with_run(&demo, &[]).report(1);
    let failed = saved();
    assert_eq!(failed.len(), 1);
    put(&demo, "out/move", "");
    let changed = with_run(&demo, &["--no-auto-receipts"]).report(2);
    assert_eq!(codes(&changed, "findings"), ["tree_changed unit"]);
    assert_eq!(changed["inputs"], json!([]));
    assert_eq!(saved(), failed);
    assert_ne!(git(&["-C", "vendor lib", "rev-parse", "HEAD"]), pin);
    checkout_pin(&demo, pin.trim());
    fs::remove_file(demo.dir.join("out/move")).unwrap();
    assert_eq!(demo.check(&[]).report(2)["inputs"], json!([]));
    with_run(&demo, &["--no-auto-receipts"]).report(1);
    assert_eq!(saved(), failed);
    assert_eq!(fs::read(demo.dir.join(".git/index")).unwrap(), before);
}
