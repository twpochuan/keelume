//! P10: building the product tree from a commit or a work tree.

use super::fixture::{AS_OF, Demo, Scratch, link, unlink, write};
use super::{PASS_SHA256, codes, receipts, taken, with_run};
use serde_json::json;
use std::{fs, path::Path, time::Duration, time::SystemTime};

#[test]
fn a_head_ref_reads_the_root_and_tree_at_that_commit() {
    let demo = Demo::new("head-ref", true, |_| {});
    let worktree = demo.check(&AS_OF).report(0);
    let at_head = demo
        .check(&[&AS_OF[..], &["--head", "HEAD"]].concat())
        .report(0);
    let mut expected = worktree.clone();
    let commit = demo.scratch.git(&demo.dir, &["rev-parse", "HEAD"]);
    expected["comparison"]["head_sha"] = json!(commit.trim());
    expected["comparison"]["head_explicit"] = json!(true);
    assert_eq!(at_head, expected);
    write(
        &demo.dir.join("src/a.rs"),
        "pub fn a() -> u32 {\n    3\n}\n",
    );
    write(&demo.dir.join("src/new.rs"), "pub fn b() {}\n");
    let git_dir = demo.dir.join(".git");
    let index = fs::read(git_dir.join("index")).expect("the checkout has an index");
    let edited = demo.check(&AS_OF).report(0);
    assert_ne!(edited["tree_sha"], worktree["tree_sha"]);
    assert_eq!(
        fs::read(git_dir.join("index")).unwrap(),
        index,
        "the index is untouched"
    );
    let names = fs::read_dir(&git_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name());
    let left: Vec<_> = names
        .filter(|n| n.to_string_lossy().contains("keelume"))
        .collect();
    assert!(left.is_empty(), "the temporary index is removed: {left:?}");
    let at_b = demo
        .check(&[&AS_OF[..], &["--head", "B"]].concat())
        .report(0);
    assert_ne!(at_b["tree_sha"], worktree["tree_sha"]);
    let b_tree = demo.scratch.git(&demo.dir, &["rev-parse", "B^{tree}"]);
    assert_ne!(
        at_b["tree_sha"].as_str().unwrap(),
        b_tree.trim(),
        "the root is left out"
    );
    demo.check(&["--head", "nosuch"]).config_error();
    demo.check(&["--base", "nosuch"]).config_error();

    // A head commit's root is read from that commit, though it is gone from the disk.
    let moved = demo.scratch.0.join("moved");
    fs::rename(demo.dir.join(".keelume"), moved).expect("the root can move");
    let without_root = demo
        .check(&[&AS_OF[..], &["--head", "HEAD"]].concat())
        .report(0);
    assert_eq!(without_root, at_head);
}

/// Git fails when told to leave out an untracked path that it ignores itself, so the in-repo
/// root and an `ignore` path are judged alike whether or not a `.gitignore` hides them too
/// (CHECK-01).
#[test]
fn a_root_and_an_ignore_path_that_git_ignores_too_are_judged_as_any_other() {
    // `out/` is ignored and on disk with `out/pass.xml`; `tmp` is not ignored.
    let demo = Demo::new("ignored-twice", false, |_| {});
    let plain = demo.check(&AS_OF).report(2);
    let local = "ignore = [\"out/pass.xml\", \"out\", \"tmp\"]\n";
    write(&demo.dir.join(".keelume-local.toml"), local);
    write(&demo.dir.join("tmp/x"), "scratch\n");
    assert_eq!(demo.check(&AS_OF).report(2), plain);
    // Nor does it matter that the index holds files there: the committed root under a pattern
    // of the repository's exclude file, and a file added under `out/`, which `ignore` names
    // and never hides.
    write(&demo.dir.join(".git/info/exclude"), ".keelume/\n");
    assert_eq!(demo.check(&AS_OF).report(2), plain);
    demo.scratch.git(&demo.dir, &["add", "-f", "out/pass.xml"]);
    let staged = demo.check(&AS_OF).report(2);
    assert_ne!(staged["tree_sha"], plain["tree_sha"]);
    write(
        &demo.dir.join(".keelume-local.toml"),
        "ignore = [\"tmp\"]\n",
    );
    assert_eq!(demo.check(&AS_OF).report(2), staged);
    // An `ignore` path names one path and is no pattern: `tmp/[x]` leaves `tmp/x` in the tree.
    write(
        &demo.dir.join(".keelume-local.toml"),
        "ignore = [\"tmp/[x]\"]\n",
    );
    let unhidden = demo.check(&AS_OF).report(2);
    assert_ne!(unhidden["tree_sha"], staged["tree_sha"]);

    // A root on disk that no commit holds, since `.gitignore` hides it: every record is new,
    // the tree is the commit's, and a run leaves its receipt in that root.
    let hidden = Demo::new("ignored-root", false, |files| {
        files.insert(".gitignore", "out/\n.keelume/\n".to_owned());
    });
    let committed = hidden
        .scratch
        .git(&hidden.dir, &["rev-parse", "HEAD^{tree}"]);
    let report = with_run(&hidden, &[]).report(0);
    assert_eq!(taken(&hidden), "emit.py\n");
    assert_eq!(report["tree_sha"], committed.trim_end());
    let added = |id: &str| json!({"id": id, "change": "added"});
    assert_eq!(
        report["governance_changes"],
        json!([added("INV-001"), added("demo")])
    );
    assert_eq!(report["comparison"]["base_policy_present"], false);
    assert_eq!(report["inputs"][0]["raw_sha256"], PASS_SHA256);
    for obligation in report["obligations"].as_array().unwrap() {
        assert_eq!(obligation["input_indices"], json!([0]));
    }
    let stored = receipts(&hidden.dir.join(".keelume"));
    assert_eq!(stored.len(), 1);
    let credited = hidden.check(&AS_OF).report(0);
    assert_eq!(credited["obligations"], report["obligations"]);
    assert_eq!(taken(&hidden), "");
}

#[test]
fn p10_an_untracked_file_outside_a_sparse_cone_joins_the_work_tree_head() {
    let demo = Demo::new("p10-sparse", true, |_| {});
    // The cone keeps the root and the top-level files, so `src/a.rs` becomes skip-worktree.
    // Git before 2.35 takes no `set --cone`, so the cone is set up first.
    demo.scratch
        .git(&demo.dir, &["sparse-checkout", "init", "--cone"]);
    demo.scratch
        .git(&demo.dir, &["sparse-checkout", "set", ".keelume"]);
    let sparse = demo.check(&AS_OF).report(2);
    assert_eq!(codes(&sparse, "findings"), ["hidden_index_entry src/a.rs"]);
    write(&demo.dir.join("gen/x"), "generated\n");
    let report = demo.check(&AS_OF).report(2);
    assert_eq!(codes(&report, "findings"), ["hidden_index_entry src/a.rs"]);
    assert_ne!(report["tree_sha"], sparse["tree_sha"]);
}

#[test]
fn p10_an_edit_in_the_second_the_index_was_written_joins_the_work_tree_head() {
    let demo = Demo::new("p10-racy", true, |_| {});
    let git = |args: &[&str]| demo.scratch.git(&demo.dir, args);
    // Rewriting the file changes its change time, which would otherwise show Git the edit
    // without the rule under test whenever a second has passed.
    git(&["config", "core.trustctime", "false"]);
    let at_h = demo
        .check(&[&AS_OF[..], &["--head", "HEAD"]].concat())
        .report(0);
    // The file, the index entry and the index share one past time, as when a commit writes
    // the index in the second the file was written. Git then trusts no cached stat data of
    // the file and compares its content.
    let past = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    let set_time = |path: &Path| {
        let file = fs::File::options().write(true).open(path);
        let file = file.expect("the file is writable");
        file.set_modified(past).expect("the time can be set");
    };
    let (source, index_path) = (demo.dir.join("src/a.rs"), demo.dir.join(".git/index"));
    set_time(&source);
    git(&["update-index", "--refresh"]);
    let entry = git(&["ls-files", "--debug", "src/a.rs"]);
    assert!(entry.contains("mtime: 1700000000:"), "{entry}");
    set_time(&index_path);
    let index = fs::read(&index_path).expect("the checkout has an index");
    // An edit of the same size at the same time, with no Git command before the judgment.
    write(&source, "pub fn a() -> u32 {\n    3\n}\n");
    set_time(&source);
    let edited = demo.check(&AS_OF).report(0);
    assert_ne!(edited["tree_sha"], at_h["tree_sha"]);
    assert_eq!(fs::read(&index_path).unwrap(), index, "the index is kept");
}

#[test]
fn p10_governance_names_count_only_in_their_exact_letter_case() {
    let demo = Demo::new("p10-case", true, |_| {});
    // Judges the work tree with `from` renamed to `to`, then renames it back.
    let renamed = |from: &str, to: &str| {
        let (from, to) = (demo.dir.join(from), demo.dir.join(to));
        fs::rename(&from, &to).expect("the entry can be renamed");
        let run = demo.check(&AS_OF);
        fs::rename(&to, &from).expect("the entry can be renamed back");
        run
    };
    let reason = renamed(".keelume", ".Keelume").config_error();
    assert_eq!(reason, "the head side has no governance root");
    let reason = renamed(".keelume/keelume.toml", ".keelume/KEELUME.toml").config_error();
    assert_eq!(reason, "the governance root has no keelume.toml");
    let report = renamed(".keelume/invariants", ".keelume/Invariants").report(2);
    let found = ["unauthorized_change INV-001", "no_active_commitments demo"];
    assert_eq!(codes(&report, "findings"), found);
    let reason = renamed(".keelume/decisions", ".keelume/Decisions").config_error();
    assert_eq!(
        reason,
        "invariants/INV-001.toml: an exception names no decision"
    );
    // A local file in another case is never read, so its fault counts for nothing.
    write(
        &demo.dir.join(".Keelume-local.toml"),
        "ignore = [\"../x\"]\n",
    );
    assert_eq!(demo.check(&AS_OF).report(0)["verdict"], "PASS");
}

#[test]
fn p10_init_writes_no_root_into_a_directory_of_another_letter_case() {
    let scratch = Scratch::new("p10-init-case");
    let dir = scratch.repo("demo");
    fs::create_dir(dir.join(".Keelume")).expect("the scratch directory is writable");
    let names = |dir: &Path| -> Vec<String> {
        let entries = fs::read_dir(dir).expect("the directory is readable");
        let name = |entry: std::io::Result<fs::DirEntry>| entry.unwrap().file_name();
        entries
            .map(|entry| name(entry).into_string().unwrap())
            .collect()
    };
    // A file system that ignores letter case, as on macOS and Windows, answers for `.Keelume`.
    let ignores_case = fs::metadata(dir.join(".keelume")).is_ok();
    let run = scratch.keelume(&dir, &["init", "--in-repo"], &[]);
    if ignores_case {
        let reason = run.config_error();
        assert_eq!(reason, "the governance root cannot be created");
    } else {
        assert_eq!((run.code, run.stderr.as_str()), (0, ""), "{run:?}");
        assert!(names(&dir).contains(&".keelume".to_owned()));
        assert_eq!(names(&dir.join(".keelume")), ["keelume.toml"]);
    }
    assert_eq!(names(&dir.join(".Keelume")), Vec::<String>::new());
}

#[test]
fn p10_an_ignore_path_names_its_directories_in_their_exact_letter_case() {
    let demo = Demo::new("p10-ignore-case", true, |_| {});
    let before = demo.check(&AS_OF).report(0);
    write(&demo.dir.join("tmp/sub/x"), "scratch\n");
    let kept = demo.check(&AS_OF).report(0);
    assert_ne!(kept["tree_sha"], before["tree_sha"]);
    // Git matches names exactly, so a directory that is no link hides the file only in its
    // exact spelling, on every host.
    let local = demo.dir.join(".keelume-local.toml");
    for ignore in ["TMP/sub", "TMP", "tmp/SUB"] {
        write(&local, &format!("ignore = [\"{ignore}\"]\n"));
        assert_eq!(demo.check(&AS_OF).report(0), kept, "{ignore}");
    }
    write(&local, "ignore = [\"tmp/sub\"]\n");
    assert_eq!(demo.check(&AS_OF).report(0), before);
    // Where the file system keeps letter cases apart, a link may differ from its target in
    // nothing else, and a path through it names the entry Git sees, as through any link.
    if fs::metadata(demo.dir.join("TMP")).is_err() {
        link("tmp", &demo.dir.join("TMP"));
        let hidden = demo.check(&AS_OF).report(0);
        write(&local, "ignore = [\"TMP/sub\"]\n");
        assert_eq!(demo.check(&AS_OF).report(0), hidden);
    }
}

#[test]
fn p10_many_governance_entries_leave_the_head_tree() {
    let demo = Demo::new("p10-many", true, |_| {});
    let heads = ["WORKTREE", "HEAD"].map(|head| [&AS_OF[..], &["--head", head]].concat());
    let before = heads.clone().map(|args| demo.check(&args).report(0));
    // 16,000 entries in the index alone, never on disk, whose 204-byte paths pass the command
    // line limit of every host: 32,767 characters on Windows, 1 MiB on macOS and, with the
    // usual 8 MiB stack, 2 MiB on Linux.
    let git = |args: &[&str]| demo.scratch.git(&demo.dir, args);
    let (note, info) = (
        demo.scratch.0.join("note"),
        demo.scratch.0.join("index-info"),
    );
    fs::write(&note, "note\n").expect("the scratch directory is writable");
    let blob = git(&["hash-object", "-w", note.to_str().unwrap()]);
    let (blob, name) = (blob.trim(), "x".repeat(180));
    let entry = |n| format!("100644 {blob}\t.keelume/notes/{n:05}-{name}.md\0");
    let entries: String = (0..16_000).map(entry).collect();
    fs::write(&info, entries).expect("the scratch directory is writable");
    let mut add = demo.scratch.command("git", &demo.dir);
    add.args(["update-index", "--add", "-z", "--index-info"]);
    let added = add.stdin(fs::File::open(&info).expect("the file was written"));
    assert!(added.status().expect("git starts").success());
    git(&["commit", "-q", "-m", "H adds notes to the root"]);
    let commit = git(&["rev-parse", "HEAD"]);
    for (args, mut before) in heads.iter().zip(before) {
        before["comparison"]["receipt_reference_sha"] = json!(commit.trim());
        if before["comparison"]["head_sha"].is_string() {
            before["comparison"]["head_sha"] = json!(commit.trim());
        }
        assert_eq!(demo.check(args).report(0), before, "{args:?}");
    }
}

#[test]
fn p10_an_ignore_path_through_a_link_in_the_tree_hides_the_entry_git_sees() {
    let demo = Demo::new("p10-link-ignore", true, |_| {});
    write(&demo.dir.join("real/kept"), "kept\n");
    link("real", &demo.dir.join("link"));
    let without = demo.check(&AS_OF).report(0);
    write(&demo.dir.join("real/x"), "scratch\n");
    let local = demo.dir.join(".keelume-local.toml");
    write(&local, "ignore = [\"link/x\"]\n");
    assert_eq!(demo.check(&AS_OF).report(0), without);
    // A path that ends at the link names the link's own entry, as Git sees it.
    write(&local, "ignore = [\"link\"]\n");
    let ignored = demo.check(&AS_OF).report(0);
    unlink(&demo.dir.join("link"));
    fs::remove_file(&local).expect("the local file is on disk");
    assert_eq!(ignored, demo.check(&AS_OF).report(0));
}

#[cfg(unix)]
#[test]
fn p10_the_head_tree_reads_no_file_of_the_root() {
    use std::os::unix::fs::PermissionsExt;
    let demo = Demo::new("p10-unread", true, |_| {});
    let note = std::collections::BTreeMap::from([(".keelume/note.md", "a\n".to_owned())]);
    demo.scratch.commit(&demo.dir, &note, "H adds a note");
    let before = demo.check(&AS_OF).report(0);
    // An untracked file that Git cannot read, then an edit of a tracked one, as files that
    // another run holds or renames away could be.
    for (path, text) in [
        (".keelume/stray.tmp", "x\n"),
        (".keelume/note.md", "edited\n"),
    ] {
        write(&demo.dir.join(path), text);
        let mode = fs::Permissions::from_mode(0o000);
        fs::set_permissions(demo.dir.join(path), mode).expect("the file mode can be set");
        assert_eq!(demo.check(&AS_OF).report(0), before, "{path}");
    }
    // Nor once Git's own patterns ignore the root, which `git add` is still told to leave out.
    write(&demo.dir.join(".git/info/exclude"), ".keelume/\n");
    assert_eq!(demo.check(&AS_OF).report(0), before, "ignored");
}
