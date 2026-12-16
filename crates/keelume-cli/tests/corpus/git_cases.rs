//! Committed policy only, including partial clones and local replacement objects.

use super::fixture::*;
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

#[test]
fn reads_the_original_commit_from_a_subdirectory_without_an_index() {
    let repo = Repo::new();
    let base = repo.git(&["rev-parse", "B"]);
    repo.write(INV, "invalid policy");
    let changed = repo.commit("Break the policy");
    repo.git(&["replace", &format!("B:{INV}"), &format!("HEAD:{INV}")]);
    repo.git(&["replace", &base, &changed]);
    repo.write(".keelume/keelume-path-canary", "untracked");
    let index = repo.path.join(".git/index");
    fs::remove_file(&index).unwrap();

    let out = repo
        .command()
        .current_dir(repo.path.join("out"))
        .args(CHECK)
        .args(["--head", "B", "--evidence", "unit=pass.xml"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["comparison"]["head_sha"], base);
    assert_eq!(
        fs::read(index).unwrap_err().kind(),
        std::io::ErrorKind::NotFound
    );
}

fn contents(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut files = BTreeMap::new();
    for entry in fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_dir() {
            files.extend(contents(&entry.path()));
        } else {
            files.insert(entry.path(), fs::read(entry.path()).unwrap());
        }
    }
    files
}

const UPLOAD_PACK: &str = r#""name":"upload-pack""#;

// Exercise the actual transport even on Git versions that honor GIT_NO_LAZY_FETCH.
fn check_transport(partial: &Repo, oid: &str, kind: &str) {
    let mut read = partial.process("git");
    read.args(["cat-file", "-t", oid]);
    let denied = read.env("GIT_ALLOW_PROTOCOL", "").output().unwrap();
    assert!(!denied.status.success());

    let trace = partial.path.join("out/direct");
    let direct = read
        .env("GIT_ALLOW_PROTOCOL", "file")
        .env("GIT_TRACE2_EVENT", &trace)
        .output()
        .unwrap();
    assert!(direct.status.success(), "{direct:?}");
    assert_eq!(String::from_utf8(direct.stdout).unwrap().trim(), kind);
    assert!(fs::read_to_string(trace).unwrap().contains(UPLOAD_PACK));
}

#[test]
fn leaves_missing_policy_blobs_in_the_local_promisor_repository() {
    let repo = Repo::new();
    // Configure upload-pack directly for both clone and fetch. Apple Git 2.39.5
    // can ignore the source's filter setting under a non-ASCII parent path.
    let server =
        "git -c uploadpack.allowFilter=true -c uploadpack.allowAnySHA1InWant=true upload-pack";
    let trace = repo.path.join("out/trace");
    let run = |checkout: &Repo, code, args: &[&str]| {
        let mut command = checkout.command();
        command
            .env("GIT_ALLOW_PROTOCOL", "file")
            .env("GIT_TRACE2_EVENT", &trace)
            .env("GIT_TRACE2_ENV_VARS", "GIT_ALLOW_PROTOCOL");
        Repo::run_command(command, code, args)
    };
    let check = [CHECK.as_slice(), &PASS].concat();
    let commands = [IMPACT.as_slice(), &check];
    for args in commands {
        run(&repo, 0, args);
    }

    for (filter, kind, name) in [
        ("blob:none", "blob", "B:.keelume/keelume.toml"),
        ("tree:0", "tree", "B^{tree}"),
    ] {
        let oid = repo.git(&["rev-parse", name]);
        repo.git(&[
            "clone",
            "--no-local",
            "--no-checkout",
            "--upload-pack",
            server,
            &format!("--filter={filter}"),
            ".",
            "out/partial",
        ]);
        let partial = Repo {
            path: repo.path.join("out/partial"),
        };
        partial.git(&["config", "remote.origin.uploadpack", server]);
        partial.git(&["read-tree", "--empty"]);
        partial.write(".git/FETCH_HEAD", "existing fetch\n");
        partial.write("out/pass.xml", &junit(""));
        let before = contents(&partial.path);
        for args in commands {
            let out = run(&partial, 3, args);
            let error = String::from_utf8(out.stderr).unwrap();
            assert!(error.starts_with("keelume: base: ") && error.contains(kind));
            assert!(
                contents(&partial.path) == before,
                "{args:?} changed the clone"
            );
        }
        let log = fs::read_to_string(&trace).unwrap();
        assert!(!log.contains(UPLOAD_PACK));
        // Trace2 omits empty environment values. A caller's permission must not survive.
        assert!(!log.contains(r#""param":"GIT_ALLOW_PROTOCOL""#));

        check_transport(&partial, &oid, kind);
    }
}

#[test]
fn self_comparison_uses_resolved_commits_even_when_the_tree_is_unchanged() {
    let repo = Repo::new();
    let base = repo.git(&["rev-parse", "B"]);
    let compare = || {
        let out = repo.run(0, &["impact", "--base", "B", "--head", "HEAD"]);
        String::from_utf8(out.stdout).unwrap()
    };
    let same = compare();
    assert!(same.contains("Same commit"), "{same}");
    assert_eq!(same.matches(&base).count(), 2);

    repo.git(&["commit", "--allow-empty", "-qm", "Same tree"]);
    let head = repo.git(&["rev-parse", "HEAD"]);
    let different = compare();
    assert!(!different.contains("Same commit"), "{different}");
    assert!(different.contains(&base) && different.contains(&head));
}

#[test]
fn rejects_links_and_gitlinks_in_committed_policy() {
    let repo = Repo::new();
    let blob = repo.git(&["rev-parse", &format!("B:{INV}")]);
    let commit = repo.git(&["rev-parse", "B"]);
    for (mode, object) in [("120000", &blob), ("160000", &commit)] {
        repo.git(&[
            "update-index",
            "--cacheinfo",
            &format!("{mode},{object},{INV}"),
        ]);
        repo.git(&["commit", "-qm", "Change the entry type"]);
        repo.run(3, &IMPACT);
    }
    // A trailing slash on the pathspec would silently drop this entry.
    repo.git(&["rm", "-rf", "--cached", ".keelume"]);
    let root = format!("120000,{blob},.keelume");
    repo.git(&["update-index", "--add", "--cacheinfo", &root]);
    repo.git(&["commit", "-qm", "Replace the policy root with a link"]);
    repo.run(3, &IMPACT);
}

#[test]
fn rejects_worktree_branches_and_path_selectors() {
    let repo = Repo::new();
    repo.git(&["branch", "WORKTREE"]);
    // Git can resolve HEAD:name^{commit} to a tree with this literal suffix.
    repo.write("keelume-path-canary^{commit}/file", "");
    repo.commit("Add a nested tree");
    for selector in [
        "WORKTREE",
        "HEAD:keelume-path-canary",
        "keelume-secret-canary",
    ] {
        repo.run(3, &["impact", "--base", "B", "--head", selector]);
        repo.run(3, &["impact", "--base", selector]);
    }
}
