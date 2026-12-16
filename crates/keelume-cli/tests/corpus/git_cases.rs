//! Committed policy only, including partial clones and local replacement objects.

use super::fixture::*;
use std::fs;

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

#[test]
fn leaves_missing_policy_blobs_in_the_local_promisor_repository() {
    let repo = Repo::new();
    repo.git(&["config", "uploadpack.allowFilter", "true"]);
    repo.git(&[
        "clone",
        "--no-local",
        "--no-checkout",
        "--filter=blob:none",
        ".",
        "out/partial",
    ]);
    let count = ["-C", "out/partial", "count-objects", "-v"];
    let before = repo.git(&count);
    let out = repo
        .command()
        .current_dir(repo.path.join("out/partial"))
        .args(IMPACT)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3), "{out:?}");
    assert!(out.stdout.is_empty());
    assert!(String::from_utf8(out.stderr).unwrap().contains("blob"));
    assert_eq!(repo.git(&count), before);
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
    }
}
