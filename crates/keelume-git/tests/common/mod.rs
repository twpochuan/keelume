#![allow(dead_code)]

use std::{
    fs,
    path::Path,
    process::{Command, Output},
};

use keelume_git::{ProjectLocator, WorkspaceRequest};
use keelume_model::{GitCommitId, ProjectId};

pub fn init_repo(root: &Path) {
    fs::create_dir_all(root).unwrap();
    git(root, &["init", "-q", "-b", "main"]);
    git(root, &["config", "user.name", "CPB Test"]);
    git(
        root,
        &["config", "user.email", "keelume-test@example.invalid"],
    );
    fs::write(root.join("tracked.txt"), b"initial\n").unwrap();
    commit_all(root, "initial");
}

pub fn commit_all(root: &Path, message: &str) -> GitCommitId {
    git(root, &["add", "-A"]);
    git(root, &["commit", "-q", "-m", message]);
    head(root)
}

pub fn head(root: &Path) -> GitCommitId {
    GitCommitId::new(git_text(root, &["rev-parse", "HEAD"])).unwrap()
}

pub fn request(canonical: &Path, implementation: &Path, base: GitCommitId) -> WorkspaceRequest {
    WorkspaceRequest {
        locator: ProjectLocator {
            project_id: ProjectId::new("CPBN").unwrap(),
            canonical_root: canonical.to_owned(),
        },
        implementation_root: implementation.to_owned(),
        base_commit: base,
    }
}

pub fn git(root: &Path, arguments: &[&str]) {
    let output = git_output(root, arguments);
    assert!(
        output.status.success(),
        "git {arguments:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

pub fn git_text(root: &Path, arguments: &[&str]) -> String {
    let output = git_output(root, arguments);
    assert!(
        output.status.success(),
        "git {arguments:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout)
        .unwrap()
        .trim_end()
        .to_owned()
}

pub fn git_status(root: &Path) -> String {
    git_text(root, &["status", "--porcelain=v1", "--untracked-files=all"])
}

pub fn git_output(root: &Path, arguments: &[&str]) -> Output {
    Command::new("git")
        .arg("-C")
        .arg(root)
        .args(arguments)
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("LC_ALL", "C")
        .output()
        .unwrap()
}
