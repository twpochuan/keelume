mod common;

use std::{fs, os::unix::fs::MetadataExt};

use keelume_git::{
    CanonicalAuthority, GitAuthorityErrorCode, RevalidationMode, WorkspaceAuthority,
};
use keelume_model::GitHead;

#[test]
fn bound_head_target_disappearance_is_rejected_in_both_modes() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("repo");
    common::init_repo(&root);
    let base = common::head(&root);
    common::git(&root, &["update-ref", "refs/heads/missing", base.as_str()]);
    common::git(
        &root,
        &["symbolic-ref", "refs/heads/HEAD", "refs/heads/main"],
    );
    common::git(&root, &["symbolic-ref", "HEAD", "refs/heads/missing"]);
    let explicit = WorkspaceAuthority::bind(common::request(&root, &root, base.clone())).unwrap();
    let current = WorkspaceAuthority::bind_current(
        common::request(&root, &root, base.clone()).locator,
        root.clone(),
    )
    .unwrap();
    assert_eq!(explicit.binding(), current.binding());
    assert!(matches!(
        &current.binding().head,
        GitHead::Branch { name, commit } if name.as_str() == "missing" && commit == &base
    ));
    for authority in [&explicit, &current] {
        for mode in [RevalidationMode::PinnedHead, RevalidationMode::BaseAncestor] {
            assert_eq!(
                authority.revalidate(mode).unwrap(),
                authority.binding().head
            );
        }
    }
    common::git(&root, &["update-ref", "-d", "refs/heads/missing"]);
    let index_before = fs::read(root.join(".git/index")).unwrap();
    for authority in [&explicit, &current] {
        for mode in [RevalidationMode::PinnedHead, RevalidationMode::BaseAncestor] {
            assert_eq!(
                authority.revalidate(mode).unwrap_err().code,
                GitAuthorityErrorCode::UnbornHead
            );
        }
    }
    assert_eq!(fs::read(root.join(".git/index")).unwrap(), index_before);
    assert!(!root.join(".keelume").exists());
}

#[test]
fn raw_file_versions_keep_all_stages_and_share_only_immutable_objects() {
    use keelume_model::RepoRelativePath;
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("repo");
    common::init_repo(&root);
    common::git(&root, &["config", "diff.autoRefreshIndex", "true"]);
    fs::write(root.join("first.txt"), b"base\n").unwrap();
    fs::write(root.join("second.txt"), b"base\n").unwrap();
    let base = common::commit_all(&root, "base files");
    fs::write(root.join("first.txt"), b"head\n").unwrap();
    let head = common::commit_all(&root, "head file");
    fs::write(root.join("first.txt"), b"index\n").unwrap();
    common::git(&root, &["add", "--", "first.txt"]);
    fs::write(root.join("first.txt"), b"live\n").unwrap();
    let authority = WorkspaceAuthority::bind(common::request(&root, &root, head)).unwrap();
    let inventory = authority
        .scan_path_universe(RevalidationMode::PinnedHead)
        .unwrap();
    let index_path = root.join(".git/index");
    let index_before = fs::read(&index_path).unwrap();
    let second_path = root.join("second.txt");
    let second_bytes = fs::read(&second_path).unwrap();
    let second_inode = fs::metadata(&second_path).unwrap().ino();
    let replacement = temp.path().join("second-replacement.txt");
    fs::write(&replacement, &second_bytes).unwrap();
    assert_ne!(fs::metadata(&replacement).unwrap().ino(), second_inode);
    fs::rename(&replacement, &second_path).unwrap();
    assert_eq!(fs::read(&second_path).unwrap(), second_bytes);
    assert_eq!(fs::read(&index_path).unwrap(), index_before);
    let first = RepoRelativePath::new("first.txt").unwrap();
    let second = RepoRelativePath::new("second.txt").unwrap();
    let empty = authority
        .observe_file_versions(&inventory, &base, &[])
        .unwrap();
    assert!(empty.paths.is_empty());
    assert_eq!(empty.stats, keelume_git::GitObjectReadStats::default());
    let observed = authority.observe_file_versions(
        &inventory,
        &base,
        &[first.clone(), second.clone(), first.clone()],
    );
    assert_eq!(fs::read(&index_path).unwrap(), index_before);
    let observed = observed.unwrap();
    let versions = &observed.paths[&first];
    let content = |value: &Option<keelume_git::GitFileObject>| {
        value.as_ref().unwrap().bytes.as_ref().unwrap().to_vec()
    };
    assert_eq!(content(&versions.base), b"base\n");
    assert_eq!(content(&versions.head), b"head\n");
    assert_eq!(content(&versions.index), b"index\n");
    assert_eq!(content(&observed.paths[&second].index), b"base\n");
    assert_eq!(observed.stats.tree_reads, 2);
    assert_eq!(observed.stats.blob_reads, 3);
    assert_eq!(observed.stats.blob_reuses, 3);
    assert!(observed.renamed_paths.is_empty());
    // The segmented consumer can drop each group's object bytes while sharing
    // one tree observation. The provider does not keep earlier blob Arcs alive.
    let mut reader = authority.read_file_versions(&inventory, &base).unwrap();
    let first_group = reader.read_paths(std::slice::from_ref(&first)).unwrap();
    assert_eq!(first_group[&first], observed.paths[&first]);
    let weak = std::sync::Arc::downgrade(
        first_group[&first]
            .head
            .as_ref()
            .unwrap()
            .bytes
            .as_ref()
            .unwrap(),
    );
    drop(first_group);
    assert!(weak.upgrade().is_none());
    let second_group = reader.read_paths(std::slice::from_ref(&second)).unwrap();
    assert_eq!(second_group[&second], observed.paths[&second]);
    let (renamed_paths, stats) = reader.finish().unwrap();
    assert!(renamed_paths.is_empty());
    assert_eq!(stats.tree_reads, 2);
    assert_eq!(fs::read(&index_path).unwrap(), index_before);
    assert_eq!(
        authority
            .observe_regular_file_mode(&inventory, &first)
            .unwrap(),
        Some(0o100644)
    );
    let mut interrupted = authority.read_file_versions(&inventory, &base).unwrap();
    interrupted
        .read_paths(std::slice::from_ref(&first))
        .unwrap();
    fs::rename(root.join("second.txt"), root.join("renamed.txt")).unwrap();
    common::git(&root, &["add", "-A"]);
    assert_eq!(
        interrupted.finish().unwrap_err().code,
        GitAuthorityErrorCode::PathUniverseStale
    );
    assert_eq!(
        authority
            .observe_file_versions(&inventory, &base, &[first.clone()])
            .unwrap_err()
            .code,
        GitAuthorityErrorCode::PathUniverseStale
    );
    let changed = authority
        .scan_path_universe(RevalidationMode::PinnedHead)
        .unwrap();
    let renamed = RepoRelativePath::new("renamed.txt").unwrap();
    let observed = authority
        .observe_file_versions(&changed, &base, &[first.clone(), renamed.clone()])
        .unwrap();
    assert_eq!(
        observed.renamed_paths,
        [second, renamed].into_iter().collect()
    );
    fs::remove_file(root.join("first.txt")).unwrap();
    std::os::unix::fs::symlink("renamed.txt", root.join("first.txt")).unwrap();
    assert_eq!(
        authority
            .observe_regular_file_mode(&changed, &first)
            .unwrap_err()
            .code,
        GitAuthorityErrorCode::SymlinkBoundary
    );
}

#[test]
fn workspace_revalidation_contract() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("repo");
    common::init_repo(&root);
    fs::write(root.join("second.txt"), b"second\n").unwrap();
    let base = common::commit_all(&root, "second");
    let authority = WorkspaceAuthority::bind(common::request(&root, &root, base.clone())).unwrap();

    assert_eq!(
        authority.revalidate(RevalidationMode::PinnedHead).unwrap(),
        authority.binding().head
    );
    assert_eq!(
        authority
            .revalidate(RevalidationMode::BaseAncestor)
            .unwrap(),
        authority.binding().head
    );
    // Changing only the branch name or attached/detached mode must be visible
    // in both modes, even while the commit itself remains the pinned base.
    common::git(&root, &["switch", "-q", "-c", "same-commit"]);
    assert_eq!(common::head(&root), base);
    for mode in [RevalidationMode::PinnedHead, RevalidationMode::BaseAncestor] {
        assert_eq!(
            authority.revalidate(mode).unwrap_err().code,
            GitAuthorityErrorCode::BranchChanged
        );
    }
    common::git(&root, &["switch", "-q", "main"]);
    common::git(&root, &["checkout", "-q", "--detach", base.as_str()]);
    assert_eq!(common::head(&root), base);
    for mode in [RevalidationMode::PinnedHead, RevalidationMode::BaseAncestor] {
        assert_eq!(
            authority.revalidate(mode).unwrap_err().code,
            GitAuthorityErrorCode::BranchChanged
        );
    }
    common::git(&root, &["switch", "-q", "main"]);
    common::git(&root, &["symbolic-ref", "HEAD", "refs/heads/unborn"]);
    for mode in [RevalidationMode::PinnedHead, RevalidationMode::BaseAncestor] {
        assert_eq!(
            authority.revalidate(mode).unwrap_err().code,
            GitAuthorityErrorCode::UnbornHead
        );
    }
    common::git(&root, &["symbolic-ref", "HEAD", "refs/heads/main"]);
    for mode in [RevalidationMode::PinnedHead, RevalidationMode::BaseAncestor] {
        assert_eq!(
            authority.revalidate(mode).unwrap(),
            authority.binding().head
        );
    }

    let h0_universe = authority
        .scan_path_universe(RevalidationMode::PinnedHead)
        .unwrap();

    fs::write(root.join("checkpoint.txt"), b"checkpoint\n").unwrap();
    let checkpoint = common::commit_all(&root, "checkpoint");
    assert_eq!(
        authority
            .revalidate(RevalidationMode::PinnedHead)
            .unwrap_err()
            .code,
        GitAuthorityErrorCode::HeadChanged
    );
    let current = authority
        .revalidate(RevalidationMode::BaseAncestor)
        .unwrap();
    assert!(matches!(
        current,
        GitHead::Branch { ref commit, .. } if commit == &checkpoint
    ));
    assert!(matches!(
        authority.binding().head,
        GitHead::Branch { ref commit, .. } if commit == &base
    ));

    assert_eq!(
        authority.validate_universe(&h0_universe).unwrap_err().code,
        GitAuthorityErrorCode::PathUniverseStale
    );
    let h1_universe = authority
        .scan_path_universe(RevalidationMode::BaseAncestor)
        .unwrap();
    authority.validate_universe(&h1_universe).unwrap();

    common::git(&root, &["switch", "-q", "-c", "other"]);
    assert_eq!(
        authority
            .revalidate(RevalidationMode::BaseAncestor)
            .unwrap_err()
            .code,
        GitAuthorityErrorCode::BranchChanged
    );
    common::git(&root, &["switch", "-q", "main"]);
    common::git(&root, &["checkout", "-q", "--detach"]);
    assert_eq!(
        authority
            .revalidate(RevalidationMode::BaseAncestor)
            .unwrap_err()
            .code,
        GitAuthorityErrorCode::BranchChanged
    );
    common::git(&root, &["switch", "-q", "main"]);

    let parent = common::git_text(&root, &["rev-parse", &format!("{}^", base.as_str())]);
    common::git(&root, &["reset", "-q", "--hard", &parent]);
    fs::write(root.join("divergent.txt"), b"divergent\n").unwrap();
    common::commit_all(&root, "divergent");
    assert_eq!(
        authority
            .revalidate(RevalidationMode::BaseAncestor)
            .unwrap_err()
            .code,
        GitAuthorityErrorCode::StaleBase
    );

    let replacement_temp = tempfile::tempdir().unwrap();
    let replacement_root = replacement_temp.path().join("repo");
    common::init_repo(&replacement_root);
    let replacement_authority = WorkspaceAuthority::bind(common::request(
        &replacement_root,
        &replacement_root,
        common::head(&replacement_root),
    ))
    .unwrap();
    let canonical_replacement = CanonicalAuthority::bind(
        common::request(
            &replacement_root,
            &replacement_root,
            common::head(&replacement_root),
        )
        .locator,
    )
    .unwrap();
    let old_root = replacement_temp.path().join("old-repo");
    fs::rename(&replacement_root, &old_root).unwrap();
    common::init_repo(&replacement_root);
    assert_eq!(
        replacement_authority
            .revalidate(RevalidationMode::PinnedHead)
            .unwrap_err()
            .code,
        GitAuthorityErrorCode::RootIdentityChanged
    );
    assert_eq!(
        canonical_replacement.revalidate().unwrap_err().code,
        GitAuthorityErrorCode::RootIdentityChanged
    );
    common::git(
        &replacement_root,
        &["symbolic-ref", "HEAD", "refs/heads/unborn"],
    );
    for mode in [RevalidationMode::PinnedHead, RevalidationMode::BaseAncestor] {
        assert_eq!(
            replacement_authority.revalidate(mode).unwrap_err().code,
            GitAuthorityErrorCode::RootIdentityChanged,
            "root replacement must win over the same observation's unborn HEAD"
        );
    }
    assert_eq!(
        canonical_replacement.revalidate().unwrap_err().code,
        GitAuthorityErrorCode::RootIdentityChanged
    );

    let identity_temp = tempfile::tempdir().unwrap();
    let canonical = identity_temp.path().join("canonical");
    let linked = identity_temp.path().join("linked");
    common::init_repo(&canonical);
    common::git(
        &canonical,
        &[
            "worktree",
            "add",
            "-q",
            "--detach",
            linked.to_str().unwrap(),
        ],
    );
    let linked_authority =
        WorkspaceAuthority::bind(common::request(&canonical, &linked, common::head(&linked)))
            .unwrap();
    let linked_canonical =
        CanonicalAuthority::bind(common::request(&linked, &linked, common::head(&linked)).locator)
            .unwrap();
    let canonical_linked_authority = WorkspaceAuthority::bind_current(
        common::request(&linked, &canonical, common::head(&canonical)).locator,
        canonical.clone(),
    )
    .unwrap();
    let moved_git_dir = linked_authority
        .implementation_git_dir()
        .with_file_name("moved");
    fs::rename(linked_authority.implementation_git_dir(), &moved_git_dir).unwrap();
    fs::write(
        linked.join(".git"),
        format!("gitdir: {}\n", moved_git_dir.display()),
    )
    .unwrap();
    assert_eq!(
        linked_authority
            .revalidate(RevalidationMode::PinnedHead)
            .unwrap_err()
            .code,
        GitAuthorityErrorCode::GitDirChanged
    );
    assert_eq!(
        linked_canonical.revalidate().unwrap_err().code,
        GitAuthorityErrorCode::GitDirChanged
    );
    assert_eq!(
        canonical_linked_authority
            .revalidate(RevalidationMode::PinnedHead)
            .unwrap_err()
            .code,
        GitAuthorityErrorCode::GitDirChanged,
        "canonical worktree git-dir drift must fail even when implementation git-dir and common-dir stay unchanged"
    );
    common::git(
        &linked,
        &["symbolic-ref", "HEAD", "refs/heads/unborn-linked"],
    );
    for mode in [RevalidationMode::PinnedHead, RevalidationMode::BaseAncestor] {
        assert_eq!(
            linked_authority.revalidate(mode).unwrap_err().code,
            GitAuthorityErrorCode::GitDirChanged,
            "implementation git-dir drift must win over its unborn HEAD"
        );
    }
    assert_eq!(
        linked_canonical.revalidate().unwrap_err().code,
        GitAuthorityErrorCode::GitDirChanged
    );
    common::git(
        &canonical,
        &["symbolic-ref", "HEAD", "refs/heads/unborn-canonical"],
    );
    for mode in [RevalidationMode::PinnedHead, RevalidationMode::BaseAncestor] {
        assert_eq!(
            canonical_linked_authority
                .revalidate(mode)
                .unwrap_err()
                .code,
            GitAuthorityErrorCode::GitDirChanged,
            "canonical git-dir drift must win over implementation HEAD failure"
        );
    }
    common::git(&canonical, &["symbolic-ref", "HEAD", "refs/heads/main"]);

    let same_root = WorkspaceAuthority::bind(common::request(
        &canonical,
        &canonical,
        common::head(&canonical),
    ))
    .unwrap();
    let canonical_only = CanonicalAuthority::bind(
        common::request(&canonical, &canonical, common::head(&canonical)).locator,
    )
    .unwrap();
    fs::rename(canonical.join(".git"), identity_temp.path().join("old-git")).unwrap();
    common::init_repo(&canonical);
    assert_eq!(
        same_root
            .revalidate(RevalidationMode::PinnedHead)
            .unwrap_err()
            .code,
        GitAuthorityErrorCode::CommonDirChanged,
        "directory identity must be checked even when the two roots are equal"
    );
    assert_eq!(
        canonical_only.revalidate().unwrap_err().code,
        GitAuthorityErrorCode::CommonDirChanged
    );
    common::git(&canonical, &["symbolic-ref", "HEAD", "refs/heads/unborn"]);
    for mode in [RevalidationMode::PinnedHead, RevalidationMode::BaseAncestor] {
        assert_eq!(
            same_root.revalidate(mode).unwrap_err().code,
            GitAuthorityErrorCode::CommonDirChanged,
            "common-dir replacement must win over the same observation's unborn HEAD"
        );
    }
    assert_eq!(
        canonical_only.revalidate().unwrap_err().code,
        GitAuthorityErrorCode::CommonDirChanged
    );
}

#[test]
fn fixed_candidate_read_keeps_only_requested_immutable_inputs() {
    // C0 names exercise the real path parser on both macOS and Linux.
    assert_fixed_candidate_read_with_unrelated_paths(
        b"untracked-\n",
        b"ignored-\n",
        GitAuthorityErrorCode::InvalidGitOutput,
    );
    // Linux also retains the non-UTF-8 filename witness; macOS rejects its
    // creation before the reader can be exercised.
    #[cfg(target_os = "linux")]
    assert_fixed_candidate_read_with_unrelated_paths(
        b"untracked-\xff",
        b"ignored-\xff",
        GitAuthorityErrorCode::NonUtf8Path,
    );
}

fn assert_fixed_candidate_read_with_unrelated_paths(
    untracked_name: &[u8],
    ignored_name: &[u8],
    expected_path_error: GitAuthorityErrorCode,
) {
    use keelume_model::RepoRelativePath;
    use std::{ffi::OsStr, os::unix::ffi::OsStrExt};

    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("repo");
    common::init_repo(&root);
    fs::write(root.join("manifest.txt"), b"fixed manifest\n").unwrap();
    fs::write(root.join("first.txt"), b"candidate input\n").unwrap();
    fs::write(root.join("second.txt"), b"candidate input\n").unwrap();
    std::os::unix::fs::symlink("first.txt", root.join("link.txt")).unwrap();
    let candidate = common::commit_all(&root, "fixed candidate");
    fs::write(root.join("first.txt"), b"unneeded HEAD bytes\n").unwrap();
    common::git(&root, &["mv", "second.txt", "renamed.txt"]);
    let head = common::commit_all(&root, "later HEAD");
    fs::write(root.join("first.txt"), b"unneeded index bytes\n").unwrap();
    common::git(&root, &["add", "--", "first.txt"]);
    fs::write(root.join("first.txt"), b"live bytes belong to the caller\n").unwrap();
    let authority = WorkspaceAuthority::bind(common::request(&root, &root, head)).unwrap();

    // Missing unrelated HEAD/index bodies make an accidental content read
    // observable without depending only on the reader's reported counters.
    let head_blob = common::git_text(&root, &["rev-parse", "HEAD:first.txt"]);
    let index_blob = common::git_text(&root, &["rev-parse", ":first.txt"]);
    for oid in [&head_blob, &index_blob] {
        fs::remove_file(root.join(".git/objects").join(&oid[..2]).join(&oid[2..])).unwrap();
    }
    fs::write(root.join(".git/info/exclude"), b"ignored-*\n").unwrap();
    let untracked = root.join(OsStr::from_bytes(untracked_name));
    let ignored = root.join(OsStr::from_bytes(ignored_name));
    fs::write(&untracked, b"unrelated untracked\n").unwrap();
    fs::write(&ignored, b"unrelated ignored\n").unwrap();
    let index_before = fs::read(root.join(".git/index")).unwrap();

    let manifest_path = RepoRelativePath::new("manifest.txt").unwrap();
    let first = RepoRelativePath::new("first.txt").unwrap();
    let second = RepoRelativePath::new("second.txt").unwrap();
    let missing = RepoRelativePath::new("missing.txt").unwrap();
    let link = RepoRelativePath::new("link.txt").unwrap();
    let mut reader = authority.read_fixed_candidate(&candidate).unwrap();
    let manifest = reader.read_path(&manifest_path).unwrap().unwrap();
    assert_eq!(
        manifest.bytes.as_deref(),
        Some(b"fixed manifest\n".as_slice())
    );
    let inputs = reader
        .read_paths(&[
            first.clone(),
            second.clone(),
            first.clone(),
            missing.clone(),
            link.clone(),
        ])
        .unwrap();
    assert_eq!(inputs.len(), 4);
    for path in [&first, &second] {
        let original = inputs[path].as_ref().unwrap();
        assert_eq!(original.mode, 0o100644);
        assert_eq!(
            original.bytes.as_deref(),
            Some(b"candidate input\n".as_slice())
        );
    }
    assert!(inputs[&missing].is_none());
    let non_regular = inputs[&link].as_ref().unwrap();
    assert_eq!(non_regular.mode, 0o120000);
    assert!(non_regular.bytes.is_none());
    let weak = std::sync::Arc::downgrade(inputs[&first].as_ref().unwrap().bytes.as_ref().unwrap());
    drop(inputs);
    assert!(
        weak.upgrade().is_none(),
        "the reader must not retain prior blob groups"
    );
    let stats = reader.finish().unwrap();
    assert_eq!(stats.tree_reads, 1);
    assert_eq!(stats.blob_reads, 2);
    assert_eq!(stats.blob_reuses, 1);
    assert_eq!(fs::read(root.join(".git/index")).unwrap(), index_before);

    // The refusal difference is limited to the fixed-input route. The normal
    // workspace inventory must reject each unrelated path class on its own.
    fs::remove_file(&ignored).unwrap();
    assert_eq!(
        authority
            .scan_path_universe(RevalidationMode::PinnedHead)
            .unwrap_err()
            .code,
        expected_path_error
    );
    fs::remove_file(&untracked).unwrap();
    fs::write(&ignored, b"unrelated ignored\n").unwrap();
    assert_eq!(
        authority
            .scan_path_universe(RevalidationMode::PinnedHead)
            .unwrap_err()
            .code,
        expected_path_error
    );
    fs::remove_file(&ignored).unwrap();
    authority
        .scan_path_universe(RevalidationMode::PinnedHead)
        .unwrap();

    // A required fixed blob remains a hard error, never a missing input or
    // an excuse to substitute bytes from HEAD, index, or the live worktree.
    let mut reader = authority.read_fixed_candidate(&candidate).unwrap();
    let candidate_blob = common::git_text(
        &root,
        &["rev-parse", &format!("{}:first.txt", candidate.as_str())],
    );
    fs::remove_file(
        root.join(".git/objects")
            .join(&candidate_blob[..2])
            .join(&candidate_blob[2..]),
    )
    .unwrap();
    assert_eq!(
        reader.read_path(&first).unwrap_err().code,
        GitAuthorityErrorCode::GitCommandFailed
    );
    assert!(
        reader.finish().is_err(),
        "failed object reads cannot finish successfully"
    );
}

#[test]
fn fixed_candidate_read_rejects_invalid_and_unmerged_index() {
    use std::{
        io::Write,
        process::{Command, Stdio},
    };

    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("repo");
    common::init_repo(&root);
    let candidate = common::head(&root);
    let authority =
        WorkspaceAuthority::bind(common::request(&root, &root, candidate.clone())).unwrap();
    let index_path = root.join(".git/index");
    let original_index = fs::read(&index_path).unwrap();
    fs::write(&index_path, b"invalid index\n").unwrap();
    assert_eq!(
        authority
            .read_fixed_candidate(&candidate)
            .err()
            .unwrap()
            .code,
        GitAuthorityErrorCode::GitCommandFailed
    );
    fs::write(&index_path, &original_index).unwrap();
    let oid = common::git_text(&root, &["rev-parse", "HEAD:tracked.txt"]);
    common::git(&root, &["update-index", "--force-remove", "tracked.txt"]);
    let mut child = Command::new("git")
        .arg("-C")
        .arg(&root)
        .args(["update-index", "--index-info"])
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("LC_ALL", "C")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(format!("100644 {oid} 1\ttracked.txt\n100644 {oid} 2\ttracked.txt\n").as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !common::git_output(&root, &["ls-files", "-u"])
            .stdout
            .is_empty()
    );
    let unmerged_index = fs::read(&index_path).unwrap();
    assert_eq!(
        authority
            .read_fixed_candidate(&candidate)
            .err()
            .unwrap()
            .code,
        GitAuthorityErrorCode::InvalidGitOutput
    );
    assert_eq!(fs::read(&index_path).unwrap(), unmerged_index);
}

#[test]
fn fixed_candidate_read_finish_rejects_head_index_and_root_drift() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("repo");
    common::init_repo(&root);
    let candidate = common::head(&root);
    let authority =
        WorkspaceAuthority::bind(common::request(&root, &root, candidate.clone())).unwrap();
    let mut reader = authority.read_fixed_candidate(&candidate).unwrap();
    reader
        .read_path(&keelume_model::RepoRelativePath::new("tracked.txt").unwrap())
        .unwrap();
    fs::write(root.join("staged.txt"), b"staged\n").unwrap();
    common::git(&root, &["add", "--", "staged.txt"]);
    assert_eq!(
        reader.finish().unwrap_err().code,
        GitAuthorityErrorCode::PathUniverseStale
    );

    let mut reader = authority.read_fixed_candidate(&candidate).unwrap();
    reader
        .read_path(&keelume_model::RepoRelativePath::new("tracked.txt").unwrap())
        .unwrap();
    let new_head = common::commit_all(&root, "new HEAD");
    assert_ne!(candidate, new_head);
    assert_eq!(
        reader.finish().unwrap_err().code,
        GitAuthorityErrorCode::PathUniverseStale
    );
    assert_eq!(
        authority
            .read_fixed_candidate(&candidate)
            .err()
            .unwrap()
            .code,
        GitAuthorityErrorCode::HeadChanged
    );

    let current = WorkspaceAuthority::bind(common::request(&root, &root, new_head)).unwrap();
    let mut reader = current.read_fixed_candidate(&candidate).unwrap();
    reader
        .read_path(&keelume_model::RepoRelativePath::new("tracked.txt").unwrap())
        .unwrap();
    fs::rename(&root, temp.path().join("old-repo")).unwrap();
    common::init_repo(&root);
    assert_eq!(
        reader.finish().unwrap_err().code,
        GitAuthorityErrorCode::RootIdentityChanged
    );
}

#[test]
fn ordinary_object_sessions_preserve_stable_replace_and_tag_peeling() {
    use keelume_model::RepoRelativePath;
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("repo");
    common::init_repo(&root);
    common::git(&root, &["config", "diff.autoRefreshIndex", "true"]);
    let candidate = common::head(&root);
    let path = RepoRelativePath::new("tracked.txt").unwrap();
    let original = common::git_text(&root, &["rev-parse", "HEAD:tracked.txt"]);
    let replacement_path = temp.path().join("replacement");
    fs::write(&replacement_path, b"replacement content\n").unwrap();
    let replacement = common::git_text(
        &root,
        &["hash-object", "-w", replacement_path.to_str().unwrap()],
    );
    common::git(
        &root,
        &["tag", "-a", "blob-tag", &replacement, "-m", "blob tag"],
    );
    let tag = common::git_text(&root, &["rev-parse", "refs/tags/blob-tag"]);
    common::git(
        &root,
        &["tag", "-a", "nested-tag", &tag, "-m", "nested tag"],
    );
    let nested = common::git_text(&root, &["rev-parse", "refs/tags/nested-tag"]);
    let index_before = fs::read(root.join(".git/index")).unwrap();
    let config_before = fs::read(root.join(".git/config")).unwrap();

    for target in [&replacement, &tag, &nested] {
        common::git(&root, &["replace", "--force", &original, target]);
        // The real legacy command is the compatibility oracle, including
        // forced cross-type replacement and Git's own nested-tag peeling.
        let legacy = common::git_output(&root, &["cat-file", "blob", &original]);
        assert!(
            legacy.status.success(),
            "{}",
            String::from_utf8_lossy(&legacy.stderr)
        );
        assert_eq!(legacy.stdout, b"replacement content\n");
        let authority =
            WorkspaceAuthority::bind(common::request(&root, &root, candidate.clone())).unwrap();
        let mut fixed = authority.read_fixed_candidate(&candidate).unwrap();
        let object = fixed.read_path(&path).unwrap().unwrap();
        assert_eq!(object.object_id, original);
        assert_eq!(object.bytes.as_deref(), Some(legacy.stdout.as_slice()));
        let group = fixed.read_paths(&[path.clone(), path.clone()]).unwrap();
        assert_eq!(group.len(), 1);
        assert_eq!(group[&path].as_ref().unwrap(), &object);
        fixed.finish().unwrap();

        let universe = authority
            .scan_path_universe(RevalidationMode::PinnedHead)
            .unwrap();
        let mut versions = authority.read_file_versions(&universe, &candidate).unwrap();
        assert_eq!(versions.read_base_path(&path).unwrap().unwrap(), object);
        assert_eq!(versions.read_head_path(&path).unwrap().unwrap(), object);
        assert_eq!(versions.read_index_path(&path).unwrap().unwrap(), object);
        let group = versions.read_paths(&[path.clone(), path.clone()]).unwrap();
        for observed in [&group[&path].base, &group[&path].head, &group[&path].index] {
            assert_eq!(observed.as_ref().unwrap(), &object);
        }
        let (renames, _) = versions.finish().unwrap();
        assert!(renames.is_empty());
        assert_eq!(fs::read(root.join(".git/index")).unwrap(), index_before);
        assert_eq!(fs::read(root.join(".git/config")).unwrap(), config_before);
    }
}
