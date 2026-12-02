use std::{ffi::OsString, fs, os::unix::fs::PermissionsExt, path::Path, process::Command};

use super::{SaveGitError, SaveRepositoryV1, capture_environment};
use crate::{ProjectLocator, WorkspaceAuthority};
use keelume_model::ProjectId;

fn git(root: &Path, args: &[&str]) {
    let result = Command::new("git")
        .arg("-C")
        .arg(root)
        .args([
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "commit.gpgSign=false",
            "-c",
            "user.name=Save fixture",
            "-c",
            "user.email=save@example.invalid",
        ])
        .args(args)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&result.stderr)
    );
}

fn setup(root: &Path) {
    fs::create_dir(root).unwrap();
    git(root, &["init", "-q", "-b", "main"]);
    git(root, &["config", "core.hooksPath", "test-hooks"]);
    fs::write(root.join("file"), b"base\n").unwrap();
    git(root, &["add", "--", "file"]);
    git(root, &["commit", "-q", "-m", "base"]);
}

fn bind(root: &Path) -> WorkspaceAuthority {
    WorkspaceAuthority::bind_current(
        ProjectLocator {
            project_id: ProjectId::new("SAVE").unwrap(),
            canonical_root: root.to_owned(),
        },
        root.to_owned(),
    )
    .unwrap()
}

fn candidate_metadata() -> keelume_model::candidate_save::SaveCommitMetadataV1 {
    use keelume_model::candidate_save::{SaveCommitIdentityV1, SaveCommitMetadataV1};
    let author = SaveCommitIdentityV1 {
        name: "Save fixture".into(),
        email: "save@example.invalid".into(),
        seconds_since_epoch: 1_700_000_000,
        utc_offset_minutes: 480,
    };
    SaveCommitMetadataV1 {
        author: author.clone(),
        committer: author,
        message: b"fixed save\n\nintent: fixture\n".to_vec(),
    }
}

// Scoped to this thread and operation, not a product-wide Git-count gate.
fn counted<T>(run: impl FnOnce() -> T) -> (T, super::AcquisitionCounts) {
    super::ACQUISITIONS.with(|slot| assert!(slot.replace(Some(Default::default())).is_none()));
    let result = run();
    let counts = super::ACQUISITIONS.with(|slot| slot.take().unwrap());
    (result, counts)
}

fn check_boundary_acquisition(counts: &super::AcquisitionCounts, boundaries: usize) {
    assert_eq!(counts.environment, boundaries, "{counts:?}");
    assert_eq!(counts.administrative_paths, boundaries, "{counts:?}");
    assert!(
        !counts
            .named_paths
            .iter()
            .any(|path| matches!(path.as_str(), "objects" | "HEAD" | "index")),
        "checked administrative paths were acquired again: {counts:?}"
    );
}

#[test]
fn cumulative_candidate_paths_remove_reverts_before_writing_objects() {
    use crate::candidate_save::{hash::hex, objects::SaveCandidateObjectsV1};
    use keelume_model::{GitCommitId, RepoRelativePath, candidate_save::SavePathContentV1};
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("repo");
    setup(&root);
    let base = bind(&root).binding().base_commit.clone();
    fs::write(root.join("file"), b"intermediate\n").unwrap();
    fs::write(root.join("keep"), b"committed work\n").unwrap();
    git(&root, &["add", "--", "file", "keep"]);
    git(&root, &["commit", "-qm", "work"]);
    fs::write(root.join("file"), b"base\n").unwrap();
    fs::write(root.join("new"), b"new work\n").unwrap();
    let authority = bind(&root);
    let repo = SaveRepositoryV1::observe(&authority).unwrap();
    let originals = repo
        .observe_originals(
            &authority,
            &[
                RepoRelativePath::new("file").unwrap(),
                RepoRelativePath::new("new").unwrap(),
            ],
        )
        .unwrap();
    let changes = originals
        .paths()
        .iter()
        .map(|p| SavePathContentV1 {
            path: p.path.clone(),
            after: p.worktree.clone(),
        })
        .collect::<Vec<_>>();
    let candidate =
        SaveCandidateObjectsV1::prepare(&originals, &changes, &candidate_metadata()).unwrap();
    let before_index = fs::read(&repo.facts().index_path).unwrap();
    let expected = repo
        .candidate_changed_paths(&originals, &base, candidate.delta())
        .unwrap();
    assert_eq!(
        expected.iter().map(|p| p.as_str()).collect::<Vec<_>>(),
        vec!["keep", "new"]
    );
    assert_eq!(fs::read(&repo.facts().index_path).unwrap(), before_index);
    let unavailable = repo.read(&["cat-file", "-e", &hex(&candidate.commit().object_id)]);
    assert!(
        unavailable.is_err(),
        "range calculation must not write candidate objects"
    );
    let tree = candidate.tree_id().to_vec();
    let delta = candidate.delta().to_vec();
    let mut metadata = candidate_metadata();
    metadata.message = b"final intent-bearing metadata\n".to_vec();
    let finalized = candidate.with_metadata(&metadata).unwrap();
    assert_eq!(finalized.tree_id(), tree);
    assert_eq!(finalized.delta(), delta);
    repo.write_candidate_objects(&finalized).unwrap();
    let fixed = GitCommitId::new(hex(&finalized.commit().object_id)).unwrap();
    let actual = repo
        .read(&[
            "diff-tree",
            "--no-commit-id",
            "--name-only",
            "-r",
            "-z",
            base.as_str(),
            fixed.as_str(),
            "--",
        ])
        .unwrap();
    assert_eq!(actual, b"keep\0new\0");
}

#[test]
fn linked_save_refuses_same_oid_branch_switch_after_own_index_lock() {
    use crate::candidate_save::{objects::SaveCandidateObjectsV1, transaction};
    use keelume_model::{RepoRelativePath, candidate_save::SavePathContentV1};
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("repo");
    setup(&root);
    let linked = dir.path().join("linked");
    git(
        &root,
        &[
            "worktree",
            "add",
            "-q",
            "-b",
            "linked",
            linked.to_str().unwrap(),
        ],
    );
    git(&linked, &["branch", "other"]);
    fs::write(linked.join("file"), b"linked save\n").unwrap();
    let authority = bind(&linked);
    let repo = SaveRepositoryV1::observe(&authority).unwrap();
    let acquired = repo
        .observe_originals(&authority, &[RepoRelativePath::new("file").unwrap()])
        .unwrap();
    let head = acquired.head();
    let index = acquired.index();
    let originals = acquired.paths();
    let changes = vec![SavePathContentV1 {
        path: originals[0].path.clone(),
        after: originals[0].worktree.clone(),
    }];
    let candidate =
        SaveCandidateObjectsV1::prepare(&acquired, &changes, &candidate_metadata()).unwrap();
    let pin = "refs/cpb/save-candidates/linked-fixture";
    let synced = repo.write_candidate_objects(&candidate).unwrap();
    repo.create_candidate_pin(pin, &candidate, &synced).unwrap();
    transaction::SWITCH_BEFORE_PREPARE
        .with(|fault| *fault.borrow_mut() = Some("refs/heads/other".into()));
    assert!(
        repo.prepare_index_ref(&head, &index, &candidate, pin, &synced)
            .is_err()
    );
    assert_eq!(repo.read_index().unwrap().raw_bytes(), index.raw_bytes());
    assert_eq!(
        repo.read(&["rev-parse", "refs/heads/other"]).unwrap(),
        repo.read(&["rev-parse", "refs/heads/linked"]).unwrap()
    );
    assert!(!Path::new(&format!("{}.lock", repo.facts().index_path)).exists());
    git(&linked, &["symbolic-ref", "HEAD", "refs/heads/linked"]);
    let mut held = repo
        .prepare_index_ref(&head, &index, &candidate, pin, &synced)
        .unwrap();
    held.install_index(&authority, &originals).unwrap();
    held.commit_ref(&authority, &originals).unwrap();
    assert_eq!(
        repo.observe_save_effects(head).unwrap().branch_oid,
        candidate.commit().object_id
    );
    assert_eq!(fs::read(root.join("file")).unwrap(), b"base\n");
}

#[test]
fn fixed_save_objects_and_locked_index_ref_preserve_unrelated_staging() {
    use crate::candidate_save::{hash::hex, objects::SaveCandidateObjectsV1};
    use keelume_model::{RepoRelativePath, candidate_save::SavePathContentV1};
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("repo");
    setup(&root);
    fs::write(root.join("unrelated"), b"base other\n").unwrap();
    std::os::unix::fs::symlink("file", root.join("link")).unwrap();
    git(&root, &["add", "--", "unrelated", "link"]);
    git(&root, &["commit", "-qm", "second"]);
    git(&root, &["branch", "other"]);
    fs::write(root.join("unrelated"), b"unrelated staged\n").unwrap();
    git(&root, &["add", "--", "unrelated"]);
    git(&root, &["update-index", "--assume-unchanged", "unrelated"]);
    git(&root, &["update-index", "--index-version=4"]);
    git(&root, &["config", "i18n.commitEncoding", "ISO-8859-1"]);
    fs::write(root.join("file"), b"saved dirty\n").unwrap();
    fs::write(root.join("new"), b"new content\n").unwrap();
    let authority = bind(&root);
    let repo = SaveRepositoryV1::observe(&authority).unwrap();
    let paths = [
        RepoRelativePath::new("file").unwrap(),
        RepoRelativePath::new("new").unwrap(),
    ];
    let acquired = repo.observe_originals(&authority, &paths).unwrap();
    let head = acquired.head();
    let index = acquired.index();
    let originals = acquired.paths();
    let changes = originals
        .iter()
        .map(|original| SavePathContentV1 {
            path: original.path.clone(),
            after: original.worktree.clone(),
        })
        .collect::<Vec<_>>();
    let candidate =
        SaveCandidateObjectsV1::prepare(&acquired, &changes, &candidate_metadata()).unwrap();
    assert_eq!(repo.read_index().unwrap().raw_bytes(), index.raw_bytes());
    assert_eq!(
        SaveCandidateObjectsV1::prepare(&acquired, &changes, &candidate_metadata())
            .unwrap()
            .commit(),
        candidate.commit()
    );
    let (synced, counts) = counted(|| repo.write_candidate_objects(&candidate).unwrap());
    // Before object writes, before sync, and after sync remain separate.
    check_boundary_acquisition(&counts, 3);
    let pin = "refs/cpb/save-candidates/direct-fixture";
    // An earlier checked environment cannot cross into the pin effect.
    git(&root, &["config", "core.eol", "lf"]);
    assert!(matches!(
        repo.create_candidate_pin(pin, &candidate, &synced),
        Err(SaveGitError::EnvironmentChanged(_))
    ));
    assert!(repo.observe_candidate_pin(pin).unwrap().is_none());
    assert_eq!(repo.read_index().unwrap().raw_bytes(), index.raw_bytes());
    git(&root, &["config", "--unset", "core.eol"]);
    let (_, counts) = counted(|| repo.create_candidate_pin(pin, &candidate, &synced).unwrap());
    check_boundary_acquisition(&counts, 1);
    repo.create_candidate_pin(pin, &candidate, &synced).unwrap();
    let mut transaction = repo
        .prepare_index_ref(&head, &index, &candidate, pin, &synced)
        .unwrap();
    let switched = Command::new("git")
        .arg("-C")
        .arg(&root)
        .args(["switch", "other"])
        .output()
        .unwrap();
    assert!(!switched.status.success());
    assert_eq!(fs::read(root.join("file")).unwrap(), b"saved dirty\n");
    transaction.install_index(&authority, &originals).unwrap();
    assert!(Path::new(&format!("{}.lock", repo.facts().index_path)).exists());
    let after = repo.read_index().unwrap();
    index.check_postimage(&after, candidate.delta()).unwrap();
    let (completion, counts) = counted(|| transaction.commit_ref(&authority, &originals).unwrap());
    // Pre-ref, settled child, pre-sync and post-sync. Completion's inner
    // observation shares its boundary; reflog sync shares that observation.
    check_boundary_acquisition(&counts, 4);
    for name in ["logs/HEAD", "logs/refs/heads/main"] {
        assert_eq!(
            counts
                .named_paths
                .iter()
                .filter(|p| p.as_str() == name)
                .count(),
            3,
            "{counts:?}"
        );
    }
    let effects = completion.observation();
    assert_eq!(effects.branch_oid, candidate.commit().object_id);
    assert!(!Path::new(&format!("{}.lock", repo.facts().index_path)).exists());
    assert_eq!(
        repo.read(&[
            "show",
            &format!("{}:file", hex(&candidate.commit().object_id))
        ])
        .unwrap(),
        b"saved dirty\n"
    );
    assert_eq!(
        repo.read(&[
            "show",
            &format!("{}:unrelated", hex(&candidate.commit().object_id))
        ])
        .unwrap(),
        b"base other\n"
    );
    assert_eq!(
        repo.read(&["show", ":unrelated"]).unwrap(),
        b"unrelated staged\n"
    );
    assert_eq!(
        repo.read(&[
            "show",
            &format!("{}:link", hex(&candidate.commit().object_id))
        ])
        .unwrap(),
        b"file"
    );
    assert!(
        effects
            .branch_reflog
            .as_ref()
            .unwrap()
            .last_record
            .windows(hex(&candidate.commit().object_id).len())
            .any(|w| w == hex(&candidate.commit().object_id).as_bytes())
    );
    assert_eq!(
        repo.observe_candidate_pin(pin).unwrap().as_ref(),
        Some(&candidate.commit().object_id)
    );
    assert!(
        !candidate
            .commit()
            .bytes
            .windows(b"encoding ".len())
            .any(|w| w == b"encoding ")
    );
    let after_authority = completion.into_authority();
    assert_eq!(
        match &after_authority.binding().head {
            keelume_model::GitHead::Branch { commit, .. } => commit.as_str(),
            _ => panic!("saved authority is detached"),
        },
        hex(&candidate.commit().object_id)
    );
    after_authority
        .revalidate(crate::RevalidationMode::PinnedHead)
        .unwrap();
    assert!(
        authority
            .revalidate(crate::RevalidationMode::PinnedHead)
            .is_err()
    );
    git(&root, &["branch", "handoff-same-oid"]);
    git(
        &root,
        &["symbolic-ref", "HEAD", "refs/heads/handoff-same-oid"],
    );
    assert!(
        after_authority
            .revalidate(crate::RevalidationMode::PinnedHead)
            .is_err()
    );
    git(&root, &["symbolic-ref", "HEAD", "refs/heads/main"]);
    git(
        &root,
        &["update-ref", "refs/heads/main", &hex(candidate.parent())],
    );
    assert!(
        after_authority
            .revalidate(crate::RevalidationMode::PinnedHead)
            .is_err()
    );
}

#[test]
fn installed_index_abort_can_resume_same_candidate_and_refuses_drift() {
    use crate::candidate_save::objects::SaveCandidateObjectsV1;
    use keelume_model::{RepoRelativePath, candidate_save::SavePathContentV1};
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("repo");
    setup(&root);
    fs::write(root.join("file"), b"saved\n").unwrap();
    let authority = bind(&root);
    let repo = SaveRepositoryV1::observe(&authority).unwrap();
    let acquired = repo
        .observe_originals(&authority, &[RepoRelativePath::new("file").unwrap()])
        .unwrap();
    let head = acquired.head();
    let index = acquired.index();
    let originals = acquired.paths();
    let changes = vec![SavePathContentV1 {
        path: originals[0].path.clone(),
        after: originals[0].worktree.clone(),
    }];
    let candidate =
        SaveCandidateObjectsV1::prepare(&acquired, &changes, &candidate_metadata()).unwrap();
    let synced = repo.write_candidate_objects(&candidate).unwrap();
    let pin = "refs/cpb/save-candidates/resume-fixture";
    repo.create_candidate_pin(pin, &candidate, &synced).unwrap();
    let mut first = repo
        .prepare_index_ref(&head, &index, &candidate, pin, &synced)
        .unwrap();
    first.install_index(&authority, &originals).unwrap();
    let partial = first.abort().unwrap();
    assert_eq!(partial.branch_oid, head.commit.object_id);
    assert_eq!(
        partial.index,
        index.project_delta(candidate.delta()).unwrap()
    );
    let mut retry = repo
        .prepare_index_ref(&head, &index, &candidate, pin, &synced)
        .unwrap();
    retry.install_index(&authority, &originals).unwrap();
    retry.commit_ref(&authority, &originals).unwrap();
    let committed_index = repo.read_index().unwrap();
    assert!(
        repo.prepare_index_ref(&head, &index, &candidate, pin, &synced)
            .is_err()
    );
    assert_eq!(
        repo.read_index().unwrap().raw_bytes(),
        committed_index.raw_bytes()
    );
    // A missing commit acknowledgement is not simulated by this normal abort
    // witness; the product failure paths receive a separate direct witness.
}

#[test]
fn save_sync_failure_and_lost_ref_ack_keep_actual_partial_effects() {
    use crate::candidate_save::{durability, objects::SaveCandidateObjectsV1, ref_session};
    use keelume_model::{RepoRelativePath, candidate_save::SavePathContentV1};
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("repo");
    setup(&root);
    fs::write(root.join("file"), b"fixed saved bytes\n").unwrap();
    let authority = bind(&root);
    let repo = SaveRepositoryV1::observe(&authority).unwrap();
    let acquired = repo
        .observe_originals(&authority, &[RepoRelativePath::new("file").unwrap()])
        .unwrap();
    let head = acquired.head();
    let index = acquired.index();
    let originals = acquired.paths();
    let changes = vec![SavePathContentV1 {
        path: originals[0].path.clone(),
        after: originals[0].worktree.clone(),
    }];
    let candidate =
        SaveCandidateObjectsV1::prepare(&acquired, &changes, &candidate_metadata()).unwrap();
    let pin = "refs/cpb/save-candidates/failure-fixture";
    let synced = repo.write_candidate_objects(&candidate).unwrap();
    repo.create_candidate_pin(pin, &candidate, &synced).unwrap();
    let mut first = repo
        .prepare_index_ref(&head, &index, &candidate, pin, &synced)
        .unwrap();
    durability::FAIL_DIRECTORY.with(|fault| {
        *fault.borrow_mut() = Some(
            Path::new(&repo.facts().index_path)
                .parent()
                .unwrap()
                .to_owned(),
        )
    });
    assert!(matches!(
        first.install_index(&authority, &originals),
        Err(SaveGitError::Durability { .. })
    ));
    assert!(first.commit_ref(&authority, &originals).is_err());
    let partial = repo.observe_save_effects(&head).unwrap();
    assert_eq!(partial.branch_oid, head.commit.object_id);
    assert_eq!(
        partial.index,
        index.project_delta(candidate.delta()).unwrap()
    );
    assert!(partial.index_lock.is_none());
    let mut retry = repo
        .prepare_index_ref(&head, &index, &candidate, pin, &synced)
        .unwrap();
    retry.install_index(&authority, &originals).unwrap();
    ref_session::LOSE_COMMIT_ACK.with(|fault| fault.set(true));
    let failure = retry.commit_ref(&authority, &originals).unwrap_err();
    assert!(
        matches!(failure,SaveGitError::CommandFailed(ref detail) if detail.contains("injected lost commit acknowledgement")),
        "{failure}"
    );
    let after = repo.observe_save_effects(&head).unwrap();
    assert_eq!(after.branch_oid, candidate.commit().object_id);
    assert!(after.index_lock.is_none());
    let before_confirmation = after.clone();
    let (recovered, counts) = counted(|| {
        repo.confirm_completed_save(&head, &index, &candidate, pin, &authority, &originals)
            .unwrap()
            .into_authority()
    });
    // Recovery has no reusable object sync evidence: observe/sync before and
    // after, then independently confirm completion before and after ref sync.
    check_boundary_acquisition(&counts, 4);
    for name in ["logs/HEAD", "logs/refs/heads/main"] {
        assert_eq!(
            counts
                .named_paths
                .iter()
                .filter(|p| p.as_str() == name)
                .count(),
            2,
            "{counts:?}"
        );
    }
    recovered
        .revalidate(crate::RevalidationMode::PinnedHead)
        .unwrap();
    assert_eq!(
        repo.observe_save_effects(&head).unwrap(),
        before_confirmation
    );
    fs::write(root.join("file"), b"external changed\n").unwrap();
    assert!(
        repo.confirm_completed_save(&head, &index, &candidate, pin, &authority, &originals)
            .is_err()
    );
    assert_eq!(fs::read(root.join("file")).unwrap(), b"external changed\n");
}

#[test]
fn actual_configuration_origins_and_linked_index_paths_are_fixed() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("repo");
    setup(&root);
    let authority = bind(&root);
    let save = SaveRepositoryV1::observe(&authority).unwrap();
    let before = fs::read(&save.facts().index_path).unwrap();
    assert_eq!(save.read_index().unwrap().raw_bytes(), before);
    assert!(
        save.facts()
            .config_with_origins
            .windows(b"test-hooks".len())
            .any(|value| value == b"test-hooks")
    );
    save.revalidate_environment().unwrap();
    git(&root, &["config", "i18n.commitEncoding", "ISO-8859-1"]);
    assert!(matches!(
        save.revalidate_environment(),
        Err(SaveGitError::EnvironmentChanged(_))
    ));
    assert_eq!(fs::read(&save.facts().index_path).unwrap(), before);
    let linked = dir.path().join("linked");
    git(
        &root,
        &[
            "worktree",
            "add",
            "-q",
            "-b",
            "side",
            linked.to_str().unwrap(),
        ],
    );
    let linked_save = SaveRepositoryV1::observe(&bind(&linked)).unwrap();
    assert_ne!(linked_save.facts().index_path, save.facts().index_path);
    assert_ne!(
        Path::new(&linked_save.facts().index_path),
        linked.join(".git/index")
    );
    assert_eq!(
        linked_save.read_index().unwrap().projection(),
        save.read_index().unwrap().projection()
    );
}

#[test]
fn executable_reference_hook_refuses_without_running_it() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("repo");
    setup(&root);
    let hooks = root.join("test-hooks");
    fs::create_dir(&hooks).unwrap();
    let hook = hooks.join("reference-transaction");
    let marker = root.join("hook-ran");
    fs::write(&hook, format!("#!/bin/sh\ntouch '{}'\n", marker.display())).unwrap();
    fs::set_permissions(&hook, fs::Permissions::from_mode(0o755)).unwrap();
    let refused = SaveRepositoryV1::observe(&bind(&root)).unwrap_err();
    assert!(
        matches!(refused, SaveGitError::UnsupportedEnvironment(ref detail) if detail == "executable reference-transaction hook"),
        "{refused}"
    );
    assert!(!marker.exists());
}

#[test]
fn redirection_refuses_and_supported_config_source_selectors_are_retained() {
    let ignored = ["GIT_EDITOR", "GIT_SEQUENCE_EDITOR", "GIT_PAGER"]
        .into_iter()
        .map(|name| (OsString::from(name), OsString::from("must-not-execute")));
    assert!(capture_environment(ignored).unwrap().is_empty());
    for key in [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_COMMON_DIR",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_CONFIG_COUNT",
    ] {
        let values = vec![(OsString::from(key), OsString::from("untrusted"))];
        assert!(matches!(
            capture_environment(values.into_iter()),
            Err(SaveGitError::UnsupportedEnvironment(_))
        ));
    }
    let values = vec![(
        OsString::from("GIT_CONFIG_GLOBAL"),
        OsString::from("/actual/config"),
    )];
    let facts = capture_environment(values.into_iter()).unwrap();
    assert_eq!(facts[0].name, "GIT_CONFIG_GLOBAL");
    assert_eq!(facts[0].value, b"/actual/config");
}

#[test]
fn complete_h_i_w_originals_are_readonly_and_never_run_clean_filters() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("repo");
    setup(&root);
    fs::write(root.join("file"), b"unstaged\n").unwrap();
    fs::write(root.join("new"), b"untracked\n").unwrap();
    let authority = bind(&root);
    let paths = [
        keelume_model::RepoRelativePath::new("file").unwrap(),
        keelume_model::RepoRelativePath::new("new").unwrap(),
    ];
    let repository = SaveRepositoryV1::observe(&authority).unwrap();
    let acquired = repository.observe_originals(&authority, &paths).unwrap();
    let index = acquired.index();
    let originals = acquired.paths();
    assert_eq!(
        originals[0].head.as_ref().unwrap().object.bytes.as_ref(),
        b"base\n"
    );
    assert_eq!(originals[0].head, originals[0].index);
    assert_eq!(
        originals[0].worktree.as_ref().unwrap().bytes.as_ref(),
        b"unstaged\n"
    );
    assert!(originals[1].head.is_none() && originals[1].index.is_none());
    assert_eq!(
        originals[1].worktree.as_ref().unwrap().bytes.as_ref(),
        b"untracked\n"
    );
    assert_eq!(
        fs::read(&repository.facts().index_path).unwrap(),
        index.raw_bytes()
    );
    repository.check_worktree(&authority, &originals).unwrap();
    let mut forged = acquired.package().clone();
    forged
        .objects
        .retain(|object| object.object_id != forged.head.commit_id);
    assert!(repository.check_original_package(forged).is_err());
    git(&root, &["add", "--", "file"]);
    let original_checked = repository.observe_originals(&authority, &paths).unwrap();
    let original = original_checked.paths();
    assert_ne!(original[0].head, original[0].index);
    assert_eq!(
        original[0].index.as_ref().unwrap().object.bytes,
        original[0].worktree.as_ref().unwrap().bytes
    );
    fs::write(root.join("file"), b"partial staging live\n").unwrap();
    assert!(repository.check_worktree(&authority, &original).is_err());
    // Acquisition retains all three versions for the owner's partial-staging
    // refusal. It must not erase or overwrite either original version.
    let partial_checked = repository.observe_originals(&authority, &paths).unwrap();
    let partial = partial_checked.paths();
    assert_eq!(
        partial[0].index.as_ref().unwrap().object.bytes.as_ref(),
        b"unstaged\n"
    );
    assert_eq!(
        partial[0].worktree.as_ref().unwrap().bytes.as_ref(),
        b"partial staging live\n"
    );
    let marker = root.join("filter-ran");
    git(
        &root,
        &[
            "config",
            "filter.external.clean",
            &format!("touch '{}'; cat", marker.display()),
        ],
    );
    fs::write(root.join(".gitattributes"), b"file filter=external\n").unwrap();
    let repository = SaveRepositoryV1::observe(&authority).unwrap();
    let index_before = fs::read(&repository.facts().index_path).unwrap();
    let observed_checked = repository.observe_originals(&authority, &paths).unwrap();
    let observed = observed_checked.paths();
    assert!(
        observed[0]
            .attributes
            .iter()
            .any(|attribute| attribute.name == "filter" && attribute.value == "external")
    );
    assert_eq!(
        observed_checked.conversions()[0].required,
        vec![keelume_model::candidate_save::SaveConversionV1::ExternalFilter]
    );
    assert!(observed_checked.conversions()[1].required.is_empty());
    assert!(!marker.exists());
    assert_eq!(
        fs::read(&repository.facts().index_path).unwrap(),
        index_before
    );
}

#[test]
fn path_copy_package_shares_content_and_preserves_opaque_trees() {
    use crate::candidate_save::{effects, hash::hex, objects::SaveCandidateObjectsV1};
    use keelume_model::{
        RepoRelativePath,
        candidate_save::{SaveObjectKindV1, SavePathContentV1},
    };
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("repo");
    setup(&root);
    for name in ["left", "right", "untouched"] {
        fs::create_dir(root.join(name)).unwrap();
    }
    fs::write(root.join("left/a"), b"shared base\n").unwrap();
    fs::write(root.join("right/b"), b"shared base\n").unwrap();
    fs::set_permissions(root.join("right/b"), fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(root.join("untouched/file"), b"unaffected\n").unwrap();
    git(&root, &["add", "."]);
    git(&root, &["commit", "-qm", "trees"]);
    // An empty tree is representable in Git even though the index omits it.
    let run = |args: &[&str], input: &[u8]| {
        let mut c = Command::new("git");
        c.arg("-C")
            .arg(&root)
            .args([
                "-c",
                "user.name=Fixture",
                "-c",
                "user.email=f@example.invalid",
            ])
            .args(args);
        effects::input_output(c, input).unwrap()
    };
    let empty = String::from_utf8(run(&["mktree"], b"")).unwrap();
    let mut entries = run(&["ls-tree", "HEAD"], b"");
    entries.extend_from_slice(format!("040000 tree {}\tempty\n", empty.trim()).as_bytes());
    let tree = String::from_utf8(run(&["mktree"], &entries)).unwrap();
    let commit = String::from_utf8(run(
        &["commit-tree", tree.trim(), "-p", "HEAD", "-m", "empty tree"],
        b"",
    ))
    .unwrap();
    git(&root, &["update-ref", "refs/heads/main", commit.trim()]);
    fs::write(root.join("left/a"), b"shared saved\n").unwrap();
    fs::write(root.join("right/b"), b"shared saved\n").unwrap();
    let authority = bind(&root);
    let repo = SaveRepositoryV1::observe(&authority).unwrap();
    let paths = [
        RepoRelativePath::new("left/a").unwrap(),
        RepoRelativePath::new("right/b").unwrap(),
    ];
    let originals = repo.observe_originals(&authority, &paths).unwrap();
    let package = originals.package();
    let wire = serde_json::to_value(package).unwrap();
    assert_eq!(
        keelume_model::candidate_save::SaveOriginalPackageV1::from_value(&wire).unwrap(),
        *package
    );
    let mut omitted = wire.clone();
    omitted["paths"][0]
        .as_object_mut()
        .unwrap()
        .remove("worktree");
    assert!(keelume_model::candidate_save::SaveOriginalPackageV1::from_value(&omitted).is_err());
    let mut noncanonical = wire.clone();
    noncanonical["raw_index"] = serde_json::json!("Zg");
    assert!(
        keelume_model::candidate_save::SaveOriginalPackageV1::from_value(&noncanonical).is_err()
    );
    assert!(wire["raw_index"].is_string());
    assert!(
        wire["objects"]
            .as_array()
            .unwrap()
            .iter()
            .all(|o| o["bytes"].is_string() && o["object_id"].is_string())
    );
    assert_eq!(
        package.paths[0].head.as_ref().unwrap().object_id,
        package.paths[1].head.as_ref().unwrap().object_id
    );
    assert_ne!(
        package.paths[0].head.as_ref().unwrap().mode,
        package.paths[1].head.as_ref().unwrap().mode
    );
    assert_eq!(
        package
            .objects
            .iter()
            .filter(|o| o.kind == SaveObjectKindV1::Blob)
            .count(),
        2
    );
    let old_left = originals.paths()[0].head.as_ref().unwrap();
    let old_right = originals.paths()[1].head.as_ref().unwrap();
    assert!(std::ptr::eq(
        old_left.object.bytes.as_ptr(),
        old_right.object.bytes.as_ptr()
    ));
    let checked = repo.check_original_package(package.clone()).unwrap();
    let changes = checked
        .paths()
        .iter()
        .map(|p| SavePathContentV1 {
            path: p.path.clone(),
            after: p.worktree.clone(),
        })
        .collect::<Vec<_>>();
    let candidate =
        SaveCandidateObjectsV1::prepare(&checked, &changes, &candidate_metadata()).unwrap();
    // Root and the two changed ancestors only; empty/untouched never loaded.
    assert_eq!(originals.head().tree_objects.len(), 3);
    assert_eq!(
        candidate
            .objects()
            .iter()
            .filter(|o| o.kind == SaveObjectKindV1::Tree)
            .count(),
        3
    );
    let synced = repo.write_candidate_objects(&candidate).unwrap();
    let old = run(&["ls-tree", "HEAD", "empty", "untouched"], b"");
    let new = run(
        &["ls-tree", &hex(candidate.tree_id()), "empty", "untouched"],
        b"",
    );
    assert_eq!(old, new);
    let mut corrupt = package.clone();
    corrupt.objects[0].bytes = b"damaged".to_vec().into();
    assert!(repo.check_original_package(corrupt).is_err());
    let mut wrong_role = package.clone();
    wrong_role.paths[0].head = None;
    assert!(repo.check_original_package(wrong_role).is_err());
    // Changed backing cannot reuse the prior synchronization result.
    let object_path =
        std::path::PathBuf::from(repo.git_path("objects").unwrap()).join("unrelated-observation");
    fs::write(&object_path, b"new backing activity").unwrap();
    assert!(
        repo.create_candidate_pin(
            "refs/cpb/save-candidates/changed-backing",
            &candidate,
            &synced
        )
        .is_err()
    );
}

#[test]
fn batch_object_framing_rejects_missing_type_size_and_hash() {
    use crate::candidate_save::{
        batch::decode_response,
        hash::{hex, object_id},
    };
    use keelume_model::candidate_save::{SaveObjectFormatV1, SaveObjectKindV1};
    let format = SaveObjectFormatV1::Sha1;
    let kind = SaveObjectKindV1::Blob;
    let oid = object_id(format, kind, b"fixed");
    let name = hex(&oid);
    let parse =
        |bytes: Vec<u8>| decode_response(&mut std::io::Cursor::new(bytes), format, kind, &oid);
    assert!(parse(format!("{name} blob 5\nfixed\n").into_bytes()).is_ok());
    for response in [
        format!("{name} missing\n"),
        format!("{name} tree 5\nfixed\n"),
        format!("{name} blob 6\nfixed"),
        format!("{name} blob 5\nwrong\n"),
        format!("{name} blob 05\nfixed\n"),
    ] {
        assert!(parse(response.into_bytes()).is_err());
    }
}

#[test]
fn save_workset_refuses_new_filter_before_running_conversion() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("repo");
    setup(&root);
    fs::write(root.join(".gitattributes"), b"file filter=late\n").unwrap();
    fs::write(root.join("file"), b"dirty before observation\n").unwrap();
    let authority = bind(&root);
    let repository = SaveRepositoryV1::observe(&authority).unwrap();
    assert!(
        repository
            .tracked_changes()
            .unwrap()
            .iter()
            .any(|p| p.as_str() == "file")
    );
    let marker = dir.path().join("executed");
    let program = dir.path().join("filter");
    fs::write(
        &program,
        format!("#!/bin/sh\nprintf executed > '{}'\ncat\n", marker.display()),
    )
    .unwrap();
    fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).unwrap();
    git(
        &root,
        &["config", "filter.late.clean", program.to_str().unwrap()],
    );
    let refused = repository.tracked_changes().unwrap_err();
    assert!(
        refused.to_string().contains("save_environment_changed"),
        "{refused}"
    );
    assert!(!marker.exists());
    assert_eq!(
        fs::read(root.join("file")).unwrap(),
        b"dirty before observation\n"
    );
}

fn scripted_batch(script: &str, pid_path: &Path) -> crate::git::CatFileBatch {
    let mut command = Command::new("sh");
    command
        .arg("-c")
        .arg(format!("printf '%s\\n' \"$$\" > \"$1\"; {script}"))
        .arg("cat-file-fixture")
        .arg(pid_path);
    crate::git::CatFileBatch::open(command).unwrap()
}

fn assert_batch_child_reaped(pid_path: &Path) {
    let pid = fs::read_to_string(pid_path)
        .unwrap()
        .trim()
        .parse::<i32>()
        .unwrap();
    let mut status = 0;
    // This specific child belongs to the transport; ECHILD proves it was
    // already waited for, rather than merely killed and left as a zombie.
    assert_eq!(
        unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) },
        -1
    );
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::ECHILD)
    );
}

#[test]
fn shared_cat_file_session_reads_exact_responses_without_caching() {
    let dir = tempfile::tempdir().unwrap();
    let pid = dir.path().join("pid");
    let mut batch = scripted_batch(
        r#"read first
printf '%s blob 3\none\n' "$first"
read second
printf '%s tree 3\ntwo\n' "$second"
read third
test "$third" = "$first" || exit 91
printf '%s blob 5\nthree\n' "$third"
if read extra; then exit 92; fi"#,
        &pid,
    );
    let first = "a".repeat(40);
    let second = "b".repeat(40);
    assert_eq!(batch.read(&first, &["blob"]).unwrap().bytes, b"one");
    assert_eq!(batch.read(&second, &["tree"]).unwrap().bytes, b"two");
    assert_eq!(batch.read(&first, &["blob"]).unwrap().bytes, b"three");
    batch.finish().unwrap();
    assert_batch_child_reaped(&pid);
}

#[test]
fn shared_cat_file_errors_poison_and_reap_before_more_stdout() {
    use crate::git::CatFileError;
    let dir = tempfile::tempdir().unwrap();
    // The error is known before the writer can finish. Waiting first would
    // deadlock on the deliberately continuing stdout stream.
    for (index, response) in [
        r#"printf '%s missing\n' "$oid""#,
        r#"printf '%s tree 5\n' "$oid""#,
        r#"printf '%s blob 05\n' "$oid""#,
        r#"printf '%s blob 1\nx!' "$oid""#,
        r#"printf 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb blob 1\n' "#,
        r#"printf 'malformed\n' "#,
    ]
    .into_iter()
    .enumerate()
    {
        let pid = dir.path().join(format!("pid-{index}"));
        let mut batch = scripted_batch(
            &format!("read oid; {response}; while :; do printf 'unsolicited stdout'; done"),
            &pid,
        );
        let error = batch.read(&"a".repeat(40), &["blob"]).unwrap_err();
        match index {
            0 => assert!(matches!(error, CatFileError::Missing)),
            1 => assert!(matches!(error, CatFileError::UnexpectedType)),
            _ => assert!(matches!(error, CatFileError::Invalid(_))),
        }
        assert_batch_child_reaped(&pid);
        assert!(batch.read(&"a".repeat(40), &["blob"]).is_err());
        assert!(batch.finish().is_err());
    }
    let pid = dir.path().join("truncated");
    let mut batch = scripted_batch(r#"read oid; printf '%s blob 5\nshort' "$oid""#, &pid);
    assert!(batch.read(&"a".repeat(40), &["blob"]).is_err());
    assert_batch_child_reaped(&pid);
    assert!(batch.finish().is_err());
}

#[test]
fn shared_cat_file_finish_and_drop_close_children_and_drain_stderr() {
    let dir = tempfile::tempdir().unwrap();
    let oid = "a".repeat(40);
    let pid = dir.path().join("extra");
    let mut batch = scripted_batch(
        r#"read oid
printf '%s blob 1\nx\n' "$oid"
if read extra; then exit 92; fi
while :; do printf 'extra stdout'; done"#,
        &pid,
    );
    assert_eq!(batch.read(&oid, &["blob"]).unwrap().bytes, b"x");
    assert!(batch.finish().is_err());
    assert_batch_child_reaped(&pid);

    let pid = dir.path().join("failed");
    let mut batch = scripted_batch(
        r#"read oid
i=0
while test "$i" -lt 1024; do printf 'diagnostic stderr data\n' >&2; i=$((i + 1)); done
printf '%s blob 1\nx\n' "$oid"
if read extra; then exit 92; fi
exit 7"#,
        &pid,
    );
    assert_eq!(batch.read(&oid, &["blob"]).unwrap().bytes, b"x");
    let error = batch.finish().unwrap_err();
    let crate::git::CatFileError::CommandFailed(detail) = error else {
        panic!("expected child failure");
    };
    assert!(detail.contains("Some(7)"));
    assert!(detail.len() < 8300, "stderr retained more than 8 KiB");
    assert_batch_child_reaped(&pid);

    let pid = dir.path().join("dropped");
    let mut batch = scripted_batch(
        r#"read oid; printf '%s blob 1\nx\n' "$oid"; read next"#,
        &pid,
    );
    batch.read(&oid, &["blob"]).unwrap();
    drop(batch);
    assert_batch_child_reaped(&pid);
}

#[test]
fn save_object_batch_keeps_its_cache_and_rejects_replacement_checksum() {
    use crate::candidate_save::{
        batch::ObjectBatch,
        hash::{hex, object_id},
    };
    use keelume_model::candidate_save::SaveObjectKindV1;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("repo");
    setup(&root);
    let authority = bind(&root);
    let repo = SaveRepositoryV1::observe(&authority).unwrap();
    let format = repo.facts().object_format;
    let oid = object_id(format, SaveObjectKindV1::Blob, b"base\n");
    let mut batch = ObjectBatch::open(&repo).unwrap();
    let first = batch.read(SaveObjectKindV1::Blob, &oid).unwrap();
    let second = batch.read(SaveObjectKindV1::Blob, &oid).unwrap();
    assert!(std::ptr::eq(first.bytes.as_ptr(), second.bytes.as_ptr()));
    batch.finish().unwrap();

    let replacement = dir.path().join("replacement");
    fs::write(&replacement, b"replacement\n").unwrap();
    git(&root, &["hash-object", "-w", replacement.to_str().unwrap()]);
    let replaced = object_id(format, SaveObjectKindV1::Blob, b"replacement\n");
    git(&root, &["replace", &hex(&oid), &hex(&replaced)]);
    let mut batch = ObjectBatch::open(&repo).unwrap();
    assert!(matches!(
        batch.read(SaveObjectKindV1::Blob, &oid),
        Err(SaveGitError::InvalidObjects(_))
    ));
    assert!(batch.finish().is_err());
}

#[test]
fn ordinary_cat_file_incomplete_fatal_responses_remain_command_failures() {
    use crate::GitAuthorityErrorCode;
    let dir = tempfile::tempdir().unwrap();
    for (index, script) in [
        r#"read oid; printf 'fatal before header\n' >&2; exit 7"#,
        r#"read oid; printf '%s blob 9\npart' "$oid"; printf 'fatal in body\n' >&2; exit 7"#,
    ]
    .into_iter()
    .enumerate()
    {
        let pid = dir.path().join(format!("fatal-{index}"));
        let mut batch = scripted_batch(script, &pid);
        let error = batch
            .read(&"a".repeat(40), &["blob"])
            .unwrap_err()
            .into_read_authority(dir.path());
        assert_eq!(error.code, GitAuthorityErrorCode::GitCommandFailed);
        assert!(
            error
                .detail
                .contains("original child exit cause is unknown")
        );
        assert!(!error.detail.contains("exited"));
        assert_batch_child_reaped(&pid);
        assert!(batch.finish().is_err());
    }
}

#[test]
fn save_discovery_does_not_fetch_a_promised_commit() {
    // The only remote names a disposable local Git repository. A missing but
    // obtainable commit exercises HEAD peeling in the first workspace bind.
    let area = tempfile::tempdir().unwrap();
    let source = area.path().join("source");
    let local = area.path().join("local");
    setup(&source);
    fs::create_dir(&local).unwrap();
    git(&local, &["init", "-q", "-b", "main"]);
    git(
        &local,
        &["config", "remote.fixture.url", source.to_str().unwrap()],
    );
    git(&local, &["config", "remote.fixture.promisor", "true"]);
    git(
        &local,
        &["config", "remote.fixture.partialclonefilter", "blob:none"],
    );
    let head = Command::new("git")
        .arg("-C")
        .arg(&source)
        .args(["rev-parse", "HEAD"])
        .output()
        .unwrap();
    assert!(head.status.success());
    fs::write(local.join(".git/refs/heads/main"), &head.stdout).unwrap();

    let binding = SaveRepositoryV1::bind_workspace(
        ProjectLocator {
            project_id: ProjectId::new("P").unwrap(),
            canonical_root: local.clone(),
        },
        local.clone(),
    );
    assert!(matches!(
        binding,
        Err(SaveGitError::UnsupportedEnvironment(_))
    ));
    let mut cmd = Command::new("git");
    crate::git::offline(&mut cmd);
    let out = cmd
        .arg("-C")
        .arg(&local)
        .args(["rev-parse", "--verify", "HEAD^{commit}"])
        .env("GIT_TRACE2_EVENT", "2")
        .output()
        .unwrap();
    assert!(!out.status.success());
    // Trace stays in memory. Read only event type and child verb and never
    // serialize or print a trace row, configuration value, or endpoint.
    let mut traced_git = false;
    let mut external_action = false;
    for line in out.stderr.split(|&b| b == b'\n') {
        if let Ok(row) = serde_json::from_slice::<serde_json::Value>(line) {
            traced_git |= row["event"] == "start";
            if row["event"] == "child_start" {
                external_action |= row["argv"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(serde_json::Value::as_str)
                    .any(|arg| arg == "fetch" || arg.contains("credential-"));
            }
        }
    }
    assert!(traced_git);
    assert!(!external_action);
    let object_dir = local.join(".git/objects");
    assert!(
        fs::read_dir(object_dir.join("pack"))
            .unwrap()
            .next()
            .is_none()
    );
    let oid = std::str::from_utf8(&head.stdout).unwrap().trim();
    assert!(!object_dir.join(&oid[..2]).join(&oid[2..]).exists());
}
