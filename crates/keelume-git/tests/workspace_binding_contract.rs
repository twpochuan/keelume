mod common;

use std::fs;

use keelume_git::{
    CanonicalAuthority, GitAuthorityErrorCode, PhysicalRoots, RevalidationMode, WorkspaceAuthority,
};
use keelume_model::{GitCommitId, GitHead};

#[test]
fn material_reserved_name_case_observes_parents_and_revalidates_identity() {
    use keelume_git::{observe_keelume_namespace_case, observe_reserved_name_case};
    use keelume_model::RepoRelativePath;
    use keelume_model::materials::{MaterialGitReadV1, MaterialReservedNameCaseV1 as Case};
    use std::os::unix::fs::{MetadataExt, symlink};

    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("repo");
    common::init_repo(&root);
    let path = |text| RepoRelativePath::new(text).unwrap();
    let absent_root = root.join("never-created");
    for ordinary in [
        "notes/note-◇.md",
        "notes/.gitignore",
        "notes/.GITIGNORE/child",
        "notes/.keelume/input",
    ] {
        let observed = observe_reserved_name_case(&absent_root, &path(ordinary)).unwrap();
        assert_eq!(observed.fact(), Case::NotRequired);
        observed.revalidate().unwrap();
    }
    let plain_namespace =
        observe_keelume_namespace_case(&absent_root, &path("ordinary/output")).unwrap();
    assert_eq!(plain_namespace.fact(), Case::NotRequired);
    plain_namespace.revalidate().unwrap();
    assert!(!absent_root.exists());

    let drafts = root.join(".keelume/materials/drafts");
    fs::create_dir_all(&drafts).unwrap();
    fs::write(drafts.join("VolumeCaseWitness"), b"case witness").unwrap();
    let original = fs::symlink_metadata(drafts.join("VolumeCaseWitness")).unwrap();
    let actual_insensitive = fs::symlink_metadata(drafts.join("volumecasewitness"))
        .ok()
        .is_some_and(|alias| alias.dev() == original.dev() && alias.ino() == original.ino());
    let missing = path(".keelume/materials/drafts/new/sub/.GITIGNORE");
    let observed = observe_reserved_name_case(&root, &missing).unwrap();
    assert_ne!(observed.fact(), Case::NotRequired);
    if observed.fact() != Case::Unknown {
        assert_eq!(
            observed.fact(),
            if actual_insensitive {
                Case::Insensitive
            } else {
                Case::Sensitive
            }
        );
    }
    #[cfg(not(target_os = "macos"))]
    assert_eq!(observed.fact(), Case::Unknown);
    observed.revalidate().unwrap();
    let roots = PhysicalRoots::observe(&root, &root).unwrap();
    let material = roots
        .observe_material_paths(&[MaterialGitReadV1::Path {
            path: missing.clone(),
        }])
        .unwrap();
    assert_eq!(material.facts()[0].reserved_name_case, observed.fact());
    assert!(!root.join(missing.as_str()).exists());
    fs::create_dir_all(drafts.join("new/sub")).unwrap();
    observed.revalidate().unwrap();
    material.revalidate(&roots).unwrap();

    let bound = observe_reserved_name_case(&root, &missing).unwrap();
    fs::rename(drafts.join("new"), drafts.join("previous-new")).unwrap();
    fs::create_dir_all(drafts.join("new/sub")).unwrap();
    assert_eq!(
        bound.revalidate().unwrap_err().code,
        GitAuthorityErrorCode::PathUniverseStale
    );
    let link = drafts.join("link");
    symlink(drafts.join("new"), &link).unwrap();
    assert!(
        observe_reserved_name_case(
            &root,
            &path(".keelume/materials/drafts/link/sub/.GITIGNORE")
        )
        .is_err()
    );

    // The raw namespace variant uses the same physical capability and guards.
    let namespace = observe_keelume_namespace_case(&root, &path(".KEELUME/raw")).unwrap();
    let root_case = observe_reserved_name_case(&root, &path(".GITIGNORE")).unwrap();
    assert_eq!(namespace.fact(), root_case.fact());
    namespace.revalidate().unwrap();
    assert!(!root.join(".keelume/raw").exists());

    let unicode_name = ".Keelume";
    let namespace_identity = fs::symlink_metadata(root.join(".keelume")).unwrap();
    let actual_alias = fs::symlink_metadata(root.join(unicode_name))
        .ok()
        .is_some_and(|value| {
            value.dev() == namespace_identity.dev() && value.ino() == namespace_identity.ino()
        });
    let unicode = observe_keelume_namespace_case(&root, &path(".Keelume/raw")).unwrap();
    assert_eq!(unicode.aliases_keelume_namespace(), actual_alias);
    assert_eq!(unicode.fact(), Case::NotRequired);
    let ordinary_unicode = observe_keelume_namespace_case(&root, &path(".note-◇")).unwrap();
    assert_eq!(ordinary_unicode.fact(), Case::NotRequired);
    assert!(!ordinary_unicode.aliases_keelume_namespace());
    ordinary_unicode.revalidate().unwrap();
    assert!(!root.join(".note-◇").exists());
    unicode.revalidate().unwrap();
}

#[test]
fn material_git_reads_are_exact_before_genesis_and_detect_index_changes() {
    use keelume_model::RepoRelativePath;
    use keelume_model::materials::{MaterialGitReadV1, MaterialHeadNameV1};

    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("unborn");
    fs::create_dir(&root).unwrap();
    common::git(&root, &["init", "-q", "-b", "main"]);
    let path = RepoRelativePath::new(".keelume/materials/drafts/note-◇[*?].md").unwrap();
    fs::create_dir_all(root.join(".keelume/materials/drafts")).unwrap();
    fs::write(root.join(".gitignore"), b".keelume/materials/drafts/\n").unwrap();
    fs::write(root.join(path.as_str()), b"ignored draft\n").unwrap();
    let roots = PhysicalRoots::observe(&root, &root).unwrap();
    let request = MaterialGitReadV1::Path { path: path.clone() };
    let absent_index = roots.observe_material_paths(&[request.clone()]).unwrap();
    assert_eq!(absent_index.facts()[0].index_mode, None);
    assert!(matches!(
        absent_index.facts()[0].head_name,
        MaterialHeadNameV1::NotRequested
    ));
    absent_index.revalidate(&roots).unwrap();
    assert!(!root.join(".git/index").exists());

    // These records would match an unescaped glob or a recursive ancestor
    // query. The unrelated control-bearing filename must never reach parsing.
    let wildcard_peer = ".keelume/materials/drafts/note-◇*.md";
    let unrelated = ".keelume/materials/drafts/unrelated\n.md";
    fs::write(root.join(wildcard_peer), b"peer\n").unwrap();
    fs::write(root.join(unrelated), b"unrelated\n").unwrap();
    common::git(
        &root,
        &[
            "--literal-pathspecs",
            "add",
            "-f",
            "--",
            wildcard_peer,
            unrelated,
        ],
    );
    assert_eq!(
        absent_index.revalidate(&roots).unwrap_err().code,
        GitAuthorityErrorCode::PathUniverseStale
    );
    let exact = roots.observe_material_paths(&[request.clone()]).unwrap();
    assert_eq!(exact.facts()[0].index_mode, None);
    common::git(
        &root,
        &["--literal-pathspecs", "add", "-f", "--", path.as_str()],
    );
    assert_eq!(
        exact.revalidate(&roots).unwrap_err().code,
        GitAuthorityErrorCode::PathUniverseStale
    );
    let added = roots.observe_material_paths(&[request]).unwrap();
    assert_eq!(added.facts()[0].index_mode, Some(0o100644));
    assert_eq!(added.facts()[0].path, path);
    assert_eq!(
        added.facts()[0].root_identity,
        roots.canonical_root_identity()
    );
    assert_eq!(
        fs::read(root.join(path.as_str())).unwrap(),
        b"ignored draft\n"
    );
}

#[test]
fn material_git_reads_protect_gitlink_nested_and_spelling_boundaries() {
    use keelume_model::RepoRelativePath;
    use keelume_model::materials::MaterialGitReadV1;
    use std::os::unix::fs::{MetadataExt, symlink};

    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("repo");
    common::init_repo(&root);
    fs::create_dir_all(root.join(".keelume/materials/drafts")).unwrap();
    let roots = PhysicalRoots::observe(&root, &root).unwrap();
    let gitlink = RepoRelativePath::new(".keelume/materials/drafts/sub").unwrap();
    let below = RepoRelativePath::new(".keelume/materials/drafts/sub/note.md").unwrap();
    let commit = common::head(&root);
    common::git(
        &root,
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            "160000",
            commit.as_str(),
            gitlink.as_str(),
        ],
    );
    let requests = [
        MaterialGitReadV1::Path {
            path: gitlink.clone(),
        },
        MaterialGitReadV1::Path {
            path: below.clone(),
        },
    ];
    let uninitialized = roots.observe_material_paths(&requests).unwrap();
    for facts in uninitialized.facts() {
        assert_eq!(facts.gitlink_ancestor.as_ref(), Some(&gitlink));
    }
    assert!(!root.join(gitlink.as_str()).exists());
    fs::create_dir(root.join(gitlink.as_str())).unwrap();
    fs::write(
        root.join(gitlink.as_str()).join(".git"),
        b"gitdir: absent\n",
    )
    .unwrap();
    let marked = roots.observe_material_paths(&requests).unwrap();
    assert_eq!(marked.facts()[1].gitlink_ancestor.as_ref(), Some(&gitlink));

    let nested = root.join(".keelume/materials/drafts/nested");
    fs::create_dir(&nested).unwrap();
    let nested_request = MaterialGitReadV1::Path {
        path: RepoRelativePath::new(".keelume/materials/drafts/nested/note.md").unwrap(),
    };
    let before_marker = roots
        .observe_material_paths(&[nested_request.clone()])
        .unwrap();
    fs::write(nested.join(".git"), b"unrecognized marker\n").unwrap();
    assert_eq!(
        before_marker.revalidate(&roots).unwrap_err().code,
        GitAuthorityErrorCode::NestedRepositoryBoundary
    );
    assert_eq!(
        roots
            .observe_material_paths(&[nested_request])
            .unwrap_err()
            .code,
        GitAuthorityErrorCode::NestedRepositoryBoundary
    );
    symlink(&nested, root.join(".keelume/materials/drafts/link")).unwrap();
    let link_request = MaterialGitReadV1::Path {
        path: RepoRelativePath::new(".keelume/materials/drafts/link/note.md").unwrap(),
    };
    assert_eq!(
        roots
            .observe_material_paths(&[link_request])
            .unwrap_err()
            .code,
        GitAuthorityErrorCode::SymlinkBoundary
    );

    let indexed_ancestor = ".keelume/materials/drafts/blocked";
    fs::write(root.join(indexed_ancestor), b"tracked ancestor\n").unwrap();
    common::git(&root, &["add", "--", indexed_ancestor]);
    fs::remove_file(root.join(indexed_ancestor)).unwrap();
    let blocked = MaterialGitReadV1::Path {
        path: RepoRelativePath::new(format!("{indexed_ancestor}/note.md")).unwrap(),
    };
    assert_eq!(
        roots.observe_material_paths(&[blocked]).unwrap_err().code,
        GitAuthorityErrorCode::UnknownPath
    );

    let uppercase = ".keelume/materials/drafts/Case.md";
    fs::write(root.join(uppercase), b"tracked spelling\n").unwrap();
    common::git(&root, &["add", "--", uppercase]);
    fs::remove_file(root.join(uppercase)).unwrap();
    let case_request = MaterialGitReadV1::Path {
        path: RepoRelativePath::new(".keelume/materials/drafts/case.md").unwrap(),
    };
    assert_eq!(
        roots
            .observe_material_paths(&[case_request])
            .unwrap_err()
            .code,
        GitAuthorityErrorCode::CaseCollision
    );

    // The filesystem decides whether these names identify the same target.
    // Ordinary Unicode names remain valid on either filesystem behavior.
    let mut missing_aliases = Vec::new();
    for (actual, alias, remove_parent) in [
        ("Ä-note.md", "ä-note.md", false),
        ("Äö-note.md", "äö-note.md", false),
        ("Docs/Äö-ancestor.md", "docs/äö-ancestor.md", true),
        ("é-note.md", "e\u{301}-note.md", false),
    ] {
        let actual = format!(".keelume/materials/drafts/{actual}");
        let alias = format!(".keelume/materials/drafts/{alias}");
        fs::create_dir_all(root.join(&actual).parent().unwrap()).unwrap();
        fs::write(root.join(&actual), b"unicode target\n").unwrap();
        common::git(&root, &["--literal-pathspecs", "add", "--", &actual]);
        let own = MaterialGitReadV1::Path {
            path: RepoRelativePath::new(actual.clone()).unwrap(),
        };
        assert_eq!(
            roots.observe_material_paths(&[own]).unwrap().facts()[0].index_mode,
            Some(0o100644)
        );
        let actual_metadata = fs::symlink_metadata(root.join(&actual)).unwrap();
        let aliased = fs::symlink_metadata(root.join(&alias))
            .ok()
            .is_some_and(|metadata| {
                metadata.dev() == actual_metadata.dev() && metadata.ino() == actual_metadata.ino()
            });
        let request = MaterialGitReadV1::Path {
            path: RepoRelativePath::new(alias.clone()).unwrap(),
        };
        let result = roots.observe_material_paths(&[request.clone()]);
        if aliased {
            match result {
                Ok(read) => assert_eq!(read.facts()[0].index_mode, Some(0o100644)),
                Err(error) => assert_eq!(error.code, GitAuthorityErrorCode::CaseCollision),
            }
            fs::remove_file(root.join(&actual)).unwrap();
            if remove_parent {
                fs::remove_dir(root.join(&actual).parent().unwrap()).unwrap();
            }
            if let Ok(read) = roots.observe_material_paths(&[request]) {
                if read.facts()[0].index_mode.is_none() {
                    missing_aliases.push((actual, alias));
                }
            }
        } else {
            assert_eq!(result.unwrap().facts()[0].index_mode, None);
        }
    }
    let distinct = MaterialGitReadV1::Path {
        path: RepoRelativePath::new(".keelume/materials/drafts/another-note-◇.md").unwrap(),
    };
    assert_eq!(
        roots.observe_material_paths(&[distinct]).unwrap().facts()[0].index_mode,
        None
    );
    assert!(
        missing_aliases.is_empty(),
        "same-target Unicode aliases became untracked after worktree removal: {missing_aliases:?}"
    );
}

#[test]
fn material_report_names_distinguish_committed_unborn_and_invalid_head() {
    use keelume_model::RepoRelativePath;
    use keelume_model::materials::{MaterialGitReadV1, MaterialHeadNameV1};
    use std::os::unix::fs::MetadataExt;

    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("repo");
    common::init_repo(&root);
    let roots = PhysicalRoots::observe(&root, &root).unwrap();
    let report = RepoRelativePath::new(".keelume/materials/reports/report-1.md").unwrap();
    let missing = RepoRelativePath::new(".keelume/materials/reports/report-2.md").unwrap();
    fs::create_dir_all(root.join(".keelume/materials/reports")).unwrap();
    fs::write(root.join(report.as_str()), b"published report\n").unwrap();
    let ascii_alias = RepoRelativePath::new(".keelume/materials/reports/report-1.MD").unwrap();
    let original = fs::symlink_metadata(root.join(report.as_str())).unwrap();
    let ascii_same_target = fs::symlink_metadata(root.join(ascii_alias.as_str()))
        .ok()
        .is_some_and(|value| value.dev() == original.dev() && value.ino() == original.ino());
    let nested_report = RepoRelativePath::new(".keelume/materials/reports/archive/v1.md").unwrap();
    let nested_alias = RepoRelativePath::new(".keelume/materials/reports/archive/V1.md").unwrap();
    fs::create_dir(root.join(".keelume/materials/reports/archive")).unwrap();
    fs::write(root.join(nested_report.as_str()), b"archived report\n").unwrap();
    let nested_original = fs::symlink_metadata(root.join(nested_report.as_str())).unwrap();
    let nested_same_target = fs::symlink_metadata(root.join(nested_alias.as_str()))
        .ok()
        .is_some_and(|value| {
            value.dev() == nested_original.dev() && value.ino() == nested_original.ino()
        });
    let candidate = common::commit_all(&root, "save report");
    common::git(
        &root,
        &[
            "rm",
            "--cached",
            "--",
            report.as_str(),
            nested_report.as_str(),
        ],
    );
    fs::remove_file(root.join(report.as_str())).unwrap();
    fs::remove_file(root.join(nested_report.as_str())).unwrap();
    fs::remove_dir(root.join(".keelume/materials/reports/archive")).unwrap();
    let ascii_request = MaterialGitReadV1::ReportName { path: ascii_alias };
    let ascii_read = roots.observe_material_paths(&[ascii_request.clone()]);
    if ascii_same_target {
        assert_eq!(
            ascii_read.unwrap_err().code,
            GitAuthorityErrorCode::CaseCollision
        );
    } else {
        assert!(matches!(
            ascii_read.unwrap().facts()[0].head_name,
            MaterialHeadNameV1::Absent { .. }
        ));
    }
    // One public batch needs both parents' direct names. The root request must
    // not hide an absent alias beneath archive after index/worktree removal.
    let batch_requests = [
        MaterialGitReadV1::ReportName {
            path: missing.clone(),
        },
        MaterialGitReadV1::ReportName { path: nested_alias },
    ];
    let batch_read = roots.observe_material_paths(&batch_requests);
    if nested_same_target {
        assert_eq!(
            batch_read.unwrap_err().code,
            GitAuthorityErrorCode::CaseCollision
        );
    } else {
        assert!(
            batch_read
                .unwrap()
                .facts()
                .iter()
                .all(|facts| matches!(&facts.head_name, MaterialHeadNameV1::Absent { .. }))
        );
    }
    let requests = [
        MaterialGitReadV1::ReportName {
            path: report.clone(),
        },
        MaterialGitReadV1::ReportName {
            path: missing.clone(),
        },
    ];
    let read = roots.observe_material_paths(&requests).unwrap();
    assert_eq!(read.facts()[0].index_mode, None);
    assert!(
        matches!(&read.facts()[0].head_name, MaterialHeadNameV1::Present { commit, mode: 0o100644 } if commit == &candidate)
    );
    assert!(
        matches!(&read.facts()[1].head_name, MaterialHeadNameV1::Absent { commit } if commit == &candidate)
    );
    read.revalidate(&roots).unwrap();
    common::git(&root, &["commit", "-q", "-m", "remove report"]);
    assert_eq!(
        read.revalidate(&roots).unwrap_err().code,
        GitAuthorityErrorCode::PathUniverseStale
    );

    let removed = roots.observe_material_paths(&requests).unwrap();
    let absent_ascii_alias = roots.observe_material_paths(&[ascii_request]).unwrap();
    absent_ascii_alias.revalidate(&roots).unwrap();
    let absent_batch = roots.observe_material_paths(&batch_requests).unwrap();
    absent_batch.revalidate(&roots).unwrap();
    let same_head = common::head(&root);
    common::git(&root, &["replace", same_head.as_str(), candidate.as_str()]);
    assert_eq!(common::head(&root), same_head);
    assert_eq!(
        removed.revalidate(&roots).unwrap_err().code,
        GitAuthorityErrorCode::PathUniverseStale
    );
    if ascii_same_target {
        assert_eq!(
            absent_ascii_alias.revalidate(&roots).unwrap_err().code,
            GitAuthorityErrorCode::CaseCollision
        );
    } else {
        absent_ascii_alias.revalidate(&roots).unwrap();
    }
    if nested_same_target {
        assert_eq!(
            absent_batch.revalidate(&roots).unwrap_err().code,
            GitAuthorityErrorCode::CaseCollision
        );
    } else {
        absent_batch.revalidate(&roots).unwrap();
    }
    common::git(&root, &["replace", "-d", same_head.as_str()]);

    // A concrete directory peer in HEAD remains protected after its entire
    // worktree/index name is removed. An absent-peer observation is rechecked
    // against same-HEAD replacement trees as well as the requested literal name.
    let upper_directory = root.join(".keelume/materials/reports/Archive/Äö-series");
    let lower_directory = root.join(".keelume/materials/reports/archive/äö-series");
    fs::create_dir_all(&upper_directory).unwrap();
    let upper_name = ".keelume/materials/reports/Archive/Äö-series/note.md";
    fs::write(root.join(upper_name), b"unicode report\n").unwrap();
    let original = fs::symlink_metadata(&upper_directory).unwrap();
    let directory_alias = fs::symlink_metadata(&lower_directory)
        .ok()
        .is_some_and(|value| value.dev() == original.dev() && value.ino() == original.ino());
    let unicode_head = common::commit_all(&root, "save Unicode report directory");
    common::git(&root, &["rm", "--cached", "--", upper_name]);
    fs::remove_file(root.join(upper_name)).unwrap();
    fs::remove_dir(&upper_directory).unwrap();
    fs::remove_dir(upper_directory.parent().unwrap()).unwrap();
    let alias_request = MaterialGitReadV1::ReportName {
        path: RepoRelativePath::new(".keelume/materials/reports/archive/äö-series").unwrap(),
    };
    let distinct_leaf = MaterialGitReadV1::ReportName {
        path: RepoRelativePath::new(".keelume/materials/reports/archive/äö-series/new.md").unwrap(),
    };
    assert!(matches!(
        roots
            .observe_material_paths(&[distinct_leaf])
            .unwrap()
            .facts()[0]
            .head_name,
        MaterialHeadNameV1::Absent { .. }
    ));
    let alias_read = roots.observe_material_paths(&[alias_request.clone()]);
    if directory_alias {
        assert_eq!(
            alias_read.unwrap_err().code,
            GitAuthorityErrorCode::CaseCollision
        );
    } else {
        assert!(matches!(
            alias_read.unwrap().facts()[0].head_name,
            MaterialHeadNameV1::Absent { .. }
        ));
    }
    common::git(
        &root,
        &["commit", "-q", "-m", "remove Unicode report directory"],
    );
    let absent_peer = roots.observe_material_paths(&[alias_request]).unwrap();
    absent_peer.revalidate(&roots).unwrap();
    let without_peer = common::head(&root);
    common::git(
        &root,
        &["replace", without_peer.as_str(), unicode_head.as_str()],
    );
    assert_eq!(common::head(&root), without_peer);
    if directory_alias {
        assert_eq!(
            absent_peer.revalidate(&roots).unwrap_err().code,
            GitAuthorityErrorCode::CaseCollision
        );
    } else {
        absent_peer.revalidate(&roots).unwrap();
    }
    common::git(&root, &["replace", "-d", without_peer.as_str()]);

    // A named HEAD branch must not supply a commit to an unborn actual HEAD.
    common::git(
        &root,
        &["update-ref", "refs/heads/HEAD", candidate.as_str()],
    );
    common::git(&root, &["symbolic-ref", "HEAD", "refs/heads/unborn"]);
    let unborn = roots.observe_material_paths(&requests).unwrap();
    assert!(
        unborn
            .facts()
            .iter()
            .all(|facts| matches!(facts.head_name, MaterialHeadNameV1::Unborn))
    );
    unborn.revalidate(&roots).unwrap();
    common::git(
        &root,
        &["update-ref", "refs/heads/unborn", candidate.as_str()],
    );
    assert_eq!(
        unborn.revalidate(&roots).unwrap_err().code,
        GitAuthorityErrorCode::PathUniverseStale
    );
    fs::write(
        root.join(".git/refs/heads/unborn"),
        format!("{}\n", "f".repeat(40)),
    )
    .unwrap();
    assert!(roots.observe_material_paths(&requests).is_err());
    let path_only = MaterialGitReadV1::Path { path: missing };
    assert!(roots.observe_material_paths(&[path_only]).is_ok());
}

#[test]
fn physical_roots_isolate_repository_environment_redirects() {
    use std::{path::PathBuf, process::Command};

    const CHILD_ROOT: &str = "KEELUME_TEST_PHYSICAL_REDIRECT_ROOT";
    if let Some(root) = std::env::var_os(CHILD_ROOT) {
        let root = PathBuf::from(root);
        let main = root.join("main");
        let linked = root.join("linked");
        let unborn = root.join("unborn");
        let impostor = root.join("impostor");
        let linked_facts = PhysicalRoots::observe(&main, &linked).unwrap();
        assert_eq!(linked_facts.canonical_root(), main.canonicalize().unwrap());
        assert_eq!(
            linked_facts.implementation_root(),
            linked.canonicalize().unwrap()
        );
        let common_dir = main.join(".git").canonicalize().unwrap();
        assert_eq!(linked_facts.canonical_git_dir(), common_dir);
        assert_eq!(linked_facts.repository().common_dir, common_dir);
        assert_ne!(
            linked_facts.canonical_git_dir(),
            linked_facts.implementation_git_dir()
        );
        linked_facts.revalidate().unwrap();
        let unborn_facts = PhysicalRoots::observe(&unborn, &unborn).unwrap();
        assert_eq!(
            unborn_facts.canonical_root(),
            unborn.canonicalize().unwrap()
        );
        assert_eq!(
            unborn_facts.repository().common_dir,
            unborn.join(".git").canonicalize().unwrap()
        );
        unborn_facts.revalidate().unwrap();
        let tracked = keelume_model::RepoRelativePath::new("tracked.txt").unwrap();
        let requests = [keelume_model::materials::MaterialGitReadV1::ReportName { path: tracked }];
        let material = linked_facts.observe_material_paths(&requests).unwrap();
        assert_eq!(material.facts()[0].index_mode, Some(0o100644));
        assert!(matches!(
            material.facts()[0].head_name,
            keelume_model::materials::MaterialHeadNameV1::Present { .. }
        ));
        material.revalidate(&linked_facts).unwrap();
        let unborn_material = unborn_facts.observe_material_paths(&requests).unwrap();
        assert_eq!(unborn_material.facts()[0].index_mode, None);
        assert!(matches!(
            unborn_material.facts()[0].head_name,
            keelume_model::materials::MaterialHeadNameV1::Unborn
        ));
        unborn_material.revalidate(&unborn_facts).unwrap();
        assert!(!impostor.join(".git").exists());
        assert_eq!(
            PhysicalRoots::observe(&impostor, &impostor)
                .unwrap_err()
                .code,
            GitAuthorityErrorCode::NotWorktreeRoot
        );
        return;
    }

    // Each environment is inherited by a separate test process. The parent
    // and other parallel tests never mutate their process environment.
    let temp = tempfile::tempdir().unwrap();
    let main = temp.path().join("main");
    let linked = temp.path().join("linked");
    let unborn = temp.path().join("unborn");
    let impostor = temp.path().join("impostor");
    common::init_repo(&main);
    common::git(
        &main,
        &[
            "worktree",
            "add",
            "-q",
            "--detach",
            linked.to_str().unwrap(),
        ],
    );
    fs::create_dir(&unborn).unwrap();
    common::git(&unborn, &["init", "-q", "-b", "main"]);
    fs::create_dir(&impostor).unwrap();
    let impostor = impostor.canonicalize().unwrap();
    for mode in ["repository", "config-count", "config-parameters"] {
        let mut child = Command::new(std::env::current_exe().unwrap());
        child
            .args([
                "--exact",
                "physical_roots_isolate_repository_environment_redirects",
                "--nocapture",
            ])
            .env(CHILD_ROOT, temp.path());
        match mode {
            "repository" => {
                child
                    .env("GIT_DIR", main.join(".git"))
                    .env("GIT_WORK_TREE", &impostor)
                    .env("GIT_COMMON_DIR", unborn.join(".git"))
                    .env("GIT_INDEX_FILE", impostor.join("index"))
                    .env("GIT_LITERAL_PATHSPECS", "1")
                    .env("GIT_OBJECT_DIRECTORY", impostor.join("objects"))
                    .env(
                        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
                        impostor.join("alternate"),
                    );
            }
            "config-count" => {
                child
                    .env("GIT_CONFIG_COUNT", "1")
                    .env("GIT_CONFIG_KEY_0", "core.worktree")
                    .env("GIT_CONFIG_VALUE_0", &impostor);
            }
            "config-parameters" => {
                child.env(
                    "GIT_CONFIG_PARAMETERS",
                    format!("'core.worktree={}'", impostor.display()),
                );
            }
            _ => unreachable!(),
        }
        let output = child.output().unwrap();
        assert!(
            output.status.success(),
            "{mode}: stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[test]
fn physical_roots_observe_unborn_materials_without_project_state() {
    use std::os::unix::fs::{MetadataExt, symlink};

    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join(r"unborn repo\name");
    fs::create_dir(&root).unwrap();
    common::git(&root, &["init", "-q", "-b", "main"]);
    let index = root.join(".git/index");
    fs::write(&index, b"unreadable as a Git index").unwrap();
    let head_before = fs::read(root.join(".git/HEAD")).unwrap();
    let physical = PhysicalRoots::observe(&root, &root).unwrap();
    assert_eq!(physical.canonical_root(), root.canonicalize().unwrap());
    assert_eq!(physical.canonical_root(), physical.implementation_root());
    assert_eq!(
        physical.canonical_root_identity(),
        physical.implementation_root_identity()
    );
    assert_eq!(
        physical.canonical_git_dir(),
        physical.implementation_git_dir()
    );
    assert_eq!(
        physical.canonical_git_dir_identity(),
        physical.implementation_git_dir_identity()
    );
    assert_eq!(
        physical.repository().common_dir,
        physical.canonical_git_dir()
    );
    assert_eq!(
        physical.repository().common_dir_identity,
        physical.canonical_git_dir_identity()
    );
    assert!(!root.join(".keelume").exists());

    let material = root.join(".keelume/materials/drafts/note.txt");
    fs::create_dir_all(material.parent().unwrap()).unwrap();
    fs::write(&material, b"draft before genesis\n").unwrap();
    let material_before = fs::metadata(&material).unwrap();
    physical.revalidate().unwrap();
    assert_eq!(fs::read(&material).unwrap(), b"draft before genesis\n");
    let material_after = fs::metadata(&material).unwrap();
    assert_eq!(material_before.dev(), material_after.dev());
    assert_eq!(material_before.ino(), material_after.ino());
    assert_eq!(fs::read(&index).unwrap(), b"unreadable as a Git index");
    assert_eq!(fs::read(root.join(".git/HEAD")).unwrap(), head_before);

    let alias = temp.path().join("root alias");
    symlink(&root, &alias).unwrap();
    let via_alias = PhysicalRoots::observe(&alias, &root).unwrap();
    assert_eq!(via_alias.canonical_root(), physical.canonical_root());
    assert_eq!(via_alias.repository(), physical.repository());
    via_alias.revalidate().unwrap();

    let subdirectory = root.join("subdirectory");
    fs::create_dir(&subdirectory).unwrap();
    assert_eq!(
        PhysicalRoots::observe(&root, &subdirectory)
            .unwrap_err()
            .code,
        GitAuthorityErrorCode::NotWorktreeRoot
    );
    let unrelated = temp.path().join("unrelated");
    fs::create_dir(&unrelated).unwrap();
    common::git(&unrelated, &["init", "-q", "-b", "main"]);
    assert_eq!(
        PhysicalRoots::observe(&root, &unrelated).unwrap_err().code,
        GitAuthorityErrorCode::DifferentRepository
    );
}

#[test]
fn physical_roots_revalidate_root_and_common_directory_identity() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("repo");
    fs::create_dir(&root).unwrap();
    common::git(&root, &["init", "-q", "-b", "main"]);
    let original = PhysicalRoots::observe(&root, &root).unwrap();
    fs::rename(&root, temp.path().join("old-root")).unwrap();
    fs::create_dir(&root).unwrap();
    common::git(&root, &["init", "-q", "-b", "main"]);
    assert_eq!(
        original.revalidate().unwrap_err().code,
        GitAuthorityErrorCode::RootIdentityChanged
    );

    let replacement = PhysicalRoots::observe(&root, &root).unwrap();
    fs::rename(root.join(".git"), temp.path().join("old-git")).unwrap();
    common::git(&root, &["init", "-q", "-b", "main"]);
    assert_eq!(
        replacement.revalidate().unwrap_err().code,
        GitAuthorityErrorCode::CommonDirChanged
    );
}

#[test]
fn physical_roots_bind_linked_worktrees_and_detect_git_directory_drift() {
    let temp = tempfile::tempdir().unwrap();
    let main = temp.path().join("main");
    let linked = temp.path().join("linked worktree");
    common::init_repo(&main);
    common::git(
        &main,
        &[
            "worktree",
            "add",
            "-q",
            "--detach",
            linked.to_str().unwrap(),
        ],
    );
    common::git(&linked, &["symbolic-ref", "HEAD", "refs/heads/unborn"]);
    let physical = PhysicalRoots::observe(&main, &linked).unwrap();
    let reversed = PhysicalRoots::observe(&linked, &main).unwrap();
    assert_eq!(physical.canonical_root(), main.canonicalize().unwrap());
    assert_eq!(
        physical.implementation_root(),
        linked.canonicalize().unwrap()
    );
    assert_ne!(
        physical.canonical_git_dir(),
        physical.implementation_git_dir()
    );
    assert_eq!(physical.repository(), reversed.repository());
    physical.revalidate().unwrap();
    reversed.revalidate().unwrap();

    let moved_git_dir = physical.implementation_git_dir().with_file_name("moved");
    fs::rename(physical.implementation_git_dir(), &moved_git_dir).unwrap();
    fs::write(
        linked.join(".git"),
        format!("gitdir: {}\n", moved_git_dir.display()),
    )
    .unwrap();
    assert_eq!(
        physical.revalidate().unwrap_err().code,
        GitAuthorityErrorCode::GitDirChanged
    );
    assert_eq!(
        reversed.revalidate().unwrap_err().code,
        GitAuthorityErrorCode::GitDirChanged
    );
}

#[test]
fn dangling_head_cannot_borrow_a_named_head_branch() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("repo");
    common::init_repo(&root);
    let base = common::head(&root);
    common::git(
        &root,
        &["symbolic-ref", "refs/heads/HEAD", "refs/heads/main"],
    );
    common::git(&root, &["symbolic-ref", "HEAD", "refs/heads/missing"]);
    assert_eq!(
        common::git_text(&root, &["symbolic-ref", "--quiet", "--short", "HEAD"]),
        "missing"
    );
    let index_before = fs::read(root.join(".git/index")).unwrap();
    assert_eq!(
        WorkspaceAuthority::bind_current(
            common::request(&root, &root, base.clone()).locator,
            root.clone(),
        )
        .unwrap_err()
        .code,
        GitAuthorityErrorCode::UnbornHead
    );
    assert_eq!(
        WorkspaceAuthority::bind(common::request(&root, &root, base))
            .unwrap_err()
            .code,
        GitAuthorityErrorCode::UnbornHead
    );
    assert_eq!(fs::read(root.join(".git/index")).unwrap(), index_before);
    assert!(!root.join(".keelume").exists());
}

fn workspace_unicode_paths_keep_index_alias_and_root_guards(
    canonical: &std::path::Path,
    implementation: &std::path::Path,
) {
    use keelume_model::RepoRelativePath;
    use keelume_model::materials::MaterialHeadNameV1;
    use std::os::unix::fs::MetadataExt;

    let roots = PhysicalRoots::observe(canonical, implementation).unwrap();
    let canonical_index = fs::read(roots.canonical_git_dir().join("index")).unwrap();
    let paths = ["src/note-◇.txt", "note-◇.txt", "data-◇/note.txt"]
        .map(|value| RepoRelativePath::new(value).unwrap());
    let absent = roots.observe_implementation_paths(&paths).unwrap();
    for fact in absent.facts() {
        assert_eq!(fact.root_identity, roots.implementation_root_identity());
        assert_eq!(fact.index_mode, None);
        assert_eq!(fact.gitlink_ancestor, None);
        assert_eq!(fact.head_name, MaterialHeadNameV1::NotRequested);
    }
    absent.revalidate(&roots).unwrap();
    for path in &paths {
        let target = implementation.join(path.as_str());
        fs::create_dir_all(target.parent().unwrap()).unwrap();
        fs::write(&target, b"workspace Unicode\n").unwrap();
        assert!(!canonical.join(path.as_str()).exists());
    }
    let untracked = roots.observe_implementation_paths(&paths).unwrap();
    assert!(
        untracked
            .facts()
            .iter()
            .all(|fact| fact.index_mode.is_none())
    );
    untracked.revalidate(&roots).unwrap();
    common::git(
        implementation,
        &["--literal-pathspecs", "add", "--", paths[0].as_str()],
    );
    assert_eq!(
        untracked.revalidate(&roots).unwrap_err().code,
        GitAuthorityErrorCode::PathUniverseStale
    );
    let tracked = roots.observe_implementation_paths(&paths).unwrap();
    assert_eq!(tracked.facts()[0].index_mode, Some(0o100644));
    assert!(
        tracked.facts()[1..]
            .iter()
            .all(|fact| fact.index_mode.is_none())
    );
    tracked.revalidate(&roots).unwrap();

    // Cover first-component aliases and an ASCII requested ancestor whose
    // indexed peer is Unicode. Worktree removal cannot make an alias untracked.
    for (actual, alias, remove_parent) in [
        ("Ä-indexed.txt", "ä-indexed.txt", false),
        ("Ä-indexed-dir/note.txt", "ä-indexed-dir/note.txt", true),
        ("K-indexed-dir/note-◇.txt", "K-indexed-dir/note-◇.txt", true),
        ("é-indexed.txt", "e\u{301}-indexed.txt", false),
    ] {
        let target = implementation.join(actual);
        fs::create_dir_all(target.parent().unwrap()).unwrap();
        fs::write(&target, b"indexed Unicode peer\n").unwrap();
        common::git(
            implementation,
            &["--literal-pathspecs", "add", "--", actual],
        );
        let own = roots
            .observe_implementation_paths(&[RepoRelativePath::new(actual).unwrap()])
            .unwrap();
        assert_eq!(own.facts()[0].index_mode, Some(0o100644));
        let actual_metadata = fs::symlink_metadata(&target).unwrap();
        let aliases = fs::symlink_metadata(implementation.join(alias))
            .ok()
            .is_some_and(|metadata| {
                metadata.dev() == actual_metadata.dev() && metadata.ino() == actual_metadata.ino()
            });
        let path = RepoRelativePath::new(alias).unwrap();
        let observed = roots.observe_implementation_paths(&[path.clone()]);
        if aliases {
            match observed {
                Ok(observed) => assert_eq!(observed.facts()[0].index_mode, Some(0o100644)),
                Err(error) => assert_eq!(error.code, GitAuthorityErrorCode::CaseCollision),
            }
        } else {
            assert_eq!(observed.unwrap().facts()[0].index_mode, None);
        }
        fs::remove_file(&target).unwrap();
        if remove_parent {
            fs::remove_dir(target.parent().unwrap()).unwrap();
        }
        let removed = roots.observe_implementation_paths(&[path]);
        if aliases {
            match removed {
                Ok(observed) => assert_eq!(
                    observed.facts()[0].index_mode,
                    Some(0o100644),
                    "removing a worktree alias cannot make its indexed name untracked"
                ),
                Err(error) => assert!(
                    matches!(
                        error.code,
                        GitAuthorityErrorCode::CaseCollision
                            | GitAuthorityErrorCode::InvalidGitOutput
                    ),
                    "removed workspace alias was not rejected by name evidence: {error}"
                ),
            }
        } else {
            assert_eq!(removed.unwrap().facts()[0].index_mode, None);
        }
    }
    // An all-ASCII request must not miss a Unicode-only indexed boundary.
    // Observe the volume's actual long-s alias before removing the directory;
    // the subsequent index-only cases have no physical submodule marker.
    let unicode_name = "ſub";
    let ascii_name = "sub";
    let unicode_directory = implementation.join(unicode_name);
    fs::create_dir(&unicode_directory).unwrap();
    let unicode_metadata = fs::symlink_metadata(&unicode_directory).unwrap();
    let ascii_aliases = fs::symlink_metadata(implementation.join(ascii_name))
        .ok()
        .is_some_and(|metadata| {
            metadata.dev() == unicode_metadata.dev() && metadata.ino() == unicode_metadata.ino()
        });
    fs::remove_dir(&unicode_directory).unwrap();
    eprintln!(
        "workspace_ascii_unicode_index_boundary_alias_observation={}",
        if ascii_aliases {
            "exercised"
        } else {
            "unavailable_on_fixture_volume"
        }
    );
    let commit = common::head(implementation);
    let blob = common::git_text(implementation, &["rev-parse", "HEAD:tracked.txt"]);
    let ascii_leaf = "sub/note.txt";
    let assert_record = |mode: &str, object: &str, path: &str| {
        let output = common::git_output(implementation, &["ls-files", "-z", "--stage", "--"]);
        assert!(output.status.success());
        let expected = format!("{mode} {object} 0\t{path}");
        assert!(
            output
                .stdout
                .split(|byte| *byte == 0)
                .any(|record| record == expected.as_bytes())
        );
        assert!(
            !output
                .stdout
                .split(|byte| *byte == 0)
                .any(|record| record.ends_with(b"\tsub"))
        );
    };
    let assert_ascii_boundary = |expected_mode| {
        let observed =
            roots.observe_implementation_paths(&[RepoRelativePath::new(ascii_leaf).unwrap()]);
        match observed {
            Err(error) => assert_eq!(error.code, GitAuthorityErrorCode::CaseCollision),
            Ok(observed) => {
                assert!(
                    !ascii_aliases,
                    "an actual Unicode index boundary was missed"
                );
                assert_eq!(observed.facts()[0].index_mode, expected_mode);
                assert_eq!(observed.facts()[0].gitlink_ancestor, None);
            }
        }
    };
    common::git(
        implementation,
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            "160000",
            commit.as_str(),
            unicode_name,
        ],
    );
    assert_record("160000", commit.as_str(), unicode_name);
    assert!(!implementation.join(ascii_name).exists());
    assert_ascii_boundary(None);

    // Exact membership of the leaf does not discharge its ancestor boundary.
    fs::create_dir(implementation.join(ascii_name)).unwrap();
    fs::write(implementation.join(ascii_leaf), b"initial\n").unwrap();
    common::git(
        implementation,
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            "100644",
            &blob,
            ascii_leaf,
        ],
    );
    assert_record("160000", commit.as_str(), unicode_name);
    assert_record("100644", &blob, ascii_leaf);
    assert_ascii_boundary(Some(0o100644));
    // A regular indexed strict ancestor is also non-directory, even when an
    // ordinary physical directory occupies the equivalent spelling now.
    common::git(
        implementation,
        &["update-index", "--cacheinfo", "100644", &blob, unicode_name],
    );
    assert_record("100644", &blob, unicode_name);
    assert_ascii_boundary(Some(0o100644));

    // Peer acquisition must not impose an unrelated merged-index prerequisite.
    use std::io::Write;
    use std::process::{Command, Stdio};
    let mut update = Command::new("git")
        .arg("-C")
        .arg(implementation)
        .args(["update-index", "--index-info"])
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    update
        .stdin
        .take()
        .unwrap()
        .write_all(
            format!(
                "100644 {blob} 1\tunrelated-conflict.txt\n100644 {blob} 2\tunrelated-conflict.txt\n"
            )
            .as_bytes(),
        )
        .unwrap();
    assert!(update.wait().unwrap().success());
    let ordinary = roots
        .observe_implementation_paths(&[RepoRelativePath::new("unrelated-ordinary.txt").unwrap()])
        .unwrap();
    assert_eq!(ordinary.facts()[0].index_mode, None);
    ordinary.revalidate(&roots).unwrap();
    assert_eq!(
        roots
            .observe_implementation_paths(&[
                RepoRelativePath::new("unrelated-conflict.txt").unwrap()
            ])
            .unwrap_err()
            .code,
        GitAuthorityErrorCode::InvalidGitOutput
    );
    assert_eq!(
        fs::read(roots.canonical_git_dir().join("index")).unwrap(),
        canonical_index
    );
    assert!(
        paths
            .iter()
            .all(|path| !canonical.join(path.as_str()).exists())
    );
}

#[test]
fn workspace_binding_contract() {
    let temp = tempfile::tempdir().unwrap();
    let main = temp.path().join("main");
    common::init_repo(&main);
    let base = common::head(&main);
    let index_before = fs::read(main.join(".git/index")).unwrap();
    let status_before = common::git_status(&main);

    let authority = WorkspaceAuthority::bind(common::request(&main, &main, base.clone())).unwrap();
    assert_eq!(authority.binding().project_id.as_str(), "CPBN");
    assert_eq!(
        authority.binding().canonical_root.as_str(),
        main.canonicalize().unwrap().to_str().unwrap()
    );
    assert_eq!(
        authority.binding().implementation_root.as_str(),
        main.canonicalize().unwrap().to_str().unwrap()
    );
    assert_eq!(authority.binding().base_commit, base);
    let current = WorkspaceAuthority::bind_current(
        common::request(&main, &main, base.clone()).locator,
        main.clone(),
    )
    .unwrap();
    assert_eq!(current.binding(), authority.binding());
    current.revalidate(RevalidationMode::PinnedHead).unwrap();
    assert!(matches!(authority.binding().head, GitHead::Branch { .. }));
    assert_eq!(
        authority.canonical_root_identity(),
        authority.implementation_root_identity()
    );
    assert_eq!(fs::read(main.join(".git/index")).unwrap(), index_before);
    assert_eq!(common::git_status(&main), status_before);
    let canonical =
        CanonicalAuthority::bind(common::request(&main, &main, base.clone()).locator).unwrap();
    assert_eq!(canonical.project_id(), &authority.binding().project_id);
    assert_eq!(canonical.canonical_root(), authority.canonical_root());
    assert_eq!(canonical.repository(), authority.repository());
    assert_eq!(canonical.git_dir(), authority.implementation_git_dir());
    assert_eq!(
        canonical.git_dir_identity(),
        authority.implementation_git_dir_identity()
    );
    assert_eq!(
        canonical.canonical_root_identity(),
        authority.canonical_root_identity()
    );
    canonical.revalidate().unwrap();

    let backslash_root = temp.path().join(r"repo\name");
    common::init_repo(&backslash_root);
    let canonical_backslash_root = backslash_root.canonicalize().unwrap();
    let backslash_authority = WorkspaceAuthority::bind(common::request(
        &backslash_root,
        &backslash_root,
        common::head(&backslash_root),
    ))
    .unwrap();
    assert_eq!(
        backslash_authority.binding().canonical_root.as_str(),
        canonical_backslash_root.to_str().unwrap()
    );
    assert_eq!(
        backslash_authority.binding().implementation_root.as_str(),
        canonical_backslash_root.to_str().unwrap()
    );
    assert_eq!(
        backslash_authority.binding().git_common_dir.as_str(),
        canonical_backslash_root
            .join(".git")
            .canonicalize()
            .unwrap()
            .to_str()
            .unwrap()
    );

    // Keep symbolic-ref's exact naming semantics, including ambiguous short
    // names. Fixture ref changes are setup, not authority observation effects.
    let named = temp.path().join("named heads");
    common::init_repo(&named);
    let named_base = common::head(&named);
    common::git(&named, &["tag", "main", named_base.as_str()]);
    common::git(
        &named,
        &["update-ref", "refs/heads/HEAD", named_base.as_str()],
    );
    common::git(
        &named,
        &[
            "tag",
            "-a",
            "head-target",
            "-m",
            "head target",
            named_base.as_str(),
        ],
    );
    assert_ne!(
        common::git_text(&named, &["rev-parse", "--verify", "refs/tags/head-target"]),
        named_base.as_str()
    );
    for reference in [
        "refs/heads/main",
        "refs/heads/HEAD",
        "refs/tags/head-target",
    ] {
        common::git(&named, &["symbolic-ref", "HEAD", reference]);
        let expected_commit = GitCommitId::new(common::git_text(
            &named,
            &["rev-parse", "--verify", "HEAD^{commit}"],
        ))
        .unwrap();
        let expected_name =
            common::git_text(&named, &["symbolic-ref", "--quiet", "--short", "HEAD"]);
        let named_current = WorkspaceAuthority::bind_current(
            common::request(&named, &named, expected_commit.clone()).locator,
            named.clone(),
        )
        .unwrap();
        let named_explicit =
            WorkspaceAuthority::bind(common::request(&named, &named, expected_commit.clone()))
                .unwrap();
        assert_eq!(named_current.binding(), named_explicit.binding());
        assert_eq!(named_current.binding().base_commit, expected_commit);
        assert!(matches!(
            &named_current.binding().head,
            GitHead::Branch { name, commit }
                if name.as_str() == expected_name.as_str() && commit == &expected_commit
        ));
        for mode in [RevalidationMode::PinnedHead, RevalidationMode::BaseAncestor] {
            assert_eq!(
                named_current.revalidate(mode).unwrap(),
                named_current.binding().head
            );
        }
    }

    let linked = temp.path().join("linked worktree");
    common::git(
        &main,
        &[
            "worktree",
            "add",
            "-q",
            "--detach",
            linked.to_str().unwrap(),
            authority.binding().base_commit.as_str(),
        ],
    );
    let linked_authority =
        WorkspaceAuthority::bind(common::request(&main, &linked, base.clone())).unwrap();
    let linked_current = WorkspaceAuthority::bind_current(
        common::request(&main, &linked, base.clone()).locator,
        linked.clone(),
    )
    .unwrap();
    assert_eq!(linked_current.binding(), linked_authority.binding());
    linked_current
        .revalidate(RevalidationMode::PinnedHead)
        .unwrap();
    assert_eq!(
        linked_authority.repository(),
        authority.repository(),
        "linked worktree must share common-dir path and identity"
    );
    assert_ne!(
        linked_authority.implementation_root_identity(),
        authority.implementation_root_identity()
    );
    assert!(matches!(
        linked_authority.binding().head,
        GitHead::Detached { .. }
    ));
    assert_eq!(
        linked_authority.implementation_git_dir(),
        std::path::Path::new(&common::git_text(
            &linked,
            &["rev-parse", "--absolute-git-dir"]
        ))
    );
    assert_eq!(
        linked_authority
            .revalidate(RevalidationMode::PinnedHead)
            .unwrap(),
        linked_authority.binding().head
    );
    // Ordinary and linked roots must retain their distinct directory facts;
    // batching discovery must not substitute common-dir for the worktree git-dir.
    assert_ne!(
        linked_authority.implementation_git_dir(),
        linked_authority.repository().common_dir
    );

    workspace_unicode_paths_keep_index_alias_and_root_guards(&main, &linked);

    let other = temp.path().join("other");
    common::init_repo(&other);
    assert_eq!(
        WorkspaceAuthority::bind(common::request(&main, &other, common::head(&other)))
            .unwrap_err()
            .code,
        GitAuthorityErrorCode::DifferentRepository
    );

    let subdirectory = main.join("subdirectory");
    fs::create_dir(&subdirectory).unwrap();
    assert_eq!(
        WorkspaceAuthority::bind(common::request(&subdirectory, &main, base.clone()))
            .unwrap_err()
            .code,
        GitAuthorityErrorCode::NotWorktreeRoot
    );
    assert_eq!(
        CanonicalAuthority::bind(common::request(&subdirectory, &main, base.clone()).locator)
            .unwrap_err()
            .code,
        GitAuthorityErrorCode::NotWorktreeRoot
    );

    let bare = temp.path().join("bare.git");
    fs::create_dir(&bare).unwrap();
    common::git(&bare, &["init", "-q", "--bare"]);
    assert_eq!(
        WorkspaceAuthority::bind(common::request(&bare, &bare, base.clone()))
            .unwrap_err()
            .code,
        GitAuthorityErrorCode::NotWorktreeRoot
    );
    assert_eq!(
        CanonicalAuthority::bind(common::request(&bare, &bare, base.clone()).locator)
            .unwrap_err()
            .code,
        GitAuthorityErrorCode::NotWorktreeRoot
    );

    let unborn = temp.path().join("unborn");
    fs::create_dir(&unborn).unwrap();
    common::git(&unborn, &["init", "-q", "-b", "main"]);
    CanonicalAuthority::bind(common::request(&unborn, &unborn, base.clone()).locator)
        .unwrap()
        .revalidate()
        .unwrap();
    assert_eq!(
        WorkspaceAuthority::bind(common::request(&unborn, &unborn, base.clone()))
            .unwrap_err()
            .code,
        GitAuthorityErrorCode::UnbornHead
    );
    assert_eq!(
        WorkspaceAuthority::bind_current(
            common::request(&unborn, &unborn, base.clone()).locator,
            unborn.clone(),
        )
        .unwrap_err()
        .code,
        GitAuthorityErrorCode::UnbornHead
    );
    // The combined command returns the implementation's paths before its
    // unborn HEAD failure. Repository qualification must still win.
    assert_eq!(
        WorkspaceAuthority::bind(common::request(&main, &unborn, base.clone()))
            .unwrap_err()
            .code,
        GitAuthorityErrorCode::DifferentRepository
    );
    assert_eq!(
        WorkspaceAuthority::bind_current(
            common::request(&main, &unborn, base.clone()).locator,
            unborn.clone(),
        )
        .unwrap_err()
        .code,
        GitAuthorityErrorCode::DifferentRepository
    );
    let unborn_subdirectory = unborn.join("subdirectory");
    fs::create_dir(&unborn_subdirectory).unwrap();
    assert_eq!(
        WorkspaceAuthority::bind(common::request(&unborn, &unborn_subdirectory, base.clone(),))
            .unwrap_err()
            .code,
        GitAuthorityErrorCode::NotWorktreeRoot
    );
    assert_eq!(
        WorkspaceAuthority::bind_current(
            common::request(&unborn, &unborn_subdirectory, base.clone()).locator,
            unborn_subdirectory,
        )
        .unwrap_err()
        .code,
        GitAuthorityErrorCode::NotWorktreeRoot
    );

    fs::write(main.join("later.txt"), b"later\n").unwrap();
    common::commit_all(&main, "later");
    assert_eq!(
        WorkspaceAuthority::bind(common::request(&main, &main, base))
            .unwrap_err()
            .code,
        GitAuthorityErrorCode::StaleBase
    );
    // Canonical acquisition is deliberately independent of implementation
    // existence and commits. The normal Workspace entry remains strict.
    fs::rename(&linked, temp.path().join("unavailable-linked")).unwrap();
    canonical.revalidate().unwrap();
    CanonicalAuthority::bind(common::request(&main, &linked, common::head(&main)).locator)
        .unwrap()
        .revalidate()
        .unwrap();
    assert_eq!(
        WorkspaceAuthority::bind(common::request(&main, &linked, common::head(&main)))
            .unwrap_err()
            .code,
        GitAuthorityErrorCode::InvalidRoot
    );
}
