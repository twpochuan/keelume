use crate::test_support::planning as support;
use keelume_git::{
    GitAuthorityErrorCode, ProjectLocator, RevalidationMode, WorkspaceAuthority, WorkspaceRequest,
};

#[test]
fn planning_workspace_requires_shared_git_identity_and_a_pinned_head() {
    let fixture = support::Fixture::new();
    assert_eq!(
        fixture.authority.canonical_root(),
        fixture.root.canonicalize().unwrap()
    );
    let before_negatives = fixture.durable_manifest();
    let other_repo = tempfile::tempdir().unwrap();
    let other_root = other_repo.path().join("different");
    support::init_repo(&other_root);
    assert_eq!(
        WorkspaceAuthority::bind(WorkspaceRequest {
            locator: ProjectLocator {
                project_id: support::project_id(),
                canonical_root: fixture.root.clone(),
            },
            implementation_root: other_root.clone(),
            base_commit: support::head(&other_root),
        })
        .unwrap_err()
        .code,
        GitAuthorityErrorCode::DifferentRepository
    );
    assert_eq!(fixture.durable_manifest(), before_negatives);

    let linked = fixture.root.parent().unwrap().join("linked");
    support::git(
        &fixture.root,
        &[
            "worktree",
            "add",
            "-q",
            "--detach",
            linked.to_str().unwrap(),
            support::head(&fixture.root).as_str(),
        ],
    );
    let linked_authority = WorkspaceAuthority::bind(WorkspaceRequest {
        locator: ProjectLocator {
            project_id: support::project_id(),
            canonical_root: fixture.root.clone(),
        },
        implementation_root: linked.clone(),
        base_commit: support::head(&fixture.root),
    })
    .unwrap();
    assert_eq!(
        linked_authority.canonical_root(),
        fixture.authority.canonical_root()
    );
    assert_eq!(
        linked_authority.implementation_root(),
        linked.canonicalize().unwrap()
    );
    linked_authority
        .revalidate(RevalidationMode::PinnedHead)
        .unwrap();
    let before_head = fixture.durable_manifest();
    support::commit_file(&fixture.root, "head-change.txt", b"changed\n");
    let head_error = fixture
        .authority
        .revalidate(RevalidationMode::PinnedHead)
        .unwrap_err();
    assert_eq!(head_error.code, GitAuthorityErrorCode::HeadChanged);
    assert_eq!(fixture.durable_manifest(), before_head);
}
