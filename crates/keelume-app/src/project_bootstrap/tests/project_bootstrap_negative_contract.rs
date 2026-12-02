use super::test_support as support;

use keelume_engine::{Compiler, ProjectBootstrapErrorCodeV1};
use keelume_model::canonical::CanonicalJson;
use keelume_model::declaration::DeclarationPayload;
use keelume_model::{
    DeclarationState, ModelSchemaVersion, Revision, SurveyDraftRevision, SurveyId, ValidatedText,
};
use keelume_store::{Store, StoreRoot, artifact::ArtifactDraft};

#[test]
fn operation_and_nonempty_conflicts_leave_authority_unchanged() {
    let fixture = support::RepositoryFixture::new("P");
    let project = support::project("P", "Project P");
    fixture
        .execute(
            project.clone(),
            "# Project P",
            support::actor("original"),
            1,
        )
        .unwrap();
    let (store, _) = Store::open_current_v2(
        StoreRoot::new(fixture.root.path().to_owned()),
        &crate::read_view::acquisition::current_profile(),
    )
    .unwrap();
    let before = support::current_cut(&store);
    let before_tree = support::authority_tree(&fixture.root.path().join(".keelume"));

    let cases = [
        fixture.execute(
            project.clone(),
            "# Project P",
            support::actor("different-actor"),
            1,
        ),
        fixture.execute(
            project.clone(),
            "# different body",
            support::actor("original"),
            1,
        ),
        fixture.execute(
            support::project("P", "Different Project Name"),
            "# Project P",
            support::actor("original"),
            1,
        ),
    ];
    for result in cases {
        let error = result.unwrap_err();
        assert_eq!(
            error.code(),
            ProjectBootstrapErrorCodeV1::OperationConflict.as_str()
        );
        assert!(error.committed_response().is_none());
        assert_eq!(support::current_cut(&store), before);
        assert_eq!(
            support::authority_tree(&fixture.root.path().join(".keelume")),
            before_tree
        );
    }

    let error = fixture
        .execute(project, "# Project P", support::actor("original"), 2)
        .unwrap_err();
    assert_eq!(
        error.code(),
        ProjectBootstrapErrorCodeV1::GenerationMismatch.as_str()
    );
    assert_eq!(support::current_cut(&store), before);
    assert_eq!(
        support::authority_tree(&fixture.root.path().join(".keelume")),
        before_tree
    );
}

#[test]
fn different_project_and_unrelated_orphans_fail_closed() {
    let conflict = support::RepositoryFixture::new("P");
    let requested = support::project("P", "Requested");
    let (store, lease) = support::initialize_orphan(
        conflict.root.path(),
        &support::request(
            support::project("P", "Other"),
            "# Requested",
            support::actor("conflict"),
            10,
        ),
    );
    drop(lease);
    let before = support::current_cut(&store);
    let conflict_tree = support::authority_tree(&conflict.root.path().join(".keelume"));
    let error = conflict
        .execute(requested, "# Requested", support::actor("conflict"), 10)
        .unwrap_err();
    assert_eq!(
        error.code(),
        ProjectBootstrapErrorCodeV1::ProjectConflict.as_str()
    );
    assert_eq!(error.source_kind(), crate::error::AppErrorSource::Engine);
    assert!(error.committed_response().is_none());
    assert_eq!(
        support::authority_tree(&conflict.root.path().join(".keelume")),
        conflict_tree
    );
    assert_eq!(support::current_cut(&store), before);

    for multiple in [false, true] {
        let fixture = support::RepositoryFixture::new("Q");
        let (store, mut lease) = support::initialize_orphan(
            fixture.root.path(),
            &support::request(
                support::project("Q", "Project Q"),
                "# Project Q",
                support::actor("orphan-negative"),
                20,
            ),
        );
        publish_survey(&store, &mut lease, "Q", 1);
        if multiple {
            publish_survey(&store, &mut lease, "Q", 2);
        }
        drop(lease);
        let before = support::current_cut(&store);
        assert_eq!(before.last_sequence, 0);
        assert!(fixture.root.path().join(".keelume/project.md").is_file());
        let revisions = fixture
            .root
            .path()
            .join(".keelume/surveys/SURVEY/revisions");
        assert_eq!(
            std::fs::read_dir(revisions).unwrap().count(),
            if multiple { 2 } else { 1 }
        );
        let source = store
            .acquire_current_v2(&crate::read_view::acquisition::current_profile())
            .unwrap();
        assert_eq!(source.cut().last_sequence, 0);
        assert!(source.tail().is_empty());
        assert_eq!(
            source.additional_artifact_roots().collect::<Vec<_>>(),
            vec![".keelume/surveys"]
        );
        let authority = fixture.root.path().join(".keelume");
        let tree_before = support::authority_tree(&authority);
        let error = fixture
            .execute(
                support::project("Q", "Project Q"),
                "# Project Q",
                support::actor("orphan-negative"),
                20,
            )
            .unwrap_err();
        // Both one and two Survey orphans expose the same unsupported family.
        // The physical provider observes it; the current six-owner semantic profile
        // refuses it before orphan admission or a writer is acquired.
        assert_eq!(error.code(), "recovery_required");
        assert_eq!(error.source_kind(), crate::error::AppErrorSource::Engine);
        assert_eq!(
            error.detail(),
            "current profile contains an unsupported artifact family"
        );
        assert!(error.committed_response().is_none());
        let recovery = crate::project_bootstrap::read::inspect_recovery(&store)
            .err()
            .unwrap();
        assert_eq!(recovery.code(), "recovery_required");
        assert_eq!(recovery.source_kind(), crate::error::AppErrorSource::Engine);
        assert_eq!(
            recovery.detail(),
            "current profile contains an unsupported artifact family"
        );
        assert!(recovery.committed_response().is_none());
        assert_eq!(support::authority_tree(&authority), tree_before);
        assert_eq!(support::current_cut(&store), before);
    }
}

#[test]
fn workspace_project_mismatch_precedes_store_creation() {
    let fixture = support::RepositoryFixture::new("BOUND");
    let error = fixture
        .execute(
            support::project("REQUESTED", "Requested"),
            "# Requested",
            support::actor("mismatch"),
            30,
        )
        .unwrap_err();
    assert_eq!(
        error.code(),
        ProjectBootstrapErrorCodeV1::ProjectMismatch.as_str()
    );
    assert!(!fixture.root.path().join(".keelume").exists());
}

fn publish_survey(
    store: &Store,
    lease: &mut keelume_store::lock::WriterLease,
    project_id: &str,
    revision: u64,
) {
    let payload = DeclarationPayload::Survey(SurveyDraftRevision {
        schema_version: ModelSchemaVersion::V1,
        id: SurveyId::new("SURVEY").unwrap(),
        project_id: keelume_model::ProjectId::new(project_id).unwrap(),
        revision: Revision::new(revision).unwrap(),
        state: DeclarationState::Draft,
        body: ValidatedText::new("survey").unwrap(),
        sources: Vec::new(),
    });
    let semantic = Compiler::semantic_projection(&payload).unwrap();
    store
        .publish_artifact(
            lease,
            ArtifactDraft {
                protocol: keelume_model::NG_PROTOCOL.to_owned(),
                generation_id: store.generation_id().clone(),
                work_package_candidate_publication: None,
                plan_candidate_publication: None,
                project_init: None,
                payload,
                semantic_json: CanonicalJson::new(semantic).unwrap(),
                markdown_body: "# survey\n".to_owned(),
            },
        )
        .unwrap();
}
