use super::test_support as support;

use crate::project_bootstrap::service;
use keelume_engine::ProjectBootstrapErrorCodeV1;
use keelume_model::canonical::CanonicalPayload;
use keelume_model::{ObjectRef, ValidatedText};
use keelume_store::{Store, StoreRoot, ledger::EventDraft};

#[test]
fn completed_operation_survives_restart_and_head_advance() {
    let fixture = support::RepositoryFixture::new("P");
    let project = support::project("P", "Project P");
    let actor = support::actor("retry-contract");
    // A returning failure after the real append is recovered only through the
    // complete initial producer, not a synthetic receipt or a second append.
    service::fail_after_append_once();
    let first = fixture
        .execute(project.clone(), "# Project P", actor.clone(), 1)
        .unwrap();
    let immediate = fixture
        .execute(project.clone(), "# Project P", actor.clone(), 1)
        .unwrap();
    assert_eq!(immediate, first);

    let (store, _) = Store::open_current_v2(
        StoreRoot::new(fixture.root.path().to_owned()),
        &crate::read_view::acquisition::current_profile(),
    )
    .unwrap();
    let before = support::current_cut(&store);
    assert_eq!(before.last_sequence, 1);
    let before_tree = support::authority_tree(&fixture.root.path().join(".keelume"));

    let after_restart = fixture
        .execute(project.clone(), "# Project P", actor.clone(), 1)
        .unwrap();
    assert_eq!(after_restart, first);
    assert_eq!(support::current_cut(&store), before);
    assert_eq!(
        support::authority_tree(&fixture.root.path().join(".keelume")),
        before_tree
    );

    let error = fixture
        .execute(project.clone(), "# Project P", actor.clone(), 2)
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

    support::git(
        fixture.root.path(),
        &["commit", "--allow-empty", "-q", "-m", "later HEAD"],
    );
    let exact = fixture
        .execute(project.clone(), "# Project P", actor.clone(), 1)
        .unwrap();
    assert_eq!(exact, first);
    let missing = fixture
        .execute(project.clone(), "# Project P", actor.clone(), 3)
        .unwrap_err();
    assert_eq!(
        missing.code(),
        ProjectBootstrapErrorCodeV1::GenerationMismatch.as_str()
    );
    // A new bootstrap operation belongs to a different generation; it cannot
    // reach Missing or borrow the old receipt, even after a HEAD advance.
    let conflict = fixture
        .execute(project.clone(), "# changed", actor.clone(), 1)
        .unwrap_err();
    assert_eq!(
        conflict.code(),
        ProjectBootstrapErrorCodeV1::OperationConflict.as_str()
    );
    assert!(conflict.committed_response().is_none());
    support::git(fixture.root.path(), &["switch", "-q", "-c", "wrong-branch"]);
    let foreign = fixture
        .execute(project, "# Project P", actor, 1)
        .unwrap_err();
    assert_eq!(foreign.cause().unwrap().code(), "branch_changed");
    assert!(foreign.committed_response().is_none());
    assert_eq!(support::current_cut(&store), before);
    assert_eq!(
        support::authority_tree(&fixture.root.path().join(".keelume")),
        before_tree
    );
}

#[test]
fn unidentified_scaffold_refuses_and_exact_project_orphan_converges() {
    let scaffold = support::RepositoryFixture::new("P");
    let authority = scaffold.root.path().join(".keelume");
    std::fs::create_dir(&authority).unwrap();
    std::fs::write(
        authority.join("unidentified.fragment"),
        b"unknown bootstrap fragment",
    )
    .unwrap();
    let before = support::authority_tree(&authority);
    // A nonempty unknown fragment is not an absent, empty or materials-only root.
    // Refusal must preserve every byte and mode without synthesizing authority.
    assert!(
        scaffold
            .execute(
                support::project("P", "Project P"),
                "# scaffold",
                support::actor("scaffold"),
                10,
            )
            .is_err()
    );
    assert_eq!(support::authority_tree(&authority), before);

    let orphan = support::RepositoryFixture::new("Q");
    let project = support::project("Q", "Project Q");
    let raw_without_newline = "# exact orphan";
    let request = support::request(
        project.clone(),
        raw_without_newline,
        support::actor("orphan"),
        11,
    );
    assert_eq!(request.markdown_body(), raw_without_newline);
    let (store, lease) = support::initialize_orphan(orphan.root.path(), &request);
    drop(lease);
    let before = support::current_cut(&store);
    assert_eq!(before.last_sequence, 0);
    let project_path = orphan
        .root
        .path()
        .join(&store.project_artifact().reference.path);
    let project_bytes = std::fs::read(&project_path).unwrap();
    assert!(
        store
            .acquire_current_v2(&crate::read_view::acquisition::current_profile())
            .unwrap()
            .base_event()
            .is_none()
    );

    let receipt = service::execute(
        &orphan.authority,
        support::request(project, raw_without_newline, support::actor("orphan"), 11),
    )
    .unwrap();
    assert_eq!(receipt.event().sequence, 1);
    let after = store
        .acquire_current_v2(&crate::read_view::acquisition::current_profile())
        .unwrap();
    assert_eq!(after.cut().last_sequence, 1);
    let event = store
        .lookup_current_operation_v2(
            &after,
            &support::operation_address(store.generation_id(), 11),
        )
        .unwrap()
        .unwrap();
    assert_eq!(
        event.event().artifacts,
        vec![store.project_artifact().reference.clone()]
    );
    assert_eq!(std::fs::read(project_path).unwrap(), project_bytes);
}

#[test]
fn different_markdown_project_orphan_fails_without_rewriting_bytes() {
    let fixture = support::RepositoryFixture::new("P");
    let project = support::project("P", "Project P");
    let (store, lease) = support::initialize_orphan(
        fixture.root.path(),
        &support::request(
            project.clone(),
            "# original\n",
            support::actor("conflict"),
            12,
        ),
    );
    let reference = store.project_artifact().reference.clone();
    drop(lease);
    let path = fixture.root.path().join(&reference.path);
    let bytes = std::fs::read(&path).unwrap();
    let before = support::current_cut(&store);
    let before_tree = support::authority_tree(&fixture.root.path().join(".keelume"));
    let error = fixture
        .execute(project, "# different", support::actor("conflict"), 12)
        .unwrap_err();
    assert_eq!(
        error.code(),
        ProjectBootstrapErrorCodeV1::ProjectConflict.as_str()
    );
    assert_eq!(std::fs::read(path).unwrap(), bytes);
    assert_eq!(support::current_cut(&store), before);
    assert_eq!(
        support::authority_tree(&fixture.root.path().join(".keelume")),
        before_tree
    );
}

#[test]
fn unsupported_later_owner_never_turns_into_bootstrap_exact() {
    use keelume_model::current::{
        BeforeRoots, CurrentEventPayload, OwnerDelta, profile::CurrentOwner,
    };
    use std::io::Write;
    for typed_current in [false, true] {
        let fixture = support::RepositoryFixture::new("P");
        let project = support::project("P", "Project P");
        let actor = support::actor("retry-contract");
        let first = fixture
            .execute(project.clone(), "# Project P", actor.clone(), 1)
            .unwrap();
        let profile = crate::read_view::acquisition::current_profile();
        let (store, source) =
            Store::open_current_v2(StoreRoot::new(fixture.root.path().to_owned()), &profile)
                .unwrap();
        let mut lease = store.acquire_current_writer_v2(&profile).unwrap();
        let payload = if typed_current {
            CurrentEventPayload {
                payload_version: 3,
                profile: profile.clone(),
                operation_address: support::operation_address(store.generation_id(), 99),
                route: ValidatedText::new("fixture.unsupported_owner").unwrap(),
                request_fingerprint: support::operation(99),
                before_roots: BeforeRoots::Initialized(source.roots().to_vec()),
                after_roots: source.roots().to_vec(),
                deltas: vec![OwnerDelta {
                    owner: CurrentOwner::Bootstrap,
                    delta_version: 3,
                    payload: CanonicalPayload::new(b"{}".to_vec()).unwrap(),
                }],
                first_result: CanonicalPayload::new(b"{}".to_vec()).unwrap(),
            }
            .to_payload()
            .unwrap()
        } else {
            CanonicalPayload::new(b"{}".to_vec()).unwrap()
        };
        let draft = EventDraft {
            protocol: keelume_model::NG_PROTOCOL.to_owned(),
            generation_id: store.generation_id().clone(),
            operation_id: support::operation(99),
            actor: support::actor("later-event-fixture"),
            action: ValidatedText::new("fixture.unsupported_owner").unwrap(),
            subjects: vec![ObjectRef::Project {
                project_id: project.id.clone(),
            }],
            artifacts: Vec::new(),
            payload,
        };
        if typed_current {
            let (_, is_new, locator) = store
                .append_current_v2(&mut lease, &source, draft, None)
                .unwrap()
                .into_parts();
            assert!(is_new);
            locator.unwrap();
        } else {
            // Deliberate physical corruption in this disposable fixture: the
            // event chain is encoded, but its payload is no current envelope.
            // This preview has no admission or committed-receipt authority.
            let preview = draft
                .canonical_bytes_preview(
                    source.cut().last_sequence + 1,
                    source.cut().last_digest.clone(),
                )
                .unwrap();
            let path = fixture.root.path().join(format!(
                ".keelume/segments-v1/{:020}.jsonl",
                source.active_segment_ordinal(),
            ));
            std::fs::OpenOptions::new()
                .append(true)
                .open(path)
                .unwrap()
                .write_all(preview.bytes())
                .unwrap();
        }
        drop(lease);
        let authority = fixture.root.path().join(".keelume");
        let before = support::authority_tree(&authority);
        let error = fixture
            .execute(project, "# Project P", actor, 1)
            .unwrap_err();
        assert_eq!(error.code(), "recovery_required");
        assert!(error.committed_response().is_none());
        assert_eq!(support::authority_tree(&authority), before);
        if typed_current {
            assert_eq!(support::current_cut(&store).last_sequence, 2);
        } else {
            assert!(store.acquire_current_v2(&profile).is_err());
        }
        let mut paths = std::fs::read_dir(authority.join("segments-v1"))
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| {
                path.extension()
                    .is_some_and(|extension| extension == "jsonl")
            })
            .collect::<Vec<_>>();
        paths.sort();
        let mut events = Vec::<serde_json::Value>::new();
        for path in paths {
            let bytes = std::fs::read(path).unwrap();
            for line in bytes
                .split(|byte| *byte == b'\n')
                .filter(|line| !line.is_empty())
            {
                events.push(serde_json::from_slice(line).unwrap());
            }
        }
        assert_eq!(events.len(), 2);
        assert_eq!(
            events[0]["event_digest"],
            serde_json::json!(first.event().event_digest)
        );
        assert_eq!(events[1]["sequence"], 2);
        assert_eq!(events[1]["previous_digest"], events[0]["event_digest"]);
    }
}
