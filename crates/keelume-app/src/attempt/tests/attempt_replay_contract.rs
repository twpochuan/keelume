use crate::attempt::service::AttemptService;
use crate::test_support::planning as planning_support;
use keelume_engine::{
    AttemptCommandEnvelopeV1, AttemptCommandV1, AttemptErrorCodeV1, AttemptObjectKeyV1,
};
use keelume_model::canonical::CanonicalPayload;
use keelume_model::canonicalize_json_value_v1;
use keelume_model::{AttemptId, ObjectRef, ValidatedText};
use keelume_store::ledger::EventDraft;

#[test]
fn attempt_error_catalog_conflict_and_corrupt_replay() {
    use AttemptErrorCodeV1::*;
    let code_catalog = [
        (StoreWorkspaceMismatch, "store_workspace_mismatch"),
        (ProjectMismatch, "project_mismatch"),
        (NoSelectedPlan, "no_selected_plan"),
        (SelectedPlanMismatch, "selected_plan_mismatch"),
        (WorkPackageSpecNotCurrent, "work_package_spec_not_current"),
        (WorkPackageNotInPlan, "work_package_not_in_plan"),
        (DependencyNotAccepted, "dependency_not_accepted"),
        (StartQuoteMismatch, "start_quote_mismatch"),
        (
            CapsuleAuthorizationMismatch,
            "capsule_authorization_mismatch",
        ),
        (HumanConfirmationRequired, "human_confirmation_required"),
        (ConfirmationMismatch, "confirmation_mismatch"),
        (WorkspaceIdentityMismatch, "workspace_identity_mismatch"),
        (StaleBase, "stale_base"),
        (BranchModeChanged, "branch_mode_changed"),
        (DirtyStart, "dirty_start"),
        (PathCollision, "path_collision"),
        (WorksetChanged, "workset_changed"),
        (PathOutsideScope, "path_outside_scope"),
        (ProtectedPath, "protected_path"),
        (IgnoredPath, "ignored_path"),
        (EmptyFixedDiff, "empty_fixed_diff"),
        (FixedCommitChanged, "fixed_commit_changed"),
        (ReviewerNotIndependent, "reviewer_not_independent"),
        (FixedDiffMismatch, "fixed_diff_mismatch"),
        (IllegalTransition, "illegal_transition"),
        (StaleStateRoot, "stale_state_root"),
        (OperationConflict, "operation_conflict"),
        (CorruptAttemptEvent, "corrupt_attempt_event"),
        (CanonicalizationFailure, "canonicalization_failure"),
        (UpstreamAuthority, "upstream_authority"),
    ];
    for (code, literal) in code_catalog {
        assert_eq!(
            code.to_canonical_json_v1(),
            format!("\"{literal}\"").into_bytes()
        );
    }

    let mut fixture = planning_support::Fixture::new();
    let initial = AttemptService::load(&fixture.store, &fixture.authority).unwrap();
    let planning_event = fixture
        .store
        .replay_authority()
        .unwrap()
        .events
        .last()
        .unwrap()
        .clone();
    let source = fixture.store.acquire_read().unwrap();
    let replay = keelume_engine::attempt::replay::AttemptReplayV1::replay(
        planning_support::project_id(),
        &source.snapshot().events,
    )
    .unwrap();
    let conflict = match replay.open_command(AttemptCommandEnvelopeV1 {
        modern: None,
        operation_id: planning_event.operation_id.clone(),
        // Independent command input, not a StoredEvent declaration bridge.
        actor: fixture.actor.clone(),
        expected_state_root: initial.state_root().clone(),
        command: AttemptCommandV1::Submit {
            attempt_id: AttemptId::new("CONFLICT").unwrap(),
        },
    }) {
        Err(error) => error,
        Ok(_) => panic!("another owner's operation must be rejected at opening"),
    };
    assert_eq!(conflict.code, AttemptErrorCodeV1::OperationConflict);
    assert_eq!(
        conflict.object,
        Some(AttemptObjectKeyV1::Operation(Some(
            planning_event.operation_id
        )))
    );

    let attempt_id = AttemptId::new("CORRUPT").unwrap();
    let malformed = CanonicalPayload::new(
        canonicalize_json_value_v1(&serde_json::json!({
            "schema_version": 1,
            "action": "keelume.attempt.start"
        }))
        .unwrap(),
    )
    .unwrap();
    fixture
        .store
        .append_event(
            &mut fixture.lease,
            EventDraft {
                protocol: keelume_model::NG_PROTOCOL.to_owned(),
                generation_id: fixture.store.generation_id().clone(),
                operation_id: planning_support::digest_number(83_001),
                // Deliberately malformed owner input, not an owner-success fixture.
                actor: keelume_model::DeclaredRef::new("attempt-corruption-fixture").unwrap(),
                action: ValidatedText::new("keelume.attempt.start").unwrap(),
                subjects: vec![ObjectRef::Attempt {
                    attempt_id: attempt_id.clone(),
                }],
                artifacts: Vec::new(),
                payload: malformed,
            },
        )
        .unwrap();
    let replay = AttemptService::load(&fixture.store, &fixture.authority).unwrap_err();
    assert_eq!(replay.domain.code, AttemptErrorCodeV1::CorruptAttemptEvent);
    assert_eq!(replay.domain.object, None);
    assert_eq!(
        replay.domain.detail,
        "not_yet_migrated: Attempt event binding belongs to NG-004"
    );

    let claimed_object = AttemptObjectKeyV1::Attempt(Some(attempt_id));
    assert_eq!(
        String::from_utf8(claimed_object.to_canonical_json_v1()).unwrap(),
        "{\"kind\":\"attempt\",\"value\":\"CORRUPT\"}"
    );
}
