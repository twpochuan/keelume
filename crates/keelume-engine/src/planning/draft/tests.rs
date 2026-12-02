#[path = "tests/pure_replay_contract.rs"]
mod pure_replay_contract;
#[path = "tests/pure_support.rs"]
mod support;

use super::{
    CandidateRevisionAuthorization, PlanningCommand, PlanningErrorCode, PlanningState, codec,
    reducer,
};
use keelume_model::{DeclarationState, Sha256Digest};

// Reducer and request-preimage policy only. No publication, origin, current
// restoration, reviewer admission or owner Exact result is constructed here.
#[test]
fn pure_frozen_correction_preserves_latest_semantic_guards() {
    let (state, frozen) = frozen_values();
    let unchanged = support::plan("P", 3, DeclarationState::Frozen, "Initial", None, Some("T"));
    let correction =
        |candidate: keelume_model::PlanRevision, previous, prior_digest, replacement| {
            PlanningCommand::ReviseFrozenPlan {
                authorization: CandidateRevisionAuthorization::new(
                    previous,
                    prior_digest,
                    support::digest_digit('2'),
                    support::digest_digit('3'),
                    replacement,
                    support::digest_digit('6'),
                )
                .unwrap(),
                candidate,
                markdown_body: "# Correction\n".into(),
            }
        };
    let before = state.clone();
    let semantic = frozen.reference.semantic_digest.clone();
    assert_eq!(
        reducer::validate_command(
            &state,
            &correction(
                unchanged.clone(),
                support::plan_ref("P", 2),
                semantic.clone(),
                semantic.clone()
            )
        )
        .unwrap_err()
        .code,
        PlanningErrorCode::CandidateCorrectionUnchanged
    );
    let mut changed = unchanged;
    changed.goal = support::text("Corrected");
    let changed_semantic = semantic_digest(&changed);
    let good = correction(
        changed.clone(),
        support::plan_ref("P", 2),
        semantic.clone(),
        changed_semantic.clone(),
    );
    reducer::validate_command(&state, &good).unwrap();
    for (previous, prior, replacement, code) in [
        (
            support::plan_ref("P", 1),
            semantic.clone(),
            changed_semantic.clone(),
            PlanningErrorCode::NotLatestFrozen,
        ),
        (
            support::plan_ref("P", 2),
            support::digest_digit('7'),
            changed_semantic.clone(),
            PlanningErrorCode::PublicationRequired,
        ),
        (
            support::plan_ref("P", 2),
            semantic.clone(),
            support::digest_digit('7'),
            PlanningErrorCode::PublicationRequired,
        ),
    ] {
        assert_eq!(
            reducer::validate_command(
                &state,
                &correction(changed.clone(), previous, prior, replacement)
            )
            .unwrap_err()
            .code,
            code
        );
        assert_eq!(state, before);
    }
    let corrected = support::transition(&state, &good, 3);
    assert_eq!(state, before, "pure transition cannot mutate its input");
    let records = &corrected.plans[&keelume_model::PlanId::new("P").unwrap()];
    assert_eq!(records.len(), 3);
    assert_eq!(records[1].semantic_digest, semantic);
    assert_eq!(records[2].previous, Some(support::plan_ref("P", 2)));
    assert_eq!(corrected.selected_plan(), None);
}

#[test]
fn pure_planning_request_digest_binds_confirmation_command_and_workspace() {
    let (state, _) = frozen_values();
    let command = PlanningCommand::SavePlanDraft {
        previous: None,
        candidate: support::plan("Q", 1, DeclarationState::Draft, "Goal", None, None),
        markdown_body: "# Q\n".into(),
    };
    let request = support::envelope(1, state.root.clone(), command, "Synthetic confirmation");
    let workspace = support::digest_digit('6');
    let digest = |request: &super::PlanningCommandEnvelope, binding: &Sha256Digest| {
        codec::request_digest(
            &request.actor,
            &request.command,
            &request.confirmation,
            &request.expected_root,
            binding,
        )
        .unwrap()
    };
    let expected = digest(&request, &workspace);
    for field in 0..6 {
        let mut changed = request.clone();
        match field {
            0 => {
                changed.actor = keelume_model::ActorRef {
                    session_id: keelume_model::ActorId::new("other").unwrap(),
                    agent_id: None,
                }
            }
            1 => {
                changed.confirmation.actor.session_id =
                    keelume_model::ActorId::new("other").unwrap()
            }
            2 => changed.confirmation.statement = support::text("Different confirmation"),
            3 => changed.expected_root = super::PlanningStateRoot(support::digest_digit('0')),
            4 => {
                let PlanningCommand::SavePlanDraft { markdown_body, .. } = &mut changed.command
                else {
                    unreachable!()
                };
                *markdown_body = "Different body".into();
            }
            _ => {
                let PlanningCommand::SavePlanDraft { candidate, .. } = &mut changed.command else {
                    unreachable!()
                };
                candidate.goal = support::text("Different goal");
            }
        }
        assert_ne!(digest(&changed, &workspace), expected);
    }
    assert_ne!(digest(&request, &support::digest_digit('7')), expected);
}

fn frozen_values() -> (PlanningState, keelume_model::artifact::PublishedArtifact) {
    let initial = reducer::initial_state(support::project_id()).unwrap();
    let save = PlanningCommand::SavePlanDraft {
        previous: None,
        candidate: support::plan("P", 1, DeclarationState::Draft, "Initial", None, Some("T")),
        markdown_body: "# Draft\n".into(),
    };
    let draft = support::transition(&initial, &save, 1);
    let freeze = PlanningCommand::FreezePlan {
        previous: support::plan_ref("P", 1),
        candidate: support::plan("P", 2, DeclarationState::Frozen, "Initial", None, Some("T")),
        markdown_body: "# Frozen\n".into(),
    };
    (
        support::transition(&draft, &freeze, 2),
        support::artifact(&freeze, 2),
    )
}

fn semantic_digest(plan: &keelume_model::PlanRevision) -> Sha256Digest {
    crate::compile::sha256(
        &crate::Compiler::semantic_projection(
            &keelume_model::declaration::DeclarationPayload::Plan(plan.clone()),
        )
        .unwrap(),
    )
}

// Shared only by owner-local tests of retained comparators. These transitions
// construct plain values; they do not acquire approval or native provenance.
pub(super) fn review_controlled_values() -> Vec<(
    PlanningState,
    keelume_model::artifact::PublishedArtifact,
    PlanningCommand,
)> {
    use super::{FrozenCandidateAuthorization, SupersessionAuthorization};
    let (frozen, artifact) = frozen_values();
    let semantic = artifact.reference.semantic_digest.clone();
    let revised = support::plan(
        "P",
        3,
        DeclarationState::Frozen,
        "Corrected",
        None,
        Some("T"),
    );
    let revise = PlanningCommand::ReviseFrozenPlan {
        authorization: CandidateRevisionAuthorization::new(
            support::plan_ref("P", 2),
            semantic.clone(),
            support::digest_number(8201),
            support::digest_number(8202),
            semantic_digest(&revised),
            support::digest_digit('6'),
        )
        .unwrap(),
        candidate: revised,
        markdown_body: "# Pure correction input\n".into(),
    };
    let approve = PlanningCommand::ApprovePlan {
        authorization: FrozenCandidateAuthorization::new(
            support::plan_ref("P", 2),
            semantic.clone(),
            support::digest_number(8203),
            support::digest_number(8204),
            support::digest_digit('6'),
        )
        .unwrap(),
        candidate: support::plan(
            "P",
            3,
            DeclarationState::Approved,
            "Initial",
            None,
            Some("T"),
        ),
        markdown_body: "# Pure approval input\n".into(),
    };
    let approved = support::transition(&frozen, &approve, 3);
    let approved_artifact = support::artifact(&approve, 3);
    let supersede = PlanningCommand::SupersedePlan {
        authorization: SupersessionAuthorization::new(
            support::plan_ref("P", 3),
            semantic,
            support::digest_number(8205),
        )
        .unwrap(),
        candidate: support::plan(
            "P",
            4,
            DeclarationState::Superseded,
            "Initial",
            None,
            Some("T"),
        ),
        markdown_body: "# Pure supersession input\n".into(),
    };
    vec![
        (frozen.clone(), artifact.clone(), revise),
        (frozen, artifact, approve),
        (approved, approved_artifact, supersede),
    ]
}

#[test]
fn pure_review_controlled_source_drift_is_rejected_without_mutation() {
    for (state, artifact, command) in review_controlled_values() {
        let before = state.clone();
        super::replay::require_preserved_plan_sources(&state, &command, Some(&artifact)).unwrap();
        let mut drifted = command.clone();
        let candidate = match &mut drifted {
            PlanningCommand::ReviseFrozenPlan { candidate, .. }
            | PlanningCommand::ApprovePlan { candidate, .. }
            | PlanningCommand::SupersedePlan { candidate, .. } => candidate,
            _ => unreachable!(),
        };
        candidate
            .sources
            .push(support::source("changed-provenance", Some('9')));
        assert_eq!(
            super::replay::require_preserved_plan_sources(&state, &drifted, Some(&artifact))
                .unwrap_err()
                .code,
            PlanningErrorCode::IllegalTransition
        );
        assert_eq!(state, before);
        super::replay::require_preserved_plan_sources(&state, &command, Some(&artifact)).unwrap();
    }
}

#[test]
fn pure_approval_and_supersession_preserve_latest_semantic_and_selection_guards() {
    use super::{FrozenCandidateAuthorization, SupersessionAuthorization};
    let (frozen, artifact) = frozen_values();
    let semantic = artifact.reference.semantic_digest.clone();
    let approval = |previous, candidate: keelume_model::PlanRevision, approved_digest| {
        PlanningCommand::ApprovePlan {
            authorization: FrozenCandidateAuthorization::new(
                previous,
                approved_digest,
                support::digest_number(8101),
                support::digest_number(8102),
                support::digest_number(8103),
            )
            .unwrap(),
            candidate,
            markdown_body: "# Pure approval input\n".into(),
        }
    };
    let candidate = support::plan(
        "P",
        3,
        DeclarationState::Approved,
        "Initial",
        None,
        Some("T"),
    );
    let approve = approval(
        support::plan_ref("P", 2),
        candidate.clone(),
        semantic.clone(),
    );
    reducer::validate_command(&frozen, &approve).unwrap();
    let before = frozen.clone();
    let mut changed = candidate.clone();
    changed.goal = support::text("Unreviewed semantic change");
    let mut wrong_state = candidate.clone();
    wrong_state.state = DeclarationState::Draft;
    for (command, code) in [
        (
            approval(
                support::plan_ref("P", 1),
                candidate.clone(),
                semantic.clone(),
            ),
            PlanningErrorCode::NotLatestFrozen,
        ),
        (
            approval(support::plan_ref("P", 2), changed, semantic.clone()),
            PlanningErrorCode::SemanticTransitionChanged,
        ),
        (
            approval(support::plan_ref("P", 2), wrong_state, semantic.clone()),
            PlanningErrorCode::IllegalTransition,
        ),
        (
            approval(
                support::plan_ref("P", 2),
                candidate,
                support::digest_number(8199),
            ),
            PlanningErrorCode::PublicationRequired,
        ),
    ] {
        assert_eq!(
            reducer::validate_command(&frozen, &command)
                .unwrap_err()
                .code,
            code
        );
        assert_eq!(frozen, before);
    }
    let corrected_candidate = support::plan(
        "P",
        3,
        DeclarationState::Frozen,
        "Corrected",
        None,
        Some("T"),
    );
    let corrected = support::transition(
        &frozen,
        &PlanningCommand::ReviseFrozenPlan {
            authorization: CandidateRevisionAuthorization::new(
                support::plan_ref("P", 2),
                semantic.clone(),
                support::digest_number(8104),
                support::digest_number(8105),
                semantic_digest(&corrected_candidate),
                support::digest_number(8103),
            )
            .unwrap(),
            candidate: corrected_candidate,
            markdown_body: "# Pure correction input\n".into(),
        },
        3,
    );
    let corrected_before = corrected.clone();
    assert_eq!(
        reducer::validate_command(&corrected, &approve)
            .unwrap_err()
            .code,
        PlanningErrorCode::NotLatestFrozen
    );
    assert_eq!(corrected, corrected_before);
    let approved = support::transition(&frozen, &approve, 3);
    assert_eq!(frozen, before);
    assert_eq!(approved.selected_plan(), None, "approval must not select");
    assert_eq!(
        approved.plans[&keelume_model::PlanId::new("P").unwrap()][..2],
        frozen.plans[&keelume_model::PlanId::new("P").unwrap()]
    );
    assert_eq!(
        reducer::validate_command(&approved, &approve)
            .unwrap_err()
            .code,
        PlanningErrorCode::NotLatestFrozen
    );
    let supersession = |previous, candidate: keelume_model::PlanRevision, approved_digest| {
        PlanningCommand::SupersedePlan {
            authorization: SupersessionAuthorization::new(
                previous,
                approved_digest,
                support::digest_number(8106),
            )
            .unwrap(),
            candidate,
            markdown_body: "# Pure supersession input\n".into(),
        }
    };
    let superseded_candidate = support::plan(
        "P",
        4,
        DeclarationState::Superseded,
        "Initial",
        None,
        Some("T"),
    );
    let supersede = supersession(
        support::plan_ref("P", 3),
        superseded_candidate.clone(),
        semantic.clone(),
    );
    reducer::validate_command(&approved, &supersede).unwrap();
    let selected = support::transition(
        &approved,
        &PlanningCommand::SelectPlan {
            previous_selection: None,
            selected_plan: support::plan_ref("P", 3),
        },
        4,
    );
    let selected_before = selected.clone();
    assert_eq!(
        reducer::validate_command(&selected, &supersede)
            .unwrap_err()
            .code,
        PlanningErrorCode::SelectedSupersession
    );
    assert_eq!(selected, selected_before);
    let mut changed = superseded_candidate.clone();
    changed.goal = support::text("Changed supersession semantics");
    let mut wrong_state = superseded_candidate.clone();
    wrong_state.state = DeclarationState::Frozen;
    let approved_before = approved.clone();
    for (command, code) in [
        (
            supersession(
                support::plan_ref("P", 2),
                superseded_candidate.clone(),
                semantic.clone(),
            ),
            PlanningErrorCode::PublicationRequired,
        ),
        (
            supersession(support::plan_ref("P", 3), changed, semantic.clone()),
            PlanningErrorCode::SemanticTransitionChanged,
        ),
        (
            supersession(support::plan_ref("P", 3), wrong_state, semantic.clone()),
            PlanningErrorCode::IllegalTransition,
        ),
        (
            supersession(
                support::plan_ref("P", 3),
                superseded_candidate,
                support::digest_number(8199),
            ),
            PlanningErrorCode::PublicationRequired,
        ),
    ] {
        assert_eq!(
            reducer::validate_command(&approved, &command)
                .unwrap_err()
                .code,
            code
        );
        assert_eq!(approved, approved_before);
    }
    let superseded = support::transition(&approved, &supersede, 4);
    assert_eq!(approved, approved_before);
    let records = &superseded.plans[&keelume_model::PlanId::new("P").unwrap()];
    assert_eq!(records.len(), 4);
    assert_eq!(records[3].state, DeclarationState::Superseded);
    assert_eq!(records[3].previous, Some(support::plan_ref("P", 3)));
    assert_eq!(records[3].semantic_digest, semantic);
    assert_eq!(superseded.selected_plan(), None);
}

#[test]
fn retired_planning_binding_refuses_append_origin_and_successor_receipt() {
    use super::{PlanningReplayV1, PlanningReviewOriginFactsV1};
    use keelume_model::event::{EventReceipt, StoredEvent};
    let (project, genesis) = crate::project_bootstrap::test_observation::genesis("PROJECT");
    let replay = PlanningReplayV1::from_referenced_project(Some(project.clone())).unwrap();
    replay
        .validate_event_source(std::slice::from_ref(&genesis))
        .unwrap();
    assert!(replay.state().plans.is_empty());
    assert!(replay.state().surveys.is_empty());
    assert!(replay.state().selected_plan().is_none());
    let commit = keelume_model::GitCommitId::new("1".repeat(40)).unwrap();
    let binding = keelume_model::WorkspaceBinding {
        project_id: project.id.clone(),
        canonical_root: keelume_model::OpaqueLocator::new("/engine/canonical").unwrap(),
        implementation_root: keelume_model::OpaqueLocator::new("/engine/implementation").unwrap(),
        git_common_dir: keelume_model::OpaqueLocator::new("/engine/git").unwrap(),
        head: keelume_model::GitHead::Detached {
            commit: commit.clone(),
        },
        base_commit: commit,
    };
    let candidate = support::plan(
        "P",
        1,
        DeclarationState::Draft,
        "Retired declaration",
        None,
        None,
    );
    let command = PlanningCommand::SavePlanDraft {
        previous: None,
        candidate: candidate.clone(),
        markdown_body: "# Synthetic policy value\n".into(),
    };
    let envelope = support::envelope(
        100,
        replay.state().root.clone(),
        command,
        "Prepare old payload only",
    );
    let mut artifact = support::artifact(&envelope.command, 100);
    artifact.reference.generation_id = genesis.generation_id.clone();
    // Production pure preparation, not live admission, a completed origin, or publication.
    let prepared = replay
        .prepare_publication_from_events(&binding, &envelope, None, std::slice::from_ref(&genesis))
        .unwrap()
        .prepare_event(Some(&artifact))
        .unwrap();
    let event = StoredEvent {
        sequence: 2,
        previous_digest: Some(genesis.event_digest.clone()),
        operation_id: prepared.operation_id().clone(),
        actor: keelume_model::DeclaredRef::new("engine-retired-planning").unwrap(),
        action: prepared.action().clone(),
        subjects: prepared.subjects().to_vec(),
        artifacts: prepared.artifacts().to_vec(),
        payload: prepared.payload().clone(),
        ..genesis.clone()
    };
    let reject = |error: super::PlanningError| {
        assert_eq!(error.code, PlanningErrorCode::InvalidEvent);
        assert!(error.detail.starts_with("not_yet_migrated:"));
    };
    // A read selector is not an owner receipt: selecting the artifact remains
    // lawful, while every authority-bearing guard below must refuse explicitly.
    assert_eq!(
        PlanningReplayV1::event_artifact_reference(&event).unwrap(),
        Some(&artifact.reference)
    );
    let decoded = codec::decode_planning_event(&event, Some(&artifact)).unwrap();
    let mut transition = reducer::validate_command(replay.state(), &envelope.command).unwrap();
    reject(
        super::replay::check_transition_participants(
            replay.state(),
            &event,
            &decoded,
            &mut transition,
            None,
        )
        .unwrap_err(),
    );
    reject(
        replay
            .preserved_plan_artifact_reference(&event, Some(&artifact))
            .err()
            .expect("predecessor selector must refuse"),
    );
    reject(
        replay
            .append_event(&event, Some(&artifact), None)
            .err()
            .expect("owner append must refuse"),
    );
    reject(
        replay
            .review_origin(
                &binding,
                &project,
                &candidate,
                false,
                PlanningReviewOriginFactsV1 {
                    events: std::slice::from_ref(&event),
                    replayed: &[],
                    artifacts: std::slice::from_ref(&artifact),
                },
            )
            .err()
            .expect("missing completed origin is not an accepted origin"),
    );
    reject(
        prepared
            .finish_current_successor(&EventReceipt::from(&event), &event, Some(&artifact))
            .err()
            .expect("raw new envelope is not an old owner receipt"),
    );
    reject(
        prepared
            .current_update(&event, Some(&artifact))
            .err()
            .expect("raw new envelope is not a current update"),
    );
    let timeline = replay.clone().into_snapshot().selections;
    reject(
        prepared
            .selection_successor(&timeline, &event)
            .err()
            .expect("retired event is not a selection successor"),
    );
    assert!(
        replay.state().plans.is_empty(),
        "failed append cannot create empty-success state or records"
    );
}
