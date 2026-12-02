//! Historical semantic witnesses required by the release-only V04 Evidence reader.
use crate::error::AppError;
use keelume_engine::planning::draft::PlanningReplayV1;
use keelume_engine::work_package_spec::{
    WorkPackageSpecErrorCodeV1, WorkPackageSpecErrorV1, WorkPackageSpecMutationV1,
    WorkPackageSpecObjectKeyV1, WorkPackageSpecPlanContextV1 as PlanContext,
    WorkPackageSpecReplayEventFactsV1, WorkPackageSpecReplayV1,
    WorkPackageSpecSemanticWitnessProjectionV1, WorkPackageSpecSemanticWitnessSnapshot,
};
use keelume_git::{RevalidationMode, WorkspaceAuthority};
use keelume_model::{PlanRef, ProjectId, artifact::PublishedArtifact};
use keelume_store::{Store, replay::AuthoritySnapshot};
use std::path::Path;

pub(crate) fn load_semantic_witness_snapshot(
    store: &Store,
    authority: &WorkspaceAuthority,
) -> Result<WorkPackageSpecSemanticWitnessSnapshot, AppError> {
    validate_workspace_root(store.root().as_path(), authority)?;
    let snapshot = store.replay_authority().map_err(map_store)?;
    let planning = load_planning_snapshot(store, &snapshot)?;
    let project = &authority.binding().project_id;
    if planning.state().project_id != *project {
        return Err(workspace_error().into());
    }
    let replay = replay_history(store, project, &snapshot, &planning)?;
    let planning = load_planning_snapshot(store, &snapshot)?;
    let mut contexts = Vec::<(PlanRef, PlanContext)>::new();
    let mut projection = WorkPackageSpecSemanticWitnessProjectionV1::new(replay);
    while let Some((_, plan_ref, artifact_ref)) = projection.next_revision() {
        if !contexts.iter().any(|(reference, _)| reference == &plan_ref) {
            contexts.push((
                plan_ref.clone(),
                load_plan_context(store, project, &snapshot, &planning, &plan_ref)?,
            ));
        }
        let context = &contexts
            .iter()
            .find(|(reference, _)| reference == &plan_ref)
            .expect("inserted context")
            .1;
        let artifact = store.read_artifact(&artifact_ref).map_err(map_store)?;
        projection.append_revision(context, &artifact)?;
    }
    projection.finish().map_err(AppError::from)
}

fn load_planning_snapshot(
    store: &Store,
    snapshot: &AuthoritySnapshot,
) -> Result<PlanningReplayV1, AppError> {
    crate::planning::service::load_replay_snapshot(store, snapshot).map_err(|error| {
        AppError::from(WorkPackageSpecErrorV1::upstream(format!(
            "planning_{}",
            error.code()
        )))
        .with_cause(error)
        .with_stage("work_package_spec_planning_load")
    })
}

fn replay_history(
    store: &Store,
    project: &ProjectId,
    snapshot: &AuthoritySnapshot,
    planning: &PlanningReplayV1,
) -> Result<WorkPackageSpecReplayV1, AppError> {
    let mut replay = WorkPackageSpecReplayV1::new(project.clone())?;
    for event in &snapshot.events {
        let artifact = replay_event_artifact(store, &replay, event)?;
        if !WorkPackageSpecReplayV1::is_work_package_spec_action(event.action.as_str()) {
            replay = replay.append_event(
                event,
                keelume_engine::work_package_spec::WorkPackageSpecReplayEventFactsV1 {
                    event_artifact: None,
                    plan_context: None,
                    previous_frozen_artifact: None,
                    frozen_artifact: None,
                },
            )?;
            continue;
        }
        let context = replay
            .event_context_reference(event, artifact.as_ref())?
            .map(|reference| load_plan_context(store, project, snapshot, planning, &reference))
            .transpose()?;
        replay = append_observed_event(store, replay, event, artifact.as_ref(), context.as_ref())?;
    }
    replay.finish().map_err(AppError::from)
}

fn replay_event_artifact(
    store: &Store,
    replay: &WorkPackageSpecReplayV1,
    event: &keelume_model::event::StoredEvent,
) -> Result<Option<PublishedArtifact>, AppError> {
    replay
        .event_artifact_reference(event)?
        .map(|reference| {
            store.read_artifact(&reference).map_err(|error| {
                AppError::from(invalid_event(event))
                    .with_cause(AppError::from(error))
                    .with_stage("work_package_spec_event_artifact")
            })
        })
        .transpose()
}

fn append_observed_event(
    store: &Store,
    replay: WorkPackageSpecReplayV1,
    event: &keelume_model::event::StoredEvent,
    artifact: Option<&keelume_model::artifact::PublishedArtifact>,
    context: Option<&PlanContext>,
) -> Result<WorkPackageSpecReplayV1, AppError> {
    let previous_artifact = replay
        .event_previous_frozen_artifact_reference(event, artifact, context)?
        .map(|reference| {
            store.read_artifact(&reference).map_err(|error| {
                AppError::from(WorkPackageSpecErrorV1::upstream(error.code.as_str()))
                    .with_cause(AppError::from(error))
                    .with_stage("work_package_spec_artifact_load")
            })
        })
        .transpose()?;
    let frozen_artifact = replay
        .event_frozen_artifact_reference(event, artifact, context, previous_artifact.as_ref())?
        .map(|reference| {
            store.read_artifact(&reference).map_err(|error| {
                AppError::from(WorkPackageSpecErrorV1::upstream(error.code.as_str()))
                    .with_cause(AppError::from(error))
                    .with_stage("work_package_spec_artifact_load")
            })
        })
        .transpose()?;
    replay
        .append_event(
            event,
            WorkPackageSpecReplayEventFactsV1 {
                event_artifact: artifact,
                plan_context: context,
                previous_frozen_artifact: previous_artifact.as_ref(),
                frozen_artifact: frozen_artifact.as_ref(),
            },
        )
        .map_err(AppError::from)
}

fn load_plan_context(
    store: &Store,
    project_id: &ProjectId,
    snapshot: &AuthoritySnapshot,
    planning: &PlanningReplayV1,
    requested: &PlanRef,
) -> Result<PlanContext, AppError> {
    let reference = PlanContext::plan_artifact_reference(planning, requested)?;
    let published = store.read_artifact(reference).map_err(map_store)?;
    PlanContext::validate_plan_before_project(planning, requested, &published)?;
    let project = load_project(store, snapshot, &planning.state().project_id)?;
    PlanContext::from_project_observations(planning, project_id, requested, &published, &project)
        .map_err(AppError::from)
}

fn validate_workspace_root(
    store_path: &Path,
    authority: &WorkspaceAuthority,
) -> Result<(), AppError> {
    authority
        .revalidate(RevalidationMode::PinnedHead)
        .map_err(|error| {
            AppError::from(workspace_error())
                .with_cause(AppError::from(error))
                .with_stage("work_package_spec_workspace_revalidate")
        })?;
    let store_root = std::fs::canonicalize(store_path).map_err(|error| {
        AppError::from(workspace_error()).with_cause(AppError::io(
            "work_package_spec_root_canonicalize",
            store_path,
            error,
        ))
    })?;
    if store_root != authority.canonical_root() && store_root != authority.implementation_root() {
        return Err(workspace_error().into());
    }
    WorkPackageSpecMutationV1::validate_workspace_binding(authority.binding())
        .map_err(AppError::from)
}

fn load_project(
    store: &Store,
    snapshot: &AuthoritySnapshot,
    project_id: &keelume_model::ProjectId,
) -> Result<PublishedArtifact, AppError> {
    for artifact in snapshot.referenced_artifacts.values() {
        let published = store.read_artifact(artifact).map_err(map_store)?;
        if PlanContext::matches_project_id(project_id, &published) {
            return Ok(published);
        }
    }
    Err(WorkPackageSpecErrorV1::local(
        WorkPackageSpecErrorCodeV1::PlanProvenanceMismatch,
        Some(WorkPackageSpecObjectKeyV1::Project(Some(json_value(
            project_id,
        )))),
    )
    .into())
}

fn map_store(error: keelume_store::StoreError) -> AppError {
    AppError::from(WorkPackageSpecErrorV1::upstream(format!(
        "store_{}",
        error.code.as_str()
    )))
    .with_cause(AppError::from(error))
    .with_stage("work_package_spec_store_acquisition")
}

fn json_value<T: serde::Serialize>(value: &T) -> serde_json::Value {
    serde_json::to_value(value).expect("validated value serializes")
}
fn workspace_error() -> WorkPackageSpecErrorV1 {
    WorkPackageSpecErrorV1::local(
        WorkPackageSpecErrorCodeV1::WorkspaceAuthority,
        Some(WorkPackageSpecObjectKeyV1::Workspace(None)),
    )
}

fn invalid_event(event: &keelume_model::event::StoredEvent) -> WorkPackageSpecErrorV1 {
    WorkPackageSpecErrorV1::local(
        WorkPackageSpecErrorCodeV1::InvalidEvent,
        Some(WorkPackageSpecObjectKeyV1::Event(Some(json_value(
            &event.event_digest,
        )))),
    )
}
