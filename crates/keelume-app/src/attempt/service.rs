//! Store-backed Attempt replay for the native wire witnesses and release benchmark.
use crate::error::{AppError, AttemptAcquisitionError};
use keelume_engine::attempt::{
    AttemptErrorCodeV1, AttemptErrorV1, AttemptObjectKeyV1, AttemptStateV1, replay,
};
use keelume_git::WorkspaceAuthority;
use keelume_store::Store;
pub(crate) struct AttemptService;
impl AttemptService {
    pub fn load(
        store: &Store,
        authority: &WorkspaceAuthority,
    ) -> Result<AttemptStateV1, AttemptAcquisitionError> {
        let (project_id, snapshot) = load_inputs(store, authority)?;
        Ok(replay::AttemptReplayV1::replay(project_id, &snapshot.events)?.into_state())
    }
}

fn load_inputs(
    store: &Store,
    authority: &WorkspaceAuthority,
) -> Result<
    (
        keelume_model::ProjectId,
        keelume_store::replay::AuthoritySnapshot,
    ),
    AttemptAcquisitionError,
> {
    super::loading::validate_workspace_root(store.root().as_path(), authority, None)?;
    let snapshot = store.replay_authority().map_err(|error| {
        AttemptAcquisitionError::from(AttemptErrorV1::upstream("planning_store"))
            .with_cause(AppError::from(error).with_stage("attempt_store_replay"))
    })?;
    let planning =
        crate::planning::service::load_replay_snapshot(store, &snapshot).map_err(|error| {
            AttemptAcquisitionError::from(AttemptErrorV1::upstream(format!(
                "planning_{}",
                error.code()
            )))
            .with_cause(error)
        })?;
    let project_id = read_project_id(planning.state(), authority)?;
    Ok((project_id, snapshot))
}

fn read_project_id(
    planning: &keelume_engine::PlanningState,
    authority: &WorkspaceAuthority,
) -> Result<keelume_model::ProjectId, AttemptAcquisitionError> {
    if planning.project_id != authority.binding().project_id {
        return Err(AttemptErrorV1::local(
            AttemptErrorCodeV1::ProjectMismatch,
            Some(AttemptObjectKeyV1::Project(Some(
                authority.binding().project_id.clone(),
            ))),
        )
        .into());
    }
    Ok(planning.project_id.clone())
}
