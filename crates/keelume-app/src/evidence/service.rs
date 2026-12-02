//! Release benchmark replay of checked Evidence descriptors and their original inputs.
use super::git_input;
use crate::error::{AppError, EvidenceAcquisitionError};
use keelume_engine::evidence::{
    EvidenceCompiler, EvidenceErrorCodeV1, EvidenceErrorObjectV1, EvidenceErrorV1,
    EvidenceRecordV1, EvidenceStateV1,
};
use keelume_git::WorkspaceAuthority;
use keelume_store::{Store, replay::AuthoritySnapshot};
use std::path::Path;
pub(crate) struct EvidenceService;
impl EvidenceService {
    pub fn load(
        store: &Store,
        authority: &WorkspaceAuthority,
    ) -> Result<EvidenceStateV1, EvidenceAcquisitionError> {
        let loaded = load_internal(store, authority)?;
        validate_static_binding(store, authority, None, loaded.records())?;
        EvidenceCompiler::finish_state(loaded).map_err(Into::into)
    }
}

fn evidence_replay_error(error: AppError) -> EvidenceAcquisitionError {
    EvidenceAcquisitionError::from(EvidenceErrorV1::store(EvidenceErrorCodeV1::InvalidEvent))
        .with_cause(error.with_stage("evidence_replay_acquisition"))
}

pub(crate) fn load_internal(
    store: &Store,
    authority: &WorkspaceAuthority,
) -> Result<EvidenceStateV1, EvidenceAcquisitionError> {
    finish_loaded(store, authority, replay_internal(store, authority)?)
}

fn replay_internal(
    store: &Store,
    authority: &WorkspaceAuthority,
) -> Result<keelume_engine::evidence::EvidenceReplayV1, EvidenceAcquisitionError> {
    let snapshot = store.replay_authority().map_err(|error| {
        EvidenceAcquisitionError::from(EvidenceErrorV1::store(EvidenceErrorCodeV1::InvalidEvent))
            .with_cause(AppError::from(error).with_stage("evidence_replay_acquisition"))
    })?;
    let replay = replay_artifacts(store, &snapshot)?;
    validate_static_binding(store, authority, None, replay.records())?;
    Ok(replay)
}

fn replay_artifacts(
    store: &Store,
    snapshot: &AuthoritySnapshot,
) -> Result<keelume_engine::evidence::EvidenceReplayV1, EvidenceAcquisitionError> {
    let ledger = EvidenceCompiler::read_ledger(&snapshot.events)?;
    let mut artifacts = Vec::with_capacity(ledger.records().len());
    let mut preflight_stats = ledger.stats().clone();
    for index in 0..ledger.records().len() {
        let reference = ledger.artifact_reference(index, &snapshot.referenced_artifacts)?;
        let artifact = store.read_artifact(reference).map_err(|error| {
            EvidenceAcquisitionError::from(EvidenceErrorV1::store(
                EvidenceErrorCodeV1::InvalidEvent,
            ))
            .with_cause(AppError::from(error).with_stage("evidence_replay_acquisition"))
        })?;
        ledger.validate_artifact(
            index,
            &snapshot.referenced_artifacts,
            &artifact,
            &mut preflight_stats,
        )?;
        artifacts.push(artifact);
    }
    ledger
        .complete(&snapshot.referenced_artifacts, &artifacts)
        .map_err(Into::into)
}

fn finish_loaded(
    store: &Store,
    authority: &WorkspaceAuthority,
    replay: keelume_engine::evidence::EvidenceReplayV1,
) -> Result<EvidenceStateV1, EvidenceAcquisitionError> {
    let work_package_specs =
        crate::work_package_spec::service::load_semantic_witness_snapshot(store, authority)
            .map_err(evidence_replay_error)?;
    let (state, _) = complete_with_witnesses(store.root().as_path(), replay, &work_package_specs)?;
    Ok(state)
}

fn complete_with_witnesses(
    root: &Path,
    replay: keelume_engine::evidence::EvidenceReplayV1,
    work_package_specs: &keelume_engine::work_package_spec::WorkPackageSpecSemanticWitnessSnapshot,
) -> Result<(EvidenceStateV1, Vec<u64>), EvidenceAcquisitionError> {
    let mut io_stats = replay.stats().clone();
    let mut git_inputs = git_input::PersistedInputs::new(root);
    let mut observed = Vec::with_capacity(replay.records().len());
    for (index, record) in replay.records().iter().enumerate() {
        replay.validate_witness(index, work_package_specs)?;
        git_inputs.validate_persisted(
            record.manifest().implementation_commit(),
            record.manifest().read_entries(),
            &mut io_stats,
        )?;
        observed.push(record.manifest().read_entries().clone());
    }
    let sequences = replay.sequences().to_vec();
    let state = replay.complete_current(work_package_specs, &observed, &io_stats)?;
    Ok((state, sequences))
}

pub(crate) fn validate_static_binding(
    store: &Store,
    authority: &WorkspaceAuthority,
    requested_project: Option<&keelume_model::ProjectId>,
    records: &[EvidenceRecordV1],
) -> Result<(), EvidenceAcquisitionError> {
    validate_static_root(
        store.root().as_path(),
        authority,
        requested_project,
        records,
    )
}

fn validate_static_root(
    source_root: &Path,
    authority: &WorkspaceAuthority,
    requested_project: Option<&keelume_model::ProjectId>,
    records: &[EvidenceRecordV1],
) -> Result<(), EvidenceAcquisitionError> {
    let root = std::fs::canonicalize(source_root).map_err(|error| {
        EvidenceAcquisitionError::from(workspace_mismatch()).with_cause(AppError::io(
            "evidence_root_canonicalize",
            source_root,
            error,
        ))
    })?;
    if root != authority.canonical_root()
        || requested_project.is_some_and(|project| project != &authority.binding().project_id)
        || records
            .iter()
            .any(|record| record.manifest().project_id() != &authority.binding().project_id)
    {
        return Err(workspace_mismatch().into());
    }
    Ok(())
}

fn workspace_mismatch() -> EvidenceErrorV1 {
    EvidenceErrorV1::new(
        EvidenceErrorCodeV1::WorkspaceMismatch,
        Some(EvidenceErrorObjectV1::Workspace(
            "implementation".to_owned(),
        )),
    )
}
