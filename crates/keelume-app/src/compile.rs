use crate::error::AppError;
#[cfg(test)]
use keelume_engine::{ActiveSelection, CompilationInput, Engine, EngineError, EngineErrorCode};
#[cfg(test)]
use keelume_store::Store;
#[cfg(test)]
use std::collections::BTreeMap;

pub(crate) fn aggregate_profile_error() -> AppError {
    AppError::not_yet_migrated(
        "NG-004/NG-006",
        "legacy aggregate current adapter; use the named delivered current-owner routes",
    )
}

#[cfg(all(test, not(debug_assertions)))]
#[path = "compile/tests/v01_benchmark.rs"]
mod v01_benchmark;

#[cfg(test)]
#[path = "compile/tests/phase_work_contract.rs"]
mod phase_work_contract;
#[cfg(test)]
#[path = "compile/tests/store_compilation_contract.rs"]
mod store_compilation_contract;
#[cfg(test)]
#[path = "compile/tests/verified_replay_support.rs"]
mod verified_replay_support;

#[cfg(test)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct CompilerPhaseWorkV1 {
    authority_replay_handoffs: usize,
    referenced_artifact_loads: usize,
    semantic_projections: usize,
    compile_handoffs: usize,
}

#[cfg(test)]
thread_local! {
    static PHASE_WORK: std::cell::RefCell<CompilerPhaseWorkV1> =
        std::cell::RefCell::new(CompilerPhaseWorkV1::default());
}

#[cfg(test)]
pub(crate) fn load_store(
    store: &Store,
    selection: ActiveSelection,
) -> Result<CompilationInput, AppError> {
    let view = store.verified_replay_view().map_err(store_error)?;
    load_references(store, view.referenced_artifacts(), selection)
}

#[cfg(test)]
pub(crate) fn from_store(store: &Store, selection: ActiveSelection) -> Result<Engine, AppError> {
    let input = load_store(store, selection)?;
    #[cfg(test)]
    PHASE_WORK.with(|work| work.borrow_mut().compile_handoffs += 1);
    Engine::from_input(input).map_err(AppError::from)
}

/// Consume an already acquired snapshot without introducing another replay.
#[cfg(test)]
pub(crate) fn load_snapshot(
    store: &Store,
    snapshot: &keelume_store::replay::AuthoritySnapshot,
    selection: ActiveSelection,
) -> Result<CompilationInput, AppError> {
    #[cfg(test)]
    PHASE_WORK.with(|work| work.borrow_mut().authority_replay_handoffs += 1);
    load_references(store, &snapshot.referenced_artifacts, selection)
}

/// Consume only the Store's owned, exact-reference acquisition; never reopen
/// artifacts while composing a read frame.
#[cfg(test)]
pub(crate) fn load_acquisition(
    source: &keelume_store::read::OwnedReadAcquisition,
    selection: ActiveSelection,
) -> Result<CompilationInput, AppError> {
    let mut input = CompilationInput::new(selection);
    for reference in source.snapshot().referenced_artifacts.values() {
        input.append_artifact(source.artifact(reference).map_err(store_error)?.clone())?;
    }
    Ok(input)
}

#[cfg(test)]
fn load_references(
    store: &Store,
    references: &BTreeMap<String, keelume_model::artifact::ArtifactRef>,
    selection: ActiveSelection,
) -> Result<CompilationInput, AppError> {
    let mut input = CompilationInput::new(selection);
    for reference in references.values() {
        #[cfg(test)]
        PHASE_WORK.with(|work| work.borrow_mut().referenced_artifact_loads += 1);
        let artifact = store.read_artifact(reference).map_err(store_error)?;
        #[cfg(test)]
        PHASE_WORK.with(|work| work.borrow_mut().semantic_projections += 1);
        input.append_artifact(artifact)?;
    }
    Ok(input)
}

#[cfg(test)]
pub(crate) fn store_error(error: keelume_store::StoreError) -> AppError {
    let domain = EngineError {
        code: EngineErrorCode::Store,
        detail: format!("{}: {}", error.code, error.detail),
    };
    AppError::from(domain)
        .with_cause(AppError::from(error))
        .with_stage("compile_store_acquisition")
}
