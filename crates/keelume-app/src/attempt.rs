//! Attempt read use cases with materialized, version-bound current results.
use crate::{
    AppOutput, OpenRequest,
    error::{AppError, AppErrorSource},
    read_view::{ReadVersion, WorksetReadPaths},
};
pub(crate) mod current;
pub(crate) mod git_probe;
pub(crate) mod loading;
pub mod mutation;
pub(crate) mod originals;
mod path_io;
pub(crate) mod save;
#[cfg(test)]
pub(crate) mod service;
use keelume_model::WorkPackageId;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// Read-only saved-generation prerequisite for a future Start, including a
/// separate implementation worktree. Canonical supplies live authority, while
/// implementation Git supplies the saved generation closure. The caller supplies
/// the actual current HEAD as base. Start readiness, runtime publication and
/// leases require fresh checks in their normal owner transactions.
pub fn acquire_saved_generation_baseline(
    roots: OpenRequest,
    generation_id: &keelume_model::GenerationId,
    base_commit: keelume_model::GitCommitId,
) -> Result<keelume_engine::attempt::workspace::AttemptCanonicalFactsV1, AppError> {
    let (store, source) = keelume_store::Store::open_current_v2(
        keelume_store::StoreRoot::new(roots.canonical_root.clone()),
        &crate::read_view::acquisition::current_profile(),
    )?;
    let view = crate::project_bootstrap::read::qualify(&store, source)?;
    if view.owners.is_none() {
        return Err(AppError::cli(
            "generation_baseline_not_saved",
            "genesis has not committed",
        ));
    }
    view.require_settled()?;
    let keelume_model::declaration::DeclarationPayload::Project(project) =
        &store.project_artifact().payload
    else {
        return Err(AppError::cli(
            "invalid_authority",
            "expected a checked Project",
        ));
    };
    let authority = keelume_git::WorkspaceAuthority::bind(keelume_git::WorkspaceRequest {
        locator: keelume_git::ProjectLocator {
            project_id: project.id.clone(),
            canonical_root: roots.canonical_root,
        },
        implementation_root: roots.implementation_root,
        base_commit: base_commit.clone(),
    })?;
    let universe = authority.scan_path_universe(keelume_git::RevalidationMode::PinnedHead)?;
    let facts = git_probe::observe_current_canonical_content(
        &store,
        &view.source,
        view.initialized()?,
        &authority,
        &universe,
        &base_commit,
        &[],
    )?;
    keelume_engine::attempt::workspace::validate_saved_generation_baseline(
        generation_id,
        authority.binding(),
        &facts,
    )?;
    view.check(&store)?;
    authority.revalidate(keelume_git::RevalidationMode::PinnedHead)?;
    Ok(facts)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRecoveryPlanRequest {
    schema_version: u64,
    actor: Value,
    attempt_id: String,
    #[serde(default, deserialize_with = "recovery_target_present")]
    target: Option<RawRecoveryPlanTarget>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRecoveryPlanTarget {
    implementation_root: std::path::PathBuf,
}

fn recovery_target_present<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<RawRecoveryPlanTarget>, D::Error> {
    RawRecoveryPlanTarget::deserialize(deserializer).map(Some)
}

pub struct AttemptRecoveryPlanRequestV1(());

impl AttemptRecoveryPlanRequestV1 {
    pub fn from_json_v1(bytes: &[u8]) -> Result<Self, AppError> {
        let raw: RawRecoveryPlanRequest = serde_json::from_slice(bytes)
            .map_err(|error| AppError::cli("invalid_request", error.to_string()))?;
        if raw.schema_version != 1 {
            return Err(AppError::cli("invalid_request", "schema_version must be 1"));
        }
        if raw
            .target
            .as_ref()
            .is_some_and(|target| !target.implementation_root.is_absolute())
        {
            return Err(AppError::cli(
                "invalid_request",
                "recovery target must be an absolute path",
            ));
        }
        crate::wire::actor(&raw.actor)?;
        keelume_model::AttemptId::new(raw.attempt_id)?;
        Ok(Self(()))
    }
}

/// The retired typed adapter rejects after its original wire validations.
pub fn recovery_plan(
    _canonical_root: &std::path::Path,
    _request: AttemptRecoveryPlanRequestV1,
) -> Result<AppOutput, AppError> {
    Err(crate::compile::aggregate_profile_error())
}

#[derive(Clone, Copy, Debug)]
pub enum AttemptReadV1 {
    Current,
    History,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawReadRequest {
    schema_version: u64,
    work_package_id: String,
    limit: Option<u64>,
    continuation: Option<AttemptReadContinuation>,
    live_paths: Option<Vec<String>>,
}

pub struct AttemptReadRequestV1 {
    kind: AttemptReadV1,
    work_package_id: WorkPackageId,
    limit: Option<u64>,
    continuation: Option<AttemptReadContinuation>,
    live_paths: Option<WorksetReadPaths>,
}

/// Untrusted wire identity, not a deserialized checked ReadVersion.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct AttemptReadContinuation {
    schema_version: u64,
    algorithm_version: u32,
    family: String,
    work_package_id: String,
    version: Value,
    state_root: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    selected_attempt_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    selected_record_root: Option<String>,
    next_offset: u64,
}

/// One work_package's current record, not the complete Attempt state or historical log.
#[derive(Debug)]
pub struct AttemptCurrentReadView {
    version: ReadVersion,
    value: Value,
}

impl AttemptCurrentReadView {
    pub fn acquire(roots: OpenRequest, work_package_id: WorkPackageId) -> Result<Self, AppError> {
        Self::acquire_paths(roots, work_package_id, None)
    }

    fn acquire_paths(
        roots: OpenRequest,
        work_package_id: WorkPackageId,
        live_paths: Option<WorksetReadPaths>,
    ) -> Result<Self, AppError> {
        let batch = crate::read_view::BatchReadView::acquire(
            roots,
            crate::read_view::BatchReadDemand {
                attempt: crate::read_view::AttemptReadDemand {
                    current: Some(work_package_id),
                    readiness: None,
                    live_paths,
                },
                ..Default::default()
            },
        )?;
        Ok(Self::from_batch(batch))
    }

    fn from_batch(batch: crate::read_view::BatchReadView) -> Self {
        Self {
            version: batch.version().clone(),
            value: json!(batch.attempt().current().expect("requested current result")),
        }
    }

    pub fn version(&self) -> &ReadVersion {
        &self.version
    }

    pub fn current(&self) -> &Value {
        &self.value
    }
}
impl AttemptReadRequestV1 {
    pub fn from_json_v1(kind: AttemptReadV1, bytes: &[u8]) -> Result<Self, AppError> {
        let raw: RawReadRequest = serde_json::from_slice(bytes).map_err(|error| {
            AppError::new(
                AppErrorSource::Cli,
                "invalid_request",
                Value::Null,
                error.to_string(),
            )
        })?;
        if raw.schema_version != 1 {
            return Err(AppError::new(
                AppErrorSource::Cli,
                "invalid_request",
                Value::Null,
                "schema_version must be 1",
            ));
        }
        let work_package_id = WorkPackageId::new(raw.work_package_id)?;
        let live_paths = WorksetReadPaths::from_wire(raw.live_paths)?;
        if live_paths.is_some()
            && (matches!(kind, AttemptReadV1::History)
                || raw.limit.is_some()
                || raw.continuation.is_some())
        {
            return Err(AppError::cli(
                "invalid_request",
                "live_paths is only available for unpaged current reads",
            ));
        }
        Ok(Self {
            kind,
            work_package_id,
            limit: raw.limit,
            continuation: raw.continuation,
            live_paths,
        })
    }
}

pub fn read(roots: OpenRequest, request: AttemptReadRequestV1) -> Result<AppOutput, AppError> {
    if matches!(request.kind, AttemptReadV1::Current)
        && request.limit.is_none()
        && request.continuation.is_none()
    {
        return AttemptCurrentReadView::acquire_paths(
            roots,
            request.work_package_id,
            request.live_paths,
        )
        .map(|view| AppOutput::new(view.value));
    }
    Err(crate::compile::aggregate_profile_error())
}

#[cfg(test)]
#[path = "attempt/tests/attempt_workspace_contract.rs"]
mod attempt_workspace_contract;

#[cfg(test)]
#[path = "attempt/tests/path_authority_contract.rs"]
mod path_authority_contract;

#[cfg(test)]
#[path = "attempt/tests/attempt_fixed_diff_contract.rs"]
mod attempt_fixed_diff_contract;

#[cfg(test)]
#[path = "attempt/tests/attempt_review_contract.rs"]
mod attempt_review_contract;

#[cfg(test)]
#[path = "attempt/tests/attempt_replay_contract.rs"]
mod attempt_replay_contract;
