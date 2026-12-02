//! The Bootstrap owner's sole current state and committed-delta reducer.

use keelume_model::artifact::PublishedArtifact;
use keelume_model::canonical::{CanonicalPayload, parse_json_strict};
use keelume_model::current::{
    CurrentEventPayload, OwnerRoot, OwnerState,
    profile::{CurrentOwner, CurrentProfile},
};
use keelume_model::declaration::DeclarationPayload;
use keelume_model::{
    GenerationId, OperationEpoch, Project, Sha256Digest, SourceRef, canonicalize_json_value_v1,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{
    BootstrapInitRequest, ProjectBootstrapErrorCodeV1 as Code, ProjectBootstrapErrorV1 as Error,
};

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
struct BootstrapSemantic {
    project: Project,
    provenance: Vec<SourceRef>,
    operation_epoch: OperationEpoch,
    retired_through: u64,
}

/// Epoch classification alone grants neither absence nor permission to retry.
/// Retained results and named unresolved exceptions still require owner lookup.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OperationEpochStatus {
    Current,
    ClosedRetained,
    Retired,
    Future,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BootstrapCurrentV2 {
    generation_id: GenerationId,
    semantic: BootstrapSemantic,
    root: Sha256Digest,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSemantic {
    project: Value,
    provenance: Vec<Value>,
    operation_epoch: u64,
    retired_through: u64,
}

impl BootstrapCurrentV2 {
    pub const SUPPORTED_CURRENT_VERSION: u64 = 3;

    pub fn from_request(request: &BootstrapInitRequest) -> Result<Self, Error> {
        Self::new(
            request.generation_id()?,
            BootstrapSemantic {
                project: request.project().clone(),
                provenance: request.provenance().to_vec(),
                operation_epoch: OperationEpoch::INITIAL,
                retired_through: 0,
            },
        )
    }

    fn new(generation_id: GenerationId, semantic: BootstrapSemantic) -> Result<Self, Error> {
        if semantic.retired_through >= semantic.operation_epoch.get() {
            return Err(invalid(
                "retirement cannot include the current or a future epoch",
            ));
        }
        let preimage = canonicalize_json_value_v1(&json!({
            "domain": "keelume/current/bootstrap/v3",
            "project_id": semantic.project.id,
            "generation_id": generation_id,
            "state": semantic,
        }))
        .map_err(invalid)?;
        Ok(Self {
            generation_id,
            semantic,
            root: crate::compile::sha256(&preimage),
        })
    }

    pub fn root(&self) -> &Sha256Digest {
        &self.root
    }
    pub fn project(&self) -> &Project {
        &self.semantic.project
    }
    pub fn generation_id(&self) -> &GenerationId {
        &self.generation_id
    }

    pub fn operation_epoch(&self) -> OperationEpoch {
        self.semantic.operation_epoch
    }

    pub fn retired_through(&self) -> u64 {
        self.semantic.retired_through
    }

    pub fn classify_operation_epoch(&self, epoch: OperationEpoch) -> OperationEpochStatus {
        if epoch > self.operation_epoch() {
            OperationEpochStatus::Future
        } else if epoch == self.operation_epoch() {
            OperationEpochStatus::Current
        } else if epoch.get() <= self.retired_through() {
            OperationEpochStatus::Retired
        } else {
            OperationEpochStatus::ClosedRetained
        }
    }

    /// Admission for a newly prepared operation, not retained-result lookup.
    /// Callers must first check their generation and Project identity.
    pub fn require_current_operation_epoch(&self, epoch: OperationEpoch) -> Result<(), Error> {
        match self.classify_operation_epoch(epoch) {
            OperationEpochStatus::Current => Ok(()),
            OperationEpochStatus::ClosedRetained => Err(Error::new(
                Code::EpochClosed,
                "closed epoch cannot admit a new operation",
            )),
            OperationEpochStatus::Retired => Err(Error::new(
                Code::OperationRetired,
                "operation epoch is retired; historical outcome is not inferred",
            )),
            OperationEpochStatus::Future => Err(Error::new(
                Code::OperationEpochFuture,
                "operation epoch has not been opened",
            )),
        }
    }

    /// Prepare the next monotonic boundary. App must obtain the explicit
    /// maintenance authority and same-cut closure before durably installing it.
    /// Named pending items live in their owners, not a permanent receipt table.
    pub fn prepare_retention(
        &self,
        expected_root: &Sha256Digest,
        retired_through: u64,
    ) -> Result<Self, Error> {
        if expected_root != self.root()
            || retired_through < self.retired_through()
            || retired_through > self.operation_epoch().get()
        {
            return Err(invalid(
                "stale or nonmonotonic operation retirement boundary",
            ));
        }
        let next = self
            .operation_epoch()
            .get()
            .checked_add(1)
            .ok_or_else(|| invalid("operation epoch exhausted"))?;
        let mut semantic = self.semantic.clone();
        semantic.operation_epoch = OperationEpoch::new(next).map_err(invalid)?;
        semantic.retired_through = retired_through;
        Self::new(self.generation_id.clone(), semantic)
    }

    /// Rebuild only explicit original epoch facts against the unchanged decoded
    /// genesis. The retirement owner must compare the resulting original root;
    /// this is neither current admission nor inference from the later epoch.
    pub(super) fn at_retirement_source(
        &self,
        operation_epoch: OperationEpoch,
        retired_through: u64,
    ) -> Result<Self, Error> {
        let mut semantic = self.semantic.clone();
        semantic.operation_epoch = operation_epoch;
        semantic.retired_through = retired_through;
        Self::new(self.generation_id.clone(), semantic)
    }

    pub(super) fn has_same_genesis(&self, other: &Self) -> bool {
        self.generation_id == other.generation_id
            && self.semantic.project == other.semantic.project
            && self.semantic.provenance == other.semantic.provenance
    }

    pub fn owner_state(&self) -> Result<OwnerState, Error> {
        Ok(OwnerState {
            owner: CurrentOwner::Bootstrap,
            state_version: Self::SUPPORTED_CURRENT_VERSION,
            root: self.root.clone(),
            payload: payload(serde_json::to_value(&self.semantic).map_err(invalid)?)?,
        })
    }

    pub fn first_result(&self) -> Result<CanonicalPayload, Error> {
        payload(json!({
            "owner": "project_bootstrap", "project_id": self.semantic.project.id,
            "commitment_root": self.root,
        }))
    }

    /// Check the currently required Project dependency without replaying init admission.
    pub fn from_owner_state(
        project: &PublishedArtifact,
        state: &OwnerState,
    ) -> Result<Self, Error> {
        if state.owner != CurrentOwner::Bootstrap
            || state.state_version != Self::SUPPORTED_CURRENT_VERSION
        {
            return Err(invalid("unsupported Bootstrap current state"));
        }
        let raw: RawSemantic =
            serde_json::from_value(parse_json_strict(state.payload.as_bytes()).map_err(invalid)?)
                .map_err(invalid)?;
        let decoded_project =
            Project::from_json_v1(&canonicalize_json_value_v1(&raw.project).map_err(invalid)?)
                .map_err(invalid)?;
        let provenance = raw
            .provenance
            .into_iter()
            .map(|value| {
                SourceRef::from_json_v1(&canonicalize_json_value_v1(&value).map_err(invalid)?)
                    .map_err(invalid)
            })
            .collect::<Result<Vec<_>, Error>>()?;
        let DeclarationPayload::Project(expected) = &project.payload else {
            return Err(invalid("current Bootstrap dependency is not Project"));
        };
        let binding = project
            .project_init
            .as_ref()
            .ok_or_else(|| invalid("Project initialization binding missing"))?;
        if &decoded_project != expected || provenance != binding.provenance {
            return Err(invalid(
                "Bootstrap current state differs from its current Project dependency",
            ));
        }
        let value = Self::new(
            project.reference.generation_id.clone(),
            BootstrapSemantic {
                project: decoded_project,
                provenance,
                operation_epoch: OperationEpoch::new(raw.operation_epoch).map_err(invalid)?,
                retired_through: raw.retired_through,
            },
        )?;
        if value.root != state.root {
            return Err(invalid(
                "Bootstrap semantic root differs from the committed vector",
            ));
        }
        Ok(value)
    }

    /// Used for base+tail, postcommit continuation and cold recovery alike.
    /// Store checks event/anchor physics; this owner checks the typed delta.
    pub fn apply_committed_delta(
        current: &mut Option<Self>,
        project: &PublishedArtifact,
        event: &CurrentEventPayload,
    ) -> Result<(), Error> {
        let previous = current.as_ref().map(|state| {
            vec![OwnerRoot {
                owner: CurrentOwner::Bootstrap,
                root: state.root.clone(),
            }]
        });
        event
            .validate_against(&CurrentProfile::bootstrap(), previous.as_deref())
            .map_err(invalid)?;
        Self::apply_genesis_delta(current, project, event)
    }

    /// Only this owner's genesis effect. The coordinator checks the fixed
    /// profile and complete vector, then invokes each named sibling reducer.
    pub fn apply_genesis_delta(
        current: &mut Option<Self>,
        project: &PublishedArtifact,
        event: &CurrentEventPayload,
    ) -> Result<(), Error> {
        event.validate().map_err(invalid)?;
        if !matches!(
            event.before_roots,
            keelume_model::current::BeforeRoots::Uninitialized
        ) {
            return Err(invalid(
                "Bootstrap genesis requires an uninitialized source",
            ));
        }
        if event.route.as_str() != "project_init" || current.is_some() {
            return Err(invalid(
                "Bootstrap cannot be initialized twice or consume another owner route",
            ));
        }
        let delta = event
            .deltas
            .iter()
            .find(|row| row.owner == CurrentOwner::Bootstrap)
            .ok_or_else(|| invalid("Bootstrap committed delta is absent"))?;
        if delta.owner != CurrentOwner::Bootstrap
            || delta.delta_version != Self::SUPPORTED_CURRENT_VERSION
        {
            return Err(invalid("unsupported Bootstrap committed delta"));
        }
        let state = Self::from_owner_state(
            project,
            &OwnerState {
                owner: delta.owner,
                state_version: Self::SUPPORTED_CURRENT_VERSION,
                root: event
                    .after_roots
                    .iter()
                    .find(|row| row.owner == CurrentOwner::Bootstrap)
                    .ok_or_else(|| invalid("Bootstrap after root is absent"))?
                    .root
                    .clone(),
                payload: delta.payload.clone(),
            },
        )?;
        if state.operation_epoch() != OperationEpoch::INITIAL || state.retired_through() != 0 {
            return Err(invalid(
                "genesis must establish epoch 1 without retired operations",
            ));
        }
        if event.first_result != state.first_result()? {
            return Err(invalid(
                "Bootstrap first result differs from its committed semantic state",
            ));
        }
        *current = Some(state);
        Ok(())
    }
}

fn invalid(error: impl std::fmt::Display) -> Error {
    Error::new(Code::ReplayMismatch, error.to_string())
}

fn payload(value: Value) -> Result<CanonicalPayload, Error> {
    CanonicalPayload::new(canonicalize_json_value_v1(&value).map_err(invalid)?).map_err(invalid)
}
