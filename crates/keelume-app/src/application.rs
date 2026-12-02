//! Long-lived synchronous owner of finalized read snapshots.
//!
//! Queries borrow materialized outputs and never observe the filesystem.
//! Commands delegate to the existing operation-first use cases. They never use
//! cached views as authorization or implicitly refresh a snapshot after commit.
//! Mixed families share the existing batch producer, never per-query loading.

use std::{path::Path, sync::Arc};

use crate::{
    AppOutput, OpenRequest,
    attempt::mutation::{AttemptMutationRequestV1, AttemptMutationV1},
    error::AppError,
    evidence::mutation::EvidenceRecordRequestV1,
    finding::api::{FindingActionV1, FindingRequestV1},
    planning::api::{PlanningActionV1, PlanningRequestV1},
    query::{self, QueryRequestV1},
    read_view::{BatchReadDemand, BatchReadView, ReadView},
    release::mutation::ReleaseReconcileRequestV1,
    work_package_spec::api::{WorkPackageActionV1, WorkPackageRequestV1},
};

pub struct Application {
    roots: OpenRequest,
    demand: BatchReadDemand,
    current: ApplicationView,
}

/// Select an existing request decoder, not a route authorization or policy.
/// Read actions in the owner enums are rejected by `from_json_v1`.
#[derive(Clone, Copy, Debug)]
pub enum ApplicationCommandKind {
    Planning(PlanningActionV1),
    WorkPackage(WorkPackageActionV1),
    Attempt(AttemptMutationV1),
    Finding(FindingActionV1),
    EvidenceRecord,
    ReleaseReconcile,
}

/// Opaque, untrusted command intent. Owner request validation and error ordering
/// remain in their existing decoders and use cases; no quotes escape here.
pub struct ApplicationCommand(Command);

enum Command {
    Planning(PlanningRequestV1),
    WorkPackage(WorkPackageRequestV1),
    Attempt(AttemptMutationRequestV1),
    Finding(FindingRequestV1),
    Evidence(EvidenceRecordRequestV1),
    Release(ReleaseReconcileRequestV1),
}

impl ApplicationCommand {
    pub fn from_json_v1(kind: ApplicationCommandKind, bytes: &[u8]) -> Result<Self, AppError> {
        use ApplicationCommandKind as Kind;
        Ok(Self(match kind {
            Kind::Planning(PlanningActionV1::ReviewPacket)
            | Kind::WorkPackage(
                WorkPackageActionV1::ReviewPacket
                | WorkPackageActionV1::Readiness
                | WorkPackageActionV1::Frontier
                | WorkPackageActionV1::PreparationContext,
            )
            | Kind::Finding(
                FindingActionV1::Current | FindingActionV1::History | FindingActionV1::Eligibility,
            ) => {
                return Err(AppError::cli(
                    "invalid_request",
                    "a read action is not an Application command",
                ));
            }
            Kind::Planning(action) => {
                Command::Planning(PlanningRequestV1::from_json_v1(action, bytes)?)
            }
            Kind::WorkPackage(action) => {
                Command::WorkPackage(WorkPackageRequestV1::from_json_v1(action, bytes)?)
            }
            Kind::Attempt(action) => {
                Command::Attempt(AttemptMutationRequestV1::from_json_v1(action, bytes)?)
            }
            Kind::Finding(action) => {
                Command::Finding(FindingRequestV1::from_json_v1(action, bytes)?)
            }
            Kind::EvidenceRecord => {
                Command::Evidence(EvidenceRecordRequestV1::from_json_v1(bytes)?)
            }
            Kind::ReleaseReconcile => {
                Command::Release(ReleaseReconcileRequestV1::from_json_v1(bytes)?)
            }
        }))
    }
}

/// An immutable snapshot from one Application instance, not a freshness claim,
/// actor authorization, lease, or a deserializable caller-supplied proof.
#[derive(Clone, Debug)]
pub struct ApplicationView {
    origin: Arc<()>,
    view: Arc<BatchReadView>,
}

impl ApplicationView {
    pub fn current(&self) -> Option<&ReadView> {
        self.view.raw_current()
    }

    /// All requested families belong to this one immutable version. Missing
    /// families stay absent; these getters never consult current authority.
    pub fn batch(&self) -> &BatchReadView {
        &self.view
    }
}

impl Application {
    /// Explicit recovery entry, usable even when `open` cannot acquire a view.
    /// It opens only canonical Store authority through the existing recovery
    /// use case; no implementation worktree, cached view, or product lease is
    /// required or granted. Inspection remains `crate::recovery::inspect`.
    ///
    /// The session preserves the original confirmation, writer-lock and stale
    /// checks. Recovery never refreshes an existing Application: callers retain
    /// its old snapshots and explicitly reopen or refresh after the receipt.
    pub fn recovery(
        canonical_root: &Path,
    ) -> Result<crate::recovery::mutation::RecoverySessionV1, AppError> {
        crate::recovery::mutation::RecoverySessionV1::open(canonical_root)
    }

    pub fn open(roots: OpenRequest, demand: impl Into<BatchReadDemand>) -> Result<Self, AppError> {
        let demand = demand.into();
        let view = Arc::new(BatchReadView::acquire(roots.clone(), demand.clone())?);
        Ok(Self {
            roots,
            demand,
            current: ApplicationView {
                origin: Arc::new(()),
                view,
            },
        })
    }

    /// Cheap shared ownership; no catalog, Store or owner loading survives here.
    pub fn read_view(&self) -> ApplicationView {
        self.current.clone()
    }

    /// Older snapshots remain queryable after refresh. Missing families are
    /// reported explicitly instead of loading a different source behind them.
    pub fn query(
        &self,
        view: &ApplicationView,
        request: QueryRequestV1,
    ) -> Result<AppOutput, AppError> {
        self.check_origin(view)?;
        query::execute_batch_view(&view.view, request)
    }

    /// Display the Engine-produced actions for this snapshot's requested actor.
    /// A different actor requires a new demand/acquisition, never an implicit
    /// live lookup. These observations cannot authorize a command or lease.
    pub fn allowed_actions(
        &self,
        view: &ApplicationView,
        actor: &keelume_model::ActorRef,
    ) -> Result<AppOutput, AppError> {
        self.check_origin(view)?;
        let capsule = view
            .batch()
            .capsule()
            .ok_or_else(|| {
                AppError::cli(
                    "read_view_not_materialized",
                    "Capsule was not requested for this snapshot",
                )
            })?
            .capsule();
        if capsule.actor_context().actor() != actor {
            return Err(AppError::cli(
                "read_view_actor_mismatch",
                "Capsule was materialized for a different actor",
            ));
        }
        serde_json::to_value(capsule.allowed_actions())
            .map(AppOutput::new)
            .map_err(|error| AppError::cli("output_encoding", error.to_string()))
    }

    /// Execute against freshly checked authority with the original owner gates,
    /// writer lock, exact retry and committed-publication error semantics.
    ///
    /// No current-view precondition: an old request can be a valid historical
    /// Exact retry even after newer commands. Both success and error retain all
    /// snapshots. Call `refresh` explicitly after inspecting the result; a read
    /// failure must never replace a durable receipt with an uncommitted error.
    pub fn execute(&self, request: ApplicationCommand) -> Result<AppOutput, AppError> {
        let roots = self.roots.clone();
        match request.0 {
            Command::Planning(request) => crate::planning::api::execute(roots, request),
            Command::WorkPackage(request) => crate::work_package_spec::api::execute(roots, request),
            Command::Attempt(request) => crate::attempt::mutation::execute(roots, request),
            Command::Finding(request) => crate::finding::api::execute(roots, request),
            Command::Evidence(request) => crate::evidence::mutation::execute(roots, request),
            Command::Release(request) => crate::release::mutation::execute(roots, request),
        }
    }

    /// Same-source indexed reacquisition, with one checked full fallback when
    /// unavailable or when the previous view requires raw-prefix verification.
    /// The previous current snapshot is retained on every error. No query or
    /// old handle is mutated, and no disk repair is performed by this read.
    pub fn refresh(&mut self, previous: &ApplicationView) -> Result<ApplicationView, AppError> {
        self.check_origin(previous)?;
        if !Arc::ptr_eq(&self.current.view, &previous.view) {
            return Err(AppError::cli(
                "read_view_not_current",
                "refresh requires this Application's current snapshot; old snapshots remain queryable",
            )
            .with_stage("application_refresh"));
        }
        let next = previous
            .view
            .refresh_containing(self.roots.clone(), self.demand.clone())?;
        self.current = ApplicationView {
            origin: Arc::clone(&previous.origin),
            view: Arc::new(next),
        };
        Ok(self.read_view())
    }

    fn check_origin(&self, view: &ApplicationView) -> Result<(), AppError> {
        if Arc::ptr_eq(&self.current.origin, &view.origin) {
            return Ok(());
        }
        Err(AppError::cli(
            "read_view_application_mismatch",
            "the snapshot belongs to another Application instance",
        )
        .with_stage("application_view"))
    }
}
