use keelume_git::WorkspaceAuthority;
use keelume_model::Sha256Digest;
use keelume_store::Store;
use serde_json::Value;

use crate::error::{AppError, AppErrorSource, CommittedPublication, WriteObservation};

use crate::read_view::acquisition::{CurrentRouteReactionV2, CurrentRouteV2};
use crate::runtime;

/// Issued only by this transaction shell after its own fresh claim append is
/// definitively durable. Borrowing the writer keeps spawn inside the ordered
/// effect window. Neither restored wire data nor an Exact receipt can build it.
pub(crate) struct FreshEvidenceClaim<'writer> {
    writer: &'writer keelume_store::lock::WriterLease,
    operation: keelume_model::event::OperationKey,
    role: &'static str,
    prepared_root: Sha256Digest,
}

impl FreshEvidenceClaim<'_> {
    pub(crate) fn consume_for(
        self,
        operation: &keelume_model::event::OperationKey,
        role: &str,
        prepared_root: &Sha256Digest,
    ) -> Result<(), crate::error::AppError> {
        let _held_writer = self.writer;
        if &self.operation != operation || self.role != role || &self.prepared_root != prepared_root
        {
            return Err(crate::error::AppError::cli(
                "evidence_claim_mismatch",
                "fresh claim does not authorize this prepared process",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
thread_local! {
    static PLAN_WRITER_INTERVENTION_RUNTIME: std::cell::RefCell<Option<(Vec<u8>,Vec<u8>)>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
pub(crate) fn take_plan_intervention_runtime() -> (Vec<u8>, Vec<u8>) {
    PLAN_WRITER_INTERVENTION_RUNTIME
        .with(|value| value.borrow_mut().take().expect("intervention completed"))
}

fn after_plan_revocation(error: AppError) -> AppError {
    error.with_cause(AppError::new(
        AppErrorSource::Store,
        "runtime_remains_revoked",
        serde_json::json!({"runtime": "revoked", "domain_receipt": null}),
        "the durable revocation barrier preceded this failure; no old lease is restored",
    ))
}

// Canonical append observations cannot erase preceding Git effects. Preserve
// the canonical failure as a cause, with an operation-level recovery signal.
fn after_controlled_save(error: AppError) -> AppError {
    let detail = error.detail().to_owned();
    let code = error.code().to_owned();
    let source = error.source_kind();
    after_plan_revocation(
        AppError::new(
            source,
            code,
            serde_json::json!({"git_effects":"completed_and_synced"}),
            detail,
        )
        .with_stage("controlled_save_after_git")
        .with_write_observation(WriteObservation::MayHaveWritten)
        .with_cause(error),
    )
}

/// Delivered Planning, Review and WorkPackage mutations use the common current provider.
#[derive(Clone)]
pub(crate) enum CurrentPlanMutationRequestV2 {
    Candidate(keelume_engine::planning::draft::PlanCandidateRequestV1),
    Review(keelume_engine::review::PlanReviewRequestV2),
    Decision(keelume_engine::planning::draft::PlanDecisionRequestV1),
    Issue(keelume_engine::planning::draft::IssueRequestV1),
    WorkPackageCandidate(keelume_engine::work_package_spec::live::WorkPackageCandidateRequestV1),
    WorkPackageReview(keelume_engine::work_package_spec::live::WorkPackageReviewRequestV1),
    Attempt(keelume_engine::attempt::live::AttemptCurrentRequestV1),
    Finding(keelume_engine::finding::live::FindingRecordRequestV1),
    FindingChange(keelume_engine::finding::live::FindingChangeRequestV1),
    Release(keelume_engine::release::live::ReleaseReconcileRequestV1),
    Retirement(keelume_engine::project_bootstrap::BootstrapRetirementRequestV1),
}

/// Selected by the decoded operation, never as a fallback from workspace failure.
enum CurrentMutationAuthority {
    Workspace(WorkspaceAuthority),
    CanonicalAbort(keelume_git::CanonicalAuthority),
}

impl CurrentMutationAuthority {
    fn revalidate(&self) -> Result<(), AppError> {
        match self {
            Self::Workspace(authority) => {
                authority.revalidate(keelume_git::RevalidationMode::PinnedHead)?;
            }
            Self::CanonicalAbort(authority) => authority.revalidate()?,
        }
        Ok(())
    }
}

struct CurrentMutationSource {
    store: Store,
    view: crate::read_view::acquisition::CurrentReadV2,
    authority: CurrentMutationAuthority,
}

enum CurrentMutationRevocation {
    Workspace(runtime::RevokedRuntime),
    CanonicalAbort(runtime::RecoveryRevocation),
}

#[derive(Clone, serde::Serialize)]
pub(crate) struct CurrentPlanMutationReceiptV2 {
    event: keelume_model::event::EventReceipt,
    #[serde(flatten)]
    result: serde_json::Map<String, Value>,
}

impl CurrentPlanMutationReceiptV2 {
    fn new(
        first_result: &keelume_model::canonical::CanonicalPayload,
        event: keelume_model::event::EventReceipt,
    ) -> Result<Self, AppError> {
        let result = first_result
            .as_value()
            .as_object()
            .cloned()
            .ok_or_else(|| current_transaction_error("owner first result is not an object"))?;
        if result.contains_key("event") {
            return Err(current_transaction_error(
                "owner first result must not embed an event receipt",
            ));
        }
        Ok(Self { event, result })
    }

    fn from_retirement(
        receipt: &keelume_engine::project_bootstrap::BootstrapRetirementReceiptV1,
    ) -> Result<Self, AppError> {
        let mut result = serde_json::to_value(receipt)
            .map_err(|error| AppError::cli("output_encoding", error.to_string()))?
            .as_object()
            .cloned()
            .ok_or_else(|| current_transaction_error("retirement receipt is not an object"))?;
        result.remove("event");
        Ok(Self {
            event: receipt.event().clone(),
            result,
        })
    }

    fn value(&self) -> Value {
        serde_json::json!(self)
    }

    fn retaining(&self, error: AppError, observation: WriteObservation) -> AppError {
        error
            .with_write_observation(observation)
            .with_committed_response(self.value(), CommittedPublication::RecoveryRequired)
    }
}

impl CurrentPlanMutationRequestV2 {
    fn canonical_abort(&self) -> bool {
        matches!(self, Self::Attempt(keelume_engine::attempt::live::AttemptCurrentRequestV1::Abort(request))
            if request.mode() == keelume_engine::attempt::live::AttemptAbortModeV1::CanonicalOnlyRecovery)
    }

    fn open(&self, roots: &crate::OpenRequest) -> Result<CurrentMutationSource, AppError> {
        if self.canonical_abort() {
            let source = crate::planning::service::CurrentRecoveryAbortSourceV2::open(
                &roots.canonical_root,
            )?;
            Ok(CurrentMutationSource {
                store: source.store,
                view: source.view,
                authority: CurrentMutationAuthority::CanonicalAbort(source.authority),
            })
        } else {
            let source = if matches!(
                self,
                Self::Attempt(keelume_engine::attempt::live::AttemptCurrentRequestV1::Save(_))
            ) {
                crate::planning::service::CurrentPlanSourceV2::open_for_save(roots)?
            } else {
                crate::planning::service::CurrentPlanSourceV2::open(roots)?
            };
            Ok(CurrentMutationSource {
                store: source.store,
                view: source.view,
                authority: CurrentMutationAuthority::Workspace(source.authority),
            })
        }
    }
    pub(crate) fn operation_id(&self) -> &Sha256Digest {
        match self {
            Self::Candidate(request) => request.operation_id(),
            Self::Review(request) => request.operation_id(),
            Self::Decision(request) => request.operation_id(),
            Self::Issue(request) => request.operation_id(),
            Self::WorkPackageCandidate(request) => request.operation_id(),
            Self::WorkPackageReview(request) => request.operation_id(),
            Self::Attempt(request) => request.operation_id(),
            Self::Finding(request) => &request.operation_id,
            Self::FindingChange(request) => &request.operation_id,
            Self::Release(request) => request.operation_id(),
            Self::Retirement(request) => request.operation_id(),
        }
    }

    pub(crate) fn operation_key(&self) -> keelume_model::event::OperationKey {
        let operation_epoch = match self {
            Self::Candidate(request) => request.operation_epoch(),
            Self::Review(request) => request.operation_epoch(),
            Self::Decision(request) => request.operation_epoch(),
            Self::Issue(request) => request.operation_epoch(),
            Self::WorkPackageCandidate(request) => request.operation_epoch(),
            Self::WorkPackageReview(request) => request.operation_epoch(),
            Self::Attempt(request) => request.operation_epoch(),
            Self::Finding(request) => request.operation_epoch,
            Self::FindingChange(request) => request.operation_epoch,
            Self::Release(request) => request.operation_epoch(),
            Self::Retirement(request) => request.subject().source_operation_epoch(),
        };
        keelume_model::event::OperationKey {
            generation_id: self.generation_id().clone(),
            operation_epoch,
            operation_id: self.operation_id().clone(),
        }
    }

    pub(crate) fn operation_address(&self) -> keelume_model::event::OperationAddress {
        keelume_model::event::OperationAddress::Public(self.operation_key())
    }

    fn generation_id(&self) -> &keelume_model::GenerationId {
        match self {
            Self::Candidate(request) => request.generation_id(),
            Self::Review(request) => request.generation_id(),
            Self::Decision(request) => request.generation_id(),
            Self::Issue(request) => request.generation_id(),
            Self::WorkPackageCandidate(request) => request.generation_id(),
            Self::WorkPackageReview(request) => request.generation_id(),
            Self::Attempt(request) => request.generation_id(),
            Self::Finding(request) => &request.generation_id,
            Self::FindingChange(request) => &request.generation_id,
            Self::Release(request) => request.generation_id(),
            Self::Retirement(request) => request.subject().generation_id(),
        }
    }

    fn project_id(&self) -> &keelume_model::ProjectId {
        match self {
            Self::Candidate(request) => request.project_id(),
            Self::Review(request) => request.project_id(),
            Self::Decision(request) => request.project_id(),
            Self::Issue(request) => request.project_id(),
            Self::WorkPackageCandidate(request) => request.project_id(),
            Self::WorkPackageReview(request) => request.project_id(),
            Self::Attempt(request) => request.project_id(),
            Self::Finding(request) => &request.project_id,
            Self::FindingChange(request) => &request.project_id,
            Self::Release(request) => request.project_id(),
            Self::Retirement(request) => request.subject().project_id(),
        }
    }

    fn route(&self) -> CurrentRouteV2 {
        match self {
            Self::Candidate(request) => CurrentRouteV2::PlanCandidate(request.route()),
            Self::Review(request) => CurrentRouteV2::PlanReview(request.route()),
            Self::Decision(request) => CurrentRouteV2::PlanDecision(request.route()),
            Self::Issue(request) => {
                CurrentRouteV2::from_wire(request.route()).expect("closed Issue route")
            }
            Self::WorkPackageCandidate(request) => {
                CurrentRouteV2::WorkPackageCandidate(request.route())
            }
            Self::WorkPackageReview(request) => CurrentRouteV2::WorkPackageReview(request.route()),
            Self::Attempt(request) => match request.action() {
                keelume_engine::attempt::live::AttemptCurrentActionV1::Start => {
                    CurrentRouteV2::AttemptStart
                }
                keelume_engine::attempt::live::AttemptCurrentActionV1::Checkpoint => {
                    CurrentRouteV2::AttemptCheckpoint
                }
                keelume_engine::attempt::live::AttemptCurrentActionV1::Continue => {
                    CurrentRouteV2::AttemptContinue
                }
                keelume_engine::attempt::live::AttemptCurrentActionV1::Submit => {
                    CurrentRouteV2::AttemptSubmit
                }
                keelume_engine::attempt::live::AttemptCurrentActionV1::Save => {
                    CurrentRouteV2::AttemptSave
                }
                keelume_engine::attempt::live::AttemptCurrentActionV1::Review => {
                    CurrentRouteV2::AttemptReview
                }
                keelume_engine::attempt::live::AttemptCurrentActionV1::Resume => {
                    CurrentRouteV2::AttemptResume
                }
                keelume_engine::attempt::live::AttemptCurrentActionV1::Abort => {
                    CurrentRouteV2::AttemptAbort
                }
            },
            Self::Finding(_) => CurrentRouteV2::FindingRecord,
            Self::FindingChange(request) => {
                CurrentRouteV2::from_wire(request.route()).expect("closed Finding change route")
            }
            Self::Release(_) => CurrentRouteV2::ReleaseReconcile,
            Self::Retirement(_) => CurrentRouteV2::HistoryRetire,
        }
    }

    pub(crate) fn lookup(
        &self,
        store: &Store,
        view: &mut crate::read_view::acquisition::CurrentReadV2,
    ) -> Result<Option<CurrentPlanMutationReceiptV2>, AppError> {
        // A retained E qualifies its original declaration before epoch policy;
        // the decision may itself have closed and retired its operation epoch.
        if let Self::Retirement(request) = self {
            return crate::retention::lookup_retirement_v1(store, view, request)?
                .as_ref()
                .map(CurrentPlanMutationReceiptV2::from_retirement)
                .transpose();
        }
        if self.generation_id() != store.generation_id() {
            return Err(AppError::cli(
                "generation_mismatch",
                "request belongs to another generation",
            ));
        }
        let owners = view
            .owners
            .as_ref()
            .ok_or_else(|| current_transaction_error("Project genesis has not committed"))?;
        if self.project_id() != &owners.bootstrap.project().id {
            return Err(AppError::cli(
                "project_mismatch",
                "request belongs to another canonical Project",
            ));
        }
        use keelume_engine::project_bootstrap::OperationEpochStatus;
        if owners.evidence.run(&self.operation_key()).is_some() {
            return Err(AppError::cli(
                "operation_conflict",
                "operation key belongs to an Evidence run",
            ));
        }
        // An unresolved intent keeps its full public key reserved across epoch
        // closure/retirement. It is never a completed public receipt.
        if owners.attempt.has_pending_save(&self.operation_key())? {
            match self {
                Self::Attempt(request) => {
                    owners.attempt.has_matching_pending_save(request)?;
                }
                _ => {
                    return Err(AppError::cli(
                        "operation_conflict",
                        "operation key belongs to a pending Save",
                    ));
                }
            }
            return Ok(None);
        }
        let epoch_status = owners
            .bootstrap
            .classify_operation_epoch(self.operation_key().operation_epoch);
        match epoch_status {
            OperationEpochStatus::Future => {
                return Err(AppError::cli(
                    "operation_epoch_future",
                    "operation epoch has not been opened",
                ));
            }
            OperationEpochStatus::Retired => {
                return Err(AppError::cli(
                    "operation_retired",
                    "operation epoch is retired; historical outcome is not inferred",
                ));
            }
            OperationEpochStatus::Current | OperationEpochStatus::ClosedRetained => {}
        }
        let event = store.lookup_current_operation_v2(&view.source, &self.operation_address())?;
        if event.is_none() && epoch_status == OperationEpochStatus::ClosedRetained {
            return Err(AppError::cli(
                "epoch_closed",
                "closed epoch cannot admit an unregistered operation",
            ));
        }
        if let Some(event) = &event {
            crate::read_view::acquisition::check_current_event_versions(
                event.event(),
                event.payload(),
            )?;
        }
        let located = event.as_ref().map(|event| (event.event(), event.payload()));
        let historical = if let Self::Attempt(request) = self {
            if owners.attempt.requires_operation_originals(
                view.source.profile(),
                request,
                located,
            )? {
                let event = event.as_ref().expect("owner requested located originals");
                let basis = crate::read_view::acquisition::prepare_attempt_retirement_boundary_v1(
                    store,
                    &view.source,
                    &owners.attempt,
                    event,
                    &mut view.attempt_originals,
                )?;
                Some(view.attempt_originals.reconstruct(
                    store,
                    &view.source,
                    &owners.attempt,
                    event,
                    &basis,
                    &owners.work_package,
                )?)
            } else {
                None
            }
        } else {
            None
        };
        let release_original = if matches!(self, Self::Release(_)) {
            event
                .as_ref()
                .map(|event| {
                    let read = keelume_engine::release::live::ReleaseEventReadV1::from_payload(
                        view.source.profile(),
                        event.payload(),
                    )?;
                    let contents = view
                        .current_originals
                        .contents(store, &read.content_references())?;
                    read.resolve(&contents).map_err(AppError::from)
                })
                .transpose()?
        } else {
            None
        };
        let matched =
            match self {
                Self::Candidate(request) => owners.planning.lookup_operation(request, located)?,
                Self::Review(request) => owners.review.lookup_operation(request, located)?,
                Self::Decision(request) => owners.planning.lookup_decision(request, located)?,
                Self::Issue(request) => owners.planning.lookup_issue(request, located)?,
                Self::WorkPackageCandidate(request) => {
                    owners.work_package.lookup_operation(request, located)?
                }
                Self::WorkPackageReview(request) => owners
                    .work_package
                    .lookup_review_operation(request, located)?,
                Self::Attempt(request) => {
                    let located = event.as_ref().zip(historical.as_ref()).map(
                        |(event, (originals, record))| {
                            (event.event(), event.payload(), originals, record)
                        },
                    );
                    owners
                        .attempt
                        .lookup_operation(view.source.profile(), request, located)?
                }
                Self::Finding(request) => {
                    owners
                        .finding
                        .lookup_operation(view.source.profile(), request, located)?
                }
                Self::FindingChange(request) => owners.finding.lookup_change_operation(
                    view.source.profile(),
                    request,
                    located,
                )?,
                Self::Release(request) => owners.release.lookup_operation(
                    view.source.profile(),
                    request,
                    event
                        .as_ref()
                        .zip(release_original.as_ref())
                        .map(|(event, original)| (event.event(), event.payload(), original)),
                )?,
                Self::Retirement(_) => unreachable!("retirement lookup completed above"),
            };
        let receipt = matched
            .map(|(first_result, receipt)| {
                CurrentPlanMutationReceiptV2::new(&first_result, receipt)
            })
            .transpose()?;
        if let Some(event) = &event {
            store
                .check_resolved_current_event_v1(&view.source, event)
                .map_err(|error| {
                    retain_current_receipt(
                        error.into(),
                        receipt.as_ref(),
                        WriteObservation::HistoricalMatch,
                    )
                })?;
        }
        match receipt {
            Some(receipt) => Ok(Some(receipt)),
            None if event.is_some() => Err(AppError::cli(
                "operation_conflict",
                "operation is already owned by another complete request",
            )),
            None => Ok(None),
        }
    }

    // Keep unrelated preparation temporaries off the live-worktree Attempt stack.
    fn prepare_missing(
        &self,
        store: &Store,
        view: &mut crate::read_view::acquisition::CurrentReadV2,
        authority: &CurrentMutationAuthority,
        decision_time: Option<u64>,
    ) -> Result<PreparedCurrentPlanMutationV2, AppError> {
        match self {
            Self::Attempt(request) => self.prepare_attempt_missing(store, view, authority, request),
            Self::Retirement(request) => {
                self.prepare_retirement_missing(store, view, authority, request)
            }
            _ => self.prepare_non_attempt_missing(store, view, authority, decision_time),
        }
    }

    #[inline(never)]
    fn prepare_attempt_missing(
        &self,
        store: &Store,
        view: &mut crate::read_view::acquisition::CurrentReadV2,
        authority: &CurrentMutationAuthority,
        request: &keelume_engine::attempt::live::AttemptCurrentRequestV1,
    ) -> Result<PreparedCurrentPlanMutationV2, AppError> {
        let previous = view.initialized()?.clone();
        let CurrentMutationAuthority::Workspace(authority) = authority else {
            let keelume_engine::attempt::live::AttemptCurrentRequestV1::Abort(request) = request
            else {
                return Err(current_transaction_error(
                    "canonical authority only admits explicit recovery Abort",
                ));
            };
            if !self.canonical_abort() {
                return Err(current_transaction_error(
                    "normal Abort requires workspace authority",
                ));
            }
            view.require_settled()?;
            let cut =
                keelume_engine::attempt::live::AttemptCurrentCutV1::from_roots(
                    view.source.profile(),
                    view.source.cut().last_sequence,
                    view.source.cut().last_digest.clone().ok_or_else(|| {
                        current_transaction_error("Abort needs initialized source")
                    })?,
                    &previous.roots(),
                )?;
            let prepared = previous.attempt.prepare_abort(
                view.source.profile(),
                request.clone(),
                &cut,
                None,
            )?;
            return self.assemble_additional_current(
                store,
                view,
                previous,
                CurrentPreparedOwnerV2::Attempt(prepared),
                None,
            );
        };
        let _workspace = crate::planning::service::declared_binding_digest(authority)?;
        let prepared = crate::attempt::current::prepare(store, view, authority, request)?;
        self.assemble_additional_current(
            store,
            view,
            previous,
            CurrentPreparedOwnerV2::Attempt(prepared),
            None,
        )
    }

    // Historical retirement restores complete owners. Keep unrelated route
    // temporaries off that stack, as for live-worktree Attempt preparation.
    #[inline(never)]
    fn prepare_retirement_missing(
        &self,
        store: &Store,
        view: &mut crate::read_view::acquisition::CurrentReadV2,
        authority: &CurrentMutationAuthority,
        request: &keelume_engine::project_bootstrap::BootstrapRetirementRequestV1,
    ) -> Result<PreparedCurrentPlanMutationV2, AppError> {
        let previous = view.initialized()?.clone();
        let CurrentMutationAuthority::Workspace(authority) = authority else {
            return Err(current_transaction_error(
                "canonical authority only admits explicit recovery Abort",
            ));
        };
        let _workspace = crate::planning::service::declared_binding_digest(authority)?;
        let (candidate, prepared) =
            crate::retention::prepare_execution_v1(store, view, authority, request)?;
        let mut next = previous.clone();
        next.bootstrap = prepared.next_bootstrap().clone();
        let payload = prepared.current_payload()?;
        if next.roots() != payload.after_roots {
            return Err(current_transaction_error(
                "retirement target owner roots differ",
            ));
        }
        let event = keelume_store::ledger::EventDraft {
            protocol: keelume_model::NG_PROTOCOL.into(),
            generation_id: request.subject().generation_id().clone(),
            operation_id: request.operation_id().clone(),
            actor: request.actor_reference().clone(),
            action: prepared.event_action(),
            subjects: prepared.event_subjects(),
            artifacts: prepared.event_artifacts(),
            payload: payload.to_payload()?,
        };
        Ok(PreparedCurrentPlanMutationV2 {
            previous,
            next,
            route: self.route(),
            owner: CurrentPreparedOwnerV2::Retirement {
                candidate,
                prepared,
            },
            draft: None,
            event,
        })
    }

    #[inline(never)]
    fn prepare_non_attempt_missing(
        &self,
        store: &Store,
        view: &mut crate::read_view::acquisition::CurrentReadV2,
        authority: &CurrentMutationAuthority,
        decision_time: Option<u64>,
    ) -> Result<PreparedCurrentPlanMutationV2, AppError> {
        use keelume_engine::planning::draft::PlanCandidateRouteV1;
        use keelume_model::current::{BeforeRoots, CurrentEventPayload};

        let previous = view.initialized()?.clone();
        let CurrentMutationAuthority::Workspace(authority) = authority else {
            return Err(current_transaction_error(
                "canonical authority only admits explicit recovery Abort",
            ));
        };
        let workspace_value = crate::planning::service::declared_binding_digest(authority)?;
        let workspace = &workspace_value;
        let binding = authority.binding();
        let sequence = view.source.cut().last_sequence;
        match self {
            Self::Release(request) => {
                let reading = crate::read_view::release::current_reading(
                    store,
                    view,
                    authority,
                    None,
                    None,
                    decision_time.ok_or_else(|| {
                        current_transaction_error("Release requires fresh writer time")
                    })?,
                )?;
                let prepared =
                    previous
                        .release
                        .prepare(view.source.profile(), request, &reading.snapshot)?;
                self.assemble_additional_current(
                    store,
                    view,
                    previous,
                    CurrentPreparedOwnerV2::Release(prepared),
                    None,
                )
            }
            Self::Retirement(_) => unreachable!("Retirement preparation dispatches separately"),
            Self::Issue(request) => {
                view.require_settled()?;
                let facts = crate::planning::service::issue_mutation_facts(store, view, request)?;
                let observation = keelume_engine::planning::draft::PlanAdmissionObservationV1::new(
                    decision_time.ok_or_else(|| {
                        current_transaction_error("Issue mutation requires writer-observed time")
                    })?,
                    sequence,
                    view.source.cut().last_digest.clone().ok_or_else(|| {
                        current_transaction_error("Issue mutation requires initialized prefix")
                    })?,
                );
                let prepared =
                    previous
                        .planning
                        .prepare_issue(request, workspace, observation, &facts)?;
                self.assemble_additional_current(
                    store,
                    view,
                    previous,
                    CurrentPreparedOwnerV2::Issue(prepared),
                    None,
                )
            }
            Self::Candidate(request) => {
                let authorization = if request.route() == PlanCandidateRouteV1::ReviseFrozen {
                    let predecessor = request.previous().ok_or_else(|| {
                        AppError::cli("invalid_request", "revision predecessor is absent")
                    })?;
                    let origin = previous.planning.review_origin(predecessor, workspace)?;
                    Some(previous.review.authorize_revision(&origin, request)?)
                } else {
                    None
                };
                let sources = previous
                    .planning
                    .candidate_source_dependencies(request)?
                    .into_iter()
                    .map(|(reference, dependency)| {
                        let artifact = view.acquire_dependency(store, &dependency)?;
                        previous
                            .planning
                            .resolve_approved(&reference, artifact)
                            .map_err(AppError::from)
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                let prepared = previous.planning.prepare_candidate_with_sources(
                    request,
                    workspace,
                    sequence,
                    authorization.as_ref(),
                    &sources,
                )?;
                let draft = keelume_store::artifact::ArtifactDraft {
                    protocol: keelume_model::NG_PROTOCOL.into(),
                    generation_id: request.generation_id().clone(),
                    work_package_candidate_publication: None,
                    plan_candidate_publication: Some(prepared.publication_binding()),
                    project_init: None,
                    payload: keelume_model::declaration::DeclarationPayload::Plan(
                        request.candidate().clone(),
                    ),
                    semantic_json: prepared.semantic_json().clone(),
                    markdown_body: request.markdown_body().to_owned(),
                };
                let preview = draft.canonical_preview()?;
                view.require_matching_publication(&preview.reference)?;
                let staged = prepared.bind_artifact(std::sync::Arc::new(preview))?;
                let mut next = previous.clone();
                next.planning = staged.next().clone();
                let mut deltas = vec![staged.delta().clone()];
                if self.route().reaction() == CurrentRouteReactionV2::ObservePlanFrozen {
                    let origin = next
                        .planning
                        .review_origin(&request.candidate_ref(), workspace)?;
                    let (review, delta) = previous.review.observe_frozen(&origin)?;
                    next.review = review;
                    deltas.push(delta);
                }
                let payload = CurrentEventPayload {
                    payload_version: 3,
                    operation_address: keelume_model::event::OperationAddress::Public(
                        self.operation_key(),
                    ),
                    profile: view.source.profile().clone(),
                    route: keelume_model::ValidatedText::new(self.route().as_str())?,
                    request_fingerprint: request.request_digest()?,
                    before_roots: BeforeRoots::Initialized(previous.roots()),
                    after_roots: next.roots(),
                    deltas,
                    first_result: staged.first_result().clone(),
                };
                payload.validate_against(view.source.profile(), Some(view.source.roots()))?;
                let event = keelume_store::ledger::EventDraft {
                    protocol: keelume_model::NG_PROTOCOL.into(),
                    generation_id: request.generation_id().clone(),
                    operation_id: request.operation_id().clone(),
                    actor: request.actor_reference().clone(),
                    action: staged.event_action(),
                    subjects: staged.event_subjects(),
                    artifacts: vec![staged.record().artifact().reference.clone()],
                    payload: payload.to_payload()?,
                };
                Ok(PreparedCurrentPlanMutationV2 {
                    previous,
                    next,
                    route: self.route(),
                    owner: CurrentPreparedOwnerV2::Candidate(staged),
                    draft: Some(draft),
                    event,
                })
            }
            Self::Review(request) => {
                view.require_settled()?;
                let origin = previous
                    .planning
                    .review_origin(request.candidate_ref(), workspace)?;
                let prepared = previous.review.prepare_review(&origin, request, sequence)?;
                let mut next = previous.clone();
                next.review = prepared.next().clone();
                let payload = CurrentEventPayload {
                    payload_version: 3,
                    operation_address: keelume_model::event::OperationAddress::Public(
                        self.operation_key(),
                    ),
                    profile: view.source.profile().clone(),
                    route: keelume_model::ValidatedText::new(self.route().as_str())?,
                    request_fingerprint: request.request_digest()?,
                    before_roots: BeforeRoots::Initialized(previous.roots()),
                    after_roots: next.roots(),
                    deltas: vec![prepared.delta().clone()],
                    first_result: prepared.first_result().clone(),
                };
                payload.validate_against(view.source.profile(), Some(view.source.roots()))?;
                let event = keelume_store::ledger::EventDraft {
                    protocol: keelume_model::NG_PROTOCOL.into(),
                    generation_id: request.generation_id().clone(),
                    operation_id: request.operation_id().clone(),
                    actor: request.courier_reference().clone(),
                    action: request.event_action(),
                    subjects: prepared.event_subjects(),
                    artifacts: Vec::new(),
                    payload: payload.to_payload()?,
                };
                Ok(PreparedCurrentPlanMutationV2 {
                    previous,
                    next,
                    route: self.route(),
                    owner: CurrentPreparedOwnerV2::Review(prepared),
                    draft: None,
                    event,
                })
            }
            Self::Decision(request) => {
                let prepared = prepare_current_plan_decision(
                    store,
                    view,
                    workspace,
                    request,
                    decision_time.ok_or_else(|| {
                        current_transaction_error("Plan decision requires writer-observed time")
                    })?,
                )?;
                if let Some(gate) =
                    crate::planning::service::prepared_plan_issue_gate(store, view, &prepared)?
                {
                    gate.require_clear()?;
                }
                let draft =
                    prepared
                        .declaration()
                        .map(|payload| keelume_store::artifact::ArtifactDraft {
                            protocol: keelume_model::NG_PROTOCOL.into(),
                            generation_id: request.generation_id().clone(),
                            work_package_candidate_publication: None,
                            plan_candidate_publication: prepared
                                .publication_binding()
                                .expect("prepared publication binding"),
                            project_init: None,
                            payload,
                            semantic_json: prepared
                                .semantic_json()
                                .expect("approval semantic declaration")
                                .clone(),
                            markdown_body: prepared
                                .markdown_body()
                                .expect("approval Markdown")
                                .to_owned(),
                        });
                let preview = draft
                    .as_ref()
                    .map(keelume_store::artifact::ArtifactDraft::canonical_preview)
                    .transpose()?;
                if let Some(artifact) = &preview {
                    view.require_matching_publication(&artifact.reference)?;
                }
                let staged = prepared.bind_artifact(preview.map(std::sync::Arc::new))?;
                self.assemble_additional_current(
                    store,
                    view,
                    previous,
                    CurrentPreparedOwnerV2::Decision(staged),
                    draft,
                )
            }
            Self::WorkPackageCandidate(request) => {
                let prepared = prepare_current_work_package_candidate(
                    store,
                    view,
                    binding,
                    request,
                    decision_time,
                )?;
                if request.route()
                    == keelume_engine::work_package_spec::live::WorkPackageCandidateRouteV1::Approve
                {
                    crate::planning::service::prepared_work_package_issue_gate(
                        store, view, &prepared,
                    )?
                    .require_clear()?;
                }
                // The proposal and participant basis are bound by this cut.
                // Settings and material originals can change independently and
                // will be observed under the writer before the first effect.
                let assessment = if request.route()
                    == keelume_engine::work_package_spec::live::WorkPackageCandidateRouteV1::SaveDraft
                {
                    None
                } else {
                    Some(Box::new(prepared.assessment_subject(&prepared.proposal_comparison()?)?))
                };
                let draft = keelume_store::artifact::ArtifactDraft {
                    protocol: keelume_model::NG_PROTOCOL.into(),
                    generation_id: request.generation_id().clone(),
                    work_package_candidate_publication: Some(prepared.publication_binding()?),
                    plan_candidate_publication: None,
                    project_init: None,
                    payload: prepared.declaration(),
                    semantic_json: prepared.semantic_json().clone(),
                    markdown_body: prepared.markdown_body().to_owned(),
                };
                let preview = draft.canonical_preview()?;
                view.require_matching_publication(&preview.reference)?;
                let staged = prepared.bind_artifact(std::sync::Arc::new(preview))?;
                self.assemble_additional_current(
                    store,
                    view,
                    previous,
                    CurrentPreparedOwnerV2::WorkPackageCandidate { staged, assessment },
                    Some(draft),
                )
            }
            Self::WorkPackageReview(request) => {
                view.require_settled()?;
                let prepared = previous.work_package.prepare_review(
                    &previous.planning,
                    request,
                    current_work_package_observation(view, binding, None)?,
                )?;
                self.assemble_additional_current(
                    store,
                    view,
                    previous,
                    CurrentPreparedOwnerV2::WorkPackageReview(prepared),
                    None,
                )
            }
            Self::Attempt(_) => unreachable!("Attempt preparation dispatches separately"),
            Self::Finding(request) => {
                view.require_settled()?;
                let qualified = previous
                    .work_package
                    .qualified_approval(&previous.planning, &request.work_package_id)?
                    .ok_or_else(|| {
                        AppError::cli(
                            "work_package_spec_not_current",
                            "Finding WorkPackage is not qualified",
                        )
                    })?;
                let original =
                    view.acquire_qualified_work_package_approval_original(store, &qualified)?;
                let next_sequence = sequence
                    .checked_add(1)
                    .ok_or_else(|| current_transaction_error("Finding sequence overflow"))?;
                let prepared = previous.finding.prepare_record(
                    view.source.profile(),
                    &previous.roots(),
                    request,
                    &previous.planning,
                    &qualified,
                    &original,
                    &previous.attempt,
                    next_sequence,
                )?;
                self.assemble_additional_current(
                    store,
                    view,
                    previous,
                    CurrentPreparedOwnerV2::Finding(prepared),
                    None,
                )
            }
            Self::FindingChange(request) => {
                view.require_settled()?;
                let context = if request.action.requires_work_package_original() {
                    let qualified = previous
                        .work_package
                        .qualified_approval(&previous.planning, &request.work_package_id)?
                        .ok_or_else(|| {
                            AppError::cli(
                                "work_package_spec_not_current",
                                "Finding correction WorkPackage is not qualified",
                            )
                        })?;
                    let original =
                        view.acquire_qualified_work_package_approval_original(store, &qualified)?;
                    Some((qualified, original))
                } else {
                    None
                };
                let next_sequence = sequence
                    .checked_add(1)
                    .ok_or_else(|| current_transaction_error("Finding sequence overflow"))?;
                let prepared = previous.finding.prepare_change(
                    view.source.profile(),
                    &previous.roots(),
                    request,
                    &previous.planning,
                    &previous.work_package,
                    context.as_ref().map(|(q, _)| q),
                    context.as_ref().map(|(_, original)| original),
                    &previous.attempt,
                    next_sequence,
                )?;
                self.assemble_additional_current(
                    store,
                    view,
                    previous,
                    CurrentPreparedOwnerV2::FindingChange(prepared),
                    None,
                )
            }
        }
    }

    fn observed_decision_time(&self) -> Result<Option<u64>, AppError> {
        let required = match self {
            Self::Decision(_) | Self::Issue(_) | Self::Release(_) => true,
            Self::WorkPackageCandidate(request) => request.requires_decision_time(),
            _ => false,
        };
        required.then(current_admission_time).transpose()
    }

    fn assemble_additional_current(
        &self,
        store: &Store,
        view: &crate::read_view::acquisition::CurrentReadV2,
        previous: crate::read_view::acquisition::CurrentOwnersV2,
        owner: CurrentPreparedOwnerV2,
        draft: Option<keelume_store::artifact::ArtifactDraft>,
    ) -> Result<PreparedCurrentPlanMutationV2, AppError> {
        let mut next = previous.clone();
        let (fingerprint, actor, action, subjects, artifacts, first_result, deltas) = match &owner {
            CurrentPreparedOwnerV2::Decision(staged) => {
                next.planning = staged.next().clone();
                let mut deltas = vec![staged.delta().clone()];
                if self.route().reaction() == CurrentRouteReactionV2::SelectPlan {
                    let selected = next.planning.selected_approved()?;
                    let context =
                        keelume_engine::work_package_spec::WorkPackageSpecPlanContextV1::from_selected_current(
                            &selected,
                            selected.approval().artifact()?,
                            store.project_artifact(),
                        )?;
                    let selection = previous.work_package.prepare_selection(
                        &previous.planning,
                        &next.planning,
                        &context,
                    )?;
                    next.work_package = selection.next().clone();
                    deltas.push(selection.delta().clone());
                }
                (
                    staged.request().request_digest()?,
                    staged.request().actor_reference().clone(),
                    staged.event_action(),
                    staged.event_subjects(),
                    staged.event_artifacts(),
                    staged.first_result().clone(),
                    deltas,
                )
            }
            CurrentPreparedOwnerV2::Issue(prepared) => {
                next.planning = prepared.next().clone();
                let Self::Issue(request) = self else {
                    return Err(current_transaction_error(
                        "Issue prepared request kind differs",
                    ));
                };
                (
                    request.request_digest()?,
                    request.actor_reference().clone(),
                    prepared.event_action(),
                    prepared.event_subjects(),
                    Vec::new(),
                    prepared.first_result().clone(),
                    vec![prepared.delta().clone()],
                )
            }
            CurrentPreparedOwnerV2::WorkPackageCandidate { staged, .. } => {
                next.work_package = staged.next().clone();
                let Self::WorkPackageCandidate(request) = self else {
                    return Err(current_transaction_error(
                        "WorkPackage staged request kind differs",
                    ));
                };
                (
                    request.request_digest()?,
                    request.actor_reference().clone(),
                    staged.event_action(),
                    staged.event_subjects(),
                    vec![staged.record().artifact().reference.clone()],
                    staged.first_result().clone(),
                    vec![staged.delta().clone()],
                )
            }
            CurrentPreparedOwnerV2::Release(prepared) => {
                next.release = prepared.next().clone();
                (
                    prepared.request().request_digest()?,
                    prepared.request().actor_reference().clone(),
                    prepared.event_action(),
                    prepared.event_subjects(),
                    Vec::new(),
                    prepared.first_result().clone(),
                    vec![prepared.delta().clone()],
                )
            }
            CurrentPreparedOwnerV2::WorkPackageReview(prepared) => {
                next.work_package = prepared.next().clone();
                (
                    prepared.request().request_digest()?,
                    prepared.request().courier_reference().clone(),
                    prepared.event_action(),
                    prepared.event_subjects(),
                    Vec::new(),
                    prepared.first_result().clone(),
                    vec![prepared.delta().clone()],
                )
            }
            CurrentPreparedOwnerV2::Attempt(prepared) => {
                next.attempt = prepared.next().clone();
                let request = prepared.request();
                (
                    prepared.request_fingerprint().clone(),
                    request.actor_reference().clone(),
                    keelume_model::ValidatedText::new(request.event_action())?,
                    vec![keelume_model::ObjectRef::Attempt {
                        attempt_id: request.attempt_id().clone(),
                    }],
                    Vec::new(),
                    prepared.first_result().clone(),
                    vec![prepared.delta().clone()],
                )
            }
            CurrentPreparedOwnerV2::Finding(prepared) => {
                next.finding = prepared.next().clone();
                (
                    prepared.request().request_digest()?,
                    prepared.request().actor_reference.clone(),
                    prepared.event_action(),
                    prepared.event_subjects(),
                    Vec::new(),
                    prepared.first_result().clone(),
                    vec![prepared.delta().clone()],
                )
            }
            CurrentPreparedOwnerV2::FindingChange(prepared) => {
                next.finding = prepared.next().clone();
                (
                    prepared.request().request_digest()?,
                    prepared.request().actor_reference.clone(),
                    prepared.event_action(),
                    prepared.event_subjects(),
                    Vec::new(),
                    prepared.first_result().clone(),
                    vec![prepared.delta().clone()],
                )
            }
            _ => {
                return Err(current_transaction_error(
                    "unexpected additional current owner",
                ));
            }
        };
        let payload = keelume_model::current::CurrentEventPayload {
            payload_version: 3,
            operation_address: keelume_model::event::OperationAddress::Public(self.operation_key()),
            profile: view.source.profile().clone(),
            route: keelume_model::ValidatedText::new(self.route().as_str())?,
            request_fingerprint: fingerprint,
            before_roots: keelume_model::current::BeforeRoots::Initialized(previous.roots()),
            after_roots: next.roots(),
            deltas,
            first_result,
        };
        payload.validate_against(view.source.profile(), Some(view.source.roots()))?;
        let event = keelume_store::ledger::EventDraft {
            protocol: keelume_model::NG_PROTOCOL.into(),
            generation_id: self.generation_id().clone(),
            operation_id: self.operation_id().clone(),
            actor,
            action,
            subjects,
            artifacts,
            payload: payload.to_payload()?,
        };
        Ok(PreparedCurrentPlanMutationV2 {
            previous,
            next,
            route: self.route(),
            owner,
            draft,
            event,
        })
    }
}

enum CurrentPreparedOwnerV2 {
    Candidate(keelume_engine::planning::draft::StagedPlanningCurrentV2),
    Review(keelume_engine::review::PreparedCurrentPlanReviewV2),
    Decision(keelume_engine::planning::draft::StagedCurrentPlanDecisionV2),
    Issue(keelume_engine::planning::draft::PreparedIssueCurrentV1),
    WorkPackageCandidate {
        staged: keelume_engine::work_package_spec::live::StagedWorkPackageCurrentV2,
        assessment:
            Option<Box<keelume_engine::work_package_spec::live::WorkPackageAssessmentSubjectV1>>,
    },
    WorkPackageReview(keelume_engine::work_package_spec::live::PreparedWorkPackageReviewCurrentV2),
    Attempt(keelume_engine::attempt::live::PreparedAttemptCurrentV1),
    Finding(keelume_engine::finding::live::PreparedFindingRecordV1),
    FindingChange(keelume_engine::finding::live::PreparedFindingChangeV1),
    Release(keelume_engine::release::live::PreparedReleaseCurrentV1),
    Retirement {
        candidate: crate::retention::PreparedCurrentRetirementV1,
        prepared: keelume_engine::project_bootstrap::PreparedBootstrapRetirementV1,
    },
}

/// Prepare Issue decision inputs after resolving the complete original operation.
pub(crate) fn current_issue_decision_prepare(
    roots: crate::OpenRequest,
    request: keelume_engine::planning::draft::IssueDecisionPreparationRequestV1,
) -> Result<crate::AppOutput, AppError> {
    let mut source = crate::planning::service::CurrentPlanSourceV2::acquire_for_read(&roots)?;
    let result = (|| {
        // Only a complete original can establish Exact or Conflict.
        if let Some(original) = request.complete_request() {
            let operation = CurrentPlanMutationRequestV2::Issue(original.clone());
            if let Some(receipt) = operation.lookup(&source.store, &mut source.view)? {
                return Ok(crate::AppOutput::new(serde_json::json!({
                    "outcome":"exact","receipt":receipt,"write_authorized":false,
                    "limitations":["Use the saved original; preparing again does not replace it."]
                })));
            }
        }
        source.view.require_settled()?;
        source.check_identity(request.generation_id(), request.project_id())?;
        let owners = source.view.initialized()?;
        if request.complete_request().is_none() {
            let key = request.operation_key();
            if source.has_public_or_phase_operation(key)? {
                return Err(AppError::cli(
                    "prepare_operation_already_recorded",
                    "operation is known; recover with its complete original instead of preparing bindings",
                ));
            }
            owners
                .bootstrap
                .require_current_operation_epoch(key.operation_epoch)?;
        }
        let preparation = owners
            .planning
            .prepare_issue_decision(&request, source.view.source.cut().last_sequence)?;
        Ok(crate::AppOutput::new(serde_json::json!({
            "protocol":keelume_model::NG_PROTOCOL,"schema_version":1,"kind":"issue_decision_preparation",
            "project_id":request.project_id(),"generation_id":request.generation_id(),
            "profile":source.view.source.profile(),"read_prefix":source.view.source.cut(),
            "planning_root":owners.planning.root(),
            "preparation":preparation.as_json(),"write_authorized":false,
            "limitations":["A prepared subject is not a human decision or grant.",
                "Mutation checks the fresh writer cut and the complete owner facts."]
        })))
    })();
    source.finish_read(result)
}

pub(crate) fn current_decision_prepare(
    roots: crate::OpenRequest,
    route: keelume_engine::planning::draft::PlanDecisionRouteV1,
    selector: crate::review::input::DeclaredPlanReadInput,
    supplied: Option<serde_json::Map<String, Value>>,
) -> Result<crate::AppOutput, AppError> {
    use keelume_engine::planning::draft::{PlanDecisionRequestV1, PlanDecisionRouteV1};
    use serde_json::json;
    let mut cut = crate::planning::service::CurrentPlanSourceV2::open(&roots)?;
    cut.view.require_settled()?;
    cut.check_identity(&selector.generation_id, &selector.project_id)?;
    let owners = cut.view.initialized()?.clone();
    let workspace = crate::planning::service::declared_binding_digest(&cut.authority)?;
    let reference = &selector.candidate_ref;
    let (mut bindings, facts) = match route {
        PlanDecisionRouteV1::PlanApprove => {
            let baseline =
                if let Some(approved) = owners.planning.latest_approved(&reference.plan_id) {
                    let artifact = cut
                        .view
                        .acquire_dependency(&cut.store, approved.artifact_reference())?;
                    Some(
                        owners
                            .planning
                            .resolve_approved(&approved.reference(), artifact)?,
                    )
                } else {
                    None
                };
            let prepared =
                owners
                    .planning
                    .approval_preparation(reference, &workspace, baseline.as_ref())?;
            let issue_gate = if supplied.is_none() {
                Some(crate::planning::service::plan_approval_issue_reading(
                    &cut.store,
                    &mut cut.view,
                    reference,
                    baseline.as_ref(),
                )?)
            } else {
                None
            };
            let origin = prepared.frozen();
            let readiness = owners.review.readiness(origin)?;
            let coverage = keelume_model::canonical::parse_json_strict(
                owners.review.coverage_projection(origin)?.as_bytes(),
            )?;
            let mut candidate = origin.candidate().clone();
            candidate.revision =
                keelume_model::Revision::new(candidate.revision.get().checked_add(1).ok_or_else(
                    || AppError::cli("invalid_request", "approval revision overflow"),
                )?)?;
            candidate.state = keelume_model::DeclarationState::Approved;
            let bindings = json!({"frozen_ref":reference,"candidate":candidate,"markdown_body":origin.markdown_body(),
                "approval_basis":{"frozen_candidate_root":origin.candidate_root(),"participant_basis_root":origin.participant_basis().root(),
                    "review_coverage_root":coverage["review_coverage_root"],"expected_review_state_root":owners.review.root(),
                    "finding_batch_root":readiness.finding_batch_root(),"previous_approved":prepared.previous_approved,
                    "lineage_root":prepared.lineage_root,"commitment_delta_root":prepared.delta.root}});
            let facts = json!({"preparation":{"previous_approved":prepared.previous_approved,"lineage_root":prepared.lineage_root,"delta":prepared.delta,
                    "source_bundle":prepared.delta.source_bundle()?},
                "frozen_artifact":crate::planning::service::declared_artifact_value(origin.record().artifact())?,
                "baseline_artifact":baseline.as_ref().map(|row| crate::planning::service::declared_artifact_value(row.artifact()?)).transpose()?,
                "review":{"origin":crate::planning::service::current_origin_value(origin),"coverage":coverage,"readiness":readiness},
                "issue_gate":issue_gate});
            (bindings, facts)
        }
        PlanDecisionRouteV1::PlanSelect => {
            let artifact = cut
                .view
                .acquire_dependency(&cut.store, owners.planning.approval_dependency(reference)?)?;
            let target = owners.planning.resolve_approved(reference, artifact)?;
            let prepared = owners.planning.selection_preparation(&target)?;
            let previous_artifact = owners
                .planning
                .selection()
                .map(|selection| {
                    let approved = owners
                        .planning
                        .approved(selection.selected_plan())
                        .expect("checked selected approval");
                    crate::planning::service::declared_artifact_value(approved.artifact()?)
                })
                .transpose()?;
            let bindings = json!({"previous_selection":prepared.previous_selection,"selected_plan":reference,
                "approved_candidate_root":prepared.approved_candidate_root,"selection_lineage_root":prepared.selection_lineage_root,
                "commitment_delta_root":prepared.delta.root});
            let facts = json!({"preparation":prepared,"target_record":target.as_json(),
                "target_artifact":crate::planning::service::declared_artifact_value(target.artifact()?)?,
                "previous_selection_artifact":previous_artifact,"review_observation":"admitted_approval_conclusion_not_fresh_review"});
            (bindings, facts)
        }
    };
    let object = bindings.as_object_mut().expect("typed decision bindings");
    object.insert("protocol".into(), json!(keelume_model::NG_PROTOCOL));
    object.insert("schema_version".into(), json!(2));
    object.insert(
        "operation_epoch".into(),
        json!(owners.bootstrap.operation_epoch()),
    );
    object.insert("generation_id".into(), json!(cut.store.generation_id()));
    object.insert("project_id".into(), json!(owners.bootstrap.project().id));
    object.insert("route".into(), json!(route));
    object.insert(
        "expected_planning_root".into(),
        json!(owners.planning.root()),
    );
    object.insert("workspace_binding_digest".into(), json!(workspace));
    let proposal = if let Some(mut supplied) = supplied {
        for (key, observed) in object.iter() {
            let value = supplied.get_mut(key).ok_or_else(|| {
                AppError::cli(
                    "invalid_request",
                    format!("/request/{key} must be present; use null for a proposed binding"),
                )
            })?;
            crate::planning::service::fill_decision_binding(
                value,
                observed,
                &format!("/request/{key}"),
            )?;
        }
        let request = PlanDecisionRequestV1::prepare_subjects_json(
            &keelume_model::canonicalize_json_value_v1(&Value::Object(supplied))?,
        )?;
        if cut
            .store
            .lookup_current_operation_v2(
                &cut.view.source,
                &keelume_model::event::OperationAddress::Public(
                    keelume_model::event::OperationKey {
                        generation_id: request.generation_id().clone(),
                        operation_epoch: request.operation_epoch(),
                        operation_id: request.operation_id().clone(),
                    },
                ),
            )?
            .is_some()
        {
            return Err(AppError::cli(
                "prepare_operation_already_recorded",
                "operation is saved; query with the complete original instead of preparing again",
            ));
        }
        let admitted = prepare_current_plan_decision(
            &cut.store,
            &mut cut.view,
            &workspace,
            &request,
            current_admission_time()?,
        )?;
        let issue_gate = crate::planning::service::prepared_plan_issue_gate(
            &cut.store,
            &mut cut.view,
            &admitted,
        )?
        .map(|gate| gate.as_json());
        let resolved_grant = admitted
            .resolved_grant()
            .map(|grant| Ok::<_, AppError>(json!({"original":grant,"grant_root":grant.root()?})))
            .transpose()?;
        let template = json!(request);
        let count = template["commitment_dispositions"]
            .as_array()
            .expect("typed dispositions")
            .len();
        let dispositions = (0..count)
            .map(|index| {
                let root = match &request {
                    PlanDecisionRequestV1::Approval(request) => {
                        request.disposition_subject_root(index)
                    }
                    PlanDecisionRequestV1::Selection(request) => {
                        request.disposition_subject_root(index)
                    }
                }?;
                Ok::<_, AppError>(json!({"index":index,"subject_root":root}))
            })
            .collect::<Result<Vec<_>, _>>()?;
        Some(
            json!({"request_template":template,"request_digest":request.request_digest()?,"decision_subject_root":request.decision_subject_root()?,
            "disposition_subjects":dispositions,"resolved_grant":resolved_grant,"admission_observation":admitted.observation(),
            "issue_gate":issue_gate,
            "status":"proposed_input","write_authorized":false}),
        )
    } else {
        None
    };
    cut.ensure_current()?;
    Ok(crate::AppOutput::new(
        json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":2,
        "generation_id":cut.store.generation_id(),"project_id":owners.bootstrap.project().id,"route":route,
        "profile":cut.view.source.profile(),"read_prefix":cut.view.source.cut(),
        "status":if proposal.is_some() {"prepared"} else {"facts_only"},"bindings":bindings,"facts":facts,"proposal":proposal,
        "write_authorized":false,"limitations":["preparation proposes input, not a human decision, approval, selection or execution authority",
            "admission is checked at the observed cut/time and is not reserved","selection relies on admitted approval conclusions, not fresh historical review"]}),
    ))
}

pub(crate) fn prepare_current_plan_decision(
    store: &Store,
    view: &mut crate::read_view::acquisition::CurrentReadV2,
    workspace: &Sha256Digest,
    request: &keelume_engine::planning::draft::PlanDecisionRequestV1,
    time: u64,
) -> Result<keelume_engine::planning::draft::PreparedCurrentPlanDecisionV2, AppError> {
    use keelume_engine::planning::draft::PlanDecisionRequestV1;
    let owners = view.initialized()?.clone();
    let observation = keelume_engine::planning::draft::PlanAdmissionObservationV1::new(
        time,
        view.source.cut().last_sequence,
        view.source
            .cut()
            .last_digest
            .clone()
            .ok_or_else(|| current_transaction_error("decision requires initialized prefix"))?,
    );
    let target = request.target();
    Ok(match request {
        PlanDecisionRequestV1::Approval(request) => {
            let baseline = if let Some(approved) = owners
                .planning
                .latest_approved(&request.frozen_ref().plan_id)
            {
                let artifact = view.acquire_dependency(store, approved.artifact_reference())?;
                Some(
                    owners
                        .planning
                        .resolve_approved(&approved.reference(), artifact)?,
                )
            } else {
                None
            };
            let subject =
                owners
                    .planning
                    .approval_subject(request, workspace, baseline.as_ref())?;
            let authorization = owners.review.authorize_approval(&subject)?;
            owners
                .planning
                .prepare_approval(&subject, &authorization, workspace, observation)?
        }
        PlanDecisionRequestV1::Selection(request) => {
            view.require_settled()?;
            let artifact =
                view.acquire_dependency(store, owners.planning.approval_dependency(&target)?)?;
            let target = owners.planning.resolve_approved(&target, artifact)?;
            owners
                .planning
                .prepare_selection(request, &target, workspace, observation)?
        }
    })
}

pub(crate) fn current_admission_time() -> Result<u64, AppError> {
    let milliseconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|error| AppError::cli("admission_clock_unavailable", error.to_string()))?
        .as_millis();
    u64::try_from(milliseconds).map_err(|_| {
        AppError::cli(
            "admission_clock_unavailable",
            "admission clock is outside u64 milliseconds",
        )
    })
}

pub(crate) fn current_work_package_observation(
    view: &crate::read_view::acquisition::CurrentReadV2,
    binding: &keelume_model::WorkspaceBinding,
    time: Option<u64>,
) -> Result<keelume_engine::work_package_spec::live::WorkPackageAdmissionObservationV1, AppError> {
    let cut = view.source.cut();
    let digest = cut.last_digest.clone().ok_or_else(|| {
        current_transaction_error("WorkPackage admission requires an initialized prefix")
    })?;
    let observation =
        keelume_engine::work_package_spec::live::WorkPackageAdmissionObservationV1::new(
            cut.last_sequence,
            digest,
            binding.clone(),
        );
    Ok(match time {
        Some(time) => observation.at_time(time),
        None => observation,
    })
}

pub(crate) fn prepare_current_work_package_candidate(
    store: &Store,
    view: &mut crate::read_view::acquisition::CurrentReadV2,
    binding: &keelume_model::WorkspaceBinding,
    request: &keelume_engine::work_package_spec::live::WorkPackageCandidateRequestV1,
    time: Option<u64>,
) -> Result<keelume_engine::work_package_spec::live::PreparedWorkPackageCurrentV2, AppError> {
    let owners = view.initialized()?.clone();
    let selected = owners.planning.selected_approved()?;
    let plan = selected.approval().artifact()?;
    let context =
        keelume_engine::work_package_spec::WorkPackageSpecPlanContextV1::from_selected_current(
            &selected,
            plan,
            store.project_artifact(),
        )?;
    let approved = if let Some(reference) = owners
        .work_package
        .candidate_source_dependency(&context, request)?
    {
        let artifact = view.acquire_dependency(store, reference)?;
        Some(
            owners
                .work_package
                .resolve_approved(&request.candidate().work_package_id, artifact)?,
        )
    } else {
        None
    };
    Ok(owners.work_package.prepare_candidate(
        &owners.planning,
        plan,
        store.project_artifact(),
        request,
        current_work_package_observation(view, binding, time)?,
        approved.as_ref(),
    )?)
}

struct PreparedCurrentPlanMutationV2 {
    previous: crate::read_view::acquisition::CurrentOwnersV2,
    next: crate::read_view::acquisition::CurrentOwnersV2,
    route: CurrentRouteV2,
    owner: CurrentPreparedOwnerV2,
    draft: Option<keelume_store::artifact::ArtifactDraft>,
    event: keelume_store::ledger::EventDraft,
}

impl PreparedCurrentPlanMutationV2 {
    /// Complete each participating owner once against the actual Store event.
    /// A staged event or copied first-result object is never an append receipt.
    fn completed(
        &self,
        resolved: &keelume_store::current_state::ResolvedCurrentEventV1,
        observation: WriteObservation,
        project: &keelume_model::artifact::PublishedArtifact,
    ) -> Result<
        (
            crate::read_view::acquisition::CurrentOwnersV2,
            CurrentPlanMutationReceiptV2,
        ),
        AppError,
    > {
        let event = resolved.event();
        let payload = resolved.payload();
        let expected =
            keelume_model::current::CurrentEventPayload::from_payload(&self.event.payload)?;
        // Store supplies the actual durable wire and separately verified body.
        // Its receipt always identifies that wire, never a rewritten payload.
        // Bind every prepared joint effect before any owner can reuse staging:
        // this includes the complete profile, root vectors, deltas and result.
        if event.schema_version != 1
            || event.protocol != self.event.protocol
            || event.generation_id != self.event.generation_id
            || event.operation_id != self.event.operation_id
            || event.actor != self.event.actor
            || event.action != self.event.action
            || event.subjects != self.event.subjects
            || event.artifacts != self.event.artifacts
            || payload != &expected
        {
            return Err(current_transaction_error(
                "actual committed event differs from the complete prepared joint event",
            ));
        }
        let mut actual = self.previous.clone();
        let receipt = match &self.owner {
            CurrentPreparedOwnerV2::Retirement { prepared, .. } => {
                let receipt = prepared.request().completed_receipt(
                    prepared.next_bootstrap(),
                    event,
                    payload,
                )?;
                actual.bootstrap = prepared.next_bootstrap().clone();
                CurrentPlanMutationReceiptV2::from_retirement(&receipt)?
            }
            CurrentPreparedOwnerV2::Candidate(prepared) => {
                let (planning, event_receipt) = prepared.completed(event, payload)?;
                actual.planning = planning;
                let receipt =
                    CurrentPlanMutationReceiptV2::new(prepared.first_result(), event_receipt)?;
                if self.route.reaction() == CurrentRouteReactionV2::ObservePlanFrozen {
                    actual.review = self
                        .previous
                        .review
                        .apply_committed_delta(&actual.planning, event, payload)
                        .map_err(|error| receipt.retaining(error.into(), observation))?;
                }
                receipt
            }
            CurrentPreparedOwnerV2::Review(prepared) => {
                let (review, event_receipt) =
                    prepared.completed(&actual.planning, event, payload)?;
                actual.review = review;
                CurrentPlanMutationReceiptV2::new(prepared.first_result(), event_receipt)?
            }
            CurrentPreparedOwnerV2::Decision(prepared) => {
                let (planning, event_receipt) = prepared.completed(event, payload)?;
                actual.planning = planning;
                let receipt =
                    CurrentPlanMutationReceiptV2::new(prepared.first_result(), event_receipt)?;
                if self.route.reaction() == CurrentRouteReactionV2::SelectPlan {
                    let selected = actual
                        .planning
                        .selected_approved()
                        .map_err(|error| receipt.retaining(error.into(), observation))?;
                    let context =
                        keelume_engine::work_package_spec::WorkPackageSpecPlanContextV1::from_selected_current(
                            &selected,
                            selected
                                .approval()
                                .artifact()
                                .map_err(|error| receipt.retaining(error.into(), observation))?,
                            project,
                        )
                        .map_err(|error| receipt.retaining(error.into(), observation))?;
                    actual.work_package = self
                        .previous
                        .work_package
                        .apply_committed_delta(
                            &self.previous.planning,
                            &actual.planning,
                            event,
                            payload,
                            None,
                            Some(&context),
                        )
                        .map_err(|error| receipt.retaining(error.into(), observation))?;
                }
                receipt
            }
            CurrentPreparedOwnerV2::Issue(prepared) => {
                let (planning, event_receipt) = prepared.completed(event, payload)?;
                actual.planning = planning;
                CurrentPlanMutationReceiptV2::new(prepared.first_result(), event_receipt)?
            }
            CurrentPreparedOwnerV2::WorkPackageCandidate {
                staged: prepared, ..
            } => {
                let (work_package, event_receipt) =
                    prepared.completed(&actual.planning, event, payload)?;
                actual.work_package = work_package;
                CurrentPlanMutationReceiptV2::new(prepared.first_result(), event_receipt)?
            }
            CurrentPreparedOwnerV2::Release(prepared) => {
                let (release, event_receipt) = prepared.completed(
                    &crate::read_view::acquisition::current_profile(),
                    event,
                    payload,
                )?;
                actual.release = release;
                CurrentPlanMutationReceiptV2::new(prepared.first_result(), event_receipt)?
            }
            CurrentPreparedOwnerV2::WorkPackageReview(prepared) => {
                let (work_package, event_receipt) =
                    prepared.completed(&actual.planning, event, payload)?;
                actual.work_package = work_package;
                CurrentPlanMutationReceiptV2::new(prepared.first_result(), event_receipt)?
            }
            CurrentPreparedOwnerV2::Attempt(prepared) => {
                let (attempt, event_receipt) = prepared.completed(
                    &crate::read_view::acquisition::current_profile(),
                    event,
                    payload,
                )?;
                actual.attempt = attempt;
                CurrentPlanMutationReceiptV2::new(prepared.first_result(), event_receipt)?
            }
            CurrentPreparedOwnerV2::Finding(prepared) => {
                let (finding, event_receipt) = prepared.completed(
                    &crate::read_view::acquisition::current_profile(),
                    event,
                    payload,
                )?;
                actual.finding = finding;
                CurrentPlanMutationReceiptV2::new(prepared.first_result(), event_receipt)?
            }
            CurrentPreparedOwnerV2::FindingChange(prepared) => {
                let (finding, event_receipt) = prepared.completed(
                    &crate::read_view::acquisition::current_profile(),
                    event,
                    payload,
                )?;
                actual.finding = finding;
                CurrentPlanMutationReceiptV2::new(prepared.first_result(), event_receipt)?
            }
        };
        if actual.roots() != self.next.roots() {
            return Err(receipt.retaining(
                current_transaction_error(
                    "actual completed owner roots differ from the prepared joint result",
                ),
                observation,
            ));
        }
        Ok((actual, receipt))
    }
}

pub(crate) fn current_transaction_error(detail: &str) -> AppError {
    AppError::new(
        AppErrorSource::Engine,
        "owner_commit_mismatch",
        Value::Null,
        detail,
    )
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum EvidenceWriterPurpose {
    InitialOrLookup,
    CapturedObservation,
}

#[cfg(test)]
thread_local! {
    static EVIDENCE_OBSERVATION_WAIT_TEST: std::cell::RefCell<
        Option<(usize, Option<std::time::Duration>, std::sync::mpsc::Sender<()>)>
    > = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
pub(crate) fn evidence_observation_wait_for_test(
    skip_observations: usize,
    wait: Option<std::time::Duration>,
    first_busy: std::sync::mpsc::Sender<()>,
) {
    EVIDENCE_OBSERVATION_WAIT_TEST.with(|planned| {
        assert!(
            planned
                .borrow_mut()
                .replace((skip_observations, wait, first_busy))
                .is_none()
        );
    });
}

/// Transfer one checked observation under the writer; a new physical source
/// is qualified normally. No owner state or parsed content crosses operations.
/// Only acquisition's WriterBusy is retried: this call has not begun a save.
/// The caller retains its owned capture throughout one non-resetting deadline.
/// This bounds contention waiting, not filesystem I/O or canonical durability.
pub(crate) fn evidence_writer(
    source: &mut crate::planning::service::CurrentRecoveryAbortSourceV2,
    purpose: EvidenceWriterPurpose,
) -> Result<keelume_store::lock::WriterLease, AppError> {
    let wait = std::time::Duration::from_secs(match purpose {
        EvidenceWriterPurpose::InitialOrLookup => 2,
        EvidenceWriterPurpose::CapturedObservation => 10,
    });
    #[cfg(test)]
    let (wait, mut first_busy) = if purpose == EvidenceWriterPurpose::CapturedObservation {
        EVIDENCE_OBSERVATION_WAIT_TEST.with(|planned| {
            let mut planned = planned.borrow_mut();
            if let Some((skip_observations, _, _)) = planned.as_mut() {
                if *skip_observations > 0 {
                    *skip_observations -= 1;
                    return (wait, None);
                }
            }
            match planned.take() {
                Some((_, override_wait, notification)) => {
                    (override_wait.unwrap_or(wait), Some(notification))
                }
                None => (wait, None),
            }
        })
    } else {
        (wait, None)
    };
    let deadline = std::time::Instant::now() + wait;
    let (writer, acquired) = loop {
        match source.store.acquire_current_writer_with_source_v2(
            source.view.source.profile(),
            Some(&source.view.source),
        ) {
            Ok(value) => break value,
            Err(error) if error.code == keelume_store::error::StoreErrorCode::WriterBusy => {
                #[cfg(test)]
                if let Some(notification) = first_busy.take() {
                    let _ = notification.send(());
                }
                let now = std::time::Instant::now();
                if now >= deadline {
                    return Err(error.into());
                }
                // Cancellation forbids another launch, but does not discard
                // an observation already owned by this live invocation.
                std::thread::sleep((deadline - now).min(std::time::Duration::from_millis(20)));
            }
            Err(error) => return Err(error.into()),
        }
    };
    source.authority.revalidate()?;
    if acquired.shares_observation_with(&source.view.source)
        && acquired.profile() == source.view.source.profile()
        && acquired.cut() == source.view.source.cut()
        && acquired.roots() == source.view.source.roots()
        && !acquired.used_previous_base()
        && !source.view.source.used_previous_base()
    {
        source.view.check(&source.store)?;
        source.view.source = acquired;
    } else {
        source.view = crate::read_view::acquisition::qualify_current(&source.store, acquired)?;
    }
    source.view.require_settled()?;
    Ok(writer)
}

pub(crate) fn evidence_result(receipt: &CurrentPlanMutationReceiptV2) -> crate::AppOutput {
    crate::AppOutput::new(serde_json::json!({
        "protocol":keelume_model::NG_PROTOCOL,"schema_version":1,"kind":"evidence_run_result",
        "receipt":receipt.value(),"write_authorized":false,
        "runtime":{"at_commit":"revoked_only","current":"not_observed"},
        "limitations":["A phase receipt is not Evidence satisfaction.",
            "A missing response never authorizes another spawn."]
    }))
}

/// Lookup never returns a launch capability. Full public keys are reserved
/// across Save and Evidence even though their internal phase addresses differ.
pub(crate) fn existing_evidence_run(
    source: &mut crate::planning::service::CurrentRecoveryAbortSourceV2,
    request: &keelume_engine::evidence::live_wire::VerificationRunRequestV1,
    writer: Option<&keelume_store::lock::WriterLease>,
) -> Result<Option<crate::AppOutput>, AppError> {
    use keelume_engine::project_bootstrap::OperationEpochStatus;
    use keelume_model::event::OperationAddress;
    let owners = source.view.initialized()?.clone();
    let key = request.operation_key();
    if request.project_id != owners.bootstrap.project().id
        || &request.generation_id != source.store.generation_id()
    {
        return Err(AppError::cli(
            "generation_mismatch",
            "Evidence request has another canonical identity",
        ));
    }
    if owners.attempt.has_pending_save(&key)? {
        return Err(AppError::cli(
            "operation_conflict",
            "operation key belongs to a pending Save",
        ));
    }
    if let Some(run) = owners.evidence.run(&key) {
        if run.request() != request {
            return Err(AppError::cli(
                "operation_conflict",
                "Evidence key has another complete request",
            ));
        }
        let status = owners
            .bootstrap
            .classify_operation_epoch(key.operation_epoch);
        if status == OperationEpochStatus::Retired && !run.pending() {
            return Err(AppError::cli(
                "operation_retired",
                "Evidence result is outside the retained Exact range",
            ));
        }
        let phase_outside_retained_history = run.phase() != "final"
            && source
                .store
                .current_retained_history_seed_v1(&source.view.source)?
                .is_some_and(|seed| run.latest_sequence() <= seed.before().sequence);
        if run.pending()
            && (status == OperationEpochStatus::Retired || phase_outside_retained_history)
        {
            // This complete matching owner request already proves unresolved
            // responsibility. Retired public epochs and internal phases beyond
            // the checked H boundary cannot provide retained Exact here; the
            // retained catalog never includes internal Evidence phase addresses.
            // Do not require a host locator merely to repeat these canonical
            // pending facts, and do not reconstruct an original receipt.
            return Ok(Some(crate::AppOutput::new(serde_json::json!({
                "protocol":keelume_model::NG_PROTOCOL,"schema_version":1,"kind":"evidence_run_pending",
                "execution":run.as_json()?,"receipt":null,"write_authorized":false,
                "limitation":"Operation remains unresolved; its original phase receipt is outside retained history. No process was started."
            }))));
        }
        let address = match run.phase() {
            "native_claimed" => OperationAddress::EvidenceNativeClaim(key),
            "adapter_claimed" => OperationAddress::EvidenceAdapterClaim(key),
            "final" => OperationAddress::Public(key),
            _ => {
                return Err(current_transaction_error(
                    "unsupported retained Evidence phase",
                ));
            }
        };
        let event = source
            .store
            .lookup_current_operation_v2(&source.view.source, &address)?;
        if let Some(event) = event {
            crate::read_view::acquisition::check_current_event_versions(
                event.event(),
                event.payload(),
            )?;
            let demand = keelume_engine::evidence::live::EvidenceEventReadV1::from_payload(
                source.view.source.profile(),
                event.payload(),
            )?;
            let mut contents = source
                .view
                .current_originals
                .contents(&source.store, &demand.content_references())?;
            contents.extend(source.view.current_originals.contents(
                &source.store,
                &demand.additional_content_references(&contents)?,
            )?);
            let resolved = demand.resolve(&contents)?;
            let (first, receipt) = owners
                .evidence
                .lookup_operation(
                    source.view.source.profile(),
                    request,
                    &address,
                    Some((event.event(), event.payload(), &resolved)),
                )?
                .ok_or_else(|| {
                    current_transaction_error("located Evidence phase became Missing")
                })?;
            source
                .store
                .check_resolved_current_event_v1(&source.view.source, &event)?;
            if let Some(writer) = writer {
                source.store.confirm_current_event_v2(
                    writer,
                    &source.view.source,
                    &address,
                    &receipt,
                )?;
            }
            return Ok(Some(evidence_result(&CurrentPlanMutationReceiptV2::new(
                &first, receipt,
            )?)));
        }
        return Err(current_transaction_error(
            "retained Evidence phase lacks its required canonical original",
        ));
    }
    let public = source
        .store
        .lookup_current_operation_v2(&source.view.source, &OperationAddress::Public(key.clone()))?;
    if public.is_some() {
        return Err(AppError::cli(
            "operation_conflict",
            "public operation key belongs to another owner",
        ));
    }
    owners
        .bootstrap
        .require_current_operation_epoch(key.operation_epoch)?;
    Ok(None)
}

/// Canonical full-original lookup for controlled runs. An internal phase may
/// have a real receipt while the public operation and OS outcome remain pending.
pub(crate) fn query_evidence_run_operation(
    roots: crate::OpenRequest,
    request: keelume_engine::evidence::live_wire::VerificationRunRequestV1,
) -> Result<crate::AppOutput, AppError> {
    let mut source =
        crate::planning::service::CurrentRecoveryAbortSourceV2::open(&roots.canonical_root)?;
    let (outcome, receipt, phase_receipt) = match existing_evidence_run(&mut source, &request, None)
    {
        Ok(Some(found)) => {
            let run = source
                .view
                .initialized()?
                .evidence
                .run(&request.operation_key())
                .expect("matched Evidence owner");
            let receipt = found.as_json()["receipt"].clone();
            if receipt.is_null() {
                (
                    "pending_recovery",
                    serde_json::Value::Null,
                    serde_json::Value::Null,
                )
            } else if run.phase() == "final" {
                ("exact", receipt, serde_json::Value::Null)
            } else {
                ("pending_recovery", serde_json::Value::Null, receipt)
            }
        }
        Ok(None) => (
            if source.view.unsettled().is_empty() {
                "missing"
            } else {
                "unsettled"
            },
            serde_json::Value::Null,
            serde_json::Value::Null,
        ),
        Err(error) if error.code() == "operation_conflict" => {
            ("conflict", serde_json::Value::Null, serde_json::Value::Null)
        }
        Err(error) if error.code() == "operation_retired" => (
            "operation_retired",
            serde_json::Value::Null,
            serde_json::Value::Null,
        ),
        Err(error) if error.code() == "epoch_closed" => (
            "epoch_closed",
            serde_json::Value::Null,
            serde_json::Value::Null,
        ),
        Err(error) => return Err(error),
    };
    let observation = if matches!(outcome, "exact" | "pending_recovery") {
        source
            .view
            .initialized()?
            .evidence
            .run(&request.operation_key())
            .map(|run| run.as_json())
            .transpose()?
    } else {
        None
    };
    source.authority.revalidate()?;
    source.view.check(&source.store)?;
    Ok(crate::AppOutput::new(serde_json::json!({
        "protocol":keelume_model::NG_PROTOCOL,"schema_version":1,"kind":"evidence_operation_query",
        "generation_id":source.store.generation_id(),"project_id":request.project_id,
        "operation":request.operation_key(),"outcome":outcome,
        "receipt":receipt,"phase_receipt":phase_receipt,"observation":observation,
        "read_prefix":source.view.source.cut(),"owner_roots":source.view.source.roots(),
        "publication":"not_attempted","write_authorized":false,"spawn_authority":false,
        "limitations":["Exact confirms the original canonical final, not PASS or known OS completion.",
            "A phase receipt or pending observation never authorizes another process."]
    })))
}

/// A definitive fresh append alone may return success. Any ambiguous append
/// returns recovery data; only commit_evidence_claim can issue a launch value.
pub(crate) fn commit_evidence_phase(
    source: &mut crate::planning::service::CurrentRecoveryAbortSourceV2,
    writer: &mut keelume_store::lock::WriterLease,
    request: &keelume_engine::evidence::live_wire::VerificationRunRequestV1,
    phase: &keelume_engine::evidence::live::PreparedEvidencePhaseV1,
) -> Result<CurrentPlanMutationReceiptV2, AppError> {
    use crate::read_view::acquisition::{current_after_commit, publish_current_contents};
    let revoked = runtime::revoke_current_canonical_target(
        &source.store,
        &source.authority,
        writer,
        &source.view,
        Some(&request.attempt_id),
    )?;
    let payload = phase.event_payload(source.view.source.profile())?;
    let publications = publish_current_contents(&source.store, writer, phase.contents())?;
    source.store.check_content_publications_v1(&publications)?;
    source.authority.revalidate()?;
    source.view.check(&source.store)?;
    runtime::confirm_current_recovery_abort(
        &source.store,
        &source.authority,
        &revoked,
        &source.view,
    )?;
    let draft = keelume_store::ledger::EventDraft {
        protocol: keelume_model::NG_PROTOCOL.into(),
        generation_id: request.generation_id.clone(),
        operation_id: request.operation_id.clone(),
        actor: request.actor_reference.clone(),
        action: keelume_model::ValidatedText::new(phase.action())?,
        subjects: vec![keelume_model::ObjectRef::Attempt {
            attempt_id: request.attempt_id.clone(),
        }],
        artifacts: Vec::new(),
        payload: payload.to_payload()?,
    };
    let mut appended = source.store.append_current_v2(writer, &source.view.source, draft, None)
        .map_err(|error| {
            let error = crate::error::OwnerMutationError::<keelume_engine::PlanningError>::Append(error).into_app();
            AppError::new(error.source_kind(), error.code().to_owned(),
                serde_json::json!({"operation":request.operation_key(),"phase":phase.action(),
                    "retry":"query the original operation; do not respawn","runtime":"revoked_only"}),
                error.detail().to_owned()).with_write_observation(error.write_observation().unwrap_or(WriteObservation::MayHaveWritten))
                .with_cause(error)
        })?;
    let post = appended.take_post_current();
    let (event, fresh, locator) = appended.into_parts();
    let receipt = CurrentPlanMutationReceiptV2::new(
        phase.first_result(),
        keelume_model::event::EventReceipt::from(event.event()),
    )?;
    if !fresh {
        return Err(receipt.retaining(
            AppError::cli(
                "evidence_claim_not_fresh",
                "historical matching phase cannot create a launch capability",
            ),
            WriteObservation::HistoricalMatch,
        ));
    }
    let result = (|| -> Result<(), AppError> {
        if event.payload() != &payload {
            return Err(current_transaction_error(
                "durable Evidence phase differs from prepared payload",
            ));
        }
        let mut owners = source.view.initialized()?.clone();
        owners.evidence = phase.next().clone();
        let attempts = std::mem::take(&mut source.view.attempt_originals);
        let contents =
            std::mem::take(&mut source.view.current_originals).after_append(publications);
        source.view = current_after_commit(
            &source.store,
            owners,
            event.event(),
            post,
            attempts,
            contents,
        )?;
        source
            .store
            .check_resolved_current_event_v1(&source.view.source, &event)?;
        locator?;
        source.view.require_settled()?;
        runtime::confirm_current_recovery_abort(
            &source.store,
            &source.authority,
            &revoked,
            &source.view,
        )?;
        Ok(())
    })();
    result.map_err(|error| receipt.retaining(error, WriteObservation::AppendConfirmed))?;
    Ok(receipt)
}

/// Commit this exact prepared claim before issuing its one-use launch value.
/// Exact, ambiguous append and incomplete publication return no capability.
pub(crate) fn commit_evidence_claim<'writer>(
    source: &mut crate::planning::service::CurrentRecoveryAbortSourceV2,
    writer: &'writer mut keelume_store::lock::WriterLease,
    request: &keelume_engine::evidence::live_wire::VerificationRunRequestV1,
    phase: &keelume_engine::evidence::live::PreparedEvidencePhaseV1,
) -> Result<(CurrentPlanMutationReceiptV2, FreshEvidenceClaim<'writer>), AppError> {
    let (operation, role, prepared_root) = phase.launch_claim().ok_or_else(|| {
        current_transaction_error("Evidence launch requires a prepared claim phase")
    })?;
    if operation != &request.operation_key() {
        return Err(current_transaction_error(
            "prepared Evidence claim belongs to another operation",
        ));
    }
    let receipt = commit_evidence_phase(source, writer, request, phase)?;
    Ok((
        receipt,
        FreshEvidenceClaim {
            writer,
            operation: operation.clone(),
            role,
            prepared_root: prepared_root.clone(),
        },
    ))
}

pub(crate) fn retain_current_receipt(
    error: AppError,
    receipt: Option<&CurrentPlanMutationReceiptV2>,
    observation: WriteObservation,
) -> AppError {
    match receipt {
        Some(receipt) => receipt.retaining(error, observation),
        None => error,
    }
}

fn ensure_current_plan_cut(
    store: &Store,
    authority: &CurrentMutationAuthority,
    view: &crate::read_view::acquisition::CurrentReadV2,
) -> Result<(), AppError> {
    #[cfg(test)]
    let git_timing = CurrentPlanCheckTiming::start("authority_revalidate");
    authority.revalidate()?;
    #[cfg(test)]
    drop(git_timing);
    #[cfg(test)]
    let _source_timing = CurrentPlanCheckTiming::start("view_check");
    view.check(store)
}

pub(crate) fn execute_current_plan(
    roots: crate::OpenRequest,
    request: CurrentPlanMutationRequestV2,
) -> Result<crate::AppOutput, AppError> {
    execute_current_plan_with_save_guards(
        roots,
        request,
        crate::attempt::save::SaveGuardSources::default(),
    )
}

pub(crate) fn execute_current_plan_with_save_guards(
    roots: crate::OpenRequest,
    request: CurrentPlanMutationRequestV2,
    mut save_guards: crate::attempt::save::SaveGuardSources,
) -> Result<crate::AppOutput, AppError> {
    execute_current_plan_inner(&roots, &request, &mut save_guards, false).map_err(|error| {
        let error = if error.committed_response().is_none()
            && !matches!(error.code(), "pending_recovery" | "operation_conflict")
            && matches!(
                &request,
                CurrentPlanMutationRequestV2::Attempt(
                    keelume_engine::attempt::live::AttemptCurrentRequestV1::Save(_)
                )
            ) {
            // The failed call may have stopped before it could load its pending
            // intent (for example because HEAD or qualification changed).
            let observed = (|| -> Result<Option<keelume_model::event::EventReceipt>, AppError> {
                let (store, view) =
                    crate::read_view::acquisition::open_current_source(&roots.canonical_root)?;
                let pending = view
                    .initialized()?
                    .attempt
                    .pending_save_recovery_read_set(&request.operation_key())?;
                view.check(&store)?;
                Ok(pending.map(|read| read.intent_anchor().receipt()))
            })();
            match observed {
                Ok(Some(receipt)) => {
                    pending_save_failure(error, &request.operation_key(), Some(&receipt))
                }
                Ok(None) => error,
                Err(recovery) => error.with_cause(recovery.with_stage("pending_recovery_lookup")),
            }
        } else {
            error
        };
        error
            .with_operation(request.operation_id().as_str())
            .with_stage("current_plan_transaction")
    })
}

// Test-only, nonoverlapping transaction phases. These are wall-time
// observations, not authority or a production tracing interface. Acquisition
// diagnostics are nested inside these phases and must not be added to them.
#[cfg(test)]
thread_local! {
    static CURRENT_PLAN_TIMINGS: std::cell::RefCell<Vec<(&'static str, u128)>> =
        const { std::cell::RefCell::new(Vec::new()) };
    static FAIL_AFTER_SAVE_BARRIER: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static FAIL_AFTER_SAVE_INTENT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
pub(crate) fn fail_after_save_intent_once() {
    FAIL_AFTER_SAVE_INTENT.with(|value| assert!(!value.replace(true)));
}
#[cfg(test)]
pub(crate) fn fail_after_save_barrier_once() {
    FAIL_AFTER_SAVE_BARRIER.with(|value| assert!(!value.replace(true)));
}
#[cfg(test)]
pub(crate) fn take_current_plan_timings() -> Vec<(&'static str, u128)> {
    CURRENT_PLAN_TIMINGS.with(|value| std::mem::take(&mut *value.borrow_mut()))
}

// Companion intervals for one explicitly selected synchronous diagnostic.
// Owner-local collectors avoid reverse dependencies on this coordinator.
#[cfg(test)]
#[derive(Debug, serde::Serialize)]
pub(crate) struct CurrentPlanPhaseChecks {
    pub(crate) phase: &'static str,
    pub(crate) mutation: Vec<(&'static str, u128)>,
    pub(crate) plan_source: Vec<(&'static str, u128)>,
    pub(crate) runtime: Vec<(&'static str, u128)>,
}
#[cfg(test)]
thread_local! {
    static CURRENT_PLAN_CHECKS:
        std::cell::RefCell<Option<Vec<(&'static str, u128)>>> =
        const { std::cell::RefCell::new(None) };
    static CURRENT_PLAN_CHECK_PHASES:
        std::cell::RefCell<Option<Vec<CurrentPlanPhaseChecks>>> =
        const { std::cell::RefCell::new(None) };
}
#[cfg(test)]
fn take_current_plan_checks() -> Vec<(&'static str, u128)> {
    CURRENT_PLAN_CHECKS.with(|rows| {
        rows.borrow_mut()
            .as_mut()
            .map(std::mem::take)
            .unwrap_or_default()
    })
}
#[cfg(test)]
pub(crate) fn take_current_plan_check_phases() -> Vec<CurrentPlanPhaseChecks> {
    CURRENT_PLAN_CHECK_PHASES.with(|rows| {
        rows.borrow_mut()
            .as_mut()
            .map(std::mem::take)
            .unwrap_or_default()
    })
}
#[cfg(test)]
pub(crate) struct CurrentPlanCheckObservation;
#[cfg(test)]
pub(crate) fn observe_current_plan_checks() -> CurrentPlanCheckObservation {
    CURRENT_PLAN_CHECK_PHASES.with(|rows| {
        assert!(
            rows.borrow().is_none(),
            "one diagnostic observation per thread"
        );
        *rows.borrow_mut() = Some(Vec::new());
    });
    CURRENT_PLAN_CHECKS.with(|rows| *rows.borrow_mut() = Some(Vec::new()));
    crate::planning::service::enable_current_plan_source_checks(true);
    runtime::enable_current_runtime_checks(true);
    CurrentPlanCheckObservation
}
#[cfg(test)]
impl Drop for CurrentPlanCheckObservation {
    fn drop(&mut self) {
        CURRENT_PLAN_CHECK_PHASES.with(|rows| *rows.borrow_mut() = None);
        CURRENT_PLAN_CHECKS.with(|rows| *rows.borrow_mut() = None);
        crate::planning::service::enable_current_plan_source_checks(false);
        runtime::enable_current_runtime_checks(false);
    }
}
#[cfg(test)]
struct CurrentPlanCheckTiming(&'static str, std::time::Instant);
#[cfg(test)]
impl CurrentPlanCheckTiming {
    fn start(call: &'static str) -> Option<Self> {
        CURRENT_PLAN_CHECKS.with(|rows| {
            rows.borrow()
                .is_some()
                .then(|| Self(call, std::time::Instant::now()))
        })
    }
}
#[cfg(test)]
impl Drop for CurrentPlanCheckTiming {
    fn drop(&mut self) {
        let elapsed = self.1.elapsed().as_nanos();
        CURRENT_PLAN_CHECKS.with(|rows| {
            if let Some(rows) = rows.borrow_mut().as_mut() {
                rows.push((self.0, elapsed));
            }
        });
    }
}

#[cfg(test)]
struct CurrentPlanTiming(&'static str, std::time::Instant);
#[cfg(test)]
impl CurrentPlanTiming {
    fn start(phase: &'static str) -> Self {
        if CURRENT_PLAN_CHECK_PHASES.with(|rows| rows.borrow().is_some()) {
            // Discard read-only/fixture observations between transactions.
            take_current_plan_checks();
            crate::planning::service::take_current_plan_source_checks();
            runtime::take_current_runtime_checks();
        }
        Self(phase, std::time::Instant::now())
    }
    fn next(&mut self, phase: &'static str) {
        self.record();
        self.0 = phase;
        self.1 = std::time::Instant::now();
    }
    fn record(&self) {
        CURRENT_PLAN_TIMINGS.with(|value| {
            value
                .borrow_mut()
                .push((self.0, self.1.elapsed().as_nanos()));
        });
        if CURRENT_PLAN_CHECK_PHASES.with(|rows| rows.borrow().is_some()) {
            let checks = CurrentPlanPhaseChecks {
                phase: self.0,
                mutation: take_current_plan_checks(),
                plan_source: crate::planning::service::take_current_plan_source_checks(),
                runtime: runtime::take_current_runtime_checks(),
            };
            CURRENT_PLAN_CHECK_PHASES.with(|rows| {
                rows.borrow_mut().as_mut().unwrap().push(checks);
            });
        }
    }
}
#[cfg(test)]
impl Drop for CurrentPlanTiming {
    fn drop(&mut self) {
        self.record();
    }
}

#[cfg(test)]
thread_local! {
    static CURRENT_PLAN_WRITER_INTERVENTION:
        std::cell::RefCell<Option<(crate::OpenRequest, CurrentPlanMutationRequestV2)>> =
        const { std::cell::RefCell::new(None) };
    static CURRENT_PLAN_WRITER_DEPENDENCY:
        std::cell::RefCell<Option<(std::path::PathBuf, Vec<u8>)>> =
        const { std::cell::RefCell::new(None) };
    static CURRENT_PLAN_POSTCOMMIT_DIRECTORY:
        std::cell::RefCell<Option<std::path::PathBuf>> =
        const { std::cell::RefCell::new(None) };
    static CURRENT_PLAN_ROLLOVER_DEPENDENCY:
        std::cell::RefCell<Option<(
            std::path::PathBuf,
            keelume_model::artifact::ArtifactRef,
            Vec<u8>,
        )>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
pub(crate) fn replace_dependency_after_current_rollover_once(
    path: std::path::PathBuf,
    reference: keelume_model::artifact::ArtifactRef,
    bytes: Vec<u8>,
) {
    CURRENT_PLAN_ROLLOVER_DEPENDENCY.with(|value| {
        assert!(
            value
                .borrow_mut()
                .replace((path, reference, bytes))
                .is_none()
        );
    });
}

#[cfg(test)]
fn perform_current_plan_rollover_dependency_intervention(
    prepared_dependencies: &[keelume_model::artifact::ArtifactRef],
    event: &keelume_store::ledger::EventDraft,
) {
    let intervention = CURRENT_PLAN_ROLLOVER_DEPENDENCY.with(|value| value.borrow_mut().take());
    if let Some((path, reference, bytes)) = intervention {
        assert!(
            prepared_dependencies.contains(&reference),
            "the actual writer preparation must retain the exact dependency"
        );
        assert!(
            !event.artifacts.contains(&reference),
            "the witness must not rely on newly published event artifacts"
        );
        std::fs::write(path, bytes)
            .expect("replace the declared fixture dependency after fresh inspection");
    }
}

#[cfg(test)]
pub(crate) fn intervene_before_current_plan_writer_once(
    roots: crate::OpenRequest,
    request: CurrentPlanMutationRequestV2,
) {
    CURRENT_PLAN_WRITER_INTERVENTION.with(|value| *value.borrow_mut() = Some((roots, request)));
    PLAN_WRITER_INTERVENTION_RUNTIME.with(|value| *value.borrow_mut() = None);
}

#[cfg(test)]
pub(crate) fn create_directory_after_current_plan_receipt_once(path: std::path::PathBuf) {
    CURRENT_PLAN_POSTCOMMIT_DIRECTORY.with(|value| {
        assert!(value.borrow_mut().replace(path).is_none());
    });
}

#[cfg(test)]
pub(crate) fn replace_dependency_before_current_plan_writer_once(
    path: std::path::PathBuf,
    bytes: Vec<u8>,
) {
    CURRENT_PLAN_WRITER_DEPENDENCY.with(|value| {
        assert!(value.borrow_mut().replace((path, bytes)).is_none());
    });
}

#[cfg(test)]
fn perform_current_plan_postcommit_intervention() {
    let path = CURRENT_PLAN_POSTCOMMIT_DIRECTORY.with(|value| value.borrow_mut().take());
    if let Some(path) = path {
        std::fs::create_dir(path).expect("create the declared postcommit fixture directory");
    }
}

#[cfg(test)]
fn perform_current_plan_writer_intervention() -> Result<(), AppError> {
    let next = CURRENT_PLAN_WRITER_INTERVENTION.with(|value| value.borrow_mut().take());
    if let Some((roots, request)) = next {
        execute_current_plan(roots.clone(), request)?;
        let (barrier, bundle) = runtime::runtime_paths(&roots.canonical_root);
        let bytes = (
            std::fs::read(&barrier).unwrap(),
            std::fs::read(&bundle).unwrap(),
        );
        PLAN_WRITER_INTERVENTION_RUNTIME.with(|value| *value.borrow_mut() = Some(bytes));
    }
    let dependency = CURRENT_PLAN_WRITER_DEPENDENCY.with(|value| value.borrow_mut().take());
    if let Some((path, bytes)) = dependency {
        std::fs::write(path, bytes)
            .expect("replace the declared fixture dependency before writer acquisition");
    }
    Ok(())
}

fn execute_current_plan_inner(
    roots: &crate::OpenRequest,
    request: &CurrentPlanMutationRequestV2,
    save_guards: &mut crate::attempt::save::SaveGuardSources,
    recover_retirement: bool,
) -> Result<crate::AppOutput, AppError> {
    #[cfg(test)]
    let timing = CurrentPlanTiming::start("open_qualified_cut_and_bind_git");
    let before = request.open(roots)?;
    execute_current_plan_from_source(
        request,
        save_guards,
        recover_retirement,
        #[cfg(test)]
        timing,
        before,
    )
}

// Complete initial replay before allocating transaction-local state. Keep this
// boundary explicit so both large frames cannot occupy the same call chain.
#[inline(never)]
fn execute_current_plan_from_source(
    request: &CurrentPlanMutationRequestV2,
    save_guards: &mut crate::attempt::save::SaveGuardSources,
    recover_retirement: bool,
    #[cfg(test)] mut timing: CurrentPlanTiming,
    mut before: CurrentMutationSource,
) -> Result<crate::AppOutput, AppError> {
    use crate::read_view::acquisition::{current_after_commit, qualify_current};

    #[cfg(test)]
    timing.next("preflight_operation_lookup");
    let prior = request.lookup(&before.store, &mut before.view)?;
    // Exact does not revisit today's Missing policy. Store-only admission can
    // retain its complete prepared result and dependency guards before the
    // writer; live-worktree Attempt admission is acquired under that writer.
    #[cfg(test)]
    timing.next("preflight_owner_admission");
    // Attempt observes the live worktree, not just qualified Store facts.
    // Acquire those observations once under the writer, before any effects.
    let preflight_prepared = if prior.is_none()
        && !recover_retirement
        && !matches!(
            request,
            CurrentPlanMutationRequestV2::Attempt(_) | CurrentPlanMutationRequestV2::Release(_)
        ) {
        let decision_time = request.observed_decision_time()?;
        Some(request.prepare_missing(
            &before.store,
            &mut before.view,
            &before.authority,
            decision_time,
        )?)
    } else {
        None
    };
    #[cfg(test)]
    timing.next("preflight_git_and_source_guard");
    ensure_current_plan_cut(&before.store, &before.authority, &before.view).map_err(|error| {
        retain_current_receipt(error, prior.as_ref(), WriteObservation::HistoricalMatch)
    })?;

    #[cfg(test)]
    perform_current_plan_writer_intervention()?;

    #[cfg(test)]
    timing.next("writer_acquisition");
    let (mut lease, writer_source) = before
        .store
        .acquire_current_writer_with_source_v2(
            before.view.source.profile(),
            Some(&before.view.source),
        )
        .map_err(|error| {
            retain_current_receipt(
                error.into(),
                prior.as_ref(),
                WriteObservation::HistoricalMatch,
            )
        })?;
    #[cfg(test)]
    timing.next("writer_view_transfer_or_qualification");
    let same_cut = before.view.source.profile() == writer_source.profile()
        && before.view.source.cut() == writer_source.cut()
        && before.view.source.roots() == writer_source.roots()
        && !before.view.source.used_previous_base()
        && !writer_source.used_previous_base()
        && before
            .view
            .source
            .base_event()
            .map(|event| (event.sequence, &event.event_digest))
            == writer_source
                .base_event()
                .map(|event| (event.sequence, &event.event_digest));
    // Equal coordinates do not transfer semantic qualification across a
    // refreshed physical observation. Keep the original view for the
    // still-Missing guard; fresh qualification may still find concurrent Exact.
    let reuse_view = if !same_cut || !writer_source.shares_observation_with(&before.view.source) {
        false
    } else if prior.is_none() {
        true
    } else {
        // Exact may reuse only the whole previously qualified view whose
        // physical source and semantic dependencies are still unchanged.
        // This is an observation guard, not fresh owner admission.
        //
        // A changed observation keeps Exact's existing fresh-qualification
        // path; it does not turn an owner rejection into Missing or permit
        // a new append. Other failures are retained with the original receipt.
        match {
            #[cfg(test)]
            let _source_timing =
                CurrentPlanCheckTiming::start("exact_observation_reuse.view_check");
            before.view.check(&before.store)
        } {
            Ok(()) => true,
            Err(error) if error.code() == "read_source_changed" => false,
            Err(error) => {
                return Err(retain_current_receipt(
                    error,
                    prior.as_ref(),
                    WriteObservation::HistoricalMatch,
                ));
            }
        }
    };
    let mut original_view = Some(before.view);
    let mut view = if reuse_view {
        let mut view = original_view.take().expect("original qualified view");
        // Move the complete qualified view, never cloned observations or a
        // second owner state. Missing retains its original pre-transfer
        // guards and no-fallback refusal. Exact keeps Git revalidation after
        // lookup, durability confirmation and settled-state checks below.
        view.source = writer_source;
        let guarded = if prior.is_none() {
            ensure_current_plan_cut(&before.store, &before.authority, &view)
        } else {
            #[cfg(test)]
            let _source_timing = CurrentPlanCheckTiming::start("exact_writer_view.view_check");
            view.check(&before.store)
        };
        guarded.map_err(|error| {
            retain_current_receipt(error, prior.as_ref(), WriteObservation::HistoricalMatch)
        })?;
        view
    } else {
        qualify_current(&before.store, writer_source).map_err(|error| {
            retain_current_receipt(error, prior.as_ref(), WriteObservation::HistoricalMatch)
        })?
    };
    #[cfg(test)]
    timing.next("writer_operation_lookup");
    let existing = request.lookup(&before.store, &mut view).map_err(|error| {
        retain_current_receipt(error, prior.as_ref(), WriteObservation::HistoricalMatch)
    })?;

    if let Some(receipt) = existing {
        #[cfg(test)]
        timing.next("exact_durability_confirmation");
        confirm_current_plan_receipt(&before.store, &lease, &view.source, request, &receipt)
            .map_err(|error| {
                receipt
                    .retaining(error.into(), WriteObservation::HistoricalMatch)
                    .with_stage("historical_durability_confirmation")
            })?;
        view.require_settled()
            .map_err(|error| receipt.retaining(error, WriteObservation::HistoricalMatch))?;
        #[cfg(test)]
        timing.next("exact_git_and_source_guard");
        ensure_current_plan_cut(&before.store, &before.authority, &view)
            .map_err(|error| receipt.retaining(error, WriteObservation::HistoricalMatch))?;
        if recover_retirement {
            let CurrentPlanMutationRequestV2::Retirement(input) = request else {
                return Err(current_transaction_error(
                    "retirement recovery requires its typed request",
                ));
            };
            return finish_current_retirement(
                &before.store,
                &lease,
                &before.authority,
                view,
                input,
                &receipt,
                WriteObservation::HistoricalMatch,
                runtime::RuntimePublication::Historical,
                true,
            );
        }
        let cleanup = match request {
            CurrentPlanMutationRequestV2::Retirement(input) => Some(
                crate::retention::cleanup_observation_v1(&before.store, &view, input)
                    .map_err(|error| receipt.retaining(error, WriteObservation::HistoricalMatch))?,
            ),
            _ => None,
        };
        // Exact does not revisit admission, write a barrier, republish a
        // current bundle, or reactivate any historical execution lease.
        #[cfg(test)]
        timing.next("exact_response");
        let mut output = serde_json::json!({
            "commit": "committed",
            "receipt": receipt,
            "publication": runtime::RuntimePublication::Historical,
        });
        if let Some(cleanup) = cleanup {
            output["cleanup"] = cleanup;
        }
        return Ok(crate::AppOutput::new(output));
    }

    if recover_retirement {
        return Err(AppError::cli(
            "retirement_not_committed",
            "recovery requires the complete original of an already committed retirement",
        )
        .with_write_observation(WriteObservation::NotStarted));
    }

    #[cfg(test)]
    timing.next("still_missing_original_cut_guard");
    let original = original_view.as_ref().unwrap_or(&view);
    if view.source.profile() != original.source.profile()
        || view.source.cut() != original.source.cut()
        || view.source.roots() != original.source.roots()
    {
        return Err(retain_current_receipt(
            AppError::cli(
                "read_source_changed",
                "still-Missing request cannot rebase onto a different writer cut",
            )
            .with_write_observation(WriteObservation::NotStarted),
            prior.as_ref(),
            WriteObservation::HistoricalMatch,
        ));
    }
    ensure_current_plan_cut(&before.store, &before.authority, original).map_err(|error| {
        retain_current_receipt(error, prior.as_ref(), WriteObservation::HistoricalMatch)
    })?;
    if let Some(PreparedCurrentPlanMutationV2 {
        owner: CurrentPreparedOwnerV2::Retirement { candidate, .. },
        ..
    }) = &preflight_prepared
    {
        // Same logical coordinates never authorize replacing the original
        // physical inventory or retained-input guards with a fresh candidate.
        let CurrentMutationAuthority::Workspace(authority) = &before.authority else {
            return Err(current_transaction_error(
                "retirement requires workspace authority",
            ));
        };
        candidate.check(&before.store, original, authority)?;
    }
    #[cfg(test)]
    timing.next("writer_owner_admission_or_reuse");
    let decision_time = request.observed_decision_time()?;
    // A whole same-cut view retains the original owner admission and physical
    // dependency guards. Time-sensitive decisions must instead use a fresh
    // writer observation through the same owner preparation: that observation
    // also contributes to their prepared roots, deltas and first result.
    let mut save = match (request, &before.authority) {
        (
            CurrentPlanMutationRequestV2::Attempt(
                keelume_engine::attempt::live::AttemptCurrentRequestV1::Save(input),
            ),
            CurrentMutationAuthority::Workspace(authority),
        ) => Some(crate::attempt::save::prepare(
            &before.store,
            &mut view,
            authority,
            input.clone(),
        )?),
        _ => None,
    };
    let prepared = if save.is_some() {
        None
    } else {
        Some(match (reuse_view, decision_time, preflight_prepared) {
            (true, None, Some(prepared)) => prepared,
            (_, decision_time, _) => request.prepare_missing(
                &before.store,
                &mut view,
                &before.authority,
                decision_time,
            )?,
        })
    };
    if let Some(PreparedCurrentPlanMutationV2 {
        owner:
            CurrentPreparedOwnerV2::WorkPackageCandidate {
                assessment: Some(subject),
                ..
            },
        ..
    }) = &prepared
    {
        let (
            CurrentPlanMutationRequestV2::WorkPackageCandidate(input),
            CurrentMutationAuthority::Workspace(authority),
        ) = (request, &before.authority)
        else {
            return Err(current_transaction_error(
                "WorkPackage assessment requires its candidate and workspace",
            ));
        };
        crate::work_package_spec::assessment::require_current_assessment(
            authority, input, subject,
        )?;
    }
    #[cfg(test)]
    timing.next("prepared_git_and_source_guard");
    ensure_current_plan_cut(&before.store, &before.authority, &view)?;

    // A fresh Save must be able to create loose objects at its actual Git
    // destination before publishing any originals, rollover or revocation.
    // An exact pending Save instead follows its original recovery path.
    if let Some(save) = &save
        && save.intent_receipt().is_none()
    {
        save.check_object_destination()?;
    }

    // Capture the original workspace qualification while the writer still sees
    // the pre-intent cut. The barrier itself stays after the durable Save intent.
    let save_revocation = match (&save, &before.authority) {
        (Some(prepared_save), CurrentMutationAuthority::Workspace(authority)) => {
            Some(runtime::prepare_save_revocation(
                &before.store,
                authority,
                &lease,
                prepared_save,
                &mut view,
            )?)
        }
        _ => None,
    };

    #[cfg(test)]
    timing.next("rollover_if_due");
    if view.source.rollover_due() && !matches!(request, CurrentPlanMutationRequestV2::Retirement(_))
    {
        // Retirement's fixed C/B uses its own Store segment transition.
        if let Some(save) = &save {
            let CurrentMutationAuthority::Workspace(authority) = &before.authority else {
                unreachable!()
            };
            save.confirm_before_metadata_effect(
                &before.store,
                &view,
                authority,
                &lease,
                save_guards,
            )?;
        }
        let rolled = rollover_current_mutation_view(&before.store, &lease, &view)?;
        #[cfg(test)]
        if let Some(prepared) = &prepared {
            perform_current_plan_rollover_dependency_intervention(
                &view.dependency_references(),
                &prepared.event,
            );
        }
        view = rolled;
    }

    let pending_receipt = if let Some(save) = &mut save {
        match save.intent_receipt() {
            Some(receipt) => {
                before
                    .store
                    .confirm_current_event_v2(
                        &lease,
                        &view.source,
                        &keelume_model::event::OperationAddress::SaveIntent(
                            request.operation_key(),
                        ),
                        &receipt,
                    )
                    .map_err(|error| {
                        pending_save_failure(error.into(), &request.operation_key(), Some(&receipt))
                    })?;
                Some(receipt)
            }
            None => Some(commit_current_save_intent(
                &before.store,
                &before.authority,
                &mut lease,
                &mut view,
                request,
                save,
                save_guards,
            )?),
        }
    } else {
        None
    };

    // From here an intent is durable even when no Git effect took place.
    // Preserve that distinction for every failure, including revocation.
    let result = (|| {
        #[cfg(test)]
        timing.next("prerevoke_git_and_source_guard");
        ensure_current_plan_cut(&before.store, &before.authority, &view)?;
        if let Some(save) = &save {
            let CurrentMutationAuthority::Workspace(authority) = &before.authority else {
                unreachable!()
            };
            save.confirm_before_metadata_effect(
                &before.store,
                &view,
                authority,
                &lease,
                save_guards,
            )?;
        }
        fault("before-revoke");
        #[cfg(test)]
        timing.next("runtime_revocation");
        let revoked = match &before.authority {
            CurrentMutationAuthority::Workspace(authority) if save_revocation.is_some() => {
                let mut revoked = save_revocation.expect("prepared Save revocation");
                runtime::persist_save_revocation(
                    &before.store,
                    authority,
                    &lease,
                    save.as_ref().expect("prepared Save"),
                    &view,
                    &mut revoked,
                )?;
                CurrentMutationRevocation::Workspace(revoked)
            }
            CurrentMutationAuthority::Workspace(authority) => {
                CurrentMutationRevocation::Workspace(runtime::revoke_current_transaction(
                    &before.store,
                    authority,
                    &lease,
                    &mut view,
                    !matches!(request, CurrentPlanMutationRequestV2::Retirement(_)),
                )?)
            }
            CurrentMutationAuthority::CanonicalAbort(authority) => {
                CurrentMutationRevocation::CanonicalAbort(runtime::revoke_current_canonical_target(
                    &before.store,
                    authority,
                    &lease,
                    &view,
                    match request {
                        CurrentPlanMutationRequestV2::Attempt(attempt) => {
                            Some(attempt.attempt_id())
                        }
                        _ => None,
                    },
                )?)
            }
        };
        fault("after-revoke");
        #[cfg(test)]
        if save.is_some() && FAIL_AFTER_SAVE_BARRIER.with(|value| value.replace(false)) {
            return Err(AppError::cli(
                "injected_failure",
                "stop after durable Save revocation",
            ));
        }
        #[cfg(test)]
        timing.next("postrevoke_git_and_source_guard");
        ensure_current_plan_cut(&before.store, &before.authority, &view)
            .map_err(after_plan_revocation)?;

        let prepared = if let Some(save) = &save {
            let CurrentMutationAuthority::Workspace(authority) = &before.authority else {
                unreachable!()
            };
            let (owner, after) = save
                .execute(&before.store, &view, authority, &lease, save_guards)
                .map_err(|e| {
                    after_plan_revocation(
                        e.with_write_observation(WriteObservation::MayHaveWritten)
                            .with_stage("controlled_save_effects"),
                    )
                })?;
            fault("after-save-git");
            before.authority = CurrentMutationAuthority::Workspace(after);
            ensure_current_plan_cut(&before.store, &before.authority, &view)
                .map_err(after_controlled_save)?;
            let prepared = request
                .assemble_additional_current(
                    &before.store,
                    &view,
                    view.initialized().map_err(after_controlled_save)?.clone(),
                    CurrentPreparedOwnerV2::Attempt(owner),
                    None,
                )
                .map_err(after_controlled_save)?;
            let CurrentMutationAuthority::Workspace(authority) = &before.authority else {
                unreachable!()
            };
            save.confirm_canonical(&before.store, &view, authority, &lease, save_guards)
                .map_err(after_controlled_save)?;
            prepared
        } else {
            prepared.expect("ordinary owner prepared before revocation")
        };

        let after_append_failure = |error| {
            if save.is_some() {
                after_controlled_save(error)
            } else {
                after_plan_revocation(error)
            }
        };
        let retirement_publication = match &prepared.owner {
            CurrentPreparedOwnerV2::Retirement { candidate, .. } => {
                let CurrentMutationAuthority::Workspace(authority) = &before.authority else {
                    return Err(after_append_failure(current_transaction_error(
                        "retirement requires workspace authority",
                    )));
                };
                Some(
                    candidate
                        .publish(&before.store, &lease, &mut view, authority)
                        .map_err(after_append_failure)?,
                )
            }
            _ => None,
        };
        let publications = match &prepared.owner {
            CurrentPreparedOwnerV2::Release(owner) => {
                crate::read_view::acquisition::publish_current_contents(
                    &before.store,
                    &lease,
                    owner.contents(),
                )
                .map_err(after_append_failure)?
            }
            CurrentPreparedOwnerV2::Attempt(owner) => {
                crate::attempt::originals::publish_contents(&before.store, &lease, owner.contents())
                    .map_err(after_append_failure)?
            }
            _ => Vec::new(),
        };
        before
            .store
            .check_content_publications_v1(&publications)
            .map_err(|error| after_append_failure(error.into()))?;
        if let Some(save) = &save {
            save.check_original_grant_time()
                .map_err(after_controlled_save)?;
        }
        #[cfg(test)]
        timing.next("append_artifact_event_and_locator");
        let appended = if let Some(publication) = &retirement_publication {
            let CurrentMutationAuthority::Workspace(authority) = &before.authority else {
                return Err(after_append_failure(current_transaction_error(
                    "retirement requires workspace authority",
                )));
            };
            publication
                .check(&before.store, &view.source, authority)
                .map_err(after_append_failure)?;
            before.store.append_current_retirement_v1(
                &mut lease,
                &view.source,
                prepared.event.clone(),
                &publication.base,
            )
        } else {
            before.store.append_current_v2(
                &mut lease,
                &view.source,
                prepared.event.clone(),
                prepared.draft.clone(),
            )
        };
        let mut appended = match appended {
            Ok(outcome) => outcome,
            Err(error)
                if error.observation() == keelume_store::error::AppendObservation::NotStarted =>
            {
                return Err(after_append_failure(
                    crate::error::OwnerMutationError::<keelume_engine::PlanningError>::Append(
                        error,
                    )
                    .into_app(),
                ));
            }
            Err(error) => {
                let original = after_append_failure(
                    crate::error::OwnerMutationError::<keelume_engine::PlanningError>::Append(
                        error,
                    )
                    .into_app(),
                );
                // Resolve only the unchanged complete original. Never attempt a
                // second append or manufacture a replacement operation.
                return match resolve_current_plan_after_append(
                    &before.store,
                    &before.authority,
                    &lease,
                    request,
                ) {
                    Ok(Some(receipt)) => Err(original.with_committed_response(
                        receipt.value(),
                        CommittedPublication::RecoveryRequired,
                    )),
                    Ok(None) => Err(original),
                    Err(recovery) => {
                        let retained = recovery
                            .committed_response()
                            .map(|value| serde_json::json!(value)["receipt"].clone());
                        let error = original
                            .with_cause(recovery.with_stage("current_plan_postappend_lookup"));
                        Err(match retained {
                            Some(receipt) => error.with_committed_response(
                                receipt,
                                CommittedPublication::RecoveryRequired,
                            ),
                            None => error,
                        })
                    }
                };
            }
        };

        #[cfg(test)]
        timing.next("complete_owner_and_receipt");
        let mut post_current = appended.take_post_current();
        let (event, is_new, mut locator_update) = appended.into_parts();
        let observation = if is_new {
            WriteObservation::AppendConfirmed
        } else {
            WriteObservation::HistoricalMatch
        };
        let (owners, receipt) = prepared
            .completed(&event, observation, before.store.project_artifact())
            .map_err(|error| after_plan_revocation(error.with_write_observation(observation)))?;
        fault("after-owner-receipt");
        #[cfg(test)]
        perform_current_plan_postcommit_intervention();

        #[cfg(test)]
        timing.next("postcommit_observation");
        if let CurrentPlanMutationRequestV2::Retirement(input) = request {
            let source = crate::read_view::acquisition::acquire_postcommit_source(
                &before.store,
                post_current,
            )
            .map_err(|error| receipt.retaining(error, observation))?;
            let source = settle_current_retirement_publication(
                &before.store,
                &lease,
                source,
                input,
                &receipt,
                locator_update.is_err(),
            )
            .map_err(|error| receipt.retaining(error, observation))?;
            post_current = Some(source);
            locator_update = Ok(());
        }
        let content_sources =
            std::mem::take(&mut view.attempt_originals).after_append(publications);
        let mut committed = current_after_commit(
            &before.store,
            owners,
            event.event(),
            post_current,
            content_sources,
            std::mem::take(&mut view.current_originals),
        )
        .map_err(|error| receipt.retaining(error, observation))?;
        before
            .store
            .check_resolved_current_event_v1(&committed.source, &event)
            .map_err(|error| receipt.retaining(error.into(), observation))?;
        committed
            .require_settled()
            .map_err(|error| receipt.retaining(error, observation))?;
        #[cfg(test)]
        timing.next("postcommit_git_and_source_guard");
        ensure_current_plan_cut(&before.store, &before.authority, &committed)
            .map_err(|error| receipt.retaining(error, observation))?;
        if let Err(error) = locator_update {
            return Err(receipt
                .retaining(error.into(), observation)
                .with_stage("current_plan_locator_publication"));
        }

        fault("before-current-bundle");
        #[cfg(test)]
        timing.next("runtime_publication");
        let (publication,other_workspaces,issued_grant) = match (&before.authority, revoked) {
            (CurrentMutationAuthority::Workspace(_), CurrentMutationRevocation::Workspace(_))
                if matches!(request, CurrentPlanMutationRequestV2::Retirement(_)) =>
            {
                // The already durable barrier remains closed. Retirement never
                // issues, extends or republishes an execution lease.
                Ok((runtime::RuntimePublication::RevokedOnly,Vec::new(),None))
            }
            (
                CurrentMutationAuthority::Workspace(authority),
                CurrentMutationRevocation::Workspace(revoked),
            ) => {
                let target = match &request {
                    CurrentPlanMutationRequestV2::Attempt(attempt)
                        if matches!(
                            attempt.action(),
                            keelume_engine::attempt::live::AttemptCurrentActionV1::Start
                                | keelume_engine::attempt::live::AttemptCurrentActionV1::Continue
                                | keelume_engine::attempt::live::AttemptCurrentActionV1::Resume
                        ) =>
                    {
                        runtime::CurrentPublicationTarget::Issue {
                            actor: attempt.actor_reference(),
                            attempt: attempt.attempt_id(),
                            start_event: (is_new && attempt.action() == keelume_engine::attempt::live::AttemptCurrentActionV1::Start).then(||event.event()),
                            ttl_ms: 300_000,
                        }
                    }
                    CurrentPlanMutationRequestV2::Attempt(attempt)
                        if attempt.action()
                            == keelume_engine::attempt::live::AttemptCurrentActionV1::Save =>
                    {
                        runtime::CurrentPublicationTarget::ControlledSave {
                            current_approval: matches!(attempt, keelume_engine::attempt::live::AttemptCurrentRequestV1::Save(saved) if saved.proposal().is_current_approval()),
                            actor: attempt.actor_reference(),
                            attempt: attempt.attempt_id(),
                        }
                    }
                    _ => runtime::CurrentPublicationTarget::Automatic,
                };
                runtime::publish_current_owner(
                    &before.store,
                    authority,
                    revoked,
                    &mut committed,
                    target,
                )
            }
            (
                CurrentMutationAuthority::CanonicalAbort(authority),
                CurrentMutationRevocation::CanonicalAbort(revoked),
            ) => runtime::confirm_current_recovery_abort(
                &before.store,
                authority,
                &revoked,
                &committed,
            )
            .map(|()| (runtime::RuntimePublication::RevokedOnly,Vec::new(),None))
            .map_err(Into::into),
            _ => Err(
                current_transaction_error("revocation authority differs from transaction").into(),
            ),
        }
        .map_err(|failure| {
            let (error, publication) = match failure {
                runtime::RuntimePublicationFailure::RecoveryRequired(error) => {
                    (error, CommittedPublication::RecoveryRequired)
                }
                runtime::RuntimePublicationFailure::VisibilityUnknown(error) => {
                    (error, CommittedPublication::VisibilityUnknown)
                }
            };
            error
                .with_write_observation(observation)
                .with_committed_response(receipt.value(), publication)
        })?;
        #[cfg(test)]
        timing.next("published_git_and_source_guard");
        ensure_current_plan_cut(&before.store, &before.authority, &committed)
            .map_err(|error| receipt.retaining(error, observation))?;
        #[cfg(test)]
        timing.next("response");
        if let CurrentPlanMutationRequestV2::Retirement(input) = request {
            #[cfg(test)]
            if STOP_AFTER_RETIREMENT_PUBLICATION.with(|value| value.replace(false)) {
                return Err(receipt.retaining(
                    AppError::cli(
                        "injected_failure",
                        "stop after retirement E/publication before cleanup",
                    ),
                    observation,
                ));
            }
            return finish_current_retirement(
                &before.store,
                &lease,
                &before.authority,
                committed,
                input,
                &receipt,
                observation,
                publication,
                false,
            );
        }
        let mut output = serde_json::json!({
            "commit": "committed",
            "receipt": receipt,
            "publication": publication,
        });
        if let Some(grant) = issued_grant {
            output["issued_grant"] = grant;
        }
        if let Some(original) = save.as_ref().and_then(|s| s.original_grant()) {
            output["original_grant"] = serde_json::json!(original);
            output["original_grant_observation"] = publication.original_grant_observation(original);
        }
        if !other_workspaces.is_empty() {
            output["other_workspaces"] = serde_json::Value::Array(other_workspaces);
        }
        Ok(crate::AppOutput::new(output))
    })();
    result.map_err(|error| match &pending_receipt {
        Some(receipt) if error.committed_response().is_none() => {
            pending_save_failure(error, &request.operation_key(), Some(receipt))
        }
        _ => error,
    })
}

#[cfg(test)]
thread_local! {
    static STOP_AFTER_RETIREMENT_PUBLICATION: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}
#[cfg(test)]
pub(crate) fn stop_after_retirement_publication_once() {
    STOP_AFTER_RETIREMENT_PUBLICATION.with(|value| assert!(!value.replace(true)));
}

pub(crate) fn recover_current_retirement(
    roots: crate::OpenRequest,
    request: keelume_engine::project_bootstrap::BootstrapRetirementRequestV1,
) -> Result<crate::AppOutput, AppError> {
    let request = CurrentPlanMutationRequestV2::Retirement(request);
    let mut guards = crate::attempt::save::SaveGuardSources::default();
    execute_current_plan_inner(&roots, &request, &mut guards, true).map_err(|error| {
        error
            .with_operation(request.operation_id().as_str())
            .with_stage("current_retirement_recovery")
    })
}

fn is_current_retirement(
    source: &keelume_store::current_state::CurrentAcquisitionV2,
    request: &keelume_engine::project_bootstrap::BootstrapRetirementRequestV1,
    receipt: &CurrentPlanMutationReceiptV2,
) -> bool {
    source.retirement_membership_v1().is_some_and(|membership| {
        membership.decision_payload().operation_address
            == keelume_model::event::OperationAddress::Public(request.operation_key())
            && keelume_model::event::EventReceipt::from(membership.decision_event())
                == receipt.event
            && membership.plan() == request.subject().retention_plan()
    })
}

/// The newest E already has a physical membership witness independent of the
/// derived locator. Historical originals retain the ordinary confirmation path.
fn confirm_current_plan_receipt(
    store: &Store,
    lease: &keelume_store::lock::WriterLease,
    source: &keelume_store::current_state::CurrentAcquisitionV2,
    request: &CurrentPlanMutationRequestV2,
    receipt: &CurrentPlanMutationReceiptV2,
) -> Result<(), AppError> {
    if let CurrentPlanMutationRequestV2::Retirement(input) = request {
        if is_current_retirement(source, input, receipt) {
            store.sync_current_retirement_membership_v1(lease, source)?;
            return Ok(());
        }
    }
    store.confirm_current_event_v2(lease, source, &request.operation_address(), &receipt.event)?;
    Ok(())
}

/// Forward publication is restricted to the exact current E. A later ordinary
/// base may carry that E; never move its current pointer backwards to B.
fn settle_current_retirement_publication(
    store: &Store,
    lease: &keelume_store::lock::WriterLease,
    mut source: keelume_store::current_state::CurrentAcquisitionV2,
    request: &keelume_engine::project_bootstrap::BootstrapRetirementRequestV1,
    receipt: &CurrentPlanMutationReceiptV2,
    repair_locator: bool,
) -> Result<keelume_store::current_state::CurrentAcquisitionV2, AppError> {
    if !is_current_retirement(&source, request, receipt) {
        return Err(current_transaction_error(
            "retirement publication is not the current exact E",
        ));
    }
    let publication_required = source.retirement_publication_required();
    if publication_required {
        source = store.publish_current_retirement_v1(lease, &source)?;
    } else {
        store.sync_current_retirement_membership_v1(lease, &source)?;
    }
    if repair_locator || publication_required {
        let address = keelume_model::event::OperationAddress::Public(request.operation_key());
        let requires_repair = match store.lookup_current_operation_v2(&source, &address) {
            Ok(Some(original)) => {
                if keelume_model::event::EventReceipt::from(original.event()) != receipt.event {
                    return Err(current_transaction_error(
                        "retirement locator returns another original",
                    ));
                }
                store.check_resolved_current_event_v1(&source, &original)?;
                false
            }
            // The complete original was already qualified independently.
            // Rebuild only its derived locator, with Store checking this same
            // source before/after. A failed repair preserves the prior cause.
            Ok(None) => true,
            Err(original_error) => {
                store
                    .rebuild_current_locator_v2(lease, &source)
                    .map_err(|repair| AppError::from(repair).with_cause(original_error.into()))?;
                false
            }
        };
        if requires_repair {
            store.rebuild_current_locator_v2(lease, &source)?;
        }
        store.confirm_current_event_v2(lease, &source, &address, &receipt.event)?;
    }
    store.check_current_v2(&source)?;
    Ok(source)
}

fn finish_current_retirement(
    store: &Store,
    lease: &keelume_store::lock::WriterLease,
    authority: &CurrentMutationAuthority,
    mut view: crate::read_view::acquisition::CurrentReadV2,
    request: &keelume_engine::project_bootstrap::BootstrapRetirementRequestV1,
    receipt: &CurrentPlanMutationReceiptV2,
    observation: WriteObservation,
    publication: runtime::RuntimePublication,
    settle_publication: bool,
) -> Result<crate::AppOutput, AppError> {
    let result = (|| -> Result<crate::AppOutput, AppError> {
        if !is_current_retirement(&view.source, request, receipt) {
            let cleanup = crate::retention::cleanup_observation_v1(store, &view, request)?;
            ensure_current_plan_cut(store, authority, &view)?;
            return Ok(crate::AppOutput::new(serde_json::json!({
                "commit":"committed","receipt":receipt,"publication":publication,
                "cleanup":cleanup,"cleanup_execution":"not_current_decision",
            })));
        }
        ensure_current_plan_cut(store, authority, &view)?;
        if view.source.retirement_publication_required() {
            let source = settle_current_retirement_publication(
                store,
                lease,
                view.source,
                request,
                receipt,
                true,
            )?;
            view = crate::read_view::acquisition::qualify_current(store, source)?;
        } else if settle_publication {
            // Exact recovery can repair an interrupted locator without restoring
            // or re-admitting the decision. Its source remains the same cut.
            view.source = settle_current_retirement_publication(
                store,
                lease,
                view.source,
                request,
                receipt,
                true,
            )?;
        }
        let required = crate::retention::current_cleanup_required_v1(store, &mut view)?;
        let previous = store
            .observe_previous_current_retirement_cleanup_v1(&view.source)?
            .ok_or_else(|| {
                current_transaction_error("current retirement cleanup original is absent")
            })?;
        ensure_current_plan_cut(store, authority, &view)?;
        let outcome = store.execute_current_retirement_cleanup_v1(
            lease,
            &view.source,
            &previous,
            &required,
        )?;
        // Deletions legitimately alter App's old namespace observations.
        // Store's effect-aware final bracket owns the post-unlink source check;
        // the original view must not be replayed as if no cleanup occurred.
        let cleanup = crate::retention::cleanup_completion_v1(&outcome)?;
        let response = serde_json::json!({
            "commit":"committed","receipt":receipt,"publication":publication,"cleanup":cleanup,
        });
        authority.revalidate().map_err(|error| {
            error.with_cause(AppError::new(
                AppErrorSource::Store,
                "retirement_cleanup_observation",
                response.clone(),
                "cleanup progress before the final Git guard",
            ))
        })?;
        Ok(crate::AppOutput::new(response))
    })();
    result.map_err(|error| receipt.retaining(error, observation))
}

fn pending_save_failure(
    error: AppError,
    key: &keelume_model::event::OperationKey,
    receipt: Option<&keelume_model::event::EventReceipt>,
) -> AppError {
    AppError::new(
        crate::error::AppErrorSource::Cli,
        "pending_recovery",
        serde_json::json!({"operation":key,"intent_receipt":receipt,
            "saved_result":null,"ordinary_write_authorized":false}),
        "Save intent requires recovery; no completed Save result is asserted",
    )
    .with_stage("controlled_save_pending")
    .with_write_observation(WriteObservation::MayHaveWritten)
    .with_cause(error)
}

/// Materialize the current domain cut and reacquire its physical dependencies
/// under the same writer. Rollover changes storage, not the admitted decision.
fn rollover_current_mutation_view(
    store: &Store,
    writer: &keelume_store::lock::WriterLease,
    view: &crate::read_view::acquisition::CurrentReadV2,
) -> Result<crate::read_view::acquisition::CurrentReadV2, AppError> {
    view.materialize(store, writer)?;
    let mut rolled = crate::read_view::acquisition::acquire_current(store)?;
    if rolled.source.profile() != view.source.profile()
        || rolled.source.cut() != view.source.cut()
        || rolled.source.roots() != view.source.roots()
        || rolled.unsettled() != view.unsettled()
    {
        return Err(AppError::cli(
            "read_source_changed",
            "current rollover changed the profile, domain cut, owner roots or unsettled publications",
        )
        .with_write_observation(WriteObservation::NotStarted));
    }
    // Preparation may have acquired originals absent from event.artifacts.
    rolled.reinspect_dependencies(store, &view.dependency_references())?;
    rolled.reinspect_issue_events(store, view.issue_event_pins())?;
    Ok(rolled)
}

fn commit_current_save_intent(
    store: &Store,
    authority: &CurrentMutationAuthority,
    writer: &mut keelume_store::lock::WriterLease,
    view: &mut crate::read_view::acquisition::CurrentReadV2,
    request: &CurrentPlanMutationRequestV2,
    save: &mut crate::attempt::save::PreparedSave,
    guards: &mut crate::attempt::save::SaveGuardSources,
) -> Result<keelume_model::event::EventReceipt, AppError> {
    use crate::read_view::acquisition::{acquire_current, current_after_commit};
    use keelume_engine::attempt::live::save::intent::{SAVE_INTENT_ACTION, SAVE_INTENT_ROUTE};
    let CurrentPlanMutationRequestV2::Attempt(command) = request else {
        unreachable!()
    };
    let CurrentMutationAuthority::Workspace(workspace) = authority else {
        unreachable!()
    };
    save.confirm_before_metadata_effect(store, view, workspace, writer, guards)?;
    let prepared = save.prepare_intent_commit(view, guards)?;
    let mut next = view.initialized()?.clone();
    next.attempt = prepared.next().clone();
    let payload = keelume_model::current::CurrentEventPayload {
        payload_version: 3,
        operation_address: prepared.operation_address(),
        profile: view.source.profile().clone(),
        route: keelume_model::ValidatedText::new(SAVE_INTENT_ROUTE)?,
        request_fingerprint: prepared.request_fingerprint().clone(),
        before_roots: keelume_model::current::BeforeRoots::Initialized(
            view.source.roots().to_vec(),
        ),
        after_roots: next.roots(),
        deltas: vec![prepared.delta().clone()],
        first_result: prepared.first_result().clone(),
    };
    payload.validate_against(view.source.profile(), Some(view.source.roots()))?;
    let draft = keelume_store::ledger::EventDraft {
        protocol: keelume_model::NG_PROTOCOL.into(),
        generation_id: request.generation_id().clone(),
        operation_id: request.operation_id().clone(),
        actor: command.actor_reference().clone(),
        action: keelume_model::ValidatedText::new(SAVE_INTENT_ACTION)?,
        subjects: vec![keelume_model::ObjectRef::Attempt {
            attempt_id: command.attempt_id().clone(),
        }],
        artifacts: Vec::new(),
        payload: payload.to_payload()?,
    };
    let publications =
        crate::attempt::originals::publish_contents(store, writer, prepared.contents())?;
    store.check_content_publications_v1(&publications)?;
    ensure_current_plan_cut(store, authority, view)?;
    save.confirm_before_metadata_effect(store, view, workspace, writer, guards)?;
    let appended = store.append_current_v2(writer, &view.source, draft, None);
    let mut appended = match appended {
        Ok(value) => value,
        Err(error)
            if error.observation() == keelume_store::error::AppendObservation::NotStarted =>
        {
            return Err(
                crate::error::OwnerMutationError::<keelume_engine::PlanningError>::Append(error)
                    .into_app(),
            );
        }
        Err(error) => {
            let original =
                crate::error::OwnerMutationError::<keelume_engine::PlanningError>::Append(error)
                    .into_app();
            let checked = (|| -> Result<Option<keelume_model::event::EventReceipt>, AppError> {
                let fresh = acquire_current(store)?;
                let pending = fresh.initialized()?.attempt.match_pending_save(command)?;
                let Some(pending) = pending else {
                    return Ok(None);
                };
                let receipt = pending.intent_anchor().receipt();
                store.confirm_current_event_v2(
                    writer,
                    &fresh.source,
                    &prepared.operation_address(),
                    &receipt,
                )?;
                fresh.check(store)?;
                Ok(Some(receipt))
            })();
            return Err(match checked {
                Ok(receipt) => {
                    pending_save_failure(original, &request.operation_key(), receipt.as_ref())
                }
                Err(recovery) => pending_save_failure(
                    original.with_cause(recovery),
                    &request.operation_key(),
                    None,
                ),
            });
        }
    };
    let post = appended.take_post_current();
    let (event, _, locator) = appended.into_parts();
    let receipt = keelume_model::event::EventReceipt::from(event.event());
    let result = (|| -> Result<(), AppError> {
        next.attempt = prepared
            .completed(view.source.profile(), event.event(), event.payload())?
            .0;
        let originals = std::mem::take(&mut view.attempt_originals).after_append(publications);
        *view = current_after_commit(
            store,
            next,
            event.event(),
            post,
            originals,
            std::mem::take(&mut view.current_originals),
        )?;
        store.check_resolved_current_event_v1(&view.source, &event)?;
        view.require_settled()?;
        locator?;
        save.acquire_own_intent(store, view)?;
        ensure_current_plan_cut(store, authority, view)?;
        fault("after-save-intent");
        #[cfg(test)]
        if FAIL_AFTER_SAVE_INTENT.with(|value| value.replace(false)) {
            return Err(AppError::cli(
                "injected_failure",
                "stop after durable Save intent before revocation",
            ));
        }
        // The intent itself can exhaust the tail. Qualify its rollover before
        // revoking or touching Git, while failures still retain this receipt.
        if view.source.rollover_due() {
            save.confirm_before_metadata_effect(store, view, workspace, writer, guards)?;
            *view = rollover_current_mutation_view(store, writer, view)?;
            store.confirm_current_event_v2(
                writer,
                &view.source,
                &prepared.operation_address(),
                &receipt,
            )?;
            save.acquire_own_intent(store, view)?;
        }
        Ok(())
    })();
    result
        .map_err(|error| pending_save_failure(error, &request.operation_key(), Some(&receipt)))?;
    Ok(receipt)
}

fn resolve_current_plan_after_append(
    store: &Store,
    authority: &CurrentMutationAuthority,
    lease: &keelume_store::lock::WriterLease,
    request: &CurrentPlanMutationRequestV2,
) -> Result<Option<CurrentPlanMutationReceiptV2>, AppError> {
    let mut view = crate::read_view::acquisition::acquire_current(store)?;
    let receipt = request.lookup(store, &mut view)?;
    if let Some(receipt) = &receipt {
        confirm_current_plan_receipt(store, lease, &view.source, request, receipt)
            .map_err(|error| receipt.retaining(error.into(), WriteObservation::HistoricalMatch))?;
        view.require_settled()
            .map_err(|error| receipt.retaining(error, WriteObservation::HistoricalMatch))?;
    }
    ensure_current_plan_cut(store, authority, &view).map_err(|error| {
        retain_current_receipt(error, receipt.as_ref(), WriteObservation::HistoricalMatch)
    })?;
    Ok(receipt)
}

pub(crate) fn query_current_plan_operation(
    roots: crate::OpenRequest,
    request: CurrentPlanMutationRequestV2,
) -> Result<crate::AppOutput, AppError> {
    let (store, mut view) =
        crate::read_view::acquisition::open_current_source(&roots.canonical_root)?;
    let (outcome, receipt) = match request.lookup(&store, &mut view) {
        Ok(Some(receipt)) => ("exact", Some(receipt)),
        Ok(None) => (
            if view
                .initialized()?
                .attempt
                .has_pending_save(&request.operation_key())?
            {
                "pending_recovery"
            } else if view.unsettled().is_empty() {
                "missing"
            } else {
                "unsettled"
            },
            None,
        ),
        Err(error) if error.code() == "operation_conflict" => ("conflict", None),
        Err(error) if error.code() == "operation_retired" => ("operation_retired", None),
        Err(error) if error.code() == "epoch_closed" => ("epoch_closed", None),
        Err(error) => return Err(error),
    };
    let is_save = matches!(
        &request,
        CurrentPlanMutationRequestV2::Attempt(
            keelume_engine::attempt::live::AttemptCurrentRequestV1::Save(_)
        )
    );
    let save_observation = if matches!(outcome, "missing" | "pending_recovery") {
        if let CurrentPlanMutationRequestV2::Attempt(
            keelume_engine::attempt::live::AttemptCurrentRequestV1::Save(input),
        ) = &request
        {
            let authority = crate::binding::bind_for_save(
                view.initialized()?.bootstrap.project().id.clone(),
                &roots,
            );
            Some(match authority {
                Ok(authority) if outcome == "pending_recovery" => {
                    crate::attempt::save::observe_pending(
                        &store,
                        &mut view,
                        &authority,
                        input.clone(),
                    )?
                }
                Ok(authority) => crate::attempt::save::observe_missing(&authority, input.clone())?,
                Err(error) if outcome == "pending_recovery" => {
                    let pending = crate::attempt::save::resolve_pending(
                        &store,
                        &mut view,
                        &request.operation_key(),
                    )?
                    .expect("matched pending");
                    serde_json::json!({"intent_receipt":pending.intent_receipt(),
                        "candidate_commit":pending.candidate_commit(),
                        "observed_effects":{"state":"unavailable","reason":error},
                        "current_save_admission":{"state":"refused","reason":"workspace_unavailable"},
                        "saved_result":null,"write_authorized":false})
                }
                Err(error) => return Err(error),
            })
        } else {
            None
        }
    } else {
        None
    };
    let audit = if receipt.is_some() {
        match &request {
            CurrentPlanMutationRequestV2::Retirement(input) => {
                crate::retention::locate_retirement_original_v1(&store, &view.source, input)
            }
            _ => store
                .lookup_current_operation_v2(&view.source, &request.operation_address())
                .map_err(AppError::from),
        }
        .map_err(|error| {
            retain_current_receipt(error, receipt.as_ref(), WriteObservation::HistoricalMatch)
        })?
    } else {
        None
    };
    // Ordinary Save query exposes a compact audit header. The full original
    // remains in the canonical event and was compared by lookup above.
    if let Some(event) = &audit {
        store
            .check_resolved_current_event_v1(&view.source, event)
            .map_err(|error| {
                retain_current_receipt(
                    error.into(),
                    receipt.as_ref(),
                    WriteObservation::HistoricalMatch,
                )
            })?;
    }
    let audit = audit
        .map(|resolved| {
            let event = resolved.event();
            if is_save {
                Ok(serde_json::json!({
                    "projection": "event_header", "schema_version": event.schema_version,
                    "protocol": event.protocol, "generation_id": event.generation_id,
                    "sequence": event.sequence, "previous_digest": event.previous_digest,
                    "operation_id": event.operation_id, "draft_digest": event.draft_digest,
                    "actor": event.actor, "action": event.action, "subjects": event.subjects,
                    "artifacts": event.artifacts, "event_digest": event.event_digest,
                }))
            } else {
                serde_json::to_value(event)
                    .map_err(|error| AppError::cli("output_encoding", error.to_string()))
            }
        })
        .transpose()?;
    view.check(&store).map_err(|error| {
        retain_current_receipt(error, receipt.as_ref(), WriteObservation::HistoricalMatch)
    })?;
    let mut output = serde_json::json!({
        "protocol": keelume_model::NG_PROTOCOL,
        "schema_version": 2,
        "generation_id": store.generation_id(),
        "operation_epoch": request.operation_key().operation_epoch,
        "operation_id": request.operation_id(),
        "owner": request.route().query_owner(),
        "outcome": outcome,
        "receipt": receipt,
        "audit_event": audit,
        "profile": view.source.profile(),
        "read_prefix": view.source.cut(),
        "source_observation": if view.unsettled().is_empty() {
            "settled"
        } else {
            "unsettled"
        },
        "publication": "not_attempted",
        "write_authorized": false,
        "excludes_in_flight": false,
    });
    if let Some(observation) = save_observation {
        output["save_observation"] = observation;
    }
    if let CurrentPlanMutationRequestV2::Retirement(input) = &request {
        output["cleanup"] = crate::retention::cleanup_observation_v1(&store, &view, input)
            .map_err(|error| {
                retain_current_receipt(error, receipt.as_ref(), WriteObservation::HistoricalMatch)
            })?;
    }
    Ok(crate::AppOutput::new(output))
}

fn fault(boundary: &str) {
    if std::env::var_os("KEELUME_NEXT_TEST_CRASH_BOUNDARY").is_some_and(|value| value == boundary) {
        std::process::exit(86);
    }
}
