use crate::read_view::acquisition::{
    CurrentReadV2, acquire_postcommit_source, current_genesis_payload, current_profile,
};
use keelume_engine::project_bootstrap::PreparedProjectBootstrapV1;
use keelume_engine::{
    BootstrapInitRequest, ProjectBootstrapErrorCodeV1 as Code, ProjectBootstrapErrorV1 as Error,
    ProjectBootstrapReceiptV1,
};
use keelume_git::{GitAuthorityErrorCode, RevalidationMode, WorkspaceAuthority};
use keelume_store::{
    Store, StoreRoot, artifact::ArtifactDraft, current_state::CurrentAcquisitionV2,
    ledger::EventDraft, lock::WriterLease,
};

use super::read;
use crate::error::{AppError, CommittedPublication, OwnerMutationError, WriteObservation};

pub(super) fn execute(
    authority: &WorkspaceAuthority,
    request: BootstrapInitRequest,
) -> Result<ProjectBootstrapReceiptV1, OwnerMutationError<Error>> {
    request.validate_project_binding(&authority.binding().project_id)?;
    let deferred_head = match authority.revalidate(RevalidationMode::PinnedHead) {
        Ok(_) => None,
        Err(error) if error.code == GitAuthorityErrorCode::HeadChanged => Some(error),
        Err(error) => return Err(OwnerMutationError::Observed(git_error(error))),
    };
    let prepared = request.prepare()?;
    let root = StoreRoot::new(authority.canonical_root().to_owned());
    let observed_root =
        keelume_store::observe_managed_root(authority.canonical_root()).map_err(observed_store)?;
    let existing = observed_root.state == keelume_store::ManagedRootStateV1::CompleteAuthority;
    let root_guard = if existing {
        let guard = keelume_store::lock::CanonicalRootGuard::acquire(
            authority.canonical_root(),
            authority.canonical_root_identity(),
        )
        .map_err(observed_store)?;
        if guard.managed_root().map_err(observed_store)?.state
            != keelume_store::ManagedRootStateV1::CompleteAuthority
        {
            return Err(AppError::cli(
                "bootstrap_root_changed",
                "managed root changed before the writer",
            )
            .into());
        }
        Some(guard)
    } else {
        None
    };
    let profile = current_profile();
    let mut prior_receipt = None;
    let mut prior_view = None;
    let (store, mut lease, source) = if existing {
        let (store, source) = Store::open_current_v2(root, &profile).map_err(observed_store)?;
        let view = read::qualify(&store, source)?;
        // Full-request comparison is read-only. A mutation Exact still takes
        // the narrow durability-confirmation path under the Store writer.
        let existing = read::probe(&store, &view, &prepared)?;
        prior_receipt = existing.clone();
        if existing.is_none()
            && let Some(error) = deferred_head
        {
            return Err(OwnerMutationError::Observed(git_error(error)));
        }
        let (lease, source) = store
            .acquire_current_writer_with_source_v2(&profile, Some(&view.source))
            .map_err(|error| {
                OwnerMutationError::Observed(read::retain_known_receipt(
                    error.into(),
                    prior_receipt.as_ref(),
                ))
            })?;
        prior_view = Some(view);
        (store, lease, source)
    } else {
        if let Some(error) = deferred_head {
            return Err(OwnerMutationError::Observed(git_error(error)));
        }
        authority
            .revalidate(RevalidationMode::PinnedHead)
            .map_err(|error| OwnerMutationError::Observed(git_error(error)))?;
        Store::initialize_current_v2(root, artifact_draft(&prepared), &profile)
            .map_err(observed_store)?
    };
    let original_cut = prior_view.as_ref().map(|view| view.source.cut().clone());
    let reused = if prior_view
        .as_ref()
        .is_some_and(|view| source.shares_observation_with(&view.source))
    {
        match prior_view.as_ref().expect("checked above").check(&store) {
            Ok(()) => prior_view.take(),
            Err(error) if error.code() == "read_source_changed" => None,
            Err(error) => {
                return Err(OwnerMutationError::Observed(read::retain_known_receipt(
                    error,
                    prior_receipt.as_ref(),
                )));
            }
        }
    } else {
        None
    };
    let mut view = if let Some(mut view) = reused {
        view.source = source;
        view
    } else {
        read::qualify(&store, source).map_err(|error| {
            OwnerMutationError::Observed(read::retain_known_receipt(error, prior_receipt.as_ref()))
        })?
    };
    let existing = read::probe(&store, &view, &prepared).map_err(|error| {
        OwnerMutationError::Observed(read::retain_known_receipt(error, prior_receipt.as_ref()))
    })?;
    if let Some(receipt) = existing {
        store
            .confirm_current_event_v2(
                &lease,
                &view.source,
                &keelume_model::event::OperationAddress::Public(prepared.operation_key()),
                receipt.event(),
            )
            .map_err(|error| {
                OwnerMutationError::Observed(read::retain_known_receipt(
                    AppError::from(error).with_stage("bootstrap_historical_confirmation"),
                    Some(&receipt),
                ))
            })?;
        view.require_settled().map_err(|error| {
            OwnerMutationError::Observed(read::retain_known_receipt(error, Some(&receipt)))
        })?;
        view.check(&store).map_err(|error| {
            OwnerMutationError::Observed(read::retain_known_receipt(error, Some(&receipt)))
        })?;
        return Ok(receipt);
    }
    if original_cut
        .as_ref()
        .is_some_and(|cut| cut != view.source.cut())
    {
        return Err(OwnerMutationError::Observed(read::retain_known_receipt(
            AppError::cli(
                "read_source_changed",
                "still-Missing bootstrap cannot rebase onto a different writer cut",
            ),
            prior_receipt.as_ref(),
        )));
    }
    authority
        .revalidate(RevalidationMode::PinnedHead)
        .map_err(|error| OwnerMutationError::Observed(git_error(error)))?;
    let preferences_guard = root_guard
        .as_ref()
        .or_else(|| lease.bootstrap_root_guard())
        .ok_or_else(|| {
            AppError::cli(
                "bootstrap_root_guard_missing",
                "initialization lacks its canonical root guard",
            )
        })?;
    crate::project_preferences::initialize_defaults(
        authority,
        &prepared,
        view.owners.as_ref().map(|owners| &owners.bootstrap),
        store.project_artifact(),
        preferences_guard,
    )?;
    // Counter first. A future delivered owner also uses this named ordering:
    // only Missing constructs a due snapshot before its next domain append.
    if view.source.rollover_due() {
        materialize(&store, &lease, &view)?;
        view = read::acquire(&store)?;
    }
    let event = EventDraft {
        protocol: prepared.protocol().to_owned(),
        generation_id: prepared.generation_id().clone(),
        operation_id: prepared.operation_id().clone(),
        actor: prepared.actor_reference().clone(),
        action: prepared.event_action(),
        subjects: prepared.event_subjects(),
        artifacts: Vec::new(),
        payload: current_genesis_payload(&prepared)?
            .to_payload()
            .map_err(AppError::from)?,
    };
    match store.append_current_v2(
        &mut lease,
        &view.source,
        event,
        Some(artifact_draft(&prepared)),
    ) {
        Ok(mut outcome) => {
            let mut post_current = outcome.take_post_current();
            let (event, is_new, locator_update) = outcome.into_parts();
            let checked = after_append_check().and_then(|()| {
                finish_committed(
                    &store,
                    &lease,
                    &prepared,
                    Some(&event),
                    post_current.take(),
                    false,
                )
            });
            let receipt = match checked {
                Ok(receipt) => receipt,
                Err(original) => {
                    finish_committed(&store, &lease, &prepared, Some(&event), post_current, false)
                        .map_err(|recovery| {
                        let retained = recovery
                            .committed_response()
                            .map(|value| serde_json::json!(value)["receipt"].clone());
                        let error =
                            original
                                .with_cause(recovery)
                                .with_write_observation(if is_new {
                                    WriteObservation::AppendConfirmed
                                } else {
                                    WriteObservation::HistoricalMatch
                                });
                        OwnerMutationError::Observed(match retained {
                            Some(receipt) => error.with_committed_response(
                                receipt,
                                CommittedPublication::RecoveryRequired,
                            ),
                            None => error,
                        })
                    })?
                }
            };
            if let Err(error) = locator_update {
                return Err(OwnerMutationError::Observed(
                    AppError::from(error)
                        .with_stage("bootstrap_locator_publication")
                        .with_write_observation(if is_new {
                            WriteObservation::AppendConfirmed
                        } else {
                            WriteObservation::HistoricalMatch
                        })
                        .with_committed_response(
                            serde_json::json!(receipt),
                            CommittedPublication::RecoveryRequired,
                        ),
                ));
            }
            Ok(receipt)
        }
        Err(error)
            if error.observation() == keelume_store::error::AppendObservation::NotStarted =>
        {
            Err(OwnerMutationError::Append(error))
        }
        Err(error) => {
            // No second append, fresh operation ID, lease resurrection or raw
            // append acknowledgment promoted to an owner receipt.
            match finish_committed(&store, &lease, &prepared, None, None, true) {
                Ok(receipt) => Ok(receipt),
                Err(recovery) => {
                    let retained = recovery
                        .committed_response()
                        .map(|value| serde_json::json!(value)["receipt"].clone());
                    let error = OwnerMutationError::<Error>::Append(error)
                        .into_app()
                        .with_cause(recovery.with_stage("bootstrap_postappend_recovery"));
                    Err(OwnerMutationError::Observed(match retained {
                        Some(receipt) => error.with_committed_response(
                            receipt,
                            CommittedPublication::RecoveryRequired,
                        ),
                        None => error,
                    }))
                }
            }
        }
    }
}

fn observed_store(error: keelume_store::StoreError) -> OwnerMutationError<Error> {
    OwnerMutationError::Observed(error.into())
}

fn artifact_draft(prepared: &PreparedProjectBootstrapV1) -> ArtifactDraft {
    ArtifactDraft {
        protocol: prepared.protocol().to_owned(),
        generation_id: prepared.generation_id().clone(),
        work_package_candidate_publication: None,
        plan_candidate_publication: None,
        project_init: Some(prepared.project_init()),
        payload: prepared.declaration(),
        semantic_json: prepared.semantic_json().clone(),
        markdown_body: prepared.markdown_body().to_owned(),
    }
}

fn materialize(store: &Store, lease: &WriterLease, view: &CurrentReadV2) -> Result<(), AppError> {
    view.materialize(store, lease)
}

fn finish_committed(
    store: &Store,
    lease: &WriterLease,
    prepared: &PreparedProjectBootstrapV1,
    appended: Option<&keelume_store::current_state::ResolvedCurrentEventV1>,
    post_current: Option<CurrentAcquisitionV2>,
    confirm_durability: bool,
) -> Result<ProjectBootstrapReceiptV1, AppError> {
    // An acknowledged actual event can already yield the checked Bootstrap
    // receipt. Preserve it if current acquisition or publication later fails.
    let known = appended
        .map(|event| {
            Ok::<_, AppError>(prepared.completed_receipt_with_payload(
                event.event(),
                event.payload(),
                store.project_artifact(),
                &current_genesis_payload(prepared)?,
            )?)
        })
        .transpose()?;
    let view = acquire_postcommit_source(store, post_current)
        .and_then(|source| read::qualify(store, source))
        .map_err(|error| read::retain_known_receipt(error, known.as_ref()))?;
    let receipt = read::probe(store, &view, prepared)
        .map_err(|error| read::retain_known_receipt(error, known.as_ref()))?
        .ok_or_else(|| {
            read::retain_known_receipt(
                replay("original bootstrap operation is not present at the acquired current cut"),
                known.as_ref(),
            )
        })?;
    if known.as_ref().is_some_and(|expected| expected != &receipt) {
        return Err(read::retain_known_receipt(
            replay("acquired Bootstrap receipt differs from the actual completed event"),
            known.as_ref(),
        ));
    }
    if let Some(event) = appended {
        let validated = (|| -> Result<(), AppError> {
            let artifact = prepared.completed_artifact_with_payload(
                event.event(),
                event.payload(),
                &current_genesis_payload(prepared)?,
            )?;
            prepared.validate_publication_receipt(
                &receipt,
                artifact,
                &keelume_model::event::EventReceipt::from(event.event()),
            )?;
            Ok(())
        })();
        validated.map_err(|error| read::retain_known_receipt(error, Some(&receipt)))?;
        store
            .check_resolved_current_event_v1(&view.source, event)
            .map_err(|error| read::retain_known_receipt(error.into(), Some(&receipt)))?;
    }
    if confirm_durability {
        store
            .confirm_current_event_v2(
                lease,
                &view.source,
                &keelume_model::event::OperationAddress::Public(prepared.operation_key()),
                receipt.event(),
            )
            .map_err(|error| read::retain_known_receipt(error.into(), Some(&receipt)))?;
    }
    view.require_settled()
        .map_err(|error| read::retain_known_receipt(error, Some(&receipt)))?;
    if !view.source.rollover_due() {
        view.check(store)
            .map_err(|error| read::retain_known_receipt(error, Some(&receipt)))?;
        return Ok(receipt);
    }
    materialize(store, lease, &view).map_err(|error| {
        read::retain_known_receipt(
            error.with_stage("bootstrap_current_publication"),
            Some(&receipt),
        )
    })?;
    let reopened =
        read::acquire(store).map_err(|error| read::retain_known_receipt(error, Some(&receipt)))?;
    let final_receipt = read::probe(store, &reopened, prepared)
        .map_err(|error| read::retain_known_receipt(error, Some(&receipt)))?
        .ok_or_else(|| {
            read::retain_known_receipt(
                replay("published current state lost its original bootstrap operation"),
                Some(&receipt),
            )
        })?;
    if final_receipt != receipt {
        return Err(read::retain_known_receipt(
            replay("current publication changed the immutable bootstrap receipt"),
            Some(&receipt),
        ));
    }
    reopened
        .require_settled()
        .map_err(|error| read::retain_known_receipt(error, Some(&receipt)))?;
    reopened
        .check(store)
        .map_err(|error| read::retain_known_receipt(error, Some(&receipt)))?;
    Ok(receipt)
}

#[cfg(test)]
thread_local! { static FAIL_AFTER_APPEND: std::cell::Cell<bool> = const { std::cell::Cell::new(false) }; }
#[cfg(test)]
pub(super) fn fail_after_append_once() {
    FAIL_AFTER_APPEND.set(true);
}
fn after_append_check() -> Result<(), AppError> {
    #[cfg(test)]
    if FAIL_AFTER_APPEND.replace(false) {
        return Err(
            AppError::cli("injected_postappend", "bootstrap receipt not yet verified")
                .with_stage("bootstrap_after_append"),
        );
    }
    Ok(())
}
fn replay(detail: &str) -> AppError {
    Error {
        code: Code::ReplayMismatch,
        detail: detail.into(),
    }
    .into()
}
fn git_error(error: keelume_git::GitAuthorityError) -> AppError {
    AppError::new(
        crate::error::AppErrorSource::Git,
        Code::GitAuthority.as_str(),
        serde_json::Value::Null,
        error.to_string(),
    )
    .with_cause(error.into())
    .with_stage("bootstrap_revalidate")
}

pub(super) fn inspect_default_preferences(
    roots: crate::OpenRequest,
    request: BootstrapInitRequest,
) -> Result<crate::AppOutput, AppError> {
    let prepared = request.prepare()?;
    let physical =
        keelume_git::PhysicalRoots::observe(&roots.canonical_root, &roots.implementation_root)?;
    let footprint = prepared.default_preferences_footprint(
        physical.canonical_root_identity(),
        keelume_git::DurableDirectoryBinding::volume_uuid(
            physical.canonical_root(),
            physical.canonical_root_identity(),
        )?
        .as_deref(),
    )?;
    let original = prepared.canonical_initialization_request()?;
    let inspection = keelume_store::text_publication::inspect_text_publication(
        physical.canonical_root(),
        physical.canonical_root_identity(),
        physical.canonical_root(),
        &footprint,
        original.as_bytes(),
    )?;
    physical.revalidate()?;
    Ok(crate::AppOutput::new(serde_json::json!({
        "protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
        "owner":"project_bootstrap","operation_id":prepared.operation_id(),
        "observed_binding":inspection.facts().observed_binding,"inspection":inspection,
        "write_authorized":false,"canonical_receipt":false,
    })))
}

pub(super) fn discard_default_preferences(
    roots: crate::OpenRequest,
    request: BootstrapInitRequest,
    observed_binding: keelume_model::Sha256Digest,
) -> Result<crate::AppOutput, AppError> {
    let authority = crate::binding::bind(request.project().id.clone(), &roots)?;
    let guard = keelume_store::lock::CanonicalRootGuard::acquire(
        authority.canonical_root(),
        authority.canonical_root_identity(),
    )?;
    let prepared = request.prepare()?;
    let profile = current_profile();
    let (store, source) = Store::open_current_v2(StoreRoot::new(roots.canonical_root), &profile)?;
    let (_writer, source) = store.acquire_current_writer_with_source_v2(&profile, Some(&source))?;
    let view = read::qualify(&store, source)?;
    let footprint = prepared.default_preferences_footprint(
        guard.identity(),
        keelume_git::DurableDirectoryBinding::volume_uuid(
            authority.canonical_root(),
            authority.canonical_root_identity(),
        )?
        .as_deref(),
    )?;
    let original = prepared.canonical_initialization_request()?;
    let observed = keelume_store::text_publication::inspect_text_publication_with_guard(
        &guard,
        authority.canonical_root(),
        &footprint,
        original.as_bytes(),
    )?;
    if observed.facts().observed_binding != observed_binding {
        return Err(AppError::cli(
            "bootstrap_preferences_inspection_changed",
            "discard requires the exact fresh inspection",
        ));
    }
    let effect = prepared.prepare_default_preferences_discard(
        view.owners.as_ref().map(|owners| &owners.bootstrap),
        store.project_artifact(),
        observed.facts(),
    )?;
    authority.revalidate(RevalidationMode::PinnedHead)?;
    view.check(&store)?;
    let outcome =
        keelume_store::text_publication::discard_observed_text_publication(&effect, observed)?;
    Ok(crate::AppOutput::new(serde_json::json!({
        "protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
        "owner":"project_bootstrap","operation_id":prepared.operation_id(),
        "result":outcome,"canonical_receipt":false,
    })))
}
