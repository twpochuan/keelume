//! Ordinary, independently declared workspace edits and bounded WIP recovery.
use crate::{
    AppOutput, OpenRequest,
    error::{AppError, AppErrorSource, WriteObservation},
    runtime,
};
use keelume_engine::lease::draft::*;
use keelume_git::PhysicalRoots;
use keelume_model::canonical::{canonicalize_json_value_v1, parse_json_strict};
use keelume_model::materials::{TextPublicationFootprintV1, TextPublicationOwnerV1};
use keelume_model::workspace::{WorkspaceEditActionV1, WorkspaceEditV1};
use keelume_model::{
    AttemptId, DeclaredRef, GenerationId, NG_PROTOCOL, RepoRelativePath, Sha256Digest,
};
use keelume_store::lock::ImplementationRootGuard;
use keelume_store::text_publication::*;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

/// Issue a fresh lease for the declared implementer of the current Attempt.
pub fn issue_lease(roots: OpenRequest, bytes: &[u8]) -> Result<AppOutput, AppError> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Request {
        protocol: String,
        schema_version: u64,
        generation_id: String,
        project_id: String,
        actor_reference: String,
        attempt_id: String,
        #[serde(default = "default_current_ttl")]
        ttl_ms: u64,
    }
    fn default_current_ttl() -> u64 {
        300_000
    }
    let value = parse_json_strict(bytes)?;
    let raw: Request = serde_json::from_value(value).map_err(shape)?;
    if raw.protocol != NG_PROTOCOL || raw.schema_version != 1 {
        return Err(AppError::cli(
            "invalid_request",
            "unsupported runtime protocol/schema",
        ));
    }
    let generation = GenerationId::new(raw.generation_id)?;
    let project = keelume_model::ProjectId::new(raw.project_id)?;
    let actor = DeclaredRef::new(raw.actor_reference)?;
    let attempt = AttemptId::new(raw.attempt_id)?;
    let mut source = crate::planning::service::CurrentPlanSourceV2::open(&roots)?;
    source.check_identity(&generation, &project)?;
    let (writer, _) = source.store.acquire_current_writer_with_source_v2(
        source.view.source.profile(),
        Some(&source.view.source),
    )?;
    source.ensure_current()?;
    Ok(AppOutput::new(runtime::issue_current_owner(
        &source.store,
        &source.authority,
        &writer,
        &mut source.view,
        &actor,
        &attempt,
        raw.ttl_ms,
    )?))
}

#[derive(Debug, Clone)]
pub struct WorkspaceEditRequestV1 {
    tool_choice: Option<Sha256Digest>,
    edit: WorkspaceEditV1,
    original: Vec<u8>,
    digest: Sha256Digest,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EditWire {
    protocol: String,
    schema_version: u64,
    generation_id: String,
    actor_reference: String,
    attempt_id: String,
    operation_id: String,
    path: String,
    action: ActionWire,
}
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum ActionWire {
    Create {
        text: String,
    },
    Replace {
        old_text: String,
        new_text: String,
    },
    Remove {
        expected_content_sha256: String,
    },
    Move {
        destination: String,
        expected_content_sha256: String,
    },
}
impl WorkspaceEditRequestV1 {
    pub fn from_json_v1(bytes: &[u8]) -> Result<Self, AppError> {
        let mut value = parse_json_strict(bytes)?;
        let original = canonicalize_json_value_v1(&value)?;
        let tool_choice = if value["schema_version"] == 2 {
            let expected = value
                .as_object_mut()
                .and_then(|object| object.remove("expected_tool_choice"));
            let expected = expected.as_ref().and_then(Value::as_str).ok_or_else(|| {
                AppError::cli(
                    "invalid_request",
                    "workspace edit schema 2 requires expected_tool_choice",
                )
            })?;
            Some(Sha256Digest::new(expected.to_owned())?)
        } else {
            None
        };
        let raw: EditWire = serde_json::from_value(value).map_err(shape)?;
        if tool_choice.is_some() {
            if raw.protocol != NG_PROTOCOL {
                return Err(AppError::cli(
                    "invalid_request",
                    "workspace edit requires keelume/1",
                ));
            }
        } else {
            schema(&raw.protocol, raw.schema_version)?;
        }
        let action = match raw.action {
            ActionWire::Create { text } => WorkspaceEditActionV1::Create { text },
            ActionWire::Replace { old_text, new_text } => {
                WorkspaceEditActionV1::Replace { old_text, new_text }
            }
            ActionWire::Remove {
                expected_content_sha256,
            } => WorkspaceEditActionV1::Remove {
                expected_content_sha256: Sha256Digest::new(expected_content_sha256)?,
            },
            ActionWire::Move {
                destination,
                expected_content_sha256,
            } => WorkspaceEditActionV1::Move {
                destination: RepoRelativePath::new(destination)?,
                expected_content_sha256: Sha256Digest::new(expected_content_sha256)?,
            },
        };
        Ok(Self {
            tool_choice,
            edit: WorkspaceEditV1 {
                generation_id: GenerationId::new(raw.generation_id)?,
                actor_reference: DeclaredRef::new(raw.actor_reference)?,
                attempt_id: AttemptId::new(raw.attempt_id)?,
                operation_id: Sha256Digest::new(raw.operation_id)?,
                path: RepoRelativePath::new(raw.path)?,
                action,
            },
            digest: digest(&original),
            original,
        })
    }
    fn footprint(
        &self,
        roots: &PhysicalRoots,
        path: &RepoRelativePath,
    ) -> Result<TextPublicationFootprintV1, AppError> {
        keelume_engine::materials::text_publication_footprint(
            TextPublicationOwnerV1::WorkspaceEdit {
                generation_id: self.edit.generation_id.clone(),
            },
            roots.implementation_root_identity(),
            keelume_git::DurableDirectoryBinding::volume_uuid(
                roots.implementation_root(),
                roots.implementation_root_identity(),
            )?
            .as_deref(),
            &self.edit.operation_id,
            &self.digest,
            path,
        )
        .map_err(|e| AppError::cli("workspace_footprint", e.to_string()))
    }
    fn paths(&self) -> Vec<RepoRelativePath> {
        let mut paths = vec![self.edit.path.clone()];
        if let WorkspaceEditActionV1::Move { destination, .. } = &self.edit.action {
            paths.push(destination.clone());
        }
        paths
    }
}

pub struct WorkspaceReadRequestV1 {
    path: RepoRelativePath,
    text_projection: bool,
}
impl WorkspaceReadRequestV1 {
    pub fn from_json_v1(bytes: &[u8]) -> Result<Self, AppError> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            protocol: String,
            schema_version: u64,
            path: String,
        }
        let mut value = parse_json_strict(bytes)?;
        let text_projection = value["schema_version"] == 2;
        if text_projection
            && value
                .as_object_mut()
                .and_then(|object| object.remove("projection"))
                != Some(json!("text"))
        {
            return Err(AppError::cli(
                "invalid_request",
                "workspace read schema 2 requires projection text",
            ));
        }
        let raw: Wire = serde_json::from_value(value).map_err(shape)?;
        if text_projection {
            if raw.protocol != NG_PROTOCOL {
                return Err(AppError::cli(
                    "invalid_request",
                    "workspace read requires keelume/1",
                ));
            }
        } else {
            schema(&raw.protocol, raw.schema_version)?;
        }
        Ok(Self {
            path: RepoRelativePath::new(raw.path)?,
            text_projection,
        })
    }
}
pub struct WorkspaceDiscardRequestV1 {
    actor: DeclaredRef,
    generation: GenerationId,
    attempt: AttemptId,
    original: WorkspaceEditRequestV1,
    observed_binding: Sha256Digest,
}
impl WorkspaceDiscardRequestV1 {
    pub fn from_json_v1(bytes: &[u8]) -> Result<Self, AppError> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            protocol: String,
            schema_version: u64,
            actor_reference: String,
            generation_id: String,
            attempt_id: String,
            original_request: Value,
            observed_binding: String,
        }
        let raw: Wire = serde_json::from_value(parse_json_strict(bytes)?).map_err(shape)?;
        schema(&raw.protocol, raw.schema_version)?;
        Ok(Self {
            actor: DeclaredRef::new(raw.actor_reference)?,
            generation: GenerationId::new(raw.generation_id)?,
            attempt: AttemptId::new(raw.attempt_id)?,
            original: WorkspaceEditRequestV1::from_json_v1(&canonicalize_json_value_v1(
                &raw.original_request,
            )?)?,
            observed_binding: Sha256Digest::new(raw.observed_binding)?,
        })
    }
}
fn authorize(
    snapshot: &runtime::RuntimeSnapshot,
    roots: &PhysicalRoots,
    request: &WorkspaceEditRequestV1,
) -> Result<TextPublicationFootprintV1, AppError> {
    let lease = snapshot.lease.as_ref().ok_or_else(|| {
        AppError::cli(
            "workspace_lease_missing",
            "workspace edit requires a current lease",
        )
    })?;
    let scopes = snapshot.workspace_scopes.as_ref().ok_or_else(|| {
        AppError::cli(
            "workspace_attempt_missing",
            "current Attempt scope facts are absent",
        )
    })?;
    authorize_workspace_edit(
        &snapshot.source,
        lease,
        &snapshot.context,
        scopes,
        &request.edit,
        &request.digest,
        roots.implementation_root_identity(),
        keelume_git::DurableDirectoryBinding::volume_uuid(
            roots.implementation_root(),
            roots.implementation_root_identity(),
        )?
        .as_deref(),
        roots.repository().common_dir_identity,
        now()?,
    )
    .map_err(|error| authorization_policy(error, roots, request))
}

/// Navigation after the owner's refusal, never alternate material admission.
fn authorization_policy(
    error: WorkspaceEditErrorV1,
    roots: &PhysicalRoots,
    request: &WorkspaceEditRequestV1,
) -> AppError {
    use keelume_model::materials::{MaterialKindV1, MaterialPathClassV1};
    let original = policy(error);
    let material_paths = request
        .paths()
        .into_iter()
        .filter(|path| {
            matches!(
                keelume_engine::materials::classify_material_path(path),
                MaterialPathClassV1::Item(
                    MaterialKindV1::Draft
                        | MaterialKindV1::Work
                        | MaterialKindV1::Report
                        | MaterialKindV1::Preferences
                )
            ) && !keelume_engine::materials::is_git_control_path(path)
        })
        .collect::<Vec<_>>();
    if material_paths.is_empty() {
        return original;
    }
    AppError::new(
        original.source_kind(),
        original.code(),
        json!({"material_write_guidance":{
            "command":"materials write",
            "canonical_root":roots.canonical_root(),
            "paths":material_paths,
            "next_step":"For material text create or replace, run materials write from this canonical checkout using the actual installed host's materials-text-v1 entry. Create requires an absent target; replace requires complete text and expected_content_sha256 from a fresh complete read of the canonical file. Reports require a new version path. The materials owner checks its own mode, path, Git and target conditions. This guidance does not clear the original refusal or perform a workspace move or remove."
        }}),
        original.detail(),
    )
    .with_cause(original)
}

fn local_tool_roots(
    snapshot: &runtime::RuntimeSnapshot,
    roots: &PhysicalRoots,
    request: &WorkspaceEditRequestV1,
    effects: &[RepoRelativePath],
) -> Result<Vec<RepoRelativePath>, AppError> {
    let expected = request.tool_choice.as_ref().ok_or_else(|| {
        AppError::cli(
            "workspace_choice_missing",
            "tool write requires the original choice token",
        )
    })?;
    let current = crate::project_preferences::local_tool_selection(
        roots,
        &snapshot.source.project_id,
        &snapshot.source.generation_id,
    )?;
    let directories = current.authorized_directories(expected, &request.edit.actor_reference)?;
    let lease = snapshot.lease.as_ref().ok_or_else(|| {
        AppError::cli(
            "workspace_lease_missing",
            "tool writes require a current lease",
        )
    })?;
    let scopes = snapshot.workspace_scopes.as_ref().ok_or_else(|| {
        AppError::cli(
            "workspace_attempt_missing",
            "tool writes require current Attempt scope facts",
        )
    })?;
    authorize_local_tool_effects(
        &snapshot.source,
        lease,
        &snapshot.context,
        scopes,
        &request.edit,
        &directories,
        effects,
        roots.implementation_root_identity(),
        roots.repository().common_dir_identity,
        now()?,
    )
    .map_err(policy)
}

fn revalidate_workspace_publish(
    snapshot: &runtime::RuntimeSnapshot,
    roots: &PhysicalRoots,
    request: &WorkspaceEditRequestV1,
    git: &keelume_git::WorkspaceGitReadObservationV1,
    names: &[keelume_git::ReservedNameCaseObservationV1],
    tool_effects: Option<&[RepoRelativePath]>,
    may_have_written: bool,
) -> Result<(), AppError> {
    let checked = (|| {
        git.revalidate(roots)?;
        for name in names {
            name.revalidate()?;
        }
        if let Some(effects) = tool_effects {
            local_tool_roots(snapshot, roots, request, effects)?;
        } else {
            authorize(snapshot, roots, request)?;
        }
        Ok::<(), AppError>(())
    })();
    checked.map_err(|error| {
        if may_have_written {
            error
                .with_stage("workspace_pre_publish")
                .with_write_observation(WriteObservation::MayHaveWritten)
        } else {
            error
        }
    })
}

pub fn edit(open: OpenRequest, request: WorkspaceEditRequestV1) -> Result<AppOutput, AppError> {
    edit_inner(open, &request, true)
        .map_err(|error| error.with_operation(request.edit.operation_id.as_str()))
}
pub fn check(open: OpenRequest, request: WorkspaceEditRequestV1) -> Result<AppOutput, AppError> {
    edit_inner(open, &request, false)
        .map_err(|error| error.with_operation(request.edit.operation_id.as_str()))
}

fn edit_inner(
    open: OpenRequest,
    request: &WorkspaceEditRequestV1,
    publish: bool,
) -> Result<AppOutput, AppError> {
    // Fixed lock order: current runtime read, then implementation-root exclusive.
    let local = request.tool_choice.is_some();
    let snapshot = if local {
        runtime::acquire_tool_workspace_snapshot(&open)?
    } else {
        runtime::acquire_workspace_snapshot(&open)?
    };
    let roots = PhysicalRoots::observe(&open.canonical_root, &open.implementation_root)?;
    let guard = ImplementationRootGuard::acquire(
        roots.implementation_root(),
        roots.implementation_root_identity(),
    )?;
    let paths = request.paths();
    let footprint = if local {
        // Reject foreign operands before opening their content. The complete
        // decision below also covers the observed parents and staging names.
        local_tool_roots(&snapshot, &roots, request, &paths)?;
        request.footprint(&roots, &request.edit.path)?
    } else {
        authorize(&snapshot, &roots, request)?
    };
    let observed = observe_workspace_text(&guard, &footprint)?;
    let destination = match &request.edit.action {
        WorkspaceEditActionV1::Move { destination, .. } => Some(observe_workspace_text(
            &guard,
            &request.footprint(&roots, destination)?,
        )?),
        _ => None,
    };
    let mut effects = paths.clone();
    if local {
        effects.extend(observed.facts().missing_directories.iter().cloned());
        if let Some(dest) = &destination {
            effects.extend(dest.facts().missing_directories.iter().cloned());
        }
        if matches!(
            request.edit.action,
            WorkspaceEditActionV1::Create { .. } | WorkspaceEditActionV1::Replace { .. }
        ) {
            effects.push(footprint.reservation.clone());
            effects.extend(footprint.legacy_reservation.iter().cloned());
        }
    }
    let mut git_paths = effects.clone();
    let git = if local {
        let selected = local_tool_roots(&snapshot, &roots, request, &effects)?;
        git_paths.extend(selected);
        let protected = snapshot
            .declared_tool_exclusions
            .as_deref()
            .ok_or_else(|| {
                AppError::cli(
                    "tool_scope_unknown",
                    "a tool decision requires current declared paths",
                )
            })?;
        roots.observe_untracked_implementation_paths_disjoint(&git_paths, protected)?
    } else {
        roots.observe_implementation_paths(&paths)?
    };
    let names = git_paths
        .iter()
        .map(|path| keelume_git::observe_keelume_namespace_case(roots.implementation_root(), path))
        .collect::<Result<Vec<_>, _>>()?;
    if local && names.iter().any(|name| name.aliases_keelume_namespace()) {
        return Err(AppError::cli(
            "tool_path_protected",
            "a tool effect aliases governance storage",
        ));
    }
    validate_workspace_path(
        &observed.facts().target,
        &git.facts()[0],
        names[0].aliases_keelume_namespace(),
    )
    .map_err(policy)?;
    if let Some(dest) = &destination {
        validate_workspace_path(
            &dest.facts().target,
            &git.facts()[1],
            names[1].aliases_keelume_namespace(),
        )
        .map_err(policy)?;
    }
    let tool_effects = local.then_some(effects.as_slice());
    let decision = || {
        AppOutput::new(
            json!({"protocol":NG_PROTOCOL,"schema_version":1,"operation_id":request.edit.operation_id,
        "request_digest":request.digest,"write_authority":"permitted_at_observation","publication":"not_attempted","canonical_receipt":false}),
        )
    };
    let result = match &request.edit.action {
        WorkspaceEditActionV1::Create { .. } | WorkspaceEditActionV1::Replace { .. } => {
            let text =
                workspace_result_text(&request.edit, observed.target_bytes()).map_err(policy)?;
            let effect =
                prepare_workspace_text(footprint, observed.facts(), &text).map_err(policy)?;
            if !publish {
                revalidate_workspace_publish(
                    &snapshot,
                    &roots,
                    request,
                    &git,
                    &names,
                    tool_effects,
                    false,
                )?;
                return Ok(decision());
            }
            let checked =
                validate_text_publication(effect, &request.original, text.as_bytes(), observed)?;
            revalidate_workspace_publish(
                &snapshot,
                &roots,
                request,
                &git,
                &names,
                tool_effects,
                false,
            )?;
            let prepared = stage_text_publication(checked)?;
            // Payload, metadata and sync are complete. Keep both guards through effect.
            revalidate_workspace_publish(
                &snapshot,
                &roots,
                request,
                &git,
                &names,
                tool_effects,
                true,
            )?;
            json!(prepared.publish_workspace(&guard)?)
        }
        WorkspaceEditActionV1::Remove { .. } | WorkspaceEditActionV1::Move { .. } => {
            let effect = prepare_workspace_file(
                &request.edit,
                &observed.facts().target,
                destination.as_ref().map(|value| value.facts()),
            )
            .map_err(policy)?;
            if !publish {
                revalidate_workspace_publish(
                    &snapshot,
                    &roots,
                    request,
                    &git,
                    &names,
                    tool_effects,
                    false,
                )?;
                return Ok(decision());
            }
            let checked = keelume_store::fsops::validate_workspace_file_effect(
                effect,
                observed,
                destination,
            )?;
            if checked.needs_directories() {
                revalidate_workspace_publish(
                    &snapshot,
                    &roots,
                    request,
                    &git,
                    &names,
                    tool_effects,
                    false,
                )?;
            }
            let prepared = keelume_store::fsops::stage_workspace_file_effect(checked)?;
            revalidate_workspace_publish(
                &snapshot,
                &roots,
                request,
                &git,
                &names,
                tool_effects,
                prepared.has_created_directories(),
            )?;
            json!(prepared.publish()?)
        }
    };
    Ok(AppOutput::new(
        json!({"protocol":NG_PROTOCOL,"schema_version":1,"operation_id":request.edit.operation_id,"request_digest":request.digest,"result":result,"canonical_receipt":false}),
    ))
}

pub fn read(open: OpenRequest, request: WorkspaceReadRequestV1) -> Result<AppOutput, AppError> {
    let roots = PhysicalRoots::observe(&open.canonical_root, &open.implementation_root)?;
    let guard = ImplementationRootGuard::acquire(
        roots.implementation_root(),
        roots.implementation_root_identity(),
    )?;
    if request.text_projection {
        let (target, bytes) = read_workspace_path_bytes(&guard, &request.path)?;
        roots.revalidate()?;
        let bytes = bytes.ok_or_else(|| AppError::cli(
            "workspace_text_unavailable", "text requires an existing regular, single-link file; absent paths, symlinks and other entries are unsupported",
        ))?;
        if bytes.contains(&0) {
            return Err(AppError::cli(
                "workspace_text_unavailable",
                "text contains NUL",
            ));
        }
        let text = String::from_utf8(bytes)
            .map_err(|_| AppError::cli("workspace_text_unavailable", "text is not UTF-8"))?;
        Ok(AppOutput::new(
            json!({"protocol":NG_PROTOCOL,"schema_version":2,
            "target":target,"text":text,"write_authorized":false,"canonical_receipt":false}),
        ))
    } else {
        let target = inspect_workspace_path(&guard, &request.path)?;
        roots.revalidate()?;
        Ok(AppOutput::new(
            json!({"protocol":NG_PROTOCOL,"schema_version":1,"target":target,"write_authorized":false,"canonical_receipt":false}),
        ))
    }
}

pub fn inspect(open: OpenRequest, request: WorkspaceEditRequestV1) -> Result<AppOutput, AppError> {
    let roots = PhysicalRoots::observe(&open.canonical_root, &open.implementation_root)?;
    let footprint = request.footprint(&roots, &request.edit.path)?;
    let inspection = if matches!(
        request.edit.action,
        WorkspaceEditActionV1::Create { .. } | WorkspaceEditActionV1::Replace { .. }
    ) {
        let observed = inspect_workspace_text(
            roots.implementation_root(),
            roots.implementation_root_identity(),
            &footprint,
            &request.original,
        )?;
        json!({"observed_binding": observed.facts().observed_binding, "publication":observed})
    } else {
        let guard = match ImplementationRootGuard::acquire(
            roots.implementation_root(),
            roots.implementation_root_identity(),
        ) {
            Ok(guard) => guard,
            Err(error) => {
                let state = if error.code == keelume_store::StoreErrorCode::WriterBusy {
                    "in_flight"
                } else {
                    "unknown"
                };
                return Ok(AppOutput::new(
                    json!({"protocol":NG_PROTOCOL,"schema_version":1,"operation_id":request.edit.operation_id,"request_digest":request.digest,"inspection":{"file_effect":{"state":state,"detail":error.to_string(),"effect_attribution":"unknown"}},"write_authorized":false,"canonical_receipt":false}),
                ));
            }
        };
        let source = inspect_workspace_path(&guard, &request.edit.path)?;
        let destination =
            if let WorkspaceEditActionV1::Move { destination, .. } = &request.edit.action {
                Some(inspect_workspace_path(&guard, destination)?)
            } else {
                None
            };
        let state = inspect_workspace_file_state(
            &request.edit,
            &source.state,
            destination.as_ref().map(|target| &target.state),
        );
        let value = json!({"state":state,"request_digest":request.digest,"source":source,"destination":destination,"effect_attribution":"unknown","reservation":null});
        json!({"observed_binding":digest(&canonicalize_json_value_v1(&value)?),"file_effect":value})
    };
    roots.revalidate()?;
    Ok(AppOutput::new(
        json!({"protocol":NG_PROTOCOL,"schema_version":1,"operation_id":request.edit.operation_id,"request_digest":request.digest,"inspection":inspection,"write_authorized":false,"canonical_receipt":false}),
    ))
}

pub fn discard(
    open: OpenRequest,
    request: WorkspaceDiscardRequestV1,
) -> Result<AppOutput, AppError> {
    let original = &request.original;
    if !matches!(
        original.edit.action,
        WorkspaceEditActionV1::Create { .. } | WorkspaceEditActionV1::Replace { .. }
    ) {
        return Err(AppError::cli(
            "workspace_no_reservation",
            "unlink and move create no private text reservation to discard",
        ));
    }
    let snapshot = if original.tool_choice.is_some() {
        runtime::acquire_tool_workspace_snapshot(&open)?
    } else {
        runtime::acquire_workspace_snapshot(&open)?
    };
    let roots = PhysicalRoots::observe(&open.canonical_root, &open.implementation_root)?;
    let guard = ImplementationRootGuard::acquire(
        roots.implementation_root(),
        roots.implementation_root_identity(),
    )?;
    let footprint = original.footprint(&roots, &original.edit.path)?;
    let mut fresh = original.edit.clone();
    fresh.actor_reference = request.actor;
    fresh.generation_id = request.generation;
    fresh.attempt_id = request.attempt;
    let lease = snapshot.lease.as_ref().ok_or_else(|| {
        AppError::cli(
            "workspace_lease_missing",
            "discard requires the current caller lease",
        )
    })?;
    let scopes = snapshot.workspace_scopes.as_ref().ok_or_else(|| {
        AppError::cli(
            "workspace_attempt_missing",
            "current scope facts are absent",
        )
    })?;
    let observed = inspect_workspace_text_with_guard(&guard, &footprint, &original.original)?;
    if observed.facts().observed_binding != request.observed_binding {
        return Err(AppError::cli(
            "workspace_inspection_changed",
            "discard requires the exact current inspection binding",
        ));
    }
    let namespace = keelume_git::observe_keelume_namespace_case(
        roots.implementation_root(),
        &original.edit.path,
    )?;
    let footprint = &observed.facts().footprint;
    let effect = prepare_workspace_discard(
        footprint,
        observed.facts(),
        namespace.aliases_keelume_namespace(),
    )
    .map_err(policy)?;
    roots.revalidate()?;
    namespace.revalidate()?;
    if original.tool_choice.is_some() {
        let mut caller = original.clone();
        caller.edit = fresh.clone();
        let mut effects = vec![footprint.target.clone(), footprint.reservation.clone()];
        effects.extend(footprint.legacy_reservation.iter().cloned());
        let selected = local_tool_roots(&snapshot, &roots, &caller, &effects)?;
        let mut names = effects.clone();
        names.extend(selected);
        let git = roots.observe_untracked_implementation_paths_disjoint(
            &names,
            snapshot
                .declared_tool_exclusions
                .as_deref()
                .ok_or_else(|| {
                    AppError::cli(
                        "tool_scope_unknown",
                        "tool cleanup requires current declared paths",
                    )
                })?,
        )?;
        git.revalidate(&roots)?;
        local_tool_roots(&snapshot, &roots, &caller, &effects)?;
    } else {
        authorize_workspace_cleanup(
            &snapshot.source,
            lease,
            &snapshot.context,
            scopes,
            &fresh,
            &original.digest,
            footprint,
            roots.repository().common_dir_identity,
            now()?,
        )
        .map_err(policy)?;
    }
    let result = discard_observed_text_publication(&effect, observed)?;
    Ok(AppOutput::new(
        json!({"protocol":NG_PROTOCOL,"schema_version":1,"operation_id":original.edit.operation_id,"request_digest":original.digest,"result":result,"canonical_receipt":false}),
    ))
}
fn schema(protocol: &str, version: u64) -> Result<(), AppError> {
    if protocol != NG_PROTOCOL || version != 1 {
        return Err(AppError::cli(
            "invalid_request",
            "workspace requires keelume/1 schema_version 1",
        ));
    }
    Ok(())
}
fn shape(error: serde_json::Error) -> AppError {
    AppError::cli("invalid_request", error.to_string())
}
fn policy(error: WorkspaceEditErrorV1) -> AppError {
    AppError::new(
        AppErrorSource::Engine,
        "workspace_edit_denied",
        Value::Null,
        error.to_string(),
    )
}
fn digest(bytes: &[u8]) -> Sha256Digest {
    Sha256Digest::new(format!("sha256:{:x}", Sha256::digest(bytes))).expect("SHA256")
}
fn now() -> Result<i64, AppError> {
    let millis = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|error| AppError::cli("clock", error.to_string()))?
        .as_millis();
    i64::try_from(millis).map_err(|error| AppError::cli("clock", error.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::work_package_spec::live_candidate_contract::{
        Fixture, prepared_workspace_edit_fixture,
    };
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    #[test]
    fn workspace_public_four_operations_and_fresh_reservation_recovery() {
        let fixture = prepared_workspace_edit_fixture(
            &[("src/editor-a.txt", b"before\n")],
            &[
                "src/editor-a.txt",
                "src/nested/editor-b.txt",
                "src/note-◇.txt",
                "note-◇.txt",
                "data-◇/note.txt",
            ],
        );
        let roots = fixture.roots();
        assert_ne!(roots.canonical_root, roots.implementation_root);
        let canonical_a = roots.canonical_root.join("src/editor-a.txt");
        let canonical_b = roots.canonical_root.join("src/nested/editor-b.txt");
        assert_eq!(std::fs::read(&canonical_a).unwrap(), b"before\n");
        assert!(!canonical_b.exists());
        let id = AttemptId::new("WORKSPACE-EDIT-A").unwrap();
        let cut = fixture.cut();
        let owners = cut.view.initialized().unwrap();
        let generation = cut.store.generation_id().clone();
        let expected = keelume_engine::attempt::live::AttemptCurrentCutV1::from_roots(
            cut.view.source.profile(),
            cut.view.source.cut().last_sequence,
            cut.view.source.cut().last_digest.clone().unwrap(),
            &owners.roots(),
        )
        .unwrap();
        let start = json!({"protocol":NG_PROTOCOL,"schema_version":3,"action":"start","operation_epoch":owners.bootstrap.operation_epoch(),"project_id":"PROJECT","generation_id":generation,"operation_id":fixture.operation(),"attempt_id":id,"actor_reference":"worker","implementer_reference":"worker","work_package_spec_ref":owners.work_package.latest(&crate::test_support::review::work_package_id(0)).unwrap().reference(),"expected":expected,"workspace_binding":cut.authority.binding(),"expected_delivery_base":cut.authority.binding().base_commit,"continue_from":null,"implementation_successor_from":null,"statement":"Exercise the public workspace editor"});
        drop(cut);
        let tracked = roots.implementation_root.join("src/editor-a.txt");
        std::fs::write(&tracked, b"private edited contents\n").unwrap();
        let dirty = crate::attempt::mutation::execute_current_json(
            roots.clone(),
            "start",
            &Fixture::bytes(&start),
        )
        .unwrap_err();
        assert_eq!(dirty.code(), "dirty_start");
        assert!(dirty.detail().contains("src/editor-a.txt"));
        assert!(!dirty.detail().contains("private edited contents"));
        std::fs::write(&tracked, b"before\n").unwrap();
        crate::attempt::mutation::execute_current_json(
            roots.clone(),
            "start",
            &Fixture::bytes(&start),
        )
        .unwrap();
        let make = |path: &str, action: Value| json!({"protocol":NG_PROTOCOL,"schema_version":1,"generation_id":generation,"actor_reference":"worker","attempt_id":id,"operation_id":fixture.operation(),"path":path,"action":action});
        let execute = |value: &Value| {
            edit(
                roots.clone(),
                WorkspaceEditRequestV1::from_json_v1(&Fixture::bytes(value)).unwrap(),
            )
        };
        let create = make(
            "src/nested/editor-b.txt",
            json!({"kind":"create","text":"new\n"}),
        );
        let mut wrong_generation = create.clone();
        wrong_generation["generation_id"] = json!(digest(b"another generation"));
        assert_eq!(
            execute(&wrong_generation).unwrap_err().code(),
            "workspace_edit_denied"
        );
        let mut wrong_attempt = create.clone();
        wrong_attempt["attempt_id"] = json!("OTHER-ATTEMPT");
        assert_eq!(
            execute(&wrong_attempt).unwrap_err().code(),
            "workspace_edit_denied"
        );
        assert!(!roots.implementation_root.join("src/nested").exists());
        assert_eq!(
            execute(&create).unwrap().as_json()["canonical_receipt"],
            false
        );
        assert!(execute(&create).is_err());
        assert!(!canonical_b.exists());
        let path_a = roots.implementation_root.join("src/editor-a.txt");
        let path_b = roots.implementation_root.join("src/nested/editor-b.txt");
        std::fs::set_permissions(&path_a, std::fs::Permissions::from_mode(0o640)).unwrap();
        let replace = make(
            "src/editor-a.txt",
            json!({"kind":"replace","old_text":"before","new_text":"after"}),
        );
        // Exercise a real kernel denial, then retry the same original under
        // the original grant. Privileged users bypass Unix mode restrictions.
        if unsafe { libc::geteuid() } != 0 {
            let parent = path_a.parent().unwrap();
            let original = std::fs::metadata(parent).unwrap().permissions();
            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o555)).unwrap();
            let denied = execute(&replace).unwrap_err();
            std::fs::set_permissions(parent, original).unwrap();
            assert_eq!(denied.object()["publication_stage"], "create_reservation");
            assert_eq!(denied.object()["publication_state"], "before");
            assert_eq!(
                denied.write_observation(),
                Some(crate::error::WriteObservation::NotStarted)
            );
            assert_eq!(std::fs::read(&path_a).unwrap(), b"before\n");
        }
        execute(&replace).unwrap();
        assert_eq!(std::fs::read(&path_a).unwrap(), b"after\n");
        assert_eq!(std::fs::read(&canonical_a).unwrap(), b"before\n");
        assert_eq!(std::fs::metadata(&path_a).unwrap().mode() & 0o777, 0o640);
        assert!(execute(&replace).is_err());
        let read_request = WorkspaceReadRequestV1::from_json_v1(&Fixture::bytes(
            &json!({"protocol":NG_PROTOCOL,"schema_version":1,"path":"src/editor-a.txt"}),
        ))
        .unwrap();
        let readback = read(roots.clone(), read_request).unwrap();
        assert_eq!(readback.as_json().as_object().unwrap().len(), 5);
        assert!(readback.as_json().get("text").is_none());
        let text_request = WorkspaceReadRequestV1::from_json_v1(&Fixture::bytes(
            &json!({"protocol":NG_PROTOCOL,"schema_version":2,"path":"src/editor-a.txt","projection":"text"}),
        )).unwrap();
        let text_readback = read(roots.clone(), text_request).unwrap();
        let original_bytes = std::fs::read(&path_a).unwrap();
        assert_eq!(text_readback.as_json()["schema_version"], 2);
        assert_eq!(
            text_readback.as_json()["target"],
            readback.as_json()["target"]
        );
        assert_eq!(
            text_readback.as_json()["text"].as_str().unwrap().as_bytes(),
            original_bytes
        );
        assert_eq!(
            text_readback.as_json()["target"]["state"]["content"]["sha256"],
            json!(digest(&original_bytes))
        );
        assert_eq!(
            text_readback.as_json()["target"]["state"]["content"]["byte_length"],
            original_bytes.len()
        );
        assert_ne!(
            text_readback.as_json()["text"].as_str().unwrap().as_bytes(),
            std::fs::read(&canonical_a).unwrap()
        );
        let expected_digest = readback.as_json()["target"]["state"]["content"]["sha256"].clone();
        let move_request = make(
            "src/editor-a.txt",
            json!({"kind":"move","destination":"src/nested/editor-b.txt","expected_content_sha256":expected_digest}),
        );
        assert!(execute(&move_request).is_err());
        let remove = make(
            "src/nested/editor-b.txt",
            json!({"kind":"remove","expected_content_sha256":digest(b"new\n")}),
        );
        execute(&remove).unwrap();
        assert!(!path_b.exists());
        let nested = path_b.parent().unwrap();
        std::fs::remove_dir(nested).unwrap();
        let outside_move = make(
            "src/editor-a.txt",
            json!({"kind":"move","destination":"src/nested/sibling.txt","expected_content_sha256":expected_digest}),
        );
        assert_eq!(
            execute(&outside_move).unwrap_err().code(),
            "workspace_edit_denied"
        );
        assert!(!nested.exists());
        assert_eq!(std::fs::read(&path_a).unwrap(), b"after\n");
        let inode = std::fs::metadata(&path_a).unwrap().ino();
        execute(&move_request).unwrap();
        assert!(nested.is_dir());
        assert!(!nested.join("sibling.txt").exists());
        assert!(!path_a.exists());
        assert_eq!(std::fs::metadata(&path_b).unwrap().ino(), inode);
        assert_eq!(std::fs::read(&canonical_a).unwrap(), b"before\n");
        assert!(!canonical_b.exists());
        assert_eq!(std::fs::metadata(&path_b).unwrap().mode() & 0o777, 0o640);
        let inspect_move = inspect(
            roots.clone(),
            WorkspaceEditRequestV1::from_json_v1(&Fixture::bytes(&move_request)).unwrap(),
        )
        .unwrap();
        assert_eq!(
            inspect_move.as_json()["inspection"]["file_effect"]["effect_attribution"],
            "unknown"
        );
        let mut foreign = make(
            "src/editor-a.txt",
            json!({"kind":"create","text":"foreign"}),
        );
        foreign["actor_reference"] = json!("other-worker");
        assert!(execute(&foreign).is_err());
        let outside = make("outside.txt", json!({"kind":"create","text":"outside"}));
        assert!(execute(&outside).is_err());
        // The public refusal points only material text items at their own
        // canonical-root route; it does not make this workspace request legal.
        for path in [
            ".keelume/materials/drafts/note.md",
            ".keelume/materials/work/note.md",
            ".keelume/materials/reports/note-v1.md",
            ".keelume/materials/preferences.toml",
        ] {
            let canonical_before = std::fs::read(roots.canonical_root.join(path)).ok();
            let implementation_before = std::fs::read(roots.implementation_root.join(path)).ok();
            let input = make(path, json!({"kind":"create","text":"material"}));
            let error = execute(&input).unwrap_err();
            assert_eq!(error.code(), "workspace_edit_denied");
            assert_eq!(error.source_kind(), AppErrorSource::Engine);
            assert_eq!(error.detail(), error.cause().unwrap().detail());
            assert_eq!(error.cause().unwrap().code(), "workspace_edit_denied");
            let guidance = &error.object()["material_write_guidance"];
            assert_eq!(guidance["command"], "materials write");
            assert_eq!(
                guidance["canonical_root"],
                json!(std::fs::canonicalize(&roots.canonical_root).unwrap())
            );
            assert_eq!(guidance["paths"], json!([path]));
            assert_eq!(
                std::fs::read(roots.canonical_root.join(path)).ok(),
                canonical_before
            );
            assert_eq!(
                std::fs::read(roots.implementation_root.join(path)).ok(),
                implementation_before
            );
        }
        let material_destination = ".keelume/materials/work/moved.md";
        let material_move = make(
            "src/nested/editor-b.txt",
            json!({"kind":"move","destination":material_destination,
                "expected_content_sha256":expected_digest}),
        );
        let error = execute(&material_move).unwrap_err();
        assert_eq!(error.code(), "workspace_edit_denied");
        assert_eq!(
            error.object()["material_write_guidance"]["paths"],
            json!([material_destination])
        );
        assert_eq!(std::fs::read(&path_b).unwrap(), b"after\n");
        assert!(!roots.canonical_root.join(material_destination).exists());
        assert!(
            !roots
                .implementation_root
                .join(material_destination)
                .exists()
        );
        for path in [
            ".git/config",
            ".keelume/project.json",
            ".keelume/materials/work",
            ".keelume/materials/unknown/note.md",
            ".keelume/materials/evidence/raw.txt",
            ".keelume/materials/operations/request.json",
            ".keelume/materials/work/.git/config",
            ".keelume/materials/work/.gitignore",
        ] {
            let input = make(path, json!({"kind":"create","text":"forbidden"}));
            let error = execute(&input).unwrap_err();
            assert_eq!(error.code(), "workspace_edit_denied");
            assert!(error.object().get("material_write_guidance").is_none());
            assert!(error.cause().is_none());
        }
        let stale = make(
            "src/nested/editor-b.txt",
            json!({"kind":"remove","expected_content_sha256":digest(b"wrong")}),
        );
        assert!(execute(&stale).is_err());
        // The same approved split-root fixture reaches ordinary Unicode paths
        // below an ASCII parent, at the root, and below a Unicode parent.
        let unicode_source = roots.implementation_root.join("src/note-◇.txt");
        let unicode_root = roots.implementation_root.join("note-◇.txt");
        let unicode_destination = roots.implementation_root.join("data-◇/note.txt");
        let unicode_create = make(
            "src/note-◇.txt",
            json!({"kind":"create","text":"foo\nkept\n"}),
        );
        assert_eq!(
            execute(&unicode_create).unwrap().as_json()["canonical_receipt"],
            false
        );
        let unicode_replace = make(
            "src/note-◇.txt",
            json!({"kind":"replace","old_text":"foo","new_text":"foo bar"}),
        );
        // Lose the successful reply after publication and exact cleanup. The
        // original request is retained; its operation ID is not a dedup key.
        drop(execute(&unicode_replace).unwrap());
        assert_eq!(std::fs::read(&unicode_source).unwrap(), b"foo bar\nkept\n");
        let lost_reply = inspect(
            roots.clone(),
            WorkspaceEditRequestV1::from_json_v1(&Fixture::bytes(&unicode_replace)).unwrap(),
        )
        .unwrap();
        assert_eq!(
            lost_reply.as_json()["inspection"]["publication"]["state"],
            "unknown"
        );
        assert!(
            lost_reply.as_json()["inspection"]["publication"]["reservation_identity"].is_null()
        );
        assert_eq!(lost_reply.as_json()["canonical_receipt"], false);
        let unicode_read = || {
            read(
                roots.clone(),
                WorkspaceReadRequestV1::from_json_v1(&Fixture::bytes(&json!({
                    "protocol":NG_PROTOCOL,"schema_version":1,"path":"src/note-◇.txt",
                })))
                .unwrap(),
            )
            .unwrap()
        };
        let read_after_reply_loss = unicode_read();
        assert_eq!(
            read_after_reply_loss.as_json()["target"]["state"]["content"]["sha256"],
            json!(digest(b"foo bar\nkept\n"))
        );
        assert_eq!(
            read_after_reply_loss.as_json()["target"]["state"]["content"]["byte_length"],
            b"foo bar\nkept\n".len()
        );
        // A blind replay still finds one old fragment and applies it twice.
        // This witness diagnoses the hazard; recovery must inspect/read first.
        assert_eq!(
            execute(&unicode_replace).unwrap().as_json()["operation_id"],
            unicode_replace["operation_id"]
        );
        assert_eq!(
            std::fs::read(&unicode_source).unwrap(),
            b"foo bar bar\nkept\n"
        );
        let unicode_digest =
            unicode_read().as_json()["target"]["state"]["content"]["sha256"].clone();
        assert_eq!(unicode_digest, json!(digest(b"foo bar bar\nkept\n")));
        let unicode_to_root = make(
            "src/note-◇.txt",
            json!({"kind":"move","destination":"note-◇.txt","expected_content_sha256":unicode_digest}),
        );
        execute(&unicode_to_root).unwrap();
        assert!(!unicode_source.exists());
        assert_eq!(
            std::fs::read(&unicode_root).unwrap(),
            b"foo bar bar\nkept\n"
        );
        let unicode_outside = make(
            "note-◇.txt",
            json!({"kind":"move","destination":"data-◇/denied-◇.txt","expected_content_sha256":unicode_digest}),
        );
        assert_eq!(
            execute(&unicode_outside).unwrap_err().code(),
            "workspace_edit_denied"
        );
        assert!(!roots.implementation_root.join("data-◇").exists());
        assert_eq!(
            std::fs::read(&unicode_root).unwrap(),
            b"foo bar bar\nkept\n"
        );
        let unicode_to_parent = make(
            "note-◇.txt",
            json!({"kind":"move","destination":"data-◇/note.txt","expected_content_sha256":unicode_digest}),
        );
        execute(&unicode_to_parent).unwrap();
        assert!(!unicode_root.exists());
        assert_eq!(
            std::fs::read(&unicode_destination).unwrap(),
            b"foo bar bar\nkept\n"
        );
        assert!(!roots.implementation_root.join("data-◇/denied-◇.txt").exists());
        for path in [
            "src/note-◇.txt",
            "note-◇.txt",
            "data-◇/note.txt",
            "data-◇/denied-◇.txt",
        ] {
            assert!(!roots.canonical_root.join(path).exists());
        }
        let publish_fixture_lease = |ttl_ms| {
            issue_lease(roots.clone(), &Fixture::bytes(&json!({
                "protocol":NG_PROTOCOL,"schema_version":1,"project_id":"PROJECT",
                "generation_id":generation,"actor_reference":"worker","attempt_id":id,"ttl_ms":ttl_ms,
            }))).unwrap()
        };
        // A real bounded lease window triggers expiry after genuine preparation.
        publish_fixture_lease(30_000);
        let staged_wire = make(
            "src/nested/editor-b.txt",
            json!({"kind":"replace","old_text":"after","new_text":"staged"}),
        );
        let staged = WorkspaceEditRequestV1::from_json_v1(&Fixture::bytes(&staged_wire)).unwrap();
        {
            let snapshot = runtime::acquire_workspace_snapshot(&roots).unwrap();
            let physical =
                PhysicalRoots::observe(&roots.canonical_root, &roots.implementation_root).unwrap();
            let guard = ImplementationRootGuard::acquire(
                physical.implementation_root(),
                physical.implementation_root_identity(),
            )
            .unwrap();
            let footprint = authorize(&snapshot, &physical, &staged).unwrap();
            let expires_at_ms = snapshot.lease.as_ref().unwrap().expires_at_ms();
            let git = physical
                .observe_implementation_paths(&staged.paths())
                .unwrap();
            let names = staged
                .paths()
                .iter()
                .map(|path| {
                    keelume_git::observe_keelume_namespace_case(
                        physical.implementation_root(),
                        path,
                    )
                    .unwrap()
                })
                .collect::<Vec<_>>();
            let observed = observe_workspace_text(&guard, &footprint).unwrap();
            validate_workspace_path(
                &observed.facts().target,
                &git.facts()[0],
                names[0].aliases_keelume_namespace(),
            )
            .unwrap();
            let text = workspace_result_text(&staged.edit, observed.target_bytes()).unwrap();
            let effect =
                prepare_workspace_text(footprint.clone(), observed.facts(), &text).unwrap();
            let prepared =
                prepare_text_publication(effect, &staged.original, text.as_bytes(), observed)
                    .unwrap();
            assert!(
                roots
                    .implementation_root
                    .join(footprint.reservation.as_str())
                    .is_dir()
            );
            assert!(
                !roots
                    .canonical_root
                    .join(footprint.reservation.as_str())
                    .exists()
            );
            loop {
                let remaining = expires_at_ms.saturating_sub(now().unwrap());
                if remaining <= 0 {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(remaining as u64));
            }
            let expired = revalidate_workspace_publish(
                &snapshot, &physical, &staged, &git, &names, None, true,
            )
            .unwrap_err();
            assert_eq!(expired.code(), "workspace_edit_denied");
            assert!(expired.detail().contains("lease_expired"), "{expired}");
            assert_eq!(
                expired.write_observation(),
                Some(WriteObservation::MayHaveWritten)
            );
            assert_eq!(std::fs::read(&path_b).unwrap(), b"after\n");
            assert!(
                physical
                    .implementation_root()
                    .join(footprint.reservation.as_str())
                    .is_dir()
            );
            drop(prepared);
        }
        // Both the implementation and runtime read guards are released before issuance.
        publish_fixture_lease(300_000);
        let status = crate::test_support::planning::git_text(
            &roots.implementation_root,
            &["status", "--porcelain", "--untracked-files=all"],
        );
        assert!(
            status.contains(".keelume-text-"),
            "private stages remain visible to the workset"
        );
        let inspected = inspect(
            roots.clone(),
            WorkspaceEditRequestV1::from_json_v1(&Fixture::bytes(&staged_wire)).unwrap(),
        )
        .unwrap();
        assert_eq!(
            inspected.as_json()["inspection"]["publication"]["state"],
            "stage"
        );
        let binding = inspected.as_json()["inspection"]["observed_binding"].clone();
        let mut discard_wire = json!({"protocol":NG_PROTOCOL,"schema_version":1,"generation_id":generation,"actor_reference":"other-worker","attempt_id":id,"original_request":staged_wire,"observed_binding":binding});
        assert!(
            discard(
                roots.clone(),
                WorkspaceDiscardRequestV1::from_json_v1(&Fixture::bytes(&discard_wire)).unwrap()
            )
            .is_err()
        );
        discard_wire["actor_reference"] = json!("worker");
        discard_wire["observed_binding"] = json!(digest(b"wrong binding"));
        assert!(
            discard(
                roots.clone(),
                WorkspaceDiscardRequestV1::from_json_v1(&Fixture::bytes(&discard_wire)).unwrap()
            )
            .is_err()
        );
        discard_wire["observed_binding"] = binding;
        assert_eq!(
            discard(
                roots.clone(),
                WorkspaceDiscardRequestV1::from_json_v1(&Fixture::bytes(&discard_wire)).unwrap()
            )
            .unwrap()
            .as_json()["result"]["cleanup_complete"],
            true
        );
        assert_eq!(std::fs::read(&path_b).unwrap(), b"after\n");
        assert_eq!(std::fs::read(&canonical_a).unwrap(), b"before\n");
        assert!(!canonical_b.exists());
        assert!(
            !crate::test_support::planning::git_text(
                &roots.implementation_root,
                &["status", "--porcelain", "--untracked-files=all"]
            )
            .contains(".keelume-text-")
        );
    }
}
