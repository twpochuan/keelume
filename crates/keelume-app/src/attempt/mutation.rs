//! Attempt mutation wire decoding and use-case entry, without exposed handles.
use crate::project_preferences::{PrivateProject, privacy_error};
use crate::{AppOutput, OpenRequest, error::AppError, mutation, wire};
use keelume_model::{AttemptId, WorkPackageId};
use serde::Deserialize;
use serde_json::Value;
use serde_json::json;

pub(crate) fn read_private_save(
    private: &PrivateProject,
    generation: &keelume_model::GenerationId,
    id: &keelume_model::Sha256Digest,
) -> Result<AppOutput, AppError> {
    let bytes = keelume_store::text_publication::private_operation_material(
        &private.private_roots.canonical_root,
        &private.git_directory,
        generation,
        "save",
        id,
        None,
    )?
    .ok_or_else(|| privacy_error("the bound private Save original is missing"))?;
    let original = keelume_model::canonical::parse_json_strict(&bytes)?;
    if original["generation_id"] != json!(generation) || original["operation_id"] != json!(id) {
        return Err(privacy_error(
            "private original names another generation or operation",
        ));
    }
    let outcome = mutation::query_current_plan_operation(
        private.private_roots.clone(),
        mutation::CurrentPlanMutationRequestV2::Attempt(
            keelume_engine::attempt::live::AttemptCurrentRequestV1::from_json(
                &keelume_model::canonical::canonicalize_json_value_v1(
                    &original["original_request"],
                )?,
            )?,
        ),
    )?;
    Ok(AppOutput::new(
        json!({"kind":"private_save_original","original":original,"operation":outcome,"public_delivery":"separate"}),
    ))
}

/// Read-only participant input; unlike a mutation it contains no source claim.
pub struct AttemptParticipantStatementRequestV1(());

impl AttemptParticipantStatementRequestV1 {
    pub fn from_json_v1(bytes: &[u8]) -> Result<Self, AppError> {
        let request = crate::review_source::ParticipantStatementRequest::parse(bytes)?;
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct StartInput {
            #[serde(default, deserialize_with = "present_value")]
            continue_from: Option<Value>,
            attempt_id: String,
            work_package_id: String,
            codex_task_source: Option<Value>,
            confirmation: String,
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct SubmitInput {
            attempt_id: String,
        }
        match request.operation.as_str() {
            "start" => {
                let raw: StartInput = serde_json::from_value(request.input.clone())
                    .map_err(|error| AppError::cli("invalid_request", error.to_string()))?;
                continuation_id(raw.continue_from)?;
                AttemptId::new(raw.attempt_id)?;
                WorkPackageId::new(raw.work_package_id)?;
                raw.codex_task_source
                    .as_ref()
                    .map(wire::source_ref)
                    .transpose()?;
                wire::text(raw.confirmation)?;
            }
            "submit" => {
                let raw: SubmitInput = serde_json::from_value(request.input.clone())
                    .map_err(|error| AppError::cli("invalid_request", error.to_string()))?;
                AttemptId::new(raw.attempt_id)?;
            }
            _ => {
                return Err(AppError::cli(
                    "invalid_request",
                    "Attempt participant operation must be start or submit",
                ));
            }
        };
        Ok(Self(()))
    }
}

pub fn participant_statement(
    _roots: OpenRequest,
    _prepared: AttemptParticipantStatementRequestV1,
) -> Result<AppOutput, AppError> {
    Err(crate::compile::aggregate_profile_error())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRecoveryHead {
    sequence: u64,
    event_digest: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRecoveryTarget {
    implementation_root: String,
    expected_head: Value,
    prepared_binding_root: String,
    prepared_workset_root: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRecoveryRequest {
    #[serde(default, deserialize_with = "present_value")]
    source: Option<Value>,
    schema_version: u64,
    operation_id: String,
    actor: Value,
    project_id: String,
    attempt_id: String,
    expected_root: String,
    expected_authority_head: RawRecoveryHead,
    previous_binding_root: String,
    reason: String,
    mode: String,
    #[serde(default, deserialize_with = "present_recovery_target")]
    target: Option<RawRecoveryTarget>,
}

fn present_recovery_target<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<RawRecoveryTarget>, D::Error> {
    RawRecoveryTarget::deserialize(d).map(Some)
}

/// Opaque validated input for the retired typed recovery endpoint.
pub struct AttemptRecoveryRequestV1(());

impl AttemptRecoveryRequestV1 {
    pub fn from_json_v1(bytes: &[u8]) -> Result<Self, AppError> {
        let raw: RawRecoveryRequest = serde_json::from_slice(bytes)
            .map_err(|error| AppError::cli("invalid_request", error.to_string()))?;
        crate::wire::require_schema_v1_or_v3(raw.schema_version)?;
        match (raw.mode.as_str(), raw.target) {
            ("abort", None) => {}
            ("rebind", Some(target))
                if std::path::Path::new(&target.implementation_root).is_absolute() =>
            {
                keelume_model::OpaqueLocator::new(target.implementation_root)?;
                keelume_model::GitHead::from_json_v1(&keelume_model::canonicalize_json_value_v1(
                    &target.expected_head,
                )?)?;
                wire::digest(target.prepared_binding_root)?;
                wire::digest(target.prepared_workset_root)?;
            }
            _ => {
                return Err(AppError::cli(
                    "invalid_request",
                    "rebind requires an absolute target; abort forbids target",
                ));
            }
        }
        wire::digest(raw.operation_id)?;
        wire::actor(&raw.actor)?;
        validate_recovery_source(raw.schema_version, raw.source)?;
        wire::digest(raw.expected_root)?;
        keelume_model::ProjectId::new(raw.project_id)?;
        AttemptId::new(raw.attempt_id)?;
        wire::digest(raw.expected_authority_head.event_digest)?;
        wire::digest(raw.previous_binding_root)?;
        wire::text(raw.reason)?;
        Ok(Self(()))
    }
}

/// Canonical-only typed entry; a missing implementation cannot block Exact or exit.
pub fn recover(
    _canonical_root: &std::path::Path,
    _request: AttemptRecoveryRequestV1,
) -> Result<AppOutput, AppError> {
    Err(AppError::not_yet_migrated(
        "NG-004",
        "attempt/mutation.rs::recover",
    ))
}

#[derive(Clone, Copy, Debug)]
pub enum AttemptMutationV1 {
    Start,
    Checkpoint,
    Continue,
    Submit,
    Review,
    Resume,
    Abort,
}

pub struct AttemptMutationRequestV1 {
    current: keelume_engine::attempt::live::AttemptCurrentRequestV1,
}
impl AttemptMutationRequestV1 {
    pub fn from_json_v1(kind: AttemptMutationV1, bytes: &[u8]) -> Result<Self, AppError> {
        let action = match kind {
            AttemptMutationV1::Start => "start",
            AttemptMutationV1::Checkpoint => "checkpoint",
            AttemptMutationV1::Continue => "continue",
            AttemptMutationV1::Submit => "submit",
            AttemptMutationV1::Abort => "abort",
            AttemptMutationV1::Review => "review",
            AttemptMutationV1::Resume => "resume",
        };
        Ok(Self {
            current: decode_current(action, bytes)?,
        })
    }
}

pub fn execute(
    roots: OpenRequest,
    request: AttemptMutationRequestV1,
) -> Result<AppOutput, AppError> {
    mutation::execute_current_plan(
        roots,
        mutation::CurrentPlanMutationRequestV2::Attempt(request.current),
    )
}

/// New-generation owner wire only. A recovery Abort is an explicit command,
/// never a fallback after a normal workspace acquisition has failed.
/// Prepare the exact clean-continuation request without any canonical or runtime
/// effects. This is an observation; the mutation reacquires facts under its lock.
pub fn continuation_prepare(roots: OpenRequest, bytes: &[u8]) -> Result<AppOutput, AppError> {
    use keelume_engine::attempt::live::{AttemptCurrentCutV1, AttemptCurrentRequestV1};
    use serde_json::json;
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Input {
        project_id: Value,
        generation_id: Value,
        operation_epoch: u64,
        operation_id: Value,
        actor_reference: Value,
        attempt_id: String,
        target_work_package_spec_ref: Value,
        statement: Value,
    }
    let mut value = keelume_model::canonical::parse_json_strict(bytes)?;
    if value["protocol"] != keelume_model::NG_PROTOCOL
        || !matches!(value["schema_version"].as_u64(), Some(3 | 4))
    {
        return Err(AppError::cli(
            "invalid_request",
            "Continue preparation requires keelume/1 schema 3 or 4",
        ));
    }
    let derived_identity = value["schema_version"] == 4;
    let fields = value.as_object_mut().expect("checked protocol/version");
    if derived_identity
        && ["project_id", "generation_id", "operation_epoch"]
            .iter()
            .any(|field| fields.contains_key(*field))
    {
        return Err(AppError::cli(
            "invalid_request",
            "Continue preparation schema 4 derives Project/generation/epoch; omit those fields",
        ));
    }
    fields.remove("protocol");
    fields.remove("schema_version");
    // Preserve the old strict input before acquiring a current source. The new
    // version acquires identity once; selected Attempt and target stay explicit.
    let legacy: Option<Input> = if derived_identity {
        None
    } else {
        Some(
            serde_json::from_value(std::mem::take(&mut value))
                .map_err(|error| AppError::cli("invalid_request", error.to_string()))?,
        )
    };
    let mut cut = crate::planning::service::CurrentPlanSourceV2::open(&roots)?;
    cut.view.require_settled()?;
    let input = match legacy {
        Some(input) => input,
        None => {
            value["project_id"] = json!(cut.authority.binding().project_id);
            value["generation_id"] = json!(cut.store.generation_id());
            value["operation_epoch"] = json!(cut.view.initialized()?.bootstrap.operation_epoch());
            serde_json::from_value::<Input>(value)
                .map_err(|error| AppError::cli("invalid_request", error.to_string()))?
        }
    };
    if input.project_id != json!(cut.authority.binding().project_id)
        || input.generation_id != json!(cut.store.generation_id())
    {
        return Err(AppError::cli(
            "generation_mismatch",
            "Continue preparation differs from current Project/generation",
        ));
    }
    let epoch = keelume_model::OperationEpoch::new(input.operation_epoch)?;
    cut.check_operation_epoch(epoch)?;
    let owners = cut.view.initialized()?.clone();
    let id = AttemptId::new(input.attempt_id)?;
    let record = owners
        .attempt
        .record(&id)
        .ok_or_else(|| AppError::cli("unknown_attempt", "Continue Attempt is absent"))?;
    let qualified = owners
        .work_package
        .qualified_approval(&owners.planning, record.work_package_id())?
        .ok_or_else(|| {
            AppError::cli(
                "work_package_spec_not_current",
                "Continue target is not qualified",
            )
        })?;
    if input.target_work_package_spec_ref != json!(qualified.approved_ref()) {
        return Err(AppError::cli(
            "work_package_spec_not_current",
            "requested successor is not the current qualified approval",
        ));
    }
    let original = cut
        .view
        .acquire_qualified_work_package_approval_original(&cut.store, &qualified)?;
    let locator = record.effective_work_package_approval_original();
    let before = cut.view.acquire_historical_work_package_approval_original(
        &cut.store,
        locator.provenance(),
        locator.approval_coordinate(),
        locator.source_cut(),
    )?;
    let successor = cut
        .view
        .acquire_approved_successor(&cut.store, &qualified, &before, &original)?;
    let expected =
        AttemptCurrentCutV1::from_roots(
            cut.view.source.profile(),
            cut.view.source.cut().last_sequence,
            cut.view.source.cut().last_digest.clone().ok_or_else(|| {
                AppError::cli("invalid_authority", "initialized source lacks digest")
            })?,
            &owners.roots(),
        )?;
    let proposed = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":3,"action":"continue",
        "operation_epoch":epoch,
        "project_id":input.project_id,"generation_id":input.generation_id,"operation_id":input.operation_id,
        "actor_reference":input.actor_reference,"attempt_id":id,"target_work_package_spec_ref":input.target_work_package_spec_ref,
        "statement":input.statement,"expected":expected,"expected_record_root":record.root(),
        "expected_binding_root":record.binding_root(),"workspace_binding":cut.authority.binding(),
        "expected_successor_root":successor.root()?});
    let request =
        AttemptCurrentRequestV1::from_json(&keelume_model::canonicalize_json_value_v1(&proposed)?)?;
    super::current::prepare(&cut.store, &mut cut.view, &cut.authority, &request)?;
    cut.ensure_current()?;
    Ok(AppOutput::new(
        json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":3,
        "request":request,"write_authorized":false,"publication":"not_attempted"}),
    ))
}

/// Prepare only the exact current ChangesRequested review selected by the caller.
/// The selector is an observed subject, never permission or a recovery request.
pub fn resume_prepare(roots: OpenRequest, bytes: &[u8]) -> Result<AppOutput, AppError> {
    use keelume_engine::attempt::live::{AttemptCurrentCutV1, AttemptCurrentRequestV1};
    use keelume_model::{DeclaredRef, Sha256Digest, ValidatedText};
    use serde_json::json;
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Subject {
        attempt_id: String,
        review_root: String,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Input {
        protocol: String,
        schema_version: u64,
        kind: String,
        operation_id: String,
        actor_reference: String,
        subject: Subject,
        statement: String,
    }
    let value = keelume_model::canonical::parse_json_strict(bytes)?;
    let input: Input = serde_json::from_value(value)
        .map_err(|error| AppError::cli("invalid_request", error.to_string()))?;
    if input.protocol != keelume_model::NG_PROTOCOL
        || input.schema_version != 1
        || input.kind != "attempt_resume_preparation"
    {
        return Err(AppError::cli(
            "invalid_request",
            "unsupported Resume preparation",
        ));
    }
    let operation_id = Sha256Digest::new(input.operation_id)?;
    let actor = DeclaredRef::new(input.actor_reference)?;
    let id = AttemptId::new(input.subject.attempt_id)?;
    let review_root = Sha256Digest::new(input.subject.review_root)?;
    let statement = ValidatedText::new(input.statement)?;
    let mut source = crate::planning::service::CurrentPlanSourceV2::acquire_for_read(&roots)?;
    let result = (|| {
        source.view.require_settled()?;
        let owners = source.view.initialized()?.clone();
        let key = keelume_model::event::OperationKey {
            generation_id: source.store.generation_id().clone(),
            operation_epoch: owners.bootstrap.operation_epoch(),
            operation_id,
        };
        if source.has_public_or_phase_operation(&key)? {
            return Err(AppError::cli(
                "prepare_operation_already_recorded",
                "operation is known; use query operation with its complete original request",
            ));
        }
        let record = owners
            .attempt
            .record(&id)
            .ok_or_else(|| AppError::cli("unknown_attempt", "Resume Attempt is absent"))?;
        if record.active_review().map(|review| review.root()) != Some(&review_root) {
            return Err(AppError::cli(
                "prepare_binding_mismatch",
                "selected review is not this Attempt's current review",
            ));
        }
        let expected = AttemptCurrentCutV1::from_roots(
            source.view.source.profile(),
            source.view.source.cut().last_sequence,
            source
                .view
                .source
                .cut()
                .last_digest
                .clone()
                .ok_or_else(|| {
                    AppError::cli("invalid_authority", "Resume requires an initialized source")
                })?,
            &owners.roots(),
        )?;
        let proposed = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":2,"action":"resume",
            "project_id":record.project_id(),"generation_id":key.generation_id,
            "operation_epoch":key.operation_epoch,"operation_id":key.operation_id,
            "attempt_id":id,"actor_reference":actor,"expected":expected,
            "expected_record_root":record.root(),"expected_binding_root":record.binding_root(),
            "expected_review_root":review_root,"statement":statement});
        let request = AttemptCurrentRequestV1::from_json(
            &keelume_model::canonicalize_json_value_v1(&proposed)?,
        )?;
        super::current::prepare(&source.store, &mut source.view, &source.authority, &request)?;
        Ok(AppOutput::new(
            json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
            "kind":"attempt_resume_preparation","request":request,
            "write_authorized":false,"publication":"not_attempted",
            "limitations":["The selected subject is not authorization; mutation rechecks its normal writer gates.",
                "Preparation does not reserve an operation or exclude in-flight effects. Retain the complete request for recovery."]}),
        ))
    })();
    source.finish_read(result)
}

/// Mechanical preparation for ordinary Start, Checkpoint, Submit and normal
/// Abort. Author-selected subjects stay explicit; this does not recover an
/// already dispatched request or choose a continuation mode for its author.
pub fn operation_prepare(
    roots: OpenRequest,
    action: &str,
    bytes: &[u8],
) -> Result<AppOutput, AppError> {
    use keelume_engine::attempt::live::{AttemptCurrentCutV1, AttemptCurrentRequestV1};
    use keelume_model::{DeclaredRef, GitCommitId, Sha256Digest, WorkPackageSpecRef};
    use serde_json::json;
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Contributor {
        declared_reference: String,
        role: String,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Subject {
        attempt_id: String,
        record_root: String,
    }
    #[derive(Deserialize)]
    #[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
    enum Intent {
        Start {
            attempt_id: String,
            work_package_spec_ref: Value,
            implementer_reference: String,
            predecessor: Value,
            #[serde(default)]
            handoff: Option<Value>,
            statement: String,
        },
        Checkpoint {
            subject: Subject,
            summary: String,
            unfinished_responsibilities: Vec<String>,
            evidence_limits: Vec<String>,
            contributions: Vec<Contributor>,
        },
        Submit {
            subject: Subject,
            candidate_commit: String,
            statement: String,
        },
        Abort {
            subject: Subject,
            reason: String,
            #[serde(default)]
            assignment: Option<Value>,
            #[serde(default)]
            canonical_only_recovery: Option<bool>,
        },
    }
    #[derive(Deserialize)]
    #[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
    enum Predecessor {
        Aborted { attempt_id: String },
        Accepted { attempt_id: String },
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Input {
        protocol: String,
        schema_version: u64,
        kind: String,
        operation_id: String,
        actor_reference: String,
        intent: Intent,
    }
    let input: Input = serde_json::from_value(keelume_model::canonical::parse_json_strict(bytes)?)
        .map_err(|error| AppError::cli("invalid_request", error.to_string()))?;
    let intent_action = match &input.intent {
        Intent::Start { .. } => "start",
        Intent::Checkpoint { .. } => "checkpoint",
        Intent::Submit { .. } => "submit",
        Intent::Abort { .. } => "abort",
    };
    let extended = match &input.intent {
        Intent::Start { handoff, .. } => handoff.is_some(),
        Intent::Abort {
            assignment,
            canonical_only_recovery,
            ..
        } => assignment.is_some() || canonical_only_recovery.is_some(),
        _ => false,
    };
    if input.protocol != keelume_model::NG_PROTOCOL
        || input.schema_version != if extended { 2 } else { 1 }
        || input.kind != "attempt_operation_preparation"
        || action != intent_action
    {
        return Err(AppError::cli(
            "invalid_request",
            "Attempt preparation route or version differs",
        ));
    }
    let operation_id = Sha256Digest::new(input.operation_id)?;
    let actor = DeclaredRef::new(input.actor_reference)?;
    if let Intent::Abort {
        subject,
        reason,
        assignment,
        canonical_only_recovery: Some(true),
    } = &input.intent
    {
        let source =
            crate::planning::service::CurrentRecoveryAbortSourceV2::open(&roots.canonical_root)?;
        source.view.require_settled()?;
        let owners = source.view.initialized()?;
        let expected = AttemptCurrentCutV1::from_roots(
            source.view.source.profile(),
            source.view.source.cut().last_sequence,
            source
                .view
                .source
                .cut()
                .last_digest
                .clone()
                .ok_or_else(|| {
                    AppError::cli("invalid_authority", "Abort requires an initialized cut")
                })?,
            &owners.roots(),
        )?;
        let key = keelume_model::event::OperationKey {
            generation_id: source.store.generation_id().clone(),
            operation_epoch: owners.bootstrap.operation_epoch(),
            operation_id: operation_id.clone(),
        };
        if source
            .store
            .lookup_current_operation_v2(
                &source.view.source,
                &keelume_model::event::OperationAddress::Public(key.clone()),
            )?
            .is_some()
            || owners.attempt.has_pending_save(&key)?
        {
            return Err(AppError::cli(
                "prepare_operation_already_recorded",
                "inspect the original recovery operation",
            ));
        }
        let mut proposed = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":if assignment.is_some(){3}else{2},"project_id":source.authority.project_id(),
            "generation_id":key.generation_id,"operation_epoch":key.operation_epoch,"operation_id":key.operation_id,"actor_reference":actor,
            "action":"abort","attempt_id":subject.attempt_id,"expected_record_root":subject.record_root,"expected":expected,
            "mode":"canonical_only_recovery","reason":reason});
        if let Some(assignment) = assignment {
            proposed["assignment"] = assignment.clone();
        }
        let request = AttemptCurrentRequestV1::from_json(
            &keelume_model::canonicalize_json_value_v1(&proposed)?,
        )?;
        let AttemptCurrentRequestV1::Abort(abort) = &request else {
            unreachable!()
        };
        owners.attempt.prepare_abort(
            source.view.source.profile(),
            abort.clone(),
            &expected,
            None,
        )?;
        source.authority.revalidate()?;
        source.view.check(&source.store)?;
        return Ok(AppOutput::new(
            json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":2,"kind":"attempt_operation_preparation",
            "action":"recover","request":request,"write_authorized":false,"publication":"not_attempted","unacquired_workspace":"unknown"}),
        ));
    }
    let observed_attempt = match &input.intent {
        Intent::Checkpoint { subject, .. } | Intent::Submit { subject, .. } => {
            Some(subject.attempt_id.clone())
        }
        _ => None,
    };
    let mut source = crate::planning::service::CurrentPlanSourceV2::acquire_for_read(&roots)?;
    let result = (|| {
        source.view.require_settled()?;
        let owners = source.view.initialized()?.clone();
        let key = keelume_model::event::OperationKey {
            generation_id: source.store.generation_id().clone(),
            operation_epoch: owners.bootstrap.operation_epoch(),
            operation_id: operation_id.clone(),
        };
        if source.has_public_or_phase_operation(&key)? {
            return Err(AppError::cli(
                "prepare_operation_already_recorded",
                "operation is known; use query operation with its complete original request",
            ));
        }
        let expected = AttemptCurrentCutV1::from_roots(
            source.view.source.profile(),
            source.view.source.cut().last_sequence,
            source
                .view
                .source
                .cut()
                .last_digest
                .clone()
                .ok_or_else(|| {
                    AppError::cli(
                        "invalid_authority",
                        "Attempt preparation requires initialized source",
                    )
                })?,
            &owners.roots(),
        )?;
        let mut proposed = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":2,
            "action":action,"project_id":owners.planning.project().id,
            "generation_id":key.generation_id,"operation_epoch":key.operation_epoch,
            "operation_id":key.operation_id,"actor_reference":actor,"expected":expected});
        match input.intent {
            Intent::Start {
                attempt_id,
                work_package_spec_ref,
                implementer_reference,
                predecessor,
                handoff,
                statement,
            } => {
                let id = AttemptId::new(attempt_id)?;
                let target = WorkPackageSpecRef::from_json_v1(
                    &keelume_model::canonicalize_json_value_v1(&work_package_spec_ref)?,
                )?;
                let predecessor: Option<Predecessor> = if predecessor.is_null() {
                    None
                } else {
                    Some(
                        serde_json::from_value(predecessor)
                            .map_err(|error| AppError::cli("invalid_request", error.to_string()))?,
                    )
                };
                let mut continuing = Value::Null;
                let mut succeeding = Value::Null;
                let base = if let Some(selected) = predecessor {
                    let (previous_id, accepted) = match selected {
                        Predecessor::Aborted { attempt_id } => (AttemptId::new(attempt_id)?, false),
                        Predecessor::Accepted { attempt_id } => (AttemptId::new(attempt_id)?, true),
                    };
                    let previous = owners.attempt.record(&previous_id).ok_or_else(|| {
                        AppError::cli("continuation_mismatch", "selected predecessor is absent")
                    })?;
                    let link = json!({"predecessor_id":previous_id,"predecessor_record_root":previous.root()});
                    if accepted {
                        succeeding = link;
                    } else {
                        continuing = link;
                    }
                    previous.original_delivery_base().clone()
                } else {
                    source.authority.binding().base_commit.clone()
                };
                proposed["schema_version"] = json!(if handoff.is_some() { 4 } else { 3 });
                if let Some(handoff) = handoff {
                    proposed["handoff"] = handoff;
                }
                proposed["attempt_id"] = json!(id);
                proposed["work_package_spec_ref"] = json!(target);
                proposed["implementer_reference"] = json!(DeclaredRef::new(implementer_reference)?);
                proposed["workspace_binding"] = json!(source.authority.binding());
                proposed["expected_delivery_base"] = json!(base);
                proposed["continue_from"] = continuing;
                proposed["implementation_successor_from"] = succeeding;
                proposed["statement"] = json!(statement);
            }
            intent => {
                let subject = match &intent {
                    Intent::Checkpoint { subject, .. }
                    | Intent::Submit { subject, .. }
                    | Intent::Abort { subject, .. } => subject,
                    Intent::Start { .. } => unreachable!(),
                };
                let id = AttemptId::new(subject.attempt_id.clone())?;
                let selected = Sha256Digest::new(subject.record_root.clone())?;
                let record = owners.attempt.record(&id).ok_or_else(|| {
                    AppError::cli("unknown_attempt", "selected Attempt is absent")
                })?;
                if record.root() != &selected {
                    return Err(AppError::cli(
                        "prepare_binding_mismatch",
                        "selected Attempt record changed; do not rebind the old intent",
                    ));
                }
                proposed["attempt_id"] = json!(id);
                proposed["expected_record_root"] = json!(record.root());
                match intent {
                    Intent::Checkpoint {
                        summary,
                        unfinished_responsibilities,
                        evidence_limits,
                        contributions,
                        ..
                    } => {
                        proposed["summary"] = json!(summary);
                        proposed["unfinished_responsibilities"] =
                            json!(unfinished_responsibilities);
                        proposed["evidence_limits"] = json!(evidence_limits);
                        proposed["contributions"] = Value::Array(contributions.into_iter().map(|row|
                            json!({"declared_reference":row.declared_reference,"role":row.role,
                                "source_operation_epoch":key.operation_epoch,"source_operation_id":key.operation_id,
                                "target":{"kind":"attempt","attempt_id":id}})).collect());
                        proposed["expected_binding_root"] = json!(record.binding_root());
                        proposed["workspace_binding"] = json!(source.authority.binding());
                    }
                    Intent::Submit {
                        candidate_commit,
                        statement,
                        ..
                    } => {
                        let selected_head = GitCommitId::new(candidate_commit)?;
                        if super::git_probe::head_commit(&source.authority.binding().head)
                            != selected_head
                        {
                            return Err(AppError::cli(
                                "prepare_binding_mismatch",
                                "selected Submit commit differs from the observed workspace HEAD",
                            ));
                        }
                        proposed["statement"] = json!(statement);
                        proposed["expected_binding_root"] = json!(record.binding_root());
                        proposed["workspace_binding"] = json!(source.authority.binding());
                    }
                    Intent::Abort {
                        reason, assignment, ..
                    } => {
                        if let Some(assignment) = assignment {
                            proposed["schema_version"] = json!(3);
                            proposed["assignment"] = assignment;
                        }
                        proposed["mode"] = json!("normal");
                        proposed["reason"] = json!(reason);
                    }
                    Intent::Start { .. } => unreachable!(),
                }
            }
        }
        let request = AttemptCurrentRequestV1::from_json(
            &keelume_model::canonicalize_json_value_v1(&proposed)?,
        )?;
        super::current::prepare(&source.store, &mut source.view, &source.authority, &request)?;
        Ok(AppOutput::new(
            json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
            "kind":"attempt_operation_preparation","action":action,"request":request,
            "write_authorized":false,"publication":"not_attempted",
            "limitations":["Preparation does not reserve an operation or exclude in-flight effects.",
                "Selected subjects are author intent, not permission; the normal writer rechecks fresh state.",
                "Retain the complete request for original-operation recovery."]}),
        ))
    })();
    source
        .finish_read(result)
        .map_err(|error| match observed_attempt {
            Some(attempt) => crate::materials::rework::observe_refusal(
                &source.authority,
                source.store.generation_id(),
                &operation_id,
                action,
                &attempt,
                bytes,
                error,
            ),
            None => error,
        })
}

pub fn execute_current_json(
    roots: OpenRequest,
    action: &str,
    bytes: &[u8],
) -> Result<AppOutput, AppError> {
    if action == "save" {
        return execute_save_json(roots, bytes);
    }
    mutation::execute_current_plan(
        roots,
        mutation::CurrentPlanMutationRequestV2::Attempt(decode_current(action, bytes)?),
    )
}

fn decode_current(
    action: &str,
    bytes: &[u8],
) -> Result<keelume_engine::attempt::live::AttemptCurrentRequestV1, AppError> {
    use keelume_engine::attempt::live::{
        AttemptAbortModeV1, AttemptCurrentActionV1, AttemptCurrentRequestV1,
    };
    let expected = match action {
        "start" => AttemptCurrentActionV1::Start,
        "checkpoint" => AttemptCurrentActionV1::Checkpoint,
        "continue" => AttemptCurrentActionV1::Continue,
        "submit" => AttemptCurrentActionV1::Submit,
        "review" => AttemptCurrentActionV1::Review,
        "resume" => AttemptCurrentActionV1::Resume,
        "abort" | "recover" => AttemptCurrentActionV1::Abort,
        _ => {
            return Err(AppError::not_yet_migrated(
                "NG-006",
                "Attempt review/resume",
            ));
        }
    };
    let request = AttemptCurrentRequestV1::from_json(bytes)?;
    let recovery = matches!(&request, AttemptCurrentRequestV1::Abort(abort)
        if abort.mode() == AttemptAbortModeV1::CanonicalOnlyRecovery);
    if request.action() != expected || recovery != (action == "recover") {
        return Err(AppError::cli(
            "invalid_request",
            "Attempt action/mode differs from command",
        ));
    }
    Ok(request)
}

fn continuation_id(value: Option<Value>) -> Result<Option<AttemptId>, AppError> {
    value
        .map(|value| {
            let id = value.as_str().ok_or_else(|| {
                AppError::cli("invalid_request", "continue_from must be an Attempt ID")
            })?;
            AttemptId::new(id).map_err(Into::into)
        })
        .transpose()
}

fn present_value<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Value>, D::Error> {
    let value = Value::deserialize(d)?;
    if value.is_null() {
        return Err(serde::de::Error::custom("source cannot be null"));
    }
    Ok(Some(value))
}

fn validate_recovery_source(version: u64, value: Option<Value>) -> Result<(), AppError> {
    use crate::review_source::{ParticipantSourceClaimV3, ReviewSourceClaimV3};
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ReviewClaim {
        reviewer: Value,
        source: ReviewSourceClaimV3,
    }
    #[derive(Deserialize)]
    #[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
    enum RawSource {
        Participation {
            participants: ParticipantSourceClaimV3,
        },
        Review {
            review: ReviewClaim,
        },
        Continuation,
    }
    match (version, value) {
        (1, None) => Ok(()),
        (3, Some(value)) => {
            let source: RawSource = serde_json::from_value(value)
                .map_err(|error| AppError::cli("invalid_request", error.to_string()))?;
            if let RawSource::Review { review } = source {
                wire::actor(&review.reviewer)?;
            }
            Ok(())
        }
        _ => Err(AppError::cli(
            "invalid_request",
            "schema 3 requires source; schema 1 forbids it",
        )),
    }
}

pub fn save_prepare(roots: OpenRequest, bytes: &[u8]) -> Result<AppOutput, AppError> {
    let super::save::SavePreparation {
        mut source,
        original,
        mut request,
    } = super::save::prepare_template(roots, bytes)?;
    if let Some((proposal, interval)) = original {
        let grant = crate::runtime::observe_save_original(
            &source.store,
            &mut source.view,
            &source.authority,
            &proposal,
            keelume_model::Sha256Digest::new(interval.start_event)?,
            interval.issued_at_ms,
            interval.expires_at_ms,
        )?;
        request["save_authorization"]["schema_version"] = json!(2);
        request["save_authorization"]["original_grant"] = json!(grant);
    }
    source.ensure_current()?;
    Ok(AppOutput::new(
        json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
        "save_input":{"schema_version":1,"request":request,"prohibition_sources":[]},
        "missing_inputs":["save_authorization.original_text","save_authorization.source_locator","save_authorization.issuer_reference",
            "save_authorization.restrictions.original_text","save_authorization.valid_from_ms","save_authorization.expires_at_ms"],
        "write_authorized":false,"publication":"not_attempted","caller_must_retain_complete_original":true}),
    ))
}

fn execute_save_json(
    roots: crate::OpenRequest,
    bytes: &[u8],
) -> Result<crate::AppOutput, AppError> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Input {
        schema_version: u64,
        request: serde_json::Value,
        prohibition_sources: Vec<std::path::PathBuf>,
    }
    let value = keelume_model::canonical::parse_json_strict(bytes)?;
    let input: Input = serde_json::from_value(value)
        .map_err(|e| AppError::cli("invalid_request", e.to_string()))?;
    if input.schema_version != 1 || input.prohibition_sources.iter().any(|p| !p.is_absolute()) {
        return Err(AppError::cli(
            "invalid_request",
            "save observations require version 1 and absolute source paths",
        ));
    }
    let request = keelume_engine::attempt::live::save::request::AttemptSaveRequestV1::from_json(
        &keelume_model::canonicalize_json_value_v1(&input.request)?,
    )?;
    crate::mutation::execute_current_plan_with_save_guards(
        roots,
        crate::mutation::CurrentPlanMutationRequestV2::Attempt(
            keelume_engine::attempt::live::AttemptCurrentRequestV1::Save(request),
        ),
        super::save::SaveGuardSources::new(input.prohibition_sources),
    )
}
