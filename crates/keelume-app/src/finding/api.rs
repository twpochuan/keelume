//! Finding request decoding and application use cases with opaque inputs.
use crate::{AppOutput, OpenRequest, error::AppError, mutation};
use keelume_model::{AttemptId, FindingId};
use serde::Deserialize;
use serde_json::Value;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RetiredReopenRequest {
    #[serde(default, deserialize_with = "present_review_source")]
    review_source: Option<RawReviewSource>,
    schema_version: u64,
    operation_id: String,
    actor: Value,
    expected_root: String,
    confirmation: Option<String>,
    finding_id: String,
    acceptance_ids: Option<Vec<String>>,
    category: Option<String>,
    origin_attempt_id: Option<String>,
    origin_role: Option<String>,
    plan_ref: Option<Value>,
    work_package_spec_ref: Option<Value>,
    summary: Option<String>,
    decision: Option<String>,
    note: Option<String>,
    promotion_plan_ref: Option<Value>,
    corrective_kind: Option<String>,
    corrective_work_package_spec_ref: Option<Value>,
    corrective_plan_ref: Option<Value>,
    proof_kind: Option<String>,
    proof_attempt_id: Option<String>,
    proof_plan_ref: Option<Value>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawReviewSource {
    reviewer: Value,
    source: crate::review_source::ReviewSourceClaimV3,
}
fn present_review_source<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<RawReviewSource>, D::Error> {
    RawReviewSource::deserialize(d).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadRequest {
    schema_version: u64,
    plan_ref: Value,
    basis: Option<String>,
    work_package_id: Option<String>,
    limit: Option<u64>,
    continuation: Option<crate::read_view::current::FindingReadCursor>,
}

#[derive(Clone, Copy, Debug)]
pub enum FindingActionV1 {
    Record,
    Disposition,
    Reopen,
    CloseByHuman,
    ReopenByHuman,
    LinkCorrective,
    Resolve,
    Current,
    History,
    Eligibility,
}

pub struct FindingRequestV1 {
    body: FindingRequestBody,
}
enum FindingRequestBody {
    DeclaredRecord(keelume_engine::finding::live::FindingRecordRequestV1),
    DeclaredChange(keelume_engine::finding::live::FindingChangeRequestV1),
    Retired,
}
impl FindingRequestV1 {
    pub fn from_json_v1(action: FindingActionV1, bytes: &[u8]) -> Result<Self, AppError> {
        match action {
            FindingActionV1::Record => Ok(Self {
                body: FindingRequestBody::DeclaredRecord(
                    keelume_engine::finding::live::FindingRecordRequestV1::from_json(bytes)?,
                ),
            }),
            FindingActionV1::Disposition
            | FindingActionV1::CloseByHuman
            | FindingActionV1::ReopenByHuman
            | FindingActionV1::LinkCorrective
            | FindingActionV1::Resolve => {
                use keelume_engine::finding::live::{
                    FindingChangeActionV1, FindingChangeRequestV1,
                };
                let request = FindingChangeRequestV1::from_json(bytes)?;
                let action_matches = matches!(
                    (action, &request.action),
                    (
                        FindingActionV1::Disposition,
                        FindingChangeActionV1::Invalidate
                    ) | (
                        FindingActionV1::CloseByHuman,
                        FindingChangeActionV1::CloseByHuman
                    ) | (
                        FindingActionV1::ReopenByHuman,
                        FindingChangeActionV1::ReopenByHuman
                    ) | (
                        FindingActionV1::LinkCorrective,
                        FindingChangeActionV1::LinkWorkPackage { .. }
                            | FindingChangeActionV1::LinkPlan { .. }
                    ) | (
                        FindingActionV1::Resolve,
                        FindingChangeActionV1::ResolveAccepted { .. }
                            | FindingChangeActionV1::ResolvePlan { .. }
                    )
                );
                if !action_matches {
                    return Err(AppError::cli(
                        "invalid_request",
                        "Finding request action differs from its public command",
                    ));
                }
                Ok(Self {
                    body: FindingRequestBody::DeclaredChange(request),
                })
            }
            FindingActionV1::Reopen => {
                let raw: RetiredReopenRequest = decode(bytes)?;
                if raw.schema_version != 1 || raw.review_source.is_some() {
                    return Err(AppError::cli(
                        "invalid_request",
                        "Finding review-origin requires schema 3 Record and source; other requests retain schema 1",
                    ));
                }
                Ok(Self {
                    body: FindingRequestBody::Retired,
                })
            }
            FindingActionV1::Current | FindingActionV1::History | FindingActionV1::Eligibility => {
                let raw: ReadRequest = decode(bytes)?;
                crate::wire::require_schema_v1(raw.schema_version)?;
                if raw.basis.is_some() && !matches!(action, FindingActionV1::Current) {
                    return Err(AppError::cli(
                        "invalid_request",
                        "basis is only supported by finding current",
                    ));
                }
                Ok(Self {
                    body: FindingRequestBody::Retired,
                })
            }
        }
    }
}

pub fn execute(roots: OpenRequest, request: FindingRequestV1) -> Result<AppOutput, AppError> {
    match request.body {
        FindingRequestBody::DeclaredRecord(request) => mutation::execute_current_plan(
            roots,
            mutation::CurrentPlanMutationRequestV2::Finding(request),
        ),
        FindingRequestBody::DeclaredChange(request) => mutation::execute_current_plan(
            roots,
            mutation::CurrentPlanMutationRequestV2::FindingChange(request),
        ),
        FindingRequestBody::Retired => Err(AppError::not_yet_migrated("NG-006", "Finding action")),
    }
}

/// Complete declared-reference record through the shared current transaction.
pub fn record_current_json(roots: OpenRequest, bytes: &[u8]) -> Result<AppOutput, AppError> {
    execute(
        roots,
        FindingRequestV1::from_json_v1(FindingActionV1::Record, bytes)?,
    )
}

/// Prepare all existing legal Finding origins against an explicit author subject.
/// Schema 1 retains its exact submitted subject; schema 2 adds Attempt record
/// and exact qualified WorkPackage subjects without changing origin policy.
/// The Finding owner retains role, independence, obligation and category policy.
pub fn record_prepare_json(roots: OpenRequest, bytes: &[u8]) -> Result<AppOutput, AppError> {
    use keelume_engine::finding::live::FindingRecordRequestV1;
    use keelume_model::{DeclaredRef, Sha256Digest, WorkPackageSpecRef};
    use serde_json::json;
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct SubmittedSubject {
        attempt_id: String,
        submission_root: String,
    }
    #[derive(Deserialize)]
    #[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
    enum Subject {
        Submitted {
            attempt_id: String,
            submission_root: String,
        },
        Attempt {
            attempt_id: String,
            record_root: String,
        },
        WorkPackage {
            work_package_spec_ref: Value,
        },
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Input {
        protocol: String,
        schema_version: u64,
        kind: String,
        operation_id: String,
        actor_reference: String,
        subject: Value,
        finding_id: String,
        origin_role: String,
        category: String,
        acceptance_ids: Vec<String>,
        source_reference: String,
        source_excerpt: String,
        source_digest: Value,
        summary: String,
    }
    let value = keelume_model::canonical::parse_json_strict(bytes)?;
    let input: Input = serde_json::from_value(value)
        .map_err(|error| AppError::cli("invalid_request", error.to_string()))?;
    if input.protocol != keelume_model::NG_PROTOCOL
        || !matches!(input.schema_version, 1 | 2)
        || input.kind != "finding_record_preparation"
    {
        return Err(AppError::cli(
            "invalid_request",
            "unsupported Finding Record preparation",
        ));
    }
    let operation_id = Sha256Digest::new(input.operation_id)?;
    let actor = DeclaredRef::new(input.actor_reference)?;
    let subject: Subject = if input.schema_version == 1 {
        let original: SubmittedSubject = serde_json::from_value(input.subject)
            .map_err(|error| AppError::cli("invalid_request", error.to_string()))?;
        Subject::Submitted {
            attempt_id: original.attempt_id,
            submission_root: original.submission_root,
        }
    } else {
        serde_json::from_value(input.subject)
            .map_err(|error| AppError::cli("invalid_request", error.to_string()))?
    };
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
        let (work_package, origin, target) = match subject {
            Subject::Submitted {
                attempt_id,
                submission_root,
            } => {
                let id = AttemptId::new(attempt_id)?;
                let selected = Sha256Digest::new(submission_root)?;
                let attempt = owners.attempt.record(&id).ok_or_else(|| {
                    AppError::cli("unknown_attempt", "Finding origin Attempt is absent")
                })?;
                if attempt.submission_record().map(|row| row.root()) != Some(&selected) {
                    return Err(AppError::cli(
                        "prepare_binding_mismatch",
                        "selected submission is not this Attempt's current submission",
                    ));
                }
                (
                    attempt.work_package_id().clone(),
                    json!({"attempt_id":id,
                    "attempt_record_root":attempt.root(),"binding_root":attempt.binding_root(),
                    "candidate_root":attempt.candidate_root()}),
                    attempt.work_package_spec_ref().clone(),
                )
            }
            Subject::Attempt {
                attempt_id,
                record_root,
            } => {
                let id = AttemptId::new(attempt_id)?;
                let selected = Sha256Digest::new(record_root)?;
                let attempt = owners.attempt.record(&id).ok_or_else(|| {
                    AppError::cli("unknown_attempt", "Finding origin Attempt is absent")
                })?;
                if attempt.root() != &selected {
                    return Err(AppError::cli(
                        "prepare_binding_mismatch",
                        "selected Finding origin record changed; do not rebind the author's judgment",
                    ));
                }
                (
                    attempt.work_package_id().clone(),
                    json!({"attempt_id":id,
                    "attempt_record_root":attempt.root(),"binding_root":attempt.binding_root(),
                    "candidate_root":attempt.candidate_root()}),
                    attempt.work_package_spec_ref().clone(),
                )
            }
            Subject::WorkPackage {
                work_package_spec_ref,
            } => {
                let target = WorkPackageSpecRef::from_json_v1(
                    &keelume_model::canonicalize_json_value_v1(&work_package_spec_ref)?,
                )?;
                (target.work_package_id.clone(), Value::Null, target)
            }
        };
        let qualified = owners
            .work_package
            .qualified_approval(&owners.planning, &work_package)?
            .ok_or_else(|| {
                AppError::cli(
                    "work_package_spec_not_current",
                    "Finding WorkPackage is not qualified",
                )
            })?;
        if qualified.approved_ref() != &target {
            return Err(AppError::cli(
                "prepare_binding_mismatch",
                "selected Finding WorkPackage is not the qualified approval",
            ));
        }
        let original = source
            .view
            .acquire_qualified_work_package_approval_original(&source.store, &qualified)?;
        let request = FindingRecordRequestV1::from_value(json!({
            "protocol":keelume_model::NG_PROTOCOL,"schema_version":2,
            "project_id":qualified.project_id(),"generation_id":key.generation_id,
            "operation_epoch":key.operation_epoch,"operation_id":key.operation_id,
            "actor_reference":actor,"work_package_id":work_package,"finding_id":input.finding_id,
            "expected_planning_root":owners.planning.root(),"expected_work_package_root":owners.work_package.root(),
            "expected_attempt_root":owners.attempt.root(),"expected_finding_root":owners.finding.root(),
            "work_package_qualification_root":qualified.qualification_root(),
            "origin":origin,
            "origin_role":input.origin_role,"category":input.category,"acceptance_ids":input.acceptance_ids,
            "source_reference":input.source_reference,"source_excerpt":input.source_excerpt,
            "source_digest":input.source_digest,"summary":input.summary
        }))?;
        let sequence = source
            .view
            .source
            .cut()
            .last_sequence
            .checked_add(1)
            .ok_or_else(|| AppError::cli("invalid_request", "Finding sequence overflow"))?;
        owners.finding.prepare_record(
            source.view.source.profile(),
            &owners.roots(),
            &request,
            &owners.planning,
            &qualified,
            &original,
            &owners.attempt,
            sequence,
        )?;
        Ok(AppOutput::new(
            json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":input.schema_version,
            "kind":"finding_record_preparation","request":request,
            "write_authorized":false,"publication":"not_attempted",
            "limitations":["The selected subject is not authorization; mutation rechecks its normal writer gates.",
                "Source text and optional digest remain caller declarations, not source authentication.",
                "Preparation does not reserve an operation or exclude in-flight effects. Retain the complete request for recovery."]}),
        ))
    })();
    source.finish_read(result)
}

// New-generation project reading is independent from the retained legacy
// ReadRequest. Required nullable fields stay Value until explicitly decoded.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FindingReadInput {
    protocol: String,
    schema_version: u64,
    kind: String,
    generation_id: String,
    project_id: String,
    selection: FindingReadSelection,
}

#[derive(Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
enum FindingReadSelection {
    List {
        limit: usize,
        continuation: Value,
    },
    Current {
        finding_id: String,
        expected_reading: Value,
        change_intent: Value,
    },
    Change {
        finding_id: String,
        change_record_root: String,
        expected_reading: Value,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FindingReadBinding {
    read_prefix: Value,
    finding_root: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FindingReadCursor {
    schema_version: u64,
    family: String,
    generation_id: String,
    project_id: String,
    read_prefix: Value,
    finding_root: String,
    after_finding_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FindingChangeIntent {
    operation_id: String,
    actor_reference: String,
    action: Value,
    note: String,
    confirmation: Value,
}

/// A held immutable result. It holds one selected owner frame or only this
/// page's summaries, never the owner, Store, workspace authority or live I/O.
pub struct FindingReadingV1 {
    project_id: keelume_model::ProjectId,
    generation_id: keelume_model::GenerationId,
    binding: Value,
    projection: FindingReadProjection,
}

enum FindingReadProjection {
    List {
        rows: Vec<Value>,
        next_cursor: Option<Value>,
        has_more: bool,
    },
    Current {
        originals: keelume_engine::finding::live::FindingReadingOriginalsV1,
        accepted_review_reference: Option<Value>,
        human_subject: Option<Value>,
        change_proposal: Option<Value>,
        proposal_status: Value,
        proof_status: Value,
    },
    Change {
        originals: keelume_engine::finding::live::FindingReadingOriginalsV1,
        change_record_root: keelume_model::Sha256Digest,
    },
}

impl FindingReadingV1 {
    fn output_header(&self) -> Value {
        serde_json::json!({
            "protocol":keelume_model::NG_PROTOCOL,"schema_version":1,"kind":"finding_read",
            "project_id":self.project_id,"generation_id":self.generation_id,
            "reading_binding":self.binding,"write_authorized":false
        })
    }

    pub fn output(&self) -> Result<AppOutput, AppError> {
        use serde_json::json;
        let mut value = self.output_header();
        match &self.projection {
            FindingReadProjection::List {
                rows,
                next_cursor,
                has_more,
            } => {
                value["mode"] = json!("list");
                value["records"] = json!(rows);
                value["next_cursor"] = json!(next_cursor);
                value["has_more"] = json!(has_more);
                value["scope"] = json!("project_retained_findings");
            }
            FindingReadProjection::Current {
                originals,
                accepted_review_reference,
                human_subject,
                change_proposal,
                proposal_status,
                proof_status,
            } => {
                value["mode"] = json!("current");
                value["current_original"] = originals.current_original();
                value["change_index"] = json!(originals.changes().map(|change| json!({
                    "change_record_root":change.root(),"sequence":change.sequence(),
                    "action":change.request().action,
                    "change_request":finding_read_request(&self.project_id, &self.generation_id, json!({
                        "mode":"change","finding_id":originals.origin().id(),
                        "change_record_root":change.root(),"expected_reading":self.binding
                    }))
                })).collect::<Vec<_>>());
                value["accepted_review_reference"] = json!(accepted_review_reference);
                value["human_subject"] = json!(human_subject);
                value["change_proposal"] = json!(change_proposal);
                value["proposal_status"] = proposal_status.clone();
                value["proof_status"] = proof_status.clone();
                value["scope"] = json!("selected_finding_originals_and_decisions");
                value["limitations"] = json!([
                    "A read or proposal is not a decision, receipt, evidence or write permission.",
                    "For an unknown submitted operation use its complete original request with query operation."
                ]);
            }
            FindingReadProjection::Change {
                change_record_root, ..
            } => {
                return self.change_output(change_record_root);
            }
        }
        Ok(AppOutput::new(value))
    }

    /// Read one exact decision from this held Finding. No Store, current owner
    /// or fresh acquisition is consulted; the original reading binding remains.
    pub fn change_output(
        &self,
        change_record_root: &keelume_model::Sha256Digest,
    ) -> Result<AppOutput, AppError> {
        use serde_json::json;
        let originals = match &self.projection {
            FindingReadProjection::Current { originals, .. }
            | FindingReadProjection::Change { originals, .. } => originals,
            FindingReadProjection::List { .. } => {
                return Err(AppError::cli(
                    "invalid_request",
                    "select a Finding before reading its decision originals",
                ));
            }
        };
        let change = originals.change(change_record_root).ok_or_else(|| {
            AppError::cli(
                "finding_original_missing",
                "selected Finding change is absent from this reading",
            )
        })?;
        let mut value = self.output_header();
        value["mode"] = json!("change");
        value["finding_id"] = json!(originals.origin().id());
        value["change"] = serde_json::to_value(change)
            .map_err(|error| AppError::cli("output_encoding", error.to_string()))?;
        value["scope"] = json!("selected_finding_decision_original");
        Ok(AppOutput::new(value))
    }

    /// Failure leaves the held reading intact. A fresh selector never restores
    /// an earlier reading from a digest or caller-chosen evaluation time.
    pub fn refresh(&mut self, roots: OpenRequest, bytes: &[u8]) -> Result<(), AppError> {
        let next = read_current_json(roots, bytes)?;
        *self = next;
        Ok(())
    }
}

fn finding_read_request(
    project: &keelume_model::ProjectId,
    generation: &keelume_model::GenerationId,
    selection: Value,
) -> Value {
    serde_json::json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
        "kind":"finding_read","project_id":project,"generation_id":generation,"selection":selection})
}

/// Acquire once, produce an immutable reading, and final-check both successful
/// and rejected projections. Held output never opens this source again.
fn acquire_finding_read(
    roots: OpenRequest,
    bytes: &[u8],
) -> Result<
    (
        crate::planning::service::CurrentPlanSourceV2,
        Result<FindingReadingV1, AppError>,
    ),
    AppError,
> {
    let value = keelume_model::canonical::parse_json_strict(bytes)?;
    let input: FindingReadInput = serde_json::from_value(value)
        .map_err(|error| AppError::cli("invalid_request", error.to_string()))?;
    if input.protocol != keelume_model::NG_PROTOCOL
        || input.schema_version != 1
        || input.kind != "finding_read"
    {
        return Err(AppError::cli(
            "invalid_request",
            "unsupported Finding reading contract",
        ));
    }
    let project = keelume_model::ProjectId::new(input.project_id)?;
    let generation = keelume_model::GenerationId::new(input.generation_id)?;
    let mut source = crate::planning::service::CurrentPlanSourceV2::acquire_for_read(&roots)?;
    let result = (|| {
        source.check_identity(&generation, &project)?;
        let binding = serde_json::json!({
            "read_prefix":source.view.source.cut(),
            "finding_root":source.view.initialized()?.finding.root()
        });
        let check_binding = |value: &Value, required: bool| -> Result<(), AppError> {
            if value.is_null() && !required {
                return Ok(());
            }
            let decoded: FindingReadBinding = serde_json::from_value(value.clone())
                .map_err(|error| AppError::cli("invalid_request", error.to_string()))?;
            keelume_model::Sha256Digest::new(decoded.finding_root)?;
            if decoded.read_prefix != binding["read_prefix"] || value != &binding {
                return Err(AppError::cli(
                    "read_source_changed",
                    "Finding selector names another reading",
                ));
            }
            Ok(())
        };
        let projection = match input.selection {
            FindingReadSelection::List {
                limit,
                continuation,
            } => {
                let after = if continuation.is_null() {
                    None
                } else {
                    let cursor: FindingReadCursor = serde_json::from_value(continuation)
                        .map_err(|error| AppError::cli("invalid_request", error.to_string()))?;
                    if cursor.schema_version != 1
                        || cursor.family != "finding_read_list"
                        || cursor.project_id != project.as_str()
                        || cursor.generation_id != generation.as_str()
                        || cursor.read_prefix != binding["read_prefix"]
                        || serde_json::json!(cursor.finding_root) != binding["finding_root"]
                    {
                        return Err(AppError::cli(
                            "read_source_changed",
                            "Finding cursor names another reading",
                        ));
                    }
                    Some(FindingId::new(cursor.after_finding_id)?)
                };
                let (page, has_more) = source
                    .view
                    .initialized()?
                    .finding
                    .reading_page(after.as_ref(), limit)?;
                let next_cursor =
                    if has_more {
                        page.last().map(|(id, _)| serde_json::json!({
                        "schema_version":1,"family":"finding_read_list","project_id":project,
                        "generation_id":generation,"read_prefix":binding["read_prefix"],
                        "finding_root":binding["finding_root"],"after_finding_id":id
                    }))
                    } else {
                        None
                    };
                let rows = page.into_iter().map(|(id, mut row)| {
                    row["current_request"] = finding_read_request(&project, &generation, serde_json::json!({
                        "mode":"current","finding_id":id,"expected_reading":binding,"change_intent":null
                    }));
                    row
                }).collect();
                FindingReadProjection::List {
                    rows,
                    next_cursor,
                    has_more,
                }
            }
            FindingReadSelection::Current {
                finding_id,
                expected_reading,
                change_intent,
            } => {
                check_binding(&expected_reading, false)?;
                let id = FindingId::new(finding_id)?;
                let originals = source.view.initialized()?.finding.reading_originals(&id)?;
                let accepted_review_reference = source
                    .view
                    .initialized()?
                    .attempt
                    .current_for_work_package(&originals.origin().request().work_package_id)
                    .and_then(|attempt| {
                        attempt.accepted_review().map(|accepted| serde_json::json!({
                        "attempt_id":attempt.id(),"attempt_record_root":attempt.root(),
                        "review_root":accepted.review().root(),
                        "finding_disposition":accepted.review().finding_dispositions().iter()
                            .find(|row| row.finding_id() == &id)
                    }))
                    });
                let (human_subject, change_proposal, proposal_status, proof_status) =
                    prepare_finding_read_intent(&mut source, &originals, change_intent)?;
                FindingReadProjection::Current {
                    originals,
                    accepted_review_reference,
                    human_subject,
                    change_proposal,
                    proposal_status,
                    proof_status,
                }
            }
            FindingReadSelection::Change {
                finding_id,
                change_record_root,
                expected_reading,
            } => {
                check_binding(&expected_reading, true)?;
                let id = FindingId::new(finding_id)?;
                let originals = source.view.initialized()?.finding.reading_originals(&id)?;
                let root = keelume_model::Sha256Digest::new(change_record_root)?;
                if originals.change(&root).is_none() {
                    return Err(AppError::cli(
                        "finding_original_missing",
                        "selected Finding change is absent",
                    ));
                }
                FindingReadProjection::Change {
                    originals,
                    change_record_root: root,
                }
            }
        };
        Ok(FindingReadingV1 {
            project_id: project,
            generation_id: generation,
            binding,
            projection,
        })
    })();
    Ok((source, result))
}

pub fn read_current_json(roots: OpenRequest, bytes: &[u8]) -> Result<FindingReadingV1, AppError> {
    let (source, result) = acquire_finding_read(roots, bytes)?;
    source.finish_read(result)
}

pub fn query_current_json(roots: OpenRequest, bytes: &[u8]) -> Result<AppOutput, AppError> {
    let (source, result) = acquire_finding_read(roots, bytes)?;
    source.finish_read(result.and_then(|reading| reading.output()))
}

fn prepare_finding_read_intent(
    source: &mut crate::planning::service::CurrentPlanSourceV2,
    originals: &keelume_engine::finding::live::FindingReadingOriginalsV1,
    intent: Value,
) -> Result<(Option<Value>, Option<Value>, Value, Value), AppError> {
    use keelume_engine::finding::live::{FindingChangeActionV1, FindingChangeRequestV1};
    use serde_json::json;
    let not_evaluated = json!({"status":"not_evaluated",
        "reason":"This reading has not evaluated current Resolve eligibility."});
    if intent.is_null() {
        return Ok((None, None, json!({"status":"not_requested"}), not_evaluated));
    }
    let intent: FindingChangeIntent = serde_json::from_value(intent)
        .map_err(|error| AppError::cli("invalid_request", error.to_string()))?;
    let operation = keelume_model::Sha256Digest::new(intent.operation_id)?;
    let actor = keelume_model::DeclaredRef::new(intent.actor_reference)?;
    let note = keelume_model::ValidatedText::new(intent.note)?;
    let action = FindingChangeActionV1::from_value(intent.action)?;
    let is_resolve = matches!(
        action,
        FindingChangeActionV1::ResolveAccepted { .. } | FindingChangeActionV1::ResolvePlan { .. }
    );
    let subject = originals.human_subject(&action)?;
    if subject.is_some() && intent.confirmation.is_null() {
        return Ok((
            subject,
            None,
            json!({"status":"human_confirmation_required"}),
            not_evaluated,
        ));
    }
    let work_package_id = &originals.origin().request().work_package_id;
    // Only actions whose owner contract requires WorkPackage originals pay for them.
    let context = if action.requires_work_package_original() {
        let qualified = {
            let owners = source.view.initialized()?;
            owners
                .work_package
                .qualified_approval(&owners.planning, work_package_id)?
        };
        let Some(qualified) = qualified else {
            return Ok((
                subject,
                None,
                json!({"status":"unavailable","reason":"work_package_spec_not_current"}),
                if is_resolve {
                    json!({"status":"unavailable","reason":"WorkPackage is not currently qualified."})
                } else {
                    not_evaluated
                },
            ));
        };
        let original = source
            .view
            .acquire_qualified_work_package_approval_original(&source.store, &qualified)?;
        Some((qualified, original))
    } else {
        None
    };
    let owners = source.view.initialized()?;
    let request = FindingChangeRequestV1::from_value(json!({
        "protocol":keelume_model::NG_PROTOCOL,"schema_version":2,
        "project_id":originals.origin().request().project_id,
        "generation_id":originals.origin().request().generation_id,
        "operation_id":operation,"operation_epoch":owners.bootstrap.operation_epoch(),
        "actor_reference":actor,"work_package_id":work_package_id,"finding_id":originals.origin().id(),
        "expected_planning_root":owners.planning.root(),"expected_work_package_root":owners.work_package.root(),
        "expected_attempt_root":owners.attempt.root(),"expected_finding_root":owners.finding.root(),
        "expected_record_root":originals.version_root(),
        "work_package_qualification_root":context.as_ref().map(|(q, _)| q.qualification_root()),
        "action":action,"note":note,"confirmation":intent.confirmation
    }))?;
    let sequence = source
        .view
        .source
        .cut()
        .last_sequence
        .checked_add(1)
        .ok_or_else(|| AppError::cli("invalid_request", "Finding sequence overflow"))?;
    let prepared = owners.finding.prepare_change(
        source.view.source.profile(),
        &owners.roots(),
        &request,
        &owners.planning,
        &owners.work_package,
        context.as_ref().map(|(q, _)| q),
        context.as_ref().map(|(_, original)| original),
        &owners.attempt,
        sequence,
    );
    match prepared {
        Ok(_) => {
            let proof_status = if is_resolve {
                json!({"status":"available","reason":"Same-cut Finding owner accepted this exact Resolve proposal."})
            } else {
                not_evaluated
            };
            Ok((
                subject,
                Some(
                    serde_json::to_value(request)
                        .map_err(|error| AppError::cli("output_encoding", error.to_string()))?,
                ),
                json!({"status":"prepared"}),
                proof_status,
            ))
        }
        Err(error) => {
            let error = AppError::from(error);
            Ok((
                subject,
                None,
                json!({"status":"unavailable","reason":error.code(),"detail":error.detail()}),
                if is_resolve {
                    json!({"status":"unavailable","reason":error.code(),"detail":error.detail()})
                } else {
                    not_evaluated
                },
            ))
        }
    }
}

fn decode<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, AppError> {
    serde_json::from_slice(bytes)
        .map_err(|error| AppError::cli("invalid_request", error.to_string()))
}
