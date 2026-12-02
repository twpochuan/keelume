use keelume_model::canonical::CanonicalPayload;
use keelume_model::event::StoredEvent;
use keelume_model::{
    AcceptanceId, ActorRef, Attempt, AttemptId, FindingCategory, FindingId, FindingSeverity,
    FindingState, ObjectRef, PlanRef, ProjectId, Sha256Digest, ValidatedText, WorkPackageSpecRef,
    canonicalize_json_value_v1,
};
use serde::Deserialize;
use serde_json::Value;

use super::{
    FindingAttemptBaselineV1, FindingAttemptReadinessV1, FindingCommandEnvelopeV1,
    FindingCommandV1, FindingCorrectionModeV1, FindingCorrectiveTargetV1,
    FindingDispositionDraftV1, FindingErrorV1, FindingHumanConfirmationV1, FindingImpactV1,
    FindingMutationBasisV1, FindingMutationQuoteV1, FindingOriginRoleV1, FindingRecordDraftV1,
    FindingRecordV1, FindingResolutionProofV1, roots,
};

pub(crate) const ACTIONS: [&str; 7] = [
    "finding.record.v1",
    "finding.defer.v1",
    "finding.promote.v1",
    "finding.invalidate.v1",
    "finding.reopen.v1",
    "finding.link-corrective.v1",
    "finding.resolve.v1",
];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDraft {
    #[serde(default, deserialize_with = "present_workset_policy")]
    review_origin: Option<Value>,
    acceptance_ids: Vec<String>,
    category: String,
    finding_id: String,
    origin_attempt_id: Value,
    plan_ref: Value,
    summary: String,
    work_package_spec_ref: Value,
}

#[derive(Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case", deny_unknown_fields)]
enum RawDecision {
    Defer { note: String },
    Promote { note: String, plan_ref: Value },
    Invalidate { note: String },
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum RawTarget {
    WorkPackageSpec {
        approved_work_package_spec_ref: Value,
    },
    Plan {
        approved_plan_ref: Value,
    },
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum RawProof {
    AcceptedAttempt { attempt_id: String },
    ApprovedPlan { plan_ref: Value },
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum RawCommand {
    Record {
        draft: Box<RawDraft>,
        origin_role: String,
    },
    Disposition {
        finding_id: String,
        decision: RawDecision,
    },
    Reopen {
        finding_id: String,
        note: String,
    },
    LinkCorrective {
        finding_id: String,
        target: RawTarget,
    },
    Resolve {
        finding_id: String,
        proof: RawProof,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawBasis {
    active_root: String,
    attempt_state_root: Value,
    finding_record_root: Value,
    origin_attempt_baseline: Value,
    plan_ref: Value,
    project_id: String,
    work_package_spec_ref: Value,
    work_package_spec_state_root: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAttemptBaseline {
    attempt_id: String,
    attempt_state: String,
    attempt_record_root: String,
    fixed_diff_root: Value,
    historical_fixed_diff_count: u64,
    lifecycle_count: u64,
    review_count: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawReadiness {
    attempt_id: String,
    project_id: String,
    plan_ref: Value,
    work_package_spec_ref: Value,
    work_package_spec_readiness_root: String,
    workspace_receipt_root: String,
    fixed_diff_root: String,
    pass_review_root: String,
    accepted_record_root: String,
    readiness_root: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawQuote {
    schema_version: u64,
    actor: Value,
    affected_attempt_ids: Vec<String>,
    basis: RawBasis,
    command: RawCommand,
    command_root: String,
    expected_finding_state_root: String,
    finding_id: String,
    resolution_readiness: Value,
    quote_root: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfirmation {
    schema_version: u64,
    actor: Value,
    mutation_quote_root: String,
    statement: String,
    confirmation_root: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawEnvelope {
    schema_version: u64,
    operation_id: String,
    mutation_quote: RawQuote,
    confirmation: Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRecord {
    #[serde(default, deserialize_with = "present_workset_policy")]
    review_origin: Option<Value>,
    schema_version: u64,
    acceptance_ids: Vec<String>,
    category: String,
    correction_mode: String,
    corrective_plan_ref: Value,
    corrective_work_package_spec_ref: Value,
    disposition_note: Value,
    finding_id: String,
    impact: String,
    opened_by: Value,
    origin_attempt_id: Value,
    origin_role: String,
    plan_ref: Value,
    promotion_plan_ref: Value,
    resolution_attempt_id: Value,
    resolution_readiness_root: Value,
    severity: String,
    state: String,
    summary: String,
    work_package_spec_ref: Value,
    record_root: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPayload {
    schema_version: u64,
    request: RawEnvelope,
    request_digest: String,
    previous_record_root: Value,
    record: RawRecord,
    resulting_state_root: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAttemptAnchorPayload {
    #[serde(
        default,
        rename = "command_intent_digest",
        deserialize_with = "present_workset_policy"
    )]
    _command_intent_digest: Option<Value>,
    #[serde(
        default,
        rename = "recovery",
        deserialize_with = "present_workset_policy"
    )]
    _recovery: Option<Value>,
    schema_version: u64,
    action: String,
    #[serde(rename = "request_digest")]
    _request_digest: String,
    #[serde(rename = "expected_state_root")]
    _expected_state_root: String,
    resulting_state_root: String,
    record: RawAttemptAnchorRecord,
    #[serde(rename = "start_quote")]
    _start_quote: Value,
    #[serde(rename = "capsule_authorization")]
    _capsule_authorization: Value,
    #[serde(rename = "confirmation")]
    _confirmation: Value,
    #[serde(rename = "checkpoint")]
    _checkpoint: Value,
    #[serde(rename = "fixed_diff")]
    _fixed_diff: Value,
    #[serde(rename = "review")]
    _review: Value,
    #[serde(rename = "lifecycle")]
    _lifecycle: Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAttemptAnchorRecord {
    // This source has already passed Attempt's continuation/root policy.
    // Finding projects progress and identity, never reinterprets the lineage.
    #[serde(
        default,
        rename = "continue_from",
        deserialize_with = "present_workset_policy"
    )]
    _continue_from: Option<Value>,
    #[serde(
        default,
        rename = "participant_basis",
        deserialize_with = "present_workset_policy"
    )]
    _participant_basis: Option<Value>,
    #[serde(
        default,
        rename = "effective_binding",
        deserialize_with = "present_workset_policy"
    )]
    _effective_binding: Option<Value>,
    // This is a projection of the same source already checked by Attempt.
    // Attempt owns nested policy/version/root validation; do not replay it here.
    #[serde(
        default,
        rename = "workset_policy",
        deserialize_with = "present_workset_policy"
    )]
    _workset_policy: Option<Value>,
    attempt: Value,
    #[serde(rename = "implementer")]
    _implementer: Value,
    #[serde(rename = "plan_provenance_root")]
    _plan_provenance_root: String,
    #[serde(rename = "work_package_spec_readiness_root")]
    _work_package_spec_readiness_root: String,
    #[serde(rename = "start_quote_root")]
    _start_quote_root: String,
    #[serde(rename = "capsule_authorization_root")]
    _capsule_authorization_root: String,
    #[serde(rename = "confirmation_root")]
    _confirmation_root: String,
    #[serde(rename = "workspace_receipt")]
    _workspace_receipt: Value,
    #[serde(rename = "workspace_receipt_root")]
    _workspace_receipt_root: String,
    #[serde(rename = "baseline_inventory")]
    _baseline_inventory: Value,
    #[serde(rename = "baseline_inventory_root")]
    _baseline_inventory_root: String,
    #[serde(rename = "checkpoint_receipts")]
    _checkpoint_receipts: Vec<Value>,
    #[serde(rename = "checkpoint_roots")]
    _checkpoint_roots: Vec<String>,
    #[serde(rename = "fixed_diff")]
    _fixed_diff: Value,
    fixed_diff_root: Value,
    historical_fixed_diff_roots: Vec<String>,
    review_receipts: Vec<Value>,
    #[serde(rename = "review_roots")]
    _review_roots: Vec<String>,
    lifecycle_receipts: Vec<Value>,
    #[serde(rename = "lifecycle_roots")]
    _lifecycle_roots: Vec<String>,
    record_root: String,
}

fn present_workset_policy<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Value>, D::Error> {
    let value = Value::deserialize(deserializer)?;
    if value.is_null() {
        return Err(serde::de::Error::custom(
            "workset_policy must be omitted or present",
        ));
    }
    Ok(Some(value))
}

pub(crate) struct AttemptReplayAnchor {
    pub expected_state_root: Sha256Digest,
    pub state_root: Sha256Digest,
    pub baseline: FindingAttemptBaselineV1,
    pub identity: super::FindingAttemptIdentityFactV1,
    pub progress_delta: super::FindingAttemptProgressFactV1,
}

pub(crate) struct DecodedPayload {
    pub request: FindingCommandEnvelopeV1,
    pub request_digest: Sha256Digest,
    pub previous_record_root: Option<Sha256Digest>,
    pub record: FindingRecordV1,
    pub resulting_state_root: Sha256Digest,
}

pub(crate) fn is_finding_action(action: &str) -> bool {
    ACTIONS.contains(&action)
}

pub(crate) fn decode_envelope(bytes: &[u8]) -> Result<FindingCommandEnvelopeV1, FindingErrorV1> {
    convert_envelope(decode(bytes)?)
}

pub(crate) fn encode_envelope(
    envelope: &FindingCommandEnvelopeV1,
) -> Result<Vec<u8>, FindingErrorV1> {
    roots::verify_quote(&envelope.mutation_quote)?;
    if envelope.schema_version != envelope.mutation_quote.command().request_schema_version() {
        return Err(FindingErrorV1::canonicalization());
    }
    roots::canonical_bytes(envelope)
}

pub(crate) fn encode_payload(
    request: &FindingCommandEnvelopeV1,
    request_digest: &Sha256Digest,
    previous_record_root: Option<&Sha256Digest>,
    record: &FindingRecordV1,
    resulting_state_root: &Sha256Digest,
) -> Result<CanonicalPayload, FindingErrorV1> {
    roots::verify_record(record)?;
    let bytes = roots::canonical_bytes(&serde_json::json!({
        "schema_version": record.schema_version(), "request": request, "request_digest": request_digest,
        "previous_record_root": previous_record_root, "record": record,
        "resulting_state_root": resulting_state_root,
    }))?;
    CanonicalPayload::new(bytes).map_err(|_| FindingErrorV1::canonicalization())
}

pub(crate) fn decode_payload(bytes: &[u8]) -> Result<DecodedPayload, FindingErrorV1> {
    let raw: RawPayload = decode(bytes)?;
    if !matches!(raw.schema_version, 1 | 3) || raw.schema_version != raw.record.schema_version {
        return Err(FindingErrorV1::canonicalization());
    }
    let request = convert_envelope(raw.request)?;
    let record = convert_record(raw.record)?;
    roots::verify_quote(&request.mutation_quote)?;
    roots::verify_record(&record)?;
    Ok(DecodedPayload {
        request,
        request_digest: digest(raw.request_digest)?,
        previous_record_root: optional_digest(raw.previous_record_root)?,
        record,
        resulting_state_root: digest(raw.resulting_state_root)?,
    })
}

pub(crate) fn decode_attempt_replay_anchor(
    event: &StoredEvent,
) -> Result<AttemptReplayAnchor, FindingErrorV1> {
    let raw: RawAttemptAnchorPayload = decode(event.payload.as_bytes())?;
    if raw.action != event.action.as_str()
        || !crate::attempt::replay::AttemptReplayV1::supports_payload_schema(
            &raw.action,
            raw.schema_version,
        )
    {
        return Err(FindingErrorV1::canonicalization());
    }
    let attempt = model(raw.record.attempt, Attempt::from_json_v1)?;
    if event.subjects
        != vec![ObjectRef::Attempt {
            attempt_id: attempt.id.clone(),
        }]
        || !event.artifacts.is_empty()
    {
        return Err(FindingErrorV1::canonicalization());
    }
    let baseline = FindingAttemptBaselineV1 {
        attempt_id: attempt.id.clone(),
        attempt_state: attempt.state,
        attempt_record_root: digest(raw.record.record_root)?,
        fixed_diff_root: optional_digest(raw.record.fixed_diff_root)?,
        historical_fixed_diff_count: u64::try_from(raw.record.historical_fixed_diff_roots.len())
            .map_err(|_| FindingErrorV1::canonicalization())?,
        lifecycle_count: u64::try_from(raw.record.lifecycle_receipts.len())
            .map_err(|_| FindingErrorV1::canonicalization())?,
        review_count: u64::try_from(raw.record.review_receipts.len())
            .map_err(|_| FindingErrorV1::canonicalization())?,
    };
    let progress_delta = attempt_progress_delta(
        event,
        &baseline,
        &raw._fixed_diff,
        &raw._review,
        &raw._lifecycle,
    )?;
    Ok(AttemptReplayAnchor {
        expected_state_root: digest(raw._expected_state_root)?,
        state_root: digest(raw.resulting_state_root)?,
        baseline,
        identity: super::FindingAttemptIdentityFactV1 {
            participant_basis: raw
                .record
                ._participant_basis
                .map(crate::identity::ParticipantBasisV3::from_json)
                .transpose()
                .map_err(|_| FindingErrorV1::canonicalization())?,
            attempt_id: attempt.id,
            project_id: attempt.project_id,
            plan_ref: attempt.plan,
            work_package_spec_ref: attempt.work_package_spec,
            implementer: model(raw.record._implementer, ActorRef::from_json_v1)?,
        },
        progress_delta,
    })
}

/// Projection only, after the complete source passed Attempt's own reducer.
fn attempt_progress_delta(
    event: &StoredEvent,
    baseline: &FindingAttemptBaselineV1,
    fixed: &Value,
    review: &Value,
    lifecycle: &Value,
) -> Result<super::FindingAttemptProgressFactV1, FindingErrorV1> {
    let mut delta = super::FindingAttemptProgressFactV1::default();
    match event.action.as_str() {
        "keelume.attempt.submit" => {
            let root = projected_digest(fixed, "root")?;
            if baseline.fixed_diff_root().as_ref() != Some(&root)
                || baseline.historical_fixed_diff_count() == 0
            {
                return Err(FindingErrorV1::canonicalization());
            }
            delta.last_submit = Some(super::FindingAttemptSubmitFactV1 {
                sequence: event.sequence,
                ordinal: baseline.historical_fixed_diff_count(),
                root,
            });
        }
        "keelume.attempt.review" => {
            let verdict = match review.get("verdict").and_then(Value::as_str) {
                Some("pass") => keelume_model::ReviewVerdict::Pass,
                Some("changes_requested") => keelume_model::ReviewVerdict::ChangesRequested,
                _ => return Err(FindingErrorV1::canonicalization()),
            };
            let ordinal = review
                .get("sequence")
                .and_then(Value::as_u64)
                .ok_or_else(FindingErrorV1::canonicalization)?;
            let fixed_diff_root = projected_digest(review, "fixed_diff_root")?;
            if ordinal != baseline.review_count()
                || baseline.fixed_diff_root().as_ref() != Some(&fixed_diff_root)
            {
                return Err(FindingErrorV1::canonicalization());
            }
            let fact = super::FindingAttemptReviewFactV1 {
                sequence: event.sequence,
                ordinal,
                verdict,
                fixed_diff_root,
                root: projected_digest(review, "root")?,
            };
            if verdict == keelume_model::ReviewVerdict::ChangesRequested {
                delta.last_changes_requested = Some(fact.clone());
            }
            delta.last_review = Some(fact);
        }
        "keelume.attempt.resume" | "keelume.attempt.abort" | "keelume.attempt.recover" => {
            // Rebind is not lifecycle progress. The complete source was
            // already validated by Attempt; an exit carries its real Abort.
            if event.action.as_str() == "keelume.attempt.recover" && lifecycle.is_null() {
                return Ok(delta);
            }
            let expected = if event.action.as_str() == "keelume.attempt.resume" {
                "resume"
            } else {
                "abort"
            };
            if lifecycle.get("action").and_then(Value::as_str) != Some(expected)
                || baseline.lifecycle_count() == 0
            {
                return Err(FindingErrorV1::canonicalization());
            }
            // Validate the shared decoder's digest without retaining an unused copy.
            projected_digest(lifecycle, "root")?;
            let fact = super::FindingAttemptLifecycleFactV1 {
                sequence: event.sequence,
                ordinal: baseline.lifecycle_count(),
            };
            if expected == "resume" {
                delta.last_resume = Some(fact);
            } else {
                delta.last_abort = Some(fact);
            }
        }
        "keelume.attempt.start" | "keelume.attempt.checkpoint" => {}
        _ => return Err(FindingErrorV1::canonicalization()),
    }
    Ok(delta)
}

fn projected_digest(value: &Value, key: &str) -> Result<Sha256Digest, FindingErrorV1> {
    digest(
        value
            .get(key)
            .and_then(Value::as_str)
            .ok_or_else(FindingErrorV1::canonicalization)?
            .to_owned(),
    )
}

pub(crate) fn prior_operation<'a>(
    events: &'a [StoredEvent],
    operation_id: &Sha256Digest,
) -> Option<&'a keelume_model::event::StoredEvent> {
    events
        .iter()
        .find(|event| &event.operation_id == operation_id)
}

fn decode<T: for<'de> Deserialize<'de>>(bytes: &[u8]) -> Result<T, FindingErrorV1> {
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    let value =
        T::deserialize(&mut deserializer).map_err(|_| FindingErrorV1::canonicalization())?;
    deserializer
        .end()
        .map_err(|_| FindingErrorV1::canonicalization())?;
    Ok(value)
}

fn model<T>(
    value: Value,
    decoder: impl FnOnce(&[u8]) -> Result<T, keelume_model::ModelError>,
) -> Result<T, FindingErrorV1> {
    let bytes =
        canonicalize_json_value_v1(&value).map_err(|_| FindingErrorV1::canonicalization())?;
    decoder(&bytes).map_err(|_| FindingErrorV1::canonicalization())
}
fn optional_model<T>(
    value: Value,
    decoder: impl FnOnce(&[u8]) -> Result<T, keelume_model::ModelError>,
) -> Result<Option<T>, FindingErrorV1> {
    if value.is_null() {
        Ok(None)
    } else {
        model(value, decoder).map(Some)
    }
}
fn digest(value: String) -> Result<Sha256Digest, FindingErrorV1> {
    Sha256Digest::new(value).map_err(|_| FindingErrorV1::canonicalization())
}
fn optional_digest(value: Value) -> Result<Option<Sha256Digest>, FindingErrorV1> {
    if value.is_null() {
        Ok(None)
    } else {
        value
            .as_str()
            .ok_or_else(FindingErrorV1::canonicalization)
            .and_then(|value| digest(value.to_owned()).map(Some))
    }
}
fn optional_id<T>(
    value: Value,
    constructor: impl FnOnce(String) -> Result<T, keelume_model::ModelError>,
) -> Result<Option<T>, FindingErrorV1> {
    if value.is_null() {
        Ok(None)
    } else {
        value
            .as_str()
            .ok_or_else(FindingErrorV1::canonicalization)
            .and_then(|value| {
                constructor(value.to_owned())
                    .map(Some)
                    .map_err(|_| FindingErrorV1::canonicalization())
            })
    }
}
fn optional_text(value: Value) -> Result<Option<ValidatedText>, FindingErrorV1> {
    optional_id(value, ValidatedText::new)
}

fn category(value: &str) -> Result<FindingCategory, FindingErrorV1> {
    match value {
        "current_ac_blocker" => Ok(FindingCategory::CurrentAcBlocker),
        "safety_or_integrity" => Ok(FindingCategory::SafetyOrIntegrity),
        "plan_error" => Ok(FindingCategory::PlanError),
        "new_requirement" => Ok(FindingCategory::NewRequirement),
        "edge_case" => Ok(FindingCategory::EdgeCase),
        "optimization" => Ok(FindingCategory::Optimization),
        _ => Err(FindingErrorV1::canonicalization()),
    }
}
fn severity(value: &str) -> Result<FindingSeverity, FindingErrorV1> {
    match value {
        "minor" => Ok(FindingSeverity::Minor),
        "major" => Ok(FindingSeverity::Major),
        "blocking" => Ok(FindingSeverity::Blocking),
        _ => Err(FindingErrorV1::canonicalization()),
    }
}
fn state(value: &str) -> Result<FindingState, FindingErrorV1> {
    match value {
        "open" => Ok(FindingState::Open),
        "deferred" => Ok(FindingState::Deferred),
        "resolved" => Ok(FindingState::Resolved),
        "invalidated" => Ok(FindingState::Invalidated),
        "promoted" => Ok(FindingState::Promoted),
        _ => Err(FindingErrorV1::canonicalization()),
    }
}
fn attempt_state(value: &str) -> Result<keelume_model::AttemptState, FindingErrorV1> {
    match value {
        "in_progress" => Ok(keelume_model::AttemptState::InProgress),
        "review_pending" => Ok(keelume_model::AttemptState::ReviewPending),
        "changes_requested" => Ok(keelume_model::AttemptState::ChangesRequested),
        "accepted" => Ok(keelume_model::AttemptState::Accepted),
        "aborted" => Ok(keelume_model::AttemptState::Aborted),
        _ => Err(FindingErrorV1::canonicalization()),
    }
}
fn role(value: &str) -> Result<FindingOriginRoleV1, FindingErrorV1> {
    match value {
        "implementer" => Ok(FindingOriginRoleV1::Implementer),
        "reviewer" => Ok(FindingOriginRoleV1::Reviewer),
        "human" => Ok(FindingOriginRoleV1::Human),
        _ => Err(FindingErrorV1::canonicalization()),
    }
}
fn impact(value: &str) -> Result<FindingImpactV1, FindingErrorV1> {
    match value {
        "none" => Ok(FindingImpactV1::None),
        "work_package" => Ok(FindingImpactV1::WorkPackage),
        "plan" => Ok(FindingImpactV1::Plan),
        _ => Err(FindingErrorV1::canonicalization()),
    }
}
fn correction(value: &str) -> Result<FindingCorrectionModeV1, FindingErrorV1> {
    match value {
        "none" => Ok(FindingCorrectionModeV1::None),
        "current_attempt" => Ok(FindingCorrectionModeV1::CurrentAttempt),
        "new_work_package_revision" => Ok(FindingCorrectionModeV1::NewWorkPackageRevision),
        "plan_revision" => Ok(FindingCorrectionModeV1::PlanRevision),
        _ => Err(FindingErrorV1::canonicalization()),
    }
}

pub(super) fn decode_review_draft(
    value: serde_json::Value,
) -> Result<FindingRecordDraftV1, FindingErrorV1> {
    let draft = convert_draft(
        serde_json::from_value(value).map_err(|_| FindingErrorV1::canonicalization())?,
    )?;
    if draft.review_origin.is_some() {
        return Err(FindingErrorV1::canonicalization());
    }
    Ok(draft)
}

fn convert_draft(raw: RawDraft) -> Result<FindingRecordDraftV1, FindingErrorV1> {
    Ok(FindingRecordDraftV1 {
        review_origin: raw
            .review_origin
            .map(super::FindingReviewOriginV3::from_json)
            .transpose()?,
        acceptance_ids: raw
            .acceptance_ids
            .into_iter()
            .map(AcceptanceId::new)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| FindingErrorV1::canonicalization())?,
        category: category(&raw.category)?,
        finding_id: FindingId::new(raw.finding_id)
            .map_err(|_| FindingErrorV1::canonicalization())?,
        origin_attempt_id: optional_id(raw.origin_attempt_id, AttemptId::new)?,
        plan_ref: model(raw.plan_ref, PlanRef::from_json_v1)?,
        summary: ValidatedText::new(raw.summary).map_err(|_| FindingErrorV1::canonicalization())?,
        work_package_spec_ref: model(raw.work_package_spec_ref, WorkPackageSpecRef::from_json_v1)?,
    })
}

fn convert_command(raw: RawCommand) -> Result<FindingCommandV1, FindingErrorV1> {
    Ok(match raw {
        RawCommand::Record { draft, origin_role } => FindingCommandV1::Record {
            draft: convert_draft(*draft)?,
            origin_role: role(&origin_role)?,
        },
        RawCommand::Disposition {
            finding_id,
            decision,
        } => FindingCommandV1::Disposition {
            finding_id: FindingId::new(finding_id)
                .map_err(|_| FindingErrorV1::canonicalization())?,
            decision: match decision {
                RawDecision::Defer { note } => FindingDispositionDraftV1::Defer {
                    note: ValidatedText::new(note)
                        .map_err(|_| FindingErrorV1::canonicalization())?,
                },
                RawDecision::Promote { note, plan_ref } => FindingDispositionDraftV1::Promote {
                    note: ValidatedText::new(note)
                        .map_err(|_| FindingErrorV1::canonicalization())?,
                    plan_ref: model(plan_ref, PlanRef::from_json_v1)?,
                },
                RawDecision::Invalidate { note } => FindingDispositionDraftV1::Invalidate {
                    note: ValidatedText::new(note)
                        .map_err(|_| FindingErrorV1::canonicalization())?,
                },
            },
        },
        RawCommand::Reopen { finding_id, note } => FindingCommandV1::Reopen {
            finding_id: FindingId::new(finding_id)
                .map_err(|_| FindingErrorV1::canonicalization())?,
            note: ValidatedText::new(note).map_err(|_| FindingErrorV1::canonicalization())?,
        },
        RawCommand::LinkCorrective { finding_id, target } => FindingCommandV1::LinkCorrective {
            finding_id: FindingId::new(finding_id)
                .map_err(|_| FindingErrorV1::canonicalization())?,
            target: match target {
                RawTarget::WorkPackageSpec {
                    approved_work_package_spec_ref,
                } => FindingCorrectiveTargetV1::WorkPackageSpec {
                    approved_work_package_spec_ref: model(
                        approved_work_package_spec_ref,
                        WorkPackageSpecRef::from_json_v1,
                    )?,
                },
                RawTarget::Plan { approved_plan_ref } => FindingCorrectiveTargetV1::Plan {
                    approved_plan_ref: model(approved_plan_ref, PlanRef::from_json_v1)?,
                },
            },
        },
        RawCommand::Resolve { finding_id, proof } => FindingCommandV1::Resolve {
            finding_id: FindingId::new(finding_id)
                .map_err(|_| FindingErrorV1::canonicalization())?,
            proof: match proof {
                RawProof::AcceptedAttempt { attempt_id } => {
                    FindingResolutionProofV1::AcceptedAttempt {
                        attempt_id: AttemptId::new(attempt_id)
                            .map_err(|_| FindingErrorV1::canonicalization())?,
                    }
                }
                RawProof::ApprovedPlan { plan_ref } => FindingResolutionProofV1::ApprovedPlan {
                    plan_ref: model(plan_ref, PlanRef::from_json_v1)?,
                },
            },
        },
    })
}

fn convert_readiness(raw: RawReadiness) -> Result<FindingAttemptReadinessV1, FindingErrorV1> {
    let readiness = FindingAttemptReadinessV1 {
        attempt_id: AttemptId::new(raw.attempt_id)
            .map_err(|_| FindingErrorV1::canonicalization())?,
        project_id: ProjectId::new(raw.project_id)
            .map_err(|_| FindingErrorV1::canonicalization())?,
        plan_ref: model(raw.plan_ref, PlanRef::from_json_v1)?,
        work_package_spec_ref: model(raw.work_package_spec_ref, WorkPackageSpecRef::from_json_v1)?,
        work_package_spec_readiness_root: digest(raw.work_package_spec_readiness_root)?,
        workspace_receipt_root: digest(raw.workspace_receipt_root)?,
        fixed_diff_root: digest(raw.fixed_diff_root)?,
        pass_review_root: digest(raw.pass_review_root)?,
        accepted_record_root: digest(raw.accepted_record_root)?,
        readiness_root: digest(raw.readiness_root)?,
    };
    if roots::readiness_root(&readiness)? != *readiness.readiness_root() {
        return Err(FindingErrorV1::canonicalization());
    }
    Ok(readiness)
}

fn convert_baseline(raw: RawAttemptBaseline) -> Result<FindingAttemptBaselineV1, FindingErrorV1> {
    Ok(FindingAttemptBaselineV1 {
        attempt_id: AttemptId::new(raw.attempt_id)
            .map_err(|_| FindingErrorV1::canonicalization())?,
        attempt_state: attempt_state(&raw.attempt_state)?,
        attempt_record_root: digest(raw.attempt_record_root)?,
        fixed_diff_root: optional_digest(raw.fixed_diff_root)?,
        historical_fixed_diff_count: raw.historical_fixed_diff_count,
        lifecycle_count: raw.lifecycle_count,
        review_count: raw.review_count,
    })
}

fn convert_quote(raw: RawQuote) -> Result<FindingMutationQuoteV1, FindingErrorV1> {
    if !matches!(raw.schema_version, 1 | 2) {
        return Err(FindingErrorV1::canonicalization());
    }
    let quote = FindingMutationQuoteV1 {
        schema_version: raw.schema_version,
        actor: model(raw.actor, ActorRef::from_json_v1)?,
        affected_attempt_ids: raw
            .affected_attempt_ids
            .into_iter()
            .map(AttemptId::new)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| FindingErrorV1::canonicalization())?,
        basis: FindingMutationBasisV1 {
            active_root: digest(raw.basis.active_root)?,
            attempt_state_root: optional_digest(raw.basis.attempt_state_root)?,
            finding_record_root: optional_digest(raw.basis.finding_record_root)?,
            origin_attempt_baseline: if raw.basis.origin_attempt_baseline.is_null() {
                None
            } else {
                Some(convert_baseline(
                    serde_json::from_value(raw.basis.origin_attempt_baseline)
                        .map_err(|_| FindingErrorV1::canonicalization())?,
                )?)
            },
            plan_ref: model(raw.basis.plan_ref, PlanRef::from_json_v1)?,
            project_id: ProjectId::new(raw.basis.project_id)
                .map_err(|_| FindingErrorV1::canonicalization())?,
            work_package_spec_ref: model(
                raw.basis.work_package_spec_ref,
                WorkPackageSpecRef::from_json_v1,
            )?,
            work_package_spec_state_root: digest(raw.basis.work_package_spec_state_root)?,
        },
        command: convert_command(raw.command)?,
        command_root: digest(raw.command_root)?,
        expected_finding_state_root: digest(raw.expected_finding_state_root)?,
        finding_id: FindingId::new(raw.finding_id)
            .map_err(|_| FindingErrorV1::canonicalization())?,
        resolution_readiness: if raw.resolution_readiness.is_null() {
            None
        } else {
            Some(convert_readiness(
                serde_json::from_value(raw.resolution_readiness)
                    .map_err(|_| FindingErrorV1::canonicalization())?,
            )?)
        },
        quote_root: digest(raw.quote_root)?,
    };
    roots::verify_quote(&quote)?;
    Ok(quote)
}

fn convert_confirmation(
    raw: RawConfirmation,
) -> Result<FindingHumanConfirmationV1, FindingErrorV1> {
    if raw.schema_version != 1 {
        return Err(FindingErrorV1::canonicalization());
    }
    let confirmation = FindingHumanConfirmationV1 {
        schema_version: 1,
        actor: model(raw.actor, ActorRef::from_json_v1)?,
        mutation_quote_root: digest(raw.mutation_quote_root)?,
        statement: ValidatedText::new(raw.statement)
            .map_err(|_| FindingErrorV1::canonicalization())?,
        confirmation_root: digest(raw.confirmation_root)?,
    };
    if roots::confirmation_root(&confirmation)? != *confirmation.confirmation_root() {
        return Err(FindingErrorV1::canonicalization());
    }
    Ok(confirmation)
}

fn convert_envelope(raw: RawEnvelope) -> Result<FindingCommandEnvelopeV1, FindingErrorV1> {
    if !matches!(raw.schema_version, 1 | 3) {
        return Err(FindingErrorV1::canonicalization());
    }
    let envelope = FindingCommandEnvelopeV1 {
        schema_version: raw.schema_version,
        operation_id: digest(raw.operation_id)?,
        mutation_quote: convert_quote(raw.mutation_quote)?,
        confirmation: if raw.confirmation.is_null() {
            None
        } else {
            Some(convert_confirmation(
                serde_json::from_value(raw.confirmation)
                    .map_err(|_| FindingErrorV1::canonicalization())?,
            )?)
        },
    };
    if envelope.schema_version != envelope.mutation_quote.command().request_schema_version() {
        return Err(FindingErrorV1::canonicalization());
    }
    let confirmation_required = matches!(
        envelope.mutation_quote.command(),
        FindingCommandV1::Disposition {
            decision: FindingDispositionDraftV1::Promote { .. }
                | FindingDispositionDraftV1::Invalidate { .. },
            ..
        } | FindingCommandV1::LinkCorrective {
            target: FindingCorrectiveTargetV1::Plan { .. },
            ..
        } | FindingCommandV1::Resolve {
            proof: FindingResolutionProofV1::ApprovedPlan { .. },
            ..
        }
    );
    if confirmation_required != envelope.confirmation.is_some() {
        return Err(FindingErrorV1::canonicalization());
    }
    Ok(envelope)
}

fn convert_record(raw: RawRecord) -> Result<FindingRecordV1, FindingErrorV1> {
    if (raw.schema_version == 3) != raw.review_origin.is_some()
        || !matches!(raw.schema_version, 1 | 3)
    {
        return Err(FindingErrorV1::canonicalization());
    }
    Ok(FindingRecordV1 {
        schema_version: raw.schema_version,
        review_origin: raw
            .review_origin
            .map(super::FindingReviewOriginV3::from_json)
            .transpose()?,
        acceptance_ids: raw
            .acceptance_ids
            .into_iter()
            .map(AcceptanceId::new)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| FindingErrorV1::canonicalization())?,
        category: category(&raw.category)?,
        correction_mode: correction(&raw.correction_mode)?,
        corrective_plan_ref: optional_model(raw.corrective_plan_ref, PlanRef::from_json_v1)?,
        corrective_work_package_spec_ref: optional_model(
            raw.corrective_work_package_spec_ref,
            WorkPackageSpecRef::from_json_v1,
        )?,
        disposition_note: optional_text(raw.disposition_note)?,
        finding_id: FindingId::new(raw.finding_id)
            .map_err(|_| FindingErrorV1::canonicalization())?,
        impact: impact(&raw.impact)?,
        opened_by: model(raw.opened_by, ActorRef::from_json_v1)?,
        origin_attempt_id: optional_id(raw.origin_attempt_id, AttemptId::new)?,
        origin_role: role(&raw.origin_role)?,
        plan_ref: model(raw.plan_ref, PlanRef::from_json_v1)?,
        promotion_plan_ref: optional_model(raw.promotion_plan_ref, PlanRef::from_json_v1)?,
        resolution_attempt_id: optional_id(raw.resolution_attempt_id, AttemptId::new)?,
        resolution_readiness_root: optional_digest(raw.resolution_readiness_root)?,
        severity: severity(&raw.severity)?,
        state: state(&raw.state)?,
        summary: ValidatedText::new(raw.summary).map_err(|_| FindingErrorV1::canonicalization())?,
        work_package_spec_ref: model(raw.work_package_spec_ref, WorkPackageSpecRef::from_json_v1)?,
        record_root: digest(raw.record_root)?,
    })
}
