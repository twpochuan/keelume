use std::collections::BTreeSet;

use keelume_model::artifact::{ArtifactRef, PublishedArtifact};
use keelume_model::canonical::{CanonicalJson, CanonicalPayload};
use keelume_model::declaration::DeclarationPayload;
use keelume_model::event::StoredEvent;
use keelume_model::{
    ActorRef, ModelValue, ObjectRef, PlanRef, Revision, Sha256Digest, ValidatedText,
    WorkspaceBinding, canonicalize_json_value_v1,
};
use serde::Serialize;
use serde_json::{Map, Value, json};

use crate::{Compiler, compile::sha256};

use super::{
    CandidateRevisionAuthorization, FrozenCandidateAuthorization, HumanConfirmation,
    PlanningCommand, PlanningError, PlanningErrorCode, PlanningStateRoot,
    SupersessionAuthorization, SurveyRevisionRef, reducer::ValidatedTransition,
};

pub(crate) const SURVEY_ACTION: &str = "keelume.planning.survey.revision_published.v1";
pub(crate) const PLAN_ACTION: &str = "keelume.planning.plan.revision_published.v1";
pub(crate) const SELECTION_ACTION: &str = "keelume.planning.plan.selected.v1";

pub(super) const DECLARED_PLAN_ACTION: &str = "keelume.plan.candidate.published.v1";

pub(super) const DECLARED_APPROVAL_ACTION: &str = "keelume.plan.approved.v1";
pub(super) const DECLARED_SELECTION_ACTION: &str = "keelume.plan.selected.v1";

pub(super) fn declared_decision_event(
    event: &StoredEvent,
) -> Result<
    (
        super::PlanDecisionRequestV1,
        super::PlanAdmissionObservationV1,
    ),
    PlanningError,
> {
    if event.schema_version != 1
        || event.protocol != keelume_model::NG_PROTOCOL
        || event.sequence < 2
        || event.previous_digest.is_none()
        || !matches!(
            event.action.as_str(),
            DECLARED_APPROVAL_ACTION | DECLARED_SELECTION_ACTION
        )
    {
        return Err(invalid_event(
            "unsupported new-generation Plan decision event header",
        ));
    }
    let value = keelume_model::canonical::parse_json_strict(event.payload.as_bytes())
        .map_err(|error| invalid_event(error.to_string()))?;
    let object = value
        .as_object()
        .ok_or_else(|| invalid_event("decision payload must be an object"))?;
    expect_keys(
        object,
        [
            "protocol",
            "schema_version",
            "request",
            "request_digest",
            "observation",
            "resolved_grant",
            "review_binding",
            "candidate_content_root",
            "participant_basis",
            "resulting_planning_root",
            "resulting_selected_plan",
        ],
    )?;
    if required(object, "protocol")? != keelume_model::NG_PROTOCOL
        || required(object, "schema_version")?.as_u64() != Some(1)
    {
        return Err(invalid_event("unsupported decision payload protocol"));
    }
    let request =
        super::PlanDecisionRequestV1::from_json(&declared_bytes(required(object, "request")?)?)?;
    let observed = decision_object(
        required(object, "observation")?,
        &[
            "observed_at_unix_ms",
            "prefix_sequence",
            "prefix_event_digest",
        ],
    )?;
    let observation = super::PlanAdmissionObservationV1::new(
        decision_u64(required(observed, "observed_at_unix_ms")?)?,
        decision_u64(required(observed, "prefix_sequence")?)?,
        parse_digest(required(observed, "prefix_event_digest")?)?,
    );
    let action = match request.route() {
        super::PlanDecisionRouteV1::PlanApprove => DECLARED_APPROVAL_ACTION,
        super::PlanDecisionRouteV1::PlanSelect => DECLARED_SELECTION_ACTION,
    };
    let target = request.target();
    if event.action.as_str() != action
        || &event.generation_id != request.generation_id()
        || &event.operation_id != request.operation_id()
        || &event.actor != request.actor_reference()
        || event.subjects
            != [ObjectRef::PlanRevision {
                plan_id: target.plan_id,
                revision: target.revision,
            }]
        || event.artifacts.len()
            != usize::from(matches!(
                &request,
                super::PlanDecisionRequestV1::Approval(_)
            ))
        || parse_digest(required(object, "request_digest")?)? != request.request_digest()?
        || observation.prefix_sequence.checked_add(1) != Some(event.sequence)
        || event.previous_digest.as_ref() != Some(&observation.prefix_event_digest)
    {
        return Err(invalid_event(
            "decision request/observation/header bindings differ",
        ));
    }
    Ok((request, observation))
}

/// Read selection only. Full artifact/transition/basis/result-root checks must
/// still complete at the original prefix before this event becomes a receipt.
pub(super) fn declared_event_request(
    event: &StoredEvent,
) -> Result<super::PlanCandidateRequestV1, PlanningError> {
    if event.schema_version != 1
        || event.protocol != keelume_model::NG_PROTOCOL
        || event.action.as_str() != DECLARED_PLAN_ACTION
        || event.sequence < 2
        || event.previous_digest.is_none()
    {
        return Err(invalid_event(
            "unsupported new-generation Plan event header",
        ));
    }
    let value = keelume_model::canonical::parse_json_strict(event.payload.as_bytes())
        .map_err(|error| invalid_event(error.to_string()))?;
    let object = value
        .as_object()
        .ok_or_else(|| invalid_event("Plan event payload must be an object"))?;
    expect_keys(
        object,
        [
            "protocol",
            "schema_version",
            "request",
            "request_digest",
            "candidate_content_root",
            "participant_basis",
            "revision_authorization",
            "resulting_planning_root",
        ],
    )?;
    if required(object, "protocol")? != keelume_model::NG_PROTOCOL
        || required(object, "schema_version")?.as_u64() != Some(1)
    {
        return Err(invalid_event("unsupported Plan event payload protocol"));
    }
    let request =
        super::PlanCandidateRequestV1::from_json(&declared_bytes(required(object, "request")?)?)?;
    if event.generation_id != request.generation_id
        || event.operation_id != request.operation_id
        || event.actor != request.actor_reference
        || event.subjects
            != [ObjectRef::PlanRevision {
                plan_id: request.candidate.id.clone(),
                revision: request.candidate.revision,
            }]
        || event.artifacts.len() != 1
        || parse_digest(required(object, "request_digest")?)? != request.request_digest()?
    {
        return Err(invalid_event("Plan event request/header bindings differ"));
    }
    Ok(request)
}

pub(super) fn declared_bytes(value: &Value) -> Result<Vec<u8>, PlanningError> {
    canonicalize_json_value_v1(value).map_err(|error| declared_invalid(error.to_string()))
}

pub(super) fn declared_digest(value: &Value) -> Result<Sha256Digest, PlanningError> {
    declared_bytes(value).map(|bytes| sha256(&bytes))
}

pub(super) fn declared_payload(value: &Value) -> Result<CanonicalPayload, PlanningError> {
    CanonicalPayload::new(declared_bytes(value)?)
        .map_err(|error| declared_invalid(error.to_string()))
}

fn declared_invalid(detail: impl Into<String>) -> PlanningError {
    PlanningError::new(PlanningErrorCode::InvalidRequest, detail)
}

impl super::PlanCandidateRequestV1 {
    pub fn from_json(bytes: &[u8]) -> Result<Self, PlanningError> {
        // Inspect original bytes recursively BEFORE creating a Value or using
        // Model decoders that would otherwise lose repeated nested keys.
        let value = keelume_model::canonical::parse_json_strict(bytes)
            .map_err(|error| declared_invalid(error.to_string()))?;
        Self::decode_declared(&value).map_err(|error| declared_invalid(error.detail))
    }

    fn decode_declared(value: &Value) -> Result<Self, PlanningError> {
        use super::model::{
            DeclaredPlanConfirmationV1, PlanCandidateRouteV1 as Route, PlanRevisionReviewBasisV1,
        };
        let object = value
            .as_object()
            .ok_or_else(|| declared_invalid("request must be an object"))?;
        let route = match parse_string(required(object, "route")?)? {
            "plan_save_draft" => Route::SaveDraft,
            "plan_freeze" => Route::Freeze,
            "plan_revise" => Route::ReviseFrozen,
            _ => return Err(declared_invalid("unsupported Plan route")),
        };
        let mut keys = vec![
            "protocol",
            "schema_version",
            "generation_id",
            "project_id",
            "operation_id",
            "operation_epoch",
            "route",
            "actor_reference",
            "author_reference",
            "confirmation",
            "expected_planning_root",
            "workspace_binding_digest",
            "previous",
            "candidate",
            "markdown_body",
            "additional_contributions",
        ];
        if route == Route::ReviseFrozen {
            keys.push("revision_basis");
        }
        if object.contains_key("commitment_correspondence") {
            keys.push("commitment_correspondence");
        }
        expect_keys(object, keys)?;
        if required(object, "protocol")? != keelume_model::NG_PROTOCOL
            || required(object, "schema_version")?.as_u64() != Some(2)
        {
            return Err(declared_invalid("Plan requires keelume/1 schema_version 2"));
        }
        let generation_id =
            keelume_model::GenerationId::new(parse_string(required(object, "generation_id")?)?)
                .map_err(|error| declared_invalid(error.to_string()))?;
        let project_id =
            keelume_model::ProjectId::new(parse_string(required(object, "project_id")?)?)
                .map_err(|error| declared_invalid(error.to_string()))?;
        let actor_reference =
            keelume_model::DeclaredRef::new(parse_string(required(object, "actor_reference")?)?)
                .map_err(|error| declared_invalid(error.to_string()))?;
        let author_reference =
            keelume_model::DeclaredRef::new(parse_string(required(object, "author_reference")?)?)
                .map_err(|error| declared_invalid(error.to_string()))?;
        let confirmation = required(object, "confirmation")?
            .as_object()
            .ok_or_else(|| declared_invalid("confirmation must be an object"))?;
        expect_keys(confirmation, ["actor_reference", "statement"])?;
        let confirmation = DeclaredPlanConfirmationV1 {
            actor_reference: keelume_model::DeclaredRef::new(parse_string(required(
                confirmation,
                "actor_reference",
            )?)?)
            .map_err(|error| declared_invalid(error.to_string()))?,
            statement: ValidatedText::new(parse_string(required(confirmation, "statement")?)?)
                .map_err(|error| declared_invalid(error.to_string()))?,
        };
        if confirmation.actor_reference != actor_reference {
            return Err(declared_invalid(
                "confirmation actor differs from actor_reference",
            ));
        }
        let candidate = keelume_model::PlanRevision::from_json_v1(&declared_bytes(required(
            object,
            "candidate",
        )?)?)
        .map_err(|error| declared_invalid(error.to_string()))?;
        if candidate.project_id != project_id {
            return Err(declared_invalid(
                "candidate Project differs from request Project",
            ));
        }
        let markdown_body = parse_string(required(object, "markdown_body")?)?.to_owned();
        if markdown_body.contains('\0') || markdown_body.chars().all(char::is_whitespace) {
            return Err(declared_invalid(
                "Plan Markdown must be nonempty and contain no NUL",
            ));
        }
        let additional_contributions = required(object, "additional_contributions")?
            .as_array()
            .ok_or_else(|| declared_invalid("additional_contributions must be an array"))?
            .iter()
            .map(|value| {
                keelume_model::DeclaredContributionV1::from_json_v1(&declared_bytes(value)?)
                    .map_err(|error| declared_invalid(error.to_string()))
            })
            .collect::<Result<Vec<_>, PlanningError>>()?;
        let revision_basis = if route == Route::ReviseFrozen {
            let basis = required(object, "revision_basis")?
                .as_object()
                .ok_or_else(|| declared_invalid("revision_basis must be an object"))?;
            expect_keys(
                basis,
                [
                    "expected_review_state_root",
                    "finding_batch_root",
                    "participant_basis_root",
                ],
            )?;
            Some(PlanRevisionReviewBasisV1 {
                expected_review_state_root: parse_digest(required(
                    basis,
                    "expected_review_state_root",
                )?)?,
                finding_batch_root: parse_digest(required(basis, "finding_batch_root")?)?,
                participant_basis_root: parse_digest(required(basis, "participant_basis_root")?)?,
            })
        } else {
            None
        };
        let request = Self {
            protocol: keelume_model::NG_PROTOCOL.into(),
            schema_version: 2,
            generation_id,
            project_id,
            operation_id: parse_digest(required(object, "operation_id")?)?,
            operation_epoch: parse_operation_epoch(required(object, "operation_epoch")?)?,
            route,
            actor_reference,
            author_reference,
            confirmation,
            expected_planning_root: PlanningStateRoot(parse_digest(required(
                object,
                "expected_planning_root",
            )?)?),
            workspace_binding_digest: parse_digest(required(object, "workspace_binding_digest")?)?,
            previous: parse_optional_plan_ref(required(object, "previous")?)?,
            candidate,
            markdown_body,
            additional_contributions,
            revision_basis,
            commitment_correspondence: object
                .get("commitment_correspondence")
                .map(plan_commitment_correspondence)
                .transpose()?,
        };
        if request.previous.is_none() && route != Route::SaveDraft {
            return Err(declared_invalid(
                "only the first Draft may have null previous",
            ));
        }
        // Owner-local authorship/target validation is not the provider's set policy.
        request.declared_additions()?;
        Ok(request)
    }

    pub fn canonical_request(&self) -> Result<CanonicalPayload, PlanningError> {
        declared_payload(&json!(self))
    }

    pub fn request_digest(&self) -> Result<Sha256Digest, PlanningError> {
        declared_digest(&json!({"algorithm":"keelume.plan.request.v1", "request":self}))
    }

    /// Full raw declaration and Markdown, before adding authorship/participation.
    pub fn candidate_content_root(&self) -> Result<Sha256Digest, PlanningError> {
        candidate_content_root(
            &self.generation_id,
            &self.project_id,
            &self.candidate,
            &self.markdown_body,
            self.commitment_correspondence.as_deref(),
        )
    }

    pub(super) fn declared_additions(
        &self,
    ) -> Result<Vec<keelume_model::DeclaredContributionV1>, PlanningError> {
        self.declared_additions_for_root(&self.candidate_content_root()?)
    }

    pub(super) fn declared_additions_for_root(
        &self,
        content_root: &Sha256Digest,
    ) -> Result<Vec<keelume_model::DeclaredContributionV1>, PlanningError> {
        use keelume_model::{
            DeclaredContributionRoleV1, DeclaredContributionTargetV1, DeclaredContributionV1,
        };
        let target = DeclaredContributionTargetV1::CandidateContent {
            content_root: content_root.clone(),
        };
        for row in &self.additional_contributions {
            if row.source_operation_epoch != self.operation_epoch
                || row.source_operation_id != self.operation_id
                || row.target != target
            {
                return Err(declared_invalid(
                    "contribution must bind this operation and candidate content root",
                ));
            }
        }
        let mut additions = self.additional_contributions.clone();
        additions.push(DeclaredContributionV1 {
            declared_reference: self.author_reference.clone(),
            role: DeclaredContributionRoleV1::Preparer,
            source_operation_epoch: self.operation_epoch,
            source_operation_id: self.operation_id.clone(),
            target,
        });
        Ok(additions)
    }
}

pub(super) fn candidate_content_root(
    generation_id: &keelume_model::GenerationId,
    project_id: &keelume_model::ProjectId,
    candidate: &keelume_model::PlanRevision,
    markdown_body: &str,
    commitment_correspondence: Option<&[super::PlanCommitmentCorrespondenceV1]>,
) -> Result<Sha256Digest, PlanningError> {
    let mut value = json!({
        "algorithm":"keelume.plan.candidate-content.v1", "protocol":keelume_model::NG_PROTOCOL,
        "generation_id":generation_id, "project_id":project_id,
        "candidate":candidate, "markdown_body":markdown_body,
    });
    if let Some(correspondence) = commitment_correspondence {
        value["commitment_correspondence"] = json!(correspondence);
    }
    declared_digest(&value)
}

pub(super) fn plan_commitment_correspondence(
    value: &Value,
) -> Result<Vec<super::PlanCommitmentCorrespondenceV1>, PlanningError> {
    let mut baselines = BTreeSet::new();
    let rows = decision_array(value)?.iter().map(|value| {
        let object = decision_object(value, &["baseline_approved", "baseline_candidate_root", "equivalences"])?;
        let baseline_approved = parse_plan_ref(required(object, "baseline_approved")?)?;
        if !baselines.insert((baseline_approved.plan_id.clone(), baseline_approved.revision)) {
            return Err(declared_invalid("duplicate correspondence baseline"));
        }
        let mut before_seen = BTreeSet::new();
        let mut after_seen = BTreeSet::new();
        let equivalences = decision_array(required(object, "equivalences")?)?.iter().map(|value| {
            let group = decision_object(value, &["before_sources", "after_sources", "reason"])?;
            let before_sources = decision_source_ids(required(group, "before_sources")?)?;
            let after_sources = decision_source_ids(required(group, "after_sources")?)?;
            if before_sources.is_empty() || after_sources.is_empty()
                || before_sources.iter().any(|id| !before_seen.insert(id.clone()))
                || after_sources.iter().any(|id| !after_seen.insert(id.clone()))
            { return Err(declared_invalid("equivalence needs nonempty, uniquely assigned source members on both sides")); }
            Ok(super::PlanCommitmentEquivalenceV1 {
                before_sources, after_sources, reason: decision_text(required(group, "reason")?)?,
            })
        }).collect::<Result<Vec<_>, PlanningError>>()?;
        if equivalences.is_empty() { return Err(declared_invalid("correspondence cannot contain an empty equivalence set")); }
        Ok(super::PlanCommitmentCorrespondenceV1 {
            baseline_approved, baseline_candidate_root: parse_digest(required(object, "baseline_candidate_root")?)?, equivalences,
        })
    }).collect::<Result<Vec<_>, PlanningError>>()?;
    if rows.is_empty() {
        return Err(declared_invalid(
            "omit commitment_correspondence when no equivalence is proposed",
        ));
    }
    Ok(rows)
}

fn decision_object<'a>(
    value: &'a Value,
    keys: &[&str],
) -> Result<&'a Map<String, Value>, PlanningError> {
    let object = value
        .as_object()
        .ok_or_else(|| declared_invalid("decision value must be an object"))?;
    expect_keys(object, keys.iter().copied())?;
    Ok(object)
}

fn decision_ref(value: &Value) -> Result<keelume_model::DeclaredRef, PlanningError> {
    keelume_model::DeclaredRef::new(parse_string(value)?)
        .map_err(|e| declared_invalid(e.to_string()))
}

fn decision_text(value: &Value) -> Result<ValidatedText, PlanningError> {
    ValidatedText::new(parse_string(value)?).map_err(|e| declared_invalid(e.to_string()))
}

fn decision_original_text(value: &Value) -> Result<String, PlanningError> {
    let text = parse_string(value)?;
    if text.contains('\0') || text.chars().all(char::is_whitespace) {
        return Err(declared_invalid(
            "complete decision/grant original text is required",
        ));
    }
    Ok(text.to_owned())
}

fn decision_u64(value: &Value) -> Result<u64, PlanningError> {
    value
        .as_u64()
        .ok_or_else(|| declared_invalid("decision time/cut must be an unsigned integer"))
}

fn decision_optional_u64(value: &Value) -> Result<Option<u64>, PlanningError> {
    if value.is_null() {
        Ok(None)
    } else {
        decision_u64(value).map(Some)
    }
}

fn decision_array(value: &Value) -> Result<&Vec<Value>, PlanningError> {
    value
        .as_array()
        .ok_or_else(|| declared_invalid("decision member must be an array"))
}

fn decision_couriers(
    value: &Value,
) -> Result<Option<Vec<keelume_model::DeclaredRef>>, PlanningError> {
    if value.is_null() {
        return Ok(None);
    }
    let rows = decision_array(value)?
        .iter()
        .map(decision_ref)
        .collect::<Result<Vec<_>, _>>()?;
    if rows.iter().collect::<BTreeSet<_>>().len() != rows.len() {
        return Err(declared_invalid("duplicate permitted courier"));
    }
    Ok(Some(rows))
}

fn decision_source_ids(value: &Value) -> Result<Vec<Sha256Digest>, PlanningError> {
    let rows = decision_array(value)?
        .iter()
        .map(parse_digest)
        .collect::<Result<Vec<_>, _>>()?;
    if rows.iter().collect::<BTreeSet<_>>().len() != rows.len() {
        return Err(declared_invalid("duplicate commitment source member"));
    }
    Ok(rows)
}

fn decision_route(value: &Value) -> Result<super::PlanDecisionRouteV1, PlanningError> {
    match parse_string(value)? {
        "plan_approve" => Ok(super::PlanDecisionRouteV1::PlanApprove),
        "plan_select" => Ok(super::PlanDecisionRouteV1::PlanSelect),
        _ => Err(declared_invalid("unsupported Plan decision operation")),
    }
}

pub(super) fn decision_transport(
    value: &Value,
) -> Result<super::PlanDecisionTransportV1, PlanningError> {
    match parse_string(value)? {
        "direct" => Ok(super::PlanDecisionTransportV1::Direct),
        "relayed" => Ok(super::PlanDecisionTransportV1::Relayed),
        _ => Err(declared_invalid(
            "decision transport must be direct or relayed",
        )),
    }
}

pub(super) fn human_plan_decision(
    value: &Value,
) -> Result<super::DeclaredHumanPlanDecisionV1, PlanningError> {
    let o = decision_object(
        value,
        &[
            "decision_id",
            "actor_reference",
            "subject_root",
            "statement",
            "source_reference",
            "original_text",
            "permitted_couriers",
        ],
    )?;
    Ok(super::DeclaredHumanPlanDecisionV1 {
        decision_id: parse_digest(required(o, "decision_id")?)?,
        actor_reference: decision_ref(required(o, "actor_reference")?)?,
        subject_root: parse_digest(required(o, "subject_root")?)?,
        statement: decision_text(required(o, "statement")?)?,
        source_reference: decision_text(required(o, "source_reference")?)?,
        original_text: decision_original_text(required(o, "original_text")?)?,
        permitted_couriers: decision_couriers(required(o, "permitted_couriers")?)?,
    })
}

pub(super) fn plan_decision_grant(
    value: &Value,
) -> Result<super::PlanDecisionGrantV1, PlanningError> {
    let o = decision_object(
        value,
        &[
            "grant_id",
            "issuer_reference",
            "delegate_reference",
            "project_id",
            "plan_id",
            "allowed_operations",
            "maximum_revision",
            "not_before_unix_ms",
            "expires_at_unix_ms",
            "permitted_couriers",
            "statement",
            "source_reference",
            "original_text",
        ],
    )?;
    let allowed_operations = decision_array(required(o, "allowed_operations")?)?
        .iter()
        .map(decision_route)
        .collect::<Result<Vec<_>, _>>()?;
    if allowed_operations.is_empty()
        || allowed_operations.len() > 2
        || (allowed_operations.len() == 2 && allowed_operations[0] == allowed_operations[1])
    {
        return Err(declared_invalid(
            "grant operations must be a nonempty unique finite Plan operation set",
        ));
    }
    let grant = super::PlanDecisionGrantV1 {
        grant_id: parse_digest(required(o, "grant_id")?)?,
        issuer_reference: decision_ref(required(o, "issuer_reference")?)?,
        delegate_reference: decision_ref(required(o, "delegate_reference")?)?,
        project_id: keelume_model::ProjectId::new(parse_string(required(o, "project_id")?)?)
            .map_err(|e| declared_invalid(e.to_string()))?,
        plan_id: keelume_model::PlanId::new(parse_string(required(o, "plan_id")?)?)
            .map_err(|e| declared_invalid(e.to_string()))?,
        allowed_operations,
        maximum_revision: decision_optional_u64(required(o, "maximum_revision")?)?
            .map(Revision::new)
            .transpose()
            .map_err(|e| declared_invalid(e.to_string()))?,
        not_before_unix_ms: decision_optional_u64(required(o, "not_before_unix_ms")?)?,
        expires_at_unix_ms: decision_optional_u64(required(o, "expires_at_unix_ms")?)?,
        permitted_couriers: decision_couriers(required(o, "permitted_couriers")?)?,
        statement: decision_text(required(o, "statement")?)?,
        source_reference: decision_text(required(o, "source_reference")?)?,
        original_text: decision_original_text(required(o, "original_text")?)?,
    };
    if let (Some(start), Some(end)) = (grant.not_before_unix_ms, grant.expires_at_unix_ms) {
        if start >= end {
            return Err(declared_invalid(
                "grant validity window must be nonempty when both bounds exist",
            ));
        }
    }
    Ok(grant)
}

fn plan_grant_source(value: &Value) -> Result<super::PlanDecisionGrantSourceV1, PlanningError> {
    match value.get("kind").and_then(Value::as_str) {
        Some("inline") => {
            let o = decision_object(value, &["kind", "grant"])?;
            Ok(super::PlanDecisionGrantSourceV1::Inline {
                grant: plan_decision_grant(required(o, "grant")?)?,
            })
        }
        Some("recorded") => {
            let o = decision_object(
                value,
                &["kind", "operation_epoch", "operation_id", "grant_root"],
            )?;
            Ok(super::PlanDecisionGrantSourceV1::Recorded {
                operation_epoch: parse_operation_epoch(required(o, "operation_epoch")?)?,
                operation_id: parse_digest(required(o, "operation_id")?)?,
                grant_root: parse_digest(required(o, "grant_root")?)?,
            })
        }
        _ => Err(declared_invalid(
            "grant must be an inline original or exact recorded reference",
        )),
    }
}

pub(super) fn declared_plan_decision(
    value: &Value,
) -> Result<super::DeclaredPlanDecisionV1, PlanningError> {
    match value.get("authority").and_then(Value::as_str) {
        Some("human") => {
            let o = decision_object(value, &["authority", "transport", "original"])?;
            Ok(super::DeclaredPlanDecisionV1::Human {
                transport: decision_transport(required(o, "transport")?)?,
                original: human_plan_decision(required(o, "original")?)?,
            })
        }
        Some("delegated") => {
            let o = decision_object(
                value,
                &[
                    "authority",
                    "transport",
                    "decision_id",
                    "decision_maker_reference",
                    "subject_root",
                    "statement",
                    "source_reference",
                    "original_text",
                    "grant",
                ],
            )?;
            Ok(super::DeclaredPlanDecisionV1::Delegated {
                transport: decision_transport(required(o, "transport")?)?,
                decision_id: parse_digest(required(o, "decision_id")?)?,
                decision_maker_reference: decision_ref(required(o, "decision_maker_reference")?)?,
                subject_root: parse_digest(required(o, "subject_root")?)?,
                statement: decision_text(required(o, "statement")?)?,
                source_reference: decision_text(required(o, "source_reference")?)?,
                original_text: decision_original_text(required(o, "original_text")?)?,
                grant: plan_grant_source(required(o, "grant")?)?,
            })
        }
        _ => Err(declared_invalid(
            "decision requires an actual declared human or bounded delegated authority",
        )),
    }
}

pub(super) fn plan_revocation(
    value: &Value,
) -> Result<super::PlanGrantRevocationV1, PlanningError> {
    let o = decision_object(value, &["grant_root", "effective_at_unix_ms", "original"])?;
    Ok(super::PlanGrantRevocationV1 {
        grant_root: parse_digest(required(o, "grant_root")?)?,
        effective_at_unix_ms: decision_u64(required(o, "effective_at_unix_ms")?)?,
        original: human_plan_decision(required(o, "original")?)?,
    })
}

/// Decode anchored necessary facts without replaying admission or applying
/// today's clock to a previously accepted decision. Missing fields stay errors.
pub(super) fn current_decision_authority(
    value: &Value,
    project_id: &keelume_model::ProjectId,
    base_sequence: u64,
) -> Result<super::PlanDecisionAuthorityV2, PlanningError> {
    let object = decision_object(value, &["grants", "occurrences", "revocations"])?;
    let mut grants = std::collections::BTreeMap::new();
    let mut grant_ids = BTreeSet::new();
    let declared = required(object, "grants")?.as_object().ok_or_else(|| {
        declared_invalid("current Plan grants must be an exact root-keyed object")
    })?;
    for (key, value) in declared {
        let root =
            Sha256Digest::new(key.clone()).map_err(|error| declared_invalid(error.to_string()))?;
        let grant = plan_decision_grant(value)?;
        if grant.root()? != root
            || &grant.project_id != project_id
            || !grant_ids.insert(grant.grant_id.clone())
        {
            return Err(declared_invalid(
                "current Plan grant root, Project or unique original differs",
            ));
        }
        grants.insert(root, grant);
    }
    let declared = required(object, "occurrences")?
        .as_object()
        .ok_or_else(|| {
            declared_invalid("current Plan grant occurrences must be an operation-keyed object")
        })?;
    let mut occurrences = std::collections::BTreeMap::new();
    let mut sequences = BTreeSet::new();
    let mut referenced = BTreeSet::new();
    for (epoch_key, values) in declared {
        let epoch = epoch_key
            .parse::<u64>()
            .ok()
            .and_then(|value| keelume_model::OperationEpoch::new(value).ok())
            .filter(|epoch| epoch.get().to_string() == *epoch_key)
            .ok_or_else(|| declared_invalid("current Plan grant occurrence epoch is invalid"))?;
        let rows = values
            .as_object()
            .filter(|rows| !rows.is_empty())
            .ok_or_else(|| declared_invalid("current Plan grant epoch needs operation entries"))?;
        let mut epoch_occurrences = std::collections::BTreeMap::new();
        for (key, value) in rows {
            let operation_id = Sha256Digest::new(key.clone())
                .map_err(|error| declared_invalid(error.to_string()))?;
            let row = decision_object(value, &["sequence", "grant_root"])?;
            let sequence = decision_u64(required(row, "sequence")?)?;
            let grant_root = parse_digest(required(row, "grant_root")?)?;
            if sequence < 2
                || sequence > base_sequence
                || !sequences.insert(sequence)
                || !grants.contains_key(&grant_root)
            {
                return Err(declared_invalid(
                    "current Plan grant occurrence is outside its cut, duplicated or lacks its original",
                ));
            }
            referenced.insert(grant_root.clone());
            epoch_occurrences.insert(
                operation_id,
                super::PlanDecisionGrantOccurrenceV2 {
                    sequence,
                    grant_root,
                },
            );
        }
        occurrences.insert(epoch, epoch_occurrences);
    }
    if referenced.len() != grants.len() {
        return Err(declared_invalid(
            "current Plan grant original has no admitted occurrence",
        ));
    }
    let mut revocations = Vec::new();
    for value in decision_array(required(object, "revocations")?)? {
        let revoked = plan_revocation(value)?;
        let grant = grants.get(&revoked.grant_root).ok_or_else(|| {
            declared_invalid("current Plan revocation lacks its exact grant original")
        })?;
        if revoked.original.actor_reference != grant.issuer_reference
            || revoked.original.subject_root != revoked.subject_root()?
            || revocations.contains(&revoked)
        {
            return Err(declared_invalid(
                "current Plan revocation has a wrong issuer/subject or repeated original",
            ));
        }
        revocations.push(revoked);
    }
    Ok(super::PlanDecisionAuthorityV2 {
        grants,
        occurrences,
        revocations,
    })
}

pub(super) fn commitment_disposition(
    value: &Value,
) -> Result<super::PlanCommitmentDispositionV1, PlanningError> {
    let o = decision_object(
        value,
        &[
            "before_sources",
            "after_sources",
            "relation",
            "reason",
            "human_decision",
        ],
    )?;
    let relation = match parse_string(required(o, "relation")?)? {
        "equivalent" => super::PlanCommitmentRelationV1::Equivalent,
        "change" => super::PlanCommitmentRelationV1::Change,
        "remove" => super::PlanCommitmentRelationV1::Remove,
        "add" => super::PlanCommitmentRelationV1::Add,
        _ => return Err(declared_invalid("unknown commitment disposition relation")),
    };
    Ok(super::PlanCommitmentDispositionV1 {
        before_sources: decision_source_ids(required(o, "before_sources")?)?,
        after_sources: decision_source_ids(required(o, "after_sources")?)?,
        relation,
        reason: decision_text(required(o, "reason")?)?,
        human_decision: match required(o, "human_decision")? {
            Value::Null => None,
            value => Some(human_plan_decision(value)?),
        },
    })
}

pub(super) fn plan_approval_basis(
    value: &Value,
) -> Result<super::PlanApprovalBasisV1, PlanningError> {
    let b = decision_object(
        value,
        &[
            "frozen_candidate_root",
            "participant_basis_root",
            "review_coverage_root",
            "expected_review_state_root",
            "finding_batch_root",
            "previous_approved",
            "lineage_root",
            "commitment_delta_root",
        ],
    )?;
    Ok(super::PlanApprovalBasisV1 {
        frozen_candidate_root: parse_digest(required(b, "frozen_candidate_root")?)?,
        participant_basis_root: parse_digest(required(b, "participant_basis_root")?)?,
        review_coverage_root: parse_digest(required(b, "review_coverage_root")?)?,
        expected_review_state_root: parse_digest(required(b, "expected_review_state_root")?)?,
        finding_batch_root: parse_digest(required(b, "finding_batch_root")?)?,
        previous_approved: parse_optional_plan_ref(required(b, "previous_approved")?)?,
        lineage_root: parse_digest(required(b, "lineage_root")?)?,
        commitment_delta_root: parse_digest(required(b, "commitment_delta_root")?)?,
    })
}

impl super::PlanDecisionRequestV1 {
    pub fn from_json(bytes: &[u8]) -> Result<Self, PlanningError> {
        let value = keelume_model::canonical::parse_json_strict(bytes)
            .map_err(|e| declared_invalid(e.to_string()))?;
        Self::decode_decision(&value).map_err(|e| declared_invalid(e.detail))
    }

    fn decode_decision(value: &Value) -> Result<Self, PlanningError> {
        let object = value
            .as_object()
            .ok_or_else(|| declared_invalid("request must be an object"))?;
        let route = decision_route(required(object, "route")?)?;
        let mut keys = vec![
            "protocol",
            "schema_version",
            "generation_id",
            "project_id",
            "operation_id",
            "operation_epoch",
            "route",
            "actor_reference",
            "confirmation",
            "expected_planning_root",
            "workspace_binding_digest",
            "observed_revocations",
            "decision",
        ];
        match route {
            super::PlanDecisionRouteV1::PlanApprove => keys.extend([
                "frozen_ref",
                "candidate",
                "markdown_body",
                "approval_basis",
                "commitment_dispositions",
            ]),
            super::PlanDecisionRouteV1::PlanSelect => keys.extend([
                "previous_selection",
                "selected_plan",
                "approved_candidate_root",
                "selection_lineage_root",
                "commitment_delta_root",
                "approved_disposition_source",
                "commitment_dispositions",
            ]),
        }
        expect_keys(object, keys)?;
        if required(object, "protocol")? != keelume_model::NG_PROTOCOL
            || required(object, "schema_version")?.as_u64() != Some(2)
        {
            return Err(declared_invalid(
                "Plan decision requires keelume/1 schema_version 2",
            ));
        }
        let c = decision_object(
            required(object, "confirmation")?,
            &["actor_reference", "statement"],
        )?;
        let envelope = super::model::PlanDecisionEnvelopeV1 {
            protocol: keelume_model::NG_PROTOCOL.into(),
            schema_version: 2,
            generation_id: keelume_model::GenerationId::new(parse_string(required(
                object,
                "generation_id",
            )?)?)
            .map_err(|e| declared_invalid(e.to_string()))?,
            project_id: keelume_model::ProjectId::new(parse_string(required(
                object,
                "project_id",
            )?)?)
            .map_err(|e| declared_invalid(e.to_string()))?,
            operation_id: parse_digest(required(object, "operation_id")?)?,
            operation_epoch: parse_operation_epoch(required(object, "operation_epoch")?)?,
            route,
            actor_reference: decision_ref(required(object, "actor_reference")?)?,
            confirmation: super::DeclaredPlanConfirmationV1 {
                actor_reference: decision_ref(required(c, "actor_reference")?)?,
                statement: decision_text(required(c, "statement")?)?,
            },
            expected_planning_root: PlanningStateRoot(parse_digest(required(
                object,
                "expected_planning_root",
            )?)?),
            workspace_binding_digest: parse_digest(required(object, "workspace_binding_digest")?)?,
            observed_revocations: decision_array(required(object, "observed_revocations")?)?
                .iter()
                .map(plan_revocation)
                .collect::<Result<Vec<_>, _>>()?,
        };
        if envelope.confirmation.actor_reference != envelope.actor_reference {
            return Err(declared_invalid(
                "confirmation must identify the actual declared courier",
            ));
        }
        let decision = declared_plan_decision(required(object, "decision")?)?;
        Ok(match route {
            super::PlanDecisionRouteV1::PlanApprove => {
                let approval_basis = plan_approval_basis(required(object, "approval_basis")?)?;
                let candidate = keelume_model::PlanRevision::from_json_v1(&declared_bytes(
                    required(object, "candidate")?,
                )?)
                .map_err(|e| declared_invalid(e.to_string()))?;
                let markdown_body = parse_string(required(object, "markdown_body")?)?.to_owned();
                if candidate.project_id != envelope.project_id
                    || markdown_body.contains('\0')
                    || markdown_body.chars().all(char::is_whitespace)
                {
                    return Err(declared_invalid(
                        "approval candidate Project/body is invalid",
                    ));
                }
                Self::Approval(super::PlanApprovalRequestV1 {
                    envelope,
                    frozen_ref: parse_plan_ref(required(object, "frozen_ref")?)?,
                    candidate,
                    markdown_body,
                    approval_basis,
                    commitment_dispositions: decision_array(required(
                        object,
                        "commitment_dispositions",
                    )?)?
                    .iter()
                    .map(commitment_disposition)
                    .collect::<Result<Vec<_>, _>>()?,
                    decision,
                })
            }
            super::PlanDecisionRouteV1::PlanSelect => {
                Self::Selection(super::PlanSelectionRequestV1 {
                    envelope,
                    previous_selection: parse_optional_plan_ref(required(
                        object,
                        "previous_selection",
                    )?)?,
                    selected_plan: parse_plan_ref(required(object, "selected_plan")?)?,
                    approved_candidate_root: parse_digest(required(
                        object,
                        "approved_candidate_root",
                    )?)?,
                    selection_lineage_root: parse_digest(required(
                        object,
                        "selection_lineage_root",
                    )?)?,
                    commitment_delta_root: parse_digest(required(
                        object,
                        "commitment_delta_root",
                    )?)?,
                    approved_disposition_source: match required(
                        object,
                        "approved_disposition_source",
                    )? {
                        Value::Null => None,
                        value => {
                            let source = decision_object(
                                value,
                                &["operation_epoch", "operation_id", "request_digest"],
                            )?;
                            Some(super::PlanApprovalDispositionSourceV1 {
                                operation_epoch: parse_operation_epoch(required(
                                    source,
                                    "operation_epoch",
                                )?)?,
                                operation_id: parse_digest(required(source, "operation_id")?)?,
                                request_digest: parse_digest(required(source, "request_digest")?)?,
                            })
                        }
                    },
                    commitment_dispositions: decision_array(required(
                        object,
                        "commitment_dispositions",
                    )?)?
                    .iter()
                    .map(commitment_disposition)
                    .collect::<Result<Vec<_>, _>>()?,
                    decision,
                })
            }
        })
    }

    pub fn canonical_request(&self) -> Result<CanonicalPayload, PlanningError> {
        declared_payload(&json!(self))
    }
    pub fn request_digest(&self) -> Result<Sha256Digest, PlanningError> {
        declared_digest(&json!({"algorithm":"keelume.plan.decision-request.v1", "request":self}))
    }

    /// Does not include the decision which signs this subject. Per-disposition
    /// decisions have an independent subject, so there is no digest cycle.
    pub fn decision_subject_root(&self) -> Result<Sha256Digest, PlanningError> {
        decision_subject_value(&json!(self))
    }

    /// Read-only proposed input: complete original metadata/text is mandatory.
    /// Only explicit null subject slots are filled; supplied roots must match.
    /// This is neither a decision nor admission, and performs no source lookup.
    pub fn prepare_subjects_json(bytes: &[u8]) -> Result<Self, PlanningError> {
        let mut value = keelume_model::canonical::parse_json_strict(bytes)
            .map_err(|error| declared_invalid(error.to_string()))?;
        let revocations = value
            .get_mut("observed_revocations")
            .and_then(Value::as_array_mut)
            .ok_or_else(|| declared_invalid("observed_revocations must be an array"))?;
        for row in revocations {
            let root = grant_revocation_subject_value(row)?;
            fill_proposed_subject(row.pointer_mut("/original/subject_root"), &root)?;
        }
        let count = value
            .get("commitment_dispositions")
            .and_then(Value::as_array)
            .ok_or_else(|| declared_invalid("commitment_dispositions must be an array"))?
            .len();
        for index in 0..count {
            let root = disposition_subject_value(&value, index)?;
            let row = &mut value["commitment_dispositions"][index];
            if !row.get("human_decision").is_some_and(Value::is_null) {
                fill_proposed_subject(row.pointer_mut("/human_decision/subject_root"), &root)?;
            }
        }
        let root = decision_subject_value(&value)?;
        let path = match value.pointer("/decision/authority").and_then(Value::as_str) {
            Some("human") => "/decision/original/subject_root",
            Some("delegated") => "/decision/subject_root",
            _ => {
                return Err(declared_invalid(
                    "complete actual decision proposal is required",
                ));
            }
        };
        fill_proposed_subject(value.pointer_mut(path), &root)?;
        let request = Self::decode_decision(&value)?;
        // Do not accept any raw-to-typed projection difference as a binding.
        if request.decision_subject_root()? != root {
            return Err(declared_invalid(
                "decision proposal is not its typed subject",
            ));
        }
        Ok(request)
    }
}

pub(super) fn fill_proposed_subject(
    slot: Option<&mut Value>,
    root: &Sha256Digest,
) -> Result<(), PlanningError> {
    let slot = slot
        .ok_or_else(|| declared_invalid("subject_root must be present; null proposes a binding"))?;
    let expected = json!(root);
    if slot.is_null() {
        *slot = expected;
    } else if slot != &expected {
        return Err(declared_invalid(
            "explicit decision subject differs from the complete proposal",
        ));
    }
    Ok(())
}

fn decision_projection(value: &Value, keys: &[&str]) -> Result<Value, PlanningError> {
    let object = value
        .as_object()
        .ok_or_else(|| declared_invalid("decision request must be an object"))?;
    let mut result = Map::new();
    for key in keys {
        result.insert((*key).into(), required(object, key)?.clone());
    }
    Ok(Value::Object(result))
}

fn decision_subject_value(value: &Value) -> Result<Sha256Digest, PlanningError> {
    let envelope = decision_projection(
        value,
        &[
            "protocol",
            "schema_version",
            "generation_id",
            "project_id",
            "operation_id",
            "operation_epoch",
            "route",
            "actor_reference",
            "confirmation",
            "expected_planning_root",
            "workspace_binding_digest",
            "observed_revocations",
        ],
    )?;
    let effects = match value.get("route").and_then(Value::as_str) {
        Some("plan_approve") => decision_projection(
            value,
            &[
                "frozen_ref",
                "candidate",
                "markdown_body",
                "approval_basis",
                "commitment_dispositions",
            ],
        ),
        Some("plan_select") => decision_projection(
            value,
            &[
                "previous_selection",
                "selected_plan",
                "approved_candidate_root",
                "selection_lineage_root",
                "commitment_delta_root",
                "approved_disposition_source",
                "commitment_dispositions",
            ],
        ),
        _ => return Err(declared_invalid("unsupported Plan decision operation")),
    }?;
    declared_digest(
        &json!({"algorithm":"keelume.plan.decision-subject.v1","envelope":envelope,"effects":effects}),
    )
}

fn disposition_subject_value(value: &Value, index: usize) -> Result<Sha256Digest, PlanningError> {
    let row = value
        .get("commitment_dispositions")
        .and_then(Value::as_array)
        .and_then(|rows| rows.get(index))
        .ok_or_else(|| declared_invalid("disposition index is absent"))?;
    let mut subject = decision_projection(
        value,
        &[
            "generation_id",
            "project_id",
            "operation_id",
            "operation_epoch",
        ],
    )?;
    let fields = decision_projection(
        row,
        &["before_sources", "after_sources", "relation", "reason"],
    )?;
    subject
        .as_object_mut()
        .expect("projection object")
        .extend(fields.as_object().expect("projection object").clone());
    match value.get("route").and_then(Value::as_str) {
        Some("plan_approve") => {
            subject["algorithm"] = json!("keelume.plan.commitment-decision.v1");
            subject["frozen_ref"] = value["frozen_ref"].clone();
            subject["candidate_root"] = json!(declared_digest(
                &json!({"algorithm":"keelume.plan.candidate-content.v1","protocol":keelume_model::NG_PROTOCOL,"generation_id":value["generation_id"],"project_id":value["project_id"],"candidate":value["candidate"],"markdown_body":value["markdown_body"]})
            )?);
            subject["lineage_root"] = value["approval_basis"]["lineage_root"].clone();
            subject["commitment_delta_root"] =
                value["approval_basis"]["commitment_delta_root"].clone();
        }
        Some("plan_select") => {
            subject["algorithm"] = json!("keelume.plan.selection-commitment-decision.v1");
            for key in [
                "previous_selection",
                "selected_plan",
                "approved_candidate_root",
                "selection_lineage_root",
                "commitment_delta_root",
            ] {
                subject[key] = value[key].clone();
            }
        }
        _ => return Err(declared_invalid("unsupported Plan decision operation")),
    }
    declared_digest(&subject)
}

fn grant_revocation_subject_value(value: &Value) -> Result<Sha256Digest, PlanningError> {
    let mut subject = decision_projection(value, &["grant_root", "effective_at_unix_ms"])?;
    subject["algorithm"] = json!("keelume.plan.grant-revocation.v1");
    declared_digest(&subject)
}

impl super::PlanApprovalRequestV1 {
    pub fn from_json(bytes: &[u8]) -> Result<Self, PlanningError> {
        match super::PlanDecisionRequestV1::from_json(bytes)? {
            super::PlanDecisionRequestV1::Approval(r) => Ok(r),
            _ => Err(declared_invalid("expected plan_approve request")),
        }
    }
    pub fn frozen_ref(&self) -> &PlanRef {
        &self.frozen_ref
    }
    pub fn candidate(&self) -> &keelume_model::PlanRevision {
        &self.candidate
    }
    pub fn candidate_content_root(&self) -> Result<Sha256Digest, PlanningError> {
        declared_digest(
            &json!({"algorithm":"keelume.plan.candidate-content.v1","protocol":keelume_model::NG_PROTOCOL,"generation_id":self.envelope.generation_id,"project_id":self.envelope.project_id,"candidate":self.candidate,"markdown_body":self.markdown_body}),
        )
    }
    pub fn disposition_subject_root(&self, index: usize) -> Result<Sha256Digest, PlanningError> {
        disposition_subject_value(&json!(self), index)
    }
}

impl super::PlanSelectionRequestV1 {
    pub fn disposition_subject_root(&self, index: usize) -> Result<Sha256Digest, PlanningError> {
        disposition_subject_value(&json!(self), index)
    }

    pub fn from_json(bytes: &[u8]) -> Result<Self, PlanningError> {
        match super::PlanDecisionRequestV1::from_json(bytes)? {
            super::PlanDecisionRequestV1::Selection(r) => Ok(r),
            _ => Err(declared_invalid("expected plan_select request")),
        }
    }
}

impl super::PlanDecisionGrantV1 {
    pub fn root(&self) -> Result<Sha256Digest, PlanningError> {
        declared_digest(&json!({"algorithm":"keelume.plan.decision-grant.v1","grant":self}))
    }
}

impl super::PlanGrantRevocationV1 {
    pub fn subject_root(&self) -> Result<Sha256Digest, PlanningError> {
        grant_revocation_subject_value(&json!(self))
    }
}

const COMMON_KEYS: &[&str] = &[
    "confirmation",
    "expected_planning_root",
    "request_digest",
    "resulting_planning_root",
    "resulting_selected_plan",
    "schema_version",
    "workspace_binding_digest",
];

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct DecodedPlanningEvent {
    pub command_intent_digest: Option<Sha256Digest>,
    pub participant_basis: Option<crate::identity::ParticipantBasisV3>,
    pub command: PlanningCommand,
    pub confirmation: HumanConfirmation,
    pub request_digest: Sha256Digest,
    pub expected_root: PlanningStateRoot,
    pub resulting_root: PlanningStateRoot,
    pub resulting_selected_plan: Option<PlanRef>,
    pub workspace_binding_digest: Sha256Digest,
    pub artifact: Option<ArtifactRef>,
}

struct DecodedCommon {
    confirmation: HumanConfirmation,
    request_digest: Sha256Digest,
    expected_root: PlanningStateRoot,
    resulting_root: PlanningStateRoot,
    resulting_selected_plan: Option<PlanRef>,
    workspace_binding_digest: Sha256Digest,
}

pub(crate) fn is_planning_action(action: &str) -> bool {
    matches!(action, SURVEY_ACTION | PLAN_ACTION | SELECTION_ACTION)
}

pub(crate) fn workspace_binding_digest(
    binding: &WorkspaceBinding,
) -> Result<Sha256Digest, PlanningError> {
    let bytes = binding.to_canonical_json_v1().map_err(|error| {
        PlanningError::new(PlanningErrorCode::RequestDigestMismatch, error.to_string())
    })?;
    Ok(sha256(&bytes))
}

pub(crate) fn request_preimage(
    actor: &ActorRef,
    command: &PlanningCommand,
    confirmation: &HumanConfirmation,
    expected_root: &PlanningStateRoot,
    binding_digest: &Sha256Digest,
) -> Result<Vec<u8>, PlanningError> {
    canonicalize_json_value_v1(&json!({
        "actor": actor,
        "algorithm": "keelume-planning-request-v1",
        "command": command_projection(command)?,
        "confirmation": confirmation_value(confirmation)?,
        "expected_root": expected_root,
        "workspace_binding_digest": binding_digest,
    }))
    .map_err(|error| {
        PlanningError::new(PlanningErrorCode::RequestDigestMismatch, error.to_string())
    })
}

pub(crate) fn request_digest(
    actor: &ActorRef,
    command: &PlanningCommand,
    confirmation: &HumanConfirmation,
    expected_root: &PlanningStateRoot,
    binding_digest: &Sha256Digest,
) -> Result<Sha256Digest, PlanningError> {
    Ok(sha256(&request_preimage(
        actor,
        command,
        confirmation,
        expected_root,
        binding_digest,
    )?))
}

pub(super) fn participant_request_digest(
    legacy: &Sha256Digest,
    source: Option<&Sha256Digest>,
) -> Result<Sha256Digest, PlanningError> {
    match source {
        None => Ok(legacy.clone()),
        Some(source) => Ok(sha256(
            &canonicalize_json_value_v1(&json!({
                "algorithm":"keelume-planning-request-v3", "request":legacy,
                "command_intent_digest":source,
            }))
            .map_err(|e| invalid_event(e.to_string()))?,
        )),
    }
}

pub(super) fn participant_content_root(
    command: &PlanningCommand,
) -> Result<Sha256Digest, PlanningError> {
    Ok(sha256(
        &canonicalize_json_value_v1(&json!({
            "algorithm":"keelume-planning-participant-content-v3",
            "command":command_projection(command)?,
        }))
        .map_err(|e| invalid_event(e.to_string()))?,
    ))
}

/// V3 is not a relabelled bounded-governor proof. Review-controlled actions
/// require the matching modern proof as well as participant observations.
pub(super) fn participant_preparation_supported(command: &PlanningCommand) -> bool {
    matches!(
        command,
        PlanningCommand::SavePlanDraft { .. }
            | PlanningCommand::FreezePlan { .. }
            | PlanningCommand::ReviseFrozenPlan { .. }
            | PlanningCommand::ApprovePlan { .. }
    )
}

pub(crate) struct PayloadContext<'a> {
    pub command_intent_digest: Option<&'a Sha256Digest>,
    pub request_digest: &'a Sha256Digest,
    pub expected_root: &'a PlanningStateRoot,
    pub resulting_root: &'a PlanningStateRoot,
    pub resulting_selected_plan: &'a Option<PlanRef>,
    pub binding_digest: &'a Sha256Digest,
    pub confirmation: &'a HumanConfirmation,
}

pub(crate) fn encode_payload(
    command: &PlanningCommand,
    transition: &ValidatedTransition,
    context: PayloadContext<'_>,
) -> Result<CanonicalPayload, PlanningError> {
    let participant_source = context.command_intent_digest;
    let mut object = common_payload(context)?;
    if let Some(source) = participant_source {
        let ValidatedTransition::Plan {
            participant_basis: Some(basis),
            ..
        } = transition
        else {
            return Err(invalid_event("modern preparation requires participants"));
        };
        if !participant_preparation_supported(command) {
            return Err(invalid_event("unsupported participant preparation"));
        }
        object.insert("schema_version".into(), Value::from(3_u64));
        object.insert("command_intent_digest".into(), json_value(source)?);
        object.insert("participant_basis".into(), json_value(basis)?);
    }
    if let Some(proof) = command_review_provenance(command) {
        if (proof.version() == 3) != participant_source.is_some() {
            return Err(invalid_event("review/participant version mismatch"));
        }
        object.insert("schema_version".into(), Value::from(proof.version()));
        object.insert("review_provenance".into(), json_value(proof)?);
    }
    match transition {
        ValidatedTransition::Survey {
            transition,
            previous,
            candidate,
            semantic_digest,
            ..
        } => {
            object.insert("transition".into(), Value::String((*transition).into()));
            object.insert("previous".into(), json_value(previous)?);
            object.insert("candidate".into(), json_value(candidate)?);
            object.insert(
                "candidate_semantic_digest".into(),
                json_value(semantic_digest)?,
            );
        }
        ValidatedTransition::Plan {
            transition,
            previous,
            candidate,
            semantic_digest,
            ..
        } => {
            object.insert("transition".into(), Value::String((*transition).into()));
            object.insert("previous".into(), json_value(previous)?);
            object.insert("candidate".into(), json_value(candidate)?);
            object.insert(
                "candidate_semantic_digest".into(),
                json_value(semantic_digest)?,
            );
            match command {
                PlanningCommand::ReviseFrozenPlan { authorization, .. } => {
                    object.insert(
                        "authorization_workspace_binding_digest".into(),
                        json_value(authorization.workspace_binding_digest())?,
                    );
                    object.insert(
                        "changes_requested_review_root".into(),
                        json_value(authorization.changes_requested_review_root())?,
                    );
                    object.insert(
                        "finding_batch_root".into(),
                        json_value(authorization.finding_batch_root())?,
                    );
                    object.insert(
                        "previous_semantic_digest".into(),
                        json_value(authorization.previous_semantic_digest())?,
                    );
                }
                PlanningCommand::ApprovePlan { authorization, .. } => {
                    object.insert(
                        "authorization_workspace_binding_digest".into(),
                        json_value(authorization.workspace_binding_digest())?,
                    );
                    object.insert(
                        "review_coverage_root".into(),
                        json_value(authorization.review_coverage_root())?,
                    );
                    object.insert(
                        "publication_decision_root".into(),
                        json_value(authorization.publication_decision_root())?,
                    );
                }
                PlanningCommand::SupersedePlan { authorization, .. } => {
                    object.insert(
                        "supersession_decision_root".into(),
                        json_value(authorization.supersession_decision_root())?,
                    );
                }
                _ => {}
            }
        }
        ValidatedTransition::Selection {
            previous_selection,
            selected_plan,
        } => {
            object.insert("previous_selection".into(), json_value(previous_selection)?);
            object.insert("selected_plan".into(), json_value(selected_plan)?);
        }
    }
    let bytes = canonicalize_json_value_v1(&Value::Object(object))
        .map_err(|error| PlanningError::new(PlanningErrorCode::InvalidEvent, error.to_string()))?;
    CanonicalPayload::new(bytes)
        .map_err(|error| PlanningError::new(PlanningErrorCode::Store, error.to_string()))
}

pub(crate) fn decode_planning_event(
    event: &StoredEvent,
    artifact: Option<&PublishedArtifact>,
) -> Result<DecodedPlanningEvent, PlanningError> {
    match event.action.as_str() {
        SURVEY_ACTION => decode_survey_event(event, artifact),
        PLAN_ACTION => decode_plan_event(event, artifact),
        SELECTION_ACTION => {
            let decoded = decode_selection_event(event)?;
            if artifact.is_some() {
                return Err(invalid_event("selection does not consume an artifact"));
            }
            Ok(decoded)
        }
        action if action.starts_with("keelume.planning.") => Err(PlanningError::new(
            PlanningErrorCode::UnknownPlanningAction,
            format!("unknown planning action {action}"),
        )),
        _ => Err(PlanningError::new(
            PlanningErrorCode::UnknownPlanningAction,
            "event is not owned by the planning namespace",
        )),
    }
}

/// Only selects the read after the original pre-read checks. It is not a
/// decoded command or an authorization, and complete replay checks again.
pub(crate) fn event_artifact_reference(
    event: &StoredEvent,
) -> Result<Option<&ArtifactRef>, PlanningError> {
    match event.action.as_str() {
        SURVEY_ACTION => {
            decode_survey_header(event)?;
            Ok(Some(&event.artifacts[0]))
        }
        PLAN_ACTION => {
            decode_plan_header(event)?;
            Ok(Some(&event.artifacts[0]))
        }
        _ => decode_planning_event(event, None).map(|_| None),
    }
}

fn decode_survey_header(
    event: &StoredEvent,
) -> Result<(Map<String, Value>, DecodedCommon), PlanningError> {
    if !event.subjects.is_empty() || event.artifacts.len() != 1 {
        return Err(invalid_event(
            "Survey publish requires zero subjects and one artifact",
        ));
    }
    let (value, common) = decode_common(event)?;
    expect_keys(
        &value,
        COMMON_KEYS.iter().copied().chain([
            "candidate",
            "candidate_semantic_digest",
            "previous",
            "transition",
        ]),
    )?;
    Ok((value, common))
}

fn decode_survey_event(
    event: &StoredEvent,
    artifact: Option<&PublishedArtifact>,
) -> Result<DecodedPlanningEvent, PlanningError> {
    let (value, common) = decode_survey_header(event)?;
    let artifact = require_event_artifact(event, artifact)?;
    let candidate = match &artifact.payload {
        DeclarationPayload::Survey(candidate) => candidate.clone(),
        _ => {
            return Err(invalid_event(
                "Survey event referenced a non-Survey artifact",
            ));
        }
    };
    validate_artifact_semantic(
        &artifact.semantic_json,
        &artifact.reference,
        &artifact.payload,
    )?;
    let candidate_ref = SurveyRevisionRef {
        survey_id: candidate.id.clone(),
        revision: candidate.revision,
    };
    if parse_survey_ref(required(&value, "candidate")?)? != candidate_ref {
        return Err(invalid_event(
            "Survey candidate ref does not match artifact",
        ));
    }
    let semantic_digest = parse_digest(required(&value, "candidate_semantic_digest")?)?;
    if semantic_digest != artifact.reference.semantic_digest {
        return Err(invalid_event(
            "Survey candidate semantic digest does not match artifact",
        ));
    }
    let previous = parse_optional_survey_ref(required(&value, "previous")?)?;
    let transition = parse_string(required(&value, "transition")?)?;
    match (transition, previous.is_some()) {
        ("create_draft", false) | ("revise_draft", true) => {}
        _ => return Err(invalid_event("invalid Survey planning transition")),
    }
    Ok(DecodedPlanningEvent {
        command: PlanningCommand::SaveSurveyDraft {
            previous,
            candidate,
            markdown_body: artifact.markdown_body.clone(),
        },
        confirmation: common.confirmation,
        request_digest: common.request_digest,
        expected_root: common.expected_root,
        resulting_root: common.resulting_root,
        resulting_selected_plan: common.resulting_selected_plan,
        workspace_binding_digest: common.workspace_binding_digest,
        artifact: Some(artifact.reference.clone()),
        command_intent_digest: None,
        participant_basis: None,
    })
}

fn decode_plan_header(
    event: &StoredEvent,
) -> Result<(Map<String, Value>, DecodedCommon), PlanningError> {
    if event.subjects.len() != 1 || event.artifacts.len() != 1 {
        return Err(invalid_event(
            "Plan publish requires one subject and one artifact",
        ));
    }
    let (value, common) = decode_common(event)?;
    let transition = parse_string(required(&value, "transition")?)?;
    let extras: &[&str] = match transition {
        "create_draft" | "revise_draft" | "freeze" => &[],
        "revise_frozen" => &[
            "authorization_workspace_binding_digest",
            "changes_requested_review_root",
            "finding_batch_root",
            "previous_semantic_digest",
        ],
        "approve" => &[
            "authorization_workspace_binding_digest",
            "publication_decision_root",
            "review_coverage_root",
        ],
        "supersede" => &["supersession_decision_root"],
        _ => return Err(invalid_event("invalid Plan planning transition")),
    };
    expect_keys(
        &value,
        COMMON_KEYS
            .iter()
            .copied()
            .chain([
                "candidate",
                "candidate_semantic_digest",
                "previous",
                "transition",
            ])
            .chain(extras.iter().copied())
            .chain(
                (value["schema_version"] == 2
                    || (value["schema_version"] == 3
                        && (transition == "approve"
                            || (transition == "revise_frozen"
                                && value.contains_key("review_provenance")))))
                .then_some("review_provenance"),
            )
            .chain((value["schema_version"] == 3).then_some("command_intent_digest"))
            .chain((value["schema_version"] == 3).then_some("participant_basis")),
    )?;
    Ok((value, common))
}

fn decode_plan_event(
    event: &StoredEvent,
    artifact: Option<&PublishedArtifact>,
) -> Result<DecodedPlanningEvent, PlanningError> {
    let (value, common) = decode_plan_header(event)?;
    let transition = parse_string(required(&value, "transition")?)?;
    let artifact = require_event_artifact(event, artifact)?;
    let candidate = match &artifact.payload {
        DeclarationPayload::Plan(candidate) => candidate.clone(),
        _ => return Err(invalid_event("Plan event referenced a non-Plan artifact")),
    };
    validate_artifact_semantic(
        &artifact.semantic_json,
        &artifact.reference,
        &artifact.payload,
    )?;
    let candidate_ref = PlanRef {
        plan_id: candidate.id.clone(),
        revision: candidate.revision,
    };
    if parse_plan_ref(required(&value, "candidate")?)? != candidate_ref
        || event.subjects[0]
            != (ObjectRef::PlanRevision {
                plan_id: candidate.id.clone(),
                revision: candidate.revision,
            })
    {
        return Err(invalid_event(
            "Plan candidate subject/ref does not match artifact",
        ));
    }
    let semantic_digest = parse_digest(required(&value, "candidate_semantic_digest")?)?;
    if semantic_digest != artifact.reference.semantic_digest {
        return Err(invalid_event(
            "Plan candidate semantic digest does not match artifact",
        ));
    }
    let previous = parse_optional_plan_ref(required(&value, "previous")?)?;
    let markdown_body = artifact.markdown_body.clone();
    let command = match transition {
        "create_draft" if previous.is_none() => PlanningCommand::SavePlanDraft {
            previous,
            candidate,
            markdown_body,
        },
        "revise_draft" if previous.is_some() => PlanningCommand::SavePlanDraft {
            previous,
            candidate,
            markdown_body,
        },
        "freeze" => PlanningCommand::FreezePlan {
            previous: previous.ok_or_else(|| invalid_event("freeze requires previous PlanRef"))?,
            candidate,
            markdown_body,
        },
        "revise_frozen" => {
            let previous =
                previous.ok_or_else(|| invalid_event("revise_frozen requires previous PlanRef"))?;
            let authorization_workspace_binding_digest =
                parse_digest(required(&value, "authorization_workspace_binding_digest")?)?;
            if authorization_workspace_binding_digest != common.workspace_binding_digest {
                return Err(invalid_event(
                    "authorization workspace binding differs from event workspace binding",
                ));
            }
            PlanningCommand::ReviseFrozenPlan {
                authorization: CandidateRevisionAuthorization::new(
                    previous,
                    parse_digest(required(&value, "previous_semantic_digest")?)?,
                    parse_digest(required(&value, "changes_requested_review_root")?)?,
                    parse_digest(required(&value, "finding_batch_root")?)?,
                    semantic_digest,
                    authorization_workspace_binding_digest,
                )?
                .with_review_provenance(decode_review_provenance(&value)?)?,
                candidate,
                markdown_body,
            }
        }
        "approve" => {
            let previous =
                previous.ok_or_else(|| invalid_event("approve requires previous PlanRef"))?;
            let authorization_workspace_binding_digest =
                parse_digest(required(&value, "authorization_workspace_binding_digest")?)?;
            if authorization_workspace_binding_digest != common.workspace_binding_digest {
                return Err(invalid_event(
                    "authorization workspace binding differs from event workspace binding",
                ));
            }
            PlanningCommand::ApprovePlan {
                authorization: FrozenCandidateAuthorization::new(
                    previous,
                    semantic_digest,
                    parse_digest(required(&value, "review_coverage_root")?)?,
                    parse_digest(required(&value, "publication_decision_root")?)?,
                    authorization_workspace_binding_digest,
                )?
                .with_review_provenance(decode_review_provenance(&value)?)?,
                candidate,
                markdown_body,
            }
        }
        "supersede" => {
            let previous =
                previous.ok_or_else(|| invalid_event("supersede requires previous PlanRef"))?;
            PlanningCommand::SupersedePlan {
                authorization: SupersessionAuthorization::new(
                    previous,
                    semantic_digest,
                    parse_digest(required(&value, "supersession_decision_root")?)?,
                )?,
                candidate,
                markdown_body,
            }
        }
        _ => return Err(invalid_event("transition/previous shape is invalid")),
    };
    Ok(DecodedPlanningEvent {
        command_intent_digest: (value["schema_version"] == 3)
            .then(|| parse_digest(required(&value, "command_intent_digest")?))
            .transpose()?,
        participant_basis: (value["schema_version"] == 3)
            .then(|| {
                crate::identity::ParticipantBasisV3::from_json(
                    required(&value, "participant_basis")?.clone(),
                )
                .map_err(invalid_event)
            })
            .transpose()?,
        command,
        confirmation: common.confirmation,
        request_digest: common.request_digest,
        expected_root: common.expected_root,
        resulting_root: common.resulting_root,
        resulting_selected_plan: common.resulting_selected_plan,
        workspace_binding_digest: common.workspace_binding_digest,
        artifact: Some(artifact.reference.clone()),
    })
}

fn require_event_artifact<'a>(
    event: &StoredEvent,
    artifact: Option<&'a PublishedArtifact>,
) -> Result<&'a PublishedArtifact, PlanningError> {
    let artifact = artifact.ok_or_else(|| invalid_event("planning event artifact is missing"))?;
    if event.artifacts.as_slice() != [artifact.reference.clone()] {
        return Err(invalid_event(
            "loaded artifact does not match the planning event reference",
        ));
    }
    Ok(artifact)
}

fn decode_selection_event(event: &StoredEvent) -> Result<DecodedPlanningEvent, PlanningError> {
    if event.subjects.len() != 1 || !event.artifacts.is_empty() {
        return Err(invalid_event(
            "selection requires one subject and zero artifacts",
        ));
    }
    let (value, common) = decode_common(event)?;
    expect_keys(
        &value,
        COMMON_KEYS
            .iter()
            .copied()
            .chain(["previous_selection", "selected_plan"]),
    )?;
    let selected_plan = parse_plan_ref(required(&value, "selected_plan")?)?;
    if event.subjects[0]
        != (ObjectRef::PlanRevision {
            plan_id: selected_plan.plan_id.clone(),
            revision: selected_plan.revision,
        })
    {
        return Err(invalid_event(
            "selection subject does not match selected PlanRef",
        ));
    }
    Ok(DecodedPlanningEvent {
        command: PlanningCommand::SelectPlan {
            previous_selection: parse_optional_plan_ref(required(&value, "previous_selection")?)?,
            selected_plan,
        },
        confirmation: common.confirmation,
        request_digest: common.request_digest,
        expected_root: common.expected_root,
        resulting_root: common.resulting_root,
        resulting_selected_plan: common.resulting_selected_plan,
        workspace_binding_digest: common.workspace_binding_digest,
        artifact: None,
        command_intent_digest: None,
        participant_basis: None,
    })
}

fn decode_common(
    event: &StoredEvent,
) -> Result<(Map<String, Value>, DecodedCommon), PlanningError> {
    let value: Value = serde_json::from_slice(event.payload.as_bytes())
        .map_err(|error| invalid_event(error.to_string()))?;
    let object = value
        .as_object()
        .cloned()
        .ok_or_else(|| invalid_event("planning payload must be an object"))?;
    let version = required(&object, "schema_version")?.as_u64();
    let modern_preparation = version == Some(3)
        && event.action.as_str() == PLAN_ACTION
        && matches!(
            object.get("transition").and_then(Value::as_str),
            Some("create_draft" | "revise_draft" | "freeze" | "approve" | "revise_frozen")
        );
    if version != Some(1)
        && !modern_preparation
        && !(version == Some(2)
            && event.action.as_str() == PLAN_ACTION
            && matches!(
                object.get("transition").and_then(Value::as_str),
                Some("approve" | "revise_frozen")
            )
            && object
                .get("review_provenance")
                .is_some_and(|value| !value.is_null()))
    {
        return Err(invalid_event(
            "unsupported planning payload identity version",
        ));
    }
    let confirmation = parse_confirmation(required(&object, "confirmation")?)?;
    Ok((
        object.clone(),
        DecodedCommon {
            confirmation,
            request_digest: parse_digest(required(&object, "request_digest")?)?,
            expected_root: PlanningStateRoot(parse_digest(required(
                &object,
                "expected_planning_root",
            )?)?),
            resulting_root: PlanningStateRoot(parse_digest(required(
                &object,
                "resulting_planning_root",
            )?)?),
            resulting_selected_plan: parse_optional_plan_ref(required(
                &object,
                "resulting_selected_plan",
            )?)?,
            workspace_binding_digest: parse_digest(required(&object, "workspace_binding_digest")?)?,
        },
    ))
}

fn common_payload(context: PayloadContext<'_>) -> Result<Map<String, Value>, PlanningError> {
    let mut object = Map::new();
    object.insert("schema_version".into(), Value::from(1_u64));
    object.insert("request_digest".into(), json_value(context.request_digest)?);
    object.insert(
        "expected_planning_root".into(),
        json_value(context.expected_root)?,
    );
    object.insert(
        "resulting_planning_root".into(),
        json_value(context.resulting_root)?,
    );
    object.insert(
        "resulting_selected_plan".into(),
        json_value(context.resulting_selected_plan)?,
    );
    object.insert(
        "workspace_binding_digest".into(),
        json_value(context.binding_digest)?,
    );
    object.insert(
        "confirmation".into(),
        confirmation_value(context.confirmation)?,
    );
    Ok(object)
}

fn command_projection(command: &PlanningCommand) -> Result<Value, PlanningError> {
    let mut value = match command {
        PlanningCommand::SaveSurveyDraft {
            previous,
            candidate,
            markdown_body,
        } => json!({
            "candidate": candidate,
            "kind": "save_survey_draft",
            "markdown_body": markdown_body,
            "previous": previous,
        }),
        PlanningCommand::SavePlanDraft {
            previous,
            candidate,
            markdown_body,
        } => json!({
            "candidate": candidate,
            "kind": "save_plan_draft",
            "markdown_body": markdown_body,
            "previous": previous,
        }),
        PlanningCommand::FreezePlan {
            previous,
            candidate,
            markdown_body,
        } => json!({
            "candidate": candidate,
            "kind": "freeze_plan",
            "markdown_body": markdown_body,
            "previous": previous,
        }),
        PlanningCommand::ReviseFrozenPlan {
            authorization,
            candidate,
            markdown_body,
        } => json!({
            "authorization": {
                "changes_requested_review_root": authorization.changes_requested_review_root(),
                "finding_batch_root": authorization.finding_batch_root(),
                "previous_frozen": authorization.previous_frozen(),
                "previous_semantic_digest": authorization.previous_semantic_digest(),
                "replacement_semantic_digest": authorization.replacement_semantic_digest(),
                "workspace_binding_digest": authorization.workspace_binding_digest(),
            },
            "candidate": candidate,
            "kind": "revise_frozen_plan",
            "markdown_body": markdown_body,
        }),
        PlanningCommand::ApprovePlan {
            authorization,
            candidate,
            markdown_body,
        } => json!({
            "authorization": {
                "candidate_semantic_digest": authorization.candidate_semantic_digest(),
                "publication_decision_root": authorization.publication_decision_root(),
                "review_coverage_root": authorization.review_coverage_root(),
                "reviewed_frozen": authorization.reviewed_frozen(),
                "workspace_binding_digest": authorization.workspace_binding_digest(),
            },
            "candidate": candidate,
            "kind": "approve_plan",
            "markdown_body": markdown_body,
        }),
        PlanningCommand::SupersedePlan {
            authorization,
            candidate,
            markdown_body,
        } => json!({
            "authorization": {
                "candidate_semantic_digest": authorization.candidate_semantic_digest(),
                "previous_approved": authorization.previous_approved(),
                "supersession_decision_root": authorization.supersession_decision_root(),
            },
            "candidate": candidate,
            "kind": "supersede_plan",
            "markdown_body": markdown_body,
        }),
        PlanningCommand::SelectPlan {
            previous_selection,
            selected_plan,
        } => json!({
            "kind": "select_plan",
            "previous_selection": previous_selection,
            "selected_plan": selected_plan,
        }),
    };
    if let Some(proof) = command_review_provenance(command) {
        value["authorization"]["review_provenance"] = json_value(proof)?;
    }
    Ok(value)
}

fn confirmation_value(confirmation: &HumanConfirmation) -> Result<Value, PlanningError> {
    Ok(json!({
        "actor": confirmation.actor,
        "statement": confirmation.statement,
    }))
}

fn parse_confirmation(value: &Value) -> Result<HumanConfirmation, PlanningError> {
    let object = value
        .as_object()
        .ok_or_else(|| invalid_event("confirmation must be an object"))?;
    expect_keys(object, ["actor", "statement"])?;
    let actor_bytes = canonicalize_json_value_v1(required(object, "actor")?)
        .map_err(|error| invalid_event(error.to_string()))?;
    Ok(HumanConfirmation {
        actor: ActorRef::from_json_v1(&actor_bytes)
            .map_err(|error| invalid_event(error.to_string()))?,
        statement: ValidatedText::new(parse_string(required(object, "statement")?)?)
            .map_err(|error| invalid_event(error.to_string()))?,
    })
}

pub(super) fn validate_artifact_semantic(
    semantic_json: &CanonicalJson,
    reference: &ArtifactRef,
    payload: &DeclarationPayload,
) -> Result<(), PlanningError> {
    let expected = Compiler::semantic_projection(payload)
        .map_err(|error| PlanningError::new(PlanningErrorCode::InvalidEvent, error.to_string()))?;
    if expected != semantic_json.as_bytes() || sha256(&expected) != reference.semantic_digest {
        return Err(invalid_event(
            "artifact semantic projection does not match the engine encoder",
        ));
    }
    Ok(())
}

fn parse_plan_ref(value: &Value) -> Result<PlanRef, PlanningError> {
    let bytes =
        canonicalize_json_value_v1(value).map_err(|error| invalid_event(error.to_string()))?;
    PlanRef::from_json_v1(&bytes).map_err(|error| invalid_event(error.to_string()))
}

pub(super) fn parse_optional_plan_ref(value: &Value) -> Result<Option<PlanRef>, PlanningError> {
    if value.is_null() {
        Ok(None)
    } else {
        parse_plan_ref(value).map(Some)
    }
}

pub(crate) fn command_review_provenance(
    command: &PlanningCommand,
) -> Option<&crate::identity::PlanReviewProvenance> {
    match command {
        PlanningCommand::ApprovePlan { authorization, .. } => authorization.review_provenance(),
        PlanningCommand::ReviseFrozenPlan { authorization, .. } => {
            authorization.review_provenance()
        }
        _ => None,
    }
}

fn decode_review_provenance(
    value: &Map<String, Value>,
) -> Result<Option<crate::identity::PlanReviewProvenance>, PlanningError> {
    if value["schema_version"] == 1
        || (value["schema_version"] == 3
            && value["transition"] == "revise_frozen"
            && !value.contains_key("review_provenance"))
    {
        // A first modern successor may carry a legacy negative authorization.
        // bind_participants must verify the original predecessor has no modern
        // basis. Approval still requires modern provenance; null is not absence.
        return Ok(None);
    }
    crate::identity::PlanReviewProvenance::from_json(
        value["schema_version"]
            .as_u64()
            .ok_or_else(|| invalid_event("review provenance version"))?,
        required(value, "review_provenance")?.clone(),
    )
    .map(Some)
    .map_err(invalid_event)
}

fn parse_survey_ref(value: &Value) -> Result<SurveyRevisionRef, PlanningError> {
    let object = value
        .as_object()
        .ok_or_else(|| invalid_event("SurveyRevisionRef must be an object"))?;
    expect_keys(object, ["revision", "survey_id"])?;
    let survey_id = parse_string(required(object, "survey_id")?)?;
    let revision = required(object, "revision")?
        .as_u64()
        .ok_or_else(|| invalid_event("Survey revision must be a u64"))?;
    Ok(SurveyRevisionRef {
        survey_id: keelume_model::SurveyId::new(survey_id)
            .map_err(|error| invalid_event(error.to_string()))?,
        revision: Revision::new(revision).map_err(|error| invalid_event(error.to_string()))?,
    })
}

fn parse_optional_survey_ref(value: &Value) -> Result<Option<SurveyRevisionRef>, PlanningError> {
    if value.is_null() {
        Ok(None)
    } else {
        parse_survey_ref(value).map(Some)
    }
}

fn parse_digest(value: &Value) -> Result<Sha256Digest, PlanningError> {
    Sha256Digest::new(parse_string(value)?).map_err(|error| invalid_event(error.to_string()))
}

fn parse_string(value: &Value) -> Result<&str, PlanningError> {
    value
        .as_str()
        .ok_or_else(|| invalid_event("expected JSON string"))
}

fn required<'a>(object: &'a Map<String, Value>, key: &str) -> Result<&'a Value, PlanningError> {
    object
        .get(key)
        .ok_or_else(|| invalid_event(format!("missing required field {key}")))
}

fn expect_keys<'a>(
    object: &Map<String, Value>,
    expected: impl IntoIterator<Item = &'a str>,
) -> Result<(), PlanningError> {
    let expected = expected.into_iter().collect::<BTreeSet<_>>();
    let actual = object.keys().map(String::as_str).collect::<BTreeSet<_>>();
    if actual == expected {
        Ok(())
    } else {
        Err(invalid_event(format!(
            "payload keys differ: expected {expected:?}, actual {actual:?}"
        )))
    }
}

fn json_value(value: &impl Serialize) -> Result<Value, PlanningError> {
    serde_json::to_value(value)
        .map_err(|error| PlanningError::new(PlanningErrorCode::InvalidEvent, error.to_string()))
}

fn invalid_event(detail: impl Into<String>) -> PlanningError {
    PlanningError::new(PlanningErrorCode::InvalidEvent, detail)
}

pub(crate) fn declaration_payload(command: &PlanningCommand) -> Option<DeclarationPayload> {
    match command {
        PlanningCommand::SaveSurveyDraft { candidate, .. } => {
            Some(DeclarationPayload::Survey(candidate.clone()))
        }
        PlanningCommand::SavePlanDraft { candidate, .. }
        | PlanningCommand::FreezePlan { candidate, .. }
        | PlanningCommand::ReviseFrozenPlan { candidate, .. }
        | PlanningCommand::ApprovePlan { candidate, .. }
        | PlanningCommand::SupersedePlan { candidate, .. } => {
            Some(DeclarationPayload::Plan(candidate.clone()))
        }
        PlanningCommand::SelectPlan { .. } => None,
    }
}

pub(crate) fn markdown_body(command: &PlanningCommand) -> Option<&str> {
    match command {
        PlanningCommand::SaveSurveyDraft { markdown_body, .. }
        | PlanningCommand::SavePlanDraft { markdown_body, .. }
        | PlanningCommand::FreezePlan { markdown_body, .. }
        | PlanningCommand::ReviseFrozenPlan { markdown_body, .. }
        | PlanningCommand::ApprovePlan { markdown_body, .. }
        | PlanningCommand::SupersedePlan { markdown_body, .. } => Some(markdown_body),
        PlanningCommand::SelectPlan { .. } => None,
    }
}

pub(crate) fn action_for(transition: &ValidatedTransition) -> &'static str {
    match transition {
        ValidatedTransition::Survey { .. } => SURVEY_ACTION,
        ValidatedTransition::Plan { .. } => PLAN_ACTION,
        ValidatedTransition::Selection { .. } => SELECTION_ACTION,
    }
}

pub(crate) fn subjects_for(transition: &ValidatedTransition) -> Vec<ObjectRef> {
    match transition {
        ValidatedTransition::Survey { .. } => Vec::new(),
        ValidatedTransition::Plan { candidate, .. }
        | ValidatedTransition::Selection {
            selected_plan: candidate,
            ..
        } => vec![ObjectRef::PlanRevision {
            plan_id: candidate.plan_id.clone(),
            revision: candidate.revision,
        }],
    }
}

fn parse_operation_epoch(value: &Value) -> Result<keelume_model::OperationEpoch, PlanningError> {
    let epoch = value
        .as_u64()
        .ok_or_else(|| declared_invalid("operation_epoch must be a positive integer"))?;
    keelume_model::OperationEpoch::new(epoch).map_err(|error| declared_invalid(error.to_string()))
}
