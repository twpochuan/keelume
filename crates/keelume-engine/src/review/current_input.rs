//! Strict compact support declarations for current Review. No raw-output store.

use std::collections::BTreeSet;

use keelume_model::canonical::CanonicalPayload;
use keelume_model::{
    DeclaredRef, GenerationId, OperationEpoch, PlanRef, ProjectId, ReviewVerdict, Sha256Digest,
    ValidatedText,
};
use serde::Serialize;
use serde_json::{Value, json};

use super::result::{
    declared_array, declared_digest, declared_disposition, declared_error, declared_event_payload,
    declared_keys, declared_object, declared_obligation, declared_optional_text, declared_plan_ref,
    declared_required, declared_slot, declared_string, declared_text, declared_u64,
    validate_support_uses,
};
use super::{
    PlanFindingDispositionV1, PlanReviewFindingDraftV1, PlanReviewPassedObligationV1,
    PlanReviewRouteV1, ReviewErrorV1, ReviewSlotKeyV1,
};

/// A caller declaration of the supporting source's kind, never verification,
/// formal Evidence, a native identity, or an independently obtained human grant.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewSupportObservationV2 {
    ReviewerJudgment,
    ToolObservation,
    HumanDecision,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PlanReviewSupportContextV2 {
    observation_kind: ReviewSupportObservationV2,
    source_kind: ValidatedText,
    source_locator: ValidatedText,
    conclusion: ValidatedText,
    limitations: ValidatedText,
    material_digest: Option<Sha256Digest>,
    diagnostic_location: Option<ValidatedText>,
}

impl PlanReviewSupportContextV2 {
    fn decode(value: &Value) -> Result<Self, ReviewErrorV1> {
        let object = declared_object(value)?;
        declared_keys(
            object,
            &[
                "observation_kind",
                "source_kind",
                "source_locator",
                "conclusion",
                "limitations",
                "material_digest",
                "diagnostic_location",
            ],
        )?;
        let get = |key| declared_required(object, key);
        let observation_kind = match declared_string(get("observation_kind")?)? {
            "reviewer_judgment" => ReviewSupportObservationV2::ReviewerJudgment,
            "tool_observation" => ReviewSupportObservationV2::ToolObservation,
            "human_decision" => ReviewSupportObservationV2::HumanDecision,
            _ => {
                return Err(declared_error(
                    "unsupported declared support observation kind",
                ));
            }
        };
        let material_digest = match get("material_digest")? {
            Value::Null => None,
            value => Some(declared_digest(value)?),
        };
        Ok(Self {
            observation_kind,
            source_kind: declared_text(get("source_kind")?)?,
            source_locator: declared_text(get("source_locator")?)?,
            conclusion: declared_text(get("conclusion")?)?,
            limitations: declared_text(get("limitations")?)?,
            material_digest,
            diagnostic_location: declared_optional_text(get("diagnostic_location")?)?,
        })
    }
}

/// Only the courier is omitted from complete semantics. Compact support is
/// still semantic input: changing any conclusion, binding or limit conflicts.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PlanReviewRequestV2 {
    pub(super) protocol: String,
    pub(super) schema_version: u64,
    pub(super) generation_id: GenerationId,
    pub(super) project_id: ProjectId,
    pub(super) operation_epoch: OperationEpoch,
    pub(super) operation_id: Sha256Digest,
    pub(super) route: PlanReviewRouteV1,
    pub(super) workspace_binding_digest: Sha256Digest,
    pub(super) candidate_ref: PlanRef,
    pub(super) candidate_root: Sha256Digest,
    pub(super) participant_basis_root: Sha256Digest,
    pub(super) review_coverage_root: Sha256Digest,
    pub(super) packet_root: Sha256Digest,
    pub(super) slot: ReviewSlotKeyV1,
    pub(super) reviewer_reference: DeclaredRef,
    pub(super) expected_planning_root: Sha256Digest,
    pub(super) expected_review_state_root: Sha256Digest,
    pub(super) predecessor_batch_root: Sha256Digest,
    pub(super) verdict: ReviewVerdict,
    pub(super) summary: ValidatedText,
    pub(super) passed_obligations: Vec<PlanReviewPassedObligationV1>,
    pub(super) findings: Vec<PlanReviewFindingDraftV1>,
    pub(super) predecessor_dispositions: Vec<PlanFindingDispositionV1>,
    pub(super) supporting_context: Vec<PlanReviewSupportContextV2>,
    pub(super) courier_reference: DeclaredRef,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) previous_result_root: Option<Sha256Digest>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) correction_reason: Option<ValidatedText>,
}

impl PlanReviewRequestV2 {
    pub fn from_json(bytes: &[u8]) -> Result<Self, ReviewErrorV1> {
        let value = keelume_model::canonical::parse_json_strict(bytes)
            .map_err(|error| declared_error(error.to_string()))?;
        let object = declared_object(&value)?;
        let get = |key| declared_required(object, key);
        let route = match declared_string(get("route")?)? {
            "plan_review_record" => PlanReviewRouteV1::Record,
            "plan_review_correct" => PlanReviewRouteV1::Correct,
            _ => return Err(declared_error("unsupported current Plan review route")),
        };
        let mut keys = vec![
            "protocol",
            "schema_version",
            "generation_id",
            "project_id",
            "operation_epoch",
            "operation_id",
            "route",
            "workspace_binding_digest",
            "candidate_ref",
            "candidate_root",
            "participant_basis_root",
            "review_coverage_root",
            "packet_root",
            "slot",
            "reviewer_reference",
            "expected_planning_root",
            "expected_review_state_root",
            "predecessor_batch_root",
            "verdict",
            "summary",
            "passed_obligations",
            "findings",
            "predecessor_dispositions",
            "supporting_context",
            "courier_reference",
        ];
        if route == PlanReviewRouteV1::Correct {
            keys.extend(["previous_result_root", "correction_reason"]);
        }
        declared_keys(object, &keys)?;
        if declared_string(get("protocol")?)? != keelume_model::NG_PROTOCOL
            || declared_u64(get("schema_version")?)? != 3
        {
            return Err(declared_error(
                "current Plan review requires keelume/1 schema_version 3",
            ));
        }
        let passed_obligations = declared_array(get("passed_obligations")?)?
            .iter()
            .map(|value| {
                let row = declared_object(value)?;
                declared_keys(row, &["obligation_key", "obligation_root"])?;
                Ok(PlanReviewPassedObligationV1 {
                    obligation_key: declared_obligation(declared_required(row, "obligation_key")?)?,
                    obligation_root: declared_digest(declared_required(row, "obligation_root")?)?,
                })
            })
            .collect::<Result<Vec<_>, ReviewErrorV1>>()?;
        let findings = declared_array(get("findings")?)?
            .iter()
            .map(|value| {
                let row = declared_object(value)?;
                declared_keys(
                    row,
                    &["obligation_key", "obligation_root", "severity", "summary"],
                )?;
                let severity = match declared_string(declared_required(row, "severity")?)? {
                    "minor" => keelume_model::FindingSeverity::Minor,
                    "major" => keelume_model::FindingSeverity::Major,
                    "blocking" => keelume_model::FindingSeverity::Blocking,
                    _ => return Err(declared_error("unknown finding severity")),
                };
                Ok(PlanReviewFindingDraftV1 {
                    obligation_key: declared_obligation(declared_required(row, "obligation_key")?)?,
                    obligation_root: declared_digest(declared_required(row, "obligation_root")?)?,
                    severity,
                    summary: declared_text(declared_required(row, "summary")?)?,
                })
            })
            .collect::<Result<Vec<_>, ReviewErrorV1>>()?;
        let verdict = match declared_string(get("verdict")?)? {
            "pass" => ReviewVerdict::Pass,
            "changes_requested" => ReviewVerdict::ChangesRequested,
            _ => return Err(declared_error("unknown review verdict")),
        };
        let (previous_result_root, correction_reason) = if route == PlanReviewRouteV1::Correct {
            (
                Some(declared_digest(get("previous_result_root")?)?),
                Some(declared_text(get("correction_reason")?)?),
            )
        } else {
            (None, None)
        };
        let request = Self {
            protocol: keelume_model::NG_PROTOCOL.into(),
            schema_version: 3,
            generation_id: GenerationId::new(declared_string(get("generation_id")?)?)
                .map_err(|e| declared_error(e.to_string()))?,
            project_id: ProjectId::new(declared_string(get("project_id")?)?)
                .map_err(|e| declared_error(e.to_string()))?,
            operation_epoch: OperationEpoch::new(declared_u64(get("operation_epoch")?)?)
                .map_err(|error| declared_error(error.to_string()))?,
            operation_id: declared_digest(get("operation_id")?)?,
            route,
            workspace_binding_digest: declared_digest(get("workspace_binding_digest")?)?,
            candidate_ref: declared_plan_ref(get("candidate_ref")?)?,
            candidate_root: declared_digest(get("candidate_root")?)?,
            participant_basis_root: declared_digest(get("participant_basis_root")?)?,
            review_coverage_root: declared_digest(get("review_coverage_root")?)?,
            packet_root: declared_digest(get("packet_root")?)?,
            slot: declared_slot(get("slot")?)?,
            reviewer_reference: DeclaredRef::new(declared_string(get("reviewer_reference")?)?)
                .map_err(|e| declared_error(e.to_string()))?,
            expected_planning_root: declared_digest(get("expected_planning_root")?)?,
            expected_review_state_root: declared_digest(get("expected_review_state_root")?)?,
            predecessor_batch_root: declared_digest(get("predecessor_batch_root")?)?,
            verdict,
            summary: declared_text(get("summary")?)?,
            passed_obligations,
            findings,
            predecessor_dispositions: declared_array(get("predecessor_dispositions")?)?
                .iter()
                .map(declared_disposition)
                .collect::<Result<_, _>>()?,
            supporting_context: declared_array(get("supporting_context")?)?
                .iter()
                .map(PlanReviewSupportContextV2::decode)
                .collect::<Result<_, _>>()?,
            courier_reference: DeclaredRef::new(declared_string(get("courier_reference")?)?)
                .map_err(|e| declared_error(e.to_string()))?,
            previous_result_root,
            correction_reason,
        };
        validate_support_uses(
            &request.candidate_ref,
            &request.candidate_root,
            &request.predecessor_dispositions,
            request.supporting_context.len(),
        )?;
        let mut seen = BTreeSet::new();
        for support in &request.supporting_context {
            if !seen.insert(declared_event_payload(&json!(support))?.as_bytes().to_vec()) {
                return Err(declared_error("duplicate compact support context"));
            }
        }
        Ok(request)
    }

    pub fn canonical_request(&self) -> Result<CanonicalPayload, ReviewErrorV1> {
        declared_event_payload(&json!(self))
    }
    pub fn semantic_projection(&self) -> Result<CanonicalPayload, ReviewErrorV1> {
        let mut value = json!(self);
        value
            .as_object_mut()
            .expect("closed Review request")
            .remove("courier_reference");
        declared_event_payload(&value)
    }
    pub fn request_digest(&self) -> Result<Sha256Digest, ReviewErrorV1> {
        Ok(crate::compile::sha256(
            self.semantic_projection()?.as_bytes(),
        ))
    }
    pub fn generation_id(&self) -> &GenerationId {
        &self.generation_id
    }
    pub fn project_id(&self) -> &ProjectId {
        &self.project_id
    }
    pub fn operation_epoch(&self) -> OperationEpoch {
        self.operation_epoch
    }
    pub fn operation_key(&self) -> keelume_model::event::OperationKey {
        keelume_model::event::OperationKey {
            generation_id: self.generation_id.clone(),
            operation_epoch: self.operation_epoch,
            operation_id: self.operation_id.clone(),
        }
    }
    pub fn operation_id(&self) -> &Sha256Digest {
        &self.operation_id
    }
    pub fn route(&self) -> PlanReviewRouteV1 {
        self.route
    }
    pub fn candidate_ref(&self) -> &PlanRef {
        &self.candidate_ref
    }
    pub fn candidate_root(&self) -> &Sha256Digest {
        &self.candidate_root
    }
    pub fn participant_basis_root(&self) -> &Sha256Digest {
        &self.participant_basis_root
    }
    pub fn review_coverage_root(&self) -> &Sha256Digest {
        &self.review_coverage_root
    }
    pub fn packet_root(&self) -> &Sha256Digest {
        &self.packet_root
    }
    pub fn slot(&self) -> ReviewSlotKeyV1 {
        self.slot
    }
    pub fn reviewer_reference(&self) -> &DeclaredRef {
        &self.reviewer_reference
    }
    pub fn courier_reference(&self) -> &DeclaredRef {
        &self.courier_reference
    }
    pub fn workspace_binding_digest(&self) -> &Sha256Digest {
        &self.workspace_binding_digest
    }
    pub fn expected_planning_root(&self) -> &Sha256Digest {
        &self.expected_planning_root
    }
    pub fn expected_review_state_root(&self) -> &Sha256Digest {
        &self.expected_review_state_root
    }
    pub fn supporting_context(&self) -> &[PlanReviewSupportContextV2] {
        &self.supporting_context
    }
    pub fn event_action(&self) -> ValidatedText {
        ValidatedText::new(match self.route {
            PlanReviewRouteV1::Record => super::result::PLAN_REVIEW_RECORDED_ACTION,
            PlanReviewRouteV1::Correct => super::result::PLAN_REVIEW_CORRECTED_ACTION,
        })
        .expect("fixed Review action")
    }
}
