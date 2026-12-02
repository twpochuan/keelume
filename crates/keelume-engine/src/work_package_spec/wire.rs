use keelume_model::artifact::ArtifactRef;
use keelume_model::artifact::PublishedArtifact;
use keelume_model::event::StoredEvent;
use keelume_model::{ActorRef, Sha256Digest, WorkPackageSpecRef, canonicalize_json_value_v1};
use serde::{Serialize, Serializer, ser::SerializeStruct};
use serde_json::Value;

use super::{
    WorkPackageSpecErrorCodeV1, WorkPackageSpecErrorV1, WorkPackageSpecObjectKeyV1,
    WorkPackageSpecReviewResultV1, WorkPackageSpecRevisionRecordV1, WorkPackageSpecStateV1,
};

pub(crate) const SAVE_DRAFT: &str = "keelume.work_package_spec.draft_saved.v1";
pub(crate) const FREEZE: &str = "keelume.work_package_spec.frozen.v1";
pub(crate) const RECORD_RESULT: &str = "keelume.work_package_spec.review_result_recorded.v1";
pub(crate) const CORRECT_RESULT: &str = "keelume.work_package_spec.review_result_corrected.v1";
pub(crate) const REVISE_FROZEN: &str = "keelume.work_package_spec.frozen_revised.v1";
pub(crate) const APPROVE: &str = "keelume.work_package_spec.approved.v1";

pub(crate) struct DecodedEvent {
    pub command_intent_digest: Option<Sha256Digest>,
    pub expected_state_root: Sha256Digest,
    pub resulting_state_root: Sha256Digest,
    pub work_package_spec_ref: WorkPackageSpecRef,
    pub event_workspace_binding_digest: Sha256Digest,
    pub human_confirmation_root: Option<Sha256Digest>,
    pub command: super::WorkPackageSpecCommandV1,
    pub record: WorkPackageSpecRevisionRecordV1,
}

impl DecodedEvent {
    pub(super) fn modern_metadata(&self) -> Option<super::WorkPackageSpecModernMetadataV3> {
        let command_intent_digest = self.command_intent_digest.clone()?;
        let admission = super::WorkPackageSpecAdmissionV3::Preparation {
            participants: self
                .record
                .participant_basis
                .as_ref()?
                .participants()
                .to_vec(),
        };
        Some(super::WorkPackageSpecModernMetadataV3 {
            command_intent_digest,
            admission,
        })
    }
}

pub(crate) struct PayloadParts<'a> {
    pub command_intent_digest: Option<&'a Sha256Digest>,
    pub action: &'a str,
    pub operation_id: &'a Sha256Digest,
    pub actor: &'a ActorRef,
    pub request_digest: &'a Sha256Digest,
    pub expected_state_root: &'a Sha256Digest,
    pub resulting_state_root: &'a Sha256Digest,
    pub event_workspace_binding_digest: &'a Sha256Digest,
    pub work_package_spec_ref: &'a WorkPackageSpecRef,
    pub artifact_ref: Option<&'a ArtifactRef>,
    pub mutation_quote: &'a super::WorkPackageSpecMutationQuoteV1,
    pub human_confirmation: Option<&'a super::WorkPackageSpecHumanConfirmationV1>,
    pub human_confirmation_root: Option<&'a Sha256Digest>,
    pub record: Option<&'a WorkPackageSpecRevisionRecordV1>,
    pub review_coverage_root: Option<&'a Sha256Digest>,
    pub review_result: Option<&'a WorkPackageSpecReviewResultV1>,
    pub correction_authorization:
        Option<&'a super::WorkPackageSpecCandidateRevisionAuthorizationV1>,
    pub approval_authorization: Option<&'a super::WorkPackageSpecApprovalAuthorizationV1>,
}

pub(crate) fn encode_payload(
    parts: PayloadParts<'_>,
) -> Result<keelume_model::canonical::CanonicalPayload, WorkPackageSpecErrorV1> {
    let mut value = serde_json::json!({
        "schema_version": if parts.command_intent_digest.is_some() { 3 } else if parts.review_result.is_some_and(|r| r.review_identity.is_some()) { 2 } else { 1 },
        "action": parts.action,
        "operation_id": parts.operation_id,
        "actor": parts.actor,
        "request_digest": parts.request_digest,
        "expected_state_root": parts.expected_state_root,
        "resulting_state_root": parts.resulting_state_root,
        "event_workspace_binding_digest": parts.event_workspace_binding_digest,
        "work_package_spec_ref": parts.work_package_spec_ref,
        "artifact_ref": parts.artifact_ref,
        "mutation_quote": parts.mutation_quote,
        "mutation_quote_root": parts.mutation_quote.mutation_quote_root,
        "human_confirmation": parts.human_confirmation,
        "human_confirmation_root": parts.human_confirmation_root,
        "record": parts.record,
        "record_root": parts.record.map(|item| &item.record_root),
        "review_coverage_root": parts.review_coverage_root,
        "review_result": parts.review_result,
        "result_root": parts.review_result.map(|item| &item.result_root),
        "correction_authorization": parts.correction_authorization,
        "correction_authorization_root": parts.correction_authorization.map(|item| &item.authorization_root),
        "approval_authorization": parts.approval_authorization,
        "approval_authorization_root": parts.approval_authorization.map(|item| &item.authorization_root),
    });
    if let Some(intent) = parts.command_intent_digest {
        value["command_intent_digest"] = json_value(intent);
    }
    let _payload_root = super::roots::event_payload_root(&value)?;
    let bytes = canonicalize_json_value_v1(&value).map_err(|_| {
        WorkPackageSpecErrorV1::local(WorkPackageSpecErrorCodeV1::CanonicalizationFailure, None)
    })?;
    keelume_model::canonical::CanonicalPayload::new(bytes)
        .map_err(|error| WorkPackageSpecErrorV1::upstream(format!("store_{}", error.code.as_str())))
}

pub(crate) fn is_work_package_spec_action(action: &str) -> bool {
    matches!(
        action,
        SAVE_DRAFT | FREEZE | RECORD_RESULT | CORRECT_RESULT | REVISE_FROZEN | APPROVE
    )
}

pub(super) fn not_yet_migrated() -> WorkPackageSpecErrorV1 {
    WorkPackageSpecErrorV1::upstream(
        "not_yet_migrated: WorkPackageSpec event binding belongs to NG-002/NG-003",
    )
}

pub(crate) fn invalid_event(event: &StoredEvent) -> WorkPackageSpecErrorV1 {
    WorkPackageSpecErrorV1::local(
        WorkPackageSpecErrorCodeV1::InvalidEvent,
        Some(WorkPackageSpecObjectKeyV1::Event(Some(json_value(
            &event.event_digest,
        )))),
    )
}

pub(crate) fn event_artifact_reference(
    _event: &StoredEvent,
) -> Result<Option<ArtifactRef>, WorkPackageSpecErrorV1> {
    // Retired event binding is not a DeclaredRef conversion or an Exact path.
    Err(not_yet_migrated())
}

pub(crate) fn decode_event(
    _event: &StoredEvent,
    _artifact_observation: Option<&PublishedArtifact>,
) -> Result<DecodedEvent, WorkPackageSpecErrorV1> {
    // Retired event binding is not a DeclaredRef conversion or an Exact path.
    Err(not_yet_migrated())
}

fn validate_request(
    _event: &StoredEvent,
    _stored: &Sha256Digest,
    _expected_state_root: &Sha256Digest,
    _quote: &super::WorkPackageSpecMutationQuoteV1,
    _human_confirmation_root: Option<&Sha256Digest>,
    _binding_digest: &Sha256Digest,
    _command: &super::WorkPackageSpecCommandV1,
    _command_intent_digest: Option<&Sha256Digest>,
) -> Result<(), WorkPackageSpecErrorV1> {
    // Retired event binding is not a DeclaredRef conversion or an Exact path.
    Err(not_yet_migrated())
}

fn json_value<T: Serialize>(value: &T) -> Value {
    serde_json::to_value(value).expect("validated value serializes")
}

impl Serialize for WorkPackageSpecStateV1 {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let (
            records_by_work_package,
            latest_revision_by_work_package,
            latest_approved_by_work_package,
            latest_approved_by_work_package_and_plan,
            review_chains_by_candidate,
        ) = self.canonical_rows();

        let mut state = serializer.serialize_struct("WorkPackageSpecStateV1", 7)?;
        state.serialize_field("project_id", &self.project_id)?;
        state.serialize_field("records_by_work_package", &records_by_work_package)?;
        state.serialize_field(
            "latest_revision_by_work_package",
            &latest_revision_by_work_package,
        )?;
        state.serialize_field(
            "latest_approved_by_work_package",
            &latest_approved_by_work_package,
        )?;
        state.serialize_field(
            "latest_approved_by_work_package_and_plan",
            &latest_approved_by_work_package_and_plan,
        )?;
        state.serialize_field("review_chains_by_candidate", &review_chains_by_candidate)?;
        state.serialize_field("state_root", &self.state_root)?;
        state.end()
    }
}

#[cfg(test)]
pub(super) mod retired_binding_contract {
    use super::*;
    // Called by the owner-local retired-binding test with plain policy observations.
    // Keeping this probe beside the private guard avoids widening production visibility.
    pub(in crate::work_package_spec) fn assert_retired_request_binding_refused(
        event: &StoredEvent,
        envelope: &super::super::WorkPackageSpecCommandEnvelopeV1,
        quote: &super::super::WorkPackageSpecMutationQuoteV1,
        record: &WorkPackageSpecRevisionRecordV1,
    ) {
        let error = validate_request(
            event,
            &Sha256Digest::zero(),
            &envelope.expected_state_root,
            quote,
            None,
            &record.event_workspace_binding_digest,
            &envelope.command,
            None,
        )
        .unwrap_err();
        assert_eq!(
            error.code,
            WorkPackageSpecErrorCodeV1::UpstreamContractViolation
        );
        assert!(error.detail.contains("not_yet_migrated:"));
    }
}
