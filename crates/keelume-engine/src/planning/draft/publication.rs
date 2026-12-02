use keelume_model::artifact::{ArtifactRef, PlanCandidatePublicationBindingV1, PublishedArtifact};
use keelume_model::canonical::{CanonicalJson, CanonicalPayload};
use keelume_model::declaration::DeclarationPayload;
use keelume_model::event::{EventReceipt, StoredEvent};
use keelume_model::{ActorRef, ObjectRef, Sha256Digest, ValidatedText, WorkspaceBinding};

use super::{
    PlanningCommand, PlanningCommandEnvelope, PlanningError, PlanningErrorCode,
    PlanningPublicationBasis, PlanningReceipt, PlanningReplayV1, PlanningState,
    ReplayedPlanningEventV1, codec,
    reducer::{ValidatedTransition, apply_transition, validate_command},
    replay,
};
use crate::Compiler;

#[derive(Clone, Debug)]
pub struct PreparedPlanDecisionV1 {
    pub(super) previous: PlanningState,
    pub(super) project: keelume_model::Project,
    pub(super) request: super::PlanDecisionRequestV1,
    pub(super) approval: Option<super::DeclaredPlanApprovalV1>,
    pub(super) semantic_json: Option<CanonicalJson>,
    pub(super) resolved_grant: Option<super::PlanDecisionGrantV1>,
    pub(super) observation: super::PlanAdmissionObservationV1,
}

#[derive(Clone, Debug)]
pub struct PreparedPlanDecisionEventV1 {
    pub(super) request: super::PlanDecisionRequestV1,
    pub(super) next: PlanningState,
    pub(super) resolved_grant: Option<super::PlanDecisionGrantV1>,
    pub(super) observation: super::PlanAdmissionObservationV1,
    artifact: Option<ArtifactRef>,
    payload: CanonicalPayload,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct PlanDecisionReceiptV1 {
    protocol: String,
    schema_version: u64,
    generation_id: keelume_model::GenerationId,
    project_id: keelume_model::ProjectId,
    operation_id: Sha256Digest,
    route: super::PlanDecisionRouteV1,
    target: keelume_model::PlanRef,
    request_digest: Sha256Digest,
    artifact: Option<ArtifactRef>,
    selected_plan: Option<keelume_model::PlanRef>,
    planning_root: super::PlanningStateRoot,
    event: EventReceipt,
}
impl PlanDecisionReceiptV1 {
    pub fn event(&self) -> &EventReceipt {
        &self.event
    }
    pub fn planning_root(&self) -> &super::PlanningStateRoot {
        &self.planning_root
    }
    pub fn request_digest(&self) -> &Sha256Digest {
        &self.request_digest
    }
    pub fn artifact(&self) -> Option<&ArtifactRef> {
        self.artifact.as_ref()
    }
}

impl PlanningReplayV1 {
    fn require_missing_decision(
        &self,
        request: &super::PlanDecisionRequestV1,
    ) -> Result<(), PlanningError> {
        if self
            .declared_decisions
            .iter()
            .any(|row| row.request.operation_id() == request.operation_id())
            || self
                .state()
                .plans
                .values()
                .flatten()
                .filter_map(|row| row.declared.as_ref())
                .any(|row| row.request.operation_id() == request.operation_id())
        {
            return Err(PlanningError::new(
                PlanningErrorCode::OperationConflict,
                "operation already exists; resolve the complete historical original before Missing admission",
            ));
        }
        Ok(())
    }

    pub fn prepare_approval(
        &self,
        subject: &super::CheckedPlanApprovalV1,
        qualification: &super::PlanApprovalReviewQualificationV1,
        observation: super::PlanAdmissionObservationV1,
    ) -> Result<PreparedPlanDecisionV1, PlanningError> {
        let request = super::PlanDecisionRequestV1::Approval(subject.request.clone());
        self.require_missing_decision(&request)?;
        let origin = self.declared_review_origin(
            &subject.request.frozen_ref,
            request.workspace_binding_digest(),
        )?;
        if origin.record() != subject.origin().record()
            || origin.source_event() != subject.origin().source_event()
            || origin.planning_root() != subject.origin().planning_root()
            || qualification.binding.request_digest != request.request_digest()?
            || &qualification.binding.planning_root != origin.planning_root()
        {
            return Err(PlanningError::new(
                PlanningErrorCode::PublicationRequired,
                "approval qualification/checked subject does not belong to this current exact Planning prefix",
            ));
        }
        let resolved_grant = super::reducer::resolve_plan_decision(
            &request,
            &observation,
            &super::PlanDecisionAuthorityV2::from_completed(&self.declared_decisions)?,
        )?;
        let approval = super::DeclaredPlanApprovalV1 {
            request: subject.request.clone(),
            candidate_root: subject.request.candidate_content_root()?,
            participant_basis: origin.participant_basis().clone(),
            review_binding: qualification.binding.clone(),
            resolved_grant: resolved_grant.clone(),
            observation: observation.clone(),
        };
        let semantic_json = CanonicalJson::new(
            Compiler::semantic_projection(&DeclarationPayload::Plan(
                subject.request.candidate.clone(),
            ))
            .map_err(|error| {
                PlanningError::new(PlanningErrorCode::InvalidRequest, error.to_string())
            })?,
        )
        .map_err(|error| {
            PlanningError::new(PlanningErrorCode::InvalidRequest, error.to_string())
        })?;
        Ok(PreparedPlanDecisionV1 {
            previous: self.state().clone(),
            project: origin.project().clone(),
            request,
            approval: Some(approval),
            semantic_json: Some(semantic_json),
            resolved_grant,
            observation,
        })
    }

    pub fn prepare_selection(
        &self,
        request: &super::PlanSelectionRequestV1,
        workspace: &Sha256Digest,
        observation: super::PlanAdmissionObservationV1,
    ) -> Result<PreparedPlanDecisionV1, PlanningError> {
        let full = super::PlanDecisionRequestV1::Selection(request.clone());
        self.require_missing_decision(&full)?;
        self.check_selection(request, workspace)?;
        let resolved_grant = super::reducer::resolve_plan_decision(
            &full,
            &observation,
            &super::PlanDecisionAuthorityV2::from_completed(&self.declared_decisions)?,
        )?;
        Ok(PreparedPlanDecisionV1 {
            previous: self.state().clone(),
            project: self.declared_project()?.0.clone(),
            request: full,
            approval: None,
            semantic_json: None,
            resolved_grant,
            observation,
        })
    }
}

impl PreparedPlanDecisionV1 {
    pub fn resolved_grant(&self) -> Option<&super::PlanDecisionGrantV1> {
        self.resolved_grant.as_ref()
    }
    pub fn request(&self) -> &super::PlanDecisionRequestV1 {
        &self.request
    }
    pub fn declaration(&self) -> Option<DeclarationPayload> {
        self.approval
            .as_ref()
            .map(|row| DeclarationPayload::Plan(row.request.candidate.clone()))
    }
    pub fn semantic_json(&self) -> Option<&CanonicalJson> {
        self.semantic_json.as_ref()
    }
    pub fn markdown_body(&self) -> Option<&str> {
        self.approval
            .as_ref()
            .map(|row| row.request.markdown_body.as_str())
    }
    pub fn publication_binding(
        &self,
    ) -> Result<Option<PlanCandidatePublicationBindingV1>, PlanningError> {
        if self.approval.is_none() {
            return Ok(None);
        }
        Ok(Some(PlanCandidatePublicationBindingV1 {
            operation_epoch: self.request.operation_epoch(),
            operation_id: self.request.operation_id().clone(),
            request_digest: self.request.request_digest()?,
        }))
    }
    pub fn bind_artifact(
        &self,
        artifact: Option<&PublishedArtifact>,
    ) -> Result<PreparedPlanDecisionEventV1, PlanningError> {
        let mut next = self.previous.clone();
        match (&self.request, &self.approval, &self.semantic_json, artifact) {
            (
                super::PlanDecisionRequestV1::Approval(request),
                Some(approval),
                Some(semantic),
                Some(artifact),
            ) => {
                let expected = format!(
                    ".keelume/plans/{}/revisions/{}.md",
                    request.candidate.id.as_str(),
                    request.candidate.revision.get()
                );
                if artifact.reference.protocol != keelume_model::NG_PROTOCOL
                    || &artifact.reference.generation_id != self.request.generation_id()
                    || artifact.reference.path != expected
                    || artifact.reference.content_digest
                        != codec::declared_digest(&serde_json::json!(request.candidate))?
                    || artifact.reference.semantic_digest
                        != crate::compile::sha256(semantic.as_bytes())
                    || artifact.plan_candidate_publication != self.publication_binding()?
                    || artifact.project_init.is_some()
                    || Some(&artifact.payload) != self.declaration().as_ref()
                    || &artifact.semantic_json != semantic
                    || artifact.markdown_body != request.markdown_body
                {
                    return Err(PlanningError::new(
                        PlanningErrorCode::InvalidEvent,
                        "artifact differs from the complete admitted Approved publication original",
                    ));
                }
                next.plans
                    .entry(request.candidate.id.clone())
                    .or_default()
                    .push(super::PlanRevisionRecord {
                        reference: self.request.target(),
                        state: keelume_model::DeclarationState::Approved,
                        artifact: artifact.reference.clone(),
                        semantic_digest: artifact.reference.semantic_digest.clone(),
                        previous: Some(request.frozen_ref.clone()),
                        participant_basis: None,
                        declared: None,
                        declared_approval: Some(approval.clone()),
                    });
            }
            (super::PlanDecisionRequestV1::Selection(request), None, None, None) => {
                next.selected_plan = Some(request.selected_plan.clone());
            }
            _ => {
                return Err(PlanningError::new(
                    PlanningErrorCode::InvalidEvent,
                    "approval requires its exact artifact; selection must not publish an artifact",
                ));
            }
        }
        next.root = super::reducer::declared_state_root(
            &self.project,
            self.request.generation_id(),
            &next,
        )?;
        let payload = codec::declared_payload(&serde_json::json!({
            "protocol":keelume_model::NG_PROTOCOL, "schema_version":1,
            "request":self.request, "request_digest":self.request.request_digest()?,
            "observation":self.observation, "resolved_grant":self.resolved_grant,
            "review_binding":self.approval.as_ref().map(|row| &row.review_binding),
            "candidate_content_root":self.approval.as_ref().map(|row| &row.candidate_root),
            "participant_basis":self.approval.as_ref().map(|row| &row.participant_basis),
            "resulting_planning_root":next.root, "resulting_selected_plan":next.selected_plan,
        }))?;
        Ok(PreparedPlanDecisionEventV1 {
            request: self.request.clone(),
            next,
            resolved_grant: self.resolved_grant.clone(),
            observation: self.observation.clone(),
            artifact: artifact.map(|value| value.reference.clone()),
            payload,
        })
    }
}

impl PreparedPlanDecisionEventV1 {
    pub fn request(&self) -> &super::PlanDecisionRequestV1 {
        &self.request
    }
    pub fn operation_id(&self) -> &Sha256Digest {
        self.request.operation_id()
    }
    pub fn generation_id(&self) -> &keelume_model::GenerationId {
        self.request.generation_id()
    }
    pub fn actor_reference(&self) -> &keelume_model::DeclaredRef {
        self.request.actor_reference()
    }
    pub fn observation(&self) -> &super::PlanAdmissionObservationV1 {
        &self.observation
    }
    pub fn artifact(&self) -> Option<&ArtifactRef> {
        self.artifact.as_ref()
    }
    pub fn event_artifacts(&self) -> Vec<ArtifactRef> {
        self.artifact.iter().cloned().collect()
    }
    pub fn event_action(&self) -> ValidatedText {
        ValidatedText::new(match self.request.route() {
            super::PlanDecisionRouteV1::PlanApprove => codec::DECLARED_APPROVAL_ACTION,
            super::PlanDecisionRouteV1::PlanSelect => codec::DECLARED_SELECTION_ACTION,
        })
        .expect("fixed owner action")
    }
    pub fn event_subjects(&self) -> Vec<ObjectRef> {
        let target = self.request.target();
        vec![ObjectRef::PlanRevision {
            plan_id: target.plan_id,
            revision: target.revision,
        }]
    }
    pub fn event_payload(&self) -> &CanonicalPayload {
        &self.payload
    }
    pub fn resulting_planning_root(&self) -> &super::PlanningStateRoot {
        &self.next.root
    }
    pub fn completed_receipt(
        &self,
        event: &StoredEvent,
    ) -> Result<PlanDecisionReceiptV1, PlanningError> {
        let (request, observation) = codec::declared_decision_event(event)?;
        if request != self.request
            || observation != self.observation
            || event.payload != self.payload
            || event.artifacts != self.event_artifacts()
        {
            return Err(PlanningError::new(
                PlanningErrorCode::InvalidEvent,
                "decision event differs from complete admitted original/effects/observation",
            ));
        }
        Ok(PlanDecisionReceiptV1 {
            protocol: keelume_model::NG_PROTOCOL.into(),
            schema_version: 1,
            generation_id: self.request.generation_id().clone(),
            project_id: self.request.project_id().clone(),
            operation_id: self.request.operation_id().clone(),
            route: self.request.route(),
            target: self.request.target(),
            request_digest: self.request.request_digest()?,
            artifact: self.artifact.clone(),
            selected_plan: self.next.selected_plan.clone(),
            planning_root: self.next.root.clone(),
            event: EventReceipt::from(event),
        })
    }
}

/// Complete pure admission at one Planning prefix. No Store lease or receipt.
#[derive(Clone, Debug)]
pub struct PreparedPlanCandidateV1 {
    previous: PlanningState,
    project: keelume_model::Project,
    declared: super::DeclaredPlanRevisionV1,
    semantic_json: CanonicalJson,
    authorization: Option<super::model::DeclaredRevisionAuthorizationBindingV1>,
}

/// Checked event values after binding the exact published/prepared artifact.
#[derive(Clone, Debug)]
pub struct PreparedPlanCandidateEventV1 {
    pub(super) request: super::PlanCandidateRequestV1,
    pub(super) next: PlanningState,
    artifact: ArtifactRef,
    payload: CanonicalPayload,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct PlanCandidateReceiptV1 {
    protocol: String,
    schema_version: u64,
    generation_id: keelume_model::GenerationId,
    project_id: keelume_model::ProjectId,
    operation_id: Sha256Digest,
    route: super::PlanCandidateRouteV1,
    candidate_ref: keelume_model::PlanRef,
    candidate_root: Sha256Digest,
    participant_basis_root: Sha256Digest,
    request_digest: Sha256Digest,
    artifact: ArtifactRef,
    planning_root: super::PlanningStateRoot,
    event: EventReceipt,
}

impl PlanCandidateReceiptV1 {
    pub fn event(&self) -> &EventReceipt {
        &self.event
    }
    pub fn artifact(&self) -> &ArtifactRef {
        &self.artifact
    }
    pub fn planning_root(&self) -> &super::PlanningStateRoot {
        &self.planning_root
    }
    pub fn candidate_root(&self) -> &Sha256Digest {
        &self.candidate_root
    }
    pub fn participant_basis_root(&self) -> &Sha256Digest {
        &self.participant_basis_root
    }
    pub fn request_digest(&self) -> &Sha256Digest {
        &self.request_digest
    }
}

impl PlanningReplayV1 {
    /// Diagnostic recognition only: no request, authorization, membership or
    /// receipt is created. Only the original complete request can later prove
    /// the opaque publication digest via prepare_candidate/bind_artifact.
    pub fn observe_candidate_orphan<'a>(
        &self,
        artifact: &'a PublishedArtifact,
    ) -> Result<&'a PlanCandidatePublicationBindingV1, PlanningError> {
        let (project, generation) = self.declared_project()?;
        let DeclarationPayload::Plan(candidate) = &artifact.payload else {
            return Err(PlanningError::new(
                PlanningErrorCode::InvalidEvent,
                "orphan is not a Plan candidate",
            ));
        };
        let binding = artifact
            .plan_candidate_publication
            .as_ref()
            .ok_or_else(|| {
                PlanningError::new(
                    PlanningErrorCode::InvalidEvent,
                    "orphan has no original publication binding",
                )
            })?;
        let semantic = CanonicalJson::new(
            Compiler::semantic_projection(&artifact.payload).map_err(|error| {
                PlanningError::new(PlanningErrorCode::InvalidEvent, error.to_string())
            })?,
        )
        .map_err(|error| PlanningError::new(PlanningErrorCode::InvalidEvent, error.to_string()))?;
        if artifact.reference.protocol != keelume_model::NG_PROTOCOL
            || &artifact.reference.generation_id != generation
            || artifact.reference.path
                != format!(
                    ".keelume/plans/{}/revisions/{}.md",
                    candidate.id.as_str(),
                    candidate.revision.get()
                )
            || artifact.project_init.is_some()
            || artifact.semantic_json != semantic
            || artifact.reference.semantic_digest != crate::compile::sha256(semantic.as_bytes())
            || artifact.reference.content_digest
                != codec::declared_digest(&serde_json::json!(candidate))?
        {
            return Err(PlanningError::new(
                PlanningErrorCode::InvalidEvent,
                "orphan candidate content/reference mismatch",
            ));
        }
        let previous = self
            .state()
            .plans
            .get(&candidate.id)
            .and_then(|rows| rows.last());
        match previous {
            None if candidate.revision.get() != 1 => {
                return Err(PlanningError::new(
                    PlanningErrorCode::UnknownPreviousRevision,
                    "first orphan candidate must be revision 1",
                ));
            }
            Some(row)
                if row.reference.revision.get().checked_add(1)
                    != Some(candidate.revision.get()) =>
            {
                return Err(PlanningError::new(
                    PlanningErrorCode::RevisionGap,
                    "orphan is not the next candidate revision",
                ));
            }
            _ => {}
        }
        if candidate.state == keelume_model::DeclarationState::Approved {
            let old = previous
                .and_then(|row| row.declared.as_ref())
                .ok_or_else(|| {
                    PlanningError::new(
                        PlanningErrorCode::NotLatestFrozen,
                        "Approved orphan requires the actual Frozen predecessor",
                    )
                })?;
            let mut promoted = old.request.candidate.clone();
            promoted.revision = candidate.revision;
            promoted.state = keelume_model::DeclarationState::Approved;
            if old.request.candidate.state != keelume_model::DeclarationState::Frozen
                || promoted != *candidate
                || old.request.markdown_body != artifact.markdown_body
            {
                return Err(PlanningError::new(
                    PlanningErrorCode::SemanticTransitionChanged,
                    "Approved orphan does not preserve the complete Frozen content",
                ));
            }
            return Ok(binding);
        }
        let route = if candidate.state == keelume_model::DeclarationState::Draft {
            super::PlanCandidateRouteV1::SaveDraft
        } else if previous.is_some_and(|row| row.state == keelume_model::DeclarationState::Frozen) {
            super::PlanCandidateRouteV1::ReviseFrozen
        } else {
            super::PlanCandidateRouteV1::Freeze
        };
        super::reducer::candidate_transition(
            project,
            previous,
            route,
            candidate,
            &artifact.markdown_body,
        )?;
        Ok(binding)
    }

    /// Only Missing reaches here. Exact must be matched against the completed
    /// historical event before applying today's workspace/root checks.
    pub fn prepare_candidate(
        &self,
        request: &super::PlanCandidateRequestV1,
        workspace_binding_digest: &Sha256Digest,
        authorization: Option<&super::CandidateRevisionAuthorization>,
    ) -> Result<PreparedPlanCandidateV1, PlanningError> {
        let (project, generation) = self.declared_project()?;
        if request.generation_id() != generation {
            return Err(PlanningError::new(
                PlanningErrorCode::GenerationMismatch,
                "candidate generation differs from source",
            ));
        }
        if request.expected_planning_root() != &self.state().root {
            return Err(PlanningError::new(
                PlanningErrorCode::StalePlanningRoot,
                "candidate expected Planning root is stale",
            ));
        }
        if request.workspace_binding_digest() != workspace_binding_digest {
            return Err(PlanningError::new(
                PlanningErrorCode::AuthorizationWorkspaceMismatch,
                "candidate workspace binding differs",
            ));
        }
        if self
            .declared_decisions
            .iter()
            .any(|row| row.request.operation_id() == request.operation_id())
            || self
                .state()
                .plans
                .values()
                .flatten()
                .filter_map(|row| row.declared.as_ref())
                .any(|row| row.request.operation_id == request.operation_id)
        {
            return Err(PlanningError::new(
                PlanningErrorCode::OperationConflict,
                "operation already exists; resolve its full original request before Missing admission",
            ));
        }
        let previous = self
            .state()
            .plans
            .get(&request.candidate.id)
            .and_then(|rows| rows.last());
        let declared = super::reducer::prepare_declared_revision(project, previous, request)?;
        if request.route() != super::PlanCandidateRouteV1::SaveDraft {
            self.validate_candidate_correspondence(request)?;
        }
        let authorization = match request.route() {
            super::PlanCandidateRouteV1::ReviseFrozen => {
                let supplied = authorization.and_then(|proof| proof.declared_binding.as_ref())
                    .ok_or_else(|| PlanningError::new(PlanningErrorCode::RevisionAuthorizationRequired,
                        "normal revise requires Review-issued authorization from the original prefix"))?;
                let previous = request.previous().ok_or_else(|| {
                    PlanningError::new(
                        PlanningErrorCode::NotLatestFrozen,
                        "revision predecessor is required",
                    )
                })?;
                let origin = self.declared_review_origin(previous, workspace_binding_digest)?;
                let expected = super::origin::declared_authorization_binding(&origin, &declared)?;
                if supplied != &expected {
                    return Err(PlanningError::new(
                        PlanningErrorCode::RevisionAuthorizationRequired,
                        "revision authorization does not bind this origin/replacement/participation/workspace",
                    ));
                }
                Some(expected)
            }
            _ => {
                if authorization.is_some() {
                    return Err(PlanningError::new(
                        PlanningErrorCode::InvalidRequest,
                        "save/freeze do not accept revision authorization",
                    ));
                }
                None
            }
        };
        let semantic_json = CanonicalJson::new(
            Compiler::semantic_projection(&DeclarationPayload::Plan(request.candidate.clone()))
                .map_err(|error| {
                    PlanningError::new(PlanningErrorCode::InvalidRequest, error.to_string())
                })?,
        )
        .map_err(|error| {
            PlanningError::new(PlanningErrorCode::InvalidRequest, error.to_string())
        })?;
        Ok(PreparedPlanCandidateV1 {
            previous: self.state().clone(),
            project: project.clone(),
            declared,
            semantic_json,
            authorization,
        })
    }
}

/// Exact publication facts shared by preparation and current dependency checks.
/// The caller supplies its already computed semantic projection.
pub(super) struct PlanArtifactFacts<'a> {
    pub generation_id: &'a keelume_model::GenerationId,
    pub operation_epoch: keelume_model::OperationEpoch,
    pub operation_id: &'a Sha256Digest,
    pub request_digest: &'a Sha256Digest,
    pub candidate: &'a keelume_model::PlanRevision,
    pub markdown_body: &'a str,
    pub semantic_json: &'a CanonicalJson,
}

pub(super) fn validate_plan_artifact(
    facts: PlanArtifactFacts<'_>,
    artifact: &PublishedArtifact,
) -> Result<Sha256Digest, PlanningError> {
    let expected_path = format!(
        ".keelume/plans/{}/revisions/{}.md",
        facts.candidate.id.as_str(),
        facts.candidate.revision.get()
    );
    let content_digest = codec::declared_digest(&serde_json::json!(facts.candidate))?;
    let semantic_digest = crate::compile::sha256(facts.semantic_json.as_bytes());
    let publication_binding = PlanCandidatePublicationBindingV1 {
        operation_epoch: facts.operation_epoch,
        operation_id: facts.operation_id.clone(),
        request_digest: facts.request_digest.clone(),
    };
    if artifact.reference.protocol != keelume_model::NG_PROTOCOL
        || &artifact.reference.generation_id != facts.generation_id
        || artifact.reference.path != expected_path
        || artifact.reference.content_digest != content_digest
        || artifact.reference.semantic_digest != semantic_digest
        || artifact.plan_candidate_publication.as_ref() != Some(&publication_binding)
        || artifact.project_init.is_some()
        || artifact.work_package_candidate_publication.is_some()
        || !matches!(&artifact.payload, DeclarationPayload::Plan(candidate) if candidate == facts.candidate)
        || &artifact.semantic_json != facts.semantic_json
        || artifact.markdown_body != facts.markdown_body
    {
        return Err(PlanningError::new(
            PlanningErrorCode::InvalidEvent,
            "artifact does not contain the complete admitted Plan candidate",
        ));
    }
    Ok(semantic_digest)
}

impl PreparedPlanCandidateV1 {
    pub fn request(&self) -> &super::PlanCandidateRequestV1 {
        &self.declared.request
    }
    pub const fn protocol(&self) -> &'static str {
        keelume_model::NG_PROTOCOL
    }
    pub fn generation_id(&self) -> &keelume_model::GenerationId {
        self.request().generation_id()
    }
    pub fn operation_id(&self) -> &Sha256Digest {
        self.request().operation_id()
    }
    pub fn actor_reference(&self) -> &keelume_model::DeclaredRef {
        self.request().actor_reference()
    }
    pub fn declaration(&self) -> DeclarationPayload {
        DeclarationPayload::Plan(self.request().candidate.clone())
    }
    pub fn semantic_json(&self) -> &CanonicalJson {
        &self.semantic_json
    }
    pub fn markdown_body(&self) -> &str {
        self.request().markdown_body()
    }
    pub fn participant_basis(&self) -> &crate::identity::DeclaredParticipantBasisV1 {
        &self.declared.participant_basis
    }

    pub fn publication_binding(&self) -> Result<PlanCandidatePublicationBindingV1, PlanningError> {
        Ok(PlanCandidatePublicationBindingV1 {
            operation_epoch: self.request().operation_epoch(),
            operation_id: self.operation_id().clone(),
            request_digest: self.request().request_digest()?,
        })
    }

    pub fn bind_artifact(
        &self,
        artifact: &PublishedArtifact,
    ) -> Result<PreparedPlanCandidateEventV1, PlanningError> {
        let request = self.request();
        let request_digest = request.request_digest()?;
        let semantic_digest = validate_plan_artifact(
            PlanArtifactFacts {
                generation_id: request.generation_id(),
                operation_epoch: request.operation_epoch(),
                operation_id: request.operation_id(),
                request_digest: &request_digest,
                candidate: &request.candidate,
                markdown_body: request.markdown_body(),
                semantic_json: &self.semantic_json,
            },
            artifact,
        )?;
        let mut next = self.previous.clone();
        next.plans
            .entry(request.candidate.id.clone())
            .or_default()
            .push(super::PlanRevisionRecord {
                reference: request.candidate_ref(),
                state: request.candidate.state,
                artifact: artifact.reference.clone(),
                semantic_digest,
                previous: request.previous.clone(),
                participant_basis: None,
                declared: Some(self.declared.clone()),
                declared_approval: None,
            });
        next.root =
            super::reducer::declared_state_root(&self.project, request.generation_id(), &next)?;
        let payload = codec::declared_payload(&serde_json::json!({
            "protocol":keelume_model::NG_PROTOCOL, "schema_version":1,
            "request":request, "request_digest":request.request_digest()?,
            "candidate_content_root":self.declared.candidate_root,
            "participant_basis":self.declared.participant_basis,
            "revision_authorization":self.authorization,
            "resulting_planning_root":next.root,
        }))?;
        Ok(PreparedPlanCandidateEventV1 {
            request: request.clone(),
            next,
            artifact: artifact.reference.clone(),
            payload,
        })
    }
}

impl PreparedPlanCandidateEventV1 {
    pub fn request(&self) -> &super::PlanCandidateRequestV1 {
        &self.request
    }

    pub fn operation_id(&self) -> &Sha256Digest {
        self.request.operation_id()
    }
    pub fn actor_reference(&self) -> &keelume_model::DeclaredRef {
        self.request.actor_reference()
    }
    pub fn generation_id(&self) -> &keelume_model::GenerationId {
        self.request.generation_id()
    }
    pub fn event_action(&self) -> ValidatedText {
        ValidatedText::new(codec::DECLARED_PLAN_ACTION).expect("fixed owner action")
    }
    pub fn event_subjects(&self) -> Vec<ObjectRef> {
        vec![ObjectRef::PlanRevision {
            plan_id: self.request.candidate.id.clone(),
            revision: self.request.candidate.revision,
        }]
    }
    pub fn artifact(&self) -> &ArtifactRef {
        &self.artifact
    }
    pub fn event_payload(&self) -> &CanonicalPayload {
        &self.payload
    }
    pub fn resulting_planning_root(&self) -> &super::PlanningStateRoot {
        &self.next.root
    }

    /// Store must independently validate event bytes/chain. This verifies every
    /// owner field and returns the immutable original domain receipt.
    pub fn completed_receipt(
        &self,
        event: &StoredEvent,
    ) -> Result<PlanCandidateReceiptV1, PlanningError> {
        let observed = codec::declared_event_request(event)?;
        if observed != self.request
            || event.payload != self.payload
            || event.artifacts.as_slice() != [self.artifact.clone()]
        {
            return Err(PlanningError::new(
                PlanningErrorCode::InvalidEvent,
                "Plan event differs from the complete admitted artifact/transition/basis/result root",
            ));
        }
        let record = self
            .next
            .plans
            .get(&self.request.candidate.id)
            .and_then(|rows| rows.last())
            .and_then(|row| row.declared.as_ref())
            .ok_or_else(|| {
                PlanningError::new(
                    PlanningErrorCode::InvalidEvent,
                    "prepared candidate row is absent",
                )
            })?;
        Ok(PlanCandidateReceiptV1 {
            protocol: keelume_model::NG_PROTOCOL.into(),
            schema_version: 1,
            generation_id: self.request.generation_id.clone(),
            project_id: self.request.project_id.clone(),
            operation_id: self.request.operation_id.clone(),
            route: self.request.route,
            candidate_ref: self.request.candidate_ref(),
            candidate_root: record.candidate_root.clone(),
            participant_basis_root: record.participant_basis.root().clone(),
            request_digest: self.request.request_digest()?,
            artifact: self.artifact.clone(),
            planning_root: self.next.root.clone(),
            event: EventReceipt::from(event),
        })
    }
}

/// Complete checked mutation before workspace revalidation/publication. Store
/// drafts and Git revalidation remain application work, not Engine tokens.
#[derive(Clone, Debug)]
pub struct PreparedPlanningMutationV1<'a> {
    state: &'a PlanningState,
    envelope: &'a PlanningCommandEnvelope,
    transition: ValidatedTransition,
    binding_digest: Sha256Digest,
    request_digest: Sha256Digest,
    source: Option<super::PlanningSourceCut>,
    selections: replay::SelectionCommitment,
    command_intent_digest: Option<Sha256Digest>,
    legacy_authors: Option<&'a [ActorRef]>,
}

/// Complete event values bound to exact declaration values and Store encoding.
/// Actual artifact publication and durable event verification belong to Store.
#[derive(Clone, Debug)]
pub struct PreparedPlanningEventV1 {
    operation_id: Sha256Digest,
    actor: ActorRef,
    next: PlanningState,
    action: ValidatedText,
    subjects: Vec<ObjectRef>,
    artifacts: Vec<ArtifactRef>,
    payload: CanonicalPayload,
    source: Option<super::PlanningSourceCut>,
    selections: replay::SelectionCommitment,
}

impl PlanningReplayV1 {
    /// Static owner checks that precede operation lookup and every artifact read.
    pub fn publication_request_digest(
        &self,
        binding: &WorkspaceBinding,
        envelope: &PlanningCommandEnvelope,
    ) -> Result<Sha256Digest, PlanningError> {
        publication_request_digest(self.state(), binding, envelope)
    }

    /// Read selection only; complete preparation independently repeats checks.
    pub fn publication_predecessor_reference(
        &self,
        binding: &WorkspaceBinding,
        envelope: &PlanningCommandEnvelope,
    ) -> Result<Option<ArtifactRef>, PlanningError> {
        publication_predecessor_reference(self.state(), binding, envelope)
    }

    pub fn prepare_publication<'a>(
        &'a self,
        binding: &WorkspaceBinding,
        envelope: &'a PlanningCommandEnvelope,
        predecessor: Option<&PublishedArtifact>,
    ) -> Result<PreparedPlanningMutationV1<'a>, PlanningError> {
        let mut prepared = prepare_publication(
            self.state(),
            binding,
            envelope,
            predecessor,
            None,
            &self.selection_commitment,
        )?;
        if let ValidatedTransition::Plan { candidate, .. } = &prepared.transition {
            prepared.legacy_authors = self
                .legacy_plan_authors
                .get(&candidate.plan_id)
                .map(Vec::as_slice);
        }
        Ok(prepared)
    }

    /// Bind the complete owner fold to one Store-validated common event source.
    /// Capturing only the owner root would miss unrelated canonical appends.
    pub fn prepare_publication_from_events<'a>(
        &'a self,
        binding: &WorkspaceBinding,
        envelope: &'a PlanningCommandEnvelope,
        predecessor: Option<&PublishedArtifact>,
        events: &[StoredEvent],
    ) -> Result<PreparedPlanningMutationV1<'a>, PlanningError> {
        let mut prepared = self.prepare_publication(binding, envelope, predecessor)?;
        self.validate_event_source(events)?;
        prepared.source = Some(super::PlanningSourceCut {
            sequence: events.last().map_or(0, |event| event.sequence),
            event_digest: events.last().map(|event| event.event_digest.clone()),
        });
        Ok(prepared)
    }
}

impl PlanningPublicationBasis {
    pub fn publication_requires_legacy_origins(
        &self,
        binding: &WorkspaceBinding,
        envelope: &PlanningCommandEnvelope,
    ) -> Result<bool, PlanningError> {
        publication_request_digest(&self.state, binding, envelope)?;
        let transition = validate_command(&self.state, &envelope.command)?;
        Ok(
            super::reducer::participant_predecessor(&self.state, &transition)
                .is_some_and(|record| record.participant_basis.is_none()),
        )
    }

    pub fn publication_request_digest(
        &self,
        binding: &WorkspaceBinding,
        envelope: &PlanningCommandEnvelope,
    ) -> Result<Sha256Digest, PlanningError> {
        publication_request_digest(&self.state, binding, envelope)
    }

    /// A locator or current root is insufficient: the requested event must
    /// first complete the same historical fold used by sequential replay.
    pub fn existing_receipt(
        &self,
        completed: &ReplayedPlanningEventV1,
        binding: &WorkspaceBinding,
        envelope: &PlanningCommandEnvelope,
        event: &StoredEvent,
        artifact: Option<&PublishedArtifact>,
    ) -> Result<Option<PlanningReceipt>, PlanningError> {
        completed.match_existing_receipt(&self.state, binding, envelope, event, artifact)
    }

    pub fn existing_participant_receipt(
        &self,
        completed: &ReplayedPlanningEventV1,
        binding: &WorkspaceBinding,
        envelope: &PlanningCommandEnvelope,
        source_digest: &Sha256Digest,
        event: &StoredEvent,
        artifact: Option<&PublishedArtifact>,
    ) -> Result<Option<PlanningReceipt>, PlanningError> {
        completed.match_receipt(
            &self.state,
            binding,
            envelope,
            Some(source_digest),
            event,
            artifact,
        )
    }

    pub fn selected(&self) -> Option<&super::PlanRevisionRecord> {
        let selected = self.state.selected_plan()?;
        self.state
            .plans
            .get(&selected.plan_id)?
            .iter()
            .find(|row| &row.reference == selected)
    }

    pub fn root(&self) -> &super::PlanningStateRoot {
        &self.state.root
    }

    /// Complete checked owner state for Engine consumers; never an adapter
    /// constructor or permission to replace current workspace validation.
    pub(crate) fn checked_state(&self) -> &PlanningState {
        &self.state
    }

    pub fn publication_predecessor_reference(
        &self,
        binding: &WorkspaceBinding,
        envelope: &PlanningCommandEnvelope,
    ) -> Result<Option<ArtifactRef>, PlanningError> {
        publication_predecessor_reference(&self.state, binding, envelope)
    }

    /// Only for a Store-qualified Missing operation at this exact source.
    /// This grants no historical receipt or review-origin proof.
    pub fn prepare_publication<'a>(
        &'a self,
        binding: &WorkspaceBinding,
        envelope: &'a PlanningCommandEnvelope,
        predecessor: Option<&PublishedArtifact>,
    ) -> Result<PreparedPlanningMutationV1<'a>, PlanningError> {
        prepare_publication(
            &self.state,
            binding,
            envelope,
            predecessor,
            Some(self.source().clone()),
            self.selection_commitment()?,
        )
    }
}

fn publication_request_digest(
    state: &PlanningState,
    binding: &WorkspaceBinding,
    envelope: &PlanningCommandEnvelope,
) -> Result<Sha256Digest, PlanningError> {
    if state.project_id != binding.project_id {
        return Err(PlanningError::new(
            PlanningErrorCode::ProjectMismatch,
            "Store Project ID does not match WorkspaceBinding",
        ));
    }
    let binding_digest = codec::workspace_binding_digest(binding)?;
    require_authorization_workspace(&envelope.command, &binding_digest)?;
    codec::request_digest(
        &envelope.actor,
        &envelope.command,
        &envelope.confirmation,
        &envelope.expected_root,
        &binding_digest,
    )
}

fn publication_predecessor_reference(
    state: &PlanningState,
    binding: &WorkspaceBinding,
    envelope: &PlanningCommandEnvelope,
) -> Result<Option<ArtifactRef>, PlanningError> {
    publication_request_digest(state, binding, envelope)?;
    validate_new(state, envelope)?;
    replay::preserved_plan_artifact_reference(state, &envelope.command)
}

fn prepare_publication<'a>(
    state: &'a PlanningState,
    binding: &WorkspaceBinding,
    envelope: &'a PlanningCommandEnvelope,
    predecessor: Option<&PublishedArtifact>,
    source: Option<super::PlanningSourceCut>,
    selections: &replay::SelectionCommitment,
) -> Result<PreparedPlanningMutationV1<'a>, PlanningError> {
    let request_digest = publication_request_digest(state, binding, envelope)?;
    let transition = validate_new(state, envelope)?;
    replay::require_preserved_plan_sources(state, &envelope.command, predecessor)?;
    Ok(PreparedPlanningMutationV1 {
        state,
        envelope,
        transition,
        binding_digest: codec::workspace_binding_digest(binding)?,
        request_digest,
        source,
        selections: selections.clone(),
        command_intent_digest: None,
        legacy_authors: None,
    })
}

impl ReplayedPlanningEventV1 {
    /// Match an exact retry only against a completed owner fold, after the
    /// original later artifact read. None is an operation conflict, not missing.
    pub fn existing_receipt(
        &self,
        replay: &PlanningReplayV1,
        binding: &WorkspaceBinding,
        envelope: &PlanningCommandEnvelope,
        event: &StoredEvent,
        artifact: Option<&PublishedArtifact>,
    ) -> Result<Option<PlanningReceipt>, PlanningError> {
        self.match_existing_receipt(replay.state(), binding, envelope, event, artifact)
    }

    /// A modern retry binds the original static intent digest, without asking
    /// for current native files or re-admitting today's participant facts.
    pub fn existing_participant_receipt(
        &self,
        replay: &PlanningReplayV1,
        binding: &WorkspaceBinding,
        envelope: &PlanningCommandEnvelope,
        source_digest: &Sha256Digest,
        event: &StoredEvent,
        artifact: Option<&PublishedArtifact>,
    ) -> Result<Option<PlanningReceipt>, PlanningError> {
        self.match_receipt(
            replay.state(),
            binding,
            envelope,
            Some(source_digest),
            event,
            artifact,
        )
    }

    fn match_existing_receipt(
        &self,
        state: &PlanningState,
        binding: &WorkspaceBinding,
        envelope: &PlanningCommandEnvelope,
        event: &StoredEvent,
        artifact: Option<&PublishedArtifact>,
    ) -> Result<Option<PlanningReceipt>, PlanningError> {
        self.match_receipt(state, binding, envelope, None, event, artifact)
    }

    fn match_receipt(
        &self,
        _state: &PlanningState,
        _binding: &WorkspaceBinding,
        _envelope: &PlanningCommandEnvelope,
        _source_digest: Option<&Sha256Digest>,
        _event: &StoredEvent,
        _artifact: Option<&PublishedArtifact>,
    ) -> Result<Option<PlanningReceipt>, PlanningError> {
        // Retired event binding is not a DeclaredRef conversion or an Exact path.
        Err(replay::not_yet_migrated())
    }

    /// The Application has statically sealed the complete modern caller intent.
    /// Only a completed historical fold may match it; no current Review quote
    /// or live participant source is an input to Exact retry.
    pub fn existing_intent_receipt(
        &self,
        _binding: &WorkspaceBinding,
        _operation_id: &Sha256Digest,
        _actor: &keelume_model::ActorRef,
        _intent_digest: &Sha256Digest,
        _event: &StoredEvent,
        _artifact: Option<&PublishedArtifact>,
    ) -> Result<Option<PlanningReceipt>, PlanningError> {
        // Retired event binding is not a DeclaredRef conversion or an Exact path.
        Err(replay::not_yet_migrated())
    }
}

impl PreparedPlanningMutationV1<'_> {
    /// Current Missing admission, separate from historical event construction.
    /// Both Application acquisition modes call this before any publication.
    pub fn require_live_admission(&self) -> Result<(), PlanningError> {
        if codec::participant_preparation_supported(&self.envelope.command)
            && self.command_intent_digest.is_none()
        {
            return Err(PlanningError::new(
                PlanningErrorCode::ParticipantSourceRequired,
                "new Plan content requires verified participant sources",
            ));
        }
        if matches!(self.envelope.command, PlanningCommand::ApprovePlan { .. })
            && super::reducer::participant_predecessor(self.state, &self.transition)
                .and_then(|row| row.participant_basis.as_ref())
                .is_none()
        {
            return Err(PlanningError::new(
                PlanningErrorCode::ParticipantSuccessorRequired,
                "legacy Frozen Plan requires a modern successor and fresh review",
            ));
        }
        if let PlanningCommand::FreezePlan { candidate, .. }
        | PlanningCommand::ReviseFrozenPlan { candidate, .. }
        | PlanningCommand::ApprovePlan { candidate, .. } = &self.envelope.command
        {
            crate::CoverageCompiler::validate_responsibility_contract(candidate).map_err(
                |error| {
                    PlanningError::new(PlanningErrorCode::ResponsibilityContract, error.to_string())
                },
            )?;
        }
        Ok(())
    }

    /// Source binding inputs derived by the owner, before native acquisition.
    pub fn participant_admission_basis(
        &self,
    ) -> Result<(Option<&Sha256Digest>, Sha256Digest), PlanningError> {
        let previous = super::reducer::participant_predecessor(self.state, &self.transition)
            .and_then(|row| row.participant_basis.as_ref())
            .map(|basis| basis.root());
        Ok((
            previous,
            codec::participant_content_root(&self.envelope.command)?,
        ))
    }

    /// Observations and the complete static intent seal come from App admission;
    /// this performs the shared participant transition, not I/O or publication.
    pub fn with_participants(
        mut self,
        source_digest: Sha256Digest,
        observations: Vec<keelume_model::ParticipantV3>,
    ) -> Result<Self, PlanningError> {
        if self.command_intent_digest.is_some()
            || !codec::participant_preparation_supported(&self.envelope.command)
        {
            return Err(PlanningError::new(
                PlanningErrorCode::InvalidEvent,
                "unsupported participant preparation",
            ));
        }
        super::reducer::bind_participants(
            self.state,
            &mut self.transition,
            &self.envelope.actor,
            &self.envelope.command,
            super::reducer::ParticipantInput::Observed(observations),
            self.legacy_authors,
        )?;
        self.request_digest =
            codec::participant_request_digest(&self.request_digest, Some(&source_digest))?;
        self.command_intent_digest = Some(source_digest);
        Ok(self)
    }

    /// Called at the original post-revalidation semantic-encoding point.
    pub fn declaration_parts(
        &self,
    ) -> Result<Option<(DeclarationPayload, CanonicalJson, String)>, PlanningError> {
        codec::declaration_payload(&self.envelope.command)
            .map(|payload| {
                let semantic = Compiler::semantic_projection(&payload).map_err(|error| {
                    PlanningError::new(
                        PlanningErrorCode::SemanticTransitionChanged,
                        error.to_string(),
                    )
                })?;
                let semantic = CanonicalJson::new(semantic).map_err(|error| {
                    PlanningError::new(PlanningErrorCode::Store, error.to_string())
                })?;
                Ok((
                    payload,
                    semantic,
                    codec::markdown_body(&self.envelope.command)
                        .expect("declaration command has Markdown")
                        .to_owned(),
                ))
            })
            .transpose()
    }

    pub fn prepare_event(
        &self,
        publication: Option<&PublishedArtifact>,
    ) -> Result<PreparedPlanningEventV1, PlanningError> {
        // Exact submitted values may carry a predicted Store reference, not
        // proof of publication or another read. Store alone owns lexical
        // encoding, publication and raw/content-byte validation.
        match (self.declaration_parts()?, publication) {
            (Some((payload, semantic_json, markdown_body)), Some(observed))
                if observed.payload == payload
                    && observed.semantic_json == semantic_json
                    && observed.markdown_body == markdown_body => {}
            (None, None) => {}
            _ => {
                return Err(PlanningError::new(
                    PlanningErrorCode::InvalidEvent,
                    "published declaration values differ from the prepared request",
                ));
            }
        }
        let artifact = publication.map(|observed| &observed.reference);
        if self.transition.semantic_digest() != artifact.map(|reference| &reference.semantic_digest)
        {
            return Err(PlanningError::new(
                PlanningErrorCode::InvalidEvent,
                "published artifact semantic digest differs from prepared transition",
            ));
        }
        let mut transition = self.transition.clone();
        let basis = match &transition {
            ValidatedTransition::Plan {
                participant_basis, ..
            } => participant_basis.clone(),
            _ => None,
        };
        if basis.is_none() {
            super::reducer::bind_participants(
                self.state,
                &mut transition,
                &self.envelope.actor,
                &self.envelope.command,
                super::reducer::ParticipantInput::Legacy,
                self.legacy_authors,
            )?;
        }
        let next = apply_transition(self.state, &transition, artifact.cloned())?;
        let payload = codec::encode_payload(
            &self.envelope.command,
            &self.transition,
            codec::PayloadContext {
                command_intent_digest: self.command_intent_digest.as_ref(),
                request_digest: &self.request_digest,
                expected_root: &self.envelope.expected_root,
                resulting_root: &next.root,
                resulting_selected_plan: &next.selected_plan,
                binding_digest: &self.binding_digest,
                confirmation: &self.envelope.confirmation,
            },
        )?;
        Ok(PreparedPlanningEventV1 {
            operation_id: self.envelope.operation_id.clone(),
            actor: self.envelope.actor.clone(),
            next,
            action: ValidatedText::new(codec::action_for(&self.transition))
                .expect("planning action is valid text"),
            subjects: codec::subjects_for(&self.transition),
            artifacts: artifact.cloned().into_iter().collect(),
            payload,
            source: self.source.clone(),
            selections: self.selections.clone(),
        })
    }
}

impl PreparedPlanningEventV1 {
    pub fn cache_source(&self) -> Option<&super::PlanningSourceCut> {
        self.source.as_ref()
    }

    fn checked_current_successor(
        &self,
        _event: &StoredEvent,
        _artifact: Option<&PublishedArtifact>,
    ) -> Result<codec::DecodedPlanningEvent, PlanningError> {
        // Retired event binding is not a DeclaredRef conversion or an Exact path.
        Err(replay::not_yet_migrated())
    }

    /// Only for a Store-checked direct successor, not historical Exact lookup.
    /// Cache encoding/publication is deliberately separate from the receipt.
    pub fn finish_current_successor(
        &self,
        receipt: &EventReceipt,
        event: &StoredEvent,
        artifact: Option<&PublishedArtifact>,
    ) -> Result<PlanningReceipt, PlanningError> {
        self.checked_current_successor(event, artifact)?;
        if &EventReceipt::from(event) != receipt {
            return Err(PlanningError::new(
                PlanningErrorCode::ResultingRootMismatch,
                "receipt differs from the checked planning successor",
            ));
        }
        Ok(PlanningReceipt {
            event: receipt.clone(),
            artifact: self.artifacts.first().cloned(),
            planning_root: self.next.root.clone(),
            selected_plan: self.next.selected_plan.clone(),
        })
    }

    pub fn current_update(
        &self,
        event: &StoredEvent,
        artifact: Option<&PublishedArtifact>,
    ) -> Result<super::PlanningCurrentUpdate, PlanningError> {
        let decoded = self.checked_current_successor(event, artifact)?;
        replay::prepared_current_update(&self.next, event, &decoded, &self.selections)
    }

    /// Checked selection-only successor for a derived cross-owner fold. No
    /// PlanTransition policy belongs here, and no historical receipt is made.
    pub fn selection_successor(
        &self,
        previous: &super::PlanningSelectionTimeline,
        event: &StoredEvent,
    ) -> Result<(&PlanningState, super::PlanningSelectionTimeline), PlanningError> {
        let decoded = self.checked_current_successor(event, None)?;
        if previous.project_id() != &self.next.project_id
            || self.source.as_ref() != Some(previous.source())
        {
            return Err(PlanningError::new(
                PlanningErrorCode::ResultingRootMismatch,
                "selection timeline differs from the prepared source",
            ));
        }
        Ok((
            &self.next,
            previous.selection_successor(event, &decoded, &self.selections)?,
        ))
    }

    pub fn operation_id(&self) -> &Sha256Digest {
        &self.operation_id
    }
    pub fn actor(&self) -> &ActorRef {
        &self.actor
    }
    pub fn action(&self) -> &ValidatedText {
        &self.action
    }
    pub fn subjects(&self) -> &[ObjectRef] {
        &self.subjects
    }
    pub fn artifacts(&self) -> &[ArtifactRef] {
        &self.artifacts
    }
    pub fn payload(&self) -> &CanonicalPayload {
        &self.payload
    }

    /// Complete postcondition, including the actual append receipt and the
    /// matching completed fold from the fresh replay. No receipt factory from
    /// unrelated event bytes or an unvalidated state is exposed.
    pub fn finish(
        &self,
        _receipt: &EventReceipt,
        _fresh: &PlanningReplayV1,
        _completed: &ReplayedPlanningEventV1,
    ) -> Result<PlanningReceipt, PlanningError> {
        // Retired event binding is not a DeclaredRef conversion or an Exact path.
        Err(replay::not_yet_migrated())
    }
}

fn validate_new(
    state: &PlanningState,
    envelope: &PlanningCommandEnvelope,
) -> Result<ValidatedTransition, PlanningError> {
    if state.root != envelope.expected_root {
        return Err(PlanningError::new(
            PlanningErrorCode::StalePlanningRoot,
            "expected PlanningStateRoot is stale",
        ));
    }
    if envelope.confirmation.actor != envelope.actor {
        return Err(PlanningError::new(
            PlanningErrorCode::ConfirmationMismatch,
            "confirmation actor must exactly equal event actor",
        ));
    }
    validate_command(state, &envelope.command)
}

fn require_authorization_workspace(
    command: &PlanningCommand,
    binding_digest: &Sha256Digest,
) -> Result<(), PlanningError> {
    let authorized = match command {
        PlanningCommand::ReviseFrozenPlan { authorization, .. } => {
            Some(authorization.workspace_binding_digest())
        }
        PlanningCommand::ApprovePlan { authorization, .. } => {
            Some(authorization.workspace_binding_digest())
        }
        _ => None,
    };
    if authorized.is_some_and(|authorized| authorized != binding_digest) {
        return Err(PlanningError::new(
            PlanningErrorCode::AuthorizationWorkspaceMismatch,
            "authorization workspace binding does not equal current WorkspaceAuthority",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod retained_preflight_tests {
    use super::*;

    #[test]
    fn pure_review_controlled_stale_and_workspace_guards() {
        for (state, _, command) in super::super::tests::review_controlled_values() {
            let before = state.clone();
            let actor = keelume_model::ActorRef {
                session_id: keelume_model::ActorId::new("plain-policy-actor").unwrap(),
                agent_id: None,
            };
            let envelope = PlanningCommandEnvelope {
                operation_id: Sha256Digest::new(format!("sha256:{}", "4".repeat(64))).unwrap(),
                actor: actor.clone(),
                expected_root: state.root.clone(),
                confirmation: super::super::HumanConfirmation {
                    actor,
                    statement: ValidatedText::new("Synthetic comparator input").unwrap(),
                },
                command,
            };
            validate_new(&state, &envelope).unwrap();
            let mut stale = envelope.clone();
            stale.expected_root = super::super::PlanningStateRoot(
                Sha256Digest::new(format!("sha256:{}", "5".repeat(64))).unwrap(),
            );
            assert_ne!(stale.expected_root, state.root);
            assert_eq!(
                validate_new(&state, &stale).unwrap_err().code,
                PlanningErrorCode::StalePlanningRoot
            );
            assert_eq!(state, before);
            let mut wrong_confirmation = envelope.clone();
            wrong_confirmation.confirmation.actor.session_id =
                keelume_model::ActorId::new("other").unwrap();
            assert_eq!(
                validate_new(&state, &wrong_confirmation).unwrap_err().code,
                PlanningErrorCode::ConfirmationMismatch
            );
            let binding = Sha256Digest::new(format!("sha256:{}", "6".repeat(64))).unwrap();
            require_authorization_workspace(&envelope.command, &binding).unwrap();
            let wrong = Sha256Digest::new(format!("sha256:{}", "7".repeat(64))).unwrap();
            match &envelope.command {
                PlanningCommand::ReviseFrozenPlan { .. } | PlanningCommand::ApprovePlan { .. } => {
                    assert_eq!(
                        require_authorization_workspace(&envelope.command, &wrong)
                            .unwrap_err()
                            .code,
                        PlanningErrorCode::AuthorizationWorkspaceMismatch
                    );
                }
                PlanningCommand::SupersedePlan { .. } => {
                    require_authorization_workspace(&envelope.command, &wrong).unwrap();
                }
                _ => unreachable!(),
            }
            assert_eq!(state, before);
        }
    }
}
