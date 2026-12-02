//! Planning-owned Issue declarations, history, linkage and gate policy.
use super::{
    DeclaredHumanPlanDecisionV1, PlanAdmissionObservationV1, PlanDecisionTransportV1,
    PlanningError, PlanningErrorCode, PlanningStateRoot, codec, reducer,
};
use keelume_model::canonical::CanonicalPayload;
use keelume_model::event::OperationKey;
use keelume_model::{
    AcceptanceId, AttemptId, AttemptState, DeclaredRef, FindingId, GenerationId, OperationEpoch,
    PlanRef, ProjectId, RequirementId, Revision, Sha256Digest, ValidatedText, WorkPackageId,
    WorkPackageSpecRef,
};
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::Arc;

pub(super) fn invalid(message: impl Into<String>) -> PlanningError {
    PlanningError::new(PlanningErrorCode::InvalidRequest, message)
}
pub(super) fn digest(value: &Value) -> Result<Sha256Digest, PlanningError> {
    codec::declared_digest(value)
}
pub(super) fn payload(value: &Value) -> Result<CanonicalPayload, PlanningError> {
    codec::declared_payload(value)
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(transparent)]
pub struct IssueIdV1(pub(super) Sha256Digest);
impl IssueIdV1 {
    pub fn new(value: impl Into<String>) -> Result<Self, PlanningError> {
        Ok(Self(
            Sha256Digest::new(value).map_err(|e| invalid(e.to_string()))?,
        ))
    }
    pub fn digest(&self) -> &Sha256Digest {
        &self.0
    }
    pub(super) fn from_operation(request: &IssueRequestV1) -> Result<Self, PlanningError> {
        Ok(Self(digest(
            &json!({"algorithm":"keelume.issue.id.v1","project_id":request.project_id,"generation_id":request.generation_id,"operation_epoch":request.operation_epoch,"operation_id":request.operation_id}),
        )?))
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IssueSourceKindV1 {
    User,
    Implementer,
    Reviewer,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct IssueSourceV1 {
    pub(super) kind: IssueSourceKindV1,
    pub(super) original_proposer: DeclaredRef,
    pub(super) registered_by: DeclaredRef,
    pub(super) relay: Vec<DeclaredRef>,
    pub(super) source_reference: ValidatedText,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum IssueImpactBindingV1 {
    Goal {
        plan: PlanRef,
        candidate_root: Sha256Digest,
        source_id: Sha256Digest,
    },
    Requirement {
        plan: PlanRef,
        candidate_root: Sha256Digest,
        requirement_id: RequirementId,
        source_id: Sha256Digest,
    },
    #[serde(rename = "ac")]
    Acceptance {
        plan: PlanRef,
        work_package: WorkPackageSpecRef,
        candidate_root: Sha256Digest,
        acceptance_id: AcceptanceId,
        source_id: Sha256Digest,
    },
}
impl IssueImpactBindingV1 {
    pub fn plan(&self) -> &PlanRef {
        match self {
            Self::Goal { plan, .. }
            | Self::Requirement { plan, .. }
            | Self::Acceptance { plan, .. } => plan,
        }
    }
    pub fn source_id(&self) -> &Sha256Digest {
        match self {
            Self::Goal { source_id, .. }
            | Self::Requirement { source_id, .. }
            | Self::Acceptance { source_id, .. } => source_id,
        }
    }
    pub fn target(&self) -> IssueCommitmentTargetV1 {
        match self {
            Self::Goal {
                plan,
                candidate_root,
                ..
            }
            | Self::Requirement {
                plan,
                candidate_root,
                ..
            } => IssueCommitmentTargetV1::Plan {
                reference: plan.clone(),
                candidate_root: candidate_root.clone(),
            },
            Self::Acceptance {
                plan,
                work_package,
                candidate_root,
                ..
            } => IssueCommitmentTargetV1::WorkPackageSpec {
                plan: plan.clone(),
                reference: work_package.clone(),
                candidate_root: candidate_root.clone(),
            },
        }
    }
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum IssueCommitmentTargetV1 {
    Plan {
        reference: PlanRef,
        candidate_root: Sha256Digest,
    },
    WorkPackageSpec {
        plan: PlanRef,
        reference: WorkPackageSpecRef,
        candidate_root: Sha256Digest,
    },
    Attempt {
        work_package: WorkPackageSpecRef,
        attempt_id: AttemptId,
        submission_root: Sha256Digest,
    },
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct IssueCommitmentLinkV1 {
    pub(super) binding: IssueImpactBindingV1,
    pub(super) target: IssueCommitmentTargetV1,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IssueDecisionV1 {
    Pending,
    Adopted,
    Deferred,
    NotAdopted,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct IssueGeneralFieldsV1 {
    pub(super) content: ValidatedText,
    pub(super) impact_bindings: Vec<IssueImpactBindingV1>,
    pub(super) decision: IssueDecisionV1,
    pub(super) reason: Option<ValidatedText>,
    pub(super) revisit_conditions: Vec<ValidatedText>,
    pub(super) links: Vec<IssueCommitmentLinkV1>,
}
impl IssueGeneralFieldsV1 {
    pub(super) fn validate(&self) -> Result<(), PlanningError> {
        if matches!(
            self.decision,
            IssueDecisionV1::Deferred | IssueDecisionV1::NotAdopted
        ) && (self.reason.is_none() || self.revisit_conditions.is_empty())
        {
            return Err(invalid(
                "deferred/not_adopted requires reason and revisit conditions",
            ));
        }
        for (i, b) in self.impact_bindings.iter().enumerate() {
            if self.impact_bindings[..i].contains(b) {
                return Err(invalid("duplicate impact binding"));
            }
        }
        for (i, l) in self.links.iter().enumerate() {
            if self.links[..i].contains(l) || !self.impact_bindings.contains(&l.binding) {
                return Err(invalid("duplicate or unbound commitment link"));
            }
        }
        Ok(())
    }
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct IssueGeneralChangeV1 {
    pub(super) fields: IssueGeneralFieldsV1,
    pub(super) provenance_correction: Option<IssueSourceV1>,
    pub(super) note: Option<ValidatedText>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct IssueReferenceCoordinateV1 {
    pub operation_epoch: OperationEpoch,
    pub operation_id: Sha256Digest,
    pub sequence: u64,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum IssueReferenceV1 {
    Finding {
        finding_id: FindingId,
        original_root: Sha256Digest,
        version_root: Sha256Digest,
        coordinate: IssueReferenceCoordinateV1,
    },
    PlanReviewFinding {
        candidate: PlanRef,
        candidate_root: Sha256Digest,
        result_coordinate: IssueReferenceCoordinateV1,
        result_root: Sha256Digest,
        finding_root: Sha256Digest,
    },
    WorkPackageReviewFinding {
        candidate: WorkPackageSpecRef,
        candidate_root: Sha256Digest,
        result_coordinate: IssueReferenceCoordinateV1,
        result_root: Sha256Digest,
        finding_root: Sha256Digest,
    },
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct IssueReferenceChangeV1 {
    pub(super) content: ValidatedText,
    pub(super) provenance_correction: Option<IssueSourceV1>,
    pub(super) note: Option<ValidatedText>,
    pub(super) add_references: Vec<IssueReferenceV1>,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(super) enum IssueRecordV1 {
    General {
        source: IssueSourceV1,
        content: ValidatedText,
        impact_bindings: Vec<IssueImpactBindingV1>,
        links: Vec<IssueCommitmentLinkV1>,
    },
    ReferenceOnly {
        source: IssueSourceV1,
        content: ValidatedText,
        references: Vec<IssueReferenceV1>,
    },
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(super) enum IssueChangeV1 {
    General { change: IssueGeneralChangeV1 },
    ReferenceOnly { change: IssueReferenceChangeV1 },
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IssueDecisionActionV1 {
    Defer,
    NotAdopt,
    AmendProtected,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(super) struct IssueDecisionGrantV1 {
    pub protocol: String,
    pub schema_version: u64,
    pub grant_id: Sha256Digest,
    pub issuer_reference: DeclaredRef,
    pub delegate_reference: DeclaredRef,
    pub project_id: ProjectId,
    pub generation_id: GenerationId,
    pub issue_id: IssueIdV1,
    pub allowed_actions: Vec<IssueDecisionActionV1>,
    pub maximum_revision: Option<Revision>,
    pub not_before_unix_ms: Option<u64>,
    pub expires_at_unix_ms: Option<u64>,
    pub permitted_couriers: Option<Vec<DeclaredRef>>,
    pub statement: ValidatedText,
    pub source_reference: ValidatedText,
    pub original_text: String,
}
impl IssueDecisionGrantV1 {
    pub(super) fn root(&self) -> Result<Sha256Digest, PlanningError> {
        digest(&json!({"algorithm":"keelume.issue.decision-grant.v1","grant":self}))
    }
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(super) enum IssueDecisionGrantSourceV1 {
    Inline {
        grant: IssueDecisionGrantV1,
    },
    Recorded {
        operation_epoch: OperationEpoch,
        operation_id: Sha256Digest,
        grant_root: Sha256Digest,
    },
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "authority", rename_all = "snake_case")]
pub(super) enum DeclaredIssueDecisionV1 {
    Human {
        transport: PlanDecisionTransportV1,
        original: DeclaredHumanPlanDecisionV1,
    },
    Delegated {
        transport: PlanDecisionTransportV1,
        decision_id: Sha256Digest,
        decision_maker_reference: DeclaredRef,
        subject_root: Sha256Digest,
        statement: ValidatedText,
        source_reference: ValidatedText,
        original_text: String,
        grant: IssueDecisionGrantSourceV1,
    },
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(super) struct IssueGrantRevocationV1 {
    pub grant_root: Sha256Digest,
    pub effective_at_unix_ms: u64,
    pub original: DeclaredHumanPlanDecisionV1,
}
impl IssueGrantRevocationV1 {
    fn subject_root(
        grant_root: &Sha256Digest,
        effective_at_unix_ms: u64,
        grant: &IssueDecisionGrantV1,
    ) -> Result<Sha256Digest, PlanningError> {
        digest(
            &json!({"algorithm":"keelume.issue.grant-revocation-subject.v1","protocol":keelume_model::NG_PROTOCOL,"schema_version":1,"project_id":grant.project_id,"generation_id":grant.generation_id,"issue_id":grant.issue_id,"grant_root":grant_root,"effective_at_unix_ms":effective_at_unix_ms}),
        )
    }
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "route", rename_all = "snake_case")]
pub(super) enum IssueCommandV1 {
    IssueRecord {
        record: IssueRecordV1,
    },
    IssueChange {
        issue_id: IssueIdV1,
        change: IssueChangeV1,
    },
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct IssueRequestV1 {
    pub(super) protocol: String,
    pub(super) schema_version: u64,
    pub(super) project_id: ProjectId,
    pub(super) generation_id: GenerationId,
    pub(super) operation_epoch: OperationEpoch,
    pub(super) operation_id: Sha256Digest,
    pub(super) actor_reference: DeclaredRef,
    pub(super) confirmation: super::DeclaredPlanConfirmationV1,
    pub(super) expected_planning_root: PlanningStateRoot,
    pub(super) workspace_binding_digest: Sha256Digest,
    #[serde(flatten)]
    pub(super) command: IssueCommandV1,
    pub(super) decision: Option<DeclaredIssueDecisionV1>,
    pub(super) observed_revocations: Vec<IssueGrantRevocationV1>,
}
impl IssueRequestV1 {
    pub fn project_id(&self) -> &ProjectId {
        &self.project_id
    }
    pub fn generation_id(&self) -> &GenerationId {
        &self.generation_id
    }
    pub fn operation_epoch(&self) -> OperationEpoch {
        self.operation_epoch
    }
    pub fn operation_id(&self) -> &Sha256Digest {
        &self.operation_id
    }
    pub fn operation_key(&self) -> OperationKey {
        OperationKey {
            generation_id: self.generation_id.clone(),
            operation_epoch: self.operation_epoch,
            operation_id: self.operation_id.clone(),
        }
    }
    pub fn actor_reference(&self) -> &DeclaredRef {
        &self.actor_reference
    }
    pub fn expected_planning_root(&self) -> &PlanningStateRoot {
        &self.expected_planning_root
    }
    pub fn workspace_binding_digest(&self) -> &Sha256Digest {
        &self.workspace_binding_digest
    }
    pub fn route(&self) -> &'static str {
        match self.command {
            IssueCommandV1::IssueRecord { .. } => "issue_record",
            IssueCommandV1::IssueChange { .. } => "issue_change",
        }
    }
    pub fn request_digest(&self) -> Result<Sha256Digest, PlanningError> {
        digest(&json!({"algorithm":"keelume.issue.request.v1","request":self}))
    }
    pub fn canonical_request(&self) -> Result<CanonicalPayload, PlanningError> {
        payload(&json!(self))
    }
    pub fn issue_id(&self) -> Result<IssueIdV1, PlanningError> {
        match &self.command {
            IssueCommandV1::IssueRecord { .. } => IssueIdV1::from_operation(self),
            IssueCommandV1::IssueChange { issue_id, .. } => Ok(issue_id.clone()),
        }
    }
}
/// Read-only proposed input. Null subjects never become a mutation request
/// until the Planning owner has supplied their exact bindings.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IssueDecisionPreparationRequestV1 {
    pub(super) original: Value,
    pub(super) project_id: ProjectId,
    pub(super) operation_key: OperationKey,
    pub(super) issue_id: IssueIdV1,
    pub(super) change: IssueChangeV1,
    pub(super) decision_subject_path: Option<&'static str>,
    pub(super) grant_source: Option<IssueDecisionGrantSourceV1>,
    pub(super) revocations: Vec<(Sha256Digest, u64)>,
    pub(super) complete_request: Option<IssueRequestV1>,
}
impl IssueDecisionPreparationRequestV1 {
    pub fn project_id(&self) -> &ProjectId {
        &self.project_id
    }
    pub fn generation_id(&self) -> &GenerationId {
        &self.operation_key.generation_id
    }
    pub fn operation_key(&self) -> &OperationKey {
        &self.operation_key
    }
    pub fn complete_request(&self) -> Option<&IssueRequestV1> {
        self.complete_request.as_ref()
    }
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct IssueDecisionSubjectV1 {
    protocol: String,
    schema_version: u64,
    project_id: ProjectId,
    generation_id: GenerationId,
    issue_id: IssueIdV1,
    exact_before_issue_root: Sha256Digest,
    action: IssueDecisionActionV1,
    complete_action_payload: IssueGeneralChangeV1,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IssueChangePreparationV1 {
    subject: IssueDecisionSubjectV1,
    subject_root: Sha256Digest,
    required_field_actions: Vec<IssueDecisionActionV1>,
    next_issue_revision: Revision,
    request_template: Option<IssueRequestV1>,
}
impl IssueChangePreparationV1 {
    pub fn as_json(&self) -> Value {
        json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,"kind":"issue_decision_preparation","subject":self.subject,"subject_root":self.subject_root,"required_actions":self.required_field_actions,"request_template":self.request_template,"authority":false})
    }
    pub fn requires_decision(&self) -> bool {
        !self.required_field_actions.is_empty()
    }
    pub fn request_template(&self) -> Option<&IssueRequestV1> {
        self.request_template.as_ref()
    }
    pub fn subject_root(&self) -> &Sha256Digest {
        &self.subject_root
    }
    fn require_delegated(
        &self,
        root: &Sha256Digest,
        actions: &[IssueDecisionActionV1],
    ) -> Result<(), PlanningError> {
        if root != &self.subject_root
            || std::iter::once(&self.subject.action)
                .chain(self.required_field_actions.iter())
                .any(|required| !actions.contains(required))
        {
            return Err(invalid(
                "delegated subject/action does not cover the complete protected change",
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum IssueCommitmentOriginV1 {
    Committed,
    PlanApprovalPreview {
        frozen: PlanRef,
        candidate: PlanRef,
        candidate_root: Sha256Digest,
    },
    WorkPackageApprovalPreview {
        previous_work_package_root: Sha256Digest,
        frozen: WorkPackageSpecRef,
        candidate: WorkPackageSpecRef,
        candidate_root: Sha256Digest,
    },
    PreparedPlanApproval {
        frozen: PlanRef,
        candidate: PlanRef,
        candidate_root: Sha256Digest,
    },
    PreparedWorkPackageApproval {
        previous_work_package_root: Sha256Digest,
        frozen: WorkPackageSpecRef,
        candidate: WorkPackageSpecRef,
        candidate_root: Sha256Digest,
    },
    CurrentAttempt {
        record_root: Sha256Digest,
        binding_root: Sha256Digest,
        state: AttemptState,
        candidate_root: Sha256Digest,
    },
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum IssueCommitmentMemberKindV1 {
    Goal,
    Requirement {
        requirement_id: RequirementId,
        owner_work_package_id: WorkPackageId,
    },
    Acceptance {
        acceptance_id: AcceptanceId,
        requirement_ids: Vec<RequirementId>,
    },
    Other,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct IssueCommitmentMemberV1 {
    pub(crate) id: Sha256Digest,
    pub(crate) kind: IssueCommitmentMemberKindV1,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IssueCommitmentRelationV1 {
    Equivalent,
    Change,
    Remove,
    Add,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct IssueCommitmentCorrespondenceV1 {
    pub(crate) before_target: Option<IssueCommitmentTargetV1>,
    pub(crate) after_target: IssueCommitmentTargetV1,
    pub(crate) before: Vec<Sha256Digest>,
    pub(crate) after: Vec<Sha256Digest>,
    pub(crate) relation: IssueCommitmentRelationV1,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct IssueCommitmentSourceEndpointV1 {
    pub(crate) target: IssueCommitmentTargetV1,
    pub(crate) sources: Vec<IssueCommitmentMemberV1>,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct IssueCommitmentFactsV1 {
    pub(crate) project_id: ProjectId,
    pub(crate) generation_id: GenerationId,
    pub(crate) planning_root: Sha256Digest,
    pub(crate) owner_root: Sha256Digest,
    pub(crate) target: IssueCommitmentTargetV1,
    pub(crate) origin: IssueCommitmentOriginV1,
    pub(crate) plan: PlanRef,
    pub(crate) plan_ancestry: Vec<PlanRef>,
    pub(crate) work_package_ancestry: Vec<WorkPackageSpecRef>,
    pub(crate) sources: Vec<IssueCommitmentMemberV1>,
    pub(crate) source_endpoints: Vec<IssueCommitmentSourceEndpointV1>,
    pub(crate) correspondence: Vec<IssueCommitmentCorrespondenceV1>,
}
#[derive(Clone, Debug)]
pub struct IssueAttemptLinkObservationV1 {
    pub project_id: ProjectId,
    pub generation_id: GenerationId,
    pub attempt_owner_root: Sha256Digest,
    pub attempt_id: AttemptId,
    pub work_package_spec_ref: WorkPackageSpecRef,
    pub record_root: Sha256Digest,
    pub binding_root: Sha256Digest,
    pub state: AttemptState,
    pub submission_root: Option<Sha256Digest>,
    pub candidate_root: Option<Sha256Digest>,
    pub current_attempt_id: Option<AttemptId>,
}
impl IssueCommitmentFactsV1 {
    /// Mechanical bindings from this exact already-owned commitment source.
    /// Callers select semantic members; this does not decide impact or linkage.
    pub fn impact_bindings(&self) -> Vec<IssueImpactBindingV1> {
        self.sources
            .iter()
            .filter_map(|source| match (&self.target, &source.kind) {
                (
                    IssueCommitmentTargetV1::Plan {
                        reference,
                        candidate_root,
                    },
                    IssueCommitmentMemberKindV1::Goal,
                ) => Some(IssueImpactBindingV1::Goal {
                    plan: reference.clone(),
                    candidate_root: candidate_root.clone(),
                    source_id: source.id.clone(),
                }),
                (
                    IssueCommitmentTargetV1::Plan {
                        reference,
                        candidate_root,
                    },
                    IssueCommitmentMemberKindV1::Requirement { requirement_id, .. },
                ) => Some(IssueImpactBindingV1::Requirement {
                    plan: reference.clone(),
                    candidate_root: candidate_root.clone(),
                    requirement_id: requirement_id.clone(),
                    source_id: source.id.clone(),
                }),
                (
                    IssueCommitmentTargetV1::WorkPackageSpec {
                        plan,
                        reference,
                        candidate_root,
                    },
                    IssueCommitmentMemberKindV1::Acceptance { acceptance_id, .. },
                ) => Some(IssueImpactBindingV1::Acceptance {
                    plan: plan.clone(),
                    work_package: reference.clone(),
                    candidate_root: candidate_root.clone(),
                    acceptance_id: acceptance_id.clone(),
                    source_id: source.id.clone(),
                }),
                _ => None,
            })
            .collect()
    }
    pub fn target(&self) -> &IssueCommitmentTargetV1 {
        &self.target
    }
    /// Replace the selected Plan portion of a derived WorkPackage or Attempt
    /// observation with the same endpoint qualified for this Issue's demand.
    pub fn apply_selected_plan_lineage(&mut self, selected: &Self) -> Result<(), PlanningError> {
        let IssueCommitmentTargetV1::Plan { reference, .. } = &selected.target else {
            return Err(invalid(
                "Issue lineage requires an exact selected Plan endpoint",
            ));
        };
        if matches!(self.target, IssueCommitmentTargetV1::Plan { .. })
            || !matches!(selected.origin, IssueCommitmentOriginV1::Committed)
            || self.plan != *reference
            || self.project_id != selected.project_id
            || self.generation_id != selected.generation_id
            || self.planning_root != selected.planning_root
            || !self
                .source_endpoints
                .iter()
                .any(|e| e.target == selected.target && e.sources == selected.sources)
        {
            return Err(invalid(
                "derived Issue facts differ from their selected Plan endpoint or owner cut",
            ));
        }
        self.source_endpoints
            .retain(|e| !matches!(e.target, IssueCommitmentTargetV1::Plan { .. }));
        self.source_endpoints
            .extend(selected.source_endpoints.iter().cloned());
        self.correspondence
            .retain(|row| !matches!(row.after_target, IssueCommitmentTargetV1::Plan { .. }));
        self.correspondence
            .extend(selected.correspondence.iter().cloned());
        self.plan_ancestry.clone_from(&selected.plan_ancestry);
        Ok(())
    }

    pub fn with_attempt_observation(
        mut taskfacts: Self,
        observation: IssueAttemptLinkObservationV1,
    ) -> Result<Option<Self>, PlanningError> {
        let IssueCommitmentTargetV1::WorkPackageSpec { reference, .. } = &taskfacts.target else {
            return Err(invalid(
                "Attempt link requires exact WorkPackage owner facts",
            ));
        };
        if taskfacts.project_id != observation.project_id
            || taskfacts.generation_id != observation.generation_id
            || reference != &observation.work_package_spec_ref
        {
            return Err(invalid(
                "Attempt link observation belongs to another Project, generation or exact WorkPackage",
            ));
        }
        if observation.current_attempt_id.as_ref() != Some(&observation.attempt_id)
            || !matches!(
                observation.state,
                AttemptState::ReviewPending | AttemptState::Accepted
            )
        {
            return Ok(None);
        }
        let (Some(submission_root), Some(candidate_root)) =
            (observation.submission_root, observation.candidate_root)
        else {
            return Ok(None);
        };
        taskfacts.target = IssueCommitmentTargetV1::Attempt {
            work_package: observation.work_package_spec_ref,
            attempt_id: observation.attempt_id,
            submission_root,
        };
        taskfacts.owner_root = observation.attempt_owner_root;
        taskfacts.origin = IssueCommitmentOriginV1::CurrentAttempt {
            record_root: observation.record_root,
            binding_root: observation.binding_root,
            state: observation.state,
            candidate_root,
        };
        Ok(Some(taskfacts))
    }
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct IssueReferenceFactsV1 {
    pub(crate) project_id: ProjectId,
    pub(crate) generation_id: GenerationId,
    pub(crate) planning_root: Sha256Digest,
    pub(crate) owner_root: Sha256Digest,
    pub(crate) reference: IssueReferenceV1,
    pub(crate) current_status: Option<CanonicalPayload>,
}
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub struct IssueMutationFactsV1 {
    pub(super) commitments: Vec<IssueCommitmentFactsV1>,
    pub(super) references: Vec<IssueReferenceFactsV1>,
}
impl IssueMutationFactsV1 {
    pub fn new(
        commitments: Vec<IssueCommitmentFactsV1>,
        references: Vec<IssueReferenceFactsV1>,
    ) -> Self {
        Self {
            commitments,
            references,
        }
    }
    pub(super) fn retained(&self) -> Self {
        let mut value = self.clone();
        for reference in &mut value.references {
            reference.current_status = None;
        }
        value
    }
    pub(super) fn validate_cut(
        &self,
        project: &ProjectId,
        generation: &GenerationId,
        planning: &Sha256Digest,
    ) -> Result<(), PlanningError> {
        for fact in &self.commitments {
            if &fact.project_id != project
                || &fact.generation_id != generation
                || &fact.planning_root != planning
            {
                return Err(invalid(
                    "Issue commitment facts use another Project/generation/Planning cut",
                ));
            }
            match (&fact.origin, &fact.target) {
                (
                    IssueCommitmentOriginV1::PreparedPlanApproval {
                        candidate,
                        candidate_root,
                        ..
                    }
                    | IssueCommitmentOriginV1::PlanApprovalPreview {
                        candidate,
                        candidate_root,
                        ..
                    },
                    IssueCommitmentTargetV1::Plan {
                        reference,
                        candidate_root: target_root,
                    },
                ) if candidate == reference && candidate_root == target_root => {}
                (
                    IssueCommitmentOriginV1::PreparedWorkPackageApproval {
                        previous_work_package_root,
                        candidate,
                        candidate_root,
                        ..
                    }
                    | IssueCommitmentOriginV1::WorkPackageApprovalPreview {
                        previous_work_package_root,
                        candidate,
                        candidate_root,
                        ..
                    },
                    IssueCommitmentTargetV1::WorkPackageSpec {
                        reference,
                        candidate_root: target_root,
                        ..
                    },
                ) if previous_work_package_root == &fact.owner_root
                    && candidate == reference
                    && candidate_root == target_root => {}
                (
                    IssueCommitmentOriginV1::Committed,
                    IssueCommitmentTargetV1::Plan { .. }
                    | IssueCommitmentTargetV1::WorkPackageSpec { .. },
                ) => {}
                (
                    IssueCommitmentOriginV1::CurrentAttempt { state, .. },
                    IssueCommitmentTargetV1::Attempt { .. },
                ) if matches!(state, AttemptState::ReviewPending | AttemptState::Accepted) => {}
                _ => {
                    return Err(invalid(
                        "Issue commitment fact origin/target binding differs",
                    ));
                }
            }
        }
        for fact in &self.references {
            if &fact.project_id != project
                || &fact.generation_id != generation
                || &fact.planning_root != planning
            {
                return Err(invalid(
                    "Issue reference facts use another Project/generation/Planning cut",
                ));
            }
        }
        Ok(())
    }
}
#[derive(Clone, Debug, Default)]
pub struct IssueGateFactsV1 {
    pub(super) facts: IssueMutationFactsV1,
}
impl IssueGateFactsV1 {
    pub fn new(
        commitments: Vec<IssueCommitmentFactsV1>,
        references: Vec<IssueReferenceFactsV1>,
    ) -> Self {
        Self {
            facts: IssueMutationFactsV1::new(commitments, references),
        }
    }
}
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub struct IssueReadDemandV1 {
    pub commitments: Vec<IssueCommitmentTargetV1>,
    pub references: Vec<IssueReferenceV1>,
}
impl IssueReadDemandV1 {
    pub(super) fn target(&mut self, target: IssueCommitmentTargetV1) {
        if !self.commitments.contains(&target) {
            self.commitments.push(target);
        }
    }
    fn reference(&mut self, reference: IssueReferenceV1) {
        if !self.references.contains(&reference) {
            self.references.push(reference);
        }
    }
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum IssueGateTargetV1 {
    PlanApprove {
        plan: PlanRef,
    },
    WorkPackageApprove {
        work_package: WorkPackageSpecRef,
        plan: PlanRef,
    },
    AttemptPass {
        work_package: WorkPackageSpecRef,
        plan: PlanRef,
    },
    Release {
        plan: PlanRef,
        work_packages: Vec<WorkPackageSpecRef>,
    },
}
impl IssueGateTargetV1 {
    pub fn plan(&self) -> &PlanRef {
        match self {
            Self::PlanApprove { plan }
            | Self::WorkPackageApprove { plan, .. }
            | Self::AttemptPass { plan, .. }
            | Self::Release { plan, .. } => plan,
        }
    }
    fn work_packages(&self) -> Vec<&WorkPackageSpecRef> {
        match self {
            Self::WorkPackageApprove { work_package, .. }
            | Self::AttemptPass { work_package, .. } => vec![work_package],
            Self::Release { work_packages, .. } => work_packages.iter().collect(),
            Self::PlanApprove { .. } => vec![],
        }
    }
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IssueGateStatusV1 {
    Clear,
    Blocked,
    NotEvaluated,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct IssueGateBlockerV1 {
    pub(super) issue_id: IssueIdV1,
    pub(super) binding: IssueImpactBindingV1,
    pub(super) reason: String,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct IssueGateOutcomeV1 {
    pub(super) protocol: String,
    pub(super) schema_version: u64,
    pub(super) project_id: ProjectId,
    pub(super) generation_id: GenerationId,
    pub(super) planning_root: Sha256Digest,
    pub(super) target: IssueGateTargetV1,
    pub(super) status: IssueGateStatusV1,
    pub(super) blockers: Vec<IssueGateBlockerV1>,
    pub(super) required: IssueReadDemandV1,
    pub(super) reasons: Vec<String>,
}
impl IssueGateOutcomeV1 {
    pub fn project_id(&self) -> &ProjectId {
        &self.project_id
    }
    pub fn generation_id(&self) -> &GenerationId {
        &self.generation_id
    }
    pub fn planning_root(&self) -> &Sha256Digest {
        &self.planning_root
    }
    pub fn target_plan_ref(&self) -> &PlanRef {
        self.target.plan()
    }
    pub fn target(&self) -> &IssueGateTargetV1 {
        &self.target
    }
    pub fn is_clear(&self) -> bool {
        self.status == IssueGateStatusV1::Clear
    }
    pub fn as_json(&self) -> Value {
        json!(self)
    }
    pub fn require_clear(&self) -> Result<(), PlanningError> {
        if self.is_clear() {
            Ok(())
        } else {
            Err(invalid(format!(
                "Issue gate is {:?}: {}",
                self.status,
                self.as_json()
            )))
        }
    }
    pub fn not_evaluated(
        project_id: ProjectId,
        generation_id: GenerationId,
        planning_root: Sha256Digest,
        target: IssueGateTargetV1,
        reason: impl Into<String>,
    ) -> Self {
        Self {
            protocol: keelume_model::NG_PROTOCOL.into(),
            schema_version: 1,
            project_id,
            generation_id,
            planning_root,
            target,
            status: IssueGateStatusV1::NotEvaluated,
            blockers: vec![],
            required: IssueReadDemandV1::default(),
            reasons: vec![reason.into()],
        }
    }
    pub(crate) fn from_retained_value(value: &Value) -> Result<Self, PlanningError> {
        super::issues_wire::gate_outcome(value)
    }
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum IssueReadSelectionV1 {
    Current {
        issue_id: IssueIdV1,
    },
    List {
        limit: usize,
        after: Option<IssueIdV1>,
    },
    History {
        issue_id: IssueIdV1,
        limit: usize,
        after_sequence: Option<u64>,
    },
}
impl IssueReadSelectionV1 {
    pub fn mode(&self) -> &'static str {
        match self {
            Self::Current { .. } => "current",
            Self::List { .. } => "list",
            Self::History { .. } => "history",
        }
    }
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct IssueReadRequestV1 {
    pub(super) project_id: ProjectId,
    pub(super) generation_id: GenerationId,
    pub(super) expected_planning_root: Option<Sha256Digest>,
    pub(super) selection: IssueReadSelectionV1,
}
impl IssueReadRequestV1 {
    pub fn project_id(&self) -> &ProjectId {
        &self.project_id
    }
    pub fn generation_id(&self) -> &GenerationId {
        &self.generation_id
    }
    pub fn selection(&self) -> &IssueReadSelectionV1 {
        &self.selection
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(super) enum IssueBodyV1 {
    General {
        fields: IssueGeneralFieldsV1,
    },
    ReferenceOnly {
        content: ValidatedText,
        references: Vec<IssueReferenceV1>,
    },
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(super) struct IssueCurrentV1 {
    pub id: IssueIdV1,
    pub revision: Revision,
    pub root: Sha256Digest,
    pub source: IssueSourceV1,
    pub corrections: Vec<IssueSourceV1>,
    pub user_origin: bool,
    pub body: IssueBodyV1,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(super) struct IssueOccurrenceV1 {
    pub coordinate: super::PlanningCurrentCoordinateV2,
    pub request: IssueRequestV1,
    pub observation: PlanAdmissionObservationV1,
    pub facts: IssueMutationFactsV1,
    pub resolved_grant: Option<IssueDecisionGrantV1>,
    pub before_issue_root: Option<Sha256Digest>,
    pub after_issue_root: Sha256Digest,
}
impl IssueOccurrenceV1 {
    pub(super) fn history_json(&self) -> Result<Value, PlanningError> {
        let recorded_grant = self
            .resolved_grant
            .as_ref()
            .map(|grant| {
                Ok::<_, PlanningError>(IssueDecisionGrantSourceV1::Recorded {
                    operation_epoch: self.coordinate.operation_epoch(),
                    operation_id: self.coordinate.operation_id().clone(),
                    grant_root: grant.root()?,
                })
            })
            .transpose()?;
        Ok(json!({
            "kind":"issue","issue_id":self.request.issue_id()?,
            "coordinate":self.coordinate,"request":self.request,
            "observed_at_unix_ms":self.observation.observed_at_unix_ms(),
            "before_issue_root":self.before_issue_root,"after_issue_root":self.after_issue_root,
            "resolved_grant":self.resolved_grant,"recorded_grant":recorded_grant,
            "authority":false
        }))
    }
}
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(super) struct IssueBookV1 {
    pub history: Vec<Arc<IssueOccurrenceV1>>,
    pub current: BTreeMap<IssueIdV1, IssueCurrentV1>,
}
impl IssueBookV1 {
    pub fn semantic_value(&self) -> Value {
        json!(self.history.iter().map(Arc::as_ref).collect::<Vec<_>>())
    }
    pub fn coordinates(&self) -> impl Iterator<Item = &super::PlanningCurrentCoordinateV2> {
        self.history.iter().map(|h| &h.coordinate)
    }
    fn issue(&self, id: &IssueIdV1) -> Result<&IssueCurrentV1, PlanningError> {
        self.current
            .get(id)
            .ok_or_else(|| invalid("unknown Issue ID"))
    }
    fn protected(current: &IssueCurrentV1) -> bool {
        current.user_origin
            || matches!(&current.body,IssueBodyV1::General{fields} if !fields.impact_bindings.is_empty())
    }
    pub fn current_root(&self, id: &IssueIdV1) -> Result<&Sha256Digest, PlanningError> {
        Ok(&self.issue(id)?.root)
    }

    pub fn preparation(
        &self,
        request: &IssueRequestV1,
    ) -> Result<IssueChangePreparationV1, PlanningError> {
        let IssueCommandV1::IssueChange {
            issue_id,
            change: IssueChangeV1::General { change },
        } = &request.command
        else {
            return Err(invalid(
                "decision preparation requires an existing general Issue change",
            ));
        };
        self.prepare_change(
            &request.project_id,
            &request.generation_id,
            issue_id,
            change,
        )
    }
    fn prepare_change(
        &self,
        project_id: &ProjectId,
        generation_id: &GenerationId,
        issue_id: &IssueIdV1,
        change: &IssueGeneralChangeV1,
    ) -> Result<IssueChangePreparationV1, PlanningError> {
        let before = self.issue(issue_id)?;
        let IssueBodyV1::General { fields } = &before.body else {
            return Err(invalid("reference-only Issue has no general decision"));
        };
        change.fields.validate()?;
        let protected_before = Self::protected(before);
        let protected_after = before.user_origin
            || change
                .provenance_correction
                .as_ref()
                .is_some_and(|s| s.kind == IssueSourceKindV1::User)
            || !change.fields.impact_bindings.is_empty();
        let fields_changed = fields != &change.fields;
        let mut required = Vec::new();
        if protected_before
            && (fields.content != change.fields.content
                || fields
                    .impact_bindings
                    .iter()
                    .any(|b| !change.fields.impact_bindings.contains(b)))
        {
            required.push(IssueDecisionActionV1::AmendProtected);
        }
        if (protected_before || protected_after) && (fields_changed || !protected_before) {
            match change.fields.decision {
                IssueDecisionV1::Deferred => required.push(IssueDecisionActionV1::Defer),
                IssueDecisionV1::NotAdopted => required.push(IssueDecisionActionV1::NotAdopt),
                _ => {}
            }
        }
        // Only the first admitted link for a binding is normal intake. Consult
        // this Issue's retained history once: removing a link must not reset
        // that exception and allow an unapproved replacement on the next call.
        // Historical links already passed their original owner-facts checks.
        let added_links = change
            .fields
            .links
            .iter()
            .filter(|link| !fields.links.contains(link))
            .collect::<Vec<_>>();
        if protected_before && !added_links.is_empty() {
            let mut previously_linked = Vec::new();
            for occurrence in &self.history {
                if occurrence.request.issue_id()? != *issue_id {
                    continue;
                }
                let links = match &occurrence.request.command {
                    IssueCommandV1::IssueRecord {
                        record: IssueRecordV1::General { links, .. },
                    } => links,
                    IssueCommandV1::IssueChange {
                        change: IssueChangeV1::General { change },
                        ..
                    } => &change.fields.links,
                    _ => continue,
                };
                previously_linked.extend(links.iter().map(|link| &link.binding));
            }
            if added_links
                .iter()
                .any(|link| previously_linked.contains(&&link.binding))
                && !required.contains(&IssueDecisionActionV1::AmendProtected)
            {
                required.push(IssueDecisionActionV1::AmendProtected);
            }
        }
        let action = match change.fields.decision {
            IssueDecisionV1::Deferred => IssueDecisionActionV1::Defer,
            IssueDecisionV1::NotAdopted => IssueDecisionActionV1::NotAdopt,
            _ => IssueDecisionActionV1::AmendProtected,
        };
        let subject = IssueDecisionSubjectV1 {
            protocol: keelume_model::NG_PROTOCOL.into(),
            schema_version: 1,
            project_id: project_id.clone(),
            generation_id: generation_id.clone(),
            issue_id: issue_id.clone(),
            exact_before_issue_root: before.root.clone(),
            action,
            complete_action_payload: change.clone(),
        };
        let subject_root =
            digest(&json!({"algorithm":"keelume.issue.decision-subject.v1","subject":subject}))?;
        Ok(IssueChangePreparationV1 {
            subject,
            subject_root,
            required_field_actions: required,
            request_template: None,
            next_issue_revision: Revision::new(
                before
                    .revision
                    .get()
                    .checked_add(1)
                    .ok_or_else(|| invalid("Issue revision overflow"))?,
            )
            .map_err(|e| invalid(e.to_string()))?,
        })
    }
    pub(super) fn prepare_decision(
        &self,
        input: &IssueDecisionPreparationRequestV1,
        prefix: u64,
    ) -> Result<IssueChangePreparationV1, PlanningError> {
        let IssueChangeV1::General { change } = &input.change else {
            return Err(invalid("reference-only Issue has no general decision"));
        };
        let mut preparation = self.prepare_change(
            input.project_id(),
            input.generation_id(),
            &input.issue_id,
            change,
        )?;
        let mut template = input.original.clone();
        if let Some(path) = input.decision_subject_path {
            codec::fill_proposed_subject(template.pointer_mut(path), &preparation.subject_root)?;
        }
        let resolved = input
            .grant_source
            .as_ref()
            .map(|source| self.resolve_grant(source, prefix))
            .transpose()?;
        for (index, (grant_root, effective_at_unix_ms)) in input.revocations.iter().enumerate() {
            let grant = self.revocation_grant(grant_root, resolved.as_ref())?;
            let root =
                IssueGrantRevocationV1::subject_root(grant_root, *effective_at_unix_ms, grant)?;
            codec::fill_proposed_subject(
                template.pointer_mut(&format!(
                    "/observed_revocations/{index}/original/subject_root"
                )),
                &root,
            )?;
        }
        preparation.request_template = Some(super::issues_wire::request(&template)?);
        Ok(preparation)
    }
    fn revocation_grant<'a>(
        &'a self,
        root: &Sha256Digest,
        resolved: Option<&'a IssueDecisionGrantV1>,
    ) -> Result<&'a IssueDecisionGrantV1, PlanningError> {
        resolved
            .filter(|grant| grant.root().ok().as_ref() == Some(root))
            .or_else(|| {
                self.history
                    .iter()
                    .filter_map(|occurrence| occurrence.resolved_grant.as_ref())
                    .find(|grant| grant.root().ok().as_ref() == Some(root))
            })
            .ok_or_else(|| invalid("revocation has no admitted Issue grant original"))
    }
    fn resolve_grant(
        &self,
        source: &IssueDecisionGrantSourceV1,
        prefix: u64,
    ) -> Result<IssueDecisionGrantV1, PlanningError> {
        match source {
            IssueDecisionGrantSourceV1::Inline { grant } => Ok(grant.clone()),
            IssueDecisionGrantSourceV1::Recorded {
                operation_epoch,
                operation_id,
                grant_root,
            } => {
                let occurrence = self
                    .history
                    .iter()
                    .find(|h| {
                        h.coordinate.operation_epoch() == *operation_epoch
                            && h.coordinate.operation_id() == operation_id
                            && h.coordinate.sequence() <= prefix
                    })
                    .ok_or_else(|| invalid("recorded Issue grant occurrence is unavailable"))?;
                let grant = occurrence
                    .resolved_grant
                    .as_ref()
                    .ok_or_else(|| invalid("recorded operation did not admit an Issue grant"))?;
                if &grant.root()? != grant_root {
                    return Err(invalid("recorded Issue grant root differs"));
                }
                Ok(grant.clone())
            }
        }
    }
    fn authorize(
        &self,
        request: &IssueRequestV1,
        preparation: Option<&IssueChangePreparationV1>,
        observation: &PlanAdmissionObservationV1,
    ) -> Result<Option<IssueDecisionGrantV1>, PlanningError> {
        let required = preparation.is_some_and(|p| !p.required_field_actions.is_empty());
        let resolved = match &request.decision {
            None if !required => None,
            None => {
                return Err(invalid(
                    "protected Issue change requires an exact human or bounded delegated decision",
                ));
            }
            Some(DeclaredIssueDecisionV1::Human {
                transport,
                original,
            }) => {
                let preparation = preparation.ok_or_else(|| {
                    invalid("Issue intake/reference-only has no human decision subject")
                })?;
                reducer::validate_plan_human_decision(
                    original,
                    &preparation.subject_root,
                    &request.actor_reference,
                )?;
                reducer::validate_decision_transport(
                    *transport,
                    &original.actor_reference,
                    &request.actor_reference,
                    original.permitted_couriers.as_deref(),
                )?;
                None
            }
            Some(DeclaredIssueDecisionV1::Delegated {
                transport,
                decision_maker_reference,
                subject_root,
                grant,
                ..
            }) => {
                let preparation = preparation.ok_or_else(|| {
                    invalid("Issue intake/reference-only has no delegated decision subject")
                })?;
                let original = self.resolve_grant(grant, observation.prefix_sequence())?;
                preparation.require_delegated(subject_root, &original.allowed_actions)?;
                if original.project_id != request.project_id
                    || original.generation_id != request.generation_id
                    || original.issue_id != request.issue_id()?
                    || original.delegate_reference != *decision_maker_reference
                    || original
                        .maximum_revision
                        .is_some_and(|r| preparation.next_issue_revision > r)
                    || original
                        .not_before_unix_ms
                        .is_some_and(|t| observation.observed_at_unix_ms() < t)
                    || original
                        .expires_at_unix_ms
                        .is_some_and(|t| observation.observed_at_unix_ms() > t)
                {
                    return Err(invalid(
                        "Issue grant scope, delegate, revision or observed time differs",
                    ));
                }
                reducer::validate_decision_transport(
                    *transport,
                    decision_maker_reference,
                    &request.actor_reference,
                    original.permitted_couriers.as_deref(),
                )?;
                for old in &self.history {
                    if let Some(g) = &old.resolved_grant {
                        if g.grant_id == original.grant_id && g != &original {
                            return Err(invalid("same Issue grant ID has a different original"));
                        }
                    }
                }
                Some(original)
            }
        };
        // Revocations remain issuer-bound originals in this very history.
        for revocation in &request.observed_revocations {
            let grant = self.revocation_grant(&revocation.grant_root, resolved.as_ref())?;
            if revocation.original.actor_reference != grant.issuer_reference {
                return Err(invalid("Issue revocation issuer differs"));
            }
            reducer::validate_plan_human_decision(
                &revocation.original,
                &IssueGrantRevocationV1::subject_root(
                    &revocation.grant_root,
                    revocation.effective_at_unix_ms,
                    grant,
                )?,
                &request.actor_reference,
            )?;
        }
        if let Some(grant) = &resolved {
            let root = grant.root()?;
            if self
                .history
                .iter()
                .flat_map(|h| h.request.observed_revocations.iter())
                .chain(request.observed_revocations.iter())
                .any(|r| {
                    r.grant_root == root
                        && r.effective_at_unix_ms <= observation.observed_at_unix_ms()
                })
            {
                return Err(invalid(
                    "Issue decision grant was revoked at the observed admission time",
                ));
            }
        }
        Ok(resolved)
    }
    pub fn demand(&self, request: &IssueRequestV1) -> Result<IssueReadDemandV1, PlanningError> {
        let mut d = IssueReadDemandV1::default();
        match &request.command {
            IssueCommandV1::IssueRecord {
                record:
                    IssueRecordV1::General {
                        impact_bindings,
                        links,
                        ..
                    },
            } => {
                for b in impact_bindings {
                    d.target(b.target());
                }
                for l in links {
                    d.target(l.target.clone());
                }
            }
            IssueCommandV1::IssueRecord {
                record: IssueRecordV1::ReferenceOnly { references, .. },
            } => {
                for r in references {
                    d.reference(r.clone());
                }
            }
            IssueCommandV1::IssueChange { issue_id, change } => {
                self.issue(issue_id)?;
                match change {
                    IssueChangeV1::General { change } => {
                        for b in &change.fields.impact_bindings {
                            d.target(b.target());
                        }
                        for l in &change.fields.links {
                            d.target(l.target.clone());
                        }
                    }
                    IssueChangeV1::ReferenceOnly { change } => {
                        for r in &change.add_references {
                            d.reference(r.clone());
                        }
                    }
                }
            }
        }
        Ok(d)
    }
    pub fn reduce(
        mut self,
        request: &IssueRequestV1,
        observation: &PlanAdmissionObservationV1,
        facts: &IssueMutationFactsV1,
        coordinate: super::PlanningCurrentCoordinateV2,
    ) -> Result<(Self, IssueOccurrenceV1), PlanningError> {
        if coordinate.operation_epoch() != request.operation_epoch
            || coordinate.operation_id() != &request.operation_id
            || observation.prefix_sequence().checked_add(1) != Some(coordinate.sequence())
            || self
                .history
                .last()
                .is_some_and(|h| h.coordinate.sequence() >= coordinate.sequence())
        {
            return Err(invalid(
                "Issue event coordinate is duplicate or does not follow its observed prefix",
            ));
        }
        facts.validate_cut(
            &request.project_id,
            &request.generation_id,
            request.expected_planning_root.as_digest(),
        )?;
        validate_mutation_facts(&self.demand(request)?, facts)?;
        let id = request.issue_id()?;
        let previous = self.current.get(&id);
        let preparation = if matches!(
            &request.command,
            IssueCommandV1::IssueChange {
                change: IssueChangeV1::General { .. },
                ..
            }
        ) {
            Some(self.preparation(request)?)
        } else {
            None
        };
        let resolved_grant = self.authorize(request, preparation.as_ref(), observation)?;
        let (source, mut corrections, user_origin, body, revision) = match &request.command {
            IssueCommandV1::IssueRecord { record } => {
                if previous.is_some() {
                    return Err(invalid("Issue ID already exists"));
                }
                match record {
                    IssueRecordV1::General {
                        source,
                        content,
                        impact_bindings,
                        links,
                    } => {
                        if source.registered_by != request.actor_reference {
                            return Err(invalid("Issue registered_by differs from actual actor"));
                        }
                        let fields = IssueGeneralFieldsV1 {
                            content: content.clone(),
                            impact_bindings: impact_bindings.clone(),
                            decision: IssueDecisionV1::Pending,
                            reason: None,
                            revisit_conditions: vec![],
                            links: links.clone(),
                        };
                        fields.validate()?;
                        (
                            source.clone(),
                            vec![],
                            source.kind == IssueSourceKindV1::User,
                            IssueBodyV1::General { fields },
                            Revision::new(1).map_err(|e| invalid(e.to_string()))?,
                        )
                    }
                    IssueRecordV1::ReferenceOnly {
                        source,
                        content,
                        references,
                    } => {
                        if references.is_empty() || source.registered_by != request.actor_reference
                        {
                            return Err(invalid(
                                "reference-only Issue needs an original and its actual registrar",
                            ));
                        }
                        (
                            source.clone(),
                            vec![],
                            source.kind == IssueSourceKindV1::User,
                            IssueBodyV1::ReferenceOnly {
                                content: content.clone(),
                                references: references.clone(),
                            },
                            Revision::new(1).map_err(|e| invalid(e.to_string()))?,
                        )
                    }
                }
            }
            IssueCommandV1::IssueChange { change, .. } => {
                let old = self.issue(&id)?;
                let revision = Revision::new(
                    old.revision
                        .get()
                        .checked_add(1)
                        .ok_or_else(|| invalid("Issue revision overflow"))?,
                )
                .map_err(|e| invalid(e.to_string()))?;
                let mut corrections = old.corrections.clone();
                let (body, correction) = match (&old.body, change) {
                    (IssueBodyV1::General { .. }, IssueChangeV1::General { change }) => (
                        IssueBodyV1::General {
                            fields: change.fields.clone(),
                        },
                        change.provenance_correction.as_ref(),
                    ),
                    (
                        IssueBodyV1::ReferenceOnly { references, .. },
                        IssueChangeV1::ReferenceOnly { change },
                    ) => {
                        let mut references = references.clone();
                        for r in &change.add_references {
                            if references.contains(r) {
                                return Err(invalid(
                                    "reference-only change repeats an existing original",
                                ));
                            }
                            references.push(r.clone());
                        }
                        (
                            IssueBodyV1::ReferenceOnly {
                                content: change.content.clone(),
                                references,
                            },
                            change.provenance_correction.as_ref(),
                        )
                    }
                    _ => return Err(invalid("Issue variant is immutable")),
                };
                if let Some(c) = correction {
                    if c.registered_by != request.actor_reference {
                        return Err(invalid("provenance correction registrar differs"));
                    }
                    corrections.push(c.clone());
                }
                (
                    old.source.clone(),
                    corrections,
                    old.user_origin
                        || correction.is_some_and(|c| c.kind == IssueSourceKindV1::User),
                    body,
                    revision,
                )
            }
        };
        if let IssueBodyV1::General { fields } = &body {
            for b in &fields.impact_bindings {
                let members = endpoint(&b.target(), &facts.commitments)?
                    .ok_or_else(|| invalid("Issue binding exact endpoint unavailable"))?;
                if !members.iter().any(|m| member_matches(b, m)) {
                    return Err(invalid(
                        "Issue binding source identity does not exist in its exact owner original",
                    ));
                }
            }
            for l in &fields.links {
                if !link_valid(&l.binding, &l.target, &facts.commitments)? {
                    return Err(invalid(
                        "Issue commitment link is nonexistent, unrelated or outside its actual lineage",
                    ));
                }
            }
        }
        let before_issue_root = previous.map(|i| i.root.clone());
        let retained = facts.retained();
        let root = digest(
            &json!({"algorithm":"keelume.issue.version.v1","project_id":request.project_id,"generation_id":request.generation_id,"issue_id":id,"revision":revision,"previous_root":before_issue_root,"request":request,"observation":observation,"coordinate":coordinate,"facts":retained,"resolved_grant":resolved_grant}),
        )?;
        let current = IssueCurrentV1 {
            id: id.clone(),
            revision,
            root: root.clone(),
            source,
            corrections: std::mem::take(&mut corrections),
            user_origin,
            body,
        };
        let occurrence = IssueOccurrenceV1 {
            coordinate,
            request: request.clone(),
            observation: observation.clone(),
            facts: retained,
            resolved_grant,
            before_issue_root,
            after_issue_root: root,
        };
        self.current.insert(id, current);
        self.history.push(Arc::new(occurrence.clone()));
        Ok((self, occurrence))
    }
    pub fn restore(
        project: &ProjectId,
        generation: &GenerationId,
        base: u64,
        occurrences: Vec<IssueOccurrenceV1>,
    ) -> Result<Self, PlanningError> {
        let mut book = Self::default();
        let mut operations = std::collections::BTreeSet::new();
        for occurrence in occurrences {
            if !operations.insert((
                occurrence.coordinate.operation_epoch(),
                occurrence.coordinate.operation_id().clone(),
            )) {
                return Err(invalid("duplicate Issue operation in retained history"));
            }
            if &occurrence.request.project_id != project
                || &occurrence.request.generation_id != generation
                || occurrence.coordinate.sequence() > base
            {
                return Err(invalid("retained Issue history is outside its owner cut"));
            }
            let (next, actual) = book.reduce(
                &occurrence.request,
                &occurrence.observation,
                &occurrence.facts,
                occurrence.coordinate.clone(),
            )?;
            if actual != occurrence {
                return Err(invalid(
                    "retained Issue conclusion differs from its original reduction",
                ));
            }
            book = next;
        }
        Ok(book)
    }
    pub fn retained_plan_sources(
        &self,
        target: &IssueCommitmentTargetV1,
    ) -> Option<Vec<IssueCommitmentMemberV1>> {
        self.history
            .iter()
            .rev()
            .flat_map(|h| h.facts.commitments.iter())
            .flat_map(|f| f.source_endpoints.iter())
            .find(|e| &e.target == target)
            .map(|e| e.sources.clone())
    }
}
fn endpoint<'a>(
    target: &IssueCommitmentTargetV1,
    facts: &'a [IssueCommitmentFactsV1],
) -> Result<Option<&'a [IssueCommitmentMemberV1]>, PlanningError> {
    let mut found: Option<&[IssueCommitmentMemberV1]> = None;
    for f in facts {
        for e in &f.source_endpoints {
            if &e.target == target {
                if found.is_some_and(|old| old != e.sources.as_slice()) {
                    return Err(invalid(
                        "same exact commitment endpoint has conflicting owner facts",
                    ));
                }
                found = Some(&e.sources);
            }
        }
    }
    Ok(found)
}
fn member_matches(binding: &IssueImpactBindingV1, member: &IssueCommitmentMemberV1) -> bool {
    if &member.id != binding.source_id() {
        return false;
    }
    match (binding, &member.kind) {
        (IssueImpactBindingV1::Goal { .. }, IssueCommitmentMemberKindV1::Goal) => true,
        (
            IssueImpactBindingV1::Requirement { requirement_id, .. },
            IssueCommitmentMemberKindV1::Requirement {
                requirement_id: id, ..
            },
        ) => requirement_id == id,
        (
            IssueImpactBindingV1::Acceptance { acceptance_id, .. },
            IssueCommitmentMemberKindV1::Acceptance {
                acceptance_id: id, ..
            },
        ) => acceptance_id == id,
        _ => false,
    }
}
fn validate_mutation_facts(
    demand: &IssueReadDemandV1,
    facts: &IssueMutationFactsV1,
) -> Result<(), PlanningError> {
    for target in &demand.commitments {
        if !facts.commitments.iter().any(|f| &f.target == target)
            && endpoint(target, &facts.commitments)?.is_none()
        {
            return Err(invalid(
                "Issue mutation lacks an exact owner commitment original",
            ));
        }
    }
    for reference in &demand.references {
        if !facts.references.iter().any(|f| &f.reference == reference) {
            return Err(invalid("Issue reference lacks its original owner proof"));
        }
    }
    Ok(())
}
fn lineage(binding: &IssueImpactBindingV1, fact: &IssueCommitmentFactsV1) -> bool {
    let plan = fact.plan == *binding.plan() || fact.plan_ancestry.contains(binding.plan());
    plan && match binding {
        IssueImpactBindingV1::Acceptance { work_package, .. } => match &fact.target {
            IssueCommitmentTargetV1::WorkPackageSpec { reference, .. } => {
                reference == work_package || fact.work_package_ancestry.contains(work_package)
            }
            IssueCommitmentTargetV1::Attempt {
                work_package: reference,
                ..
            } => reference == work_package || fact.work_package_ancestry.contains(work_package),
            _ => false,
        },
        _ => true,
    }
}
// Exact owner endpoints locate a correspondence in the real ancestry chain.
// The producer orders each chain from current toward its actual predecessors.
fn transition_after(
    row: &IssueCommitmentCorrespondenceV1,
    start: &IssueCommitmentTargetV1,
    fact: &IssueCommitmentFactsV1,
) -> bool {
    if &row.after_target == start {
        return false;
    }
    if row.before_target.as_ref() == Some(start) {
        return true;
    }
    match &row.after_target {
        IssueCommitmentTargetV1::Plan {
            reference: after, ..
        } => {
            let start_plan = match start {
                IssueCommitmentTargetV1::Plan { reference, .. } => Some(reference),
                IssueCommitmentTargetV1::WorkPackageSpec { plan, .. } => Some(plan),
                IssueCommitmentTargetV1::Attempt { work_package, .. } => {
                    fact.source_endpoints.iter().find_map(|e| match &e.target {
                        IssueCommitmentTargetV1::WorkPackageSpec {
                            plan, reference, ..
                        } if reference == work_package => Some(plan),
                        _ => None,
                    })
                }
            };
            // An approval disposition covers the whole interval from
            // its Approved baseline to the last Frozen. A link established
            // inside that interval is governed by the subsequent Frozen
            // corrections, which carry their own exact endpoints.
            if let (
                Some(start),
                Some(IssueCommitmentTargetV1::Plan {
                    reference: before, ..
                }),
            ) = (start_plan, row.before_target.as_ref())
                && matches!(
                    row.relation,
                    IssueCommitmentRelationV1::Change | IssueCommitmentRelationV1::Remove
                )
                && before.plan_id == start.plan_id
                && after.plan_id == start.plan_id
                && before.revision < start.revision
                && start.revision < after.revision
                && fact.plan_ancestry.contains(start)
            {
                return false;
            }
            start_plan
                .and_then(|start| fact.plan_ancestry.iter().position(|r| r == start))
                .zip(fact.plan_ancestry.iter().position(|r| r == after))
                .is_none_or(|(start, after)| after < start)
        }
        IssueCommitmentTargetV1::WorkPackageSpec {
            reference: after, ..
        } => {
            let start_work_package = match start {
                IssueCommitmentTargetV1::WorkPackageSpec { reference, .. } => Some(reference),
                IssueCommitmentTargetV1::Attempt { work_package, .. } => Some(work_package),
                _ => None,
            };
            start_work_package
                .and_then(|start| fact.work_package_ancestry.iter().position(|r| r == start))
                .zip(fact.work_package_ancestry.iter().position(|r| r == after))
                .is_none_or(|(start, after)| after < start)
        }
        IssueCommitmentTargetV1::Attempt { .. } => false,
    }
}
fn linked_members(
    binding: &IssueImpactBindingV1,
    fact: &IssueCommitmentFactsV1,
) -> Vec<Sha256Digest> {
    // Owner rows can arrive in independent Plan/WorkPackage traversal order. Build a
    // transient adjacency view so a genuine multi-hop equivalence is not lost.
    let mut edges: BTreeMap<Sha256Digest, Vec<Sha256Digest>> = BTreeMap::new();
    for row in &fact.correspondence {
        if transition_after(row, &binding.target(), fact) {
            for before in &row.before {
                edges
                    .entry(before.clone())
                    .or_default()
                    .extend(row.after.iter().cloned());
            }
        }
    }
    let mut seen = std::collections::BTreeSet::from([binding.source_id().clone()]);
    let mut pending = vec![binding.source_id().clone()];
    while let Some(before) = pending.pop() {
        if let Some(after) = edges.get(&before) {
            for id in after {
                if seen.insert(id.clone()) {
                    pending.push(id.clone());
                }
            }
        }
    }
    seen.into_iter().collect()
}
fn link_valid(
    binding: &IssueImpactBindingV1,
    target: &IssueCommitmentTargetV1,
    facts: &[IssueCommitmentFactsV1],
) -> Result<bool, PlanningError> {
    let original = endpoint(&binding.target(), facts)?
        .ok_or_else(|| invalid("binding lacks its exact original source endpoint"))?;
    if !original.iter().any(|m| member_matches(binding, m)) {
        return Err(invalid(
            "binding source kind/id is absent from its exact original",
        ));
    }
    let Some(fact) = facts.iter().find(|f| &f.target == target) else {
        return Ok(false);
    };
    if !lineage(binding, fact) {
        return Ok(false);
    }
    let ids = linked_members(binding, fact);
    Ok(fact.sources.iter().any(|m| {
        ids.contains(&m.id)
            && match (binding, &m.kind) {
                (IssueImpactBindingV1::Goal { .. }, IssueCommitmentMemberKindV1::Goal) => true,
                (
                    IssueImpactBindingV1::Requirement { .. },
                    IssueCommitmentMemberKindV1::Requirement { .. },
                ) => true,
                (
                    IssueImpactBindingV1::Acceptance { .. },
                    IssueCommitmentMemberKindV1::Acceptance { .. },
                ) => true,
                (
                    IssueImpactBindingV1::Requirement { requirement_id, .. },
                    IssueCommitmentMemberKindV1::Acceptance {
                        requirement_ids, ..
                    },
                ) => requirement_ids.contains(requirement_id),
                _ => false,
            }
    }))
}

impl IssueBookV1 {
    pub fn gate_demand(&self, target: &IssueGateTargetV1) -> IssueReadDemandV1 {
        let mut d = IssueReadDemandV1::default();
        for issue in self.current.values() {
            if let IssueBodyV1::General { fields } = &issue.body {
                if matches!(
                    fields.decision,
                    IssueDecisionV1::Deferred | IssueDecisionV1::NotAdopted
                ) {
                    continue;
                }
                for b in &fields.impact_bindings {
                    // Only an actual owner lineage can exclude a same-Plan source.
                    if b.plan().plan_id != target.plan().plan_id {
                        continue;
                    }
                    if matches!(
                        (b, target),
                        (
                            IssueImpactBindingV1::Goal { .. },
                            IssueGateTargetV1::WorkPackageApprove { .. }
                                | IssueGateTargetV1::AttemptPass { .. }
                        )
                    ) {
                        continue;
                    }
                    if let IssueImpactBindingV1::Acceptance { work_package, .. } = b {
                        if !target
                            .work_packages()
                            .iter()
                            .any(|t| t.work_package_id == work_package.work_package_id)
                        {
                            continue;
                        }
                    }
                    d.target(b.target());
                    for l in fields.links.iter().filter(|l| &l.binding == b) {
                        d.target(l.target.clone());
                    }
                }
            }
        }
        d
    }
    pub fn gate(
        &self,
        project: &ProjectId,
        generation: &GenerationId,
        planning: &Sha256Digest,
        target: &IssueGateTargetV1,
        facts: &IssueGateFactsV1,
    ) -> Result<IssueGateOutcomeV1, PlanningError> {
        facts.facts.validate_cut(project, generation, planning)?;
        let mut outcome = IssueGateOutcomeV1 {
            protocol: keelume_model::NG_PROTOCOL.into(),
            schema_version: 1,
            project_id: project.clone(),
            generation_id: generation.clone(),
            planning_root: planning.clone(),
            target: target.clone(),
            status: IssueGateStatusV1::Clear,
            blockers: vec![],
            required: IssueReadDemandV1::default(),
            reasons: vec![],
        };
        let gatefacts = facts
            .facts
            .commitments
            .iter()
            .filter(|f| match (&f.target, target) {
                (
                    IssueCommitmentTargetV1::Plan { reference, .. },
                    IssueGateTargetV1::PlanApprove { plan }
                    | IssueGateTargetV1::Release { plan, .. },
                ) => reference == plan,
                (
                    IssueCommitmentTargetV1::WorkPackageSpec { reference, .. },
                    IssueGateTargetV1::WorkPackageApprove { work_package, .. }
                    | IssueGateTargetV1::AttemptPass { work_package, .. },
                ) => reference == work_package,
                (
                    IssueCommitmentTargetV1::WorkPackageSpec { reference, .. },
                    IssueGateTargetV1::Release { work_packages, .. },
                ) => work_packages.contains(reference),
                _ => false,
            })
            .collect::<Vec<_>>();
        for issue in self.current.values() {
            let IssueBodyV1::General { fields } = &issue.body else {
                continue;
            };
            if matches!(
                fields.decision,
                IssueDecisionV1::Deferred | IssueDecisionV1::NotAdopted
            ) {
                continue;
            }
            for binding in &fields.impact_bindings {
                if binding.plan().plan_id != target.plan().plan_id {
                    continue;
                }
                if matches!(
                    (binding, target),
                    (
                        IssueImpactBindingV1::Goal { .. },
                        IssueGateTargetV1::WorkPackageApprove { .. }
                            | IssueGateTargetV1::AttemptPass { .. }
                    )
                ) {
                    continue;
                }
                if let IssueImpactBindingV1::Acceptance { work_package, .. } = binding {
                    if !target
                        .work_packages()
                        .iter()
                        .any(|t| t.work_package_id == work_package.work_package_id)
                    {
                        continue;
                    }
                }
                let Some(original) = endpoint(&binding.target(), &facts.facts.commitments)? else {
                    outcome.required.target(binding.target());
                    continue;
                };
                let Some(original_member) = original.iter().find(|m| member_matches(binding, m))
                else {
                    return Err(invalid(
                        "gate binding does not exist in the exact original endpoint",
                    ));
                };
                let mut relevant = Vec::new();
                for f in &gatefacts {
                    if !lineage(binding, f) {
                        continue;
                    }
                    let ids = linked_members(binding, f);
                    let applicable=match (&binding, &f.target) {
                        (IssueImpactBindingV1::Goal{..},IssueCommitmentTargetV1::Plan{..})=>true,
                        (IssueImpactBindingV1::Requirement{..},IssueCommitmentTargetV1::Plan{..})=>true,
                        (IssueImpactBindingV1::Requirement{requirement_id,..},IssueCommitmentTargetV1::WorkPackageSpec{reference,..})=>{
                            matches!(&original_member.kind,IssueCommitmentMemberKindV1::Requirement{owner_work_package_id,..} if owner_work_package_id==&reference.work_package_id)
                            || f.sources.iter().any(|m|ids.contains(&m.id)&&matches!(&m.kind,IssueCommitmentMemberKindV1::Requirement{owner_work_package_id,..} if owner_work_package_id==&reference.work_package_id))
                            || f.sources.iter().any(|m|matches!(&m.kind,IssueCommitmentMemberKindV1::Acceptance{requirement_ids,..} if requirement_ids.contains(requirement_id)))
                        },
                        (IssueImpactBindingV1::Acceptance{work_package,..},IssueCommitmentTargetV1::WorkPackageSpec{reference,..})=>work_package.work_package_id==reference.work_package_id,
                        _=>false,
                    };
                    if applicable {
                        relevant.push(*f);
                    }
                }
                if relevant.is_empty() {
                    // An unrelated owner WorkPackage is clear only with complete owner
                    // facts demonstrating its actual sources and lineage.
                    let owner_work_package = match &original_member.kind {
                        IssueCommitmentMemberKindV1::Requirement {
                            owner_work_package_id,
                            ..
                        } => Some(owner_work_package_id),
                        _ => None,
                    };
                    let definitely_unrelated = owner_work_package.is_some_and(|owner| {
                        !target.work_packages().is_empty()
                            && target
                                .work_packages()
                                .iter()
                                .all(|t| &t.work_package_id != owner)
                    }) && !gatefacts.is_empty();
                    if !definitely_unrelated {
                        outcome.reasons.push(format!(
                            "Issue {} requires the actual gate candidate and commitment lineage",
                            binding.source_id().as_str()
                        ));
                    }
                    continue;
                }
                let mut satisfied = false;
                for link in fields.links.iter().filter(|l| &l.binding == binding) {
                    if !facts
                        .facts
                        .commitments
                        .iter()
                        .any(|f| f.target == link.target)
                    {
                        outcome.required.target(link.target.clone());
                        continue;
                    }
                    if !link_valid(binding, &link.target, &facts.facts.commitments)? {
                        continue;
                    }
                    for gatefact in &relevant {
                        if link.target == gatefact.target {
                            satisfied = true;
                            break;
                        }
                        let exact_frozen_promotion = match (&link.target, &gatefact.origin) {
                            (
                                IssueCommitmentTargetV1::Plan { reference, .. },
                                IssueCommitmentOriginV1::PreparedPlanApproval { frozen, .. }
                                | IssueCommitmentOriginV1::PlanApprovalPreview { frozen, .. },
                            ) => reference == frozen,
                            (
                                IssueCommitmentTargetV1::WorkPackageSpec { reference, .. },
                                IssueCommitmentOriginV1::PreparedWorkPackageApproval {
                                    frozen, ..
                                }
                                | IssueCommitmentOriginV1::WorkPackageApprovalPreview {
                                    frozen, ..
                                },
                            ) => reference == frozen,
                            _ => false,
                        };
                        if exact_frozen_promotion
                            && link_valid(binding, &gatefact.target, &facts.facts.commitments)?
                        {
                            satisfied = true;
                            break;
                        }
                        // A retained commitment may cover a later version only
                        // along the real same-owner lineage with no changed or
                        // removed source in the admitted correspondence chain.
                        let same_owner = match (&link.target, &gatefact.target) {
                            (
                                IssueCommitmentTargetV1::Plan { reference, .. },
                                IssueCommitmentTargetV1::Plan { .. },
                            ) => gatefact.plan_ancestry.contains(reference),
                            (
                                IssueCommitmentTargetV1::WorkPackageSpec { reference, .. },
                                IssueCommitmentTargetV1::WorkPackageSpec { .. },
                            ) => gatefact.work_package_ancestry.contains(reference),
                            (
                                IssueCommitmentTargetV1::Attempt { work_package, .. },
                                IssueCommitmentTargetV1::WorkPackageSpec { reference, .. },
                            ) => work_package == reference,
                            _ => false,
                        };
                        let ids = linked_members(binding, gatefact);
                        let changed = gatefact.correspondence.iter().any(|r| {
                            transition_after(r, &link.target, gatefact)
                                && r.before.iter().any(|id| ids.contains(id))
                                && matches!(
                                    r.relation,
                                    IssueCommitmentRelationV1::Change
                                        | IssueCommitmentRelationV1::Remove
                                )
                        });
                        if same_owner
                            && !changed
                            && gatefact.sources.iter().any(|m| ids.contains(&m.id))
                        {
                            satisfied = true;
                            break;
                        }
                    }
                }
                if !satisfied {
                    outcome.blockers.push(IssueGateBlockerV1{issue_id:issue.id.clone(),binding:binding.clone(),reason:"pending/adopted Issue lacks a valid commitment link for this gate candidate".into()});
                }
            }
        }
        outcome.status = if !outcome.required.commitments.is_empty()
            || !outcome.required.references.is_empty()
            || !outcome.reasons.is_empty()
        {
            IssueGateStatusV1::NotEvaluated
        } else if outcome.blockers.is_empty() {
            IssueGateStatusV1::Clear
        } else {
            IssueGateStatusV1::Blocked
        };
        Ok(outcome)
    }
    pub fn read_demand(
        &self,
        request: &IssueReadRequestV1,
    ) -> Result<IssueReadDemandV1, PlanningError> {
        let mut d = IssueReadDemandV1::default();
        match &request.selection {
            IssueReadSelectionV1::Current { issue_id } => {
                if let IssueBodyV1::ReferenceOnly { references, .. } = &self.issue(issue_id)?.body {
                    for r in references {
                        d.reference(r.clone());
                    }
                }
            }
            IssueReadSelectionV1::List { limit, after } => {
                for issue in self
                    .current
                    .values()
                    .filter(|i| after.as_ref().is_none_or(|id| &i.id > id))
                    .take(*limit)
                {
                    if let IssueBodyV1::ReferenceOnly { references, .. } = &issue.body {
                        for r in references {
                            d.reference(r.clone());
                        }
                    }
                }
            }
            IssueReadSelectionV1::History { issue_id, .. } => {
                self.issue(issue_id)?;
            }
        }
        Ok(d)
    }
    pub fn read(
        &self,
        request: &IssueReadRequestV1,
        facts: &[IssueReferenceFactsV1],
    ) -> Result<Value, PlanningError> {
        let render = |issue: &IssueCurrentV1| {
            let statuses = if let IssueBodyV1::ReferenceOnly { references, .. } = &issue.body {
                references.iter().map(|r|{
                let status=facts.iter().find(|f|&f.reference==r).and_then(|f|f.current_status.as_ref());
                json!({"reference":r,"historical_reference":true,"current_status":status,"current_status_unavailable":status.is_none()})
            }).collect::<Vec<_>>()
            } else {
                vec![]
            };
            json!({"issue":issue,"reference_status":statuses})
        };
        Ok(match &request.selection {
            IssueReadSelectionV1::Current { issue_id } => {
                json!({"mode":"current","item":render(self.issue(issue_id)?)})
            }
            IssueReadSelectionV1::List { limit, after } => {
                let rows = self
                    .current
                    .values()
                    .filter(|i| after.as_ref().is_none_or(|id| &i.id > id))
                    .take(*limit)
                    .collect::<Vec<_>>();
                json!({"mode":"list","items":rows.iter().map(|i|render(i)).collect::<Vec<_>>(),"next_after":rows.last().map(|i|&i.id)})
            }
            IssueReadSelectionV1::History {
                issue_id,
                limit,
                after_sequence,
            } => {
                self.issue(issue_id)?;
                let rows = self
                    .history
                    .iter()
                    .filter(|h| {
                        h.request.issue_id().as_ref().is_ok_and(|id| id == issue_id)
                            && after_sequence.is_none_or(|n| h.coordinate.sequence() > n)
                    })
                    .take(*limit)
                    .collect::<Vec<_>>();
                json!({"mode":"history","issue_id":issue_id,"items":rows.iter().map(|h|h.history_json()).collect::<Result<Vec<_>, _>>()?,"next_after_sequence":rows.last().map(|h|h.coordinate.sequence()),"authority":false})
            }
        })
    }
    pub fn summary(&self) -> Value {
        let mut general = 0;
        let mut reference = 0;
        let mut pending = 0;
        for i in self.current.values() {
            match &i.body {
                IssueBodyV1::General { fields } => {
                    general += 1;
                    if matches!(
                        fields.decision,
                        IssueDecisionV1::Pending | IssueDecisionV1::Adopted
                    ) {
                        pending += 1;
                    }
                }
                IssueBodyV1::ReferenceOnly { .. } => reference += 1,
            }
        }
        json!({"total":self.current.len(),"general":general,"reference_only":reference,"pending_or_adopted":pending,"history_count":self.history.len()})
    }
}
