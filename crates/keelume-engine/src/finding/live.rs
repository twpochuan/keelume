//! New-generation standalone Finding records and current applicability.
//!
//! Application supplies same-cut owner observations. Cold restoration checks
//! retained admission facts; it does not re-admit retired upstream originals.
//! Complete Record and formal change events alone change Finding state.
//! Attempt acceptance is proof for explicit Resolve, never automatic closure.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use keelume_model::artifact::ArtifactRef;
use keelume_model::canonical::{CanonicalPayload, parse_json_strict};
use keelume_model::current::{
    BeforeRoots, CurrentEventPayload, OwnerDelta, OwnerRoot, OwnerState,
    profile::{CurrentOwner, CurrentProfile},
};
use keelume_model::event::{EventReceipt, StoredEvent};
use keelume_model::{
    AcceptanceId, AttemptId, AttemptState, DeclarationState, DeclaredRef, FindingCategory,
    FindingId, FindingSeverity, GenerationId, GitCommitId, ObjectRef, PlanRef, PlanRevision,
    Project, ProjectId, Sha256Digest, ValidatedText, WorkPackageId, WorkPackageSpecRef,
    WorkPackageSpecRevision,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::attempt::live::{
    AttemptAcceptedSuccessorStartFactsV1, AttemptApplicableFindingV1, AttemptCurrentCutV1,
    AttemptCurrentRecordV1, AttemptCurrentV2, AttemptFindingActionV1, AttemptFindingFactsV1,
};
use crate::planning::draft::PlanningCurrentV2;
use crate::work_package_spec::live::{
    WorkPackageApprovedAncestryV1, WorkPackageQualifiedApprovalV1,
    WorkPackageResolvedApprovalOriginalV1,
};

use super::policy::FindingObligationBasisV1;
use super::{
    FindingCorrectionModeV1, FindingErrorCodeV1, FindingErrorV1, FindingImpactV1,
    FindingOriginRoleV1,
};

pub const RECORD_ROUTE: &str = "finding_record";
pub const RECORD_ACTION: &str = "keelume.finding.recorded.v1";

/// Caller intent, not authority. Preparation rechecks every field.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct FindingOriginRequestV1 {
    pub attempt_id: AttemptId,
    pub attempt_record_root: Sha256Digest,
    pub binding_root: Sha256Digest,
    pub candidate_root: Option<Sha256Digest>,
}

/// Complete semantic intent. Optional fields must be explicitly present as null.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct FindingRecordRequestV1 {
    pub protocol: String,
    pub schema_version: u64,
    pub generation_id: GenerationId,
    pub project_id: ProjectId,
    pub operation_id: Sha256Digest,
    pub operation_epoch: keelume_model::OperationEpoch,
    pub actor_reference: DeclaredRef,
    pub work_package_id: WorkPackageId,
    pub finding_id: FindingId,
    pub expected_planning_root: Sha256Digest,
    pub expected_work_package_root: Sha256Digest,
    pub expected_attempt_root: Sha256Digest,
    pub expected_finding_root: Sha256Digest,
    pub work_package_qualification_root: Sha256Digest,
    pub origin: Option<FindingOriginRequestV1>,
    pub origin_role: FindingOriginRoleV1,
    pub category: FindingCategory,
    pub acceptance_ids: Vec<AcceptanceId>,
    pub source_reference: ValidatedText,
    pub source_excerpt: ValidatedText,
    pub source_digest: Option<Sha256Digest>,
    pub summary: ValidatedText,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawOrigin {
    attempt_id: String,
    attempt_record_root: String,
    binding_root: String,
    candidate_root: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRequest {
    protocol: String,
    schema_version: u64,
    generation_id: String,
    project_id: String,
    operation_id: String,
    operation_epoch: u64,
    actor_reference: String,
    work_package_id: String,
    finding_id: String,
    expected_planning_root: String,
    expected_work_package_root: String,
    expected_attempt_root: String,
    expected_finding_root: String,
    work_package_qualification_root: String,
    origin: Option<RawOrigin>,
    origin_role: String,
    category: String,
    acceptance_ids: Vec<String>,
    source_reference: String,
    source_excerpt: String,
    source_digest: Option<String>,
    summary: String,
}

impl FindingRecordRequestV1 {
    pub fn from_json(bytes: &[u8]) -> Result<Self, FindingErrorV1> {
        Self::from_value(checked(parse_json_strict(bytes))?)
    }

    pub fn from_value(value: Value) -> Result<Self, FindingErrorV1> {
        let raw: RawRequest = checked(serde_json::from_value(value.clone()))?;
        if raw.protocol != keelume_model::NG_PROTOCOL || raw.schema_version != 2 {
            return Err(invalid("unsupported Finding request protocol or schema"));
        }
        let origin = raw
            .origin
            .map(|row| {
                Ok::<_, FindingErrorV1>(FindingOriginRequestV1 {
                    attempt_id: checked(AttemptId::new(row.attempt_id))?,
                    attempt_record_root: checked(Sha256Digest::new(row.attempt_record_root))?,
                    binding_root: checked(Sha256Digest::new(row.binding_root))?,
                    candidate_root: row
                        .candidate_root
                        .map(|root| checked(Sha256Digest::new(root)))
                        .transpose()?,
                })
            })
            .transpose()?;
        let result = Self {
            protocol: raw.protocol,
            schema_version: raw.schema_version,
            generation_id: checked(GenerationId::new(raw.generation_id))?,
            project_id: checked(ProjectId::new(raw.project_id))?,
            operation_id: checked(Sha256Digest::new(raw.operation_id))?,
            operation_epoch: checked(keelume_model::OperationEpoch::new(raw.operation_epoch))?,
            actor_reference: checked(DeclaredRef::new(raw.actor_reference))?,
            work_package_id: checked(WorkPackageId::new(raw.work_package_id))?,
            finding_id: checked(FindingId::new(raw.finding_id))?,
            expected_planning_root: checked(Sha256Digest::new(raw.expected_planning_root))?,
            expected_work_package_root: checked(Sha256Digest::new(raw.expected_work_package_root))?,
            expected_attempt_root: checked(Sha256Digest::new(raw.expected_attempt_root))?,
            expected_finding_root: checked(Sha256Digest::new(raw.expected_finding_root))?,
            work_package_qualification_root: checked(Sha256Digest::new(
                raw.work_package_qualification_root,
            ))?,
            origin,
            origin_role: match raw.origin_role.as_str() {
                "implementer" => FindingOriginRoleV1::Implementer,
                "reviewer" => FindingOriginRoleV1::Reviewer,
                "human" => FindingOriginRoleV1::Human,
                _ => return Err(invalid("unknown Finding origin role")),
            },
            category: match raw.category.as_str() {
                "current_ac_blocker" => FindingCategory::CurrentAcBlocker,
                "safety_or_integrity" => FindingCategory::SafetyOrIntegrity,
                "plan_error" => FindingCategory::PlanError,
                "new_requirement" => FindingCategory::NewRequirement,
                "edge_case" => FindingCategory::EdgeCase,
                "optimization" => FindingCategory::Optimization,
                _ => return Err(invalid("unknown Finding category")),
            },
            acceptance_ids: raw
                .acceptance_ids
                .into_iter()
                .map(|id| checked(AcceptanceId::new(id)))
                .collect::<Result<_, _>>()?,
            source_reference: checked(ValidatedText::new(raw.source_reference))?,
            source_excerpt: checked(ValidatedText::new(raw.source_excerpt))?,
            source_digest: raw
                .source_digest
                .map(|root| checked(Sha256Digest::new(root)))
                .transpose()?,
            summary: checked(ValidatedText::new(raw.summary))?,
        };
        if !result
            .acceptance_ids
            .windows(2)
            .all(|pair| pair[0] < pair[1])
            || (result.category == FindingCategory::CurrentAcBlocker)
                != !result.acceptance_ids.is_empty()
            || checked(serde_json::to_value(&result))? != value
        {
            return Err(invalid("noncanonical or incomplete Finding request"));
        }
        Ok(result)
    }

    pub fn operation_key(&self) -> keelume_model::event::OperationKey {
        keelume_model::event::OperationKey {
            generation_id: self.generation_id.clone(),
            operation_epoch: self.operation_epoch,
            operation_id: self.operation_id.clone(),
        }
    }

    pub fn request_digest(&self) -> Result<Sha256Digest, FindingErrorV1> {
        hash(&json!({"domain":"keelume.finding.request.v2","request":self}))
    }
}

pub const LINK_ROUTE: &str = "finding_link_corrective";
pub const RESOLVE_ROUTE: &str = "finding_resolve";
pub const INVALIDATE_ROUTE: &str = "finding_invalidate";
pub const CLOSE_BY_HUMAN_ROUTE: &str = "finding_close_by_human";
pub const REOPEN_BY_HUMAN_ROUTE: &str = "finding_reopen_by_human";

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FindingChangeActionV1 {
    LinkWorkPackage {
        work_package_spec_ref: WorkPackageSpecRef,
    },
    LinkPlan {
        plan_ref: PlanRef,
    },
    ResolveAccepted {
        attempt_id: AttemptId,
    },
    ResolvePlan {
        plan_ref: PlanRef,
    },
    Invalidate,
    CloseByHuman,
    ReopenByHuman,
}
impl FindingChangeActionV1 {
    /// One strict action wire shared by full mutation and read-only proposals.
    pub fn from_value(value: Value) -> Result<Self, FindingErrorV1> {
        #[derive(Deserialize)]
        #[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
        enum RawAction {
            LinkWorkPackage { work_package_spec_ref: Value },
            LinkPlan { plan_ref: Value },
            ResolveAccepted { attempt_id: String },
            ResolvePlan { plan_ref: Value },
            Invalidate,
            CloseByHuman,
            ReopenByHuman,
        }
        let raw: RawAction = checked(serde_json::from_value(value.clone()))?;
        let plan_ref =
            |v: Value| checked(PlanRef::from_json_v1(&super::roots::canonical_bytes(&v)?));
        let work_package_ref = |v: Value| {
            checked(WorkPackageSpecRef::from_json_v1(
                &super::roots::canonical_bytes(&v)?,
            ))
        };
        let action = match raw {
            RawAction::LinkWorkPackage {
                work_package_spec_ref,
            } => FindingChangeActionV1::LinkWorkPackage {
                work_package_spec_ref: work_package_ref(work_package_spec_ref)?,
            },
            RawAction::LinkPlan { plan_ref: v } => FindingChangeActionV1::LinkPlan {
                plan_ref: plan_ref(v)?,
            },
            RawAction::ResolveAccepted { attempt_id } => FindingChangeActionV1::ResolveAccepted {
                attempt_id: checked(AttemptId::new(attempt_id))?,
            },
            RawAction::ResolvePlan { plan_ref: v } => FindingChangeActionV1::ResolvePlan {
                plan_ref: plan_ref(v)?,
            },
            RawAction::Invalidate => FindingChangeActionV1::Invalidate,
            RawAction::CloseByHuman => FindingChangeActionV1::CloseByHuman,
            RawAction::ReopenByHuman => FindingChangeActionV1::ReopenByHuman,
        };
        if checked(serde_json::to_value(&action))? != value {
            return Err(invalid("Finding change action is not canonical"));
        }
        Ok(action)
    }

    pub fn route(&self) -> &'static str {
        match self {
            Self::LinkWorkPackage { .. } | Self::LinkPlan { .. } => LINK_ROUTE,
            Self::ResolveAccepted { .. } | Self::ResolvePlan { .. } => RESOLVE_ROUTE,
            Self::Invalidate => INVALIDATE_ROUTE,
            Self::CloseByHuman => CLOSE_BY_HUMAN_ROUTE,
            Self::ReopenByHuman => REOPEN_BY_HUMAN_ROUTE,
        }
    }
    pub fn requires_work_package_original(&self) -> bool {
        matches!(
            self,
            Self::LinkWorkPackage { .. } | Self::ResolveAccepted { .. }
        )
    }
    fn human_required(&self) -> bool {
        matches!(
            self,
            Self::LinkPlan { .. }
                | Self::ResolvePlan { .. }
                | Self::Invalidate
                | Self::CloseByHuman
                | Self::ReopenByHuman
        )
    }
    fn target_plan(&self) -> Option<&PlanRef> {
        match self {
            Self::LinkPlan { plan_ref } | Self::ResolvePlan { plan_ref } => Some(plan_ref),
            _ => None,
        }
    }
}

/// Complete cooperative human declaration, retained with the exact decision.
/// A reference and source text establish no host authentication.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct FindingHumanDecisionV1 {
    human_reference: DeclaredRef,
    project_id: ProjectId,
    generation_id: GenerationId,
    finding_id: FindingId,
    finding_record_root: Sha256Digest,
    action: String,
    target_plan_ref: Option<PlanRef>,
    statement: ValidatedText,
    source_reference: ValidatedText,
    original_text: ValidatedText,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct FindingChangeRequestV1 {
    pub protocol: String,
    pub schema_version: u64,
    pub generation_id: GenerationId,
    pub project_id: ProjectId,
    pub operation_id: Sha256Digest,
    pub operation_epoch: keelume_model::OperationEpoch,
    pub actor_reference: DeclaredRef,
    pub work_package_id: WorkPackageId,
    pub finding_id: FindingId,
    pub expected_planning_root: Sha256Digest,
    pub expected_work_package_root: Sha256Digest,
    pub expected_attempt_root: Sha256Digest,
    pub expected_finding_root: Sha256Digest,
    pub expected_record_root: Sha256Digest,
    pub work_package_qualification_root: Option<Sha256Digest>,
    pub action: FindingChangeActionV1,
    pub note: ValidatedText,
    pub confirmation: Option<FindingHumanDecisionV1>,
}

impl FindingChangeRequestV1 {
    pub fn from_json(bytes: &[u8]) -> Result<Self, FindingErrorV1> {
        Self::from_value(checked(parse_json_strict(bytes))?)
    }
    pub fn from_value(value: Value) -> Result<Self, FindingErrorV1> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Raw {
            protocol: String,
            schema_version: u64,
            generation_id: String,
            project_id: String,
            operation_id: String,
            operation_epoch: u64,
            actor_reference: String,
            work_package_id: String,
            finding_id: String,
            expected_planning_root: String,
            expected_work_package_root: String,
            expected_attempt_root: String,
            expected_finding_root: String,
            expected_record_root: String,
            work_package_qualification_root: Option<String>,
            action: Value,
            note: String,
            confirmation: Option<RawHuman>,
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct RawHuman {
            human_reference: String,
            project_id: String,
            generation_id: String,
            finding_id: String,
            finding_record_root: String,
            action: String,
            target_plan_ref: Option<Value>,
            statement: String,
            source_reference: String,
            original_text: String,
        }
        let raw: Raw = checked(serde_json::from_value(value.clone()))?;
        let plan_ref =
            |v: Value| checked(PlanRef::from_json_v1(&super::roots::canonical_bytes(&v)?));
        let action = FindingChangeActionV1::from_value(raw.action)?;
        let confirmation = raw
            .confirmation
            .map(|row| {
                Ok::<_, FindingErrorV1>(FindingHumanDecisionV1 {
                    human_reference: checked(DeclaredRef::new(row.human_reference))?,
                    project_id: checked(ProjectId::new(row.project_id))?,
                    generation_id: checked(GenerationId::new(row.generation_id))?,
                    finding_id: checked(FindingId::new(row.finding_id))?,
                    finding_record_root: checked(Sha256Digest::new(row.finding_record_root))?,
                    action: row.action,
                    target_plan_ref: row.target_plan_ref.map(plan_ref).transpose()?,
                    statement: checked(ValidatedText::new(row.statement))?,
                    source_reference: checked(ValidatedText::new(row.source_reference))?,
                    original_text: checked(ValidatedText::new(row.original_text))?,
                })
            })
            .transpose()?;
        let result = Self {
            protocol: raw.protocol,
            schema_version: raw.schema_version,
            generation_id: checked(GenerationId::new(raw.generation_id))?,
            project_id: checked(ProjectId::new(raw.project_id))?,
            operation_id: checked(Sha256Digest::new(raw.operation_id))?,
            operation_epoch: checked(keelume_model::OperationEpoch::new(raw.operation_epoch))?,
            actor_reference: checked(DeclaredRef::new(raw.actor_reference))?,
            work_package_id: checked(WorkPackageId::new(raw.work_package_id))?,
            finding_id: checked(FindingId::new(raw.finding_id))?,
            expected_planning_root: checked(Sha256Digest::new(raw.expected_planning_root))?,
            expected_work_package_root: checked(Sha256Digest::new(raw.expected_work_package_root))?,
            expected_attempt_root: checked(Sha256Digest::new(raw.expected_attempt_root))?,
            expected_finding_root: checked(Sha256Digest::new(raw.expected_finding_root))?,
            expected_record_root: checked(Sha256Digest::new(raw.expected_record_root))?,
            work_package_qualification_root: raw
                .work_package_qualification_root
                .map(|v| checked(Sha256Digest::new(v)))
                .transpose()?,
            action,
            note: checked(ValidatedText::new(raw.note))?,
            confirmation,
        };
        let confirmation_matches = result.confirmation.as_ref().is_none_or(|human| {
            human.project_id == result.project_id
                && human.generation_id == result.generation_id
                && human.finding_id == result.finding_id
                && human.finding_record_root == result.expected_record_root
                && human.action == result.action.route()
                && human.target_plan_ref.as_ref() == result.action.target_plan()
        });
        if result.protocol != keelume_model::NG_PROTOCOL
            || result.schema_version != 2
            || result.action.requires_work_package_original()
                != result.work_package_qualification_root.is_some()
            || result.action.human_required() != result.confirmation.is_some()
            || !confirmation_matches
            || checked(serde_json::to_value(&result))? != value
        {
            return Err(invalid(
                "Finding change or exact human decision binding is incomplete",
            ));
        }
        Ok(result)
    }
    pub fn operation_key(&self) -> keelume_model::event::OperationKey {
        keelume_model::event::OperationKey {
            generation_id: self.generation_id.clone(),
            operation_epoch: self.operation_epoch,
            operation_id: self.operation_id.clone(),
        }
    }
    pub fn request_digest(&self) -> Result<Sha256Digest, FindingErrorV1> {
        hash(&json!({"domain":"keelume.finding.change-request.v2","request":self}))
    }
    pub fn route(&self) -> &'static str {
        self.action.route()
    }
}

/// Exact source facts retained at admission. These are not a new WorkPackage approval.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
struct FindingRecordSourceV1 {
    plan_ref: PlanRef,
    work_package_spec_ref: WorkPackageSpecRef,
    work_package_artifact: ArtifactRef,
    approval_operation_epoch: keelume_model::OperationEpoch,
    approval_operation_id: Sha256Digest,
    approval_sequence: u64,
    selection_operation_epoch: keelume_model::OperationEpoch,
    selection_operation_id: Sha256Digest,
    selection_sequence: u64,
    selection_occurrence_root: Sha256Digest,
    origin_state: Option<AttemptState>,
    origin_implementer: Option<DeclaredRef>,
    candidate_commit: Option<GitCommitId>,
    participant_basis_root: Option<Sha256Digest>,
    obligations: Option<FindingObligationBasisV1>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct FindingCurrentRecordV1 {
    request: FindingRecordRequestV1,
    source: FindingRecordSourceV1,
    sequence: u64,
    record_root: Sha256Digest,
}

impl FindingCurrentRecordV1 {
    pub fn id(&self) -> &FindingId {
        &self.request.finding_id
    }
    pub fn root(&self) -> &Sha256Digest {
        &self.record_root
    }
    pub fn request(&self) -> &FindingRecordRequestV1 {
        &self.request
    }
    pub fn work_package_spec_ref(&self) -> &WorkPackageSpecRef {
        &self.source.work_package_spec_ref
    }
    pub fn origin_plan_ref(&self) -> &PlanRef {
        &self.source.plan_ref
    }
    pub fn sequence(&self) -> u64 {
        self.sequence
    }

    pub fn classification(&self) -> (FindingSeverity, FindingImpactV1, FindingCorrectionModeV1) {
        super::compiler::classification(self.request.category, self.source.origin_state)
    }

    pub fn as_json(&self) -> Value {
        let (severity, impact, correction_mode) = self.classification();
        json!({
            "record":self,"state":"open",
            "severity":severity,"impact":impact,"correction_mode":correction_mode
        })
    }

    fn computed_root(&self) -> Result<Sha256Digest, FindingErrorV1> {
        hash(&json!({
            "domain":"keelume.finding.record.v1",
            "request":self.request,"source":self.source,"sequence":self.sequence
        }))
    }

    fn validate(&self) -> Result<(), FindingErrorV1> {
        let request =
            FindingRecordRequestV1::from_value(checked(serde_json::to_value(&self.request))?)?;
        let source = &self.source;
        if self.sequence < 2
            || source.approval_sequence == 0
            || source.approval_sequence >= self.sequence
            || source.selection_sequence == 0
            || source.selection_sequence >= self.sequence
            || source.work_package_spec_ref.work_package_id != request.work_package_id
            || source.work_package_artifact.protocol != keelume_model::NG_PROTOCOL
            || source.work_package_artifact.generation_id != request.generation_id
            || self.computed_root()? != self.record_root
        {
            return Err(invalid("Finding record source, sequence or root differs"));
        }
        let needs_obligations = matches!(
            request.category,
            FindingCategory::CurrentAcBlocker | FindingCategory::SafetyOrIntegrity
        );
        if needs_obligations != source.obligations.is_some()
            || source
                .obligations
                .as_ref()
                .is_some_and(|basis| basis.work_package_id() != &request.work_package_id)
        {
            return Err(invalid(
                "Finding obligation basis is absent or belongs to another WorkPackage",
            ));
        }
        match (
            &request.origin,
            source.origin_state,
            &source.origin_implementer,
        ) {
            (None, None, None) => {
                if request.origin_role != FindingOriginRoleV1::Human
                    || source.candidate_commit.is_some()
                    || source.participant_basis_root.is_some()
                {
                    return Err(invalid(
                        "Finding without Attempt requires a declared human origin",
                    ));
                }
            }
            (Some(origin), Some(state), Some(implementer)) => {
                if source.participant_basis_root.is_none()
                    || origin.candidate_root.is_some() != source.candidate_commit.is_some()
                {
                    return Err(invalid("incomplete Finding Attempt source"));
                }
                match request.origin_role {
                    FindingOriginRoleV1::Implementer
                        if state == AttemptState::InProgress
                            && implementer == &request.actor_reference => {}
                    FindingOriginRoleV1::Reviewer
                        if state == AttemptState::ReviewPending
                            && implementer != &request.actor_reference
                            && origin.candidate_root.is_some() => {}
                    FindingOriginRoleV1::Human => {}
                    _ => {
                        return Err(invalid(
                            "Finding origin role contradicts its recorded source",
                        ));
                    }
                }
            }
            _ => return Err(invalid("Finding origin fields are not complete")),
        }
        Ok(())
    }

    fn from_value(value: &Value) -> Result<Self, FindingErrorV1> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Raw {
            request: Value,
            source: Value,
            sequence: u64,
            record_root: String,
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct RawSource {
            plan_ref: Value,
            work_package_spec_ref: Value,
            work_package_artifact: Value,
            approval_operation_epoch: u64,
            approval_operation_id: String,
            approval_sequence: u64,
            selection_operation_epoch: u64,
            selection_operation_id: String,
            selection_sequence: u64,
            selection_occurrence_root: String,
            origin_state: Option<String>,
            origin_implementer: Option<String>,
            candidate_commit: Option<String>,
            participant_basis_root: Option<String>,
            obligations: Option<Value>,
        }
        let raw: Raw = checked(serde_json::from_value(value.clone()))?;
        let request = FindingRecordRequestV1::from_value(raw.request)?;
        let source: RawSource = checked(serde_json::from_value(raw.source))?;
        let origin_state = source
            .origin_state
            .map(|state| match state.as_str() {
                "in_progress" => Ok(AttemptState::InProgress),
                "review_pending" => Ok(AttemptState::ReviewPending),
                "aborted" => Ok(AttemptState::Aborted),
                "changes_requested" => Ok(AttemptState::ChangesRequested),
                "accepted" => Ok(AttemptState::Accepted),
                _ => Err(invalid("unsupported Finding Attempt source state")),
            })
            .transpose()?;
        let obligations = source
            .obligations
            .as_ref()
            .map(|basis| {
                FindingObligationBasisV1::from_saved(
                    request.category,
                    &request.acceptance_ids,
                    basis,
                )
            })
            .transpose()?;
        let result = Self {
            source: FindingRecordSourceV1 {
                plan_ref: checked(PlanRef::from_json_v1(&super::roots::canonical_bytes(
                    &source.plan_ref,
                )?))?,
                work_package_spec_ref: checked(WorkPackageSpecRef::from_json_v1(
                    &super::roots::canonical_bytes(&source.work_package_spec_ref)?,
                ))?,
                work_package_artifact: checked(ArtifactRef::from_json(
                    &super::roots::canonical_bytes(&source.work_package_artifact)?,
                ))?,
                approval_operation_epoch: checked(keelume_model::OperationEpoch::new(
                    source.approval_operation_epoch,
                ))?,
                approval_operation_id: checked(Sha256Digest::new(source.approval_operation_id))?,
                approval_sequence: source.approval_sequence,
                selection_operation_epoch: checked(keelume_model::OperationEpoch::new(
                    source.selection_operation_epoch,
                ))?,
                selection_operation_id: checked(Sha256Digest::new(source.selection_operation_id))?,
                selection_sequence: source.selection_sequence,
                selection_occurrence_root: checked(Sha256Digest::new(
                    source.selection_occurrence_root,
                ))?,
                origin_state,
                origin_implementer: source
                    .origin_implementer
                    .map(|reference| checked(DeclaredRef::new(reference)))
                    .transpose()?,
                candidate_commit: source
                    .candidate_commit
                    .map(|commit| checked(GitCommitId::new(commit)))
                    .transpose()?,
                participant_basis_root: source
                    .participant_basis_root
                    .map(|root| checked(Sha256Digest::new(root)))
                    .transpose()?,
                obligations,
            },
            request,
            sequence: raw.sequence,
            record_root: checked(Sha256Digest::new(raw.record_root))?,
        };
        result.validate()?;
        if checked(serde_json::to_value(&result))? != *value {
            return Err(invalid("Finding record fields are missing or noncanonical"));
        }
        Ok(result)
    }
}

/// Necessary transition conclusion. Current state retains these small original
/// decisions after raw event retirement; it does not claim a new admission.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct FindingChangeRecordV1 {
    request: FindingChangeRequestV1,
    sequence: u64,
    source: CanonicalPayload,
    state: String,
    corrective_work_package_spec_ref: Option<WorkPackageSpecRef>,
    corrective_plan_ref: Option<PlanRef>,
    record_root: Sha256Digest,
}
impl FindingChangeRecordV1 {
    pub fn request(&self) -> &FindingChangeRequestV1 {
        &self.request
    }
    pub fn root(&self) -> &Sha256Digest {
        &self.record_root
    }
    pub fn sequence(&self) -> u64 {
        self.sequence
    }
    fn computed_root(&self) -> Result<Sha256Digest, FindingErrorV1> {
        hash(
            &json!({"domain":"keelume.finding.change.v2","request":self.request,
            "sequence":self.sequence,"source":self.source,"state":self.state,
            "corrective_work_package_spec_ref":self.corrective_work_package_spec_ref,
            "corrective_plan_ref":self.corrective_plan_ref}),
        )
    }
    fn from_value(value: &Value) -> Result<Self, FindingErrorV1> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Raw {
            request: Value,
            sequence: u64,
            source: Value,
            state: String,
            corrective_work_package_spec_ref: Option<Value>,
            corrective_plan_ref: Option<Value>,
            record_root: String,
        }
        let raw: Raw = checked(serde_json::from_value(value.clone()))?;
        let row = Self {
            request: FindingChangeRequestV1::from_value(raw.request)?,
            sequence: raw.sequence,
            source: checked(CanonicalPayload::from_value(raw.source))?,
            state: raw.state,
            corrective_work_package_spec_ref: raw
                .corrective_work_package_spec_ref
                .map(|v| {
                    checked(WorkPackageSpecRef::from_json_v1(
                        &super::roots::canonical_bytes(&v)?,
                    ))
                })
                .transpose()?,
            corrective_plan_ref: raw
                .corrective_plan_ref
                .map(|v| checked(PlanRef::from_json_v1(&super::roots::canonical_bytes(&v)?)))
                .transpose()?,
            record_root: checked(Sha256Digest::new(raw.record_root))?,
        };
        row.validate()?;
        if checked(serde_json::to_value(&row))? != *value {
            return Err(invalid("Finding change fields are missing or noncanonical"));
        }
        Ok(row)
    }
    fn validate(&self) -> Result<(), FindingErrorV1> {
        FindingChangeRequestV1::from_value(checked(serde_json::to_value(&self.request))?)?;
        #[derive(Deserialize, Serialize)]
        #[serde(deny_unknown_fields)]
        struct Source {
            origin_record_root: String,
            selected_plan: Value,
            selection_sequence: u64,
            selection_occurrence_root: String,
            qualified_work_package: Option<Value>,
            proof: Option<Value>,
        }
        let source: Source = checked(serde_json::from_value(self.source.as_value().clone()))?;
        if checked(serde_json::to_value(&source))? != *self.source.as_value() {
            return Err(invalid("Finding retained source fields are incomplete"));
        }
        let expected_state = match self.request.action {
            FindingChangeActionV1::LinkWorkPackage { .. }
            | FindingChangeActionV1::LinkPlan { .. } => "open",
            FindingChangeActionV1::ResolveAccepted { .. }
            | FindingChangeActionV1::ResolvePlan { .. } => "resolved",
            FindingChangeActionV1::Invalidate => "invalidated",
            FindingChangeActionV1::CloseByHuman => "decision_closed",
            FindingChangeActionV1::ReopenByHuman => "open",
        };
        if self.state != expected_state {
            return Err(invalid("Finding change state contradicts its action"));
        }
        let _ = checked(Sha256Digest::new(source.origin_record_root))?;
        let selected = checked(PlanRef::from_json_v1(&super::roots::canonical_bytes(
            &source.selected_plan,
        )?))?;
        let _ = checked(Sha256Digest::new(source.selection_occurrence_root))?;
        if self.sequence < 2
            || source.selection_sequence == 0
            || source.selection_sequence >= self.sequence
            || self.computed_root()? != self.record_root
            || !matches!(
                self.state.as_str(),
                "open" | "resolved" | "invalidated" | "decision_closed"
            )
            || source.qualified_work_package.is_some()
                != self.request.action.requires_work_package_original()
        {
            return Err(invalid(
                "Finding change has inconsistent retained source facts",
            ));
        }
        if let Some(value) = &source.qualified_work_package {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Qualified {
                reference: Value,
                artifact: Value,
                approval_sequence: u64,
                approval_operation_epoch: u64,
                approval_operation_id: String,
                qualification_root: String,
            }
            let row: Qualified = checked(serde_json::from_value(value.clone()))?;
            let reference = checked(WorkPackageSpecRef::from_json_v1(
                &super::roots::canonical_bytes(&row.reference)?,
            ))?;
            let artifact = checked(ArtifactRef::from_json(&super::roots::canonical_bytes(
                &row.artifact,
            )?))?;
            if reference.work_package_id != self.request.work_package_id
                || artifact.protocol != keelume_model::NG_PROTOCOL
                || artifact.generation_id != self.request.generation_id
                || row.approval_sequence == 0
                || row.approval_sequence >= self.sequence
                || Some(checked(Sha256Digest::new(row.qualification_root))?)
                    != self.request.work_package_qualification_root
            {
                return Err(invalid(
                    "Finding retained WorkPackage qualification differs",
                ));
            }
            checked(keelume_model::OperationEpoch::new(
                row.approval_operation_epoch,
            ))?;
            checked(Sha256Digest::new(row.approval_operation_id))?;
        }
        match (&self.request.action, source.proof) {
            (FindingChangeActionV1::ResolveAccepted { attempt_id }, Some(value)) => {
                #[derive(Deserialize, Serialize)]
                #[serde(deny_unknown_fields)]
                struct Proof {
                    attempt_id: String,
                    attempt_record_root: String,
                    work_package_spec_ref: Value,
                    binding_root: String,
                    submission_root: String,
                    submission_sequence: u64,
                    candidate_root: String,
                    review_root: String,
                    review_sequence: u64,
                    review_basis_root: String,
                    finding_record_root: String,
                    finding_version_sequence: u64,
                    correction_lineage_root: Option<String>,
                    disposition: String,
                }
                let proof: Proof = checked(serde_json::from_value(value.clone()))?;
                if checked(serde_json::to_value(&proof))? != value {
                    return Err(invalid(
                        "Finding retained Accepted proof fields are incomplete",
                    ));
                }
                if checked(AttemptId::new(proof.attempt_id))? != *attempt_id
                    || checked(WorkPackageSpecRef::from_json_v1(
                        &super::roots::canonical_bytes(&proof.work_package_spec_ref)?,
                    ))?
                    .work_package_id
                        != self.request.work_package_id
                    || proof.submission_sequence == 0
                    || proof.finding_version_sequence == 0
                    || proof.finding_version_sequence >= proof.review_sequence
                    || proof.submission_sequence >= proof.review_sequence
                    || proof.review_sequence >= self.sequence
                    || checked(Sha256Digest::new(proof.finding_record_root))?
                        != self.request.expected_record_root
                    || proof.disposition != "resolved"
                    || self.state != "resolved"
                {
                    return Err(invalid("Finding retained Accepted proof differs"));
                }
                for root in [
                    proof.attempt_record_root,
                    proof.binding_root,
                    proof.submission_root,
                    proof.candidate_root,
                    proof.review_root,
                    proof.review_basis_root,
                ] {
                    checked(Sha256Digest::new(root))?;
                }
                if let Some(root) = proof.correction_lineage_root {
                    checked(Sha256Digest::new(root))?;
                }
            }
            (
                FindingChangeActionV1::LinkPlan { plan_ref }
                | FindingChangeActionV1::ResolvePlan { plan_ref },
                Some(value),
            ) => {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Proof {
                    reference: Value,
                    artifact: Value,
                    approval_sequence: u64,
                    candidate_root: String,
                }
                let proof: Proof = checked(serde_json::from_value(value))?;
                let reference = checked(PlanRef::from_json_v1(&super::roots::canonical_bytes(
                    &proof.reference,
                )?))?;
                let artifact = checked(ArtifactRef::from_json(&super::roots::canonical_bytes(
                    &proof.artifact,
                )?))?;
                checked(Sha256Digest::new(proof.candidate_root))?;
                if &reference != plan_ref
                    || reference != selected
                    || artifact.protocol != keelume_model::NG_PROTOCOL
                    || artifact.generation_id != self.request.generation_id
                    || proof.approval_sequence == 0
                    || proof.approval_sequence >= self.sequence
                {
                    return Err(invalid("Finding retained Approved Plan proof differs"));
                }
            }
            (FindingChangeActionV1::LinkWorkPackage { .. }, Some(value)) => {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Proof {
                    attempt_id: String,
                    attempt_record_root: String,
                    state: String,
                    sequence: u64,
                }
                let proof: Proof = checked(serde_json::from_value(value))?;
                checked(AttemptId::new(proof.attempt_id))?;
                checked(Sha256Digest::new(proof.attempt_record_root))?;
                if !matches!(proof.state.as_str(), "aborted" | "accepted")
                    || proof.sequence == 0
                    || proof.sequence >= self.sequence
                {
                    return Err(invalid("Finding retained first-link Attempt proof differs"));
                }
            }
            (
                FindingChangeActionV1::LinkWorkPackage { .. }
                | FindingChangeActionV1::Invalidate
                | FindingChangeActionV1::CloseByHuman
                | FindingChangeActionV1::ReopenByHuman,
                None,
            ) => {}
            _ => return Err(invalid("Finding change has the wrong retained proof kind")),
        }
        Ok(())
    }
}

#[derive(Clone, Debug)]
pub struct PreparedFindingChangeV1 {
    next: FindingCurrentV1,
    change: Arc<FindingChangeRecordV1>,
    delta: OwnerDelta,
    first_result: CanonicalPayload,
    before_roots: Vec<OwnerRoot>,
}

fn current_finding_value(
    origin: &FindingCurrentRecordV1,
    change: Option<&FindingChangeRecordV1>,
) -> Value {
    let mut value = origin.as_json();
    value["state"] = json!(change.map_or("open", |row| row.state.as_str()));
    value["record_root"] = json!(change.map_or_else(|| origin.root(), |row| row.root()));
    value["corrective_work_package_spec_ref"] =
        json!(change.and_then(|row| row.corrective_work_package_spec_ref.as_ref()));
    value["corrective_plan_ref"] = json!(change.and_then(|row| row.corrective_plan_ref.as_ref()));
    value["last_change"] = json!(change);
    value
}

/// Retained origins and necessary disposition history; indexes are derived.
#[derive(Clone, Debug)]
pub struct FindingCurrentV1 {
    project: Project,
    generation_id: GenerationId,
    records: Vec<Arc<FindingCurrentRecordV1>>,
    changes: Vec<Arc<FindingChangeRecordV1>>,
    // Derived from the same append reducer for live, base and tail reads.
    // The final position serves current; the full position list serves decisions.
    by_change: BTreeMap<FindingId, Vec<usize>>,
    by_id: BTreeMap<FindingId, usize>,
    operations: BTreeSet<(keelume_model::OperationEpoch, Sha256Digest)>,
    root: Sha256Digest,
}

/// One selected Finding and its necessary decision chain at a checked owner root.
/// Construction is owner-only; held consumers cannot retain another Finding,
/// the current-owner indexes, Store or a callback through this frame.
#[derive(Debug)]
pub struct FindingReadingOriginalsV1 {
    finding_root: Sha256Digest,
    origin: Arc<FindingCurrentRecordV1>,
    changes: Vec<Arc<FindingChangeRecordV1>>,
}

impl FindingReadingOriginalsV1 {
    pub fn finding_root(&self) -> &Sha256Digest {
        &self.finding_root
    }
    pub fn origin(&self) -> &FindingCurrentRecordV1 {
        &self.origin
    }
    pub fn version_root(&self) -> &Sha256Digest {
        self.changes
            .last()
            .map_or_else(|| self.origin.root(), |change| change.root())
    }
    pub fn current_original(&self) -> Value {
        current_finding_value(&self.origin, self.changes.last().map(Arc::as_ref))
    }
    pub fn changes(&self) -> impl Iterator<Item = &FindingChangeRecordV1> {
        self.changes.iter().map(Arc::as_ref)
    }
    pub fn change(&self, root: &Sha256Digest) -> Option<&FindingChangeRecordV1> {
        self.changes().find(|change| change.root() == root)
    }
    /// This is the exact subject of a cooperative human declaration, not a
    /// declaration or permission. Reuse the live/replay state rule unchanged.
    pub fn human_subject(
        &self,
        action: &FindingChangeActionV1,
    ) -> Result<Option<Value>, FindingErrorV1> {
        check_change_state(&self.origin, self.changes.last().map(Arc::as_ref), action)?;
        Ok(action.human_required().then(|| {
            json!({
                "project_id":self.origin.request.project_id,
                "generation_id":self.origin.request.generation_id,
                "finding_id":self.origin.id(),"finding_record_root":self.version_root(),
                "action":action.route(),"target_plan_ref":action.target_plan()
            })
        }))
    }
}

/// Immutable originals for the complete owner-produced applicable set.
/// Retains only required records, not the owner, its indexes or other history.
#[derive(Debug)]
pub struct FindingExecutionOriginalsV1 {
    facts: AttemptFindingFactsV1,
    records: Vec<FindingExecutionOriginalV1>,
}

#[derive(Debug)]
struct FindingExecutionOriginalV1 {
    origin: Arc<FindingCurrentRecordV1>,
    change: Option<Arc<FindingChangeRecordV1>>,
}

impl FindingExecutionOriginalsV1 {
    pub fn finding_root(&self) -> &Sha256Digest {
        self.facts.finding_root()
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Display depth never selects membership. Preview bytes are an exact prefix.
    pub fn index_records(&self) -> Value {
        Value::Array(
            self.facts
                .applicable
                .iter()
                .zip(&self.records)
                .enumerate()
                .map(|(index, (fact, record))| {
                    let mut chars = record.origin.request.summary.as_str().chars();
                    let text = chars.by_ref().take(80).collect::<String>();
                    let truncated = chars.next().is_some();
                    json!({
                        "finding_id":fact.finding_id,"record_root":fact.record_root,
                        "state":record.change.as_ref().map_or("open", |row| row.state.as_str()),
                        "blocked_actions":fact.blocked_actions,
                        "pass_disposition_required":fact.pass_disposition_required,
                        "original_pointer":format!("/records/{index}"),
                        "preview":{"text":text,"truncated":truncated,
                            "source_pointer":format!("/records/{index}/record/request/summary")}
                    })
                })
                .collect::<Vec<_>>(),
        )
    }

    /// Materialize one selected original, using the current-query owner rule.
    pub fn original(&self, index: usize) -> Option<Value> {
        let record = self.records.get(index)?;
        Some(current_finding_value(
            &record.origin,
            record.change.as_deref(),
        ))
    }
}

#[derive(Clone, Debug)]
pub struct PreparedFindingRecordV1 {
    next: FindingCurrentV1,
    record: Arc<FindingCurrentRecordV1>,
    delta: OwnerDelta,
    first_result: CanonicalPayload,
    before_roots: Vec<OwnerRoot>,
}

impl FindingCurrentV1 {
    pub const SUPPORTED_CURRENT_VERSION: u64 = 4;
    pub fn empty(
        profile: &CurrentProfile,
        project: Project,
        generation_id: GenerationId,
    ) -> Result<Self, FindingErrorV1> {
        require_profile(profile)?;
        let root = hash(&json!({
            "domain":"keelume.finding.empty.v1",
            "project_id":project.id,"generation_id":generation_id
        }))?;
        Ok(Self {
            project,
            generation_id,
            records: Vec::new(),
            changes: Vec::new(),
            by_change: BTreeMap::new(),
            by_id: BTreeMap::new(),
            operations: BTreeSet::new(),
            root,
        })
    }

    pub fn root(&self) -> &Sha256Digest {
        &self.root
    }
    pub fn project(&self) -> &Project {
        &self.project
    }
    pub fn generation_id(&self) -> &GenerationId {
        &self.generation_id
    }
    pub fn record(&self, id: &FindingId) -> Option<&FindingCurrentRecordV1> {
        self.by_id
            .get(id)
            .map(|index| self.records[*index].as_ref())
    }
    pub fn current_records(&self) -> impl Iterator<Item = &FindingCurrentRecordV1> {
        self.records.iter().map(Arc::as_ref)
    }

    pub fn owner_state(&self) -> Result<OwnerState, FindingErrorV1> {
        Ok(OwnerState {
            owner: CurrentOwner::Finding,
            state_version: Self::SUPPORTED_CURRENT_VERSION,
            root: self.root.clone(),
            payload: checked(CanonicalPayload::from_value(json!({
                "schema_version":4,"project_id":self.project.id,
                "generation_id":self.generation_id,
                "records":self.records.iter().map(Arc::as_ref).collect::<Vec<_>>(),
                "changes":self.changes.iter().map(Arc::as_ref).collect::<Vec<_>>()
            })))?,
        })
    }

    pub fn from_owner_state(
        profile: &CurrentProfile,
        project: &Project,
        generation_id: &GenerationId,
        cut: u64,
        state: &OwnerState,
    ) -> Result<Self, FindingErrorV1> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Raw {
            schema_version: u64,
            project_id: String,
            generation_id: String,
            records: Vec<Value>,
            changes: Vec<Value>,
        }
        require_profile(profile)?;
        if state.owner != CurrentOwner::Finding
            || state.state_version != Self::SUPPORTED_CURRENT_VERSION
        {
            return Err(invalid("unsupported Finding owner or state version"));
        }
        let raw: Raw = checked(serde_json::from_value(state.payload.as_value().clone()))?;
        if raw.schema_version != 4
            || checked(ProjectId::new(raw.project_id))? != project.id
            || checked(GenerationId::new(raw.generation_id))? != *generation_id
        {
            return Err(invalid(
                "Finding state belongs to another Project or generation",
            ));
        }
        let mut next = Self::empty(profile, project.clone(), generation_id.clone())?;
        let records = raw
            .records
            .iter()
            .map(FindingCurrentRecordV1::from_value)
            .collect::<Result<Vec<_>, _>>()?;
        let changes = raw
            .changes
            .iter()
            .map(FindingChangeRecordV1::from_value)
            .collect::<Result<Vec<_>, _>>()?;
        let mut records = records.into_iter().peekable();
        let mut changes = changes.into_iter().peekable();
        while records.peek().is_some() || changes.peek().is_some() {
            let take_record = match (records.peek(), changes.peek()) {
                (Some(a), Some(b)) => a.sequence < b.sequence,
                (Some(_), None) => true,
                _ => false,
            };
            if take_record {
                let record = records.next().expect("peeked Finding origin");
                if record.sequence > cut {
                    return Err(invalid("Finding origin exceeds its source cut"));
                }
                next.append_record(Arc::new(record))?;
            } else {
                let change = changes.next().expect("peeked Finding change");
                if change.sequence > cut {
                    return Err(invalid("Finding change exceeds its source cut"));
                }
                next.append_change(Arc::new(change))?;
            }
        }
        if next.owner_state()? != *state {
            return Err(invalid(
                "Finding owner state does not match its complete retained records",
            ));
        }
        Ok(next)
    }

    /// Sole state transition for new records, restored bases and committed tails.
    /// Upstream admission is performed separately against actual same-cut owners.
    fn append_record(&mut self, record: Arc<FindingCurrentRecordV1>) -> Result<(), FindingErrorV1> {
        record.validate()?;
        if record.request.project_id != self.project.id
            || record.request.generation_id != self.generation_id
            || record.request.expected_finding_root != self.root
            || self.by_id.contains_key(record.id())
            || self.operations.contains(&(
                record.request.operation_epoch,
                record.request.operation_id.clone(),
            ))
            || self.last_sequence() >= record.sequence
        {
            return Err(invalid(
                "Finding record does not continue this exact owner state",
            ));
        }
        let root = appended_root(&record)?;
        self.by_id.insert(record.id().clone(), self.records.len());
        self.operations.insert((
            record.request.operation_epoch,
            record.request.operation_id.clone(),
        ));
        self.records.push(record);
        self.root = root;
        Ok(())
    }

    fn joined<'a>(
        &self,
        planning: &'a PlanningCurrentV2,
        qualification: &WorkPackageQualifiedApprovalV1,
        original: &'a WorkPackageResolvedApprovalOriginalV1,
        attempts: &AttemptCurrentV2,
    ) -> Result<(&'a PlanRevision, &'a WorkPackageSpecRevision), FindingErrorV1> {
        let selected = checked(planning.selected_approved())?;
        let record = original.record();
        let receipt = original.approval_receipt();
        if planning.project() != &self.project
            || planning.generation_id() != &self.generation_id
            || attempts.project() != &self.project
            || attempts.generation_id() != &self.generation_id
            || qualification.project_id() != &self.project.id
            || qualification.generation_id() != &self.generation_id
            || qualification.planning_root() != planning.root().as_digest()
            || qualification.selected_plan_ref() != selected.selection().selected_plan()
            || qualification.selection_coordinate().sequence()
                != selected.selection().coordinate().sequence()
            || qualification.selection_coordinate().operation_epoch()
                != selected.selection().coordinate().operation_epoch()
            || qualification.selection_coordinate().operation_id()
                != selected.selection().coordinate().operation_id()
            || qualification.selection_occurrence_root() != selected.selection().occurrence_root()
            || original.provenance() != qualification.start_provenance()
            || record.reference() != qualification.approved_ref()
            || record.artifact_reference() != qualification.artifact_reference()
            || record.candidate().state != DeclarationState::Approved
            || receipt.protocol != keelume_model::NG_PROTOCOL
            || receipt.generation_id != self.generation_id
            || receipt.operation_id != *qualification.approval_coordinate().operation_id()
            || receipt.sequence != qualification.approval_coordinate().sequence()
        {
            return Err(invalid(
                "Finding inputs do not share a qualified current WorkPackage source",
            ));
        }
        let plan = checked(
            planning
                .approved(qualification.selected_plan_ref())
                .ok_or_else(|| invalid("selected Plan approval is absent"))?
                .candidate(),
        )?;
        Ok((plan, record.candidate()))
    }

    pub fn prepare_record(
        &self,
        profile: &CurrentProfile,
        before_roots: &[OwnerRoot],
        request: &FindingRecordRequestV1,
        planning: &PlanningCurrentV2,
        qualification: &WorkPackageQualifiedApprovalV1,
        original: &WorkPackageResolvedApprovalOriginalV1,
        attempts: &AttemptCurrentV2,
        sequence: u64,
    ) -> Result<PreparedFindingRecordV1, FindingErrorV1> {
        require_profile(profile)?;
        checked(keelume_model::current::check_roots(profile, before_roots))?;
        let request = FindingRecordRequestV1::from_value(checked(serde_json::to_value(request))?)?;
        let (plan, work_package) = self.joined(planning, qualification, original, attempts)?;
        if request.project_id != self.project.id
            || request.generation_id != self.generation_id
            || request.work_package_id != work_package.work_package_id
            || request.expected_planning_root != *planning.root().as_digest()
            || request.expected_work_package_root != *qualification.work_package_root()
            || request.expected_attempt_root != *attempts.root()
            || request.expected_finding_root != self.root
            || request.work_package_qualification_root != *qualification.qualification_root()
            || root_of(before_roots, CurrentOwner::Planning)? != &request.expected_planning_root
            || root_of(before_roots, CurrentOwner::WorkPackage)?
                != &request.expected_work_package_root
            || root_of(before_roots, CurrentOwner::Attempt)? != &request.expected_attempt_root
            || root_of(before_roots, CurrentOwner::Finding)? != &request.expected_finding_root
        {
            return Err(invalid(
                "Finding request is stale or names another qualified WorkPackage",
            ));
        }
        let origin = request
            .origin
            .as_ref()
            .map(|expected| {
                let actual = attempts
                    .record(&expected.attempt_id)
                    .ok_or_else(|| invalid("Finding origin Attempt is absent"))?;
                if actual.project_id() != &self.project.id
                    || actual.generation_id() != &self.generation_id
                    || actual.work_package_spec_ref() != qualification.approved_ref()
                    || origin_request(actual) != *expected
                {
                    return Err(invalid("Finding origin Attempt or candidate differs"));
                }
                Ok(actual)
            })
            .transpose()?;
        match (request.origin_role, origin) {
            (FindingOriginRoleV1::Human, _) => {}
            (FindingOriginRoleV1::Implementer, Some(attempt))
                if attempt.state() == AttemptState::InProgress
                    && attempt.implementer_reference() == &request.actor_reference => {}
            (FindingOriginRoleV1::Reviewer, Some(attempt))
                if attempt.state() == AttemptState::ReviewPending
                    && attempt.fixed_candidate().is_some() =>
            {
                if checked(crate::identity::declared_reference_is_excluded(
                    &self.generation_id,
                    &request.actor_reference,
                    &[attempt.participant_basis()],
                    &[attempt.implementer_reference().clone()],
                ))? {
                    return Err(invalid(
                        "declared Finding reviewer participated in the candidate",
                    ));
                }
            }
            _ => {
                return Err(invalid(
                    "Finding origin role is not admitted by the actual Attempt",
                ));
            }
        }
        let obligations = FindingObligationBasisV1::from_values(
            request.category,
            &request.acceptance_ids,
            &work_package.work_package_id,
            &work_package.acceptance,
            &work_package.owned_requirements,
            &plan.requirements,
        );
        if matches!(
            request.category,
            FindingCategory::CurrentAcBlocker | FindingCategory::SafetyOrIntegrity
        ) && obligations.is_none()
        {
            return Err(invalid(
                "Finding lacks its actual relevant WorkPackage obligations",
            ));
        }
        let source = FindingRecordSourceV1 {
            plan_ref: qualification.selected_plan_ref().clone(),
            work_package_spec_ref: qualification.approved_ref().clone(),
            work_package_artifact: qualification.artifact_reference().clone(),
            approval_operation_epoch: qualification.approval_coordinate().operation_epoch(),
            approval_operation_id: original.approval_receipt().operation_id.clone(),
            approval_sequence: original.approval_receipt().sequence,
            selection_operation_epoch: qualification.selection_coordinate().operation_epoch(),
            selection_operation_id: qualification.selection_coordinate().operation_id().clone(),
            selection_sequence: qualification.selection_coordinate().sequence(),
            selection_occurrence_root: qualification.selection_occurrence_root().clone(),
            origin_state: origin.map(AttemptCurrentRecordV1::state),
            origin_implementer: origin.map(|attempt| attempt.implementer_reference().clone()),
            candidate_commit: origin
                .and_then(|attempt| attempt.fixed_candidate())
                .map(|candidate| candidate.commit().clone()),
            participant_basis_root: origin
                .map(|attempt| attempt.participant_basis().root().clone()),
            obligations,
        };
        let record_root = hash(&json!({
            "domain":"keelume.finding.record.v1",
            "request":request,"source":source,"sequence":sequence
        }))?;
        let record = Arc::new(FindingCurrentRecordV1 {
            request,
            source,
            sequence,
            record_root,
        });
        let mut next = self.clone();
        next.append_record(record.clone())?;
        let delta = OwnerDelta {
            owner: CurrentOwner::Finding,
            delta_version: Self::SUPPORTED_CURRENT_VERSION,
            payload: checked(CanonicalPayload::from_value(json!({
                "kind":"record","record":record.as_ref()
            })))?,
        };
        let first_result = record_result(&record, &next.root)?;
        Ok(PreparedFindingRecordV1 {
            next,
            record,
            delta,
            first_result,
            before_roots: before_roots.to_vec(),
        })
    }

    pub fn attempt_facts(
        &self,
        profile: &CurrentProfile,
        planning: &PlanningCurrentV2,
        qualification: &WorkPackageQualifiedApprovalV1,
        original: &WorkPackageResolvedApprovalOriginalV1,
        attempts: &AttemptCurrentV2,
        attempt_id: Option<&AttemptId>,
    ) -> Result<AttemptFindingFactsV1, FindingErrorV1> {
        require_profile(profile)?;
        let (plan, work_package) = self.joined(planning, qualification, original, attempts)?;
        let attempt = attempt_id
            .map(|id| {
                let actual = attempts
                    .record(id)
                    .ok_or_else(|| invalid("Finding gate Attempt is absent"))?;
                if actual.project_id() != &self.project.id
                    || actual.generation_id() != &self.generation_id
                    || actual.work_package_id() != &work_package.work_package_id
                {
                    return Err(invalid("Finding gate Attempt belongs to another subject"));
                }
                Ok(actual)
            })
            .transpose()?;
        let mut applicable = Vec::new();
        for record in &self.records {
            if !self.is_open(record.id()) {
                continue;
            }
            let version = self
                .version_root(record.id())
                .expect("retained Finding origin");
            let (severity, impact, correction) = record.classification();
            if impact != FindingImpactV1::Plan
                && record.request.work_package_id != work_package.work_package_id
            {
                continue;
            }
            let current_basis = FindingObligationBasisV1::from_values(
                record.request.category,
                &record.request.acceptance_ids,
                &work_package.work_package_id,
                &work_package.acceptance,
                &work_package.owned_requirements,
                &plan.requirements,
            );
            let same_obligations = matches!(
                (&record.source.obligations, &current_basis),
                (Some(before), Some(after)) if before == after
            );
            let reviewer_origin = if record.request.origin_role == FindingOriginRoleV1::Reviewer {
                let origin =
                    record.request.origin.as_ref().ok_or_else(|| {
                        invalid("reviewer Finding lacks its exact Attempt origin")
                    })?;
                let owner = attempts
                    .record(&origin.attempt_id)
                    .ok_or_else(|| invalid("reviewer Finding lacks its retained Attempt"))?;
                Some(
                    checked(
                        owner.reviewer_finding_origin(
                            &origin.binding_root,
                            origin.candidate_root.as_ref().ok_or_else(|| {
                                invalid("reviewer Finding lacks its fixed candidate")
                            })?,
                            &record.request.actor_reference,
                        ),
                    )?
                    .ok_or_else(|| invalid("reviewer Finding origin is not a retained Submit"))?,
                )
            } else {
                None
            };
            let review_reference_required = match (&reviewer_origin, attempt) {
                (Some(origin), Some(current)) if current.state() == AttemptState::ReviewPending => {
                    origin.attempt_id == *current.id()
                        && origin.binding_root == *current.binding_root()
                        && Some(&origin.candidate_root) == current.candidate_root()
                        && current
                            .submission_record()
                            .is_some_and(|submission| &origin.submission_root == submission.root())
                        && checked(current.review_basis_root())?.as_ref()
                            == Some(&origin.review_basis_root)
                }
                _ => false,
            };
            // Only the Finding owner determines whether the saved CR belongs
            // to this still-equivalent obligation and actual Attempt lineage.
            let correction_lineage_root =
                finding_correction_root(record, version, attempt, attempts);
            let implementation_correction = correction == FindingCorrectionModeV1::CurrentAttempt
                && record.source.origin_state == Some(AttemptState::InProgress)
                && same_obligations
                && attempt.is_some_and(|current| {
                    record.request.origin.as_ref().is_some_and(|origin| {
                        current.id() == &origin.attempt_id
                            || current.lineage_attempt_ids().contains(&origin.attempt_id)
                    })
                });
            let reviewer_correction = correction == FindingCorrectionModeV1::CurrentAttempt
                && same_obligations
                && correction_lineage_root.is_some();
            let linked_correction = self
                .latest_change(record.id())
                .and_then(|row| row.corrective_work_package_spec_ref.as_ref())
                .is_some_and(|linked| {
                    linked == qualification.approved_ref()
                        && qualification.origin_plan_ref() == qualification.selected_plan_ref()
                        && same_obligations
                        && attempt.is_none_or(|current| current.work_package_spec_ref() == linked)
                });
            let correction_lineage =
                implementation_correction || reviewer_correction || linked_correction;
            let active_correction = correction_lineage
                && attempt.is_some_and(|current| current.state() == AttemptState::InProgress);
            let continuation_correction = correction_lineage
                && attempt.is_some_and(|current| {
                    matches!(
                        current.state(),
                        AttemptState::InProgress
                            | AttemptState::ChangesRequested
                            | AttemptState::Aborted
                    )
                });
            let resume_correction = (reviewer_correction || linked_correction)
                && attempt.is_some_and(|current| current.state() == AttemptState::ChangesRequested);
            let mut blocked_actions = Vec::new();
            if severity == FindingSeverity::Blocking {
                if !linked_correction {
                    blocked_actions.push(AttemptFindingActionV1::Start);
                }
                if !active_correction {
                    blocked_actions.extend([
                        AttemptFindingActionV1::Checkpoint,
                        AttemptFindingActionV1::Submit,
                        AttemptFindingActionV1::WriteLease,
                    ]);
                }
                if !continuation_correction {
                    blocked_actions.push(AttemptFindingActionV1::Continue);
                }
                if !resume_correction {
                    blocked_actions.push(AttemptFindingActionV1::Resume);
                }
                if !correction_lineage {
                    blocked_actions.extend([
                        AttemptFindingActionV1::EvidenceNativeClaim,
                        AttemptFindingActionV1::EvidenceAdapterClaim,
                    ]);
                }
                blocked_actions.sort();
            }
            applicable.push(AttemptApplicableFindingV1 {
                finding_id: record.id().clone(),
                record_root: version.clone(),
                blocked_actions,
                pass_disposition_required: severity == FindingSeverity::Blocking,
                reviewer_origin,
                review_reference_required,
                correction_lineage_root,
            });
        }
        applicable.sort_by(|left, right| left.finding_id.cmp(&right.finding_id));
        Ok(AttemptFindingFactsV1 {
            schema_version: 2,
            project_id: self.project.id.clone(),
            generation_id: self.generation_id.clone(),
            finding_root: self.root.clone(),
            work_package_id: work_package.work_package_id.clone(),
            attempt_id: attempt.map(|record| record.id().clone()),
            binding_root: attempt.map(|record| record.binding_root().clone()),
            work_package_qualification_root: qualification.qualification_root().clone(),
            applicable,
        })
    }

    /// Finding-owned D admission. The wrapper cannot be decoded or assembled by
    /// Application. The ordinary Start policy still determines every restriction.
    pub fn accepted_successor_start_facts(
        &self,
        profile: &CurrentProfile,
        cut: &AttemptCurrentCutV1,
        planning: &PlanningCurrentV2,
        qualification: &WorkPackageQualifiedApprovalV1,
        target_original: &WorkPackageResolvedApprovalOriginalV1,
        attempts: &AttemptCurrentV2,
        predecessor: &AttemptCurrentRecordV1,
        predecessor_original: &WorkPackageResolvedApprovalOriginalV1,
        ancestry: &WorkPackageApprovedAncestryV1<'_>,
    ) -> Result<AttemptAcceptedSuccessorStartFactsV1, FindingErrorV1> {
        require_profile(profile)?;
        let current = attempts
            .current_for_work_package(&qualification.approved_ref().work_package_id)
            .ok_or_else(|| invalid("Finding D admission lacks its current predecessor"))?;
        if predecessor.project_id() != &self.project.id
            || predecessor.generation_id() != &self.generation_id
            || predecessor.work_package_id() != &qualification.approved_ref().work_package_id
            || current.id() != predecessor.id()
            || current.root() != predecessor.root()
            || current.binding_root() != predecessor.binding_root()
            || predecessor.accepted_review().is_none()
            || predecessor.work_package_spec_ref() == qualification.approved_ref()
            || cut.sequence == 0
            || cut.sequence < predecessor.current_coordinate().sequence()
            || cut.sequence < self.last_sequence()
            || cut.sequence < qualification.approval_coordinate().sequence()
            || cut.sequence < qualification.selection_coordinate().sequence()
            || cut.planning_root != *planning.root().as_digest()
            || cut.work_package_root != *qualification.work_package_root()
            || cut.attempt_root != *attempts.root()
            || cut.finding_root != self.root
            || !ancestry.matches_originals(predecessor_original, target_original)
            || !ancestry.matches_qualified_target(qualification, target_original)
        {
            return Err(invalid(
                "Finding D admission differs from its exact current Accepted, ancestry or cut",
            ));
        }
        checked(
            predecessor
                .effective_work_package_approval_original()
                .validate_original(predecessor_original),
        )?;
        // This yields the complete target V with no current target Attempt.
        // Exact corrective links and unchanged obligations alone may clear Start;
        // D never treats the predecessor's Accepted verdict as a new repair proof.
        let findings = self.attempt_facts(
            profile,
            planning,
            qualification,
            target_original,
            attempts,
            None,
        )?;
        Ok(AttemptAcceptedSuccessorStartFactsV1::from_finding_owner(
            findings,
            cut.clone(),
            predecessor,
            qualification,
        ))
    }

    fn checked_event<'a>(
        &self,
        profile: &CurrentProfile,
        event: &StoredEvent,
        payload: &'a CurrentEventPayload,
    ) -> Result<(&'a CurrentEventPayload, FindingCurrentRecordV1), FindingErrorV1> {
        require_profile(profile)?;
        checked(payload.validate())?;
        let BeforeRoots::Initialized(before) = &payload.before_roots else {
            return Err(invalid("Finding record cannot initialize a generation"));
        };
        checked(payload.validate_against(profile, Some(before)))?;
        if event.protocol != keelume_model::NG_PROTOCOL
            || event.schema_version != 1
            || event.generation_id != self.generation_id
            || event.sequence < 2
            || event.previous_digest.is_none()
            || event.action.as_str() != RECORD_ACTION
            || payload.route.as_str() != RECORD_ROUTE
            || !event.artifacts.is_empty()
            || payload.deltas.len() != 1
            || payload.deltas[0].owner != CurrentOwner::Finding
            || payload.deltas[0].delta_version != Self::SUPPORTED_CURRENT_VERSION
        {
            return Err(invalid("unsupported or mismatched Finding event"));
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct RawDelta {
            kind: String,
            record: Value,
        }
        let raw: RawDelta = checked(serde_json::from_value(
            payload.deltas[0].payload.as_value().clone(),
        ))?;
        if raw.kind != "record" {
            return Err(invalid("unsupported Finding delta"));
        }
        let record = FindingCurrentRecordV1::from_value(&raw.record)?;
        let request = &record.request;
        if request.project_id != self.project.id
            || request.generation_id != self.generation_id
            || payload.operation_address
                != keelume_model::event::OperationAddress::Public(request.operation_key())
            || request.operation_id != event.operation_id
            || request.actor_reference != event.actor
            || record.sequence != event.sequence
            || request.request_digest()? != payload.request_fingerprint
            || event.subjects
                != [ObjectRef::Finding {
                    finding_id: record.id().clone(),
                }]
            || root_of(before, CurrentOwner::Planning)? != &request.expected_planning_root
            || root_of(before, CurrentOwner::WorkPackage)? != &request.expected_work_package_root
            || root_of(before, CurrentOwner::Attempt)? != &request.expected_attempt_root
            || root_of(before, CurrentOwner::Finding)? != &request.expected_finding_root
            || root_of(&payload.after_roots, CurrentOwner::Finding)? != &appended_root(&record)?
            || payload.first_result
                != record_result(
                    &record,
                    root_of(&payload.after_roots, CurrentOwner::Finding)?,
                )?
        {
            return Err(invalid(
                "Finding event differs from its complete source request or first result",
            ));
        }
        // With exactly one Finding delta, every other owner must be unchanged.
        for old in before {
            if old.owner != CurrentOwner::Finding
                && root_of(&payload.after_roots, old.owner)? != &old.root
            {
                return Err(invalid("Finding event changes an unrelated owner"));
            }
        }
        Ok((payload, record))
    }

    /// Present a checked historical conclusion without re-admitting its origin
    /// against today's WorkPackage qualification or Attempt state.
    pub fn history_conclusion(
        &self,
        profile: &CurrentProfile,
        event: &StoredEvent,
        payload: &CurrentEventPayload,
    ) -> Result<Value, FindingErrorV1> {
        if payload.route.as_str() != RECORD_ROUTE {
            let change = self.checked_change_event(profile, event, payload)?;
            return Ok(json!({"finding":change,"authority":"historical_conclusion"}));
        }
        let (_, record) = self.checked_event(profile, event, payload)?;
        Ok(json!({"finding":record.as_json(),"authority":"historical_conclusion"}))
    }

    pub fn apply_committed_delta(
        &self,
        profile: &CurrentProfile,
        before_roots: &[OwnerRoot],
        planning: &PlanningCurrentV2,
        qualification: &WorkPackageQualifiedApprovalV1,
        original: &WorkPackageResolvedApprovalOriginalV1,
        attempts: &AttemptCurrentV2,
        event: &StoredEvent,
        payload: &CurrentEventPayload,
    ) -> Result<Self, FindingErrorV1> {
        let (payload, record) = self.checked_event(profile, event, payload)?;
        checked(payload.validate_against(profile, Some(before_roots)))?;
        let prepared = self.prepare_record(
            profile,
            before_roots,
            &record.request,
            planning,
            qualification,
            original,
            attempts,
            event.sequence,
        )?;
        if prepared.record.as_ref() != &record
            || payload.deltas.as_slice() != [prepared.delta.clone()]
            || payload.first_result != prepared.first_result
            || root_of(&payload.after_roots, CurrentOwner::Finding)? != prepared.next.root()
        {
            return Err(invalid(
                "committed Finding is not the admitted exact current transition",
            ));
        }
        Ok(prepared.next)
    }

    /// Historical Exact checks the located event, never today's WorkPackage admission.
    pub fn lookup_operation(
        &self,
        profile: &CurrentProfile,
        request: &FindingRecordRequestV1,
        event: Option<(&StoredEvent, &CurrentEventPayload)>,
    ) -> Result<Option<(CanonicalPayload, EventReceipt)>, FindingErrorV1> {
        require_profile(profile)?;
        let request = FindingRecordRequestV1::from_value(checked(serde_json::to_value(request))?)?;
        if request.project_id != self.project.id || request.generation_id != self.generation_id {
            return Err(invalid(
                "Finding operation lookup belongs to another generation",
            ));
        }
        let Some((event, payload)) = event else {
            if self
                .operations
                .contains(&(request.operation_epoch, request.operation_id.clone()))
            {
                return Err(invalid(
                    "known Finding operation lacks its located original",
                ));
            }
            return Ok(None);
        };
        checked(payload.validate())?;
        if &payload.profile != profile {
            return Err(invalid("Finding operation has an incompatible profile"));
        }
        if payload.operation_address
            != keelume_model::event::OperationAddress::Public(request.operation_key())
            || event.operation_id != request.operation_id
            || payload.route.as_str() != RECORD_ROUTE
            || payload.request_fingerprint != request.request_digest()?
        {
            return Err(FindingErrorV1::local(
                FindingErrorCodeV1::OperationConflict,
                None,
            ));
        }
        let (payload, record) = self.checked_event(profile, event, payload)?;
        if record.request != request {
            return Err(FindingErrorV1::local(
                FindingErrorCodeV1::OperationConflict,
                None,
            ));
        }
        Ok(Some((
            payload.first_result.clone(),
            EventReceipt::from(event),
        )))
    }
}

impl PreparedFindingRecordV1 {
    pub fn next(&self) -> &FindingCurrentV1 {
        &self.next
    }
    pub fn record(&self) -> &FindingCurrentRecordV1 {
        &self.record
    }
    pub fn request(&self) -> &FindingRecordRequestV1 {
        &self.record.request
    }
    pub fn delta(&self) -> &OwnerDelta {
        &self.delta
    }
    pub fn first_result(&self) -> &CanonicalPayload {
        &self.first_result
    }
    pub fn event_action(&self) -> ValidatedText {
        ValidatedText::new(RECORD_ACTION).expect("fixed Finding action")
    }
    pub fn event_subjects(&self) -> Vec<ObjectRef> {
        vec![ObjectRef::Finding {
            finding_id: self.record.id().clone(),
        }]
    }

    pub fn completed(
        &self,
        profile: &CurrentProfile,
        event: &StoredEvent,
        payload: &CurrentEventPayload,
    ) -> Result<(FindingCurrentV1, EventReceipt), FindingErrorV1> {
        let (payload, record) = self.next.checked_event(profile, event, payload)?;
        checked(payload.validate_against(profile, Some(&self.before_roots)))?;
        if &record != self.record.as_ref()
            || payload.deltas.as_slice() != [self.delta.clone()]
            || payload.first_result != self.first_result
            || root_of(&payload.after_roots, CurrentOwner::Finding)? != self.next.root()
        {
            return Err(invalid(
                "durable Finding event differs from sealed preparation",
            ));
        }
        Ok((self.next.clone(), EventReceipt::from(event)))
    }
}

fn origin_request(attempt: &AttemptCurrentRecordV1) -> FindingOriginRequestV1 {
    FindingOriginRequestV1 {
        attempt_id: attempt.id().clone(),
        attempt_record_root: attempt.root().clone(),
        binding_root: attempt.binding_root().clone(),
        candidate_root: attempt.candidate_root().cloned(),
    }
}

fn record_result(
    record: &FindingCurrentRecordV1,
    finding_root: &Sha256Digest,
) -> Result<CanonicalPayload, FindingErrorV1> {
    checked(CanonicalPayload::from_value(json!({
        "owner":"finding","protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
        "generation_id":record.request.generation_id,
        "project_id":record.request.project_id,
        "operation_epoch":record.request.operation_epoch,"operation_id":record.request.operation_id,"route":RECORD_ROUTE,
        "finding_id":record.id(),"record_root":record.root(),"finding_root":finding_root
    })))
}

fn require_profile(profile: &CurrentProfile) -> Result<(), FindingErrorV1> {
    checked(profile.validate())?;
    if profile != &CurrentProfile::product() {
        return Err(invalid("Finding requires the exact product owner profile"));
    }
    Ok(())
}

fn appended_root(record: &FindingCurrentRecordV1) -> Result<Sha256Digest, FindingErrorV1> {
    hash(&json!({
        "domain":"keelume.finding.append.v2",
        "project_id":record.request.project_id,
        "generation_id":record.request.generation_id,
        "previous_root":record.request.expected_finding_root,
        "record_root":record.record_root
    }))
}

fn root_of(
    roots: &[keelume_model::current::OwnerRoot],
    owner: CurrentOwner,
) -> Result<&Sha256Digest, FindingErrorV1> {
    roots
        .iter()
        .find(|row| row.owner == owner)
        .map(|row| &row.root)
        .ok_or_else(|| invalid("Finding event lacks a required owner root"))
}

fn hash(value: &impl Serialize) -> Result<Sha256Digest, FindingErrorV1> {
    Ok(super::roots::digest(&super::roots::canonical_bytes(value)?))
}

fn checked<T, E: std::fmt::Display>(result: Result<T, E>) -> Result<T, FindingErrorV1> {
    result.map_err(|error| invalid(error.to_string()))
}

fn invalid(detail: impl Into<String>) -> FindingErrorV1 {
    let mut error = FindingErrorV1::upstream();
    error.detail = detail.into();
    error
}

impl FindingCurrentV1 {
    fn last_sequence(&self) -> u64 {
        self.records
            .last()
            .map_or(0, |r| r.sequence)
            .max(self.changes.last().map_or(0, |r| r.sequence))
    }
    fn latest_change(&self, id: &FindingId) -> Option<&FindingChangeRecordV1> {
        self.by_change
            .get(id)
            .and_then(|indices| indices.last())
            .map(|index| self.changes[*index].as_ref())
    }
    pub fn version_root(&self, id: &FindingId) -> Option<&Sha256Digest> {
        self.latest_change(id)
            .map(FindingChangeRecordV1::root)
            .or_else(|| self.record(id).map(FindingCurrentRecordV1::root))
    }
    pub fn is_open(&self, id: &FindingId) -> bool {
        self.record(id).is_some() && self.latest_change(id).is_none_or(|row| row.state == "open")
    }
    pub fn current_finding_json(&self, id: &FindingId) -> Option<Value> {
        Some(current_finding_value(
            self.record(id)?,
            self.latest_change(id),
        ))
    }

    /// Retain only the selected origin and its complete necessary change chain.
    pub fn reading_originals(
        &self,
        id: &FindingId,
    ) -> Result<FindingReadingOriginalsV1, FindingErrorV1> {
        let origin = self
            .by_id
            .get(id)
            .and_then(|index| self.records.get(*index))
            .ok_or_else(|| invalid("Finding reading origin is absent"))?;
        let changes = self
            .by_change
            .get(id)
            .into_iter()
            .flatten()
            .map(|index| {
                self.changes
                    .get(*index)
                    .filter(|change| change.request.finding_id == *id)
                    .map(Arc::clone)
                    .ok_or_else(|| {
                        invalid("Finding reading change index is absent or inconsistent")
                    })
            })
            .collect::<Result<Vec<_>, _>>()?;
        let frame = FindingReadingOriginalsV1 {
            finding_root: self.root.clone(),
            origin: Arc::clone(origin),
            changes,
        };
        if self.version_root(id) != Some(frame.version_root()) {
            return Err(invalid(
                "Finding reading chain differs from its current version",
            ));
        }
        Ok(frame)
    }

    /// Stable project inventory, including closed states. The page limit bounds
    /// output only; acquisition still verifies the complete necessary owner state.
    pub fn reading_page(
        &self,
        after: Option<&FindingId>,
        limit: usize,
    ) -> Result<(Vec<(FindingId, Value)>, bool), FindingErrorV1> {
        use std::ops::Bound::{Excluded, Unbounded};
        if limit == 0 || after.is_some_and(|id| !self.by_id.contains_key(id)) {
            return Err(invalid("Finding page limit or continuation is invalid"));
        }
        let mut rows = self.by_id
            .range::<FindingId, _>((after.map_or(Unbounded, Excluded), Unbounded))
            .take(limit.saturating_add(1))
            .map(|(id, index)| {
                let origin = &self.records[*index];
                let change = self.latest_change(id);
                let (severity, impact, correction_mode) = origin.classification();
                let mut chars = origin.request.summary.as_str().chars();
                let text = chars.by_ref().take(80).collect::<String>();
                let truncated = chars.next().is_some();
                (id.clone(), json!({
                    "finding_id":id,"record_root":change.map_or_else(|| origin.root(), |row| row.root()),
                    "state":change.map_or("open", |row| row.state.as_str()),
                    "severity":severity,"impact":impact,"correction_mode":correction_mode,
                    "preview":{"text":text,"truncated":truncated,
                        "source_pointer":"/current_original/record/request/summary"}
                }))
            })
            .collect::<Vec<_>>();
        let has_more = rows.len() > limit;
        rows.truncate(limit);
        Ok((rows, has_more))
    }

    /// Pair already owner-produced membership with exact originals at that root.
    /// No caller ID list or second applicability policy enters this constructor.
    pub fn execution_originals(
        &self,
        facts: &AttemptFindingFactsV1,
    ) -> Result<FindingExecutionOriginalsV1, FindingErrorV1> {
        if facts.schema_version != 2
            || facts.project_id != self.project.id
            || facts.generation_id != self.generation_id
            || facts.finding_root != self.root
        {
            return Err(invalid("Finding reading facts belong to another owner cut"));
        }
        let records = facts
            .applicable
            .iter()
            .map(|fact| {
                let origin = self
                    .by_id
                    .get(&fact.finding_id)
                    .and_then(|index| self.records.get(*index))
                    .ok_or_else(|| invalid("Finding reading original is absent"))?;
                let change = self
                    .by_change
                    .get(&fact.finding_id)
                    .and_then(|indices| indices.last())
                    .map(|index| {
                        self.changes
                            .get(*index)
                            .ok_or_else(|| invalid("Finding reading change is absent"))
                    })
                    .transpose()?;
                let version = change.map_or_else(|| origin.root(), |row| row.root());
                if version != &fact.record_root
                    || fact.pass_disposition_required
                        != (origin.classification().0 == FindingSeverity::Blocking)
                    || change.is_some_and(|row| row.state != "open")
                {
                    return Err(invalid(
                        "Finding reading original does not match its open version",
                    ));
                }
                Ok(FindingExecutionOriginalV1 {
                    origin: Arc::clone(origin),
                    change: change.map(Arc::clone),
                })
            })
            .collect::<Result<Vec<_>, FindingErrorV1>>()?;
        Ok(FindingExecutionOriginalsV1 {
            facts: facts.clone(),
            records,
        })
    }
    fn append_change(&mut self, change: Arc<FindingChangeRecordV1>) -> Result<(), FindingErrorV1> {
        change.validate()?;
        let request = &change.request;
        let origin = self
            .record(&request.finding_id)
            .ok_or_else(|| invalid("Finding change origin is absent"))?;
        let previous = self.latest_change(&request.finding_id);
        check_change_state(origin, previous, &request.action)?;
        let work_package_link =
            previous.and_then(|row| row.corrective_work_package_spec_ref.as_ref());
        let plan_link = previous.and_then(|row| row.corrective_plan_ref.as_ref());
        if request.project_id != self.project.id
            || request.generation_id != self.generation_id
            || request.work_package_id != origin.request.work_package_id
            || request.expected_finding_root != self.root
            || Some(&request.expected_record_root) != self.version_root(&request.finding_id)
            || self.last_sequence() >= change.sequence
            || self
                .operations
                .contains(&(request.operation_epoch, request.operation_id.clone()))
            || change.source.as_value()["origin_record_root"] != json!(origin.root())
        {
            return Err(invalid(
                "Finding change does not continue its exact version",
            ));
        }
        let (expected_state, next_work_package, next_plan) = match &request.action {
            FindingChangeActionV1::LinkWorkPackage {
                work_package_spec_ref,
            } => ("open", Some(work_package_spec_ref.clone()), None),
            FindingChangeActionV1::LinkPlan { plan_ref } => ("open", None, Some(plan_ref.clone())),
            FindingChangeActionV1::ResolveAccepted { .. }
            | FindingChangeActionV1::ResolvePlan { .. } => {
                ("resolved", work_package_link.cloned(), plan_link.cloned())
            }
            FindingChangeActionV1::Invalidate => (
                "invalidated",
                work_package_link.cloned(),
                plan_link.cloned(),
            ),
            FindingChangeActionV1::CloseByHuman => (
                "decision_closed",
                work_package_link.cloned(),
                plan_link.cloned(),
            ),
            FindingChangeActionV1::ReopenByHuman => {
                ("open", work_package_link.cloned(), plan_link.cloned())
            }
        };
        if change.state != expected_state
            || change.corrective_work_package_spec_ref != next_work_package
            || change.corrective_plan_ref != next_plan
        {
            return Err(invalid(
                "Finding retained transition contradicts its predecessor",
            ));
        }
        let (severity, impact, correction) = origin.classification();
        let selected = checked(PlanRef::from_json_v1(&super::roots::canonical_bytes(
            &change.source.as_value()["selected_plan"],
        )?))?;
        match &request.action {
            FindingChangeActionV1::LinkPlan { plan_ref }
            | FindingChangeActionV1::ResolvePlan { plan_ref } => {
                if severity != FindingSeverity::Blocking
                    || correction != FindingCorrectionModeV1::PlanRevision
                    || plan_ref == origin.origin_plan_ref()
                    || *plan_ref != selected
                    || work_package_link.is_some()
                    || (matches!(request.action, FindingChangeActionV1::LinkPlan { .. })
                        && plan_link.is_some())
                    || (matches!(request.action, FindingChangeActionV1::ResolvePlan { .. })
                        && plan_link != Some(plan_ref))
                {
                    return Err(invalid(
                        "Finding retained Plan transition contradicts its correction policy",
                    ));
                }
            }
            FindingChangeActionV1::LinkWorkPackage {
                work_package_spec_ref,
            } => {
                if severity != FindingSeverity::Blocking
                    || impact != FindingImpactV1::WorkPackage
                    || !matches!(
                        correction,
                        FindingCorrectionModeV1::CurrentAttempt
                            | FindingCorrectionModeV1::NewWorkPackageRevision
                    )
                    || plan_link.is_some()
                    || work_package_link == Some(work_package_spec_ref)
                    || change.source.as_value()["qualified_work_package"]["reference"]
                        != json!(work_package_spec_ref)
                    || (correction == FindingCorrectionModeV1::NewWorkPackageRevision
                        && work_package_spec_ref == origin.work_package_spec_ref())
                {
                    return Err(invalid(
                        "Finding retained WorkPackage link contradicts its correction policy",
                    ));
                }
                let first_current_attempt = work_package_link.is_none()
                    && correction == FindingCorrectionModeV1::CurrentAttempt;
                let proof = &change.source.as_value()["proof"];
                if first_current_attempt != !proof.is_null()
                    || (first_current_attempt
                        && (origin
                            .request
                            .origin
                            .as_ref()
                            .is_none_or(|old| proof["attempt_id"] != json!(old.attempt_id))
                            || proof["sequence"]
                                .as_u64()
                                .is_none_or(|sequence| sequence <= origin.sequence)
                            || (proof["state"] == "accepted"
                                && work_package_spec_ref == origin.work_package_spec_ref())))
                {
                    return Err(invalid(
                        "Finding retained first-link proof contradicts its origin",
                    ));
                }
            }
            FindingChangeActionV1::ResolveAccepted { .. } => {
                let proof = &change.source.as_value()["proof"];
                let version_sequence = previous.map_or(origin.sequence, |row| row.sequence);
                if proof["finding_version_sequence"] != json!(version_sequence)
                    || proof["review_sequence"]
                        .as_u64()
                        .is_none_or(|sequence| version_sequence >= sequence)
                    || change.source.as_value()["qualified_work_package"]["reference"]
                        != proof["work_package_spec_ref"]
                {
                    return Err(invalid(
                        "Finding retained Accepted proof has a stale version or qualified WorkPackage",
                    ));
                }
                if severity == FindingSeverity::Blocking {
                    if impact != FindingImpactV1::WorkPackage
                        || !matches!(
                            correction,
                            FindingCorrectionModeV1::CurrentAttempt
                                | FindingCorrectionModeV1::NewWorkPackageRevision
                        )
                        || (correction == FindingCorrectionModeV1::NewWorkPackageRevision
                            && work_package_link.is_none())
                        || plan_link.is_some()
                        || work_package_link
                            .is_some_and(|link| proof["work_package_spec_ref"] != json!(link))
                        || proof["submission_sequence"]
                            .as_u64()
                            .is_none_or(|sequence| sequence <= origin.sequence)
                        || (origin.request.origin_role == FindingOriginRoleV1::Reviewer
                            && work_package_link.is_none()
                            && proof["correction_lineage_root"].is_null())
                    {
                        return Err(invalid(
                            "Finding retained Accepted transition contradicts its correction policy",
                        ));
                    }
                } else if work_package_link.is_some() || plan_link.is_some() {
                    return Err(invalid(
                        "nonblocking Finding resolution cannot create or borrow a corrective link",
                    ));
                }
            }
            FindingChangeActionV1::Invalidate
            | FindingChangeActionV1::CloseByHuman
            | FindingChangeActionV1::ReopenByHuman => {}
        }
        self.root = change_appended_root(&change)?;
        self.operations
            .insert((request.operation_epoch, request.operation_id.clone()));
        self.by_change
            .entry(request.finding_id.clone())
            .or_default()
            .push(self.changes.len());
        self.changes.push(change);
        Ok(())
    }

    pub fn prepare_change(
        &self,
        profile: &CurrentProfile,
        before_roots: &[OwnerRoot],
        request: &FindingChangeRequestV1,
        planning: &PlanningCurrentV2,
        work_packages: &crate::work_package_spec::live::WorkPackageCurrentV2,
        qualification: Option<&WorkPackageQualifiedApprovalV1>,
        original: Option<&WorkPackageResolvedApprovalOriginalV1>,
        attempts: &AttemptCurrentV2,
        sequence: u64,
    ) -> Result<PreparedFindingChangeV1, FindingErrorV1> {
        require_profile(profile)?;
        checked(keelume_model::current::check_roots(profile, before_roots))?;
        let request = FindingChangeRequestV1::from_value(checked(serde_json::to_value(request))?)?;
        let selected = checked(planning.selected_approved())?;
        if request.project_id != self.project.id
            || request.generation_id != self.generation_id
            || planning.project() != &self.project
            || planning.generation_id() != &self.generation_id
            || attempts.project() != &self.project
            || attempts.generation_id() != &self.generation_id
            || request.expected_planning_root != *planning.root().as_digest()
            || request.expected_work_package_root != *work_packages.root()
            || request.expected_attempt_root != *attempts.root()
            || request.expected_finding_root != self.root
            || root_of(before_roots, CurrentOwner::Planning)? != &request.expected_planning_root
            || root_of(before_roots, CurrentOwner::WorkPackage)?
                != &request.expected_work_package_root
            || root_of(before_roots, CurrentOwner::Attempt)? != &request.expected_attempt_root
            || root_of(before_roots, CurrentOwner::Finding)? != &request.expected_finding_root
        {
            return Err(invalid(
                "Finding change inputs do not share the requested owner cut",
            ));
        }
        let origin = self
            .record(&request.finding_id)
            .ok_or_else(|| invalid("Finding change origin is absent"))?;
        if origin.request.work_package_id != request.work_package_id
            || self.version_root(origin.id()) != Some(&request.expected_record_root)
        {
            return Err(invalid("Finding change does not name the exact version"));
        }
        let previous = self.latest_change(origin.id());
        check_change_state(origin, previous, &request.action)?;
        let work_package_link =
            previous.and_then(|row| row.corrective_work_package_spec_ref.as_ref());
        let plan_link = previous.and_then(|row| row.corrective_plan_ref.as_ref());
        let (severity, impact, correction) = origin.classification();
        let work_package_source = match (qualification, original) {
            (Some(qualified), Some(original))
                if request.action.requires_work_package_original() =>
            {
                let (plan, work_package) = self.joined(planning, qualified, original, attempts)?;
                if work_package.work_package_id != request.work_package_id
                    || qualified.work_package_root() != work_packages.root()
                    || Some(qualified.qualification_root())
                        != request.work_package_qualification_root.as_ref()
                {
                    return Err(invalid("Finding change qualified WorkPackage differs"));
                }
                Some((qualified, original, plan, work_package))
            }
            (None, None) if !request.action.requires_work_package_original() => None,
            _ => {
                return Err(invalid(
                    "Finding change has the wrong WorkPackage original demand",
                ));
            }
        };
        let mut state = "open";
        let mut next_work_package = work_package_link.cloned();
        let mut next_plan = plan_link.cloned();
        let mut proof = None;
        match &request.action {
            FindingChangeActionV1::Invalidate => {
                state = "invalidated";
            }
            FindingChangeActionV1::CloseByHuman => {
                state = "decision_closed";
            }
            FindingChangeActionV1::ReopenByHuman => {}
            FindingChangeActionV1::LinkPlan { plan_ref }
            | FindingChangeActionV1::ResolvePlan { plan_ref } => {
                if severity != FindingSeverity::Blocking
                    || correction != FindingCorrectionModeV1::PlanRevision
                    || plan_ref == origin.origin_plan_ref()
                    || selected.selection().selected_plan() != plan_ref
                    || work_package_link.is_some()
                {
                    return Err(invalid(
                        "Finding Approved Plan proof does not match its correction policy",
                    ));
                }
                match &request.action {
                    FindingChangeActionV1::LinkPlan { .. } if plan_link.is_none() => {
                        next_plan = Some(plan_ref.clone());
                    }
                    FindingChangeActionV1::ResolvePlan { .. } if plan_link == Some(plan_ref) => {
                        state = "resolved";
                    }
                    _ => {
                        return Err(invalid(
                            "Finding Plan correction link is absent or already fixed",
                        ));
                    }
                }
                let approval = selected.approval();
                proof = Some(json!({
                    "reference":approval.reference(),"artifact":approval.artifact_reference(),
                    "approval_sequence":approval.coordinate().sequence(),
                    "candidate_root":approval.candidate_content_root()
                }));
            }
            FindingChangeActionV1::LinkWorkPackage {
                work_package_spec_ref,
            } => {
                let (qualified, original, plan, work_package) =
                    work_package_source.expect("checked WorkPackage demand");
                if severity != FindingSeverity::Blocking
                    || impact != FindingImpactV1::WorkPackage
                    || !matches!(
                        correction,
                        FindingCorrectionModeV1::CurrentAttempt
                            | FindingCorrectionModeV1::NewWorkPackageRevision
                    )
                    || plan_link.is_some()
                    || work_package_spec_ref != qualified.approved_ref()
                    || qualified.origin_plan_ref() != qualified.selected_plan_ref()
                    || !checked(planning.approved_descends(
                        qualified.selected_plan_ref(),
                        origin.origin_plan_ref(),
                    ))?
                    || !same_finding_obligations(origin, plan, work_package)
                {
                    return Err(invalid(
                        "Finding corrective WorkPackage does not preserve its current obligations",
                    ));
                }
                let before_coordinate = checked(
                    crate::work_package_spec::live::WorkPackageCurrentCoordinateV2::from_parts(
                        origin.source.approval_operation_epoch,
                        origin.source.approval_operation_id.clone(),
                        origin.source.approval_sequence,
                    ),
                )?;
                if !checked(work_packages.qualified_approved_descends(
                    qualified,
                    original,
                    origin.work_package_spec_ref(),
                    &before_coordinate,
                    &origin.source.work_package_artifact,
                ))? || (correction == FindingCorrectionModeV1::NewWorkPackageRevision
                    && work_package_spec_ref == origin.work_package_spec_ref())
                {
                    return Err(invalid(
                        "Finding corrective WorkPackage is not its genuine Approved successor",
                    ));
                }
                if let Some(previous_ref) = work_package_link {
                    let prior = self.changes.iter().rev().find(|row| {
                        matches!(&row.request.action, FindingChangeActionV1::LinkWorkPackage { work_package_spec_ref }
                            if work_package_spec_ref == previous_ref)
                            && row.request.finding_id == *origin.id()
                    }).ok_or_else(|| invalid("Finding linked WorkPackage original is absent"))?;
                    let value = &prior.source.as_value()["qualified_work_package"];
                    let coordinate = checked(
                        crate::work_package_spec::live::WorkPackageCurrentCoordinateV2::from_parts(
                            checked(keelume_model::OperationEpoch::new(
                                value["approval_operation_epoch"].as_u64().ok_or_else(|| {
                                    invalid("Finding linked WorkPackage epoch is absent")
                                })?,
                            ))?,
                            checked(Sha256Digest::new(
                                value["approval_operation_id"].as_str().ok_or_else(|| {
                                    invalid("Finding linked WorkPackage operation is absent")
                                })?,
                            ))?,
                            value["approval_sequence"].as_u64().ok_or_else(|| {
                                invalid("Finding linked WorkPackage sequence is absent")
                            })?,
                        ),
                    )?;
                    let artifact = checked(ArtifactRef::from_json(
                        &super::roots::canonical_bytes(&value["artifact"])?,
                    ))?;
                    if work_package_spec_ref == previous_ref
                        || !checked(work_packages.qualified_approved_descends(
                            qualified,
                            original,
                            previous_ref,
                            &coordinate,
                            &artifact,
                        ))?
                    {
                        return Err(invalid(
                            "Finding corrective relink is not a genuine successor",
                        ));
                    }
                } else if correction == FindingCorrectionModeV1::CurrentAttempt {
                    let old = origin
                        .request
                        .origin
                        .as_ref()
                        .and_then(|row| attempts.record(&row.attempt_id))
                        .ok_or_else(|| {
                            invalid("Finding first WorkPackage link lacks its original Attempt")
                        })?;
                    let after_abort = old.state() == AttemptState::Aborted
                        && old.current_coordinate().sequence() > origin.sequence;
                    let after_accepted = old.accepted_review().is_some_and(|accepted| {
                        accepted
                            .review()
                            .coordinate()
                            .ok()
                            .is_some_and(|coordinate| coordinate.sequence() > origin.sequence)
                    });
                    if (!after_abort && !after_accepted)
                        || (!after_abort && work_package_spec_ref == origin.work_package_spec_ref())
                    {
                        return Err(invalid(
                            "Finding first WorkPackage link requires its post-Finding Abort or Accepted",
                        ));
                    }
                    proof = Some(json!({
                        "attempt_id":old.id(),"attempt_record_root":old.root(),
                        "state":old.state(),"sequence":old.current_coordinate().sequence()
                    }));
                }
                next_work_package = Some(work_package_spec_ref.clone());
                next_plan = None;
            }
            FindingChangeActionV1::ResolveAccepted { attempt_id } => {
                let (qualified, original, plan, work_package) =
                    work_package_source.expect("checked WorkPackage demand");
                let actual = attempts
                    .current_for_work_package(&request.work_package_id)
                    .filter(|current| current.id() == attempt_id)
                    .ok_or_else(|| {
                        invalid("Finding resolution requires its unique current Attempt")
                    })?;
                let accepted = actual.accepted_review().ok_or_else(|| {
                    invalid("Finding resolution requires a genuine current Accepted review")
                })?;
                let review = accepted.review();
                let submission_coordinate = checked(accepted.submission_coordinate())?;
                let review_coordinate = checked(review.coordinate())?;
                let disposition = review
                    .finding_dispositions()
                    .iter()
                    .find(|row| row.finding_id() == origin.id())
                    .ok_or_else(|| invalid("Accepted review omits this Finding"))?;
                if actual.project_id() != &self.project.id
                    || actual.generation_id() != &self.generation_id
                    || actual.work_package_id() != &request.work_package_id
                    || actual.work_package_spec_ref() != qualified.approved_ref()
                    || review.request().binding_root() != actual.binding_root()
                    || review.request().submission_root() != accepted.submission().root()
                    || review.request().candidate_root() != accepted.candidate().root()
                    || Some(review.request().review_basis_root())
                        != checked(actual.review_basis_root())?.as_ref()
                    || disposition.finding_record_root() != &request.expected_record_root
                    || disposition.disposition()
                        != crate::attempt::live::AttemptReviewDispositionV1::Resolved
                    || review_coordinate.sequence() <= submission_coordinate.sequence()
                    || review_coordinate.sequence() >= sequence
                {
                    return Err(invalid(
                        "Finding Accepted proof is stale, incomplete or not an exact resolved result",
                    ));
                }
                if severity == FindingSeverity::Blocking {
                    if impact != FindingImpactV1::WorkPackage
                        || !same_finding_obligations(origin, plan, work_package)
                        || submission_coordinate.sequence() <= origin.sequence
                    {
                        return Err(invalid(
                            "Blocking Finding Accepted proof does not preserve its obligations or timing",
                        ));
                    }
                    if let Some(link) = work_package_link {
                        if actual.work_package_spec_ref() != link
                            || qualified.origin_plan_ref() != qualified.selected_plan_ref()
                            || !checked(planning.approved_descends(
                                qualified.selected_plan_ref(),
                                origin.origin_plan_ref(),
                            ))?
                        {
                            return Err(invalid(
                                "Finding resolution does not use its current corrective WorkPackage",
                            ));
                        }
                    } else if correction != FindingCorrectionModeV1::CurrentAttempt
                        || !origin.request.origin.as_ref().is_some_and(|old| {
                            old.attempt_id == *actual.id()
                                || actual.lineage_attempt_ids().contains(&old.attempt_id)
                        })
                    {
                        return Err(invalid(
                            "Finding resolution lacks a legal corrective lineage",
                        ));
                    }
                }
                let lineage = finding_correction_root(
                    origin,
                    &request.expected_record_root,
                    Some(actual),
                    attempts,
                );
                if disposition.correction_lineage_root() != lineage.as_ref()
                    || (severity == FindingSeverity::Blocking
                        && origin.request.origin_role == FindingOriginRoleV1::Reviewer
                        && work_package_link.is_none()
                        && lineage.is_none())
                {
                    return Err(invalid(
                        "Finding resolution does not match its exact CR lineage",
                    ));
                }
                let _ = original;
                state = "resolved";
                proof = Some(json!({
                    "attempt_id":actual.id(),"attempt_record_root":actual.root(),
                    "work_package_spec_ref":actual.work_package_spec_ref(),"binding_root":review.request().binding_root(),
                    "submission_root":review.request().submission_root(),"submission_sequence":submission_coordinate.sequence(),
                    "candidate_root":review.request().candidate_root(),"review_root":review.root(),
                    "review_sequence":review_coordinate.sequence(),"review_basis_root":review.request().review_basis_root(),
                    "finding_record_root":disposition.finding_record_root(),
                    "finding_version_sequence":previous.map_or(origin.sequence, |row| row.sequence),
                    "correction_lineage_root":disposition.correction_lineage_root(),
                    "disposition":"resolved"
                }));
            }
        }
        let qualified_work_package = work_package_source.map(|(qualified, original, _, _)| {
            json!({
                "reference":qualified.approved_ref(),"artifact":qualified.artifact_reference(),
                "approval_sequence":original.approval_receipt().sequence,
                "approval_operation_epoch":qualified.approval_coordinate().operation_epoch(),
                "approval_operation_id":qualified.approval_coordinate().operation_id(),
                "qualification_root":qualified.qualification_root()
            })
        });
        let source = checked(CanonicalPayload::from_value(json!({
            "origin_record_root":origin.root(),"selected_plan":selected.selection().selected_plan(),
            "selection_sequence":selected.selection().coordinate().sequence(),
            "selection_occurrence_root":selected.selection().occurrence_root(),
            "qualified_work_package":qualified_work_package,"proof":proof
        })))?;
        let mut change = FindingChangeRecordV1 {
            request,
            sequence,
            source,
            state: state.into(),
            corrective_work_package_spec_ref: next_work_package,
            corrective_plan_ref: next_plan,
            record_root: self.root.clone(),
        };
        change.record_root = change.computed_root()?;
        let change = Arc::new(change);
        let mut next = self.clone();
        next.append_change(change.clone())?;
        let delta = OwnerDelta {
            owner: CurrentOwner::Finding,
            delta_version: Self::SUPPORTED_CURRENT_VERSION,
            payload: checked(CanonicalPayload::from_value(
                json!({"kind":"change","change":change.as_ref()}),
            ))?,
        };
        let first_result = change_result(&change, next.root())?;
        Ok(PreparedFindingChangeV1 {
            next,
            change,
            delta,
            first_result,
            before_roots: before_roots.to_vec(),
        })
    }
}

/// Shared by live preparation and restoration of every retained change.
/// Reopening is a single explicit transition, never a broader is_open rule.
fn check_change_state(
    origin: &FindingCurrentRecordV1,
    previous: Option<&FindingChangeRecordV1>,
    action: &FindingChangeActionV1,
) -> Result<(), FindingErrorV1> {
    let state = previous.map_or("open", |row| row.state.as_str());
    let expected = if matches!(action, FindingChangeActionV1::ReopenByHuman) {
        "decision_closed"
    } else {
        "open"
    };
    if state != expected
        || (matches!(
            action,
            FindingChangeActionV1::CloseByHuman | FindingChangeActionV1::ReopenByHuman
        ) && origin.classification().0 == FindingSeverity::Blocking)
    {
        return Err(invalid(
            "Finding action is not admitted by its original classification and current state",
        ));
    }
    Ok(())
}

fn same_finding_obligations(
    origin: &FindingCurrentRecordV1,
    plan: &PlanRevision,
    work_package: &WorkPackageSpecRevision,
) -> bool {
    let current = FindingObligationBasisV1::from_values(
        origin.request.category,
        &origin.request.acceptance_ids,
        &work_package.work_package_id,
        &work_package.acceptance,
        &work_package.owned_requirements,
        &plan.requirements,
    );
    matches!((&origin.source.obligations, current), (Some(before), Some(after)) if before == &after)
}
fn finding_correction_root(
    record: &FindingCurrentRecordV1,
    version: &Sha256Digest,
    attempt: Option<&AttemptCurrentRecordV1>,
    attempts: &AttemptCurrentV2,
) -> Option<Sha256Digest> {
    if record.request.origin_role != FindingOriginRoleV1::Reviewer {
        return None;
    }
    let origin = record.request.origin.as_ref()?;
    let current = attempt?;
    if current.id() != &origin.attempt_id
        && !current.lineage_attempt_ids().contains(&origin.attempt_id)
    {
        return None;
    }
    std::iter::once(current.id())
        .chain(current.lineage_attempt_ids().iter())
        .filter_map(|id| attempts.record(id))
        .find_map(|member| member.correction_review_root(record.id(), version).cloned())
}
fn change_appended_root(change: &FindingChangeRecordV1) -> Result<Sha256Digest, FindingErrorV1> {
    hash(
        &json!({"domain":"keelume.finding.change-append.v2","project_id":change.request.project_id,
        "generation_id":change.request.generation_id,"previous_root":change.request.expected_finding_root,
        "record_root":change.record_root}),
    )
}
fn change_result(
    change: &FindingChangeRecordV1,
    root: &Sha256Digest,
) -> Result<CanonicalPayload, FindingErrorV1> {
    checked(CanonicalPayload::from_value(json!({
        "owner":"finding","protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
        "generation_id":change.request.generation_id,"project_id":change.request.project_id,
        "operation_epoch":change.request.operation_epoch,"operation_id":change.request.operation_id,
        "route":change.request.route(),"finding_id":change.request.finding_id,
        "record_root":change.root(),"finding_root":root,"state":change.state
    })))
}

impl FindingCurrentV1 {
    fn checked_change_event(
        &self,
        profile: &CurrentProfile,
        event: &StoredEvent,
        payload: &CurrentEventPayload,
    ) -> Result<FindingChangeRecordV1, FindingErrorV1> {
        require_profile(profile)?;
        checked(payload.validate())?;
        let BeforeRoots::Initialized(before) = &payload.before_roots else {
            return Err(invalid("Finding change cannot initialize a generation"));
        };
        checked(payload.validate_against(profile, Some(before)))?;
        if event.protocol != keelume_model::NG_PROTOCOL
            || event.schema_version != 1
            || event.generation_id != self.generation_id
            || event.sequence < 2
            || event.previous_digest.is_none()
            || !event.artifacts.is_empty()
            || payload.deltas.len() != 1
            || payload.deltas[0].owner != CurrentOwner::Finding
            || payload.deltas[0].delta_version != Self::SUPPORTED_CURRENT_VERSION
        {
            return Err(invalid("unsupported or mismatched Finding change event"));
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct RawDelta {
            kind: String,
            change: Value,
        }
        let delta: RawDelta = checked(serde_json::from_value(
            payload.deltas[0].payload.as_value().clone(),
        ))?;
        if delta.kind != "change" {
            return Err(invalid("unsupported Finding change delta"));
        }
        let change = FindingChangeRecordV1::from_value(&delta.change)?;
        let request = &change.request;
        if request.project_id != self.project.id
            || request.generation_id != self.generation_id
            || payload.operation_address
                != keelume_model::event::OperationAddress::Public(request.operation_key())
            || event.operation_id != request.operation_id
            || event.actor != request.actor_reference
            || event.action.as_str() != change_event_action(&request.action)
            || payload.route.as_str() != request.route()
            || change.sequence != event.sequence
            || payload.request_fingerprint != request.request_digest()?
            || event.subjects
                != [ObjectRef::Finding {
                    finding_id: request.finding_id.clone(),
                }]
            || root_of(before, CurrentOwner::Planning)? != &request.expected_planning_root
            || root_of(before, CurrentOwner::WorkPackage)? != &request.expected_work_package_root
            || root_of(before, CurrentOwner::Attempt)? != &request.expected_attempt_root
            || root_of(before, CurrentOwner::Finding)? != &request.expected_finding_root
            || root_of(&payload.after_roots, CurrentOwner::Finding)?
                != &change_appended_root(&change)?
            || payload.first_result
                != change_result(
                    &change,
                    root_of(&payload.after_roots, CurrentOwner::Finding)?,
                )?
        {
            return Err(invalid(
                "Finding change event differs from its exact source request or result",
            ));
        }
        for old in before {
            if old.owner != CurrentOwner::Finding
                && root_of(&payload.after_roots, old.owner)? != &old.root
            {
                return Err(invalid("Finding change changes an unrelated owner"));
            }
        }
        Ok(change)
    }

    pub fn apply_committed_change(
        &self,
        profile: &CurrentProfile,
        before_roots: &[OwnerRoot],
        planning: &PlanningCurrentV2,
        work_packages: &crate::work_package_spec::live::WorkPackageCurrentV2,
        qualification: Option<&WorkPackageQualifiedApprovalV1>,
        original: Option<&WorkPackageResolvedApprovalOriginalV1>,
        attempts: &AttemptCurrentV2,
        event: &StoredEvent,
        payload: &CurrentEventPayload,
    ) -> Result<Self, FindingErrorV1> {
        let change = self.checked_change_event(profile, event, payload)?;
        checked(payload.validate_against(profile, Some(before_roots)))?;
        let prepared = self.prepare_change(
            profile,
            before_roots,
            &change.request,
            planning,
            work_packages,
            qualification,
            original,
            attempts,
            event.sequence,
        )?;
        if prepared.change.as_ref() != &change
            || payload.deltas.as_slice() != [prepared.delta.clone()]
            || payload.first_result != prepared.first_result
            || root_of(&payload.after_roots, CurrentOwner::Finding)? != prepared.next.root()
        {
            return Err(invalid(
                "committed Finding change is not its exact original-cut transition",
            ));
        }
        Ok(prepared.next)
    }

    pub fn lookup_change_operation(
        &self,
        profile: &CurrentProfile,
        request: &FindingChangeRequestV1,
        event: Option<(&StoredEvent, &CurrentEventPayload)>,
    ) -> Result<Option<(CanonicalPayload, EventReceipt)>, FindingErrorV1> {
        require_profile(profile)?;
        let request = FindingChangeRequestV1::from_value(checked(serde_json::to_value(request))?)?;
        if request.project_id != self.project.id || request.generation_id != self.generation_id {
            return Err(invalid(
                "Finding change lookup belongs to another generation",
            ));
        }
        let Some((event, payload)) = event else {
            if self
                .operations
                .contains(&(request.operation_epoch, request.operation_id.clone()))
            {
                return Err(invalid("known Finding change lacks its located original"));
            }
            return Ok(None);
        };
        checked(payload.validate())?;
        if &payload.profile != profile {
            return Err(invalid("Finding change has an incompatible profile"));
        }
        if payload.operation_address
            != keelume_model::event::OperationAddress::Public(request.operation_key())
            || event.operation_id != request.operation_id
            || payload.route.as_str() != request.route()
            || payload.request_fingerprint != request.request_digest()?
        {
            return Err(FindingErrorV1::local(
                FindingErrorCodeV1::OperationConflict,
                None,
            ));
        }
        let change = self.checked_change_event(profile, event, payload)?;
        if change.request != request {
            return Err(FindingErrorV1::local(
                FindingErrorCodeV1::OperationConflict,
                None,
            ));
        }
        Ok(Some((
            payload.first_result.clone(),
            EventReceipt::from(event),
        )))
    }
}
impl PreparedFindingChangeV1 {
    pub fn next(&self) -> &FindingCurrentV1 {
        &self.next
    }
    pub fn change(&self) -> &FindingChangeRecordV1 {
        &self.change
    }
    pub fn request(&self) -> &FindingChangeRequestV1 {
        &self.change.request
    }
    pub fn delta(&self) -> &OwnerDelta {
        &self.delta
    }
    pub fn first_result(&self) -> &CanonicalPayload {
        &self.first_result
    }
    pub fn event_action(&self) -> ValidatedText {
        ValidatedText::new(change_event_action(&self.change.request.action))
            .expect("fixed Finding action")
    }
    pub fn event_subjects(&self) -> Vec<ObjectRef> {
        vec![ObjectRef::Finding {
            finding_id: self.change.request.finding_id.clone(),
        }]
    }
    pub fn completed(
        &self,
        profile: &CurrentProfile,
        event: &StoredEvent,
        payload: &CurrentEventPayload,
    ) -> Result<(FindingCurrentV1, EventReceipt), FindingErrorV1> {
        let change = self.next.checked_change_event(profile, event, payload)?;
        checked(payload.validate_against(profile, Some(&self.before_roots)))?;
        if &change != self.change.as_ref()
            || payload.deltas.as_slice() != [self.delta.clone()]
            || payload.first_result != self.first_result
            || root_of(&payload.after_roots, CurrentOwner::Finding)? != self.next.root()
        {
            return Err(invalid(
                "durable Finding change differs from its sealed preparation",
            ));
        }
        Ok((self.next.clone(), EventReceipt::from(event)))
    }
}
fn change_event_action(action: &FindingChangeActionV1) -> &'static str {
    match action {
        FindingChangeActionV1::LinkWorkPackage { .. } | FindingChangeActionV1::LinkPlan { .. } => {
            "keelume.finding.linked.v1"
        }
        FindingChangeActionV1::ResolveAccepted { .. }
        | FindingChangeActionV1::ResolvePlan { .. } => "keelume.finding.resolved.v2",
        FindingChangeActionV1::Invalidate => "keelume.finding.invalidated.v1",
        FindingChangeActionV1::CloseByHuman => "keelume.finding.decision_closed.v1",
        FindingChangeActionV1::ReopenByHuman => "keelume.finding.reopened.v1",
    }
}

/// Finding-owned Release judgment. Unknown is local to this Release reading;
/// it grants no permission and changes no Attempt, Save, CR or Abort policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingReleaseStatusV1 {
    Applicable,
    FormallyResolved,
    FormallyInvalidated,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingReleaseReasonV1 {
    OpenPlanFinding,
    OpenWorkPackageInCurrentPlan,
    OpenWorkPackageInOriginPlanLineage,
    HistoricalSelectedWorkPackageMembershipUnavailable,
    AcceptedAttemptResolution,
    ApprovedPlanResolution,
    HumanInvalidation,
}

/// A named Blocking Finding and its exact formal version. A current WorkPackage
/// qualification is optional here: its absence cannot erase an open blocker.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct FindingReleaseEntryV1 {
    finding_id: FindingId,
    record_root: Sha256Digest,
    origin_plan_ref: PlanRef,
    origin_work_package_spec_ref: WorkPackageSpecRef,
    current_work_package_spec_ref: Option<WorkPackageSpecRef>,
    impact: FindingImpactV1,
    status: FindingReleaseStatusV1,
    reason: FindingReleaseReasonV1,
}
impl FindingReleaseEntryV1 {
    pub fn finding_id(&self) -> &FindingId {
        &self.finding_id
    }
    pub fn record_root(&self) -> &Sha256Digest {
        &self.record_root
    }
    pub fn origin_plan_ref(&self) -> &PlanRef {
        &self.origin_plan_ref
    }
    pub fn origin_work_package_spec_ref(&self) -> &WorkPackageSpecRef {
        &self.origin_work_package_spec_ref
    }
    pub fn current_work_package_spec_ref(&self) -> Option<&WorkPackageSpecRef> {
        self.current_work_package_spec_ref.as_ref()
    }
    pub fn impact(&self) -> FindingImpactV1 {
        self.impact
    }
    pub fn status(&self) -> FindingReleaseStatusV1 {
        self.status
    }
    pub fn reason(&self) -> FindingReleaseReasonV1 {
        self.reason
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
struct FindingReleaseWorkPackageSourceV1 {
    work_package_spec_ref: WorkPackageSpecRef,
    qualification_root: Sha256Digest,
}

/// No decoder or caller-authored constructor. Release consumes this owner's
/// closed judgment and may display these exact facts without redoing policy.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct FindingReleaseFactsV1 {
    project_id: ProjectId,
    generation_id: GenerationId,
    planning_root: Sha256Digest,
    work_package_root: Sha256Digest,
    attempt_root: Sha256Digest,
    finding_root: Sha256Digest,
    selected_plan: PlanRef,
    selection_occurrence_root: Sha256Digest,
    work_package_sources: Vec<FindingReleaseWorkPackageSourceV1>,
    findings: Vec<FindingReleaseEntryV1>,
    root: Sha256Digest,
}
impl FindingReleaseFactsV1 {
    pub fn project_id(&self) -> &ProjectId {
        &self.project_id
    }
    pub fn generation_id(&self) -> &GenerationId {
        &self.generation_id
    }
    pub fn planning_root(&self) -> &Sha256Digest {
        &self.planning_root
    }
    pub fn work_package_root(&self) -> &Sha256Digest {
        &self.work_package_root
    }
    pub fn attempt_root(&self) -> &Sha256Digest {
        &self.attempt_root
    }
    pub fn finding_root(&self) -> &Sha256Digest {
        &self.finding_root
    }
    pub fn selected_plan(&self) -> &PlanRef {
        &self.selected_plan
    }
    pub fn root(&self) -> &Sha256Digest {
        &self.root
    }
    /// All named Blocking Findings, including formally closed versions.
    pub fn findings(&self) -> &[FindingReleaseEntryV1] {
        &self.findings
    }
    pub fn release_allowed(&self) -> bool {
        self.findings.iter().all(|row| {
            matches!(
                row.status,
                FindingReleaseStatusV1::FormallyResolved
                    | FindingReleaseStatusV1::FormallyInvalidated
            )
        })
    }
    pub fn as_json(&self) -> Value {
        json!(self)
    }
}

impl FindingCurrentV1 {
    /// Evaluate only Finding restrictions, never Evidence, Accepted status,
    /// role exclusion, Issue gates or final human Release approval.
    pub fn release_facts(
        &self,
        profile: &CurrentProfile,
        planning: &PlanningCurrentV2,
        work_packages: &crate::work_package_spec::live::WorkPackageCurrentV2,
        work_package_originals: &[(
            &WorkPackageQualifiedApprovalV1,
            &WorkPackageResolvedApprovalOriginalV1,
        )],
        attempts: &AttemptCurrentV2,
    ) -> Result<FindingReleaseFactsV1, FindingErrorV1> {
        require_profile(profile)?;
        if planning.project() != &self.project
            || planning.generation_id() != &self.generation_id
            || work_packages.project() != &self.project
            || work_packages.generation_id() != &self.generation_id
            || attempts.project() != &self.project
            || attempts.generation_id() != &self.generation_id
        {
            return Err(invalid(
                "Finding Release inputs belong to different owners or generations",
            ));
        }
        let selected = checked(planning.selected_approved())?;
        let selected_plan = selected.selection().selected_plan();
        let work_package_ids = checked(work_packages.selected_work_package_ids(planning))?
            .iter()
            .collect::<BTreeSet<_>>();
        let mut work_package_sources = BTreeMap::new();
        for (qualification, original) in work_package_originals {
            self.joined(planning, qualification, original, attempts)?;
            if qualification.work_package_root() != work_packages.root()
                || !work_package_ids.contains(&qualification.approved_ref().work_package_id)
                || work_package_sources
                    .insert(
                        qualification.approved_ref().work_package_id.clone(),
                        FindingReleaseWorkPackageSourceV1 {
                            work_package_spec_ref: qualification.approved_ref().clone(),
                            qualification_root: qualification.qualification_root().clone(),
                        },
                    )
                    .is_some()
            {
                return Err(invalid(
                    "Finding Release WorkPackage original is stale, duplicated or not selected",
                ));
            }
        }
        let mut findings = Vec::new();
        // There is no requalification from the review verdict. An Accepted
        // Attempt cannot convert an unresolved canonical Finding to clear.
        for record in &self.records {
            let (severity, impact, _) = record.classification();
            if severity != FindingSeverity::Blocking {
                continue;
            }
            let (status, reason) = if !self.is_open(record.id()) {
                let change = self
                    .latest_change(record.id())
                    .ok_or_else(|| invalid("closed Finding lacks its formal disposition"))?;
                match &change.request.action {
                    FindingChangeActionV1::ResolveAccepted { .. } => (
                        FindingReleaseStatusV1::FormallyResolved,
                        FindingReleaseReasonV1::AcceptedAttemptResolution,
                    ),
                    FindingChangeActionV1::ResolvePlan { .. } => (
                        FindingReleaseStatusV1::FormallyResolved,
                        FindingReleaseReasonV1::ApprovedPlanResolution,
                    ),
                    FindingChangeActionV1::Invalidate => (
                        FindingReleaseStatusV1::FormallyInvalidated,
                        FindingReleaseReasonV1::HumanInvalidation,
                    ),
                    _ => return Err(invalid("closed Finding has no legal formal disposition")),
                }
            } else if impact == FindingImpactV1::Plan {
                (
                    FindingReleaseStatusV1::Applicable,
                    FindingReleaseReasonV1::OpenPlanFinding,
                )
            } else if impact == FindingImpactV1::WorkPackage {
                if work_package_ids.contains(&record.request.work_package_id) {
                    (
                        FindingReleaseStatusV1::Applicable,
                        FindingReleaseReasonV1::OpenWorkPackageInCurrentPlan,
                    )
                } else if checked(
                    planning.approved_descends(selected_plan, record.origin_plan_ref()),
                )? {
                    (
                        FindingReleaseStatusV1::Applicable,
                        FindingReleaseReasonV1::OpenWorkPackageInOriginPlanLineage,
                    )
                } else {
                    // Current owners do not retain the complete selected-work_package
                    // membership history. Absence cannot prove inapplicability.
                    (
                        FindingReleaseStatusV1::Unknown,
                        FindingReleaseReasonV1::HistoricalSelectedWorkPackageMembershipUnavailable,
                    )
                }
            } else {
                return Err(invalid("Blocking Finding has no supported impact"));
            };
            findings.push(FindingReleaseEntryV1 {
                finding_id: record.id().clone(),
                record_root: self
                    .version_root(record.id())
                    .ok_or_else(|| invalid("Finding Release version is absent"))?
                    .clone(),
                origin_plan_ref: record.origin_plan_ref().clone(),
                origin_work_package_spec_ref: record.work_package_spec_ref().clone(),
                current_work_package_spec_ref: work_package_sources
                    .get(&record.request.work_package_id)
                    .map(|source| source.work_package_spec_ref.clone()),
                impact,
                status,
                reason,
            });
        }
        findings.sort_by(|left, right| left.finding_id.cmp(&right.finding_id));
        let work_package_sources = work_package_sources.into_values().collect::<Vec<_>>();
        let root = hash(&json!({
            "domain":"keelume.finding.release-facts.v1",
            "project_id":self.project.id,"generation_id":self.generation_id,
            "planning_root":planning.root().as_digest(),"work_package_root":work_packages.root(),
            "attempt_root":attempts.root(),"finding_root":self.root,
            "selected_plan":selected_plan,
            "selection_occurrence_root":selected.selection().occurrence_root(),
            "work_package_sources":work_package_sources,"findings":findings,
        }))?;
        Ok(FindingReleaseFactsV1 {
            project_id: self.project.id.clone(),
            generation_id: self.generation_id.clone(),
            planning_root: planning.root().as_digest().clone(),
            work_package_root: work_packages.root().clone(),
            attempt_root: attempts.root().clone(),
            finding_root: self.root.clone(),
            selected_plan: selected_plan.clone(),
            selection_occurrence_root: selected.selection().occurrence_root().clone(),
            work_package_sources,
            findings,
            root,
        })
    }
}

// These are owner-boundary negatives, not fabricated legal Attempt lifecycles.
// Runtime witnesses separately obtain full facts and originals through public mutations.
#[cfg(test)]
#[test]
fn execution_originals_reject_wrong_cut_and_missing_required_origins() {
    let owner = FindingCurrentV1::empty(
        &CurrentProfile::product(),
        Project {
            schema_version: keelume_model::ModelSchemaVersion::V1,
            id: ProjectId::new("P").unwrap(),
            name: ValidatedText::new("P").unwrap(),
        },
        GenerationId::new(format!("sha256:{}", "1".repeat(64))).unwrap(),
    )
    .unwrap();
    let digest = Sha256Digest::new(format!("sha256:{}", "a".repeat(64))).unwrap();
    let mut facts = AttemptFindingFactsV1 {
        schema_version: 2,
        project_id: owner.project.id.clone(),
        generation_id: owner.generation_id.clone(),
        finding_root: owner.root.clone(),
        work_package_id: WorkPackageId::new("T").unwrap(),
        attempt_id: Some(AttemptId::new("A").unwrap()),
        binding_root: Some(digest.clone()),
        work_package_qualification_root: digest.clone(),
        applicable: Vec::new(),
    };
    assert!(owner.execution_originals(&facts).unwrap().is_empty());
    facts.applicable = ["F1", "F2"]
        .into_iter()
        .map(|id| AttemptApplicableFindingV1 {
            finding_id: FindingId::new(id).unwrap(),
            record_root: digest.clone(),
            blocked_actions: Vec::new(),
            pass_disposition_required: false,
            reviewer_origin: None,
            review_reference_required: false,
            correction_lineage_root: None,
        })
        .collect();
    assert!(
        owner.execution_originals(&facts).is_err(),
        "complete required membership became a successful empty or partial frame"
    );
    facts.finding_root = digest;
    assert!(
        owner.execution_originals(&facts).is_err(),
        "another-cut facts were admitted as this owner's originals"
    );
}

// Owner-boundary fixtures below exercise retained transitions, not WorkPackage
// qualification, public mutations, true Accepted results or a public lifecycle.
#[cfg(test)]
#[test]
fn human_decisions_bind_subject_and_retain_the_complete_chain() {
    fn boundary_owner(category: FindingCategory) -> FindingCurrentV1 {
        let profile = CurrentProfile::product();
        let project = Project {
            schema_version: keelume_model::ModelSchemaVersion::V1,
            id: ProjectId::new("P").unwrap(),
            name: ValidatedText::new("P").unwrap(),
        };
        let generation = GenerationId::new(format!("sha256:{}", "1".repeat(64))).unwrap();
        let mut owner = FindingCurrentV1::empty(&profile, project, generation).unwrap();
        let digest = hash(&json!("owner-boundary original")).unwrap();
        let work_package_ref = WorkPackageSpecRef {
            work_package_id: WorkPackageId::new("T").unwrap(),
            revision: keelume_model::Revision::new(1).unwrap(),
        };
        let plan_ref = PlanRef {
            plan_id: keelume_model::PlanId::new("P").unwrap(),
            revision: keelume_model::Revision::new(1).unwrap(),
        };
        let request = FindingRecordRequestV1::from_value(json!({
            "protocol":keelume_model::NG_PROTOCOL,"schema_version":2,
            "project_id":owner.project.id,"generation_id":owner.generation_id,
            "operation_id":digest,"operation_epoch":1,"actor_reference":"human",
            "work_package_id":"T","finding_id":"F","expected_planning_root":digest,
            "expected_work_package_root":digest,"expected_attempt_root":digest,
            "expected_finding_root":owner.root(),"work_package_qualification_root":digest,
            "origin":null,"origin_role":"human","category":category,
            "acceptance_ids":[],"source_reference":"fixture://original",
            "source_excerpt":"Original concern.","source_digest":null,
            "summary":"Original concern."
        }))
        .unwrap();
        let mut record = FindingCurrentRecordV1 {
            request,
            source: FindingRecordSourceV1 {
                plan_ref,
                work_package_spec_ref: work_package_ref,
                work_package_artifact: ArtifactRef {
                    protocol: keelume_model::NG_PROTOCOL.into(),
                    generation_id: owner.generation_id.clone(),
                    path: "fixture-work_package.md".into(),
                    raw_digest: digest.clone(),
                    content_digest: digest.clone(),
                    semantic_digest: digest.clone(),
                },
                approval_operation_epoch: keelume_model::OperationEpoch::new(1).unwrap(),
                approval_operation_id: digest.clone(),
                approval_sequence: 1,
                selection_operation_epoch: keelume_model::OperationEpoch::new(1).unwrap(),
                selection_operation_id: digest.clone(),
                selection_sequence: 2,
                selection_occurrence_root: digest,
                origin_state: None,
                origin_implementer: None,
                candidate_commit: None,
                participant_basis_root: None,
                obligations: None,
            },
            sequence: 10,
            record_root: owner.root().clone(),
        };
        record.record_root = record.computed_root().unwrap();
        owner.append_record(Arc::new(record)).unwrap();
        owner
    }

    fn change(
        owner: &FindingCurrentV1,
        action: FindingChangeActionV1,
        sequence: u64,
    ) -> FindingChangeRecordV1 {
        let id = FindingId::new("F").unwrap();
        let origin = owner.record(&id).unwrap();
        let version = owner.version_root(&id).unwrap();
        let digest = hash(&json!({"action":action,"sequence":sequence,"version":version})).unwrap();
        let request = FindingChangeRequestV1::from_value(json!({
            "protocol":keelume_model::NG_PROTOCOL,"schema_version":2,
            "project_id":owner.project.id,"generation_id":owner.generation_id,
            "operation_id":digest,"operation_epoch":1,"actor_reference":"courier",
            "work_package_id":"T","finding_id":id,"expected_planning_root":digest,
            "expected_work_package_root":digest,"expected_attempt_root":digest,
            "expected_finding_root":owner.root(),"expected_record_root":version,
            "work_package_qualification_root":null,"action":action,
            "note":format!("Decision at {sequence}."),
            "confirmation":{
                "human_reference":"human","project_id":owner.project.id,
                "generation_id":owner.generation_id,"finding_id":id,
                "finding_record_root":version,"action":action.route(),
                "target_plan_ref":null,"statement":format!("Decision at {sequence}."),
                "source_reference":format!("fixture://decision/{sequence}"),
                "original_text":format!("Original human decision at {sequence}.")
            }
        }))
        .unwrap();
        let state = match action {
            FindingChangeActionV1::CloseByHuman => "decision_closed",
            FindingChangeActionV1::ReopenByHuman => "open",
            FindingChangeActionV1::Invalidate => "invalidated",
            _ => panic!("this fixture only constructs neutral decisions and invalidation"),
        };
        let mut change = FindingChangeRecordV1 {
            request,
            sequence,
            source: CanonicalPayload::from_value(json!({
                "origin_record_root":origin.root(),"selected_plan":origin.origin_plan_ref(),
                "selection_sequence":2,"selection_occurrence_root":digest,
                "qualified_work_package":null,"proof":null
            }))
            .unwrap(),
            state: state.into(),
            corrective_work_package_spec_ref: None,
            corrective_plan_ref: None,
            record_root: digest,
        };
        change.record_root = change.computed_root().unwrap();
        change
    }

    let mut owner = boundary_owner(FindingCategory::Optimization);
    let id = FindingId::new("F").unwrap();
    let close = change(&owner, FindingChangeActionV1::CloseByHuman, 11);
    assert!(!close.request.action.requires_work_package_original());
    let wire = serde_json::to_value(&close.request).unwrap();
    for field in [
        "project_id",
        "generation_id",
        "finding_id",
        "finding_record_root",
        "action",
        "source_reference",
        "original_text",
    ] {
        let mut missing = wire.clone();
        missing["confirmation"]
            .as_object_mut()
            .unwrap()
            .remove(field);
        assert!(
            FindingChangeRequestV1::from_value(missing).is_err(),
            "{field}"
        );
        let mut null = wire.clone();
        null["confirmation"][field] = Value::Null;
        assert!(FindingChangeRequestV1::from_value(null).is_err(), "{field}");
    }
    for (field, value) in [
        ("project_id", json!("OTHER")),
        ("generation_id", json!(format!("sha256:{}", "2".repeat(64)))),
        ("finding_id", json!("OTHER")),
        (
            "finding_record_root",
            json!(hash(&json!("other version")).unwrap()),
        ),
        ("action", json!(REOPEN_BY_HUMAN_ROUTE)),
    ] {
        let mut mismatch = wire.clone();
        mismatch["confirmation"][field] = value;
        assert!(
            FindingChangeRequestV1::from_value(mismatch).is_err(),
            "{field}"
        );
    }
    let mut legacy = wire.clone();
    legacy["schema_version"] = json!(1);
    assert!(FindingChangeRequestV1::from_value(legacy).is_err());
    // A fresh request may reuse an unchanged human subject at another cut;
    // the live prepare/writer still checks that new cut.
    let mut fresh = wire.clone();
    fresh["expected_attempt_root"] = json!(hash(&json!("new owner cut")).unwrap());
    assert!(FindingChangeRequestV1::from_value(fresh).is_ok());
    assert!(
        owner
            .clone()
            .append_change(Arc::new(change(
                &owner,
                FindingChangeActionV1::ReopenByHuman,
                11
            )))
            .is_err()
    );

    owner.append_change(Arc::new(close.clone())).unwrap();
    assert!(!owner.is_open(&id));
    let reopen = change(&owner, FindingChangeActionV1::ReopenByHuman, 12);
    let mut old_confirmation = serde_json::to_value(&reopen.request).unwrap();
    old_confirmation["confirmation"] = wire["confirmation"].clone();
    assert!(FindingChangeRequestV1::from_value(old_confirmation).is_err());
    owner.append_change(Arc::new(reopen.clone())).unwrap();
    assert!(owner.is_open(&id));
    let state = owner.owner_state().unwrap();
    let restored = FindingCurrentV1::from_owner_state(
        &CurrentProfile::product(),
        owner.project(),
        owner.generation_id(),
        12,
        &state,
    )
    .unwrap();
    assert_eq!(restored.owner_state().unwrap(), state);
    assert_eq!(restored.changes.len(), 2);
    assert_eq!(restored.changes[0].as_ref(), &close);
    assert_eq!(restored.changes[1].as_ref(), &reopen);
    assert_eq!(
        restored.current_finding_json(&id).unwrap()["last_change"],
        json!(reopen)
    );
    assert!(
        restored
            .current_finding_json(&id)
            .unwrap()
            .get("changes")
            .is_none()
    );
    let mut missing_decision = state.clone();
    let mut payload = state.payload.as_value().clone();
    payload["changes"].as_array_mut().unwrap().remove(0);
    missing_decision.payload = CanonicalPayload::from_value(payload).unwrap();
    assert!(
        FindingCurrentV1::from_owner_state(
            &CurrentProfile::product(),
            owner.project(),
            owner.generation_id(),
            12,
            &missing_decision
        )
        .is_err()
    );

    let blocking = boundary_owner(FindingCategory::PlanError);
    assert!(
        blocking
            .clone()
            .append_change(Arc::new(change(
                &blocking,
                FindingChangeActionV1::CloseByHuman,
                11
            )))
            .is_err()
    );
    let mut invalidated = owner.clone();
    invalidated
        .append_change(Arc::new(change(
            &owner,
            FindingChangeActionV1::Invalidate,
            13,
        )))
        .unwrap();
    assert!(
        invalidated
            .clone()
            .append_change(Arc::new(change(
                &invalidated,
                FindingChangeActionV1::ReopenByHuman,
                14
            )))
            .is_err()
    );
}

impl FindingCurrentV1 {
    /// Resolve only the author's exact retained Finding version. This projects
    /// the existing original coordinate; open/closed policy stays below.
    pub fn issue_reference_for_version(
        &self,
        planning: &PlanningCurrentV2,
        finding_id: &FindingId,
        version_root: &Sha256Digest,
    ) -> Result<Option<crate::planning::draft::IssueReferenceV1>, FindingErrorV1> {
        use crate::planning::draft::{IssueReferenceCoordinateV1, IssueReferenceV1};
        let Some(original) = self.record(finding_id) else {
            return Ok(None);
        };
        let coordinate = if original.root() == version_root {
            IssueReferenceCoordinateV1 {
                operation_epoch: original.request.operation_epoch,
                operation_id: original.request.operation_id.clone(),
                sequence: original.sequence,
            }
        } else {
            let Some(change) = self
                .by_change
                .get(finding_id)
                .into_iter()
                .flatten()
                .map(|index| &self.changes[*index])
                .find(|row| row.root() == version_root)
            else {
                return Ok(None);
            };
            IssueReferenceCoordinateV1 {
                operation_epoch: change.request.operation_epoch,
                operation_id: change.request.operation_id.clone(),
                sequence: change.sequence,
            }
        };
        let reference = IssueReferenceV1::Finding {
            finding_id: finding_id.clone(),
            original_root: original.root().clone(),
            version_root: version_root.clone(),
            coordinate,
        };
        Ok(self
            .issue_reference_facts(planning, &reference)?
            .map(|_| reference))
    }

    /// Reference admission checks the original and the named version. Current
    /// status remains a Finding-owned reading and is never copied into Issue state.
    pub fn issue_reference_facts(
        &self,
        planning: &PlanningCurrentV2,
        reference: &crate::planning::draft::IssueReferenceV1,
    ) -> Result<Option<crate::planning::draft::IssueReferenceFactsV1>, FindingErrorV1> {
        use crate::planning::draft::{IssueReferenceFactsV1, IssueReferenceV1};
        if planning.project() != &self.project || planning.generation_id() != &self.generation_id {
            return Err(invalid(
                "Issue reference Finding/Planning identities differ",
            ));
        }
        let IssueReferenceV1::Finding {
            finding_id,
            original_root,
            version_root,
            coordinate,
        } = reference
        else {
            return Ok(None);
        };
        let Some(original) = self.record(finding_id) else {
            return Ok(None);
        };
        if original.root() != original_root {
            return Ok(None);
        }
        let matches = if original.root() == version_root {
            original.sequence == coordinate.sequence
                && original.request.operation_epoch == coordinate.operation_epoch
                && original.request.operation_id == coordinate.operation_id
        } else {
            self.by_change
                .get(finding_id)
                .into_iter()
                .flatten()
                .any(|index| {
                    let change = &self.changes[*index];
                    change.root() == version_root
                        && change.sequence == coordinate.sequence
                        && change.request.operation_epoch == coordinate.operation_epoch
                        && change.request.operation_id == coordinate.operation_id
                })
        };
        if !matches {
            return Ok(None);
        }
        let status = self
            .current_finding_json(finding_id)
            .map(CanonicalPayload::from_value)
            .transpose()
            .map_err(|error| invalid(error.to_string()))?;
        Ok(Some(IssueReferenceFactsV1 {
            project_id: self.project.id.clone(),
            generation_id: self.generation_id.clone(),
            planning_root: planning.root().as_digest().clone(),
            owner_root: self.root.clone(),
            reference: reference.clone(),
            current_status: status,
        }))
    }
}
