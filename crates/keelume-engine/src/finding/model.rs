use std::collections::{BTreeMap, BTreeSet};

use keelume_model::event::EventReceipt;
use keelume_model::{
    AcceptanceId, ActorRef, AllowedAction, AttemptId, FindingCategory, FindingId, FindingSeverity,
    FindingState, PlanRef, ProjectId, Sha256Digest, ValidatedText, WorkPackageId,
    WorkPackageSpecRef,
};
use serde::Serialize;

/// Same-source owner observations for Finding policy, not Store freshness or
/// mutation authority. Historical declarations are retained only for this fold.
#[derive(Clone)]
pub struct FindingPolicyFactsV1 {
    pub(super) project_id: ProjectId,
    pub(super) project_semantic_digest: Sha256Digest,
    pub(super) head_sequence: u64,
    pub(super) head_event_digest: Option<Sha256Digest>,
    pub(super) event_source_root: Sha256Digest,
    pub(super) plans: BTreeMap<(String, u64), FindingPlanPolicyFactV1>,
    pub(super) work_package_specs: BTreeMap<(String, u64), FindingWorkPackagePolicyFactV1>,
    pub(super) selections: Vec<crate::planning::draft::PlanningSelectionFact>,
    pub(super) approvals: Vec<crate::work_package_spec::WorkPackageSpecApprovalFact>,
    pub(super) accepted: Vec<crate::attempt::AttemptAcceptedFact>,
    pub(super) work_package_spec_state_roots: Vec<(u64, Sha256Digest)>,
    pub(super) attempt_initial_root: Sha256Digest,
    pub(super) attempt_head_root: Sha256Digest,
    pub(super) attempt_events: Vec<FindingAttemptEventFactV1>,
    pub(super) active_root_demands: Vec<(u64, Sha256Digest)>,
}

/// One checked Attempt at a specified current cut. Its actual record event
/// and the global head root are distinct; this is not a historical timeline.
pub struct FindingCurrentAttemptObservationV1 {
    pub(super) source: crate::attempt::replay::AttemptSourceCut,
    pub(super) attempt_head_root: Sha256Digest,
    pub(super) event: FindingAttemptEventFactV1,
}

impl FindingCurrentAttemptObservationV1 {
    pub fn source(&self) -> &crate::attempt::replay::AttemptSourceCut {
        &self.source
    }
    pub fn attempt_state_root(&self) -> &Sha256Digest {
        &self.attempt_head_root
    }
    pub fn record_sequence(&self) -> u64 {
        self.event.sequence
    }
    pub fn baseline(&self) -> &FindingAttemptBaselineV1 {
        &self.event.baseline
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingWorkPackageCompatibilityV1 {
    Exact,
    ObligationDrift,
    NoCurrentWorkPackageSpec,
    RemovedWorkPackage,
}

/// Applicability is independent of whether the original obligations still
/// match the currently selected WorkPackageSpec.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct FindingWorkPackageBlockerV1 {
    pub(super) finding_id: FindingId,
    pub(super) record_root: Sha256Digest,
    pub(super) work_package_id: WorkPackageId,
    pub(super) current_work_package_spec_ref: Option<WorkPackageSpecRef>,
    pub(super) compatibility: FindingWorkPackageCompatibilityV1,
    pub(super) corrective_target_current: bool,
}

/// Same-source current policy output, not an independent authority receipt.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct FindingEvaluationV1 {
    pub(super) project_id: ProjectId,
    pub(super) current_plan_ref: PlanRef,
    pub(super) head_sequence: u64,
    pub(super) head_event_digest: Option<Sha256Digest>,
    pub(super) event_source_root: Sha256Digest,
    pub(super) finding_state_root: Sha256Digest,
    #[serde(flatten)]
    pub(super) decisions: FindingDecisionsV1,
}

/// Policy decisions shared by Full and Current source wrappers. No freshness
/// proof or mutation authority is implied by these collections.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct FindingDecisionsV1 {
    pub(super) active_plan_blocker_roots: Vec<Sha256Digest>,
    pub(super) work_package_blockers: BTreeMap<FindingId, FindingWorkPackageBlockerV1>,
    #[serde(skip)]
    pub(super) effective_finding_ids: BTreeSet<FindingId>,
    #[serde(skip)]
    pub(super) selected_work_package_specs: BTreeMap<WorkPackageId, WorkPackageSpecRef>,
}

/// Head-only policy facts from complete, same-cut owner observations. Historical
/// replay retains its separate timelines and typed-event fingerprint.
pub struct FindingHeadFactsV1 {
    pub(super) project_id: ProjectId,
    pub(super) project_semantic_digest: Sha256Digest,
    pub(super) source: crate::planning::draft::PlanningSourceCut,
    pub(super) plans: BTreeMap<(String, u64), FindingPlanPolicyFactV1>,
    pub(super) work_package_specs: BTreeMap<(String, u64), FindingWorkPackagePolicyFactV1>,
    pub(super) selections: Vec<crate::planning::draft::PlanningSelectionFact>,
    pub(super) approvals: Vec<crate::work_package_spec::WorkPackageSpecApprovalFact>,
    pub(super) work_package_spec_state_root: Sha256Digest,
}

/// Compact read-only obligations admitted from a complete head. This is not a
/// partial HeadFacts, mutation basis, or historical replay. The caller must
/// requalify unchanged declarations and selection before reuse on a new cut.
#[derive(Debug)]
pub struct FindingReadObligationsV1 {
    pub(super) project_id: ProjectId,
    pub(super) source: super::FindingSourceCut,
    pub(super) current_plan: PlanRef,
    pub(super) selected_work_packages: Vec<WorkPackageSpecRef>,
    pub(super) plans: BTreeMap<(String, u64), FindingPlanPolicyFactV1>,
    pub(super) work_packages: BTreeMap<(String, u64), FindingWorkPackagePolicyFactV1>,
    // Presence here includes a complete negative observation. Missing from a
    // retained fact map alone must never be interpreted as a known absence.
    pub(super) known_plans: std::collections::BTreeSet<(String, u64)>,
    pub(super) known_work_packages: std::collections::BTreeSet<(String, u64)>,
    pub(super) membership_work_packages: std::collections::BTreeSet<WorkPackageId>,
    pub(super) plan_lineage: BTreeMap<(String, u64), (usize, usize)>,
    pub(super) work_package_lineage: BTreeMap<(String, u64), (usize, usize)>,
    pub(super) selected_history: std::collections::BTreeSet<(String, u64)>,
    pub(super) selected_work_package_memberships:
        BTreeMap<(String, WorkPackageId), BTreeMap<usize, usize>>,
    pub(super) approvals: BTreeMap<WorkPackageId, crate::WorkPackageSpecReadinessV1>,
}

/// One immutable raw Engine bound to these exact head facts by Finding policy.
/// This is request-local evidence, not a reusable freshness or mutation grant.
pub struct CheckedFindingHeadEngineV1<'a> {
    pub(super) engine: crate::Engine,
    pub(super) head: &'a FindingHeadFactsV1,
}

impl FindingHeadFactsV1 {
    pub fn check_engine(
        &self,
        engine: crate::Engine,
    ) -> Result<CheckedFindingHeadEngineV1<'_>, super::FindingErrorV1> {
        self.validate_head_engine(&engine)?;
        Ok(CheckedFindingHeadEngineV1 { engine, head: self })
    }
}

impl<'a> CheckedFindingHeadEngineV1<'a> {
    pub(crate) fn into_parts(self) -> (crate::Engine, &'a FindingHeadFactsV1) {
        (self.engine, self.head)
    }
}

/// Head inputs for a single-record mutation. Complete nonterminal inventory
/// and demanded progress/accepted proofs are sealed by the Attempt owner.
/// The exact Engine is checked before acquisition and then owned immutably, so
/// quote and preparation cannot substitute a different catalog after validation.
pub struct FindingRecordPolicyFactsV1 {
    pub(super) engine: crate::Engine,
    pub(super) head: FindingHeadFactsV1,
    pub(super) attempt_root: Sha256Digest,
    pub(super) attempts: BTreeMap<AttemptId, FindingAttemptEventFactV1>,
    pub(super) progress_attempts: BTreeSet<AttemptId>,
    pub(super) accepted: BTreeMap<AttemptId, crate::AttemptReadinessV1>,
}

impl FindingRecordPolicyFactsV1 {
    /// Release only the pure compilation after mutation preparation. All
    /// source-bound Finding/Attempt facts are discarded, never transferred as
    /// authority for a later generation.
    pub fn into_engine(self) -> crate::Engine {
        self.engine
    }
}

/// Same-cut head output. Deliberately has no Full typed-event fingerprint.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct FindingHeadEvaluationV1 {
    pub(super) project_id: ProjectId,
    pub(super) current_plan_ref: PlanRef,
    pub(super) source: crate::planning::draft::PlanningSourceCut,
    pub(super) finding_state_root: Sha256Digest,
    #[serde(flatten)]
    pub(super) decisions: FindingDecisionsV1,
}

/// Origin describes historical source, never current applicability.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingCurrentBasisV1 {
    Effective,
    Origin,
}

#[derive(Clone, Debug)]
pub(super) struct FindingPlanPolicyFactV1 {
    pub reference: PlanRef,
    pub previous: Option<PlanRef>,
    pub state: keelume_model::DeclarationState,
    pub semantic_digest: Sha256Digest,
    pub work_package_ids: std::collections::BTreeSet<WorkPackageId>,
    pub requirements: Vec<keelume_model::RequirementClaim>,
}

#[derive(Clone, Debug)]
pub(super) struct FindingWorkPackagePolicyFactV1 {
    pub reference: WorkPackageSpecRef,
    pub previous: Option<WorkPackageSpecRef>,
    pub plan_ref: PlanRef,
    pub state: keelume_model::DeclarationState,
    pub semantic_digest: Sha256Digest,
    pub owned_requirements: Vec<keelume_model::RequirementId>,
    pub acceptance: Vec<keelume_model::AcceptanceCriterion>,
}

#[derive(Clone)]
pub(super) struct FindingAttemptEventFactV1 {
    pub sequence: u64,
    pub expected_state_root: Sha256Digest,
    pub state_root: Sha256Digest,
    pub baseline: FindingAttemptBaselineV1,
    pub identity: FindingAttemptIdentityFactV1,
    pub progress: FindingAttemptProgressFactV1,
}

#[derive(Clone)]
pub(super) struct FindingAttemptIdentityFactV1 {
    pub attempt_id: AttemptId,
    pub project_id: ProjectId,
    pub plan_ref: PlanRef,
    pub work_package_spec_ref: WorkPackageSpecRef,
    pub implementer: ActorRef,
    pub participant_basis: Option<crate::identity::ParticipantBasisV3>,
}

/// Fixed-size projection of actual owner-checked events. Ordinals identify
/// the baseline suffix; counts alone never substitute for these observations.
#[derive(Clone, Default)]
pub(super) struct FindingAttemptProgressFactV1 {
    pub last_submit: Option<FindingAttemptSubmitFactV1>,
    pub last_review: Option<FindingAttemptReviewFactV1>,
    pub last_changes_requested: Option<FindingAttemptReviewFactV1>,
    pub last_resume: Option<FindingAttemptLifecycleFactV1>,
    pub last_abort: Option<FindingAttemptLifecycleFactV1>,
}

#[derive(Clone)]
pub(super) struct FindingAttemptSubmitFactV1 {
    pub sequence: u64,
    pub ordinal: u64,
    pub root: Sha256Digest,
}

#[derive(Clone)]
pub(super) struct FindingAttemptReviewFactV1 {
    pub sequence: u64,
    pub ordinal: u64,
    pub verdict: keelume_model::ReviewVerdict,
    pub fixed_diff_root: Sha256Digest,
    pub root: Sha256Digest,
}

#[derive(Clone)]
pub(super) struct FindingAttemptLifecycleFactV1 {
    pub sequence: u64,
    pub ordinal: u64,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingOriginRoleV1 {
    Implementer,
    Reviewer,
    Human,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingImpactV1 {
    None,
    WorkPackage,
    Plan,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingCorrectionModeV1 {
    None,
    CurrentAttempt,
    NewWorkPackageRevision,
    PlanRevision,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingContinuationV1 {
    Unchanged,
    FixCurrentAc,
    StopAndCorrect,
    AmendPlan,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingNextActionV1 {
    Defer,
    FixCurrentAc,
    StopAndCorrect,
    AmendPlan,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct FindingRecordDraftV1 {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub review_origin: Option<FindingReviewOriginV3>,
    pub acceptance_ids: Vec<AcceptanceId>,
    pub category: FindingCategory,
    pub finding_id: FindingId,
    pub origin_attempt_id: Option<AttemptId>,
    pub plan_ref: PlanRef,
    pub summary: ValidatedText,
    pub work_package_spec_ref: WorkPackageSpecRef,
}

/// Durable source observations, not request-facing source claims or a lease.
/// The enclosing Record command binds the original caller intent; later
/// mutations preserve this opening provenance without reopening native files.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct FindingReviewOriginV3 {
    pub schema_version: u64,
    pub identity: crate::identity::ReviewIdentityV3,
    pub command_intent_digest: Sha256Digest,
}

impl FindingReviewOriginV3 {
    pub fn from_json(value: serde_json::Value) -> Result<Self, super::FindingErrorV1> {
        use serde::Deserialize;
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Raw {
            schema_version: u64,
            identity: serde_json::Value,
            command_intent_digest: String,
        }
        let raw: Raw =
            serde_json::from_value(value).map_err(|_| super::FindingErrorV1::canonicalization())?;
        if raw.schema_version != 3 {
            return Err(super::FindingErrorV1::canonicalization());
        }
        Ok(Self {
            schema_version: 3,
            identity: crate::identity::ReviewIdentityV3::from_json(raw.identity)
                .map_err(|_| super::FindingErrorV1::canonicalization())?,
            command_intent_digest: Sha256Digest::new(raw.command_intent_digest)
                .map_err(|_| super::FindingErrorV1::canonicalization())?,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct FindingRecordV1 {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) review_origin: Option<FindingReviewOriginV3>,
    pub(super) schema_version: u64,
    pub(super) acceptance_ids: Vec<AcceptanceId>,
    pub(super) category: FindingCategory,
    pub(super) correction_mode: FindingCorrectionModeV1,
    pub(super) corrective_plan_ref: Option<PlanRef>,
    pub(super) corrective_work_package_spec_ref: Option<WorkPackageSpecRef>,
    pub(super) disposition_note: Option<ValidatedText>,
    pub(super) finding_id: FindingId,
    pub(super) impact: FindingImpactV1,
    pub(super) opened_by: ActorRef,
    pub(super) origin_attempt_id: Option<AttemptId>,
    pub(super) origin_role: FindingOriginRoleV1,
    pub(super) plan_ref: PlanRef,
    pub(super) promotion_plan_ref: Option<PlanRef>,
    pub(super) resolution_attempt_id: Option<AttemptId>,
    pub(super) resolution_readiness_root: Option<Sha256Digest>,
    pub(super) severity: FindingSeverity,
    pub(super) state: FindingState,
    pub(super) summary: ValidatedText,
    pub(super) work_package_spec_ref: WorkPackageSpecRef,
    pub(super) record_root: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum FindingDispositionDraftV1 {
    Defer {
        note: ValidatedText,
    },
    Promote {
        note: ValidatedText,
        plan_ref: PlanRef,
    },
    Invalidate {
        note: ValidatedText,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FindingCorrectiveTargetV1 {
    WorkPackageSpec {
        approved_work_package_spec_ref: WorkPackageSpecRef,
    },
    Plan {
        approved_plan_ref: PlanRef,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FindingResolutionProofV1 {
    AcceptedAttempt { attempt_id: AttemptId },
    ApprovedPlan { plan_ref: PlanRef },
}

/// Immutable 009 Attempt facts captured when an origin-bound Finding opens.
///
/// The value is constructed by the Finding service from the typed Attempt
/// record and is carried in every later mutation basis. It deliberately does
/// not participate in the Finding record or state roots.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct FindingAttemptBaselineV1 {
    pub(super) attempt_id: AttemptId,
    pub(super) attempt_state: keelume_model::AttemptState,
    pub(super) attempt_record_root: Sha256Digest,
    pub(super) fixed_diff_root: Option<Sha256Digest>,
    pub(super) historical_fixed_diff_count: u64,
    pub(super) lifecycle_count: u64,
    pub(super) review_count: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum FindingCommandV1 {
    Record {
        draft: FindingRecordDraftV1,
        origin_role: FindingOriginRoleV1,
    },
    Disposition {
        finding_id: FindingId,
        decision: FindingDispositionDraftV1,
    },
    Reopen {
        finding_id: FindingId,
        note: ValidatedText,
    },
    LinkCorrective {
        finding_id: FindingId,
        target: FindingCorrectiveTargetV1,
    },
    Resolve {
        finding_id: FindingId,
        proof: FindingResolutionProofV1,
    },
}

impl FindingCommandV1 {
    pub fn request_schema_version(&self) -> u64 {
        match self {
            Self::Record { draft, .. } if draft.review_origin.is_some() => 3,
            _ => 1,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct FindingMutationBasisV1 {
    pub(super) active_root: Sha256Digest,
    pub(super) attempt_state_root: Option<Sha256Digest>,
    pub(super) finding_record_root: Option<Sha256Digest>,
    pub(super) origin_attempt_baseline: Option<FindingAttemptBaselineV1>,
    pub(super) plan_ref: PlanRef,
    pub(super) project_id: ProjectId,
    pub(super) work_package_spec_ref: WorkPackageSpecRef,
    pub(super) work_package_spec_state_root: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct FindingAttemptReadinessV1 {
    pub(super) attempt_id: AttemptId,
    pub(super) project_id: ProjectId,
    pub(super) plan_ref: PlanRef,
    pub(super) work_package_spec_ref: WorkPackageSpecRef,
    pub(super) work_package_spec_readiness_root: Sha256Digest,
    pub(super) workspace_receipt_root: Sha256Digest,
    pub(super) fixed_diff_root: Sha256Digest,
    pub(super) pass_review_root: Sha256Digest,
    pub(super) accepted_record_root: Sha256Digest,
    pub(super) readiness_root: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct FindingMutationQuoteV1 {
    pub(super) schema_version: u64,
    pub(super) actor: ActorRef,
    pub(super) affected_attempt_ids: Vec<AttemptId>,
    pub(super) basis: FindingMutationBasisV1,
    pub(super) command: FindingCommandV1,
    pub(super) command_root: Sha256Digest,
    pub(super) expected_finding_state_root: Sha256Digest,
    pub(super) finding_id: FindingId,
    pub(super) resolution_readiness: Option<FindingAttemptReadinessV1>,
    pub(super) quote_root: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct FindingHumanConfirmationV1 {
    pub(super) schema_version: u64,
    pub(super) actor: ActorRef,
    pub(super) mutation_quote_root: Sha256Digest,
    pub(super) statement: ValidatedText,
    pub(super) confirmation_root: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct FindingCommandEnvelopeV1 {
    pub schema_version: u64,
    pub operation_id: Sha256Digest,
    pub mutation_quote: FindingMutationQuoteV1,
    pub confirmation: Option<FindingHumanConfirmationV1>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct FindingStateV1 {
    pub(super) project_id: ProjectId,
    pub(super) records: BTreeMap<FindingId, FindingRecordV1>,
    pub(super) state_root: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct FindingCommandReceiptV1 {
    pub(super) schema_version: u64,
    pub(super) event_receipt: EventReceipt,
    pub(super) finding_record_root: Sha256Digest,
    pub(super) finding_state_root: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct FindingGateV1 {
    pub(super) schema_version: u64,
    pub(super) plan_ref: PlanRef,
    pub(super) work_package_spec_ref: WorkPackageSpecRef,
    pub(super) attempt_id: Option<AttemptId>,
    pub(super) finding_state_root: Sha256Digest,
    pub(super) active_blocker_roots: Vec<Sha256Digest>,
    pub(super) nonblocking_finding_roots: Vec<Sha256Digest>,
    pub(super) continuation: FindingContinuationV1,
    pub(super) write_lease_allowed: bool,
    pub(super) checkpoint_allowed: bool,
    pub(super) submit_allowed: bool,
    pub(super) resume_allowed: bool,
    pub(super) scope_expansion_allowed: bool,
    pub(super) required_next_action: Option<FindingNextActionV1>,
    pub(super) gate_root: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct FindingAcceptedAttemptV1 {
    pub(super) attempt_id: AttemptId,
    pub(super) plan_ref: PlanRef,
    pub(super) readiness_root: Sha256Digest,
    pub(super) work_package_spec_ref: WorkPackageSpecRef,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct FindingEligibilityV1 {
    pub(super) schema_version: u64,
    pub(super) plan_ref: PlanRef,
    pub(super) work_package_id: WorkPackageId,
    pub(super) current_work_package_spec_ref: WorkPackageSpecRef,
    pub(super) historical_accepted_attempts: Vec<FindingAcceptedAttemptV1>,
    pub(super) current_accepted_attempt: Option<FindingAcceptedAttemptV1>,
    pub(super) active_work_package_blocker_roots: Vec<Sha256Digest>,
    pub(super) active_plan_blocker_roots: Vec<Sha256Digest>,
    pub(super) finding_clear: bool,
    pub(super) current_revision_accepted: bool,
    pub(super) release_eligible_under_findings: bool,
    pub(super) eligibility_root: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct FindingHistoryV1 {
    pub(super) records: Vec<FindingRecordV1>,
    pub(super) event_digests: Vec<Sha256Digest>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct FindingActionAuthorizationV1 {
    pub(super) actor: ActorRef,
    pub(super) allowed_action: AllowedAction,
    pub(super) mutation_quote_root: Sha256Digest,
    pub(super) authorization_root: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct FindingAttemptAuthorizationV1 {
    pub(super) base_action: AllowedAction,
    pub(super) finding_gate_root: Sha256Digest,
    pub(super) authorization_root: Sha256Digest,
}

macro_rules! ref_getters {
    ($kind:ident { $($field:ident : $type:ty),+ $(,)? }) => {
        impl $kind { $(pub fn $field(&self) -> &$type { &self.$field })+ }
    };
}

ref_getters!(FindingRecordV1 {
    review_origin: Option<FindingReviewOriginV3>,
    acceptance_ids: Vec<AcceptanceId>, category: FindingCategory,
    correction_mode: FindingCorrectionModeV1, corrective_plan_ref: Option<PlanRef>,
    corrective_work_package_spec_ref: Option<WorkPackageSpecRef>, disposition_note: Option<ValidatedText>,
    finding_id: FindingId, impact: FindingImpactV1, opened_by: ActorRef,
    origin_attempt_id: Option<AttemptId>, origin_role: FindingOriginRoleV1, plan_ref: PlanRef,
    promotion_plan_ref: Option<PlanRef>, resolution_attempt_id: Option<AttemptId>,
    resolution_readiness_root: Option<Sha256Digest>, severity: FindingSeverity,
    state: FindingState, summary: ValidatedText, work_package_spec_ref: WorkPackageSpecRef,
    record_root: Sha256Digest,
});
ref_getters!(FindingWorkPackageBlockerV1 {
    finding_id: FindingId,
    record_root: Sha256Digest,
    work_package_id: WorkPackageId,
    current_work_package_spec_ref: Option<WorkPackageSpecRef>,
});
impl FindingWorkPackageBlockerV1 {
    pub fn compatibility(&self) -> FindingWorkPackageCompatibilityV1 {
        self.compatibility
    }
    pub fn corrective_target_current(&self) -> bool {
        self.corrective_target_current
    }
}
ref_getters!(FindingEvaluationV1 {
    project_id: ProjectId,
    current_plan_ref: PlanRef,
    head_event_digest: Option<Sha256Digest>,
    event_source_root: Sha256Digest,
    finding_state_root: Sha256Digest,
    decisions: FindingDecisionsV1,
});
ref_getters!(FindingDecisionsV1 {
    active_plan_blocker_roots: Vec<Sha256Digest>,
    work_package_blockers: BTreeMap<FindingId, FindingWorkPackageBlockerV1>,
    effective_finding_ids: BTreeSet<FindingId>,
    selected_work_package_specs: BTreeMap<WorkPackageId, WorkPackageSpecRef>,
});
ref_getters!(FindingHeadEvaluationV1 {
    project_id: ProjectId,
    current_plan_ref: PlanRef,
    finding_state_root: Sha256Digest,
    decisions: FindingDecisionsV1,
});
impl FindingHeadEvaluationV1 {
    pub fn source(&self) -> &crate::planning::draft::PlanningSourceCut {
        &self.source
    }
}
impl FindingEvaluationV1 {
    pub fn active_plan_blocker_roots(&self) -> &Vec<Sha256Digest> {
        &self.decisions.active_plan_blocker_roots
    }
    pub fn work_package_blockers(&self) -> &BTreeMap<FindingId, FindingWorkPackageBlockerV1> {
        &self.decisions.work_package_blockers
    }
    pub fn head_sequence(&self) -> u64 {
        self.head_sequence
    }
}
impl FindingRecordV1 {
    pub fn schema_version(&self) -> u64 {
        self.schema_version
    }
}

ref_getters!(FindingMutationQuoteV1 {
    actor: ActorRef, affected_attempt_ids: Vec<AttemptId>, basis: FindingMutationBasisV1,
    command: FindingCommandV1, command_root: Sha256Digest,
    expected_finding_state_root: Sha256Digest, finding_id: FindingId,
    resolution_readiness: Option<FindingAttemptReadinessV1>, quote_root: Sha256Digest,
});
impl FindingMutationQuoteV1 {
    pub fn schema_version(&self) -> u64 {
        self.schema_version
    }
}
ref_getters!(FindingAttemptBaselineV1 {
    attempt_id: AttemptId,
    attempt_record_root: Sha256Digest,
    fixed_diff_root: Option<Sha256Digest>,
});
ref_getters!(FindingMutationBasisV1 {
    active_root: Sha256Digest,
    attempt_state_root: Option<Sha256Digest>,
    finding_record_root: Option<Sha256Digest>,
    origin_attempt_baseline: Option<FindingAttemptBaselineV1>,
    plan_ref: PlanRef,
    project_id: ProjectId,
    work_package_spec_ref: WorkPackageSpecRef,
    work_package_spec_state_root: Sha256Digest,
});
impl FindingAttemptBaselineV1 {
    pub fn attempt_state(&self) -> keelume_model::AttemptState {
        self.attempt_state
    }

    pub fn historical_fixed_diff_count(&self) -> u64 {
        self.historical_fixed_diff_count
    }

    pub fn lifecycle_count(&self) -> u64 {
        self.lifecycle_count
    }

    pub fn review_count(&self) -> u64 {
        self.review_count
    }
}
ref_getters!(FindingAttemptReadinessV1 {
    attempt_id: AttemptId,
    project_id: ProjectId,
    plan_ref: PlanRef,
    work_package_spec_ref: WorkPackageSpecRef,
    work_package_spec_readiness_root: Sha256Digest,
    workspace_receipt_root: Sha256Digest,
    fixed_diff_root: Sha256Digest,
    pass_review_root: Sha256Digest,
    accepted_record_root: Sha256Digest,
    readiness_root: Sha256Digest,
});
ref_getters!(FindingHumanConfirmationV1 {
    actor: ActorRef,
    mutation_quote_root: Sha256Digest,
    statement: ValidatedText,
    confirmation_root: Sha256Digest,
});
impl FindingStateV1 {
    pub fn project_id(&self) -> &ProjectId {
        &self.project_id
    }
    pub fn state_root(&self) -> &Sha256Digest {
        &self.state_root
    }
    pub fn record(&self, finding_id: &FindingId) -> Option<&FindingRecordV1> {
        self.records.get(finding_id)
    }
    pub fn records(&self) -> impl Iterator<Item = &FindingRecordV1> {
        self.records.values()
    }
}
ref_getters!(FindingCommandReceiptV1 {
    event_receipt: EventReceipt,
    finding_record_root: Sha256Digest,
    finding_state_root: Sha256Digest,
});
ref_getters!(FindingGateV1 {
    plan_ref: PlanRef, work_package_spec_ref: WorkPackageSpecRef, attempt_id: Option<AttemptId>,
    finding_state_root: Sha256Digest, active_blocker_roots: Vec<Sha256Digest>,
    nonblocking_finding_roots: Vec<Sha256Digest>, continuation: FindingContinuationV1,
    gate_root: Sha256Digest,
});
impl FindingGateV1 {
    pub fn write_lease_allowed(&self) -> bool {
        self.write_lease_allowed
    }
    pub fn checkpoint_allowed(&self) -> bool {
        self.checkpoint_allowed
    }
    pub fn submit_allowed(&self) -> bool {
        self.submit_allowed
    }
    pub fn resume_allowed(&self) -> bool {
        self.resume_allowed
    }
    pub fn scope_expansion_allowed(&self) -> bool {
        self.scope_expansion_allowed
    }
    pub fn required_next_action(&self) -> Option<FindingNextActionV1> {
        self.required_next_action
    }
}
ref_getters!(FindingAcceptedAttemptV1 {
    attempt_id: AttemptId,
    plan_ref: PlanRef,
    readiness_root: Sha256Digest,
    work_package_spec_ref: WorkPackageSpecRef,
});
ref_getters!(FindingEligibilityV1 {
    plan_ref: PlanRef, work_package_id: WorkPackageId, current_work_package_spec_ref: WorkPackageSpecRef,
    historical_accepted_attempts: Vec<FindingAcceptedAttemptV1>,
    current_accepted_attempt: Option<FindingAcceptedAttemptV1>,
    active_work_package_blocker_roots: Vec<Sha256Digest>, active_plan_blocker_roots: Vec<Sha256Digest>,
    eligibility_root: Sha256Digest,
});
impl FindingEligibilityV1 {
    pub fn finding_clear(&self) -> bool {
        self.finding_clear
    }
    pub fn current_revision_accepted(&self) -> bool {
        self.current_revision_accepted
    }
    pub fn release_eligible_under_findings(&self) -> bool {
        self.release_eligible_under_findings
    }
}
ref_getters!(FindingHistoryV1 { records: Vec<FindingRecordV1>, event_digests: Vec<Sha256Digest> });
ref_getters!(FindingActionAuthorizationV1 {
    actor: ActorRef,
    allowed_action: AllowedAction,
    mutation_quote_root: Sha256Digest,
    authorization_root: Sha256Digest,
});
ref_getters!(FindingAttemptAuthorizationV1 {
    base_action: AllowedAction,
    finding_gate_root: Sha256Digest,
    authorization_root: Sha256Digest,
});
