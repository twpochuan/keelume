//! Deterministic, read-only commitment compilation for Keelume.
//!
//! The engine accepts validated model declarations and an explicit active
//! selection. It never chooses a plan, mutates the store, or treats generated
//! projections as authority.

extern crate self as keelume_engine;

mod error;

pub use error::{EngineError, EngineErrorCode};

pub mod attempt;
pub mod capsule;
pub mod compile;
pub mod evidence;
pub mod finding;
pub mod identity;
pub mod lease;
pub mod materials;
pub mod planning {
    #[path = "coverage/mod.rs"]
    pub mod coverage;
    #[path = "draft/mod.rs"]
    pub mod draft;
}
pub mod plan_transition;
pub mod project_bootstrap;
pub mod projection;
pub mod query;
pub mod release;
pub mod review;
pub mod work_package_spec;

pub use attempt::{
    AttemptBaselineInventoryV1, AttemptCapsuleAuthorizationV1, AttemptCheckpointReceiptV1,
    AttemptCommandEnvelopeV1, AttemptCommandReceiptV1, AttemptCommandV1, AttemptCurrentV1,
    AttemptErrorCodeV1, AttemptErrorV1, AttemptHistoryV1, AttemptLifecycleActionV1,
    AttemptLifecycleReceiptV1, AttemptObjectKeyV1, AttemptReadinessV1, AttemptRecordV1,
    AttemptReviewReceiptV1, AttemptStartConfirmationV1, AttemptStartQuoteV1, AttemptStateV1,
    AttemptStatsV1, AttemptWorksetV1, AttemptWorkspaceReceiptV1, ExecutionCommandIntentV1,
    FixedDiffV1,
};
pub use capsule::{
    AttemptContextV1, CapsuleErrorCodeV1, CapsuleErrorV1, CapsuleFreshnessV1, CapsuleSectionKeyV1,
    CapsuleSectionV1, CapsuleSectionValueV1, CapsuleSectionsV1, CapsuleService,
    ExecutionActorContextV1, ExecutionCapsuleV1, ExecutionObjectKeyV1, ExecutionRoleV1,
    PendingStartCapsuleV1, SectionQueryV1,
};
pub use evidence::{
    EvidenceAttemptCaptureStateV1, EvidenceClassV1, EvidenceCommandEnvelopeV1,
    EvidenceCurrentProjectionV1, EvidenceCurrentRowV1, EvidenceDefinitionAuthorizationV1,
    EvidenceEnvironmentV1, EvidenceErrorCodeV1, EvidenceErrorObjectV1, EvidenceErrorV1,
    EvidenceExternalInputKindV1, EvidenceExternalInputV1, EvidenceHermeticityV1,
    EvidenceHistoryProjectionV1, EvidenceInputDeclarationV1, EvidenceInputEntryV1,
    EvidenceManifestV1, EvidenceObservationInputV1, EvidenceObservationV1,
    EvidencePlanBlockReasonV1, EvidencePrerequisiteEdgeV1, EvidenceQuoteV1,
    EvidenceRecordRequestV1, EvidenceRecordResultV1, EvidenceRecordV1, EvidenceReuseDecisionV1,
    EvidenceReuseReasonV1, EvidenceReuseStatusV1, EvidenceStateV1, EvidenceStatsV1,
    EvidenceToolchainV1, EvidenceVerificationObligationV1, EvidenceVerificationPlanV1,
    EvidenceVerificationStepStateV1, EvidenceVerificationStepV1,
};
pub use finding::{
    FindingAcceptedAttemptV1, FindingActionAuthorizationV1, FindingAttemptAuthorizationV1,
    FindingAttemptBaselineV1, FindingAttemptReadinessV1, FindingCommandEnvelopeV1,
    FindingCommandReceiptV1, FindingCommandV1, FindingContinuationV1, FindingCorrectionModeV1,
    FindingCorrectiveTargetV1, FindingDispositionDraftV1, FindingEligibilityV1, FindingErrorCodeV1,
    FindingErrorV1, FindingGate, FindingGateV1, FindingHistoryV1, FindingHumanConfirmationV1,
    FindingImpactV1, FindingMutationQuoteV1, FindingNextActionV1, FindingObjectKeyV1,
    FindingOriginRoleV1, FindingRecordDraftV1, FindingRecordV1, FindingResolutionProofV1,
    FindingStateV1,
};
pub use lease::{
    ContextPublicationTransitionV1, ExecutionLeaseV1, HookContextReceiptV1, HookContextStateV1,
    HookDecisionStatsV1, HookDecisionV1, HookGuard, HookPathRequestV1, LeaseService,
    RuntimeAttemptLeaseFactsV1, RuntimeContextFactsV1, RuntimeGenerationFactsV1,
};

pub use compile::{
    ActiveSelection, CandidateComparison, ChangeImpact, ClaimKey, ClaimNode, CommitmentGraph,
    CompilationInput, CompilationStats, CompiledProject, Compiler, CurrentCompilation, Engine,
    ImpactStats,
};
pub use plan_transition::{
    EffectiveAcceptedCapabilityV1, EffectiveProofModeV1, EffectiveWorkPackageRowV1,
    EffectiveWorkPackageSpecProofV1, PlanTransitionErrorCodeV1, PlanTransitionErrorV1,
    PlanTransitionFoldV1, PlanTransitionObjectKeyV1, PlanTransitionPendingDecisionReceiptV1,
    PlanTransitionPendingStartV1, PlanTransitionProjectionV1, PlanTransitionService,
    PlanTransitionStatsV1, SelectionHistoryV1, SelectionOccurrenceV1,
};
pub use planning::coverage::{
    ClaimRefV1, CoverageCandidateRefV1, CoverageComparisonStatsV1, CoverageComparisonV1,
    CoverageCompiler, CoverageErrorCodeV1, CoverageErrorV1, CoverageInputV1, CoverageLensV1,
    CoverageNodeKeyV1, CoverageObjectKeyV1, CoverageObligationKeyV1, CoverageObligationV1,
    CoverageProofV1, CoverageStatsV1, DependencyCoverageRowV1, FrontierClassV1, FrontierRowV1,
    GoalContractRowV1, MilestoneCoverageRowV1, MilestoneVerificationDefinitionV1,
    RequirementCoverageRowV1, WorkPackageBasisV1, WorkPackageCoverageRowV1,
};
pub use planning::draft::{
    CandidateRevisionAuthorization, FrozenCandidateAuthorization, HumanConfirmation,
    PlanRevisionRecord, PlanningCommand, PlanningCommandEnvelope, PlanningError, PlanningErrorCode,
    PlanningReceipt, PlanningState, PlanningStateRoot, SupersessionAuthorization,
    SurveyRevisionRecord, SurveyRevisionRef,
};
pub use project_bootstrap::{
    BootstrapInitRequest, ProjectBootstrapErrorCodeV1, ProjectBootstrapErrorV1,
    ProjectBootstrapReceiptV1,
};
pub use projection::{GeneratedProjection, ProjectionKind};
pub use query::{
    ActiveView, ClaimSummary, DeclarationIdentity, DeclarationRef, HistoryEntry, HistoryFilter,
    HistoryView, Query, QueryResult, TraceView, WhyView,
};
pub use release::{
    ReleaseBlockReasonV1, ReleaseCapabilityRowV1, ReleaseCurrentV1, ReleaseErrorCodeV1,
    ReleaseErrorObjectV1, ReleaseErrorV1, ReleaseEvidenceStatusV1, ReleaseHistoryV1,
    ReleaseHumanApprovalV1, ReleaseReconcileReceiptV1, ReleaseReconcileRequestV1, ReleaseRecordV1,
    ReleaseRequirementRowV1, ReleaseReviewConfirmationV1, ReleaseSnapshotV1, ReleaseSourceProofV1,
    ReleaseStateV1, ReleaseStatsV1, ReleaseVerificationRowV1,
};
pub use review::{
    HumanPublicationApprovalV1, ReviewCandidateOriginV1, ReviewCandidateRefV1, ReviewCompiler,
    ReviewCoverageV1, ReviewDeltaV1, ReviewErrorCodeV1, ReviewErrorV1, ReviewEvaluationOutcomeV1,
    ReviewEvaluationV1, ReviewGate, ReviewLensV1, ReviewMissingV1, ReviewObjectKeyV1,
    ReviewObligationRowV1, ReviewPacketObligationV1, ReviewPacketResultDraftV1,
    ReviewPacketResultV1, ReviewPacketV1, ReviewPassedObligationV1, ReviewResultChainV1,
    ReviewRiskClassV1, ReviewSatisfactionModeV1, ReviewSatisfactionV1, ReviewSlotKeyV1,
    ReviewSlotRoleV1, ReviewStatsV1, StructuredReviewFindingDraftV1, StructuredReviewFindingV1,
};
pub use work_package_spec::{
    ApprovedPlanProvenanceV1, DefinitionCoverageRowV1, FrontierWorkPackageRowV1,
    MilestoneVerificationBindingDraftV1, WorkPackageReviewFindingDraftV1,
    WorkPackageReviewFindingV1, WorkPackageSpecCandidateV1, WorkPackageSpecCommandEnvelopeV1,
    WorkPackageSpecCommandReceiptV1, WorkPackageSpecCommandV1, WorkPackageSpecCompiler,
    WorkPackageSpecComponentKeyV1, WorkPackageSpecComponentV1, WorkPackageSpecConfirmationStatusV1,
    WorkPackageSpecDeltaV1, WorkPackageSpecErrorCodeV1, WorkPackageSpecErrorV1,
    WorkPackageSpecFrontierReadinessV1, WorkPackageSpecFrozenOriginV1, WorkPackageSpecGate,
    WorkPackageSpecHumanConfirmationV1, WorkPackageSpecMilestoneBindingV1,
    WorkPackageSpecMutationQuoteV1, WorkPackageSpecObjectKeyV1, WorkPackageSpecReadinessV1,
    WorkPackageSpecReplacementIntentV1, WorkPackageSpecReviewCoverageV1,
    WorkPackageSpecReviewEvaluationV1, WorkPackageSpecReviewObligationKeyV1,
    WorkPackageSpecReviewObligationV1, WorkPackageSpecReviewPacketV1,
    WorkPackageSpecReviewResultDraftV1, WorkPackageSpecReviewResultV1, WorkPackageSpecReviewSlotV1,
    WorkPackageSpecRevisionEdgeV1, WorkPackageSpecRevisionRecordV1, WorkPackageSpecRiskClassV1,
    WorkPackageSpecRiskDeclarationV1, WorkPackageSpecRiskFlagV1, WorkPackageSpecSatisfactionModeV1,
    WorkPackageSpecScopeBaselineV1, WorkPackageSpecScopeDeltaV1, WorkPackageSpecStateV1,
    WorkPackageSpecStatsV1,
};
