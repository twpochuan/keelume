use std::collections::BTreeMap;

use keelume_model::artifact::ArtifactRef;
use keelume_model::event::EventReceipt;
use keelume_model::{
    AcceptanceId, ActorRef, DeclarationState, FindingSeverity, PlanRef, ProjectId,
    RepoRelativePath, SemanticDecisionId, SemanticInteractionId, SemanticPartitionId, Sha256Digest,
    ValidatedText, VerificationId, WorkPackageId, WorkPackageSpecRef, WorkPackageSpecRevision,
};
use serde::Serialize;

use super::WorkPackageSpecErrorV1;

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WorkPackageSpecRevisionEdgeV1 {
    Create,
    ReviseDraft,
    PromoteDraft,
    CorrectFrozen,
    ApproveFrozen,
    AmendApproved,
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkPackageSpecRiskFlagV1 {
    SecurityIntegrity,
    Migration,
    Authority,
    Packaging,
    Runtime,
    FalseGreen,
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkPackageSpecRiskClassV1 {
    Standard,
    VerificationSensitive,
    High,
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkPackageSpecReviewSlotV1 {
    DecompositionPrimary,
    VerificationPrimary,
    AdversarialPrimary,
    AdversarialSecondary,
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkPackageSpecSatisfactionModeV1 {
    Fresh,
    Carried,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageSpecRiskDeclarationV1 {
    pub flags: Vec<WorkPackageSpecRiskFlagV1>,
    pub rationale: ValidatedText,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct MilestoneVerificationBindingDraftV1 {
    pub definition_id: Sha256Digest,
    pub verification_ids: Vec<VerificationId>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageSpecHumanConfirmationV1 {
    pub actor: ActorRef,
    pub mutation_quote_root: Sha256Digest,
    pub statement: ValidatedText,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageSpecReplacementIntentV1 {
    pub previous_frozen_ref: WorkPackageSpecRef,
    pub replacement_semantic_digest: Sha256Digest,
    pub replacement_risk_root: Sha256Digest,
    pub replacement_binding_roots: Vec<Sha256Digest>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WorkPackageSpecScopeBaselineV1 {
    None,
    Approved {
        work_package_spec_ref: WorkPackageSpecRef,
        plan_ref: PlanRef,
        scope_contract_root: Sha256Digest,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WorkPackageSpecConfirmationStatusV1 {
    NotRequired,
    Required,
    Carried { confirmation_root: Sha256Digest },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageSpecScopeDeltaV1 {
    pub(super) baseline: WorkPackageSpecScopeBaselineV1,
    pub(super) candidate_scope_contract_root: Sha256Digest,
    pub(super) goal_changed: bool,
    pub(super) integration_outcome_changed: bool,
    pub(super) added_in_scope: Vec<ValidatedText>,
    pub(super) removed_out_of_scope: Vec<ValidatedText>,
    pub(super) added_allowed_paths: Vec<RepoRelativePath>,
    pub(super) expands_scope: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) workset_policy_delta: Option<WorkPackageSpecWorksetPolicyDeltaV1>,
    pub(super) scope_delta_root: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageSpecWorksetPolicyDeltaV1 {
    pub(super) version: keelume_model::ModelSchemaVersion,
    pub(super) previous: Option<keelume_model::WorksetPolicyV1>,
    pub(super) candidate: Option<keelume_model::WorksetPolicyV1>,
    pub(super) changed: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageSpecMutationQuoteV1 {
    pub(super) actor: ActorRef,
    pub(super) expected_state_root: Sha256Digest,
    pub(super) command_kind: String,
    pub(super) work_package_id: WorkPackageId,
    pub(super) candidate_ref: WorkPackageSpecRef,
    pub(super) scope_delta: WorkPackageSpecScopeDeltaV1,
    pub(super) confirmation_status: WorkPackageSpecConfirmationStatusV1,
    pub(super) mutation_quote_root: Sha256Digest,
    #[serde(skip)]
    pub(super) stats: WorkPackageSpecStatsV1,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WorkPackageSpecCommandV1 {
    SaveDraft {
        plan_ref: PlanRef,
        previous: Option<WorkPackageSpecRef>,
        candidate: WorkPackageSpecRevision,
        risk: WorkPackageSpecRiskDeclarationV1,
        milestone_bindings: Vec<MilestoneVerificationBindingDraftV1>,
        markdown_body: String,
    },
    Freeze {
        previous_draft: WorkPackageSpecRef,
        candidate: WorkPackageSpecRevision,
        risk: WorkPackageSpecRiskDeclarationV1,
        milestone_bindings: Vec<MilestoneVerificationBindingDraftV1>,
        markdown_body: String,
    },
    RecordReviewResult {
        frozen_ref: WorkPackageSpecRef,
        matrix_root: Sha256Digest,
        packet_root: Sha256Digest,
        draft: WorkPackageSpecReviewResultDraftV1,
    },
    CorrectReviewResult {
        frozen_ref: WorkPackageSpecRef,
        matrix_root: Sha256Digest,
        packet_root: Sha256Digest,
        previous_result_root: Sha256Digest,
        correction_reason: ValidatedText,
        draft: WorkPackageSpecReviewResultDraftV1,
    },
    ReviseFrozen {
        previous_frozen: WorkPackageSpecRef,
        candidate: WorkPackageSpecRevision,
        risk: WorkPackageSpecRiskDeclarationV1,
        milestone_bindings: Vec<MilestoneVerificationBindingDraftV1>,
        markdown_body: String,
    },
    Approve {
        frozen_ref: WorkPackageSpecRef,
        candidate: WorkPackageSpecRevision,
        markdown_body: String,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageSpecCommandEnvelopeV1 {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub modern: Option<WorkPackageSpecModernMetadataV3>,
    pub operation_id: Sha256Digest,
    pub actor: ActorRef,
    pub expected_state_root: Sha256Digest,
    pub mutation_quote_root: Sha256Digest,
    pub confirmation: Option<WorkPackageSpecHumanConfirmationV1>,
    pub command: WorkPackageSpecCommandV1,
}

/// Request-local admitted facts. Application seals the complete raw intent
/// before acquiring sources; replay uses the durable basis/source instead.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageSpecModernMetadataV3 {
    pub command_intent_digest: Sha256Digest,
    pub admission: WorkPackageSpecAdmissionV3,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WorkPackageSpecAdmissionV3 {
    Preparation {
        participants: Vec<keelume_model::ParticipantV3>,
    },
    Review {
        source: crate::identity::ReviewIdentityV3,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageReviewFindingDraftV1 {
    pub obligation_key: WorkPackageSpecReviewObligationKeyV1,
    pub obligation_root: Sha256Digest,
    pub severity: FindingSeverity,
    pub summary: ValidatedText,
    pub required_risk_flags: Vec<WorkPackageSpecRiskFlagV1>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageSpecReviewResultDraftV1 {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub review_identity: Option<crate::identity::ReviewIdentityV2>,
    pub passed_obligations: Vec<WorkPackageSpecReviewObligationKeyV1>,
    pub findings: Vec<WorkPackageReviewFindingDraftV1>,
}

#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WorkPackageSpecComponentKeyV1 {
    Outcome,
    Scope,
    Acceptance {
        acceptance_id: AcceptanceId,
    },
    Verification {
        verification_id: VerificationId,
    },
    StopConditions,
    RiskDeclaration,
    MilestoneBinding {
        definition_id: Sha256Digest,
    },
    SemanticApplicability,
    SemanticDecision {
        decision_id: SemanticDecisionId,
    },
    SemanticPartition {
        partition_id: SemanticPartitionId,
    },
    SemanticInteraction {
        interaction_id: SemanticInteractionId,
    },
}

#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WorkPackageSpecReviewObligationKeyV1 {
    ReviewOutcome,
    ReviewScope,
    ReviewAcceptance {
        acceptance_id: AcceptanceId,
    },
    ReviewVerification {
        verification_id: VerificationId,
    },
    ReviewStopConditions,
    ReviewRiskDeclaration,
    ReviewMilestoneBinding {
        definition_id: Sha256Digest,
    },
    ReviewSemanticApplicability,
    ReviewSemanticDecision {
        decision_id: SemanticDecisionId,
    },
    ReviewSemanticPartition {
        partition_id: SemanticPartitionId,
    },
    ReviewSemanticInteraction {
        interaction_id: SemanticInteractionId,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageSpecMilestoneBindingV1 {
    pub(super) definition_id: Sha256Digest,
    pub(super) definition_root: Sha256Digest,
    pub(super) verification_ids: Vec<VerificationId>,
    pub(super) verification_component_roots: Vec<Sha256Digest>,
    pub(super) binding_root: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageSpecRevisionRecordV1 {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) participant_basis: Option<crate::identity::ParticipantBasisV3>,
    pub(super) plan_ref: PlanRef,
    pub(super) work_package_spec_ref: WorkPackageSpecRef,
    pub(super) state: DeclarationState,
    pub(super) artifact_ref: ArtifactRef,
    pub(super) semantic_digest: Sha256Digest,
    pub(super) risk: WorkPackageSpecRiskDeclarationV1,
    pub(super) risk_root: Sha256Digest,
    pub(super) milestone_bindings: Vec<WorkPackageSpecMilestoneBindingV1>,
    pub(super) binding_roots: Vec<Sha256Digest>,
    pub(super) preparer: Option<ActorRef>,
    pub(super) correction_authorization_root: Option<Sha256Digest>,
    pub(super) approval_authorization_root: Option<Sha256Digest>,
    pub(super) event_workspace_binding_digest: Sha256Digest,
    pub(super) previous: Option<WorkPackageSpecRef>,
    pub(super) revision_edge: WorkPackageSpecRevisionEdgeV1,
    pub(super) human_confirmation_root: Option<Sha256Digest>,
    pub(super) record_root: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageRecordRootsRowV1 {
    pub work_package_id: WorkPackageId,
    pub record_roots: Vec<Sha256Digest>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageRevisionRowV1 {
    pub work_package_id: WorkPackageId,
    pub work_package_spec_ref: WorkPackageSpecRef,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackagePlanRevisionRowV1 {
    pub work_package_id: WorkPackageId,
    pub plan_ref: PlanRef,
    pub work_package_spec_ref: WorkPackageSpecRef,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ReviewChainRowV1 {
    pub candidate_root: Sha256Digest,
    pub packet_root: Sha256Digest,
    pub result_root: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WorkPackageSpecStateV1 {
    pub(super) project_id: ProjectId,
    pub(super) records_by_work_package:
        BTreeMap<WorkPackageId, Vec<WorkPackageSpecRevisionRecordV1>>,
    pub(super) latest_revision_by_work_package: BTreeMap<WorkPackageId, WorkPackageSpecRef>,
    pub(super) latest_approved_by_work_package: BTreeMap<WorkPackageId, WorkPackageSpecRef>,
    pub(super) latest_approved_by_work_package_and_plan: Vec<WorkPackagePlanRevisionRowV1>,
    pub(super) review_chains_by_candidate:
        BTreeMap<(Sha256Digest, Sha256Digest), WorkPackageSpecReviewResultV1>,
    pub(super) state_root: Sha256Digest,
    pub(super) stats: WorkPackageSpecStatsV1,
}

impl WorkPackageSpecStateV1 {
    #[allow(clippy::type_complexity)]
    pub(super) fn canonical_rows(
        &self,
    ) -> (
        Vec<WorkPackageRecordRootsRowV1>,
        Vec<WorkPackageRevisionRowV1>,
        Vec<WorkPackageRevisionRowV1>,
        Vec<WorkPackagePlanRevisionRowV1>,
        Vec<ReviewChainRowV1>,
    ) {
        let records_by_work_package = self
            .records_by_work_package
            .iter()
            .map(|(work_package_id, records)| WorkPackageRecordRootsRowV1 {
                work_package_id: work_package_id.clone(),
                record_roots: records
                    .iter()
                    .map(|record| record.record_root.clone())
                    .collect(),
            })
            .collect::<Vec<_>>();
        let latest_revision_by_work_package = self
            .latest_revision_by_work_package
            .iter()
            .map(
                |(work_package_id, work_package_spec_ref)| WorkPackageRevisionRowV1 {
                    work_package_id: work_package_id.clone(),
                    work_package_spec_ref: work_package_spec_ref.clone(),
                },
            )
            .collect::<Vec<_>>();
        let latest_approved_by_work_package = self
            .latest_approved_by_work_package
            .iter()
            .map(
                |(work_package_id, work_package_spec_ref)| WorkPackageRevisionRowV1 {
                    work_package_id: work_package_id.clone(),
                    work_package_spec_ref: work_package_spec_ref.clone(),
                },
            )
            .collect::<Vec<_>>();
        let mut review_chains_by_candidate = self
            .review_chains_by_candidate
            .iter()
            .map(|((candidate_root, packet_root), result)| ReviewChainRowV1 {
                candidate_root: candidate_root.clone(),
                packet_root: packet_root.clone(),
                result_root: result.result_root.clone(),
            })
            .collect::<Vec<_>>();
        review_chains_by_candidate.sort_by_cached_key(|row| {
            keelume_model::canonicalize_json_value_v1(
                &serde_json::to_value(row).expect("validated state row serializes"),
            )
            .expect("validated state row canonicalizes")
        });
        (
            records_by_work_package,
            latest_revision_by_work_package,
            latest_approved_by_work_package,
            self.latest_approved_by_work_package_and_plan.clone(),
            review_chains_by_candidate,
        )
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageSpecCommandReceiptV1 {
    pub(super) event_receipt: EventReceipt,
    pub(super) artifact_ref: Option<ArtifactRef>,
    pub(super) work_package_spec_state_root: Sha256Digest,
    pub(super) work_package_spec_ref: WorkPackageSpecRef,
    #[serde(skip)]
    pub(super) stats: WorkPackageSpecStatsV1,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ApprovedPlanProvenanceV1 {
    pub(super) plan_ref: PlanRef,
    pub(super) artifact_ref: ArtifactRef,
    pub(super) plan_semantic_digest: Sha256Digest,
    pub(super) root: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageSpecFrozenOriginV1 {
    pub(super) plan_provenance: ApprovedPlanProvenanceV1,
    pub(super) work_package_spec_ref: WorkPackageSpecRef,
    pub(super) artifact_ref: ArtifactRef,
    pub(super) work_package_spec_semantic_digest: Sha256Digest,
    pub(super) preparer: ActorRef,
    pub(super) risk: WorkPackageSpecRiskDeclarationV1,
    pub(super) binding_roots: Vec<Sha256Digest>,
    pub(super) event_digest: Sha256Digest,
    pub(super) work_package_spec_state_root: Sha256Digest,
    pub(super) event_workspace_binding_digest: Sha256Digest,
    pub(super) root: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageSpecCandidateV1 {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) participant_basis: Option<crate::identity::ParticipantBasisV3>,
    pub(super) schema_version: u64,
    pub(super) project_id: ProjectId,
    pub(super) work_package_id: WorkPackageId,
    pub(super) work_package_spec_ref: WorkPackageSpecRef,
    pub(super) plan_ref: PlanRef,
    pub(super) plan_semantic_digest: Sha256Digest,
    pub(super) plan_provenance_root: Sha256Digest,
    pub(super) frozen_origin_root: Sha256Digest,
    pub(super) preparer: ActorRef,
    pub(super) work_package_spec_semantic_digest: Sha256Digest,
    pub(super) risk_class: WorkPackageSpecRiskClassV1,
    pub(super) risk_flags: Vec<WorkPackageSpecRiskFlagV1>,
    pub(super) candidate_root: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageSpecComponentV1 {
    pub(super) key: WorkPackageSpecComponentKeyV1,
    pub(super) component_root: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ComponentRootRowV1 {
    pub component_key: WorkPackageSpecComponentKeyV1,
    pub component_root: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageSpecReviewObligationV1 {
    pub(super) key: WorkPackageSpecReviewObligationKeyV1,
    pub(super) component_root: Sha256Digest,
    pub(super) required_slots: Vec<WorkPackageSpecReviewSlotV1>,
    pub(super) obligation_root: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageSpecReviewPacketV1 {
    pub(super) slot: WorkPackageSpecReviewSlotV1,
    pub(super) obligations: Vec<WorkPackageSpecReviewObligationV1>,
    pub(super) packet_root: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageReviewFindingV1 {
    pub(super) candidate_root: Sha256Digest,
    pub(super) review_coverage_root: Sha256Digest,
    pub(super) packet_root: Sha256Digest,
    pub(super) slot: WorkPackageSpecReviewSlotV1,
    pub(super) reviewer: ActorRef,
    pub(super) obligation_key: WorkPackageSpecReviewObligationKeyV1,
    pub(super) obligation_root: Sha256Digest,
    pub(super) severity: FindingSeverity,
    pub(super) summary: ValidatedText,
    pub(super) required_risk_flags: Vec<WorkPackageSpecRiskFlagV1>,
    pub(super) finding_root: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ObligationRootRowV1 {
    pub obligation_key: WorkPackageSpecReviewObligationKeyV1,
    pub obligation_root: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageSpecReviewResultV1 {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) review_source: Option<crate::identity::ReviewIdentityV3>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) review_identity: Option<crate::identity::ReviewIdentityV2>,
    pub(super) candidate_root: Sha256Digest,
    pub(super) review_coverage_root: Sha256Digest,
    pub(super) packet_root: Sha256Digest,
    pub(super) slot: WorkPackageSpecReviewSlotV1,
    pub(super) reviewer: ActorRef,
    pub(super) sequence: u64,
    pub(super) previous_result_root: Option<Sha256Digest>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) correction_reason: Option<ValidatedText>,
    pub(super) passed_obligations: Vec<ObligationRootRowV1>,
    pub(super) findings: Vec<WorkPackageReviewFindingV1>,
    pub(super) result_root: Sha256Digest,
    #[serde(skip)]
    pub(super) event_digest: Option<Sha256Digest>,
}

/// Append-only V1 result chain. External callers cannot construct or mutate it.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageSpecReviewChainV1 {
    pub(super) packet_root: Sha256Digest,
    pub(super) results: Vec<WorkPackageSpecReviewResultV1>,
    pub(super) latest_result_root: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageSpecReviewSatisfactionV1 {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) review_source: Option<crate::identity::ReviewIdentityV3>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) review_identity: Option<crate::identity::ReviewIdentityV2>,
    pub(super) obligation_key: WorkPackageSpecReviewObligationKeyV1,
    pub(super) obligation_root: Sha256Digest,
    pub(super) slot: WorkPackageSpecReviewSlotV1,
    pub(super) reviewer: ActorRef,
    pub(super) source_candidate_root: Sha256Digest,
    pub(super) source_result_root: Sha256Digest,
    pub(super) source_result_event_digest: Sha256Digest,
    pub(super) mode: WorkPackageSpecSatisfactionModeV1,
    pub(super) satisfaction_root: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ComponentChangeRowV1 {
    pub component_key: WorkPackageSpecComponentKeyV1,
    pub old_component_root: Sha256Digest,
    pub new_component_root: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ObligationChangeRowV1 {
    pub obligation_key: WorkPackageSpecReviewObligationKeyV1,
    pub old_obligation_root: Sha256Digest,
    pub new_obligation_root: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ObligationAssignmentRowV1 {
    pub obligation_key: WorkPackageSpecReviewObligationKeyV1,
    pub obligation_root: Sha256Digest,
    pub slot: WorkPackageSpecReviewSlotV1,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageSpecDeltaV1 {
    pub(super) old_candidate_root: Sha256Digest,
    pub(super) new_candidate_root: Sha256Digest,
    pub(super) changed_components: Vec<ComponentChangeRowV1>,
    pub(super) affected_obligations: Vec<ObligationChangeRowV1>,
    pub(super) fresh: Vec<ObligationAssignmentRowV1>,
    pub(super) carried_satisfaction_roots: Vec<Sha256Digest>,
    pub(super) removed_obligations: Vec<ObligationRootRowV1>,
    pub(super) delta_root: Sha256Digest,
}

/// Compiler-produced review authority. External callers cannot construct,
/// mutate, or deserialize it.
///
/// ```compile_fail
/// use keelume_engine::WorkPackageSpecReviewCoverageV1;
/// let _ = WorkPackageSpecReviewCoverageV1 { schema_version: 1 };
/// ```
///
/// ```compile_fail
/// # fn f(mut value: keelume_engine::WorkPackageSpecReviewCoverageV1) {
/// value.review_coverage_root = panic!();
/// # }
/// ```
///
/// ```compile_fail
/// let _: keelume_engine::WorkPackageSpecReviewCoverageV1 = serde_json::from_str("{}").unwrap();
/// ```
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageSpecReviewCoverageV1 {
    pub(super) schema_version: u64,
    pub(super) algorithm: &'static str,
    pub(super) candidate: WorkPackageSpecCandidateV1,
    pub(super) components: Vec<WorkPackageSpecComponentV1>,
    pub(super) obligations: Vec<WorkPackageSpecReviewObligationV1>,
    pub(super) packets: Vec<WorkPackageSpecReviewPacketV1>,
    pub(super) milestone_bindings: Vec<WorkPackageSpecMilestoneBindingV1>,
    pub(super) carried: Vec<WorkPackageSpecReviewSatisfactionV1>,
    pub(super) delta: Option<WorkPackageSpecDeltaV1>,
    pub(super) review_coverage_root: Sha256Digest,
    #[serde(skip)]
    pub(super) stats: WorkPackageSpecStatsV1,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageSpecReviewEvaluationV1 {
    pub(super) candidate_root: Sha256Digest,
    pub(super) review_coverage_root: Sha256Digest,
    pub(super) satisfactions: Vec<WorkPackageSpecReviewSatisfactionV1>,
    pub(super) open_findings: Vec<WorkPackageReviewFindingV1>,
    pub(super) missing: Vec<ObligationAssignmentRowV1>,
    pub(super) ready_for_approval: bool,
    pub(super) evaluation_root: Sha256Digest,
    #[serde(skip)]
    pub(super) stats: WorkPackageSpecStatsV1,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(crate) struct WorkPackageSpecCandidateRevisionAuthorizationV1 {
    pub previous_frozen_ref: WorkPackageSpecRef,
    pub previous_candidate_root: Sha256Digest,
    pub evaluation_root: Sha256Digest,
    pub finding_batch_root: Sha256Digest,
    pub replacement_semantic_digest: Sha256Digest,
    pub replacement_risk_root: Sha256Digest,
    pub replacement_binding_roots: Vec<Sha256Digest>,
    pub current_workspace_binding_digest: Sha256Digest,
    pub authorization_root: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(crate) struct WorkPackageSpecApprovalAuthorizationV1 {
    pub frozen_ref: WorkPackageSpecRef,
    pub frozen_origin_root: Sha256Digest,
    pub candidate_root: Sha256Digest,
    pub review_coverage_root: Sha256Digest,
    pub evaluation_root: Sha256Digest,
    pub satisfaction_roots: Vec<Sha256Digest>,
    pub current_workspace_binding_digest: Sha256Digest,
    pub authorization_root: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageSpecReadinessV1 {
    pub(super) plan_ref: PlanRef,
    pub(super) plan_semantic_digest: Sha256Digest,
    pub(super) plan_provenance_root: Sha256Digest,
    pub(super) work_package_id: WorkPackageId,
    pub(super) work_package_spec_ref: WorkPackageSpecRef,
    pub(super) work_package_spec_semantic_digest: Sha256Digest,
    pub(super) approved_record_root: Sha256Digest,
    pub(super) approval_authorization_root: Sha256Digest,
    pub(super) allowed_paths: Vec<RepoRelativePath>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) workset_policy: Option<keelume_model::WorksetPolicyV1>,
    pub(super) milestone_binding_roots: Vec<Sha256Digest>,
    pub(super) readiness_root: Sha256Digest,
    #[serde(skip)]
    pub(super) stats: WorkPackageSpecStatsV1,
}

/// Current responsibility coverage, separate from immutable approval history.
/// Produced by the WorkPackageSpec owner from the selected Plan and checked bindings.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WorkPackageSpecResponsibilityQualificationV1 {
    LegacyUnclassified,
    MissingWorkPackageSpec,
    Known {
        required_root: Sha256Digest,
        missing_definition_ids: Vec<Sha256Digest>,
        changed_definition_ids: Vec<Sha256Digest>,
    },
}

impl WorkPackageSpecResponsibilityQualificationV1 {
    pub fn is_complete(&self) -> bool {
        matches!(self, Self::Known { missing_definition_ids, changed_definition_ids, .. }
            if missing_definition_ids.is_empty() && changed_definition_ids.is_empty())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct FrontierWorkPackageRowV1 {
    pub work_package_id: WorkPackageId,
    pub work_package_spec_ref: WorkPackageSpecRef,
    pub readiness_root: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct DefinitionCoverageRowV1 {
    pub definition_id: Sha256Digest,
    pub binding_roots: Vec<Sha256Digest>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageSpecFrontierReadinessV1 {
    pub(super) plan_ref: PlanRef,
    pub(super) plan_semantic_digest: Sha256Digest,
    pub(super) plan_provenance_root: Sha256Digest,
    pub(super) current_work_package_specs: Vec<FrontierWorkPackageRowV1>,
    pub(super) covered_definition_bindings: Vec<DefinitionCoverageRowV1>,
    pub(super) frontier_root: Sha256Digest,
    #[serde(skip)]
    pub(super) stats: WorkPackageSpecStatsV1,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub struct WorkPackageSpecStatsV1 {
    pub replayed_events: u64,
    pub revision_records: u64,
    pub operation_lookups: u64,
    pub scope_baseline_lookups: u64,
    pub scope_values_compared: u64,
    pub allowed_paths_compared: u64,
    pub requirement_inspections: u64,
    pub acceptance_visits: u64,
    pub acceptance_reference_visits: u64,
    pub verification_visits: u64,
    pub verification_reference_visits: u64,
    pub binding_visits: u64,
    pub binding_reference_visits: u64,
    pub semantic_decision_visits: u64,
    pub semantic_partition_visits: u64,
    pub semantic_interaction_visits: u64,
    pub semantic_reference_visits: u64,
    pub components_emitted: u64,
    pub obligations_emitted: u64,
    pub packet_assignments_emitted: u64,
    pub result_visits: u64,
    pub satisfaction_visits: u64,
    pub frontier_work_package_visits: u64,
    pub frontier_definition_visits: u64,
    pub frontier_binding_visits: u64,
    pub work_units: u64,
}

impl WorkPackageSpecStatsV1 {
    pub(crate) fn finish(&mut self) -> Result<(), WorkPackageSpecErrorV1> {
        let fields = [
            self.replayed_events,
            self.revision_records,
            self.operation_lookups,
            self.scope_baseline_lookups,
            self.scope_values_compared,
            self.allowed_paths_compared,
            self.requirement_inspections,
            self.acceptance_visits,
            self.acceptance_reference_visits,
            self.verification_visits,
            self.verification_reference_visits,
            self.binding_visits,
            self.binding_reference_visits,
            self.semantic_decision_visits,
            self.semantic_partition_visits,
            self.semantic_interaction_visits,
            self.semantic_reference_visits,
            self.components_emitted,
            self.obligations_emitted,
            self.packet_assignments_emitted,
            self.result_visits,
            self.satisfaction_visits,
            self.frontier_work_package_visits,
            self.frontier_definition_visits,
            self.frontier_binding_visits,
        ];
        self.work_units = fields
            .into_iter()
            .try_fold(0_u64, u64::checked_add)
            .ok_or_else(|| WorkPackageSpecErrorV1::upstream("stats_overflow"))?;
        Ok(())
    }
}

macro_rules! ref_getters {
    ($ty:ty { $($name:ident : $ret:ty),* $(,)? }) => {
        impl $ty { $(pub fn $name(&self) -> &$ret { &self.$name })* }
    };
}

ref_getters!(WorkPackageSpecScopeDeltaV1 {
    baseline: WorkPackageSpecScopeBaselineV1,
    candidate_scope_contract_root: Sha256Digest,
    added_in_scope: Vec<ValidatedText>,
    removed_out_of_scope: Vec<ValidatedText>,
    added_allowed_paths: Vec<RepoRelativePath>,
    scope_delta_root: Sha256Digest,
});
impl WorkPackageSpecScopeDeltaV1 {
    pub fn goal_changed(&self) -> bool {
        self.goal_changed
    }
    pub fn integration_outcome_changed(&self) -> bool {
        self.integration_outcome_changed
    }
    pub fn expands_scope(&self) -> bool {
        self.expands_scope
    }
}
ref_getters!(WorkPackageSpecMutationQuoteV1 {
    actor: ActorRef,
    expected_state_root: Sha256Digest,
    command_kind: String,
    work_package_id: WorkPackageId,
    candidate_ref: WorkPackageSpecRef,
    scope_delta: WorkPackageSpecScopeDeltaV1,
    confirmation_status: WorkPackageSpecConfirmationStatusV1,
    mutation_quote_root: Sha256Digest,
    stats: WorkPackageSpecStatsV1,
});
ref_getters!(WorkPackageSpecRevisionRecordV1 {
    participant_basis: Option<crate::identity::ParticipantBasisV3>,
    plan_ref: PlanRef,
    work_package_spec_ref: WorkPackageSpecRef,
    artifact_ref: ArtifactRef,
    semantic_digest: Sha256Digest,
    risk: WorkPackageSpecRiskDeclarationV1,
    risk_root: Sha256Digest,
    milestone_bindings: Vec<WorkPackageSpecMilestoneBindingV1>,
    binding_roots: Vec<Sha256Digest>,
    preparer: Option<ActorRef>,
    correction_authorization_root: Option<Sha256Digest>,
    approval_authorization_root: Option<Sha256Digest>,
    event_workspace_binding_digest: Sha256Digest,
    previous: Option<WorkPackageSpecRef>,
    human_confirmation_root: Option<Sha256Digest>,
    record_root: Sha256Digest,
});
impl WorkPackageSpecRevisionRecordV1 {
    pub fn state(&self) -> DeclarationState {
        self.state
    }
    pub fn revision_edge(&self) -> WorkPackageSpecRevisionEdgeV1 {
        self.revision_edge
    }
}
impl WorkPackageSpecStateV1 {
    pub fn project_id(&self) -> &ProjectId {
        &self.project_id
    }
    pub fn records(&self, work_package_id: &WorkPackageId) -> &[WorkPackageSpecRevisionRecordV1] {
        self.records_by_work_package
            .get(work_package_id)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }
    pub fn latest(&self, work_package_id: &WorkPackageId) -> Option<&WorkPackageSpecRef> {
        self.latest_revision_by_work_package.get(work_package_id)
    }
    pub fn latest_approved(&self, work_package_id: &WorkPackageId) -> Option<&WorkPackageSpecRef> {
        self.latest_approved_by_work_package.get(work_package_id)
    }
    pub fn state_root(&self) -> &Sha256Digest {
        &self.state_root
    }
    pub fn stats(&self) -> &WorkPackageSpecStatsV1 {
        &self.stats
    }
}
ref_getters!(WorkPackageSpecCommandReceiptV1 {
    event_receipt: EventReceipt,
    artifact_ref: Option<ArtifactRef>,
    work_package_spec_state_root: Sha256Digest,
    work_package_spec_ref: WorkPackageSpecRef,
    stats: WorkPackageSpecStatsV1,
});
ref_getters!(ApprovedPlanProvenanceV1 {
    plan_ref: PlanRef,
    artifact_ref: ArtifactRef,
    plan_semantic_digest: Sha256Digest,
    root: Sha256Digest,
});
ref_getters!(WorkPackageSpecFrozenOriginV1 {
    plan_provenance: ApprovedPlanProvenanceV1,
    work_package_spec_ref: WorkPackageSpecRef,
    artifact_ref: ArtifactRef,
    work_package_spec_semantic_digest: Sha256Digest,
    preparer: ActorRef,
    risk: WorkPackageSpecRiskDeclarationV1,
    binding_roots: Vec<Sha256Digest>,
    event_digest: Sha256Digest,
    work_package_spec_state_root: Sha256Digest,
    event_workspace_binding_digest: Sha256Digest,
    root: Sha256Digest,
});
ref_getters!(WorkPackageSpecCandidateV1 {
    participant_basis: Option<crate::identity::ParticipantBasisV3>,
    project_id: ProjectId,
    work_package_id: WorkPackageId,
    work_package_spec_ref: WorkPackageSpecRef,
    plan_ref: PlanRef,
    plan_semantic_digest: Sha256Digest,
    plan_provenance_root: Sha256Digest,
    frozen_origin_root: Sha256Digest,
    preparer: ActorRef,
    work_package_spec_semantic_digest: Sha256Digest,
    risk_flags: Vec<WorkPackageSpecRiskFlagV1>,
    candidate_root: Sha256Digest,
});
impl WorkPackageSpecCandidateV1 {
    pub fn risk_class(&self) -> WorkPackageSpecRiskClassV1 {
        self.risk_class
    }
}
ref_getters!(WorkPackageSpecMilestoneBindingV1 {
    definition_id: Sha256Digest,
    definition_root: Sha256Digest,
    verification_ids: Vec<VerificationId>,
    verification_component_roots: Vec<Sha256Digest>,
    binding_root: Sha256Digest,
});
ref_getters!(WorkPackageSpecComponentV1 {
    key: WorkPackageSpecComponentKeyV1,
    component_root: Sha256Digest
});
ref_getters!(WorkPackageSpecReviewObligationV1 {
    key: WorkPackageSpecReviewObligationKeyV1,
    component_root: Sha256Digest,
    required_slots: Vec<WorkPackageSpecReviewSlotV1>,
    obligation_root: Sha256Digest,
});
ref_getters!(WorkPackageSpecReviewPacketV1 {
    obligations: Vec<WorkPackageSpecReviewObligationV1>,
    packet_root: Sha256Digest,
});
impl WorkPackageSpecReviewPacketV1 {
    pub fn slot(&self) -> WorkPackageSpecReviewSlotV1 {
        self.slot
    }
}
ref_getters!(WorkPackageReviewFindingV1 {
    candidate_root: Sha256Digest,
    review_coverage_root: Sha256Digest,
    packet_root: Sha256Digest,
    reviewer: ActorRef,
    obligation_key: WorkPackageSpecReviewObligationKeyV1,
    obligation_root: Sha256Digest,
    summary: ValidatedText,
    required_risk_flags: Vec<WorkPackageSpecRiskFlagV1>,
    finding_root: Sha256Digest,
});
impl WorkPackageReviewFindingV1 {
    pub fn slot(&self) -> WorkPackageSpecReviewSlotV1 {
        self.slot
    }
    pub fn severity(&self) -> FindingSeverity {
        self.severity
    }
}
ref_getters!(WorkPackageSpecReviewResultV1 {
    candidate_root: Sha256Digest,
    review_coverage_root: Sha256Digest,
    packet_root: Sha256Digest,
    reviewer: ActorRef,
    previous_result_root: Option<Sha256Digest>,
    correction_reason: Option<ValidatedText>,
    passed_obligations: Vec<ObligationRootRowV1>,
    findings: Vec<WorkPackageReviewFindingV1>,
    result_root: Sha256Digest,
});
ref_getters!(WorkPackageSpecReviewChainV1 {
    packet_root: Sha256Digest,
    results: Vec<WorkPackageSpecReviewResultV1>,
    latest_result_root: Sha256Digest,
});
impl WorkPackageSpecReviewResultV1 {
    pub fn slot(&self) -> WorkPackageSpecReviewSlotV1 {
        self.slot
    }
    pub fn sequence(&self) -> u64 {
        self.sequence
    }
}
ref_getters!(WorkPackageSpecReviewSatisfactionV1 {
    obligation_key: WorkPackageSpecReviewObligationKeyV1,
    obligation_root: Sha256Digest,
    reviewer: ActorRef,
    source_candidate_root: Sha256Digest,
    source_result_root: Sha256Digest,
    source_result_event_digest: Sha256Digest,
    satisfaction_root: Sha256Digest,
});
impl WorkPackageSpecReviewSatisfactionV1 {
    pub fn slot(&self) -> WorkPackageSpecReviewSlotV1 {
        self.slot
    }
    pub fn mode(&self) -> WorkPackageSpecSatisfactionModeV1 {
        self.mode
    }
}
ref_getters!(WorkPackageSpecDeltaV1 {
    old_candidate_root: Sha256Digest,
    new_candidate_root: Sha256Digest,
    changed_components: Vec<ComponentChangeRowV1>,
    affected_obligations: Vec<ObligationChangeRowV1>,
    fresh: Vec<ObligationAssignmentRowV1>,
    carried_satisfaction_roots: Vec<Sha256Digest>,
    removed_obligations: Vec<ObligationRootRowV1>,
    delta_root: Sha256Digest,
});
ref_getters!(WorkPackageSpecReviewCoverageV1 {
    candidate: WorkPackageSpecCandidateV1,
    components: Vec<WorkPackageSpecComponentV1>,
    obligations: Vec<WorkPackageSpecReviewObligationV1>,
    packets: Vec<WorkPackageSpecReviewPacketV1>,
    milestone_bindings: Vec<WorkPackageSpecMilestoneBindingV1>,
    carried: Vec<WorkPackageSpecReviewSatisfactionV1>,
    delta: Option<WorkPackageSpecDeltaV1>,
    review_coverage_root: Sha256Digest,
    stats: WorkPackageSpecStatsV1,
});
impl WorkPackageSpecReviewCoverageV1 {
    pub fn schema_version(&self) -> u64 {
        self.schema_version
    }
    pub fn algorithm(&self) -> &str {
        self.algorithm
    }
}
ref_getters!(WorkPackageSpecReviewEvaluationV1 {
    candidate_root: Sha256Digest,
    review_coverage_root: Sha256Digest,
    satisfactions: Vec<WorkPackageSpecReviewSatisfactionV1>,
    open_findings: Vec<WorkPackageReviewFindingV1>,
    missing: Vec<ObligationAssignmentRowV1>,
    evaluation_root: Sha256Digest,
    stats: WorkPackageSpecStatsV1,
});
impl WorkPackageSpecReviewEvaluationV1 {
    pub fn ready_for_approval(&self) -> bool {
        self.ready_for_approval
    }
}
ref_getters!(WorkPackageSpecReadinessV1 {
    plan_ref: PlanRef,
    plan_semantic_digest: Sha256Digest,
    plan_provenance_root: Sha256Digest,
    work_package_id: WorkPackageId,
    work_package_spec_ref: WorkPackageSpecRef,
    work_package_spec_semantic_digest: Sha256Digest,
    approved_record_root: Sha256Digest,
    approval_authorization_root: Sha256Digest,
    allowed_paths: Vec<RepoRelativePath>,
    workset_policy: Option<keelume_model::WorksetPolicyV1>,
    milestone_binding_roots: Vec<Sha256Digest>,
    readiness_root: Sha256Digest,
    stats: WorkPackageSpecStatsV1,
});
ref_getters!(WorkPackageSpecFrontierReadinessV1 {
    plan_ref: PlanRef,
    plan_semantic_digest: Sha256Digest,
    plan_provenance_root: Sha256Digest,
    current_work_package_specs: Vec<FrontierWorkPackageRowV1>,
    covered_definition_bindings: Vec<DefinitionCoverageRowV1>,
    frontier_root: Sha256Digest,
    stats: WorkPackageSpecStatsV1,
});
/// Historical absence and a modern (possibly empty) dependency set differ.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum VerificationPlanDependencyV1 {
    LegacyAbsent,
    Known(keelume_model::Sha256Digest),
}
