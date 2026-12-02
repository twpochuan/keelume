use crate::review::input::ReviewBasisIntentV1;
use keelume_model::{
    ActorRef, AttemptId, FindingId, FindingSeverity, PlanRef, PlanRevision, ProjectId,
    ReviewVerdict, Sha256Digest, SourceRef, SurveyDraftRevision, ValidatedText, WorkPackageId,
    WorkPackageSpecRef, WorkPackageSpecRevision,
};
use serde::Serialize;

use keelume_engine::{
    EvidenceRecordRequestV1, FindingCorrectiveTargetV1, FindingDispositionDraftV1,
    FindingOriginRoleV1, FindingRecordDraftV1, FindingResolutionProofV1,
    MilestoneVerificationBindingDraftV1, PlanningStateRoot, ReleaseReconcileRequestV1,
    SurveyRevisionRef, WorkPackageSpecRiskDeclarationV1, WorkPackageSpecRiskFlagV1,
};

/// The only commands admitted by the V1 canonical mutation boundary.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CanonicalCommandRouteV1 {
    DraftSurveySave,
    DraftPlanSave,
    PlanFreeze,
    PlanRevise,
    PlanApprove,
    PlanSelect,
    WorkPackageSave,
    WorkPackageFreeze,
    WorkPackageReviewRecord,
    WorkPackageReviewCorrect,
    WorkPackageRevise,
    WorkPackageApprove,
    AttemptStart,
    AttemptCheckpoint,
    AttemptSubmit,
    AttemptReview,
    AttemptResume,
    AttemptAbort,
    AttemptRecover,
    FindingRecord,
    FindingDisposition,
    FindingReopen,
    FindingLinkCorrective,
    FindingResolve,
    EvidenceRecord,
    ReleaseReconcile,
}

impl CanonicalCommandRouteV1 {
    pub const ALL: [Self; 26] = [
        Self::DraftSurveySave,
        Self::DraftPlanSave,
        Self::PlanFreeze,
        Self::PlanRevise,
        Self::PlanApprove,
        Self::PlanSelect,
        Self::WorkPackageSave,
        Self::WorkPackageFreeze,
        Self::WorkPackageReviewRecord,
        Self::WorkPackageReviewCorrect,
        Self::WorkPackageRevise,
        Self::WorkPackageApprove,
        Self::AttemptStart,
        Self::AttemptCheckpoint,
        Self::AttemptSubmit,
        Self::AttemptReview,
        Self::AttemptResume,
        Self::AttemptAbort,
        Self::FindingRecord,
        Self::FindingDisposition,
        Self::FindingReopen,
        Self::FindingLinkCorrective,
        Self::FindingResolve,
        Self::EvidenceRecord,
        Self::ReleaseReconcile,
        Self::AttemptRecover,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DraftSurveySave => "draft_survey_save",
            Self::DraftPlanSave => "draft_plan_save",
            Self::PlanFreeze => "plan_freeze",
            Self::PlanRevise => "plan_revise",
            Self::PlanApprove => "plan_approve",
            Self::PlanSelect => "plan_select",
            Self::WorkPackageSave => "work_package_save",
            Self::WorkPackageFreeze => "work_package_freeze",
            Self::WorkPackageReviewRecord => "work_package_review_record",
            Self::WorkPackageReviewCorrect => "work_package_review_correct",
            Self::WorkPackageRevise => "work_package_revise",
            Self::WorkPackageApprove => "work_package_approve",
            Self::AttemptStart => "attempt_start",
            Self::AttemptCheckpoint => "attempt_checkpoint",
            Self::AttemptSubmit => "attempt_submit",
            Self::AttemptReview => "attempt_review",
            Self::AttemptResume => "attempt_resume",
            Self::AttemptAbort => "attempt_abort",
            Self::AttemptRecover => "attempt_recover",
            Self::FindingRecord => "finding_record",
            Self::FindingDisposition => "finding_disposition",
            Self::FindingReopen => "finding_reopen",
            Self::FindingLinkCorrective => "finding_link_corrective",
            Self::FindingResolve => "finding_resolve",
            Self::EvidenceRecord => "evidence_record",
            Self::ReleaseReconcile => "release_reconcile",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PlanHumanApprovalIntentV1 {
    pub actor: ActorRef,
    pub statement: ValidatedText,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageReviewFindingIntentV1 {
    pub obligation_index: u64,
    pub severity: FindingSeverity,
    pub summary: ValidatedText,
    pub required_risk_flags: Vec<WorkPackageSpecRiskFlagV1>,
}

/// Caller-carried, stable command intent. Derived quotes and authorizations are
/// intentionally absent and are constructed only on the missing-operation path.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CanonicalCommandIntentV1 {
    DraftSurveySave {
        expected_root: PlanningStateRoot,
        confirmation_statement: ValidatedText,
        previous: Option<SurveyRevisionRef>,
        candidate: SurveyDraftRevision,
        markdown_body: String,
    },
    DraftPlanSave {
        #[serde(skip_serializing_if = "Option::is_none")]
        participants: Option<crate::review_source::ParticipantSourceClaimV3>,
        expected_root: PlanningStateRoot,
        confirmation_statement: ValidatedText,
        previous: Option<PlanRef>,
        candidate: PlanRevision,
        markdown_body: String,
    },
    PlanFreeze {
        #[serde(skip_serializing_if = "Option::is_none")]
        participants: Option<crate::review_source::ParticipantSourceClaimV3>,
        expected_root: PlanningStateRoot,
        confirmation_statement: ValidatedText,
        previous: PlanRef,
        candidate: PlanRevision,
        markdown_body: String,
    },
    PlanRevise {
        #[serde(skip_serializing_if = "Option::is_none")]
        participants: Option<crate::review_source::ParticipantSourceClaimV3>,
        expected_root: PlanningStateRoot,
        confirmation_statement: ValidatedText,
        review: ReviewBasisIntentV1,
        candidate: PlanRevision,
        markdown_body: String,
    },
    PlanApprove {
        #[serde(skip_serializing_if = "Option::is_none")]
        participants: Option<crate::review_source::ParticipantSourceClaimV3>,
        expected_root: PlanningStateRoot,
        confirmation_statement: ValidatedText,
        review: ReviewBasisIntentV1,
        candidate: PlanRevision,
        markdown_body: String,
        human_approval: PlanHumanApprovalIntentV1,
    },
    PlanSelect {
        expected_root: PlanningStateRoot,
        confirmation_statement: ValidatedText,
        previous_selection: Option<PlanRef>,
        selected_plan: PlanRef,
    },
    WorkPackageSave {
        #[serde(skip_serializing_if = "Option::is_none")]
        participants: Option<crate::review_source::ParticipantSourceClaimV3>,
        expected_state_root: Sha256Digest,
        confirmation_statement: Option<ValidatedText>,
        plan_ref: PlanRef,
        previous: Option<WorkPackageSpecRef>,
        candidate: WorkPackageSpecRevision,
        risk: WorkPackageSpecRiskDeclarationV1,
        milestone_bindings: Vec<MilestoneVerificationBindingDraftV1>,
        markdown_body: String,
    },
    WorkPackageFreeze {
        #[serde(skip_serializing_if = "Option::is_none")]
        participants: Option<crate::review_source::ParticipantSourceClaimV3>,
        expected_state_root: Sha256Digest,
        confirmation_statement: Option<ValidatedText>,
        previous_draft: WorkPackageSpecRef,
        candidate: WorkPackageSpecRevision,
        risk: WorkPackageSpecRiskDeclarationV1,
        milestone_bindings: Vec<MilestoneVerificationBindingDraftV1>,
        markdown_body: String,
    },
    WorkPackageReviewRecord {
        #[serde(skip_serializing_if = "Option::is_none")]
        review_source: Option<crate::review_source::WorkPackageReviewSourceClaimV3>,
        expected_state_root: Sha256Digest,
        confirmation_statement: Option<ValidatedText>,
        approved_plan_ref: Option<PlanRef>,
        frozen_ref: WorkPackageSpecRef,
        previous_frozen_ref: Option<WorkPackageSpecRef>,
        packet_index: u64,
        findings: Vec<WorkPackageReviewFindingIntentV1>,
    },
    WorkPackageReviewCorrect {
        #[serde(skip_serializing_if = "Option::is_none")]
        review_source: Option<crate::review_source::WorkPackageReviewSourceClaimV3>,
        expected_state_root: Sha256Digest,
        confirmation_statement: Option<ValidatedText>,
        approved_plan_ref: Option<PlanRef>,
        frozen_ref: WorkPackageSpecRef,
        previous_frozen_ref: Option<WorkPackageSpecRef>,
        previous_result_root: Sha256Digest,
        correction_reason: ValidatedText,
        packet_index: u64,
        findings: Vec<WorkPackageReviewFindingIntentV1>,
    },
    WorkPackageRevise {
        #[serde(skip_serializing_if = "Option::is_none")]
        participants: Option<crate::review_source::ParticipantSourceClaimV3>,
        expected_state_root: Sha256Digest,
        confirmation_statement: Option<ValidatedText>,
        previous_frozen: WorkPackageSpecRef,
        candidate: WorkPackageSpecRevision,
        risk: WorkPackageSpecRiskDeclarationV1,
        milestone_bindings: Vec<MilestoneVerificationBindingDraftV1>,
        markdown_body: String,
    },
    WorkPackageApprove {
        #[serde(skip_serializing_if = "Option::is_none")]
        participants: Option<crate::review_source::ParticipantSourceClaimV3>,
        expected_state_root: Sha256Digest,
        confirmation_statement: Option<ValidatedText>,
        frozen_ref: WorkPackageSpecRef,
        candidate: WorkPackageSpecRevision,
        markdown_body: String,
    },
    AttemptStart {
        #[serde(skip_serializing_if = "Option::is_none")]
        continue_from: Option<AttemptId>,
        #[serde(skip_serializing_if = "Option::is_none")]
        source: Option<crate::review_source::AttemptSourceClaimV3>,
        expected_state_root: Sha256Digest,
        attempt_id: AttemptId,
        work_package_id: WorkPackageId,
        codex_task_source: Option<SourceRef>,
        confirmation_statement: ValidatedText,
    },
    AttemptCheckpoint {
        #[serde(skip_serializing_if = "Option::is_none")]
        source: Option<crate::review_source::AttemptSourceClaimV3>,
        expected_state_root: Sha256Digest,
        attempt_id: AttemptId,
        summary: ValidatedText,
    },
    AttemptSubmit {
        #[serde(skip_serializing_if = "Option::is_none")]
        source: Option<crate::review_source::AttemptSourceClaimV3>,
        expected_state_root: Sha256Digest,
        attempt_id: AttemptId,
    },
    AttemptReview {
        #[serde(skip_serializing_if = "Option::is_none")]
        source: Option<crate::review_source::AttemptSourceClaimV3>,
        expected_state_root: Sha256Digest,
        attempt_id: AttemptId,
        fixed_diff_root: Sha256Digest,
        verdict: ReviewVerdict,
        summary: ValidatedText,
    },
    AttemptResume {
        #[serde(skip_serializing_if = "Option::is_none")]
        source: Option<crate::review_source::AttemptSourceClaimV3>,
        expected_state_root: Sha256Digest,
        attempt_id: AttemptId,
    },
    AttemptAbort {
        #[serde(skip_serializing_if = "Option::is_none")]
        source: Option<crate::review_source::AttemptSourceClaimV3>,
        expected_state_root: Sha256Digest,
        attempt_id: AttemptId,
        reason: ValidatedText,
    },
    AttemptRecover {
        #[serde(skip_serializing_if = "Option::is_none")]
        source: Option<crate::review_source::AttemptSourceClaimV3>,
        expected_state_root: Sha256Digest,
        request: keelume_engine::attempt::AttemptRecoveryRequestV1,
    },
    FindingRecord {
        #[serde(skip_serializing_if = "Option::is_none")]
        review_source: Option<crate::review_source::WorkPackageReviewSourceClaimV3>,
        expected_state_root: Sha256Digest,
        confirmation_statement: Option<ValidatedText>,
        draft: FindingRecordDraftV1,
        origin_role: FindingOriginRoleV1,
    },
    FindingDisposition {
        expected_state_root: Sha256Digest,
        confirmation_statement: Option<ValidatedText>,
        finding_id: FindingId,
        decision: FindingDispositionDraftV1,
    },
    FindingReopen {
        expected_state_root: Sha256Digest,
        confirmation_statement: Option<ValidatedText>,
        finding_id: FindingId,
        note: ValidatedText,
    },
    FindingLinkCorrective {
        expected_state_root: Sha256Digest,
        confirmation_statement: Option<ValidatedText>,
        finding_id: FindingId,
        target: FindingCorrectiveTargetV1,
    },
    FindingResolve {
        expected_state_root: Sha256Digest,
        confirmation_statement: Option<ValidatedText>,
        finding_id: FindingId,
        proof: FindingResolutionProofV1,
    },
    EvidenceRecord {
        request: EvidenceRecordRequestV1,
    },
    ReleaseReconcile {
        #[serde(skip_serializing_if = "Option::is_none")]
        review_source: Option<crate::review_source::ReviewSourceClaimV3>,
        request: ReleaseReconcileRequestV1,
    },
}

impl CanonicalCommandIntentV1 {
    pub const fn route(&self) -> CanonicalCommandRouteV1 {
        match self {
            Self::DraftSurveySave { .. } => CanonicalCommandRouteV1::DraftSurveySave,
            Self::DraftPlanSave { .. } => CanonicalCommandRouteV1::DraftPlanSave,
            Self::PlanFreeze { .. } => CanonicalCommandRouteV1::PlanFreeze,
            Self::PlanRevise { .. } => CanonicalCommandRouteV1::PlanRevise,
            Self::PlanApprove { .. } => CanonicalCommandRouteV1::PlanApprove,
            Self::PlanSelect { .. } => CanonicalCommandRouteV1::PlanSelect,
            Self::WorkPackageSave { .. } => CanonicalCommandRouteV1::WorkPackageSave,
            Self::WorkPackageFreeze { .. } => CanonicalCommandRouteV1::WorkPackageFreeze,
            Self::WorkPackageReviewRecord { .. } => {
                CanonicalCommandRouteV1::WorkPackageReviewRecord
            }
            Self::WorkPackageReviewCorrect { .. } => {
                CanonicalCommandRouteV1::WorkPackageReviewCorrect
            }
            Self::WorkPackageRevise { .. } => CanonicalCommandRouteV1::WorkPackageRevise,
            Self::WorkPackageApprove { .. } => CanonicalCommandRouteV1::WorkPackageApprove,
            Self::AttemptStart { .. } => CanonicalCommandRouteV1::AttemptStart,
            Self::AttemptCheckpoint { .. } => CanonicalCommandRouteV1::AttemptCheckpoint,
            Self::AttemptSubmit { .. } => CanonicalCommandRouteV1::AttemptSubmit,
            Self::AttemptReview { .. } => CanonicalCommandRouteV1::AttemptReview,
            Self::AttemptResume { .. } => CanonicalCommandRouteV1::AttemptResume,
            Self::AttemptAbort { .. } => CanonicalCommandRouteV1::AttemptAbort,
            Self::AttemptRecover { .. } => CanonicalCommandRouteV1::AttemptRecover,
            Self::FindingRecord { .. } => CanonicalCommandRouteV1::FindingRecord,
            Self::FindingDisposition { .. } => CanonicalCommandRouteV1::FindingDisposition,
            Self::FindingReopen { .. } => CanonicalCommandRouteV1::FindingReopen,
            Self::FindingLinkCorrective { .. } => CanonicalCommandRouteV1::FindingLinkCorrective,
            Self::FindingResolve { .. } => CanonicalCommandRouteV1::FindingResolve,
            Self::EvidenceRecord { .. } => CanonicalCommandRouteV1::EvidenceRecord,
            Self::ReleaseReconcile { .. } => CanonicalCommandRouteV1::ReleaseReconcile,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CommandExecutionEnvelopeV1 {
    pub schema_version: u64,
    pub project_id: ProjectId,
    pub workspace_binding_digest: Sha256Digest,
    pub operation_id: Sha256Digest,
    pub actor: ActorRef,
    pub route: CanonicalCommandRouteV1,
    pub request_digest: Sha256Digest,
    pub intent: CanonicalCommandIntentV1,
}

// This retained v1 fixture stays byte-for-byte historical. Only this test
// projects the six renamed route labels before checking the current facade.
// Native current-route behavior is witnessed separately by the NG007 families.
#[cfg(test)]
#[test]
fn canonical_routes_match_process_witness() {
    let retained: Vec<(String, String, String)> = serde_json::from_str(include_str!(
        "../../../../tests/v01-harness/tests/canonical-command-routes-v1.json"
    ))
    .unwrap();
    let expected = retained.iter().map(|(route, _, _)| match route.as_str() {
        "task_save" => "work_package_save",
        "task_freeze" => "work_package_freeze",
        "task_review_record" => "work_package_review_record",
        "task_review_correct" => "work_package_review_correct",
        "task_revise" => "work_package_revise",
        "task_approve" => "work_package_approve",
        known @ ("draft_survey_save"
        | "draft_plan_save"
        | "plan_freeze"
        | "plan_revise"
        | "plan_approve"
        | "plan_select"
        | "attempt_start"
        | "attempt_checkpoint"
        | "attempt_submit"
        | "attempt_review"
        | "attempt_resume"
        | "attempt_abort"
        | "finding_record"
        | "finding_disposition"
        | "finding_reopen"
        | "finding_link_corrective"
        | "finding_resolve"
        | "evidence_record"
        | "release_reconcile") => known,
        unknown => panic!("unclassified retained route {unknown}"),
    });
    assert_eq!(
        CanonicalCommandRouteV1::ALL
            .map(CanonicalCommandRouteV1::as_str)
            .as_slice(),
        expected
            .chain(std::iter::once("attempt_recover"))
            .collect::<Vec<_>>()
    );
}
