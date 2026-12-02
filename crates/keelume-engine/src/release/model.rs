use keelume_model::{
    AcceptanceId, ActorId, ActorRef, AttemptId, GitCommitId, PlanRef, ProjectId, RequirementId,
    RequirementKind, Sha256Digest, ValidatedText, VerificationId, VerificationTier, WorkPackageId,
    WorkPackageSpecRef,
};
use serde::{Deserialize, Deserializer, Serialize, de::Error as _};

use crate::{EffectiveProofModeV1, EvidenceClassV1};

use super::{ReleaseErrorV1, roots};

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReleaseEvidenceStatusV1 {
    Proven,
    Missing,
    Rejected,
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReleaseBlockReasonV1 {
    CapabilityMissing,
    CapabilityBlocked,
    DependencyNotReady,
    AcceptedIdentityMismatch,
    VerificationEvidenceMissing,
    VerificationEvidenceRejected,
    MissingTestEvidence,
    MissingBehaviorEvidence,
}

impl ReleaseBlockReasonV1 {
    pub(crate) const fn rank(self) -> u8 {
        match self {
            Self::CapabilityMissing => 0,
            Self::CapabilityBlocked => 1,
            Self::DependencyNotReady => 2,
            Self::AcceptedIdentityMismatch => 3,
            Self::VerificationEvidenceMissing => 4,
            Self::VerificationEvidenceRejected => 5,
            Self::MissingTestEvidence => 6,
            Self::MissingBehaviorEvidence => 7,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ReleaseSourceProofV1 {
    pub(super) work_package_id: WorkPackageId,
    pub(super) effective_mode: EffectiveProofModeV1,
    pub(super) work_package_spec_ref: WorkPackageSpecRef,
    pub(super) work_package_spec_semantic_digest: Sha256Digest,
    pub(super) effective_work_package_spec_root: Sha256Digest,
    pub(super) attempt_id: AttemptId,
    pub(super) attempt_readiness_root: Sha256Digest,
    pub(super) accepted_record_root: Sha256Digest,
    pub(super) fixed_diff_root: Sha256Digest,
    pub(super) implementation_commit: GitCommitId,
    pub(super) pass_review_root: Sha256Digest,
    pub(super) source_root: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ReleaseVerificationRowV1 {
    pub(super) work_package_id: WorkPackageId,
    pub(super) verification_id: VerificationId,
    pub(super) acceptance_ids: Vec<AcceptanceId>,
    pub(super) tier: VerificationTier,
    pub(super) obligation_root: Option<Sha256Digest>,
    pub(super) evidence_status: ReleaseEvidenceStatusV1,
    pub(super) evidence_class: Option<EvidenceClassV1>,
    pub(super) evidence_record_root: Option<Sha256Digest>,
    pub(super) evidence_manifest_root: Option<Sha256Digest>,
    pub(super) block_reason: Option<ReleaseBlockReasonV1>,
    pub(super) row_root: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ReleaseCapabilityRowV1 {
    pub(super) work_package_id: WorkPackageId,
    pub(super) effective_row_root: Sha256Digest,
    pub(super) source: Option<ReleaseSourceProofV1>,
    pub(super) verification_rows: Vec<ReleaseVerificationRowV1>,
    pub(super) active_work_package_blocker_roots: Vec<Sha256Digest>,
    pub(super) active_plan_blocker_roots: Vec<Sha256Digest>,
    pub(super) dependency_work_package_ids: Vec<WorkPackageId>,
    pub(super) dependency_ready: bool,
    pub(super) test_evidence_roots: Vec<Sha256Digest>,
    pub(super) behavior_evidence_roots: Vec<Sha256Digest>,
    pub(super) block_reasons: Vec<ReleaseBlockReasonV1>,
    pub(super) release_eligible: bool,
    pub(super) row_root: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ReleaseRequirementRowV1 {
    pub(super) requirement_id: RequirementId,
    pub(super) title: ValidatedText,
    pub(super) kind: RequirementKind,
    pub(super) owner_work_package_id: WorkPackageId,
    pub(super) acceptance_ids: Vec<AcceptanceId>,
    pub(super) verification_ids: Vec<VerificationId>,
    pub(super) source_root: Option<Sha256Digest>,
    pub(super) test_evidence_roots: Vec<Sha256Digest>,
    pub(super) behavior_evidence_roots: Vec<Sha256Digest>,
    pub(super) capability_row_root: Sha256Digest,
    pub(super) block_reasons: Vec<ReleaseBlockReasonV1>,
    pub(super) release_eligible: bool,
    pub(super) row_root: Sha256Digest,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub struct ReleaseStatsV1 {
    pub snapshot_replays: u64,
    pub plan_transition_evaluations: u64,
    pub compiler_loads: u64,
    pub attempt_snapshot_loads: u64,
    pub evidence_loads: u64,
    pub ledger_events_seen: u64,
    pub work_package_rows_visited: u64,
    pub requirements_visited: u64,
    pub verifications_visited: u64,
    pub evidence_records_visited: u64,
    pub evidence_candidates_compared: u64,
    pub release_events_seen: u64,
    pub work_units: u64,
}

impl ReleaseStatsV1 {
    pub(crate) fn increment(value: &mut u64) -> Result<(), ReleaseErrorV1> {
        *value = value
            .checked_add(1)
            .ok_or_else(ReleaseErrorV1::stats_overflow)?;
        Ok(())
    }

    pub(crate) fn add(value: &mut u64, count: usize) -> Result<(), ReleaseErrorV1> {
        let count = u64::try_from(count).map_err(|_| ReleaseErrorV1::stats_overflow())?;
        *value = value
            .checked_add(count)
            .ok_or_else(ReleaseErrorV1::stats_overflow)?;
        Ok(())
    }

    pub(crate) fn finish(&mut self) -> Result<(), ReleaseErrorV1> {
        self.work_units = [
            self.snapshot_replays,
            self.plan_transition_evaluations,
            self.compiler_loads,
            self.attempt_snapshot_loads,
            self.evidence_loads,
            self.ledger_events_seen,
            self.work_package_rows_visited,
            self.requirements_visited,
            self.verifications_visited,
            self.evidence_records_visited,
            self.evidence_candidates_compared,
            self.release_events_seen,
        ]
        .into_iter()
        .try_fold(0_u64, u64::checked_add)
        .ok_or_else(ReleaseErrorV1::stats_overflow)?;
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ReleaseSnapshotV1 {
    pub(super) schema_version: u64,
    pub(super) project_id: ProjectId,
    pub(super) target_plan_ref: PlanRef,
    pub(super) authority_last_sequence: u64,
    pub(super) authority_last_event_digest: Option<Sha256Digest>,
    pub(super) target_active_root: Sha256Digest,
    pub(super) effective_projection_root: Sha256Digest,
    pub(super) evidence_state_root: Sha256Digest,
    pub(super) attempt_state_root: Sha256Digest,
    pub(super) capability_rows: Vec<ReleaseCapabilityRowV1>,
    pub(super) requirement_rows: Vec<ReleaseRequirementRowV1>,
    pub(super) release_basis_root: Sha256Digest,
    pub(super) ready_for_reconciliation: bool,
    pub(super) snapshot_root: Sha256Digest,
    #[serde(skip)]
    pub(super) stats: ReleaseStatsV1,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ReleaseReviewConfirmationV1 {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub review_origin: Option<ReleaseReviewOriginV3>,
    pub schema_version: u64,
    pub actor: ActorRef,
    pub observed_snapshot_root: Sha256Digest,
    pub release_basis_root: Sha256Digest,
    pub statement: ValidatedText,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ReleaseHumanApprovalV1 {
    pub schema_version: u64,
    pub actor: ActorRef,
    pub observed_snapshot_root: Sha256Digest,
    pub release_basis_root: Sha256Digest,
    pub review_confirmation_root: Sha256Digest,
    pub statement: ValidatedText,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ReleaseReconcileRequestV1 {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command_intent_digest: Option<Sha256Digest>,
    pub schema_version: u64,
    pub project_id: ProjectId,
    pub expected_release_state_root: Sha256Digest,
    pub release_basis_root: Sha256Digest,
    pub review: ReleaseReviewConfirmationV1,
    pub human_approval: ReleaseHumanApprovalV1,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ReleaseRecordV1 {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) command_intent_digest: Option<Sha256Digest>,
    pub(super) schema_version: u64,
    pub(super) snapshot: ReleaseSnapshotV1,
    pub(super) request_digest: Sha256Digest,
    pub(super) review: ReleaseReviewConfirmationV1,
    pub(super) review_confirmation_root: Sha256Digest,
    pub(super) human_approval: ReleaseHumanApprovalV1,
    pub(super) human_approval_root: Sha256Digest,
    pub(super) record_root: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ReleaseStateV1 {
    pub(super) schema_version: u64,
    pub(super) project_id: ProjectId,
    pub(super) records: Vec<ReleaseRecordV1>,
    pub(super) record_roots: Vec<Sha256Digest>,
    pub(super) state_root: Sha256Digest,
    #[serde(skip)]
    pub(super) stats: ReleaseStatsV1,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ReleaseHistoryV1 {
    pub(super) schema_version: u64,
    pub(super) project_id: ProjectId,
    pub(super) records: Vec<ReleaseRecordV1>,
    pub(super) record_roots: Vec<Sha256Digest>,
    pub(super) history_root: Sha256Digest,
    #[serde(skip)]
    pub(super) stats: ReleaseStatsV1,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ReleaseCurrentV1 {
    pub(super) schema_version: u64,
    pub(super) project_id: ProjectId,
    pub(super) latest_record: Option<ReleaseRecordV1>,
    pub(super) current_snapshot: ReleaseSnapshotV1,
    pub(super) semantic_current: bool,
    pub(super) current_root: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ReleaseReconcileReceiptV1 {
    pub(super) schema_version: u64,
    pub(super) project_id: ProjectId,
    pub(super) target_plan_ref: PlanRef,
    pub(super) event_sequence: u64,
    pub(super) event_digest: Sha256Digest,
    pub(super) snapshot_root: Sha256Digest,
    pub(super) release_basis_root: Sha256Digest,
    pub(super) review_confirmation_root: Sha256Digest,
    pub(super) human_approval_root: Sha256Digest,
    pub(super) record_root: Sha256Digest,
    pub(super) request_digest: Sha256Digest,
    pub(super) resulting_state_root: Sha256Digest,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawActor {
    session_id: String,
    #[serde(deserialize_with = "required_option")]
    agent_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawReview {
    #[serde(default, deserialize_with = "present_origin")]
    review_origin: Option<ReleaseReviewOriginV3>,
    schema_version: u64,
    actor: RawActor,
    observed_snapshot_root: String,
    release_basis_root: String,
    statement: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawHuman {
    schema_version: u64,
    actor: RawActor,
    observed_snapshot_root: String,
    release_basis_root: String,
    review_confirmation_root: String,
    statement: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRequest {
    schema_version: u64,
    project_id: String,
    expected_release_state_root: String,
    release_basis_root: String,
    review: ReleaseReviewConfirmationV1,
    human_approval: ReleaseHumanApprovalV1,
}

impl<'de> Deserialize<'de> for ReleaseReviewConfirmationV1 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = RawReview::deserialize(deserializer)?;
        if !matches!(raw.schema_version, 1 | 3)
            || (raw.schema_version == 1 && raw.review_origin.is_some())
        {
            return Err(D::Error::custom("invalid release review version/origin"));
        }
        Ok(Self {
            review_origin: raw.review_origin,
            schema_version: raw.schema_version,
            actor: actor(raw.actor).map_err(D::Error::custom)?,
            observed_snapshot_root: Sha256Digest::new(raw.observed_snapshot_root)
                .map_err(D::Error::custom)?,
            release_basis_root: Sha256Digest::new(raw.release_basis_root)
                .map_err(D::Error::custom)?,
            statement: ValidatedText::new(raw.statement).map_err(D::Error::custom)?,
        })
    }
}

impl<'de> Deserialize<'de> for ReleaseHumanApprovalV1 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = RawHuman::deserialize(deserializer)?;
        if raw.schema_version != 1 {
            return Err(D::Error::custom(
                "release human approval schema_version must be 1",
            ));
        }
        Ok(Self {
            schema_version: raw.schema_version,
            actor: actor(raw.actor).map_err(D::Error::custom)?,
            observed_snapshot_root: Sha256Digest::new(raw.observed_snapshot_root)
                .map_err(D::Error::custom)?,
            release_basis_root: Sha256Digest::new(raw.release_basis_root)
                .map_err(D::Error::custom)?,
            review_confirmation_root: Sha256Digest::new(raw.review_confirmation_root)
                .map_err(D::Error::custom)?,
            statement: ValidatedText::new(raw.statement).map_err(D::Error::custom)?,
        })
    }
}

impl<'de> Deserialize<'de> for ReleaseReconcileRequestV1 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = RawRequest::deserialize(deserializer)?;
        if !matches!(raw.schema_version, 1 | 3) || raw.review.schema_version != raw.schema_version {
            return Err(D::Error::custom("invalid release request/review version"));
        }
        Ok(Self {
            command_intent_digest: None,
            schema_version: raw.schema_version,
            project_id: ProjectId::new(raw.project_id).map_err(D::Error::custom)?,
            expected_release_state_root: Sha256Digest::new(raw.expected_release_state_root)
                .map_err(D::Error::custom)?,
            release_basis_root: Sha256Digest::new(raw.release_basis_root)
                .map_err(D::Error::custom)?,
            review: raw.review,
            human_approval: raw.human_approval,
        })
    }
}

fn actor(raw: RawActor) -> Result<ActorRef, keelume_model::ModelError> {
    Ok(ActorRef {
        session_id: ActorId::new(raw.session_id)?,
        agent_id: raw.agent_id.map(ActorId::new).transpose()?,
    })
}

/// Durable source observations, not live authentication or human approval.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ReleaseReviewOriginV3 {
    pub schema_version: u64,
    pub identity: crate::identity::ReviewIdentityV3,
    pub participants: crate::identity::ParticipantBasisV3,
}

impl<'de> Deserialize<'de> for ReleaseReviewOriginV3 {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Raw {
            schema_version: u64,
            identity: serde_json::Value,
            participants: serde_json::Value,
        }
        let raw = Raw::deserialize(d)?;
        if raw.schema_version != 3 {
            return Err(D::Error::custom("release origin version"));
        }
        Ok(Self {
            schema_version: 3,
            identity: crate::identity::ReviewIdentityV3::from_json(raw.identity)
                .map_err(D::Error::custom)?,
            participants: crate::identity::ParticipantBasisV3::from_json(raw.participants)
                .map_err(D::Error::custom)?,
        })
    }
}

fn present_origin<'de, D: Deserializer<'de>>(
    d: D,
) -> Result<Option<ReleaseReviewOriginV3>, D::Error> {
    ReleaseReviewOriginV3::deserialize(d).map(Some)
}

fn required_option<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer)
}

macro_rules! ref_getters {
    ($type:ty { $($name:ident : $return:ty),* $(,)? }) => {
        impl $type { $(pub fn $name(&self) -> &$return { &self.$name })* }
    };
}

ref_getters!(ReleaseSourceProofV1 {
    work_package_id: WorkPackageId,
    work_package_spec_ref: WorkPackageSpecRef,
    work_package_spec_semantic_digest: Sha256Digest,
    effective_work_package_spec_root: Sha256Digest,
    attempt_id: AttemptId,
    attempt_readiness_root: Sha256Digest,
    accepted_record_root: Sha256Digest,
    fixed_diff_root: Sha256Digest,
    implementation_commit: GitCommitId,
    pass_review_root: Sha256Digest,
    source_root: Sha256Digest
});
impl ReleaseSourceProofV1 {
    pub fn effective_mode(&self) -> EffectiveProofModeV1 {
        self.effective_mode
    }
}
ref_getters!(ReleaseVerificationRowV1 { work_package_id: WorkPackageId, verification_id: VerificationId, acceptance_ids: Vec<AcceptanceId>, obligation_root: Option<Sha256Digest>, evidence_record_root: Option<Sha256Digest>, evidence_manifest_root: Option<Sha256Digest>, block_reason: Option<ReleaseBlockReasonV1>, row_root: Sha256Digest });
impl ReleaseVerificationRowV1 {
    pub fn tier(&self) -> VerificationTier {
        self.tier
    }
    pub fn evidence_status(&self) -> ReleaseEvidenceStatusV1 {
        self.evidence_status
    }
    pub fn evidence_class(&self) -> Option<EvidenceClassV1> {
        self.evidence_class
    }
}
ref_getters!(ReleaseCapabilityRowV1 { work_package_id: WorkPackageId, effective_row_root: Sha256Digest, source: Option<ReleaseSourceProofV1>, verification_rows: Vec<ReleaseVerificationRowV1>, active_work_package_blocker_roots: Vec<Sha256Digest>, active_plan_blocker_roots: Vec<Sha256Digest>, dependency_work_package_ids: Vec<WorkPackageId>, test_evidence_roots: Vec<Sha256Digest>, behavior_evidence_roots: Vec<Sha256Digest>, block_reasons: Vec<ReleaseBlockReasonV1>, row_root: Sha256Digest });
impl ReleaseCapabilityRowV1 {
    pub fn dependency_ready(&self) -> bool {
        self.dependency_ready
    }
    pub fn release_eligible(&self) -> bool {
        self.release_eligible
    }
}
ref_getters!(ReleaseRequirementRowV1 { requirement_id: RequirementId, title: ValidatedText, owner_work_package_id: WorkPackageId, acceptance_ids: Vec<AcceptanceId>, verification_ids: Vec<VerificationId>, source_root: Option<Sha256Digest>, test_evidence_roots: Vec<Sha256Digest>, behavior_evidence_roots: Vec<Sha256Digest>, capability_row_root: Sha256Digest, block_reasons: Vec<ReleaseBlockReasonV1>, row_root: Sha256Digest });
impl ReleaseRequirementRowV1 {
    pub fn kind(&self) -> RequirementKind {
        self.kind
    }
    pub fn release_eligible(&self) -> bool {
        self.release_eligible
    }
}
ref_getters!(ReleaseSnapshotV1 { project_id: ProjectId, target_plan_ref: PlanRef, authority_last_sequence: u64, authority_last_event_digest: Option<Sha256Digest>, target_active_root: Sha256Digest, effective_projection_root: Sha256Digest, evidence_state_root: Sha256Digest, attempt_state_root: Sha256Digest, capability_rows: Vec<ReleaseCapabilityRowV1>, requirement_rows: Vec<ReleaseRequirementRowV1>, release_basis_root: Sha256Digest, snapshot_root: Sha256Digest, stats: ReleaseStatsV1 });
impl ReleaseSnapshotV1 {
    pub fn schema_version(&self) -> u64 {
        self.schema_version
    }
    pub fn ready_for_reconciliation(&self) -> bool {
        self.ready_for_reconciliation
    }
    pub fn to_canonical_json_v1(&self) -> Result<Vec<u8>, ReleaseErrorV1> {
        roots::canonical(self)
    }
}
ref_getters!(ReleaseRecordV1 {
    command_intent_digest: Option<Sha256Digest>,
    snapshot: ReleaseSnapshotV1,
    request_digest: Sha256Digest,
    review: ReleaseReviewConfirmationV1,
    review_confirmation_root: Sha256Digest,
    human_approval: ReleaseHumanApprovalV1,
    human_approval_root: Sha256Digest,
    record_root: Sha256Digest
});
ref_getters!(ReleaseStateV1 { project_id: ProjectId, records: Vec<ReleaseRecordV1>, record_roots: Vec<Sha256Digest>, state_root: Sha256Digest, stats: ReleaseStatsV1 });
ref_getters!(ReleaseHistoryV1 { project_id: ProjectId, records: Vec<ReleaseRecordV1>, record_roots: Vec<Sha256Digest>, history_root: Sha256Digest, stats: ReleaseStatsV1 });
ref_getters!(ReleaseCurrentV1 { project_id: ProjectId, latest_record: Option<ReleaseRecordV1>, current_snapshot: ReleaseSnapshotV1, current_root: Sha256Digest });
impl ReleaseRecordV1 {
    pub fn schema_version(&self) -> u64 {
        self.schema_version
    }
    pub fn to_canonical_json_v1(&self) -> Result<Vec<u8>, ReleaseErrorV1> {
        roots::canonical(self)
    }
}
impl ReleaseStateV1 {
    pub fn schema_version(&self) -> u64 {
        self.schema_version
    }
    pub fn to_canonical_json_v1(&self) -> Result<Vec<u8>, ReleaseErrorV1> {
        roots::canonical(self)
    }
}
impl ReleaseHistoryV1 {
    pub fn schema_version(&self) -> u64 {
        self.schema_version
    }
    pub fn to_canonical_json_v1(&self) -> Result<Vec<u8>, ReleaseErrorV1> {
        roots::canonical(self)
    }
}
impl ReleaseCurrentV1 {
    pub fn schema_version(&self) -> u64 {
        self.schema_version
    }
    pub fn semantic_current(&self) -> bool {
        self.semantic_current
    }
    pub fn to_canonical_json_v1(&self) -> Result<Vec<u8>, ReleaseErrorV1> {
        roots::canonical(self)
    }
}
ref_getters!(ReleaseReconcileReceiptV1 {
    project_id: ProjectId,
    target_plan_ref: PlanRef,
    event_digest: Sha256Digest,
    snapshot_root: Sha256Digest,
    release_basis_root: Sha256Digest,
    review_confirmation_root: Sha256Digest,
    human_approval_root: Sha256Digest,
    record_root: Sha256Digest,
    request_digest: Sha256Digest,
    resulting_state_root: Sha256Digest
});
impl ReleaseReconcileReceiptV1 {
    pub fn schema_version(&self) -> u64 {
        self.schema_version
    }
    pub fn event_sequence(&self) -> u64 {
        self.event_sequence
    }
    pub fn to_canonical_json_v1(&self) -> Result<Vec<u8>, ReleaseErrorV1> {
        roots::canonical(self)
    }
}

impl ReleaseReviewConfirmationV1 {
    pub fn root(&self) -> Result<Sha256Digest, ReleaseErrorV1> {
        roots::review(self)
    }
}
impl ReleaseHumanApprovalV1 {
    pub fn root(&self) -> Result<Sha256Digest, ReleaseErrorV1> {
        roots::human(self)
    }
}
impl ReleaseReconcileRequestV1 {
    pub fn root(&self) -> Result<Sha256Digest, ReleaseErrorV1> {
        roots::request(self)
    }
}
