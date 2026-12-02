use keelume_model::{
    AttemptId, PlanRef, ProjectId, Sha256Digest, WorkPackageId, WorkPackageSpecRef,
};
use serde::Serialize;

use crate::{ChangeImpact, PendingStartCapsuleV1};

use super::{PlanTransitionErrorV1, roots};

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EffectiveProofModeV1 {
    Direct,
    Carried,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SelectionOccurrenceV1 {
    pub(crate) sequence: u64,
    pub(crate) previous_selection: Option<PlanRef>,
    pub(crate) selected_plan: PlanRef,
    pub(crate) event_digest: Sha256Digest,
    pub(crate) occurrence_root: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SelectionHistoryV1 {
    pub(crate) schema_version: u64,
    pub(crate) project_id: ProjectId,
    pub(crate) occurrences: Vec<SelectionOccurrenceV1>,
    pub(crate) latest_sequence: Option<u64>,
    pub(crate) current_target: Option<PlanRef>,
    pub(crate) history_root: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct EffectiveWorkPackageSpecProofV1 {
    pub(crate) mode: EffectiveProofModeV1,
    pub(crate) work_package_id: WorkPackageId,
    pub(crate) target_plan_ref: PlanRef,
    pub(crate) source_plan_ref: PlanRef,
    pub(crate) source_selection_sequence: u64,
    pub(crate) source_event_sequence: u64,
    pub(crate) carried_selection_sequences: Vec<u64>,
    pub(crate) provenance_plan_refs: Vec<PlanRef>,
    pub(crate) work_package_spec_ref: WorkPackageSpecRef,
    pub(crate) work_package_spec_semantic_digest: Sha256Digest,
    pub(crate) approved_record_root: Sha256Digest,
    pub(crate) approval_authorization_root: Sha256Digest,
    pub(crate) readiness_root: Sha256Digest,
    pub(crate) effective_work_package_spec_root: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct EffectiveAcceptedCapabilityV1 {
    pub(crate) mode: EffectiveProofModeV1,
    pub(crate) target_plan_ref: PlanRef,
    pub(crate) source_plan_ref: PlanRef,
    pub(crate) source_event_sequence: u64,
    pub(crate) carried_selection_sequences: Vec<u64>,
    pub(crate) attempt_id: AttemptId,
    pub(crate) work_package_spec_ref: WorkPackageSpecRef,
    pub(crate) attempt_readiness_root: Sha256Digest,
    pub(crate) accepted_record_root: Sha256Digest,
    pub(crate) effective_work_package_spec_root: Sha256Digest,
    pub(crate) effective_accepted_root: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PlanTransitionFoldV1 {
    pub(crate) selection_sequence: u64,
    pub(crate) selection_occurrence_root: Sha256Digest,
    pub(crate) source_plan_ref: Option<PlanRef>,
    pub(crate) target_plan_ref: PlanRef,
    pub(crate) source_active_root: Sha256Digest,
    pub(crate) source_effective_root: Sha256Digest,
    pub(crate) target_candidate_active_root: Sha256Digest,
    pub(crate) change_impact_root: Sha256Digest,
    pub(crate) direct_work_package_ids: Vec<WorkPackageId>,
    pub(crate) carried_work_package_ids: Vec<WorkPackageId>,
    pub(crate) invalidated_work_package_ids: Vec<WorkPackageId>,
    pub(crate) fold_root: Sha256Digest,
    #[serde(skip)]
    pub(crate) impact: Option<ChangeImpact>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct EffectiveWorkPackageRowV1 {
    pub(crate) work_package_id: WorkPackageId,
    pub(crate) work_package_spec: Option<EffectiveWorkPackageSpecProofV1>,
    pub(crate) accepted: Option<EffectiveAcceptedCapabilityV1>,
    /// Absence is reserved for the original V1 root/serialization contract.
    /// Every current evaluation supplies an explicit owner qualification.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) responsibility_qualification:
        Option<crate::work_package_spec::WorkPackageSpecResponsibilityQualificationV1>,
    pub(crate) active_work_package_blocker_roots: Vec<Sha256Digest>,
    pub(crate) active_plan_blocker_roots: Vec<Sha256Digest>,
    pub(crate) dependency_work_package_ids: Vec<WorkPackageId>,
    pub(crate) dependency_ready: bool,
    pub(crate) accepted_usable: bool,
    pub(crate) start_eligible: bool,
    pub(crate) row_root: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PlanTransitionProjectionV1 {
    pub(crate) schema_version: u64,
    pub(crate) project_id: ProjectId,
    pub(crate) target_plan_ref: PlanRef,
    pub(crate) target_active_root: Sha256Digest,
    pub(crate) selection_history: SelectionHistoryV1,
    pub(crate) snapshot_last_sequence: u64,
    pub(crate) snapshot_last_event_digest: Option<Sha256Digest>,
    pub(crate) latest_selection_sequence: u64,
    pub(crate) latest_selection_event_digest: Sha256Digest,
    pub(crate) folds: Vec<PlanTransitionFoldV1>,
    pub(crate) head_overlay_root: Sha256Digest,
    pub(crate) work_package_spec_state_root: Sha256Digest,
    pub(crate) attempt_state_root: Sha256Digest,
    pub(crate) finding_state_root: Sha256Digest,
    pub(crate) active_plan_blocker_roots: Vec<Sha256Digest>,
    pub(crate) rows: Vec<EffectiveWorkPackageRowV1>,
    pub(crate) projection_root: Sha256Digest,
    #[serde(skip)]
    pub(crate) stats: PlanTransitionStatsV1,
}

/// Current read observation projected only after the complete transition fold.
/// Historical folds/impacts are intentionally absent; proof-carried provenance
/// is retained without a cap. Stored roots identify the original observation,
/// not a new canonical receipt or public mutation capability.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PlanTransitionCurrentV1 {
    pub(super) project_id: ProjectId,
    pub(super) target_plan_ref: PlanRef,
    pub(super) target_active_root: Sha256Digest,
    pub(super) history_root: Sha256Digest,
    pub(super) snapshot_last_sequence: u64,
    pub(super) snapshot_last_event_digest: Option<Sha256Digest>,
    pub(super) latest_selection_sequence: u64,
    pub(super) latest_selection_event_digest: Sha256Digest,
    pub(super) head_overlay_root: Sha256Digest,
    pub(super) work_package_spec_state_root: Sha256Digest,
    pub(super) attempt_state_root: Sha256Digest,
    pub(super) finding_state_root: Sha256Digest,
    pub(super) active_plan_blocker_roots: Vec<Sha256Digest>,
    pub(super) rows: Vec<EffectiveWorkPackageRowV1>,
    pub(super) projection_root: Sha256Digest,
    pub(super) stats: PlanTransitionStatsV1,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PlanTransitionPendingDecisionReceiptV1 {
    pub(crate) schema_version: u64,
    pub(crate) target_plan_ref: PlanRef,
    pub(crate) work_package_spec_ref: WorkPackageSpecRef,
    pub(crate) effective_projection_root: Sha256Digest,
    pub(crate) effective_row_root: Sha256Digest,
    pub(crate) attempt_quote_root: Sha256Digest,
    pub(crate) execution_capsule_digest: Sha256Digest,
    pub(crate) capsule_authorization_root: Sha256Digest,
    pub(crate) finding_pending_authorization_root: Option<Sha256Digest>,
    pub(crate) decision_receipt_root: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PlanTransitionPendingStartV1 {
    pub(crate) pending: PendingStartCapsuleV1,
    pub(crate) receipt: PlanTransitionPendingDecisionReceiptV1,
    pub(crate) finding_pending_authorization_root: Option<Sha256Digest>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub struct PlanTransitionStatsV1 {
    pub snapshot_replays: u64,
    pub planning_producer_loads: u64,
    pub compiler_producer_loads: u64,
    pub work_package_spec_producer_loads: u64,
    pub attempt_producer_loads: u64,
    pub finding_producer_loads: u64,
    pub ledger_events_seen: u64,
    pub selection_events: u64,
    pub work_package_spec_events: u64,
    pub accepted_attempt_events: u64,
    pub selection_folds: u64,
    pub compilation_runs: u64,
    pub impact_comparisons: u64,
    pub impact_claims_visited: u64,
    pub carry_candidates_visited: u64,
    pub direct_work_package_overlays: u64,
    pub head_work_package_overlays: u64,
    pub work_package_rows_emitted: u64,
    pub dependency_edges_visited: u64,
    pub finding_records: u64,
    pub blocker_index_entries: u64,
    pub blocker_lookups: u64,
    pub capsule_preparations: u64,
    pub work_units: u64,
}

impl PlanTransitionStatsV1 {
    pub(crate) fn increment(value: &mut u64) -> Result<(), PlanTransitionErrorV1> {
        *value = value.checked_add(1).ok_or_else(|| {
            PlanTransitionErrorV1::new(super::PlanTransitionErrorCodeV1::StatsOverflow, None)
        })?;
        Ok(())
    }

    pub(crate) fn finish(&mut self) -> Result<(), PlanTransitionErrorV1> {
        self.work_units = [
            self.snapshot_replays,
            self.planning_producer_loads,
            self.compiler_producer_loads,
            self.work_package_spec_producer_loads,
            self.attempt_producer_loads,
            self.finding_producer_loads,
            self.ledger_events_seen,
            self.selection_events,
            self.work_package_spec_events,
            self.accepted_attempt_events,
            self.selection_folds,
            self.compilation_runs,
            self.impact_comparisons,
            self.impact_claims_visited,
            self.carry_candidates_visited,
            self.direct_work_package_overlays,
            self.head_work_package_overlays,
            self.work_package_rows_emitted,
            self.dependency_edges_visited,
            self.finding_records,
            self.blocker_index_entries,
            self.blocker_lookups,
            self.capsule_preparations,
        ]
        .into_iter()
        .try_fold(0_u64, u64::checked_add)
        .ok_or_else(|| {
            PlanTransitionErrorV1::new(super::PlanTransitionErrorCodeV1::StatsOverflow, None)
        })?;
        Ok(())
    }
}

macro_rules! getters {
    ($kind:ty { $($field:ident : $return:ty),+ $(,)? }) => {
        impl $kind { $(pub fn $field(&self) -> &$return { &self.$field })+ }
    };
}

getters!(SelectionOccurrenceV1 { sequence: u64, previous_selection: Option<PlanRef>, selected_plan: PlanRef, event_digest: Sha256Digest, occurrence_root: Sha256Digest });
getters!(SelectionHistoryV1 { project_id: ProjectId, occurrences: Vec<SelectionOccurrenceV1>, latest_sequence: Option<u64>, current_target: Option<PlanRef>, history_root: Sha256Digest });
getters!(EffectiveWorkPackageSpecProofV1 { work_package_id: WorkPackageId, target_plan_ref: PlanRef, source_plan_ref: PlanRef, source_selection_sequence: u64, source_event_sequence: u64, carried_selection_sequences: Vec<u64>, provenance_plan_refs: Vec<PlanRef>, work_package_spec_ref: WorkPackageSpecRef, work_package_spec_semantic_digest: Sha256Digest, approved_record_root: Sha256Digest, approval_authorization_root: Sha256Digest, readiness_root: Sha256Digest, effective_work_package_spec_root: Sha256Digest });
getters!(EffectiveAcceptedCapabilityV1 { target_plan_ref: PlanRef, source_plan_ref: PlanRef, source_event_sequence: u64, carried_selection_sequences: Vec<u64>, attempt_id: AttemptId, work_package_spec_ref: WorkPackageSpecRef, attempt_readiness_root: Sha256Digest, accepted_record_root: Sha256Digest, effective_work_package_spec_root: Sha256Digest, effective_accepted_root: Sha256Digest });
getters!(PlanTransitionFoldV1 { selection_sequence: u64, selection_occurrence_root: Sha256Digest, source_plan_ref: Option<PlanRef>, target_plan_ref: PlanRef, source_active_root: Sha256Digest, source_effective_root: Sha256Digest, target_candidate_active_root: Sha256Digest, change_impact_root: Sha256Digest, direct_work_package_ids: Vec<WorkPackageId>, carried_work_package_ids: Vec<WorkPackageId>, invalidated_work_package_ids: Vec<WorkPackageId>, fold_root: Sha256Digest });
getters!(EffectiveWorkPackageRowV1 { work_package_id: WorkPackageId, work_package_spec: Option<EffectiveWorkPackageSpecProofV1>, accepted: Option<EffectiveAcceptedCapabilityV1>, active_work_package_blocker_roots: Vec<Sha256Digest>, active_plan_blocker_roots: Vec<Sha256Digest>, dependency_work_package_ids: Vec<WorkPackageId>, row_root: Sha256Digest });
getters!(PlanTransitionProjectionV1 { project_id: ProjectId, target_plan_ref: PlanRef, target_active_root: Sha256Digest, selection_history: SelectionHistoryV1, snapshot_last_sequence: u64, snapshot_last_event_digest: Option<Sha256Digest>, latest_selection_sequence: u64, latest_selection_event_digest: Sha256Digest, folds: Vec<PlanTransitionFoldV1>, head_overlay_root: Sha256Digest, work_package_spec_state_root: Sha256Digest, attempt_state_root: Sha256Digest, finding_state_root: Sha256Digest, active_plan_blocker_roots: Vec<Sha256Digest>, rows: Vec<EffectiveWorkPackageRowV1>, projection_root: Sha256Digest, stats: PlanTransitionStatsV1 });
getters!(PlanTransitionCurrentV1 { project_id: ProjectId, target_plan_ref: PlanRef, target_active_root: Sha256Digest, history_root: Sha256Digest, snapshot_last_sequence: u64, snapshot_last_event_digest: Option<Sha256Digest>, latest_selection_sequence: u64, latest_selection_event_digest: Sha256Digest, head_overlay_root: Sha256Digest, work_package_spec_state_root: Sha256Digest, attempt_state_root: Sha256Digest, finding_state_root: Sha256Digest, active_plan_blocker_roots: Vec<Sha256Digest>, rows: Vec<EffectiveWorkPackageRowV1>, projection_root: Sha256Digest, stats: PlanTransitionStatsV1 });
getters!(PlanTransitionPendingDecisionReceiptV1 { target_plan_ref: PlanRef, work_package_spec_ref: WorkPackageSpecRef, effective_projection_root: Sha256Digest, effective_row_root: Sha256Digest, attempt_quote_root: Sha256Digest, execution_capsule_digest: Sha256Digest, capsule_authorization_root: Sha256Digest, finding_pending_authorization_root: Option<Sha256Digest>, decision_receipt_root: Sha256Digest });

impl EffectiveWorkPackageSpecProofV1 {
    pub fn mode(&self) -> EffectiveProofModeV1 {
        self.mode
    }
}
impl EffectiveAcceptedCapabilityV1 {
    pub fn mode(&self) -> EffectiveProofModeV1 {
        self.mode
    }
}
impl EffectiveWorkPackageRowV1 {
    pub fn responsibility_qualification(
        &self,
    ) -> Option<&crate::work_package_spec::WorkPackageSpecResponsibilityQualificationV1> {
        self.responsibility_qualification.as_ref()
    }
    pub(crate) fn responsibilities_current(&self) -> bool {
        self.responsibility_qualification
            .as_ref()
            .is_some_and(|value| value.is_complete())
    }
    pub fn dependency_ready(&self) -> bool {
        self.dependency_ready
    }
    pub fn accepted_usable(&self) -> bool {
        self.accepted_usable
    }
    pub fn start_eligible(&self) -> bool {
        self.start_eligible
    }
}
impl PlanTransitionPendingStartV1 {
    pub fn pending(&self) -> &PendingStartCapsuleV1 {
        &self.pending
    }
    pub fn quote(&self) -> &crate::AttemptStartQuoteV1 {
        self.pending.quote()
    }
    pub fn capsule(&self) -> &crate::ExecutionCapsuleV1 {
        self.pending.capsule()
    }
    pub fn authorization(&self) -> &crate::AttemptCapsuleAuthorizationV1 {
        self.pending.authorization()
    }
    pub fn decision_receipt(&self) -> &PlanTransitionPendingDecisionReceiptV1 {
        &self.receipt
    }
    pub fn finding_pending_authorization_root(&self) -> Option<&Sha256Digest> {
        self.finding_pending_authorization_root.as_ref()
    }
}

impl SelectionHistoryV1 {
    pub fn schema_version(&self) -> u64 {
        self.schema_version
    }
}
impl PlanTransitionProjectionV1 {
    pub fn into_current(self) -> PlanTransitionCurrentV1 {
        PlanTransitionCurrentV1 {
            project_id: self.project_id,
            target_plan_ref: self.target_plan_ref,
            target_active_root: self.target_active_root,
            history_root: self.selection_history.history_root,
            snapshot_last_sequence: self.snapshot_last_sequence,
            snapshot_last_event_digest: self.snapshot_last_event_digest,
            latest_selection_sequence: self.latest_selection_sequence,
            latest_selection_event_digest: self.latest_selection_event_digest,
            head_overlay_root: self.head_overlay_root,
            work_package_spec_state_root: self.work_package_spec_state_root,
            attempt_state_root: self.attempt_state_root,
            finding_state_root: self.finding_state_root,
            active_plan_blocker_roots: self.active_plan_blocker_roots,
            rows: self.rows,
            projection_root: self.projection_root,
            stats: self.stats,
        }
    }
    pub fn schema_version(&self) -> u64 {
        self.schema_version
    }
    pub fn row(&self, work_package_id: &WorkPackageId) -> Option<&EffectiveWorkPackageRowV1> {
        self.rows
            .iter()
            .find(|row| &row.work_package_id == work_package_id)
    }
    pub fn to_canonical_json_v1(&self) -> Result<Vec<u8>, PlanTransitionErrorV1> {
        roots::projection_bytes(self)
    }
}
impl PlanTransitionCurrentV1 {
    pub fn row(&self, work_package_id: &WorkPackageId) -> Option<&EffectiveWorkPackageRowV1> {
        self.rows
            .iter()
            .find(|row| &row.work_package_id == work_package_id)
    }
}
impl PlanTransitionPendingDecisionReceiptV1 {
    pub fn schema_version(&self) -> u64 {
        self.schema_version
    }
    pub fn to_canonical_json_v1(&self) -> Result<Vec<u8>, PlanTransitionErrorV1> {
        roots::receipt_bytes(self)
    }
}
