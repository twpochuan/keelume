use std::collections::BTreeMap;

use keelume_model::event::EventReceipt;
use keelume_model::workspace::{FileIdentity, FileStamp};
use keelume_model::{
    ActorRef, Attempt, AttemptId, Checkpoint, GitCommitId, GitHead, OpaqueLocator, PlanRef,
    ProjectId, RepoRelativePath, ReviewVerdict, Sha256Digest, SourceRef, ValidatedText,
    WorkPackageId, WorkPackageSpecRef, WorkspaceBinding,
};
use serde::Serialize;

use super::AttemptErrorV1;

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum ExecutionCommandIntentV1 {
    Start {
        attempt_id: AttemptId,
    },
    Checkpoint {
        attempt_id: AttemptId,
    },
    Submit {
        attempt_id: AttemptId,
    },
    RecordReview {
        attempt_id: AttemptId,
        verdict: keelume_model::ReviewVerdict,
    },
    Resume {
        attempt_id: AttemptId,
    },
    Abort {
        attempt_id: AttemptId,
    },
}

impl ExecutionCommandIntentV1 {
    pub fn attempt_id(&self) -> &AttemptId {
        match self {
            Self::Start { attempt_id }
            | Self::Checkpoint { attempt_id }
            | Self::Submit { attempt_id }
            | Self::RecordReview { attempt_id, .. }
            | Self::Resume { attempt_id }
            | Self::Abort { attempt_id } => attempt_id,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AttemptWorkspaceReceiptV1 {
    pub(super) binding: WorkspaceBinding,
    pub(super) canonical_root_identity: FileIdentity,
    pub(super) implementation_root_identity: FileIdentity,
    pub(super) implementation_git_dir: OpaqueLocator,
    pub(super) implementation_git_dir_identity: FileIdentity,
    pub(super) common_dir_identity: FileIdentity,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) durable_mount: Option<keelume_model::workspace::AttemptDurableMountV1>,
    pub(super) root: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AttemptBaselineInventoryV1 {
    pub(super) accepted_head: GitHead,
    pub(super) index_stamp: FileStamp,
    pub(super) untracked: Vec<RepoRelativePath>,
    pub(super) ignored: Vec<RepoRelativePath>,
    pub(super) root: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AttemptContinuationV1 {
    pub(super) schema_version: keelume_model::ModelSchemaVersion,
    pub(super) attempt_id: AttemptId,
    pub(super) record_root: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AttemptStartQuoteV1 {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) continue_from: Option<AttemptContinuationV1>,
    pub(super) actor: ActorRef,
    pub(super) expected_state_root: Sha256Digest,
    pub(super) attempt_id: AttemptId,
    pub(super) project_id: ProjectId,
    pub(super) plan_ref: PlanRef,
    pub(super) work_package_spec_ref: WorkPackageSpecRef,
    pub(super) plan_provenance_root: Sha256Digest,
    pub(super) work_package_spec_readiness_root: Sha256Digest,
    pub(super) dependency_readiness_roots: Vec<Sha256Digest>,
    pub(super) workspace_receipt_root: Sha256Digest,
    pub(super) baseline_inventory_root: Sha256Digest,
    pub(super) allowed_paths: Vec<RepoRelativePath>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) workset_policy: Option<keelume_model::WorksetPolicyV1>,
    pub(super) codex_task_source: Option<SourceRef>,
    pub(super) quote_root: Sha256Digest,
    #[serde(skip)]
    pub(super) stats: AttemptStatsV1,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AttemptCapsuleAuthorizationV1 {
    pub(super) start_quote_root: Sha256Digest,
    pub(super) capsule_digest: Sha256Digest,
    pub(super) authorization_root: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AttemptStartConfirmationV1 {
    pub(super) actor: ActorRef,
    pub(super) start_quote_root: Sha256Digest,
    pub(super) capsule_authorization_root: Sha256Digest,
    pub(super) statement: ValidatedText,
    pub(super) confirmation_root: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AttemptWorksetV1 {
    pub(super) attempt_id: AttemptId,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) workset_policy: Option<keelume_model::WorksetPolicyV1>,
    pub(super) head: GitCommitId,
    pub(super) tracked_changes: Vec<RepoRelativePath>,
    pub(super) untracked_added: Vec<RepoRelativePath>,
    pub(super) ignored_added: Vec<RepoRelativePath>,
    pub(super) root: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AttemptCheckpointReceiptV1 {
    pub(super) attempt_id: AttemptId,
    pub(super) checkpoint: Checkpoint,
    pub(super) workset_root: Sha256Digest,
    pub(super) root: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct FixedDiffV1 {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) canonical_projection: Option<super::workspace::AttemptCanonicalProjectionV1>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) participant_basis: Option<crate::identity::ParticipantBasisV3>,
    pub(super) attempt_id: AttemptId,
    pub(super) project_id: ProjectId,
    pub(super) plan_ref: PlanRef,
    pub(super) work_package_spec_ref: WorkPackageSpecRef,
    pub(super) work_package_spec_readiness_root: Sha256Digest,
    pub(super) workspace_receipt_root: Sha256Digest,
    pub(super) base_commit: GitCommitId,
    pub(super) implementation_commit: GitCommitId,
    pub(super) changed_paths: Vec<RepoRelativePath>,
    pub(super) root: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AttemptReviewReceiptV1 {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) review_source: Option<crate::identity::ReviewIdentityV3>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) review_identity: Option<crate::identity::ReviewIdentityV2>,
    pub(super) attempt_id: AttemptId,
    pub(super) sequence: u64,
    pub(super) reviewer: ActorRef,
    pub(super) verdict: ReviewVerdict,
    pub(super) fixed_diff_root: Sha256Digest,
    pub(super) summary: ValidatedText,
    pub(super) root: Sha256Digest,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AttemptLifecycleActionV1 {
    Resume,
    Abort,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AttemptLifecycleReceiptV1 {
    pub(super) attempt_id: AttemptId,
    pub(super) actor: ActorRef,
    pub(super) action: AttemptLifecycleActionV1,
    pub(super) reason: Option<ValidatedText>,
    pub(super) root: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AttemptRecordV1 {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) continue_from: Option<AttemptContinuationV1>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) participant_basis: Option<crate::identity::ParticipantBasisV3>,
    pub(super) attempt: Attempt,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) effective_binding: Option<AttemptEffectiveBindingV1>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) workset_policy: Option<keelume_model::WorksetPolicyV1>,
    pub(super) implementer: ActorRef,
    pub(super) plan_provenance_root: Sha256Digest,
    pub(super) work_package_spec_readiness_root: Sha256Digest,
    pub(super) start_quote_root: Sha256Digest,
    pub(super) capsule_authorization_root: Sha256Digest,
    pub(super) confirmation_root: Sha256Digest,
    pub(super) workspace_receipt: AttemptWorkspaceReceiptV1,
    pub(super) workspace_receipt_root: Sha256Digest,
    pub(super) baseline_inventory: AttemptBaselineInventoryV1,
    pub(super) baseline_inventory_root: Sha256Digest,
    pub(super) checkpoint_receipts: Vec<AttemptCheckpointReceiptV1>,
    pub(super) checkpoint_roots: Vec<Sha256Digest>,
    pub(super) fixed_diff: Option<FixedDiffV1>,
    pub(super) fixed_diff_root: Option<Sha256Digest>,
    pub(super) historical_fixed_diff_roots: Vec<Sha256Digest>,
    pub(super) review_receipts: Vec<AttemptReviewReceiptV1>,
    pub(super) review_roots: Vec<Sha256Digest>,
    pub(super) lifecycle_receipts: Vec<AttemptLifecycleReceiptV1>,
    pub(super) lifecycle_roots: Vec<Sha256Digest>,
    pub(super) record_root: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AttemptStateV1 {
    pub(super) project_id: ProjectId,
    pub(super) records: BTreeMap<AttemptId, AttemptRecordV1>,
    pub(super) current_by_work_package: BTreeMap<WorkPackageId, AttemptId>,
    // Derived by the same reducer, never serialized or independently persisted.
    // Terminal lookup formerly lived only on Replay and was lost by into_state.
    #[serde(skip)]
    pub(super) last_terminal_by_work_package: BTreeMap<WorkPackageId, AttemptId>,
    #[serde(skip)]
    pub(super) fixed_commits: BTreeMap<Sha256Digest, GitCommitId>,
    pub(super) state_root: Sha256Digest,
    #[serde(skip)]
    pub(super) stats: AttemptStatsV1,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AttemptReadinessV1 {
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
    #[serde(skip)]
    pub(super) stats: AttemptStatsV1,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AttemptCurrentV1 {
    pub(super) record: Option<AttemptRecordV1>,
    #[serde(skip)]
    pub(super) stats: AttemptStatsV1,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AttemptHistoryV1 {
    pub(super) records: Vec<AttemptRecordV1>,
    #[serde(skip)]
    pub(super) stats: AttemptStatsV1,
}

/// Coordinates of a caller-acquired canonical cut. This is not a claim that an
/// offline copy is globally current; the Application retains the checked source.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AttemptRecoveryHeadV1 {
    pub sequence: u64,
    pub event_digest: Sha256Digest,
}

/// Read-only recovery proposal. It creates neither a transition nor a lease.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AttemptRecoveryPlanV1 {
    pub(super) schema_version: keelume_model::ModelSchemaVersion,
    pub(super) project_id: ProjectId,
    pub(super) attempt_id: AttemptId,
    pub(super) actor: ActorRef,
    pub(super) state: keelume_model::AttemptState,
    pub(super) expected_root: Sha256Digest,
    pub(super) expected_authority_head: AttemptRecoveryHeadV1,
    pub(super) previous_record_root: Sha256Digest,
    pub(super) previous_binding_root: Sha256Digest,
    pub(super) original_workspace_receipt_root: Sha256Digest,
    pub(super) baseline_inventory_root: Sha256Digest,
    pub(super) fixed_diff_root: Option<Sha256Digest>,
    pub(super) required_saved_commits: Vec<GitCommitId>,
    pub(super) target: Option<AttemptRecoveryTargetPlanV1>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AttemptRecoveryTargetPlanV1 {
    pub(super) workspace_receipt: AttemptWorkspaceReceiptV1,
    pub(super) workset: AttemptWorksetV1,
    pub(super) cumulative_changed_paths: Vec<RepoRelativePath>,
}

/// Bounded effective tip. Immutable Start provenance remains on the record.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AttemptEffectiveBindingV1 {
    pub(super) schema_version: keelume_model::ModelSchemaVersion,
    pub(super) sequence: u64,
    pub(super) previous_binding_root: Sha256Digest,
    pub(super) workspace_receipt: AttemptWorkspaceReceiptV1,
    pub(super) recovery_root: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AttemptRecoveryTargetV1 {
    pub implementation_root: OpaqueLocator,
    pub expected_head: GitHead,
    pub prepared_binding_root: Sha256Digest,
    pub prepared_workset_root: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum AttemptRecoveryModeV1 {
    Rebind { target: AttemptRecoveryTargetV1 },
    Abort,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AttemptRecoveryRequestV1 {
    pub schema_version: keelume_model::ModelSchemaVersion,
    pub project_id: ProjectId,
    pub attempt_id: AttemptId,
    pub expected_authority_head: AttemptRecoveryHeadV1,
    pub previous_binding_root: Sha256Digest,
    pub reason: ValidatedText,
    #[serde(flatten)]
    pub mode: AttemptRecoveryModeV1,
}

/// Checked event-time facts, not a new authority or mutable history vector.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AttemptRecoveryReceiptV1 {
    pub(super) schema_version: keelume_model::ModelSchemaVersion,
    pub(super) request: AttemptRecoveryRequestV1,
    pub(super) request_digest: Sha256Digest,
    pub(super) actor: ActorRef,
    pub(super) previous_record_root: Sha256Digest,
    pub(super) target: Option<AttemptRecoveryTargetPlanV1>,
    pub(super) root: Sha256Digest,
}

#[allow(
    clippy::large_enum_variant,
    reason = "the closed Start command intentionally owns its three sealed authority records"
)]
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum AttemptCommandV1 {
    Recover {
        request: AttemptRecoveryRequestV1,
    },
    Start {
        quote: AttemptStartQuoteV1,
        capsule_authorization: AttemptCapsuleAuthorizationV1,
        confirmation: Option<AttemptStartConfirmationV1>,
    },
    Checkpoint {
        attempt_id: AttemptId,
        summary: ValidatedText,
    },
    Submit {
        attempt_id: AttemptId,
    },
    RecordReview {
        #[serde(skip_serializing_if = "Option::is_none")]
        review_identity: Option<crate::identity::ReviewIdentityV2>,
        attempt_id: AttemptId,
        fixed_diff_root: Sha256Digest,
        verdict: ReviewVerdict,
        summary: ValidatedText,
    },
    Resume {
        attempt_id: AttemptId,
    },
    Abort {
        attempt_id: AttemptId,
        reason: ValidatedText,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AttemptCommandEnvelopeV1 {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub modern: Option<AttemptModernMetadataV3>,
    pub operation_id: Sha256Digest,
    pub actor: ActorRef,
    pub expected_state_root: Sha256Digest,
    pub command: AttemptCommandV1,
}

/// Application's complete static intent and source-admitted observations.
/// Historical retry reconstructs these from durable facts, never native I/O.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AttemptModernMetadataV3 {
    pub command_intent_digest: Sha256Digest,
    pub admission: AttemptAdmissionV3,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AttemptAdmissionV3 {
    Participation {
        content_root: Sha256Digest,
        previous_basis_root: Option<Sha256Digest>,
        participants: Vec<keelume_model::ParticipantV3>,
    },
    Review {
        source: crate::identity::ReviewIdentityV3,
    },
    Continuation,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AttemptCommandReceiptV1 {
    pub(super) event_receipt: EventReceipt,
    pub(super) attempt_state_root: Sha256Digest,
    pub(super) attempt_record_root: Sha256Digest,
    #[serde(skip)]
    pub(super) stats: AttemptStatsV1,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub struct AttemptStatsV1 {
    pub replayed_events: u64,
    pub records_visited: u64,
    pub operation_lookups: u64,
    pub dependency_edges_visited: u64,
    pub active_attempts_visited: u64,
    pub scope_overlap_comparisons: u64,
    pub workset_paths_visited: u64,
    pub authorized_paths: u64,
    pub events_emitted: u64,
    pub work_units: u64,
}

impl AttemptStatsV1 {
    pub(crate) fn finish(&mut self) -> Result<(), AttemptErrorV1> {
        self.work_units = [
            self.replayed_events,
            self.records_visited,
            self.operation_lookups,
            self.dependency_edges_visited,
            self.active_attempts_visited,
            self.scope_overlap_comparisons,
            self.workset_paths_visited,
            self.authorized_paths,
            self.events_emitted,
        ]
        .into_iter()
        .try_fold(0_u64, |sum, value| sum.checked_add(value))
        .ok_or_else(|| AttemptErrorV1::upstream("attempt_stats_overflow"))?;
        Ok(())
    }
}

pub(crate) fn checked_inc(value: u64) -> Result<u64, AttemptErrorV1> {
    value
        .checked_add(1)
        .ok_or_else(|| AttemptErrorV1::upstream("attempt_stats_overflow"))
}

macro_rules! ref_getters {
    ($kind:ident { $($field:ident : $type:ty),+ $(,)? }) => {
        impl $kind {
            $(pub fn $field(&self) -> &$type { &self.$field })+
        }
    };
}

ref_getters!(AttemptWorkspaceReceiptV1 {
    binding: WorkspaceBinding,
    canonical_root_identity: FileIdentity,
    implementation_root_identity: FileIdentity,
    implementation_git_dir: OpaqueLocator,
    implementation_git_dir_identity: FileIdentity,
    common_dir_identity: FileIdentity,
    root: Sha256Digest,
});
ref_getters!(AttemptBaselineInventoryV1 {
    accepted_head: GitHead,
    index_stamp: FileStamp,
    untracked: Vec<RepoRelativePath>,
    ignored: Vec<RepoRelativePath>,
    root: Sha256Digest,
});
ref_getters!(AttemptStartQuoteV1 {
    continue_from: Option<AttemptContinuationV1>,
    actor: ActorRef,
    expected_state_root: Sha256Digest,
    attempt_id: AttemptId,
    project_id: ProjectId,
    plan_ref: PlanRef,
    work_package_spec_ref: WorkPackageSpecRef,
    plan_provenance_root: Sha256Digest,
    work_package_spec_readiness_root: Sha256Digest,
    dependency_readiness_roots: Vec<Sha256Digest>,
    workspace_receipt_root: Sha256Digest,
    baseline_inventory_root: Sha256Digest,
    allowed_paths: Vec<RepoRelativePath>,
    workset_policy: Option<keelume_model::WorksetPolicyV1>,
    codex_task_source: Option<SourceRef>,
    quote_root: Sha256Digest,
    stats: AttemptStatsV1,
});

impl AttemptStartQuoteV1 {
    pub(crate) fn verify_workspace_receipt(
        &self,
        workspace: &AttemptWorkspaceReceiptV1,
    ) -> Result<(), AttemptErrorV1> {
        if super::roots::start_quote_root(self)? != self.quote_root
            || super::roots::workspace_receipt_root(workspace)? != workspace.root
            || self.workspace_receipt_root != workspace.root
            || self.project_id != workspace.binding.project_id
        {
            return Err(AttemptErrorV1::local(
                super::AttemptErrorCodeV1::StartQuoteMismatch,
                Some(super::AttemptObjectKeyV1::StartQuote(Some(
                    self.quote_root.clone(),
                ))),
            ));
        }
        Ok(())
    }
}
ref_getters!(AttemptCapsuleAuthorizationV1 {
    start_quote_root: Sha256Digest,
    capsule_digest: Sha256Digest,
    authorization_root: Sha256Digest,
});
ref_getters!(AttemptStartConfirmationV1 {
    actor: ActorRef,
    start_quote_root: Sha256Digest,
    capsule_authorization_root: Sha256Digest,
    statement: ValidatedText,
    confirmation_root: Sha256Digest,
});
ref_getters!(AttemptWorksetV1 {
    attempt_id: AttemptId,
    head: GitCommitId,
    tracked_changes: Vec<RepoRelativePath>,
    untracked_added: Vec<RepoRelativePath>,
    ignored_added: Vec<RepoRelativePath>,
    root: Sha256Digest,
});
ref_getters!(AttemptCheckpointReceiptV1 {
    attempt_id: AttemptId,
    checkpoint: Checkpoint,
    workset_root: Sha256Digest,
    root: Sha256Digest,
});
ref_getters!(FixedDiffV1 {
    canonical_projection: Option<super::workspace::AttemptCanonicalProjectionV1>,
    participant_basis: Option<crate::identity::ParticipantBasisV3>,
    attempt_id: AttemptId,
    project_id: ProjectId,
    plan_ref: PlanRef,
    work_package_spec_ref: WorkPackageSpecRef,
    work_package_spec_readiness_root: Sha256Digest,
    workspace_receipt_root: Sha256Digest,
    base_commit: GitCommitId,
    implementation_commit: GitCommitId,
    changed_paths: Vec<RepoRelativePath>,
    root: Sha256Digest,
});
ref_getters!(AttemptReviewReceiptV1 {
    review_source: Option<crate::identity::ReviewIdentityV3>,
    attempt_id: AttemptId,
    reviewer: ActorRef,
    fixed_diff_root: Sha256Digest,
    summary: ValidatedText,
    root: Sha256Digest,
});
impl AttemptReviewReceiptV1 {
    pub fn sequence(&self) -> u64 {
        self.sequence
    }
    pub fn verdict(&self) -> ReviewVerdict {
        self.verdict
    }
}
ref_getters!(AttemptLifecycleReceiptV1 {
    attempt_id: AttemptId,
    actor: ActorRef,
    reason: Option<ValidatedText>,
    root: Sha256Digest,
});
impl AttemptLifecycleReceiptV1 {
    pub fn action(&self) -> AttemptLifecycleActionV1 {
        self.action
    }
}
ref_getters!(AttemptRecordV1 {
    continue_from: Option<AttemptContinuationV1>,
    participant_basis: Option<crate::identity::ParticipantBasisV3>,
    effective_binding: Option<AttemptEffectiveBindingV1>,
    workset_policy: Option<keelume_model::WorksetPolicyV1>,
    attempt: Attempt,
    implementer: ActorRef,
    plan_provenance_root: Sha256Digest,
    work_package_spec_readiness_root: Sha256Digest,
    start_quote_root: Sha256Digest,
    capsule_authorization_root: Sha256Digest,
    confirmation_root: Sha256Digest,
    workspace_receipt: AttemptWorkspaceReceiptV1,
    workspace_receipt_root: Sha256Digest,
    baseline_inventory: AttemptBaselineInventoryV1,
    baseline_inventory_root: Sha256Digest,
    checkpoint_receipts: Vec<AttemptCheckpointReceiptV1>,
    checkpoint_roots: Vec<Sha256Digest>,
    fixed_diff: Option<FixedDiffV1>,
    fixed_diff_root: Option<Sha256Digest>,
    historical_fixed_diff_roots: Vec<Sha256Digest>,
    review_receipts: Vec<AttemptReviewReceiptV1>,
    review_roots: Vec<Sha256Digest>,
    lifecycle_receipts: Vec<AttemptLifecycleReceiptV1>,
    lifecycle_roots: Vec<Sha256Digest>,
    record_root: Sha256Digest,
});
impl AttemptRecordV1 {
    pub fn effective_workspace_receipt(&self) -> &AttemptWorkspaceReceiptV1 {
        self.effective_binding
            .as_ref()
            .map(|tip| &tip.workspace_receipt)
            .unwrap_or(&self.workspace_receipt)
    }

    pub fn effective_binding_root(&self) -> Result<Sha256Digest, AttemptErrorV1> {
        self.effective_binding
            .as_ref()
            .map(super::roots::effective_binding_root)
            .unwrap_or_else(|| Ok(self.workspace_receipt_root.clone()))
    }
}
impl AttemptStateV1 {
    pub(super) fn latest_record(&self, work_package: &WorkPackageId) -> Option<&AttemptRecordV1> {
        self.current_by_work_package
            .get(work_package)
            .or_else(|| self.last_terminal_by_work_package.get(work_package))
            .and_then(|id| self.records.get(id))
    }
    pub fn project_id(&self) -> &ProjectId {
        &self.project_id
    }
    pub fn record(&self, attempt_id: &AttemptId) -> Option<&AttemptRecordV1> {
        self.records.get(attempt_id)
    }
    pub fn records(&self) -> impl Iterator<Item = &AttemptRecordV1> {
        self.records.values()
    }
    pub fn current_attempt_id(&self, work_package_id: &WorkPackageId) -> Option<&AttemptId> {
        self.current_by_work_package.get(work_package_id)
    }
    pub fn state_root(&self) -> &Sha256Digest {
        &self.state_root
    }
    pub fn stats(&self) -> &AttemptStatsV1 {
        &self.stats
    }
}
ref_getters!(AttemptContinuationV1 {
    attempt_id: AttemptId,
    record_root: Sha256Digest,
});
ref_getters!(AttemptReadinessV1 {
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
    stats: AttemptStatsV1,
});
ref_getters!(AttemptCurrentV1 { record: Option<AttemptRecordV1>, stats: AttemptStatsV1 });
ref_getters!(AttemptHistoryV1 { records: Vec<AttemptRecordV1>, stats: AttemptStatsV1 });
ref_getters!(AttemptCommandReceiptV1 {
    event_receipt: EventReceipt,
    attempt_state_root: Sha256Digest,
    attempt_record_root: Sha256Digest,
    stats: AttemptStatsV1,
});
