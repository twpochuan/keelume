use keelume_model::{
    AcceptanceCriterion, ActorRef, AllowedActionSet, AttemptId, AttemptState, Checkpoint,
    GitCommitId, ModelSchemaVersion, PlanRef, ProjectId, RepoRelativePath, Sha256Digest,
    ValidatedText, WorkPackageSpecRef,
};
use serde::Serialize;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionRoleV1 {
    Implementer,
    Reviewer,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ExecutionActorContextV1 {
    pub(super) actor: ActorRef,
    pub(super) role: ExecutionRoleV1,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) review: Option<AttemptReviewContextV3>,
}

/// Checked against the actual Attempt record again at Capsule generation.
/// Authorship is not a lease and the actor remains the command transmitter.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(super) struct AttemptReviewContextV3 {
    record_root: Sha256Digest,
    source: crate::identity::ReviewIdentityV3,
    verdict: keelume_model::ReviewVerdict,
    summary: ValidatedText,
}

impl ExecutionActorContextV1 {
    pub fn new(actor: ActorRef, role: ExecutionRoleV1) -> Self {
        Self {
            actor,
            role,
            review: None,
        }
    }

    pub fn for_attempt_review(
        record: &crate::AttemptRecordV1,
        source: crate::identity::ReviewIdentityV3,
        verdict: keelume_model::ReviewVerdict,
        summary: ValidatedText,
    ) -> Result<Self, crate::AttemptErrorV1> {
        let actor = source.transmitter().clone();
        let fixed = record
            .fixed_diff_root()
            .as_ref()
            .ok_or_else(|| crate::AttemptErrorV1::upstream("attempt_review_fixed_diff_missing"))?;
        record.validate_review_source(&actor, &source, fixed, verdict, &summary)?;
        Ok(Self {
            actor,
            role: ExecutionRoleV1::Reviewer,
            review: Some(AttemptReviewContextV3 {
                record_root: record.record_root().clone(),
                source,
                verdict,
                summary,
            }),
        })
    }

    pub(super) fn validate_record(
        &self,
        record: &crate::AttemptRecordV1,
    ) -> Result<(), crate::AttemptErrorV1> {
        if let Some(review) = &self.review {
            if review.record_root != *record.record_root()
                || self.role != ExecutionRoleV1::Reviewer
                || &self.actor != review.source.transmitter()
            {
                return Err(crate::AttemptErrorV1::upstream(
                    "attempt_review_context_mismatch",
                ));
            }
            let fixed = record.fixed_diff_root().as_ref().ok_or_else(|| {
                crate::AttemptErrorV1::upstream("attempt_review_fixed_diff_missing")
            })?;
            record.validate_review_source(
                &self.actor,
                &review.source,
                fixed,
                review.verdict,
                &review.summary,
            )?;
        } else if self.role == ExecutionRoleV1::Reviewer && record.participant_basis().is_some() {
            return Err(crate::AttemptErrorV1::upstream(
                "attempt_review_source_required",
            ));
        }
        Ok(())
    }

    pub fn actor(&self) -> &ActorRef {
        &self.actor
    }

    pub fn role(&self) -> ExecutionRoleV1 {
        self.role
    }

    pub(super) fn review_verdict(&self) -> Option<keelume_model::ReviewVerdict> {
        self.review.as_ref().map(|review| review.verdict)
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CapsuleSectionKeyV1 {
    PlanGoal,
    PlanNonGoals,
    WorkPackageOutcome,
    WorkPackageInScope,
    WorkPackageOutOfScope,
    Acceptance,
    StopConditions,
    AllowedPaths,
    WorksetPolicy,
}

impl CapsuleSectionKeyV1 {
    pub(crate) const REPLACEMENT_ORDER: [Self; 8] = [
        Self::Acceptance,
        Self::WorkPackageInScope,
        Self::WorkPackageOutOfScope,
        Self::PlanNonGoals,
        Self::StopConditions,
        Self::AllowedPaths,
        Self::WorkPackageOutcome,
        Self::PlanGoal,
    ];
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SectionQueryV1 {
    pub(super) plan_ref: PlanRef,
    pub(super) section: CapsuleSectionKeyV1,
    pub(super) section_root: Sha256Digest,
    pub(super) work_package_spec_ref: Option<WorkPackageSpecRef>,
}

impl SectionQueryV1 {
    pub fn plan_ref(&self) -> &PlanRef {
        &self.plan_ref
    }

    pub fn section(&self) -> CapsuleSectionKeyV1 {
        self.section
    }

    pub fn section_root(&self) -> &Sha256Digest {
        &self.section_root
    }

    pub fn work_package_spec_ref(&self) -> Option<&WorkPackageSpecRef> {
        self.work_package_spec_ref.as_ref()
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
enum CapsuleSectionWireV1<T> {
    Inline {
        section_root: Sha256Digest,
        value: T,
    },
    Reference {
        query: SectionQueryV1,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(transparent)]
pub struct CapsuleSectionV1<T>(CapsuleSectionWireV1<T>);

impl<T> CapsuleSectionV1<T> {
    pub(super) fn inline(section_root: Sha256Digest, value: T) -> Self {
        Self(CapsuleSectionWireV1::Inline {
            section_root,
            value,
        })
    }

    pub(super) fn reference(query: SectionQueryV1) -> Self {
        Self(CapsuleSectionWireV1::Reference { query })
    }

    pub fn is_inline(&self) -> bool {
        matches!(self.0, CapsuleSectionWireV1::Inline { .. })
    }

    pub fn section_root(&self) -> &Sha256Digest {
        match &self.0 {
            CapsuleSectionWireV1::Inline { section_root, .. } => section_root,
            CapsuleSectionWireV1::Reference { query } => &query.section_root,
        }
    }

    pub fn inline_value(&self) -> Option<&T> {
        match &self.0 {
            CapsuleSectionWireV1::Inline { value, .. } => Some(value),
            CapsuleSectionWireV1::Reference { .. } => None,
        }
    }

    pub fn query(&self) -> Option<&SectionQueryV1> {
        match &self.0 {
            CapsuleSectionWireV1::Reference { query } => Some(query),
            CapsuleSectionWireV1::Inline { .. } => None,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CapsuleSectionsV1 {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) workset_policy: Option<CapsuleWorksetPolicyV1>,
    pub(super) acceptance: CapsuleSectionV1<Vec<AcceptanceCriterion>>,
    pub(super) allowed_paths: CapsuleSectionV1<Vec<RepoRelativePath>>,
    pub(super) plan_goal: CapsuleSectionV1<ValidatedText>,
    pub(super) plan_non_goals: CapsuleSectionV1<Vec<ValidatedText>>,
    pub(super) stop_conditions: CapsuleSectionV1<Vec<ValidatedText>>,
    pub(super) work_package_in_scope: CapsuleSectionV1<Vec<ValidatedText>>,
    pub(super) work_package_out_of_scope: CapsuleSectionV1<Vec<ValidatedText>>,
    pub(super) work_package_outcome: CapsuleSectionV1<ValidatedText>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CapsuleWorksetPolicyV1 {
    pub summary: crate::attempt::workspace::AttemptWorksetPolicySummaryV1,
    pub rules: CapsuleSectionV1<keelume_model::WorksetPolicyV1>,
}

macro_rules! section_getter {
    ($name:ident, $kind:ty) => {
        pub fn $name(&self) -> &CapsuleSectionV1<$kind> {
            &self.$name
        }
    };
}

impl CapsuleSectionsV1 {
    pub fn workset_policy(&self) -> Option<&CapsuleWorksetPolicyV1> {
        self.workset_policy.as_ref()
    }
    section_getter!(acceptance, Vec<AcceptanceCriterion>);
    section_getter!(allowed_paths, Vec<RepoRelativePath>);
    section_getter!(plan_goal, ValidatedText);
    section_getter!(plan_non_goals, Vec<ValidatedText>);
    section_getter!(stop_conditions, Vec<ValidatedText>);
    section_getter!(work_package_in_scope, Vec<ValidatedText>);
    section_getter!(work_package_out_of_scope, Vec<ValidatedText>);
    section_getter!(work_package_outcome, ValidatedText);

    pub(super) fn replace_with_reference(
        &mut self,
        section: CapsuleSectionKeyV1,
        plan_ref: &PlanRef,
        work_package_spec_ref: &WorkPackageSpecRef,
    ) {
        let query = |root: &Sha256Digest, work_package_section: bool| SectionQueryV1 {
            plan_ref: plan_ref.clone(),
            section,
            section_root: root.clone(),
            work_package_spec_ref: work_package_section.then(|| work_package_spec_ref.clone()),
        };
        match section {
            // Policy rules are always a reference, independently of compaction.
            CapsuleSectionKeyV1::WorksetPolicy => {}
            CapsuleSectionKeyV1::PlanGoal => {
                self.plan_goal =
                    CapsuleSectionV1::reference(query(self.plan_goal.section_root(), false));
            }
            CapsuleSectionKeyV1::PlanNonGoals => {
                self.plan_non_goals =
                    CapsuleSectionV1::reference(query(self.plan_non_goals.section_root(), false));
            }
            CapsuleSectionKeyV1::WorkPackageOutcome => {
                self.work_package_outcome = CapsuleSectionV1::reference(query(
                    self.work_package_outcome.section_root(),
                    true,
                ));
            }
            CapsuleSectionKeyV1::WorkPackageInScope => {
                self.work_package_in_scope = CapsuleSectionV1::reference(query(
                    self.work_package_in_scope.section_root(),
                    true,
                ));
            }
            CapsuleSectionKeyV1::WorkPackageOutOfScope => {
                self.work_package_out_of_scope = CapsuleSectionV1::reference(query(
                    self.work_package_out_of_scope.section_root(),
                    true,
                ));
            }
            CapsuleSectionKeyV1::Acceptance => {
                self.acceptance =
                    CapsuleSectionV1::reference(query(self.acceptance.section_root(), true));
            }
            CapsuleSectionKeyV1::StopConditions => {
                self.stop_conditions =
                    CapsuleSectionV1::reference(query(self.stop_conditions.section_root(), true));
            }
            CapsuleSectionKeyV1::AllowedPaths => {
                self.allowed_paths =
                    CapsuleSectionV1::reference(query(self.allowed_paths.section_root(), true));
            }
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CapsuleSectionValueV1 {
    WorksetPolicy(keelume_model::WorksetPolicyV1),
    PlanGoal(ValidatedText),
    PlanNonGoals(Vec<ValidatedText>),
    WorkPackageOutcome(ValidatedText),
    WorkPackageInScope(Vec<ValidatedText>),
    WorkPackageOutOfScope(Vec<ValidatedText>),
    Acceptance(Vec<AcceptanceCriterion>),
    StopConditions(Vec<ValidatedText>),
    AllowedPaths(Vec<RepoRelativePath>),
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CapsuleFreshnessV1 {
    pub(super) selected_plan_current: bool,
    pub(super) work_package_spec_current: bool,
    pub(super) workspace_identity_current: bool,
}

impl CapsuleFreshnessV1 {
    pub fn selected_plan_current(&self) -> bool {
        self.selected_plan_current
    }

    pub fn work_package_spec_current(&self) -> bool {
        self.work_package_spec_current
    }

    pub fn workspace_identity_current(&self) -> bool {
        self.workspace_identity_current
    }

    pub fn all_current(&self) -> bool {
        self.selected_plan_current
            && self.work_package_spec_current
            && self.workspace_identity_current
    }

    pub(super) fn new(selected_plan: bool, work_package_spec: bool, workspace: bool) -> Self {
        Self {
            selected_plan_current: selected_plan,
            work_package_spec_current: work_package_spec,
            workspace_identity_current: workspace,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum AttemptContextWireV1 {
    PendingStart {
        attempt_id: AttemptId,
        base_commit: GitCommitId,
        quote_root: Sha256Digest,
        readiness_root: Sha256Digest,
        workspace_receipt_root: Sha256Digest,
        #[serde(skip_serializing_if = "Option::is_none")]
        continue_from: Option<crate::attempt::AttemptContinuationV1>,
    },
    Active {
        attempt_id: AttemptId,
        attempt_record_root: Sha256Digest,
        attempt_state_root: Sha256Digest,
        base_commit: GitCommitId,
        checkpoint: Option<Checkpoint>,
        implementation_commit: Option<GitCommitId>,
        state: AttemptState,
        workspace_receipt_root: Sha256Digest,
        #[serde(skip_serializing_if = "Option::is_none")]
        effective_binding: Option<crate::attempt::AttemptEffectiveBindingV1>,
        #[serde(skip_serializing_if = "Option::is_none")]
        effective_binding_root: Option<Sha256Digest>,
        #[serde(skip_serializing_if = "Option::is_none")]
        participant_basis_root: Option<Sha256Digest>,
        #[serde(skip_serializing_if = "Option::is_none")]
        continue_from: Option<crate::attempt::AttemptContinuationV1>,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(transparent)]
pub struct AttemptContextV1(AttemptContextWireV1);

impl AttemptContextV1 {
    pub(super) fn pending_start(
        attempt_id: AttemptId,
        base_commit: GitCommitId,
        quote_root: Sha256Digest,
        readiness_root: Sha256Digest,
        workspace_receipt_root: Sha256Digest,
    ) -> Self {
        Self(AttemptContextWireV1::PendingStart {
            attempt_id,
            base_commit,
            quote_root,
            readiness_root,
            workspace_receipt_root,
            continue_from: None,
        })
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "exact closed active Attempt wire"
    )]
    pub(super) fn active(
        attempt_id: AttemptId,
        attempt_record_root: Sha256Digest,
        attempt_state_root: Sha256Digest,
        base_commit: GitCommitId,
        checkpoint: Option<Checkpoint>,
        implementation_commit: Option<GitCommitId>,
        state: AttemptState,
        workspace_receipt_root: Sha256Digest,
        effective_binding: Option<crate::attempt::AttemptEffectiveBindingV1>,
        effective_binding_root: Option<Sha256Digest>,
        participant_basis_root: Option<Sha256Digest>,
    ) -> Self {
        Self(AttemptContextWireV1::Active {
            attempt_id,
            attempt_record_root,
            attempt_state_root,
            base_commit,
            checkpoint,
            implementation_commit,
            state,
            workspace_receipt_root,
            effective_binding,
            effective_binding_root,
            participant_basis_root,
            continue_from: None,
        })
    }

    pub(super) fn with_continuation(
        mut self,
        value: Option<crate::attempt::AttemptContinuationV1>,
    ) -> Self {
        match &mut self.0 {
            AttemptContextWireV1::PendingStart { continue_from, .. }
            | AttemptContextWireV1::Active { continue_from, .. } => *continue_from = value,
        }
        self
    }

    pub fn continue_from(&self) -> Option<&crate::attempt::AttemptContinuationV1> {
        match &self.0 {
            AttemptContextWireV1::PendingStart { continue_from, .. }
            | AttemptContextWireV1::Active { continue_from, .. } => continue_from.as_ref(),
        }
    }

    pub fn attempt_id(&self) -> &AttemptId {
        match &self.0 {
            AttemptContextWireV1::PendingStart { attempt_id, .. }
            | AttemptContextWireV1::Active { attempt_id, .. } => attempt_id,
        }
    }

    pub fn state(&self) -> Option<AttemptState> {
        match &self.0 {
            AttemptContextWireV1::PendingStart { .. } => None,
            AttemptContextWireV1::Active { state, .. } => Some(*state),
        }
    }

    pub fn attempt_record_root(&self) -> Option<&Sha256Digest> {
        match &self.0 {
            AttemptContextWireV1::Active {
                attempt_record_root,
                ..
            } => Some(attempt_record_root),
            AttemptContextWireV1::PendingStart { .. } => None,
        }
    }

    pub fn attempt_state_root(&self) -> Option<&Sha256Digest> {
        match &self.0 {
            AttemptContextWireV1::Active {
                attempt_state_root, ..
            } => Some(attempt_state_root),
            AttemptContextWireV1::PendingStart { .. } => None,
        }
    }

    /// Immutable Start provenance; a rebind never replaces this receipt.
    pub fn workspace_receipt_root(&self) -> &Sha256Digest {
        match &self.0 {
            AttemptContextWireV1::PendingStart {
                workspace_receipt_root,
                ..
            }
            | AttemptContextWireV1::Active {
                workspace_receipt_root,
                ..
            } => workspace_receipt_root,
        }
    }

    pub fn effective_binding(&self) -> Option<&crate::attempt::AttemptEffectiveBindingV1> {
        match &self.0 {
            AttemptContextWireV1::Active {
                effective_binding, ..
            } => effective_binding.as_ref(),
            AttemptContextWireV1::PendingStart { .. } => None,
        }
    }

    pub fn effective_binding_root(&self) -> &Sha256Digest {
        match &self.0 {
            AttemptContextWireV1::Active {
                effective_binding_root: Some(root),
                ..
            } => root,
            _ => self.workspace_receipt_root(),
        }
    }

    /// Bounded reference to the owner record, not a retained participant list.
    pub fn participant_basis_root(&self) -> Option<&Sha256Digest> {
        match &self.0 {
            AttemptContextWireV1::Active {
                participant_basis_root,
                ..
            } => participant_basis_root.as_ref(),
            AttemptContextWireV1::PendingStart { .. } => None,
        }
    }

    pub fn base_commit(&self) -> &GitCommitId {
        match &self.0 {
            AttemptContextWireV1::PendingStart { base_commit, .. }
            | AttemptContextWireV1::Active { base_commit, .. } => base_commit,
        }
    }

    pub fn quote_root(&self) -> Option<&Sha256Digest> {
        match &self.0 {
            AttemptContextWireV1::PendingStart { quote_root, .. } => Some(quote_root),
            AttemptContextWireV1::Active { .. } => None,
        }
    }

    pub fn readiness_root(&self) -> Option<&Sha256Digest> {
        match &self.0 {
            AttemptContextWireV1::PendingStart { readiness_root, .. } => Some(readiness_root),
            AttemptContextWireV1::Active { .. } => None,
        }
    }

    pub fn checkpoint(&self) -> Option<&Checkpoint> {
        match &self.0 {
            AttemptContextWireV1::Active { checkpoint, .. } => checkpoint.as_ref(),
            AttemptContextWireV1::PendingStart { .. } => None,
        }
    }

    pub fn implementation_commit(&self) -> Option<&GitCommitId> {
        match &self.0 {
            AttemptContextWireV1::Active {
                implementation_commit,
                ..
            } => implementation_commit.as_ref(),
            AttemptContextWireV1::PendingStart { .. } => None,
        }
    }

    pub(super) fn is_pending_start(&self) -> bool {
        matches!(self.0, AttemptContextWireV1::PendingStart { .. })
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ExecutionCapsuleV1 {
    pub(super) schema_version: ModelSchemaVersion,
    pub(super) project_id: ProjectId,
    pub(super) actor_context: ExecutionActorContextV1,
    pub(super) active_root: Sha256Digest,
    pub(super) plan_ref: PlanRef,
    pub(super) plan_semantic_digest: Sha256Digest,
    pub(super) plan_claim_root: Option<Sha256Digest>,
    pub(super) work_package_spec_ref: WorkPackageSpecRef,
    pub(super) work_package_spec_semantic_digest: Sha256Digest,
    pub(super) work_package_claim_root: Option<Sha256Digest>,
    pub(super) sections: CapsuleSectionsV1,
    pub(super) attempt_context: AttemptContextV1,
    pub(super) freshness: CapsuleFreshnessV1,
    pub(super) allowed_actions: AllowedActionSet,
    pub(super) capsule_digest: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PendingStartCapsuleV1 {
    pub(super) quote: crate::AttemptStartQuoteV1,
    pub(super) capsule: ExecutionCapsuleV1,
    pub(super) authorization: crate::AttemptCapsuleAuthorizationV1,
}

impl PendingStartCapsuleV1 {
    pub fn quote(&self) -> &crate::AttemptStartQuoteV1 {
        &self.quote
    }

    pub fn capsule(&self) -> &ExecutionCapsuleV1 {
        &self.capsule
    }

    pub fn authorization(&self) -> &crate::AttemptCapsuleAuthorizationV1 {
        &self.authorization
    }
}

impl ExecutionCapsuleV1 {
    pub fn project_id(&self) -> &ProjectId {
        &self.project_id
    }

    pub fn actor_context(&self) -> &ExecutionActorContextV1 {
        &self.actor_context
    }

    pub fn active_root(&self) -> &Sha256Digest {
        &self.active_root
    }

    pub fn plan_ref(&self) -> &PlanRef {
        &self.plan_ref
    }

    pub fn plan_semantic_digest(&self) -> &Sha256Digest {
        &self.plan_semantic_digest
    }

    pub fn plan_claim_root(&self) -> Option<&Sha256Digest> {
        self.plan_claim_root.as_ref()
    }

    pub fn work_package_spec_ref(&self) -> &WorkPackageSpecRef {
        &self.work_package_spec_ref
    }

    pub fn work_package_spec_semantic_digest(&self) -> &Sha256Digest {
        &self.work_package_spec_semantic_digest
    }

    pub fn work_package_claim_root(&self) -> Option<&Sha256Digest> {
        self.work_package_claim_root.as_ref()
    }

    pub fn sections(&self) -> &CapsuleSectionsV1 {
        &self.sections
    }

    pub fn attempt_context(&self) -> &AttemptContextV1 {
        &self.attempt_context
    }

    pub fn freshness(&self) -> &CapsuleFreshnessV1 {
        &self.freshness
    }

    pub fn allowed_actions(&self) -> &AllowedActionSet {
        &self.allowed_actions
    }

    pub fn capsule_digest(&self) -> &Sha256Digest {
        &self.capsule_digest
    }
}
