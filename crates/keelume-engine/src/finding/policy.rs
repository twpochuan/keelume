use super::*;
use crate::{CapsuleService, Engine, ExecutionCommandIntentV1, PendingStartCapsuleV1};
use keelume_model::{
    ActorRef, AllowedAction, AllowedActionKind, AttemptId, AttemptState, DeclarationState,
    FindingCategory, FindingId, FindingSeverity, FindingState, ObjectRef, PlanRef, ReviewVerdict,
    Sha256Digest, WorkPackageId, WorkPackageSpecRef,
};
use std::collections::{BTreeMap, BTreeSet};

type PolicyRevisionKey = (String, u64);
type PolicyLineage = BTreeMap<PolicyRevisionKey, (usize, usize)>;

/// One monotone walk over checked owner timelines. A decision at event s sees
/// only facts with sequence < s, never an approval from the end of the ledger.
pub(super) struct FindingPolicyCursorV1<'a> {
    facts: &'a FindingPolicyFactsV1,
    boundary: (u64, bool),
    selection_pos: usize,
    approval_pos: usize,
    accepted_pos: usize,
    work_package_root_pos: usize,
    attempt_pos: usize,
    view: FindingPolicyViewV1<'a>,
}

/// The pure policy at one already selected point. It borrows declarations and
/// current identities only, not event timelines or source fingerprints.
/// A cursor advances the facts; decisions never call back into that cursor.
pub(super) struct FindingPolicyViewV1<'a> {
    pub(super) obligations: FindingObligationViewV1<'a>,
    accepted: BTreeMap<AttemptId, &'a crate::AttemptReadinessV1>,
    attempts: BTreeMap<AttemptId, &'a FindingAttemptEventFactV1>,
    work_package_spec_root: &'a Sha256Digest,
    attempt_root: &'a Sha256Digest,
}

/// Structural Finding obligations; no Attempt progress, receipts or mutation roots.
/// Full historical and head-only observations feed this same policy.
pub(super) struct FindingObligationViewV1<'a> {
    project_id: &'a keelume_model::ProjectId,
    plans: &'a BTreeMap<PolicyRevisionKey, FindingPlanPolicyFactV1>,
    work_package_specs: &'a BTreeMap<PolicyRevisionKey, FindingWorkPackagePolicyFactV1>,
    plan_lineage: PolicyLineage,
    work_package_lineage: PolicyLineage,
    selected_plan: Option<&'a PlanRef>,
    selected_history: BTreeSet<(String, u64)>,
    // Selected WorkPackage memberships cover their own Plan's descendant subtree.
    // Keep only disjoint outermost ranges, not every historical selection.
    selected_work_package_memberships: BTreeMap<(String, WorkPackageId), BTreeMap<usize, usize>>,
    approvals: BTreeMap<WorkPackageId, &'a crate::WorkPackageSpecReadinessV1>,
}

impl<'a> FindingPolicyCursorV1<'a> {
    pub(super) fn new(facts: &'a FindingPolicyFactsV1) -> Result<Self, FindingErrorV1> {
        let initial = facts
            .work_package_spec_state_roots
            .first()
            .filter(|(sequence, _)| *sequence == 0)
            .ok_or_else(FindingErrorV1::upstream)?;
        Ok(Self {
            facts,
            boundary: (0, false),
            selection_pos: 0,
            approval_pos: 0,
            accepted_pos: 0,
            work_package_root_pos: 1,
            attempt_pos: 0,
            view: FindingPolicyViewV1 {
                obligations: FindingObligationViewV1::new(
                    &facts.project_id,
                    &facts.plans,
                    &facts.work_package_specs,
                )?,
                accepted: BTreeMap::new(),
                attempts: BTreeMap::new(),
                work_package_spec_root: &initial.1,
                attempt_root: &facts.attempt_initial_root,
            },
        })
    }

    pub(super) fn view(&self) -> &FindingPolicyViewV1<'a> {
        &self.view
    }

    pub(super) fn advance_before(&mut self, sequence: u64) -> Result<(), FindingErrorV1> {
        self.advance_until((sequence, false))
    }

    pub(super) fn advance_to_head(&mut self) -> Result<(), FindingErrorV1> {
        self.advance_until((self.facts.head_sequence, true))
    }

    fn advance_until(&mut self, boundary: (u64, bool)) -> Result<(), FindingErrorV1> {
        if boundary < self.boundary || boundary > (self.facts.head_sequence, true) {
            return Err(FindingErrorV1::upstream());
        }
        let visible = |sequence| sequence < boundary.0 || (boundary.1 && sequence == boundary.0);
        while let Some(fact) = self.facts.selections.get(self.selection_pos) {
            if !visible(fact.sequence) {
                break;
            }
            self.view
                .obligations
                .observe_selection(&fact.selected_plan)?;
            self.selection_pos += 1;
        }
        while let Some(fact) = self.facts.approvals.get(self.approval_pos) {
            if !visible(fact.sequence()) {
                break;
            }
            let readiness = fact.readiness();
            self.view.obligations.observe_approval(readiness);
            self.approval_pos += 1;
        }
        while let Some(fact) = self.facts.accepted.get(self.accepted_pos) {
            if !visible(fact.sequence()) {
                break;
            }
            self.view
                .accepted
                .insert(fact.readiness().attempt_id().clone(), fact.readiness());
            self.accepted_pos += 1;
        }
        while let Some((sequence, root)) = self
            .facts
            .work_package_spec_state_roots
            .get(self.work_package_root_pos)
        {
            if !visible(*sequence) {
                break;
            }
            self.view.work_package_spec_root = root;
            self.work_package_root_pos += 1;
        }
        while let Some(fact) = self.facts.attempt_events.get(self.attempt_pos) {
            if !visible(fact.sequence) {
                break;
            }
            self.view.attempt_root = &fact.state_root;
            self.view
                .attempts
                .insert(fact.baseline.attempt_id().clone(), fact);
            self.attempt_pos += 1;
        }
        self.boundary = boundary;
        Ok(())
    }
}

impl<'a> FindingPolicyViewV1<'a> {
    pub(super) fn for_record(
        facts: &'a FindingRecordPolicyFactsV1,
    ) -> Result<Self, FindingErrorV1> {
        Ok(Self {
            obligations: FindingObligationViewV1::from_head(&facts.head)?,
            accepted: facts
                .accepted
                .iter()
                .map(|(id, readiness)| (id.clone(), readiness))
                .collect(),
            attempts: facts
                .attempts
                .iter()
                .map(|(id, event)| (id.clone(), event))
                .collect(),
            work_package_spec_root: &facts.head.work_package_spec_state_root,
            attempt_root: &facts.attempt_root,
        })
    }
    pub(super) fn work_package_spec_state_root(&self) -> &'a Sha256Digest {
        self.work_package_spec_root
    }
    pub(super) fn attempt_state_root(&self) -> &'a Sha256Digest {
        self.attempt_root
    }

    pub(super) fn attempt_event(&self, id: &AttemptId) -> Option<&'a FindingAttemptEventFactV1> {
        self.attempts.get(id).copied()
    }

    pub(super) fn attempt_baseline(&self, id: &AttemptId) -> Option<&'a FindingAttemptBaselineV1> {
        self.attempt_event(id).map(|event| &event.baseline)
    }

    pub(super) fn accepted_readiness(
        &self,
        id: &AttemptId,
    ) -> Option<&'a crate::AttemptReadinessV1> {
        let readiness = self.accepted.get(id).copied()?;
        let latest = self.attempt_baseline(id)?;
        (latest.attempt_state() == AttemptState::Accepted
            && latest.attempt_record_root() == readiness.accepted_record_root())
        .then_some(readiness)
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct FindingGate;

impl FindingPolicyViewV1<'_> {
    /// One policy for current quote production and strict before-event replay.
    pub(super) fn validate_v2_quote(
        &self,
        state: &FindingStateV1,
        saved_baseline: Option<&FindingAttemptBaselineV1>,
        quote: &FindingMutationQuoteV1,
        checked_active_root: &Sha256Digest,
    ) -> Result<FindingRecordV1, FindingErrorV1> {
        let previous = state.records.get(quote.finding_id());
        self.validate_record_quote(
            &state.project_id,
            &state.state_root,
            previous,
            saved_baseline,
            quote,
            checked_active_root,
        )
    }

    pub(super) fn validate_record_quote(
        &self,
        project: &keelume_model::ProjectId,
        root: &Sha256Digest,
        previous: Option<&FindingRecordV1>,
        saved_baseline: Option<&FindingAttemptBaselineV1>,
        quote: &FindingMutationQuoteV1,
        checked_active_root: &Sha256Digest,
    ) -> Result<FindingRecordV1, FindingErrorV1> {
        if quote.schema_version != 2
            || project != self.obligations.project_id
            || quote.basis.project_id != *self.obligations.project_id
            || &quote.expected_finding_state_root != root
            || quote.finding_id() != command_finding_id(quote.command())
            || quote.basis.finding_record_root.as_ref()
                != previous.map(|record| record.record_root())
            || quote.basis.active_root != *checked_active_root
            || quote.basis.work_package_spec_state_root != *self.work_package_spec_state_root()
            || quote.basis.attempt_state_root.as_ref() != Some(self.attempt_state_root())
            || quote.command_root != roots::command_root(quote.command())?
            || quote.quote_root != roots::quote_root(quote)?
        {
            return Err(FindingErrorV1::upstream());
        }
        self.obligations
            .require_current_plan(&quote.basis.plan_ref)?;
        let record = match quote.command() {
            FindingCommandV1::Record { draft, origin_role } => {
                if previous.is_some() {
                    return Err(local(
                        FindingErrorCodeV1::DuplicateFinding,
                        FindingObjectKeyV1::Finding {
                            finding_id: Some(draft.finding_id.clone()),
                        },
                    ));
                }
                self.obligations
                    .require_active_work_package(&draft.plan_ref, &draft.work_package_spec_ref)?;
                let work_package =
                    policy_work_package(&self.obligations, &draft.work_package_spec_ref)?;
                let mut ids = draft.acceptance_ids.clone();
                ids.sort();
                ids.dedup();
                if ids != draft.acceptance_ids
                    || (draft.category == FindingCategory::CurrentAcBlocker) != !ids.is_empty()
                    || ids
                        .iter()
                        .any(|id| !work_package.acceptance.iter().any(|ac| &ac.id == id))
                {
                    return Err(local(
                        FindingErrorCodeV1::CategoryBasisMismatch,
                        FindingObjectKeyV1::Finding {
                            finding_id: Some(draft.finding_id.clone()),
                        },
                    ));
                }
                let origin = draft
                    .origin_attempt_id
                    .as_ref()
                    .and_then(|id| self.attempt_event(id));
                if origin
                    .is_some_and(|event| event.identity.project_id != *self.obligations.project_id)
                    || saved_baseline.is_some()
                    || quote.basis.origin_attempt_baseline.as_ref()
                        != origin.map(|event| &event.baseline)
                {
                    return Err(FindingErrorV1::upstream());
                }
                let origin_state = super::compiler::classification_origin_from_event(
                    quote.actor(),
                    draft,
                    *origin_role,
                    origin,
                )?;
                super::compiler::classified_record_from_origin_state(
                    quote.actor(),
                    draft,
                    *origin_role,
                    origin_state,
                )?
            }
            _ => {
                if quote.basis.origin_attempt_baseline.as_ref() != saved_baseline {
                    return Err(FindingErrorV1::upstream());
                }
                previous.cloned().ok_or_else(|| {
                    local(
                        FindingErrorCodeV1::UnknownFinding,
                        FindingObjectKeyV1::Finding {
                            finding_id: Some(quote.finding_id.clone()),
                        },
                    )
                })?
            }
        };
        if quote.basis.work_package_spec_ref != record.work_package_spec_ref
            || quote.affected_attempt_ids != self.affected_attempt_ids(&record, quote.command())?
        {
            return Err(FindingErrorV1::upstream());
        }
        let expected_readiness = match quote.command() {
            FindingCommandV1::Resolve {
                proof: FindingResolutionProofV1::AcceptedAttempt { attempt_id },
                ..
            } => Some(readiness_snapshot(
                self.accepted_readiness(attempt_id).ok_or_else(|| {
                    local(
                        FindingErrorCodeV1::ResolutionNotAccepted,
                        FindingObjectKeyV1::Attempt {
                            attempt_id: Some(attempt_id.clone()),
                        },
                    )
                })?,
            )),
            _ => None,
        };
        if quote.resolution_readiness != expected_readiness {
            return Err(FindingErrorV1::upstream());
        }
        self.validate_policy_command(
            &record,
            saved_baseline,
            quote.command(),
            expected_readiness.as_ref(),
        )?;
        Ok(record)
    }

    pub(super) fn affected_attempt_ids(
        &self,
        record: &FindingRecordV1,
        command: &FindingCommandV1,
    ) -> Result<Vec<AttemptId>, FindingErrorV1> {
        if record.severity != FindingSeverity::Blocking
            || !matches!(
                command,
                FindingCommandV1::Record { .. }
                    | FindingCommandV1::Resolve { .. }
                    | FindingCommandV1::Disposition {
                        decision: FindingDispositionDraftV1::Invalidate { .. },
                        ..
                    }
            )
        {
            return Ok(Vec::new());
        }
        let mut affected = Vec::new();
        for (id, event) in &self.attempts {
            if event.baseline.attempt_state() != AttemptState::InProgress {
                continue;
            }
            let applies = match record.impact {
                FindingImpactV1::Plan => event.identity.plan_ref == record.plan_ref,
                FindingImpactV1::WorkPackage => {
                    event.identity.work_package_spec_ref.work_package_id
                        == record.work_package_spec_ref.work_package_id
                        && self
                            .obligations
                            .selected_work_package_present(record, &event.identity.plan_ref)?
                }
                FindingImpactV1::None => false,
            };
            if applies {
                affected.push(id.clone());
            }
        }
        Ok(affected)
    }

    fn validate_policy_command(
        &self,
        record: &FindingRecordV1,
        baseline: Option<&FindingAttemptBaselineV1>,
        command: &FindingCommandV1,
        readiness: Option<&FindingAttemptReadinessV1>,
    ) -> Result<(), FindingErrorV1> {
        match command {
            FindingCommandV1::Record { .. } => Ok(()),
            FindingCommandV1::Disposition { decision, .. } => {
                let next = match decision {
                    FindingDispositionDraftV1::Defer { .. } => FindingState::Deferred,
                    FindingDispositionDraftV1::Promote { .. } => FindingState::Promoted,
                    FindingDispositionDraftV1::Invalidate { .. } => FindingState::Invalidated,
                };
                if record.severity == FindingSeverity::Blocking && next != FindingState::Invalidated
                {
                    return Err(illegal(record.finding_id()));
                }
                reducer::transition(&mut record.clone(), next)
            }
            FindingCommandV1::Reopen { .. } => {
                reducer::transition(&mut record.clone(), FindingState::Open)
            }
            FindingCommandV1::LinkCorrective { target, .. } => {
                self.require_open_blocking(record)?;
                match target {
                    FindingCorrectiveTargetV1::WorkPackageSpec {
                        approved_work_package_spec_ref: target,
                    } => {
                        self.obligations
                            .validate_corrective_target(record, target)?;
                        if record.correction_mode != FindingCorrectionModeV1::CurrentAttempt
                            || record.corrective_work_package_spec_ref.is_some()
                        {
                            return Ok(());
                        }
                        let baseline =
                            baseline.ok_or_else(|| command_not_allowed(record.finding_id()))?;
                        let origin = record
                            .origin_attempt_id
                            .as_ref()
                            .and_then(|id| self.attempt_event(id))
                            .ok_or_else(|| command_not_allowed(record.finding_id()))?;
                        if super::compiler::post_finding_aborted_event(baseline, origin) {
                            return Ok(());
                        }
                        let accepted = self
                            .accepted_readiness(baseline.attempt_id())
                            .map(readiness_snapshot)
                            .ok_or_else(|| command_not_allowed(record.finding_id()))?;
                        if !super::compiler::post_finding_accepted_event(
                            baseline, origin, &accepted,
                        ) {
                            return Err(command_not_allowed(record.finding_id()));
                        }
                        self.obligations
                            .work_package_successor(target, record.work_package_spec_ref())
                    }
                    FindingCorrectiveTargetV1::Plan {
                        approved_plan_ref: target,
                    } => {
                        if record.corrective_plan_ref.is_some()
                            || record.corrective_work_package_spec_ref.is_some()
                        {
                            return Err(command_not_allowed(record.finding_id()));
                        }
                        if record.correction_mode != FindingCorrectionModeV1::PlanRevision
                            || target == record.plan_ref()
                        {
                            return Err(local(
                                FindingErrorCodeV1::CorrectivePlanMismatch,
                                FindingObjectKeyV1::Plan {
                                    plan_ref: Some(target.clone()),
                                },
                            ));
                        }
                        self.obligations.require_current_plan(target)
                    }
                }
            }
            FindingCommandV1::Resolve { proof, .. } => {
                self.require_open_blocking(record)?;
                match proof {
                    FindingResolutionProofV1::AcceptedAttempt { attempt_id } => self
                        .validate_policy_resolution(
                            record,
                            baseline,
                            attempt_id,
                            readiness.ok_or_else(|| resolution_mismatch(attempt_id))?,
                        ),
                    FindingResolutionProofV1::ApprovedPlan { plan_ref } => {
                        if record.correction_mode != FindingCorrectionModeV1::PlanRevision
                            || record.corrective_plan_ref.as_ref() != Some(plan_ref)
                            || plan_ref == record.plan_ref()
                        {
                            return Err(local(
                                FindingErrorCodeV1::ResolutionPlanMismatch,
                                FindingObjectKeyV1::Plan {
                                    plan_ref: Some(plan_ref.clone()),
                                },
                            ));
                        }
                        self.obligations
                            .require_current_plan(plan_ref)
                            .map_err(|_| {
                                local(
                                    FindingErrorCodeV1::ResolutionPlanNotCurrent,
                                    FindingObjectKeyV1::Plan {
                                        plan_ref: Some(plan_ref.clone()),
                                    },
                                )
                            })
                    }
                }
            }
        }
    }

    fn require_open_blocking(&self, record: &FindingRecordV1) -> Result<(), FindingErrorV1> {
        if record.state != FindingState::Open || record.severity != FindingSeverity::Blocking {
            return Err(command_not_allowed(record.finding_id()));
        }
        Ok(())
    }

    fn validate_policy_resolution(
        &self,
        record: &FindingRecordV1,
        baseline: Option<&FindingAttemptBaselineV1>,
        attempt_id: &AttemptId,
        readiness: &FindingAttemptReadinessV1,
    ) -> Result<(), FindingErrorV1> {
        let target = if let Some(target) = record.corrective_work_package_spec_ref.as_ref() {
            self.obligations.validate_linked_target(record, target)?;
            target
        } else if record.correction_mode == FindingCorrectionModeV1::CurrentAttempt {
            if record.origin_attempt_id.as_ref() != Some(attempt_id) {
                return Err(resolution_mismatch(attempt_id));
            }
            let baseline = baseline.ok_or_else(|| resolution_mismatch(attempt_id))?;
            let event = self
                .attempt_event(attempt_id)
                .ok_or_else(|| resolution_mismatch(attempt_id))?;
            if !super::compiler::post_finding_accepted_event(baseline, event, readiness) {
                return Err(local(
                    FindingErrorCodeV1::ResolutionNotAccepted,
                    FindingObjectKeyV1::Attempt {
                        attempt_id: Some(attempt_id.clone()),
                    },
                ));
            }
            self.obligations
                .require_active_work_package(record.plan_ref(), record.work_package_spec_ref())
                .map_err(|_| {
                    local(
                        FindingErrorCodeV1::ResolutionNotCurrent,
                        FindingObjectKeyV1::Attempt {
                            attempt_id: Some(attempt_id.clone()),
                        },
                    )
                })?;
            record.work_package_spec_ref()
        } else {
            return Err(resolution_mismatch(attempt_id));
        };
        let approval = self
            .obligations
            .approvals
            .get(&target.work_package_id)
            .copied()
            .ok_or_else(|| resolution_mismatch(attempt_id))?;
        if readiness.attempt_id() != attempt_id
            || readiness.project_id() != &*self.obligations.project_id
            || Some(readiness.plan_ref()) != self.obligations.selected_plan
            || readiness.work_package_spec_ref() != target
            || approval.work_package_spec_ref() != target
        {
            return Err(resolution_mismatch(attempt_id));
        }
        Ok(())
    }
}

impl<'a> FindingObligationViewV1<'a> {
    fn new(
        project_id: &'a keelume_model::ProjectId,
        plans: &'a BTreeMap<PolicyRevisionKey, FindingPlanPolicyFactV1>,
        work_package_specs: &'a BTreeMap<PolicyRevisionKey, FindingWorkPackagePolicyFactV1>,
    ) -> Result<Self, FindingErrorV1> {
        Ok(Self {
            project_id,
            plans,
            work_package_specs,
            plan_lineage: policy_lineage(
                plans
                    .values()
                    .map(|fact| {
                        (
                            policy_plan_key(&fact.reference),
                            fact.previous.as_ref().map(policy_plan_key),
                        )
                    })
                    .collect(),
            )?,
            work_package_lineage: policy_lineage(
                work_package_specs
                    .values()
                    .map(|fact| {
                        (
                            policy_work_package_key(&fact.reference),
                            fact.previous.as_ref().map(policy_work_package_key),
                        )
                    })
                    .collect(),
            )?,
            selected_plan: None,
            selected_history: BTreeSet::new(),
            selected_work_package_memberships: BTreeMap::new(),
            approvals: BTreeMap::new(),
        })
    }

    fn from_head(facts: &'a FindingHeadFactsV1) -> Result<Self, FindingErrorV1> {
        let mut view = Self::new(&facts.project_id, &facts.plans, &facts.work_package_specs)?;
        for selection in &facts.selections {
            view.observe_selection(&selection.selected_plan)?;
        }
        for approval in &facts.approvals {
            view.observe_approval(approval.readiness());
        }
        Ok(view)
    }

    fn from_current_head(
        facts: &'a FindingHeadFactsV1,
        current: &FindingCurrentV1,
    ) -> Result<Self, FindingErrorV1> {
        if facts.project_id != current.project_id
            || facts.source.sequence != current.source.sequence
            || facts.source.event_digest != current.source.event_digest
        {
            return Err(FindingErrorV1::upstream());
        }
        Self::from_head(facts)
    }

    fn observe_approval(&mut self, readiness: &'a crate::WorkPackageSpecReadinessV1) {
        self.approvals.insert(
            readiness.work_package_spec_ref().work_package_id.clone(),
            readiness,
        );
    }

    fn observe_selection(&mut self, selected: &'a PlanRef) -> Result<(), FindingErrorV1> {
        self.selected_plan = Some(selected);
        self.selected_history.insert(policy_plan_key(selected));
        let plan = policy_plan(self, selected)?;
        let &(start, end) = self
            .plan_lineage
            .get(&policy_plan_key(selected))
            .ok_or_else(FindingErrorV1::upstream)?;
        for work_package in &plan.work_package_ids {
            let ranges = self
                .selected_work_package_memberships
                .entry((selected.plan_id.as_str().to_owned(), work_package.clone()))
                .or_default();
            if ranges
                .range(..=start)
                .next_back()
                .is_some_and(|(_, ancestor_end)| end <= *ancestor_end)
            {
                continue;
            }
            // Forest intervals can only nest or be disjoint. A newly
            // selected ancestor replaces any already selected descendants.
            while let Some((&child, _)) = ranges.range(start..=end).next() {
                ranges.remove(&child);
            }
            ranges.insert(start, end);
        }
        Ok(())
    }

    pub(super) fn selected_plan(&self) -> Option<&'a PlanRef> {
        self.selected_plan
    }
    pub(super) fn direct_readiness(
        &self,
        work_package: &WorkPackageId,
    ) -> Option<&'a crate::WorkPackageSpecReadinessV1> {
        let plan = self.selected_plan?;
        self.approvals
            .get(work_package)
            .copied()
            .filter(|readiness| readiness.plan_ref() == plan)
    }

    fn require_current_plan(&self, reference: &PlanRef) -> Result<(), FindingErrorV1> {
        if self.selected_plan != Some(reference)
            || policy_plan(self, reference)?.state != DeclarationState::Approved
        {
            return Err(local(
                FindingErrorCodeV1::PlanNotCurrent,
                FindingObjectKeyV1::Plan {
                    plan_ref: Some(reference.clone()),
                },
            ));
        }
        Ok(())
    }

    /// Raw active selection is global-latest by WorkPackageID. Same-Plan approval is
    /// deliberately a stricter, separate condition for corrective targets.
    fn require_active_work_package(
        &self,
        plan: &PlanRef,
        work_package: &WorkPackageSpecRef,
    ) -> Result<(), FindingErrorV1> {
        self.require_current_plan(plan)?;
        if !policy_plan(self, plan)?
            .work_package_ids
            .contains(&work_package.work_package_id)
            || policy_work_package(self, work_package)?.state != DeclarationState::Approved
            || self
                .approvals
                .get(&work_package.work_package_id)
                .map(|ready| ready.work_package_spec_ref())
                != Some(work_package)
        {
            return Err(local(
                FindingErrorCodeV1::WorkPackageSpecNotCurrent,
                FindingObjectKeyV1::WorkPackageSpec {
                    work_package_spec_ref: Some(work_package.clone()),
                },
            ));
        }
        Ok(())
    }

    // WorkPackage IDs identify repository obligations, not their approval-proof mode.
    // Selected Plans containing the same WorkPackage retain its unresolved obligations;
    // this does not grant cross-Plan corrective authority.
    fn selected_work_package_present(
        &self,
        record: &FindingRecordV1,
        plan: &PlanRef,
    ) -> Result<bool, FindingErrorV1> {
        let declaration = policy_plan(self, plan)?;
        Ok(self
            .selected_history
            .contains(&policy_plan_key(record.plan_ref()))
            && self.selected_history.contains(&policy_plan_key(plan))
            && declaration
                .work_package_ids
                .contains(&record.work_package_spec_ref.work_package_id))
    }

    fn selected_lineage_held_work_package(
        &self,
        work_package: &WorkPackageId,
        plan: &PlanRef,
    ) -> Result<bool, FindingErrorV1> {
        let &(start, end) = self
            .plan_lineage
            .get(&policy_plan_key(plan))
            .ok_or_else(FindingErrorV1::upstream)?;
        Ok(self
            .selected_work_package_memberships
            .get(&(plan.plan_id.as_str().to_owned(), work_package.clone()))
            .and_then(|ranges| ranges.range(..=start).next_back())
            .is_some_and(|(_, ancestor_end)| end <= *ancestor_end))
    }

    /// Structural precheck. First-link CurrentAttempt additionally needs its
    /// checked post-Finding abort/acceptance evidence before authorization.
    pub(super) fn validate_corrective_target(
        &self,
        record: &FindingRecordV1,
        target: &WorkPackageSpecRef,
    ) -> Result<(), FindingErrorV1> {
        self.check_work_package_target(record, target, true)
    }

    pub(super) fn validate_linked_target(
        &self,
        record: &FindingRecordV1,
        target: &WorkPackageSpecRef,
    ) -> Result<(), FindingErrorV1> {
        if record.corrective_work_package_spec_ref.as_ref() != Some(target) {
            return Err(lineage_mismatch(target));
        }
        self.check_work_package_target(record, target, false)
    }

    fn check_work_package_target(
        &self,
        record: &FindingRecordV1,
        target: &WorkPackageSpecRef,
        replacing_link: bool,
    ) -> Result<(), FindingErrorV1> {
        if record.state != FindingState::Open
            || record.severity != FindingSeverity::Blocking
            || record.impact != FindingImpactV1::WorkPackage
        {
            return Err(command_not_allowed(record.finding_id()));
        }
        if target.work_package_id != record.work_package_spec_ref.work_package_id
            || record.corrective_plan_ref.is_some()
            || !matches!(
                record.correction_mode,
                FindingCorrectionModeV1::CurrentAttempt
                    | FindingCorrectionModeV1::NewWorkPackageRevision
            )
        {
            return Err(local(
                FindingErrorCodeV1::CorrectiveWorkPackageMismatch,
                FindingObjectKeyV1::WorkPackageSpec {
                    work_package_spec_ref: Some(target.clone()),
                },
            ));
        }
        let plan = self.selected_plan.ok_or_else(FindingErrorV1::upstream)?;
        if !self
            .selected_history
            .contains(&policy_plan_key(record.plan_ref()))
            || !self.plan_descends(plan, record.plan_ref())
        {
            return Err(lineage_mismatch(target));
        }
        let work_package = policy_work_package(self, target)?;
        if policy_plan(self, plan)?.state != DeclarationState::Approved
            || work_package.state != DeclarationState::Approved
            || work_package.plan_ref != *plan
            || self
                .direct_readiness(&target.work_package_id)
                .map(|ready| ready.work_package_spec_ref())
                != Some(target)
        {
            return Err(local(
                FindingErrorCodeV1::WorkPackageSpecNotCurrent,
                FindingObjectKeyV1::WorkPackageSpec {
                    work_package_spec_ref: Some(target.clone()),
                },
            ));
        }
        if !policy_obligations_match(self, record, plan, target)? {
            return Err(local(
                FindingErrorCodeV1::CorrectiveWorkPackageMismatch,
                FindingObjectKeyV1::WorkPackageSpec {
                    work_package_spec_ref: Some(target.clone()),
                },
            ));
        }
        if target != record.work_package_spec_ref()
            || record.correction_mode == FindingCorrectionModeV1::NewWorkPackageRevision
        {
            self.work_package_successor(target, record.work_package_spec_ref())?;
        }
        if replacing_link && let Some(previous) = record.corrective_work_package_spec_ref.as_ref() {
            self.work_package_successor(target, previous)?;
            if !self.plan_descends(plan, &policy_work_package(self, previous)?.plan_ref) {
                return Err(lineage_mismatch(target));
            }
        }
        Ok(())
    }

    fn plan_descends(&self, target: &PlanRef, ancestor: &PlanRef) -> bool {
        policy_descends(
            &self.plan_lineage,
            &policy_plan_key(target),
            &policy_plan_key(ancestor),
        )
    }

    pub(super) fn work_package_successor(
        &self,
        target: &WorkPackageSpecRef,
        ancestor: &WorkPackageSpecRef,
    ) -> Result<(), FindingErrorV1> {
        if target == ancestor || target.revision.get() <= ancestor.revision.get() {
            return Err(local(
                FindingErrorCodeV1::CorrectiveRevisionNotNewer,
                FindingObjectKeyV1::WorkPackageSpec {
                    work_package_spec_ref: Some(target.clone()),
                },
            ));
        }
        if !policy_descends(
            &self.work_package_lineage,
            &policy_work_package_key(target),
            &policy_work_package_key(ancestor),
        ) {
            return Err(lineage_mismatch(target));
        }
        Ok(())
    }
}

pub(super) fn policy_plan_key(reference: &PlanRef) -> PolicyRevisionKey {
    (
        reference.plan_id.as_str().to_owned(),
        reference.revision.get(),
    )
}

/// Normalized relevant obligations; this does not establish approval or lineage.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub(super) struct FindingObligationBasisV1 {
    work_package_id: WorkPackageId,
    acceptance: Vec<keelume_model::AcceptanceCriterion>,
    requirements: Vec<keelume_model::RequirementClaim>,
    owned_requirements: Option<Vec<keelume_model::RequirementId>>,
}

impl FindingObligationBasisV1 {
    pub(super) fn from_values(
        category: FindingCategory,
        acceptance_ids: &[keelume_model::AcceptanceId],
        work_package_id: &WorkPackageId,
        acceptance: &[keelume_model::AcceptanceCriterion],
        owned_requirements: &[keelume_model::RequirementId],
        requirements: &[keelume_model::RequirementClaim],
    ) -> Option<Self> {
        let by_ac = acceptance
            .iter()
            .map(|ac| (&ac.id, ac))
            .collect::<BTreeMap<_, _>>();
        let selected_ids = match category {
            FindingCategory::CurrentAcBlocker if !acceptance_ids.is_empty() => {
                acceptance_ids.iter().collect::<BTreeSet<_>>()
            }
            FindingCategory::SafetyOrIntegrity if acceptance_ids.is_empty() => {
                by_ac.keys().copied().collect::<BTreeSet<_>>()
            }
            _ => return None,
        };
        let mut selected_acceptance = Vec::with_capacity(selected_ids.len());
        let mut relevant_requirements = BTreeSet::new();
        for id in selected_ids {
            let mut row = (**by_ac.get(id)?).clone();
            row.requirement_ids.sort();
            row.requirement_ids.dedup();
            relevant_requirements.extend(row.requirement_ids.iter().cloned());
            selected_acceptance.push(row);
        }
        let owned_requirements = if category == FindingCategory::SafetyOrIntegrity {
            let owned = owned_requirements.iter().cloned().collect::<BTreeSet<_>>();
            let plan_owned = requirements
                .iter()
                .filter(|requirement| &requirement.owner_work_package_id == work_package_id)
                .map(|requirement| requirement.id.clone())
                .collect::<BTreeSet<_>>();
            if owned != plan_owned {
                return None;
            }
            relevant_requirements.extend(owned.iter().cloned());
            Some(owned.into_iter().collect())
        } else {
            None
        };
        let by_requirement = requirements
            .iter()
            .map(|requirement| (&requirement.id, requirement))
            .collect::<BTreeMap<_, _>>();
        let selected_requirements = relevant_requirements
            .iter()
            .map(|id| by_requirement.get(id).map(|row| (**row).clone()))
            .collect::<Option<Vec<_>>>()?;
        Some(Self {
            work_package_id: work_package_id.clone(),
            acceptance: selected_acceptance,
            requirements: selected_requirements,
            owned_requirements,
        })
    }

    /// Validate retained shape/normalization, not current upstream admission.
    pub(super) fn from_saved(
        category: FindingCategory,
        acceptance_ids: &[keelume_model::AcceptanceId],
        value: &serde_json::Value,
    ) -> Result<Self, FindingErrorV1> {
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Raw {
            work_package_id: String,
            acceptance: Vec<serde_json::Value>,
            requirements: Vec<serde_json::Value>,
            owned_requirements: Option<Vec<String>>,
        }
        let invalid = FindingErrorV1::canonicalization;
        let raw: Raw = serde_json::from_value(value.clone()).map_err(|_| invalid())?;
        let work_package_id = WorkPackageId::new(raw.work_package_id).map_err(|_| invalid())?;
        let acceptance = raw
            .acceptance
            .iter()
            .map(|row| {
                keelume_model::AcceptanceCriterion::from_json_v1(&super::roots::canonical_bytes(
                    row,
                )?)
                .map_err(|_| invalid())
            })
            .collect::<Result<Vec<_>, _>>()?;
        let requirements = raw
            .requirements
            .iter()
            .map(|row| {
                keelume_model::RequirementClaim::from_json_v1(&super::roots::canonical_bytes(row)?)
                    .map_err(|_| invalid())
            })
            .collect::<Result<Vec<_>, _>>()?;
        let owned = raw
            .owned_requirements
            .unwrap_or_default()
            .into_iter()
            .map(|id| keelume_model::RequirementId::new(id).map_err(|_| invalid()))
            .collect::<Result<Vec<_>, _>>()?;
        let result = Self::from_values(
            category,
            acceptance_ids,
            &work_package_id,
            &acceptance,
            &owned,
            &requirements,
        )
        .ok_or_else(invalid)?;
        if serde_json::to_value(&result).map_err(|_| invalid())? != *value {
            return Err(invalid());
        }
        Ok(result)
    }

    pub(super) fn work_package_id(&self) -> &WorkPackageId {
        &self.work_package_id
    }
}

fn policy_obligations_match(
    view: &FindingObligationViewV1<'_>,
    record: &FindingRecordV1,
    target_plan_ref: &PlanRef,
    target_ref: &WorkPackageSpecRef,
) -> Result<bool, FindingErrorV1> {
    let source_plan = policy_plan(view, record.plan_ref())?;
    let target_plan = policy_plan(view, target_plan_ref)?;
    let source = policy_work_package(view, record.work_package_spec_ref())?;
    let target = policy_work_package(view, target_ref)?;
    if source.reference.work_package_id != target.reference.work_package_id
        || source.state != DeclarationState::Approved
        || target.state != DeclarationState::Approved
    {
        return Ok(false);
    }
    let source_basis = FindingObligationBasisV1::from_values(
        record.category,
        &record.acceptance_ids,
        &source.reference.work_package_id,
        &source.acceptance,
        &source.owned_requirements,
        &source_plan.requirements,
    );
    let target_basis = FindingObligationBasisV1::from_values(
        record.category,
        &record.acceptance_ids,
        &target.reference.work_package_id,
        &target.acceptance,
        &target.owned_requirements,
        &target_plan.requirements,
    );
    Ok(matches!(
        (source_basis, target_basis),
        (Some(source), Some(target)) if source == target
    ))
}
fn policy_work_package_key(reference: &WorkPackageSpecRef) -> PolicyRevisionKey {
    (
        reference.work_package_id.as_str().to_owned(),
        reference.revision.get(),
    )
}
fn policy_plan<'a>(
    view: &FindingObligationViewV1<'a>,
    reference: &PlanRef,
) -> Result<&'a FindingPlanPolicyFactV1, FindingErrorV1> {
    view.plans
        .get(&policy_plan_key(reference))
        .ok_or_else(FindingErrorV1::upstream)
}
fn policy_work_package<'a>(
    view: &FindingObligationViewV1<'a>,
    reference: &WorkPackageSpecRef,
) -> Result<&'a FindingWorkPackagePolicyFactV1, FindingErrorV1> {
    view.work_package_specs
        .get(&policy_work_package_key(reference))
        .ok_or_else(FindingErrorV1::upstream)
}

fn policy_descends(
    index: &PolicyLineage,
    target: &PolicyRevisionKey,
    ancestor: &PolicyRevisionKey,
) -> bool {
    if target.0 != ancestor.0 {
        return false;
    }
    match (index.get(target), index.get(ancestor)) {
        (Some((start, end)), Some((parent_start, parent_end))) => {
            parent_start <= start && end <= parent_end
        }
        _ => false,
    }
}

// Two fixed predecessor forests; no generic graph or replay framework.
fn policy_lineage(
    nodes: BTreeMap<PolicyRevisionKey, Option<PolicyRevisionKey>>,
) -> Result<PolicyLineage, FindingErrorV1> {
    let mut children = BTreeMap::<PolicyRevisionKey, Vec<PolicyRevisionKey>>::new();
    let mut roots = Vec::new();
    for (key, previous) in &nodes {
        if let Some(previous) = previous {
            if previous.0 != key.0 || previous.1 >= key.1 || !nodes.contains_key(previous) {
                return Err(FindingErrorV1::upstream());
            }
            children
                .entry(previous.clone())
                .or_default()
                .push(key.clone());
        } else {
            roots.push(key.clone());
        }
    }
    let mut index = PolicyLineage::new();
    let mut entered = 0usize;
    for root in roots {
        let mut stack = vec![(root, false)];
        while let Some((key, exiting)) = stack.pop() {
            if exiting {
                index.get_mut(&key).ok_or_else(FindingErrorV1::upstream)?.1 = entered;
                continue;
            }
            entered = entered
                .checked_add(1)
                .ok_or_else(FindingErrorV1::upstream)?;
            if index.insert(key.clone(), (entered, 0)).is_some() {
                return Err(FindingErrorV1::upstream());
            }
            stack.push((key.clone(), true));
            for child in children.remove(&key).unwrap_or_default().into_iter().rev() {
                stack.push((child, false));
            }
        }
    }
    if index.len() != nodes.len() {
        return Err(FindingErrorV1::upstream());
    }
    Ok(index)
}

impl FindingCompiler {
    /// Seal only after complete predecessor forests and selection/approval
    /// observations have passed the same admission as normal head evaluation.
    pub fn read_obligations(
        facts: &FindingHeadFactsV1,
        current: &FindingCurrentV1,
        current_plan: &PlanRef,
        selected_work_package_specs: &[WorkPackageSpecRef],
    ) -> Result<(FindingReadObligationsV1, FindingHeadEvaluationV1), FindingErrorV1> {
        let view = FindingObligationViewV1::from_current_head(facts, current)?;
        let evaluation =
            read_obligation_evaluation(&view, current, current_plan, selected_work_package_specs)?;
        let basis = FindingReadObligationsV1::retain(
            &view,
            current.source(),
            current.active_records(),
            current_plan,
            selected_work_package_specs,
        );
        Ok((basis, evaluation))
    }

    /// Head facts consume one genuine sealed Finding replay as a record bridge.
    /// This wrapper does not make that record producer incremental.
    pub fn evaluate_head_from_replay(
        facts: &FindingHeadFactsV1,
        replay: &FindingReplayV1,
        current_plan: &PlanRef,
        selected_work_package_specs: &[WorkPackageSpecRef],
    ) -> Result<FindingHeadEvaluationV1, FindingErrorV1> {
        if facts.project_id != replay.state.project_id
            || facts.source.sequence != replay.events.last().map_or(0, |event| event.sequence)
            || facts.source.event_digest
                != replay.events.last().map(|event| event.event_digest.clone())
        {
            return Err(FindingErrorV1::upstream());
        }
        let view = FindingObligationViewV1::from_head(facts)?;
        Ok(FindingHeadEvaluationV1 {
            project_id: facts.project_id.clone(),
            current_plan_ref: current_plan.clone(),
            source: facts.source.clone(),
            finding_state_root: replay.state.state_root.clone(),
            decisions: view.evaluate(
                replay.state.records(),
                current_plan,
                selected_work_package_specs,
            )?,
        })
    }

    /// Head evaluation from a sealed active-only owner, using the same pure
    /// obligation decisions as Full. No historical state or fingerprint is forged.
    pub fn evaluate_head_current(
        facts: &FindingHeadFactsV1,
        current: &FindingCurrentV1,
        current_plan: &PlanRef,
        selected_work_package_specs: &[WorkPackageSpecRef],
    ) -> Result<FindingHeadEvaluationV1, FindingErrorV1> {
        let view = FindingObligationViewV1::from_current_head(facts, current)?;
        read_obligation_evaluation(&view, current, current_plan, selected_work_package_specs)
    }

    /// Current blockers for the same complete source. The caller supplies its
    /// checked direct/effective selection; this does not infer carried proof.
    pub fn evaluate_current(
        facts: &FindingPolicyFactsV1,
        replay: &FindingReplayV1,
        current_plan: &PlanRef,
        selected_work_package_specs: &[WorkPackageSpecRef],
    ) -> Result<FindingEvaluationV1, FindingErrorV1> {
        facts.validate_event_source(replay.state.project_id(), &replay.events)?;
        let mut cursor = FindingPolicyCursorV1::new(facts)?;
        cursor.advance_to_head()?;
        let result = cursor.view().obligations.evaluate(
            replay.state.records(),
            current_plan,
            selected_work_package_specs,
        )?;
        Ok(FindingEvaluationV1 {
            project_id: facts.project_id.clone(),
            current_plan_ref: current_plan.clone(),
            head_sequence: facts.head_sequence,
            head_event_digest: facts.head_event_digest.clone(),
            event_source_root: facts.event_source_root.clone(),
            finding_state_root: replay.state.state_root.clone(),
            decisions: result,
        })
    }
}

impl FindingReadObligationsV1 {
    pub fn source(&self) -> &FindingSourceCut {
        &self.source
    }

    /// No I/O and no policy duplication. Unknown demand is a qualification
    /// miss, not false/empty and not a request to load individual owners.
    pub fn evaluate(
        &self,
        current: &FindingCurrentV1,
    ) -> Option<Result<(Self, FindingHeadEvaluationV1), FindingErrorV1>> {
        if current.project_id != self.project_id
            || current.source.sequence < self.source.sequence
            || (current.source.sequence == self.source.sequence && current.source != self.source)
        {
            return None;
        }
        let view = self.view();
        if !self.covers(current.active_records()) {
            return None;
        }
        Some(
            read_obligation_evaluation(
                &view,
                current,
                &self.current_plan,
                &self.selected_work_packages,
            )
            .map(|evaluation| {
                // Drop retired references on each refresh; never accumulate a
                // session-long historical catalog in the current view.
                let basis = Self::retain(
                    &view,
                    current.source(),
                    current.active_records(),
                    &self.current_plan,
                    &self.selected_work_packages,
                );
                (basis, evaluation)
            }),
        )
    }

    pub(super) fn covers<'a>(
        &self,
        records: impl IntoIterator<Item = &'a FindingRecordV1>,
    ) -> bool {
        let (plans, work_packages, memberships) = read_obligation_demand(
            &self.work_packages,
            records,
            &self.current_plan,
            &self.selected_work_packages,
        );
        plans.is_subset(&self.known_plans)
            && work_packages.is_subset(&self.known_work_packages)
            && memberships.is_subset(&self.membership_work_packages)
    }

    pub(super) fn view(&self) -> FindingObligationViewV1<'_> {
        FindingObligationViewV1 {
            project_id: &self.project_id,
            plans: &self.plans,
            work_package_specs: &self.work_packages,
            // Preserve coordinates from the checked complete forests. Never
            // rebuild a forest from these intentionally pruned endpoint maps.
            plan_lineage: self.plan_lineage.clone(),
            work_package_lineage: self.work_package_lineage.clone(),
            selected_plan: Some(&self.current_plan),
            selected_history: self.selected_history.clone(),
            selected_work_package_memberships: self.selected_work_package_memberships.clone(),
            approvals: self
                .approvals
                .iter()
                .map(|(id, ready)| (id.clone(), ready))
                .collect(),
        }
    }

    pub(super) fn retain<'a>(
        view: &FindingObligationViewV1<'_>,
        source: &FindingSourceCut,
        records: impl IntoIterator<Item = &'a FindingRecordV1>,
        plan: &PlanRef,
        selected: &[WorkPackageSpecRef],
    ) -> Self {
        let (known_plans, known_work_packages, membership_work_packages) =
            read_obligation_demand(view.work_package_specs, records, plan, selected);
        let current_interval = view.plan_lineage.get(&policy_plan_key(plan));
        let selected_work_package_memberships = membership_work_packages
            .iter()
            .filter_map(|work_package| {
                let key = (plan.plan_id.as_str().to_owned(), work_package.clone());
                let &(start, end) = current_interval?;
                let (&ancestor_start, &ancestor_end) = view
                    .selected_work_package_memberships
                    .get(&key)?
                    .range(..=start)
                    .next_back()?;
                (end <= ancestor_end)
                    .then(|| (key, BTreeMap::from([(ancestor_start, ancestor_end)])))
            })
            .collect();
        Self {
            project_id: view.project_id.clone(),
            source: source.clone(),
            current_plan: plan.clone(),
            selected_work_packages: selected.to_vec(),
            plans: view
                .plans
                .iter()
                .filter(|(key, _)| known_plans.contains(*key))
                .map(|(key, fact)| (key.clone(), fact.clone()))
                .collect(),
            work_packages: view
                .work_package_specs
                .iter()
                .filter(|(key, _)| known_work_packages.contains(*key))
                .map(|(key, fact)| (key.clone(), fact.clone()))
                .collect(),
            plan_lineage: view
                .plan_lineage
                .iter()
                .filter(|(key, _)| known_plans.contains(*key))
                .map(|(key, interval)| (key.clone(), *interval))
                .collect(),
            work_package_lineage: view
                .work_package_lineage
                .iter()
                .filter(|(key, _)| known_work_packages.contains(*key))
                .map(|(key, interval)| (key.clone(), *interval))
                .collect(),
            selected_history: view
                .selected_history
                .intersection(&known_plans)
                .cloned()
                .collect(),
            selected_work_package_memberships,
            approvals: view
                .approvals
                .iter()
                .filter(|(id, _)| membership_work_packages.contains(*id))
                .map(|(id, ready)| (id.clone(), (*ready).clone()))
                .collect(),
            known_plans,
            known_work_packages,
            membership_work_packages,
        }
    }
}

fn read_obligation_demand<'a>(
    work_package_facts: &BTreeMap<PolicyRevisionKey, FindingWorkPackagePolicyFactV1>,
    records: impl IntoIterator<Item = &'a FindingRecordV1>,
    plan: &PlanRef,
    selected: &[WorkPackageSpecRef],
) -> (
    BTreeSet<PolicyRevisionKey>,
    BTreeSet<PolicyRevisionKey>,
    BTreeSet<WorkPackageId>,
) {
    let mut plans = BTreeSet::from([policy_plan_key(plan)]);
    let mut work_packages = selected
        .iter()
        .map(policy_work_package_key)
        .collect::<BTreeSet<_>>();
    let mut memberships = selected
        .iter()
        .map(|work_package| work_package.work_package_id.clone())
        .collect::<BTreeSet<_>>();
    for record in records {
        plans.insert(policy_plan_key(record.plan_ref()));
        work_packages.insert(policy_work_package_key(record.work_package_spec_ref()));
        memberships.insert(record.work_package_spec_ref.work_package_id.clone());
        if let Some(plan) = &record.corrective_plan_ref {
            plans.insert(policy_plan_key(plan));
        }
        if let Some(work_package) = &record.corrective_work_package_spec_ref {
            work_packages.insert(policy_work_package_key(work_package));
        }
    }
    for work_package in &work_packages {
        if let Some(fact) = work_package_facts.get(work_package) {
            plans.insert(policy_plan_key(&fact.plan_ref));
        }
    }
    (plans, work_packages, memberships)
}

fn read_obligation_evaluation(
    view: &FindingObligationViewV1<'_>,
    current: &FindingCurrentV1,
    plan: &PlanRef,
    selected: &[WorkPackageSpecRef],
) -> Result<FindingHeadEvaluationV1, FindingErrorV1> {
    Ok(FindingHeadEvaluationV1 {
        project_id: current.project_id.clone(),
        current_plan_ref: plan.clone(),
        source: crate::planning::draft::PlanningSourceCut {
            sequence: current.source.sequence,
            event_digest: current.source.event_digest.clone(),
        },
        finding_state_root: current.state_root.clone(),
        decisions: view.evaluate(current.active_records(), plan, selected)?,
    })
}

impl FindingObligationViewV1<'_> {
    pub(super) fn evaluate<'a>(
        &self,
        records: impl IntoIterator<Item = &'a FindingRecordV1>,
        current_plan: &PlanRef,
        selected_work_package_specs: &[WorkPackageSpecRef],
    ) -> Result<FindingDecisionsV1, FindingErrorV1> {
        let plan = policy_plan(self, current_plan)?;
        if self.selected_plan() != Some(current_plan) || plan.state != DeclarationState::Approved {
            return Err(local(
                FindingErrorCodeV1::PlanNotCurrent,
                FindingObjectKeyV1::Plan {
                    plan_ref: Some(current_plan.clone()),
                },
            ));
        }
        let mut selected = BTreeMap::new();
        for reference in selected_work_package_specs {
            let work_package = policy_work_package(self, reference)?;
            if work_package.state != DeclarationState::Approved
                || !plan.work_package_ids.contains(&reference.work_package_id)
                || selected
                    .insert(reference.work_package_id.clone(), reference)
                    .is_some()
            {
                return Err(FindingErrorV1::upstream());
            }
        }
        let mut active_plan_blocker_roots = Vec::new();
        let mut work_package_blockers = BTreeMap::new();
        let mut effective_finding_ids = BTreeSet::new();
        for record in records {
            if !super::replay::retains_active(record.state) {
                continue;
            }
            let selected_origin = self
                .selected_history
                .contains(&policy_plan_key(record.plan_ref()));
            let open_blocking =
                record.state == FindingState::Open && record.severity == FindingSeverity::Blocking;
            let plan_blocker = open_blocking && record.impact == FindingImpactV1::Plan;
            if !selected_origin
                || (!plan_blocker
                    && !self.selected_work_package_present(record, current_plan)?
                    && !self.plan_descends(current_plan, record.plan_ref())
                    && !self.selected_lineage_held_work_package(
                        &record.work_package_spec_ref.work_package_id,
                        current_plan,
                    )?)
            {
                continue;
            }
            effective_finding_ids.insert(record.finding_id.clone());
            if !open_blocking {
                continue;
            }
            if plan_blocker {
                active_plan_blocker_roots.push(record.record_root.clone());
                continue;
            }
            if record.impact != FindingImpactV1::WorkPackage {
                continue;
            }
            policy_plan(self, record.plan_ref())?;
            policy_work_package(self, record.work_package_spec_ref())?;
            let work_package_id = &record.work_package_spec_ref.work_package_id;
            let current = selected.get(work_package_id).copied();
            let compatibility = if !plan.work_package_ids.contains(work_package_id) {
                FindingWorkPackageCompatibilityV1::RemovedWorkPackage
            } else if let Some(current) = current {
                if policy_obligations_match(self, record, current_plan, current)? {
                    FindingWorkPackageCompatibilityV1::Exact
                } else {
                    FindingWorkPackageCompatibilityV1::ObligationDrift
                }
            } else {
                FindingWorkPackageCompatibilityV1::NoCurrentWorkPackageSpec
            };
            let corrective_target_current = compatibility
                == FindingWorkPackageCompatibilityV1::Exact
                && current.is_some_and(|target| {
                    record.corrective_work_package_spec_ref.as_ref() == Some(target)
                        && self
                            .check_work_package_target(record, target, false)
                            .is_ok()
                });
            work_package_blockers.insert(
                record.finding_id.clone(),
                FindingWorkPackageBlockerV1 {
                    finding_id: record.finding_id.clone(),
                    record_root: record.record_root.clone(),
                    work_package_id: work_package_id.clone(),
                    current_work_package_spec_ref: current.cloned(),
                    compatibility,
                    corrective_target_current,
                },
            );
        }
        active_plan_blocker_roots.sort();
        active_plan_blocker_roots.dedup();
        Ok(FindingDecisionsV1 {
            active_plan_blocker_roots,
            work_package_blockers,
            effective_finding_ids,
            selected_work_package_specs: selected
                .into_iter()
                .map(|(work_package, reference)| (work_package, reference.clone()))
                .collect(),
        })
    }
}

impl FindingGate {
    pub fn authorize_finding_command(
        actor: ActorRef,
        quote: &FindingMutationQuoteV1,
    ) -> Result<FindingActionAuthorizationV1, FindingErrorV1> {
        if actor != *quote.actor() {
            return Err(local(
                FindingErrorCodeV1::ActorMismatch,
                FindingObjectKeyV1::Actor { actor: Some(actor) },
            ));
        }
        let mut authorization = FindingActionAuthorizationV1 {
            actor,
            allowed_action: AllowedAction {
                kind: AllowedActionKind::DispositionFinding,
                subject: ObjectRef::Finding {
                    finding_id: quote.finding_id().clone(),
                },
            },
            mutation_quote_root: quote.quote_root().clone(),
            authorization_root: Sha256Digest::zero(),
        };
        authorization.authorization_root = roots::action_authorization_root(&authorization)?;
        Ok(authorization)
    }

    pub fn authorize_attempt_command(
        base_action: AllowedAction,
        intent: &ExecutionCommandIntentV1,
        gate: &FindingGateV1,
    ) -> Result<FindingAttemptAuthorizationV1, FindingErrorV1> {
        let attempt_id = gate
            .attempt_id
            .as_ref()
            .ok_or_else(command_not_allowed_action)?;
        if intent.attempt_id() != attempt_id
            || base_action.subject
                != (ObjectRef::Attempt {
                    attempt_id: attempt_id.clone(),
                })
        {
            return Err(command_not_allowed_action());
        }
        let (required_kind, allowed) = match intent {
            ExecutionCommandIntentV1::Start { .. } => (AllowedActionKind::StartAttempt, false),
            ExecutionCommandIntentV1::Checkpoint { .. } => (
                AllowedActionKind::CheckpointAttempt,
                gate.checkpoint_allowed,
            ),
            ExecutionCommandIntentV1::Submit { .. } => {
                (AllowedActionKind::SubmitAttempt, gate.submit_allowed)
            }
            ExecutionCommandIntentV1::RecordReview {
                verdict: ReviewVerdict::Pass,
                ..
            } => (AllowedActionKind::FinalizeReview, gate.submit_allowed),
            ExecutionCommandIntentV1::RecordReview {
                verdict: ReviewVerdict::ChangesRequested,
                ..
            } => (AllowedActionKind::FinalizeReview, true),
            ExecutionCommandIntentV1::Resume { .. } => {
                (AllowedActionKind::RecoverProject, gate.resume_allowed)
            }
            ExecutionCommandIntentV1::Abort { .. } => (AllowedActionKind::RecoverProject, true),
        };
        if base_action.kind != required_kind || !allowed {
            return Err(command_not_allowed_action());
        }
        authorize_attempt(base_action, gate)
    }

    pub fn authorize_lease_issue(gate: &FindingGateV1) -> Result<(), FindingErrorV1> {
        if gate.attempt_id.is_some() && gate.write_lease_allowed {
            Ok(())
        } else {
            Err(local(
                FindingErrorCodeV1::CommandNotAllowed,
                FindingObjectKeyV1::Action {
                    action: Some("write_lease".to_owned()),
                },
            ))
        }
    }
}

pub(super) fn authorize_pending_start_from_state(
    engine: &Engine,
    pending_start: &PendingStartCapsuleV1,
    state: &FindingStateV1,
    baselines: &BTreeMap<FindingId, Option<FindingAttemptBaselineV1>>,
    evaluation: &FindingEvaluationV1,
) -> Result<FindingAttemptAuthorizationV1, FindingErrorV1> {
    authorize_pending_start_from_records(
        FindingSelection::full(engine),
        pending_start,
        &state.project_id,
        &state.state_root,
        state.records.values().map(|record| {
            (
                record,
                baselines.get(record.finding_id()).and_then(Option::as_ref),
            )
        }),
        evaluation.current_plan_ref(),
        &evaluation.decisions,
    )
}

pub(super) fn authorize_pending_start_from_records<'a>(
    selection: FindingSelection<'_>,
    pending_start: &PendingStartCapsuleV1,
    project: &keelume_model::ProjectId,
    state_root: &Sha256Digest,
    records: impl Iterator<Item = (&'a FindingRecordV1, Option<&'a FindingAttemptBaselineV1>)>,
    current_plan: &PlanRef,
    decisions: &FindingDecisionsV1,
) -> Result<FindingAttemptAuthorizationV1, FindingErrorV1> {
    let quote = pending_start.quote();
    let capsule = pending_start.capsule();
    let expected_authorization = CapsuleService::authorize_pending_start(capsule, quote)
        .map_err(|_| FindingErrorV1::upstream())?;
    let intent = ExecutionCommandIntentV1::Start {
        attempt_id: quote.attempt_id().clone(),
    };
    let base_action =
        CapsuleService::authorize_attempt_command(capsule, capsule.actor_context(), &intent)
            .map_err(|_| command_not_allowed_action())?;
    if pending_start.authorization() != &expected_authorization
        || quote.actor() != capsule.actor_context().actor()
        || quote.project_id() != capsule.project_id()
        || quote.project_id() != project
        || capsule.project_id() != project
        || quote.plan_ref() != capsule.plan_ref()
        || quote.work_package_spec_ref() != capsule.work_package_spec_ref()
        || capsule.attempt_context().attempt_id() != quote.attempt_id()
        || capsule.attempt_context().quote_root() != Some(quote.quote_root())
    {
        return Err(command_not_allowed_action());
    }
    validate_current_selection(selection, quote.plan_ref(), quote.work_package_spec_ref())?;
    require_selected_work_package(
        current_plan,
        decisions,
        quote.plan_ref(),
        quote.work_package_spec_ref(),
    )?;
    let gate = gate_from_records(
        records,
        state_root,
        decisions,
        quote.plan_ref(),
        quote.work_package_spec_ref(),
        Some(quote.attempt_id()),
        None,
        true,
    )?;
    if !gate.write_lease_allowed || !gate.checkpoint_allowed || !gate.submit_allowed {
        return Err(command_not_allowed_action());
    }
    authorize_attempt(base_action, &gate)
}

pub(super) fn require_selected_work_package(
    current_plan: &PlanRef,
    decisions: &FindingDecisionsV1,
    plan: &PlanRef,
    work_package: &WorkPackageSpecRef,
) -> Result<(), FindingErrorV1> {
    if current_plan != plan
        || decisions
            .selected_work_package_specs
            .get(&work_package.work_package_id)
            != Some(work_package)
    {
        return Err(FindingErrorV1::upstream());
    }
    Ok(())
}

pub(super) fn validate_confirmation(
    envelope: &FindingCommandEnvelopeV1,
) -> Result<(), FindingErrorV1> {
    let required = matches!(
        envelope.mutation_quote.command(),
        FindingCommandV1::Disposition {
            decision: FindingDispositionDraftV1::Promote { .. }
                | FindingDispositionDraftV1::Invalidate { .. },
            ..
        } | FindingCommandV1::LinkCorrective {
            target: FindingCorrectiveTargetV1::Plan { .. },
            ..
        } | FindingCommandV1::Resolve {
            proof: FindingResolutionProofV1::ApprovedPlan { .. },
            ..
        }
    );
    if required != envelope.confirmation.is_some() {
        return Err(local(
            FindingErrorCodeV1::HumanConfirmationRequired,
            FindingObjectKeyV1::Finding {
                finding_id: Some(envelope.mutation_quote.finding_id().clone()),
            },
        ));
    }
    if let Some(confirmation) = &envelope.confirmation
        && (confirmation.actor() != envelope.mutation_quote.actor()
            || confirmation.mutation_quote_root() != envelope.mutation_quote.quote_root()
            || roots::confirmation_root(confirmation)? != *confirmation.confirmation_root())
    {
        return Err(local(
            FindingErrorCodeV1::HumanConfirmationMismatch,
            FindingObjectKeyV1::Finding {
                finding_id: Some(envelope.mutation_quote.finding_id().clone()),
            },
        ));
    }
    Ok(())
}

pub(super) fn validate_replayed_result(
    previous: Option<&FindingRecordV1>,
    command: &FindingCommandV1,
    resolution_readiness: Option<&FindingAttemptReadinessV1>,
    actor: &ActorRef,
    result: &FindingRecordV1,
) -> Result<(), FindingErrorV1> {
    let mut expected = match (previous, command) {
        (None, FindingCommandV1::Record { draft, origin_role }) => {
            if result.plan_ref() != &draft.plan_ref
                || result.work_package_spec_ref() != &draft.work_package_spec_ref
                || result.category != draft.category
                || result.origin_role != *origin_role
                || result.state != FindingState::Open
                || result.finding_id() != &draft.finding_id
                || result.origin_attempt_id() != &draft.origin_attempt_id
                || result.acceptance_ids() != &draft.acceptance_ids
                || result.summary() != &draft.summary
                || result.opened_by()
                    != draft
                        .review_origin
                        .as_ref()
                        .map_or(actor, |source| source.identity.reviewer())
                || result.review_origin() != &draft.review_origin
                || draft
                    .review_origin
                    .as_ref()
                    .is_some_and(|source| source.identity.transmitter() != actor)
                || result.corrective_plan_ref().is_some()
                || result.corrective_work_package_spec_ref().is_some()
                || result.disposition_note().is_some()
                || result.promotion_plan_ref().is_some()
                || result.resolution_attempt_id().is_some()
                || result.resolution_readiness_root().is_some()
            {
                return Err(FindingErrorV1::upstream());
            }
            validate_replayed_classification(draft, *origin_role, result)?;
            return Ok(());
        }
        (Some(previous), FindingCommandV1::Disposition { decision, .. }) => {
            let mut expected = previous.clone();
            match decision {
                FindingDispositionDraftV1::Defer { note } => {
                    reducer::transition(&mut expected, FindingState::Deferred)
                        .map_err(|_| FindingErrorV1::upstream())?;
                    expected.disposition_note = Some(note.clone());
                }
                FindingDispositionDraftV1::Promote { note, plan_ref } => {
                    reducer::transition(&mut expected, FindingState::Promoted)
                        .map_err(|_| FindingErrorV1::upstream())?;
                    expected.disposition_note = Some(note.clone());
                    expected.promotion_plan_ref = Some(plan_ref.clone());
                }
                FindingDispositionDraftV1::Invalidate { note } => {
                    reducer::transition(&mut expected, FindingState::Invalidated)
                        .map_err(|_| FindingErrorV1::upstream())?;
                    expected.disposition_note = Some(note.clone());
                }
            }
            expected
        }
        (Some(previous), FindingCommandV1::Reopen { note, .. }) => {
            let mut expected = previous.clone();
            reducer::transition(&mut expected, FindingState::Open)
                .map_err(|_| FindingErrorV1::upstream())?;
            expected.disposition_note = Some(note.clone());
            expected
        }
        (Some(previous), FindingCommandV1::LinkCorrective { target, .. }) => {
            let mut expected = previous.clone();
            match target {
                FindingCorrectiveTargetV1::WorkPackageSpec {
                    approved_work_package_spec_ref,
                } => {
                    expected.corrective_work_package_spec_ref =
                        Some(approved_work_package_spec_ref.clone());
                    expected.corrective_plan_ref = None;
                }
                FindingCorrectiveTargetV1::Plan { approved_plan_ref } => {
                    expected.corrective_plan_ref = Some(approved_plan_ref.clone());
                    expected.corrective_work_package_spec_ref = None;
                }
            }
            expected
        }
        (Some(previous), FindingCommandV1::Resolve { proof, .. }) => {
            let mut expected = previous.clone();
            reducer::transition(&mut expected, FindingState::Resolved)
                .map_err(|_| FindingErrorV1::upstream())?;
            match proof {
                FindingResolutionProofV1::AcceptedAttempt { attempt_id } => {
                    let readiness = resolution_readiness.ok_or_else(FindingErrorV1::upstream)?;
                    expected.resolution_attempt_id = Some(attempt_id.clone());
                    expected.resolution_readiness_root = Some(readiness.readiness_root().clone());
                }
                FindingResolutionProofV1::ApprovedPlan { plan_ref } => {
                    expected.corrective_plan_ref = Some(plan_ref.clone());
                    expected.resolution_attempt_id = None;
                    expected.resolution_readiness_root = None;
                }
            }
            expected
        }
        _ => return Err(FindingErrorV1::upstream()),
    };
    expected.record_root = roots::record_root(&expected)?;
    if &expected == result {
        Ok(())
    } else {
        Err(FindingErrorV1::upstream())
    }
}

pub(super) fn validate_replayed_classification(
    draft: &FindingRecordDraftV1,
    origin_role: FindingOriginRoleV1,
    result: &FindingRecordV1,
) -> Result<(), FindingErrorV1> {
    let exact = match draft.category {
        FindingCategory::CurrentAcBlocker => {
            let mut ids = draft.acceptance_ids.clone();
            ids.sort();
            ids.dedup();
            !ids.is_empty()
                && ids == draft.acceptance_ids
                && result.severity == FindingSeverity::Blocking
                && result.impact == FindingImpactV1::WorkPackage
                && match (origin_role, draft.origin_attempt_id.is_some()) {
                    (FindingOriginRoleV1::Implementer | FindingOriginRoleV1::Reviewer, true) => {
                        result.correction_mode == FindingCorrectionModeV1::CurrentAttempt
                    }
                    (_, false) => {
                        result.correction_mode == FindingCorrectionModeV1::NewWorkPackageRevision
                    }
                    (FindingOriginRoleV1::Human, true) => matches!(
                        result.correction_mode,
                        FindingCorrectionModeV1::CurrentAttempt
                            | FindingCorrectionModeV1::NewWorkPackageRevision
                    ),
                }
        }
        FindingCategory::SafetyOrIntegrity => {
            draft.acceptance_ids.is_empty()
                && result.severity == FindingSeverity::Blocking
                && result.impact == FindingImpactV1::WorkPackage
                && result.correction_mode == FindingCorrectionModeV1::NewWorkPackageRevision
        }
        FindingCategory::PlanError => {
            draft.acceptance_ids.is_empty()
                && result.severity == FindingSeverity::Blocking
                && result.impact == FindingImpactV1::Plan
                && result.correction_mode == FindingCorrectionModeV1::PlanRevision
        }
        FindingCategory::NewRequirement => {
            draft.acceptance_ids.is_empty()
                && result.severity == FindingSeverity::Major
                && result.impact == FindingImpactV1::None
                && result.correction_mode == FindingCorrectionModeV1::None
        }
        FindingCategory::EdgeCase | FindingCategory::Optimization => {
            draft.acceptance_ids.is_empty()
                && result.severity == FindingSeverity::Minor
                && result.impact == FindingImpactV1::None
                && result.correction_mode == FindingCorrectionModeV1::None
        }
    };
    if exact {
        Ok(())
    } else {
        Err(FindingErrorV1::upstream())
    }
}

pub(super) fn readiness_snapshot(
    readiness: &crate::AttemptReadinessV1,
) -> FindingAttemptReadinessV1 {
    FindingAttemptReadinessV1 {
        attempt_id: readiness.attempt_id().clone(),
        project_id: readiness.project_id().clone(),
        plan_ref: readiness.plan_ref().clone(),
        work_package_spec_ref: readiness.work_package_spec_ref().clone(),
        work_package_spec_readiness_root: readiness.work_package_spec_readiness_root().clone(),
        workspace_receipt_root: readiness.workspace_receipt_root().clone(),
        fixed_diff_root: readiness.fixed_diff_root().clone(),
        pass_review_root: readiness.pass_review_root().clone(),
        accepted_record_root: readiness.accepted_record_root().clone(),
        readiness_root: readiness.readiness_root().clone(),
    }
}

pub(super) fn baseline_count(value: usize) -> Result<u64, FindingErrorV1> {
    u64::try_from(value).map_err(|_| FindingErrorV1::upstream())
}

pub(super) fn baseline_from_record(
    record: &crate::AttemptRecordV1,
) -> Result<FindingAttemptBaselineV1, FindingErrorV1> {
    Ok(FindingAttemptBaselineV1 {
        attempt_id: record.attempt().id.clone(),
        attempt_state: record.attempt().state,
        attempt_record_root: record.record_root().clone(),
        fixed_diff_root: record.fixed_diff_root().clone(),
        historical_fixed_diff_count: baseline_count(record.historical_fixed_diff_roots().len())?,
        lifecycle_count: baseline_count(record.lifecycle_receipts().len())?,
        review_count: baseline_count(record.review_receipts().len())?,
    })
}

pub(super) fn validate_baseline_against_record(
    baseline: &FindingAttemptBaselineV1,
    record: &crate::AttemptRecordV1,
) -> Result<(), FindingErrorV1> {
    let historical_count = usize::try_from(baseline.historical_fixed_diff_count())
        .map_err(|_| FindingErrorV1::canonicalization())?;
    let lifecycle_count = usize::try_from(baseline.lifecycle_count())
        .map_err(|_| FindingErrorV1::canonicalization())?;
    let review_count =
        usize::try_from(baseline.review_count()).map_err(|_| FindingErrorV1::canonicalization())?;
    let historical = record.historical_fixed_diff_roots();
    if baseline.attempt_id() != &record.attempt().id
        || historical_count > historical.len()
        || lifecycle_count > record.lifecycle_receipts().len()
        || review_count > record.review_receipts().len()
        || (baseline.attempt_state() == AttemptState::ReviewPending
            && (historical_count == 0
                || baseline.fixed_diff_root().is_none()
                || historical.get(historical_count - 1) != baseline.fixed_diff_root().as_ref()))
    {
        return Err(FindingErrorV1::canonicalization());
    }
    Ok(())
}

pub(super) fn require_strict_successor(
    state: &crate::WorkPackageSpecStateV1,
    target: &WorkPackageSpecRef,
    ancestor: &WorkPackageSpecRef,
) -> Result<(), FindingErrorV1> {
    if target == ancestor || target.revision.get() <= ancestor.revision.get() {
        return Err(local(
            FindingErrorCodeV1::CorrectiveRevisionNotNewer,
            FindingObjectKeyV1::WorkPackageSpec {
                work_package_spec_ref: Some(target.clone()),
            },
        ));
    }
    let mut cursor = target.clone();
    let mut remaining = state.records(&target.work_package_id).len();
    while &cursor != ancestor {
        if remaining == 0 {
            return Err(lineage_mismatch(target));
        }
        remaining -= 1;
        let revision = state
            .records(&target.work_package_id)
            .iter()
            .find(|candidate| candidate.work_package_spec_ref() == &cursor)
            .ok_or_else(|| lineage_mismatch(target))?;
        cursor = revision
            .previous()
            .clone()
            .ok_or_else(|| lineage_mismatch(target))?;
    }
    Ok(())
}

pub(super) fn post_finding_aborted(
    baseline: &FindingAttemptBaselineV1,
    record: &crate::AttemptRecordV1,
) -> bool {
    let Ok(lifecycle_count) = usize::try_from(baseline.lifecycle_count()) else {
        return false;
    };
    baseline.attempt_id() == &record.attempt().id
        && record.attempt().state == AttemptState::Aborted
        && record.lifecycle_receipts().len() > lifecycle_count
        && record
            .lifecycle_receipts()
            .last()
            .is_some_and(|item| item.action() == crate::AttemptLifecycleActionV1::Abort)
}

pub(super) fn validate_plan_correction(
    engine: &Engine,
    record: &FindingRecordV1,
    target: &PlanRef,
) -> Result<(), FindingErrorV1> {
    if record.correction_mode != FindingCorrectionModeV1::PlanRevision
        || target == record.plan_ref()
    {
        return Err(local(
            FindingErrorCodeV1::CorrectivePlanMismatch,
            FindingObjectKeyV1::Plan {
                plan_ref: Some(target.clone()),
            },
        ));
    }
    if !plan_is_current_approved(engine, target) {
        return Err(local(
            FindingErrorCodeV1::PlanNotCurrent,
            FindingObjectKeyV1::Plan {
                plan_ref: Some(target.clone()),
            },
        ));
    }
    Ok(())
}

pub(super) fn post_finding_accepted(
    baseline: &FindingAttemptBaselineV1,
    record: &crate::AttemptRecordV1,
    readiness: &FindingAttemptReadinessV1,
) -> bool {
    let Ok(historical_count) = usize::try_from(baseline.historical_fixed_diff_count()) else {
        return false;
    };
    let Ok(review_count) = usize::try_from(baseline.review_count()) else {
        return false;
    };
    let Ok(lifecycle_count) = usize::try_from(baseline.lifecycle_count()) else {
        return false;
    };
    let historical = record.historical_fixed_diff_roots();
    let reviews = record.review_receipts();
    let lifecycle = record.lifecycle_receipts();
    let Some(current_fixed) = record.fixed_diff_root().as_ref() else {
        return false;
    };
    let common = baseline.attempt_id() == &record.attempt().id
        && record.attempt().state == AttemptState::Accepted
        && readiness.attempt_id() == &record.attempt().id
        && readiness.accepted_record_root() == record.record_root()
        && readiness.fixed_diff_root() == current_fixed
        && historical_count <= historical.len()
        && review_count < reviews.len()
        && lifecycle_count <= lifecycle.len()
        && reviews.last().is_some_and(|review| {
            review.verdict() == ReviewVerdict::Pass && review.fixed_diff_root() == current_fixed
        });
    if !common {
        return false;
    }
    match baseline.attempt_state() {
        AttemptState::InProgress => {
            historical
                .get(historical_count..)
                .is_some_and(|suffix| suffix.contains(current_fixed))
                && baseline.fixed_diff_root().as_ref() != Some(current_fixed)
        }
        AttemptState::ReviewPending => {
            historical_count > 0
                && baseline.fixed_diff_root().as_ref()
                    == historical.get(historical_count.saturating_sub(1))
                && historical.len() > historical_count
                && historical.last() == Some(current_fixed)
                && baseline.fixed_diff_root().as_ref() != Some(current_fixed)
                && reviews.get(review_count..).is_some_and(|suffix| {
                    suffix
                        .iter()
                        .any(|review| review.verdict() == ReviewVerdict::ChangesRequested)
                })
                && lifecycle.get(lifecycle_count..).is_some_and(|suffix| {
                    suffix
                        .iter()
                        .any(|item| item.action() == crate::AttemptLifecycleActionV1::Resume)
                })
        }
        _ => false,
    }
}

pub(super) fn validate_plan_resolution(
    engine: &Engine,
    record: &FindingRecordV1,
    plan_ref: &PlanRef,
) -> Result<(), FindingErrorV1> {
    if record.correction_mode != FindingCorrectionModeV1::PlanRevision
        || record.corrective_plan_ref.as_ref() != Some(plan_ref)
        || plan_ref == record.plan_ref()
    {
        return Err(local(
            FindingErrorCodeV1::ResolutionPlanMismatch,
            FindingObjectKeyV1::Plan {
                plan_ref: Some(plan_ref.clone()),
            },
        ));
    }
    if !plan_is_current_approved(engine, plan_ref) {
        return Err(local(
            FindingErrorCodeV1::ResolutionPlanNotCurrent,
            FindingObjectKeyV1::Plan {
                plan_ref: Some(plan_ref.clone()),
            },
        ));
    }
    Ok(())
}

pub(super) fn plan_is_current_approved(engine: &Engine, plan_ref: &PlanRef) -> bool {
    engine.current.selected_plan.as_ref() == Some(plan_ref)
        && engine.current.input.plans.iter().any(|plan| {
            plan.id == plan_ref.plan_id
                && plan.revision == plan_ref.revision
                && plan.state == DeclarationState::Approved
        })
}

pub(super) fn lineage_mismatch(target: &WorkPackageSpecRef) -> FindingErrorV1 {
    local(
        FindingErrorCodeV1::CorrectiveLineageMismatch,
        FindingObjectKeyV1::WorkPackageSpec {
            work_package_spec_ref: Some(target.clone()),
        },
    )
}

pub(super) fn resolution_mismatch(attempt_id: &AttemptId) -> FindingErrorV1 {
    local(
        FindingErrorCodeV1::ResolutionMismatch,
        FindingObjectKeyV1::Attempt {
            attempt_id: Some(attempt_id.clone()),
        },
    )
}

pub(super) fn validate_current<'a>(
    engine: &'a Engine,
    plan_ref: &PlanRef,
    work_package_spec_ref: &WorkPackageSpecRef,
) -> Result<&'a keelume_model::WorkPackageSpecRevision, FindingErrorV1> {
    validate_current_selection(
        FindingSelection::full(engine),
        plan_ref,
        work_package_spec_ref,
    )
}

/// Borrowed selection facts for the one current-target policy. No effective
/// projection or service is exposed to the Finding owner.
pub(super) struct FindingSelection<'a> {
    selected_plan: Option<&'a PlanRef>,
    plans: &'a [keelume_model::PlanRevision],
    selected_work_packages: &'a [WorkPackageSpecRef],
    work_packages: &'a [keelume_model::WorkPackageSpecRevision],
}
impl<'a> FindingSelection<'a> {
    pub(super) fn full(engine: &'a Engine) -> Self {
        Self {
            selected_plan: engine.current.selected_plan.as_ref(),
            plans: &engine.current.input.plans,
            selected_work_packages: &engine.current.selected_work_package_specs,
            work_packages: &engine.current.input.work_package_specs,
        }
    }
    pub(super) fn current(compilation: &'a crate::CurrentCompilation) -> Self {
        Self {
            selected_plan: compilation.selection().selected_plan.as_ref(),
            plans: compilation.plan().map(std::slice::from_ref).unwrap_or(&[]),
            selected_work_packages: compilation.selected_work_package_specs(),
            work_packages: compilation.work_package_specs(),
        }
    }
}

fn validate_current_selection<'a>(
    selection: FindingSelection<'a>,
    plan_ref: &PlanRef,
    work_package_spec_ref: &WorkPackageSpecRef,
) -> Result<&'a keelume_model::WorkPackageSpecRevision, FindingErrorV1> {
    if selection.selected_plan != Some(plan_ref)
        || !selection.plans.iter().any(|plan| {
            plan.id == plan_ref.plan_id
                && plan.revision == plan_ref.revision
                && plan.state == DeclarationState::Approved
        })
    {
        return Err(local(
            FindingErrorCodeV1::PlanNotCurrent,
            FindingObjectKeyV1::Plan {
                plan_ref: Some(plan_ref.clone()),
            },
        ));
    }
    if !selection
        .selected_work_packages
        .contains(work_package_spec_ref)
    {
        return Err(local(
            FindingErrorCodeV1::WorkPackageSpecNotCurrent,
            FindingObjectKeyV1::WorkPackageSpec {
                work_package_spec_ref: Some(work_package_spec_ref.clone()),
            },
        ));
    }
    selection
        .work_packages
        .iter()
        .find(|item| {
            item.work_package_id == work_package_spec_ref.work_package_id
                && item.revision == work_package_spec_ref.revision
                && item.state == DeclarationState::Approved
        })
        .ok_or_else(|| {
            local(
                FindingErrorCodeV1::WorkPackageSpecNotCurrent,
                FindingObjectKeyV1::WorkPackageSpec {
                    work_package_spec_ref: Some(work_package_spec_ref.clone()),
                },
            )
        })
}

pub(super) fn gate_from_state(
    state: &FindingStateV1,
    baselines: &BTreeMap<FindingId, Option<FindingAttemptBaselineV1>>,
    evaluation: &FindingEvaluationV1,
    plan_ref: &PlanRef,
    work_package_spec_ref: &WorkPackageSpecRef,
    attempt_id: Option<&AttemptId>,
    attempt_record: Option<&crate::AttemptRecordV1>,
    pending_start: bool,
) -> Result<FindingGateV1, FindingErrorV1> {
    if evaluation.project_id != state.project_id
        || evaluation.finding_state_root != state.state_root
    {
        return Err(FindingErrorV1::upstream());
    }
    gate_from_records(
        state.records.values().map(|record| {
            (
                record,
                baselines.get(record.finding_id()).and_then(Option::as_ref),
            )
        }),
        &state.state_root,
        &evaluation.decisions,
        plan_ref,
        work_package_spec_ref,
        attempt_id,
        attempt_record,
        pending_start,
    )
}

/// Shared gate semantics; source wrappers prove complete records and decisions.
pub(super) fn gate_from_records<'a>(
    records: impl Iterator<Item = (&'a FindingRecordV1, Option<&'a FindingAttemptBaselineV1>)>,
    finding_state_root: &Sha256Digest,
    decisions: &FindingDecisionsV1,
    plan_ref: &PlanRef,
    work_package_spec_ref: &WorkPackageSpecRef,
    attempt_id: Option<&AttemptId>,
    attempt_record: Option<&crate::AttemptRecordV1>,
    pending_start: bool,
) -> Result<FindingGateV1, FindingErrorV1> {
    let mut active_blocker_roots = Vec::new();
    let mut nonblocking_finding_roots = Vec::new();
    let mut continuation = FindingContinuationV1::Unchanged;
    let has_attempt = attempt_id.is_some();
    let mut write_lease_allowed = has_attempt;
    let mut checkpoint_allowed = has_attempt;
    let mut submit_allowed = has_attempt;
    let mut resume_allowed = has_attempt;
    for (record, baseline) in records {
        if record.severity == FindingSeverity::Blocking && record.state == FindingState::Open {
            let work_package_policy = decisions
                .work_package_blockers
                .get(record.finding_id())
                .filter(|row| row.work_package_id == work_package_spec_ref.work_package_id);
            let plan_blocker = decisions
                .active_plan_blocker_roots
                .binary_search(record.record_root())
                .is_ok();
            if work_package_policy.is_none() && !plan_blocker {
                continue;
            }
            active_blocker_roots.push(record.record_root().clone());
            let (candidate, flags) = blocker_gate(
                record,
                baseline,
                work_package_spec_ref,
                attempt_id,
                attempt_record,
                pending_start,
                work_package_policy,
            )?;
            write_lease_allowed &= flags.write_lease;
            checkpoint_allowed &= flags.checkpoint;
            submit_allowed &= flags.submit;
            resume_allowed &= flags.resume;
            if continuation_rank(candidate) > continuation_rank(continuation) {
                continuation = candidate;
            };
        } else if record.severity != FindingSeverity::Blocking
            && matches!(record.state, FindingState::Open | FindingState::Deferred)
            && record.plan_ref() == plan_ref
            && (record.impact == FindingImpactV1::Plan
                || record.work_package_spec_ref().work_package_id
                    == work_package_spec_ref.work_package_id)
        {
            nonblocking_finding_roots.push(record.record_root().clone());
        }
    }
    active_blocker_roots.sort();
    nonblocking_finding_roots.sort();
    let mut gate = FindingGateV1 {
        schema_version: 1,
        plan_ref: plan_ref.clone(),
        work_package_spec_ref: work_package_spec_ref.clone(),
        attempt_id: attempt_id.cloned(),
        finding_state_root: finding_state_root.clone(),
        active_blocker_roots,
        nonblocking_finding_roots,
        continuation,
        write_lease_allowed,
        checkpoint_allowed,
        submit_allowed,
        resume_allowed,
        scope_expansion_allowed: continuation == FindingContinuationV1::Unchanged,
        required_next_action: match continuation {
            FindingContinuationV1::Unchanged => None,
            FindingContinuationV1::FixCurrentAc => Some(FindingNextActionV1::FixCurrentAc),
            FindingContinuationV1::StopAndCorrect => Some(FindingNextActionV1::StopAndCorrect),
            FindingContinuationV1::AmendPlan => Some(FindingNextActionV1::AmendPlan),
        },
        gate_root: Sha256Digest::zero(),
    };
    if !gate.nonblocking_finding_roots.is_empty() {
        gate.scope_expansion_allowed = false;
        if gate.required_next_action.is_none() {
            gate.required_next_action = Some(FindingNextActionV1::Defer);
        }
    }
    gate.gate_root = roots::gate_root(&gate)?;
    Ok(gate)
}

#[derive(Clone, Copy)]
struct GateFlags {
    write_lease: bool,
    checkpoint: bool,
    submit: bool,
    resume: bool,
}

impl GateFlags {
    const ALLOW: Self = Self {
        write_lease: true,
        checkpoint: true,
        submit: true,
        resume: true,
    };
    const STOP: Self = Self {
        write_lease: false,
        checkpoint: false,
        submit: false,
        resume: false,
    };
}

fn blocker_gate(
    record: &FindingRecordV1,
    baseline: Option<&FindingAttemptBaselineV1>,
    work_package_spec_ref: &WorkPackageSpecRef,
    attempt_id: Option<&AttemptId>,
    attempt_record: Option<&crate::AttemptRecordV1>,
    pending_start: bool,
    current: Option<&FindingWorkPackageBlockerV1>,
) -> Result<(FindingContinuationV1, GateFlags), FindingErrorV1> {
    let exact_current = current.is_some_and(|row| {
        row.compatibility == FindingWorkPackageCompatibilityV1::Exact
            && row.current_work_package_spec_ref.as_ref() == Some(work_package_spec_ref)
    });
    let corrective_allowed =
        exact_current && current.is_some_and(|row| row.corrective_target_current);
    match record.correction_mode {
        FindingCorrectionModeV1::CurrentAttempt => {
            if corrective_allowed && attempt_id.is_some() {
                return Ok((FindingContinuationV1::FixCurrentAc, GateFlags::ALLOW));
            }
            let exact_origin = exact_current
                && attempt_id.is_some()
                && record.origin_attempt_id.as_ref() == attempt_id
                && attempt_record.is_some_and(|attempt| {
                    attempt.attempt().work_package_spec == *work_package_spec_ref
                });
            if exact_origin && !pending_start {
                let baseline = baseline.ok_or_else(FindingErrorV1::canonicalization)?;
                let attempt = attempt_record.ok_or_else(FindingErrorV1::canonicalization)?;
                return Ok((
                    FindingContinuationV1::FixCurrentAc,
                    current_attempt_flags(baseline, attempt)?,
                ));
            }
            Ok((FindingContinuationV1::StopAndCorrect, GateFlags::STOP))
        }
        FindingCorrectionModeV1::NewWorkPackageRevision => {
            if corrective_allowed && attempt_id.is_some() {
                Ok((FindingContinuationV1::FixCurrentAc, GateFlags::ALLOW))
            } else {
                Ok((FindingContinuationV1::StopAndCorrect, GateFlags::STOP))
            }
        }
        FindingCorrectionModeV1::PlanRevision => {
            Ok((FindingContinuationV1::AmendPlan, GateFlags::STOP))
        }
        FindingCorrectionModeV1::None => Ok((FindingContinuationV1::Unchanged, GateFlags::ALLOW)),
    }
}

fn current_attempt_flags(
    baseline: &FindingAttemptBaselineV1,
    record: &crate::AttemptRecordV1,
) -> Result<GateFlags, FindingErrorV1> {
    validate_baseline_against_record(baseline, record)?;
    let historical_count = usize::try_from(baseline.historical_fixed_diff_count())
        .map_err(|_| FindingErrorV1::canonicalization())?;
    let review_count =
        usize::try_from(baseline.review_count()).map_err(|_| FindingErrorV1::canonicalization())?;
    let lifecycle_count = usize::try_from(baseline.lifecycle_count())
        .map_err(|_| FindingErrorV1::canonicalization())?;
    let historical = record.historical_fixed_diff_roots();
    let reviews = record.review_receipts();
    let lifecycle = record.lifecycle_receipts();
    let has_changes_requested = reviews.get(review_count..).is_some_and(|items| {
        items
            .iter()
            .any(|item| item.verdict() == ReviewVerdict::ChangesRequested)
    });
    let has_resume = lifecycle.get(lifecycle_count..).is_some_and(|items| {
        items
            .iter()
            .any(|item| item.action() == crate::AttemptLifecycleActionV1::Resume)
    });
    let corrected_fixed = record.fixed_diff_root().as_ref().is_some_and(|current| {
        historical.len() > historical_count
            && historical.last() == Some(current)
            && baseline.fixed_diff_root().as_ref() != Some(current)
    });
    let flags = match record.attempt().state {
        AttemptState::ChangesRequested if reviews.len() > review_count && has_changes_requested => {
            GateFlags {
                write_lease: false,
                checkpoint: false,
                submit: false,
                resume: true,
            }
        }
        AttemptState::InProgress => GateFlags {
            write_lease: true,
            checkpoint: true,
            submit: baseline.attempt_state() == AttemptState::InProgress
                || (has_changes_requested
                    && has_resume
                    && record.fixed_diff_root().is_none()
                    && historical.len() >= historical_count),
            resume: false,
        },
        AttemptState::ReviewPending if corrected_fixed => GateFlags {
            write_lease: false,
            checkpoint: false,
            submit: baseline.attempt_state() == AttemptState::InProgress
                || (has_changes_requested && has_resume),
            resume: false,
        },
        _ => GateFlags::STOP,
    };
    Ok(flags)
}

pub(super) fn continuation_rank(value: FindingContinuationV1) -> u8 {
    match value {
        FindingContinuationV1::Unchanged => 0,
        FindingContinuationV1::FixCurrentAc => 1,
        FindingContinuationV1::StopAndCorrect => 2,
        FindingContinuationV1::AmendPlan => 3,
    }
}

pub(super) fn command_finding_id(command: &FindingCommandV1) -> &FindingId {
    match command {
        FindingCommandV1::Record { draft, .. } => &draft.finding_id,
        FindingCommandV1::Disposition { finding_id, .. }
        | FindingCommandV1::Reopen { finding_id, .. }
        | FindingCommandV1::LinkCorrective { finding_id, .. }
        | FindingCommandV1::Resolve { finding_id, .. } => finding_id,
    }
}

pub(super) fn command_action(command: &FindingCommandV1) -> &'static str {
    match command {
        FindingCommandV1::Record { .. } => "finding.record.v1",
        FindingCommandV1::Disposition {
            decision: FindingDispositionDraftV1::Defer { .. },
            ..
        } => "finding.defer.v1",
        FindingCommandV1::Disposition {
            decision: FindingDispositionDraftV1::Promote { .. },
            ..
        } => "finding.promote.v1",
        FindingCommandV1::Disposition {
            decision: FindingDispositionDraftV1::Invalidate { .. },
            ..
        } => "finding.invalidate.v1",
        FindingCommandV1::Reopen { .. } => "finding.reopen.v1",
        FindingCommandV1::LinkCorrective { .. } => "finding.link-corrective.v1",
        FindingCommandV1::Resolve { .. } => "finding.resolve.v1",
    }
}

pub(super) fn illegal(finding_id: &FindingId) -> FindingErrorV1 {
    local(
        FindingErrorCodeV1::IllegalTransition,
        FindingObjectKeyV1::Finding {
            finding_id: Some(finding_id.clone()),
        },
    )
}

pub(super) fn local(code: FindingErrorCodeV1, object: FindingObjectKeyV1) -> FindingErrorV1 {
    FindingErrorV1::local(code, Some(object))
}

pub(super) fn command_not_allowed(finding_id: &FindingId) -> FindingErrorV1 {
    local(
        FindingErrorCodeV1::CommandNotAllowed,
        FindingObjectKeyV1::Finding {
            finding_id: Some(finding_id.clone()),
        },
    )
}

pub(super) fn command_not_allowed_action() -> FindingErrorV1 {
    local(
        FindingErrorCodeV1::CommandNotAllowed,
        FindingObjectKeyV1::Action {
            action: Some("attempt_action".to_owned()),
        },
    )
}

pub(super) fn authorize_attempt(
    base_action: AllowedAction,
    gate: &FindingGateV1,
) -> Result<FindingAttemptAuthorizationV1, FindingErrorV1> {
    let mut authorization = FindingAttemptAuthorizationV1 {
        base_action,
        finding_gate_root: gate.gate_root.clone(),
        authorization_root: Sha256Digest::zero(),
    };
    authorization.authorization_root = roots::attempt_authorization_root(&authorization)?;
    Ok(authorization)
}

pub(super) fn operation_conflict(operation_id: &Sha256Digest) -> FindingErrorV1 {
    local(
        FindingErrorCodeV1::OperationConflict,
        FindingObjectKeyV1::Operation {
            operation_id: Some(operation_id.clone()),
        },
    )
}
