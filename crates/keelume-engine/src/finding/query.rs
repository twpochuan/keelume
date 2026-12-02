use super::compiler::*;
use super::policy::*;
use super::*;
use crate::{
    AttemptCurrentV1, AttemptHistoryV1, AttemptReadinessV1, AttemptRecordV1, AttemptStateV1,
    Engine, ExecutionCommandIntentV1, PendingStartCapsuleV1,
};
use keelume_model::event::StoredEvent;
use keelume_model::{
    AllowedAction, AttemptId, AttemptState, FindingState, PlanRef, WorkPackageSpecRef,
};
impl FindingReplayV1 {
    pub fn current(
        &self,
        evaluation: Option<&FindingEvaluationV1>,
        basis: FindingCurrentBasisV1,
        plan_ref: &PlanRef,
        work_package_id: Option<&keelume_model::WorkPackageId>,
    ) -> Result<Vec<FindingRecordV1>, FindingErrorV1> {
        if let Some(evaluation) = evaluation {
            self.validate_evaluation(evaluation)?;
        }
        current_records(
            self.state.records.values(),
            evaluation.map(|value| (&value.current_plan_ref, &value.decisions)),
            basis,
            plan_ref,
            work_package_id,
        )
    }

    pub fn active_blockers(
        &self,
        evaluation: &FindingEvaluationV1,
        plan_ref: &PlanRef,
    ) -> Result<Vec<FindingRecordV1>, FindingErrorV1> {
        self.validate_evaluation(evaluation)?;
        if evaluation.current_plan_ref() != plan_ref {
            return Err(local(
                FindingErrorCodeV1::PlanNotCurrent,
                FindingObjectKeyV1::Plan {
                    plan_ref: Some(plan_ref.clone()),
                },
            ));
        }
        Ok(self
            .state
            .records
            .values()
            .filter(|record| {
                evaluation
                    .decisions
                    .work_package_blockers
                    .contains_key(record.finding_id())
                    || evaluation
                        .decisions
                        .active_plan_blocker_roots
                        .binary_search(record.record_root())
                        .is_ok()
            })
            .cloned()
            .collect())
    }
    pub fn validate_evaluation(
        &self,
        evaluation: &FindingEvaluationV1,
    ) -> Result<(), FindingErrorV1> {
        if evaluation.project_id != self.state.project_id
            || evaluation.finding_state_root != self.state.state_root
            || evaluation.head_sequence != self.events.last().map_or(0, |event| event.sequence)
            || evaluation.head_event_digest
                != self.events.last().map(|event| event.event_digest.clone())
            || evaluation.event_source_root != policy_event_source_root(&self.events)
        {
            return Err(FindingErrorV1::upstream());
        }
        Ok(())
    }
    pub fn validate_engine(&self, engine: &Engine) -> Result<(), FindingErrorV1> {
        if engine
            .current
            .input
            .project
            .as_ref()
            .map(|project| &project.id)
            != Some(&self.state.project_id)
        {
            return Err(FindingErrorV1::upstream());
        }
        Ok(())
    }
    pub fn gate(
        &self,
        engine: &Engine,
        evaluation: &FindingEvaluationV1,
        attempts: &crate::attempt::AttemptSnapshot,
        plan_ref: &PlanRef,
        work_package_spec_ref: &WorkPackageSpecRef,
        attempt_id: Option<&AttemptId>,
    ) -> Result<FindingGateV1, FindingErrorV1> {
        validate_current(engine, plan_ref, work_package_spec_ref)?;
        self.validate_engine(engine)?;
        self.validate_evaluation(evaluation)?;
        evaluation.require_selected_work_package(plan_ref, work_package_spec_ref)?;
        attempts
            .validate_event_source(&self.events)
            .map_err(|_| FindingErrorV1::upstream())?;
        if attempts.state().project_id() != self.state.project_id()
            || attempts.state().state_root() != &self.attempt_head_root
        {
            return Err(FindingErrorV1::upstream());
        }
        let attempt_record = if let Some(attempt_id) = attempt_id {
            let current = attempts
                .current(&work_package_spec_ref.work_package_id)
                .map_err(|_| FindingErrorV1::upstream())?;
            let record = current.record().clone().ok_or_else(|| {
                local(
                    FindingErrorCodeV1::AttemptMismatch,
                    FindingObjectKeyV1::Attempt {
                        attempt_id: Some(attempt_id.clone()),
                    },
                )
            })?;
            if &record.attempt().id != attempt_id
                || record.attempt().project_id != self.state.project_id
                || record.attempt().plan != *plan_ref
                || record.attempt().work_package_spec != *work_package_spec_ref
                || matches!(
                    record.attempt().state,
                    AttemptState::Accepted | AttemptState::Aborted
                )
            {
                return Err(local(
                    FindingErrorCodeV1::AttemptMismatch,
                    FindingObjectKeyV1::Attempt {
                        attempt_id: Some(attempt_id.clone()),
                    },
                ));
            }
            Some(record)
        } else {
            None
        };
        gate_from_state(
            &self.state,
            &self.baselines,
            evaluation,
            plan_ref,
            work_package_spec_ref,
            attempt_id,
            attempt_record.as_ref(),
            false,
        )
    }

    pub fn authorize_pending_start(
        &self,
        engine: &Engine,
        evaluation: &FindingEvaluationV1,
        pending: &PendingStartCapsuleV1,
    ) -> Result<FindingAttemptAuthorizationV1, FindingErrorV1> {
        self.validate_engine(engine)?;
        self.validate_evaluation(evaluation)?;
        if pending.quote().expected_state_root() != &self.attempt_head_root {
            return Err(FindingErrorV1::upstream());
        }
        authorize_pending_start_from_state(
            engine,
            pending,
            &self.state,
            &self.baselines,
            evaluation,
        )
    }

    /// The transition reader anchors this record through its complete snapshot
    /// or checked single-record basis. Delivery selection is deliberately not
    /// required here: the original gate supplies the same correction policy.
    pub(crate) fn presentation_gate(
        &self,
        evaluation: &FindingEvaluationV1,
        attempt_state_root: &keelume_model::Sha256Digest,
        record: &AttemptRecordV1,
    ) -> Result<FindingGateV1, FindingErrorV1> {
        self.validate_evaluation(evaluation)?;
        if record.attempt().project_id != self.state.project_id
            || attempt_state_root != &self.attempt_head_root
        {
            return Err(FindingErrorV1::upstream());
        }
        gate_from_state(
            &self.state,
            &self.baselines,
            evaluation,
            &record.attempt().plan,
            &record.attempt().work_package_spec,
            Some(&record.attempt().id),
            Some(record),
            false,
        )
    }

    pub fn authorize_attempt_command(
        &self,
        engine: &Engine,
        evaluation: &FindingEvaluationV1,
        attempts: &AttemptStateV1,
        record: &AttemptRecordV1,
        base_action: AllowedAction,
        intent: &ExecutionCommandIntentV1,
    ) -> Result<FindingAttemptAuthorizationV1, FindingErrorV1> {
        self.validate_engine(engine)?;
        self.validate_evaluation(evaluation)?;
        validate_attempt_project(engine, attempts)?;
        if attempts.state_root() != &self.attempt_head_root
            || attempts.record(&record.attempt().id) != Some(record)
        {
            return Err(FindingErrorV1::upstream());
        }
        validate_attempt_command_target(
            engine,
            &evaluation.current_plan_ref,
            &evaluation.decisions,
            record,
            intent,
        )?;
        let gate = gate_from_state(
            &self.state,
            &self.baselines,
            evaluation,
            &record.attempt().plan,
            &record.attempt().work_package_spec,
            Some(&record.attempt().id),
            Some(record),
            false,
        )?;
        FindingGate::authorize_attempt_command(base_action, intent, &gate)
    }
}

/// Both source forms consume this target policy, including lawful exit and
/// negative review against the original declarations. Source validation remains
/// in each wrapper; neither operation certifies current delivery eligibility.
fn validate_attempt_command_target(
    engine: &Engine,
    current_plan: &PlanRef,
    decisions: &FindingDecisionsV1,
    record: &AttemptRecordV1,
    intent: &ExecutionCommandIntentV1,
) -> Result<(), FindingErrorV1> {
    if matches!(
        intent,
        ExecutionCommandIntentV1::Abort { .. }
            | ExecutionCommandIntentV1::RecordReview {
                verdict: keelume_model::ReviewVerdict::ChangesRequested,
                ..
            }
    ) {
        // These non-delivery actions still require the original approved
        // declarations. Selection may have advanced; the coherent record/head,
        // actor, review source/fixed diff and Finding gates remain in force.
        let plan_ref = &record.attempt().plan;
        let work_package_spec_ref = &record.attempt().work_package_spec;
        if !engine.current.input.plans.iter().any(|plan| {
            plan.id == plan_ref.plan_id
                && plan.revision == plan_ref.revision
                && plan.state == keelume_model::DeclarationState::Approved
        }) {
            return Err(local(
                FindingErrorCodeV1::PlanNotCurrent,
                FindingObjectKeyV1::Plan {
                    plan_ref: Some(plan_ref.clone()),
                },
            ));
        }
        if !engine
            .current
            .input
            .work_package_specs
            .iter()
            .any(|work_package| {
                work_package.work_package_id == work_package_spec_ref.work_package_id
                    && work_package.revision == work_package_spec_ref.revision
                    && work_package.state == keelume_model::DeclarationState::Approved
            })
        {
            return Err(local(
                FindingErrorCodeV1::WorkPackageSpecNotCurrent,
                FindingObjectKeyV1::WorkPackageSpec {
                    work_package_spec_ref: Some(work_package_spec_ref.clone()),
                },
            ));
        }
    } else {
        validate_current(
            engine,
            &record.attempt().plan,
            &record.attempt().work_package_spec,
        )?;
        require_selected_work_package(
            current_plan,
            decisions,
            &record.attempt().plan,
            &record.attempt().work_package_spec,
        )?;
    }
    Ok(())
}

impl FindingCurrentV1 {
    pub(crate) fn presentation_gate(
        &self,
        evaluation: &FindingHeadEvaluationV1,
        attempts: &crate::attempt::replay::AttemptCurrentInventory,
        record: &AttemptRecordV1,
    ) -> Result<FindingGateV1, FindingErrorV1> {
        self.validate_evaluation(evaluation)?;
        if attempts.project_id() != &self.project_id
            || record.attempt().project_id != self.project_id
            || attempts.source().sequence != self.source.sequence
            || attempts.source().event_digest != self.source.event_digest
            || attempts.current_record(&record.attempt().id) != Some(record)
        {
            return Err(FindingErrorV1::upstream());
        }
        gate_from_records(
            self.active_records().map(|record| {
                (
                    record,
                    self.origin_baseline(record.finding_id())
                        .and_then(Option::as_ref),
                )
            }),
            &self.state_root,
            &evaluation.decisions,
            &record.attempt().plan,
            &record.attempt().work_package_spec,
            Some(&record.attempt().id),
            Some(record),
            false,
        )
    }

    pub(crate) fn authorize_current_pending_start(
        &self,
        engine: &Engine,
        head: &FindingHeadFactsV1,
        evaluation: &FindingHeadEvaluationV1,
        attempts: &crate::attempt::replay::AttemptCurrentInventory,
        pending: &PendingStartCapsuleV1,
    ) -> Result<FindingAttemptAuthorizationV1, FindingErrorV1> {
        if engine.compiled().input.project.as_ref().map(|p| &p.id) != Some(&self.project_id) {
            return Err(FindingErrorV1::upstream());
        }
        self.authorize_pending_start_view(
            FindingSelection::full(engine),
            Some(head),
            evaluation,
            attempts,
            pending,
        )
    }

    pub(crate) fn authorize_read_pending_start(
        &self,
        compilation: &crate::CurrentCompilation,
        evaluation: &FindingHeadEvaluationV1,
        attempts: &crate::attempt::replay::AttemptCurrentInventory,
        pending: &PendingStartCapsuleV1,
    ) -> Result<FindingAttemptAuthorizationV1, FindingErrorV1> {
        if compilation.project().id != self.project_id {
            return Err(FindingErrorV1::upstream());
        }
        self.authorize_pending_start_view(
            FindingSelection::current(compilation),
            None,
            evaluation,
            attempts,
            pending,
        )
    }

    fn authorize_pending_start_view(
        &self,
        selection: FindingSelection<'_>,
        head: Option<&FindingHeadFactsV1>,
        evaluation: &FindingHeadEvaluationV1,
        attempts: &crate::attempt::replay::AttemptCurrentInventory,
        pending: &PendingStartCapsuleV1,
    ) -> Result<FindingAttemptAuthorizationV1, FindingErrorV1> {
        self.validate_evaluation(evaluation)?;
        if attempts.project_id() != &self.project_id
            || attempts.source().sequence != self.source.sequence
            || attempts.source().event_digest != self.source.event_digest
            || head.is_some_and(|head| head.source() != &evaluation.source)
            || pending.quote().expected_state_root() != attempts.state_root()
        {
            return Err(FindingErrorV1::upstream());
        }
        authorize_pending_start_from_records(
            selection,
            pending,
            &self.project_id,
            &self.state_root,
            self.active_records().map(|record| {
                (
                    record,
                    self.origin_baseline(record.finding_id())
                        .and_then(Option::as_ref),
                )
            }),
            &evaluation.current_plan_ref,
            &evaluation.decisions,
        )
    }
    /// Effective command policy over a same-cut complete current inventory.
    /// This is not the raw-selection lease gate and never grants Start.
    pub(crate) fn authorize_current_attempt_command(
        &self,
        engine: &Engine,
        head: &FindingHeadFactsV1,
        evaluation: &FindingHeadEvaluationV1,
        attempts: &crate::attempt::replay::AttemptCurrentInventory,
        record: &AttemptRecordV1,
        base_action: AllowedAction,
        intent: &ExecutionCommandIntentV1,
    ) -> Result<FindingAttemptAuthorizationV1, FindingErrorV1> {
        // The effective producer already bound the complete catalog at
        // admission. Do not require its carried selection to equal raw head.
        if engine.compiled().input.project.as_ref().map(|p| &p.id) != Some(&self.project_id) {
            return Err(FindingErrorV1::upstream());
        }
        self.validate_evaluation(evaluation)?;
        if attempts.project_id() != &self.project_id
            || attempts.source().sequence != self.source.sequence
            || attempts.source().event_digest != self.source.event_digest
            || head.source() != &evaluation.source
            || attempts.current_record(&record.attempt().id) != Some(record)
        {
            return Err(FindingErrorV1::upstream());
        }
        validate_attempt_command_target(
            engine,
            &evaluation.current_plan_ref,
            &evaluation.decisions,
            record,
            intent,
        )?;
        let gate = gate_from_records(
            self.active_records().map(|record| {
                (
                    record,
                    self.origin_baseline(record.finding_id())
                        .and_then(Option::as_ref),
                )
            }),
            &self.state_root,
            &evaluation.decisions,
            &record.attempt().plan,
            &record.attempt().work_package_spec,
            Some(&record.attempt().id),
            Some(record),
            false,
        )?;
        FindingGate::authorize_attempt_command(base_action, intent, &gate)
    }

    /// Lease gate from the same-cut head and complete nonterminal inventory.
    /// Original raw-selection policy remains distinct from effective/carry.
    pub fn gate_current_attempt(
        &self,
        engine: &Engine,
        facts: &FindingHeadFactsV1,
        attempts: &crate::attempt::replay::AttemptCurrentInventory,
        attempt_id: &AttemptId,
    ) -> Result<FindingGateV1, FindingErrorV1> {
        let record = attempts
            .current_record(attempt_id)
            .ok_or_else(FindingErrorV1::upstream)?;
        let plan = &record.attempt().plan;
        let work_package = &record.attempt().work_package_spec;
        validate_current(engine, plan, work_package)?;
        facts.validate_head_engine(engine)?;
        self.gate_current_record(engine, facts, attempts, record)
    }

    /// Same lease policy, consuming Finding's exact immutable checked pair.
    pub fn gate_checked_current_attempt(
        &self,
        checked: &CheckedFindingHeadEngineV1<'_>,
        attempts: &crate::attempt::replay::AttemptCurrentInventory,
        attempt_id: &AttemptId,
    ) -> Result<FindingGateV1, FindingErrorV1> {
        let record = attempts
            .current_record(attempt_id)
            .ok_or_else(FindingErrorV1::upstream)?;
        validate_current(
            &checked.engine,
            &record.attempt().plan,
            &record.attempt().work_package_spec,
        )?;
        self.gate_current_record(&checked.engine, checked.head, attempts, record)
    }

    fn gate_current_record(
        &self,
        engine: &Engine,
        facts: &FindingHeadFactsV1,
        attempts: &crate::attempt::replay::AttemptCurrentInventory,
        record: &crate::AttemptRecordV1,
    ) -> Result<FindingGateV1, FindingErrorV1> {
        let plan = &record.attempt().plan;
        let work_package = &record.attempt().work_package_spec;
        let attempt_id = &record.attempt().id;
        let selected = engine
            .compiled()
            .selected_plan
            .as_ref()
            .ok_or_else(FindingErrorV1::upstream)?;
        let evaluation = FindingCompiler::evaluate_head_current(
            facts,
            self,
            selected,
            &engine.compiled().selected_work_package_specs,
        )?;
        self.validate_evaluation(&evaluation)?;
        if evaluation.current_plan_ref != *plan
            || evaluation
                .decisions
                .selected_work_package_specs
                .get(&work_package.work_package_id)
                != Some(work_package)
            || attempts.project_id() != &self.project_id
            || attempts.source().sequence != self.source.sequence
            || attempts.source().event_digest != self.source.event_digest
        {
            return Err(FindingErrorV1::upstream());
        }
        gate_from_records(
            self.active_records().map(|record| {
                (
                    record,
                    self.origin_baseline(record.finding_id())
                        .and_then(Option::as_ref),
                )
            }),
            &self.state_root,
            &evaluation.decisions,
            plan,
            work_package,
            Some(attempt_id),
            Some(record),
            false,
        )
    }

    fn validate_evaluation(
        &self,
        evaluation: &FindingHeadEvaluationV1,
    ) -> Result<(), FindingErrorV1> {
        if evaluation.project_id != self.project_id
            || evaluation.finding_state_root != self.state_root
            || evaluation.source.sequence != self.source.sequence
            || evaluation.source.event_digest != self.source.event_digest
        {
            return Err(FindingErrorV1::upstream());
        }
        Ok(())
    }

    pub fn current(
        &self,
        evaluation: Option<&FindingHeadEvaluationV1>,
        basis: FindingCurrentBasisV1,
        plan_ref: &PlanRef,
        work_package_id: Option<&keelume_model::WorkPackageId>,
    ) -> Result<Vec<FindingRecordV1>, FindingErrorV1> {
        if let Some(evaluation) = evaluation {
            self.validate_evaluation(evaluation)?;
        }
        current_records(
            self.active_records(),
            evaluation.map(|value| (&value.current_plan_ref, &value.decisions)),
            basis,
            plan_ref,
            work_package_id,
        )
    }
}

// Source wrappers validate their distinct seals before sharing this query policy.
// Current records never need a fabricated Full state or historical fingerprint.
fn current_records<'a>(
    records: impl Iterator<Item = &'a FindingRecordV1>,
    evaluation: Option<(&PlanRef, &FindingDecisionsV1)>,
    basis: FindingCurrentBasisV1,
    plan_ref: &PlanRef,
    work_package_id: Option<&keelume_model::WorkPackageId>,
) -> Result<Vec<FindingRecordV1>, FindingErrorV1> {
    if basis == FindingCurrentBasisV1::Effective {
        let (evaluated_plan, _) = evaluation.ok_or_else(FindingErrorV1::upstream)?;
        if evaluated_plan != plan_ref {
            return Err(local(
                FindingErrorCodeV1::PlanNotCurrent,
                FindingObjectKeyV1::Plan {
                    plan_ref: Some(plan_ref.clone()),
                },
            ));
        }
    }
    Ok(records
        .filter(|record| {
            matches!(record.state, FindingState::Open | FindingState::Deferred)
                && work_package_id.is_none_or(|work_package| {
                    &record.work_package_spec_ref.work_package_id == work_package
                })
                && match basis {
                    FindingCurrentBasisV1::Origin => record.plan_ref() == plan_ref,
                    FindingCurrentBasisV1::Effective => evaluation.is_some_and(|(_, decisions)| {
                        decisions
                            .effective_finding_ids
                            .contains(record.finding_id())
                    }),
                }
        })
        .cloned()
        .collect())
}
impl FindingEvaluationV1 {
    /// Rejection-only composition check; this is not a fresh Store observation.
    /// Reuse Finding's one typed-source fingerprint without replaying the owner.
    pub fn validate_event_source(&self, events: &[StoredEvent]) -> Result<(), FindingErrorV1> {
        if self.head_sequence != events.last().map_or(0, |event| event.sequence)
            || self.head_event_digest != events.last().map(|event| event.event_digest.clone())
            || self.event_source_root != policy_event_source_root(events)
        {
            return Err(FindingErrorV1::upstream());
        }
        Ok(())
    }

    pub(super) fn require_selected_work_package(
        &self,
        plan: &PlanRef,
        work_package: &WorkPackageSpecRef,
    ) -> Result<(), FindingErrorV1> {
        require_selected_work_package(self.current_plan_ref(), &self.decisions, plan, work_package)
    }
}

enum EligibilityAttempts<'a> {
    Current(&'a crate::attempt::replay::AttemptRawReadBasis),
    History(
        &'a crate::attempt::replay::AttemptHistoryBasis,
        Option<&'a AttemptRecordV1>,
    ),
}

impl FindingCompiler {
    pub fn validate_current(
        engine: &Engine,
        plan: &PlanRef,
        work_package: &WorkPackageSpecRef,
    ) -> Result<(), FindingErrorV1> {
        validate_current(engine, plan, work_package).map(|_| ())
    }
    pub fn history(
        state: &FindingStateV1,
        events: &[StoredEvent],
        plan_ref: &PlanRef,
    ) -> Result<FindingHistoryV1, FindingErrorV1> {
        let records = state
            .records
            .values()
            .filter(|record| record.plan_ref() == plan_ref)
            .cloned()
            .collect();
        if events
            .iter()
            .any(|event| event.action.as_str().starts_with("finding."))
        {
            return Err(super::replay::not_yet_migrated());
        }
        Ok(FindingHistoryV1 {
            records,
            event_digests: Vec::new(),
        })
    }

    pub fn eligibility_work_package_spec(
        engine: &Engine,
        plan_ref: &PlanRef,
        work_package_id: &keelume_model::WorkPackageId,
    ) -> Result<WorkPackageSpecRef, FindingErrorV1> {
        Self::eligibility_selected_work_package_spec(
            plan_is_current_approved(engine, plan_ref),
            &engine.current.selected_work_package_specs,
            plan_ref,
            work_package_id,
        )
    }

    pub fn eligibility_work_package_spec_from_current(
        current: &crate::CurrentCompilation,
        plan_ref: &PlanRef,
        work_package_id: &keelume_model::WorkPackageId,
    ) -> Result<WorkPackageSpecRef, FindingErrorV1> {
        let approved = current.selection().selected_plan.as_ref() == Some(plan_ref)
            && current.plan().is_some_and(|plan| {
                plan.id == plan_ref.plan_id
                    && plan.revision == plan_ref.revision
                    && plan.state == keelume_model::DeclarationState::Approved
            });
        Self::eligibility_selected_work_package_spec(
            approved,
            current.selected_work_package_specs(),
            plan_ref,
            work_package_id,
        )
    }

    fn eligibility_selected_work_package_spec(
        approved: bool,
        selected: &[WorkPackageSpecRef],
        plan_ref: &PlanRef,
        work_package_id: &keelume_model::WorkPackageId,
    ) -> Result<WorkPackageSpecRef, FindingErrorV1> {
        if !approved {
            return Err(local(
                FindingErrorCodeV1::PlanNotCurrent,
                FindingObjectKeyV1::Plan {
                    plan_ref: Some(plan_ref.clone()),
                },
            ));
        }
        let current_work_package_spec_ref = selected
            .iter()
            .find(|reference| &reference.work_package_id == work_package_id)
            .cloned()
            .ok_or_else(|| {
                local(
                    FindingErrorCodeV1::WorkPackageSpecNotCurrent,
                    FindingObjectKeyV1::WorkPackageSpec {
                        work_package_spec_ref: None,
                    },
                )
            })?;
        Ok(current_work_package_spec_ref)
    }
    pub fn historical_accepted<'a>(
        history: &'a AttemptHistoryV1,
        plan: &PlanRef,
    ) -> Vec<&'a AttemptRecordV1> {
        history
            .records()
            .iter()
            .filter(|record| {
                record.attempt().state == AttemptState::Accepted && record.attempt().plan == *plan
            })
            .collect()
    }
    pub fn current_accepted<'a>(
        current: &'a AttemptCurrentV1,
        plan: &PlanRef,
        work_package: &WorkPackageSpecRef,
    ) -> Option<&'a AttemptRecordV1> {
        matching_current_accepted(current.record().as_ref(), plan, work_package)
    }
    pub fn eligibility(
        engine: &Engine,
        replay: &FindingReplayV1,
        evaluation: &FindingEvaluationV1,
        plan_ref: &PlanRef,
        work_package_id: &keelume_model::WorkPackageId,
        attempts: &crate::attempt::AttemptSnapshot,
    ) -> Result<FindingEligibilityV1, FindingErrorV1> {
        let current_work_package_spec_ref =
            Self::eligibility_work_package_spec(engine, plan_ref, work_package_id)?;
        replay.validate_engine(engine)?;
        Self::eligibility_for_selected_work_package(
            replay,
            evaluation,
            plan_ref,
            work_package_id,
            current_work_package_spec_ref,
            attempts,
        )
    }

    pub fn eligibility_from_current(
        current: &crate::CurrentCompilation,
        replay: &FindingReplayV1,
        evaluation: &FindingEvaluationV1,
        plan_ref: &PlanRef,
        work_package_id: &keelume_model::WorkPackageId,
        attempts: &crate::attempt::AttemptSnapshot,
    ) -> Result<FindingEligibilityV1, FindingErrorV1> {
        let current_work_package_spec_ref =
            Self::eligibility_work_package_spec_from_current(current, plan_ref, work_package_id)?;
        if current.project().id != replay.state.project_id {
            return Err(FindingErrorV1::upstream());
        }
        Self::eligibility_for_selected_work_package(
            replay,
            evaluation,
            plan_ref,
            work_package_id,
            current_work_package_spec_ref,
            attempts,
        )
    }

    /// Qualified head facts share the original result policy without Full
    /// history bodies. The Attempt producer must have demanded this WorkPackage.
    pub fn eligibility_head(
        engine: &Engine,
        head: &FindingHeadFactsV1,
        current: &FindingCurrentV1,
        evaluation: &FindingHeadEvaluationV1,
        attempts: &crate::attempt::replay::AttemptRawReadBasis,
        plan_ref: &PlanRef,
        work_package_id: &keelume_model::WorkPackageId,
    ) -> Result<FindingEligibilityV1, FindingErrorV1> {
        Self::eligibility_query(
            engine,
            head,
            current,
            evaluation,
            EligibilityAttempts::Current(attempts),
            plan_ref,
            work_package_id,
        )
    }

    pub fn eligibility_history(
        engine: &Engine,
        head: &FindingHeadFactsV1,
        current: &FindingCurrentV1,
        evaluation: &FindingHeadEvaluationV1,
        attempts: &crate::attempt::replay::AttemptHistoryBasis,
        record: Option<&AttemptRecordV1>,
        plan_ref: &PlanRef,
        work_package_id: &keelume_model::WorkPackageId,
    ) -> Result<FindingEligibilityV1, FindingErrorV1> {
        Self::eligibility_query(
            engine,
            head,
            current,
            evaluation,
            EligibilityAttempts::History(attempts, record),
            plan_ref,
            work_package_id,
        )
    }

    /// Immutable obligations are read-only. The caller requalifies unchanged
    /// declarations/selection; accepted Attempt facts still belong to this cut.
    pub fn eligibility_read(
        basis: &FindingReadObligationsV1,
        current: &FindingCurrentV1,
        evaluation: &FindingHeadEvaluationV1,
        attempts: &crate::attempt::replay::AttemptRawReadBasis,
        plan_ref: &PlanRef,
        work_package_id: &keelume_model::WorkPackageId,
    ) -> Result<FindingEligibilityV1, FindingErrorV1> {
        let approved = &basis.current_plan == plan_ref
            && basis
                .plans
                .get(&policy_plan_key(plan_ref))
                .is_some_and(|plan| {
                    plan.reference == *plan_ref
                        && plan.state == keelume_model::DeclarationState::Approved
                });
        let selected = Self::eligibility_selected_work_package_spec(
            approved,
            &basis.selected_work_packages,
            plan_ref,
            work_package_id,
        )?;
        Self::eligibility_for_head_work_package(
            &basis.project_id,
            &basis.source,
            current,
            evaluation,
            EligibilityAttempts::Current(attempts),
            plan_ref,
            selected,
        )
    }

    fn eligibility_query(
        engine: &Engine,
        head: &FindingHeadFactsV1,
        current: &FindingCurrentV1,
        evaluation: &FindingHeadEvaluationV1,
        attempts: EligibilityAttempts<'_>,
        plan_ref: &PlanRef,
        work_package_id: &keelume_model::WorkPackageId,
    ) -> Result<FindingEligibilityV1, FindingErrorV1> {
        let selected = Self::eligibility_work_package_spec(engine, plan_ref, work_package_id)?;
        head.validate_head_engine(engine)?;
        Self::eligibility_for_head_work_package(
            &head.project_id,
            &FindingSourceCut {
                sequence: head.source.sequence,
                event_digest: head.source.event_digest.clone(),
            },
            current,
            evaluation,
            attempts,
            plan_ref,
            selected,
        )
    }

    fn eligibility_for_head_work_package(
        project: &keelume_model::ProjectId,
        source: &FindingSourceCut,
        current: &FindingCurrentV1,
        evaluation: &FindingHeadEvaluationV1,
        attempts: EligibilityAttempts<'_>,
        plan_ref: &PlanRef,
        selected: WorkPackageSpecRef,
    ) -> Result<FindingEligibilityV1, FindingErrorV1> {
        let work_package_id = &selected.work_package_id.clone();
        current.validate_evaluation(evaluation)?;
        let attempts = match attempts {
            EligibilityAttempts::Current(attempts) => attempts.query_work_package(work_package_id),
            EligibilityAttempts::History(attempts, record) => {
                attempts.query_work_package(work_package_id, record)
            }
        }
        .map_err(|_| FindingErrorV1::upstream())?;
        if project != &current.project_id
            || attempts.project != &current.project_id
            || source != &current.source
            || attempts.source.sequence != current.source.sequence
            || attempts.source.event_digest != current.source.event_digest
            || evaluation.current_plan_ref != *plan_ref
            || evaluation
                .decisions
                .selected_work_package_specs
                .get(work_package_id)
                != Some(&selected)
        {
            return Err(FindingErrorV1::upstream());
        }
        let historical = attempts
            .accepted
            .iter()
            .map(|fact| fact.readiness())
            .filter(|readiness| {
                readiness.plan_ref() == plan_ref
                    && &readiness.work_package_spec_ref().work_package_id == work_package_id
            })
            .map(accepted_readiness_row)
            .collect();
        let accepted = matching_current_accepted(attempts.record, plan_ref, &selected)
            .map(|record| {
                let readiness = attempts
                    .accepted
                    .iter()
                    .map(|fact| fact.readiness())
                    .find(|readiness| readiness.attempt_id() == &record.attempt().id)
                    .ok_or_else(FindingErrorV1::upstream)?;
                accepted_from_readiness(record, readiness)
            })
            .transpose()?;
        eligibility_result(
            &evaluation.decisions,
            plan_ref,
            work_package_id,
            selected,
            historical,
            accepted,
        )
    }

    fn eligibility_for_selected_work_package(
        replay: &FindingReplayV1,
        evaluation: &FindingEvaluationV1,
        plan_ref: &PlanRef,
        work_package_id: &keelume_model::WorkPackageId,
        current_work_package_spec_ref: WorkPackageSpecRef,
        attempts: &crate::attempt::AttemptSnapshot,
    ) -> Result<FindingEligibilityV1, FindingErrorV1> {
        replay.validate_evaluation(evaluation)?;
        evaluation.require_selected_work_package(plan_ref, &current_work_package_spec_ref)?;
        attempts
            .validate_event_source(&replay.events)
            .map_err(|_| FindingErrorV1::upstream())?;
        if attempts.state().project_id() != replay.state.project_id()
            || attempts.state().state_root() != &replay.attempt_head_root
        {
            return Err(FindingErrorV1::upstream());
        }
        // Pure projections from one completed owner; no additional acquisition or replay.
        let history = attempts
            .history(work_package_id)
            .map_err(|_| FindingErrorV1::upstream())?;
        let accepted = Self::historical_accepted(&history, plan_ref);
        let historical_accepted_attempts = accepted
            .iter()
            .map(|record| {
                let readiness = attempts
                    .readiness(&record.attempt().id)
                    .map_err(|_| FindingErrorV1::upstream())?;
                accepted_from_readiness(record, &readiness)
            })
            .collect::<Result<Vec<_>, _>>()?;
        let current = attempts
            .current(work_package_id)
            .map_err(|_| FindingErrorV1::upstream())?;
        let current_accepted_attempt =
            Self::current_accepted(&current, plan_ref, &current_work_package_spec_ref)
                .map(|record| {
                    let readiness = attempts
                        .readiness(&record.attempt().id)
                        .map_err(|_| FindingErrorV1::upstream())?;
                    accepted_from_readiness(record, &readiness)
                })
                .transpose()?;
        eligibility_result(
            &evaluation.decisions,
            plan_ref,
            work_package_id,
            current_work_package_spec_ref,
            historical_accepted_attempts,
            current_accepted_attempt,
        )
    }
}

/// One result policy after the source wrapper has checked selection, owner
/// completion and accepted readiness. This does not establish a source cut.
fn eligibility_result(
    decisions: &FindingDecisionsV1,
    plan_ref: &PlanRef,
    work_package_id: &keelume_model::WorkPackageId,
    current_work_package_spec_ref: WorkPackageSpecRef,
    mut historical_accepted_attempts: Vec<FindingAcceptedAttemptV1>,
    current_accepted_attempt: Option<FindingAcceptedAttemptV1>,
) -> Result<FindingEligibilityV1, FindingErrorV1> {
    historical_accepted_attempts.sort_by(|left, right| {
        roots::canonical_bytes(left)
            .expect("accepted row canonicalizes")
            .cmp(&roots::canonical_bytes(right).expect("accepted row canonicalizes"))
    });
    let mut active_work_package_blocker_roots = decisions
        .work_package_blockers
        .values()
        .filter(|blocker| blocker.work_package_id() == work_package_id)
        .map(|blocker| blocker.record_root().clone())
        .collect::<Vec<_>>();
    let mut active_plan_blocker_roots = decisions.active_plan_blocker_roots.clone();
    active_work_package_blocker_roots.sort();
    active_work_package_blocker_roots.dedup();
    active_plan_blocker_roots.sort();
    active_plan_blocker_roots.dedup();
    let finding_clear =
        active_work_package_blocker_roots.is_empty() && active_plan_blocker_roots.is_empty();
    let current_revision_accepted = current_accepted_attempt.is_some();
    let mut eligibility = FindingEligibilityV1 {
        schema_version: 1,
        plan_ref: plan_ref.clone(),
        work_package_id: work_package_id.clone(),
        current_work_package_spec_ref,
        historical_accepted_attempts,
        current_accepted_attempt,
        active_work_package_blocker_roots,
        active_plan_blocker_roots,
        finding_clear,
        current_revision_accepted,
        release_eligible_under_findings: finding_clear && current_revision_accepted,
        eligibility_root: keelume_model::Sha256Digest::zero(),
    };
    eligibility.eligibility_root = roots::eligibility_root(&eligibility)?;
    Ok(eligibility)
}

fn matching_current_accepted<'a>(
    record: Option<&'a AttemptRecordV1>,
    plan: &PlanRef,
    work_package: &WorkPackageSpecRef,
) -> Option<&'a AttemptRecordV1> {
    record.filter(|record| {
        record.attempt().state == AttemptState::Accepted
            && record.attempt().plan == *plan
            && record.attempt().work_package_spec == *work_package
    })
}

fn accepted_from_readiness(
    record: &AttemptRecordV1,
    readiness: &AttemptReadinessV1,
) -> Result<FindingAcceptedAttemptV1, FindingErrorV1> {
    if readiness.attempt_id() != &record.attempt().id
        || readiness.project_id() != &record.attempt().project_id
        || readiness.plan_ref() != &record.attempt().plan
        || readiness.work_package_spec_ref() != &record.attempt().work_package_spec
        || readiness.accepted_record_root() != record.record_root()
    {
        return Err(FindingErrorV1::upstream());
    }
    Ok(accepted_readiness_row(readiness))
}

fn accepted_readiness_row(readiness: &AttemptReadinessV1) -> FindingAcceptedAttemptV1 {
    FindingAcceptedAttemptV1 {
        attempt_id: readiness.attempt_id().clone(),
        plan_ref: readiness.plan_ref().clone(),
        readiness_root: readiness.readiness_root().clone(),
        work_package_spec_ref: readiness.work_package_spec_ref().clone(),
    }
}
