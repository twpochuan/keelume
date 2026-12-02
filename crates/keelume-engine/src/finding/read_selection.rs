use super::compiler::*;
use super::policy::*;
use super::*;
use crate::{AttemptReadinessV1, AttemptStateV1, Engine, WorkPackageSpecStateV1};
use keelume_model::{AttemptId, FindingSeverity, FindingState, WorkPackageSpecRef};

/// An owner-specific read choice, not pending authority. Complete quote/event
/// preparation independently repeats these checks with all acquired observations.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FindingBasisReadV1 {
    None,
    WorkPackageSpec(WorkPackageSpecRef),
    Attempt(AttemptId),
}

impl FindingCompiler {
    pub fn basis_read(
        engine: &Engine,
        record: &FindingRecordV1,
        baseline: Option<&FindingAttemptBaselineV1>,
        command: &FindingCommandV1,
        resolution: Option<&AttemptReadinessV1>,
    ) -> Result<FindingBasisReadV1, FindingErrorV1> {
        match command {
            FindingCommandV1::LinkCorrective { target, .. } => {
                if record.state != FindingState::Open
                    || record.severity != FindingSeverity::Blocking
                {
                    return Err(command_not_allowed(record.finding_id()));
                }
                match target {
                    FindingCorrectiveTargetV1::WorkPackageSpec {
                        approved_work_package_spec_ref,
                    } => {
                        correction_source(engine, record, approved_work_package_spec_ref)?;
                        Ok(FindingBasisReadV1::WorkPackageSpec(
                            approved_work_package_spec_ref.clone(),
                        ))
                    }
                    FindingCorrectiveTargetV1::Plan { approved_plan_ref } => {
                        if record.corrective_plan_ref.is_some()
                            || record.corrective_work_package_spec_ref.is_some()
                        {
                            return Err(command_not_allowed(record.finding_id()));
                        }
                        validate_plan_correction(engine, record, approved_plan_ref)?;
                        Ok(FindingBasisReadV1::None)
                    }
                }
            }
            FindingCommandV1::Resolve { proof, .. } => {
                if record.state != FindingState::Open
                    || record.severity != FindingSeverity::Blocking
                {
                    return Err(command_not_allowed(record.finding_id()));
                }
                match proof {
                    FindingResolutionProofV1::ApprovedPlan { plan_ref } => {
                        validate_plan_resolution(engine, record, plan_ref)?;
                        Ok(FindingBasisReadV1::None)
                    }
                    FindingResolutionProofV1::AcceptedAttempt { attempt_id } => {
                        let readiness = resolution.map(readiness_snapshot).ok_or_else(|| {
                            local(
                                FindingErrorCodeV1::ResolutionNotAccepted,
                                FindingObjectKeyV1::Attempt {
                                    attempt_id: Some(attempt_id.clone()),
                                },
                            )
                        })?;
                        if record.correction_mode == FindingCorrectionModeV1::CurrentAttempt
                            && record.corrective_work_package_spec_ref.is_none()
                        {
                            if record.origin_attempt_id.as_ref() != Some(attempt_id)
                                || baseline.is_none()
                            {
                                return Err(resolution_mismatch(attempt_id));
                            }
                            Ok(FindingBasisReadV1::Attempt(attempt_id.clone()))
                        } else {
                            validate_attempt_resolution_facts(
                                engine,
                                None,
                                record,
                                baseline,
                                attempt_id,
                                Some(&readiness),
                            )?;
                            Ok(FindingBasisReadV1::None)
                        }
                    }
                }
            }
            _ => Ok(FindingBasisReadV1::None),
        }
    }
    pub fn correction_attempt_reference(
        engine: &Engine,
        record: &FindingRecordV1,
        baseline: Option<&FindingAttemptBaselineV1>,
        target: &WorkPackageSpecRef,
        state: &WorkPackageSpecStateV1,
    ) -> Result<Option<AttemptId>, FindingErrorV1> {
        correction_source(engine, record, target)?;
        validate_work_package_project(engine, state)?;
        if state.latest_approved(&target.work_package_id) != Some(target) {
            return Err(local(
                FindingErrorCodeV1::WorkPackageSpecNotCurrent,
                FindingObjectKeyV1::WorkPackageSpec {
                    work_package_spec_ref: Some(target.clone()),
                },
            ));
        }
        if let Some(previous_link) = record.corrective_work_package_spec_ref.as_ref() {
            if previous_link == target
                || previous_link
                    == state
                        .latest_approved(&target.work_package_id)
                        .unwrap_or(previous_link)
            {
                return Err(local(
                    FindingErrorCodeV1::CorrectiveRevisionNotNewer,
                    FindingObjectKeyV1::WorkPackageSpec {
                        work_package_spec_ref: Some(target.clone()),
                    },
                ));
            }
            require_strict_successor(state, target, previous_link)?;
            return Ok(None);
        }

        match record.correction_mode {
            FindingCorrectionModeV1::NewWorkPackageRevision => {
                require_strict_successor(state, target, record.work_package_spec_ref())?;
                Ok(None)
            }
            FindingCorrectionModeV1::CurrentAttempt => {
                baseline.ok_or_else(|| command_not_allowed(record.finding_id()))?;
                Ok(Some(
                    record
                        .origin_attempt_id
                        .clone()
                        .ok_or_else(|| command_not_allowed(record.finding_id()))?,
                ))
            }
            _ => Err(local(
                FindingErrorCodeV1::CorrectiveWorkPackageMismatch,
                FindingObjectKeyV1::WorkPackageSpec {
                    work_package_spec_ref: Some(target.clone()),
                },
            )),
        }
    }
    pub fn correction_readiness_reference(
        engine: &Engine,
        record: &FindingRecordV1,
        baseline: Option<&FindingAttemptBaselineV1>,
        target: &WorkPackageSpecRef,
        state: &WorkPackageSpecStateV1,
        attempts: &AttemptStateV1,
    ) -> Result<Option<AttemptId>, FindingErrorV1> {
        let Some(origin) =
            Self::correction_attempt_reference(engine, record, baseline, target, state)?
        else {
            return Ok(None);
        };
        validate_attempt_project(engine, attempts)?;
        let baseline = baseline.ok_or_else(|| command_not_allowed(record.finding_id()))?;
        let origin_record = attempts
            .record(&origin)
            .ok_or_else(|| command_not_allowed(record.finding_id()))?;
        if post_finding_aborted(baseline, origin_record) {
            if target != record.work_package_spec_ref() {
                require_strict_successor(state, target, record.work_package_spec_ref())?;
            }
            Ok(None)
        } else {
            Ok(Some(origin))
        }
    }
}
pub(super) fn correction_source(
    engine: &Engine,
    record: &FindingRecordV1,
    target: &WorkPackageSpecRef,
) -> Result<(), FindingErrorV1> {
    if target.work_package_id != record.work_package_spec_ref().work_package_id {
        return Err(local(
            FindingErrorCodeV1::CorrectiveWorkPackageMismatch,
            FindingObjectKeyV1::WorkPackageSpec {
                work_package_spec_ref: Some(target.clone()),
            },
        ));
    }
    let comparison_base = record
        .corrective_work_package_spec_ref
        .as_ref()
        .unwrap_or_else(|| record.work_package_spec_ref());
    if (record.corrective_work_package_spec_ref.is_some()
        || record.correction_mode == FindingCorrectionModeV1::NewWorkPackageRevision)
        && (target == comparison_base || target.revision.get() <= comparison_base.revision.get())
    {
        return Err(local(
            FindingErrorCodeV1::CorrectiveRevisionNotNewer,
            FindingObjectKeyV1::WorkPackageSpec {
                work_package_spec_ref: Some(target.clone()),
            },
        ));
    }
    validate_current(engine, record.plan_ref(), target)?;
    Ok(())
}
