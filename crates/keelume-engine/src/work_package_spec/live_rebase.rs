//! Frozen Plan baseline-change admission. Reuses WorkPackage decision originals and
//! the actual selection lineage; no Finding or approval is fabricated.
use super::live::*;
use super::{
    WorkPackageSpecErrorCodeV1 as Code, WorkPackageSpecErrorV1 as Error,
    WorkPackageSpecPlanContextV1,
};
use keelume_model::{DeclarationState, Sha256Digest};
use serde_json::{Value, json};

fn invalid(detail: &str) -> Error {
    Error::live(Code::PlanProvenanceMismatch, detail)
}

fn validate_declared_bindings(
    request: &WorkPackageCandidateRequestV1,
    actual: &WorkPackageBaselineChangeBindingsV1,
) -> Result<(), Error> {
    let declaration = request
        .baseline_change
        .as_ref()
        .ok_or_else(|| invalid("explicit baseline-change authorization is absent"))?;
    if &declaration.bindings != actual {
        return Err(invalid(
            "baseline-change original Frozen/contexts/cut/replacement/participants/Findings differ",
        ));
    }
    Ok(())
}

#[derive(Clone, Debug)]
pub(super) struct WorkPackageBaselineChangeFactsV2 {
    selection_lineage: Value,
    comparison: super::live_plan_comparison::WorkPackagePlanComparisonV3,
}

impl WorkPackageBaselineChangeFactsV2 {
    pub(super) fn collect(
        &self,
        output: &mut super::live_basis::WorkPackageFactOutputV2,
    ) -> Result<(), Error> {
        output.collect_plan_basis(&self.comparison.before)?;
        output.collect_plan_basis(&self.comparison.after)
    }

    pub(super) fn presentation(
        &self,
        output: &super::live_basis::WorkPackageFactOutputV2,
    ) -> Result<Value, Error> {
        Ok(
            json!({"source_context_basis":output.plan_basis(&self.comparison.before)?,
            "target_context_basis":output.plan_basis(&self.comparison.after)?,
            "selection_lineage":self.selection_lineage,
            "responsibility_comparison":output.comparison(&self.comparison)?}),
        )
    }
}

pub(super) fn current_bindings(
    current: &WorkPackageCurrentV2,
    target: &WorkPackageSpecPlanContextV1,
    request: &WorkPackageCandidateRequestV1,
    participants: &crate::identity::DeclaredParticipantBasisV1,
    finding_batch_root: &Sha256Digest,
) -> Result<
    (
        WorkPackageBaselineChangeBindingsV1,
        WorkPackageBaselineChangeFactsV2,
    ),
    Error,
> {
    let old = current
        .latest(&request.candidate.work_package_id)
        .ok_or_else(|| invalid("baseline change requires an actual Frozen predecessor"))?;
    let selected = current
        .selection
        .as_ref()
        .ok_or_else(|| invalid("baseline change lacks the actual target selection"))?;
    if request.route != WorkPackageCandidateRouteV1::ReviseFrozen
        || old.candidate().state != DeclarationState::Frozen
        || request.previous.as_ref() != Some(old.reference())
        || old.reference().revision.get().checked_add(1) != Some(request.candidate.revision.get())
        || request.candidate.state != DeclarationState::Frozen
        || request.evolution.is_none()
        || old.plan_ref() == &request.plan_ref
    {
        return Err(invalid(
            "baseline change requires the exact next Frozen revision, explicit evolution and a different PlanRef",
        ));
    }
    if target.project != current.project
        || target.plan_ref() != &request.plan_ref
        || target.provenance.artifact_ref().generation_id != current.generation_id
        || old.plan_basis.project_id != current.project.id
        || old.plan_basis.plan_ref != *old.plan_ref()
        || old.plan_basis.plan_artifact.generation_id != current.generation_id
        || selected.selected_plan != request.plan_ref
        || old.metadata.selection_coordinate.sequence >= old.coordinate().sequence
        || old.coordinate().sequence >= selected.coordinate.sequence
    {
        return Err(invalid(
            "Frozen source and current selection do not delimit an exact original Project/Plan/generation cut",
        ));
    }
    let target_facts = current
        .plan_facts
        .share(super::live_plan_facts::WorkPackagePlanFactsV2::from_context(target)?)?;
    let target_basis = super::live_applicability::WorkPackagePlanBasisV2::from_facts(
        target_facts,
        &request.candidate.work_package_id,
    );
    let lineage = json!({"algorithm":"keelume.work_package.baseline-selection-endpoints.v2","generation_id":current.generation_id,"project_id":current.project.id,
        "source":{"plan_ref":old.plan_ref(),"coordinate":old.metadata.selection_coordinate,"occurrence_root":old.metadata.selection_occurrence_root,
            "event_digest":old.metadata.selection_event_digest},
        "frozen":{"reference":old.reference(),"coordinate":old.coordinate(),"candidate_root":old.candidate_content_root()},
        "target":{"plan_ref":request.plan_ref,"coordinate":selected.coordinate,"occurrence_root":selected.occurrence_root,
            "event_digest":request.selection_event_digest}});
    let comparison = super::live_plan_comparison::WorkPackagePlanComparisonV3::new(
        old.plan_basis.clone(),
        target_basis,
        &request.candidate.work_package_id,
    )?;
    let actual = WorkPackageBaselineChangeBindingsV1 {
        source_frozen_ref: old.reference().clone(),
        source_candidate_root: old.candidate_content_root().clone(),
        source_plan_ref: old.plan_ref().clone(),
        source_context_root: old.plan_basis.context_root.clone(),
        target_plan_ref: request.plan_ref.clone(),
        target_context_root: comparison.after.context_root.clone(),
        source_selection_event_digest: old.metadata.selection_event_digest.clone(),
        target_selection_event_digest: request.selection_event_digest.clone(),
        selection_lineage_root: super::live_policy::digest(&lineage)?,
        target_candidate_root: request.candidate_content_root()?,
        source_participant_basis_root: old.participant_basis.root().clone(),
        target_participant_basis_root: participants.root().clone(),
        finding_batch_root: finding_batch_root.clone(),
        responsibility_comparison_root: comparison.root().clone(),
    };
    Ok((
        actual,
        WorkPackageBaselineChangeFactsV2 {
            selection_lineage: lineage,
            comparison,
        },
    ))
}

pub(super) fn admit_current(
    current: &WorkPackageCurrentV2,
    request: &WorkPackageCandidateRequestV1,
    observed: &WorkPackageAdmissionObservationV1,
    actual: WorkPackageBaselineChangeBindingsV1,
) -> Result<WorkPackageBaselineChangeDecisionV1, Error> {
    validate_declared_bindings(request, &actual)?;
    Ok(WorkPackageBaselineChangeDecisionV1 {
        bindings: actual,
        decision_subject_root: request.baseline_change_subject_root()?,
        resolved_grant: super::live_decision::resolve_decision_facts(
            &current.decision_authority,
            request,
            observed,
        )?,
    })
}
