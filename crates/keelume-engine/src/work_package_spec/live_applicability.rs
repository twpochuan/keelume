//! One current-responsibility owner. Complete originals stay immutable; this
//! result is a pure fold over actual selection cuts, not a qualification store.
use super::live::*;
use super::live_plan_comparison::WorkPackagePlanComparisonV3;
use super::live_plan_facts::{WorkPackagePlanFactsTableV4, WorkPackagePlanFactsV2};
#[cfg(test)]
use super::live_policy::{
    WorkPackageResponsibilityWorkEvent as WorkEvent,
    observe_work_package_responsibility_event as observe_work,
};
use super::{
    WorkPackageSpecErrorCodeV1 as Code, WorkPackageSpecErrorV1 as Error,
    WorkPackageSpecPlanContextV1,
};
use keelume_model::{PlanRef, Sha256Digest, WorkPackageId};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

fn direct_method_hard_fields_equal(
    before: &keelume_model::WorkPackageSpecRevision,
    target: &keelume_model::WorkPackageSpecRevision,
    before_risk: &super::WorkPackageSpecRiskDeclarationV1,
    target_risk: &super::WorkPackageSpecRiskDeclarationV1,
) -> bool {
    continuation_declaration(before, target, ContinuationBasis::DirectMethod) == *target
        && before_risk == target_risk
}

#[derive(Clone, Copy)]
enum ContinuationBasis {
    ScopeOnly,
    DirectMethod,
}

fn continuation_declaration(
    before: &keelume_model::WorkPackageSpecRevision,
    target: &keelume_model::WorkPackageSpecRevision,
    basis: ContinuationBasis,
) -> keelume_model::WorkPackageSpecRevision {
    let mut declaration = before.clone();
    declaration.revision = target.revision;
    match basis {
        ContinuationBasis::ScopeOnly => declaration.allowed_paths = target.allowed_paths.clone(),
        ContinuationBasis::DirectMethod => declaration.in_scope = target.in_scope.clone(),
    }
    declaration
}

struct ContinuationContent<'a> {
    candidate: &'a keelume_model::WorkPackageSpecRevision,
    markdown: &'a str,
    risk: &'a super::WorkPackageSpecRiskDeclarationV1,
    coverage: &'a super::live_policy::WorkPackageCandidateCoverageV1,
    bindings: &'a super::context::WorkPackageOriginalVerificationBindingsV1,
    plan: &'a WorkPackagePlanBasisV2,
}

impl<'a> ContinuationContent<'a> {
    fn original(original: &'a WorkPackageResolvedApprovalOriginalV1) -> Self {
        let record = original.record();
        Self {
            candidate: record.candidate(),
            markdown: record.markdown_body(),
            risk: record.risk(),
            coverage: record.coverage(),
            bindings: &original.verification_bindings,
            plan: record.plan_basis(),
        }
    }
}

// The actual Approved endpoint guards and the conditional diagnostic share
// these comparisons. Qualification and durable lineage remain separate gates.
fn continuation_content_checks(
    before: &ContinuationContent<'_>,
    target: &ContinuationContent<'_>,
    basis: ContinuationBasis,
) -> Result<[(&'static str, bool); 8], Error> {
    let hard_fields = match basis {
        ContinuationBasis::DirectMethod => direct_method_hard_fields_equal(
            before.candidate,
            target.candidate,
            before.risk,
            target.risk,
        ),
        ContinuationBasis::ScopeOnly => {
            continuation_declaration(before.candidate, target.candidate, basis) == *target.candidate
                && before.risk == target.risk
        }
    };
    let plan_unchanged = before.plan.facts.root() == target.plan.facts.root()
        || WorkPackagePlanComparisonV3::new(
            before.plan.clone(),
            target.plan.clone(),
            &before.candidate.work_package_id,
        )?
        .status
            == "unchanged";
    Ok([
        ("hard_fields_and_risk", hard_fields),
        ("verification_bindings", before.bindings == target.bindings),
        (
            "derived_risk_flags",
            before.coverage.derived_risk_flags == target.coverage.derived_risk_flags,
        ),
        (
            "risk_class",
            before.coverage.risk_class == target.coverage.risk_class,
        ),
        (
            "required_slots",
            before.coverage.required_slots == target.coverage.required_slots,
        ),
        ("plan_responsibilities", plan_unchanged),
        (
            "scope",
            match basis {
                ContinuationBasis::ScopeOnly => strict_tree_expansion(
                    &before.candidate.allowed_paths,
                    &target.candidate.allowed_paths,
                ),
                ContinuationBasis::DirectMethod => {
                    before.candidate.allowed_paths == target.candidate.allowed_paths
                }
            },
        ),
        (
            "markdown",
            matches!(basis, ContinuationBasis::DirectMethod) || before.markdown == target.markdown,
        ),
    ])
}

// Explain only the first difference after typed equality has already failed.
// This is not a second field-policy table or a generic comparison protocol.
fn first_content_difference(before: &Value, target: &Value, path: &str) -> String {
    match (before, target) {
        (Value::Object(left), Value::Object(right)) => {
            let keys = left.keys().chain(right.keys()).collect::<BTreeSet<_>>();
            for key in keys {
                if left.get(key) != right.get(key) {
                    let next = format!("{path}/{}", key.replace('~', "~0").replace('/', "~1"));
                    return match (left.get(key), right.get(key)) {
                        (Some(left), Some(right)) => first_content_difference(left, right, &next),
                        _ => next,
                    };
                }
            }
        }
        (Value::Array(left), Value::Array(right)) => {
            for index in 0..left.len().max(right.len()) {
                if left.get(index) != right.get(index) {
                    let next = format!("{path}/{index}");
                    return match (left.get(index), right.get(index)) {
                        (Some(left), Some(right)) => first_content_difference(left, right, &next),
                        _ => next,
                    };
                }
            }
        }
        _ => {}
    }
    path.to_owned()
}

fn continuation_check_rows(
    before: &ContinuationContent<'_>,
    target: &ContinuationContent<'_>,
    basis: ContinuationBasis,
    checks: &[(&str, bool)],
) -> Vec<Value> {
    checks.iter().map(|(name, matched)| {
        let path = if *matched {
            None
        } else if *name == "hard_fields_and_risk" {
            let normalized = continuation_declaration(before.candidate, target.candidate, basis);
            Some(if normalized != *target.candidate {
                first_content_difference(&json!(normalized), &json!(target.candidate), "/candidate")
            } else {
                first_content_difference(&json!(before.risk), &json!(target.risk), "/risk")
            })
        } else {
            Some(match *name {
                "scope" => "/candidate/allowed_paths".to_owned(),
                "markdown" => "/markdown_body".to_owned(),
                _ => format!("/{name}"),
            })
        };
        json!({"condition":name,"status":if *matched {"matched"} else {"mismatch"},"field_path":path})
    }).collect()
}

// Borrowed, already checked candidate facts. No Approved original or capability
// is constructed for the hypothetical content comparison.
pub(super) struct ContinuationCandidate<'a> {
    pub(super) candidate: &'a keelume_model::WorkPackageSpecRevision,
    pub(super) markdown: &'a str,
    pub(super) risk: &'a super::WorkPackageSpecRiskDeclarationV1,
    pub(super) coverage: &'a super::live_policy::WorkPackageCandidateCoverageV1,
    pub(super) milestone_bindings: &'a [super::MilestoneVerificationBindingDraftV1],
    pub(super) plan: &'a WorkPackagePlanBasisV2,
    pub(super) evolution: Option<&'a WorkPackageEvolutionV1>,
    pub(super) correspondence: Option<&'a WorkPackageEvolutionRequestV1>,
    pub(super) candidate_root: &'a Sha256Digest,
    pub(super) source: &'static str,
}

fn projected_approved_content(
    candidate: &keelume_model::WorkPackageSpecRevision,
) -> keelume_model::WorkPackageSpecRevision {
    let mut projected = candidate.clone();
    projected.state = keelume_model::DeclarationState::Approved;
    projected
}

pub(super) fn continuation_requirements(
    before: &WorkPackageResolvedApprovalOriginalV1,
    target: ContinuationCandidate<'_>,
    selected_plan: &PlanRef,
) -> Result<Value, Error> {
    let projected = projected_approved_content(target.candidate);
    let ids = target
        .milestone_bindings
        .iter()
        .map(|row| row.definition_id.clone())
        .collect::<Vec<_>>();
    let definitions = target.plan.facts.verification_definition_contents(&ids)?;
    let bindings = super::context::WorkPackageOriginalVerificationBindingsV1::from_definitions(
        &projected,
        target.milestone_bindings,
        &definitions,
    )?;
    let old = ContinuationContent::original(before);
    let proposed = ContinuationContent {
        candidate: &projected,
        markdown: target.markdown,
        risk: target.risk,
        coverage: target.coverage,
        bindings: &bindings,
        plan: target.plan,
    };
    let identity_matches = old.candidate.work_package_id == projected.work_package_id
        && old.plan.project_id == target.plan.project_id
        && before.provenance().as_value()["qualification"]["selected_plan"] == json!(selected_plan);
    let mut bases = Vec::new();
    for (kind, basis) in [
        ("mechanical_scope_only", ContinuationBasis::ScopeOnly),
        ("direct_reviewed_method", ContinuationBasis::DirectMethod),
    ] {
        let checks = continuation_content_checks(&old, &proposed, basis)?;
        let mut rows = continuation_check_rows(&old, &proposed, basis, &checks);
        rows.push(json!({"condition":"same_work_package_project_selected_plan","status":if identity_matches {"matched"} else {"mismatch"},"field_path":"/plan_ref"}));
        if matches!(basis, ContinuationBasis::DirectMethod) {
            rows.extend(super::live_replay::direct_method_preparation_checks(
                before.record(),
                &projected,
                target.markdown,
                target.evolution,
                target.correspondence,
            ));
        }
        let mismatch = rows.iter().any(|row| row["status"] == "mismatch");
        bases.push(json!({"basis":kind,"comparison":if mismatch {"incompatible_at_observed_candidate"} else {"no_known_content_mismatch"},"conditions":rows}));
    }
    Ok(
        json!({"schema_version":1,"authority":false,"write_authorized":false,"scope":"necessary_conditions_only",
        "selected_plan":selected_plan,
        "baseline":{"reference":before.record().reference(),"coordinate":before.record().coordinate(),"candidate_content_root":before.record().candidate_content_root(),"source_cut":before.source_cut},
        "candidate_source":{"kind":target.source,"state":target.candidate.state,"declared_ref":{"work_package_id":target.candidate.work_package_id,"revision":target.candidate.revision},"candidate_content_root":target.candidate_root},
        "projection":{"kind":"state_only_content_comparison","assumption":"normal Freeze and approval preserve this candidate content","no_approved_reference":true},
        "bases":bases,
        "not_established_by_this_diagnostic":["review_and_approved_equivalent_dispositions","actual_approved_target_and_lineage","current_qualification","attempt_admission","upstream_accepted_usable","actor_participants_findings","workspace_workset_conflicts","human_restrictions_and_save_authorization","runtime_publication","host_effect_permission"],
        "limitations":["No known content mismatch is not eligibility or execution permission; actual readiness remains a separate observation.","The observed candidate and binding may change; Save and Continue recheck their actual current inputs.","Declared correspondence is not a semantic equivalence judgment or an Approved disposition."]}),
    )
}

enum EffectiveWorkPackageDecision<'a> {
    Fixed(&'a WorkPackageSelectionDecisionV2),
    Direct(&'a WorkPackageDirectApprovalV2),
}

impl WorkPackageQualifiedApprovalV1 {
    /// Direct acceptance dependencies in the selected Plan, not responsibility
    /// support, provider closure, Accepted state or Attempt readiness.
    pub fn required_upstream_work_package_ids(&self) -> Result<Vec<WorkPackageId>, Error> {
        let Some(endpoint) = self.selected_plan_facts.commitment_sources.as_ref() else {
            // Without a responsibility contract, this representation contains
            // only the Plan's direct dependency edges. This does not qualify an
            // otherwise unclassified WorkPackage or relax its admission policy.
            return Ok(self
                .selected_plan_facts
                .execution_dependencies
                .iter()
                .filter(|(work_package, _)| work_package == &self.approved_ref().work_package_id)
                .map(|(_, upstream)| upstream.clone())
                .collect());
        };
        let mut upstream = BTreeSet::new();
        for source in endpoint.sources() {
            let reference = &source.key["source_ref"];
            if source.key["kind"] != "responsibility_source" || reference["kind"] != "dependency" {
                continue;
            }
            let downstream = reference["downstream_work_package_id"]
                .as_str()
                .ok_or_else(|| invalid("dependency downstream WorkPackage ID is absent"))?;
            if downstream != self.approved_ref().work_package_id.as_str() {
                continue;
            }
            let id = reference["upstream_work_package_id"]
                .as_str()
                .ok_or_else(|| invalid("dependency upstream WorkPackage ID is absent"))?;
            upstream.insert(
                WorkPackageId::new(id)
                    .map_err(|_| invalid("dependency upstream WorkPackage ID is invalid"))?,
            );
        }
        Ok(upstream.into_iter().collect())
    }
}

impl WorkPackageCurrentV2 {
    /// Compare the entire Approved endpoints before asking acquisition for the
    /// genuine lineage. Only revision and allowed_paths may differ in the
    /// declaration. Event-varying roots are verified by their actual producers.
    pub fn scope_only_successor_read_set(
        &self,
        planning: &crate::planning::draft::PlanningCurrentV2,
        qualified: &WorkPackageQualifiedApprovalV1,
        before: &WorkPackageResolvedApprovalOriginalV1,
        target: &WorkPackageResolvedApprovalOriginalV1,
    ) -> Result<WorkPackageScopeOnlySuccessorReadV1, Error> {
        let refusal = || {
            Error::live(
                Code::WorkPackageNotCurrent,
                "scope-only continuation requires unchanged complete commitments and a strict Tree expansion",
            )
        };
        let current =
            self.qualified_approval(planning, &qualified.approved_ref().work_package_id)?;
        if current
            .as_ref()
            .map(WorkPackageQualifiedApprovalV1::start_provenance)
            != Some(qualified.start_provenance())
            || target.provenance() != qualified.start_provenance()
            || target.record().reference() != qualified.approved_ref()
            || target.record().coordinate() != qualified.approval_coordinate()
            || !qualified.in_selected_frontier()
        {
            return Err(refusal());
        }
        self.check_scope_only_original_endpoints(qualified.selected_plan_ref(), before, target)?;
        self.scope_only_successor_lineage(qualified, before, target)
    }

    // Historical Save restoration uses this same endpoint policy without
    // manufacturing a current qualification from serialized provenance.
    pub(super) fn check_scope_only_original_endpoints(
        &self,
        selected_plan: &keelume_model::PlanRef,
        before: &WorkPackageResolvedApprovalOriginalV1,
        target: &WorkPackageResolvedApprovalOriginalV1,
    ) -> Result<(), Error> {
        let refusal = || {
            Error::live(
                Code::WorkPackageNotCurrent,
                "scope-only continuation requires unchanged complete commitments and a strict Tree expansion",
            )
        };
        let old = before.record();
        let new = target.record();
        if old.candidate().state != keelume_model::DeclarationState::Approved
            || new.candidate().state != keelume_model::DeclarationState::Approved
            || old.reference().work_package_id != new.reference().work_package_id
            || old.reference() == new.reference()
            || old.participant_basis().generation_id() != &self.generation_id
            || new.participant_basis().generation_id() != &self.generation_id
            || old.plan_basis().project_id != self.project.id
            || new.plan_basis().project_id != self.project.id
            || before.provenance().as_value()["qualification"]["selected_plan"]
                != json!(selected_plan)
            || !continuation_content_checks(
                &ContinuationContent::original(before),
                &ContinuationContent::original(target),
                ContinuationBasis::ScopeOnly,
            )?
            .iter()
            .all(|(_, matched)| *matched)
        {
            return Err(refusal());
        }
        Ok(())
    }

    /// Produce the complete C relation at this joined, qualified cut.
    /// Historical restoration calls the same original policy without this gate.
    pub fn approved_successor(
        &self,
        planning: &crate::planning::draft::PlanningCurrentV2,
        qualified: &WorkPackageQualifiedApprovalV1,
        before: &WorkPackageResolvedApprovalOriginalV1,
        target: &WorkPackageResolvedApprovalOriginalV1,
    ) -> Result<WorkPackageApprovedSuccessorV1, Error> {
        if before.record().reference() == target.record().reference() {
            return Err(Error::live(
                Code::WorkPackageNotCurrent,
                "Continue requires a different Approved revision",
            ));
        }
        self.approved_save_basis(planning, qualified, before, target)
    }

    /// A current-approval Save binds the existing immutable approval. Only a
    /// genuinely different Approved endpoint may authorize a Continue.
    pub fn approved_save_basis(
        &self,
        planning: &crate::planning::draft::PlanningCurrentV2,
        qualified: &WorkPackageQualifiedApprovalV1,
        before: &WorkPackageResolvedApprovalOriginalV1,
        target: &WorkPackageResolvedApprovalOriginalV1,
    ) -> Result<WorkPackageApprovedSuccessorV1, Error> {
        let current =
            self.qualified_approval(planning, &qualified.approved_ref().work_package_id)?;
        if current
            .as_ref()
            .map(WorkPackageQualifiedApprovalV1::start_provenance)
            != Some(qualified.start_provenance())
            || target.provenance() != qualified.start_provenance()
            || target.record().reference() != qualified.approved_ref()
            || target.record().coordinate() != qualified.approval_coordinate()
            || !qualified.in_selected_frontier()
        {
            return Err(Error::live(
                Code::WorkPackageNotCurrent,
                "Approved successor requires the exact current qualified target",
            ));
        }
        self.original_approved_successor(before, target, target.source_cut)
    }

    pub(super) fn check_direct_reviewed_method_original_endpoints(
        &self,
        selected_plan: &PlanRef,
        before: &WorkPackageResolvedApprovalOriginalV1,
        target: &WorkPackageResolvedApprovalOriginalV1,
    ) -> Result<(), Error> {
        let old = before.record();
        let new = target.record();
        let refusal = || {
            Error::live(
                Code::WorkPackageNotCurrent,
                "direct reviewed method requires unchanged complete hard commitments and the same scope",
            )
        };
        if old.candidate().state != keelume_model::DeclarationState::Approved
            || new.candidate().state != keelume_model::DeclarationState::Approved
            || old.reference().work_package_id != new.reference().work_package_id
            || old.reference() == new.reference()
            || old.participant_basis().generation_id() != &self.generation_id
            || new.participant_basis().generation_id() != &self.generation_id
            || old.plan_basis().project_id != self.project.id
            || new.plan_basis().project_id != self.project.id
            || before.provenance().as_value()["qualification"]["selected_plan"]
                != json!(selected_plan)
            || !continuation_content_checks(
                &ContinuationContent::original(before),
                &ContinuationContent::original(target),
                ContinuationBasis::DirectMethod,
            )?
            .iter()
            .all(|(_, matched)| *matched)
        {
            return Err(refusal());
        }
        Ok(())
    }

    fn effective_selection_decision<'a>(
        &'a self,
        selected_plan: &PlanRef,
        fixed: &'a WorkPackageSelectionDecisionV2,
        in_target: bool,
    ) -> EffectiveWorkPackageDecision<'a> {
        if in_target
            && let Some(proof) = self
                .work_packages
                .get(&fixed.work_package_id)
                .and_then(|track| {
                    track
                        .direct_approvals()
                        .iter()
                        .find(|proof| &proof.plan_ref == selected_plan)
                })
        {
            return EffectiveWorkPackageDecision::Direct(proof);
        }
        EffectiveWorkPackageDecision::Fixed(fixed)
    }

    /// Qualify one WorkPackage at this exact current selection without expanding its
    /// presentation. Start readiness and the original body are separate checks.
    pub fn qualified_approval(
        &self,
        planning: &crate::planning::draft::PlanningCurrentV2,
        work_package: &WorkPackageId,
    ) -> Result<Option<WorkPackageQualifiedApprovalV1>, Error> {
        self.validate_selection(planning)?;
        let Some(cut) = &self.selection else {
            return Ok(None);
        };
        if !cut.target_work_package_ids.contains(work_package) {
            return Ok(None);
        }
        let fixed = cut
            .decisions
            .iter()
            .find(|row| &row.work_package_id == work_package)
            .ok_or_else(|| invalid("selected WorkPackage has no effective selection decision"))?;
        let (kind, proof, selected_plan_facts) = match self.effective_selection_decision(
            &cut.selected_plan,
            fixed,
            true,
        ) {
            EffectiveWorkPackageDecision::Direct(proof) => (
                WorkPackageQualificationKindV1::DirectApproved,
                proof,
                &proof.plan_basis.facts,
            ),
            EffectiveWorkPackageDecision::Fixed(row) => {
                if !row.qualified {
                    return Ok(None);
                }
                let kind = match row.status.as_str() {
                    "direct_approved" => WorkPackageQualificationKindV1::DirectApproved,
                    "unchanged" => WorkPackageQualificationKindV1::CarriedUnchanged,
                    _ => {
                        return Err(invalid(
                            "qualified WorkPackage selection has no supported qualification kind",
                        ));
                    }
                };
                let proof = row.proof.as_ref().ok_or_else(|| {
                    invalid("qualified WorkPackage selection lacks its exact approval proof")
                })?;
                let facts = match kind {
                    WorkPackageQualificationKindV1::DirectApproved => &proof.plan_basis.facts,
                    WorkPackageQualificationKindV1::CarriedUnchanged => {
                        &row.comparison
                            .as_ref()
                            .ok_or_else(|| {
                                invalid("carried qualification lacks its target comparison")
                            })?
                            .after
                            .facts
                    }
                };
                (kind, proof, facts)
            }
        };
        if selected_plan_facts.plan_ref != cut.selected_plan {
            return Err(invalid(
                "qualified dependency facts do not belong to the selected Plan",
            ));
        }
        let in_selected_frontier = cut.selected_frontier.contains(work_package);
        let planning_root = planning.root().as_digest().clone();
        let qualification = json!({
            "domain":"keelume.work_package.qualified-approval.v1",
            "project_id":self.project.id,
            "generation_id":self.generation_id,
            "planning_root":planning_root,
            "work_package_root":self.root,
            "selected_plan":cut.selected_plan,
            "selection_coordinate":cut.coordinate,
            "selection_occurrence_root":cut.occurrence_root,
            "in_selected_frontier":in_selected_frontier,
            "kind":kind,
            "approval":super::live_current_facts::direct_approval_value(proof)
        });
        let qualification_root = super::live_policy::digest(&qualification)?;
        let provenance = super::live_codec::payload(&json!({
            "schema_version":1,
            "qualification":qualification,
            "qualification_root":qualification_root
        }))?;
        Ok(Some(WorkPackageQualifiedApprovalV1 {
            project_id: self.project.id.clone(),
            generation_id: self.generation_id.clone(),
            planning_root,
            work_package_root: self.root.clone(),
            selected_plan: cut.selected_plan.clone(),
            selection_coordinate: cut.coordinate.clone(),
            selection_occurrence_root: cut.occurrence_root.clone(),
            in_selected_frontier,
            kind,
            proof: proof.clone(),
            selected_plan_facts: Arc::clone(selected_plan_facts),
            qualification_root,
            provenance,
        }))
    }

    pub fn prepare_selection(
        &self,
        before: &crate::planning::draft::PlanningCurrentV2,
        after: &crate::planning::draft::PlanningCurrentV2,
        target: &WorkPackageSpecPlanContextV1,
    ) -> Result<StagedWorkPackageSelectionV2, Error> {
        self.validate_selection(before)?;
        let selected = after
            .selected_approved()
            .map_err(|error| invalid(&error.to_string()))?;
        let occurrence = selected.selection();
        if after.project() != &self.project
            || after.generation_id() != &self.generation_id
            || target.project != self.project
            || target.plan_ref() != occurrence.selected_plan()
            || target.provenance.artifact_ref() != selected.approval().artifact_reference()
            || target.plan
                != *selected
                    .approval()
                    .candidate()
                    .map_err(|error| invalid(&error.to_string()))?
            || occurrence.previous_selection() != before.selection().map(|row| row.selected_plan())
            || before.selection().is_some_and(|row| {
                row.coordinate().sequence() >= occurrence.coordinate().sequence()
            })
            || self.work_packages.values().any(|track| {
                track.head().coordinate().sequence() >= occurrence.coordinate().sequence()
                    || track.head().reviews.iter().any(|review| {
                        review.conclusion.sequence >= occurrence.coordinate().sequence()
                    })
            })
        {
            return Err(invalid(
                "WorkPackage selection is not the exact next sealed Planning occurrence and before-cut WorkPackage state",
            ));
        }
        let target_facts = self.plan_facts.from_context(target)?;
        let target_work_package_ids = target_facts.work_package_ids.clone();
        let (decisions, _) = self.qualification_decisions(
            before,
            target_facts,
            occurrence.selected_plan(),
            occurrence.coordinate().sequence(),
        )?;
        let selection = WorkPackageCurrentSelectionV2 {
            coordinate: WorkPackageCurrentCoordinateV2 {
                operation_epoch: occurrence.coordinate().operation_epoch(),
                operation_id: occurrence.coordinate().operation_id().clone(),
                sequence: occurrence.coordinate().sequence(),
            },
            occurrence_root: occurrence.occurrence_root().clone(),
            selected_plan: occurrence.selected_plan().clone(),
            previous_selected_plan: before.selection().map(|row| row.selected_plan().clone()),
            previous_occurrence_root: before.selection().map(|row| row.occurrence_root().clone()),
            target_work_package_ids,
            selected_frontier: target.plan.selected_frontier.clone(),
            decisions,
        };
        let mut next = self.clone();
        next.selection = Some(selection.clone());
        next.reconcile_plan_facts()?;
        next.root = next.calculate_root()?;
        let delta = keelume_model::current::OwnerDelta {
            owner: keelume_model::current::profile::CurrentOwner::WorkPackage,
            delta_version: 8,
            payload: super::live_codec::payload(
                &json!({"work_package_encoding":super::live_replay::WORK_PACKAGE_ENCODING,"kind":"selection",
                    "selection":super::live_current_facts::selection_value(&selection),
                    "summary":super::live_current_facts::selection_summary_value(&selection),
                    "transition":next.transition_value(self)}),
            )?,
        };
        Ok(StagedWorkPackageSelectionV2 { next, delta })
    }

    /// Shared by preview and durable selection. The caller owns the genuine
    /// read cut / occurrence guard; no preview decision enters durable state.
    fn qualification_decisions(
        &self,
        before: &crate::planning::draft::PlanningCurrentV2,
        target_facts: Arc<WorkPackagePlanFactsV2>,
        target_plan: &PlanRef,
        cut_sequence: u64,
    ) -> Result<
        (
            Vec<WorkPackageSelectionDecisionV2>,
            WorkPackageResponsibilityWorkV2,
        ),
        Error,
    > {
        let mut effective: BTreeMap<WorkPackageId, WorkPackageDirectApprovalV2> = self
            .selection
            .as_ref()
            .into_iter()
            .flat_map(|cut| &cut.decisions)
            .filter(|row| row.qualified)
            .filter_map(|row| {
                row.proof
                    .clone()
                    .map(|proof| (row.work_package_id.clone(), proof))
            })
            .collect();
        // Only approvals present before this occurrence may enter its cut.
        if let Some(previous) = before.selection() {
            for (work_package, track) in &self.work_packages {
                if let Some(proof) = track
                    .direct_approvals()
                    .iter()
                    .find(|proof| &proof.plan_ref == previous.selected_plan())
                {
                    if proof.coordinate.sequence >= cut_sequence {
                        return Err(invalid(
                            "later WorkPackage approval entered an earlier selection cut",
                        ));
                    }
                    effective.insert(work_package.clone(), proof.clone());
                }
            }
        }
        let target_work_package_ids = target_facts.work_package_ids.clone();
        let work_packages = target_work_package_ids
            .iter()
            .cloned()
            .chain(effective.keys().cloned())
            .collect::<BTreeSet<_>>();
        let mut decisions = Vec::new();
        let mut responsibility_work = WorkPackageResponsibilityWorkV2::default();
        for work_package in work_packages {
            let target_basis =
                WorkPackagePlanBasisV2::from_facts(Arc::clone(&target_facts), &work_package);
            let direct = self.work_packages.get(&work_package).and_then(|track| {
                track
                    .direct_approvals()
                    .iter()
                    .find(|proof| &proof.plan_ref == target_plan)
            });
            let decision = if let Some(proof) = direct.filter(|_| target_basis.present) {
                if proof.coordinate.sequence >= cut_sequence {
                    return Err(invalid(
                        "direct WorkPackage proof is outside the fixed selection cut",
                    ));
                }
                WorkPackageSelectionDecisionV2 {
                    work_package_id: work_package,
                    qualified: true,
                    status: "direct_approved".into(),
                    proof: Some(proof.clone()),
                    comparison: None,
                }
            } else if let Some(proof) = effective.get(&work_package) {
                let comparison = WorkPackagePlanComparisonV3::new_in(
                    proof.plan_basis.clone(),
                    target_basis,
                    &work_package,
                    &mut responsibility_work,
                )?;
                WorkPackageSelectionDecisionV2 {
                    work_package_id: work_package,
                    qualified: comparison.status == "unchanged",
                    status: comparison.status.clone(),
                    proof: Some(proof.clone()),
                    comparison: Some(comparison),
                }
            } else {
                WorkPackageSelectionDecisionV2 {
                    work_package_id: work_package,
                    qualified: false,
                    status: "no_qualified_predecessor".into(),
                    proof: None,
                    comparison: None,
                }
            };
            decisions.push(decision);
        }
        Ok((decisions, responsibility_work))
    }

    pub fn preview_plan_qualification(
        &self,
        planning: &crate::planning::draft::PlanningCurrentV2,
        preparation: &crate::planning::draft::CurrentPlanCommitmentPreparationV1,
    ) -> Result<Value, Error> {
        self.validate_selection(planning)?;
        let checked = preparation
            .checked_candidate(planning)
            .map_err(|error| invalid(&error.to_string()))?;
        if checked.project() != &self.project {
            return Err(invalid(
                "preview computation belongs to another complete Project",
            ));
        }
        let original = preparation.candidate_original();
        let plan = checked.candidate();
        let candidate_ref = PlanRef {
            plan_id: plan.id.clone(),
            revision: plan.revision,
        };
        let reference = &candidate_ref;
        let coverage = checked.coverage().as_ref();
        let context_root = if plan.state == keelume_model::DeclarationState::Approved {
            let provenance_root = super::roots::plan_provenance_root(
                reference,
                &original.reference,
                &coverage.plan_semantic_digest,
            )?;
            super::live_policy::digest(
                &json!({"algorithm":"keelume.work_package.complete-plan-context.v1","context":{
                "project":self.project,"plan":plan,"coverage":coverage,
                "provenance":{"plan_ref":reference,"artifact_ref":original.reference,
                    "plan_semantic_digest":coverage.plan_semantic_digest,"root":provenance_root}}}),
            )?
        } else {
            super::live_policy::digest(
                &json!({"algorithm":"keelume.work_package.candidate-plan-context.v1",
                "project":self.project,"candidate":plan,"artifact":original.reference,"coverage":coverage}),
            )?
        };
        let facts = self.plan_facts.from_checked(checked, context_root)?;
        // The snapshot already bounds all observations. MAX is not a future
        // occurrence; formal selection additionally checks its actual sequence.
        let (decisions, responsibility_work) =
            self.qualification_decisions(planning, Arc::clone(&facts), reference, u64::MAX)?;
        let mut output = super::live_basis::WorkPackageFactOutputV2::with_responsibility_work(
            responsibility_work,
        );
        for decision in &decisions {
            let target =
                WorkPackagePlanBasisV2::from_facts(Arc::clone(&facts), &decision.work_package_id);
            output.collect_plan_basis(&target)?;
            if let Some(proof) = &decision.proof {
                output.collect_plan_basis(&proof.plan_basis)?;
            }
            if let Some(comparison) = &decision.comparison {
                output.collect_plan_basis(&comparison.before)?;
                output.collect_plan_basis(&comparison.after)?;
            }
        }
        output.seal();
        let work_packages = decisions
            .iter()
            .map(|decision| {
                let mut row = selection_decision_presentation(decision, &output)?;
                // A matching proof is a condition on this candidate, not Start readiness.
                row["execution_dependencies"] = json!(
                    facts
                        .execution_dependencies
                        .iter()
                        .filter(|(consumer, _)| consumer == &decision.work_package_id)
                        .map(|(_, provider)| provider)
                        .collect::<Vec<_>>()
                );
                let mut missing = vec!["attempt_eligibility_not_evaluated"];
                if plan.state != keelume_model::DeclarationState::Approved {
                    missing.push("candidate_not_approved");
                }
                if planning
                    .selection()
                    .is_none_or(|selection| selection.selected_plan() != reference)
                {
                    missing.push("candidate_not_selected");
                }
                if !decision.qualified {
                    missing.push("qualified_work_package_proof_required");
                }
                if facts
                    .execution_dependencies
                    .iter()
                    .any(|(consumer, _)| consumer == &decision.work_package_id)
                {
                    missing.push("upstream_acceptance_not_evaluated");
                }
                row["known_missing_or_unobserved_prerequisites"] = json!(missing);
                row["execution_ready"] = json!(false);
                Ok(row)
            })
            .collect::<Result<Vec<_>, Error>>()?;
        Ok(output.finish(json!({"algorithm":"keelume.work_package.plan-qualification-preview.v1",
            "candidate_ref":reference,"candidate_state":plan.state,"candidate_artifact":original.reference,
            "planning_root":planning.root(),"work_package_root":self.root,"work_packages":work_packages,
            "write_authorized":false,"execution_ready":false,
            "limitations":["conditional on this acquired cut; preview is not approval, selection, Accepted or Start authority",
                "later approvals cannot rewrite the original proof; unresolved prerequisites remain conditions"]})))
    }

    pub fn current_applicability(
        &self,
        planning: &crate::planning::draft::PlanningCurrentV2,
    ) -> Result<WorkPackageCurrentApplicabilityV1, Error> {
        let mut output = super::live_basis::WorkPackageFactOutputV2::default();
        self.collect_applicability(&mut output)?;
        output.seal();
        let facts = self.current_applicability_in(planning, &output)?;
        Ok(WorkPackageCurrentApplicabilityV1 {
            facts: output.finish(facts),
        })
    }

    pub(super) fn collect_applicability(
        &self,
        output: &mut super::live_basis::WorkPackageFactOutputV2,
    ) -> Result<(), Error> {
        if let Some(cut) = &self.selection {
            for row in &cut.decisions {
                if let Some(proof) = &row.proof {
                    output.collect_plan_basis(&proof.plan_basis)?;
                }
                if let Some(comparison) = &row.comparison {
                    output.collect_plan_basis(&comparison.before)?;
                    output.collect_plan_basis(&comparison.after)?;
                }
            }
            for work_package in &cut.target_work_package_ids {
                if let Some(proof) = self.work_packages.get(work_package).and_then(|track| {
                    track
                        .direct_approvals()
                        .iter()
                        .find(|proof| proof.plan_ref == cut.selected_plan)
                }) {
                    output.collect_plan_basis(&proof.plan_basis)?;
                }
            }
        }
        Ok(())
    }

    pub(super) fn current_applicability_in(
        &self,
        planning: &crate::planning::draft::PlanningCurrentV2,
        output: &super::live_basis::WorkPackageFactOutputV2,
    ) -> Result<Value, Error> {
        self.validate_selection(planning)?;
        let mut decisions = BTreeMap::new();
        let mut presentation = BTreeMap::new();
        if let Some(cut) = &self.selection {
            // Build membership once; the target inventory need not be sorted.
            let target_work_packages = cut.target_work_package_ids.iter().collect::<BTreeSet<_>>();
            for fixed in &cut.decisions {
                let (value, shown) = match self.effective_selection_decision(
                    &cut.selected_plan,
                    fixed,
                    target_work_packages.contains(&fixed.work_package_id),
                ) {
                    EffectiveWorkPackageDecision::Fixed(row) => (
                        selection_decision_value(row),
                        selection_decision_presentation(row, output)?,
                    ),
                    EffectiveWorkPackageDecision::Direct(proof) => (
                        json!({"work_package_id":fixed.work_package_id,"qualified":true,"status":"direct_approved",
                            "proof":super::live_current_facts::direct_approval_value(proof),
                            "reason":"actual_approval_on_current_selected_plan","comparison":null}),
                        json!({"work_package_id":fixed.work_package_id,"qualified":true,"status":"direct_approved",
                            "proof":direct_approval_presentation(proof, output)?,
                            "reason":"actual_approval_on_current_selected_plan","comparison":null}),
                    ),
                };
                decisions.insert(fixed.work_package_id.clone(), value);
                presentation.insert(fixed.work_package_id.clone(), shown);
            }
            for (work_package, row) in &mut decisions {
                row["latest_candidate_ref"] = self
                    .latest(work_package)
                    .map_or(Value::Null, |row| json!(row.reference()));
                row["in_selected_frontier"] = json!(cut.selected_frontier.contains(work_package));
                row["execution_ready"] = json!(false);
                let shown = presentation
                    .get_mut(work_package)
                    .expect("same current decision inventory");
                shown["latest_candidate_ref"] = row["latest_candidate_ref"].clone();
                shown["in_selected_frontier"] = row["in_selected_frontier"].clone();
                shown["execution_ready"] = json!(false);
            }
        }
        let mut facts = json!({"algorithm":"keelume.work_package.current-applicability.v4","generation_id":self.generation_id,
            "project_id":self.project.id,"planning_root":planning.root(),"work_package_root":self.root,
            "selected_plan":self.selection.as_ref().map(|row| &row.selected_plan),"selection_cut":self.selection.as_ref().map(super::live_current_facts::selection_value),
            "work_packages":decisions.into_values().collect::<Vec<_>>(),"write_authorized":false,
            "limitations":["the fixed selection cut is not rewritten by later approvals; only the current view receives direct-approval overlays",
                "historical selection cuts require explicit historical inspection","qualification is not execution authority"]});
        facts["root"] = json!(super::live_policy::digest(&facts)?);
        facts["selection_cut"] = self
            .selection
            .as_ref()
            .map(|cut| -> Result<Value, Error> {
                let mut value = super::live_current_facts::selection_value(cut);
                value["decisions"] = Value::Array(
                    cut.decisions
                        .iter()
                        .map(|row| selection_decision_presentation(row, output))
                        .collect::<Result<Vec<_>, Error>>()?,
                );
                Ok(value)
            })
            .transpose()?
            .unwrap_or(Value::Null);
        facts["work_packages"] = Value::Array(presentation.into_values().collect());
        facts["applicability_encoding"] =
            json!("work_package-applicability-v6-with-bundle-json-pointers");
        facts["facts_encoding"] = json!("work_package-facts-v5-with-bundle-json-pointers");
        facts["reference_base"] = json!("this_bundle");
        facts["root_scheme"] = json!("keelume.work_package.composed-roots.v4");
        Ok(facts)
    }
}

fn strict_tree_expansion(
    before: &[keelume_model::RepoRelativePath],
    after: &[keelume_model::RepoRelativePath],
) -> bool {
    let covers = |roots: &[keelume_model::RepoRelativePath],
                  paths: &[keelume_model::RepoRelativePath]| {
        paths.iter().all(|path| {
            roots
                .iter()
                .any(|root| keelume_model::path::PathRule::Tree(root.clone()).matches(path))
        })
    };
    covers(after, before) && !covers(before, after)
}

#[test]
fn scope_successor_requires_strict_component_tree_expansion() {
    let paths = |rows: &[&str]| {
        rows.iter()
            .map(|row| keelume_model::RepoRelativePath::new(*row).unwrap())
            .collect::<Vec<_>>()
    };
    for (before, after, accepted) in [
        (vec!["src/a"], vec!["src"], true),
        (vec!["src"], vec!["src", "tests"], true),
        (vec!["src", "tests"], vec!["tests", "src"], false),
        (vec!["src"], vec!["src", "src/a"], false),
        (vec!["src"], vec!["src/a"], false),
        (vec!["src"], vec!["src-other"], false),
        (vec!["src"], vec!["Src"], false),
    ] {
        assert_eq!(
            strict_tree_expansion(&paths(&before), &paths(&after)),
            accepted,
            "{before:?} -> {after:?}"
        );
    }
}

fn selection_decision_value(row: &WorkPackageSelectionDecisionV2) -> Value {
    json!({"work_package_id":row.work_package_id,"qualified":row.qualified,"status":row.status,
        "proof":row.proof.as_ref().map(super::live_current_facts::direct_approval_value),
        "comparison":row.comparison.as_ref().map(|comparison| comparison.current_value())})
}

fn direct_approval_presentation(
    row: &WorkPackageDirectApprovalV2,
    output: &super::live_basis::WorkPackageFactOutputV2,
) -> Result<Value, Error> {
    let mut value = super::live_current_facts::direct_approval_value(row);
    value["plan_basis"] = output.plan_basis(&row.plan_basis)?;
    Ok(value)
}

fn selection_decision_presentation(
    row: &WorkPackageSelectionDecisionV2,
    output: &super::live_basis::WorkPackageFactOutputV2,
) -> Result<Value, Error> {
    let mut value = selection_decision_value(row);
    value["proof"] = row
        .proof
        .as_ref()
        .map(|proof| direct_approval_presentation(proof, output))
        .transpose()?
        .unwrap_or(Value::Null);
    value["comparison"] = row
        .comparison
        .as_ref()
        .map(|comparison| output.comparison(comparison))
        .transpose()?
        .unwrap_or(Value::Null);
    Ok(value)
}

fn invalid(detail: &str) -> Error {
    Error::live(Code::PlanProvenanceMismatch, detail)
}

pub(super) fn current_direct_approval(
    value: &Value,
    table: &WorkPackagePlanFactsTableV4,
    project: &keelume_model::ProjectId,
    generation: &keelume_model::GenerationId,
    work_package: &WorkPackageId,
    cut: u64,
) -> Result<WorkPackageDirectApprovalV2, Error> {
    use super::live_codec::{bytes, coordinate, digest, object};
    let row = object(
        value,
        &[
            "approved_ref",
            "artifact",
            "coordinate",
            "candidate_root",
            "participant_basis_root",
            "plan_ref",
            "selection_coordinate",
            "selection_occurrence_root",
            "selection_event_digest",
            "request_fingerprint",
            "approval",
            "plan_basis",
        ],
    )?;
    let approved_ref = super::live_review_wire::work_package_ref(&row["approved_ref"])?;
    let artifact = keelume_model::artifact::ArtifactRef::from_json(&bytes(&row["artifact"])?)
        .map_err(|_| invalid("invalid current WorkPackage approval artifact"))?;
    let coordinate = coordinate(&row["coordinate"])?;
    let selection_coordinate = super::live_codec::coordinate(&row["selection_coordinate"])?;
    let plan_ref = PlanRef::from_json_v1(&bytes(&row["plan_ref"])?)
        .map_err(|_| invalid("invalid WorkPackage approval Plan ref"))?;
    let approval = super::live_decision::current_approval(&row["approval"])?;
    let plan_basis = WorkPackagePlanBasisV2::from_current_value(
        &row["plan_basis"],
        table,
        project,
        generation,
        work_package,
    )?;
    if &approved_ref.work_package_id != work_package
        || coordinate.sequence > cut
        || selection_coordinate.sequence >= coordinate.sequence
        || artifact.generation_id != *generation
        || artifact.protocol != keelume_model::NG_PROTOCOL
        || artifact.path
            != format!(
                ".keelume/work_packages/{}/revisions/{}.md",
                work_package.as_str(),
                approved_ref.revision.get()
            )
        || approval.reviewed_frozen_ref.work_package_id != *work_package
        || approval.reviewed_frozen_ref.revision.get().checked_add(1)
            != Some(approved_ref.revision.get())
        || plan_basis.plan_ref != plan_ref
        || !plan_basis.present
    {
        return Err(invalid(
            "retained direct WorkPackage approval identity, provenance or cut differs",
        ));
    }
    Ok(WorkPackageDirectApprovalV2 {
        approved_ref,
        artifact,
        coordinate,
        candidate_root: digest(&row["candidate_root"])?,
        participant_basis_root: digest(&row["participant_basis_root"])?,
        plan_ref,
        selection_coordinate,
        selection_occurrence_root: digest(&row["selection_occurrence_root"])?,
        selection_event_digest: digest(&row["selection_event_digest"])?,
        request_fingerprint: digest(&row["request_fingerprint"])?,
        approval,
        plan_basis,
    })
}

pub(super) fn current_selection(
    value: &Value,
    table: &WorkPackagePlanFactsTableV4,
    project: &keelume_model::ProjectId,
    generation: &keelume_model::GenerationId,
    cut: u64,
) -> Result<Option<WorkPackageCurrentSelectionV2>, Error> {
    use super::live_codec::{array, bytes, digest, object, string};
    if value.is_null() {
        return Ok(None);
    }
    let row = object(
        value,
        &[
            "coordinate",
            "occurrence_root",
            "selected_plan",
            "previous_selected_plan",
            "previous_occurrence_root",
            "target_work_package_ids",
            "selected_frontier",
            "decisions",
        ],
    )?;
    let coordinate = super::live_codec::coordinate(&row["coordinate"])?;
    let selected_plan = PlanRef::from_json_v1(&bytes(&row["selected_plan"])?)
        .map_err(|_| invalid("invalid WorkPackage selected Plan ref"))?;
    let previous_selected_plan = if row["previous_selected_plan"].is_null() {
        None
    } else {
        Some(
            PlanRef::from_json_v1(&bytes(&row["previous_selected_plan"])?)
                .map_err(|_| invalid("invalid previous WorkPackage selected Plan ref"))?,
        )
    };
    let previous_occurrence_root = if row["previous_occurrence_root"].is_null() {
        None
    } else {
        Some(digest(&row["previous_occurrence_root"])?)
    };
    let work_packages = |value: &Value| -> Result<Vec<WorkPackageId>, Error> {
        let rows = array(value)?
            .iter()
            .map(|value| {
                WorkPackageId::new(string(value)?)
                    .map_err(|_| invalid("invalid current applicability WorkPackage ID"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        if rows.iter().collect::<BTreeSet<_>>().len() != rows.len() {
            return Err(invalid("duplicate applicability WorkPackage ID"));
        }
        Ok(rows)
    };
    let target_work_package_ids = work_packages(&row["target_work_package_ids"])?;
    let selected_frontier = work_packages(&row["selected_frontier"])?;
    if coordinate.sequence > cut
        || previous_selected_plan.is_some() != previous_occurrence_root.is_some()
        || selected_frontier
            .iter()
            .any(|work_package| !target_work_package_ids.contains(work_package))
    {
        return Err(invalid(
            "current WorkPackage selection has invalid cut, predecessor or frontier",
        ));
    }
    let mut decisions = Vec::new();
    let mut responsibility_work = WorkPackageResponsibilityWorkV2::default();
    for value in array(&row["decisions"])? {
        let row = object(
            value,
            &[
                "work_package_id",
                "qualified",
                "status",
                "proof",
                "comparison",
            ],
        )?;
        let work_package_id = WorkPackageId::new(string(&row["work_package_id"])?)
            .map_err(|_| invalid("invalid selected WorkPackage ID"))?;
        let qualified = row["qualified"]
            .as_bool()
            .ok_or_else(|| invalid("selection qualification must be explicit"))?;
        let status = string(&row["status"])?;
        let proof = if row["proof"].is_null() {
            None
        } else {
            Some(current_direct_approval(
                &row["proof"],
                table,
                project,
                generation,
                &work_package_id,
                coordinate.sequence - 1,
            )?)
        };
        let comparison = if row["comparison"].is_null() {
            None
        } else {
            let comparison = WorkPackagePlanComparisonV3::from_value_in(
                &row["comparison"],
                table,
                project,
                generation,
                &work_package_id,
                &mut responsibility_work,
            )?;
            if comparison.after.plan_ref != selected_plan
                || comparison.status != status
                || proof.as_ref().is_none_or(|proof| {
                    !comparison
                        .before
                        .same_complete_original_endpoint(&proof.plan_basis)
                })
            {
                return Err(invalid(
                    "current fixed-cut responsibility comparison binding differs",
                ));
            }
            Some(comparison)
        };
        let valid = match status {
            "direct_approved" => {
                qualified
                    && comparison.is_none()
                    && target_work_package_ids.contains(&work_package_id)
                    && proof
                        .as_ref()
                        .is_some_and(|proof| proof.plan_ref == selected_plan)
            }
            "unchanged" => {
                qualified
                    && comparison.is_some()
                    && proof.is_some()
                    && target_work_package_ids.contains(&work_package_id)
            }
            "changed" | "unknown" => !qualified && comparison.is_some() && proof.is_some(),
            "no_qualified_predecessor" => !qualified && comparison.is_none() && proof.is_none(),
            _ => false,
        };
        if !valid {
            return Err(invalid(
                "current selection qualification is unsupported by its exact saved proof",
            ));
        }
        decisions.push(WorkPackageSelectionDecisionV2 {
            work_package_id,
            qualified,
            status: status.to_owned(),
            proof,
            comparison,
        });
    }
    if !decisions
        .windows(2)
        .all(|pair| pair[0].work_package_id < pair[1].work_package_id)
        || target_work_package_ids.iter().any(|work_package| {
            !decisions
                .iter()
                .any(|row| &row.work_package_id == work_package)
        })
    {
        return Err(invalid(
            "current selection omits or duplicates necessary WorkPackage decisions",
        ));
    }
    Ok(Some(WorkPackageCurrentSelectionV2 {
        coordinate,
        occurrence_root: digest(&row["occurrence_root"])?,
        selected_plan,
        previous_selected_plan,
        previous_occurrence_root,
        target_work_package_ids,
        selected_frontier,
        decisions,
    }))
}
pub(super) fn context_value(context: &WorkPackageSpecPlanContextV1) -> Value {
    json!({"project":context.project,"plan":context.plan,"provenance":context.provenance,"coverage":context.coverage.as_ref()})
}
pub(super) fn context_root(context: &WorkPackageSpecPlanContextV1) -> Result<Sha256Digest, Error> {
    super::live_policy::digest(
        &json!({"algorithm":"keelume.work_package.complete-plan-context.v1","context":context_value(context)}),
    )
}
const RESPONSIBILITY_PURPOSE: &str = "responsibility-local-v1";

// Keys are semantic identities, not serde_json's insertion-ordered display.
// Live construction and decoding canonical originals must name the same row.
fn responsibility_source_key(key: &Value) -> Result<String, Error> {
    let bytes = keelume_model::canonicalize_json_value_v1(key)
        .map_err(|_| invalid("responsibility source key is not canonical JSON"))?;
    String::from_utf8(bytes).map_err(|_| invalid("responsibility source key is not UTF-8"))
}

#[cfg(test)]
#[test]
fn responsibility_source_identity_is_independent_of_object_order() {
    let live = json!({"kind":"responsibility_source","source_ref":{
        "kind":"dependency","upstream_work_package_id":"T0002","downstream_work_package_id":"T0000"}});
    let original: Value = serde_json::from_str(
        r#"{"source_ref":{"downstream_work_package_id":"T0000","upstream_work_package_id":"T0002","kind":"dependency"},"kind":"responsibility_source"}"#,
    ).unwrap();
    assert_eq!(live, original);
    assert_ne!(
        serde_json::to_string(&live).unwrap(),
        serde_json::to_string(&original).unwrap()
    );
    let expected = r#"{"kind":"responsibility_source","source_ref":{"downstream_work_package_id":"T0000","kind":"dependency","upstream_work_package_id":"T0002"}}"#;
    assert_eq!(responsibility_source_key(&live).unwrap(), expected);
    assert_eq!(responsibility_source_key(&original).unwrap(), expected);
    let mut different = original;
    different["source_ref"]["upstream_work_package_id"] = json!("T0001");
    assert_ne!(responsibility_source_key(&different).unwrap(), expected);
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum WorkPackageLocalSourceKindV2 {
    GuaranteeUse,
    NormativeSource,
    Responsibility {
        role: &'static str,
        work_package_in_scope: bool,
    },
    Membership,
    Milestone {
        work_package_is_integration: bool,
    },
}

#[derive(Clone, Debug)]
struct WorkPackageLocalSourceRowV2 {
    source_index: usize,
    kind: WorkPackageLocalSourceKindV2,
}

#[derive(Clone, Debug)]
struct WorkPackageLocalResponsibilityV2 {
    rows: Vec<WorkPackageLocalSourceRowV2>,
    root: Sha256Digest,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum WorkPackageSourceFragmentV2 {
    ResponsibilityContent,
    OwnerScope,
    Membership,
}

struct WorkPackageResponsibilityEndpointV2 {
    facts: Arc<WorkPackagePlanFactsV2>,
    source_keys: Vec<String>,
    source_assignments: Vec<Option<usize>>,
    incidence: BTreeMap<WorkPackageId, Vec<WorkPackageLocalSourceRowV2>>,
    fragment_roots: BTreeMap<(usize, WorkPackageSourceFragmentV2), Sha256Digest>,
}

impl WorkPackageResponsibilityEndpointV2 {
    fn new(facts: Arc<WorkPackagePlanFactsV2>) -> Result<Self, Error> {
        let work_package = |value: &Value| -> Result<WorkPackageId, Error> {
            WorkPackageId::new(
                value
                    .as_str()
                    .ok_or_else(|| invalid("responsibility WorkPackage ID is absent"))?,
            )
            .map_err(|_| invalid("responsibility WorkPackage ID is invalid"))
        };
        let ids = |value: &Value| -> Result<BTreeSet<WorkPackageId>, Error> {
            value
                .as_array()
                .ok_or_else(|| invalid("responsibility membership is absent"))?
                .iter()
                .map(work_package)
                .collect()
        };
        let mut source_keys = Vec::new();
        let mut source_assignments = Vec::new();
        let mut incidence: BTreeMap<WorkPackageId, Vec<WorkPackageLocalSourceRowV2>> =
            BTreeMap::new();
        if let Some(endpoint) = &facts.commitment_sources {
            for (source_index, source) in endpoint.sources.iter().enumerate() {
                source_keys.push(responsibility_source_key(&source.key)?);
                source_assignments.push(endpoint.assignment_index(source));
                match source.key["kind"].as_str() {
                    Some("responsibility_source") => {
                        let assignment = endpoint
                            .assignment(source)
                            .ok_or_else(|| invalid("responsibility assignment is absent"))?;
                        let owner = &assignment.owner_work_package_id;
                        for subject in &assignment.scope {
                            incidence.entry(subject.clone()).or_default().push(
                                WorkPackageLocalSourceRowV2 {
                                    source_index,
                                    kind: WorkPackageLocalSourceKindV2::Responsibility {
                                        role: if subject == owner { "owner" } else { "support" },
                                        work_package_in_scope: true,
                                    },
                                },
                            );
                        }
                        let mut outside = BTreeSet::new();
                        for field in ["upstream_work_package_id", "downstream_work_package_id"] {
                            if let Some(subject) = source.key["source_ref"]
                                .get(field)
                                .and_then(Value::as_str)
                                .and_then(|value| WorkPackageId::new(value).ok())
                            {
                                if assignment.scope.binary_search(&subject).is_err() {
                                    outside.insert(subject);
                                }
                            }
                        }
                        for subject in outside {
                            incidence.entry(subject).or_default().push(
                                WorkPackageLocalSourceRowV2 {
                                    source_index,
                                    kind: WorkPackageLocalSourceKindV2::Responsibility {
                                        role: "dependency_endpoint",
                                        work_package_in_scope: false,
                                    },
                                },
                            );
                        }
                    }
                    Some("work_package_membership") => incidence
                        .entry(work_package(&source.key["work_package_id"])?)
                        .or_default()
                        .push(WorkPackageLocalSourceRowV2 {
                            source_index,
                            kind: WorkPackageLocalSourceKindV2::Membership,
                        }),
                    Some("milestone_membership") => {
                        // Original milestone arrays need not be sorted. These
                        // sets are acquisition-local membership only.
                        let members = ids(&source.content["work_package_ids"])?;
                        let integration = ids(&source.content["integration_work_package_ids"])?;
                        for subject in members {
                            let work_package_is_integration = integration.contains(&subject);
                            incidence.entry(subject).or_default().push(
                                WorkPackageLocalSourceRowV2 {
                                    source_index,
                                    kind: WorkPackageLocalSourceKindV2::Milestone {
                                        work_package_is_integration,
                                    },
                                },
                            );
                        }
                    }
                    Some("guarantee_use" | "source_purpose") => {
                        for subject in facts.relation_work_packages(source) {
                            incidence.entry(subject.clone()).or_default().push(
                                WorkPackageLocalSourceRowV2 {
                                    source_index,
                                    kind: if source.key["kind"] == "guarantee_use" {
                                        WorkPackageLocalSourceKindV2::GuaranteeUse
                                    } else {
                                        WorkPackageLocalSourceKindV2::NormativeSource
                                    },
                                },
                            );
                        }
                    }
                    Some("selected_frontier" | "source_documents") => {}
                    _ => {
                        return Err(invalid(
                            "unclassified Plan source cannot establish responsibility equality",
                        ));
                    }
                }
            }
        }
        for rows in incidence.values_mut() {
            rows.sort_by(|a, b| source_keys[a.source_index].cmp(&source_keys[b.source_index]));
        }
        Ok(Self {
            facts,
            source_keys,
            source_assignments,
            incidence,
            fragment_roots: BTreeMap::new(),
        })
    }

    fn source(&self, index: usize) -> &crate::planning::coverage::PlanCommitmentSourceV1 {
        &self.facts.sources().expect("classified endpoint")[index]
    }

    fn assignment_index(&self, source: usize) -> usize {
        self.source_assignments[source].expect("sealed responsibility source assignment")
    }

    fn assignment(&self, source: usize) -> &crate::planning::coverage::PlanSourceAssignmentV1 {
        &self
            .facts
            .endpoint()
            .expect("classified endpoint")
            .assignments[self.assignment_index(source)]
        .assignment
    }

    fn fragment_root(
        &mut self,
        index: usize,
        fragment: WorkPackageSourceFragmentV2,
    ) -> Result<Sha256Digest, Error> {
        let cache_index = if fragment == WorkPackageSourceFragmentV2::OwnerScope {
            self.assignment_index(index)
        } else {
            index
        };
        if let Some(root) = self.fragment_roots.get(&(cache_index, fragment)) {
            return Ok(root.clone());
        }
        #[cfg(test)]
        let _work = super::live_policy::WorkPackageRootWorkScope::enter(
            super::live_policy::WorkPackageRootWorkKind::ResponsibilitySource,
        );
        let source = self.source(index);
        let root = match fragment {
            WorkPackageSourceFragmentV2::ResponsibilityContent => {
                super::live_policy::digest(&source.content["content"])
            }
            WorkPackageSourceFragmentV2::OwnerScope => {
                let assignment = self.assignment(index);
                super::live_policy::digest(&json!({
                    "required_support":assignment.required_support,"scope":assignment.scope,
                }))
            }
            WorkPackageSourceFragmentV2::Membership => super::live_policy::digest(&source.content),
        }?;
        self.fragment_roots
            .insert((cache_index, fragment), root.clone());
        Ok(root)
    }
}

/// Pure, operation-local sharing for finite responsibility v3. Memo keys
/// bind actual ordered endpoints and exact source/subject, never the
/// consuming WorkPackage's cut, qualification, source decisions or review keys.
#[derive(Default)]
pub(super) struct WorkPackageResponsibilityWorkV2 {
    endpoints: Vec<WorkPackageResponsibilityEndpointV2>,
    endpoint_aliases: Vec<(Arc<WorkPackagePlanFactsV2>, usize)>,
    locals: BTreeMap<(usize, WorkPackageId), Arc<WorkPackageLocalResponsibilityV2>>,
    local_pairs: BTreeMap<(usize, usize, WorkPackageId), bool>,
    source_common_pairs: BTreeMap<(usize, usize, usize, usize), bool>,
    source_scope_pairs: BTreeMap<(usize, usize, usize, usize), bool>,
    source_membership_pairs: BTreeMap<(usize, usize, usize, usize), bool>,
    presentation_endpoints: BTreeMap<(Sha256Digest, WorkPackageId), usize>,
    presentation_positions: BTreeMap<(Sha256Digest, WorkPackageId), usize>,
    presentation_sealed: bool,
}

impl WorkPackageResponsibilityWorkV2 {
    fn endpoint(&mut self, facts: &Arc<WorkPackagePlanFactsV2>) -> Result<usize, Error> {
        if let Some((_, index)) = self
            .endpoint_aliases
            .iter()
            .find(|(known, _)| Arc::ptr_eq(known, facts))
        {
            return Ok(*index);
        }
        for (index, known) in self.endpoints.iter().enumerate() {
            if known.facts.root() == facts.root() {
                if !known.facts.same_complete_originals(facts) {
                    return Err(invalid(
                        "equal Plan facts root has different complete originals",
                    ));
                }
                self.endpoint_aliases.push((Arc::clone(facts), index));
                return Ok(index);
            }
        }
        let index = self.endpoints.len();
        self.endpoints
            .push(WorkPackageResponsibilityEndpointV2::new(Arc::clone(facts))?);
        self.endpoint_aliases.push((Arc::clone(facts), index));
        Ok(index)
    }

    fn local(
        &mut self,
        endpoint: usize,
        work_package: &WorkPackageId,
    ) -> Result<Arc<WorkPackageLocalResponsibilityV2>, Error> {
        let key = (endpoint, work_package.clone());
        if let Some(local) = self.locals.get(&key) {
            return Ok(Arc::clone(local));
        }
        let facts = &self.endpoints[endpoint].facts;
        if facts.work_package_ids.binary_search(work_package).is_err()
            || facts.commitment_sources.is_none()
        {
            return Err(invalid(
                "absent or unclassified responsibility has no local projection",
            ));
        }
        let rows = self.endpoints[endpoint]
            .incidence
            .get(work_package)
            .cloned()
            .unwrap_or_default();
        let mut descriptors = Vec::with_capacity(rows.len());
        for row in &rows {
            let value = match row.kind {
                WorkPackageLocalSourceKindV2::GuaranteeUse
                | WorkPackageLocalSourceKindV2::NormativeSource => {
                    let source = self.endpoints[endpoint].source(row.source_index);
                    json!({"kind":source.key["kind"],"source_key":source.key,"content_root":source.root})
                }
                WorkPackageLocalSourceKindV2::Responsibility {
                    role,
                    work_package_in_scope,
                } => {
                    let content_root = self.endpoints[endpoint].fragment_root(
                        row.source_index,
                        WorkPackageSourceFragmentV2::ResponsibilityContent,
                    )?;
                    let owner_scope_root = if role == "owner" {
                        Some(self.endpoints[endpoint].fragment_root(
                            row.source_index,
                            WorkPackageSourceFragmentV2::OwnerScope,
                        )?)
                    } else {
                        None
                    };
                    let source = self.endpoints[endpoint].source(row.source_index);
                    let assignment = self.endpoints[endpoint].assignment(row.source_index);
                    json!({"kind":"responsibility_source","source_key":source.key,
                        "source_ref":source.key["source_ref"],"content_root":content_root,
                        "owner_work_package_id":assignment.owner_work_package_id,"role":role,
                        "work_package_in_scope":work_package_in_scope,"owner_scope_root":owner_scope_root})
                }
                WorkPackageLocalSourceKindV2::Membership => {
                    let content_root = self.endpoints[endpoint]
                        .fragment_root(row.source_index, WorkPackageSourceFragmentV2::Membership)?;
                    json!({"kind":"work_package_membership","source_key":self.endpoints[endpoint].source(row.source_index).key,"content_root":content_root})
                }
                WorkPackageLocalSourceKindV2::Milestone {
                    work_package_is_integration,
                } => {
                    let source = self.endpoints[endpoint].source(row.source_index);
                    json!({"kind":"milestone_membership","source_key":source.key,
                        "milestone_id":source.key["milestone_id"],"work_package_is_member":true,"work_package_is_integration":work_package_is_integration})
                }
            };
            descriptors.push(value);
        }
        #[cfg(test)]
        let _work = super::live_policy::WorkPackageRootWorkScope::enter(
            super::live_policy::WorkPackageRootWorkKind::ResponsibilityLocal,
        );
        let root = super::live_policy::digest(
            &json!({"algorithm":"keelume.work_package.local-responsibility.v3","rows":descriptors}),
        )?;
        let local = Arc::new(WorkPackageLocalResponsibilityV2 { rows, root });
        self.locals.insert(key, Arc::clone(&local));
        Ok(local)
    }

    fn composition(
        &mut self,
        endpoint: usize,
        work_package: &WorkPackageId,
    ) -> Result<Value, Error> {
        let local = self.local(endpoint, work_package)?;
        let used = local
            .rows
            .iter()
            .filter(|row| row.kind == WorkPackageLocalSourceKindV2::GuaranteeUse)
            .map(|row| {
                self.endpoints[endpoint]
                    .source(row.source_index)
                    .key
                    .clone()
            })
            .collect::<Vec<_>>();
        let normative = local
            .rows
            .iter()
            .filter(|row| row.kind == WorkPackageLocalSourceKindV2::NormativeSource)
            .map(|row| {
                self.endpoints[endpoint]
                    .source(row.source_index)
                    .key
                    .clone()
            })
            .collect::<Vec<_>>();
        let dependencies = self.endpoints[endpoint]
            .facts
            .execution_dependencies
            .iter()
            .filter(|(consumer, _)| consumer == work_package)
            .map(|(_, provider)| provider.clone())
            .collect::<Vec<_>>();
        Ok(
            json!({"local_projection_root":local.root,"consumed_guarantees":used,
            "normative_sources":normative,"execution_dependencies":dependencies}),
        )
    }
}

impl WorkPackageResponsibilityWorkV2 {
    fn source_common_equal(&mut self, left: usize, a: usize, right: usize, b: usize) -> bool {
        let key = (left, right, a, b);
        if let Some(equal) = self.source_common_pairs.get(&key) {
            return *equal;
        }
        #[cfg(test)]
        observe_work(WorkEvent::ExactSourceCommonComparison);
        let a_source = self.endpoints[left].source(a);
        let b_source = self.endpoints[right].source(b);
        let equal = a_source.key == b_source.key
            && a_source.key["source_ref"] == b_source.key["source_ref"]
            && a_source.content["content"] == b_source.content["content"]
            && self.endpoints[left].assignment(a).owner_work_package_id
                == self.endpoints[right].assignment(b).owner_work_package_id;
        self.source_common_pairs.insert(key, equal);
        equal
    }

    fn source_scope_equal(&mut self, left: usize, a: usize, right: usize, b: usize) -> bool {
        let key = (
            left,
            right,
            self.endpoints[left].assignment_index(a),
            self.endpoints[right].assignment_index(b),
        );
        if let Some(equal) = self.source_scope_pairs.get(&key) {
            return *equal;
        }
        #[cfg(test)]
        observe_work(WorkEvent::ExactOwnerScopeComparison);
        let a = self.endpoints[left].assignment(a);
        let b = self.endpoints[right].assignment(b);
        let equal = a.required_support == b.required_support && a.scope == b.scope;
        self.source_scope_pairs.insert(key, equal);
        equal
    }

    fn source_membership_equal(&mut self, left: usize, a: usize, right: usize, b: usize) -> bool {
        let key = (left, right, a, b);
        if let Some(equal) = self.source_membership_pairs.get(&key) {
            return *equal;
        }
        #[cfg(test)]
        observe_work(WorkEvent::ExactMembershipComparison);
        let a = self.endpoints[left].source(a);
        let b = self.endpoints[right].source(b);
        let equal = a.key == b.key && a.content == b.content;
        self.source_membership_pairs.insert(key, equal);
        equal
    }

    fn local_row_equal(
        &mut self,
        left: usize,
        a: &WorkPackageLocalSourceRowV2,
        right: usize,
        b: &WorkPackageLocalSourceRowV2,
    ) -> bool {
        if a.kind != b.kind
            || self.endpoints[left].source_keys[a.source_index]
                != self.endpoints[right].source_keys[b.source_index]
        {
            return false;
        }
        match a.kind {
            WorkPackageLocalSourceKindV2::Responsibility { role, .. } => {
                self.source_common_equal(left, a.source_index, right, b.source_index)
                    && (role != "owner"
                        || self.source_scope_equal(left, a.source_index, right, b.source_index))
            }
            WorkPackageLocalSourceKindV2::GuaranteeUse
            | WorkPackageLocalSourceKindV2::NormativeSource => {
                self.source_membership_equal(left, a.source_index, right, b.source_index)
            }
            WorkPackageLocalSourceKindV2::Membership => {
                self.source_membership_equal(left, a.source_index, right, b.source_index)
            }
            // Exact source key already includes milestone_id; only the
            // original membership/integration booleans are projected.
            WorkPackageLocalSourceKindV2::Milestone { .. } => true,
        }
    }

    fn local_equal(
        &mut self,
        left: usize,
        right: usize,
        work_package: &WorkPackageId,
    ) -> Result<bool, Error> {
        if left == right {
            return Ok(true);
        }
        let key = (left, right, work_package.clone());
        if let Some(equal) = self.local_pairs.get(&key) {
            return Ok(*equal);
        }
        #[cfg(test)]
        observe_work(WorkEvent::ExactLocalComparison);
        let a = self.local(left, work_package)?;
        let b = self.local(right, work_package)?;
        let mut equal = a.rows.len() == b.rows.len();
        if equal {
            for (a, b) in a.rows.iter().zip(&b.rows) {
                #[cfg(test)]
                observe_work(WorkEvent::ExactLocalRowVisit);
                equal = self.local_row_equal(left, a, right, b);
                if !equal {
                    break;
                }
            }
        }
        self.local_pairs.insert(key, equal);
        Ok(equal)
    }

    fn responsibility_equal(
        &mut self,
        left: usize,
        right: usize,
        work_package: &WorkPackageId,
    ) -> Result<bool, Error> {
        if !self.local_equal(left, right, work_package)? {
            return Ok(false);
        }
        let a = self.endpoints[left]
            .facts
            .execution_dependencies
            .iter()
            .filter(|(consumer, _)| consumer == work_package)
            .collect::<Vec<_>>();
        let b = self.endpoints[right]
            .facts
            .execution_dependencies
            .iter()
            .filter(|(consumer, _)| consumer == work_package)
            .collect::<Vec<_>>();
        if a != b {
            return Ok(false);
        }
        Ok(true)
    }

    pub(super) fn compare(
        &mut self,
        before: &WorkPackagePlanBasisV2,
        after: &WorkPackagePlanBasisV2,
        work_package: &WorkPackageId,
    ) -> Result<Value, Error> {
        if before.work_package_id != *work_package
            || after.work_package_id != *work_package
            || before.project_id != after.project_id
            || before.plan_artifact.generation_id != after.plan_artifact.generation_id
        {
            return Err(invalid(
                "responsibility comparison endpoints cross WorkPackage, Project or generation",
            ));
        }
        let left_endpoint = self.endpoint(&before.facts)?;
        let right_endpoint = self.endpoint(&after.facts)?;
        let (status, reason, left, right) = if !before.present || !after.present {
            (
                "changed",
                "work_package_membership_changed".to_owned(),
                Value::Null,
                Value::Null,
            )
        } else if !before.facts.classification_complete() || !after.facts.classification_complete()
        {
            (
                "unknown",
                "unclassified_responsibility_basis".to_owned(),
                Value::Null,
                Value::Null,
            )
        } else {
            let left = self.composition(left_endpoint, work_package)?;
            let right = self.composition(right_endpoint, work_package)?;
            let unknown = |facts: &WorkPackagePlanFactsV2| -> Option<String> {
                let contract = facts.responsibility_contract.as_ref().expect("classified");
                let roles = contract.source_document_roles.as_ref().expect("classified");
                for source in &facts.source_documents {
                    let role = roles.iter().find(|role| role.source == *source);
                    if role.is_none_or(|role| {
                        role.purpose == keelume_model::PlanSourcePurposeV2::Unknown
                    }) {
                        return Some(format!(
                            "unclassified_source_purpose:{}",
                            source.locator.as_str()
                        ));
                    }
                    if role.is_some_and(|role| {
                        role.purpose == keelume_model::PlanSourcePurposeV2::Normative
                    }) && source.observed_digest.is_none()
                    {
                        let relevant = facts.sources().ok()?.iter().any(|row| {
                            row.key["kind"] == "source_purpose"
                                && row.key["source"] == json!(source)
                                && facts.source_relevant(row, work_package, false)
                        });
                        if relevant {
                            return Some(format!(
                                "normative_source_content_not_observed:{}",
                                source.locator.as_str()
                            ));
                        }
                    }
                }
                None
            };
            let (status, reason) = if !self.responsibility_equal(
                left_endpoint,
                right_endpoint,
                work_package,
            )? {
                let a = self.local(left_endpoint, work_package)?;
                let b = self.local(right_endpoint, work_package)?;
                let mut changed = BTreeSet::new();
                for (here, there, rows, other_rows) in [
                    (left_endpoint, right_endpoint, &a.rows, &b.rows),
                    (right_endpoint, left_endpoint, &b.rows, &a.rows),
                ] {
                    let originals = other_rows
                        .iter()
                        .map(|row| {
                            (
                                self.endpoints[there].source_keys[row.source_index].clone(),
                                row,
                            )
                        })
                        .collect::<BTreeMap<_, _>>();
                    for row in rows {
                        let key = self.endpoints[here].source_keys[row.source_index].clone();
                        if originals
                            .get(&key)
                            .is_none_or(|other| !self.local_row_equal(here, row, there, other))
                        {
                            changed.insert(key);
                        }
                    }
                }
                (
                    "changed",
                    format!(
                        "relevant_responsibility_use_normative_or_execution_dependency_changed:{}",
                        json!(changed)
                    ),
                )
            } else if let Some(reason) = unknown(&before.facts).or_else(|| unknown(&after.facts)) {
                ("unknown", reason)
            } else {
                (
                    "unchanged",
                    "complete_relevant_responsibilities_equal".to_owned(),
                )
            };
            (status, reason, left, right)
        };
        let mut value = json!({"algorithm":"keelume.work_package.responsibility-comparison.v3",
            "work_package_id":work_package,"before_plan":before.plan_ref,"after_plan":after.plan_ref,
            "before_facts_ref":before.facts.root(),"after_facts_ref":after.facts.root(),
            "before_context_root":before.context_root,"after_context_root":after.context_root,
            "status":status,"reason":reason,"before":left,"after":right});
        #[cfg(test)]
        let _work = super::live_policy::WorkPackageRootWorkScope::enter(
            super::live_policy::WorkPackageRootWorkKind::ResponsibilityComparison,
        );
        value["root"] = json!(super::live_policy::digest(&value)?);
        Ok(value)
    }
}

impl WorkPackageResponsibilityWorkV2 {
    pub(super) fn collect_presentation(
        &mut self,
        basis: &WorkPackagePlanBasisV2,
    ) -> Result<(), Error> {
        let endpoint = self.endpoint(&basis.facts)?;
        let work_packages = vec![basis.work_package_id.clone()];
        for work_package in work_packages {
            let key = (basis.facts.root().clone(), work_package);
            if self.presentation_sealed && !self.presentation_endpoints.contains_key(&key) {
                return Err(invalid(
                    "responsibility presentation endpoint was not collected before sealing",
                ));
            }
            self.presentation_endpoints.insert(key, endpoint);
        }
        Ok(())
    }

    pub(super) fn seal_presentation(&mut self) {
        self.presentation_positions = self
            .presentation_endpoints
            .keys()
            .cloned()
            .enumerate()
            .map(|(index, key)| (key, index))
            .collect();
        self.presentation_sealed = true;
    }

    fn local_reference(
        &self,
        facts: &Sha256Digest,
        work_package: &WorkPackageId,
    ) -> Result<Value, Error> {
        if !self.presentation_sealed {
            return Err(invalid(
                "responsibility presentation requires collected, sealed endpoints",
            ));
        }
        let index = self
            .presentation_positions
            .get(&(facts.clone(), work_package.clone()))
            .ok_or_else(|| invalid("responsibility presentation endpoint is absent"))?;
        Ok(super::live_basis::local_reference(format!(
            "/common/responsibility_projections/{index}/value"
        )))
    }

    pub(super) fn responsibility_presentation(
        &self,
        basis: &WorkPackagePlanBasisV2,
    ) -> Result<Value, Error> {
        if !basis.present || !basis.facts.classification_complete() {
            return Ok(Value::Null);
        }
        let endpoint = *self
            .presentation_endpoints
            .get(&(basis.facts.root().clone(), basis.work_package_id.clone()))
            .ok_or_else(|| invalid("responsibility presentation endpoint is absent"))?;
        let rows = self.endpoints[endpoint]
            .incidence
            .get(&basis.work_package_id)
            .into_iter()
            .flatten();
        let uses = rows
            .clone()
            .filter(|row| row.kind == WorkPackageLocalSourceKindV2::GuaranteeUse)
            .map(|row| {
                self.endpoints[endpoint]
                    .source(row.source_index)
                    .key
                    .clone()
            })
            .collect::<Vec<_>>();
        let normative = rows
            .filter(|row| row.kind == WorkPackageLocalSourceKindV2::NormativeSource)
            .map(|row| {
                self.endpoints[endpoint]
                    .source(row.source_index)
                    .key
                    .clone()
            })
            .collect::<Vec<_>>();
        Ok(
            json!({"work_package":self.local_reference(basis.facts.root(), &basis.work_package_id)?,
            "consumed_guarantees":uses,"normative_sources":normative,
            "execution_dependencies":basis.facts.execution_dependencies.iter().filter(|(consumer,_)| consumer == &basis.work_package_id)
                .map(|(_,provider)| provider).collect::<Vec<_>>()}),
        )
    }

    pub(super) fn presentation_table(
        &self,
        plan_positions: &BTreeMap<Sha256Digest, usize>,
    ) -> (Value, Value) {
        let mut groups = Vec::new();
        let mut rows = Vec::new();
        let mut shared = BTreeMap::new();
        let mut group_facts: Option<&Sha256Digest> = None;
        let mut offset = 0;
        let mut projections = Vec::new();
        for ((facts_ref, work_package), endpoint) in &self.presentation_endpoints {
            if group_facts != Some(facts_ref) {
                if !rows.is_empty() {
                    #[cfg(test)]
                    observe_work(WorkEvent::PresentationGroup);
                    offset += rows.len();
                    groups.push(json!({"facts_ref":group_facts.expect("row endpoint"),
                        "rows":std::mem::take(&mut rows)}));
                }
                shared.clear();
                group_facts = Some(facts_ref);
            }
            let endpoint = &self.endpoints[*endpoint];
            let present = endpoint
                .facts
                .work_package_ids
                .binary_search(work_package)
                .is_ok();
            let known = endpoint.facts.classification_complete();
            let plan_index = plan_positions
                .get(facts_ref)
                .expect("collected responsibility Plan endpoint");
            let mut indices = Vec::new();
            if present && known {
                for row in endpoint.incidence.get(work_package).into_iter().flatten() {
                    #[cfg(test)]
                    observe_work(WorkEvent::PresentationIndex);
                    let structural_key = (row.source_index, row.kind);
                    if let Some(index) = shared.get(&structural_key) {
                        indices.push(*index);
                        continue;
                    }
                    // Lookup precedes construction: repeated incidences retain only
                    // an index, never another complete key, row or leaf pointer.
                    #[cfg(test)]
                    observe_work(WorkEvent::PresentationRow);
                    let source = endpoint.source(row.source_index);
                    let original = format!(
                        "/common/plan_facts/{plan_index}/facts/commitment_sources/{}",
                        row.source_index
                    );
                    let value = match row.kind {
                        WorkPackageLocalSourceKindV2::GuaranteeUse
                        | WorkPackageLocalSourceKindV2::NormativeSource => {
                            super::live_basis::local_reference(format!("{original}/content"))
                        }
                        WorkPackageLocalSourceKindV2::Responsibility {
                            role,
                            work_package_in_scope,
                        } => {
                            let assignment = endpoint.assignment(row.source_index);
                            let assignment_path = format!(
                                "/common/plan_facts/{plan_index}/facts/source_assignments/{}/assignment",
                                endpoint.assignment_index(row.source_index),
                            );
                            let mut value = json!({"source_ref":super::live_basis::local_reference(format!("{original}/key/source_ref")),
                                "content":super::live_basis::local_reference(format!("{original}/content/content")),
                                "owner_work_package_id":assignment.owner_work_package_id,"role":role,"work_package_in_scope":work_package_in_scope});
                            if role == "owner" {
                                value["required_support"] = super::live_basis::local_reference(
                                    format!("{assignment_path}/required_support"),
                                );
                                value["scope"] = super::live_basis::local_reference(format!(
                                    "{assignment_path}/scope"
                                ));
                            }
                            value
                        }
                        WorkPackageLocalSourceKindV2::Membership => {
                            super::live_basis::local_reference(format!("{original}/content"))
                        }
                        WorkPackageLocalSourceKindV2::Milestone {
                            work_package_is_integration,
                        } => {
                            json!({"milestone_id":source.key["milestone_id"],"work_package_is_member":true,"work_package_is_integration":work_package_is_integration})
                        }
                    };
                    let index = offset + rows.len();
                    rows.push(json!({"source_index":row.source_index,
                        "key":endpoint.source_keys[row.source_index],"value":value}));
                    shared.insert(structural_key, index);
                    indices.push(index);
                }
            }
            projections.push(
                json!({"facts_ref":facts_ref,"work_package_id":work_package,"purpose":RESPONSIBILITY_PURPOSE,
                "present":present,"classification":if known { "known" } else { "unknown" },
                "value":if present && known { json!(indices) } else { Value::Null }}),
            );
        }
        if !rows.is_empty() {
            #[cfg(test)]
            observe_work(WorkEvent::PresentationGroup);
            groups.push(json!({"facts_ref":group_facts.expect("row endpoint"),"rows":rows}));
        }
        (Value::Array(groups), Value::Array(projections))
    }
}

fn local_projection(
    endpoint: &crate::planning::coverage::PlanCommitmentEndpointV3,
    work_package: &WorkPackageId,
) -> Result<Value, Error> {
    let mut rows = BTreeMap::new();
    let work_package_value = json!(work_package);
    for source in endpoint.sources.iter() {
        let value = match source.key["kind"].as_str() {
            Some("responsibility_source") => {
                let assignment = endpoint
                    .assignment(source)
                    .ok_or_else(|| invalid("legacy responsibility assignment is absent"))?;
                let owner = &assignment.owner_work_package_id == work_package;
                let member = assignment.scope.contains(work_package);
                let endpoint = source.key["source_ref"]["upstream_work_package_id"]
                    == work_package_value
                    || source.key["source_ref"]["downstream_work_package_id"] == work_package_value;
                if !member && !endpoint {
                    continue;
                }
                let mut value = json!({"source_ref":source.key["source_ref"],
                    "content":source.content["content"],"owner_work_package_id":assignment.owner_work_package_id,
                    "role":if owner {"owner"} else if member {"support"} else {"dependency_endpoint"},
                    "work_package_in_scope":member});
                // Owner accountability includes its complete required provider
                // set. A support's own obligation does not include siblings.
                if owner {
                    value["required_support"] = json!(assignment.required_support);
                    value["scope"] = json!(assignment.scope);
                }
                value
            }
            Some("work_package_membership")
                if source.key["work_package_id"] == work_package_value =>
            {
                source.content.clone()
            }
            Some("milestone_membership")
                if source.content["work_package_ids"]
                    .as_array()
                    .is_some_and(|rows| rows.contains(&work_package_value)) =>
            {
                json!({"milestone_id":source.key["milestone_id"],"work_package_is_member":true,
                    "work_package_is_integration":source.content["integration_work_package_ids"].as_array().is_some_and(|rows| rows.contains(&work_package_value))})
            }
            Some(
                "work_package_membership"
                | "milestone_membership"
                | "selected_frontier"
                | "source_documents",
            ) => continue,
            _ => {
                return Err(invalid(
                    "unclassified Plan source cannot establish responsibility equality",
                ));
            }
        };
        rows.insert(responsibility_source_key(&source.key)?, value);
    }
    Ok(json!(rows))
}
fn required_providers(
    facts: &WorkPackagePlanFactsV2,
    work_package: &WorkPackageId,
) -> BTreeSet<WorkPackageId> {
    let mut providers = facts
        .execution_dependencies
        .iter()
        .filter(|(consumer, _)| consumer == work_package)
        .map(|(_, provider)| provider.clone())
        .collect::<BTreeSet<_>>();
    if let Some(endpoint) = &facts.commitment_sources {
        for entry in endpoint
            .assignments
            .iter()
            .filter(|entry| &entry.assignment.owner_work_package_id == work_package)
        {
            providers.extend(
                entry
                    .assignment
                    .scope
                    .iter()
                    .filter(|subject| *subject != work_package)
                    .cloned(),
            );
        }
    }
    providers
}

fn projection(
    facts: &WorkPackagePlanFactsV2,
    work_package: &WorkPackageId,
    sources: &crate::planning::coverage::PlanCommitmentEndpointV3,
) -> Result<Value, Error> {
    let mut seen = BTreeSet::from([work_package.clone()]);
    let mut pending = required_providers(facts, work_package);
    let mut providers = Vec::new();
    while let Some(provider) = pending.pop_first() {
        if !seen.insert(provider.clone()) {
            continue;
        }
        pending.extend(
            required_providers(facts, &provider)
                .difference(&seen)
                .cloned(),
        );
        providers.push(
            json!({"work_package_id":provider,"responsibility":local_projection(sources,&provider)?}),
        );
    }
    providers.sort_by_key(|row| {
        row["work_package_id"]
            .as_str()
            .unwrap_or_default()
            .to_owned()
    });
    Ok(
        json!({"work_package":local_projection(sources,work_package)?,"required_providers":providers}),
    )
}

#[derive(Clone, Debug)]
pub(super) struct WorkPackagePlanBasisV2 {
    pub(super) project_id: keelume_model::ProjectId,
    pub(super) plan_ref: PlanRef,
    pub(super) plan_artifact: keelume_model::artifact::ArtifactRef,
    pub(super) work_package_id: WorkPackageId,
    pub(super) context_root: Sha256Digest,
    pub(super) present: bool,
    pub(super) facts: Arc<WorkPackagePlanFactsV2>,
}

/// Common facts for one borrowed, immutable Plan context.
///
/// Initialize the complete originals once for this selection, then share the
/// same sealed facts across WorkPackage endpoints. Reuse a current entry only after
/// its complete originals match; never cache an unchecked context across cuts.
struct WorkPackagePlanBasisInputV2<'a> {
    context: &'a WorkPackageSpecPlanContextV1,
    known: Option<&'a WorkPackagePlanFactsTableV4>,
    facts: Option<Arc<WorkPackagePlanFactsV2>>,
}

impl<'a> WorkPackagePlanBasisInputV2<'a> {
    fn new(
        context: &'a WorkPackageSpecPlanContextV1,
        known: Option<&'a WorkPackagePlanFactsTableV4>,
    ) -> Self {
        Self {
            context,
            known,
            facts: None,
        }
    }

    fn basis(&mut self, work_package: &WorkPackageId) -> Result<WorkPackagePlanBasisV2, Error> {
        if self.facts.is_none() {
            self.facts = Some(match self.known {
                Some(known) => known.from_context(self.context)?,
                None => WorkPackagePlanFactsV2::from_context(self.context)?,
            });
        }
        Ok(WorkPackagePlanBasisV2::from_facts(
            Arc::clone(self.facts.as_ref().expect("one exact Plan input")),
            work_package,
        ))
    }
}

impl WorkPackagePlanBasisV2 {
    /// A full identity check for supplied/retained records, not responsibility
    /// comparison and not a root-only equality shortcut. Ordinary LP/RC work
    /// uses the actual endpoints and its own finite field comparisons.
    pub(super) fn same_complete_original_endpoint(&self, other: &Self) -> bool {
        self.project_id == other.project_id
            && self.plan_ref == other.plan_ref
            && self.plan_artifact == other.plan_artifact
            && self.work_package_id == other.work_package_id
            && self.context_root == other.context_root
            && self.present == other.present
            && (Arc::ptr_eq(&self.facts, &other.facts)
                || self.facts.same_complete_originals(&other.facts))
    }

    pub(super) fn from_facts(
        facts: Arc<WorkPackagePlanFactsV2>,
        work_package: &WorkPackageId,
    ) -> Self {
        Self {
            project_id: facts.project_id.clone(),
            plan_ref: facts.plan_ref.clone(),
            plan_artifact: facts.plan_artifact.clone(),
            work_package_id: work_package.clone(),
            context_root: facts.context_root.clone(),
            present: facts.work_package_ids.binary_search(work_package).is_ok(),
            facts,
        }
    }
    fn responsibility(&self) -> Result<Option<Value>, Error> {
        match (self.present, self.facts.commitment_sources.as_ref()) {
            (true, Some(sources)) => {
                projection(&self.facts, &self.work_package_id, sources).map(Some)
            }
            _ => Ok(None),
        }
    }
    pub(super) fn current_value(&self) -> Value {
        json!({"facts_ref":self.facts.root(),"work_package_id":self.work_package_id})
    }
    pub(super) fn from_context(
        context: &WorkPackageSpecPlanContextV1,
        work_package: &WorkPackageId,
    ) -> Result<Self, Error> {
        WorkPackagePlanBasisInputV2::new(context, None).basis(work_package)
    }

    pub(super) fn from_current_value(
        value: &Value,
        table: &WorkPackagePlanFactsTableV4,
        project: &keelume_model::ProjectId,
        generation: &keelume_model::GenerationId,
        work_package: &WorkPackageId,
    ) -> Result<Self, Error> {
        use super::live_codec::{digest, object, string};
        let row = object(value, &["facts_ref", "work_package_id"])?;
        let facts = table.resolve(&digest(&row["facts_ref"])?)?;
        if string(&row["work_package_id"])? != work_package.as_str()
            || facts.project_id != *project
            || facts.generation_id != *generation
        {
            return Err(invalid(
                "WorkPackage Plan endpoint crosses WorkPackage, Project or generation",
            ));
        }
        Ok(Self::from_facts(facts, work_package))
    }
}

/// Complete relevant values are compared, not definition IDs, digest equality,
/// an adapter's unaffected flag or another WorkPackage's Accepted/Attempt state.
#[cfg(test)]
pub(super) fn compare(
    before: &WorkPackageSpecPlanContextV1,
    after: &WorkPackageSpecPlanContextV1,
    work_package: &WorkPackageId,
) -> Result<Value, Error> {
    legacy_compare_facts(
        &WorkPackagePlanBasisV2::from_context(before, work_package)?,
        &WorkPackagePlanBasisV2::from_context(after, work_package)?,
        work_package,
    )
}
#[cfg(test)]
mod canonical_dependency_tests {
    use super::*;
    use crate::review::pure_test_support as data;

    #[test]
    fn direct_method_comparison_preserves_each_hard_commitment() {
        // Plain typed inputs exercise the actual C comparison. These are not
        // acquired Approved originals, a qualification or a public approval.
        let mut value = json!(crate::work_package_spec::tests::candidate(
            3,
            keelume_model::DeclarationState::Approved,
        ));
        value.as_object_mut().unwrap().remove("semantic_inventory");
        let source = data::digest('9');
        value["behavior_contract"] = json!({
            "version":1,
            "scenarios":[{
                "id":"S1","preconditions":["Original inputs present"],
                "action":"Apply the method","outcome":"Retain the guarantee",
                "basis":[{"kind":"plan_source","source_id":source}],
                "acceptance_ids":["AC-1"],"verification_ids":["V-1"],
                "effects":["mutation","error","receipt"]
            }],
            "sources":[{"source_id":source,"applicability":{
                "kind":"applicable","scenario_ids":["S1"]
            }}],
            "decisions":{"kind":"applicable","decisions":[{
                "id":"D1","statement":"Keep the guarantee",
                "partitions":[
                    {"id":"P1","statement":"Success","scenario_ids":["S1"]},
                    {"id":"P2","statement":"Refusal","scenario_ids":["S1"]}
                ]
            }]},
            "interactions":{"kind":"applicable","selection_rationale":"One shared guarantee",
                "interactions":[{
                    "id":"I1","statement":"Retain the result","participant_partition_ids":["P1"],
                    "scenario_ids":["S1"],"verification_ids":["V-1"]
                }]
            },
            "external_bases":[],"existing_behavior_bases":[],
            "method_limits":[],"unfinished_capabilities":[]
        });
        let before = keelume_model::WorkPackageSpecRevision::from_live_json_v1(
            &keelume_model::canonicalize_json_value_v1(&value).unwrap(),
        )
        .unwrap();
        let risk = crate::work_package_spec::tests::risk();
        let mut target = before.clone();
        target.revision = keelume_model::Revision::new(6).unwrap();
        target.in_scope = vec![data::text("Use the reviewed replacement method")];
        assert!(direct_method_hard_fields_equal(
            &before, &target, &risk, &risk
        ));
        let mut frozen = target.clone();
        frozen.state = keelume_model::DeclarationState::Frozen;
        assert!(!direct_method_hard_fields_equal(
            &before, &frozen, &risk, &risk
        ));
        let projected = projected_approved_content(&frozen);
        assert!(direct_method_hard_fields_equal(
            &before, &projected, &risk, &risk
        ));
        assert_eq!(frozen.state, keelume_model::DeclarationState::Frozen);
        let mut changed = projected.clone();
        changed.verifications[0].procedure = data::text("A changed required witness");
        let normalized =
            continuation_declaration(&before, &changed, ContinuationBasis::DirectMethod);
        assert_eq!(
            first_content_difference(&json!(normalized), &json!(changed), "/candidate"),
            "/candidate/verifications/0/procedure"
        );
        for field in [
            "scope",
            "goal",
            "acceptance",
            "verification",
            "behavior",
            "workset",
            "out_of_scope",
            "stop_conditions",
            "responsibility",
            "integration_outcome",
        ] {
            let mut changed = target.clone();
            match field {
                "scope" => changed
                    .allowed_paths
                    .push(keelume_model::RepoRelativePath::new("tests").unwrap()),
                "goal" => changed.goal = data::text("A different outcome"),
                "acceptance" => {
                    changed.acceptance[0].statement = data::text("A different guarantee")
                }
                "verification" => {
                    changed.verifications[0].procedure = data::text("A different witness")
                }
                "behavior" => {
                    changed.behavior_contract.as_mut().unwrap().scenarios[0].outcome =
                        data::text("A different behavior")
                }
                "workset" => {
                    changed.workset_policy = Some(
                        keelume_model::WorksetPolicyV1::from_json_v1(
                            br#"{"version":1,"profile":"none","effective_rules":[]}"#,
                        )
                        .unwrap(),
                    )
                }
                "out_of_scope" => {
                    changed.out_of_scope[0] = data::text("A different human boundary")
                }
                "stop_conditions" => {
                    changed.stop_conditions[0] = data::text("A different stop condition")
                }
                "responsibility" => {
                    changed.owned_requirements = vec![data::requirement_id(1)];
                    changed.acceptance[0].requirement_ids = changed.owned_requirements.clone();
                }
                "integration_outcome" => {
                    changed.integration_outcome = Some(data::text("Additional integration"))
                }
                _ => unreachable!(),
            }
            assert!(
                !direct_method_hard_fields_equal(&before, &changed, &risk, &risk),
                "{field}"
            );
        }
        let mut changed_risk = risk.clone();
        changed_risk
            .flags
            .push(super::super::WorkPackageSpecRiskFlagV1::Authority);
        assert!(!direct_method_hard_fields_equal(
            &before,
            &target,
            &risk,
            &changed_risk
        ));
        changed_risk = risk.clone();
        changed_risk.rationale = data::text("A different reviewed risk basis");
        assert!(!direct_method_hard_fields_equal(
            &before,
            &target,
            &risk,
            &changed_risk
        ));
    }

    // Complete Frozen policy inputs, not acquired Approved membership,
    // current-cut qualification or historical authority.
    fn facts(revision: keelume_model::Revision) -> Arc<WorkPackagePlanFactsV2> {
        let mut plan = data::plan_with_work_packages(3, None, vec![]);
        plan.revision = revision;
        plan.selected_frontier = vec![data::work_package_id(1)];
        plan.execution_dependencies = [(0, 2), (1, 0)]
            .into_iter()
            .map(
                |(upstream, downstream)| keelume_model::ExecutionDependency {
                    upstream_work_package_id: data::work_package_id(upstream),
                    downstream_work_package_id: data::work_package_id(downstream),
                    intent: data::text("Dependency source ordering"),
                },
            )
            .collect();
        let mut plan = crate::planning::coverage::test_data::with_responsibilities(plan);
        let contract = plan.responsibility_contract.as_mut().unwrap();
        contract.version = 2;
        contract.guarantee_uses = Some(vec![]);
        contract.source_document_roles = Some(vec![]);
        let project = data::project();
        let coverage = crate::CoverageCompiler::compile(crate::CoverageInputV1 {
            project: project.clone(),
            candidate: plan.clone(),
        })
        .unwrap();
        let plan_ref = PlanRef {
            plan_id: plan.id.clone(),
            revision: plan.revision,
        };
        let bytes = keelume_model::canonicalize_json_value_v1(&json!(plan)).unwrap();
        let semantic = coverage.plan_semantic_digest.clone();
        let artifact_ref = keelume_model::artifact::ArtifactRef {
            protocol: keelume_model::NG_PROTOCOL.to_owned(),
            generation_id: keelume_model::GenerationId::new(data::digest('7').as_str()).unwrap(),
            path: format!(
                ".keelume/plans/{}/revisions/{}.md",
                plan.id.as_str(),
                plan.revision.get()
            ),
            raw_digest: crate::compile::sha256(&bytes),
            content_digest: crate::compile::sha256(&bytes),
            semantic_digest: semantic.clone(),
        };
        let provenance = crate::work_package_spec::ApprovedPlanProvenanceV1 {
            root: crate::work_package_spec::roots::plan_provenance_root(
                &plan_ref,
                &artifact_ref,
                &semantic,
            )
            .unwrap(),
            plan_ref,
            artifact_ref,
            plan_semantic_digest: semantic,
        };
        WorkPackagePlanFactsV2::from_context(&WorkPackageSpecPlanContextV1 {
            project,
            plan,
            provenance,
            coverage: Arc::new(coverage),
            computation: None,
            facts: std::sync::OnceLock::new(),
        })
        .unwrap()
    }

    fn raw_dependency_order(facts: &WorkPackagePlanFactsV2) -> Vec<Value> {
        let mut keys = facts
            .sources()
            .unwrap()
            .iter()
            .filter(|source| source.key["source_ref"]["kind"] == "dependency")
            .map(|source| {
                (
                    serde_json::to_string(&source.key).unwrap(),
                    source.key["source_ref"]["upstream_work_package_id"].clone(),
                )
            })
            .collect::<Vec<_>>();
        keys.sort_by(|left, right| left.0.cmp(&right.0));
        keys.into_iter().map(|(_, upstream)| upstream).collect()
    }

    #[test]
    fn dependency_order_and_roots_survive_canonical_roundtrip() {
        let left = facts(keelume_model::Revision::new(2).unwrap());
        let right = facts(keelume_model::Revision::new(3).unwrap());
        assert_ne!(left.root(), right.root());

        let cold = |facts: &Arc<WorkPackagePlanFactsV2>| {
            let bytes = keelume_model::canonicalize_json_value_v1(&facts.entry_value()).unwrap();
            assert_eq!(bytes.as_slice(), facts.canonical_entry());
            let entry: Value = serde_json::from_slice(&bytes).unwrap();
            WorkPackagePlanFactsV2::from_value(&entry, &facts.project_id, &facts.generation_id)
                .unwrap()
        };
        let cold_left = cold(&left);
        let cold_right = cold(&right);
        for (hot, restored) in [(&left, &cold_left), (&right, &cold_right)] {
            assert!(!Arc::ptr_eq(hot, restored));
            assert!(hot.same_complete_originals(restored));
            assert_eq!(hot.root(), restored.root());
            assert_eq!(hot.canonical_entry(), restored.canonical_entry());
            // This fixture reverses order under ordinary JSON serialization.
            assert_eq!(
                raw_dependency_order(hot),
                vec![
                    json!(data::work_package_id(0)),
                    json!(data::work_package_id(1))
                ]
            );
            assert_eq!(
                raw_dependency_order(restored),
                vec![
                    json!(data::work_package_id(1)),
                    json!(data::work_package_id(0))
                ]
            );
        }

        let work_package = data::work_package_id(0);
        let expected_keys = [
            r#"{"kind":"responsibility_source","source_ref":{"downstream_work_package_id":"T0000","kind":"dependency","upstream_work_package_id":"T0001"}}"#,
            r#"{"kind":"responsibility_source","source_ref":{"downstream_work_package_id":"T0002","kind":"dependency","upstream_work_package_id":"T0000"}}"#,
        ];
        for facts in [&left, &cold_left, &right, &cold_right] {
            let endpoint = WorkPackageResponsibilityEndpointV2::new(Arc::clone(facts)).unwrap();
            let keys = endpoint.incidence[&work_package]
                .iter()
                .filter(|row| {
                    endpoint.source(row.source_index).key["source_ref"]["kind"] == "dependency"
                })
                .map(|row| endpoint.source_keys[row.source_index].as_str())
                .collect::<Vec<_>>();
            assert_eq!(keys.as_slice(), &expected_keys);
        }

        let mut expected: Option<Value> = None;
        for (before, after) in [
            (&left, &right),
            (&left, &cold_right),
            (&cold_left, &right),
            (&cold_left, &cold_right),
        ] {
            let before = WorkPackagePlanBasisV2::from_facts(Arc::clone(before), &work_package);
            let after = WorkPackagePlanBasisV2::from_facts(Arc::clone(after), &work_package);
            let actual = compare_facts(&before, &after, &work_package).unwrap();
            assert_eq!(actual["status"], "unchanged");
            assert_eq!(actual["reason"], "complete_relevant_responsibilities_equal");
            assert_eq!(
                actual["before"]["local_projection_root"],
                actual["after"]["local_projection_root"]
            );
            if let Some(expected) = &expected {
                // Includes both local/provider compositions and comparison root.
                assert_eq!(&actual, expected);
            } else {
                expected = Some(actual);
            }
        }
    }
}

pub(super) fn compare_facts(
    before: &WorkPackagePlanBasisV2,
    after: &WorkPackagePlanBasisV2,
    work_package: &WorkPackageId,
) -> Result<Value, Error> {
    WorkPackageResponsibilityWorkV2::default().compare(before, after, work_package)
}

/// Explicit old expanded diagnostic/oracle for the retained legacy path.
/// Normal current preparation, selection, restore and tail use compare_facts
/// or an operation-local WorkPackageResponsibilityWorkV2, never this fallback.
#[cfg(test)]
fn legacy_compare_facts(
    before: &WorkPackagePlanBasisV2,
    after: &WorkPackagePlanBasisV2,
    work_package: &WorkPackageId,
) -> Result<Value, Error> {
    if before.work_package_id != *work_package
        || after.work_package_id != *work_package
        || before.project_id != after.project_id
        || before.plan_artifact.generation_id != after.plan_artifact.generation_id
    {
        return Err(invalid(
            "responsibility comparison endpoints cross WorkPackage, Project or generation",
        ));
    }
    let before_responsibility = before.responsibility()?;
    let after_responsibility = after.responsibility()?;
    let (status, reason, left, right) = if !before.present || !after.present {
        (
            "changed",
            "work_package_membership_changed",
            Value::Null,
            Value::Null,
        )
    } else if before_responsibility.is_none() || after_responsibility.is_none() {
        (
            "unknown",
            "unclassified_responsibility_basis",
            Value::Null,
            Value::Null,
        )
    } else {
        let left = before_responsibility.expect("classified responsibility checked");
        let right = after_responsibility.expect("classified responsibility checked");
        if left != right {
            (
                "changed",
                "relevant_source_role_provider_or_scope_changed",
                left,
                right,
            )
        } else if before.facts.source_documents != after.facts.source_documents {
            ("unknown", "unscoped_source_document_change", left, right)
        } else if before
            .facts
            .source_documents
            .iter()
            .any(|source| source.observed_digest.is_none())
        {
            (
                "unknown",
                "source_document_content_not_observed",
                left,
                right,
            )
        } else {
            (
                "unchanged",
                "complete_relevant_responsibilities_equal",
                left,
                right,
            )
        }
    };
    let mut facts = json!({"algorithm":"keelume.work_package.responsibility-comparison.v1","work_package_id":work_package,
        "before_plan":before.plan_ref,"after_plan":after.plan_ref,
        "before_context_root":before.context_root,"after_context_root":after.context_root,
        "status":status,"reason":reason,"before":left,"after":right,
        "before_source_documents":before.facts.source_documents,"after_source_documents":after.facts.source_documents});
    facts["root"] = json!(super::live_policy::digest(&facts)?);
    Ok(facts)
}
