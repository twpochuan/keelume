//! One WorkPackage-owned evolution calculation over complete, originally checked inputs.
//! No event, review judgment, or current qualification can be deserialized here.
#[cfg(test)]
use super::context::work_package_plan_source_relevant as plan_relevant;
use super::live::*;
use super::live_basis::{
    WorkPackageBehaviorBasisV1, WorkPackageBehaviorFactsV1, WorkPackageComposedRootsV2,
    WorkPackageFactOutputV2, WorkPackageFactsPairEq,
};
use super::live_plan_facts::{WorkPackagePlanFactsTableV4, WorkPackagePlanSourcesV4};
use super::live_policy::{WorkPackageCandidateCoverageV1, digest};
use super::{
    WorkPackageSpecErrorCodeV1 as Code, WorkPackageSpecErrorV1 as Error,
    WorkPackageSpecPlanContextV1,
};
use keelume_model::{DeclarationState, Sha256Digest};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::sync::Arc;

fn invalid(detail: &str) -> Error {
    Error::live(Code::RevisionLineageMismatch, detail)
}
fn formal(key: Value) -> Value {
    json!({"kind":"formal","key":key})
}
fn behavior(key: Value) -> Value {
    json!({"kind":"behavior","key":key})
}

pub(super) fn legacy_expanded_sources(
    rows: &[WorkPackageCommitmentSourceV1],
) -> Result<Value, Error> {
    rows.iter()
        .map(WorkPackageCommitmentSourceV1::legacy_expanded)
        .collect::<Result<Vec<_>, _>>()
        .map(Value::Array)
}

impl WorkPackageCommitmentSourceV1 {
    pub fn legacy_expanded(&self) -> Result<Value, Error> {
        Ok(
            json!({"id":self.id,"key":self.key,"content":self.content.legacy_expanded()?,
            "relevant":self.relevant,"review_keys":self.review_keys}),
        )
    }
}

impl WorkPackageCommitmentDeltaV1 {
    pub fn legacy_expanded(&self) -> Result<Value, Error> {
        Ok(
            json!({"before_sources":legacy_expanded_sources(&self.before_sources)?,
            "after_sources":legacy_expanded_sources(&self.after_sources)?,
            "changed_before":self.changed_before,"changed_after":self.changed_after,"root":self.root}),
        )
    }
}

impl WorkPackageInteractionImpactV1 {
    pub fn legacy_expanded(&self) -> Result<Value, Error> {
        Ok(json!({"interaction_id":self.interaction_id,
            "before":self.before.as_ref().map(|row| row.legacy_expanded()).transpose()?,
            "after":self.after.as_ref().map(|row| row.legacy_expanded()).transpose()?,
            "guarantee_equal":self.guarantee_equal,"dependent_keys":self.dependent_keys,"impact_root":self.impact_root}))
    }
}

impl WorkPackageEvolutionV1 {
    pub fn legacy_expanded(&self) -> Result<Value, Error> {
        Ok(
            json!({"previous_frozen":self.previous_frozen,"lineage":self.lineage,"lineage_root":self.lineage_root,
            "commitment_delta":self.commitment_delta.legacy_expanded()?,
            "interactions":self.interactions.iter().map(WorkPackageInteractionImpactV1::legacy_expanded).collect::<Result<Vec<_>, _>>()?,
            "carried":self.carried}),
        )
    }
}

impl WorkPackageReviewEvolutionPacketV1 {
    pub fn legacy_expanded(&self) -> Result<Value, Error> {
        Ok(
            json!({"lineage":self.lineage,"commitment_delta":self.commitment_delta.legacy_expanded()?,
            "correspondence":self.correspondence,"lineage_root":self.lineage_root,
            "commitment_delta_root":self.commitment_delta_root,"required_fresh":self.required_fresh,
            "potential_carried":self.potential_carried,
            "interactions":self.interactions.iter().map(WorkPackageInteractionImpactV1::legacy_expanded).collect::<Result<Vec<_>, _>>()?}),
        )
    }
}
pub(super) fn assigned(
    coverage: &WorkPackageCandidateCoverageV1,
    key: &Value,
    slot: super::WorkPackageSpecReviewSlotV1,
) -> bool {
    coverage
        .formal_obligations
        .iter()
        .any(|row| formal(json!(row.key)) == *key && row.required_slots.contains(&slot))
        || coverage
            .behavior_obligations
            .iter()
            .any(|row| behavior(row.key.clone()) == *key && row.required_slots.contains(&slot))
}
/// One narrow WorkPackage-owned assignment projection. Its order is the existing
/// public obligation order; no behavior basis is expanded for policy.
pub(super) struct WorkPackageReviewAssignmentV2<'a> {
    pub(super) key: Value,
    pub(super) obligation_root: Sha256Digest,
    pub(super) required_slots: &'a [super::WorkPackageSpecReviewSlotV1],
    pub(super) formal_basis: Option<&'a super::WorkPackageSpecReviewObligationV1>,
}
pub(super) fn assignments(
    coverage: &WorkPackageCandidateCoverageV1,
) -> Vec<WorkPackageReviewAssignmentV2<'_>> {
    let mut rows = coverage
        .formal_obligations
        .iter()
        .map(|row| WorkPackageReviewAssignmentV2 {
            key: formal(json!(row.key)),
            obligation_root: row.obligation_root.clone(),
            required_slots: &row.required_slots,
            formal_basis: Some(row),
        })
        .chain(
            coverage
                .behavior_obligations
                .iter()
                .map(|row| WorkPackageReviewAssignmentV2 {
                    key: behavior(row.key.clone()),
                    obligation_root: row.obligation_root.clone(),
                    required_slots: &row.required_slots,
                    formal_basis: None,
                }),
        )
        .collect::<Vec<_>>();
    rows.sort_by_cached_key(|row| serde_json::to_string(&row.key).expect("finite key"));
    rows
}
pub(super) fn legacy_expanded_obligations(
    coverage: &WorkPackageCandidateCoverageV1,
) -> Result<Vec<WorkPackageReviewObligationV1>, Error> {
    let mut rows = coverage
        .formal_obligations
        .iter()
        .map(|row| WorkPackageReviewObligationV1 {
            key: formal(json!(row.key)),
            basis: json!(row),
            obligation_root: row.obligation_root.clone(),
        })
        .collect::<Vec<_>>();
    for row in &coverage.behavior_obligations {
        rows.push(WorkPackageReviewObligationV1 {
            key: behavior(row.key.clone()),
            basis: row.legacy_expanded()?,
            obligation_root: row.obligation_root.clone(),
        });
    }
    rows.sort_by_cached_key(|row| serde_json::to_string(&row.key).expect("finite key"));
    Ok(rows)
}

pub(super) fn interaction_impact_presentation(
    row: &WorkPackageInteractionImpactV1,
    output: &mut WorkPackageFactOutputV2,
) -> Result<Value, Error> {
    Ok(json!({"interaction_id":row.interaction_id,
        "before":row.before.as_ref().map(|row| super::live_policy::interaction_presentation(row, output)).transpose()?,
        "after":row.after.as_ref().map(|row| super::live_policy::interaction_presentation(row, output)).transpose()?,
        "guarantee_equal":row.guarantee_equal,"dependent_keys":row.dependent_keys,"impact_root":row.impact_root}))
}

pub(super) fn evolution_presentation(
    row: &WorkPackageEvolutionV1,
    output: &mut WorkPackageFactOutputV2,
) -> Result<Value, Error> {
    Ok(
        json!({"previous_frozen":row.previous_frozen,"lineage":row.lineage,"lineage_root":row.lineage_root,
        "commitment_delta":output.delta(&row.commitment_delta)?,
        "interactions":row.interactions.iter().map(|row| interaction_impact_presentation(row, output)).collect::<Result<Vec<_>, _>>()?,
        "carried":row.carried}),
    )
}

pub(super) fn obligation_presentation(
    coverage: &WorkPackageCandidateCoverageV1,
    output: &mut WorkPackageFactOutputV2,
) -> Result<Vec<Value>, Error> {
    let mut rows = coverage.formal_obligations.iter().map(|row| {
        json!({"key":formal(json!(row.key)),"basis":row,"obligation_root":row.obligation_root})
    }).collect::<Vec<_>>();
    for row in &coverage.behavior_obligations {
        rows.push(json!({"key":behavior(row.key.clone()),
            "basis":super::live_policy::behavior_presentation(row, output)?,"obligation_root":row.obligation_root}));
    }
    rows.sort_by_cached_key(|row| serde_json::to_string(&row["key"]).expect("finite key"));
    Ok(rows)
}

fn formal_input(
    context: &WorkPackageSpecPlanContextV1,
    request: WorkPackageCandidateContentV2<'_>,
    key: &super::WorkPackageSpecReviewObligationKeyV1,
) -> Result<Value, Error> {
    use super::WorkPackageSpecReviewObligationKeyV1 as Key;
    let candidate = &request.candidate;
    Ok(match key {
        Key::ReviewOutcome => {
            let mut outcome = json!({"goal":candidate.goal,"owned_requirements":candidate.owned_requirements,"integration_outcome":candidate.integration_outcome});
            if let Some(support) = candidate
                .behavior_contract
                .as_ref()
                .and_then(|c| c.assessment_support.as_ref())
            {
                // Changed support must be considered by the outcome reviewer, without a second copy of its text.
                outcome["assessment_support_digest"] = json!(digest(&json!(support))?);
            }
            outcome
        }
        Key::ReviewScope => {
            json!({"in_scope":candidate.in_scope,"out_of_scope":candidate.out_of_scope,"allowed_paths":candidate.allowed_paths,"workset_policy":candidate.workset_policy})
        }
        Key::ReviewAcceptance { acceptance_id } => json!(
            candidate
                .acceptance
                .iter()
                .find(|row| &row.id == acceptance_id)
                .ok_or_else(|| invalid("formal AC input is absent"))?
        ),
        Key::ReviewVerification { verification_id } => {
            let row = candidate
                .verifications
                .iter()
                .find(|row| &row.id == verification_id)
                .ok_or_else(|| invalid("formal Verification input is absent"))?;
            let definitions = context
                .coverage
                .responsibility_definitions
                .iter()
                .flatten()
                .filter(|definition| {
                    request.milestone_bindings.iter().any(|binding| {
                        binding.definition_id == definition.id
                            && binding.verification_ids.contains(verification_id)
                    })
                })
                .collect::<Vec<_>>();
            json!({"verification":row,"acceptance":candidate.acceptance.iter().filter(|ac| row.acceptance_ids.contains(&ac.id)).collect::<Vec<_>>(),"responsibility_definitions":definitions})
        }
        Key::ReviewStopConditions => json!(candidate.stop_conditions),
        Key::ReviewRiskDeclaration => json!(request.risk),
        Key::ReviewMilestoneBinding { definition_id } => {
            let binding = request
                .milestone_bindings
                .iter()
                .find(|row| &row.definition_id == definition_id)
                .ok_or_else(|| invalid("formal binding input is absent"))?;
            let definition = context
                .coverage
                .responsibility_definitions
                .iter()
                .flatten()
                .find(|row| &row.id == definition_id);
            let milestone = context
                .coverage
                .definitions
                .iter()
                .find(|row| &row.id == definition_id);
            if definition.is_none() && milestone.is_none() {
                return Err(invalid("binding has no original Plan definition"));
            }
            json!({"binding":binding,"responsibility":definition,"milestone":milestone,
                "verification":candidate.verifications.iter().filter(|row| binding.verification_ids.contains(&row.id)).collect::<Vec<_>>()})
        }
        _ => {
            return Err(invalid(
                "legacy semantic obligations are not live evolution inputs",
            ));
        }
    })
}

pub(super) fn current_maintenance_permit(
    current: &WorkPackageCurrentV2,
    context: &WorkPackageSpecPlanContextV1,
    request: &WorkPackageCandidateRequestV1,
    approved_source: Option<&CurrentWorkPackageApprovedV2>,
) -> Result<Option<super::context::WorkPackageMaintenancePermitV1>, Error> {
    if context.coverage.frontier.iter().any(|row| {
        row.work_package_id == request.candidate.work_package_id
            && row.class == crate::FrontierClassV1::Current
    }) {
        return Ok(None);
    }
    let retained = current
        .latest_approved(&request.candidate.work_package_id)
        .ok_or_else(|| {
            Error::live(
                Code::WorkPackageNotCurrent,
                "first WorkPackage cannot use qualification maintenance",
            )
        })?;
    let old = approved_source.unwrap_or(retained);
    let mut maintenance_pair = WorkPackageFactsPairEq::default();
    if old.metadata != retained.metadata
        || old.participant_basis != retained.participant_basis
        || !maintenance_pair.same_rows(&old.sources, &retained.sources)?
        || !old
            .plan_basis
            .same_complete_original_endpoint(&retained.plan_basis)
    {
        return Err(invalid(
            "maintenance source is not the exact current Approved baseline",
        ));
    }
    current_source_frozen(current, request)?;
    let ids = old
        .sources
        .iter()
        .filter(|source| {
            source.key["kind"] == "plan"
                && source.key["source_key"]["kind"] != "selected_frontier"
                && source.relevant
        })
        .map(|source| Ok(source.content.plan_source_original()?.id.clone()))
        .collect::<Result<Vec<_>, Error>>()?;
    let values = super::context::WorkPackageMaintenancePlanValuesV3::from_selected(
        old.plan_basis.facts.endpoint()?.clone(),
        ids,
    )?;
    let content = old.content()?;
    super::context::WorkPackageMaintenancePermitV1::for_unchanged_values(
        &current.project,
        super::context::WorkPackageMaintenanceContentV2 {
            candidate: content.candidate,
            risk: content.risk,
            milestone_bindings: content.milestone_bindings,
            markdown_body: content.markdown_body,
        },
        values,
        super::context::WorkPackageMaintenanceEndpointV1 {
            context,
            candidate: &request.candidate,
            risk: &request.risk,
            bindings: &request.milestone_bindings,
            markdown: &request.markdown_body,
        },
        &current.plan_facts,
    )
    .map(Some)
}

pub(super) fn current_source_frozen<'a>(
    current: &'a WorkPackageCurrentV2,
    request: &WorkPackageCandidateRequestV1,
) -> Result<Option<&'a CurrentWorkPackageRecordV2>, Error> {
    let approved = current.latest_approved(&request.candidate.work_package_id);
    let Some(declared) = &request.evolution else {
        if approved.is_some() {
            return Err(invalid(
                "Approved successor requires explicit candidate-time evolution correspondence",
            ));
        }
        return Ok(None);
    };
    if declared.baseline_approved.as_ref() != approved.map(CurrentWorkPackageApprovedV2::reference)
    {
        return Err(invalid(
            "evolution must name the actual latest Approved baseline, never a consecutive Draft",
        ));
    }
    let track = current
        .work_packages
        .get(&request.candidate.work_package_id)
        .ok_or_else(|| invalid("evolution lacks its actual WorkPackage predecessor"))?;
    let frozen = if track.head().candidate().state == DeclarationState::Frozen {
        Some(track.head())
    } else {
        track.reviewed()
    }
    .ok_or_else(|| invalid("evolution needs an actual reviewed or reviewable Frozen ancestor"))?;
    if frozen.candidate().state != DeclarationState::Frozen
        || frozen.reference().work_package_id != request.candidate.work_package_id
        || frozen.reference().revision >= request.candidate.revision
    {
        return Err(invalid(
            "retained evolution ancestor is not an actual preceding Frozen revision",
        ));
    }
    Ok(Some(frozen))
}

pub(super) fn build_current(
    current: &WorkPackageCurrentV2,
    context: &WorkPackageSpecPlanContextV1,
    request: &WorkPackageCandidateRequestV1,
    participants: &crate::identity::DeclaredParticipantBasisV1,
    coverage: &mut WorkPackageCandidateCoverageV1,
) -> Result<Option<WorkPackageEvolutionV1>, Error> {
    let Some(old) = current_source_frozen(current, request)? else {
        return Ok(None);
    };
    let selected = current
        .selection
        .as_ref()
        .ok_or_else(|| invalid("evolution lacks the current actual selection"))?;
    let approved = current.latest_approved(&request.candidate.work_package_id);
    let before = approved.map(|row| row.sources.clone()).unwrap_or_default();
    let after = sources(context, request, coverage)?;
    let old_sources = old.sources.clone();
    let (before_sources_root, previous_sources_root, target_sources_root) = {
        let mut roots = WorkPackageComposedRootsV2::default();
        (
            roots.source_set(&before)?,
            roots.source_set(&old_sources)?,
            roots.source_set(&after)?,
        )
    };
    let lineage = json!({"algorithm":"keelume.work_package.evolution-lineage.v3","generation_id":current.generation_id,"project_id":current.project.id,
        "baseline_approved":approved.map(|row| json!({"reference":row.reference(),"candidate_root":row.participant_basis.content_root(),"coordinate":row.metadata.coordinate})),
        "previous_frozen":{"reference":old.reference(),"candidate_root":old.candidate_content_root(),"coordinate":old.coordinate()},
        "cumulative_participant_basis_root":participants.root(),"target_candidate_root":request.candidate_content_root()?,
        "source_selection":{"coordinate":old.metadata.selection_coordinate,"occurrence_root":old.metadata.selection_occurrence_root},
        "target_selection":{"coordinate":selected.coordinate,"occurrence_root":selected.occurrence_root},
        "before_sources_root":before_sources_root,"previous_sources_root":previous_sources_root,"target_sources_root":target_sources_root});
    let prior = old.review_policy(None)?.effective_satisfactions()?;
    build_facts(
        &current.generation_id,
        old.content(),
        &old.coverage,
        WorkPackageCandidateContentV2::from_request(request),
        before,
        old_sources,
        after,
        lineage,
        participants,
        coverage,
        prior,
    )
    .map(Some)
}
pub(super) fn sources(
    context: &WorkPackageSpecPlanContextV1,
    request: &WorkPackageCandidateRequestV1,
    coverage: &WorkPackageCandidateCoverageV1,
) -> Result<Vec<WorkPackageCommitmentSourceV1>, Error> {
    sources_facts(
        context,
        WorkPackageCandidateContentV2::from_request(request),
        coverage,
    )
}
pub(super) fn sources_facts(
    context: &WorkPackageSpecPlanContextV1,
    request: WorkPackageCandidateContentV2<'_>,
    coverage: &WorkPackageCandidateCoverageV1,
) -> Result<Vec<WorkPackageCommitmentSourceV1>, Error> {
    let mut rows = coverage.facts.plan_sources.commitment_sources()?;
    let mut push = |key: Value,
                    content: WorkPackageBehaviorBasisV1,
                    relevant: bool,
                    review_keys: Vec<Value>|
     -> Result<(), Error> {
        rows.push(WorkPackageCommitmentSourceV1 {
            id: digest(
                &json!({"algorithm":"keelume.work_package.commitment-source-id.v1","key":key}),
            )?,
            key,
            content,
            relevant,
            review_keys,
        });
        Ok(())
    };
    let plan_facts = coverage.facts.plan_sources.plan();
    if plan_facts.plan_ref != *context.plan_ref() || plan_facts.project_id != context.project.id {
        return Err(invalid(
            "commitment source facts differ from the candidate's exact Plan context",
        ));
    }
    for row in &coverage.formal_obligations {
        let key = formal(json!(row.key));
        push(
            json!({"kind":"work_package_obligation","obligation":key}),
            formal_input(context, request, &row.key)?.into(),
            true,
            vec![key],
        )?;
    }
    for row in &coverage.behavior_obligations {
        if row.key["kind"] == "commitment_delta" {
            continue;
        }
        let key = behavior(row.key.clone());
        push(
            json!({"kind":"work_package_obligation","obligation":key}),
            row.basis.clone(),
            true,
            vec![key],
        )?;
    }
    push(
        json!({"kind":"work_package_markdown"}),
        json!(request.markdown_body).into(),
        true,
        vec![formal(json!({"kind":"review_outcome"}))],
    )?;
    rows.sort_by(|left, right| left.id.cmp(&right.id));
    if rows.windows(2).any(|pair| pair[0].id == pair[1].id) {
        return Err(invalid("duplicate derived WorkPackage commitment source"));
    }
    Ok(rows)
}
fn delta(
    before: Vec<WorkPackageCommitmentSourceV1>,
    after: Vec<WorkPackageCommitmentSourceV1>,
    lineage: &Sha256Digest,
) -> Result<WorkPackageCommitmentDeltaV1, Error> {
    // This pair is latest Approved -> target, never previous Frozen -> target.
    // review_keys is intentionally absent from the original changed predicate.
    let mut approved_pair = WorkPackageFactsPairEq::default();
    let mut changed_before = Vec::new();
    let mut changed_after = Vec::new();
    for old in before.iter().filter(|row| row.relevant) {
        let equal = match after.iter().find(|row| row.id == old.id) {
            Some(next) => {
                old.key == next.key
                    && old.relevant == next.relevant
                    && approved_pair.same_basis(&old.content, &next.content)?
            }
            None => false,
        };
        if !equal {
            changed_before.push(old.id.clone());
        }
    }
    for next in after.iter().filter(|row| row.relevant) {
        let equal = match before.iter().find(|row| row.id == next.id) {
            Some(old) => {
                old.key == next.key
                    && old.relevant == next.relevant
                    && approved_pair.same_basis(&old.content, &next.content)?
            }
            None => false,
        };
        if !equal {
            changed_after.push(next.id.clone());
        }
    }
    let root = {
        let mut roots = WorkPackageComposedRootsV2::default();
        let before_roots = roots.sources(&before)?;
        let after_roots = roots.sources(&after)?;
        digest(&json!({
            "algorithm":"keelume.work_package.commitment-delta.v2","lineage_root":lineage,
            "before_sources":before_roots,"after_sources":after_roots,
            "changed_before":changed_before,"changed_after":changed_after
        }))?
    };
    Ok(WorkPackageCommitmentDeltaV1 {
        before_sources: before,
        after_sources: after,
        changed_before,
        changed_after,
        root,
    })
}
fn validate_equivalences(
    request: &WorkPackageEvolutionRequestV1,
    delta: &WorkPackageCommitmentDeltaV1,
) -> Result<(), Error> {
    let mut before = BTreeSet::new();
    let mut after = BTreeSet::new();
    for group in &request.equivalences {
        if request.baseline_approved.is_none()
            || group.before_sources.is_empty()
            || group.after_sources.is_empty()
        {
            return Err(invalid(
                "equivalence requires an actual Approved baseline and explicit nonempty members",
            ));
        }
        for id in &group.before_sources {
            if !before.insert(id)
                || !delta
                    .before_sources
                    .iter()
                    .any(|row| &row.id == id && row.relevant)
            {
                return Err(invalid(
                    "equivalence before member is duplicate, absent or irrelevant",
                ));
            }
        }
        for id in &group.after_sources {
            if !after.insert(id)
                || !delta
                    .after_sources
                    .iter()
                    .any(|row| &row.id == id && row.relevant)
            {
                return Err(invalid(
                    "equivalence after member is duplicate, absent or irrelevant",
                ));
            }
        }
    }
    Ok(())
}
fn interaction_dependents(
    request: WorkPackageCandidateContentV2<'_>,
    coverage: &WorkPackageCandidateCoverageV1,
    id: &keelume_model::SemanticInteractionId,
) -> Vec<Value> {
    let contract = request
        .candidate
        .behavior_contract
        .as_ref()
        .expect("compiled live contract");
    let keelume_model::WorkPackageBehaviorInteractionsV1::Applicable { interactions, .. } =
        &contract.interactions
    else {
        return Vec::new();
    };
    let Some(initial) = interactions.iter().find(|row| &row.id == id) else {
        return Vec::new();
    };
    let mut partitions = initial
        .participant_partition_ids
        .iter()
        .cloned()
        .collect::<BTreeSet<_>>();
    let mut verification = initial
        .verification_ids
        .iter()
        .cloned()
        .collect::<BTreeSet<_>>();
    let mut scenario = initial
        .scenario_ids
        .iter()
        .cloned()
        .collect::<BTreeSet<_>>();
    let mut affected_interactions = BTreeSet::from([id.clone()]);
    loop {
        let before = (
            partitions.len(),
            verification.len(),
            scenario.len(),
            affected_interactions.len(),
        );
        for row in interactions {
            if row
                .participant_partition_ids
                .iter()
                .any(|id| partitions.contains(id))
                || row
                    .verification_ids
                    .iter()
                    .any(|id| verification.contains(id))
            {
                affected_interactions.insert(row.id.clone());
                partitions.extend(row.participant_partition_ids.iter().cloned());
                verification.extend(row.verification_ids.iter().cloned());
                scenario.extend(row.scenario_ids.iter().cloned());
            }
        }
        if before
            == (
                partitions.len(),
                verification.len(),
                scenario.len(),
                affected_interactions.len(),
            )
        {
            break;
        }
    }
    let mut decisions = BTreeSet::new();
    if let keelume_model::WorkPackageBehaviorDecisionsV1::Applicable { decisions: rows } =
        &contract.decisions
    {
        for row in rows {
            for partition in &row.partitions {
                if partitions.contains(&partition.id) {
                    decisions.insert(row.id.clone());
                    scenario.extend(partition.scenario_ids.iter().cloned());
                }
            }
        }
    }
    let acceptance = request
        .candidate
        .verifications
        .iter()
        .filter(|row| verification.contains(&row.id))
        .flat_map(|row| row.acceptance_ids.iter().cloned())
        .collect::<BTreeSet<_>>();
    let mut keys = Vec::new();
    for row in &coverage.formal_obligations {
        use super::WorkPackageSpecReviewObligationKeyV1 as Key;
        let dependent = match &row.key {
            Key::ReviewVerification { verification_id } => verification.contains(verification_id),
            Key::ReviewAcceptance { acceptance_id } => acceptance.contains(acceptance_id),
            Key::ReviewMilestoneBinding { definition_id } => {
                request.milestone_bindings.iter().any(|binding| {
                    &binding.definition_id == definition_id
                        && binding
                            .verification_ids
                            .iter()
                            .any(|id| verification.contains(id))
                })
            }
            _ => false,
        };
        if dependent {
            keys.push(formal(json!(row.key)))
        }
    }
    for row in &coverage.behavior_obligations {
        let dependent = match row.key["kind"].as_str() {
            Some("interaction") => affected_interactions
                .iter()
                .any(|id| json!(id) == row.key["id"]),
            Some("partition") => partitions.iter().any(|id| json!(id) == row.key["id"]),
            Some("decision") => decisions.iter().any(|id| json!(id) == row.key["id"]),
            Some("scenario") => scenario.iter().any(|id| json!(id) == row.key["id"]),
            Some("plan_source") => contract
                .sources
                .iter()
                .filter(|mapping| json!(mapping.source_id) == row.key["id"])
                .any(|mapping| match &mapping.applicability {
                    keelume_model::WorkPackageSourceApplicabilityV1::Applicable {
                        scenario_ids,
                    } => scenario_ids.iter().any(|id| scenario.contains(id)),
                    keelume_model::WorkPackageSourceApplicabilityV1::NotApplicable {
                        justification,
                    } => justification
                        .witness_scenario_ids
                        .iter()
                        .any(|id| scenario.contains(id)),
                }),
            _ => false,
        };
        if dependent {
            keys.push(behavior(row.key.clone()))
        }
    }
    keys
}
/// A still-open Finding aimed at an interaction has no machine-provable
/// locality. Project its actual dependency closure, without invalidating every
/// obligation in the reviewer's slot or interpreting free-text summaries.
pub(super) fn interaction_finding_dependents_facts(
    request: WorkPackageCandidateContentV2<'_>,
    coverage: &WorkPackageCandidateCoverageV1,
    key: &Value,
) -> Vec<Value> {
    if key["kind"] != "behavior" || key["key"]["kind"] != "interaction" {
        return Vec::new();
    }
    let Some(contract) = &request.candidate.behavior_contract else {
        return Vec::new();
    };
    let keelume_model::WorkPackageBehaviorInteractionsV1::Applicable { interactions, .. } =
        &contract.interactions
    else {
        return Vec::new();
    };
    interactions
        .iter()
        .find(|interaction| json!(interaction.id) == key["key"]["id"])
        .map(|interaction| interaction_dependents(request, coverage, &interaction.id))
        .unwrap_or_default()
}
fn interaction_impacts(
    old: WorkPackageCandidateContentV2<'_>,
    old_coverage: &WorkPackageCandidateCoverageV1,
    request: WorkPackageCandidateContentV2<'_>,
    coverage: &WorkPackageCandidateCoverageV1,
    pair: &mut WorkPackageFactsPairEq,
) -> Result<Vec<WorkPackageInteractionImpactV1>, Error> {
    let mut ids = BTreeSet::new();
    ids.extend(
        old_coverage
            .interactions
            .iter()
            .map(|row| row.interaction_id.clone()),
    );
    ids.extend(
        coverage
            .interactions
            .iter()
            .map(|row| row.interaction_id.clone()),
    );
    let mut result = Vec::new();
    for id in ids {
        let before = old_coverage
            .interactions
            .iter()
            .find(|row| row.interaction_id == id);
        let after = coverage
            .interactions
            .iter()
            .find(|row| row.interaction_id == id);
        let (guarantee_equal, full_basis_equal) = match before.zip(after) {
            Some((before, after)) => (
                pair.same_basis(&before.guarantee, &after.guarantee)?,
                pair.same_basis(&before.full_basis, &after.full_basis)?,
            ),
            None => (false, false),
        };
        if guarantee_equal && full_basis_equal {
            continue;
        }
        let mut dependents = interaction_dependents(old, old_coverage, &id);
        dependents.extend(interaction_dependents(request, coverage, &id));
        dependents.sort_by_cached_key(|key| serde_json::to_string(key).expect("finite key"));
        dependents.dedup();
        let before = before.cloned();
        let after = after.cloned();
        let impact_root = digest(
            &json!({"algorithm":"keelume.work_package.interaction-impact.v2","interaction_id":id,
            "before":before.as_ref().map(super::live_policy::interaction_value),
            "after":after.as_ref().map(super::live_policy::interaction_value),
            "dependent_keys":dependents,"guarantee_equal":guarantee_equal}),
        )?;
        result.push(WorkPackageInteractionImpactV1 {
            interaction_id: id,
            before,
            after,
            guarantee_equal,
            dependent_keys: dependents,
            impact_root,
        });
    }
    Ok(result)
}
fn same_obligation_inputs(
    old_sources: &[WorkPackageCommitmentSourceV1],
    new_sources: &[WorkPackageCommitmentSourceV1],
    key: &Value,
    pair: &mut WorkPackageFactsPairEq,
) -> Result<bool, Error> {
    let left = old_sources
        .iter()
        .find(|row| row.key["kind"] == "work_package_obligation" && row.key["obligation"] == *key);
    let right = new_sources
        .iter()
        .find(|row| row.key["kind"] == "work_package_obligation" && row.key["obligation"] == *key);
    match (left, right) {
        (Some(left), Some(right)) => pair.same_basis(&left.content, &right.content),
        _ => Ok(false),
    }
}

pub(super) fn source_rows_value(
    rows: &[WorkPackageCommitmentSourceV1],
    plan: Option<&WorkPackagePlanSourcesV4>,
) -> Value {
    let work_package_sources = rows.iter().filter(|row| row.key["kind"] != "plan").map(|row| {
        let content = match &row.content {
            WorkPackageBehaviorBasisV1::Fact { projection: super::live_basis::WorkPackageFactProjectionV1::Obligation(key), .. } =>
                json!({"behavior_key":key}),
            WorkPackageBehaviorBasisV1::Literal(value) => json!({"literal":value.as_ref()}),
            _ => unreachable!("WorkPackage-owned sources contain only literals and behavior obligations"),
        };
        json!({"id":row.id,"key":row.key,"content":content,"relevant":row.relevant,"review_keys":row.review_keys})
    }).collect::<Vec<_>>();
    json!({"plan_sources":plan.map(WorkPackagePlanSourcesV4::source_descriptor), "work_package_sources":work_package_sources})
}

// Approved baseline and previous Frozen retain their exact endpoint selectors.
// The owner table closes over those original Plan versions, never current substitutes.
pub(super) fn source_set_value(rows: &[WorkPackageCommitmentSourceV1]) -> Value {
    let facts = rows.iter().find_map(|row| row.content.facts());
    json!({"facts":facts.map(|facts| facts.current_value()),
        "rows":source_rows_value(rows, facts.map(|facts| &facts.plan_sources))})
}

pub(super) fn current_source_set(
    value: &Value,
    table: &WorkPackagePlanFactsTableV4,
) -> Result<Vec<WorkPackageCommitmentSourceV1>, Error> {
    let row = super::live_codec::object(value, &["facts", "rows"])?;
    if row["facts"].is_null() {
        if row["rows"] != json!({"plan_sources":null,"work_package_sources":[]}) {
            return Err(invalid("nonempty source set lacks its behavior facts"));
        }
        return Ok(Vec::new());
    }
    current_sources(
        &row["rows"],
        WorkPackageBehaviorFactsV1::from_value(&row["facts"], table)?,
    )
}

pub(super) fn current_sources(
    value: &Value,
    facts: Arc<WorkPackageBehaviorFactsV1>,
) -> Result<Vec<WorkPackageCommitmentSourceV1>, Error> {
    use super::live_codec::digest as declared_digest;
    use super::live_codec::{array, object};
    let encoded = object(value, &["plan_sources", "work_package_sources"])?;
    let descriptor = object(
        &encoded["plan_sources"],
        &[
            "facts_ref",
            "work_package_id",
            "rules_version",
            "derived_root",
        ],
    )?;
    if super::live_codec::number(&descriptor["rules_version"])? != 3 {
        return Err(invalid("unsupported Plan source derivation rules"));
    }
    if declared_digest(&descriptor["facts_ref"])? != *facts.plan_sources.plan().root()
        || descriptor["work_package_id"] != json!(facts.candidate.work_package_id)
    {
        return Err(invalid(
            "Plan source descriptor crosses its behavior endpoint",
        ));
    }
    declared_digest(&descriptor["derived_root"])?;
    // Every endpoint is compared even if another endpoint already computed
    // this exact group's complete result within the same acquisition.
    if encoded["plan_sources"] != facts.plan_sources.source_descriptor() {
        return Err(invalid("Plan commitment derived result differs"));
    }
    let mut rows = array(&encoded["work_package_sources"])?
        .iter()
        .map(|value| {
            let row = object(value, &["id", "key", "content", "relevant", "review_keys"])?;
            let key = &row["key"];
            match key.get("kind").and_then(Value::as_str) {
                Some("work_package_obligation") => {
                    object(key, &["kind", "obligation"])?;
                    super::live_review_wire::key(&key["obligation"])?;
                }
                Some("work_package_markdown") => {
                    object(key, &["kind"])?;
                }
                _ => return Err(invalid("unknown current WorkPackage commitment source kind")),
            }
            let content = if row["content"].get("behavior_key").is_some() {
                let encoded = object(&row["content"], &["behavior_key"])?;
                if key["kind"] != "work_package_obligation"
                    || key["obligation"] != json!({"kind":"behavior","key":encoded["behavior_key"]})
                {
                    return Err(invalid(
                        "behavior source selector differs from its source key",
                    ));
                }
                WorkPackageBehaviorBasisV1::obligation(
                    Arc::clone(&facts),
                    encoded["behavior_key"].clone(),
                )?
            } else {
                let encoded = object(&row["content"], &["literal"])?;
                if key["kind"] == "work_package_obligation" && key["obligation"]["kind"] == "behavior" {
                    return Err(invalid(
                        "behavior source cannot store a second expanded basis",
                    ));
                }
                encoded["literal"].clone().into()
            };
            let result = WorkPackageCommitmentSourceV1 {
                id: declared_digest(&row["id"])?,
                key: key.clone(),
                content,
                relevant: row["relevant"]
                    .as_bool()
                    .ok_or_else(|| invalid("current source relevance is absent"))?,
                review_keys: array(&row["review_keys"])?
                    .iter()
                    .map(super::live_review_wire::key)
                    .collect::<Result<Vec<_>, _>>()?,
            };
            if digest(
                &json!({"algorithm":"keelume.work_package.commitment-source-id.v1","key":result.key}),
            )? != result.id
            {
                return Err(invalid("current commitment source ID differs"));
            }
            Ok(result)
        })
        .collect::<Result<Vec<_>, Error>>()?;
    if !rows.windows(2).all(|pair| pair[0].id < pair[1].id) {
        return Err(invalid(
            "current commitment sources are duplicated or unordered",
        ));
    }
    rows.extend(facts.plan_sources.commitment_sources()?);
    rows.sort_by(|left, right| left.id.cmp(&right.id));
    if !rows.windows(2).all(|pair| pair[0].id < pair[1].id) {
        return Err(invalid(
            "current commitment sources are duplicated or unordered",
        ));
    }
    Ok(rows)
}

pub(super) fn same_evolution_originals(
    left: Option<&WorkPackageEvolutionV1>,
    right: Option<&WorkPackageEvolutionV1>,
) -> Result<bool, Error> {
    let (left, right) = match (left, right) {
        (None, None) => return Ok(true),
        (Some(left), Some(right)) => (left, right),
        _ => return Ok(false),
    };
    if left.previous_frozen != right.previous_frozen
        || left.lineage != right.lineage
        || left.lineage_root != right.lineage_root
        || left.carried != right.carried
        || left.commitment_delta.changed_before != right.commitment_delta.changed_before
        || left.commitment_delta.changed_after != right.commitment_delta.changed_after
        || left.commitment_delta.root != right.commitment_delta.root
        || left.interactions.len() != right.interactions.len()
    {
        return Ok(false);
    }
    let mut pair = WorkPackageFactsPairEq::default();
    if !pair.same_rows(
        &left.commitment_delta.before_sources,
        &right.commitment_delta.before_sources,
    )? || !pair.same_rows(
        &left.commitment_delta.after_sources,
        &right.commitment_delta.after_sources,
    )? {
        return Ok(false);
    }
    for (a, b) in left.interactions.iter().zip(&right.interactions) {
        if a.interaction_id != b.interaction_id
            || a.guarantee_equal != b.guarantee_equal
            || a.dependent_keys != b.dependent_keys
            || a.impact_root != b.impact_root
        {
            return Ok(false);
        }
        for (a, b) in [
            (a.before.as_ref(), b.before.as_ref()),
            (a.after.as_ref(), b.after.as_ref()),
        ] {
            match (a, b) {
                (None, None) => {}
                (Some(a), Some(b)) => {
                    if a.interaction_id != b.interaction_id
                        || a.guarantee_root != b.guarantee_root
                        || a.full_basis_root != b.full_basis_root
                        || !pair.same_basis(&a.guarantee, &b.guarantee)?
                        || !pair.same_basis(&a.full_basis, &b.full_basis)?
                    {
                        return Ok(false);
                    }
                }
                _ => return Ok(false),
            }
        }
    }
    Ok(true)
}

pub(super) fn evolution_value(row: &WorkPackageEvolutionV1) -> Value {
    let previous_facts = row
        .interactions
        .iter()
        .filter_map(|impact| impact.before.as_ref())
        .find_map(|before| before.guarantee.facts());
    let interactions = row
        .interactions
        .iter()
        .map(|impact| {
            json!({
                "interaction_id":impact.interaction_id,
                "before":impact.before.as_ref().map(super::live_policy::interaction_value),
                "after":impact.after.as_ref().map(super::live_policy::interaction_value),
                "guarantee_equal":impact.guarantee_equal,"dependent_keys":impact.dependent_keys,
                "impact_root":impact.impact_root
            })
        })
        .collect::<Vec<_>>();
    json!({"previous_frozen":row.previous_frozen,"lineage":row.lineage,"lineage_root":row.lineage_root,
        "commitment_delta":{
            "before_sources":source_set_value(&row.commitment_delta.before_sources),
            "changed_before":row.commitment_delta.changed_before,
            "changed_after":row.commitment_delta.changed_after,"root":row.commitment_delta.root},
        "previous_interaction_facts":previous_facts.map(|facts| facts.current_value()),
        "interactions":interactions,"carried":row.carried})
}

pub(super) fn current_evolution(
    value: &Value,
    table: &WorkPackagePlanFactsTableV4,
    generation: &keelume_model::GenerationId,
    project: &keelume_model::ProjectId,
    work_package: &keelume_model::WorkPackageId,
    before_sequence: u64,
    facts: Arc<WorkPackageBehaviorFactsV1>,
    sources: &[WorkPackageCommitmentSourceV1],
) -> Result<WorkPackageEvolutionV1, Error> {
    use super::live_codec::digest as declared_digest;
    use super::live_codec::{array, object, string};
    let row = object(
        value,
        &[
            "previous_frozen",
            "lineage",
            "lineage_root",
            "commitment_delta",
            "previous_interaction_facts",
            "interactions",
            "carried",
        ],
    )?;
    let lineage = object(
        &row["lineage"],
        &[
            "algorithm",
            "generation_id",
            "project_id",
            "baseline_approved",
            "previous_frozen",
            "target_candidate_root",
            "cumulative_participant_basis_root",
            "source_selection",
            "target_selection",
            "before_sources_root",
            "previous_sources_root",
            "target_sources_root",
        ],
    )?;
    if string(&lineage["algorithm"])? != "keelume.work_package.evolution-lineage.v3"
        || string(&lineage["generation_id"])? != generation.as_str()
        || string(&lineage["project_id"])? != project.as_str()
    {
        return Err(invalid("current evolution lineage identity differs"));
    }
    for name in ["baseline_approved", "previous_frozen"] {
        if name == "baseline_approved" && lineage[name].is_null() {
            continue;
        }
        let endpoint = object(
            &lineage[name],
            &["reference", "candidate_root", "coordinate"],
        )?;
        let reference = super::live_review_wire::work_package_ref(&endpoint["reference"])?;
        let coordinate = super::live_codec::coordinate(&endpoint["coordinate"])?;
        declared_digest(&endpoint["candidate_root"])?;
        if &reference.work_package_id != work_package || coordinate.sequence > before_sequence {
            return Err(invalid(
                "current evolution endpoint crosses WorkPackage or event cut",
            ));
        }
    }
    for name in ["source_selection", "target_selection"] {
        let endpoint = object(&lineage[name], &["coordinate", "occurrence_root"])?;
        if super::live_codec::coordinate(&endpoint["coordinate"])?.sequence > before_sequence {
            return Err(invalid("current evolution selection is outside its cut"));
        }
        declared_digest(&endpoint["occurrence_root"])?;
    }
    for name in [
        "target_candidate_root",
        "cumulative_participant_basis_root",
        "before_sources_root",
        "previous_sources_root",
        "target_sources_root",
    ] {
        declared_digest(&lineage[name])?;
    }
    let lineage_root = declared_digest(&row["lineage_root"])?;
    if digest(&row["lineage"])? != lineage_root {
        return Err(invalid("current evolution lineage root differs"));
    }
    let raw_delta = object(
        &row["commitment_delta"],
        &["before_sources", "changed_before", "changed_after", "root"],
    )?;
    let before = current_source_set(&raw_delta["before_sources"], table)?;
    let after = sources.to_vec();
    // The anchored current root binds both complete inputs and the result
    // already admitted at this candidate's original cut. Do not replay that
    // historical comparison or rehash its expanded source preimages on read.
    let changed = |value: &Value, sources: &[WorkPackageCommitmentSourceV1]| {
        let ids = array(value)?
            .iter()
            .map(declared_digest)
            .collect::<Result<Vec<_>, Error>>()?;
        if !ids.windows(2).all(|pair| pair[0] < pair[1])
            || ids.iter().any(|id| {
                !sources
                    .iter()
                    .any(|source| &source.id == id && source.relevant)
            })
        {
            return Err(invalid(
                "current delta references duplicate, unordered or absent source members",
            ));
        }
        Ok(ids)
    };
    let commitment_delta = WorkPackageCommitmentDeltaV1 {
        changed_before: changed(&raw_delta["changed_before"], &before)?,
        changed_after: changed(&raw_delta["changed_after"], &after)?,
        before_sources: before,
        after_sources: after,
        root: declared_digest(&raw_delta["root"])?,
    };
    let previous_facts = if row["previous_interaction_facts"].is_null() {
        None
    } else {
        Some(WorkPackageBehaviorFactsV1::from_value(
            &row["previous_interaction_facts"],
            table,
        )?)
    };
    let interactions = array(&row["interactions"])?
        .iter()
        .map(|value| {
            let row = object(
                value,
                &[
                    "interaction_id",
                    "before",
                    "after",
                    "guarantee_equal",
                    "dependent_keys",
                    "impact_root",
                ],
            )?;
            let interaction_id =
                keelume_model::SemanticInteractionId::new(string(&row["interaction_id"])?)
                    .map_err(|_| invalid("invalid current interaction identity"))?;
            let before = if row["before"].is_null() {
                None
            } else {
                let previous = previous_facts
                    .as_ref()
                    .ok_or_else(|| invalid("previous interaction lacks its own Frozen facts"))?;
                Some(super::live_policy::current_interaction(
                    &row["before"],
                    Arc::clone(previous),
                )?)
            };
            let after = if row["after"].is_null() {
                None
            } else {
                Some(super::live_policy::current_interaction(
                    &row["after"],
                    Arc::clone(&facts),
                )?)
            };
            if before
                .as_ref()
                .is_some_and(|value| value.interaction_id != interaction_id)
                || after
                    .as_ref()
                    .is_some_and(|value| value.interaction_id != interaction_id)
                || before.is_none() && after.is_none()
            {
                return Err(invalid("interaction impact endpoint identity differs"));
            }
            let guarantee_equal = row["guarantee_equal"]
                .as_bool()
                .ok_or_else(|| invalid("current interaction equality is absent"))?;
            let dependent_keys = array(&row["dependent_keys"])?
                .iter()
                .map(super::live_review_wire::key)
                .collect::<Result<Vec<_>, _>>()?;
            let impact_root = declared_digest(&row["impact_root"])?;
            Ok(WorkPackageInteractionImpactV1 {
                interaction_id,
                before,
                after,
                guarantee_equal,
                dependent_keys,
                impact_root,
            })
        })
        .collect::<Result<Vec<_>, Error>>()?;
    if previous_facts.is_some() != interactions.iter().any(|impact| impact.before.is_some()) {
        return Err(invalid("unused or missing previous interaction facts"));
    }
    if !interactions
        .windows(2)
        .all(|pair| pair[0].interaction_id < pair[1].interaction_id)
    {
        return Err(invalid(
            "current interaction impacts are duplicated or unordered",
        ));
    }
    let carried = array(&row["carried"])?
        .iter()
        .map(|value| {
            let row = object(
                value,
                &[
                    "obligation_key",
                    "obligation_root",
                    "slot",
                    "reviewer_reference",
                    "source_candidate_ref",
                    "source_candidate_root",
                    "source_packet_root",
                    "source_result_root",
                    "source_coordinate",
                    "mode",
                    "required_interaction_judgments",
                ],
            )?;
            let source_candidate_ref =
                super::live_review_wire::work_package_ref(&row["source_candidate_ref"])?;
            let source_coordinate = super::live_codec::coordinate(&row["source_coordinate"])?;
            let judgments = array(&row["required_interaction_judgments"])?
                .iter()
                .map(declared_digest)
                .collect::<Result<Vec<_>, _>>()?;
            if string(&row["mode"])? != "carried"
                || &source_candidate_ref.work_package_id != work_package
                || source_coordinate.sequence > before_sequence
                || judgments.iter().collect::<BTreeSet<_>>().len() != judgments.len()
                || judgments.iter().any(|root| {
                    !interactions
                        .iter()
                        .any(|impact| &impact.impact_root == root)
                })
            {
                return Err(invalid(
                    "current carry source, cut or interaction judgments differ",
                ));
            }
            Ok(WorkPackageLiveSatisfactionV1 {
                obligation_key: super::live_review_wire::key(&row["obligation_key"])?,
                obligation_root: declared_digest(&row["obligation_root"])?,
                slot: super::live_review_wire::slot(&row["slot"])?,
                reviewer_reference: super::live_codec::reference(&row["reviewer_reference"])?,
                source_candidate_ref,
                source_candidate_root: declared_digest(&row["source_candidate_root"])?,
                source_packet_root: declared_digest(&row["source_packet_root"])?,
                source_result_root: declared_digest(&row["source_result_root"])?,
                source: WorkPackageSatisfactionSourceV2::Current { source_coordinate },
                mode: super::WorkPackageSpecSatisfactionModeV1::Carried,
                required_interaction_judgments: judgments,
            })
        })
        .collect::<Result<Vec<_>, Error>>()?;
    let previous_frozen = super::live_review_wire::work_package_ref(&row["previous_frozen"])?;
    if json!(previous_frozen) != lineage["previous_frozen"]["reference"] {
        return Err(invalid("current Frozen evolution predecessor differs"));
    }
    Ok(WorkPackageEvolutionV1 {
        previous_frozen,
        lineage: row["lineage"].clone(),
        lineage_root,
        commitment_delta,
        interactions,
        carried,
    })
}

/// Shared evolution policy over checked endpoint facts. The caller owns the
/// lineage representation and must establish actual baseline/predecessor
/// identity before entering this function; no replay or request is synthesized.
pub(super) fn build_facts(
    generation: &keelume_model::GenerationId,
    old: WorkPackageCandidateContentV2<'_>,
    old_coverage: &WorkPackageCandidateCoverageV1,
    request: WorkPackageCandidateContentV2<'_>,
    before: Vec<WorkPackageCommitmentSourceV1>,
    old_sources: Vec<WorkPackageCommitmentSourceV1>,
    after: Vec<WorkPackageCommitmentSourceV1>,
    lineage: Value,
    participants: &crate::identity::DeclaredParticipantBasisV1,
    coverage: &mut WorkPackageCandidateCoverageV1,
    prior_satisfactions: Vec<WorkPackageLiveSatisfactionV1>,
) -> Result<WorkPackageEvolutionV1, Error> {
    let declared = request
        .evolution
        .ok_or_else(|| invalid("evolution facts lack the actual declaration"))?;
    let lineage_root = {
        #[cfg(test)]
        let _work = super::live_policy::WorkPackageRootWorkScope::enter(
            super::live_policy::WorkPackageRootWorkKind::Lineage,
        );
        digest(&lineage)?
    };
    let delta = delta(before, after.clone(), &lineage_root)?;
    validate_equivalences(declared, &delta)?;
    // Independent from delta's Approved pair: all carry policy compares the
    // actual previous Frozen endpoint with this target endpoint.
    let mut frozen_pair = WorkPackageFactsPairEq::default();
    let interactions = interaction_impacts(old, old_coverage, request, coverage, &mut frozen_pair)?;
    let old_groups = old
        .evolution
        .map(|row| row.equivalences.as_slice())
        .unwrap_or_default();
    let mut correspondence_affected = Vec::new();
    // Changed relevant Plan input is never treated as equal merely because an
    // obligation's old component root omitted that dependency.
    for (rows, other, from_before) in [
        (old_sources.as_slice(), after.as_slice(), true),
        (after.as_slice(), old_sources.as_slice(), false),
    ] {
        for source in rows
            .iter()
            .filter(|source| source.key["kind"] == "plan" && source.relevant)
        {
            let mut equal = false;
            for row in other
                .iter()
                .filter(|row| row.id == source.id && row.relevant == source.relevant)
            {
                equal = if from_before {
                    frozen_pair.same_basis(&source.content, &row.content)?
                } else {
                    frozen_pair.same_basis(&row.content, &source.content)?
                };
                if equal {
                    break;
                }
            }
            if !equal {
                correspondence_affected.extend(source.review_keys.clone());
            }
        }
    }
    for group in old_groups.iter().chain(&declared.equivalences) {
        if old_groups.contains(group) && declared.equivalences.contains(group) {
            continue;
        }
        for source in delta
            .before_sources
            .iter()
            .chain(&delta.after_sources)
            .chain(&old_sources)
        {
            if group.before_sources.contains(&source.id) || group.after_sources.contains(&source.id)
            {
                correspondence_affected.extend(source.review_keys.clone())
            }
        }
    }
    let mut carried = Vec::new();
    for obligation in assignments(coverage) {
        if correspondence_affected.contains(&obligation.key)
            || !same_obligation_inputs(&old_sources, &after, &obligation.key, &mut frozen_pair)?
        {
            continue;
        }
        for slot in &coverage.required_slots {
            if !obligation.required_slots.contains(slot) {
                continue;
            }
            let Some(mut source) = prior_satisfactions
                .iter()
                .find(|row| {
                    row.obligation_key == obligation.key
                        && row.obligation_root == obligation.obligation_root
                        && row.slot == *slot
                })
                .cloned()
            else {
                continue;
            };
            if crate::identity::declared_reference_is_excluded(
                generation,
                &source.reviewer_reference,
                &[participants],
                &[],
            )
            .map_err(|detail| Error::live(Code::ReviewerIsPreparer, detail))?
            {
                continue;
            }
            if carried.iter().any(|row: &WorkPackageLiveSatisfactionV1| {
                row.slot != *slot && row.reviewer_reference == source.reviewer_reference
            }) {
                continue;
            }
            let affected = interactions
                .iter()
                .filter(|impact| impact.dependent_keys.contains(&obligation.key))
                .collect::<Vec<_>>();
            if affected.iter().any(|impact| !impact.guarantee_equal) {
                continue;
            }
            source.mode = super::WorkPackageSpecSatisfactionModeV1::Carried;
            source.required_interaction_judgments = affected
                .iter()
                .map(|impact| impact.impact_root.clone())
                .collect();
            carried.push(source);
        }
    }
    let mut affected_keys = correspondence_affected;
    for source in delta
        .before_sources
        .iter()
        .filter(|source| delta.changed_before.contains(&source.id))
        .chain(
            delta
                .after_sources
                .iter()
                .filter(|source| delta.changed_after.contains(&source.id)),
        )
    {
        affected_keys.extend(source.review_keys.clone());
    }
    let delta_slots = coverage
        .required_slots
        .iter()
        .copied()
        .filter(|slot| {
            affected_keys
                .iter()
                .any(|key| assigned(coverage, key, *slot) || assigned(old_coverage, key, *slot))
        })
        .collect::<Vec<_>>();
    let additional = if delta_slots.is_empty() {
        None
    } else {
        Some(super::live_policy::obligation(
            json!({"kind":"commitment_delta"}),
            WorkPackageBehaviorBasisV1::CommitmentDelta {
                lineage_root: lineage_root.clone(),
                delta: Arc::new(delta.clone()),
                correspondence: Arc::new(declared.clone()),
            },
            &delta_slots,
        )?)
    };
    coverage.coverage_root = digest(
        &json!({"algorithm":"keelume.work_package.evolved-coverage.v2",
        "base_coverage_root":coverage.coverage_root,"lineage_root":lineage_root,"delta_root":delta.root,
        "additional":additional.as_ref().map(|row| json!({
            "key":row.key,"required_slots":row.required_slots,"obligation_root":row.obligation_root
        }))}),
    )?;
    if let Some(additional) = additional {
        coverage.behavior_obligations.push(additional);
    }
    Ok(WorkPackageEvolutionV1 {
        previous_frozen: old.reference(),
        lineage,
        lineage_root,
        commitment_delta: delta,
        interactions,
        carried,
    })
}

#[cfg(test)]
pub(super) fn assert_test_source_pair_matches_complete_originals(
    before: &[WorkPackageCommitmentSourceV1],
    after: &[WorkPackageCommitmentSourceV1],
) {
    // Complete old values are the oracle. No equality/root cache participates
    // in the expected predicate, and these values confer no lifecycle authority.
    let left = legacy_expanded_sources(before).unwrap();
    let right = legacy_expanded_sources(after).unwrap();
    let changed = |a: &Value, b: &Value| {
        a.as_array()
            .unwrap()
            .iter()
            .filter(|row| row["relevant"] == true)
            .filter(|row| {
                !b.as_array().unwrap().iter().any(|other| {
                    row["id"] == other["id"]
                        && row["key"] == other["key"]
                        && row["relevant"] == other["relevant"]
                        && row["content"] == other["content"]
                })
            })
            .map(|row| row["id"].clone())
            .collect::<Vec<_>>()
    };
    let actual = delta(
        before.to_vec(),
        after.to_vec(),
        &digest(&json!("pure-pair")).unwrap(),
    )
    .unwrap();
    assert_eq!(json!(actual.changed_before), json!(changed(&left, &right)));
    assert_eq!(json!(actual.changed_after), json!(changed(&right, &left)));
    let mut pair = WorkPackageFactsPairEq::default();
    assert_eq!(pair.same_rows(before, after).unwrap(), left == right);
    assert_eq!(pair.same_rows(after, before).unwrap(), right == left);
    for row in left
        .as_array()
        .unwrap()
        .iter()
        .chain(right.as_array().unwrap())
        .filter(|row| row["key"]["kind"] == "work_package_obligation")
    {
        let key = &row["key"]["obligation"];
        let original = |rows: &Value| {
            rows.as_array()
                .unwrap()
                .iter()
                .find(|row| {
                    row["key"]["kind"] == "work_package_obligation"
                        && &row["key"]["obligation"] == key
                })
                .map(|row| row["content"].clone())
        };
        let expected = match (original(&left), original(&right)) {
            (Some(a), Some(b)) => a == b,
            _ => false,
        };
        assert_eq!(
            same_obligation_inputs(before, after, key, &mut pair).unwrap(),
            expected,
            "{key}"
        );
        assert_eq!(
            same_obligation_inputs(after, before, key, &mut pair).unwrap(),
            expected,
            "reverse {key}"
        );
    }
}

#[test]
fn pure_commitment_delta_uses_complete_relevant_values_and_exact_correspondence_members() {
    // Plain source/declaration values only: this test acquires no Approved
    // context, replay, review result, maintenance permit or approval authority.
    let key = json!({"kind":"work_package_markdown"});
    let id = digest(&key).unwrap();
    let before = WorkPackageCommitmentSourceV1 {
        id: id.clone(),
        key: key.clone(),
        content: json!("old").into(),
        relevant: false,
        review_keys: vec![],
    };
    let mut after = before.clone();
    after.relevant = true;
    after.content = json!("new").into();
    let change = delta(
        vec![before.clone()],
        vec![after.clone()],
        &digest(&json!("lineage")).unwrap(),
    )
    .unwrap();
    assert!(
        change.changed_before.is_empty(),
        "irrelevant old input is not a removed commitment"
    );
    assert_eq!(change.changed_after, vec![id.clone()]);
    let mut relevant = before.clone();
    relevant.relevant = true;
    let changed = delta(
        vec![relevant.clone()],
        vec![after.clone()],
        &digest(&json!("lineage")).unwrap(),
    )
    .unwrap();
    assert_eq!(changed.changed_before, vec![id.clone()]);
    let mut review_keys_only = relevant.clone();
    review_keys_only.review_keys = vec![json!({"kind":"formal","key":{"kind":"review_outcome"}})];
    let keys_delta = delta(
        vec![relevant.clone()],
        vec![review_keys_only.clone()],
        &digest(&json!("lineage")).unwrap(),
    )
    .unwrap();
    assert!(
        keys_delta.changed_before.is_empty() && keys_delta.changed_after.is_empty(),
        "review_keys alone is not the delta content predicate"
    );
    assert!(
        !WorkPackageFactsPairEq::default()
            .same_rows(&[relevant.clone()], &[review_keys_only.clone()])
            .unwrap(),
        "maintenance's complete row equality does retain review_keys"
    );
    assert_test_source_pair_matches_complete_originals(&[relevant.clone()], &[review_keys_only]);
    let opaque: WorkPackageBehaviorBasisV1 = json!({"$ref":"/common/plan_facts/0"}).into();
    let different: WorkPackageBehaviorBasisV1 = json!({"$ref":"/common/plan_facts/1"}).into();
    let mut pair = WorkPackageFactsPairEq::default();
    assert!(pair.same_basis(&opaque, &opaque.clone()).unwrap());
    assert!(
        !pair.same_basis(&opaque, &different).unwrap(),
        "literal $ref is original content"
    );
    assert_eq!(
        changed.changed_after,
        vec![id.clone()],
        "equal source identity does not prove equal complete values"
    );
    let reference = keelume_model::WorkPackageSpecRef {
        work_package_id: keelume_model::WorkPackageId::new("T").unwrap(),
        revision: keelume_model::Revision::new(3).unwrap(),
    };
    let declaration = WorkPackageEvolutionRequestV1 {
        baseline_approved: Some(reference),
        equivalences: vec![WorkPackageCommitmentEquivalenceV1 {
            before_sources: vec![id.clone()],
            after_sources: vec![id.clone()],
            reason: keelume_model::ValidatedText::new(
                "Candidate declaration, not a proof of semantic equivalence",
            )
            .unwrap(),
        }],
    };
    assert!(validate_equivalences(&declaration, &changed).is_ok());
    assert!(
        validate_equivalences(&declaration, &change).is_err(),
        "irrelevant before members are refused"
    );
    for kind in ["duplicate", "unknown", "empty", "no_baseline"] {
        let mut wrong = declaration.clone();
        match kind {
            "duplicate" => wrong.equivalences.push(wrong.equivalences[0].clone()),
            "unknown" => {
                wrong.equivalences[0].after_sources = vec![digest(&json!("unknown")).unwrap()]
            }
            "empty" => wrong.equivalences[0].before_sources.clear(),
            _ => wrong.baseline_approved = None,
        }
        assert!(validate_equivalences(&wrong, &changed).is_err(), "{kind}");
    }
    let work_package = keelume_model::WorkPackageId::new("T").unwrap();
    let source = |key: Value, content: Value| crate::planning::coverage::PlanCommitmentSourceV1 {
        id: digest(&key).unwrap(),
        root: digest(&content).unwrap(),
        key,
        content,
    };
    assert!(!plan_relevant(
        &source(
            json!({"kind":"responsibility_source","source_ref":{"kind":"goal"}}),
            json!({"scope":["OTHER"]})
        ),
        &work_package,
        false
    ));
    assert!(
        plan_relevant(
            &source(
                json!({"kind":"responsibility_source","source_ref":{"kind":"dependency","upstream_work_package_id":"T","downstream_work_package_id":"OTHER"}}),
                json!({"scope":["OTHER"]})
            ),
            &work_package,
            false
        ),
        "dependency role is relevant even outside the source's owner scope"
    );
    assert!(
        plan_relevant(
            &source(
                json!({"kind":"future_unknown_source"}),
                json!({"scope":["OTHER"]})
            ),
            &work_package,
            false
        ),
        "unknown source kinds are not silently unrelated maintenance input"
    );
}
