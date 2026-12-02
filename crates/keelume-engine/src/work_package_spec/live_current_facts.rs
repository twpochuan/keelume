//! Finite normalized WorkPackage-current projections and their exact Plan closure.
use super::WorkPackageSpecErrorV1 as Error;
use super::live::*;
use super::live_plan_facts::{WorkPackagePlanFactsTableV4, WorkPackagePlanFactsV2};
use serde_json::{Value, json};
use std::sync::Arc;

pub(super) fn selection_summary_value(row: &WorkPackageCurrentSelectionV2) -> Value {
    json!({"kind":"work_package_selection_cut","coordinate":row.coordinate,
        "selected_plan":row.selected_plan,"previous_selected_plan":row.previous_selected_plan,
        "occurrence_root":row.occurrence_root,"previous_occurrence_root":row.previous_occurrence_root,
        "target_work_package_ids":row.target_work_package_ids,"selected_frontier":row.selected_frontier,
        "decisions":row.decisions.iter().map(|decision| json!({
            "work_package_id":decision.work_package_id,"qualified":decision.qualified,"status":decision.status,
            "approval_source":decision.proof.as_ref().map(|proof| json!({
                "approved_ref":proof.approved_ref,"coordinate":proof.coordinate,"plan_ref":proof.plan_ref,
                "candidate_root":proof.candidate_root,"participant_basis_root":proof.participant_basis_root,
                "selection_coordinate":proof.selection_coordinate,"selection_occurrence_root":proof.selection_occurrence_root,
                "facts_ref":proof.plan_basis.facts.root()})),
            "comparison":decision.comparison.as_ref().map(|comparison| {
                let compact=comparison.current_value();
                json!({"algorithm":compact["algorithm"],"status":compact["status"],"reason":compact["reason"],"root":compact["root"],
                    "before_facts_ref":compact["before"]["facts_ref"],"after_facts_ref":compact["after"]["facts_ref"]})
            })})).collect::<Vec<_>>()})
}

/// Historical conclusions are inspected without substituting current facts.
pub(super) fn historical_selection_summary(
    value: &Value,
    event: &keelume_model::event::StoredEvent,
    payload: &keelume_model::current::CurrentEventPayload,
) -> Result<Value, Error> {
    use super::live_codec::{array, bytes, coordinate, digest, object, string};
    use std::collections::BTreeSet;
    let invalid = || {
        Error::live(
            super::WorkPackageSpecErrorCodeV1::InvalidEvent,
            "historical WorkPackage selection summary is missing, malformed or inconsistent",
        )
    };
    let row = object(
        value,
        &[
            "kind",
            "coordinate",
            "selected_plan",
            "previous_selected_plan",
            "occurrence_root",
            "previous_occurrence_root",
            "target_work_package_ids",
            "selected_frontier",
            "decisions",
        ],
    )?;
    let at = coordinate(&row["coordinate"])?;
    let plan =
        |value: &Value| keelume_model::PlanRef::from_json_v1(&bytes(value)?).map_err(|_| invalid());
    let selected = plan(&row["selected_plan"])?;
    if row["kind"] != "work_package_selection_cut"
        || !at.matches_public_operation(&event.generation_id, payload)
        || at.operation_id != event.operation_id
        || at.sequence != event.sequence
    {
        return Err(invalid());
    }
    digest(&row["occurrence_root"])?;
    if row["previous_selected_plan"].is_null() != row["previous_occurrence_root"].is_null() {
        return Err(invalid());
    }
    if !row["previous_selected_plan"].is_null() {
        plan(&row["previous_selected_plan"])?;
        digest(&row["previous_occurrence_root"])?;
    }
    let work_package =
        |value: &Value| keelume_model::WorkPackageId::new(string(value)?).map_err(|_| invalid());
    let ids = |value: &Value| -> Result<BTreeSet<keelume_model::WorkPackageId>, Error> {
        let values = array(value)?;
        let result = values
            .iter()
            .map(work_package)
            .collect::<Result<BTreeSet<_>, _>>()?;
        if result.len() != values.len() {
            return Err(invalid());
        }
        Ok(result)
    };
    let targets = ids(&row["target_work_package_ids"])?;
    if !ids(&row["selected_frontier"])?.is_subset(&targets) {
        return Err(invalid());
    }
    let mut decisions = BTreeSet::new();
    let mut previous = None;
    for value in array(&row["decisions"])? {
        let decision = object(
            value,
            &[
                "work_package_id",
                "qualified",
                "status",
                "approval_source",
                "comparison",
            ],
        )?;
        let id = work_package(&decision["work_package_id"])?;
        if previous.as_ref().is_some_and(|old| old >= &id) {
            return Err(invalid());
        }
        previous = Some(id.clone());
        decisions.insert(id.clone());
        let qualified = decision["qualified"].as_bool().ok_or_else(invalid)?;
        let status = string(&decision["status"])?;
        let proof = if decision["approval_source"].is_null() {
            None
        } else {
            let proof = object(
                &decision["approval_source"],
                &[
                    "approved_ref",
                    "coordinate",
                    "plan_ref",
                    "candidate_root",
                    "participant_basis_root",
                    "selection_coordinate",
                    "selection_occurrence_root",
                    "facts_ref",
                ],
            )?;
            let reference = super::live_review_wire::work_package_ref(&proof["approved_ref"])?;
            let proof_at = coordinate(&proof["coordinate"])?;
            let selection_at = coordinate(&proof["selection_coordinate"])?;
            if reference.work_package_id != id
                || proof_at.sequence >= at.sequence
                || selection_at.sequence >= proof_at.sequence
            {
                return Err(invalid());
            }
            for key in [
                "candidate_root",
                "participant_basis_root",
                "selection_occurrence_root",
                "facts_ref",
            ] {
                digest(&proof[key])?;
            }
            Some((plan(&proof["plan_ref"])?, digest(&proof["facts_ref"])?))
        };
        let comparison = if decision["comparison"].is_null() {
            false
        } else {
            let comparison = object(
                &decision["comparison"],
                &[
                    "algorithm",
                    "status",
                    "reason",
                    "root",
                    "before_facts_ref",
                    "after_facts_ref",
                ],
            )?;
            if comparison["algorithm"] != "keelume.work_package.responsibility-comparison.v3"
                || comparison["status"] != status
                || string(&comparison["reason"])?.is_empty()
            {
                return Err(invalid());
            }
            digest(&comparison["root"])?;
            digest(&comparison["after_facts_ref"])?;
            let before = digest(&comparison["before_facts_ref"])?;
            if proof.as_ref().is_none_or(|(_, root)| root != &before) {
                return Err(invalid());
            }
            true
        };
        let valid = match status {
            "direct_approved" => {
                qualified
                    && !comparison
                    && targets.contains(&id)
                    && proof.as_ref().is_some_and(|(plan, _)| plan == &selected)
            }
            "unchanged" => qualified && comparison && proof.is_some() && targets.contains(&id),
            "changed" | "unknown" => !qualified && comparison && proof.is_some(),
            "no_qualified_predecessor" => !qualified && !comparison && proof.is_none(),
            _ => false,
        };
        if !valid {
            return Err(invalid());
        }
    }
    if !targets.is_subset(&decisions) {
        return Err(invalid());
    }
    Ok(value.clone())
}

pub(super) fn direct_approval_value(row: &WorkPackageDirectApprovalV2) -> Value {
    json!({"approved_ref":row.approved_ref,"artifact":row.artifact,"coordinate":row.coordinate,
        "candidate_root":row.candidate_root,"participant_basis_root":row.participant_basis_root,
        "plan_ref":row.plan_ref,"selection_coordinate":row.selection_coordinate,
        "selection_occurrence_root":row.selection_occurrence_root,"selection_event_digest":row.selection_event_digest,
        "request_fingerprint":row.request_fingerprint,"approval":row.approval,
        "plan_basis":row.plan_basis.current_value()})
}

pub(super) fn same_direct_approval_original(
    left: &WorkPackageDirectApprovalV2,
    right: &WorkPackageDirectApprovalV2,
) -> bool {
    left.approved_ref == right.approved_ref
        && left.artifact == right.artifact
        && left.coordinate == right.coordinate
        && left.candidate_root == right.candidate_root
        && left.participant_basis_root == right.participant_basis_root
        && left.plan_ref == right.plan_ref
        && left.selection_coordinate == right.selection_coordinate
        && left.selection_occurrence_root == right.selection_occurrence_root
        && left.selection_event_digest == right.selection_event_digest
        && left.request_fingerprint == right.request_fingerprint
        && left.approval == right.approval
        && left
            .plan_basis
            .same_complete_original_endpoint(&right.plan_basis)
}
pub(super) fn selection_value(row: &WorkPackageCurrentSelectionV2) -> Value {
    json!({"coordinate":row.coordinate,"occurrence_root":row.occurrence_root,"selected_plan":row.selected_plan,
        "previous_selected_plan":row.previous_selected_plan,"previous_occurrence_root":row.previous_occurrence_root,
        "target_work_package_ids":row.target_work_package_ids,"selected_frontier":row.selected_frontier,
        "decisions":row.decisions.iter().map(|decision| json!({"work_package_id":decision.work_package_id,
            "qualified":decision.qualified,"status":decision.status,
            "proof":decision.proof.as_ref().map(direct_approval_value),
            "comparison":decision.comparison.as_ref().map(|comparison| comparison.current_value())})).collect::<Vec<_>>()})
}
fn insert(
    table: &mut WorkPackagePlanFactsTableV4,
    facts: &Arc<WorkPackagePlanFactsV2>,
) -> Result<(), Error> {
    table.intern(Arc::clone(facts))?;
    Ok(())
}
pub(super) fn source_facts(
    table: &mut WorkPackagePlanFactsTableV4,
    sources: &[WorkPackageCommitmentSourceV1],
) -> Result<(), Error> {
    for source in sources {
        if let Some(facts) = source.content.plan_facts() {
            insert(table, facts)?;
        }
    }
    Ok(())
}
pub(super) fn record_facts(
    table: &mut WorkPackagePlanFactsTableV4,
    row: &CurrentWorkPackageRecordV2,
) -> Result<(), Error> {
    insert(table, row.coverage.facts.plan_sources.plan())?;
    insert(table, &row.plan_basis.facts)?;
    source_facts(table, &row.sources)?;
    if let Some(evolution) = &row.evolution {
        source_facts(table, &evolution.commitment_delta.before_sources)?;
        source_facts(table, &evolution.commitment_delta.after_sources)?;
        for impact in &evolution.interactions {
            for endpoint in [impact.before.as_ref(), impact.after.as_ref()]
                .into_iter()
                .flatten()
            {
                for basis in [&endpoint.guarantee, &endpoint.full_basis] {
                    if let Some(facts) = basis.plan_facts() {
                        insert(table, facts)?;
                    }
                }
            }
        }
    }
    Ok(())
}
pub(super) fn approval_facts(
    table: &mut WorkPackagePlanFactsTableV4,
    row: &CurrentWorkPackageApprovedV2,
) -> Result<(), Error> {
    insert(table, &row.plan_basis.facts)?;
    source_facts(table, &row.sources)
}
pub(super) fn selection_facts(
    table: &mut WorkPackagePlanFactsTableV4,
    row: &WorkPackageCurrentSelectionV2,
) -> Result<(), Error> {
    for decision in &row.decisions {
        if let Some(proof) = &decision.proof {
            insert(table, &proof.plan_basis.facts)?;
        }
        if let Some(comparison) = &decision.comparison {
            insert(table, &comparison.before.facts)?;
            insert(table, &comparison.after.facts)?;
        }
    }
    Ok(())
}
