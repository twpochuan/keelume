use std::collections::BTreeSet;

use keelume_model::declaration::DeclarationPayload;
use keelume_model::{
    AcceptanceCriterion, ExecutionDependency, Milestone, PlanRevision, RequirementClaim,
    SemanticDecisionV1, SemanticInteractionV1, SemanticInventoryV1, SemanticPartitionV1,
    SurveyDraftRevision, VerificationDefinition, WorkPackageBehaviorContractV1,
    WorkPackageBehaviorDecisionsV1, WorkPackageBehaviorInteractionsV1,
    WorkPackageNonApplicabilityV1, WorkPackageSourceApplicabilityV1, WorkPackageSpecRevision,
    canonicalize_json_value_v1,
};
use serde::Serialize;
use serde_json::{Value, json};

use crate::error::{EngineError, EngineErrorCode, model_error};

#[cfg(test)]
mod live_work_package_contract_tests {
    use super::*;

    fn historical_spec() -> WorkPackageSpecRevision {
        WorkPackageSpecRevision::from_json_v1(
            &serde_json::to_vec(&json!({
                "schema_version": 1, "work_package_id": "T1", "revision": 1, "state": "draft",
                "goal": "Semantic fixture", "in_scope": [], "out_of_scope": [],
                "allowed_paths": [], "owned_requirements": [], "integration_outcome": null,
                "acceptance": [], "verifications": [], "semantic_inventory": null,
                "stop_conditions": []
            }))
            .unwrap(),
        )
        .unwrap()
    }

    fn contract_value() -> Value {
        let digest = format!("sha256:{}", "0".repeat(64));
        json!({
            "version": 1,
            "scenarios": [{"id": "S1", "preconditions": ["Source available"],
                "action": "Observe", "outcome": "Original retained",
                "basis": [{"kind": "plan_source", "source_id": digest}],
                "acceptance_ids": ["AC1"], "verification_ids": ["V1"], "effects": ["receipt"]}],
            "sources": [{"source_id": digest,
                "applicability": {"kind": "applicable", "scenario_ids": ["S1"]}}],
            "decisions": {"kind": "applicable", "decisions": [{"id": "D1", "statement": "Decide",
                "partitions": [{"id": "P1", "statement": "Present", "scenario_ids": ["S1"]}]}]},
            "interactions": {"kind": "applicable", "selection_rationale": "Shared observation",
                "interactions": [{"id": "I1", "statement": "Receipt matches observation",
                    "participant_partition_ids": ["P1"], "scenario_ids": ["S1"], "verification_ids": ["V1"]}]},
            "external_bases": [{"id": "EXT1", "url": "https://example.invalid/contract",
                "observed_on": "2026-10-15", "applicable_version": "v1", "excerpt": "external\r\n\0tail",
                "excerpt_digest": digest, "full_document_digest": null}],
            "existing_behavior_bases": [{"id": "EXIST1", "source_reference": "retained/original",
                "statement": "Historical basis", "original_text": "existing\r\n\0tail", "original_digest": digest}],
            "method_limits": [{"out_of_scope": "No publication",
                "basis": [{"kind": "external", "basis_id": "EXT1"}]}],
            "unfinished_capabilities": [{"statement": "Qualification remains unfinished",
                "source_ids": [digest], "stop_conditions": ["Stop without owner"], "acceptance_ids": ["AC1"]}]
        })
    }

    fn with_contract(value: &Value) -> WorkPackageSpecRevision {
        let mut spec = historical_spec();
        spec.behavior_contract = Some(
            WorkPackageBehaviorContractV1::from_json_v1(&serde_json::to_vec(value).unwrap())
                .unwrap(),
        );
        spec
    }

    #[test]
    fn live_work_package_semantics_include_the_complete_contract_and_exact_basis_originals() {
        // Shape-only fixtures: completeness and source digest truth are WorkPackage owner tests.
        let contract = contract_value();
        let spec = with_contract(&contract);
        let projection = work_package_spec_value(&spec).unwrap();
        assert_eq!(projection["behavior_contract"], contract);
        assert!(projection.get("semantic_inventory").is_none());
        let baseline = semantic_projection(&DeclarationPayload::WorkPackageSpec(spec)).unwrap();
        for pointer in [
            "/scenarios/0/outcome",
            "/decisions/decisions/0/partitions/0/statement",
            "/interactions/interactions/0/statement",
            "/interactions/selection_rationale",
            "/external_bases/0/excerpt",
            "/external_bases/0/applicable_version",
            "/existing_behavior_bases/0/original_text",
            "/method_limits/0/out_of_scope",
            "/unfinished_capabilities/0/statement",
        ] {
            let mut changed = contract.clone();
            *changed.pointer_mut(pointer).unwrap() = json!("Changed original\r\n\0tail");
            // Original text may contain NUL; ordinary declaration text may not.
            if !pointer.ends_with("excerpt") && !pointer.ends_with("original_text") {
                *changed.pointer_mut(pointer).unwrap() = json!("Changed declared statement");
            }
            let actual = semantic_projection(&DeclarationPayload::WorkPackageSpec(with_contract(
                &changed,
            )))
            .unwrap();
            assert_ne!(actual, baseline, "{pointer}");
        }
        let mut ordered = contract.clone();
        ordered["scenarios"][0]["preconditions"] = json!(["Second", "First"]);
        let left = work_package_spec_value(&with_contract(&ordered)).unwrap();
        ordered["scenarios"][0]["preconditions"] = json!(["First", "Second"]);
        assert_eq!(
            left,
            work_package_spec_value(&with_contract(&ordered)).unwrap()
        );
    }

    #[test]
    fn historical_work_package_projection_is_unchanged_and_typed_mixed_input_is_rejected() {
        let historical = historical_spec();
        assert_eq!(
            semantic_projection(&DeclarationPayload::WorkPackageSpec(historical)).unwrap(),
            canonicalize_json_value_v1(&json!({
                "algorithm": "keelume-declaration-semantic-v1", "kind": "work_package_spec_revision",
                "value": {"work_package_id": "T1", "goal": "Semantic fixture", "in_scope": [],
                    "out_of_scope": [], "allowed_paths": [], "owned_requirements": [],
                    "integration_outcome": null, "acceptance": [], "verifications": [],
                    "semantic_inventory": null, "stop_conditions": []}
            }))
            .unwrap()
        );
        let mut mixed = with_contract(&contract_value());
        mixed.semantic_inventory = Some(SemanticInventoryV1::NotApplicable {
            rationale: keelume_model::ValidatedText::new("Legacy value must not be discarded")
                .unwrap(),
            verification_witness_ids: vec![keelume_model::VerificationId::new("V1").unwrap()],
        });
        assert_eq!(
            semantic_projection(&DeclarationPayload::WorkPackageSpec(mixed))
                .unwrap_err()
                .code,
            EngineErrorCode::InvalidWorkPackageSpec
        );
    }
}

pub(crate) fn semantic_projection(payload: &DeclarationPayload) -> Result<Vec<u8>, EngineError> {
    let (kind, value) = match payload {
        DeclarationPayload::Project(project) => (
            "project",
            json!({
                "schema_version": project.schema_version,
                "id": project.id,
                "name": project.name,
            }),
        ),
        DeclarationPayload::Survey(survey) => ("survey_draft_revision", survey_value(survey)?),
        DeclarationPayload::Plan(plan) => ("plan_revision", plan_value(plan)?),
        DeclarationPayload::WorkPackageSpec(spec) => {
            ("work_package_spec_revision", work_package_spec_value(spec)?)
        }
    };
    canonicalize_json_value_v1(&json!({
        "algorithm": "keelume-declaration-semantic-v1",
        "kind": kind,
        "value": value,
    }))
    .map_err(model_error)
}

fn survey_value(survey: &SurveyDraftRevision) -> Result<Value, EngineError> {
    canonical_object(json!({
        "id": survey.id,
        "project_id": survey.project_id,
        "body": survey.body,
    }))
}

fn plan_value(plan: &PlanRevision) -> Result<Value, EngineError> {
    reject_duplicate_by(&plan.requirements, |item| item.id.clone(), "requirement ID")?;
    reject_duplicate_by(&plan.milestones, |item| item.id.clone(), "milestone ID")?;
    reject_duplicate_by(
        &plan.execution_dependencies,
        |item| {
            (
                item.upstream_work_package_id.clone(),
                item.downstream_work_package_id.clone(),
            )
        },
        "dependency edge",
    )?;

    let requirements = sorted_values(
        plan.requirements
            .iter()
            .map(requirement_value)
            .collect::<Result<Vec<_>, _>>()?,
    )?;
    let milestones = plan
        .milestones
        .iter()
        .map(milestone_value)
        .collect::<Result<Vec<_>, _>>()?;
    let dependencies = sorted_values(
        plan.execution_dependencies
            .iter()
            .map(dependency_value)
            .collect::<Result<Vec<_>, _>>()?,
    )?;
    let mut value = json!({
        "id": plan.id,
        "project_id": plan.project_id,
        "goal": plan.goal,
        "observable_success": sorted_unique_serialized(&plan.observable_success)?,
        "non_goals": sorted_unique_serialized(&plan.non_goals)?,
        "constraints": sorted_unique_serialized(&plan.constraints)?,
        "assumptions": sorted_unique_serialized(&plan.assumptions)?,
        "unacceptable_failures": sorted_unique_serialized(&plan.unacceptable_failures)?,
        "requirements": requirements,
        "milestones": milestones,
        "execution_dependencies": dependencies,
        "selected_frontier": sorted_unique_serialized(&plan.selected_frontier)?,
    });
    if let Some(contract) = &plan.responsibility_contract {
        value["responsibility_contract"] = responsibility_contract_value(contract)?;
    }
    canonical_object(value)
}

pub(super) fn responsibility_contract_value(
    contract: &keelume_model::PlanResponsibilityContractV1,
) -> Result<Value, EngineError> {
    let definitions = contract
        .definitions
        .iter()
        .map(|definition| {
            let support = match &definition.required_support {
                keelume_model::PlanResponsibilitySupportV1::WorkPackages { work_package_ids } => json!({
                    "kind": "work_packages", "work_package_ids": sorted_unique_serialized(work_package_ids)?,
                }),
                keelume_model::PlanResponsibilitySupportV1::AllWorkPackages => json!({"kind": "all_work_packages"}),
            };
            Ok(json!({
                "id": definition.id,
                "source_refs": sorted_unique_serialized(&definition.source_refs)?,
                "owner_work_package_id": definition.owner_work_package_id,
                "required_support": support,
            }))
        })
        .collect::<Result<Vec<_>, EngineError>>()?;
    let mut value = json!({"version":contract.version,"definitions":sorted_values(definitions)?});
    if let Some(uses) = &contract.guarantee_uses {
        value["guarantee_uses"] = sorted_values(uses.iter().map(|row| Ok(json!({
            "consumer_work_package_id":row.consumer_work_package_id,"consumer_definition":row.consumer_definition,
            "provider_work_package_id":row.provider_work_package_id,"provider_definition":row.provider_definition,
            "source_refs":sorted_unique_serialized(&row.source_refs)?,
        }))).collect::<Result<Vec<_>, EngineError>>()?)?.into();
    }
    if let Some(roles) = &contract.source_document_roles {
        value["source_document_roles"] = sorted_values(
            roles
                .iter()
                .map(|row| {
                    Ok(json!({
                        "source":row.source,"purpose":row.purpose,
                        "source_refs":sorted_unique_serialized(&row.source_refs)?,
                    }))
                })
                .collect::<Result<Vec<_>, EngineError>>()?,
        )?
        .into();
    }
    Ok(value)
}

fn work_package_spec_value(spec: &WorkPackageSpecRevision) -> Result<Value, EngineError> {
    if spec.behavior_contract.is_some() && spec.semantic_inventory.is_some() {
        return Err(EngineError::new(
            EngineErrorCode::InvalidWorkPackageSpec,
            "WorkPackageSpec cannot mix behavior_contract and semantic_inventory",
        ));
    }
    reject_duplicate_by(&spec.acceptance, |item| item.id.clone(), "acceptance ID")?;
    reject_duplicate_by(
        &spec.verifications,
        |item| item.id.clone(),
        "verification ID",
    )?;
    let acceptance = sorted_values(
        spec.acceptance
            .iter()
            .map(acceptance_value)
            .collect::<Result<Vec<_>, _>>()?,
    )?;
    let verifications = sorted_values(
        spec.verifications
            .iter()
            .map(verification_value)
            .collect::<Result<Vec<_>, _>>()?,
    )?;
    let mut value = json!({
        "work_package_id": spec.work_package_id,
        "goal": spec.goal,
        "in_scope": sorted_unique_serialized(&spec.in_scope)?,
        "out_of_scope": sorted_unique_serialized(&spec.out_of_scope)?,
        "allowed_paths": sorted_unique_serialized(&spec.allowed_paths)?,
        "owned_requirements": sorted_unique_serialized(&spec.owned_requirements)?,
        "integration_outcome": spec.integration_outcome,
        "acceptance": acceptance,
        "verifications": verifications,
        "stop_conditions": sorted_unique_serialized(&spec.stop_conditions)?,
    });
    if let Some(contract) = &spec.behavior_contract {
        value["behavior_contract"] = work_package_behavior_contract_value(contract)?;
    } else {
        value["semantic_inventory"] = semantic_inventory_value(spec.semantic_inventory.as_ref())?;
    }
    if let Some(policy) = &spec.workset_policy {
        value["workset_policy"] = json!(policy);
    }
    canonical_object(value)
}

fn work_package_behavior_contract_value(
    contract: &WorkPackageBehaviorContractV1,
) -> Result<Value, EngineError> {
    let scenarios = contract
        .scenarios
        .iter()
        .map(|scenario| {
            Ok(json!({
                "id": scenario.id,
                "preconditions": sorted_unique_serialized(&scenario.preconditions)?,
                "action": scenario.action,
                "outcome": scenario.outcome,
                "basis": sorted_unique_serialized(&scenario.basis)?,
                "acceptance_ids": sorted_unique_serialized(&scenario.acceptance_ids)?,
                "verification_ids": sorted_unique_serialized(&scenario.verification_ids)?,
                "effects": sorted_unique_serialized(&scenario.effects)?,
            }))
        })
        .collect::<Result<Vec<_>, EngineError>>()?;
    let sources = contract
        .sources
        .iter()
        .map(|source| {
            let applicability = match &source.applicability {
                WorkPackageSourceApplicabilityV1::Applicable { scenario_ids } => json!({
                    "kind": "applicable",
                    "scenario_ids": sorted_unique_serialized(scenario_ids)?,
                }),
                WorkPackageSourceApplicabilityV1::NotApplicable { justification } => json!({
                    "kind": "not_applicable",
                    "justification": work_package_non_applicability_value(justification)?,
                }),
            };
            Ok(json!({"source_id": source.source_id, "applicability": applicability}))
        })
        .collect::<Result<Vec<_>, EngineError>>()?;
    let decisions = match &contract.decisions {
        WorkPackageBehaviorDecisionsV1::Applicable { decisions } => {
            let decisions =
                decisions
                    .iter()
                    .map(|decision| {
                        let partitions = decision.partitions.iter().map(|partition| {
                    Ok(json!({
                        "id": partition.id,
                        "statement": partition.statement,
                        "scenario_ids": sorted_unique_serialized(&partition.scenario_ids)?,
                    }))
                }).collect::<Result<Vec<_>, EngineError>>()?;
                        Ok(json!({
                            "id": decision.id,
                            "statement": decision.statement,
                            "partitions": sorted_values(partitions)?,
                        }))
                    })
                    .collect::<Result<Vec<_>, EngineError>>()?;
            json!({"kind": "applicable", "decisions": sorted_values(decisions)?})
        }
        WorkPackageBehaviorDecisionsV1::NotApplicable { justification } => json!({
            "kind": "not_applicable",
            "justification": work_package_non_applicability_value(justification)?,
        }),
    };
    let interactions = match &contract.interactions {
        WorkPackageBehaviorInteractionsV1::Applicable {
            interactions,
            selection_rationale,
        } => {
            let interactions = interactions.iter().map(|interaction| {
                Ok(json!({
                    "id": interaction.id,
                    "statement": interaction.statement,
                    "participant_partition_ids": sorted_unique_serialized(&interaction.participant_partition_ids)?,
                    "scenario_ids": sorted_unique_serialized(&interaction.scenario_ids)?,
                    "verification_ids": sorted_unique_serialized(&interaction.verification_ids)?,
                }))
            }).collect::<Result<Vec<_>, EngineError>>()?;
            json!({
                "kind": "applicable", "interactions": sorted_values(interactions)?,
                "selection_rationale": selection_rationale,
            })
        }
        WorkPackageBehaviorInteractionsV1::NotApplicable { justification } => json!({
            "kind": "not_applicable",
            "justification": work_package_non_applicability_value(justification)?,
        }),
    };
    let method_limits = contract
        .method_limits
        .iter()
        .map(|limit| {
            Ok(json!({
                "out_of_scope": limit.out_of_scope,
                "basis": sorted_unique_serialized(&limit.basis)?,
            }))
        })
        .collect::<Result<Vec<_>, EngineError>>()?;
    let unfinished = contract
        .unfinished_capabilities
        .iter()
        .map(|capability| {
            Ok(json!({
                "statement": capability.statement,
                "source_ids": sorted_unique_serialized(&capability.source_ids)?,
                "stop_conditions": sorted_unique_serialized(&capability.stop_conditions)?,
                "acceptance_ids": sorted_unique_serialized(&capability.acceptance_ids)?,
            }))
        })
        .collect::<Result<Vec<_>, EngineError>>()?;
    Ok(json!({
        "version": contract.version,
        "scenarios": sorted_values(scenarios)?,
        "sources": sorted_values(sources)?,
        "decisions": decisions,
        "interactions": interactions,
        "external_bases": sorted_unique_serialized(&contract.external_bases)?,
        "existing_behavior_bases": sorted_unique_serialized(&contract.existing_behavior_bases)?,
        "method_limits": sorted_values(method_limits)?,
        "unfinished_capabilities": sorted_values(unfinished)?,
    }))
}

fn work_package_non_applicability_value(
    value: &WorkPackageNonApplicabilityV1,
) -> Result<Value, EngineError> {
    Ok(json!({
        "rationale": value.rationale,
        "basis": sorted_unique_serialized(&value.basis)?,
        "witness_scenario_ids": sorted_unique_serialized(&value.witness_scenario_ids)?,
    }))
}

fn semantic_inventory_value(inventory: Option<&SemanticInventoryV1>) -> Result<Value, EngineError> {
    let Some(inventory) = inventory else {
        return Ok(Value::Null);
    };
    match inventory {
        SemanticInventoryV1::Applicable {
            decisions,
            interactions,
            interaction_selection_rationale,
        } => {
            reject_duplicate_by(decisions, |item| item.id.clone(), "semantic decision ID")?;
            reject_duplicate_by(
                interactions,
                |item| item.id.clone(),
                "semantic interaction ID",
            )?;
            let mut partition_ids = BTreeSet::new();
            for decision in decisions {
                for partition in &decision.partitions {
                    if !partition_ids.insert(partition.id.clone()) {
                        return Err(EngineError::new(
                            EngineErrorCode::DuplicateId,
                            "duplicate semantic partition ID",
                        ));
                    }
                }
            }
            let mut decisions = decisions.iter().collect::<Vec<_>>();
            decisions.sort_by(|left, right| left.id.cmp(&right.id));
            let mut interactions = interactions.iter().collect::<Vec<_>>();
            interactions.sort_by(|left, right| left.id.cmp(&right.id));
            Ok(json!({
                "kind": "applicable",
                "decisions": decisions.into_iter().map(semantic_decision_value).collect::<Result<Vec<_>, _>>()?,
                "interactions": interactions.into_iter().map(semantic_interaction_value).collect::<Result<Vec<_>, _>>()?,
                "interaction_selection_rationale": interaction_selection_rationale,
            }))
        }
        SemanticInventoryV1::NotApplicable {
            rationale,
            verification_witness_ids,
        } => Ok(json!({
            "kind": "not_applicable",
            "rationale": rationale,
            "verification_witness_ids": sorted_unique_serialized(verification_witness_ids)?,
        })),
    }
}

fn semantic_decision_value(item: &SemanticDecisionV1) -> Result<Value, EngineError> {
    reject_duplicate_by(
        &item.material_effects,
        |effect| *effect,
        "semantic material effect",
    )?;
    reject_duplicate_by(
        &item.partitions,
        |partition| partition.id.clone(),
        "semantic partition ID",
    )?;
    let mut partitions = item.partitions.iter().collect::<Vec<_>>();
    partitions.sort_by(|left, right| left.id.cmp(&right.id));
    Ok(json!({
        "id": item.id,
        "statement": item.statement,
        "material_effects": sorted_unique_serialized(&item.material_effects)?,
        "partitions": partitions.into_iter().map(semantic_partition_value).collect::<Result<Vec<_>, _>>()?,
    }))
}

fn semantic_partition_value(item: &SemanticPartitionV1) -> Result<Value, EngineError> {
    Ok(json!({
        "id": item.id,
        "statement": item.statement,
        "acceptance_ids": sorted_unique_serialized(&item.acceptance_ids)?,
    }))
}

fn semantic_interaction_value(item: &SemanticInteractionV1) -> Result<Value, EngineError> {
    Ok(json!({
        "id": item.id,
        "statement": item.statement,
        "participant_partition_ids": sorted_unique_serialized(&item.participant_partition_ids)?,
        "verification_ids": sorted_unique_serialized(&item.verification_ids)?,
    }))
}

fn requirement_value(item: &RequirementClaim) -> Result<Value, EngineError> {
    canonical_object(serde_json::to_value(item).map_err(|error| {
        EngineError::new(EngineErrorCode::InvalidWorkPackageSpec, error.to_string())
    })?)
}

fn milestone_value(item: &Milestone) -> Result<Value, EngineError> {
    canonical_object(json!({
        "id": item.id,
        "title": item.title,
        "outcome": item.outcome,
        "exit_conditions": sorted_unique_serialized(&item.exit_conditions)?,
        "work_package_ids": sorted_unique_serialized(&item.work_package_ids)?,
    }))
}

fn dependency_value(item: &ExecutionDependency) -> Result<Value, EngineError> {
    canonical_object(serde_json::to_value(item).map_err(|error| {
        EngineError::new(EngineErrorCode::InvalidWorkPackageSpec, error.to_string())
    })?)
}

fn acceptance_value(item: &AcceptanceCriterion) -> Result<Value, EngineError> {
    canonical_object(json!({
        "id": item.id,
        "requirement_ids": sorted_unique_serialized(&item.requirement_ids)?,
        "scenario": item.scenario,
        "statement": item.statement,
    }))
}

fn verification_value(item: &VerificationDefinition) -> Result<Value, EngineError> {
    canonical_object(json!({
        "id": item.id,
        "acceptance_ids": sorted_unique_serialized(&item.acceptance_ids)?,
        "tier": item.tier,
        "procedure": item.procedure,
    }))
}

fn sorted_unique_serialized<T: Serialize>(items: &[T]) -> Result<Vec<Value>, EngineError> {
    let values = items
        .iter()
        .map(|item| {
            serde_json::to_value(item).map_err(|error| {
                EngineError::new(EngineErrorCode::InvalidWorkPackageSpec, error.to_string())
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    let values = sorted_values(values)?;
    let mut previous: Option<Vec<u8>> = None;
    let mut unique = Vec::with_capacity(values.len());
    for value in values {
        let bytes = canonicalize_json_value_v1(&value).map_err(model_error)?;
        if previous.as_ref() != Some(&bytes) {
            unique.push(value);
            previous = Some(bytes);
        }
    }
    Ok(unique)
}

fn sorted_values(mut values: Vec<Value>) -> Result<Vec<Value>, EngineError> {
    let mut keyed = values
        .drain(..)
        .map(|value| {
            let bytes = canonicalize_json_value_v1(&value).map_err(model_error)?;
            Ok((bytes, value))
        })
        .collect::<Result<Vec<_>, EngineError>>()?;
    keyed.sort_by(|left, right| left.0.cmp(&right.0));
    Ok(keyed.into_iter().map(|(_, value)| value).collect())
}

fn canonical_object(value: Value) -> Result<Value, EngineError> {
    let bytes = canonicalize_json_value_v1(&value).map_err(model_error)?;
    serde_json::from_slice(&bytes).map_err(|error| {
        EngineError::new(EngineErrorCode::InvalidWorkPackageSpec, error.to_string())
    })
}

fn reject_duplicate_by<T, K: Ord>(
    items: &[T],
    mut key: impl FnMut(&T) -> K,
    label: &str,
) -> Result<(), EngineError> {
    let mut seen = BTreeSet::new();
    for item in items {
        if !seen.insert(key(item)) {
            return Err(EngineError::new(
                EngineErrorCode::DuplicateId,
                format!("duplicate {label}"),
            ));
        }
    }
    Ok(())
}
