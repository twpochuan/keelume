//! WorkPackage-owned original facts and finite, on-demand behavior projections.
//!
//! Current persistence, composed roots, exact comparison and bundle presentation
//! have explicit entry points. Full expansion is a named legacy/oracle operation.
use super::live::{
    WorkPackageCommitmentDeltaV1, WorkPackageCommitmentSourceV1, WorkPackageEvolutionRequestV1,
};
use super::live_codec::{array, bytes, digest, object, string};
use super::live_plan_facts::{
    WorkPackagePlanFactsTableV4, WorkPackagePlanFactsV2, WorkPackagePlanSourcesV4,
};
use super::{WorkPackageSpecErrorCodeV1 as Code, WorkPackageSpecErrorV1 as Error};
use crate::planning::coverage::PlanCommitmentSourceV1;
use keelume_model::{
    SemanticInteractionId, Sha256Digest, ValidatedText, WorkPackageBehaviorBasisRefV1,
    WorkPackageBehaviorContractV1, WorkPackageBehaviorDecisionV1, WorkPackageBehaviorDecisionsV1,
    WorkPackageBehaviorInteractionV1, WorkPackageBehaviorInteractionsV1,
    WorkPackageBehaviorPartitionV1, WorkPackageNonApplicabilityV1,
    WorkPackageSourceApplicabilityV1, WorkPackageSpecRevision,
};
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(super) struct WorkPackageInteractionRootsV1 {
    pub(super) interaction_id: SemanticInteractionId,
    pub(super) guarantee_root: Sha256Digest,
    pub(super) full_basis_root: Sha256Digest,
}

#[derive(Clone, Debug)]
pub(super) struct WorkPackageBehaviorFactsV1 {
    pub(super) candidate: WorkPackageSpecRevision,
    pub(super) plan_sources: WorkPackagePlanSourcesV4,
    pub(super) objective_risk: Value,
    pub(super) interaction_roots: Vec<WorkPackageInteractionRootsV1>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum WorkPackageFactProjectionV1 {
    Obligation(Value),
    InteractionGuarantee(SemanticInteractionId),
    InteractionFullBasis(SemanticInteractionId),
}

#[derive(Clone, Debug)]
pub(super) enum WorkPackageBehaviorBasisV1 {
    Literal(Arc<Value>),
    PlanSource {
        facts: Arc<WorkPackagePlanFactsV2>,
        source_id: Sha256Digest,
    },
    Fact {
        facts: Arc<WorkPackageBehaviorFactsV1>,
        projection: WorkPackageFactProjectionV1,
    },
    CommitmentDelta {
        lineage_root: Sha256Digest,
        delta: Arc<WorkPackageCommitmentDeltaV1>,
        correspondence: Arc<WorkPackageEvolutionRequestV1>,
    },
}

/// One response's WorkPackage-owned presentation. These are complete original facts
/// and finite derived projections, not selectors that a consumer must execute.
/// Nothing survives the response or participates in an authority root.
#[derive(Default)]
pub(super) struct WorkPackageFactOutputV2 {
    facts: Vec<(Arc<WorkPackageBehaviorFactsV1>, Value)>,
    projections: Vec<(usize, WorkPackageFactProjectionV1, Value)>,
    literals: Vec<Arc<Value>>,
    plans: BTreeMap<Sha256Digest, Arc<WorkPackagePlanFactsV2>>,
    plan_aliases: Vec<Arc<WorkPackagePlanFactsV2>>,
    plan_positions: Option<BTreeMap<Sha256Digest, usize>>,
    responsibility: super::live_applicability::WorkPackageResponsibilityWorkV2,
}

pub(super) fn local_reference(pointer: impl Into<String>) -> Value {
    json!({"$ref":pointer.into()})
}

/// Only callers composing a known WorkPackage projection may select a referenced
/// leaf. Original user values are never scanned for reference-shaped objects.
fn fact_leaf<T: Serialize + ?Sized>(
    scope: Option<&str>,
    relative: &str,
    value: &T,
) -> Result<Value, Error> {
    match scope {
        Some(scope) => Ok(local_reference(format!("{scope}/originals/{relative}"))),
        None => serde_json::to_value(value).map_err(|error| invalid(error.to_string())),
    }
}

fn plan_fact_leaf(
    scope: Option<&str>,
    relative: &str,
    facts: &WorkPackagePlanFactsV2,
    source: &PlanCommitmentSourceV1,
) -> Result<Value, Error> {
    match scope {
        Some(scope) => Ok(local_reference(format!("{scope}/originals/{relative}"))),
        None => Ok(facts.legacy_source(source)),
    }
}

impl WorkPackageFactOutputV2 {
    pub(super) fn with_responsibility_work(
        responsibility: super::live_applicability::WorkPackageResponsibilityWorkV2,
    ) -> Self {
        Self {
            responsibility,
            ..Self::default()
        }
    }

    pub(super) fn collect_plan(
        &mut self,
        facts: &Arc<WorkPackagePlanFactsV2>,
    ) -> Result<(), Error> {
        if self
            .plan_aliases
            .iter()
            .any(|known| Arc::ptr_eq(known, facts))
        {
            return Ok(());
        }
        if let Some(known) = self.plans.get(facts.root()) {
            if !known.same_complete_originals(facts) {
                return Err(invalid(
                    "bundle Plan endpoint has different complete originals",
                ));
            }
        } else {
            if self.plan_positions.is_some() {
                return Err(invalid(
                    "bundle Plan endpoint was not collected before sealing",
                ));
            }
            self.plans.insert(facts.root().clone(), Arc::clone(facts));
        }
        self.plan_aliases.push(Arc::clone(facts));
        Ok(())
    }

    pub(super) fn collect_basis(
        &mut self,
        basis: &WorkPackageBehaviorBasisV1,
    ) -> Result<(), Error> {
        match basis {
            WorkPackageBehaviorBasisV1::Literal(_) => Ok(()),
            WorkPackageBehaviorBasisV1::PlanSource { facts, .. } => self.collect_plan(facts),
            WorkPackageBehaviorBasisV1::Fact { facts, .. } => {
                self.collect_plan(facts.plan_sources.plan())
            }
            WorkPackageBehaviorBasisV1::CommitmentDelta { delta, .. } => {
                self.collect_sources(&delta.before_sources)?;
                self.collect_sources(&delta.after_sources)
            }
        }
    }

    pub(super) fn collect_sources(
        &mut self,
        rows: &[WorkPackageCommitmentSourceV1],
    ) -> Result<(), Error> {
        for row in rows {
            self.collect_basis(&row.content)?;
        }
        Ok(())
    }

    pub(super) fn collect_coverage(
        &mut self,
        coverage: &super::live_policy::WorkPackageCandidateCoverageV1,
    ) -> Result<(), Error> {
        self.collect_plan(coverage.facts.plan_sources.plan())?;
        for row in &coverage.behavior_obligations {
            self.collect_basis(&row.basis)?;
        }
        for row in &coverage.interactions {
            self.collect_basis(&row.guarantee)?;
            self.collect_basis(&row.full_basis)?;
        }
        Ok(())
    }

    pub(super) fn collect_evolution(
        &mut self,
        evolution: &super::live::WorkPackageEvolutionV1,
    ) -> Result<(), Error> {
        self.collect_sources(&evolution.commitment_delta.before_sources)?;
        self.collect_sources(&evolution.commitment_delta.after_sources)?;
        for impact in &evolution.interactions {
            for row in impact.before.iter().chain(&impact.after) {
                self.collect_basis(&row.guarantee)?;
                self.collect_basis(&row.full_basis)?;
            }
        }
        Ok(())
    }

    pub(super) fn collect_plan_basis(
        &mut self,
        basis: &super::live_applicability::WorkPackagePlanBasisV2,
    ) -> Result<(), Error> {
        self.collect_plan(&basis.facts)?;
        self.responsibility.collect_presentation(basis)
    }

    pub(super) fn seal(&mut self) {
        self.plan_positions = Some(
            self.plans
                .keys()
                .cloned()
                .enumerate()
                .map(|(index, root)| (root, index))
                .collect(),
        );
        self.responsibility.seal_presentation();
    }

    pub(super) fn plan_leaf(
        &self,
        facts: &Arc<WorkPackagePlanFactsV2>,
        relative: &str,
    ) -> Result<Value, Error> {
        if !self
            .plan_aliases
            .iter()
            .any(|known| Arc::ptr_eq(known, facts))
        {
            return Err(invalid(
                "bundle Plan leaf does not bind a collected actual endpoint",
            ));
        }
        let index = self
            .plan_positions
            .as_ref()
            .and_then(|positions| positions.get(facts.root()))
            .ok_or_else(|| invalid("bundle Plan leaf requires sealed endpoint positions"))?;
        Ok(local_reference(format!(
            "/common/plan_facts/{index}/facts/{relative}"
        )))
    }

    pub(super) fn plan_source_original(
        &self,
        facts: &Arc<WorkPackagePlanFactsV2>,
        source_id: &Sha256Digest,
    ) -> Result<Value, Error> {
        let index = facts
            .sources()?
            .binary_search_by(|row| row.id.cmp(source_id))
            .map_err(|_| invalid("bundle source selector is outside its actual Plan endpoint"))?;
        self.plan_leaf(facts, &format!("commitment_sources/{index}"))
    }

    pub(super) fn plan_basis(
        &self,
        basis: &super::live_applicability::WorkPackagePlanBasisV2,
    ) -> Result<Value, Error> {
        Ok(
            json!({"project_id":basis.project_id,"plan_ref":basis.plan_ref,"plan_artifact":basis.plan_artifact,
            "work_package_id":basis.work_package_id,"context_root":basis.context_root,"present":basis.present,
            "responsibility":self.responsibility.responsibility_presentation(basis)?,
            "source_documents":self.plan_leaf(&basis.facts, "source_documents")?}),
        )
    }

    pub(super) fn comparison(
        &self,
        comparison: &super::live_plan_comparison::WorkPackagePlanComparisonV3,
    ) -> Result<Value, Error> {
        let mut value = comparison.current_value();
        value["before_plan"] = json!(comparison.before.plan_ref);
        value["after_plan"] = json!(comparison.after.plan_ref);
        value["before_context_root"] = json!(comparison.before.context_root);
        value["after_context_root"] = json!(comparison.after.context_root);
        value["before_facts_ref"] = json!(comparison.before.facts.root());
        value["after_facts_ref"] = json!(comparison.after.facts.root());
        let classified = comparison.before.present
            && comparison.after.present
            && comparison.before.facts.classification_complete()
            && comparison.after.facts.classification_complete();
        value["before"] = if classified {
            self.responsibility
                .responsibility_presentation(&comparison.before)?
        } else {
            Value::Null
        };
        value["after"] = if classified {
            self.responsibility
                .responsibility_presentation(&comparison.after)?
        } else {
            Value::Null
        };
        value["before_source_documents"] =
            self.plan_leaf(&comparison.before.facts, "source_documents")?;
        value["after_source_documents"] =
            self.plan_leaf(&comparison.after.facts, "source_documents")?;
        Ok(value)
    }

    fn fact_index(&mut self, facts: &Arc<WorkPackageBehaviorFactsV1>) -> Result<usize, Error> {
        if let Some(index) = self
            .facts
            .iter()
            .position(|(known, _)| Arc::ptr_eq(known, facts))
        {
            return Ok(index);
        }
        let index = self.facts.len();
        let scope = format!("/common/work_package_facts/{index}");
        let sources = facts
            .plan_sources
            .iter()
            .map(|source| self.plan_source_original(facts.plan_sources.plan(), &source.id))
            .collect::<Result<Vec<_>, Error>>()?;
        let value = facts.presentation_value(&scope, sources)?;
        self.facts.push((Arc::clone(facts), value));
        Ok(index)
    }

    pub(super) fn basis(&mut self, basis: &WorkPackageBehaviorBasisV1) -> Result<Value, Error> {
        match basis {
            WorkPackageBehaviorBasisV1::PlanSource { facts, source_id } => {
                let index = facts
                    .sources()?
                    .binary_search_by(|row| row.id.cmp(source_id))
                    .map_err(|_| {
                        invalid("bundle source selector is outside its actual Plan endpoint")
                    })?;
                Ok(json!({"source_id":source_id,
                    "content":self.plan_leaf(facts, &format!("commitment_sources/{index}/content"))?}))
            }
            WorkPackageBehaviorBasisV1::Literal(value) => {
                let index =
                    match self.literals.iter().position(|known| {
                        Arc::ptr_eq(known, value) || known.as_ref() == value.as_ref()
                    }) {
                        Some(index) => index,
                        None => {
                            let index = self.literals.len();
                            self.literals.push(Arc::clone(value));
                            index
                        }
                    };
                Ok(local_reference(format!(
                    "/common/work_package_literals/{index}"
                )))
            }
            WorkPackageBehaviorBasisV1::Fact { facts, projection } => {
                let fact_index = self.fact_index(facts)?;
                let index = match self
                    .projections
                    .iter()
                    .position(|(known, kind, _)| *known == fact_index && kind == projection)
                {
                    Some(index) => index,
                    None => {
                        let scope = format!("/common/work_package_facts/{fact_index}");
                        let value = facts.projection_value_in(projection, Some(&scope))?;
                        let index = self.projections.len();
                        self.projections
                            .push((fact_index, projection.clone(), value));
                        index
                    }
                };
                Ok(local_reference(format!(
                    "/common/work_package_projections/{index}"
                )))
            }
            WorkPackageBehaviorBasisV1::CommitmentDelta {
                lineage_root,
                delta,
                correspondence,
            } => Ok(json!({"lineage_root":lineage_root,
                    "delta":self.delta(delta)?,"correspondence":correspondence.as_ref()})),
        }
    }

    pub(super) fn sources(
        &mut self,
        rows: &[WorkPackageCommitmentSourceV1],
    ) -> Result<Value, Error> {
        rows.iter()
            .map(|row| {
                Ok(
                    json!({"id":row.id,"key":row.key,"content":self.basis(&row.content)?,
                "relevant":row.relevant,"review_keys":row.review_keys}),
                )
            })
            .collect::<Result<Vec<_>, Error>>()
            .map(Value::Array)
    }

    pub(super) fn delta(&mut self, delta: &WorkPackageCommitmentDeltaV1) -> Result<Value, Error> {
        Ok(
            json!({"before_sources":self.sources(&delta.before_sources)?,
            "after_sources":self.sources(&delta.after_sources)?,
            "changed_before":delta.changed_before,"changed_after":delta.changed_after,
            "root":delta.root}),
        )
    }

    pub(super) fn finish(self, mut facts: Value) -> Value {
        let plan_positions = self.plan_positions.unwrap_or_default();
        let (responsibility_rows, responsibility_table) =
            self.responsibility.presentation_table(&plan_positions);
        let root = facts
            .as_object_mut()
            .expect("WorkPackage facts are an owner-built object");
        root.insert(
            "facts_encoding".into(),
            json!("work_package-facts-v5-with-bundle-json-pointers"),
        );
        root.insert("reference_base".into(), json!("this_bundle"));
        root.insert(
            "root_scheme".into(),
            json!("keelume.work_package.composed-roots.v4"),
        );
        let common = root
            .entry("common")
            .or_insert_with(|| json!({}))
            .as_object_mut()
            .expect("WorkPackage common facts are an owner-built object");
        common.insert(
            "work_package_facts".into(),
            Value::Array(self.facts.into_iter().map(|(_, value)| value).collect()),
        );
        common.insert(
            "work_package_projections".into(),
            Value::Array(
                self.projections
                    .into_iter()
                    .map(|(_, _, value)| value)
                    .collect(),
            ),
        );
        common.insert(
            "work_package_literals".into(),
            Value::Array(
                self.literals
                    .into_iter()
                    .map(|value| value.as_ref().clone())
                    .collect(),
            ),
        );
        common.insert(
            "plan_facts".into(),
            Value::Array(
                self.plans
                    .into_values()
                    .map(|facts| facts.entry_value())
                    .collect(),
            ),
        );
        common.insert("responsibility_rows".into(), responsibility_rows);
        common.insert("responsibility_projections".into(), responsibility_table);
        facts
    }
}

fn invalid(detail: impl Into<String>) -> Error {
    Error::live(Code::InvalidEvent, detail)
}

impl From<Value> for WorkPackageBehaviorBasisV1 {
    fn from(value: Value) -> Self {
        Self::Literal(Arc::new(value))
    }
}

impl WorkPackageBehaviorBasisV1 {
    pub(super) fn plan_source_original(&self) -> Result<&PlanCommitmentSourceV1, Error> {
        let Self::PlanSource { facts, source_id } = self else {
            return Err(invalid(
                "current Plan source lacks its original endpoint selector",
            ));
        };
        let sources = facts.sources()?;
        let index = sources
            .binary_search_by(|source| source.id.cmp(source_id))
            .map_err(|_| invalid("unresolved complete Plan source selector"))?;
        Ok(&sources[index])
    }

    pub(super) fn plan_facts(&self) -> Option<&Arc<WorkPackagePlanFactsV2>> {
        match self {
            Self::PlanSource { facts, .. } => Some(facts),
            Self::Fact { facts, .. } => Some(facts.plan_sources.plan()),
            _ => None,
        }
    }
    pub(super) fn obligation(
        facts: Arc<WorkPackageBehaviorFactsV1>,
        key: Value,
    ) -> Result<Self, Error> {
        Self::fact(facts, WorkPackageFactProjectionV1::Obligation(key))
    }
    pub(super) fn guarantee(
        facts: Arc<WorkPackageBehaviorFactsV1>,
        id: SemanticInteractionId,
    ) -> Result<Self, Error> {
        Self::fact(facts, WorkPackageFactProjectionV1::InteractionGuarantee(id))
    }
    pub(super) fn full_basis(
        facts: Arc<WorkPackageBehaviorFactsV1>,
        id: SemanticInteractionId,
    ) -> Result<Self, Error> {
        Self::fact(facts, WorkPackageFactProjectionV1::InteractionFullBasis(id))
    }
    pub(super) fn fact(
        facts: Arc<WorkPackageBehaviorFactsV1>,
        projection: WorkPackageFactProjectionV1,
    ) -> Result<Self, Error> {
        facts.validate_projection(&projection)?;
        Ok(Self::Fact { facts, projection })
    }

    pub(super) fn facts(&self) -> Option<&Arc<WorkPackageBehaviorFactsV1>> {
        match self {
            Self::Fact { facts, .. } => Some(facts),
            _ => None,
        }
    }

    pub(super) fn literal_value(&self) -> Option<&Value> {
        match self {
            Self::Literal(value) => Some(value.as_ref()),
            _ => None,
        }
    }

    pub(super) fn legacy_expanded(&self) -> Result<Value, Error> {
        match self {
            Self::Literal(value) => Ok(value.as_ref().clone()),
            Self::PlanSource { facts, source_id } => {
                let sources = facts.sources()?;
                let index = sources
                    .binary_search_by(|source| source.id.cmp(source_id))
                    .map_err(|_| invalid("unresolved complete Plan source selector"))?;
                let source = &sources[index];
                Ok(json!({"source_id":source.id,"content":facts.legacy_source_content(source)}))
            }
            Self::Fact { facts, projection } => facts.projection_value(projection),
            Self::CommitmentDelta {
                lineage_root,
                delta,
                correspondence,
            } => Ok(json!({
                "lineage_root":lineage_root,
                "delta":delta.legacy_expanded()?,
                "correspondence":correspondence.as_ref()
            })),
        }
    }
}

/// Exact work shared only inside one caller's ordered endpoint comparison.
/// The retained Arcs keep pointer identities live; neither a claimed root nor
/// a source ID alone is a memo key. Callers use separate instances for the
/// Approved delta, Frozen carry and supplied/retained maintenance pairs.
#[derive(Default)]
pub(super) struct WorkPackageFactsPairEq {
    facts: Vec<Arc<WorkPackageBehaviorFactsV1>>,
    plans: Vec<Arc<WorkPackagePlanFactsV2>>,
    projections: BTreeMap<(usize, usize, String, String), bool>,
    scenarios: BTreeMap<(usize, usize, String, String), bool>,
    partitions: BTreeMap<(usize, usize, String, String), bool>,
    decisions: BTreeMap<(usize, usize, String, String), bool>,
    plan_originals: BTreeMap<(usize, usize, Sha256Digest, Sha256Digest), bool>,
    plan_contents: BTreeMap<(usize, usize, Sha256Digest, Sha256Digest), bool>,
    assignment_contents: BTreeMap<(usize, usize, usize, usize), bool>,
}

// This is the closed set of WorkPackage projections, not an arbitrary JSON graph.
// Each variant names an existing complete output shape. Objective risk stays
// an opaque Value and can equal any other shape's literal representation.
enum WorkPackageFactShape<'a> {
    Scenario(&'a keelume_model::WorkPackageBehaviorScenarioV1),
    Mapping(
        &'a PlanCommitmentSourceV1,
        &'a keelume_model::WorkPackageBehaviorSourceV1,
    ),
    Partition(
        &'a WorkPackageBehaviorDecisionV1,
        &'a WorkPackageBehaviorPartitionV1,
    ),
    Decision(&'a WorkPackageBehaviorDecisionV1),
    NonApplicable(&'a WorkPackageNonApplicabilityV1),
    DecisionNonApplicable(
        &'a WorkPackageBehaviorDecisionV1,
        &'a WorkPackageNonApplicabilityV1,
    ),
    Interaction(&'a WorkPackageInteractionRootsV1),
    Guarantee(&'a WorkPackageBehaviorInteractionV1),
    FullBasis(&'a WorkPackageBehaviorInteractionV1),
    Selection(&'a ValidatedText, &'a [WorkPackageBehaviorInteractionV1]),
    MethodLimit(&'a keelume_model::WorkPackageMethodLimitV1),
    Unfinished(&'a keelume_model::WorkPackageUnfinishedCapabilityV1),
    Literal(&'a Value),
}

impl WorkPackageBehaviorFactsV1 {
    fn comparison_shape<'a>(
        &'a self,
        projection: &WorkPackageFactProjectionV1,
    ) -> Result<WorkPackageFactShape<'a>, Error> {
        self.validate_projection(projection)?;
        let key = match projection {
            WorkPackageFactProjectionV1::InteractionGuarantee(id) => {
                return Ok(WorkPackageFactShape::Guarantee(
                    self.interaction(id.as_str())?,
                ));
            }
            WorkPackageFactProjectionV1::InteractionFullBasis(id) => {
                return Ok(WorkPackageFactShape::FullBasis(
                    self.interaction(id.as_str())?,
                ));
            }
            WorkPackageFactProjectionV1::Obligation(key) => key,
        };
        let contract = self.contract()?;
        let id = || string(&key["id"]);
        Ok(match string(&key["kind"])? {
            "scenario" => WorkPackageFactShape::Scenario(self.comparison_scenario(id()?)?),
            "plan_source" => {
                let id = id()?;
                let source = self
                    .plan_sources
                    .iter()
                    .find(|row| row.id.as_str() == id)
                    .ok_or_else(|| invalid("unknown behavior fact Plan source"))?;
                let mapping = contract
                    .sources
                    .iter()
                    .find(|row| row.source_id == source.id)
                    .ok_or_else(|| invalid("behavior fact source mapping is absent"))?;
                WorkPackageFactShape::Mapping(source, mapping)
            }
            "partition" => {
                let (decision, partition) = self.partition(id()?)?;
                WorkPackageFactShape::Partition(decision, partition)
            }
            "decision" => WorkPackageFactShape::Decision(self.decision(id()?)?),
            "decision_applicability" => match &contract.decisions {
                WorkPackageBehaviorDecisionsV1::NotApplicable { justification } => {
                    WorkPackageFactShape::NonApplicable(justification)
                }
                _ => return Err(invalid("decision applicability category mismatch")),
            },
            "interaction_applicability" => match &contract.interactions {
                WorkPackageBehaviorInteractionsV1::NotApplicable { justification } => {
                    WorkPackageFactShape::NonApplicable(justification)
                }
                _ => return Err(invalid("interaction applicability category mismatch")),
            },
            "decision_interaction_applicability" => match &contract.interactions {
                WorkPackageBehaviorInteractionsV1::NotApplicable { justification } => {
                    WorkPackageFactShape::DecisionNonApplicable(
                        self.decision(id()?)?,
                        justification,
                    )
                }
                _ => {
                    return Err(invalid(
                        "decision interaction applicability category mismatch",
                    ));
                }
            },
            "interaction" => {
                let id = id()?;
                WorkPackageFactShape::Interaction(
                    self.interaction_roots
                        .iter()
                        .find(|row| row.interaction_id.as_str() == id)
                        .ok_or_else(|| invalid("behavior fact interaction roots are absent"))?,
                )
            }
            "interaction_selection" => match &contract.interactions {
                WorkPackageBehaviorInteractionsV1::Applicable {
                    interactions,
                    selection_rationale,
                } => WorkPackageFactShape::Selection(selection_rationale, interactions),
                _ => return Err(invalid("interaction selection category mismatch")),
            },
            "method_limit" => {
                let value = string(&key["out_of_scope"])?;
                WorkPackageFactShape::MethodLimit(
                    contract
                        .method_limits
                        .iter()
                        .find(|row| row.out_of_scope.as_str() == value)
                        .ok_or_else(|| invalid("unknown behavior fact method limit"))?,
                )
            }
            "unfinished_capability" => {
                let value = string(&key["statement"])?;
                WorkPackageFactShape::Unfinished(
                    contract
                        .unfinished_capabilities
                        .iter()
                        .find(|row| row.statement.as_str() == value)
                        .ok_or_else(|| invalid("unknown behavior fact unfinished capability"))?,
                )
            }
            "objective_risk" => WorkPackageFactShape::Literal(&self.objective_risk),
            _ => return Err(invalid("unsupported behavior fact obligation")),
        })
    }
    fn comparison_scenario(
        &self,
        id: &str,
    ) -> Result<&keelume_model::WorkPackageBehaviorScenarioV1, Error> {
        self.contract()?
            .scenarios
            .iter()
            .find(|row| row.id.as_str() == id)
            .ok_or_else(|| invalid("unknown behavior fact scenario"))
    }
}

impl WorkPackageFactsPairEq {
    fn fact_index(&mut self, facts: &Arc<WorkPackageBehaviorFactsV1>) -> usize {
        if let Some(index) = self
            .facts
            .iter()
            .position(|known| Arc::ptr_eq(known, facts))
        {
            return index;
        }
        let index = self.facts.len();
        self.facts.push(Arc::clone(facts));
        index
    }
    fn plan_index(&mut self, facts: &Arc<WorkPackagePlanFactsV2>) -> usize {
        if let Some(index) = self
            .plans
            .iter()
            .position(|known| Arc::ptr_eq(known, facts))
        {
            return index;
        }
        let index = self.plans.len();
        self.plans.push(Arc::clone(facts));
        index
    }
    fn fact_key(
        &mut self,
        left: &Arc<WorkPackageBehaviorFactsV1>,
        right: &Arc<WorkPackageBehaviorFactsV1>,
        a: &str,
        b: &str,
    ) -> (usize, usize, String, String) {
        (
            self.fact_index(left),
            self.fact_index(right),
            a.to_owned(),
            b.to_owned(),
        )
    }
    fn plan_source<'a>(
        facts: &'a WorkPackagePlanFactsV2,
        id: &Sha256Digest,
    ) -> Result<&'a PlanCommitmentSourceV1, Error> {
        let sources = facts.sources()?;
        let index = sources
            .binary_search_by(|row| row.id.cmp(id))
            .map_err(|_| invalid("unresolved complete Plan source selector"))?;
        Ok(&sources[index])
    }
    fn same_plan_source(
        &mut self,
        left: &Arc<WorkPackagePlanFactsV2>,
        a: &PlanCommitmentSourceV1,
        right: &Arc<WorkPackagePlanFactsV2>,
        b: &PlanCommitmentSourceV1,
        complete_original: bool,
    ) -> bool {
        if Arc::ptr_eq(left, right) && a.id == b.id {
            return true;
        }
        let key = (
            self.plan_index(left),
            self.plan_index(right),
            a.id.clone(),
            b.id.clone(),
        );
        if complete_original {
            if let Some(equal) = self.plan_originals.get(&key) {
                return *equal;
            }
        }
        let content_equal = match self.plan_contents.get(&key) {
            Some(equal) => *equal,
            None => {
                let equal = a.id == b.id
                    && if a.key["kind"] == "responsibility_source" {
                        b.key["kind"] == "responsibility_source"
                            && a.content["content"] == b.content["content"]
                            && self.same_plan_assignment(left, a, right, b, key.0, key.1)
                    } else {
                        b.key["kind"] != "responsibility_source" && a.content == b.content
                    };
                self.plan_contents.insert(key.clone(), equal);
                equal
            }
        };
        if !complete_original {
            return content_equal;
        }
        let equal = content_equal && a.key == b.key && a.root == b.root;
        self.plan_originals.insert(key, equal);
        equal
    }
    fn same_plan_assignment(
        &mut self,
        left: &WorkPackagePlanFactsV2,
        a: &PlanCommitmentSourceV1,
        right: &WorkPackagePlanFactsV2,
        b: &PlanCommitmentSourceV1,
        left_index: usize,
        right_index: usize,
    ) -> bool {
        let (Ok(left), Ok(right)) = (left.endpoint(), right.endpoint()) else {
            return false;
        };
        let (Some(a), Some(b)) = (left.assignment_index(a), right.assignment_index(b)) else {
            return false;
        };
        *self
            .assignment_contents
            .entry((left_index, right_index, a, b))
            .or_insert_with(|| {
                #[cfg(test)]
                super::live_policy::observe_work_package_responsibility_event(
                    super::live_policy::WorkPackageResponsibilityWorkEvent::AssignmentExactComparison,
                );
                left.assignments[a].assignment == right.assignments[b].assignment
            })
    }
    fn opaque_basis(basis: &WorkPackageBehaviorBasisV1) -> Result<Option<&Value>, Error> {
        match basis {
            WorkPackageBehaviorBasisV1::Literal(value) => Ok(Some(value.as_ref())),
            WorkPackageBehaviorBasisV1::Fact {
                facts,
                projection: WorkPackageFactProjectionV1::Obligation(key),
            } if key["kind"] == "objective_risk" => {
                facts.validate_key(key)?;
                Ok(Some(&facts.objective_risk))
            }
            _ => Ok(None),
        }
    }
    pub(super) fn same_basis(
        &mut self,
        left: &WorkPackageBehaviorBasisV1,
        right: &WorkPackageBehaviorBasisV1,
    ) -> Result<bool, Error> {
        if let Some(value) = Self::opaque_basis(left)? {
            return self.same_basis_value(right, value);
        }
        if let Some(value) = Self::opaque_basis(right)? {
            return self.same_basis_value(left, value);
        }
        Ok(match (left, right) {
            (
                WorkPackageBehaviorBasisV1::PlanSource {
                    facts: a,
                    source_id: ai,
                },
                WorkPackageBehaviorBasisV1::PlanSource {
                    facts: b,
                    source_id: bi,
                },
            ) => self.same_plan_source(
                a,
                Self::plan_source(a, ai)?,
                b,
                Self::plan_source(b, bi)?,
                false,
            ),
            (
                WorkPackageBehaviorBasisV1::Fact {
                    facts: a,
                    projection: ap,
                },
                WorkPackageBehaviorBasisV1::Fact {
                    facts: b,
                    projection: bp,
                },
            ) => self.same_projection(a, ap, b, bp)?,
            (
                WorkPackageBehaviorBasisV1::CommitmentDelta {
                    lineage_root: ar,
                    delta: ad,
                    correspondence: ac,
                },
                WorkPackageBehaviorBasisV1::CommitmentDelta {
                    lineage_root: br,
                    delta: bd,
                    correspondence: bc,
                },
            ) => {
                ar == br
                    && ac == bc
                    && ad.changed_before == bd.changed_before
                    && ad.changed_after == bd.changed_after
                    && ad.root == bd.root
                    && self.same_rows(&ad.before_sources, &bd.before_sources)?
                    && self.same_rows(&ad.after_sources, &bd.after_sources)?
            }
            // After opaque values, these complete shapes have disjoint fields:
            // {source_id,content}, {lineage_root,delta,correspondence}, or one
            // of the finite WorkPackageFactShape inventories.
            _ => false,
        })
    }
    pub(super) fn same_rows(
        &mut self,
        left: &[WorkPackageCommitmentSourceV1],
        right: &[WorkPackageCommitmentSourceV1],
    ) -> Result<bool, Error> {
        if left.len() != right.len() {
            return Ok(false);
        }
        for (a, b) in left.iter().zip(right) {
            if a.id != b.id
                || a.key != b.key
                || a.relevant != b.relevant
                || a.review_keys != b.review_keys
                || !self.same_basis(&a.content, &b.content)?
            {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

impl WorkPackageFactsPairEq {
    fn projection_key(projection: &WorkPackageFactProjectionV1) -> String {
        match projection {
            WorkPackageFactProjectionV1::Obligation(key) => format!(
                "obligation:{}",
                serde_json::to_string(key).expect("finite WorkPackage key")
            ),
            WorkPackageFactProjectionV1::InteractionGuarantee(id) => {
                format!("guarantee:{}", id.as_str())
            }
            WorkPackageFactProjectionV1::InteractionFullBasis(id) => {
                format!("full_basis:{}", id.as_str())
            }
        }
    }
    fn same_projection(
        &mut self,
        left: &Arc<WorkPackageBehaviorFactsV1>,
        a: &WorkPackageFactProjectionV1,
        right: &Arc<WorkPackageBehaviorFactsV1>,
        b: &WorkPackageFactProjectionV1,
    ) -> Result<bool, Error> {
        if Arc::ptr_eq(left, right) && a == b {
            return Ok(true);
        }
        let key = self.fact_key(
            left,
            right,
            &Self::projection_key(a),
            &Self::projection_key(b),
        );
        if let Some(equal) = self.projections.get(&key) {
            return Ok(*equal);
        }
        let equal = self.same_shapes(
            left,
            left.comparison_shape(a)?,
            right,
            right.comparison_shape(b)?,
        )?;
        self.projections.insert(key, equal);
        Ok(equal)
    }
    fn same_shapes(
        &mut self,
        left: &Arc<WorkPackageBehaviorFactsV1>,
        a: WorkPackageFactShape<'_>,
        right: &Arc<WorkPackageBehaviorFactsV1>,
        b: WorkPackageFactShape<'_>,
    ) -> Result<bool, Error> {
        use WorkPackageFactShape as Shape;
        Ok(match (a, b) {
            (Shape::Literal(value), other) => self.same_shape_value(right, other, value)?,
            (other, Shape::Literal(value)) => self.same_shape_value(left, other, value)?,
            (Shape::Scenario(a), Shape::Scenario(b)) => {
                self.same_scenario(left, a.id.as_str(), right, b.id.as_str())?
            }
            (Shape::Mapping(a, am), Shape::Mapping(b, bm)) => {
                if am != bm
                    || !self.same_plan_source(
                        left.plan_sources.plan(),
                        a,
                        right.plan_sources.plan(),
                        b,
                        true,
                    )
                {
                    false
                } else {
                    match (&am.applicability, &bm.applicability) {
                        (
                            WorkPackageSourceApplicabilityV1::Applicable { scenario_ids: ai },
                            WorkPackageSourceApplicabilityV1::Applicable { scenario_ids: bi },
                        ) => self.same_scenarios(left, ai, right, bi)?,
                        (
                            WorkPackageSourceApplicabilityV1::NotApplicable { justification: aj },
                            WorkPackageSourceApplicabilityV1::NotApplicable { justification: bj },
                        ) => self.same_non_applicability(left, aj, right, bj)?,
                        _ => false,
                    }
                }
            }
            (Shape::Partition(_, a), Shape::Partition(_, b)) => {
                self.same_partition(left, a.id.as_str(), right, b.id.as_str())?
            }
            (Shape::Decision(a), Shape::Decision(b)) => {
                self.same_decision(left, a.id.as_str(), right, b.id.as_str())?
            }
            (Shape::NonApplicable(a), Shape::NonApplicable(b)) => {
                self.same_non_applicability(left, a, right, b)?
            }
            (Shape::DecisionNonApplicable(ad, aj), Shape::DecisionNonApplicable(bd, bj)) => {
                self.same_decision(left, ad.id.as_str(), right, bd.id.as_str())?
                    && self.same_non_applicability(left, aj, right, bj)?
            }
            (Shape::Interaction(a), Shape::Interaction(b)) => {
                a == b
                    && self.same_projection(
                        left,
                        &WorkPackageFactProjectionV1::InteractionGuarantee(
                            a.interaction_id.clone(),
                        ),
                        right,
                        &WorkPackageFactProjectionV1::InteractionGuarantee(
                            b.interaction_id.clone(),
                        ),
                    )?
                    && self.same_projection(
                        left,
                        &WorkPackageFactProjectionV1::InteractionFullBasis(
                            a.interaction_id.clone(),
                        ),
                        right,
                        &WorkPackageFactProjectionV1::InteractionFullBasis(
                            b.interaction_id.clone(),
                        ),
                    )?
            }
            (Shape::Guarantee(a), Shape::Guarantee(b)) => {
                if a.statement != b.statement
                    || a.verification_ids != b.verification_ids
                    || a.participant_partition_ids.len() != b.participant_partition_ids.len()
                {
                    false
                } else {
                    let mut equal = true;
                    for (ai, bi) in a
                        .participant_partition_ids
                        .iter()
                        .zip(&b.participant_partition_ids)
                    {
                        equal &=
                            Self::same_partition_semantic(left, ai.as_str(), right, bi.as_str())?;
                    }
                    equal
                }
            }
            (Shape::FullBasis(a), Shape::FullBasis(b)) => {
                a == b
                    && self.same_scenarios(left, &a.scenario_ids, right, &b.scenario_ids)?
                    && Self::same_verifications(
                        left,
                        &a.verification_ids,
                        right,
                        &b.verification_ids,
                    )?
            }
            (Shape::Selection(ar, a), Shape::Selection(br, b)) => {
                ar == br && a.iter().map(|row| &row.id).eq(b.iter().map(|row| &row.id))
            }
            (Shape::MethodLimit(a), Shape::MethodLimit(b)) => {
                a == b && self.same_resolved(left, &a.basis, right, &b.basis)?
            }
            (Shape::Unfinished(a), Shape::Unfinished(b)) => {
                if a != b {
                    false
                } else {
                    let av = left
                        .plan_sources
                        .iter()
                        .filter(|row| a.source_ids.contains(&row.id))
                        .collect::<Vec<_>>();
                    let bv = right
                        .plan_sources
                        .iter()
                        .filter(|row| b.source_ids.contains(&row.id))
                        .collect::<Vec<_>>();
                    av.len() == bv.len()
                        && av.iter().zip(&bv).all(|(a, b)| {
                            self.same_plan_source(
                                left.plan_sources.plan(),
                                a,
                                right.plan_sources.plan(),
                                b,
                                true,
                            )
                        })
                }
            }
            // The non-opaque shapes have distinct exact field inventories;
            // decision/interaction applicability share NonApplicable on purpose.
            _ => false,
        })
    }
    fn same_resolved(
        &mut self,
        left: &Arc<WorkPackageBehaviorFactsV1>,
        a: &[WorkPackageBehaviorBasisRefV1],
        right: &Arc<WorkPackageBehaviorFactsV1>,
        b: &[WorkPackageBehaviorBasisRefV1],
    ) -> Result<bool, Error> {
        if a != b {
            return Ok(false);
        }
        let ac = left.contract()?;
        let bc = right.contract()?;
        for (a, b) in a.iter().zip(b) {
            let equal = match (a, b) {
                (
                    WorkPackageBehaviorBasisRefV1::PlanSource { source_id: ai },
                    WorkPackageBehaviorBasisRefV1::PlanSource { source_id: bi },
                ) => {
                    let av = left
                        .plan_sources
                        .iter()
                        .find(|row| &row.id == ai)
                        .ok_or_else(|| invalid("unresolved behavior Plan source"))?;
                    let bv = right
                        .plan_sources
                        .iter()
                        .find(|row| &row.id == bi)
                        .ok_or_else(|| invalid("unresolved behavior Plan source"))?;
                    self.same_plan_source(
                        left.plan_sources.plan(),
                        av,
                        right.plan_sources.plan(),
                        bv,
                        true,
                    )
                }
                (
                    WorkPackageBehaviorBasisRefV1::External { basis_id: ai },
                    WorkPackageBehaviorBasisRefV1::External { basis_id: bi },
                ) => {
                    let av = ac
                        .external_bases
                        .iter()
                        .find(|row| &row.id == ai)
                        .ok_or_else(|| invalid("unresolved external basis"))?;
                    let bv = bc
                        .external_bases
                        .iter()
                        .find(|row| &row.id == bi)
                        .ok_or_else(|| invalid("unresolved external basis"))?;
                    av == bv
                }
                (
                    WorkPackageBehaviorBasisRefV1::ExistingBehavior { basis_id: ai },
                    WorkPackageBehaviorBasisRefV1::ExistingBehavior { basis_id: bi },
                ) => {
                    let av = ac
                        .existing_behavior_bases
                        .iter()
                        .find(|row| &row.id == ai)
                        .ok_or_else(|| invalid("unresolved existing behavior basis"))?;
                    let bv = bc
                        .existing_behavior_bases
                        .iter()
                        .find(|row| &row.id == bi)
                        .ok_or_else(|| invalid("unresolved existing behavior basis"))?;
                    av == bv
                }
                _ => false,
            };
            if !equal {
                return Ok(false);
            }
        }
        Ok(true)
    }
    fn same_scenarios(
        &mut self,
        left: &Arc<WorkPackageBehaviorFactsV1>,
        a: &[ValidatedText],
        right: &Arc<WorkPackageBehaviorFactsV1>,
        b: &[ValidatedText],
    ) -> Result<bool, Error> {
        if a.len() != b.len() {
            return Ok(false);
        }
        for (a, b) in a.iter().zip(b) {
            if !self.same_scenario(left, a.as_str(), right, b.as_str())? {
                return Ok(false);
            }
        }
        Ok(true)
    }
    fn same_scenario(
        &mut self,
        left: &Arc<WorkPackageBehaviorFactsV1>,
        a: &str,
        right: &Arc<WorkPackageBehaviorFactsV1>,
        b: &str,
    ) -> Result<bool, Error> {
        let key = self.fact_key(left, right, a, b);
        if let Some(equal) = self.scenarios.get(&key) {
            return Ok(*equal);
        }
        let av = left.comparison_scenario(a)?;
        let bv = right.comparison_scenario(b)?;
        let mut equal = av == bv
            && self.same_resolved(left, &av.basis, right, &bv.basis)?
            && Self::same_verifications(left, &av.verification_ids, right, &bv.verification_ids)?;
        if equal {
            for (a, b) in av.acceptance_ids.iter().zip(&bv.acceptance_ids) {
                let a = left
                    .candidate
                    .acceptance
                    .iter()
                    .find(|row| &row.id == a)
                    .ok_or_else(|| invalid("unresolved behavior acceptance"))?;
                let b = right
                    .candidate
                    .acceptance
                    .iter()
                    .find(|row| &row.id == b)
                    .ok_or_else(|| invalid("unresolved behavior acceptance"))?;
                if a != b {
                    equal = false;
                    break;
                }
            }
        }
        self.scenarios.insert(key, equal);
        Ok(equal)
    }
    fn same_verifications(
        left: &WorkPackageBehaviorFactsV1,
        a: &[keelume_model::VerificationId],
        right: &WorkPackageBehaviorFactsV1,
        b: &[keelume_model::VerificationId],
    ) -> Result<bool, Error> {
        if a.len() != b.len() {
            return Ok(false);
        }
        for (a, b) in a.iter().zip(b) {
            let a = left
                .candidate
                .verifications
                .iter()
                .find(|row| &row.id == a)
                .ok_or_else(|| invalid("unresolved behavior Verification"))?;
            let b = right
                .candidate
                .verifications
                .iter()
                .find(|row| &row.id == b)
                .ok_or_else(|| invalid("unresolved behavior Verification"))?;
            if a != b {
                return Ok(false);
            }
        }
        Ok(true)
    }
    fn same_non_applicability(
        &mut self,
        left: &Arc<WorkPackageBehaviorFactsV1>,
        a: &WorkPackageNonApplicabilityV1,
        right: &Arc<WorkPackageBehaviorFactsV1>,
        b: &WorkPackageNonApplicabilityV1,
    ) -> Result<bool, Error> {
        Ok(a == b
            && self.same_resolved(left, &a.basis, right, &b.basis)?
            && self.same_scenarios(
                left,
                &a.witness_scenario_ids,
                right,
                &b.witness_scenario_ids,
            )?)
    }
    fn same_partition_semantic(
        left: &WorkPackageBehaviorFactsV1,
        a: &str,
        right: &WorkPackageBehaviorFactsV1,
        b: &str,
    ) -> Result<bool, Error> {
        let (ad, ap) = left.partition(a)?;
        let (bd, bp) = right.partition(b)?;
        Ok(ad.id == bd.id && ad.statement == bd.statement && ap == bp)
    }
    fn same_partition(
        &mut self,
        left: &Arc<WorkPackageBehaviorFactsV1>,
        a: &str,
        right: &Arc<WorkPackageBehaviorFactsV1>,
        b: &str,
    ) -> Result<bool, Error> {
        let key = self.fact_key(left, right, a, b);
        if let Some(equal) = self.partitions.get(&key) {
            return Ok(*equal);
        }
        let (_, ap) = left.partition(a)?;
        let (_, bp) = right.partition(b)?;
        let equal = Self::same_partition_semantic(left, a, right, b)?
            && self.same_scenarios(left, &ap.scenario_ids, right, &bp.scenario_ids)?;
        self.partitions.insert(key, equal);
        Ok(equal)
    }
    fn same_decision(
        &mut self,
        left: &Arc<WorkPackageBehaviorFactsV1>,
        a: &str,
        right: &Arc<WorkPackageBehaviorFactsV1>,
        b: &str,
    ) -> Result<bool, Error> {
        let key = self.fact_key(left, right, a, b);
        if let Some(equal) = self.decisions.get(&key) {
            return Ok(*equal);
        }
        let ad = left.decision(a)?;
        let bd = right.decision(b)?;
        let mut equal = ad == bd;
        if equal {
            for (ap, bp) in ad.partitions.iter().zip(&bd.partitions) {
                if !self.same_partition(left, ap.id.as_str(), right, bp.id.as_str())? {
                    equal = false;
                    break;
                }
            }
        }
        self.decisions.insert(key, equal);
        Ok(equal)
    }
}

impl WorkPackageFactsPairEq {
    fn value_fields(value: &Value, fields: &[&str]) -> bool {
        value.as_object().is_some_and(|object| {
            object.len() == fields.len() && fields.iter().all(|field| object.contains_key(*field))
        })
    }

    // Only complete, finite typed originals enter here; never a behavior basis,
    // Plan basis, source row or another implicitly expanded owner wrapper.
    fn declaration_value<T: Serialize + ?Sized>(
        original: &T,
        value: &Value,
    ) -> Result<bool, Error> {
        serde_json::to_value(original)
            .map(|original| original == *value)
            .map_err(|error| invalid(error.to_string()))
    }

    fn work_package_ids_value(ids: &[keelume_model::WorkPackageId], value: &Value) -> bool {
        value.as_array().is_some_and(|values| {
            ids.len() == values.len()
                && ids
                    .iter()
                    .zip(values)
                    .all(|(id, value)| value.as_str() == Some(id.as_str()))
        })
    }

    fn plan_content_value(
        facts: &WorkPackagePlanFactsV2,
        source: &PlanCommitmentSourceV1,
        value: &Value,
    ) -> bool {
        if source.key["kind"] != "responsibility_source" {
            return source.content == *value;
        }
        let Ok(endpoint) = facts.endpoint() else {
            return false;
        };
        let Some(assignment) = endpoint.assignment(source) else {
            return false;
        };
        if !Self::value_fields(
            value,
            &[
                "content",
                "owner_work_package_id",
                "required_support",
                "scope",
            ],
        ) || value["content"] != source.content["content"]
            || value["owner_work_package_id"].as_str()
                != Some(assignment.owner_work_package_id.as_str())
            || !Self::work_package_ids_value(&assignment.scope, &value["scope"])
        {
            return false;
        }
        let support = &value["required_support"];
        match &assignment.required_support {
            keelume_model::PlanResponsibilitySupportV1::AllWorkPackages => {
                Self::value_fields(support, &["kind"]) && support["kind"] == "all_work_packages"
            }
            keelume_model::PlanResponsibilitySupportV1::WorkPackages { work_package_ids } => {
                Self::value_fields(support, &["kind", "work_package_ids"])
                    && support["kind"] == "work_packages"
                    && Self::work_package_ids_value(work_package_ids, &support["work_package_ids"])
            }
        }
    }

    fn plan_original_value(
        facts: &WorkPackagePlanFactsV2,
        source: &PlanCommitmentSourceV1,
        value: &Value,
    ) -> bool {
        Self::value_fields(value, &["id", "key", "content", "root"])
            && value["id"] == json!(source.id)
            && value["key"] == source.key
            && Self::plan_content_value(facts, source, &value["content"])
            && value["root"] == json!(source.root)
    }

    fn same_basis_value(
        &mut self,
        basis: &WorkPackageBehaviorBasisV1,
        value: &Value,
    ) -> Result<bool, Error> {
        Ok(match basis {
            WorkPackageBehaviorBasisV1::Literal(original) => original.as_ref() == value,
            WorkPackageBehaviorBasisV1::PlanSource { facts, source_id } => {
                let source = Self::plan_source(facts, source_id)?;
                Self::value_fields(value, &["source_id", "content"])
                    && value["source_id"] == json!(source.id)
                    && Self::plan_content_value(facts, source, &value["content"])
            }
            WorkPackageBehaviorBasisV1::Fact { facts, projection } => {
                self.same_shape_value(facts, facts.comparison_shape(projection)?, value)?
            }
            WorkPackageBehaviorBasisV1::CommitmentDelta {
                lineage_root,
                delta,
                correspondence,
            } => {
                Self::value_fields(value, &["lineage_root", "delta", "correspondence"])
                    && value["lineage_root"] == json!(lineage_root)
                    && Self::declaration_value(correspondence.as_ref(), &value["correspondence"])?
                    && Self::value_fields(
                        &value["delta"],
                        &[
                            "before_sources",
                            "after_sources",
                            "changed_before",
                            "changed_after",
                            "root",
                        ],
                    )
                    && value["delta"]["changed_before"] == json!(delta.changed_before)
                    && value["delta"]["changed_after"] == json!(delta.changed_after)
                    && value["delta"]["root"] == json!(delta.root)
                    && self
                        .same_rows_value(&delta.before_sources, &value["delta"]["before_sources"])?
                    && self
                        .same_rows_value(&delta.after_sources, &value["delta"]["after_sources"])?
            }
        })
    }

    fn same_rows_value(
        &mut self,
        rows: &[WorkPackageCommitmentSourceV1],
        value: &Value,
    ) -> Result<bool, Error> {
        let Some(values) = value.as_array() else {
            return Ok(false);
        };
        if rows.len() != values.len() {
            return Ok(false);
        }
        for (row, value) in rows.iter().zip(values) {
            if !Self::value_fields(value, &["id", "key", "content", "relevant", "review_keys"])
                || value["id"] != json!(row.id)
                || value["key"] != row.key
                || value["relevant"] != json!(row.relevant)
                || value["review_keys"] != json!(row.review_keys)
                || !self.same_basis_value(&row.content, &value["content"])?
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn same_shape_value(
        &mut self,
        facts: &Arc<WorkPackageBehaviorFactsV1>,
        shape: WorkPackageFactShape<'_>,
        value: &Value,
    ) -> Result<bool, Error> {
        use WorkPackageFactShape as Shape;
        Ok(match shape {
            Shape::Literal(original) => original == value,
            Shape::Scenario(scenario) => {
                self.same_scenario_value(facts, scenario.id.as_str(), value)?
            }
            Shape::Mapping(source, mapping) => match &mapping.applicability {
                WorkPackageSourceApplicabilityV1::Applicable { scenario_ids } => {
                    Self::value_fields(value, &["source", "mapping", "scenarios"])
                        && Self::plan_original_value(
                            facts.plan_sources.plan(),
                            source,
                            &value["source"],
                        )
                        && Self::declaration_value(mapping, &value["mapping"])?
                        && self.same_scenarios_value(facts, scenario_ids, &value["scenarios"])?
                }
                WorkPackageSourceApplicabilityV1::NotApplicable { justification } => {
                    Self::value_fields(value, &["source", "mapping", "justification"])
                        && Self::plan_original_value(
                            facts.plan_sources.plan(),
                            source,
                            &value["source"],
                        )
                        && Self::declaration_value(mapping, &value["mapping"])?
                        && self.same_non_applicability_value(
                            facts,
                            justification,
                            &value["justification"],
                        )?
                }
            },
            Shape::Partition(decision, partition) => {
                self.same_partition_value(facts, decision, partition, value)?
            }
            Shape::Decision(decision) => self.same_decision_value(facts, decision, value)?,
            Shape::NonApplicable(justification) => {
                self.same_non_applicability_value(facts, justification, value)?
            }
            Shape::DecisionNonApplicable(decision, justification) => {
                Self::value_fields(value, &["decision", "justification"])
                    && self.same_decision_value(facts, decision, &value["decision"])?
                    && self.same_non_applicability_value(
                        facts,
                        justification,
                        &value["justification"],
                    )?
            }
            Shape::Interaction(roots) => {
                Self::value_fields(
                    value,
                    &[
                        "interaction_id",
                        "guarantee",
                        "guarantee_root",
                        "full_basis",
                        "full_basis_root",
                    ],
                ) && value["interaction_id"] == json!(roots.interaction_id)
                    && value["guarantee_root"] == json!(roots.guarantee_root)
                    && value["full_basis_root"] == json!(roots.full_basis_root)
                    && self.same_shape_value(
                        facts,
                        Shape::Guarantee(facts.interaction(roots.interaction_id.as_str())?),
                        &value["guarantee"],
                    )?
                    && self.same_shape_value(
                        facts,
                        Shape::FullBasis(facts.interaction(roots.interaction_id.as_str())?),
                        &value["full_basis"],
                    )?
            }
            Shape::Guarantee(interaction) => {
                if !Self::value_fields(value, &["statement", "partitions", "verification_ids"])
                    || value["statement"] != json!(interaction.statement)
                    || value["verification_ids"] != json!(interaction.verification_ids)
                {
                    false
                } else if let Some(values) = value["partitions"].as_array() {
                    let mut equal = values.len() == interaction.participant_partition_ids.len();
                    if equal {
                        for (id, value) in interaction.participant_partition_ids.iter().zip(values)
                        {
                            let (decision, partition) = facts.partition(id.as_str())?;
                            if !Self::same_partition_semantic_value(decision, partition, value)? {
                                equal = false;
                                break;
                            }
                        }
                    }
                    equal
                } else {
                    false
                }
            }
            Shape::FullBasis(interaction) => {
                Self::value_fields(value, &["declaration", "scenarios", "verification"])
                    && Self::declaration_value(interaction, &value["declaration"])?
                    && self.same_scenarios_value(
                        facts,
                        &interaction.scenario_ids,
                        &value["scenarios"],
                    )?
                    && Self::same_verifications_value(
                        facts,
                        &interaction.verification_ids,
                        &value["verification"],
                    )?
            }
            Shape::Selection(rationale, interactions) => {
                Self::value_fields(value, &["rationale", "interaction_ids"])
                    && value["rationale"] == json!(rationale)
                    && value["interaction_ids"]
                        == json!(interactions.iter().map(|row| &row.id).collect::<Vec<_>>())
            }
            Shape::MethodLimit(limit) => {
                Self::value_fields(value, &["declaration", "basis"])
                    && Self::declaration_value(limit, &value["declaration"])?
                    && self.same_resolved_value(facts, &limit.basis, &value["basis"])?
            }
            Shape::Unfinished(unfinished) => {
                if !Self::value_fields(value, &["declaration", "sources"])
                    || !Self::declaration_value(unfinished, &value["declaration"])?
                {
                    false
                } else if let Some(values) = value["sources"].as_array() {
                    let sources = facts
                        .plan_sources
                        .iter()
                        .filter(|row| unfinished.source_ids.contains(&row.id))
                        .collect::<Vec<_>>();
                    sources.len() == values.len()
                        && sources.iter().zip(values).all(|(source, value)| {
                            Self::plan_original_value(facts.plan_sources.plan(), source, value)
                        })
                } else {
                    false
                }
            }
        })
    }

    fn same_resolved_value(
        &mut self,
        facts: &Arc<WorkPackageBehaviorFactsV1>,
        refs: &[WorkPackageBehaviorBasisRefV1],
        value: &Value,
    ) -> Result<bool, Error> {
        let Some(values) = value.as_array() else {
            return Ok(false);
        };
        if refs.len() != values.len() {
            return Ok(false);
        }
        let contract = facts.contract()?;
        for (reference, value) in refs.iter().zip(values) {
            if !Self::value_fields(value, &["reference", "original"])
                || !Self::declaration_value(reference, &value["reference"])?
            {
                return Ok(false);
            }
            let equal = match reference {
                WorkPackageBehaviorBasisRefV1::PlanSource { source_id } => {
                    let original = facts
                        .plan_sources
                        .iter()
                        .find(|row| &row.id == source_id)
                        .ok_or_else(|| invalid("unresolved behavior Plan source"))?;
                    Self::plan_original_value(
                        facts.plan_sources.plan(),
                        original,
                        &value["original"],
                    )
                }
                WorkPackageBehaviorBasisRefV1::External { basis_id } => {
                    let original = contract
                        .external_bases
                        .iter()
                        .find(|row| &row.id == basis_id)
                        .ok_or_else(|| invalid("unresolved external basis"))?;
                    Self::declaration_value(original, &value["original"])?
                }
                WorkPackageBehaviorBasisRefV1::ExistingBehavior { basis_id } => {
                    let original = contract
                        .existing_behavior_bases
                        .iter()
                        .find(|row| &row.id == basis_id)
                        .ok_or_else(|| invalid("unresolved existing behavior basis"))?;
                    Self::declaration_value(original, &value["original"])?
                }
            };
            if !equal {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn same_scenarios_value(
        &mut self,
        facts: &Arc<WorkPackageBehaviorFactsV1>,
        ids: &[ValidatedText],
        value: &Value,
    ) -> Result<bool, Error> {
        let Some(values) = value.as_array() else {
            return Ok(false);
        };
        if ids.len() != values.len() {
            return Ok(false);
        }
        for (id, value) in ids.iter().zip(values) {
            if !self.same_scenario_value(facts, id.as_str(), value)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn same_scenario_value(
        &mut self,
        facts: &Arc<WorkPackageBehaviorFactsV1>,
        id: &str,
        value: &Value,
    ) -> Result<bool, Error> {
        if !Self::value_fields(value, &["scenario", "basis", "acceptance", "verification"]) {
            return Ok(false);
        }
        let scenario = facts.comparison_scenario(id)?;
        if !Self::declaration_value(scenario, &value["scenario"])?
            || !self.same_resolved_value(facts, &scenario.basis, &value["basis"])?
            || !Self::same_verifications_value(
                facts,
                &scenario.verification_ids,
                &value["verification"],
            )?
        {
            return Ok(false);
        }
        let Some(values) = value["acceptance"].as_array() else {
            return Ok(false);
        };
        if scenario.acceptance_ids.len() != values.len() {
            return Ok(false);
        }
        for (id, value) in scenario.acceptance_ids.iter().zip(values) {
            let original = facts
                .candidate
                .acceptance
                .iter()
                .find(|row| &row.id == id)
                .ok_or_else(|| invalid("unresolved behavior acceptance"))?;
            if !Self::declaration_value(original, value)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn same_verifications_value(
        facts: &WorkPackageBehaviorFactsV1,
        ids: &[keelume_model::VerificationId],
        value: &Value,
    ) -> Result<bool, Error> {
        let Some(values) = value.as_array() else {
            return Ok(false);
        };
        if ids.len() != values.len() {
            return Ok(false);
        }
        for (id, value) in ids.iter().zip(values) {
            let original = facts
                .candidate
                .verifications
                .iter()
                .find(|row| &row.id == id)
                .ok_or_else(|| invalid("unresolved behavior Verification"))?;
            if !Self::declaration_value(original, value)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn same_non_applicability_value(
        &mut self,
        facts: &Arc<WorkPackageBehaviorFactsV1>,
        original: &WorkPackageNonApplicabilityV1,
        value: &Value,
    ) -> Result<bool, Error> {
        Ok(
            Self::value_fields(value, &["declaration", "basis", "witnesses"])
                && Self::declaration_value(original, &value["declaration"])?
                && self.same_resolved_value(facts, &original.basis, &value["basis"])?
                && self.same_scenarios_value(
                    facts,
                    &original.witness_scenario_ids,
                    &value["witnesses"],
                )?,
        )
    }

    fn same_partition_semantic_value(
        decision: &WorkPackageBehaviorDecisionV1,
        partition: &WorkPackageBehaviorPartitionV1,
        value: &Value,
    ) -> Result<bool, Error> {
        Ok(
            Self::value_fields(value, &["decision_id", "decision_statement", "partition"])
                && value["decision_id"] == json!(decision.id)
                && value["decision_statement"] == json!(decision.statement)
                && Self::declaration_value(partition, &value["partition"])?,
        )
    }

    fn same_partition_value(
        &mut self,
        facts: &Arc<WorkPackageBehaviorFactsV1>,
        decision: &WorkPackageBehaviorDecisionV1,
        partition: &WorkPackageBehaviorPartitionV1,
        value: &Value,
    ) -> Result<bool, Error> {
        Ok(Self::value_fields(value, &["semantic", "witnesses"])
            && Self::same_partition_semantic_value(decision, partition, &value["semantic"])?
            && self.same_scenarios_value(facts, &partition.scenario_ids, &value["witnesses"])?)
    }

    fn same_decision_value(
        &mut self,
        facts: &Arc<WorkPackageBehaviorFactsV1>,
        decision: &WorkPackageBehaviorDecisionV1,
        value: &Value,
    ) -> Result<bool, Error> {
        if !Self::value_fields(value, &["decision", "partitions"])
            || !Self::declaration_value(decision, &value["decision"])?
        {
            return Ok(false);
        }
        let Some(values) = value["partitions"].as_array() else {
            return Ok(false);
        };
        if decision.partitions.len() != values.len() {
            return Ok(false);
        }
        for (partition, value) in decision.partitions.iter().zip(values) {
            if !self.same_partition_value(facts, decision, partition, value)? {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

impl WorkPackageBehaviorFactsV1 {
    pub(super) fn new(
        candidate: WorkPackageSpecRevision,
        plan_sources: WorkPackagePlanSourcesV4,
        objective_risk: Value,
        interaction_roots: Vec<WorkPackageInteractionRootsV1>,
    ) -> Result<Arc<Self>, Error> {
        let facts = Self {
            candidate,
            plan_sources,
            objective_risk,
            interaction_roots,
        };
        facts.validate_inputs()?;
        Ok(Arc::new(facts))
    }

    pub(super) fn current_value(&self) -> Value {
        json!({"candidate":self.candidate,"plan_sources":self.plan_sources.current_value(),
            "objective_risk":self.objective_risk,"interaction_roots":self.interaction_roots})
    }

    pub(super) fn from_value(
        value: &Value,
        table: &WorkPackagePlanFactsTableV4,
    ) -> Result<Arc<Self>, Error> {
        let row = object(
            value,
            &[
                "candidate",
                "plan_sources",
                "objective_risk",
                "interaction_roots",
            ],
        )?;
        let candidate = WorkPackageSpecRevision::from_live_json_v1(&bytes(&row["candidate"])?)
            .map_err(|error| invalid(error.to_string()))?;
        if json!(candidate) != row["candidate"] {
            return Err(invalid(
                "current behavior candidate is not losslessly typed",
            ));
        }
        let plan_sources = WorkPackagePlanSourcesV4::from_value(
            &row["plan_sources"],
            table,
            &candidate.work_package_id,
        )?;
        let interaction_roots = array(&row["interaction_roots"])?
            .iter()
            .map(|value| {
                let row = object(
                    value,
                    &["interaction_id", "guarantee_root", "full_basis_root"],
                )?;
                Ok(WorkPackageInteractionRootsV1 {
                    interaction_id: SemanticInteractionId::new(string(&row["interaction_id"])?)
                        .map_err(|error| invalid(error.to_string()))?,
                    guarantee_root: digest(&row["guarantee_root"])?,
                    full_basis_root: digest(&row["full_basis_root"])?,
                })
            })
            .collect::<Result<Vec<_>, Error>>()?;
        Self::new(
            candidate,
            plan_sources,
            row["objective_risk"].clone(),
            interaction_roots,
        )
    }

    fn contract(&self) -> Result<&WorkPackageBehaviorContractV1, Error> {
        self.candidate
            .behavior_contract
            .as_ref()
            .ok_or_else(|| invalid("behavior facts require the original behavior contract"))
    }

    fn presentation_value(&self, scope: &str, plan_sources: Vec<Value>) -> Result<Value, Error> {
        let scenarios = self
            .contract()?
            .scenarios
            .iter()
            .map(|row| self.scenario_value(row.id.as_str(), Some(scope)))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(
            json!({"originals":{"candidate":self.candidate,"plan_sources":plan_sources,
            "objective_risk":self.objective_risk,"interaction_roots":self.interaction_roots},"scenarios":scenarios}),
        )
    }

    fn scenario(&self, id: &str, scope: Option<&str>) -> Result<Value, Error> {
        if let Some(scope) = scope {
            let index = self
                .contract()?
                .scenarios
                .iter()
                .position(|row| row.id.as_str() == id)
                .ok_or_else(|| invalid("unknown behavior fact scenario"))?;
            return Ok(local_reference(format!("{scope}/scenarios/{index}")));
        }
        self.scenario_value(id, None)
    }

    fn scenario_value(&self, id: &str, scope: Option<&str>) -> Result<Value, Error> {
        let contract = self.contract()?;
        let (scenario_index, scenario) = contract
            .scenarios
            .iter()
            .enumerate()
            .find(|(_, row)| row.id.as_str() == id)
            .ok_or_else(|| invalid("unknown behavior fact scenario"))?;
        let acceptance = scenario
            .acceptance_ids
            .iter()
            .map(|id| {
                self.candidate
                    .acceptance
                    .iter()
                    .enumerate()
                    .find(|(_, row)| &row.id == id)
                    .ok_or_else(|| invalid("unknown behavior fact acceptance"))
                    .and_then(|(index, row)| {
                        fact_leaf(scope, &format!("candidate/acceptance/{index}"), row)
                    })
            })
            .collect::<Result<Vec<_>, _>>()?;
        let verification = scenario
            .verification_ids
            .iter()
            .map(|id| {
                self.candidate
                    .verifications
                    .iter()
                    .enumerate()
                    .find(|(_, row)| &row.id == id)
                    .ok_or_else(|| invalid("unknown behavior fact Verification"))
                    .and_then(|(index, row)| {
                        fact_leaf(scope, &format!("candidate/verifications/{index}"), row)
                    })
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(
            json!({"scenario":fact_leaf(scope, &format!("candidate/behavior_contract/scenarios/{scenario_index}"), scenario)?,
            "basis":resolve_basis_in(&scenario.basis,self.plan_sources.iter(),self.plan_sources.plan(),contract,scope)?,
            "acceptance":acceptance,"verification":verification}),
        )
    }

    fn scenarios(&self, ids: &[ValidatedText], scope: Option<&str>) -> Result<Vec<Value>, Error> {
        ids.iter()
            .map(|id| self.scenario(id.as_str(), scope))
            .collect()
    }

    fn non_applicability(
        &self,
        value: &WorkPackageNonApplicabilityV1,
        scope: Option<&str>,
    ) -> Result<Value, Error> {
        Ok(json!({"declaration":value,
            "basis":resolve_basis_in(&value.basis,self.plan_sources.iter(),self.plan_sources.plan(),self.contract()?,scope)?,
            "witnesses":self.scenarios(&value.witness_scenario_ids,scope)?}))
    }

    fn decision(&self, id: &str) -> Result<&WorkPackageBehaviorDecisionV1, Error> {
        if let WorkPackageBehaviorDecisionsV1::Applicable { decisions } =
            &self.contract()?.decisions
        {
            return decisions
                .iter()
                .find(|row| row.id.as_str() == id)
                .ok_or_else(|| invalid("unknown behavior fact decision"));
        }
        Err(invalid("behavior fact decisions are not applicable"))
    }

    fn partition(
        &self,
        id: &str,
    ) -> Result<
        (
            &WorkPackageBehaviorDecisionV1,
            &WorkPackageBehaviorPartitionV1,
        ),
        Error,
    > {
        if let WorkPackageBehaviorDecisionsV1::Applicable { decisions } =
            &self.contract()?.decisions
        {
            return decisions
                .iter()
                .find_map(|decision| {
                    decision
                        .partitions
                        .iter()
                        .find(|row| row.id.as_str() == id)
                        .map(|partition| (decision, partition))
                })
                .ok_or_else(|| invalid("unknown behavior fact partition"));
        }
        Err(invalid("behavior fact decisions are not applicable"))
    }

    fn partition_semantic(&self, id: &str) -> Result<Value, Error> {
        let (decision, partition) = self.partition(id)?;
        Ok(
            json!({"decision_id":decision.id,"decision_statement":decision.statement,"partition":partition}),
        )
    }

    fn partition_value(&self, id: &str, scope: Option<&str>) -> Result<Value, Error> {
        let (_, partition) = self.partition(id)?;
        Ok(
            json!({"semantic":self.partition_semantic(id)?,"witnesses":self.scenarios(&partition.scenario_ids,scope)?}),
        )
    }

    fn decision_value(&self, id: &str, scope: Option<&str>) -> Result<Value, Error> {
        let decision = self.decision(id)?;
        let partitions = decision
            .partitions
            .iter()
            .map(|row| self.partition_value(row.id.as_str(), scope))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(json!({"decision":decision,"partitions":partitions}))
    }

    fn interaction(&self, id: &str) -> Result<&WorkPackageBehaviorInteractionV1, Error> {
        if let WorkPackageBehaviorInteractionsV1::Applicable { interactions, .. } =
            &self.contract()?.interactions
        {
            return interactions
                .iter()
                .find(|row| row.id.as_str() == id)
                .ok_or_else(|| invalid("unknown behavior fact interaction"));
        }
        Err(invalid("behavior fact interactions are not applicable"))
    }

    fn interaction_guarantee(&self, id: &str) -> Result<Value, Error> {
        let interaction = self.interaction(id)?;
        let partitions = interaction
            .participant_partition_ids
            .iter()
            .map(|id| self.partition_semantic(id.as_str()))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(
            json!({"statement":interaction.statement,"partitions":partitions,
            "verification_ids":interaction.verification_ids}),
        )
    }

    fn interaction_full_basis(&self, id: &str, scope: Option<&str>) -> Result<Value, Error> {
        let interaction = self.interaction(id)?;
        let verification = interaction
            .verification_ids
            .iter()
            .map(|id| {
                self.candidate
                    .verifications
                    .iter()
                    .enumerate()
                    .find(|(_, row)| &row.id == id)
                    .ok_or_else(|| invalid("unknown behavior fact interaction Verification"))
                    .and_then(|(index, row)| {
                        fact_leaf(scope, &format!("candidate/verifications/{index}"), row)
                    })
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(
            json!({"declaration":interaction,"scenarios":self.scenarios(&interaction.scenario_ids,scope)?,
            "verification":verification}),
        )
    }

    fn validate_key(&self, key: &Value) -> Result<(), Error> {
        let contract = self.contract()?;
        let kind = key
            .get("kind")
            .and_then(Value::as_str)
            .ok_or_else(|| invalid("behavior fact obligation kind is absent"))?;
        match kind {
            "scenario"
            | "plan_source"
            | "partition"
            | "decision"
            | "decision_interaction_applicability"
            | "interaction" => {
                let row = object(key, &["kind", "id"])?;
                let id = string(&row["id"])?;
                let present = match kind {
                    "scenario" => contract.scenarios.iter().any(|row| row.id.as_str() == id),
                    "plan_source" => self.plan_sources.iter().any(|row| row.id.as_str() == id),
                    "partition" => self.partition(id).is_ok(),
                    "decision" => self.decision(id).is_ok(),
                    "decision_interaction_applicability" => {
                        self.decision(id).is_ok()
                            && matches!(
                                &contract.interactions,
                                WorkPackageBehaviorInteractionsV1::NotApplicable { .. }
                            )
                    }
                    "interaction" => self.interaction(id).is_ok(),
                    _ => unreachable!(),
                };
                if !present {
                    return Err(invalid("behavior fact obligation reference is absent"));
                }
            }
            "method_limit" => {
                let row = object(key, &["kind", "out_of_scope"])?;
                let value = string(&row["out_of_scope"])?;
                if !contract
                    .method_limits
                    .iter()
                    .any(|row| row.out_of_scope.as_str() == value)
                {
                    return Err(invalid("unknown behavior fact method limit"));
                }
            }
            "unfinished_capability" => {
                let row = object(key, &["kind", "statement"])?;
                let value = string(&row["statement"])?;
                if !contract
                    .unfinished_capabilities
                    .iter()
                    .any(|row| row.statement.as_str() == value)
                {
                    return Err(invalid("unknown behavior fact unfinished capability"));
                }
            }
            "decision_applicability"
            | "interaction_applicability"
            | "interaction_selection"
            | "objective_risk" => {
                object(key, &["kind"])?;
                let applicable = match kind {
                    "decision_applicability" => matches!(
                        &contract.decisions,
                        WorkPackageBehaviorDecisionsV1::NotApplicable { .. }
                    ),
                    "interaction_applicability" => matches!(
                        &contract.interactions,
                        WorkPackageBehaviorInteractionsV1::NotApplicable { .. }
                    ),
                    "interaction_selection" => matches!(
                        &contract.interactions,
                        WorkPackageBehaviorInteractionsV1::Applicable { .. }
                    ),
                    "objective_risk" => true,
                    _ => unreachable!(),
                };
                if !applicable {
                    return Err(invalid("behavior fact obligation category does not apply"));
                }
            }
            _ => return Err(invalid("unsupported behavior fact obligation")),
        }
        Ok(())
    }

    pub(super) fn validate_projection(
        &self,
        projection: &WorkPackageFactProjectionV1,
    ) -> Result<(), Error> {
        match projection {
            WorkPackageFactProjectionV1::Obligation(key) => self.validate_key(key),
            WorkPackageFactProjectionV1::InteractionGuarantee(id)
            | WorkPackageFactProjectionV1::InteractionFullBasis(id) => {
                self.interaction(id.as_str())?;
                Ok(())
            }
        }
    }

    pub(super) fn projection_value(
        &self,
        projection: &WorkPackageFactProjectionV1,
    ) -> Result<Value, Error> {
        self.projection_value_in(projection, None)
    }

    fn projection_value_in(
        &self,
        projection: &WorkPackageFactProjectionV1,
        scope: Option<&str>,
    ) -> Result<Value, Error> {
        self.validate_projection(projection)?;
        match projection {
            WorkPackageFactProjectionV1::Obligation(key) => self.obligation_value(key, scope),
            WorkPackageFactProjectionV1::InteractionGuarantee(id) => {
                self.interaction_guarantee(id.as_str())
            }
            WorkPackageFactProjectionV1::InteractionFullBasis(id) => {
                self.interaction_full_basis(id.as_str(), scope)
            }
        }
    }

    fn obligation_value(&self, key: &Value, scope: Option<&str>) -> Result<Value, Error> {
        let contract = self.contract()?;
        let id = || string(&key["id"]);
        match string(&key["kind"])? {
            "scenario" => self.scenario(id()?, scope),
            "plan_source" => {
                let id = id()?;
                let (source_index, source) = self
                    .plan_sources
                    .iter()
                    .enumerate()
                    .find(|(_, row)| row.id.as_str() == id)
                    .ok_or_else(|| invalid("unknown behavior fact Plan source"))?;
                let mapping = contract
                    .sources
                    .iter()
                    .find(|row| row.source_id == source.id)
                    .ok_or_else(|| invalid("behavior fact source mapping is absent"))?;
                match &mapping.applicability {
                    WorkPackageSourceApplicabilityV1::Applicable { scenario_ids } => Ok(
                        json!({"source":plan_fact_leaf(scope,&format!("plan_sources/{source_index}"),self.plan_sources.plan(),source)?,"mapping":mapping,"scenarios":self.scenarios(scenario_ids,scope)?}),
                    ),
                    WorkPackageSourceApplicabilityV1::NotApplicable { justification } => Ok(
                        json!({"source":plan_fact_leaf(scope,&format!("plan_sources/{source_index}"),self.plan_sources.plan(),source)?,"mapping":mapping,"justification":self.non_applicability(justification,scope)?}),
                    ),
                }
            }
            "partition" => self.partition_value(id()?, scope),
            "decision" => self.decision_value(id()?, scope),
            "decision_applicability" => match &contract.decisions {
                WorkPackageBehaviorDecisionsV1::NotApplicable { justification } => {
                    self.non_applicability(justification, scope)
                }
                _ => Err(invalid("decision applicability category mismatch")),
            },
            "interaction_applicability" => match &contract.interactions {
                WorkPackageBehaviorInteractionsV1::NotApplicable { justification } => {
                    self.non_applicability(justification, scope)
                }
                _ => Err(invalid("interaction applicability category mismatch")),
            },
            "decision_interaction_applicability" => match &contract.interactions {
                WorkPackageBehaviorInteractionsV1::NotApplicable { justification } => Ok(
                    json!({"decision":self.decision_value(id()?,scope)?,"justification":self.non_applicability(justification,scope)?}),
                ),
                _ => Err(invalid(
                    "decision interaction applicability category mismatch",
                )),
            },
            "interaction" => {
                let id = id()?;
                let roots = self
                    .interaction_roots
                    .iter()
                    .find(|row| row.interaction_id.as_str() == id)
                    .ok_or_else(|| invalid("behavior fact interaction roots are absent"))?;
                Ok(json!({"interaction_id":roots.interaction_id,
                    "guarantee":self.interaction_guarantee(id)?,"guarantee_root":roots.guarantee_root,
                    "full_basis":self.interaction_full_basis(id,scope)?,"full_basis_root":roots.full_basis_root}))
            }
            "interaction_selection" => match &contract.interactions {
                WorkPackageBehaviorInteractionsV1::Applicable {
                    interactions,
                    selection_rationale,
                } => Ok(
                    json!({"rationale":selection_rationale,"interaction_ids":interactions.iter().map(|row| &row.id).collect::<Vec<_>>()}),
                ),
                _ => Err(invalid("interaction selection category mismatch")),
            },
            "method_limit" => {
                let value = string(&key["out_of_scope"])?;
                let limit = contract
                    .method_limits
                    .iter()
                    .find(|row| row.out_of_scope.as_str() == value)
                    .ok_or_else(|| invalid("unknown behavior fact method limit"))?;
                Ok(
                    json!({"declaration":limit,"basis":resolve_basis_in(&limit.basis,self.plan_sources.iter(),self.plan_sources.plan(),contract,scope)?}),
                )
            }
            "unfinished_capability" => {
                let value = string(&key["statement"])?;
                let unfinished = contract
                    .unfinished_capabilities
                    .iter()
                    .find(|row| row.statement.as_str() == value)
                    .ok_or_else(|| invalid("unknown behavior fact unfinished capability"))?;
                Ok(
                    json!({"declaration":unfinished,"sources":self.plan_sources.iter().enumerate()
                    .filter(|(_, row)| unfinished.source_ids.contains(&row.id))
                    .map(|(index,row)|plan_fact_leaf(scope,&format!("plan_sources/{index}"),self.plan_sources.plan(),row))
                    .collect::<Result<Vec<_>,Error>>()?}),
                )
            }
            "objective_risk" => fact_leaf(scope, "objective_risk", &self.objective_risk),
            _ => Err(invalid("unsupported behavior fact obligation")),
        }
    }

    fn validate_inputs(&self) -> Result<(), Error> {
        let contract = self.contract()?;
        if self.candidate.semantic_inventory.is_some() {
            return Err(invalid("live behavior facts reject semantic_inventory"));
        }
        let unique = |values: Vec<&str>| -> Result<(), Error> {
            if values.iter().copied().collect::<BTreeSet<_>>().len() != values.len() {
                return Err(invalid("duplicate behavior fact identifier"));
            }
            Ok(())
        };
        unique(
            self.plan_sources
                .iter()
                .map(|row| row.id.as_str())
                .collect(),
        )?;
        unique(
            contract
                .sources
                .iter()
                .map(|row| row.source_id.as_str())
                .collect(),
        )?;
        unique(
            contract
                .scenarios
                .iter()
                .map(|row| row.id.as_str())
                .collect(),
        )?;
        unique(
            contract
                .external_bases
                .iter()
                .map(|row| row.id.as_str())
                .collect(),
        )?;
        unique(
            contract
                .existing_behavior_bases
                .iter()
                .map(|row| row.id.as_str())
                .collect(),
        )?;
        unique(
            self.candidate
                .acceptance
                .iter()
                .map(|row| row.id.as_str())
                .collect(),
        )?;
        unique(
            self.candidate
                .verifications
                .iter()
                .map(|row| row.id.as_str())
                .collect(),
        )?;
        let sources = self
            .plan_sources
            .iter()
            .map(|row| &row.id)
            .collect::<BTreeSet<_>>();
        if sources.is_empty()
            || contract.scenarios.is_empty()
            || sources != contract.sources.iter().map(|row| &row.source_id).collect()
        {
            return Err(invalid(
                "behavior facts require the exact nonempty source mapping set and scenarios",
            ));
        }
        let check_basis = |basis: &[WorkPackageBehaviorBasisRefV1]| -> Result<(), Error> {
            if basis.is_empty() {
                return Err(invalid("empty behavior fact basis references"));
            }
            let mut seen = BTreeSet::new();
            for reference in basis {
                if !seen.insert(bytes(&json!(reference))?) {
                    return Err(invalid("duplicate behavior fact basis reference"));
                }
                let present = match reference {
                    WorkPackageBehaviorBasisRefV1::PlanSource { source_id } => {
                        sources.contains(source_id)
                    }
                    WorkPackageBehaviorBasisRefV1::External { basis_id } => contract
                        .external_bases
                        .iter()
                        .any(|row| &row.id == basis_id),
                    WorkPackageBehaviorBasisRefV1::ExistingBehavior { basis_id } => contract
                        .existing_behavior_bases
                        .iter()
                        .any(|row| &row.id == basis_id),
                };
                if !present {
                    return Err(invalid("unresolved behavior fact basis reference"));
                }
            }
            Ok(())
        };
        let check_scenarios = |ids: &[ValidatedText]| -> Result<(), Error> {
            unique(ids.iter().map(ValidatedText::as_str).collect())?;
            if ids.is_empty()
                || ids
                    .iter()
                    .any(|id| !contract.scenarios.iter().any(|row| &row.id == id))
            {
                return Err(invalid(
                    "unresolved or empty behavior fact scenario membership",
                ));
            }
            Ok(())
        };
        let check_na = |value: &WorkPackageNonApplicabilityV1| -> Result<(), Error> {
            check_basis(&value.basis)?;
            check_scenarios(&value.witness_scenario_ids)
        };
        for scenario in &contract.scenarios {
            check_basis(&scenario.basis)?;
            unique(
                scenario
                    .acceptance_ids
                    .iter()
                    .map(|id| id.as_str())
                    .collect(),
            )?;
            unique(
                scenario
                    .verification_ids
                    .iter()
                    .map(|id| id.as_str())
                    .collect(),
            )?;
            if scenario.acceptance_ids.is_empty()
                || scenario.verification_ids.is_empty()
                || scenario
                    .acceptance_ids
                    .iter()
                    .any(|id| !self.candidate.acceptance.iter().any(|row| &row.id == id))
                || scenario
                    .verification_ids
                    .iter()
                    .any(|id| !self.candidate.verifications.iter().any(|row| &row.id == id))
            {
                return Err(invalid(
                    "unresolved behavior fact scenario AC or Verification",
                ));
            }
        }
        for source in &contract.sources {
            match &source.applicability {
                WorkPackageSourceApplicabilityV1::Applicable { scenario_ids } => {
                    check_scenarios(scenario_ids)?
                }
                WorkPackageSourceApplicabilityV1::NotApplicable { justification } => {
                    check_na(justification)?
                }
            }
        }
        match &contract.decisions {
            WorkPackageBehaviorDecisionsV1::NotApplicable { justification } => {
                check_na(justification)?
            }
            WorkPackageBehaviorDecisionsV1::Applicable { decisions } => {
                unique(decisions.iter().map(|row| row.id.as_str()).collect())?;
                unique(
                    decisions
                        .iter()
                        .flat_map(|row| &row.partitions)
                        .map(|row| row.id.as_str())
                        .collect(),
                )?;
                if decisions.is_empty() || decisions.iter().any(|row| row.partitions.is_empty()) {
                    return Err(invalid("empty behavior fact decisions or partitions"));
                }
                for partition in decisions.iter().flat_map(|row| &row.partitions) {
                    check_scenarios(&partition.scenario_ids)?;
                }
            }
        }
        let mut expected_interactions = Vec::new();
        match &contract.interactions {
            WorkPackageBehaviorInteractionsV1::NotApplicable { justification } => {
                check_na(justification)?
            }
            WorkPackageBehaviorInteractionsV1::Applicable { interactions, .. } => {
                unique(interactions.iter().map(|row| row.id.as_str()).collect())?;
                if interactions.is_empty() {
                    return Err(invalid("empty behavior fact interactions"));
                }
                for interaction in interactions {
                    expected_interactions.push(&interaction.id);
                    unique(
                        interaction
                            .participant_partition_ids
                            .iter()
                            .map(|id| id.as_str())
                            .collect(),
                    )?;
                    unique(
                        interaction
                            .verification_ids
                            .iter()
                            .map(|id| id.as_str())
                            .collect(),
                    )?;
                    check_scenarios(&interaction.scenario_ids)?;
                    if interaction.participant_partition_ids.is_empty()
                        || interaction.verification_ids.is_empty()
                        || interaction
                            .participant_partition_ids
                            .iter()
                            .any(|id| self.partition(id.as_str()).is_err())
                        || interaction
                            .verification_ids
                            .iter()
                            .any(|id| !self.candidate.verifications.iter().any(|row| &row.id == id))
                    {
                        return Err(invalid("unresolved behavior fact interaction member"));
                    }
                }
            }
        }
        expected_interactions.sort();
        if expected_interactions
            != self
                .interaction_roots
                .iter()
                .map(|row| &row.interaction_id)
                .collect::<Vec<_>>()
        {
            return Err(invalid(
                "behavior fact interaction roots require the exact ordered interaction IDs",
            ));
        }
        unique(
            contract
                .method_limits
                .iter()
                .map(|row| row.out_of_scope.as_str())
                .collect(),
        )?;
        for limit in &contract.method_limits {
            check_basis(&limit.basis)?;
            if !self.candidate.out_of_scope.contains(&limit.out_of_scope) {
                return Err(invalid(
                    "behavior fact method limit has no formal out_of_scope",
                ));
            }
        }
        unique(
            contract
                .unfinished_capabilities
                .iter()
                .map(|row| row.statement.as_str())
                .collect(),
        )?;
        for unfinished in &contract.unfinished_capabilities {
            unique(unfinished.source_ids.iter().map(|id| id.as_str()).collect())?;
            unique(
                unfinished
                    .stop_conditions
                    .iter()
                    .map(ValidatedText::as_str)
                    .collect(),
            )?;
            unique(
                unfinished
                    .acceptance_ids
                    .iter()
                    .map(|id| id.as_str())
                    .collect(),
            )?;
            if unfinished.source_ids.is_empty()
                || unfinished.source_ids.iter().any(|id| !sources.contains(id))
                || (unfinished.stop_conditions.is_empty() && unfinished.acceptance_ids.is_empty())
                || unfinished
                    .stop_conditions
                    .iter()
                    .any(|value| !self.candidate.stop_conditions.contains(value))
                || unfinished
                    .acceptance_ids
                    .iter()
                    .any(|id| !self.candidate.acceptance.iter().any(|row| &row.id == id))
            {
                return Err(invalid(
                    "unresolved behavior fact unfinished capability member",
                ));
            }
        }
        let risk = object(
            &self.objective_risk,
            &["declared", "derived_flags", "risk_root"],
        )?;
        let declared = super::live_codec::risk(&risk["declared"])?;
        if json!(declared) != risk["declared"] {
            return Err(invalid(
                "behavior fact risk declaration is not losslessly typed",
            ));
        }
        let derived = array(&risk["derived_flags"])?
            .iter()
            .map(super::live_codec::risk_flag)
            .collect::<Result<Vec<_>, _>>()?;
        if derived.iter().collect::<BTreeSet<_>>().len() != derived.len()
            || derived.iter().any(|flag| !declared.flags.contains(flag))
        {
            return Err(invalid(
                "behavior fact derived risk flags are duplicated or omitted",
            ));
        }
        digest(&risk["risk_root"])?;
        Ok(())
    }
}

/// Finite WorkPackage6 root composition over one already-validated behavior endpoint.
/// The maps are operation-local work sharing, never persisted authority or an
/// equality/qualification shortcut. Every list keeps its producer's order.
pub(super) struct WorkPackageBehaviorRootsV2<'a> {
    facts: &'a WorkPackageBehaviorFactsV1,
    sources: BTreeMap<Sha256Digest, Sha256Digest>,
    references: BTreeMap<Vec<u8>, Sha256Digest>,
    scenarios: BTreeMap<String, Sha256Digest>,
    partitions: BTreeMap<String, Sha256Digest>,
    decisions: BTreeMap<String, Sha256Digest>,
    full_bases: BTreeMap<String, Sha256Digest>,
}

impl<'a> WorkPackageBehaviorRootsV2<'a> {
    pub(super) fn new(facts: &'a WorkPackageBehaviorFactsV1) -> Self {
        Self {
            facts,
            sources: BTreeMap::new(),
            references: BTreeMap::new(),
            scenarios: BTreeMap::new(),
            partitions: BTreeMap::new(),
            decisions: BTreeMap::new(),
            full_bases: BTreeMap::new(),
        }
    }

    // B(kind, fields) is deliberately private to the finite projections below.
    fn compose(kind: &'static str, mut fields: Value) -> Result<Sha256Digest, Error> {
        let row = fields.as_object_mut().expect("finite behavior root fields");
        row.insert(
            "algorithm".into(),
            json!("keelume.work_package.behavior-basis.v2"),
        );
        row.insert("kind".into(), json!(kind));
        #[cfg(test)]
        let _work = super::live_policy::WorkPackageRootWorkScope::enter(if kind == "literal" {
            super::live_policy::WorkPackageRootWorkKind::RetainedLiteral
        } else {
            super::live_policy::WorkPackageRootWorkKind::Behavior
        });
        super::live_policy::digest(&fields)
    }

    fn literal(value: &Value) -> Result<Sha256Digest, Error> {
        Self::compose("literal", json!({"value":value}))
    }

    fn source(&mut self, id: &Sha256Digest) -> Result<Sha256Digest, Error> {
        if let Some(root) = self.sources.get(id) {
            return Ok(root.clone());
        }
        let source = self
            .facts
            .plan_sources
            .iter()
            .find(|row| &row.id == id)
            .ok_or_else(|| invalid("unknown behavior root Plan source"))?;
        let root = Self::compose(
            "plan_source_original",
            json!({
                "id":source.id,"key":source.key,"root":source.root
            }),
        )?;
        self.sources.insert(id.clone(), root.clone());
        Ok(root)
    }

    fn reference(
        &mut self,
        reference: &WorkPackageBehaviorBasisRefV1,
    ) -> Result<Sha256Digest, Error> {
        let key = bytes(&json!(reference))?;
        if let Some(root) = self.references.get(&key) {
            return Ok(root.clone());
        }
        let original_root = match reference {
            WorkPackageBehaviorBasisRefV1::PlanSource { source_id } => self.source(source_id)?,
            WorkPackageBehaviorBasisRefV1::External { basis_id } => {
                let original = self
                    .facts
                    .contract()?
                    .external_bases
                    .iter()
                    .find(|row| &row.id == basis_id)
                    .ok_or_else(|| invalid("unknown behavior root external basis"))?;
                Self::literal(&json!(original))?
            }
            WorkPackageBehaviorBasisRefV1::ExistingBehavior { basis_id } => {
                let original = self
                    .facts
                    .contract()?
                    .existing_behavior_bases
                    .iter()
                    .find(|row| &row.id == basis_id)
                    .ok_or_else(|| invalid("unknown behavior root existing basis"))?;
                Self::literal(&json!(original))?
            }
        };
        let root = Self::compose(
            "resolved_reference",
            json!({
                "reference":reference,"original_root":original_root
            }),
        )?;
        self.references.insert(key, root.clone());
        Ok(root)
    }

    fn references(
        &mut self,
        rows: &[WorkPackageBehaviorBasisRefV1],
    ) -> Result<Vec<Sha256Digest>, Error> {
        rows.iter().map(|row| self.reference(row)).collect()
    }

    fn scenario(&mut self, id: &str) -> Result<Sha256Digest, Error> {
        if let Some(root) = self.scenarios.get(id) {
            return Ok(root.clone());
        }
        let facts = self.facts;
        let scenario = facts
            .contract()?
            .scenarios
            .iter()
            .find(|row| row.id.as_str() == id)
            .ok_or_else(|| invalid("unknown behavior root scenario"))?;
        let basis_roots = self.references(&scenario.basis)?;
        let acceptance = scenario
            .acceptance_ids
            .iter()
            .map(|id| {
                facts
                    .candidate
                    .acceptance
                    .iter()
                    .find(|row| &row.id == id)
                    .ok_or_else(|| invalid("unknown behavior root acceptance"))
            })
            .collect::<Result<Vec<_>, Error>>()?;
        let verification = scenario
            .verification_ids
            .iter()
            .map(|id| {
                facts
                    .candidate
                    .verifications
                    .iter()
                    .find(|row| &row.id == id)
                    .ok_or_else(|| invalid("unknown behavior root Verification"))
            })
            .collect::<Result<Vec<_>, Error>>()?;
        let root = Self::compose(
            "scenario",
            json!({
                "scenario":scenario,"basis_roots":basis_roots,
                "acceptance":acceptance,"verification":verification
            }),
        )?;
        self.scenarios.insert(id.to_owned(), root.clone());
        Ok(root)
    }

    fn scenarios(&mut self, ids: &[ValidatedText]) -> Result<Vec<Sha256Digest>, Error> {
        ids.iter().map(|id| self.scenario(id.as_str())).collect()
    }

    fn non_applicability(
        &mut self,
        value: &WorkPackageNonApplicabilityV1,
    ) -> Result<Sha256Digest, Error> {
        let basis_roots = self.references(&value.basis)?;
        let witness_roots = self.scenarios(&value.witness_scenario_ids)?;
        Self::compose(
            "non_applicability",
            json!({
                "declaration":value,"basis_roots":basis_roots,"witness_roots":witness_roots
            }),
        )
    }

    fn partition(&mut self, id: &str) -> Result<Sha256Digest, Error> {
        if let Some(root) = self.partitions.get(id) {
            return Ok(root.clone());
        }
        let facts = self.facts;
        let (decision, partition) = facts.partition(id)?;
        let witness_roots = self.scenarios(&partition.scenario_ids)?;
        let root = Self::compose(
            "partition",
            json!({
                "semantic":{"decision_id":decision.id,
                    "decision_statement":decision.statement,"partition":partition},
                "witness_roots":witness_roots
            }),
        )?;
        self.partitions.insert(id.to_owned(), root.clone());
        Ok(root)
    }

    fn decision(&mut self, id: &str) -> Result<Sha256Digest, Error> {
        if let Some(root) = self.decisions.get(id) {
            return Ok(root.clone());
        }
        let facts = self.facts;
        let decision = facts.decision(id)?;
        let partition_roots = decision
            .partitions
            .iter()
            .map(|row| self.partition(row.id.as_str()))
            .collect::<Result<Vec<_>, Error>>()?;
        let root = Self::compose(
            "decision",
            json!({
                "decision":decision,"partition_roots":partition_roots
            }),
        )?;
        self.decisions.insert(id.to_owned(), root.clone());
        Ok(root)
    }

    fn full_basis(&mut self, id: &str) -> Result<Sha256Digest, Error> {
        if let Some(root) = self.full_bases.get(id) {
            return Ok(root.clone());
        }
        let facts = self.facts;
        let interaction = facts.interaction(id)?;
        let scenario_roots = self.scenarios(&interaction.scenario_ids)?;
        let verification = interaction
            .verification_ids
            .iter()
            .map(|id| {
                facts
                    .candidate
                    .verifications
                    .iter()
                    .find(|row| &row.id == id)
                    .ok_or_else(|| invalid("unknown behavior root interaction Verification"))
            })
            .collect::<Result<Vec<_>, Error>>()?;
        #[cfg(test)]
        let _work = super::live_policy::WorkPackageRootWorkScope::enter(
            super::live_policy::WorkPackageRootWorkKind::Behavior,
        );
        let root = super::live_policy::digest(&json!({
            "algorithm":"keelume.work_package.interaction-full-basis.v2",
            "declaration":interaction,"scenario_roots":scenario_roots,"verification":verification
        }))?;
        self.full_bases.insert(id.to_owned(), root.clone());
        Ok(root)
    }

    pub(super) fn projection(
        &mut self,
        projection: &WorkPackageFactProjectionV1,
    ) -> Result<Sha256Digest, Error> {
        self.facts.validate_projection(projection)?;
        match projection {
            WorkPackageFactProjectionV1::Obligation(key) => self.obligation(key),
            WorkPackageFactProjectionV1::InteractionGuarantee(id) => {
                // The common guarantee intentionally keeps its original full preimage.
                let guarantee = self.facts.interaction_guarantee(id.as_str())?;
                #[cfg(test)]
                let _work = super::live_policy::WorkPackageRootWorkScope::enter(
                    super::live_policy::WorkPackageRootWorkKind::Behavior,
                );
                super::live_policy::digest(&guarantee)
            }
            WorkPackageFactProjectionV1::InteractionFullBasis(id) => self.full_basis(id.as_str()),
        }
    }

    fn obligation(&mut self, key: &Value) -> Result<Sha256Digest, Error> {
        let facts = self.facts;
        let contract = facts.contract()?;
        let id = || string(&key["id"]);
        match string(&key["kind"])? {
            "scenario" => self.scenario(id()?),
            "plan_source" => {
                let id = id()?;
                let source = facts
                    .plan_sources
                    .iter()
                    .find(|row| row.id.as_str() == id)
                    .ok_or_else(|| invalid("unknown behavior root Plan source mapping"))?;
                let mapping = contract
                    .sources
                    .iter()
                    .find(|row| row.source_id == source.id)
                    .ok_or_else(|| invalid("behavior root source mapping is absent"))?;
                let source_root = self.source(&source.id)?;
                match &mapping.applicability {
                    WorkPackageSourceApplicabilityV1::Applicable { scenario_ids } => {
                        let scenario_roots = self.scenarios(scenario_ids)?;
                        Self::compose(
                            "plan_source",
                            json!({
                                "source_root":source_root,"mapping":mapping,"scenario_roots":scenario_roots
                            }),
                        )
                    }
                    WorkPackageSourceApplicabilityV1::NotApplicable { justification } => {
                        let justification_root = self.non_applicability(justification)?;
                        Self::compose(
                            "plan_source",
                            json!({
                                "source_root":source_root,"mapping":mapping,"justification_root":justification_root
                            }),
                        )
                    }
                }
            }
            "partition" => self.partition(id()?),
            "decision" => self.decision(id()?),
            "decision_applicability" => match &contract.decisions {
                WorkPackageBehaviorDecisionsV1::NotApplicable { justification } => {
                    self.non_applicability(justification)
                }
                _ => Err(invalid("decision root applicability category mismatch")),
            },
            "interaction_applicability" => match &contract.interactions {
                WorkPackageBehaviorInteractionsV1::NotApplicable { justification } => {
                    self.non_applicability(justification)
                }
                _ => Err(invalid("interaction root applicability category mismatch")),
            },
            "decision_interaction_applicability" => match &contract.interactions {
                WorkPackageBehaviorInteractionsV1::NotApplicable { justification } => {
                    let decision_root = self.decision(id()?)?;
                    let justification_root = self.non_applicability(justification)?;
                    Self::compose(
                        "decision_interaction_applicability",
                        json!({
                            "decision_root":decision_root,"justification_root":justification_root
                        }),
                    )
                }
                _ => Err(invalid(
                    "decision interaction root applicability category mismatch",
                )),
            },
            "interaction" => {
                let id = id()?;
                let interaction = facts.interaction(id)?;
                let guarantee_root = super::live_policy::digest(&facts.interaction_guarantee(id)?)?;
                let full_basis_root = self.full_basis(id)?;
                Self::compose(
                    "interaction",
                    json!({
                        "interaction_id":interaction.id,"guarantee_root":guarantee_root,
                        "full_basis_root":full_basis_root
                    }),
                )
            }
            "interaction_selection" => match &contract.interactions {
                WorkPackageBehaviorInteractionsV1::Applicable {
                    interactions,
                    selection_rationale,
                } => Self::compose(
                    "interaction_selection",
                    json!({
                        "rationale":selection_rationale,
                        "interaction_ids":interactions.iter().map(|row| &row.id).collect::<Vec<_>>()
                    }),
                ),
                _ => Err(invalid("interaction selection root category mismatch")),
            },
            "method_limit" => {
                let value = string(&key["out_of_scope"])?;
                let limit = contract
                    .method_limits
                    .iter()
                    .find(|row| row.out_of_scope.as_str() == value)
                    .ok_or_else(|| invalid("unknown behavior root method limit"))?;
                let basis_roots = self.references(&limit.basis)?;
                Self::compose(
                    "method_limit",
                    json!({"declaration":limit,"basis_roots":basis_roots}),
                )
            }
            "unfinished_capability" => {
                let value = string(&key["statement"])?;
                let unfinished = contract
                    .unfinished_capabilities
                    .iter()
                    .find(|row| row.statement.as_str() == value)
                    .ok_or_else(|| invalid("unknown behavior root unfinished capability"))?;
                // This is the required-source producer order, not source_ids order.
                let source_roots = facts
                    .plan_sources
                    .iter()
                    .filter(|row| unfinished.source_ids.contains(&row.id))
                    .map(|row| self.source(&row.id))
                    .collect::<Result<Vec<_>, Error>>()?;
                Self::compose(
                    "unfinished_capability",
                    json!({
                        "declaration":unfinished,"source_roots":source_roots
                    }),
                )
            }
            "objective_risk" => Self::compose(
                "objective_risk",
                json!({
                    "declared":facts.objective_risk["declared"],
                    "derived_flags":facts.objective_risk["derived_flags"],
                    "risk_root":facts.objective_risk["risk_root"]
                }),
            ),
            _ => Err(invalid("unsupported behavior root obligation")),
        }
    }
}

/// One owner operation's finite content composers. Borrowed endpoints prevent
/// pointer reuse; a different endpoint always gets a different work context.
/// This type does not compare content or authorize carry.
#[derive(Default)]
pub(super) struct WorkPackageComposedRootsV2<'a> {
    facts: Vec<(
        &'a Arc<WorkPackageBehaviorFactsV1>,
        WorkPackageBehaviorRootsV2<'a>,
    )>,
    literals: Vec<(&'a Arc<Value>, Sha256Digest)>,
}

impl<'a> WorkPackageComposedRootsV2<'a> {
    pub(super) fn content(
        &mut self,
        basis: &'a WorkPackageBehaviorBasisV1,
    ) -> Result<Sha256Digest, Error> {
        match basis {
            WorkPackageBehaviorBasisV1::Literal(value) => {
                if let Some((_, root)) = self
                    .literals
                    .iter()
                    .find(|(known, _)| Arc::ptr_eq(known, value))
                {
                    return Ok(root.clone());
                }
                let root = WorkPackageBehaviorRootsV2::literal(value.as_ref())?;
                self.literals.push((value, root.clone()));
                Ok(root)
            }
            WorkPackageBehaviorBasisV1::PlanSource { facts, source_id } => {
                let sources = facts.sources()?;
                let index = sources
                    .binary_search_by(|row| row.id.cmp(source_id))
                    .map_err(|_| invalid("unknown composed Plan source"))?;
                let source = &sources[index];
                WorkPackageBehaviorRootsV2::compose(
                    "plan_source_content",
                    json!({
                        "source_id":source.id,"source_root":source.root
                    }),
                )
            }
            WorkPackageBehaviorBasisV1::Fact { facts, projection } => {
                let index = match self
                    .facts
                    .iter()
                    .position(|(known, _)| Arc::ptr_eq(known, facts))
                {
                    Some(index) => index,
                    None => {
                        let index = self.facts.len();
                        self.facts
                            .push((facts, WorkPackageBehaviorRootsV2::new(facts.as_ref())));
                        index
                    }
                };
                self.facts[index].1.projection(projection)
            }
            WorkPackageBehaviorBasisV1::CommitmentDelta {
                lineage_root,
                delta,
                correspondence,
            } => WorkPackageBehaviorRootsV2::compose(
                "commitment_delta",
                json!({
                    "lineage_root":lineage_root,"delta_root":delta.root,
                    "correspondence":correspondence.as_ref()
                }),
            ),
        }
    }

    pub(super) fn obligation(
        &mut self,
        key: &Value,
        basis: &'a WorkPackageBehaviorBasisV1,
        slots: &[super::WorkPackageSpecReviewSlotV1],
    ) -> Result<Sha256Digest, Error> {
        let basis_root = self.content(basis)?;
        super::live_policy::obligation_root_v2(key, &basis_root, slots)
    }

    pub(super) fn source(
        &mut self,
        row: &'a WorkPackageCommitmentSourceV1,
    ) -> Result<Sha256Digest, Error> {
        let content_root = self.content(&row.content)?;
        #[cfg(test)]
        let _work = super::live_policy::WorkPackageRootWorkScope::enter(
            super::live_policy::WorkPackageRootWorkKind::CommitmentSource,
        );
        super::live_policy::digest(&json!({
            "algorithm":"keelume.work_package.commitment-source.v2","id":row.id,"key":row.key,
            "content_root":content_root,"relevant":row.relevant,"review_keys":row.review_keys
        }))
    }

    pub(super) fn sources(
        &mut self,
        rows: &'a [WorkPackageCommitmentSourceV1],
    ) -> Result<Vec<Sha256Digest>, Error> {
        rows.iter().map(|row| self.source(row)).collect()
    }

    pub(super) fn source_set(
        &mut self,
        rows: &'a [WorkPackageCommitmentSourceV1],
    ) -> Result<Sha256Digest, Error> {
        let sources = self.sources(rows)?;
        #[cfg(test)]
        let _work = super::live_policy::WorkPackageRootWorkScope::enter(
            super::live_policy::WorkPackageRootWorkKind::SourceSet,
        );
        super::live_policy::digest(&json!({
            "algorithm":"keelume.work_package.commitment-source-set.v2","sources":sources
        }))
    }
}

/// The finite original-reference resolver keeps literal values opaque. Only
/// the named legacy projection expands a selected Plan source assignment.
fn resolve_basis_in<'a>(
    basis: &[WorkPackageBehaviorBasisRefV1],
    sources: impl Iterator<Item = &'a PlanCommitmentSourceV1> + Clone,
    facts: &WorkPackagePlanFactsV2,
    contract: &WorkPackageBehaviorContractV1,
    scope: Option<&str>,
) -> Result<Vec<Value>, Error> {
    if basis.is_empty() {
        return Err(Error::live(
            Code::BehaviorContractIncomplete,
            "behavior basis must not be empty",
        ));
    }
    let mut seen = BTreeSet::new();
    for value in basis {
        let bytes = keelume_model::canonicalize_json_value_v1(&json!(value))
            .map_err(|error| Error::live(Code::CanonicalizationFailure, error.to_string()))?;
        if !seen.insert(bytes) {
            return Err(Error::live(
                Code::BehaviorContractIncomplete,
                "duplicate behavior basis reference",
            ));
        }
    }
    basis
        .iter()
        .map(|reference| {
            let original = match reference {
                WorkPackageBehaviorBasisRefV1::PlanSource { source_id } => sources
                    .clone()
                    .enumerate()
                    .find(|(_, row)| &row.id == source_id)
                    .map(|(index, row)| {
                        plan_fact_leaf(scope, &format!("plan_sources/{index}"), facts, row)
                    }),
                WorkPackageBehaviorBasisRefV1::External { basis_id } => contract
                    .external_bases
                    .iter()
                    .enumerate()
                    .find(|(_, row)| &row.id == basis_id)
                    .map(|(index, row)| {
                        fact_leaf(
                            scope,
                            &format!("candidate/behavior_contract/external_bases/{index}"),
                            row,
                        )
                    }),
                WorkPackageBehaviorBasisRefV1::ExistingBehavior { basis_id } => contract
                    .existing_behavior_bases
                    .iter()
                    .enumerate()
                    .find(|(_, row)| &row.id == basis_id)
                    .map(|(index, row)| {
                        fact_leaf(
                            scope,
                            &format!("candidate/behavior_contract/existing_behavior_bases/{index}"),
                            row,
                        )
                    }),
            }
            .ok_or_else(|| {
                Error::live(
                    Code::BehaviorReferenceMismatch,
                    "unknown or out-of-scope behavior basis",
                )
            })??;
            Ok(json!({"reference":reference,"original":original}))
        })
        .collect()
}
