use std::collections::{BTreeMap, BTreeSet};

use keelume_model::artifact::PublishedArtifact;
use keelume_model::declaration::DeclarationPayload;
use keelume_model::{
    AcceptanceId, DeclarationState, MilestoneId, PlanRef, PlanRevision, Project, RequirementId,
    Sha256Digest, SurveyDraftRevision, VerificationId, WorkPackageId, WorkPackageSpecRef,
    WorkPackageSpecRevision, canonicalize_json_value_v1,
};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::error::{EngineError, EngineErrorCode, model_error};

use super::semantic;

/// Caller-owned active declaration selection. The engine validates but never mutates it.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ActiveSelection {
    pub selected_plan: Option<PlanRef>,
    pub work_package_specs: Vec<WorkPackageSpecRef>,
}

/// Fully typed candidate input, including inactive declaration history.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CompilationInput {
    pub project: Option<Project>,
    pub surveys: Vec<SurveyDraftRevision>,
    pub plans: Vec<PlanRevision>,
    pub work_package_specs: Vec<WorkPackageSpecRevision>,
    pub selection: ActiveSelection,
}

impl CompilationInput {
    /// Empty caller-owned candidate with an explicit selection, not an authority proof.
    pub fn new(selection: ActiveSelection) -> Self {
        Self {
            project: None,
            surveys: Vec::new(),
            plans: Vec::new(),
            work_package_specs: Vec::new(),
            selection,
        }
    }

    /// Check one artifact's semantic projection before adding its declaration.
    ///
    /// Failure leaves this candidate unchanged. Source-byte validation and fresh
    /// artifact acquisition belong to the caller; this does not certify either.
    pub fn append_artifact(&mut self, artifact: PublishedArtifact) -> Result<(), EngineError> {
        checked_artifact_projection(&artifact)?;
        self.append_declaration(artifact.payload);
        Ok(())
    }

    fn append_declaration(&mut self, payload: DeclarationPayload) {
        match payload {
            DeclarationPayload::Project(value) => self.project = Some(value),
            DeclarationPayload::Survey(value) => self.surveys.push(value),
            DeclarationPayload::Plan(value) => self.plans.push(value),
            DeclarationPayload::WorkPackageSpec(value) => self.work_package_specs.push(value),
        }
    }

    pub(crate) fn semantic_inventory(&self) -> Result<BTreeSet<Sha256Digest>, EngineError> {
        let mut observed = BTreeSet::new();
        let payloads = self
            .project
            .iter()
            .cloned()
            .map(DeclarationPayload::Project)
            .chain(self.surveys.iter().cloned().map(DeclarationPayload::Survey))
            .chain(self.plans.iter().cloned().map(DeclarationPayload::Plan))
            .chain(
                self.work_package_specs
                    .iter()
                    .cloned()
                    .map(DeclarationPayload::WorkPackageSpec),
            );
        for payload in payloads {
            observed.insert(sha256(&Compiler::semantic_projection(&payload)?));
        }
        Ok(observed)
    }
}

fn checked_artifact_projection(artifact: &PublishedArtifact) -> Result<Vec<u8>, EngineError> {
    let expected = Compiler::semantic_projection(&artifact.payload)?;
    if artifact.semantic_json.as_bytes() != expected {
        return Err(EngineError::new(
            EngineErrorCode::SemanticProjectionMismatch,
            format!(
                "semantic projection differs for {}",
                artifact.reference.path
            ),
        ));
    }
    Ok(expected)
}

struct DeclarationObservation<'a> {
    artifact: &'a PublishedArtifact,
    semantic: std::cell::OnceCell<Sha256Digest>,
}

/// Request-local observations of borrowed, immutable declaration payloads.
/// Only successful semantic checks are shared. Each consumer still validates
/// its expected references, membership, selection and external source cut.
pub struct DeclarationBatch<'a> {
    artifacts: BTreeMap<&'a str, DeclarationObservation<'a>>,
}

impl<'a> DeclarationBatch<'a> {
    pub fn new(
        artifacts: impl IntoIterator<Item = &'a PublishedArtifact>,
    ) -> Result<Self, EngineError> {
        let mut indexed = BTreeMap::new();
        for artifact in artifacts {
            if indexed
                .insert(
                    artifact.reference.path.as_str(),
                    DeclarationObservation {
                        artifact,
                        semantic: std::cell::OnceCell::new(),
                    },
                )
                .is_some()
            {
                return Err(EngineError::new(
                    EngineErrorCode::DuplicateDeclaration,
                    "duplicate artifact path",
                ));
            }
        }
        Ok(Self { artifacts: indexed })
    }

    /// The loaded value alone is not a semantic or source validation proof.
    pub fn artifact(&self, path: &str) -> Option<&'a PublishedArtifact> {
        self.artifacts.get(path).map(|entry| entry.artifact)
    }

    pub fn semantic_digest(&self, path: &str) -> Result<Sha256Digest, EngineError> {
        let entry = self.artifacts.get(path).ok_or_else(|| {
            EngineError::new(
                EngineErrorCode::MissingClaim,
                "artifact is absent from declaration batch",
            )
        })?;
        if let Some(digest) = entry.semantic.get() {
            return Ok(digest.clone());
        }
        let digest = sha256(&checked_artifact_projection(entry.artifact)?);
        let _ = entry.semantic.set(digest.clone());
        Ok(digest)
    }

    /// Own the exact checked payloads and their complete inventory together.
    /// Callers cannot mutate the input independently of the retained proof.
    pub fn prepare_compilation(
        &self,
        selection: ActiveSelection,
    ) -> Result<PreparedCompilationInput, EngineError> {
        let mut input = CompilationInput::new(selection);
        let mut inventory = BTreeSet::new();
        let mut project_digest = None;
        for (path, entry) in &self.artifacts {
            let digest = self.semantic_digest(path)?;
            if matches!(entry.artifact.payload, DeclarationPayload::Project(_)) {
                // Preserve CompilationInput's existing last-Project semantics.
                project_digest = Some(digest);
            } else {
                inventory.insert(digest);
            }
            input.append_declaration(entry.artifact.payload.clone());
        }
        inventory.extend(project_digest);
        Ok(PreparedCompilationInput { input, inventory })
    }
}

/// A private pairing, never an externally supplied digest or lifecycle grant.
pub struct PreparedCompilationInput {
    input: CompilationInput,
    inventory: BTreeSet<Sha256Digest>,
}

impl PreparedCompilationInput {
    pub(super) fn into_parts(self) -> (CompilationInput, BTreeSet<Sha256Digest>) {
        (self.input, self.inventory)
    }
}

/// Closed V1 commitment claim key.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ClaimKey {
    ActiveRoot,
    Project,
    PlanRoot,
    PlanGoal,
    PlanBoundaries,
    MilestoneOrder,
    SelectedFrontier,
    Requirement {
        requirement_id: RequirementId,
    },
    Milestone {
        milestone_id: MilestoneId,
    },
    WorkPackage {
        work_package_id: WorkPackageId,
    },
    Dependency {
        upstream_work_package_id: WorkPackageId,
        downstream_work_package_id: WorkPackageId,
    },
    WorkPackageDependencyContext {
        work_package_id: WorkPackageId,
    },
    WorkPackageSpecRoot {
        work_package_id: WorkPackageId,
    },
    WorkPackageOutcome {
        work_package_id: WorkPackageId,
    },
    WorkPackageInScope {
        work_package_id: WorkPackageId,
    },
    WorkPackageOutOfScope {
        work_package_id: WorkPackageId,
    },
    AllowedPaths {
        work_package_id: WorkPackageId,
    },
    IntegrationOutcome {
        work_package_id: WorkPackageId,
    },
    Acceptance {
        work_package_id: WorkPackageId,
        acceptance_id: AcceptanceId,
    },
    Verification {
        work_package_id: WorkPackageId,
        verification_id: VerificationId,
    },
    StopConditions {
        work_package_id: WorkPackageId,
    },
}

impl ClaimKey {
    pub fn to_canonical_json_v1(&self) -> Vec<u8> {
        let value = serde_json::to_value(self).expect("ClaimKey serialization is infallible");
        canonicalize_json_value_v1(&value).expect("ClaimKey has canonical JSON representation")
    }
}

/// One immutable claim and its direct justification dependencies.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ClaimNode {
    pub key: ClaimKey,
    pub content_digest: Sha256Digest,
    pub dependencies: Vec<ClaimKey>,
    pub root: Sha256Digest,
}

/// Forward and reverse indexes over the active commitment slice.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CommitmentGraph {
    pub nodes: BTreeMap<ClaimKey, ClaimNode>,
    pub reverse: BTreeMap<ClaimKey, Vec<ClaimKey>>,
}

impl CommitmentGraph {
    pub fn node(&self, key: &ClaimKey) -> Option<&ClaimNode> {
        self.nodes.get(key)
    }

    pub fn dependency_edge_count(&self) -> usize {
        self.nodes
            .values()
            .map(|node| node.dependencies.len())
            .sum()
    }

    pub fn keys_in_canonical_order(&self) -> Vec<ClaimKey> {
        sort_claim_keys(self.nodes.keys().cloned().collect())
    }
}

/// Counters updated by the production compilation loops.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub struct CompilationStats {
    pub work_packages_indexed: usize,
    pub dependency_edges_indexed: usize,
    pub tarjan_node_visits: usize,
    pub tarjan_edge_inspections: usize,
    pub topo_node_pops: usize,
    pub topo_edge_inspections: usize,
    pub claims_emitted: usize,
    pub claim_dependency_edges_emitted: usize,
}

/// Complete, validated active graph plus the typed declarations that produced it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CompiledProject {
    pub graph: CommitmentGraph,
    pub active_root: Sha256Digest,
    pub selected_plan: Option<PlanRef>,
    pub selected_work_package_specs: Vec<WorkPackageSpecRef>,
    pub topological_work_packages: Vec<WorkPackageId>,
    pub frontier: Vec<WorkPackageId>,
    pub stats: CompilationStats,
    pub(crate) input: CompilationInput,
}

/// Checked current declarations and graph, without the historical catalog.
///
/// Produced only by a checked Engine. The fingerprint observes complete typed
/// declaration content; neither this value nor its roots certify Store freshness.
///
/// ```compile_fail
/// # fn alter(mut current: keelume_engine::CurrentCompilation) {
/// current.graph.nodes.clear();
/// # }
/// ```
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CurrentCompilation {
    graph: CommitmentGraph,
    active_root: Sha256Digest,
    selection: ActiveSelection,
    selected_work_package_specs: Vec<WorkPackageSpecRef>,
    project: Project,
    plan: Option<PlanRevision>,
    work_package_specs: Vec<WorkPackageSpecRevision>,
    topological_work_packages: Vec<WorkPackageId>,
    frontier: Vec<WorkPackageId>,
    stats: CompilationStats,
    history_fingerprint: Sha256Digest,
}

impl CurrentCompilation {
    pub(super) fn from_compiled(compiled: CompiledProject) -> Result<Self, EngineError> {
        Self::split_compiled(compiled).map(|(current, _)| current)
    }

    pub(super) fn split_compiled(
        compiled: CompiledProject,
    ) -> Result<(Self, CompilationInput), EngineError> {
        let (current, input) = Self::split_compiled_deferred(compiled);
        Ok((current?, input))
    }

    pub(super) fn split_compiled_deferred(
        compiled: CompiledProject,
    ) -> (Result<Self, EngineError>, CompilationInput) {
        let CompiledProject {
            graph,
            active_root,
            selected_work_package_specs,
            topological_work_packages,
            frontier,
            stats,
            input,
            ..
        } = compiled;
        // Compiler sorted only the outer declaration lists. Preserve every
        // nested typed value/order, including SourceRef, revision and state.
        let history_bytes = match canonicalize_json_value_v1(&json!({
            "algorithm": "keelume-typed-declaration-history-v1",
            "project": input.project,
            "surveys": input.surveys,
            "plans": input.plans,
            "work_package_specs": input.work_package_specs,
        })) {
            Ok(bytes) => bytes,
            Err(error) => return (Err(model_error(error)), input),
        };
        let history_fingerprint = sha256(&history_bytes);
        let plan = input
            .plans
            .iter()
            .find(|plan| {
                input
                    .selection
                    .selected_plan
                    .as_ref()
                    .is_some_and(|reference| {
                        plan.id == reference.plan_id && plan.revision == reference.revision
                    })
            })
            .cloned();
        let selected_keys = selected_work_package_specs
            .iter()
            .map(|reference| (&reference.work_package_id, reference.revision))
            .collect::<BTreeSet<_>>();
        let work_package_specs: Vec<_> = input
            .work_package_specs
            .iter()
            .filter(|spec| selected_keys.contains(&(&spec.work_package_id, spec.revision)))
            .cloned()
            .collect();
        (
            Ok(Self {
                graph,
                active_root,
                selection: input.selection.clone(),
                selected_work_package_specs,
                project: input
                    .project
                    .as_ref()
                    .expect("compiled input has one Project")
                    .clone(),
                plan,
                work_package_specs,
                topological_work_packages,
                frontier,
                stats,
                history_fingerprint,
            }),
            input,
        )
    }

    pub fn graph(&self) -> &CommitmentGraph {
        &self.graph
    }
    pub fn active_root(&self) -> &Sha256Digest {
        &self.active_root
    }
    /// Original selection order is retained for the existing comparison semantics.
    pub fn selection(&self) -> &ActiveSelection {
        &self.selection
    }
    pub fn selected_work_package_specs(&self) -> &[WorkPackageSpecRef] {
        &self.selected_work_package_specs
    }
    pub fn project(&self) -> &Project {
        &self.project
    }
    pub fn plan(&self) -> Option<&PlanRevision> {
        self.plan.as_ref()
    }
    pub fn work_package_specs(&self) -> &[WorkPackageSpecRevision] {
        &self.work_package_specs
    }
    pub fn topological_work_packages(&self) -> &[WorkPackageId] {
        &self.topological_work_packages
    }
    pub fn frontier(&self) -> &[WorkPackageId] {
        &self.frontier
    }
    pub fn stats(&self) -> &CompilationStats {
        &self.stats
    }
    pub fn history_fingerprint(&self) -> &Sha256Digest {
        &self.history_fingerprint
    }
}

/// Stateless compiler entry points.
#[derive(Clone, Copy, Debug, Default)]
pub struct Compiler;

impl Compiler {
    pub fn semantic_projection(payload: &DeclarationPayload) -> Result<Vec<u8>, EngineError> {
        #[cfg(test)]
        SEMANTIC_PROJECTIONS.with(|count| count.set(count.get() + 1));
        semantic::semantic_projection(payload)
    }

    pub fn compile(input: CompilationInput) -> Result<CompiledProject, EngineError> {
        #[cfg(test)]
        COMPILE_INVOCATIONS.with(|count| count.set(count.get() + 1));
        compile(input)
    }
}

#[cfg(test)]
thread_local! {
    static COMPILE_INVOCATIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static SEMANTIC_PROJECTIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
#[path = "tests/compile_work_contract.rs"]
mod compile_work_contract;

fn compile(mut input: CompilationInput) -> Result<CompiledProject, EngineError> {
    let project = input.project.clone().ok_or_else(|| {
        EngineError::new(EngineErrorCode::MissingProject, "one Project is required")
    })?;
    validate_declaration_identity(&project, &input)?;
    sort_declarations(&mut input)?;

    let plan_index = input
        .plans
        .iter()
        .map(|plan| ((plan.id.clone(), plan.revision), plan))
        .collect::<BTreeMap<_, _>>();
    let spec_index = input
        .work_package_specs
        .iter()
        .map(|spec| ((spec.work_package_id.clone(), spec.revision), spec))
        .collect::<BTreeMap<_, _>>();

    let mut selected_refs = input.selection.work_package_specs.clone();
    selected_refs.sort_by(work_package_spec_ref_cmp);
    let selected_plan = match &input.selection.selected_plan {
        None => {
            if !selected_refs.is_empty() {
                return Err(EngineError::new(
                    EngineErrorCode::UnknownOrNonApprovedSelection,
                    "WorkPackageSpec selection requires a selected Plan",
                ));
            }
            None
        }
        Some(reference) => {
            let plan = plan_index
                .get(&(reference.plan_id.clone(), reference.revision))
                .copied()
                .filter(|plan| plan.state == DeclarationState::Approved)
                .ok_or_else(|| {
                    EngineError::new(
                        EngineErrorCode::UnknownOrNonApprovedSelection,
                        "selected Plan is absent or not approved",
                    )
                })?;
            Some(plan)
        }
    };

    let mut seen_selected_work_packages = BTreeSet::new();
    let mut selected_specs = BTreeMap::new();
    for reference in &selected_refs {
        if !seen_selected_work_packages.insert(reference.work_package_id.clone()) {
            return Err(EngineError::new(
                EngineErrorCode::DuplicateBinding,
                "a WorkPackage cannot select two WorkPackageSpec revisions",
            ));
        }
        let spec = spec_index
            .get(&(reference.work_package_id.clone(), reference.revision))
            .copied()
            .filter(|spec| spec.state == DeclarationState::Approved)
            .ok_or_else(|| {
                EngineError::new(
                    EngineErrorCode::UnknownOrNonApprovedSelection,
                    "selected WorkPackageSpec is absent or not approved",
                )
            })?;
        selected_specs.insert(reference.work_package_id.clone(), spec);
    }

    let mut stats = CompilationStats::default();
    let (topological_work_packages, frontier, plan_facts) = if let Some(plan) = selected_plan {
        let facts = validate_plan(plan, &selected_specs, &mut stats)?;
        (
            facts.topological.clone(),
            facts.frontier.clone(),
            Some(facts),
        )
    } else {
        (Vec::new(), Vec::new(), None)
    };

    let mut builder = GraphBuilder::default();
    builder.add(
        ClaimKey::Project,
        json!({
            "schema_version": project.schema_version,
            "id": project.id,
            "name": project.name,
        }),
        Vec::new(),
    )?;

    if let (Some(plan), Some(facts)) = (selected_plan, plan_facts.as_ref()) {
        emit_plan_claims(&mut builder, plan, facts, &selected_specs)?;
    }
    let mut active_dependencies = vec![ClaimKey::Project];
    if selected_plan.is_some() {
        active_dependencies.push(ClaimKey::PlanRoot);
        active_dependencies.extend(selected_refs.iter().map(|reference| {
            ClaimKey::WorkPackageSpecRoot {
                work_package_id: reference.work_package_id.clone(),
            }
        }));
    }
    builder.add(ClaimKey::ActiveRoot, json!({}), active_dependencies)?;
    let graph = builder.finish()?;
    stats.claims_emitted = graph.nodes.len();
    stats.claim_dependency_edges_emitted = graph.dependency_edge_count();
    let active_root = graph
        .node(&ClaimKey::ActiveRoot)
        .expect("builder emitted ActiveRoot")
        .root
        .clone();
    Ok(CompiledProject {
        graph,
        active_root,
        selected_plan: input.selection.selected_plan.clone(),
        selected_work_package_specs: selected_refs,
        topological_work_packages,
        frontier,
        stats,
        input,
    })
}

fn validate_declaration_identity(
    project: &Project,
    input: &CompilationInput,
) -> Result<(), EngineError> {
    for survey in &input.surveys {
        if survey.project_id != project.id {
            return Err(EngineError::new(
                EngineErrorCode::ProjectMismatch,
                "Survey belongs to another Project",
            ));
        }
    }
    for plan in &input.plans {
        if plan.project_id != project.id {
            return Err(EngineError::new(
                EngineErrorCode::ProjectMismatch,
                "Plan belongs to another Project",
            ));
        }
    }
    Ok(())
}

fn sort_declarations(input: &mut CompilationInput) -> Result<(), EngineError> {
    input
        .surveys
        .sort_by(|left, right| (&left.id, left.revision).cmp(&(&right.id, right.revision)));
    reject_adjacent_duplicates(&input.surveys, |left, right| {
        left.id == right.id && left.revision == right.revision
    })?;
    input
        .plans
        .sort_by(|left, right| (&left.id, left.revision).cmp(&(&right.id, right.revision)));
    reject_adjacent_duplicates(&input.plans, |left, right| {
        left.id == right.id && left.revision == right.revision
    })?;
    input.work_package_specs.sort_by(|left, right| {
        (&left.work_package_id, left.revision).cmp(&(&right.work_package_id, right.revision))
    });
    reject_adjacent_duplicates(&input.work_package_specs, |left, right| {
        left.work_package_id == right.work_package_id && left.revision == right.revision
    })?;
    Ok(())
}

fn reject_adjacent_duplicates<T>(
    values: &[T],
    same: impl Fn(&T, &T) -> bool,
) -> Result<(), EngineError> {
    if values.windows(2).any(|window| same(&window[0], &window[1])) {
        Err(EngineError::new(
            EngineErrorCode::DuplicateDeclaration,
            "duplicate declaration kind/id/revision",
        ))
    } else {
        Ok(())
    }
}

struct PlanFacts {
    work_packages: BTreeSet<WorkPackageId>,
    incoming: BTreeMap<WorkPackageId, Vec<(WorkPackageId, WorkPackageId)>>,
    topological: Vec<WorkPackageId>,
    frontier: Vec<WorkPackageId>,
}

fn validate_plan(
    plan: &PlanRevision,
    selected_specs: &BTreeMap<WorkPackageId, &WorkPackageSpecRevision>,
    stats: &mut CompilationStats,
) -> Result<PlanFacts, EngineError> {
    let mut requirements = BTreeMap::new();
    let mut work_packages = BTreeSet::new();
    for requirement in &plan.requirements {
        if requirements
            .insert(requirement.id.clone(), requirement)
            .is_some()
        {
            return Err(EngineError::new(
                EngineErrorCode::DuplicateId,
                "duplicate Requirement ID",
            ));
        }
        work_packages.insert(requirement.owner_work_package_id.clone());
    }
    let mut milestones = BTreeSet::new();
    let mut work_package_bindings = BTreeMap::<WorkPackageId, MilestoneId>::new();
    for milestone in &plan.milestones {
        if !milestones.insert(milestone.id.clone()) {
            return Err(EngineError::new(
                EngineErrorCode::DuplicateId,
                "duplicate Milestone ID",
            ));
        }
        let mut local = BTreeSet::new();
        for work_package in &milestone.work_package_ids {
            if !local.insert(work_package.clone())
                || work_package_bindings
                    .insert(work_package.clone(), milestone.id.clone())
                    .is_some()
            {
                return Err(EngineError::new(
                    EngineErrorCode::DuplicateBinding,
                    "WorkPackage must belong to exactly one Milestone",
                ));
            }
            work_packages.insert(work_package.clone());
        }
    }
    if work_packages
        .iter()
        .any(|work_package| !work_package_bindings.contains_key(work_package))
    {
        return Err(EngineError::new(
            EngineErrorCode::DuplicateBinding,
            "every WorkPackage must have one Milestone binding",
        ));
    }

    let mut adjacency = work_packages
        .iter()
        .cloned()
        .map(|work_package| (work_package, Vec::new()))
        .collect::<BTreeMap<_, _>>();
    let mut incoming = BTreeMap::<WorkPackageId, Vec<(WorkPackageId, WorkPackageId)>>::new();
    let mut edges = BTreeSet::new();
    for edge in &plan.execution_dependencies {
        if !work_packages.contains(&edge.upstream_work_package_id)
            || !work_packages.contains(&edge.downstream_work_package_id)
        {
            return Err(EngineError::new(
                EngineErrorCode::UnknownWorkPackage,
                "dependency endpoint is outside the Plan WorkPackage universe",
            ));
        }
        if edge.upstream_work_package_id == edge.downstream_work_package_id {
            return Err(EngineError::new(
                EngineErrorCode::DependencyCycle,
                "dependency self-loop",
            ));
        }
        let key = (
            edge.upstream_work_package_id.clone(),
            edge.downstream_work_package_id.clone(),
        );
        if !edges.insert(key.clone()) {
            return Err(EngineError::new(
                EngineErrorCode::DuplicateId,
                "duplicate dependency edge key",
            ));
        }
        adjacency
            .get_mut(&edge.upstream_work_package_id)
            .expect("validated work_package")
            .push(edge.downstream_work_package_id.clone());
        incoming
            .entry(edge.downstream_work_package_id.clone())
            .or_default()
            .push(key);
    }
    for targets in adjacency.values_mut() {
        targets.sort();
    }
    for edges in incoming.values_mut() {
        edges.sort();
    }
    stats.work_packages_indexed = work_packages.len();
    stats.dependency_edges_indexed = plan.execution_dependencies.len();
    tarjan_validate(&adjacency, stats)?;
    let topological = topological_order(&adjacency, stats)?;

    let mut frontier = BTreeSet::new();
    for work_package in &plan.selected_frontier {
        if !frontier.insert(work_package.clone()) {
            return Err(EngineError::new(
                EngineErrorCode::DuplicateId,
                "duplicate selected frontier WorkPackage",
            ));
        }
        if !work_packages.contains(work_package) {
            return Err(EngineError::new(
                EngineErrorCode::UnknownWorkPackage,
                "frontier refers to an unknown WorkPackage",
            ));
        }
    }
    for (work_package_id, spec) in selected_specs {
        if !work_packages.contains(work_package_id) {
            return Err(EngineError::new(
                EngineErrorCode::UnknownWorkPackage,
                "selected WorkPackageSpec is outside selected Plan",
            ));
        }
        validate_spec(spec, &requirements)?;
    }
    Ok(PlanFacts {
        work_packages,
        incoming,
        topological,
        frontier: frontier.into_iter().collect(),
    })
}

fn validate_spec(
    spec: &WorkPackageSpecRevision,
    requirements: &BTreeMap<RequirementId, &keelume_model::RequirementClaim>,
) -> Result<(), EngineError> {
    if spec.owned_requirements.is_empty() && spec.integration_outcome.is_none() {
        return Err(EngineError::new(
            EngineErrorCode::InvalidWorkPackageSpec,
            "WorkPackageSpec must own a Requirement or state an integration outcome",
        ));
    }
    let mut owned = BTreeSet::new();
    for requirement_id in &spec.owned_requirements {
        if !owned.insert(requirement_id.clone()) {
            return Err(EngineError::new(
                EngineErrorCode::DuplicateId,
                "duplicate owned Requirement reference",
            ));
        }
        let requirement = requirements.get(requirement_id).ok_or_else(|| {
            EngineError::new(
                EngineErrorCode::UnknownRequirement,
                "WorkPackageSpec owns an unknown Requirement",
            )
        })?;
        if requirement.owner_work_package_id != spec.work_package_id {
            return Err(EngineError::new(
                EngineErrorCode::InvalidWorkPackageSpec,
                "WorkPackageSpec Requirement ownership differs from Plan",
            ));
        }
    }
    let mut acceptance = BTreeSet::new();
    for criterion in &spec.acceptance {
        if !acceptance.insert(criterion.id.clone()) {
            return Err(EngineError::new(
                EngineErrorCode::DuplicateId,
                "duplicate Acceptance ID",
            ));
        }
        let mut references = BTreeSet::new();
        for requirement_id in &criterion.requirement_ids {
            if !references.insert(requirement_id.clone()) || !owned.contains(requirement_id) {
                return Err(EngineError::new(
                    EngineErrorCode::UnknownRequirement,
                    "Acceptance references a non-owned Requirement",
                ));
            }
        }
    }
    let mut verifications = BTreeSet::new();
    for verification in &spec.verifications {
        if !verifications.insert(verification.id.clone()) {
            return Err(EngineError::new(
                EngineErrorCode::DuplicateId,
                "duplicate Verification ID",
            ));
        }
        let mut references = BTreeSet::new();
        for acceptance_id in &verification.acceptance_ids {
            if !references.insert(acceptance_id.clone()) || !acceptance.contains(acceptance_id) {
                return Err(EngineError::new(
                    EngineErrorCode::InvalidWorkPackageSpec,
                    "Verification references an unknown Acceptance",
                ));
            }
        }
    }
    Ok(())
}

fn emit_plan_claims(
    builder: &mut GraphBuilder,
    plan: &PlanRevision,
    facts: &PlanFacts,
    selected_specs: &BTreeMap<WorkPackageId, &WorkPackageSpecRevision>,
) -> Result<(), EngineError> {
    for work_package_id in &facts.work_packages {
        builder.add(
            ClaimKey::WorkPackage {
                work_package_id: work_package_id.clone(),
            },
            json!({"work_package_id": work_package_id}),
            Vec::new(),
        )?;
    }
    builder.add(ClaimKey::PlanGoal, json!({"goal": plan.goal}), Vec::new())?;
    builder.add(
        ClaimKey::PlanBoundaries,
        json!({
            "observable_success": sorted_unique_values(&plan.observable_success)?,
            "non_goals": sorted_unique_values(&plan.non_goals)?,
            "constraints": sorted_unique_values(&plan.constraints)?,
            "assumptions": sorted_unique_values(&plan.assumptions)?,
            "unacceptable_failures": sorted_unique_values(&plan.unacceptable_failures)?,
        }),
        Vec::new(),
    )?;
    builder.add(
        ClaimKey::MilestoneOrder,
        json!({"milestone_ids": plan.milestones.iter().map(|item| item.id.clone()).collect::<Vec<_>>() }),
        Vec::new(),
    )?;
    builder.add(
        ClaimKey::SelectedFrontier,
        json!({"work_package_ids": facts.frontier}),
        Vec::new(),
    )?;

    let mut plan_dependencies = vec![
        ClaimKey::PlanGoal,
        ClaimKey::PlanBoundaries,
        ClaimKey::MilestoneOrder,
        ClaimKey::SelectedFrontier,
    ];
    for requirement in &plan.requirements {
        let key = ClaimKey::Requirement {
            requirement_id: requirement.id.clone(),
        };
        builder.add(
            key.clone(),
            json!({"id": requirement.id, "title": requirement.title, "kind": requirement.kind}),
            vec![ClaimKey::WorkPackage {
                work_package_id: requirement.owner_work_package_id.clone(),
            }],
        )?;
        plan_dependencies.push(key);
    }
    for milestone in &plan.milestones {
        let key = ClaimKey::Milestone {
            milestone_id: milestone.id.clone(),
        };
        builder.add(
            key.clone(),
            json!({
                "id": milestone.id,
                "title": milestone.title,
                "outcome": milestone.outcome,
                "exit_conditions": sorted_unique_values(&milestone.exit_conditions)?,
            }),
            milestone
                .work_package_ids
                .iter()
                .map(|work_package_id| ClaimKey::WorkPackage {
                    work_package_id: work_package_id.clone(),
                })
                .collect(),
        )?;
        plan_dependencies.push(key);
    }
    for edge in &plan.execution_dependencies {
        let key = ClaimKey::Dependency {
            upstream_work_package_id: edge.upstream_work_package_id.clone(),
            downstream_work_package_id: edge.downstream_work_package_id.clone(),
        };
        builder.add(
            key.clone(),
            json!({
                "upstream_work_package_id": edge.upstream_work_package_id,
                "downstream_work_package_id": edge.downstream_work_package_id,
                "intent": edge.intent,
            }),
            vec![ClaimKey::WorkPackage {
                work_package_id: edge.upstream_work_package_id.clone(),
            }],
        )?;
        plan_dependencies.push(key);
    }
    let mut plan_value = json!({});
    if let Some(contract) = &plan.responsibility_contract {
        plan_value["responsibility_contract"] = semantic::responsibility_contract_value(contract)?;
    }
    builder.add(ClaimKey::PlanRoot, plan_value, plan_dependencies)?;

    for (work_package_id, spec) in selected_specs {
        emit_spec_claims(builder, work_package_id, spec, facts, selected_specs)?;
    }
    Ok(())
}

fn emit_spec_claims(
    builder: &mut GraphBuilder,
    work_package_id: &WorkPackageId,
    spec: &WorkPackageSpecRevision,
    facts: &PlanFacts,
    selected_specs: &BTreeMap<WorkPackageId, &WorkPackageSpecRevision>,
) -> Result<(), EngineError> {
    let context_key = ClaimKey::WorkPackageDependencyContext {
        work_package_id: work_package_id.clone(),
    };
    let mut context_dependencies = Vec::new();
    for (upstream, downstream) in facts.incoming.get(work_package_id).into_iter().flatten() {
        context_dependencies.push(ClaimKey::Dependency {
            upstream_work_package_id: upstream.clone(),
            downstream_work_package_id: downstream.clone(),
        });
        if selected_specs.contains_key(upstream) {
            context_dependencies.push(ClaimKey::WorkPackageSpecRoot {
                work_package_id: upstream.clone(),
            });
        }
    }
    builder.add(context_key.clone(), json!({}), context_dependencies)?;

    let outcome = ClaimKey::WorkPackageOutcome {
        work_package_id: work_package_id.clone(),
    };
    let in_scope = ClaimKey::WorkPackageInScope {
        work_package_id: work_package_id.clone(),
    };
    let out_of_scope = ClaimKey::WorkPackageOutOfScope {
        work_package_id: work_package_id.clone(),
    };
    let allowed_paths = ClaimKey::AllowedPaths {
        work_package_id: work_package_id.clone(),
    };
    let integration = ClaimKey::IntegrationOutcome {
        work_package_id: work_package_id.clone(),
    };
    let stop = ClaimKey::StopConditions {
        work_package_id: work_package_id.clone(),
    };
    builder.add(outcome.clone(), json!({"goal": spec.goal}), Vec::new())?;
    builder.add(
        in_scope.clone(),
        json!({"in_scope": sorted_unique_values(&spec.in_scope)?}),
        Vec::new(),
    )?;
    builder.add(
        out_of_scope.clone(),
        json!({"out_of_scope": sorted_unique_values(&spec.out_of_scope)?}),
        Vec::new(),
    )?;
    builder.add(
        allowed_paths.clone(),
        json!({"allowed_paths": sorted_unique_values(&spec.allowed_paths)?}),
        Vec::new(),
    )?;
    builder.add(
        integration.clone(),
        json!({"integration_outcome": spec.integration_outcome}),
        Vec::new(),
    )?;
    builder.add(
        stop.clone(),
        json!({"stop_conditions": sorted_unique_values(&spec.stop_conditions)?}),
        Vec::new(),
    )?;

    let mut root_dependencies = vec![
        ClaimKey::WorkPackage {
            work_package_id: work_package_id.clone(),
        },
        context_key,
        outcome,
        in_scope,
        out_of_scope,
        allowed_paths,
        integration,
        stop,
    ];
    root_dependencies.extend(spec.owned_requirements.iter().map(|requirement_id| {
        ClaimKey::Requirement {
            requirement_id: requirement_id.clone(),
        }
    }));
    for criterion in &spec.acceptance {
        let key = ClaimKey::Acceptance {
            work_package_id: work_package_id.clone(),
            acceptance_id: criterion.id.clone(),
        };
        builder.add(
            key.clone(),
            json!({
                "id": criterion.id,
                "scenario": criterion.scenario,
                "statement": criterion.statement,
            }),
            criterion
                .requirement_ids
                .iter()
                .map(|requirement_id| ClaimKey::Requirement {
                    requirement_id: requirement_id.clone(),
                })
                .collect(),
        )?;
        root_dependencies.push(key);
    }
    for verification in &spec.verifications {
        let key = ClaimKey::Verification {
            work_package_id: work_package_id.clone(),
            verification_id: verification.id.clone(),
        };
        builder.add(
            key.clone(),
            json!({
                "id": verification.id,
                "tier": verification.tier,
                "procedure": verification.procedure,
            }),
            verification
                .acceptance_ids
                .iter()
                .map(|acceptance_id| ClaimKey::Acceptance {
                    work_package_id: work_package_id.clone(),
                    acceptance_id: acceptance_id.clone(),
                })
                .collect(),
        )?;
        root_dependencies.push(key);
    }
    builder.add(
        ClaimKey::WorkPackageSpecRoot {
            work_package_id: work_package_id.clone(),
        },
        json!({}),
        root_dependencies,
    )?;
    Ok(())
}

#[derive(Default)]
struct GraphBuilder {
    pending: BTreeMap<ClaimKey, PendingClaim>,
}

struct PendingClaim {
    content: Value,
    dependencies: Vec<ClaimKey>,
}

impl GraphBuilder {
    fn add(
        &mut self,
        key: ClaimKey,
        content: Value,
        mut dependencies: Vec<ClaimKey>,
    ) -> Result<(), EngineError> {
        dependencies = sort_claim_keys(dependencies);
        if dependencies.windows(2).any(|items| items[0] == items[1]) {
            return Err(EngineError::new(
                EngineErrorCode::DuplicateClaim,
                "claim contains a duplicate dependency",
            ));
        }
        if self
            .pending
            .insert(
                key,
                PendingClaim {
                    content,
                    dependencies,
                },
            )
            .is_some()
        {
            return Err(EngineError::new(
                EngineErrorCode::DuplicateClaim,
                "duplicate ClaimKey",
            ));
        }
        Ok(())
    }

    fn finish(self) -> Result<CommitmentGraph, EngineError> {
        for pending in self.pending.values() {
            for dependency in &pending.dependencies {
                if !self.pending.contains_key(dependency) {
                    return Err(EngineError::new(
                        EngineErrorCode::MissingClaim,
                        "claim dependency is missing",
                    ));
                }
            }
        }
        let mut nodes = BTreeMap::new();
        let mut visiting = BTreeSet::new();
        for key in self.pending.keys() {
            resolve_claim(key, &self.pending, &mut nodes, &mut visiting)?;
        }
        let mut reverse = BTreeMap::<ClaimKey, Vec<ClaimKey>>::new();
        for node in nodes.values() {
            reverse.entry(node.key.clone()).or_default();
            for dependency in &node.dependencies {
                reverse
                    .entry(dependency.clone())
                    .or_default()
                    .push(node.key.clone());
            }
        }
        for consumers in reverse.values_mut() {
            *consumers = sort_claim_keys(std::mem::take(consumers));
        }
        Ok(CommitmentGraph { nodes, reverse })
    }
}

fn resolve_claim(
    key: &ClaimKey,
    pending: &BTreeMap<ClaimKey, PendingClaim>,
    nodes: &mut BTreeMap<ClaimKey, ClaimNode>,
    visiting: &mut BTreeSet<ClaimKey>,
) -> Result<Sha256Digest, EngineError> {
    if let Some(node) = nodes.get(key) {
        return Ok(node.root.clone());
    }
    if !visiting.insert(key.clone()) {
        return Err(EngineError::new(
            EngineErrorCode::CyclicClaim,
            "claim dependency cycle",
        ));
    }
    let claim = pending.get(key).ok_or_else(|| {
        EngineError::new(EngineErrorCode::MissingClaim, "claim dependency is missing")
    })?;
    let content_bytes = canonicalize_json_value_v1(&claim.content).map_err(model_error)?;
    let content_digest = sha256(&content_bytes);
    let mut dependency_values = Vec::with_capacity(claim.dependencies.len());
    for dependency in &claim.dependencies {
        let root = resolve_claim(dependency, pending, nodes, visiting)?;
        dependency_values.push(json!({"key": dependency, "root": root}));
    }
    let preimage = canonicalize_json_value_v1(&json!({
        "algorithm": "keelume-claim-root-v1",
        "content_digest": content_digest,
        "dependencies": dependency_values,
        "key": key,
    }))
    .map_err(model_error)?;
    let root = sha256(&preimage);
    visiting.remove(key);
    nodes.insert(
        key.clone(),
        ClaimNode {
            key: key.clone(),
            content_digest,
            dependencies: claim.dependencies.clone(),
            root: root.clone(),
        },
    );
    Ok(root)
}

fn tarjan_validate(
    adjacency: &BTreeMap<WorkPackageId, Vec<WorkPackageId>>,
    stats: &mut CompilationStats,
) -> Result<(), EngineError> {
    struct Tarjan<'a> {
        adjacency: &'a BTreeMap<WorkPackageId, Vec<WorkPackageId>>,
        next: usize,
        indexes: BTreeMap<WorkPackageId, usize>,
        low: BTreeMap<WorkPackageId, usize>,
        stack: Vec<WorkPackageId>,
        on_stack: BTreeSet<WorkPackageId>,
        components: Vec<Vec<WorkPackageId>>,
        node_visits: usize,
        edge_inspections: usize,
    }
    impl Tarjan<'_> {
        fn visit(&mut self, node: WorkPackageId) {
            let index = self.next;
            self.next += 1;
            self.node_visits += 1;
            self.indexes.insert(node.clone(), index);
            self.low.insert(node.clone(), index);
            self.stack.push(node.clone());
            self.on_stack.insert(node.clone());
            for target in &self.adjacency[&node] {
                self.edge_inspections += 1;
                if !self.indexes.contains_key(target) {
                    self.visit(target.clone());
                    let target_low = self.low[target];
                    let node_low = self.low[&node].min(target_low);
                    self.low.insert(node.clone(), node_low);
                } else if self.on_stack.contains(target) {
                    let node_low = self.low[&node].min(self.indexes[target]);
                    self.low.insert(node.clone(), node_low);
                }
            }
            if self.low[&node] == self.indexes[&node] {
                let mut component = Vec::new();
                loop {
                    let member = self.stack.pop().expect("Tarjan stack contains root");
                    self.on_stack.remove(&member);
                    component.push(member.clone());
                    if member == node {
                        break;
                    }
                }
                self.components.push(component);
            }
        }
    }
    let mut tarjan = Tarjan {
        adjacency,
        next: 0,
        indexes: BTreeMap::new(),
        low: BTreeMap::new(),
        stack: Vec::new(),
        on_stack: BTreeSet::new(),
        components: Vec::new(),
        node_visits: 0,
        edge_inspections: 0,
    };
    for work_package in adjacency.keys() {
        if !tarjan.indexes.contains_key(work_package) {
            tarjan.visit(work_package.clone());
        }
    }
    stats.tarjan_node_visits = tarjan.node_visits;
    stats.tarjan_edge_inspections = tarjan.edge_inspections;
    if tarjan
        .components
        .iter()
        .any(|component| component.len() > 1)
    {
        return Err(EngineError::new(
            EngineErrorCode::DependencyCycle,
            "WorkPackage dependency graph contains a strongly connected component",
        ));
    }
    Ok(())
}

fn topological_order(
    adjacency: &BTreeMap<WorkPackageId, Vec<WorkPackageId>>,
    stats: &mut CompilationStats,
) -> Result<Vec<WorkPackageId>, EngineError> {
    let mut indegree = adjacency
        .keys()
        .cloned()
        .map(|work_package| (work_package, 0usize))
        .collect::<BTreeMap<_, _>>();
    for targets in adjacency.values() {
        for target in targets {
            *indegree.get_mut(target).expect("validated endpoint") += 1;
        }
    }
    let mut ready = indegree
        .iter()
        .filter(|(_, degree)| **degree == 0)
        .map(|(work_package, _)| work_package.clone())
        .collect::<BTreeSet<_>>();
    let mut order = Vec::with_capacity(adjacency.len());
    while let Some(work_package) = ready.pop_first() {
        stats.topo_node_pops += 1;
        order.push(work_package.clone());
        for target in &adjacency[&work_package] {
            stats.topo_edge_inspections += 1;
            let degree = indegree.get_mut(target).expect("validated endpoint");
            *degree -= 1;
            if *degree == 0 {
                ready.insert(target.clone());
            }
        }
    }
    if order.len() != adjacency.len() {
        return Err(EngineError::new(
            EngineErrorCode::DependencyCycle,
            "WorkPackage dependency graph is cyclic",
        ));
    }
    Ok(order)
}

pub(crate) fn sha256(bytes: &[u8]) -> Sha256Digest {
    let digest = Sha256::digest(bytes);
    let mut value = String::with_capacity(71);
    value.push_str("sha256:");
    for byte in digest {
        use std::fmt::Write;
        write!(&mut value, "{byte:02x}").expect("writing into String cannot fail");
    }
    Sha256Digest::new(value).expect("SHA-256 encoder emits valid bytes")
}

pub(crate) fn sort_claim_keys(mut keys: Vec<ClaimKey>) -> Vec<ClaimKey> {
    keys.sort_by_cached_key(ClaimKey::to_canonical_json_v1);
    keys
}

fn sorted_unique_values<T: Serialize>(items: &[T]) -> Result<Vec<Value>, EngineError> {
    let mut keyed = items
        .iter()
        .map(|item| {
            let value = serde_json::to_value(item).map_err(|error| {
                EngineError::new(EngineErrorCode::InvalidWorkPackageSpec, error.to_string())
            })?;
            let bytes = canonicalize_json_value_v1(&value).map_err(model_error)?;
            Ok((bytes, value))
        })
        .collect::<Result<Vec<_>, EngineError>>()?;
    keyed.sort_by(|left, right| left.0.cmp(&right.0));
    keyed.dedup_by(|left, right| left.0 == right.0);
    Ok(keyed.into_iter().map(|(_, value)| value).collect())
}

fn work_package_spec_ref_cmp(
    left: &WorkPackageSpecRef,
    right: &WorkPackageSpecRef,
) -> std::cmp::Ordering {
    (&left.work_package_id, left.revision).cmp(&(&right.work_package_id, right.revision))
}
