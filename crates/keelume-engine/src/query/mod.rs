use std::collections::{BTreeMap, BTreeSet, VecDeque};

use keelume_model::declaration::DeclarationPayload;
use keelume_model::{
    DeclarationState, PlanId, PlanRef, ProjectId, Revision, Sha256Digest, SurveyId, WorkPackageId,
    WorkPackageSpecRef,
};
use serde::Serialize;

use crate::{
    compile::{
        engine::Engine,
        graph::{ClaimKey, Compiler, sha256},
    },
    error::{EngineError, EngineErrorCode},
    projection::{GeneratedProjection, ProjectionKind, generate},
};

#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DeclarationIdentity {
    Project,
    Survey { survey_id: SurveyId },
    Plan { plan_id: PlanId },
    WorkPackageSpec { work_package_id: WorkPackageId },
}

#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DeclarationRef {
    Project {
        project_id: ProjectId,
    },
    Survey {
        survey_id: SurveyId,
        revision: Revision,
    },
    Plan {
        plan_id: PlanId,
        revision: Revision,
    },
    WorkPackageSpec {
        work_package_id: WorkPackageId,
        revision: Revision,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub enum HistoryFilter {
    All,
    Identity(DeclarationIdentity),
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ClaimSummary {
    pub key: ClaimKey,
    pub root: Sha256Digest,
    pub dependencies: Vec<ClaimKey>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ActiveView {
    pub project_id: ProjectId,
    pub active_root: Sha256Digest,
    pub selected_plan: Option<PlanRef>,
    pub plan_root: Option<Sha256Digest>,
    pub selected_work_package_specs: Vec<WorkPackageSpecRef>,
    pub work_package_spec_roots: BTreeMap<WorkPackageId, Sha256Digest>,
    pub topological_work_packages: Vec<WorkPackageId>,
    pub frontier: Vec<WorkPackageId>,
    pub claims: Vec<ClaimSummary>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct HistoryEntry {
    pub declaration_ref: DeclarationRef,
    pub state: Option<DeclarationState>,
    pub semantic_root: Sha256Digest,
    pub selected: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct HistoryView {
    pub entries: Vec<HistoryEntry>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct HistoryPage {
    pub entries: Vec<HistoryEntry>,
    /// Full transient declaration index, rebuilt on every page (not bounded by limit).
    pub indexed_declarations: u64,
    pub skipped_entries: u64,
    pub projected_entries: u64,
    pub next_offset: Option<u64>,
}

#[derive(Debug, thiserror::Error)]
pub enum HistoryPageError {
    #[error("history limit must be between 1 and 4096 (received {requested})")]
    InvalidLimit { requested: u64 },
    #[error("history offset is beyond the declaration index")]
    ContinuationPastEnd,
    #[error("history offset plus limit overflows")]
    WorkOverflow,
    #[error(transparent)]
    Engine(#[from] EngineError),
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WhyView {
    pub subject: ClaimKey,
    pub dependency_order: Vec<ClaimSummary>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct TraceView {
    pub subject: ClaimKey,
    pub path: Vec<ClaimSummary>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub enum Query {
    Active,
    History(HistoryFilter),
    Why(ClaimKey),
    Trace(ClaimKey),
    Projection(ProjectionKind),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum QueryResult {
    Active(ActiveView),
    History(HistoryView),
    Why(WhyView),
    Trace(TraceView),
    Projection(GeneratedProjection),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CurrentQueryKind {
    Why,
    Trace,
}

/// A deterministic work offset, not retained traversal state or authority.
/// Application callers must additionally bind their acquired source/selection.
/// Version 1 uses stored dependency order: dependency-first deduplicated DFS
/// for Why, and first-discovery BFS predecessors for Trace.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CurrentQueryContinuation {
    pub algorithm_version: u32,
    pub kind: CurrentQueryKind,
    pub subject: ClaimKey,
    pub active_root: Sha256Digest,
    pub next_work_offset: u64,
}

/// A header begins one ClaimSummary; exactly dependency_count following
/// Dependency fragments finish it (zero finishes at the header). Fragments
/// may span pages. A page boundary alone never completes a partial claim.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CurrentClaimFragment {
    ClaimHeader {
        key: ClaimKey,
        root: Sha256Digest,
        dependency_count: usize,
    },
    Dependency {
        key: ClaimKey,
    },
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
pub struct CurrentQueryWork {
    pub replayed: u64,
    pub advanced: u64,
    pub total: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CurrentQueryPage {
    pub kind: CurrentQueryKind,
    pub subject: ClaimKey,
    pub active_root: Sha256Digest,
    pub work: CurrentQueryWork,
    pub items: Vec<CurrentClaimFragment>,
    /// Only None means the entire traversal AND fragment stream completed.
    /// An empty items page with Some continuation is still in progress.
    pub continuation: Option<CurrentQueryContinuation>,
}

/// Query-local input failures do not masquerade as compilation errors.
#[derive(Debug, thiserror::Error)]
pub enum CurrentQueryError {
    #[error("query work limit must be between 1 and 4096 (received {requested})")]
    InvalidLimit { requested: u64 },
    #[error("continuation algorithm, kind, subject, or active root does not match")]
    ContinuationMismatch,
    #[error("continuation is beyond completed traversal after {replayed_work} replayed steps")]
    ContinuationPastEnd { replayed_work: u64 },
    #[error("continuation offset plus work limit overflows")]
    WorkOverflow,
    #[error("{error}")]
    Engine {
        #[source]
        error: EngineError,
        work: CurrentQueryWork,
    },
}

impl crate::compile::CurrentCompilation {
    /// Bound NEW work and payload, not the scalar cursor's prefix replay.
    ///
    /// A work unit is one DFS/BFS node transition, one dependency inspection,
    /// one Trace predecessor step, one fragment emission, or terminal check.
    /// Fixed input lookups and ordered-map operations are not CPU instruction
    /// counts. Each unit emits at most one bounded fragment; no adjacency list
    /// or complete Trace path is cloned into a single output item.
    /// Claim keys contain at most two model IDs (each <=64 ASCII bytes), not
    /// declaration text, so limiting fragment count also bounds page bytes.
    ///
    /// Default limit is 256, allowed range 1..=4096. Every request reconstructs
    /// transient graph-only scratch and reports all replayed units separately.
    /// Total request work can exceed 4096; no history or persistent cache is used.
    pub fn query_page(
        &self,
        kind: CurrentQueryKind,
        subject: ClaimKey,
        limit: Option<u64>,
        continuation: Option<&CurrentQueryContinuation>,
    ) -> Result<CurrentQueryPage, CurrentQueryError> {
        let limit = limit.unwrap_or(256);
        if !(1..=4096).contains(&limit) {
            return Err(CurrentQueryError::InvalidLimit { requested: limit });
        }
        let offset = if let Some(cursor) = continuation {
            if cursor.algorithm_version != 1
                || cursor.kind != kind
                || cursor.subject != subject
                || &cursor.active_root != self.active_root()
            {
                return Err(CurrentQueryError::ContinuationMismatch);
            }
            cursor.next_work_offset
        } else {
            0
        };
        offset
            .checked_add(limit)
            .ok_or(CurrentQueryError::WorkOverflow)?;
        let graph = self.graph();
        let node = graph
            .node(&subject)
            .ok_or_else(|| CurrentQueryError::Engine {
                error: EngineError::new(
                    EngineErrorCode::UnknownClaim,
                    match kind {
                        CurrentQueryKind::Why => "Why subject is not an active claim",
                        CurrentQueryKind::Trace => "Trace subject is not an active claim",
                    },
                ),
                work: CurrentQueryWork::default(),
            })?;
        let mut walk = match kind {
            CurrentQueryKind::Why => CurrentWalk::Why(WhyWalk::new(graph, node)),
            CurrentQueryKind::Trace => CurrentWalk::Trace(TraceWalk::new(graph, &node.key)),
        };
        let mut work = CurrentQueryWork::default();
        let mut items = Vec::new();
        let mut complete = false;
        while work.replayed < offset || work.advanced < limit {
            let replaying = work.replayed < offset;
            if replaying {
                work.replayed += 1;
            } else {
                work.advanced += 1;
            }
            work.total += 1; // offset + limit was checked before any walk.
            let step = match &mut walk {
                CurrentWalk::Why(walk) => Ok(walk.step()),
                CurrentWalk::Trace(walk) => walk.step(),
            }
            .map_err(|error| CurrentQueryError::Engine { error, work })?;
            match step {
                WalkStep::Complete if replaying => {
                    return Err(CurrentQueryError::ContinuationPastEnd {
                        replayed_work: work.replayed,
                    });
                }
                WalkStep::Complete => {
                    complete = true;
                    break;
                }
                WalkStep::Fragment(item) if !replaying => items.push(item),
                _ => {}
            }
        }
        Ok(CurrentQueryPage {
            kind,
            subject: subject.clone(),
            active_root: self.active_root().clone(),
            work,
            items,
            continuation: (!complete).then(|| CurrentQueryContinuation {
                algorithm_version: 1,
                kind,
                subject,
                active_root: self.active_root().clone(),
                next_work_offset: work.total,
            }),
        })
    }
}

enum CurrentWalk<'a> {
    Why(WhyWalk<'a>),
    Trace(TraceWalk<'a>),
}

enum WalkStep {
    Progress,
    Fragment(CurrentClaimFragment),
    Complete,
}

/// One summary is streamed in place; never clone its whole adjacency list.
struct ClaimEmission<'a> {
    node: &'a crate::compile::ClaimNode,
    next_dependency: Option<usize>,
}

impl<'a> ClaimEmission<'a> {
    fn new(node: &'a crate::compile::ClaimNode) -> Self {
        Self {
            node,
            next_dependency: None,
        }
    }
    fn step(slot: &mut Option<Self>) -> WalkStep {
        let current = slot.as_mut().expect("pending claim emission");
        let item = match current.next_dependency {
            None => {
                current.next_dependency = Some(0);
                CurrentClaimFragment::ClaimHeader {
                    key: current.node.key.clone(),
                    root: current.node.root.clone(),
                    dependency_count: current.node.dependencies.len(),
                }
            }
            Some(index) => {
                let key = current.node.dependencies[index].clone();
                current.next_dependency = Some(index + 1);
                CurrentClaimFragment::Dependency { key }
            }
        };
        if current.next_dependency == Some(current.node.dependencies.len()) {
            *slot = None;
        }
        WalkStep::Fragment(item)
    }
}

struct WhyWalk<'a> {
    graph: &'a crate::compile::CommitmentGraph,
    stack: Vec<(&'a crate::compile::ClaimNode, usize)>,
    visited: BTreeSet<&'a ClaimKey>,
    emission: Option<ClaimEmission<'a>>,
}

impl<'a> WhyWalk<'a> {
    fn new(
        graph: &'a crate::compile::CommitmentGraph,
        subject: &'a crate::compile::ClaimNode,
    ) -> Self {
        Self {
            graph,
            stack: vec![(subject, 0)],
            visited: BTreeSet::from([&subject.key]),
            emission: None,
        }
    }
    fn step(&mut self) -> WalkStep {
        if self.emission.is_some() {
            return ClaimEmission::step(&mut self.emission);
        }
        let Some((node, index)) = self.stack.last_mut() else {
            return WalkStep::Complete;
        };
        if let Some(dependency) = node.dependencies.get(*index) {
            *index += 1;
            if self.visited.insert(dependency) {
                self.stack
                    .push((self.graph.node(dependency).expect("checked dependency"), 0));
            }
        } else {
            let (node, _) = self.stack.pop().expect("pending DFS node");
            self.emission = Some(ClaimEmission::new(node));
        }
        WalkStep::Progress
    }
}

struct TraceWalk<'a> {
    graph: &'a crate::compile::CommitmentGraph,
    subject: &'a ClaimKey,
    queue: VecDeque<&'a ClaimKey>,
    discovered: BTreeSet<&'a ClaimKey>,
    predecessor: BTreeMap<&'a ClaimKey, &'a ClaimKey>,
    expanding: Option<(&'a crate::compile::ClaimNode, usize)>,
    backtrack: Option<&'a ClaimKey>,
    reverse_path: Vec<&'a ClaimKey>,
    emit_path: Option<usize>,
    emission: Option<ClaimEmission<'a>>,
}

impl<'a> TraceWalk<'a> {
    fn new(graph: &'a crate::compile::CommitmentGraph, subject: &'a ClaimKey) -> Self {
        let start = &graph
            .node(&ClaimKey::ActiveRoot)
            .expect("checked ActiveRoot")
            .key;
        Self {
            graph,
            subject,
            queue: VecDeque::from([start]),
            discovered: BTreeSet::from([start]),
            predecessor: BTreeMap::new(),
            expanding: None,
            backtrack: None,
            reverse_path: Vec::new(),
            emit_path: None,
            emission: None,
        }
    }
    fn step(&mut self) -> Result<WalkStep, EngineError> {
        if self.emission.is_some() {
            return Ok(ClaimEmission::step(&mut self.emission));
        }
        if let Some(index) = self.emit_path.as_mut() {
            if *index == 0 {
                return Ok(WalkStep::Complete);
            }
            *index -= 1;
            self.emission = Some(ClaimEmission::new(
                self.graph
                    .node(self.reverse_path[*index])
                    .expect("trace node"),
            ));
        } else if let Some(key) = self.backtrack {
            self.reverse_path.push(key);
            if *key == ClaimKey::ActiveRoot {
                self.backtrack = None;
                self.emit_path = Some(self.reverse_path.len());
            } else {
                self.backtrack = Some(self.predecessor[key]);
            }
        } else if let Some((node, index)) = self.expanding.as_mut() {
            if let Some(dependency) = node.dependencies.get(*index) {
                *index += 1;
                if self.discovered.insert(dependency) {
                    self.predecessor.insert(dependency, &node.key);
                    self.queue.push_back(dependency);
                }
            } else {
                self.expanding = None;
            }
        } else if let Some(key) = self.queue.pop_front() {
            if key == self.subject {
                self.backtrack = Some(key);
            } else {
                self.expanding = Some((self.graph.node(key).expect("queued node"), 0));
            }
        } else {
            return Err(EngineError::new(
                EngineErrorCode::TraceUnreachable,
                "claim is not reachable from ActiveRoot",
            ));
        }
        Ok(WalkStep::Progress)
    }
}

impl Engine {
    pub fn query(&self, query: Query) -> Result<QueryResult, EngineError> {
        Ok(match query {
            Query::Active => QueryResult::Active(self.active_view()),
            Query::History(filter) => QueryResult::History(self.history_view(filter)?),
            Query::Why(subject) => QueryResult::Why(self.why_view(subject)?),
            Query::Trace(subject) => QueryResult::Trace(self.trace_view(subject)?),
            Query::Projection(kind) => QueryResult::Projection(generate(&self.current, kind)?),
        })
    }

    fn active_view(&self) -> ActiveView {
        let graph = &self.current.graph;
        let claims = graph
            .keys_in_canonical_order()
            .into_iter()
            .map(|key| summary(graph.node(&key).expect("known graph key")))
            .collect();
        let plan_root = graph
            .node(&ClaimKey::PlanRoot)
            .map(|node| node.root.clone());
        let work_package_spec_roots = self
            .current
            .selected_work_package_specs
            .iter()
            .map(|reference| {
                let key = ClaimKey::WorkPackageSpecRoot {
                    work_package_id: reference.work_package_id.clone(),
                };
                (
                    reference.work_package_id.clone(),
                    graph
                        .node(&key)
                        .expect("selected WorkPackageSpec root")
                        .root
                        .clone(),
                )
            })
            .collect();
        ActiveView {
            project_id: self
                .current
                .input
                .project
                .as_ref()
                .expect("compiled input has Project")
                .id
                .clone(),
            active_root: self.current.active_root.clone(),
            selected_plan: self.current.selected_plan.clone(),
            plan_root,
            selected_work_package_specs: self.current.selected_work_package_specs.clone(),
            work_package_spec_roots,
            topological_work_packages: self.current.topological_work_packages.clone(),
            frontier: self.current.frontier.clone(),
            claims,
        }
    }

    /// Index and sort declaration identities, but project metadata only for
    /// this page. Full catalog acquisition/validation and index cost are not
    /// bounded by the page limit. Ordering and row policy match HistoryView.
    pub fn history_page(
        &self,
        limit: Option<u64>,
        offset: u64,
    ) -> Result<HistoryPage, HistoryPageError> {
        let limit = limit.unwrap_or(256);
        if !(1..=4096).contains(&limit) {
            return Err(HistoryPageError::InvalidLimit { requested: limit });
        }
        let end = offset
            .checked_add(limit)
            .ok_or(HistoryPageError::WorkOverflow)?;
        let input = &self.current.input;
        let mut index = Vec::new();
        if let Some(project) = &input.project {
            index.push((
                DeclarationRef::Project {
                    project_id: project.id.clone(),
                },
                0,
            ));
        }
        index.extend(input.surveys.iter().enumerate().map(|(i, survey)| {
            (
                DeclarationRef::Survey {
                    survey_id: survey.id.clone(),
                    revision: survey.revision,
                },
                i,
            )
        }));
        index.extend(input.plans.iter().enumerate().map(|(i, plan)| {
            (
                DeclarationRef::Plan {
                    plan_id: plan.id.clone(),
                    revision: plan.revision,
                },
                i,
            )
        }));
        index.extend(
            input
                .work_package_specs
                .iter()
                .enumerate()
                .map(|(i, spec)| {
                    (
                        DeclarationRef::WorkPackageSpec {
                            work_package_id: spec.work_package_id.clone(),
                            revision: spec.revision,
                        },
                        i,
                    )
                }),
        );
        index.sort_by_cached_key(|(reference, _)| declaration_ref_bytes(reference));
        let total = index.len() as u64;
        if offset > total {
            return Err(HistoryPageError::ContinuationPastEnd);
        }
        let mut entries = Vec::new();
        for (reference, position) in index.into_iter().skip(offset as usize).take(limit as usize) {
            let (state, payload, selected) = match &reference {
                DeclarationRef::Project { .. } => (
                    None,
                    DeclarationPayload::Project(
                        input.project.as_ref().expect("indexed Project").clone(),
                    ),
                    true,
                ),
                DeclarationRef::Survey { .. } => {
                    let survey = &input.surveys[position];
                    (
                        Some(survey.state),
                        DeclarationPayload::Survey(survey.clone()),
                        false,
                    )
                }
                DeclarationRef::Plan { plan_id, revision } => {
                    let plan = &input.plans[position];
                    let selected = input
                        .selection
                        .selected_plan
                        .as_ref()
                        .is_some_and(|selected| {
                            selected.plan_id == *plan_id && selected.revision == *revision
                        });
                    (
                        Some(plan.state),
                        DeclarationPayload::Plan(plan.clone()),
                        selected,
                    )
                }
                DeclarationRef::WorkPackageSpec {
                    work_package_id,
                    revision,
                } => {
                    let spec = &input.work_package_specs[position];
                    let selected = input.selection.work_package_specs.iter().any(|selected| {
                        selected.work_package_id == *work_package_id
                            && selected.revision == *revision
                    });
                    (
                        Some(spec.state),
                        DeclarationPayload::WorkPackageSpec(spec.clone()),
                        selected,
                    )
                }
            };
            entries.push(history_entry(reference, state, payload, selected)?);
        }
        Ok(HistoryPage {
            projected_entries: entries.len() as u64,
            entries,
            indexed_declarations: total,
            skipped_entries: offset,
            next_offset: (end < total).then_some(end),
        })
    }

    fn history_view(&self, filter: HistoryFilter) -> Result<HistoryView, EngineError> {
        let input = &self.current.input;
        let mut entries = Vec::new();
        if let Some(project) = &input.project {
            entries.push(history_entry(
                DeclarationRef::Project {
                    project_id: project.id.clone(),
                },
                None,
                DeclarationPayload::Project(project.clone()),
                true,
            )?);
        }
        for survey in &input.surveys {
            entries.push(history_entry(
                DeclarationRef::Survey {
                    survey_id: survey.id.clone(),
                    revision: survey.revision,
                },
                Some(survey.state),
                DeclarationPayload::Survey(survey.clone()),
                false,
            )?);
        }
        for plan in &input.plans {
            let selected = input
                .selection
                .selected_plan
                .as_ref()
                .is_some_and(|reference| {
                    reference.plan_id == plan.id && reference.revision == plan.revision
                });
            entries.push(history_entry(
                DeclarationRef::Plan {
                    plan_id: plan.id.clone(),
                    revision: plan.revision,
                },
                Some(plan.state),
                DeclarationPayload::Plan(plan.clone()),
                selected,
            )?);
        }
        for spec in &input.work_package_specs {
            let selected = input.selection.work_package_specs.iter().any(|reference| {
                reference.work_package_id == spec.work_package_id
                    && reference.revision == spec.revision
            });
            entries.push(history_entry(
                DeclarationRef::WorkPackageSpec {
                    work_package_id: spec.work_package_id.clone(),
                    revision: spec.revision,
                },
                Some(spec.state),
                DeclarationPayload::WorkPackageSpec(spec.clone()),
                selected,
            )?);
        }
        entries.sort_by_cached_key(|entry| declaration_ref_bytes(&entry.declaration_ref));
        if let HistoryFilter::Identity(identity) = filter {
            entries.retain(|entry| matches_identity(&entry.declaration_ref, &identity));
        }
        Ok(HistoryView { entries })
    }

    fn why_view(&self, subject: ClaimKey) -> Result<WhyView, EngineError> {
        if !self.current.graph.nodes.contains_key(&subject) {
            return Err(EngineError::new(
                EngineErrorCode::UnknownClaim,
                "Why subject is not an active claim",
            ));
        }
        let mut visited = BTreeSet::new();
        let mut order = Vec::new();
        dependency_first(&self.current.graph, &subject, &mut visited, &mut order);
        Ok(WhyView {
            subject,
            dependency_order: order,
        })
    }

    fn trace_view(&self, subject: ClaimKey) -> Result<TraceView, EngineError> {
        if !self.current.graph.nodes.contains_key(&subject) {
            return Err(EngineError::new(
                EngineErrorCode::UnknownClaim,
                "Trace subject is not an active claim",
            ));
        }
        let start = ClaimKey::ActiveRoot;
        let mut queue = VecDeque::from([start.clone()]);
        let mut discovered = BTreeSet::from([start.clone()]);
        let mut predecessor = BTreeMap::<ClaimKey, ClaimKey>::new();
        while let Some(key) = queue.pop_front() {
            if key == subject {
                break;
            }
            let node = self.current.graph.node(&key).expect("queued graph node");
            for dependency in &node.dependencies {
                if discovered.insert(dependency.clone()) {
                    predecessor.insert(dependency.clone(), key.clone());
                    queue.push_back(dependency.clone());
                }
            }
        }
        if !discovered.contains(&subject) {
            return Err(EngineError::new(
                EngineErrorCode::TraceUnreachable,
                "claim is not reachable from ActiveRoot",
            ));
        }
        let mut keys = vec![subject.clone()];
        let mut cursor = subject.clone();
        while cursor != start {
            cursor = predecessor
                .get(&cursor)
                .expect("discovered non-root has predecessor")
                .clone();
            keys.push(cursor.clone());
        }
        keys.reverse();
        Ok(TraceView {
            subject,
            path: keys
                .iter()
                .map(|key| summary(self.current.graph.node(key).expect("trace graph node")))
                .collect(),
        })
    }
}

fn history_entry(
    declaration_ref: DeclarationRef,
    state: Option<DeclarationState>,
    payload: DeclarationPayload,
    selected: bool,
) -> Result<HistoryEntry, EngineError> {
    let bytes = Compiler::semantic_projection(&payload)?;
    Ok(HistoryEntry {
        declaration_ref,
        state,
        semantic_root: sha256(&bytes),
        selected,
    })
}

fn matches_identity(reference: &DeclarationRef, identity: &DeclarationIdentity) -> bool {
    match (reference, identity) {
        (DeclarationRef::Project { .. }, DeclarationIdentity::Project) => true,
        (
            DeclarationRef::Survey {
                survey_id: left, ..
            },
            DeclarationIdentity::Survey { survey_id: right },
        ) => left == right,
        (
            DeclarationRef::Plan { plan_id: left, .. },
            DeclarationIdentity::Plan { plan_id: right },
        ) => left == right,
        (
            DeclarationRef::WorkPackageSpec {
                work_package_id: left,
                ..
            },
            DeclarationIdentity::WorkPackageSpec {
                work_package_id: right,
            },
        ) => left == right,
        _ => false,
    }
}

fn dependency_first(
    graph: &crate::compile::CommitmentGraph,
    key: &ClaimKey,
    visited: &mut BTreeSet<ClaimKey>,
    order: &mut Vec<ClaimSummary>,
) {
    if !visited.insert(key.clone()) {
        return;
    }
    let node = graph.node(key).expect("known graph key");
    for dependency in &node.dependencies {
        dependency_first(graph, dependency, visited, order);
    }
    order.push(summary(node));
}

fn summary(node: &crate::compile::ClaimNode) -> ClaimSummary {
    ClaimSummary {
        key: node.key.clone(),
        root: node.root.clone(),
        dependencies: node.dependencies.clone(),
    }
}

fn declaration_ref_bytes(reference: &DeclarationRef) -> Vec<u8> {
    let value =
        serde_json::to_value(reference).expect("DeclarationRef serialization is infallible");
    keelume_model::canonicalize_json_value_v1(&value)
        .expect("DeclarationRef has canonical JSON representation")
}
