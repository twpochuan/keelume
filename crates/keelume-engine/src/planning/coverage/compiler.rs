use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, OnceLock};

use keelume_model::declaration::DeclarationPayload;
use keelume_model::{
    DeclarationState, MilestoneId, PlanRef, PlanRevision, RequirementId, Sha256Digest,
    ValidatedText, WorkPackageId, canonicalize_json_value_v1,
};
use serde::Serialize;
use serde_json::{Value, json};

use crate::{
    compile::{
        engine::Engine,
        graph::{ActiveSelection, ClaimKey, CompilationInput, CompiledProject, Compiler},
    },
    error::{EngineError, EngineErrorCode},
};

use super::model::{
    ClaimRefV1, CoverageCandidateRefV1, CoverageComparisonStatsV1, CoverageComparisonV1,
    CoverageErrorCodeV1, CoverageErrorV1, CoverageInputV1, CoverageLensV1, CoverageNodeKeyV1,
    CoverageObjectKeyV1, CoverageObligationKeyV1, CoverageObligationV1, CoverageProofV1,
    CoverageStatsV1, DependencyCoverageRowV1, FrontierClassV1, FrontierRowV1, GoalContractRowV1,
    MilestoneCoverageRowV1, MilestoneVerificationDefinitionV1, RequirementCoverageRowV1,
    WorkPackageBasisV1, WorkPackageCoverageRowV1,
};

const COVERAGE_ALGORITHM: &str = "keelume-coverage-v1";
const NODE_ALGORITHM: &str = "keelume-coverage-node-root-v1";
const DEFINITION_ALGORITHM: &str = "keelume-milestone-verification-definition-id-v1";
const MILESTONE_DISCHARGE_REQUIRED: bool = true;
const ROOT_ALGORITHM: &str = "keelume-coverage-root-v1";

/// Actual producer work during one explicitly observed thread. Phases overlap;
/// their counts must not be added to infer total work or latency.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub struct CoverageWorkCounts {
    pub compile_started: u64,
    pub compile_completed: u64,
    pub proof_started: u64,
    pub proof_completed: u64,
    pub endpoint_started: u64,
    pub endpoint_completed: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CoverageInputWork {
    pub project_id: keelume_model::ProjectId,
    pub plan_ref: PlanRef,
    pub state: DeclarationState,
    pub counts: CoverageWorkCounts,
    pub coverage_roots: Vec<Sha256Digest>,
    pub endpoint_roots: Vec<Sha256Digest>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub struct CoverageWorkSnapshot {
    pub totals: CoverageWorkCounts,
    pub inputs: Vec<CoverageInputWork>,
    pub overflowed: bool,
}

thread_local! {
    static COVERAGE_WORK: std::cell::RefCell<Option<CoverageWorkSnapshot>> =
        const { std::cell::RefCell::new(None) };
}

/// Default-off diagnostic guard, deliberately neither Send nor Sync.
pub struct CoverageWorkProbe {
    _thread: std::marker::PhantomData<std::rc::Rc<()>>,
}
impl CoverageWorkProbe {
    pub fn start() -> Option<Self> {
        COVERAGE_WORK.with(|slot| {
            let mut slot = slot.borrow_mut();
            if slot.is_some() {
                return None;
            }
            *slot = Some(CoverageWorkSnapshot::default());
            Some(Self {
                _thread: std::marker::PhantomData,
            })
        })
    }
    pub fn snapshot(&self) -> CoverageWorkSnapshot {
        COVERAGE_WORK.with(|slot| {
            slot.borrow()
                .as_ref()
                .expect("active coverage probe")
                .clone()
        })
    }
}
impl Drop for CoverageWorkProbe {
    fn drop(&mut self) {
        COVERAGE_WORK.with(|slot| *slot.borrow_mut() = None);
    }
}

#[derive(Clone, Copy)]
enum CoverageWorkEvent {
    CompileStarted,
    CompileCompleted,
    ProofStarted,
    ProofCompleted,
    EndpointStarted,
    EndpointCompleted,
}
fn observe_coverage_work(
    project_id: &keelume_model::ProjectId,
    candidate: &PlanRevision,
    event: CoverageWorkEvent,
    root: Option<&Sha256Digest>,
) {
    fn increment(counts: &mut CoverageWorkCounts, event: CoverageWorkEvent) -> bool {
        let counter = match event {
            CoverageWorkEvent::CompileStarted => &mut counts.compile_started,
            CoverageWorkEvent::CompileCompleted => &mut counts.compile_completed,
            CoverageWorkEvent::ProofStarted => &mut counts.proof_started,
            CoverageWorkEvent::ProofCompleted => &mut counts.proof_completed,
            CoverageWorkEvent::EndpointStarted => &mut counts.endpoint_started,
            CoverageWorkEvent::EndpointCompleted => &mut counts.endpoint_completed,
        };
        match counter.checked_add(1) {
            Some(next) => {
                *counter = next;
                false
            }
            None => true,
        }
    }
    COVERAGE_WORK.with(|slot| {
        let mut slot = slot.borrow_mut();
        let Some(snapshot) = slot.as_mut() else {
            return;
        };
        snapshot.overflowed |= increment(&mut snapshot.totals, event);
        let index = snapshot
            .inputs
            .iter()
            .position(|row| {
                &row.project_id == project_id
                    && row.plan_ref.plan_id == candidate.id
                    && row.plan_ref.revision == candidate.revision
                    && row.state == candidate.state
            })
            .unwrap_or_else(|| {
                snapshot.inputs.push(CoverageInputWork {
                    project_id: project_id.clone(),
                    plan_ref: PlanRef {
                        plan_id: candidate.id.clone(),
                        revision: candidate.revision,
                    },
                    state: candidate.state,
                    counts: CoverageWorkCounts::default(),
                    coverage_roots: Vec::new(),
                    endpoint_roots: Vec::new(),
                });
                snapshot.inputs.len() - 1
            });
        let row = &mut snapshot.inputs[index];
        snapshot.overflowed |= increment(&mut row.counts, event);
        if let Some(root) = root {
            let roots = if matches!(event, CoverageWorkEvent::EndpointCompleted) {
                &mut row.endpoint_roots
            } else {
                &mut row.coverage_roots
            };
            if !roots.contains(root) {
                roots.push(root.clone());
            }
        }
    });
}

/// A successful compiler result tied to its complete borrowed inputs. Neither
/// callers nor serialized data can construct a proof/input pairing.
#[derive(Debug)]
pub(crate) struct CheckedCoverageV1<'a> {
    project: &'a keelume_model::Project,
    candidate: &'a PlanRevision,
    coverage: Arc<CoverageProofV1>,
}
impl CheckedCoverageV1<'_> {
    pub(crate) fn bind_original(
        self,
        original: Arc<keelume_model::artifact::PublishedArtifact>,
    ) -> Result<Arc<CheckedPlanComputationV1>, CoverageErrorV1> {
        if !matches!(&original.payload, DeclarationPayload::Plan(plan) if plan == self.candidate) {
            return Err(source_error(
                "checked coverage and complete Plan original differ",
            ));
        }
        Ok(Arc::new(CheckedPlanComputationV1 {
            project: self.project.clone(),
            original,
            coverage: self.coverage,
            endpoint: OnceLock::new(),
        }))
    }
}

/// Acquisition-local computation sharing the existing artifact allocation.
/// The Project and exact Plan content bind computation, never approval/cut.
#[derive(Debug)]
pub(crate) struct CheckedPlanComputationV1 {
    project: keelume_model::Project,
    original: Arc<keelume_model::artifact::PublishedArtifact>,
    coverage: Arc<CoverageProofV1>,
    endpoint: OnceLock<Result<super::model::PlanCommitmentEndpointV3, CoverageErrorV1>>,
}
impl CheckedPlanComputationV1 {
    pub(crate) fn project(&self) -> &keelume_model::Project {
        &self.project
    }
    pub(crate) fn original(&self) -> &keelume_model::artifact::PublishedArtifact {
        &self.original
    }
    pub(crate) fn candidate(&self) -> &PlanRevision {
        match &self.original.payload {
            DeclarationPayload::Plan(plan) => plan,
            _ => unreachable!("compiler-bound Plan original"),
        }
    }
    pub(crate) fn coverage(&self) -> &Arc<CoverageProofV1> {
        &self.coverage
    }
    pub(crate) fn endpoint(
        &self,
    ) -> Result<&super::model::PlanCommitmentEndpointV3, CoverageErrorV1> {
        self.endpoint
            .get_or_init(|| {
                CoverageCompiler::endpoint_from_proof(
                    &self.project.id,
                    self.candidate(),
                    &self.coverage,
                )
            })
            .as_ref()
            .map_err(Clone::clone)
    }
    pub(crate) fn review_obligations(
        &self,
        source_ids: &[Sha256Digest],
    ) -> Result<Vec<CoverageObligationKeyV1>, CoverageErrorV1> {
        CoverageCompiler::review_obligations_from_proof(
            self.candidate(),
            self.endpoint()?,
            &self.coverage,
            source_ids,
        )
    }
}

// Owner-local, same-thread test observations at actual assignment boundaries.
// Not serialized product state, timing, allocation or all Coverage work.
#[cfg(test)]
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub(crate) struct PlanSourceAssignmentWork {
    pub(crate) original_lookups: u64,
    pub(crate) constructed: u64,
    pub(crate) validated: u64,
    pub(crate) canonical_calls: u64,
    pub(crate) canonical_bytes: u64,
    pub(crate) hash_calls: u64,
    pub(crate) hash_bytes: u64,
    pub(crate) exact_pairs: u64,
}
#[cfg(test)]
thread_local! {
    static SOURCE_ASSIGNMENT_WORK: std::cell::RefCell<PlanSourceAssignmentWork> =
        std::cell::RefCell::new(PlanSourceAssignmentWork::default());
}

fn source_error(detail: &str) -> CoverageErrorV1 {
    CoverageErrorV1 {
        code: CoverageErrorCodeV1::InvalidResponsibilityContract,
        object: None,
        detail: detail.to_owned(),
    }
}

impl super::model::PlanSourceAssignmentV1 {
    pub(crate) fn root(&self) -> Result<Sha256Digest, CoverageErrorV1> {
        let encoded = canonical_json(&json!({
            "algorithm":"keelume.plan.source-assignment.v1",
            "owner_work_package_id":self.owner_work_package_id,
            "required_support":self.required_support,"scope":self.scope,
        }))?;
        #[cfg(test)]
        SOURCE_ASSIGNMENT_WORK.with(|work| {
            let mut work = work.borrow_mut();
            work.canonical_calls += 1;
            work.canonical_bytes += encoded.len() as u64;
        });
        let root = crate::compile::sha256(&encoded);
        #[cfg(test)]
        SOURCE_ASSIGNMENT_WORK.with(|work| {
            let mut work = work.borrow_mut();
            work.hash_calls += 1;
            work.hash_bytes += encoded.len() as u64;
        });
        Ok(root)
    }
}

impl super::model::PlanCommitmentEndpointV3 {
    pub fn sources(&self) -> &[super::model::PlanCommitmentSourceV1] {
        &self.sources
    }

    pub fn assignments(&self) -> &[super::model::PlanSourceAssignmentEntryV1] {
        &self.assignments
    }

    pub fn root(&self) -> &Sha256Digest {
        &self.endpoint_root
    }

    /// Exact milestone definition contents selected from retained source literals.
    /// This is not a reconstructed Coverage proof or a historical artifact.
    pub(crate) fn milestone_verification_originals(
        &self,
        ids: &[Sha256Digest],
    ) -> Result<BTreeMap<Sha256Digest, Value>, CoverageErrorV1> {
        let required = ids.iter().cloned().collect::<BTreeSet<_>>();
        if required.is_empty() {
            return Ok(BTreeMap::new());
        }
        let mut memberships = BTreeMap::new();
        for source in self.sources.iter() {
            if source.key["kind"] == "milestone_membership" {
                let id = source.key["milestone_id"]
                    .as_str()
                    .ok_or_else(|| source_error("retained milestone membership lacks its ID"))?;
                if memberships.insert(id, source).is_some() {
                    return Err(source_error("retained milestone membership is duplicated"));
                }
            }
        }
        let mut originals = BTreeMap::new();
        for source in self.sources.iter() {
            let reference = &source.key["source_ref"];
            if source.key["kind"] != "responsibility_source"
                || reference["kind"] != "milestone_exit"
            {
                continue;
            }
            let literal = &source.content["content"];
            let milestone = MilestoneId::new(
                reference["milestone_id"]
                    .as_str()
                    .ok_or_else(|| source_error("retained milestone exit lacks its ID"))?,
            )
            .map_err(|_| source_error("retained milestone exit ID is invalid"))?;
            let statement = ValidatedText::new(
                literal["exit"]
                    .as_str()
                    .ok_or_else(|| source_error("retained milestone exit lacks its statement"))?,
            )
            .map_err(|_| source_error("retained milestone exit statement is invalid"))?;
            let text_digest = crate::compile::sha256(&canonical_json(&json!(statement))?);
            if reference
                != &json!({"kind":"milestone_exit","milestone_id":milestone,
                    "text_digest":text_digest})
                || literal != &json!({"milestone_id":milestone,"exit":statement})
            {
                return Err(source_error(
                    "retained milestone exit reference and literal differ",
                ));
            }
            let id = definition_id(&milestone, &statement)?;
            if !required.contains(&id) {
                continue;
            }
            let membership = memberships
                .get(milestone.as_str())
                .ok_or_else(|| source_error("retained milestone membership is absent"))?;
            let work_package_ids =
                retained_milestone_work_packages(&membership.content["work_package_ids"])?;
            let integration_work_package_ids = retained_milestone_work_packages(
                &membership.content["integration_work_package_ids"],
            )?;
            let covered_requirement_ids =
                membership.content["covered_requirement_ids"]
                    .as_array()
                    .ok_or_else(|| source_error("retained milestone requirements are absent"))?
                    .iter()
                    .map(|value| {
                        RequirementId::new(value.as_str().ok_or_else(|| {
                            source_error("retained milestone requirement is invalid")
                        })?)
                        .map_err(|_| source_error("retained milestone requirement is invalid"))
                    })
                    .collect::<Result<Vec<_>, _>>()?;
            if !covered_requirement_ids
                .windows(2)
                .all(|pair| pair[0] < pair[1])
                || integration_work_package_ids
                    .iter()
                    .any(|work_package| work_package_ids.binary_search(work_package).is_err())
                || membership.key != json!({"kind":"milestone_membership","milestone_id":milestone})
                || membership.content
                    != json!({"work_package_ids":work_package_ids,
                    "covered_requirement_ids":covered_requirement_ids,
                    "integration_work_package_ids":integration_work_package_ids})
            {
                return Err(source_error(
                    "retained milestone membership differs from its complete contents",
                ));
            }
            let content = milestone_original_value(
                &milestone,
                &statement,
                &work_package_ids,
                &covered_requirement_ids,
                &integration_work_package_ids,
                MILESTONE_DISCHARGE_REQUIRED,
            );
            if originals.insert(id, content).is_some() {
                return Err(source_error("retained milestone definition is duplicated"));
            }
        }
        if originals.len() != required.len() {
            return Err(source_error("retained milestone definition is absent"));
        }
        Ok(originals)
    }

    fn derived(
        sources: Vec<super::model::PlanCommitmentSourceV1>,
        assignments: Vec<super::model::PlanSourceAssignmentEntryV1>,
    ) -> Result<Self, CoverageErrorV1> {
        let endpoint_root = crate::compile::sha256(&canonical_json(&json!({
            "domain":"keelume/current/plan-commitment-endpoint/v4",
            "sources":sources.iter().map(|row| json!({"id":row.id,"root":row.root})).collect::<Vec<_>>(),
        }))?);
        Ok(Self {
            sources: sources.into(),
            assignments: assignments.into(),
            endpoint_root,
        })
    }

    pub(crate) fn empty() -> Result<Self, CoverageErrorV1> {
        Self::derived(Vec::new(), Vec::new())
    }

    /// Inputs retain their original order; validation never sorts a malformed
    /// wire into a valid one. Deep assignment hashing occurs once per table row.
    pub(crate) fn from_parts(
        sources: Vec<super::model::PlanCommitmentSourceV1>,
        assignments: Vec<super::model::PlanSourceAssignmentEntryV1>,
    ) -> Result<Self, CoverageErrorV1> {
        if !sources.windows(2).all(|p| p[0].id < p[1].id)
            || !assignments
                .windows(2)
                .all(|p| p[0].assignment_root < p[1].assignment_root)
        {
            return Err(source_error(
                "source or assignment rows are duplicated or unordered",
            ));
        }
        for entry in &assignments {
            #[cfg(test)]
            SOURCE_ASSIGNMENT_WORK.with(|work| work.borrow_mut().validated += 1);
            if entry.assignment.root()? != entry.assignment_root {
                return Err(source_error(
                    "assignment root differs from its complete original",
                ));
            }
        }
        let mut used = BTreeSet::new();
        for source in &sources {
            if crate::compile::sha256(&canonical_json(&json!({
                "algorithm":"keelume.plan.commitment-source-id.v1","key":source.key,
            }))?)
                != source.id
                || crate::compile::sha256(&canonical_json(&json!({
                    "algorithm":"keelume.plan.commitment-source.v2","key":source.key,"content":source.content,
                }))?)
                    != source.root
            {
                return Err(source_error(
                    "source ID or root differs from its complete original",
                ));
            }
            if source.key["kind"] == "responsibility_source" {
                let content = source
                    .content
                    .as_object()
                    .ok_or_else(|| source_error("responsibility content is not an object"))?;
                if content.len() != 2
                    || !content.contains_key("content")
                    || !content.contains_key("assignment_ref")
                {
                    return Err(source_error(
                        "responsibility content requires exactly its literal and assignment ref",
                    ));
                }
                let reference = content["assignment_ref"]
                    .as_str()
                    .ok_or_else(|| source_error("assignment reference is absent"))?;
                let index = assignments
                    .binary_search_by(|row| row.assignment_root.as_str().cmp(reference))
                    .map_err(|_| source_error("assignment reference is unresolved"))?;
                used.insert(index);
            }
        }
        if used.len() != assignments.len() {
            return Err(source_error(
                "source endpoint contains an unreachable assignment",
            ));
        }
        Self::derived(sources, assignments)
    }

    pub(crate) fn assignment_index(
        &self,
        source: &super::model::PlanCommitmentSourceV1,
    ) -> Option<usize> {
        if source.key["kind"] != "responsibility_source" {
            return None;
        }
        let reference = source.content.get("assignment_ref")?.as_str()?;
        self.assignments
            .binary_search_by(|row| row.assignment_root.as_str().cmp(reference))
            .ok()
    }

    pub(crate) fn assignment(
        &self,
        source: &super::model::PlanCommitmentSourceV1,
    ) -> Option<&super::model::PlanSourceAssignmentV1> {
        self.assignment_index(source)
            .map(|index| &self.assignments[index].assignment)
    }
}

impl<'a> super::model::PlanCommitmentSourceBundleV2<'a> {
    pub(crate) fn from_endpoints(
        endpoints: &[&'a super::model::PlanCommitmentEndpointV3],
    ) -> Result<Self, CoverageErrorV1> {
        let mut assignments: BTreeMap<Sha256Digest, &'a super::model::PlanSourceAssignmentEntryV1> =
            BTreeMap::new();
        let mut originals: BTreeMap<Sha256Digest, &'a super::model::PlanCommitmentEndpointV3> =
            BTreeMap::new();
        for endpoint in endpoints {
            let endpoint = *endpoint;
            for entry in endpoint.assignments.iter() {
                if let Some(previous) = assignments.get(&entry.assignment_root) {
                    if previous.assignment != entry.assignment {
                        return Err(source_error(
                            "same assignment root has different complete originals",
                        ));
                    }
                } else {
                    assignments.insert(entry.assignment_root.clone(), entry);
                }
            }
            if let Some(previous) = originals.get(&endpoint.endpoint_root) {
                if previous.sources != endpoint.sources
                    || previous.assignments != endpoint.assignments
                {
                    return Err(source_error(
                        "same endpoint root has different complete originals",
                    ));
                }
            } else {
                originals.insert(endpoint.endpoint_root.clone(), endpoint);
            }
        }
        Ok(Self {
            encoding: "plan-commitment-source-bundle-v3",
            assignments: assignments.into_values().collect(),
            endpoints: originals
                .into_values()
                .map(|endpoint| super::model::PlanCommitmentBundleEndpointV3 {
                    endpoint_root: &endpoint.endpoint_root,
                    sources: &endpoint.sources,
                })
                .collect(),
        })
    }
}

impl<'a> super::model::PlanSourceAssignmentPairEq<'a> {
    pub(crate) fn new(
        left: &'a super::model::PlanCommitmentEndpointV3,
        right: &'a super::model::PlanCommitmentEndpointV3,
    ) -> Self {
        Self {
            left,
            right,
            pairs: BTreeMap::new(),
        }
    }
    pub(crate) fn same_assignment(
        &mut self,
        left: &super::model::PlanCommitmentSourceV1,
        right: &super::model::PlanCommitmentSourceV1,
    ) -> bool {
        let (Some(a), Some(b)) = (
            self.left.assignment_index(left),
            self.right.assignment_index(right),
        ) else {
            return false;
        };
        *self.pairs.entry((a, b)).or_insert_with(|| {
            #[cfg(test)]
            SOURCE_ASSIGNMENT_WORK.with(|work| work.borrow_mut().exact_pairs += 1);
            self.left.assignments[a].assignment == self.right.assignments[b].assignment
        })
    }
    pub(crate) fn same_source_content(
        &mut self,
        left: &super::model::PlanCommitmentSourceV1,
        right: &super::model::PlanCommitmentSourceV1,
    ) -> bool {
        if left.id != right.id || left.key != right.key {
            return false;
        }
        if left.key["kind"] == "responsibility_source" {
            left.content["content"] == right.content["content"] && self.same_assignment(left, right)
        } else {
            left.content == right.content
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct CoverageCompiler;

impl CoverageCompiler {
    /// Convert only the Plan intention's responsibility references. External
    /// SourceRef documents and all author decisions remain declarations. The
    /// complete writer decoder and coverage policy still admit the result.
    pub(crate) fn prepare_responsibility_source_refs(
        candidate: &mut Value,
    ) -> Result<(), CoverageErrorV1> {
        use keelume_model::PlanResponsibilitySourceV1 as Source;
        if candidate.get("responsibility_contract").is_none() {
            return Ok(());
        }
        // Validate the source-bearing declaration using Model, without asking
        // Model to accept raw selectors in the durable responsibility contract.
        let mut declaration = candidate.clone();
        declaration
            .as_object_mut()
            .expect("candidate with a named contract is an object")
            .remove("responsibility_contract");
        let plan = PlanRevision::from_json_v1(&canonical_json(&declaration)?).map_err(|error| {
            CoverageErrorV1 {
                code: CoverageErrorCodeV1::InvalidResponsibilityContract,
                object: None,
                detail: format!("invalid raw-source candidate: {error}"),
            }
        })?;
        let mut selectors = BTreeMap::new();
        for (_, (source, content, count)) in responsibility_source_universe(&plan)? {
            let selector = match &source {
                Source::Text { section, .. } => {
                    json!({"kind":"text","section":section,"text":content["text"]})
                }
                Source::MilestoneExit { milestone_id, .. } => {
                    json!({"kind":"milestone_exit","milestone_id":milestone_id,"text":content["exit"]})
                }
                _ => continue,
            };
            selectors.insert(canonical_json(&selector)?, (json!(source), count));
        }
        let contract = candidate["responsibility_contract"]
            .as_object_mut()
            .ok_or_else(|| {
                responsibility_error(&plan, "responsibility_contract must be an object")
            })?;
        for collection in ["definitions", "guarantee_uses", "source_document_roles"] {
            let Some(rows) = contract.get_mut(collection) else {
                // Model checks the version-specific required fields afterwards.
                continue;
            };
            let rows = rows.as_array_mut().ok_or_else(|| {
                responsibility_error(&plan, format!("{collection} must be an array"))
            })?;
            for (index, row) in rows.iter_mut().enumerate() {
                let location = format!("responsibility_contract.{collection}[{index}].source_refs");
                let refs = row
                    .get_mut("source_refs")
                    .and_then(Value::as_array_mut)
                    .ok_or_else(|| {
                        responsibility_error(&plan, format!("{location} must be an array"))
                    })?;
                let mut seen = BTreeSet::new();
                let mut ordered = Vec::new();
                for (reference_index, reference) in refs.iter_mut().enumerate() {
                    let location = format!("{location}[{reference_index}]");
                    let qualifier = match reference["kind"].as_str() {
                        Some("text") => Some("section"),
                        Some("milestone_exit") => Some("milestone_id"),
                        _ => None, // ID references retain the original strict decoder.
                    };
                    if let Some(qualifier) = qualifier {
                        let exact_shape = reference.as_object().is_some_and(|object| {
                            object.len() == 3
                                && object.contains_key(qualifier)
                                && object.get("text").is_some_and(Value::is_string)
                        });
                        if !exact_shape {
                            return Err(responsibility_error(
                                &plan,
                                format!(
                                    "{location} requires kind, {qualifier} and exact text only; do not mix text_digest with raw selectors"
                                ),
                            ));
                        }
                        let (resolved, count) = selectors.get(&canonical_json(reference)?)
                            .ok_or_else(|| responsibility_error(&plan, format!(
                                "{location} is missing or stale in the selected candidate; reselect its exact section/milestone and text"
                            )))?;
                        if *count != 1 {
                            return Err(responsibility_error(
                                &plan,
                                format!(
                                    "{location} is ambiguous in the selected candidate; repeated exact clauses need an explicit author correction"
                                ),
                            ));
                        }
                        *reference = resolved.clone();
                    }
                    let key = canonical_json(reference)?;
                    if !seen.insert(key.clone()) {
                        return Err(responsibility_error(
                            &plan,
                            format!("{location} duplicates a source selector"),
                        ));
                    }
                    if collection != "definitions" {
                        ordered.push((key, reference.clone()));
                    }
                }
                // These two typed sets require canonical reference order. Raw
                // callers cannot sort by the digests they are asking us to derive.
                if collection != "definitions" {
                    ordered.sort_by(|left, right| left.0.cmp(&right.0));
                    *refs = ordered.into_iter().map(|(_, value)| value).collect();
                }
            }
            // Guarantee-use ordering includes its now-resolved reference set.
            // Document-role ordering is by the unchanged ordinary SourceRef.
            if collection != "definitions" {
                let mut ordered = rows
                    .iter()
                    .map(|row| {
                        let key = if collection == "source_document_roles" {
                            &row["source"]
                        } else {
                            row
                        };
                        Ok((canonical_json(key)?, row.clone()))
                    })
                    .collect::<Result<Vec<_>, CoverageErrorV1>>()?;
                ordered.sort_by(|left, right| left.0.cmp(&right.0));
                *rows = ordered.into_iter().map(|(_, value)| value).collect();
            }
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn take_assignment_work() -> PlanSourceAssignmentWork {
        SOURCE_ASSIGNMENT_WORK.with(|work| std::mem::take(&mut *work.borrow_mut()))
    }

    /// The same independent universe and responsibility assignment used by
    /// coverage, plus explicit membership/frontier/source-document commitments.
    /// Do not rebuild the source universe in an approval or WorkPackage caller.
    pub fn commitment_sources(
        input: CoverageInputV1,
    ) -> Result<super::model::PlanCommitmentEndpointV3, CoverageErrorV1> {
        let checked = Self::checked(&input.project, &input.candidate)?;
        Self::endpoint_from_proof(&input.project.id, &input.candidate, &checked.coverage)
    }

    pub(crate) fn checked<'a>(
        project: &'a keelume_model::Project,
        candidate: &'a PlanRevision,
    ) -> Result<CheckedCoverageV1<'a>, CoverageErrorV1> {
        let coverage = Self::compile(CoverageInputV1 {
            project: project.clone(),
            candidate: candidate.clone(),
        })?;
        Ok(CheckedCoverageV1 {
            project,
            candidate,
            coverage: Arc::new(coverage),
        })
    }

    fn endpoint_from_proof(
        project_id: &keelume_model::ProjectId,
        candidate: &PlanRevision,
        proof: &CoverageProofV1,
    ) -> Result<super::model::PlanCommitmentEndpointV3, CoverageErrorV1> {
        observe_coverage_work(
            project_id,
            candidate,
            CoverageWorkEvent::EndpointStarted,
            None,
        );
        let result = Self::derive_endpoint(candidate, proof);
        if let Ok(endpoint) = &result {
            observe_coverage_work(
                project_id,
                candidate,
                CoverageWorkEvent::EndpointCompleted,
                Some(endpoint.root()),
            );
        }
        result
    }

    fn derive_endpoint(
        candidate: &PlanRevision,
        proof: &CoverageProofV1,
    ) -> Result<super::model::PlanCommitmentEndpointV3, CoverageErrorV1> {
        let definitions = proof.responsibility_definitions.as_ref().ok_or_else(|| {
            responsibility_error(
                candidate,
                "commitment sources require classified responsibilities",
            )
        })?;
        let mut rows = BTreeMap::new();
        let mut assignments =
            BTreeMap::<Sha256Digest, super::model::PlanSourceAssignmentEntryV1>::new();
        let mut assignment_roots = BTreeMap::<
            (&WorkPackageId, u8, &[WorkPackageId], &[WorkPackageId]),
            Sha256Digest,
        >::new();
        let mut insert = |key: Value, content: Value| -> Result<(), CoverageErrorV1> {
            let id = crate::compile::sha256(&canonical_json(&json!({
                "algorithm":"keelume.plan.commitment-source-id.v1", "key":key,
            }))?);
            let root = crate::compile::sha256(&canonical_json(&json!({
                "algorithm":"keelume.plan.commitment-source.v2", "key":key, "content":content,
            }))?);
            let row = super::model::PlanCommitmentSourceV1 {
                id: id.clone(),
                key,
                content,
                root,
            };
            if rows.insert(id, row).is_some() {
                return Err(responsibility_error(
                    candidate,
                    "duplicate derived commitment source",
                ));
            }
            Ok(())
        };
        for definition in definitions {
            let (support_kind, support_work_packages): (u8, &[WorkPackageId]) =
                match &definition.required_support {
                    keelume_model::PlanResponsibilitySupportV1::AllWorkPackages => (0, &[]),
                    keelume_model::PlanResponsibilitySupportV1::WorkPackages {
                        work_package_ids,
                    } => (1, work_package_ids),
                };
            // Lookup compares the complete borrowed originals before sharing;
            // it neither serializes a key nor clones scope per definition.
            let original = (
                &definition.owner_work_package_id,
                support_kind,
                support_work_packages,
                definition.scope.as_slice(),
            );
            #[cfg(test)]
            SOURCE_ASSIGNMENT_WORK.with(|work| work.borrow_mut().original_lookups += 1);
            let assignment_root = if let Some(root) = assignment_roots.get(&original) {
                root.clone()
            } else {
                #[cfg(test)]
                SOURCE_ASSIGNMENT_WORK.with(|work| work.borrow_mut().constructed += 1);
                let assignment = super::model::PlanSourceAssignmentV1 {
                    owner_work_package_id: definition.owner_work_package_id.clone(),
                    required_support: definition.required_support.clone(),
                    scope: definition.scope.clone(),
                };
                let root = assignment.root()?;
                if let Some(previous) = assignments.get(&root) {
                    if previous.assignment != assignment {
                        return Err(source_error(
                            "same assignment root has different complete originals",
                        ));
                    }
                } else {
                    assignments.insert(
                        root.clone(),
                        super::model::PlanSourceAssignmentEntryV1 {
                            assignment_root: root.clone(),
                            assignment,
                        },
                    );
                }
                assignment_roots.insert(original, root.clone());
                root
            };
            // exact_content is produced from the validated independent universe
            // above; it is not supplied by the approval request.
            let sources = definition.exact_content["sources"]
                .as_array()
                .ok_or_else(|| {
                    responsibility_error(
                        candidate,
                        "derived responsibility source contents are absent",
                    )
                })?;
            for source in sources {
                let source_ref = source.get("source_ref").ok_or_else(|| {
                    responsibility_error(candidate, "derived source reference is absent")
                })?;
                let content = source.get("content").ok_or_else(|| {
                    responsibility_error(candidate, "derived source content is absent")
                })?;
                insert(
                    json!({"kind":"responsibility_source", "source_ref":source_ref}),
                    json!({
                        "content":content, "assignment_ref":assignment_root,
                    }),
                )?;
            }
        }
        for (key, content) in responsibility_relations(candidate, definitions)? {
            insert(key, content)?;
        }
        for milestone in &proof.milestones {
            insert(
                json!({"kind":"milestone_membership", "milestone_id":milestone.milestone_id}),
                json!({
                    "work_package_ids":milestone.work_package_ids,
                    "covered_requirement_ids":milestone.covered_requirement_ids,
                    "integration_work_package_ids":milestone.integration_work_package_ids,
                }),
            )?;
        }
        for work_package in &proof.work_packages {
            insert(
                json!({"kind":"work_package_membership", "work_package_id":work_package.work_package_id}),
                json!({"milestone_id":work_package.milestone_id, "basis":work_package.basis}),
            )?;
        }
        insert(
            json!({"kind":"selected_frontier"}),
            json!({"work_package_ids":candidate.selected_frontier}),
        )?;
        insert(
            json!({"kind":"source_documents"}),
            json!({"sources":candidate.sources}),
        )?;
        super::model::PlanCommitmentEndpointV3::derived(
            rows.into_values().collect(),
            assignments.into_values().collect(),
        )
    }

    /// Map correspondence source members to existing responsibility review obligations.
    pub fn commitment_review_obligations(
        input: CoverageInputV1,
        source_ids: &[Sha256Digest],
    ) -> Result<Vec<CoverageObligationKeyV1>, CoverageErrorV1> {
        let checked = Self::checked(&input.project, &input.candidate)?;
        let sources =
            Self::endpoint_from_proof(&input.project.id, &input.candidate, &checked.coverage)?;
        Self::review_obligations_from_proof(
            &input.candidate,
            &sources,
            &checked.coverage,
            source_ids,
        )
    }

    fn review_obligations_from_proof(
        candidate: &PlanRevision,
        sources: &super::model::PlanCommitmentEndpointV3,
        proof: &CoverageProofV1,
        source_ids: &[Sha256Digest],
    ) -> Result<Vec<CoverageObligationKeyV1>, CoverageErrorV1> {
        let definitions = proof.responsibility_definitions.as_ref().ok_or_else(|| {
            responsibility_error(
                candidate,
                "equivalence review requires classified responsibilities",
            )
        })?;
        let goal = definitions
            .iter()
            .find(|definition| {
                definition
                    .source_refs
                    .iter()
                    .any(|source| matches!(source, keelume_model::PlanResponsibilitySourceV1::Goal))
            })
            .ok_or_else(|| responsibility_error(candidate, "goal responsibility is absent"))?;
        let mut keys = BTreeSet::new();
        for id in source_ids {
            let source = sources
                .sources
                .iter()
                .find(|source| &source.id == id)
                .ok_or_else(|| {
                    responsibility_error(candidate, "unknown equivalence target source")
                })?;
            let mut matched = Vec::new();
            match source.key.get("kind").and_then(Value::as_str) {
                Some("responsibility_source") => {
                    for definition in definitions {
                        if definition
                            .source_refs
                            .iter()
                            .any(|reference| json!(reference) == source.key["source_ref"])
                        {
                            matched.push(definition);
                        }
                    }
                }
                Some("milestone_membership") => {
                    let milestone = candidate
                        .milestones
                        .iter()
                        .find(|row| json!(row.id) == source.key["milestone_id"])
                        .ok_or_else(|| {
                            responsibility_error(candidate, "derived milestone source differs")
                        })?;
                    matched.extend(definitions.iter().filter(|definition| {
                        definition
                            .scope
                            .iter()
                            .any(|work_package| milestone.work_package_ids.contains(work_package))
                    }));
                }
                Some("work_package_membership") => {
                    matched.extend(definitions.iter().filter(|definition| {
                        definition.scope.iter().any(|work_package| {
                            json!(work_package) == source.key["work_package_id"]
                        })
                    }));
                }
                Some("guarantee_use") => {
                    let declaration = &source.content["declaration"];
                    matched.extend(definitions.iter().filter(|definition| {
                        json!(definition.declared_id) == declaration["consumer_definition"]
                            || json!(definition.declared_id) == declaration["provider_definition"]
                    }));
                }
                Some("source_purpose") => {
                    let references = source.content["declaration"]["source_refs"]
                        .as_array()
                        .ok_or_else(|| {
                            responsibility_error(candidate, "source purpose references are absent")
                        })?;
                    matched.extend(definitions.iter().filter(|definition| {
                        definition
                            .source_refs
                            .iter()
                            .any(|reference| references.contains(&json!(reference)))
                            || candidate
                                .responsibility_contract
                                .as_ref()
                                .expect("classified")
                                .guarantee_uses
                                .iter()
                                .flatten()
                                .any(|usage| {
                                    usage.consumer_definition == definition.declared_id
                                        && usage
                                            .source_refs
                                            .iter()
                                            .any(|reference| references.contains(&json!(reference)))
                                })
                    }));
                    if references.is_empty() {
                        matched.push(goal);
                    }
                }
                // Plan-wide document/frontier correspondence belongs to the
                // existing goal responsibility, which is objectively high risk.
                Some("selected_frontier" | "source_documents") => matched.push(goal),
                _ => {
                    return Err(responsibility_error(
                        candidate,
                        "unknown derived commitment source kind",
                    ));
                }
            }
            if matched.is_empty() {
                matched.push(goal);
            }
            for definition in matched {
                keys.insert(CoverageObligationKeyV1::ResponsibilityRequired {
                    definition_id: definition.id.clone(),
                });
            }
        }
        Ok(keys.into_iter().collect())
    }

    /// Modern Freeze uses the same completeness policy as downstream coverage.
    pub fn validate_responsibility_contract(plan: &PlanRevision) -> Result<(), CoverageErrorV1> {
        if responsibility_definitions(plan)?.is_none() {
            return Err(responsibility_error(
                plan,
                "responsibility_contract is absent (legacy_unclassified)",
            ));
        }
        Ok(())
    }

    pub fn compile(input: CoverageInputV1) -> Result<CoverageProofV1, CoverageErrorV1> {
        observe_coverage_work(
            &input.project.id,
            &input.candidate,
            CoverageWorkEvent::CompileStarted,
            None,
        );
        let prepared = Prepared::new(input)?;
        let compiled = prepared.compile_candidate()?;
        let proof = prepared.build_proof(&compiled)?;
        observe_coverage_work(
            &prepared.project.id,
            &prepared.candidate,
            CoverageWorkEvent::CompileCompleted,
            Some(&proof.coverage_root),
        );
        Ok(proof)
    }

    pub fn compare(
        old: CoverageInputV1,
        new: CoverageInputV1,
    ) -> Result<CoverageComparisonV1, CoverageErrorV1> {
        let old = Prepared::new(old)?;
        let new = Prepared::new(new)?;
        let old_input = old.transient_input();
        let engine = Engine::from_input(old_input).map_err(|error| old.map_engine_error(error))?;
        old.post_compile_validation()?;
        let comparison = engine
            .compare(new.transient_input())
            .map_err(|error| new.map_engine_error(error))?;
        new.post_compile_validation()?;

        let old_proof = old.build_proof(engine.compiled())?;
        let new_proof = new.build_proof(&comparison.candidate)?;
        let mut stats = CoverageComparisonStatsV1::default();

        let mut old_index = BTreeMap::new();
        for obligation in &old_proof.obligations {
            increment_comparison(&mut stats, ComparisonCounter::OldIndexed);
            old_index.insert(obligation.key.clone(), obligation);
        }
        let mut new_index = BTreeMap::new();
        for obligation in &new_proof.obligations {
            increment_comparison(&mut stats, ComparisonCounter::NewIndexed);
            new_index.insert(obligation.key.clone(), obligation);
        }
        let mut affected_claims = BTreeSet::new();
        for key in &comparison.impact.affected {
            increment_comparison(&mut stats, ComparisonCounter::ImpactIndexed);
            affected_claims.insert(key.clone());
        }

        let mut keys = old_index
            .keys()
            .chain(new_index.keys())
            .cloned()
            .collect::<Vec<_>>();
        keys.sort_by_cached_key(CoverageObligationKeyV1::to_canonical_json_v1);
        keys.dedup();

        let mut direct_changed = Vec::new();
        let mut affected = Vec::new();
        for key in keys {
            increment_comparison(&mut stats, ComparisonCounter::KeyCompared);
            increment_comparison(&mut stats, ComparisonCounter::MapLookup);
            let old_obligation = old_index.get(&key).copied();
            increment_comparison(&mut stats, ComparisonCounter::MapLookup);
            let new_obligation = new_index.get(&key).copied();
            let direct =
                old_obligation.map(|item| &item.root) != new_obligation.map(|item| &item.root);
            if direct {
                direct_changed.push(key.clone());
            }
            let mut source_affected = false;
            if let Some(obligation) = old_obligation {
                for source in &obligation.read_claims {
                    increment_comparison(&mut stats, ComparisonCounter::OldRead);
                    increment_comparison(&mut stats, ComparisonCounter::MembershipCheck);
                    source_affected |= affected_claims.contains(&source.key);
                }
            }
            if let Some(obligation) = new_obligation {
                for source in &obligation.read_claims {
                    increment_comparison(&mut stats, ComparisonCounter::NewRead);
                    increment_comparison(&mut stats, ComparisonCounter::MembershipCheck);
                    source_affected |= affected_claims.contains(&source.key);
                }
            }
            if direct || source_affected {
                increment_comparison(&mut stats, ComparisonCounter::Selected);
                affected.push(key);
            }
        }
        debug_assert_eq!(stats.comparison_work_units, comparison_sum(&stats));
        Ok(CoverageComparisonV1 {
            old_coverage_root: old_proof.coverage_root,
            new_coverage_root: new_proof.coverage_root,
            plan_impact: comparison.impact,
            direct_changed,
            affected,
            stats,
        })
    }
}

struct Prepared {
    project: keelume_model::Project,
    candidate: PlanRevision,
    work_packages: Vec<WorkPackageId>,
    milestone_by_work_package: BTreeMap<WorkPackageId, MilestoneId>,
    owned: BTreeMap<WorkPackageId, Vec<RequirementId>>,
    incident: BTreeMap<WorkPackageId, Vec<ClaimKey>>,
    frontier_error: Option<CoverageErrorV1>,
    unaccountable_error: Option<CoverageErrorV1>,
    stats: CoverageStatsV1,
}

impl Prepared {
    fn new(input: CoverageInputV1) -> Result<Self, CoverageErrorV1> {
        let CoverageInputV1 { project, candidate } = input;
        let plan_object = CoverageObjectKeyV1::Plan {
            plan_id: candidate.id.clone(),
        };
        if project.id != candidate.project_id {
            return Err(local_error(
                CoverageErrorCodeV1::ProjectMismatch,
                Some(CoverageObjectKeyV1::Project),
            ));
        }
        if candidate.state == DeclarationState::Superseded {
            return Err(local_error(
                CoverageErrorCodeV1::UnsupportedCandidateState,
                Some(plan_object.clone()),
            ));
        }
        if candidate.observable_success.is_empty() {
            return Err(local_error(
                CoverageErrorCodeV1::EmptyObservableSuccess,
                Some(plan_object.clone()),
            ));
        }
        if candidate.non_goals.is_empty() {
            return Err(local_error(
                CoverageErrorCodeV1::EmptyNonGoals,
                Some(plan_object.clone()),
            ));
        }
        if candidate.requirements.is_empty() {
            return Err(local_error(
                CoverageErrorCodeV1::EmptyRequirements,
                Some(plan_object.clone()),
            ));
        }

        let mut stats = CoverageStatsV1::default();
        let mut requirement_counts = BTreeMap::<RequirementId, usize>::new();
        let mut owned = BTreeMap::<WorkPackageId, Vec<RequirementId>>::new();
        for requirement in &candidate.requirements {
            stats.increment(StatsCounter::RequirementInspection);
            *requirement_counts
                .entry(requirement.id.clone())
                .or_default() += 1;
            owned
                .entry(requirement.owner_work_package_id.clone())
                .or_default()
                .push(requirement.id.clone());
        }
        let duplicate_requirements = requirement_counts
            .into_iter()
            .filter(|(_, count)| *count > 1)
            .map(|(requirement_id, _)| CoverageObjectKeyV1::Requirement { requirement_id })
            .collect::<Vec<_>>();
        if !duplicate_requirements.is_empty() {
            return Err(local_error(
                CoverageErrorCodeV1::DuplicateRequirementId,
                canonical_min(duplicate_requirements),
            ));
        }
        for requirement_ids in owned.values_mut() {
            requirement_ids.sort();
        }

        if candidate.milestones.is_empty() {
            return Err(local_error(
                CoverageErrorCodeV1::EmptyMilestones,
                Some(plan_object),
            ));
        }
        let mut milestone_counts = BTreeMap::<MilestoneId, usize>::new();
        let mut empty_work_package_milestones = Vec::new();
        let mut empty_exit_milestones = Vec::new();
        let mut duplicate_exit_milestones = Vec::new();
        let mut binding_counts = BTreeMap::<WorkPackageId, usize>::new();
        let mut milestone_by_work_package = BTreeMap::new();
        for milestone in &candidate.milestones {
            stats.increment(StatsCounter::MilestoneInspection);
            *milestone_counts.entry(milestone.id.clone()).or_default() += 1;
            if milestone.work_package_ids.is_empty() {
                empty_work_package_milestones.push(CoverageObjectKeyV1::Milestone {
                    milestone_id: milestone.id.clone(),
                });
            }
            if milestone.exit_conditions.is_empty() {
                empty_exit_milestones.push(CoverageObjectKeyV1::Milestone {
                    milestone_id: milestone.id.clone(),
                });
            }
            let mut exits = BTreeSet::new();
            let mut duplicate_exit = false;
            for condition in &milestone.exit_conditions {
                stats.increment(StatsCounter::ExitConditionInspection);
                let bytes = canonical_value(condition).map_err(|_| canonical_error())?;
                duplicate_exit |= !exits.insert(bytes);
            }
            if duplicate_exit {
                duplicate_exit_milestones.push(CoverageObjectKeyV1::Milestone {
                    milestone_id: milestone.id.clone(),
                });
            }
            for work_package_id in &milestone.work_package_ids {
                stats.increment(StatsCounter::MilestoneWorkPackageBindingInspection);
                *binding_counts.entry(work_package_id.clone()).or_default() += 1;
                milestone_by_work_package
                    .entry(work_package_id.clone())
                    .or_insert_with(|| milestone.id.clone());
            }
        }
        let duplicate_milestones = milestone_counts
            .into_iter()
            .filter(|(_, count)| *count > 1)
            .map(|(milestone_id, _)| CoverageObjectKeyV1::Milestone { milestone_id })
            .collect::<Vec<_>>();
        if !duplicate_milestones.is_empty() {
            return Err(local_error(
                CoverageErrorCodeV1::DuplicateMilestoneId,
                canonical_min(duplicate_milestones),
            ));
        }
        if !empty_work_package_milestones.is_empty() {
            return Err(local_error(
                CoverageErrorCodeV1::EmptyMilestoneWorkPackages,
                canonical_min(empty_work_package_milestones),
            ));
        }
        if !empty_exit_milestones.is_empty() {
            return Err(local_error(
                CoverageErrorCodeV1::EmptyMilestoneExitConditions,
                canonical_min(empty_exit_milestones),
            ));
        }
        if !duplicate_exit_milestones.is_empty() {
            return Err(local_error(
                CoverageErrorCodeV1::DuplicateMilestoneExitCondition,
                canonical_min(duplicate_exit_milestones),
            ));
        }
        let work_packages_without_milestone = owned
            .keys()
            .filter(|work_package_id| !milestone_by_work_package.contains_key(*work_package_id))
            .cloned()
            .map(|work_package_id| CoverageObjectKeyV1::WorkPackage { work_package_id })
            .collect::<Vec<_>>();
        if !work_packages_without_milestone.is_empty() {
            return Err(local_error(
                CoverageErrorCodeV1::WorkPackageWithoutMilestone,
                canonical_min(work_packages_without_milestone),
            ));
        }
        let duplicate_bindings = binding_counts
            .iter()
            .filter(|(_, count)| **count > 1)
            .map(|(work_package_id, _)| CoverageObjectKeyV1::WorkPackage {
                work_package_id: work_package_id.clone(),
            })
            .collect::<Vec<_>>();
        if !duplicate_bindings.is_empty() {
            return Err(local_error(
                CoverageErrorCodeV1::DuplicateWorkPackageBinding,
                canonical_min(duplicate_bindings),
            ));
        }
        let work_packages = milestone_by_work_package
            .keys()
            .cloned()
            .collect::<Vec<_>>();
        let work_package_set = work_packages.iter().cloned().collect::<BTreeSet<_>>();

        let mut incident = BTreeMap::<WorkPackageId, Vec<ClaimKey>>::new();
        let mut dependency_counts = BTreeMap::<(WorkPackageId, WorkPackageId), usize>::new();
        let mut unknown_dependencies = Vec::new();
        let mut self_loops = Vec::new();
        for edge in &candidate.execution_dependencies {
            stats.increment(StatsCounter::DependencyEdgeInspection);
            let object = CoverageObjectKeyV1::Dependency {
                upstream_work_package_id: edge.upstream_work_package_id.clone(),
                downstream_work_package_id: edge.downstream_work_package_id.clone(),
            };
            if !work_package_set.contains(&edge.upstream_work_package_id)
                || !work_package_set.contains(&edge.downstream_work_package_id)
            {
                unknown_dependencies.push(object.clone());
            }
            if edge.upstream_work_package_id == edge.downstream_work_package_id {
                self_loops.push(object.clone());
            }
            *dependency_counts
                .entry((
                    edge.upstream_work_package_id.clone(),
                    edge.downstream_work_package_id.clone(),
                ))
                .or_default() += 1;
            let key = ClaimKey::Dependency {
                upstream_work_package_id: edge.upstream_work_package_id.clone(),
                downstream_work_package_id: edge.downstream_work_package_id.clone(),
            };
            incident
                .entry(edge.upstream_work_package_id.clone())
                .or_default()
                .push(key.clone());
            incident
                .entry(edge.downstream_work_package_id.clone())
                .or_default()
                .push(key);
        }
        if !unknown_dependencies.is_empty() {
            return Err(local_error(
                CoverageErrorCodeV1::UnknownDependencyWorkPackage,
                canonical_min(unknown_dependencies),
            ));
        }
        if !self_loops.is_empty() {
            return Err(local_error(
                CoverageErrorCodeV1::DependencySelfLoop,
                canonical_min(self_loops),
            ));
        }
        let duplicate_dependencies = dependency_counts
            .into_iter()
            .filter(|(_, count)| *count > 1)
            .map(
                |((upstream_work_package_id, downstream_work_package_id), _)| {
                    CoverageObjectKeyV1::Dependency {
                        upstream_work_package_id,
                        downstream_work_package_id,
                    }
                },
            )
            .collect::<Vec<_>>();
        if !duplicate_dependencies.is_empty() {
            return Err(local_error(
                CoverageErrorCodeV1::DuplicateDependencyEdge,
                canonical_min(duplicate_dependencies),
            ));
        }
        for edges in incident.values_mut() {
            edges.sort_by_cached_key(ClaimKey::to_canonical_json_v1);
            edges.dedup();
        }

        let mut frontier_counts = BTreeMap::<WorkPackageId, usize>::new();
        let mut unknown_frontier = Vec::new();
        for work_package_id in &candidate.selected_frontier {
            *frontier_counts.entry(work_package_id.clone()).or_default() += 1;
            if !work_package_set.contains(work_package_id) {
                unknown_frontier.push(CoverageObjectKeyV1::FrontierWorkPackage {
                    work_package_id: work_package_id.clone(),
                });
            }
        }
        let duplicate_frontier = frontier_counts
            .into_iter()
            .filter(|(_, count)| *count > 1)
            .map(
                |(work_package_id, _)| CoverageObjectKeyV1::FrontierWorkPackage { work_package_id },
            )
            .collect::<Vec<_>>();
        let frontier_error = if !duplicate_frontier.is_empty() {
            Some(local_error(
                CoverageErrorCodeV1::DuplicateFrontierWorkPackage,
                canonical_min(duplicate_frontier),
            ))
        } else if !unknown_frontier.is_empty() {
            Some(local_error(
                CoverageErrorCodeV1::UnknownFrontierWorkPackage,
                canonical_min(unknown_frontier),
            ))
        } else {
            None
        };
        let unaccountable = work_packages
            .iter()
            .filter(|work_package_id| {
                owned.get(*work_package_id).is_none_or(Vec::is_empty)
                    && incident.get(*work_package_id).is_none_or(Vec::is_empty)
            })
            .cloned()
            .map(|work_package_id| CoverageObjectKeyV1::WorkPackage { work_package_id })
            .collect::<Vec<_>>();
        let unaccountable_error = if unaccountable.is_empty() {
            None
        } else {
            Some(local_error(
                CoverageErrorCodeV1::UnaccountableWorkPackage,
                canonical_min(unaccountable),
            ))
        };

        Ok(Self {
            project,
            candidate,
            work_packages,
            milestone_by_work_package,
            owned,
            incident,
            frontier_error,
            unaccountable_error,
            stats,
        })
    }

    fn transient_input(&self) -> CompilationInput {
        let mut candidate = self.candidate.clone();
        candidate.state = DeclarationState::Approved;
        CompilationInput {
            project: Some(self.project.clone()),
            surveys: Vec::new(),
            plans: vec![candidate.clone()],
            work_package_specs: Vec::new(),
            selection: ActiveSelection {
                selected_plan: Some(PlanRef {
                    plan_id: candidate.id,
                    revision: candidate.revision,
                }),
                work_package_specs: Vec::new(),
            },
        }
    }

    fn compile_candidate(&self) -> Result<CompiledProject, CoverageErrorV1> {
        let compiled = Compiler::compile(self.transient_input())
            .map_err(|error| self.map_engine_error(error))?;
        self.post_compile_validation()?;
        Ok(compiled)
    }

    fn post_compile_validation(&self) -> Result<(), CoverageErrorV1> {
        if let Some(error) = &self.frontier_error {
            return Err(error.clone());
        }
        if let Some(error) = &self.unaccountable_error {
            return Err(error.clone());
        }
        Ok(())
    }

    fn map_engine_error(&self, error: EngineError) -> CoverageErrorV1 {
        if error.code == EngineErrorCode::DependencyCycle {
            return local_error(
                CoverageErrorCodeV1::DependencyCycle,
                Some(CoverageObjectKeyV1::Plan {
                    plan_id: self.candidate.id.clone(),
                }),
            );
        }
        if error.code == EngineErrorCode::DuplicateId
            && let Some(error) = &self.frontier_error
            && error.code == CoverageErrorCodeV1::DuplicateFrontierWorkPackage
        {
            return error.clone();
        }
        if error.code == EngineErrorCode::UnknownWorkPackage
            && let Some(error) = &self.frontier_error
            && error.code == CoverageErrorCodeV1::UnknownFrontierWorkPackage
        {
            return error.clone();
        }
        CoverageErrorV1 {
            code: CoverageErrorCodeV1::UpstreamContractViolation,
            object: None,
            detail: format!("upstream_contract_violation:{}", error.code.as_str()),
        }
    }

    fn build_proof(&self, compiled: &CompiledProject) -> Result<CoverageProofV1, CoverageErrorV1> {
        observe_coverage_work(
            &self.project.id,
            &self.candidate,
            CoverageWorkEvent::ProofStarted,
            None,
        );
        let result = self.derive_proof(compiled);
        if let Ok(proof) = &result {
            observe_coverage_work(
                &self.project.id,
                &self.candidate,
                CoverageWorkEvent::ProofCompleted,
                Some(&proof.coverage_root),
            );
        }
        result
    }

    fn derive_proof(&self, compiled: &CompiledProject) -> Result<CoverageProofV1, CoverageErrorV1> {
        let mut stats = self.stats.clone();
        let plan_semantic_digest = crate::compile::sha256(
            &Compiler::semantic_projection(&DeclarationPayload::Plan(self.candidate.clone()))
                .map_err(|error| self.map_engine_error(error))?,
        );
        let plan_claim_root = claim_root(compiled, &ClaimKey::PlanRoot)?;

        let goal_sources = claim_refs(
            compiled,
            vec![ClaimKey::PlanGoal, ClaimKey::PlanBoundaries],
            &mut stats,
        )?;
        let goal_contract = GoalContractRowV1 {
            root: node_root(&CoverageNodeKeyV1::GoalContract, json!({}), &goal_sources)?,
            source_claims: goal_sources,
        };

        let mut requirements = Vec::new();
        let mut sorted_requirements = self.candidate.requirements.iter().collect::<Vec<_>>();
        sorted_requirements.sort_by_key(|requirement| &requirement.id);
        for requirement in sorted_requirements {
            let sources = claim_refs(
                compiled,
                vec![
                    ClaimKey::Requirement {
                        requirement_id: requirement.id.clone(),
                    },
                    ClaimKey::WorkPackage {
                        work_package_id: requirement.owner_work_package_id.clone(),
                    },
                ],
                &mut stats,
            )?;
            requirements.push(RequirementCoverageRowV1 {
                requirement_id: requirement.id.clone(),
                owner_work_package_id: requirement.owner_work_package_id.clone(),
                root: node_root(
                    &CoverageNodeKeyV1::Requirement {
                        requirement_id: requirement.id.clone(),
                    },
                    json!({
                        "owner_work_package_id": requirement.owner_work_package_id,
                        "requirement_id": requirement.id,
                    }),
                    &sources,
                )?,
                source_claims: sources,
            });
        }

        let mut work_packages = Vec::new();
        let mut covered_by_milestone = BTreeMap::<MilestoneId, Vec<RequirementId>>::new();
        let mut integration_by_milestone = BTreeMap::<MilestoneId, Vec<WorkPackageId>>::new();
        let mut incident_by_milestone = BTreeMap::<MilestoneId, Vec<ClaimKey>>::new();
        for work_package_id in &self.work_packages {
            stats.increment(StatsCounter::WorkPackageVisited);
            stats.increment(StatsCounter::WorkPackageBasisIndexLookup);
            let owned = self.owned.get(work_package_id);
            stats.increment(StatsCounter::WorkPackageBasisIndexLookup);
            let incident = self.incident.get(work_package_id);
            let milestone_id = self
                .milestone_by_work_package
                .get(work_package_id)
                .expect("validated WorkPackage binding")
                .clone();
            let mut source_keys = vec![ClaimKey::WorkPackage {
                work_package_id: work_package_id.clone(),
            }];
            let basis = if let Some(requirement_ids) = owned.filter(|ids| !ids.is_empty()) {
                for requirement_id in requirement_ids {
                    stats.increment(StatsCounter::OwnedRequirementRefInspection);
                    source_keys.push(ClaimKey::Requirement {
                        requirement_id: requirement_id.clone(),
                    });
                    covered_by_milestone
                        .entry(milestone_id.clone())
                        .or_default()
                        .push(requirement_id.clone());
                }
                WorkPackageBasisV1::RequirementOwned {
                    requirement_ids: requirement_ids.clone(),
                }
            } else {
                let incident_dependencies = incident.cloned().unwrap_or_default();
                integration_by_milestone
                    .entry(milestone_id.clone())
                    .or_default()
                    .push(work_package_id.clone());
                for dependency in &incident_dependencies {
                    stats.increment(StatsCounter::IncidentEdgeRefInspection);
                    source_keys.push(dependency.clone());
                    incident_by_milestone
                        .entry(milestone_id.clone())
                        .or_default()
                        .push(dependency.clone());
                }
                WorkPackageBasisV1::IntegrationShaped {
                    incident_dependencies,
                }
            };
            let sources = claim_refs(compiled, source_keys, &mut stats)?;
            let root = node_root(
                &CoverageNodeKeyV1::WorkPackageBasis {
                    work_package_id: work_package_id.clone(),
                },
                json!({
                    "basis": basis,
                    "milestone_id": milestone_id,
                    "work_package_id": work_package_id,
                }),
                &sources,
            )?;
            stats.increment(StatsCounter::WorkPackageRowEmitted);
            work_packages.push(WorkPackageCoverageRowV1 {
                work_package_id: work_package_id.clone(),
                milestone_id,
                basis,
                root,
                source_claims: sources,
            });
        }

        let mut dependencies = Vec::new();
        let mut sorted_dependencies = self
            .candidate
            .execution_dependencies
            .iter()
            .collect::<Vec<_>>();
        sorted_dependencies.sort_by_cached_key(|edge| {
            ClaimKey::Dependency {
                upstream_work_package_id: edge.upstream_work_package_id.clone(),
                downstream_work_package_id: edge.downstream_work_package_id.clone(),
            }
            .to_canonical_json_v1()
        });
        for edge in sorted_dependencies {
            let key = ClaimKey::Dependency {
                upstream_work_package_id: edge.upstream_work_package_id.clone(),
                downstream_work_package_id: edge.downstream_work_package_id.clone(),
            };
            let sources = claim_refs(compiled, vec![key], &mut stats)?;
            dependencies.push(DependencyCoverageRowV1 {
                upstream_work_package_id: edge.upstream_work_package_id.clone(),
                downstream_work_package_id: edge.downstream_work_package_id.clone(),
                root: node_root(
                    &CoverageNodeKeyV1::Dependency {
                        upstream_work_package_id: edge.upstream_work_package_id.clone(),
                        downstream_work_package_id: edge.downstream_work_package_id.clone(),
                    },
                    json!({
                        "downstream_work_package_id": edge.downstream_work_package_id,
                        "upstream_work_package_id": edge.upstream_work_package_id,
                    }),
                    &sources,
                )?,
                source_claims: sources,
            });
            stats.increment(StatsCounter::DependencyRowEmitted);
        }

        let current_frontier = self
            .candidate
            .selected_frontier
            .iter()
            .cloned()
            .collect::<BTreeSet<_>>();
        let mut frontier = Vec::new();
        for work_package_id in &self.work_packages {
            let class = if current_frontier.contains(work_package_id) {
                FrontierClassV1::Current
            } else {
                FrontierClassV1::FutureBounded
            };
            let sources = claim_refs(
                compiled,
                vec![ClaimKey::WorkPackage {
                    work_package_id: work_package_id.clone(),
                }],
                &mut stats,
            )?;
            frontier.push(FrontierRowV1 {
                work_package_id: work_package_id.clone(),
                class,
                root: node_root(
                    &CoverageNodeKeyV1::FrontierWorkPackage {
                        work_package_id: work_package_id.clone(),
                    },
                    json!({"class": class, "work_package_id": work_package_id}),
                    &sources,
                )?,
                source_claims: sources,
            });
        }

        let mut milestones = Vec::new();
        let mut definitions = Vec::new();
        let mut milestone_source_keys_by_id = BTreeMap::<MilestoneId, Vec<ClaimKey>>::new();
        for milestone in &self.candidate.milestones {
            let work_package_ids = sorted_unique(milestone.work_package_ids.clone());
            let covered_requirement_ids = sorted_unique(
                covered_by_milestone
                    .get(&milestone.id)
                    .cloned()
                    .unwrap_or_default(),
            );
            let integration_work_package_ids = sorted_unique(
                integration_by_milestone
                    .get(&milestone.id)
                    .cloned()
                    .unwrap_or_default(),
            );
            let mut milestone_source_keys = vec![ClaimKey::Milestone {
                milestone_id: milestone.id.clone(),
            }];
            milestone_source_keys.extend(
                covered_requirement_ids
                    .iter()
                    .cloned()
                    .map(|requirement_id| ClaimKey::Requirement { requirement_id }),
            );
            milestone_source_keys.extend(
                incident_by_milestone
                    .get(&milestone.id)
                    .cloned()
                    .unwrap_or_default(),
            );
            let milestone_sources = claim_refs(compiled, milestone_source_keys, &mut stats)?;
            milestone_source_keys_by_id.insert(
                milestone.id.clone(),
                milestone_sources
                    .iter()
                    .map(|source| source.key.clone())
                    .collect(),
            );
            let mut exits = milestone
                .exit_conditions
                .iter()
                .map(|condition| Ok((canonical_value(condition)?, condition)))
                .collect::<Result<Vec<_>, CoverageErrorV1>>()?;
            exits.sort_by(|left, right| left.0.cmp(&right.0));
            let definition_ids = exits
                .iter()
                .map(|(_, condition)| definition_id(&milestone.id, condition))
                .collect::<Result<Vec<_>, _>>()?;
            let milestone_root = node_root(
                &CoverageNodeKeyV1::Milestone {
                    milestone_id: milestone.id.clone(),
                },
                json!({
                    "covered_requirement_ids": covered_requirement_ids,
                    "definition_ids": definition_ids,
                    "integration_work_package_ids": integration_work_package_ids,
                    "milestone_id": milestone.id,
                    "work_package_ids": work_package_ids,
                }),
                &milestone_sources,
            )?;
            stats.increment(StatsCounter::MilestoneRowEmitted);
            milestones.push(MilestoneCoverageRowV1 {
                milestone_id: milestone.id.clone(),
                work_package_ids: work_package_ids.clone(),
                covered_requirement_ids: covered_requirement_ids.clone(),
                integration_work_package_ids: integration_work_package_ids.clone(),
                definition_ids: definition_ids.clone(),
                root: milestone_root.clone(),
                source_claims: milestone_sources,
            });

            for ((_, statement), id) in exits.into_iter().zip(definition_ids) {
                let source_keys = vec![
                    ClaimKey::PlanGoal,
                    ClaimKey::PlanBoundaries,
                    ClaimKey::Milestone {
                        milestone_id: milestone.id.clone(),
                    },
                ];
                let sources = claim_refs(compiled, source_keys, &mut stats)?;
                let root = node_root(
                    &CoverageNodeKeyV1::MilestoneVerificationDefinition {
                        definition_id: id.clone(),
                    },
                    json!({
                        "candidate_work_package_ids": work_package_ids,
                        "covered_requirement_ids": covered_requirement_ids,
                        "discharge_required": MILESTONE_DISCHARGE_REQUIRED,
                        "id": id,
                        "integration_work_package_ids": integration_work_package_ids,
                        "milestone_coverage_root": milestone_root,
                        "milestone_id": milestone.id,
                        "statement": statement,
                    }),
                    &sources,
                )?;
                stats.increment(StatsCounter::DefinitionEmitted);
                definitions.push(MilestoneVerificationDefinitionV1 {
                    id,
                    milestone_id: milestone.id.clone(),
                    statement: statement.clone(),
                    candidate_work_package_ids: work_package_ids.clone(),
                    covered_requirement_ids: covered_requirement_ids.clone(),
                    integration_work_package_ids: integration_work_package_ids.clone(),
                    milestone_coverage_root: milestone_root.clone(),
                    discharge_required: MILESTONE_DISCHARGE_REQUIRED,
                    root,
                    source_claims: sources,
                });
            }
        }
        definitions.sort_by_key(|definition| definition.id.clone());
        let responsibility_definitions = responsibility_definitions(&self.candidate)?;

        let mut obligations = Vec::new();
        obligations.push(obligation(
            CoverageObligationKeyV1::ReviewGoalContract,
            CoverageLensV1::Coverage,
            goal_contract.root.clone(),
            goal_contract
                .source_claims
                .iter()
                .map(|source| source.key.clone())
                .collect(),
            compiled,
            &mut stats,
        )?);
        for row in &requirements {
            obligations.push(obligation_from_sources(
                CoverageObligationKeyV1::ReviewRequirement {
                    requirement_id: row.requirement_id.clone(),
                },
                CoverageLensV1::Coverage,
                row.root.clone(),
                &row.source_claims,
                compiled,
                &mut stats,
            )?);
        }
        for row in &work_packages {
            obligations.push(obligation_from_sources(
                CoverageObligationKeyV1::ReviewWorkPackageBasis {
                    work_package_id: row.work_package_id.clone(),
                },
                CoverageLensV1::Decomposition,
                row.root.clone(),
                &row.source_claims,
                compiled,
                &mut stats,
            )?);
            if matches!(row.basis, WorkPackageBasisV1::IntegrationShaped { .. }) {
                obligations.push(obligation_from_sources(
                    CoverageObligationKeyV1::IntegrationOutcomeRequired {
                        work_package_id: row.work_package_id.clone(),
                    },
                    CoverageLensV1::Decomposition,
                    row.root.clone(),
                    &row.source_claims,
                    compiled,
                    &mut stats,
                )?);
            }
        }
        for row in &milestones {
            obligations.push(obligation_from_sources(
                CoverageObligationKeyV1::ReviewMilestone {
                    milestone_id: row.milestone_id.clone(),
                },
                CoverageLensV1::Decomposition,
                row.root.clone(),
                &row.source_claims,
                compiled,
                &mut stats,
            )?);
        }
        for row in &dependencies {
            obligations.push(obligation_from_sources(
                CoverageObligationKeyV1::ReviewDependency {
                    upstream_work_package_id: row.upstream_work_package_id.clone(),
                    downstream_work_package_id: row.downstream_work_package_id.clone(),
                },
                CoverageLensV1::Decomposition,
                row.root.clone(),
                &row.source_claims,
                compiled,
                &mut stats,
            )?);
        }
        for row in &frontier {
            if row.class == FrontierClassV1::Current {
                obligations.push(obligation_from_sources(
                    CoverageObligationKeyV1::ReviewFrontierWorkPackage {
                        work_package_id: row.work_package_id.clone(),
                    },
                    CoverageLensV1::Decomposition,
                    row.root.clone(),
                    &row.source_claims,
                    compiled,
                    &mut stats,
                )?);
                obligations.push(obligation_from_sources(
                    CoverageObligationKeyV1::WorkPackageSpecRequired {
                        work_package_id: row.work_package_id.clone(),
                    },
                    CoverageLensV1::Decomposition,
                    row.root.clone(),
                    &row.source_claims,
                    compiled,
                    &mut stats,
                )?);
            }
        }
        for definition in &definitions {
            let mut source_keys = definition
                .source_claims
                .iter()
                .map(|source| source.key.clone())
                .collect::<Vec<_>>();
            source_keys.extend(
                milestone_source_keys_by_id
                    .get(&definition.milestone_id)
                    .expect("definition milestone row exists")
                    .iter()
                    .cloned(),
            );
            source_keys.sort_by_cached_key(ClaimKey::to_canonical_json_v1);
            source_keys.dedup();
            obligations.push(obligation(
                CoverageObligationKeyV1::MilestoneVerificationRequired {
                    definition_id: definition.id.clone(),
                },
                CoverageLensV1::Verification,
                definition.root.clone(),
                source_keys,
                compiled,
                &mut stats,
            )?);
        }
        for definition in responsibility_definitions.iter().flatten() {
            // Precise roots already bind every resolved source and assignment.
            // Whole-Plan read claims would invalidate unrelated definitions.
            obligations.push(obligation(
                CoverageObligationKeyV1::ResponsibilityRequired {
                    definition_id: definition.id.clone(),
                },
                CoverageLensV1::Verification,
                definition.root.clone(),
                vec![],
                compiled,
                &mut stats,
            )?);
        }
        obligations.sort_by_cached_key(|item| item.key.to_canonical_json_v1());

        let coverage_root = coverage_root(
            &self.project.id,
            &self.candidate.id,
            &plan_semantic_digest,
            &plan_claim_root,
            &goal_contract,
            &requirements,
            &work_packages,
            &milestones,
            &dependencies,
            &frontier,
            &compiled.topological_work_packages,
            &definitions,
            &obligations,
        )?;
        debug_assert_eq!(stats.coverage_work_units, coverage_sum(&stats));
        Ok(CoverageProofV1 {
            schema_version: 1,
            algorithm: COVERAGE_ALGORITHM,
            candidate: CoverageCandidateRefV1 {
                project_id: self.project.id.clone(),
                plan_id: self.candidate.id.clone(),
                revision: self.candidate.revision,
                original_state: self.candidate.state,
            },
            plan_semantic_digest,
            plan_claim_root,
            coverage_root,
            goal_contract,
            requirements,
            work_packages,
            milestones,
            execution_dependencies: dependencies,
            frontier,
            topological_work_packages: compiled.topological_work_packages.clone(),
            definitions,
            responsibility_definitions,
            obligations,
            stats,
        })
    }
}

fn responsibility_error(plan: &PlanRevision, detail: impl Into<String>) -> CoverageErrorV1 {
    CoverageErrorV1 {
        code: CoverageErrorCodeV1::InvalidResponsibilityContract,
        object: Some(CoverageObjectKeyV1::Plan {
            plan_id: plan.id.clone(),
        }),
        detail: detail.into(),
    }
}

// The compiler keeps its original deduplicated universe. Occurrence counts let
// raw intention preparation refuse ambiguous clause selection without changing
// the complete writer's existing duplicate-text semantics.
fn responsibility_source_universe(
    plan: &PlanRevision,
) -> Result<
    BTreeMap<Vec<u8>, (keelume_model::PlanResponsibilitySourceV1, Value, usize)>,
    CoverageErrorV1,
> {
    use keelume_model::{
        PlanResponsibilitySourceV1 as Source, PlanResponsibilityTextSectionV1 as Section,
    };
    // Enumerate the source universe independently of declarations. Canonical
    // text bytes preserve V1 normalization (no case/Unicode/substring guesses).
    let mut universe = BTreeMap::<Vec<u8>, (Source, Value, usize)>::new();
    let mut insert = |source: Source, content: Value| -> Result<(), CoverageErrorV1> {
        match universe.entry(canonical_value(&source)?) {
            std::collections::btree_map::Entry::Vacant(entry) => {
                entry.insert((source, content, 1));
            }
            std::collections::btree_map::Entry::Occupied(mut entry) => {
                let count = entry.get().2 + 1;
                entry.insert((source, content, count));
            }
        }
        Ok(())
    };
    insert(Source::Goal, json!({"goal":plan.goal}))?;
    for (section, texts) in [
        (Section::ObservableSuccess, &plan.observable_success),
        (Section::NonGoals, &plan.non_goals),
        (Section::Constraints, &plan.constraints),
        (Section::Assumptions, &plan.assumptions),
        (Section::UnacceptableFailures, &plan.unacceptable_failures),
    ] {
        for text in texts {
            insert(
                Source::Text {
                    section,
                    text_digest: crate::compile::sha256(&canonical_value(text)?),
                },
                json!({"text":text}),
            )?;
        }
    }
    for requirement in &plan.requirements {
        insert(
            Source::Requirement {
                requirement_id: requirement.id.clone(),
            },
            json!(requirement),
        )?;
    }
    for milestone in &plan.milestones {
        insert(
            Source::MilestoneOutcome {
                milestone_id: milestone.id.clone(),
            },
            json!({"milestone_id":milestone.id,"outcome":milestone.outcome}),
        )?;
        for text in &milestone.exit_conditions {
            insert(
                Source::MilestoneExit {
                    milestone_id: milestone.id.clone(),
                    text_digest: crate::compile::sha256(&canonical_value(text)?),
                },
                json!({"milestone_id":milestone.id,"exit":text}),
            )?;
        }
    }
    for edge in &plan.execution_dependencies {
        insert(
            Source::Dependency {
                upstream_work_package_id: edge.upstream_work_package_id.clone(),
                downstream_work_package_id: edge.downstream_work_package_id.clone(),
            },
            json!(edge),
        )?;
    }
    Ok(universe)
}

fn responsibility_definitions(
    plan: &PlanRevision,
) -> Result<Option<Vec<super::model::ResponsibilityDefinitionV1>>, CoverageErrorV1> {
    use keelume_model::{
        PlanResponsibilitySourceV1 as Source, PlanResponsibilitySupportV1 as Support,
    };
    let Some(contract) = &plan.responsibility_contract else {
        return Ok(None);
    };
    let work_packages = plan
        .milestones
        .iter()
        .flat_map(|m| m.work_package_ids.iter().cloned())
        .collect::<BTreeSet<_>>();
    let universe = responsibility_source_universe(plan)?;
    let mut assigned = BTreeSet::new();
    let mut ids = BTreeSet::new();
    let mut rows = Vec::new();
    for definition in &contract.definitions {
        if !ids.insert(&definition.id) || definition.source_refs.is_empty() {
            return Err(responsibility_error(
                plan,
                "duplicate definition id or empty source_refs",
            ));
        }
        let mut scope = BTreeSet::from([definition.owner_work_package_id.clone()]);
        let support = match &definition.required_support {
            Support::AllWorkPackages => {
                scope.extend(work_packages.iter().cloned());
                Support::AllWorkPackages
            }
            Support::WorkPackages { work_package_ids } => {
                let unique = work_package_ids.iter().cloned().collect::<BTreeSet<_>>();
                if unique.len() != work_package_ids.len() {
                    return Err(responsibility_error(plan, "duplicate support work_package"));
                }
                scope.extend(unique.iter().cloned());
                Support::WorkPackages {
                    work_package_ids: unique.into_iter().collect(),
                }
            }
        };
        if !scope.is_subset(&work_packages) {
            return Err(responsibility_error(
                plan,
                "owner or support work_package is outside the complete milestone union",
            ));
        }
        let mut sources = BTreeMap::new();
        for source in &definition.source_refs {
            let key = canonical_value(source)?;
            let (resolved_ref, content, _) = universe
                .get(&key)
                .ok_or_else(|| responsibility_error(plan, "unknown or stale source_ref"))?;
            if !assigned.insert(key.clone()) {
                return Err(responsibility_error(
                    plan,
                    "source is assigned more than once",
                ));
            }
            if let Source::Requirement { requirement_id } = source {
                let requirement = plan
                    .requirements
                    .iter()
                    .find(|r| &r.id == requirement_id)
                    .expect("enumerated requirement");
                if !scope.contains(&requirement.owner_work_package_id) {
                    return Err(responsibility_error(
                        plan,
                        "requirement owner omitted from responsibility scope",
                    ));
                }
            }
            sources.insert(key, (resolved_ref.clone(), content.clone()));
        }
        let id = crate::compile::sha256(&canonical_json(&json!({
            "algorithm":"keelume-plan-responsibility-definition-id-v1", "plan_id":plan.id,"id":definition.id,
        }))?);
        let scope = scope.into_iter().collect::<Vec<_>>();
        let exact_content = json!({
            "sources":sources.values().map(|(source,content)| json!({"source_ref":source,"content":content})).collect::<Vec<_>>(),
            "owner_work_package_id":definition.owner_work_package_id,"required_support":support,"scope":scope,
        });
        // Use the same expanded contents for correspondence and the original
        // immutable root; do not introduce a second source-resolution policy.
        let mut root_content = exact_content.clone();
        root_content["algorithm"] = json!("keelume-plan-responsibility-definition-root-v1");
        root_content["definition_id"] = json!(id);
        let root = crate::compile::sha256(&canonical_json(&root_content)?);
        rows.push(super::model::ResponsibilityDefinitionV1 {
            id,
            root,
            owner_work_package_id: definition.owner_work_package_id.clone(),
            required_support: support,
            source_refs: sources.into_values().map(|(source, _)| source).collect(),
            scope,
            declared_id: definition.id.clone(),
            exact_content: std::sync::Arc::new(exact_content),
        });
    }
    if assigned.len() != universe.len() {
        return Err(responsibility_error(
            plan,
            "responsibility source union is incomplete",
        ));
    }
    let relations = responsibility_relations(plan, &rows)?;
    if contract.version == 2 {
        for definition in &mut rows {
            let related = relations
                .iter()
                .filter(|(key, content)| match key["kind"].as_str() {
                    Some("guarantee_use") => {
                        content["declaration"]["consumer_definition"]
                            == json!(definition.declared_id)
                            || content["declaration"]["provider_definition"]
                                == json!(definition.declared_id)
                    }
                    Some("source_purpose") => {
                        let refs = content["declaration"]["source_refs"]
                            .as_array()
                            .expect("validated role refs");
                        refs.iter().any(|reference| {
                            definition
                                .source_refs
                                .iter()
                                .any(|own| json!(own) == *reference)
                        }) || contract.guarantee_uses.iter().flatten().any(|usage| {
                            usage.consumer_definition == definition.declared_id
                                && usage
                                    .source_refs
                                    .iter()
                                    .any(|reference| refs.contains(&json!(reference)))
                        }) || (refs.is_empty()
                            && definition.source_refs.iter().any(|own| {
                                matches!(own, keelume_model::PlanResponsibilitySourceV1::Goal)
                            }))
                    }
                    _ => false,
                })
                .map(|(key, content)| json!({"key":key,"content":content}))
                .collect::<Vec<_>>();
            let mut exact = definition.exact_content.as_ref().clone();
            exact["relations"] = json!(related);
            let mut root_content = exact.clone();
            root_content["algorithm"] = json!("keelume-plan-responsibility-definition-root-v2");
            root_content["definition_id"] = json!(definition.id);
            definition.root = crate::compile::sha256(&canonical_json(&root_content)?);
            definition.exact_content = std::sync::Arc::new(exact);
        }
    }
    rows.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(Some(rows))
}

/// Compile finite relationship originals from the same validated source universe.
/// Provider assignment/sibling roots never enter a consumed guarantee source.
fn responsibility_relations(
    plan: &PlanRevision,
    definitions: &[super::model::ResponsibilityDefinitionV1],
) -> Result<Vec<(Value, Value)>, CoverageErrorV1> {
    let contract = plan
        .responsibility_contract
        .as_ref()
        .expect("classified Plan");
    if contract.version == 1
        && contract.guarantee_uses.is_none()
        && contract.source_document_roles.is_none()
    {
        return Ok(Vec::new());
    }
    if contract.version != 2 {
        return Err(responsibility_error(
            plan,
            "unsupported responsibility classification",
        ));
    }
    let uses = contract
        .guarantee_uses
        .as_ref()
        .ok_or_else(|| responsibility_error(plan, "guarantee uses are unclassified"))?;
    let roles = contract
        .source_document_roles
        .as_ref()
        .ok_or_else(|| responsibility_error(plan, "source purposes are unclassified"))?;
    let by_label = definitions
        .iter()
        .map(|row| (&row.declared_id, row))
        .collect::<BTreeMap<_, _>>();
    let mut originals = BTreeMap::new();
    for definition in definitions {
        for row in definition.exact_content["sources"]
            .as_array()
            .expect("compiled sources")
        {
            originals.insert(canonical_json(&row["source_ref"])?, (definition, row));
        }
    }
    let mut result = BTreeMap::new();
    let mut previous_use = None;
    for usage in uses {
        let ordered = canonical_value(usage)?;
        if previous_use
            .as_ref()
            .is_some_and(|previous| previous >= &ordered)
        {
            return Err(responsibility_error(
                plan,
                "guarantee uses are unordered or duplicated",
            ));
        }
        previous_use = Some(ordered);
        let consumer = by_label
            .get(&usage.consumer_definition)
            .ok_or_else(|| responsibility_error(plan, "unknown consumer definition"))?;
        let provider = by_label
            .get(&usage.provider_definition)
            .ok_or_else(|| responsibility_error(plan, "unknown provider definition"))?;
        if !consumer.scope.contains(&usage.consumer_work_package_id)
            || provider.owner_work_package_id != usage.provider_work_package_id
            || usage.source_refs.is_empty()
        {
            return Err(responsibility_error(
                plan,
                "guarantee use crosses consumer scope or provider owner",
            ));
        }
        let mut refs = BTreeSet::new();
        let mut previous_ref = None;
        let mut sources = Vec::new();
        for reference in &usage.source_refs {
            let key = canonical_value(reference)?;
            if previous_ref
                .as_ref()
                .is_some_and(|previous| previous >= &key)
                || !refs.insert(key.clone())
            {
                return Err(responsibility_error(
                    plan,
                    "unordered or duplicate guarantee source",
                ));
            }
            previous_ref = Some(key.clone());
            let (owner, row) = originals
                .get(&key)
                .ok_or_else(|| responsibility_error(plan, "unresolved guarantee source"))?;
            if owner.declared_id != provider.declared_id {
                return Err(responsibility_error(
                    plan,
                    "guarantee source belongs to another provider definition",
                ));
            }
            sources.push((*row).clone());
        }
        let key = json!({"kind":"guarantee_use","consumer_work_package_id":usage.consumer_work_package_id,
            "consumer_definition":usage.consumer_definition,"provider_work_package_id":usage.provider_work_package_id,
            "provider_definition":usage.provider_definition,"source_refs":usage.source_refs});
        if result
            .insert(
                canonical_json(&key)?,
                (key, json!({"declaration":usage,"sources":sources})),
            )
            .is_some()
        {
            return Err(responsibility_error(plan, "duplicate guarantee use"));
        }
    }
    let mut documents = BTreeSet::new();
    let mut previous_role = None;
    for role in roles {
        let ordered = canonical_value(&role.source)?;
        if previous_role
            .as_ref()
            .is_some_and(|previous| previous >= &ordered)
        {
            return Err(responsibility_error(
                plan,
                "source purposes are unordered or duplicated",
            ));
        }
        previous_role = Some(ordered);
        if !plan.sources.contains(&role.source) || !documents.insert(canonical_value(&role.source)?)
        {
            return Err(responsibility_error(
                plan,
                "unknown or duplicated source purpose original",
            ));
        }
        let normative = role.purpose == keelume_model::PlanSourcePurposeV2::Normative;
        if normative == role.source_refs.is_empty() {
            return Err(responsibility_error(
                plan,
                "normative purpose requires source refs; background/unknown requires none",
            ));
        }
        let mut refs = BTreeSet::new();
        let mut previous_ref = None;
        let mut sources = Vec::new();
        for reference in &role.source_refs {
            let key = canonical_value(reference)?;
            if previous_ref
                .as_ref()
                .is_some_and(|previous| previous >= &key)
                || !refs.insert(key.clone())
            {
                return Err(responsibility_error(
                    plan,
                    "unordered or duplicate purpose source",
                ));
            }
            previous_ref = Some(key.clone());
            let (_, row) = originals
                .get(&key)
                .ok_or_else(|| responsibility_error(plan, "unresolved purpose source"))?;
            sources.push((*row).clone());
        }
        let key = json!({"kind":"source_purpose","source":role.source});
        result.insert(
            canonical_json(&key)?,
            (key, json!({"declaration":role,"sources":sources})),
        );
    }
    Ok(result.into_values().collect())
}

fn claim_root(compiled: &CompiledProject, key: &ClaimKey) -> Result<Sha256Digest, CoverageErrorV1> {
    compiled
        .graph
        .node(key)
        .map(|node| node.root.clone())
        .ok_or_else(|| upstream_error(EngineErrorCode::MissingClaim))
}

fn claim_refs(
    compiled: &CompiledProject,
    mut keys: Vec<ClaimKey>,
    stats: &mut CoverageStatsV1,
) -> Result<Vec<ClaimRefV1>, CoverageErrorV1> {
    keys.sort_by_cached_key(ClaimKey::to_canonical_json_v1);
    keys.dedup();
    keys.into_iter()
        .map(|key| {
            stats.increment(StatsCounter::SourceClaimLookup);
            Ok(ClaimRefV1 {
                root: claim_root(compiled, &key)?,
                key,
            })
        })
        .collect()
}

fn retained_milestone_work_packages(value: &Value) -> Result<Vec<WorkPackageId>, CoverageErrorV1> {
    let work_packages = value
        .as_array()
        .ok_or_else(|| source_error("retained milestone WorkPackage membership is absent"))?
        .iter()
        .map(|value| {
            WorkPackageId::new(
                value
                    .as_str()
                    .ok_or_else(|| source_error("retained milestone WorkPackage ID is invalid"))?,
            )
            .map_err(|_| source_error("retained milestone WorkPackage ID is invalid"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    if !work_packages.windows(2).all(|pair| pair[0] < pair[1]) {
        return Err(source_error(
            "retained milestone WorkPackage membership is unordered or duplicated",
        ));
    }
    Ok(work_packages)
}

impl MilestoneVerificationDefinitionV1 {
    pub(crate) fn original_content(&self) -> Value {
        milestone_original_value(
            &self.milestone_id,
            &self.statement,
            &self.candidate_work_package_ids,
            &self.covered_requirement_ids,
            &self.integration_work_package_ids,
            self.discharge_required,
        )
    }
}

fn milestone_original_value(
    milestone_id: &MilestoneId,
    statement: &ValidatedText,
    candidate_work_package_ids: &[WorkPackageId],
    covered_requirement_ids: &[RequirementId],
    integration_work_package_ids: &[WorkPackageId],
    discharge_required: bool,
) -> Value {
    json!({"kind":"milestone","milestone_id":milestone_id,"statement":statement,
        "candidate_work_package_ids":candidate_work_package_ids,"covered_requirement_ids":covered_requirement_ids,
        "integration_work_package_ids":integration_work_package_ids,"discharge_required":discharge_required})
}

fn definition_id(
    milestone_id: &MilestoneId,
    statement: &ValidatedText,
) -> Result<Sha256Digest, CoverageErrorV1> {
    let bytes = canonical_json(&json!({
        "algorithm": DEFINITION_ALGORITHM,
        "milestone_id": milestone_id,
        "statement": statement,
    }))?;
    Ok(crate::compile::sha256(&bytes))
}

fn node_root<K: Serialize>(
    key: &K,
    value: Value,
    sources: &[ClaimRefV1],
) -> Result<Sha256Digest, CoverageErrorV1> {
    Ok(crate::compile::sha256(&canonical_json(&json!({
        "algorithm": NODE_ALGORITHM,
        "key": key,
        "sources": sources,
        "value": value,
    }))?))
}

fn obligation_from_sources(
    key: CoverageObligationKeyV1,
    lens: CoverageLensV1,
    subject_root: Sha256Digest,
    sources: &[ClaimRefV1],
    compiled: &CompiledProject,
    stats: &mut CoverageStatsV1,
) -> Result<CoverageObligationV1, CoverageErrorV1> {
    obligation(
        key,
        lens,
        subject_root,
        sources.iter().map(|source| source.key.clone()).collect(),
        compiled,
        stats,
    )
}

fn obligation(
    key: CoverageObligationKeyV1,
    lens: CoverageLensV1,
    subject_root: Sha256Digest,
    source_keys: Vec<ClaimKey>,
    compiled: &CompiledProject,
    stats: &mut CoverageStatsV1,
) -> Result<CoverageObligationV1, CoverageErrorV1> {
    let read_claims = claim_refs(compiled, source_keys, stats)?;
    let root = node_root(
        &key,
        json!({"lens": lens, "subject_root": subject_root}),
        &read_claims,
    )?;
    stats.increment(StatsCounter::ObligationEmitted);
    Ok(CoverageObligationV1 {
        key,
        lens,
        subject_root,
        read_claims,
        root,
    })
}

#[allow(clippy::too_many_arguments)]
fn coverage_root(
    project_id: &keelume_model::ProjectId,
    plan_id: &keelume_model::PlanId,
    plan_semantic_digest: &Sha256Digest,
    plan_claim_root: &Sha256Digest,
    goal: &GoalContractRowV1,
    requirements: &[RequirementCoverageRowV1],
    work_packages: &[WorkPackageCoverageRowV1],
    milestones: &[MilestoneCoverageRowV1],
    dependencies: &[DependencyCoverageRowV1],
    frontier: &[FrontierRowV1],
    topological_work_packages: &[WorkPackageId],
    definitions: &[MilestoneVerificationDefinitionV1],
    obligations: &[CoverageObligationV1],
) -> Result<Sha256Digest, CoverageErrorV1> {
    Ok(crate::compile::sha256(&canonical_json(&json!({
        "algorithm": ROOT_ALGORITHM,
        "definitions": definitions.iter().map(|row| json!({"id": row.id, "root": row.root})).collect::<Vec<_>>(),
        "dependency_rows": dependencies.iter().map(|row| json!({"downstream_work_package_id": row.downstream_work_package_id, "root": row.root, "upstream_work_package_id": row.upstream_work_package_id})).collect::<Vec<_>>(),
        "frontier": frontier.iter().map(|row| json!({"root": row.root, "work_package_id": row.work_package_id})).collect::<Vec<_>>(),
        "goal_contract_root": goal.root,
        "milestone_rows": milestones.iter().map(|row| json!({"milestone_id": row.milestone_id, "root": row.root})).collect::<Vec<_>>(),
        "obligations": obligations.iter().map(|row| json!({"key": row.key, "root": row.root})).collect::<Vec<_>>(),
        "plan_claim_root": plan_claim_root,
        "plan_id": plan_id,
        "plan_semantic_digest": plan_semantic_digest,
        "project_id": project_id,
        "requirement_rows": requirements.iter().map(|row| json!({"requirement_id": row.requirement_id, "root": row.root})).collect::<Vec<_>>(),
        "work_package_rows": work_packages.iter().map(|row| json!({"root": row.root, "work_package_id": row.work_package_id})).collect::<Vec<_>>(),
        "topological_work_packages": topological_work_packages,
    }))?))
}

fn canonical_json(value: &Value) -> Result<Vec<u8>, CoverageErrorV1> {
    canonicalize_json_value_v1(value).map_err(|_| canonical_error())
}

fn canonical_value<T: Serialize>(value: &T) -> Result<Vec<u8>, CoverageErrorV1> {
    serde_json::to_value(value)
        .map_err(|_| canonical_error())
        .and_then(|value| canonical_json(&value))
}

fn canonical_error() -> CoverageErrorV1 {
    CoverageErrorV1 {
        code: CoverageErrorCodeV1::CanonicalizationFailure,
        object: None,
        detail: "canonicalization_failure".to_owned(),
    }
}

fn upstream_error(code: EngineErrorCode) -> CoverageErrorV1 {
    CoverageErrorV1 {
        code: CoverageErrorCodeV1::UpstreamContractViolation,
        object: None,
        detail: format!("upstream_contract_violation:{}", code.as_str()),
    }
}

fn local_error(code: CoverageErrorCodeV1, object: Option<CoverageObjectKeyV1>) -> CoverageErrorV1 {
    let detail = object.as_ref().map_or_else(
        || code.as_str().to_owned(),
        |object| {
            format!(
                "{}:{}",
                code.as_str(),
                String::from_utf8(object.to_canonical_json_v1())
                    .expect("closed object canonical JSON is UTF-8")
            )
        },
    );
    CoverageErrorV1 {
        code,
        object,
        detail,
    }
}

fn canonical_min(objects: Vec<CoverageObjectKeyV1>) -> Option<CoverageObjectKeyV1> {
    objects
        .into_iter()
        .min_by_key(CoverageObjectKeyV1::to_canonical_json_v1)
}

fn sorted_unique<T: Ord>(mut values: Vec<T>) -> Vec<T> {
    values.sort();
    values.dedup();
    values
}

#[derive(Clone, Copy)]
enum StatsCounter {
    WorkPackageVisited,
    RequirementInspection,
    MilestoneInspection,
    MilestoneWorkPackageBindingInspection,
    ExitConditionInspection,
    DependencyEdgeInspection,
    WorkPackageBasisIndexLookup,
    OwnedRequirementRefInspection,
    IncidentEdgeRefInspection,
    SourceClaimLookup,
    WorkPackageRowEmitted,
    MilestoneRowEmitted,
    DependencyRowEmitted,
    DefinitionEmitted,
    ObligationEmitted,
}

impl CoverageStatsV1 {
    fn increment(&mut self, counter: StatsCounter) {
        match counter {
            StatsCounter::WorkPackageVisited => self.work_packages_visited += 1,
            StatsCounter::RequirementInspection => self.requirement_inspections += 1,
            StatsCounter::MilestoneInspection => self.milestone_inspections += 1,
            StatsCounter::MilestoneWorkPackageBindingInspection => {
                self.milestone_work_package_binding_inspections += 1;
            }
            StatsCounter::ExitConditionInspection => self.exit_condition_inspections += 1,
            StatsCounter::DependencyEdgeInspection => self.dependency_edge_inspections += 1,
            StatsCounter::WorkPackageBasisIndexLookup => self.work_package_basis_index_lookups += 1,
            StatsCounter::OwnedRequirementRefInspection => {
                self.owned_requirement_ref_inspections += 1;
            }
            StatsCounter::IncidentEdgeRefInspection => self.incident_edge_ref_inspections += 1,
            StatsCounter::SourceClaimLookup => self.source_claim_lookups += 1,
            StatsCounter::WorkPackageRowEmitted => self.work_package_rows_emitted += 1,
            StatsCounter::MilestoneRowEmitted => self.milestone_rows_emitted += 1,
            StatsCounter::DependencyRowEmitted => self.dependency_rows_emitted += 1,
            StatsCounter::DefinitionEmitted => self.definitions_emitted += 1,
            StatsCounter::ObligationEmitted => self.obligations_emitted += 1,
        }
        self.coverage_work_units += 1;
    }
}

fn coverage_sum(stats: &CoverageStatsV1) -> usize {
    stats.work_packages_visited
        + stats.requirement_inspections
        + stats.milestone_inspections
        + stats.milestone_work_package_binding_inspections
        + stats.exit_condition_inspections
        + stats.dependency_edge_inspections
        + stats.work_package_basis_index_lookups
        + stats.owned_requirement_ref_inspections
        + stats.incident_edge_ref_inspections
        + stats.source_claim_lookups
        + stats.work_package_rows_emitted
        + stats.milestone_rows_emitted
        + stats.dependency_rows_emitted
        + stats.definitions_emitted
        + stats.obligations_emitted
}

#[derive(Clone, Copy)]
enum ComparisonCounter {
    OldIndexed,
    NewIndexed,
    ImpactIndexed,
    KeyCompared,
    MapLookup,
    OldRead,
    NewRead,
    MembershipCheck,
    Selected,
}

fn increment_comparison(stats: &mut CoverageComparisonStatsV1, counter: ComparisonCounter) {
    match counter {
        ComparisonCounter::OldIndexed => stats.old_obligations_indexed += 1,
        ComparisonCounter::NewIndexed => stats.new_obligations_indexed += 1,
        ComparisonCounter::ImpactIndexed => stats.impact_claims_indexed += 1,
        ComparisonCounter::KeyCompared => stats.obligation_keys_compared += 1,
        ComparisonCounter::MapLookup => stats.obligation_map_lookups += 1,
        ComparisonCounter::OldRead => stats.old_read_claims_inspected += 1,
        ComparisonCounter::NewRead => stats.new_read_claims_inspected += 1,
        ComparisonCounter::MembershipCheck => stats.source_key_membership_checks += 1,
        ComparisonCounter::Selected => stats.obligations_selected += 1,
    }
    stats.comparison_work_units += 1;
}

fn comparison_sum(stats: &CoverageComparisonStatsV1) -> usize {
    stats.old_obligations_indexed
        + stats.new_obligations_indexed
        + stats.impact_claims_indexed
        + stats.obligation_keys_compared
        + stats.obligation_map_lookups
        + stats.old_read_claims_inspected
        + stats.new_read_claims_inspected
        + stats.source_key_membership_checks
        + stats.obligations_selected
}
