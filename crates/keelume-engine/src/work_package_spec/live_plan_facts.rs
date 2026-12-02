//! Exact Plan-wide originals shared by the WorkPackage owner's version-six state.
//! Selectors are persistence only; semantic consumers dereference these facts.
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, OnceLock};

use keelume_model::artifact::ArtifactRef;
use keelume_model::{
    GenerationId, OpaqueLocator, PlanRef, ProjectId, Sha256Digest, SourceKind, SourceRef,
    WorkPackageId,
};
use serde_json::{Value, json};

use super::live_codec::{array, bytes, digest, number, object, string};
use super::{
    WorkPackageSpecErrorCodeV1 as Code, WorkPackageSpecErrorV1 as Error,
    WorkPackageSpecPlanContextV1,
};
use crate::planning::coverage::{
    PlanCommitmentEndpointV3, PlanCommitmentSourceV1, PlanSourceAssignmentEntryV1,
    PlanSourceAssignmentV1,
};

fn invalid(detail: impl Into<String>) -> Error {
    Error::live(Code::InvalidEvent, detail)
}
fn work_package(value: &Value) -> Result<WorkPackageId, Error> {
    WorkPackageId::new(string(value)?).map_err(|error| invalid(error.to_string()))
}
fn work_packages(value: &Value) -> Result<Vec<WorkPackageId>, Error> {
    array(value)?.iter().map(work_package).collect()
}
fn assignment(value: &Value) -> Result<PlanSourceAssignmentEntryV1, Error> {
    let entry = object(value, &["assignment_root", "assignment"])?;
    let row = object(
        &entry["assignment"],
        &["owner_work_package_id", "required_support", "scope"],
    )?;
    let support = &row["required_support"];
    let required_support = match support.get("kind").and_then(Value::as_str) {
        Some("all_work_packages") => {
            object(support, &["kind"])?;
            keelume_model::PlanResponsibilitySupportV1::AllWorkPackages
        }
        Some("work_packages") => {
            object(support, &["kind", "work_package_ids"])?;
            keelume_model::PlanResponsibilitySupportV1::WorkPackages {
                work_package_ids: work_packages(&support["work_package_ids"])?,
            }
        }
        _ => return Err(invalid("unknown Plan responsibility support")),
    };
    let decoded = PlanSourceAssignmentEntryV1 {
        assignment_root: digest(&entry["assignment_root"])?,
        assignment: PlanSourceAssignmentV1 {
            owner_work_package_id: work_package(&row["owner_work_package_id"])?,
            required_support,
            scope: work_packages(&row["scope"])?,
        },
    };
    #[cfg(test)]
    super::live_policy::observe_work_package_responsibility_event(
        super::live_policy::WorkPackageResponsibilityWorkEvent::AssignmentDecoded,
    );
    Ok(decoded)
}
fn ordered<T: Ord>(values: &[T]) -> bool {
    values.windows(2).all(|pair| pair[0] < pair[1])
}
fn source_document(value: &Value) -> Result<SourceRef, Error> {
    let row = object(value, &["kind", "locator", "observed_digest"])?;
    Ok(SourceRef {
        kind: match string(&row["kind"])? {
            "codex_thread" => SourceKind::CodexThread,
            "file" => SourceKind::File,
            "url" => SourceKind::Url,
            "other" => SourceKind::Other,
            _ => return Err(invalid("unknown Plan source document kind")),
        },
        locator: OpaqueLocator::new(string(&row["locator"])?)
            .map_err(|error| invalid(error.to_string()))?,
        observed_digest: if row["observed_digest"].is_null() {
            None
        } else {
            Some(digest(&row["observed_digest"])?)
        },
    })
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
struct SourceReviewBindingV2 {
    definition_id: Sha256Digest,
    assignment_ref: Sha256Digest,
    source_refs: Vec<Value>,
}

// These results live only with this acquisition's immutable originals. They
// are never persisted or accepted as proof on the next cold acquisition.
#[derive(Clone, Debug)]
struct SharedPlanSource {
    id: Sha256Digest,
    key: Value,
    source_index: usize,
    // None retains the existing Plan-wide review-key policy. Some contains
    // exact formal targets; a consumer restriction belongs to a declared use.
    definition_targets: Option<Vec<(Option<WorkPackageId>, usize)>>,
    assignment_index: Option<usize>,
}

#[derive(Clone, Debug)]
struct SharedPlanSources {
    root: Sha256Digest,
    rows: Vec<SharedPlanSource>,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
struct PlanSourceDecision {
    id: Sha256Digest,
    relevant: bool,
    review_keys: Vec<Value>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct DerivedPlanSources {
    work_package_id: WorkPackageId,
    root: Sha256Digest,
    rows: Vec<PlanSourceDecision>,
    required_indices: Vec<usize>,
    witness_definitions: BTreeMap<Sha256Digest, Vec<Sha256Digest>>,
}

#[derive(Clone, Debug)]
pub(super) struct WorkPackagePlanFactsV2 {
    pub(super) project_id: ProjectId,
    pub(super) generation_id: GenerationId,
    pub(super) plan_ref: PlanRef,
    pub(super) plan_artifact: ArtifactRef,
    pub(super) context_root: Sha256Digest,
    pub(super) commitment_sources: Option<PlanCommitmentEndpointV3>,
    pub(super) source_documents: Vec<SourceRef>,
    pub(super) responsibility_contract: Option<keelume_model::PlanResponsibilityContractV1>,
    pub(super) work_package_ids: Vec<WorkPackageId>,
    pub(super) selected_frontier: Vec<WorkPackageId>,
    pub(super) execution_dependencies: Vec<(WorkPackageId, WorkPackageId)>,
    source_review_bindings: Option<Vec<SourceReviewBindingV2>>,
    root: Sha256Digest,
    canonical_entry: Box<[u8]>,
    shared_sources: OnceLock<Result<Arc<SharedPlanSources>, Error>>,
    relation_work_packages: OnceLock<BTreeMap<Sha256Digest, Vec<WorkPackageId>>>,
    work_package_sources: Vec<OnceLock<Result<Arc<DerivedPlanSources>, Error>>>,
}

impl WorkPackagePlanFactsV2 {
    pub(super) fn same_complete_originals(&self, other: &Self) -> bool {
        // Compare the originals, not merely their claimed digest or encoded
        // bytes. Only acquisition-local derived work is excluded from equality.
        self.project_id == other.project_id
            && self.generation_id == other.generation_id
            && self.plan_ref == other.plan_ref
            && self.plan_artifact == other.plan_artifact
            && self.context_root == other.context_root
            && self.commitment_sources == other.commitment_sources
            && self.source_documents == other.source_documents
            && self.responsibility_contract == other.responsibility_contract
            && self.work_package_ids == other.work_package_ids
            && self.selected_frontier == other.selected_frontier
            && self.execution_dependencies == other.execution_dependencies
            && self.source_review_bindings == other.source_review_bindings
            && self.root == other.root
            && self.canonical_entry == other.canonical_entry
    }
}
impl WorkPackagePlanFactsV2 {
    pub(super) fn from_context(context: &WorkPackageSpecPlanContextV1) -> Result<Arc<Self>, Error> {
        context
            .facts
            .get_or_init(|| {
                let context_root = super::live_applicability::context_root(context)?;
                let endpoint = if context.coverage.responsibility_definitions.is_some() {
                    Some(if let Some(checked) = &context.computation {
                        checked
                            .endpoint()
                            .map_err(|error| invalid(error.to_string()))?
                            .clone()
                    } else {
                        crate::CoverageCompiler::commitment_sources(crate::CoverageInputV1 {
                            project: context.project.clone(),
                            candidate: context.plan.clone(),
                        })
                        .map_err(|error| invalid(error.to_string()))?
                    })
                } else {
                    None
                };
                Self::from_original(
                    &context.project,
                    &context.plan,
                    context.plan_ref(),
                    context.provenance.artifact_ref(),
                    &context.coverage,
                    context_root,
                    endpoint,
                )
            })
            .clone()
    }

    /// A checked Planning original may be a candidate. Its facts alone convey
    /// no Approved provenance and cannot construct an execution context.
    pub(super) fn from_original(
        project: &keelume_model::Project,
        plan: &keelume_model::PlanRevision,
        plan_ref: &PlanRef,
        artifact: &ArtifactRef,
        coverage: &crate::CoverageProofV1,
        context_root: Sha256Digest,
        commitment_sources: Option<PlanCommitmentEndpointV3>,
    ) -> Result<Arc<Self>, Error> {
        let edges = plan
            .execution_dependencies
            .iter()
            .map(|edge| {
                (
                    edge.downstream_work_package_id.clone(),
                    edge.upstream_work_package_id.clone(),
                )
            })
            .collect::<BTreeSet<_>>();
        let source_review_bindings =
            Self::original_review_bindings(coverage, commitment_sources.as_ref())?;
        Self {
            project_id: project.id.clone(),
            generation_id: artifact.generation_id.clone(),
            plan_ref: plan_ref.clone(),
            plan_artifact: artifact.clone(),
            context_root: context_root.clone(),
            commitment_sources,
            source_documents: plan.sources.clone(),
            responsibility_contract: plan.responsibility_contract.clone(),
            work_package_ids: coverage
                .work_packages
                .iter()
                .map(|row| row.work_package_id.clone())
                .collect(),
            selected_frontier: plan.selected_frontier.clone(),
            execution_dependencies: edges.into_iter().collect(),
            source_review_bindings,
            root: context_root,
            canonical_entry: Box::default(),
            shared_sources: OnceLock::new(),
            relation_work_packages: OnceLock::new(),
            work_package_sources: Vec::new(),
        }
        .seal()
    }

    fn original_review_bindings(
        coverage: &crate::CoverageProofV1,
        endpoint: Option<&PlanCommitmentEndpointV3>,
    ) -> Result<Option<Vec<SourceReviewBindingV2>>, Error> {
        match (&coverage.responsibility_definitions, endpoint) {
            (Some(definitions), Some(endpoint)) => {
                let assignments_by_source = endpoint
                    .sources
                    .iter()
                    .filter(|source| source.key["kind"] == "responsibility_source")
                    .map(|source| {
                        Ok((
                            bytes(&source.key["source_ref"])?,
                            endpoint
                                .assignment_index(source)
                                .ok_or_else(|| invalid("derived source assignment is absent"))?,
                        ))
                    })
                    .collect::<Result<BTreeMap<_, _>, Error>>()?;
                Ok(Some(
                    definitions
                        .iter()
                        .map(|definition| {
                            let first = definition.source_refs.first().ok_or_else(|| {
                                invalid("derived review definition has no source")
                            })?;
                            let index = assignments_by_source
                                .get(&bytes(&json!(first))?)
                                .ok_or_else(|| invalid("derived review source is absent"))?;
                            Ok(SourceReviewBindingV2 {
                                definition_id: definition.id.clone(),
                                assignment_ref: endpoint.assignments[*index]
                                    .assignment_root
                                    .clone(),
                                source_refs: definition
                                    .source_refs
                                    .iter()
                                    .map(|reference| json!(reference))
                                    .collect(),
                            })
                        })
                        .collect::<Result<Vec<_>, Error>>()?,
                ))
            }
            (None, None) => Ok(None),
            _ => Err(invalid("Plan classification and derived sources differ")),
        }
    }

    fn validate_original(
        &self,
        project: &keelume_model::Project,
        plan: &keelume_model::PlanRevision,
        plan_ref: &PlanRef,
        artifact: &ArtifactRef,
        coverage: &crate::CoverageProofV1,
        context_root: &Sha256Digest,
        endpoint: Option<&PlanCommitmentEndpointV3>,
    ) -> Result<(), Error> {
        let edges = plan
            .execution_dependencies
            .iter()
            .map(|edge| {
                (
                    edge.downstream_work_package_id.clone(),
                    edge.upstream_work_package_id.clone(),
                )
            })
            .collect::<BTreeSet<_>>();
        if self.project_id != project.id
            || self.generation_id != artifact.generation_id
            || &self.plan_ref != plan_ref
            || &self.plan_artifact != artifact
            || &self.context_root != context_root
            || self.commitment_sources.as_ref() != endpoint
            || self.source_documents != plan.sources
            || self.responsibility_contract != plan.responsibility_contract
            || self.work_package_ids.iter().ne(coverage
                .work_packages
                .iter()
                .map(|row| &row.work_package_id))
            || self.selected_frontier != plan.selected_frontier
            || self.execution_dependencies.iter().ne(edges.iter())
            || self.source_review_bindings != Self::original_review_bindings(coverage, endpoint)?
        {
            return Err(invalid(
                "retained Plan facts differ from their complete checked original",
            ));
        }
        Ok(())
    }

    fn facts_value(&self) -> Value {
        json!({"domain":"keelume/current/work_package-plan-facts/v4", "facts_version":4,
            "project_id":self.project_id,"generation_id":self.generation_id,
            "plan_ref":self.plan_ref,"plan_artifact":self.plan_artifact,"context_root":self.context_root,
            "commitment_sources":self.commitment_sources.as_ref().map(PlanCommitmentEndpointV3::sources),
            "source_assignments":self.commitment_sources.as_ref().map(PlanCommitmentEndpointV3::assignments),
            "source_documents":self.source_documents,
            "responsibility_contract":self.responsibility_contract,
            "work_package_ids":self.work_package_ids,"selected_frontier":self.selected_frontier,
            "responsibility_classification":if self.commitment_sources.is_some() {"known"} else {"unknown"},
            "source_review_bindings":self.source_review_bindings,
            "execution_dependencies":self.execution_dependencies.iter().map(|(work_package,provider)| json!({"work_package_id":work_package,"provider_work_package_id":provider})).collect::<Vec<_>>()})
    }
    fn seal(mut self) -> Result<Arc<Self>, Error> {
        self.validate()?;
        #[cfg(test)]
        let _work = super::live_policy::WorkPackageRootWorkScope::enter(
            super::live_policy::WorkPackageRootWorkKind::PlanFacts,
        );
        let facts = bytes(&self.facts_value())?;
        self.root = crate::compile::sha256(&facts);
        #[cfg(test)]
        super::live_policy::observe_work_package_hash(1, 1, facts.len());
        let mut entry = b"{\"facts\":".to_vec();
        entry.extend_from_slice(&facts);
        entry.extend_from_slice(b",\"facts_root\":");
        entry.extend_from_slice(&bytes(&json!(self.root))?);
        entry.push(b'}');
        self.canonical_entry = entry.into_boxed_slice();
        self.shared_sources = OnceLock::new();
        self.relation_work_packages = OnceLock::new();
        self.work_package_sources = self
            .work_package_ids
            .iter()
            .map(|_| OnceLock::new())
            .collect();
        Ok(Arc::new(self))
    }
    pub(super) fn root(&self) -> &Sha256Digest {
        &self.root
    }
    pub(super) fn canonical_entry(&self) -> &[u8] {
        &self.canonical_entry
    }
    pub(super) fn entry_value(&self) -> Value {
        json!({"facts":self.facts_value(),"facts_root":self.root})
    }
    pub(super) fn sources(&self) -> Result<&[PlanCommitmentSourceV1], Error> {
        Ok(self.endpoint()?.sources())
    }
    pub(super) fn endpoint(&self) -> Result<&PlanCommitmentEndpointV3, Error> {
        self.commitment_sources.as_ref().ok_or_else(|| {
            invalid("unclassified Plan facts have no known commitment source universe")
        })
    }

    /// Reassemble exactly the admitted responsibility or milestone contents.
    /// IDs select rows; comparisons consume source literals and assignment
    /// values, never a claimed root in place of the original contents.
    pub(super) fn verification_definition_contents(
        &self,
        ids: &[Sha256Digest],
    ) -> Result<BTreeMap<Sha256Digest, Value>, Error> {
        if ids.is_empty() {
            return Ok(BTreeMap::new());
        }
        let endpoint = self.endpoint()?;
        let bindings = self
            .source_review_bindings
            .as_ref()
            .ok_or_else(|| invalid("Plan facts lack verification definition originals"))?;
        let sources = endpoint
            .sources()
            .iter()
            .filter(|source| source.key["kind"] == "responsibility_source")
            .map(|source| Ok((bytes(&source.key["source_ref"])?, source)))
            .collect::<Result<BTreeMap<_, _>, Error>>()?;
        // Match the compiler's responsibility-first resolution. A classified
        // Plan can also have explicitly bound milestone exit definitions.
        let milestone_ids = ids
            .iter()
            .filter(|id| {
                bindings
                    .binary_search_by(|binding| binding.definition_id.cmp(id))
                    .is_err()
            })
            .cloned()
            .collect::<Vec<_>>();
        let mut definitions = endpoint
            .milestone_verification_originals(&milestone_ids)
            .map_err(|error| invalid(error.to_string()))?;
        for id in ids {
            let Ok(index) = bindings.binary_search_by(|binding| binding.definition_id.cmp(id))
            else {
                continue;
            };
            let binding = &bindings[index];
            let assignment_index = endpoint
                .assignments()
                .binary_search_by(|entry| entry.assignment_root.cmp(&binding.assignment_ref))
                .map_err(|_| invalid("retained verification assignment is absent"))?;
            let assignment = &endpoint.assignments()[assignment_index];
            let rows = binding
                .source_refs
                .iter()
                .map(|reference| {
                    let source = sources
                        .get(&bytes(reference)?)
                        .ok_or_else(|| invalid("retained verification source is absent"))?;
                    if source.content["assignment_ref"] != json!(binding.assignment_ref) {
                        return Err(invalid("retained verification source assignment differs"));
                    }
                    Ok(json!({"source_ref":reference,"content":source.content["content"]}))
                })
                .collect::<Result<Vec<_>, Error>>()?;
            let assignment = &assignment.assignment;
            let mut content = json!({"sources":rows,"owner_work_package_id":assignment.owner_work_package_id,
                "required_support":assignment.required_support,"scope":assignment.scope});
            if self.classification_complete() {
                let contract = self.responsibility_contract.as_ref().expect("classified");
                let definition = contract
                    .definitions
                    .iter()
                    .find(|definition| {
                        super::live_policy::digest(
                            &json!({"algorithm":"keelume-plan-responsibility-definition-id-v1",
                        "plan_id":self.plan_ref.plan_id,"id":definition.id}),
                        )
                        .is_ok_and(|root| root == *id)
                    })
                    .ok_or_else(|| invalid("verification definition declaration absent"))?;
                let mut relations = endpoint
                    .sources
                    .iter()
                    .filter(|source| match source.key["kind"].as_str() {
                        Some("guarantee_use") => {
                            source.content["declaration"]["consumer_definition"]
                                == json!(definition.id)
                                || source.content["declaration"]["provider_definition"]
                                    == json!(definition.id)
                        }
                        Some("source_purpose") => {
                            let refs = source.content["declaration"]["source_refs"]
                                .as_array()
                                .expect("validated role");
                            refs.iter().any(|reference| {
                                definition
                                    .source_refs
                                    .iter()
                                    .any(|own| json!(own) == *reference)
                            }) || contract.guarantee_uses.iter().flatten().any(|usage| {
                                usage.consumer_definition == definition.id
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
                    .collect::<Vec<_>>();
                relations
                    .sort_by_cached_key(|source| bytes(&source.key).expect("validated source key"));
                content["relations"] = json!(
                    relations
                        .iter()
                        .map(|source| json!({"key":source.key,"content":source.content}))
                        .collect::<Vec<_>>()
                );
            }
            definitions.insert(
                id.clone(),
                json!({"kind":"responsibility","content":content}),
            );
        }
        Ok(definitions)
    }

    /// Explicit old logical view for the existing small oracle/legacy output.
    /// Current roots, persistence, comparisons and bundle tables never call it.
    pub(super) fn legacy_source_content(&self, source: &PlanCommitmentSourceV1) -> Value {
        if source.key["kind"] == "responsibility_source" {
            let assignment = self
                .endpoint()
                .expect("known Plan facts")
                .assignment(source)
                .expect("sealed source assignment");
            json!({"content":source.content["content"],"owner_work_package_id":assignment.owner_work_package_id,
                "required_support":assignment.required_support,"scope":assignment.scope})
        } else {
            source.content.clone()
        }
    }
    pub(super) fn legacy_source(&self, source: &PlanCommitmentSourceV1) -> Value {
        json!({"id":source.id,"key":source.key,"content":self.legacy_source_content(source),"root":source.root})
    }
    pub(super) fn from_value(
        value: &Value,
        project: &ProjectId,
        generation: &GenerationId,
    ) -> Result<Arc<Self>, Error> {
        let entry = object(value, &["facts", "facts_root"])?;
        let row = object(
            &entry["facts"],
            &[
                "domain",
                "facts_version",
                "project_id",
                "generation_id",
                "plan_ref",
                "plan_artifact",
                "context_root",
                "commitment_sources",
                "source_assignments",
                "source_documents",
                "responsibility_contract",
                "work_package_ids",
                "selected_frontier",
                "responsibility_classification",
                "execution_dependencies",
                "source_review_bindings",
            ],
        )?;
        if string(&row["domain"])? != "keelume/current/work_package-plan-facts/v4"
            || number(&row["facts_version"])? != 4
            || string(&row["project_id"])? != project.as_str()
            || string(&row["generation_id"])? != generation.as_str()
        {
            return Err(invalid(
                "WorkPackage Plan facts version or identity differs",
            ));
        }
        let commitment_sources = match string(&row["responsibility_classification"])? {
            "unknown"
                if row["commitment_sources"].is_null()
                    && row["source_assignments"].is_null()
                    && row["source_review_bindings"].is_null() =>
            {
                None
            }
            "known" => {
                let sources = array(&row["commitment_sources"])?
                    .iter()
                    .map(|value| {
                        let source = object(value, &["id", "key", "content", "root"])?;
                        Ok(PlanCommitmentSourceV1 {
                            id: digest(&source["id"])?,
                            key: source["key"].clone(),
                            content: source["content"].clone(),
                            root: digest(&source["root"])?,
                        })
                    })
                    .collect::<Result<Vec<_>, Error>>()?;
                let assignments = array(&row["source_assignments"])?
                    .iter()
                    .map(assignment)
                    .collect::<Result<Vec<_>, Error>>()?;
                Some(
                    PlanCommitmentEndpointV3::from_parts(sources, assignments)
                        .map_err(|error| invalid(error.to_string()))?,
                )
            }
            _ => {
                return Err(invalid(
                    "WorkPackage Plan facts classification differs from its source universe",
                ));
            }
        };
        let facts = Self {
            project_id: project.clone(),
            generation_id: generation.clone(),
            plan_ref: PlanRef::from_json_v1(&bytes(&row["plan_ref"])?)
                .map_err(|error| invalid(error.to_string()))?,
            plan_artifact: ArtifactRef::from_json(&bytes(&row["plan_artifact"])?)
                .map_err(|error| invalid(error.to_string()))?,
            context_root: digest(&row["context_root"])?,
            commitment_sources,
            responsibility_contract: if row["responsibility_contract"].is_null() {
                None
            } else {
                Some(
                    keelume_model::PlanResponsibilityContractV1::from_json_v1(&bytes(
                        &row["responsibility_contract"],
                    )?)
                    .map_err(|error| invalid(error.to_string()))?,
                )
            },
            source_documents: array(&row["source_documents"])?
                .iter()
                .map(source_document)
                .collect::<Result<Vec<_>, _>>()?,
            work_package_ids: work_packages(&row["work_package_ids"])?,
            selected_frontier: work_packages(&row["selected_frontier"])?,
            execution_dependencies: array(&row["execution_dependencies"])?
                .iter()
                .map(|value| {
                    let edge = object(value, &["work_package_id", "provider_work_package_id"])?;
                    Ok((
                        work_package(&edge["work_package_id"])?,
                        work_package(&edge["provider_work_package_id"])?,
                    ))
                })
                .collect::<Result<Vec<_>, Error>>()?,
            source_review_bindings: if row["source_review_bindings"].is_null() {
                None
            } else {
                Some(
                    array(&row["source_review_bindings"])?
                        .iter()
                        .map(|value| {
                            let row =
                                object(value, &["definition_id", "assignment_ref", "source_refs"])?;
                            Ok(SourceReviewBindingV2 {
                                definition_id: digest(&row["definition_id"])?,
                                assignment_ref: digest(&row["assignment_ref"])?,
                                source_refs: array(&row["source_refs"])?.to_vec(),
                            })
                        })
                        .collect::<Result<Vec<_>, Error>>()?,
                )
            },
            root: digest(&entry["facts_root"])?,
            canonical_entry: Box::default(),
            shared_sources: OnceLock::new(),
            relation_work_packages: OnceLock::new(),
            work_package_sources: Vec::new(),
        }
        .seal()?;
        if facts.entry_value() != *value {
            return Err(invalid(
                "WorkPackage Plan facts root or lossless typed representation differs",
            ));
        }
        Ok(facts)
    }

    fn validate(&self) -> Result<(), Error> {
        let members = self
            .work_package_ids
            .iter()
            .cloned()
            .collect::<BTreeSet<_>>();
        let frontier = self
            .selected_frontier
            .iter()
            .cloned()
            .collect::<BTreeSet<_>>();
        if self.plan_artifact.protocol != keelume_model::NG_PROTOCOL
            || self.plan_artifact.generation_id != self.generation_id
            || self.plan_artifact.path
                != format!(
                    ".keelume/plans/{}/revisions/{}.md",
                    self.plan_ref.plan_id.as_str(),
                    self.plan_ref.revision.get()
                )
            || !ordered(&self.work_package_ids)
            || !ordered(&self.execution_dependencies)
            || frontier.len() != self.selected_frontier.len()
            || !frontier.is_subset(&members)
            || self
                .execution_dependencies
                .iter()
                .any(|(work_package, provider)| {
                    work_package == provider
                        || !members.contains(work_package)
                        || !members.contains(provider)
                })
        {
            return Err(invalid(
                "WorkPackage Plan facts provenance, membership or provider edges differ",
            ));
        }
        let Some(endpoint) = &self.commitment_sources else {
            if self.source_review_bindings.is_some() {
                return Err(invalid(
                    "unknown Plan facts cannot claim source review bindings",
                ));
            }
            return Ok(());
        };
        // Endpoint construction owns source/assignment root, order and closure
        // checks. WorkPackage additionally qualifies the assignment semantics below.
        let sources = endpoint.sources();
        let mut work_package_members = BTreeSet::new();
        let mut edges = BTreeSet::new();
        let mut has_documents = false;
        let mut has_frontier = false;
        for entry in endpoint.assignments.iter() {
            #[cfg(test)]
            super::live_policy::observe_work_package_responsibility_event(
                super::live_policy::WorkPackageResponsibilityWorkEvent::AssignmentValidated,
            );
            let assignment = &entry.assignment;
            let owner = &assignment.owner_work_package_id;
            let scope = &assignment.scope;
            let mut expected = BTreeSet::from([owner.clone()]);
            match &assignment.required_support {
                keelume_model::PlanResponsibilitySupportV1::AllWorkPackages => {
                    expected.extend(members.iter().cloned())
                }
                keelume_model::PlanResponsibilitySupportV1::WorkPackages { work_package_ids } => {
                    if !ordered(work_package_ids) {
                        return Err(invalid("compiled Plan support is duplicated or unordered"));
                    }
                    expected.extend(work_package_ids.iter().cloned());
                }
            }
            if !ordered(scope) || scope.iter().ne(expected.iter()) || !expected.is_subset(&members)
            {
                return Err(invalid(
                    "Plan responsibility scope differs from its complete support",
                ));
            }
        }
        for source in sources {
            match source.key.get("kind").and_then(Value::as_str) {
                Some("responsibility_source") => {
                    object(&source.key, &["kind", "source_ref"])?;
                    object(&source.content, &["content", "assignment_ref"])?;
                    if endpoint.assignment_index(source).is_none() {
                        return Err(invalid("responsibility source assignment is unresolved"));
                    }
                    let reference = &source.key["source_ref"];
                    if reference.get("kind").and_then(Value::as_str) == Some("dependency") {
                        edges.insert((
                            work_package(&reference["downstream_work_package_id"])?,
                            work_package(&reference["upstream_work_package_id"])?,
                        ));
                    }
                }
                Some("work_package_membership") => {
                    object(&source.key, &["kind", "work_package_id"])?;
                    object(&source.content, &["milestone_id", "basis"])?;
                    if !work_package_members.insert(work_package(&source.key["work_package_id"])?) {
                        return Err(invalid("duplicate Plan work_package membership"));
                    }
                }
                Some("milestone_membership") => {
                    object(&source.key, &["kind", "milestone_id"])?;
                    object(
                        &source.content,
                        &[
                            "work_package_ids",
                            "covered_requirement_ids",
                            "integration_work_package_ids",
                        ],
                    )?;
                    for field in ["work_package_ids", "integration_work_package_ids"] {
                        let ids = work_packages(&source.content[field])?;
                        if ids.iter().collect::<BTreeSet<_>>().len() != ids.len()
                            || ids.iter().any(|id| !members.contains(id))
                        {
                            return Err(invalid(
                                "Plan milestone membership is outside the complete WorkPackage universe",
                            ));
                        }
                    }
                }
                Some("selected_frontier") => {
                    object(&source.key, &["kind"])?;
                    object(&source.content, &["work_package_ids"])?;
                    if has_frontier
                        || source.content["work_package_ids"] != json!(self.selected_frontier)
                    {
                        return Err(invalid("Plan frontier source differs"));
                    }
                    has_frontier = true;
                }
                Some("source_documents") => {
                    object(&source.key, &["kind"])?;
                    object(&source.content, &["sources"])?;
                    if has_documents || source.content["sources"] != json!(self.source_documents) {
                        return Err(invalid("Plan source document originals differ"));
                    }
                    has_documents = true;
                }
                Some("guarantee_use" | "source_purpose") => {} // Complete declarations and finite originals checked below.
                _ => return Err(invalid("unknown Plan commitment source kind")),
            }
        }
        if work_package_members != members
            || edges.into_iter().collect::<Vec<_>>() != self.execution_dependencies
            || !has_documents
            || !has_frontier
        {
            return Err(invalid(
                "Plan facts do not contain their complete membership, documents, frontier or provider edges",
            ));
        }
        let bindings = self
            .source_review_bindings
            .as_ref()
            .ok_or_else(|| invalid("known Plan facts lack source review bindings"))?;
        if !bindings
            .windows(2)
            .all(|pair| pair[0].definition_id < pair[1].definition_id)
        {
            return Err(invalid(
                "Plan source review definitions are duplicated or unordered",
            ));
        }
        let required = sources
            .iter()
            .filter(|source| source.key["kind"] == "responsibility_source")
            .map(|source| {
                Ok((
                    bytes(&source.key["source_ref"])?,
                    &source.content["assignment_ref"],
                ))
            })
            .collect::<Result<BTreeMap<_, _>, Error>>()?;
        let mut assigned = BTreeSet::new();
        for binding in bindings {
            if endpoint
                .assignments
                .binary_search_by(|entry| entry.assignment_root.cmp(&binding.assignment_ref))
                .is_err()
                || binding.source_refs.is_empty()
            {
                return Err(invalid(
                    "Plan source review assignment or source set is invalid",
                ));
            }
            let mut previous = None;
            for reference in &binding.source_refs {
                let key = bytes(reference)?;
                if previous.as_ref().is_some_and(|old| old >= &key)
                    || !assigned.insert(key.clone())
                    || required.get(&key).is_none_or(|reference| {
                        reference.as_str() != Some(binding.assignment_ref.as_str())
                    })
                {
                    return Err(invalid(
                        "Plan source review bindings differ from complete source assignments",
                    ));
                }
                previous = Some(key);
            }
        }
        if assigned.iter().ne(required.keys()) {
            return Err(invalid("Plan source review bindings omit required sources"));
        }
        self.validate_relations()?;
        Ok(())
    }

    pub(super) fn classification_complete(&self) -> bool {
        self.responsibility_contract
            .as_ref()
            .is_some_and(|contract| {
                contract.version == 2
                    && contract.guarantee_uses.is_some()
                    && contract.source_document_roles.is_some()
            })
    }

    fn validate_relations(&self) -> Result<(), Error> {
        let Some(contract) = &self.responsibility_contract else {
            if self.sources()?.iter().any(|source| {
                matches!(
                    source.key["kind"].as_str(),
                    Some("guarantee_use" | "source_purpose")
                )
            }) {
                return Err(invalid(
                    "unclassified facts cannot contain classified relation sources",
                ));
            }
            return Ok(());
        };
        let endpoint = self.endpoint()?;
        let bindings = self
            .source_review_bindings
            .as_ref()
            .expect("validated classified bindings");
        let mut definitions = BTreeMap::new();
        for definition in &contract.definitions {
            let id = crate::compile::sha256(&bytes(
                &json!({"algorithm":"keelume-plan-responsibility-definition-id-v1",
                "plan_id":self.plan_ref.plan_id,"id":definition.id}),
            )?);
            let binding = bindings
                .iter()
                .find(|row| row.definition_id == id)
                .ok_or_else(|| invalid("retained definition label differs from its binding"))?;
            let assignment = endpoint
                .assignments
                .iter()
                .find(|entry| entry.assignment_root == binding.assignment_ref)
                .ok_or_else(|| invalid("retained definition assignment absent"))?;
            let refs = definition
                .source_refs
                .iter()
                .map(|reference| bytes(&json!(reference)))
                .collect::<Result<BTreeSet<_>, _>>()?;
            let bound = binding
                .source_refs
                .iter()
                .map(bytes)
                .collect::<Result<BTreeSet<_>, _>>()?;
            let mut support = definition.required_support.clone();
            if let keelume_model::PlanResponsibilitySupportV1::WorkPackages { work_package_ids } =
                &mut support
            {
                work_package_ids.sort();
            }
            if refs.len() != definition.source_refs.len()
                || refs != bound
                || definition.owner_work_package_id != assignment.assignment.owner_work_package_id
                || support != assignment.assignment.required_support
                || definitions
                    .insert(definition.id.clone(), (definition, &assignment.assignment))
                    .is_some()
            {
                return Err(invalid(
                    "retained definition declaration and source binding differ",
                ));
            }
        }
        if definitions.len() != bindings.len() {
            return Err(invalid("retained definitions are not closed"));
        }
        let sources = endpoint
            .sources
            .iter()
            .filter(|source| source.key["kind"] == "responsibility_source")
            .map(|source| Ok((bytes(&source.key["source_ref"])?, source)))
            .collect::<Result<BTreeMap<_, _>, Error>>()?;
        let mut expected = BTreeMap::new();
        if let Some(uses) = &contract.guarantee_uses {
            let mut previous_use = None;
            for usage in uses {
                let ordered = bytes(&json!(usage))?;
                if previous_use
                    .as_ref()
                    .is_some_and(|previous| previous >= &ordered)
                {
                    return Err(invalid("use originals are unordered or duplicated"));
                }
                previous_use = Some(ordered);
                let (consumer, scope) = definitions
                    .get(&usage.consumer_definition)
                    .ok_or_else(|| invalid("unresolved use consumer"))?;
                let (provider, _) = definitions
                    .get(&usage.provider_definition)
                    .ok_or_else(|| invalid("unresolved use provider"))?;
                if !scope.scope.contains(&usage.consumer_work_package_id)
                    || provider.owner_work_package_id != usage.provider_work_package_id
                    || usage.source_refs.is_empty()
                {
                    return Err(invalid("use consumer scope or provider binding differs"));
                }
                let _ = consumer;
                let mut seen = BTreeSet::new();
                let mut previous_ref = None;
                let originals = usage
                    .source_refs
                    .iter()
                    .map(|reference| {
                        let key = bytes(&json!(reference))?;
                        if previous_ref
                            .as_ref()
                            .is_some_and(|previous| previous >= &key)
                            || !provider.source_refs.contains(reference)
                            || !seen.insert(key.clone())
                        {
                            return Err(invalid("use subset is outside provider or duplicated"));
                        }
                        previous_ref = Some(key.clone());
                        let source = sources
                            .get(&key)
                            .ok_or_else(|| invalid("use original is absent"))?;
                        Ok(json!({"source_ref":reference,"content":source.content["content"]}))
                    })
                    .collect::<Result<Vec<_>, Error>>()?;
                let key = json!({"kind":"guarantee_use","consumer_work_package_id":usage.consumer_work_package_id,
                    "consumer_definition":usage.consumer_definition,"provider_work_package_id":usage.provider_work_package_id,
                    "provider_definition":usage.provider_definition,"source_refs":usage.source_refs});
                if expected
                    .insert(
                        bytes(&key)?,
                        json!({"declaration":usage,"sources":originals}),
                    )
                    .is_some()
                {
                    return Err(invalid("duplicate use"));
                }
            }
        }
        let mut documents = BTreeSet::new();
        if let Some(roles) = &contract.source_document_roles {
            let mut previous_role = None;
            for role in roles {
                let ordered = bytes(&json!(role.source))?;
                if previous_role
                    .as_ref()
                    .is_some_and(|previous| previous >= &ordered)
                {
                    return Err(invalid("purpose originals are unordered or duplicated"));
                }
                previous_role = Some(ordered);
                if !self.source_documents.contains(&role.source)
                    || !documents.insert(bytes(&json!(role.source))?)
                    || ((role.purpose == keelume_model::PlanSourcePurposeV2::Normative)
                        == role.source_refs.is_empty())
                {
                    return Err(invalid("source purpose or original differs"));
                }
                let mut seen = BTreeSet::new();
                let mut previous_ref = None;
                let originals = role
                    .source_refs
                    .iter()
                    .map(|reference| {
                        let key = bytes(&json!(reference))?;
                        if previous_ref
                            .as_ref()
                            .is_some_and(|previous| previous >= &key)
                            || !seen.insert(key.clone())
                        {
                            return Err(invalid("unordered or duplicate normative reference"));
                        }
                        previous_ref = Some(key.clone());
                        let source = sources
                            .get(&key)
                            .ok_or_else(|| invalid("normative original is absent"))?;
                        Ok(json!({"source_ref":reference,"content":source.content["content"]}))
                    })
                    .collect::<Result<Vec<_>, Error>>()?;
                let key = json!({"kind":"source_purpose","source":role.source});
                expected.insert(
                    bytes(&key)?,
                    json!({"declaration":role,"sources":originals}),
                );
            }
        }
        let actual = endpoint
            .sources
            .iter()
            .filter(|source| {
                matches!(
                    source.key["kind"].as_str(),
                    Some("guarantee_use" | "source_purpose")
                )
            })
            .map(|source| Ok((bytes(&source.key)?, source.content.clone())))
            .collect::<Result<BTreeMap<_, _>, Error>>()?;
        if actual != expected {
            return Err(invalid(
                "finite relation sources do not close over the exact original declarations",
            ));
        }
        Ok(())
    }

    fn shared_sources(&self) -> Result<Arc<SharedPlanSources>, Error> {
        self.shared_sources
            .get_or_init(|| {
                #[cfg(test)]
                let _work = super::live_policy::WorkPackageRootWorkScope::enter(
                    super::live_policy::WorkPackageRootWorkKind::PlanSharedSources,
                );
                let bindings = self
                    .source_review_bindings
                    .as_ref()
                    .ok_or_else(|| invalid("unknown Plan facts have no derived source universe"))?;
                let mut definition_by_source = BTreeMap::new();
                for (index, binding) in bindings.iter().enumerate() {
                    for reference in &binding.source_refs {
                        definition_by_source.insert(bytes(reference)?, index);
                    }
                }
                let definition_by_label = self
                    .responsibility_contract
                    .iter()
                    .flat_map(|contract| &contract.definitions)
                    .map(|definition| {
                        let id = crate::compile::sha256(&bytes(
                            &json!({"algorithm":"keelume-plan-responsibility-definition-id-v1",
                            "plan_id":self.plan_ref.plan_id,"id":definition.id}),
                        )?);
                        let index = bindings
                            .binary_search_by(|binding| binding.definition_id.cmp(&id))
                            .map_err(|_| invalid("use consumer binding absent"))?;
                        Ok((definition.id.as_str().to_owned(), index))
                    })
                    .collect::<Result<BTreeMap<_, _>, Error>>()?;
                let mut uses_by_reference: BTreeMap<Vec<u8>, BTreeSet<(Option<WorkPackageId>, usize)>> =
                    BTreeMap::new();
                for usage in self
                    .responsibility_contract
                    .iter()
                    .flat_map(|contract| contract.guarantee_uses.iter().flatten())
                {
                    let index = *definition_by_label
                        .get(usage.consumer_definition.as_str())
                        .ok_or_else(|| invalid("use consumer binding absent"))?;
                    for reference in &usage.source_refs {
                        uses_by_reference
                            .entry(bytes(&json!(reference))?)
                            .or_default()
                            .insert((Some(usage.consumer_work_package_id.clone()), index));
                    }
                }
                let sources = self.sources()?;
                let mut rows = sources
                    .iter()
                    .enumerate()
                    .map(|(source_index, source)| {
                        let key = json!({"kind":"plan","source_key":source.key});
                        let id_preimage = bytes(&json!({
                            "algorithm":"keelume.work_package.commitment-source-id.v1", "key":key,
                        }))?;
                        let id = crate::compile::sha256(&id_preimage);
                        #[cfg(test)]
                        super::live_policy::observe_work_package_hash(1, 1, id_preimage.len());
                        drop(id_preimage);
                        Ok(SharedPlanSource {
                            id,
                            key,
                            source_index,
                            assignment_index: self.endpoint()?.assignment_index(source),
                            definition_targets: match source.key["kind"].as_str() {
                                Some("responsibility_source") => {
                                    let reference = &source.key["source_ref"];
                                    let key = bytes(reference)?;
                                    let mut targets = vec![(
                                        None,
                                        *definition_by_source.get(&key).ok_or_else(|| {
                                            invalid("Plan source review binding is unresolved")
                                        })?,
                                    )];
                                    // An endpoint's exact use augments, never replaces, the
                                    // dependency's own definition. Another source from the
                                    // same provider is not this edge's guarantee.
                                    if reference["kind"] == "dependency" {
                                        if let Some(uses) = uses_by_reference.get(&key) {
                                            targets.extend(
                                                uses.iter()
                                                    .filter(|(consumer, _)| {
                                                        consumer.as_ref().is_some_and(|consumer| {
                                                            reference["upstream_work_package_id"]
                                                                == json!(consumer)
                                                                || reference["downstream_work_package_id"]
                                                                    == json!(consumer)
                                                        })
                                                    })
                                                    .cloned(),
                                            );
                                        }
                                    }
                                    Some(targets)
                                }
                                Some("guarantee_use") => Some(vec![(
                                    Some(work_package(&source.key["consumer_work_package_id"])?),
                                    *definition_by_label
                                        .get(
                                            source.key["consumer_definition"].as_str().ok_or_else(
                                                || invalid("use consumer label absent"),
                                            )?,
                                        )
                                        .ok_or_else(|| invalid("use consumer binding absent"))?,
                                )]),
                                Some("source_purpose") => {
                                    let mut targets = BTreeSet::new();
                                    if source.content["declaration"]["purpose"] == "normative" {
                                        for reference in
                                            array(&source.content["declaration"]["source_refs"])?
                                        {
                                            let key = bytes(reference)?;
                                            targets.insert((
                                                None,
                                                *definition_by_source.get(&key).ok_or_else(
                                                    || invalid("normative original binding absent"),
                                                )?,
                                            ));
                                            if let Some(uses) = uses_by_reference.get(&key) {
                                                targets.extend(uses.iter().cloned());
                                            }
                                        }
                                    }
                                    Some(targets.into_iter().collect())
                                }
                                _ => None,
                            },
                        })
                    })
                    .collect::<Result<Vec<_>, Error>>()?;
                rows.sort_by(|left, right| left.id.cmp(&right.id));
                if !rows.windows(2).all(|pair| pair[0].id < pair[1].id) {
                    return Err(invalid("duplicate derived Plan commitment source"));
                }
                let shared = rows
                    .iter()
                    .map(|row| {
                        let source = &sources[row.source_index];
                        json!({"id":row.id,"key":row.key,
                    "content":{"source_id":source.id,"source_root":source.root}})
                    })
                    .collect::<Vec<_>>();
                let preimage = bytes(&json!({
                    "domain":"keelume/current/work_package-plan-source-shared/v3",
                    "facts_ref":self.root, "rules_version":3, "rows":shared,
                }))?;
                let root = crate::compile::sha256(&preimage);
                #[cfg(test)]
                super::live_policy::observe_work_package_hash(1, 1, preimage.len());
                drop(preimage);
                Ok(Arc::new(SharedPlanSources { root, rows }))
            })
            .clone()
    }

    /// Acquisition-local exact-reference join. Assignment memberships are
    /// borrowed only for normative refs that actually need them, not expanded
    /// once per source or scanned once per consumer.
    pub(super) fn relation_work_packages(
        &self,
        source: &PlanCommitmentSourceV1,
    ) -> &[WorkPackageId] {
        let scopes = self.relation_work_packages.get_or_init(|| {
            let endpoint = self
                .commitment_sources
                .as_ref()
                .expect("sealed source universe");
            let bindings = self
                .source_review_bindings
                .as_ref()
                .expect("sealed source bindings");
            let shared = self.shared_sources().expect("sealed relation sources");
            let mut result = BTreeMap::new();
            for row in &shared.rows {
                let source = &endpoint.sources[row.source_index];
                if !matches!(
                    source.key["kind"].as_str(),
                    Some("guarantee_use" | "source_purpose")
                ) {
                    continue;
                }
                let mut work_packages = BTreeSet::new();
                for (consumer, index) in row.definition_targets.as_ref().expect("relation targets")
                {
                    match consumer {
                        Some(consumer) => {
                            work_packages.insert(consumer.clone());
                        }
                        None => {
                            let assignment = endpoint
                                .assignments
                                .binary_search_by(|entry| {
                                    entry.assignment_root.cmp(&bindings[*index].assignment_ref)
                                })
                                .expect("sealed definition assignment");
                            work_packages.extend(
                                endpoint.assignments[assignment]
                                    .assignment
                                    .scope
                                    .iter()
                                    .cloned(),
                            );
                        }
                    }
                }
                result.insert(source.id.clone(), work_packages.into_iter().collect());
            }
            result
        });
        scopes.get(&source.id).map(Vec::as_slice).unwrap_or(&[])
    }

    /// The same finite view feeds required_sources and local qualification.
    pub(super) fn source_relevant(
        &self,
        source: &PlanCommitmentSourceV1,
        work_package: &WorkPackageId,
        own: bool,
    ) -> bool {
        match source.key["kind"].as_str() {
            Some("guarantee_use" | "source_purpose") => self
                .relation_work_packages(source)
                .binary_search(work_package)
                .is_ok(),
            Some("source_documents") if self.classification_complete() => false,
            _ => super::context::work_package_plan_source_relevant(source, work_package, own),
        }
    }

    fn derive_sources(
        &self,
        work_package: &WorkPackageId,
    ) -> Result<Arc<DerivedPlanSources>, Error> {
        let index = self
            .work_package_ids
            .binary_search(work_package)
            .map_err(|_| {
                Error::live(
                    Code::BehaviorContractIncomplete,
                    "WorkPackage is absent from the approved Plan",
                )
            })?;
        self.work_package_sources[index].get_or_init(|| {
            let shared = self.shared_sources()?;
            #[cfg(test)]
            let _work = super::live_policy::WorkPackageRootWorkScope::enter(super::live_policy::WorkPackageRootWorkKind::PlanWorkPackageSources);
            let sources = self.sources()?;
            let endpoint = self.endpoint()?;
            let assignment_in_scope = endpoint.assignments.iter()
                .map(|entry| {
                    #[cfg(test)]
                    super::live_policy::observe_work_package_responsibility_event(
                        super::live_policy::WorkPackageResponsibilityWorkEvent::AssignmentMembership,
                    );
                    entry.assignment.scope.binary_search(work_package).is_ok()
                })
                .collect::<Vec<_>>();
            let bindings = self.source_review_bindings.as_ref().expect("known sealed facts");
            let scoped_keys = bindings.iter().map(|binding| {
                let index = endpoint.assignments.binary_search_by(|entry| entry.assignment_root.cmp(&binding.assignment_ref))
                    .expect("sealed binding assignment");
                assignment_in_scope[index].then(|| json!({
                    "kind":"formal","key":{"kind":"review_milestone_binding",
                    "definition_id":binding.definition_id},
                }))
            }).collect::<Vec<_>>();
            let all_indexes = scoped_keys.iter().enumerate().filter_map(|(index,key)| key.is_some().then_some(index)).collect::<Vec<_>>();
            let mut witness_definitions = BTreeMap::new();
            let rows = shared.rows.iter().map(|row| {
                let source = &sources[row.source_index];
                let relevant = self.source_relevant(source, work_package,
                    row.assignment_index.is_some_and(|index| assignment_in_scope[index]));
                let indexes = match &row.definition_targets {
                    Some(targets) => targets.iter().filter_map(|(consumer,index)|
                        (consumer.as_ref().is_none_or(|consumer| consumer == work_package) && scoped_keys[*index].is_some()).then_some(*index))
                        .collect::<BTreeSet<_>>(),
                    None => all_indexes.iter().copied().collect(),
                };
                witness_definitions.insert(source.id.clone(), indexes.iter().map(|index| bindings[*index].definition_id.clone()).collect());
                let mut review_keys = indexes.iter().filter_map(|index| scoped_keys[*index].clone()).collect::<Vec<_>>();
                if relevant && review_keys.is_empty() {
                    review_keys.push(json!({"kind":"formal","key":{"kind":"review_outcome"}}));
                }
                PlanSourceDecision { id:row.id.clone(), relevant, review_keys }
            }).collect::<Vec<_>>();
            let work_package_preimage = bytes(&json!({
                "domain":"keelume/current/work_package-plan-source-decisions/v3",
                "facts_ref":self.root,"work_package_id":work_package,"rules_version":3,"rows":rows,
            }))?;
            let work_package_root = crate::compile::sha256(&work_package_preimage);
            #[cfg(test)]
            super::live_policy::observe_work_package_hash(1, 1, work_package_preimage.len());
            drop(work_package_preimage);
            let preimage = bytes(&json!({
                "domain":"keelume/current/work_package-plan-sources/v3", "facts_ref":self.root,
                "work_package_id":work_package,"rules_version":3,"shared_root":shared.root,"work_package_root":work_package_root,
            }))?;
            let root = crate::compile::sha256(&preimage);
            #[cfg(test)]
            super::live_policy::observe_work_package_hash(1, 1, preimage.len());
            drop(preimage);
            let required_indices = sources.iter().enumerate().filter_map(|(index, source)| {
                (endpoint.assignment_index(source).is_some_and(|assignment| assignment_in_scope[assignment])
                    || (source.key["source_ref"]["kind"] == "dependency" && source.key["source_ref"]["downstream_work_package_id"] == json!(work_package))
                    || (matches!(source.key["kind"].as_str(), Some("guarantee_use" | "source_purpose"))
                        && self.source_relevant(source, work_package, false)))
                    .then_some(index)
            }).collect();
            Ok(Arc::new(DerivedPlanSources { work_package_id:work_package.clone(), root, rows, required_indices, witness_definitions }))
        }).clone()
    }
}

#[derive(Clone, Debug, Default)]
pub(super) struct WorkPackagePlanFactsTableV4 {
    entries: BTreeMap<Sha256Digest, Arc<WorkPackagePlanFactsV2>>,
}

/// The exact ordered behavior-source subset. Complete originals live only in
/// its Plan facts; only a named legacy view expands that subset.
#[derive(Clone, Debug)]
pub(super) struct WorkPackagePlanSourcesV4 {
    facts: Arc<WorkPackagePlanFactsV2>,
    derived: Arc<DerivedPlanSources>,
}
impl WorkPackagePlanSourcesV4 {
    pub(super) fn legacy_expanded(&self) -> Value {
        json!(
            self.iter()
                .map(|source| self.facts.legacy_source(source))
                .collect::<Vec<_>>()
        )
    }
    pub(super) fn new(
        facts: Arc<WorkPackagePlanFactsV2>,
        work_package: &WorkPackageId,
    ) -> Result<Self, Error> {
        let derived = facts.derive_sources(work_package)?;
        Ok(Self { facts, derived })
    }
    pub(super) fn plan(&self) -> &Arc<WorkPackagePlanFactsV2> {
        &self.facts
    }
    pub(super) fn iter(&self) -> impl Iterator<Item = &PlanCommitmentSourceV1> + Clone {
        let sources = self.facts.sources().expect("known behavior Plan facts");
        self.derived
            .required_indices
            .iter()
            .map(move |index| &sources[*index])
    }
    /// The exact same scoped targets produce review_keys and admission witnesses.
    /// These IDs are acquisition-local joins to existing definitions, not new
    /// obligations or a provider's complete delivery scope.
    pub(super) fn source_definition_ids(&self, source: &Sha256Digest) -> &[Sha256Digest] {
        self.derived
            .witness_definitions
            .get(source)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }
    pub(super) fn source_descriptor(&self) -> Value {
        json!({"facts_ref":self.facts.root(),"work_package_id":self.derived.work_package_id,
            "rules_version":3,"derived_root":self.derived.root})
    }
    pub(super) fn commitment_sources(
        &self,
    ) -> Result<Vec<super::live::WorkPackageCommitmentSourceV1>, Error> {
        let shared = self.facts.shared_sources()?;
        let sources = self.facts.sources()?;
        Ok(shared
            .rows
            .iter()
            .zip(&self.derived.rows)
            .map(|(row, decision)| {
                debug_assert_eq!(row.id, decision.id);
                super::live::WorkPackageCommitmentSourceV1 {
                    id: row.id.clone(),
                    key: row.key.clone(),
                    content: super::live_basis::WorkPackageBehaviorBasisV1::PlanSource {
                        facts: Arc::clone(&self.facts),
                        source_id: sources[row.source_index].id.clone(),
                    },
                    relevant: decision.relevant,
                    review_keys: decision.review_keys.clone(),
                }
            })
            .collect())
    }
    pub(super) fn current_value(&self) -> Value {
        json!({"facts_ref":self.facts.root(),"source_ids":self.iter().map(|source| &source.id).collect::<Vec<_>>()})
    }
    pub(super) fn from_value(
        value: &Value,
        table: &WorkPackagePlanFactsTableV4,
        work_package: &WorkPackageId,
    ) -> Result<Self, Error> {
        let row = object(value, &["facts_ref", "source_ids"])?;
        let result = Self::new(table.resolve(&digest(&row["facts_ref"])?)?, work_package)?;
        if result.current_value() != *value {
            return Err(invalid(
                "behavior Plan selectors differ from the complete ordered required-source subset",
            ));
        }
        Ok(result)
    }
}
impl WorkPackagePlanFactsTableV4 {
    pub(super) fn from_context(
        &self,
        context: &WorkPackageSpecPlanContextV1,
    ) -> Result<Arc<WorkPackagePlanFactsV2>, Error> {
        if let Some(facts) = context.facts.get() {
            return self.share(facts.clone()?);
        }
        let context_root = super::live_applicability::context_root(context)?;
        let facts = if let Some(checked) = &context.computation {
            let endpoint = if context.coverage.responsibility_definitions.is_some() {
                Some(
                    checked
                        .endpoint()
                        .map_err(|error| invalid(error.to_string()))?,
                )
            } else {
                None
            };
            self.from_original(
                &context.project,
                &context.plan,
                context.plan_ref(),
                context.provenance.artifact_ref(),
                &context.coverage,
                context_root,
                endpoint,
            )?
        } else {
            let endpoint = if context.coverage.responsibility_definitions.is_some() {
                Some(
                    crate::CoverageCompiler::commitment_sources(crate::CoverageInputV1 {
                        project: context.project.clone(),
                        candidate: context.plan.clone(),
                    })
                    .map_err(|error| invalid(error.to_string()))?,
                )
            } else {
                None
            };
            self.from_original(
                &context.project,
                &context.plan,
                context.plan_ref(),
                context.provenance.artifact_ref(),
                &context.coverage,
                context_root,
                endpoint.as_ref(),
            )?
        };
        let _ = context.facts.set(Ok(Arc::clone(&facts)));
        Ok(facts)
    }

    pub(super) fn from_checked(
        &self,
        checked: &crate::planning::coverage::CheckedPlanComputationV1,
        context_root: Sha256Digest,
    ) -> Result<Arc<WorkPackagePlanFactsV2>, Error> {
        let plan = checked.candidate();
        let reference = PlanRef {
            plan_id: plan.id.clone(),
            revision: plan.revision,
        };
        let endpoint = if checked.coverage().responsibility_definitions.is_some() {
            Some(
                checked
                    .endpoint()
                    .map_err(|error| invalid(error.to_string()))?,
            )
        } else {
            None
        };
        self.from_original(
            checked.project(),
            plan,
            &reference,
            &checked.original().reference,
            checked.coverage(),
            context_root,
            endpoint,
        )
    }

    fn from_original(
        &self,
        project: &keelume_model::Project,
        plan: &keelume_model::PlanRevision,
        plan_ref: &PlanRef,
        artifact: &ArtifactRef,
        coverage: &crate::CoverageProofV1,
        context_root: Sha256Digest,
        endpoint: Option<&PlanCommitmentEndpointV3>,
    ) -> Result<Arc<WorkPackagePlanFactsV2>, Error> {
        let mut reusable = None;
        for known in self
            .entries
            .values()
            .filter(|known| &known.plan_ref == plan_ref && &known.plan_artifact == artifact)
        {
            known.validate_original(
                project,
                plan,
                plan_ref,
                artifact,
                coverage,
                &context_root,
                endpoint,
            )?;
            reusable = Some(Arc::clone(known));
        }
        match reusable {
            Some(facts) => Ok(facts),
            None => WorkPackagePlanFactsV2::from_original(
                project,
                plan,
                plan_ref,
                artifact,
                coverage,
                context_root,
                endpoint.cloned(),
            ),
        }
    }

    pub(super) fn share(
        &self,
        facts: Arc<WorkPackagePlanFactsV2>,
    ) -> Result<Arc<WorkPackagePlanFactsV2>, Error> {
        match self.entries.get(facts.root()) {
            Some(existing)
                if Arc::ptr_eq(existing, &facts) || existing.same_complete_originals(&facts) =>
            {
                Ok(Arc::clone(existing))
            }
            Some(_) => Err(invalid(
                "equal Plan facts root has different complete originals",
            )),
            None => Ok(facts),
        }
    }
    pub(super) fn intern(
        &mut self,
        facts: Arc<WorkPackagePlanFactsV2>,
    ) -> Result<Arc<WorkPackagePlanFactsV2>, Error> {
        if let Some(existing) = self.entries.get(facts.root()) {
            if !Arc::ptr_eq(existing, &facts) && !existing.same_complete_originals(&facts) {
                return Err(invalid(
                    "equal Plan facts root has different complete originals",
                ));
            }
            return Ok(Arc::clone(existing));
        }
        self.entries
            .insert(facts.root().clone(), Arc::clone(&facts));
        Ok(facts)
    }
    pub(super) fn resolve(
        &self,
        root: &Sha256Digest,
    ) -> Result<Arc<WorkPackagePlanFactsV2>, Error> {
        self.entries
            .get(root)
            .cloned()
            .ok_or_else(|| invalid("unresolved WorkPackage Plan facts reference"))
    }
    pub(super) fn entries(&self) -> impl Iterator<Item = &Arc<WorkPackagePlanFactsV2>> {
        self.entries.values()
    }
    pub(super) fn roots(&self) -> impl Iterator<Item = &Sha256Digest> {
        self.entries.keys()
    }
    pub(super) fn require_exact(&self, required: &BTreeSet<Sha256Digest>) -> Result<(), Error> {
        if self.entries.keys().ne(required.iter()) {
            return Err(invalid(
                "WorkPackage Plan facts closure has missing or unreachable originals",
            ));
        }
        Ok(())
    }
    pub(super) fn add_delta(
        &mut self,
        value: &Value,
        project: &ProjectId,
        generation: &GenerationId,
    ) -> Result<(), Error> {
        let facts = WorkPackagePlanFactsV2::from_value(value, project, generation)?;
        if self.entries.contains_key(facts.root()) {
            return Err(invalid(
                "WorkPackage delta repeats or overwrites existing Plan facts",
            ));
        }
        self.intern(facts)?;
        Ok(())
    }
    pub(super) fn new_entries_value(&self, previous: &Self) -> Value {
        json!(
            self.entries
                .iter()
                .filter(|(root, _)| !previous.entries.contains_key(*root))
                .map(|(_, facts)| facts.entry_value())
                .collect::<Vec<_>>()
        )
    }
    pub(super) fn from_value(
        value: &Value,
        project: &ProjectId,
        generation: &GenerationId,
    ) -> Result<Self, Error> {
        let mut result = Self::default();
        let mut previous = None;
        for value in array(value)? {
            let facts = WorkPackagePlanFactsV2::from_value(value, project, generation)?;
            if previous.as_ref().is_some_and(|root| root >= facts.root()) {
                return Err(invalid(
                    "WorkPackage Plan facts table is duplicated or unordered",
                ));
            }
            previous = Some(facts.root().clone());
            result.intern(facts)?;
        }
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use keelume_model::{PlanId, Revision};

    // This constructs a sealed representation only, not an acquired Approved
    // context, a live admission, or evidence of measured performance.
    #[test]
    fn sealed_plan_originals_share_across_work_package_selectors_and_cold_restore() {
        fn source(key: Value, content: Value) -> PlanCommitmentSourceV1 {
            PlanCommitmentSourceV1 {
                id: crate::compile::sha256(
                    &bytes(&json!({
                        "algorithm":"keelume.plan.commitment-source-id.v1", "key":key,
                    }))
                    .unwrap(),
                ),
                root: crate::compile::sha256(
                    &bytes(&json!({
                        "algorithm":"keelume.plan.commitment-source.v2",
                        "key":key, "content":content,
                    }))
                    .unwrap(),
                ),
                key,
                content,
            }
        }

        let project = ProjectId::new("P").unwrap();
        let digest = crate::compile::sha256(b"sealed Plan originals test");
        let generation = GenerationId::new(digest.as_str()).unwrap();
        let work_package_a = WorkPackageId::new("A").unwrap();
        let work_package_b = WorkPackageId::new("B").unwrap();
        let shared_assignment = PlanSourceAssignmentV1 {
            owner_work_package_id: work_package_a.clone(),
            required_support: keelume_model::PlanResponsibilitySupportV1::WorkPackages {
                work_package_ids: vec![work_package_b.clone()],
            },
            scope: vec![work_package_a.clone(), work_package_b.clone()],
        };
        let a_only_assignment = PlanSourceAssignmentV1 {
            owner_work_package_id: work_package_a.clone(),
            required_support: keelume_model::PlanResponsibilitySupportV1::WorkPackages {
                work_package_ids: vec![],
            },
            scope: vec![work_package_a.clone()],
        };
        let shared_assignment_root = shared_assignment.root().unwrap();
        let a_only_assignment_root = a_only_assignment.root().unwrap();
        let shared_source = source(
            json!({"kind":"responsibility_source","source_ref":{"kind":"goal"}}),
            json!({
                "content":{"goal":"Keep the complete shared original"},
                "assignment_ref":shared_assignment_root,
            }),
        );
        let a_only_source = source(
            json!({"kind":"responsibility_source","source_ref":{"kind":"requirement","requirement_id":"R1"}}),
            json!({
                "content":{"requirement":{"id":"R1","text":"A-only complete original"}},
                "assignment_ref":a_only_assignment_root,
            }),
        );
        let mut sources = vec![
            shared_source.clone(),
            a_only_source.clone(),
            source(
                json!({"kind":"work_package_membership","work_package_id":"A"}),
                json!({"milestone_id":"M","basis":{"requirements":["R1"]}}),
            ),
            source(
                json!({"kind":"work_package_membership","work_package_id":"B"}),
                json!({"milestone_id":"M","basis":{"supports":["A"]}}),
            ),
            source(
                json!({"kind":"milestone_membership","milestone_id":"M"}),
                json!({"work_package_ids":["A","B"],"covered_requirement_ids":["R1"],"integration_work_package_ids":[]}),
            ),
            source(
                json!({"kind":"selected_frontier"}),
                json!({"work_package_ids":["A","B"]}),
            ),
            source(json!({"kind":"source_documents"}), json!({"sources":[]})),
        ];
        sources.sort_by(|left, right| left.id.cmp(&right.id));
        let mut bindings = vec![
            SourceReviewBindingV2 {
                definition_id: crate::compile::sha256(b"shared original definition"),
                assignment_ref: shared_assignment_root.clone(),
                source_refs: vec![json!({"kind":"goal"})],
            },
            SourceReviewBindingV2 {
                definition_id: crate::compile::sha256(b"A-only original definition"),
                assignment_ref: a_only_assignment_root.clone(),
                source_refs: vec![json!({"kind":"requirement","requirement_id":"R1"})],
            },
        ];
        bindings.sort_by(|left, right| left.definition_id.cmp(&right.definition_id));
        let mut assignments = vec![
            PlanSourceAssignmentEntryV1 {
                assignment_root: shared_assignment_root.clone(),
                assignment: shared_assignment,
            },
            PlanSourceAssignmentEntryV1 {
                assignment_root: a_only_assignment_root.clone(),
                assignment: a_only_assignment,
            },
        ];
        assignments.sort_by(|left, right| left.assignment_root.cmp(&right.assignment_root));
        let facts = WorkPackagePlanFactsV2 {
            project_id: project.clone(),
            generation_id: generation.clone(),
            plan_ref: PlanRef {
                plan_id: PlanId::new("P").unwrap(),
                revision: Revision::new(1).unwrap(),
            },
            plan_artifact: ArtifactRef {
                protocol: keelume_model::NG_PROTOCOL.into(),
                generation_id: generation.clone(),
                path: ".keelume/plans/P/revisions/1.md".into(),
                raw_digest: digest.clone(),
                content_digest: digest.clone(),
                semantic_digest: digest.clone(),
            },
            context_root: digest.clone(),
            commitment_sources: Some(
                PlanCommitmentEndpointV3::from_parts(sources, assignments).unwrap(),
            ),
            source_documents: vec![],
            responsibility_contract: None,
            work_package_ids: vec![work_package_a.clone(), work_package_b.clone()],
            selected_frontier: vec![work_package_a.clone(), work_package_b.clone()],
            execution_dependencies: vec![],
            source_review_bindings: Some(bindings),
            root: digest,
            canonical_entry: Box::default(),
            shared_sources: OnceLock::new(),
            relation_work_packages: OnceLock::new(),
            work_package_sources: Vec::new(),
        }
        .seal()
        .unwrap();
        let entry = facts.entry_value();
        let decoded = WorkPackagePlanFactsV2::from_value(&entry, &project, &generation).unwrap();
        assert!(!Arc::ptr_eq(&facts, &decoded));
        assert!(facts.same_complete_originals(&decoded));
        assert_eq!(facts.canonical_entry(), bytes(&entry).unwrap());

        // Retired raw Plans are unnecessary for exact Verification comparison:
        // the retained definition still includes its literal sources and assignment.
        let shared_definition = crate::compile::sha256(b"shared original definition");
        let a_only_definition = crate::compile::sha256(b"A-only original definition");
        let ids = [shared_definition.clone(), a_only_definition.clone()];
        let definitions = facts.verification_definition_contents(&ids).unwrap();
        assert_eq!(
            definitions[&shared_definition],
            json!({
                "kind":"responsibility","content":{
                    "sources":[{"source_ref":{"kind":"goal"},
                        "content":{"goal":"Keep the complete shared original"}}],
                    "owner_work_package_id":"A","required_support":{"kind":"work_packages","work_package_ids":["B"]},
                    "scope":["A","B"]
                }
            })
        );
        assert_eq!(
            definitions[&a_only_definition],
            json!({
                "kind":"responsibility","content":{
                    "sources":[{"source_ref":{"kind":"requirement","requirement_id":"R1"},
                        "content":{"requirement":{"id":"R1","text":"A-only complete original"}}}],
                    "owner_work_package_id":"A","required_support":{"kind":"work_packages","work_package_ids":[]},
                    "scope":["A"]
                }
            })
        );
        assert_eq!(
            definitions,
            decoded.verification_definition_contents(&ids).unwrap()
        );
        assert!(
            decoded
                .verification_definition_contents(&[crate::compile::sha256(
                    b"absent original definition"
                )])
                .is_err()
        );

        // Extend this representation locally; the original sharing/collision
        // fixture below keeps its original sources and assignment counts.
        let with_milestone = |exit: Option<&str>, keep_membership: bool, requirements: Value| {
            let endpoint = facts.endpoint().unwrap();
            let mut retained = facts.as_ref().clone();
            let mut sources = endpoint.sources().to_vec();
            if keep_membership {
                let membership = sources
                    .iter_mut()
                    .find(|row| row.key["kind"] == "milestone_membership")
                    .unwrap();
                let mut content = membership.content.clone();
                content["covered_requirement_ids"] = requirements;
                *membership = source(membership.key.clone(), content);
            } else {
                sources.retain(|row| row.key["kind"] != "milestone_membership");
            }
            if let Some(statement) = exit {
                let reference = json!({"kind":"milestone_exit","milestone_id":"M",
                    "text_digest":crate::compile::sha256(&bytes(&json!(statement)).unwrap())});
                sources.push(source(
                    json!({"kind":"responsibility_source","source_ref":reference}),
                    json!({"content":{"milestone_id":"M","exit":statement},
                        "assignment_ref":shared_assignment_root}),
                ));
                let binding = retained
                    .source_review_bindings
                    .as_mut()
                    .unwrap()
                    .iter_mut()
                    .find(|binding| binding.definition_id == shared_definition)
                    .unwrap();
                binding.source_refs.push(reference);
                binding
                    .source_refs
                    .sort_by_key(|value| bytes(value).unwrap());
            }
            sources.sort_by(|left, right| left.id.cmp(&right.id));
            retained.commitment_sources = Some(
                PlanCommitmentEndpointV3::from_parts(sources, endpoint.assignments().to_vec())
                    .unwrap(),
            );
            retained.seal().unwrap()
        };
        // Fixed ID for the Keelume milestone-definition domain and literal exit.
        let milestone_id = Sha256Digest::new(
            "sha256:5ce4179b6f73db4a668e5babef6877ef2e4aa6259e841f4a4bad7557308b41c5",
        )
        .unwrap();
        let milestone_ids = [milestone_id.clone()];
        let with_exit = with_milestone(Some("Milestone exit remains exact"), true, json!(["R1"]));
        let milestone_contents = with_exit
            .verification_definition_contents(&milestone_ids)
            .unwrap();
        assert_eq!(
            milestone_contents[&milestone_id],
            json!({
                "kind":"milestone","milestone_id":"M","statement":"Milestone exit remains exact",
                "candidate_work_package_ids":["A","B"],"covered_requirement_ids":["R1"],
                "integration_work_package_ids":[],"discharge_required":true
            })
        );
        let mixed_ids = [
            shared_definition.clone(),
            a_only_definition.clone(),
            milestone_id.clone(),
        ];
        let mixed = with_exit
            .verification_definition_contents(&mixed_ids)
            .unwrap();
        assert_eq!(mixed[&shared_definition]["kind"], "responsibility");
        assert_eq!(mixed[&milestone_id], milestone_contents[&milestone_id]);
        let restored =
            WorkPackagePlanFactsV2::from_value(&with_exit.entry_value(), &project, &generation)
                .unwrap();
        assert_eq!(
            mixed,
            restored
                .verification_definition_contents(&mixed_ids)
                .unwrap()
        );
        assert!(
            with_exit
                .verification_definition_contents(&[crate::compile::sha256(
                    b"absent milestone definition"
                ),])
                .is_err(),
            "an unknown ID cannot select a different retained milestone"
        );
        assert!(
            facts
                .verification_definition_contents(&milestone_ids)
                .is_err(),
            "membership alone cannot replace the missing exit original"
        );
        let missing_membership =
            with_milestone(Some("Milestone exit remains exact"), false, json!(["R1"]));
        assert!(
            missing_membership
                .verification_definition_contents(&milestone_ids)
                .is_err(),
            "an exit alone cannot supply missing milestone membership"
        );
        let changed_exit = with_milestone(Some("A changed milestone exit"), true, json!(["R1"]));
        assert!(
            changed_exit
                .verification_definition_contents(&milestone_ids)
                .is_err(),
            "a changed statement cannot satisfy the original definition ID"
        );
        let changed_membership = with_milestone(
            Some("Milestone exit remains exact"),
            true,
            json!(["R1", "R2"]),
        );
        let changed_contents = changed_membership
            .verification_definition_contents(&milestone_ids)
            .unwrap();
        assert_eq!(
            changed_contents[&milestone_id]["covered_requirement_ids"],
            json!(["R1", "R2"])
        );
        assert_ne!(
            milestone_contents, changed_contents,
            "the same definition ID cannot hide changed membership contents"
        );

        let endpoint = facts.endpoint().unwrap();
        let bundle = crate::planning::coverage::PlanCommitmentSourceBundleV2::from_endpoints(&[
            endpoint,
            decoded.endpoint().unwrap(),
        ])
        .unwrap();
        assert_eq!(bundle.endpoints.len(), 1);
        assert_eq!(bundle.assignments.len(), 2);
        assert_eq!(json!(endpoint), json!({"endpoint_ref":endpoint.root()}));
        // Deliberately bypass construction only inside these collision probes:
        // equal declared roots must not pool different complete originals.
        let mut different_assignment = endpoint.clone();
        Arc::make_mut(&mut different_assignment.assignments)[0]
            .assignment
            .scope
            .clear();
        assert!(
            crate::planning::coverage::PlanCommitmentSourceBundleV2::from_endpoints(&[
                endpoint,
                &different_assignment
            ])
            .is_err()
        );
        let mut different_source = endpoint.clone();
        Arc::make_mut(&mut different_source.sources)[0].content = json!({"different":"original"});
        assert!(
            crate::planning::coverage::PlanCommitmentSourceBundleV2::from_endpoints(&[
                endpoint,
                &different_source
            ])
            .is_err()
        );

        let hash_value = |value: &Value| json!(crate::compile::sha256(&bytes(value).unwrap()));
        let rehash_sources = |entry: &mut Value| {
            for source in entry["facts"]["commitment_sources"].as_array_mut().unwrap() {
                source["root"] =
                    hash_value(&json!({"algorithm":"keelume.plan.commitment-source.v2",
                    "key":source["key"],"content":source["content"]}));
            }
        };
        let foreign = json!(crate::compile::sha256(b"not a declared assignment"));
        for case in [
            "assignment_root",
            "unresolved_ref",
            "duplicate_assignment",
            "assignment_order",
            "unreachable_assignment",
            "source_root",
            "source_order",
            "duplicate_source",
            "binding_assignment",
            "self_consistent_invalid_scope",
            "old_facts_version",
        ] {
            let mut bad = entry.clone();
            match case {
                "assignment_root" => {
                    bad["facts"]["source_assignments"][0]["assignment_root"] = foreign.clone()
                }
                "unresolved_ref" => {
                    let source = bad["facts"]["commitment_sources"]
                        .as_array_mut()
                        .unwrap()
                        .iter_mut()
                        .find(|source| source["key"]["kind"] == "responsibility_source")
                        .unwrap();
                    source["content"]["assignment_ref"] = foreign.clone();
                    rehash_sources(&mut bad);
                }
                "duplicate_assignment" => {
                    let extra = bad["facts"]["source_assignments"][0].clone();
                    let assignments = bad["facts"]["source_assignments"].as_array_mut().unwrap();
                    assignments.push(extra);
                    assignments.sort_by(|a, b| {
                        a["assignment_root"]
                            .as_str()
                            .cmp(&b["assignment_root"].as_str())
                    });
                }
                "assignment_order" => bad["facts"]["source_assignments"]
                    .as_array_mut()
                    .unwrap()
                    .reverse(),
                "unreachable_assignment" => {
                    let assignment = json!({"owner_work_package_id":"B","required_support":{"kind":"work_packages","work_package_ids":[]},"scope":["B"]});
                    let root = hash_value(&json!({"algorithm":"keelume.plan.source-assignment.v1",
                        "owner_work_package_id":assignment["owner_work_package_id"],"required_support":assignment["required_support"],"scope":assignment["scope"]}));
                    let assignments = bad["facts"]["source_assignments"].as_array_mut().unwrap();
                    assignments.push(json!({"assignment_root":root,"assignment":assignment}));
                    assignments.sort_by(|a, b| {
                        a["assignment_root"]
                            .as_str()
                            .cmp(&b["assignment_root"].as_str())
                    });
                }
                "source_root" => bad["facts"]["commitment_sources"][0]["root"] = foreign.clone(),
                "source_order" => bad["facts"]["commitment_sources"]
                    .as_array_mut()
                    .unwrap()
                    .reverse(),
                "duplicate_source" => {
                    let extra = bad["facts"]["commitment_sources"][0].clone();
                    let sources = bad["facts"]["commitment_sources"].as_array_mut().unwrap();
                    sources.push(extra);
                    sources.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));
                }
                "binding_assignment" => {
                    let binding = bad["facts"]["source_review_bindings"]
                        .as_array_mut()
                        .unwrap()
                        .iter_mut()
                        .find(|row| row["assignment_ref"] == json!(shared_assignment_root))
                        .unwrap();
                    binding["assignment_ref"] = json!(a_only_assignment_root);
                }
                "self_consistent_invalid_scope" => {
                    let assignments = bad["facts"]["source_assignments"].as_array_mut().unwrap();
                    let assignment = assignments
                        .iter_mut()
                        .find(|row| row["assignment_root"] == json!(shared_assignment_root))
                        .unwrap();
                    // Owner A and required support B still require scope [A,B].
                    assignment["assignment"]["scope"] = json!(["A"]);
                    let original = &assignment["assignment"];
                    let root = hash_value(&json!({"algorithm":"keelume.plan.source-assignment.v1",
                        "owner_work_package_id":original["owner_work_package_id"],"required_support":original["required_support"],"scope":original["scope"]}));
                    assignment["assignment_root"] = root.clone();
                    assignments.sort_by(|a, b| {
                        a["assignment_root"]
                            .as_str()
                            .cmp(&b["assignment_root"].as_str())
                    });
                    for source in bad["facts"]["commitment_sources"].as_array_mut().unwrap() {
                        if source["content"]["assignment_ref"] == json!(shared_assignment_root) {
                            source["content"]["assignment_ref"] = root.clone();
                        }
                    }
                    for binding in bad["facts"]["source_review_bindings"]
                        .as_array_mut()
                        .unwrap()
                    {
                        if binding["assignment_ref"] == json!(shared_assignment_root) {
                            binding["assignment_ref"] = root.clone();
                        }
                    }
                    rehash_sources(&mut bad);
                }
                "old_facts_version" => {
                    bad["facts"]["domain"] = json!("keelume/current/work_package-plan-facts/v2");
                    bad["facts"]["facts_version"] = json!(2);
                }
                _ => unreachable!(),
            }
            bad["facts_root"] = hash_value(&bad["facts"]);
            let error =
                WorkPackagePlanFactsV2::from_value(&bad, &project, &generation).unwrap_err();
            assert_eq!(error.code, Code::InvalidEvent, "{case}");
            if case == "self_consistent_invalid_scope" {
                assert_eq!(
                    error.detail,
                    "Plan responsibility scope differs from its complete support"
                );
            }
        }
        let mut changed_own = entry.clone();
        let source_index = changed_own["facts"]["commitment_sources"]
            .as_array()
            .unwrap()
            .iter()
            .position(|source| source["key"]["kind"] == "responsibility_source")
            .unwrap();
        let opaque = json!({"$ref":"/outside/the/declared/leaf","assignment_ref":"literal","endpoint_ref":"literal"});
        changed_own["facts"]["commitment_sources"][source_index]["content"]["content"] =
            opaque.clone();
        rehash_sources(&mut changed_own);
        changed_own["facts_root"] = hash_value(&changed_own["facts"]);
        let changed_own =
            WorkPackagePlanFactsV2::from_value(&changed_own, &project, &generation).unwrap();
        assert_eq!(
            changed_own.sources().unwrap()[source_index].content["content"],
            opaque
        );
        assert!(!facts.same_complete_originals(&changed_own));

        let mut table = WorkPackagePlanFactsTableV4::default();
        let interned = table.intern(Arc::clone(&facts)).unwrap();
        let shared = table.share(decoded).unwrap();
        assert!(Arc::ptr_eq(&interned, &shared));
        assert!(Arc::ptr_eq(&facts, &shared));
        let left = WorkPackagePlanSourcesV4::new(interned, &work_package_a).unwrap();
        let right = WorkPackagePlanSourcesV4::new(shared, &work_package_b).unwrap();
        assert!(Arc::ptr_eq(left.plan(), right.plan()));
        let same_work_package =
            WorkPackagePlanSourcesV4::new(Arc::clone(&facts), &work_package_a).unwrap();
        assert!(Arc::ptr_eq(&left.derived, &same_work_package.derived));
        assert!(!Arc::ptr_eq(&left.derived, &right.derived));

        // Independent old expanded algorithm, before result factoring. It
        // deliberately scans original definitions instead of the new lookup.
        let oracle = |facts: &WorkPackagePlanFactsV2, work_package: &WorkPackageId| {
            let original = facts.entry_value();
            let assignments = original["facts"]["source_assignments"].as_array().unwrap();
            let resolve = |reference: &Value| {
                &assignments
                    .iter()
                    .find(|entry| entry["assignment_root"] == *reference)
                    .unwrap()["assignment"]
            };
            let work_package_value = json!(work_package);
            let mut rows = facts.sources().unwrap().iter().map(|source| {
                let content = if source.key["kind"] == "responsibility_source" {
                    let assignment = resolve(&source.content["assignment_ref"]);
                    json!({"content":source.content["content"],"owner_work_package_id":assignment["owner_work_package_id"],
                        "required_support":assignment["required_support"],"scope":assignment["scope"]})
                } else { source.content.clone() };
                let relevant = match source.key["kind"].as_str() {
                    Some("responsibility_source") => content["scope"].as_array().unwrap().contains(&work_package_value)
                        || source.key["source_ref"]["upstream_work_package_id"] == work_package_value
                        || source.key["source_ref"]["downstream_work_package_id"] == work_package_value,
                    Some("milestone_membership") => content["work_package_ids"].as_array().unwrap().contains(&work_package_value),
                    Some("work_package_membership") => source.key["work_package_id"] == work_package_value,
                    _ => true,
                };
                let mut review_keys = Vec::new();
                for definition in facts.source_review_bindings.as_ref().unwrap().iter()
                    .filter(|definition| resolve(&json!(definition.assignment_ref))["scope"].as_array().unwrap().contains(&work_package_value))
                {
                    if source.key["kind"] != "responsibility_source"
                        || definition.source_refs.iter().any(|reference| *reference == source.key["source_ref"])
                    {
                        review_keys.push(json!({"kind":"formal","key":{
                            "kind":"review_milestone_binding","definition_id":definition.definition_id,
                        }}));
                    }
                }
                if relevant && review_keys.is_empty() {
                    review_keys.push(json!({"kind":"formal","key":{"kind":"review_outcome"}}));
                }
                let key = json!({"kind":"plan","source_key":source.key});
                let id = crate::compile::sha256(&bytes(&json!({
                    "algorithm":"keelume.work_package.commitment-source-id.v1","key":key,
                })).unwrap());
                json!({"id":id,"key":key,"content":{"source_id":source.id,"content":content},
                    "relevant":relevant,"review_keys":review_keys})
            }).collect::<Vec<_>>();
            rows.sort_by(|left, right| left["id"].as_str().cmp(&right["id"].as_str()));
            rows
        };
        for (work_package, actual) in [(&work_package_a, &left), (&work_package_b, &right)] {
            let expected = oracle(&facts, work_package);
            assert_eq!(
                super::super::live_evolution::legacy_expanded_sources(
                    &actual.commitment_sources().unwrap()
                )
                .unwrap(),
                json!(expected)
            );
            assert!(expected.iter().any(|row| row["relevant"] == false));
            let shared_rows = expected
                .iter()
                .map(|row| {
                    let source = facts.sources().unwrap().iter()
                        .find(|source| json!(source.id) == row["content"]["source_id"]).unwrap();
                    json!({
                        "id":row["id"],"key":row["key"],"content":{"source_id":source.id,"source_root":source.root},
                    })
                })
                .collect::<Vec<_>>();
            let work_package_rows = expected
                .iter()
                .map(|row| {
                    json!({
                        "id":row["id"],"relevant":row["relevant"],"review_keys":row["review_keys"],
                    })
                })
                .collect::<Vec<_>>();
            let hash = |value: Value| crate::compile::sha256(&bytes(&value).unwrap());
            let shared_root = hash(
                json!({"domain":"keelume/current/work_package-plan-source-shared/v3",
                "facts_ref":facts.root(),"rules_version":3,"rows":shared_rows}),
            );
            let work_package_root = hash(
                json!({"domain":"keelume/current/work_package-plan-source-decisions/v3",
                "facts_ref":facts.root(),"work_package_id":work_package,"rules_version":3,"rows":work_package_rows}),
            );
            let root = hash(
                json!({"domain":"keelume/current/work_package-plan-sources/v3",
                "facts_ref":facts.root(),"work_package_id":work_package,"rules_version":3,
                "shared_root":shared_root,"work_package_root":work_package_root}),
            );
            assert_eq!(actual.source_descriptor()["derived_root"], json!(root));
        }

        // Same source bodies but a different original definition identity must
        // change review keys; IDs are not guessed from equal text or scope.
        let mut renamed = facts.as_ref().clone();
        renamed.source_review_bindings.as_mut().unwrap()[0].definition_id =
            crate::compile::sha256(b"different declared definition with the same text");
        renamed
            .source_review_bindings
            .as_mut()
            .unwrap()
            .sort_by(|left, right| left.definition_id.cmp(&right.definition_id));
        let renamed = renamed.seal().unwrap();
        let renamed_sources =
            WorkPackagePlanSourcesV4::new(Arc::clone(&renamed), &work_package_a).unwrap();
        let expected = oracle(&renamed, &work_package_a);
        assert_eq!(
            super::super::live_evolution::legacy_expanded_sources(
                &renamed_sources.commitment_sources().unwrap()
            )
            .unwrap(),
            json!(expected)
        );
        assert_ne!(expected, oracle(&facts, &work_package_a));
        assert_eq!(renamed.commitment_sources, facts.commitment_sources);

        let mut missing = facts.as_ref().clone();
        missing.source_review_bindings.as_mut().unwrap().pop();
        assert_eq!(
            missing.seal().unwrap_err().detail,
            "Plan source review bindings omit required sources"
        );
        let mut wrong_scope = facts.as_ref().clone();
        let scoped = wrong_scope
            .source_review_bindings
            .as_mut()
            .unwrap()
            .iter_mut()
            .find(|row| row.assignment_ref == shared_assignment_root)
            .unwrap();
        scoped.assignment_ref = a_only_assignment_root;
        assert_eq!(
            wrong_scope.seal().unwrap_err().detail,
            "Plan source review bindings differ from complete source assignments"
        );

        let mut expected_a = vec![shared_source.clone(), a_only_source];
        expected_a.sort_by(|left, right| left.id.cmp(&right.id));
        let expected_b = vec![shared_source];
        assert_eq!(
            left.legacy_expanded(),
            json!(
                expected_a
                    .iter()
                    .map(|source| facts.legacy_source(source))
                    .collect::<Vec<_>>()
            )
        );
        assert_eq!(
            right.legacy_expanded(),
            json!(
                expected_b
                    .iter()
                    .map(|source| facts.legacy_source(source))
                    .collect::<Vec<_>>()
            )
        );
        assert_eq!(
            left.current_value(),
            json!({
                "facts_ref":facts.root(),
                "source_ids":expected_a.iter().map(|source| &source.id).collect::<Vec<_>>(),
            })
        );
        assert_eq!(
            right.current_value(),
            json!({
                "facts_ref":facts.root(),
                "source_ids":expected_b.iter().map(|source| &source.id).collect::<Vec<_>>(),
            })
        );

        let cold_table =
            WorkPackagePlanFactsTableV4::from_value(&json!([entry]), &project, &generation)
                .unwrap();
        let cold_left = WorkPackagePlanSourcesV4::from_value(
            &left.current_value(),
            &cold_table,
            &work_package_a,
        )
        .unwrap();
        let cold_right = WorkPackagePlanSourcesV4::from_value(
            &right.current_value(),
            &cold_table,
            &work_package_b,
        )
        .unwrap();
        assert!(Arc::ptr_eq(cold_left.plan(), cold_right.plan()));
        assert!(!Arc::ptr_eq(left.plan(), cold_left.plan()));
        assert!(!Arc::ptr_eq(&left.derived, &cold_left.derived));
        assert!(left.plan().same_complete_originals(cold_left.plan()));
        assert!(right.plan().same_complete_originals(cold_right.plan()));
        assert_eq!(left.derived, cold_left.derived);
        assert_eq!(right.derived, cold_right.derived);

        // Deliberately bypass sealing only inside this private negative: equal
        // declared roots must never be enough to share different originals.
        let mut different_originals = facts.as_ref().clone();
        different_originals.context_root = crate::compile::sha256(b"other context");
        let error = table.share(Arc::new(different_originals)).unwrap_err();
        assert_eq!(error.code, Code::InvalidEvent);
        assert_eq!(
            error.detail,
            "equal Plan facts root has different complete originals"
        );
        let mut unknown = facts.as_ref().clone();
        unknown.commitment_sources = None;
        unknown.source_review_bindings = None;
        let unknown = unknown.seal().unwrap();
        let decoded_unknown =
            WorkPackagePlanFactsV2::from_value(&unknown.entry_value(), &project, &generation)
                .unwrap();
        assert!(unknown.same_complete_originals(&decoded_unknown));
        assert_eq!(
            unknown.entry_value()["facts"]["responsibility_classification"],
            "unknown"
        );
        assert_eq!(
            unknown.entry_value()["facts"]["source_review_bindings"],
            Value::Null
        );
        assert_eq!(
            unknown.entry_value()["facts"]["source_assignments"],
            Value::Null
        );
        for field in [
            "commitment_sources",
            "source_assignments",
            "source_review_bindings",
        ] {
            let mut malformed = unknown.entry_value();
            malformed["facts"][field] = facts.entry_value()["facts"][field].clone();
            malformed["facts_root"] = hash_value(&malformed["facts"]);
            assert!(
                WorkPackagePlanFactsV2::from_value(&malformed, &project, &generation).is_err(),
                "{field}"
            );
        }
        assert!(WorkPackagePlanSourcesV4::new(unknown, &work_package_a).is_err());
    }
}
