//! Approved Plan context is constructed from checked Planning and explicit artifact observations.
use super::{
    ApprovedPlanProvenanceV1, WorkPackageSpecErrorCodeV1, WorkPackageSpecErrorV1, roots, state::*,
};
use crate::{CoverageCompiler, CoverageInputV1, CoverageProofV1};
use keelume_model::artifact::{ArtifactRef, PublishedArtifact};
use keelume_model::declaration::DeclarationPayload;
use keelume_model::{
    DeclarationState, ModelValue, PlanRef, PlanRevision, Project, ProjectId, Sha256Digest,
    WorkspaceBinding,
};
use std::sync::{Arc, OnceLock};

/// Complete Plan provenance and coverage; no adapter-supplied proof fields.
/// ```compile_fail
/// let _ = keelume_engine::work_package_spec::WorkPackageSpecPlanContextV1 { project: panic!() };
/// ```
#[derive(Clone, Debug)]
pub struct WorkPackageSpecPlanContextV1 {
    pub(super) project: Project,
    pub(super) plan: PlanRevision,
    pub(super) provenance: ApprovedPlanProvenanceV1,
    pub(super) coverage: Arc<CoverageProofV1>,
    pub(super) computation: Option<Arc<crate::planning::coverage::CheckedPlanComputationV1>>,
    pub(super) facts: OnceLock<
        Result<Arc<super::live_plan_facts::WorkPackagePlanFactsV2>, WorkPackageSpecErrorV1>,
    >,
}
impl PartialEq for WorkPackageSpecPlanContextV1 {
    fn eq(&self, other: &Self) -> bool {
        self.project == other.project
            && self.plan == other.plan
            && self.provenance == other.provenance
            && self.coverage == other.coverage
    }
}
impl Eq for WorkPackageSpecPlanContextV1 {}

/// Complete definition-to-Verification contents from an already checked
/// original. Plan-namespaced definition IDs and derived roots are locators,
/// not the contents compared by scope-only continuation.
#[derive(Debug, Eq, PartialEq)]
pub(super) struct WorkPackageOriginalVerificationBindingsV1(Vec<Vec<u8>>);

impl WorkPackageOriginalVerificationBindingsV1 {
    pub(super) fn from_original(
        context: &WorkPackageSpecPlanContextV1,
        candidate: &keelume_model::WorkPackageSpecRevision,
        bindings: &[super::MilestoneVerificationBindingDraftV1],
    ) -> Result<Self, WorkPackageSpecErrorV1> {
        use serde_json::json;
        let invalid = || {
            WorkPackageSpecErrorV1::live(
                WorkPackageSpecErrorCodeV1::MilestoneBindingMismatch,
                "original verification binding lacks its complete definition or Verification",
            )
        };
        let mut definitions = std::collections::BTreeMap::new();
        for binding in bindings {
            let definition = if let Some(definition) = context
                .coverage
                .responsibility_definitions
                .iter()
                .flatten()
                .find(|definition| definition.id == binding.definition_id)
            {
                json!({"kind":"responsibility", "content":definition.exact_content.as_ref()})
            } else {
                let definition = context
                    .coverage
                    .definitions
                    .iter()
                    .find(|definition| definition.id == binding.definition_id)
                    .ok_or_else(invalid)?;
                definition.original_content()
            };
            definitions.insert(binding.definition_id.clone(), definition);
        }
        Self::from_definitions(candidate, bindings, &definitions)
    }

    pub(super) fn from_definitions(
        candidate: &keelume_model::WorkPackageSpecRevision,
        bindings: &[super::MilestoneVerificationBindingDraftV1],
        definitions: &std::collections::BTreeMap<keelume_model::Sha256Digest, serde_json::Value>,
    ) -> Result<Self, WorkPackageSpecErrorV1> {
        use serde_json::json;
        let invalid = || {
            WorkPackageSpecErrorV1::live(
                WorkPackageSpecErrorCodeV1::MilestoneBindingMismatch,
                "original verification binding lacks its complete definition or Verification",
            )
        };
        let mut rows = Vec::with_capacity(bindings.len());
        for binding in bindings {
            let definition = definitions
                .get(&binding.definition_id)
                .ok_or_else(invalid)?;
            let mut verifications = binding
                .verification_ids
                .iter()
                .map(|id| {
                    candidate
                        .verifications
                        .iter()
                        .find(|verification| &verification.id == id)
                        .ok_or_else(invalid)
                })
                .collect::<Result<Vec<_>, _>>()?;
            verifications.sort_by(|a, b| a.id.cmp(&b.id));
            rows.push(
                keelume_model::canonicalize_json_value_v1(
                    &json!({"definition":definition,"verifications":verifications}),
                )
                .map_err(|_| invalid())?,
            );
        }
        rows.sort();
        Ok(Self(rows))
    }
}
/// Transient WorkPackage-owned exact maintenance proof, not serialized authority.
pub(super) struct WorkPackageMaintenancePermitV1 {
    plan_ref: PlanRef,
    candidate: keelume_model::WorkPackageSpecRevision,
}
/// Transient exact input pair, constructed only inside the WorkPackage owner.
pub(super) struct WorkPackageMaintenanceEndpointV1<'a> {
    pub(super) context: &'a WorkPackageSpecPlanContextV1,
    pub(super) candidate: &'a keelume_model::WorkPackageSpecRevision,
    pub(super) risk: &'a super::WorkPackageSpecRiskDeclarationV1,
    pub(super) bindings: &'a [super::MilestoneVerificationBindingDraftV1],
    pub(super) markdown: &'a str,
}
pub(super) struct WorkPackageMaintenanceContentV2<'a> {
    pub(super) candidate: &'a keelume_model::WorkPackageSpecRevision,
    pub(super) risk: &'a super::WorkPackageSpecRiskDeclarationV1,
    pub(super) milestone_bindings: &'a [super::MilestoneVerificationBindingDraftV1],
    pub(super) markdown_body: &'a str,
}

/// Acquisition-local checked originals and an ordered subset, never expanded
/// assignment JSON or a persistent authority/cache.
pub(super) struct WorkPackageMaintenancePlanValuesV3 {
    endpoint: crate::planning::coverage::PlanCommitmentEndpointV3,
    indices: Vec<usize>,
}
impl WorkPackageMaintenancePlanValuesV3 {
    pub(super) fn from_selected(
        endpoint: crate::planning::coverage::PlanCommitmentEndpointV3,
        ids: impl IntoIterator<Item = Sha256Digest>,
    ) -> Result<Self, WorkPackageSpecErrorV1> {
        let mut indices = ids
            .into_iter()
            .map(|id| {
                endpoint
                    .sources
                    .binary_search_by(|source| source.id.cmp(&id))
                    .map_err(|_| {
                        WorkPackageSpecErrorV1::live(
                            WorkPackageSpecErrorCodeV1::BasisMismatch,
                            "maintenance source is outside its complete endpoint",
                        )
                    })
            })
            .collect::<Result<Vec<_>, _>>()?;
        indices.sort_unstable();
        if indices.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(WorkPackageSpecErrorV1::live(
                WorkPackageSpecErrorCodeV1::BasisMismatch,
                "maintenance source is duplicated",
            ));
        }
        Ok(Self { endpoint, indices })
    }

    #[cfg(test)]
    pub(super) fn same_complete_values_for_test(&self, other: &Self) -> bool {
        self.same_complete_values(other)
    }

    fn same_complete_values(&self, other: &Self) -> bool {
        if self.indices.len() != other.indices.len() {
            return false;
        }
        let mut pair = crate::planning::coverage::PlanSourceAssignmentPairEq::new(
            &self.endpoint,
            &other.endpoint,
        );
        self.indices.iter().zip(&other.indices).all(|(a, b)| {
            pair.same_source_content(&self.endpoint.sources[*a], &other.endpoint.sources[*b])
        })
    }
}
impl WorkPackageMaintenancePermitV1 {
    /// Shared narrow policy. The current owner supplies previously admitted
    /// source values, not a reconstructed historical Plan context.
    pub(super) fn for_unchanged_values(
        before_project: &Project,
        before: WorkPackageMaintenanceContentV2<'_>,
        before_relevant: WorkPackageMaintenancePlanValuesV3,
        after: WorkPackageMaintenanceEndpointV1<'_>,
        known: &super::live_plan_facts::WorkPackagePlanFactsTableV4,
    ) -> Result<Self, WorkPackageSpecErrorV1> {
        let failure = || {
            WorkPackageSpecErrorV1::live(
                WorkPackageSpecErrorCodeV1::WorkPackageNotCurrent,
                "outside-frontier maintenance requires an unchanged complete Approved WorkPackage and relevant Plan commitments",
            )
        };
        if before.candidate.state != DeclarationState::Approved
            || before_project != &after.context.project
            || normalized_candidate(before.candidate) != normalized_candidate(after.candidate)
            || before.risk != after.risk
            || before.milestone_bindings != after.bindings
            || before.markdown_body != after.markdown
            || !after
                .context
                .coverage
                .work_packages
                .iter()
                .any(|row| row.work_package_id == after.candidate.work_package_id)
        {
            return Err(failure());
        }
        known.from_context(after.context)?;
        if !before_relevant.same_complete_values(&maintenance_plan_values(
            after.context,
            &after.candidate.work_package_id,
        )?) {
            return Err(failure());
        }
        Ok(Self {
            plan_ref: after.context.plan_ref().clone(),
            candidate: after.candidate.clone(),
        })
    }
    pub(super) fn matches(
        &self,
        context: &WorkPackageSpecPlanContextV1,
        candidate: &keelume_model::WorkPackageSpecRevision,
    ) -> bool {
        &self.plan_ref == context.plan_ref() && &self.candidate == candidate
    }
}

pub(super) fn maintenance_plan_values(
    context: &WorkPackageSpecPlanContextV1,
    work_package: &keelume_model::WorkPackageId,
) -> Result<WorkPackageMaintenancePlanValuesV3, WorkPackageSpecErrorV1> {
    let facts = super::live_plan_facts::WorkPackagePlanFactsV2::from_context(context)?;
    let endpoint = facts.endpoint()?.clone();
    let in_scope = endpoint
        .assignments
        .iter()
        .map(|entry| entry.assignment.scope.binary_search(work_package).is_ok())
        .collect::<Vec<_>>();
    let ids = endpoint
        .sources
        .iter()
        .filter(|source| {
            source.key["kind"] != "selected_frontier"
                && facts.source_relevant(
                    source,
                    work_package,
                    endpoint
                        .assignment_index(source)
                        .is_some_and(|index| in_scope[index]),
                )
        })
        .map(|source| source.id.clone())
        .collect::<Vec<_>>();
    WorkPackageMaintenancePlanValuesV3::from_selected(endpoint, ids)
}

pub(super) fn work_package_plan_source_relevant(
    source: &crate::planning::coverage::PlanCommitmentSourceV1,
    work_package: &keelume_model::WorkPackageId,
    assignment_in_scope: bool,
) -> bool {
    let work_package = serde_json::json!(work_package);
    match source.key["kind"].as_str() {
        Some("responsibility_source") => {
            assignment_in_scope
                || source.key["source_ref"]["upstream_work_package_id"] == work_package
                || source.key["source_ref"]["downstream_work_package_id"] == work_package
        }
        Some("milestone_membership") => source.content["work_package_ids"]
            .as_array()
            .is_some_and(|rows| rows.contains(&work_package)),
        Some("work_package_membership") => source.key["work_package_id"] == work_package,
        Some("selected_frontier" | "source_documents") => true,
        _ => true, // An unknown source is never silently irrelevant.
    }
}
fn normalized_candidate(candidate: &keelume_model::WorkPackageSpecRevision) -> serde_json::Value {
    let mut value = serde_json::json!(candidate);
    value
        .as_object_mut()
        .expect("candidate object")
        .remove("revision");
    value
        .as_object_mut()
        .expect("candidate object")
        .remove("state");
    value
}

impl WorkPackageSpecPlanContextV1 {
    /// Public preparation facts, not review eligibility or mutation authority.
    /// Uses the compiler's required set without changing serialized proof roots.
    pub fn preparation_context(
        &self,
        work_package: &keelume_model::WorkPackageId,
    ) -> Result<serde_json::Value, WorkPackageSpecErrorV1> {
        use serde_json::json;
        if !self
            .coverage
            .work_packages
            .iter()
            .any(|row| &row.work_package_id == work_package)
        {
            return Err(WorkPackageSpecErrorV1::local(
                WorkPackageSpecErrorCodeV1::BasisMismatch,
                Some(super::WorkPackageSpecObjectKeyV1::WorkPackageSpec(Some(
                    json!({"work_package_id":work_package}),
                ))),
            ));
        }
        let responsibilities = if let Some(declared) = &self.coverage.responsibility_definitions {
            let definitions =
                super::compiler::required_definition_indexes(&self.coverage, work_package)
                    .map(|index| {
                        let definition = &declared[index];
                        let mut row = json!(definition);
                        row["declared_id"] = json!(definition.declared_id);
                        row["exact_content"] = definition.exact_content.as_ref().clone();
                        row["role"] = json!(if &definition.owner_work_package_id == work_package {
                            "owner"
                        } else {
                            "support"
                        });
                        row
                    })
                    .collect::<Vec<_>>();
            json!({"status":"known", "definitions":definitions})
        } else {
            json!({"status":"legacy_unclassified", "definitions":null})
        };
        Ok(json!({
            "work_package_id":work_package,
            "plan_provenance":self.provenance,
            "responsibilities":responsibilities,
            "eligible_milestone_definitions":self.coverage.definitions.iter()
                .filter(|definition| definition.candidate_work_package_ids.contains(work_package))
                .collect::<Vec<_>>()
        }))
    }

    pub fn plan_ref(&self) -> &PlanRef {
        self.provenance.plan_ref()
    }

    /// Current-v2 context comes from Planning's sealed selected direct approval,
    /// never from an adapter-provided Approved declaration or synthetic Replay.
    /// Exact artifacts still belong to the same acquired Store cut.
    pub fn from_selected_current(
        selected: &crate::planning::draft::SelectedApprovedPlanV2<'_>,
        plan: &PublishedArtifact,
        project: &PublishedArtifact,
    ) -> Result<Self, WorkPackageSpecErrorV1> {
        let approved = selected.approval();
        let requested = approved.reference();
        let provenance_error = || {
            plan_error(
                WorkPackageSpecErrorCodeV1::PlanProvenanceMismatch,
                &requested,
            )
        };
        if approved.artifact().map_err(|_| provenance_error())? != plan
            || plan.reference.generation_id != *selected.generation_id()
            || project.reference.generation_id != *selected.generation_id()
            || project.payload != DeclarationPayload::Project(selected.project().clone())
            || selected.selection().selected_plan() != &requested
        {
            return Err(plan_error(
                WorkPackageSpecErrorCodeV1::PlanProvenanceMismatch,
                &requested,
            ));
        }
        Self::from_verified_plan(
            &selected.project().id,
            &requested,
            approved
                .candidate()
                .map_err(|_| provenance_error())?
                .clone(),
            &plan.reference,
            project,
            None,
            Some(Arc::clone(
                approved.computation().map_err(|_| provenance_error())?,
            )),
        )
    }

    /// Exact historical Approved source resolved by Planning.
    /// This establishes neither current selection nor WorkPackage qualification.
    pub fn from_approved_original(
        approved: &crate::planning::draft::CurrentApprovedPlanV2,
        project: &PublishedArtifact,
    ) -> Result<Self, WorkPackageSpecErrorV1> {
        let requested = approved.reference();
        let provenance_error = || {
            plan_error(
                WorkPackageSpecErrorCodeV1::PlanProvenanceMismatch,
                &requested,
            )
        };
        let plan = approved.artifact().map_err(|_| provenance_error())?;
        let candidate = approved.candidate().map_err(|_| provenance_error())?;
        if &plan.reference != approved.artifact_reference()
            || plan.reference.protocol != keelume_model::NG_PROTOCOL
            || project.reference.protocol != keelume_model::NG_PROTOCOL
            || project.reference.generation_id != plan.reference.generation_id
            || candidate.state != DeclarationState::Approved
            || candidate.id != requested.plan_id
            || candidate.revision != requested.revision
        {
            return Err(provenance_error());
        }
        Self::from_verified_plan(
            &candidate.project_id,
            &requested,
            candidate.clone(),
            &plan.reference,
            project,
            None,
            Some(Arc::clone(
                approved.computation().map_err(|_| provenance_error())?,
            )),
        )
    }

    /// Read selection only. The complete constructor repeats these checks.
    pub fn plan_artifact_reference<'a>(
        planning: &'a crate::planning::draft::PlanningReplayV1,
        requested: &PlanRef,
    ) -> Result<&'a ArtifactRef, WorkPackageSpecErrorV1> {
        plan_artifact_reference(planning.state(), requested)
    }

    pub fn from_observations(
        planning: &crate::planning::draft::PlanningReplayV1,
        binding: &WorkspaceBinding,
        requested: &PlanRef,
        plan: &PublishedArtifact,
        project: &PublishedArtifact,
    ) -> Result<Self, WorkPackageSpecErrorV1> {
        Self::from_project_observations(planning, &binding.project_id, requested, plan, project)
    }

    /// Historical context needs the expected Project, not a current Git/worktree
    /// binding. The caller must acquire Planning and artifacts from one checked
    /// source; this constructor grants no current workspace or write authority.
    pub fn from_project_observations(
        planning: &crate::planning::draft::PlanningReplayV1,
        project_id: &ProjectId,
        requested: &PlanRef,
        plan: &PublishedArtifact,
        project: &PublishedArtifact,
    ) -> Result<Self, WorkPackageSpecErrorV1> {
        Self::from_state_observations(planning.state(), project_id, requested, plan, project, None)
    }

    pub fn validate_plan_before_project(
        planning: &crate::planning::draft::PlanningReplayV1,
        requested: &PlanRef,
        published: &PublishedArtifact,
    ) -> Result<(), WorkPackageSpecErrorV1> {
        validate_plan_observation(planning.state(), requested, published)?;
        Ok(())
    }

    pub fn matches_project_id(
        project_id: &keelume_model::ProjectId,
        published: &PublishedArtifact,
    ) -> bool {
        matches!(&published.payload,DeclarationPayload::Project(project) if &project.id==project_id)
    }

    /// Same Plan selection policy on a complete, sealed current Planning basis.
    pub fn plan_artifact_reference_current<'a>(
        planning: &'a crate::planning::draft::PlanningPublicationBasis,
        requested: &PlanRef,
    ) -> Result<&'a ArtifactRef, WorkPackageSpecErrorV1> {
        plan_artifact_reference(planning.checked_state(), requested)
    }

    pub fn validate_plan_before_project_current(
        planning: &crate::planning::draft::PlanningPublicationBasis,
        requested: &PlanRef,
        published: &PublishedArtifact,
    ) -> Result<(), WorkPackageSpecErrorV1> {
        validate_plan_observation(planning.checked_state(), requested, published)?;
        Ok(())
    }

    pub fn from_project_observations_current(
        planning: &crate::planning::draft::PlanningPublicationBasis,
        project_id: &ProjectId,
        requested: &PlanRef,
        plan: &PublishedArtifact,
        project: &PublishedArtifact,
    ) -> Result<Self, WorkPackageSpecErrorV1> {
        Self::from_project_observations_current_reusing(
            planning, project_id, requested, plan, project, None,
        )
    }

    /// Reuse only a successful pure coverage result over identical complete
    /// inputs. All current provenance/container checks still run in order.
    /// The previous context supplies neither freshness nor write authority.
    pub fn from_project_observations_current_reusing(
        planning: &crate::planning::draft::PlanningPublicationBasis,
        project_id: &ProjectId,
        requested: &PlanRef,
        plan: &PublishedArtifact,
        project: &PublishedArtifact,
        previous: Option<Self>,
    ) -> Result<Self, WorkPackageSpecErrorV1> {
        Self::from_state_observations(
            planning.checked_state(),
            project_id,
            requested,
            plan,
            project,
            previous,
        )
    }

    pub fn plan_artifact_reference_history<'a>(
        planning: &'a crate::planning::draft::PlanningHistoryBasis,
        requested: &PlanRef,
    ) -> Result<&'a ArtifactRef, WorkPackageSpecErrorV1> {
        plan_artifact_reference(planning.checked_state(), requested)
    }

    pub fn from_project_observations_history(
        planning: &crate::planning::draft::PlanningHistoryBasis,
        project_id: &ProjectId,
        requested: &PlanRef,
        plan: &PublishedArtifact,
        project: &PublishedArtifact,
    ) -> Result<Self, WorkPackageSpecErrorV1> {
        Self::from_state_observations(
            planning.checked_state(),
            project_id,
            requested,
            plan,
            project,
            None,
        )
    }

    pub fn validate_plan_before_project_history(
        planning: &crate::planning::draft::PlanningHistoryBasis,
        requested: &PlanRef,
        published: &PublishedArtifact,
    ) -> Result<(), WorkPackageSpecErrorV1> {
        validate_plan_observation(planning.checked_state(), requested, published).map(|_| ())
    }

    fn from_state_observations(
        planning: &crate::PlanningState,
        project_id: &ProjectId,
        requested: &PlanRef,
        published: &PublishedArtifact,
        project_artifact: &PublishedArtifact,
        previous: Option<Self>,
    ) -> Result<Self, WorkPackageSpecErrorV1> {
        let plan = validate_plan_observation(planning, requested, published)?;
        let record = planning
            .plans
            .get(&requested.plan_id)
            .and_then(|records| records.iter().find(|record| &record.reference == requested))
            .expect("validated Plan");
        Self::from_verified_plan(
            project_id,
            requested,
            plan,
            &record.artifact,
            project_artifact,
            previous,
            None,
        )
    }

    /// Shared assembly after the respective Planning owner has established an
    /// actual Approved source. This helper is private and cannot mint approval.
    fn from_verified_plan(
        project_id: &ProjectId,
        requested: &PlanRef,
        plan: PlanRevision,
        plan_artifact: &ArtifactRef,
        project_artifact: &PublishedArtifact,
        previous: Option<Self>,
        computation: Option<Arc<crate::planning::coverage::CheckedPlanComputationV1>>,
    ) -> Result<Self, WorkPackageSpecErrorV1> {
        let DeclarationPayload::Project(project) = &project_artifact.payload else {
            return Err(plan_error(
                WorkPackageSpecErrorCodeV1::PlanProvenanceMismatch,
                requested,
            ));
        };
        // These are acquired container values, not a new Project provenance
        // proof. App must obtain the canonical referenced artifact from Store.
        let content = project
            .to_canonical_json_v1()
            .map_err(|_| artifact_error(&project_artifact.reference))?;
        if project_artifact.reference.path != ".keelume/project.md"
            || crate::compile::sha256(&content) != project_artifact.reference.content_digest
            || crate::compile::sha256(project_artifact.semantic_json.as_bytes())
                != project_artifact.reference.semantic_digest
        {
            return Err(artifact_error(&project_artifact.reference));
        }
        let project = project.clone();
        if plan.project_id != project.id || &project.id != project_id {
            return Err(plan_error(
                WorkPackageSpecErrorCodeV1::PlanProvenanceMismatch,
                requested,
            ));
        }
        let provenance = ApprovedPlanProvenanceV1 {
            plan_ref: requested.clone(),
            artifact_ref: plan_artifact.clone(),
            plan_semantic_digest: plan_artifact.semantic_digest.clone(),
            root: roots::plan_provenance_root(
                requested,
                plan_artifact,
                &plan_artifact.semantic_digest,
            )?,
        };
        let coverage = if let Some(checked) = &computation {
            if checked.project() != &project
                || checked.candidate() != &plan
                || &checked.original().reference != plan_artifact
            {
                return Err(plan_error(
                    WorkPackageSpecErrorCodeV1::PlanProvenanceMismatch,
                    requested,
                ));
            }
            Arc::clone(checked.coverage())
        } else {
            match previous {
                Some(previous) if previous.project == project && previous.plan == plan => {
                    previous.coverage
                }
                _ => Arc::new(
                    CoverageCompiler::compile(CoverageInputV1 {
                        project: project.clone(),
                        candidate: plan.clone(),
                    })
                    .map_err(|error| {
                        WorkPackageSpecErrorV1::upstream(format!(
                            "coverage_{}",
                            error.code.as_str()
                        ))
                    })?,
                ),
            }
        };
        Ok(Self {
            project,
            plan,
            provenance,
            coverage,
            computation,
            facts: OnceLock::new(),
        })
    }
}

pub(super) fn plan_artifact_reference<'a>(
    planning: &'a crate::PlanningState,
    requested: &PlanRef,
) -> Result<&'a ArtifactRef, WorkPackageSpecErrorV1> {
    let record = planning
        .plans
        .get(&requested.plan_id)
        .and_then(|records| records.iter().find(|record| &record.reference == requested))
        .ok_or_else(|| {
            plan_error(
                WorkPackageSpecErrorCodeV1::PlanProvenanceMismatch,
                requested,
            )
        })?;
    if record.state != DeclarationState::Approved {
        return Err(plan_error(
            WorkPackageSpecErrorCodeV1::UnsupportedPlanState,
            requested,
        ));
    }
    Ok(&record.artifact)
}

pub(super) fn validate_plan_observation(
    planning: &crate::PlanningState,
    requested: &PlanRef,
    published: &PublishedArtifact,
) -> Result<PlanRevision, WorkPackageSpecErrorV1> {
    let reference = plan_artifact_reference(planning, requested)?;
    let DeclarationPayload::Plan(plan) = &published.payload else {
        return Err(artifact_error(reference));
    };
    let record = planning
        .plans
        .get(&requested.plan_id)
        .and_then(|records| records.iter().find(|record| &record.reference == requested))
        .expect("validated Plan");
    // Preserve the Store container binding without duplicating Planning's
    // domain projection policy. A full reference alone cannot bind a mutated
    // payload when an adapter supplies these public observation fields.
    let content = plan
        .to_canonical_json_v1()
        .map_err(|_| artifact_error(reference))?;
    if reference.path
        != format!(
            ".keelume/plans/{}/revisions/{}.md",
            requested.plan_id.as_str(),
            requested.revision.get()
        )
        || crate::compile::sha256(&content) != reference.content_digest
        || crate::compile::sha256(published.semantic_json.as_bytes()) != record.semantic_digest
    {
        return Err(plan_error(
            WorkPackageSpecErrorCodeV1::PlanProvenanceMismatch,
            requested,
        ));
    }
    if &published.reference != reference
        || plan.id != requested.plan_id
        || plan.revision != requested.revision
        || plan.state != DeclarationState::Approved
        || published.reference.semantic_digest != record.semantic_digest
    {
        return Err(plan_error(
            WorkPackageSpecErrorCodeV1::PlanProvenanceMismatch,
            requested,
        ));
    }
    Ok(plan.clone())
}

pub(crate) fn approved_plan_provenance_root(
    planning: &crate::PlanningState,
    requested: &PlanRef,
) -> Result<Sha256Digest, WorkPackageSpecErrorV1> {
    let record = planning
        .plans
        .get(&requested.plan_id)
        .and_then(|records| records.iter().find(|record| &record.reference == requested))
        .ok_or_else(|| {
            plan_error(
                WorkPackageSpecErrorCodeV1::PlanProvenanceMismatch,
                requested,
            )
        })?;
    if record.state != DeclarationState::Approved {
        return Err(plan_error(
            WorkPackageSpecErrorCodeV1::UnsupportedPlanState,
            requested,
        ));
    }
    roots::plan_provenance_root(requested, &record.artifact, &record.semantic_digest)
}
