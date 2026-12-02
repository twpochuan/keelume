//! Complete current-frontier projection from checked per-work_package readiness.
use super::{state::*, *};
use keelume_model::artifact::{ArtifactRef, PublishedArtifact};
use keelume_model::event::StoredEvent;
use keelume_model::{PlanRef, Sha256Digest, WorkPackageId, WorkPackageSpecRef};
use std::collections::BTreeMap;

/// Full acquisition adapter; all frontier policy lives in FrontierBody.
pub struct WorkPackageSpecFrontierProjectionV1<'a> {
    replay: &'a WorkPackageSpecReplayV1,
    body: FrontierBody<'a>,
}
impl<'a> WorkPackageSpecFrontierProjectionV1<'a> {
    pub fn new(
        replay: &'a WorkPackageSpecReplayV1,
        context: &'a WorkPackageSpecPlanContextV1,
        approved_plan_ref: &PlanRef,
    ) -> Result<Self, WorkPackageSpecErrorV1> {
        replay.validate_context(context)?;
        Ok(Self {
            replay,
            body: FrontierBody::new(
                context,
                approved_plan_ref,
                &replay.state.latest_approved_by_work_package_and_plan,
                replay.state.stats.clone(),
            )?,
        })
    }
    pub fn next_work_package(
        &self,
    ) -> Result<Option<(WorkPackageSpecRef, ArtifactRef)>, WorkPackageSpecErrorV1> {
        let Some(reference) = self.body.next_reference()? else {
            return Ok(None);
        };
        let artifact =
            super::snapshot::readiness_reference(self.replay, self.body.context, reference, true)?;
        Ok(Some((reference.clone(), artifact.clone())))
    }
    pub fn append_work_package(
        &mut self,
        artifact: &PublishedArtifact,
    ) -> Result<(), WorkPackageSpecErrorV1> {
        let (reference, _) = self
            .next_work_package()?
            .ok_or_else(|| WorkPackageSpecErrorV1::upstream("frontier_complete"))?;
        let readiness = self
            .replay
            .readiness_checked(self.body.context, &reference, artifact)?;
        self.body
            .append(&readiness, record(&self.replay.state, &reference)?)
    }
    pub fn finish(self) -> Result<WorkPackageSpecFrontierReadinessV1, WorkPackageSpecErrorV1> {
        self.body.finish()
    }
}

/// Current adapter: complete summary validation once, then canonical observations
/// in WorkPackage order. Qualification and domain evaluation are separate so adapters
/// cannot silently replace an actual policy refusal with a Full fallback.
pub struct WorkPackageSpecCurrentFrontierProjectionV1<'a> {
    rows: super::replay::CurrentReadinessRows<'a>,
    body: FrontierBody<'a>,
}
impl<'a> WorkPackageSpecCurrentFrontierProjectionV1<'a> {
    pub fn new(
        current: &'a WorkPackageSpecCurrentReadBasisV1,
        planning: &'a crate::planning::draft::PlanningPublicationBasis,
        records: &'a [WorkPackageRecordRootsRowV1],
        reviews: &[ReviewChainRowV1],
        context: &'a WorkPackageSpecPlanContextV1,
        approved_plan_ref: &PlanRef,
    ) -> Result<Self, WorkPackageSpecErrorV1> {
        let rows = super::replay::CurrentReadinessRows::new(current, planning, records, reviews)?;
        rows.validate_context(context)?;
        let body = FrontierBody::new(
            context,
            approved_plan_ref,
            rows.plan_rows(),
            WorkPackageSpecStatsV1::default(),
        )?;
        Ok(Self { rows, body })
    }
    pub fn next_work_package(&self) -> Result<Option<WorkPackageSpecRef>, WorkPackageSpecErrorV1> {
        let Some(reference) = self.body.next_reference()? else {
            return Ok(None);
        };
        if !self.rows.is_latest(reference) {
            return Err(work_package_error(
                WorkPackageSpecErrorCodeV1::ReadinessMismatch,
                reference,
            ));
        }
        Ok(Some(reference.clone()))
    }
    /// Input qualification only; does not grant readiness or advance the cursor.
    pub fn observe_work_package(
        &self,
        event: &StoredEvent,
        artifact: &PublishedArtifact,
    ) -> Result<WorkPackageSpecReadinessObservationV1, WorkPackageSpecErrorV1> {
        let reference = self
            .next_work_package()?
            .ok_or_else(|| WorkPackageSpecErrorV1::upstream("frontier_complete"))?;
        self.rows.observe(&reference, event, artifact)
    }
    pub fn append_work_package(
        &mut self,
        observation: WorkPackageSpecReadinessObservationV1,
        artifact: &PublishedArtifact,
    ) -> Result<(), WorkPackageSpecErrorV1> {
        self.rows.validate_observation(&observation)?;
        let expected = self
            .next_work_package()?
            .ok_or_else(|| WorkPackageSpecErrorV1::upstream("frontier_complete"))?;
        if observation.record.work_package_spec_ref != expected {
            return Err(work_package_error(
                WorkPackageSpecErrorCodeV1::ReadinessMismatch,
                &expected,
            ));
        }
        let readiness = observation.readiness(self.body.context, artifact)?;
        self.body.append(&readiness, &observation.record)
    }
    pub fn finish(self) -> Result<WorkPackageSpecFrontierReadinessV1, WorkPackageSpecErrorV1> {
        self.body.finish()
    }
}

/// Same selection, binding coverage, ordering, and root body for both sources.
/// Only the required current bindings are retained, never historical records.
struct FrontierBody<'a> {
    context: &'a WorkPackageSpecPlanContextV1,
    current_ids: Vec<WorkPackageId>,
    approved: BTreeMap<WorkPackageId, WorkPackageSpecRef>,
    current_work_package_specs: Vec<FrontierWorkPackageRowV1>,
    bindings: BTreeMap<WorkPackageId, Vec<WorkPackageSpecMilestoneBindingV1>>,
    stats: WorkPackageSpecStatsV1,
}
impl<'a> FrontierBody<'a> {
    fn new(
        context: &'a WorkPackageSpecPlanContextV1,
        approved_plan_ref: &PlanRef,
        plan_rows: &[WorkPackagePlanRevisionRowV1],
        stats: WorkPackageSpecStatsV1,
    ) -> Result<Self, WorkPackageSpecErrorV1> {
        if context.plan_ref() != approved_plan_ref {
            return Err(plan_error(
                WorkPackageSpecErrorCodeV1::PlanProvenanceMismatch,
                approved_plan_ref,
            ));
        }
        let current_ids = context
            .coverage
            .frontier
            .iter()
            .filter(|row| row.class == crate::FrontierClassV1::Current)
            .map(|row| row.work_package_id.clone())
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();
        let approved = plan_rows
            .iter()
            .filter(|row| row.plan_ref == *approved_plan_ref)
            .map(|row| {
                (
                    row.work_package_id.clone(),
                    row.work_package_spec_ref.clone(),
                )
            })
            .collect();
        Ok(Self {
            context,
            current_ids,
            approved,
            current_work_package_specs: Vec::new(),
            bindings: BTreeMap::new(),
            stats,
        })
    }
    fn next_reference(&self) -> Result<Option<&WorkPackageSpecRef>, WorkPackageSpecErrorV1> {
        let Some(work_package_id) = self.current_ids.get(self.current_work_package_specs.len())
        else {
            return Ok(None);
        };
        checked_inc(self.stats.frontier_work_package_visits)?;
        self.approved.get(work_package_id).map(Some).ok_or_else(|| {
            WorkPackageSpecErrorV1::local(
                WorkPackageSpecErrorCodeV1::FrontierWorkPackageSpecMismatch,
                Some(WorkPackageSpecObjectKeyV1::Frontier(Some(json_value(
                    work_package_id,
                )))),
            )
        })
    }
    fn append(
        &mut self,
        readiness: &WorkPackageSpecReadinessV1,
        record: &WorkPackageSpecRevisionRecordV1,
    ) -> Result<(), WorkPackageSpecErrorV1> {
        self.stats.frontier_work_package_visits =
            checked_inc(self.stats.frontier_work_package_visits)?;
        self.current_work_package_specs
            .push(FrontierWorkPackageRowV1 {
                work_package_id: record.work_package_spec_ref.work_package_id.clone(),
                work_package_spec_ref: record.work_package_spec_ref.clone(),
                readiness_root: readiness.readiness_root.clone(),
            });
        self.bindings.insert(
            record.work_package_spec_ref.work_package_id.clone(),
            record.milestone_bindings.clone(),
        );
        Ok(())
    }
    fn finish(self) -> Result<WorkPackageSpecFrontierReadinessV1, WorkPackageSpecErrorV1> {
        if self.current_work_package_specs.len() != self.current_ids.len() {
            return Err(WorkPackageSpecErrorV1::upstream("frontier_incomplete"));
        }
        let mut current_work_package_specs = self.current_work_package_specs;
        let mut stats = self.stats;
        current_work_package_specs.sort_by_cached_key(json_bytes);
        let mut binding_index = BTreeMap::<Sha256Digest, Vec<Sha256Digest>>::new();
        for bindings in self.bindings.values() {
            for binding in bindings {
                stats.frontier_binding_visits = checked_inc(stats.frontier_binding_visits)?;
                binding_index
                    .entry(binding.definition_id.clone())
                    .or_default()
                    .push(binding.binding_root.clone());
            }
        }
        let mut covered_definition_bindings = Vec::new();
        for definition in &self.context.coverage.definitions {
            let relevant = definition.discharge_required
                && definition
                    .candidate_work_package_ids
                    .iter()
                    .any(|work_package_id| self.current_ids.binary_search(work_package_id).is_ok());
            if !relevant {
                continue;
            }
            stats.frontier_definition_visits = checked_inc(stats.frontier_definition_visits)?;
            let mut roots = binding_index.remove(&definition.id).unwrap_or_default();
            roots.sort_by_cached_key(json_bytes);
            roots.dedup();
            if roots.is_empty() {
                return Err(WorkPackageSpecErrorV1::local(
                    WorkPackageSpecErrorCodeV1::FrontierDefinitionUncovered,
                    Some(WorkPackageSpecObjectKeyV1::Definition(Some(json_value(
                        &definition.id,
                    )))),
                ));
            }
            covered_definition_bindings.push(DefinitionCoverageRowV1 {
                definition_id: definition.id.clone(),
                binding_roots: roots,
            });
        }
        covered_definition_bindings.sort_by_cached_key(json_bytes);
        let mut output = WorkPackageSpecFrontierReadinessV1 {
            plan_ref: self.context.plan_ref().clone(),
            plan_semantic_digest: self.context.provenance.plan_semantic_digest.clone(),
            plan_provenance_root: self.context.provenance.root.clone(),
            current_work_package_specs,
            covered_definition_bindings,
            frontier_root: Sha256Digest::zero(),
            stats,
        };
        output.frontier_root = roots::frontier_root(
            &self.context.provenance,
            &output.current_work_package_specs,
            &output.covered_definition_bindings,
        )?;
        output.stats.finish()?;
        Ok(output)
    }
}
