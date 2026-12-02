use std::collections::{BTreeMap, BTreeSet};

use super::compiler::{build_obligation, validate_class};
use super::*;
use crate::attempt::AttemptRecordV1;
use crate::work_package_spec::WorkPackageSpecSemanticRevisionV1;
use keelume_model::artifact::{ArtifactRef, PublishedArtifact};
use keelume_model::{
    AttemptId, GitCommitId, ProjectId, Sha256Digest, VerificationDefinition, VerificationId,
    WorkPackageId, WorkPackageSpecRef,
};

/// Exact owner records, never a fabricated partial Full state. These are
/// observations: Evidence still checks project, selection and fixed-diff policy.
#[derive(Clone, Copy)]
pub struct EvidenceWorkPackageFactsV1<'a> {
    pub attempt_project_id: &'a ProjectId,
    pub attempt: Option<&'a AttemptRecordV1>,
    pub work_package_spec_project_id: &'a ProjectId,
    pub work_package_spec: Option<&'a WorkPackageSpecSemanticRevisionV1>,
}

/// Borrowed acquisition observations, not a current-workspace or approval proof.
pub struct EvidenceQueryObservationsV1<'a> {
    pub facts: EvidenceWorkPackageFactsV1<'a>,
    pub artifact: &'a PublishedArtifact,
    pub environment: &'a EvidenceEnvironmentV1,
    pub toolchain: &'a EvidenceToolchainV1,
}

/// Complete checked query inputs. No public constructor or mutable proof fields.
pub struct EvidenceQueryBasisV1 {
    project_id: ProjectId,
    pub(super) work_package_spec_ref: WorkPackageSpecRef,
    pub(super) definitions: Vec<VerificationDefinition>,
    acceptance: Vec<keelume_model::AcceptanceCriterion>,
    semantic_witness_roots: BTreeMap<VerificationId, Vec<Sha256Digest>>,
    plan_dependencies:
        BTreeMap<VerificationId, crate::work_package_spec::VerificationPlanDependencyV1>,
    pub(super) implementation_commit: GitCommitId,
    environment_root: Sha256Digest,
    toolchain_root: Sha256Digest,
    policy_root: Sha256Digest,
}

/// Complete, ordered Evidence descriptors, with no historical record bodies.
/// Indexed restoration must qualify the complete descriptor universe before
/// producing this same owner input; a scoped lookup is not sufficient.
pub struct EvidenceRecordSetV1 {
    pub(super) records: Vec<(u64, EvidenceRecordSummaryV1)>,
    pub(super) state_root: Sha256Digest,
}

impl EvidenceRecordSetV1 {
    pub fn records(&self) -> impl ExactSizeIterator<Item = (u64, &EvidenceRecordSummaryV1)> {
        self.records
            .iter()
            .map(|(sequence, summary)| (*sequence, summary))
    }
    pub fn state_root(&self) -> &Sha256Digest {
        &self.state_root
    }
}

impl EvidenceCompiler {
    pub fn record_summaries(
        state: &EvidenceStateV1,
        sequences: &[u64],
    ) -> Result<EvidenceRecordSetV1, EvidenceErrorV1> {
        if state.records().len() != sequences.len()
            || sequences.first().is_some_and(|sequence| *sequence == 0)
            || sequences.windows(2).any(|pair| pair[0] >= pair[1])
        {
            return Err(upstream());
        }
        Ok(EvidenceRecordSetV1 {
            records: sequences
                .iter()
                .zip(state.records())
                .map(|(sequence, record)| (*sequence, EvidenceRecordSummaryV1::from_record(record)))
                .collect(),
            state_root: state.state_root().clone(),
        })
    }

    pub fn query_artifact_reference<'a>(
        work_package_id: &WorkPackageId,
        attempt_id: &AttemptId,
        facts: EvidenceWorkPackageFactsV1<'a>,
    ) -> Result<&'a ArtifactRef, EvidenceErrorV1> {
        let (revision, _) = policy::query_binding(work_package_id, attempt_id, facts)?;
        let record = revision.record();
        Ok(record.artifact_ref())
    }

    /// Preserve the original read-after-artifact, before-environment rejection point.
    /// This does not issue a query basis; prepare_query repeats all source checks.
    pub fn validate_query_source(
        work_package_id: &WorkPackageId,
        attempt_id: &AttemptId,
        facts: EvidenceWorkPackageFactsV1<'_>,
        artifact: &PublishedArtifact,
    ) -> Result<(), EvidenceErrorV1> {
        let (revision, _) = policy::query_binding(work_package_id, attempt_id, facts)?;
        let record = revision.record();
        if &artifact.reference != record.artifact_ref() {
            return Err(upstream());
        }
        super::compiler::checked_work_package_artifact(
            artifact,
            record.artifact_ref(),
            record.work_package_spec_ref(),
        )
        .map_err(|_| upstream())?;
        policy::query_specification(artifact.payload.clone(), revision)?;
        Ok(())
    }

    pub fn prepare_query(
        work_package_id: &WorkPackageId,
        attempt_id: &AttemptId,
        observed: EvidenceQueryObservationsV1<'_>,
    ) -> Result<EvidenceQueryBasisV1, EvidenceErrorV1> {
        let (revision, implementation_commit) =
            policy::query_binding(work_package_id, attempt_id, observed.facts)?;
        let record = revision.record();
        if &observed.artifact.reference != record.artifact_ref() {
            return Err(upstream());
        }
        super::compiler::checked_work_package_artifact(
            observed.artifact,
            record.artifact_ref(),
            record.work_package_spec_ref(),
        )
        .map_err(|_| upstream())?;
        let specification =
            policy::query_specification(observed.artifact.payload.clone(), revision)?;
        Ok(EvidenceQueryBasisV1 {
            project_id: observed.facts.attempt_project_id.clone(),
            work_package_spec_ref: record.work_package_spec_ref().clone(),
            definitions: specification.definitions,
            acceptance: specification.acceptance,
            semantic_witness_roots: specification.semantic_witness_roots,
            plan_dependencies: specification.plan_dependencies,
            implementation_commit: implementation_commit.clone(),
            environment_root: roots::environment(observed.environment)?,
            toolchain_root: roots::toolchain(observed.toolchain)?,
            policy_root: roots::policy()?,
        })
    }
}

impl EvidenceQueryBasisV1 {
    pub fn definitions(&self) -> &[VerificationDefinition] {
        &self.definitions
    }
    pub fn work_package_spec_ref(&self) -> &WorkPackageSpecRef {
        &self.work_package_spec_ref
    }
    pub fn implementation_commit(&self) -> &GitCommitId {
        &self.implementation_commit
    }

    fn definition(&self, id: &VerificationId) -> Result<&VerificationDefinition, EvidenceErrorV1> {
        self.definitions
            .iter()
            .find(|definition| &definition.id == id)
            .ok_or_else(upstream)
    }

    /// This check belongs before the definition's Git reads. Counters retain their
    /// original logical accounting point; completion recomputes the obligation privately.
    pub fn preflight_definition(
        &self,
        id: &VerificationId,
        declaration: &EvidenceInputDeclarationV1,
        stats: &mut EvidenceStatsV1,
    ) -> Result<Option<EvidenceReuseDecisionV1>, EvidenceErrorV1> {
        let declaration = EvidenceCompiler::normalize_declaration(declaration.clone())?;
        if &declaration.verification_id != id {
            return Err(upstream());
        }
        let definition = self.definition(id)?;
        validate_class(definition.tier, declaration.class, id)?;
        if declaration.class == EvidenceClassV1::Runtime {
            return policy::fresh(id, EvidenceReuseReasonV1::Runtime).map(Some);
        }
        if declaration.class == EvidenceClassV1::Packaging {
            return policy::fresh(id, EvidenceReuseReasonV1::Packaging).map(Some);
        }
        let semantic = self.semantic_witness_roots.get(id).ok_or_else(upstream)?;
        build_obligation(
            &self.work_package_spec_ref.work_package_id,
            definition,
            &self.acceptance,
            semantic,
            self.plan_dependencies.get(id).ok_or_else(upstream)?,
            stats,
        )?;
        Ok(None)
    }

    pub fn evaluate_definition(
        &self,
        id: &VerificationId,
        declaration: &EvidenceInputDeclarationV1,
        entries: &[EvidenceInputEntryV1],
        records: &EvidenceRecordSetV1,
        stats: &mut EvidenceStatsV1,
    ) -> Result<EvidenceReuseDecisionV1, EvidenceErrorV1> {
        let declaration = EvidenceCompiler::normalize_declaration(declaration.clone())?;
        if &declaration.verification_id != id
            || records
                .records()
                .any(|(_, record)| record.project_id() != &self.project_id)
        {
            return Err(upstream());
        }
        let mut scratch = EvidenceStatsV1::default();
        if let Some(decision) = self.preflight_definition(id, &declaration, &mut scratch)? {
            return Ok(decision);
        }
        let paths = super::compiler::typed_paths(&declaration)?;
        if paths.len() != entries.len()
            || paths
                .iter()
                .zip(entries)
                .any(|(path, entry)| path != entry.path())
        {
            return Err(upstream());
        }
        let obligation = build_obligation(
            &self.work_package_spec_ref.work_package_id,
            self.definition(id)?,
            &self.acceptance,
            self.semantic_witness_roots.get(id).ok_or_else(upstream)?,
            self.plan_dependencies.get(id).ok_or_else(upstream)?,
            &mut scratch,
        )?;
        let entry_roots = entries
            .iter()
            .map(roots::input_entry)
            .collect::<Result<Vec<_>, _>>()?;
        let external_roots = declaration
            .external_inputs
            .iter()
            .map(roots::external_input)
            .collect::<Result<Vec<_>, _>>()?;
        let read_set_root = roots::read_set(&entry_roots, &external_roots)?;
        policy::select_candidate(
            id,
            &records.records,
            &self.work_package_spec_ref.work_package_id,
            obligation.obligation_root(),
            &self.policy_root,
            &read_set_root,
            &self.environment_root,
            &self.toolchain_root,
            stats,
        )
    }

    pub fn missing_input(
        &self,
        id: &VerificationId,
    ) -> Result<EvidenceReuseDecisionV1, EvidenceErrorV1> {
        self.definition(id)?;
        policy::fresh(id, EvidenceReuseReasonV1::InputClosure)
    }

    pub fn complete_plan(
        self,
        inputs: &[EvidenceInputDeclarationV1],
        observed: &BTreeMap<VerificationId, Vec<EvidenceInputEntryV1>>,
        records: &EvidenceRecordSetV1,
        stats: EvidenceStatsV1,
    ) -> Result<EvidenceVerificationPlanV1, EvidenceErrorV1> {
        let declarations = EvidenceCompiler::normalize_query_inputs(inputs, &self.definitions)?;
        let mut classes = BTreeMap::new();
        let mut decisions = BTreeMap::new();
        let mut scratch = EvidenceStatsV1::default();
        for definition in &self.definitions {
            let (class, decision) = if let Some(declaration) = declarations.get(&definition.id) {
                let entries = observed
                    .get(&definition.id)
                    .map(Vec::as_slice)
                    .ok_or_else(upstream)?;
                (
                    declaration.class,
                    self.evaluate_definition(
                        &definition.id,
                        declaration,
                        entries,
                        records,
                        &mut scratch,
                    )?,
                )
            } else {
                (
                    policy::default_class(definition.tier),
                    self.missing_input(&definition.id)?,
                )
            };
            classes.insert(definition.id.clone(), class);
            decisions.insert(definition.id.clone(), decision);
        }
        policy::assemble_plan(
            &self.work_package_spec_ref.work_package_id,
            self.work_package_spec_ref.clone(),
            &classes,
            &decisions,
            stats,
        )
    }
}

fn upstream() -> EvidenceErrorV1 {
    EvidenceErrorV1::store(EvidenceErrorCodeV1::UpstreamError)
}

impl EvidenceCompiler {
    pub fn normalize_query_inputs(
        inputs: &[EvidenceInputDeclarationV1],
        definitions: &[VerificationDefinition],
    ) -> Result<BTreeMap<VerificationId, EvidenceInputDeclarationV1>, EvidenceErrorV1> {
        let known = definitions
            .iter()
            .map(|definition| definition.id.clone())
            .collect::<BTreeSet<_>>();
        let mut values = BTreeMap::new();
        for input in inputs {
            let input = super::compiler::normalize_declaration(input.clone())?;
            if !known.contains(&input.verification_id) {
                return Err(EvidenceErrorV1::new(
                    EvidenceErrorCodeV1::DefinitionNotFound,
                    Some(EvidenceErrorObjectV1::Verification(
                        input.verification_id.as_str().to_owned(),
                    )),
                ));
            }
            if values
                .insert(input.verification_id.clone(), input.clone())
                .is_some()
            {
                return Err(EvidenceErrorV1::new(
                    EvidenceErrorCodeV1::DefinitionMismatch,
                    Some(EvidenceErrorObjectV1::Verification(
                        input.verification_id.as_str().to_owned(),
                    )),
                ));
            }
        }
        Ok(values)
    }
}
