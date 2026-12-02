use super::compiler::{
    CaptureFacts, build_obligation, normalize_declaration, typed_paths, validate_class,
};
use super::*;
use crate::attempt::AttemptReadinessV1;
use crate::work_package_spec::{WorkPackageSpecReadinessV1, WorkPackageSpecSemanticRevisionV1};
use keelume_model::WorkPackageSpecRef;
use keelume_model::artifact::PublishedArtifact;
use keelume_model::{DeclarationState, ProjectId};

/// Caller-acquired original owner values. This collection is not an authority proof.
/// Preparation checks its bindings again; merely assembling this struct grants nothing.
pub struct EvidenceCaptureObservationsV1<'a> {
    pub last_event_sequence: u64,
    pub project_id: &'a ProjectId,
    pub facts: EvidenceWorkPackageFactsV1<'a>,
    pub artifact: &'a PublishedArtifact,
    pub work_package_readiness: &'a WorkPackageSpecReadinessV1,
    pub attempt_readiness: Option<&'a AttemptReadinessV1>,
    pub read_entries: &'a [EvidenceInputEntryV1],
    pub environment: &'a EvidenceEnvironmentV1,
    pub toolchain: &'a EvidenceToolchainV1,
}
pub(super) fn compile_capture(
    request: &EvidenceRecordRequestV1,
    observed: EvidenceCaptureObservationsV1<'_>,
) -> Result<CaptureFacts, EvidenceErrorV1> {
    let mut scratch = EvidenceStatsV1::default();
    let stats = &mut scratch;
    let work_package_id = &request.work_package_id;
    let attempt_id = &request.attempt_id;
    let declaration = normalize_declaration(request.observation.input_declaration.clone())?;
    // Load the two upstream projections once, then apply the normative WorkPackageSpec
    // validation before any mutable Attempt-state/fixed-diff rejection.
    let facts = observed.facts;
    let work_package_record =
        EvidenceCompiler::capture_artifact_reference(work_package_id, attempt_id, facts)?;
    let work_package_spec_ref = work_package_record.work_package_spec_ref().clone();
    let artifact = observed.artifact;
    let work_package_spec = EvidenceCompiler::validate_capture_artifact(
        work_package_id,
        work_package_record,
        artifact,
    )?;
    let readiness = observed.work_package_readiness;
    // A sealed readiness can still belong to another legitimate store with the
    // same WorkPackageSpecRef. Bind it to this supplied approved record and artifact;
    // do not equate its source root with an Attempt's carried/effective root.
    if readiness.work_package_spec_ref() != &work_package_spec_ref
        || readiness.work_package_id() != work_package_id
        || readiness.plan_ref() != work_package_record.plan_ref()
        || readiness.work_package_spec_semantic_digest() != work_package_record.semantic_digest()
        || readiness.work_package_spec_semantic_digest() != &artifact.reference.semantic_digest
        || readiness.approved_record_root() != work_package_record.record_root()
        || Some(readiness.approval_authorization_root())
            != work_package_record.approval_authorization_root().as_ref()
    {
        return Err(work_package_spec_not_approved(&work_package_spec_ref));
    }

    let (attempt_record, capture_state, implementation_commit) =
        EvidenceCompiler::capture_attempt(work_package_id, attempt_id, observed.project_id, facts)?;
    let fixed = attempt_record
        .fixed_diff()
        .as_ref()
        .ok_or_else(|| attempt_not_fixed(attempt_id))?;
    let obligation = EvidenceCompiler::capture_obligation(
        request,
        work_package_spec,
        &work_package_spec_ref,
        facts.work_package_spec.ok_or_else(upstream)?,
        stats,
    )?;
    let attempt_readiness_root = match capture_state {
        EvidenceAttemptCaptureStateV1::ReviewPending => None,
        EvidenceAttemptCaptureStateV1::Accepted => {
            let readiness = observed
                .attempt_readiness
                .ok_or_else(|| attempt_not_fixed(attempt_id))?;
            if readiness.attempt_id() != attempt_id
                || readiness.work_package_spec_ref() != &work_package_spec_ref
                || readiness.fixed_diff_root() != fixed.root()
                // A fixed diff may have different accepted review histories;
                // the sealed readiness producer also binds the accepted record.
                || readiness.accepted_record_root() != attempt_record.record_root()
            {
                return Err(attempt_not_fixed(attempt_id));
            }
            Some(readiness.readiness_root().clone())
        }
    };
    let read_entries = observed.read_entries.to_vec();
    let paths = typed_paths(&declaration)?;
    if paths.len() != read_entries.len()
        || paths
            .iter()
            .zip(&read_entries)
            .any(|(path, entry)| path != entry.path())
    {
        return Err(EvidenceErrorV1::store(
            EvidenceErrorCodeV1::GitObjectMismatch,
        ));
    }
    let external_input_roots = declaration
        .external_inputs
        .iter()
        .map(roots::external_input)
        .collect::<Result<Vec<_>, _>>()?;
    let input_entry_roots = read_entries
        .iter()
        .map(roots::input_entry)
        .collect::<Result<Vec<_>, _>>()?;
    let read_set_root = roots::read_set(&input_entry_roots, &external_input_roots)?;
    let environment = observed.environment.clone();
    let toolchain = observed.toolchain.clone();
    let environment_root = roots::environment(&environment)?;
    let toolchain_root = roots::toolchain(&toolchain)?;
    let policy_root = roots::policy()?;
    let input_closure_root = roots::input_closure(
        obligation.obligation_root(),
        &read_set_root,
        &environment_root,
        &toolchain_root,
        &policy_root,
    )?;
    Ok(CaptureFacts {
        work_package_spec_ref,
        work_package_spec_raw_digest: artifact.reference.raw_digest.clone(),
        work_package_spec_semantic_digest: artifact.reference.semantic_digest.clone(),
        work_package_spec_readiness_root: readiness.readiness_root().clone(),
        obligation,
        attempt_state: capture_state,
        attempt_record_root: attempt_record.record_root().clone(),
        attempt_readiness_root,
        fixed_diff_root: fixed.root().clone(),
        implementation_commit: implementation_commit.clone(),
        workspace_receipt_root: attempt_record.workspace_receipt_root().clone(),
        environment,
        environment_root,
        toolchain,
        toolchain_root,
        policy_root,
        declaration,
        read_entries,
        external_input_roots,
        read_set_root,
        input_closure_root,
    })
}
fn upstream() -> EvidenceErrorV1 {
    EvidenceErrorV1::store(EvidenceErrorCodeV1::UpstreamError)
}

fn attempt_not_fixed(attempt_id: &keelume_model::AttemptId) -> EvidenceErrorV1 {
    EvidenceErrorV1::new(
        EvidenceErrorCodeV1::AttemptNotFixed,
        Some(EvidenceErrorObjectV1::Attempt(
            attempt_id.as_str().to_owned(),
        )),
    )
}

fn attempt_mismatch(attempt_id: &keelume_model::AttemptId) -> EvidenceErrorV1 {
    EvidenceErrorV1::new(
        EvidenceErrorCodeV1::AttemptWorkPackageSpecMismatch,
        Some(EvidenceErrorObjectV1::Attempt(
            attempt_id.as_str().to_owned(),
        )),
    )
}

fn work_package_spec_label(reference: &WorkPackageSpecRef) -> String {
    format!(
        "{}@{}",
        reference.work_package_id.as_str(),
        reference.revision.get()
    )
}

fn work_package_spec_not_approved(reference: &WorkPackageSpecRef) -> EvidenceErrorV1 {
    EvidenceErrorV1::new(
        EvidenceErrorCodeV1::WorkPackageSpecNotApproved,
        Some(EvidenceErrorObjectV1::WorkPackageSpec(
            work_package_spec_label(reference),
        )),
    )
}

fn work_package_spec_artifact(reference: &WorkPackageSpecRef) -> EvidenceErrorV1 {
    EvidenceErrorV1::new(
        EvidenceErrorCodeV1::WorkPackageSpecArtifactMismatch,
        Some(EvidenceErrorObjectV1::WorkPackageSpec(
            work_package_spec_label(reference),
        )),
    )
}

fn definition_not_found(id: &keelume_model::VerificationId) -> EvidenceErrorV1 {
    EvidenceErrorV1::new(
        EvidenceErrorCodeV1::DefinitionNotFound,
        Some(EvidenceErrorObjectV1::Verification(id.as_str().to_owned())),
    )
}

impl EvidenceCompiler {
    pub fn capture_artifact_reference<'a>(
        work_package_id: &keelume_model::WorkPackageId,
        attempt_id: &keelume_model::AttemptId,
        facts: EvidenceWorkPackageFactsV1<'a>,
    ) -> Result<&'a crate::work_package_spec::WorkPackageSpecRevisionRecordV1, EvidenceErrorV1>
    {
        if facts.attempt_project_id != facts.work_package_spec_project_id {
            return Err(upstream());
        }
        let attempt_record = facts
            .attempt
            .filter(|record| &record.attempt().id == attempt_id)
            .ok_or_else(|| attempt_not_fixed(attempt_id))?;
        let attempt = attempt_record.attempt();
        let work_package_spec_ref = attempt.work_package_spec.clone();
        let revision = facts
            .work_package_spec
            .filter(|revision| {
                revision.record().work_package_spec_ref() == &work_package_spec_ref
                    && &revision.record().work_package_spec_ref().work_package_id == work_package_id
            })
            .ok_or_else(|| work_package_spec_not_approved(&work_package_spec_ref))?;
        let work_package_record = revision.record();
        if work_package_record.state() != DeclarationState::Approved
            || !revision.is_latest_approved()
            || revision.project_id() != facts.work_package_spec_project_id
        {
            return Err(work_package_spec_not_approved(&work_package_spec_ref));
        }
        Ok(work_package_record)
    }
    pub fn validate_capture_artifact<'a>(
        work_package_id: &keelume_model::WorkPackageId,
        work_package_record: &crate::work_package_spec::WorkPackageSpecRevisionRecordV1,
        artifact: &'a PublishedArtifact,
    ) -> Result<&'a keelume_model::WorkPackageSpecRevision, EvidenceErrorV1> {
        let work_package_spec_ref = work_package_record.work_package_spec_ref();
        if artifact.reference != *work_package_record.artifact_ref()
            || artifact.reference.semantic_digest != *work_package_record.semantic_digest()
        {
            return Err(work_package_spec_artifact(&work_package_spec_ref));
        }
        let work_package_spec = super::compiler::checked_work_package_artifact(
            artifact,
            work_package_record.artifact_ref(),
            work_package_spec_ref,
        )
        .map_err(|_| work_package_spec_artifact(work_package_spec_ref))?;
        if work_package_spec.work_package_id != *work_package_id
            || work_package_spec.revision != work_package_spec_ref.revision
            || work_package_spec.state != DeclarationState::Approved
        {
            return Err(work_package_spec_artifact(&work_package_spec_ref));
        }
        Ok(work_package_spec)
    }
    pub fn capture_attempt<'a>(
        work_package_id: &keelume_model::WorkPackageId,
        attempt_id: &keelume_model::AttemptId,
        project_id: &ProjectId,
        facts: EvidenceWorkPackageFactsV1<'a>,
    ) -> Result<
        (
            &'a crate::attempt::AttemptRecordV1,
            EvidenceAttemptCaptureStateV1,
            &'a keelume_model::GitCommitId,
        ),
        EvidenceErrorV1,
    > {
        if facts.attempt_project_id != project_id {
            return Err(attempt_mismatch(attempt_id));
        }
        let attempt_record = facts.attempt.ok_or_else(|| attempt_not_fixed(attempt_id))?;
        let attempt = attempt_record.attempt();
        let capture_state =
            model::capture_state(attempt.state).ok_or_else(|| attempt_not_fixed(attempt_id))?;
        if attempt.project_id != *project_id
            || &attempt.work_package_spec.work_package_id != work_package_id
            || &attempt.id != attempt_id
        {
            return Err(attempt_mismatch(attempt_id));
        }
        let fixed = attempt_record
            .fixed_diff()
            .as_ref()
            .ok_or_else(|| attempt_not_fixed(attempt_id))?;
        let implementation_commit = attempt
            .implementation_commit
            .as_ref()
            .ok_or_else(|| attempt_not_fixed(attempt_id))?;
        if fixed.attempt_id() != attempt_id
            || fixed.project_id() != &attempt.project_id
            || fixed.work_package_spec_ref() != &attempt.work_package_spec
            || fixed.implementation_commit() != implementation_commit
            || attempt_record.fixed_diff_root().as_ref() != Some(fixed.root())
            || fixed.workspace_receipt_root() != attempt_record.workspace_receipt_root()
            || fixed.work_package_spec_readiness_root()
                != attempt_record.work_package_spec_readiness_root()
        {
            return Err(attempt_mismatch(attempt_id));
        }

        Ok((attempt_record, capture_state, implementation_commit))
    }
    pub fn capture_obligation(
        request: &EvidenceRecordRequestV1,
        work_package_spec: &keelume_model::WorkPackageSpecRevision,
        work_package_spec_ref: &WorkPackageSpecRef,
        revision: &WorkPackageSpecSemanticRevisionV1,
        stats: &mut EvidenceStatsV1,
    ) -> Result<EvidenceVerificationObligationV1, EvidenceErrorV1> {
        let work_package_id = &request.work_package_id;
        let verification_id = &request.verification_id;
        let declaration = normalize_declaration(request.observation.input_declaration.clone())?;
        let definition = work_package_spec
            .verifications
            .iter()
            .find(|definition| definition.id == *verification_id)
            .ok_or_else(|| definition_not_found(verification_id))?;
        validate_class(definition.tier, declaration.class, verification_id)?;
        let semantic_witness_roots = (revision.record().work_package_spec_ref()
            == work_package_spec_ref)
            .then(|| revision.roots().get(verification_id))
            .flatten()
            .ok_or_else(upstream)?;
        let obligation = build_obligation(
            work_package_id,
            definition,
            &work_package_spec.acceptance,
            semantic_witness_roots,
            revision
                .plan_dependencies()
                .get(verification_id)
                .ok_or_else(upstream)?,
            stats,
        )?;
        Ok(obligation)
    }
}
