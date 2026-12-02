use super::*;
use keelume_model::canonical::CanonicalPayload;
use keelume_model::event::EventReceipt;
use keelume_model::{
    ObjectRef, Sha256Digest, ValidatedText, VerificationDefinition, VerificationTier,
    WorkPackageId, WorkPackageSpecRef,
};
use std::collections::BTreeMap;

/// Full bodies and checked descriptors share the exact latest-per-key rule and
/// byte ordering. Indices refer to the caller's complete canonical order.
pub(super) fn current_indices<'a>(
    keys: impl Iterator<Item = (&'a WorkPackageId, &'a keelume_model::VerificationId)>,
) -> Vec<usize> {
    let mut latest = BTreeMap::new();
    for (index, (work_package, verification)) in keys.enumerate() {
        latest.insert(
            (
                work_package.as_str().as_bytes(),
                verification.as_str().as_bytes(),
            ),
            index,
        );
    }
    latest.into_values().collect()
}

pub(super) fn current_projection(
    records: Vec<EvidenceRecordV1>,
    mut stats: EvidenceStatsV1,
) -> Result<EvidenceCurrentProjectionV1, EvidenceErrorV1> {
    let rows = records
        .into_iter()
        .map(|record| EvidenceCurrentRowV1 {
            work_package_id: record.manifest.work_package_id.clone(),
            verification_id: record.manifest.verification_id.clone(),
            record_root: record.record_root.clone(),
            record,
        })
        .collect::<Vec<_>>();
    let current_root = roots::current(&rows)?;
    stats.finish()?;
    Ok(EvidenceCurrentProjectionV1 {
        schema_version: 1,
        rows,
        current_root,
        stats,
    })
}

pub(crate) struct CaptureFacts {
    pub work_package_spec_ref: WorkPackageSpecRef,
    pub work_package_spec_raw_digest: Sha256Digest,
    pub work_package_spec_semantic_digest: Sha256Digest,
    pub work_package_spec_readiness_root: Sha256Digest,
    pub obligation: EvidenceVerificationObligationV1,
    pub attempt_state: EvidenceAttemptCaptureStateV1,
    pub attempt_record_root: Sha256Digest,
    pub attempt_readiness_root: Option<Sha256Digest>,
    pub fixed_diff_root: Sha256Digest,
    pub implementation_commit: keelume_model::GitCommitId,
    pub workspace_receipt_root: Sha256Digest,
    pub environment: EvidenceEnvironmentV1,
    pub environment_root: Sha256Digest,
    pub toolchain: EvidenceToolchainV1,
    pub toolchain_root: Sha256Digest,
    pub policy_root: Sha256Digest,
    pub declaration: EvidenceInputDeclarationV1,
    pub read_entries: Vec<super::EvidenceInputEntryV1>,
    pub external_input_roots: Vec<Sha256Digest>,
    pub read_set_root: Sha256Digest,
    pub input_closure_root: Sha256Digest,
}

/// Pure Evidence compilation; acquired observations do not certify I/O freshness.
#[derive(Clone, Copy, Debug, Default)]
pub struct EvidenceCompiler;

/// Complete checked event content, not an append receipt. Only Store appends it.
pub struct PreparedEvidenceRecordV1 {
    expected_sequence: u64,
    record: EvidenceRecordV1,
    request: EvidenceRecordRequestV1,
    request_digest: Sha256Digest,
    resulting_state_root: Sha256Digest,
    payload: CanonicalPayload,
}

impl EvidenceCompiler {
    /// Normalize and encode a complete request before workspace/retry checks.
    /// This preserves the acquisition shell's original validation order; it
    /// does not prepare an event or grant append authority.
    pub fn validate_record_request(
        request: EvidenceRecordRequestV1,
    ) -> Result<EvidenceRecordRequestV1, EvidenceErrorV1> {
        let request = normalize_request(request)?;
        let _request_digest = roots::request(&request)?;
        Ok(request)
    }

    pub fn normalize_request(
        request: EvidenceRecordRequestV1,
    ) -> Result<EvidenceRecordRequestV1, EvidenceErrorV1> {
        normalize_request(request)
    }
    pub fn normalize_declaration(
        declaration: EvidenceInputDeclarationV1,
    ) -> Result<EvidenceInputDeclarationV1, EvidenceErrorV1> {
        normalize_declaration(declaration)
    }
    pub fn input_paths(
        declaration: &EvidenceInputDeclarationV1,
    ) -> Result<Vec<keelume_model::RepoRelativePath>, EvidenceErrorV1> {
        typed_paths(declaration)
    }
    pub fn default_class(tier: VerificationTier) -> EvidenceClassV1 {
        policy::default_class(tier)
    }
    pub fn finish_state(mut state: EvidenceStateV1) -> Result<EvidenceStateV1, EvidenceErrorV1> {
        state.stats.finish()?;
        Ok(state)
    }
    pub fn current(state: EvidenceStateV1) -> Result<EvidenceCurrentProjectionV1, EvidenceErrorV1> {
        let indices = current_indices(state.records.iter().map(|record| {
            (
                &record.manifest.work_package_id,
                &record.manifest.verification_id,
            )
        }));
        current_projection(
            indices
                .into_iter()
                .map(|index| state.records[index].clone())
                .collect(),
            state.stats,
        )
    }
    pub fn history(state: EvidenceStateV1) -> Result<EvidenceHistoryProjectionV1, EvidenceErrorV1> {
        let records = state.records;
        let record_roots = records
            .iter()
            .map(|record| record.record_root.clone())
            .collect::<Vec<_>>();
        let history_root = roots::history(&record_roots)?;
        let mut stats = state.stats;
        stats.finish()?;
        Ok(EvidenceHistoryProjectionV1 {
            schema_version: 1,
            records,
            record_roots,
            history_root,
            stats,
        })
    }
    pub fn prepare_record(
        state: &EvidenceStateV1,
        operation_id: Sha256Digest,
        request: EvidenceRecordRequestV1,
        observed: EvidenceCaptureObservationsV1<'_>,
    ) -> Result<PreparedEvidenceRecordV1, EvidenceErrorV1> {
        let rows = state
            .records
            .iter()
            .map(|record| {
                (
                    &record.manifest.evidence_id,
                    &record.manifest.project_id,
                    &record.record_root,
                )
            })
            .collect::<Vec<_>>();
        Self::prepare_record_history(&state.state_root, &rows, operation_id, request, observed)
    }

    /// Same capture policy and event construction as Full. The complete sealed
    /// descriptor set replaces historical bodies, never current authorization.
    pub fn prepare_record_from_summaries(
        records: &EvidenceRecordSetV1,
        operation_id: Sha256Digest,
        request: EvidenceRecordRequestV1,
        observed: EvidenceCaptureObservationsV1<'_>,
    ) -> Result<PreparedEvidenceRecordV1, EvidenceErrorV1> {
        let rows = records
            .records()
            .map(|(_, record)| {
                (
                    record.evidence_id(),
                    record.project_id(),
                    record.record_root(),
                )
            })
            .collect::<Vec<_>>();
        Self::prepare_record_history(records.state_root(), &rows, operation_id, request, observed)
    }

    fn prepare_record_history(
        state_root: &Sha256Digest,
        records: &[(
            &keelume_model::EvidenceId,
            &keelume_model::ProjectId,
            &Sha256Digest,
        )],
        operation_id: Sha256Digest,
        request: EvidenceRecordRequestV1,
        observed: EvidenceCaptureObservationsV1<'_>,
    ) -> Result<PreparedEvidenceRecordV1, EvidenceErrorV1> {
        let request = normalize_request(request)?;
        if request.project_id != *observed.project_id
            || records
                .iter()
                .any(|(_, project, _)| *project != observed.project_id)
        {
            return Err(EvidenceErrorV1::new(
                EvidenceErrorCodeV1::WorkspaceMismatch,
                Some(EvidenceErrorObjectV1::Workspace("canonical".to_owned())),
            ));
        }
        let last_sequence = observed.last_event_sequence;
        let facts = super::capture::compile_capture(&request, observed)?;
        let request_digest = roots::request(&request)?;
        if &request.expected_state_root != state_root {
            return Err(EvidenceErrorV1::new(
                EvidenceErrorCodeV1::StaleState,
                Some(EvidenceErrorObjectV1::Evidence(
                    request.evidence_id.as_str().to_owned(),
                )),
            ));
        }
        if request.observation.input_declaration.verification_id != request.verification_id {
            return Err(EvidenceErrorV1::new(
                EvidenceErrorCodeV1::ObservationMismatch,
                Some(EvidenceErrorObjectV1::Evidence(
                    request.evidence_id.as_str().to_owned(),
                )),
            ));
        }
        if !request
            .observation
            .input_declaration
            .external_inputs
            .is_empty()
            && request.observation.declared_hermeticity == EvidenceHermeticityV1::Hermetic
        {
            return Err(EvidenceErrorV1::new(
                EvidenceErrorCodeV1::HermeticPolicyMismatch,
                Some(EvidenceErrorObjectV1::Environment("policy".to_owned())),
            ));
        }
        if records.iter().any(|(id, _, _)| **id == request.evidence_id) {
            return Err(EvidenceErrorV1::new(
                EvidenceErrorCodeV1::ObservationMismatch,
                Some(EvidenceErrorObjectV1::Evidence(
                    request.evidence_id.as_str().to_owned(),
                )),
            ));
        }

        let observation_root = roots::observation_input(&request.observation)?;
        let observation = EvidenceObservationV1 {
            schema_version: 1,
            result: request.observation.result,
            exit_code: request.observation.exit_code,
            output_digest: request.observation.output_digest.clone(),
            observation: request.observation.observation.clone(),
            declared_hermeticity: request.observation.declared_hermeticity,
            input_declaration: facts.declaration.clone(),
            observation_root: observation_root.clone(),
        };
        if roots::observation(&observation)? != observation_root {
            return Err(EvidenceErrorV1::new(
                EvidenceErrorCodeV1::ObservationMismatch,
                Some(EvidenceErrorObjectV1::Evidence(
                    request.evidence_id.as_str().to_owned(),
                )),
            ));
        }
        let command = EvidenceCommandEnvelopeV1 {
            schema_version: 1,
            action: wire::ACTION.to_owned(),
            operation_id: operation_id.clone(),
            request: request.clone(),
            request_digest: request_digest.clone(),
        };
        let command_root = roots::command(&command)?;
        let mut quote = EvidenceQuoteV1 {
            schema_version: 1,
            request_digest: request_digest.clone(),
            expected_state_root: request.expected_state_root.clone(),
            observation_root,
            work_package_spec_artifact_raw_digest: facts.work_package_spec_raw_digest.clone(),
            work_package_spec_semantic_digest: facts.work_package_spec_semantic_digest.clone(),
            work_package_spec_readiness_root: facts.work_package_spec_readiness_root.clone(),
            attempt_state_at_capture: facts.attempt_state,
            attempt_record_root: facts.attempt_record_root.clone(),
            attempt_readiness_root: facts.attempt_readiness_root.clone(),
            fixed_diff_root: facts.fixed_diff_root.clone(),
            implementation_commit: facts.implementation_commit.clone(),
            workspace_receipt_root: facts.workspace_receipt_root.clone(),
            obligation_root: facts.obligation.obligation_root().clone(),
            read_set_root: facts.read_set_root.clone(),
            environment_root: facts.environment_root.clone(),
            toolchain_root: facts.toolchain_root.clone(),
            policy_root: facts.policy_root.clone(),
            input_closure_root: facts.input_closure_root.clone(),
            quote_root: Sha256Digest::zero(),
        };
        quote.quote_root = roots::quote(&quote)?;
        let mut manifest = EvidenceManifestV1 {
            schema_version: facts.obligation.schema_version,
            dependency_basis: facts.obligation.dependency_basis.clone(),
            evidence_id: request.evidence_id.clone(),
            project_id: request.project_id.clone(),
            work_package_id: request.work_package_id.clone(),
            verification_id: request.verification_id.clone(),
            class: facts.declaration.class,
            work_package_spec_ref: facts.work_package_spec_ref,
            work_package_spec_artifact_raw_digest: facts.work_package_spec_raw_digest,
            work_package_spec_semantic_digest: facts.work_package_spec_semantic_digest,
            work_package_spec_readiness_root: facts.work_package_spec_readiness_root,
            obligation_root: facts.obligation.obligation_root().clone(),
            semantic_witness_roots: facts.obligation.semantic_witness_roots().clone(),
            procedure: facts.obligation.procedure().clone(),
            procedure_digest: roots::procedure(facts.obligation.procedure().as_str())?,
            attempt_id: request.attempt_id.clone(),
            attempt_state_at_capture: facts.attempt_state,
            fixed_attempt_record_root: facts.attempt_record_root,
            fixed_diff_root: facts.fixed_diff_root,
            implementation_commit: facts.implementation_commit,
            workspace_receipt_root: facts.workspace_receipt_root,
            attempt_readiness_root: facts.attempt_readiness_root,
            read_entries: facts.read_entries,
            read_set_root: facts.read_set_root,
            external_input_roots: facts.external_input_roots,
            input_closure_root: facts.input_closure_root,
            environment: facts.environment,
            environment_root: facts.environment_root,
            toolchain: facts.toolchain,
            toolchain_root: facts.toolchain_root,
            policy_root: facts.policy_root,
            hermeticity: request.observation.declared_hermeticity,
            result: request.observation.result,
            exit_code: request.observation.exit_code,
            output_digest: request.observation.output_digest.clone(),
            observation: request.observation.observation.clone(),
            actor: request.actor.clone(),
            manifest_root: Sha256Digest::zero(),
        };
        manifest.manifest_root = roots::manifest(&manifest)?;
        let mut record = EvidenceRecordV1 {
            schema_version: 1,
            command,
            command_root,
            quote_root: quote.quote_root.clone(),
            quote,
            manifest_root: manifest.manifest_root.clone(),
            manifest,
            record_root: Sha256Digest::zero(),
        };
        record.record_root = roots::record(&record)?;
        let previous_state_root = state_root.clone();
        let mut record_roots = records
            .iter()
            .map(|(_, _, root)| (*root).clone())
            .collect::<Vec<_>>();
        record_roots.push(record.record_root.clone());
        let resulting_state_root = roots::state(&record_roots)?;
        let payload = wire::encode_payload(&record, &previous_state_root, &resulting_state_root)?;
        // Exercise the payload root before the only append. The StoredEvent digest commits
        // the full canonical payload; this separate domain proves the non-recursive order.
        let _payload_root = roots::payload(
            &record.record_root,
            &previous_state_root,
            &resulting_state_root,
        )?;
        Ok(PreparedEvidenceRecordV1 {
            expected_sequence: last_sequence
                .checked_add(1)
                .ok_or_else(EvidenceErrorV1::stats_overflow)?,
            record,
            request,
            request_digest,
            resulting_state_root,
            payload,
        })
    }
}
impl PreparedEvidenceRecordV1 {
    pub fn operation_id(&self) -> &Sha256Digest {
        self.record.command.operation_id()
    }
    pub fn actor(&self) -> &keelume_model::ActorRef {
        &self.request.actor
    }
    pub fn action(&self) -> Result<ValidatedText, EvidenceErrorV1> {
        ValidatedText::new(wire::ACTION)
            .map_err(|_| EvidenceErrorV1::store(EvidenceErrorCodeV1::InvalidEvent))
    }
    pub fn subjects(&self) -> Vec<ObjectRef> {
        vec![
            ObjectRef::Project {
                project_id: self.request.project_id.clone(),
            },
            ObjectRef::WorkPackage {
                work_package_id: self.request.work_package_id.clone(),
            },
            ObjectRef::Attempt {
                attempt_id: self.request.attempt_id.clone(),
            },
            ObjectRef::Evidence {
                evidence_id: self.request.evidence_id.clone(),
            },
        ]
    }
    pub fn payload(&self) -> &CanonicalPayload {
        &self.payload
    }
    pub fn complete(
        self,
        receipt: &EventReceipt,
    ) -> Result<EvidenceRecordResultV1, EvidenceErrorV1> {
        validate_append_identity(self.operation_id(), self.expected_sequence, receipt)?;
        Ok(EvidenceRecordResultV1 {
            schema_version: 1,
            evidence_id: self.request.evidence_id,
            event_sequence: receipt.sequence,
            record_root: self.record.record_root,
            request_digest: self.request_digest,
            resulting_state_root: self.resulting_state_root,
        })
    }
}

// EventReceipt is an acquired Model value. This verifies the available identity
// fields, not storage durability, chain freshness, or arbitrary receipt digests.
fn validate_append_identity(
    operation: &Sha256Digest,
    sequence: u64,
    receipt: &EventReceipt,
) -> Result<(), EvidenceErrorV1> {
    if &receipt.operation_id != operation || receipt.sequence != sequence {
        return Err(EvidenceErrorV1::store(EvidenceErrorCodeV1::InvalidEvent));
    }
    Ok(())
}

pub(crate) fn normalize_declaration(
    mut declaration: EvidenceInputDeclarationV1,
) -> Result<EvidenceInputDeclarationV1, EvidenceErrorV1> {
    if declaration.schema_version != 1 {
        return Err(wire::structural_error(
            EvidenceErrorCodeV1::DefinitionMismatch,
            declaration.verification_id.as_str().to_owned(),
        ));
    }
    declaration
        .read_paths
        .sort_by(|left, right| left.as_bytes().cmp(right.as_bytes()));
    if let Some(path) = declaration
        .read_paths
        .iter()
        .filter(|path| keelume_model::RepoRelativePath::new((*path).clone()).is_err())
        .min_by(|left, right| left.as_bytes().cmp(right.as_bytes()))
    {
        return Err(wire::structural_error(
            EvidenceErrorCodeV1::InputPathInvalid,
            path.clone(),
        ));
    }
    for pair in declaration.read_paths.windows(2) {
        if pair[0] == pair[1] {
            return Err(wire::structural_error(
                EvidenceErrorCodeV1::InputPathDuplicate,
                pair[0].clone(),
            ));
        }
    }
    declaration.external_inputs.sort_by_cached_key(external_key);
    Ok(declaration)
}

pub(crate) fn typed_paths(
    declaration: &EvidenceInputDeclarationV1,
) -> Result<Vec<keelume_model::RepoRelativePath>, EvidenceErrorV1> {
    declaration
        .read_paths
        .iter()
        .map(|path| {
            keelume_model::RepoRelativePath::new(path.clone()).map_err(|_| {
                wire::structural_error(EvidenceErrorCodeV1::InputPathInvalid, path.clone())
            })
        })
        .collect()
}

pub(crate) fn normalize_request(
    mut request: EvidenceRecordRequestV1,
) -> Result<EvidenceRecordRequestV1, EvidenceErrorV1> {
    if request.schema_version != 1 || request.observation.schema_version != 1 {
        return Err(EvidenceErrorV1::new(
            EvidenceErrorCodeV1::ObservationMismatch,
            Some(EvidenceErrorObjectV1::Evidence(
                request.evidence_id.as_str().to_owned(),
            )),
        ));
    }
    request.observation.input_declaration =
        normalize_declaration(request.observation.input_declaration)?;
    if request.observation.input_declaration.verification_id != request.verification_id {
        return Err(EvidenceErrorV1::new(
            EvidenceErrorCodeV1::ObservationMismatch,
            Some(EvidenceErrorObjectV1::Evidence(
                request.evidence_id.as_str().to_owned(),
            )),
        ));
    }
    Ok(request)
}

pub(crate) fn build_obligation(
    work_package_id: &WorkPackageId,
    definition: &VerificationDefinition,
    acceptance: &[keelume_model::AcceptanceCriterion],
    semantic_witness_roots: &[Sha256Digest],
    plan_dependency: &crate::work_package_spec::VerificationPlanDependencyV1,
    stats: &mut EvidenceStatsV1,
) -> Result<EvidenceVerificationObligationV1, EvidenceErrorV1> {
    let mut slices = Vec::with_capacity(definition.acceptance_ids.len());
    for acceptance_id in &definition.acceptance_ids {
        slices.push(
            acceptance
                .iter()
                .find(|criterion| &criterion.id == acceptance_id)
                .cloned()
                .ok_or_else(|| definition_not_found(&definition.id))?,
        );
    }
    let mut semantic_witness_roots = semantic_witness_roots.to_vec();
    semantic_witness_roots.sort();
    semantic_witness_roots.dedup();
    for _ in &semantic_witness_roots {
        stats.semantic_witness_root_visits = checked_inc(stats.semantic_witness_root_visits)?;
    }
    let dependency_basis = model::PlanDependencyBasisV1::from_projection(plan_dependency);
    let mut obligation = EvidenceVerificationObligationV1 {
        schema_version: if dependency_basis.is_some() { 2 } else { 1 },
        dependency_basis,
        work_package_id: work_package_id.clone(),
        verification_id: definition.id.clone(),
        tier: definition.tier,
        procedure: definition.procedure.clone(),
        verification_acceptance_ids: definition.acceptance_ids.clone(),
        acceptance_slices: slices,
        semantic_witness_roots,
        obligation_root: Sha256Digest::zero(),
    };
    obligation.obligation_root = roots::obligation(&obligation)?;
    Ok(obligation)
}

pub(crate) fn validate_class(
    tier: VerificationTier,
    class: EvidenceClassV1,
    verification_id: &keelume_model::VerificationId,
) -> Result<(), EvidenceErrorV1> {
    let valid = matches!(
        (tier, class),
        (
            VerificationTier::Targeted,
            EvidenceClassV1::Structural | EvidenceClassV1::Targeted
        ) | (VerificationTier::Regression, EvidenceClassV1::Regression)
            | (
                VerificationTier::Runtime,
                EvidenceClassV1::Runtime | EvidenceClassV1::Packaging
            )
    );
    if valid {
        Ok(())
    } else {
        Err(EvidenceErrorV1::new(
            EvidenceErrorCodeV1::ClassMismatch,
            Some(EvidenceErrorObjectV1::Verification(
                verification_id.as_str().to_owned(),
            )),
        ))
    }
}

fn external_key(value: &super::EvidenceExternalInputV1) -> Vec<u8> {
    let kind = match value.kind {
        super::EvidenceExternalInputKindV1::Filesystem => "filesystem",
        super::EvidenceExternalInputKindV1::Network => "network",
        super::EvidenceExternalInputKindV1::Service => "service",
    };
    [
        kind.as_bytes(),
        b"\0",
        value.locator_digest.as_str().as_bytes(),
    ]
    .concat()
}

fn definition_not_found(id: &keelume_model::VerificationId) -> EvidenceErrorV1 {
    EvidenceErrorV1::new(
        EvidenceErrorCodeV1::DefinitionNotFound,
        Some(EvidenceErrorObjectV1::Verification(id.as_str().to_owned())),
    )
}

// PublishedArtifact is an acquisition value, not an owner proof. Recheck the
// relationships formerly implicit in Store's read boundary. Store hash-binds
// supplied canonical semantic bytes; it does not recompute compiler policy.
// Raw lexical bytes and freshness still belong to the caller's actual Store read.
pub(super) fn checked_work_package_artifact<'a>(
    artifact: &'a keelume_model::artifact::PublishedArtifact,
    reference: &keelume_model::artifact::ArtifactRef,
    expected: &WorkPackageSpecRef,
) -> Result<&'a keelume_model::WorkPackageSpecRevision, EvidenceErrorV1> {
    use keelume_model::ModelValue;
    let invalid = || EvidenceErrorV1::store(EvidenceErrorCodeV1::InvalidEvent);
    let keelume_model::declaration::DeclarationPayload::WorkPackageSpec(work_package) =
        &artifact.payload
    else {
        return Err(invalid());
    };
    let semantic = artifact.semantic_json.as_bytes();
    let content = work_package.to_canonical_json_v1().map_err(|_| invalid())?;
    if &artifact.reference != reference
        || work_package.work_package_id != expected.work_package_id
        || work_package.revision != expected.revision
        || reference.path
            != format!(
                ".keelume/work_packages/{}/revisions/{}.md",
                expected.work_package_id.as_str(),
                expected.revision.get()
            )
        || roots::digest(semantic) != reference.semantic_digest
        || roots::digest(&content) != reference.content_digest
    {
        return Err(invalid());
    }
    Ok(work_package)
}

#[cfg(test)]
mod tests {
    use super::*;
    use keelume_model::artifact::{ArtifactRef, PublishedArtifact};
    use keelume_model::canonical::CanonicalJson;
    use keelume_model::declaration::DeclarationPayload;
    use keelume_model::{
        DeclarationState, ModelSchemaVersion, ModelValue, Revision, WorkPackageSpecRevision,
    };

    #[test]
    fn artifact_observation_must_bind_identity_content_and_semantics() {
        let work_package = WorkPackageSpecRevision {
            workset_policy: None,
            schema_version: ModelSchemaVersion::V1,
            work_package_id: WorkPackageId::new("T-1").unwrap(),
            revision: Revision::new(1).unwrap(),
            state: DeclarationState::Approved,
            goal: ValidatedText::new("Check an acquired artifact").unwrap(),
            in_scope: vec![],
            out_of_scope: vec![],
            allowed_paths: vec![],
            owned_requirements: vec![],
            integration_outcome: None,
            acceptance: vec![],
            verifications: vec![],
            behavior_contract: None,
            semantic_inventory: None,
            stop_conditions: vec![],
        };
        let reference = WorkPackageSpecRef {
            work_package_id: work_package.work_package_id.clone(),
            revision: work_package.revision,
        };
        let content = work_package.to_canonical_json_v1().unwrap();
        let payload = DeclarationPayload::WorkPackageSpec(work_package);
        let semantic = crate::Compiler::semantic_projection(&payload).unwrap();
        let artifact = PublishedArtifact {
            work_package_candidate_publication: None,
            plan_candidate_publication: None,
            project_init: None,
            reference: ArtifactRef {
                protocol: keelume_model::NG_PROTOCOL.to_owned(),
                generation_id: keelume_model::GenerationId::new(format!(
                    "sha256:{}",
                    "1".repeat(64)
                ))
                .unwrap(),
                path: ".keelume/work_packages/T-1/revisions/1.md".into(),
                raw_digest: Sha256Digest::zero(),
                content_digest: roots::digest(&content),
                semantic_digest: roots::digest(&semantic),
            },
            payload,
            semantic_json: CanonicalJson::new(semantic).unwrap(),
            markdown_body: String::new(),
        };
        assert!(checked_work_package_artifact(&artifact, &artifact.reference, &reference).is_ok());
        // The acquisition container binds supplied semantic bytes, not approval
        // or provenance. Recomputing compiler policy here would add a stronger
        // condition than Store::read_artifact ever promised.
        let mut supplied_semantics = artifact.clone();
        supplied_semantics.semantic_json =
            CanonicalJson::new(br#"{"supplied":"semantic bytes"}"#.to_vec()).unwrap();
        supplied_semantics.reference.semantic_digest =
            roots::digest(supplied_semantics.semantic_json.as_bytes());
        assert!(
            checked_work_package_artifact(
                &supplied_semantics,
                &supplied_semantics.reference,
                &reference
            )
            .is_ok()
        );
        for field in 0..5 {
            let mut changed = artifact.clone();
            match field {
                0 => changed.semantic_json = CanonicalJson::new(b"{}".to_vec()).unwrap(),
                1 => changed.reference.semantic_digest = Sha256Digest::zero(),
                2 => changed.reference.content_digest = Sha256Digest::zero(),
                3 => changed.reference.path = ".keelume/work_packages/T-2/revisions/1.md".into(),
                _ => {
                    let DeclarationPayload::WorkPackageSpec(work_package) = &mut changed.payload
                    else {
                        unreachable!()
                    };
                    work_package.work_package_id = WorkPackageId::new("T-2").unwrap();
                }
            }
            assert_eq!(
                checked_work_package_artifact(&changed, &changed.reference, &reference)
                    .unwrap_err()
                    .code,
                EvidenceErrorCodeV1::InvalidEvent,
                "field {field}"
            );
        }
    }

    #[test]
    fn precise_dependency_preserves_legacy_and_binds_modern_obligation() {
        use crate::work_package_spec::VerificationPlanDependencyV1::{Known, LegacyAbsent};
        let work_package = WorkPackageId::new("T-1").unwrap();
        let definition = VerificationDefinition {
            id: keelume_model::VerificationId::new("V-1").unwrap(),
            acceptance_ids: vec![],
            tier: VerificationTier::Targeted,
            procedure: ValidatedText::new("Verify the behavior").unwrap(),
        };
        let build = |dependency| {
            build_obligation(
                &work_package,
                &definition,
                &[],
                &[],
                dependency,
                &mut EvidenceStatsV1::default(),
            )
            .unwrap()
        };
        let legacy = build(&LegacyAbsent);
        let legacy_json = serde_json::json!({
            "schema_version":1,"work_package_id":"T-1","verification_id":"V-1",
            "tier":"targeted","procedure":"Verify the behavior",
            "verification_acceptance_ids":[],"acceptance_slices":[],"semantic_witness_roots":[]
        });
        assert_eq!(
            legacy.obligation_root,
            roots::tagged_root("keelume_evidence_obligation_v1", &legacy_json, &[]).unwrap()
        );
        assert!(
            serde_json::to_value(&legacy)
                .unwrap()
                .get("dependency_basis")
                .is_none()
        );
        let known = Known(roots::digest(b"checked dependency set"));
        let modern = build(&known);
        assert_eq!(modern.schema_version, 2);
        assert_ne!(modern.obligation_root, legacy.obligation_root);
        assert_eq!(modern, build(&known));
        assert_ne!(
            modern.obligation_root,
            build(&Known(roots::digest(b"changed dependency set"))).obligation_root
        );
    }

    #[test]
    fn append_completion_checks_available_receipt_identity() {
        let operation = roots::digest(b"operation");
        let receipt = EventReceipt {
            protocol: keelume_model::NG_PROTOCOL.to_owned(),
            generation_id: keelume_model::GenerationId::new(format!("sha256:{}", "1".repeat(64)))
                .unwrap(),
            operation_id: operation.clone(),
            sequence: 7,
            draft_digest: roots::digest(b"draft"),
            event_digest: roots::digest(b"event"),
        };
        assert!(validate_append_identity(&operation, 7, &receipt).is_ok());
        assert_eq!(
            validate_append_identity(&operation, 8, &receipt)
                .unwrap_err()
                .code,
            EvidenceErrorCodeV1::InvalidEvent
        );
        assert_eq!(
            validate_append_identity(&roots::digest(b"other"), 7, &receipt)
                .unwrap_err()
                .code,
            EvidenceErrorCodeV1::InvalidEvent
        );
    }
}
