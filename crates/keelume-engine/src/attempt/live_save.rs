//! Controlled-save policy. Git supplies facts and performs named effects; this
//! owner alone interprets the human declaration and partial-effect states.
//! A proposal is neither a future Continue binding nor an ordinary write lease.

use super::*;
use keelume_model::candidate_save::{
    SaveBytesV1, SaveCommitIdentityV1, SaveCommitMetadataV1, SaveEffectObservationV1,
    SaveIndexChangeV1, SaveIndexProjectionV1, SaveOriginalPackageV1, SavePathConversionV1,
    SavePathReferenceV1,
};

#[path = "live_save_intent.rs"]
pub mod intent;
#[path = "live_save_request.rs"]
pub mod request;
#[cfg(test)]
#[path = "live_save_tests.rs"]
mod tests;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SaveSuccessorBasisV1 {
    CurrentApproval,
    MechanicalScopeOnly,
    DirectReviewedMethod,
}

impl SaveSuccessorBasisV1 {
    fn from_successor(
        successor: &crate::work_package_spec::live::WorkPackageApprovedSuccessorV1,
    ) -> Self {
        use crate::work_package_spec::live::WorkPackageApprovedSuccessorBasisV1;
        match successor.basis() {
            WorkPackageApprovedSuccessorBasisV1::CurrentApproval => Self::CurrentApproval,
            WorkPackageApprovedSuccessorBasisV1::MechanicalScopeOnly => Self::MechanicalScopeOnly,
            WorkPackageApprovedSuccessorBasisV1::DirectReviewedMethod { .. } => {
                Self::DirectReviewedMethod
            }
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SaveBindingProposalV2 {
    schema_version: u64,
    project_id: ProjectId,
    generation_id: GenerationId,
    work_package_id: WorkPackageId,
    attempt_id: AttemptId,
    actor_reference: DeclaredRef,
    authority_cut: AttemptCurrentCutV1,
    original_attempt_record_root: Sha256Digest,
    old_binding_root: Sha256Digest,
    old_approved_ref: WorkPackageSpecRef,
    new_approved_ref: WorkPackageSpecRef,
    basis: SaveSuccessorBasisV1,
    successor_root: Sha256Digest,
    root: Sha256Digest,
}

impl SaveBindingProposalV2 {
    pub fn is_current_approval(&self) -> bool {
        self.basis == SaveSuccessorBasisV1::CurrentApproval
    }

    fn checked_root(&self) -> Result<Sha256Digest, Error> {
        if self.is_current_approval() != (self.old_approved_ref == self.new_approved_ref)
            || self.schema_version != (if self.is_current_approval() { 3 } else { 2 })
        {
            return Err(invalid("Save approval basis, endpoints or version differ"));
        }
        rooted(
            self,
            "root",
            if self.is_current_approval() {
                "keelume.attempt.save-binding-proposal.v3"
            } else {
                "keelume.attempt.save-binding-proposal.v2"
            },
        )
    }

    pub fn project_id(&self) -> &ProjectId {
        &self.project_id
    }
    pub fn generation_id(&self) -> &GenerationId {
        &self.generation_id
    }
    pub fn root(&self) -> &Sha256Digest {
        &self.root
    }
    pub fn authority_cut(&self) -> &AttemptCurrentCutV1 {
        &self.authority_cut
    }
    pub fn original_attempt_record_root(&self) -> &Sha256Digest {
        &self.original_attempt_record_root
    }
    pub fn attempt_id(&self) -> &AttemptId {
        &self.attempt_id
    }
    pub fn actor_reference(&self) -> &DeclaredRef {
        &self.actor_reference
    }
    pub fn target(&self) -> &WorkPackageSpecRef {
        &self.new_approved_ref
    }

    /// All coordinates are produced before a candidate or Continue operation
    /// exists. The save operation belongs to the authorization subject, not to
    /// this proposal's preimage.
    pub fn subject(
        &self,
        epoch: keelume_model::OperationEpoch,
        operation: Sha256Digest,
    ) -> SaveAuthorizationSubjectV1 {
        SaveAuthorizationSubjectV1 {
            project_id: self.project_id.clone(),
            generation_id: self.generation_id.clone(),
            work_package_id: self.work_package_id.clone(),
            attempt_id: self.attempt_id.clone(),
            save_operation_epoch: epoch,
            save_operation_id: operation,
            old_approved_ref: self.old_approved_ref.clone(),
            new_approved_ref: self.new_approved_ref.clone(),
            original_attempt_record_root: self.original_attempt_record_root.clone(),
            old_binding_root: self.old_binding_root.clone(),
            proposed_binding_root: self.root.clone(),
            authority_cut: self.authority_cut.clone(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SaveAuthorizationSubjectV1 {
    project_id: ProjectId,
    generation_id: GenerationId,
    work_package_id: WorkPackageId,
    attempt_id: AttemptId,
    save_operation_epoch: keelume_model::OperationEpoch,
    save_operation_id: Sha256Digest,
    old_approved_ref: WorkPackageSpecRef,
    new_approved_ref: WorkPackageSpecRef,
    original_attempt_record_root: Sha256Digest,
    old_binding_root: Sha256Digest,
    proposed_binding_root: Sha256Digest,
    authority_cut: AttemptCurrentCutV1,
}

/// Exact predecessor retained by a current-approval Save. The original interval
/// survives ordinary republication. The root pins the actual pre-intent lease.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SaveOriginalGrantV1 {
    pub start_event: Sha256Digest,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub source_lease_root: Sha256Digest,
}

impl SaveOriginalGrantV1 {
    pub fn check_time(&self, now: u64) -> Result<(), Error> {
        if now < self.issued_at_ms || now >= self.expires_at_ms {
            return Err(failure(
                Code::IllegalTransition,
                "original Save grant is outside its issuance interval",
            ));
        }
        Ok(())
    }
}

/// A cooperative declaration, not authentication of its human issuer or locator.
/// The fixed structured restrictions have no extensible permission vocabulary.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SaveAuthorizationV1 {
    schema_version: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    original_grant: Option<SaveOriginalGrantV1>,
    source_kind: String,
    original_text: ValidatedText,
    source_locator: ValidatedText,
    issuer_reference: DeclaredRef,
    beneficiary_reference: DeclaredRef,
    subject: SaveAuthorizationSubjectV1,
    permission: String,
    restrictions: SaveRestrictionsV1,
    valid_from_ms: u64,
    expires_at_ms: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
struct SaveRestrictionsV1 {
    original_text: ValidatedText,
    scope: String,
    content: String,
    authority: String,
}

/// A newly brought-in prohibition. Its subject deliberately excludes an
/// operation ID: changing the save operation cannot escape this declaration.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SaveProhibitionV1 {
    issuer_reference: DeclaredRef,
    authorization_source_locator: ValidatedText,
    generation_id: GenerationId,
    project_id: ProjectId,
    attempt_id: AttemptId,
    old_binding_root: Sha256Digest,
    original_text: ValidatedText,
    source_locator: ValidatedText,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SaveEffectV1 {
    Objects,
    Pin,
    Index,
    Branch,
    Canonical,
}

/// This result borrows the current owner and declaration. It is not Clone,
/// Deserialize or Serialize; App must additionally bind it to its WriterLease.
/// Git freshness/locks and this governance admission are distinct obligations.
pub struct SaveAdmissionV1<'a> {
    prepared: &'a PreparedSaveIntentV1,
    record: &'a AttemptCurrentRecordV1,
    authorization: &'a SaveAuthorizationV1,
    advance: &'a intent::VerifiedOwnSaveIntentV1,
    effect: SaveEffectV1,
    observed_at_ms: u64,
}

/// Facts acquired once from Git and the same canonical source under the writer.
/// These are not wire values. In particular candidate paths are the exact
/// original-base range, not the union of dirty paths and HEAD's changed paths.
pub struct SavePreparationFactsV1<'a> {
    pub authority_originals:
        &'a crate::work_package_spec::live::WorkPackageApprovedSuccessorOriginalsV1,
    pub workspace: &'a CapsuleWorkspaceFactsV1,
    pub originals: &'a SaveOriginalPackageV1,
    pub index_before: &'a SaveIndexProjectionV1,
    pub index_after: &'a SaveIndexProjectionV1,
    pub candidate_tree: &'a [u8],
    pub candidate_commit: &'a GitCommitId,
    pub candidate_delta: &'a [SaveIndexChangeV1],
    pub conversions: &'a [SavePathConversionV1],
    pub workset: &'a AttemptWorksetObservationsV1,
    pub raw_cumulative_paths: &'a [RepoRelativePath],
    pub ancestry_commits: &'a [(
        GitCommitId,
        super::super::workspace::AttemptAncestryObservationV1,
    )],
    pub paths: &'a [AttemptPathObservationV1],
}

/// Retained policy evidence contains path roles and their classifications, not
/// a second raw index/object table or a full mirror of effect diagnostics.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(super) struct SavePolicyProofV1 {
    pub(super) previous_last_coordinate: AttemptCurrentCoordinateV1,
    pub(super) previous_participants: DeclaredParticipantBasisV1,
    pub(super) work_package_source: AttemptWorkPackageApprovalSourceV1,
    pub(super) findings: AttemptFindingFactsV1,
    pub(super) workspace: AttemptWorkspaceReceiptV1,
    pub(super) workset: AttemptWorksetV1,
    pub(super) ancestry_commits: Vec<GitCommitId>,
    pub(super) raw_cumulative_paths: Vec<RepoRelativePath>,
    pub(super) selected_paths: Vec<RepoRelativePath>,
    pub(super) cumulative_paths: Vec<RepoRelativePath>,
    pub(super) cumulative_projection: Option<AttemptCanonicalProjectionV1>,
    pub(super) paths: Vec<RecordedPathV1>,
    pub(super) gitlink_roots: Vec<RepoRelativePath>,
    pub(super) root: Sha256Digest,
}

/// Checked immutable plan for this invocation. It cannot issue an effect by
/// itself: current governance/clock/prohibitions and Git facts are checked again
/// at each named boundary. No wire constructor or serialized bypass token.
#[derive(Clone, Debug)]
pub struct PreparedSaveIntentV1 {
    request: request::AttemptSaveRequestV1,
    delta: Vec<SaveIndexChangeV1>,
    proof: SavePolicyProofV1,
    intent_digest: Sha256Digest,
    request_fingerprint: Sha256Digest,
    candidate_commit: GitCommitId,
    index_before: SaveIndexProjectionV1,
    index_after: SaveIndexProjectionV1,
    authority_originals:
        Arc<crate::work_package_spec::live::WorkPackageApprovedSuccessorOriginalsV1>,
}

impl PreparedSaveIntentV1 {
    pub fn request(&self) -> &request::AttemptSaveRequestV1 {
        &self.request
    }
    pub fn delta(&self) -> &[SaveIndexChangeV1] {
        &self.delta
    }
    pub fn intent_digest(&self) -> &Sha256Digest {
        &self.intent_digest
    }
    pub fn commit_metadata(&self) -> SaveCommitMetadataV1 {
        self.request
            .commit_metadata_with_digest(&self.intent_digest)
    }
    pub fn request_fingerprint(&self) -> &Sha256Digest {
        &self.request_fingerprint
    }
    pub fn candidate_commit(&self) -> &GitCommitId {
        &self.candidate_commit
    }
    pub fn index_before(&self) -> &SaveIndexProjectionV1 {
        &self.index_before
    }
    pub fn index_after(&self) -> &SaveIndexProjectionV1 {
        &self.index_after
    }
    pub fn cumulative_paths(&self) -> &[RepoRelativePath] {
        &self.proof.cumulative_paths
    }
}

impl SaveAdmissionV1<'_> {
    pub fn record(&self) -> &AttemptCurrentRecordV1 {
        self.record
    }
    pub fn authorization(&self) -> &SaveAuthorizationV1 {
        self.authorization
    }
    pub fn effect(&self) -> SaveEffectV1 {
        self.effect
    }
    pub fn observed_at_ms(&self) -> u64 {
        self.observed_at_ms
    }
}

impl AttemptCurrentV2 {
    pub fn prepare_save_intent(
        &self,
        profile: &CurrentProfile,
        fixed: request::FixedSaveRequestV1,
        observed: &AttemptCurrentCutV1,
        owners: AttemptContinueOwnerFactsV1<'_>,
        facts: SavePreparationFactsV1<'_>,
    ) -> Result<PreparedSaveIntentV1, Error> {
        let (request, intent_digest) = fixed.into_parts();
        request.check_effect_shape(facts.candidate_tree, facts.index_before, facts.index_after)?;
        let proposal = request.proposal();
        intent::validate_authority_originals(facts.authority_originals, proposal)?;
        if !facts.authority_originals.matches_originals(
            owners.before,
            owners.current.original,
            owners.current.qualified,
            owners.successor,
        ) {
            return Err(invalid(
                "Save authority originals differ from original owner facts",
            ));
        }
        let record =
            self.save_subject(observed, proposal.attempt_id(), proposal.actor_reference())?;
        // An exact pending original recovers through its retained intent. A fresh
        // operation cannot take over Git effects in that physical workspace.
        if self.pending_save_for_workspace(record.id()) {
            return Err(failure(
                Code::IllegalTransition,
                "a new Save cannot replace unresolved Save effects in this workspace",
            ));
        }
        if &self.save_binding_proposal(
            profile,
            observed,
            proposal.attempt_id(),
            proposal.actor_reference(),
            owners,
        )? != proposal
            || request.originals() != facts.originals
            || !own_save_binding(
                request.workspace_binding(),
                &facts.workspace.binding,
                facts.candidate_commit,
            )
            || super::super::workspace::workspace_identity_difference(
                record.workspace(),
                facts.workspace,
            )
            .is_some()
            || facts.raw_cumulative_paths != request.raw_cumulative_paths()
        {
            return Err(failure(
                Code::WorksetChanged,
                "save facts differ from the full original request",
            ));
        }
        let delta =
            select_supported_save_paths(facts.originals, facts.conversions, facts.index_before)?;
        if delta != facts.candidate_delta {
            return Err(failure(
                Code::WorksetChanged,
                "save delta differs from selected original paths",
            ));
        }
        let required = record.required_ancestry_commits();
        if !facts
            .ancestry_commits
            .iter()
            .map(|(commit, _)| commit)
            .eq(required.iter())
            || facts.ancestry_commits.iter().any(|(_, status)| {
                *status != super::super::workspace::AttemptAncestryObservationV1::Ancestor
            })
        {
            return Err(failure(
                Code::StaleBase,
                "save lost original delivery/saved ancestry",
            ));
        }
        let workset = facts.workset.workset_with_policy(
            record.id(),
            Some(record.baseline()),
            record.workset_policy(),
            &facts.workspace.binding,
        )?;
        if &workset.head != super::super::workspace::head_commit(&facts.workspace.binding.head) {
            return Err(failure(
                Code::StaleBase,
                "save workset is not the original parent",
            ));
        }
        // The candidate cannot modify protected canonical paths. Its canonical
        // stages therefore remain the observed parent stages; the range below
        // still uses Git's exact candidate path set, including removed reverts.
        let projection = facts.workset.project_delivery_paths(
            record.id(),
            record.workset_policy(),
            &facts.workspace.binding,
            record.original_delivery_base(),
            facts.raw_cumulative_paths,
        )?;
        let cumulative = projection
            .as_ref()
            .map(AttemptCanonicalProjectionV1::delivery_paths)
            .unwrap_or_else(|| facts.raw_cumulative_paths.to_vec());
        let mut paths = cumulative.clone();
        paths.extend(facts.originals.paths.iter().map(|path| path.path.clone()));
        let paths = normalized_paths(&paths);
        super::super::workspace::authorize_scope_paths(
            record.id(),
            record.allowed_paths(),
            &facts.workset.final_inventory,
            &paths,
            facts.paths,
            &mut AttemptStatsV1::default(),
        )?;
        let source = self.scope_successor_source(
            record,
            observed,
            proposal.target(),
            &proposal.successor_root,
            owners,
        )?;
        progress::check_current_findings(
            record,
            record.binding(),
            observed,
            owners.current.qualified.qualification_root(),
            owners.current.findings,
            AttemptFindingActionV1::Continue,
        )?;
        let inventory = &facts.workset.final_inventory;
        let mut proof = SavePolicyProofV1 {
            previous_last_coordinate: record.last_coordinate.clone(),
            previous_participants: record.participant_basis.clone(),
            work_package_source: source,
            findings: owners.current.findings.clone(),
            workspace: super::super::workspace::workspace_receipt(facts.workspace, record.id())?,
            workset,
            ancestry_commits: required,
            raw_cumulative_paths: facts.raw_cumulative_paths.to_vec(),
            selected_paths: facts
                .originals
                .paths
                .iter()
                .map(|p| p.path.clone())
                .collect(),
            cumulative_paths: cumulative,
            cumulative_projection: projection,
            paths: facts
                .paths
                .iter()
                .map(|row| RecordedPathV1 {
                    path: row.path.clone(),
                    class: if inventory.tracked.contains_key(&row.path) {
                        Some(PathClass::Tracked)
                    } else if inventory.untracked.contains(&row.path) {
                        Some(PathClass::Untracked)
                    } else if inventory.ignored.contains(&row.path) {
                        Some(PathClass::Ignored)
                    } else {
                        None
                    },
                    initial: RecordedPathKindV1::capture(row.initial),
                    currently_ignored: row.currently_ignored,
                    boundary: RecordedPathKindV1::capture(row.boundary),
                })
                .collect(),
            gitlink_roots: inventory.gitlinks.iter().cloned().collect(),
            root: keelume_model::Sha256Digest::zero(),
        };
        proof.root = rooted(&proof, "root", "keelume.attempt.save-policy-proof.v1")?;
        validate_save_proof(record, request.proposal(), &proof)?;
        let request_fingerprint = AttemptCurrentRequestV1::Save(request.clone()).fingerprint()?;
        Ok(PreparedSaveIntentV1 {
            request,
            request_fingerprint,
            delta,
            proof,
            intent_digest,
            candidate_commit: facts.candidate_commit.clone(),
            index_before: facts.index_before.clone(),
            index_after: facts.index_after.clone(),
            authority_originals: Arc::new(facts.authority_originals.clone()),
        })
    }

    pub fn save_binding_proposal(
        &self,
        profile: &CurrentProfile,
        cut: &AttemptCurrentCutV1,
        attempt_id: &AttemptId,
        actor: &DeclaredRef,
        owners: AttemptContinueOwnerFactsV1<'_>,
    ) -> Result<SaveBindingProposalV2, Error> {
        require_supported_profile(profile)?;
        let record = self.save_subject(cut, attempt_id, actor)?;
        if matches!(
            owners.successor.basis(),
            crate::work_package_spec::live::WorkPackageApprovedSuccessorBasisV1::CurrentApproval
        ) {
            self.current_eligibility(
                profile,
                attempt_id,
                cut,
                owners.current.qualified,
                owners.current.dependencies,
                owners.current.findings,
            )?;
        }
        let successor_root = owners
            .successor
            .root()
            .map_err(|error| invalid(error.to_string()))?;
        self.scope_successor_source(
            record,
            cut,
            owners.current.qualified.approved_ref(),
            &successor_root,
            owners,
        )?;
        let mut proposal = SaveBindingProposalV2 {
            schema_version: if record.work_package_spec_ref()
                == owners.current.qualified.approved_ref()
            {
                3
            } else {
                2
            },
            project_id: self.project.id.clone(),
            generation_id: self.generation_id.clone(),
            work_package_id: record.work_package_id().clone(),
            attempt_id: attempt_id.clone(),
            actor_reference: actor.clone(),
            authority_cut: cut.clone(),
            original_attempt_record_root: record.root().clone(),
            old_binding_root: record.binding_root().clone(),
            old_approved_ref: record.work_package_spec_ref().clone(),
            new_approved_ref: owners.current.qualified.approved_ref().clone(),
            basis: SaveSuccessorBasisV1::from_successor(owners.successor),
            successor_root,
            root: keelume_model::Sha256Digest::zero(),
        };
        proposal.root = proposal.checked_root()?;
        Ok(proposal)
    }

    fn save_subject(
        &self,
        cut: &AttemptCurrentCutV1,
        id: &AttemptId,
        actor: &DeclaredRef,
    ) -> Result<&AttemptCurrentRecordV1, Error> {
        let record = self
            .record(id)
            .ok_or_else(|| failure(Code::IllegalTransition, "save Attempt is absent"))?;
        if cut.sequence == 0
            || cut.attempt_root != self.root
            || record.state() != AttemptState::InProgress
            || record.implementer_reference() != actor
            || self
                .current_for_work_package(record.work_package_id())
                .map(AttemptCurrentRecordV1::id)
                != Some(id)
        {
            return Err(failure(
                Code::IllegalTransition,
                "save requires the current InProgress implementer",
            ));
        }
        Ok(record)
    }

    /// Re-run at every effect, including canonical completion of an already
    /// visible Git result. No ordinary lease or old current eligibility is used.
    pub fn admit_save_effect<'a>(
        &'a self,
        profile: &CurrentProfile,
        prepared: &'a PreparedSaveIntentV1,
        advance: &'a intent::VerifiedOwnSaveIntentV1,
        observed: &AttemptCurrentCutV1,
        observed_roots: &[OwnerRoot],
        owners: AttemptContinueOwnerFactsV1<'_>,
        observed_at_ms: u64,
        prohibitions: &[SaveProhibitionV1],
        effect: SaveEffectV1,
    ) -> Result<SaveAdmissionV1<'a>, Error> {
        require_supported_profile(profile)?;
        self.validate_save_advance(prepared, advance)?;
        if observed != advance.current_cut() || observed_roots != advance.current_roots() {
            return Err(failure(
                Code::StaleStateRoot,
                "Save effect source moved beyond its exact own intent",
            ));
        }
        let proposal = prepared.request.proposal();
        let record = self.save_subject(
            advance.current_cut(),
            &proposal.attempt_id,
            &proposal.actor_reference,
        )?;
        // All non-Attempt roots equal C. Current WorkPackage/Finding producers may be
        // consumed against C only after the complete own-I check; no old lease.
        let source = self.scope_successor_source(
            record,
            &proposal.authority_cut,
            proposal.target(),
            &proposal.successor_root,
            owners,
        )?;
        if source != prepared.proof.work_package_source
            || *owners.current.findings != prepared.proof.findings
            || !prepared.authority_originals.matches_originals(
                owners.before,
                owners.current.original,
                owners.current.qualified,
                owners.successor,
            )
        {
            return Err(failure(
                Code::WorkPackageSpecNotCurrent,
                "Save intent original owner facts differ",
            ));
        }
        prepared.request.authorization().check(
            proposal,
            prepared.request.operation_epoch(),
            prepared.request.operation_id(),
            observed_at_ms,
            prohibitions,
        )?;
        for other in self.current_records() {
            if other.id() != record.id() && other.state() == AttemptState::InProgress {
                check_scope_pair(other, record)?;
            }
        }
        Ok(SaveAdmissionV1 {
            prepared,
            record,
            authorization: prepared.request.authorization(),
            advance,
            effect,
            observed_at_ms,
        })
    }
}

impl SaveAuthorizationV1 {
    pub fn original_grant(&self) -> Option<&SaveOriginalGrantV1> {
        self.original_grant.as_ref()
    }
    pub fn subject(&self) -> &SaveAuthorizationSubjectV1 {
        &self.subject
    }
    pub fn expires_at_ms(&self) -> u64 {
        self.expires_at_ms
    }

    fn check(
        &self,
        proposal: &SaveBindingProposalV2,
        epoch: keelume_model::OperationEpoch,
        operation: &Sha256Digest,
        now: u64,
        prohibitions: &[SaveProhibitionV1],
    ) -> Result<(), Error> {
        if self.subject != proposal.subject(epoch, operation.clone())
            || self.beneficiary_reference != proposal.actor_reference
        {
            return Err(failure(
                Code::ConfirmationMismatch,
                "save authorization subject or beneficiary differs",
            ));
        }
        if let Some(grant) = &self.original_grant {
            if !proposal.is_current_approval() {
                return Err(failure(
                    Code::ConfirmationMismatch,
                    "original-grant Save requires current approval",
                ));
            }
            grant.check_time(now)?;
        }
        if self.valid_from_ms >= self.expires_at_ms
            || now < self.valid_from_ms
            || now >= self.expires_at_ms
        {
            return Err(failure(
                Code::HumanConfirmationRequired,
                "save authorization is outside its original finite interval",
            ));
        }
        if prohibitions.iter().any(|p| {
            p.issuer_reference == self.issuer_reference
                && p.authorization_source_locator == self.source_locator
                && p.generation_id == self.subject.generation_id
                && p.project_id == self.subject.project_id
                && p.attempt_id == self.subject.attempt_id
                && p.old_binding_root == self.subject.old_binding_root
        }) {
            return Err(failure(
                Code::HumanConfirmationRequired,
                "known human prohibition stops remaining save effects",
            ));
        }
        Ok(())
    }

    /// Decode a declaration only. Matching a proposal and checking its current
    /// applicability/time happen inside Attempt admission, never in this parser.
    pub fn from_value(input: &Value) -> Result<Self, Error> {
        let version = wire::number(&input["schema_version"])?;
        let mut fields = vec![
            "schema_version",
            "source_kind",
            "original_text",
            "source_locator",
            "issuer_reference",
            "beneficiary_reference",
            "subject",
            "permission",
            "restrictions",
            "valid_from_ms",
            "expires_at_ms",
        ];
        let original_grant = if version == 2 {
            fields.push("original_grant");
            let g = wire::object(
                &input["original_grant"],
                &[
                    "start_event",
                    "issued_at_ms",
                    "expires_at_ms",
                    "source_lease_root",
                ],
            )?;
            let grant = SaveOriginalGrantV1 {
                start_event: wire::digest(&g["start_event"])?,
                issued_at_ms: wire::number(&g["issued_at_ms"])?,
                expires_at_ms: wire::number(&g["expires_at_ms"])?,
                source_lease_root: wire::digest(&g["source_lease_root"])?,
            };
            if grant.issued_at_ms >= grant.expires_at_ms {
                return Err(invalid("original grant interval is empty"));
            }
            Some(grant)
        } else {
            None
        };
        let o = wire::object(input, &fields)?;
        if !matches!(version, 1 | 2)
            || wire::string(&o["source_kind"])? != "declared_human_authorization"
            || wire::string(&o["permission"])? != "save_observed_old_scope_only"
        {
            return Err(invalid(
                "unsupported save authorization version/source/permission",
            ));
        }
        let r = wire::object(
            &o["restrictions"],
            &["original_text", "scope", "content", "authority"],
        )?;
        if wire::string(&r["scope"])? != "old_binding_only"
            || wire::string(&r["content"])? != "observed_worktree_only"
            || wire::string(&r["authority"])? != "save_only"
        {
            return Err(invalid("unsupported save restrictions"));
        }
        let s = wire::object(
            &o["subject"],
            &[
                "project_id",
                "generation_id",
                "work_package_id",
                "attempt_id",
                "save_operation_epoch",
                "save_operation_id",
                "old_approved_ref",
                "new_approved_ref",
                "original_attempt_record_root",
                "old_binding_root",
                "proposed_binding_root",
                "authority_cut",
            ],
        )?;
        let text =
            |v: &Value| ValidatedText::new(wire::string(v)?).map_err(|e| invalid(e.to_string()));
        let declared =
            |v: &Value| DeclaredRef::new(wire::string(v)?).map_err(|e| invalid(e.to_string()));
        let result = Self {
            schema_version: version,
            original_grant,
            source_kind: "declared_human_authorization".into(),
            original_text: text(&o["original_text"])?,
            source_locator: text(&o["source_locator"])?,
            issuer_reference: declared(&o["issuer_reference"])?,
            beneficiary_reference: declared(&o["beneficiary_reference"])?,
            subject: SaveAuthorizationSubjectV1 {
                project_id: ProjectId::new(wire::string(&s["project_id"])?)
                    .map_err(|e| invalid(e.to_string()))?,
                generation_id: GenerationId::new(wire::string(&s["generation_id"])?)
                    .map_err(|e| invalid(e.to_string()))?,
                work_package_id: WorkPackageId::new(wire::string(&s["work_package_id"])?)
                    .map_err(|e| invalid(e.to_string()))?,
                attempt_id: AttemptId::new(wire::string(&s["attempt_id"])?)
                    .map_err(|e| invalid(e.to_string()))?,
                save_operation_epoch: keelume_model::OperationEpoch::new(wire::number(
                    &s["save_operation_epoch"],
                )?)
                .map_err(|error| invalid(error.to_string()))?,
                save_operation_id: wire::digest(&s["save_operation_id"])?,
                old_approved_ref: wire::model(
                    &s["old_approved_ref"],
                    WorkPackageSpecRef::from_json_v1,
                )?,
                new_approved_ref: wire::model(
                    &s["new_approved_ref"],
                    WorkPackageSpecRef::from_json_v1,
                )?,
                original_attempt_record_root: wire::digest(&s["original_attempt_record_root"])?,
                old_binding_root: wire::digest(&s["old_binding_root"])?,
                proposed_binding_root: wire::digest(&s["proposed_binding_root"])?,
                authority_cut: wire::cut(&s["authority_cut"])?,
            },
            permission: "save_observed_old_scope_only".into(),
            restrictions: SaveRestrictionsV1 {
                original_text: text(&r["original_text"])?,
                scope: "old_binding_only".into(),
                content: "observed_worktree_only".into(),
                authority: "save_only".into(),
            },
            valid_from_ms: wire::number(&o["valid_from_ms"])?,
            expires_at_ms: wire::number(&o["expires_at_ms"])?,
        };
        if result.valid_from_ms >= result.expires_at_ms {
            return Err(invalid(
                "save authorization requires a finite nonempty interval",
            ));
        }
        Ok(result)
    }
}

impl SaveProhibitionV1 {
    pub fn from_value(input: &Value) -> Result<Self, Error> {
        let o = wire::object(
            input,
            &[
                "issuer_reference",
                "authorization_source_locator",
                "generation_id",
                "project_id",
                "attempt_id",
                "old_binding_root",
                "original_text",
                "source_locator",
            ],
        )?;
        Ok(Self {
            issuer_reference: DeclaredRef::new(wire::string(&o["issuer_reference"])?)
                .map_err(|e| invalid(e.to_string()))?,
            authorization_source_locator: ValidatedText::new(wire::string(
                &o["authorization_source_locator"],
            )?)
            .map_err(|e| invalid(e.to_string()))?,
            generation_id: GenerationId::new(wire::string(&o["generation_id"])?)
                .map_err(|e| invalid(e.to_string()))?,
            project_id: ProjectId::new(wire::string(&o["project_id"])?)
                .map_err(|e| invalid(e.to_string()))?,
            attempt_id: AttemptId::new(wire::string(&o["attempt_id"])?)
                .map_err(|e| invalid(e.to_string()))?,
            old_binding_root: wire::digest(&o["old_binding_root"])?,
            original_text: ValidatedText::new(wire::string(&o["original_text"])?)
                .map_err(|e| invalid(e.to_string()))?,
            source_locator: ValidatedText::new(wire::string(&o["source_locator"])?)
                .map_err(|e| invalid(e.to_string()))?,
        })
    }
}

/// H/I/W policy over Git-checked references. A reference comparison includes
/// mode and absence, not just content OID. No bytes are converted or written.
pub fn select_saved_paths(
    paths: &[SavePathReferenceV1],
    index: &SaveIndexProjectionV1,
) -> Result<Vec<SaveIndexChangeV1>, Error> {
    if paths.is_empty() || !paths.windows(2).all(|p| p[0].path < p[1].path) {
        return Err(invalid("save paths must be nonempty, sorted and unique"));
    }
    if index.entries.iter().any(|entry| entry.stage != 0) {
        return Err(failure(
            Code::WorksetChanged,
            "save does not support unmerged index entries",
        ));
    }
    let mut delta = Vec::with_capacity(paths.len());
    for row in paths {
        if [&row.head, &row.index, &row.worktree]
            .into_iter()
            .flatten()
            .any(|entry| {
                !matches!(entry.mode, 0o100644 | 0o100755)
                    || entry.object_id.len() != index.object_format.oid_bytes()
            })
        {
            return Err(failure(
                Code::WorksetChanged,
                "save path has unsupported mode or object format",
            ));
        }
        let entry = index
            .entries
            .binary_search_by(|entry| entry.path.as_slice().cmp(row.path.as_str().as_bytes()))
            .ok()
            .map(|position| &index.entries[position]);
        if entry
            .is_some_and(|entry| entry.assume_valid || entry.skip_worktree || entry.intent_to_add)
            || entry.map(|entry| (entry.mode, entry.object_id.as_slice()))
                != row
                    .index
                    .as_ref()
                    .map(|entry| (entry.mode, entry.object_id.as_slice()))
        {
            return Err(failure(
                Code::WorksetChanged,
                "saved index role has flags or differs from checked P",
            ));
        }
        if row.index != row.head && row.worktree != row.index {
            return Err(failure(
                Code::WorksetChanged,
                "partial staging cannot be saved without losing an original",
            ));
        }
        if row.worktree == row.head {
            return Err(failure(
                Code::EmptyFixedDiff,
                "selected save path has no change from HEAD",
            ));
        }
        delta.push(SaveIndexChangeV1 {
            path: row.path.as_str().as_bytes().to_vec(),
            after: row.worktree.clone(),
        });
    }
    Ok(delta)
}

/// Data needed by the single partial-effect classifier. P digests are produced
/// from complete checked projections, never from index stat or raw-byte equality.
pub struct SaveExpectedStateV1 {
    raw_head: Vec<u8>,
    symbolic_target: String,
    before_commit: Vec<u8>,
    candidate_commit: Vec<u8>,
    before_index: Sha256Digest,
    after_index: Sha256Digest,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SaveRecoveryStateV1 {
    /// Missing pin cannot distinguish no effects from unpinned objects. The
    /// retained complete request is required in both cases; neither is Exact.
    NoPinBefore,
    PinBefore,
    IndexInstalled,
    /// Visibility only. Synchronization and fresh admission still precede
    /// canonical success; this is deliberately not a success receipt.
    GitCompleteNeedsSync,
}

pub fn index_projection_root(index: &SaveIndexProjectionV1) -> Result<Sha256Digest, Error> {
    roots::digest(&json!({"domain":"keelume.attempt.save-index-projection.v1", "projection":index}))
}

impl SaveExpectedStateV1 {
    pub fn from_facts(
        raw_head: Vec<u8>,
        symbolic_target: String,
        before_commit: Vec<u8>,
        candidate_commit: Vec<u8>,
        before: &SaveIndexProjectionV1,
        after: &SaveIndexProjectionV1,
    ) -> Result<Self, Error> {
        if !symbolic_target.starts_with("refs/heads/")
            || raw_head != format!("ref: {symbolic_target}\n").as_bytes()
            || before.object_format != after.object_format
            || before_commit.len() != before.object_format.oid_bytes()
            || candidate_commit.len() != before.object_format.oid_bytes()
            || before_commit == candidate_commit
        {
            return Err(invalid("invalid fixed save HEAD/format transition"));
        }
        Ok(Self {
            raw_head,
            symbolic_target,
            before_commit,
            candidate_commit,
            before_index: index_projection_root(before)?,
            after_index: index_projection_root(after)?,
        })
    }

    /// Normal entry, retry and query consume this same classification. Locks
    /// here are unowned observations; a live owned transaction uses its own
    /// checked stage result and must not pretend its locks are absent.
    pub fn classify(
        &self,
        pin: Option<&[u8]>,
        actual: &SaveEffectObservationV1,
    ) -> Result<SaveRecoveryStateV1, Error> {
        if actual.index_lock.is_some() || actual.head_lock.is_some() || actual.branch_lock.is_some()
        {
            return Err(failure(
                Code::WorksetChanged,
                "unowned save lock: preserve it and refuse remaining effects",
            ));
        }
        if actual.raw_head != self.raw_head || actual.symbolic_target != self.symbolic_target {
            return Err(failure(
                Code::BranchModeChanged,
                "save HEAD is not the original exact branch",
            ));
        }
        if pin.is_some_and(|pin| pin != self.candidate_commit) {
            return Err(failure(
                Code::OperationConflict,
                "operation pin belongs to another complete intent/candidate",
            ));
        }
        let index = index_projection_root(&actual.index)?;
        let before = index == self.before_index;
        let after = index == self.after_index;
        if actual.branch_oid == self.before_commit {
            match (pin, before, after) {
                (None, true, _) => Ok(SaveRecoveryStateV1::NoPinBefore),
                (Some(_), true, _) => Ok(SaveRecoveryStateV1::PinBefore),
                (Some(_), false, true) => Ok(SaveRecoveryStateV1::IndexInstalled),
                _ => Err(failure(
                    Code::WorksetChanged,
                    "save index/pin is a third value",
                )),
            }
        } else if actual.branch_oid == self.candidate_commit && after && pin.is_some() {
            Ok(SaveRecoveryStateV1::GitCompleteNeedsSync)
        } else {
            Err(failure(
                Code::StaleBase,
                "save ref/index is not a permitted index-first partial state",
            ))
        }
    }
}

/// Compact owner evidence for one controlled save. The complete request is
/// retained once in its event; current state retains no raw index/object table.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(in crate::attempt) struct AttemptSaveRecordV1 {
    operation_epoch: keelume_model::OperationEpoch,
    operation_id: Sha256Digest,
    proposal: SaveBindingProposalV2,
    authorization: SaveAuthorizationV1,
    intent_digest: Sha256Digest,
    request_fingerprint: Sha256Digest,
    candidate: GitCommitId,
    committed_at_ms: u64,
    final_intent: intent::SaveFinalIntentV1,
    saved_candidate_count: u64,
    proof: SavePolicyProofV1,
    authority_originals: CanonicalPayload,
    root: Sha256Digest,
}

impl AttemptSaveRecordV1 {
    pub(in crate::attempt) fn operation_epoch(&self) -> keelume_model::OperationEpoch {
        self.operation_epoch
    }
    pub(in crate::attempt) fn operation_id(&self) -> &Sha256Digest {
        &self.operation_id
    }
    pub(super) fn coordinate(&self) -> Result<AttemptCurrentCoordinateV1, Error> {
        Ok(AttemptCurrentCoordinateV1 {
            operation_epoch: self.operation_epoch,
            operation_id: self.operation_id.clone(),
            sequence: self.final_intent.final_sequence()?,
        })
    }
    pub(in crate::attempt) fn matches_final_before(
        &self,
        profile: &CurrentProfile,
        observed: &AttemptCurrentCutV1,
        roots: &[OwnerRoot],
    ) -> Result<bool, Error> {
        self.final_intent.matches_before(profile, observed, roots)
    }
    pub(super) fn previous_coordinate(&self) -> &AttemptCurrentCoordinateV1 {
        &self.proof.previous_last_coordinate
    }
    pub(super) fn previous_participants(&self) -> &DeclaredParticipantBasisV1 {
        &self.proof.previous_participants
    }
    pub(super) fn saved_count(&self) -> Result<usize, Error> {
        self.saved_candidate_count
            .try_into()
            .map_err(|_| invalid("save count overflow"))
    }
    pub(super) fn ancestry(&self) -> &[GitCommitId] {
        &self.proof.ancestry_commits
    }
    pub(super) fn candidate_ref(&self) -> AttemptSavedCandidateV1 {
        AttemptSavedCandidateV1 {
            candidate_root: self.root.clone(),
            commit: self.candidate.clone(),
        }
    }
    pub(super) fn additions(&self) -> Vec<DeclaredContributionV1> {
        vec![DeclaredContributionV1 {
            declared_reference: self.proposal.actor_reference.clone(),
            role: DeclaredContributionRoleV1::Implementer,
            source_operation_epoch: self.operation_epoch,
            source_operation_id: self.operation_id.clone(),
            target: DeclaredContributionTargetV1::Attempt {
                attempt_id: self.proposal.attempt_id.clone(),
            },
        }]
    }
    pub(super) fn participants(&self) -> Result<DeclaredParticipantBasisV1, Error> {
        DeclaredParticipantBasisV1::extend(
            self.proposal.generation_id.clone(),
            Some(self.previous_participants()),
            self.root.clone(),
            vec![DeclaredContributionV1 {
                declared_reference: self.proposal.actor_reference.clone(),
                role: DeclaredContributionRoleV1::Implementer,
                source_operation_epoch: self.operation_epoch,
                source_operation_id: self.operation_id.clone(),
                target: DeclaredContributionTargetV1::Attempt {
                    attempt_id: self.proposal.attempt_id.clone(),
                },
            }],
        )
        .map_err(invalid)
    }
    pub(in crate::attempt) fn check_request(
        &self,
        request: &request::AttemptSaveRequestV1,
    ) -> Result<(), Error> {
        if self.operation_epoch != request.operation_epoch()
            || self.operation_id != *request.operation_id()
            || self.proposal != *request.proposal()
            || self.authorization != *request.authorization()
            || self.intent_digest != request.intent_digest()?
            || self.request_fingerprint
                != AttemptCurrentRequestV1::Save(request.clone()).fingerprint()?
            || !own_save_binding(
                request.workspace_binding(),
                &self.proof.workspace.binding,
                &self.candidate,
            )
            || self.proof.raw_cumulative_paths != request.raw_cumulative_paths()
            || !self.proof.selected_paths.iter().eq(request
                .originals()
                .paths
                .iter()
                .map(|p| &p.path))
        {
            return Err(invalid("save differs from its complete original request"));
        }
        Ok(())
    }
    pub(super) fn validate_history(
        &self,
        record: &AttemptCurrentRecordV1,
        history: AttemptHistoryFactsV1<'_>,
    ) -> Result<(), Error> {
        let (proof, before, target) = history.restore_successor(&self.authority_originals)?;
        intent::validate_authority_originals(&proof, &self.proposal)?;
        let binding = record
            .bindings
            .iter()
            .find(|binding| binding.root == self.proposal.old_binding_root)
            .ok_or_else(|| invalid("saved historical binding is absent"))?;
        AttemptBindingWorkPackageApprovalOriginalV1 { binding }.validate_original(&before)?;
        self.proof.work_package_source.validate_original(&target)?;
        Ok(())
    }
    pub(super) fn validate(&self, record: &AttemptCurrentRecordV1) -> Result<(), Error> {
        if rooted(self, "root", "keelume.attempt.saved.v1")? != self.root {
            return Err(invalid("saved record root differs"));
        }
        self.final_intent
            .validate(&self.proposal, self.operation_epoch, &self.operation_id)?;
        self.authorization.check(
            &self.proposal,
            self.operation_epoch,
            &self.operation_id,
            self.committed_at_ms,
            &[],
        )?;
        validate_save_proof(record, &self.proposal, &self.proof)
    }
}

impl AttemptCurrentV2 {
    /// App calls only after Git's closed completion producer has established
    /// the candidate and synchronization. Admission borrows this prepared input
    /// and is checked again at the canonical boundary; no serialization permit.
    pub fn prepare_saved(
        &self,
        profile: &CurrentProfile,
        prepared: &PreparedSaveIntentV1,
        admission: &SaveAdmissionV1<'_>,
    ) -> Result<PreparedAttemptCurrentV1, Error> {
        let command = AttemptCurrentRequestV1::Save(prepared.request.clone());
        require_supported_profile(profile)?;
        self.validate_save_advance(prepared, admission.advance)?;
        if !std::ptr::eq(admission.prepared, prepared)
            || admission.effect != SaveEffectV1::Canonical
            || admission.record.root() != &prepared.request.proposal().original_attempt_record_root
            || admission.authorization != prepared.request.authorization()
        {
            return Err(invalid("canonical save lacks its current admission"));
        }
        let mut saved = AttemptSaveRecordV1 {
            operation_epoch: command.operation_epoch(),
            operation_id: command.operation_id().clone(),
            proposal: prepared.request.proposal().clone(),
            authorization: prepared.request.authorization().clone(),
            intent_digest: prepared.intent_digest.clone(),
            request_fingerprint: command.fingerprint()?,
            candidate: prepared.candidate_commit.clone(),
            committed_at_ms: admission.observed_at_ms,
            final_intent: intent::SaveFinalIntentV1::from_advance(admission.advance),
            saved_candidate_count: admission.record.saved_candidates.len() as u64,
            proof: prepared.proof.clone(),
            authority_originals: prepared.authority_originals.to_payload().clone(),
            root: keelume_model::Sha256Digest::zero(),
        };
        saved.root = rooted(&saved, "root", "keelume.attempt.saved.v1")?;
        let next = self.reduce_save(saved)?;
        self.stage(command, next)
    }

    pub(super) fn reduce_save(
        &self,
        saved: AttemptSaveRecordV1,
    ) -> Result<AttemptCurrentRecordV1, Error> {
        let p = &saved.proposal;
        let previous = self
            .record(&p.attempt_id)
            .ok_or_else(|| invalid("Save predecessor is absent"))?;
        if previous.state() != AttemptState::InProgress
            || previous.implementer_reference() != &p.actor_reference
            || self
                .current_for_work_package(previous.work_package_id())
                .map(AttemptCurrentRecordV1::id)
                != Some(previous.id())
        {
            return Err(invalid("Save requires its actual InProgress implementer"));
        }
        if previous.root != p.original_attempt_record_root
            || previous.binding_root() != &p.old_binding_root
            || previous.last_coordinate != saved.proof.previous_last_coordinate
            || previous.participant_basis != saved.proof.previous_participants
            || previous.required_ancestry_commits() != saved.proof.ancestry_commits
            || previous.saved_candidates.len() != saved.saved_count()?
        {
            return Err(invalid("save did not retain its actual predecessor"));
        }
        saved.validate(previous)?;
        let mut next = previous.clone();
        next.participant_basis = saved.participants()?;
        next.contribution_steps.push(progress::contribution_step(
            previous,
            AttemptCurrentActionV1::Save,
            saved.coordinate()?,
            saved.root.clone(),
            saved.additions(),
            &next.participant_basis,
            Some(saved.candidate_ref()),
        ));
        next.last_coordinate = saved.coordinate()?;
        next.saved_candidates.push(saved.candidate_ref());
        next.controlled_saves.push(saved);
        next.root = rooted(&next, "root", "keelume.attempt.record.v1")?;
        self.validate_record(&next)?;
        Ok(next)
    }
}

fn validate_save_proof(
    record: &AttemptCurrentRecordV1,
    proposal: &SaveBindingProposalV2,
    proof: &SavePolicyProofV1,
) -> Result<(), Error> {
    let cut = &proposal.authority_cut;
    let at = record
        .bindings
        .iter()
        .position(|b| b.root == proposal.old_binding_root)
        .ok_or_else(|| invalid("save binding is absent"))?;
    let binding = &record.bindings[at];
    let source = &proof.work_package_source;
    source.validate()?;
    if proposal.project_id != *record.project_id()
        || proposal.generation_id != *record.generation_id()
        || proposal.attempt_id != *record.id()
        || proposal.work_package_id != *record.work_package_id()
        || proposal.actor_reference != *record.implementer_reference()
        || proposal.checked_root()? != proposal.root
        || binding.work_package_source.approved_ref != proposal.old_approved_ref
        || binding.introduced_at.sequence > cut.sequence
        || record
            .bindings
            .get(at + 1)
            .is_some_and(|b| b.introduced_at.sequence <= cut.sequence)
        || source.project_id != proposal.project_id
        || source.generation_id != proposal.generation_id
        || source.approved_ref != proposal.new_approved_ref
        || source.source_cut != cut.sequence
        || source.planning_root != cut.planning_root
        || source.work_package_root != cut.work_package_root
        || proof.previous_last_coordinate.sequence < record.bindings[0].introduced_at.sequence
        || proof.previous_last_coordinate.sequence > cut.sequence
        || proof.previous_participants.generation_id() != record.generation_id()
        || roots::workspace_receipt_root(&proof.workspace)? != proof.workspace.root
        || super::super::workspace::workspace_identity_difference(
            &binding.workspace,
            &workspace_observation(&proof.workspace),
        )
        .is_some()
        || roots::workset_root(&proof.workset)? != proof.workset.root
        || proof.workset.attempt_id != *record.id()
        || proof.workset.workset_policy != binding.workset_policy
        || &proof.workset.head
            != super::super::workspace::head_commit(&proof.workspace.binding.head)
        || !ordered(&proof.ancestry_commits)
        || !proof
            .ancestry_commits
            .contains(record.original_delivery_base())
        || !ordered(&proof.raw_cumulative_paths)
        || !ordered(&proof.selected_paths)
        || proof.selected_paths.is_empty()
        || !ordered(&proof.cumulative_paths)
        || !ordered(&proof.gitlink_roots)
        || rooted(proof, "root", "keelume.attempt.save-policy-proof.v1")? != proof.root
    {
        return Err(invalid("save proof identity/source/workset differs"));
    }
    match (
        binding
            .workset_policy
            .as_ref()
            .and_then(|p| p.canonical_projection),
        proof.cumulative_projection.as_ref(),
    ) {
        (Some(version), Some(p))
            if p.version == version
                && p.source.generation_id() == record.generation_id()
                && p.source.matches_project(record.project_id())
                && p.source.sequence() == cut.sequence
                && p.source.event_digest() == Some(&cut.event_digest)
                && p.raw_changed_paths == proof.raw_cumulative_paths
                && p.validate(
                    record.original_delivery_base(),
                    &proof.workset.head,
                    &proof.cumulative_paths,
                ) => {}
        (None, None) if proof.raw_cumulative_paths == proof.cumulative_paths => {}
        _ => return Err(invalid("save projection differs from exact cut/range")),
    }
    progress::check_current_findings(
        record,
        binding,
        cut,
        &source.qualification_root,
        &proof.findings,
        AttemptFindingActionV1::Continue,
    )?;
    let mut paths = proof.cumulative_paths.clone();
    paths.extend(proof.selected_paths.iter().cloned());
    let paths = normalized_paths(&paths);
    if !proof.paths.iter().map(|r| &r.path).eq(paths.iter()) {
        return Err(invalid(
            "save path observations omit selected/cumulative paths",
        ));
    }
    progress::authorize_recorded_paths(
        record,
        &binding.allowed_paths,
        &proof.workspace,
        &proof.gitlink_roots,
        &proof.paths,
        &paths,
    )
}

pub(in crate::attempt) fn decode_record(
    value: &Value,
    id: &AttemptId,
) -> Result<AttemptSaveRecordV1, Error> {
    let v = wire::object(
        value,
        &[
            "operation_epoch",
            "operation_id",
            "proposal",
            "authorization",
            "intent_digest",
            "request_fingerprint",
            "candidate",
            "committed_at_ms",
            "final_intent",
            "saved_candidate_count",
            "proof",
            "authority_originals",
            "root",
        ],
    )?;
    let proof = decode_proof(&v["proof"], id)?;
    Ok(AttemptSaveRecordV1 {
        operation_epoch: keelume_model::OperationEpoch::new(wire::number(&v["operation_epoch"])?)
            .map_err(|error| invalid(error.to_string()))?,
        operation_id: wire::digest(&v["operation_id"])?,
        proposal: request::proposal(&v["proposal"])?,
        authorization: SaveAuthorizationV1::from_value(&v["authorization"])?,
        intent_digest: wire::digest(&v["intent_digest"])?,
        request_fingerprint: wire::digest(&v["request_fingerprint"])?,
        candidate: GitCommitId::new(wire::string(&v["candidate"])?)
            .map_err(|e| invalid(e.to_string()))?,
        committed_at_ms: wire::number(&v["committed_at_ms"])?,
        final_intent: intent::SaveFinalIntentV1::decode(&v["final_intent"])?,
        saved_candidate_count: wire::number(&v["saved_candidate_count"])?,
        proof,
        authority_originals: CanonicalPayload::from_value(v["authority_originals"].clone())
            .map_err(|error| invalid(error.to_string()))?,
        root: wire::digest(&v["root"])?,
    })
}

// Accept only the original binding or this request's exact branch result.
// Identity, base, and branch name do not become freely rebindable on retry.
fn own_save_binding(
    before: &WorkspaceBinding,
    observed: &WorkspaceBinding,
    candidate: &GitCommitId,
) -> bool {
    let mut expected = before.clone();
    let keelume_model::GitHead::Branch { name, .. } = &before.head else {
        return false;
    };
    expected.head = keelume_model::GitHead::Branch {
        name: name.clone(),
        commit: candidate.clone(),
    };
    if before == observed || &expected == observed {
        return true;
    }
    // A fresh ordinary binder after a completed Git save uses candidate as its
    // base. Admit that one concrete pair; no arbitrary ancestor rebind.
    expected.base_commit = candidate.clone();
    &expected == observed
}

/// One support decision for prepare, normal admission and recovery. Git reports
/// conversion facts but does not decide whether saving them is permitted.
pub fn select_supported_save_paths(
    originals: &SaveOriginalPackageV1,
    conversions: &[SavePathConversionV1],
    index: &SaveIndexProjectionV1,
) -> Result<Vec<SaveIndexChangeV1>, Error> {
    if conversions.len() != originals.paths.len()
        || conversions
            .iter()
            .zip(&originals.paths)
            .any(|(c, p)| c.path != p.path || !c.required.is_empty())
    {
        return Err(failure(
            Code::WorksetChanged,
            "save requires unsupported content conversion",
        ));
    }
    select_saved_paths(&originals.paths, index)
}

pub(super) fn decode_proof(value: &Value, id: &AttemptId) -> Result<SavePolicyProofV1, Error> {
    let p = wire::object(
        value,
        &[
            "previous_last_coordinate",
            "previous_participants",
            "work_package_source",
            "findings",
            "workspace",
            "workset",
            "ancestry_commits",
            "raw_cumulative_paths",
            "selected_paths",
            "cumulative_paths",
            "cumulative_projection",
            "paths",
            "gitlink_roots",
            "root",
        ],
    )?;
    Ok(SavePolicyProofV1 {
        previous_last_coordinate: wire::coordinate(&p["previous_last_coordinate"])?,
        previous_participants: wire::participant(&p["previous_participants"])?,
        work_package_source: wire::source(&p["work_package_source"])?,
        findings: wire::findings(&p["findings"])?,
        workspace: super::super::wire::decode_workspace(p["workspace"].clone(), id)?,
        workset: wire::workset(&p["workset"])?,
        ancestry_commits: wire::commits(&p["ancestry_commits"])?,
        raw_cumulative_paths: wire::paths(&p["raw_cumulative_paths"])?,
        selected_paths: wire::paths(&p["selected_paths"])?,
        cumulative_paths: wire::paths(&p["cumulative_paths"])?,
        cumulative_projection: if p["cumulative_projection"].is_null() {
            None
        } else {
            Some(super::super::wire::decode_canonical_projection(
                p["cumulative_projection"].clone(),
                id,
            )?)
        },
        paths: wire::array(&p["paths"])?
            .iter()
            .map(wire::recorded_path)
            .collect::<Result<_, _>>()?,
        gitlink_roots: wire::paths(&p["gitlink_roots"])?,
        root: wire::digest(&p["root"])?,
    })
}
