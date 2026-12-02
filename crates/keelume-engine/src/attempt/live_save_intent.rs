//! One Attempt-owned durable Save intent. The journal is the existing canonical
//! event stream; runtime revocation and Git effects are subsequent App work.
use super::*;
use keelume_model::event::{OperationAddress, OperationKey};

pub const SAVE_INTENT_ROUTE: &str = "attempt_save_intent";
pub const SAVE_INTENT_ACTION: &str = "keelume.attempt.save-intent.v1";
const INTENT_ENCODING: &str = "attempt_save_intent_v1";

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(in crate::attempt) struct PendingSaveFactV1 {
    key: OperationKey,
    proposal: SaveBindingProposalV2,
    request_fingerprint: Sha256Digest,
    intent_digest: Sha256Digest,
    candidate: GitCommitId,
    admitted_at_ms: u64,
    before_roots: Vec<OwnerRoot>,
    predecessor: AttemptRecordLinkV1,
    request_ref: ContentRefV1,
    originals_ref: ContentRefV1,
    preparation_ref: ContentRefV1,
    authority_ref: ContentRefV1,
    root: Sha256Digest,
}

/// An anchor is installed only by completion/replay of an actual Store event.
/// App supplies a Store-decoded event; this owner never duplicates the ledger
/// codec, proves durability from a receipt string, or computes a new receipt.
#[derive(Clone, Debug)]
pub struct SaveIntentAnchorV1 {
    event: StoredEvent,
    payload: CurrentEventPayload,
    original: AttemptContentV1,
    body: AttemptContentV1,
}
impl SaveIntentAnchorV1 {
    pub fn from_event(
        profile: &CurrentProfile,
        event: &StoredEvent,
        payload: &CurrentEventPayload,
    ) -> Result<Self, Error> {
        require_supported_profile(profile)?;
        payload.validate().map_err(|e| invalid(e.to_string()))?;
        payload
            .validate_event_identity(event)
            .map_err(|e| invalid(e.to_string()))?;
        if &payload.profile != profile
            || !matches!(payload.operation_address, OperationAddress::SaveIntent(_))
            || payload.route.as_str() != SAVE_INTENT_ROUTE
            || event.action.as_str() != SAVE_INTENT_ACTION
            || event.schema_version != 1
            || event.protocol != keelume_model::NG_PROTOCOL
            || event.sequence < 2
            || event.previous_digest.is_none()
            || !event.artifacts.is_empty()
        {
            return Err(invalid("not an original Save intent event"));
        }
        let body_payload = payload
            .to_body_payload()
            .map_err(|e| invalid(e.to_string()))?;
        let body = AttemptContentV1::capture(body_payload.as_value().clone())?;
        let envelope =
            keelume_model::current::CurrentEventEnvelopeV1::new(payload, body.reference().clone())
                .map_err(|e| invalid(e.to_string()))?;
        if envelope.to_payload().map_err(|e| invalid(e.to_string()))? != event.payload {
            return Err(invalid(
                "Save intent body differs from original event envelope",
            ));
        }
        Ok(Self {
            event: event.clone(),
            payload: payload.clone(),
            original: AttemptContentV1::capture(value(event)?)?,
            body,
        })
    }
    pub fn event(&self) -> &StoredEvent {
        &self.event
    }
    pub fn payload(&self) -> &CurrentEventPayload {
        &self.payload
    }
    pub fn receipt(&self) -> EventReceipt {
        EventReceipt::from(&self.event)
    }
    pub fn event_reference(&self) -> &ContentRefV1 {
        self.original.reference()
    }
    pub fn body_reference(&self) -> &ContentRefV1 {
        self.body.reference()
    }
}

#[derive(Clone, Debug)]
pub(in crate::attempt) struct PendingSaveV1 {
    fact: PendingSaveFactV1,
    contents: Vec<AttemptContentV1>,
    anchor: Option<SaveIntentAnchorV1>,
}
impl PendingSaveV1 {
    pub(in crate::attempt) fn key(&self) -> &OperationKey {
        &self.fact.key
    }
    pub(in crate::attempt) fn root(&self) -> &Sha256Digest {
        &self.fact.root
    }
    pub(in crate::attempt) fn intent_sequence(&self) -> Result<u64, Error> {
        self.anchor
            .as_ref()
            .map(|a| a.event.sequence)
            .ok_or_else(|| invalid("pending Save anchor absent"))
    }
    pub(in crate::attempt) fn current_fact(&self) -> Result<Value, Error> {
        let anchor = self
            .anchor
            .as_ref()
            .ok_or_else(|| invalid("uncommitted Save intent has no base anchor"))?;
        Ok(
            json!({"fact":self.fact,"anchor_ref":anchor.event_reference(),"anchor_body_ref":anchor.body_reference()}),
        )
    }
    pub(in crate::attempt) fn contents(&self) -> Result<Vec<AttemptContentV1>, Error> {
        let anchor = self
            .anchor
            .as_ref()
            .ok_or_else(|| invalid("uncommitted Save intent has no retained receipt"))?;
        let mut contents = self.contents.clone();
        contents.extend([anchor.original.clone(), anchor.body.clone()]);
        Ok(contents)
    }
}

/// Enumeration is by full key. The cursor is exclusive and never an operation
/// namespace alias, continuation permit, success result or TTL extension.
#[derive(Clone, Debug, Serialize)]
pub struct PendingSaveSummaryV1 {
    pub operation: OperationKey,
    pub attempt_id: AttemptId,
    pub candidate: GitCommitId,
    pub request_fingerprint: Sha256Digest,
    pub intent_digest: Sha256Digest,
    pub intent_receipt: EventReceipt,
    pub pending_root: Sha256Digest,
}

#[derive(Clone, Debug)]
pub struct PendingSaveReadV1 {
    pending: PendingSaveV1,
}
impl PendingSaveReadV1 {
    pub fn operation_key(&self) -> &OperationKey {
        &self.pending.fact.key
    }
    pub fn content_references(&self) -> Vec<ContentRefV1> {
        fact_references(&self.pending.fact)
    }
    pub fn authority_reference(&self) -> &ContentRefV1 {
        &self.pending.fact.authority_ref
    }
    pub fn intent_anchor(&self) -> &SaveIntentAnchorV1 {
        self.pending.anchor.as_ref().expect("committed read set")
    }
}

pub struct ResolvedPendingSaveV1 {
    pending: PendingSaveV1,
    prepared: PreparedSaveIntentV1,
}
impl ResolvedPendingSaveV1 {
    pub fn request(&self) -> &request::AttemptSaveRequestV1 {
        &self.prepared.request
    }
    pub fn candidate_commit(&self) -> &GitCommitId {
        &self.prepared.candidate_commit
    }
    pub fn intent_receipt(&self) -> EventReceipt {
        self.pending
            .anchor
            .as_ref()
            .expect("committed pending")
            .receipt()
    }
    pub fn authority_originals(&self) -> &CanonicalPayload {
        self.prepared.authority_originals.to_payload()
    }

    /// Reconcile the immutable intent's physical identity before Git interprets
    /// the original package and classifies HEAD, index and reference effects.
    pub fn issued_repository_at(
        &self,
        current: &CapsuleWorkspaceFactsV1,
    ) -> Option<keelume_model::candidate_save::SaveRepositoryIdentityV1> {
        let issued = &self.prepared.proof.workspace;
        if !matches!(
            crate::attempt::workspace::workspace_identity_difference(issued, current),
            None | Some(Code::BranchModeChanged)
        ) {
            return None;
        }
        // A legacy receipt has no independent cross-mount proof. Even a
        // compatibility hint in current facts cannot fill in its missing pin.
        if issued.durable_mount.is_none()
            && (issued.canonical_root_identity != current.canonical_root_identity
                || issued.implementation_root_identity != current.implementation_root_identity
                || issued.implementation_git_dir_identity
                    != current.implementation_git_dir_identity
                || issued.common_dir_identity != current.common_dir_identity)
        {
            return None;
        }
        Some(keelume_model::candidate_save::SaveRepositoryIdentityV1 {
            root: issued.binding.implementation_root.as_str().to_owned(),
            root_identity: issued.implementation_root_identity,
            git_dir: issued.implementation_git_dir.as_str().to_owned(),
            git_dir_identity: issued.implementation_git_dir_identity,
            common_dir: issued.binding.git_common_dir.as_str().to_owned(),
            common_dir_identity: issued.common_dir_identity,
        })
    }
}

/// The only supported source-cut advancement for Save. Private construction;
/// no serde constructor, bypass flag, mutable request or blanket lease.
pub struct VerifiedOwnSaveIntentV1 {
    key: OperationKey,
    pending_root: Sha256Digest,
    fingerprint: Sha256Digest,
    original_cut: AttemptCurrentCutV1,
    current_cut: AttemptCurrentCutV1,
    current_roots: Vec<OwnerRoot>,
    anchor: SaveIntentAnchorV1,
}
impl VerifiedOwnSaveIntentV1 {
    pub fn original_cut(&self) -> &AttemptCurrentCutV1 {
        &self.original_cut
    }
    pub fn current_cut(&self) -> &AttemptCurrentCutV1 {
        &self.current_cut
    }
    pub fn current_roots(&self) -> &[OwnerRoot] {
        &self.current_roots
    }
    pub fn intent_receipt(&self) -> EventReceipt {
        self.anchor.receipt()
    }
}

pub struct PreparedSaveIntentCommitV1 {
    next: AttemptCurrentV2,
    pending: PendingSaveV1,
    delta: OwnerDelta,
    first_result: CanonicalPayload,
}
impl PreparedSaveIntentCommitV1 {
    pub fn operation_address(&self) -> OperationAddress {
        OperationAddress::SaveIntent(self.pending.fact.key.clone())
    }
    pub fn request_fingerprint(&self) -> &Sha256Digest {
        &self.pending.fact.request_fingerprint
    }
    pub fn delta(&self) -> &OwnerDelta {
        &self.delta
    }
    pub fn contents(&self) -> &[AttemptContentV1] {
        &self.pending.contents
    }
    pub fn first_result(&self) -> &CanonicalPayload {
        &self.first_result
    }
    pub fn next(&self) -> &AttemptCurrentV2 {
        &self.next
    }
    pub fn completed(
        &self,
        profile: &CurrentProfile,
        event: &StoredEvent,
        payload: &CurrentEventPayload,
    ) -> Result<(AttemptCurrentV2, EventReceipt), Error> {
        let anchor = SaveIntentAnchorV1::from_event(profile, event, payload)?;
        check_anchor(&self.pending.fact, &anchor)?;
        if payload.deltas.as_slice() != [self.delta.clone()]
            || payload.first_result != self.first_result
            || attempt_root(&payload.after_roots)? != self.next.root()
        {
            return Err(invalid(
                "durable Save intent differs from sealed preparation",
            ));
        }
        let mut next = self.next.clone();
        let pending = next
            .pending_saves
            .get_mut(&self.pending.fact.key)
            .ok_or_else(|| invalid("prepared pending is absent"))?;
        pending.anchor = Some(anchor);
        Ok((next, EventReceipt::from(event)))
    }
}

#[derive(Clone, Debug)]
pub struct AttemptSaveIntentReadV1 {
    fact: PendingSaveFactV1,
    delta: OwnerDelta,
}
pub struct ResolvedSaveIntentV1 {
    pending: PendingSaveV1,
    prepared: PreparedSaveIntentV1,
}
impl ResolvedSaveIntentV1 {
    pub fn request(&self) -> &request::AttemptSaveRequestV1 {
        &self.prepared.request
    }
    pub fn authority_originals(&self) -> &CanonicalPayload {
        self.prepared.authority_originals.to_payload()
    }
}
impl AttemptSaveIntentReadV1 {
    pub fn from_payload(
        profile: &CurrentProfile,
        payload: &CurrentEventPayload,
    ) -> Result<Self, Error> {
        require_supported_profile(profile)?;
        payload.validate().map_err(|e| invalid(e.to_string()))?;
        let keelume_model::current::BeforeRoots::Initialized(before) = &payload.before_roots else {
            return Err(invalid("Save intent cannot initialize authority"));
        };
        payload
            .validate_against(profile, Some(before))
            .map_err(|e| invalid(e.to_string()))?;
        let [delta] = payload.deltas.as_slice() else {
            return Err(invalid("Save intent requires one Attempt delta"));
        };
        if delta.owner != CurrentOwner::Attempt
            || delta.delta_version != AttemptCurrentV2::SUPPORTED_CURRENT_VERSION
            || payload.route.as_str() != SAVE_INTENT_ROUTE
        {
            return Err(invalid("wrong Save intent owner, version or route"));
        }
        let fields = wire::object(delta.payload.as_value(), &["encoding", "pending"])?;
        if fields["encoding"] != json!(INTENT_ENCODING) {
            return Err(invalid("unsupported Save intent encoding"));
        }
        let fact = decode_fact(&fields["pending"])?;
        if payload.operation_address != OperationAddress::SaveIntent(fact.key.clone())
            || payload.request_fingerprint != fact.request_fingerprint
            || before != &fact.before_roots
        {
            return Err(invalid("Save intent address/fingerprint/source differs"));
        }
        Ok(Self {
            fact,
            delta: delta.clone(),
        })
    }
    pub fn content_references(&self) -> Vec<ContentRefV1> {
        fact_references(&self.fact)
    }
    pub fn operation_key(&self) -> &OperationKey {
        &self.fact.key
    }
    pub fn proposal(&self) -> &SaveBindingProposalV2 {
        &self.fact.proposal
    }
    pub fn request_reference(&self) -> &ContentRefV1 {
        &self.fact.request_ref
    }
    pub fn authority_reference(&self) -> &ContentRefV1 {
        &self.fact.authority_ref
    }
    pub fn request_content_references(
        &self,
        metadata: &CanonicalPayload,
    ) -> Result<Vec<ContentRefV1>, Error> {
        AttemptContentV1::new(self.fact.request_ref.clone(), metadata.clone())?;
        let refs = wire::request_content_references(metadata.as_value())?;
        if refs != vec![self.fact.originals_ref.clone()] {
            return Err(invalid("Save intent originals descriptor differs"));
        }
        Ok(refs)
    }
    pub fn resolve(
        &self,
        contents: &[AttemptContentV1],
        authority_originals: &crate::work_package_spec::live::WorkPackageApprovedSuccessorOriginalsV1,
    ) -> Result<ResolvedSaveIntentV1, Error> {
        let prepared = resolve_preparation(&self.fact, contents, authority_originals)?;
        let map = wire::ContentMap::new(contents)?;
        let retained = fact_references(&self.fact)
            .into_iter()
            .map(|r| {
                Ok(AttemptContentV1 {
                    payload: wire::shared_content(&r, &map)?,
                    reference: r,
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(ResolvedSaveIntentV1 {
            pending: PendingSaveV1 {
                fact: self.fact.clone(),
                contents: retained,
                anchor: None,
            },
            prepared,
        })
    }
}

impl AttemptCurrentV2 {
    /// Existing checked WorkPackage proof originals needed by this pending closure.
    /// This neither copies complete owner state nor restores current authority.
    pub fn pending_save_authority_contents(&self) -> impl Iterator<Item = &AttemptContentV1> {
        self.pending_saves.values().map(|pending| {
            pending
                .contents
                .iter()
                .find(|content| content.reference() == &pending.fact.authority_ref)
                .expect("validated pending authority original")
        })
    }

    pub fn prepare_save_intent_commit(
        &self,
        profile: &CurrentProfile,
        prepared: &PreparedSaveIntentV1,
        before_roots: &[OwnerRoot],
        owners: AttemptContinueOwnerFactsV1<'_>,
        now_ms: u64,
        prohibitions: &[SaveProhibitionV1],
    ) -> Result<PreparedSaveIntentCommitV1, Error> {
        self.check_save_intent_admission(
            profile,
            prepared,
            before_roots,
            owners,
            now_ms,
            prohibitions,
        )?;
        self.capture_save_intent(prepared, before_roots, now_ms)
    }

    /// Admission before pre-intent metadata effects, without recapturing the
    /// potentially large request/content closure at each observation point.
    pub fn check_save_intent_admission(
        &self,
        profile: &CurrentProfile,
        prepared: &PreparedSaveIntentV1,
        before_roots: &[OwnerRoot],
        owners: AttemptContinueOwnerFactsV1<'_>,
        now_ms: u64,
        prohibitions: &[SaveProhibitionV1],
    ) -> Result<(), Error> {
        let command = AttemptCurrentRequestV1::Save(prepared.request.clone());
        let p = prepared.request.proposal();
        let observed = AttemptCurrentCutV1::from_roots(
            profile,
            p.authority_cut.sequence,
            p.authority_cut.event_digest.clone(),
            before_roots,
        )?;
        self.check_cut(profile, &command, &observed)?;
        if self.pending_saves.contains_key(&command.operation_key()) {
            return Err(failure(
                Code::OperationConflict,
                "Save intent already exists; use its canonical pending recovery",
            ));
        }
        let record = self.save_subject(&observed, &p.attempt_id, &p.actor_reference)?;
        if self.save_binding_proposal(
            profile,
            &observed,
            &p.attempt_id,
            &p.actor_reference,
            owners,
        )? != *p
            || !prepared.authority_originals.matches_originals(
                owners.before,
                owners.current.original,
                owners.current.qualified,
                owners.successor,
            )
        {
            return Err(invalid(
                "Save intent owner originals differ from preparation",
            ));
        }
        prepared.request.authorization().check(
            p,
            command.operation_epoch(),
            command.operation_id(),
            now_ms,
            prohibitions,
        )?;
        validate_prepared(record, prepared)?;
        for other in self.current_records() {
            if other.id() != record.id() && other.state() == AttemptState::InProgress {
                check_scope_pair(other, record)?;
            }
        }
        Ok(())
    }

    fn capture_save_intent(
        &self,
        prepared: &PreparedSaveIntentV1,
        before_roots: &[OwnerRoot],
        now_ms: u64,
    ) -> Result<PreparedSaveIntentCommitV1, Error> {
        let command = AttemptCurrentRequestV1::Save(prepared.request.clone());
        let p = prepared.request.proposal();
        let record = self.record(&p.attempt_id).expect("admitted Save subject");
        let mut request_value = value(&command)?;
        let originals = AttemptContentV1::capture(
            request_value
                .as_object_mut()
                .and_then(|m| m.remove("originals"))
                .ok_or_else(|| invalid("Save lacks originals"))?,
        )?;
        let metadata = AttemptContentV1::capture(
            json!({"encoding":"attempt_request_v2","request":request_value,"save_originals":originals.reference()}),
        )?;
        let preparation = AttemptContentV1::capture(
            json!({"proof":prepared.proof,"index_before":prepared.index_before,"index_after":prepared.index_after}),
        )?;
        let authority = AttemptContentV1::capture(
            prepared.authority_originals.to_payload().as_value().clone(),
        )?;
        let mut fact = PendingSaveFactV1 {
            key: command.operation_key(),
            proposal: p.clone(),
            request_fingerprint: command.fingerprint()?,
            intent_digest: prepared.intent_digest.clone(),
            candidate: prepared.candidate_commit.clone(),
            admitted_at_ms: now_ms,
            before_roots: before_roots.to_vec(),
            predecessor: AttemptRecordLinkV1::of(record),
            request_ref: metadata.reference().clone(),
            originals_ref: originals.reference().clone(),
            preparation_ref: preparation.reference().clone(),
            authority_ref: authority.reference().clone(),
            root: keelume_model::Sha256Digest::zero(),
        };
        fact.root = rooted(&fact, "root", "keelume.attempt.pending-save.v1")?;
        self.stage_save_intent(PendingSaveV1 {
            fact,
            contents: vec![metadata, originals, preparation, authority],
            anchor: None,
        })
    }
    fn stage_save_intent(
        &self,
        pending: PendingSaveV1,
    ) -> Result<PreparedSaveIntentCommitV1, Error> {
        if self.pending_saves.contains_key(&pending.fact.key)
            || self.retains_operation(
                pending.fact.key.operation_epoch,
                &pending.fact.key.operation_id,
            )
        {
            return Err(failure(
                Code::OperationConflict,
                "Save operation already retained",
            ));
        }
        let mut next = self.clone();
        next.pending_saves
            .insert(pending.fact.key.clone(), pending.clone());
        next.root = next.compute_root()?;
        let delta = intent_delta(&pending.fact)?;
        let first_result = intent_result(&pending.fact, next.root())?;
        Ok(PreparedSaveIntentCommitV1 {
            next,
            pending,
            delta,
            first_result,
        })
    }
    pub fn apply_save_intent_event(
        &self,
        profile: &CurrentProfile,
        event: &StoredEvent,
        payload: &CurrentEventPayload,
        resolved: &ResolvedSaveIntentV1,
        before_roots: &[OwnerRoot],
        owners: AttemptContinueOwnerFactsV1<'_>,
    ) -> Result<Self, Error> {
        let read = AttemptSaveIntentReadV1::from_payload(profile, payload)?;
        if read.fact != resolved.pending.fact
            || read.delta != intent_delta(&resolved.pending.fact)?
            || before_roots != read.fact.before_roots
        {
            return Err(invalid("Save intent originals belong to another event"));
        }
        let prepared = self.prepare_save_intent_commit(
            profile,
            &resolved.prepared,
            before_roots,
            owners,
            read.fact.admitted_at_ms,
            &[],
        )?;
        if prepared.pending.fact != resolved.pending.fact {
            return Err(invalid("Save intent differs from its owner reducer"));
        }
        Ok(prepared.completed(profile, event, payload)?.0)
    }
    pub fn pending_saves_after(
        &self,
        after: Option<&OperationKey>,
        limit: usize,
    ) -> Result<Vec<PendingSaveSummaryV1>, Error> {
        if after.is_some_and(|key| key.generation_id != self.generation_id) {
            return Err(failure(
                Code::ProjectMismatch,
                "pending cursor generation differs",
            ));
        }
        if limit == 0 || limit > 256 {
            return Err(invalid("pending Save page limit must be 1..=256"));
        }
        let start = after.map_or(std::ops::Bound::Unbounded, std::ops::Bound::Excluded);
        self.pending_saves
            .range::<OperationKey, _>((start, std::ops::Bound::Unbounded))
            .take(limit)
            .map(|(key, p)| {
                let anchor = p
                    .anchor
                    .as_ref()
                    .ok_or_else(|| invalid("pending Save lacks committed intent"))?;
                Ok(PendingSaveSummaryV1 {
                    operation: key.clone(),
                    attempt_id: p.fact.proposal.attempt_id.clone(),
                    candidate: p.fact.candidate.clone(),
                    request_fingerprint: p.fact.request_fingerprint.clone(),
                    intent_digest: p.fact.intent_digest.clone(),
                    intent_receipt: anchor.receipt(),
                    pending_root: p.fact.root.clone(),
                })
            })
            .collect()
    }
    fn checked_pending_save(&self, key: &OperationKey) -> Result<Option<&PendingSaveV1>, Error> {
        if key.generation_id != self.generation_id {
            return Err(failure(
                Code::ProjectMismatch,
                "pending Save generation differs",
            ));
        }
        let pending = self.pending_saves.get(key);
        if pending.is_some_and(|row| row.anchor.is_none()) {
            return Err(invalid("pending Save has no committed original anchor"));
        }
        Ok(pending)
    }
    pub fn pending_save_for_workspace(&self, attempt: &AttemptId) -> bool {
        let Some(record) = self.record(attempt) else {
            return true;
        };
        self.pending_saves.values().any(|pending| {
            self.record(&pending.fact.proposal.attempt_id)
                .is_none_or(|saving| {
                    saving.workspace().implementation_root_identity
                        == record.workspace().implementation_root_identity
                })
        })
    }
    pub fn has_pending_save(&self, key: &OperationKey) -> Result<bool, Error> {
        Ok(self.checked_pending_save(key)?.is_some())
    }
    pub fn pending_save_recovery_read_set(
        &self,
        key: &OperationKey,
    ) -> Result<Option<PendingSaveReadV1>, Error> {
        Ok(self
            .checked_pending_save(key)?
            .map(|pending| PendingSaveReadV1 {
                pending: pending.clone(),
            }))
    }
    /// Match the complete incoming fingerprint before resolving another route or
    /// discovering missing content. This result is pending, never completed Exact.
    fn matching_pending_save(
        &self,
        request: &AttemptCurrentRequestV1,
    ) -> Result<Option<&PendingSaveV1>, Error> {
        let Some(pending) = self.pending_saves.get(&request.operation_key()) else {
            return Ok(None);
        };
        if !matches!(request, AttemptCurrentRequestV1::Save(_))
            || request.fingerprint()? != pending.fact.request_fingerprint
        {
            return Err(failure(
                Code::OperationConflict,
                "operation has a different pending Save request",
            ));
        }
        self.checked_pending_save(&request.operation_key())
    }
    pub fn has_matching_pending_save(
        &self,
        request: &AttemptCurrentRequestV1,
    ) -> Result<bool, Error> {
        Ok(self.matching_pending_save(request)?.is_some())
    }
    pub fn match_pending_save(
        &self,
        request: &AttemptCurrentRequestV1,
    ) -> Result<Option<PendingSaveReadV1>, Error> {
        Ok(self
            .matching_pending_save(request)?
            .map(|pending| PendingSaveReadV1 {
                pending: pending.clone(),
            }))
    }
    pub fn resolve_pending_save(
        &self,
        read: PendingSaveReadV1,
        contents: &[AttemptContentV1],
        authority_originals: &crate::work_package_spec::live::WorkPackageApprovedSuccessorOriginalsV1,
    ) -> Result<ResolvedPendingSaveV1, Error> {
        let actual = self
            .pending_saves
            .get(&read.pending.fact.key)
            .ok_or_else(|| invalid("pending Save is absent"))?;
        if actual.fact != read.pending.fact
            || actual
                .anchor
                .as_ref()
                .map(SaveIntentAnchorV1::event_reference)
                != read
                    .pending
                    .anchor
                    .as_ref()
                    .map(SaveIntentAnchorV1::event_reference)
        {
            return Err(invalid("pending read set belongs to another owner state"));
        }
        let prepared = resolve_preparation(&read.pending.fact, contents, authority_originals)?;
        validate_retained_pending(self, &read.pending, &prepared)?;
        Ok(ResolvedPendingSaveV1 {
            pending: read.pending,
            prepared,
        })
    }
    pub fn restore_prepared_save_intent(
        &self,
        resolved: &ResolvedPendingSaveV1,
    ) -> Result<PreparedSaveIntentV1, Error> {
        let p = self
            .pending_saves
            .get(&resolved.pending.fact.key)
            .ok_or_else(|| invalid("pending Save is absent"))?;
        if p.fact != resolved.pending.fact {
            return Err(invalid("recovery originals differ from pending Save"));
        }
        Ok(resolved.prepared.clone())
    }
    pub fn check_save_intent_advance(
        &self,
        profile: &CurrentProfile,
        resolved: &ResolvedPendingSaveV1,
        observed: &AttemptCurrentCutV1,
        observed_roots: &[OwnerRoot],
    ) -> Result<VerifiedOwnSaveIntentV1, Error> {
        let pending = self
            .pending_saves
            .get(&resolved.pending.fact.key)
            .ok_or_else(|| invalid("pending Save is absent"))?;
        if pending.fact != resolved.pending.fact {
            return Err(invalid("pending Save recovery identity differs"));
        }
        let anchor = pending
            .anchor
            .as_ref()
            .ok_or_else(|| invalid("Save intent receipt is absent"))?;
        let exact = check_exact_intent_cut(
            profile,
            &pending.fact,
            anchor,
            observed,
            observed_roots,
            self.root(),
        )?;
        let record = self.save_subject(
            observed,
            &pending.fact.proposal.attempt_id,
            &pending.fact.proposal.actor_reference,
        )?;
        if AttemptRecordLinkV1::of(record) != pending.fact.predecessor {
            return Err(failure(
                Code::StaleStateRoot,
                "Save intent did not preserve its work record",
            ));
        }
        validate_prepared(record, &resolved.prepared)?;
        Ok(VerifiedOwnSaveIntentV1 {
            key: pending.fact.key.clone(),
            pending_root: pending.fact.root.clone(),
            fingerprint: pending.fact.request_fingerprint.clone(),
            original_cut: pending.fact.proposal.authority_cut.clone(),
            current_cut: exact,
            current_roots: observed_roots.to_vec(),
            anchor: anchor.clone(),
        })
    }
    pub(in crate::attempt) fn validate_save_advance(
        &self,
        prepared: &PreparedSaveIntentV1,
        advance: &VerifiedOwnSaveIntentV1,
    ) -> Result<(), Error> {
        let key = prepared.request.operation_key();
        let pending = self
            .pending_saves
            .get(&advance.key)
            .ok_or_else(|| invalid("Save intent no longer pending"))?;
        if key != advance.key
            || prepared.request_fingerprint != advance.fingerprint
            || pending.fact.root != advance.pending_root
            || prepared.request.proposal().authority_cut() != &advance.original_cut
            || &advance.current_cut.attempt_root != self.root()
            || pending
                .anchor
                .as_ref()
                .map(SaveIntentAnchorV1::event_reference)
                != Some(advance.anchor.event_reference())
        {
            return Err(failure(
                Code::StaleStateRoot,
                "Save advancement belongs to another current owner or request",
            ));
        }
        Ok(())
    }
}

fn fact_references(f: &PendingSaveFactV1) -> Vec<ContentRefV1> {
    vec![
        f.request_ref.clone(),
        f.originals_ref.clone(),
        f.preparation_ref.clone(),
        f.authority_ref.clone(),
    ]
}
fn intent_delta(f: &PendingSaveFactV1) -> Result<OwnerDelta, Error> {
    Ok(OwnerDelta {
        owner: CurrentOwner::Attempt,
        delta_version: AttemptCurrentV2::SUPPORTED_CURRENT_VERSION,
        payload: CanonicalPayload::from_value(json!({"encoding":INTENT_ENCODING,"pending":f}))
            .map_err(|e| invalid(e.to_string()))?,
    })
}
fn intent_result(f: &PendingSaveFactV1, root: &Sha256Digest) -> Result<CanonicalPayload, Error> {
    CanonicalPayload::from_value(json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,"action":"save_intent",
        "operation":f.key,"attempt_id":f.proposal.attempt_id,"candidate":f.candidate,"intent_digest":f.intent_digest,
        "pending_root":f.root,"attempt_root":root,"outcome":"pending_recovery","ordinary_write_authorized":false}))
        .map_err(|e|invalid(e.to_string()))
}
fn check_anchor(f: &PendingSaveFactV1, a: &SaveIntentAnchorV1) -> Result<(), Error> {
    let p = &a.payload;
    if a.event.generation_id != f.key.generation_id
        || a.event.operation_id != f.key.operation_id
        || a.event.sequence
            != f.proposal
                .authority_cut
                .sequence
                .checked_add(1)
                .ok_or_else(|| invalid("intent sequence overflow"))?
        || a.event.previous_digest.as_ref() != Some(&f.proposal.authority_cut.event_digest)
        || a.event.actor != f.proposal.actor_reference
        || a.event.subjects
            != vec![ObjectRef::Attempt {
                attempt_id: f.proposal.attempt_id.clone(),
            }]
        || p.operation_address != OperationAddress::SaveIntent(f.key.clone())
        || p.request_fingerprint != f.request_fingerprint
        || p.before_roots
            != keelume_model::current::BeforeRoots::Initialized(f.before_roots.clone())
        || p.deltas.as_slice() != [intent_delta(f)?]
        || p.first_result != intent_result(f, attempt_root(&p.after_roots)?)?
        || f.before_roots
            .iter()
            .any(|r| r.owner != CurrentOwner::Attempt && !p.after_roots.contains(r))
    {
        return Err(invalid(
            "Save intent anchor differs from fixed pending facts",
        ));
    }
    Ok(())
}
fn validate_prepared(
    record: &AttemptCurrentRecordV1,
    p: &PreparedSaveIntentV1,
) -> Result<(), Error> {
    validate_authority_originals(&p.authority_originals, p.request.proposal())?;
    validate_save_proof(record, p.request.proposal(), &p.proof)?;
    p.request.check_effect_shape(
        p.request.expected_effects().tree.as_ref(),
        &p.index_before,
        &p.index_after,
    )?;
    if p.intent_digest != p.request.intent_digest()?
        || !own_save_binding(
            p.request.workspace_binding(),
            &p.proof.workspace.binding,
            &p.candidate_commit,
        )
        || p.delta != select_saved_paths(&p.request.originals().paths, &p.index_before)?
        || p.proof.selected_paths
            != p.request
                .originals()
                .paths
                .iter()
                .map(|p| p.path.clone())
                .collect::<Vec<_>>()
        || p.proof.raw_cumulative_paths != p.request.raw_cumulative_paths()
    {
        return Err(invalid(
            "pending Save preparation differs from complete originals",
        ));
    }
    Ok(())
}
fn resolve_preparation(
    f: &PendingSaveFactV1,
    contents: &[AttemptContentV1],
    authority_originals: &crate::work_package_spec::live::WorkPackageApprovedSuccessorOriginalsV1,
) -> Result<PreparedSaveIntentV1, Error> {
    let map = wire::ContentMap::new(contents)?;
    let meta = wire::content(&f.request_ref, &map)?;
    if wire::request_content_references(meta.as_value())? != vec![f.originals_ref.clone()] {
        return Err(invalid("pending Save originals ref differs"));
    }
    let command = wire::resolve_request(meta.as_value(), &map)?;
    if command.operation_key() != f.key || command.fingerprint()? != f.request_fingerprint {
        return Err(invalid("pending Save complete request fingerprint differs"));
    }
    let AttemptCurrentRequestV1::Save(request) = command else {
        return Err(invalid("pending operation is not Save"));
    };
    let v = wire::object(
        wire::content(&f.preparation_ref, &map)?.as_value(),
        &["proof", "index_before", "index_after"],
    )?;
    let proof = decode_proof(&v["proof"], request.proposal().attempt_id())?;
    let index_before = decode_index(&v["index_before"])?;
    let index_after = decode_index(&v["index_after"])?;
    let delta = select_saved_paths(&request.originals().paths, &index_before)?;
    if wire::content(&f.authority_ref, &map)? != authority_originals.to_payload() {
        return Err(invalid(
            "pending Save WorkPackage originals differ from checked historical proof",
        ));
    }
    validate_authority_originals(authority_originals, &f.proposal)?;
    let prepared = PreparedSaveIntentV1 {
        request,
        delta,
        proof,
        intent_digest: f.intent_digest.clone(),
        request_fingerprint: f.request_fingerprint.clone(),
        candidate_commit: f.candidate.clone(),
        index_before,
        index_after,
        authority_originals: Arc::new(authority_originals.clone()),
    };
    if prepared.request.proposal() != &f.proposal
        || prepared.request.intent_digest()? != f.intent_digest
        || prepared.proof.previous_last_coordinate != f.predecessor.coordinate
    {
        return Err(invalid("pending Save fixed proposal or intent differs"));
    }
    prepared.request.authorization().check(
        &f.proposal,
        f.key.operation_epoch,
        &f.key.operation_id,
        f.admitted_at_ms,
        &[],
    )?;
    Ok(prepared)
}

pub(super) fn validate_authority_originals(
    proof: &crate::work_package_spec::live::WorkPackageApprovedSuccessorOriginalsV1,
    proposal: &SaveBindingProposalV2,
) -> Result<(), Error> {
    if proof.source_cut() != proposal.authority_cut.sequence
        || proof.planning_root() != &proposal.authority_cut.planning_root
        || proof.work_package_root() != &proposal.authority_cut.work_package_root
        || proof.before_ref() != &proposal.old_approved_ref
        || proof.target_ref() != &proposal.new_approved_ref
        || proof.successor_root() != &proposal.successor_root
        || proof.to_payload().as_value()["successor"]["basis"]["kind"]
            != json!(proposal.basis)["kind"]
    {
        return Err(invalid(
            "Save historical WorkPackage proof differs from the exact original proposal",
        ));
    }
    Ok(())
}

fn decode_fact(v: &Value) -> Result<PendingSaveFactV1, Error> {
    let f = wire::object(
        v,
        &[
            "key",
            "proposal",
            "request_fingerprint",
            "intent_digest",
            "candidate",
            "admitted_at_ms",
            "before_roots",
            "predecessor",
            "request_ref",
            "originals_ref",
            "preparation_ref",
            "authority_ref",
            "root",
        ],
    )?;
    let roots = wire::array(&f["before_roots"])?
        .iter()
        .map(|r| {
            let r = wire::object(r, &["owner", "root"])?;
            Ok(OwnerRoot {
                owner: serde_json::from_value(r["owner"].clone())
                    .map_err(|e| invalid(e.to_string()))?,
                root: wire::digest(&r["root"])?,
            })
        })
        .collect::<Result<Vec<_>, Error>>()?;
    let fact = PendingSaveFactV1 {
        key: OperationKey::from_value(f["key"].clone()).map_err(|e| invalid(e.to_string()))?,
        proposal: request::proposal(&f["proposal"])?,
        request_fingerprint: wire::digest(&f["request_fingerprint"])?,
        intent_digest: wire::digest(&f["intent_digest"])?,
        candidate: GitCommitId::new(wire::string(&f["candidate"])?)
            .map_err(|e| invalid(e.to_string()))?,
        admitted_at_ms: wire::number(&f["admitted_at_ms"])?,
        before_roots: roots,
        predecessor: wire::record_link(&f["predecessor"])?
            .ok_or_else(|| invalid("pending Save requires a work predecessor"))?,
        request_ref: wire::content_reference(&f["request_ref"])?,
        originals_ref: wire::content_reference(&f["originals_ref"])?,
        preparation_ref: wire::content_reference(&f["preparation_ref"])?,
        authority_ref: wire::content_reference(&f["authority_ref"])?,
        root: wire::digest(&f["root"])?,
    };
    if rooted(&fact, "root", "keelume.attempt.pending-save.v1")? != fact.root
        || fact.key.generation_id != fact.proposal.generation_id
        || fact.predecessor.attempt_id != fact.proposal.attempt_id
        || fact.predecessor.record_root != fact.proposal.original_attempt_record_root
        || fact.predecessor.coordinate.sequence > fact.proposal.authority_cut.sequence
    {
        return Err(invalid("invalid pending Save semantic facts"));
    }
    Ok(fact)
}
fn decode_index(v: &Value) -> Result<SaveIndexProjectionV1, Error> {
    use keelume_model::candidate_save::{SaveIndexEntryV1, SaveObjectFormatV1};
    let bytes = |v: &Value| -> Result<Vec<u8>, Error> {
        serde_json::from_value::<SaveBytesV1>(v.clone())
            .map(|b| b.to_vec())
            .map_err(|e| invalid(e.to_string()))
    };
    let f = wire::object(v, &["object_format", "entries", "resolve_undo"])?;
    let format = match wire::string(&f["object_format"])? {
        "sha1" => SaveObjectFormatV1::Sha1,
        "sha256" => SaveObjectFormatV1::Sha256,
        _ => return Err(invalid("unsupported saved index format")),
    };
    let entries = wire::array(&f["entries"])?
        .iter()
        .map(|v| {
            let e = wire::object(
                v,
                &[
                    "path",
                    "stage",
                    "mode",
                    "object_id",
                    "assume_valid",
                    "skip_worktree",
                    "intent_to_add",
                ],
            )?;
            let boolean = |k: &str| e[k].as_bool().ok_or_else(|| invalid("invalid index flag"));
            Ok(SaveIndexEntryV1 {
                path: bytes(&e["path"])?,
                stage: wire::number(&e["stage"])?
                    .try_into()
                    .map_err(|_| invalid("invalid stage"))?,
                mode: wire::number(&e["mode"])?
                    .try_into()
                    .map_err(|_| invalid("invalid mode"))?,
                object_id: bytes(&e["object_id"])?,
                assume_valid: boolean("assume_valid")?,
                skip_worktree: boolean("skip_worktree")?,
                intent_to_add: boolean("intent_to_add")?,
            })
        })
        .collect::<Result<Vec<_>, Error>>()?;
    if !entries
        .windows(2)
        .all(|p| (&p[0].path, p[0].stage) < (&p[1].path, p[1].stage))
        || entries.iter().any(|e| {
            e.path.is_empty()
                || e.path.contains(&0)
                || e.stage > 3
                || e.object_id.len() != format.oid_bytes()
        })
    {
        return Err(invalid("invalid saved index ordering or entry"));
    }
    Ok(SaveIndexProjectionV1 {
        object_format: format,
        entries,
        resolve_undo: bytes(&f["resolve_undo"])?,
    })
}
fn validate_retained_pending(
    owner: &AttemptCurrentV2,
    pending: &PendingSaveV1,
    p: &PreparedSaveIntentV1,
) -> Result<(), Error> {
    let f = &pending.fact;
    if f.key.generation_id != owner.generation_id || f.proposal.project_id != owner.project.id {
        return Err(invalid("pending Save belongs to another owner"));
    }
    let record = owner
        .record(&f.proposal.attempt_id)
        .ok_or_else(|| invalid("pending Save work identity is absent"))?;
    // Abort or newer work preserves the original binding and historical facts;
    // it never removes this obligation or reauthorizes its remaining effects.
    validate_prepared(record, p)?;
    check_anchor(
        f,
        pending
            .anchor
            .as_ref()
            .ok_or_else(|| invalid("pending Save anchor absent"))?,
    )
}

pub(in crate::attempt) fn base_references(v: &Value) -> Result<Vec<ContentRefV1>, Error> {
    let o = wire::object(v, &["fact", "anchor_ref", "anchor_body_ref"])?;
    let mut refs = fact_references(&decode_fact(&o["fact"])?);
    refs.extend([
        wire::content_reference(&o["anchor_ref"])?,
        wire::content_reference(&o["anchor_body_ref"])?,
    ]);
    Ok(refs)
}
pub(in crate::attempt) fn base_anchor_reference(v: &Value) -> Result<ContentRefV1, Error> {
    let o = wire::object(v, &["fact", "anchor_ref", "anchor_body_ref"])?;
    wire::content_reference(&o["anchor_ref"])
}
pub(in crate::attempt) fn restore_pending(
    owner: &AttemptCurrentV2,
    profile: &CurrentProfile,
    cut: u64,
    v: &Value,
    contents: &[AttemptContentV1],
    anchors: &[SaveIntentAnchorV1],
    authority_originals: &[crate::work_package_spec::live::WorkPackageApprovedSuccessorOriginalsV1],
) -> Result<PendingSaveV1, Error> {
    let f = wire::object(v, &["fact", "anchor_ref", "anchor_body_ref"])?;
    let fact = decode_fact(&f["fact"])?;
    let reference = wire::content_reference(&f["anchor_ref"])?;
    let anchor = anchors
        .iter()
        .find(|a| a.event_reference() == &reference)
        .ok_or_else(|| invalid("pending Save base lacks its Store-checked original intent"))?
        .clone();
    if anchor.event.sequence > cut
        || anchor.body_reference() != &wire::content_reference(&f["anchor_body_ref"])?
    {
        return Err(invalid(
            "pending Save anchor is outside base or has another body",
        ));
    }
    let original_cut = AttemptCurrentCutV1::from_roots(
        profile,
        fact.proposal.authority_cut.sequence,
        fact.proposal.authority_cut.event_digest.clone(),
        &fact.before_roots,
    )?;
    if original_cut != fact.proposal.authority_cut {
        return Err(invalid("pending Save source roots differ"));
    }
    let map = wire::ContentMap::new(contents)?;
    if wire::content(&reference, &map)? != anchor.original.payload()
        || wire::content(anchor.body_reference(), &map)? != anchor.body.payload()
    {
        return Err(invalid("pending Save original anchor content differs"));
    }
    let original = wire::content(&fact.authority_ref, &map)?;
    let proof = authority_originals
        .iter()
        .find(|proof| proof.to_payload() == original)
        .ok_or_else(|| {
            invalid("pending Save base lacks WorkPackage-checked historical originals")
        })?;
    let prepared = resolve_preparation(&fact, contents, proof)?;
    let retained = fact_references(&fact)
        .into_iter()
        .map(|r| {
            Ok(AttemptContentV1 {
                payload: wire::shared_content(&r, &map)?,
                reference: r,
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    let pending = PendingSaveV1 {
        fact,
        contents: retained,
        anchor: Some(anchor),
    };
    validate_retained_pending(owner, &pending, &prepared)?;
    Ok(pending)
}

/// A completed Save retains the original intent's coordinate and roots, not
/// its raw recovery package. Its public receipt is still the final event.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(in crate::attempt) struct SaveFinalIntentV1 {
    address: OperationAddress,
    receipt: EventReceipt,
    pending_root: Sha256Digest,
    before_roots: Vec<OwnerRoot>,
    after_roots: Vec<OwnerRoot>,
}
impl SaveFinalIntentV1 {
    pub(super) fn from_advance(a: &VerifiedOwnSaveIntentV1) -> Self {
        Self {
            address: OperationAddress::SaveIntent(a.key.clone()),
            receipt: a.anchor.receipt(),
            pending_root: a.pending_root.clone(),
            before_roots: match &a.anchor.payload.before_roots {
                keelume_model::current::BeforeRoots::Initialized(r) => r.clone(),
                _ => unreachable!(),
            },
            after_roots: a.anchor.payload.after_roots.clone(),
        }
    }
    pub(super) fn final_sequence(&self) -> Result<u64, Error> {
        self.receipt
            .sequence
            .checked_add(1)
            .ok_or_else(|| invalid("Save final sequence overflow"))
    }
    pub(super) fn validate(
        &self,
        proposal: &SaveBindingProposalV2,
        epoch: keelume_model::OperationEpoch,
        id: &Sha256Digest,
    ) -> Result<(), Error> {
        let profile = CurrentProfile::product();
        let original = AttemptCurrentCutV1::from_roots(
            &profile,
            proposal.authority_cut.sequence,
            proposal.authority_cut.event_digest.clone(),
            &self.before_roots,
        )?;
        keelume_model::current::check_roots(&profile, &self.after_roots)
            .map_err(|e| invalid(e.to_string()))?;
        if self.address
            != OperationAddress::SaveIntent(OperationKey {
                generation_id: proposal.generation_id.clone(),
                operation_epoch: epoch,
                operation_id: id.clone(),
            })
            || original != proposal.authority_cut
            || self.receipt.protocol != keelume_model::NG_PROTOCOL
            || self.receipt.generation_id != proposal.generation_id
            || &self.receipt.operation_id != id
            || self.receipt.sequence
                != original
                    .sequence
                    .checked_add(1)
                    .ok_or_else(|| invalid("Save intent sequence overflow"))?
            || self
                .before_roots
                .iter()
                .any(|r| r.owner != CurrentOwner::Attempt && !self.after_roots.contains(r))
            || attempt_root(&self.before_roots)? == attempt_root(&self.after_roots)?
            || epoch.get() == 0
        {
            return Err(invalid(
                "Saved intent provenance differs from its original proposal",
            ));
        }
        Ok(())
    }
    pub(in crate::attempt) fn matches_before(
        &self,
        profile: &CurrentProfile,
        observed: &AttemptCurrentCutV1,
        roots: &[OwnerRoot],
    ) -> Result<bool, Error> {
        Ok(roots == self.after_roots
            && observed
                == &AttemptCurrentCutV1::from_roots(
                    profile,
                    self.receipt.sequence,
                    self.receipt.event_digest.clone(),
                    &self.after_roots,
                )?)
    }
    pub(super) fn decode(v: &Value) -> Result<Self, Error> {
        let f = wire::object(
            v,
            &[
                "address",
                "receipt",
                "pending_root",
                "before_roots",
                "after_roots",
            ],
        )?;
        let r = wire::object(
            &f["receipt"],
            &[
                "protocol",
                "generation_id",
                "operation_id",
                "sequence",
                "draft_digest",
                "event_digest",
            ],
        )?;
        let roots = |v: &Value| {
            wire::array(v)?
                .iter()
                .map(|v| {
                    let f = wire::object(v, &["owner", "root"])?;
                    Ok(OwnerRoot {
                        owner: serde_json::from_value(f["owner"].clone())
                            .map_err(|e| invalid(e.to_string()))?,
                        root: wire::digest(&f["root"])?,
                    })
                })
                .collect::<Result<Vec<_>, Error>>()
        };
        Ok(Self {
            address: OperationAddress::from_value(f["address"].clone())
                .map_err(|e| invalid(e.to_string()))?,
            receipt: EventReceipt {
                protocol: wire::string(&r["protocol"])?.into(),
                generation_id: GenerationId::new(wire::string(&r["generation_id"])?)
                    .map_err(|e| invalid(e.to_string()))?,
                operation_id: wire::digest(&r["operation_id"])?,
                sequence: wire::number(&r["sequence"])?,
                draft_digest: wire::digest(&r["draft_digest"])?,
                event_digest: wire::digest(&r["event_digest"])?,
            },
            pending_root: wire::digest(&f["pending_root"])?,
            before_roots: roots(&f["before_roots"])?,
            after_roots: roots(&f["after_roots"])?,
        })
    }
}

pub enum SaveOperationLookupV1 {
    /// The public final is present. Resolve it with the ordinary original
    /// request/result/receipt path; an intent never produces this variant.
    FinalOriginalsRequired,
    PendingRecovery(PendingSaveReadV1),
    Absent,
}
impl AttemptCurrentV2 {
    pub fn classify_save_operation(
        &self,
        profile: &CurrentProfile,
        request: &AttemptCurrentRequestV1,
        final_event: Option<(&StoredEvent, &CurrentEventPayload)>,
    ) -> Result<SaveOperationLookupV1, Error> {
        require_supported_profile(profile)?;
        if request.project_id() != &self.project.id
            || request.generation_id() != &self.generation_id
        {
            return Err(failure(
                Code::ProjectMismatch,
                "Save lookup identity differs",
            ));
        }
        if final_event.is_some() {
            self.requires_operation_originals(profile, request, final_event)?;
            return Ok(SaveOperationLookupV1::FinalOriginalsRequired);
        }
        if let Some(pending) = self.match_pending_save(request)? {
            return Ok(SaveOperationLookupV1::PendingRecovery(pending));
        }
        self.requires_operation_originals(profile, request, None)?;
        Ok(SaveOperationLookupV1::Absent)
    }
    pub(in crate::attempt) fn check_save_final_cut(
        &self,
        profile: &CurrentProfile,
        request: &request::AttemptSaveRequestV1,
        saved: &AttemptSaveRecordV1,
        observed: &AttemptCurrentCutV1,
        roots: &[OwnerRoot],
    ) -> Result<(), Error> {
        let key = AttemptCurrentRequestV1::Save(request.clone()).operation_key();
        let pending = self
            .pending_saves
            .get(&key)
            .ok_or_else(|| invalid("Saved final lacks its canonical pending intent"))?;
        let anchor = pending
            .anchor
            .as_ref()
            .ok_or_else(|| invalid("Saved final pending anchor is absent"))?;
        check_anchor(&pending.fact, anchor)?;
        // Final replay consumes precisely the policy proof admitted at C. It
        // must not substitute a different internally valid historical proof.
        let contents = wire::ContentMap::new(&pending.contents)?;
        let preparation = wire::object(
            wire::content(&pending.fact.preparation_ref, &contents)?.as_value(),
            &["proof", "index_before", "index_after"],
        )?;
        if value(&saved.proof)? != preparation["proof"]
            || &saved.authority_originals != wire::content(&pending.fact.authority_ref, &contents)?
            || saved.final_intent.pending_root != pending.fact.root
            || saved.final_intent.receipt != anchor.receipt()
            || saved.final_intent.before_roots != pending.fact.before_roots
            || saved.final_intent.after_roots != anchor.payload.after_roots
            || saved.intent_digest != pending.fact.intent_digest
            || saved.candidate != pending.fact.candidate
            || saved.request_fingerprint != pending.fact.request_fingerprint
            || &observed.attempt_root != self.root()
            || !saved
                .final_intent
                .matches_before(profile, observed, roots)?
        {
            return Err(failure(
                Code::StaleStateRoot,
                "Saved final does not immediately follow its own intent",
            ));
        }
        saved.check_request(request)
    }
}

pub(in crate::attempt) fn base_authority_reference(v: &Value) -> Result<ContentRefV1, Error> {
    let o = wire::object(v, &["fact", "anchor_ref", "anchor_body_ref"])?;
    Ok(decode_fact(&o["fact"])?.authority_ref)
}

fn check_exact_intent_cut(
    profile: &CurrentProfile,
    fact: &PendingSaveFactV1,
    anchor: &SaveIntentAnchorV1,
    observed: &AttemptCurrentCutV1,
    observed_roots: &[OwnerRoot],
    owner_root: &Sha256Digest,
) -> Result<AttemptCurrentCutV1, Error> {
    check_anchor(fact, anchor)?;
    let exact = AttemptCurrentCutV1::from_roots(
        profile,
        anchor.event.sequence,
        anchor.event.event_digest.clone(),
        &anchor.payload.after_roots,
    )?;
    if observed != &exact
        || observed_roots != anchor.payload.after_roots
        || &observed.attempt_root != owner_root
    {
        return Err(failure(
            Code::StaleStateRoot,
            "only the exact own intent may advance the original Save proposal",
        ));
    }
    Ok(exact)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn d(n: u8) -> Sha256Digest {
        Sha256Digest::new(format!("sha256:{}", format!("{n:02x}").repeat(32))).unwrap()
    }

    // Literal owner-envelope fixture only. It deliberately has no admitted
    // Attempt/WorkPackage/Git lifecycle; public admission and cold closure are App
    // witnesses. These tests must never be counted as that integration proof.
    fn staged() -> (
        CurrentProfile,
        AttemptCurrentV2,
        PreparedSaveIntentCommitV1,
        SaveIntentAnchorV1,
    ) {
        let profile = CurrentProfile {
            state_format: 3,
            enabled_owners: vec![
                CurrentOwner::Bootstrap,
                CurrentOwner::Planning,
                CurrentOwner::Review,
                CurrentOwner::WorkPackage,
                CurrentOwner::Attempt,
                CurrentOwner::Finding,
                CurrentOwner::Evidence,
                CurrentOwner::Release,
            ],
        };
        let project =
            Project::from_json_v1(br#"{"schema_version":1,"id":"P","name":"Project"}"#).unwrap();
        let generation = GenerationId::new(d(1).as_str()).unwrap();
        let owner = AttemptCurrentV2::empty(&profile, project, generation.clone()).unwrap();
        let before = profile
            .enabled_owners
            .iter()
            .enumerate()
            .map(|(i, o)| OwnerRoot {
                owner: *o,
                root: if *o == CurrentOwner::Attempt {
                    owner.root().clone()
                } else {
                    d(i as u8 + 2)
                },
            })
            .collect::<Vec<_>>();
        let cut = AttemptCurrentCutV1::from_roots(&profile, 7, d(10), &before).unwrap();
        let mut proposal = SaveBindingProposalV2 {
            schema_version: 2,
            project_id: owner.project.id.clone(),
            generation_id: generation.clone(),
            work_package_id: WorkPackageId::new("T").unwrap(),
            attempt_id: AttemptId::new("A").unwrap(),
            actor_reference: DeclaredRef::new("worker").unwrap(),
            authority_cut: cut,
            original_attempt_record_root: d(11),
            old_binding_root: d(12),
            old_approved_ref: WorkPackageSpecRef::from_json_v1(
                br#"{"work_package_id":"T","revision":1}"#,
            )
            .unwrap(),
            new_approved_ref: WorkPackageSpecRef::from_json_v1(
                br#"{"work_package_id":"T","revision":2}"#,
            )
            .unwrap(),
            basis: SaveSuccessorBasisV1::MechanicalScopeOnly,
            successor_root: d(13),
            root: keelume_model::Sha256Digest::zero(),
        };
        proposal.root = rooted(
            &proposal,
            "root",
            "keelume.attempt.save-binding-proposal.v2",
        )
        .unwrap();
        let reference = AttemptContentV1::capture(json!({"owner_envelope_fixture_only":true}))
            .unwrap()
            .reference()
            .clone();
        let key = OperationKey {
            generation_id: generation.clone(),
            operation_epoch: keelume_model::OperationEpoch::new(2).unwrap(),
            operation_id: d(14),
        };
        let mut fact = PendingSaveFactV1 {
            key: key.clone(),
            proposal: proposal.clone(),
            request_fingerprint: d(15),
            intent_digest: d(16),
            candidate: GitCommitId::new("1".repeat(40)).unwrap(),
            admitted_at_ms: 15,
            before_roots: before.clone(),
            predecessor: AttemptRecordLinkV1 {
                attempt_id: proposal.attempt_id.clone(),
                coordinate: AttemptCurrentCoordinateV1 {
                    operation_epoch: key.operation_epoch,
                    operation_id: d(17),
                    sequence: 4,
                },
                record_root: proposal.original_attempt_record_root.clone(),
            },
            request_ref: reference.clone(),
            originals_ref: reference.clone(),
            preparation_ref: reference.clone(),
            authority_ref: reference,
            root: keelume_model::Sha256Digest::zero(),
        };
        fact.root = rooted(&fact, "root", "keelume.attempt.pending-save.v1").unwrap();
        let prepared = owner
            .stage_save_intent(PendingSaveV1 {
                fact,
                contents: vec![],
                anchor: None,
            })
            .unwrap();
        let mut after = before.clone();
        after
            .iter_mut()
            .find(|r| r.owner == CurrentOwner::Attempt)
            .unwrap()
            .root = prepared.next.root().clone();
        let payload = CurrentEventPayload {
            payload_version: 3,
            profile: profile.clone(),
            operation_address: OperationAddress::SaveIntent(key.clone()),
            route: ValidatedText::new(SAVE_INTENT_ROUTE).unwrap(),
            request_fingerprint: prepared.request_fingerprint().clone(),
            before_roots: keelume_model::current::BeforeRoots::Initialized(before),
            after_roots: after,
            deltas: vec![prepared.delta().clone()],
            first_result: prepared.first_result().clone(),
        };
        let body = AttemptContentV1::capture(payload.to_body_payload().unwrap().as_value().clone())
            .unwrap();
        let envelope =
            keelume_model::current::CurrentEventEnvelopeV1::new(&payload, body.reference().clone())
                .unwrap();
        let event = StoredEvent {
            schema_version: 1,
            protocol: keelume_model::NG_PROTOCOL.into(),
            generation_id: generation,
            sequence: 8,
            previous_digest: Some(d(10)),
            operation_id: key.operation_id,
            draft_digest: d(18),
            actor: proposal.actor_reference,
            action: ValidatedText::new(SAVE_INTENT_ACTION).unwrap(),
            subjects: vec![ObjectRef::Attempt {
                attempt_id: proposal.attempt_id,
            }],
            artifacts: vec![],
            payload: envelope.to_payload().unwrap(),
            event_digest: d(19),
        };
        let anchor = SaveIntentAnchorV1::from_event(&profile, &event, &payload).unwrap();
        (profile, owner, prepared, anchor)
    }

    #[test]
    fn save_intent_changes_owner_root_without_exporting_an_uncommitted_receipt() {
        let (profile, owner, prepared, anchor) = staged();
        assert_ne!(owner.root(), prepared.next().root());
        assert_eq!(owner.records, prepared.next.records);
        assert_eq!(
            owner.current_by_work_package,
            prepared.next.current_by_work_package
        );
        assert!(prepared.next.owner_state().is_err());
        assert!(prepared.next.pending_saves_after(None, 1).is_err());
        assert_ne!(
            prepared.operation_address(),
            OperationAddress::Public(prepared.pending.fact.key.clone())
        );
        let (committed, receipt) = prepared
            .completed(&profile, anchor.event(), anchor.payload())
            .unwrap();
        assert_eq!(receipt, EventReceipt::from(anchor.event()));
        assert_eq!(committed.root(), prepared.next.root());
        let page = committed.pending_saves_after(None, 1).unwrap();
        assert_eq!(page.len(), 1);
        assert_eq!(page[0].intent_receipt, receipt);
        assert!(
            committed
                .pending_saves_after(Some(&page[0].operation), 1)
                .unwrap()
                .is_empty()
        );
        // This fixture has no necessary work record or originals. A base must
        // refuse it, even though its envelope and pending root are consistent.
        let base = committed.owner_state().unwrap();
        let work_package = crate::work_package_spec::live::WorkPackageCurrentV2::empty(
            owner.project.clone(),
            owner.generation_id.clone(),
        )
        .unwrap();
        assert!(
            AttemptCurrentV2::from_owner_state(
                &profile,
                &owner.project,
                &owner.generation_id,
                8,
                &base,
                &[],
                AttemptHistoryFactsV1::new(&work_package),
            )
            .is_err()
        );
    }

    #[test]
    fn save_own_intent_requires_exact_sequence_digest_and_all_owner_roots() {
        let (profile, _, prepared, anchor) = staged();
        let exact = AttemptCurrentCutV1::from_roots(
            &profile,
            anchor.event.sequence,
            anchor.event.event_digest.clone(),
            &anchor.payload.after_roots,
        )
        .unwrap();
        let check = |cut: &AttemptCurrentCutV1, roots: &[OwnerRoot]| {
            check_exact_intent_cut(
                &profile,
                &prepared.pending.fact,
                &anchor,
                cut,
                roots,
                prepared.next.root(),
            )
        };
        assert!(check(&exact, &anchor.payload.after_roots).is_ok());
        let mut later = exact.clone();
        later.sequence += 1;
        assert!(
            check(&later, &anchor.payload.after_roots).is_err(),
            "another event with unchanged roots is still drift"
        );
        let mut changed_digest = exact.clone();
        changed_digest.event_digest = d(50);
        assert!(check(&changed_digest, &anchor.payload.after_roots).is_err());
        for owner in &profile.enabled_owners {
            let mut roots = anchor.payload.after_roots.clone();
            roots.iter_mut().find(|r| r.owner == *owner).unwrap().root = d(51);
            let cut = AttemptCurrentCutV1::from_roots(
                &profile,
                exact.sequence,
                exact.event_digest.clone(),
                &roots,
            )
            .unwrap();
            assert!(
                check(&cut, &roots).is_err(),
                "{owner:?} root must be compared, including roots omitted by AttemptCurrentCutV1"
            );
        }
        let advance = VerifiedOwnSaveIntentV1 {
            key: prepared.pending.fact.key.clone(),
            pending_root: prepared.pending.fact.root.clone(),
            fingerprint: prepared.pending.fact.request_fingerprint.clone(),
            original_cut: prepared.pending.fact.proposal.authority_cut.clone(),
            current_cut: exact,
            current_roots: anchor.payload.after_roots.clone(),
            anchor,
        };
        let final_intent = SaveFinalIntentV1::from_advance(&advance);
        assert_eq!(final_intent.final_sequence().unwrap(), 9);
        assert_eq!(prepared.pending.fact.predecessor.coordinate.sequence, 4);
        final_intent
            .validate(
                &prepared.pending.fact.proposal,
                advance.key.operation_epoch,
                &advance.key.operation_id,
            )
            .unwrap();
        assert!(
            final_intent
                .validate(
                    &prepared.pending.fact.proposal,
                    keelume_model::OperationEpoch::new(3).unwrap(),
                    &advance.key.operation_id
                )
                .is_err()
        );
    }

    #[test]
    fn save_pending_conflict_precedes_missing_originals_and_intent_is_not_final() {
        let (profile, _, prepared, anchor) = staged();
        let (committed, _) = prepared
            .completed(&profile, anchor.event(), anchor.payload())
            .unwrap();
        let f = &prepared.pending.fact;
        let wrong=wire::request(&json!({"protocol":"keelume/1","schema_version":2,"action":"abort","project_id":f.proposal.project_id,"generation_id":f.key.generation_id,
            "operation_epoch":f.key.operation_epoch,"operation_id":f.key.operation_id,"attempt_id":f.proposal.attempt_id,"actor_reference":f.proposal.actor_reference,
            "expected":f.proposal.authority_cut,"expected_record_root":f.proposal.original_attempt_record_root,"mode":"normal","reason":"Different operation sharing the key"})).unwrap();
        assert_eq!(
            committed
                .classify_save_operation(&profile, &wrong, None)
                .err()
                .unwrap()
                .code,
            Code::OperationConflict
        );
        let mut as_final = anchor.payload.clone();
        as_final.operation_address = OperationAddress::Public(f.key.clone());
        assert!(AttemptSaveIntentReadV1::from_payload(&profile, &as_final).is_err());
        let mut extra = value(f).unwrap();
        extra["lease"] = json!(true);
        assert!(decode_fact(&extra).is_err());
    }
}
