use keelume_model::path::PathRule;
use keelume_model::{AllowedActionKind, AttemptState, GitHead};

use crate::{
    AttemptRecordV1, CapsuleErrorCodeV1, CapsuleErrorV1, ExecutionCapsuleV1, ExecutionObjectKeyV1,
    ExecutionRoleV1,
};

use super::{
    ContextPublicationTransitionV1, ExecutionLeaseV1, HookContextReceiptV1, HookContextStateV1,
    HookDecisionV1, model, roots, wire,
};

impl ExecutionLeaseV1 {
    /// Test the original Save grant against the lease observed at this boundary.
    pub fn matches_original_save_grant(
        &self,
        grant: &crate::attempt::live::save::SaveOriginalGrantV1,
    ) -> bool {
        self.start_event() == Some(&grant.start_event)
            && u64::try_from(self.issued_at_ms()) == Ok(grant.issued_at_ms)
            && u64::try_from(self.expires_at_ms()) == Ok(grant.expires_at_ms)
            && self.lease_root() == &grant.source_lease_root
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct LeaseService;

impl LeaseService {
    pub fn bootstrap_revoked(
        project_id: keelume_model::ProjectId,
    ) -> Result<HookContextReceiptV1, CapsuleErrorV1> {
        ContextPublicationTransitionV1::bootstrap_revoked(project_id)
    }

    pub fn revoke(current: &HookContextReceiptV1) -> Result<HookContextReceiptV1, CapsuleErrorV1> {
        ContextPublicationTransitionV1::revoke(current)
    }

    pub fn current(
        revoked: &HookContextReceiptV1,
        capsule: &ExecutionCapsuleV1,
    ) -> Result<HookContextReceiptV1, CapsuleErrorV1> {
        ContextPublicationTransitionV1::current(revoked, capsule)
    }

    pub fn decode_context_receipt_v1(bytes: &[u8]) -> Result<HookContextReceiptV1, CapsuleErrorV1> {
        wire::decode_context_receipt(bytes)
    }

    pub fn context_receipt_to_canonical_json_v1(
        receipt: &HookContextReceiptV1,
    ) -> Result<Vec<u8>, CapsuleErrorV1> {
        receipt.verify()?;
        roots::canonical(receipt)
    }

    pub fn decode_lease_v1(bytes: &[u8]) -> Result<ExecutionLeaseV1, CapsuleErrorV1> {
        wire::decode_lease(bytes)
    }

    pub fn lease_to_canonical_json_v1(lease: &ExecutionLeaseV1) -> Result<Vec<u8>, CapsuleErrorV1> {
        lease.verify()?;
        roots::canonical(lease)
    }

    pub fn decision_to_canonical_json_v1(
        decision: &HookDecisionV1,
    ) -> Result<Vec<u8>, CapsuleErrorV1> {
        roots::canonical(decision)
    }
}

/// Pure observations consumed by the runtime policy. These are not an
/// authenticated Capsule, an owner approval, a Store prefix or a write lease.
/// Application must obtain them from one verified owner cut. NG-004 owns that
/// live producer; no request route accepts these facts as caller authority.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RuntimeGenerationFactsV1 {
    pub project_id: keelume_model::ProjectId,
    pub generation_id: keelume_model::GenerationId,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RuntimeContextFactsV1 {
    pub source: RuntimeGenerationFactsV1,
    pub actor_reference: keelume_model::DeclaredRef,
    pub role: ExecutionRoleV1,
    pub capsule_digest: keelume_model::Sha256Digest,
    pub attempt_id: keelume_model::AttemptId,
    pub attempt_state: AttemptState,
    pub active_root: keelume_model::Sha256Digest,
    pub attempt_state_root: Option<keelume_model::Sha256Digest>,
    pub attempt_record_root: Option<keelume_model::Sha256Digest>,
    pub workspace_receipt_root: keelume_model::Sha256Digest,
    pub action_actor_reference: keelume_model::DeclaredRef,
    pub action_context_digest: keelume_model::Sha256Digest,
    pub actions: Vec<keelume_model::AllowedAction>,
    pub selected_plan_current: bool,
    pub work_package_spec_current: bool,
    pub workspace_identity_current: bool,
}

/// The actual owner record is a separate input, never copied from the context
/// by this provider. Required roots and exact implementer comparisons survive
/// extraction from the former Capsule/Attempt coupling.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RuntimeAttemptLeaseFactsV1 {
    pub source: RuntimeGenerationFactsV1,
    pub attempt_id: keelume_model::AttemptId,
    pub state: AttemptState,
    pub implementer_reference: keelume_model::DeclaredRef,
    pub record_root: keelume_model::Sha256Digest,
    pub workspace_receipt_root: keelume_model::Sha256Digest,
    pub allowed_paths: Vec<keelume_model::RepoRelativePath>,
}

impl RuntimeContextFactsV1 {
    pub(super) fn permits_current(&self) -> bool {
        self.role == ExecutionRoleV1::Implementer
            && self.attempt_state == AttemptState::InProgress
            && self.selected_plan_current
            && self.work_package_spec_current
            && self.workspace_identity_current
            && self.attempt_state_root.is_some()
            && self.attempt_record_root.is_some()
            && self.action_actor_reference == self.actor_reference
            && self.actions.iter().any(|action| {
                action.kind == AllowedActionKind::CheckpointAttempt
                    && action.subject
                        == (keelume_model::ObjectRef::Attempt {
                            attempt_id: self.attempt_id.clone(),
                        })
            })
    }
}

impl LeaseService {
    /// NG-004 not_yet_migrated: the old native-actor Capsule is not a producer
    /// of new-generation leases. Kept only as a refusal boundary for existing
    /// callers; no field or actor is converted.
    pub fn issue_at(
        _capsule: &ExecutionCapsuleV1,
        _current_context: &HookContextReceiptV1,
        _record: &AttemptRecordV1,
        _workspace_head: &GitHead,
        _ttl_ms: u64,
        _issued_at_ms: i64,
    ) -> Result<ExecutionLeaseV1, CapsuleErrorV1> {
        Err(CapsuleErrorV1::local(
            CapsuleErrorCodeV1::LeaseNotIssuable,
            None,
        ))
    }

    pub fn bootstrap_revoked_for_generation(
        source: &RuntimeGenerationFactsV1,
    ) -> Result<HookContextReceiptV1, CapsuleErrorV1> {
        ContextPublicationTransitionV1::bootstrap_revoked_for_generation(source)
    }

    pub fn current_from_facts(
        revoked: &HookContextReceiptV1,
        context: &RuntimeContextFactsV1,
        owner: &RuntimeAttemptLeaseFactsV1,
    ) -> Result<HookContextReceiptV1, CapsuleErrorV1> {
        ContextPublicationTransitionV1::current_from_facts(revoked, context, owner)
    }

    /// This is the shared issuance policy over explicit observations, not
    /// complete Capsule validation or proof that the producer acquired them.
    /// The legacy live bridge above remains closed until NG-004 supplies its
    /// typed same-cut owner producer. Clock reads remain Application-owned.
    pub fn issue_from_facts_at(
        source: &RuntimeGenerationFactsV1,
        context: &RuntimeContextFactsV1,
        current: &HookContextReceiptV1,
        owner: &RuntimeAttemptLeaseFactsV1,
        workspace_head: &GitHead,
        ttl_ms: u64,
        issued_at_ms: i64,
    ) -> Result<ExecutionLeaseV1, CapsuleErrorV1> {
        if issued_at_ms < 0 {
            return Err(CapsuleErrorV1::local(CapsuleErrorCodeV1::ClockError, None));
        }
        if !(1..=300_000).contains(&ttl_ms) {
            return Err(CapsuleErrorV1::local(
                CapsuleErrorCodeV1::InvalidLeaseTtl,
                Some(ExecutionObjectKeyV1::Lease { lease_root: None }),
            ));
        }
        current.verify()?;
        Self::validate_context_generation(source, current)?;
        validate_owner_facts(source, context, owner)?;
        if current.state() != HookContextStateV1::Current
            || current.attempt_id() != Some(&context.attempt_id)
            || current.active_root() != Some(&context.active_root)
            || current.attempt_state_root() != context.attempt_state_root.as_ref()
            || current.attempt_record_root() != context.attempt_record_root.as_ref()
            || current.action_context_digest() != Some(&context.action_context_digest)
        {
            return Err(not_issuable(&context.attempt_id));
        }
        let expires_at_ms = issued_at_ms
            .checked_add(ttl_ms as i64)
            .ok_or_else(|| CapsuleErrorV1::local(CapsuleErrorCodeV1::ClockError, None))?;
        let mut paths = owner.allowed_paths.clone();
        paths.sort();
        paths.dedup();
        let mut lease = ExecutionLeaseV1 {
            schema_version: 1,
            start_event: None,
            protocol: keelume_model::NG_PROTOCOL,
            generation_id: source.generation_id.clone(),
            project_id: source.project_id.clone(),
            actor: context.actor_reference.clone(),
            attempt_id: owner.attempt_id.clone(),
            capsule_digest: context.capsule_digest.clone(),
            action_context_digest: context.action_context_digest.clone(),
            active_root: context.active_root.clone(),
            attempt_state_root: context
                .attempt_state_root
                .as_ref()
                .expect("checked current state root")
                .clone(),
            attempt_record_root: owner.record_root.clone(),
            workspace_receipt_root: owner.workspace_receipt_root.clone(),
            workspace_head: workspace_head.clone(),
            context_generation: current.generation(),
            context_receipt_root: current.receipt_root().clone(),
            allowed_rules: paths.into_iter().map(PathRule::Tree).collect(),
            protected_rules: model::protected_rules(),
            issued_at_ms,
            expires_at_ms,
            lease_root: keelume_model::Sha256Digest::zero(),
        };
        lease.lease_root = roots::lease_root(&lease)?;
        lease.verify()?;
        Ok(lease)
    }

    pub fn validate_context_generation(
        source: &RuntimeGenerationFactsV1,
        context: &HookContextReceiptV1,
    ) -> Result<(), CapsuleErrorV1> {
        context.verify()?;
        if context.generation_id() != &source.generation_id
            || context.project_id() != &source.project_id
        {
            return Err(CapsuleErrorV1::local(
                CapsuleErrorCodeV1::LeaseContextMismatch,
                Some(ExecutionObjectKeyV1::Context {
                    receipt_root: Some(context.receipt_root().clone()),
                }),
            ));
        }
        Ok(())
    }

    /// Validate an existing capability without changing its actor, lifetime,
    /// receipt or root. Exact/rebuild callers must use this rather than issue.
    pub fn validate_existing_lease_at(
        source: &RuntimeGenerationFactsV1,
        lease: &ExecutionLeaseV1,
        current: &HookContextReceiptV1,
        actor: &keelume_model::DeclaredRef,
        now_ms: i64,
    ) -> Result<(), CapsuleErrorV1> {
        Self::validate_lease_context(source, lease, current)?;
        if actor != lease.actor() {
            return Err(lease_error(CapsuleErrorCodeV1::LeaseActorMismatch, lease));
        }
        if now_ms < lease.issued_at_ms() {
            return Err(lease_error(CapsuleErrorCodeV1::LeaseNotYetValid, lease));
        }
        if now_ms >= lease.expires_at_ms() {
            return Err(lease_error(CapsuleErrorCodeV1::LeaseExpired, lease));
        }
        Ok(())
    }

    /// Rebind an unexpired capability to newly qualified facts without issuing
    /// another lifetime. Application captures the previous context/lease pair
    /// under the writer before revocation; a missing pair cannot use this path.
    /// Attempt owns legal binding/scope transitions. This policy does not infer
    /// current eligibility from the old lease or require old/new scopes to match.
    pub fn preserve_for_facts_at(
        source: &RuntimeGenerationFactsV1,
        context: &RuntimeContextFactsV1,
        current: &HookContextReceiptV1,
        owner: &RuntimeAttemptLeaseFactsV1,
        workspace_head: &GitHead,
        previous: (&HookContextReceiptV1, &ExecutionLeaseV1),
        now_ms: i64,
    ) -> Result<ExecutionLeaseV1, CapsuleErrorV1> {
        let (previous_context, previous_lease) = previous;
        Self::validate_existing_lease_at(
            source,
            previous_lease,
            previous_context,
            &context.actor_reference,
            now_ms,
        )?;
        if previous_lease.attempt_id() != &context.attempt_id {
            return Err(lease_error(
                CapsuleErrorCodeV1::LeaseContextMismatch,
                previous_lease,
            ));
        }
        let original_ttl = previous_lease
            .expires_at_ms()
            .checked_sub(previous_lease.issued_at_ms())
            .and_then(|ttl| u64::try_from(ttl).ok())
            .ok_or_else(|| lease_error(CapsuleErrorCodeV1::CorruptLease, previous_lease))?;
        let next = Self::issue_from_facts_at(
            source,
            context,
            current,
            owner,
            workspace_head,
            original_ttl,
            previous_lease.issued_at_ms(),
        )?;
        if next.issued_at_ms() != previous_lease.issued_at_ms()
            || next.expires_at_ms() != previous_lease.expires_at_ms()
        {
            return Err(lease_error(CapsuleErrorCodeV1::CorruptLease, &next));
        }
        next.with_start_event(previous_lease.start_event().cloned())
    }

    /// Only the first publication of the committed Start supplies this event.
    /// An explicit issue, Resume or Continue starts its own unmarked lifetime.
    pub fn bind_start_publication(
        lease: ExecutionLeaseV1,
        event: &keelume_model::event::StoredEvent,
    ) -> Result<ExecutionLeaseV1, CapsuleErrorV1> {
        if event.action.as_str() != "keelume.attempt.started.v1"
            || &event.generation_id != lease.generation_id()
            || &event.actor != lease.actor()
            || !matches!(event.subjects.as_slice(), [keelume_model::ObjectRef::Attempt {attempt_id}] if attempt_id == lease.attempt_id())
        {
            return Err(lease_error(
                CapsuleErrorCodeV1::LeaseContextMismatch,
                &lease,
            ));
        }
        lease.with_start_event(Some(event.event_digest.clone()))
    }

    /// Re-observe the owner/context/workspace basis without refreshing a lease.
    /// The returned unit proves comparison only; original bytes remain the
    /// caller's publication input. Missing or expired leases cannot be rebuilt.
    pub fn validate_existing_lease_for_facts_at(
        source: &RuntimeGenerationFactsV1,
        context: &RuntimeContextFactsV1,
        owner: &RuntimeAttemptLeaseFactsV1,
        current: &HookContextReceiptV1,
        lease: &ExecutionLeaseV1,
        workspace_head: &GitHead,
        now_ms: i64,
    ) -> Result<(), CapsuleErrorV1> {
        Self::validate_existing_lease_at(source, lease, current, &context.actor_reference, now_ms)?;
        let original_ttl = u64::try_from(lease.expires_at_ms() - lease.issued_at_ms())
            .map_err(|_| lease_error(CapsuleErrorCodeV1::CorruptLease, lease))?;
        let expected = Self::issue_from_facts_at(
            source,
            context,
            current,
            owner,
            workspace_head,
            original_ttl,
            lease.issued_at_ms(),
        )?;
        let expected = expected.with_start_event(lease.start_event().cloned())?;
        if &expected != lease {
            return Err(lease_error(CapsuleErrorCodeV1::LeaseContextMismatch, lease));
        }
        Ok(())
    }

    /// Structural pair binding is not today's owner eligibility. Publication
    /// and Hook also acquire a current generation and check the original TTL.
    pub fn validate_lease_context(
        source: &RuntimeGenerationFactsV1,
        lease: &ExecutionLeaseV1,
        current: &HookContextReceiptV1,
    ) -> Result<(), CapsuleErrorV1> {
        lease.verify()?;
        Self::validate_context_generation(source, current)?;
        if current.state() != HookContextStateV1::Current {
            return Err(CapsuleErrorV1::local(
                CapsuleErrorCodeV1::ContextRevoked,
                Some(ExecutionObjectKeyV1::Context {
                    receipt_root: Some(current.receipt_root().clone()),
                }),
            ));
        }
        if lease.generation_id() != &source.generation_id
            || lease.project_id() != &source.project_id
            || lease.context_generation() != current.generation()
            || lease.context_receipt_root() != current.receipt_root()
            || current.attempt_id() != Some(lease.attempt_id())
            || current.active_root() != Some(lease.active_root())
            || current.attempt_state_root() != Some(lease.attempt_state_root())
            || current.attempt_record_root() != Some(lease.attempt_record_root())
            || current.action_context_digest() != Some(lease.action_context_digest())
        {
            return Err(lease_error(CapsuleErrorCodeV1::LeaseContextMismatch, lease));
        }
        Ok(())
    }
}

pub(super) fn validate_owner_facts(
    source: &RuntimeGenerationFactsV1,
    context: &RuntimeContextFactsV1,
    owner: &RuntimeAttemptLeaseFactsV1,
) -> Result<(), CapsuleErrorV1> {
    if &context.source != source
        || &owner.source != source
        || !context.permits_current()
        || owner.state != AttemptState::InProgress
        || owner.attempt_id != context.attempt_id
        || owner.implementer_reference != context.actor_reference
        || Some(&owner.record_root) != context.attempt_record_root.as_ref()
        || owner.workspace_receipt_root != context.workspace_receipt_root
    {
        return Err(not_issuable(&context.attempt_id));
    }
    Ok(())
}

fn not_issuable(attempt_id: &keelume_model::AttemptId) -> CapsuleErrorV1 {
    CapsuleErrorV1::local(
        CapsuleErrorCodeV1::LeaseNotIssuable,
        Some(ExecutionObjectKeyV1::Attempt {
            attempt_id: Some(attempt_id.clone()),
        }),
    )
}

fn lease_error(code: CapsuleErrorCodeV1, lease: &ExecutionLeaseV1) -> CapsuleErrorV1 {
    CapsuleErrorV1::local(
        code,
        Some(ExecutionObjectKeyV1::Lease {
            lease_root: Some(lease.lease_root().clone()),
        }),
    )
}
