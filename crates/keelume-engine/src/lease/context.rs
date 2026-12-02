use keelume_model::{
    AttemptId, GenerationId, ModelSchemaVersion, NG_PROTOCOL, ProjectId, Sha256Digest,
};
use serde::Serialize;

use crate::{CapsuleErrorCodeV1, CapsuleErrorV1, ExecutionCapsuleV1, ExecutionObjectKeyV1};

use super::{
    policy::{
        RuntimeAttemptLeaseFactsV1, RuntimeContextFactsV1, RuntimeGenerationFactsV1,
        validate_owner_facts,
    },
    roots,
};

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HookContextStateV1 {
    Current,
    Revoked,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct HookContextReceiptV1 {
    pub(super) schema_version: ModelSchemaVersion,
    pub(super) protocol: &'static str,
    pub(super) generation_id: GenerationId,
    pub(super) project_id: ProjectId,
    pub(super) generation: u64,
    pub(super) state: HookContextStateV1,
    pub(super) attempt_id: Option<AttemptId>,
    pub(super) active_root: Option<Sha256Digest>,
    pub(super) attempt_state_root: Option<Sha256Digest>,
    pub(super) attempt_record_root: Option<Sha256Digest>,
    pub(super) action_context_digest: Option<Sha256Digest>,
    pub(super) receipt_root: Sha256Digest,
}

impl HookContextReceiptV1 {
    pub fn protocol(&self) -> &'static str {
        self.protocol
    }

    pub fn generation_id(&self) -> &GenerationId {
        &self.generation_id
    }

    pub fn project_id(&self) -> &ProjectId {
        &self.project_id
    }

    pub const fn generation(&self) -> u64 {
        self.generation
    }

    pub const fn state(&self) -> HookContextStateV1 {
        self.state
    }

    pub fn attempt_id(&self) -> Option<&AttemptId> {
        self.attempt_id.as_ref()
    }

    pub fn active_root(&self) -> Option<&Sha256Digest> {
        self.active_root.as_ref()
    }

    pub fn attempt_state_root(&self) -> Option<&Sha256Digest> {
        self.attempt_state_root.as_ref()
    }

    pub fn attempt_record_root(&self) -> Option<&Sha256Digest> {
        self.attempt_record_root.as_ref()
    }

    pub fn action_context_digest(&self) -> Option<&Sha256Digest> {
        self.action_context_digest.as_ref()
    }

    pub fn receipt_root(&self) -> &Sha256Digest {
        &self.receipt_root
    }

    pub(super) fn verify(&self) -> Result<(), CapsuleErrorV1> {
        let shape_is_valid = match self.state {
            HookContextStateV1::Current => {
                self.attempt_id.is_some()
                    && self.active_root.is_some()
                    && self.attempt_state_root.is_some()
                    && self.attempt_record_root.is_some()
                    && self.action_context_digest.is_some()
            }
            HookContextStateV1::Revoked => {
                self.attempt_id.is_none()
                    && self.active_root.is_none()
                    && self.attempt_state_root.is_none()
                    && self.attempt_record_root.is_none()
                    && self.action_context_digest.is_none()
            }
        };
        if self.protocol != NG_PROTOCOL
            || self.generation == 0
            || !shape_is_valid
            || roots::context_receipt_root(self)? != self.receipt_root
        {
            return Err(context_error(
                CapsuleErrorCodeV1::ContextReceiptCorrupt,
                Some(self.receipt_root.clone()),
            ));
        }
        Ok(())
    }

    pub(super) fn revoked(
        source: &RuntimeGenerationFactsV1,
        generation: u64,
    ) -> Result<Self, CapsuleErrorV1> {
        let mut receipt = Self {
            schema_version: ModelSchemaVersion::V1,
            protocol: NG_PROTOCOL,
            generation_id: source.generation_id.clone(),
            project_id: source.project_id.clone(),
            generation,
            state: HookContextStateV1::Revoked,
            attempt_id: None,
            active_root: None,
            attempt_state_root: None,
            attempt_record_root: None,
            action_context_digest: None,
            receipt_root: Sha256Digest::zero(),
        };
        receipt.receipt_root = roots::context_receipt_root(&receipt)?;
        Ok(receipt)
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct ContextPublicationTransitionV1;

impl ContextPublicationTransitionV1 {
    pub fn bootstrap_revoked(
        _project_id: ProjectId,
    ) -> Result<HookContextReceiptV1, CapsuleErrorV1> {
        // NG-001 not_yet_migrated: a project alone cannot identify a generation.
        Err(context_error(
            CapsuleErrorCodeV1::ContextTransitionInvalid,
            None,
        ))
    }

    pub fn bootstrap_revoked_for_generation(
        source: &RuntimeGenerationFactsV1,
    ) -> Result<HookContextReceiptV1, CapsuleErrorV1> {
        HookContextReceiptV1::revoked(source, 1)
    }

    pub fn revoke(current: &HookContextReceiptV1) -> Result<HookContextReceiptV1, CapsuleErrorV1> {
        current.verify()?;
        if current.state != HookContextStateV1::Current {
            return Err(context_error(
                CapsuleErrorCodeV1::ContextTransitionInvalid,
                Some(current.receipt_root.clone()),
            ));
        }
        let generation = current.generation.checked_add(1).ok_or_else(|| {
            context_error(
                CapsuleErrorCodeV1::ContextTransitionInvalid,
                Some(current.receipt_root.clone()),
            )
        })?;
        HookContextReceiptV1::revoked(
            &RuntimeGenerationFactsV1 {
                project_id: current.project_id.clone(),
                generation_id: current.generation_id.clone(),
            },
            generation,
        )
    }

    /// NG-004 not_yet_migrated: never lift a native-actor Capsule into the new
    /// generation. This retained signature is only a refusal boundary.
    pub fn current(
        _revoked: &HookContextReceiptV1,
        _capsule: &ExecutionCapsuleV1,
    ) -> Result<HookContextReceiptV1, CapsuleErrorV1> {
        Err(context_error(
            CapsuleErrorCodeV1::ContextTransitionInvalid,
            None,
        ))
    }

    pub fn current_from_facts(
        revoked: &HookContextReceiptV1,
        context: &RuntimeContextFactsV1,
        owner: &RuntimeAttemptLeaseFactsV1,
    ) -> Result<HookContextReceiptV1, CapsuleErrorV1> {
        revoked.verify()?;
        let source = RuntimeGenerationFactsV1 {
            project_id: revoked.project_id.clone(),
            generation_id: revoked.generation_id.clone(),
        };
        validate_owner_facts(&source, context, owner)?;
        if revoked.state != HookContextStateV1::Revoked {
            return Err(context_error(
                CapsuleErrorCodeV1::ContextTransitionInvalid,
                Some(revoked.receipt_root.clone()),
            ));
        }
        let mut receipt = HookContextReceiptV1 {
            schema_version: ModelSchemaVersion::V1,
            protocol: NG_PROTOCOL,
            generation_id: revoked.generation_id.clone(),
            project_id: revoked.project_id.clone(),
            generation: revoked.generation,
            state: HookContextStateV1::Current,
            attempt_id: Some(context.attempt_id.clone()),
            active_root: Some(context.active_root.clone()),
            attempt_state_root: context.attempt_state_root.clone(),
            attempt_record_root: context.attempt_record_root.clone(),
            action_context_digest: Some(context.action_context_digest.clone()),
            receipt_root: Sha256Digest::zero(),
        };
        receipt.receipt_root = roots::context_receipt_root(&receipt)?;
        receipt.verify()?;
        Ok(receipt)
    }
}

pub(super) fn context_error(
    code: CapsuleErrorCodeV1,
    receipt_root: Option<Sha256Digest>,
) -> CapsuleErrorV1 {
    CapsuleErrorV1::local(code, Some(ExecutionObjectKeyV1::Context { receipt_root }))
}
