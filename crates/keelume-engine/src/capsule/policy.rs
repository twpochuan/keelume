use keelume_model::{
    ActorRef, AllowedAction, AllowedActionKind, AllowedActionSet, AttemptState, ModelSchemaVersion,
    ObjectRef, ReviewVerdict, Sha256Digest,
};

use crate::attempt::ExecutionCommandIntentV1;
use crate::{AttemptCapsuleAuthorizationV1, AttemptStartQuoteV1};
use keelume_model::workspace::CapsuleWorkspaceFactsV1;

use super::{
    AttemptContextV1, CapsuleErrorV1, CapsuleFreshnessV1, ExecutionActorContextV1,
    ExecutionCapsuleV1, ExecutionRoleV1, roots,
};

#[derive(Clone, Copy, Debug, Default)]
pub struct CapsuleService;

impl CapsuleService {
    /// A complete current inventory proves both the record and owner root.
    pub fn generate_active_from_inventory(
        engine: &crate::Engine,
        inventory: &crate::attempt::replay::AttemptCurrentInventory,
        attempt_id: &keelume_model::AttemptId,
        workspace: &CapsuleWorkspaceFactsV1,
        actor_context: ExecutionActorContextV1,
    ) -> Result<ExecutionCapsuleV1, CapsuleErrorV1> {
        super::generation::generate_active_inventory(
            super::generation::CapsuleInputs::full(engine),
            inventory,
            attempt_id,
            workspace,
            actor_context,
        )
    }

    /// Same policy as the complete-state wrapper, with one canonically anchored
    /// record. The caller still binds Engine, workspace and basis to one source.
    pub fn generate_active_from_current(
        engine: &crate::Engine,
        basis: &crate::attempt::replay::AttemptCurrentBasis,
        workspace: &CapsuleWorkspaceFactsV1,
        actor_context: ExecutionActorContextV1,
    ) -> Result<ExecutionCapsuleV1, CapsuleErrorV1> {
        if engine
            .compiled()
            .input
            .project
            .as_ref()
            .map(|project| &project.id)
            != Some(basis.project_id())
        {
            return Err(CapsuleErrorV1::local(
                super::CapsuleErrorCodeV1::UpstreamAuthority,
                None,
            ));
        }
        super::generation::generate_active_record(
            super::generation::CapsuleInputs::full(engine),
            basis.record(),
            basis.state_root(),
            workspace,
            actor_context,
        )
    }

    /// Complete active-capsule policy with explicit current observations.
    /// Freshness and action eligibility are computed here, not supplied as flags.
    pub fn generate_active_from_facts(
        engine: &crate::Engine,
        attempt_state: &crate::AttemptStateV1,
        attempt_id: &keelume_model::AttemptId,
        workspace: &CapsuleWorkspaceFactsV1,
        actor_context: ExecutionActorContextV1,
    ) -> Result<ExecutionCapsuleV1, CapsuleErrorV1> {
        super::generation::generate_active(
            engine,
            attempt_state,
            attempt_id,
            workspace,
            actor_context,
        )
    }

    /// Read-only current inputs share the Full capsule rules. The transition
    /// owner checks effective provenance and same-cut inventory before calling.
    pub(crate) fn generate_active_from_read(
        compilation: &crate::CurrentCompilation,
        inventory: &crate::attempt::replay::AttemptCurrentInventory,
        attempt_id: &keelume_model::AttemptId,
        workspace: &CapsuleWorkspaceFactsV1,
        actor_context: ExecutionActorContextV1,
    ) -> Result<ExecutionCapsuleV1, CapsuleErrorV1> {
        super::generation::generate_active_inventory(
            super::generation::CapsuleInputs::current(compilation),
            inventory,
            attempt_id,
            workspace,
            actor_context,
        )
    }

    pub fn expand_section(
        engine: &crate::Engine,
        query: &super::SectionQueryV1,
    ) -> Result<super::CapsuleSectionValueV1, CapsuleErrorV1> {
        super::generation::expand_section(engine, query)
    }

    pub fn decode_section_reference_v1(
        bytes: &[u8],
    ) -> Result<super::SectionQueryV1, CapsuleErrorV1> {
        super::wire::decode_section_reference(bytes)
    }

    pub fn to_canonical_json_v1(capsule: &ExecutionCapsuleV1) -> Result<Vec<u8>, CapsuleErrorV1> {
        roots::verify_capsule(capsule)?;
        roots::canonical_bytes(capsule)
    }

    pub fn authorize_pending_start(
        capsule: &ExecutionCapsuleV1,
        quote: &AttemptStartQuoteV1,
    ) -> Result<AttemptCapsuleAuthorizationV1, CapsuleErrorV1> {
        roots::verify_capsule(capsule)?;
        crate::attempt::authorize_capsule_for_quote(quote, capsule.capsule_digest.clone()).map_err(
            |_| super::CapsuleErrorV1::local(super::CapsuleErrorCodeV1::UpstreamAuthority, None),
        )
    }

    /// Build a facts-consistent capsule from a checked quote and its exact
    /// workspace receipt. Current start eligibility still belongs to the
    /// transition/Attempt gates; this does not perform fresh external reads.
    pub(crate) fn prepare_pending_from_quote(
        engine: &crate::Engine,
        workspace: &crate::AttemptWorkspaceReceiptV1,
        quote: crate::AttemptStartQuoteV1,
        delivery_base: Option<&keelume_model::GitCommitId>,
    ) -> Result<super::PendingStartCapsuleV1, CapsuleErrorV1> {
        super::generation::prepare_pending_from_quote(
            super::generation::CapsuleInputs::full(engine),
            workspace,
            quote,
            delivery_base,
        )
    }

    pub(crate) fn prepare_pending_from_current_quote(
        compilation: &crate::CurrentCompilation,
        workspace: &crate::AttemptWorkspaceReceiptV1,
        quote: crate::AttemptStartQuoteV1,
    ) -> Result<super::PendingStartCapsuleV1, CapsuleErrorV1> {
        super::generation::prepare_pending_from_quote(
            super::generation::CapsuleInputs::current(compilation),
            workspace,
            quote,
            None,
        )
    }

    pub fn authorize_attempt_command(
        capsule: &ExecutionCapsuleV1,
        actor_context: &ExecutionActorContextV1,
        intent: &ExecutionCommandIntentV1,
    ) -> Result<AllowedAction, CapsuleErrorV1> {
        authorize_attempt_command(capsule, actor_context, intent)
    }

    /// Read presentation consumes checked owner decisions, never granting a
    /// capability. RecoverProject still includes lawful exit, not just Resume;
    /// an unbound FinalizeReview can still express a negative review.
    pub(crate) fn restrict_active_presentation(
        mut capsule: ExecutionCapsuleV1,
        delivery_current: bool,
        checkpoint_allowed: bool,
        submit_allowed: bool,
    ) -> Result<ExecutionCapsuleV1, CapsuleErrorV1> {
        let pass_allowed = delivery_current && submit_allowed && capsule.freshness.all_current();
        let bound_pass = capsule.actor_context.review_verdict() == Some(ReviewVerdict::Pass);
        let original_len = capsule.allowed_actions.actions.len();
        capsule
            .allowed_actions
            .actions
            .retain(|action| match action.kind {
                AllowedActionKind::CheckpointAttempt => delivery_current && checkpoint_allowed,
                AllowedActionKind::SubmitAttempt => delivery_current && submit_allowed,
                AllowedActionKind::FinalizeReview if bound_pass => pass_allowed,
                _ => true,
            });
        if capsule.allowed_actions.actions.len() == original_len {
            return Ok(capsule);
        }
        super::generation::seal_with_compaction(capsule)
    }
}

fn authorize_attempt_command(
    capsule: &ExecutionCapsuleV1,
    actor_context: &ExecutionActorContextV1,
    intent: &ExecutionCommandIntentV1,
) -> Result<AllowedAction, CapsuleErrorV1> {
    roots::verify_capsule(capsule)?;
    if actor_context != &capsule.actor_context {
        return Err(CapsuleErrorV1::local(
            super::CapsuleErrorCodeV1::ActorRoleMismatch,
            Some(super::ExecutionObjectKeyV1::Actor {
                actor: Some(actor_context.actor.clone()),
            }),
        ));
    }
    if intent.attempt_id() != capsule.attempt_context.attempt_id() {
        return Err(CapsuleErrorV1::local(
            super::CapsuleErrorCodeV1::CommandNotAllowed,
            Some(super::ExecutionObjectKeyV1::Attempt {
                attempt_id: Some(intent.attempt_id().clone()),
            }),
        ));
    }
    let required_kind = match intent {
        ExecutionCommandIntentV1::Start { .. } => AllowedActionKind::StartAttempt,
        ExecutionCommandIntentV1::Checkpoint { .. } => AllowedActionKind::CheckpointAttempt,
        ExecutionCommandIntentV1::Submit { .. } => AllowedActionKind::SubmitAttempt,
        ExecutionCommandIntentV1::RecordReview { verdict, .. } => {
            if capsule.attempt_context.state() != Some(AttemptState::ReviewPending)
                || actor_context
                    .review_verdict()
                    .is_some_and(|bound| bound != *verdict)
                || (*verdict == ReviewVerdict::Pass && !capsule.freshness.all_current())
            {
                return Err(command_not_allowed(intent));
            }
            AllowedActionKind::FinalizeReview
        }
        ExecutionCommandIntentV1::Resume { .. } => {
            if capsule.attempt_context.state() != Some(AttemptState::ChangesRequested)
                || !capsule.freshness.all_current()
            {
                return Err(command_not_allowed(intent));
            }
            AllowedActionKind::RecoverProject
        }
        ExecutionCommandIntentV1::Abort { .. } => {
            if !matches!(
                capsule.attempt_context.state(),
                Some(AttemptState::InProgress | AttemptState::ChangesRequested)
            ) {
                return Err(command_not_allowed(intent));
            }
            AllowedActionKind::RecoverProject
        }
    };
    capsule
        .allowed_actions
        .actions
        .iter()
        .find(|action| {
            action.kind == required_kind
                && action.subject
                    == ObjectRef::Attempt {
                        attempt_id: intent.attempt_id().clone(),
                    }
        })
        .cloned()
        .ok_or_else(|| command_not_allowed(intent))
}

pub(super) fn build_allowed_actions(
    actor_context: &ExecutionActorContextV1,
    attempt_context: &AttemptContextV1,
    freshness: &CapsuleFreshnessV1,
    implementer: &ActorRef,
    context_digest: Sha256Digest,
) -> AllowedActionSet {
    let exact_implementer =
        actor_context.actor == *implementer && actor_context.role == ExecutionRoleV1::Implementer;
    let independent_reviewer = actor_context.role == ExecutionRoleV1::Reviewer
        && (actor_context.review.is_some()
            || actor_context.actor.session_id != implementer.session_id);
    let kinds: &[AllowedActionKind] = if attempt_context.is_pending_start() {
        if exact_implementer {
            &[AllowedActionKind::StartAttempt]
        } else {
            &[]
        }
    } else {
        match attempt_context.state() {
            Some(AttemptState::InProgress) if exact_implementer && freshness.all_current() => &[
                AllowedActionKind::CheckpointAttempt,
                AllowedActionKind::SubmitAttempt,
                AllowedActionKind::RecoverProject,
            ],
            Some(AttemptState::InProgress) if exact_implementer => {
                &[AllowedActionKind::RecoverProject]
            }
            Some(AttemptState::ReviewPending) if independent_reviewer => {
                &[AllowedActionKind::FinalizeReview]
            }
            Some(AttemptState::ChangesRequested) if exact_implementer => {
                &[AllowedActionKind::RecoverProject]
            }
            _ => &[],
        }
    };
    let subject = ObjectRef::Attempt {
        attempt_id: attempt_context.attempt_id().clone(),
    };
    AllowedActionSet {
        schema_version: ModelSchemaVersion::V1,
        actor: actor_context.actor.clone(),
        context_digest,
        actions: kinds
            .iter()
            .map(|kind| AllowedAction {
                kind: *kind,
                subject: subject.clone(),
            })
            .collect(),
    }
}

fn command_not_allowed(intent: &ExecutionCommandIntentV1) -> CapsuleErrorV1 {
    CapsuleErrorV1::local(
        super::CapsuleErrorCodeV1::CommandNotAllowed,
        Some(super::ExecutionObjectKeyV1::Attempt {
            attempt_id: Some(intent.attempt_id().clone()),
        }),
    )
}
