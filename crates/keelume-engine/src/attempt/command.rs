//! Complete pure Attempt command opening and event preparation.
//! Inputs are observations, not freshness leases. Raw transitions stay owner-private.

use super::replay::{AttemptEventSource, AttemptReplayV1};
use super::*;
use keelume_model::canonical::CanonicalPayload;
use keelume_model::event::{EventReceipt, StoredEvent};
use keelume_model::{
    ActorRef, Attempt, AttemptId, AttemptState, Checkpoint, ModelSchemaVersion, ObjectRef,
    ReviewVerdict, Revision, Sha256Digest,
};

/// A retry is resolved before current-root staleness, using the replay's own events.
pub enum AttemptCommandOpeningV1 {
    Exact(AttemptCommandReceiptV1),
    Missing(PreparedAttemptCommandV1),
}

pub struct PreparedAttemptCommandV1 {
    pub(super) state: AttemptCommandState,
    pub(super) envelope: AttemptCommandEnvelopeV1,
    pub(super) request_digest: Sha256Digest,
    source: AttemptEventSource,
}

impl AttemptReplayV1<'_> {
    /// Match the complete Application static seal against an owner-validated
    /// original event. Missing is distinct from Conflict and malformed history.
    pub fn probe_modern_intent(
        &self,
        operation_id: &Sha256Digest,
        actor: &ActorRef,
        expected_state_root: &Sha256Digest,
        command_intent_digest: &Sha256Digest,
    ) -> Result<Option<AttemptCommandReceiptV1>, AttemptErrorV1> {
        let Some(event) = self
            .events
            .iter()
            .find(|event| &event.operation_id == operation_id)
        else {
            return Ok(None);
        };
        if !wire::is_attempt_action(event.action.as_str()) {
            return Err(operation_conflict(operation_id));
        }
        match_modern_intent(
            event,
            &wire::decode_event(event)?,
            self.state.stats.clone(),
            operation_id,
            actor,
            expected_state_root,
            command_intent_digest,
        )
        .map(Some)
    }

    pub fn open_command(
        self,
        envelope: AttemptCommandEnvelopeV1,
    ) -> Result<AttemptCommandOpeningV1, AttemptErrorV1> {
        let request_digest = roots::request_digest(&envelope)?;
        let mut state = self.state;
        state.stats.operation_lookups = checked_inc(state.stats.operation_lookups)?;
        if let Some(previous) = self
            .events
            .iter()
            .find(|event| event.operation_id == envelope.operation_id)
        {
            if !wire::is_attempt_action(previous.action.as_str()) {
                return Err(operation_conflict(&envelope.operation_id));
            }
            return Ok(AttemptCommandOpeningV1::Exact(match_historical_envelope(
                previous,
                &wire::decode_event(previous)?,
                &envelope,
                &request_digest,
                state.stats,
            )?));
        }
        if state.state_root != envelope.expected_state_root {
            return Err(AttemptErrorV1::local(
                AttemptErrorCodeV1::StaleStateRoot,
                Some(AttemptObjectKeyV1::State(Some(
                    envelope.expected_state_root.clone(),
                ))),
            ));
        }
        let mut source = AttemptEventSource::capture(self.events, self.accepted_error);
        source.progress = Some(
            self.progress
                .get(command_attempt_id(&envelope.command))
                .cloned()
                .unwrap_or_default(),
        );
        Ok(AttemptCommandOpeningV1::Missing(PreparedAttemptCommandV1 {
            state: AttemptCommandState::Full(state),
            envelope,
            request_digest,
            source,
        }))
    }
}

// A requested record is never represented as a partial complete owner.
pub(super) enum AttemptCommandState {
    Full(AttemptStateV1),
    Current {
        basis: super::replay::AttemptCurrentBasis,
        stats: AttemptStatsV1,
    },
    StartCurrent {
        inventory: super::replay::AttemptCurrentInventory,
        stats: AttemptStatsV1,
    },
}

struct PreparedAttemptState {
    project_id: keelume_model::ProjectId,
    state_root: Sha256Digest,
    current_by_work_package: std::collections::BTreeMap<keelume_model::WorkPackageId, AttemptId>,
    stats: AttemptStatsV1,
}

impl From<AttemptStateV1> for PreparedAttemptState {
    fn from(state: AttemptStateV1) -> Self {
        Self {
            project_id: state.project_id,
            state_root: state.state_root,
            current_by_work_package: state.current_by_work_package,
            stats: state.stats,
        }
    }
}

impl AttemptCommandState {
    fn start_facts(&self) -> Result<super::start::AttemptStartFacts<'_>, AttemptErrorV1> {
        match self {
            Self::Full(state) => Ok(super::start::AttemptStartFacts::Full(state)),
            Self::StartCurrent { inventory, .. } => {
                Ok(super::start::AttemptStartFacts::Current(inventory))
            }
            Self::Current { .. } => Err(AttemptErrorV1::upstream("attempt_start_requires_full")),
        }
    }
    fn record(&self, id: &AttemptId) -> Option<&AttemptRecordV1> {
        match self {
            Self::Full(state) => state.records.get(id),
            Self::Current { basis, .. } => {
                (basis.record().attempt.id == *id).then(|| basis.record())
            }
            Self::StartCurrent { .. } => None,
        }
    }
    fn stats_mut(&mut self) -> &mut AttemptStatsV1 {
        match self {
            Self::Full(state) => &mut state.stats,
            Self::Current { stats, .. } | Self::StartCurrent { stats, .. } => stats,
        }
    }
    fn visit_record(&mut self) -> Result<(), AttemptErrorV1> {
        let stats = self.stats_mut();
        stats.records_visited = checked_inc(stats.records_visited)?;
        Ok(())
    }

    /// Builders already ran the shared pure record transition. Full replay keeps
    /// its original complete reducer; the indexed case closes that same record
    /// against its exact, complete root inventory, never a second policy.
    fn complete(
        self,
        action: wire::AttemptEventAction,
        bodies: &wire::EventBodies<'_>,
    ) -> Result<PreparedAttemptState, AttemptErrorV1> {
        match self {
            Self::Full(mut state) => {
                match action {
                    wire::AttemptEventAction::Recover => reducer::apply_recovery(
                        &mut state,
                        bodies.recovery.expect("prepared recovery"),
                        bodies.lifecycle,
                        bodies.record,
                    )?,
                    wire::AttemptEventAction::Checkpoint => reducer::apply_checkpoint(
                        &mut state,
                        bodies.checkpoint.expect("prepared checkpoint").clone(),
                        bodies.record,
                    )?,
                    wire::AttemptEventAction::Submit => reducer::apply_submit(
                        &mut state,
                        bodies.fixed_diff.expect("prepared fixed diff").clone(),
                        bodies.record,
                    )?,
                    wire::AttemptEventAction::Review => reducer::apply_review(
                        &mut state,
                        bodies.review.expect("prepared review").clone(),
                        bodies.record,
                    )?,
                    wire::AttemptEventAction::Resume | wire::AttemptEventAction::Abort => {
                        reducer::apply_lifecycle(
                            &mut state,
                            bodies.lifecycle.expect("prepared lifecycle").clone(),
                            bodies.record,
                        )?
                    }
                    wire::AttemptEventAction::Start => {
                        reducer::apply_start(
                            &mut state,
                            bodies.record.clone(),
                            bodies.start_quote.expect("prepared start quote"),
                            bodies
                                .capsule_authorization
                                .expect("prepared authorization"),
                            bodies.confirmation.expect("prepared confirmation"),
                            &bodies.record.baseline_inventory,
                        )?;
                    }
                }
                Ok(state.into())
            }
            Self::Current { basis, stats } => {
                let basis = basis.replace_prepared_record(bodies.record.clone())?;
                Ok(PreparedAttemptState {
                    project_id: basis.project_id().clone(),
                    state_root: basis.state_root().clone(),
                    current_by_work_package: basis.current_by_work_package().clone(),
                    stats,
                })
            }
            Self::StartCurrent { inventory, stats } => {
                if action != wire::AttemptEventAction::Start {
                    return Err(AttemptErrorV1::upstream("attempt_start_route"));
                }
                let (current_by_work_package, state_root) =
                    inventory.prepare_start_summary(bodies)?;
                Ok(PreparedAttemptState {
                    project_id: inventory.project_id().clone(),
                    state_root,
                    current_by_work_package,
                    stats,
                })
            }
        }
    }
}

impl PreparedAttemptCommandV1 {
    /// Operation absence must have been checked at this inventory's Store cut.
    pub fn open_current_start_missing(
        inventory: super::replay::AttemptCurrentInventory,
        envelope: AttemptCommandEnvelopeV1,
    ) -> Result<Self, AttemptErrorV1> {
        if !matches!(envelope.command, AttemptCommandV1::Start { .. }) {
            return Err(illegal(command_attempt_id(&envelope.command)));
        }
        let request_digest = roots::request_digest(&envelope)?;
        if inventory.state_root() != &envelope.expected_state_root {
            return Err(AttemptErrorV1::local(
                AttemptErrorCodeV1::StaleStateRoot,
                Some(AttemptObjectKeyV1::State(Some(
                    envelope.expected_state_root.clone(),
                ))),
            ));
        }
        let source = inventory.start_source();
        let mut stats = inventory.start_stats();
        stats.operation_lookups = 1;
        Ok(Self {
            state: AttemptCommandState::StartCurrent { inventory, stats },
            envelope,
            request_digest,
            source,
        })
    }
    /// The shell must first establish operation absence from this same Store
    /// generation. Existing operations retain the complete historical opening.
    /// None is qualification failure, never proof that an Attempt is missing.
    pub fn open_current_missing(
        basis: super::replay::AttemptCurrentBasis,
        envelope: AttemptCommandEnvelopeV1,
    ) -> Result<Option<Self>, AttemptErrorV1> {
        if matches!(envelope.command, AttemptCommandV1::Start { .. })
            || command_attempt_id(&envelope.command) != &basis.record().attempt.id
        {
            return Ok(None);
        }
        let Some(source) = basis.command_source() else {
            return Ok(None);
        };
        let request_digest = roots::request_digest(&envelope)?;
        if basis.state_root() != &envelope.expected_state_root {
            return Err(AttemptErrorV1::local(
                AttemptErrorCodeV1::StaleStateRoot,
                Some(AttemptObjectKeyV1::State(Some(
                    envelope.expected_state_root.clone(),
                ))),
            ));
        }
        let mut stats = basis.command_read_stats()?;
        stats.operation_lookups = 1;
        Ok(Some(Self {
            state: AttemptCommandState::Current { basis, stats },
            envelope,
            request_digest,
            source,
        }))
    }

    pub fn envelope(&self) -> &AttemptCommandEnvelopeV1 {
        &self.envelope
    }

    /// Rejection-only selector at the shell's original pre-observation point.
    /// Complete producers repeat these checks and count the visit only once.
    pub fn current_record(&self) -> Result<&AttemptRecordV1, AttemptErrorV1> {
        let attempt_id = command_attempt_id(&self.envelope.command);
        let current = self
            .state
            .record(attempt_id)
            .ok_or_else(|| illegal(attempt_id))?;
        let actor = &self.envelope.actor;
        if current.participant_basis.is_some() && self.envelope.modern.is_none() {
            return Err(AttemptErrorV1::upstream("modern_attempt_required"));
        }
        if let Some(modern) = &self.envelope.modern {
            let correct_route = matches!(
                (&self.envelope.command, &modern.admission),
                (
                    AttemptCommandV1::Submit { .. },
                    AttemptAdmissionV3::Participation { .. }
                ) | (
                    AttemptCommandV1::RecordReview { .. },
                    AttemptAdmissionV3::Review { .. }
                ) | (
                    AttemptCommandV1::Checkpoint { .. }
                        | AttemptCommandV1::Resume { .. }
                        | AttemptCommandV1::Abort { .. }
                        | AttemptCommandV1::Recover { .. },
                    AttemptAdmissionV3::Continuation
                )
            );
            if !correct_route {
                return Err(AttemptErrorV1::upstream("attempt_admission_route"));
            }
        }
        match &self.envelope.command {
            AttemptCommandV1::Recover { .. } => {
                super::workspace::validate_recovery_subject(current, actor)?
            }
            AttemptCommandV1::Checkpoint { .. } | AttemptCommandV1::Submit { .. } => {
                if current.attempt.state != AttemptState::InProgress
                    || actor != &current.implementer
                {
                    return Err(illegal(attempt_id));
                }
            }
            AttemptCommandV1::RecordReview {
                fixed_diff_root,
                review_identity,
                verdict,
                summary,
                ..
            } => {
                if current.attempt.state != AttemptState::ReviewPending {
                    return Err(illegal(attempt_id));
                }
                let independent = match self.envelope.modern.as_ref().map(|m| &m.admission) {
                    Some(AttemptAdmissionV3::Review { source }) => {
                        current.validate_review_source(
                            actor,
                            source,
                            fixed_diff_root,
                            *verdict,
                            summary,
                        )?;
                        review_identity.is_none()
                    }
                    Some(_) => false,
                    None => crate::identity::independent(
                        actor,
                        &current.implementer,
                        review_identity.as_ref(),
                    ),
                };
                if !independent {
                    return Err(AttemptErrorV1::local(
                        AttemptErrorCodeV1::ReviewerNotIndependent,
                        Some(AttemptObjectKeyV1::Actor(Some(actor.clone()))),
                    ));
                }
                if current.fixed_diff_root.as_ref() != Some(fixed_diff_root) {
                    return Err(AttemptErrorV1::local(
                        AttemptErrorCodeV1::FixedDiffMismatch,
                        Some(AttemptObjectKeyV1::FixedDiff(Some(fixed_diff_root.clone()))),
                    ));
                }
            }
            AttemptCommandV1::Resume { .. } => {
                if current.attempt.state != AttemptState::ChangesRequested
                    || actor != &current.implementer
                {
                    return Err(illegal(attempt_id));
                }
            }
            AttemptCommandV1::Abort { .. } => {
                if !matches!(
                    current.attempt.state,
                    AttemptState::InProgress | AttemptState::ChangesRequested
                ) || actor != &current.implementer
                {
                    return Err(illegal(attempt_id));
                }
            }
            AttemptCommandV1::Start { .. } => return Err(illegal(attempt_id)),
        }
        Ok(current)
    }

    /// ChangesRequested and Abort intentionally require no effective/fresh workset facts.
    /// The command itself selects this exemption; Pass and Resume cannot use it.
    pub fn prepare_without_workspace(self) -> Result<PreparedAttemptEventV1, AttemptErrorV1> {
        match &self.envelope.command {
            AttemptCommandV1::RecordReview {
                verdict: ReviewVerdict::ChangesRequested,
                ..
            } => self.prepare_review(),
            AttemptCommandV1::Abort { .. } => self.prepare_lifecycle(),
            _ => Err(illegal(command_attempt_id(&self.envelope.command))),
        }
    }

    /// Canonical-only exit is intentionally independent of today's Plan and
    /// implementation. It cannot be used to construct a rebind event.
    pub fn prepare_recovery_abort(self) -> Result<PreparedAttemptEventV1, AttemptErrorV1> {
        if !matches!(&self.envelope.command, AttemptCommandV1::Recover { request }
            if matches!(request.mode, AttemptRecoveryModeV1::Abort))
        {
            return Err(illegal(command_attempt_id(&self.envelope.command)));
        }
        self.prepare_recovery_event(None)
    }

    /// Rebind caller must first pass the existing effective WorkPackage/Finding gates.
    /// This owner-local producer is not exposed as an alternative authorization.
    pub(crate) fn prepare_recovery_rebind(
        self,
        facts: &super::workspace::AttemptRecoveryTargetFactsV1,
    ) -> Result<PreparedAttemptEventV1, AttemptErrorV1> {
        if !matches!(&self.envelope.command, AttemptCommandV1::Recover { request }
            if matches!(request.mode, AttemptRecoveryModeV1::Rebind { .. }))
        {
            return Err(illegal(command_attempt_id(&self.envelope.command)));
        }
        let record = self.current_record()?;
        let required = match &self.state {
            AttemptCommandState::Full(state) => super::workspace::recovery_commits(state, record)?,
            _ if record
                .workset_policy
                .as_ref()
                .is_none_or(|p| p.canonical_projection.is_none()) =>
            {
                super::workspace::recovery_saved_commits(record)
            }
            _ => {
                return Err(AttemptErrorV1::upstream(
                    "attempt_recovery_lineage_required",
                ));
            }
        };
        let target = super::workspace::recovery_target(record, &required, facts)?;
        self.prepare_recovery_event(Some(target))
    }

    fn prepare_recovery_event(
        mut self,
        target: Option<AttemptRecoveryTargetPlanV1>,
    ) -> Result<PreparedAttemptEventV1, AttemptErrorV1> {
        self.state.visit_record()?;
        let current = self.current_record()?.clone();
        let AttemptCommandV1::Recover { request } = &self.envelope.command else {
            return Err(illegal(&current.attempt.id));
        };
        let cut = self.source.cut();
        if cut.sequence != request.expected_authority_head.sequence
            || cut.event_digest.as_ref() != Some(&request.expected_authority_head.event_digest)
        {
            return Err(AttemptErrorV1::local(
                AttemptErrorCodeV1::StaleStateRoot,
                Some(AttemptObjectKeyV1::State(Some(
                    self.envelope.expected_state_root.clone(),
                ))),
            ));
        }
        let mut recovery = AttemptRecoveryReceiptV1 {
            schema_version: ModelSchemaVersion::V1,
            request: request.clone(),
            request_digest: self.request_digest.clone(),
            actor: self.envelope.actor.clone(),
            previous_record_root: current.record_root.clone(),
            target,
            root: Sha256Digest::zero(),
        };
        recovery.root = roots::recovery_root(&recovery)?;
        let lifecycle = reducer::recovery_lifecycle(&recovery)?;
        let record = reducer::recovery_record(current, &recovery, lifecycle.as_ref())?;
        let bodies = wire::EventBodies {
            command_intent_digest: self
                .envelope
                .modern
                .as_ref()
                .map(|m| &m.command_intent_digest),
            record: &record,
            recovery: Some(&recovery),
            lifecycle: lifecycle.as_ref(),
            start_quote: None,
            capsule_authorization: None,
            confirmation: None,
            checkpoint: None,
            fixed_diff: None,
            review: None,
        };
        let next = self
            .state
            .complete(wire::AttemptEventAction::Recover, &bodies)?;
        PreparedAttemptEventV1::new(
            self.envelope.operation_id,
            self.envelope.actor,
            wire::AttemptEventAction::Recover,
            &self.request_digest,
            &self.envelope.expected_state_root,
            next,
            self.source,
            bodies,
        )
    }

    fn prepare_review(mut self) -> Result<PreparedAttemptEventV1, AttemptErrorV1> {
        self.state.visit_record()?;
        let current = self.current_record()?.clone();
        let AttemptCommandV1::RecordReview {
            review_identity,
            attempt_id,
            fixed_diff_root: supplied_fixed_root,
            verdict,
            summary,
        } = self.envelope.command
        else {
            return Err(AttemptErrorV1::upstream("attempt_review_route"));
        };
        let review_source = match self.envelope.modern.as_ref().map(|m| &m.admission) {
            Some(AttemptAdmissionV3::Review { source }) => Some(source.clone()),
            _ => None,
        };
        let reviewer = review_source
            .as_ref()
            .map_or(&self.envelope.actor, |source| source.reviewer())
            .clone();
        let sequence = u64::try_from(current.review_receipts.len() + 1)
            .map_err(|_| AttemptErrorV1::upstream("review_sequence_overflow"))?;
        let mut review = AttemptReviewReceiptV1 {
            review_source,
            review_identity,
            attempt_id: attempt_id.clone(),
            sequence,
            reviewer: reviewer.clone(),
            verdict,
            fixed_diff_root: supplied_fixed_root,
            summary,
            root: Sha256Digest::zero(),
        };
        review.root = roots::review_receipt_root(&review)?;
        let record = reducer::review_record(current, review.clone())?;

        let bodies = wire::EventBodies {
            command_intent_digest: self
                .envelope
                .modern
                .as_ref()
                .map(|m| &m.command_intent_digest),
            record: &record,
            recovery: None,
            start_quote: None,
            capsule_authorization: None,
            confirmation: None,
            checkpoint: None,
            fixed_diff: None,
            review: Some(&review),
            lifecycle: None,
        };
        let next = self
            .state
            .complete(wire::AttemptEventAction::Review, &bodies)?;
        PreparedAttemptEventV1::new(
            self.envelope.operation_id,
            self.envelope.actor,
            wire::AttemptEventAction::Review,
            &self.request_digest,
            &self.envelope.expected_state_root,
            next,
            self.source,
            bodies,
        )
    }

    fn prepare_lifecycle(mut self) -> Result<PreparedAttemptEventV1, AttemptErrorV1> {
        self.state.visit_record()?;
        let current = self.current_record()?.clone();
        let (attempt_id, action, reason) = match self.envelope.command {
            AttemptCommandV1::Resume { attempt_id } => {
                (attempt_id, AttemptLifecycleActionV1::Resume, None)
            }
            AttemptCommandV1::Abort { attempt_id, reason } => {
                (attempt_id, AttemptLifecycleActionV1::Abort, Some(reason))
            }
            _ => return Err(AttemptErrorV1::upstream("attempt_lifecycle_route")),
        };
        let actor = self.envelope.actor;
        let mut lifecycle = AttemptLifecycleReceiptV1 {
            attempt_id: attempt_id.clone(),
            actor: actor.clone(),
            action,
            reason,
            root: Sha256Digest::zero(),
        };
        lifecycle.root = roots::lifecycle_receipt_root(&lifecycle)?;
        let record = reducer::lifecycle_record(current, lifecycle.clone())?;

        let event_action = match action {
            AttemptLifecycleActionV1::Resume => wire::AttemptEventAction::Resume,
            AttemptLifecycleActionV1::Abort => wire::AttemptEventAction::Abort,
        };

        let bodies = wire::EventBodies {
            command_intent_digest: self
                .envelope
                .modern
                .as_ref()
                .map(|m| &m.command_intent_digest),
            record: &record,
            recovery: None,
            start_quote: None,
            capsule_authorization: None,
            confirmation: None,
            checkpoint: None,
            fixed_diff: None,
            review: None,
            lifecycle: Some(&lifecycle),
        };
        let next = self.state.complete(event_action, &bodies)?;
        PreparedAttemptEventV1::new(
            self.envelope.operation_id,
            actor,
            event_action,
            &self.request_digest,
            &self.envelope.expected_state_root,
            next,
            self.source,
            bodies,
        )
    }
}

/// Only complete owner gates can construct an appendable event.
pub struct PreparedAttemptEventV1 {
    operation_id: Sha256Digest,
    actor: ActorRef,
    action: keelume_model::ValidatedText,
    subjects: Vec<ObjectRef>,
    payload: CanonicalPayload,
    attempt_id: AttemptId,
    record_root: Sha256Digest,
    project_id: keelume_model::ProjectId,
    expected_state_root: Sha256Digest,
    resulting_state_root: Sha256Digest,
    current_by_work_package: std::collections::BTreeMap<keelume_model::WorkPackageId, AttemptId>,
    stats: AttemptStatsV1,
    source: AttemptEventSource,
    live_admission_error: Option<AttemptErrorCodeV1>,
}
impl PreparedAttemptEventV1 {
    fn new(
        operation_id: Sha256Digest,
        actor: ActorRef,
        action: wire::AttemptEventAction,
        request_digest: &Sha256Digest,
        expected_state_root: &Sha256Digest,
        next: PreparedAttemptState,
        source: AttemptEventSource,
        bodies: wire::EventBodies<'_>,
    ) -> Result<Self, AttemptErrorV1> {
        let attempt_id = bodies.record.attempt.id.clone();
        let record_root = bodies.record.record_root.clone();
        // Derive once from the checked transition, after the original owner
        // gates. This is not durable state and never changes historical wire.
        let live_admission_error = match action {
            wire::AttemptEventAction::Start if bodies.record.participant_basis.is_none() => {
                Some(AttemptErrorCodeV1::ParticipantSourceRequired)
            }
            wire::AttemptEventAction::Review
                if bodies.record.participant_basis.is_none()
                    && bodies
                        .review
                        .is_some_and(|r| r.verdict == ReviewVerdict::Pass) =>
            {
                Some(AttemptErrorCodeV1::ParticipantSuccessorRequired)
            }
            _ => None,
        };
        let payload = wire::encode_payload(
            action,
            request_digest,
            expected_state_root,
            &next.state_root,
            bodies,
        )?;
        Ok(Self {
            operation_id,
            actor,
            action: keelume_model::ValidatedText::new(action.event_name())
                .expect("closed attempt action"),
            subjects: vec![ObjectRef::Attempt {
                attempt_id: attempt_id.clone(),
            }],
            payload,
            attempt_id,
            record_root,
            project_id: next.project_id,
            expected_state_root: expected_state_root.clone(),
            resulting_state_root: next.state_root,
            current_by_work_package: next.current_by_work_package,
            stats: next.stats,
            source,
            live_admission_error,
        })
    }
    /// New live append only. Exact and replay retain the original policy;
    /// negative review and lawful exit retain their checked transitions.
    pub fn require_live_admission(&self) -> Result<(), AttemptErrorV1> {
        match self.live_admission_error {
            Some(code) => Err(AttemptErrorV1::local(
                code,
                Some(AttemptObjectKeyV1::Attempt(Some(self.attempt_id.clone()))),
            )),
            None => Ok(()),
        }
    }
    pub fn operation_id(&self) -> &Sha256Digest {
        &self.operation_id
    }
    pub fn actor(&self) -> &ActorRef {
        &self.actor
    }
    pub fn action(&self) -> &keelume_model::ValidatedText {
        &self.action
    }
    pub fn subjects(&self) -> &[ObjectRef] {
        &self.subjects
    }
    pub fn payload(&self) -> &CanonicalPayload {
        &self.payload
    }

    /// Cut captured by the complete owner opening, not caller-supplied roots.
    pub fn cache_source(&self) -> super::replay::AttemptSourceCut {
        self.source.cut()
    }

    /// Only the exact durable successor of this completed transition may
    /// update the read cache. This never creates a command receipt or a lease.
    pub fn current_update(
        &self,
        event: &StoredEvent,
    ) -> Result<super::replay::AttemptCurrentUpdate, AttemptErrorV1> {
        self.source.validate_cache_successor(event)?;
        let decoded = self.checked_successor(event)?;
        let progress = self.source.progress_after(event, &decoded);
        super::replay::prepared_current_update(
            &self.project_id,
            &self.resulting_state_root,
            &self.current_by_work_package,
            event,
            decoded.record,
            progress.as_ref(),
        )
    }

    fn checked_successor(
        &self,
        event: &StoredEvent,
    ) -> Result<wire::DecodedAttemptEvent, AttemptErrorV1> {
        self.source.validate_successor(event)?;
        if !self.matches_event(event) {
            return Err(reducer::corrupt(&self.attempt_id));
        }
        let decoded = wire::decode_event(event)?;
        if decoded.expected_state_root != self.expected_state_root
            || decoded.resulting_state_root != self.resulting_state_root
            || decoded.record.attempt.project_id != self.project_id
            || decoded.record.record_root != self.record_root
        {
            return Err(reducer::corrupt(&self.attempt_id));
        }
        Ok(decoded)
    }

    /// Finish only a new Store-checked durable successor of the completed
    /// transition. The shell retains its postappend workspace check and must
    /// supply the sealed continuation, not an event found by historical lookup.
    /// Cache completion (including deferred readiness) remains independent.
    pub fn finish_current_successor(
        &self,
        receipt: &EventReceipt,
        event: &StoredEvent,
    ) -> Result<AttemptCommandReceiptV1, AttemptErrorV1> {
        self.checked_successor(event)?;
        if &EventReceipt::from(event) != receipt {
            return Err(reducer::corrupt(&self.attempt_id));
        }
        self.completed_receipt(receipt.clone())
    }

    /// Reuse the completed pure transition only for the exact unchanged source
    /// plus its prepared event. The shell must still perform its postappend
    /// workspace/Store/Planning checks. A miss is NOT a rejection or Missing
    /// operation: retain the original full replay and finish path.
    pub fn finish_if_unchanged(
        &self,
        receipt: &EventReceipt,
        project_id: &keelume_model::ProjectId,
        events: &[StoredEvent],
    ) -> Result<Option<AttemptCommandReceiptV1>, AttemptErrorV1> {
        if project_id != &self.project_id {
            return Ok(None);
        }
        let Some(actual) = self.source.successor(events) else {
            return Ok(None);
        };
        if EventReceipt::from(actual) != *receipt || !self.matches_event(actual) {
            return Ok(None);
        }
        // Preserve the independent wire/model/nested-root boundary for the
        // new event, without folding the already checked prefix again. Any
        // mismatch uses the old path so its replay/finish error stage wins.
        let Ok(decoded) = wire::decode_event(actual) else {
            return Ok(None);
        };
        if decoded.expected_state_root != self.expected_state_root
            || decoded.resulting_state_root != self.resulting_state_root
            || decoded.record.attempt.project_id != self.project_id
            || decoded.record.record_root != self.record_root
        {
            return Ok(None);
        }
        self.completed_receipt(receipt.clone()).map(Some)
    }

    pub fn finish(
        &self,
        receipt: EventReceipt,
        reloaded: AttemptReplayV1<'_>,
    ) -> Result<AttemptCommandReceiptV1, AttemptErrorV1> {
        let actual = reloaded
            .events
            .iter()
            .find(|event| event.operation_id == self.operation_id)
            .ok_or_else(|| reducer::corrupt(&self.attempt_id))?;
        if EventReceipt::from(actual) != receipt
            || !self.matches_event(actual)
            || reloaded.state.project_id != self.project_id
            || reloaded.state.state_root != self.resulting_state_root
            || reloaded
                .state
                .records
                .get(&self.attempt_id)
                .map(|record| &record.record_root)
                != Some(&self.record_root)
        {
            return Err(reducer::corrupt(&self.attempt_id));
        }
        self.completed_receipt(receipt)
    }

    fn completed_receipt(
        &self,
        receipt: EventReceipt,
    ) -> Result<AttemptCommandReceiptV1, AttemptErrorV1> {
        let mut stats = self.stats.clone();
        stats.events_emitted = checked_inc(stats.events_emitted)?;
        stats.finish()?;
        Ok(AttemptCommandReceiptV1 {
            event_receipt: receipt,
            attempt_state_root: self.resulting_state_root.clone(),
            attempt_record_root: self.record_root.clone(),
            stats,
        })
    }
    fn matches_event(&self, _event: &StoredEvent) -> bool {
        // Retired native-actor events never match a new-generation event.
        false
    }
}

pub(super) fn command_attempt_id(command: &AttemptCommandV1) -> &AttemptId {
    match command {
        AttemptCommandV1::Recover { request } => &request.attempt_id,
        AttemptCommandV1::Start { quote, .. } => &quote.attempt_id,
        AttemptCommandV1::Checkpoint { attempt_id, .. }
        | AttemptCommandV1::Submit { attempt_id }
        | AttemptCommandV1::RecordReview { attempt_id, .. }
        | AttemptCommandV1::Resume { attempt_id }
        | AttemptCommandV1::Abort { attempt_id, .. } => attempt_id,
    }
}
fn illegal(attempt_id: &AttemptId) -> AttemptErrorV1 {
    AttemptErrorV1::local(
        AttemptErrorCodeV1::IllegalTransition,
        Some(AttemptObjectKeyV1::Attempt(Some(attempt_id.clone()))),
    )
}
fn operation_conflict(operation_id: &Sha256Digest) -> AttemptErrorV1 {
    AttemptErrorV1::local(
        AttemptErrorCodeV1::OperationConflict,
        Some(AttemptObjectKeyV1::Operation(Some(operation_id.clone()))),
    )
}

#[cfg(test)]
#[test]
fn postappend_source_reuse_binds_full_typed_prefix() {
    // Direct source fingerprint witness only; no completed Attempt is forged.
    let prior = StoredEvent {
        protocol: keelume_model::NG_PROTOCOL.to_owned(),
        generation_id: keelume_model::GenerationId::new(format!("sha256:{}", "1".repeat(64)))
            .unwrap(),
        schema_version: 1,
        sequence: 1,
        previous_digest: None,
        operation_id: Sha256Digest::zero(),
        draft_digest: Sha256Digest::zero(),
        actor: keelume_model::DeclaredRef::new("source/author").unwrap(),
        action: keelume_model::ValidatedText::new("synthetic.source").unwrap(),
        subjects: vec![],
        artifacts: vec![],
        payload: CanonicalPayload::new(b"{}".to_vec()).unwrap(),
        event_digest: Sha256Digest::zero(),
    };
    let second = StoredEvent {
        sequence: 2,
        previous_digest: Some(prior.event_digest.clone()),
        payload: CanonicalPayload::new(b"{\"step\":2}".to_vec()).unwrap(),
        ..prior.clone()
    };
    let actual = StoredEvent {
        sequence: 3,
        previous_digest: Some(second.event_digest.clone()),
        ..prior.clone()
    };
    let prefix = [prior.clone(), second.clone()];
    let source = AttemptEventSource::capture(&prefix, None);
    let events = vec![prior.clone(), second.clone(), actual.clone()];
    assert_eq!(source.successor(&events), Some(&actual));
    // Same reported digest headers never hide changed typed prefix bytes.
    for field in 0..17 {
        let mut changed = events.clone();
        match field {
            0 => changed[0].payload = second.payload.clone(),
            1 => changed[0].actor = keelume_model::DeclaredRef::new("source/other").unwrap(),
            2 => changed[0].protocol = "keelume-ng/2".to_owned(),
            3 => {
                changed[0].generation_id =
                    keelume_model::GenerationId::new(format!("sha256:{}", "2".repeat(64))).unwrap()
            }
            4 => changed[0].subjects.push(ObjectRef::Attempt {
                attempt_id: AttemptId::new("A").unwrap(),
            }),
            5 => changed[0].action = keelume_model::ValidatedText::new("other.source").unwrap(),
            6 => {
                changed[0].operation_id =
                    Sha256Digest::new(format!("sha256:{}", "3".repeat(64))).unwrap()
            }
            7 => {
                changed[0].draft_digest =
                    Sha256Digest::new(format!("sha256:{}", "4".repeat(64))).unwrap()
            }
            8 => changed.swap(0, 1),
            9 => {
                changed.remove(0);
            }
            10 => changed[2].previous_digest = None,
            11 => changed[2].sequence += 1,
            12 => {
                changed[0].event_digest =
                    Sha256Digest::new(format!("sha256:{}", "5".repeat(64))).unwrap()
            }
            13 => changed[0].previous_digest = Some(Sha256Digest::zero()),
            14 => changed[0].schema_version = 2,
            15 => changed[0].sequence += 1,
            _ => changed[0]
                .artifacts
                .push(keelume_model::artifact::ArtifactRef {
                    protocol: keelume_model::NG_PROTOCOL.to_owned(),
                    generation_id: prior.generation_id.clone(),
                    path: "synthetic/value.md".into(),
                    raw_digest: Sha256Digest::zero(),
                    content_digest: Sha256Digest::zero(),
                    semantic_digest: Sha256Digest::zero(),
                }),
        }
        assert!(source.successor(&changed).is_none(), "field {field}");
    }
    let mut extra = events.clone();
    extra.push(actual.clone());
    assert!(source.successor(&extra).is_none());
    let mut wrong_schema = events;
    wrong_schema[2].schema_version = 2;
    assert!(source.successor(&wrong_schema).is_none());
    assert!(
        AttemptEventSource::capture(&[], None)
            .successor(&[prior.clone()])
            .is_some()
    );
    let overflow = StoredEvent {
        sequence: u64::MAX,
        ..prior
    };
    assert!(
        AttemptEventSource::capture(std::slice::from_ref(&overflow), None)
            .successor(&[overflow.clone(), overflow])
            .is_none()
    );
    // The source witness is not owner admission: the retired Attempt decoder
    // rejects the same new envelope rather than minting an old owner receipt.
    let unsupported = StoredEvent {
        action: keelume_model::ValidatedText::new(wire::START_ACTION).unwrap(),
        ..actual
    };
    assert!(wire::decode_event(&unsupported).is_err());
}

impl PreparedAttemptCommandV1 {
    pub fn check_start(&self) -> Result<(), AttemptErrorV1> {
        let AttemptCommandV1::Start { quote, .. } = &self.envelope.command else {
            return Err(illegal(command_attempt_id(&self.envelope.command)));
        };
        let exists = match &self.state {
            AttemptCommandState::Full(state) => state.records.contains_key(&quote.attempt_id),
            AttemptCommandState::StartCurrent { inventory, .. } => {
                inventory.contains_attempt(&quote.attempt_id)
            }
            AttemptCommandState::Current { .. } => return Err(illegal(&quote.attempt_id)),
        };
        if exists {
            return Err(illegal(&quote.attempt_id));
        }
        Ok(())
    }
    /// Local quote/scope gate before PlanTransition compares effective authorization.
    pub(crate) fn check_prepared_start(
        &self,
        prepared: &PreparedStartQuote,
    ) -> Result<(), AttemptErrorV1> {
        self.check_start()?;
        let AttemptCommandV1::Start {
            quote: supplied_quote,
            ..
        } = &self.envelope.command
        else {
            return Err(AttemptErrorV1::upstream("attempt_start_route"));
        };
        // The pending evaluation and opening are distinct observation points.
        // Recheck only the opening's relevant active-scope facts; unrelated
        // Attempt changes must not become an implicit whole-head equality gate.
        let facts = self.state.start_facts()?;
        facts.validate_scope(
            &prepared.workspace_receipt,
            &prepared.quote.allowed_paths,
            facts.stats(),
        )?;
        if supplied_quote.actor != self.envelope.actor
            || !same_quote_authority(&prepared.quote, supplied_quote)?
        {
            return Err(AttemptErrorV1::local(
                AttemptErrorCodeV1::StartQuoteMismatch,
                Some(AttemptObjectKeyV1::StartQuote(Some(
                    supplied_quote.quote_root.clone(),
                ))),
            ));
        }
        Ok(())
    }

    /// Attempt-local completion after the checked PlanTransition composition.
    /// This is not a public route around effective authorization.
    pub(crate) fn prepare_start_event(
        mut self,
        prepared: PreparedStartQuote,
    ) -> Result<PreparedAttemptEventV1, AttemptErrorV1> {
        let AttemptCommandV1::Start {
            quote: supplied_quote,
            capsule_authorization: authorization,
            confirmation,
        } = self.envelope.command
        else {
            return Err(AttemptErrorV1::upstream("attempt_start_route"));
        };
        if roots::capsule_authorization_root(&authorization)? != authorization.authorization_root {
            return Err(AttemptErrorV1::local(
                AttemptErrorCodeV1::CapsuleAuthorizationMismatch,
                Some(AttemptObjectKeyV1::CapsuleAuthorization(Some(
                    authorization.authorization_root.clone(),
                ))),
            ));
        }
        let confirmation = confirmation.ok_or_else(|| {
            AttemptErrorV1::local(
                AttemptErrorCodeV1::HumanConfirmationRequired,
                Some(AttemptObjectKeyV1::Confirmation(None)),
            )
        })?;
        if confirmation.actor != supplied_quote.actor
            || confirmation.start_quote_root != supplied_quote.quote_root
            || confirmation.capsule_authorization_root != authorization.authorization_root
            || roots::confirmation_root(&confirmation)? != confirmation.confirmation_root
        {
            return Err(AttemptErrorV1::local(
                AttemptErrorCodeV1::ConfirmationMismatch,
                Some(AttemptObjectKeyV1::Confirmation(Some(
                    confirmation.confirmation_root.clone(),
                ))),
            ));
        }

        let attempt = Attempt {
            schema_version: ModelSchemaVersion::V1,
            id: supplied_quote.attempt_id.clone(),
            project_id: supplied_quote.project_id.clone(),
            plan: supplied_quote.plan_ref.clone(),
            work_package_spec: supplied_quote.work_package_spec_ref.clone(),
            workspace: prepared.workspace_receipt.binding.clone(),
            base_commit: prepared
                .continuation
                .as_ref()
                .map(|basis| basis.base_commit().clone())
                .unwrap_or_else(|| prepared.workspace_receipt.binding.base_commit.clone()),
            capsule_digest: authorization.capsule_digest.clone(),
            allowed_paths: supplied_quote.allowed_paths.clone(),
            codex_task_source: supplied_quote.codex_task_source.clone(),
            state: AttemptState::InProgress,
            checkpoint: None,
            implementation_commit: None,
        };
        let mut record = AttemptRecordV1 {
            continue_from: supplied_quote.continue_from.clone(),
            participant_basis: match &self.envelope.modern {
                None if prepared.continuation.is_none() => None,
                Some(AttemptModernMetadataV3 {
                    admission:
                        AttemptAdmissionV3::Participation {
                            content_root,
                            previous_basis_root,
                            participants,
                        },
                    ..
                }) if content_root == &supplied_quote.quote_root
                    && previous_basis_root.as_ref()
                        == prepared
                            .continuation
                            .as_ref()
                            .map(|basis| basis.participant_basis().root()) =>
                {
                    Some(
                        crate::identity::ParticipantBasisV3::extend(
                            prepared
                                .continuation
                                .as_ref()
                                .map(|basis| basis.participant_basis()),
                            supplied_quote.quote_root.clone(),
                            &supplied_quote.actor,
                            participants.clone(),
                        )
                        .map_err(AttemptErrorV1::upstream)?,
                    )
                }
                _ => return Err(AttemptErrorV1::upstream("attempt_admission_route")),
            },
            effective_binding: None,
            workset_policy: supplied_quote.workset_policy.clone(),
            attempt,
            implementer: supplied_quote.actor.clone(),
            plan_provenance_root: supplied_quote.plan_provenance_root.clone(),
            work_package_spec_readiness_root: supplied_quote
                .work_package_spec_readiness_root
                .clone(),
            start_quote_root: supplied_quote.quote_root.clone(),
            capsule_authorization_root: authorization.authorization_root.clone(),
            confirmation_root: confirmation.confirmation_root.clone(),
            workspace_receipt: prepared.workspace_receipt,
            workspace_receipt_root: supplied_quote.workspace_receipt_root.clone(),
            baseline_inventory: prepared.baseline_inventory,
            baseline_inventory_root: supplied_quote.baseline_inventory_root.clone(),
            checkpoint_receipts: Vec::new(),
            checkpoint_roots: Vec::new(),
            fixed_diff: None,
            fixed_diff_root: None,
            historical_fixed_diff_roots: Vec::new(),
            review_receipts: Vec::new(),
            review_roots: Vec::new(),
            lifecycle_receipts: Vec::new(),
            lifecycle_roots: Vec::new(),
            record_root: Sha256Digest::zero(),
        };
        record.record_root = roots::record_root(&record)?;
        let stats = self.state.stats_mut();
        let operation_lookups = stats.operation_lookups;
        *stats = prepared.quote.stats.clone();
        stats.operation_lookups = operation_lookups;
        let bodies = wire::EventBodies {
            command_intent_digest: self
                .envelope
                .modern
                .as_ref()
                .map(|m| &m.command_intent_digest),
            record: &record,
            recovery: None,
            start_quote: Some(&supplied_quote),
            capsule_authorization: Some(&authorization),
            confirmation: Some(&confirmation),
            checkpoint: None,
            fixed_diff: None,
            review: None,
            lifecycle: None,
        };
        let next = self
            .state
            .complete(wire::AttemptEventAction::Start, &bodies)?;

        PreparedAttemptEventV1::new(
            self.envelope.operation_id,
            supplied_quote.actor.clone(),
            wire::AttemptEventAction::Start,
            &self.request_digest,
            &self.envelope.expected_state_root,
            next,
            self.source,
            bodies,
        )
    }

    /// Workspace policy and local transition after the complete effective binding.
    pub(crate) fn prepare_workspace_action(
        mut self,
        facts: &super::workspace::AttemptActionFactsV1,
    ) -> Result<PreparedAttemptEventV1, AttemptErrorV1> {
        use super::workspace::*;
        let current = self.current_record()?.clone();
        facts.revalidation.validate(&current)?;
        let attempt_id = &current.attempt.id;
        match &self.envelope.command {
            AttemptCommandV1::Checkpoint { .. } => {
                let workset = facts.workset.workset_with_policy(
                    attempt_id,
                    Some(&current.baseline_inventory),
                    current.workset_policy.as_ref(),
                    &current.effective_workspace_receipt().binding,
                )?;
                authorize_paths(
                    &current,
                    &facts.workset.final_inventory,
                    &paths_for(&workset),
                    &facts.paths,
                    self.state.stats_mut(),
                )?;
                if facts.final_head != facts.workset.final_inventory.accepted_head {
                    return Err(workset_changed(attempt_id));
                }
                self.prepare_checkpoint(workset)
            }
            AttemptCommandV1::Submit { .. } => {
                let workset = facts.workset.workset_with_policy(
                    attempt_id,
                    Some(&current.baseline_inventory),
                    current.workset_policy.as_ref(),
                    &current.effective_workspace_receipt().binding,
                )?;
                require_clean_workset(&workset, attempt_id)?;
                if facts.revalidation.current_commit == current.attempt.base_commit {
                    return Err(empty_fixed_diff());
                }
                let paths = facts
                    .fixed_changed_paths
                    .as_ref()
                    .ok_or_else(empty_fixed_diff)?;
                let fixed = current.submission_proposal(
                    facts.revalidation.current_commit.clone(),
                    paths.clone(),
                    &facts.workset,
                )?;
                let paths = &fixed.changed_paths;
                if paths.is_empty() {
                    return Err(empty_fixed_diff());
                }
                authorize_paths(
                    &current,
                    &facts.workset.final_inventory,
                    paths,
                    &facts.paths,
                    self.state.stats_mut(),
                )?;
                require_fixed_head(
                    &facts.final_head,
                    attempt_id,
                    &facts.revalidation.current_commit,
                )?;
                self.prepare_submit(fixed)
            }
            AttemptCommandV1::RecordReview {
                verdict: ReviewVerdict::Pass,
                ..
            }
            | AttemptCommandV1::Resume { .. } => {
                let fixed = current
                    .attempt
                    .implementation_commit
                    .as_ref()
                    .ok_or_else(|| reducer::corrupt(attempt_id))?;
                if &facts.revalidation.current_commit != fixed {
                    return Err(fixed_commit_changed(attempt_id));
                }
                let workset = facts.workset.workset_with_policy(
                    attempt_id,
                    Some(&current.baseline_inventory),
                    current.workset_policy.as_ref(),
                    &current.effective_workspace_receipt().binding,
                )?;
                require_clean_workset(&workset, attempt_id)?;
                require_fixed_head(&facts.final_head, attempt_id, fixed)?;
                if matches!(self.envelope.command, AttemptCommandV1::Resume { .. }) {
                    self.prepare_lifecycle()
                } else {
                    self.prepare_review()
                }
            }
            _ => Err(illegal(attempt_id)),
        }
    }
    pub fn effective_intent(&self) -> Result<ExecutionCommandIntentV1, AttemptErrorV1> {
        use super::ExecutionCommandIntentV1 as Intent;
        Ok(match &self.envelope.command {
            AttemptCommandV1::Checkpoint { attempt_id, .. } => Intent::Checkpoint {
                attempt_id: attempt_id.clone(),
            },
            AttemptCommandV1::Submit { attempt_id } => Intent::Submit {
                attempt_id: attempt_id.clone(),
            },
            AttemptCommandV1::RecordReview {
                attempt_id,
                verdict: ReviewVerdict::Pass,
                ..
            } => Intent::RecordReview {
                attempt_id: attempt_id.clone(),
                verdict: ReviewVerdict::Pass,
            },
            AttemptCommandV1::Resume { attempt_id } => Intent::Resume {
                attempt_id: attempt_id.clone(),
            },
            _ => return Err(illegal(command_attempt_id(&self.envelope.command))),
        })
    }
    fn prepare_checkpoint(
        mut self,
        workset: AttemptWorksetV1,
    ) -> Result<PreparedAttemptEventV1, AttemptErrorV1> {
        self.state.visit_record()?;
        let current = self.current_record()?;
        let AttemptCommandV1::Checkpoint {
            attempt_id,
            summary,
        } = &self.envelope.command
        else {
            return Err(illegal(&current.attempt.id));
        };
        let sequence = u64::try_from(current.checkpoint_receipts.len() + 1)
            .map_err(|_| AttemptErrorV1::upstream("checkpoint_sequence_overflow"))?;
        let mut checkpoint = AttemptCheckpointReceiptV1 {
            attempt_id: attempt_id.clone(),
            checkpoint: Checkpoint {
                sequence: Revision::new(sequence)
                    .map_err(|_| AttemptErrorV1::upstream("checkpoint_sequence"))?,
                summary: summary.clone(),
                commit: Some(workset.head.clone()),
            },
            workset_root: workset.root,
            root: Sha256Digest::zero(),
        };
        checkpoint.root = roots::checkpoint_receipt_root(&checkpoint)?;
        let record = reducer::checkpoint_record(current, &checkpoint)?;

        let bodies = wire::EventBodies {
            command_intent_digest: self
                .envelope
                .modern
                .as_ref()
                .map(|m| &m.command_intent_digest),
            record: &record,
            recovery: None,
            start_quote: None,
            capsule_authorization: None,
            confirmation: None,
            checkpoint: Some(&checkpoint),
            fixed_diff: None,
            review: None,
            lifecycle: None,
        };
        let next = self
            .state
            .complete(wire::AttemptEventAction::Checkpoint, &bodies)?;
        PreparedAttemptEventV1::new(
            self.envelope.operation_id,
            self.envelope.actor,
            wire::AttemptEventAction::Checkpoint,
            &self.request_digest,
            &self.envelope.expected_state_root,
            next,
            self.source,
            bodies,
        )
    }
    fn prepare_submit(
        mut self,
        mut fixed_diff: FixedDiffV1,
    ) -> Result<PreparedAttemptEventV1, AttemptErrorV1> {
        self.state.visit_record()?;
        let current = self.current_record()?.clone();
        let AttemptCommandV1::Submit { .. } = self.envelope.command else {
            return Err(illegal(&current.attempt.id));
        };
        if let Some(AttemptModernMetadataV3 {
            admission:
                AttemptAdmissionV3::Participation {
                    content_root,
                    previous_basis_root,
                    participants,
                },
            ..
        }) = &self.envelope.modern
        {
            if *content_root != roots::fixed_diff_content_root(&fixed_diff)?
                || previous_basis_root.as_ref()
                    != current.participant_basis.as_ref().map(|basis| basis.root())
            {
                return Err(AttemptErrorV1::upstream(
                    "attempt_participation_content_changed",
                ));
            }
            fixed_diff.participant_basis = Some(
                crate::identity::ParticipantBasisV3::extend(
                    current.participant_basis.as_ref(),
                    roots::fixed_diff_content_root(&fixed_diff)?,
                    &self.envelope.actor,
                    participants.clone(),
                )
                .map_err(AttemptErrorV1::upstream)?,
            );
        }
        fixed_diff.root = roots::fixed_diff_root(&fixed_diff)?;
        let record = reducer::submit_record(current, fixed_diff.clone())?;

        let bodies = wire::EventBodies {
            command_intent_digest: self
                .envelope
                .modern
                .as_ref()
                .map(|m| &m.command_intent_digest),
            record: &record,
            recovery: None,
            start_quote: None,
            capsule_authorization: None,
            confirmation: None,
            checkpoint: None,
            fixed_diff: Some(&fixed_diff),
            review: None,
            lifecycle: None,
        };
        let next = self
            .state
            .complete(wire::AttemptEventAction::Submit, &bodies)?;
        PreparedAttemptEventV1::new(
            self.envelope.operation_id,
            self.envelope.actor,
            wire::AttemptEventAction::Submit,
            &self.request_digest,
            &self.envelope.expected_state_root,
            next,
            self.source,
            bodies,
        )
    }
}

impl AttemptRecordV1 {
    /// Proposed input for participant-source binding, not workspace admission.
    /// Submit reconstructs this exact content after its normal workspace gates.
    pub fn submission_content_root(
        &self,
        implementation_commit: keelume_model::GitCommitId,
        changed_paths: Vec<keelume_model::RepoRelativePath>,
    ) -> Result<Sha256Digest, AttemptErrorV1> {
        if self
            .workset_policy
            .as_ref()
            .is_some_and(|policy| policy.canonical_projection.is_some())
        {
            return Err(super::workspace::workset_changed(&self.attempt.id));
        }
        roots::fixed_diff_content_root(
            &self.submission_content(implementation_commit, changed_paths),
        )
    }

    /// The participant producer and Submit use one projection of the same raw
    /// cumulative diff. This proposal neither admits a mutation nor grants scope.
    pub fn submission_proposal(
        &self,
        implementation_commit: keelume_model::GitCommitId,
        raw_changed_paths: Vec<keelume_model::RepoRelativePath>,
        observations: &super::workspace::AttemptWorksetObservationsV1,
    ) -> Result<FixedDiffV1, AttemptErrorV1> {
        if super::workspace::head_commit(&observations.final_inventory.accepted_head)
            != &implementation_commit
        {
            return Err(super::workspace::fixed_commit_changed(&self.attempt.id));
        }
        let projection = observations.project_delivery_paths(
            &self.attempt.id,
            self.workset_policy.as_ref(),
            &self.effective_workspace_receipt().binding,
            &self.attempt.base_commit,
            &raw_changed_paths,
        )?;
        let changed_paths = projection
            .as_ref()
            .map(|p| p.delivery_paths())
            .unwrap_or(raw_changed_paths);
        let mut proposed = self.submission_content(implementation_commit, changed_paths);
        proposed.canonical_projection = projection;
        Ok(proposed)
    }

    fn submission_content(
        &self,
        implementation_commit: keelume_model::GitCommitId,
        changed_paths: Vec<keelume_model::RepoRelativePath>,
    ) -> FixedDiffV1 {
        FixedDiffV1 {
            canonical_projection: None,
            participant_basis: None,
            attempt_id: self.attempt.id.clone(),
            project_id: self.attempt.project_id.clone(),
            plan_ref: self.attempt.plan.clone(),
            work_package_spec_ref: self.attempt.work_package_spec.clone(),
            work_package_spec_readiness_root: self.work_package_spec_readiness_root.clone(),
            workspace_receipt_root: self.workspace_receipt_root.clone(),
            base_commit: self.attempt.base_commit.clone(),
            implementation_commit,
            changed_paths,
            root: Sha256Digest::zero(),
        }
    }
}
impl FixedDiffV1 {
    pub fn content_root(&self) -> Result<Sha256Digest, AttemptErrorV1> {
        roots::fixed_diff_content_root(self)
    }
}
fn empty_fixed_diff() -> AttemptErrorV1 {
    AttemptErrorV1::local(
        AttemptErrorCodeV1::EmptyFixedDiff,
        Some(AttemptObjectKeyV1::FixedDiff(None)),
    )
}
fn same_quote_authority(
    expected: &AttemptStartQuoteV1,
    supplied: &AttemptStartQuoteV1,
) -> Result<bool, AttemptErrorV1> {
    let expected_value = serde_json::to_value(expected)
        .map_err(|error| AttemptErrorV1::canonicalization(error.to_string()))?;
    let supplied_value = serde_json::to_value(supplied)
        .map_err(|error| AttemptErrorV1::canonicalization(error.to_string()))?;
    Ok(expected_value == supplied_value
        && roots::start_quote_root(supplied)? == supplied.quote_root)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AttemptOperationPresenceV1 {
    Missing,
    Owned,
    Foreign,
}
pub enum AttemptStartOperationProbeV1 {
    Missing,
    Conflict,
    Exact(AttemptCommandReceiptV1),
}

/// Narrow observation used before the original full Attempt load.
pub fn operation_presence(
    events: &[StoredEvent],
    operation_id: &Sha256Digest,
) -> AttemptOperationPresenceV1 {
    match events
        .iter()
        .find(|event| &event.operation_id == operation_id)
    {
        None => AttemptOperationPresenceV1::Missing,
        Some(event) if wire::is_attempt_action(event.action.as_str()) => {
            AttemptOperationPresenceV1::Owned
        }
        Some(_) => AttemptOperationPresenceV1::Foreign,
    }
}
impl AttemptReplayV1<'_> {
    #[allow(clippy::too_many_arguments)]
    pub fn probe_start_intent(
        &self,
        operation_id: &Sha256Digest,
        actor: &ActorRef,
        expected_state_root: &Sha256Digest,
        attempt_id: &AttemptId,
        work_package_id: &keelume_model::WorkPackageId,
        codex_task_source: &Option<keelume_model::SourceRef>,
        confirmation_statement: &keelume_model::ValidatedText,
        continue_from: Option<&AttemptId>,
    ) -> Result<AttemptStartOperationProbeV1, AttemptErrorV1> {
        let Some(event) = self
            .events
            .iter()
            .find(|event| &event.operation_id == operation_id)
        else {
            return Ok(AttemptStartOperationProbeV1::Missing);
        };
        if !wire::is_attempt_action(event.action.as_str()) {
            return Ok(AttemptStartOperationProbeV1::Conflict);
        }
        match_historical_start(
            event,
            &wire::decode_event(event)?,
            self.state.stats.clone(),
            operation_id,
            actor,
            expected_state_root,
            attempt_id,
            work_package_id,
            codex_task_source,
            confirmation_statement,
            continue_from,
        )
    }
}

fn match_historical_envelope(
    _event: &StoredEvent,
    _decoded: &wire::DecodedAttemptEvent,
    _envelope: &AttemptCommandEnvelopeV1,
    _request_digest: &Sha256Digest,
    _stats: AttemptStatsV1,
) -> Result<AttemptCommandReceiptV1, AttemptErrorV1> {
    // Retired event binding is not a DeclaredRef conversion or an Exact path.
    Err(wire::not_yet_migrated())
}

fn match_modern_intent(
    _event: &StoredEvent,
    _decoded: &wire::DecodedAttemptEvent,
    _stats: AttemptStatsV1,
    _operation_id: &Sha256Digest,
    _actor: &ActorRef,
    _expected_state_root: &Sha256Digest,
    _command_intent_digest: &Sha256Digest,
) -> Result<AttemptCommandReceiptV1, AttemptErrorV1> {
    // Retired event binding is not a DeclaredRef conversion or an Exact path.
    Err(wire::not_yet_migrated())
}

#[allow(clippy::too_many_arguments)]
fn match_historical_start(
    _event: &StoredEvent,
    _decoded: &wire::DecodedAttemptEvent,
    _stats: AttemptStatsV1,
    _operation_id: &Sha256Digest,
    _actor: &ActorRef,
    _expected_state_root: &Sha256Digest,
    _attempt_id: &AttemptId,
    _work_package_id: &keelume_model::WorkPackageId,
    _codex_task_source: &Option<keelume_model::SourceRef>,
    _confirmation_statement: &keelume_model::ValidatedText,
    _continue_from: Option<&AttemptId>,
) -> Result<AttemptStartOperationProbeV1, AttemptErrorV1> {
    // Retired event binding is not a DeclaredRef conversion or an Exact path.
    Err(wire::not_yet_migrated())
}

impl super::replay::AttemptHistoricalOperation {
    pub fn match_modern_intent(
        &self,
        operation_id: &Sha256Digest,
        actor: &ActorRef,
        expected_state_root: &Sha256Digest,
        command_intent_digest: &Sha256Digest,
    ) -> Result<AttemptCommandReceiptV1, AttemptErrorV1> {
        match_modern_intent(
            &self.event,
            &self.decoded,
            self.stats.clone(),
            operation_id,
            actor,
            expected_state_root,
            command_intent_digest,
        )
    }

    pub fn match_envelope(
        &self,
        envelope: &AttemptCommandEnvelopeV1,
    ) -> Result<AttemptCommandReceiptV1, AttemptErrorV1> {
        let mut stats = self.stats.clone();
        stats.operation_lookups = checked_inc(stats.operation_lookups)?;
        match_historical_envelope(
            &self.event,
            &self.decoded,
            envelope,
            &roots::request_digest(envelope)?,
            stats,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn probe_start_intent(
        &self,
        operation_id: &Sha256Digest,
        actor: &ActorRef,
        expected_state_root: &Sha256Digest,
        attempt_id: &AttemptId,
        work_package_id: &keelume_model::WorkPackageId,
        codex_task_source: &Option<keelume_model::SourceRef>,
        confirmation_statement: &keelume_model::ValidatedText,
        continue_from: Option<&AttemptId>,
    ) -> Result<AttemptStartOperationProbeV1, AttemptErrorV1> {
        match_historical_start(
            &self.event,
            &self.decoded,
            self.stats.clone(),
            operation_id,
            actor,
            expected_state_root,
            attempt_id,
            work_package_id,
            codex_task_source,
            confirmation_statement,
            continue_from,
        )
    }
}

#[cfg(test)]
mod retired_binding_contract {
    use super::*;

    // A raw routing observation, not a Store-validated or supported owner event.
    fn routing_successor(genesis: &StoredEvent, action: &str) -> StoredEvent {
        StoredEvent {
            sequence: genesis.sequence + 1,
            previous_digest: Some(genesis.event_digest.clone()),
            operation_id: crate::compile::sha256(format!("routing-operation:{action}").as_bytes()),
            event_digest: crate::compile::sha256(format!("routing-event:{action}").as_bytes()),
            action: keelume_model::ValidatedText::new(action).unwrap(),
            subjects: vec![],
            artifacts: vec![],
            payload: CanonicalPayload::new(b"{}".to_vec()).unwrap(),
            ..genesis.clone()
        }
    }

    #[test]
    fn unknown_attempt_namespace_cannot_be_replayed_or_advanced_as_empty() {
        use crate::attempt::replay::{
            AttemptCurrentInventoryRestore, AttemptHistoryRestore, AttemptRawReadRestore,
            AttemptSourceCut,
        };
        let (project, genesis) = crate::project_bootstrap::test_observation::genesis("PJT");
        let original = [genesis.clone()];
        let empty = AttemptReplayV1::replay(project.id.clone(), &original)
            .unwrap()
            .snapshot()
            .unwrap();
        let checkpoint = empty.current_checkpoint().unwrap();
        let source = AttemptSourceCut {
            sequence: genesis.sequence,
            event_digest: Some(genesis.event_digest.clone()),
        };
        let raw = || {
            AttemptRawReadRestore::prepare(&project.id, &source, &checkpoint, [], None)
                .unwrap()
                .finish(None, None)
                .unwrap()
        };
        let root = raw().state_root().clone();
        for action in ["keelume.attempt.unknown", "keelume.attempt.start.v2"] {
            let event = routing_successor(&genesis, action);
            let history = [genesis.clone(), event.clone()];
            let error = AttemptReplayV1::replay(project.id.clone(), &history)
                .err()
                .expect("unknown owner event must not become empty replay");
            assert_eq!(error.code, AttemptErrorCodeV1::CorruptAttemptEvent);
            assert!(error.detail.starts_with("not_yet_migrated:"));
            assert!(
                raw().advance(&event).unwrap().is_none(),
                "empty RawRead requires full fallback for every owner event"
            );
            let error = AttemptHistoryRestore::prepare(&project.id, &source, [])
                .unwrap()
                .finish(None)
                .unwrap()
                .complete_operation(&event, None)
                .err()
                .expect("history must not issue an operation from an unknown owner event");
            assert_eq!(error.code, AttemptErrorCodeV1::CorruptAttemptEvent);
            assert!(error.detail.starts_with("not_yet_migrated:"));
            assert!(
                AttemptCurrentInventoryRestore::prepare(
                    &project.id,
                    &source,
                    &checkpoint,
                    [],
                    None,
                )
                .unwrap()
                .finish(None, vec![])
                .unwrap()
                .advance_unrelated(&event)
                .is_err()
            );
        }
        for action in ["keelume.attempted.start", "keelume.planning.unknown"] {
            let event = routing_successor(&genesis, action);
            let history = [genesis.clone(), event.clone()];
            assert_eq!(
                AttemptReplayV1::replay(project.id.clone(), &history)
                    .unwrap()
                    .state()
                    .records()
                    .count(),
                0
            );
            let advanced = raw().advance(&event).unwrap().unwrap();
            assert_eq!(advanced.state_root(), &root);
            assert_eq!(advanced.source().sequence, event.sequence);
            assert_eq!(
                advanced.source().event_digest.as_ref(),
                Some(&event.event_digest)
            );
        }
    }

    #[test]
    fn attempt_action_and_payload_schema_classification_stays_closed() {
        for action in [
            wire::START_ACTION,
            wire::CHECKPOINT_ACTION,
            wire::SUBMIT_ACTION,
            wire::REVIEW_ACTION,
            wire::RESUME_ACTION,
            wire::ABORT_ACTION,
            wire::RECOVER_ACTION,
        ] {
            assert!(AttemptReplayV1::owns_action(action));
            for version in 0..=4 {
                assert_eq!(
                    AttemptReplayV1::supports_payload_schema(action, version),
                    matches!(version, 1 | 3) || (version == 2 && action == wire::REVIEW_ACTION)
                );
            }
        }
        for action in [
            "keelume.attempt.unknown",
            "keelume.attempt.start.v2",
            "keelume.attempted.start",
            "keelume.planning.unknown",
            "keelume.project.initialized.v1",
        ] {
            assert!(!AttemptReplayV1::owns_action(action));
            for version in 0..=4 {
                assert!(!AttemptReplayV1::supports_payload_schema(action, version));
            }
        }
    }

    #[test]
    fn retired_attempt_binding_refuses_decode_replay_and_historical_matchers() {
        let (project, genesis) = crate::project_bootstrap::test_observation::genesis("PJT");
        let original = [genesis.clone()];
        let empty = AttemptReplayV1::replay(project.id.clone(), &original).unwrap();
        assert_eq!(empty.state().records().count(), 0);
        let mut policy = crate::attempt::pure_contract::pure_start_state(None);
        let current = policy.records.values().next().unwrap().clone();
        let expected_root = policy.state_root.clone();
        let mut lifecycle = AttemptLifecycleReceiptV1 {
            attempt_id: current.attempt.id.clone(),
            actor: current.implementer.clone(),
            action: AttemptLifecycleActionV1::Abort,
            reason: Some(
                keelume_model::ValidatedText::new("Retired wire negative control").unwrap(),
            ),
            root: Sha256Digest::zero(),
        };
        lifecycle.root = roots::lifecycle_receipt_root(&lifecycle).unwrap();
        let record = reducer::lifecycle_record(current, lifecycle.clone()).unwrap();
        reducer::apply_lifecycle(&mut policy, lifecycle.clone(), &record).unwrap();
        let envelope = AttemptCommandEnvelopeV1 {
            modern: None,
            operation_id: roots::lifecycle_receipt_root(&lifecycle).unwrap(),
            actor: lifecycle.actor.clone(),
            expected_state_root: expected_root.clone(),
            command: AttemptCommandV1::Abort {
                attempt_id: record.attempt.id.clone(),
                reason: lifecycle.reason.clone().unwrap(),
            },
        };
        let request_digest = roots::request_digest(&envelope).unwrap();
        // Plain reducer and decoded wire values are not a completed Start,
        // historical operation, acquired source, or PreparedAttempt capability.
        let decoded = wire::DecodedAttemptEvent {
            recovery: None,
            action: wire::AttemptEventAction::Abort,
            request_digest: request_digest.clone(),
            expected_state_root: expected_root.clone(),
            resulting_state_root: policy.state_root.clone(),
            record,
            start_quote: None,
            capsule_authorization: None,
            confirmation: None,
            checkpoint: None,
            fixed_diff: None,
            review: None,
            lifecycle: Some(lifecycle),
        };
        let payload = wire::encode_payload(
            decoded.action,
            &decoded.request_digest,
            &decoded.expected_state_root,
            &decoded.resulting_state_root,
            wire::EventBodies {
                command_intent_digest: None,
                recovery: None,
                record: &decoded.record,
                start_quote: None,
                capsule_authorization: None,
                confirmation: None,
                checkpoint: None,
                fixed_diff: None,
                review: None,
                lifecycle: decoded.lifecycle.as_ref(),
            },
        )
        .unwrap();
        let event = StoredEvent {
            sequence: 2,
            previous_digest: Some(genesis.event_digest.clone()),
            operation_id: envelope.operation_id.clone(),
            actor: keelume_model::DeclaredRef::new("engine-retired-attempt").unwrap(),
            action: keelume_model::ValidatedText::new(wire::ABORT_ACTION).unwrap(),
            subjects: vec![ObjectRef::Attempt {
                attempt_id: decoded.record.attempt.id.clone(),
            }],
            artifacts: vec![],
            payload,
            ..genesis.clone()
        };
        let reject = |error: AttemptErrorV1| {
            assert_eq!(error.code, AttemptErrorCodeV1::CorruptAttemptEvent);
            assert!(error.detail.starts_with("not_yet_migrated:"));
        };
        reject(
            wire::decode_event(&event)
                .err()
                .expect("decoder must refuse"),
        );
        reject(
            wire::envelope_from_event(&event, &decoded)
                .err()
                .expect("old ActorRef cannot be projected from a declared actor"),
        );
        reject(
            match_historical_envelope(
                &event,
                &decoded,
                &envelope,
                &request_digest,
                AttemptStatsV1::default(),
            )
            .err()
            .expect("historical envelope cannot issue Exact"),
        );
        reject(
            match_modern_intent(
                &event,
                &decoded,
                AttemptStatsV1::default(),
                &event.operation_id,
                &envelope.actor,
                &expected_root,
                &request_digest,
            )
            .err()
            .expect("intent cannot issue Exact"),
        );
        reject(
            match_historical_start(
                &event,
                &decoded,
                AttemptStatsV1::default(),
                &event.operation_id,
                &envelope.actor,
                &expected_root,
                &decoded.record.attempt.id,
                &decoded.record.attempt.work_package_spec.work_package_id,
                &None,
                &keelume_model::ValidatedText::new("Retired request").unwrap(),
                None,
            )
            .err()
            .expect("historical start is neither Missing nor Conflict nor Exact"),
        );
        assert_eq!(
            operation_presence(std::slice::from_ref(&event), &event.operation_id),
            AttemptOperationPresenceV1::Owned
        );
        let history = [genesis, event];
        reject(
            AttemptReplayV1::replay(project.id, &history)
                .err()
                .expect("old owner event cannot become empty replay"),
        );
    }
}
