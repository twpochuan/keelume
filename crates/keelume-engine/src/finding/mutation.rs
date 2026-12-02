use super::compiler::*;
use super::policy::*;
use super::*;
use crate::{AttemptStateV1, Engine};
use keelume_model::canonical::CanonicalPayload;
use keelume_model::event::{EventReceipt, StoredEvent};
use keelume_model::{ActorRef, ObjectRef, Sha256Digest, ValidatedText};

/// Complete event content; only App/Store performs the append and reload.
pub struct PreparedFindingMutationV1 {
    envelope: FindingCommandEnvelopeV1,
    record_root: Sha256Digest,
    resulting_state_root: Sha256Digest,
    expected_sequence: u64,
    previous_event_digest: Option<Sha256Digest>,
    payload: CanonicalPayload,
}

impl FindingRecordWriteBasis {
    /// Exact progress demand shared by acquisition and its completeness check.
    /// This selects evidence, not whether a correction is authorized.
    pub fn progress_attempt_id<'a>(
        &'a self,
        command: &'a FindingCommandV1,
    ) -> Option<&'a keelume_model::AttemptId> {
        progress_attempt_id(self.origin_attempt_id(), command)
    }
}
impl FindingHistoricalBasis {
    pub fn progress_attempt_id<'a>(
        &'a self,
        command: &'a FindingCommandV1,
    ) -> Option<&'a keelume_model::AttemptId> {
        progress_attempt_id(
            self.previous
                .as_ref()
                .and_then(|(record, _)| record.origin_attempt_id().as_ref()),
            command,
        )
    }
}
fn progress_attempt_id<'a>(
    origin: Option<&'a keelume_model::AttemptId>,
    command: &'a FindingCommandV1,
) -> Option<&'a keelume_model::AttemptId> {
    match command {
        FindingCommandV1::LinkCorrective {
            target: FindingCorrectiveTargetV1::WorkPackageSpec { .. },
            ..
        } => origin,
        FindingCommandV1::Resolve {
            proof: FindingResolutionProofV1::AcceptedAttempt { attempt_id },
            ..
        } => Some(attempt_id),
        _ => None,
    }
}
impl PreparedFindingMutationV1 {
    /// A new reviewer-origin record needs source admission; other Finding
    /// commands and historical replay retain their existing contracts.
    pub fn require_live_admission(&self) -> Result<(), FindingErrorV1> {
        if matches!(self.envelope.mutation_quote.command(),
            FindingCommandV1::Record { draft, origin_role: FindingOriginRoleV1::Reviewer }
                if draft.review_origin.is_none())
        {
            return Err(FindingErrorV1::local(
                FindingErrorCodeV1::ReviewerSourceRequired,
                Some(FindingObjectKeyV1::Finding {
                    finding_id: Some(self.envelope.mutation_quote.finding_id().clone()),
                }),
            ));
        }
        Ok(())
    }

    /// Verify the actual event and receipt without materializing all historical
    /// Finding bodies. Store owns durability; the prepared payload already
    /// passed the same policy and exact demanded proof checks as Full.
    pub fn complete_current_record(
        self,
        receipt: &EventReceipt,
        event: &StoredEvent,
        before: FindingRecordWriteBasis,
    ) -> Result<(FindingCommandReceiptV1, FindingCurrentUpdate), FindingErrorV1> {
        if EventReceipt::from(event) != *receipt
            || event.sequence != self.expected_sequence
            || event.previous_digest != self.previous_event_digest
            || event.payload != self.payload
            || before.state_root() != self.envelope.mutation_quote.expected_finding_state_root()
        {
            return Err(FindingErrorV1::upstream());
        }
        let decoded = wire::decode_payload(event.payload.as_bytes())?;
        super::replay::validate_event_binding(
            event,
            &decoded,
            before.previous().map(FindingRecordV1::record_root),
        )?;
        validate_confirmation(&decoded.request)?;
        validate_replayed_result(
            before.previous(),
            self.envelope.mutation_quote.command(),
            self.envelope.mutation_quote.resolution_readiness.as_ref(),
            self.envelope.mutation_quote.actor(),
            &decoded.record,
        )?;
        if decoded.request != self.envelope
            || decoded.record.record_root() != &self.record_root
            || decoded.resulting_state_root != self.resulting_state_root
        {
            return Err(FindingErrorV1::upstream());
        }
        let update = before.complete_record(event, &decoded.record, &self.resulting_state_root)?;
        Ok((
            FindingCommandReceiptV1 {
                schema_version: 1,
                event_receipt: receipt.clone(),
                finding_record_root: self.record_root,
                finding_state_root: self.resulting_state_root,
            },
            update,
        ))
    }
    pub fn operation_id(&self) -> &Sha256Digest {
        &self.envelope.operation_id
    }
    pub fn actor(&self) -> &ActorRef {
        self.envelope.mutation_quote.actor()
    }
    pub fn action(&self) -> ValidatedText {
        ValidatedText::new(command_action(self.envelope.mutation_quote.command()))
            .expect("closed action is valid text")
    }
    pub fn subjects(&self) -> Vec<ObjectRef> {
        vec![ObjectRef::Finding {
            finding_id: self.envelope.mutation_quote.finding_id().clone(),
        }]
    }
    pub fn payload(&self) -> &CanonicalPayload {
        &self.payload
    }
    /// Extend the complete checked predecessor with the actual durable event.
    /// The prepared policy decision is reusable only for this exact payload and
    /// source. Store still owns physical integrity, durability and freshness.
    pub fn complete_append(
        self,
        receipt: &EventReceipt,
        event: &StoredEvent,
        mut previous: FindingReplayV1,
    ) -> Result<(FindingCommandReceiptV1, FindingReplayV1), FindingErrorV1> {
        if EventReceipt::from(event) != *receipt
            || event.sequence != self.expected_sequence
            || event.previous_digest != self.previous_event_digest
            || event.payload != self.payload
            || previous.events.last().map_or(0, |event| event.sequence)
                != self.expected_sequence - 1
            || previous
                .events
                .last()
                .map(|event| event.event_digest.clone())
                != self.previous_event_digest
            || previous.state.state_root
                != *self.envelope.mutation_quote.expected_finding_state_root()
        {
            return Err(FindingErrorV1::upstream());
        }
        previous.append_prepared_event(event)?;
        let receipt = self.complete(receipt, &previous)?;
        Ok((receipt, previous))
    }
    /// Check the actual receipt against complete post-append owner replay.
    /// Store remains responsible for physical bytes, chain integrity and durability.
    pub fn complete(
        self,
        receipt: &EventReceipt,
        reloaded: &FindingReplayV1,
    ) -> Result<FindingCommandReceiptV1, FindingErrorV1> {
        if receipt.operation_id != self.envelope.operation_id
            || receipt.sequence != self.expected_sequence
            || reloaded.state.state_root != self.resulting_state_root
        {
            return Err(FindingErrorV1::upstream());
        }
        let exact = reloaded
            .existing(&self.envelope)?
            .ok_or_else(FindingErrorV1::upstream)?;
        if exact.event_receipt() != receipt
            || exact.finding_record_root() != &self.record_root
            || exact.finding_state_root() != &self.resulting_state_root
        {
            return Err(FindingErrorV1::upstream());
        }
        Ok(exact)
    }
}
impl FindingCompiler {
    pub fn quote_current_record(
        before: &FindingRecordWriteBasis,
        facts: &FindingRecordPolicyFactsV1,
        actor: ActorRef,
        expected: &Sha256Digest,
        command: FindingCommandV1,
    ) -> Result<FindingMutationQuoteV1, FindingErrorV1> {
        let engine = &facts.engine;
        if before.state_root() != expected {
            return Err(local(
                FindingErrorCodeV1::StaleStateRoot,
                FindingObjectKeyV1::State {
                    state_root: Some(expected.clone()),
                },
            ));
        }
        if let FindingCommandV1::Record { draft, .. } = &command {
            before.require_absent(&draft.finding_id)?;
        }
        if before.project_id() != &facts.head.project_id
            || before.source().sequence != facts.head.source.sequence
            || before.source().event_digest != facts.head.source.event_digest
        {
            return Err(FindingErrorV1::upstream());
        }
        let view = FindingPolicyViewV1::for_record(facts)?;
        let (record, baseline) = match &command {
            FindingCommandV1::Record { draft, origin_role } => {
                if before.previous().is_some() {
                    return Err(FindingErrorV1::upstream());
                }
                classification_acceptance(engine, draft)?;
                let origin = draft
                    .origin_attempt_id
                    .as_ref()
                    .and_then(|id| view.attempt_event(id));
                let state = classification_origin_from_event(&actor, draft, *origin_role, origin)?;
                (
                    classified_record_from_origin_state(&actor, draft, *origin_role, state)?,
                    origin.map(|event| event.baseline.clone()),
                )
            }
            _ => {
                let previous = before
                    .previous()
                    .filter(|previous| previous.finding_id() == command_finding_id(&command))
                    .ok_or_else(|| {
                        local(
                            FindingErrorCodeV1::UnknownFinding,
                            FindingObjectKeyV1::Finding {
                                finding_id: Some(command_finding_id(&command).clone()),
                            },
                        )
                    })?;
                (previous.clone(), before.baseline().cloned())
            }
        };
        // Acquisition completeness, not a second policy: the shared policy
        // below decides whether these observed facts authorize the command.
        let progress_id = before.progress_attempt_id(&command);
        if progress_id.is_some_and(|id| !facts.progress_attempts.contains(id)) {
            return Err(FindingErrorV1::upstream());
        }
        let resolution = match &command {
            FindingCommandV1::Resolve {
                proof: FindingResolutionProofV1::AcceptedAttempt { attempt_id },
                ..
            } => facts.accepted.get(attempt_id),
            _ => None,
        };
        quote_for_record_view(
            engine,
            &view,
            before.project_id(),
            before.state_root(),
            before.previous(),
            baseline,
            actor,
            command,
            record,
            resolution,
        )
    }

    pub fn prepare_current_record(
        before: &FindingRecordWriteBasis,
        facts: &FindingRecordPolicyFactsV1,
        envelope: FindingCommandEnvelopeV1,
    ) -> Result<PreparedFindingMutationV1, FindingErrorV1> {
        let quote = &envelope.mutation_quote;
        let fresh = Self::quote_current_record(
            before,
            facts,
            quote.actor().clone(),
            quote.expected_finding_state_root(),
            quote.command().clone(),
        )?;
        if fresh.quote_root() != quote.quote_root() {
            return Err(local(
                FindingErrorCodeV1::StaleStateRoot,
                FindingObjectKeyV1::State {
                    state_root: Some(before.state_root().clone()),
                },
            ));
        }
        validate_confirmation(&envelope)?;
        let record = FindingPolicyViewV1::for_record(facts)?.validate_record_quote(
            before.project_id(),
            before.state_root(),
            before.previous(),
            before.baseline(),
            &fresh,
            &facts.engine.current.active_root,
        )?;
        let record =
            apply_record_command(record, fresh.command(), fresh.resolution_readiness.as_ref())?;
        let resulting_state_root = before.root_with_record(&record)?;
        let payload = wire::encode_payload(
            &envelope,
            &roots::request_root(&envelope)?,
            before.previous().map(FindingRecordV1::record_root),
            &record,
            &resulting_state_root,
        )?;
        Ok(PreparedFindingMutationV1 {
            envelope,
            record_root: record.record_root().clone(),
            resulting_state_root,
            expected_sequence: before
                .source()
                .sequence
                .checked_add(1)
                .ok_or_else(FindingErrorV1::upstream)?,
            previous_event_digest: before.source().event_digest.clone(),
            payload,
        })
    }
    pub fn decode_command_envelope_v1(
        bytes: &[u8],
    ) -> Result<FindingCommandEnvelopeV1, FindingErrorV1> {
        wire::decode_envelope(bytes)
    }
    pub fn encode_command_envelope_v1(
        envelope: &FindingCommandEnvelopeV1,
    ) -> Result<Vec<u8>, FindingErrorV1> {
        wire::encode_envelope(envelope)
    }
    pub fn confirm(
        actor: ActorRef,
        quote: &FindingMutationQuoteV1,
        statement: ValidatedText,
    ) -> Result<FindingHumanConfirmationV1, FindingErrorV1> {
        let mut confirmation = FindingHumanConfirmationV1 {
            schema_version: 1,
            actor,
            mutation_quote_root: quote.quote_root().clone(),
            statement,
            confirmation_root: Sha256Digest::zero(),
        };
        confirmation.confirmation_root = roots::confirmation_root(&confirmation)?;
        Ok(confirmation)
    }
    pub fn quote_mutation(
        engine: &Engine,
        replay: &FindingReplayV1,
        facts: &FindingPolicyFactsV1,
        actor: ActorRef,
        expected: &Sha256Digest,
        command: FindingCommandV1,
        observed: FindingQuoteObservationsV1<'_>,
    ) -> Result<FindingMutationQuoteV1, FindingErrorV1> {
        replay.validate_expected_root(expected)?;
        validate_work_package_project(engine, observed.work_package_specs)?;
        validate_attempt_project(engine, observed.attempts)?;
        if replay.state.project_id != *observed.attempts.project_id() {
            return Err(FindingErrorV1::upstream());
        }
        facts.validate_event_source(replay.state.project_id(), &replay.events)?;
        facts.validate_head_engine(engine)?;
        if Some(observed.work_package_specs.state_root())
            != facts
                .work_package_spec_state_roots
                .last()
                .map(|(_, root)| root)
            || observed.attempts.state_root() != &facts.attempt_head_root
        {
            return Err(FindingErrorV1::upstream());
        }
        for attempts in [observed.classification_attempts, observed.basis_attempts]
            .into_iter()
            .flatten()
        {
            validate_attempt_project(engine, attempts)?;
            if attempts.state_root() != &facts.attempt_head_root {
                return Err(FindingErrorV1::upstream());
            }
        }
        if let Some(work_packages) = observed.correction_work_package_specs {
            validate_work_package_project(engine, work_packages)?;
            if work_packages.state_root() != observed.work_package_specs.state_root() {
                return Err(FindingErrorV1::upstream());
            }
        }
        if observed
            .resolution_readiness
            .is_some_and(|readiness| readiness.project_id() != observed.attempts.project_id())
            || observed
                .correction_readiness
                .is_some_and(|readiness| readiness.project_id() != observed.attempts.project_id())
        {
            return Err(FindingErrorV1::upstream());
        }
        quote_for_facts(
            engine,
            facts,
            observed,
            &replay.state,
            &replay.baselines,
            actor,
            command,
        )
    }
    pub fn validate_fresh_quote(
        envelope: &FindingCommandEnvelopeV1,
        fresh: &FindingMutationQuoteV1,
        state: &FindingStateV1,
    ) -> Result<(), FindingErrorV1> {
        if fresh.quote_root() != envelope.mutation_quote.quote_root() {
            return Err(local(
                FindingErrorCodeV1::StaleStateRoot,
                FindingObjectKeyV1::State {
                    state_root: Some(state.state_root.clone()),
                },
            ));
        }
        validate_confirmation(envelope)
    }
    pub fn prepare_event(
        engine: &Engine,
        replay: &FindingReplayV1,
        facts: &FindingPolicyFactsV1,
        envelope: FindingCommandEnvelopeV1,
        observed: FindingQuoteObservationsV1<'_>,
        apply_attempts: Option<&AttemptStateV1>,
    ) -> Result<PreparedFindingMutationV1, FindingErrorV1> {
        if replay.existing(&envelope)?.is_some() {
            return Err(operation_conflict(&envelope.operation_id));
        }
        if envelope.mutation_quote.schema_version() != 2 {
            return Err(FindingErrorV1::canonicalization());
        }
        let request_digest = roots::request_root(&envelope)?;
        let fresh = Self::quote_mutation(
            engine,
            replay,
            facts,
            envelope.mutation_quote.actor().clone(),
            envelope.mutation_quote.expected_finding_state_root(),
            envelope.mutation_quote.command().clone(),
            observed,
        )?;
        Self::validate_fresh_quote(&envelope, &fresh, &replay.state)?;
        if let Some(attempts) = apply_attempts {
            validate_attempt_project(engine, attempts)?;
            if attempts.state_root() != &facts.attempt_head_root {
                return Err(FindingErrorV1::upstream());
            }
        }
        let mut cursor = FindingPolicyCursorV1::new(facts)?;
        cursor.advance_to_head()?;
        let validated_record = cursor.view().validate_v2_quote(
            &replay.state,
            replay
                .baselines
                .get(fresh.finding_id())
                .and_then(Option::as_ref),
            &fresh,
            &engine.current.active_root,
        )?;
        let mut next = replay.state.clone();
        let previous_record_root = next
            .records
            .get(envelope.mutation_quote.finding_id())
            .map(|record| record.record_root().clone());
        let record = apply_command_facts(
            engine,
            apply_attempts,
            &mut next,
            envelope.mutation_quote.actor(),
            envelope.mutation_quote.command(),
            fresh.resolution_readiness().as_ref(),
        )?;
        if matches!(fresh.command(), FindingCommandV1::Record { .. }) && record != validated_record
        {
            return Err(FindingErrorV1::upstream());
        }
        next.state_root = roots::state_root(&next.project_id, next.records.values())?;
        let payload = wire::encode_payload(
            &envelope,
            &request_digest,
            previous_record_root.as_ref(),
            &record,
            &next.state_root,
        )?;
        let expected_sequence = replay
            .events
            .last()
            .map_or(0, |event| event.sequence)
            .checked_add(1)
            .ok_or_else(FindingErrorV1::upstream)?;
        Ok(PreparedFindingMutationV1 {
            envelope,
            record_root: record.record_root().clone(),
            resulting_state_root: next.state_root,
            expected_sequence,
            previous_event_digest: replay.events.last().map(|event| event.event_digest.clone()),
            payload,
        })
    }
    /// Validate before the first optional classification read. No quote is issued.
    pub fn validate_quote_source(
        engine: &Engine,
        replay: &FindingReplayV1,
        command: &FindingCommandV1,
    ) -> Result<(), FindingErrorV1> {
        replay.quote_record(command)?;
        if let FindingCommandV1::Record { draft, .. } = command {
            Self::validate_record_source(engine, draft)?;
        }
        Ok(())
    }
    pub fn validate_record_source(
        engine: &Engine,
        draft: &FindingRecordDraftV1,
    ) -> Result<(), FindingErrorV1> {
        classification_acceptance(engine, draft).map(|_| ())
    }
    pub fn classify_record(
        engine: &Engine,
        actor: &ActorRef,
        draft: &FindingRecordDraftV1,
        role: FindingOriginRoleV1,
        attempts: Option<&AttemptStateV1>,
    ) -> Result<FindingRecordV1, FindingErrorV1> {
        classify_record_facts(engine, attempts, actor, draft, role)
    }
}
impl FindingReplayV1 {
    pub fn validate_expected_root(&self, expected: &Sha256Digest) -> Result<(), FindingErrorV1> {
        if &self.state.state_root != expected {
            return Err(local(
                FindingErrorCodeV1::StaleStateRoot,
                FindingObjectKeyV1::State {
                    state_root: Some(expected.clone()),
                },
            ));
        }
        Ok(())
    }
    /// Read selection only; complete quote preparation repeats duplicate/identity checks.
    pub fn quote_record(
        &self,
        command: &FindingCommandV1,
    ) -> Result<Option<&FindingRecordV1>, FindingErrorV1> {
        let id = command_finding_id(command);
        let existing = self.state.records.get(id);
        match command {
            FindingCommandV1::Record { .. } if existing.is_some() => Err(local(
                FindingErrorCodeV1::DuplicateFinding,
                FindingObjectKeyV1::Finding {
                    finding_id: Some(id.clone()),
                },
            )),
            FindingCommandV1::Record { .. } => Ok(None),
            _ => existing.map(Some).ok_or_else(|| {
                local(
                    FindingErrorCodeV1::UnknownFinding,
                    FindingObjectKeyV1::Finding {
                        finding_id: Some(id.clone()),
                    },
                )
            }),
        }
    }
    pub fn existing(
        &self,
        envelope: &FindingCommandEnvelopeV1,
    ) -> Result<Option<FindingCommandReceiptV1>, FindingErrorV1> {
        let request_digest = roots::request_root(envelope)?;
        let Some(previous) = wire::prior_operation(&self.events, &envelope.operation_id) else {
            return Ok(None);
        };
        if !wire::is_finding_action(previous.action.as_str()) {
            return Err(operation_conflict(&envelope.operation_id));
        }
        let decoded = wire::decode_payload(previous.payload.as_bytes())?;
        if decoded.request_digest != request_digest || decoded.request != *envelope {
            return Err(operation_conflict(&envelope.operation_id));
        }
        Ok(Some(super::operation::receipt(previous, &decoded)))
    }
    pub fn quote_baseline(
        &self,
        command: &FindingCommandV1,
        attempts: &AttemptStateV1,
    ) -> Result<Option<FindingAttemptBaselineV1>, FindingErrorV1> {
        if attempts.project_id() != &self.state.project_id {
            return Err(FindingErrorV1::upstream());
        }
        match command {
            FindingCommandV1::Record { draft, .. } => draft
                .origin_attempt_id
                .as_ref()
                .map(|id| {
                    attempts
                        .record(id)
                        .ok_or_else(|| {
                            local(
                                FindingErrorCodeV1::AttemptMismatch,
                                FindingObjectKeyV1::Attempt {
                                    attempt_id: Some(id.clone()),
                                },
                            )
                        })
                        .and_then(baseline_from_record)
                })
                .transpose(),
            _ => self
                .baselines
                .get(command_finding_id(command))
                .cloned()
                .ok_or_else(FindingErrorV1::canonicalization),
        }
    }
}
