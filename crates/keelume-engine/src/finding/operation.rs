use super::policy::operation_conflict;
use super::*;
use keelume_model::event::StoredEvent;
use keelume_model::{ActorRef, ProjectId, Sha256Digest, ValidatedText};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FindingOperationPresenceV1 {
    Missing,
    Owned,
    Foreign,
}

/// A decoded historical operation for exact request comparison; not current
/// Finding state or an authorization. An exact receipt validates only its
/// retained inclusive history, not the current state or later domain events.
pub struct FindingRecordedOperationV1<'a> {
    project_id: ProjectId,
    prefix: &'a [StoredEvent],
    identity: FindingRecordedIdentityV1<'a>,
}

/// Decoded request identity only. A Store-indexed event is not by itself a
/// verified Finding receipt, an original policy fact set or current authority.
pub struct FindingRecordedIdentityV1<'a> {
    event: &'a StoredEvent,
    decoded: wire::DecodedPayload,
}
impl FindingCompiler {
    pub fn recorded_identity(
        _event: &StoredEvent,
    ) -> Result<FindingRecordedIdentityV1<'_>, FindingErrorV1> {
        Err(super::replay::not_yet_migrated())
    }

    pub fn operation_presence(
        events: &[StoredEvent],
        operation: &Sha256Digest,
    ) -> FindingOperationPresenceV1 {
        match wire::prior_operation(events, operation) {
            None => FindingOperationPresenceV1::Missing,
            Some(event) if wire::is_finding_action(event.action.as_str()) => {
                FindingOperationPresenceV1::Owned
            }
            Some(_) => FindingOperationPresenceV1::Foreign,
        }
    }
    /// Decode before the shell translates its facade intent, preserving the
    /// original malformed-event versus intent error precedence.
    pub fn recorded_operation<'a>(
        project: &ProjectId,
        events: &'a [StoredEvent],
        operation: &Sha256Digest,
    ) -> Result<Option<FindingRecordedOperationV1<'a>>, FindingErrorV1> {
        let Some(position) = events
            .iter()
            .position(|event| &event.operation_id == operation)
        else {
            return Ok(None);
        };
        let event = &events[position];
        Ok(Some(FindingRecordedOperationV1 {
            project_id: project.clone(),
            prefix: &events[..=position],
            identity: Self::recorded_identity(event)?,
        }))
    }
}
impl FindingRecordedOperationV1<'_> {
    pub fn sequence(&self) -> u64 {
        self.identity.event.sequence
    }

    pub fn matches_envelope(
        &self,
        envelope: &FindingCommandEnvelopeV1,
    ) -> Result<bool, FindingErrorV1> {
        self.identity.matches_envelope(envelope)
    }

    pub fn matching_request(
        &self,
        actor: &ActorRef,
        expected_state_root: &Sha256Digest,
        command: &FindingCommandV1,
        confirmation_statement: Option<ValidatedText>,
    ) -> Result<Option<FindingCommandEnvelopeV1>, FindingErrorV1> {
        self.identity
            .matching_request(actor, expected_state_root, command, confirmation_statement)
    }

    pub fn matching_review_request(
        &self,
        actor: &ActorRef,
        expected: &Sha256Digest,
        command: &FindingCommandV1,
        confirmation: Option<ValidatedText>,
        intent: Option<&Sha256Digest>,
    ) -> Result<Option<FindingCommandEnvelopeV1>, FindingErrorV1> {
        self.identity
            .matching_review_request(actor, expected, command, confirmation, intent)
    }

    /// Validate the original inclusive prefix only after identity matching.
    pub fn receipt_with_facts(
        &self,
        envelope: &FindingCommandEnvelopeV1,
        facts: &FindingPolicyFactsV1,
    ) -> Result<Option<FindingCommandReceiptV1>, FindingErrorV1> {
        if !self.matches_envelope(envelope)? {
            return Ok(None);
        }
        FindingCompiler::replay_with_facts(&self.project_id, self.prefix, facts)?.existing(envelope)
    }

    pub fn match_intent(
        &self,
        actor: &ActorRef,
        expected_state_root: &Sha256Digest,
        command: &FindingCommandV1,
        confirmation_statement: Option<ValidatedText>,
    ) -> Result<Option<FindingCommandReceiptV1>, FindingErrorV1> {
        let Some(reconstructed) =
            self.matching_request(actor, expected_state_root, command, confirmation_statement)?
        else {
            return Ok(None);
        };
        // Identity conflicts precede historical validation. No current gates.
        let attempts =
            crate::attempt::replay::AttemptReplayV1::replay(self.project_id.clone(), self.prefix)
                .map_err(|_| FindingErrorV1::upstream())?;
        FindingCompiler::fold_history(self.project_id.clone(), self.prefix, attempts.state())?
            .existing(&reconstructed)
    }
}

impl FindingRecordedIdentityV1<'_> {
    /// Recheck the original v2 decision using sealed original-cut inventories.
    /// Identity alone never issues a receipt, and this path has no append API.
    pub fn receipt_from_historical(
        &self,
        _envelope: &FindingCommandEnvelopeV1,
        _before: &FindingHistoricalBasis,
        _facts: &FindingRecordPolicyFactsV1,
    ) -> Result<FindingCommandReceiptV1, FindingErrorV1> {
        // Retired event binding is not a DeclaredRef conversion or an Exact path.
        Err(super::replay::not_yet_migrated())
    }

    /// Full quoted identity only, not validation of a historical receipt.
    pub fn matches_envelope(
        &self,
        envelope: &FindingCommandEnvelopeV1,
    ) -> Result<bool, FindingErrorV1> {
        let request_digest = roots::request_root(envelope)?;
        Ok(envelope.operation_id == self.event.operation_id
            && self.decoded.request_digest == request_digest
            && self.decoded.request == *envelope)
    }

    /// Match saved intent before owner acquisition; this is not a receipt.
    pub fn matching_request(
        &self,
        actor: &ActorRef,
        expected_state_root: &Sha256Digest,
        command: &FindingCommandV1,
        confirmation_statement: Option<ValidatedText>,
    ) -> Result<Option<FindingCommandEnvelopeV1>, FindingErrorV1> {
        self.matching_review_request(
            actor,
            expected_state_root,
            command,
            confirmation_statement,
            None,
        )
    }

    /// Match the complete original caller seal before native-source acquisition.
    /// Only the saved admitted provenance is restored, never today's source.
    pub fn matching_review_request(
        &self,
        _actor: &ActorRef,
        _expected_state_root: &Sha256Digest,
        _command: &FindingCommandV1,
        _confirmation_statement: Option<ValidatedText>,
        _intent: Option<&Sha256Digest>,
    ) -> Result<Option<FindingCommandEnvelopeV1>, FindingErrorV1> {
        // Retired event binding is not a DeclaredRef conversion or an Exact path.
        Err(super::replay::not_yet_migrated())
    }
}

pub(super) fn receipt(
    event: &StoredEvent,
    decoded: &wire::DecodedPayload,
) -> FindingCommandReceiptV1 {
    FindingCommandReceiptV1 {
        schema_version: 1,
        event_receipt: keelume_model::event::EventReceipt::from(event),
        finding_record_root: decoded.record.record_root().clone(),
        finding_state_root: decoded.resulting_state_root.clone(),
    }
}
