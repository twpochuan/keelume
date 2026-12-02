//! Current-only checkpoint and bounded delta-journal encoding.
//!
//! Parsed cache data is a candidate, not an authority proof. Store acquisition
//! must bind it to canonical source facts; Engine owners validate the opaque
//! current projection and delta before Application can use them.

use keelume_model::{
    GenerationId, NG_PROTOCOL, Sha256Digest, canonical::CanonicalPayload, event::StoredEvent,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    digest::sha256,
    error::{StoreError, StoreErrorCode},
    event_codec::{canonical_value, decode_stored_event, draft_preimage, stored_preimage},
};

pub const CHECKPOINT_EVENT_LIMIT: u64 = 1_024;
pub const CHECKPOINT_BYTE_LIMIT: u64 = 4_194_304;

/// Canonical chain coordinates, not a raw-prefix SHA256 or cache generation ID.
/// Equality remains stable when the same source is checkpointed again.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ChainHead {
    generation_id: GenerationId,
    sequence: u64,
    event_digest: Option<Sha256Digest>,
    byte_boundary: u64,
}

impl ChainHead {
    /// Coordinates alone grant no validity, receipt or write authority.
    pub fn new(
        generation_id: GenerationId,
        sequence: u64,
        event_digest: Option<Sha256Digest>,
        byte_boundary: u64,
    ) -> Result<Self, StoreError> {
        if (sequence == 0) != event_digest.is_none() || (sequence == 0) != (byte_boundary == 0) {
            return Err(unavailable("inconsistent chain coordinates"));
        }
        Ok(Self {
            generation_id,
            sequence,
            event_digest,
            byte_boundary,
        })
    }
    pub fn generation_id(&self) -> &GenerationId {
        &self.generation_id
    }
    pub fn sequence(&self) -> u64 {
        self.sequence
    }
    pub fn event_digest(&self) -> Option<&Sha256Digest> {
        self.event_digest.as_ref()
    }
    pub fn byte_boundary(&self) -> u64 {
        self.byte_boundary
    }

    fn wire(&self) -> WireHead {
        WireHead {
            protocol: NG_PROTOCOL.to_owned(),
            generation_id: self.generation_id.as_str().to_owned(),
            sequence: self.sequence,
            event_digest: self.event_digest.as_ref().map(|id| id.as_str().to_owned()),
            byte_boundary: self.byte_boundary,
        }
    }

    fn after(&self, event: &StoredEvent) -> Result<Self, StoreError> {
        if event.schema_version != 1
            || event.protocol != NG_PROTOCOL
            || event.generation_id != self.generation_id
            || self.sequence.checked_add(1) != Some(event.sequence)
            || event.previous_digest != self.event_digest
            || sha256(&stored_preimage(event)?) != event.event_digest
            || sha256(&draft_preimage(
                &event.protocol,
                &event.generation_id,
                &event.actor,
                &event.action,
                &event.subjects,
                &event.artifacts,
                &event.payload,
            )?) != event.draft_digest
        {
            return Err(unavailable(
                "journal event does not extend the canonical chain",
            ));
        }
        let length = canonical_value(event)?.len() as u64;
        let boundary = self
            .byte_boundary
            .checked_add(length)
            .and_then(|value| value.checked_add(1))
            .ok_or_else(|| unavailable("canonical byte boundary overflow"))?;
        Self::new(
            self.generation_id.clone(),
            event.sequence,
            Some(event.event_digest.clone()),
            boundary,
        )
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct WireHead {
    protocol: String,
    generation_id: String,
    sequence: u64,
    event_digest: Option<String>,
    byte_boundary: u64,
}

impl WireHead {
    fn checked_shape(&self) -> Result<ChainHead, StoreError> {
        if self.protocol != NG_PROTOCOL {
            return Err(unavailable("unsupported checkpoint protocol"));
        }
        let generation_id = GenerationId::new(self.generation_id.clone())
            .map_err(|error| unavailable(error.to_string()))?;
        let digest = self
            .event_digest
            .as_ref()
            .map(|id| Sha256Digest::new(id.clone()).map_err(|error| unavailable(error.to_string())))
            .transpose()?;
        ChainHead::new(generation_id, self.sequence, digest, self.byte_boundary)
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct CheckpointBody {
    version: u64,
    producer: String,
    source_inputs_digest: String,
    head: WireHead,
    current: Value,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct CheckpointEnvelope {
    checkpoint: CheckpointBody,
    digest: String,
}

/// No events, receipt history, revision bodies or historical root-row map are
/// added by this format. The caller owns the current projection's schema.
#[derive(Debug)]
pub struct CurrentCheckpointCandidate {
    source_inputs_digest: Sha256Digest,
    head: ChainHead,
    current: CanonicalPayload,
}

impl CurrentCheckpointCandidate {
    pub fn encode(
        producer: &Sha256Digest,
        source_inputs_digest: &Sha256Digest,
        head: &ChainHead,
        current: &CanonicalPayload,
    ) -> Result<Vec<u8>, StoreError> {
        let checkpoint = CheckpointBody {
            version: 1,
            producer: producer.as_str().to_owned(),
            source_inputs_digest: source_inputs_digest.as_str().to_owned(),
            head: head.wire(),
            current: current.value(),
        };
        canonical_value(&CheckpointEnvelope {
            digest: sha256(&canonical_value(&checkpoint)?).as_str().to_owned(),
            checkpoint,
        })
    }

    pub fn decode(
        bytes: &[u8],
        generation_id: &GenerationId,
        producer: &Sha256Digest,
        source_inputs_digest: &Sha256Digest,
    ) -> Result<Self, StoreError> {
        let envelope: CheckpointEnvelope =
            serde_json::from_slice(bytes).map_err(|error| unavailable(error.to_string()))?;
        if canonical_value(&envelope)? != bytes
            || envelope.checkpoint.version != 1
            || envelope.checkpoint.head.generation_id != generation_id.as_str()
            || envelope.checkpoint.producer != producer.as_str()
            || envelope.checkpoint.source_inputs_digest != source_inputs_digest.as_str()
            || sha256(&canonical_value(&envelope.checkpoint)?).as_str() != envelope.digest
        {
            return Err(unavailable(
                "checkpoint version, producer, source inputs or checksum mismatch",
            ));
        }
        Ok(Self {
            source_inputs_digest: source_inputs_digest.clone(),
            head: envelope.checkpoint.head.checked_shape()?,
            current: payload(&envelope.checkpoint.current)?,
        })
    }
    pub fn head(&self) -> &ChainHead {
        &self.head
    }
    pub fn current(&self) -> &CanonicalPayload {
        &self.current
    }
    /// Metadata fingerprint, never the raw canonical ledger-prefix digest.
    pub fn source_inputs_digest(&self) -> &Sha256Digest {
        &self.source_inputs_digest
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct DeltaBody {
    version: u64,
    producer: String,
    previous_entry_digest: Option<String>,
    from: WireHead,
    to: WireHead,
    event: Value,
    delta: Value,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct DeltaEnvelope {
    entry: DeltaBody,
    digest: String,
}

/// One encoded entry for one canonical event, including *all* owner deltas.
/// A due checkpoint must be published instead of retaining an over-limit log.
#[derive(Debug)]
pub struct EncodedJournalAppend {
    bytes: Vec<u8>,
    next: JournalPosition,
}
impl EncodedJournalAppend {
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    pub fn next(&self) -> &JournalPosition {
        &self.next
    }
    pub fn checkpoint_due(&self) -> bool {
        self.next.checkpoint_due()
    }
}

/// Local journal progress. It proves shape/chain continuity, not source truth.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct JournalPosition {
    head: ChainHead,
    events: u64,
    encoded_bytes: u64,
    entry_digest: Option<Sha256Digest>,
}

impl JournalPosition {
    pub fn at_checkpoint(head: ChainHead) -> Self {
        Self {
            head,
            events: 0,
            encoded_bytes: 0,
            entry_digest: None,
        }
    }
    pub fn head(&self) -> &ChainHead {
        &self.head
    }
    pub fn events(&self) -> u64 {
        self.events
    }
    pub fn encoded_bytes(&self) -> u64 {
        self.encoded_bytes
    }
    pub fn checkpoint_due(&self) -> bool {
        self.events >= CHECKPOINT_EVENT_LIMIT || self.encoded_bytes >= CHECKPOINT_BYTE_LIMIT
    }

    pub fn encode_next(
        &self,
        producer: &Sha256Digest,
        event: &StoredEvent,
        delta: &CanonicalPayload,
    ) -> Result<EncodedJournalAppend, StoreError> {
        if self.checkpoint_due() {
            return Err(unavailable(
                "checkpoint required before another journal event",
            ));
        }
        let head = self.head.after(event)?;
        let entry = DeltaBody {
            version: 1,
            producer: producer.as_str().to_owned(),
            previous_entry_digest: self.entry_digest.as_ref().map(|id| id.as_str().to_owned()),
            from: self.head.wire(),
            to: head.wire(),
            event: serde_json::to_value(event).map_err(|error| unavailable(error.to_string()))?,
            delta: delta.value(),
        };
        let digest = sha256(&canonical_value(&entry)?);
        let mut bytes = canonical_value(&DeltaEnvelope {
            entry,
            digest: digest.as_str().to_owned(),
        })?;
        bytes.push(b'\n');
        let next = Self {
            head,
            events: self
                .events
                .checked_add(1)
                .ok_or_else(|| unavailable("journal event count overflow"))?,
            encoded_bytes: self
                .encoded_bytes
                .checked_add(bytes.len() as u64)
                .ok_or_else(|| unavailable("journal byte count overflow"))?,
            entry_digest: Some(digest),
        };
        Ok(EncodedJournalAppend { bytes, next })
    }
}

#[derive(Debug)]
pub struct JournalDeltaCandidate {
    event: StoredEvent,
    delta: CanonicalPayload,
}
impl JournalDeltaCandidate {
    pub fn event(&self) -> &StoredEvent {
        &self.event
    }
    pub fn delta(&self) -> &CanonicalPayload {
        &self.delta
    }
}

/// Validates one bounded journal relative to its checkpoint. Real acquisition
/// still must compare each event's exact canonical range and source generation.
pub fn decode_journal(
    bytes: &[u8],
    producer: &Sha256Digest,
    checkpoint_head: ChainHead,
) -> Result<(JournalPosition, Vec<JournalDeltaCandidate>), StoreError> {
    if bytes.len() as u64 >= CHECKPOINT_BYTE_LIMIT {
        return Err(unavailable(
            "published journal exceeds its checkpoint byte limit",
        ));
    }
    let mut position = JournalPosition::at_checkpoint(checkpoint_head);
    let mut deltas = Vec::new();
    for line in bytes.split_inclusive(|byte| *byte == b'\n') {
        let body = line
            .strip_suffix(b"\n")
            .ok_or_else(|| unavailable("partial journal entry"))?;
        let envelope: DeltaEnvelope =
            serde_json::from_slice(body).map_err(|error| unavailable(error.to_string()))?;
        let event =
            decode_stored_event(&canonical_value(&envelope.entry.event)?).map_err(|error| {
                unavailable(format!("journal event is malformed: {}", error.detail))
            })?;
        let delta = payload(&envelope.entry.delta)?;
        // Re-encode from checked predecessor state. This simultaneously checks
        // canonical spelling, producer/version, both chains and byte accounting.
        let expected = position.encode_next(producer, &event, &delta)?;
        if expected.bytes() != line || expected.checkpoint_due() {
            return Err(unavailable(
                "journal entry differs from its expected generation",
            ));
        }
        position = expected.next;
        deltas.push(JournalDeltaCandidate { event, delta });
    }
    Ok((position, deltas))
}

/// The single publication point for checkpoint, bounded journal and history.
/// Latest inputs bind the live source; checkpoint inputs bind its older base.
/// Neither digest is the raw ledger-prefix SHA256.
#[derive(Clone, Debug)]
pub(crate) struct GenerationManifest {
    pub producer: Sha256Digest,
    pub source_inputs_digest: Sha256Digest,
    pub checkpoint_inputs_digest: Sha256Digest,
    pub checkpoint_digest: Sha256Digest,
    pub checkpoint_head: ChainHead,
    pub journal: JournalPosition,
    pub history_digest: Sha256Digest,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct GenerationBody {
    version: u64,
    producer: String,
    source_inputs_digest: String,
    checkpoint_inputs_digest: String,
    checkpoint_digest: String,
    checkpoint_head: WireHead,
    head: WireHead,
    journal_events: u64,
    journal_bytes: u64,
    journal_tip: Option<String>,
    history_digest: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct GenerationEnvelope {
    generation: GenerationBody,
    digest: String,
}

impl GenerationManifest {
    pub fn encode(&self) -> Result<Vec<u8>, StoreError> {
        let generation = GenerationBody {
            version: 1,
            producer: self.producer.as_str().to_owned(),
            source_inputs_digest: self.source_inputs_digest.as_str().to_owned(),
            checkpoint_inputs_digest: self.checkpoint_inputs_digest.as_str().to_owned(),
            checkpoint_digest: self.checkpoint_digest.as_str().to_owned(),
            checkpoint_head: self.checkpoint_head.wire(),
            head: self.journal.head.wire(),
            journal_events: self.journal.events,
            journal_bytes: self.journal.encoded_bytes,
            journal_tip: self
                .journal
                .entry_digest
                .as_ref()
                .map(|id| id.as_str().to_owned()),
            history_digest: self.history_digest.as_str().to_owned(),
        };
        canonical_value(&GenerationEnvelope {
            digest: sha256(&canonical_value(&generation)?).as_str().to_owned(),
            generation,
        })
    }

    pub fn decode(bytes: &[u8], generation_id: &GenerationId) -> Result<Self, StoreError> {
        let envelope: GenerationEnvelope =
            serde_json::from_slice(bytes).map_err(|error| unavailable(error.to_string()))?;
        if canonical_value(&envelope)? != bytes
            || envelope.generation.version != 1
            || envelope.generation.checkpoint_head.generation_id != generation_id.as_str()
            || envelope.generation.head.generation_id != generation_id.as_str()
            || sha256(&canonical_value(&envelope.generation)?).as_str() != envelope.digest
        {
            return Err(unavailable("current manifest version or checksum mismatch"));
        }
        let body = envelope.generation;
        let digest =
            |value| Sha256Digest::new(value).map_err(|error| unavailable(error.to_string()));
        let checkpoint_head = body.checkpoint_head.checked_shape()?;
        let journal = JournalPosition {
            head: body.head.checked_shape()?,
            events: body.journal_events,
            encoded_bytes: body.journal_bytes,
            entry_digest: body.journal_tip.map(digest).transpose()?,
        };
        if journal.checkpoint_due()
            || checkpoint_head.sequence.checked_add(journal.events) != Some(journal.head.sequence)
            || (journal.events == 0) != (journal.encoded_bytes == 0)
            || (journal.events == 0) != journal.entry_digest.is_none()
            || (journal.events == 0 && checkpoint_head != journal.head)
            || (journal.events != 0 && checkpoint_head.byte_boundary >= journal.head.byte_boundary)
        {
            return Err(unavailable(
                "current manifest journal coordinates are inconsistent",
            ));
        }
        Ok(Self {
            producer: digest(body.producer)?,
            source_inputs_digest: digest(body.source_inputs_digest)?,
            checkpoint_inputs_digest: digest(body.checkpoint_inputs_digest)?,
            checkpoint_digest: digest(body.checkpoint_digest)?,
            checkpoint_head,
            journal,
            history_digest: digest(body.history_digest)?,
        })
    }
}

fn payload(value: &Value) -> Result<CanonicalPayload, StoreError> {
    CanonicalPayload::new(canonical_value(value)?).map_err(|error| unavailable(error.to_string()))
}

fn unavailable(detail: impl Into<String>) -> StoreError {
    StoreError::new(StoreErrorCode::RecoveryRequired, detail)
}

#[cfg(test)]
mod tests {
    fn fixture_generation() -> keelume_model::GenerationId {
        keelume_model::GenerationId::new(format!("sha256:{}", "0".repeat(64))).unwrap()
    }

    use super::*;
    use keelume_model::{DeclaredRef, ValidatedText};

    fn event(head: &ChainHead) -> StoredEvent {
        let mut event = StoredEvent {
            schema_version: 1,
            protocol: keelume_model::NG_PROTOCOL.to_owned(),
            generation_id: head.generation_id().clone(),
            sequence: head.sequence + 1,
            previous_digest: head.event_digest.clone(),
            operation_id: sha256(&head.sequence.to_be_bytes()),
            draft_digest: sha256(b"placeholder"),
            actor: DeclaredRef::new("journal-test").unwrap(),
            action: ValidatedText::new("journal.fixture").unwrap(),
            subjects: vec![],
            artifacts: vec![],
            payload: CanonicalPayload::new(b"{}".to_vec()).unwrap(),
            event_digest: sha256(b"placeholder"),
        };
        event.draft_digest = sha256(
            &draft_preimage(
                &event.protocol,
                &event.generation_id,
                &event.actor,
                &event.action,
                &event.subjects,
                &event.artifacts,
                &event.payload,
            )
            .unwrap(),
        );
        event.event_digest = sha256(&stored_preimage(&event).unwrap());
        event
    }

    #[test]
    fn checkpoint_and_journal_bind_governance_generation_at_empty_head() {
        let first = fixture_generation();
        let second = GenerationId::new(format!("sha256:{}", "1".repeat(64))).unwrap();
        let producer = sha256(b"same-producer");
        let inputs = sha256(b"same-source-observation");
        let current = payload(&serde_json::json!({"opaque":"unchanged"})).unwrap();
        let head = ChainHead::new(first.clone(), 0, None, 0).unwrap();
        let other = ChainHead::new(second.clone(), 0, None, 0).unwrap();
        assert_ne!(
            head, other,
            "empty coordinates do not collapse governance generations"
        );
        let bytes =
            CurrentCheckpointCandidate::encode(&producer, &inputs, &head, &current).unwrap();
        assert_eq!(
            CurrentCheckpointCandidate::decode(&bytes, &first, &producer, &inputs)
                .unwrap()
                .head(),
            &head
        );
        assert!(CurrentCheckpointCandidate::decode(&bytes, &second, &producer, &inputs).is_err());
        // A valid checksum cannot restore the retired unbound wire format.
        for key in ["generation_id", "protocol"] {
            let mut old: Value = serde_json::from_slice(&bytes).unwrap();
            old["checkpoint"]["head"]
                .as_object_mut()
                .unwrap()
                .remove(key);
            old["digest"] = Value::String(
                sha256(&canonical_value(&old["checkpoint"]).unwrap())
                    .as_str()
                    .into(),
            );
            assert!(
                CurrentCheckpointCandidate::decode(
                    &canonical_value(&old).unwrap(),
                    &first,
                    &producer,
                    &inputs
                )
                .is_err()
            );
        }
        let position = JournalPosition::at_checkpoint(head.clone());
        let one = position
            .encode_next(&producer, &event(&head), &current)
            .unwrap();
        assert!(
            position
                .encode_next(&producer, &event(&other), &current)
                .is_err(),
            "a hash-valid foreign event cannot extend even an empty chain"
        );
        assert!(decode_journal(one.bytes(), &producer, other).is_err());
        assert_eq!(
            decode_journal(one.bytes(), &producer, head.clone())
                .unwrap()
                .0,
            one.next
        );

        let manifest = GenerationManifest {
            producer: producer.clone(),
            source_inputs_digest: inputs.clone(),
            checkpoint_inputs_digest: inputs,
            checkpoint_digest: sha256(&bytes),
            checkpoint_head: head.clone(),
            journal: JournalPosition::at_checkpoint(head),
            history_digest: sha256(b"history"),
        };
        let bytes = manifest.encode().unwrap();
        assert!(GenerationManifest::decode(&bytes, &first).is_ok());
        assert!(GenerationManifest::decode(&bytes, &second).is_err());
        let mut wrong_head: Value = serde_json::from_slice(&bytes).unwrap();
        wrong_head["generation"]["head"]["generation_id"] = Value::String(second.as_str().into());
        wrong_head["digest"] = Value::String(
            sha256(&canonical_value(&wrong_head["generation"]).unwrap())
                .as_str()
                .into(),
        );
        assert!(
            GenerationManifest::decode(&canonical_value(&wrong_head).unwrap(), &first).is_err(),
            "both checkpoint and current heads bind the requested generation"
        );
    }

    #[test]
    fn real_thresholds_include_encoded_framing_and_checkpoint_resets_both_counts() {
        let producer = sha256(b"owner-producer");
        let delta = CanonicalPayload::new(b"{}".to_vec()).unwrap();
        let initial = ChainHead::new(fixture_generation(), 0, None, 0).unwrap();
        let mut position = JournalPosition::at_checkpoint(initial.clone());
        let mut journal = Vec::new();
        for count in 1..=CHECKPOINT_EVENT_LIMIT {
            let encoded = position
                .encode_next(&producer, &event(position.head()), &delta)
                .unwrap();
            journal.extend_from_slice(encoded.bytes());
            assert_eq!(encoded.next.encoded_bytes(), journal.len() as u64);
            assert_eq!(encoded.checkpoint_due(), count == CHECKPOINT_EVENT_LIMIT);
            position = encoded.next;
            if count == CHECKPOINT_EVENT_LIMIT - 1 {
                let (decoded, items) =
                    decode_journal(&journal, &producer, initial.clone()).unwrap();
                assert_eq!(decoded, position);
                assert_eq!(items.len(), count as usize);
            }
        }
        assert!(decode_journal(&journal, &producer, initial).is_err());
        assert!(
            position
                .encode_next(&producer, &event(position.head()), &delta)
                .is_err()
        );
        let reset = JournalPosition::at_checkpoint(position.head.clone());
        assert_eq!((reset.events(), reset.encoded_bytes()), (0, 0));
        assert_eq!(reset.head(), position.head());

        let next_event = event(reset.head());
        let base = reset
            .encode_next(
                &producer,
                &next_event,
                &payload(&serde_json::json!({"padding":""})).unwrap(),
            )
            .unwrap()
            .bytes
            .len();
        for adjustment in [-1_i64, 0, 1] {
            let target = (CHECKPOINT_BYTE_LIMIT as i64 + adjustment) as usize;
            let delta = payload(&serde_json::json!({"padding":"x".repeat(target - base)})).unwrap();
            let encoded = reset.encode_next(&producer, &next_event, &delta).unwrap();
            assert_eq!(encoded.bytes.len(), target);
            assert_eq!(encoded.checkpoint_due(), adjustment >= 0);
            if adjustment < 0 {
                assert!(decode_journal(encoded.bytes(), &producer, reset.head.clone()).is_ok());
            } else {
                assert!(decode_journal(encoded.bytes(), &producer, reset.head.clone()).is_err());
            }
        }
    }

    #[test]
    fn checkpoint_and_journal_refuse_drift_without_changing_chain_identity() {
        let producer = sha256(b"owner-producer");
        let inputs = sha256(b"complete-source-inputs");
        let head = ChainHead::new(fixture_generation(), 0, None, 0).unwrap();
        let current = payload(&serde_json::json!({"current_tip":"t1"})).unwrap();
        let bytes =
            CurrentCheckpointCandidate::encode(&producer, &inputs, &head, &current).unwrap();
        let decoded =
            CurrentCheckpointCandidate::decode(&bytes, &fixture_generation(), &producer, &inputs)
                .unwrap();
        assert_eq!(decoded.head(), &head);
        assert_eq!(decoded.current(), &current);
        assert_eq!(
            CurrentCheckpointCandidate::encode(
                &producer,
                &inputs,
                decoded.head(),
                decoded.current()
            )
            .unwrap(),
            bytes
        );
        assert!(
            CurrentCheckpointCandidate::decode(
                &bytes,
                &fixture_generation(),
                &sha256(b"different-producer"),
                &inputs
            )
            .is_err()
        );
        assert!(
            CurrentCheckpointCandidate::decode(
                &bytes,
                &fixture_generation(),
                &producer,
                &sha256(b"drift")
            )
            .is_err()
        );
        let mut bad = bytes.clone();
        bad[0] ^= 1;
        assert!(
            CurrentCheckpointCandidate::decode(&bad, &fixture_generation(), &producer, &inputs)
                .is_err()
        );
        let position = JournalPosition::at_checkpoint(head.clone());
        let one = position
            .encode_next(&producer, &event(&head), &current)
            .unwrap();
        let two = one
            .next
            .encode_next(&producer, &event(one.next.head()), &current)
            .unwrap();
        let mut journal = one.bytes.clone();
        journal.extend_from_slice(two.bytes());
        assert_eq!(
            decode_journal(&journal, &producer, head.clone()).unwrap().0,
            two.next
        );
        for bad in [
            journal[..journal.len() - 1].to_vec(),
            [two.bytes(), one.bytes()].concat(),
            [one.bytes(), one.bytes()].concat(),
        ] {
            assert!(decode_journal(&bad, &producer, head.clone()).is_err());
        }
        assert!(decode_journal(&journal, &sha256(b"different-producer"), head.clone()).is_err());
        let mut drift = event(&head);
        drift.event_digest = sha256(b"wrong");
        assert!(position.encode_next(&producer, &drift, &current).is_err());
    }
}
