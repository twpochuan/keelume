//! Canonical ledger wire decoding and digest preimages, without store orchestration.

use keelume_model::artifact::ArtifactRef;
use keelume_model::canonical::{CanonicalPayload, parse_json_strict};
use keelume_model::event::StoredEvent;
use keelume_model::{
    DeclaredRef, GenerationId, NG_PROTOCOL, ObjectRef, Sha256Digest, ValidatedText,
    canonicalize_json_value_v1,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value as JsonValue};

use crate::error::{StoreError, StoreErrorCode};

pub(crate) fn draft_preimage(
    protocol: &str,
    generation_id: &GenerationId,
    actor: &DeclaredRef,
    action: &ValidatedText,
    subjects: &[ObjectRef],
    artifacts: &[ArtifactRef],
    payload: &CanonicalPayload,
) -> Result<Vec<u8>, StoreError> {
    if protocol != NG_PROTOCOL
        || artifacts.iter().any(|reference| {
            reference.protocol != protocol || &reference.generation_id != generation_id
        })
    {
        return Err(StoreError::new(
            StoreErrorCode::InvalidEvent,
            "event and artifact envelopes must use one supported generation",
        ));
    }
    let mut object = Map::new();
    object.insert("protocol".into(), JsonValue::String(protocol.to_owned()));
    object.insert("generation_id".into(), serialize_value(generation_id)?);
    object.insert(
        "action".into(),
        JsonValue::String(action.as_str().to_owned()),
    );
    object.insert("actor".into(), serialize_value(actor)?);
    object.insert("artifacts".into(), serialize_value(artifacts)?);
    object.insert(
        "digest_kind".into(),
        JsonValue::String("keelume_event_draft_v1".into()),
    );
    object.insert("payload".into(), payload.value());
    object.insert("schema_version".into(), JsonValue::from(1_u64));
    object.insert("subjects".into(), serialize_value(subjects)?);
    canonical_json(&JsonValue::Object(object))
}

pub(crate) fn stored_preimage(event: &StoredEvent) -> Result<Vec<u8>, StoreError> {
    let mut value = serialize_value(event)?;
    let object = value
        .as_object_mut()
        .expect("StoredEvent serializes as object");
    object.remove("event_digest");
    object.insert(
        "digest_kind".into(),
        JsonValue::String("keelume_stored_event_v1".into()),
    );
    canonical_json(&value)
}

pub(crate) fn canonical_value(value: &impl Serialize) -> Result<Vec<u8>, StoreError> {
    canonical_json(&serialize_value(value)?)
}

fn serialize_value(value: &(impl Serialize + ?Sized)) -> Result<JsonValue, StoreError> {
    serde_json::to_value(value)
        .map_err(|error| StoreError::new(StoreErrorCode::InvalidEvent, error.to_string()))
}

fn canonical_json(value: &JsonValue) -> Result<Vec<u8>, StoreError> {
    canonicalize_json_value_v1(value)
        .map_err(|error| StoreError::new(StoreErrorCode::InvalidEvent, error.to_string()))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireEvent {
    schema_version: u64,
    protocol: String,
    generation_id: String,
    sequence: u64,
    #[serde(deserialize_with = "deserialize_required_option")]
    previous_digest: Option<String>,
    operation_id: String,
    draft_digest: String,
    actor: String,
    action: String,
    subjects: Vec<JsonValue>,
    artifacts: Vec<WireArtifactRef>,
    payload: JsonValue,
    event_digest: String,
}

fn deserialize_required_option<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireArtifactRef {
    protocol: String,
    generation_id: String,
    path: String,
    raw_digest: String,
    content_digest: String,
    semantic_digest: String,
}

pub(crate) fn decode_stored_event(bytes: &[u8]) -> Result<StoredEvent, StoreError> {
    let value = parse_json_strict(bytes)
        .map_err(|error| StoreError::new(StoreErrorCode::CorruptLedger, error.to_string()))?;
    if canonicalize_json_value_v1(&value)
        .map_err(|error| StoreError::new(StoreErrorCode::CorruptLedger, error.to_string()))?
        != bytes
    {
        return Err(StoreError::new(
            StoreErrorCode::CorruptLedger,
            "ledger line is not Canonical JSON V1",
        ));
    }
    let wire: WireEvent = serde_json::from_value(value)
        .map_err(|error| StoreError::new(StoreErrorCode::CorruptLedger, error.to_string()))?;
    if wire.schema_version != 1 || wire.protocol != NG_PROTOCOL {
        return Err(StoreError::new(
            StoreErrorCode::CorruptLedger,
            "unsupported event protocol or schema",
        ));
    }
    let generation_id = parse_generation(wire.generation_id)?;
    let actor = DeclaredRef::new(wire.actor)
        .map_err(|error| StoreError::new(StoreErrorCode::CorruptLedger, error.to_string()))?;
    let subjects = wire
        .subjects
        .iter()
        .map(|value| decode_model::<ObjectRef>(value, ObjectRef::from_json_v1))
        .collect::<Result<Vec<_>, _>>()?;
    let artifacts = wire
        .artifacts
        .into_iter()
        .map(|reference| {
            let artifact_generation = parse_generation(reference.generation_id)?;
            if reference.protocol != wire.protocol || artifact_generation != generation_id {
                return Err(StoreError::new(
                    StoreErrorCode::CorruptLedger,
                    "artifact reference belongs to another protocol or generation",
                ));
            }
            Ok(ArtifactRef {
                protocol: reference.protocol,
                generation_id: artifact_generation,
                path: reference.path,
                raw_digest: parse_digest(reference.raw_digest)?,
                content_digest: parse_digest(reference.content_digest)?,
                semantic_digest: parse_digest(reference.semantic_digest)?,
            })
        })
        .collect::<Result<Vec<_>, StoreError>>()?;
    Ok(StoredEvent {
        schema_version: wire.schema_version,
        protocol: wire.protocol,
        generation_id,
        sequence: wire.sequence,
        previous_digest: wire.previous_digest.map(parse_digest).transpose()?,
        operation_id: parse_digest(wire.operation_id)?,
        draft_digest: parse_digest(wire.draft_digest)?,
        actor,
        action: ValidatedText::new(wire.action)
            .map_err(|error| StoreError::new(StoreErrorCode::CorruptLedger, error.to_string()))?,
        subjects,
        artifacts,
        payload: CanonicalPayload::from_value(wire.payload)
            .map_err(|error| StoreError::new(StoreErrorCode::CorruptLedger, error.detail))?,
        event_digest: parse_digest(wire.event_digest)?,
    })
}

fn parse_generation(value: String) -> Result<GenerationId, StoreError> {
    GenerationId::new(value)
        .map_err(|error| StoreError::new(StoreErrorCode::CorruptLedger, error.to_string()))
}

fn parse_digest(value: String) -> Result<Sha256Digest, StoreError> {
    Sha256Digest::new(value)
        .map_err(|error| StoreError::new(StoreErrorCode::CorruptLedger, error.to_string()))
}

fn decode_model<T>(
    value: &JsonValue,
    decode: impl FnOnce(&[u8]) -> Result<T, keelume_model::ModelError>,
) -> Result<T, StoreError> {
    let bytes = canonicalize_json_value_v1(value)
        .map_err(|error| StoreError::new(StoreErrorCode::CorruptLedger, error.to_string()))?;
    decode(&bytes)
        .map_err(|error| StoreError::new(StoreErrorCode::CorruptLedger, error.to_string()))
}
