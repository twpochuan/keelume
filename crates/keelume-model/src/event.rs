//! Shared event data and durable idempotency receipts.
//!
//! Sequence allocation, hash-chain validation and append remain Store work;
//! owner-specific replay and authorization are not implied by these values.

use serde::{Deserialize, Serialize};

use crate::{
    DeclaredRef, ErrorCode, GenerationId, ModelError, ObjectRef, OperationEpoch, Sha256Digest,
    ValidatedText, artifact::ArtifactRef, canonical::CanonicalPayload,
};

/// Complete public operation identity. An ID in another epoch is not this key.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct OperationKey {
    pub generation_id: GenerationId,
    pub operation_epoch: OperationEpoch,
    pub operation_id: Sha256Digest,
}

impl OperationKey {
    pub fn from_json(bytes: &[u8]) -> Result<Self, ModelError> {
        Self::from_value(crate::canonical::parse_json_strict(bytes)?)
    }

    pub fn from_value(value: serde_json::Value) -> Result<Self, ModelError> {
        let raw: RawOperationKey = serde_json::from_value(value)
            .map_err(|error| ModelError::new(ErrorCode::InvalidWireShape, error.to_string()))?;
        Ok(Self {
            generation_id: GenerationId::new(raw.generation_id)?,
            operation_epoch: OperationEpoch::new(raw.operation_epoch)?,
            operation_id: Sha256Digest::new(raw.operation_id)?,
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawOperationKey {
    generation_id: String,
    operation_epoch: u64,
    operation_id: String,
}

/// Durable stage identity. A Save intent cannot collide with a public operation
/// by choosing a reserved-looking operation ID, nor count as its final receipt.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(tag = "namespace", content = "operation", rename_all = "snake_case")]
pub enum OperationAddress {
    Public(OperationKey),
    SaveIntent(OperationKey),
    EvidenceNativeClaim(OperationKey),
    EvidenceAdapterClaim(OperationKey),
}

impl OperationAddress {
    pub fn operation(&self) -> &OperationKey {
        match self {
            Self::Public(key)
            | Self::SaveIntent(key)
            | Self::EvidenceNativeClaim(key)
            | Self::EvidenceAdapterClaim(key) => key,
        }
    }

    pub fn from_value(value: serde_json::Value) -> Result<Self, ModelError> {
        let raw: RawOperationAddress = serde_json::from_value(value)
            .map_err(|error| ModelError::new(ErrorCode::InvalidWireShape, error.to_string()))?;
        match raw {
            RawOperationAddress::Public(key) => OperationKey::from_value(key).map(Self::Public),
            RawOperationAddress::SaveIntent(key) => {
                OperationKey::from_value(key).map(Self::SaveIntent)
            }
            RawOperationAddress::EvidenceNativeClaim(key) => {
                OperationKey::from_value(key).map(Self::EvidenceNativeClaim)
            }
            RawOperationAddress::EvidenceAdapterClaim(key) => {
                OperationKey::from_value(key).map(Self::EvidenceAdapterClaim)
            }
        }
    }
}

#[derive(Deserialize)]
#[serde(
    tag = "namespace",
    content = "operation",
    rename_all = "snake_case",
    deny_unknown_fields
)]
enum RawOperationAddress {
    Public(serde_json::Value),
    SaveIntent(serde_json::Value),
    EvidenceNativeClaim(serde_json::Value),
    EvidenceAdapterClaim(serde_json::Value),
}

/// Exact durable event fields stored on one canonical JSONL line.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct StoredEvent {
    pub schema_version: u64,
    pub protocol: String,
    pub generation_id: GenerationId,
    pub sequence: u64,
    pub previous_digest: Option<Sha256Digest>,
    pub operation_id: Sha256Digest,
    pub draft_digest: Sha256Digest,
    pub actor: DeclaredRef,
    pub action: ValidatedText,
    pub subjects: Vec<ObjectRef>,
    pub artifacts: Vec<ArtifactRef>,
    pub payload: CanonicalPayload,
    pub event_digest: Sha256Digest,
}

/// Stable idempotency receipt for one operation ID.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct EventReceipt {
    pub protocol: String,
    pub generation_id: GenerationId,
    pub operation_id: Sha256Digest,
    pub sequence: u64,
    pub draft_digest: Sha256Digest,
    pub event_digest: Sha256Digest,
}

impl From<&StoredEvent> for EventReceipt {
    fn from(event: &StoredEvent) -> Self {
        Self {
            protocol: event.protocol.clone(),
            generation_id: event.generation_id.clone(),
            operation_id: event.operation_id.clone(),
            sequence: event.sequence,
            draft_digest: event.draft_digest.clone(),
            event_digest: event.event_digest.clone(),
        }
    }
}
