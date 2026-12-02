//! Shared immutable-artifact identity and loaded values.
//!
//! These public data fields are not proof of a current filesystem read. Store
//! validates bytes, and lifecycle owners validate their expected references.

use serde::Serialize;

use crate::{
    DeclaredRef, GenerationId, Sha256Digest, SourceRef, canonical::CanonicalJson,
    declaration::DeclarationPayload,
};

/// Initialization audit binding, separate from the unchanged Project semantics.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ProjectInitBinding {
    pub operation_id: Sha256Digest,
    pub actor_reference: DeclaredRef,
    pub provenance: Vec<SourceRef>,
}

/// Owner-supplied publication identity, separate from Plan candidate semantics.
///
/// Store preserves these opaque values. They are not proof of the request's
/// preimage, owner admission, event membership, or eligibility for a retry.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PlanCandidatePublicationBindingV1 {
    pub operation_epoch: crate::OperationEpoch,
    pub operation_id: Sha256Digest,
    pub request_digest: Sha256Digest,
}

/// WorkPackage-owned publication identity; not interchangeable with a Plan binding.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkPackageCandidatePublicationBindingV1 {
    pub operation_epoch: crate::OperationEpoch,
    pub operation_id: Sha256Digest,
    pub request_digest: Sha256Digest,
}

/// Immutable identity of one published declaration artifact.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ArtifactRef {
    pub protocol: String,
    pub generation_id: GenerationId,
    pub path: String,
    pub raw_digest: Sha256Digest,
    pub content_digest: Sha256Digest,
    pub semantic_digest: Sha256Digest,
}

impl ArtifactRef {
    /// Strict wire decoding; filesystem membership and owner applicability are
    /// deliberately not inferred from a well-formed reference.
    pub fn from_json(bytes: &[u8]) -> Result<Self, crate::ModelError> {
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Raw {
            protocol: String,
            generation_id: String,
            path: String,
            raw_digest: String,
            content_digest: String,
            semantic_digest: String,
        }
        let raw: Raw = serde_json::from_value(crate::canonical::parse_json_strict(bytes)?)
            .map_err(|error| {
                crate::ModelError::new(crate::ErrorCode::InvalidWireShape, error.to_string())
            })?;
        if raw.protocol != crate::NG_PROTOCOL || raw.path.is_empty() {
            return Err(crate::ModelError::new(
                crate::ErrorCode::InvalidWireShape,
                "unsupported artifact reference protocol or empty path",
            ));
        }
        Ok(Self {
            protocol: raw.protocol,
            generation_id: GenerationId::new(raw.generation_id)?,
            path: raw.path,
            raw_digest: Sha256Digest::new(raw.raw_digest)?,
            content_digest: Sha256Digest::new(raw.content_digest)?,
            semantic_digest: Sha256Digest::new(raw.semantic_digest)?,
        })
    }
}

/// Loaded artifact values; Store validates the source bytes when reading them.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PublishedArtifact {
    pub reference: ArtifactRef,
    pub plan_candidate_publication: Option<PlanCandidatePublicationBindingV1>,
    pub work_package_candidate_publication: Option<WorkPackageCandidatePublicationBindingV1>,
    pub project_init: Option<ProjectInitBinding>,
    pub payload: DeclarationPayload,
    pub semantic_json: CanonicalJson,
    pub markdown_body: String,
}
