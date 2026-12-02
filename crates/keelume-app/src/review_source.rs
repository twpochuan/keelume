//! Wire formats for review sources and participant statements.

use crate::error::{AppError, AppErrorSource};
use keelume_model::{ActorId, ActorRef, Sha256Digest};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::PathBuf;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSourceReferenceRequest {
    schema_version: u64,
    transmitter: StatementActor,
    locator: NativeLocator,
    #[serde(rename = "purpose")]
    _purpose: SourcePurpose,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NativeLocator {
    kind: String,
    transcript_path: PathBuf,
    actor: StatementActor,
    metadata_digest: String,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum SourcePurpose {
    ActorMetadata,
    Review {
        #[serde(rename = "statement")]
        _statement: Value,
    },
    Contribution {
        #[serde(rename = "statement")]
        _statement: Value,
    },
}

/// The public Rust request decoder still validates this retired input shape.
pub(crate) struct SourceReferenceRequest;

impl SourceReferenceRequest {
    pub(crate) fn from_bytes(bytes: &[u8]) -> Result<Self, AppError> {
        let raw: RawSourceReferenceRequest = serde_json::from_slice(bytes)
            .map_err(|error| AppError::cli("invalid_request", error.to_string()))?;
        if raw.schema_version != 1 {
            return Err(AppError::cli("invalid_request", "schema_version must be 1"));
        }
        if raw.locator.kind != "codex_native" {
            return Err(denied("source_reference_unsupported"));
        }
        if !raw.locator.transcript_path.is_absolute() {
            return Err(denied("review_source_path"));
        }
        raw.transmitter.value()?;
        raw.locator.actor.value()?;
        Sha256Digest::new(raw.locator.metadata_digest)?;
        Ok(Self)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewSourceClaimV3 {
    pub schema_version: u64,
    pub kind: String,
    pub relative_path: String,
    pub final_line: u64,
    pub metadata_digest: String,
    pub report_digest: String,
}

/// Reviewer and source fields serialized by the command seal.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[cfg(test)]
pub struct WorkPackageReviewSourceClaimV3 {
    pub reviewer: ActorRef,
    pub source: ReviewSourceClaimV3,
}

/// Attempt claims are part of the static command seal, never checked facts.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[cfg(test)]
pub enum AttemptSourceClaimV3 {
    Participation {
        participants: ParticipantSourceClaimV3,
    },
    Review {
        review: WorkPackageReviewSourceClaimV3,
    },
    Continuation,
}

/// Source fields declared for the actor and contributors in a version 3 request.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ParticipantSourceClaimV3 {
    schema_version: u64,
    actor_source: ParticipantSourceRefV3,
    contributors: Vec<ContributorSourceClaimV3>,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ParticipantSourceRefV3 {
    kind: String,
    relative_path: String,
    record_line: u64,
    metadata_digest: String,
    record_digest: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ContributorSourceClaimV3 {
    actor: StatementActor,
    role: String,
    source: ParticipantSourceRefV3,
}

impl ParticipantSourceClaimV3 {
    pub(crate) fn validate_version(&self) -> Result<(), AppError> {
        if self.schema_version != 3 {
            return Err(denied("participant_source_shape"));
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawParticipantStatementRequest {
    schema_version: u64,
    operation: String,
    operation_id: String,
    transmitter: StatementActor,
    author: StatementActor,
    role: String,
    input: Value,
}

/// Source-free intent for the three closed participant producers. Owner APIs
/// decode their own semantic fields; this leaf only handles participant wire.
pub(crate) struct ParticipantStatementRequest {
    pub operation: String,
    pub input: Value,
}

impl ParticipantStatementRequest {
    pub(crate) fn parse(bytes: &[u8]) -> Result<Self, AppError> {
        let raw: RawParticipantStatementRequest = serde_json::from_slice(bytes)
            .map_err(|error| AppError::cli("invalid_request", error.to_string()))?;
        let transmitter = raw.transmitter.value()?;
        let author = raw.author.value()?;
        if raw.schema_version != 1 || author == transmitter || !raw.input.is_object() {
            return Err(AppError::cli(
                "invalid_request",
                "participant proposal requires schema 1, distinct author/transmitter and an input object",
            ));
        }
        if !matches!(
            raw.role.as_str(),
            "preparer" | "implementer" | "contributor"
        ) {
            return Err(AppError::cli("invalid_request", "unknown participant role"));
        }
        Sha256Digest::new(raw.operation_id)?;
        Ok(Self {
            operation: raw.operation,
            input: raw.input,
        })
    }

    pub(crate) fn check_fields(&self, fields: &[&str]) -> Result<(), AppError> {
        for key in self.input.as_object().expect("parsed object").keys() {
            if !fields.contains(&key.as_str()) {
                return Err(AppError::cli(
                    "invalid_request",
                    format!("unexpected semantic input: {key}"),
                ));
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct StatementActor {
    session_id: String,
    #[serde(deserialize_with = "required_option")]
    agent_id: Option<String>,
}

impl StatementActor {
    fn value(&self) -> Result<ActorRef, AppError> {
        Ok(ActorRef {
            session_id: ActorId::new(&self.session_id)?,
            agent_id: self.agent_id.as_ref().map(ActorId::new).transpose()?,
        })
    }
}
fn required_option<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    Option::<T>::deserialize(d)
}
fn denied(code: &str) -> AppError {
    AppError::new(
        AppErrorSource::Codex,
        code,
        Value::Null,
        "native review source did not establish the requested facts",
    )
    .with_stage("review_source_admission")
}
