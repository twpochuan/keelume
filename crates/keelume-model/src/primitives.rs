use std::{fmt, ops::Deref};

use serde::Serialize;
use serde_json::Value;

use crate::{ErrorCode, ModelError};

macro_rules! domain_id {
    ($name:ident) => {
        #[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
        #[serde(transparent)]
        pub struct $name(String);

        impl $name {
            pub fn new(value: impl Into<String>) -> Result<Self, ModelError> {
                let value = value.into();
                validate_domain_id(&value)?;
                Ok(Self(value))
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                self.as_str()
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str(self.as_str())
            }
        }

        impl TryFrom<String> for $name {
            type Error = ModelError;

            fn try_from(value: String) -> Result<Self, Self::Error> {
                Self::new(value)
            }
        }

        impl TryFrom<&str> for $name {
            type Error = ModelError;

            fn try_from(value: &str) -> Result<Self, Self::Error> {
                Self::new(value)
            }
        }
    };
}

domain_id!(ProjectId);
domain_id!(PlanId);
domain_id!(WorkPackageId);
domain_id!(AttemptId);
domain_id!(FindingId);
domain_id!(EvidenceId);
domain_id!(ReviewId);
domain_id!(SurveyId);
domain_id!(RequirementId);
domain_id!(MilestoneId);
domain_id!(AcceptanceId);
domain_id!(VerificationId);
domain_id!(ActorId);
domain_id!(SemanticDecisionId);
domain_id!(SemanticPartitionId);
domain_id!(SemanticInteractionId);

fn validate_domain_id(value: &str) -> Result<(), ModelError> {
    let bytes = value.as_bytes();
    let valid_len = (1..=64).contains(&bytes.len());
    let valid_ends = bytes
        .first()
        .zip(bytes.last())
        .is_some_and(|(first, last)| first.is_ascii_alphanumeric() && last.is_ascii_alphanumeric());
    let valid_chars = bytes
        .iter()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'));
    let valid_dots = !bytes.windows(2).any(|window| window == b"..");

    if valid_len && valid_ends && valid_chars && valid_dots {
        Ok(())
    } else {
        Err(ModelError::new(
            ErrorCode::InvalidId,
            "ID must be 1..=64 ASCII bytes with alphanumeric ends and path-safe separators",
        ))
    }
}

/// An exact, slash-separated reference containing one to three domain IDs.
///
/// Each segment uses the same grammar as the domain ID primitives. No trimming,
/// case folding, namespace lookup, or other normalization is performed.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(transparent)]
pub struct DeclaredRef(String);

impl DeclaredRef {
    pub fn new(value: impl Into<String>) -> Result<Self, ModelError> {
        let value = value.into();
        for (index, segment) in value.split('/').enumerate() {
            if index >= 3 {
                return Err(ModelError::new(
                    ErrorCode::InvalidId,
                    "declared reference must contain one to three domain ID segments",
                ));
            }
            validate_domain_id(segment)?;
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for DeclaredRef {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for DeclaredRef {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl TryFrom<String> for DeclaredRef {
    type Error = ModelError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl TryFrom<&str> for DeclaredRef {
    type Error = ModelError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

/// The only schema version supported by the V1 model contract.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(transparent)]
pub struct ModelSchemaVersion(u64);

impl ModelSchemaVersion {
    pub const V1: Self = Self(1);

    pub fn new(value: u64) -> Result<Self, ModelError> {
        if value == 1 {
            Ok(Self::V1)
        } else {
            Err(ModelError::new(
                ErrorCode::UnsupportedSchema,
                format!("schema version {value} is unsupported"),
            ))
        }
    }

    pub const fn get(self) -> u64 {
        self.0
    }

    pub(crate) fn from_wire(value: Value) -> Result<Self, ModelError> {
        value.as_u64().map_or_else(
            || {
                Err(ModelError::new(
                    ErrorCode::UnsupportedSchema,
                    "schema_version must be integer 1",
                ))
            },
            Self::new,
        )
    }
}

/// A positive immutable revision number.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(transparent)]
pub struct Revision(u64);

impl Revision {
    pub fn new(value: u64) -> Result<Self, ModelError> {
        if value == 0 {
            Err(ModelError::new(
                ErrorCode::InvalidRevision,
                "revision must be between 1 and u64::MAX",
            ))
        } else {
            Ok(Self(value))
        }
    }

    pub const fn get(self) -> u64 {
        self.0
    }

    pub(crate) fn from_wire(value: Value) -> Result<Self, ModelError> {
        value.as_u64().map_or_else(
            || {
                Err(ModelError::new(
                    ErrorCode::InvalidRevision,
                    "revision must be a positive u64 integer",
                ))
            },
            Self::new,
        )
    }
}

/// Non-empty, bounded, NUL-free text. Original bytes are preserved.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(transparent)]
pub struct ValidatedText(String);

impl ValidatedText {
    pub fn new(value: impl Into<String>) -> Result<Self, ModelError> {
        let value = value.into();
        if value.len() > 16_384 {
            return Err(ModelError::new(
                ErrorCode::TextTooLong,
                "text exceeds 16,384 UTF-8 bytes",
            ));
        }
        if value.contains('\0') {
            return Err(ModelError::new(ErrorCode::InvalidText, "text contains NUL"));
        }
        if value.is_empty() || value.chars().all(char::is_whitespace) {
            return Err(ModelError::new(
                ErrorCode::EmptyText,
                "text must contain at least one non-whitespace character",
            ));
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for ValidatedText {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl Deref for ValidatedText {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        self.as_str()
    }
}

impl fmt::Display for ValidatedText {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// A lowercase, prefixed SHA-256 digest.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(transparent)]
pub struct Sha256Digest(String);

impl Sha256Digest {
    /// The all-zero digest used as a wire placeholder in root calculations.
    pub fn zero() -> Self {
        Self("sha256:0000000000000000000000000000000000000000000000000000000000000000".to_owned())
    }

    pub fn new(value: impl Into<String>) -> Result<Self, ModelError> {
        let value = value.into();
        let valid = value.len() == 71
            && value.starts_with("sha256:")
            && value.as_bytes()[7..]
                .iter()
                .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'));
        if valid {
            Ok(Self(value))
        } else {
            Err(ModelError::new(
                ErrorCode::InvalidDigest,
                "digest must be sha256: followed by 64 lowercase hexadecimal characters",
            ))
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A generation identity represented by a lowercase, prefixed SHA-256 digest.
///
/// This validates representation only; it does not derive or verify authority.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(transparent)]
pub struct GenerationId(Sha256Digest);

impl GenerationId {
    pub fn new(value: impl Into<String>) -> Result<Self, ModelError> {
        Sha256Digest::new(value).map(Self)
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

/// A positive operation epoch within one governance generation.
///
/// Epoch advancement and retirement are Bootstrap policy; this type checks
/// representation only. It is unrelated to event sequence or runtime generation.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(transparent)]
pub struct OperationEpoch(u64);

impl OperationEpoch {
    pub const INITIAL: Self = Self(1);

    pub fn new(value: u64) -> Result<Self, ModelError> {
        if value == 0 {
            return Err(ModelError::new(
                ErrorCode::InvalidWireShape,
                "operation_epoch must be positive",
            ));
        }
        Ok(Self(value))
    }

    pub const fn get(self) -> u64 {
        self.0
    }
}

/// A lowercase 40- or 64-character Git object ID.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(transparent)]
pub struct GitCommitId(String);

impl GitCommitId {
    pub fn new(value: impl Into<String>) -> Result<Self, ModelError> {
        let value = value.into();
        let valid = matches!(value.len(), 40 | 64)
            && value
                .as_bytes()
                .iter()
                .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'));
        if valid {
            Ok(Self(value))
        } else {
            Err(ModelError::new(
                ErrorCode::InvalidGitCommit,
                "Git commit must contain 40 or 64 lowercase hexadecimal characters",
            ))
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A lexical repository-relative path; filesystem authority is intentionally deferred.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(transparent)]
pub struct RepoRelativePath(String);

impl RepoRelativePath {
    pub fn new(value: impl Into<String>) -> Result<Self, ModelError> {
        let value = value.into();
        let segments_are_valid = value
            .split('/')
            .all(|segment| !segment.is_empty() && segment != "." && segment != "..");
        let valid = (1..=4_096).contains(&value.len())
            && !value.starts_with('/')
            && !value.ends_with('/')
            && !value.contains('\0')
            && !value.contains('\\')
            && segments_are_valid;
        if valid {
            Ok(Self(value))
        } else {
            Err(ModelError::new(
                ErrorCode::InvalidRepoPath,
                "path must be a clean UTF-8 repository-relative lexical path",
            ))
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Provenance or root locator bytes without inferred URL/path semantics.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(transparent)]
pub struct OpaqueLocator(ValidatedText);

impl OpaqueLocator {
    pub fn new(value: impl Into<String>) -> Result<Self, ModelError> {
        ValidatedText::new(value).map(Self)
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

macro_rules! impl_string_try_from {
    ($($name:ty),+ $(,)?) => {
        $(
            impl TryFrom<String> for $name {
                type Error = ModelError;

                fn try_from(value: String) -> Result<Self, Self::Error> {
                    Self::new(value)
                }
            }

            impl TryFrom<&str> for $name {
                type Error = ModelError;

                fn try_from(value: &str) -> Result<Self, Self::Error> {
                    Self::new(value)
                }
            }
        )+
    };
}

impl_string_try_from!(
    ValidatedText,
    Sha256Digest,
    GitCommitId,
    RepoRelativePath,
    OpaqueLocator
);
