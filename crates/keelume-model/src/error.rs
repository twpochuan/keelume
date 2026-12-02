use std::fmt;

use serde::Serialize;

/// Stable machine-readable error codes for model construction and V1 decoding.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    InvalidJson,
    InvalidWireShape,
    InvalidCanonicalPayload,
    InvalidId,
    InvalidRevision,
    UnsupportedSchema,
    EmptyText,
    TextTooLong,
    InvalidText,
    InvalidDigest,
    InvalidGitCommit,
    InvalidRepoPath,
    UnsupportedNumber,
    IllegalTransition,
}

impl ErrorCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidJson => "invalid_json",
            Self::InvalidWireShape => "invalid_wire_shape",
            Self::InvalidCanonicalPayload => "invalid_canonical_payload",
            Self::InvalidId => "invalid_id",
            Self::InvalidRevision => "invalid_revision",
            Self::UnsupportedSchema => "unsupported_schema",
            Self::EmptyText => "empty_text",
            Self::TextTooLong => "text_too_long",
            Self::InvalidText => "invalid_text",
            Self::InvalidDigest => "invalid_digest",
            Self::InvalidGitCommit => "invalid_git_commit",
            Self::InvalidRepoPath => "invalid_repo_path",
            Self::UnsupportedNumber => "unsupported_number",
            Self::IllegalTransition => "illegal_transition",
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// An RFC 6901 JSON Pointer. The empty string denotes the document root.
#[derive(Clone, Debug, Default, Eq, Hash, PartialEq, Serialize)]
#[serde(transparent)]
pub struct JsonPointer(String);

impl JsonPointer {
    /// Whether an external string is a syntactically valid RFC 6901 pointer.
    /// Membership in a particular document is a separate check.
    pub fn is_valid(value: &str) -> bool {
        if !value.is_empty() && !value.starts_with('/') {
            return false;
        }
        let mut bytes = value.bytes();
        while let Some(byte) = bytes.next() {
            if byte == b'~' && !matches!(bytes.next(), Some(b'0' | b'1')) {
                return false;
            }
        }
        true
    }

    pub fn root() -> Self {
        Self::default()
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub(crate) fn from_serde_path(path: &str) -> Self {
        if path.is_empty() || path == "." {
            return Self::root();
        }

        let mut pointer = String::new();
        let mut token = String::new();
        let mut chars = path.trim_start_matches('.').chars().peekable();
        while let Some(character) = chars.next() {
            match character {
                '.' => {
                    if !token.is_empty() {
                        push_pointer_token(&mut pointer, &token);
                        token.clear();
                    }
                }
                '[' => {
                    if !token.is_empty() {
                        push_pointer_token(&mut pointer, &token);
                        token.clear();
                    }
                    let mut index = String::new();
                    for next in chars.by_ref() {
                        if next == ']' {
                            break;
                        }
                        index.push(next);
                    }
                    if !index.is_empty() {
                        push_pointer_token(&mut pointer, &index);
                    }
                }
                _ => token.push(character),
            }
        }
        if !token.is_empty() {
            push_pointer_token(&mut pointer, &token);
        }
        Self(pointer)
    }

    pub(crate) fn field(field: &str) -> Self {
        let mut pointer = String::new();
        push_pointer_token(&mut pointer, field);
        Self(pointer)
    }

    pub(crate) fn index(index: usize) -> Self {
        Self(format!("/{index}"))
    }

    pub(crate) fn prefixed(&self, prefix: &JsonPointer) -> Self {
        if prefix.0.is_empty() {
            return self.clone();
        }
        if self.0.is_empty() {
            return prefix.clone();
        }
        Self(format!("{}{}", prefix.0, self.0))
    }
}

fn push_pointer_token(pointer: &mut String, token: &str) {
    pointer.push('/');
    for character in token.chars() {
        match character {
            '~' => pointer.push_str("~0"),
            '/' => pointer.push_str("~1"),
            _ => pointer.push(character),
        }
    }
}

impl fmt::Display for JsonPointer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// A stable code and pointer plus human-readable diagnostic detail.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ModelError {
    pub code: ErrorCode,
    pub path: JsonPointer,
    pub detail: String,
}

impl ModelError {
    pub(crate) fn new(code: ErrorCode, detail: impl Into<String>) -> Self {
        Self {
            code,
            path: JsonPointer::root(),
            detail: detail.into(),
        }
    }

    pub(crate) fn at(code: ErrorCode, path: JsonPointer, detail: impl Into<String>) -> Self {
        Self {
            code,
            path,
            detail: detail.into(),
        }
    }

    pub(crate) fn prefix(mut self, prefix: JsonPointer) -> Self {
        self.path = self.path.prefixed(&prefix);
        self
    }
}

impl fmt::Display for ModelError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.path.as_str().is_empty() {
            write!(formatter, "{}: {}", self.code, self.detail)
        } else {
            write!(formatter, "{} at {}: {}", self.code, self.path, self.detail)
        }
    }
}

impl std::error::Error for ModelError {}
