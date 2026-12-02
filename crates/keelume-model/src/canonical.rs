use std::fmt;

use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;

use crate::{ErrorCode, JsonPointer, ModelError, Sha256Digest};

/// Fixed raw chunk size used by ContentRef V1.
pub const CONTENT_CHUNK_BYTES: u64 = 4 * 1024 * 1024;

/// Maximum encoded canonical control/base descriptor or event envelope size.
/// For a JSONL event, this includes its terminating LF byte.
pub const CANONICAL_CONTROL_MAX_BYTES: u64 = 1024 * 1024;

/// Maximum encoded canonical owner or index page size.
pub const CANONICAL_PAGE_MAX_BYTES: u64 = 4 * 1024 * 1024;

/// Maximum canonical event segment size, including JSONL LF bytes.
pub const CANONICAL_SEGMENT_MAX_BYTES: u64 = 16 * 1024 * 1024;

const EMPTY_CONTENT_DIGEST: &str =
    "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// Parses one complete JSON value, rejecting duplicate decoded object keys.
///
/// Duplicate detection happens recursively while reading the original bytes,
/// before a JSON object can discard repeated keys. All parse failures use
/// `InvalidJson`. This does not validate a domain schema, authority, or canonical
/// number rules; callers must perform those checks separately.
pub fn parse_json_strict(bytes: &[u8]) -> Result<Value, ModelError> {
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    let value = StrictJsonValue::deserialize(&mut deserializer)
        .map_err(|error| ModelError::new(ErrorCode::InvalidJson, error.to_string()))?;
    deserializer
        .end()
        .map_err(|error| ModelError::new(ErrorCode::InvalidJson, error.to_string()))?;
    Ok(value.0)
}

struct StrictJsonValue(Value);

impl<'de> Deserialize<'de> for StrictJsonValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(StrictJsonVisitor).map(Self)
    }
}

struct StrictJsonVisitor;

impl<'de> Visitor<'de> for StrictJsonVisitor {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON value with unique object keys")
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(Value::Null)
    }

    fn visit_bool<E>(self, value: bool) -> Result<Self::Value, E> {
        Ok(Value::Bool(value))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E> {
        Ok(Value::Number(value.into()))
    }

    fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E> {
        Ok(Value::Number(value.into()))
    }

    fn visit_f64<E>(self, value: f64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        serde_json::Number::from_f64(value)
            .map(Value::Number)
            .ok_or_else(|| de::Error::custom("JSON number must be finite"))
    }

    fn visit_str<E>(self, value: &str) -> Result<Self::Value, E> {
        Ok(Value::String(value.to_owned()))
    }

    fn visit_string<E>(self, value: String) -> Result<Self::Value, E> {
        Ok(Value::String(value))
    }

    fn visit_seq<A>(self, mut sequence: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let mut values = Vec::new();
        while let Some(value) = sequence.next_element::<StrictJsonValue>()? {
            values.push(value.0);
        }
        Ok(Value::Array(values))
    }

    fn visit_map<A>(self, mut object: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut values = serde_json::Map::new();
        while let Some(key) = object.next_key::<String>()? {
            if values.contains_key(&key) {
                return Err(de::Error::custom("duplicate JSON object key"));
            }
            let value = object.next_value::<StrictJsonValue>()?;
            values.insert(key, value.0);
        }
        Ok(Value::Object(values))
    }
}

/// A sealed ContentRef V1 descriptor for fixed-size raw content chunks.
///
/// This validates representation and chunk arithmetic, not content bytes or
/// authority. A nonempty descriptor's digest must be checked against the full
/// content by its reader; it cannot authenticate an arbitrary chunk on its own.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ContentRefV1 {
    version: u64,
    digest: Sha256Digest,
    byte_length: u64,
    chunk_bytes: u64,
    chunk_count: u64,
}

impl ContentRefV1 {
    pub fn new(digest: Sha256Digest, byte_length: u64) -> Result<Self, ModelError> {
        if byte_length == 0 && digest.as_str() != EMPTY_CONTENT_DIGEST {
            return Err(ModelError::at(
                ErrorCode::InvalidDigest,
                JsonPointer::field("digest"),
                "empty content must use the SHA-256 digest of empty bytes",
            ));
        }
        // Adding a rounded-up byte length would overflow at u64::MAX. The
        // fixed chunk size leaves room for this possible one-count increment.
        let chunk_count =
            byte_length / CONTENT_CHUNK_BYTES + u64::from(byte_length % CONTENT_CHUNK_BYTES != 0);
        Ok(Self {
            version: 1,
            digest,
            byte_length,
            chunk_bytes: CONTENT_CHUNK_BYTES,
            chunk_count,
        })
    }

    /// Decodes original JSON bytes, rejecting duplicate decoded keys.
    pub fn from_json(bytes: &[u8]) -> Result<Self, ModelError> {
        Self::from_value(parse_json_strict(bytes)?)
    }

    /// Checks an already parsed object. Duplicate keys discarded by an earlier
    /// parser cannot be recovered here; use `from_json` for raw input.
    pub fn from_value(value: Value) -> Result<Self, ModelError> {
        if !value.is_object() {
            return Err(ModelError::new(
                ErrorCode::InvalidWireShape,
                "ContentRef V1 must be a top-level JSON object",
            ));
        }
        let wire: ContentRefWire = serde_json::from_value(value)
            .map_err(|error| ModelError::new(ErrorCode::InvalidWireShape, error.to_string()))?;
        if wire.version != 1 {
            return Err(ModelError::at(
                ErrorCode::UnsupportedSchema,
                JsonPointer::field("version"),
                "ContentRef version must be 1",
            ));
        }
        if wire.chunk_bytes != CONTENT_CHUNK_BYTES {
            return Err(ModelError::at(
                ErrorCode::InvalidWireShape,
                JsonPointer::field("chunk_bytes"),
                "ContentRef V1 chunk_bytes must be 4194304",
            ));
        }
        let digest = Sha256Digest::new(wire.digest)
            .map_err(|error| error.prefix(JsonPointer::field("digest")))?;
        let content = Self::new(digest, wire.byte_length)?;
        if wire.chunk_count != content.chunk_count {
            return Err(ModelError::at(
                ErrorCode::InvalidWireShape,
                JsonPointer::field("chunk_count"),
                "ContentRef V1 chunk_count must match byte_length and chunk_bytes",
            ));
        }
        Ok(content)
    }

    pub fn digest(&self) -> &Sha256Digest {
        &self.digest
    }

    pub fn byte_length(&self) -> u64 {
        self.byte_length
    }

    pub fn chunk_bytes(&self) -> u64 {
        self.chunk_bytes
    }

    pub fn chunk_count(&self) -> u64 {
        self.chunk_count
    }

    /// Returns the exact byte length for a zero-based chunk ordinal.
    /// Empty content has no valid ordinal.
    pub fn chunk_length(&self, ordinal: u64) -> Result<u64, ModelError> {
        if ordinal >= self.chunk_count {
            return Err(ModelError::new(
                ErrorCode::InvalidWireShape,
                "chunk ordinal must be less than chunk_count",
            ));
        }
        let remainder = self.byte_length % CONTENT_CHUNK_BYTES;
        if ordinal == self.chunk_count - 1 && remainder != 0 {
            Ok(remainder)
        } else {
            Ok(CONTENT_CHUNK_BYTES)
        }
    }
}

impl ModelValue for ContentRefV1 {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ContentRefWire {
    version: u64,
    digest: String,
    byte_length: u64,
    chunk_bytes: u64,
    chunk_count: u64,
}

/// Canonical JSON V1 bytes supplied as a declaration's semantic projection.
///
/// ```compile_fail
/// let _ = keelume_model::canonical::CanonicalJson(b"not json".to_vec());
/// ```
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CanonicalJson(Vec<u8>);

impl CanonicalJson {
    pub fn new(bytes: Vec<u8>) -> Result<Self, ModelError> {
        let value: Value = serde_json::from_slice(&bytes).map_err(|error| {
            ModelError::new(ErrorCode::InvalidCanonicalPayload, error.to_string())
        })?;
        let matches = canonical_json_value_matches_v1(&value, &bytes).map_err(|error| {
            ModelError::new(ErrorCode::InvalidCanonicalPayload, error.to_string())
        })?;
        if !matches {
            return Err(ModelError::new(
                ErrorCode::InvalidCanonicalPayload,
                "JSON input is not Canonical JSON V1",
            ));
        }
        Ok(Self(bytes))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// Canonical JSON V1 object bytes used as an action-specific event payload.
///
/// ```compile_fail
/// let _ = keelume_model::canonical::CanonicalPayload {
///     bytes: b"not json".to_vec(),
///     value: serde_json::json!({}),
/// };
/// ```
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CanonicalPayload {
    bytes: Vec<u8>,
    value: Value,
}

impl CanonicalPayload {
    pub fn new(bytes: Vec<u8>) -> Result<Self, ModelError> {
        let value: Value = serde_json::from_slice(&bytes).map_err(|error| {
            ModelError::new(ErrorCode::InvalidCanonicalPayload, error.to_string())
        })?;
        if !value.is_object() {
            return Err(ModelError::new(
                ErrorCode::InvalidCanonicalPayload,
                "event payload must be a top-level JSON object",
            ));
        }
        let matches = canonical_json_value_matches_v1(&value, &bytes).map_err(|error| {
            ModelError::new(ErrorCode::InvalidCanonicalPayload, error.to_string())
        })?;
        if !matches {
            return Err(ModelError::new(
                ErrorCode::InvalidCanonicalPayload,
                "event payload is not Canonical JSON V1",
            ));
        }
        Ok(Self { bytes, value })
    }

    /// Encodes an already parsed value with the existing Canonical JSON V1
    /// algorithm and retains canonical object ordering in the sealed value.
    /// This requires a top-level object and does not recover keys discarded
    /// by a non-strict parser; raw input must use its strict boundary.
    pub fn from_value(mut value: Value) -> Result<Self, ModelError> {
        let bytes = canonicalize_json_value_v1(&value)?;
        if !value.is_object() {
            return Err(ModelError::new(
                ErrorCode::InvalidCanonicalPayload,
                "event payload must be a top-level JSON object",
            ));
        }
        // Match the value obtained by parsing canonical bytes, including
        // objects nested in arrays. Keep validation and its first error above.
        value.sort_all_objects();
        Ok(Self { bytes, value })
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Borrows the value sealed together with the canonical bytes.
    pub fn as_value(&self) -> &Value {
        &self.value
    }

    /// Returns a detached JSON value without exposing mutable canonical bytes.
    pub fn value(&self) -> Value {
        self.value.clone()
    }
}

impl Serialize for CanonicalPayload {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        self.value.serialize(serializer)
    }
}

/// Canonical JSON V1 encoding for validated model values.
pub trait ModelValue: Serialize {
    fn to_canonical_json_v1(&self) -> Result<Vec<u8>, ModelError> {
        let value = serde_json::to_value(self).map_err(|error| {
            ModelError::new(
                ErrorCode::InvalidWireShape,
                format!("validated model value could not be represented as JSON: {error}"),
            )
        })?;
        canonicalize_json_value_v1(&value)
    }
}

/// Canonicalizes a non-domain JSON value according to the V1 byte algorithm.
///
/// This is intentionally a low-level probe and does not validate a domain schema.
pub fn canonicalize_json_value_v1(value: &Value) -> Result<Vec<u8>, ModelError> {
    let mut output = Vec::new();
    encode_value(value, &mut CanonicalOutput::Buffer(&mut output))?;
    Ok(output)
}

/// Compares the complete V1 encoding with original bytes without allocating a
/// second encoding buffer. This is not raw JSON parsing or domain validation.
/// Even after a byte mismatch, all values are visited in canonical order so
/// the encoder's first validation error and JSON pointer remain unchanged.
pub fn canonical_json_value_matches_v1(value: &Value, bytes: &[u8]) -> Result<bool, ModelError> {
    let mut output = CanonicalOutput::Compare {
        remaining: bytes,
        equal: true,
    };
    encode_value(value, &mut output)?;
    match output {
        CanonicalOutput::Compare { remaining, equal } => Ok(equal && remaining.is_empty()),
        CanonicalOutput::Buffer(_) => unreachable!("comparison uses the comparison output"),
    }
}

// One encoder owns the byte grammar and error order. Only its output destination
// differs; neither destination can skip semantic validation or sort differently.
enum CanonicalOutput<'a> {
    Buffer(&'a mut Vec<u8>),
    Compare { remaining: &'a [u8], equal: bool },
}

impl CanonicalOutput<'_> {
    fn push(&mut self, byte: u8) {
        self.extend_from_slice(&[byte]);
    }

    fn extend_from_slice(&mut self, bytes: &[u8]) {
        match self {
            Self::Buffer(output) => output.extend_from_slice(bytes),
            Self::Compare { remaining, equal } => {
                if *equal {
                    if let Some(rest) = remaining.strip_prefix(bytes) {
                        *remaining = rest;
                    } else {
                        *equal = false;
                    }
                }
            }
        }
    }
}

fn encode_value(value: &Value, output: &mut CanonicalOutput<'_>) -> Result<(), ModelError> {
    match value {
        Value::Null => output.extend_from_slice(b"null"),
        Value::Bool(boolean) => output.extend_from_slice(if *boolean { b"true" } else { b"false" }),
        Value::Number(number) => {
            if let Some(integer) = number.as_i64() {
                output.extend_from_slice(integer.to_string().as_bytes());
            } else if let Some(integer) = number.as_u64() {
                output.extend_from_slice(integer.to_string().as_bytes());
            } else {
                return Err(ModelError::new(
                    ErrorCode::UnsupportedNumber,
                    "canonical JSON V1 does not support floating-point numbers",
                ));
            }
        }
        Value::String(string) => encode_string(string, output),
        Value::Array(values) => {
            output.push(b'[');
            for (index, item) in values.iter().enumerate() {
                if index != 0 {
                    output.push(b',');
                }
                // Successful encoding has no diagnostic path to construct.
                encode_value(item, output)
                    .map_err(|error| error.prefix(JsonPointer::index(index)))?;
            }
            output.push(b']');
        }
        Value::Object(object) => {
            output.push(b'{');
            let mut entries = object.iter().collect::<Vec<_>>();
            entries.sort_unstable_by(|(left, _), (right, _)| left.as_bytes().cmp(right.as_bytes()));
            for (index, (key, item)) in entries.into_iter().enumerate() {
                if index != 0 {
                    output.push(b',');
                }
                encode_string(key, output);
                output.push(b':');
                encode_value(item, output)
                    .map_err(|error| error.prefix(JsonPointer::field(key)))?;
            }
            output.push(b'}');
        }
    }
    Ok(())
}

fn encode_string(value: &str, output: &mut CanonicalOutput<'_>) {
    output.push(b'"');
    for character in value.chars() {
        match character {
            '"' => output.extend_from_slice(br#"\""#),
            '\\' => output.extend_from_slice(br#"\\"#),
            '\u{0008}' => output.extend_from_slice(br#"\b"#),
            '\t' => output.extend_from_slice(br#"\t"#),
            '\n' => output.extend_from_slice(br#"\n"#),
            '\u{000c}' => output.extend_from_slice(br#"\f"#),
            '\r' => output.extend_from_slice(br#"\r"#),
            control if control <= '\u{001f}' => {
                let escaped = format!("\\u{:04x}", control as u32);
                output.extend_from_slice(escaped.as_bytes());
            }
            other => {
                let mut buffer = [0; 4];
                output.extend_from_slice(other.encode_utf8(&mut buffer).as_bytes());
            }
        }
    }
    output.push(b'"');
}
