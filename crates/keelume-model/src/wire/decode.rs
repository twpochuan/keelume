//! Resource and version checks shared by all versioned JSON entry points.
use alloc::{collections::BTreeSet, string::String};
use core::fmt;
use serde::de::{self, DeserializeOwned, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde_json::Deserializer;

pub const MAX_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_DEPTH: usize = 128;

#[derive(Debug, Eq, PartialEq)]
pub enum DecodeError {
    SizeLimit,
    DepthLimit,
    DuplicateKey,
    InvalidVersion,
    UnsupportedVersion,
    InvalidDocument,
}

impl DecodeError {
    pub const fn code(&self) -> &'static str {
        match self {
            Self::SizeLimit => "wire_size_limit",
            Self::DepthLimit => "wire_depth_limit",
            Self::DuplicateKey => "duplicate_key",
            Self::InvalidVersion => "invalid_schema_version",
            Self::UnsupportedVersion => "unsupported_schema_version",
            Self::InvalidDocument => "invalid_document",
        }
    }
}

#[derive(Default)]
struct Envelope {
    version: Option<u64>,
    fault: Option<DecodeError>,
}

// Walk the raw stream so duplicate names cannot be erased by a JSON Value map.
struct Node<'a> {
    envelope: &'a mut Envelope,
    parents: usize,
}

impl Node<'_> {
    fn container<E: de::Error>(&mut self) -> Result<(), E> {
        if self.parents >= MAX_DEPTH {
            self.envelope.fault = Some(DecodeError::DepthLimit);
            return Err(E::custom("container limit"));
        }
        Ok(())
    }

    fn child(&mut self) -> Node<'_> {
        Node {
            envelope: self.envelope,
            parents: self.parents + 1,
        }
    }
}

impl<'de> DeserializeSeed<'de> for Node<'_> {
    type Value = Option<u64>;

    fn deserialize<D: de::Deserializer<'de>>(self, input: D) -> Result<Self::Value, D::Error> {
        input.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Node<'_> {
    type Value = Option<u64>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_map<M: MapAccess<'de>>(mut self, mut map: M) -> Result<Self::Value, M::Error> {
        self.container()?;
        let mut keys = BTreeSet::new();
        while let Some(key) = map.next_key::<String>()? {
            let is_version = self.parents == 0 && key == "schema_version";
            if !keys.insert(key) {
                self.envelope.fault = Some(DecodeError::DuplicateKey);
                return Err(de::Error::custom("duplicate key"));
            }
            let number = map.next_value_seed(self.child())?;
            if is_version {
                self.envelope.version = number;
            }
        }
        Ok(None)
    }

    fn visit_seq<S: SeqAccess<'de>>(mut self, mut seq: S) -> Result<Self::Value, S::Error> {
        self.container()?;
        while seq.next_element_seed(self.child())?.is_some() {}
        Ok(None)
    }

    fn visit_u64<E>(self, n: u64) -> Result<Self::Value, E> {
        Ok(Some(n))
    }
    fn visit_i64<E>(self, _n: i64) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_f64<E>(self, _n: f64) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_bool<E>(self, _v: bool) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_str<E>(self, _v: &str) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(None)
    }
}

pub(super) fn read<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, DecodeError> {
    if bytes.len() > MAX_BYTES {
        return Err(DecodeError::SizeLimit);
    }
    let mut reader = Deserializer::from_slice(bytes);
    // Count exactly 128 containers, root included. Child traversal enforces this bound.
    reader.disable_recursion_limit();
    let mut envelope = Envelope::default();
    let root = Node {
        envelope: &mut envelope,
        parents: 0,
    };
    if root.deserialize(&mut reader).is_err() || reader.end().is_err() {
        return Err(envelope.fault.unwrap_or(DecodeError::InvalidDocument));
    }
    match envelope.version {
        Some(1) => (),
        Some(_) => return Err(DecodeError::UnsupportedVersion),
        None => return Err(DecodeError::InvalidVersion),
    }
    let mut reader = Deserializer::from_slice(bytes);
    reader.disable_recursion_limit();
    T::deserialize(&mut reader).map_err(|_| DecodeError::InvalidDocument)
}
