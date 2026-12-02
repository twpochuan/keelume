//! Data shared by controlled-save observation and Attempt policy.
//!
//! These are facts, not grants. The Git boundary validates the complete index
//! original; wire consumers must reacquire/validate facts before using them.

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use std::{ops::Deref, sync::Arc};

/// Immutable save bytes. Cloning shares content, not path roles or authority.
/// The external package emits each content object only once.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SaveBytesV1(Arc<[u8]>);

impl From<Vec<u8>> for SaveBytesV1 {
    fn from(bytes: Vec<u8>) -> Self {
        Self(bytes.into())
    }
}

impl Deref for SaveBytesV1 {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8]> for SaveBytesV1 {
    fn as_ref(&self) -> &[u8] {
        self
    }
}

impl Serialize for SaveBytesV1 {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&base64::engine::general_purpose::STANDARD.encode(self))
    }
}

impl<'de> Deserialize<'de> for SaveBytesV1 {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Bytes;
        impl serde::de::Visitor<'_> for Bytes {
            type Value = SaveBytesV1;
            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("canonical padded RFC4648 Base64")
            }
            fn visit_str<E: serde::de::Error>(self, text: &str) -> Result<Self::Value, E> {
                // Decode directly from the wire string: no second owned copy
                // of a potentially large Base64 original.
                base64::engine::general_purpose::STANDARD
                    .decode(text)
                    .map(SaveBytesV1::from)
                    .map_err(E::custom)
            }
        }
        deserializer.deserialize_str(Bytes)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SaveObjectFormatV1 {
    Sha1,
    Sha256,
}

impl SaveObjectFormatV1 {
    pub const fn oid_bytes(self) -> usize {
        match self {
            Self::Sha1 => 20,
            Self::Sha256 => 32,
        }
    }
}

/// Raw Git path and object bytes are intentional: an unrelated index entry
/// need not be a UTF-8 product path. No lossy conversion participates in P.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SaveIndexEntryV1 {
    #[serde(serialize_with = "save_base64")]
    pub path: Vec<u8>,
    pub stage: u8,
    pub mode: u32,
    #[serde(serialize_with = "save_base64")]
    pub object_id: Vec<u8>,
    pub assume_valid: bool,
    pub skip_worktree: bool,
    pub intent_to_add: bool,
}

/// P excludes stat and known disposable caches. Full resolve-undo bytes remain
/// included, even for a path which this save changes.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SaveIndexProjectionV1 {
    pub object_format: SaveObjectFormatV1,
    pub entries: Vec<SaveIndexEntryV1>,
    #[serde(serialize_with = "save_base64")]
    pub resolve_undo: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SaveTreeEntryV1 {
    pub mode: u32,
    #[serde(serialize_with = "save_base64")]
    pub object_id: Vec<u8>,
}

/// A fixed, sorted path delta. None denotes absence; it is not a mode-zero
/// placeholder object. Policy owns selection of paths and their new contents.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SaveIndexChangeV1 {
    #[serde(serialize_with = "save_base64")]
    pub path: Vec<u8>,
    pub after: Option<SaveTreeEntryV1>,
}

/// Exact selected environment values, including config-source selectors. Raw
/// OS bytes avoid silently replacing non-UTF-8 environment input.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SaveEnvironmentValueV1 {
    pub name: String,
    #[serde(serialize_with = "save_base64")]
    pub value: Vec<u8>,
}

/// B2's read/effect interpretation. This is not a host configuration change or
/// an authorization token. Known overrides are reapplied to each local child.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SaveGitEnvironmentV1 {
    pub executable: String,
    pub executable_identity: crate::workspace::FileIdentity,
    pub executable_sha256: crate::Sha256Digest,
    pub backend: String,
    pub backend_identity: crate::workspace::FileIdentity,
    pub backend_sha256: crate::Sha256Digest,
    #[serde(serialize_with = "save_base64")]
    pub version: Vec<u8>,
    pub environment: Vec<SaveEnvironmentValueV1>,
    #[serde(serialize_with = "save_base64")]
    pub config_with_origins: Vec<u8>,
    pub object_format: SaveObjectFormatV1,
    pub index_path: String,
    pub head_path: String,
    pub hook_path: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SaveObjectKindV1 {
    Blob,
    Tree,
    Commit,
}

impl SaveObjectKindV1 {
    pub const fn git_name(self) -> &'static str {
        match self {
            Self::Blob => "blob",
            Self::Tree => "tree",
            Self::Commit => "commit",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SaveObjectOriginalV1 {
    pub kind: SaveObjectKindV1,
    #[serde(serialize_with = "save_base64")]
    pub object_id: Vec<u8>,
    pub bytes: SaveBytesV1,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SaveHeadOriginalV1 {
    #[serde(serialize_with = "save_base64")]
    pub raw_head: Vec<u8>,
    pub symbolic_target: String,
    pub branch_path: String,
    pub commit: SaveObjectOriginalV1,
    /// Only ancestors of the observed paths. Untouched subtrees retain their
    /// OIDs; neither a recursive listing nor their bytes are needed here.
    pub tree_objects: Vec<SaveObjectOriginalV1>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SaveCommitIdentityV1 {
    pub name: String,
    pub email: String,
    pub seconds_since_epoch: u64,
    pub utc_offset_minutes: i16,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SaveCommitMetadataV1 {
    pub author: SaveCommitIdentityV1,
    pub committer: SaveCommitIdentityV1,
    /// The owner supplies the fixed message, including its semantic intent.
    #[serde(serialize_with = "save_base64")]
    pub message: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SavePathContentV1 {
    pub path: crate::RepoRelativePath,
    pub after: Option<SaveFileOriginalV1>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SaveReflogObservationV1 {
    pub byte_len: u64,
    pub sha256: crate::Sha256Digest,
    #[serde(serialize_with = "save_base64")]
    pub last_record: Vec<u8>,
}

/// Observations, never a recovery decision or a durable-success receipt.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SaveEffectObservationV1 {
    #[serde(serialize_with = "save_base64")]
    pub raw_head: Vec<u8>,
    pub symbolic_target: String,
    #[serde(serialize_with = "save_base64")]
    pub branch_oid: Vec<u8>,
    pub index: SaveIndexProjectionV1,
    pub index_lock: Option<Vec<u8>>,
    pub head_lock: Option<Vec<u8>>,
    pub branch_lock: Option<Vec<u8>>,
    pub head_reflog: Option<SaveReflogObservationV1>,
    pub branch_reflog: Option<SaveReflogObservationV1>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SaveFileOriginalV1 {
    pub mode: u32,
    pub bytes: SaveBytesV1,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SaveTrackedOriginalV1 {
    pub mode: u32,
    pub object: SaveObjectOriginalV1,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SaveAttributeV1 {
    pub name: String,
    pub value: String,
}

/// Effective clean-conversion facts interpreted by Git from the captured
/// configuration/attributes and raw W. Attempt decides supported save policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SaveConversionV1 {
    ExternalFilter,
    WorkingTreeEncoding,
    Ident,
    LineEndings,
    UnknownInterpretation,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SavePathConversionV1 {
    pub path: crate::RepoRelativePath,
    pub required: Vec<SaveConversionV1>,
}

/// None is observed absence, not an empty blob. Conversion facts come from
/// Git check-attr plus SaveGitEnvironmentV1's effective config/origins.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SavePathOriginalV1 {
    pub path: crate::RepoRelativePath,
    pub head: Option<SaveTrackedOriginalV1>,
    pub index: Option<SaveTrackedOriginalV1>,
    pub worktree: Option<SaveFileOriginalV1>,
    pub attributes: Vec<SaveAttributeV1>,
}

/// Self-contained external data, not a checked acquisition or save admission.
/// Repository and format scope the unique (kind, OID) table. Path references
/// deliberately keep H/I/W and mode separate even when their content is equal.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SaveOriginalPackageV1 {
    pub schema_version: u32,
    pub repository: SaveRepositoryIdentityV1,
    pub environment: SaveGitEnvironmentV1,
    pub raw_index: SaveBytesV1,
    pub head: SaveHeadReferenceV1,
    pub objects: Vec<SaveObjectOriginalV1>,
    pub paths: Vec<SavePathReferenceV1>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SaveRepositoryIdentityV1 {
    pub root: String,
    pub root_identity: crate::workspace::FileIdentity,
    pub git_dir: String,
    pub git_dir_identity: crate::workspace::FileIdentity,
    pub common_dir: String,
    pub common_dir_identity: crate::workspace::FileIdentity,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SaveHeadReferenceV1 {
    pub raw_head: SaveBytesV1,
    pub symbolic_target: String,
    pub branch_path: String,
    #[serde(serialize_with = "save_base64")]
    pub commit_id: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SavePathReferenceV1 {
    pub path: crate::RepoRelativePath,
    pub head: Option<SaveTreeEntryV1>,
    pub index: Option<SaveTreeEntryV1>,
    pub worktree: Option<SaveTreeEntryV1>,
    pub attributes: Vec<SaveAttributeV1>,
}

impl SaveOriginalPackageV1 {
    /// Structural wire decoding only. Git must verify hashes, index framing,
    /// graph/path correspondence and repository interpretation before use.
    pub fn from_value(value: &serde_json::Value) -> Result<Self, crate::ModelError> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Identity {
            device: u64,
            inode: u64,
        }
        impl From<Identity> for crate::workspace::FileIdentity {
            fn from(value: Identity) -> Self {
                Self {
                    device: value.device,
                    inode: value.inode,
                }
            }
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Repository {
            root: String,
            root_identity: Identity,
            git_dir: String,
            git_dir_identity: Identity,
            common_dir: String,
            common_dir_identity: Identity,
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct EnvironmentValue {
            name: String,
            value: SaveBytesV1,
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Environment {
            executable: String,
            executable_identity: Identity,
            executable_sha256: String,
            backend: String,
            backend_identity: Identity,
            backend_sha256: String,
            version: SaveBytesV1,
            environment: Vec<EnvironmentValue>,
            config_with_origins: SaveBytesV1,
            object_format: String,
            index_path: String,
            head_path: String,
            hook_path: String,
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Head {
            raw_head: SaveBytesV1,
            symbolic_target: String,
            branch_path: String,
            commit_id: SaveBytesV1,
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Object {
            kind: String,
            object_id: SaveBytesV1,
            bytes: SaveBytesV1,
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Entry {
            mode: u32,
            object_id: SaveBytesV1,
        }
        fn entry(value: Option<Entry>) -> Option<SaveTreeEntryV1> {
            value.map(|entry| SaveTreeEntryV1 {
                mode: entry.mode,
                object_id: entry.object_id.to_vec(),
            })
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Attribute {
            name: String,
            value: String,
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Path {
            path: String,
            // Required nullable fields: omission is not observed absence.
            head: serde_json::Value,
            index: serde_json::Value,
            worktree: serde_json::Value,
            attributes: Vec<Attribute>,
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Package {
            schema_version: u32,
            repository: Repository,
            environment: Environment,
            raw_index: SaveBytesV1,
            head: Head,
            objects: Vec<Object>,
            paths: Vec<Path>,
        }
        let bad = |detail: &str| crate::ModelError::new(crate::ErrorCode::InvalidWireShape, detail);
        let raw = Package::deserialize(value).map_err(|error| bad(&error.to_string()))?;
        if raw.schema_version != 1 {
            return Err(bad("unsupported original package version"));
        }
        let format = match raw.environment.object_format.as_str() {
            "sha1" => SaveObjectFormatV1::Sha1,
            "sha256" => SaveObjectFormatV1::Sha256,
            _ => return Err(bad("unsupported save object format")),
        };
        let objects = raw
            .objects
            .into_iter()
            .map(|object| {
                let kind = match object.kind.as_str() {
                    "blob" => SaveObjectKindV1::Blob,
                    "tree" => SaveObjectKindV1::Tree,
                    "commit" => SaveObjectKindV1::Commit,
                    _ => return Err(bad("unsupported save object kind")),
                };
                Ok(SaveObjectOriginalV1 {
                    kind,
                    object_id: object.object_id.to_vec(),
                    bytes: object.bytes,
                })
            })
            .collect::<Result<Vec<_>, crate::ModelError>>()?;
        let paths = raw
            .paths
            .into_iter()
            .map(|path| {
                let decode = |v: &serde_json::Value| {
                    Option::<Entry>::deserialize(v)
                        .map(entry)
                        .map_err(|error| bad(&error.to_string()))
                };
                Ok(SavePathReferenceV1 {
                    path: crate::RepoRelativePath::new(path.path)?,
                    head: decode(&path.head)?,
                    index: decode(&path.index)?,
                    worktree: decode(&path.worktree)?,
                    attributes: path
                        .attributes
                        .into_iter()
                        .map(|a| SaveAttributeV1 {
                            name: a.name,
                            value: a.value,
                        })
                        .collect(),
                })
            })
            .collect::<Result<Vec<_>, crate::ModelError>>()?;
        let env = raw.environment;
        Ok(Self {
            schema_version: 1,
            repository: SaveRepositoryIdentityV1 {
                root: raw.repository.root,
                root_identity: raw.repository.root_identity.into(),
                git_dir: raw.repository.git_dir,
                git_dir_identity: raw.repository.git_dir_identity.into(),
                common_dir: raw.repository.common_dir,
                common_dir_identity: raw.repository.common_dir_identity.into(),
            },
            environment: SaveGitEnvironmentV1 {
                executable: env.executable,
                executable_identity: env.executable_identity.into(),
                executable_sha256: crate::Sha256Digest::new(env.executable_sha256)?,
                backend: env.backend,
                backend_identity: env.backend_identity.into(),
                backend_sha256: crate::Sha256Digest::new(env.backend_sha256)?,
                version: env.version.to_vec(),
                config_with_origins: env.config_with_origins.to_vec(),
                environment: env
                    .environment
                    .into_iter()
                    .map(|v| SaveEnvironmentValueV1 {
                        name: v.name,
                        value: v.value.to_vec(),
                    })
                    .collect(),
                object_format: format,
                index_path: env.index_path,
                head_path: env.head_path,
                hook_path: env.hook_path,
            },
            raw_index: raw.raw_index,
            head: SaveHeadReferenceV1 {
                raw_head: raw.head.raw_head,
                symbolic_target: raw.head.symbolic_target,
                branch_path: raw.head.branch_path,
                commit_id: raw.head.commit_id.to_vec(),
            },
            objects,
            paths,
        })
    }
}

fn save_base64<S: serde::Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&base64::engine::general_purpose::STANDARD.encode(bytes))
}

#[test]
fn save_bytes_are_canonical_and_shared() {
    for (bytes, text) in [
        (b"".as_slice(), ""),
        (b"f", "Zg=="),
        (b"fo", "Zm8="),
        (b"foo", "Zm9v"),
    ] {
        let original = SaveBytesV1::from(bytes.to_vec());
        let clone = original.clone();
        assert!(Arc::ptr_eq(&original.0, &clone.0));
        assert_eq!(
            serde_json::to_string(&original).unwrap(),
            format!("\"{text}\"")
        );
        assert_eq!(
            serde_json::from_str::<SaveBytesV1>(&format!("\"{text}\"")).unwrap(),
            original
        );
    }
    for text in [
        "Zg", "Zg=", "Zh==", "Zm9=", "Zg===", " Zg==", "Zg==\n", "_w==", "-w==",
    ] {
        assert!(
            serde_json::from_str::<SaveBytesV1>(&serde_json::to_string(text).unwrap()).is_err(),
            "{text:?}"
        );
    }
}
