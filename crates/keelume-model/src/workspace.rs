//! Workspace observations shared by I/O owners and pure lifecycle decisions.
//!
//! These values are metadata snapshots, not validated workspace authority.
//! Filesystem acquisition and freshness checks stay with their I/O owners.

use serde::{Deserialize, Deserializer, Serialize};

use crate::{RepoRelativePath, Sha256Digest};

/// Current workspace observations used by pure lifecycle freshness policies.
/// These values are neither an authority handle nor a claim of fresh I/O.
/// Application obtains them at the existing workspace observation point.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CapsuleWorkspaceFactsV1 {
    pub binding: crate::WorkspaceBinding,
    pub canonical_root_identity: FileIdentity,
    pub implementation_root_identity: FileIdentity,
    pub implementation_git_dir: String,
    pub implementation_git_dir_identity: FileIdentity,
    pub common_dir_identity: FileIdentity,
    pub durable_mount: Option<AttemptDurableMountV1>,
}

/// Digests of the observed five-role binding and its shared Git common directory.
/// New Stage receipts also bind the canonical role separately for linked-worktree
/// handoff. Older durable receipts retain their original wire fields and root.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AttemptDurableMountV1 {
    pub roots_digest: Sha256Digest,
    pub common_dir_digest: Sha256Digest,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub canonical_checkout_digest: Option<Sha256Digest>,
    /// Qualified volume and inode, independent of location. Used for exclusion only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub common_dir_object_digest: Option<Sha256Digest>,
    /// Preserved for the prior producer's explicitly confirmed full workspace.
    pub legacy_device: Option<u64>,
}

/// Unix device/inode identity for a root or Git directory.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
pub struct FileIdentity {
    pub device: u64,
    pub inode: u64,
}

/// Identity and mutation-sensitive metadata for the worktree index.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize)]
pub struct FileStamp {
    pub identity: FileIdentity,
    pub len: u64,
    pub modified_ns: u128,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TextContentFactsV1 {
    #[serde(deserialize_with = "deserialize_text_digest")]
    pub sha256: Sha256Digest,
    pub byte_length: u64,
    pub utf8: bool,
    pub nul_free: bool,
}

fn deserialize_text_digest<'de, D: Deserializer<'de>>(input: D) -> Result<Sha256Digest, D::Error> {
    Sha256Digest::new(String::deserialize(input)?).map_err(serde::de::Error::custom)
}

/// The ordinary permission/special bits are retained in mode (07777).
/// Opaque ACL and xattr originals stay in the Store's observation handle.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TextFileStampV1 {
    pub identity: FileIdentity,
    pub byte_length: u64,
    pub mode: u32,
    pub owner: u32,
    pub group: u32,
    pub links: u64,
    pub modified: (i64, i64),
    pub changed: (i64, i64),
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TextTargetStateV1 {
    Absent,
    Regular {
        stamp: TextFileStampV1,
        content: TextContentFactsV1,
    },
    Other,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct TextTargetFactsV1 {
    pub root_identity: FileIdentity,
    pub path: RepoRelativePath,
    pub state: TextTargetStateV1,
}

/// Four single-file workspace operations. The caller declares its own identity.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WorkspaceEditActionV1 {
    Create {
        text: String,
    },
    Replace {
        old_text: String,
        new_text: String,
    },
    Remove {
        expected_content_sha256: crate::Sha256Digest,
    },
    Move {
        destination: crate::RepoRelativePath,
        expected_content_sha256: crate::Sha256Digest,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkspaceEditV1 {
    pub generation_id: crate::GenerationId,
    pub actor_reference: crate::DeclaredRef,
    pub attempt_id: crate::AttemptId,
    pub operation_id: crate::Sha256Digest,
    pub path: crate::RepoRelativePath,
    pub action: WorkspaceEditActionV1,
}

/// Closed effects for true unlink and inode-preserving no-replace rename.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WorkspaceFileEffectV1 {
    Remove {
        expected_source: TextTargetFactsV1,
    },
    Move {
        expected_source: TextTargetFactsV1,
        expected_destination: TextTargetFactsV1,
        /// Exact missing ancestors, with CreateMissing semantics only.
        create_missing_directories: Vec<crate::RepoRelativePath>,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceFileInspectionStateV1 {
    Before,
    After,
    Third,
    Unknown,
}
