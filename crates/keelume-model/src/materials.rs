//! Shared observations and closed text-publication values for material consumers.
//! These values carry facts and proposed effects; they confer no filesystem authority.

use serde::{Deserialize, Serialize};

use crate::workspace::{FileIdentity, TextContentFactsV1, TextTargetFactsV1, TextTargetStateV1};
use crate::{ErrorCode, GenerationId, GitCommitId, ModelError, RepoRelativePath, Sha256Digest};

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum HookModeV1 {
    Governed,
    MaterialsTextV1,
    DenyMaterials,
}

impl HookModeV1 {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Governed => "governed",
            Self::MaterialsTextV1 => "materials-text-v1",
            Self::DenyMaterials => "deny-materials",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MaterialKindV1 {
    Draft,
    Work,
    Report,
    Preferences,
    Evidence,
    Operations,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", content = "material", rename_all = "snake_case")]
pub enum MaterialPathClassV1 {
    Outside,
    Container(Option<MaterialKindV1>),
    Item(MaterialKindV1),
    Unknown,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MaterialWriteActionV1 {
    Create,
    Replace {
        expected_content_sha256: Sha256Digest,
    },
}

/// Host selection remains in the App envelope. Its complete canonical bytes,
/// including host, are independently bound by the publication request digest.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct MaterialWriteV1 {
    operation_id: Sha256Digest,
    path: RepoRelativePath,
    action: MaterialWriteActionV1,
    text: String,
}

impl MaterialWriteV1 {
    pub fn new(
        operation_id: Sha256Digest,
        path: RepoRelativePath,
        action: MaterialWriteActionV1,
        text: String,
    ) -> Result<Self, ModelError> {
        if text.contains('\0') {
            return Err(ModelError::new(
                ErrorCode::InvalidText,
                "material text contains NUL",
            ));
        }
        Ok(Self {
            operation_id,
            path,
            action,
            text,
        })
    }

    pub fn operation_id(&self) -> &Sha256Digest {
        &self.operation_id
    }
    pub fn path(&self) -> &RepoRelativePath {
        &self.path
    }
    pub fn action(&self) -> &MaterialWriteActionV1 {
        &self.action
    }
    pub fn text(&self) -> &str {
        &self.text
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MaterialGitReadV1 {
    Path { path: RepoRelativePath },
    ReportName { path: RepoRelativePath },
}

impl MaterialGitReadV1 {
    pub fn path(&self) -> &RepoRelativePath {
        match self {
            Self::Path { path } | Self::ReportName { path } => path,
        }
    }

    pub fn needs_head_name(&self) -> bool {
        matches!(self, Self::ReportName { .. })
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MaterialHeadNameV1 {
    NotRequested,
    Unborn,
    Absent { commit: GitCommitId },
    Present { commit: GitCommitId, mode: u32 },
}

/// Whether the literal path contains an ASCII case variant of a reserved name.
/// This format fact does not establish filesystem case behavior or admission.
pub fn has_ascii_reserved_name_variant(path: &RepoRelativePath) -> bool {
    path.as_str()
        .split('/')
        .any(|part| part != ".git" && part.eq_ignore_ascii_case(".git"))
        || path.as_str().rsplit('/').next().is_some_and(|name| {
            (name != ".gitignore" && name.eq_ignore_ascii_case(".gitignore"))
                || (name != ".gitattributes" && name.eq_ignore_ascii_case(".gitattributes"))
        })
}

/// Select ASCII variants and dot-prefixed Unicode components for native facts.
pub fn requires_reserved_name_case(path: &RepoRelativePath) -> bool {
    has_ascii_reserved_name_variant(path)
        || path
            .as_str()
            .split('/')
            .any(|part| part.starts_with('.') && !part.is_ascii())
}

/// Fixed-control-name comparisons and relevant parent-namespace observations.
/// Sensitive covers the parents of names matching only when case is ignored.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MaterialReservedNameCaseV1 {
    NotRequired,
    /// Complete native case-insensitive comparison found no fixed control name.
    NoReservedNameMatch,
    /// Native case-sensitive comparison matched a fixed control name.
    ReservedNameMatch,
    Sensitive,
    Insensitive,
    Unknown,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct MaterialGitFactsV1 {
    pub root_identity: FileIdentity,
    pub path: RepoRelativePath,
    pub index_mode: Option<u32>,
    pub gitlink_ancestor: Option<RepoRelativePath>,
    pub head_name: MaterialHeadNameV1,
    pub reserved_name_case: MaterialReservedNameCaseV1,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TextPublicationOwnerV1 {
    Materials,
    WorkspaceEdit { generation_id: GenerationId },
}

/// A deterministic path proposal. The Engine must still authorize the complete
/// operation before Store can prepare its named effects through the App.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct TextPublicationFootprintV1 {
    pub owner: TextPublicationOwnerV1,
    pub root_identity: FileIdentity,
    pub operation_id: Sha256Digest,
    pub request_digest: Sha256Digest,
    pub target: RepoRelativePath,
    pub reservation: RepoRelativePath,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub root_volume_uuid: Option<String>,
    /// Exact address used by older writers on the current mount.
    #[serde(skip)]
    pub legacy_reservation: Option<RepoRelativePath>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct TextPublicationFactsV1 {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub root_volume_uuid: Option<String>,
    pub target: TextTargetFactsV1,
    pub missing_directories: Vec<RepoRelativePath>,
}

/// Closed create/replace effect for the two named text consumers. Reservation
/// children are exactly owner.json and result; metadata and I/O remain Store-owned.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct TextPublicationEffectV1 {
    pub footprint: TextPublicationFootprintV1,
    pub expected_target: TextTargetStateV1,
    pub result: TextContentFactsV1,
    pub create_missing_directories: Vec<RepoRelativePath>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MaterialWriteFactsV1 {
    pub canonical_root_identity: FileIdentity,
    pub publication: TextPublicationFactsV1,
    pub git: MaterialGitFactsV1,
}

/// Each entry represents a target in a fully parsed native call. Other denotes
/// a known named operation outside the text exception, including each move end.
/// Unknown or incomplete syntax must fail in the adapter before this value exists.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeTextActionV1 {
    Create,
    Update,
    Other,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeTextOperationV1 {
    pub path: RepoRelativePath,
    pub at_canonical_root: bool,
    pub action: NativeTextActionV1,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum NativeTextPreimageV1 {
    Absent,
    MatchedLocal {
        observed_content_sha256: Sha256Digest,
    },
    Unproven,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeDraftFactsV1 {
    pub target: TextTargetFactsV1,
    pub git: MaterialGitFactsV1,
    pub result: TextContentFactsV1,
    pub preimage: NativeTextPreimageV1,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeTextCallFactsV1 {
    pub canonical_root_identity: FileIdentity,
    pub operations: Vec<NativeTextOperationV1>,
    /// One observation per operation in the same order when draft facts are needed.
    pub drafts: Vec<NativeDraftFactsV1>,
}

/// Physical observations for an explicitly requested discard. Detailed target
/// before/after/third and stage diagnostics remain in the Store inspection.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TextPublicationCleanupSafetyV1 {
    /// Either a verified private reservation containing only the fixed regular
    /// single-link items, or an exactly observed empty reservation owned by the
    /// current OS account with bound root, parent, and directory identities.
    /// The empty case permits rmdir only, with no payload or ACL-repair effect.
    FixedItemsObserved,
    InFlight,
    Unresolved,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct TextPublicationDiscardFactsV1 {
    pub footprint: TextPublicationFootprintV1,
    pub observed_binding: Sha256Digest,
    pub cleanup_safety: TextPublicationCleanupSafetyV1,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct TextPublicationDiscardEffectV1 {
    pub footprint: TextPublicationFootprintV1,
    pub observed_binding: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MaterialDiscardFactsV1 {
    pub canonical_root_identity: FileIdentity,
    pub publication: TextPublicationDiscardFactsV1,
}
