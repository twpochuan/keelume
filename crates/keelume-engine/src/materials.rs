//! Pure material classification, text admission, and the two closed publication footprints.

use std::{collections::BTreeSet, fmt};

use keelume_model::materials::*;
use keelume_model::workspace::{
    FileIdentity, TextContentFactsV1, TextTargetFactsV1, TextTargetStateV1,
};
use keelume_model::{RepoRelativePath, Sha256Digest, canonicalize_json_value_v1};
use serde::Serialize;
use sha2::{Digest, Sha256};

/// Operator classifications apply to lines of one digest-bound original.
/// Gaps, absent classifications and private lines contribute no bytes.
#[derive(Clone, Debug, serde::Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DisclosureSection {
    pub first_line: usize,
    pub last_line: usize,
    #[serde(default)]
    pub classification: DisclosureClass,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DisclosureClass {
    Permitted,
    Private,
    #[default]
    Unclassified,
}

pub fn selected_disclosure_text(
    original: &str,
    sections: &[DisclosureSection],
    selected: Option<&[usize]>,
) -> std::result::Result<String, &'static str> {
    let lines: Vec<_> = original.split_inclusive('\n').collect();
    let mut previous = 0;
    let mut result = String::new();
    if let Some(indices) = selected
        && (indices.windows(2).any(|pair| pair[0] >= pair[1])
            || indices.iter().any(|index| {
                sections
                    .get(*index)
                    .is_none_or(|s| s.classification != DisclosureClass::Permitted)
            }))
    {
        return Err("choose distinct permitted sections in their original order");
    }
    for (index, section) in sections.iter().enumerate() {
        if section.first_line <= previous
            || section.last_line < section.first_line
            || section.last_line > lines.len()
        {
            return Err("classify ordered, non-overlapping lines of the observed original");
        }
        previous = section.last_line;
        if section.classification == DisclosureClass::Permitted
            && selected.is_none_or(|indices| indices.binary_search(&index).is_ok())
        {
            for line in &lines[section.first_line - 1..section.last_line] {
                result.push_str(line);
            }
        }
    }
    Ok(result)
}

const MATERIALS_ROOT: &str = ".keelume/materials";
const GIT_CONTROL_NEXT_STEP: &str = "Save ordinary material under an ordinary filename; use the normal Git-control decision and write entry for Git control files.";

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MaterialsErrorCodeV1 {
    MaterialsDenied,
    ModeRequired,
    InvalidPath,
    UnsupportedMaterial,
    GitControlPath,
    UnprovenReservedNameCase,
    UnsupportedAction,
    TargetMismatch,
    UnsafeTarget,
    InvalidText,
    PreimageMismatch,
    DraftTracked,
    ReportNameExists,
    GitFactsMissing,
    GitlinkBoundary,
    IncompleteNativeCall,
    UnprovenNativePreimage,
    InvalidFootprint,
    CleanupUnresolved,
}

impl MaterialsErrorCodeV1 {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MaterialsDenied => "materials_denied",
            Self::ModeRequired => "materials_mode_required",
            Self::InvalidPath => "materials_invalid_path",
            Self::UnsupportedMaterial => "materials_unsupported_kind",
            Self::GitControlPath => "materials_git_control_path",
            Self::UnprovenReservedNameCase => "materials_unproven_reserved_name_case",
            Self::UnsupportedAction => "materials_unsupported_action",
            Self::TargetMismatch => "materials_target_mismatch",
            Self::UnsafeTarget => "materials_unsafe_target",
            Self::InvalidText => "materials_invalid_text",
            Self::PreimageMismatch => "materials_preimage_mismatch",
            Self::DraftTracked => "materials_draft_tracked",
            Self::ReportNameExists => "materials_report_name_exists",
            Self::GitFactsMissing => "materials_git_facts_missing",
            Self::GitlinkBoundary => "materials_gitlink_boundary",
            Self::IncompleteNativeCall => "materials_incomplete_native_call",
            Self::UnprovenNativePreimage => "materials_unproven_native_preimage",
            Self::InvalidFootprint => "materials_invalid_footprint",
            Self::CleanupUnresolved => "materials_cleanup_unresolved",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct MaterialsErrorV1 {
    pub code: MaterialsErrorCodeV1,
    pub path: Option<RepoRelativePath>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_step: Option<&'static str>,
}

impl fmt::Display for MaterialsErrorV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.code.as_str())?;
        if let Some(path) = &self.path {
            write!(f, " at {}", path.as_str())?;
        }
        Ok(())
    }
}

impl std::error::Error for MaterialsErrorV1 {}

type Result<T> = std::result::Result<T, MaterialsErrorV1>;

fn denied(code: MaterialsErrorCodeV1, path: &RepoRelativePath) -> MaterialsErrorV1 {
    MaterialsErrorV1 {
        code,
        path: Some(path.clone()),
        next_step: (code == MaterialsErrorCodeV1::GitControlPath).then_some(GIT_CONTROL_NEXT_STEP),
    }
}

pub fn classify_material_path(path: &RepoRelativePath) -> MaterialPathClassV1 {
    use MaterialKindV1 as Kind;
    use MaterialPathClassV1 as Class;
    if path.as_str() == MATERIALS_ROOT {
        return Class::Container(None);
    }
    let Some(relative) = path.as_str().strip_prefix(".keelume/materials/") else {
        return Class::Outside;
    };
    if relative == "preferences.toml" {
        return Class::Item(Kind::Preferences);
    }
    let (root, leaf) = relative
        .split_once('/')
        .map_or((relative, None), |(root, leaf)| (root, Some(leaf)));
    let kind = match root {
        "drafts" => Kind::Draft,
        "work" => Kind::Work,
        "reports" => Kind::Report,
        "evidence" => Kind::Evidence,
        "operations" => Kind::Operations,
        _ => return Class::Unknown,
    };
    if leaf.is_some() {
        Class::Item(kind)
    } else {
        Class::Container(Some(kind))
    }
}

/// Namespace eligibility for an explicitly declared auxiliary directory rule.
/// The WorkPackage/Attempt owners still check the rule and actual observations.
pub fn is_auxiliary_material_directory(path: &RepoRelativePath) -> bool {
    !is_git_control_path(path)
        && (matches!(
            classify_material_path(path),
            MaterialPathClassV1::Container(Some(MaterialKindV1::Draft))
                | MaterialPathClassV1::Item(MaterialKindV1::Draft | MaterialKindV1::Evidence)
        ) || path.as_str() == ".keelume/materials/reports/reviews"
            || path
                .as_str()
                .starts_with(".keelume/materials/reports/reviews/"))
}

/// Proposes exact paths for observation and scope checks. This alone grants no effect.
pub fn text_publication_footprint(
    owner: TextPublicationOwnerV1,
    root_identity: FileIdentity,
    root_volume_uuid: Option<&str>,
    operation_id: &Sha256Digest,
    request_digest: &Sha256Digest,
    target: &RepoRelativePath,
) -> Result<TextPublicationFootprintV1> {
    require_path(target)?;
    let address = |domain: &str, root: serde_json::Value| -> Result<RepoRelativePath> {
        let input = serde_json::json!([domain, &owner, root, operation_id, request_digest, target]);
        let bytes = canonicalize_json_value_v1(&input)
            .map_err(|_| denied(MaterialsErrorCodeV1::InvalidFootprint, target))?;
        let key = hash(&bytes);
        let suffix = &key.as_str()[7..];
        let path = match &owner {
            TextPublicationOwnerV1::Materials => {
                format!(".keelume/materials/operations/text-{suffix}")
            }
            TextPublicationOwnerV1::WorkspaceEdit { .. } => {
                match target.as_str().rsplit_once('/') {
                    Some((parent, _)) => format!("{parent}/.keelume-text-{suffix}"),
                    None => format!(".keelume-text-{suffix}"),
                }
            }
        };
        RepoRelativePath::new(path)
            .map_err(|_| denied(MaterialsErrorCodeV1::InvalidFootprint, target))
    };
    let legacy = address(
        "keelume-text-publication/1",
        serde_json::json!(root_identity),
    )?;
    let (reservation, legacy_reservation) = match root_volume_uuid {
        Some(uuid) => (
            address(
                "keelume-text-publication/2",
                serde_json::json!([uuid, root_identity.inode]),
            )?,
            Some(legacy),
        ),
        None => (legacy, None),
    };
    Ok(TextPublicationFootprintV1 {
        owner,
        root_identity,
        operation_id: operation_id.clone(),
        request_digest: request_digest.clone(),
        target: target.clone(),
        reservation,
        root_volume_uuid: root_volume_uuid.map(str::to_owned),
        legacy_reservation,
    })
}

pub fn prepare_material_write(
    mode: HookModeV1,
    request: &MaterialWriteV1,
    original_request_digest: &Sha256Digest,
    facts: &MaterialWriteFactsV1,
) -> Result<TextPublicationEffectV1> {
    use MaterialsErrorCodeV1 as Code;
    let path = request.path();
    let kind = material_write_kind(mode, request)?;
    require_matching_facts(
        facts.canonical_root_identity,
        path,
        &facts.publication.target,
        &facts.git,
    )?;
    require_non_git_control_path(path, facts.git.reserved_name_case)?;
    require_text_target(path, &facts.publication.target.state)?;
    if kind == MaterialKindV1::Draft {
        require_draft(path, &facts.publication.target.state, &facts.git)?;
    }
    if kind == MaterialKindV1::Report {
        if facts.git.index_mode.is_some()
            || matches!(facts.git.head_name, MaterialHeadNameV1::Present { .. })
        {
            return Err(denied(Code::ReportNameExists, path));
        }
        if matches!(facts.git.head_name, MaterialHeadNameV1::NotRequested) {
            return Err(denied(Code::GitFactsMissing, path));
        }
    }
    match (request.action(), &facts.publication.target.state) {
        (MaterialWriteActionV1::Create, TextTargetStateV1::Absent) => {}
        (
            MaterialWriteActionV1::Replace {
                expected_content_sha256,
            },
            TextTargetStateV1::Regular { content, .. },
        ) if expected_content_sha256 == &content.sha256 => {}
        _ => return Err(denied(Code::PreimageMismatch, path)),
    }
    let footprint = text_publication_footprint(
        TextPublicationOwnerV1::Materials,
        facts.canonical_root_identity,
        facts.publication.root_volume_uuid.as_deref(),
        request.operation_id(),
        original_request_digest,
        path,
    )?;
    prepare_text_publication_effect(footprint, &facts.publication, request.text())
}

/// Shared closed-effect construction after the named caller's admission.
pub(crate) fn prepare_text_publication_effect(
    footprint: TextPublicationFootprintV1,
    facts: &TextPublicationFactsV1,
    text: &str,
) -> Result<TextPublicationEffectV1> {
    if facts.target.root_identity != footprint.root_identity
        || facts.target.path != footprint.target
    {
        return Err(denied(
            MaterialsErrorCodeV1::TargetMismatch,
            &footprint.target,
        ));
    }
    if text.contains('\0') {
        return Err(denied(MaterialsErrorCodeV1::InvalidText, &footprint.target));
    }
    let directories = checked_directories(&footprint, &facts.missing_directories)?;
    Ok(TextPublicationEffectV1 {
        footprint,
        expected_target: facts.target.state.clone(),
        result: TextContentFactsV1 {
            sha256: hash(text.as_bytes()),
            byte_length: text.len() as u64,
            utf8: true,
            nul_free: true,
        },
        create_missing_directories: directories,
    })
}

/// Authorizes exact reservation discard from current root and reservation facts.
/// Target-state diagnostics remain in the independent read-only inspection.
pub fn prepare_material_discard(
    mode: HookModeV1,
    original_request: &MaterialWriteV1,
    original_request_digest: &Sha256Digest,
    facts: &MaterialDiscardFactsV1,
) -> Result<TextPublicationDiscardEffectV1> {
    let path = original_request.path();
    material_write_kind(mode, original_request)?;
    let footprint = text_publication_footprint(
        TextPublicationOwnerV1::Materials,
        facts.canonical_root_identity,
        facts.publication.footprint.root_volume_uuid.as_deref(),
        original_request.operation_id(),
        original_request_digest,
        path,
    )?;
    if footprint != facts.publication.footprint {
        return Err(denied(MaterialsErrorCodeV1::InvalidFootprint, path));
    }
    if facts.publication.cleanup_safety != TextPublicationCleanupSafetyV1::FixedItemsObserved {
        return Err(denied(MaterialsErrorCodeV1::CleanupUnresolved, path));
    }
    Ok(TextPublicationDiscardEffectV1 {
        footprint,
        observed_binding: facts.publication.observed_binding.clone(),
    })
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum NativeGovernedReasonV1 {
    Mode,
    WholeCall,
    GitControlPath {
        path: RepoRelativePath,
        next_step: &'static str,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum NativeMaterialRouteV1 {
    NeedsDraftFacts,
    GovernedRequired { reason: NativeGovernedReasonV1 },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum NativeMaterialDecisionV1 {
    NoObjection,
    GovernedRequired { reason: NativeGovernedReasonV1 },
}

/// Run after complete payload parsing, before file/Git or ordinary lease acquisition.
pub fn native_material_route(
    mode: HookModeV1,
    operations: &[NativeTextOperationV1],
) -> Result<NativeMaterialRouteV1> {
    if operations.is_empty() {
        return Err(MaterialsErrorV1 {
            code: MaterialsErrorCodeV1::IncompleteNativeCall,
            path: None,
            next_step: None,
        });
    }
    for operation in operations {
        require_path(&operation.path)?;
        if mode == HookModeV1::DenyMaterials
            && operation.at_canonical_root
            && classify_material_path(&operation.path) != MaterialPathClassV1::Outside
        {
            return Err(denied(
                MaterialsErrorCodeV1::MaterialsDenied,
                &operation.path,
            ));
        }
    }
    if mode != HookModeV1::MaterialsTextV1 {
        return Ok(NativeMaterialRouteV1::GovernedRequired {
            reason: NativeGovernedReasonV1::Mode,
        });
    }
    if let Some(operation) = operations.iter().find(|operation| {
        operation.at_canonical_root
            && classify_material_path(&operation.path) != MaterialPathClassV1::Outside
            && is_git_control_path(&operation.path)
    }) {
        return Ok(NativeMaterialRouteV1::GovernedRequired {
            reason: NativeGovernedReasonV1::GitControlPath {
                path: operation.path.clone(),
                next_step: GIT_CONTROL_NEXT_STEP,
            },
        });
    }
    let all_drafts = operations.iter().all(|operation| {
        operation.at_canonical_root
            && classify_material_path(&operation.path)
                == MaterialPathClassV1::Item(MaterialKindV1::Draft)
            && matches!(
                operation.action,
                NativeTextActionV1::Create | NativeTextActionV1::Update
            )
    });
    if all_drafts {
        Ok(NativeMaterialRouteV1::NeedsDraftFacts)
    } else {
        Ok(NativeMaterialRouteV1::GovernedRequired {
            reason: NativeGovernedReasonV1::WholeCall,
        })
    }
}

pub fn decide_native_material_call(
    mode: HookModeV1,
    call: &NativeTextCallFactsV1,
) -> Result<NativeMaterialDecisionV1> {
    if let NativeMaterialRouteV1::GovernedRequired { reason } =
        native_material_route(mode, &call.operations)?
    {
        return Ok(NativeMaterialDecisionV1::GovernedRequired { reason });
    }
    if call.operations.len() != call.drafts.len() {
        return Err(MaterialsErrorV1 {
            code: MaterialsErrorCodeV1::IncompleteNativeCall,
            path: None,
            next_step: None,
        });
    }
    for (operation, facts) in call.operations.iter().zip(&call.drafts) {
        let path = &operation.path;
        require_matching_facts(
            call.canonical_root_identity,
            path,
            &facts.target,
            &facts.git,
        )?;
        if let Err(error) = require_non_git_control_path(path, facts.git.reserved_name_case) {
            if error.code == MaterialsErrorCodeV1::GitControlPath {
                return Ok(NativeMaterialDecisionV1::GovernedRequired {
                    reason: NativeGovernedReasonV1::GitControlPath {
                        path: path.clone(),
                        next_step: GIT_CONTROL_NEXT_STEP,
                    },
                });
            }
            return Err(error);
        }
    }
    for (operation, facts) in call.operations.iter().zip(&call.drafts) {
        let path = &operation.path;
        require_text_target(path, &facts.target.state)?;
        require_draft(path, &facts.target.state, &facts.git)?;
        require_text(path, &facts.result)?;
        match (&operation.action, &facts.target.state, &facts.preimage) {
            (
                NativeTextActionV1::Create,
                TextTargetStateV1::Absent,
                NativeTextPreimageV1::Absent,
            ) => {}
            (
                NativeTextActionV1::Update,
                TextTargetStateV1::Regular { content, .. },
                NativeTextPreimageV1::MatchedLocal {
                    observed_content_sha256,
                },
            ) if observed_content_sha256 == &content.sha256 => {}
            (_, _, NativeTextPreimageV1::Unproven) => {
                return Err(denied(MaterialsErrorCodeV1::UnprovenNativePreimage, path));
            }
            _ => return Err(denied(MaterialsErrorCodeV1::PreimageMismatch, path)),
        }
    }
    Ok(NativeMaterialDecisionV1::NoObjection)
}

pub fn material_write_kind(mode: HookModeV1, request: &MaterialWriteV1) -> Result<MaterialKindV1> {
    use MaterialsErrorCodeV1 as Code;
    let path = request.path();
    match mode {
        HookModeV1::MaterialsTextV1 => {}
        HookModeV1::Governed => return Err(denied(Code::ModeRequired, path)),
        HookModeV1::DenyMaterials => return Err(denied(Code::MaterialsDenied, path)),
    }
    let kind = material_read_kind(path)?;
    if kind == MaterialKindV1::Report && !matches!(request.action(), MaterialWriteActionV1::Create)
    {
        return Err(denied(Code::UnsupportedAction, path));
    }
    Ok(kind)
}

/// The existing four ordinary text-material kinds, without write mode/action admission.
/// A kind alone proves neither a readable physical target nor write permission.
pub fn material_read_kind(path: &RepoRelativePath) -> Result<MaterialKindV1> {
    use MaterialsErrorCodeV1 as Code;
    require_path(path)?;
    let kind = match classify_material_path(path) {
        MaterialPathClassV1::Item(
            kind @ (MaterialKindV1::Draft
            | MaterialKindV1::Work
            | MaterialKindV1::Report
            | MaterialKindV1::Preferences),
        ) => kind,
        _ => return Err(denied(Code::UnsupportedMaterial, path)),
    };
    if is_git_control_path(path) {
        return Err(denied(Code::GitControlPath, path));
    }
    Ok(kind)
}

/// Validate this one canonical text observation. No mode, Attempt, lease,
/// reservation, operation or write effect is created by a read.
pub fn prepare_material_read(
    canonical_root_identity: FileIdentity,
    path: &RepoRelativePath,
    target: &TextTargetFactsV1,
    git: &MaterialGitFactsV1,
) -> Result<MaterialKindV1> {
    let kind = material_read_kind(path)?;
    require_matching_facts(canonical_root_identity, path, target, git)?;
    require_non_git_control_path(path, git.reserved_name_case)?;
    require_text_target(path, &target.state)?;
    if !matches!(&target.state, TextTargetStateV1::Regular { .. }) {
        return Err(denied(MaterialsErrorCodeV1::UnsafeTarget, path));
    }
    Ok(kind)
}

fn require_path(path: &RepoRelativePath) -> Result<()> {
    if path
        .as_str()
        .bytes()
        .any(|byte| byte < b' ' || byte == 0x7f)
    {
        return Err(denied(MaterialsErrorCodeV1::InvalidPath, path));
    }
    Ok(())
}

pub fn is_git_control_path(path: &RepoRelativePath) -> bool {
    path.as_str().split('/').any(|part| part == ".git")
        || matches!(
            path.as_str().rsplit('/').next(),
            Some(".gitignore" | ".gitattributes")
        )
}

/// Admit ordinary names only after the required physical case fact is proven.
/// Each caller retains its own material-kind, target and operation checks.
pub fn require_non_git_control_path(
    path: &RepoRelativePath,
    reserved_name_case: MaterialReservedNameCaseV1,
) -> Result<()> {
    if is_git_control_path(path)
        || reserved_name_case == MaterialReservedNameCaseV1::ReservedNameMatch
    {
        return Err(denied(MaterialsErrorCodeV1::GitControlPath, path));
    }
    if !requires_reserved_name_case(path) {
        return Ok(());
    }
    match reserved_name_case {
        MaterialReservedNameCaseV1::Sensitive => Ok(()),
        MaterialReservedNameCaseV1::NoReservedNameMatch
            if !has_ascii_reserved_name_variant(path) =>
        {
            Ok(())
        }
        MaterialReservedNameCaseV1::Insensitive | MaterialReservedNameCaseV1::ReservedNameMatch => {
            Err(denied(MaterialsErrorCodeV1::GitControlPath, path))
        }
        MaterialReservedNameCaseV1::NotRequired
        | MaterialReservedNameCaseV1::Unknown
        | MaterialReservedNameCaseV1::NoReservedNameMatch => {
            Err(denied(MaterialsErrorCodeV1::UnprovenReservedNameCase, path))
        }
    }
}

fn require_matching_facts(
    root: FileIdentity,
    path: &RepoRelativePath,
    target: &TextTargetFactsV1,
    git: &MaterialGitFactsV1,
) -> Result<()> {
    if target.root_identity != root
        || git.root_identity != root
        || &target.path != path
        || &git.path != path
    {
        return Err(denied(MaterialsErrorCodeV1::TargetMismatch, path));
    }
    if git.gitlink_ancestor.is_some() || git.index_mode == Some(0o160000) {
        return Err(denied(MaterialsErrorCodeV1::GitlinkBoundary, path));
    }
    Ok(())
}

fn require_text_target(path: &RepoRelativePath, state: &TextTargetStateV1) -> Result<()> {
    match state {
        TextTargetStateV1::Absent => Ok(()),
        TextTargetStateV1::Regular { stamp, content } => {
            if stamp.links != 1
                || stamp.mode & 0o6000 != 0
                || stamp.mode & !0o7777 != 0
                || stamp.byte_length != content.byte_length
            {
                return Err(denied(MaterialsErrorCodeV1::UnsafeTarget, path));
            }
            require_text(path, content)
        }
        TextTargetStateV1::Other => Err(denied(MaterialsErrorCodeV1::UnsafeTarget, path)),
    }
}

fn require_draft(
    path: &RepoRelativePath,
    state: &TextTargetStateV1,
    git: &MaterialGitFactsV1,
) -> Result<()> {
    if git.index_mode.is_some() {
        return Err(denied(MaterialsErrorCodeV1::DraftTracked, path));
    }
    if let TextTargetStateV1::Regular { stamp, .. } = state
        && stamp.mode & 0o111 != 0
    {
        return Err(denied(MaterialsErrorCodeV1::UnsafeTarget, path));
    }
    Ok(())
}

fn require_text(path: &RepoRelativePath, content: &TextContentFactsV1) -> Result<()> {
    if !content.utf8 || !content.nul_free {
        return Err(denied(MaterialsErrorCodeV1::InvalidText, path));
    }
    Ok(())
}

fn checked_directories(
    footprint: &TextPublicationFootprintV1,
    paths: &[RepoRelativePath],
) -> Result<Vec<RepoRelativePath>> {
    let mut seen = BTreeSet::new();
    for path in paths {
        require_path(path)?;
        let prefix = format!("{}/", path.as_str());
        if (!footprint.target.as_str().starts_with(&prefix)
            && !footprint.reservation.as_str().starts_with(&prefix))
            || !seen.insert(path.clone())
        {
            return Err(denied(MaterialsErrorCodeV1::InvalidFootprint, path));
        }
    }
    let mut paths = seen.into_iter().collect::<Vec<_>>();
    paths.sort_by(|left, right| left.as_str().split('/').cmp(right.as_str().split('/')));
    Ok(paths)
}

#[cfg(test)]
fn text_content_facts(bytes: &[u8]) -> TextContentFactsV1 {
    TextContentFactsV1 {
        sha256: hash(bytes),
        byte_length: bytes.len() as u64,
        utf8: std::str::from_utf8(bytes).is_ok(),
        nul_free: !bytes.contains(&0),
    }
}

fn hash(bytes: &[u8]) -> Sha256Digest {
    Sha256Digest::new(format!("sha256:{:x}", Sha256::digest(bytes))).expect("SHA256 encoding")
}

#[cfg(test)]
mod tests {
    use super::*;
    use keelume_model::workspace::TextFileStampV1;
    use keelume_model::{GenerationId, GitCommitId};

    fn path(value: &str) -> RepoRelativePath {
        RepoRelativePath::new(value).unwrap()
    }
    fn root() -> FileIdentity {
        FileIdentity {
            device: 7,
            inode: 11,
        }
    }
    fn request(name: &str, action: MaterialWriteActionV1) -> MaterialWriteV1 {
        MaterialWriteV1::new(
            hash(b"operation"),
            path(name),
            action,
            "fn main() {}\n".into(),
        )
        .unwrap()
    }
    fn regular(bytes: &[u8], mode: u32) -> TextTargetStateV1 {
        TextTargetStateV1::Regular {
            stamp: TextFileStampV1 {
                identity: FileIdentity {
                    device: 7,
                    inode: 12,
                },
                byte_length: bytes.len() as u64,
                mode,
                owner: 501,
                group: 20,
                links: 1,
                modified: (1, 2),
                changed: (3, 4),
            },
            content: text_content_facts(bytes),
        }
    }
    fn facts(request: &MaterialWriteV1, state: TextTargetStateV1) -> MaterialWriteFactsV1 {
        MaterialWriteFactsV1 {
            canonical_root_identity: root(),
            publication: TextPublicationFactsV1 {
                root_volume_uuid: None,
                target: TextTargetFactsV1 {
                    root_identity: root(),
                    path: request.path().clone(),
                    state,
                },
                missing_directories: Vec::new(),
            },
            git: MaterialGitFactsV1 {
                root_identity: root(),
                path: request.path().clone(),
                index_mode: None,
                gitlink_ancestor: None,
                head_name: MaterialHeadNameV1::NotRequested,
                reserved_name_case: MaterialReservedNameCaseV1::NotRequired,
            },
        }
    }
    fn prepare(
        request: &MaterialWriteV1,
        facts: &MaterialWriteFactsV1,
    ) -> Result<TextPublicationEffectV1> {
        prepare_material_write(
            HookModeV1::MaterialsTextV1,
            request,
            &hash(b"complete request"),
            facts,
        )
    }

    #[test]
    fn material_read_facts_preserve_namespace_and_physical_boundaries_without_write_admission() {
        for (name, kind) in [
            (".keelume/materials/drafts/a.txt", MaterialKindV1::Draft),
            (".keelume/materials/work/a.md", MaterialKindV1::Work),
            (".keelume/materials/reports/v1.md", MaterialKindV1::Report),
            (
                ".keelume/materials/preferences.toml",
                MaterialKindV1::Preferences,
            ),
        ] {
            let path = path(name);
            let target = TextTargetFactsV1 {
                root_identity: root(),
                path: path.clone(),
                state: regular(b"", 0o755),
            };
            let mut git = MaterialGitFactsV1 {
                root_identity: root(),
                path: path.clone(),
                index_mode: Some(0o100755),
                gitlink_ancestor: None,
                head_name: MaterialHeadNameV1::NotRequested,
                reserved_name_case: MaterialReservedNameCaseV1::NotRequired,
            };
            assert_eq!(material_read_kind(&path).unwrap(), kind);
            assert_eq!(
                prepare_material_read(root(), &path, &target, &git).unwrap(),
                kind
            );
            git.gitlink_ancestor = Some(path.clone());
            assert_eq!(
                prepare_material_read(root(), &path, &target, &git)
                    .unwrap_err()
                    .code,
                MaterialsErrorCodeV1::GitlinkBoundary
            );
            git.gitlink_ancestor = None;
            git.path = RepoRelativePath::new(".keelume/materials/work/other.md").unwrap();
            assert_eq!(
                prepare_material_read(root(), &path, &target, &git)
                    .unwrap_err()
                    .code,
                MaterialsErrorCodeV1::TargetMismatch
            );
        }
        for name in [
            "README.md",
            ".keelume/materials",
            ".keelume/materials/work",
            ".keelume/materials/unknown/a",
            ".keelume/materials/evidence/a",
            ".keelume/materials/operations/a",
        ] {
            assert_eq!(
                material_read_kind(&path(name)).unwrap_err().code,
                MaterialsErrorCodeV1::UnsupportedMaterial
            );
        }
        assert_eq!(
            material_read_kind(&path(".keelume/materials/work/.gitignore"))
                .unwrap_err()
                .code,
            MaterialsErrorCodeV1::GitControlPath
        );
        let selected = request(
            ".keelume/materials/work/plain.md",
            MaterialWriteActionV1::Create,
        );
        for state in [
            TextTargetStateV1::Absent,
            TextTargetStateV1::Other,
            regular(&[0xff], 0o644),
            regular(b"a\0b", 0o644),
            regular(b"set-id", 0o4644),
        ] {
            let observed = facts(&selected, state);
            assert!(
                prepare_material_read(
                    root(),
                    selected.path(),
                    &observed.publication.target,
                    &observed.git
                )
                .is_err()
            );
        }
        let alias = request(
            ".keelume/materials/work/.GITIGNORE",
            MaterialWriteActionV1::Create,
        );
        let mut observed = facts(&alias, regular(b"ordinary bytes", 0o644));
        observed.git.reserved_name_case = MaterialReservedNameCaseV1::Unknown;
        assert_eq!(
            prepare_material_read(
                root(),
                alias.path(),
                &observed.publication.target,
                &observed.git
            )
            .unwrap_err()
            .code,
            MaterialsErrorCodeV1::UnprovenReservedNameCase
        );
        observed.git.reserved_name_case = MaterialReservedNameCaseV1::Insensitive;
        assert_eq!(
            prepare_material_read(
                root(),
                alias.path(),
                &observed.publication.target,
                &observed.git
            )
            .unwrap_err()
            .code,
            MaterialsErrorCodeV1::GitControlPath
        );
        observed.git.reserved_name_case = MaterialReservedNameCaseV1::Sensitive;
        assert!(
            prepare_material_read(
                root(),
                alias.path(),
                &observed.publication.target,
                &observed.git
            )
            .is_ok()
        );
    }

    #[test]
    fn typed_materials_preserve_kind_preimage_and_closed_effects() {
        assert!(
            require_non_git_control_path(
                &path(".keelume/materials/work/.gitignore"),
                MaterialReservedNameCaseV1::Sensitive,
            )
            .is_err()
        );
        assert!(
            require_non_git_control_path(
                &path(".keelume/materials/work/.GITIGNORE/readme.md"),
                MaterialReservedNameCaseV1::NotRequired,
            )
            .is_ok()
        );
        assert!(is_auxiliary_material_directory(&path(
            ".keelume/materials/drafts"
        )));
        assert!(is_auxiliary_material_directory(&path(
            ".keelume/materials/evidence/run-a"
        )));
        for directory in [
            ".keelume/materials/reports/reviews",
            ".keelume/materials/reports/reviews/nested",
        ] {
            assert!(is_auxiliary_material_directory(&path(directory)));
        }
        for directory in [
            ".keelume/materials/reports",
            ".keelume/materials/reports/other",
            ".keelume/materials/reports/reviews-other",
            ".keelume/materials/reports/reviews/.gitignore",
        ] {
            assert!(!is_auxiliary_material_directory(&path(directory)));
        }
        assert!(!is_auxiliary_material_directory(&path(
            ".keelume/materials/evidence"
        )));
        assert!(!is_auxiliary_material_directory(&path(
            ".keelume/materials/operations/run-a"
        )));
        assert!(!is_auxiliary_material_directory(&path(
            ".keelume/materials/drafts/deep/.gitignore"
        )));
        let draft = request(
            ".keelume/materials/drafts/deep/probe.rs",
            MaterialWriteActionV1::Create,
        );
        let mut observed = facts(&draft, TextTargetStateV1::Absent);
        observed.publication.missing_directories = vec![
            path(".keelume/materials/drafts"),
            path(".keelume/materials/drafts/deep"),
            path(".keelume"),
            path(".keelume/materials/operations"),
            path(".keelume/materials"),
        ];
        let effect = prepare(&draft, &observed).unwrap();
        assert_eq!(effect.result, text_content_facts(draft.text().as_bytes()));
        assert_eq!(effect.create_missing_directories[0], path(".keelume"));
        assert_eq!(effect.footprint.owner, TextPublicationOwnerV1::Materials);
        assert!(
            effect
                .footprint
                .reservation
                .as_str()
                .starts_with(".keelume/materials/operations/text-")
        );
        let mut changed = observed.clone();
        changed
            .publication
            .missing_directories
            .push(path("unrelated"));
        assert_eq!(
            prepare(&draft, &changed).unwrap_err().code,
            MaterialsErrorCodeV1::InvalidFootprint
        );
        changed = observed.clone();
        changed.git.index_mode = Some(0o100644);
        assert_eq!(
            prepare(&draft, &changed).unwrap_err().code,
            MaterialsErrorCodeV1::DraftTracked
        );
        changed = observed.clone();
        changed.git.root_identity.inode += 1;
        assert_eq!(
            prepare(&draft, &changed).unwrap_err().code,
            MaterialsErrorCodeV1::TargetMismatch
        );
        changed = observed.clone();
        changed.git.gitlink_ancestor = Some(path(".keelume/materials"));
        assert_eq!(
            prepare(&draft, &changed).unwrap_err().code,
            MaterialsErrorCodeV1::GitlinkBoundary
        );

        let update = request(
            ".keelume/materials/work/WP/current.md",
            MaterialWriteActionV1::Replace {
                expected_content_sha256: hash(b"old"),
            },
        );
        let mut current = facts(&update, regular(b"old", 0o640));
        current.git.index_mode = Some(0o100644);
        assert!(prepare(&update, &current).is_ok());
        current.publication.target.state = regular(b"third", 0o640);
        assert_eq!(
            prepare(&update, &current).unwrap_err().code,
            MaterialsErrorCodeV1::PreimageMismatch
        );
        assert_eq!(
            prepare_material_write(
                HookModeV1::DenyMaterials,
                &update,
                &hash(b"original"),
                &current
            )
            .unwrap_err()
            .code,
            MaterialsErrorCodeV1::MaterialsDenied
        );

        let report = request(
            ".keelume/materials/reports/review/v1.md",
            MaterialWriteActionV1::Create,
        );
        let mut report_facts = facts(&report, TextTargetStateV1::Absent);
        assert_eq!(
            prepare(&report, &report_facts).unwrap_err().code,
            MaterialsErrorCodeV1::GitFactsMissing
        );
        report_facts.git.head_name = MaterialHeadNameV1::Unborn;
        assert!(prepare(&report, &report_facts).is_ok());
        report_facts.git.head_name = MaterialHeadNameV1::Present {
            commit: GitCommitId::new("a".repeat(40)).unwrap(),
            mode: 0o100644,
        };
        assert_eq!(
            prepare(&report, &report_facts).unwrap_err().code,
            MaterialsErrorCodeV1::ReportNameExists
        );
        report_facts.git.head_name = MaterialHeadNameV1::Unborn;
        report_facts.git.index_mode = Some(0o100644);
        assert_eq!(
            prepare(&report, &report_facts).unwrap_err().code,
            MaterialsErrorCodeV1::ReportNameExists
        );

        for name in [
            ".keelume/materials/evidence/run/raw",
            ".keelume/materials/operations/change.json",
            ".keelume/materials/preferences.toml/child",
            ".keelume/materials/work-old/a",
        ] {
            let value = request(name, MaterialWriteActionV1::Create);
            assert_eq!(
                prepare(&value, &facts(&value, TextTargetStateV1::Absent))
                    .unwrap_err()
                    .code,
                MaterialsErrorCodeV1::UnsupportedMaterial
            );
        }
        for name in [
            ".keelume/materials/work/.gitignore",
            ".keelume/materials/reports/deep/.gitattributes",
            ".keelume/materials/work/.git/config",
        ] {
            let value = request(name, MaterialWriteActionV1::Create);
            let failure = prepare(&value, &facts(&value, TextTargetStateV1::Absent)).unwrap_err();
            assert_eq!(failure.code, MaterialsErrorCodeV1::GitControlPath);
            assert!(failure.next_step.is_some());
        }
        for name in [
            ".keelume/materials/work/.GITIGNORE",
            ".keelume/materials/work/deep/.GitAttributes",
            ".keelume/materials/work/.GIT/config",
        ] {
            let value = request(name, MaterialWriteActionV1::Create);
            let mut observed = facts(&value, TextTargetStateV1::Absent);
            for unproven in [
                MaterialReservedNameCaseV1::NotRequired,
                MaterialReservedNameCaseV1::Unknown,
            ] {
                observed.git.reserved_name_case = unproven;
                assert_eq!(
                    prepare(&value, &observed).unwrap_err().code,
                    MaterialsErrorCodeV1::UnprovenReservedNameCase
                );
            }
            observed.git.reserved_name_case = MaterialReservedNameCaseV1::Insensitive;
            assert_eq!(
                prepare(&value, &observed).unwrap_err().code,
                MaterialsErrorCodeV1::GitControlPath
            );
            observed.git.reserved_name_case = MaterialReservedNameCaseV1::Sensitive;
            assert!(prepare(&value, &observed).is_ok());
        }
        for name in [
            ".keelume/materials/work/.gitattributeſ",
            ".keelume/materials/work/.note-◇",
        ] {
            let value = request(name, MaterialWriteActionV1::Create);
            let observed = facts(&value, TextTargetStateV1::Absent);
            assert!(requires_reserved_name_case(value.path()));
            assert_eq!(
                prepare(&value, &observed).unwrap_err().code,
                MaterialsErrorCodeV1::UnprovenReservedNameCase
            );
        }
        assert_eq!(
            require_non_git_control_path(
                &path(".keelume/materials/work/.gitattributeſ"),
                MaterialReservedNameCaseV1::ReservedNameMatch
            )
            .unwrap_err()
            .code,
            MaterialsErrorCodeV1::GitControlPath
        );
        assert!(
            require_non_git_control_path(
                &path(".keelume/materials/work/.note-◇"),
                MaterialReservedNameCaseV1::NoReservedNameMatch
            )
            .is_ok()
        );
        for name in [
            ".keelume/materials/work/.GITIGNORE",
            ".keelume/materials/work/note-◇/.GITIGNORE",
        ] {
            assert_eq!(
                require_non_git_control_path(
                    &path(name),
                    MaterialReservedNameCaseV1::NoReservedNameMatch
                )
                .unwrap_err()
                .code,
                MaterialsErrorCodeV1::UnprovenReservedNameCase
            );
        }
        let ordinary = request(
            ".keelume/materials/work/.gitignore/readme.md",
            MaterialWriteActionV1::Create,
        );
        assert!(prepare(&ordinary, &facts(&ordinary, TextTargetStateV1::Absent)).is_ok());
        let preferences = request(
            ".keelume/materials/preferences.toml",
            MaterialWriteActionV1::Create,
        );
        assert!(
            prepare(
                &preferences,
                &facts(&preferences, TextTargetStateV1::Absent)
            )
            .is_ok()
        );
        assert!(
            MaterialWriteV1::new(
                hash(b"op"),
                draft.path().clone(),
                MaterialWriteActionV1::Create,
                "a\0b".into()
            )
            .is_err()
        );
    }

    #[test]
    fn native_call_keeps_whole_call_and_real_preimage_requirements() {
        let draft = request(
            ".keelume/materials/drafts/probe.py",
            MaterialWriteActionV1::Create,
        );
        let observed = facts(&draft, TextTargetStateV1::Absent);
        let operation = NativeTextOperationV1 {
            path: draft.path().clone(),
            at_canonical_root: true,
            action: NativeTextActionV1::Create,
        };
        let mut call = NativeTextCallFactsV1 {
            canonical_root_identity: root(),
            operations: vec![operation.clone()],
            drafts: vec![NativeDraftFactsV1 {
                target: observed.publication.target,
                git: observed.git,
                result: text_content_facts(b"print(1)\n"),
                preimage: NativeTextPreimageV1::Absent,
            }],
        };
        assert_eq!(
            native_material_route(HookModeV1::MaterialsTextV1, &call.operations).unwrap(),
            NativeMaterialRouteV1::NeedsDraftFacts
        );
        assert_eq!(
            decide_native_material_call(HookModeV1::MaterialsTextV1, &call).unwrap(),
            NativeMaterialDecisionV1::NoObjection
        );
        assert_eq!(
            decide_native_material_call(HookModeV1::DenyMaterials, &call)
                .unwrap_err()
                .code,
            MaterialsErrorCodeV1::MaterialsDenied
        );
        let mut mixed = call.clone();
        mixed.operations.push(NativeTextOperationV1 {
            path: path("src/lib.rs"),
            at_canonical_root: true,
            action: NativeTextActionV1::Update,
        });
        assert!(matches!(
            decide_native_material_call(HookModeV1::MaterialsTextV1, &mixed).unwrap(),
            NativeMaterialDecisionV1::GovernedRequired { .. }
        ));
        mixed = call.clone();
        mixed.operations[0].at_canonical_root = false;
        assert!(matches!(
            decide_native_material_call(HookModeV1::MaterialsTextV1, &mixed).unwrap(),
            NativeMaterialDecisionV1::GovernedRequired { .. }
        ));
        mixed = call.clone();
        mixed.operations[0].action = NativeTextActionV1::Other;
        assert!(matches!(
            decide_native_material_call(HookModeV1::MaterialsTextV1, &mixed).unwrap(),
            NativeMaterialDecisionV1::GovernedRequired { .. }
        ));
        mixed = call.clone();
        mixed.operations[0].path = path(".keelume/materials/drafts/deep/.gitattributes");
        assert!(matches!(
            decide_native_material_call(HookModeV1::MaterialsTextV1, &mixed).unwrap(),
            NativeMaterialDecisionV1::GovernedRequired {
                reason: NativeGovernedReasonV1::GitControlPath { .. }
            }
        ));
        mixed = call.clone();
        mixed.drafts.clear();
        assert_eq!(
            decide_native_material_call(HookModeV1::MaterialsTextV1, &mixed)
                .unwrap_err()
                .code,
            MaterialsErrorCodeV1::IncompleteNativeCall
        );
        assert!(native_material_route(HookModeV1::MaterialsTextV1, &[]).is_err());

        let mut alias_call = call.clone();
        let alias_path = path(".keelume/materials/drafts/.GITIGNORE");
        alias_call.operations[0].path = alias_path.clone();
        alias_call.drafts[0].target.path = alias_path.clone();
        alias_call.drafts[0].git.path = alias_path;
        for unproven in [
            MaterialReservedNameCaseV1::NotRequired,
            MaterialReservedNameCaseV1::Unknown,
        ] {
            alias_call.drafts[0].git.reserved_name_case = unproven;
            assert_eq!(
                decide_native_material_call(HookModeV1::MaterialsTextV1, &alias_call)
                    .unwrap_err()
                    .code,
                MaterialsErrorCodeV1::UnprovenReservedNameCase
            );
        }
        alias_call.drafts[0].git.reserved_name_case = MaterialReservedNameCaseV1::Insensitive;
        assert!(matches!(
            decide_native_material_call(HookModeV1::MaterialsTextV1, &alias_call).unwrap(),
            NativeMaterialDecisionV1::GovernedRequired {
                reason: NativeGovernedReasonV1::GitControlPath { .. }
            }
        ));
        alias_call.drafts[0].git.reserved_name_case = MaterialReservedNameCaseV1::Sensitive;
        assert_eq!(
            decide_native_material_call(HookModeV1::MaterialsTextV1, &alias_call).unwrap(),
            NativeMaterialDecisionV1::NoObjection
        );

        let unicode_path = path(".keelume/materials/drafts/.gitattributeſ");
        alias_call.operations[0].path = unicode_path.clone();
        alias_call.drafts[0].target.path = unicode_path.clone();
        alias_call.drafts[0].git.path = unicode_path;
        alias_call.drafts[0].git.reserved_name_case = MaterialReservedNameCaseV1::ReservedNameMatch;
        assert!(matches!(
            decide_native_material_call(HookModeV1::MaterialsTextV1, &alias_call).unwrap(),
            NativeMaterialDecisionV1::GovernedRequired {
                reason: NativeGovernedReasonV1::GitControlPath { .. }
            }
        ));
        let ordinary_unicode_path = path(".keelume/materials/drafts/.note-◇");
        alias_call.operations[0].path = ordinary_unicode_path.clone();
        alias_call.drafts[0].target.path = ordinary_unicode_path.clone();
        alias_call.drafts[0].git.path = ordinary_unicode_path;
        alias_call.drafts[0].git.reserved_name_case =
            MaterialReservedNameCaseV1::NoReservedNameMatch;
        assert_eq!(
            decide_native_material_call(HookModeV1::MaterialsTextV1, &alias_call).unwrap(),
            NativeMaterialDecisionV1::NoObjection
        );

        call.drafts[0].target.state = regular(b"before", 0o600);
        assert_eq!(
            decide_native_material_call(HookModeV1::MaterialsTextV1, &call)
                .unwrap_err()
                .code,
            MaterialsErrorCodeV1::PreimageMismatch
        );
        call.operations[0].action = NativeTextActionV1::Update;
        call.drafts[0].preimage = NativeTextPreimageV1::MatchedLocal {
            observed_content_sha256: hash(b"before"),
        };
        assert_eq!(
            decide_native_material_call(HookModeV1::MaterialsTextV1, &call).unwrap(),
            NativeMaterialDecisionV1::NoObjection
        );
        call.drafts[0].preimage = NativeTextPreimageV1::MatchedLocal {
            observed_content_sha256: hash(b"stale"),
        };
        assert_eq!(
            decide_native_material_call(HookModeV1::MaterialsTextV1, &call)
                .unwrap_err()
                .code,
            MaterialsErrorCodeV1::PreimageMismatch
        );
        call.drafts[0].preimage = NativeTextPreimageV1::Unproven;
        assert_eq!(
            decide_native_material_call(HookModeV1::MaterialsTextV1, &call)
                .unwrap_err()
                .code,
            MaterialsErrorCodeV1::UnprovenNativePreimage
        );
        call.drafts[0].preimage = NativeTextPreimageV1::MatchedLocal {
            observed_content_sha256: hash(b"before"),
        };
        assert_eq!(
            decide_native_material_call(HookModeV1::MaterialsTextV1, &call).unwrap(),
            NativeMaterialDecisionV1::NoObjection
        );
        for state in [
            regular(b"before", 0o700),
            regular(b"a\0b", 0o600),
            TextTargetStateV1::Other,
        ] {
            let mut unsafe_call = call.clone();
            unsafe_call.drafts[0].target.state = state;
            assert!(
                decide_native_material_call(HookModeV1::MaterialsTextV1, &unsafe_call).is_err()
            );
        }
        if let TextTargetStateV1::Regular { stamp, .. } = &mut call.drafts[0].target.state {
            stamp.links = 2;
        }
        assert_eq!(
            decide_native_material_call(HookModeV1::MaterialsTextV1, &call)
                .unwrap_err()
                .code,
            MaterialsErrorCodeV1::UnsafeTarget
        );
    }

    #[test]
    fn reservation_identity_and_fresh_discard_survive_publication() {
        let report = request(
            ".keelume/materials/reports/v1.md",
            MaterialWriteActionV1::Create,
        );
        let original = hash(b"full original request");
        let mut observed = facts(&report, TextTargetStateV1::Absent);
        observed.git.head_name = MaterialHeadNameV1::Unborn;
        let before =
            prepare_material_write(HookModeV1::MaterialsTextV1, &report, &original, &observed)
                .unwrap();
        let mut discard = MaterialDiscardFactsV1 {
            canonical_root_identity: root(),
            publication: TextPublicationDiscardFactsV1 {
                footprint: before.footprint.clone(),
                observed_binding: hash(b"exact observed stage"),
                cleanup_safety: TextPublicationCleanupSafetyV1::FixedItemsObserved,
            },
        };
        let effect =
            prepare_material_discard(HookModeV1::MaterialsTextV1, &report, &original, &discard)
                .unwrap();
        assert_eq!(effect.footprint, before.footprint);
        assert_eq!(
            effect.observed_binding,
            discard.publication.observed_binding
        );
        assert_eq!(
            prepare_material_discard(HookModeV1::DenyMaterials, &report, &original, &discard)
                .unwrap_err()
                .code,
            MaterialsErrorCodeV1::MaterialsDenied
        );
        // Cleanup consumes the exact reservation binding independently of a
        // Draft target's later content, permissions or Git publication state.
        let draft = request(
            ".keelume/materials/drafts/published.rs",
            MaterialWriteActionV1::Create,
        );
        let mut draft_discard = discard.clone();
        draft_discard.publication.footprint = text_publication_footprint(
            TextPublicationOwnerV1::Materials,
            root(),
            None,
            draft.operation_id(),
            &original,
            draft.path(),
        )
        .unwrap();
        assert!(
            prepare_material_discard(
                HookModeV1::MaterialsTextV1,
                &draft,
                &original,
                &draft_discard
            )
            .is_ok()
        );
        draft_discard.canonical_root_identity.inode += 1;
        assert_eq!(
            prepare_material_discard(
                HookModeV1::MaterialsTextV1,
                &draft,
                &original,
                &draft_discard
            )
            .unwrap_err()
            .code,
            MaterialsErrorCodeV1::InvalidFootprint
        );
        discard.publication.cleanup_safety = TextPublicationCleanupSafetyV1::InFlight;
        assert_eq!(
            prepare_material_discard(HookModeV1::MaterialsTextV1, &report, &original, &discard)
                .unwrap_err()
                .code,
            MaterialsErrorCodeV1::CleanupUnresolved
        );
        let changed = text_publication_footprint(
            TextPublicationOwnerV1::Materials,
            root(),
            None,
            report.operation_id(),
            &hash(b"different request"),
            report.path(),
        )
        .unwrap();
        assert_ne!(changed.reservation, before.footprint.reservation);
        let workspace = text_publication_footprint(
            TextPublicationOwnerV1::WorkspaceEdit {
                generation_id: GenerationId::new(hash(b"gen-a").as_str()).unwrap(),
            },
            root(),
            None,
            report.operation_id(),
            &original,
            &path("src/lib.rs"),
        )
        .unwrap();
        assert!(
            workspace
                .reservation
                .as_str()
                .starts_with("src/.keelume-text-")
        );
        let another = text_publication_footprint(
            TextPublicationOwnerV1::WorkspaceEdit {
                generation_id: GenerationId::new(hash(b"gen-b").as_str()).unwrap(),
            },
            root(),
            None,
            report.operation_id(),
            &original,
            &path("src/lib.rs"),
        )
        .unwrap();
        assert_ne!(workspace.reservation, another.reservation);
        let durable_address = |root, volume| {
            text_publication_footprint(
                TextPublicationOwnerV1::Materials,
                root,
                Some(volume),
                report.operation_id(),
                &original,
                report.path(),
            )
            .unwrap()
        };
        let physical = root();
        let original_volume = "11111111-2222-3333-4444-555555555555";
        let first = durable_address(physical, original_volume);
        let remounted = durable_address(
            FileIdentity {
                device: physical.device + 1,
                ..physical
            },
            original_volume,
        );
        assert_eq!(first.reservation, remounted.reservation);
        assert_ne!(first.root_identity, remounted.root_identity);
        assert_eq!(
            first.legacy_reservation.as_ref(),
            Some(&before.footprint.reservation)
        );
        assert_ne!(first.legacy_reservation, remounted.legacy_reservation);
        assert_ne!(
            first.reservation,
            durable_address(physical, "11111111-2222-3333-4444-666666666666").reservation
        );
        assert_ne!(
            first.reservation,
            durable_address(
                FileIdentity {
                    inode: physical.inode + 1,
                    ..physical
                },
                original_volume
            )
            .reservation
        );

        assert_eq!(
            classify_material_path(&path(".keelume/materials-old/a")),
            MaterialPathClassV1::Outside
        );
    }
}
