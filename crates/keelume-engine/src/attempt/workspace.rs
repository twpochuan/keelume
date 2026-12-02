//! Pure Attempt workspace, workset and path decisions over original Git observations.
//! None of these ordinary facts claims a live filesystem capability.
use super::path_policy::{AttemptPathDenialV1, AttemptPathPolicyV1};
use super::*;
use keelume_model::path::{IgnoredPolicy, PathClass, PathIntent, PathRule, PathTargetKind};
use keelume_model::workspace::FileStamp;
use keelume_model::{AttemptId, GitCommitId, GitHead, OpaqueLocator, RepoRelativePath};
use std::collections::{BTreeMap, BTreeSet};

/// Compact description of the immutable policy captured at Start. The exact
/// declaration reference locates the full rules; no live selection is implied.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct AttemptWorksetPolicySummaryV1 {
    pub version: keelume_model::ModelSchemaVersion,
    pub profile: keelume_model::WorksetProfileV1,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub canonical_projection: Option<keelume_model::CanonicalProjectionV1>,
    pub rule_count: usize,
    pub work_package_spec_ref: keelume_model::WorkPackageSpecRef,
}

impl AttemptWorksetPolicySummaryV1 {
    pub fn new(
        policy: &keelume_model::WorksetPolicyV1,
        source: &keelume_model::WorkPackageSpecRef,
    ) -> Self {
        Self {
            version: policy.version,
            profile: policy.profile,
            canonical_projection: policy.canonical_projection,
            rule_count: policy.effective_rules.len(),
            work_package_spec_ref: source.clone(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AttemptInventoryFactsV1 {
    pub accepted_head: GitHead,
    pub index_stamp: FileStamp,
    pub tracked: BTreeMap<RepoRelativePath, u32>,
    pub untracked: BTreeSet<RepoRelativePath>,
    pub ignored: BTreeSet<RepoRelativePath>,
    pub gitlinks: BTreeSet<RepoRelativePath>,
}
impl AttemptInventoryFactsV1 {
    /// Limit local accounting to reported untracked/ignored files. A current
    /// directory selects descendants; a withdrawn choice selects only retained
    /// exact names. Neither list is serialized into an Attempt.
    pub fn local_tool_candidates(
        &self,
        directories: &[RepoRelativePath],
        retained: &BTreeSet<RepoRelativePath>,
    ) -> Vec<RepoRelativePath> {
        if directories.is_empty() && retained.is_empty() {
            return Vec::new();
        }
        self.untracked
            .union(&self.ignored)
            .filter(|path| {
                retained.contains(*path)
                    || directories
                        .iter()
                        .any(|dir| std::path::Path::new(path.as_str()).starts_with(dir.as_str()))
            })
            .cloned()
            .collect()
    }

    /// A generator may create its own nested ignore/attribute rules. Those
    /// rules affect their containing subtree. Its complete delivery/Git
    /// disjointness must therefore be established before private accounting.
    pub fn local_tool_rule_directory(path: &RepoRelativePath) -> Option<RepoRelativePath> {
        let (parent, name) = path.as_str().rsplit_once('/')?;
        matches!(name, ".gitignore" | ".gitattributes")
            .then(|| RepoRelativePath::new(parent).expect("parent of validated repository path"))
    }

    /// Apply the Git owner's untracked/disjoint acquisition to the delivery
    /// view only. In particular a staged removal may no longer be in tracked.
    pub fn account_local_tool_files(
        &mut self,
        attempt: &AttemptId,
        root: keelume_model::workspace::FileIdentity,
        git: &[keelume_model::materials::MaterialGitFactsV1],
        tracked_changes: &[RepoRelativePath],
        rule_directories: &[keelume_model::materials::MaterialGitFactsV1],
    ) -> Result<(), AttemptErrorV1> {
        for fact in git {
            let path = &fact.path;
            let private_rules = Self::local_tool_rule_directory(path).is_some_and(|parent| {
                rule_directories.iter().any(|directory| {
                    directory.path == parent
                        && directory.root_identity == root
                        && directory.index_mode.is_none()
                        && directory.gitlink_ancestor.is_none()
                })
            });
            if fact.root_identity != root
                || fact.index_mode.is_some()
                || fact.gitlink_ancestor.is_some()
                || self.tracked.contains_key(path)
                || matches!(
                    path.as_str().split('/').next(),
                    Some(".git" | ".keelume" | ".keelume-local" | ".cpb" | ".runtime")
                )
                || tracked_changes.contains(path)
                || !private_rules
                    && crate::materials::require_non_git_control_path(path, fact.reserved_name_case)
                        .is_err()
                || !self.untracked.contains(path) && !self.ignored.contains(path)
            {
                return Err(workset_changed(attempt));
            }
        }
        for fact in git {
            self.untracked.remove(&fact.path);
            self.ignored.remove(&fact.path);
        }
        Ok(())
    }

    fn path_class(&self, path: &RepoRelativePath) -> Option<PathClass> {
        if self.tracked.contains_key(path) {
            Some(PathClass::Tracked)
        } else if self.untracked.contains(path) {
            Some(PathClass::Untracked)
        } else if self.ignored.contains(path) {
            Some(PathClass::Ignored)
        } else {
            None
        }
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AttemptWorksetObservationsV1 {
    pub initial: AttemptInventoryFactsV1,
    pub tracked_changes: Vec<RepoRelativePath>,
    pub final_inventory: AttemptInventoryFactsV1,
    pub policy_observations: Option<AttemptPolicyObservationsV1>,
    pub canonical: Option<AttemptCanonicalFactsV1>,
}

/// Explicit storage formats. Serialization keeps the legacy source unchanged;
/// the wire decoder dispatches segmented sources only through source_format.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(untagged)]
pub enum AttemptCanonicalSourceV2 {
    Legacy(keelume_model::CanonicalAuthoritySourceV1),
    Segmented(keelume_model::CanonicalSegmentedSourceV1),
    Retirement {
        #[serde(flatten)]
        source: keelume_model::CanonicalSegmentedSourceV1,
        project_id: keelume_model::ProjectId,
    },
}

impl AttemptCanonicalSourceV2 {
    pub(super) fn physical(&self) -> Option<&keelume_model::CanonicalSegmentedSourceV1> {
        match self {
            Self::Legacy(_) => None,
            Self::Segmented(source) | Self::Retirement { source, .. } => Some(source),
        }
    }
    pub(super) fn retirement_aware(&self) -> bool {
        matches!(self, Self::Retirement { source, .. } if source.source_format == 2)
    }
    pub(super) fn matches_project(&self, expected: &keelume_model::ProjectId) -> bool {
        match self {
            Self::Retirement { project_id, .. } => project_id == expected,
            _ => true,
        }
    }
    pub(super) fn has_valid_format(&self) -> bool {
        match self {
            Self::Legacy(_) => true,
            Self::Segmented(source) => source.source_format == 1,
            Self::Retirement { source, .. } => source.source_format == 2,
        }
    }
    pub fn generation_id(&self) -> &keelume_model::GenerationId {
        match self {
            Self::Legacy(source) => &source.generation_id,
            Self::Segmented(source) | Self::Retirement { source, .. } => &source.generation_id,
        }
    }
    pub fn canonical_root(&self) -> &OpaqueLocator {
        match self {
            Self::Legacy(source) => &source.canonical_root,
            Self::Segmented(source) | Self::Retirement { source, .. } => &source.canonical_root,
        }
    }
    pub fn sequence(&self) -> u64 {
        match self {
            Self::Legacy(source) => source.head.sequence,
            Self::Segmented(source) | Self::Retirement { source, .. } => source.cut.sequence,
        }
    }
    pub fn event_digest(&self) -> Option<&keelume_model::Sha256Digest> {
        match self {
            Self::Legacy(source) => source.head.event_digest.as_ref(),
            Self::Segmented(source) | Self::Retirement { source, .. } => {
                source.cut.event_digest.as_ref()
            }
        }
    }
}

/// The source arm determines which strict content wire is accepted.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(untagged)]
pub enum AttemptCanonicalContentV2 {
    Legacy(keelume_model::CanonicalAuthorityContentV1),
    Segmented(keelume_model::CanonicalSegmentedContentV1),
}

/// Exact raw identity attached once to each present source-format 2 version.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct AttemptCanonicalBytesV2 {
    pub byte_length: u64,
    pub raw_digest: keelume_model::Sha256Digest,
}

/// A stage-local B/E observation already qualified by App/Store. Historical
/// originals bind a base but cannot choose the live floor or supply D evidence.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct AttemptCanonicalRetirementStageV2 {
    pub membership: bool,
    pub coordinate: keelume_model::CanonicalSegmentedBaseV1,
    pub source: keelume_model::CanonicalEventCutV1,
    pub history_before: keelume_model::CanonicalEventCutV1,
    pub history_start: keelume_model::CanonicalSegmentPositionV1,
    pub plan: keelume_model::canonical::ContentRefV1,
    pub retired_versions: Option<keelume_model::canonical::ContentRefV1>,
    pub retired_version_rows: Vec<keelume_model::current::RetiredGitVersionV1>,
}

/// Raw stage facts plus Store's same-acquisition content membership. An absent
/// stage is distinct from an existing object whose bytes are not authoritative.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct AttemptCanonicalVersionV1 {
    pub mode: u32,
    pub content: Option<AttemptCanonicalContentV2>,
    #[serde(flatten)]
    pub bytes: Option<AttemptCanonicalBytesV2>,
    /// Exact immutable bytes for delivery comparison only, never membership.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub immutable_delivery: Option<AttemptCanonicalBytesV2>,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct AttemptCanonicalPathFactsV1 {
    pub base: Option<AttemptCanonicalVersionV1>,
    pub head: Option<AttemptCanonicalVersionV1>,
    pub index: Option<AttemptCanonicalVersionV1>,
    pub live: Option<AttemptCanonicalVersionV1>,
    pub renamed: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AttemptCanonicalFactsV1 {
    pub source: AttemptCanonicalSourceV2,
    pub source_revalidated: bool,
    pub base_commit: GitCommitId,
    pub head_commit: GitCommitId,
    pub paths: BTreeMap<RepoRelativePath, AttemptCanonicalPathFactsV1>,
    pub retirements: Option<[Vec<AttemptCanonicalRetirementStageV2>; 4]>,
}

/// Attach physical observations obtained by the caller's complete stage
/// acquisition. This pure handoff checks relationships; it cannot acquire or
/// manufacture membership from self-consistent payloads.
pub fn attach_current_retirement_facts_v2(
    mut facts: AttemptCanonicalFactsV1,
    project_id: keelume_model::ProjectId,
    mut retirements: [Vec<AttemptCanonicalRetirementStageV2>; 4],
    observed_versions: [Vec<keelume_model::current::RetiredGitVersionKeyV1>; 4],
) -> Result<AttemptCanonicalFactsV1, AttemptErrorV1> {
    let bad = || AttemptErrorV1::upstream("invalid_retirement_canonical_observations");
    let AttemptCanonicalSourceV2::Segmented(mut source) = facts.source else {
        return Err(bad());
    };
    if source.source_format != 1 || !valid_segmented_source(&source) || facts.retirements.is_some()
    {
        return Err(bad());
    }
    source.source_format = 2;
    facts.source = AttemptCanonicalSourceV2::Retirement { source, project_id };
    for (stage, versions) in observed_versions.into_iter().enumerate() {
        let mut seen = BTreeSet::new();
        for key in versions {
            if !seen.insert(key.path.clone()) {
                return Err(bad());
            }
            let path = facts.paths.get_mut(&key.path).ok_or_else(bad)?;
            let slot = match stage {
                0 => &mut path.base,
                1 => &mut path.head,
                2 => &mut path.index,
                3 => &mut path.live,
                _ => unreachable!("four physical stages"),
            };
            let version = slot.as_mut().ok_or_else(bad)?;
            if version.mode != key.mode || version.bytes.is_some() {
                return Err(bad());
            }
            version.bytes = Some(AttemptCanonicalBytesV2 {
                byte_length: key.byte_length,
                raw_digest: key.raw_digest,
            });
        }
        retirements[stage].sort_by(|left, right| left.coordinate.path.cmp(&right.coordinate.path));
        if retirements[stage]
            .windows(2)
            .any(|pair| pair[0].coordinate.path >= pair[1].coordinate.path)
        {
            return Err(bad());
        }
    }
    facts.retirements = Some(retirements);
    Ok(facts)
}

/// Historical Store-verified stage observation. It records the acquisition's
/// complete retained-chain/body/base check without duplicating every segment in
/// each checkpoint. These anchors do not independently prove omitted membership.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub(super) struct AttemptCanonicalSegmentStageV1 {
    pub(super) retained_start: keelume_model::CanonicalSegmentStartV1,
    pub(super) head: keelume_model::CanonicalSegmentHeadV1,
    pub(super) active_prefix: keelume_model::CanonicalSegmentPrefixV1,
    pub(super) project_raw_digest: keelume_model::Sha256Digest,
    pub(super) current: keelume_model::CanonicalSegmentedBaseV1,
    pub(super) previous: Option<keelume_model::CanonicalSegmentedBaseV1>,
    pub(super) pointer_raw_digest: keelume_model::Sha256Digest,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) retirements: Option<Vec<AttemptCanonicalRetirementStageV2>>,
}

/// Compact immutable proof: raw range and per-exclusion byte coordinates, not
/// ledger contents or a second authority store. Only the classifier produces it.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct AttemptCanonicalProjectionV1 {
    pub(super) version: keelume_model::CanonicalProjectionV1,
    pub(super) source: AttemptCanonicalSourceV2,
    pub(super) base_commit: GitCommitId,
    pub(super) head_commit: GitCommitId,
    pub(super) raw_changed_paths: Vec<RepoRelativePath>,
    pub(super) excluded: BTreeMap<RepoRelativePath, AttemptCanonicalPathFactsV1>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) segmented_stages: Option<Box<[AttemptCanonicalSegmentStageV1; 4]>>,
}

impl AttemptCanonicalProjectionV1 {
    /// Exact original demands already used by this projection. The owner
    /// chooses which saved projection remains a legal recovery responsibility.
    pub fn retired_version_demands(
        &self,
    ) -> BTreeSet<keelume_model::current::RetiredGitVersionKeyV1> {
        let mut keys = BTreeSet::new();
        if !self.source.retirement_aware() {
            return keys;
        }
        for (path, facts) in &self.excluded {
            for stage in 0..4 {
                if let Some(key) = stage_at(facts, stage).and_then(|value| version_key(path, value))
                {
                    keys.insert(key);
                }
            }
        }
        if let Some(stages) = &self.segmented_stages {
            for stage in stages.iter() {
                for record in stage.retirements.iter().flatten() {
                    keys.extend(
                        record
                            .retired_version_rows
                            .iter()
                            .map(|row| row.key.clone()),
                    );
                }
            }
        }
        keys
    }

    pub fn exclusion_reason(
        &self,
        path: &RepoRelativePath,
    ) -> Option<AttemptCanonicalDispositionV1> {
        self.excluded.get(path).map(|facts| {
            classify_canonical_content_in_stages(
                &self.source,
                path,
                Some(facts),
                self.segmented_stages.as_deref(),
            )
        })
    }
    pub fn delivery_paths(&self) -> Vec<RepoRelativePath> {
        self.raw_changed_paths
            .iter()
            .filter(|path| !self.excluded.contains_key(*path))
            .cloned()
            .collect()
    }

    pub(super) fn validate(
        &self,
        base: &GitCommitId,
        head: &GitCommitId,
        paths: &[RepoRelativePath],
    ) -> bool {
        let stages_valid = match (&self.source, &self.segmented_stages) {
            (AttemptCanonicalSourceV2::Legacy(_), None) => true,
            (
                AttemptCanonicalSourceV2::Segmented(source)
                | AttemptCanonicalSourceV2::Retirement { source, .. },
                Some(stages),
            ) => {
                validate_segmented_stages(source, stages)
                    && self.excluded.iter().all(|(path, facts)| {
                        segmented_path_matches_stages(source, stages, path, facts)
                    })
            }
            _ => false,
        };
        self.source.has_valid_format()
            && stages_valid
            && &self.base_commit == base
            && &self.head_commit == head
            && self
                .raw_changed_paths
                .windows(2)
                .all(|pair| pair[0] < pair[1])
            && self.delivery_paths() == paths
            && self.excluded.iter().all(|(path, facts)| {
                self.raw_changed_paths.binary_search(path).is_ok()
                    && classify_canonical_content_in_stages(
                        &self.source,
                        path,
                        Some(facts),
                        self.segmented_stages.as_deref(),
                    )
                    .excludes_delivery()
            })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AttemptCanonicalDispositionV1 {
    LedgerPrefix,
    SegmentPrefix,
    SegmentSeal,
    SegmentHead,
    ImmutableArtifact,
    CurrentBase,
    CurrentPointer,
    CurrentRegression,
    SourceMismatch,
    MissingFacts,
    Renamed,
    Deleted,
    RetiredVersion,
    NotRegular,
    UnverifiedContent,
    PrefixRegression,
    ImmutableChanged,
}

impl AttemptCanonicalDispositionV1 {
    fn excludes_delivery(self) -> bool {
        matches!(
            self,
            Self::LedgerPrefix
                | Self::SegmentPrefix
                | Self::SegmentSeal
                | Self::SegmentHead
                | Self::ImmutableArtifact
                | Self::CurrentBase
                | Self::CurrentPointer
                | Self::RetiredVersion
        )
    }
}

/// Saved-generation prerequisite. Store supplies the current canonical stage,
/// while Git supplies the implementation's pinned base, HEAD and index stages.
/// Each saved stage requires its complete generation closure. The live canonical
/// source bounds their monotonic progression, including across worktrees.
/// Legacy sources retain their same-root requirement.
pub fn validate_saved_generation_baseline(
    expected_generation: &keelume_model::GenerationId,
    binding: &keelume_model::WorkspaceBinding,
    facts: &AttemptCanonicalFactsV1,
) -> Result<(), AttemptErrorV1> {
    use keelume_model::CanonicalAuthorityContentV1 as C;
    let invalid = || AttemptErrorV1::upstream("generation_baseline_not_saved");
    if !facts.source.matches_project(&binding.project_id)
        || facts.source.generation_id() != expected_generation
        || !facts.source_revalidated
        || facts.source.canonical_root() != &binding.canonical_root
        || facts.base_commit != binding.base_commit
        || &facts.head_commit != head_commit(&binding.head)
        || facts.source.sequence() == 0
    {
        return Err(invalid());
    }
    match &facts.source {
        AttemptCanonicalSourceV2::Segmented(_) | AttemptCanonicalSourceV2::Retirement { .. } => {
            capture_canonical_stages(facts, &[]).ok_or_else(invalid)?;
        }
        AttemptCanonicalSourceV2::Legacy(_) => {
            if binding.canonical_root != binding.implementation_root {
                return Err(invalid());
            }
            for (name, expected) in [
                (
                    ".keelume/events.jsonl",
                    AttemptCanonicalDispositionV1::LedgerPrefix,
                ),
                (
                    ".keelume/project.md",
                    AttemptCanonicalDispositionV1::ImmutableArtifact,
                ),
                (
                    ".keelume/current-v3/pointer.json",
                    AttemptCanonicalDispositionV1::CurrentPointer,
                ),
            ] {
                let path = RepoRelativePath::new(name).expect("fixed canonical path");
                let stages = facts.paths.get(&path).ok_or_else(invalid)?;
                if classify_canonical_path(&facts.source, binding, &path, Some(stages)) != expected
                {
                    return Err(invalid());
                }
                for stage in [&stages.base, &stages.head, &stages.index, &stages.live] {
                    let content = stage
                        .as_ref()
                        .and_then(|stage| stage.content.as_ref())
                        .ok_or_else(invalid)?;
                    if matches!(content, AttemptCanonicalContentV2::Legacy(C::LedgerPrefix { prefix }) if prefix.sequence == 0)
                    {
                        return Err(invalid());
                    }
                }
            }
        }
    }
    Ok(())
}

/// Sole delivery classifier. This never grants direct writes and never infers
/// authority from a .cpb name or a selector. Store membership and Git stages are
/// required even when only the worktree (not HEAD) changed.
pub fn classify_canonical_path(
    source: &AttemptCanonicalSourceV2,
    binding: &keelume_model::WorkspaceBinding,
    path: &RepoRelativePath,
    facts: Option<&AttemptCanonicalPathFactsV1>,
) -> AttemptCanonicalDispositionV1 {
    use AttemptCanonicalDispositionV1 as D;
    if !source.matches_project(&binding.project_id)
        || source.canonical_root() != &binding.canonical_root
        || binding.canonical_root != binding.implementation_root
    {
        return D::SourceMismatch;
    }
    classify_canonical_content(source, path, facts)
}

pub(super) fn is_current_git_profile(
    profile: &keelume_model::current::profile::CurrentProfile,
) -> bool {
    profile == &keelume_model::current::profile::CurrentProfile::product()
}

fn valid_current_coordinate(
    source: &keelume_model::CanonicalAuthoritySourceV1,
    profile: &keelume_model::current::profile::CurrentProfile,
    value: &keelume_model::CanonicalCurrentBaseV2,
) -> bool {
    is_current_git_profile(profile)
        && value.sequence != 0
        && value.byte_offset < value.byte_boundary
        && value.sequence <= source.head.sequence
        && value.byte_boundary <= source.head.byte_length
        && value.path.as_str()
            == format!(
                ".keelume/current-v3/base-{}-{}.json",
                value.sequence,
                &value.raw_digest.as_str()[7..]
            )
        && (value.sequence != source.head.sequence
            || (source.head.event_digest.as_ref() == Some(&value.event_digest)
                && value.byte_boundary == source.head.byte_length))
}

// One stage-policy loop serves both explicit physical formats. The typed
// observations were checked by Store; coordinate bounds do not prove membership.
fn classify_canonical_content(
    source: &AttemptCanonicalSourceV2,
    path: &RepoRelativePath,
    facts: Option<&AttemptCanonicalPathFactsV1>,
) -> AttemptCanonicalDispositionV1 {
    classify_canonical_content_in_stages(source, path, facts, None)
}

fn classify_canonical_content_in_stages(
    source: &AttemptCanonicalSourceV2,
    path: &RepoRelativePath,
    facts: Option<&AttemptCanonicalPathFactsV1>,
    stages: Option<&[AttemptCanonicalSegmentStageV1; 4]>,
) -> AttemptCanonicalDispositionV1 {
    use AttemptCanonicalContentV2 as C;
    use AttemptCanonicalDispositionV1 as D;
    use AttemptCanonicalSourceV2 as S;
    let Some(facts) = facts else {
        return D::MissingFacts;
    };
    // Keep the raw Git observation. Only source 2 can independently prove an
    // immutable path's monotone creation or retirement; an unchanged path,
    // disappearance followed by reappearance, or borrowed membership cannot.
    if facts.renamed && (!source.retirement_aware() || facts.base.is_some() == facts.live.is_some())
    {
        return D::Renamed;
    }
    if !path.as_str().starts_with(".keelume/") || path.as_str() == ".keelume/.gitignore" {
        return D::UnverifiedContent;
    }
    if source.retirement_aware() && stages.is_none() {
        return D::MissingFacts;
    }
    let mut previous: Option<&C> = None;
    let mut last_present: Option<&AttemptCanonicalVersionV1> = None;
    let mut retired = false;
    for (index, stage) in [&facts.base, &facts.head, &facts.index, &facts.live]
        .into_iter()
        .enumerate()
    {
        let Some(stage) = stage else {
            if let Some(last) = last_present {
                if !source.retirement_aware()
                    || stages
                        .and_then(|stages| retirement_evidence(&stages[index], path, last))
                        .is_none()
                {
                    return D::Deleted;
                }
                retired = true;
            }
            continue;
        };
        if stage.mode != 0o100644 {
            return D::NotRegular;
        }
        let Some(content) = canonical_delivery_content(path, facts, stage) else {
            return D::UnverifiedContent;
        };
        if facts.renamed
            && (retired
                || stage.content.as_ref() != Some(content)
                || !canonical_immutable_delivery_eligible(path, content))
        {
            return D::Renamed;
        }
        if source.retirement_aware() {
            if !version_bytes_match(stage, content) {
                return D::UnverifiedContent;
            }
        } else if stage.bytes.is_some() {
            return D::UnverifiedContent;
        }
        let records = stages.and_then(|stages| stages[index].retirements.as_deref());
        let refusal = match (source, content, previous) {
            (S::Legacy(source), C::Legacy(content), None) => {
                check_legacy_transition(source, path, content, None)
            }
            (S::Legacy(source), C::Legacy(content), Some(C::Legacy(old))) => {
                check_legacy_transition(source, path, content, Some(old))
            }
            (S::Segmented(source) | S::Retirement { source, .. }, C::Segmented(content), None) => {
                check_segmented_transition(source, path, content, None, records)
            }
            (
                S::Segmented(source) | S::Retirement { source, .. },
                C::Segmented(content),
                Some(C::Segmented(old)),
            ) => check_segmented_transition(source, path, content, Some(old), records),
            _ => Some(D::UnverifiedContent),
        };
        if let Some(refusal) = refusal {
            return refusal;
        }
        previous = Some(content);
        last_present = Some(stage);
    }
    if retired {
        return D::RetiredVersion;
    }
    match (source, previous) {
        (
            S::Legacy(source),
            Some(C::Legacy(keelume_model::CanonicalAuthorityContentV1::LedgerPrefix { prefix })),
        ) if prefix == &source.head => D::LedgerPrefix,
        (
            _,
            Some(C::Legacy(keelume_model::CanonicalAuthorityContentV1::ImmutableArtifact {
                ..
            })),
        )
        | (
            _,
            Some(C::Segmented(keelume_model::CanonicalSegmentedContentV1::ImmutableArtifact {
                ..
            })),
        ) => D::ImmutableArtifact,
        (_, Some(C::Legacy(keelume_model::CanonicalAuthorityContentV1::CurrentBase { .. })))
        | (_, Some(C::Segmented(keelume_model::CanonicalSegmentedContentV1::CurrentBase { .. }))) => {
            D::CurrentBase
        }
        (_, Some(C::Legacy(keelume_model::CanonicalAuthorityContentV1::CurrentPointer { .. })))
        | (
            _,
            Some(C::Segmented(keelume_model::CanonicalSegmentedContentV1::CurrentPointer {
                ..
            })),
        ) => D::CurrentPointer,
        (
            _,
            Some(C::Segmented(keelume_model::CanonicalSegmentedContentV1::SegmentPrefix {
                prefix,
            })),
        ) if source.physical().is_some_and(|source| {
            prefix.start.ordinal < source.head.active.ordinal || prefix.through == source.cut
        }) =>
        {
            D::SegmentPrefix
        }
        (_, Some(C::Segmented(keelume_model::CanonicalSegmentedContentV1::SegmentSeal { .. }))) => {
            D::SegmentSeal
        }
        (
            _,
            Some(C::Segmented(keelume_model::CanonicalSegmentedContentV1::SegmentHead { head })),
        ) if source.physical().is_some_and(|source| head == &source.head) => D::SegmentHead,
        _ => D::UnverifiedContent,
    }
}

fn check_legacy_transition(
    source: &keelume_model::CanonicalAuthoritySourceV1,
    path: &RepoRelativePath,
    content: &keelume_model::CanonicalAuthorityContentV1,
    previous: Option<&keelume_model::CanonicalAuthorityContentV1>,
) -> Option<AttemptCanonicalDispositionV1> {
    use AttemptCanonicalDispositionV1 as D;
    use keelume_model::CanonicalAuthorityContentV1 as C;
    match content {
        C::LedgerPrefix { prefix } if path.as_str() == ".keelume/events.jsonl" => {
            if prefix.sequence > source.head.sequence
                || prefix.byte_length > source.head.byte_length
                || (prefix.sequence == 0) != prefix.event_digest.is_none()
                || (prefix.sequence == 0) != (prefix.byte_length == 0)
                || (prefix.sequence == source.head.sequence && prefix != &source.head)
            {
                return Some(D::UnverifiedContent);
            }
            if let Some(C::LedgerPrefix { prefix: old }) = previous {
                if prefix.sequence < old.sequence
                    || prefix.byte_length < old.byte_length
                    || (prefix.sequence == old.sequence && prefix != old)
                    || (prefix.sequence > old.sequence && prefix.byte_length <= old.byte_length)
                {
                    return Some(D::PrefixRegression);
                }
            } else if previous.is_some() {
                return Some(D::UnverifiedContent);
            }
        }
        C::ImmutableArtifact { .. }
            if path.as_str() != ".keelume/events.jsonl"
                && !path.as_str().starts_with(".keelume/current-v2/")
                && !path.as_str().starts_with(".keelume/current-v3/") =>
        {
            if previous.is_some_and(|old| old != content) {
                return Some(D::ImmutableChanged);
            }
        }
        C::CurrentBase {
            profile,
            coordinate,
        } if path == &coordinate.path && valid_current_coordinate(source, profile, coordinate) => {
            if previous.is_some_and(|old| old != content) {
                return Some(D::ImmutableChanged);
            }
        }
        C::CurrentPointer {
            profile,
            current,
            previous: prior,
            raw_digest,
        } if path.as_str() == ".keelume/current-v3/pointer.json"
            && valid_current_coordinate(source, profile, current)
            && prior.as_ref().is_none_or(|value| {
                valid_current_coordinate(source, profile, value)
                    && value.sequence < current.sequence
                    && value.byte_boundary <= current.byte_offset
            }) =>
        {
            if let Some(old) = previous {
                let C::CurrentPointer {
                    profile: old_profile,
                    current: old_current,
                    raw_digest: old_digest,
                    ..
                } = old
                else {
                    return Some(D::UnverifiedContent);
                };
                if old_profile != profile {
                    return Some(D::UnverifiedContent);
                }
                if current.sequence < old_current.sequence
                    || current.byte_boundary < old_current.byte_boundary
                    || (current.sequence == old_current.sequence
                        && (current != old_current || raw_digest != old_digest))
                    || (current.sequence > old_current.sequence
                        && current.byte_boundary <= old_current.byte_boundary)
                {
                    return Some(D::CurrentRegression);
                }
            }
        }
        _ => return Some(D::UnverifiedContent),
    }
    None
}

pub(super) fn valid_event_cut(cut: &keelume_model::CanonicalEventCutV1) -> bool {
    (cut.sequence == 0) == cut.event_digest.is_none()
        && (cut.sequence == 0) == (cut.encoded_byte_count == 0)
}

pub(super) fn valid_segment_start(start: &keelume_model::CanonicalSegmentStartV1) -> bool {
    valid_event_cut(&start.before)
        && (start.ordinal == 0) == (start.before.sequence == 0)
        && (start.ordinal == 0) == start.previous_seal_digest.is_none()
}

fn cut_at_or_before(
    earlier: &keelume_model::CanonicalEventCutV1,
    later: &keelume_model::CanonicalEventCutV1,
) -> bool {
    valid_event_cut(earlier)
        && valid_event_cut(later)
        && (earlier == later
            || (earlier.sequence < later.sequence
                && earlier.encoded_byte_count < later.encoded_byte_count))
}

pub(super) fn valid_segmented_source(source: &keelume_model::CanonicalSegmentedSourceV1) -> bool {
    matches!(source.source_format, 1 | 2)
        && is_current_git_profile(&source.profile)
        && valid_segment_start(&source.head.active)
        && cut_at_or_before(&source.head.active.before, &source.cut)
}

pub(super) fn valid_segment_prefix(
    source: &keelume_model::CanonicalSegmentedSourceV1,
    prefix: &keelume_model::CanonicalSegmentPrefixV1,
) -> bool {
    valid_segmented_source(source)
        && valid_segment_start(&prefix.start)
        && prefix.start.ordinal <= source.head.active.ordinal
        && (prefix.start.ordinal != source.head.active.ordinal
            || prefix.start == source.head.active)
        && prefix.byte_length <= keelume_model::canonical::CANONICAL_SEGMENT_MAX_BYTES
        && cut_at_or_before(&prefix.start.before, &prefix.through)
        && cut_at_or_before(&prefix.through, &source.cut)
        && prefix
            .through
            .encoded_byte_count
            .checked_sub(prefix.start.before.encoded_byte_count)
            == Some(prefix.byte_length)
        && (prefix.byte_length == 0) == (prefix.through == prefix.start.before)
}

pub(super) fn valid_segmented_base_coordinates(
    source: &keelume_model::CanonicalSegmentedSourceV1,
    profile: &keelume_model::current::profile::CurrentProfile,
    value: &keelume_model::CanonicalSegmentedBaseV1,
) -> bool {
    let range = &value.anchor_range;
    let resume = &value.resume_at;
    let resumes_after_anchor = (resume.ordinal == range.ordinal
        && resume.byte_boundary == range.byte_boundary)
        || (range.ordinal.checked_add(1) == Some(resume.ordinal) && resume.byte_boundary == 0);
    valid_segmented_source(source)
        && profile == &source.profile
        && value.cut.sequence != 0
        && cut_at_or_before(&value.cut, &source.cut)
        && range.byte_offset < range.byte_boundary
        && range.byte_boundary <= keelume_model::canonical::CANONICAL_SEGMENT_MAX_BYTES
        && range.ordinal <= source.head.active.ordinal
        && resume.ordinal <= source.head.active.ordinal
        && resumes_after_anchor
}

pub(super) fn valid_segmented_base(
    source: &keelume_model::CanonicalSegmentedSourceV1,
    profile: &keelume_model::current::profile::CurrentProfile,
    value: &keelume_model::CanonicalSegmentedBaseV1,
) -> bool {
    valid_segmented_base_coordinates(source, profile, value)
        && value.path.as_str()
            == format!(
                ".keelume/current-v3/base-{}-{}.json",
                value.cut.sequence,
                &value.raw_digest.as_str()[7..]
            )
}

fn segmented_immutable_path(path: &RepoRelativePath, retained_retirement_anchor: bool) -> bool {
    let name = path.as_str();
    name.starts_with(".keelume/")
        && name != ".keelume/.gitignore"
        && name != ".keelume/events.jsonl"
        && !name.starts_with(".keelume/segments-v1/")
        && !name.starts_with(".keelume/current-v2/")
        && (!name.starts_with(".keelume/current-v3/") || retained_retirement_anchor)
}

/// Shape eligibility only. A complete same-stage acquisition and exact
/// physical version are still required; this grants no membership.
pub fn canonical_immutable_delivery_eligible(
    path: &RepoRelativePath,
    content: &AttemptCanonicalContentV2,
) -> bool {
    path.as_str() != ".keelume/project.md"
        && segmented_immutable_path(path, false)
        && matches!(
            content,
            AttemptCanonicalContentV2::Segmented(
                keelume_model::CanonicalSegmentedContentV1::ImmutableArtifact { .. }
            )
        )
}

fn check_segmented_transition(
    source: &keelume_model::CanonicalSegmentedSourceV1,
    path: &RepoRelativePath,
    content: &keelume_model::CanonicalSegmentedContentV1,
    previous: Option<&keelume_model::CanonicalSegmentedContentV1>,
    retirements: Option<&[AttemptCanonicalRetirementStageV2]>,
) -> Option<AttemptCanonicalDispositionV1> {
    use AttemptCanonicalDispositionV1 as D;
    use keelume_model::CanonicalSegmentedContentV1 as C;
    if !valid_segmented_source(source) {
        return Some(D::UnverifiedContent);
    }
    match content {
        C::SegmentPrefix { prefix }
            if path.as_str() == segment_data_path(prefix.start.ordinal)
                && valid_segment_prefix(source, prefix) =>
        {
            if let Some(old) = previous {
                let C::SegmentPrefix { prefix: old } = old else {
                    return Some(D::UnverifiedContent);
                };
                if old.start != prefix.start
                    || !cut_at_or_before(&old.through, &prefix.through)
                    || (old.through == prefix.through && old != prefix)
                    || (old.through.sequence < prefix.through.sequence
                        && old.byte_length >= prefix.byte_length)
                {
                    return Some(D::PrefixRegression);
                }
            }
        }
        C::SegmentSeal { seal }
            if path.as_str() == segment_seal_path(seal.prefix.start.ordinal)
                && seal.prefix.start.ordinal < source.head.active.ordinal
                && valid_segment_prefix(source, &seal.prefix)
                && seal.prefix.byte_length != 0 =>
        {
            if previous.is_some_and(|old| old != content) {
                return Some(D::ImmutableChanged);
            }
        }
        C::SegmentHead { head }
            if path.as_str() == ".keelume/segments-v1/head.json"
                && valid_segment_start(&head.active)
                && head.active.ordinal <= source.head.active.ordinal
                && cut_at_or_before(&head.active.before, &source.cut)
                && (head.active.ordinal != source.head.active.ordinal || head == &source.head) =>
        {
            if let Some(old) = previous {
                let C::SegmentHead { head: old } = old else {
                    return Some(D::UnverifiedContent);
                };
                if head.active.ordinal < old.active.ordinal
                    || (head.active.ordinal == old.active.ordinal && head != old)
                    || !cut_at_or_before(&old.active.before, &head.active.before)
                {
                    return Some(D::CurrentRegression);
                }
            }
        }
        C::ImmutableArtifact { .. }
            if segmented_immutable_path(
                path,
                source.source_format == 2
                    && retirements.is_some_and(|records| {
                        records.iter().any(|record| {
                            retirement_anchor_path(&record.coordinate).as_deref()
                                == Some(path.as_str())
                        })
                    }),
            ) =>
        {
            if previous.is_some_and(|old| old != content) {
                return Some(D::ImmutableChanged);
            }
        }
        C::CurrentBase {
            profile,
            coordinate,
        } if path == &coordinate.path
            && valid_segmented_base_in_stage(source, profile, coordinate, retirements) =>
        {
            if previous.is_some_and(|old| old != content) {
                return Some(D::ImmutableChanged);
            }
        }
        C::CurrentPointer {
            profile,
            current,
            previous: prior,
            raw_digest,
        } if path.as_str() == ".keelume/current-v3/pointer.json"
            && valid_segmented_base_in_stage(source, profile, current, retirements)
            && prior.as_ref().is_none_or(|value| {
                valid_segmented_base_in_stage(source, profile, value, retirements)
                    && value.cut.sequence < current.cut.sequence
                    && value.cut.encoded_byte_count < current.cut.encoded_byte_count
                    && (value.anchor_range.ordinal, value.anchor_range.byte_boundary)
                        <= (
                            current.anchor_range.ordinal,
                            current.anchor_range.byte_offset,
                        )
            }) =>
        {
            if let Some(old) = previous {
                let C::CurrentPointer {
                    profile: old_profile,
                    current: old_current,
                    raw_digest: old_digest,
                    ..
                } = old
                else {
                    return Some(D::UnverifiedContent);
                };
                if old_profile != profile {
                    return Some(D::UnverifiedContent);
                }
                if !cut_at_or_before(&old_current.cut, &current.cut)
                    || (current.cut == old_current.cut
                        && (current != old_current || raw_digest != old_digest))
                {
                    return Some(D::CurrentRegression);
                }
            }
        }
        _ => return Some(D::UnverifiedContent),
    }
    None
}

fn retirement_anchor_path(coordinate: &keelume_model::CanonicalSegmentedBaseV1) -> Option<String> {
    Some(format!(
        ".keelume/current-v3/retirement-anchor-{}-{}.jsonl",
        coordinate.cut.sequence,
        &coordinate.cut.event_digest.as_ref()?.as_str()[7..]
    ))
}

fn version_key(
    path: &RepoRelativePath,
    version: &AttemptCanonicalVersionV1,
) -> Option<keelume_model::current::RetiredGitVersionKeyV1> {
    let bytes = version.bytes.as_ref()?;
    Some(keelume_model::current::RetiredGitVersionKeyV1 {
        path: path.clone(),
        mode: version.mode,
        byte_length: bytes.byte_length,
        raw_digest: bytes.raw_digest.clone(),
    })
}

fn canonical_delivery_content<'a>(
    path: &RepoRelativePath,
    facts: &'a AttemptCanonicalPathFactsV1,
    version: &'a AttemptCanonicalVersionV1,
) -> Option<&'a AttemptCanonicalContentV2> {
    use keelume_model::CanonicalSegmentedContentV1 as C;
    let Some(identity) = version.immutable_delivery.as_ref() else {
        return version.content.as_ref();
    };
    if version.mode != 0o100644
        || identity.byte_length == 0
        || version
            .bytes
            .as_ref()
            .is_some_and(|bytes| bytes != identity)
    {
        return None;
    }
    let origin = [&facts.base, &facts.head, &facts.index, &facts.live]
        .into_iter()
        .flatten()
        .find_map(|candidate| {
            if candidate.mode != version.mode
                || candidate.immutable_delivery.as_ref() != Some(identity)
                || candidate
                    .bytes
                    .as_ref()
                    .is_some_and(|bytes| bytes != identity)
            {
                return None;
            }
            match candidate.content.as_ref()? {
                content @ AttemptCanonicalContentV2::Segmented(C::ImmutableArtifact {
                    raw_digest,
                }) if raw_digest == &identity.raw_digest
                    && canonical_immutable_delivery_eligible(path, content) =>
                {
                    Some(content)
                }
                _ => None,
            }
        })?;
    match version.content.as_ref() {
        None => Some(origin),
        Some(content) if content == origin => Some(content),
        Some(_) => None,
    }
}

fn version_bytes_match(
    version: &AttemptCanonicalVersionV1,
    content: &AttemptCanonicalContentV2,
) -> bool {
    use keelume_model::CanonicalSegmentedContentV1 as C;
    let Some(bytes) = version.bytes.as_ref() else {
        return false;
    };
    let AttemptCanonicalContentV2::Segmented(content) = content else {
        return false;
    };
    let digest = match content {
        C::SegmentPrefix { prefix } => {
            return bytes.byte_length == prefix.byte_length
                && bytes.raw_digest == prefix.bytes_digest;
        }
        C::SegmentSeal { seal } => &seal.raw_digest,
        C::SegmentHead { head } => &head.raw_digest,
        C::ImmutableArtifact { raw_digest } => raw_digest,
        C::CurrentBase { coordinate, .. } => &coordinate.raw_digest,
        C::CurrentPointer { raw_digest, .. } => raw_digest,
    };
    bytes.byte_length != 0 && &bytes.raw_digest == digest
}

fn valid_retirement_record(
    source: &keelume_model::CanonicalSegmentedSourceV1,
    record: &AttemptCanonicalRetirementStageV2,
) -> bool {
    let base = &record.coordinate;
    let range = &base.anchor_range;
    let span = range.byte_boundary.checked_sub(range.byte_offset);
    valid_segmented_base_coordinates(source, &source.profile, base)
        && record.source.sequence != 0
        && range.ordinal != 0
        && record.source.sequence.checked_add(1) == Some(base.cut.sequence)
        && cut_at_or_before(&record.history_before, &record.source)
        && cut_at_or_before(&record.source, &base.cut)
        && span.and_then(|span| record.source.encoded_byte_count.checked_add(span))
            == Some(base.cut.encoded_byte_count)
        && range.byte_offset == 0
        && base.resume_at.ordinal == range.ordinal
        && base.resume_at.byte_boundary == range.byte_boundary
        && base.path.as_str()
            == format!(
                ".keelume/current-v3/retirement-{}-{}.json",
                record.source.sequence,
                &base.raw_digest.as_str()[7..]
            )
        && record.history_start.byte_boundary == 0
        && (record.history_start.ordinal == 0) == (record.history_before.sequence == 0)
        && record.history_start.ordinal <= range.ordinal
        && record.plan.byte_length() != 0
        && record.plan.byte_length() <= keelume_model::canonical::CANONICAL_CONTROL_MAX_BYTES
        && record.retired_versions.as_ref().is_none_or(|reference| {
            reference.byte_length() != 0
                && reference.byte_length() <= keelume_model::canonical::CANONICAL_CONTROL_MAX_BYTES
        })
        && (record.membership && record.retired_versions.is_some()
            || record.retired_version_rows.is_empty())
        && record
            .retired_version_rows
            .windows(2)
            .all(|pair| pair[0].key < pair[1].key)
        && record
            .retired_version_rows
            .iter()
            .all(|row| valid_retired_row(record, row))
}

fn valid_retired_row(
    record: &AttemptCanonicalRetirementStageV2,
    row: &keelume_model::current::RetiredGitVersionV1,
) -> bool {
    use keelume_model::current::RetiredGitVersionRoleV1 as R;
    let path = row.key.path.as_str();
    let number = |value: &str| value.parse::<u64>().ok().filter(|n| n.to_string() == value);
    let control = |prefix: &str, suffix: &str, raw: bool| {
        path.strip_prefix(prefix)
            .and_then(|s| s.strip_suffix(suffix))
            .and_then(|s| s.split_once('-'))
            .is_some_and(|(sequence, digest)| {
                number(sequence).is_some_and(|n| n <= record.source.sequence)
                    && keelume_model::Sha256Digest::new(format!("sha256:{digest}")).is_ok()
                    && (!raw || digest == &row.retired_file.raw_digest.as_str()[7..])
            })
    };
    let namespace = match row.role {
        R::ContentChunk => path
            .strip_prefix(".keelume/content-v1/")
            .and_then(|s| s.split_once('/'))
            .is_some_and(|(digest, name)| {
                keelume_model::Sha256Digest::new(format!("sha256:{digest}")).is_ok()
                    && name.strip_suffix(".raw").is_some_and(|n| {
                        n.parse::<u64>()
                            .is_ok_and(|n| name == format!("{n:020}.raw"))
                    })
            }),
        R::Artifact => [
            ".keelume/plans/",
            ".keelume/surveys/",
            ".keelume/work_packages/",
        ]
        .iter()
        .any(|p| path.starts_with(*p)),
        R::OrdinaryBase => control(".keelume/current-v3/base-", ".json", true),
        R::RetirementBase => control(".keelume/current-v3/retirement-", ".json", true),
        R::RetirementAnchor => control(".keelume/current-v3/retirement-anchor-", ".jsonl", false),
        R::SegmentData | R::SegmentSeal => {
            let suffix = if row.role == R::SegmentData {
                ".jsonl"
            } else {
                ".seal.json"
            };
            path.strip_prefix(".keelume/segments-v1/")
                .and_then(|s| s.strip_suffix(suffix))
                .is_some_and(|n| {
                    n.parse::<u64>().is_ok_and(|ordinal| {
                        n == format!("{ordinal:020}") && ordinal < record.history_start.ordinal
                    })
                })
        }
    };
    if !namespace || row.key.mode != 0o100644 {
        return false;
    }
    if row.role != R::SegmentData {
        return row.segment_prefix.is_none()
            && row.key.byte_length == row.retired_file.byte_length
            && row.key.raw_digest == row.retired_file.raw_digest;
    }
    let Some(prefix) = &row.segment_prefix else {
        return false;
    };
    valid_segment_start(&prefix.start)
        && path == segment_data_path(prefix.start.ordinal)
        && cut_at_or_before(&prefix.start.before, &prefix.through)
        && cut_at_or_before(&prefix.through, &record.history_before)
        && prefix
            .start
            .before
            .encoded_byte_count
            .checked_add(row.key.byte_length)
            == Some(prefix.through.encoded_byte_count)
        && (row.key.byte_length == 0) == (prefix.through == prefix.start.before)
        && row.key.byte_length <= row.retired_file.byte_length
        && (row.key.byte_length != row.retired_file.byte_length
            || row.key.raw_digest == row.retired_file.raw_digest)
}

fn retired_row_matches_present(
    path: &RepoRelativePath,
    version: &AttemptCanonicalVersionV1,
    row: &keelume_model::current::RetiredGitVersionV1,
) -> bool {
    use keelume_model::CanonicalSegmentedContentV1 as C;
    use keelume_model::current::RetiredGitVersionRoleV1 as R;
    if version_key(path, version).as_ref() != Some(&row.key) {
        return false;
    }
    match &version.content {
        Some(AttemptCanonicalContentV2::Segmented(C::SegmentPrefix { prefix })) => {
            row.role == R::SegmentData
                && row.segment_prefix.as_ref().is_some_and(|value| {
                    value.start == prefix.start && value.through == prefix.through
                })
        }
        Some(AttemptCanonicalContentV2::Segmented(C::SegmentSeal { .. })) => {
            row.role == R::SegmentSeal
        }
        Some(AttemptCanonicalContentV2::Segmented(C::CurrentBase { coordinate, .. })) => {
            if coordinate
                .path
                .as_str()
                .starts_with(".keelume/current-v3/base-")
            {
                row.role == R::OrdinaryBase
            } else {
                row.role == R::RetirementBase
            }
        }
        Some(AttemptCanonicalContentV2::Segmented(C::ImmutableArtifact { .. })) => matches!(
            row.role,
            R::ContentChunk | R::Artifact | R::RetirementAnchor
        ),
        _ => false,
    }
}

fn retirement_evidence<'a>(
    stage: &'a AttemptCanonicalSegmentStageV1,
    path: &RepoRelativePath,
    last_present: &AttemptCanonicalVersionV1,
) -> Option<&'a keelume_model::current::RetiredGitVersionV1> {
    let key = version_key(path, last_present)?;
    let record = retirement_floor(stage.retirements.as_deref())?;
    record.retired_versions.as_ref()?;
    let index = record
        .retired_version_rows
        .binary_search_by(|row| row.key.cmp(&key))
        .ok()?;
    let row = &record.retired_version_rows[index];
    retired_row_matches_present(path, last_present, row).then_some(row)
}

fn retirement_floor(
    retirements: Option<&[AttemptCanonicalRetirementStageV2]>,
) -> Option<&AttemptCanonicalRetirementStageV2> {
    retirements?
        .iter()
        .filter(|record| record.membership)
        .max_by_key(|record| record.coordinate.cut.sequence)
}

fn valid_segmented_base_in_stage(
    source: &keelume_model::CanonicalSegmentedSourceV1,
    profile: &keelume_model::current::profile::CurrentProfile,
    value: &keelume_model::CanonicalSegmentedBaseV1,
    retirements: Option<&[AttemptCanonicalRetirementStageV2]>,
) -> bool {
    valid_segmented_base(source, profile, value)
        || (source.source_format == 2
            && retirements.is_some_and(|records| {
                records.iter().any(|record| {
                    record.coordinate == *value && valid_retirement_record(source, record)
                })
            }))
}

fn segment_data_path(ordinal: u64) -> String {
    format!(".keelume/segments-v1/{ordinal:020}.jsonl")
}
fn segment_seal_path(ordinal: u64) -> String {
    format!(".keelume/segments-v1/{ordinal:020}.seal.json")
}

fn stage_at(
    facts: &AttemptCanonicalPathFactsV1,
    stage: usize,
) -> Option<&AttemptCanonicalVersionV1> {
    match stage {
        0 => facts.base.as_ref(),
        1 => facts.head.as_ref(),
        2 => facts.index.as_ref(),
        3 => facts.live.as_ref(),
        _ => None,
    }
}

fn segmented_stage_content<'a>(
    paths: &'a BTreeMap<RepoRelativePath, AttemptCanonicalPathFactsV1>,
    path: &str,
    stage: usize,
) -> Option<&'a keelume_model::CanonicalSegmentedContentV1> {
    let path = RepoRelativePath::new(path).ok()?;
    let facts = paths.get(&path)?;
    if facts.renamed {
        return None;
    }
    let value = stage_at(facts, stage)?;
    if value.mode != 0o100644 {
        return None;
    }
    match value.content.as_ref()? {
        AttemptCanonicalContentV2::Segmented(content) => Some(content),
        AttemptCanonicalContentV2::Legacy(_) => None,
    }
}

/// Both segmented formats require the complete suffix of each actual stage.
/// Source 1 starts at genesis; source 2 takes H only from qualified membership.
pub(super) fn capture_segmented_stages(
    source: &keelume_model::CanonicalSegmentedSourceV1,
    paths: &BTreeMap<RepoRelativePath, AttemptCanonicalPathFactsV1>,
) -> Option<Box<[AttemptCanonicalSegmentStageV1; 4]>> {
    capture_segmented_stages_inner(
        &AttemptCanonicalSourceV2::Segmented(source.clone()),
        paths,
        None,
        &[],
    )
}

pub(super) fn capture_canonical_stages(
    facts: &AttemptCanonicalFactsV1,
    additional: &[RepoRelativePath],
) -> Option<Box<[AttemptCanonicalSegmentStageV1; 4]>> {
    if let AttemptCanonicalSourceV2::Segmented(source) = &facts.source
        && facts.retirements.is_none()
    {
        return capture_segmented_stages(source, &facts.paths);
    }
    capture_segmented_stages_inner(
        &facts.source,
        &facts.paths,
        facts.retirements.as_ref(),
        additional,
    )
}

fn collect_retirement_uses(
    path: &RepoRelativePath,
    facts: &AttemptCanonicalPathFactsV1,
    stages: &[AttemptCanonicalSegmentStageV1; 4],
    used: &mut [BTreeSet<keelume_model::current::RetiredGitVersionKeyV1>; 4],
) {
    let mut last = None;
    for (index, stage) in stages.iter().enumerate() {
        if let Some(present) = stage_at(facts, index) {
            last = Some(present);
        } else if let Some(present) = last
            && let Some(row) = retirement_evidence(stage, path, present)
        {
            used[index].insert(row.key.clone());
        }
    }
}

fn capture_segmented_stages_inner(
    wrapped: &AttemptCanonicalSourceV2,
    paths: &BTreeMap<RepoRelativePath, AttemptCanonicalPathFactsV1>,
    retirements: Option<&[Vec<AttemptCanonicalRetirementStageV2>; 4]>,
    additional: &[RepoRelativePath],
) -> Option<Box<[AttemptCanonicalSegmentStageV1; 4]>> {
    use keelume_model::CanonicalSegmentedContentV1 as C;
    let source = wrapped.physical()?;
    if !valid_segmented_source(source)
        || wrapped.retirement_aware() != retirements.is_some()
        || (!wrapped.retirement_aware() && source.source_format != 1)
    {
        return None;
    }
    let mut required = BTreeSet::new();
    let mut stages = Vec::with_capacity(4);
    for stage in 0..4 {
        let C::SegmentHead { head } =
            segmented_stage_content(paths, ".keelume/segments-v1/head.json", stage)?
        else {
            return None;
        };
        let records = retirements.map(|records| records[stage].as_slice());
        if records.is_some_and(|records| {
            records
                .iter()
                .any(|record| !valid_retirement_record(source, record))
        }) {
            return None;
        }
        let retired = retirement_floor(records);
        let floor = retired.map_or(0, |record| record.history_start.ordinal);
        // The bound applies to the required retained suffix, never its gaps.
        if head.active.ordinal > source.head.active.ordinal
            || head.active.ordinal.checked_sub(floor)?.checked_add(1)? > paths.len() as u64
        {
            return None;
        }
        let C::CurrentPointer {
            profile,
            current,
            previous,
            raw_digest: pointer_raw_digest,
        } = segmented_stage_content(paths, ".keelume/current-v3/pointer.json", stage)?
        else {
            return None;
        };
        if profile != &source.profile {
            return None;
        }
        let C::ImmutableArtifact {
            raw_digest: project_raw_digest,
        } = segmented_stage_content(paths, ".keelume/project.md", stage)?
        else {
            return None;
        };
        for name in [
            ".keelume/segments-v1/head.json",
            ".keelume/current-v3/pointer.json",
            ".keelume/project.md",
        ] {
            required.insert(RepoRelativePath::new(name).ok()?);
        }
        let mut last_seal: Option<&keelume_model::CanonicalSegmentSealV1> = None;
        let mut active_prefix = None;
        let mut retained_start = None;
        for ordinal in floor..=head.active.ordinal {
            let name = segment_data_path(ordinal);
            let C::SegmentPrefix { prefix } = segmented_stage_content(paths, &name, stage)? else {
                return None;
            };
            if prefix.start.ordinal != ordinal || !valid_segment_prefix(source, prefix) {
                return None;
            }
            match last_seal {
                None if ordinal == floor
                    && retired.map_or(prefix.start.before.sequence == 0, |record| {
                        prefix.start.before == record.history_before
                    })
                    && (ordinal == 0) == prefix.start.previous_seal_digest.is_none() => {}
                Some(seal)
                    if prefix.start.before == seal.prefix.through
                        && prefix.start.previous_seal_digest.as_ref() == Some(&seal.raw_digest) => {
                }
                _ => return None,
            }
            required.insert(RepoRelativePath::new(name).ok()?);
            if ordinal == floor {
                retained_start = Some(prefix.start.clone());
            }
            if ordinal < head.active.ordinal {
                let name = segment_seal_path(ordinal);
                let C::SegmentSeal { seal } = segmented_stage_content(paths, &name, stage)? else {
                    return None;
                };
                if seal.prefix != *prefix || seal.prefix.byte_length == 0 {
                    return None;
                }
                required.insert(RepoRelativePath::new(name).ok()?);
                last_seal = Some(seal);
            } else {
                if prefix.start != head.active || prefix.through.sequence == 0 {
                    return None;
                }
                active_prefix = Some(prefix);
            }
        }
        let active_prefix = active_prefix?;
        let stage_cut = &active_prefix.through;
        if stage == 3 && (head != &source.head || stage_cut != &source.cut) {
            return None;
        }
        for coordinate in std::iter::once(current).chain(previous.as_ref()) {
            let C::CurrentBase {
                profile: base_profile,
                coordinate: actual,
            } = segmented_stage_content(paths, coordinate.path.as_str(), stage)?
            else {
                return None;
            };
            if actual != coordinate
                || base_profile != profile
                || !valid_segmented_base_in_stage(source, profile, coordinate, records)
                || !cut_at_or_before(&coordinate.cut, stage_cut)
                || coordinate.resume_at.ordinal > head.active.ordinal
            {
                return None;
            }
            let name = segment_data_path(coordinate.anchor_range.ordinal);
            let C::SegmentPrefix { prefix } = segmented_stage_content(paths, &name, stage)? else {
                return None;
            };
            if coordinate.anchor_range.byte_boundary > prefix.byte_length {
                return None;
            }
            if coordinate.resume_at.ordinal == coordinate.anchor_range.ordinal {
                if coordinate.resume_at.byte_boundary != coordinate.anchor_range.byte_boundary {
                    return None;
                }
            } else {
                let name = segment_data_path(coordinate.resume_at.ordinal);
                let C::SegmentPrefix { prefix } = segmented_stage_content(paths, &name, stage)?
                else {
                    return None;
                };
                if prefix.start.before != coordinate.cut || coordinate.resume_at.byte_boundary != 0
                {
                    return None;
                }
            }
            required.insert(coordinate.path.clone());
        }
        stages.push(AttemptCanonicalSegmentStageV1 {
            retained_start: retained_start?,
            head: head.clone(),
            active_prefix: active_prefix.clone(),
            project_raw_digest: project_raw_digest.clone(),
            current: current.clone(),
            previous: previous.clone(),
            pointer_raw_digest: pointer_raw_digest.clone(),
            retirements: records.map(|records| records.to_vec()),
        });
    }
    let mut stages: Box<[AttemptCanonicalSegmentStageV1; 4]> =
        stages.into_boxed_slice().try_into().ok()?;
    if !validate_segmented_stages(source, &stages) {
        return None;
    }
    let mut used: [BTreeSet<keelume_model::current::RetiredGitVersionKeyV1>; 4] =
        std::array::from_fn(|_| BTreeSet::new());
    // Classify against the complete stage rows before retaining only the D
    // keys actually used, including independently proved renamed artifacts.
    for path in required.iter().chain(additional) {
        let observed = paths.get(path);
        let accepted = classify_canonical_content_in_stages(wrapped, path, observed, Some(&stages))
            .excludes_delivery()
            && observed
                .is_some_and(|facts| segmented_path_matches_stages(source, &stages, path, facts));
        if !accepted {
            if required.contains(path) {
                return None;
            }
            continue;
        }
        collect_retirement_uses(path, observed?, &stages, &mut used);
    }
    for (index, stage) in stages.iter_mut().enumerate() {
        if let Some(records) = &mut stage.retirements {
            let latest =
                retirement_floor(Some(records)).map(|record| record.coordinate.path.clone());
            for record in records {
                if latest.as_ref() == Some(&record.coordinate.path) {
                    record
                        .retired_version_rows
                        .retain(|row| used[index].contains(&row.key));
                } else {
                    record.retired_version_rows.clear();
                }
            }
        }
    }
    Some(stages)
}

fn segmented_stage_source(
    source: &keelume_model::CanonicalSegmentedSourceV1,
    stage: &AttemptCanonicalSegmentStageV1,
) -> keelume_model::CanonicalSegmentedSourceV1 {
    keelume_model::CanonicalSegmentedSourceV1 {
        source_format: source.source_format,
        generation_id: source.generation_id.clone(),
        canonical_root: source.canonical_root.clone(),
        profile: source.profile.clone(),
        cut: stage.active_prefix.through.clone(),
        head: stage.head.clone(),
    }
}

pub(super) fn validate_segmented_stages(
    source: &keelume_model::CanonicalSegmentedSourceV1,
    stages: &[AttemptCanonicalSegmentStageV1; 4],
) -> bool {
    use keelume_model::CanonicalSegmentedContentV1 as C;
    if !valid_segmented_source(source) {
        return false;
    }
    let pointer_path =
        RepoRelativePath::new(".keelume/current-v3/pointer.json").expect("fixed path");
    let mut previous: Option<&AttemptCanonicalSegmentStageV1> = None;
    for stage in stages {
        let local = segmented_stage_source(source, stage);
        let pointer = C::CurrentPointer {
            profile: source.profile.clone(),
            current: stage.current.clone(),
            previous: stage.previous.clone(),
            raw_digest: stage.pointer_raw_digest.clone(),
        };
        let old_pointer = previous.map(|old| C::CurrentPointer {
            profile: source.profile.clone(),
            current: old.current.clone(),
            previous: old.previous.clone(),
            raw_digest: old.pointer_raw_digest.clone(),
        });
        let records = stage.retirements.as_deref();
        let floor = retirement_floor(records);
        let mut row_keys = BTreeMap::new();
        if (source.source_format == 2) != records.is_some()
            || records.is_some_and(|records| {
                records
                    .windows(2)
                    .any(|pair| pair[0].coordinate.path >= pair[1].coordinate.path)
                    || records.iter().any(|record| {
                        !valid_retirement_record(&local, record)
                            || (record.membership
                                && (record.coordinate.anchor_range.ordinal
                                    < stage.retained_start.ordinal
                                    || !cut_at_or_before(
                                        &stage.retained_start.before,
                                        &record.source,
                                    )))
                            || record.retired_version_rows.iter().any(|row| {
                                row_keys
                                    .insert(row.key.clone(), row.clone())
                                    .is_some_and(|old| old != *row)
                            })
                    })
            })
            || !valid_segment_start(&stage.retained_start)
            || floor.map_or(stage.retained_start.ordinal != 0, |record| {
                stage.retained_start.ordinal != record.history_start.ordinal
                    || stage.retained_start.before != record.history_before
            })
            || stage.active_prefix.through.sequence == 0
            || stage.head.active != stage.active_prefix.start
            || !valid_segment_prefix(&local, &stage.active_prefix)
            || !valid_segment_prefix(source, &stage.active_prefix)
            || check_segmented_transition(
                &local,
                &pointer_path,
                &pointer,
                old_pointer.as_ref(),
                records,
            )
            .is_some()
        {
            return false;
        }
        for base in std::iter::once(&stage.current).chain(stage.previous.as_ref()) {
            if base.anchor_range.ordinal < stage.retained_start.ordinal
                || !base_matches_stage(source, base, stage)
            {
                return false;
            }
        }
        if let Some(old) = previous {
            if old.retained_start.ordinal > stage.retained_start.ordinal
                || !cut_at_or_before(&old.retained_start.before, &stage.retained_start.before)
                || (old.retained_start.ordinal == stage.retained_start.ordinal
                    && old.retained_start != stage.retained_start)
                || old.project_raw_digest != stage.project_raw_digest
                || !cut_at_or_before(&old.active_prefix.through, &stage.active_prefix.through)
                || old.head.active.ordinal > stage.head.active.ordinal
                || (old.head.active.ordinal == stage.head.active.ordinal
                    && (old.head != stage.head
                        || old.active_prefix.start != stage.active_prefix.start
                        || (old.active_prefix.through == stage.active_prefix.through
                            && old.active_prefix != stage.active_prefix)))
                || (old.head.active.ordinal < stage.head.active.ordinal
                    && !cut_at_or_before(&old.active_prefix.through, &stage.head.active.before))
            {
                return false;
            }
        }
        previous = Some(stage);
    }
    stages[3].head == source.head && stages[3].active_prefix.through == source.cut
}

fn base_matches_stage(
    source: &keelume_model::CanonicalSegmentedSourceV1,
    base: &keelume_model::CanonicalSegmentedBaseV1,
    stage: &AttemptCanonicalSegmentStageV1,
) -> bool {
    let ordinal = stage.head.active.ordinal;
    valid_segmented_base_in_stage(source, &source.profile, base, stage.retirements.as_deref())
        && cut_at_or_before(&base.cut, &stage.active_prefix.through)
        && (base.anchor_range.ordinal >= stage.retained_start.ordinal
            || stage
                .retirements
                .as_ref()
                .is_some_and(|records| records.iter().any(|record| record.coordinate == *base)))
        && base.anchor_range.ordinal <= ordinal
        && base.resume_at.ordinal <= ordinal
        && (base.anchor_range.ordinal != ordinal
            || base.anchor_range.byte_boundary <= stage.active_prefix.byte_length)
        && (base.resume_at.ordinal != ordinal
            || base.resume_at.byte_boundary <= stage.active_prefix.byte_length)
        && (base.resume_at.ordinal != ordinal
            || base.resume_at.byte_boundary != 0
            || base.cut == stage.head.active.before)
}

/// Recheck relationships retained by a historical projection. Store checked
/// physical membership/body closure at acquisition; no digest-only membership
/// inference or new cold Git reread is introduced here.
fn segmented_path_matches_stages(
    source: &keelume_model::CanonicalSegmentedSourceV1,
    stages: &[AttemptCanonicalSegmentStageV1; 4],
    path: &RepoRelativePath,
    facts: &AttemptCanonicalPathFactsV1,
) -> bool {
    use keelume_model::CanonicalSegmentedContentV1 as C;
    for (index, stage) in stages.iter().enumerate() {
        let Some(value) = stage_at(facts, index) else {
            continue;
        };
        let Some(delivery) = canonical_delivery_content(path, facts, value) else {
            return false;
        };
        let AttemptCanonicalContentV2::Segmented(content) = delivery else {
            return false;
        };
        if value.mode != 0o100644
            || (source.source_format == 2 && !version_bytes_match(value, delivery))
            || (source.source_format == 1 && value.bytes.is_some())
        {
            return false;
        }
        let local = segmented_stage_source(source, stage);
        if check_segmented_transition(&local, path, content, None, stage.retirements.as_deref())
            .is_some()
        {
            return false;
        }
        let valid = match content {
            C::SegmentPrefix { prefix } => {
                if prefix.start.ordinal < stage.retained_start.ordinal {
                    return false;
                }
                if prefix.start.ordinal == stage.head.active.ordinal {
                    prefix == &stage.active_prefix
                } else {
                    cut_at_or_before(&prefix.through, &stage.head.active.before)
                }
            }
            C::SegmentSeal { seal } => {
                seal.prefix.start.ordinal >= stage.retained_start.ordinal
                    && cut_at_or_before(&seal.prefix.through, &stage.head.active.before)
            }
            C::SegmentHead { head } => head == &stage.head,
            C::CurrentBase { coordinate, .. } => base_matches_stage(source, coordinate, stage),
            C::CurrentPointer {
                current,
                previous,
                raw_digest,
                ..
            } => {
                current == &stage.current
                    && previous == &stage.previous
                    && raw_digest == &stage.pointer_raw_digest
            }
            C::ImmutableArtifact { raw_digest } => {
                path.as_str() != ".keelume/project.md" || raw_digest == &stage.project_raw_digest
            }
        };
        if !valid {
            return false;
        }
    }
    true
}

pub(super) fn capture_legacy_generation_paths(
    facts: &AttemptCanonicalFactsV1,
) -> Option<BTreeMap<RepoRelativePath, AttemptCanonicalPathFactsV1>> {
    [
        ".keelume/events.jsonl",
        ".keelume/project.md",
        ".keelume/current-v3/pointer.json",
    ]
    .into_iter()
    .map(|name| {
        let path = RepoRelativePath::new(name).ok()?;
        Some((path.clone(), facts.paths.get(&path)?.clone()))
    })
    .collect()
}

impl AttemptWorksetObservationsV1 {
    /// Cumulative diff and workset consumers share this exact decision. Raw
    /// observations stay available even for paths which are legitimately excluded.
    pub fn project_delivery_paths(
        &self,
        attempt_id: &AttemptId,
        policy: Option<&keelume_model::WorksetPolicyV1>,
        binding: &keelume_model::WorkspaceBinding,
        base_commit: &GitCommitId,
        raw_paths: &[RepoRelativePath],
    ) -> Result<Option<AttemptCanonicalProjectionV1>, AttemptErrorV1> {
        let Some(version) = policy.and_then(|policy| policy.canonical_projection) else {
            return Ok(None);
        };
        let facts = self
            .canonical
            .as_ref()
            .ok_or_else(|| workset_changed(attempt_id))?;
        if !facts.source_revalidated
            || !facts.source.matches_project(&binding.project_id)
            || &facts.base_commit != base_commit
            || facts.source.canonical_root() != &binding.canonical_root
            || facts.head_commit != *head_commit(&self.initial.accepted_head)
            || self.initial.accepted_head != self.final_inventory.accepted_head
            || self.initial.index_stamp != self.final_inventory.index_stamp
            || self.initial.tracked != self.final_inventory.tracked
            || self.initial.gitlinks != self.final_inventory.gitlinks
        {
            return Err(workset_changed(attempt_id));
        }
        let mut raw_changed_paths = raw_paths.to_vec();
        raw_changed_paths.sort();
        raw_changed_paths.dedup();
        let segmented_stages = match &facts.source {
            AttemptCanonicalSourceV2::Legacy(_) => None,
            AttemptCanonicalSourceV2::Segmented(_)
            | AttemptCanonicalSourceV2::Retirement { .. } => Some(
                capture_canonical_stages(facts, &raw_changed_paths)
                    .ok_or_else(|| workset_changed(attempt_id))?,
            ),
        };
        let mut excluded = BTreeMap::new();
        for path in &raw_changed_paths {
            let observed = facts.paths.get(path);
            let valid_index = match (self.final_inventory.tracked.get(path), observed) {
                (Some(mode), Some(fact)) => fact.index.as_ref().is_some_and(|v| v.mode == *mode),
                (None, Some(fact)) => fact.index.is_none(),
                _ => false,
            };
            if valid_index
                && match (&facts.source, &segmented_stages, observed) {
                    (
                        AttemptCanonicalSourceV2::Segmented(source)
                        | AttemptCanonicalSourceV2::Retirement { source, .. },
                        Some(stages),
                        Some(observed),
                    ) => segmented_path_matches_stages(source, stages, path, observed),
                    (AttemptCanonicalSourceV2::Legacy(_), None, _) => true,
                    _ => false,
                }
                && !self
                    .final_inventory
                    .gitlinks
                    .iter()
                    .any(|root| PathRule::Tree(root.clone()).matches(path))
                && binding.canonical_root == binding.implementation_root
                && classify_canonical_content_in_stages(
                    &facts.source,
                    path,
                    observed,
                    segmented_stages.as_deref(),
                )
                .excludes_delivery()
            {
                excluded.insert(path.clone(), observed.expect("classified facts").clone());
            }
        }
        Ok(Some(AttemptCanonicalProjectionV1 {
            version,
            source: facts.source.clone(),
            base_commit: base_commit.clone(),
            head_commit: facts.head_commit.clone(),
            raw_changed_paths,
            excluded,
            segmented_stages,
        }))
    }
}

/// Each scan owns its own physical observations. An initial-only file cannot
/// borrow a later scan's facts after it has disappeared.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AttemptPolicyScanV1 {
    pub implementation_root: OpaqueLocator,
    pub canonical_root: OpaqueLocator,
    pub source_revalidated: bool,
    pub paths: BTreeMap<RepoRelativePath, (PathTargetKind, PathTargetKind)>,
    pub reserved_name_cases:
        BTreeMap<RepoRelativePath, keelume_model::materials::MaterialReservedNameCaseV1>,
    pub owned_cache: BTreeMap<RepoRelativePath, keelume_model::OwnedDerivedCacheObservationV1>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AttemptPolicyObservationsV1 {
    pub initial: AttemptPolicyScanV1,
    pub final_scan: AttemptPolicyScanV1,
    /// Same tracked-diff observation as tracked_changes, taken after scan two.
    pub final_tracked_changes: Vec<RepoRelativePath>,
}

/// Selector matching has one owner for both acquisition and action guards.
pub fn workset_policy_matches(
    policy: &keelume_model::WorksetPolicyV1,
    path: &RepoRelativePath,
) -> bool {
    use keelume_model::{WorksetBasenameScopeV1 as Scope, WorksetSelectorV1 as Rule};
    let within = |directory: &RepoRelativePath| {
        path.as_str()
            .strip_prefix(directory.as_str())
            .is_some_and(|rest| rest.starts_with('/'))
    };
    let material = crate::materials::classify_material_path(path)
        != keelume_model::materials::MaterialPathClassV1::Outside;
    if material {
        return policy.effective_rules.iter().any(|rule| matches!(
            rule,
            Rule::Directory { path: directory }
                if crate::materials::is_auxiliary_material_directory(directory) && within(directory)
        ));
    }
    policy.effective_rules.iter().any(|rule| match rule {
        Rule::ExactFile { path: exact } => exact == path,
        Rule::Directory { path: directory } => within(directory),
        Rule::Basename { scope, name } => {
            path.as_str().rsplit('/').next() == Some(name.as_str())
                && match scope {
                    Scope::Directory { path: directory } => within(directory),
                    Scope::ImplementationNonprotected => true,
                }
        }
        Rule::Suffix { directory, suffix } => {
            within(directory)
                && path
                    .as_str()
                    .rsplit('/')
                    .next()
                    .is_some_and(|name| name.ends_with(suffix.as_str()))
        }
    })
}

/// Bounded explanation for one path under an explicit policy and source scan.
/// It is neither a write grant nor a persistent second inventory.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AttemptWorksetPathDispositionV1 {
    ExcludedAuxiliary,
    ExcludedOwnedCache,
    NotMatched,
    Tracked,
    UnknownMembership,
    Protected,
    Gitlink,
    MissingPhysicalFacts,
    NotRegular,
    SourceMismatch,
}

impl AttemptPolicyScanV1 {
    fn matches_binding(&self, binding: &keelume_model::WorkspaceBinding) -> bool {
        self.source_revalidated
            && self.implementation_root == binding.implementation_root
            && self.canonical_root == binding.canonical_root
    }

    pub fn classify_path(
        &self,
        inventory: &AttemptInventoryFactsV1,
        policy: &keelume_model::WorksetPolicyV1,
        binding: &keelume_model::WorkspaceBinding,
        path: &RepoRelativePath,
    ) -> AttemptWorksetPathDispositionV1 {
        use AttemptWorksetPathDispositionV1 as D;
        if !self.matches_binding(binding) {
            return D::SourceMismatch;
        }
        if inventory.tracked.contains_key(path) {
            return D::Tracked;
        }
        if !inventory.untracked.contains(path) && !inventory.ignored.contains(path) {
            return D::UnknownMembership;
        }
        let protection = AttemptPathPolicyV1 {
            allowed: vec![],
            protected: vec![],
            ignored: IgnoredPolicy::Deny,
        };
        let absolute = format!(
            "{}/{}",
            binding.implementation_root.as_str().trim_end_matches('/'),
            path.as_str()
        );
        let canonical = binding.canonical_root.as_str().trim_end_matches('/');
        let owned_cache = self.owned_cache.get(path).is_some_and(|observation| {
            observation.locator.as_str() == absolute
                && absolute
                    == format!(
                        "{canonical}/{}",
                        observation.member.canonical_relative_path()
                    )
        });
        if !owned_cache && !workset_policy_matches(policy, path) {
            return D::NotMatched;
        }
        let auxiliary_material = binding.canonical_root == binding.implementation_root
            && crate::materials::is_auxiliary_material_directory(path);
        if auxiliary_material
            && crate::materials::require_non_git_control_path(
                path,
                self.reserved_name_cases
                    .get(path)
                    .copied()
                    .unwrap_or(keelume_model::materials::MaterialReservedNameCaseV1::NotRequired),
            )
            .is_err()
        {
            return D::Protected;
        }
        // Separated implementation roots retain their canonical boundary.
        let canonical_overlap = binding.canonical_root != binding.implementation_root
            && (absolute == canonical
                || absolute
                    .strip_prefix(canonical)
                    .is_some_and(|rest| rest.starts_with('/')));
        // Store facts may identify one exact derived cache inside the canonical
        // boundary. They never exempt Git metadata or a user-selected subtree.
        if protection.check_unconditional(path).is_err()
            || (!owned_cache
                && ((!auxiliary_material && protection.check_nonprotected(path).is_err())
                    || canonical_overlap
                    || path.as_str() == ".runtime"
                    || path.as_str().starts_with(".runtime/")))
        {
            return D::Protected;
        }
        if inventory
            .gitlinks
            .iter()
            .any(|root| PathRule::Tree(root.clone()).matches(path))
        {
            return D::Gitlink;
        }
        match self.paths.get(path) {
            Some((PathTargetKind::RegularFile, PathTargetKind::RegularFile)) => {
                if owned_cache {
                    D::ExcludedOwnedCache
                } else {
                    D::ExcludedAuxiliary
                }
            }
            Some(_) => D::NotRegular,
            None => D::MissingPhysicalFacts,
        }
    }
}

fn excluded_paths(
    inventory: &AttemptInventoryFactsV1,
    scan: &AttemptPolicyScanV1,
    policy: &keelume_model::WorksetPolicyV1,
    binding: &keelume_model::WorkspaceBinding,
    attempt_id: &AttemptId,
) -> Result<BTreeSet<RepoRelativePath>, AttemptErrorV1> {
    if !scan.matches_binding(binding) {
        return Err(workset_changed(attempt_id));
    }
    Ok(inventory
        .untracked
        .union(&inventory.ignored)
        .filter(|path| {
            matches!(
                scan.classify_path(inventory, policy, binding, path),
                AttemptWorksetPathDispositionV1::ExcludedAuxiliary
                    | AttemptWorksetPathDispositionV1::ExcludedOwnedCache
            )
        })
        .cloned()
        .collect())
}

impl AttemptWorksetObservationsV1 {
    pub fn workset(
        &self,
        attempt_id: &AttemptId,
        baseline: Option<&AttemptBaselineInventoryV1>,
    ) -> Result<AttemptWorksetV1, AttemptErrorV1> {
        self.evaluate_workset(attempt_id, baseline, None, None)
    }

    pub fn workset_with_policy(
        &self,
        attempt_id: &AttemptId,
        baseline: Option<&AttemptBaselineInventoryV1>,
        policy: Option<&keelume_model::WorksetPolicyV1>,
        binding: &keelume_model::WorkspaceBinding,
    ) -> Result<AttemptWorksetV1, AttemptErrorV1> {
        self.evaluate_workset(attempt_id, baseline, policy, Some(binding))
    }

    fn evaluate_workset(
        &self,
        attempt_id: &AttemptId,
        baseline: Option<&AttemptBaselineInventoryV1>,
        policy: Option<&keelume_model::WorksetPolicyV1>,
        binding: Option<&keelume_model::WorkspaceBinding>,
    ) -> Result<AttemptWorksetV1, AttemptErrorV1> {
        let canonical = match (policy.and_then(|p| p.canonical_projection), binding) {
            (Some(_), Some(binding)) => {
                let facts = self
                    .canonical
                    .as_ref()
                    .ok_or_else(|| workset_changed(attempt_id))?;
                let mut paths = self.tracked_changes.clone();
                paths.extend(self.initial.untracked.union(&self.initial.ignored).cloned());
                paths.extend(
                    self.final_inventory
                        .untracked
                        .union(&self.final_inventory.ignored)
                        .cloned(),
                );
                self.project_delivery_paths(
                    attempt_id,
                    policy,
                    binding,
                    &facts.base_commit,
                    &paths,
                )?
            }
            (Some(_), None) => return Err(workset_changed(attempt_id)),
            (None, _) => None,
        };
        let is_canonical = |path: &RepoRelativePath| {
            canonical
                .as_ref()
                .is_some_and(|p| p.excluded.contains_key(path))
        };
        let relevant = if let Some(policy) = policy {
            let observed = self
                .policy_observations
                .as_ref()
                .ok_or_else(|| workset_changed(attempt_id))?;
            let binding = binding.ok_or_else(|| workset_changed(attempt_id))?;
            if self.initial.accepted_head != self.final_inventory.accepted_head
                || self.initial.index_stamp != self.final_inventory.index_stamp
                || self.initial.tracked != self.final_inventory.tracked
                || self.initial.gitlinks != self.final_inventory.gitlinks
                || self.tracked_changes != observed.final_tracked_changes
            {
                return Err(workset_changed(attempt_id));
            }
            let mut initial_relevant = self.initial.clone();
            let mut final_relevant = self.final_inventory.clone();
            for (inventory, scan) in [
                (&mut initial_relevant, &observed.initial),
                (&mut final_relevant, &observed.final_scan),
            ] {
                let excluded = excluded_paths(inventory, scan, policy, binding, attempt_id)?;
                inventory
                    .untracked
                    .retain(|path| !excluded.contains(path) && !is_canonical(path));
                inventory
                    .ignored
                    .retain(|path| !excluded.contains(path) && !is_canonical(path));
            }
            Some((initial_relevant, final_relevant))
        } else {
            None
        };
        let (initial_relevant, final_relevant) = relevant
            .as_ref()
            .map(|(initial, final_inventory)| (initial, final_inventory))
            .unwrap_or((&self.initial, &self.final_inventory));
        if initial_relevant != final_relevant {
            return Err(workset_changed(attempt_id));
        }
        let mut workset = AttemptWorksetV1 {
            attempt_id: attempt_id.clone(),
            workset_policy: policy.cloned(),
            head: head_commit(&self.final_inventory.accepted_head).clone(),
            tracked_changes: self
                .tracked_changes
                .iter()
                .filter(|path| !is_canonical(path))
                .cloned()
                .collect(),
            untracked_added: subtract(
                &final_relevant.untracked,
                baseline
                    .map(|value| value.untracked.as_slice())
                    .unwrap_or(&[]),
            ),
            ignored_added: subtract(
                &final_relevant.ignored,
                baseline
                    .map(|value| value.ignored.as_slice())
                    .unwrap_or(&[]),
            ),
            root: keelume_model::Sha256Digest::zero(),
        };
        workset.root = roots::workset_root(&workset)?;
        Ok(workset)
    }
}

/// The result of the original merge-base --is-ancestor observation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AttemptAncestryObservationV1 {
    Ancestor,
    NotAncestor,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AttemptRevalidationFactsV1 {
    pub workspace: keelume_model::workspace::CapsuleWorkspaceFactsV1,
    pub current_commit: GitCommitId,
    pub ancestry: AttemptAncestryObservationV1,
}
impl AttemptRevalidationFactsV1 {
    /// Rejection-only identity/branch check before the ancestry read.
    pub fn validate_identity(&self, record: &AttemptRecordV1) -> Result<(), AttemptErrorV1> {
        validate_record_identity(record, &self.workspace)
    }
    pub fn validate(&self, record: &AttemptRecordV1) -> Result<(), AttemptErrorV1> {
        self.validate_identity(record)?;
        if self.current_commit != self.workspace.binding.base_commit {
            return Err(workspace_identity_error(&record.attempt.id));
        }
        if self.ancestry == AttemptAncestryObservationV1::NotAncestor {
            return Err(AttemptErrorV1::local(
                AttemptErrorCodeV1::StaleBase,
                Some(AttemptObjectKeyV1::Workspace(Some(
                    record.attempt.id.clone(),
                ))),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AttemptPathObservationV1 {
    pub path: RepoRelativePath,
    pub initial: PathTargetKind,
    pub currently_ignored: Option<bool>,
    pub boundary: PathTargetKind,
}
/// Original branch-specific observations. Submit alone uses fixed_changed_paths;
/// Checkpoint and Submit alone use per-path target/ignore/boundary observations.
pub struct AttemptActionFactsV1 {
    pub revalidation: AttemptRevalidationFactsV1,
    pub workset: AttemptWorksetObservationsV1,
    pub fixed_changed_paths: Option<Vec<RepoRelativePath>>,
    pub paths: Vec<AttemptPathObservationV1>,
    pub final_head: GitHead,
}

pub fn validate_record_identity(
    record: &AttemptRecordV1,
    workspace: &keelume_model::workspace::CapsuleWorkspaceFactsV1,
) -> Result<(), AttemptErrorV1> {
    match workspace_identity_difference(record.effective_workspace_receipt(), workspace) {
        None => Ok(()),
        Some(code) => Err(AttemptErrorV1::local(
            code,
            Some(AttemptObjectKeyV1::Workspace(Some(
                record.attempt.id.clone(),
            ))),
        )),
    }
}

// Physical/path and branch identity are shared by ordinary validation and
// recovery. Normal commit/base advancement is deliberately not an identity change.
pub(super) fn workspace_identity_difference(
    receipt: &AttemptWorkspaceReceiptV1,
    workspace: &keelume_model::workspace::CapsuleWorkspaceFactsV1,
) -> Option<AttemptErrorCodeV1> {
    if workspace.binding.project_id != receipt.binding.project_id
        || workspace.binding.canonical_root != receipt.binding.canonical_root
        || workspace.binding.implementation_root != receipt.binding.implementation_root
        || workspace.binding.git_common_dir != receipt.binding.git_common_dir
        || workspace.implementation_git_dir != receipt.implementation_git_dir.as_str()
        || !same_workspace_objects(receipt, workspace)
    {
        return Some(AttemptErrorCodeV1::WorkspaceIdentityMismatch);
    }
    match (&receipt.binding.head, &workspace.binding.head) {
        (GitHead::Branch { name: left, .. }, GitHead::Branch { name: right, .. })
            if left == right => {}
        (GitHead::Detached { .. }, GitHead::Detached { .. }) => {}
        _ => return Some(AttemptErrorCodeV1::BranchModeChanged),
    }
    None
}

fn same_workspace_objects(
    receipt: &AttemptWorkspaceReceiptV1,
    current: &keelume_model::workspace::CapsuleWorkspaceFactsV1,
) -> bool {
    let pairs = [
        (
            receipt.canonical_root_identity,
            current.canonical_root_identity,
        ),
        (
            receipt.implementation_root_identity,
            current.implementation_root_identity,
        ),
        (
            receipt.implementation_git_dir_identity,
            current.implementation_git_dir_identity,
        ),
        (receipt.common_dir_identity, current.common_dir_identity),
    ];
    if pairs.iter().any(|(old, now)| old.inode != now.inode) {
        return false;
    }
    match (&receipt.durable_mount, &current.durable_mount) {
        (Some(old), Some(now)) => {
            old.roots_digest == now.roots_digest
                && old.common_dir_digest == now.common_dir_digest
                && match (
                    &old.canonical_checkout_digest,
                    &now.canonical_checkout_digest,
                ) {
                    (Some(before), Some(after)) => before == after,
                    _ => true,
                }
        }
        (Some(_), None) => false,
        (None, now) => {
            pairs.iter().all(|(old, current)| old == current)
                || now
                    .as_ref()
                    .and_then(|mount| mount.legacy_device)
                    .is_some_and(|device| pairs.iter().all(|(old, _)| old.device == device))
        }
    }
}

// Fresh operations always use current rules, including with unqualified or older
// observations. Only restoration can select the rules of a retained receipt.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum RepositoryCheck {
    Admission,
    Recorded,
}

impl RepositoryCheck {
    pub(super) fn for_recorded_receipt(receipt: &AttemptWorkspaceReceiptV1) -> Self {
        if receipt
            .durable_mount
            .as_ref()
            .is_some_and(|mount| mount.common_dir_object_digest.is_some())
        {
            Self::Admission
        } else {
            Self::Recorded
        }
    }

    fn uses_legacy_rules(
        self,
        left: &AttemptWorkspaceReceiptV1,
        right: &AttemptWorkspaceReceiptV1,
    ) -> bool {
        self == Self::Recorded
            && Self::for_recorded_receipt(left) == Self::Recorded
            && Self::for_recorded_receipt(right) == Self::Recorded
    }

    pub(super) fn reserved(
        self,
        left: &AttemptWorkspaceReceiptV1,
        right: &AttemptWorkspaceReceiptV1,
    ) -> bool {
        if !self.uses_legacy_rules(left, right) {
            return same_scope_repository(left, right);
        }
        // Scope check made by the original v1–v3 producers.
        match (&left.durable_mount, &right.durable_mount) {
            (Some(a), Some(b)) => a.common_dir_digest == b.common_dir_digest,
            (None, None) => left.common_dir_identity == right.common_dir_identity,
            _ => {
                left.common_dir_identity == right.common_dir_identity
                    || (left.binding.git_common_dir == right.binding.git_common_dir
                        && left.common_dir_identity.inode == right.common_dir_identity.inode)
            }
        }
    }
}

pub(super) fn same_handoff_repository(
    check: RepositoryCheck,
    left: &AttemptWorkspaceReceiptV1,
    right: &AttemptWorkspaceReceiptV1,
) -> bool {
    if let (Some(a), Some(b)) = (&left.durable_mount, &right.durable_mount) {
        if a.common_dir_digest != b.common_dir_digest {
            return false;
        }
        if let (Some(canonical), Some(other)) =
            (&a.canonical_checkout_digest, &b.canonical_checkout_digest)
        {
            return canonical == other;
        }
    }
    // Earlier producers recorded only this pair of physical observations.
    (check.uses_legacy_rules(left, right)
        || (left.binding.canonical_root == right.binding.canonical_root
            && left.binding.git_common_dir == right.binding.git_common_dir))
        && left.canonical_root_identity == right.canonical_root_identity
        && left.common_dir_identity == right.common_dir_identity
}

// An outstanding reservation follows its physical common directory. An older
// observation that cannot establish separation still participates in overlap checks.
pub(super) fn same_scope_repository(
    left: &AttemptWorkspaceReceiptV1,
    right: &AttemptWorkspaceReceiptV1,
) -> bool {
    if left.common_dir_identity.inode != right.common_dir_identity.inode {
        return false;
    }
    if let (Some(a), Some(b)) = (&left.durable_mount, &right.durable_mount) {
        if let (Some(first), Some(second)) =
            (&a.common_dir_object_digest, &b.common_dir_object_digest)
        {
            return first == second;
        }
        // With equal paths and inodes, the older digest distinguishes volumes.
        if left.binding.git_common_dir == right.binding.git_common_dir {
            return a.common_dir_digest == b.common_dir_digest;
        }
    }
    // A device number may have changed since either historical observation.
    true
}

pub(super) fn validate_recovery_binding_change(
    record: &AttemptRecordV1,
    target: &AttemptWorkspaceReceiptV1,
) -> Result<(), AttemptErrorV1> {
    let workspace = keelume_model::workspace::CapsuleWorkspaceFactsV1 {
        binding: target.binding.clone(),
        canonical_root_identity: target.canonical_root_identity,
        implementation_root_identity: target.implementation_root_identity,
        implementation_git_dir: target.implementation_git_dir.as_str().to_owned(),
        implementation_git_dir_identity: target.implementation_git_dir_identity,
        common_dir_identity: target.common_dir_identity,
        durable_mount: target.durable_mount.clone(),
    };
    if workspace_identity_difference(record.effective_workspace_receipt(), &workspace).is_none() {
        return Err(AttemptErrorV1::local(
            AttemptErrorCodeV1::RecoveryBindingUnchanged,
            Some(AttemptObjectKeyV1::Workspace(Some(
                record.attempt.id.clone(),
            ))),
        ));
    }
    Ok(())
}

/// One shared subject rule for recovery proposals and the eventual durable
/// recovery transition. Ordinary lifecycle transitions retain their own states.
pub(super) fn validate_recovery_subject(
    record: &AttemptRecordV1,
    actor: &keelume_model::ActorRef,
) -> Result<(), AttemptErrorV1> {
    if actor != &record.implementer {
        return Err(AttemptErrorV1::local(
            AttemptErrorCodeV1::RecoveryActorMismatch,
            Some(AttemptObjectKeyV1::Actor(Some(actor.clone()))),
        ));
    }
    if !matches!(
        record.attempt.state,
        keelume_model::AttemptState::InProgress
            | keelume_model::AttemptState::ChangesRequested
            | keelume_model::AttemptState::ReviewPending
    ) {
        return Err(AttemptErrorV1::local(
            AttemptErrorCodeV1::IllegalTransition,
            Some(AttemptObjectKeyV1::Attempt(Some(record.attempt.id.clone()))),
        ));
    }
    Ok(())
}

/// Explicit, same-cut facts needed before offering a target. No callbacks to
/// Git or Application, and no current Plan/Finding/lease claim is made here.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AttemptRecoveryTargetFactsV1 {
    pub workspace: keelume_model::workspace::CapsuleWorkspaceFactsV1,
    pub workset: AttemptWorksetObservationsV1,
    pub cumulative_changed_paths: Vec<RepoRelativePath>,
    pub paths: Vec<AttemptPathObservationV1>,
    pub saved_commits: Vec<(GitCommitId, AttemptAncestryObservationV1)>,
    pub final_head: GitHead,
}

pub fn recovery_saved_commits(record: &AttemptRecordV1) -> Vec<GitCommitId> {
    let mut commits = vec![record.attempt.base_commit.clone()];
    commits.extend(
        record
            .checkpoint_receipts
            .iter()
            .filter_map(|receipt| receipt.checkpoint.commit.clone()),
    );
    if let Some(fixed) = &record.fixed_diff {
        commits.push(fixed.implementation_commit.clone());
    }
    commits.sort();
    commits.dedup();
    commits
}

/// Complete saved delivery lineage, including candidates cleared by Resume.
/// Full replay supplies these transient coordinates; a current tip is not a
/// substitute for missing history. Shared by successor Start and recovery.
pub(super) fn lineage_saved_commits(
    state: &AttemptStateV1,
    record: &AttemptRecordV1,
) -> Result<Vec<GitCommitId>, AttemptErrorV1> {
    let mut saved = BTreeSet::new();
    let mut seen = BTreeSet::new();
    let mut prior = record;
    loop {
        if !seen.insert(prior.attempt.id.clone()) {
            return Err(reducer::corrupt(&prior.attempt.id));
        }
        saved.extend(recovery_saved_commits(prior));
        saved.insert(prior.workspace_receipt.binding.base_commit.clone());
        saved.insert(
            prior
                .effective_workspace_receipt()
                .binding
                .base_commit
                .clone(),
        );
        for root in &prior.historical_fixed_diff_roots {
            saved.insert(
                state
                    .fixed_commits
                    .get(root)
                    .ok_or_else(|| reducer::corrupt(&prior.attempt.id))?
                    .clone(),
            );
        }
        let Some(reference) = &prior.continue_from else {
            break;
        };
        prior = state
            .records
            .get(&reference.attempt_id)
            .filter(|parent| parent.record_root == reference.record_root)
            .ok_or_else(|| reducer::corrupt(&prior.attempt.id))?;
    }
    Ok(saved.into_iter().collect())
}

pub fn recovery_commits(
    state: &AttemptStateV1,
    record: &AttemptRecordV1,
) -> Result<Vec<GitCommitId>, AttemptErrorV1> {
    if state.record(&record.attempt.id) != Some(record) {
        return Err(reducer::corrupt(&record.attempt.id));
    }
    if record
        .workset_policy
        .as_ref()
        .is_some_and(|p| p.canonical_projection.is_some())
    {
        lineage_saved_commits(state, record)
    } else {
        // No new rule is applied to an old-policy recovery or historical Exact.
        Ok(recovery_saved_commits(record))
    }
}

/// Proposal construction consumes an already validated owner state. Acquisition
/// and final source freshness remain the Application's responsibility.
pub fn recovery_plan(
    state: &AttemptStateV1,
    head: AttemptRecoveryHeadV1,
    actor: &keelume_model::ActorRef,
    attempt_id: &AttemptId,
    target: Option<&AttemptRecoveryTargetFactsV1>,
) -> Result<AttemptRecoveryPlanV1, AttemptErrorV1> {
    let record = state.records.get(attempt_id).ok_or_else(|| {
        AttemptErrorV1::local(
            AttemptErrorCodeV1::IllegalTransition,
            Some(AttemptObjectKeyV1::Attempt(Some(attempt_id.clone()))),
        )
    })?;
    validate_recovery_subject(record, actor)?;
    let required_saved_commits = recovery_commits(state, record)?;
    let target = target
        .map(|facts| recovery_target(record, &required_saved_commits, facts))
        .transpose()?;
    Ok(AttemptRecoveryPlanV1 {
        schema_version: keelume_model::ModelSchemaVersion::V1,
        project_id: state.project_id.clone(),
        attempt_id: attempt_id.clone(),
        actor: actor.clone(),
        state: record.attempt.state,
        expected_root: state.state_root.clone(),
        expected_authority_head: head,
        previous_record_root: record.record_root.clone(),
        previous_binding_root: record.effective_binding_root()?,
        original_workspace_receipt_root: record.workspace_receipt_root.clone(),
        baseline_inventory_root: record.baseline_inventory_root.clone(),
        fixed_diff_root: record.fixed_diff_root.clone(),
        required_saved_commits,
        target,
    })
}

pub(super) fn recovery_target(
    record: &AttemptRecordV1,
    required: &[GitCommitId],
    facts: &AttemptRecoveryTargetFactsV1,
) -> Result<AttemptRecoveryTargetPlanV1, AttemptErrorV1> {
    let id = &record.attempt.id;
    let binding = &facts.workspace.binding;
    if binding.project_id != record.attempt.project_id
        || binding.base_commit != *head_commit(&binding.head)
        || facts.final_head != binding.head
        || facts.workset.initial.accepted_head != binding.head
    {
        return Err(workspace_identity_error(id));
    }
    if facts.saved_commits.len() != required.len()
        || facts
            .saved_commits
            .iter()
            .zip(required)
            .any(|((commit, ancestry), expected)| {
                commit != expected || *ancestry != AttemptAncestryObservationV1::Ancestor
            })
    {
        return Err(AttemptErrorV1::local(
            AttemptErrorCodeV1::StaleBase,
            Some(AttemptObjectKeyV1::Workspace(Some(id.clone()))),
        ));
    }
    let workset = facts.workset.workset_with_policy(
        id,
        Some(&record.baseline_inventory),
        record.workset_policy.as_ref(),
        binding,
    )?;
    let projected = facts.workset.project_delivery_paths(
        id,
        record.workset_policy.as_ref(),
        binding,
        &record.attempt.base_commit,
        &facts.cumulative_changed_paths,
    )?;
    let delivery_paths = projected
        .as_ref()
        .map(|p| p.delivery_paths())
        .unwrap_or_else(|| facts.cumulative_changed_paths.clone());
    let mut expected_paths = paths_for(&workset);
    expected_paths.extend(delivery_paths.iter().cloned());
    expected_paths.sort();
    expected_paths.dedup();
    let mut sorted_changes = facts.cumulative_changed_paths.clone();
    sorted_changes.sort();
    sorted_changes.dedup();
    if sorted_changes != facts.cumulative_changed_paths {
        return Err(workset_changed(id));
    }
    authorize_paths(
        record,
        &facts.workset.final_inventory,
        &expected_paths,
        &facts.paths,
        &mut AttemptStatsV1::default(),
    )?;
    if record.attempt.state == keelume_model::AttemptState::ReviewPending {
        let fixed = record
            .fixed_diff
            .as_ref()
            .ok_or_else(|| fixed_commit_changed(id))?;
        require_fixed_head(&facts.final_head, id, &fixed.implementation_commit)?;
        require_clean_workset(&workset, id)?;
        if fixed.changed_paths != delivery_paths {
            return Err(fixed_commit_changed(id));
        }
    }
    let workspace_receipt = workspace_receipt(&facts.workspace, id)?;
    validate_recovery_binding_change(record, &workspace_receipt)?;
    Ok(AttemptRecoveryTargetPlanV1 {
        workspace_receipt,
        workset,
        cumulative_changed_paths: delivery_paths,
    })
}

pub(super) fn workspace_receipt(
    workspace: &keelume_model::workspace::CapsuleWorkspaceFactsV1,
    attempt_id: &AttemptId,
) -> Result<AttemptWorkspaceReceiptV1, AttemptErrorV1> {
    let mut receipt = AttemptWorkspaceReceiptV1 {
        binding: workspace.binding.clone(),
        canonical_root_identity: workspace.canonical_root_identity,
        implementation_root_identity: workspace.implementation_root_identity,
        implementation_git_dir: OpaqueLocator::new(&workspace.implementation_git_dir)
            .map_err(|_| workspace_identity_error(attempt_id))?,
        implementation_git_dir_identity: workspace.implementation_git_dir_identity,
        common_dir_identity: workspace.common_dir_identity,
        durable_mount: workspace.durable_mount.clone(),
        root: keelume_model::Sha256Digest::zero(),
    };
    receipt.root = roots::workspace_receipt_root(&receipt)?;
    Ok(receipt)
}
pub(super) fn baseline(
    inventory: &AttemptInventoryFactsV1,
) -> Result<AttemptBaselineInventoryV1, AttemptErrorV1> {
    let mut baseline = AttemptBaselineInventoryV1 {
        accepted_head: inventory.accepted_head.clone(),
        index_stamp: inventory.index_stamp,
        untracked: inventory.untracked.iter().cloned().collect(),
        ignored: inventory.ignored.iter().cloned().collect(),
        root: keelume_model::Sha256Digest::zero(),
    };
    baseline.root = roots::baseline_inventory_root(&baseline)?;
    Ok(baseline)
}
/// Select the exact path-observation request from a checked workset.
pub fn paths_for(workset: &AttemptWorksetV1) -> Vec<RepoRelativePath> {
    let mut paths = workset.tracked_changes.clone();
    paths.extend(workset.untracked_added.iter().cloned());
    paths.extend(workset.ignored_added.iter().cloned());
    paths.sort();
    paths.dedup();
    paths
}
pub(super) fn authorize_paths(
    record: &AttemptRecordV1,
    inventory: &AttemptInventoryFactsV1,
    expected: &[RepoRelativePath],
    observations: &[AttemptPathObservationV1],
    stats: &mut AttemptStatsV1,
) -> Result<(), AttemptErrorV1> {
    authorize_scope_paths(
        &record.attempt.id,
        &record.attempt.allowed_paths,
        inventory,
        expected,
        observations,
        stats,
    )
}

pub(super) fn authorize_scope_paths(
    attempt_id: &AttemptId,
    allowed: &[RepoRelativePath],
    inventory: &AttemptInventoryFactsV1,
    expected: &[RepoRelativePath],
    observations: &[AttemptPathObservationV1],
    stats: &mut AttemptStatsV1,
) -> Result<(), AttemptErrorV1> {
    if expected.len() != observations.len() {
        return Err(workset_changed(attempt_id));
    }
    let policy = AttemptPathPolicyV1 {
        allowed: allowed.iter().cloned().map(PathRule::Tree).collect(),
        protected: Vec::new(),
        ignored: IgnoredPolicy::Deny,
    };
    for (path, observation) in expected.iter().zip(observations) {
        stats.workset_paths_visited = checked_inc(stats.workset_paths_visited)?;
        if path != &observation.path {
            return Err(workset_changed(attempt_id));
        }
        let error = |denial| path_error(path, denial);
        policy.check_delivery_requested(path).map_err(error)?;
        if inventory
            .gitlinks
            .iter()
            .any(|root| PathRule::Tree(root.clone()).matches(path))
        {
            return Err(path_error(path, AttemptPathDenialV1::ProtectedPath));
        }
        policy
            .decide_delivery(
                path,
                PathIntent::CreateOrReplace,
                inventory.path_class(path),
                observation.initial != PathTargetKind::Absent,
                observation.currently_ignored,
                observation.boundary,
            )
            .map_err(error)?;
        stats.authorized_paths = checked_inc(stats.authorized_paths)?;
    }
    Ok(())
}
fn path_error(path: &RepoRelativePath, denial: AttemptPathDenialV1) -> AttemptErrorV1 {
    let code = match denial {
        AttemptPathDenialV1::OutsideAllowedScope => AttemptErrorCodeV1::PathOutsideScope,
        AttemptPathDenialV1::IgnoredPath => AttemptErrorCodeV1::IgnoredPath,
        _ => AttemptErrorCodeV1::ProtectedPath,
    };
    AttemptErrorV1::local(code, Some(AttemptObjectKeyV1::Path(Some(path.clone()))))
}
pub fn require_clean_workset(
    workset: &AttemptWorksetV1,
    attempt_id: &AttemptId,
) -> Result<(), AttemptErrorV1> {
    if workset.tracked_changes.is_empty()
        && workset.untracked_added.is_empty()
        && workset.ignored_added.is_empty()
    {
        Ok(())
    } else {
        Err(workset_changed(attempt_id))
    }
}
pub(super) fn require_fixed_head(
    head: &GitHead,
    attempt_id: &AttemptId,
    fixed: &GitCommitId,
) -> Result<(), AttemptErrorV1> {
    if head_commit(head) == fixed {
        Ok(())
    } else {
        Err(fixed_commit_changed(attempt_id))
    }
}
pub(super) fn head_commit(head: &GitHead) -> &GitCommitId {
    match head {
        GitHead::Branch { commit, .. } | GitHead::Detached { commit } => commit,
    }
}
pub(super) fn fixed_commit_changed(attempt_id: &AttemptId) -> AttemptErrorV1 {
    AttemptErrorV1::local(
        AttemptErrorCodeV1::FixedCommitChanged,
        Some(AttemptObjectKeyV1::Workspace(Some(attempt_id.clone()))),
    )
}
pub(super) fn workset_changed(attempt_id: &AttemptId) -> AttemptErrorV1 {
    AttemptErrorV1::local(
        AttemptErrorCodeV1::WorksetChanged,
        Some(AttemptObjectKeyV1::Workspace(Some(attempt_id.clone()))),
    )
}
pub(super) fn workspace_identity_error(attempt_id: &AttemptId) -> AttemptErrorV1 {
    AttemptErrorV1::local(
        AttemptErrorCodeV1::WorkspaceIdentityMismatch,
        Some(AttemptObjectKeyV1::Workspace(Some(attempt_id.clone()))),
    )
}
fn subtract(
    current: &BTreeSet<RepoRelativePath>,
    baseline: &[RepoRelativePath],
) -> Vec<RepoRelativePath> {
    let baseline = baseline.iter().cloned().collect::<BTreeSet<_>>();
    current.difference(&baseline).cloned().collect()
}
/// State-specific continuation facts come from the Finding owner. Rebinding
/// neither resumes ChangesRequested nor turns ReviewPending into a writer.
pub(crate) fn validate_recovery_eligibility(
    record: &super::AttemptRecordV1,
    write_allowed: bool,
    resume_allowed: bool,
    submit_allowed: bool,
) -> Result<(), super::AttemptErrorV1> {
    let allowed = match record.attempt().state {
        keelume_model::AttemptState::InProgress => write_allowed,
        keelume_model::AttemptState::ChangesRequested => resume_allowed,
        keelume_model::AttemptState::ReviewPending => submit_allowed,
        _ => false,
    };
    if allowed {
        Ok(())
    } else {
        Err(super::AttemptErrorV1::upstream(
            "recovery_finding_continuation_denied",
        ))
    }
}
