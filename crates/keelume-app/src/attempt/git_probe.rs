use crate::error::{AppError, AppErrorSource, AttemptAcquisitionError};
use crate::read_view::acquisition::CurrentOwnersV2;
use std::{collections::BTreeSet, path::Path, process::Command};

use keelume_git::{PathUniverse, RevalidationMode, WorkspaceAuthority};
use keelume_model::path::{IgnoredPolicy, PathRule};
use keelume_model::{GitCommitId, GitHead, RepoRelativePath};

use keelume_engine::attempt::path_policy::AttemptPathPolicyV1;
use keelume_engine::attempt::{AttemptErrorCodeV1, AttemptErrorV1, AttemptObjectKeyV1};

pub(crate) fn observe_paths(
    authority: &WorkspaceAuthority,
    universe: &keelume_git::PathUniverse,
    allowed_paths: &[RepoRelativePath],
    paths: &[RepoRelativePath],
) -> Result<
    Vec<keelume_engine::attempt::workspace::AttemptPathObservationV1>,
    AttemptAcquisitionError,
> {
    let policy = path_policy(allowed_paths);
    let mut observations = Vec::new();
    for path in paths {
        let (_, observation) = super::path_io::observe_delivery_path(
            authority,
            universe,
            path.clone(),
            keelume_model::path::PathIntent::CreateOrReplace,
            &policy,
        )
        .map_err(|error| {
            let code = match error.code {
                keelume_git::GitAuthorityErrorCode::OutsideAllowedScope => {
                    AttemptErrorCodeV1::PathOutsideScope
                }
                keelume_git::GitAuthorityErrorCode::IgnoredPath => AttemptErrorCodeV1::IgnoredPath,
                _ => AttemptErrorCodeV1::ProtectedPath,
            };
            AttemptAcquisitionError::from(AttemptErrorV1::local(
                code,
                Some(AttemptObjectKeyV1::Path(Some(path.clone()))),
            ))
            .with_cause(AppError::from(error).with_stage("attempt_path_observation"))
        })?;
        observations.push(observation);
    }
    Ok(observations)
}

// One-shot, thread-local witness for the existing lifecycle test. This is not
// a production hook or a general fault-injection/callback interface.
#[cfg(test)]
thread_local! {
    pub(super) static WORKSET_OBSERVATIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(super) static CANONICAL_OBJECT_READS: std::cell::RefCell<Option<Vec<(usize, keelume_git::GitObjectReadStats)>>> = const {
        std::cell::RefCell::new(None)
    };
    pub(super) static BETWEEN_SCAN_AUXILIARY_ROOT: std::cell::RefCell<Option<std::path::PathBuf>> = const {
        std::cell::RefCell::new(None)
    };
    static WORKSET_COST_PHASES: std::cell::RefCell<Option<Vec<WorksetCostPhase>>> = const {
        std::cell::RefCell::new(None)
    };
}

// Opt-in, same-thread L1 diagnosis. Keep the existing object-read tuple intact.
// These intervals are nested in writer admission; canonical acquisition is
// nested in workset. Neither interval may be added to its parent duration.
#[cfg(test)]
#[derive(serde::Serialize)]
struct WorksetCostPhase {
    phase: &'static str,
    wall_ns: u128,
    completed: bool,
}

#[cfg(test)]
pub(crate) struct WorksetCostObservation {
    initial_worksets: usize,
    _same_thread: std::marker::PhantomData<std::rc::Rc<()>>,
}

#[cfg(test)]
pub(crate) fn observe_workset_cost() -> WorksetCostObservation {
    let unused = WORKSET_COST_PHASES.with(|rows| rows.borrow().is_none())
        && CANONICAL_OBJECT_READS.with(|rows| rows.borrow().is_none());
    assert!(unused, "one workset diagnostic observation per thread");
    WORKSET_COST_PHASES.with(|rows| *rows.borrow_mut() = Some(Vec::new()));
    CANONICAL_OBJECT_READS.with(|rows| *rows.borrow_mut() = Some(Vec::new()));
    WorksetCostObservation {
        initial_worksets: WORKSET_OBSERVATIONS.with(|count| count.get()),
        _same_thread: std::marker::PhantomData,
    }
}

#[cfg(test)]
impl WorksetCostObservation {
    pub(crate) fn finish(self) -> serde_json::Value {
        let phases = WORKSET_COST_PHASES.with(|rows| rows.borrow_mut().take().unwrap());
        let objects = CANONICAL_OBJECT_READS.with(|rows| rows.borrow_mut().take().unwrap());
        serde_json::json!({
            "workset_observations":WORKSET_OBSERVATIONS.with(|count| count.get()) - self.initial_worksets,
            "phases":phases,
            "canonical_objects":objects.into_iter().map(|(observed_path_count, stats)| {
                serde_json::json!({
                    "observed_path_count":observed_path_count,
                    "tree_reads":stats.tree_reads,
                    "blob_reads":stats.blob_reads,
                    "blob_reuses":stats.blob_reuses
                })
            }).collect::<Vec<_>>(),
            "scope":"Nested App intervals, not additive to writer admission or each other. Object rows exist only after reader.finish; absent rows are unknown, not zero. completed=false retains an entered interval that returned early."
        })
    }
}

#[cfg(test)]
impl Drop for WorksetCostObservation {
    fn drop(&mut self) {
        // Also reset on unwind, without changing the existing lifecycle counter.
        WORKSET_COST_PHASES.with(|rows| *rows.borrow_mut() = None);
        CANONICAL_OBJECT_READS.with(|rows| *rows.borrow_mut() = None);
    }
}

#[cfg(test)]
struct WorksetCostTiming {
    phase: &'static str,
    started: std::time::Instant,
    completed: bool,
}

#[cfg(test)]
impl WorksetCostTiming {
    fn start(phase: &'static str) -> Option<Self> {
        WORKSET_COST_PHASES.with(|rows| {
            rows.borrow().is_some().then(|| Self {
                phase,
                started: std::time::Instant::now(),
                completed: false,
            })
        })
    }
}

#[cfg(test)]
impl Drop for WorksetCostTiming {
    fn drop(&mut self) {
        let observation = WorksetCostPhase {
            phase: self.phase,
            wall_ns: self.started.elapsed().as_nanos(),
            completed: self.completed,
        };
        WORKSET_COST_PHASES.with(|rows| {
            if let Some(rows) = rows.borrow_mut().as_mut() {
                rows.push(observation);
            }
        });
    }
}

pub(crate) fn observe_live_start_continuation(
    authority: &WorkspaceAuthority,
    universe: &PathUniverse,
    attempt: &keelume_model::AttemptId,
    previous: &keelume_engine::attempt::live::AttemptCurrentRecordV1,
    target_policy: Option<&keelume_model::WorksetPolicyV1>,
    workset: &keelume_engine::attempt::workspace::AttemptWorksetObservationsV1,
    target_allowed: &[RepoRelativePath],
) -> Result<keelume_engine::attempt::start::AttemptContinuationFactsV1, AttemptAcquisitionError> {
    let head = head_commit(universe.accepted_head());
    let mut saved_commits = Vec::new();
    for commit in previous.required_ancestry_commits() {
        ensure_ancestor(authority.implementation_root(), &commit, &head, attempt)?;
        saved_commits.push((
            commit,
            keelume_engine::attempt::workspace::AttemptAncestryObservationV1::Ancestor,
        ));
    }
    let cumulative_changed_paths = fixed_changed_paths(
        authority.implementation_root(),
        previous.original_delivery_base(),
        &head,
    )?;
    let projected = |policy| -> Result<Vec<RepoRelativePath>, AttemptAcquisitionError> {
        Ok(workset
            .project_delivery_paths(
                attempt,
                policy,
                authority.binding(),
                previous.original_delivery_base(),
                &cumulative_changed_paths,
            )?
            .map(|projection| projection.delivery_paths())
            .unwrap_or_else(|| cumulative_changed_paths.clone()))
    };
    let mut expected_paths = projected(target_policy)?;
    if previous.workset_policy() != target_policy {
        expected_paths.extend(projected(previous.workset_policy())?);
    }
    expected_paths.sort();
    expected_paths.dedup();
    // A union is sufficient to acquire observations, not to authorize either
    // contract. The Engine checks the two exact projected sets independently.
    let mut observation_scope = target_allowed.to_vec();
    observation_scope.extend(previous.allowed_paths().iter().cloned());
    observation_scope.sort();
    observation_scope.dedup();
    let paths = observe_paths(authority, universe, &observation_scope, &expected_paths)?;
    authority.validate_universe(universe).map_err(|error| {
        AttemptAcquisitionError::from(workspace_error(attempt)).with_cause(error.into())
    })?;
    Ok(keelume_engine::attempt::start::AttemptContinuationFactsV1 {
        continue_from: previous.id().clone(),
        saved_commits,
        cumulative_changed_paths,
        paths,
    })
}

#[cfg(test)]
pub(crate) fn observe_workset_from_source(
    store: &keelume_store::Store,
    authority: &WorkspaceAuthority,
    attempt_id: &keelume_model::AttemptId,
    policy: Option<&keelume_model::WorksetPolicyV1>,
    canonical: Option<(&keelume_store::read::OwnedReadAcquisition, &GitCommitId)>,
) -> Result<
    (
        keelume_engine::attempt::workspace::AttemptWorksetObservationsV1,
        PathUniverse,
    ),
    AttemptAcquisitionError,
> {
    let policies = policy.into_iter().collect::<Vec<_>>();
    observe_workset_from_source_for_policies(
        store,
        authority,
        attempt_id,
        &policies,
        canonical.map(|(source, base)| (WorksetCanonicalSource::Legacy(source), base)),
        WorksetRead::Ordinary,
    )
}

/// Save uses its already checked executable/environment for the same workset
/// facts. This selects acquisition only; Engine still owns all policy.
#[derive(Clone, Copy)]
enum WorksetRead<'a> {
    Ordinary,
    Save(&'a keelume_git::candidate_save::repository::SaveRepositoryV1),
}
impl WorksetRead<'_> {
    fn tracked(
        self,
        authority: &WorkspaceAuthority,
    ) -> Result<Vec<RepoRelativePath>, AttemptAcquisitionError> {
        match self {
            Self::Ordinary => tracked_changes(authority.implementation_root()),
            Self::Save(repository) => repository.tracked_changes().map_err(|error| {
                AttemptAcquisitionError::from(AttemptErrorV1::upstream("save_workset"))
                    .with_cause(error.into())
            }),
        }
    }
    fn inventory(
        self,
        authority: &WorkspaceAuthority,
    ) -> Result<PathUniverse, keelume_git::GitAuthorityError> {
        match self {
            Self::Ordinary => authority.scan_path_universe(RevalidationMode::PinnedHead),
            Self::Save(repository) => repository.scan_path_universe(authority),
        }
    }
    fn changed_paths(
        self,
        authority: &WorkspaceAuthority,
        base: &GitCommitId,
        head: &GitCommitId,
    ) -> Result<Vec<RepoRelativePath>, AttemptAcquisitionError> {
        match self {
            Self::Ordinary => fixed_changed_paths(authority.implementation_root(), base, head),
            Self::Save(repository) => {
                repository
                    .committed_changed_paths(base, head)
                    .map_err(|error| {
                        AttemptAcquisitionError::from(AttemptErrorV1::upstream("save_workset"))
                            .with_cause(error.into())
                    })
            }
        }
    }
}

enum WorksetCanonicalSource<'a> {
    #[cfg(test)]
    Legacy(&'a keelume_store::read::OwnedReadAcquisition),
    Current(
        &'a keelume_store::current_state::CurrentAcquisitionV2,
        &'a CurrentOwnersV2,
    ),
}

/// Same inventory/policy acquisition as the existing workspace path, with the
/// current provider's own canonical membership proof. No aggregate fallback.
pub(crate) fn observe_current_workset(
    store: &keelume_store::Store,
    source: &keelume_store::current_state::CurrentAcquisitionV2,
    owners: &CurrentOwnersV2,
    authority: &WorkspaceAuthority,
    attempt: &keelume_model::AttemptId,
    delivery_base: &GitCommitId,
    policies: &[&keelume_model::WorksetPolicyV1],
) -> Result<
    (
        keelume_engine::attempt::workspace::AttemptWorksetObservationsV1,
        PathUniverse,
    ),
    AttemptAcquisitionError,
> {
    observe_workset_from_source_for_policies(
        store,
        authority,
        attempt,
        policies,
        Some((
            WorksetCanonicalSource::Current(source, owners),
            delivery_base,
        )),
        WorksetRead::Ordinary,
    )
}

pub(crate) fn observe_current_save_workset(
    store: &keelume_store::Store,
    source: &keelume_store::current_state::CurrentAcquisitionV2,
    owners: &CurrentOwnersV2,
    authority: &WorkspaceAuthority,
    repository: &keelume_git::candidate_save::repository::SaveRepositoryV1,
    attempt: &keelume_model::AttemptId,
    delivery_base: &GitCommitId,
    policies: &[&keelume_model::WorksetPolicyV1],
) -> Result<
    (
        keelume_engine::attempt::workspace::AttemptWorksetObservationsV1,
        PathUniverse,
    ),
    AttemptAcquisitionError,
> {
    observe_workset_from_source_for_policies(
        store,
        authority,
        attempt,
        policies,
        Some((
            WorksetCanonicalSource::Current(source, owners),
            delivery_base,
        )),
        WorksetRead::Save(repository),
    )
}

fn observe_workset_from_source_for_policies(
    store: &keelume_store::Store,
    authority: &WorkspaceAuthority,
    attempt_id: &keelume_model::AttemptId,
    policies: &[&keelume_model::WorksetPolicyV1],
    canonical: Option<(WorksetCanonicalSource<'_>, &GitCommitId)>,
    git: WorksetRead<'_>,
) -> Result<
    (
        keelume_engine::attempt::workspace::AttemptWorksetObservationsV1,
        PathUniverse,
    ),
    AttemptAcquisitionError,
> {
    #[cfg(test)]
    let mut workset_cost_timing = WorksetCostTiming::start("workset");
    #[cfg(test)]
    WORKSET_OBSERVATIONS.with(|count| count.set(count.get() + 1));
    let local_error = |error: AppError| {
        AttemptAcquisitionError::from(workspace_error(attempt_id))
            .with_cause(error.with_stage("attempt_local_tool_workset"))
    };
    let mut local_tools = match &canonical {
        Some((WorksetCanonicalSource::Current(source, owners), _)) => Some(
            super::path_io::LocalToolWorkset::observe(store, source, owners, authority)
                .map_err(local_error)?,
        ),
        _ => None,
    };
    let before_tracked = if policies.is_empty() {
        None
    } else {
        Some(git.tracked(authority)?)
    };
    let initial = git.inventory(authority).map_err(|error| {
        AttemptAcquisitionError::from(workspace_error(attempt_id))
            .with_cause(AppError::from(error).with_stage("attempt_workset_inventory"))
    })?;
    let tracked = match before_tracked {
        Some(tracked) => tracked,
        None => git.tracked(authority)?,
    };
    let mut initial_facts = inventory_facts(&initial);
    if let Some(local) = local_tools.as_mut() {
        local
            .project(attempt_id, &mut initial_facts, &tracked)
            .map_err(local_error)?;
    }
    let initial_policy = if policies.is_empty() {
        None
    } else {
        Some(
            super::path_io::observe_workset_policy_scan(store, authority, &initial, policies)
                .map_err(|error| {
                    AttemptAcquisitionError::from(workspace_error(attempt_id))
                        .with_cause(error.with_stage("attempt_workset_policy_initial"))
                })?,
        )
    };
    #[cfg(test)]
    BETWEEN_SCAN_AUXILIARY_ROOT.with(|planned| {
        if let Some(root) = planned.borrow_mut().take() {
            assert_eq!(root, authority.implementation_root());
            let path = root.join(".DS_Store");
            assert!(!path.exists(), "witness must introduce a final-only entry");
            std::fs::write(path, "generated between workset scans").unwrap();
        }
    });
    let final_universe = git.inventory(authority).map_err(|error| {
        AttemptAcquisitionError::from(workspace_error(attempt_id))
            .with_cause(AppError::from(error).with_stage("attempt_workset_inventory"))
    })?;
    let mut final_facts = inventory_facts(&final_universe);
    if let Some(local) = local_tools.as_mut() {
        local
            .project(attempt_id, &mut final_facts, &tracked)
            .map_err(local_error)?;
    }
    let final_policy = if policies.is_empty() {
        None
    } else {
        Some(
            super::path_io::observe_workset_policy_scan(
                store,
                authority,
                &final_universe,
                policies,
            )
            .map_err(|error| {
                AttemptAcquisitionError::from(workspace_error(attempt_id))
                    .with_cause(error.with_stage("attempt_workset_policy_final"))
            })?,
        )
    };
    let policy_observations = match (initial_policy, final_policy) {
        (Some(initial), Some(final_scan)) => Some(
            keelume_engine::attempt::workspace::AttemptPolicyObservationsV1 {
                initial,
                final_scan,
                final_tracked_changes: git.tracked(authority)?,
            },
        ),
        _ => None,
    };
    if policies.is_empty() && initial != final_universe {
        return Err(AttemptErrorV1::local(
            AttemptErrorCodeV1::WorksetChanged,
            Some(AttemptObjectKeyV1::Workspace(Some(attempt_id.clone()))),
        )
        .into());
    }

    let canonical = if policies
        .iter()
        .any(|policy| policy.canonical_projection.is_some())
    {
        let (source, base) = canonical.ok_or_else(|| {
            AttemptAcquisitionError::from(AttemptErrorV1::local(
                AttemptErrorCodeV1::WorksetChanged,
                Some(AttemptObjectKeyV1::Workspace(Some(attempt_id.clone()))),
            ))
        })?;
        let mut candidates = tracked.clone();
        candidates.extend(initial.untracked().union(initial.ignored()).cloned());
        candidates.extend(
            final_universe
                .untracked()
                .union(final_universe.ignored())
                .cloned(),
        );
        candidates.extend(git.changed_paths(
            authority,
            base,
            &head_commit(final_universe.accepted_head()),
        )?);
        Some(match source {
            #[cfg(test)]
            WorksetCanonicalSource::Legacy(source) => observe_canonical_content(
                store,
                source,
                authority,
                &final_universe,
                Some(attempt_id),
                base,
                candidates,
            )?,
            WorksetCanonicalSource::Current(source, owners) => {
                observe_current_canonical_content_with_git(
                    store,
                    source,
                    owners,
                    authority,
                    &final_universe,
                    base,
                    &candidates,
                    git,
                )
                .and_then(CurrentGitCanonicalAcquisition::into_facts)
                .map_err(|error| {
                    AttemptAcquisitionError::from(workspace_error(attempt_id))
                        .with_cause(error.with_stage("current_canonical_workset"))
                })?
            }
        })
    } else {
        None
    };
    let observations = keelume_engine::attempt::workspace::AttemptWorksetObservationsV1 {
        canonical,
        initial: initial_facts,
        tracked_changes: tracked,
        final_inventory: final_facts,
        policy_observations,
    };
    // Both shell and action guards consume the same Engine evaluation.
    for policy in policies {
        observations.workset_with_policy(attempt_id, None, Some(*policy), authority.binding())?;
    }
    #[cfg(test)]
    if let Some(timing) = workset_cost_timing.as_mut() {
        timing.completed = true;
    }
    if let Some(local) = local_tools {
        local.revalidate(authority).map_err(local_error)?;
    }
    Ok((observations, final_universe))
}

#[cfg(test)]
pub(crate) fn observe_canonical_content(
    store: &keelume_store::Store,
    source: &keelume_store::read::OwnedReadAcquisition,
    authority: &WorkspaceAuthority,
    universe: &PathUniverse,
    attempt_id: Option<&keelume_model::AttemptId>,
    base: &GitCommitId,
    candidates: Vec<RepoRelativePath>,
) -> Result<keelume_engine::attempt::workspace::AttemptCanonicalFactsV1, AttemptAcquisitionError> {
    use keelume_engine::attempt::workspace::{
        AttemptCanonicalContentV2, AttemptCanonicalFactsV1, AttemptCanonicalPathFactsV1,
        AttemptCanonicalSourceV2, AttemptCanonicalVersionV1,
    };
    super::loading::validate_workspace_root(
        source.prefix().canonical_root(),
        authority,
        attempt_id,
    )?;
    let source_error = || {
        AttemptAcquisitionError::from(AttemptErrorV1::upstream(
            "canonical_projection_source_changed",
        ))
    };
    if !store
        .read_is_current(source)
        .map_err(|e| source_error().with_cause(e.into()))?
    {
        return Err(source_error());
    }
    // A nonmember can never be excluded: leave its raw path in the workset/diff
    // without paying to read every unrelated product blob. Store alone supplies
    // content membership; Engine still decides whether a member is excludable.
    let members: std::collections::BTreeMap<_, _> = candidates
        .into_iter()
        .filter_map(|path| {
            source
                .canonical_live_content(&path)
                .map(|content| (path, content))
        })
        .collect();
    let raw = authority
        .observe_file_versions(universe, base, &members.keys().cloned().collect::<Vec<_>>())
        .map_err(|e| source_error().with_cause(e.into()))?;
    #[cfg(test)]
    CANONICAL_OBJECT_READS.with(|rows| {
        if let Some(rows) = rows.borrow_mut().as_mut() {
            rows.push((members.len(), raw.stats.clone()));
        }
    });
    let mut paths = std::collections::BTreeMap::new();
    for (path, live_content) in members {
        let versions = &raw.paths[&path];
        let convert = |version: &Option<keelume_git::GitFileObject>| {
            version.as_ref().map(|v| AttemptCanonicalVersionV1 {
                immutable_delivery: None,
                mode: v.mode,
                bytes: None,
                content: v
                    .bytes
                    .as_ref()
                    .and_then(|bytes| source.canonical_content(&path, bytes))
                    .map(AttemptCanonicalContentV2::Legacy),
            })
        };
        let live = authority
            .observe_regular_file_mode(universe, &path)
            .map_err(|e| source_error().with_cause(e.into()))?
            .map(|mode| AttemptCanonicalVersionV1 {
                immutable_delivery: None,
                mode,
                bytes: None,
                content: Some(AttemptCanonicalContentV2::Legacy(live_content)),
            });
        paths.insert(
            path.clone(),
            AttemptCanonicalPathFactsV1 {
                base: convert(&versions.base),
                head: convert(&versions.head),
                index: convert(&versions.index),
                live,
                renamed: raw.renamed_paths.contains(&path),
            },
        );
    }
    authority
        .validate_universe(universe)
        .map_err(|e| source_error().with_cause(e.into()))?;
    if !store
        .read_is_current(source)
        .map_err(|e| source_error().with_cause(e.into()))?
    {
        return Err(source_error());
    }
    let mut checked_source = source
        .canonical_source()
        .map_err(|e| source_error().with_cause(e.into()))?;
    // Physical equality was checked once above; preserve the Workspace's exact
    // spelling in cross-owner coordinates, not a per-path canonicalization.
    checked_source.canonical_root = authority.binding().canonical_root.clone();
    Ok(AttemptCanonicalFactsV1 {
        source: AttemptCanonicalSourceV2::Legacy(checked_source),
        source_revalidated: true,
        base_commit: base.clone(),
        head_commit: head_commit(universe.accepted_head()),
        paths,
        retirements: None,
    })
}

pub(super) fn head_commit(head: &GitHead) -> GitCommitId {
    match head {
        GitHead::Branch { commit, .. } | GitHead::Detached { commit } => commit.clone(),
    }
}

pub(crate) fn workspace_facts(
    authority: &WorkspaceAuthority,
) -> Result<keelume_engine::capsule::CapsuleWorkspaceFactsV1, AppError> {
    let binding = authority.durable_binding()?;
    let durable_mount = match binding {
        Some(binding) => Some(keelume_model::workspace::AttemptDurableMountV1 {
            roots_digest: binding_digest("keelume.attempt.durable-roots.v1", &binding)?,
            common_dir_digest: binding_digest(
                "keelume.attempt.common-directory.v1",
                &binding.common_dir,
            )?,
            canonical_checkout_digest: Some(binding_digest(
                "keelume.attempt.canonical-checkout.v1",
                &(&binding.canonical_root, &binding.canonical_git_dir),
            )?),
            common_dir_object_digest: Some(common_dir_object_digest(&binding.common_dir)?),
            // Stage's canonical-only recovery never attests the old five-role workspace.
            legacy_device: None,
        }),
        None => None,
    };
    Ok(keelume_engine::capsule::CapsuleWorkspaceFactsV1 {
        binding: authority.binding().clone(),
        canonical_root_identity: authority.canonical_root_identity(),
        implementation_root_identity: authority.implementation_root_identity(),
        implementation_git_dir: authority
            .implementation_git_dir()
            .to_string_lossy()
            .into_owned(),
        implementation_git_dir_identity: authority.implementation_git_dir_identity(),
        common_dir_identity: authority.repository().common_dir_identity,
        durable_mount,
    })
}

fn common_dir_object_digest(
    directory: &keelume_git::DurableDirectoryBinding,
) -> Result<keelume_model::Sha256Digest, AppError> {
    binding_digest(
        "keelume.attempt.common-directory-object.v1",
        &(&directory.volume_uuid, directory.inode),
    )
}

#[cfg(test)]
#[test]
fn common_directory_object_digest_tracks_qualified_volume_and_inode() {
    let mut directory = keelume_git::DurableDirectoryBinding {
        path: "/before".into(),
        volume_uuid: "11111111-2222-3333-4444-555555555555".into(),
        inode: 17,
    };
    let original = common_dir_object_digest(&directory).unwrap();
    directory.path = "/after".into();
    assert_eq!(common_dir_object_digest(&directory).unwrap(), original);
    directory.inode += 1;
    assert_ne!(common_dir_object_digest(&directory).unwrap(), original);
    directory.inode -= 1;
    directory.volume_uuid = "11111111-2222-3333-4444-666666666666".into();
    assert_ne!(common_dir_object_digest(&directory).unwrap(), original);
}

fn binding_digest(
    domain: &str,
    binding: &impl serde::Serialize,
) -> Result<keelume_model::Sha256Digest, AppError> {
    use sha2::{Digest, Sha256};
    let value = serde_json::to_value(binding).map_err(|_| {
        AppError::cli(
            "workspace_identity_mismatch",
            "durable path is not serializable",
        )
    })?;
    let bytes = keelume_model::canonicalize_json_value_v1(&serde_json::json!({
        "domain": domain, "binding": value
    }))?;
    Ok(keelume_model::Sha256Digest::new(format!(
        "sha256:{:x}",
        Sha256::digest(&bytes)
    ))?)
}

fn inventory_facts(
    universe: &PathUniverse,
) -> keelume_engine::attempt::workspace::AttemptInventoryFactsV1 {
    keelume_engine::attempt::workspace::AttemptInventoryFactsV1 {
        accepted_head: universe.accepted_head().clone(),
        index_stamp: universe.index_stamp(),
        tracked: universe.tracked().clone(),
        untracked: universe.untracked().clone(),
        ignored: universe.ignored().clone(),
        gitlinks: universe.gitlinks().clone(),
    }
}

pub(crate) fn fixed_changed_paths(
    root: &Path,
    base: &GitCommitId,
    implementation: &GitCommitId,
) -> Result<Vec<RepoRelativePath>, AttemptAcquisitionError> {
    let output = run(
        root,
        &[
            "diff",
            "--name-only",
            "-z",
            "--no-renames",
            base.as_str(),
            implementation.as_str(),
            "--",
        ],
    )?;
    if !output.status.success() {
        return Err(process_failure("git_fixed_diff", &output));
    }
    parse_paths(&output.stdout).map_err(Into::into)
}

pub(crate) fn path_policy(paths: &[RepoRelativePath]) -> AttemptPathPolicyV1 {
    AttemptPathPolicyV1 {
        allowed: paths.iter().cloned().map(PathRule::Tree).collect(),
        protected: Vec::new(),
        ignored: IgnoredPolicy::Deny,
    }
}

pub(crate) fn ensure_ancestor(
    root: &Path,
    base: &GitCommitId,
    head: &GitCommitId,
    attempt_id: &keelume_model::AttemptId,
) -> Result<(), AttemptAcquisitionError> {
    let output = run(
        root,
        &["merge-base", "--is-ancestor", base.as_str(), head.as_str()],
    )?;
    match output.status.code() {
        Some(0) => Ok(()),
        Some(1) if output.stderr.is_empty() => Err(AttemptErrorV1::local(
            AttemptErrorCodeV1::StaleBase,
            Some(AttemptObjectKeyV1::Workspace(Some(attempt_id.clone()))),
        )
        .into()),
        _ => Err(process_failure("git_ancestry", &output)),
    }
}

fn tracked_changes(root: &Path) -> Result<Vec<RepoRelativePath>, AttemptAcquisitionError> {
    let unstaged = run(root, &["diff", "--name-only", "-z", "--no-renames", "--"])?;
    let staged = run(
        root,
        &[
            "diff",
            "--cached",
            "--name-only",
            "-z",
            "--no-renames",
            "--",
        ],
    )?;
    if !unstaged.status.success() || !staged.status.success() {
        return Err(process_failure(
            "git_workset",
            if !unstaged.status.success() {
                &unstaged
            } else {
                &staged
            },
        ));
    }
    let mut union = parse_paths(&unstaged.stdout)?
        .into_iter()
        .collect::<BTreeSet<_>>();
    union.extend(parse_paths(&staged.stdout)?);
    Ok(union.into_iter().collect())
}

fn parse_paths(bytes: &[u8]) -> Result<Vec<RepoRelativePath>, AttemptErrorV1> {
    let fields = nul_fields(bytes)?;
    let mut paths = BTreeSet::new();
    for field in fields {
        let path =
            RepoRelativePath::new(field).map_err(|_| AttemptErrorV1::upstream("git_path"))?;
        if !paths.insert(path) {
            return Err(AttemptErrorV1::upstream("git_duplicate_path"));
        }
    }
    Ok(paths.into_iter().collect())
}

fn nul_fields(bytes: &[u8]) -> Result<Vec<&str>, AttemptErrorV1> {
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if bytes.last() != Some(&0) {
        return Err(AttemptErrorV1::upstream("git_nul_output"));
    }
    bytes[..bytes.len() - 1]
        .split(|byte| *byte == 0)
        .map(|field| std::str::from_utf8(field).map_err(|_| AttemptErrorV1::upstream("git_utf8")))
        .collect()
}

fn run(root: &Path, args: &[&str]) -> Result<std::process::Output, AttemptAcquisitionError> {
    Command::new("git")
        .arg("-C")
        .arg(root)
        .args(args)
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("LC_ALL", "C")
        .output()
        .map_err(|error| {
            AttemptAcquisitionError::from(AttemptErrorV1::upstream("git_unavailable"))
                .with_cause(AppError::git_io("attempt_git_spawn", root, error))
        })
}

fn workspace_error(attempt_id: &keelume_model::AttemptId) -> AttemptErrorV1 {
    AttemptErrorV1::local(
        AttemptErrorCodeV1::WorkspaceIdentityMismatch,
        Some(AttemptObjectKeyV1::Workspace(Some(attempt_id.clone()))),
    )
}

fn process_failure(code: &str, output: &std::process::Output) -> AttemptAcquisitionError {
    AttemptAcquisitionError::from(AttemptErrorV1::upstream(code)).with_cause(
        AppError::new(
            AppErrorSource::Git,
            "command_failed",
            serde_json::json!({"exit_code": output.status.code()}),
            String::from_utf8_lossy(&output.stderr).into_owned(),
        )
        .with_stage("attempt_git_command"),
    )
}

// Common Git-content acquisition, not owner qualification or Start.
// The public saved-baseline caller qualifies its CurrentAcquisitionV2 first.
pub(crate) fn observe_current_canonical_content(
    store: &keelume_store::Store,
    source: &keelume_store::current_state::CurrentAcquisitionV2,
    owners: &CurrentOwnersV2,
    authority: &WorkspaceAuthority,
    universe: &PathUniverse,
    base: &GitCommitId,
    candidates: &[RepoRelativePath],
) -> Result<keelume_engine::attempt::workspace::AttemptCanonicalFactsV1, AppError> {
    observe_current_canonical_content_with_git(
        store,
        source,
        owners,
        authority,
        universe,
        base,
        candidates,
        WorksetRead::Ordinary,
    )
    .and_then(CurrentGitCanonicalAcquisition::into_facts)
}

/// Exercise the same Save reader with an explicitly empty candidate set in
/// the retained-tail witness; this is not a new product entry or admission.
#[cfg(test)]
pub(crate) fn observe_current_save_canonical_for_test(
    store: &keelume_store::Store,
    source: &keelume_store::current_state::CurrentAcquisitionV2,
    owners: &CurrentOwnersV2,
    authority: &WorkspaceAuthority,
    repository: &keelume_git::candidate_save::repository::SaveRepositoryV1,
    universe: &PathUniverse,
    base: &GitCommitId,
) -> Result<keelume_engine::attempt::workspace::AttemptCanonicalFactsV1, AppError> {
    observe_current_canonical_content_with_git(
        store,
        source,
        owners,
        authority,
        universe,
        base,
        &[],
        WorksetRead::Save(repository),
    )
    .and_then(CurrentGitCanonicalAcquisition::into_facts)
}

type CurrentGitStageMembers = std::collections::BTreeMap<
    RepoRelativePath,
    keelume_engine::attempt::workspace::AttemptCanonicalContentV2,
>;

enum CurrentGitStageInput<'a> {
    File(&'a RepoRelativePath),
    RawVersion(&'a RepoRelativePath),
    Content(&'a keelume_model::canonical::ContentRefV1),
}

#[derive(Clone)]
enum CurrentGitEventOriginal {
    Content(keelume_model::canonical::ContentRefV1),
    Segment {
        path: RepoRelativePath,
        range: keelume_model::CanonicalSegmentEventRangeV1,
    },
}

#[derive(Clone)]
struct CurrentGitRetirementDemand {
    transition: keelume_model::current::CurrentRetirementTransitionV1,
    event_digest: keelume_model::Sha256Digest,
    original: CurrentGitEventOriginal,
}

enum CurrentGitBaseDemand {
    Coordinate {
        coordinate: keelume_model::CanonicalSegmentedBaseV1,
        full_retirement: bool,
    },
    Retained(CurrentGitRetirementDemand),
}

struct CurrentGitStageAnchor {
    coordinate: keelume_model::CanonicalSegmentedBaseV1,
    original: keelume_model::event::StoredEvent,
}

struct CurrentGitRetirementStage {
    membership: bool,
    coordinate: keelume_model::CanonicalSegmentedBaseV1,
    source: keelume_model::CanonicalEventCutV1,
    history_before: keelume_model::CanonicalEventCutV1,
    history_start: keelume_model::CanonicalSegmentPositionV1,
    plan: keelume_model::canonical::ContentRefV1,
    retired_versions: Option<keelume_model::canonical::ContentRefV1>,
    retired_version_rows: Vec<keelume_model::current::RetiredGitVersionV1>,
}

struct CurrentGitStageBase {
    coordinate: keelume_model::CanonicalSegmentedBaseV1,
    owners: CurrentOwnersV2,
    carried: Option<keelume_model::CanonicalSegmentedBaseV1>,
    anchor: Option<CurrentGitStageAnchor>,
    retirement: Option<CurrentGitRetirementStage>,
    historical: Vec<CurrentGitRetirementDemand>,
}

struct CurrentGitStageEvent {
    payload: keelume_model::current::CurrentEventPayload,
    artifacts: Vec<std::sync::Arc<keelume_model::artifact::PublishedArtifact>>,
}

fn current_git_stage_incomplete() -> AppError {
    AppError::cli(
        "generation_baseline_not_saved",
        "current canonical Git membership is incomplete or changed",
    )
}

fn read_current_git_stage_content(
    stage: usize,
    reference: &keelume_model::canonical::ContentRefV1,
    members: &mut CurrentGitStageMembers,
    read: &mut impl FnMut(
        usize,
        CurrentGitStageInput<'_>,
        &mut CurrentGitStageMembers,
    ) -> Result<Option<Vec<u8>>, AppError>,
) -> Result<Option<keelume_engine::attempt::live::AttemptContentV1>, AppError> {
    let Some(bytes) = read(stage, CurrentGitStageInput::Content(reference), members)? else {
        return Ok(None);
    };
    Ok(Some(keelume_engine::attempt::live::AttemptContentV1::new(
        reference.clone(),
        keelume_model::canonical::CanonicalPayload::new(bytes)?,
    )?))
}

/// Transport for owners whose content is not an Attempt original. The owning
/// Engine validates digest and domain identity; this stage retains the same
/// physical Git membership checks as all other named current content.
fn read_current_git_stage_neutral_content(
    stage: usize,
    reference: &keelume_model::canonical::ContentRefV1,
    members: &mut CurrentGitStageMembers,
    read: &mut impl FnMut(
        usize,
        CurrentGitStageInput<'_>,
        &mut CurrentGitStageMembers,
    ) -> Result<Option<Vec<u8>>, AppError>,
) -> Result<Option<keelume_model::current::CurrentContentV1>, AppError> {
    let Some(bytes) = read(stage, CurrentGitStageInput::Content(reference), members)? else {
        return Ok(None);
    };
    Ok(Some(keelume_model::current::CurrentContentV1::new(
        reference.clone(),
        keelume_model::canonical::CanonicalPayload::new(bytes)?,
    )?))
}

fn read_current_git_stage_artifact(
    binding: &keelume_store::current_state::CurrentWireBindingV1,
    stage: usize,
    reference: &keelume_model::artifact::ArtifactRef,
    members: &mut CurrentGitStageMembers,
    read: &mut impl FnMut(
        usize,
        CurrentGitStageInput<'_>,
        &mut CurrentGitStageMembers,
    ) -> Result<Option<Vec<u8>>, AppError>,
) -> Result<Option<std::sync::Arc<keelume_model::artifact::PublishedArtifact>>, AppError> {
    let path = RepoRelativePath::new(&reference.path)?;
    let Some(bytes) = read(stage, CurrentGitStageInput::File(&path), members)? else {
        return Ok(None);
    };
    Ok(Some(std::sync::Arc::new(
        keelume_store::Store::decode_current_artifact_bytes_v3(binding, reference, &bytes)?,
    )))
}

/// Acquire exactly one event's required inner contents. Catalog and segment
/// adapters share this consumer; neither calls current-live owner acquisition.
fn acquire_current_git_stage_event(
    binding: &keelume_store::current_state::CurrentWireBindingV1,
    profile: &keelume_model::current::profile::CurrentProfile,
    stage: usize,
    original: &keelume_store::current_state::RetainedCurrentEventReadV1,
    context: Option<(
        &keelume_engine::planning::draft::PlanningCurrentV2,
        &keelume_engine::work_package_spec::live::WorkPackageCurrentV2,
    )>,
    candidate_paths: &BTreeSet<RepoRelativePath>,
    members: &mut CurrentGitStageMembers,
    read: &mut impl FnMut(
        usize,
        CurrentGitStageInput<'_>,
        &mut CurrentGitStageMembers,
    ) -> Result<Option<Vec<u8>>, AppError>,
) -> Result<Option<CurrentGitStageEvent>, AppError> {
    use keelume_engine::attempt::live::{
        AttemptEventReadV1, save::intent::AttemptSaveIntentReadV1,
    };
    use keelume_model::{current::profile::CurrentOwner, event::OperationAddress};
    let Some(bytes) = read(
        stage,
        CurrentGitStageInput::Content(original.body_reference()),
        members,
    )?
    else {
        return Ok(None);
    };
    let payload = original.decode_body(&bytes)?;
    let event = original.event();
    drop(bytes);
    let mut artifacts = Vec::new();
    // A publication original may already have been lawfully retired. Present
    // bytes can be recognized by this stage's actual event; absence here does
    // not invent a new retention requirement for completed operations.
    let advances_originals = context.is_some()
        && payload.deltas.iter().any(|delta| {
            matches!(
                delta.owner,
                CurrentOwner::Planning | CurrentOwner::WorkPackage
            )
        })
        && payload.route.as_str() != keelume_model::current::CURRENT_RETIREMENT_ROUTE;
    for reference in &event.artifacts {
        if !advances_originals
            && !candidate_paths.contains(&RepoRelativePath::new(&reference.path)?)
        {
            continue;
        }
        let Some(artifact) =
            read_current_git_stage_artifact(binding, stage, reference, members, read)?
        else {
            if advances_originals {
                return Ok(None);
            }
            continue;
        };
        let publication = artifact
            .plan_candidate_publication
            .as_ref()
            .map(|value| {
                (
                    value.operation_epoch,
                    &value.operation_id,
                    &value.request_digest,
                )
            })
            .or_else(|| {
                artifact
                    .work_package_candidate_publication
                    .as_ref()
                    .map(|value| {
                        (
                            value.operation_epoch,
                            &value.operation_id,
                            &value.request_digest,
                        )
                    })
            });
        if let Some((epoch, operation, fingerprint)) = publication {
            let OperationAddress::Public(address) = &payload.operation_address else {
                return Err(current_git_stage_incomplete());
            };
            if epoch != address.operation_epoch
                || operation != &address.operation_id
                || fingerprint != &payload.request_fingerprint
            {
                return Err(current_git_stage_incomplete());
            }
        }
        artifacts.push(artifact);
    }
    let mut references = Vec::new();
    if payload.route.as_str() != keelume_model::current::CURRENT_RETIREMENT_ROUTE
        && payload.route.as_str() != "project_init"
    {
        match &payload.operation_address {
            OperationAddress::EvidenceNativeClaim(_)
            | OperationAddress::EvidenceAdapterClaim(_)
            | OperationAddress::Public(_)
                if payload
                    .deltas
                    .iter()
                    .any(|delta| delta.owner == CurrentOwner::Evidence) =>
            {
                let demand = keelume_engine::evidence::live::EvidenceEventReadV1::from_payload(
                    profile, &payload,
                )?;
                let mut contents = Vec::new();
                for reference in demand.content_references() {
                    let Some(content) =
                        read_current_git_stage_neutral_content(stage, &reference, members, read)?
                    else {
                        return Ok(None);
                    };
                    contents.push(content);
                }
                for reference in demand.additional_content_references(&contents)? {
                    if let Some(existing) = contents
                        .iter()
                        .find(|content| content.reference().digest() == reference.digest())
                    {
                        if existing.reference() != &reference {
                            return Err(current_git_stage_incomplete());
                        }
                        continue;
                    }
                    let Some(content) =
                        read_current_git_stage_neutral_content(stage, &reference, members, read)?
                    else {
                        return Ok(None);
                    };
                    contents.push(content);
                }
                // Phase/request/manifest membership is checked through the
                // Evidence owner; ordinary raw capture is never a dependency.
                demand.resolve(&contents)?;
            }
            OperationAddress::Public(_)
                if payload
                    .deltas
                    .iter()
                    .any(|delta| delta.owner == CurrentOwner::Release) =>
            {
                let demand = keelume_engine::release::live::ReleaseEventReadV1::from_payload(
                    profile, &payload,
                )?;
                let mut contents = Vec::new();
                for reference in demand.content_references() {
                    let Some(content) =
                        read_current_git_stage_neutral_content(stage, &reference, members, read)?
                    else {
                        return Ok(None);
                    };
                    contents.push(content);
                }
                // Release request/snapshot membership comes from the same
                // stage's typed owner event, never from namespace alone.
                demand.resolve(&contents)?;
            }
            OperationAddress::Public(_)
                if payload
                    .deltas
                    .iter()
                    .any(|delta| delta.owner == CurrentOwner::Attempt) =>
            {
                let demand = AttemptEventReadV1::from_payload(profile, &payload)?;
                let Some(metadata) = read_current_git_stage_content(
                    stage,
                    demand.request_reference(),
                    members,
                    read,
                )?
                else {
                    return Ok(None);
                };
                references = demand.content_references();
                references.extend(demand.request_content_references(metadata.payload())?);
                references.retain(|reference| reference != demand.request_reference());
            }
            OperationAddress::SaveIntent(_) => {
                let demand = AttemptSaveIntentReadV1::from_payload(profile, &payload)?;
                let Some(metadata) = read_current_git_stage_content(
                    stage,
                    demand.request_reference(),
                    members,
                    read,
                )?
                else {
                    return Ok(None);
                };
                references = demand.content_references();
                references.extend(demand.request_content_references(metadata.payload())?);
                references.retain(|reference| reference != demand.request_reference());
                if let Some((_, work_package)) = context {
                    let Some(authority) = read_current_git_stage_content(
                        stage,
                        demand.authority_reference(),
                        members,
                        read,
                    )?
                    else {
                        return Ok(None);
                    };
                    crate::read_view::acquisition::validate_save_authority_originals(
                        work_package,
                        &demand,
                        authority.payload(),
                    )?;
                    references.retain(|reference| reference != demand.authority_reference());
                }
            }
            _ => {}
        }
    }
    references.sort_by(|left, right| left.digest().cmp(right.digest()));
    references.dedup();
    for reference in references {
        if read(stage, CurrentGitStageInput::Content(&reference), members)?.is_none() {
            return Ok(None);
        }
    }
    Ok(Some(CurrentGitStageEvent { payload, artifacts }))
}

/// Only the Planning/WorkPackage original-demand context advances here. This is not
/// full tail admission or a qualified eight-owner successor vector.
fn advance_current_git_stage_original_context(
    binding: &keelume_store::current_state::CurrentWireBindingV1,
    stage: usize,
    project: &keelume_model::artifact::PublishedArtifact,
    planning: &mut keelume_engine::planning::draft::PlanningCurrentV2,
    work_package: &mut keelume_engine::work_package_spec::live::WorkPackageCurrentV2,
    event: &keelume_model::event::StoredEvent,
    observed: &CurrentGitStageEvent,
    members: &mut CurrentGitStageMembers,
    read: &mut impl FnMut(
        usize,
        CurrentGitStageInput<'_>,
        &mut CurrentGitStageMembers,
    ) -> Result<Option<Vec<u8>>, AppError>,
) -> Result<bool, AppError> {
    use crate::read_view::acquisition::{CurrentRouteReactionV2, CurrentRouteV2};
    use keelume_model::current::profile::CurrentOwner;
    let payload = &observed.payload;
    let route = CurrentRouteV2::from_wire(payload.route.as_str());
    // A physical-only row need not be an admitted route. Advance this context
    // only when the declared route or actual deltas require one of its owners.
    // A missing required local delta or an unknown route with a local delta
    // still enters the strict path; neither can be mistaken for a no-op.
    let advances_originals = payload.deltas.iter().any(|delta| {
        matches!(
            delta.owner,
            CurrentOwner::Planning | CurrentOwner::WorkPackage
        )
    }) || route.is_some_and(|route| {
        let owners = route.delta_owners();
        owners.contains(&CurrentOwner::Planning) || owners.contains(&CurrentOwner::WorkPackage)
    });
    if advances_originals {
        let route = route.ok_or_else(current_git_stage_incomplete)?;
        if route == CurrentRouteV2::HistoryRetire {
            // The caller restores retirement through its actual B/E. It is never
            // an ordinary Planning/WorkPackage continuation, even with all deltas.
            return Err(current_git_stage_incomplete());
        }
        let expected_owners = route.delta_owners();
        if !payload
            .deltas
            .iter()
            .map(|delta| delta.owner)
            .eq(expected_owners.iter().copied())
        {
            return Err(current_git_stage_incomplete());
        }
        let before_planning = expected_owners
            .contains(&CurrentOwner::WorkPackage)
            .then(|| planning.clone());
        if expected_owners.contains(&CurrentOwner::Planning) {
            let demand = planning.committed_event_read(event, payload)?;
            let primary = if let Some(reference) = demand.primary_reference() {
                // Reuse only an exact original already read from THIS stage.
                // A decision dependency may instead require a separate same-stage read.
                let original = match observed
                    .artifacts
                    .iter()
                    .find(|artifact| &artifact.reference == reference)
                    .cloned()
                {
                    Some(original) => Some(original),
                    None => {
                        read_current_git_stage_artifact(binding, stage, reference, members, read)?
                    }
                };
                let Some(original) = original else {
                    return Ok(false);
                };
                Some(original)
            } else {
                None
            };
            let prepared = demand.resolve_primary(primary)?;
            let approval = if let Some(reference) = prepared.approval_reference() {
                let Some(original) =
                    read_current_git_stage_artifact(binding, stage, reference, members, read)?
                else {
                    return Ok(false);
                };
                Some(original)
            } else {
                None
            };
            *planning = prepared.fold(approval)?;
        }
        if expected_owners.contains(&CurrentOwner::WorkPackage) {
            let (artifact, context) = if route.reaction() == CurrentRouteReactionV2::SelectPlan {
                let selected = planning.selected_approved()?;
                let context = keelume_engine::work_package_spec::WorkPackageSpecPlanContextV1::from_selected_current(
                    &selected,
                    selected.approval().artifact()?,
                    project,
                )?;
                (None, Some(context))
            } else if matches!(route, CurrentRouteV2::WorkPackageReview(_)) {
                (None, None)
            } else {
                let [reference] = event.artifacts.as_slice() else {
                    return Err(current_git_stage_incomplete());
                };
                let artifact = observed
                    .artifacts
                    .iter()
                    .find(|artifact| &artifact.reference == reference)
                    .cloned()
                    .ok_or_else(current_git_stage_incomplete)?;
                (Some(artifact), None)
            };
            *work_package = work_package.apply_committed_delta(
                before_planning
                    .as_ref()
                    .expect("required WorkPackage predecessor"),
                planning,
                event,
                payload,
                artifact,
                context.as_ref(),
            )?;
        }
    }
    // This context maintains exactly these two owners. Compare their cached
    // roots even for routes with no local delta; do not claim full tail admission.
    for (owner, root) in [
        (CurrentOwner::Planning, planning.root().as_digest()),
        (CurrentOwner::WorkPackage, work_package.root()),
    ] {
        if payload
            .after_roots
            .iter()
            .find(|row| row.owner == owner)
            .map(|row| &row.root)
            != Some(root)
        {
            return Err(current_git_stage_incomplete());
        }
    }
    Ok(true)
}

// The existing physical-stage fixture cannot carry a missing owner root through
// Store decoding. This test-only adapter reaches the same two-owner consumer
// directly; it neither performs wire admission nor duplicates route policy.
#[cfg(test)]
pub(super) fn observe_current_git_stage_original_context_for_test(
    binding: &keelume_store::current_state::CurrentWireBindingV1,
    project: &keelume_model::artifact::PublishedArtifact,
    owners: &CurrentOwnersV2,
    event: &keelume_model::event::StoredEvent,
    payload: &keelume_model::current::CurrentEventPayload,
) -> Result<bool, AppError> {
    let mut planning = owners.planning.clone();
    let mut work_package = owners.work_package.clone();
    let observed = CurrentGitStageEvent {
        payload: payload.clone(),
        artifacts: Vec::new(),
    };
    let mut members = CurrentGitStageMembers::new();
    let result = advance_current_git_stage_original_context(
        binding,
        0,
        project,
        &mut planning,
        &mut work_package,
        event,
        &observed,
        &mut members,
        &mut |_, _, _| panic!("context-only refusal/no-op must not acquire originals"),
    );
    assert_eq!(planning.root(), owners.planning.root());
    assert_eq!(work_package.root(), owners.work_package.root());
    assert!(members.is_empty());
    result
}

fn read_current_git_stage_original(
    generation: &keelume_model::GenerationId,
    profile: &keelume_model::current::profile::CurrentProfile,
    stage: usize,
    original: &CurrentGitEventOriginal,
    members: &mut CurrentGitStageMembers,
    read: &mut impl FnMut(
        usize,
        CurrentGitStageInput<'_>,
        &mut CurrentGitStageMembers,
    ) -> Result<Option<Vec<u8>>, AppError>,
) -> Result<Option<keelume_store::current_state::RetainedCurrentEventReadV1>, AppError> {
    let bytes = match original {
        CurrentGitEventOriginal::Content(reference) => {
            let Some(bytes) = read(stage, CurrentGitStageInput::Content(reference), members)?
            else {
                return Ok(None);
            };
            bytes
        }
        CurrentGitEventOriginal::Segment { path, range } => {
            // The complete segment already has a typed stage fact. Re-reading
            // its named row must not relabel the file as an immutable artifact.
            let Some(bytes) = read(
                stage,
                CurrentGitStageInput::File(path),
                &mut Default::default(),
            )?
            else {
                return Ok(None);
            };
            let start =
                usize::try_from(range.byte_offset).map_err(|_| current_git_stage_incomplete())?;
            let end =
                usize::try_from(range.byte_boundary).map_err(|_| current_git_stage_incomplete())?;
            let Some(row) = bytes.get(start..end) else {
                return Ok(None);
            };
            row.to_vec()
        }
    };
    let line = bytes
        .strip_suffix(b"\n")
        .ok_or_else(current_git_stage_incomplete)?;
    Ok(Some(
        keelume_store::current_state::RetainedCurrentEventReadV1::from_bytes(
            generation, profile, line,
        )?,
    ))
}

fn acquire_current_git_stage_base(
    binding: &keelume_store::current_state::CurrentWireBindingV1,
    profile: &keelume_model::current::profile::CurrentProfile,
    project: &keelume_model::artifact::PublishedArtifact,
    stage: usize,
    demand: CurrentGitBaseDemand,
    candidate_paths: &BTreeSet<RepoRelativePath>,
    members: &mut CurrentGitStageMembers,
    read: &mut impl FnMut(
        usize,
        CurrentGitStageInput<'_>,
        &mut CurrentGitStageMembers,
    ) -> Result<Option<Vec<u8>>, AppError>,
) -> Result<Option<CurrentGitStageBase>, AppError> {
    use keelume_model::current::profile::CurrentOwner;
    use keelume_store::current_state::DecodedCurrentBaseDescriptorV3 as Descriptor;
    let (decoded, full_retirement, mut supplied_decision) = match demand {
        CurrentGitBaseDemand::Coordinate {
            coordinate,
            full_retirement,
        } => {
            let Some(bytes) = read(stage, CurrentGitStageInput::File(&coordinate.path), members)?
            else {
                return Ok(None);
            };
            (
                keelume_store::Store::decode_current_base_descriptor_v3(
                    binding,
                    &coordinate,
                    &bytes,
                )?,
                full_retirement,
                None,
            )
        }
        CurrentGitBaseDemand::Retained(demand) => {
            let Some(decision) = read_current_git_stage_original(
                &project.reference.generation_id,
                profile,
                stage,
                &demand.original,
                members,
                read,
            )?
            else {
                return Ok(None);
            };
            if decision.event().event_digest != demand.event_digest
                || decision.envelope().retirement() != Some(&demand.transition)
            {
                return Err(current_git_stage_incomplete());
            }
            let path = keelume_store::Store::retirement_base_path_v1(&demand.transition)?;
            let Some(bytes) = read(stage, CurrentGitStageInput::File(&path), members)? else {
                return Ok(None);
            };
            let base = keelume_store::Store::decode_current_retirement_base_from_event_v1(
                binding,
                &demand.transition,
                &decision,
                &bytes,
            )?;
            (Descriptor::Retirement(base), false, Some(decision))
        }
    };
    let (coordinate, owner_references, dependency_head) = match &decoded {
        Descriptor::Ordinary(base) => (
            &base.coordinate.coordinate,
            &base.owner_references,
            &base.dependencies,
        ),
        Descriptor::Retirement(base) => (
            &base.coordinate.coordinate,
            &base.owner_references,
            &base.dependencies,
        ),
    };
    let mut states = Vec::new();
    for (owner, reference) in profile.enabled_owners.iter().zip(owner_references) {
        let Some(bytes) = read(stage, CurrentGitStageInput::Content(reference), members)? else {
            return Ok(None);
        };
        states.push(keelume_store::Store::decode_current_owner_content_v3(
            binding, *owner, reference, &bytes,
        )?);
    }
    let mut plan = None;
    let mut catalog = None;
    let mut carried = None;
    let mut anchor = None;
    let mut decision_roots = None;
    match &decoded {
        Descriptor::Ordinary(base) => {
            let Some(bytes) = read(
                stage,
                CurrentGitStageInput::Content(&base.anchor_event),
                members,
            )?
            else {
                return Ok(None);
            };
            let original = keelume_store::Store::decode_current_anchor_from_content_v3(
                binding,
                &coordinate.cut,
                &coordinate.anchor_range,
                &base.anchor_event,
                &bytes,
            )?;
            drop(bytes);
            keelume_store::Store::check_current_ordinary_base_binding_v3(
                binding, &states, &original,
            )?;
            let Some(bytes) = read(
                stage,
                CurrentGitStageInput::Content(original.body_reference()),
                members,
            )?
            else {
                return Ok(None);
            };
            original.decode_body(&bytes)?;
            anchor = Some(CurrentGitStageAnchor {
                coordinate: coordinate.clone(),
                original: original.event().clone(),
            });
            carried = base
                .retirement
                .as_ref()
                .map(|value| value.coordinate.clone());
        }
        Descriptor::Retirement(base) => {
            let Some(bytes) = read(
                stage,
                CurrentGitStageInput::Content(&base.source_event),
                members,
            )?
            else {
                return Ok(None);
            };
            let source_original = keelume_store::Store::decode_current_anchor_from_content_v3(
                binding,
                base.transition.source(),
                &base.source_range,
                &base.source_event,
                &bytes,
            )?;
            drop(bytes);
            let Some(bytes) = read(
                stage,
                CurrentGitStageInput::Content(source_original.body_reference()),
                members,
            )?
            else {
                return Ok(None);
            };
            source_original.decode_body(&bytes)?;
            drop(bytes);
            let decision = match supplied_decision.take() {
                Some(decision) => decision,
                None => {
                    let path = base
                        .coordinate
                        .retirement_anchor_path
                        .as_ref()
                        .ok_or_else(current_git_stage_incomplete)?;
                    let Some(bytes) = read(stage, CurrentGitStageInput::File(path), members)?
                    else {
                        return Ok(None);
                    };
                    keelume_store::Store::decode_current_anchor_from_bytes_v3(
                        binding,
                        &coordinate.cut,
                        &coordinate.anchor_range,
                        &bytes,
                    )?
                }
            };
            keelume_store::Store::check_current_retirement_binding_v1(
                binding,
                base,
                &source_original,
                &states,
                &decision,
            )?;
            let Some(bytes) = read(
                stage,
                CurrentGitStageInput::Content(decision.body_reference()),
                members,
            )?
            else {
                return Ok(None);
            };
            let payload = decision.decode_body(&bytes)?;
            keelume_store::Store::check_current_retirement_owner_references_v1(&states, &payload)?;
            decision_roots = Some(payload.after_roots);
            drop(bytes);
            if full_retirement {
                anchor = Some(CurrentGitStageAnchor {
                    coordinate: coordinate.clone(),
                    original: decision.event().clone(),
                });
            }
            let Some(bytes) = read(stage, CurrentGitStageInput::Content(&base.plan), members)?
            else {
                return Ok(None);
            };
            let decoded_plan = keelume_model::current::CurrentRetirementPlan::from_json(&bytes)?;
            drop(bytes);
            keelume_store::Store::check_current_retirement_plan_binding_v1(
                binding,
                base,
                decoded_plan.core(),
                &source_original,
                &states,
            )?;
            let history_original = match base
                .retention
                .as_ref()
                .and_then(|value| value.predecessor_original.as_ref())
            {
                Some(reference) => {
                    let history = base
                        .retention
                        .as_ref()
                        .expect("reference belongs to retention");
                    let Some(bytes) =
                        read(stage, CurrentGitStageInput::Content(reference), members)?
                    else {
                        return Ok(None);
                    };
                    Some(keelume_store::Store::decode_current_anchor_from_content_v3(
                        binding,
                        &history.predecessor_cut,
                        &history.predecessor_range,
                        reference,
                        &bytes,
                    )?)
                }
                None => None,
            };
            keelume_store::Store::check_current_retirement_history_binding_v1(
                binding,
                base,
                history_original.as_ref(),
            )?;
            if let Some(retention) = base.retention.as_ref().filter(|_| full_retirement) {
                let Some(bytes) = read(
                    stage,
                    CurrentGitStageInput::Content(&retention.catalog),
                    members,
                )?
                else {
                    return Ok(None);
                };
                catalog = Some(
                    keelume_store::current_state::DecodedCurrentRetainedCatalogV1::from_bytes(
                        binding,
                        &project.reference.raw_digest,
                        base.transition.source(),
                        &retention.catalog,
                        &bytes,
                    )?,
                );
            }
            plan = Some(decoded_plan);
        }
    }
    let mut cursor =
        keelume_store::current_state::CurrentDependencyPagesDecodeV3::new(dependency_head)?;
    let mut dependencies = Vec::new();
    while let Some(reference) = cursor.next_reference().cloned() {
        let Some(bytes) = read(stage, CurrentGitStageInput::Content(&reference), members)? else {
            return Ok(None);
        };
        dependencies.extend(cursor.decode_next(&bytes)?);
    }
    cursor.finish()?;
    let [
        bootstrap,
        planning,
        review,
        work_package,
        attempt,
        finding,
        evidence,
        release,
    ] = states.as_slice()
    else {
        return Err(current_git_stage_incomplete());
    };
    if bootstrap.owner != CurrentOwner::Bootstrap
        || planning.owner != CurrentOwner::Planning
        || review.owner != CurrentOwner::Review
        || work_package.owner != CurrentOwner::WorkPackage
        || attempt.owner != CurrentOwner::Attempt
        || finding.owner != CurrentOwner::Finding
        || evidence.owner != CurrentOwner::Evidence
        || release.owner != CurrentOwner::Release
    {
        return Err(current_git_stage_incomplete());
    }
    let mut plan_references =
        keelume_engine::planning::draft::PlanningCurrentV2::required_artifacts(planning)?;
    let work_package_base =
        keelume_engine::work_package_spec::live::WorkPackageCurrentV2::decode_owner_state(
            work_package,
        )?;
    plan_references.extend(work_package_base.required_artifacts()?);
    let mut originals = std::collections::BTreeMap::new();
    for reference in &dependencies {
        let artifact = if reference == &project.reference {
            std::sync::Arc::new(project.clone())
        } else {
            let Some(artifact) =
                read_current_git_stage_artifact(binding, stage, reference, members, read)?
            else {
                return Ok(None);
            };
            artifact
        };
        originals.insert(reference.path.clone(), artifact);
    }
    let select = |references: &[keelume_model::artifact::ArtifactRef]| {
        references
            .iter()
            .map(|reference| {
                originals
                    .get(&reference.path)
                    .filter(|artifact| artifact.reference == *reference)
                    .cloned()
                    .ok_or_else(current_git_stage_incomplete)
            })
            .collect::<Result<Vec<_>, AppError>>()
    };
    let selected = select(&plan_references)?;
    let mut attempt_contents = Vec::new();
    for reference in
        keelume_engine::attempt::live::AttemptCurrentV2::owner_content_references(attempt)?
    {
        let Some(content) = read_current_git_stage_content(stage, &reference, members, read)?
        else {
            return Ok(None);
        };
        attempt_contents.push(content);
    }
    // Share the exact bytes already acquired for Attempt when a neutral owner
    // names them too. This pool lives only for this Git-stage base acquisition.
    let mut current_contents: std::collections::BTreeMap<_, _> = attempt_contents
        .iter()
        .map(|content| (content.reference().digest().clone(), content.as_current()))
        .collect();
    let mut references =
        keelume_engine::evidence::live::EvidenceCurrentV1::owner_content_references(evidence)?;
    references.extend(
        keelume_engine::release::live::ReleaseCurrentV1::owner_content_references(release)?,
    );
    for reference in references {
        if let Some(existing) = current_contents.get(reference.digest()) {
            if existing.reference() != &reference {
                return Err(current_git_stage_incomplete());
            }
            continue;
        }
        let Some(content) =
            read_current_git_stage_neutral_content(stage, &reference, members, read)?
        else {
            return Ok(None);
        };
        current_contents.insert(reference.digest().clone(), content);
    }
    let current_contents = current_contents.into_values().collect::<Vec<_>>();
    let prepared = crate::read_view::acquisition::prepare_current_owner_facts(
        project,
        coordinate.cut.sequence,
        &states,
        selected,
        work_package_base,
        &attempt_contents,
        &current_contents,
    )?;
    let owners =
        crate::read_view::acquisition::restore_current_owner_facts(prepared, &attempt_contents)?;
    if owners.dependencies(project)? != dependencies
        || decision_roots
            .as_ref()
            .is_some_and(|roots| owners.roots() != *roots)
    {
        return Err(current_git_stage_incomplete());
    }
    drop(attempt_contents);
    drop(current_contents);
    drop(originals);
    let mut historical = Vec::new();
    let mut retirement = None;
    if full_retirement {
        if let Descriptor::Retirement(base) = &decoded {
            let plan = plan.as_ref().ok_or_else(current_git_stage_incomplete)?;
            let core = plan.core();
            let mut catalog = catalog.take().ok_or_else(current_git_stage_incomplete)?;
            while let Some(reference) = catalog.next_reference().cloned() {
                let Some(bytes) = read(stage, CurrentGitStageInput::Content(&reference), members)?
                else {
                    return Ok(None);
                };
                let entries = catalog.decode_next(&bytes)?;
                drop(bytes);
                for entry in entries {
                    let Some(bytes) = read(
                        stage,
                        CurrentGitStageInput::Content(&entry.original_event),
                        members,
                    )?
                    else {
                        return Ok(None);
                    };
                    let original = catalog.decode_original(&entry, &bytes)?;
                    drop(bytes);
                    if acquire_current_git_stage_event(
                        binding,
                        profile,
                        stage,
                        &original,
                        None,
                        candidate_paths,
                        members,
                        read,
                    )?
                    .is_none()
                    {
                        return Ok(None);
                    }
                    if let Some(transition) = original.envelope().retirement() {
                        historical.push(CurrentGitRetirementDemand {
                            transition: transition.clone(),
                            event_digest: original.event().event_digest.clone(),
                            original: CurrentGitEventOriginal::Content(entry.original_event),
                        });
                    }
                }
            }
            catalog.finish()?;
            let descriptor = keelume_engine::attempt::live::retirement::AttemptRetirementSeedsDescriptorV1::from_value(
                core.attempt_reconstruction_seeds_v1().as_value(),
            )?;
            if descriptor.count() > core.source().sequence {
                return Err(current_git_stage_incomplete());
            }
            let mut seen_pages = BTreeSet::new();
            let mut bucket_id = 0;
            while let Some(bucket) = descriptor.bucket(bucket_id) {
                let mut next = bucket.first().cloned();
                let mut count = 0_u64;
                let mut previous = None;
                while let Some(reference) = next {
                    if reference.byte_length() > keelume_model::canonical::CANONICAL_PAGE_MAX_BYTES
                        || !seen_pages.insert(reference.digest().clone())
                    {
                        return Err(current_git_stage_incomplete());
                    }
                    let Some(content) =
                        read_current_git_stage_content(stage, &reference, members, read)?
                    else {
                        return Ok(None);
                    };
                    let page = keelume_engine::attempt::live::retirement::AttemptRetirementSeedPageV1::from_content(&content)?;
                    drop(content);
                    for entry in page.entries() {
                        if count >= bucket.count()
                            || entry.link().coordinate().sequence() > core.source().sequence
                            || keelume_engine::attempt::live::retirement::AttemptRetirementSeedsDescriptorV1::bucket_for(entry.link())? != bucket_id
                            || previous.as_ref().is_some_and(|previous| previous >= entry.link())
                        {
                            return Err(current_git_stage_incomplete());
                        }
                        let Some(content) = read_current_git_stage_content(
                            stage,
                            entry.state_reference(),
                            members,
                            read,
                        )?
                        else {
                            return Ok(None);
                        };
                        let state = entry.owner_state(&content)?;
                        drop(content);
                        let mut inner = Vec::new();
                        for reference in
                            keelume_engine::attempt::live::AttemptCurrentV2::owner_content_references(
                                &state,
                            )?
                        {
                            let Some(content) =
                                read_current_git_stage_content(stage, &reference, members, read)?
                            else {
                                return Ok(None);
                            };
                            inner.push(content);
                        }
                        keelume_engine::attempt::live::AttemptCurrentV2::restore_record_seed(
                            profile,
                            owners.attempt.project(),
                            owners.attempt.generation_id(),
                            core.source().sequence,
                            entry.link(),
                            &state,
                            &inner,
                            keelume_engine::attempt::live::AttemptHistoryFactsV1::new(
                                &owners.work_package,
                            ),
                        )?;
                        previous = Some(entry.link().clone());
                        count += 1;
                    }
                    next = page.next().cloned();
                }
                if count != bucket.count() {
                    return Err(current_git_stage_incomplete());
                }
                bucket_id += 1;
            }
            let Some(bytes) = read(
                stage,
                CurrentGitStageInput::Content(core.cleanup()),
                members,
            )?
            else {
                return Ok(None);
            };
            let mut cleanup =
                keelume_store::current_state::DecodedCurrentRetirementCleanupV1::from_bytes(
                    core, &bytes,
                )?;
            drop(bytes);
            while let Some(reference) = cleanup.next_reference().cloned() {
                let Some(bytes) = read(stage, CurrentGitStageInput::Content(&reference), members)?
                else {
                    return Ok(None);
                };
                cleanup.decode_next(&bytes)?;
            }
            cleanup.finish()?;
            let mut retired_version_rows = Vec::new();
            if let Some(reference) = plan.retired_versions() {
                let Some(bytes) = read(stage, CurrentGitStageInput::Content(reference), members)?
                else {
                    return Ok(None);
                };
                let binding = keelume_model::current::RetiredGitVersionsBindingV1::from_plan(
                    owners.attempt.project().id.clone(),
                    core,
                );
                let mut cursor =
                    keelume_store::current_state::DecodedRetiredGitVersionsV1::from_bytes(
                        &binding, reference, &bytes,
                    )?;
                drop(bytes);
                while let Some(reference) = cursor.next_reference().cloned() {
                    let Some(bytes) =
                        read(stage, CurrentGitStageInput::Content(&reference), members)?
                    else {
                        return Ok(None);
                    };
                    retired_version_rows.extend(cursor.decode_next(&bytes)?);
                }
                cursor.finish()?;
            }
            retirement = Some(CurrentGitRetirementStage {
                membership: true,
                coordinate: coordinate.clone(),
                source: core.source().clone(),
                history_before: core.history_before().clone(),
                history_start: core.history_start().clone(),
                plan: base.plan.clone(),
                retired_versions: plan.retired_versions().cloned(),
                retired_version_rows,
            });
        }
    }
    if !full_retirement {
        if let Descriptor::Retirement(base) = &decoded {
            let plan = plan.as_ref().ok_or_else(current_git_stage_incomplete)?;
            let core = plan.core();
            // The actual retained E binds this historical B, but its old
            // catalog/cleanup/D may have retired. It cannot set this stage's
            // history floor or justify a disappearance.
            retirement = Some(CurrentGitRetirementStage {
                membership: false,
                coordinate: coordinate.clone(),
                source: core.source().clone(),
                history_before: core.history_before().clone(),
                history_start: core.history_start().clone(),
                plan: base.plan.clone(),
                retired_versions: plan.retired_versions().cloned(),
                retired_version_rows: Vec::new(),
            });
        }
    }
    members.insert(
        coordinate.path.clone(),
        keelume_engine::attempt::workspace::AttemptCanonicalContentV2::Segmented(
            keelume_model::CanonicalSegmentedContentV1::CurrentBase {
                profile: profile.clone(),
                coordinate: coordinate.clone(),
            },
        ),
    );
    Ok(Some(CurrentGitStageBase {
        coordinate: coordinate.clone(),
        owners,
        carried,
        anchor,
        retirement,
        historical,
    }))
}

struct CurrentGitStageAcquisition {
    members: CurrentGitStageMembers,
    retirements: Vec<CurrentGitRetirementStage>,
}

fn acquire_current_git_stage_historical_ordinary_base(
    binding: &keelume_store::current_state::CurrentWireBindingV1,
    profile: &keelume_model::current::profile::CurrentProfile,
    project: &keelume_model::artifact::PublishedArtifact,
    stage: usize,
    coordinate: &keelume_model::CanonicalSegmentedBaseV1,
    candidate_paths: &BTreeSet<RepoRelativePath>,
    acquisition: &mut CurrentGitStageAcquisition,
    read: &mut impl FnMut(
        usize,
        CurrentGitStageInput<'_>,
        &mut CurrentGitStageMembers,
    ) -> Result<Option<Vec<u8>>, AppError>,
) -> Result<(), AppError> {
    use keelume_engine::attempt::workspace::AttemptCanonicalContentV2 as V;
    use keelume_model::CanonicalSegmentedContentV1 as C;
    if !coordinate
        .path
        .as_str()
        .starts_with(".keelume/current-v3/base-")
    {
        return Err(current_git_stage_incomplete());
    }
    if let Some(content) = acquisition.members.get(&coordinate.path) {
        return match content {
            V::Segmented(C::CurrentBase {
                profile: existing_profile,
                coordinate: existing_coordinate,
            }) if existing_profile == profile && existing_coordinate == coordinate => Ok(()),
            _ => Err(current_git_stage_incomplete()),
        };
    }
    // Another stage supplies only a coordinate candidate, never membership.
    let mut additional = CurrentGitStageMembers::new();
    let Some(base) = acquire_current_git_stage_base(
        binding,
        profile,
        project,
        stage,
        CurrentGitBaseDemand::Coordinate {
            coordinate: coordinate.clone(),
            full_retirement: false,
        },
        candidate_paths,
        &mut additional,
        read,
    )?
    else {
        return Ok(());
    };
    if base.coordinate != *coordinate || base.retirement.is_some() || !base.historical.is_empty() {
        return Err(current_git_stage_incomplete());
    }
    if base.carried.as_ref().is_some_and(|carried| {
        !acquisition
            .retirements
            .iter()
            .any(|retirement| retirement.membership && retirement.coordinate == *carried)
    }) {
        return Ok(());
    }
    let anchor = base.anchor.ok_or_else(current_git_stage_incomplete)?;
    if anchor.coordinate != *coordinate {
        return Err(current_git_stage_incomplete());
    }
    let anchor_path = RepoRelativePath::new(format!(
        ".keelume/segments-v1/{:020}.jsonl",
        coordinate.anchor_range.ordinal,
    ))?;
    let Some(V::Segmented(C::SegmentPrefix { prefix })) = acquisition.members.get(&anchor_path)
    else {
        return Ok(());
    };
    if coordinate.anchor_range.byte_boundary > prefix.byte_length
        || prefix
            .start
            .before
            .encoded_byte_count
            .checked_add(coordinate.anchor_range.byte_boundary)
            != Some(coordinate.cut.encoded_byte_count)
    {
        return Ok(());
    }
    let Some(original) = read_current_git_stage_original(
        &project.reference.generation_id,
        profile,
        stage,
        &CurrentGitEventOriginal::Segment {
            path: anchor_path,
            range: coordinate.anchor_range.clone(),
        },
        &mut additional,
        read,
    )?
    else {
        return Ok(());
    };
    if original.event() != &anchor.original
        || original.event().sequence != coordinate.cut.sequence
        || coordinate.cut.event_digest.as_ref() != Some(&original.event().event_digest)
    {
        return Err(current_git_stage_incomplete());
    }
    let resume_path = RepoRelativePath::new(format!(
        ".keelume/segments-v1/{:020}.jsonl",
        coordinate.resume_at.ordinal,
    ))?;
    let Some(V::Segmented(C::SegmentPrefix { prefix })) = acquisition.members.get(&resume_path)
    else {
        return Ok(());
    };
    if coordinate.resume_at.byte_boundary > prefix.byte_length
        || (coordinate.resume_at.ordinal == coordinate.anchor_range.ordinal
            && coordinate.resume_at.byte_boundary != coordinate.anchor_range.byte_boundary)
        || (coordinate.resume_at.ordinal != coordinate.anchor_range.ordinal
            && (coordinate.resume_at.byte_boundary != 0 || prefix.start.before != coordinate.cut))
    {
        return Ok(());
    }
    // An incomplete optional read never contributes temporary members.
    for (path, content) in &additional {
        if acquisition
            .members
            .get(path)
            .is_some_and(|old| old != content)
        {
            return Err(current_git_stage_incomplete());
        }
    }
    for (path, content) in additional {
        acquisition.members.entry(path).or_insert(content);
    }
    Ok(())
}

fn attach_current_git_immutable_delivery(
    paths: &mut std::collections::BTreeMap<
        RepoRelativePath,
        keelume_engine::attempt::workspace::AttemptCanonicalPathFactsV1,
    >,
    observed: &[std::collections::BTreeMap<RepoRelativePath, keelume_model::current::RetiredGitVersionKeyV1>;
         4],
) -> Result<(), AppError> {
    use keelume_engine::attempt::workspace::{
        AttemptCanonicalBytesV2, AttemptCanonicalContentV2 as V,
    };
    use keelume_model::CanonicalSegmentedContentV1 as C;
    for (path, facts) in paths {
        let mut origins = Vec::new();
        for (stage, version) in [&facts.base, &facts.head, &facts.index, &facts.live]
            .into_iter()
            .enumerate()
        {
            let Some(version) = version else { continue };
            let Some(content @ V::Segmented(C::ImmutableArtifact { raw_digest })) =
                &version.content
            else {
                continue;
            };
            if !keelume_engine::attempt::workspace::canonical_immutable_delivery_eligible(
                path, content,
            ) {
                continue;
            }
            let key = observed[stage]
                .get(path)
                .ok_or_else(current_git_stage_incomplete)?;
            if key.path != *path
                || key.mode != version.mode
                || key.mode != 0o100644
                || key.byte_length == 0
                || &key.raw_digest != raw_digest
            {
                return Err(current_git_stage_incomplete());
            }
            origins.push(key.clone());
        }
        for (stage, version) in [
            &mut facts.base,
            &mut facts.head,
            &mut facts.index,
            &mut facts.live,
        ]
        .into_iter()
        .enumerate()
        {
            let Some(version) = version else { continue };
            if version.content.as_ref().is_some_and(|content| {
                !matches!(content, V::Segmented(C::ImmutableArtifact { .. }))
            }) {
                continue;
            }
            let Some(key) = observed[stage].get(path) else {
                continue;
            };
            if key.mode == version.mode && origins.contains(key) {
                version.immutable_delivery = Some(AttemptCanonicalBytesV2 {
                    byte_length: key.byte_length,
                    raw_digest: key.raw_digest.clone(),
                });
            }
        }
    }
    Ok(())
}

struct CurrentGitCanonicalAcquisition {
    project_id: keelume_model::ProjectId,
    facts: keelume_engine::attempt::workspace::AttemptCanonicalFactsV1,
    retirements: [Vec<CurrentGitRetirementStage>; 4],
    // These exact observations do not grant membership. In particular a D
    // match must never make an earlier orphan a canonical member.
    observed_versions: [Vec<keelume_model::current::RetiredGitVersionKeyV1>; 4],
}

impl CurrentGitCanonicalAcquisition {
    /// Preserve the ordinary source format until a stage has retirement facts;
    /// the explicit source 2 handoff consumes only this acquisition's facts.
    fn into_facts(
        self,
    ) -> Result<keelume_engine::attempt::workspace::AttemptCanonicalFactsV1, AppError> {
        if self.retirements.iter().all(Vec::is_empty) {
            return Ok(self.facts);
        }
        let retirements = self.retirements.map(|stage| {
            stage
                .into_iter()
                .map(|value| {
                    keelume_engine::attempt::workspace::AttemptCanonicalRetirementStageV2 {
                        membership: value.membership,
                        coordinate: value.coordinate,
                        source: value.source,
                        history_before: value.history_before,
                        history_start: value.history_start,
                        plan: value.plan,
                        retired_versions: value.retired_versions,
                        retired_version_rows: value.retired_version_rows,
                    }
                })
                .collect()
        });
        keelume_engine::attempt::workspace::attach_current_retirement_facts_v2(
            self.facts,
            self.project_id,
            retirements,
            self.observed_versions,
        )
        .map_err(AppError::from)
    }
}

fn acquire_current_git_stage(
    binding: &keelume_store::current_state::CurrentWireBindingV1,
    profile: &keelume_model::current::profile::CurrentProfile,
    expected_project: &keelume_model::artifact::ArtifactRef,
    live_source: Option<&keelume_model::CanonicalSegmentedSourceV1>,
    stage: usize,
    candidate_paths: &BTreeSet<RepoRelativePath>,
    read: &mut impl FnMut(
        usize,
        CurrentGitStageInput<'_>,
        &mut CurrentGitStageMembers,
    ) -> Result<Option<Vec<u8>>, AppError>,
) -> Result<Option<CurrentGitStageAcquisition>, AppError> {
    use keelume_engine::attempt::workspace::AttemptCanonicalContentV2;
    use keelume_model::CanonicalSegmentedContentV1 as C;
    use std::collections::{BTreeMap, VecDeque};
    let bad = current_git_stage_incomplete;
    let mut members = BTreeMap::new();
    let project_path = RepoRelativePath::new(&expected_project.path)?;
    let head_path = RepoRelativePath::new(".keelume/segments-v1/head.json")?;
    let pointer_path = RepoRelativePath::new(".keelume/current-v3/pointer.json")?;
    let Some(bytes) = read(
        stage,
        CurrentGitStageInput::File(&project_path),
        &mut members,
    )?
    else {
        return Ok(None);
    };
    let project =
        keelume_store::Store::decode_current_artifact_bytes_v3(binding, expected_project, &bytes)?;
    drop(bytes);
    let Some(bytes) = read(stage, CurrentGitStageInput::File(&head_path), &mut members)? else {
        return Ok(None);
    };
    let head = keelume_store::Store::decode_current_segment_head_from_bytes_v1(binding, &bytes)?;
    drop(bytes);
    let Some(bytes) = read(
        stage,
        CurrentGitStageInput::File(&pointer_path),
        &mut members,
    )?
    else {
        return Ok(None);
    };
    let pointer = keelume_store::Store::decode_current_pointer_bytes_v3(binding, &bytes)?;
    drop(bytes);
    let coordinates: Vec<_> = std::iter::once(&pointer.current)
        .chain(pointer.previous.iter())
        .map(|base| base.coordinate.clone())
        .collect();
    let earliest = coordinates
        .iter()
        .min_by_key(|base| {
            (
                base.cut.sequence,
                base.resume_at.ordinal,
                base.resume_at.byte_boundary,
            )
        })
        .ok_or_else(bad)?
        .clone();
    let mut queue: VecDeque<_> = coordinates
        .iter()
        .cloned()
        .map(|coordinate| CurrentGitBaseDemand::Coordinate {
            coordinate,
            full_retirement: true,
        })
        .collect();
    // A path has one exact coordinate. A minimal historical read can be
    // upgraded to a full current/carried retirement read, never the reverse.
    let mut processed: BTreeMap<RepoRelativePath, (keelume_model::CanonicalSegmentedBaseV1, bool)> =
        BTreeMap::new();
    let mut context = None;
    let mut anchors = Vec::new();
    let mut retirements = Vec::new();
    while let Some(demand) = queue.pop_front() {
        let (path, full) = match &demand {
            CurrentGitBaseDemand::Coordinate {
                coordinate,
                full_retirement,
            } => {
                if let Some((old, checked_full)) = processed.get(&coordinate.path) {
                    if old != coordinate {
                        return Err(bad());
                    }
                    if *checked_full || !*full_retirement {
                        continue;
                    }
                }
                (coordinate.path.clone(), *full_retirement)
            }
            CurrentGitBaseDemand::Retained(retained) => {
                let path = keelume_store::Store::retirement_base_path_v1(&retained.transition)?;
                if let Some((old, _)) = processed.get(&path) {
                    if old.cut.event_digest.as_ref() != Some(&retained.event_digest) {
                        return Err(bad());
                    }
                    continue;
                }
                (path, false)
            }
        };
        let Some(base) = acquire_current_git_stage_base(
            binding,
            profile,
            &project,
            stage,
            demand,
            candidate_paths,
            &mut members,
            read,
        )?
        else {
            return Ok(None);
        };
        if base.coordinate.path != path {
            return Err(bad());
        }
        if let Some(anchor) = base.anchor {
            anchors.push((anchor, false));
        }
        if let Some(carried) = base.carried {
            queue.push_front(CurrentGitBaseDemand::Coordinate {
                coordinate: carried,
                full_retirement: true,
            });
        }
        if let Some(retirement) = base.retirement {
            retirements.push(retirement);
        }
        for retained in base.historical {
            queue.push_back(CurrentGitBaseDemand::Retained(retained));
        }
        if base.coordinate == earliest {
            context = Some((base.owners.planning, base.owners.work_package));
        }
        processed.insert(path, (base.coordinate, full));
    }
    let Some((mut planning, mut work_package)) = context else {
        return Ok(None);
    };
    let current_retirement = retirements
        .iter()
        .filter(|retirement| retirement.membership)
        .max_by_key(|retirement| retirement.coordinate.cut.sequence);
    let (floor, before) = current_retirement.map_or_else(
        || {
            (
                0,
                keelume_model::CanonicalEventCutV1 {
                    sequence: 0,
                    event_digest: None,
                    encoded_byte_count: 0,
                },
            )
        },
        |retirement| {
            (
                retirement.history_start.ordinal,
                retirement.history_before.clone(),
            )
        },
    );
    if current_retirement.is_some_and(|retirement| retirement.history_start.byte_boundary != 0)
        || floor > head.active.ordinal
    {
        return Err(bad());
    }
    let mut previous_seal: Option<keelume_model::CanonicalSegmentSealV1> = None;
    let mut active_through = None;
    let mut context_cut = earliest.cut.sequence;
    for ordinal in floor..=head.active.ordinal {
        let seal_path =
            RepoRelativePath::new(format!(".keelume/segments-v1/{ordinal:020}.seal.json"))?;
        let seal = if ordinal < head.active.ordinal {
            let Some(bytes) = read(stage, CurrentGitStageInput::File(&seal_path), &mut members)?
            else {
                return Ok(None);
            };
            Some(
                keelume_store::Store::decode_current_segment_seal_from_bytes_v1(
                    binding, ordinal, &bytes,
                )?,
            )
        } else {
            None
        };
        let start = seal
            .as_ref()
            .map_or(&head.active, |seal| &seal.prefix.start);
        if start.ordinal != ordinal
            || if let Some(previous) = previous_seal.as_ref() {
                start.before != previous.prefix.through
                    || start.previous_seal_digest.as_ref() != Some(&previous.raw_digest)
            } else {
                start.before != before || (ordinal == 0) != start.previous_seal_digest.is_none()
            }
        {
            return Err(bad());
        }
        let path = RepoRelativePath::new(format!(".keelume/segments-v1/{ordinal:020}.jsonl"))?;
        let Some(bytes) = read(stage, CurrentGitStageInput::File(&path), &mut members)? else {
            return Ok(None);
        };
        let mut cursor = keelume_store::current_state::CurrentSegmentPrefixDecodeV1::new(
            binding,
            start,
            seal.as_ref(),
            &bytes,
        )?;
        while let Some((range, original)) = cursor.next_event()? {
            for (anchor, seen) in &mut anchors {
                if anchor.coordinate.anchor_range == range
                    && anchor.original == *original.event()
                    && anchor.coordinate.cut.sequence == original.event().sequence
                    && anchor.coordinate.cut.event_digest.as_ref()
                        == Some(&original.event().event_digest)
                    && start
                        .before
                        .encoded_byte_count
                        .checked_add(range.byte_boundary)
                        == Some(anchor.coordinate.cut.encoded_byte_count)
                {
                    *seen = true;
                }
            }
            let after_context = original.event().sequence > context_cut;
            let context = after_context.then_some((&planning, &work_package));
            let Some(observed) = acquire_current_git_stage_event(
                binding,
                profile,
                stage,
                &original,
                context,
                candidate_paths,
                &mut members,
                read,
            )?
            else {
                return Ok(None);
            };
            if let Some(transition) = original.envelope().retirement() {
                let base_path = keelume_store::Store::retirement_base_path_v1(transition)?;
                let known = processed.get(&base_path);
                if known.is_some_and(|(base, _)| {
                    base.cut.event_digest.as_ref() != Some(&original.event().event_digest)
                }) {
                    return Err(bad());
                }
                // An actual tail E can advance the demand context by its
                // restored B. It is never reduced as an ordinary owner delta.
                if known.is_none() || after_context {
                    let demand = CurrentGitRetirementDemand {
                        transition: transition.clone(),
                        event_digest: original.event().event_digest.clone(),
                        original: CurrentGitEventOriginal::Segment {
                            path: path.clone(),
                            range: range.clone(),
                        },
                    };
                    let Some(base) = acquire_current_git_stage_base(
                        binding,
                        profile,
                        &project,
                        stage,
                        CurrentGitBaseDemand::Retained(demand),
                        candidate_paths,
                        &mut members,
                        read,
                    )?
                    else {
                        return Ok(None);
                    };
                    if after_context {
                        planning = base.owners.planning;
                        work_package = base.owners.work_package;
                    }
                    let already_full = processed.get(&base_path).is_some_and(|(_, full)| *full);
                    processed.insert(base_path, (base.coordinate, already_full));
                }
            } else if after_context
                && !advance_current_git_stage_original_context(
                    binding,
                    stage,
                    &project,
                    &mut planning,
                    &mut work_package,
                    original.event(),
                    &observed,
                    &mut members,
                    read,
                )?
            {
                return Ok(None);
            }
            if after_context {
                context_cut = original.event().sequence;
            }
        }
        let prefix = cursor.finish()?;
        drop(bytes);
        if ordinal == head.active.ordinal {
            active_through = Some(prefix.through.clone());
        }
        members.insert(
            path,
            AttemptCanonicalContentV2::Segmented(C::SegmentPrefix { prefix }),
        );
        if let Some(seal) = &seal {
            members.insert(
                seal_path,
                AttemptCanonicalContentV2::Segmented(C::SegmentSeal { seal: seal.clone() }),
            );
        }
        previous_seal = seal;
    }
    if anchors.iter().any(|(_, seen)| !seen) {
        return Ok(None);
    }
    // Pointer recovery coordinates still need a real, checked resume prefix
    // in this stage, including ordinary mid-segment anchors.
    for coordinate in &coordinates {
        let path = RepoRelativePath::new(format!(
            ".keelume/segments-v1/{:020}.jsonl",
            coordinate.resume_at.ordinal,
        ))?;
        let Some(AttemptCanonicalContentV2::Segmented(C::SegmentPrefix { prefix })) =
            members.get(&path)
        else {
            return Ok(None);
        };
        if coordinate.resume_at.byte_boundary > prefix.byte_length
            || (coordinate.resume_at.ordinal != coordinate.anchor_range.ordinal
                && (coordinate.resume_at.byte_boundary != 0
                    || prefix.start.before != coordinate.cut))
        {
            return Ok(None);
        }
    }
    if live_source
        .is_some_and(|source| source.head != head || active_through.as_ref() != Some(&source.cut))
    {
        return Err(bad());
    }
    members.insert(
        head_path,
        AttemptCanonicalContentV2::Segmented(C::SegmentHead { head }),
    );
    members.insert(
        pointer_path,
        AttemptCanonicalContentV2::Segmented(C::CurrentPointer {
            profile: profile.clone(),
            current: pointer.current.coordinate,
            previous: pointer.previous.map(|base| base.coordinate),
            raw_digest: pointer.raw_digest,
        }),
    );
    Ok(Some(CurrentGitStageAcquisition {
        members,
        retirements,
    }))
}

fn record_current_git_observed_version(
    observed: &mut std::collections::BTreeMap<
        RepoRelativePath,
        keelume_model::current::RetiredGitVersionKeyV1,
    >,
    key: keelume_model::current::RetiredGitVersionKeyV1,
) -> Result<(), AppError> {
    if observed
        .insert(key.path.clone(), key.clone())
        .is_some_and(|prior| prior != key)
    {
        return Err(current_git_stage_incomplete());
    }
    Ok(())
}

fn insert_current_git_stage_raw_member(
    members: &mut CurrentGitStageMembers,
    path: RepoRelativePath,
    content: keelume_engine::attempt::workspace::AttemptCanonicalContentV2,
) -> Result<(), AppError> {
    use keelume_engine::attempt::workspace::AttemptCanonicalContentV2 as V;
    use keelume_model::CanonicalSegmentedContentV1 as C;
    if let Some(existing) = members.get(&path) {
        if matches!(existing, V::Segmented(C::ImmutableArtifact { .. })) && existing != &content {
            return Err(current_git_stage_incomplete());
        }
        // A repeated raw read must not demote a typed descriptor/prefix.
        // The separate exact-version map already rejects changed raw bytes.
    } else {
        members.insert(path, content);
    }
    Ok(())
}

fn observe_current_canonical_content_with_git(
    store: &keelume_store::Store,
    source: &keelume_store::current_state::CurrentAcquisitionV2,
    current_owners: &CurrentOwnersV2,
    authority: &WorkspaceAuthority,
    universe: &PathUniverse,
    base: &GitCommitId,
    candidates: &[RepoRelativePath],
    git: WorksetRead<'_>,
) -> Result<CurrentGitCanonicalAcquisition, AppError> {
    use keelume_engine::attempt::workspace::{
        AttemptCanonicalContentV2, AttemptCanonicalFactsV1, AttemptCanonicalPathFactsV1,
        AttemptCanonicalSourceV2, AttemptCanonicalVersionV1,
    };
    use keelume_model::CanonicalSegmentedContentV1 as C;
    use sha2::{Digest, Sha256};
    use std::collections::BTreeMap;

    #[cfg(test)]
    let mut canonical_cost_timing = WorksetCostTiming::start("current_canonical_acquisition");
    super::loading::validate_workspace_root(store.root().as_path(), authority, None)?;
    store.check_current_v2(source)?;
    if current_owners.roots() != source.roots() {
        return Err(current_git_stage_incomplete());
    }
    let mut canonical_source = store.current_git_segmented_source_v1(source)?;
    canonical_source.canonical_root = authority.binding().canonical_root.clone();
    // This bracket guards observed live files/content without requiring a
    // deleted genesis segment. Stage membership is acquired below.
    let mut segment_batch = store.begin_current_git_source_batch_v1(source)?;
    let mut reader = match git {
        WorksetRead::Ordinary => authority.read_file_versions(universe, base)?,
        WorksetRead::Save(repository) => {
            repository.read_file_versions(authority, universe, base)?
        }
    };
    let wire_binding = keelume_store::current_state::CurrentWireBindingV1::new(
        store.generation_id().clone(),
        authority.binding().project_id.clone(),
        source.profile().clone(),
    )?;
    let candidate_paths: BTreeSet<_> = candidates
        .iter()
        .filter(|path| {
            path.as_str().starts_with(".keelume/")
                && keelume_engine::materials::classify_material_path(path)
                    == keelume_model::materials::MaterialPathClassV1::Outside
        })
        .cloned()
        .collect();
    let mut observed_path_count = 0;
    let mut paths: BTreeMap<RepoRelativePath, AttemptCanonicalPathFactsV1> = BTreeMap::new();
    let mut observed_versions: [BTreeMap<
        RepoRelativePath,
        keelume_model::current::RetiredGitVersionKeyV1,
    >; 4] = std::array::from_fn(|_| BTreeMap::new());
    let mut read_stage_bytes =
        |stage: usize,
         input: CurrentGitStageInput<'_>,
         pending: &mut BTreeMap<RepoRelativePath, AttemptCanonicalContentV2>|
         -> Result<Option<Vec<u8>>, AppError> {
            if let CurrentGitStageInput::RawVersion(path) = &input {
                if observed_versions[stage].contains_key(*path) {
                    return Ok(None);
                }
            }
            let count = match &input {
                CurrentGitStageInput::File(_) | CurrentGitStageInput::RawVersion(_) => 1,
                CurrentGitStageInput::Content(reference) => reference.chunk_count(),
            };
            let live_content = match &input {
                CurrentGitStageInput::Content(reference) if stage == 3 => {
                    Some(store.read_current_git_content_bytes_in_batch_v1(
                        source,
                        &mut segment_batch,
                        reference,
                    )?)
                }
                _ => None,
            };
            let mut logical = Vec::new();
            let mut whole = Sha256::new();
            for ordinal in 0..count {
                let (path, expected_length) = match &input {
                    CurrentGitStageInput::File(path) | CurrentGitStageInput::RawVersion(path) => {
                        ((*path).clone(), None)
                    }
                    CurrentGitStageInput::Content(reference) => (
                        keelume_store::Store::content_chunk_relative_path_v1(reference, ordinal)?,
                        Some(reference.chunk_length(ordinal)?),
                    ),
                };
                let [base_mode, head_mode, index_mode] = reader.path_modes(&path);
                observed_path_count += 1;
                let live_mode = authority.observe_canonical_regular_file_mode(universe, &path)?;
                let modes = [base_mode, head_mode, index_mode, live_mode];
                let facts = paths.entry(path.clone()).or_insert_with(|| {
                    let [base, head, index, live] = modes.map(|mode| {
                        mode.map(|mode| AttemptCanonicalVersionV1 {
                            immutable_delivery: None,
                            mode,
                            bytes: None,
                            content: None,
                        })
                    });
                    AttemptCanonicalPathFactsV1 {
                        base,
                        head,
                        index,
                        live,
                        renamed: false,
                    }
                });
                let prior_modes = [&facts.base, &facts.head, &facts.index, &facts.live]
                    .map(|version| version.as_ref().map(|version| version.mode));
                if prior_modes != modes {
                    return Err(current_git_stage_incomplete());
                }
                if let Some((_, chunks)) = &live_content {
                    if live_mode != Some(0o100644) {
                        return Ok(None);
                    }
                    let chunk = chunks
                        .get(usize::try_from(ordinal).map_err(|_| current_git_stage_incomplete())?)
                        .ok_or_else(current_git_stage_incomplete)?;
                    if chunk.path() != &path || Some(chunk.byte_length()) != expected_length {
                        return Err(current_git_stage_incomplete());
                    }
                    let content = AttemptCanonicalContentV2::Segmented(C::ImmutableArtifact {
                        raw_digest: chunk.raw_digest().clone(),
                    });
                    record_current_git_observed_version(
                        &mut observed_versions[stage],
                        keelume_model::current::RetiredGitVersionKeyV1 {
                            path: path.clone(),
                            mode: 0o100644,
                            byte_length: chunk.byte_length(),
                            raw_digest: chunk.raw_digest().clone(),
                        },
                    )?;
                    insert_current_git_stage_raw_member(pending, path, content)?;
                    continue;
                }
                let bytes = if stage == 3 {
                    if live_mode != Some(0o100644) {
                        return Ok(None);
                    }
                    let file = store.read_current_git_source_file_in_batch_v1(
                        source,
                        &mut segment_batch,
                        &path,
                    )?;
                    let bytes = file.bytes().to_vec();
                    bytes
                } else {
                    let version = match stage {
                        0 => reader.read_base_path(&path)?,
                        1 => reader.read_head_path(&path)?,
                        2 => reader.read_index_path(&path)?,
                        _ => unreachable!("four explicit Git stages"),
                    };
                    let Some(bytes) = version
                        .filter(|version| version.mode == 0o100644)
                        .and_then(|version| version.bytes)
                    else {
                        return Ok(None);
                    };
                    bytes.as_ref().to_vec()
                };
                if expected_length.is_some_and(|length| bytes.len() as u64 != length) {
                    return Ok(None);
                }
                let content = AttemptCanonicalContentV2::Segmented(C::ImmutableArtifact {
                    raw_digest: keelume_model::Sha256Digest::new(format!(
                        "sha256:{:x}",
                        Sha256::digest(&bytes),
                    ))?,
                });
                let AttemptCanonicalContentV2::Segmented(C::ImmutableArtifact { raw_digest }) =
                    &content
                else {
                    unreachable!("raw observations are immutable byte digests");
                };
                record_current_git_observed_version(
                    &mut observed_versions[stage],
                    keelume_model::current::RetiredGitVersionKeyV1 {
                        path: path.clone(),
                        mode: 0o100644,
                        byte_length: bytes.len() as u64,
                        raw_digest: raw_digest.clone(),
                    },
                )?;
                insert_current_git_stage_raw_member(pending, path, content)?;
                whole.update(&bytes);
                logical.extend_from_slice(&bytes);
            }
            if let Some((bytes, _)) = live_content {
                return Ok(Some(bytes));
            }
            if let CurrentGitStageInput::Content(reference) = input {
                if logical.len() as u64 != reference.byte_length()
                    || format!("sha256:{:x}", whole.finalize()) != reference.digest().as_str()
                {
                    return Ok(None);
                }
            }
            Ok(Some(logical))
        };

    let mut stages: [Option<CurrentGitStageAcquisition>; 4] = std::array::from_fn(|_| None);
    for (stage, result) in stages.iter_mut().enumerate() {
        *result = acquire_current_git_stage(
            &wire_binding,
            source.profile(),
            &store.project_artifact().reference,
            (stage == 3).then_some(&canonical_source),
            stage,
            &candidate_paths,
            &mut read_stage_bytes,
        )?;
    }
    // Pointer members supply coordinate candidates, not cross-stage membership.
    let mut ordinary_bases: std::collections::BTreeMap<
        RepoRelativePath,
        keelume_model::CanonicalSegmentedBaseV1,
    > = std::collections::BTreeMap::new();
    for acquisition in stages.iter().flatten() {
        for (path, content) in &acquisition.members {
            let keelume_engine::attempt::workspace::AttemptCanonicalContentV2::Segmented(
                keelume_model::CanonicalSegmentedContentV1::CurrentBase {
                    profile,
                    coordinate,
                },
            ) = content
            else {
                continue;
            };
            if !path.as_str().starts_with(".keelume/current-v3/base-") {
                continue;
            }
            if profile != source.profile() || coordinate.path != *path {
                return Err(current_git_stage_incomplete());
            }
            if ordinary_bases
                .insert(path.clone(), coordinate.clone())
                .is_some_and(|prior| prior != *coordinate)
            {
                return Err(current_git_stage_incomplete());
            }
        }
    }
    // Rollover leaves older ordinary bases on disk after both pointer slots
    // advance. Their already-observed workset paths may supply a coordinate,
    // but only the same-stage closure/anchor checks below can grant membership.
    for path in &candidate_paths {
        if !path.as_str().starts_with(".keelume/current-v3/base-")
            || ordinary_bases.contains_key(path)
        {
            continue;
        }
        for (stage, acquisition) in stages.iter().enumerate() {
            if acquisition.is_none() {
                continue;
            }
            let Some(bytes) = read_stage_bytes(
                stage,
                CurrentGitStageInput::File(path),
                &mut CurrentGitStageMembers::new(),
            )?
            else {
                continue;
            };
            let coordinate = keelume_store::Store::decode_current_ordinary_base_coordinate_v3(
                &wire_binding,
                path,
                &bytes,
            )?;
            ordinary_bases.insert(path.clone(), coordinate);
            break;
        }
    }
    for (stage, acquisition) in stages.iter_mut().enumerate() {
        let Some(acquisition) = acquisition else {
            continue;
        };
        for coordinate in ordinary_bases.values() {
            acquire_current_git_stage_historical_ordinary_base(
                &wire_binding,
                source.profile(),
                store.project_artifact(),
                stage,
                coordinate,
                &candidate_paths,
                acquisition,
                &mut read_stage_bytes,
            )?;
        }
    }
    // Raw keys support disappearance joins without granting membership.
    let mut raw_candidates = candidate_paths;
    for acquisition in stages.iter().flatten() {
        for retirement in &acquisition.retirements {
            for version in &retirement.retired_version_rows {
                raw_candidates.insert(version.key.path.clone());
            }
        }
    }
    for path in raw_candidates {
        for stage in 0..4 {
            read_stage_bytes(
                stage,
                CurrentGitStageInput::RawVersion(&path),
                &mut BTreeMap::new(),
            )?;
        }
    }
    let (renamed_paths, stats) = reader.finish()?;
    #[cfg(test)]
    CANONICAL_OBJECT_READS.with(|rows| {
        if let Some(rows) = rows.borrow_mut().as_mut() {
            rows.push((observed_path_count, stats.clone()));
        }
    });
    #[cfg(not(test))]
    let _ = (observed_path_count, stats);
    for (path, facts) in &mut paths {
        facts.renamed = renamed_paths.contains(path);
    }
    let mut retirements: [Vec<CurrentGitRetirementStage>; 4] = std::array::from_fn(|_| Vec::new());
    for (stage, acquisition) in stages.into_iter().enumerate() {
        let Some(acquisition) = acquisition else {
            continue;
        };
        // Git's similarity pairing does not invalidate Store's stage members.
        // Preserve both observations; Engine checks each path's transition.
        for (path, content) in acquisition.members {
            let facts = paths
                .get_mut(&path)
                .ok_or_else(current_git_stage_incomplete)?;
            let slot = match stage {
                0 => &mut facts.base,
                1 => &mut facts.head,
                2 => &mut facts.index,
                3 => &mut facts.live,
                _ => unreachable!("four explicit Git stages"),
            };
            let version = slot.as_mut().ok_or_else(current_git_stage_incomplete)?;
            if version.mode != 0o100644 {
                return Err(current_git_stage_incomplete());
            }
            version.content = Some(content);
        }
        retirements[stage] = acquisition.retirements;
    }
    authority.validate_universe(universe)?;
    store.finish_current_git_segment_batch_v1(source, &segment_batch)?;
    attach_current_git_immutable_delivery(&mut paths, &observed_versions)?;
    paths.retain(|_, facts| {
        [&facts.base, &facts.head, &facts.index, &facts.live]
            .into_iter()
            .flatten()
            .any(|version| version.content.is_some())
    });
    for observed in &mut observed_versions {
        observed.retain(|path, _| paths.contains_key(path));
    }
    #[cfg(test)]
    if let Some(timing) = canonical_cost_timing.as_mut() {
        timing.completed = true;
    }
    Ok(CurrentGitCanonicalAcquisition {
        project_id: authority.binding().project_id.clone(),
        facts: AttemptCanonicalFactsV1 {
            source: AttemptCanonicalSourceV2::Segmented(canonical_source),
            source_revalidated: true,
            base_commit: base.clone(),
            head_commit: head_commit(universe.accepted_head()),
            paths,
            retirements: None,
        },
        retirements,
        observed_versions: observed_versions.map(|stage| stage.into_values().collect()),
    })
}
