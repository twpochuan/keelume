//! Application acquisition shell for Attempt path observations.
//! Policy stays in path_policy. Preserve reads and denial precedence per path.

use keelume_engine::attempt::path_policy::{AttemptPathDenialV1, AttemptPathPolicyV1};
use keelume_git::{GitAuthorityError, GitAuthorityErrorCode, PathUniverse, WorkspaceAuthority};
use keelume_model::RepoRelativePath;
use keelume_model::path::{PathClass, PathIntent, PathTargetKind};

/// A private selection is effective only in its actual physical worktree.
/// Its names never enter the shared WorkPackage or the Start/Save evidence.
pub(super) struct LocalToolWorkset<'a> {
    roots: keelume_git::PhysicalRoots,
    choice_token: String,
    directories: Vec<RepoRelativePath>,
    retained: std::collections::BTreeSet<RepoRelativePath>,
    protected: Option<Vec<RepoRelativePath>>,
    store: &'a keelume_store::Store,
    source: &'a keelume_store::current_state::CurrentAcquisitionV2,
    owners: &'a crate::read_view::acquisition::CurrentOwnersV2,
}

impl<'a> LocalToolWorkset<'a> {
    pub(super) fn observe(
        store: &'a keelume_store::Store,
        source: &'a keelume_store::current_state::CurrentAcquisitionV2,
        owners: &'a crate::read_view::acquisition::CurrentOwnersV2,
        authority: &WorkspaceAuthority,
    ) -> Result<Self, crate::error::AppError> {
        let roots = keelume_git::PhysicalRoots::observe(
            authority.canonical_root(),
            authority.implementation_root(),
        )?;
        if roots.canonical_root_identity() != authority.canonical_root_identity()
            || roots.implementation_root_identity() != authority.implementation_root_identity()
            || roots.repository() != authority.repository()
        {
            return Err(crate::error::AppError::cli(
                "local_tool_workset_changed",
                "tool selection belongs to a different physical workspace",
            ));
        }
        let choice = crate::project_preferences::local_tool_selection(
            &roots,
            &authority.binding().project_id,
            store.generation_id(),
        )?;
        Ok(Self {
            roots,
            choice_token: choice.choice_token().to_owned(),
            directories: choice.classified_directories()?,
            retained: choice.retained_private_paths()?.into_iter().collect(),
            protected: None,
            store,
            source,
            owners,
        })
    }

    pub(super) fn project(
        &mut self,
        attempt: &keelume_model::AttemptId,
        inventory: &mut keelume_engine::attempt::workspace::AttemptInventoryFactsV1,
        tracked_changes: &[RepoRelativePath],
    ) -> Result<(), crate::error::AppError> {
        let names = inventory.local_tool_candidates(&self.directories, &self.retained);
        if names.is_empty() {
            return Ok(());
        }
        if self.protected.is_none() {
            self.protected = Some(crate::project_preferences::declared_tool_exclusions(
                self.store,
                self.source,
                self.owners,
            )?);
        }
        let protected = self
            .protected
            .as_deref()
            .expect("initialized for matched names");
        let (declared, names): (Vec<_>, Vec<_>) = names
            .into_iter()
            .partition(|path| protected.binary_search(path).is_ok());
        // A matching declaration stays in the ordinary inventory. Its physical
        // identity still has to be distinct from Git entries and other names.
        let declared_git = if declared.is_empty() {
            None
        } else {
            Some(
                self.roots
                    .observe_declared_untracked_implementation_paths(&declared, protected)?,
            )
        };
        if names.is_empty() {
            return Ok(());
        }
        let rule_directories = names.iter()
            .filter_map(keelume_engine::attempt::workspace::AttemptInventoryFactsV1::local_tool_rule_directory)
            .collect::<std::collections::BTreeSet<_>>();
        let file_count = names.len();
        let mut requested = names;
        requested.extend(rule_directories);
        let git = self
            .roots
            .observe_untracked_implementation_paths_disjoint(&requested, protected)?;
        for path in &requested[..file_count] {
            let absolute = self.roots.implementation_root().join(path.as_str());
            if self.directories.contains(path)
                || absolute.starts_with(self.roots.canonical_git_dir())
                || absolute.starts_with(self.roots.implementation_git_dir())
                || absolute.starts_with(&self.roots.repository().common_dir)
                || self.roots.implementation_root() != self.roots.canonical_root()
                    && absolute.starts_with(self.roots.canonical_root())
                || !std::fs::symlink_metadata(&absolute).is_ok_and(|meta| meta.is_file())
            {
                return Err(crate::error::AppError::cli(
                    "local_tool_workset_changed",
                    "a local tool inventory member is not an ordinary file below its directory",
                ));
            }
        }
        inventory.account_local_tool_files(
            attempt,
            self.roots.implementation_root_identity(),
            &git.facts()[..file_count],
            tracked_changes,
            &git.facts()[file_count..],
        )?;
        git.revalidate(&self.roots)?;
        if let Some(declared_git) = declared_git {
            declared_git.revalidate(&self.roots)?;
        }
        Ok(())
    }

    pub(super) fn revalidate(
        &self,
        authority: &WorkspaceAuthority,
    ) -> Result<(), crate::error::AppError> {
        let current = crate::project_preferences::local_tool_selection(
            &self.roots,
            &authority.binding().project_id,
            self.store.generation_id(),
        )?;
        let retained_now = current
            .retained_private_paths()?
            .into_iter()
            .collect::<std::collections::BTreeSet<_>>();
        if self.choice_token != current.choice_token() || self.retained != retained_now {
            return Err(crate::error::AppError::cli(
                "local_tool_workset_changed",
                "the local tool selection or retained file identity changed during workset observation",
            ));
        }
        self.roots.revalidate()?;
        Ok(())
    }
}

/// Acquire physical facts only, without applying the direct-write allowed/ignore
/// policy. Engine decides whether these facts qualify an auxiliary workset item.
/// Acquire a physical superset once; each policy still classifies it separately.
pub(super) fn observe_workset_policy_scan(
    store: &keelume_store::Store,
    authority: &WorkspaceAuthority,
    universe: &PathUniverse,
    policies: &[&keelume_model::WorksetPolicyV1],
) -> Result<keelume_engine::attempt::workspace::AttemptPolicyScanV1, crate::error::AppError> {
    let owned_cache = store.owned_cache_observations(
        std::path::Path::new(authority.binding().canonical_root.as_str()),
        authority.implementation_root(),
        universe.untracked().union(universe.ignored()),
    )?;
    let mut paths = std::collections::BTreeMap::new();
    let mut reserved_name_cases = std::collections::BTreeMap::new();
    let mut reserved_name_guards = Vec::new();
    for path in universe.untracked().union(universe.ignored()) {
        if !owned_cache.contains_key(path)
            && !policies.iter().any(|policy| {
                keelume_engine::attempt::workspace::workset_policy_matches(policy, path)
            })
        {
            continue;
        }
        if keelume_engine::materials::classify_material_path(path)
            != keelume_model::materials::MaterialPathClassV1::Outside
        {
            let observed =
                keelume_git::observe_reserved_name_case(authority.implementation_root(), path)?;
            let case = observed.fact();
            reserved_name_cases.insert(path.clone(), case);
            reserved_name_guards.push(observed);
            if keelume_engine::materials::require_non_git_control_path(path, case).is_err() {
                continue;
            }
        }
        authority.check_gitlink_boundary(universe, path)?;
        let target = authority.observe_path_target(path)?;
        let boundary = authority.inspect_path_boundary(path)?;
        paths.insert(path.clone(), (target, boundary));
    }
    for observed in reserved_name_guards {
        observed.revalidate()?;
    }
    authority.validate_universe(universe)?;
    Ok(keelume_engine::attempt::workspace::AttemptPolicyScanV1 {
        implementation_root: authority.binding().implementation_root.clone(),
        canonical_root: authority.binding().canonical_root.clone(),
        source_revalidated: true,
        paths,
        reserved_name_cases,
        owned_cache,
    })
}

#[cfg(test)]
pub(super) fn authorize_path(
    authority: &WorkspaceAuthority,
    universe: &PathUniverse,
    path: RepoRelativePath,
    intent: PathIntent,
    policy: &AttemptPathPolicyV1,
) -> Result<PathClass, GitAuthorityError> {
    observe_path(authority, universe, path, intent, policy).map(|(class, _)| class)
}

#[cfg(test)]
pub(super) fn observe_path(
    authority: &WorkspaceAuthority,
    universe: &PathUniverse,
    path: RepoRelativePath,
    intent: PathIntent,
    policy: &AttemptPathPolicyV1,
) -> Result<
    (
        PathClass,
        keelume_engine::attempt::workspace::AttemptPathObservationV1,
    ),
    GitAuthorityError,
> {
    observe_path_for(authority, universe, path, intent, policy, false)
}

pub(super) fn observe_delivery_path(
    authority: &WorkspaceAuthority,
    universe: &PathUniverse,
    path: RepoRelativePath,
    intent: PathIntent,
    policy: &AttemptPathPolicyV1,
) -> Result<
    (
        PathClass,
        keelume_engine::attempt::workspace::AttemptPathObservationV1,
    ),
    GitAuthorityError,
> {
    observe_path_for(authority, universe, path, intent, policy, true)
}

fn observe_path_for(
    authority: &WorkspaceAuthority,
    universe: &PathUniverse,
    path: RepoRelativePath,
    intent: PathIntent,
    policy: &AttemptPathPolicyV1,
    delivery: bool,
) -> Result<
    (
        PathClass,
        keelume_engine::attempt::workspace::AttemptPathObservationV1,
    ),
    GitAuthorityError,
> {
    authority.validate_universe(universe)?;
    let requested = if delivery {
        policy.check_delivery_requested(&path)
    } else {
        policy.check_requested(&path)
    };
    requested.map_err(|error| policy_error(error, authority, &path, intent, false))?;
    let reserved_names = if delivery
        && keelume_engine::materials::classify_material_path(&path)
            != keelume_model::materials::MaterialPathClassV1::Outside
    {
        let observed =
            keelume_git::observe_reserved_name_case(authority.implementation_root(), &path)?;
        if keelume_engine::materials::require_non_git_control_path(&path, observed.fact()).is_err()
        {
            return Err(policy_error(
                AttemptPathDenialV1::ProtectedPath,
                authority,
                &path,
                intent,
                false,
            ));
        }
        Some(observed)
    } else {
        None
    };
    authority.check_gitlink_boundary(universe, &path)?;
    let initial = authority.observe_path_target(&path)?;
    let initial_exists = initial != PathTargetKind::Absent;
    let snapshot_class = universe.path_class(&path);
    let currently_ignored =
        if AttemptPathPolicyV1::needs_ignore_observation(snapshot_class, initial_exists) {
            Some(authority.observe_path_ignored(&path)?)
        } else {
            None
        };
    policy
        .classify(snapshot_class, initial_exists, currently_ignored)
        .map_err(|error| policy_error(error, authority, &path, intent, false))?;
    let boundary = authority.inspect_path_boundary(&path)?;
    let decision = if delivery {
        policy.decide_delivery(
            &path,
            intent,
            snapshot_class,
            initial_exists,
            currently_ignored,
            boundary,
        )
    } else {
        policy.decide(
            &path,
            intent,
            snapshot_class,
            initial_exists,
            currently_ignored,
            boundary,
        )
    };
    let class = decision.map_err(|error| {
        policy_error(
            error,
            authority,
            &path,
            intent,
            snapshot_class.is_none() && initial_exists,
        )
    })?;
    if let Some(observed) = reserved_names {
        observed.revalidate()?;
    }
    Ok((
        class,
        keelume_engine::attempt::workspace::AttemptPathObservationV1 {
            path,
            initial,
            currently_ignored,
            boundary,
        },
    ))
}

fn policy_error(
    denial: AttemptPathDenialV1,
    authority: &WorkspaceAuthority,
    path: &RepoRelativePath,
    intent: PathIntent,
    absent_from_inventory: bool,
) -> GitAuthorityError {
    use AttemptPathDenialV1 as D;
    let (code, detail) = match denial {
        D::InvalidPath => (
            GitAuthorityErrorCode::InvalidGitOutput,
            "requested path contains a C0 or DEL control byte",
        ),
        D::ProtectedPath => (
            GitAuthorityErrorCode::ProtectedPath,
            "path is inside a protected boundary",
        ),
        D::OutsideAllowedScope => (
            GitAuthorityErrorCode::OutsideAllowedScope,
            "path does not match any allowed rule",
        ),
        D::IgnoreDrift => (
            GitAuthorityErrorCode::PathUniverseStale,
            "fresh ignore classification differs from the accepted inventory",
        ),
        D::IgnoredPath => (
            GitAuthorityErrorCode::IgnoredPath,
            "currently ignored path is denied by policy",
        ),
        D::UnknownPath if absent_from_inventory => (
            GitAuthorityErrorCode::UnknownPath,
            "existing path is absent from all accepted Git inventory sets",
        ),
        D::UnknownPath => (
            GitAuthorityErrorCode::UnknownPath,
            match intent {
                PathIntent::ModifyExisting => "ModifyExisting requires a known regular file",
                PathIntent::CreateOrReplace => {
                    "CreateOrReplace requires a known file, absent tracked path, or prospective path"
                }
            },
        ),
    };
    GitAuthorityError {
        code,
        path: (denial != D::InvalidPath)
            .then(|| authority.implementation_root().join(path.as_str())),
        detail: detail.to_owned(),
    }
}
