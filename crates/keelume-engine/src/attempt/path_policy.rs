//! Pure repository-path policy. Git supplies observations at the original read
//! points; none of these decisions is a filesystem capability across time.

use keelume_model::RepoRelativePath;
use keelume_model::path::{IgnoredPolicy, PathClass, PathIntent, PathRule, PathTargetKind};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AttemptPathPolicyV1 {
    pub allowed: Vec<PathRule>,
    pub protected: Vec<PathRule>,
    pub ignored: IgnoredPolicy,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_path_observations_preserve_precedence_and_read_stages() {
        let path = RepoRelativePath::new("src/file.rs").unwrap();
        let policy = AttemptPathPolicyV1 {
            allowed: vec![PathRule::Tree(RepoRelativePath::new("src").unwrap())],
            protected: vec![],
            ignored: IgnoredPolicy::Deny,
        };
        assert!(!AttemptPathPolicyV1::needs_ignore_observation(
            Some(PathClass::Tracked),
            true
        ));
        assert!(AttemptPathPolicyV1::needs_ignore_observation(
            Some(PathClass::Untracked),
            true
        ));
        assert!(AttemptPathPolicyV1::needs_ignore_observation(None, false));
        assert!(!AttemptPathPolicyV1::needs_ignore_observation(None, true));
        for (class, initial, ignored, target, expected) in [
            (
                Some(PathClass::Tracked),
                true,
                None,
                PathTargetKind::RegularFile,
                Ok(PathClass::Tracked),
            ),
            (
                Some(PathClass::Tracked),
                false,
                None,
                PathTargetKind::Absent,
                Ok(PathClass::Tracked),
            ),
            (
                Some(PathClass::Untracked),
                true,
                Some(false),
                PathTargetKind::RegularFile,
                Ok(PathClass::Untracked),
            ),
            (
                Some(PathClass::Untracked),
                true,
                None,
                PathTargetKind::RegularFile,
                Err(AttemptPathDenialV1::IgnoreDrift),
            ),
            (
                Some(PathClass::Untracked),
                true,
                Some(true),
                PathTargetKind::RegularFile,
                Err(AttemptPathDenialV1::IgnoreDrift),
            ),
            (
                Some(PathClass::Ignored),
                true,
                Some(true),
                PathTargetKind::RegularFile,
                Err(AttemptPathDenialV1::IgnoredPath),
            ),
            (
                None,
                false,
                Some(false),
                PathTargetKind::Absent,
                Ok(PathClass::Prospective),
            ),
            // Different first/last observations are not collapsed into one exists flag.
            (
                None,
                false,
                Some(false),
                PathTargetKind::RegularFile,
                Err(AttemptPathDenialV1::UnknownPath),
            ),
            (
                None,
                true,
                None,
                PathTargetKind::Absent,
                Err(AttemptPathDenialV1::UnknownPath),
            ),
        ] {
            assert_eq!(
                policy.decide(
                    &path,
                    PathIntent::CreateOrReplace,
                    class,
                    initial,
                    ignored,
                    target
                ),
                expected
            );
        }
        assert_eq!(
            policy.decide(
                &path,
                PathIntent::ModifyExisting,
                Some(PathClass::Tracked),
                false,
                None,
                PathTargetKind::Absent
            ),
            Err(AttemptPathDenialV1::UnknownPath)
        );
        assert_eq!(
            policy.decide(
                &RepoRelativePath::new(".keelume/events.jsonl").unwrap(),
                PathIntent::CreateOrReplace,
                None,
                false,
                None,
                PathTargetKind::Absent
            ),
            Err(AttemptPathDenialV1::ProtectedPath)
        );
        assert_eq!(
            policy.decide(
                &RepoRelativePath::new("outside.txt").unwrap(),
                PathIntent::CreateOrReplace,
                None,
                false,
                None,
                PathTargetKind::Absent
            ),
            Err(AttemptPathDenialV1::OutsideAllowedScope)
        );
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AttemptPathDenialV1 {
    InvalidPath,
    ProtectedPath,
    OutsideAllowedScope,
    IgnoreDrift,
    IgnoredPath,
    UnknownPath,
}

impl AttemptPathPolicyV1 {
    /// This rejection-only precheck runs before target metadata/check-ignore.
    pub fn check_requested(&self, path: &RepoRelativePath) -> Result<(), AttemptPathDenialV1> {
        self.check_nonprotected(path)?;
        if !self.allowed.iter().any(|rule| rule.matches(path)) {
            return Err(AttemptPathDenialV1::OutsideAllowedScope);
        }
        Ok(())
    }

    /// Scope-bound Git delivery of regular material sources. Content writes
    /// continue through their native/typed and lease owners.
    pub fn check_delivery_requested(
        &self,
        path: &RepoRelativePath,
    ) -> Result<(), AttemptPathDenialV1> {
        use keelume_model::materials::{MaterialKindV1 as Kind, MaterialPathClassV1 as Class};
        if !matches!(
            crate::materials::classify_material_path(path),
            Class::Item(
                Kind::Draft | Kind::Work | Kind::Report | Kind::Preferences | Kind::Evidence
            )
        ) {
            return self.check_requested(path);
        }
        self.check_unconditional(path)?;
        if crate::materials::is_git_control_path(path)
            || self.protected.iter().any(|rule| rule.matches(path))
        {
            return Err(AttemptPathDenialV1::ProtectedPath);
        }
        if !self.allowed.iter().any(|rule| rule.matches(path)) {
            return Err(AttemptPathDenialV1::OutsideAllowedScope);
        }
        Ok(())
    }

    /// Shared rejection policy; excluding a workset item is not write permission.
    pub fn check_nonprotected(&self, path: &RepoRelativePath) -> Result<(), AttemptPathDenialV1> {
        self.check_unconditional(path)?;
        if PathRule::Tree(RepoRelativePath::new(".keelume").expect("fixed relative path"))
            .matches(path)
            || self.protected.iter().any(|rule| rule.matches(path))
        {
            return Err(AttemptPathDenialV1::ProtectedPath);
        }
        Ok(())
    }

    /// Even exact Store-owned derived-cache facts cannot exempt malformed
    /// paths or Git metadata. Keep this policy shared with direct writes.
    pub(super) fn check_unconditional(
        &self,
        path: &RepoRelativePath,
    ) -> Result<(), AttemptPathDenialV1> {
        if path
            .as_str()
            .as_bytes()
            .iter()
            .any(|byte| *byte < b' ' || *byte == 0x7f)
        {
            return Err(AttemptPathDenialV1::InvalidPath);
        }
        if PathRule::Tree(RepoRelativePath::new(".git").expect("fixed relative path")).matches(path)
        {
            return Err(AttemptPathDenialV1::ProtectedPath);
        }
        Ok(())
    }

    /// Match the original conditional physical check-ignore call. A supplied
    /// classification is an observation from accepted Git inventory, not proof.
    pub fn needs_ignore_observation(
        snapshot_class: Option<PathClass>,
        initial_exists: bool,
    ) -> bool {
        matches!(
            snapshot_class,
            Some(PathClass::Untracked | PathClass::Ignored)
        ) || (snapshot_class.is_none() && !initial_exists)
    }

    /// Rejection-only intermediate decision, before walking filesystem boundaries.
    pub fn classify(
        &self,
        snapshot_class: Option<PathClass>,
        initial_exists: bool,
        currently_ignored: Option<bool>,
    ) -> Result<Option<PathClass>, AttemptPathDenialV1> {
        let (class, ignored) = match snapshot_class {
            Some(PathClass::Tracked) => (Some(PathClass::Tracked), false),
            Some(PathClass::Untracked) if currently_ignored == Some(false) => {
                (Some(PathClass::Untracked), false)
            }
            Some(PathClass::Ignored) if currently_ignored == Some(true) => {
                (Some(PathClass::Ignored), true)
            }
            Some(_) => return Err(AttemptPathDenialV1::IgnoreDrift),
            None if !initial_exists => (
                Some(PathClass::Prospective),
                currently_ignored.ok_or(AttemptPathDenialV1::IgnoreDrift)?,
            ),
            None => (None, false),
        };
        if ignored && self.ignored == IgnoredPolicy::Deny {
            return Err(AttemptPathDenialV1::IgnoredPath);
        }
        Ok(class)
    }

    /// Complete decision rechecks scope and classification. Target existence and
    /// file kind come from the later boundary walk, not the earlier target read.
    pub fn decide(
        &self,
        path: &RepoRelativePath,
        intent: PathIntent,
        snapshot_class: Option<PathClass>,
        initial_exists: bool,
        currently_ignored: Option<bool>,
        boundary_target: PathTargetKind,
    ) -> Result<PathClass, AttemptPathDenialV1> {
        self.check_requested(path)?;
        self.decide_observed_target(
            intent,
            snapshot_class,
            initial_exists,
            currently_ignored,
            boundary_target,
        )
    }

    pub fn decide_delivery(
        &self,
        path: &RepoRelativePath,
        intent: PathIntent,
        snapshot_class: Option<PathClass>,
        initial_exists: bool,
        currently_ignored: Option<bool>,
        boundary_target: PathTargetKind,
    ) -> Result<PathClass, AttemptPathDenialV1> {
        self.check_delivery_requested(path)?;
        self.decide_observed_target(
            intent,
            snapshot_class,
            initial_exists,
            currently_ignored,
            boundary_target,
        )
    }

    fn decide_observed_target(
        &self,
        intent: PathIntent,
        snapshot_class: Option<PathClass>,
        initial_exists: bool,
        currently_ignored: Option<bool>,
        boundary_target: PathTargetKind,
    ) -> Result<PathClass, AttemptPathDenialV1> {
        let class = self
            .classify(snapshot_class, initial_exists, currently_ignored)?
            .ok_or(AttemptPathDenialV1::UnknownPath)?;
        let known_file = boundary_target == PathTargetKind::RegularFile
            && matches!(
                class,
                PathClass::Tracked | PathClass::Untracked | PathClass::Ignored
            );
        let allowed = match intent {
            PathIntent::ModifyExisting => known_file,
            PathIntent::CreateOrReplace => {
                known_file
                    || (boundary_target == PathTargetKind::Absent
                        && matches!(class, PathClass::Tracked | PathClass::Prospective))
            }
        };
        if allowed {
            Ok(class)
        } else {
            Err(AttemptPathDenialV1::UnknownPath)
        }
    }
}
