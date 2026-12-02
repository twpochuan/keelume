//! Shared repository-path values and component-aware rule operations.
//!
//! A rule is caller input, not filesystem authorization. Inventory acquisition,
//! symlink checks remain in Git; Engine applies policy to explicit observations.

use serde::Serialize;

use crate::RepoRelativePath;

/// Current relationship of one path to the accepted Git inventory.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PathClass {
    Tracked,
    Untracked,
    Ignored,
    Prospective,
}

/// One no-follow filesystem observation. Initial target and later boundary walk
/// observations remain separate, since the target may change between reads.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PathTargetKind {
    Absent,
    RegularFile,
    Other,
}

/// Filesystem intent used to distinguish existing mutation from creation.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PathIntent {
    ModifyExisting,
    CreateOrReplace,
}

/// Whether a currently ignored path may proceed after all other checks.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IgnoredPolicy {
    Deny,
    Allow,
}

/// Component-aware exact or subtree policy rule.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", content = "path", rename_all = "snake_case")]
pub enum PathRule {
    Exact(RepoRelativePath),
    Tree(RepoRelativePath),
}

impl PathRule {
    pub fn matches(&self, path: &RepoRelativePath) -> bool {
        match self {
            Self::Exact(exact) => exact == path,
            Self::Tree(root) => component_contains(root.as_str(), path.as_str()),
        }
    }

    pub fn overlaps(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Exact(left), Self::Exact(right)) => left == right,
            (Self::Exact(exact), Self::Tree(tree)) | (Self::Tree(tree), Self::Exact(exact)) => {
                component_contains(tree.as_str(), exact.as_str())
            }
            (Self::Tree(left), Self::Tree(right)) => {
                component_contains(left.as_str(), right.as_str())
                    || component_contains(right.as_str(), left.as_str())
            }
        }
    }
}

fn component_contains(root: &str, path: &str) -> bool {
    path == root
        || path
            .strip_prefix(root)
            .is_some_and(|suffix| suffix.starts_with('/'))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn path(value: &str) -> RepoRelativePath {
        RepoRelativePath::new(value).unwrap()
    }

    #[test]
    fn path_rule_component_matrix_is_exact() {
        let src = PathRule::Tree(path("src"));
        assert!(src.matches(&path("src")));
        assert!(src.matches(&path("src/lib.rs")));
        assert!(!src.matches(&path("src-old/lib.rs")));

        let exact = PathRule::Exact(path("src/lib.rs"));
        assert!(exact.matches(&path("src/lib.rs")));
        assert!(!exact.matches(&path("src/lib.rs/child")));
        assert!(src.overlaps(&exact));
        assert!(exact.overlaps(&src));
        assert!(!src.overlaps(&PathRule::Tree(path("src-old"))));
        assert!(PathRule::Tree(path("src/deep")).overlaps(&src));
        assert!(!PathRule::Exact(path("a")).overlaps(&PathRule::Exact(path("b"))));
    }
}
