//! Resolve and validate the base and head sides of a governance root.

use super::{
    adapters::{
        store::{decode, files},
        vcs::git,
    },
    args,
};
use keelume_core::root::Root;
use std::path::Path;

pub(super) fn load(
    top: &Path,
    named: Option<&Path>,
    base: &str,
    commit: Option<&str>,
    args: &args::Check,
) -> Result<Option<(Option<Root>, Root)>, String> {
    let (base_files, head_files) = sides(top, named, base, commit)?;
    if head_files.is_none() && base_files.is_some() {
        return Err("the head side has no governance root".to_owned());
    } else if head_files.is_none() && !args.allow_unconfigured {
        return Err("there is no governance root; run 'keelume init'".to_owned());
    }
    let Some(head_files) = head_files else {
        return Ok(None);
    };
    let base = decode::root(&base_files.unwrap_or_default())?;
    let head = decode::root(&head_files)?.ok_or("the governance root has no keelume.toml")?;
    for side in base.iter().chain([&head]) {
        side.validate(env!("CARGO_PKG_VERSION"))?;
    }
    // Outputs follow the head's own symbolic links: for `WORKTREE` those on disk, for a
    // head commit those of its tree, never the disk's, read only when it has an output.
    let linked = head.outputs().next().and(commit);
    let links = linked.map(|c| git::links(top, c)).transpose()?;
    files::followed(top, links.as_ref(), &head.project.path, head.outputs())?;
    Ok(Some((base, head)))
}

/// The policy digest of the root on disk, `None` once it no longer decodes.
pub(super) fn policy(top: &Path, named: Option<&Path>) -> Option<String> {
    let files = on_disk(top, named, false).ok().flatten()?;
    let root = decode::root(&files).ok().flatten()?;
    Some(decode::digest(&root.digests()))
}

/// The record files of the root's base and head sides, `None` for a side without a root: a
/// checkout is unconfigured when neither side has one (CHECK-02).
fn sides(
    top: &Path,
    named: Option<&Path>,
    base: &str,
    head: Option<&str>,
) -> Result<(Option<git::Files>, Option<git::Files>), String> {
    // An external root's base side is its own repository's `HEAD`, absent before its first
    // commit, and its head side is on disk. The in-repo root is read at both commits, or on
    // disk for `WORKTREE` under its exact name, as Git reads it.
    let (dir, prefix, base, head) = match named {
        Some(root) => (root, "", git::commit(root, "HEAD").ok(), None),
        None => (top, ".keelume/", Some(base.to_owned()), head),
    };
    let at = |commit: &str| git::files(dir, commit, prefix, |_, path| decode::is_record(path));
    let base = base.map(|commit| at(&commit)).transpose()?.flatten();
    let head = match head {
        Some(commit) => at(commit)?,
        None => on_disk(top, named, true)?,
    };
    Ok((base, head))
}

/// The record files of the root on disk: the named one, else `.keelume/` at the top under its
/// exact name. `None` without a root.
fn on_disk(top: &Path, named: Option<&Path>, receipts: bool) -> Result<Option<git::Files>, String> {
    let root = named.map_or_else(|| files::in_repo(top), |root| files::probe(root, false));
    root.map(|root| files::records(&root, receipts)).transpose()
}
