//! Read the workspace and validate the base and head sides of a governance root.

use super::{
    adapters::{
        store::{decode, files},
        vcs::git,
    },
    args,
};
use keelume_core::root::{Root, folded};
use keelume_model::records::Package;
use std::{
    collections::BTreeSet,
    env,
    path::{Path, PathBuf},
};

/// The `keelume.toml` that `init` writes (INIT-01).
const INIT: &str = concat!(
    "schema_version = 1\nid = \"project\"\nmin_keelume_version = \"",
    env!("CARGO_PKG_VERSION"),
    "\"\n\n[review_seats]\ndefault = [\"review\"]\n",
);

/// The root a command names (GEN-04): `--governance-dir`, else `KEELUME_DIR`.
pub(super) fn named(governance_dir: Option<PathBuf>) -> Option<PathBuf> {
    governance_dir.or_else(|| env::var_os("KEELUME_DIR").map(PathBuf::from))
}

/// A named root must live outside the product tree and inside another Git checkout.
pub(super) fn locate(top: &Path, named: Option<&Path>, init: bool) -> Result<PathBuf, String> {
    let Some(root) = named else {
        let root = top.join(".keelume");
        if init && files::probe(&root, false) != files::in_repo(top) {
            return Err("the governance root cannot be created".to_owned());
        }
        return Ok(root);
    };
    // Git -C alone cannot switch repositories under an inherited repository override.
    for name in [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_COMMON_DIR",
        "GIT_OBJECT_DIRECTORY",
    ] {
        if env::var_os(name).is_some() {
            return Err(format!("unset {name} before using external governance"));
        }
    }
    let dir = files::probe(root, init).ok_or("the named governance root does not exist")?;
    if files::within(root, top).is_some() {
        return Err("the named governance root is inside the product work tree".to_owned());
    }
    git::worktree(&dir).map_err(|_| "the named governance root is not in a Git work tree")?;
    Ok(root.to_owned())
}

pub(super) fn init(in_repo: bool, governance_dir: Option<PathBuf>) -> Result<(String, u8), String> {
    let top = git::worktree(Path::new("."))?.top;
    let named = named(governance_dir).filter(|_| !in_repo);
    let root = locate(&top, named.as_deref(), true)?;
    match files::init(&root, INIT)? {
        true => Ok(("Created keelume.toml".to_owned(), 0)),
        false => Ok(("Kept the existing keelume.toml".to_owned(), 0)),
    }
}

/// Local ignores, hidden index entries and dirty submodules accompany the product tree
/// at every execution boundary. A commit-only judgment needs none of them.
type Workspace = (Vec<String>, Vec<String>, Vec<String>);

pub(super) fn workspace(top: &Path, has_head: bool) -> Result<Workspace, String> {
    let local = format!(":(literal,icase){}", decode::LOCAL);
    if !git::tracked(top, has_head, &local)?.is_empty() {
        return Err("the local settings file must be untracked".to_owned());
    }
    Ok((
        files::ignore(top)?,
        git::hidden(top)?,
        git::dirty_submodules(top)?,
    ))
}

pub(super) struct Loaded {
    pub base: Option<Root>,
    pub head: Root,
    pub external_base_sha: Option<String>,
}

pub(super) fn load(
    top: &Path,
    named: Option<&Path>,
    base: &str,
    commit: Option<&str>,
    args: &args::Check,
) -> Result<Option<Loaded>, String> {
    // An external root's base side is its own repository's `HEAD`, absent before its first
    // commit, and its head side is on disk. The in-repo root is read at both commits, or on
    // disk for `WORKTREE` under its exact name, as Git reads it.
    let (dir, prefix, base, head) = match named {
        Some(root) => (root, "", git::external_head(root)?, None),
        None => (top, ".keelume/", Some(base.to_owned()), commit),
    };
    let at = |commit: &str| git::files(dir, commit, prefix, decode::is_record);
    let base_files = base.as_deref().map(at).transpose()?.flatten();
    let external_base_sha = if named.is_some() { base } else { None };
    let head_files = match head {
        Some(commit) => at(commit)?,
        None => on_disk(top, named, true)?,
    };
    let Some(head_files) = head_files else {
        let observe = args.allow_unconfigured && !args.all_plans && args.explain_receipt.is_none();
        return match (base_files.is_some(), observe) {
            (true, _) => Err("the head side has no governance root".to_owned()),
            (false, false) => Err("there is no governance root; run 'keelume init'".to_owned()),
            (false, true) => Ok(None),
        };
    };
    let base = decode::root(&base_files.unwrap_or_default())?;
    let head = decode::root(&head_files)?.ok_or("the governance root has no keelume.toml")?;
    check_paths(
        top,
        commit,
        commit.is_none() || args.run,
        head.outputs(),
        head.packages.iter().map(|wp| &wp.record),
    )?;
    Ok(Some(Loaded {
        base,
        head,
        external_base_sha,
    }))
}

/// Use every supplied path, including duplicate inputs, and every declared output (RUN-04).
pub(super) fn reports(
    top: &Path,
    args: &args::Check,
    head: Option<&Root>,
    preflight: Option<[PathBuf; 2]>,
) -> Result<Option<files::Reports>, String> {
    let Some(dir) = &args.report_dir else {
        return Ok(None);
    };
    let explicit = args
        .evidence
        .iter()
        .map(|(_, p)| p)
        .chain(&args.evidence_map);
    let outputs = head
        .into_iter()
        .flat_map(Root::outputs)
        .map(|p| top.join(p));
    files::Reports::protect(dir, explicit.cloned(), outputs, preflight).map(Some)
}

/// A commit supplies its own links. A run also uses the paths on disk.
pub(super) fn check_paths<'a>(
    top: &Path,
    commit: Option<&str>,
    on_disk: bool,
    outputs: impl Iterator<Item = &'a String>,
    packages: impl Iterator<Item = &'a Package>,
) -> Result<(), String> {
    let mut outputs = outputs.peekable();
    let mut packages = packages.peekable();
    if outputs.peek().is_none() && packages.peek().is_none() {
        return Ok(());
    }
    let mut links = BTreeSet::new();
    if let Some(c) = commit {
        for link in git::links(top, c)? {
            links.insert(PathBuf::from(folded(&link)));
        }
    }
    let linked = |path: &String| {
        let in_commit = Path::new(&folded(path))
            .ancestors()
            .any(|p| links.contains(p));
        in_commit || (on_disk && files::linked(top, &top.join(path)))
    };
    if outputs.any(linked) {
        return Err(files::OUTPUT_LINK.to_owned());
    }
    for wp in packages {
        if wp.allowed_paths.iter().any(linked) {
            return Err(format!(
                "work/{}.toml: allowed_paths contains a symbolic link",
                wp.id
            ));
        }
    }
    Ok(())
}

/// Recheck all governance records that can change a judgment, excluding receipts.
pub(super) fn stable(top: &Path, named: Option<&Path>, head: &Root) -> bool {
    on_disk(top, named, false)
        .ok()
        .flatten()
        .and_then(|files| decode::root(&files).ok().flatten())
        .is_some_and(|root| root.governance() == head.governance())
}

/// The record files of the root on disk: the named one, else `.keelume/` at the top under its
/// exact name. `None` without a root.
fn on_disk(top: &Path, named: Option<&Path>, receipts: bool) -> Result<Option<git::Files>, String> {
    let root = named.map_or_else(|| files::in_repo(top), |root| files::probe(root, false));
    root.map(|root| files::records(&root, receipts)).transpose()
}
