//! Git, run as a child process with an argument vector and never through a shell. Only parsed
//! values leave this module: never Git's own messages.

use keelume_core::ports::Vcs;
use std::{
    ffi::OsStr,
    fs, io,
    path::{Path, PathBuf},
    process::{self, Command},
};

/// Files by relative path, with their bytes.
pub(crate) type Files = Vec<(String, Vec<u8>)>;

/// The setting under which `git add` takes every file of a sparse checkout's work tree.
const UNSPARSE: &str = "core.sparseCheckout=false";

/// Environment variables for a Git command, by name.
type Env<'a> = [(&'a str, &'a OsStr)];

/// Runs Git in `dir` with the environment variables `env` and returns its standard output.
fn git<A: AsRef<OsStr>>(dir: &Path, args: &[A], env: &Env) -> Result<Vec<u8>, String> {
    let mut command = Command::new("git");
    command.arg("-C").arg(dir).args(args);
    command.envs(env.iter().copied());
    match command.output() {
        Ok(output) if output.status.success() => Ok(output.stdout),
        _ => Err("a Git command failed".to_owned()),
    }
}

/// The one line Git printed, without its line ending.
fn line(stdout: Vec<u8>) -> Result<String, String> {
    let text = String::from_utf8(stdout).map_err(|_| "Git printed a path that is not UTF-8")?;
    Ok(text.trim_end_matches(['\r', '\n']).to_owned())
}

/// The top of the Git work tree that holds `dir` (GEN-04).
pub(crate) fn top(dir: &Path) -> Result<PathBuf, String> {
    let stdout = git(dir, &["rev-parse", "--show-toplevel"], &[]);
    let stdout = stdout.map_err(|_| "this is not inside a Git work tree".to_owned())?;
    line(stdout).map(PathBuf::from)
}

/// The commit that `reference` names in the repository of `dir` (CHECK-01).
pub(crate) fn commit(dir: &Path, reference: &str) -> Result<String, String> {
    let peeled = format!("{reference}^{{commit}}");
    let args = ["rev-parse", "--verify", "--end-of-options", &peeled];
    let stdout = git(dir, &args, &[]).map_err(|_| "a ref does not name a commit".to_owned())?;
    line(stdout)
}

/// The files of a root in `commit` for which `keep` holds, by path relative to the root: those
/// under `prefix` in `dir`, which is `.keelume/` from the top or empty for `dir` itself. `None`
/// when `commit` holds no file there.
pub(crate) fn files(
    dir: &Path,
    commit: &str,
    prefix: &str,
    keep: fn(&str) -> bool,
) -> Result<Option<Files>, String> {
    let pathspec = format!("./{prefix}");
    let listing = git(dir, &["ls-tree", "-r", "-z", commit, "--", &pathspec], &[])?;
    let mut files = Vec::new();
    for entry in String::from_utf8_lossy(&listing).split('\0') {
        // `<mode> <type> <object>\t<path>`, the path relative to `dir`.
        let fields: Vec<&str> = entry.splitn(4, [' ', '\t']).collect();
        if let [_, "blob", object, path] = fields[..]
            && let Some(path) = path.strip_prefix(prefix)
            && keep(path)
        {
            let bytes = git(dir, &["cat-file", "blob", object], &[])?;
            files.push((path.to_owned(), bytes));
        }
    }
    Ok((!listing.is_empty()).then_some(files))
}

/// The tree of the head's files without `.keelume/` and `.keelume-local.toml`, and the product
/// paths that differ between the `base` commit and it (CHECK-01). The head holds the files of
/// `commit`, or with `None` (`WORKTREE`) the index plus unstaged edits and the untracked files
/// that neither Git nor an `ignore` path hides. Git writes only a temporary copy of the index
/// and, beside it, a temporary object directory that takes the repository's objects as an
/// alternate, so that the repository gains no Git object (GEN-02).
pub(crate) fn tree(
    top: &Path,
    base: &str,
    commit: Option<&str>,
    ignore: &[String],
) -> Result<(String, Vec<String>), String> {
    let index = git(top, &["rev-parse", "--git-path", "index"], &[])?;
    let index = top.join(line(index)?);
    let objects = git(top, &["rev-parse", "--git-path", "objects"], &[])?;
    let objects = top.join(line(objects)?).display().to_string();
    // One C-style quoted entry, so that Git splits the path at no colon or semicolon.
    let alternates = format!("\"{}\"", objects.replace('\\', "\\\\").replace('"', "\\\""));
    let copy = index.with_file_name(format!("keelume-{}.index", process::id()));
    let temporary = index.with_file_name(format!("keelume-{}.objects", process::id()));
    let env = [
        ("GIT_INDEX_FILE", copy.as_os_str()),
        ("GIT_OBJECT_DIRECTORY", temporary.as_os_str()),
        ("GIT_ALTERNATE_OBJECT_DIRECTORIES", OsStr::new(&alternates)),
    ];
    fs::create_dir_all(&temporary).map_err(|_| "a temporary Git directory cannot be created")?;
    let tree = write_tree(top, commit, ignore, &index, &copy, &env)
        .and_then(|tree| changed(top, base, &tree, &env).map(|paths| (tree, paths)));
    let _ = fs::remove_file(&copy);
    let _ = fs::remove_dir_all(&temporary);
    tree
}

fn write_tree(
    top: &Path,
    commit: Option<&str>,
    ignore: &[String],
    index: &Path,
    copy: &Path,
    env: &Env,
) -> Result<String, String> {
    match commit {
        Some(commit) => git(top, &["read-tree", commit], env)?,
        None => {
            // Git compares the content of a file whose time is not before the index's own, and
            // trusts the cached stat data of any other. A copy with a new time would lose that
            // for an edit in the second the index was written, so the copy takes the index's
            // time. That time is read first: an older one only makes Git compare more.
            let copied = fs::metadata(index).and_then(|real| {
                let time = real.modified()?;
                let mut file = fs::File::create(copy)?;
                io::copy(&mut fs::File::open(index)?, &mut file)?;
                file.set_modified(time)
            });
            copied.map_err(|_| "the Git index cannot be copied")?;
            // Every tracked file's edits and deletions, then the untracked files outside the
            // `ignore` paths, which thus never hide a tracked or staged file. A sparse
            // checkout would refuse an untracked file outside its cone, which the head holds;
            // skip-worktree entries stay as they are either way.
            git(top, &["-c", UNSPARSE, "add", "-u"], env)?;
            let excluded = ignore
                .iter()
                .map(|path| format!(":(exclude,literal){path}"));
            let mut add = ["-c", UNSPARSE, "add", "--all", "--", "."]
                .map(String::from)
                .to_vec();
            add.extend(excluded);
            git(top, &add, env)?
        }
    };
    // `git rm --cached` keeps skip-worktree entries and those outside a sparse checkout, so
    // each listed entry is removed by name instead.
    let governance = ["ls-files", "-z", "--", ".keelume", ".keelume-local.toml"];
    let listed = git(top, &governance, env)?;
    let listed = String::from_utf8_lossy(&listed);
    let mut remove = vec!["update-index", "--force-remove", "--"];
    remove.extend(listed.split_terminator('\0'));
    git(top, &remove, env)?;
    line(git(top, &["write-tree"], env)?)
}

/// The product paths that differ between the `base` commit and the head `tree`, both sides of
/// a rename included.
fn changed(top: &Path, base: &str, tree: &str, env: &Env) -> Result<Vec<String>, String> {
    let args = [
        "diff-tree",
        "-r",
        "--no-renames",
        "--name-only",
        "-z",
        base,
        tree,
    ];
    let names = git(top, &args, env)?;
    let names = String::from_utf8_lossy(&names);
    let products = names.split_terminator('\0').filter(|path| product(path));
    Ok(products.map(String::from).collect())
}

/// The paths of index entries marked assume-unchanged or skip-worktree, or unmerged, each
/// once, those of the in-repo root and the local file included (CHECK-01).
pub(crate) fn hidden(top: &Path) -> Result<Vec<String>, String> {
    let listing = git(top, &["ls-files", "-v", "-z"], &[])?;
    let mut paths = Vec::new();
    for entry in String::from_utf8_lossy(&listing).split_terminator('\0') {
        // `<tag> <path>`: `H` for an ordinary entry, and one entry per stage of an unmerged path.
        if let Some((tag, path)) = entry.split_once(' ')
            && tag != "H"
        {
            paths.push(path.to_owned());
        }
    }
    paths.dedup();
    Ok(paths)
}

/// Whether a path from the top is a product file rather than the in-repo root or local file.
fn product(path: &str) -> bool {
    !path.starts_with(".keelume/") && path != ".keelume-local.toml"
}

pub(crate) struct Git;

impl Vcs for Git {
    fn version(&self) -> Option<String> {
        let output = Command::new("git").arg("--version").output().ok()?;
        if !output.status.success() {
            return None;
        }
        parse_version(&String::from_utf8_lossy(&output.stdout))
    }
}

/// Keeps only the dotted number from a banner such as `git version 2.47.1.windows.1`,
/// so that nothing else the tool prints can reach Keelume's output.
fn parse_version(banner: &str) -> Option<String> {
    let rest = banner.strip_prefix("git version ")?;
    let end = rest
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(rest.len());
    let number = rest[..end].trim_end_matches('.');
    (!number.is_empty()).then(|| number.to_owned())
}

#[cfg(test)]
mod tests {
    use super::parse_version;

    #[test]
    fn keeps_the_dotted_number_from_real_banners() {
        for (banner, number) in [
            ("git version 2.47.1\n", "2.47.1"),
            ("git version 2.39.5 (Apple Git-154)\n", "2.39.5"),
            ("git version 2.47.1.windows.1\n", "2.47.1"),
        ] {
            assert_eq!(parse_version(banner).as_deref(), Some(number));
        }
    }

    #[test]
    fn rejects_output_that_is_not_a_git_banner() {
        for banner in ["", "git version \n", "git version next\n", "hg 6.8\n"] {
            assert_eq!(parse_version(banner), None);
        }
    }
}
