//! Git, run as a child process with an argument vector and never through a shell. Only parsed
//! values leave this module: never Git's own messages.

use keelume_core::ports::Vcs;
use std::{
    fs,
    path::{Path, PathBuf},
    process::{self, Command},
};

/// Files by relative path, with their bytes.
pub(crate) type Files = Vec<(String, Vec<u8>)>;

/// Runs Git in `dir`, pointing it at `index` when given, and returns its standard output.
fn git(dir: &Path, args: &[&str], index: Option<&Path>) -> Result<Vec<u8>, String> {
    let mut command = Command::new("git");
    command.arg("-C").arg(dir).args(args);
    if let Some(index) = index {
        command.env("GIT_INDEX_FILE", index);
    }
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
    let stdout = git(dir, &["rev-parse", "--show-toplevel"], None);
    let stdout = stdout.map_err(|_| "this is not inside a Git work tree".to_owned())?;
    line(stdout).map(PathBuf::from)
}

/// The commit that `reference` names in the repository of `dir` (CHECK-01).
pub(crate) fn commit(dir: &Path, reference: &str) -> Result<String, String> {
    let peeled = format!("{reference}^{{commit}}");
    let args = ["rev-parse", "--verify", "--end-of-options", &peeled];
    let stdout = git(dir, &args, None).map_err(|_| "a ref does not name a commit".to_owned())?;
    line(stdout)
}

/// The files under `dir` in `commit` for which `keep` holds, by path relative to `dir`.
pub(crate) fn files(dir: &Path, commit: &str, keep: fn(&str) -> bool) -> Result<Files, String> {
    let listing = git(dir, &["ls-tree", "-r", "-z", commit], None)?;
    let mut files = Vec::new();
    for entry in String::from_utf8_lossy(&listing).split('\0') {
        // `<mode> <type> <object>\t<path>`
        let fields: Vec<&str> = entry.splitn(4, [' ', '\t']).collect();
        if let [_, "blob", object, path] = fields[..]
            && keep(path)
        {
            let bytes = git(dir, &["cat-file", "blob", object], None)?;
            files.push((path.to_owned(), bytes));
        }
    }
    Ok(files)
}

/// The tree of the head's files without `.keelume/` and `.keelume-local.toml` (CHECK-01):
/// those of `commit`, or with `None` (`WORKTREE`) the index plus unstaged edits and the
/// untracked files Git does not ignore. Git writes only a temporary copy of the index.
pub(crate) fn tree(top: &Path, commit: Option<&str>) -> Result<String, String> {
    let index = git(top, &["rev-parse", "--git-path", "index"], None)?;
    let index = top.join(line(index)?);
    let copy = index.with_file_name(format!("keelume-{}.index", process::id()));
    let tree = write_tree(top, commit, &index, &copy);
    let _ = fs::remove_file(&copy);
    tree
}

fn write_tree(
    top: &Path,
    commit: Option<&str>,
    index: &Path,
    copy: &Path,
) -> Result<String, String> {
    match commit {
        Some(commit) => git(top, &["read-tree", commit], Some(copy))?,
        None => {
            fs::copy(index, copy).map_err(|_| "the Git index cannot be copied")?;
            git(top, &["add", "--all"], Some(copy))?
        }
    };
    let remove = ["rm", "-r", "-q", "-f", "--cached", "--ignore-unmatch", "--"];
    let governance = [".keelume", ".keelume-local.toml"];
    git(top, &[&remove[..], &governance].concat(), Some(copy))?;
    line(git(top, &["write-tree"], Some(copy))?)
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
