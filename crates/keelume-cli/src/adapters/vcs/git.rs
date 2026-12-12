//! Git, run as a child process with an argument vector and never through a shell. Only parsed
//! values leave this module: never Git's own messages.

use std::{
    collections::BTreeMap,
    ffi::OsStr,
    fs,
    io::{self, BufRead, BufReader, Read, Write},
    path::{Path, PathBuf},
    process::{self, Command, Stdio},
};

/// Files by relative path, with their bytes.
pub(crate) type Files = Vec<(String, Vec<u8>)>;

/// The setting under which `git add` takes every file of a sparse checkout's work tree.
const UNSPARSE: &str = "core.sparseCheckout=false";

/// The pathspecs under which `git add` takes the head's files: all but (`:!`) the in-repo
/// root's, which may be locked, renamed or unreadable while Git walks the work tree.
const PRODUCT: [&str; 3] = ["--", ".", ":!.keelume"];

/// Environment variables for a Git command, by name.
type Env<'a> = [(&'a str, &'a OsStr)];

/// Git in `dir` with the environment variables `env`, reading nothing and showing no message.
fn command<A: AsRef<OsStr>>(dir: &Path, args: &[A], env: &Env) -> Command {
    let mut command = Command::new("git");
    // Even a temporary index would otherwise leave sharedindex files in the real repository.
    command.args(["-c", "core.splitIndex=false"]);
    command.arg("-C").arg(dir).args(args);
    command.envs(env.iter().copied());
    command.stdin(Stdio::null()).stderr(Stdio::null());
    command
}

/// Runs Git in `dir` with the environment variables `env` and returns its standard output.
fn git<A: AsRef<OsStr>>(dir: &Path, args: &[A], env: &Env) -> Result<Vec<u8>, String> {
    match command(dir, args, env).output() {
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

/// Each linked worktree has a distinct Git directory, even when sharing objects and refs.
pub(crate) fn private_dir(top: &Path) -> Result<PathBuf, String> {
    line(git(top, &["rev-parse", "--absolute-git-dir"], &[])?).map(PathBuf::from)
}

/// Match one literal path in the index including staged deletions, or among ignored
/// untracked files only. An unborn branch has no HEAD entries.
pub(crate) fn listed(
    top: &Path,
    path: &str,
    has_head: bool,
    ignored: bool,
) -> Result<bool, String> {
    let mut args = vec!["--literal-pathspecs", "ls-files", "-z"];
    if has_head {
        args.push("--with-tree=HEAD");
    }
    if ignored {
        args.extend(["--others", "--ignored", "--exclude-standard"]);
    }
    args.extend(["--", path]);
    let bytes = git(top, &args, &[])?;
    Ok(bytes
        .split(|b| *b == 0)
        .any(|entry| entry == path.as_bytes()))
}

/// The commit that `reference` names in the repository of `dir` (CHECK-01).
pub(crate) fn commit(dir: &Path, reference: &str) -> Result<String, String> {
    let peeled = format!("{reference}^{{commit}}");
    let args = ["rev-parse", "--verify", "--end-of-options", &peeled];
    let stdout = git(dir, &args, &[]).map_err(|_| "a ref does not name a commit".to_owned())?;
    line(stdout)
}

/// The files of `commit` under `prefix` in `dir` for which `keep` holds of their mode and path,
/// by path relative to `prefix`, which is `.keelume/` from the top or empty for all of `dir`.
/// `None` when `commit` holds no file there.
pub(crate) fn files(
    dir: &Path,
    commit: &str,
    prefix: &str,
    keep: fn(&str, &str) -> bool,
) -> Result<Option<Files>, String> {
    let pathspec = format!("./{prefix}");
    let listing = git(dir, &["ls-tree", "-r", "-z", commit, "--", &pathspec], &[])?;
    let listing = String::from_utf8_lossy(&listing);
    let mut objects = Vec::new();
    for entry in listing.split('\0') {
        // `<mode> <type> <object>\t<path>`, the path relative to `dir`; mode `120000` for a link.
        let fields: Vec<&str> = entry.splitn(4, [' ', '\t']).collect();
        if let [mode, "blob", object, path] = fields[..]
            && let Some(path) = path.strip_prefix(prefix)
            && keep(mode, path)
        {
            objects.push((path, object));
        }
    }
    let files = blobs(dir, objects).map_err(|_| "a Git command failed")?;
    Ok((!listing.is_empty()).then_some(files))
}

/// Read each reply before writing the next object ID, so neither pipe can fill and stall Git.
fn blobs(dir: &Path, objects: Vec<(&str, &str)>) -> io::Result<Files> {
    if objects.is_empty() {
        return Ok(Vec::new());
    }
    let mut child = command(dir, &["cat-file", "--batch=%(objectsize)"], &[])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let input = child.stdin.as_mut().expect("piped input");
    let mut output = BufReader::new(child.stdout.take().expect("piped output"));
    let read = |(path, object): (&str, &str)| {
        writeln!(input, "{object}")?;
        let mut header = String::new();
        output.read_line(&mut header)?;
        let size: usize = header
            .trim_end()
            .parse()
            .map_err(|_| io::ErrorKind::InvalidData)?;
        let mut bytes = vec![0; size + 1];
        output.read_exact(&mut bytes)?;
        bytes.pop(); // Git appends a newline even for a blob with no final newline.
        Ok((path.to_owned(), bytes))
    };
    let files = objects.into_iter().map(read).collect();
    drop(output);
    // wait closes stdin and reaps Git, including when a blob could not be read.
    if !child.wait()?.success() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    files
}

/// The symbolic links of `commit`'s tree, by path from the top, with the target text that
/// each one's blob holds (STORE-02).
pub(crate) fn links(top: &Path, commit: &str) -> Result<BTreeMap<String, String>, String> {
    let links = files(top, commit, "", |mode, _| mode == "120000")?.unwrap_or_default();
    let text = |(path, target): (String, Vec<u8>)| (path, String::from_utf8_lossy(&target).into());
    Ok(links.into_iter().map(text).collect())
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
        Some(commit) => drop(git(top, &["read-tree", commit], env)?),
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
            // `ignore` paths, which thus never hide a tracked or staged file. Neither call
            // reads a file of the root, whose entries leave the tree below with the local
            // file's. A sparse checkout would refuse an untracked file outside its cone, which
            // the head holds; skip-worktree entries stay as they are either way.
            let update = [&["-c", UNSPARSE, "add", "-u"][..], &PRODUCT].concat();
            git(top, &update, env)?;
            // Told to leave out a path that Git ignores itself, `git add` exits 1 once it has
            // added every other file, as it does with 0. It adds no untracked file there
            // either way. A file that it cannot add ends it whatever `add.ignoreErrors` says,
            // which would else skip that file and exit 1 too.
            let fixed = ["-c", UNSPARSE, "add", "--all", "--no-ignore-errors"];
            let excluded = ignore
                .iter()
                .map(|path| format!(":(exclude,literal){path}"));
            let add = fixed.into_iter().chain(PRODUCT).map(String::from);
            let add: Vec<String> = add.chain(excluded).collect();
            let added = command(top, &add, env).stdout(Stdio::null()).status();
            if !added.is_ok_and(|status| matches!(status.code(), Some(0 | 1))) {
                return Err("a Git command failed".to_owned());
            }
        }
    };
    // `git rm --cached` keeps skip-worktree entries and those outside a sparse checkout, so
    // each listed entry is removed by name instead, on standard input: the list may pass the
    // command line limit of any host, 32,767 characters on Windows. Git has no other stream to
    // block on, and Keelume writes the whole input, closes it, and only then waits.
    let governance = ["ls-files", "-z", "--", ".keelume", ".keelume-local.toml"];
    let listed = git(top, &governance, env)?;
    let remove = ["update-index", "--force-remove", "-z", "--stdin"];
    let mut remove = command(top, &remove, env);
    let remove = remove.stdin(Stdio::piped()).stdout(Stdio::null()).spawn();
    let removed = remove.and_then(|mut child| {
        if let Some(mut input) = child.stdin.take() {
            input.write_all(&listed)?;
        }
        child.wait()
    });
    if !removed.is_ok_and(|status| status.success()) {
        return Err("a Git command failed".to_owned());
    }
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

/// Gitlinks capture new commits but not edits or untracked files in a submodule (CHECK-01).
pub(crate) fn dirty_submodules(top: &Path) -> Result<Vec<String>, String> {
    let args = [
        "--no-optional-locks",
        "status",
        "--porcelain=v2",
        "-z",
        "-uno",
        "--ignore-submodules=none",
        "--no-renames",
    ];
    let status = git(top, &args, &[])?;
    let mut paths = Vec::new();
    for entry in String::from_utf8_lossy(&status).split_terminator('\0') {
        // Ordinary records: 1 XY S<commit><modified><untracked> mH mI mW hH hI path
        let fields: Vec<_> = entry.splitn(9, ' ').collect();
        if let ["1", _, state, _, _, _, _, _, path] = fields[..]
            && state.starts_with('S')
            && state.contains(['M', 'U'])
        {
            paths.push(path.to_owned());
        }
    }
    Ok(paths)
}

/// Whether a path from the top is a product file rather than the in-repo root or local file.
fn product(path: &str) -> bool {
    !path.starts_with(".keelume/") && path != ".keelume-local.toml"
}

pub(crate) fn version() -> Option<String> {
    let output = Command::new("git").arg("--version").output().ok()?;
    if !output.status.success() {
        return None;
    }
    parse_version(&String::from_utf8_lossy(&output.stdout))
}

/// Keeps only the dotted number from a banner such as `git version 2.47.1.windows.1`,
/// so that nothing else the tool prints can reach Keelume's output. Each part of the number
/// holds a digit.
fn parse_version(banner: &str) -> Option<String> {
    let rest = banner.strip_prefix("git version ")?;
    let end = rest
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(rest.len());
    let number = rest[..end].trim_end_matches('.');
    (!number.split('.').any(str::is_empty)).then(|| number.to_owned())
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
            ("git version 2.56.1.windows.1\n", "2.56.1"),
        ] {
            assert_eq!(parse_version(banner).as_deref(), Some(number));
        }
    }

    #[test]
    fn rejects_output_that_is_not_a_git_banner() {
        for banner in [
            "",
            "git version \n",
            "git version next\n",
            "hg 6.8\n",
            "git version 2..3\n",
            "git version .2.3\n",
            "git version ...\n",
        ] {
            assert_eq!(parse_version(banner), None, "{banner}");
        }
    }
}
