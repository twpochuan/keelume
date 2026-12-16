//! Git, run as a child process with an argument vector and never through a shell. Only parsed
//! values leave this module: never Git's own messages.

use crate::adapters::store::decode::MAX_BYTES;
use keelume_core::{digest::sha256_hex, work::covers};
use keelume_model::records::Package;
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
/// Product tree, changed paths and one scope digest per selected WP.
pub(crate) type Snapshot = (String, Changes, BTreeMap<String, String>);

#[derive(Default)]
pub(crate) struct Changes {
    pub paths: Vec<String>,
    pub counts: Option<(usize, usize)>,
}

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

/// Resolve once per judgment. Linked worktrees share objects but have private Git directories.
pub(crate) struct Worktree {
    pub top: PathBuf,
    pub private: PathBuf,
    index: PathBuf,
    index_entry: PathBuf,
    alternates: String,
}

pub(crate) fn worktree(dir: &Path) -> Result<Worktree, String> {
    let args = [
        "rev-parse",
        "--show-toplevel",
        "--absolute-git-dir",
        // A check can move the caller's subdirectory. Ask for paths from the work tree top.
        "--is-inside-work-tree",
        "--prefix",
        "",
        // The absolute form can resolve a final index symlink. Keep its name too.
        "--git-path",
        "index",
        "--path-format=absolute",
        "--git-path",
        "index",
        "--git-path",
        "objects",
    ];
    let paths = git(dir, &args, &[]).map_err(|_| "this is not inside a Git work tree")?;
    let paths = std::str::from_utf8(&paths).map_err(|_| "Git printed a path that is not UTF-8")?;
    // Git separates paths with LF. On Unix a preceding CR can be part of the name.
    #[cfg(windows)]
    let fields = paths.lines();
    #[cfg(not(windows))]
    let fields = paths.split_terminator('\n');
    let [top, private, inside, entry, index, objects] = fields.collect::<Vec<_>>()[..] else {
        return Err("cannot resolve Git paths".to_owned());
    };
    let anchor = match inside {
        "true" => Path::new(top),
        "false" => dir,
        _ => return Err("cannot resolve Git paths".to_owned()),
    };
    // One C-style quoted entry, so that Git splits the path at no colon or semicolon.
    let alternates = format!("\"{}\"", objects.replace('\\', "\\\\").replace('"', "\\\""));
    Ok(Worktree {
        top: top.into(),
        private: private.into(),
        index: index.into(),
        index_entry: anchor.join(entry),
        alternates,
    })
}

/// Paths from the index and HEAD, including staged deletions.
pub(crate) fn tracked(top: &Path, has_head: bool, spec: &str) -> Result<Vec<u8>, String> {
    let mut args = vec!["ls-files", "-z"];
    if has_head {
        args.push("--with-tree=HEAD");
    }
    args.extend(["--", spec]);
    git(top, &args, &[])
}

pub(crate) fn ignored(top: &Path, path: &str) -> bool {
    git(top, &["check-ignore", "-q", "--", path], &[]).is_ok()
}

/// The commit that `reference` names in the repository of `dir` (CHECK-01).
pub(crate) fn commit(dir: &Path, reference: &str) -> Result<String, String> {
    let peeled = format!("{reference}^{{commit}}");
    let args = ["rev-parse", "--verify", "--end-of-options", &peeled];
    let stdout = git(dir, &args, &[]).map_err(|_| "a ref does not name a commit".to_owned())?;
    line(stdout)
}

/// Only an unborn branch has no baseline. A ref with an unreadable object is an error.
pub(crate) fn external_head(dir: &Path) -> Result<Option<String>, String> {
    if let Ok(id) = commit(dir, "HEAD") {
        return Ok(Some(id));
    }
    let branch = line(git(dir, &["symbolic-ref", "-q", "HEAD"], &[])?)?;
    let verify = ["show-ref", "--verify", "--quiet", &branch];
    if branch.starts_with("refs/heads/")
        && command(dir, &verify, &[])
            .status()
            .is_ok_and(|s| s.code() == Some(1))
    {
        return Ok(None);
    }
    Err("cannot read the external governance HEAD".into())
}

/// The files of `commit` under `prefix` in `dir` for which `keep` holds,
/// by path relative to `prefix`, which is `.keelume/` from the top or empty for all of `dir`.
/// `None` when `commit` holds no file there.
pub(crate) fn files(
    dir: &Path,
    commit: &str,
    prefix: &str,
    keep: fn(&str) -> bool,
) -> Result<Option<Files>, String> {
    let pathspec = format!("./{prefix}");
    let listing = git(dir, &["ls-tree", "-r", "-z", commit, "--", &pathspec], &[])?;
    let listing = String::from_utf8_lossy(&listing);
    let mut objects = Vec::new();
    for entry in listing.split('\0') {
        // `<mode> <type> <object>\t<path>`, the path relative to `dir`; mode `120000` for a link.
        let fields: Vec<&str> = entry.splitn(4, [' ', '\t']).collect();
        if let [_, "blob", object, path] = fields[..]
            && let Some(path) = path.strip_prefix(prefix)
            && keep(path)
        {
            objects.push((path, object));
        }
    }
    let files = blobs(dir, objects).map_err(|error| match error.kind() {
        io::ErrorKind::Other if error.get_ref().is_some() => error.to_string(),
        _ => "a Git command failed".to_owned(),
    })?;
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
        if size > MAX_BYTES {
            return Err(io::Error::other(format!("{path}: the file is over 4 MiB")));
        }
        let mut bytes = vec![0; size + 1];
        output.read_exact(&mut bytes)?;
        bytes.pop(); // Git appends a newline even for a blob with no final newline.
        Ok((path.to_owned(), bytes))
    };
    let files: io::Result<Files> = objects.into_iter().map(read).collect();
    drop(output);
    // Rejecting a large blob can stop Git mid-write. Reap it and keep the named record error.
    let status = child.wait();
    let files = files?;
    if !status?.success() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(files)
}

/// Only link names matter. Neither outputs nor WP paths may traverse a link.
pub(crate) fn links(top: &Path, commit: &str) -> Result<Vec<String>, String> {
    let listing = git(top, &["ls-tree", "-r", "-z", commit], &[])?;
    Ok(String::from_utf8_lossy(&listing)
        .split_terminator('\0')
        .filter(|entry| entry.starts_with("120000 "))
        .filter_map(|entry| entry.split_once('\t').map(|(_, path)| path.to_owned()))
        .collect())
}

impl Worktree {
    pub(crate) fn index_paths(&self) -> [&Path; 2] {
        [&self.index_entry, &self.index]
    }

    /// The product tree for a commit, or the work tree with tracked edits and unignored files.
    /// Rechecks keep the same visible paths. Only the initial judgment and implementation
    /// reviews need scope digests for the selected WPs.
    pub fn tree(
        &self,
        commit: Option<&str>,
        ignore: &[String],
        visible: &[&Package],
        base: Option<&str>,
        scoped: &[&Package],
    ) -> Result<Snapshot, String> {
        let index = &self.index;
        let copy = index.with_file_name(format!("keelume-{}.index", process::id()));
        let temporary = index.with_file_name(format!("keelume-{}.objects", process::id()));
        let env = [
            ("GIT_INDEX_FILE", copy.as_os_str()),
            ("GIT_OBJECT_DIRECTORY", temporary.as_os_str()),
            (
                "GIT_ALTERNATE_OBJECT_DIRECTORIES",
                OsStr::new(&self.alternates),
            ),
        ];
        fs::create_dir_all(&temporary)
            .map_err(|_| "a temporary Git directory cannot be created")?;
        let tree =
            write_tree(&self.top, commit, ignore, index, &copy, &env, visible).and_then(|tree| {
                let paths = match base {
                    Some(base) => changed(&self.top, base, &tree, &env)?,
                    None => Changes::default(),
                };
                let mut scopes = BTreeMap::new();
                if !scoped.is_empty() {
                    let listing = git(&self.top, &["ls-tree", "-rz", &tree], &env)?;
                    for wp in scoped {
                        scopes.insert(wp.id.clone(), scope(&listing, wp));
                    }
                }
                Ok((tree, paths, scopes))
            });
        let _ = fs::remove_file(&copy);
        let _ = fs::remove_dir_all(&temporary);
        tree
    }
}

/// Hash the original recursive Git records in order, once per entry even for nested prefixes.
fn scope(listing: &[u8], wp: &Package) -> String {
    let mut entries = Vec::new();
    for entry in listing.split(|&b| b == 0) {
        if let Some(tab) = entry.iter().position(|&b| b == b'\t')
            && covers(wp, &String::from_utf8_lossy(&entry[tab + 1..]))
        {
            entries.extend_from_slice(entry);
            entries.push(0);
        }
    }
    sha256_hex(&entries)
}

fn write_tree(
    top: &Path,
    commit: Option<&str>,
    ignore: &[String],
    index: &Path,
    copy: &Path,
    env: &Env,
    visible: &[&Package],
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
            if !ignore.is_empty() {
                let update = [&["-c", UNSPARSE, "add", "-u"][..], &PRODUCT].concat();
                git(top, &update, env)?;
            }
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
            if !ignore.is_empty() && !visible.is_empty() {
                add_visible(top, env, visible)?;
            }
            update_gitlinks(top, env)?;
        }
    };
    // Only the private index is changed. --sparse also removes skip-worktree entries.
    let remove = [
        "rm",
        "--cached",
        "--sparse",
        "--ignore-unmatch",
        "-qrf",
        "--",
        ".keelume",
        ".keelume-local.toml",
    ];
    git(top, &remove, env)?;
    line(git(top, &["write-tree"], env)?)
}

/// Since Git 2.54 an ordinary add can skip an unstaged pin under submodule.ignore=all.
/// Let Git resolve just those remaining gitlinks in the private index. Keep path bytes intact.
fn update_gitlinks(top: &Path, env: &Env) -> Result<(), String> {
    let diff = [
        "diff-files",
        "--raw",
        "-z",
        "--ignore-submodules=dirty",
        "--diff-filter=M",
    ];
    let raw = git(top, &[&diff[..], &PRODUCT].concat(), env)?;
    let mut fields = raw.split(|&b| b == 0);
    let mut paths = Vec::new();
    while let (Some(header), Some(path)) = (fields.next(), fields.next()) {
        if header.starts_with(b":160000 160000 ") {
            paths.extend_from_slice(path);
            paths.push(0);
        }
    }
    if paths.is_empty() {
        return Ok(());
    }
    let mut child = command(top, &["update-index", "-z", "--stdin"], env)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .map_err(|_| "a Git command failed")?;
    let written = child.stdin.take().expect("piped input").write_all(&paths);
    if !child.wait().is_ok_and(|status| status.success()) || written.is_err() {
        return Err("a Git command failed".to_owned());
    }
    Ok(())
}

/// A directory can have a different spelling on disk than in Git. Let Git assign index
/// names before checking scope. Intent-only entries outside the WP stay out of write-tree.
fn add_visible(top: &Path, env: &Env, packages: &[&Package]) -> Result<(), String> {
    let paths = packages.iter().flat_map(|wp| &wp.allowed_paths);
    let specs: Vec<_> = paths.map(|p| format!(":(icase,literal){p}")).collect();
    if specs.is_empty() {
        return Ok(());
    }
    let mut list = vec!["ls-files", "--others", "--exclude-standard", "-z", "--"];
    list.extend(specs.iter().map(String::as_str));
    let candidates = line(git(top, &list, env)?)?;
    if candidates.is_empty() {
        return Ok(());
    }
    let mut intent = vec!["-c", UNSPARSE, "--literal-pathspecs", "add", "-N", "--"];
    intent.extend(candidates.split_terminator('\0'));
    git(top, &intent, env)?;
    let diff = ["diff-files", "--name-only", "--diff-filter=A", "-z"];
    let names = line(git(top, &[&diff[..], &PRODUCT].concat(), env)?)?;
    let add = ["-c", UNSPARSE, "--literal-pathspecs", "add", "-u", "--"];
    let mut args = Vec::from(add);
    args.extend(
        names
            .split_terminator('\0')
            .filter(|p| packages.iter().any(|wp| covers(wp, p))),
    );
    if args.len() > add.len() {
        git(top, &args, env)?;
    }
    Ok(())
}

/// The product paths that differ between the `base` commit and the head `tree`, both sides of
/// a rename included.
fn changed(top: &Path, base: &str, tree: &str, env: &Env) -> Result<Changes, String> {
    let args = [
        "diff-tree",
        "-r",
        "--ignore-submodules=none",
        "--no-renames",
        "--name-only",
        "-z",
        base,
        tree,
    ];
    let names = git(top, &args, env)?;
    let mut paths = Vec::new();
    let mut counts = Some((0, 0));
    for path in names.split(|&b| b == 0) {
        if path.is_empty() || path.starts_with(b".keelume/") || path == b".keelume-local.toml" {
            continue;
        }
        // Keep preflight paths intact. Counts exclude both reserved names in every
        // historical form, as write_tree does. Never count lossy display names.
        let count = path != b".keelume" && !path.starts_with(b".keelume-local.toml/");
        let Ok(name) = std::str::from_utf8(path) else {
            if count {
                counts = None;
            }
            paths.push(String::from_utf8_lossy(path).into_owned());
            continue;
        };
        if count && let Some((total, md)) = &mut counts {
            *total += 1;
            *md += usize::from(path.ends_with(b".md"));
        }
        paths.push(name.to_owned());
    }
    Ok(Changes { paths, counts })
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
        "-c",
        "status.showUntrackedFiles=normal",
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

pub(crate) fn version() -> Option<String> {
    let version = git(Path::new("."), &["--version"], &[]).ok()?;
    parse_version(&String::from_utf8_lossy(&version))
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
