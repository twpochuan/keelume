//! A governance root on disk: where it is, its records, `init`'s file, its lock and receipts,
//! the local file, the evidence inputs, the report files, and where governance paths lead
//! through symbolic links. This is the only module that asks the host about paths.

use super::decode::{self, LOCAL, MAX_BYTES, is_record};
use keelume_core::root::{lexical, resolve};
use std::{
    collections::BTreeMap,
    ffi::OsStr,
    fs::{self, TryLockError},
    io::{self, ErrorKind, Read, Write},
    path::{Path, PathBuf},
    process, thread,
    time::{Duration, Instant},
};

const LINK: &str = "a governance path follows a symbolic link that does not resolve in the work \
    tree outside .git and .keelume";

const UNWRITABLE: &str = "the governance root cannot be written";

/// The existing entry from which Git places a root: the root itself, or for `init`, which may
/// create it, its nearest existing ancestor. `None` when there is none.
pub(crate) fn probe(root: &Path, init: bool) -> Option<PathBuf> {
    if !init {
        return root.is_dir().then(|| root.to_owned());
    }
    nearest(root)
}

/// `dir/name` when a listing of `dir` holds exactly `name`. A file system that ignores letter
/// case would open `dir/NAME` under that name too, which Git and Linux never do.
fn child(dir: &Path, name: &str) -> Option<PathBuf> {
    let mut entries = fs::read_dir(dir).ok()?.flatten();
    entries
        .any(|entry| entry.file_name() == name)
        .then(|| dir.join(name))
}

/// The in-repo root, `.keelume/` at the work tree top, under exactly that name (GEN-04).
pub(crate) fn in_repo(top: &Path) -> Option<PathBuf> {
    child(top, ".keelume").filter(|root| root.is_dir())
}

/// The nearest of `path` and its ancestors that exists, though it be a dangling link.
fn nearest(path: &Path) -> Option<PathBuf> {
    let path = std::path::absolute(path).ok()?;
    let exists = |entry: &&Path| entry.symlink_metadata().is_ok();
    path.ancestors().find(exists).map(Path::to_owned)
}

/// Where `path` leads in the work tree at `top`, relative to it, once the nearest existing
/// entry of `path`, itself included, is resolved through symbolic links; `None` out of the
/// work tree, as through a dangling link (GEN-04, STORE-02).
pub(crate) fn within(path: &Path, top: &Path) -> Option<PathBuf> {
    let path = std::path::absolute(path).ok()?;
    let existing = nearest(&path)?;
    let real = existing
        .canonicalize()
        .ok()?
        .join(path.strip_prefix(&existing).ok()?);
    let top = top.canonicalize().ok()?;
    real.strip_prefix(top).ok().map(Path::to_owned)
}

/// The forward-slash path from the top that a workspace-relative `path` leads to on disk
/// (STORE-02).
fn real(top: &Path, path: &str) -> Option<String> {
    let real = within(&top.join(path), top)?;
    let parts: Option<Vec<&str>> = real.iter().map(OsStr::to_str).collect();
    parts.map(|parts| parts.join("/"))
}

/// The entries that the governance paths of the file at `file` name once their directories are
/// followed through symbolic links: what Git, which never follows a link, sees there. A head
/// commit's tree gives the `links`; without them, the links are those on disk under `top`.
/// Both that entry and the whole path followed must obey the lexical rule (STORE-02).
pub(crate) fn followed<'a>(
    top: &Path,
    links: Option<&BTreeMap<String, String>>,
    file: &str,
    paths: impl Iterator<Item = &'a String>,
) -> Result<Vec<String>, String> {
    let follow = |path: &str| match links {
        Some(links) => resolve(path, links),
        None => real(top, path),
    };
    // Git takes a path as written, matching names exactly, unless a directory on it is a link.
    let link = |at: &Path| top.join(at).is_symlink();
    let linked = |dir: &str| Path::new(dir).ancestors().any(link);
    let entry = |path: &String| {
        follow(path).filter(|whole| lexical(whole))?;
        let entry = match path.rsplit_once('/') {
            Some((dir, name)) if links.is_some() || linked(dir) => {
                format!("{}/{name}", follow(dir)?)
            }
            _ => path.clone(),
        };
        // A directory that leads to the top leaves only the name.
        let entry = entry.trim_start_matches('/');
        lexical(entry).then(|| entry.to_owned())
    };
    let fault = || format!("{file}: {LINK}");
    paths.map(|path| entry(path).ok_or_else(fault)).collect()
}

/// The bytes of a file, but never more than one past the most a record or a run's output may
/// hold, so that a larger file is refused without being read whole (STORE-01, RUN-02).
fn read(path: &Path) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    let limit = MAX_BYTES as u64 + 1;
    fs::File::open(path)?.take(limit).read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// The bytes that a run left at its `output` path, none unless a regular file is there: a pipe
/// or a device would keep its reader waiting past every bound of a run (RUN-02).
pub(crate) fn output(top: &Path, path: &Path) -> Vec<u8> {
    let file = path.symlink_metadata().is_ok_and(|m| m.is_file());
    if file && within(path, top).is_some() {
        read(path).unwrap_or_default()
    } else {
        Vec::new()
    }
}

/// The bytes of an evidence input, which may hold no more than a record (EVID-01).
pub(crate) fn evidence(path: &Path) -> Result<Vec<u8>, String> {
    let bytes = read(path).ok().filter(|bytes| bytes.len() <= MAX_BYTES);
    bytes.ok_or_else(|| "an evidence input cannot be read".to_owned())
}

/// The `ignore` paths of `.keelume-local.toml` at the work tree top, none without that file,
/// as Git finds them: through the symbolic links of their directories on disk.
pub(crate) fn ignore(top: &Path) -> Result<Vec<String>, String> {
    let Some(path) = child(top, LOCAL) else {
        return Ok(Vec::new());
    };
    let bytes = read(&path).map_err(|_| format!("{LOCAL}: the file cannot be read"))?;
    let paths = decode::ignore(&bytes)?;
    followed(top, None, LOCAL, paths.iter())
}

/// The record files of a root on disk, sorted by root-relative path. Each name is matched
/// exactly, as in a commit.
pub(crate) fn records(root: &Path, receipts: bool) -> Result<Vec<(String, Vec<u8>)>, String> {
    let mut paths = Vec::from_iter(child(root, "keelume.toml").map(|_| "keelume.toml".to_owned()));
    let dirs = ["invariants", "decisions"];
    for dir in dirs.into_iter().chain(receipts.then_some("evidence")) {
        let entries = child(root, dir).and_then(|dir| fs::read_dir(dir).ok());
        for entry in entries.into_iter().flatten().flatten() {
            if let Some(name) = entry.file_name().to_str() {
                paths.push(format!("{dir}/{name}"));
            }
        }
    }
    paths.retain(|path| is_record(path) && root.join(path).is_file());
    paths.sort();
    let record = |path: String| match read(&root.join(&path)) {
        Ok(bytes) => Ok((path, bytes)),
        Err(_) => Err(format!("{path}: the file cannot be read")),
    };
    paths.into_iter().map(record).collect()
}

const WRITE_ERROR: &str = "a report file or a receipt cannot be written";

/// Reject both report destinations before either is staged or a command starts.
pub(crate) fn reports(dir: &Path, root: &Path) -> Result<[PathBuf; 2], String> {
    let paths = ["keelume-report.json", "keelume-report.md"].map(|name| dir.join(name));
    if within(dir, root).is_some()
        || !nearest(dir).is_some_and(|p| p.is_dir())
        || paths.iter().any(|p| p.is_dir())
    {
        return Err(WRITE_ERROR.to_owned());
    }
    Ok(paths)
}

pub(crate) fn present(path: &Path) -> bool {
    path.symlink_metadata().is_ok()
}

/// Resolve aliases and relative names before deriving an opaque local key.
pub(crate) fn identity(root: &Path) -> String {
    let real = root.canonicalize().unwrap_or_else(|_| root.to_owned());
    decode::sha256_hex(real.as_os_str().as_encoded_bytes())
}

/// The latest attempt in this work tree. An empty marker suppresses all automatic credit.
pub(crate) fn selected(path: &Path) -> Result<Option<String>, String> {
    match fs::read_to_string(path) {
        Ok(id) => Ok(Some(id.trim().to_owned())),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(_) => Err("cannot read the last check attempt".to_owned()),
    }
}

/// Wait up to ten seconds for a root writer. A competing work tree run fails immediately.
/// The empty file stays in place. The lock lasts until the returned handle is dropped.
pub(crate) fn lock(root: &Path, wait: bool) -> Result<fs::File, String> {
    let file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(root.join(".keelume.lock"))
        .map_err(|_| UNWRITABLE.to_owned())?;
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(file),
            Err(TryLockError::WouldBlock) if wait && Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(100));
            }
            Err(_) if !wait => return Err("the work tree is locked".to_owned()),
            Err(_) => return Err("the governance root is locked".to_owned()),
        }
    }
}

/// Where the receipt `id` of the root at `root` is written, `None` when an entry of that name
/// exists: it stays as it is (STORE-04).
pub(crate) fn receipt(root: &Path, id: &str) -> Option<PathBuf> {
    let path = root.join("evidence").join(format!("{id}.json"));
    (!present(&path)).then_some(path)
}

/// Writes each text and a final line break as its file, creating its directory when missing.
/// Every one is first written whole beside its file, under a name of this process, and renamed
/// once all are staged. Readers always see a whole file (STORE-04).
pub(crate) fn write(files: &[(PathBuf, String)]) -> Result<(), String> {
    let temporary = |path: &Path| path.with_added_extension(format!("{}.tmp", process::id()));
    let stage = |(path, text): &(PathBuf, String)| {
        path.parent().map_or(Ok(()), fs::create_dir_all)?;
        fs::write(temporary(path), format!("{text}\n"))
    };
    let mut written = files.iter().try_for_each(stage);
    for (path, _) in files {
        written = written.and_then(|()| fs::rename(temporary(path), path));
        if written.is_err() {
            let _ = fs::remove_file(temporary(path));
        }
    }
    written.map_err(|_| WRITE_ERROR.to_owned())
}

/// Creates the root and its `keelume.toml`, unless that file exists: then it keeps every byte
/// and returns `false`.
pub(crate) fn init(root: &Path, text: &str) -> Result<bool, String> {
    fs::create_dir_all(root).map_err(|_| "the governance root cannot be created".to_owned())?;
    let created = fs::File::create_new(root.join("keelume.toml"))
        .and_then(|mut file| file.write_all(text.as_bytes()));
    match created {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == ErrorKind::AlreadyExists => Ok(false),
        Err(_) => Err("keelume.toml cannot be written".to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use super::{LINK, followed};
    use std::{collections::BTreeMap, path::Path};

    #[test]
    fn a_followed_governance_path_names_the_entry_git_sees_within_the_tree() {
        let links: BTreeMap<String, String> = [
            ("out", "real/sub"),
            ("real/sub", "../dir"),
            ("top", "."),
            ("up", "../x"),
            ("absolute", "/tmp"),
            ("git", "src/../.GIT"),
            ("a", "b"),
            ("b", "a"),
            ("k", ".keelume"),
            (".keelume/l", "../src"),
        ]
        .map(|(path, target)| (path.to_owned(), target.to_owned()))
        .into();
        let follow = |paths: &[String]| followed(Path::new(""), Some(&links), "f", paths.iter());
        let paths = ["out/x", "out", "top/x", "src/a.rs"].map(String::from);
        let entries = ["dir/x", "out", "x", "src/a.rs"].map(String::from);
        assert_eq!(follow(&paths), Ok(entries.into()));
        // Out of the tree, into `.git` in any case, onto the top itself, around a cycle,
        // naming an entry in `.keelume` though the whole path leads to `src`, or through a
        // link in another letter case.
        for path in [
            "up/x",
            "absolute",
            "git/index",
            "top",
            "a/x",
            "k/l",
            "OUT/x",
        ] {
            let fault = Err(format!("f: {LINK}"));
            assert_eq!(follow(&[path.to_owned()]), fault, "{path}");
        }
    }
}
