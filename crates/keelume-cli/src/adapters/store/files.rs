//! A governance root on disk: where it is, its records, `init`'s file, its lock and receipts,
//! the local file, the evidence inputs, the report files, and where governance paths lead
//! through symbolic links. This is the only module that asks the host about paths.

use super::decode::{self, LOCAL, MAX_BYTES, is_record};
use keelume_core::root::{folded, index_comparison_key, lexical};
use std::{
    ffi::OsStr,
    fs::{self, TryLockError},
    io::{self, ErrorKind, Read, Write},
    path::{Component, Path, PathBuf},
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
    Some(resolved(root)?.0)
}

/// `dir/name` when a listing of `dir` holds exactly `name`. A file system that ignores letter
/// case would open `dir/NAME` under that name too, which Git and Linux never do.
fn child(dir: &Path, name: &str) -> Option<PathBuf> {
    let mut entries = fs::read_dir(dir).ok()?.flatten();
    entries
        .any(|entry| entry.file_name() == name)
        .then(|| dir.join(name))
}

/// A writer must not replace another seat or create a record the reader cannot see.
pub(crate) fn destination(root: &Path, relative: &str) -> Result<PathBuf, String> {
    let mut dir = root.to_owned();
    for name in relative.split('/') {
        let path = dir.join(name);
        if path.is_symlink() || (present(&path) && child(&dir, name).is_none()) {
            return Err("invalid record destination".into());
        }
        dir = path;
    }
    Ok(dir)
}

/// The in-repo root, `.keelume/` at the work tree top, under exactly that name (GEN-04).
pub(crate) fn in_repo(top: &Path) -> Option<PathBuf> {
    child(top, ".keelume").filter(|root| root.is_dir())
}

/// The nearest existing ancestor (possibly `path` itself) and the full path through it.
/// Reject unresolved `..` so creating missing directories cannot change the destination.
fn resolved(path: &Path) -> Option<(PathBuf, PathBuf)> {
    let path = std::path::absolute(path).ok()?;
    let existing = path.ancestors().find(|p| present(p))?;
    through(&path, existing).ok()
}

fn through(path: &Path, existing: &Path) -> io::Result<(PathBuf, PathBuf)> {
    let tail = path
        .strip_prefix(existing)
        .map_err(|_| ErrorKind::InvalidInput)?;
    if tail.components().any(|part| part == Component::ParentDir) {
        return Err(ErrorKind::InvalidInput.into());
    }
    let parent = canonical_prefix(existing)?;
    let full = if tail.as_os_str().is_empty() {
        parent.clone()
    } else {
        parent.join(tail)
    };
    Ok((parent, full))
}

/// The parent of a bare filename is the empty path, meaning the caller's directory.
fn canonical_prefix(prefix: &Path) -> io::Result<PathBuf> {
    let dir = if prefix.as_os_str().is_empty() {
        Path::new(".")
    } else {
        prefix
    };
    dir.canonicalize()
}

pub(crate) fn within(path: &Path, top: &Path) -> Option<PathBuf> {
    let top = top.canonicalize().ok()?;
    let (_, full) = resolved(path)?;
    full.strip_prefix(top).ok().map(Path::to_owned)
}

/// The forward-slash path from the top that a workspace-relative `path` leads to on disk
/// (STORE-02).
fn real(top: &Path, path: &str) -> Option<String> {
    let real = within(&top.join(path), top)?;
    let parts: Option<Vec<&str>> = real.iter().map(OsStr::to_str).collect();
    parts.map(|parts| parts.join("/"))
}

pub(crate) const OUTPUT_LINK: &str = "keelume.toml: an output path contains a symbolic link";

pub(crate) fn linked(top: &Path, path: &Path) -> bool {
    path.ancestors()
        .take_while(|p| *p != top)
        .any(Path::is_symlink)
}

/// Recheck the actual output before removal, even if a previous command changed its parents.
pub(crate) fn existing_output(
    top: &Path,
    path: &str,
    index: &IndexLocations,
) -> Result<Option<String>, String> {
    let file = top.join(path);
    if linked(top, &file) {
        return Err(OUTPUT_LINK.to_owned());
    }
    let exists = present(&file);
    if folded(path) == LOCAL || (exists && !file.is_file()) {
        return Err("keelume.toml: invalid output file".to_owned());
    }
    // An inaccessible or overlong name still goes through removal and RUN-02.
    if let Some(location) = resolved(&file) {
        index.check(location)?;
    }
    exists
        .then(|| real(top, path).ok_or_else(|| "cannot resolve an output".to_owned()))
        .transpose()
}

/// Git's icase pathspec misses aliases on some volumes. Resolve both spellings because
/// even the name on disk may differ from the one Git recorded.
pub(crate) fn tracked_output(top: &Path, actual: &str, listing: &[u8]) -> bool {
    // An unrelated ASCII directory rules out the whole subtree without a disk lookup.
    let possible =
        |(a, b): (&str, &str)| !a.is_ascii() || !b.is_ascii() || a.eq_ignore_ascii_case(b);
    let names = String::from_utf8_lossy(listing);
    names.split_terminator('\0').any(|name| {
        let mut parts = name.split('/').zip(actual.split('/'));
        name.eq_ignore_ascii_case(actual)
            || (parts.all(possible) && real(top, name).as_deref() == Some(actual))
    })
}

/// Read at most one byte beyond the record or evidence limit (STORE-01, RUN-02).
pub(crate) fn bounded(source: impl Read) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    source.take(MAX_BYTES as u64 + 1).read_to_end(&mut bytes)?;
    Ok(bytes)
}

fn read(path: &Path) -> io::Result<Vec<u8>> {
    bounded(fs::File::open(path)?)
}

/// The bytes that a run left at its `output` path, none unless a regular file is there: a pipe
/// or a device would keep its reader waiting past every bound of a run (RUN-02).
pub(crate) fn output(top: &Path, path: &Path) -> Vec<u8> {
    if !linked(top, path) && path.is_file() {
        read(path).unwrap_or_default()
    } else {
        Vec::new()
    }
}

/// The bytes of an evidence input, which may hold no more than a record (EVID-01).
pub(crate) fn evidence(path: &Path) -> Result<Vec<u8>, String> {
    let bytes = read(path).map_err(|_| "an evidence input cannot be read")?;
    if bytes.len() > MAX_BYTES {
        return Err("an evidence input exceeds 4 MiB".to_owned());
    }
    Ok(bytes)
}

/// The `ignore` paths of `.keelume-local.toml` at the work tree top, none without that file,
/// as Git finds them: through the symbolic links of their directories on disk.
pub(crate) fn ignore(top: &Path) -> Result<Vec<String>, String> {
    let Some(path) = child(top, LOCAL) else {
        return Ok(Vec::new());
    };
    let bytes = read(&path).map_err(|_| format!("{LOCAL}: the file cannot be read"))?;
    let paths = decode::ignore(&bytes)?;
    let entry = |path: String| {
        real(top, &path).filter(|whole| lexical(whole))?;
        // Give Git the real directory. A link in the final component keeps its own name.
        if let Some((dir, name)) = path.rsplit_once('/')
            && linked(top, &top.join(dir))
        {
            let entry = format!("{}/{name}", real(top, dir)?);
            let entry = entry.trim_start_matches('/');
            return lexical(entry).then(|| entry.to_owned());
        }
        Some(path)
    };
    paths
        .into_iter()
        .map(|path| entry(path).ok_or_else(|| format!("{LOCAL}: {LINK}")))
        .collect()
}

/// The record files of a root on disk, sorted by root-relative path. Each name is matched
/// exactly, as in a commit.
pub(crate) fn records(root: &Path, receipts: bool) -> Result<Vec<(String, Vec<u8>)>, String> {
    let mut paths = Vec::from_iter(child(root, "keelume.toml").map(|_| "keelume.toml".to_owned()));
    let dirs = [
        "invariants",
        "decisions",
        "work",
        "plans",
        "issues",
        "reviews",
    ];
    for dir in dirs.into_iter().chain(receipts.then_some("evidence")) {
        let Some(folder) = child(root, dir).filter(|p| p.is_dir()) else {
            continue;
        };
        for entry in fs::read_dir(folder)
            .map_err(|_| "cannot list records")?
            .flatten()
        {
            let name = format!("{dir}/{}", entry.file_name().to_string_lossy());
            if dir == "reviews" && entry.path().is_dir() {
                let reviews = fs::read_dir(entry.path()).map_err(|_| "cannot list reviews")?;
                for seat in reviews.flatten() {
                    paths.push(format!("{name}/{}", seat.file_name().to_string_lossy()));
                }
            } else {
                paths.push(name);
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

const REPORTS: [&str; 2] = ["keelume-report.json", "keelume-report.md"];

/// Rename replaces the last link itself. Retain its name even when the target is elsewhere.
fn link_entry(path: &Path) -> Option<PathBuf> {
    let dir = canonical_prefix(path.parent()?).ok()?;
    let name = path.file_name()?;
    // Reports and attempt markers use lowercase ASCII. Keep two actual links
    // distinct on a case-sensitive volume, even when their targets coincide.
    if let Some(name) = name.to_str() {
        let written = folded(name).to_uppercase().to_ascii_lowercase();
        if written != name
            && written.is_ascii()
            && dir.join(&written).is_symlink()
            && (child(&dir, name).is_none() || child(&dir, &written).is_none())
        {
            return Some(dir.join(written));
        }
    }
    Some(dir.join(name))
}

fn absent(error: &io::Error) -> bool {
    matches!(error.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory)
}

/// Walk only a missing suffix. A failed lookup of an existing ancestor could hide a link.
/// Ask about relative names as given, since prefixing the working directory can exceed a host limit.
fn report_location(path: &Path) -> io::Result<(PathBuf, PathBuf)> {
    let mut at = path;
    while !at.as_os_str().is_empty() {
        match at.symlink_metadata() {
            Ok(_) => break,
            Err(e) if absent(&e) => at = at.parent().ok_or(e)?,
            Err(e) => return Err(e),
        }
    }
    through(path, at)
}

/// A trailing separator can hide a link from symlink_metadata on macOS.
/// Look up the entry itself, keeping the original path for file access.
fn final_link(path: &Path) -> Option<&Path> {
    let entry = path.components().as_path();
    entry.is_symlink().then_some(entry)
}

fn remember(path: &Path, required: bool, locations: &mut Vec<PathBuf>) -> Result<(), String> {
    if let Some(link) = final_link(path) {
        locations.push(link_entry(link).ok_or(WRITE_ERROR)?);
    }
    if required {
        locations.push(path.canonicalize().map_err(|_| WRITE_ERROR)?);
    } else {
        match report_location(path) {
            Ok((_, full)) => locations.push(full),
            // An unselected output in a pinned lookup may have an unrelated dangling link.
            Err(e) if absent(&e) => {}
            Err(_) => return Err(WRITE_ERROR.to_owned()),
        }
    }
    Ok(())
}

fn write_entry(path: &Path) -> Result<(PathBuf, PathBuf), String> {
    if let Some(link) = final_link(path) {
        let entry = link_entry(link).ok_or(WRITE_ERROR)?;
        Ok((entry.clone(), entry))
    } else {
        report_location(path).map_err(|_| WRITE_ERROR.to_owned())
    }
}

/// Resolve a direct link relative to its own directory, even if its target is missing.
fn link_target(path: &Path) -> Result<PathBuf, String> {
    let target = fs::read_link(path).map_err(|_| WRITE_ERROR)?;
    Ok(path.parent().ok_or(WRITE_ERROR)?.join(target))
}

/// Git's selected entry, its original target and where they lead at this write.
pub(crate) struct IndexLocations(Vec<(PathBuf, PathBuf)>);

impl IndexLocations {
    pub fn read(index: [&Path; 2]) -> Result<Self, String> {
        let mut locations = Vec::new();
        for source in index {
            locations.push(write_entry(source)?);
            if let Some(link) = final_link(source) {
                let target = link_target(link)?;
                locations.push(write_entry(&target)?);
                if final_link(&target).is_some() {
                    locations.push(report_location(&target).map_err(|_| WRITE_ERROR)?);
                }
            }
        }
        Ok(Self(locations))
    }

    /// A missing index must stay free and its missing parents must stay usable as directories.
    /// A path below an existing index file cannot replace it. Leave that failure to the writer.
    fn check(&self, (ancestor, path): (PathBuf, PathBuf)) -> Result<(), String> {
        let key = |p: &Path| PathBuf::from(index_comparison_key(&p.to_string_lossy()));
        let overlaps = |a: &Path, b: &Path| a.starts_with(b) || b.starts_with(a);
        for (parent, index) in &self.0 {
            let missing = parent != index;
            if path == *index
                || (missing
                    && (overlaps(&path, index)
                        || (*parent == ancestor && overlaps(&key(&path), &key(index)))))
            {
                return Err("an output path conflicts with the Git index".to_owned());
            }
        }
        Ok(())
    }

    pub fn check_replacement(&self, path: &Path) -> Result<(), String> {
        self.check(write_entry(path)?)
    }
}

pub(crate) struct Reports {
    dir: PathBuf,
    sources: Vec<PathBuf>,
    locations: Vec<PathBuf>,
}

impl Reports {
    /// Check both destinations before a run. Publication checks every pending write again.
    pub(crate) fn preflight(
        dir: &Path,
        root: &Path,
        index: [&Path; 2],
    ) -> Result<[PathBuf; 2], String> {
        let paths = report_paths(dir, root)?;
        let protected = IndexLocations::read(index)?;
        for path in &paths {
            protected.check_replacement(path)?;
        }
        Ok(paths)
    }

    pub(crate) fn protect(
        dir: &Path,
        supplied: impl Iterator<Item = PathBuf>,
        outputs: impl Iterator<Item = PathBuf>,
        preflight: Option<[PathBuf; 2]>,
    ) -> Result<Self, String> {
        let mut sources = Vec::new();
        let mut locations = Vec::new();
        for path in supplied {
            remember(&path, true, &mut locations)?;
            sources.push(path);
        }
        for path in outputs {
            remember(&path, false, &mut locations)?;
            sources.push(path);
        }
        let reports = Self {
            dir: dir.to_owned(),
            sources,
            locations,
        };
        if let Some(paths) = preflight {
            reports.check(&paths)?;
        }
        Ok(reports)
    }

    /// The child may have rotated both the report directory and the input directories.
    pub(crate) fn destinations(mut self, root: &Path) -> Result<[PathBuf; 2], String> {
        let paths = report_paths(&self.dir, root)?;
        // A saved location can still reach the original after a rename through a new link.
        self.sources.append(&mut self.locations);
        for source in &self.sources {
            remember(source, false, &mut self.locations)?;
        }
        self.check(&paths)?;
        Ok(paths)
    }

    fn check(&self, paths: &[PathBuf; 2]) -> Result<(), String> {
        for path in paths {
            if self.locations.contains(&write_entry(path)?.1) {
                return Err("a report would replace evidence or a check output".to_owned());
            }
        }
        Ok(())
    }
}

/// Reject both report destinations before either is staged or a command starts.
fn report_paths(dir: &Path, root: &Path) -> Result<[PathBuf; 2], String> {
    let paths = REPORTS.map(|name| dir.join(name));
    let (parent, target) = report_location(dir).map_err(|_| WRITE_ERROR)?;
    let (_, root) = report_location(root).map_err(|_| WRITE_ERROR)?;
    // An absent root can still be created under another spelling on a case-insensitive host.
    let key = |p: PathBuf| PathBuf::from(folded(&p.to_string_lossy()));
    let inside = key(target).starts_with(key(root));
    if inside || !parent.is_dir() || paths.iter().any(|p| p.is_dir()) {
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

const LOCK: &str = ".keelume.lock";

pub(crate) fn run_lock(private: &Path, [entry, index]: [&Path; 2]) -> Result<fs::File, String> {
    // Git's absolute path can drop a missing component before ".." in the selected entry.
    if !entry.is_file() || !index.is_file() {
        return Err("the Git index cannot be copied".to_owned());
    }
    lock(private, false)
}

pub(crate) fn receipt_lock(root: &Path, index: [&Path; 2]) -> Result<fs::File, String> {
    // Opening follows a lock link and creates a missing file. It never truncates an existing one.
    let path = root.join(LOCK);
    if !path.exists() {
        let target = if path.is_symlink() {
            link_target(&path)?
        } else {
            path
        };
        IndexLocations::read(index)?.check(report_location(&target).map_err(|_| WRITE_ERROR)?)?;
    }
    lock(root, true)
}

/// Wait up to ten seconds for a root writer. A competing work tree run fails immediately.
/// The empty file stays in place. The lock lasts until the returned handle is dropped.
pub(crate) fn lock(root: &Path, wait: bool) -> Result<fs::File, String> {
    let file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(root.join(LOCK))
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

/// Writes each text and a final line break as its file, creating its directory when missing.
/// Every one is first written whole beside its file, under a name of this process, and renamed
/// once all are staged. Readers always see a whole file (STORE-04).
pub(crate) fn write(files: &[(PathBuf, String)]) -> Result<(), String> {
    let temporary = |path: &Path| path.with_added_extension(format!("{}.tmp", process::id()));
    let mut created = 0;
    let stage = |(path, text): &(PathBuf, String)| {
        path.parent().map_or(Ok(()), fs::create_dir_all)?;
        let mut file = fs::File::create_new(temporary(path))?;
        // Cleanup includes partial writes but never a name we failed to create.
        created += 1;
        file.write_all(format!("{text}\n").as_bytes())
    };
    let mut written = files.iter().try_for_each(stage);
    for (path, _) in &files[..created] {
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
