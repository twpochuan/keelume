//! A governance root on disk: where it is, its records and `init`'s file, and the local file.
//! This is the only module that asks the host about paths.

use super::decode::{self, LOCAL, MAX_BYTES, is_record};
use std::{
    fs,
    io::{self, ErrorKind, Read, Write},
    path::{Path, PathBuf},
};

/// The existing entry from which Git places a root: the root itself, or for `init`, which may
/// create it, its nearest existing ancestor. `None` when there is none.
pub(crate) fn probe(root: &Path, init: bool) -> Option<PathBuf> {
    if !init {
        return root.is_dir().then(|| root.to_owned());
    }
    nearest(root)
}

/// The nearest of `path` and its ancestors that exists, though it be a dangling link.
fn nearest(path: &Path) -> Option<PathBuf> {
    let path = std::path::absolute(path).ok()?;
    let exists = |entry: &&Path| entry.symlink_metadata().is_ok();
    path.ancestors().find(exists).map(Path::to_owned)
}

/// Whether `path` lies in the work tree at `top` once the nearest existing entry of `path`,
/// itself included, is resolved through symbolic links; a dangling one leaves it (GEN-04,
/// STORE-02).
pub(crate) fn inside(path: &Path, top: &Path) -> bool {
    let path = nearest(path).and_then(|path| path.canonicalize().ok());
    match (path, top.canonicalize()) {
        (Some(path), Ok(top)) => path.starts_with(top),
        _ => false,
    }
}

/// Checks that each governance path of `file` stays in the work tree at `top` (STORE-02).
pub(crate) fn contained<'a>(
    top: &Path,
    file: &str,
    mut paths: impl Iterator<Item = &'a String>,
) -> Result<(), String> {
    // The lexical rule has refused `..` and absolute paths already, so only a link leads out.
    match paths.all(|path| inside(&top.join(path), top)) {
        true => Ok(()),
        false => Err(format!(
            "{file}: a governance path follows a symbolic link that does not resolve inside the \
             work tree"
        )),
    }
}

/// The bytes of a file, but never more than one past the most a record may hold, so that the
/// decoder refuses a larger file without it being read whole (STORE-01).
fn read(path: &Path) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    let limit = MAX_BYTES as u64 + 1;
    fs::File::open(path)?.take(limit).read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// The `ignore` paths of `.keelume-local.toml` at the work tree top, none without that file.
pub(crate) fn ignore(top: &Path) -> Result<Vec<String>, String> {
    let bytes = match read(&top.join(LOCAL)) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(_) => return Err(format!("{LOCAL}: the file cannot be read")),
    };
    let paths = decode::ignore(&bytes)?;
    contained(top, LOCAL, paths.iter())?;
    Ok(paths)
}

/// The record files of a root on disk, sorted by root-relative path.
pub(crate) fn records(root: &Path) -> Result<Vec<(String, Vec<u8>)>, String> {
    let mut paths = vec!["keelume.toml".to_owned()];
    for dir in ["invariants", "decisions"] {
        for entry in fs::read_dir(root.join(dir)).into_iter().flatten().flatten() {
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
