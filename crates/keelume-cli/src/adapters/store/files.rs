//! A governance root on disk: where it is, its records and `init`'s file. This is the only
//! module that asks the host about paths.

use super::decode::is_record;
use std::{
    fs,
    io::{ErrorKind, Write},
    path::{Path, PathBuf},
};

/// The existing directory from which Git places a root: the root itself, or for `init`, which
/// may create it, its nearest existing ancestor. `None` when there is none.
pub(crate) fn probe(root: &Path, init: bool) -> Option<PathBuf> {
    if !init {
        return root.is_dir().then(|| root.to_owned());
    }
    let root = std::path::absolute(root).ok()?;
    root.ancestors()
        .find(|dir| dir.is_dir())
        .map(Path::to_owned)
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
    let read = |path: String| match fs::read(root.join(&path)) {
        Ok(bytes) => Ok((path, bytes)),
        Err(_) => Err(format!("{path}: the file cannot be read")),
    };
    paths.into_iter().map(read).collect()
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
