//! Explicit local inputs. No file is created or updated.

use super::decode::MAX_BYTES;
use std::fs::File;
use std::io::Read;
use std::path::Path;

fn read(path: &Path, limit: usize, oversized: &str) -> Result<Vec<u8>, String> {
    let error = "cannot read an evidence file";
    if !path.is_file() {
        return Err(error.into());
    }
    let mut bytes = Vec::new();
    File::open(path)
        .map_err(|_| error)?
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| error)?;
    if bytes.len() > limit {
        return Err(oversized.into());
    }
    Ok(bytes)
}

pub(crate) fn evidence(path: &Path) -> Result<Vec<u8>, String> {
    read(path, 16 * 1024 * 1024, "a native report exceeds 16 MiB")
}

pub(crate) fn map(path: &Path) -> Result<Vec<u8>, String> {
    read(path, MAX_BYTES, "the evidence map exceeds 4 MiB")
}
