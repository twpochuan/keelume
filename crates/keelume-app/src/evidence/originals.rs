//! Evidence source acquisition: fixed-candidate originals and live input bytes.
//! Application observes sources; the Evidence owner parses and judges its contract.
use crate::error::AppError;
use keelume_engine::evidence::live_policy::{EvidenceInputRootV1, input_root};
use keelume_engine::evidence::live_wire::{
    EvidenceInputBindingV1, EvidenceInputObservationV1, VerificationManifestV1,
};
use keelume_git::WorkspaceAuthority;
use keelume_model::{GitCommitId, RepoRelativePath, Sha256Digest};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{self, Read, Seek, SeekFrom},
    path::{Component, Path, PathBuf},
};

pub(crate) fn acquire_fixed_manifest(
    authority: &WorkspaceAuthority,
    submitted: &GitCommitId,
    path: &RepoRelativePath,
    expected: Option<&Sha256Digest>,
) -> Result<VerificationManifestV1, AppError> {
    let manifest_root = input_root(path)?;
    let mut reader = authority.read_fixed_candidate(submitted)?;
    let original = reader.read_path(path)?.ok_or_else(|| {
        AppError::cli(
            "evidence_manifest_missing",
            "manifest is absent from the Submitted candidate",
        )
    })?;
    if !matches!(original.mode, 0o100644 | 0o100755) {
        return Err(AppError::cli(
            "evidence_manifest_kind",
            "manifest must be a regular candidate blob",
        ));
    }
    let bytes = original.bytes.ok_or_else(|| {
        AppError::cli(
            "evidence_manifest_missing",
            "manifest bytes are unavailable",
        )
    })?;
    if manifest_root == EvidenceInputRootV1::CanonicalMaterials {
        let live = observe_input(authority, path.as_str());
        let expected = Sha256Digest::new(format!("sha256:{:x}", Sha256::digest(&bytes)))?;
        if live.error.is_some()
            || live.digest.as_ref() != Some(&expected)
            || live.byte_length != Some(bytes.len() as u64)
        {
            return Err(AppError::cli(
                "evidence_manifest_mismatch",
                "canonical material manifest differs from its Submitted blob or is unobserved",
            ));
        }
    }
    let manifest = VerificationManifestV1::from_json(&bytes)?;
    if expected.is_some_and(|expected| manifest.digest() != expected) {
        return Err(AppError::cli(
            "evidence_manifest_mismatch",
            "fixed manifest original differs from the requested digest",
        ));
    }
    let paths = manifest
        .read_set()
        .iter()
        .map(|input| {
            let path = RepoRelativePath::new(&input.path)?;
            input_root(&path)?;
            Ok(path)
        })
        .collect::<Result<Vec<_>, AppError>>()?;
    // Read only the declared fixed-candidate inputs; share immutable blobs
    // within this bounded group. Live/workset guards remain at their callers.
    let originals = reader.read_paths(&paths)?;
    for input in manifest.read_set() {
        let path = RepoRelativePath::new(&input.path)?;
        let original = originals
            .get(&path)
            .and_then(Option::as_ref)
            .ok_or_else(|| {
                AppError::cli(
                    "evidence_input_missing",
                    format!("{} is absent from the Submitted candidate", input.path),
                )
            })?;
        if !matches!(original.mode, 0o100644 | 0o100755) {
            return Err(AppError::cli(
                "evidence_input_kind",
                "declared input must be a regular candidate blob",
            ));
        }
        let bytes = original.bytes.as_ref().ok_or_else(|| {
            AppError::cli(
                "evidence_input_missing",
                "candidate input bytes are unavailable",
            )
        })?;
        let hash = Sha256Digest::new(format!("sha256:{:x}", Sha256::digest(bytes)))?;
        if hash != input.digest || bytes.len() as u64 != input.byte_length {
            return Err(AppError::cli(
                "evidence_input_mismatch",
                format!("{} differs from its fixed manifest declaration", input.path),
            ));
        }
    }
    reader.finish()?;
    Ok(manifest)
}

/// Observe each distinct declared path once at this safety point. No WorkPackage
/// obligations or Evidence applicability are reconstructed here. These are
/// endpoint observations, not proof against between-observation ABA changes.
pub(crate) fn observe_inputs(
    authority: &WorkspaceAuthority,
    inputs: &[EvidenceInputBindingV1],
) -> Vec<EvidenceInputObservationV1> {
    observe_input_paths(authority, inputs.iter().map(|row| row.path.as_str()))
        .into_values()
        .collect()
}

pub(crate) fn observe_input_paths<'a>(
    authority: &WorkspaceAuthority,
    paths: impl IntoIterator<Item = &'a str>,
) -> BTreeMap<&'a str, EvidenceInputObservationV1> {
    let mut observed = BTreeMap::new();
    for path in paths {
        observed
            .entry(path)
            .or_insert_with(|| observe_input(authority, path));
    }
    observed
}
pub(crate) fn observe_input(
    authority: &WorkspaceAuthority,
    path: &str,
) -> EvidenceInputObservationV1 {
    let mut observation = EvidenceInputObservationV1 {
        path: path.into(),
        digest: None,
        byte_length: None,
        error: None,
    };
    let result = (|| -> Result<(), AppError> {
        let relative = RepoRelativePath::new(path)?;
        let material = input_root(&relative)? == EvidenceInputRootV1::CanonicalMaterials;
        let actual = if material {
            authority.canonical_root().join(path)
        } else {
            relative_path(authority.implementation_root(), path)?
        };
        let open = || {
            if material {
                open_material_file(authority.canonical_root(), Path::new(path))
            } else {
                let mut options = OpenOptions::new();
                options.read(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
                }
                options
                    .open(&actual)
                    .map_err(|e| AppError::io("evidence_input_open", &actual, e))
            }
        };
        let mut file = open()?;
        let before = file
            .metadata()
            .map_err(|e| AppError::io("evidence_input_metadata", &actual, e))?;
        if !before.is_file() {
            return Err(observation_error("observed input is not a regular file"));
        }
        let (hash, length) =
            hash_file(&mut file).map_err(|e| AppError::io("evidence_input_read", &actual, e))?;
        observation.digest = Some(hash);
        observation.byte_length = Some(length);
        let after = if material {
            open()?.metadata()
        } else {
            fs::metadata(&actual)
        }
        .map_err(|e| AppError::io("evidence_input_after", &actual, e))?;
        if before.len() != after.len() || before.modified().ok() != after.modified().ok() {
            return Err(observation_error(
                "input metadata changed during observation",
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if before.dev() != after.dev() || before.ino() != after.ino() {
                return Err(observation_error(
                    "input identity changed during observation",
                ));
            }
        }
        Ok(())
    })();
    if let Err(error) = result {
        observation.error = Some(error.to_string());
    }
    observation
}

pub(crate) fn hash_file(file: &mut File) -> io::Result<(Sha256Digest, u64)> {
    let length = file.metadata()?.len();
    hash_file_at_length(file, length)
}
pub(crate) fn hash_file_at_length(
    file: &mut File,
    expected: u64,
) -> io::Result<(Sha256Digest, u64)> {
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() != expected {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "input is not a regular file",
        ));
    }
    let limit = expected
        .checked_add(1)
        .ok_or_else(|| io::Error::other("input length overflow"))?;
    file.seek(SeekFrom::Start(0))?;
    let mut reader = (&mut *file).take(limit);
    let mut hash = Sha256::new();
    let mut length = 0u64;
    let mut buffer = [0u8; 65536];
    loop {
        let count = reader.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        length += count as u64;
        hash.update(&buffer[..count]);
    }
    if length != expected || file.metadata()?.len() != expected {
        return Err(io::Error::other("input length changed during observation"));
    }
    Ok((
        Sha256Digest::new(format!("sha256:{:x}", hash.finalize())).expect("SHA256 encoding"),
        length,
    ))
}
pub(crate) fn relative_path(root: &Path, value: &str) -> Result<PathBuf, AppError> {
    let path = Path::new(value);
    if path.is_absolute()
        || path
            .components()
            .any(|c| !matches!(c, Component::Normal(_) | Component::CurDir))
    {
        return Err(observation_error(
            "execution paths must remain relative to the implementation root",
        ));
    }
    let root = fs::canonicalize(root).map_err(|e| AppError::io("evidence_root", root, e))?;
    let requested = root.join(path);
    let actual =
        fs::canonicalize(&requested).map_err(|e| AppError::io("evidence_path", &requested, e))?;
    if !actual.starts_with(&root) || actual.components().any(|c| c.as_os_str() == ".keelume") {
        return Err(observation_error(
            "execution input escapes the implementation or enters canonical metadata",
        ));
    }
    Ok(actual)
}

/// Open each canonical material ancestor relative to its checked descriptor.
/// Callers own namespace policy; this function only acquires physical facts.
#[cfg(unix)]
pub(crate) fn open_material_directory(root: &Path, relative: &Path) -> Result<File, AppError> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut directory = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(root)
        .map_err(|e| AppError::io("evidence_material_root", root, e))?;
    for component in relative.components() {
        let Component::Normal(name) = component else {
            return Err(observation_error(
                "material path contains a non-normal component",
            ));
        };
        directory = open_material_at(&directory, name, true)?;
    }
    Ok(directory)
}

#[cfg(unix)]
pub(crate) fn open_material_file(root: &Path, relative: &Path) -> Result<File, AppError> {
    let parent = relative
        .parent()
        .ok_or_else(|| observation_error("input lacks a parent"))?;
    let name = relative
        .file_name()
        .ok_or_else(|| observation_error("input lacks a name"))?;
    let directory = open_material_directory(root, parent)?;
    open_material_at(&directory, name, false)
}

#[cfg(unix)]
fn open_material_at(
    directory: &File,
    name: &std::ffi::OsStr,
    is_directory: bool,
) -> Result<File, AppError> {
    use std::os::{
        fd::{AsRawFd, FromRawFd},
        unix::ffi::OsStrExt,
    };
    let name = std::ffi::CString::new(name.as_bytes())
        .map_err(|_| observation_error("material name contains NUL"))?;
    let flags = libc::O_RDONLY
        | libc::O_NOFOLLOW
        | libc::O_NONBLOCK
        | libc::O_CLOEXEC
        | if is_directory { libc::O_DIRECTORY } else { 0 };
    let descriptor = unsafe { libc::openat(directory.as_raw_fd(), name.as_ptr(), flags) };
    if descriptor < 0 {
        let error = io::Error::last_os_error();
        let role = if is_directory {
            "directory component"
        } else {
            "final file"
        };
        return Err(observation_error(format!(
            "material {role} no-follow open failed: {error}"
        )));
    }
    Ok(unsafe { File::from_raw_fd(descriptor) })
}

#[cfg(not(unix))]
pub(crate) fn open_material_directory(_root: &Path, _relative: &Path) -> Result<File, AppError> {
    Err(observation_error(
        "material observation requires a supported Unix host",
    ))
}

#[cfg(not(unix))]
pub(crate) fn open_material_file(_root: &Path, _relative: &Path) -> Result<File, AppError> {
    Err(observation_error(
        "material observation requires a supported Unix host",
    ))
}

fn observation_error(detail: impl Into<String>) -> AppError {
    AppError::cli("evidence_execution", detail)
}
