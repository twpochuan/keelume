//! Filesystem identity facts, independent of locking or writes.

use std::{
    fs::{self, File},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};

use crate::error::{StoreError, StoreErrorCode};
use keelume_model::NG_AUTHORITY_OS_MISC_NAMES;

// These optional roots are emitted by the typed artifact codec. Admission
// checks their physical shape; a domain owner decides whether to consume them.
pub(crate) const OPTIONAL_ARTIFACT_ROOTS: [&str; 3] = ["plans", "surveys", "work_packages"];

#[derive(Clone, Copy, Default)]
pub(crate) struct LayoutWork {
    pub metadata_calls: u64,
    pub directory_reads: u64,
    pub directory_entries: u64,
}

thread_local! {
    static LAYOUT_WORK: std::cell::Cell<Option<LayoutWork>> = const { std::cell::Cell::new(None) };
}

pub(crate) fn start_layout_observation() -> bool {
    LAYOUT_WORK.with(|slot| {
        if slot.get().is_some() {
            return false;
        }
        slot.set(Some(LayoutWork::default()));
        true
    })
}

pub(crate) fn layout_observation() -> LayoutWork {
    LAYOUT_WORK.with(|slot| slot.get().unwrap_or_default())
}

pub(crate) fn stop_layout_observation() {
    LAYOUT_WORK.with(|slot| slot.set(None));
}

pub(crate) fn observed_metadata(path: &Path) -> std::io::Result<std::fs::Metadata> {
    LAYOUT_WORK.with(|slot| {
        if let Some(mut work) = slot.get() {
            work.metadata_calls += 1;
            slot.set(Some(work));
        }
    });
    fs::symlink_metadata(path)
}

pub(crate) fn observed_read_dir(path: &Path) -> std::io::Result<Vec<std::fs::DirEntry>> {
    LAYOUT_WORK.with(|slot| {
        if let Some(mut work) = slot.get() {
            work.directory_reads += 1;
            slot.set(Some(work));
        }
    });
    let mut entries = Vec::new();
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        LAYOUT_WORK.with(|slot| {
            if let Some(mut work) = slot.get() {
                work.directory_entries += 1;
                slot.set(Some(work));
            }
        });
        entries.push(entry);
    }
    Ok(entries)
}

/// Device/inode identity of the stable `.keelume` authority directory.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct RootLockIdentity {
    pub st_dev: u64,
    pub st_ino: u64,
}

pub(crate) fn path_identity(path: &Path) -> Result<RootLockIdentity, StoreError> {
    let metadata = observed_metadata(path).map_err(|error| StoreError::io(path, error))?;
    if !metadata.is_dir() {
        return Err(StoreError::at_path(
            StoreErrorCode::AlreadyInitializedDifferently,
            path,
            "authority root is not a directory",
        ));
    }
    Ok(RootLockIdentity {
        st_dev: metadata.dev(),
        st_ino: metadata.ino(),
    })
}

pub(crate) fn open_directory_nofollow(path: &Path) -> Result<File, StoreError> {
    fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|error| StoreError::io(path, error))
}

/// Ordinary admission checks the scaffold and traversed components only.
/// Current dependencies are opened descriptor-relative with no-follow by Store.
/// Retired historical artifact descendants are not ordinary dependencies.
pub(crate) fn validate_authority_layout(authority: &Path) -> Result<(), StoreError> {
    path_identity(authority)?;
    let legacy = observed_metadata(&authority.join("events.jsonl"));
    let segmented = observed_metadata(&authority.join("segments-v1"));
    // Git omits empty directories. Only the segmented provider can omit this
    // unused artifact root; legacy replay still requires its original scaffold.
    let segmented_layout = matches!((&legacy, &segmented), (Err(absent), Ok(directory))
        if absent.kind() == std::io::ErrorKind::NotFound && directory.is_dir());
    for (name, directory) in [
        ("project.md", false),
        (".gitignore", false),
        ("artifacts", true),
    ]
    .into_iter()
    .filter(|(name, _)| *name != "artifacts" || !segmented_layout)
    {
        let path = authority.join(name);
        let metadata = observed_metadata(&path).map_err(|error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                StoreError::at_path(
                    StoreErrorCode::RecoveryRequired,
                    &path,
                    "present authority has an incomplete canonical scaffold",
                )
            } else {
                StoreError::io(&path, error)
            }
        })?;
        if if directory {
            !metadata.is_dir()
        } else {
            !metadata.is_file()
        } {
            return Err(StoreError::at_path(
                StoreErrorCode::AlreadyInitializedDifferently,
                path,
                "canonical authority component has an unsupported entry type",
            ));
        }
    }
    match (&legacy, &segmented) {
        (Ok(file), Err(absent))
            if file.is_file() && absent.kind() == std::io::ErrorKind::NotFound => {}
        (Err(absent), Ok(directory))
            if absent.kind() == std::io::ErrorKind::NotFound && directory.is_dir() => {}
        (Err(error), _) if error.kind() != std::io::ErrorKind::NotFound => {
            return Err(StoreError::io(
                authority.join("events.jsonl"),
                std::io::Error::new(error.kind(), error.to_string()),
            ));
        }
        (_, Err(error)) if error.kind() != std::io::ErrorKind::NotFound => {
            return Err(StoreError::io(
                authority.join("segments-v1"),
                std::io::Error::new(error.kind(), error.to_string()),
            ));
        }
        _ => {
            return Err(StoreError::at_path(
                StoreErrorCode::RecoveryRequired,
                authority,
                "authority must have exactly one regular legacy ledger or segmented current layout",
            ));
        }
    }
    for entry in observed_read_dir(authority).map_err(|error| StoreError::io(authority, error))? {
        if !matches!(
            entry.file_name().to_str(),
            Some(
                "project.md"
                    | "events.jsonl"
                    | ".gitignore"
                    | "artifacts"
                    | ".runtime"
                    | "current-v2"
                    | "current-v3"
                    | "content-v1"
                    | "segments-v1"
                    | "materials"
            )
        ) && !entry
            .file_name()
            .to_str()
            .is_some_and(|name| OPTIONAL_ARTIFACT_ROOTS.contains(&name))
        {
            // The required scaffold above is never inferred from filtered
            // entries. Only a confirmed regular file gets this narrow exception.
            if entry
                .file_name()
                .to_str()
                .is_some_and(|name| NG_AUTHORITY_OS_MISC_NAMES.contains(&name))
            {
                let path = entry.path();
                let metadata =
                    observed_metadata(&path).map_err(|error| StoreError::io(&path, error))?;
                if metadata.is_file() {
                    continue;
                }
            }
            return Err(StoreError::at_path(
                StoreErrorCode::AlreadyInitializedDifferently,
                entry.path(),
                "unknown canonical scaffold component",
            ));
        }
    }
    for relative in [
        "artifacts",
        ".runtime",
        ".runtime/publish",
        "current-v2",
        "current-v3",
        "content-v1",
        "segments-v1",
    ]
    .into_iter()
    .chain(OPTIONAL_ARTIFACT_ROOTS)
    {
        let path = authority.join(relative);
        match observed_metadata(&path) {
            Ok(metadata) if metadata.is_dir() => {}
            Ok(_) => {
                return Err(StoreError::at_path(
                    StoreErrorCode::AlreadyInitializedDifferently,
                    path,
                    "optional canonical directory component is not a real directory",
                ));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(StoreError::io(path, error)),
        }
    }
    match observed_metadata(&authority.join("materials")) {
        Ok(_) => validate_materials_layout(authority)?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(StoreError::io(authority.join("materials"), error)),
    }
    Ok(())
}

pub(crate) fn validate_authority_tree(authority: &Path) -> Result<(), StoreError> {
    validate_authority_layout(authority)?;
    validate_descendants(authority, true)
}

fn validate_descendants(directory: &Path, authority_root: bool) -> Result<(), StoreError> {
    for entry in observed_read_dir(directory).map_err(|error| StoreError::io(directory, error))? {
        let path = entry.path();
        if authority_root && entry.file_name() == "materials" {
            continue;
        }
        let metadata = observed_metadata(&path).map_err(|error| StoreError::io(&path, error))?;
        if metadata.is_dir() {
            validate_descendants(&path, false)?;
        } else if !metadata.is_file() {
            return Err(StoreError::at_path(
                StoreErrorCode::AlreadyInitializedDifferently,
                path,
                "authority descendants must be regular files or real directories, never symlinks",
            ));
        }
    }
    Ok(())
}

pub(crate) fn file_identity(file: &File) -> Result<RootLockIdentity, StoreError> {
    let metadata = file
        .metadata()
        .map_err(|error| StoreError::new(StoreErrorCode::Io, error.to_string()))?;
    Ok(RootLockIdentity {
        st_dev: metadata.dev(),
        st_ino: metadata.ino(),
    })
}

/// Physical shape of the managed root. CompleteAuthority still requires the
/// normal canonical reader to qualify its Project, generation and owner state.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ManagedRootStateV1 {
    Absent,
    Empty,
    MaterialsOnly,
    CompleteAuthority,
    Fragment,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct ManagedRootObservationV1 {
    pub root_identity: keelume_model::workspace::FileIdentity,
    pub managed_identity: Option<keelume_model::workspace::FileIdentity>,
    pub materials_identity: Option<keelume_model::workspace::FileIdentity>,
    pub state: ManagedRootStateV1,
    pub legacy_root_present: bool,
}

pub fn observe_managed_root(root: &Path) -> Result<ManagedRootObservationV1, StoreError> {
    let directory = open_directory_nofollow(root)?;
    let expected = file_identity(&directory)?;
    let observation = observe_managed_root_at(root, &directory)?;
    if path_identity(root)? != expected {
        return Err(StoreError::at_path(
            StoreErrorCode::ReadSourceChanged,
            root,
            "canonical root changed during managed-root observation",
        ));
    }
    Ok(observation)
}

pub(crate) fn observe_managed_root_at(
    root: &Path,
    directory: &File,
) -> Result<ManagedRootObservationV1, StoreError> {
    use keelume_model::workspace::FileIdentity;
    let identity = file_identity(directory)?;
    let legacy_root_present = entry_stat(directory, ".cpb".as_ref(), root)?.is_some();
    let managed = entry_stat(directory, ".keelume".as_ref(), root)?;
    let mut result = ManagedRootObservationV1 {
        root_identity: FileIdentity {
            device: identity.st_dev,
            inode: identity.st_ino,
        },
        managed_identity: managed.as_ref().map(|stat| FileIdentity {
            device: stat.st_dev as u64,
            inode: stat.st_ino as u64,
        }),
        materials_identity: None,
        state: ManagedRootStateV1::Absent,
        legacy_root_present,
    };
    let Some(managed) = managed else {
        return Ok(result);
    };
    result.state = ManagedRootStateV1::Fragment;
    if managed.st_mode & libc::S_IFMT != libc::S_IFDIR {
        return Ok(result);
    }
    let path = root.join(".keelume");
    let authority = open_directory_at(directory, ".keelume".as_ref(), &path)?;
    let actual = file_identity(&authority)?;
    if actual.st_dev != managed.st_dev as u64 || actual.st_ino != managed.st_ino as u64 {
        return Err(StoreError::at_path(
            StoreErrorCode::ReadSourceChanged,
            &path,
            "managed root changed during classification",
        ));
    }
    let materials_entry = entry_stat(&authority, "materials".as_ref(), &path)?;
    result.materials_identity = materials_entry
        .as_ref()
        .filter(|stat| stat.st_mode & libc::S_IFMT == libc::S_IFDIR)
        .map(|stat| FileIdentity {
            device: stat.st_dev as u64,
            inode: stat.st_ino as u64,
        });
    let names = directory_names(&authority, &path)?;
    if names.is_empty() {
        result.state = ManagedRootStateV1::Empty;
    } else if names.len() == 1 && names[0] == "materials" {
        match validate_materials_layout(&path) {
            Ok(()) => result.state = ManagedRootStateV1::MaterialsOnly,
            Err(error) if error.code == StoreErrorCode::AlreadyInitializedDifferently => {}
            Err(error) => return Err(error),
        }
    } else {
        match validate_authority_layout(&path) {
            Ok(()) => result.state = ManagedRootStateV1::CompleteAuthority,
            Err(error)
                if matches!(
                    error.code,
                    StoreErrorCode::AlreadyInitializedDifferently
                        | StoreErrorCode::RecoveryRequired
                ) => {}
            Err(error) => return Err(error),
        }
    }
    let current_materials = entry_stat(&authority, "materials".as_ref(), &path)?;
    let entry_identity = |entry: &Option<libc::stat>| {
        entry.as_ref().map(|stat| {
            (
                stat.st_mode & libc::S_IFMT,
                stat.st_dev as u64,
                stat.st_ino as u64,
            )
        })
    };
    if entry_identity(&materials_entry) != entry_identity(&current_materials) {
        return Err(StoreError::at_path(
            StoreErrorCode::ReadSourceChanged,
            path.join("materials"),
            "materials root identity changed during classification",
        ));
    }
    if path_identity(&path)? != actual {
        return Err(StoreError::at_path(
            StoreErrorCode::ReadSourceChanged,
            path,
            "managed root identity changed during classification",
        ));
    }
    Ok(result)
}

fn validate_materials_layout(authority: &Path) -> Result<(), StoreError> {
    let path = authority.join("materials");
    if !observed_metadata(&path)
        .map_err(|error| StoreError::io(&path, error))?
        .is_dir()
    {
        return Err(StoreError::at_path(
            StoreErrorCode::AlreadyInitializedDifferently,
            &path,
            "materials root is not a real directory",
        ));
    }
    let directory = open_directory_nofollow(&path)?;
    validate_materials_directory(&directory, &path)
}

pub(crate) fn validate_materials_directory(
    directory: &File,
    path: &Path,
) -> Result<(), StoreError> {
    for name in directory_names(directory, path)? {
        let expected_directory = match name.to_str() {
            Some("preferences.toml") => false,
            Some("work" | "reports" | "drafts" | "evidence" | "operations") => true,
            _ => {
                return Err(StoreError::at_path(
                    StoreErrorCode::AlreadyInitializedDifferently,
                    path.join(name),
                    "unknown direct materials component",
                ));
            }
        };
        let stat = entry_stat(directory, &name, path)?.ok_or_else(|| {
            StoreError::at_path(
                StoreErrorCode::ReadSourceChanged,
                path.join(&name),
                "materials entry disappeared during classification",
            )
        })?;
        let expected_kind = if expected_directory {
            libc::S_IFDIR
        } else {
            libc::S_IFREG
        };
        if stat.st_mode & libc::S_IFMT != expected_kind {
            return Err(StoreError::at_path(
                StoreErrorCode::AlreadyInitializedDifferently,
                path.join(name),
                "materials component has an unsupported physical type",
            ));
        }
    }
    Ok(())
}

pub(crate) fn open_directory_at(
    parent: &File,
    name: &std::ffi::OsStr,
    path: &Path,
) -> Result<File, StoreError> {
    use std::os::fd::{AsRawFd, FromRawFd};
    let name = std::ffi::CString::new(name.as_encoded_bytes()).map_err(|_| {
        StoreError::at_path(
            StoreErrorCode::ReadSourceChanged,
            path,
            "directory component contains NUL",
        )
    })?;
    // SAFETY: parent and the terminated single component remain live.
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(StoreError::io(path, std::io::Error::last_os_error()));
    }
    // SAFETY: openat returned a fresh owned descriptor.
    Ok(unsafe { File::from_raw_fd(fd) })
}

pub(crate) fn entry_stat(
    parent: &File,
    name: &std::ffi::OsStr,
    path: &Path,
) -> Result<Option<libc::stat>, StoreError> {
    use std::os::fd::AsRawFd;
    let name = std::ffi::CString::new(name.as_encoded_bytes()).map_err(|_| {
        StoreError::at_path(
            StoreErrorCode::ReadSourceChanged,
            path,
            "entry component contains NUL",
        )
    })?;
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: descriptor and name remain live; stat points to writable storage.
    if unsafe {
        libc::fstatat(
            parent.as_raw_fd(),
            name.as_ptr(),
            stat.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::NotFound {
            return Ok(None);
        }
        return Err(StoreError::io(path, error));
    }
    // SAFETY: successful fstatat initialized the complete structure.
    Ok(Some(unsafe { stat.assume_init() }))
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
pub(crate) fn directory_names(
    directory: &File,
    path: &Path,
) -> Result<Vec<std::ffi::OsString>, StoreError> {
    use std::os::{
        fd::{FromRawFd, IntoRawFd},
        unix::ffi::OsStringExt,
    };
    let descriptor = open_directory_at(directory, ".".as_ref(), path)?.into_raw_fd();
    // SAFETY: fdopendir takes ownership on success only.
    let raw = unsafe { libc::fdopendir(descriptor) };
    if raw.is_null() {
        let error = std::io::Error::last_os_error();
        // SAFETY: failed fdopendir left the descriptor owned by this function.
        drop(unsafe { File::from_raw_fd(descriptor) });
        return Err(StoreError::io(path, error));
    }
    struct Stream(*mut libc::DIR);
    impl Drop for Stream {
        fn drop(&mut self) {
            // SAFETY: this guard uniquely owns the directory stream.
            unsafe {
                libc::closedir(self.0);
            }
        }
    }
    let stream = Stream(raw);
    let mut names = Vec::new();
    loop {
        #[cfg(target_os = "macos")]
        let errno = unsafe { libc::__error() };
        #[cfg(target_os = "linux")]
        let errno = unsafe { libc::__errno_location() };
        // SAFETY: errno is thread-local and this stream is exclusively owned.
        let entry = unsafe {
            *errno = 0;
            libc::readdir(stream.0)
        };
        if entry.is_null() {
            // SAFETY: errno remains valid on this thread.
            let code = unsafe { *errno };
            if code != 0 {
                return Err(StoreError::io(
                    path,
                    std::io::Error::from_raw_os_error(code),
                ));
            }
            names.sort();
            return Ok(names);
        }
        // SAFETY: successful readdir supplied a terminated name used before its next call.
        let bytes = unsafe { std::ffi::CStr::from_ptr((*entry).d_name.as_ptr()) }.to_bytes();
        if bytes != b"." && bytes != b".." {
            names.push(std::ffi::OsString::from_vec(bytes.to_vec()));
        }
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub(crate) fn directory_names(
    _directory: &File,
    path: &Path,
) -> Result<Vec<std::ffi::OsString>, StoreError> {
    Err(StoreError::at_path(
        StoreErrorCode::Io,
        path,
        "descriptor-relative enumeration requires macOS or Linux",
    ))
}

/// Presence only for bootstrap defaults. Existing preference bytes and opaque
/// metadata belong to the separate preference consumer and its diagnostics.
pub(crate) fn preferences_present_at(root: &Path, directory: &File) -> Result<bool, StoreError> {
    let authority_path = root.join(".keelume");
    let Some(authority_stat) = entry_stat(directory, ".keelume".as_ref(), &authority_path)? else {
        return Ok(false);
    };
    if authority_stat.st_mode & libc::S_IFMT != libc::S_IFDIR {
        return Err(StoreError::at_path(
            StoreErrorCode::AlreadyInitializedDifferently,
            &authority_path,
            "preferences ancestor is not a real managed directory",
        ));
    }
    let authority = open_directory_at(directory, ".keelume".as_ref(), &authority_path)?;
    let authority_identity = RootLockIdentity {
        st_dev: authority_stat.st_dev as u64,
        st_ino: authority_stat.st_ino as u64,
    };
    if file_identity(&authority)? != authority_identity {
        return Err(StoreError::at_path(
            StoreErrorCode::ReadSourceChanged,
            &authority_path,
            "preferences managed ancestor changed during presence observation",
        ));
    }
    let materials_path = authority_path.join("materials");
    let materials_stat = entry_stat(&authority, "materials".as_ref(), &materials_path)?;
    let mut present = false;
    if let Some(materials_stat) = &materials_stat {
        if materials_stat.st_mode & libc::S_IFMT != libc::S_IFDIR {
            return Err(StoreError::at_path(
                StoreErrorCode::AlreadyInitializedDifferently,
                &materials_path,
                "preferences materials ancestor is not a real directory",
            ));
        }
        let materials = open_directory_at(&authority, "materials".as_ref(), &materials_path)?;
        let expected = RootLockIdentity {
            st_dev: materials_stat.st_dev as u64,
            st_ino: materials_stat.st_ino as u64,
        };
        if file_identity(&materials)? != expected {
            return Err(StoreError::at_path(
                StoreErrorCode::ReadSourceChanged,
                &materials_path,
                "preferences materials ancestor changed during presence observation",
            ));
        }
        let path = materials_path.join("preferences.toml");
        if let Some(preferences) = entry_stat(&materials, "preferences.toml".as_ref(), &path)? {
            if preferences.st_mode & libc::S_IFMT != libc::S_IFREG {
                return Err(StoreError::at_path(
                    StoreErrorCode::AlreadyInitializedDifferently,
                    path,
                    "preferences entry is not a regular file",
                ));
            }
            present = true;
        }
    }
    let current_authority = entry_stat(directory, ".keelume".as_ref(), &authority_path)?;
    let current_materials = entry_stat(&authority, "materials".as_ref(), &materials_path)?;
    let signature = |value: &Option<libc::stat>| {
        value.as_ref().map(|stat| {
            (
                stat.st_mode & libc::S_IFMT,
                stat.st_dev as u64,
                stat.st_ino as u64,
            )
        })
    };
    if signature(&current_authority) != signature(&Some(authority_stat))
        || signature(&current_materials) != signature(&materials_stat)
    {
        return Err(StoreError::at_path(
            StoreErrorCode::ReadSourceChanged,
            materials_path,
            "preferences ancestors changed during presence observation",
        ));
    }
    Ok(present)
}

/// Read only the fixed preferences material for advisory consumers. Parsing and
/// preference diagnostics remain with the caller; this reader creates no entry.
pub fn read_preferences(
    root: &Path,
    expected_root: keelume_model::workspace::FileIdentity,
) -> Result<Option<Vec<u8>>, StoreError> {
    use std::{
        io::Read,
        os::fd::{AsRawFd, FromRawFd},
    };
    let root_file = open_directory_nofollow(root)?;
    let root_identity = file_identity(&root_file)?;
    if (root_identity.st_dev, root_identity.st_ino) != (expected_root.device, expected_root.inode) {
        return Err(StoreError::at_path(
            StoreErrorCode::ReadSourceChanged,
            root,
            "preferences root differs from the physical root observation",
        ));
    }
    let mut directories = vec![(root.to_owned(), root_file, root_identity)];
    let mut missing = None;
    for name in [".keelume", "materials"] {
        let parent_index = directories.len() - 1;
        let (parent_path, parent, _) = &directories[parent_index];
        let path = parent_path.join(name);
        let Some(observed) = entry_stat(parent, name.as_ref(), &path)? else {
            missing = Some((parent_index, name));
            break;
        };
        if observed.st_mode & libc::S_IFMT != libc::S_IFDIR {
            return Err(StoreError::at_path(
                StoreErrorCode::AlreadyInitializedDifferently,
                path,
                "preferences ancestor is not a real directory",
            ));
        }
        let directory = open_directory_at(parent, name.as_ref(), &path)?;
        let identity = file_identity(&directory)?;
        if (identity.st_dev, identity.st_ino) != (observed.st_dev as u64, observed.st_ino as u64) {
            return Err(StoreError::at_path(
                StoreErrorCode::ReadSourceChanged,
                path,
                "preferences ancestor changed during acquisition",
            ));
        }
        directories.push((path, directory, identity));
    }
    let mut bytes = None;
    if missing.is_none() {
        let parent_index = directories.len() - 1;
        let (parent_path, parent, _) = &directories[parent_index];
        let path = parent_path.join("preferences.toml");
        match entry_stat(parent, "preferences.toml".as_ref(), &path)? {
            None => missing = Some((parent_index, "preferences.toml")),
            Some(observed) => {
                if observed.st_mode & libc::S_IFMT != libc::S_IFREG || observed.st_nlink != 1 {
                    return Err(StoreError::at_path(
                        StoreErrorCode::AlreadyInitializedDifferently,
                        path,
                        "preferences read requires a regular single-link file",
                    ));
                }
                // SAFETY: the retained parent and fixed terminated component are live.
                let fd = unsafe {
                    libc::openat(
                        parent.as_raw_fd(),
                        c"preferences.toml".as_ptr(),
                        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
                    )
                };
                if fd < 0 {
                    return Err(StoreError::io(&path, std::io::Error::last_os_error()));
                }
                // SAFETY: successful openat returned a new owned descriptor.
                let mut file = unsafe { File::from_raw_fd(fd) };
                let before = file
                    .metadata()
                    .map_err(|error| StoreError::io(&path, error))?;
                if !before.is_file()
                    || before.nlink() != 1
                    || (before.dev(), before.ino())
                        != (observed.st_dev as u64, observed.st_ino as u64)
                {
                    return Err(StoreError::at_path(
                        StoreErrorCode::ReadSourceChanged,
                        path,
                        "preferences entry changed before reading",
                    ));
                }
                let mut content = Vec::new();
                file.read_to_end(&mut content)
                    .map_err(|error| StoreError::io(&path, error))?;
                let after = file
                    .metadata()
                    .map_err(|error| StoreError::io(&path, error))?;
                let stamp = |metadata: &std::fs::Metadata| {
                    (
                        metadata.dev(),
                        metadata.ino(),
                        metadata.len(),
                        metadata.mtime(),
                        metadata.mtime_nsec(),
                        metadata.ctime(),
                        metadata.ctime_nsec(),
                        metadata.mode(),
                        metadata.uid(),
                        metadata.gid(),
                        metadata.nlink(),
                    )
                };
                let current = entry_stat(parent, "preferences.toml".as_ref(), &path)?;
                if stamp(&before) != stamp(&after)
                    || current.is_none_or(|current| {
                        current.st_mode & libc::S_IFMT != libc::S_IFREG
                            || current.st_nlink != 1
                            || (current.st_dev as u64, current.st_ino as u64)
                                != (before.dev(), before.ino())
                    })
                {
                    return Err(StoreError::at_path(
                        StoreErrorCode::ReadSourceChanged,
                        path,
                        "preferences content or entry identity changed while reading",
                    ));
                }
                bytes = Some(content);
            }
        }
    }
    for pair in directories.windows(2) {
        let (path, directory, expected) = &pair[1];
        let current = entry_stat(
            &pair[0].1,
            path.file_name().expect("fixed preferences ancestor"),
            path,
        )?;
        if file_identity(directory)? != *expected
            || current.is_none_or(|current| {
                current.st_mode & libc::S_IFMT != libc::S_IFDIR
                    || (current.st_dev as u64, current.st_ino as u64)
                        != (expected.st_dev, expected.st_ino)
            })
        {
            return Err(StoreError::at_path(
                StoreErrorCode::ReadSourceChanged,
                path,
                "preferences ancestor changed after reading",
            ));
        }
    }
    if let Some((parent_index, name)) = missing {
        let (parent_path, parent, _) = &directories[parent_index];
        let path = parent_path.join(name);
        if entry_stat(parent, name.as_ref(), &path)?.is_some() {
            return Err(StoreError::at_path(
                StoreErrorCode::ReadSourceChanged,
                path,
                "missing preferences component appeared during observation",
            ));
        }
    }
    if path_identity(root)? != root_identity {
        return Err(StoreError::at_path(
            StoreErrorCode::ReadSourceChanged,
            root,
            "preferences root path changed after reading",
        ));
    }
    Ok(bytes)
}
