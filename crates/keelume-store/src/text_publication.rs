//! Physical publication for the two named text consumers. Policy and current
//! authorization remain with Engine and its Application callers.

use std::{
    collections::BTreeMap,
    ffi::{CString, OsStr},
    fs::{File, Metadata},
    io::{Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::MetadataExt,
    },
    path::{Path, PathBuf},
};

use crate::digest::sha256 as digest;
use keelume_model::{
    RepoRelativePath, Sha256Digest,
    canonical::{canonicalize_json_value_v1, parse_json_strict},
    materials::{
        TextPublicationCleanupSafetyV1, TextPublicationDiscardEffectV1,
        TextPublicationDiscardFactsV1, TextPublicationEffectV1, TextPublicationFactsV1,
        TextPublicationFootprintV1, TextPublicationOwnerV1,
    },
    workspace::{
        FileIdentity, TextContentFactsV1, TextFileStampV1, TextTargetFactsV1, TextTargetStateV1,
    },
};
use serde::Serialize;
use serde_json::{Value, json};

use crate::{
    StoreError, StoreErrorCode,
    identity::{directory_names, entry_stat, open_directory_at, open_directory_nofollow},
    lock::{CanonicalRootGuard, ImplementationRootGuard},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TextPublicationStateV1 {
    Before,
    After,
    Third,
    Stage,
    InFlight,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TextPublicationStageV1 {
    Observe,
    ValidateEffect,
    CreateDirectories,
    CreateReservation,
    ValidatePrivacy,
    WriteOwner,
    WriteResult,
    PreserveMetadata,
    SyncResult,
    Revalidate,
    Publish,
    SyncDestination,
    SyncSource,
    Cleanup,
}

#[derive(Debug, thiserror::Error)]
#[error("text publication {stage:?} ({state:?}): {source}")]
pub struct TextPublicationError {
    pub stage: TextPublicationStageV1,
    pub state: TextPublicationStateV1,
    #[source]
    pub source: StoreError,
}

fn failure(
    stage: TextPublicationStageV1,
    state: TextPublicationStateV1,
    source: StoreError,
) -> TextPublicationError {
    TextPublicationError {
        stage,
        state,
        source,
    }
}
fn changed(path: &Path, detail: &str) -> StoreError {
    StoreError::at_path(StoreErrorCode::ReadSourceChanged, path, detail)
}
fn unsupported(path: &Path, detail: &str) -> StoreError {
    StoreError::at_path(StoreErrorCode::Io, path, detail)
}
fn canonical(value: &impl Serialize) -> Result<Vec<u8>, StoreError> {
    let value = serde_json::to_value(value).map_err(|error| {
        StoreError::new(StoreErrorCode::InvalidCanonicalPayload, error.to_string())
    })?;
    canonicalize_json_value_v1(&value).map_err(|error| {
        StoreError::new(StoreErrorCode::InvalidCanonicalPayload, error.to_string())
    })
}
fn identity(metadata: &Metadata) -> FileIdentity {
    FileIdentity {
        device: metadata.dev(),
        inode: metadata.ino(),
    }
}
fn stamp(metadata: &Metadata) -> TextFileStampV1 {
    TextFileStampV1 {
        identity: identity(metadata),
        byte_length: metadata.len(),
        mode: metadata.mode() & 0o7777,
        owner: metadata.uid(),
        group: metadata.gid(),
        links: metadata.nlink(),
        modified: (metadata.mtime(), metadata.mtime_nsec()),
        changed: (metadata.ctime(), metadata.ctime_nsec()),
    }
}
fn content(bytes: &[u8]) -> TextContentFactsV1 {
    TextContentFactsV1 {
        sha256: digest(bytes),
        byte_length: bytes.len() as u64,
        utf8: std::str::from_utf8(bytes).is_ok(),
        nul_free: !bytes.contains(&0),
    }
}
fn component(name: &OsStr, path: &Path) -> Result<CString, StoreError> {
    CString::new(name.as_encoded_bytes()).map_err(|_| changed(path, "entry component contains NUL"))
}
fn open_file(parent: &File, name: &OsStr, path: &Path, flags: i32) -> Result<File, StoreError> {
    let name = component(name, path)?;
    // SAFETY: descriptor and single terminated component remain live.
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
            0o600,
        )
    };
    if fd < 0 {
        return Err(StoreError::io(path, std::io::Error::last_os_error()));
    }
    // SAFETY: openat returned a fresh owned descriptor.
    let file = unsafe { File::from_raw_fd(fd) };
    let metadata = file
        .metadata()
        .map_err(|error| StoreError::io(path, error))?;
    if !metadata.is_file() || metadata.nlink() != 1 {
        return Err(changed(
            path,
            "text publication requires a regular single-link file",
        ));
    }
    Ok(file)
}

struct DirectoryBinding {
    relative: PathBuf,
    parent: usize,
    file: File,
    identity: FileIdentity,
}

struct DirectoryCreationError {
    first_mkdir_denied: bool,
    source: StoreError,
}

impl From<StoreError> for DirectoryCreationError {
    fn from(source: StoreError) -> Self {
        Self {
            first_mkdir_denied: false,
            source,
        }
    }
}

fn mkdir_denied(error: &std::io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(libc::EACCES | libc::EPERM | libc::EROFS)
    )
}

struct TextDirectories {
    root_path: PathBuf,
    bindings: Vec<DirectoryBinding>,
    by_path: BTreeMap<PathBuf, usize>,
}

impl TextDirectories {
    fn open(root: &Path, expected: FileIdentity) -> Result<Self, StoreError> {
        let file = open_directory_nofollow(root)?;
        let metadata = file
            .metadata()
            .map_err(|error| StoreError::io(root, error))?;
        if identity(&metadata) != expected {
            return Err(changed(
                root,
                "target root differs from physical root facts",
            ));
        }
        Ok(Self {
            root_path: root.to_owned(),
            bindings: vec![DirectoryBinding {
                relative: PathBuf::new(),
                parent: 0,
                file,
                identity: expected,
            }],
            by_path: BTreeMap::from([(PathBuf::new(), 0)]),
        })
    }

    fn observe_parent(
        &mut self,
        relative: &Path,
        missing: &mut BTreeMap<PathBuf, RepoRelativePath>,
    ) -> Result<(), StoreError> {
        let mut current = PathBuf::new();
        let mut absent = false;
        for part in relative.components() {
            let std::path::Component::Normal(name) = part else {
                return Err(changed(relative, "text path has a non-normal component"));
            };
            let parent = current.clone();
            current.push(name);
            if self.by_path.contains_key(&current) {
                continue;
            }
            let path = self.root_path.join(&current);
            if absent || missing.contains_key(&current) {
                absent = true;
                missing.insert(
                    current.clone(),
                    RepoRelativePath::new(current.to_string_lossy().into_owned())
                        .map_err(|error| changed(&path, &error.to_string()))?,
                );
                continue;
            }
            let parent = self.by_path[&parent];
            let Some(stat) = entry_stat(&self.bindings[parent].file, name, &path)? else {
                absent = true;
                missing.insert(
                    current.clone(),
                    RepoRelativePath::new(current.to_string_lossy().into_owned())
                        .map_err(|error| changed(&path, &error.to_string()))?,
                );
                continue;
            };
            if stat.st_mode & libc::S_IFMT != libc::S_IFDIR {
                return Err(changed(&path, "text ancestor is not a real directory"));
            }
            let file = open_directory_at(&self.bindings[parent].file, name, &path)?;
            let metadata = file
                .metadata()
                .map_err(|error| StoreError::io(&path, error))?;
            let expected = FileIdentity {
                device: stat.st_dev as u64,
                inode: stat.st_ino as u64,
            };
            if identity(&metadata) != expected {
                return Err(changed(&path, "text ancestor changed during observation"));
            }
            self.by_path.insert(current.clone(), self.bindings.len());
            self.bindings.push(DirectoryBinding {
                relative: current.clone(),
                parent,
                file,
                identity: expected,
            });
        }
        Ok(())
    }

    fn revalidate(&self) -> Result<(), StoreError> {
        let root = open_directory_nofollow(&self.root_path)?;
        if identity(
            &root
                .metadata()
                .map_err(|error| StoreError::io(&self.root_path, error))?,
        ) != self.bindings[0].identity
        {
            return Err(changed(&self.root_path, "target root path changed"));
        }
        for binding in &self.bindings[1..] {
            let path = self.root_path.join(&binding.relative);
            let name = binding.relative.file_name().expect("non-root binding");
            let stat = entry_stat(&self.bindings[binding.parent].file, name, &path)?
                .ok_or_else(|| changed(&path, "text ancestor disappeared"))?;
            let actual = identity(
                &binding
                    .file
                    .metadata()
                    .map_err(|error| StoreError::io(&path, error))?,
            );
            if stat.st_mode & libc::S_IFMT != libc::S_IFDIR
                || (stat.st_dev as u64, stat.st_ino as u64)
                    != (binding.identity.device, binding.identity.inode)
                || actual != binding.identity
            {
                return Err(changed(
                    &path,
                    "text ancestor path or retained descriptor changed",
                ));
            }
        }
        Ok(())
    }

    fn parent(&self, relative: &RepoRelativePath) -> Option<&DirectoryBinding> {
        let path = Path::new(relative.as_str())
            .parent()
            .expect("relative file has a parent");
        self.by_path.get(path).map(|index| &self.bindings[*index])
    }

    fn create_missing(&mut self, paths: &[RepoRelativePath]) -> Result<(), StoreError> {
        self.create_directories(paths, 0o755)
            .map_err(|error| error.source)
    }
    fn create_directories(
        &mut self,
        paths: &[RepoRelativePath],
        mode: libc::mode_t,
    ) -> Result<(), DirectoryCreationError> {
        for (index, relative) in paths.iter().enumerate() {
            self.revalidate()?;
            let relative = Path::new(relative.as_str());
            let parent_path = relative.parent().expect("relative directory has a parent");
            let parent = *self.by_path.get(parent_path).ok_or_else(|| {
                changed(
                    relative,
                    "missing directory effect is out of ancestor order",
                )
            })?;
            let path = self.root_path.join(relative);
            let name = relative.file_name().expect("directory effect has a name");
            let c_name = component(name, &path)?;
            // SAFETY: parent descriptor and terminated component remain live.
            if unsafe {
                libc::mkdirat(
                    self.bindings[parent].file.as_raw_fd(),
                    c_name.as_ptr(),
                    mode,
                )
            } != 0
            {
                let error = std::io::Error::last_os_error();
                return Err(DirectoryCreationError {
                    first_mkdir_denied: index == 0 && mkdir_denied(&error),
                    source: StoreError::io(&path, error),
                });
            }
            let file = open_directory_at(&self.bindings[parent].file, name, &path)?;
            let metadata = file
                .metadata()
                .map_err(|error| StoreError::io(&path, error))?;
            let identity = identity(&metadata);
            file.sync_all()
                .map_err(|error| StoreError::io(&path, error))?;
            self.bindings[parent]
                .file
                .sync_all()
                .map_err(|error| StoreError::io(&path, error))?;
            self.by_path
                .insert(relative.to_owned(), self.bindings.len());
            self.bindings.push(DirectoryBinding {
                relative: relative.to_owned(),
                parent,
                file,
                identity,
            });
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
struct ExtendedAttribute {
    name: Vec<u8>,
    value: Vec<u8>,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
struct PreservedMetadata {
    mode: u32,
    owner: u32,
    group: u32,
    attributes: Vec<ExtendedAttribute>,
    acl: Vec<u8>,
}
struct ObservedFile {
    file: File,
    bytes: Vec<u8>,
    stamp: TextFileStampV1,
    metadata: PreservedMetadata,
}

fn observe_file(
    parent: &File,
    name: &OsStr,
    path: &Path,
) -> Result<(TextTargetStateV1, Option<ObservedFile>), StoreError> {
    let Some(stat) = entry_stat(parent, name, path)? else {
        return Ok((TextTargetStateV1::Absent, None));
    };
    if stat.st_mode & libc::S_IFMT != libc::S_IFREG || stat.st_nlink != 1 {
        return Ok((TextTargetStateV1::Other, None));
    }
    let mut file = open_file(parent, name, path, libc::O_RDONLY)?;
    let before = stamp(
        &file
            .metadata()
            .map_err(|error| StoreError::io(path, error))?,
    );
    if (before.identity.device, before.identity.inode) != (stat.st_dev as u64, stat.st_ino as u64) {
        return Err(changed(path, "target identity changed before reading"));
    }
    let metadata = read_metadata(&file, path)?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .map_err(|error| StoreError::io(path, error))?;
    let after = stamp(
        &file
            .metadata()
            .map_err(|error| StoreError::io(path, error))?,
    );
    let named = entry_stat(parent, name, path)?
        .ok_or_else(|| changed(path, "target disappeared after reading"))?;
    if before != after
        || (named.st_dev as u64, named.st_ino as u64)
            != (before.identity.device, before.identity.inode)
        || read_metadata(&file, path)? != metadata
    {
        return Err(changed(
            path,
            "target content or metadata changed while reading",
        ));
    }
    let state = TextTargetStateV1::Regular {
        stamp: before.clone(),
        content: content(&bytes),
    };
    Ok((
        state,
        Some(ObservedFile {
            file,
            bytes,
            stamp: before,
            metadata,
        }),
    ))
}

#[derive(Clone, Copy)]
enum TextPublicationGuard<'a> {
    Canonical(&'a CanonicalRootGuard),
    Implementation(&'a ImplementationRootGuard),
}
impl TextPublicationGuard<'_> {
    fn root(&self) -> &Path {
        match self {
            Self::Canonical(g) => g.root(),
            Self::Implementation(g) => g.root(),
        }
    }
    fn identity(&self) -> FileIdentity {
        match self {
            Self::Canonical(g) => g.identity(),
            Self::Implementation(g) => g.identity(),
        }
    }
    fn revalidate(&self) -> Result<(), StoreError> {
        match self {
            Self::Canonical(g) => g.revalidate(),
            Self::Implementation(g) => g.revalidate(),
        }
    }
    fn same(self, other: Self) -> bool {
        match (self, other) {
            (Self::Canonical(a), Self::Canonical(b)) => std::ptr::eq(a, b),
            (Self::Implementation(a), Self::Implementation(b)) => std::ptr::eq(a, b),
            _ => false,
        }
    }
    fn require_owner(
        &self,
        target_root: &Path,
        footprint: &TextPublicationFootprintV1,
    ) -> Result<(), StoreError> {
        let valid_owner = matches!(
            (self, &footprint.owner),
            (Self::Canonical(_), TextPublicationOwnerV1::Materials)
                | (
                    Self::Implementation(_),
                    TextPublicationOwnerV1::WorkspaceEdit { .. }
                )
        );
        if !valid_owner || footprint.root_identity != self.identity() || target_root != self.root()
        {
            return Err(changed(
                target_root,
                "text owner must match its retained named root guard",
            ));
        }
        self.revalidate()
    }
}

pub struct ObservedTextPublication<'a> {
    guard: TextPublicationGuard<'a>,
    footprint: TextPublicationFootprintV1,
    facts: TextPublicationFactsV1,
    directories: TextDirectories,
    target: Option<ObservedFile>,
}

impl ObservedTextPublication<'_> {
    pub fn facts(&self) -> &TextPublicationFactsV1 {
        &self.facts
    }
    pub fn target_bytes(&self) -> Option<&[u8]> {
        self.target.as_ref().map(|file| file.bytes.as_slice())
    }
}

pub fn observe_text_publication<'a>(
    guard: &'a CanonicalRootGuard,
    target_root: &Path,
    footprint: &TextPublicationFootprintV1,
) -> Result<ObservedTextPublication<'a>, StoreError> {
    observe_under_guard(
        TextPublicationGuard::Canonical(guard),
        target_root,
        footprint,
    )
}
pub fn observe_workspace_text<'a>(
    guard: &'a ImplementationRootGuard,
    footprint: &TextPublicationFootprintV1,
) -> Result<ObservedTextPublication<'a>, StoreError> {
    observe_under_guard(
        TextPublicationGuard::Implementation(guard),
        guard.root(),
        footprint,
    )
}
fn observe_under_guard<'a>(
    guard: TextPublicationGuard<'a>,
    target_root: &Path,
    footprint: &TextPublicationFootprintV1,
) -> Result<ObservedTextPublication<'a>, StoreError> {
    guard.require_owner(target_root, footprint)?;
    let mut directories = TextDirectories::open(target_root, footprint.root_identity)?;
    let mut missing = BTreeMap::new();
    for path in [&footprint.target, &footprint.reservation] {
        directories.observe_parent(
            Path::new(path.as_str())
                .parent()
                .expect("relative path has parent"),
            &mut missing,
        )?;
    }
    validate_materials_shape(&footprint.owner, &directories)?;
    let path = target_root.join(footprint.target.as_str());
    let (state, target) = match directories.parent(&footprint.target) {
        Some(parent) => observe_file(
            &parent.file,
            Path::new(footprint.target.as_str())
                .file_name()
                .expect("target name"),
            &path,
        )?,
        None => (TextTargetStateV1::Absent, None),
    };
    directories.revalidate()?;
    guard.revalidate()?;
    let observed = ObservedTextPublication {
        guard,
        footprint: footprint.clone(),
        facts: TextPublicationFactsV1 {
            root_volume_uuid: footprint.root_volume_uuid.clone(),
            target: TextTargetFactsV1 {
                root_identity: footprint.root_identity,
                path: footprint.target.clone(),
                state,
            },
            missing_directories: missing.into_values().collect(),
        },
        directories,
        target,
    };
    validate_target_stamp(&observed)?;
    validate_missing_directories(&observed)?;
    Ok(observed)
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn list_attributes(file: &File, path: &Path) -> Result<Vec<ExtendedAttribute>, StoreError> {
    #[cfg(target_os = "macos")]
    // SAFETY: the live fd is queried with a null buffer and zero size.
    let size = unsafe { libc::flistxattr(file.as_raw_fd(), std::ptr::null_mut(), 0, 0) };
    #[cfg(target_os = "linux")]
    // SAFETY: the live fd is queried with a null buffer and zero size.
    let size = unsafe { libc::flistxattr(file.as_raw_fd(), std::ptr::null_mut(), 0) };
    if size < 0 {
        return Err(StoreError::io(path, std::io::Error::last_os_error()));
    }
    let mut names = vec![0_u8; size as usize];
    #[cfg(target_os = "macos")]
    // SAFETY: names is writable for the provided length and file remains live.
    let actual =
        unsafe { libc::flistxattr(file.as_raw_fd(), names.as_mut_ptr().cast(), names.len(), 0) };
    #[cfg(target_os = "linux")]
    // SAFETY: names is writable for the provided length and file remains live.
    let actual =
        unsafe { libc::flistxattr(file.as_raw_fd(), names.as_mut_ptr().cast(), names.len()) };
    if actual < 0 {
        return Err(StoreError::io(path, std::io::Error::last_os_error()));
    }
    if actual != size {
        return Err(changed(
            path,
            "extended attribute names changed during observation",
        ));
    }
    if !names.is_empty() && names.last() != Some(&0) {
        return Err(changed(path, "extended attribute list is not terminated"));
    }
    let mut result = Vec::new();
    for name in names
        .split(|byte| *byte == 0)
        .filter(|name| !name.is_empty())
    {
        if name == b"com.apple.decmpfs" {
            return Err(unsupported(
                path,
                "compressed-file metadata cannot be preserved by text publication",
            ));
        }
        let c_name = CString::new(name).expect("split xattr name has no NUL");
        #[cfg(target_os = "macos")]
        // SAFETY: the fd and terminated attribute name remain live.
        let size = unsafe {
            libc::fgetxattr(
                file.as_raw_fd(),
                c_name.as_ptr(),
                std::ptr::null_mut(),
                0,
                0,
                0,
            )
        };
        #[cfg(target_os = "linux")]
        // SAFETY: the fd and terminated attribute name remain live.
        let size =
            unsafe { libc::fgetxattr(file.as_raw_fd(), c_name.as_ptr(), std::ptr::null_mut(), 0) };
        if size < 0 {
            return Err(StoreError::io(path, std::io::Error::last_os_error()));
        }
        let mut value = vec![0_u8; size as usize];
        #[cfg(target_os = "macos")]
        // SAFETY: value is writable for its provided length and name remains live.
        let actual = unsafe {
            libc::fgetxattr(
                file.as_raw_fd(),
                c_name.as_ptr(),
                value.as_mut_ptr().cast(),
                value.len(),
                0,
                0,
            )
        };
        #[cfg(target_os = "linux")]
        // SAFETY: value is writable for its provided length and name remains live.
        let actual = unsafe {
            libc::fgetxattr(
                file.as_raw_fd(),
                c_name.as_ptr(),
                value.as_mut_ptr().cast(),
                value.len(),
            )
        };
        if actual < 0 {
            return Err(StoreError::io(path, std::io::Error::last_os_error()));
        }
        if actual != size {
            return Err(changed(
                path,
                "extended attribute value changed during observation",
            ));
        }
        result.push(ExtendedAttribute {
            name: name.to_vec(),
            value,
        });
    }
    result.sort_by(|left, right| left.name.cmp(&right.name));
    if result.windows(2).any(|pair| pair[0].name == pair[1].name) {
        return Err(changed(path, "extended attribute names are duplicated"));
    }
    Ok(result)
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn remove_attribute(file: &File, name: &[u8], path: &Path) -> Result<(), StoreError> {
    let name = CString::new(name).map_err(|_| changed(path, "attribute name contains NUL"))?;
    #[cfg(target_os = "macos")]
    // SAFETY: only this terminated attribute on the retained result is changed.
    let status = unsafe { libc::fremovexattr(file.as_raw_fd(), name.as_ptr(), 0) };
    #[cfg(target_os = "linux")]
    // SAFETY: only this terminated attribute on the retained result is changed.
    let status = unsafe { libc::fremovexattr(file.as_raw_fd(), name.as_ptr()) };
    if status != 0 {
        return Err(StoreError::io(path, std::io::Error::last_os_error()));
    }
    Ok(())
}
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn set_attribute(
    file: &File,
    attribute: &ExtendedAttribute,
    path: &Path,
) -> Result<(), StoreError> {
    let name = CString::new(attribute.name.as_slice())
        .map_err(|_| changed(path, "attribute name contains NUL"))?;
    #[cfg(target_os = "macos")]
    // SAFETY: fd, name and attribute bytes remain live for the provided length.
    let status = unsafe {
        libc::fsetxattr(
            file.as_raw_fd(),
            name.as_ptr(),
            attribute.value.as_ptr().cast(),
            attribute.value.len(),
            0,
            0,
        )
    };
    #[cfg(target_os = "linux")]
    // SAFETY: fd, name and attribute bytes remain live for the provided length.
    let status = unsafe {
        libc::fsetxattr(
            file.as_raw_fd(),
            name.as_ptr(),
            attribute.value.as_ptr().cast(),
            attribute.value.len(),
            0,
        )
    };
    if status != 0 {
        return Err(StoreError::io(path, std::io::Error::last_os_error()));
    }
    Ok(())
}

#[cfg(target_os = "macos")]
unsafe extern "C" {
    fn acl_get_fd_np(fd: libc::c_int, kind: libc::c_int) -> *mut libc::c_void;
    fn acl_set_fd_np(fd: libc::c_int, acl: *mut libc::c_void, kind: libc::c_int) -> libc::c_int;
    fn acl_init(count: libc::c_int) -> *mut libc::c_void;
    fn acl_valid(acl: *mut libc::c_void) -> libc::c_int;
    fn acl_get_entry(
        acl: *mut libc::c_void,
        entry: libc::c_int,
        result: *mut *mut libc::c_void,
    ) -> libc::c_int;
    fn acl_free(value: *mut libc::c_void) -> libc::c_int;
    fn acl_size(acl: *mut libc::c_void) -> libc::ssize_t;
    fn acl_copy_ext(
        buffer: *mut libc::c_void,
        acl: *mut libc::c_void,
        size: libc::ssize_t,
    ) -> libc::ssize_t;
    fn acl_copy_int(buffer: *const libc::c_void) -> *mut libc::c_void;
}
#[cfg(target_os = "macos")]
struct Acl(*mut libc::c_void);
#[cfg(target_os = "macos")]
impl Drop for Acl {
    fn drop(&mut self) {
        // SAFETY: this wrapper owns the ACL allocation returned by the ACL API.
        unsafe {
            acl_free(self.0);
        }
    }
}
#[cfg(target_os = "macos")]
fn owned_acl(pointer: *mut libc::c_void, path: &Path) -> Result<Acl, StoreError> {
    if pointer.is_null() {
        return Err(StoreError::io(path, std::io::Error::last_os_error()));
    }
    let acl = Acl(pointer);
    // SAFETY: the wrapper owns a live ACL returned by the platform API.
    if unsafe { acl_valid(acl.0) } != 0 {
        return Err(StoreError::io(path, std::io::Error::last_os_error()));
    }
    Ok(acl)
}
#[cfg(target_os = "macos")]
fn file_acl(file: &File, path: &Path) -> Result<Option<Acl>, StoreError> {
    // SAFETY: the descriptor is live; 0x100 is Darwin ACL_TYPE_EXTENDED.
    let pointer = unsafe { acl_get_fd_np(file.as_raw_fd(), 0x100) };
    if pointer.is_null() {
        let error = std::io::Error::last_os_error();
        // Darwin reports an absent extended ACL as ENOENT on a valid fd.
        if error.raw_os_error() == Some(libc::ENOENT) {
            return Ok(None);
        }
        return Err(StoreError::io(path, error));
    }
    owned_acl(pointer, path).map(Some)
}
#[cfg(target_os = "macos")]
fn read_acl(file: &File, path: &Path) -> Result<Vec<u8>, StoreError> {
    let Some(acl) = file_acl(file, path)? else {
        return Ok(Vec::new());
    };
    // SAFETY: acl remains live throughout size and copy.
    let size = unsafe { acl_size(acl.0) };
    if size <= 0 {
        return Err(StoreError::io(path, std::io::Error::last_os_error()));
    }
    let mut bytes = vec![0_u8; size as usize];
    // SAFETY: the output allocation has the API-reported size and acl remains live.
    let actual = unsafe { acl_copy_ext(bytes.as_mut_ptr().cast(), acl.0, size) };
    if actual < 0 || actual > size {
        return Err(StoreError::io(path, std::io::Error::last_os_error()));
    }
    bytes.truncate(actual as usize);
    Ok(bytes)
}
#[cfg(target_os = "linux")]
fn read_acl(_file: &File, _path: &Path) -> Result<Vec<u8>, StoreError> {
    Ok(Vec::new())
}

#[cfg(target_os = "macos")]
fn apply_acl(file: &File, bytes: &[u8], path: &Path) -> Result<(), StoreError> {
    // Empty represents the intended no-entries ACL for a new target.
    let pointer = if bytes.is_empty() {
        // SAFETY: acl_init creates a new empty allocation.
        unsafe { acl_init(0) }
    } else {
        // SAFETY: bytes were obtained from acl_copy_ext on a retained original.
        unsafe { acl_copy_int(bytes.as_ptr().cast()) }
    };
    let acl = owned_acl(pointer, path)?;
    // SAFETY: descriptor and valid ACL remain live throughout the call.
    if unsafe { acl_set_fd_np(file.as_raw_fd(), acl.0, 0x100) } != 0 {
        return Err(StoreError::io(path, std::io::Error::last_os_error()));
    }
    Ok(())
}
#[cfg(target_os = "linux")]
fn apply_acl(_file: &File, bytes: &[u8], path: &Path) -> Result<(), StoreError> {
    if !bytes.is_empty() {
        return Err(unsupported(path, "foreign ACL representation"));
    }
    Ok(())
}

fn read_metadata(file: &File, path: &Path) -> Result<PreservedMetadata, StoreError> {
    let metadata = file
        .metadata()
        .map_err(|error| StoreError::io(path, error))?;
    Ok(PreservedMetadata {
        mode: metadata.mode() & 0o7777,
        owner: metadata.uid(),
        group: metadata.gid(),
        attributes: list_attributes(file, path)?,
        acl: read_acl(file, path)?,
    })
}
fn apply_metadata(
    file: &File,
    expected: &PreservedMetadata,
    path: &Path,
) -> Result<(), StoreError> {
    let actual = file
        .metadata()
        .map_err(|error| StoreError::io(path, error))?;
    if (actual.uid(), actual.gid()) != (expected.owner, expected.group) {
        // SAFETY: the descriptor remains live; only the new private result is changed.
        if unsafe { libc::fchown(file.as_raw_fd(), expected.owner, expected.group) } != 0 {
            return Err(StoreError::io(path, std::io::Error::last_os_error()));
        }
    }
    // SAFETY: mode is the original permission/special-bit mask on the private result.
    if unsafe { libc::fchmod(file.as_raw_fd(), expected.mode as libc::mode_t) } != 0 {
        return Err(StoreError::io(path, std::io::Error::last_os_error()));
    }
    let actual_attributes = list_attributes(file, path)?;
    for attribute in &actual_attributes {
        if !expected
            .attributes
            .iter()
            .any(|expected| expected.name == attribute.name)
        {
            remove_attribute(file, &attribute.name, path)?;
        }
    }
    for attribute in &expected.attributes {
        if !actual_attributes.contains(attribute) {
            set_attribute(file, attribute, path)?;
        }
    }
    apply_acl(file, &expected.acl, path)?;
    if read_metadata(file, path)? != *expected {
        return Err(unsupported(
            path,
            "target metadata could not be preserved exactly",
        ));
    }
    Ok(())
}

/// Read-only private-access proof for an already opened directory descriptor.
/// The caller supplies its no-follow opened descriptor for the intended directory
/// and owns the root/path identity checks and operation authority. The path is
/// diagnostic. Before the first payload write, owner, mode and effective ACL
/// must satisfy the same checks used by private publication reservations.
pub fn verify_private_directory(directory: &File, path: &Path) -> Result<(), StoreError> {
    verify_private(directory, path)
}

fn research_directory(
    root: &Path,
    expected: FileIdentity,
    relative: &Path,
    create: bool,
) -> Result<TextDirectories, StoreError> {
    let mut dirs = TextDirectories::open(root, expected)?;
    let mut missing = BTreeMap::new();
    dirs.observe_parent(relative, &mut missing)?;
    if !missing.is_empty() && !create {
        return Err(changed(
            &root.join(relative),
            "local research directory unavailable",
        ));
    }
    // Use the ordinary checked, descriptor-relative ancestor walk, with private
    // modes for newly created research directories and no permission repair.
    let paths = missing.into_values().collect::<Vec<_>>();
    dirs.create_directories(&paths, 0o700)
        .map_err(|error| error.source)?;
    for dir in &dirs.bindings[1..] {
        let path = root.join(&dir.relative);
        let m = dir.file.metadata().map_err(|e| StoreError::io(&path, e))?;
        if m.uid() != unsafe { libc::geteuid() } || m.mode() & 0o022 != 0 {
            return Err(changed(
                &path,
                "local research ancestor is not account controlled",
            ));
        }
    }
    let parent = Path::new(".keelume-local/work/project-research");
    verify_private_directory(
        &dirs.bindings[dirs.by_path[parent]].file,
        &root.join(parent),
    )?;
    if relative != parent {
        verify_private_directory(
            &dirs.bindings[dirs.by_path[relative]].file,
            &root.join(relative),
        )?;
    }
    Ok(dirs)
}

/// Reopen or exclusively enroll one source checkout in the account's chosen
/// private state directory. An immutable binding can only be reused verbatim.
pub fn private_project_binding(
    state_base: &Path,
    account_default: bool,
    checkout: &Sha256Digest,
    enroll: Option<&[u8]>,
) -> Result<Option<Vec<u8>>, StoreError> {
    let relative = if account_default {
        Path::new(".local/state/keelume/private-projects")
    } else {
        Path::new("keelume/private-projects")
    };
    private_binding_file(
        state_base,
        relative,
        &format!("{}.json", &checkout.as_str()[7..]),
        enroll,
    )
}

const PRIVATE_ASSOCIATION_WORK: &str = ".keelume/materials/work/project-privacy/association.md";

/// Observe the actual enrollment marker as well as its reserved spelling.
/// This is a storage identity observation. Callers decide write authority.
pub fn is_private_association_work(
    canonical: &Path,
    target: &RepoRelativePath,
) -> Result<bool, StoreError> {
    if target
        .as_str()
        .eq_ignore_ascii_case(PRIVATE_ASSOCIATION_WORK)
    {
        return Ok(true);
    }
    fn observed(path: &Path) -> Result<Option<FileIdentity>, StoreError> {
        match std::fs::symlink_metadata(path) {
            Ok(metadata) => Ok(Some(identity(&metadata))),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(StoreError::io(path, error)),
        }
    }
    let anchor = observed(&canonical.join(PRIVATE_ASSOCIATION_WORK))?;
    let selected = observed(&canonical.join(target.as_str()))?;
    Ok(matches!((anchor, selected), (Some(a), Some(b)) if a == b))
}

/// The canonical location names one protected generation. Reading an absent
/// binding preserves the behavior of existing unprotected projects.
pub fn private_canonical_binding(
    canonical: &Path,
    enroll: Option<&[u8]>,
) -> Result<Option<Vec<u8>>, StoreError> {
    let local = Path::new(".keelume-local/privacy");
    let anchor_path = Path::new(PRIVATE_ASSOCIATION_WORK);
    let durable = anchor_path.parent().expect("fixed Work parent");
    let record = private_binding_file(canonical, local, "association.json", enroll)?;
    let marker = record.as_ref().map(|bytes| {
        format!(
            "Keelume private Project association v1\n{}\n",
            digest(bytes).as_str()
        )
        .into_bytes()
    });
    let anchor = private_binding_file(
        canonical,
        durable,
        anchor_path
            .file_name()
            .and_then(OsStr::to_str)
            .expect("fixed Work name"),
        enroll.and(marker.as_deref()),
    )?;
    if anchor.is_some() && anchor != marker {
        return Err(changed(
            &canonical.join(durable),
            "private Project binding is missing or differs from its durable Work original",
        ));
    }
    if enroll.is_some() {
        private_binding_file(canonical, local, ".gitignore", Some(b"*\n"))?;
    }
    Ok(record)
}

/// A completed private operation can outlive its Attempt's changing workset.
/// Store its originals in a generation-specific, private Git administrative
/// directory. The checkout contains only the stable enrollment binding.
fn privacy_record_directory(kind: &str) -> Result<&'static str, StoreError> {
    match kind {
        "save" => Ok("saves"),
        "interpretation" => Ok("interpretations"),
        "source_choice" => Ok("source-choices"),
        "rework_material_intent" => Ok("rework-material-intents"),
        "rework_material_result" => Ok("rework-material-results"),
        "workset_refusal_first" => Ok("first-workset-refusals"),
        "workset_refusal_confirmed" => Ok("confirmed-workset-refusals"),
        "material_permission" => Ok("material-permissions"),
        "material_permission_withdrawal" => Ok("material-permission-withdrawals"),
        "capture_location" => Ok("capture-locations"),
        "account_location" => Ok("account-locations"),
        "checked_delivery_location" => Ok("checked-delivery-locations"),
        "revocation" => Ok("source-revocations"),
        "delivery" => Ok("deliveries"),
        "delivery_basis" => Ok("delivery-bases"),
        "delivered" => Ok("completed-deliveries"),
        "history" => Ok("checked-refs"),
        _ => Err(StoreError::new(
            StoreErrorCode::InvalidCanonicalPayload,
            "unknown private operation original",
        )),
    }
}

pub fn private_operation_material(
    canonical: &Path,
    git_dir: &Path,
    generation: &keelume_model::GenerationId,
    kind: &str,
    id: &Sha256Digest,
    bytes: Option<&[u8]>,
) -> Result<Option<Vec<u8>>, StoreError> {
    let class = privacy_record_directory(kind)?;
    let name = format!("{}.json", &id.as_str()[7..]);
    let relative = Path::new("keelume-private")
        .join(&generation.as_str()[7..])
        .join(class);
    let prior = private_binding_file(
        canonical,
        &Path::new(".keelume-local/privacy").join(class),
        &name,
        None,
    )?;
    if prior.as_deref().zip(bytes).is_some_and(|(a, b)| a != b) {
        return Err(changed(
            canonical,
            "the retained private operation differs from the original at its prior location",
        ));
    }
    let current = private_binding_file(git_dir, &relative, &name, bytes)?;
    if current
        .as_ref()
        .zip(prior.as_ref())
        .is_some_and(|(a, b)| a != b)
    {
        return Err(changed(
            canonical,
            "the two private operation originals differ",
        ));
    }
    Ok(current.or(prior))
}

/// Read the original selectable public destinations or external capture roots.
/// A caller holding the generation's canonical guard can reserve the opposite
/// use before releasing it. Legacy and administrative originals use one reader.
pub fn private_location_originals(
    canonical: &Path,
    git_dir: &Path,
    generation: &keelume_model::GenerationId,
    kind: &str,
) -> Result<Vec<Vec<u8>>, StoreError> {
    if !matches!(
        kind,
        "source_choice" | "capture_location" | "account_location"
    ) {
        return Err(StoreError::new(
            StoreErrorCode::InvalidCanonicalPayload,
            "not a location original",
        ));
    }
    let class = privacy_record_directory(kind)?;
    let mut ids = std::collections::BTreeSet::new();
    let mut archives = std::collections::BTreeSet::new();
    for (base, relative) in [
        (canonical, Path::new(".keelume-local/privacy").join(class)),
        (
            git_dir,
            Path::new("keelume-private")
                .join(&generation.as_str()[7..])
                .join(class),
        ),
    ] {
        let opened = open_directory_nofollow(base)?;
        let metadata = opened.metadata().map_err(|e| StoreError::io(base, e))?;
        let mut dirs = TextDirectories::open(base, identity(&metadata))?;
        let mut missing = BTreeMap::new();
        dirs.observe_parent(&relative, &mut missing)?;
        if missing.is_empty() {
            let dir = &dirs.bindings[dirs.by_path[&relative]].file;
            let path = base.join(&relative);
            verify_private_directory(dir, &path)?;
            for name in directory_names(dir, &path)? {
                let name = name
                    .to_str()
                    .ok_or_else(|| changed(&path, "invalid private location original name"))?;
                // Atomic staging files are separate from published originals.
                if name.starts_with(".binding-") {
                    continue;
                }
                let stem = name
                    .strip_suffix(".json")
                    .ok_or_else(|| changed(&path, "invalid private location original name"))?;
                let backup = stem.strip_prefix("prior-");
                let id = Sha256Digest::new(format!("sha256:{}", backup.unwrap_or(stem)))
                    .map_err(|_| changed(&path, "invalid private location original name"))?;
                if backup.is_some() {
                    if base != git_dir {
                        return Err(changed(&path, "unexpected private location recovery copy"));
                    }
                    let bytes =
                        private_binding_file(base, &relative, name, None)?.ok_or_else(|| {
                            changed(&path, "private location recovery copy disappeared")
                        })?;
                    if digest(&bytes) != id {
                        return Err(changed(
                            &path,
                            "private location recovery copy differs from its name",
                        ));
                    }
                    archives.insert(id);
                } else {
                    ids.insert(id);
                }
            }
        }
        dirs.revalidate()?;
    }
    if !archives.is_subset(&ids) {
        return Err(changed(
            git_dir,
            "private location recovery copy has no published original",
        ));
    }
    ids.into_iter()
        .map(|id| {
            let bytes =
                private_operation_material(canonical, git_dir, generation, kind, &id, None)?
                    .ok_or_else(|| changed(git_dir, "private location original disappeared"))?;
            if digest(&bytes) != id {
                return Err(changed(
                    git_dir,
                    "private location original differs from its name",
                ));
            }
            Ok(bytes)
        })
        .collect()
}

#[cfg(test)]
#[test]
fn migrated_source_choice_returns_one_live_location_and_preserves_the_backup() {
    let base = tempfile::tempdir().unwrap();
    let canonical = base.path().canonicalize().unwrap();
    let git_dir = canonical.join("administration");
    std::fs::create_dir(&git_dir).unwrap();
    let generation =
        keelume_model::GenerationId::new(format!("sha256:{}", "1".repeat(64))).unwrap();
    let bytes = br#"{"purpose":"synthetic location witness"}"#;
    let id = digest(bytes);
    let name = format!("{}.json", &id.as_str()[7..]);
    private_binding_file(
        &canonical,
        Path::new(".keelume-local/privacy/source-choices"),
        &name,
        Some(bytes),
    )
    .unwrap();
    let guard = CanonicalRootGuard::acquire(
        &canonical,
        identity(&std::fs::metadata(&canonical).unwrap()),
    )
    .unwrap();
    let moved = recover_private_operation_location(
        &guard,
        &git_dir,
        &generation,
        "source_choice",
        &id,
        &id,
    )
    .unwrap();
    let live = Path::new(moved["current_location"].as_str().unwrap());
    let backup = live.with_file_name(format!("prior-{name}"));
    assert_eq!(
        private_location_originals(&canonical, &git_dir, &generation, "source_choice").unwrap(),
        [bytes.to_vec()]
    );
    assert_eq!(std::fs::read(&backup).unwrap(), bytes);
    std::fs::remove_file(live).unwrap();
    assert!(
        private_location_originals(&canonical, &git_dir, &generation, "source_choice").is_err()
    );
    assert_eq!(std::fs::read(backup).unwrap(), bytes);
}

/// Preserve the exact earlier file (including metadata) when removing it from
/// the workset. Any interruption leaves at least the original or a checked
/// destination. All three names are product-derived and both directories are
/// descriptor-bound. No unknown destination is replaced.
pub fn recover_private_operation_location(
    guard: &CanonicalRootGuard,
    git_dir: &Path,
    generation: &keelume_model::GenerationId,
    kind: &str,
    id: &Sha256Digest,
    expected: &Sha256Digest,
) -> Result<Value, StoreError> {
    let class = privacy_record_directory(kind)?;
    let root = guard.root();
    let name = format!("{}.json", &id.as_str()[7..]);
    let old_dir = Path::new(".keelume-local/privacy").join(class);
    let relative = Path::new("keelume-private")
        .join(&generation.as_str()[7..])
        .join(class);
    let original = private_operation_material(root, git_dir, generation, kind, id, None)?
        .ok_or_else(|| changed(root, "no private original remains at either bound location"))?;
    if digest(&original) != *expected {
        return Err(changed(
            root,
            "the private original differs from the selected bytes",
        ));
    }
    private_binding_file(git_dir, &relative, &name, Some(&original))?;
    if private_binding_file(root, &old_dir, &name, None)?.is_some() {
        let old = root.join(&old_dir);
        let dest = git_dir.join(&relative);
        let source = open_directory_nofollow(&old)?;
        let target = open_directory_nofollow(&dest)?;
        verify_private_directory(&source, &old)?;
        verify_private_directory(&target, &dest)?;
        let (_, file) = observe_file(&source, name.as_ref(), &old.join(&name))?;
        let file = file.ok_or_else(|| changed(&old, "source disappeared before relocation"))?;
        if file.bytes != original {
            return Err(changed(&old, "source changed before relocation"));
        }
        let archived = format!("prior-{name}");
        guard.revalidate()?;
        rename_result(
            &source,
            &component(name.as_ref(), &old)?,
            &target,
            &component(archived.as_ref(), &dest)?,
            false,
            &dest,
        )?;
        source.sync_all().map_err(|e| StoreError::io(&old, e))?;
        target.sync_all().map_err(|e| StoreError::io(&dest, e))?;
        let (_, saved) = observe_file(&target, archived.as_ref(), &dest.join(&archived))?;
        if saved.is_none_or(|f| f.stamp.identity != file.stamp.identity || f.bytes != original) {
            return Err(changed(
                &dest,
                "the relocated earlier file requires inspection",
            ));
        }
    }
    guard.revalidate()?;
    Ok(
        json!({"kind":kind,"id":id,"sha256":expected,"current_location":git_dir.join(&relative).join(&name),"previous_location":root.join(old_dir).join(&name)}),
    )
}

/// Replace only a checked public working file, leaving Git staging to the user.
/// Stage in the checkout's local Git directory so a stopped operation cannot
/// add a temporary public worktree file to a later ordinary commit.
pub fn deliver_source_file(
    guard: &ImplementationRootGuard,
    git_directory: &Path,
    path: &RepoRelativePath,
    expected: Option<&(bool, Sha256Digest)>,
    new: &[u8],
    executable: bool,
) -> Result<(), StoreError> {
    use std::os::unix::fs::PermissionsExt;
    let root = guard.root();
    guard.revalidate()?;
    let rel = Path::new(path.as_str());
    let target = root.join(rel);
    let mut dirs = TextDirectories::open(root, guard.identity())?;
    let mut missing = BTreeMap::new();
    dirs.observe_parent(rel.parent().expect("relative path"), &mut missing)?;
    if !missing.is_empty() && expected.is_some() {
        return Err(changed(&target, "public preimage is absent"));
    }
    dirs.create_missing(&missing.into_values().collect::<Vec<_>>())?;
    let parent = &dirs.parent(path).expect("checked destination parent").file;
    let name = rel.file_name().expect("relative path");
    let (before, original) = observe_file(parent, name, &target)?;
    let preimage = original
        .as_ref()
        .map(|f| (f.stamp.mode & 0o100 != 0, digest(&f.bytes)));
    let after_digest = digest(new);
    if preimage.as_ref() == Some(&(executable, after_digest)) {
        return Ok(());
    }
    if preimage.as_ref() != expected || matches!(before, TextTargetStateV1::Other) {
        return Err(changed(
            &target,
            "public working file differs from the authorized preimage",
        ));
    }
    let stage_parent = open_directory_nofollow(git_directory)?;
    static SERIAL: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let stage_name = format!(
        ".keelume-source-{}-{}",
        std::process::id(),
        SERIAL.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    );
    let stage = git_directory.join(&stage_name);
    let mut file = open_file(
        &stage_parent,
        stage_name.as_ref(),
        &stage,
        libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY,
    )?;
    file.write_all(new).map_err(|e| StoreError::io(&stage, e))?;
    if let Some(original) = original {
        let mut metadata = original.metadata;
        if executable {
            metadata.mode |= 0o100;
        } else {
            metadata.mode &= !0o111;
        }
        apply_metadata(&file, &metadata, &stage)?;
    } else {
        file.set_permissions(std::fs::Permissions::from_mode(if executable {
            0o755
        } else {
            0o644
        }))
        .map_err(|e| StoreError::io(&stage, e))?;
    }
    file.sync_all().map_err(|e| StoreError::io(&stage, e))?;
    dirs.revalidate()?;
    guard.revalidate()?;
    let (current, _) = observe_file(parent, name, &target)?;
    if current != before {
        return Err(changed(
            &target,
            "public working file changed during preparation",
        ));
    }
    rename_result(
        &stage_parent,
        &component(stage_name.as_ref(), &stage)?,
        parent,
        &component(name, &target)?,
        expected.is_some(),
        &target,
    )?;
    parent.sync_all().map_err(|e| StoreError::io(&target, e))?;
    stage_parent
        .sync_all()
        .map_err(|e| StoreError::io(git_directory, e))?;
    dirs.revalidate()?;
    guard.revalidate()?;
    let (_, readback) = observe_file(parent, name, &target)?;
    if readback.is_none_or(|f| f.bytes != new || (f.stamp.mode & 0o100 != 0) != executable) {
        return Err(changed(&target, "public delivery requires inspection"));
    }
    Ok(())
}

/// Replace a private user preference only while its caller holds the bound
/// canonical guard and the actual previous selection is still present.
pub fn private_delivery_default(
    git: &Path,
    generation: &keelume_model::GenerationId,
    next: Option<&[u8]>,
    previous: Option<&[u8]>,
) -> Result<Option<Vec<u8>>, StoreError> {
    let relative = Path::new("keelume-private").join(&generation.as_str()[7..]);
    private_binding_update(
        git,
        None,
        &relative,
        "default-source-choice",
        next,
        previous,
    )
}

fn private_binding_file(
    state_base: &Path,
    relative: &Path,
    name: &str,
    enroll: Option<&[u8]>,
) -> Result<Option<Vec<u8>>, StoreError> {
    private_binding_update(state_base, None, relative, name, enroll, None)
}

/// Check the selected directories and their existing ancestors through the
/// bound worktree. A missing suffix is valid for a tool that has not run yet.
pub fn check_workspace_directories(
    guard: &ImplementationRootGuard,
    selected: &[RepoRelativePath],
) -> Result<(), StoreError> {
    let mut dirs = TextDirectories::open(guard.root(), guard.identity())?;
    let mut missing = BTreeMap::new();
    for path in selected {
        dirs.observe_parent(Path::new(path.as_str()), &mut missing)?;
    }
    dirs.revalidate()?;
    guard.revalidate()
}

/// Bind relinquished private files by exact name and file stamp. Later
/// replacement or modification stops classifying that ordinary file as a
/// retained tool output. The directories are opened without following links.
pub fn local_tool_file_stamps(
    root: &Path,
    root_identity: FileIdentity,
    paths: &[RepoRelativePath],
) -> Result<BTreeMap<String, TextFileStampV1>, StoreError> {
    let mut stamps = BTreeMap::new();
    if paths.is_empty() {
        return Ok(stamps);
    }
    let mut dirs = TextDirectories::open(root, root_identity)?;
    let mut missing = BTreeMap::new();
    for path in paths {
        let relative = Path::new(path.as_str());
        let parent = relative
            .parent()
            .ok_or_else(|| changed(root, "tool path has no parent"))?;
        dirs.observe_parent(parent, &mut missing)?;
        let Some(binding) = dirs.by_path.get(parent) else {
            continue;
        };
        let directory = &dirs.bindings[*binding].file;
        let name = relative
            .file_name()
            .ok_or_else(|| changed(root, "tool path has no name"))?;
        let target = root.join(relative);
        let Some(stat) = entry_stat(directory, name, &target)? else {
            continue;
        };
        if stat.st_mode & libc::S_IFMT != libc::S_IFREG || stat.st_nlink != 1 {
            continue;
        }
        let descriptor = open_file(directory, name, &target, libc::O_RDONLY)?;
        let value = stamp(
            &descriptor
                .metadata()
                .map_err(|error| StoreError::io(&target, error))?,
        );
        if (stat.st_dev as u64, stat.st_ino as u64) != (value.identity.device, value.identity.inode)
        {
            return Err(changed(
                &target,
                "local tool file was replaced during observation",
            ));
        }
        stamps.insert(path.as_str().to_owned(), value);
    }
    dirs.revalidate()?;
    Ok(stamps)
}

/// One account-private selection per generation in this worktree's Git administration.
pub fn worktree_tool_choice(
    git: &Path,
    git_identity: FileIdentity,
    generation: &keelume_model::GenerationId,
    next: Option<&[u8]>,
    previous: Option<&[u8]>,
) -> Result<Option<Vec<u8>>, StoreError> {
    let relative = Path::new("keelume-private").join(&generation.as_str()[7..]);
    private_binding_update(
        git,
        Some(git_identity),
        &relative,
        "worktree-tool-directories",
        next,
        previous,
    )
}

fn private_binding_update(
    state_base: &Path,
    expected_base: Option<FileIdentity>,
    relative: &Path,
    name: &str,
    enroll: Option<&[u8]>,
    expected: Option<&[u8]>,
) -> Result<Option<Vec<u8>>, StoreError> {
    let base = open_directory_nofollow(state_base)?;
    let metadata = base.metadata().map_err(|e| StoreError::io(state_base, e))?;
    let owner = unsafe { libc::geteuid() };
    let mut dirs = TextDirectories::open(
        state_base,
        expected_base.unwrap_or_else(|| identity(&metadata)),
    )?;
    let mut missing = BTreeMap::new();
    dirs.observe_parent(relative, &mut missing)?;
    if !missing.is_empty() && enroll.is_none() {
        dirs.revalidate()?;
        return Ok(None);
    }
    for binding in &dirs.bindings {
        let path = state_base.join(&binding.relative);
        let actual = binding
            .file
            .metadata()
            .map_err(|e| StoreError::io(&path, e))?;
        if actual.uid() != owner || actual.mode() & 0o022 != 0 {
            return Err(changed(
                &path,
                "private state ancestor is not account controlled",
            ));
        }
    }
    if !missing.is_empty() {
        dirs.create_directories(&missing.into_values().collect::<Vec<_>>(), 0o700)
            .map_err(|error| error.source)?;
    }
    let directory = &dirs.bindings[dirs.by_path[relative]].file;
    let path = state_base.join(relative);
    verify_private_directory(directory, &path)?;
    let target = path.join(&name);
    let read = || -> Result<Option<Vec<u8>>, StoreError> {
        match observe_file(directory, name.as_ref(), &target)? {
            (TextTargetStateV1::Absent, None) => Ok(None),
            (_, Some(file)) if file.stamp.owner == owner && file.stamp.mode == 0o600 => {
                Ok(Some(file.bytes))
            }
            _ => Err(changed(
                &target,
                "private binding is not a private regular file",
            )),
        }
    };
    let existing = read()?;
    if let Some(bytes) = enroll {
        if existing.as_deref() != Some(bytes) {
            if existing.as_deref() != expected {
                return Err(changed(
                    &target,
                    "the current private binding differs from the selected preimage",
                ));
            }
            // A process that stops before the exclusive rename leaves a private
            // stage. No reader can mistake its incomplete bytes for a binding.
            static SERIAL: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let stage = format!(
                ".binding-{}-{}-{}",
                std::process::id(),
                SERIAL.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
                name
            );
            let stage_path = path.join(&stage);
            let mut file = open_file(
                directory,
                stage.as_ref(),
                &stage_path,
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
            )?;
            file.write_all(bytes)
                .and_then(|()| file.sync_all())
                .map_err(|e| StoreError::io(&stage_path, e))?;
            dirs.revalidate()?;
            rename_result(
                directory,
                &component(stage.as_ref(), &stage_path)?,
                directory,
                &component(name.as_ref(), &target)?,
                existing.is_some(),
                &target,
            )?;
            directory.sync_all().map_err(|e| StoreError::io(&path, e))?;
            let result = read()?;
            dirs.revalidate()?;
            if result.as_deref() != Some(bytes) {
                return Err(changed(&target, "published binding could not be confirmed"));
            }
            return Ok(result);
        }
    }
    dirs.revalidate()?;
    Ok(existing)
}

/// The public result and the local installation scope select one small directory.
/// Its names point to private, content-addressed originals. Separate imports of
/// identical public bytes retain their independent source associations.
pub fn project_research_imports(
    root: &Path,
    expected: FileIdentity,
    scope: &Sha256Digest,
    add: Option<&Sha256Digest>,
) -> Result<Vec<Sha256Digest>, StoreError> {
    let relative = Path::new(".keelume-local/work/project-research")
        .join(format!("wp-import-{}", &scope.as_str()[7..]));
    let dirs = research_directory(root, expected, &relative, add.is_some())?;
    let directory = &dirs.bindings[dirs.by_path[&relative]].file;
    let path = root.join(relative);
    let result = if let Some(id) = add {
        let name = OsStr::new(&id.as_str()[7..]);
        let file = path.join(name);
        if entry_stat(directory, name, &file)?.is_none() {
            open_file(
                directory,
                name,
                &file,
                libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY,
            )?;
        }
        let marker = open_file(directory, name, &file, libc::O_RDONLY)?;
        let stat = marker
            .metadata()
            .map_err(|error| StoreError::io(&file, error))?;
        if stat.uid() != unsafe { libc::geteuid() }
            || stat.mode() & 0o7777 != 0o600
            || stat.len() != 0
        {
            return Err(changed(&file, "invalid private Work import marker"));
        }
        Vec::new()
    } else {
        let mut ids = directory_names(directory, &path)?
            .into_iter()
            .map(|name| {
                let digest = name
                    .to_str()
                    .ok_or_else(|| changed(&path, "invalid private Work import name"))?;
                Sha256Digest::new(format!("sha256:{digest}"))
                    .map_err(|error| changed(&path, &error.to_string()))
            })
            .collect::<Result<Vec<_>, _>>()?;
        ids.sort_by(|a, b| a.as_str().cmp(b.as_str()));
        ids
    };
    dirs.revalidate()?;
    Ok(result)
}

/// Store or reacquire one local, content-addressed Project Work change. The caller
/// owns Git admission. Reentry can reuse only the same complete private original.
pub fn project_research_change(
    root: &Path,
    expected: FileIdentity,
    id: &Sha256Digest,
    new: Option<&[u8]>,
) -> Result<Vec<u8>, StoreError> {
    if new.is_some_and(|bytes| digest(bytes) != *id) {
        return Err(changed(root, "local change digest mismatch"));
    }
    let relative = Path::new(".keelume-local/work/project-research");
    let dirs = research_directory(root, expected, relative, new.is_some())?;
    let slot = &dirs.bindings[dirs.by_path[relative]].file;
    let slot_path = root.join(relative);
    let name = format!("{}.json", &id.as_str()[7..]);
    let read_file = |name: &str, create: Option<&[u8]>| -> Result<Vec<u8>, StoreError> {
        let name = OsStr::new(name);
        let path = slot_path.join(name);
        if entry_stat(slot, name, &path)?.is_none()
            && let Some(bytes) = create
        {
            let mut file = open_file(
                slot,
                name,
                &path,
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
            )?;
            file.write_all(bytes)
                .map_err(|e| StoreError::io(&path, e))?;
        }
        let mut file = open_file(slot, name, &path, libc::O_RDONLY)?;
        let before = stamp(&file.metadata().map_err(|e| StoreError::io(&path, e))?);
        if before.owner != unsafe { libc::geteuid() } || before.mode != 0o600 {
            return Err(changed(&path, "local research file is not private"));
        }
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)
            .map_err(|e| StoreError::io(&path, e))?;
        let named = entry_stat(slot, name, &path)?
            .ok_or_else(|| changed(&path, "local research file disappeared"))?;
        if before != stamp(&file.metadata().map_err(|e| StoreError::io(&path, e))?)
            || before.identity.device != named.st_dev as u64
            || before.identity.inode != named.st_ino as u64
        {
            return Err(changed(&path, "local research file changed"));
        }
        Ok(bytes)
    };
    if read_file(".gitignore", new.map(|_| b"*\n".as_slice()))? != b"*\n" {
        return Err(changed(&slot_path, "local research ignore rule differs"));
    }
    let bytes = read_file(&name, new)?;
    dirs.revalidate()?;
    if digest(&bytes) != *id {
        return Err(changed(
            &slot_path.join(name),
            "local research change missing or incomplete; inspect the original request and file",
        ));
    }
    Ok(bytes)
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn make_private(directory: &File, path: &Path) -> Result<(), StoreError> {
    #[cfg(target_os = "macos")]
    apply_acl(directory, &[], path)?;
    #[cfg(target_os = "linux")]
    for attribute in list_attributes(directory, path)? {
        if attribute.name == b"system.posix_acl_access"
            || attribute.name == b"system.posix_acl_default"
        {
            remove_attribute(directory, &attribute.name, path)?;
        }
    }
    // SAFETY: only this invocation's freshly created empty reservation is changed.
    if unsafe { libc::fchmod(directory.as_raw_fd(), 0o700) } != 0 {
        return Err(StoreError::io(path, std::io::Error::last_os_error()));
    }
    verify_private(directory, path)
}
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn verify_private(directory: &File, path: &Path) -> Result<(), StoreError> {
    let metadata = directory
        .metadata()
        .map_err(|error| StoreError::io(path, error))?;
    // SAFETY: geteuid observes this process's effective OS account.
    if !metadata.is_dir()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o7777 != 0o700
    {
        return Err(unsupported(
            path,
            "reservation owner and mode do not prove private access",
        ));
    }
    #[cfg(target_os = "macos")]
    if let Some(acl) = file_acl(directory, path)? {
        let mut entry = std::ptr::null_mut();
        // SAFETY: acl is valid; zero is ACL_FIRST_ENTRY and entry is writable.
        let status = unsafe { acl_get_entry(acl.0, 0, &mut entry) };
        if status == 0 || std::io::Error::last_os_error().raw_os_error() != Some(libc::EINVAL) {
            return Err(unsupported(
                path,
                "reservation effective ACL is not an empty validated ACL",
            ));
        }
    }
    #[cfg(target_os = "linux")]
    if list_attributes(directory, path)?.iter().any(|attribute| {
        attribute.name == b"system.posix_acl_access"
            || attribute.name == b"system.posix_acl_default"
    }) {
        return Err(unsupported(
            path,
            "reservation access/default ACL remains present",
        ));
    }
    Ok(())
}

pub struct PreparedTextPublication<'a> {
    observed: ObservedTextPublication<'a>,
    effect: TextPublicationEffectV1,
    reservation: File,
    reservation_identity: FileIdentity,
    result: File,
    result_identity: FileIdentity,
    result_stamp: TextFileStampV1,
    owner: File,
    owner_stamp: TextFileStampV1,
    owner_bytes: Vec<u8>,
    metadata: PreservedMetadata,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct TextPublicationOutcomeV1 {
    pub state: TextPublicationStateV1,
    pub target: TextTargetFactsV1,
    pub cleanup_complete: bool,
}

fn validate_target(observed: &ObservedTextPublication<'_>) -> Result<(), StoreError> {
    observed.guard.revalidate()?;
    validate_materials_shape(&observed.footprint.owner, &observed.directories)?;
    observed.directories.revalidate()?;
    let path = observed
        .directories
        .root_path
        .join(observed.footprint.target.as_str());
    let parent = observed
        .directories
        .parent(&observed.footprint.target)
        .ok_or_else(|| changed(&path, "target parent is still absent"))?;
    let name = Path::new(observed.footprint.target.as_str())
        .file_name()
        .expect("target name");
    let (state, current) = observe_file(&parent.file, name, &path)?;
    if state != observed.facts.target.state
        || current.as_ref().map(|file| &file.metadata)
            != observed.target.as_ref().map(|file| &file.metadata)
    {
        return Err(changed(
            &path,
            "target preimage, identity or metadata changed",
        ));
    }
    Ok(())
}

// A denied syscall establishes no effect for that call. Retain Unknown when
// another call may have staged the same original or its preimage changed.
fn before_first_text_mkdir(observed: &ObservedTextPublication<'_>) -> TextPublicationStateV1 {
    let absent = || -> Result<bool, StoreError> {
        validate_target_stamp(observed)?;
        validate_missing_directories(observed)?;
        for path in std::iter::once(&observed.footprint.reservation)
            .chain(&observed.footprint.legacy_reservation)
        {
            if let Some(parent) = observed.directories.parent(path)
                && reservation_present(parent, &observed.directories.root_path, path)?
            {
                return Ok(false);
            }
        }
        Ok(true)
    };
    if matches!(absent(), Ok(true)) {
        TextPublicationStateV1::Before
    } else {
        TextPublicationStateV1::Unknown
    }
}

pub fn prepare_text_publication<'a>(
    effect: TextPublicationEffectV1,
    original_request: &[u8],
    result_bytes: &[u8],
    observed: ObservedTextPublication<'a>,
) -> Result<PreparedTextPublication<'a>, TextPublicationError> {
    let ready = validate_text_publication(effect, original_request, result_bytes, observed)?;
    stage_text_publication(ready)
}

pub struct CheckedTextPublication<'guard, 'bytes> {
    effect: TextPublicationEffectV1,
    request: Value,
    result_bytes: &'bytes [u8],
    observed: ObservedTextPublication<'guard>,
}

/// Bind a complete request and result to the retained inputs without staging files.
pub fn validate_text_publication<'guard, 'bytes>(
    effect: TextPublicationEffectV1,
    original_request: &[u8],
    result_bytes: &'bytes [u8],
    observed: ObservedTextPublication<'guard>,
) -> Result<CheckedTextPublication<'guard, 'bytes>, TextPublicationError> {
    use TextPublicationStageV1 as Stage;
    use TextPublicationStateV1 as State;
    let path = observed
        .directories
        .root_path
        .join(effect.footprint.target.as_str());
    let request = parse_json_strict(original_request).map_err(|error| {
        failure(
            Stage::ValidateEffect,
            State::Before,
            changed(&path, &error.to_string()),
        )
    })?;
    let request_bytes = canonical(&request)
        .map_err(|error| failure(Stage::ValidateEffect, State::Before, error))?;
    if request_bytes != original_request
        || digest(original_request) != effect.footprint.request_digest
        || effect.footprint != observed.footprint
        || effect.expected_target != observed.facts.target.state
        || effect.result != content(result_bytes)
        || !effect.result.utf8
        || !effect.result.nul_free
        || effect.create_missing_directories != observed.facts.missing_directories
        || matches!(effect.expected_target, TextTargetStateV1::Other)
    {
        return Err(failure(
            Stage::ValidateEffect,
            State::Before,
            changed(
                &path,
                "publication effect does not match the acquired handle and exact request/result bytes",
            ),
        ));
    }
    Ok(CheckedTextPublication {
        effect,
        request,
        result_bytes,
        observed,
    })
}

/// The caller may recheck its authority after input validation and before staging.
pub fn stage_text_publication<'guard>(
    checked: CheckedTextPublication<'guard, '_>,
) -> Result<PreparedTextPublication<'guard>, TextPublicationError> {
    use TextPublicationStageV1 as Stage;
    use TextPublicationStateV1 as State;
    let CheckedTextPublication {
        effect,
        request,
        result_bytes,
        mut observed,
    } = checked;
    validate_target_stamp(&observed)
        .map_err(|error| failure(Stage::Revalidate, State::Before, error))?;
    if let Err(error) = observed
        .directories
        .create_directories(&effect.create_missing_directories, 0o755)
    {
        let state = if error.first_mkdir_denied {
            before_first_text_mkdir(&observed)
        } else {
            State::Unknown
        };
        return Err(failure(Stage::CreateDirectories, state, error.source));
    }
    validate_target(&observed)
        .map_err(|error| failure(Stage::Revalidate, State::Unknown, error))?;
    let reservation_path = observed
        .directories
        .root_path
        .join(effect.footprint.reservation.as_str());
    let reservation_parent = observed
        .directories
        .parent(&effect.footprint.reservation)
        .expect("created exact reservation ancestors");
    let target_parent = observed
        .directories
        .parent(&effect.footprint.target)
        .expect("created exact target ancestors");
    if reservation_parent.identity.device != target_parent.identity.device {
        return Err(failure(
            Stage::CreateReservation,
            State::Unknown,
            unsupported(
                &reservation_path,
                "source and target publication parents are on different filesystems",
            ),
        ));
    }
    if let Some(old) = &effect.footprint.legacy_reservation
        && reservation_present(reservation_parent, &observed.directories.root_path, old)
            .map_err(|error| failure(Stage::CreateReservation, State::Unknown, error))?
    {
        return Err(failure(
            Stage::CreateReservation,
            State::Unknown,
            changed(
                &reservation_path,
                "existing legacy reservation requires inspection",
            ),
        ));
    }
    let name = Path::new(effect.footprint.reservation.as_str())
        .file_name()
        .expect("reservation name");
    let c_name = component(name, &reservation_path)
        .map_err(|error| failure(Stage::CreateReservation, State::Unknown, error))?;
    // SAFETY: retained parent and single terminated reservation name remain live.
    if unsafe { libc::mkdirat(reservation_parent.file.as_raw_fd(), c_name.as_ptr(), 0o700) } != 0 {
        let error = std::io::Error::last_os_error();
        let state = if effect.create_missing_directories.is_empty() && mkdir_denied(&error) {
            before_first_text_mkdir(&observed)
        } else {
            State::Unknown
        };
        return Err(failure(
            Stage::CreateReservation,
            state,
            StoreError::io(&reservation_path, error),
        ));
    }
    let reservation = open_directory_at(&reservation_parent.file, name, &reservation_path)
        .map_err(|error| failure(Stage::ValidatePrivacy, State::Unknown, error))?;
    let reservation_identity = identity(&reservation.metadata().map_err(|error| {
        failure(
            Stage::ValidatePrivacy,
            State::Unknown,
            StoreError::io(&reservation_path, error),
        )
    })?);
    if reservation_identity.device != target_parent.identity.device {
        return Err(failure(
            Stage::ValidatePrivacy,
            State::Unknown,
            unsupported(
                &reservation_path,
                "reservation changed filesystem before any payload write",
            ),
        ));
    }
    if !directory_names(&reservation, &reservation_path)
        .map_err(|error| failure(Stage::ValidatePrivacy, State::Unknown, error))?
        .is_empty()
    {
        return Err(failure(
            Stage::ValidatePrivacy,
            State::Unknown,
            changed(
                &reservation_path,
                "new reservation contains foreign entries",
            ),
        ));
    }
    make_private(&reservation, &reservation_path)
        .map_err(|error| failure(Stage::ValidatePrivacy, State::Unknown, error))?;
    reservation_parent.file.sync_all().map_err(|error| {
        failure(
            Stage::CreateReservation,
            State::Unknown,
            StoreError::io(&reservation_path, error),
        )
    })?;
    observed
        .guard
        .revalidate()
        .map_err(|error| failure(Stage::Revalidate, State::Unknown, error))?;
    observed
        .directories
        .revalidate()
        .map_err(|error| failure(Stage::Revalidate, State::Unknown, error))?;
    validate_reservation_binding(&observed, &reservation, reservation_identity)
        .map_err(|error| failure(Stage::ValidatePrivacy, State::Unknown, error))?;
    let result_path = reservation_path.join("result");
    let mut result = open_file(
        &reservation,
        "result".as_ref(),
        &result_path,
        libc::O_RDWR | libc::O_CREAT | libc::O_EXCL,
    )
    .map_err(|error| failure(Stage::WriteResult, State::Unknown, error))?;
    let result_identity = identity(&result.metadata().map_err(|error| {
        failure(
            Stage::WriteResult,
            State::Unknown,
            StoreError::io(&result_path, error),
        )
    })?);
    let metadata = if let Some(target) = &observed.target {
        target.metadata.clone()
    } else {
        apply_acl(&result, &[], &result_path)
            .map_err(|error| failure(Stage::PreserveMetadata, State::Unknown, error))?;
        let mut fresh = read_metadata(&result, &result_path)
            .map_err(|error| failure(Stage::PreserveMetadata, State::Unknown, error))?;
        fresh.mode = 0o600;
        fresh
    };
    let durable = effect.footprint.root_volume_uuid.is_some()
        && effect.footprint.root_identity.device == reservation_identity.device
        && result_identity.device == reservation_identity.device;
    let owner_value = json!({
        "schema_version": if durable {2} else {1}, "protocol": "keelume-text-publication/1",
        "footprint": effect.footprint, "request": request,
        "target_parent_identity": target_parent.identity,
        "reservation_parent_identity": reservation_parent.identity,
        "reservation_identity": reservation_identity,
        "before": effect.expected_target, "after": effect.result,
        "result_identity": result_identity,
        "metadata_sha256": digest(&canonical(&metadata).map_err(|error| failure(Stage::WriteOwner, State::Unknown, error))?),
    });
    let owner_bytes = canonical(&owner_value)
        .map_err(|error| failure(Stage::WriteOwner, State::Unknown, error))?;
    let owner_path = reservation_path.join("owner.json");
    let mut owner = open_file(
        &reservation,
        "owner.json".as_ref(),
        &owner_path,
        libc::O_RDWR | libc::O_CREAT | libc::O_EXCL,
    )
    .map_err(|error| failure(Stage::WriteOwner, State::Unknown, error))?;
    // SAFETY: only the new empty marker is affected, before sensitive bytes.
    if unsafe { libc::fchmod(owner.as_raw_fd(), 0o600) } != 0 {
        return Err(failure(
            Stage::WriteOwner,
            State::Unknown,
            StoreError::io(&owner_path, std::io::Error::last_os_error()),
        ));
    }
    validate_reservation_binding(&observed, &reservation, reservation_identity)
        .map_err(|error| failure(Stage::ValidatePrivacy, State::Unknown, error))?;
    owner.write_all(&owner_bytes).map_err(|error| {
        failure(
            Stage::WriteOwner,
            State::Unknown,
            StoreError::io(&owner_path, error),
        )
    })?;
    owner.sync_all().map_err(|error| {
        failure(
            Stage::WriteOwner,
            State::Unknown,
            StoreError::io(&owner_path, error),
        )
    })?;
    let owner_stamp = stamp(&owner.metadata().map_err(|error| {
        failure(
            Stage::WriteOwner,
            State::Unknown,
            StoreError::io(&owner_path, error),
        )
    })?);
    validate_reservation_binding(&observed, &reservation, reservation_identity)
        .map_err(|error| failure(Stage::ValidatePrivacy, State::Unknown, error))?;
    result.write_all(result_bytes).map_err(|error| {
        failure(
            Stage::WriteResult,
            State::Unknown,
            StoreError::io(&result_path, error),
        )
    })?;
    apply_metadata(&result, &metadata, &result_path)
        .map_err(|error| failure(Stage::PreserveMetadata, State::Unknown, error))?;
    result.sync_all().map_err(|error| {
        failure(
            Stage::SyncResult,
            State::Unknown,
            StoreError::io(&result_path, error),
        )
    })?;
    reservation.sync_all().map_err(|error| {
        failure(
            Stage::SyncResult,
            State::Unknown,
            StoreError::io(&reservation_path, error),
        )
    })?;
    validate_target(&observed)
        .map_err(|error| failure(Stage::Revalidate, State::Unknown, error))?;
    verify_owned_file(
        &reservation,
        "owner.json",
        &owner,
        &owner_stamp.identity,
        &owner_bytes,
        None,
        &reservation_path,
    )
    .map_err(|error| failure(Stage::Revalidate, State::Unknown, error))?;
    verify_owned_file(
        &reservation,
        "result",
        &result,
        &result_identity,
        &[],
        Some((&effect.result, &metadata)),
        &reservation_path,
    )
    .map_err(|error| failure(Stage::Revalidate, State::Unknown, error))?;
    let result_stamp = stamp(&result.metadata().map_err(|error| {
        failure(
            Stage::Revalidate,
            State::Unknown,
            StoreError::io(&result_path, error),
        )
    })?);
    Ok(PreparedTextPublication {
        observed,
        effect,
        reservation,
        reservation_identity,
        result,
        result_identity,
        result_stamp,
        owner,
        owner_stamp,
        owner_bytes,
        metadata,
    })
}

impl PreparedTextPublication<'_> {
    pub fn footprint(&self) -> &TextPublicationFootprintV1 {
        &self.effect.footprint
    }

    fn validate_reservation(&self) -> Result<(), StoreError> {
        validate_reservation_binding(&self.observed, &self.reservation, self.reservation_identity)
    }

    /// The Application has just revalidated the installed mode/Git facts or
    /// current runtime source, actor, scope and clock while retaining this guard.
    pub fn publish(
        self,
        guard: &CanonicalRootGuard,
    ) -> Result<TextPublicationOutcomeV1, TextPublicationError> {
        self.publish_under_guard(TextPublicationGuard::Canonical(guard))
    }
    pub fn publish_workspace(
        self,
        guard: &ImplementationRootGuard,
    ) -> Result<TextPublicationOutcomeV1, TextPublicationError> {
        self.publish_under_guard(TextPublicationGuard::Implementation(guard))
    }
    fn publish_under_guard(
        self,
        guard: TextPublicationGuard<'_>,
    ) -> Result<TextPublicationOutcomeV1, TextPublicationError> {
        use TextPublicationStageV1 as Stage;
        use TextPublicationStateV1 as State;
        if !guard.same(self.observed.guard) {
            return Err(failure(
                Stage::Revalidate,
                State::Stage,
                changed(
                    guard.root(),
                    "publication requires its original retained canonical guard",
                ),
            ));
        }
        validate_target_stamp(&self.observed)
            .map_err(|error| failure(Stage::Revalidate, State::Unknown, error))?;
        self.validate_reservation()
            .map_err(|error| failure(Stage::Revalidate, State::Unknown, error))?;
        let reservation_path = self
            .observed
            .directories
            .root_path
            .join(self.effect.footprint.reservation.as_str());
        if directory_names(&self.reservation, &reservation_path)
            .map_err(|error| failure(Stage::Revalidate, State::Unknown, error))?
            != vec![
                std::ffi::OsString::from("owner.json"),
                std::ffi::OsString::from("result"),
            ]
        {
            return Err(failure(
                Stage::Revalidate,
                State::Unknown,
                changed(&reservation_path, "reservation fixed entries changed"),
            ));
        }
        verify_file_stamp(
            &self.reservation,
            "owner.json".as_ref(),
            &self.owner,
            &self.owner_stamp,
            &reservation_path.join("owner.json"),
        )
        .map_err(|error| failure(Stage::Revalidate, State::Unknown, error))?;
        verify_file_stamp(
            &self.reservation,
            "result".as_ref(),
            &self.result,
            &self.result_stamp,
            &reservation_path.join("result"),
        )
        .map_err(|error| failure(Stage::Revalidate, State::Unknown, error))?;
        let parent = self
            .observed
            .directories
            .parent(&self.effect.footprint.target)
            .expect("retained target parent");
        let target_path = self
            .observed
            .directories
            .root_path
            .join(self.effect.footprint.target.as_str());
        let destination = component(
            Path::new(self.effect.footprint.target.as_str())
                .file_name()
                .expect("target name"),
            &target_path,
        )
        .map_err(|error| failure(Stage::Publish, State::Stage, error))?;
        let source = CString::new("result").expect("fixed component");
        let replace = matches!(
            self.effect.expected_target,
            TextTargetStateV1::Regular { .. }
        );
        rename_result(
            &self.reservation,
            &source,
            &parent.file,
            &destination,
            replace,
            &target_path,
        )
        .map_err(|error| failure(Stage::Publish, State::Unknown, error))?;
        parent.file.sync_all().map_err(|error| {
            failure(
                Stage::SyncDestination,
                State::Unknown,
                StoreError::io(&target_path, error),
            )
        })?;
        self.reservation.sync_all().map_err(|error| {
            failure(
                Stage::SyncSource,
                State::Unknown,
                StoreError::io(&reservation_path, error),
            )
        })?;
        self.validate_reservation()
            .map_err(|error| failure(Stage::Cleanup, State::Unknown, error))?;
        let (state, actual) = observe_file(
            &parent.file,
            Path::new(self.effect.footprint.target.as_str())
                .file_name()
                .expect("target name"),
            &target_path,
        )
        .map_err(|error| failure(Stage::Cleanup, State::Unknown, error))?;
        let Some(actual) = actual else {
            return Err(failure(
                Stage::Cleanup,
                State::Third,
                changed(&target_path, "published target changed type"),
            ));
        };
        if actual.stamp.identity != self.result_identity
            || content(&actual.bytes) != self.effect.result
            || actual.metadata != self.metadata
        {
            return Err(failure(
                Stage::Cleanup,
                State::Third,
                changed(&target_path, "published target changed before cleanup"),
            ));
        }
        verify_owned_file(
            &self.reservation,
            "owner.json",
            &self.owner,
            &self.owner_stamp.identity,
            &self.owner_bytes,
            None,
            &reservation_path,
        )
        .map_err(|error| failure(Stage::Cleanup, State::Unknown, error))?;
        if directory_names(&self.reservation, &reservation_path)
            .map_err(|error| failure(Stage::Cleanup, State::Unknown, error))?
            != vec![std::ffi::OsString::from("owner.json")]
        {
            return Err(failure(
                Stage::Cleanup,
                State::Unknown,
                changed(
                    &reservation_path,
                    "foreign reservation entry prevents cleanup",
                ),
            ));
        }
        self.validate_reservation()
            .map_err(|error| failure(Stage::Cleanup, State::Unknown, error))?;
        verify_file_stamp(
            &self.reservation,
            "owner.json".as_ref(),
            &self.owner,
            &self.owner_stamp,
            &reservation_path.join("owner.json"),
        )
        .map_err(|error| failure(Stage::Cleanup, State::Unknown, error))?;
        unlink_fixed(&self.reservation, "owner.json", 0, &reservation_path)
            .map_err(|error| failure(Stage::Cleanup, State::Unknown, error))?;
        self.reservation.sync_all().map_err(|error| {
            failure(
                Stage::Cleanup,
                State::Unknown,
                StoreError::io(&reservation_path, error),
            )
        })?;
        let reservation_parent = self
            .observed
            .directories
            .parent(&self.effect.footprint.reservation)
            .expect("retained reservation parent");
        self.validate_reservation()
            .map_err(|error| failure(Stage::Cleanup, State::Unknown, error))?;
        let name = Path::new(self.effect.footprint.reservation.as_str())
            .file_name()
            .expect("reservation name");
        unlink_name(
            &reservation_parent.file,
            name,
            libc::AT_REMOVEDIR,
            &reservation_path,
        )
        .map_err(|error| failure(Stage::Cleanup, State::Unknown, error))?;
        reservation_parent.file.sync_all().map_err(|error| {
            failure(
                Stage::Cleanup,
                State::Unknown,
                StoreError::io(&reservation_path, error),
            )
        })?;
        Ok(TextPublicationOutcomeV1 {
            state: State::After,
            target: TextTargetFactsV1 {
                root_identity: self.effect.footprint.root_identity,
                path: self.effect.footprint.target,
                state,
            },
            cleanup_complete: true,
        })
    }
}

fn verify_owned_file(
    parent: &File,
    name: &str,
    file: &File,
    expected_identity: &FileIdentity,
    exact_bytes: &[u8],
    result: Option<(&TextContentFactsV1, &PreservedMetadata)>,
    reservation_path: &Path,
) -> Result<(), StoreError> {
    use std::io::{Seek, SeekFrom};
    let path = reservation_path.join(name);
    let stat = entry_stat(parent, name.as_ref(), &path)?
        .ok_or_else(|| changed(&path, "owned publication item disappeared"))?;
    let before = stamp(
        &file
            .metadata()
            .map_err(|error| StoreError::io(&path, error))?,
    );
    if stat.st_mode & libc::S_IFMT != libc::S_IFREG
        || stat.st_nlink != 1
        || before.links != 1
        || (stat.st_dev as u64, stat.st_ino as u64)
            != (expected_identity.device, expected_identity.inode)
        || before.identity != *expected_identity
    {
        return Err(changed(&path, "owned publication item identity changed"));
    }
    let mut reader = file;
    reader
        .seek(SeekFrom::Start(0))
        .map_err(|error| StoreError::io(&path, error))?;
    let mut bytes = Vec::new();
    reader
        .read_to_end(&mut bytes)
        .map_err(|error| StoreError::io(&path, error))?;
    let matches = match result {
        Some((expected, metadata)) => {
            content(&bytes) == *expected && read_metadata(file, &path)? == *metadata
        }
        None => bytes == exact_bytes,
    };
    if !matches
        || stamp(
            &file
                .metadata()
                .map_err(|error| StoreError::io(&path, error))?,
        ) != before
    {
        return Err(changed(
            &path,
            "owned publication item bytes or metadata changed",
        ));
    }
    Ok(())
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn rename_result(
    source_parent: &File,
    source: &CString,
    target_parent: &File,
    target: &CString,
    replace: bool,
    path: &Path,
) -> Result<(), StoreError> {
    if source_parent
        .metadata()
        .map_err(|error| StoreError::io(path, error))?
        .dev()
        != target_parent
            .metadata()
            .map_err(|error| StoreError::io(path, error))?
            .dev()
    {
        return Err(unsupported(
            path,
            "text publication cannot cross filesystems",
        ));
    }
    let status = if replace {
        // SAFETY: both retained parent descriptors and terminated names remain live.
        unsafe {
            libc::renameat(
                source_parent.as_raw_fd(),
                source.as_ptr(),
                target_parent.as_raw_fd(),
                target.as_ptr(),
            )
        }
    } else {
        #[cfg(target_os = "macos")]
        // SAFETY: both retained directory descriptors and names remain live.
        let status = unsafe {
            libc::renameatx_np(
                source_parent.as_raw_fd(),
                source.as_ptr(),
                target_parent.as_raw_fd(),
                target.as_ptr(),
                libc::RENAME_EXCL,
            )
        };
        #[cfg(target_os = "linux")]
        // SAFETY: both retained directory descriptors and names remain live.
        let status = unsafe {
            libc::renameat2(
                source_parent.as_raw_fd(),
                source.as_ptr(),
                target_parent.as_raw_fd(),
                target.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        };
        status
    };
    if status != 0 {
        return Err(StoreError::io(path, std::io::Error::last_os_error()));
    }
    Ok(())
}
fn unlink_fixed(parent: &File, name: &str, flags: i32, path: &Path) -> Result<(), StoreError> {
    unlink_name(parent, name.as_ref(), flags, &path.join(name))
}
fn unlink_name(parent: &File, name: &OsStr, flags: i32, path: &Path) -> Result<(), StoreError> {
    let name = component(name, path)?;
    // SAFETY: only this exact name in the retained parent is affected.
    if unsafe { libc::unlinkat(parent.as_raw_fd(), name.as_ptr(), flags) } != 0 {
        return Err(StoreError::io(path, std::io::Error::last_os_error()));
    }
    Ok(())
}

fn validate_target_stamp(observed: &ObservedTextPublication<'_>) -> Result<(), StoreError> {
    observed.guard.revalidate()?;
    validate_materials_shape(&observed.footprint.owner, &observed.directories)?;
    observed.directories.revalidate()?;
    let Some(parent) = observed.directories.parent(&observed.footprint.target) else {
        return validate_missing_directories(observed);
    };
    let path = observed
        .directories
        .root_path
        .join(observed.footprint.target.as_str());
    let name = Path::new(observed.footprint.target.as_str())
        .file_name()
        .expect("target name");
    match &observed.target {
        Some(before) => verify_file_stamp(&parent.file, name, &before.file, &before.stamp, &path),
        None if entry_stat(&parent.file, name, &path)?.is_none() => Ok(()),
        None => Err(changed(&path, "create target appeared before publication")),
    }
}

fn verify_file_stamp(
    parent: &File,
    name: &OsStr,
    file: &File,
    expected: &TextFileStampV1,
    path: &Path,
) -> Result<(), StoreError> {
    let named = entry_stat(parent, name, path)?
        .ok_or_else(|| changed(path, "publication entry disappeared before effect"))?;
    let current = stamp(
        &file
            .metadata()
            .map_err(|error| StoreError::io(path, error))?,
    );
    if named.st_mode & libc::S_IFMT != libc::S_IFREG
        || named.st_nlink != 1
        || (named.st_dev as u64, named.st_ino as u64)
            != (expected.identity.device, expected.identity.inode)
        || current != *expected
    {
        return Err(changed(
            path,
            "publication entry identity or mutation stamp changed after content verification",
        ));
    }
    Ok(())
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct TextPublicationEntryV1 {
    pub name: String,
    pub stamp: TextFileStampV1,
    pub content: TextContentFactsV1,
    pub metadata_sha256: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct TextPublicationInspectionV1 {
    pub state: TextPublicationStateV1,
    pub target: Option<TextTargetFactsV1>,
    pub reservation_identity: Option<FileIdentity>,
    pub private_reservation: bool,
    pub entries: Vec<TextPublicationEntryV1>,
    pub detail: Option<String>,
    facts: TextPublicationDiscardFactsV1,
}
impl TextPublicationInspectionV1 {
    pub fn facts(&self) -> &TextPublicationDiscardFactsV1 {
        &self.facts
    }
}
struct InspectionCut<'a> {
    inspection: TextPublicationInspectionV1,
    guard: TextPublicationGuard<'a>,
    footprint: TextPublicationFootprintV1,
    directories: TextDirectories,
    missing_directories: Vec<RepoRelativePath>,
    reservation: Option<File>,
    reservation_stamp: Option<TextFileStampV1>,
    files: BTreeMap<String, ObservedFile>,
}

pub struct ObservedTextPublicationInspection<'a> {
    cut: InspectionCut<'a>,
}
impl ObservedTextPublicationInspection<'_> {
    pub fn inspection(&self) -> &TextPublicationInspectionV1 {
        &self.cut.inspection
    }
    pub fn facts(&self) -> &TextPublicationDiscardFactsV1 {
        self.cut.inspection.facts()
    }
}

fn require_original(
    footprint: &TextPublicationFootprintV1,
    original: &[u8],
) -> Result<Value, StoreError> {
    let request = parse_json_strict(original).map_err(|error| {
        StoreError::new(StoreErrorCode::InvalidCanonicalPayload, error.to_string())
    })?;
    if canonical(&request)? != original || digest(original) != footprint.request_digest {
        return Err(StoreError::new(
            StoreErrorCode::OperationConflict,
            "inspection requires the same complete canonical original request",
        ));
    }
    Ok(request)
}
fn unavailable_inspection(
    footprint: &TextPublicationFootprintV1,
    state: TextPublicationStateV1,
    safety: TextPublicationCleanupSafetyV1,
    detail: String,
) -> Result<TextPublicationInspectionV1, StoreError> {
    let binding = digest(&canonical(
        &json!({"footprint": footprint, "state": state, "detail": detail}),
    )?);
    Ok(TextPublicationInspectionV1 {
        state,
        target: None,
        reservation_identity: None,
        private_reservation: false,
        entries: Vec::new(),
        detail: Some(detail),
        facts: TextPublicationDiscardFactsV1 {
            footprint: footprint.clone(),
            observed_binding: binding,
            cleanup_safety: safety,
        },
    })
}

/// Read-only inspection takes no runtime write lease and creates no entry.
/// Its cooperative guard detects an in-flight publisher without waiting.
/// With a cleaned reservation, facts can remain Unknown because no persistent
/// receipt or index is introduced for ordinary text publication.
pub fn inspect_text_publication(
    canonical_root: &Path,
    canonical_identity: FileIdentity,
    target_root: &Path,
    footprint: &TextPublicationFootprintV1,
    original_request: &[u8],
) -> Result<TextPublicationInspectionV1, StoreError> {
    let request = require_original(footprint, original_request)?;
    let guard = match CanonicalRootGuard::acquire(canonical_root, canonical_identity) {
        Ok(guard) => guard,
        Err(error) if error.code == StoreErrorCode::WriterBusy => {
            return unavailable_inspection(
                footprint,
                TextPublicationStateV1::InFlight,
                TextPublicationCleanupSafetyV1::InFlight,
                error.to_string(),
            );
        }
        Err(error) => {
            return unavailable_inspection(
                footprint,
                TextPublicationStateV1::Unknown,
                TextPublicationCleanupSafetyV1::Unresolved,
                error.to_string(),
            );
        }
    };
    match inspect_under_guard(
        TextPublicationGuard::Canonical(&guard),
        target_root,
        footprint,
        &request,
    ) {
        Ok(cut) => Ok(cut.inspection),
        Err(error) => unavailable_inspection(
            footprint,
            TextPublicationStateV1::Unknown,
            TextPublicationCleanupSafetyV1::Unresolved,
            error.to_string(),
        ),
    }
}

fn reservation_present(
    parent: &DirectoryBinding,
    root: &Path,
    path: &RepoRelativePath,
) -> Result<bool, StoreError> {
    let relative = Path::new(path.as_str());
    let name = relative.file_name().expect("reservation name");
    Ok(entry_stat(&parent.file, name, &root.join(relative))?.is_some())
}

fn inspect_under_guard<'a>(
    guard: TextPublicationGuard<'a>,
    target_root: &Path,
    footprint: &TextPublicationFootprintV1,
    request: &Value,
) -> Result<InspectionCut<'a>, StoreError> {
    guard.require_owner(target_root, footprint)?;
    let mut directories = TextDirectories::open(target_root, footprint.root_identity)?;
    let mut missing = BTreeMap::new();
    directories.observe_parent(
        Path::new(footprint.reservation.as_str())
            .parent()
            .expect("reservation path has parent"),
        &mut missing,
    )?;
    let missing_directories = missing.into_values().collect::<Vec<_>>();
    let mut legacy;
    let mut footprint = footprint;
    if let Some(parent) = directories.parent(&footprint.reservation)
        && let Some(old) = &footprint.legacy_reservation
        && reservation_present(parent, target_root, old)?
    {
        if reservation_present(parent, target_root, &footprint.reservation)? {
            return Err(changed(
                target_root,
                "both reservation formats exist for this request",
            ));
        }
        legacy = footprint.clone();
        legacy.reservation = old.clone();
        legacy.legacy_reservation = None;
        legacy.root_volume_uuid = None;
        footprint = &legacy;
    }
    let path = target_root.join(footprint.reservation.as_str());
    let mut reservation = None;
    let mut reservation_identity = None;
    let mut private = false;
    let mut files = BTreeMap::new();
    let mut entries = Vec::new();
    let mut detail = None;
    let mut verified_owner = None;
    let mut safety = TextPublicationCleanupSafetyV1::FixedItemsObserved;
    let mut reservation_stamp = Value::Null;
    let mut reservation_file_stamp = None;
    if let Some(parent) = directories.parent(&footprint.reservation) {
        let name = Path::new(footprint.reservation.as_str())
            .file_name()
            .expect("reservation name");
        if let Some(stat) = entry_stat(&parent.file, name, &path)? {
            if stat.st_mode & libc::S_IFMT != libc::S_IFDIR {
                return Err(changed(&path, "reservation is not a real directory"));
            }
            let directory = open_directory_at(&parent.file, name, &path)?;
            let metadata = directory
                .metadata()
                .map_err(|error| StoreError::io(&path, error))?;
            let id = identity(&metadata);
            if (id.device, id.inode) != (stat.st_dev as u64, stat.st_ino as u64) {
                return Err(changed(&path, "reservation changed during inspection"));
            }
            reservation_identity = Some(id);
            reservation_file_stamp = Some(stamp(&metadata));
            let names = directory_names(&directory, &path)?;
            private = verify_private(&directory, &path).is_ok();
            // The pre-ACL birth window contains no payload. Explicit discard can
            // remove only this observed empty, account-owned directory.
            let empty_birth = names.is_empty() && metadata.uid() == unsafe { libc::geteuid() };
            if !private && !empty_birth {
                return Err(unsupported(
                    &path,
                    "nonempty reservation privacy is unproved",
                ));
            }
            let opaque = if empty_birth && !private {
                Value::Null
            } else {
                serde_json::to_value(read_metadata(&directory, &path)?).expect("typed metadata")
            };
            reservation_stamp = json!({"stamp": stamp(&metadata), "metadata": opaque});
            for name in names {
                let Some(name) = name
                    .to_str()
                    .filter(|name| matches!(*name, "owner.json" | "result"))
                else {
                    return Err(changed(&path, "reservation contains an unfamiliar entry"));
                };
                let (_, file) = observe_file(&directory, name.as_ref(), &path.join(name))?;
                let file = file.ok_or_else(|| {
                    changed(
                        &path.join(name),
                        "reservation item is not a regular single-link file",
                    )
                })?;
                entries.push(TextPublicationEntryV1 {
                    name: name.to_owned(),
                    stamp: file.stamp.clone(),
                    content: content(&file.bytes),
                    metadata_sha256: digest(&canonical(&file.metadata)?),
                });
                files.insert(name.to_owned(), file);
            }
            if let Some(owner) = files.get("owner.json") {
                match parse_json_strict(&owner.bytes) {
                    Ok(mut marker) => {
                        let original_bytes = canonical(&marker)?;
                        let fixed_names = [
                            "schema_version",
                            "protocol",
                            "footprint",
                            "request",
                            "target_parent_identity",
                            "reservation_parent_identity",
                            "reservation_identity",
                            "before",
                            "after",
                            "result_identity",
                            "metadata_sha256",
                        ];
                        let exact_fields = marker.as_object().is_some_and(|object| {
                            object.len() == fixed_names.len()
                                && fixed_names.iter().all(|name| object.contains_key(*name))
                        });
                        let version_ok = match marker["schema_version"].as_u64() {
                            Some(1) => true,
                            Some(2) => match_marker_volume(&mut marker, footprint),
                            _ => false,
                        };
                        if original_bytes != owner.bytes
                            || !exact_fields
                            || !version_ok
                            || marker["protocol"] != json!("keelume-text-publication/1")
                            || marker["footprint"]
                                != serde_json::to_value(footprint).expect("typed footprint")
                            || marker["request"] != *request
                            || marker["reservation_identity"] != json!(id)
                            || marker["reservation_parent_identity"] != json!(parent.identity)
                            || files.get("result").is_some_and(|result| {
                                marker["result_identity"] != json!(result.stamp.identity)
                            })
                        {
                            safety = TextPublicationCleanupSafetyV1::Unresolved;
                            detail = Some("owner record conflicts with the original request or retained physical identities".to_owned());
                        } else {
                            verified_owner = Some(marker);
                        }
                    }
                    Err(_) => {
                        detail = Some(
                            "partial owner bytes retained with their exact inspection binding"
                                .to_owned(),
                        )
                    }
                }
            } else {
                detail = Some("partial reservation has no complete owner record".to_owned());
            }
            // Recheck every retained item and directory after the complete read.
            for (name, file) in &files {
                verify_file_stamp(
                    &directory,
                    name.as_ref(),
                    &file.file,
                    &file.stamp,
                    &path.join(name),
                )?;
            }
            if stamp(
                &directory
                    .metadata()
                    .map_err(|error| StoreError::io(&path, error))?,
            ) != stamp(&metadata)
            {
                return Err(changed(&path, "reservation changed during inspection"));
            }
            reservation = Some(directory);
        }
    }
    if reservation.is_none() && footprint.legacy_reservation.is_some() {
        safety = TextPublicationCleanupSafetyV1::Unresolved;
        detail = Some("no reservation at either current address; an older mount-local reservation cannot be identified without its original location".into());
    }
    validate_missing_paths(&directories, &missing_directories)?;
    directories.revalidate()?;
    guard.revalidate()?;
    // Target diagnosis never grants cleanup and never enters its binding.
    let (state, target) = match inspect_target_state(
        guard,
        target_root,
        footprint,
        verified_owner.as_ref(),
        files.contains_key("result"),
    ) {
        Ok((state, target)) => (state, Some(target)),
        Err(error) => {
            let diagnostic = format!("target diagnosis unavailable ({error})");
            match &mut detail {
                Some(detail) => {
                    detail.push_str(". ");
                    detail.push_str(&diagnostic);
                }
                None => detail = Some(diagnostic),
            }
            (TextPublicationStateV1::Unknown, None)
        }
    };
    validate_missing_paths(&directories, &missing_directories)?;
    directories.revalidate()?;
    guard.revalidate()?;
    let ancestor_identities = directories
        .bindings
        .iter()
        .map(|binding| json!({"path": binding.relative, "identity": binding.identity}))
        .collect::<Vec<_>>();
    let binding = digest(&canonical(&json!({
        "footprint": footprint, "request": request, "canonical_identity": guard.identity(),
        "ancestors": ancestor_identities, "missing_directories": missing_directories,
        "reservation": reservation_stamp, "entries": entries,
        "cleanup_safety": safety,
    }))?);
    Ok(InspectionCut {
        inspection: TextPublicationInspectionV1 {
            state,
            target,
            reservation_identity,
            private_reservation: private,
            entries,
            detail,
            facts: TextPublicationDiscardFactsV1 {
                footprint: footprint.clone(),
                observed_binding: binding,
                cleanup_safety: safety,
            },
        },
        guard,
        footprint: footprint.clone(),
        directories,
        missing_directories,
        reservation,
        reservation_stamp: reservation_file_stamp,
        files,
    })
}

// A recorded fact must have the exact JSON representation emitted by its owner.
// Serde alone can accept additional fields or a positional sequence for a struct.
fn marker_fact<T: serde::de::DeserializeOwned + Serialize>(wire: &Value) -> Option<T> {
    let parsed = T::deserialize(wire).ok()?;
    (serde_json::to_value(&parsed).ok().as_ref() == Some(wire)).then_some(parsed)
}

/// Compare historical identities only after the exact local APFS volume and root inode agree.
fn match_marker_volume(marker: &mut Value, footprint: &TextPublicationFootprintV1) -> bool {
    let Some(volume) = footprint.root_volume_uuid.as_deref() else {
        return false;
    };
    if marker["footprint"]["root_volume_uuid"].as_str() != Some(volume) {
        return false;
    }
    let old = &marker["footprint"]["root_identity"];
    if old["inode"].as_u64() != Some(footprint.root_identity.inode) {
        return false;
    }
    let Some(device) = old["device"].as_u64() else {
        return false;
    };
    let on_volume = |identity: &mut Value| {
        let Some(fields) = identity.as_object_mut() else {
            return false;
        };
        if fields.len() != 2 || fields.get("inode").and_then(Value::as_u64).is_none() {
            return false;
        }
        let Some(stored_device) = fields.get_mut("device") else {
            return false;
        };
        if stored_device.as_u64() != Some(device) {
            return false;
        }
        *stored_device = json!(footprint.root_identity.device);
        true
    };
    for key in [
        "/footprint/root_identity",
        "/target_parent_identity",
        "/reservation_parent_identity",
        "/reservation_identity",
        "/result_identity",
    ] {
        if !marker.pointer_mut(key).is_some_and(on_volume) {
            return false;
        }
    }
    let Some(after) = marker_fact::<TextContentFactsV1>(&marker["after"]) else {
        return false;
    };
    if !after.utf8
        || !after.nul_free
        || marker["metadata_sha256"]
            .as_str()
            .is_none_or(|s| Sha256Digest::new(s).is_err())
    {
        return false;
    }
    match marker_fact::<TextTargetStateV1>(&marker["before"]) {
        Some(TextTargetStateV1::Absent) => true,
        Some(TextTargetStateV1::Regular { stamp, content })
            if stamp.byte_length == content.byte_length
                && stamp.links == 1
                && stamp.mode & !0o7777 == 0 =>
        {
            marker
                .pointer_mut("/before/stamp/identity")
                .is_some_and(on_volume)
        }
        _ => false,
    }
}

fn inspect_target_state(
    guard: TextPublicationGuard<'_>,
    target_root: &Path,
    footprint: &TextPublicationFootprintV1,
    marker: Option<&Value>,
    result_present: bool,
) -> Result<(TextPublicationStateV1, TextTargetFactsV1), StoreError> {
    let observed = observe_under_guard(guard, target_root, footprint)?;
    let Some(marker) = marker else {
        return Ok((TextPublicationStateV1::Unknown, observed.facts.target));
    };
    let target_parent = observed.directories.parent(&footprint.target);
    if target_parent.is_none_or(|target| marker["target_parent_identity"] != json!(target.identity))
    {
        return Err(changed(
            &target_root.join(footprint.target.as_str()),
            "target parent differs from the publication owner record",
        ));
    }
    let target_value =
        serde_json::to_value(&observed.facts.target.state).expect("typed target state");
    let state = if target_value == marker["before"] {
        if result_present {
            TextPublicationStateV1::Stage
        } else {
            TextPublicationStateV1::Before
        }
    } else if observed.target.as_ref().is_some_and(|target| {
        json!(target.stamp.identity) == marker["result_identity"]
            && serde_json::to_value(content(&target.bytes)).ok().as_ref() == Some(&marker["after"])
    }) {
        let target = observed.target.as_ref().expect("matched regular target");
        if json!(digest(&canonical(&target.metadata)?)) == marker["metadata_sha256"] {
            TextPublicationStateV1::After
        } else {
            TextPublicationStateV1::Third
        }
    } else {
        TextPublicationStateV1::Third
    };
    Ok((state, observed.facts.target))
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct TextPublicationDiscardOutcomeV1 {
    pub target_state: TextPublicationStateV1,
    pub cleanup_complete: bool,
}

pub fn discard_observed_text_publication(
    effect: &TextPublicationDiscardEffectV1,
    observed: ObservedTextPublicationInspection<'_>,
) -> Result<TextPublicationDiscardOutcomeV1, TextPublicationError> {
    use TextPublicationStageV1 as Stage;
    use TextPublicationStateV1 as State;
    let cut = observed.cut;
    let guard = cut.guard;
    let target_root = &cut.directories.root_path;
    let path = target_root.join(effect.footprint.reservation.as_str());
    if cut.footprint != effect.footprint
        || cut.inspection.facts.observed_binding != effect.observed_binding
        || cut.inspection.facts.cleanup_safety != TextPublicationCleanupSafetyV1::FixedItemsObserved
    {
        return Err(failure(
            Stage::Cleanup,
            State::Unknown,
            changed(
                &path,
                "discard requires the exact fresh inspection and closed cleanup effect",
            ),
        ));
    }
    guard
        .revalidate()
        .map_err(|error| failure(Stage::Cleanup, State::Unknown, error))?;
    cut.directories
        .revalidate()
        .map_err(|error| failure(Stage::Cleanup, State::Unknown, error))?;
    validate_missing_paths(&cut.directories, &cut.missing_directories)
        .map_err(|error| failure(Stage::Cleanup, State::Unknown, error))?;
    let Some(reservation) = &cut.reservation else {
        if let Some(parent) = cut.directories.parent(&effect.footprint.reservation) {
            let name = Path::new(effect.footprint.reservation.as_str())
                .file_name()
                .expect("reservation name");
            if entry_stat(&parent.file, name, &path)
                .map_err(|error| failure(Stage::Cleanup, State::Unknown, error))?
                .is_some()
            {
                return Err(failure(
                    Stage::Cleanup,
                    State::Unknown,
                    changed(&path, "reservation appeared after inspection"),
                ));
            }
        }
        return Ok(TextPublicationDiscardOutcomeV1 {
            target_state: cut.inspection.state,
            cleanup_complete: true,
        });
    };
    let current_stamp =
        stamp(&reservation.metadata().map_err(|error| {
            failure(Stage::Cleanup, State::Unknown, StoreError::io(&path, error))
        })?);
    if Some(current_stamp) != cut.reservation_stamp {
        return Err(failure(
            Stage::Cleanup,
            State::Unknown,
            changed(&path, "reservation metadata changed after inspection"),
        ));
    }
    for (name, file) in &cut.files {
        verify_file_stamp(
            reservation,
            name.as_ref(),
            &file.file,
            &file.stamp,
            &path.join(name),
        )
        .map_err(|error| failure(Stage::Cleanup, State::Unknown, error))?;
    }
    let mut remaining = cut
        .files
        .keys()
        .map(|name| std::ffi::OsString::from(name.as_str()))
        .collect::<Vec<_>>();
    for name in ["result", "owner.json"] {
        let Some(file) = cut.files.get(name) else {
            continue;
        };
        cut.directories
            .revalidate()
            .map_err(|error| failure(Stage::Cleanup, State::Unknown, error))?;
        guard
            .revalidate()
            .map_err(|error| failure(Stage::Cleanup, State::Unknown, error))?;
        validate_reservation_directory(
            guard,
            &cut.directories,
            &cut.footprint,
            reservation,
            cut.inspection
                .reservation_identity
                .expect("present inspected reservation"),
        )
        .map_err(|error| failure(Stage::Cleanup, State::Unknown, error))?;
        if directory_names(reservation, &path)
            .map_err(|error| failure(Stage::Cleanup, State::Unknown, error))?
            != remaining
        {
            return Err(failure(
                Stage::Cleanup,
                State::Unknown,
                changed(&path, "reservation entries changed before discard"),
            ));
        }
        verify_file_stamp(
            reservation,
            name.as_ref(),
            &file.file,
            &file.stamp,
            &path.join(name),
        )
        .map_err(|error| failure(Stage::Cleanup, State::Unknown, error))?;
        unlink_fixed(reservation, name, 0, &path)
            .map_err(|error| failure(Stage::Cleanup, State::Unknown, error))?;
        remaining.retain(|remaining| remaining != name);
    }
    reservation
        .sync_all()
        .map_err(|error| failure(Stage::Cleanup, State::Unknown, StoreError::io(&path, error)))?;
    if !directory_names(reservation, &path)
        .map_err(|error| failure(Stage::Cleanup, State::Unknown, error))?
        .is_empty()
    {
        return Err(failure(
            Stage::Cleanup,
            State::Unknown,
            changed(&path, "discard refuses a nonempty reservation"),
        ));
    }
    cut.directories
        .revalidate()
        .map_err(|error| failure(Stage::Cleanup, State::Unknown, error))?;
    guard
        .revalidate()
        .map_err(|error| failure(Stage::Cleanup, State::Unknown, error))?;
    let metadata = reservation
        .metadata()
        .map_err(|error| failure(Stage::Cleanup, State::Unknown, StoreError::io(&path, error)))?;
    // SAFETY: geteuid observes the current OS account for this exact empty directory.
    if metadata.uid() != unsafe { libc::geteuid() } {
        return Err(failure(
            Stage::Cleanup,
            State::Unknown,
            changed(&path, "reservation owner changed before rmdir"),
        ));
    }
    if cut.inspection.private_reservation {
        verify_private(reservation, &path)
            .map_err(|error| failure(Stage::Cleanup, State::Unknown, error))?;
    } else if Some(stamp(&metadata)) != cut.reservation_stamp {
        return Err(failure(
            Stage::Cleanup,
            State::Unknown,
            changed(&path, "empty reservation metadata changed before rmdir"),
        ));
    }
    let parent = cut
        .directories
        .parent(&effect.footprint.reservation)
        .expect("inspected reservation parent");
    let name = Path::new(effect.footprint.reservation.as_str())
        .file_name()
        .expect("reservation name");
    let actual = entry_stat(&parent.file, name, &path)
        .map_err(|error| failure(Stage::Cleanup, State::Unknown, error))?
        .ok_or_else(|| {
            failure(
                Stage::Cleanup,
                State::Unknown,
                changed(&path, "reservation disappeared before rmdir"),
            )
        })?;
    if cut.inspection.reservation_identity
        != Some(FileIdentity {
            device: actual.st_dev as u64,
            inode: actual.st_ino as u64,
        })
        || actual.st_mode & libc::S_IFMT != libc::S_IFDIR
    {
        return Err(failure(
            Stage::Cleanup,
            State::Unknown,
            changed(&path, "reservation identity changed before rmdir"),
        ));
    }
    unlink_name(&parent.file, name, libc::AT_REMOVEDIR, &path)
        .map_err(|error| failure(Stage::Cleanup, State::Unknown, error))?;
    parent
        .file
        .sync_all()
        .map_err(|error| failure(Stage::Cleanup, State::Unknown, StoreError::io(&path, error)))?;
    Ok(TextPublicationDiscardOutcomeV1 {
        target_state: cut.inspection.state,
        cleanup_complete: true,
    })
}

fn validate_missing_directories(observed: &ObservedTextPublication<'_>) -> Result<(), StoreError> {
    validate_missing_paths(&observed.directories, &observed.facts.missing_directories)
}

fn validate_missing_paths(
    directories: &TextDirectories,
    missing: &[RepoRelativePath],
) -> Result<(), StoreError> {
    for relative in missing {
        let relative = Path::new(relative.as_str());
        let Some(parent) = directories
            .by_path
            .get(relative.parent().expect("directory parent"))
        else {
            continue;
        };
        if entry_stat(
            &directories.bindings[*parent].file,
            relative.file_name().expect("directory name"),
            &directories.root_path.join(relative),
        )?
        .is_some()
        {
            return Err(changed(
                relative,
                "previously missing publication ancestor appeared",
            ));
        }
    }
    Ok(())
}

fn validate_reservation_binding(
    observed: &ObservedTextPublication<'_>,
    reservation: &File,
    expected: FileIdentity,
) -> Result<(), StoreError> {
    validate_reservation_directory(
        observed.guard,
        &observed.directories,
        &observed.footprint,
        reservation,
        expected,
    )
}

fn validate_reservation_directory(
    guard: TextPublicationGuard<'_>,
    directories: &TextDirectories,
    footprint: &TextPublicationFootprintV1,
    reservation: &File,
    expected: FileIdentity,
) -> Result<(), StoreError> {
    let path = directories.root_path.join(footprint.reservation.as_str());
    guard.revalidate()?;
    directories.revalidate()?;
    let parent = directories
        .parent(&footprint.reservation)
        .expect("retained reservation parent");
    let name = Path::new(footprint.reservation.as_str())
        .file_name()
        .expect("reservation name");
    let stat = entry_stat(&parent.file, name, &path)?
        .ok_or_else(|| changed(&path, "reservation disappeared"))?;
    if stat.st_mode & libc::S_IFMT != libc::S_IFDIR
        || (stat.st_dev as u64, stat.st_ino as u64) != (expected.device, expected.inode)
        || identity(
            &reservation
                .metadata()
                .map_err(|error| StoreError::io(&path, error))?,
        ) != expected
    {
        return Err(changed(
            &path,
            "reservation path or retained descriptor changed",
        ));
    }
    verify_private(reservation, &path)
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn list_attributes(_file: &File, path: &Path) -> Result<Vec<ExtendedAttribute>, StoreError> {
    Err(unsupported(path, "text metadata requires macOS or Linux"))
}
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn remove_attribute(_file: &File, _name: &[u8], path: &Path) -> Result<(), StoreError> {
    Err(unsupported(path, "text metadata requires macOS or Linux"))
}
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn set_attribute(
    _file: &File,
    _attribute: &ExtendedAttribute,
    path: &Path,
) -> Result<(), StoreError> {
    Err(unsupported(path, "text metadata requires macOS or Linux"))
}
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn read_acl(_file: &File, path: &Path) -> Result<Vec<u8>, StoreError> {
    Err(unsupported(
        path,
        "text ACL preservation requires macOS or Linux",
    ))
}
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn apply_acl(_file: &File, _bytes: &[u8], path: &Path) -> Result<(), StoreError> {
    Err(unsupported(
        path,
        "text ACL preservation requires macOS or Linux",
    ))
}
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn make_private(_file: &File, path: &Path) -> Result<(), StoreError> {
    Err(unsupported(
        path,
        "private reservation requires macOS or Linux",
    ))
}
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn verify_private(_file: &File, path: &Path) -> Result<(), StoreError> {
    Err(unsupported(
        path,
        "private reservation requires macOS or Linux",
    ))
}
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn rename_result(
    _source_parent: &File,
    _source: &CString,
    _target_parent: &File,
    _target: &CString,
    _replace: bool,
    path: &Path,
) -> Result<(), StoreError> {
    Err(unsupported(
        path,
        "atomic text publication requires macOS or Linux",
    ))
}

/// A caller already holding the canonical guard uses this same read-only cut
/// for fresh Engine discard admission, without acquiring a second flock.
pub fn inspect_text_publication_with_guard<'a>(
    guard: &'a CanonicalRootGuard,
    target_root: &Path,
    footprint: &TextPublicationFootprintV1,
    original_request: &[u8],
) -> Result<ObservedTextPublicationInspection<'a>, StoreError> {
    let request = require_original(footprint, original_request)?;
    Ok(ObservedTextPublicationInspection {
        cut: inspect_under_guard(
            TextPublicationGuard::Canonical(guard),
            target_root,
            footprint,
            &request,
        )?,
    })
}

fn validate_materials_shape(
    owner: &TextPublicationOwnerV1,
    directories: &TextDirectories,
) -> Result<(), StoreError> {
    if *owner == TextPublicationOwnerV1::Materials {
        if let Some(index) = directories.by_path.get(Path::new(".keelume/materials")) {
            crate::identity::validate_materials_directory(
                &directories.bindings[*index].file,
                &directories.root_path.join(".keelume/materials"),
            )?;
        }
    }
    Ok(())
}

/// Read current path bytes and metadata without a runtime write lease or a reservation.
pub fn inspect_workspace_path(
    guard: &ImplementationRootGuard,
    path: &RepoRelativePath,
) -> Result<TextTargetFactsV1, StoreError> {
    read_workspace_path_bytes(guard, path).map(|(facts, _)| facts)
}

/// Facts and original bytes from the same no-follow file observation. Missing
/// and unsupported entries retain their facts and have no text bytes.
pub fn read_workspace_path_bytes(
    guard: &ImplementationRootGuard,
    path: &RepoRelativePath,
) -> Result<(TextTargetFactsV1, Option<Vec<u8>>), StoreError> {
    read_path_bytes(TextPublicationGuard::Implementation(guard), path)
}

/// Enumerate only the immediate entries of a selected Report directory, through
/// the same retained no-follow descriptors used to read its materials.
pub fn report_directory_names(
    guard: &CanonicalRootGuard,
    directory: &RepoRelativePath,
) -> Result<Vec<std::ffi::OsString>, StoreError> {
    let path = Path::new(directory.as_str());
    if !path.starts_with(".keelume/materials/reports")
        || path == Path::new(".keelume/materials/reports")
    {
        return Err(changed(path, "select a scoped Report directory"));
    }
    let root = TextPublicationGuard::Canonical(guard);
    root.revalidate()?;
    let mut directories = TextDirectories::open(root.root(), root.identity())?;
    directories.observe_parent(path, &mut BTreeMap::new())?;
    validate_materials_shape(&TextPublicationOwnerV1::Materials, &directories)?;
    let names = match directories.by_path.get(path) {
        Some(index) => crate::identity::directory_names(
            &directories.bindings[*index].file,
            &root.root().join(path),
        )?,
        None => Vec::new(),
    };
    directories.revalidate()?;
    root.revalidate()?;
    Ok(names)
}

/// The named canonical material consumer shares the same physical observation,
/// without a publication footprint or reservation.
pub fn read_material_path_bytes(
    guard: &CanonicalRootGuard,
    path: &RepoRelativePath,
) -> Result<(TextTargetFactsV1, Option<Vec<u8>>), StoreError> {
    read_path_bytes(TextPublicationGuard::Canonical(guard), path)
}

fn read_path_bytes(
    guard: TextPublicationGuard<'_>,
    path: &RepoRelativePath,
) -> Result<(TextTargetFactsV1, Option<Vec<u8>>), StoreError> {
    guard.revalidate()?;
    let mut directories = TextDirectories::open(guard.root(), guard.identity())?;
    let mut missing = BTreeMap::new();
    directories.observe_parent(
        Path::new(path.as_str()).parent().expect("relative path"),
        &mut missing,
    )?;
    if matches!(guard, TextPublicationGuard::Canonical(_)) {
        validate_materials_shape(&TextPublicationOwnerV1::Materials, &directories)?;
    }
    let (state, observed) = match directories.parent(path) {
        Some(parent) => observe_file(
            &parent.file,
            Path::new(path.as_str()).file_name().expect("leaf"),
            &guard.root().join(path.as_str()),
        )?,
        None => (TextTargetStateV1::Absent, None),
    };
    directories.revalidate()?;
    guard.revalidate()?;
    Ok((
        TextTargetFactsV1 {
            root_identity: guard.identity(),
            path: path.clone(),
            state,
        },
        observed.map(|file| file.bytes),
    ))
}

pub fn inspect_workspace_text(
    root: &Path,
    identity: FileIdentity,
    footprint: &TextPublicationFootprintV1,
    original_request: &[u8],
) -> Result<TextPublicationInspectionV1, StoreError> {
    let request = require_original(footprint, original_request)?;
    let guard = match ImplementationRootGuard::acquire(root, identity) {
        Ok(guard) => guard,
        Err(error) => {
            return unavailable_inspection(
                footprint,
                if error.code == StoreErrorCode::WriterBusy {
                    TextPublicationStateV1::InFlight
                } else {
                    TextPublicationStateV1::Unknown
                },
                if error.code == StoreErrorCode::WriterBusy {
                    TextPublicationCleanupSafetyV1::InFlight
                } else {
                    TextPublicationCleanupSafetyV1::Unresolved
                },
                error.to_string(),
            );
        }
    };
    match inspect_under_guard(
        TextPublicationGuard::Implementation(&guard),
        root,
        footprint,
        &request,
    ) {
        Ok(cut) => Ok(cut.inspection),
        Err(error) => unavailable_inspection(
            footprint,
            TextPublicationStateV1::Unknown,
            TextPublicationCleanupSafetyV1::Unresolved,
            error.to_string(),
        ),
    }
}

pub fn inspect_workspace_text_with_guard<'a>(
    guard: &'a ImplementationRootGuard,
    footprint: &TextPublicationFootprintV1,
    original_request: &[u8],
) -> Result<ObservedTextPublicationInspection<'a>, StoreError> {
    let request = require_original(footprint, original_request)?;
    Ok(ObservedTextPublicationInspection {
        cut: inspect_under_guard(
            TextPublicationGuard::Implementation(guard),
            guard.root(),
            footprint,
            &request,
        )?,
    })
}

impl ObservedTextPublication<'_> {
    pub(crate) fn validate_workspace_file(&self) -> Result<(), StoreError> {
        if !matches!(self.guard, TextPublicationGuard::Implementation(_)) {
            return Err(changed(
                self.directories.root_path.as_path(),
                "workspace file effect requires its implementation guard",
            ));
        }
        validate_target_stamp(self)
    }
    pub(crate) fn workspace_parent_device(&self) -> u64 {
        let parent = Path::new(self.footprint.target.as_str())
            .parent()
            .expect("relative path has a parent");
        let index = parent
            .ancestors()
            .find_map(|path| self.directories.by_path.get(path))
            .expect("retained root is an ancestor");
        self.directories.bindings[*index].identity.device
    }
    pub(crate) fn create_workspace_parents(
        &mut self,
        paths: &[RepoRelativePath],
    ) -> Result<(), StoreError> {
        self.validate_workspace_file()?;
        if paths != self.facts.missing_directories {
            return Err(changed(
                &self.directories.root_path,
                "workspace parent effects differ from the exact observed missing ancestors",
            ));
        }
        self.directories.create_missing(paths)?;
        self.validate_workspace_file()
    }
    pub(crate) fn workspace_parent(&self) -> Result<(&File, &OsStr, PathBuf), StoreError> {
        let path = self
            .directories
            .root_path
            .join(self.footprint.target.as_str());
        let parent = self
            .directories
            .parent(&self.footprint.target)
            .ok_or_else(|| changed(&path, "workspace file effect requires an existing parent"))?;
        Ok((
            &parent.file,
            Path::new(self.footprint.target.as_str())
                .file_name()
                .expect("leaf"),
            path,
        ))
    }
    pub(crate) fn sync_workspace_source(&self) -> Result<(), StoreError> {
        let target = self
            .target
            .as_ref()
            .ok_or_else(|| changed(&self.directories.root_path, "workspace source absent"))?;
        target.file.sync_all().map_err(|error| {
            StoreError::io(
                &self
                    .directories
                    .root_path
                    .join(self.footprint.target.as_str()),
                error,
            )
        })
    }
    pub(crate) fn workspace_after_remove(&self) -> Result<TextTargetFactsV1, StoreError> {
        let (parent, name, path) = self.workspace_parent()?;
        self.guard.revalidate()?;
        self.directories.revalidate()?;
        let (state, _) = observe_file(parent, name, &path)?;
        if state != TextTargetStateV1::Absent {
            return Err(changed(&path, "source exists after workspace file effect"));
        }
        Ok(TextTargetFactsV1 {
            state,
            ..self.facts.target.clone()
        })
    }
    pub(crate) fn workspace_after_move(
        &self,
        destination: &ObservedTextPublication<'_>,
    ) -> Result<TextTargetFactsV1, StoreError> {
        let (parent, name, path) = destination.workspace_parent()?;
        destination.guard.revalidate()?;
        destination.directories.revalidate()?;
        let (state, actual) = observe_file(parent, name, &path)?;
        let before = self
            .target
            .as_ref()
            .ok_or_else(|| changed(&path, "source observation missing"))?;
        let after = actual.ok_or_else(|| changed(&path, "move destination is not regular"))?;
        if after.stamp.identity != before.stamp.identity
            || after.bytes != before.bytes
            || after.metadata != before.metadata
        {
            return Err(changed(
                &path,
                "move destination differs from the original inode, content or metadata",
            ));
        }
        Ok(TextTargetFactsV1 {
            state,
            ..destination.facts.target.clone()
        })
    }
}
