use std::{
    ffi::CString,
    fs::File,
    io::{Read, Seek, SeekFrom, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::MetadataExt,
    },
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

use crate::error::{AppendError, AppendObservation, AppendStage, StoreError, StoreErrorCode};
use crate::identity::{RootLockIdentity, file_identity, open_directory_nofollow};
use crate::replay_candidate::{AuthorityFileKindV1, AuthorityFileStampV1};

static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(1);

/// Opt-in synchronous Store transfer counters, not physical disk I/O. Reads
/// count completed buffers only; failed reads may have transferred uncounted
/// bytes. Writes count successful File::write chunks, even if publication fails.
/// Sync counts are attempted/completed sync_all or sync_data API calls, not
/// OS syscalls or hardware flushes; failures before the call are not attempts.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, serde::Serialize)]
pub struct StoreIoWork {
    pub metadata_calls: u64,
    pub directory_reads: u64,
    pub directory_entries: u64,
    pub completed_reads: u64,
    pub completed_range_reads: u64,
    pub completed_read_bytes: u64,
    pub failed_reads: u64,
    pub write_chunks: u64,
    pub written_bytes: u64,
    pub runtime_write_chunks: u64,
    pub runtime_written_bytes: u64,
    pub current_acquisitions: u64,
    pub current_source_checks: u64,
    pub artifact_reads: u64,
    pub artifact_read_bytes: u64,
    pub retained_artifact_reuses: u64,
    pub retained_artifact_bytes: u64,
    pub sync_attempts: u64,
    pub completed_syncs: u64,
}

thread_local! {
    static IO_WORK: std::cell::RefCell<Option<(PathBuf, StoreIoWork)>> = const { std::cell::RefCell::new(None) };
}

/// Observes all Store handles on this thread. The explicit runtime directory
/// classifies transfers only; it grants no path access or cache validity.
/// Nested probes are refused and the guard cannot move to another thread.
pub struct StoreIoProbe(std::marker::PhantomData<std::rc::Rc<()>>);

impl StoreIoProbe {
    pub fn start(runtime_directory: &Path) -> Option<Self> {
        IO_WORK.with(|slot| {
            let mut slot = slot.borrow_mut();
            if slot.is_some() || !runtime_directory.is_absolute() {
                return None;
            }
            if !crate::identity::start_layout_observation() {
                return None;
            }
            *slot = Some((runtime_directory.to_owned(), StoreIoWork::default()));
            Some(Self(std::marker::PhantomData))
        })
    }

    pub fn snapshot(&self) -> StoreIoWork {
        let mut work =
            IO_WORK.with(|slot| slot.borrow().as_ref().expect("probe owns this thread").1);
        let layout = crate::identity::layout_observation();
        work.metadata_calls = layout.metadata_calls;
        work.directory_reads = layout.directory_reads;
        work.directory_entries = layout.directory_entries;
        work
    }
}

impl Drop for StoreIoProbe {
    fn drop(&mut self) {
        IO_WORK.with(|slot| *slot.borrow_mut() = None);
        crate::identity::stop_layout_observation();
    }
}

pub(crate) enum CurrentWork {
    Acquisition,
    SourceCheck,
    ArtifactRead(u64),
    ArtifactReuse(u64),
}

pub(crate) fn record_current_work(observation: CurrentWork) {
    IO_WORK.with(|slot| {
        if let Some((_, work)) = slot.borrow_mut().as_mut() {
            match observation {
                CurrentWork::Acquisition => work.current_acquisitions += 1,
                CurrentWork::SourceCheck => work.current_source_checks += 1,
                CurrentWork::ArtifactRead(bytes) => {
                    work.artifact_reads += 1;
                    work.artifact_read_bytes += bytes;
                }
                CurrentWork::ArtifactReuse(bytes) => {
                    work.retained_artifact_reuses += 1;
                    work.retained_artifact_bytes += bytes;
                }
            }
        }
    });
}

fn observed_sync(result: std::io::Result<()>) -> std::io::Result<()> {
    IO_WORK.with(|slot| {
        if let Some((_, work)) = slot.borrow_mut().as_mut() {
            work.sync_attempts += 1;
            work.completed_syncs += u64::from(result.is_ok());
        }
    });
    result
}

fn record_read(result: &Result<Vec<u8>, StoreError>, range: bool) {
    record_read_length(
        result.as_ref().map(|bytes| bytes.len()).map_err(|_| ()),
        range,
    );
}

fn record_read_length(result: Result<usize, ()>, range: bool) {
    IO_WORK.with(|slot| {
        if let Some((_, work)) = slot.borrow_mut().as_mut() {
            match result {
                Ok(length) => {
                    work.completed_reads += 1;
                    work.completed_range_reads += u64::from(range);
                    work.completed_read_bytes += length as u64;
                }
                Err(_) => work.failed_reads += 1,
            }
        }
    });
}

fn record_write(path: &Path, bytes: usize) {
    IO_WORK.with(|slot| {
        if let Some((runtime, work)) = slot.borrow_mut().as_mut() {
            work.write_chunks += 1;
            work.written_bytes += bytes as u64;
            if path.starts_with(runtime) {
                work.runtime_write_chunks += 1;
                work.runtime_written_bytes += bytes as u64;
            }
        }
    });
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum FaultPoint {
    BeforeAuthorityRootCreate,
    AfterAuthorityRootCreate,
    AfterProjectRootSync,
    AfterDirectoryComponentSync(usize),
    AfterBootstrapTempCreate,
    AfterBootstrapTempPartialWrite(usize),
    AfterBootstrapTempSync,
    AfterBootstrapPublish,
    AfterTempSync,
    BeforeNoClobberPersist,
    AfterPublish,
    AfterParentSync,
    BeforeEventAppend,
    AfterEventPartialWrite(usize),
    AfterEventSync,
    AfterCacheReplayBeforeStampCapture,
    BeforeCachePublish,
    AfterReadScan,
    BeforeCurrentBasePublish,
    AfterCurrentBaseSync,
    BeforeCurrentPointerPublish,
    AfterCurrentPointerRename,
    AfterCurrentPointerSync,
    BeforeContentChunkPublish(u64),
    AfterContentChunkSync(u64),
    AfterContentReadChunk(u64),
    BeforeCurrentCleanupUnlink(usize),
    AfterCurrentCleanupUnlink(usize),
    BeforeCurrentCleanupParentSync(usize),
    AfterCurrentCleanupParentSync(usize),
}

/// Explicit descriptor scope for filesystem effects and reads.
///
/// The project descriptor is acquired once. After bind_authority, every child
/// traversal starts at the same .cpb descriptor and checks its live name first.
/// Parent descriptors remain owned across opens, publication and fault hooks.
pub(crate) struct IoScope {
    project_path: PathBuf,
    project: File,
    authority: Option<(File, RootLockIdentity)>,
}

pub(crate) struct ScopedParent {
    directory: File,
    name: CString,
    path: PathBuf,
}

impl IoScope {
    pub(crate) fn open_project(path: &Path) -> Result<Self, StoreError> {
        Ok(Self {
            project_path: path.to_owned(),
            project: open_directory_nofollow(path)?,
            authority: None,
        })
    }

    pub(crate) fn bind_authority(mut self) -> Result<Self, StoreError> {
        let authority = open_directory_at(
            &self.project,
            ".keelume".as_ref(),
            &self.project_path.join(".keelume"),
        )?;
        let identity = file_identity(&authority)?;
        self.authority = Some((authority, identity));
        self.check_binding()?;
        Ok(self)
    }

    /// A newly bound initialization target must still be empty. This rejects a
    /// complete or partial authority substituted before the first open, while
    /// check_binding rejects a replacement after that descriptor was retained.
    pub(crate) fn require_empty_authority(&self) -> Result<(), StoreError> {
        self.check_binding()?;
        let path = self.project_path.join(".keelume");
        let (authority, _) = self.authority.as_ref().ok_or_else(|| {
            StoreError::at_path(
                StoreErrorCode::WriterLeaseMismatch,
                &path,
                "empty-authority check requires a bound directory",
            )
        })?;
        let directory = open_directory_at(authority, ".".as_ref(), &path)?;
        let empty = directory_is_empty(directory, &path)?;
        self.check_binding()?;
        if !empty {
            return Err(StoreError::at_path(
                StoreErrorCode::AlreadyInitializedDifferently,
                path,
                "initialization target acquired entries before bootstrap",
            ));
        }
        Ok(())
    }

    pub(crate) fn lock_directory(&self) -> Result<File, StoreError> {
        self.check_binding()?;
        let (authority, _) = self.authority.as_ref().ok_or_else(|| {
            StoreError::new(
                StoreErrorCode::WriterLeaseMismatch,
                "lock requires bound authority",
            )
        })?;
        open_directory_at(authority, ".".as_ref(), &self.project_path.join(".keelume"))
    }

    pub(crate) fn authority_identity(&self) -> Result<RootLockIdentity, StoreError> {
        self.authority
            .as_ref()
            .map(|(_, identity)| *identity)
            .ok_or_else(|| {
                StoreError::new(
                    StoreErrorCode::WriterLeaseMismatch,
                    "filesystem scope has no authority binding",
                )
            })
    }

    fn check_binding(&self) -> Result<(), StoreError> {
        let current_project = open_directory_nofollow(&self.project_path)?;
        if file_identity(&current_project)? != file_identity(&self.project)? {
            return Err(StoreError::at_path(
                StoreErrorCode::WriterLeaseMismatch,
                &self.project_path,
                "project root descriptor no longer matches its path",
            ));
        }
        if let Some((authority, expected)) = &self.authority {
            let current = open_directory_at(
                &self.project,
                ".keelume".as_ref(),
                &self.project_path.join(".keelume"),
            )?;
            if file_identity(&current)? != *expected || file_identity(authority)? != *expected {
                return Err(StoreError::at_path(
                    StoreErrorCode::WriterLeaseMismatch,
                    self.project_path.join(".keelume"),
                    "authority descriptor no longer matches its path",
                ));
            }
        }
        Ok(())
    }

    fn directory(&self, path: &Path) -> Result<File, StoreError> {
        self.check_binding()?;
        let relative = path.strip_prefix(&self.project_path).map_err(|_| {
            StoreError::at_path(
                StoreErrorCode::WriterLeaseMismatch,
                path,
                "I/O path is outside its project descriptor",
            )
        })?;
        let components = relative
            .components()
            .map(|component| match component {
                std::path::Component::Normal(name) => Ok(name),
                _ => Err(StoreError::at_path(
                    StoreErrorCode::WriterLeaseMismatch,
                    path,
                    "I/O path has a non-normal component",
                )),
            })
            .collect::<Result<Vec<_>, _>>()?;
        let mut index = 0;
        let mut current = if let Some((authority, _)) = &self.authority {
            if components.is_empty() {
                return self
                    .project
                    .try_clone()
                    .map_err(|error| StoreError::io(path, error));
            }
            if components[0] != ".keelume" {
                return Err(StoreError::at_path(
                    StoreErrorCode::WriterLeaseMismatch,
                    path,
                    "bound I/O path is outside authority",
                ));
            }
            index = 1;
            authority
                .try_clone()
                .map_err(|error| StoreError::io(path, error))?
        } else {
            self.project
                .try_clone()
                .map_err(|error| StoreError::io(path, error))?
        };
        for name in &components[index..] {
            current = open_directory_at(&current, name, path)?;
        }
        Ok(current)
    }

    pub(crate) fn parent(&self, path: &Path) -> Result<ScopedParent, StoreError> {
        let parent = path.parent().ok_or_else(|| {
            StoreError::at_path(
                StoreErrorCode::WriterLeaseMismatch,
                path,
                "I/O path has no parent",
            )
        })?;
        let name = path.file_name().ok_or_else(|| {
            StoreError::at_path(
                StoreErrorCode::WriterLeaseMismatch,
                path,
                "I/O path has no final component",
            )
        })?;
        Ok(ScopedParent {
            directory: self.directory(parent)?,
            name: name_cstring(name, path)?,
            path: path.to_owned(),
        })
    }

    pub(crate) fn open_file(&self, path: &Path, flags: i32) -> Result<File, StoreError> {
        self.parent(path)?.open_file(flags)
    }

    pub(crate) fn available_bytes(&self, path: &Path) -> Result<Option<u64>, StoreError> {
        let directory = self.directory(path)?;
        let mut stat = std::mem::MaybeUninit::<libc::statvfs>::uninit();
        // SAFETY: the directory descriptor is owned and stat points to writable
        // storage for exactly one statvfs structure.
        if unsafe { libc::fstatvfs(directory.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error().is_some_and(|code| {
                code == libc::ENOSYS || code == libc::ENOTSUP || code == libc::EINVAL
            }) {
                return Ok(None);
            }
            return Err(StoreError::io(path, error));
        }
        // SAFETY: fstatvfs returned success and initialized the structure.
        let stat = unsafe { stat.assume_init() };
        if stat.f_frsize == 0 {
            return Ok(None);
        }
        let bytes = (stat.f_bavail as u128).checked_mul(stat.f_frsize as u128);
        Ok(bytes.and_then(|bytes| u64::try_from(bytes).ok()))
    }

    pub(crate) fn directory_stamp(&self, path: &Path) -> Result<AuthorityFileStampV1, StoreError> {
        let directory = self.directory(path)?;
        let metadata = directory
            .metadata()
            .map_err(|error| StoreError::io(path, error))?;
        metadata_stamp(
            &self.project_path,
            path,
            &metadata,
            AuthorityFileKindV1::Directory,
        )
    }

    pub(crate) fn file_stamp(&self, path: &Path) -> Result<AuthorityFileStampV1, StoreError> {
        let file = self.open_file(path, libc::O_RDONLY)?;
        let metadata = file
            .metadata()
            .map_err(|error| StoreError::io(path, error))?;
        metadata_stamp(
            &self.project_path,
            path,
            &metadata,
            AuthorityFileKindV1::File,
        )
    }

    fn create_dir(&self, path: &Path) -> Result<(), StoreError> {
        let parent = self.parent(path)?;
        // SAFETY: the directory descriptor and terminated component are owned.
        if unsafe { libc::mkdirat(parent.directory.as_raw_fd(), parent.name.as_ptr(), 0o777) } != 0
        {
            return Err(StoreError::io(path, std::io::Error::last_os_error()));
        }
        Ok(())
    }
}

impl ScopedParent {
    pub(crate) fn open_file(&self, flags: i32) -> Result<File, StoreError> {
        // SAFETY: parent and component are owned; mode is used only for O_CREAT.
        let fd = unsafe {
            libc::openat(
                self.directory.as_raw_fd(),
                self.name.as_ptr(),
                flags | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
                0o666,
            )
        };
        if fd < 0 {
            return Err(StoreError::io(&self.path, std::io::Error::last_os_error()));
        }
        // SAFETY: successful openat returned a new descriptor owned here.
        let file = unsafe { File::from_raw_fd(fd) };
        let metadata = file
            .metadata()
            .map_err(|error| StoreError::io(&self.path, error))?;
        if !metadata.is_file()
            || (flags & (libc::O_WRONLY | libc::O_RDWR) != 0 && metadata.nlink() != 1)
        {
            return Err(StoreError::at_path(
                StoreErrorCode::AlreadyInitializedDifferently,
                &self.path,
                "I/O requires a regular file; mutable files cannot have multiple links",
            ));
        }
        Ok(file)
    }

    pub(crate) fn link_to(&self, destination: &Self) -> Result<NoClobber, StoreError> {
        // SAFETY: both parent descriptors and component strings remain owned.
        let result = unsafe {
            libc::linkat(
                self.directory.as_raw_fd(),
                self.name.as_ptr(),
                destination.directory.as_raw_fd(),
                destination.name.as_ptr(),
                0,
            )
        };
        if result == 0 {
            return Ok(NoClobber::Published);
        }
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::AlreadyExists {
            Ok(NoClobber::Exists)
        } else {
            Err(StoreError::io(&destination.path, error))
        }
    }

    pub(crate) fn rename_to(&self, destination: &Self) -> Result<(), StoreError> {
        // SAFETY: rename uses owned descriptors and never resolves either parent again.
        if unsafe {
            libc::renameat(
                self.directory.as_raw_fd(),
                self.name.as_ptr(),
                destination.directory.as_raw_fd(),
                destination.name.as_ptr(),
            )
        } != 0
        {
            return Err(StoreError::io(
                &destination.path,
                std::io::Error::last_os_error(),
            ));
        }
        Ok(())
    }

    pub(crate) fn remove(&self) {
        // SAFETY: unlinkat affects only this name in its retained parent.
        unsafe {
            libc::unlinkat(self.directory.as_raw_fd(), self.name.as_ptr(), 0);
        }
    }
}

fn name_cstring(name: &std::ffi::OsStr, path: &Path) -> Result<CString, StoreError> {
    CString::new(name.as_encoded_bytes()).map_err(|_| {
        StoreError::at_path(
            StoreErrorCode::WriterLeaseMismatch,
            path,
            "I/O component contains NUL",
        )
    })
}

fn open_directory_at(
    parent: &File,
    name: &std::ffi::OsStr,
    path: &Path,
) -> Result<File, StoreError> {
    let name = name_cstring(name, path)?;
    // SAFETY: openat receives a valid borrowed parent and terminated component.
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
    // SAFETY: successful openat returned a new descriptor owned here.
    Ok(unsafe { File::from_raw_fd(fd) })
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn directory_is_empty(directory: File, path: &Path) -> Result<bool, StoreError> {
    use std::os::fd::IntoRawFd;
    let descriptor = directory.into_raw_fd();
    // SAFETY: fdopendir takes ownership only on success. Its stream is used
    // exclusively on this thread and closed on every subsequent return.
    let raw = unsafe { libc::fdopendir(descriptor) };
    if raw.is_null() {
        let error = std::io::Error::last_os_error();
        // SAFETY: fdopendir failed, so ownership of this new fd remains here.
        drop(unsafe { File::from_raw_fd(descriptor) });
        return Err(StoreError::io(path, error));
    }
    struct DirectoryStream(*mut libc::DIR);
    impl Drop for DirectoryStream {
        fn drop(&mut self) {
            // SAFETY: this guard uniquely owns the successful fdopendir stream.
            unsafe {
                libc::closedir(self.0);
            }
        }
    }
    let stream = DirectoryStream(raw);
    loop {
        // readdir returns null for either EOF or error. Clear and inspect this
        // thread's errno so an enumeration failure cannot be mistaken for empty.
        #[cfg(target_os = "macos")]
        let errno = unsafe { libc::__error() };
        #[cfg(target_os = "linux")]
        let errno = unsafe { libc::__errno_location() };
        // SAFETY: errno is thread-local; stream remains exclusively owned. The
        // returned entry is consumed before the next readdir invalidates it.
        let entry = unsafe {
            *errno = 0;
            libc::readdir(stream.0)
        };
        if entry.is_null() {
            // SAFETY: errno is still the current thread's valid errno pointer.
            let code = unsafe { *errno };
            return if code == 0 {
                Ok(true)
            } else {
                Err(StoreError::io(
                    path,
                    std::io::Error::from_raw_os_error(code),
                ))
            };
        }
        // SAFETY: a successful readdir entry has a terminated d_name.
        let name = unsafe { std::ffi::CStr::from_ptr((*entry).d_name.as_ptr()) };
        if name.to_bytes() != b"." && name.to_bytes() != b".." {
            return Ok(false);
        }
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn directory_is_empty(_directory: File, path: &Path) -> Result<bool, StoreError> {
    Err(StoreError::io(
        path,
        std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "descriptor-relative initialization requires supported directory enumeration",
        ),
    ))
}

pub(crate) trait FileOps: Send + Sync {
    fn fault(&self, _point: FaultPoint) -> Result<(), StoreError> {
        Ok(())
    }

    fn create_dir(&self, scope: &IoScope, path: &Path) -> Result<(), StoreError>;
    fn sync_dir(&self, scope: &IoScope, path: &Path) -> Result<(), StoreError>;
    fn sync_file(&self, scope: &IoScope, path: &Path) -> Result<(), StoreError>;
    fn read(&self, scope: &IoScope, path: &Path) -> Result<Vec<u8>, StoreError>;
    /// Reads only the requested byte range. A locator cannot turn a short file
    /// or an overflowing range into a successful empty/missing history result.
    /// The default uses real descriptor I/O, never `read(path)` followed by a
    /// slice; recording/fault adapters can override this boundary directly.
    fn read_range(
        &self,
        scope: &IoScope,
        path: &Path,
        offset: u64,
        length: u64,
    ) -> Result<Vec<u8>, StoreError> {
        let result = read_range(scope, path, offset, length);
        record_read(&result, true);
        result
    }
    /// One complete raw chunk, never an unchecked prefix of a larger file.
    /// Returns the exact descriptor observation used for these bytes. Adapters
    /// can inject/record this boundary without falling back to unbounded read.
    fn read_bounded_exact(
        &self,
        scope: &IoScope,
        path: &Path,
        length: u64,
    ) -> Result<BoundedFileRead, StoreError> {
        let result = read_bounded_exact(scope, path, length);
        record_read_length(
            result.as_ref().map(|read| read.bytes.len()).map_err(|_| ()),
            false,
        );
        result
    }

    /// Only caller-owned temporary files are removed by the content publisher.
    fn remove_file(
        &self,
        scope: &IoScope,
        path: &Path,
        expected: &AuthorityFileStampV1,
    ) -> Result<(), StoreError> {
        let parent = scope.parent(path)?;
        let file = parent.open_file(libc::O_RDONLY)?;
        let metadata = file
            .metadata()
            .map_err(|error| StoreError::io(path, error))?;
        if metadata_stamp(
            &scope.project_path,
            path,
            &metadata,
            AuthorityFileKindV1::File,
        )? != *expected
            || scope.file_stamp(path)? != *expected
        {
            return Err(StoreError::at_path(
                StoreErrorCode::ReadSourceChanged,
                path,
                "temporary chunk changed before cleanup",
            ));
        }
        // SAFETY: the derived temporary name and its retained parent are owned.
        if unsafe { libc::unlinkat(parent.directory.as_raw_fd(), parent.name.as_ptr(), 0) } != 0 {
            return Err(StoreError::io(path, std::io::Error::last_os_error()));
        }
        Ok(())
    }

    /// The current-retirement executor has already proved this exact committed
    /// row is outside the writer's fresh required closure. This primitive only
    /// enforces descriptor-relative local identity; it never selects candidates.
    fn remove_current_retirement_file(
        &self,
        scope: &IoScope,
        path: &Path,
        expected: &AuthorityFileStampV1,
        expected_parent: &AuthorityFileStampV1,
    ) -> Result<(), StoreError> {
        let parent = scope.parent(path)?;
        let parent_path = path.parent().ok_or_else(|| {
            StoreError::at_path(
                StoreErrorCode::ReadSourceChanged,
                path,
                "cleanup has no parent",
            )
        })?;
        let parent_stamp = metadata_stamp(
            &scope.project_path,
            parent_path,
            &parent
                .directory
                .metadata()
                .map_err(|error| StoreError::io(parent_path, error))?,
            AuthorityFileKindV1::Directory,
        )?;
        let file = parent.open_file(libc::O_RDONLY)?;
        let stamp = metadata_stamp(
            &scope.project_path,
            path,
            &file
                .metadata()
                .map_err(|error| StoreError::io(path, error))?,
            AuthorityFileKindV1::File,
        )?;
        if parent_stamp != *expected_parent
            || scope.directory_stamp(parent_path)? != *expected_parent
            || stamp != *expected
            || scope.file_stamp(path)? != *expected
        {
            return Err(StoreError::at_path(
                StoreErrorCode::ReadSourceChanged,
                path,
                "committed cleanup target or parent changed before unlink",
            ));
        }
        // SAFETY: the no-follow file and parent were checked above and remain
        // owned here. The caller holds the cooperative writer lease. POSIX has
        // no atomic compare-and-unlink against an uncooperative external writer.
        if unsafe { libc::unlinkat(parent.directory.as_raw_fd(), parent.name.as_ptr(), 0) } != 0 {
            return Err(StoreError::io(path, std::io::Error::last_os_error()));
        }
        Ok(())
    }

    fn remove_empty_dir(
        &self,
        scope: &IoScope,
        path: &Path,
        expected: &AuthorityFileStampV1,
    ) -> Result<(), StoreError> {
        let parent = scope.parent(path)?;
        let name = path.file_name().ok_or_else(|| {
            StoreError::at_path(
                StoreErrorCode::ReadSourceChanged,
                path,
                "temporary directory lacks a name",
            )
        })?;
        let directory = open_directory_at(&parent.directory, name, path)?;
        let actual = metadata_stamp(
            &scope.project_path,
            path,
            &directory
                .metadata()
                .map_err(|error| StoreError::io(path, error))?,
            AuthorityFileKindV1::Directory,
        )?;
        let live = scope.directory_stamp(path)?;
        if expected.file_kind != AuthorityFileKindV1::Directory
            || actual.device_id != expected.device_id
            || actual.inode != expected.inode
            || live.device_id != actual.device_id
            || live.inode != actual.inode
        {
            return Err(StoreError::at_path(
                StoreErrorCode::ReadSourceChanged,
                path,
                "temporary directory changed before cleanup",
            ));
        }
        // SAFETY: AT_REMOVEDIR refuses any nonempty directory; no recursion.
        if unsafe {
            libc::unlinkat(
                parent.directory.as_raw_fd(),
                parent.name.as_ptr(),
                libc::AT_REMOVEDIR,
            )
        } != 0
        {
            return Err(StoreError::io(path, std::io::Error::last_os_error()));
        }
        Ok(())
    }

    fn write_no_clobber(
        &self,
        scope: &IoScope,
        publish_dir: &Path,
        final_path: &Path,
        bytes: &[u8],
        bootstrap: bool,
    ) -> Result<NoClobber, StoreError>;
    fn atomic_replace(
        &self,
        scope: &IoScope,
        publish_dir: &Path,
        final_path: &Path,
        bytes: &[u8],
    ) -> Result<(), StoreError>;
    /// Bounded derived-page staging only. The publisher syncs complete pages
    /// before its manifest; canonical event append still uses append_checked.
    fn append_derived_page_chunk(
        &self,
        scope: &IoScope,
        path: &Path,
        bytes: &[u8],
        expected: &AuthorityFileStampV1,
    ) -> Result<(), StoreError> {
        if !expected
            .relative_path
            .starts_with(".keelume/.runtime/operations-v3/generation-")
            || expected
                .length
                .checked_add(bytes.len() as u64)
                .is_none_or(|n| n > keelume_model::canonical::CANONICAL_PAGE_MAX_BYTES)
        {
            return Err(StoreError::new(
                StoreErrorCode::RecoveryRequired,
                "derived page append exceeds its owned layout/bound",
            ));
        }
        let mut file = scope.open_file(path, libc::O_WRONLY | libc::O_APPEND)?;
        let actual = metadata_stamp(
            &scope.project_path,
            path,
            &file.metadata().map_err(|e| StoreError::io(path, e))?,
            AuthorityFileKindV1::File,
        )?;
        if actual != *expected {
            return Err(StoreError::new(
                StoreErrorCode::ReadSourceChanged,
                "derived page source changed before append",
            ));
        }
        write_loop(&mut file, path, bytes, |_| Ok(()))
    }
    fn append(&self, scope: &IoScope, path: &Path, bytes: &[u8]) -> Result<(), AppendError>;
    /// Keep the checked old identity/length and the actual write on one open
    /// descriptor. A stale path or replacement cannot be blessed by restatting
    /// only after append. This uses real I/O, not an unchecked adapter append.
    fn append_checked(
        &self,
        scope: &IoScope,
        path: &Path,
        bytes: &[u8],
        expected: &AuthorityFileStampV1,
    ) -> Result<(), AppendError> {
        self.fault(FaultPoint::BeforeEventAppend).map_err(|error| {
            AppendError::new(
                AppendObservation::NotStarted,
                AppendStage::BeforeAppend,
                error,
            )
        })?;
        let mut file = scope
            .open_file(path, libc::O_WRONLY | libc::O_APPEND)
            .map_err(|error| {
                AppendError::new(
                    AppendObservation::NotStarted,
                    AppendStage::OpenLedger,
                    error,
                )
            })?;
        let metadata = file.metadata().map_err(|error| {
            AppendError::new(
                AppendObservation::NotStarted,
                AppendStage::OpenLedger,
                StoreError::io(path, error),
            )
        })?;
        let ns = |seconds: i64, nanos: i64| -> Option<u64> {
            u64::try_from(seconds)
                .ok()?
                .checked_mul(1_000_000_000)?
                .checked_add(u64::try_from(nanos).ok()?)
        };
        if !metadata.is_file()
            || expected.file_kind != AuthorityFileKindV1::File
            || metadata.dev() != expected.device_id
            || metadata.ino() != expected.inode
            || metadata.len() != expected.length
            || ns(metadata.mtime(), metadata.mtime_nsec()) != Some(expected.modified_ns)
            || ns(metadata.ctime(), metadata.ctime_nsec()) != Some(expected.changed_ns)
        {
            return Err(AppendError::new(
                AppendObservation::NotStarted,
                AppendStage::BeforeAppend,
                StoreError::at_path(
                    StoreErrorCode::ReadSourceChanged,
                    path,
                    "ledger descriptor differs from checked append source",
                ),
            ));
        }
        write_loop(&mut file, path, bytes, |cut| {
            self.fault(FaultPoint::AfterEventPartialWrite(cut))
        })
        .map_err(|error| {
            AppendError::new(
                AppendObservation::MayHaveWritten,
                AppendStage::WriteLedger,
                error,
            )
        })?;
        observed_sync(file.sync_data()).map_err(|error| {
            AppendError::new(
                AppendObservation::MayHaveWritten,
                AppendStage::SyncLedgerData,
                StoreError::io(path, error),
            )
        })?;
        self.fault(FaultPoint::AfterEventSync).map_err(|error| {
            AppendError::new(
                AppendObservation::DataSyncConfirmed,
                AppendStage::AfterLedgerDataSync,
                error,
            )
        })?;
        Ok(())
    }
    fn truncate(&self, scope: &IoScope, path: &Path, length: u64) -> Result<(), StoreError>;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum NoClobber {
    Published,
    Exists,
}

#[derive(Default)]
pub(crate) struct StdFileOps;

impl FileOps for StdFileOps {
    fn sync_file(&self, scope: &IoScope, path: &Path) -> Result<(), StoreError> {
        let file = scope.open_file(path, libc::O_RDONLY)?;
        observed_sync(file.sync_all()).map_err(|error| StoreError::io(path, error))
    }
    fn create_dir(&self, scope: &IoScope, path: &Path) -> Result<(), StoreError> {
        scope.create_dir(path)
    }

    fn sync_dir(&self, scope: &IoScope, path: &Path) -> Result<(), StoreError> {
        let directory = scope.directory(path)?;
        observed_sync(directory.sync_all()).map_err(|error| StoreError::io(path, error))
    }

    fn read(&self, scope: &IoScope, path: &Path) -> Result<Vec<u8>, StoreError> {
        let result = (|| {
            let mut bytes = Vec::new();
            scope
                .open_file(path, libc::O_RDONLY)?
                .read_to_end(&mut bytes)
                .map_err(|error| StoreError::io(path, error))?;
            Ok(bytes)
        })();
        record_read(&result, false);
        result
    }

    fn write_no_clobber(
        &self,
        scope: &IoScope,
        publish_dir: &Path,
        final_path: &Path,
        bytes: &[u8],
        bootstrap: bool,
    ) -> Result<NoClobber, StoreError> {
        let temp = unique_temp_path(publish_dir);
        let temp_parent = scope.parent(&temp)?;
        let final_parent = scope.parent(final_path)?;
        let mut file = temp_parent.open_file(libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL)?;
        if bootstrap {
            self.fault(FaultPoint::AfterBootstrapTempCreate)?;
        }
        if bootstrap {
            write_loop(&mut file, final_path, bytes, |cut| {
                self.fault(FaultPoint::AfterBootstrapTempPartialWrite(cut))
            })?;
        } else {
            write_loop(&mut file, final_path, bytes, |_| Ok(()))?;
        }
        observed_sync(file.sync_all()).map_err(|error| StoreError::io(&temp, error))?;
        if bootstrap {
            self.fault(FaultPoint::AfterBootstrapTempSync)?;
        } else {
            self.fault(FaultPoint::AfterTempSync)?;
        }
        self.fault(FaultPoint::BeforeNoClobberPersist)?;
        let outcome = temp_parent.link_to(&final_parent)?;
        temp_parent.remove();
        if outcome == NoClobber::Published {
            if bootstrap {
                self.fault(FaultPoint::AfterBootstrapPublish)?;
            } else {
                self.fault(FaultPoint::AfterPublish)?;
            }
        }
        Ok(outcome)
    }

    fn atomic_replace(
        &self,
        scope: &IoScope,
        publish_dir: &Path,
        final_path: &Path,
        bytes: &[u8],
    ) -> Result<(), StoreError> {
        self.fault(FaultPoint::BeforeCachePublish)?;
        let temp = unique_temp_path(publish_dir);
        let temp_parent = scope.parent(&temp)?;
        let final_parent = scope.parent(final_path)?;
        let mut file = temp_parent.open_file(libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL)?;
        write_loop(&mut file, final_path, bytes, |_| Ok(()))?;
        observed_sync(file.sync_all()).map_err(|error| StoreError::io(&temp, error))?;
        temp_parent.rename_to(&final_parent)?;
        Ok(())
    }

    fn append(&self, scope: &IoScope, path: &Path, bytes: &[u8]) -> Result<(), AppendError> {
        self.fault(FaultPoint::BeforeEventAppend).map_err(|error| {
            AppendError::new(
                AppendObservation::NotStarted,
                AppendStage::BeforeAppend,
                error,
            )
        })?;
        let mut file = scope
            .open_file(path, libc::O_WRONLY | libc::O_APPEND)
            .map_err(|error| {
                AppendError::new(
                    AppendObservation::NotStarted,
                    AppendStage::OpenLedger,
                    error,
                )
            })?;
        write_loop(&mut file, path, bytes, |cut| {
            self.fault(FaultPoint::AfterEventPartialWrite(cut))
        })
        .map_err(|error| {
            AppendError::new(
                AppendObservation::MayHaveWritten,
                AppendStage::WriteLedger,
                error,
            )
        })?;
        observed_sync(file.sync_data()).map_err(|error| {
            AppendError::new(
                AppendObservation::MayHaveWritten,
                AppendStage::SyncLedgerData,
                StoreError::io(path, error),
            )
        })?;
        self.fault(FaultPoint::AfterEventSync).map_err(|error| {
            AppendError::new(
                AppendObservation::DataSyncConfirmed,
                AppendStage::AfterLedgerDataSync,
                error,
            )
        })?;
        Ok(())
    }

    fn truncate(&self, scope: &IoScope, path: &Path, length: u64) -> Result<(), StoreError> {
        let mut file = scope.open_file(path, libc::O_WRONLY)?;
        file.set_len(length)
            .map_err(|error| StoreError::io(path, error))?;
        file.seek(SeekFrom::Start(length))
            .map_err(|error| StoreError::io(path, error))?;
        observed_sync(file.sync_all()).map_err(|error| StoreError::io(path, error))
    }
}

fn write_loop(
    file: &mut File,
    path: &Path,
    bytes: &[u8],
    mut after_write: impl FnMut(usize) -> Result<(), StoreError>,
) -> Result<(), StoreError> {
    let mut written = 0;
    while written < bytes.len() {
        let count = file
            .write(&bytes[written..])
            .map_err(|error| StoreError::new(StoreErrorCode::Io, error.to_string()))?;
        if count == 0 {
            return Err(StoreError::new(
                StoreErrorCode::Io,
                "write returned zero before the buffer completed",
            ));
        }
        written += count;
        record_write(path, count);
        after_write(written)?;
    }
    Ok(())
}

fn read_range(
    scope: &IoScope,
    path: &Path,
    offset: u64,
    length: u64,
) -> Result<Vec<u8>, StoreError> {
    let invalid = || {
        StoreError::at_offset(
            StoreErrorCode::ReadSourceChanged,
            path,
            offset,
            "requested byte range is outside the source file",
        )
    };
    let end = offset.checked_add(length).ok_or_else(invalid)?;
    let mut file = scope.open_file(path, libc::O_RDONLY)?;
    let metadata = file
        .metadata()
        .map_err(|error| StoreError::io(path, error))?;
    if !metadata.is_file() || end > metadata.len() {
        return Err(invalid());
    }
    let length = usize::try_from(length).map_err(|_| invalid())?;
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(length).map_err(|error| {
        StoreError::at_offset(StoreErrorCode::Io, path, offset, error.to_string())
    })?;
    bytes.resize(length, 0);
    file.seek(SeekFrom::Start(offset))
        .map_err(|error| StoreError::io(path, error))?;
    file.read_exact(&mut bytes).map_err(|error| {
        if error.kind() == std::io::ErrorKind::UnexpectedEof {
            invalid()
        } else {
            StoreError::io(path, error)
        }
    })?;
    Ok(bytes)
}

pub(crate) struct BoundedFileRead {
    pub(crate) bytes: Vec<u8>,
    pub(crate) stamp: AuthorityFileStampV1,
}

fn metadata_stamp(
    project: &Path,
    path: &Path,
    metadata: &std::fs::Metadata,
    kind: AuthorityFileKindV1,
) -> Result<AuthorityFileStampV1, StoreError> {
    let valid = match kind {
        AuthorityFileKindV1::File => metadata.is_file() && metadata.nlink() == 1,
        AuthorityFileKindV1::Directory => metadata.is_dir(),
    };
    if !valid {
        return Err(StoreError::at_path(
            StoreErrorCode::ReadSourceChanged,
            path,
            "content source must be a real directory or singly linked regular file",
        ));
    }
    let nanos = |seconds: i64, remainder: i64| {
        u64::try_from(seconds)
            .ok()
            .and_then(|seconds| seconds.checked_mul(1_000_000_000))
            .and_then(|seconds| {
                u64::try_from(remainder)
                    .ok()
                    .and_then(|part| seconds.checked_add(part))
            })
            .ok_or_else(|| {
                StoreError::at_path(
                    StoreErrorCode::ReadSourceChanged,
                    path,
                    "unrepresentable content source timestamp",
                )
            })
    };
    let relative_path = path
        .strip_prefix(project)
        .ok()
        .and_then(Path::to_str)
        .ok_or_else(|| {
            StoreError::at_path(
                StoreErrorCode::ReadSourceChanged,
                path,
                "content source is outside the bound project",
            )
        })?;
    Ok(AuthorityFileStampV1 {
        changed_ns: nanos(metadata.ctime(), metadata.ctime_nsec())?,
        device_id: metadata.dev(),
        file_kind: kind,
        inode: metadata.ino(),
        length: metadata.len(),
        modified_ns: nanos(metadata.mtime(), metadata.mtime_nsec())?,
        relative_path: relative_path.to_owned(),
    })
}

fn read_bounded_exact(
    scope: &IoScope,
    path: &Path,
    length: u64,
) -> Result<BoundedFileRead, StoreError> {
    if length > keelume_model::canonical::CONTENT_CHUNK_BYTES {
        return Err(StoreError::at_path(
            StoreErrorCode::InvalidCanonicalPayload,
            path,
            "raw content chunk exceeds the format limit",
        ));
    }
    let mut file = scope.open_file(path, libc::O_RDONLY)?;
    let metadata = file
        .metadata()
        .map_err(|error| StoreError::io(path, error))?;
    let before = metadata_stamp(
        &scope.project_path,
        path,
        &metadata,
        AuthorityFileKindV1::File,
    )?;
    if before.length != length {
        return Err(StoreError::at_path(
            StoreErrorCode::MissingOrCorruptArtifact,
            path,
            "raw content chunk has the wrong complete byte length",
        ));
    }
    let mut bytes = vec![0; length as usize];
    file.read_exact(&mut bytes)
        .map_err(|error| StoreError::io(path, error))?;
    let after = metadata_stamp(
        &scope.project_path,
        path,
        &file
            .metadata()
            .map_err(|error| StoreError::io(path, error))?,
        AuthorityFileKindV1::File,
    )?;
    if before != after || scope.file_stamp(path)? != before {
        return Err(StoreError::at_path(
            StoreErrorCode::ReadSourceChanged,
            path,
            "raw content chunk changed while being read",
        ));
    }
    Ok(BoundedFileRead {
        bytes,
        stamp: before,
    })
}

fn unique_temp_path(directory: &Path) -> PathBuf {
    let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    directory.join(format!(".keelume-tmp-{}-{sequence}", std::process::id()))
}

/// Prepared single-file unlink or no-replace rename. The caller retains runtime
/// and implementation guards and checks the clock after this preparation.
pub struct PreparedWorkspaceFileEffect<'a> {
    effect: keelume_model::workspace::WorkspaceFileEffectV1,
    source: crate::text_publication::ObservedTextPublication<'a>,
    destination: Option<crate::text_publication::ObservedTextPublication<'a>>,
    created_directories: bool,
}
#[derive(Debug, serde::Serialize)]
pub struct WorkspaceFileOutcomeV1 {
    pub state: crate::text_publication::TextPublicationStateV1,
    pub source: keelume_model::workspace::TextTargetFactsV1,
    pub destination: Option<keelume_model::workspace::TextTargetFactsV1>,
}
fn workspace_file_error(
    stage: crate::text_publication::TextPublicationStageV1,
    state: crate::text_publication::TextPublicationStateV1,
    source: StoreError,
) -> crate::text_publication::TextPublicationError {
    crate::text_publication::TextPublicationError {
        stage,
        state,
        source,
    }
}
pub fn prepare_workspace_file_effect<'a>(
    effect: keelume_model::workspace::WorkspaceFileEffectV1,
    source: crate::text_publication::ObservedTextPublication<'a>,
    destination: Option<crate::text_publication::ObservedTextPublication<'a>>,
) -> Result<PreparedWorkspaceFileEffect<'a>, crate::text_publication::TextPublicationError> {
    let checked = validate_workspace_file_effect(effect, source, destination)?;
    stage_workspace_file_effect(checked)
}

pub struct CheckedWorkspaceFileEffect<'a> {
    effect: keelume_model::workspace::WorkspaceFileEffectV1,
    source: crate::text_publication::ObservedTextPublication<'a>,
    destination: Option<crate::text_publication::ObservedTextPublication<'a>>,
}

impl CheckedWorkspaceFileEffect<'_> {
    pub fn needs_directories(&self) -> bool {
        matches!(&self.effect, keelume_model::workspace::WorkspaceFileEffectV1::Move {
            create_missing_directories, ..
        } if !create_missing_directories.is_empty())
    }
}

/// Check both operands and complete the source sync before the caller's first-effect decision.
pub fn validate_workspace_file_effect<'a>(
    effect: keelume_model::workspace::WorkspaceFileEffectV1,
    source: crate::text_publication::ObservedTextPublication<'a>,
    destination: Option<crate::text_publication::ObservedTextPublication<'a>>,
) -> Result<CheckedWorkspaceFileEffect<'a>, crate::text_publication::TextPublicationError> {
    use crate::text_publication::{
        TextPublicationStageV1 as Stage, TextPublicationStateV1 as State,
    };
    use keelume_model::workspace::WorkspaceFileEffectV1 as Effect;
    let before = |error| workspace_file_error(Stage::ValidateEffect, State::Before, error);
    let invalid = || {
        StoreError::new(
            StoreErrorCode::ReadSourceChanged,
            "workspace file effect differs from observed operands",
        )
    };
    source.validate_workspace_file().map_err(before)?;
    match (&effect, destination.as_ref()) {
        (Effect::Remove { expected_source }, None) if expected_source == &source.facts().target => {
        }
        (
            Effect::Move {
                expected_source,
                expected_destination,
                create_missing_directories,
            },
            Some(destination),
        ) if expected_source == &source.facts().target
            && expected_destination == &destination.facts().target =>
        {
            destination.validate_workspace_file().map_err(before)?;
            if !matches!(
                expected_destination.state,
                keelume_model::workspace::TextTargetStateV1::Absent
            ) || expected_destination.root_identity != expected_source.root_identity
                || expected_destination.path == expected_source.path
                || create_missing_directories != &destination.facts().missing_directories
                || create_missing_directories.iter().any(|directory| {
                    !expected_destination
                        .path
                        .as_str()
                        .starts_with(&format!("{}/", directory.as_str()))
                })
                || source.workspace_parent_device() != destination.workspace_parent_device()
            {
                return Err(before(invalid()));
            }
        }
        _ => return Err(before(invalid())),
    }
    if !matches!(&source.facts().target.state, keelume_model::workspace::TextTargetStateV1::Regular { stamp, content } if stamp.links == 1 && content.utf8 && content.nul_free)
    {
        return Err(before(invalid()));
    }
    source.sync_workspace_source().map_err(before)?;
    Ok(CheckedWorkspaceFileEffect {
        effect,
        source,
        destination,
    })
}

pub fn stage_workspace_file_effect<'a>(
    checked: CheckedWorkspaceFileEffect<'a>,
) -> Result<PreparedWorkspaceFileEffect<'a>, crate::text_publication::TextPublicationError> {
    use crate::text_publication::{
        TextPublicationStageV1 as Stage, TextPublicationStateV1 as State,
    };
    use keelume_model::workspace::WorkspaceFileEffectV1 as Effect;
    let CheckedWorkspaceFileEffect {
        effect,
        source,
        mut destination,
    } = checked;
    let mut created_directories = false;
    if let Effect::Move {
        create_missing_directories,
        ..
    } = &effect
    {
        let destination = destination.as_mut().expect("checked move destination");
        created_directories = !create_missing_directories.is_empty();
        if created_directories {
            let before = |error| workspace_file_error(Stage::Revalidate, State::Before, error);
            source.validate_workspace_file().map_err(before)?;
            destination.validate_workspace_file().map_err(before)?;
        }
        destination
            .create_workspace_parents(create_missing_directories)
            .map_err(|error| {
                workspace_file_error(Stage::CreateDirectories, State::Unknown, error)
            })?;
        let prepared_state = if created_directories {
            State::Unknown
        } else {
            State::Before
        };
        let revalidate = |error| workspace_file_error(Stage::Revalidate, prepared_state, error);
        source.validate_workspace_file().map_err(revalidate)?;
        destination.validate_workspace_file().map_err(revalidate)?;
        if source.workspace_parent_device() != destination.workspace_parent_device() {
            return Err(revalidate(StoreError::new(
                StoreErrorCode::ReadSourceChanged,
                "workspace file effect differs from observed operands",
            )));
        }
    }
    Ok(PreparedWorkspaceFileEffect {
        effect,
        source,
        destination,
        created_directories,
    })
}
impl PreparedWorkspaceFileEffect<'_> {
    pub fn has_created_directories(&self) -> bool {
        self.created_directories
    }

    pub fn publish(
        self,
    ) -> Result<WorkspaceFileOutcomeV1, crate::text_publication::TextPublicationError> {
        use crate::text_publication::{
            TextPublicationStageV1 as Stage, TextPublicationStateV1 as State,
        };
        use keelume_model::workspace::WorkspaceFileEffectV1 as Effect;
        let prepared_state = if self.created_directories {
            State::Unknown
        } else {
            State::Before
        };
        let before = |error| workspace_file_error(Stage::Revalidate, prepared_state, error);
        let unknown = |error| workspace_file_error(Stage::Publish, State::Unknown, error);
        self.source.validate_workspace_file().map_err(before)?;
        let (source_parent, source_name, source_path) =
            self.source.workspace_parent().map_err(before)?;
        let source_name = name_cstring(source_name, &source_path).map_err(before)?;
        match &self.effect {
            Effect::Remove { .. } => {
                // SAFETY: retained parent descriptor and terminated leaf remain live.
                if unsafe { libc::unlinkat(source_parent.as_raw_fd(), source_name.as_ptr(), 0) }
                    != 0
                {
                    return Err(unknown(StoreError::io(
                        &source_path,
                        std::io::Error::last_os_error(),
                    )));
                }
            }
            Effect::Move { .. } => {
                let destination = self
                    .destination
                    .as_ref()
                    .expect("prepared move destination");
                destination.validate_workspace_file().map_err(before)?;
                let (destination_parent, destination_name, destination_path) =
                    destination.workspace_parent().map_err(before)?;
                let destination_name =
                    name_cstring(destination_name, &destination_path).map_err(before)?;
                #[cfg(target_os = "macos")]
                // SAFETY: both retained parent descriptors and terminated leaves remain live.
                let status = unsafe {
                    libc::renameatx_np(
                        source_parent.as_raw_fd(),
                        source_name.as_ptr(),
                        destination_parent.as_raw_fd(),
                        destination_name.as_ptr(),
                        libc::RENAME_EXCL,
                    )
                };
                #[cfg(target_os = "linux")]
                // SAFETY: both retained parent descriptors and terminated leaves remain live.
                let status = unsafe {
                    libc::renameat2(
                        source_parent.as_raw_fd(),
                        source_name.as_ptr(),
                        destination_parent.as_raw_fd(),
                        destination_name.as_ptr(),
                        libc::RENAME_NOREPLACE,
                    )
                };
                #[cfg(not(any(target_os = "macos", target_os = "linux")))]
                return Err(before(StoreError::new(
                    StoreErrorCode::Io,
                    "no supported no-replace rename on this platform",
                )));
                #[cfg(any(target_os = "macos", target_os = "linux"))]
                if status != 0 {
                    return Err(unknown(StoreError::io(
                        &destination_path,
                        std::io::Error::last_os_error(),
                    )));
                }
                destination_parent.sync_all().map_err(|error| {
                    workspace_file_error(
                        Stage::SyncDestination,
                        State::Unknown,
                        StoreError::io(&destination_path, error),
                    )
                })?;
            }
        }
        source_parent.sync_all().map_err(|error| {
            workspace_file_error(
                Stage::SyncSource,
                State::Unknown,
                StoreError::io(&source_path, error),
            )
        })?;
        let source = self.source.workspace_after_remove().map_err(unknown)?;
        let destination = self
            .destination
            .as_ref()
            .map(|destination| self.source.workspace_after_move(destination))
            .transpose()
            .map_err(unknown)?;
        Ok(WorkspaceFileOutcomeV1 {
            state: State::After,
            source,
            destination,
        })
    }
}
