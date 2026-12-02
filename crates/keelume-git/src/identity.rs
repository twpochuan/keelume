use std::{fs::Metadata, os::unix::fs::MetadataExt, path::Path};

use keelume_model::workspace::{FileIdentity, FileStamp};

use crate::error::{GitAuthorityError, GitAuthorityErrorCode};

pub(crate) fn identity(path: &Path) -> Result<FileIdentity, GitAuthorityError> {
    let metadata = std::fs::metadata(path).map_err(|error| GitAuthorityError::io(path, error))?;
    Ok(identity_from_metadata(&metadata))
}

pub(crate) fn stamp(path: &Path) -> Result<FileStamp, GitAuthorityError> {
    let metadata = std::fs::metadata(path).map_err(|error| {
        GitAuthorityError::at_path(
            GitAuthorityErrorCode::PathUniverseStale,
            path,
            error.to_string(),
        )
    })?;
    stamp_from_metadata(path, &metadata)
}

pub(crate) fn stamp_from_metadata(
    path: &Path,
    metadata: &Metadata,
) -> Result<FileStamp, GitAuthorityError> {
    let seconds = i128::from(metadata.mtime());
    let nanoseconds = i128::from(metadata.mtime_nsec());
    let modified = seconds
        .checked_mul(1_000_000_000)
        .and_then(|value| value.checked_add(nanoseconds))
        .and_then(|value| u128::try_from(value).ok())
        .ok_or_else(|| {
            GitAuthorityError::at_path(
                GitAuthorityErrorCode::Io,
                path,
                "index modification time is outside the supported Unix range",
            )
        })?;
    Ok(FileStamp {
        identity: identity_from_metadata(metadata),
        len: metadata.len(),
        modified_ns: modified,
    })
}

pub(crate) fn identity_from_metadata(metadata: &Metadata) -> FileIdentity {
    FileIdentity {
        device: metadata.dev(),
        inode: metadata.ino(),
    }
}
/// Other platforms keep the existing exact mount-local comparison.
#[cfg(not(target_os = "macos"))]
pub(crate) fn volume_uuid(
    _path: &Path,
    _expected: FileIdentity,
) -> Result<Option<String>, GitAuthorityError> {
    Ok(None)
}

#[cfg(target_os = "macos")]
pub(crate) fn volume_uuid(
    path: &Path,
    expected: FileIdentity,
) -> Result<Option<String>, GitAuthorityError> {
    use std::{
        ffi::CStr,
        fmt::Write,
        fs::OpenOptions,
        io,
        mem::MaybeUninit,
        os::{fd::AsRawFd, unix::fs::OpenOptionsExt},
    };

    let directory = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| GitAuthorityError::io(path, e))?;
    let metadata = directory
        .metadata()
        .map_err(|e| GitAuthorityError::io(path, e))?;
    if identity_from_metadata(&metadata) != expected {
        return Err(GitAuthorityError::at_path(
            GitAuthorityErrorCode::RootIdentityChanged,
            path,
            "directory changed during persistent identity observation",
        ));
    }
    let mut mount = MaybeUninit::<libc::statfs>::uninit();
    // Both kernel requests use the same open directory as fstat above.
    if unsafe { libc::fstatfs(directory.as_raw_fd(), mount.as_mut_ptr()) } != 0 {
        return Err(GitAuthorityError::io(path, io::Error::last_os_error()));
    }
    let mount = unsafe { mount.assume_init() };
    let fs_type = unsafe { CStr::from_ptr(mount.f_fstypename.as_ptr()) };
    if fs_type.to_bytes() != b"apfs" || mount.f_flags & libc::MNT_LOCAL as u32 == 0 {
        return Ok(None);
    }

    let mut attrs = libc::attrlist {
        bitmapcount: libc::ATTR_BIT_MAP_COUNT,
        reserved: 0,
        commonattr: libc::ATTR_CMN_RETURNED_ATTRS,
        volattr: libc::ATTR_VOL_INFO | libc::ATTR_VOL_UUID,
        dirattr: 0,
        fileattr: 0,
        forkattr: 0,
    };
    #[repr(C)]
    struct VolumeReply {
        length: u32,
        returned: libc::attribute_set_t,
        uuid: [u8; 16],
    }
    let mut reply = MaybeUninit::<VolumeReply>::zeroed();
    let size = std::mem::size_of::<VolumeReply>();
    if unsafe {
        libc::fgetattrlist(
            directory.as_raw_fd(),
            (&raw mut attrs).cast(),
            reply.as_mut_ptr().cast(),
            size,
            0,
        )
    } != 0
    {
        let error = io::Error::last_os_error();
        if matches!(
            error.raw_os_error(),
            Some(libc::ENOTSUP | libc::EINVAL | libc::ENOSYS)
        ) {
            return Ok(None);
        }
        return Err(GitAuthorityError::io(path, error));
    }
    let reply = unsafe { reply.assume_init() };
    if reply.length as usize != size
        || reply.returned.volattr & libc::ATTR_VOL_UUID == 0
        || reply.uuid == [0; 16]
    {
        return Ok(None);
    }
    let mut uuid = String::with_capacity(36);
    for (i, byte) in reply.uuid.iter().enumerate() {
        if matches!(i, 4 | 6 | 8 | 10) {
            uuid.push('-');
        }
        write!(uuid, "{byte:02x}").expect("format UUID into a String");
    }
    Ok(Some(uuid))
}
