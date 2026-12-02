//! Save-local synchronization. Visibility and child exit status are not
//! durability. These calls cannot prove actual machine power-loss behavior.
use super::error::SaveGitError;
use std::{
    fs::{File, OpenOptions},
    os::unix::fs::OpenOptionsExt,
    path::Path,
};

fn failure(path: &Path, error: std::io::Error) -> SaveGitError {
    SaveGitError::Durability {
        path: path.display().to_string(),
        detail: error.to_string(),
    }
}

pub(crate) fn file(file: &File, path: &Path) -> Result<(), SaveGitError> {
    file.sync_all().map_err(|error| failure(path, error))?;
    #[cfg(target_os = "macos")]
    {
        use std::os::fd::AsRawFd;
        if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_FULLFSYNC) } != 0 {
            return Err(failure(path, std::io::Error::last_os_error()));
        }
    }
    Ok(())
}

pub(crate) fn regular(path: &Path) -> Result<(), SaveGitError> {
    let file_handle = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|error| failure(path, error))?;
    if !file_handle
        .metadata()
        .map_err(|error| failure(path, error))?
        .is_file()
    {
        return Err(SaveGitError::Durability {
            path: path.display().to_string(),
            detail: "not a regular file".into(),
        });
    }
    file(&file_handle, path)
}

pub(crate) fn directory(path: &Path) -> Result<(), SaveGitError> {
    #[cfg(test)]
    if FAIL_DIRECTORY.with(|fault| {
        fault
            .borrow_mut()
            .take()
            .is_some_and(|expected| expected == path)
    }) {
        return Err(failure(
            path,
            std::io::Error::other("injected directory sync failure"),
        ));
    }
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path)
        .and_then(|directory| directory.sync_all())
        .map_err(|error| failure(path, error))
}

#[cfg(test)]
thread_local! { pub(crate) static FAIL_DIRECTORY: std::cell::RefCell<Option<std::path::PathBuf>> = const { std::cell::RefCell::new(None) }; }
