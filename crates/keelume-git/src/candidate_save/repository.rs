//! B2-specific executable, environment and configuration acquisition. The
//! ordinary read-only runner keeps its own environment. This module never writes
//! Git configuration or exposes a general command execution interface.

use std::{
    collections::BTreeMap,
    ffi::OsString,
    fs,
    os::unix::{
        ffi::{OsStrExt, OsStringExt},
        fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
    process::{Command, Output},
};

use keelume_model::{
    Sha256Digest,
    candidate_save::{SaveEnvironmentValueV1, SaveGitEnvironmentV1, SaveObjectFormatV1},
    workspace::FileIdentity,
};
use sha2::Digest;

use super::{
    error::{SaveGitError, io},
    index::SaveIndexImageV1,
};
use crate::{RevalidationMode, WorkspaceAuthority};

// Capture the effective values *and their origins*. Config-source selectors
// remain intact; command-local safety settings are deterministic and separate.
const CONFIG_KEYS: &str = r"^(core\.(repositoryformatversion|bare|worktree|filemode|ignorecase|precomposeunicode|symlinks|sparsecheckout|sparsecheckoutcone|splitindex|fsmonitor|hookspath|attributesfile|autocrlf|eol|safecrlf|checkroundtripencoding|fsync|fsyncmethod|fsyncobjectfiles|sharedrepository)|extensions\..*|index\..*|feature\..*|filter\..*|i18n\.commitencoding|remote\..*\.(promisor|partialclonefilter))$";

#[derive(Debug)]
pub struct SaveRepositoryV1 {
    root: PathBuf,
    snapshot: SaveGitEnvironmentV1,
    root_identity: FileIdentity,
    git_dir: PathBuf,
    git_dir_identity: FileIdentity,
    common_dir: PathBuf,
    common_dir_identity: FileIdentity,
    execution: PathBuf,
    backend_link: PathBuf,
    launcher_stamp: ExecutableStamp,
    backend_stamp: ExecutableStamp,
    object_dir: PathBuf,
}

/// Internal handoff for adjacent work at one named boundary. It borrows the
/// repository whose environment and paths were just checked; it is not a
/// cache or authority to cross an effect, synchronization or conversion.
pub(super) struct CheckedSaveEnvironment<'a> {
    repository: &'a SaveRepositoryV1,
}

impl CheckedSaveEnvironment<'_> {
    pub(super) fn repository(&self) -> &SaveRepositoryV1 {
        self.repository
    }
    pub(super) fn object_dir(&self) -> &Path {
        &self.repository.object_dir
    }
    pub(super) fn head_path(&self) -> &Path {
        Path::new(&self.repository.snapshot.head_path)
    }
    pub(super) fn index_path(&self) -> &Path {
        Path::new(&self.repository.snapshot.index_path)
    }
}

#[cfg(test)]
#[derive(Debug, Default)]
struct AcquisitionCounts {
    environment: usize,
    administrative_paths: usize,
    named_paths: Vec<String>,
}
#[cfg(test)]
thread_local! {
    static ACQUISITIONS: std::cell::RefCell<Option<AcquisitionCounts>> = const { std::cell::RefCell::new(None) };
}

#[derive(Debug, Eq, PartialEq)]
struct ExecutableStamp {
    identity: FileIdentity,
    len: u64,
    mode: u32,
    mtime: (i64, i64),
    ctime: (i64, i64),
}
fn executable_stamp(path: &Path) -> Result<ExecutableStamp, SaveGitError> {
    let m = fs::metadata(path).map_err(|error| io(path, error))?;
    if !m.is_file() || m.mode() & 0o111 == 0 {
        return Err(SaveGitError::UnsupportedEnvironment(
            "Git executable is not executable/regular".into(),
        ));
    }
    Ok(ExecutableStamp {
        identity: FileIdentity {
            device: m.dev(),
            inode: m.ino(),
        },
        len: m.len(),
        mode: m.mode(),
        mtime: (m.mtime(), m.mtime_nsec()),
        ctime: (m.ctime(), m.ctime_nsec()),
    })
}

impl SaveRepositoryV1 {
    /// Prepare the local Git interpretation before any object/HEAD acquisition.
    /// Command-scope transport details never enter the durable environment original.
    pub fn bind_workspace(
        locator: crate::ProjectLocator,
        implementation: PathBuf,
    ) -> Result<WorkspaceAuthority, SaveGitError> {
        capture_environment(std::env::vars_os())?;
        check_local_repository(&locator.canonical_root)?;
        if implementation != locator.canonical_root {
            check_local_repository(&implementation)?;
        }
        Ok(WorkspaceAuthority::bind_current_for_save(
            locator,
            implementation,
        )?)
    }

    pub fn observe(authority: &WorkspaceAuthority) -> Result<Self, SaveGitError> {
        let environment = capture_environment(std::env::vars_os())?;
        let executable = resolve_executable()?;
        let launcher_stamp = executable_stamp(&executable)?;
        let (executable_identity, executable_sha256) = executable_facts(&executable)?;
        let mut launcher = Command::new(&executable);
        crate::git::offline(&mut launcher);
        let output = launcher
            .arg("--exec-path")
            .env("LC_ALL", "C")
            .output()
            .map_err(|error| io(&executable, error))?;
        if !output.status.success() {
            return Err(command_error("backend selection", &output));
        }
        let exec_path = absolute_line(&output.stdout)?;
        let backend_link = Path::new(&exec_path).join("git");
        let backend = fs::canonicalize(&backend_link).map_err(|error| io(&backend_link, error))?;
        let backend_stamp = executable_stamp(&backend)?;
        let (backend_identity, backend_sha256) = if backend_stamp == launcher_stamp {
            (executable_identity, executable_sha256.clone())
        } else {
            executable_facts(&backend)?
        };
        // Preserve arbitrary launcher semantics. The Apple system dispatcher
        // is the bounded backend substitution covered by the direct witness.
        let execution = if executable == backend
            || (cfg!(target_os = "macos") && executable == Path::new("/usr/bin/git"))
        {
            backend.clone()
        } else {
            executable.clone()
        };
        // Reject redirection before invoking the existing binding revalidator.
        authority.revalidate(RevalidationMode::PinnedHead)?;
        let root = authority.implementation_root().to_owned();
        let mut provisional = Self {
            root,
            snapshot: SaveGitEnvironmentV1 {
                executable: path_text(&executable)?,
                executable_identity,
                executable_sha256,
                backend: path_text(&backend)?,
                backend_identity,
                backend_sha256,
                version: Vec::new(),
                environment,
                config_with_origins: Vec::new(),
                object_format: SaveObjectFormatV1::Sha1,
                index_path: String::new(),
                head_path: String::new(),
                hook_path: String::new(),
            },
            root_identity: authority.implementation_root_identity(),
            git_dir: authority.implementation_git_dir().to_owned(),
            git_dir_identity: authority.implementation_git_dir_identity(),
            common_dir: authority.repository().common_dir.clone(),
            common_dir_identity: authority.repository().common_dir_identity,
            execution,
            backend_link,
            launcher_stamp,
            backend_stamp,
            object_dir: PathBuf::new(),
        };
        provisional.snapshot.version = provisional.read(&["--version"])?;
        provisional.snapshot.object_format = match provisional
            .read(&["rev-parse", "--show-object-format"])?
            .as_slice()
        {
            b"sha1\n" => SaveObjectFormatV1::Sha1,
            b"sha256\n" => SaveObjectFormatV1::Sha256,
            _ => {
                return Err(SaveGitError::UnsupportedEnvironment(
                    "unknown repository object format".into(),
                ));
            }
        };
        let paths = provisional.administrative_paths()?;
        provisional.snapshot.index_path = paths[0].clone();
        provisional.snapshot.head_path = paths[1].clone();
        provisional.snapshot.hook_path = paths[2].clone();
        provisional.object_dir = PathBuf::from(&paths[3]);
        provisional.snapshot.config_with_origins = provisional.configuration()?;
        provisional.check_hook()?;
        provisional.check_object_store()?;
        provisional.revalidate_environment()?;
        Ok(provisional)
    }

    pub fn facts(&self) -> &SaveGitEnvironmentV1 {
        &self.snapshot
    }

    pub(crate) fn repository_identity(
        &self,
    ) -> Result<keelume_model::candidate_save::SaveRepositoryIdentityV1, SaveGitError> {
        Ok(keelume_model::candidate_save::SaveRepositoryIdentityV1 {
            root: path_text(&self.root)?,
            root_identity: self.root_identity,
            git_dir: path_text(&self.git_dir)?,
            git_dir_identity: self.git_dir_identity,
            common_dir: path_text(&self.common_dir)?,
            common_dir_identity: self.common_dir_identity,
        })
    }

    pub(crate) fn check_authority(
        &self,
        authority: &WorkspaceAuthority,
    ) -> Result<(), SaveGitError> {
        if authority.implementation_root() != self.root
            || authority.implementation_root_identity() != self.root_identity
            || authority.implementation_git_dir() != self.git_dir
            || authority.implementation_git_dir_identity() != self.git_dir_identity
            || authority.repository().common_dir != self.common_dir
            || authority.repository().common_dir_identity != self.common_dir_identity
        {
            return Err(SaveGitError::EnvironmentChanged(
                "save facts belong to another workspace".into(),
            ));
        }
        Ok(())
    }

    /// HEAD may be at the precisely admitted before or after commit. This
    /// checks interpretation and identities only; it never accepts that HEAD
    /// transition or replaces the caller's separate source/HEAD guard.
    pub fn revalidate_environment(&self) -> Result<(), SaveGitError> {
        self.checked_environment().map(|_| ())
    }

    pub(super) fn checked_environment(&self) -> Result<CheckedSaveEnvironment<'_>, SaveGitError> {
        #[cfg(test)]
        ACQUISITIONS.with(|slot| {
            if let Some(counts) = slot.borrow_mut().as_mut() {
                counts.environment += 1;
            }
        });
        let captured = capture_environment(std::env::vars_os())?;
        let paths = self.administrative_paths()?;
        if captured != self.snapshot.environment
            || path_text(&resolve_executable()?)? != self.snapshot.executable
            || executable_stamp(Path::new(&self.snapshot.executable))? != self.launcher_stamp
            || executable_stamp(Path::new(&self.snapshot.backend))? != self.backend_stamp
            || fs::canonicalize(&self.backend_link)
                .map_err(|error| io(&self.backend_link, error))?
                != Path::new(&self.snapshot.backend)
            || identity(&self.root)? != self.root_identity
            || identity(&self.git_dir)? != self.git_dir_identity
            || identity(&self.common_dir)? != self.common_dir_identity
            || paths
                != [
                    self.snapshot.index_path.clone(),
                    self.snapshot.head_path.clone(),
                    self.snapshot.hook_path.clone(),
                    path_text(&self.object_dir)?,
                ]
            || self.configuration()? != self.snapshot.config_with_origins
        {
            return Err(SaveGitError::EnvironmentChanged(
                "executable, configuration, environment or repository identity differs".into(),
            ));
        }
        self.check_hook()?;
        self.check_object_store()?;
        Ok(CheckedSaveEnvironment { repository: self })
    }

    pub fn read_index(&self) -> Result<SaveIndexImageV1, SaveGitError> {
        let bytes = read_regular(Path::new(&self.snapshot.index_path))?;
        SaveIndexImageV1::from_shared(self.snapshot.object_format, bytes.into())
    }

    fn configuration(&self) -> Result<Vec<u8>, SaveGitError> {
        // Do not override hooks here: their effective path must remain visible.
        let output = self
            .command()
            .args([
                "config",
                "--null",
                "--show-origin",
                "--get-regexp",
                CONFIG_KEYS,
            ])
            .output()
            .map_err(|error| io(&self.root, error))?;
        if output.status.success() || (output.status.code() == Some(1) && output.stdout.is_empty())
        {
            Ok(output.stdout)
        } else {
            Err(command_error("config", &output))
        }
    }

    pub(crate) fn git_path(&self, name: &str) -> Result<String, SaveGitError> {
        #[cfg(test)]
        ACQUISITIONS.with(|slot| {
            if let Some(counts) = slot.borrow_mut().as_mut() {
                counts.named_paths.push(name.to_owned());
            }
        });
        let raw = self.read(&["rev-parse", "--path-format=absolute", "--git-path", name])?;
        let text = raw.strip_suffix(b"\n").ok_or_else(|| {
            SaveGitError::UnsupportedEnvironment("Git path has no delimiter".into())
        })?;
        let path = std::str::from_utf8(text).map_err(|_| {
            SaveGitError::UnsupportedEnvironment("non-UTF-8 Git administrative path".into())
        })?;
        if !Path::new(path).is_absolute() || path.contains(['\n', '\r', '\0']) {
            return Err(SaveGitError::UnsupportedEnvironment(
                "invalid absolute Git administrative path".into(),
            ));
        }
        Ok(path.to_owned())
    }

    fn check_hook(&self) -> Result<(), SaveGitError> {
        let path = Path::new(&self.snapshot.hook_path);
        match fs::metadata(path) {
            Ok(metadata) if metadata.permissions().mode() & 0o111 != 0 => {
                Err(SaveGitError::UnsupportedEnvironment(
                    "executable reference-transaction hook".into(),
                ))
            }
            Ok(metadata) if !metadata.is_file() => Err(SaveGitError::UnsupportedEnvironment(
                "reference-transaction hook is not a regular file".into(),
            )),
            Ok(_) => Ok(()),
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) =>
            {
                Ok(())
            }
            Err(error) => Err(io(path, error)),
        }
    }

    fn check_object_store(&self) -> Result<(), SaveGitError> {
        let alternates = self.object_dir.join("info/alternates");
        match fs::symlink_metadata(&alternates) {
            Ok(_) if !read_regular(&alternates)?.is_empty() => {
                return Err(SaveGitError::UnsupportedEnvironment(
                    "alternate object stores have no supported save durability contract".into(),
                ));
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(io(&alternates, error)),
        }
        // config --null --show-origin emits origin NUL key LF value NUL.
        let fields = self
            .snapshot
            .config_with_origins
            .split(|byte| *byte == 0)
            .collect::<Vec<_>>();
        if fields.last() != Some(&&[][..]) || fields.len() % 2 != 1 {
            return Err(SaveGitError::UnsupportedEnvironment(
                "invalid configuration framing".into(),
            ));
        }
        for pair in fields[..fields.len() - 1].chunks_exact(2) {
            let split = pair[1].iter().position(|byte| *byte == b'\n');
            let (key, value) =
                split.map_or((pair[1], &[][..]), |p| (&pair[1][..p], &pair[1][p + 1..]));
            if key == b"extensions.refstorage" && value != b"files" {
                return Err(SaveGitError::UnsupportedEnvironment(
                    "save requires the files ref backend".into(),
                ));
            }
            if key == b"extensions.partialclone"
                || (key.starts_with(b"remote.")
                    && (key.ends_with(b".promisor") || key.ends_with(b".partialclonefilter")))
            {
                return Err(SaveGitError::UnsupportedEnvironment(
                    "partial clone object acquisition is not a read-only save observation".into(),
                ));
            }
        }
        Ok(())
    }

    fn administrative_paths(&self) -> Result<[String; 4], SaveGitError> {
        #[cfg(test)]
        ACQUISITIONS.with(|slot| {
            if let Some(counts) = slot.borrow_mut().as_mut() {
                counts.administrative_paths += 1;
            }
        });
        let bytes = self.read(&[
            "rev-parse",
            "--path-format=absolute",
            "--git-path",
            "index",
            "--git-path",
            "HEAD",
            "--git-path",
            "hooks/reference-transaction",
            "--git-path",
            "objects",
        ])?;
        let lines = bytes
            .split_inclusive(|byte| *byte == b'\n')
            .map(absolute_line)
            .collect::<Result<Vec<_>, _>>()?;
        lines.try_into().map_err(|_| {
            SaveGitError::UnsupportedEnvironment("incomplete administrative paths".into())
        })
    }

    pub(crate) fn same_interpretation(&self, original: &SaveGitEnvironmentV1) -> bool {
        let selectors = |env: &SaveGitEnvironmentV1| {
            env.environment
                .iter()
                .filter(|v| !matches!(v.name.as_str(), "PATH" | "DEVELOPER_DIR" | "SDKROOT"))
                .cloned()
                .collect::<Vec<_>>()
        };
        original.backend_sha256 == self.snapshot.backend_sha256
            && original.version == self.snapshot.version
            && original.config_with_origins == self.snapshot.config_with_origins
            && selectors(original) == selectors(&self.snapshot)
            && original.object_format == self.snapshot.object_format
            && original.index_path == self.snapshot.index_path
            && original.head_path == self.snapshot.head_path
            && original.hook_path == self.snapshot.hook_path
    }

    // Visibility remains crate-local: App cannot submit arbitrary Git commands.
    pub(crate) fn command(&self) -> Command {
        let mut command = Command::new(&self.execution);
        command.arg("--no-pager").arg("-C").arg(&self.root);
        crate::git::offline(&mut command);
        for key in [
            "GIT_EDITOR",
            "GIT_SEQUENCE_EDITOR",
            "GIT_PAGER",
            "PAGER",
            "EDITOR",
            "VISUAL",
        ] {
            command.env_remove(key);
        }
        for value in &self.snapshot.environment {
            command.env(&value.name, OsString::from_vec(value.value.clone()));
        }
        command.env("GIT_OPTIONAL_LOCKS", "0").env("LC_ALL", "C");
        // Prevent background/stat cache programs even in read acquisition.
        command.args(["-c", "core.fsmonitor=false"]);
        command
    }

    /// Workset observation must not invoke configured content/cache programs.
    /// Attribute/config originals remain unchanged; selected-path conversion
    /// support is still decided from those originals by Attempt.
    pub(crate) fn workset_command(&self) -> Command {
        let mut command = self.command();
        command.args(["-c", "diff.autoRefreshIndex=false"]);
        let fields = self
            .snapshot
            .config_with_origins
            .split(|byte| *byte == 0)
            .collect::<Vec<_>>();
        for pair in fields[..fields.len().saturating_sub(1)].chunks_exact(2) {
            let key = pair[1]
                .split(|byte| *byte == b'\n')
                .next()
                .unwrap_or_default();
            if key.starts_with(b"filter.") {
                let suffix = key.rsplit(|byte| *byte == b'.').next().unwrap_or_default();
                if matches!(suffix, b"clean" | b"process" | b"required") {
                    let mut setting = key.to_vec();
                    setting.extend_from_slice(if suffix == b"required" {
                        b"=false"
                    } else {
                        b"="
                    });
                    command.arg("-c").arg(OsString::from_vec(setting));
                }
            }
        }
        command
    }

    pub(crate) fn read_workset(&self, arguments: &[&str]) -> Result<Vec<u8>, SaveGitError> {
        // A persistent new filter configuration must be refused before a diff
        // can read it. This is a fresh observation, not an atomic config lock.
        if arguments.contains(&"diff") {
            self.revalidate_environment()?;
        }
        let output = self
            .workset_command()
            .args(arguments)
            .output()
            .map_err(|error| io(&self.root, error))?;
        if output.status.success() {
            Ok(output.stdout)
        } else {
            Err(command_error(arguments[0], &output))
        }
    }

    pub fn is_ancestor(
        &self,
        base: &keelume_model::GitCommitId,
        head: &keelume_model::GitCommitId,
    ) -> Result<bool, SaveGitError> {
        let output = self
            .command()
            .args(["merge-base", "--is-ancestor", base.as_str(), head.as_str()])
            .output()
            .map_err(|error| io(&self.root, error))?;
        match output.status.code() {
            Some(0) => Ok(true),
            Some(1) => Ok(false),
            _ => Err(command_error("save ancestry", &output)),
        }
    }

    pub(crate) fn read(&self, arguments: &[&str]) -> Result<Vec<u8>, SaveGitError> {
        let output = self
            .command()
            .args(arguments)
            .output()
            .map_err(|error| io(&self.root, error))?;
        if output.status.success() {
            Ok(output.stdout)
        } else {
            Err(command_error(arguments[0], &output))
        }
    }
}

// Even older Git versions must not start a lazy acquisition while peeling the
// initial HEAD. Ask for configuration names only and discard the names as well.
fn check_local_repository(root: &Path) -> Result<(), SaveGitError> {
    let mut cmd = crate::git::command(root);
    crate::git::offline(&mut cmd);
    let output = cmd
        .args([
            "config",
            "--name-only",
            "--get-regexp",
            r"^(extensions\.partialclone|remote\..*\.(promisor|partialclonefilter))$",
        ])
        .stdout(std::process::Stdio::null())
        .output()
        .map_err(|error| io(root, error))?;
    match output.status.code() {
        Some(1) if output.stderr.is_empty() => Ok(()),
        Some(0) => Err(SaveGitError::UnsupportedEnvironment(
            "Save requires local objects without a promisor configuration".into(),
        )),
        _ => Err(command_error("local configuration", &output)),
    }
}

fn command_error(command: &str, output: &Output) -> SaveGitError {
    SaveGitError::CommandFailed(format!(
        "{command} exited {:?}: {}",
        output.status.code(),
        crate::git::stderr_detail(&output.stderr).trim_end()
    ))
}

fn capture_environment(
    values: impl Iterator<Item = (OsString, OsString)>,
) -> Result<Vec<SaveEnvironmentValueV1>, SaveGitError> {
    let mut selected = BTreeMap::new();
    let mut tuples = Vec::new();
    for (name, value) in values {
        let raw = name.as_bytes();
        if matches!(
            raw,
            b"GIT_EDITOR" | b"GIT_SEQUENCE_EDITOR" | b"GIT_PAGER" | b"GIT_OPTIONAL_LOCKS"
        ) {
            continue;
        }
        if crate::transport::tuple_name(raw) {
            tuples.push((name, value));
            continue;
        }
        let git = raw.starts_with(b"GIT_");
        let allowed_git = matches!(
            raw,
            b"GIT_CONFIG_GLOBAL" | b"GIT_CONFIG_SYSTEM" | b"GIT_CONFIG_NOSYSTEM"
        );
        if git && !allowed_git {
            return Err(SaveGitError::UnsupportedEnvironment(format!(
                "unsupported inherited {}",
                name.to_string_lossy()
            )));
        }
        if allowed_git
            || matches!(
                raw,
                b"PATH" | b"HOME" | b"XDG_CONFIG_HOME" | b"DEVELOPER_DIR" | b"SDKROOT"
            )
        {
            selected.insert(
                name.to_string_lossy().into_owned(),
                value.as_bytes().to_vec(),
            );
        }
    }
    crate::transport::classify_os(&tuples).map_err(|_| {
        SaveGitError::UnsupportedEnvironment(
            "unsupported inherited Git command configuration".into(),
        )
    })?;
    Ok(selected
        .into_iter()
        .map(|(name, value)| SaveEnvironmentValueV1 { name, value })
        .collect())
}

fn resolve_executable() -> Result<PathBuf, SaveGitError> {
    let paths = std::env::var_os("PATH")
        .ok_or_else(|| SaveGitError::UnsupportedEnvironment("PATH is absent".into()))?;
    for directory in std::env::split_paths(&paths) {
        let path = directory.join("git");
        if let Ok(metadata) = fs::metadata(&path)
            && metadata.is_file()
            && metadata.permissions().mode() & 0o111 != 0
        {
            return fs::canonicalize(&path).map_err(|error| io(&path, error));
        }
    }
    Err(SaveGitError::UnsupportedEnvironment(
        "git executable is absent from PATH".into(),
    ))
}

fn path_text(path: &Path) -> Result<String, SaveGitError> {
    path.to_str()
        .map(str::to_owned)
        .ok_or_else(|| SaveGitError::UnsupportedEnvironment("non-UTF-8 executable path".into()))
}

fn identity(path: &Path) -> Result<FileIdentity, SaveGitError> {
    let meta = fs::metadata(path).map_err(|error| io(path, error))?;
    Ok(FileIdentity {
        device: meta.dev(),
        inode: meta.ino(),
    })
}

fn executable_facts(path: &Path) -> Result<(FileIdentity, Sha256Digest), SaveGitError> {
    let before = executable_stamp(path)?;
    let bytes = read_regular(path)?;
    let digest = format!("sha256:{:x}", sha2::Sha256::digest(&bytes));
    if executable_stamp(path)? != before {
        return Err(SaveGitError::EnvironmentChanged(
            "Git executable changed while reading".into(),
        ));
    }
    Ok((
        before.identity,
        Sha256Digest::new(digest).expect("SHA-256 encoding"),
    ))
}

pub(crate) fn read_regular(path: &Path) -> Result<Vec<u8>, SaveGitError> {
    use std::io::Read;
    let before = fs::symlink_metadata(path).map_err(|error| io(path, error))?;
    if !before.is_file() {
        return Err(SaveGitError::UnsupportedEnvironment(
            "original is not a regular file".into(),
        ));
    }
    let mut file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|error| io(path, error))?;
    let opened = file.metadata().map_err(|error| io(path, error))?;
    if !opened.is_file() {
        return Err(SaveGitError::UnsupportedEnvironment(
            "opened original is not a regular file".into(),
        ));
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .map_err(|error| io(path, error))?;
    let after = fs::symlink_metadata(path).map_err(|error| io(path, error))?;
    let facts = |metadata: &fs::Metadata| {
        (
            metadata.dev(),
            metadata.ino(),
            metadata.len(),
            metadata.mtime(),
            metadata.mtime_nsec(),
            metadata.ctime(),
            metadata.ctime_nsec(),
        )
    };
    if !after.is_file()
        || facts(&before) != facts(&opened)
        || facts(&before) != facts(&after)
        || bytes.len() as u64 != before.len()
    {
        return Err(SaveGitError::EnvironmentChanged(
            "original changed while reading".into(),
        ));
    }
    Ok(bytes)
}

#[cfg(test)]
#[path = "repository_tests.rs"]
mod tests;

fn absolute_line(bytes: &[u8]) -> Result<String, SaveGitError> {
    let text = bytes
        .strip_suffix(b"\n")
        .and_then(|bytes| std::str::from_utf8(bytes).ok())
        .ok_or_else(|| {
            SaveGitError::UnsupportedEnvironment("invalid Git administrative line".into())
        })?;
    if !Path::new(text).is_absolute() || text.contains(['\n', '\r', '\0']) {
        return Err(SaveGitError::UnsupportedEnvironment(
            "invalid absolute Git path".into(),
        ));
    }
    Ok(text.to_owned())
}
