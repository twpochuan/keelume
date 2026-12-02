use std::{
    io::{BufRead, BufReader, Read, Write},
    path::Path,
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
    thread::JoinHandle,
};

use crate::error::{GitAuthorityError, GitAuthorityErrorCode};

pub(crate) const ROOT_DISCOVERY_ARGUMENTS: [&str; 4] = [
    "rev-parse",
    "--show-toplevel",
    "--git-dir",
    "--git-common-dir",
];

pub(crate) struct GitOutput {
    pub status: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

pub(crate) fn command(root: &Path) -> Command {
    let mut command = Command::new("git");
    command
        .arg("-C")
        .arg(root)
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("LC_ALL", "C");
    command
}

pub(crate) fn run(root: &Path, arguments: &[&str]) -> Result<GitOutput, GitAuthorityError> {
    Locality::Ordinary.run(root, arguments)
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum Locality {
    Ordinary,
    Save,
}

impl Locality {
    pub(crate) fn run(
        self,
        root: &Path,
        arguments: &[&str],
    ) -> Result<GitOutput, GitAuthorityError> {
        let mut cmd = command(root);
        if matches!(self, Self::Save) {
            offline(&mut cmd);
        }
        cmd.args(arguments);
        run_command(root, cmd)
    }
}

pub(crate) fn offline(command: &mut Command) {
    command
        .env("GIT_ALLOW_PROTOCOL", "")
        .env("GIT_NO_LAZY_FETCH", "1")
        .args(["-c", "protocol.allow=never"]);
}

pub(crate) fn stderr_detail(bytes: &[u8]) -> std::borrow::Cow<'_, str> {
    if !bytes.is_empty() && crate::transport::inherited_transport() {
        std::borrow::Cow::Borrowed("Git diagnostic withheld for command-scope configuration")
    } else {
        String::from_utf8_lossy(bytes)
    }
}

/// Physical root observations select the repository from the explicit cwd.
/// Preserve account config-source selectors while isolating inherited local
/// repository paths and command-scope config injections for this read only.
pub(crate) fn physical_root_discovery(root: &Path) -> Result<GitOutput, GitAuthorityError> {
    let mut command = physical_command(root);
    command.args(ROOT_DISCOVERY_ARGUMENTS);
    run_command(root, command)
}

fn physical_command(root: &Path) -> Command {
    let mut command = command(root);
    for name in [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_COMMON_DIR",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_CONFIG_PARAMETERS",
    ] {
        command.env_remove(name);
    }
    if crate::transport::inherited_transport() {
        // The checked settings select transport policy only. Keep its complete ordered
        // original in the child and disallow transport for this strictly local probe.
        offline(&mut command);
    } else {
        command.env_remove("GIT_CONFIG_COUNT");
    }
    command
}

/// Execute a local Git write with explicit repository selection and a fixed
/// account configuration. Its authority owner chooses the operation and paths.
pub(crate) fn private_write(
    root: &Path,
    config: &[&str],
    arguments: &[&str],
) -> Result<(), GitAuthorityError> {
    let mut cmd = physical_command(root);
    cmd.env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .args([
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "commit.gpgSign=false",
        ])
        .args(config)
        .args(arguments);
    let output = run_command(root, cmd)?;
    if output.status != 0 {
        return Err(command_error(root, arguments, &output));
    }
    Ok(())
}

/// Read only locally present fixed objects under explicit pathspec semantics.
pub(crate) fn fixed_local_probe(
    root: &Path,
    arguments: &[&str],
) -> Result<GitOutput, GitAuthorityError> {
    let mut command = material_command(root);
    command
        .env("GIT_ALLOW_PROTOCOL", "")
        .env("GIT_NO_LAZY_FETCH", "1")
        .args(["--no-replace-objects", "-c", "protocol.allow=never"])
        .args(arguments);
    run_command(root, command)
}

/// Material probes share physical repository selection and explicit pathspecs.
pub(crate) fn material_probe(
    root: &Path,
    arguments: &[&str],
) -> Result<GitOutput, GitAuthorityError> {
    let mut command = material_command(root);
    command.args(arguments);
    run_command(root, command)
}

fn material_command(root: &Path) -> Command {
    let mut command = physical_command(root);
    for name in [
        "GIT_LITERAL_PATHSPECS",
        "GIT_GLOB_PATHSPECS",
        "GIT_NOGLOB_PATHSPECS",
        "GIT_ICASE_PATHSPECS",
    ] {
        command.env_remove(name);
    }
    command
}

fn run_command(root: &Path, mut command: Command) -> Result<GitOutput, GitAuthorityError> {
    let output = command.output().map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            GitAuthorityError::new(
                GitAuthorityErrorCode::GitUnavailable,
                "system Git executable is unavailable",
            )
        } else {
            GitAuthorityError::io(root, error)
        }
    })?;
    Ok(GitOutput {
        status: output.status.code().unwrap_or(-1),
        stdout: output.stdout,
        stderr: output.stderr,
    })
}

pub(crate) fn success(root: &Path, arguments: &[&str]) -> Result<Vec<u8>, GitAuthorityError> {
    let output = run(root, arguments)?;
    if output.status == 0 {
        Ok(output.stdout)
    } else {
        Err(command_error(root, arguments, &output))
    }
}

pub(crate) fn command_error(
    root: &Path,
    arguments: &[&str],
    output: &GitOutput,
) -> GitAuthorityError {
    GitAuthorityError::at_path(
        GitAuthorityErrorCode::GitCommandFailed,
        root,
        format!(
            "git {} exited {}: {}",
            arguments.join(" "),
            output.status,
            stderr_detail(&output.stderr).trim_end()
        ),
    )
}

pub(crate) fn decode_one_line(
    root: &Path,
    mut bytes: Vec<u8>,
) -> Result<String, GitAuthorityError> {
    if bytes.last() == Some(&b'\n') {
        bytes.pop();
        if bytes.last() == Some(&b'\r') {
            bytes.pop();
        }
    }
    if bytes.is_empty() || bytes.iter().any(|byte| *byte < b' ' || *byte == 0x7f) {
        return Err(GitAuthorityError::at_path(
            GitAuthorityErrorCode::InvalidGitOutput,
            root,
            "Git returned an empty or multi-line/control-bearing value",
        ));
    }
    String::from_utf8(bytes).map_err(|_| {
        GitAuthorityError::at_path(
            GitAuthorityErrorCode::NonUtf8Path,
            root,
            "Git returned non-UTF-8 text",
        )
    })
}

/// Only the cat-file wire protocol is shared. Callers choose the command
/// environment and accepted types, and own any cache or checksum policy.
#[derive(Debug)]
pub(crate) struct CatFileObject {
    pub kind: String,
    pub bytes: Vec<u8>,
}

#[derive(Debug)]
pub(crate) enum CatFileError {
    Io(std::io::Error),
    Invalid(&'static str),
    Missing,
    UnexpectedType,
    CommandFailed(String),
}

impl CatFileError {
    /// A failed ordinary blob interaction has no successful command result.
    /// Decoder errors do not reveal whether the child exited naturally before
    /// cleanup; do not attribute our kill status or invent its original cause.
    pub(crate) fn into_read_authority(self, root: &Path) -> GitAuthorityError {
        let detail = match self {
            Self::Invalid(detail) => detail.to_owned(),
            Self::Io(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::BrokenPipe
                ) =>
            {
                error.to_string()
            }
            other => return other.into_authority(root),
        };
        GitAuthorityError::at_path(
            GitAuthorityErrorCode::GitCommandFailed,
            root,
            format!(
                "cat-file batch read did not yield a complete valid response; original child exit cause is unknown: {detail}"
            ),
        )
    }

    pub(crate) fn into_authority(self, root: &Path) -> GitAuthorityError {
        match self {
            Self::Io(error) if error.kind() == std::io::ErrorKind::NotFound => {
                GitAuthorityError::new(
                    GitAuthorityErrorCode::GitUnavailable,
                    "system Git executable is unavailable",
                )
            }
            Self::Io(error) => GitAuthorityError::io(root, error),
            Self::Invalid(detail) => {
                GitAuthorityError::at_path(GitAuthorityErrorCode::InvalidGitOutput, root, detail)
            }
            Self::Missing => GitAuthorityError::at_path(
                GitAuthorityErrorCode::GitCommandFailed,
                root,
                "cat-file batch object is missing",
            ),
            Self::UnexpectedType => GitAuthorityError::at_path(
                GitAuthorityErrorCode::GitCommandFailed,
                root,
                "cat-file batch object type differs",
            ),
            Self::CommandFailed(detail) => {
                GitAuthorityError::at_path(GitAuthorityErrorCode::GitCommandFailed, root, detail)
            }
        }
    }
}

/// One exact-OID request at a time, with no object cache. A successful read is
/// provisional until finish confirms EOF and child success. Git interpretation
/// is observed by this process, not freshly acquired for every request.
pub(crate) struct CatFileBatch {
    child: Child,
    input: Option<ChildStdin>,
    output: BufReader<ChildStdout>,
    errors: Option<JoinHandle<std::io::Result<Vec<u8>>>>,
    finished: bool,
    poisoned: bool,
}

impl CatFileBatch {
    pub(crate) fn open(mut command: Command) -> Result<Self, CatFileError> {
        let mut child = command
            .args(["cat-file", "--batch"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(CatFileError::Io)?;
        let mut stderr = child.stderr.take().expect("piped stderr");
        let errors = std::thread::spawn(move || {
            let mut bytes = Vec::new();
            stderr.by_ref().take(8192).read_to_end(&mut bytes)?;
            std::io::copy(&mut stderr, &mut std::io::sink())?;
            Ok(bytes)
        });
        Ok(Self {
            input: child.stdin.take(),
            output: BufReader::new(child.stdout.take().expect("piped stdout")),
            child,
            errors: Some(errors),
            finished: false,
            poisoned: false,
        })
    }

    pub(crate) fn read(
        &mut self,
        oid: &str,
        accepted_types: &[&str],
    ) -> Result<CatFileObject, CatFileError> {
        let result = self.read_response(oid, accepted_types);
        if result.is_err() {
            self.poison();
        }
        result
    }

    fn read_response(
        &mut self,
        oid: &str,
        accepted_types: &[&str],
    ) -> Result<CatFileObject, CatFileError> {
        if self.finished || self.poisoned {
            return Err(CatFileError::Invalid("closed cat-file batch"));
        }
        if !matches!(oid.len(), 40 | 64)
            || !oid
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            || oid.bytes().all(|byte| byte == b'0')
        {
            return Err(CatFileError::Invalid("invalid exact batch object ID"));
        }
        let input = self
            .input
            .as_mut()
            .ok_or(CatFileError::Invalid("closed batch input"))?;
        writeln!(input, "{oid}").map_err(CatFileError::Io)?;
        input.flush().map_err(CatFileError::Io)?;
        let object = decode_cat_file_response(&mut self.output, oid, accepted_types)?;
        // No second request is in flight. Already buffered bytes cannot be a
        // legitimate next response. Unbuffered trailing bytes are checked at
        // the next response or finish; no timing/availability probe is claimed.
        if !self.output.buffer().is_empty() {
            return Err(CatFileError::Invalid("unsolicited cat-file batch output"));
        }
        Ok(object)
    }

    /// A framing/type/checksum failure cannot later become a successful finish.
    /// Kill before waiting: an invalid child may still be blocked writing stdout.
    pub(crate) fn poison(&mut self) {
        self.poisoned = true;
        self.input.take();
        if !self.finished {
            let _ = self.child.kill();
            let _ = self.child.wait();
            self.finished = true;
        }
        if let Some(errors) = self.errors.take() {
            let _ = errors.join();
        }
    }

    pub(crate) fn finish(mut self) -> Result<(), CatFileError> {
        if self.poisoned {
            return Err(CatFileError::Invalid("poisoned cat-file batch"));
        }
        self.input.take();
        let mut trailing = [0];
        match self.output.read(&mut trailing) {
            Ok(0) => {}
            Ok(_) => {
                self.poison();
                return Err(CatFileError::CommandFailed(
                    "trailing cat-file batch output".into(),
                ));
            }
            Err(error) => {
                self.poison();
                return Err(CatFileError::Io(error));
            }
        }
        let status = self.child.wait().map_err(CatFileError::Io)?;
        self.finished = true;
        let stderr = self
            .errors
            .take()
            .expect("stderr collector")
            .join()
            .map_err(|_| CatFileError::Invalid("batch stderr collector panicked"))?
            .map_err(CatFileError::Io)?;
        if !status.success() {
            return Err(CatFileError::CommandFailed(format!(
                "cat-file batch exited {:?}: {}",
                status.code(),
                stderr_detail(&stderr).trim_end()
            )));
        }
        Ok(())
    }
}

impl Drop for CatFileBatch {
    fn drop(&mut self) {
        self.input.take();
        if !self.finished {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
        if let Some(errors) = self.errors.take() {
            let _ = errors.join();
        }
    }
}

pub(crate) fn decode_cat_file_response(
    output: &mut impl BufRead,
    oid: &str,
    accepted_types: &[&str],
) -> Result<CatFileObject, CatFileError> {
    let mut header = Vec::new();
    output
        .by_ref()
        .take(256)
        .read_until(b'\n', &mut header)
        .map_err(CatFileError::Io)?;
    let header =
        std::str::from_utf8(&header).map_err(|_| CatFileError::Invalid("invalid batch header"))?;
    let body = header
        .strip_suffix('\n')
        .ok_or(CatFileError::Invalid("truncated batch header"))?;
    let fields = body.split(' ').collect::<Vec<_>>();
    if fields.len() == 2 && fields[0] == oid && fields[1] == "missing" {
        return Err(CatFileError::Missing);
    }
    if fields.len() != 3 || fields[0] != oid {
        return Err(CatFileError::Invalid("batch OID or header mismatch"));
    }
    if !matches!(fields[1], "blob" | "tree" | "commit" | "tag")
        || !accepted_types.contains(&fields[1])
    {
        return Err(CatFileError::UnexpectedType);
    }
    let size = fields[2]
        .parse::<u64>()
        .map_err(|_| CatFileError::Invalid("invalid batch size"))?;
    if size.to_string() != fields[2] || usize::try_from(size).is_err() {
        return Err(CatFileError::Invalid(
            "noncanonical or unsupported batch size",
        ));
    }
    // Allocate only as bytes arrive, never from an unchecked size header.
    let mut bytes = Vec::new();
    output
        .by_ref()
        .take(size)
        .read_to_end(&mut bytes)
        .map_err(CatFileError::Io)?;
    if bytes.len() as u64 != size {
        return Err(CatFileError::Invalid("truncated batch object"));
    }
    let mut delimiter = [0];
    output
        .read_exact(&mut delimiter)
        .map_err(CatFileError::Io)?;
    if delimiter != [b'\n'] {
        return Err(CatFileError::Invalid("batch object framing mismatch"));
    }
    Ok(CatFileObject {
        kind: fields[1].to_owned(),
        bytes,
    })
}
