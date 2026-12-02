//! Named save effects. The caller holds the Store writer and performs fresh
//! Attempt admission between stages. No policy callback enters this module.
use super::{
    batch::ObjectBatch,
    durability,
    error::{SaveGitError, io},
    hash::{hex, parse_hex},
    objects::SaveCandidateObjectsV1,
    repository::{CheckedSaveEnvironment, SaveRepositoryV1},
    tree,
};
use keelume_model::candidate_save::SaveObjectKindV1;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Write,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

/// A refusal before any remaining probe effect or an unresolved scratch
/// entry. Public locators refer to the object database, never its OS path.
#[derive(Debug)]
pub enum ObjectProbeFailure {
    Permission,
    Unavailable,
    Unresolved(String),
}

impl From<SaveGitError> for ObjectProbeFailure {
    fn from(_: SaveGitError) -> Self {
        Self::Unavailable
    }
}

fn definite_permission(error: &std::io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(libc::EPERM | libc::EACCES | libc::EROFS)
    )
}

fn before_probe(error: std::io::Error) -> ObjectProbeFailure {
    if definite_permission(&error) {
        ObjectProbeFailure::Permission
    } else {
        ObjectProbeFailure::Unavailable
    }
}

impl SaveRepositoryV1 {
    /// Check only fanouts needed by missing candidate objects. Existing loose
    /// and packed objects need no writable fanout. This is a same-call probe;
    /// real object, index and ref effects are still checked after intent.
    pub fn probe_object_destination(
        &self,
        candidate: &SaveCandidateObjectsV1,
    ) -> Result<(), ObjectProbeFailure> {
        use std::os::{
            fd::{AsRawFd, FromRawFd},
            unix::fs::OpenOptionsExt,
        };
        let environment = self.checked_environment()?;
        let object_dir = environment.object_dir();
        let mut command = self.command();
        command.args(["cat-file", "--batch-check=%(objectname)"]);
        let names: Vec<_> = candidate
            .objects()
            .iter()
            .map(|o| hex(&o.object_id))
            .collect();
        let rows = input_output(command, format!("{}\n", names.join("\n")).as_bytes())?;
        let rows = std::str::from_utf8(&rows)
            .map_err(|_| tree::invalid("invalid object presence reply"))?;
        let mut lines = rows.lines();
        let mut missing = BTreeSet::new();
        for name in &names {
            match lines.next() {
                Some(line) if line == name => {}
                Some(line) if line.strip_suffix(" missing") == Some(name.as_str()) => {
                    missing.insert(&name[..2]);
                }
                _ => {
                    return Err(
                        tree::invalid("object presence reply differs from candidate").into(),
                    );
                }
            }
        }
        if lines.next().is_some() {
            return Err(tree::invalid("extra object presence reply").into());
        }
        if missing.is_empty() {
            return Ok(());
        }
        let root = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(object_dir)
            .map_err(before_probe)?;
        let mut needs_root_probe = false;
        for fanout in missing {
            let name = std::ffi::CString::new(fanout).expect("two hex digits");
            // SAFETY: retained object directory and single O_NOFOLLOW name.
            let fd = unsafe {
                libc::openat(
                    root.as_raw_fd(),
                    name.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if fd < 0 {
                let error = std::io::Error::last_os_error();
                if error.kind() != std::io::ErrorKind::NotFound {
                    return Err(before_probe(error));
                }
                needs_root_probe = true;
            } else {
                let directory = unsafe { fs::File::from_raw_fd(fd) };
                probe_loose_file(&directory, &format!("objects/{fanout}"))?;
            }
        }
        if needs_root_probe {
            // Git will create the real two-hex fanout after intent. Exercise
            // directory creation and file publication inside an exclusive,
            // private sibling. Name-specific future permissions can still differ.
            probe_new_fanout(&root)?;
        }
        Ok(())
    }
}

fn probe_new_fanout(root: &fs::File) -> Result<(), ObjectProbeFailure> {
    use std::{
        hash::{BuildHasher, RandomState},
        os::fd::{AsRawFd, FromRawFd},
    };
    let random = RandomState::new();
    for n in 0..32 {
        let leaf = format!(".keelume-save-probe-{:016x}", random.hash_one(n));
        let name = std::ffi::CString::new(leaf.as_str()).expect("hex probe name");
        let relative = format!("objects/{leaf}");
        // Git cannot use this unique name as a fanout. A competing exclusive
        // creator retains its own directory and all contents.
        if unsafe { libc::mkdirat(root.as_raw_fd(), name.as_ptr(), 0o700) } != 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::AlreadyExists {
                continue;
            }
            return Err(if definite_permission(&error) {
                ObjectProbeFailure::Permission
            } else {
                ObjectProbeFailure::Unresolved(relative)
            });
        }
        let fd = unsafe {
            libc::openat(
                root.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(ObjectProbeFailure::Unresolved(relative));
        }
        let scratch = unsafe { fs::File::from_raw_fd(fd) };
        let tested = probe_loose_file(&scratch, &relative);
        if matches!(tested, Err(ObjectProbeFailure::Unresolved(_))) {
            return tested;
        }
        remove_object_probe(root, &scratch, &name, &relative, libc::AT_REMOVEDIR)?;
        return tested;
    }
    Err(ObjectProbeFailure::Unavailable)
}

fn probe_loose_file(directory: &fs::File, relative: &str) -> Result<(), ObjectProbeFailure> {
    use std::{
        hash::{BuildHasher, RandomState},
        os::fd::{AsRawFd, FromRawFd},
    };
    let random = RandomState::new();
    for n in 0..32 {
        let leaf = format!("tmp_obj_{:06x}", random.hash_one(n) & 0xff_ffff);
        let name = std::ffi::CString::new(leaf.as_str()).expect("hex probe name");
        let flags =
            libc::O_CREAT | libc::O_EXCL | libc::O_RDWR | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        // A normal Git writer also uses exclusive creation and will choose
        // another name on collision. Never open or remove a preexisting name.
        let fd = unsafe {
            libc::openat(
                directory.as_raw_fd(),
                name.as_ptr(),
                flags,
                0o600 as libc::c_int,
            )
        };
        let unresolved = || ObjectProbeFailure::Unresolved(format!("{relative}/{leaf}"));
        if fd < 0 {
            let e = std::io::Error::last_os_error();
            match e.raw_os_error() {
                Some(libc::EEXIST) => continue,
                Some(libc::EPERM | libc::EACCES | libc::EROFS) => {
                    return Err(ObjectProbeFailure::Permission);
                }
                _ => return Err(unresolved()),
            }
        }
        let mut file = unsafe { fs::File::from_raw_fd(fd) };
        let written = file.write_all(&[0]);
        remove_object_probe(directory, &file, &name, &format!("{relative}/{leaf}"), 0)?;
        return written.map_err(before_probe);
    }
    Err(ObjectProbeFailure::Unavailable)
}

fn remove_object_probe(
    directory: &fs::File,
    file: &fs::File,
    name: &std::ffi::CStr,
    relative: &str,
    flags: libc::c_int,
) -> Result<(), ObjectProbeFailure> {
    use std::os::fd::AsRawFd;
    let unresolved = || ObjectProbeFailure::Unresolved(relative.to_owned());
    let held = file.metadata().map_err(|_| unresolved())?;
    let mut named = std::mem::MaybeUninit::<libc::stat>::uninit();
    if unsafe {
        libc::fstatat(
            directory.as_raw_fd(),
            name.as_ptr(),
            named.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        return Err(unresolved());
    }
    let named = unsafe { named.assume_init() };
    if (!held.is_dir() && held.nlink() != 1)
        || (held.dev(), held.ino()) != (named.st_dev as u64, named.st_ino as u64)
    {
        return Err(unresolved());
    }
    if unsafe { libc::unlinkat(directory.as_raw_fd(), name.as_ptr(), flags) } != 0 {
        return Err(unresolved());
    }
    if held.is_dir() {
        // APFS can retain st_nlink == 2 on an unlinked directory descriptor.
        // Observe the name relative to the same held parent after rmdir.
        let mut named_after = std::mem::MaybeUninit::<libc::stat>::uninit();
        if unsafe {
            libc::fstatat(
                directory.as_raw_fd(),
                name.as_ptr(),
                named_after.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } == 0
            || std::io::Error::last_os_error().kind() != std::io::ErrorKind::NotFound
        {
            return Err(unresolved());
        }
    } else if file.metadata().map_err(|_| unresolved())?.nlink() != 0 {
        return Err(unresolved());
    }
    Ok(())
}

#[test]
fn a_replaced_object_probe_preserves_both_names() {
    use std::ffi::CString;
    let temp = tempfile::tempdir().unwrap();
    let directory = fs::File::open(temp.path()).unwrap();
    let name = "tmp_obj_123abc";
    let path = temp.path().join(name);
    let held = fs::File::create_new(&path).unwrap();
    fs::rename(&path, temp.path().join("displaced")).unwrap();
    fs::write(&path, b"another writer").unwrap();
    let result = remove_object_probe(
        &directory,
        &held,
        &CString::new(name).unwrap(),
        "objects/12/tmp_obj_123abc",
        0,
    );
    assert!(
        matches!(result, Err(ObjectProbeFailure::Unresolved(locator)) if locator == "objects/12/tmp_obj_123abc")
    );
    assert_eq!(fs::read(path).unwrap(), b"another writer");
    assert!(temp.path().join("displaced").is_file());
    probe_loose_file(&directory, "objects/12").unwrap();
    assert_eq!(fs::read_dir(temp.path()).unwrap().count(), 2);
}

#[cfg(target_os = "macos")]
#[test]
fn missing_object_fanout_exercises_subdirectory_and_child_rights() {
    let temp = tempfile::tempdir().unwrap();
    let root = fs::File::open(temp.path()).unwrap();
    let acl = |args: &[&str]| {
        assert!(
            Command::new("/bin/chmod")
                .args(args)
                .arg(temp.path())
                .status()
                .unwrap()
                .success()
        );
    };
    acl(&["+a", "everyone deny add_file"]);
    assert!(matches!(
        probe_loose_file(&root, "objects"),
        Err(ObjectProbeFailure::Permission)
    ));
    probe_new_fanout(&root).unwrap();
    acl(&["-N"]);
    acl(&["+a", "everyone deny add_subdirectory"]);
    probe_loose_file(&root, "objects").unwrap();
    assert!(matches!(
        probe_new_fanout(&root),
        Err(ObjectProbeFailure::Permission)
    ));
    acl(&["-N"]);
    assert_eq!(fs::read_dir(temp.path()).unwrap().count(), 0);
}

/// Same-invocation synchronization evidence. It is neither serializable nor
/// constructible by a caller. Changed backing must be observed/synced again.
#[derive(Debug)]
pub struct SaveObjectSyncV1 {
    object_dir: PathBuf,
    candidate: Vec<u8>,
    backing: BTreeMap<PathBuf, BackingStamp>,
}
#[derive(Debug, PartialEq, Eq)]
struct BackingStamp {
    device: u64,
    inode: u64,
    mode: u32,
    len: u64,
    mtime: (i64, i64),
    ctime: (i64, i64),
}
fn stamp(path: &Path) -> Result<BackingStamp, SaveGitError> {
    let m = fs::symlink_metadata(path).map_err(|error| io(path, error))?;
    if !(m.is_file() || m.is_dir()) {
        return Err(tree::invalid("object backing is not regular/directory"));
    }
    Ok(BackingStamp {
        device: m.dev(),
        inode: m.ino(),
        mode: m.mode(),
        len: m.len(),
        mtime: (m.mtime(), m.mtime_nsec()),
        ctime: (m.ctime(), m.ctime_nsec()),
    })
}
impl SaveObjectSyncV1 {
    pub(super) fn check(
        &self,
        environment: &CheckedSaveEnvironment<'_>,
        candidate: &SaveCandidateObjectsV1,
    ) -> Result<(), SaveGitError> {
        if self.candidate != candidate.commit().object_id
            || self.object_dir != environment.object_dir()
        {
            return Err(tree::invalid(
                "object sync belongs to another candidate/repository",
            ));
        }
        for (path, expected) in &self.backing {
            if &stamp(path)? != expected {
                return Err(tree::invalid(
                    "object backing changed after synchronization",
                ));
            }
        }
        Ok(())
    }
}

impl SaveRepositoryV1 {
    pub(crate) fn effect_command(&self) -> Command {
        let mut command = self.command();
        command.args([
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "core.fsync=objects,reference",
            "-c",
            "core.fsyncMethod=fsync",
        ]);
        command
    }

    /// Fixed bytes only; neither commit-tree metadata defaults nor conversion
    /// filters can change them. Reused objects receive explicit sync as well.
    pub fn write_candidate_objects(
        &self,
        candidate: &SaveCandidateObjectsV1,
    ) -> Result<SaveObjectSyncV1, SaveGitError> {
        self.revalidate_environment()?;
        if candidate.object_format() != self.facts().object_format {
            return Err(tree::invalid("candidate object format differs"));
        }
        for object in candidate.objects() {
            let mut command = self.effect_command();
            command.args(["hash-object", "-t", object.kind.git_name(), "-w", "--stdin"]);
            let result = input_output(command, &object.bytes)?;
            if result != format!("{}\n", hex(&object.object_id)).as_bytes() {
                return Err(tree::invalid("written object ID differs"));
            }
        }
        self.sync_candidate_objects(candidate)
    }

    /// This can fail after some objects have become visible. The caller must
    /// preserve the original request and classify actual effects on failure.
    pub fn sync_candidate_objects(
        &self,
        candidate: &SaveCandidateObjectsV1,
    ) -> Result<SaveObjectSyncV1, SaveGitError> {
        let object_dir = self.checked_environment()?.object_dir().to_owned();
        let mut batch = ObjectBatch::open(self)?;
        let mut needed = BTreeMap::new();
        // Confirm all fixed/reused originals as well as newly formed objects.
        for object in candidate.originals().iter().chain(candidate.objects()) {
            if batch.read(object.kind, &object.object_id)? != *object {
                return Err(tree::invalid("visible fixed object differs"));
            }
            needed.insert(object.object_id.clone(), object.kind);
        }
        // Path-copy deliberately leaves subtrees opaque during construction.
        // Durability still walks the complete candidate tree closure, excluding
        // gitlinks and commit ancestry; it never assumes old HEAD was durable.
        let mut pending = vec![candidate.tree_id().to_vec()];
        let mut visited = BTreeSet::new();
        while let Some(oid) = pending.pop() {
            if !visited.insert(oid.clone()) {
                continue;
            }
            let object = batch.read(SaveObjectKindV1::Tree, &oid)?;
            needed.insert(oid, SaveObjectKindV1::Tree);
            for entry in tree::decode(&object.bytes, candidate.object_format())? {
                match entry.mode {
                    0o040000 => pending.push(entry.oid),
                    0o160000 => {}
                    _ => {
                        needed.insert(entry.oid, SaveObjectKindV1::Blob);
                    }
                }
            }
        }
        batch.finish()?;
        // One metadata batch confirms every reachable blob/type/size, including
        // packed objects, without one cat-file process per object.
        let mut command = self.command();
        command.args(["cat-file", "--batch-check"]);
        let input = needed
            .keys()
            .flat_map(|oid| format!("{}\n", hex(oid)).into_bytes())
            .collect::<Vec<_>>();
        let output = input_output(command, &input)?;
        let rows = output.split(|b| *b == b'\n').collect::<Vec<_>>();
        if rows.len() != needed.len() + 1 || rows.last() != Some(&&[][..]) {
            return Err(tree::invalid("truncated closure confirmation"));
        }
        for ((oid, kind), row) in needed.iter().zip(rows) {
            let text = std::str::from_utf8(row)
                .map_err(|_| tree::invalid("invalid closure confirmation"))?;
            let fields = text.split(' ').collect::<Vec<_>>();
            if fields.len() != 3
                || fields[0] != hex(oid)
                || fields[1] != kind.git_name()
                || fields[2].parse::<u64>().is_err()
            {
                return Err(tree::invalid("missing or mismatched closure object"));
            }
        }
        let mut files = BTreeSet::new();
        let mut directories = BTreeSet::from([object_dir.clone()]);
        let mut packed = false;
        for oid in needed.keys() {
            let name = hex(oid);
            let path = object_dir.join(&name[..2]).join(&name[2..]);
            match fs::symlink_metadata(&path) {
                Ok(_) => {
                    directories.insert(path.parent().expect("object fanout").to_owned());
                    files.insert(path);
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => packed = true,
                Err(error) => return Err(io(&path, error)),
            }
        }
        if packed {
            let pack_dir = object_dir.join("pack");
            for entry in fs::read_dir(&pack_dir).map_err(|error| io(&pack_dir, error))? {
                let path = entry.map_err(|error| io(&pack_dir, error))?.path();
                if matches!(
                    path.extension().and_then(|s| s.to_str()),
                    Some("pack" | "idx" | "rev")
                ) {
                    files.insert(path);
                }
            }
            directories.insert(pack_dir);
        }
        // Capture stamps before syncing; recheck the complete collection after
        // syncing so repacking/concurrent object replacement cannot lend a
        // stale successful sync to newly observed backing.
        let backing = files
            .iter()
            .chain(&directories)
            .map(|p| Ok((p.clone(), stamp(p)?)))
            .collect::<Result<BTreeMap<_, _>, SaveGitError>>()?;
        for path in &files {
            durability::regular(path)?;
        }
        for path in &directories {
            durability::directory(path)?;
        }
        let mut confirmation = self.command();
        confirmation.args(["cat-file", "--batch-check"]);
        if input_output(confirmation, &input)? != output {
            return Err(tree::invalid(
                "object closure changed during synchronization",
            ));
        }
        let evidence = SaveObjectSyncV1 {
            object_dir,
            candidate: candidate.commit().object_id.clone(),
            backing,
        };
        let environment = self.checked_environment()?;
        evidence.check(&environment, candidate)?;
        Ok(evidence)
    }

    /// Pin naming is provided by Attempt's typed intent. This boundary only
    /// admits a product-owned ref namespace and performs create-or-confirm.
    pub fn create_candidate_pin(
        &self,
        pin: &str,
        candidate: &SaveCandidateObjectsV1,
        synced: &SaveObjectSyncV1,
    ) -> Result<(), SaveGitError> {
        let environment = self.checked_environment()?;
        check_pin(pin)?;
        synced.check(&environment, candidate)?;
        let expected = candidate.commit().object_id.as_slice();
        if let Some(actual) = self.observe_candidate_pin(pin)? {
            if actual != expected {
                return Err(tree::invalid("candidate pin conflict"));
            }
        } else {
            let zeros = "0".repeat(self.facts().object_format.oid_bytes() * 2);
            let output = self
                .effect_command()
                .args(["update-ref", "--no-deref", pin, &hex(expected), &zeros])
                .output()
                .map_err(|error| io(Path::new(&self.facts().head_path), error))?;
            if !output.status.success() {
                return Err(command_failure("candidate pin", &output.stderr));
            }
        }
        if self.observe_candidate_pin(pin)?.as_deref() != Some(expected) {
            return Err(tree::invalid("candidate pin was not installed"));
        }
        self.sync_named_ref(pin)
    }

    pub fn observe_candidate_pin(&self, pin: &str) -> Result<Option<Vec<u8>>, SaveGitError> {
        check_pin(pin)?;
        let symbolic = self
            .command()
            .args(["symbolic-ref", "--quiet", pin])
            .output()
            .map_err(|error| io(Path::new(&self.facts().head_path), error))?;
        if symbolic.status.code() != Some(1) {
            return Err(tree::invalid("candidate pin must be a direct ref"));
        }
        let output = self
            .command()
            .args(["show-ref", "--verify", "--quiet", pin])
            .output()
            .map_err(|error| io(Path::new(&self.facts().head_path), error))?;
        if output.status.success() {
            let bytes = self.read(&["show-ref", "--verify", "--hash", pin])?;
            let text =
                std::str::from_utf8(&bytes).map_err(|_| tree::invalid("invalid ref bytes"))?;
            Ok(Some(parse_hex(
                text.strip_suffix('\n')
                    .ok_or_else(|| tree::invalid("missing ref delimiter"))?,
                self.facts().object_format.oid_bytes(),
            )?))
        } else if output.status.code() == Some(1) && output.stdout.is_empty() {
            Ok(None)
        } else {
            Err(command_failure("observe candidate pin", &output.stderr))
        }
    }

    pub(crate) fn sync_named_ref(&self, name: &str) -> Result<(), SaveGitError> {
        let path = PathBuf::from(self.git_path(name)?);
        let actual = if path.try_exists().map_err(|error| io(&path, error))? {
            path.clone()
        } else {
            PathBuf::from(self.git_path("packed-refs")?)
        };
        durability::regular(&actual)?;
        let common = PathBuf::from(self.git_path("commondir")?);
        // Sync each created ref directory through the repository directory.
        // git_path supplies the real linked-worktree/common-ref location.
        let refs = PathBuf::from(self.git_path("refs")?);
        let mut directory = actual.parent();
        while let Some(parent) = directory {
            durability::directory(parent)?;
            if parent == refs.parent().unwrap_or(&common) {
                break;
            }
            directory = parent.parent();
        }
        Ok(())
    }
}

fn check_pin(pin: &str) -> Result<(), SaveGitError> {
    let suffix = pin
        .strip_prefix("refs/cpb/save-candidates/")
        .ok_or_else(|| tree::invalid("not a save candidate pin"))?;
    if suffix.is_empty()
        || suffix.len() > 240
        || !suffix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(tree::invalid("invalid save candidate pin"));
    }
    Ok(())
}

pub(crate) fn command_failure(stage: &str, stderr: &[u8]) -> SaveGitError {
    SaveGitError::CommandFailed(format!("{stage}: {}", crate::git::stderr_detail(stderr)))
}

pub(crate) fn input_output(mut command: Command, bytes: &[u8]) -> Result<Vec<u8>, SaveGitError> {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| io(Path::new("git-child"), error))?;
    let mut input = child.stdin.take().expect("piped stdin");
    let bytes = bytes.to_vec();
    let writer = std::thread::spawn(move || input.write_all(&bytes));
    let result = child.wait_with_output();
    let written = writer
        .join()
        .map_err(|_| tree::invalid("object input writer panicked"))?;
    let output = result.map_err(|error| io(Path::new("git-child"), error))?;
    written.map_err(|error| io(Path::new("git-child-input"), error))?;
    if !output.status.success() {
        return Err(command_failure("fixed Git effect", &output.stderr));
    }
    Ok(output.stdout)
}
