#![allow(dead_code)]

use std::{
    ffi::OsStr,
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::OnceLock,
};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

// Isolated synthetic metadata/final records for CLI setup. These exercise the
// public source opener; they are not real host or independent-review evidence.
pub struct SyntheticSources {
    home: PathBuf,
    who: String,
}

impl SyntheticSources {
    pub fn new(root: &Path, who: &str) -> Self {
        // One namespace per disposable repository, including successor
        // revisions. A new home per phase would make inherited executors
        // incomparable. Keep test-host metadata outside the implementation
        // workset: adding a reviewer after Submit must not add ignored files
        // under .cpb. The disposable repository owns this private Git directory
        // (also when its checkout uses a .git file), so cleanup remains local.
        let git_dir = Command::new("git")
            .current_dir(root)
            .args(["rev-parse", "--absolute-git-dir"])
            .output()
            .unwrap();
        assert!(git_dir.status.success());
        let home = PathBuf::from(String::from_utf8(git_dir.stdout).unwrap().trim())
            .join("keelume-test-native-home");
        Self::in_home(&home, who)
    }

    /// Explicit disposable host for a whole in-process test. This only builds
    /// raw source records; it does not choose a transport or mutate process env.
    pub fn in_home(home: &Path, who: &str) -> Self {
        fs::create_dir_all(home.join("sessions")).unwrap();
        let value = Self {
            home: home.to_owned(),
            who: who.into(),
        };
        let metadata = value.metadata();
        fs::write(
            value.home.join("sessions").join(value.actor_path()),
            format!("{metadata}\n"),
        )
        .unwrap();
        value
    }

    fn metadata(&self) -> String {
        json!({"type":"session_meta","payload":{"id":self.who,"source":"cli"}}).to_string()
    }

    fn actor_path(&self) -> String {
        format!("primary-{}.jsonl", self.who)
    }

    pub fn participants(&self) -> Value {
        let hash = format!("sha256:{:x}", Sha256::digest(self.metadata().as_bytes()));
        json!({"schema_version":3,"actor_source":{"kind":"codex_native",
            "relative_path":self.actor_path(),"record_line":1,"metadata_digest":hash,
            "record_digest":hash},"contributors":[]})
    }

    /// Public producer -> synthetic author's original final -> consumer input.
    /// No participant/content/root algorithm lives in this fixture. The caller
    /// retains its actual semantic input; supplied mutation roots are discarded.
    pub fn with_proposed_participant(
        &self,
        root: &Path,
        implementation: &Path,
        owner: &str,
        operation: &str,
        mutation: &Value,
    ) -> Value {
        let mut input = mutation.clone();
        for key in [
            "schema_version",
            "operation_id",
            "actor",
            "expected_root",
            "participants",
            "source",
        ] {
            input.as_object_mut().unwrap().remove(key);
        }
        let author = json!({"session_id":self.who,"agent_id":"synthetic-contributor"});
        let proposal = json!({"schema_version":1,"operation":operation,
            "operation_id":mutation["operation_id"],"transmitter":mutation["actor"],
            "author":author,"role":"contributor","input":input});
        let before = file_snapshot(&root.join(".keelume"));
        let mut file = tempfile::NamedTempFile::new().unwrap();
        file.write_all(&serde_json::to_vec(&proposal).unwrap())
            .unwrap();
        let mut command = Command::new(keelume_binary());
        command
            .args(["--json", "--project-root"])
            .arg(root)
            .arg("--implementation-root")
            .arg(implementation)
            .args([owner, "participant-statement", "--request"])
            .arg(file.path());
        if owner == "plan" && matches!(operation, "revise" | "approve") {
            // These operations need their real, already-emitted review sources.
            command
                .env("CODEX_HOME", &self.home)
                .env("CODEX_THREAD_ID", &self.who);
        } else {
            command
                .env_remove("CODEX_HOME")
                .env_remove("CODEX_THREAD_ID");
        }
        let output = command.output().unwrap();
        let value: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert!(
            output.status.success() && value["ok"] == true,
            "{owner}/{operation}: {value}"
        );
        assert_eq!(
            file_snapshot(&root.join(".keelume")),
            before,
            "producer wrote authority/runtime/cache"
        );
        let data = &value["data"];
        assert_eq!(data["source_statement"]["status"], "proposed_input");
        assert!(data["source_version"].is_object());
        assert_eq!(
            data["request_template"]["operation_id"],
            mutation["operation_id"]
        );
        assert_eq!(data["request_template"]["actor"], mutation["actor"]);
        assert_eq!(
            data["request_template"]["expected_root"],
            data["expected_root"]
        );
        for (key, value) in input.as_object().unwrap() {
            assert_eq!(
                &data["request_template"][key], value,
                "changed semantic input: {key}"
            );
        }
        let missing = if owner == "attempt" {
            "source"
        } else {
            "participants"
        };
        assert_eq!(data["missing_inputs"], json!([missing]));
        assert!(data["request_template"].get(missing).is_none());
        let statement = &data["source_statement"]["statement"];
        assert_eq!(statement["actor"], author);
        assert_eq!(statement["transmitter"], mutation["actor"]);
        let metadata = json!({"type":"session_meta","payload":{
            "id":author["agent_id"],"session_id":self.who,"parent_thread_id":self.who,
            "thread_source":"subagent","source":{"subagent":{"thread_spawn":{
                "parent_thread_id":self.who,"depth":1}}}}})
        .to_string();
        let report = json!({"keelume-participant-v3":statement,
            "report":"Synthetic author checked and emitted the public proposal; not native evidence"}).to_string();
        let record = json!({"type":"response_item","payload":{"type":"message","role":"assistant",
            "phase":"final_answer","content":[{"type":"output_text","text":report}]}})
        .to_string();
        let path = format!(
            "contribution-{}.jsonl",
            mutation["operation_id"].as_str().unwrap()
        );
        fs::write(
            self.home.join("sessions").join(&path),
            format!("{metadata}\n{record}\n"),
        )
        .unwrap();
        let mut participants = self.participants();
        participants["contributors"] = json!([{"actor":author,"role":"contributor","source":{
            "kind":"codex_native","relative_path":path,"record_line":2,
            "metadata_digest":format!("sha256:{:x}",Sha256::digest(metadata.as_bytes())),
            "record_digest":format!("sha256:{:x}",Sha256::digest(report.as_bytes()))}}]);
        let mut request = data["request_template"].clone();
        request[missing] = if owner == "attempt" {
            json!({"kind":"participation","participants":participants})
        } else {
            participants
        };
        request
    }

    pub fn review_source(&self, reviewer: &Value, statement: &Value, path: &str) -> Value {
        let metadata =
            json!({"type":"session_meta","payload":{"id":reviewer["session_id"],"source":"cli"}})
                .to_string();
        let report = json!({"keelume-review-v3":statement,"report":"Synthetic CLI setup, not native acceptance"}).to_string();
        let record = json!({"type":"response_item","payload":{"type":"message","role":"assistant",
            "phase":"final_answer","content":[{"type":"output_text","text":report}]}})
        .to_string();
        fs::write(
            self.home.join("sessions").join(path),
            format!("{metadata}\n{record}\n"),
        )
        .unwrap();
        json!({"schema_version":3,"kind":"codex_native","relative_path":path,"final_line":2,
            "metadata_digest":format!("sha256:{:x}",Sha256::digest(metadata.as_bytes())),
            "report_digest":format!("sha256:{:x}",Sha256::digest(report.as_bytes()))})
    }

    pub fn request(
        &self,
        root: &Path,
        implementation: &Path,
        command: &[&str],
        body: &Value,
    ) -> Value {
        let output = self.request_output(root, implementation, command, body);
        let value: Value = serde_json::from_slice(&output.stdout).expect("CLI JSON");
        assert!(
            output.status.success() && value["ok"] == true,
            "{command:?}: {value}; {}",
            String::from_utf8_lossy(&output.stderr)
        );
        value
    }

    pub fn request_output(
        &self,
        root: &Path,
        implementation: &Path,
        command: &[&str],
        body: &Value,
    ) -> Output {
        self.request_output_with_env(root, implementation, command, body, &[])
    }

    /// Preserve the source-bound transport while injecting an explicit test fault.
    pub fn request_output_with_env(
        &self,
        root: &Path,
        implementation: &Path,
        command: &[&str],
        body: &Value,
        env: &[(&str, &str)],
    ) -> Output {
        let mut request = tempfile::NamedTempFile::new().unwrap();
        request
            .write_all(&serde_json::to_vec(body).unwrap())
            .unwrap();
        Command::new(keelume_binary())
            .args(["--json", "--project-root"])
            .arg(root)
            .arg("--implementation-root")
            .arg(implementation)
            .args(command)
            .arg("--request")
            .arg(request.path())
            .env("CODEX_HOME", fs::canonicalize(&self.home).unwrap())
            .env("CODEX_THREAD_ID", &self.who)
            .envs(env.iter().copied())
            .output()
            .unwrap()
    }
}

pub fn file_snapshot(root: &Path) -> std::collections::BTreeMap<PathBuf, Vec<u8>> {
    fn visit(path: &Path, output: &mut std::collections::BTreeMap<PathBuf, Vec<u8>>) {
        if path.is_dir() {
            for entry in fs::read_dir(path).unwrap() {
                visit(&entry.unwrap().path(), output);
            }
        } else if path.is_file() {
            output.insert(path.to_owned(), fs::read(path).unwrap());
        }
    }
    let mut files = std::collections::BTreeMap::new();
    visit(root, &mut files);
    files
}

/// CLI-local tests use Cargo's own executable; harness tests require the existing
/// source/compiler/byte-bound product receipt, never a dependency binary guess.
pub fn keelume_binary() -> &'static Path {
    match (env!("CARGO_PKG_NAME"), option_env!("CARGO_BIN_EXE_keelume")) {
        ("keelume-cli", Some(binary)) => Path::new(binary),
        ("keelume-cli", None) => panic!("Cargo must supply the CLI test binary"),
        _ => verified_keelume_binary(),
    }
}

pub fn verified_keelume_binary() -> &'static Path {
    static BINARY: OnceLock<PathBuf> = OnceLock::new();
    BINARY.get_or_init(|| {
        // Both consumer manifests are two levels below the workspace root.
        let verifier = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tools/architecture/installed-binary.mjs");
        let verified = Command::new("node")
            .arg(verifier)
            .arg("verify")
            .output()
            .expect("run installed prerequisite verifier (Node.js 22+)");
        assert!(
            verified.status.success(),
            "CLI process tests require a fresh verified product build receipt: {}",
            String::from_utf8_lossy(&verified.stderr)
        );
        let value: Value = serde_json::from_slice(&verified.stdout).unwrap();
        let binary = PathBuf::from(value["binary"].as_str().unwrap());
        assert!(
            binary.is_absolute(),
            "verified product path must be absolute"
        );
        binary
    })
}

pub fn approved_fixture() -> tempfile::TempDir {
    approved_fixture_with_workset_policy(None)
}

pub fn approved_fixture_with_workset_policy(policy: Option<Value>) -> tempfile::TempDir {
    let repository = tempfile::tempdir().unwrap();
    init_repo(repository.path());
    prepare_approved_fixture(repository.path(), repository.path(), policy);
    repository
}

/// A private, path-bound Git fixture has one synchronous owner. Unwinding or
/// losing the producer never implies consent to discard its files.
pub struct GitFixture {
    directory: PathBuf,
    root: PathBuf,
    owner: &'static str,
    members: std::collections::BTreeMap<PathBuf, FixtureMember>,
    controls: std::collections::BTreeMap<PathBuf, FixtureMember>,
}

#[derive(Debug, PartialEq, Eq, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct FixtureMember {
    device: u64,
    inode: u64,
    mode: u32,
    bytes: Option<[u8; 32]>,
}

fn fixture_member(path: &Path) -> std::io::Result<FixtureMember> {
    use std::os::unix::fs::MetadataExt;
    let meta = fs::symlink_metadata(path)?;
    let bytes = if meta.is_dir() {
        None
    } else if meta.is_file() && meta.nlink() == 1 {
        let mut input = fs::File::open(path)?;
        let checked = input.metadata()?;
        if checked.dev() != meta.dev() || checked.ino() != meta.ino() || checked.nlink() != 1 {
            return Err(std::io::Error::other("fixture file replaced"));
        }
        let mut hash = Sha256::new();
        std::io::copy(&mut input, &mut hash)?;
        Some(hash.finalize().into())
    } else {
        return Err(std::io::Error::other(format!(
            "linked or special fixture member {}",
            path.display()
        )));
    };
    Ok(FixtureMember {
        device: meta.dev(),
        inode: meta.ino(),
        mode: meta.mode(),
        bytes,
    })
}

fn inventory_fixture(
    root: &Path,
) -> std::io::Result<std::collections::BTreeMap<PathBuf, FixtureMember>> {
    let mut pending = vec![root.to_owned()];
    let mut members = std::collections::BTreeMap::new();
    while let Some(path) = pending.pop() {
        let member = fixture_member(&path)?;
        if member.bytes.is_none() {
            for entry in fs::read_dir(&path)? {
                pending.push(entry?.path());
            }
        }
        members.insert(path, member);
    }
    Ok(members)
}

const CLOSING_SUFFIX: &str = ".fixture-close-v1";

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct FixtureClose {
    owner: String,
    directory: PathBuf,
    destination: FixtureMember,
    ticket_device: u64,
    ticket_inode: u64,
    // Each member is relative to the one generation. Never remove a path
    // supplied by the ticket: enumerate the physical tree and compare instead.
    members: std::collections::BTreeMap<PathBuf, FixtureMember>,
}

fn closing_path(directory: &Path) -> PathBuf {
    let mut name = directory.file_name().unwrap().to_owned();
    name.push(CLOSING_SUFFIX);
    directory.with_file_name(name)
}

fn fixture_changed(detail: &str) -> std::io::Error {
    std::io::Error::other(detail)
}

impl FixtureClose {
    // Called under the generation's exclusive directory lock, after checking
    // every member and all controls. Publish intent durably before any unlink.
    fn publish(
        fixture: &GitFixture,
        known: &std::collections::BTreeMap<PathBuf, FixtureMember>,
    ) -> std::io::Result<(Self, FixtureMember)> {
        use std::os::unix::fs::MetadataExt;
        let parent = fixture.directory.parent().unwrap();
        let mut ticket = tempfile::NamedTempFile::new_in(parent)?;
        let stamp = ticket.as_file().metadata()?;
        let plan = Self {
            owner: fixture.owner.into(),
            directory: fixture.directory.clone(),
            destination: fixture_member(parent)?,
            ticket_device: stamp.dev(),
            ticket_inode: stamp.ino(),
            members: known
                .iter()
                .map(|(p, m)| {
                    (
                        p.strip_prefix(&fixture.directory).unwrap().to_owned(),
                        m.clone(),
                    )
                })
                .collect(),
        };
        let body = serde_json::to_vec(&plan)?;
        writeln!(ticket, "{:x}", Sha256::digest(&body))?;
        ticket.write_all(&body)?;
        ticket.as_file().sync_all()?;
        let original = fixture_member(ticket.path())?;
        ticket
            .persist_noclobber(closing_path(&fixture.directory))
            .map_err(|e| e.error)?;
        fs::File::open(parent)?.sync_all()?;
        if fixture_member(&closing_path(&fixture.directory))? != original {
            return Err(fixture_changed(
                "fixture closing ticket replaced during publication",
            ));
        }
        Ok((plan, original))
    }

    fn load(owner: &str, directory: &Path) -> std::io::Result<(Self, FixtureMember)> {
        let path = closing_path(directory);
        let ticket = fixture_member(&path)?;
        let bytes = fs::read(&path)?;
        let (digest, body) = bytes
            .split_at_checked(65)
            .ok_or_else(|| fixture_changed("incomplete fixture closing ticket"))?;
        if digest != format!("{:x}\n", Sha256::digest(body)).as_bytes()
            || ticket.bytes != Some(Sha256::digest(&bytes).into())
        {
            return Err(fixture_changed("fixture closing ticket changed"));
        }
        let plan: Self = serde_json::from_slice(body)?;
        if plan.owner != owner
            || plan.directory != directory
            || plan.destination != fixture_member(directory.parent().unwrap())?
            || (plan.ticket_device, plan.ticket_inode) != (ticket.device, ticket.inode)
            || !plan.members.contains_key(Path::new(""))
            || !plan.members.contains_key(Path::new("owner.json"))
            || !plan.members.contains_key(Path::new("fixture"))
        {
            return Err(fixture_changed(
                "fixture closing ticket does not bind this owner and generation",
            ));
        }
        Ok((plan, ticket))
    }

    fn finish_ticket(&self, ticket: &FixtureMember) -> std::io::Result<()> {
        let parent = self.directory.parent().unwrap();
        fs::File::open(parent)?.sync_all()?;
        let path = closing_path(&self.directory);
        if fixture_member(&path)? != *ticket {
            return Err(fixture_changed("fixture closing ticket replaced"));
        }
        fs::remove_file(path)?;
        fs::File::open(parent)?.sync_all()
    }

    fn remove_remaining(&self, first_removed: impl FnOnce(&Path)) -> std::io::Result<()> {
        let present = inventory_fixture(&self.directory)?;
        for (path, observed) in &present {
            if self
                .members
                .get(path.strip_prefix(&self.directory).unwrap())
                != Some(observed)
            {
                return Err(fixture_changed(
                    "changed or foreign member in closing fixture",
                ));
            }
        }
        // Only a prefix of the original removal order may be absent. A
        // displaced later member has no corresponding completed close step.
        let payload = Path::new("fixture");
        let order = self
            .members
            .keys()
            .rev()
            .filter(|p| p.starts_with(payload))
            .chain(
                self.members
                    .keys()
                    .rev()
                    .filter(|p| !p.starts_with(payload)),
            );
        let mut remaining = Vec::new();
        for relative in order {
            let path = self.directory.join(relative);
            if let Some(expected) = present.get(&path) {
                remaining.push((path, expected));
            } else if !remaining.is_empty() {
                return Err(fixture_changed(
                    "fixture member is missing out of retirement order",
                ));
            }
        }
        let mut first = Some(first_removed);
        for (path, expected) in remaining {
            if path
                .ancestors()
                .skip(1)
                .take_while(|p| p.starts_with(&self.directory))
                .any(|parent| fixture_member(parent).ok().as_ref() != present.get(parent))
                || fixture_member(&path)? != *expected
            {
                return Err(fixture_changed("fixture member changed during release"));
            }
            if expected.bytes.is_some() {
                fs::remove_file(&path)?;
            } else {
                fs::remove_dir(&path)?;
            }
            if let Some(observe) = first.take() {
                observe(&path);
            }
        }
        Ok(())
    }

    fn reopen(owner: &str, directory: &Path) -> std::io::Result<()> {
        let (plan, ticket) = Self::load(owner, directory)?;
        match fs::symlink_metadata(directory) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
            Ok(_) => {
                if Some(&fixture_member(directory)?) != plan.members.get(Path::new("")) {
                    return Err(fixture_changed("closing fixture directory replaced"));
                }
                let lock = fs::File::open(directory)?;
                lock.try_lock().map_err(std::io::Error::other)?;
                if fixture_member(&closing_path(directory))? != ticket {
                    return Err(fixture_changed("fixture closing ticket replaced"));
                }
                plan.remove_remaining(|_| {})?;
            }
        }
        plan.finish_ticket(&ticket)
    }
}

impl GitFixture {
    pub fn destination() -> PathBuf {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        let destination = match std::env::var_os("KEELUME_GIT_FIXTURE_DIRECTORY") {
            Some(explicit) => PathBuf::from(explicit),
            None => {
                let home = std::env::home_dir().expect("fixture owner home");
                let dir = home.join(if cfg!(target_os = "macos") {
                    "Library/Application Support/Keelume/work/git-fixtures"
                } else {
                    ".local/share/Keelume/work/git-fixtures"
                });
                fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(&dir)
                    .unwrap();
                dir
            }
        };
        assert!(destination.is_absolute());
        assert_eq!(
            fs::canonicalize(&destination).expect("existing durable fixture directory"),
            destination,
            "fixture destination was redirected"
        );
        if let Some(build) =
            std::env::var_os("CARGO_TARGET_DIR").and_then(|p| fs::canonicalize(p).ok())
        {
            assert!(
                !destination.starts_with(build),
                "fixture must outlive its build target"
            );
        }
        let checkout =
            fs::canonicalize(Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")).unwrap();
        assert!(!destination.starts_with(checkout));
        for temporary in [
            std::env::temp_dir(),
            PathBuf::from("/tmp"),
            PathBuf::from("/var/tmp"),
        ] {
            if let Ok(temporary) = fs::canonicalize(temporary) {
                assert!(
                    !destination.starts_with(temporary),
                    "fixture requires durable external storage"
                );
            }
        }
        assert!(
            destination
                .ancestors()
                .all(|p| fs::symlink_metadata(p.join(".git"))
                    .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)),
            "fixture destination belongs to another Git repository"
        );
        let meta = fs::metadata(&destination).unwrap();
        assert_eq!(
            meta.permissions().mode() & 0o077,
            0,
            "fixture destination must be private"
        );
        destination
    }

    pub fn allocate(owner: &'static str) -> Self {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let destination = Self::destination();
        let meta = fs::metadata(&destination).unwrap();
        for entry in fs::read_dir(&destination).unwrap() {
            let entry = entry.unwrap();
            let name = entry.file_name();
            let Some(generation) = name.to_str().and_then(|s| s.strip_suffix(CLOSING_SUFFIX))
            else {
                continue;
            };
            if generation.starts_with(owner) {
                let path = destination.join(generation);
                if let Err(e) = FixtureClose::reopen(owner, &path) {
                    eprintln!(
                        "Retained interrupted {owner} fixture at {}: {e}; the next same-owner allocation retries its original closing ticket",
                        path.display()
                    );
                }
            }
        }
        let directory = tempfile::Builder::new()
            .prefix(owner)
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(&destination)
            .unwrap()
            .keep();
        assert_eq!(
            fs::metadata(&directory).unwrap().uid(),
            meta.uid(),
            "durable destination belongs to another user"
        );
        let root = directory.join("fixture");
        fs::create_dir(&root).unwrap();
        let mut instance = Self {
            directory,
            root,
            owner,
            members: Default::default(),
            controls: Default::default(),
        };
        let directory = instance.directory.clone();
        instance
            .controls
            .insert(directory.clone(), fixture_member(&directory).unwrap());
        instance.record("owner.json",json!({"owner":owner,"fixture":instance.root,"state":"preparing","next_event":"The named producer finishes its setup or diagnoses its interrupted setup at this path."}));
        instance
    }

    pub fn path(&self) -> &Path {
        &self.root
    }

    fn record(&mut self, name: &str, record: Value) {
        use std::os::unix::fs::OpenOptionsExt;
        let path = self.directory.join(name);
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .unwrap();
        serde_json::to_writer(&mut file, &record).unwrap();
        file.sync_all().unwrap();
        fs::File::open(&self.directory).unwrap().sync_all().unwrap();
        self.controls
            .insert(path.clone(), fixture_member(&path).unwrap());
    }

    pub fn reader(&self) -> std::io::Result<fs::File> {
        let path = self.directory.join("owner.json");
        let file = fs::File::open(&self.directory)?;
        file.try_lock_shared().map_err(std::io::Error::other)?;
        if !fs::symlink_metadata(closing_path(&self.directory))
            .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
            || self.controls.get(&self.directory) != Some(&fixture_member(&self.directory)?)
            || self.controls.get(&path) != Some(&fixture_member(&path)?)
            || !self.root.is_dir()
        {
            return Err(std::io::Error::other(
                "fixture reader reached a closed generation",
            ));
        }
        Ok(file)
    }

    pub fn install_home(&self) -> PathBuf {
        self.root.join("codex's home")
    }

    // This explicit test writer knows the only returned config after uninstall.
    // Admit that exact file and its already allocated home, never its siblings.
    pub fn acknowledge_uninstall(&mut self) {
        let home = self.install_home();
        let path = home.join("hooks.json");
        let bytes = fs::read(&path).unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&bytes).unwrap(),
            json!({"hooks":{}})
        );
        assert!(self.members.contains_key(&home));
        let member = fixture_member(&path).unwrap();
        assert_eq!(member.bytes, Some(Sha256::digest(&bytes).into()));
        self.record("uninstall.json",json!({"owner":self.owner,"path":path,"checked_contents":json!({"hooks":{}}),"device":member.device,"inode":member.inode,"mode":member.mode,"digest":format!("{:x}",Sha256::digest(&bytes))}));
        self.members.insert(path, member);
        let skills = home.join("skills");
        if skills.is_dir() && fs::read_dir(&skills).unwrap().next().is_none() {
            self.members
                .insert(skills.clone(), fixture_member(&skills).unwrap());
        }
    }

    pub fn prepared(&mut self, canonical: &Path, implementation: &Path) {
        let mut bindings = Vec::new();
        for path in [canonical, implementation] {
            let git_value = |args: &[&str]| {
                let output = Command::new("git")
                    .arg("-C")
                    .arg(path)
                    .args(args)
                    .output()
                    .unwrap();
                assert!(output.status.success());
                String::from_utf8(output.stdout).unwrap().trim().to_owned()
            };
            bindings.push(json!({"worktree":path,"head":git_value(&["rev-parse","HEAD"]),
                "common_directory":git_value(&["rev-parse","--path-format=absolute","--git-common-dir"]),
                "registration":git_value(&["rev-parse","--absolute-git-dir"])}));
        }
        self.members =
            inventory_fixture(self.path()).expect("capture producer-created Git fixture");
        assert!(
            bindings.iter().all(
                |binding| Path::new(binding["common_directory"].as_str().unwrap())
                    .starts_with(&self.root)
                    && Path::new(binding["registration"].as_str().unwrap()).starts_with(&self.root)
            ),
            "fixture Git directories must be internal"
        );
        self.record("prepared.json",json!({"owner":self.owner,"fixture":self.root,"projects":bindings,
            "state":"reader_active","next_event":"After its last synchronous result the fixture owner compares the bound original members. Additional readers must release their locks.",
            "test_install_destination":self.install_home(),"members":self.members.iter().map(|(p,m)|json!([p.strip_prefix(&self.root).unwrap(),m.device,m.inode,m.mode,m.bytes.map(|b|format!("{:x}",sha2::digest::Output::<Sha256>::from(b)))] )).collect::<Vec<_>>()}));
    }

    // No Drop removal. Only this named normal-completion path may release a
    // generation. Extra, dirty, replaced, ignored and Git-internal files all
    // have independent physical entries, including unreachable loose objects.
    pub fn finish(&self) -> bool {
        let result = self.retire_after_first(|_| {});
        if let Err(error) = result {
            eprintln!(
                "{} retained at {}: {error}; the fixture owner must resolve this original before release",
                self.owner,
                self.directory.display()
            );
            return false;
        }
        true
    }

    pub fn retire_after_first(&self, first_removed: impl FnOnce(&Path)) -> std::io::Result<()> {
        let lock = fs::File::open(&self.directory)?;
        lock.try_lock().map_err(std::io::Error::other)?;
        let mut known = self.members.clone();
        known.extend(self.controls.clone());
        if self.members.is_empty() || inventory_fixture(&self.directory)? != known {
            return Err(fixture_changed(
                "Git fixture differs from its producer-owned cut",
            ));
        }
        let (plan, ticket) = FixtureClose::publish(self, &known)?;
        plan.remove_remaining(first_removed)?;
        plan.finish_ticket(&ticket)
    }
}

pub fn approved_dual_root_fixture() -> (GitFixture, PathBuf, PathBuf) {
    let (mut parent, canonical, implementation) = dual_root_git_checkout();
    prepare_approved_fixture(&canonical, &implementation, None);
    parent.prepared(&canonical, &implementation);
    (parent, canonical, implementation)
}

pub fn dual_root_git_checkout() -> (GitFixture, PathBuf, PathBuf) {
    let parent = GitFixture::allocate("approved-dual-root-");

    let canonical = parent.path().join("canonical");
    let implementation = parent.path().join("implementation's checkout");
    fs::create_dir_all(&canonical).unwrap();
    fs::create_dir(parent.install_home()).unwrap();
    init_repo(&canonical);
    git(
        &canonical,
        &[
            "worktree",
            "add",
            "--detach",
            implementation.to_str().unwrap(),
        ],
    );
    let canonical = fs::canonicalize(canonical).unwrap();
    let implementation = fs::canonicalize(implementation).unwrap();
    (parent, canonical, implementation)
}

fn prepare_approved_fixture(root: &Path, implementation: &Path, policy: Option<Value>) {
    prepare_approved_plan(root, implementation, false);
    approve_work_package_revision_inner(root, 1, 2, 3, None, 20, false, implementation, policy);
}

pub fn approved_plan_fixture() -> tempfile::TempDir {
    let repository = tempfile::tempdir().unwrap();
    init_repo(repository.path());
    prepare_approved_plan(repository.path(), repository.path(), false);
    repository
}

fn prepare_approved_plan(root: &Path, implementation: &Path, oversized: bool) {
    let candidate = |revision, state| {
        if oversized {
            oversized_plan(revision, state)
        } else {
            plan(revision, state)
        }
    };
    keelume_request_at(
        root,
        implementation,
        &["init", "project"],
        &json!({
            "schema_version": 1,
            "project": {"schema_version": 1, "id": "FLOW", "name": "Delivery flow"},
            "markdown_body": "# Delivery flow",
            "actor": actor("bootstrap"),
            "operation_id": digest(1),
        }),
    );
    let sources = SyntheticSources::new(root, "planner");
    planning_mutation_at(
        &sources,
        root,
        implementation,
        &["draft", "plan-save"],
        10,
        "planner",
        json!({
            "confirmation": "Save Plan draft",
            "previous": null,
            "candidate": candidate(1, "draft"),
            "markdown_body": "# Plan draft",
        }),
    );
    planning_mutation_at(
        &sources,
        root,
        implementation,
        &["plan", "freeze"],
        11,
        "planner",
        json!({
            "confirmation": "Freeze Plan",
            "previous": plan_ref(1),
            "candidate": candidate(2, "frozen"),
            "markdown_body": "# Plan frozen",
        }),
    );
    let packet = json!({"schema_version":3,"frozen_ref":plan_ref(2),"previous":null});
    let matrix =
        sources.request(root, implementation, &["plan", "review-packet"], &packet)["data"].clone();
    assert_eq!(
        matrix["coverage"]["responsibility_definitions"][0]["id"],
        milestone_bindings()[1]["definition_id"],
        "the explicit fixture binding must match the public Plan definition"
    );
    let results = matrix["packets"]
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
        .map(|(index, _)| {
            let mut result = json!({
                "packet_index": index,
                "reviewer": actor(&format!("plan-reviewer-{index}")),
                "findings": [],
            });
            let mut proposal = packet.clone();
            proposal["statement_request"] =
                json!({"transmitter":actor("planner"),"disposition":result});
            let proposed =
                sources.request(root, implementation, &["plan", "review-packet"], &proposal);
            assert_eq!(
                proposed["data"]["source_statement"]["status"],
                "proposed_input"
            );
            result["source"] = sources.review_source(
                &result["reviewer"],
                &proposed["data"]["source_statement"]["statement"],
                &format!("plan-review-{index}.jsonl"),
            );
            result
        })
        .collect::<Vec<_>>();
    planning_mutation_at(
        &sources,
        root,
        implementation,
        &["plan", "approve"],
        12,
        "planner",
        json!({
            "confirmation": "Approve reviewed Plan",
            "review": {"frozen_ref": plan_ref(2), "results": results, "previous": null},
            "candidate": candidate(3, "approved"),
            "markdown_body": "# Plan approved",
            "human_approval": {
                "actor": actor("human-approver"),
                "statement": "Publish this reviewed Plan",
            },
        }),
    );
    planning_mutation_at(
        &sources,
        root,
        implementation,
        &["plan", "select"],
        13,
        "human-approver",
        json!({
            "confirmation": "Select approved Plan",
            "previous_selection": null,
            "selected_plan": plan_ref(3),
        }),
    );
}

pub fn oversized_approved_fixture() -> tempfile::TempDir {
    let repository = tempfile::tempdir().unwrap();
    init_repo(repository.path());
    prepare_approved_plan(repository.path(), repository.path(), true);
    approve_work_package_revision_inner(
        repository.path(),
        1,
        2,
        3,
        None,
        520,
        true,
        repository.path(),
        None,
    );
    repository
}

pub fn approve_work_package_revision(
    root: &Path,
    draft_revision: u64,
    frozen_revision: u64,
    approved_revision: u64,
    previous: Option<u64>,
    operation: u64,
) {
    approve_work_package_revision_with_policy(
        root,
        draft_revision,
        frozen_revision,
        approved_revision,
        previous,
        operation,
        None,
    );
}

pub fn approve_work_package_revision_with_policy(
    root: &Path,
    draft_revision: u64,
    frozen_revision: u64,
    approved_revision: u64,
    previous: Option<u64>,
    operation: u64,
    policy: Option<Value>,
) {
    approve_work_package_revision_inner(
        root,
        draft_revision,
        frozen_revision,
        approved_revision,
        previous,
        operation,
        false,
        root,
        policy,
    );
}

fn approve_work_package_revision_inner(
    root: &Path,
    draft_revision: u64,
    frozen_revision: u64,
    approved_revision: u64,
    previous: Option<u64>,
    operation: u64,
    oversized: bool,
    implementation: &Path,
    policy: Option<Value>,
) {
    let sources = SyntheticSources::new(root, "preparer");
    let candidate = |revision, state| {
        let mut candidate = if oversized {
            oversized_work_package_spec(revision, state)
        } else {
            work_package_spec(revision, state)
        };
        if let Some(policy) = &policy {
            candidate["workset_policy"] = policy.clone();
        }
        candidate
    };
    work_package_mutation(
        &sources,
        root,
        implementation,
        &["work-package", "save"],
        operation,
        "preparer",
        json!({
            "confirmation": (previous.is_some() || policy.is_some()).then_some("Approve this fixture's exact scope and workset policy"),
            "plan_ref": plan_ref(3),
            "previous": previous.map(work_package_ref),
            "candidate": candidate(draft_revision, "draft"),
            "risk": {"flags": ["runtime"], "rationale": "Runtime behavior is verified"},
            "milestone_bindings": milestone_bindings(),
            "markdown_body": format!("# WorkPackage draft {draft_revision}"),
        }),
    );
    work_package_mutation(
        &sources,
        root,
        implementation,
        &["work-package", "freeze"],
        operation + 1,
        "preparer",
        json!({
            "confirmation": null,
            "previous_frozen": null,
            "previous_draft": work_package_ref(draft_revision),
            "frozen_ref": null,
            "candidate": candidate(frozen_revision, "frozen"),
            "risk": {"flags": ["runtime"], "rationale": "Runtime behavior is verified"},
            "milestone_bindings": milestone_bindings(),
            "markdown_body": format!("# WorkPackage frozen {frozen_revision}"),
        }),
    );
    let packet = json!({"schema_version":3,"approved_plan_ref":plan_ref(3),
        "frozen_ref":work_package_ref(frozen_revision),"previous_frozen_ref":null});
    let matrix = sources.request(
        root,
        implementation,
        &["work-package", "review-packet"],
        &packet,
    )["data"]
        .clone();
    for (index, _) in matrix["packets"].as_array().unwrap().iter().enumerate() {
        let reviewer = actor(&format!(
            "work_package-reviewer-{approved_revision}-{index}"
        ));
        let mut proposal = packet.clone();
        proposal["statement_request"] = json!({"reviewer":reviewer,"transmitter":actor("preparer"),
            "packet_index":index,"findings":[],"correction":null});
        let proposed = sources.request(
            root,
            implementation,
            &["work-package", "review-packet"],
            &proposal,
        );
        assert_eq!(
            proposed["data"]["source_statement"]["status"],
            "proposed_input"
        );
        let source = sources.review_source(
            &reviewer,
            &proposed["data"]["source_statement"]["statement"],
            &format!("work_package-review-{index}.jsonl"),
        );
        work_package_mutation(
            &sources,
            root,
            implementation,
            &["work-package", "review-record"],
            operation + 10 + index as u64,
            "preparer",
            json!({
                "confirmation": null,
                "approved_plan_ref": plan_ref(3),
                "frozen_ref": work_package_ref(frozen_revision),
                "previous_frozen_ref": null,
                "packet_index": index,
                "findings": [],
                "reviewer": reviewer,
                "review_source": source,
            }),
        );
    }
    work_package_mutation(
        &sources,
        root,
        implementation,
        &["work-package", "approve"],
        operation + 20,
        "preparer",
        json!({
            "confirmation": null,
            "previous_frozen": null,
            "previous_draft": null,
            "frozen_ref": work_package_ref(frozen_revision),
            "candidate": candidate(approved_revision, "approved"),
            "risk": null,
            "milestone_bindings": null,
            "markdown_body": format!("# WorkPackage approved {approved_revision}"),
        }),
    );
}

fn planning_mutation_at(
    sources: &SyntheticSources,
    root: &Path,
    implementation: &Path,
    command: &[&str],
    operation: u64,
    who: &str,
    extra: Value,
) {
    let mut body = extra.as_object().unwrap().clone();
    let preparation = command != ["plan", "select"];
    body.insert(
        "schema_version".into(),
        json!(if preparation { 3 } else { 1 }),
    );
    if preparation {
        body.insert("participants".into(), sources.participants());
    }
    body.insert("operation_id".into(), json!(digest(operation)));
    body.insert("actor".into(), actor(who));
    body.insert(
        "expected_root".into(),
        status(root)["planning_root"].clone(),
    );
    sources.request(root, implementation, command, &Value::Object(body));
}

fn work_package_mutation(
    sources: &SyntheticSources,
    root: &Path,
    implementation: &Path,
    command: &[&str],
    operation: u64,
    who: &str,
    extra: Value,
) {
    let mut body = extra.as_object().unwrap().clone();
    body.insert("schema_version".into(), json!(3));
    if matches!(command, ["work-package", "save" | "freeze" | "approve"]) {
        body.insert("participants".into(), sources.participants());
    }
    body.insert("operation_id".into(), json!(digest(operation)));
    body.insert("actor".into(), actor(who));
    body.insert(
        "expected_root".into(),
        status(root)["work_package_spec_state_root"].clone(),
    );
    sources.request(root, implementation, command, &Value::Object(body));
}

fn keelume_request_at(root: &Path, implementation: &Path, command: &[&str], body: &Value) -> Value {
    let mut args = vec!["--implementation-root", implementation.to_str().unwrap()];
    args.extend_from_slice(command);
    keelume_request(root, &args, body)
}

pub fn status(root: &Path) -> Value {
    keelume(root, &["status", "project"])["data"].clone()
}

pub fn keelume_request(root: &Path, command: &[&str], body: &Value) -> Value {
    let output = keelume_request_output(root, command, body);
    assert!(
        output.status.success(),
        "keelume {command:?} failed ({}): stdout={} stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

pub fn keelume_request_output(root: &Path, command: &[&str], body: &Value) -> std::process::Output {
    let mut request = tempfile::NamedTempFile::new().unwrap();
    request
        .write_all(&serde_json::to_vec(body).unwrap())
        .unwrap();
    let mut args = command.to_vec();
    args.extend(["--request", request.path().to_str().unwrap()]);
    keelume_output(root, &args)
}

pub fn keelume_request_output_with_env(
    root: &Path,
    command: &[&str],
    body: &Value,
    key: &str,
    value: impl AsRef<OsStr>,
) -> Output {
    let mut request = tempfile::NamedTempFile::new().unwrap();
    request
        .write_all(&serde_json::to_vec(body).unwrap())
        .unwrap();
    let mut args = command.to_vec();
    args.extend(["--request", request.path().to_str().unwrap()]);
    Command::new(keelume_binary())
        .arg("--json")
        .arg("--project-root")
        .arg(root)
        .args(args)
        .env(key, value)
        .output()
        .unwrap()
}

pub fn keelume(root: &Path, command: &[&str]) -> Value {
    let output = keelume_output(root, command);
    assert!(
        output.status.success(),
        "keelume {command:?} failed ({}): stdout={} stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

pub fn keelume_output(root: &Path, command: &[&str]) -> std::process::Output {
    Command::new(keelume_binary())
        .arg("--json")
        .arg("--project-root")
        .arg(root)
        .args(command)
        .output()
        .unwrap()
}

pub fn attempt_current(root: &Path) -> Value {
    keelume_request(
        root,
        &["attempt", "current"],
        &json!({"schema_version": 1, "work_package_id": "T-1"}),
    )["data"]
        .clone()
}

pub fn start_attempt(root: &Path, id: &str, operation: u64, work_package_revision: u64, who: &str) {
    let sources = SyntheticSources::new(root, who);
    let state_root = attempt_current(root)["state_root"].clone();
    let receipt = sources.request(
        root,
        root,
        &["attempt", "start"],
        &json!({
            "schema_version": 3,
            "source": {"kind":"participation", "participants":sources.participants()},
            "operation_id": digest(operation),
            "actor": actor(who),
            "expected_root": state_root,
            "attempt_id": id,
            "work_package_id": "T-1",
            "codex_task_source": null,
            "confirmation": format!("Start {id} on WorkPackageSpec revision {work_package_revision}")
        }),
    );
    assert_eq!(receipt["data"]["commit"], "committed");
    assert!(receipt["data"]["receipt"]["attempt_record_root"].is_string());
    assert_eq!(
        attempt_current(root)["current"]["record"]["attempt"]["work_package_spec"],
        work_package_ref(work_package_revision)
    );
}

pub fn checkpoint_request(
    root: &Path,
    id: &str,
    operation: u64,
    who: &str,
    summary: &str,
) -> Value {
    json!({
        "schema_version": 3,
        "source": {"kind":"continuation"},
        "operation_id": digest(operation),
        "actor": actor(who),
        "expected_root": attempt_current(root)["state_root"],
        "attempt_id": id,
        "summary": summary
    })
}

pub fn git(root: &Path, args: &[&str]) {
    let output = Command::new("git")
        .args(args)
        .current_dir(root)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "git {:?}: {}",
        args,
        String::from_utf8_lossy(&output.stderr)
    );
}

fn init_repo(root: &Path) {
    git(root, &["init", "-q"]);
    git(root, &["config", "user.name", "CPB CLI Test"]);
    git(
        root,
        &["config", "user.email", "keelume-cli@example.invalid"],
    );
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(root.join("src/work_package.rs"), "pub fn baseline() {}\n").unwrap();
    fs::write(root.join(".gitignore"), ".keelume/\n").unwrap();
    git(root, &["add", ".gitignore", "src/work_package.rs"]);
    git(root, &["commit", "-q", "-m", "initial"]);
}

pub fn actor(id: &str) -> Value {
    json!({"session_id": id, "agent_id": null})
}

pub fn plan_ref(revision: u64) -> Value {
    json!({"plan_id": "P", "revision": revision})
}

pub fn work_package_ref(revision: u64) -> Value {
    json!({"work_package_id": "T-1", "revision": revision})
}

pub fn digest(value: u64) -> String {
    format!("sha256:{value:064x}")
}

pub fn plan(revision: u64, state: &str) -> Value {
    with_responsibilities(json!({
        "schema_version": 1,
        "id": "P",
        "project_id": "FLOW",
        "revision": revision,
        "state": state,
        "goal": "Deliver the CLI flow",
        "observable_success": ["One WorkPackage becomes release ready"],
        "non_goals": ["Do not expand the project"],
        "constraints": ["Use deterministic review"],
        "assumptions": ["The fixture is a Git repository"],
        "unacceptable_failures": ["Never select an unapproved Plan"],
        "requirements": [{
            "id": "R-1", "title": "Deliver one WorkPackage", "kind": "behavior", "owner_work_package_id": "T-1"
        }],
        "milestones": [{
            "id": "M-1", "title": "First milestone", "outcome": "The WorkPackage is execution ready",
            "exit_conditions": ["WorkPackageSpec is approved"], "work_package_ids": ["T-1"]
        }],
        "execution_dependencies": [],
        "selected_frontier": ["T-1"],
        "sources": []
    }))
}

fn oversized_plan(revision: u64, state: &str) -> Value {
    let mut value = plan(revision, state);
    value["goal"] = json!(format!("Goal {}", "G".repeat(15_000)));
    value["non_goals"] = json!([format!("Non-goal {}", "N".repeat(15_000))]);
    with_responsibilities(value)
}

/// Explicit author declaration for these CLI fixtures: one delivery behavior,
/// supported by all declared WorkPackages. This constructs input, never validates it
/// or changes an arbitrary request/legacy history at the transport boundary.
pub fn with_responsibilities(mut plan: Value) -> Value {
    let text_digest = |text: &Value| {
        // These values are JSON strings; their serde encoding is Canonical V1.
        assert!(text.is_string());
        format!(
            "sha256:{:x}",
            Sha256::digest(serde_json::to_vec(text).unwrap())
        )
    };
    let mut refs = vec![json!({"kind":"goal"})];
    for section in [
        "observable_success",
        "non_goals",
        "constraints",
        "assumptions",
        "unacceptable_failures",
    ] {
        for text in plan[section].as_array().unwrap() {
            refs.push(json!({"kind":"text","section":section,"text_digest":text_digest(text)}));
        }
    }
    for requirement in plan["requirements"].as_array().unwrap() {
        refs.push(json!({"kind":"requirement","requirement_id":requirement["id"]}));
    }
    for milestone in plan["milestones"].as_array().unwrap() {
        refs.push(json!({"kind":"milestone_outcome","milestone_id":milestone["id"]}));
        for text in milestone["exit_conditions"].as_array().unwrap() {
            refs.push(json!({"kind":"milestone_exit","milestone_id":milestone["id"],"text_digest":text_digest(text)}));
        }
    }
    for edge in plan["execution_dependencies"].as_array().unwrap() {
        refs.push(json!({"kind":"dependency","upstream_work_package_id":edge["upstream_work_package_id"],"downstream_work_package_id":edge["downstream_work_package_id"]}));
    }
    plan["responsibility_contract"] = json!({"version":1,"definitions":[{
        "id":"fixture-delivery","source_refs":refs,
        "owner_work_package_id":plan["milestones"][0]["work_package_ids"][0],
        "required_support":{"kind":"all_work_packages"}
    }]});
    plan
}

pub fn work_package_spec(revision: u64, state: &str) -> Value {
    let in_scope = if revision >= 4 {
        json!([
            "Implement the WorkPackage result",
            "Correct blocking Finding F-BLOCK"
        ])
    } else {
        json!(["Implement the WorkPackage result"])
    };
    json!({
        "schema_version": 1,
        "work_package_id": "T-1",
        "revision": revision,
        "state": state,
        "goal": "Produce one observable WorkPackage result",
        "in_scope": in_scope,
        "out_of_scope": ["Do not implement another WorkPackage"],
        "allowed_paths": ["src/work_package.rs"],
        "owned_requirements": ["R-1"],
        "integration_outcome": null,
        "semantic_inventory": null,
        "acceptance": [{
            "id": "AC-1", "requirement_ids": ["R-1"], "scenario": "success",
            "statement": "The result is observable"
        }],
        "verifications": [
            {"id": "V-TEST", "acceptance_ids": ["AC-1"], "tier": "targeted", "procedure": "Run the targeted check"},
            {"id": "V-RUNTIME", "acceptance_ids": ["AC-1"], "tier": "runtime", "procedure": "Observe runtime behavior"}
        ],
        "stop_conditions": ["Stop if the contract conflicts"]
    })
}

fn oversized_work_package_spec(revision: u64, state: &str) -> Value {
    let mut value = work_package_spec(revision, state);
    value["goal"] = json!(format!("Outcome {}", "O".repeat(15_000)));
    value["in_scope"] = json!([format!("Scope {}", "S".repeat(15_000))]);
    value
}

pub fn milestone_bindings() -> Value {
    json!([{
        "definition_id": "sha256:ea7dd7d3be06f9a1ef23d6ddfad7888328517506210cfedd5a5d5621ac98cc20",
        "verification_ids": ["V-TEST", "V-RUNTIME"]
    }, {
        // Plan P / fixture-delivery, checked against its public review packet.
        "definition_id": "sha256:d8c20d92e5e35c80664bd849dbebe746c17eaf738dce2a1ea0056fe99e50a2ef",
        "verification_ids": ["V-TEST", "V-RUNTIME"]
    }])
}
