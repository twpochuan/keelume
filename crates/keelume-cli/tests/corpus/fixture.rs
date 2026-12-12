//! The demo records, its isolated Git checkout and helpers for invoking the compiled CLI.

use serde_json::{Value, json};
use std::{collections::BTreeMap, env, fs, path::Path, path::PathBuf, process, process::Command};

const VERSION: &str = env!("CARGO_PKG_VERSION");
// The demo's pinned policy digests must survive a Keelume version bump.
pub(super) const DEMO_MINIMUM: &str = "2.0.0-dev.0";
pub(super) const PATH_CANARY: &str = "keelume-path-canary";
pub(super) const USER_CANARY: &str = "keelume-user-canary";
pub(super) const SECRET_CANARY: &str = "keelume-secret-canary";
pub(super) const CHECK: [&str; 5] = ["check", "--base", "B", "--format", "json"];
pub(super) const AS_OF: [&str; 2] = ["--as-of", "2027-01-15"];

pub(super) const PROJECT: &str = ".keelume/keelume.toml";
pub(super) const INV: &str = ".keelume/invariants/INV-001.toml";
pub(super) const DEC: &str = ".keelume/decisions/DEC-0001.toml";
/// SHA-256 of the demo INV-001's compact JSON without `[[exceptions]]` (STORE-03).
pub(super) const DEMO_BOUND: &str =
    "b1227fac8c7a4b642b9aaf39fbfe509370986033bccb175ec57c0d743c067059";

/// What `init` writes.
pub(super) fn init_text() -> String {
    format!(
        "schema_version = 1\nid = \"project\"\nmin_keelume_version = \"{VERSION}\"\n\n\
         [review_seats]\ndefault = [\"review\"]\n"
    )
}

/// The files of the fixture's commit `B`, by workspace-relative path.
pub(super) fn demo_files(waived: bool) -> BTreeMap<&'static str, String> {
    let project = format!(
        "schema_version = 1\nid = \"demo\"\nmin_keelume_version = \"{DEMO_MINIMUM}\"\n\n\
         [review_seats]\ndefault = [\"review\"]\nauthority = [\"review\", \"security\"]\n\n\
         [checks.unit]\ncommand = [\"python3\", \"emit.py\"]\nformat = \"junit\"\n\
         output = \"out/unit.xml\"\n"
    );
    let mut invariant = "schema_version = 1\nid = \"INV-001\"\nrevision = 1\n\
        title = \"Demo requests are authorized\"\nstatus = \"active\"\n\
        authority = \"demo owners\"\nbeneficiaries = [\"demo users\"]\n\
        statement = \"Every demo request is authorized before it is served.\"\n\n\
        [surface_checks]\napi = [\"unit:demo::ok\"]\nworker = [\"unit:demo::deny\"]\n"
        .to_owned();
    // Git ignores `out/`, so its outputs stay on disk and out of every commit.
    let mut files = BTreeMap::from([
        (".gitignore", "out/\n".to_owned()),
        ("emit.py", emit(COPY)),
        ("out/fail.xml", junit("<failure/>")),
        ("out/pass.xml", junit("")),
        ("out/skip.xml", junit("<skipped/>")),
        ("src/a.rs", "pub fn a() -> u32 {\n    1\n}\n".to_owned()),
        (PROJECT, project),
    ]);
    if waived {
        invariant += &exception("EXC-001", "DEC-0001", "2027-01-02", "2027-01-31");
        files.insert(DEC, decision("DEC-0001", "2027-01-02", "2027-01-31"));
    }
    files.insert(INV, invariant);
    files
}

/// `emit.py`: it notes each run, with its arguments, in `out/runs`, which Git ignores, then runs
/// `body`.
pub(super) fn emit(body: &str) -> String {
    format!(
        "import shutil\nimport sys\n\nwith open(\"out/runs\", \"a\") as runs:\n    \
         runs.write(\" \".join(sys.argv) + \"\\n\")\n{body}"
    )
}

/// The body of the fixture's `emit.py`: it copies one output, `pass` unless its argument names
/// another, to `out/unit.xml`.
pub(super) const COPY: &str = "variant = sys.argv[1] if len(sys.argv) > 1 else \"pass\"\n\
    shutil.copy(f\"out/{variant}.xml\", \"out/unit.xml\")\n";

/// `go test -json -count=1` output of the package `ex/demo` passing `TestOk`.
pub(super) const GO_PASS: &str = r#"{"Action":"start","Package":"ex/demo"}
{"Action":"run","Package":"ex/demo","Test":"TestOk"}
{"Action":"output","Package":"ex/demo","Test":"TestOk","Output":"=== RUN   TestOk\n"}
{"Action":"output","Package":"ex/demo","Test":"TestOk","Output":"--- PASS: TestOk (0.00s)\n"}
{"Action":"pass","Package":"ex/demo","Test":"TestOk","Elapsed":0}
{"Action":"output","Package":"ex/demo","Output":"PASS\n"}
{"Action":"output","Package":"ex/demo","Output":"ok  \tex/demo\t0.002s\n"}
{"Action":"pass","Package":"ex/demo","Elapsed":0.002}
"#;

/// A cargo-nextest JUnit report of the cases `demo::ok`, holding `ok`, and `demo::deny`.
pub(super) fn junit(ok: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <testsuites name=\"nextest-run\" tests=\"2\">\n\
         <testsuite name=\"demo\" tests=\"2\">\n\
         <testcase name=\"ok\" classname=\"demo\">{ok}</testcase>\n\
         <testcase name=\"deny\" classname=\"demo\"/>\n\
         </testsuite>\n\
         </testsuites>\n"
    )
}

fn exception(id: &str, decision: &str, from: &str, to: &str) -> String {
    format!(
        "\n[[exceptions]]\nid = \"{id}\"\nscope = \"window\"\ndecision = \"{decision}\"\n\
         reason = \"Planned maintenance\"\nvalid_from = \"{from}\"\nexpires_on = \"{to}\"\n"
    )
}

pub(super) fn decision(id: &str, from: &str, to: &str) -> String {
    format!(
        "schema_version = 1\nid = \"{id}\"\naction = \"exception\"\ntarget = \"INV-001\"\n\
         target_revision = 1\ntarget_digest = \"{DEMO_BOUND}\"\nby = \"alice\"\n\
         reason = \"Planned maintenance\"\nscope = \"window\"\nvalid_from = \"{from}\"\n\
         expires_on = \"{to}\"\n"
    )
}

/// A scratch directory whose name holds a canary, with a canary home directory. Every command
/// runs with canary user and environment values and without global or system Git settings.
pub(super) struct Scratch(pub(super) PathBuf);

impl Scratch {
    pub(super) fn new(test: &str) -> Self {
        let dir = env::temp_dir().join(format!("{PATH_CANARY}-{}-{test}", process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("home")).expect("the temp directory is writable");
        Scratch(dir)
    }

    pub(super) fn command(&self, program: &str, dir: &Path) -> Command {
        let home = self.0.join("home");
        let mut command = Command::new(program);
        command.current_dir(dir).env_remove("KEELUME_DIR");
        for variable in ["HOME", "USERPROFILE", "XDG_CONFIG_HOME"] {
            command.env(variable, &home);
        }
        for variable in ["USER", "USERNAME", "LOGNAME"] {
            command.env(variable, USER_CANARY);
        }
        command.env("KEELUME_TEST_SECRET", SECRET_CANARY);
        command.env("GIT_CONFIG_NOSYSTEM", "1");
        // A test run from a Git hook or with Git settings in its environment must not reach
        // another repository, index or configuration.
        for variable in [
            "GIT_DIR",
            "GIT_WORK_TREE",
            "GIT_INDEX_FILE",
            "GIT_OBJECT_DIRECTORY",
            "GIT_CONFIG_GLOBAL",
            "GIT_CONFIG_PARAMETERS",
            "GIT_CONFIG_COUNT",
        ] {
            command.env_remove(variable);
        }
        command
    }

    pub(super) fn git(&self, dir: &Path, args: &[&str]) -> String {
        let output = self
            .command("git", dir)
            .args(args)
            .output()
            .expect("git starts");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "git {args:?}: {stderr}");
        String::from_utf8(output.stdout).expect("Git prints UTF-8")
    }

    /// A new Git repository with per-repository identity and line-ending settings.
    pub(super) fn repo(&self, name: &str) -> PathBuf {
        let dir = self.0.join(name);
        fs::create_dir_all(&dir).expect("the scratch directory is writable");
        self.git(&dir, &["init", "-q"]);
        let settings = [
            ("user.name", "Keelume Test"),
            ("user.email", "test@example.com"),
            ("commit.gpgsign", "false"),
            ("core.autocrlf", "false"),
            // A commit would start background maintenance, whose lock file races .git snapshots.
            ("maintenance.auto", "false"),
            ("gc.auto", "0"),
        ];
        for (key, value) in settings {
            self.git(&dir, &["config", key, value]);
        }
        dir
    }

    /// Writes files and commits them.
    pub(super) fn commit(&self, dir: &Path, files: &BTreeMap<&str, String>, message: &str) {
        for (path, text) in files {
            write(&dir.join(path), text);
        }
        self.git(dir, &["add", "--all"]);
        self.git(dir, &["commit", "-q", "--allow-empty", "-m", message]);
    }

    /// Runs the binary in `dir` with extra environment variables and checks that neither
    /// stream shows a canary or the scratch directory.
    pub(super) fn keelume(&self, dir: &Path, args: &[&str], environment: &[(&str, &Path)]) -> Run {
        let mut command = self.command(env!("CARGO_BIN_EXE_keelume"), dir);
        command.args(args);
        for (name, value) in environment {
            command.env(name, value);
        }
        let output = command.output().expect("the binary starts");
        let text = |bytes| String::from_utf8(bytes).expect("the output is UTF-8");
        let run = Run {
            code: output.status.code().expect("the binary exits by itself"),
            stdout: text(output.stdout),
            stderr: text(output.stderr),
        };
        let scratch = self.0.to_string_lossy().into_owned();
        for private in [PATH_CANARY, USER_CANARY, SECRET_CANARY, &scratch] {
            let shown = run.stdout.contains(private) || run.stderr.contains(private);
            assert!(!shown, "keelume {args:?} printed {private}: {run:?}");
        }
        run
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub(super) fn write(path: &Path, text: &str) {
    fs::create_dir_all(path.parent().expect("a file has a parent")).expect("writable");
    fs::write(path, text).expect("the file is writable");
}

#[derive(Debug)]
pub(super) struct Run {
    pub(super) code: i32,
    pub(super) stdout: String,
    pub(super) stderr: String,
}

impl Run {
    pub(super) fn report(&self, code: i32) -> Value {
        assert_eq!((self.code, self.stderr.as_str()), (code, ""), "{self:?}");
        serde_json::from_str(&self.stdout).expect("the report is JSON")
    }

    /// A configuration error: nothing on stdout and one `keelume: <reason>` line on stderr.
    pub(super) fn config_error(&self) -> String {
        assert_eq!((self.code, self.stdout.as_str()), (3, ""), "{self:?}");
        let reason = self
            .stderr
            .strip_prefix("keelume: ")
            .expect("the reason is prefixed");
        let reason = reason.strip_suffix('\n').expect("the reason ends its line");
        assert!(!reason.contains(char::is_control), "{self:?}");
        reason.to_owned()
    }
}

/// The `demo` fixture: `B` holds the files, possibly varied, and `H`, checked out, edits
/// `src/a.rs` on it.
pub(super) struct Demo {
    pub(super) scratch: Scratch,
    pub(super) dir: PathBuf,
}

impl Demo {
    pub(super) fn new(
        test: &str,
        waived: bool,
        vary: impl FnOnce(&mut BTreeMap<&str, String>),
    ) -> Self {
        let scratch = Scratch::new(test);
        let dir = scratch.repo("demo");
        let mut files = demo_files(waived);
        vary(&mut files);
        scratch.commit(&dir, &files, "B");
        scratch.git(&dir, &["tag", "B"]);
        let edit = ("src/a.rs", "pub fn a() -> u32 {\n    2\n}\n".to_owned());
        scratch.commit(&dir, &BTreeMap::from([edit]), "H");
        Demo { scratch, dir }
    }

    pub(super) fn keelume(&self, args: &[&str]) -> Run {
        self.scratch.keelume(&self.dir, args, &[])
    }

    /// `check --base B --format json` with more arguments.
    pub(super) fn check(&self, more: &[&str]) -> Run {
        self.keelume(&[&CHECK[..], more].concat())
    }
}

/// A change to the fixture's commit `B`.
pub(super) type Variant = fn(&mut BTreeMap<&str, String>);

/// Waived, but a `withdraw` decision `DEC-0002` targets `DEC-0001`.
pub(super) fn withdrawn(files: &mut BTreeMap<&str, String>) {
    let withdraw = decision("DEC-0002", "2027-01-02", "2027-01-31")
        .replace("\"exception\"", "\"withdraw\"")
        .replace("\"INV-001\"", "\"DEC-0001\"");
    files.insert(".keelume/decisions/DEC-0002.toml", withdraw);
}

/// Waived, with a second backed `window` exception of INV-001 active from 2027-01-10, and an
/// unwaived INV-002 beside it.
pub(super) fn overlapping(files: &mut BTreeMap<&str, String>) {
    let second = exception("EXC-002", "DEC-0002", "2027-01-10", "2027-02-10");
    files.get_mut(INV).unwrap().push_str(&second);
    let backing = decision("DEC-0002", "2027-01-10", "2027-02-10");
    files.insert(".keelume/decisions/DEC-0002.toml", backing);
    // An unwaived invariant beside the conflict: CONFLICT outranks INCOMPLETE.
    let unwaived = demo_files(false)[INV].replace("INV-001", "INV-002");
    files.insert(".keelume/invariants/INV-002.toml", unwaived);
}

/// A fixture variant that rewrites the first occurrence of `from` in one file.
pub(super) fn edit(path: &str, from: &str, to: &str) -> impl FnOnce(&mut BTreeMap<&str, String>) {
    let (path, from, to) = (path.to_owned(), from.to_owned(), to.to_owned());
    move |files| {
        let text = files
            .get_mut(path.as_str())
            .expect("the fixture has the file");
        assert!(text.contains(&from), "{path} holds {from}");
        *text = text.replacen(&from, &to, 1);
    }
}

/// Checks a variant of the fixture and returns the reason, which must name `file` first.
pub(super) fn fault(
    name: &str,
    vary: impl FnOnce(&mut BTreeMap<&str, String>),
    file: &str,
) -> String {
    let reason = Demo::new(name, true, vary).check(&AS_OF).config_error();
    assert!(reason.starts_with(&format!("{file}: ")), "{name}: {reason}");
    reason
}

pub(super) const LINK_FAULT: &str = "keelume.toml: an output path contains a symbolic link";

/// Makes a symbolic link to a directory at `at`. std hands Windows the target as it is given,
/// and a link's target there takes only the backslash as a separator.
pub(super) fn link(target: impl AsRef<Path>, at: &Path) {
    let target = target.as_ref();
    #[cfg(unix)]
    let made = std::os::unix::fs::symlink(target, at);
    #[cfg(windows)]
    let made = std::os::windows::fs::symlink_dir(target.to_str().unwrap().replace('/', "\\"), at);
    made.expect("a link can be made");
}

/// Removes a link that `link` made, which Windows removes as a directory.
pub(super) fn unlink(at: &Path) {
    #[cfg(unix)]
    let removed = fs::remove_file(at);
    #[cfg(windows)]
    let removed = fs::remove_dir(at);
    removed.expect("the link can be removed");
}

pub(super) const STATEMENT: &str =
    "statement = \"Every demo request is authorized before it is served.\"";
pub(super) const DEC2: &str = ".keelume/decisions/DEC-0002.toml";

/// The same record with a comment on every line, two keys swapped and CRLF line endings.
pub(super) fn rewrite(text: &str) -> String {
    let mut lines: Vec<String> = text.lines().map(|l| format!("{l}  # note")).collect();
    lines.swap(1, 2);
    lines.join("\r\n")
}

/// A decision `id` that takes `action` on `target`, binding `revision`, if any, and `digest`.
pub(super) fn ruling(
    id: &str,
    action: &str,
    target: &str,
    revision: Option<u32>,
    digest: &str,
) -> String {
    let revision = revision.map_or(String::new(), |r| format!("target_revision = {r}\n"));
    format!(
        "schema_version = 1\nid = \"{id}\"\naction = \"{action}\"\ntarget = \"{target}\"\n\
         {revision}target_digest = \"{digest}\"\nby = \"alice\"\nreason = \"Owner review\"\n"
    )
}

/// `DEC-0002`, an `amend` of INV-001 at `revision` binding `digest`.
pub(super) fn amend(revision: u32, digest: &str) -> String {
    ruling("DEC-0002", "amend", "INV-001", Some(revision), digest)
}

/// P06's `H`: INV-001 at `revision = 2` with a sharper statement.
pub(super) fn raised() -> String {
    demo_files(true)[INV]
        .replace("revision = 1", "revision = 2")
        .replace(STATEMENT, SHARPER)
}

pub(super) const SHARPER: &str = "statement = \"Every demo request is authorized and logged.\"";

/// `status` with more arguments, at the fixture's date.
pub(super) fn status(demo: &Demo, more: &[&str]) -> Run {
    demo.keelume(&[&["status"][..], &AS_OF, more].concat())
}

/// A CrateLens v2 report with its gating and verdict.
pub(super) fn lens(gating: bool, verdict: &str) -> String {
    let report = json!({"schema_version": 2, "gating": gating, "verdict": verdict, "findings": []});
    report.to_string()
}

pub(super) const INV2: &str = ".keelume/invariants/INV-002.toml";
pub(super) const DEC3: &str = ".keelume/decisions/DEC-0003.toml";
pub(super) const DEC4: &str = ".keelume/decisions/DEC-0004.toml";

/// INV-002 in `status` at `revision`, citing `unit:demo::ok`.
pub(super) fn second(status: &str, revision: u32) -> String {
    format!(
        "schema_version = 1\nid = \"INV-002\"\nrevision = {revision}\n\
         title = \"Demo requests are logged\"\nstatus = \"{status}\"\n\
         authority = \"demo owners\"\nbeneficiaries = [\"demo users\"]\n\
         statement = \"Every demo request is logged.\"\n\n\
         [surface_checks]\napi = [\"unit:demo::ok\"]\n"
    )
}

/// Writes `text` to the workspace-relative `path` in the fixture's work tree.
pub(super) fn put(demo: &Demo, path: &str, text: &str) {
    write(&demo.dir.join(path), text);
}
