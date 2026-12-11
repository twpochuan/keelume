//! Slice 1 pairs of `docs/CORPUS.md`, run against the compiled binary in fresh Git checkouts of
//! the `demo` fixture under the system temp directory.

use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    env, fs,
    path::{Path, PathBuf},
    process::{self, Command},
    time::SystemTime,
};

const VERSION: &str = env!("CARGO_PKG_VERSION");
const PATH_CANARY: &str = "keelume-path-canary";
const USER_CANARY: &str = "keelume-user-canary";
const SECRET_CANARY: &str = "keelume-secret-canary";
const CHECK: [&str; 5] = ["check", "--base", "B", "--format", "json"];
const AS_OF: [&str; 2] = ["--as-of", "2027-01-15"];

const PROJECT: &str = ".keelume/keelume.toml";
const INV: &str = ".keelume/invariants/INV-001.toml";
const DEC: &str = ".keelume/decisions/DEC-0001.toml";

/// What `init` writes.
fn init_text() -> String {
    format!(
        "schema_version = 1\nid = \"project\"\nmin_keelume_version = \"{VERSION}\"\n\n\
         [review_seats]\ndefault = [\"review\"]\n"
    )
}

/// The files of the fixture's commit `B`, by workspace-relative path.
fn demo_files(waived: bool) -> BTreeMap<&'static str, String> {
    let project = format!(
        "schema_version = 1\nid = \"demo\"\nmin_keelume_version = \"{VERSION}\"\n\n\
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
    let mut files = BTreeMap::from([
        (".gitignore", "out/\n".to_owned()),
        ("emit.py", EMIT.to_owned()),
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

const EMIT: &str = "import shutil\nimport sys\n\n\
    variant = sys.argv[1] if len(sys.argv) > 1 else \"pass\"\n\
    shutil.copy(f\"out/{variant}.xml\", \"out/unit.xml\")\n";

fn exception(id: &str, decision: &str, from: &str, to: &str) -> String {
    format!(
        "\n[[exceptions]]\nid = \"{id}\"\nscope = \"window\"\ndecision = \"{decision}\"\n\
         reason = \"Planned maintenance\"\nvalid_from = \"{from}\"\nexpires_on = \"{to}\"\n"
    )
}

fn decision(id: &str, from: &str, to: &str) -> String {
    format!(
        "schema_version = 1\nid = \"{id}\"\naction = \"exception\"\ntarget = \"INV-001\"\n\
         target_revision = 1\ntarget_digest = \"{}\"\nby = \"alice\"\n\
         reason = \"Planned maintenance\"\nscope = \"window\"\nvalid_from = \"{from}\"\n\
         expires_on = \"{to}\"\n",
        "0".repeat(64)
    )
}

/// A scratch directory whose name holds a canary, with a canary home directory. Every command
/// runs with canary user and environment values and without global or system Git settings.
struct Scratch(PathBuf);

impl Scratch {
    fn new(test: &str) -> Self {
        let dir = env::temp_dir().join(format!("{PATH_CANARY}-{}-{test}", process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("home")).expect("the temp directory is writable");
        Scratch(dir)
    }

    fn command(&self, program: &str, dir: &Path) -> Command {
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

    fn git(&self, dir: &Path, args: &[&str]) -> String {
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
    fn repo(&self, name: &str) -> PathBuf {
        let dir = self.0.join(name);
        fs::create_dir_all(&dir).expect("the scratch directory is writable");
        self.git(&dir, &["init", "-q"]);
        let settings = [
            ("user.name", "Keelume Test"),
            ("user.email", "test@example.com"),
            ("commit.gpgsign", "false"),
            ("core.autocrlf", "false"),
        ];
        for (key, value) in settings {
            self.git(&dir, &["config", key, value]);
        }
        dir
    }

    /// Writes files and commits them.
    fn commit(&self, dir: &Path, files: &BTreeMap<&str, String>, message: &str) {
        for (path, text) in files {
            write(&dir.join(path), text);
        }
        self.git(dir, &["add", "--all"]);
        self.git(dir, &["commit", "-q", "--allow-empty", "-m", message]);
    }

    /// Runs the binary in `dir` with extra environment variables and checks that neither
    /// stream shows a canary or the scratch directory.
    fn keelume(&self, dir: &Path, args: &[&str], environment: &[(&str, &Path)]) -> Run {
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

fn write(path: &Path, text: &str) {
    fs::create_dir_all(path.parent().expect("a file has a parent")).expect("writable");
    fs::write(path, text).expect("the file is writable");
}

#[derive(Debug)]
struct Run {
    code: i32,
    stdout: String,
    stderr: String,
}

impl Run {
    fn report(&self, code: i32) -> Value {
        assert_eq!((self.code, self.stderr.as_str()), (code, ""), "{self:?}");
        serde_json::from_str(&self.stdout).expect("the report is JSON")
    }

    /// A configuration error: nothing on stdout and one `keelume: <reason>` line on stderr.
    fn config_error(&self) -> String {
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
struct Demo {
    scratch: Scratch,
    dir: PathBuf,
}

impl Demo {
    fn new(test: &str, waived: bool, vary: impl FnOnce(&mut BTreeMap<&str, String>)) -> Self {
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

    fn keelume(&self, args: &[&str]) -> Run {
        self.scratch.keelume(&self.dir, args, &[])
    }

    /// `check --base B --format json` with more arguments.
    fn check(&self, more: &[&str]) -> Run {
        self.keelume(&[&CHECK[..], more].concat())
    }
}

/// Each `code subject` of a report's findings or notices.
fn codes(report: &Value, list: &str) -> Vec<String> {
    let items = report[list].as_array().expect("a list");
    let text = |item: &Value| format!("{} {}", item["code"], item["subject"]).replace('"', "");
    items.iter().map(text).collect()
}

/// Today in UTC, by the civil-from-days algorithm.
fn today() -> String {
    let seconds = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .expect("after 1970");
    let shifted = seconds.as_secs() / 86_400 + 719_468;
    let (era, day_of_era) = (shifted / 146_097, shifted % 146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month + 2) / 5 + 1;
    let month = (month + 2) % 12 + 1;
    let year = era * 400 + year_of_era + u64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}")
}

#[test]
fn p03_init_writes_only_keelume_toml_and_an_unconfigured_check_needs_a_flag() {
    let demo = Demo::new("p03", false, |files| {
        files.retain(|path, _| !path.starts_with(".keelume/"));
    });
    assert!(!demo.check(&[]).config_error().is_empty());
    let observed = demo.check(&["--allow-unconfigured"]).report(0);
    assert_eq!(observed["verdict"], "OBSERVED");
    assert_eq!(observed["policy_digest"], Value::Null);
    assert_eq!(observed["trust_tier"], "advisory-in-repo");
    for list in ["governance_changes", "obligations", "findings", "notices"] {
        assert_eq!(observed[list], json!([]), "{list}");
    }

    let init = demo.keelume(&["init", "--in-repo"]);
    assert_eq!((init.code, init.stderr.as_str()), (0, ""));
    let root = demo.dir.join(".keelume");
    let entries: Vec<_> = fs::read_dir(&root)
        .expect("init created the root")
        .collect();
    assert_eq!(entries.len(), 1);
    let written = fs::read_to_string(root.join("keelume.toml")).expect("init wrote the file");
    assert_eq!(written, init_text());
    let status = demo.scratch.git(&demo.dir, &["status", "--porcelain"]);
    assert_eq!(status, "?? .keelume/\n");
    // A head commit without the root is unconfigured, whatever the disk holds.
    let at_head = [&CHECK[..], &["--head", "HEAD"]].concat();
    demo.keelume(&at_head).config_error();
    let unconfigured = [&at_head[..], &["--allow-unconfigured"]].concat();
    assert_eq!(demo.keelume(&unconfigured).report(0)["verdict"], "OBSERVED");
    assert_eq!(demo.keelume(&["init", "--in-repo"]).code, 0);
    assert_eq!(
        fs::read_to_string(root.join("keelume.toml")).unwrap(),
        init_text()
    );
    write(
        &root.join("keelume.toml"),
        &init_text().replace("project", "demo"),
    );
    assert_eq!(demo.keelume(&["init"]).code, 0);
    let kept = fs::read_to_string(root.join("keelume.toml")).unwrap();
    assert_eq!(kept, init_text().replace("project", "demo"));

    for flags in [vec![], vec!["--allow-unconfigured"]] {
        let report = demo.check(&flags).report(2);
        assert_eq!(codes(&report, "findings"), ["no_active_commitments demo"]);
        let change = json!([{"id": "demo", "change": "added"}]);
        assert_eq!(report["governance_changes"], change);
    }

    // N: outside Git, a named root inside the product work tree, a missing `KEELUME_DIR`.
    let outside = demo.scratch.0.join("outside");
    fs::create_dir_all(&outside).unwrap();
    for args in [&["check"][..], &["init", "--in-repo"]] {
        demo.scratch.keelume(&outside, args, &[]).config_error();
    }
    for (command, root) in [("check", "src"), ("init", "src/gov")] {
        let reason = demo
            .keelume(&[command, "--governance-dir", root])
            .config_error();
        assert!(reason.contains("inside the product work tree"), "{reason}");
    }
    let src: Vec<_> = fs::read_dir(demo.dir.join("src"))
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(
        src,
        ["a.rs"],
        "init created nothing inside the product work tree"
    );
    let missing = demo.scratch.0.join("missing");
    let environment = [("KEELUME_DIR", missing.as_path())];
    demo.scratch
        .keelume(&demo.dir, &CHECK, &environment)
        .config_error();

    // A root in a Git repository nested in the product work tree is inside it too.
    let nested = demo.scratch.repo("demo/gov");
    for command in ["init", "check"] {
        let run = demo.keelume(&[command, "--governance-dir", "gov"]);
        let reason = run.config_error();
        assert!(reason.contains("inside the product work tree"), "{reason}");
    }
    let names: Vec<_> = fs::read_dir(&nested)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(names, [".git"], "init wrote nothing there");
}

#[test]
fn p04_a_waived_invariant_passes_alike_in_every_format() {
    let demo = Demo::new("p04", true, |_| {});
    let run = demo.check(&AS_OF);
    assert_eq!((run.code, run.stderr.as_str()), (0, ""));
    assert_eq!(run.stdout, P04_REPORT);
    for format in ["text", "markdown"] {
        let run = demo.keelume(&[
            "check",
            "--base",
            "B",
            "--as-of",
            "2027-01-15",
            "--format",
            format,
        ]);
        assert_eq!((run.code, run.stderr.as_str()), (0, ""));
        assert!(
            run.stdout
                .starts_with("schema_version: 1\ntrust_tier: advisory-in-repo\n")
        );
        assert!(run.stdout.contains("\ncounts: null\n"));
        assert!(run.stdout.contains("\nverdict: PASS\n"));
    }

    // N: without the exception each check-list entry lacks evidence, on any date. The default
    // date is today in UTC.
    let demo = Demo::new("p04-n", false, |_| {});
    let before = today();
    let report = demo.check(&[]).report(2);
    assert!([before, today()].contains(&report["as_of"].as_str().unwrap().to_owned()));
    let gaps: Vec<&Value> = report["obligations"].as_array().unwrap().iter().collect();
    assert_eq!(gaps.len(), 2);
    for (obligation, (id, entry)) in gaps.iter().zip([("api", "ok"), ("worker", "deny")]) {
        assert_eq!(obligation["id"], format!("INV-001/{id}"));
        assert_eq!(obligation["verdict"], "INCOMPLETE");
        let missing = json!([{"code": "no_evidence", "id": format!("unit:demo::{entry}")}]);
        assert_eq!(obligation["missing"], missing);
    }
}

/// The whole report, so that a green run on every CI host shows it is alike on all targets.
const P04_REPORT: &str = r#"{
  "schema_version": 1,
  "trust_tier": "advisory-in-repo",
  "governance_changes": [],
  "policy_digest": "d6a1cebf46005cd6d27ff46f162e88bed72c07eb3596b01ccee2643bfb3fd418",
  "counts": null,
  "tree_sha": "1cafbde49b934196a347108fc09d6fe855c7ec0c",
  "as_of": "2027-01-15",
  "verdict": "PASS",
  "obligations": [
    {
      "id": "INV-001/api",
      "verdict": "PASS",
      "evidence_method": "none",
      "evidence": [],
      "missing": [],
      "witnesses": [],
      "overlap": []
    },
    {
      "id": "INV-001/worker",
      "verdict": "PASS",
      "evidence_method": "none",
      "evidence": [],
      "missing": [],
      "witnesses": [],
      "overlap": []
    }
  ],
  "findings": [],
  "notices": []
}
"#;

#[test]
fn p05_an_exception_waives_only_while_active_and_authorized() {
    let demo = Demo::new("p05", true, |_| {});
    for day in ["2027-01-02", "2027-01-31"] {
        assert_eq!(demo.check(&["--as-of", day]).report(0)["verdict"], "PASS");
    }
    for (day, code) in [("2027-01-01", "upcoming"), ("2027-02-01", "expired")] {
        let report = demo.check(&["--as-of", day]).report(2);
        assert_eq!(codes(&report, "notices"), [format!("{code} EXC-001")]);
        assert!(codes(&report, "findings").is_empty());
    }

    let other_dates: Variant = |files| {
        files.insert(DEC, decision("DEC-0001", "2027-01-02", "2027-02-28"));
    };
    let withdrawn: Variant = |files| {
        let withdraw = decision("DEC-0002", "2027-01-02", "2027-01-31")
            .replace("\"exception\"", "\"withdraw\"")
            .replace("\"INV-001\"", "\"DEC-0001\"");
        files.insert(".keelume/decisions/DEC-0002.toml", withdraw);
    };
    for (name, vary) in [("p05-dates", other_dates), ("p05-withdrawn", withdrawn)] {
        let report = Demo::new(name, true, vary).check(&AS_OF).report(2);
        let found = ["unauthorized_exception EXC-001"];
        assert_eq!(codes(&report, "findings"), found, "{name}");
        assert_eq!(report["obligations"][0]["verdict"], "INCOMPLETE");
    }
    for (name, from, to) in [
        ("p05-target", "target = \"INV-001\"", "target = \"INV-002\""),
        ("p05-action", "\"exception\"", "\"approve\""),
    ] {
        let report = Demo::new(name, true, edit(DEC, from, to))
            .check(&AS_OF)
            .report(2);
        let found = ["unauthorized_exception EXC-001"];
        assert_eq!(codes(&report, "findings"), found, "{name}");
    }

    let missing = |files: &mut BTreeMap<&str, String>| {
        files.remove(DEC);
    };
    fault("p05-missing", missing, "invariants/INV-001.toml");

    let demo = Demo::new("p05-overlap", true, |files| {
        let second = exception("EXC-002", "DEC-0002", "2027-01-10", "2027-02-10");
        files.get_mut(INV).unwrap().push_str(&second);
        let backing = decision("DEC-0002", "2027-01-10", "2027-02-10");
        files.insert(".keelume/decisions/DEC-0002.toml", backing);
        // An unwaived invariant beside the conflict: CONFLICT outranks INCOMPLETE.
        let unwaived = demo_files(false)[INV].replace("INV-001", "INV-002");
        files.insert(".keelume/invariants/INV-002.toml", unwaived);
    });
    let report = demo.check(&AS_OF).report(2);
    assert_eq!(report["verdict"], "CONFLICT");
    assert_eq!(
        codes(&report, "findings"),
        ["overlapping_exceptions INV-001"]
    );
    let obligations = report["obligations"].as_array().unwrap();
    assert_eq!(obligations.len(), 4);
    for obligation in &obligations[..2] {
        assert_eq!(obligation["verdict"], "CONFLICT");
        assert_eq!(
            obligation["witnesses"],
            json!(["EXC-001/DEC-0001", "EXC-002/DEC-0002"])
        );
        assert_eq!(obligation["overlap"], json!(["2027-01-10", "2027-01-31"]));
    }
    for obligation in &obligations[2..] {
        assert_eq!(obligation["verdict"], "INCOMPLETE");
        assert_eq!(obligation["witnesses"], json!([]));
    }
}

#[test]
fn p07_an_external_root_in_another_work_tree_is_trusted() {
    let demo = Demo::new("p07", false, |files| {
        files.retain(|path, _| !path.starts_with(".keelume/"));
    });
    let scratch = &demo.scratch;
    let governance = scratch.repo("governance");
    let mut root_files = BTreeMap::new();
    for (path, text) in demo_files(true) {
        if let Some(path) = path.strip_prefix(".keelume/") {
            root_files.insert(path, text);
        }
    }
    scratch.commit(&governance.join("root"), &root_files, "root");
    let root = governance.join("root");
    let by_flag = [
        &CHECK[..],
        &AS_OF,
        &["--governance-dir", root.to_str().unwrap()],
    ]
    .concat();
    let report = scratch.keelume(&demo.dir, &by_flag, &[]).report(0);
    assert_eq!(report["trust_tier"], "external-governance-dir");
    assert_eq!(report["governance_changes"], json!([]));
    assert_eq!(report["verdict"], "PASS");
    let by_variable = [&CHECK[..], &AS_OF].concat();
    let environment = [("KEELUME_DIR", root.as_path())];
    let same = scratch
        .keelume(&demo.dir, &by_variable, &environment)
        .report(0);
    assert_eq!(same, report);

    // The base side is the root repository's own `HEAD`, so an uncommitted edit is a change.
    let inv = root.join("invariants/INV-001.toml");
    let text = fs::read_to_string(&inv).expect("the root holds INV-001");
    write(
        &inv,
        &text.replace("Planned maintenance", "Planned upgrade"),
    );
    let edited = scratch.keelume(&demo.dir, &by_flag, &[]).report(0);
    let modified = json!([{"id": "INV-001", "change": "modified"}]);
    assert_eq!(edited["governance_changes"], modified);

    // `init` creates a named root in another work tree.
    let created = governance.join("new/root");
    let args = ["init", "--governance-dir", created.to_str().unwrap()];
    assert_eq!(scratch.keelume(&demo.dir, &args, &[]).code, 0);
    let text = fs::read_to_string(created.join("keelume.toml")).expect("init wrote it");
    assert_eq!(text, init_text());

    // N: an invalid INV-001 there, or the root outside Git.
    write(
        &root.join("invariants/INV-001.toml"),
        "schema_version = 1\nid = \"INV-001\"\n",
    );
    let reason = scratch
        .keelume(&demo.dir, &by_variable, &environment)
        .config_error();
    assert!(reason.starts_with("invariants/INV-001.toml: "), "{reason}");
    let loose = scratch.0.join("loose");
    for (path, text) in &root_files {
        write(&loose.join(path), text);
    }
    let environment = [("KEELUME_DIR", loose.as_path())];
    scratch
        .keelume(&demo.dir, &by_variable, &environment)
        .config_error();
}

/// A change to the fixture's commit `B`.
type Variant = fn(&mut BTreeMap<&str, String>);

/// A fixture variant that rewrites the first occurrence of `from` in one file.
fn edit(path: &str, from: &str, to: &str) -> impl FnOnce(&mut BTreeMap<&str, String>) {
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
fn fault(name: &str, vary: impl FnOnce(&mut BTreeMap<&str, String>), file: &str) -> String {
    let reason = Demo::new(name, true, vary).check(&AS_OF).config_error();
    assert!(reason.starts_with(&format!("{file}: ")), "{name}: {reason}");
    reason
}

#[test]
fn p08_faulty_records_are_configuration_errors_naming_the_file() {
    let control = Demo::new("p08", true, |_| {});
    let local = control.dir.join(".keelume-local.toml");
    write(&local, "ignore = [\"tmp\"]\n");
    assert_eq!(control.check(&AS_OF).report(0)["verdict"], "PASS");
    // The local file holds only `ignore`, whose paths obey STORE-02. A head commit ignores it.
    for text in [
        "ignore = [\"../tmp\"]\n",
        "ignore = [\"tmp\\\\x\"]\n",
        "ignore = [\"c:tmp\"]\n",
        "ignore = \"tmp\"\n",
        "schema_version = 1\nignore = []\n",
    ] {
        write(&local, text);
        let reason = control.check(&AS_OF).config_error();
        assert!(
            reason.starts_with(".keelume-local.toml: "),
            "{text}: {reason}"
        );
        let at_head = [&AS_OF[..], &["--head", "HEAD"]].concat();
        assert_eq!(control.check(&at_head).report(0)["verdict"], "PASS");
    }

    let surfaces = "api = [\"unit:demo::ok\"]\nworker = [\"unit:demo::deny\"]\n";
    let cases = [
        (
            "schema",
            INV,
            "schema_version = 1\n",
            "schema_version = 2\nextra = 1\n",
        ),
        (
            "unknown",
            INV,
            "revision = 1\n",
            "revision = 1\nowner = \"x\"\n",
        ),
        ("id", INV, "id = \"INV-001\"", "id = \"INV-002\""),
        ("surface", INV, "api = ", "\"a.b\" = "),
        ("empty-list", INV, "[\"unit:demo::deny\"]", "[]"),
        ("no-surface", INV, surfaces, ""),
        ("too-new", PROJECT, VERSION, "99.0.0"),
        (
            "malformed",
            INV,
            "revision = 1\n",
            "revision = 1\nrevision = 2\n",
        ),
        ("missing", INV, "revision = 1\n", ""),
        ("undeclared", INV, "unit:demo::ok", "lint:demo::ok"),
        (
            "timeout",
            PROJECT,
            "junit\"\n",
            "junit\"\ntimeout_seconds = 3601\n",
        ),
        ("date", INV, "2027-01-31", "2027-02-30"),
        ("duplicate", INV, "id = \"EXC-001\"", "id = \"INV-001\""),
        // The decoder names the unknown key, which holds a line break and an escape.
        (
            "line-break",
            INV,
            "revision = 1\n",
            "revision = 1\n\"a\\nb\\u001b\" = 1\n",
        ),
        ("parent", PROJECT, "out/unit.xml", "../o.xml"),
        ("dot-git", PROJECT, "out/unit.xml", "out/.GIT/o.xml"),
        ("backslash", PROJECT, "out/unit.xml", "out\\\\unit.xml"),
        ("absolute", PROJECT, "\"out/unit.xml\"", "\"/o.xml\""),
        ("drive", PROJECT, "out/unit.xml", "C:/o.xml"),
    ];
    for (name, path, from, to) in cases {
        let file = path.strip_prefix(".keelume/").expect("a record");
        let reason = fault(&format!("p08-{name}"), edit(path, from, to), file);
        if name == "schema" {
            assert_eq!(reason, format!("{file}: unsupported_schema_version"));
        }
    }

    // A decision file not named `DEC-NNNN` and a file over 4 MiB.
    let renamed = |files: &mut BTreeMap<&str, String>| {
        let text = files.remove(DEC).unwrap().replace("DEC-0001", "DEC-1");
        files.insert(".keelume/decisions/DEC-1.toml", text);
        let inv = files.get_mut(INV).unwrap();
        *inv = inv.replace("DEC-0001", "DEC-1");
    };
    fault("p08-renamed", renamed, "decisions/DEC-1.toml");
    let large = |files: &mut BTreeMap<&str, String>| {
        let padding = format!("# {}\n", "x".repeat(4 * 1024 * 1024));
        files.get_mut(DEC).unwrap().push_str(&padding);
    };
    fault("p08-large", large, "decisions/DEC-0001.toml");

    // Both sides are validated: a fault committed in `B` counts though the work tree fixes it.
    let faulty = edit(INV, "revision = 1\n", "revision = 1\nowner = \"x\"\n");
    let demo = Demo::new("p08-base", true, faulty);
    write(&demo.dir.join(INV), &demo_files(true)[INV]);
    demo.check(&AS_OF).config_error();

    // `H` adding a product path with a protected component, in any case or after NFC.
    for (name, path) in [
        ("p08-case", "src/.Keelume/x"),
        ("p08-kelvin", "src/.\u{212A}eelume/x"),
    ] {
        let demo = Demo::new(name, true, |_| {});
        let added = BTreeMap::from([(path, "x\n".to_owned())]);
        demo.scratch
            .commit(&demo.dir, &added, "H adds a protected path");
        let report = demo.check(&AS_OF).report(1);
        assert_eq!(
            codes(&report, "findings"),
            [format!("protected_path {path}")]
        );
    }
}

#[cfg(unix)]
#[test]
fn p08_a_governance_path_may_not_leave_the_work_tree_through_a_link() {
    use std::os::unix::fs::symlink;
    let demo = Demo::new("p08-link", true, |_| {});
    let outside = demo.scratch.0.join("outside");
    fs::create_dir_all(&outside).expect("the scratch directory is writable");
    // A link to a directory out of the work tree, then one whose target does not exist yet.
    for target in [outside.clone(), outside.join("missing")] {
        symlink(&target, demo.dir.join("out")).expect("a link can be made");
        let reason = demo.check(&AS_OF).config_error();
        assert!(reason.starts_with("keelume.toml: "), "{target:?}: {reason}");
        fs::remove_file(demo.dir.join("out")).expect("the link can be removed");
        symlink(&target, demo.dir.join("tmp")).expect("a link can be made");
        write(
            &demo.dir.join(".keelume-local.toml"),
            "ignore = [\"tmp\"]\n",
        );
        let reason = demo.check(&AS_OF).config_error();
        let named = reason.starts_with(".keelume-local.toml: ");
        assert!(named, "{target:?}: {reason}");
        fs::remove_file(demo.dir.join("tmp")).expect("the link can be removed");
    }
}

const STATEMENT: &str = "statement = \"Every demo request is authorized before it is served.\"";
const DEC2: &str = ".keelume/decisions/DEC-0002.toml";

/// The same record with a comment on every line, two keys swapped and CRLF line endings.
fn rewrite(text: &str) -> String {
    let mut lines: Vec<String> = text.lines().map(|l| format!("{l}  # note")).collect();
    lines.swap(1, 2);
    lines.join("\r\n")
}

/// `DEC-0002`, a live `amend` of INV-001 at `revision`. Nothing reads its `target_digest`
/// before GUARD-01 (Slice 2).
fn amend(revision: u32) -> String {
    format!(
        "schema_version = 1\nid = \"DEC-0002\"\naction = \"amend\"\ntarget = \"INV-001\"\n\
         target_revision = {revision}\ntarget_digest = \"{}\"\nby = \"alice\"\n\
         reason = \"A sharper statement\"\n",
        "0".repeat(64)
    )
}

#[test]
fn p06_a_revision_rises_with_any_change_but_to_check_lists_and_exceptions() {
    let sharper = "statement = \"Every demo request is authorized and logged.\"";
    let demo = Demo::new("p06", true, |_| {});
    let raised = demo_files(true)[INV]
        .replace("revision = 1", "revision = 2")
        .replace(STATEMENT, sharper);
    let head = BTreeMap::from([(INV, raised), (DEC2, amend(2))]);
    demo.scratch.commit(&demo.dir, &head, "H raises INV-001");
    let report = demo.check(&AS_OF).report(0);
    assert_eq!(report["verdict"], "PASS");
    let changes = json!([
        {"id": "DEC-0002", "change": "added"},
        {"id": "INV-001", "change": "modified"},
    ]);
    assert_eq!(report["governance_changes"], changes);
    // CRLF, comments and key order change no digest.
    for (path, text) in &head {
        write(&demo.dir.join(path), &rewrite(text));
    }
    assert_eq!(demo.check(&AS_OF).report(0), report);

    // N: the same change with the revision kept, though a matching amend backs it.
    let demo = Demo::new("p06-n", true, |_| {});
    let kept = demo_files(true)[INV].replace(STATEMENT, sharper);
    let head = BTreeMap::from([(INV, kept), (DEC2, amend(1))]);
    demo.scratch
        .commit(&demo.dir, &head, "H keeps the revision");
    let report = demo.check(&AS_OF).report(1);
    assert_eq!(codes(&report, "findings"), ["revision_not_raised INV-001"]);
}

#[test]
fn record_digests_ignore_comments_key_order_layout_and_line_endings() {
    let demo = Demo::new("digests", true, |_| {});
    let before = demo.check(&AS_OF).report(0);
    write(&demo.dir.join(INV), &rewrite(&demo_files(true)[INV]));
    let after = demo.check(&AS_OF).report(0);
    assert_eq!(after["governance_changes"], json!([]));
    assert_eq!(after["policy_digest"], before["policy_digest"]);

    // A multi-line string keeps its line breaks, but not their CRLF form.
    let multi_line = demo_files(true)[INV]
        .replace("revision = 1", "revision = 2")
        .replace(
            STATEMENT,
            "statement = \"\"\"\nEvery demo request is authorized\nbefore it is served.\"\"\"",
        );
    write(&demo.dir.join(INV), &multi_line);
    let lf = demo.check(&AS_OF).report(0);
    write(&demo.dir.join(INV), &multi_line.replace('\n', "\r\n"));
    let crlf = demo.check(&AS_OF).report(0);
    assert_eq!(crlf["policy_digest"], lf["policy_digest"]);

    fs::remove_file(demo.dir.join(INV)).expect("INV-001 is on disk");
    let report = demo.check(&AS_OF).report(2);
    let deleted = json!([{"id": "INV-001", "change": "deleted"}]);
    assert_eq!(report["governance_changes"], deleted);
    assert_eq!(codes(&report, "findings"), ["no_active_commitments demo"]);
}

#[test]
fn a_head_ref_reads_the_root_and_tree_at_that_commit() {
    let demo = Demo::new("head-ref", true, |_| {});
    let worktree = demo.check(&AS_OF).report(0);
    let at_head = demo
        .check(&[&AS_OF[..], &["--head", "HEAD"]].concat())
        .report(0);
    assert_eq!(at_head, worktree);
    write(
        &demo.dir.join("src/a.rs"),
        "pub fn a() -> u32 {\n    3\n}\n",
    );
    write(&demo.dir.join("src/new.rs"), "pub fn b() {}\n");
    let git_dir = demo.dir.join(".git");
    let index = fs::read(git_dir.join("index")).expect("the checkout has an index");
    let edited = demo.check(&AS_OF).report(0);
    assert_ne!(edited["tree_sha"], worktree["tree_sha"]);
    assert_eq!(
        fs::read(git_dir.join("index")).unwrap(),
        index,
        "the index is untouched"
    );
    let names = fs::read_dir(&git_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name());
    let left: Vec<_> = names
        .filter(|n| n.to_string_lossy().contains("keelume"))
        .collect();
    assert!(left.is_empty(), "the temporary index is removed: {left:?}");
    let at_b = demo
        .check(&[&AS_OF[..], &["--head", "B"]].concat())
        .report(0);
    assert_ne!(at_b["tree_sha"], worktree["tree_sha"]);
    let b_tree = demo.scratch.git(&demo.dir, &["rev-parse", "B^{tree}"]);
    assert_ne!(
        at_b["tree_sha"].as_str().unwrap(),
        b_tree.trim(),
        "the root is left out"
    );
    demo.check(&["--head", "nosuch"]).config_error();
    demo.check(&["--base", "nosuch"]).config_error();

    // A head commit's root is read from that commit, though it is gone from the disk.
    let moved = demo.scratch.0.join("moved");
    fs::rename(demo.dir.join(".keelume"), moved).expect("the root can move");
    let without_root = demo
        .check(&[&AS_OF[..], &["--head", "HEAD"]].concat())
        .report(0);
    assert_eq!(without_root, at_head);

    // A head side that lost the base side's root is no unconfigured checkout (CHECK-02).
    let deleted = demo.check(&["--allow-unconfigured"]).config_error();
    assert_eq!(deleted, "the head side has no governance root");
    demo.scratch
        .git(&demo.dir, &["commit", "-q", "-am", "H deletes the root"]);
    for head in ["WORKTREE", "HEAD"] {
        for flags in [&[][..], &["--allow-unconfigured"]] {
            let args = [&["--head", head][..], flags].concat();
            let reason = demo.check(&args).config_error();
            assert_eq!(reason, "the head side has no governance root", "{args:?}");
        }
    }
}

#[test]
fn p10_a_work_tree_head_holds_the_index_edits_and_unignored_files() {
    let demo = Demo::new("p10", true, |_| {});
    let git = |args: &[&str]| demo.scratch.git(&demo.dir, args);
    let at_h = demo
        .check(&[&AS_OF[..], &["--head", "HEAD"]].concat())
        .report(0);
    let index_path = demo.dir.join(".git/index");
    let index = fs::read(&index_path).expect("the checkout has an index");
    let local = demo.dir.join(".keelume-local.toml");
    write(&local, "ignore = [\"tmp\"]\n");
    write(
        &demo.dir.join("src/a.rs"),
        "pub fn a() -> u32 {\n    3\n}\n",
    );
    let edited = demo.check(&AS_OF).report(0);
    assert_ne!(edited["tree_sha"], at_h["tree_sha"]);
    write(&demo.dir.join("tmp/x"), "scratch\n");
    assert_eq!(demo.check(&AS_OF).report(0), edited);
    assert_eq!(fs::read(&index_path).unwrap(), index, "the index is kept");
    fs::remove_file(&local).expect("the local file is on disk");
    let unignored = demo.check(&AS_OF).report(0);
    assert_ne!(unignored["tree_sha"], edited["tree_sha"]);
    write(&local, "ignore = [\"tmp\"]\n");

    // N: `ignore` never hides a staged file, nor its unstaged edits.
    git(&["add", "tmp/x"]);
    let staged = demo.check(&AS_OF).report(0);
    assert_eq!(staged["tree_sha"], unignored["tree_sha"]);
    write(&demo.dir.join("tmp/x"), "edited\n");
    let unstaged = demo.check(&AS_OF).report(0);
    assert_ne!(unstaged["tree_sha"], staged["tree_sha"]);
    git(&["rm", "-q", "-f", "--cached", "tmp/x"]);

    // N: assume-unchanged, skip-worktree and unmerged entries hide the work tree, governance
    // files included, which still stay out of the tree.
    for path in ["src/a.rs", ".keelume/keelume.toml"] {
        for flag in ["assume-unchanged", "skip-worktree"] {
            git(&["update-index", &format!("--{flag}"), path]);
            let report = demo.check(&AS_OF).report(2);
            let found = [format!("hidden_index_entry {path}")];
            assert_eq!(codes(&report, "findings"), found, "{flag}");
            if path.starts_with(".keelume/") {
                assert_eq!(report["tree_sha"], edited["tree_sha"], "{flag}");
            }
            git(&["update-index", &format!("--no-{flag}"), path]);
        }
    }
    git(&["checkout", "-q", "--", "src/a.rs"]);
    git(&["checkout", "-q", "-b", "side"]);
    let waived = &demo_files(true)[INV];
    write(&demo.dir.join("src/a.rs"), "pub fn a() {}\n");
    write(&demo.dir.join(INV), &waived.replace("Planned", "Side"));
    git(&["commit", "-q", "-am", "side"]);
    git(&["checkout", "-q", "-"]);
    write(&demo.dir.join("src/a.rs"), "pub fn b() {}\n");
    write(&demo.dir.join(INV), &waived.replace("Planned", "Main"));
    git(&["commit", "-q", "-am", "main"]);
    let mut merge = demo.scratch.command("git", &demo.dir);
    let merged = merge
        .args(["merge", "-q", "side"])
        .output()
        .expect("git starts");
    assert!(!merged.status.success(), "the merge conflicts");
    // The record is resolved on disk, but the index still holds its unmerged entries.
    write(&demo.dir.join(INV), waived);
    let index = fs::read(&index_path).expect("the checkout has an index");
    let report = demo.check(&AS_OF).report(2);
    let found = [
        "hidden_index_entry .keelume/invariants/INV-001.toml",
        "hidden_index_entry src/a.rs",
    ];
    assert_eq!(codes(&report, "findings"), found);
    assert_eq!(fs::read(&index_path).unwrap(), index, "the index is kept");

    demo.check(&["--base", "nosuch"]).config_error();
}
