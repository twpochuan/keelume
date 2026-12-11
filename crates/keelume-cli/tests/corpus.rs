//! Slice 1 pairs of `docs/CORPUS.md`, run against the compiled binary in fresh Git checkouts of
//! the `demo` fixture under the system temp directory.

use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    env, fs,
    path::{Path, PathBuf},
    process::{self, Command},
    time::{Duration, SystemTime},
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

    // N: `.keelume/` only in `B` is no unconfigured checkout, whether the head lost it on disk
    // or in a commit, flag or not (CHECK-02).
    let demo = Demo::new("p03-base", false, |_| {});
    fs::remove_dir_all(demo.dir.join(".keelume")).expect("the root is on disk");
    for flags in [&[][..], &["--allow-unconfigured"]] {
        let reason = demo.check(flags).config_error();
        assert_eq!(reason, "the head side has no governance root", "{flags:?}");
    }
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

    let report = Demo::new("p05-overlap", true, overlapping)
        .check(&AS_OF)
        .report(2);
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
    let status = [
        &["status", "--format", "json"][..],
        &AS_OF,
        &["--governance-dir", root.to_str().unwrap()],
    ]
    .concat();
    let view = scratch.keelume(&demo.dir, &status, &[]).report(0);
    assert_eq!(view["policy_digest"], report["policy_digest"]);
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

/// Waived, but a `withdraw` decision `DEC-0002` targets `DEC-0001`.
fn withdrawn(files: &mut BTreeMap<&str, String>) {
    let withdraw = decision("DEC-0002", "2027-01-02", "2027-01-31")
        .replace("\"exception\"", "\"withdraw\"")
        .replace("\"INV-001\"", "\"DEC-0001\"");
    files.insert(".keelume/decisions/DEC-0002.toml", withdraw);
}

/// Waived, with a second backed `window` exception of INV-001 active from 2027-01-10, and an
/// unwaived INV-002 beside it.
fn overlapping(files: &mut BTreeMap<&str, String>) {
    let second = exception("EXC-002", "DEC-0002", "2027-01-10", "2027-02-10");
    files.get_mut(INV).unwrap().push_str(&second);
    let backing = decision("DEC-0002", "2027-01-10", "2027-02-10");
    files.insert(".keelume/decisions/DEC-0002.toml", backing);
    // An unwaived invariant beside the conflict: CONFLICT outranks INCOMPLETE.
    let unwaived = demo_files(false)[INV].replace("INV-001", "INV-002");
    files.insert(".keelume/invariants/INV-002.toml", unwaived);
}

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
        ("command", PROJECT, "[\"python3\", \"emit.py\"]", "[]"),
        ("default", PROJECT, "default = [\"review\"]", "default = []"),
        ("no-default", PROJECT, "default = [\"review\"]\n", ""),
        // The decision is judged by its path before INV-001's exception finds no `DEC-0001`.
        ("misnamed", DEC, "id = \"DEC-0001\"", "id = \"DEC-1\""),
    ];
    for (name, path, from, to) in cases {
        let file = path.strip_prefix(".keelume/").expect("a record");
        let reason = fault(&format!("p08-{name}"), edit(path, from, to), file);
        if name == "schema" {
            assert_eq!(reason, format!("{file}: unsupported_schema_version"));
        } else if name == "drive" {
            let what = "a governance path is not forward-slash and workspace-relative, or has \
                        a ':' or an empty, '.', '..', '.git' or '.keelume' part";
            assert_eq!(reason, format!("{file}: {what}"));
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
    let padding = format!("# {}\n", "x".repeat(4 * 1024 * 1024));
    let large = |files: &mut BTreeMap<&str, String>| {
        files.get_mut(DEC).unwrap().push_str(&padding);
    };
    fault("p08-large", large, "decisions/DEC-0001.toml");
    // Over 4 MiB on disk only: a record, then the local file.
    let demo = Demo::new("p08-large-disk", true, |_| {});
    let dec = demo.dir.join(DEC);
    write(&dec, &(demo_files(true)[DEC].clone() + &padding));
    let reason = demo.check(&AS_OF).config_error();
    assert_eq!(reason, "decisions/DEC-0001.toml: the file is over 4 MiB");
    write(&dec, &demo_files(true)[DEC]);
    let local = format!("ignore = [\"tmp\"]\n{padding}");
    write(&demo.dir.join(".keelume-local.toml"), &local);
    let reason = demo.check(&AS_OF).config_error();
    assert_eq!(reason, ".keelume-local.toml: the file is over 4 MiB");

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

const LINK_FAULT: &str = "a governance path follows a symbolic link that does not resolve in the \
    work tree outside .git and .keelume";

/// Makes a symbolic link to a directory at `at`. std hands Windows the target as it is given,
/// and a link's target there takes only the backslash as a separator.
fn link(target: impl AsRef<Path>, at: &Path) {
    let target = target.as_ref();
    #[cfg(unix)]
    let made = std::os::unix::fs::symlink(target, at);
    #[cfg(windows)]
    let made = std::os::windows::fs::symlink_dir(target.to_str().unwrap().replace('/', "\\"), at);
    made.expect("a link can be made");
}

/// Removes a link that `link` made, which Windows removes as a directory.
fn unlink(at: &Path) {
    #[cfg(unix)]
    let removed = fs::remove_file(at);
    #[cfg(windows)]
    let removed = fs::remove_dir(at);
    removed.expect("the link can be removed");
}

#[test]
fn p08_a_governance_path_may_not_leave_the_work_tree_through_a_link() {
    let demo = Demo::new("p08-link", true, |_| {});
    let outside = demo.scratch.0.join("outside");
    fs::create_dir_all(&outside).expect("the scratch directory is writable");
    // A link to a directory out of the work tree, then one whose target does not exist yet.
    for target in [outside.clone(), outside.join("missing")] {
        link(&target, &demo.dir.join("out"));
        let reason = demo.check(&AS_OF).config_error();
        assert_eq!(reason, format!("keelume.toml: {LINK_FAULT}"), "{target:?}");
        // A head commit is judged by the links of its own tree, whatever the disk holds.
        let at_head = [&AS_OF[..], &["--head", "HEAD"]].concat();
        assert_eq!(demo.check(&at_head).report(0)["verdict"], "PASS");
        unlink(&demo.dir.join("out"));
        link(&target, &demo.dir.join("tmp"));
        write(
            &demo.dir.join(".keelume-local.toml"),
            "ignore = [\"tmp\"]\n",
        );
        let reason = demo.check(&AS_OF).config_error();
        assert_eq!(
            reason,
            format!(".keelume-local.toml: {LINK_FAULT}"),
            "{target:?}"
        );
        unlink(&demo.dir.join("tmp"));
    }
}

/// Commits symbolic links on top of `HEAD`, each `(path, target)`, in the index alone, so that
/// a host whose checkouts make no links commits them too, and returns that commit. `HEAD` and
/// the index then go back, and the disk never holds the links. The index keeps names that
/// differ only in letter case apart, as a commit made on Linux does.
fn commit_links(demo: &Demo, links: &[(&str, &str)]) -> String {
    let git = |args: &[&str]| demo.scratch.git(&demo.dir, args).trim().to_owned();
    let text = demo.scratch.0.join("target");
    for (path, target) in links {
        fs::write(&text, target).expect("the scratch directory is writable");
        let blob = git(&["hash-object", "-w", text.to_str().unwrap()]);
        let entry = format!("120000,{blob},{path}");
        let exact = ["-c", "core.ignorecase=false", "update-index", "--add"];
        git(&[&exact[..], &["--cacheinfo", &entry]].concat());
    }
    git(&["commit", "-q", "-m", "links"]);
    let commit = git(&["rev-parse", "HEAD"]);
    git(&["reset", "-q", "HEAD~"]);
    commit
}

#[test]
fn p08_a_head_commit_is_judged_by_the_links_of_its_own_tree() {
    let demo = Demo::new("p08-commit-links", true, |_| {});
    let at = |commit: &str| demo.check(&[&AS_OF[..], &["--head", commit]].concat());
    // `out/unit.xml` reaches `src/sub/` through two links, which stays in the tree.
    let inside = commit_links(&demo, &[("out", "alias/sub"), ("alias", "src")]);
    assert_eq!(at(&inside).report(0)["verdict"], "PASS");
    // Each of these leads it out of the tree or into `.git` or `.keelume`, in a commit only, on
    // some host: through a link in another letter case, which a file system that ignores case
    // meets, though the tree holds another link or a directory in the path's own spelling, or
    // through a backslash and a drive, which Windows reads as a separator and a drive.
    for links in [
        &[("out", "../outside")][..],
        &[("out", "/tmp")],
        &[("out", ".git")],
        &[("out", "src/../.KEELUME")],
        &[("out", "alias"), ("alias", ".git")],
        &[("out", "alias"), ("alias", "out")],
        &[("out", "d/up/../x"), ("d/up", "..")],
        &[("out", "ALIAS"), ("alias", ".git")],
        &[("OUT", "src"), ("out", ".git")],
        &[("OUT", "src"), ("out/unit.xml", "../.git/x")],
        &[("out", "src\\..\\..\\x/..")],
        &[("out", "C:/../outside")],
    ] {
        let commit = commit_links(&demo, links);
        let reason = at(&commit).config_error();
        assert_eq!(reason, format!("keelume.toml: {LINK_FAULT}"), "{links:?}");
    }
    // macOS also meets a link in another normalization: here `e` with a combining accent in
    // the output path, and the one scalar in the link.
    let decomposed = |files: &mut BTreeMap<&str, String>| {
        let project = files[PROJECT].replace("out/unit.xml", "cafe\u{301}/unit.xml");
        files.insert(PROJECT, project);
    };
    let demo = Demo::new("p08-commit-links-nfc", true, decomposed);
    let commit = commit_links(&demo, &[("caf\u{e9}", ".git")]);
    let reason = demo.check(&[&AS_OF[..], &["--head", &commit]].concat());
    let fault = format!("keelume.toml: {LINK_FAULT}");
    assert_eq!(reason.config_error(), fault);
}

#[test]
fn p08_an_output_or_ignore_path_through_a_link_into_git_or_the_root_is_refused() {
    let demo = Demo::new("p08-git-link", true, |_| {});
    let local = demo.dir.join(".keelume-local.toml");
    for target in [".git", ".keelume", "src/../.git"] {
        // `output = "out/unit.xml"`.
        link(target, &demo.dir.join("out"));
        let reason = demo.check(&AS_OF).config_error();
        assert_eq!(reason, format!("keelume.toml: {LINK_FAULT}"), "{target}");
        unlink(&demo.dir.join("out"));
        // The link itself, and a path through it.
        link(target, &demo.dir.join("tmp"));
        for ignore in ["tmp", "tmp/x"] {
            write(&local, &format!("ignore = [\"{ignore}\"]\n"));
            let reason = demo.check(&AS_OF).config_error();
            let fault = format!(".keelume-local.toml: {LINK_FAULT}");
            assert_eq!(reason, fault, "{target} {ignore}");
        }
        unlink(&demo.dir.join("tmp"));
        fs::remove_file(&local).expect("the local file is on disk");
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
}

/// `status` with more arguments, at the fixture's date.
fn status(demo: &Demo, more: &[&str]) -> Run {
    demo.keelume(&[&["status"][..], &AS_OF, more].concat())
}

#[test]
fn p09_status_lists_digests_exception_states_and_pending_items() {
    let demo = Demo::new("p09", true, |_| {});
    let run = status(&demo, &["--format", "json"]);
    assert_eq!((run.code, run.stderr.as_str()), (0, ""));
    assert_eq!(run.stdout, P09_STATUS);
    let check = demo.check(&AS_OF).report(0);
    let view = run.report(0);
    assert_eq!(view["policy_digest"], check["policy_digest"]);
    for format in ["text", "markdown"] {
        let run = status(&demo, &["--format", format]);
        assert_eq!((run.code, run.stderr.as_str()), (0, ""));
        let digest = check["policy_digest"].as_str().unwrap();
        let opening = format!("schema_version: 1\npolicy_digest: {digest}\nas_of: 2027-01-15\n");
        assert!(run.stdout.starts_with(&opening), "{format}: {run:?}");
        let exception = r#"{"id":"EXC-001","invariant":"INV-001","state":"active"}"#;
        assert!(run.stdout.contains(exception), "{format}: {run:?}");
    }
    // `--role` changes nothing while `check` is the only command it may permit.
    for role in [
        &[][..],
        &["--role", "maker"],
        &["--role", "verifier"],
        &["--role", "owner"],
    ] {
        let run = status(
            &demo,
            &[&["--compact", "--format", "json"][..], role].concat(),
        );
        assert_eq!((run.code, run.stderr.as_str()), (0, ""));
        assert_eq!(run.stdout, P09_COMPACT, "{role:?}");
    }
    let lines = "policy_digest: d6a1cebf46005cd6d27ff46f162e88bed72c07eb3596b01ccee2643bfb3fd418\n\
                 pending_count: 0\nblockers: []\ntruncated: false\nnext_permitted: [\"check\"]\n\
                 next: check\n";
    for format in ["text", "markdown"] {
        let run = status(&demo, &["--compact", "--format", format]);
        assert_eq!((run.code, run.stdout.as_str()), (0, lines), "{format}");
    }

    // N: eleven pending surfaces give ten blockers, and `status` still exits 0.
    let demo = Demo::new("p09-eleven", false, |files| {
        for n in 1..=9 {
            let surface = format!("s{n:02} = [\"unit:demo::ok\"]\n");
            files.get_mut(INV).unwrap().push_str(&surface);
        }
    });
    let compact = status(&demo, &["--compact", "--format", "json"]).report(0);
    let mut blockers = vec!["INV-001/api".to_owned()];
    blockers.extend((1..=9).map(|n| format!("INV-001/s{n:02}")));
    assert_eq!(compact["pending_count"], 11);
    assert_eq!(compact["blockers"], json!(blockers));
    assert_eq!(compact["truncated"], true);
    let view = status(&demo, &["--format", "json"]).report(0);
    let first = json!({"id": "INV-001/api", "verdict": "INCOMPLETE", "code": "no_evidence"});
    assert_eq!(view["pending"][0], first);
    assert_eq!(view["pending"].as_array().unwrap().len(), 11);

    // A finding is pending under its subject, and `status` exits 0 on a violation.
    let demo = Demo::new("p09-withdrawn", true, withdrawn);
    let view = status(&demo, &["--format", "json"]).report(0);
    let pending = json!([
        {"id": "EXC-001", "verdict": "VIOLATION", "code": "unauthorized_exception"},
        {"id": "INV-001/api", "verdict": "INCOMPLETE", "code": "no_evidence"},
        {"id": "INV-001/worker", "verdict": "INCOMPLETE", "code": "no_evidence"},
    ]);
    assert_eq!(view["pending"], pending);
    let active = json!([{"id": "EXC-001", "invariant": "INV-001", "state": "active"}]);
    assert_eq!(view["exceptions"], active);
    // A subject with two findings is pending twice but blocks once: a staged protected path
    // marked assume-unchanged.
    let demo = Demo::new("p09-twice", true, |_| {});
    let path = "src/.Keelume/x";
    write(&demo.dir.join(path), "x\n");
    demo.scratch.git(&demo.dir, &["add", path]);
    let hide = ["update-index", "--assume-unchanged", path];
    demo.scratch.git(&demo.dir, &hide);
    let compact = status(&demo, &["--compact", "--format", "json"]).report(0);
    assert_eq!(compact["pending_count"], 2);
    assert_eq!(compact["blockers"], json!([path]));
    assert_eq!(compact["truncated"], false);
    // Truncation counts distinct IDs: nine pending surfaces and that subject make eleven items
    // under ten IDs.
    let demo = Demo::new("p09-ten", false, |files| {
        for n in 1..=7 {
            let surface = format!("s{n:02} = [\"unit:demo::ok\"]\n");
            files.get_mut(INV).unwrap().push_str(&surface);
        }
    });
    write(&demo.dir.join(path), "x\n");
    demo.scratch.git(&demo.dir, &["add", path]);
    demo.scratch.git(&demo.dir, &hide);
    let compact = status(&demo, &["--compact", "--format", "json"]).report(0);
    assert_eq!(compact["pending_count"], 11);
    assert_eq!(compact["blockers"].as_array().unwrap().len(), 10);
    assert_eq!(compact["truncated"], false);

    // A conflicting obligation has no gap, so no code. INV-001 declares EXC-003 before
    // EXC-002, and `status` lists them by ID.
    let demo = Demo::new("p09-overlap", true, |files| {
        overlapping(files);
        edit(INV, "id = \"EXC-001\"", "id = \"EXC-003\"")(files);
    });
    let view = status(&demo, &["--format", "json"]).report(0);
    let pending = json!([
        {"id": "INV-001", "verdict": "CONFLICT", "code": "overlapping_exceptions"},
        {"id": "INV-001/api", "verdict": "CONFLICT", "code": null},
        {"id": "INV-001/worker", "verdict": "CONFLICT", "code": null},
        {"id": "INV-002/api", "verdict": "INCOMPLETE", "code": "no_evidence"},
        {"id": "INV-002/worker", "verdict": "INCOMPLETE", "code": "no_evidence"},
    ]);
    assert_eq!(view["pending"], pending);
    let states = json!([
        {"id": "EXC-002", "invariant": "INV-001", "state": "active"},
        {"id": "EXC-003", "invariant": "INV-001", "state": "active"},
    ]);
    assert_eq!(view["exceptions"], states);
    // An exception's state follows the date, as in the judgment.
    let late = demo.keelume(&["status", "--as-of", "2027-02-05", "--format", "json"]);
    let states = json!([
        {"id": "EXC-002", "invariant": "INV-001", "state": "active"},
        {"id": "EXC-003", "invariant": "INV-001", "state": "expired"},
    ]);
    assert_eq!(late.report(0)["exceptions"], states);
    let early = demo.keelume(&["status", "--as-of", "2027-01-01", "--format", "json"]);
    assert_eq!(early.report(0)["exceptions"][1]["state"], "upcoming");

    // N: no root, or one only in `HEAD`, is the configuration error of `check`.
    let demo = Demo::new("p09-unconfigured", false, |files| {
        files.retain(|path, _| !path.starts_with(".keelume/"));
    });
    let reason = demo.keelume(&["status"]).config_error();
    assert_eq!(reason, demo.keelume(&["check"]).config_error());
    let demo = Demo::new("p09-deleted", false, |_| {});
    fs::remove_dir_all(demo.dir.join(".keelume")).expect("the root is on disk");
    let reason = demo.keelume(&["status"]).config_error();
    assert_eq!(reason, "the head side has no governance root");
    assert_eq!(reason, demo.keelume(&["check"]).config_error());
}

/// The full `status` view of the Waived fixture. The record digests are SHA-256 of the
/// records' compact JSON, computed apart from Keelume.
const P09_STATUS: &str = r#"{
  "schema_version": 1,
  "policy_digest": "d6a1cebf46005cd6d27ff46f162e88bed72c07eb3596b01ccee2643bfb3fd418",
  "as_of": "2027-01-15",
  "records": [
    {
      "id": "DEC-0001",
      "digest": "2019705aa463340ac67ccef7f4793db8fd88ec9eb2c6645afbb581799c7a47f4"
    },
    {
      "id": "INV-001",
      "digest": "15df43513829b7f5afadc945359d743c0e8c41b9ca4b38c94e3ed4f5e536c6f9"
    },
    {
      "id": "demo",
      "digest": "36fef6858142101acf1fcc4f0aaa1b79ca7526d4ecd06773785e5f21e2342044"
    }
  ],
  "exceptions": [
    {
      "id": "EXC-001",
      "invariant": "INV-001",
      "state": "active"
    }
  ],
  "pending": []
}
"#;

const P09_COMPACT: &str = r#"{
  "policy_digest": "d6a1cebf46005cd6d27ff46f162e88bed72c07eb3596b01ccee2643bfb3fd418",
  "pending_count": 0,
  "blockers": [],
  "truncated": false,
  "next_permitted": [
    "check"
  ],
  "next": "check"
}
"#;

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

#[test]
fn p10_an_untracked_file_outside_a_sparse_cone_joins_the_work_tree_head() {
    let demo = Demo::new("p10-sparse", true, |_| {});
    // The cone keeps the root and the top-level files, so `src/a.rs` becomes skip-worktree.
    // Git before 2.35 takes no `set --cone`, so the cone is set up first.
    demo.scratch
        .git(&demo.dir, &["sparse-checkout", "init", "--cone"]);
    demo.scratch
        .git(&demo.dir, &["sparse-checkout", "set", ".keelume"]);
    let sparse = demo.check(&AS_OF).report(2);
    assert_eq!(codes(&sparse, "findings"), ["hidden_index_entry src/a.rs"]);
    write(&demo.dir.join("gen/x"), "generated\n");
    let report = demo.check(&AS_OF).report(2);
    assert_eq!(codes(&report, "findings"), ["hidden_index_entry src/a.rs"]);
    assert_ne!(report["tree_sha"], sparse["tree_sha"]);
}

#[test]
fn p10_an_edit_in_the_second_the_index_was_written_joins_the_work_tree_head() {
    let demo = Demo::new("p10-racy", true, |_| {});
    let git = |args: &[&str]| demo.scratch.git(&demo.dir, args);
    // Rewriting the file changes its change time, which would otherwise show Git the edit
    // without the rule under test whenever a second has passed.
    git(&["config", "core.trustctime", "false"]);
    let at_h = demo
        .check(&[&AS_OF[..], &["--head", "HEAD"]].concat())
        .report(0);
    // The file, the index entry and the index share one past time, as when a commit writes
    // the index in the second the file was written. Git then trusts no cached stat data of
    // the file and compares its content.
    let past = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    let set_time = |path: &Path| {
        let file = fs::File::options().write(true).open(path);
        let file = file.expect("the file is writable");
        file.set_modified(past).expect("the time can be set");
    };
    let (source, index_path) = (demo.dir.join("src/a.rs"), demo.dir.join(".git/index"));
    set_time(&source);
    git(&["update-index", "--refresh"]);
    let entry = git(&["ls-files", "--debug", "src/a.rs"]);
    assert!(entry.contains("mtime: 1700000000:"), "{entry}");
    set_time(&index_path);
    let index = fs::read(&index_path).expect("the checkout has an index");
    // An edit of the same size at the same time, with no Git command before the judgment.
    write(&source, "pub fn a() -> u32 {\n    3\n}\n");
    set_time(&source);
    let edited = demo.check(&AS_OF).report(0);
    assert_ne!(edited["tree_sha"], at_h["tree_sha"]);
    assert_eq!(fs::read(&index_path).unwrap(), index, "the index is kept");
}

#[test]
fn p10_governance_names_count_only_in_their_exact_letter_case() {
    let demo = Demo::new("p10-case", true, |_| {});
    // Judges the work tree with `from` renamed to `to`, then renames it back.
    let renamed = |from: &str, to: &str| {
        let (from, to) = (demo.dir.join(from), demo.dir.join(to));
        fs::rename(&from, &to).expect("the entry can be renamed");
        let run = demo.check(&AS_OF);
        fs::rename(&to, &from).expect("the entry can be renamed back");
        run
    };
    let reason = renamed(".keelume", ".Keelume").config_error();
    assert_eq!(reason, "the head side has no governance root");
    let reason = renamed(".keelume/keelume.toml", ".keelume/KEELUME.toml").config_error();
    assert_eq!(reason, "the governance root has no keelume.toml");
    let report = renamed(".keelume/invariants", ".keelume/Invariants").report(2);
    assert_eq!(codes(&report, "findings"), ["no_active_commitments demo"]);
    let reason = renamed(".keelume/decisions", ".keelume/Decisions").config_error();
    assert_eq!(
        reason,
        "invariants/INV-001.toml: an exception names no decision"
    );
    // A local file in another case is never read, so its fault counts for nothing.
    write(
        &demo.dir.join(".Keelume-local.toml"),
        "ignore = [\"../x\"]\n",
    );
    assert_eq!(demo.check(&AS_OF).report(0)["verdict"], "PASS");
}

#[test]
fn p10_init_writes_no_root_into_a_directory_of_another_letter_case() {
    let scratch = Scratch::new("p10-init-case");
    let dir = scratch.repo("demo");
    fs::create_dir(dir.join(".Keelume")).expect("the scratch directory is writable");
    let names = |dir: &Path| -> Vec<String> {
        let entries = fs::read_dir(dir).expect("the directory is readable");
        let name = |entry: std::io::Result<fs::DirEntry>| entry.unwrap().file_name();
        entries
            .map(|entry| name(entry).into_string().unwrap())
            .collect()
    };
    // A file system that ignores letter case, as on macOS and Windows, answers for `.Keelume`.
    let ignores_case = fs::metadata(dir.join(".keelume")).is_ok();
    let run = scratch.keelume(&dir, &["init", "--in-repo"], &[]);
    if ignores_case {
        let reason = run.config_error();
        assert_eq!(reason, "the governance root cannot be created");
    } else {
        assert_eq!((run.code, run.stderr.as_str()), (0, ""), "{run:?}");
        assert!(names(&dir).contains(&".keelume".to_owned()));
        assert_eq!(names(&dir.join(".keelume")), ["keelume.toml"]);
    }
    assert_eq!(names(&dir.join(".Keelume")), Vec::<String>::new());
}

#[test]
fn p10_an_ignore_path_names_its_directories_in_their_exact_letter_case() {
    let demo = Demo::new("p10-ignore-case", true, |_| {});
    let before = demo.check(&AS_OF).report(0);
    write(&demo.dir.join("tmp/sub/x"), "scratch\n");
    let kept = demo.check(&AS_OF).report(0);
    assert_ne!(kept["tree_sha"], before["tree_sha"]);
    // Git matches names exactly, so a directory that is no link hides the file only in its
    // exact spelling, on every host.
    let local = demo.dir.join(".keelume-local.toml");
    for ignore in ["TMP/sub", "TMP", "tmp/SUB"] {
        write(&local, &format!("ignore = [\"{ignore}\"]\n"));
        assert_eq!(demo.check(&AS_OF).report(0), kept, "{ignore}");
    }
    write(&local, "ignore = [\"tmp/sub\"]\n");
    assert_eq!(demo.check(&AS_OF).report(0), before);
    // Where the file system keeps letter cases apart, a link may differ from its target in
    // nothing else, and a path through it names the entry Git sees, as through any link.
    if fs::metadata(demo.dir.join("TMP")).is_err() {
        link("tmp", &demo.dir.join("TMP"));
        let hidden = demo.check(&AS_OF).report(0);
        write(&local, "ignore = [\"TMP/sub\"]\n");
        assert_eq!(demo.check(&AS_OF).report(0), hidden);
    }
}

#[test]
fn p10_many_governance_entries_leave_the_head_tree() {
    let demo = Demo::new("p10-many", true, |_| {});
    let heads = ["WORKTREE", "HEAD"].map(|head| [&AS_OF[..], &["--head", head]].concat());
    let before = heads.clone().map(|args| demo.check(&args).report(0));
    // 16,000 entries in the index alone, never on disk, whose 204-byte paths pass the command
    // line limit of every host: 32,767 characters on Windows, 1 MiB on macOS and, with the
    // usual 8 MiB stack, 2 MiB on Linux.
    let git = |args: &[&str]| demo.scratch.git(&demo.dir, args);
    let (note, info) = (
        demo.scratch.0.join("note"),
        demo.scratch.0.join("index-info"),
    );
    fs::write(&note, "note\n").expect("the scratch directory is writable");
    let blob = git(&["hash-object", "-w", note.to_str().unwrap()]);
    let (blob, name) = (blob.trim(), "x".repeat(180));
    let entry = |n| format!("100644 {blob}\t.keelume/notes/{n:05}-{name}.md\0");
    let entries: String = (0..16_000).map(entry).collect();
    fs::write(&info, entries).expect("the scratch directory is writable");
    let mut add = demo.scratch.command("git", &demo.dir);
    add.args(["update-index", "--add", "-z", "--index-info"]);
    let added = add.stdin(fs::File::open(&info).expect("the file was written"));
    assert!(added.status().expect("git starts").success());
    git(&["commit", "-q", "-m", "H adds notes to the root"]);
    for (args, before) in heads.iter().zip(before) {
        assert_eq!(demo.check(args).report(0), before, "{args:?}");
    }
}

#[test]
fn p10_an_ignore_path_through_a_link_in_the_tree_hides_the_entry_git_sees() {
    let demo = Demo::new("p10-link-ignore", true, |_| {});
    write(&demo.dir.join("real/kept"), "kept\n");
    link("real", &demo.dir.join("link"));
    let without = demo.check(&AS_OF).report(0);
    write(&demo.dir.join("real/x"), "scratch\n");
    let local = demo.dir.join(".keelume-local.toml");
    write(&local, "ignore = [\"link/x\"]\n");
    assert_eq!(demo.check(&AS_OF).report(0), without);
    // A path that ends at the link names the link's own entry, as Git sees it.
    write(&local, "ignore = [\"link\"]\n");
    let ignored = demo.check(&AS_OF).report(0);
    unlink(&demo.dir.join("link"));
    fs::remove_file(&local).expect("the local file is on disk");
    assert_eq!(ignored, demo.check(&AS_OF).report(0));
}

#[cfg(unix)]
#[test]
fn p10_the_head_tree_reads_no_file_of_the_root() {
    use std::os::unix::fs::PermissionsExt;
    let demo = Demo::new("p10-unread", true, |_| {});
    let note = BTreeMap::from([(".keelume/note.md", "a\n".to_owned())]);
    demo.scratch.commit(&demo.dir, &note, "H adds a note");
    let before = demo.check(&AS_OF).report(0);
    // An untracked file that Git cannot read, then an edit of a tracked one, as files that
    // another run holds or renames away could be.
    for (path, text) in [
        (".keelume/stray.tmp", "x\n"),
        (".keelume/note.md", "edited\n"),
    ] {
        write(&demo.dir.join(path), text);
        let mode = fs::Permissions::from_mode(0o000);
        fs::set_permissions(demo.dir.join(path), mode).expect("the file mode can be set");
        assert_eq!(demo.check(&AS_OF).report(0), before, "{path}");
    }
}

/// Every file under `dir`, sorted by path.
fn files_under(dir: &Path) -> Vec<PathBuf> {
    let (mut files, mut dirs) = (Vec::new(), vec![dir.to_owned()]);
    while let Some(dir) = dirs.pop() {
        for entry in fs::read_dir(&dir).expect("the directory is readable") {
            let entry = entry.expect("the entry is readable");
            match entry.file_type().expect("the entry has a type").is_dir() {
                true => dirs.push(entry.path()),
                false => files.push(entry.path()),
            }
        }
    }
    files.sort();
    files
}

/// Every file under a Git directory, and the bytes of its index at `index`.
fn snapshot(git_dir: &Path, index: &str) -> (Vec<PathBuf>, Vec<u8>) {
    let bytes = fs::read(git_dir.join(index)).expect("the index is readable");
    (files_under(git_dir), bytes)
}

#[test]
fn a_judgment_writes_no_git_object() {
    let demo = Demo::new("no-objects", true, |_| {});
    let git_dir = demo.dir.join(".git");
    let before = snapshot(&git_dir, "index");
    // A head commit's tree without the root is new to the repository.
    let at_head = [&AS_OF[..], &["--head", "HEAD"]].concat();
    assert_eq!(demo.check(&at_head).report(0)["verdict"], "PASS");
    assert_eq!(snapshot(&git_dir, "index"), before, "check --head HEAD");
    // So are the contents of an edited tracked file and of an untracked one, on a passing run
    // and on an exit 3.
    write(
        &demo.dir.join("src/a.rs"),
        "pub fn a() -> u32 {\n    3\n}\n",
    );
    write(&demo.dir.join("src/new.rs"), "pub fn b() {}\n");
    assert_eq!(demo.check(&AS_OF).report(0)["verdict"], "PASS");
    assert_eq!(snapshot(&git_dir, "index"), before, "check");
    assert_eq!(
        status(&demo, &["--format", "json"]).report(0)["pending"],
        json!([])
    );
    assert_eq!(snapshot(&git_dir, "index"), before, "status");
    let faulty = demo_files(true)[INV].replace("revision = 1\n", "revision = 1\nowner = \"x\"\n");
    write(&demo.dir.join(INV), &faulty);
    demo.check(&AS_OF).config_error();
    status(&demo, &[]).config_error();
    assert_eq!(snapshot(&git_dir, "index"), before, "an exit 3");
}

#[cfg(unix)]
#[test]
fn a_git_command_that_fails_leaves_no_git_object() {
    use std::os::unix::fs::PermissionsExt;
    let demo = Demo::new("unreadable", true, |_| {});
    write(
        &demo.dir.join("src/a.rs"),
        "pub fn a() -> u32 {\n    3\n}\n",
    );
    write(&demo.dir.join("src/new.rs"), "pub fn b() {}\n");
    // `git add` takes the edit and the readable file, then fails on the unreadable one.
    let unreadable = demo.dir.join("src/secret.rs");
    write(&unreadable, "pub fn c() {}\n");
    let mode = fs::Permissions::from_mode(0o000);
    fs::set_permissions(&unreadable, mode).expect("the file mode can be set");
    let git_dir = demo.dir.join(".git");
    let before = files_under(&git_dir);
    let reason = demo.check(&AS_OF).config_error();
    assert_eq!(reason, "a Git command failed");
    assert_eq!(files_under(&git_dir), before);
}

#[cfg(unix)]
#[test]
fn a_checkout_path_with_a_colon_a_space_and_a_quote_works() {
    // Git would split an unquoted object directory there at the colon, and reads a backslash
    // or a quote in a quoted one as an escape.
    let demo = Demo::new("we ird:\"d\\ir", true, |_| {});
    for head in ["WORKTREE", "HEAD"] {
        let run = demo.check(&[&AS_OF[..], &["--head", head]].concat());
        assert_eq!((run.code, run.stdout.as_str()), (0, P04_REPORT), "{head}");
    }
    let run = status(&demo, &["--format", "json"]);
    assert_eq!((run.code, run.stdout.as_str()), (0, P09_STATUS));
}

#[test]
fn a_linked_work_tree_has_the_tree_of_the_main_one() {
    let demo = Demo::new("linked", true, |_| {});
    let linked = demo.scratch.0.join("linked");
    let add = [
        "worktree",
        "add",
        "--detach",
        linked.to_str().unwrap(),
        "HEAD",
    ];
    demo.scratch.git(&demo.dir, &add);
    // The linked work tree's index and objects live in the main one's Git directory.
    let git_dir = demo.dir.join(".git");
    let index = "worktrees/linked/index";
    let before = snapshot(&git_dir, index);
    let main = demo.check(&AS_OF).report(0);
    let args = [&CHECK[..], &AS_OF].concat();
    let report = demo.scratch.keelume(&linked, &args, &[]).report(0);
    assert_eq!(report["tree_sha"], main["tree_sha"]);
    assert_eq!(report, main);
    assert_eq!(snapshot(&git_dir, index), before, "the repository is kept");
}
