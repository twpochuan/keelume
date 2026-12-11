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
        assert!(!reason.contains('\n'), "{self:?}");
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

    let missing = |files: &mut BTreeMap<&str, String>| {
        files.remove(DEC);
    };
    fault("p05-missing", missing, "invariants/INV-001.toml");

    let demo = Demo::new("p05-overlap", true, |files| {
        let second = exception("EXC-002", "DEC-0002", "2027-01-10", "2027-02-10");
        files.get_mut(INV).unwrap().push_str(&second);
        let backing = decision("DEC-0002", "2027-01-10", "2027-02-10");
        files.insert(".keelume/decisions/DEC-0002.toml", backing);
    });
    let report = demo.check(&AS_OF).report(2);
    assert_eq!(
        codes(&report, "findings"),
        ["overlapping_exceptions INV-001"]
    );
    for obligation in report["obligations"].as_array().unwrap() {
        assert_eq!(obligation["verdict"], "CONFLICT");
        assert_eq!(
            obligation["witnesses"],
            json!(["EXC-001/DEC-0001", "EXC-002/DEC-0002"])
        );
        assert_eq!(obligation["overlap"], json!(["2027-01-10", "2027-01-31"]));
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
    assert_eq!(control.check(&AS_OF).report(0)["verdict"], "PASS");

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
}

#[test]
fn record_digests_ignore_comments_key_order_layout_and_line_endings() {
    let demo = Demo::new("digests", true, |_| {});
    let before = demo.check(&AS_OF).report(0);
    let mut lines: Vec<String> = demo_files(true)[INV]
        .lines()
        .map(|l| format!("{l}  # note"))
        .collect();
    lines.swap(1, 2);
    write(&demo.dir.join(INV), &lines.join("\r\n"));
    let after = demo.check(&AS_OF).report(0);
    assert_eq!(after["governance_changes"], json!([]));
    assert_eq!(after["policy_digest"], before["policy_digest"]);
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
}
