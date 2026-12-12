//! Slice 1 and Slice 2 pairs of `docs/CORPUS.md`, run against the compiled binary in fresh Git
//! checkouts of the `demo` fixture under the system temp directory.

use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    env, fs,
    path::{Path, PathBuf},
    process::{self, Command, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant, SystemTime},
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
fn emit(body: &str) -> String {
    format!(
        "import shutil\nimport sys\n\nwith open(\"out/runs\", \"a\") as runs:\n    \
         runs.write(\" \".join(sys.argv) + \"\\n\")\n{body}"
    )
}

/// The body of the fixture's `emit.py`: it copies one output, `pass` unless its argument names
/// another, to `out/unit.xml`.
const COPY: &str = "variant = sys.argv[1] if len(sys.argv) > 1 else \"pass\"\n\
    shutil.copy(f\"out/{variant}.xml\", \"out/unit.xml\")\n";

/// A cargo-nextest JUnit report of the cases `demo::ok`, holding `ok`, and `demo::deny`.
fn junit(ok: &str) -> String {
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
    // A file named `.keelume` is no root either.
    write(&demo.dir.join(".keelume"), "x\n");
    assert_eq!(demo.check(&["--allow-unconfigured"]).report(0), observed);
    fs::remove_file(demo.dir.join(".keelume")).unwrap();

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
    // Inputs are counted, but a waived surface cites none of them.
    let report = demo.check(&[&AS_OF[..], &WITH_PASS].concat()).report(0);
    assert_eq!(report["counts"]["passed"], 2);
    for obligation in report["obligations"].as_array().unwrap() {
        assert_eq!(obligation["evidence_method"], "none");
        assert_eq!(obligation["evidence"], json!([]));
    }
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
  "tree_sha": "cffb1e760ddb96ea6d7815e90ae2b6b515fa3971",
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
        let demo = Demo::new(name, true, vary);
        let report = demo.check(&AS_OF).report(2);
        let found = ["unauthorized_exception EXC-001"];
        assert_eq!(codes(&report, "findings"), found, "{name}");
        assert_eq!(report["obligations"][0]["verdict"], "INCOMPLETE");
        // With `pass`, the obligations pass and the finding sets the exit.
        let report = demo.check(&[&AS_OF[..], &WITH_PASS].concat()).report(1);
        assert_eq!(codes(&report, "findings"), found, "{name}");
        assert_eq!(report["obligations"][0]["verdict"], "PASS");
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

    // A decision file not named `DEC-NNNN`, an INV file named `INV-001.old` and a file over
    // 4 MiB.
    let renamed = |files: &mut BTreeMap<&str, String>| {
        let text = files.remove(DEC).unwrap().replace("DEC-0001", "DEC-1");
        files.insert(".keelume/decisions/DEC-1.toml", text);
        let inv = files.get_mut(INV).unwrap();
        *inv = inv.replace("DEC-0001", "DEC-1");
    };
    fault("p08-renamed", renamed, "decisions/DEC-1.toml");
    let dotted = |files: &mut BTreeMap<&str, String>| {
        let text = files.remove(INV).unwrap();
        files.insert(".keelume/invariants/INV-001.old.toml", text);
    };
    fault("p08-dotted", dotted, "invariants/INV-001.old.toml");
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
    // The link takes the place of the fixture's outputs.
    fs::remove_dir_all(demo.dir.join("out")).expect("the outputs can be removed");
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
    fs::remove_dir_all(demo.dir.join("out")).expect("the outputs can be removed");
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

/// A decision `id` that takes `action` on `target`, binding `revision`, if any, and `digest`.
fn ruling(id: &str, action: &str, target: &str, revision: Option<u32>, digest: &str) -> String {
    let revision = revision.map_or(String::new(), |r| format!("target_revision = {r}\n"));
    format!(
        "schema_version = 1\nid = \"{id}\"\naction = \"{action}\"\ntarget = \"{target}\"\n\
         {revision}target_digest = \"{digest}\"\nby = \"alice\"\nreason = \"Owner review\"\n"
    )
}

/// `DEC-0002`, an `amend` of INV-001 at `revision` binding `digest`.
fn amend(revision: u32, digest: &str) -> String {
    ruling("DEC-0002", "amend", "INV-001", Some(revision), digest)
}

/// The digest `status` prints for the head side's record `id`.
fn printed(demo: &Demo, id: &str) -> String {
    let view = status(demo, &["--format", "json"]).report(0);
    let records = view["records"].as_array().expect("a list");
    let record = records
        .iter()
        .find(|r| r["id"] == id)
        .expect("status lists it");
    record["digest"].as_str().expect("a digest").to_owned()
}

/// The digest a decision binds for the invariant `text` at `path` (STORE-03), found as a user
/// finds it in Slice 2: `status` prints it for the record written without its `[[exceptions]]`,
/// which stays so in the work tree.
fn bound(demo: &Demo, path: &str, text: &str) -> String {
    let (record, _) = text.split_once("\n[[exceptions]]").unwrap_or((text, ""));
    write(&demo.dir.join(path), record);
    let id = Path::new(path).file_stem().expect("a file name");
    printed(demo, id.to_str().expect("an ASCII name"))
}

/// P06's `H`: INV-001 at `revision = 2` with a sharper statement.
fn raised() -> String {
    demo_files(true)[INV]
        .replace("revision = 1", "revision = 2")
        .replace(STATEMENT, SHARPER)
}

const SHARPER: &str = "statement = \"Every demo request is authorized and logged.\"";

#[test]
fn p06_a_revision_rises_with_any_change_but_to_check_lists_and_exceptions() {
    let demo = Demo::new("p06", true, |_| {});
    let digest = bound(&demo, INV, &raised());
    let head = BTreeMap::from([(INV, raised()), (DEC2, amend(2, &digest))]);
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
    let kept = demo_files(true)[INV].replace(STATEMENT, SHARPER);
    let digest = bound(&demo, INV, &kept);
    let head = BTreeMap::from([(INV, kept), (DEC2, amend(1, &digest))]);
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

    // A multi-line string keeps its line breaks, but not their CRLF form. No decision backs
    // the change (GUARD-01).
    let multi_line = demo_files(true)[INV]
        .replace("revision = 1", "revision = 2")
        .replace(
            STATEMENT,
            "statement = \"\"\"\nEvery demo request is authorized\nbefore it is served.\"\"\"",
        );
    write(&demo.dir.join(INV), &multi_line);
    let lf = demo.check(&AS_OF).report(1);
    write(&demo.dir.join(INV), &multi_line.replace('\n', "\r\n"));
    let crlf = demo.check(&AS_OF).report(1);
    assert_eq!(crlf["policy_digest"], lf["policy_digest"]);

    fs::remove_file(demo.dir.join(INV)).expect("INV-001 is on disk");
    let report = demo.check(&AS_OF).report(2);
    let deleted = json!([{"id": "INV-001", "change": "deleted"}]);
    assert_eq!(report["governance_changes"], deleted);
    let found = ["unauthorized_change INV-001", "no_active_commitments demo"];
    assert_eq!(codes(&report, "findings"), found);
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

/// Git fails when told to leave out an untracked path that it ignores itself, so the in-repo
/// root and an `ignore` path are judged alike whether or not a `.gitignore` hides them too
/// (CHECK-01).
#[test]
fn a_root_and_an_ignore_path_that_git_ignores_too_are_judged_as_any_other() {
    // `out/` is ignored and on disk with `out/pass.xml`; `tmp` is not ignored.
    let demo = Demo::new("ignored-twice", false, |_| {});
    let plain = demo.check(&AS_OF).report(2);
    let local = "ignore = [\"out/pass.xml\", \"out\", \"tmp\"]\n";
    write(&demo.dir.join(".keelume-local.toml"), local);
    write(&demo.dir.join("tmp/x"), "scratch\n");
    assert_eq!(demo.check(&AS_OF).report(2), plain);
    // Nor does it matter that the index holds files there: the committed root under a pattern
    // of the repository's exclude file, and a file added under `out/`, which `ignore` names
    // and never hides.
    write(&demo.dir.join(".git/info/exclude"), ".keelume/\n");
    assert_eq!(demo.check(&AS_OF).report(2), plain);
    demo.scratch.git(&demo.dir, &["add", "-f", "out/pass.xml"]);
    let staged = demo.check(&AS_OF).report(2);
    assert_ne!(staged["tree_sha"], plain["tree_sha"]);
    write(
        &demo.dir.join(".keelume-local.toml"),
        "ignore = [\"tmp\"]\n",
    );
    assert_eq!(demo.check(&AS_OF).report(2), staged);
    // An `ignore` path names one path and is no pattern: `tmp/[x]` leaves `tmp/x` in the tree.
    write(
        &demo.dir.join(".keelume-local.toml"),
        "ignore = [\"tmp/[x]\"]\n",
    );
    let unhidden = demo.check(&AS_OF).report(2);
    assert_ne!(unhidden["tree_sha"], staged["tree_sha"]);

    // A root on disk that no commit holds, since `.gitignore` hides it: every record is new,
    // the tree is the commit's, and a run leaves its receipt in that root.
    let hidden = Demo::new("ignored-root", false, |files| {
        files.insert(".gitignore", "out/\n.keelume/\n".to_owned());
    });
    let committed = hidden
        .scratch
        .git(&hidden.dir, &["rev-parse", "HEAD^{tree}"]);
    let report = with_run(&hidden, &[]).report(0);
    assert_eq!(taken(&hidden), "emit.py\n");
    assert_eq!(report["tree_sha"], committed.trim_end());
    let added = |id: &str| json!({"id": id, "change": "added"});
    assert_eq!(
        report["governance_changes"],
        json!([added("INV-001"), added("demo")])
    );
    for obligation in report["obligations"].as_array().unwrap() {
        assert_eq!(obligation["evidence"], json!([PASS_SHA256]));
    }
    let stored = receipts(&hidden.dir.join(".keelume"));
    assert_eq!(stored.len(), 1);
    let credited = hidden.check(&AS_OF).report(0);
    assert_eq!(credited["obligations"], report["obligations"]);
    assert_eq!(taken(&hidden), "");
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
    let found = ["unauthorized_change INV-001", "no_active_commitments demo"];
    assert_eq!(codes(&report, "findings"), found);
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
    // Nor once Git's own patterns ignore the root, which `git add` is still told to leave out.
    write(&demo.dir.join(".git/info/exclude"), ".keelume/\n");
    assert_eq!(demo.check(&AS_OF).report(0), before, "ignored");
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

#[test]
fn a_path_that_git_cannot_add_fails_under_any_setting_unless_the_root_holds_it() {
    let demo = Demo::new("unaddable", true, |_| {});
    let git = |args: &[&str]| demo.scratch.git(&demo.dir, args);
    let before = demo.check(&AS_OF).report(0);
    // `git add` cannot take a repository without a commit, on any host. Git is never asked
    // to add one that the root holds.
    git(&["init", "-q", ".keelume/vendor"]);
    write(&demo.dir.join(".keelume/vendor/tool.py"), "x = 1\n");
    assert_eq!(demo.check(&AS_OF).report(0), before);
    git(&["init", "-q", "vendor"]);
    write(&demo.dir.join("vendor/tool.py"), "x = 1\n");
    for skip in ["false", "true"] {
        // Under `add.ignoreErrors` Git would skip the path and exit 1, as it does for an
        // exclusion that it ignores itself.
        git(&["config", "add.ignoreErrors", skip]);
        let git_dir = demo.dir.join(".git");
        let files = files_under(&git_dir);
        let reason = demo.check(&AS_OF).config_error();
        assert_eq!(reason, "a Git command failed", "{skip}");
        assert_eq!(files_under(&git_dir), files, "{skip}");
    }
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

/// "with `pass`" in the corpus.
const WITH_PASS: [&str; 2] = ["--evidence", "unit=out/pass.xml"];
/// The SHA-256 of `out/pass.xml` and `out/fail.xml`, computed apart from Keelume.
const PASS_SHA256: &str = "da2f803118ead1b802ea8210035b0e191761054c823feefc251d6f693930edef";
const FAIL_SHA256: &str = "e606184ef9a903b2244b86295abbbf3286cb729350627595b014e97d2c3357c2";
/// A stored receipt. Keelume reads its name without recomputing it from the content.
const STORED: &str = ".keelume/evidence/EV-0123456789ab.json";
/// The SHA-256 of the compact JSON of `[checks.unit]`, computed apart from Keelume:
/// {"command":["python3","emit.py"],"format":"junit","output":"out/unit.xml"}
const UNIT_DIGEST: &str = "3d45f090e8cb4311e399b60f4d717c8346919f4c9a9fdeb604e80f78160fbb2f";

/// A receipt of `unit` holding the cases of `out/pass.xml` in the work tree `tree`, produced at
/// `commit` on this host.
fn receipt(tree: &str, commit: &str) -> Value {
    json!({
        "schema_version": 1,
        "id": "EV-0123456789ab",
        "check_id": "unit",
        "check_digest": UNIT_DIGEST,
        "tree_sha": tree,
        "execution_env": {"os": env::consts::OS, "arch": env::consts::ARCH},
        "raw_sha256": PASS_SHA256,
        "commit_sha": commit,
        "counts": {"passed": 2, "failed": 0, "skipped": 0},
        "results": [
            {"id": "demo::ok", "outcome": "pass"},
            {"id": "demo::deny", "outcome": "pass"}
        ]
    })
}

/// The fixture's `tree_sha`, as a judgment without evidence reports it, and its `HEAD` commit.
fn head(demo: &Demo) -> (String, String) {
    let report = demo.check(&[]).report(2);
    let commit = demo.scratch.git(&demo.dir, &["rev-parse", "HEAD"]);
    (
        report["tree_sha"].as_str().unwrap().to_owned(),
        commit.trim().to_owned(),
    )
}

/// Each obligation of a report as its verdict and `missing` gaps, each `code id`.
fn gaps(report: &Value) -> Vec<(String, Vec<String>)> {
    let obligations = report["obligations"].as_array().expect("a list");
    let gap = |gap: &Value| format!("{} {}", gap["code"], gap["id"]).replace('"', "");
    let judged = |obligation: &Value| {
        let missing = obligation["missing"].as_array().expect("a list");
        let verdict = obligation["verdict"]
            .as_str()
            .expect("a verdict")
            .to_owned();
        (verdict, missing.iter().map(gap).collect())
    };
    obligations.iter().map(judged).collect()
}

/// An obligation's verdict with its gaps, for comparison with `gaps`.
fn owed(verdict: &str, missing: &[&str]) -> (String, Vec<String>) {
    let missing = missing.iter().map(|gap| gap.to_string()).collect();
    (verdict.to_owned(), missing)
}

#[test]
fn p13_native_output_is_cited_by_its_digest_and_counts_once() {
    let demo = Demo::new("p13", false, |_| {});
    let run = demo.check(&WITH_PASS);
    assert!(!run.stdout.contains("pass.xml"), "{run:?}");
    let report = run.report(0);
    assert_eq!(
        report["counts"],
        json!({"passed": 2, "failed": 0, "skipped": 0})
    );
    for obligation in report["obligations"].as_array().unwrap() {
        assert_eq!(obligation["verdict"], "PASS");
        assert_eq!(obligation["evidence_method"], "direct");
        assert_eq!(obligation["evidence"], json!([PASS_SHA256]));
    }
    // The same file twice, and another file of equal bytes whose path holds `=`, are one input.
    write(&demo.dir.join("out/a=copy.xml"), &junit(""));
    let copy = ["--evidence", "unit=out/a=copy.xml"];
    let again = demo.check(&[WITH_PASS, WITH_PASS, copy].concat()).report(0);
    assert_eq!(again, report);
    for format in ["text", "markdown"] {
        let run = demo.keelume(
            &[
                &["check", "--base", "B", "--format", format],
                &WITH_PASS[..],
            ]
            .concat(),
        );
        assert_eq!((run.code, run.stderr.as_str()), (0, ""), "{format}");
        assert!(run.stdout.contains(PASS_SHA256) && !run.stdout.contains("pass.xml"));
    }
}

#[test]
fn p13_a_receipt_is_reused_from_another_commit_and_direct_from_the_head_commit() {
    let demo = Demo::new("p13-receipt", false, |_| {});
    let (tree, commit) = head(&demo);
    write(
        &demo.dir.join("out/receipt.json"),
        &receipt(&tree, &commit).to_string(),
    );
    let given = ["--evidence", "receipt=out/receipt.json"];
    let method = |more: &[&str]| {
        let report = demo.check(more).report(0);
        assert_eq!(
            report["counts"],
            json!({"passed": 2, "failed": 0, "skipped": 0})
        );
        for obligation in report["obligations"].as_array().unwrap() {
            assert_eq!(obligation["evidence"], json!([PASS_SHA256]));
            assert_eq!(
                obligation["evidence_method"],
                report["obligations"][0]["evidence_method"]
            );
        }
        report["obligations"][0]["evidence_method"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    assert_eq!(method(&given), "direct");
    // `H2` is another commit of `H`'s tree. A native input of equal bytes beside the receipt
    // counts once, as direct evidence.
    demo.scratch
        .git(&demo.dir, &["commit", "-q", "--allow-empty", "-m", "H2"]);
    assert_eq!(method(&given), "reused");
    assert_eq!(method(&[given, WITH_PASS].concat()), "direct");
    assert_eq!(method(&[WITH_PASS, given].concat()), "direct");
    // A native input of other bytes beside the reused receipt makes the evidence direct.
    write(&demo.dir.join("out/again.xml"), &format!("{}\n", junit("")));
    let again = ["--evidence", "unit=out/again.xml"];
    let report = demo.check(&[given, again].concat()).report(0);
    assert_eq!(report["counts"]["passed"], 4);
    let api = &report["obligations"][0];
    assert_eq!(api["evidence"].as_array().unwrap().len(), 2);
    assert_eq!(api["evidence_method"], "direct");

    // Stored on the head side, it counts too, shows as a change and stays out of the policy.
    let (_, h2) = head(&demo);
    let policy = demo.check(&given).report(0)["policy_digest"].clone();
    write(&demo.dir.join(STORED), &receipt(&tree, &commit).to_string());
    assert_eq!(method(&[]), "reused");
    let report = demo.check(&[]).report(0);
    let added = json!([{"id": "EV-0123456789ab", "change": "added"}]);
    assert_eq!(report["governance_changes"], added);
    assert_eq!(report["policy_digest"], policy);
    let run = status(&demo, &["--format", "json"]);
    assert!(!run.stdout.contains("EV-0123456789ab"), "{run:?}");
    assert_eq!(run.report(0)["policy_digest"], policy);
    // A receipt of the head commit beside it of equal bytes counts as direct.
    let direct = receipt(&tree, &h2).to_string();
    write(&demo.dir.join("out/receipt.json"), &direct);
    assert_eq!(method(&given), "direct");
    write(&demo.dir.join(STORED), &direct);
    assert_eq!(method(&[]), "direct");
    // A commit head's own commit is the one its receipts are direct from: `H2`, not `H3`.
    demo.scratch.git(&demo.dir, &["add", STORED]);
    demo.scratch.git(&demo.dir, &["commit", "-q", "-m", "H3"]);
    assert_eq!(method(&["--head", "HEAD"]), "reused");
    let stored = [
        "--evidence",
        "receipt=.keelume/evidence/EV-0123456789ab.json",
    ];
    let h2 = [&["--head", "HEAD~1"][..], &stored].concat();
    assert_eq!(method(&h2), "direct");
}

#[test]
fn p13_equal_bytes_count_once_for_each_check_and_disagree_when_their_results_differ() {
    // Two checks given one file each keep it as their own input, which a surface naming both
    // cites once.
    let demo = Demo::new("p13-equal-bytes", false, |files| {
        let other = "\n[checks.other]\ncommand = [\"python3\", \"emit.py\"]\nformat = \"junit\"\n";
        files.get_mut(PROJECT).unwrap().push_str(other);
        let both = "[\"other:demo::deny\", \"unit:demo::deny\"]";
        edit(INV, "[\"unit:demo::deny\"]", both)(files);
    });
    let check = |specs: &[&str], code| {
        let args: Vec<&str> = specs.iter().flat_map(|spec| ["--evidence", spec]).collect();
        demo.check(&args).report(code)
    };
    let report = check(&["unit=out/pass.xml", "other=out/pass.xml"], 0);
    assert_eq!(report["counts"]["passed"], 4);
    assert_eq!(report["obligations"][1]["evidence"], json!([PASS_SHA256]));
    let worker = owed("INCOMPLETE", &["no_evidence other:demo::deny"]);
    let report = check(&["unit=out/pass.xml"], 2);
    assert_eq!(gaps(&report), [owed("PASS", &[]), worker.clone()]);

    // Receipts that claim other results for the same bytes disagree in either order, with
    // each other and with the native output of those bytes.
    let (tree, commit) = head(&demo);
    let passed = receipt(&tree, &commit);
    let mut failed = passed.clone();
    failed["results"][0]["outcome"] = json!("fail");
    write(&demo.dir.join("out/passed.json"), &passed.to_string());
    write(&demo.dir.join("out/failed.json"), &failed.to_string());
    let (passed, failed) = ("receipt=out/passed.json", "receipt=out/failed.json");
    for specs in [
        [passed, failed],
        [failed, passed],
        ["unit=out/pass.xml", failed],
        [failed, "unit=out/pass.xml"],
    ] {
        let report = check(&specs, 2);
        let conflict = owed("CONFLICT", &["contradictory_evidence unit:demo::ok"]);
        assert_eq!(gaps(&report), [conflict, worker.clone()], "{specs:?}");
        let api = &report["obligations"][0];
        assert_eq!(api["witnesses"], json!([PASS_SHA256]), "{specs:?}");
        assert_eq!(api["overlap"], json!(["unit:demo::ok"]), "{specs:?}");
    }
    // Equal results for equal bytes stay one input.
    let report = check(&[passed, passed, "unit=out/pass.xml"], 2);
    assert_eq!(report["counts"]["passed"], 2);
}

#[test]
fn p13_an_undeclared_unreadable_or_malformed_input_is_a_configuration_error() {
    let demo = Demo::new("p13-n", false, |_| {});
    let error = |specs: &[&str]| {
        let args: Vec<&str> = specs.iter().flat_map(|spec| ["--evidence", spec]).collect();
        demo.check(&args).config_error()
    };
    let undeclared = "an evidence input names an undeclared check";
    let unreadable = "an evidence input cannot be read";
    let malformed = "an evidence input is malformed";
    assert_eq!(error(&["nope=out/pass.xml"]), undeclared);
    assert_eq!(
        error(&["unit=out/pass.xml", "nope=out/missing.xml"]),
        undeclared
    );
    for spec in [
        "unit=out/missing.xml",
        "unit=out",
        "receipt=out/missing.json",
    ] {
        assert_eq!(error(&[spec]), unreadable, "{spec}");
    }
    assert_eq!(error(&["receipt=out/pass.xml"]), malformed);
    // The first fault in argument order is reported.
    assert_eq!(
        error(&["unit=out/missing.xml", "nope=out/pass.xml"]),
        unreadable
    );

    let (tree, commit) = head(&demo);
    let path = demo.dir.join("out/receipt.json");
    let given = ["--evidence", "receipt=out/receipt.json"];
    let mut faults: Vec<fn(&mut Value)> = vec![
        |r| r["schema_version"] = json!(2),
        |r| r["extra"] = json!(1),
        |r| r["results"][0]["outcome"] = json!("passed"),
        |r| r["execution_env"]["host"] = json!("x"),
        |r| r["counts"] = json!(null),
        |r| r["counts"]["extra"] = json!(1),
        |r| r["results"][0]["extra"] = json!(1),
    ];
    for field in ["id", "commit_sha", "results", "counts"] {
        let remove: fn(&mut Value) = match field {
            "id" => |r| _ = r.as_object_mut().unwrap().remove("id"),
            "commit_sha" => |r| _ = r.as_object_mut().unwrap().remove("commit_sha"),
            "results" => |r| _ = r.as_object_mut().unwrap().remove("results"),
            _ => |r| _ = r.as_object_mut().unwrap().remove("counts"),
        };
        faults.push(remove);
    }
    for fault in faults {
        let mut text = receipt(&tree, &commit);
        fault(&mut text);
        write(&path, &text.to_string());
        assert_eq!(demo.check(&given).config_error(), malformed, "{text}");
    }
    let duplicate =
        receipt(&tree, &commit)
            .to_string()
            .replacen('{', "{\"id\":\"EV-0123456789ab\",", 1);
    write(&path, &duplicate);
    assert_eq!(demo.check(&given).config_error(), malformed);

    // A receipt of another check, check table, tree or host is silently not counted.
    let other: [(&str, &str, Value); 6] = [
        ("check_digest", "", json!("0".repeat(64))),
        ("execution_env", "os", json!("none")),
        ("execution_env", "arch", json!("none")),
        ("tree_sha", "", json!("0".repeat(40))),
        ("check_id", "", json!("other")),
        ("check_id", "", json!("receipt")),
    ];
    for (field, inner, value) in other {
        let mut text = receipt(&tree, &commit);
        match inner {
            "" => text[field] = value,
            _ => text[field][inner] = value,
        }
        write(&path, &text.to_string());
        let report = demo.check(&given).report(2);
        let none = [
            owed("INCOMPLETE", &["no_evidence unit:demo::ok"]),
            owed("INCOMPLETE", &["no_evidence unit:demo::deny"]),
        ];
        assert_eq!(gaps(&report), none, "{field} {inner}");
        assert_eq!(report["counts"], Value::Null);
        assert_eq!(report["obligations"][0]["evidence_method"], "none");
        assert_eq!(report["obligations"][0]["evidence"], json!([]));
    }
}

#[test]
fn an_unconfigured_checkout_declares_no_check_but_reads_a_receipt() {
    let demo = Demo::new("evidence-unconfigured", false, |files| {
        files.retain(|path, _| !path.starts_with(".keelume/"));
    });
    let (tree, commit) = ("0".repeat(40), "0".repeat(40));
    write(
        &demo.dir.join("out/receipt.json"),
        &receipt(&tree, &commit).to_string(),
    );
    let check = |spec: &str| demo.check(&["--allow-unconfigured", "--evidence", spec]);
    let reason = check("unit=out/pass.xml").config_error();
    assert_eq!(reason, "an evidence input names an undeclared check");
    assert_eq!(
        check("receipt=out/pass.xml").config_error(),
        "an evidence input is malformed"
    );
    let report = check("receipt=out/receipt.json").report(0);
    assert_eq!(
        (&report["verdict"], &report["counts"]),
        (&json!("OBSERVED"), &Value::Null)
    );
}

#[test]
fn an_evidence_input_or_a_receipt_holds_at_most_4_mib() {
    const LIMIT: usize = 4 * 1024 * 1024;
    let demo = Demo::new("evidence-size", false, |_| {});
    let (tree, commit) = head(&demo);
    // Whitespace after the content pads each file to the size.
    let padded = |text: String, size: usize| text.clone() + &" ".repeat(size - text.len());
    let receipt = receipt(&tree, &commit).to_string();
    for (file, text) in [
        ("out/big.xml", junit("")),
        ("out/big.json", receipt.clone()),
    ] {
        let spec = match file {
            "out/big.xml" => "unit=out/big.xml",
            _ => "receipt=out/big.json",
        };
        write(&demo.dir.join(file), &padded(text.clone(), LIMIT));
        assert_eq!(
            demo.check(&["--evidence", spec]).report(0)["verdict"],
            "PASS",
            "{file}"
        );
        write(&demo.dir.join(file), &padded(text, LIMIT + 1));
        let reason = demo.check(&["--evidence", spec]).config_error();
        assert_eq!(reason, "an evidence input cannot be read", "{file}");
    }
    let stored = demo.dir.join(STORED);
    write(&stored, &padded(receipt.clone(), LIMIT));
    assert_eq!(demo.check(&[]).report(0)["verdict"], "PASS");
    write(&stored, &padded(receipt, LIMIT + 1));
    let reason = demo.check(&[]).config_error();
    assert_eq!(
        reason,
        "evidence/EV-0123456789ab.json: the file is over 4 MiB"
    );
}

#[test]
fn a_faulty_stored_receipt_is_a_configuration_error_naming_it() {
    let demo = Demo::new("stored-receipt", false, |_| {});
    let (tree, commit) = head(&demo);
    let text = receipt(&tree, &commit).to_string();
    let name = "the id does not match the file name";
    for (file, content, what) in [
        (
            "EV-0123456789ab.json",
            "{".to_owned(),
            "EOF while parsing an object at line 1 column 1",
        ),
        (
            "EV-0123456789ab.json",
            text.replace("\"schema_version\":1", "\"schema_version\":2"),
            "unsupported_schema_version",
        ),
        (
            "EV-0123456789ab.json",
            text.replace("\"commit_sha\"", "\"commit\""),
            "unknown field `commit`",
        ),
        ("EV-0123456789ac.json", text.clone(), name),
        (
            "EV-0123456789AB.json",
            text.replace("EV-0123456789ab", "EV-0123456789AB"),
            name,
        ),
        (
            "EV-0123456789a.json",
            text.replace("EV-0123456789ab", "EV-0123456789a"),
            name,
        ),
        (
            "ev-0123456789ab.json",
            text.replace("EV-0123456789ab", "ev-0123456789ab"),
            name,
        ),
    ] {
        let path = demo.dir.join(".keelume/evidence").join(file);
        write(&path, &content);
        let reason = demo.check(&[]).config_error();
        assert!(
            reason.starts_with(&format!("evidence/{file}: ")),
            "{file}: {reason}"
        );
        assert!(reason.contains(what), "{file}: {reason}");
        fs::remove_file(path).unwrap();
    }
    // Only `*.json` files directly in `evidence/` are receipts.
    for file in [
        "EV-0123456789ab.json.tmp",
        "EV-0123456789ab.toml",
        "sub/EV-0123456789ab.json",
    ] {
        write(&demo.dir.join(".keelume/evidence").join(file), "{");
    }
    assert_eq!(demo.check(&[]).report(2)["counts"], Value::Null);
    write(&demo.dir.join(STORED), &text);
    assert_eq!(demo.check(&[]).report(0)["verdict"], "PASS");

    // A receipt's ID is one of the root's IDs (STORE-01).
    let renamed = edit(PROJECT, "id = \"demo\"", "id = \"EV-0123456789ab\"");
    let demo = Demo::new("stored-receipt-id", false, renamed);
    write(&demo.dir.join(STORED), &text);
    let reason = demo.check(&[]).config_error();
    let twice = "evidence/EV-0123456789ab.json: the ID EV-0123456789ab is used twice";
    assert_eq!(reason, twice);
}

#[test]
fn a_stored_receipt_lowers_the_pending_count_of_status() {
    let demo = Demo::new("status-receipt", false, |_| {});
    let compact = |demo: &Demo| status(demo, &["--compact", "--format", "json"]).report(0);
    assert_eq!(compact(&demo)["pending_count"], 2);
    let (tree, commit) = head(&demo);
    write(&demo.dir.join(STORED), &receipt(&tree, &commit).to_string());
    assert_eq!(compact(&demo)["pending_count"], 0);
    let run = status(&demo, &["--format", "json"]);
    assert!(!run.stdout.contains("EV-0123456789ab"), "{run:?}");
}

#[test]
fn p14_each_entry_needs_one_passed_case_in_every_input() {
    let twice = junit("").replace(
        "<testcase name=\"deny\"",
        "<testcase name=\"ok\" classname=\"demo\"/>\n<testcase name=\"deny\"",
    );
    let demo = Demo::new("p14", false, |files| {
        files.insert("out/twice.xml", twice);
        files.insert("out/error.xml", junit("<error/>"));
        let ok = "<testcase name=\"ok\" classname=\"demo\"></testcase>\n";
        files.insert("out/deny.xml", junit("").replace(ok, ""));
    });
    let check = |specs: &[&str], code| {
        let args: Vec<&str> = specs.iter().flat_map(|spec| ["--evidence", spec]).collect();
        demo.check(&args).report(code)
    };
    let worker = owed("PASS", &[]);
    let report = check(&["unit=out/fail.xml"], 1);
    assert_eq!(
        gaps(&report),
        [
            owed("VIOLATION", &["failed_case unit:demo::ok"]),
            worker.clone()
        ]
    );
    assert_eq!(
        report["counts"],
        json!({"passed": 1, "failed": 1, "skipped": 0})
    );
    let report = check(&["unit=out/skip.xml"], 2);
    assert_eq!(
        gaps(&report),
        [
            owed("INCOMPLETE", &["not_executed unit:demo::ok"]),
            worker.clone()
        ]
    );
    assert_eq!(
        report["counts"],
        json!({"passed": 1, "failed": 0, "skipped": 1})
    );
    let report = check(&["unit=out/twice.xml"], 2);
    assert_eq!(
        gaps(&report),
        [
            owed("INCOMPLETE", &["ambiguous_locator unit:demo::ok"]),
            worker.clone()
        ]
    );

    // Inputs that disagree on a case conflict, whatever their order.
    for specs in [
        ["unit=out/pass.xml", "unit=out/fail.xml"],
        ["unit=out/fail.xml", "unit=out/pass.xml"],
    ] {
        let report = check(&specs, 2);
        assert_eq!(report["verdict"], "CONFLICT");
        let api = &report["obligations"][0];
        assert_eq!(
            gaps(&report),
            [
                owed("CONFLICT", &["contradictory_evidence unit:demo::ok"]),
                worker.clone()
            ]
        );
        assert_eq!(api["witnesses"], json!([PASS_SHA256, FAIL_SHA256]));
        assert_eq!(api["overlap"], json!(["unit:demo::ok"]));
        assert_eq!(api["evidence"], json!([PASS_SHA256, FAIL_SHA256]));
        assert_eq!(report["obligations"][1]["witnesses"], json!([]));
        assert_eq!(
            report["counts"],
            json!({"passed": 3, "failed": 1, "skipped": 0})
        );
    }
    // A case is absent only when no input reports it, and a case skipped in one input and
    // errored in another is in one outcome class.
    check(&["unit=out/pass.xml", "unit=out/deny.xml"], 0);
    let report = check(&["unit=out/skip.xml", "unit=out/error.xml"], 2);
    assert_eq!(
        gaps(&report),
        [
            owed("INCOMPLETE", &["not_executed unit:demo::ok"]),
            worker.clone()
        ]
    );
    // A case reported twice in one input is ambiguous, though another input fails it.
    let report = check(
        &[
            "unit=out/fail.xml",
            "unit=out/fail.xml",
            "unit=out/twice.xml",
        ],
        2,
    );
    assert_eq!(
        report["obligations"][0]["missing"],
        json!([{"code": "ambiguous_locator", "id": "unit:demo::ok"}])
    );

    // A required ID binds every obligation that names its check.
    let required = edit(
        PROJECT,
        "output = \"out/unit.xml\"\n",
        "output = \"out/unit.xml\"\nrequired_ids = [\"demo::gone\"]\n",
    );
    let report = Demo::new("p14-required", false, required)
        .check(&WITH_PASS)
        .report(2);
    let gone = owed("INCOMPLETE", &["missing_required_id unit:demo::gone"]);
    assert_eq!(gaps(&report), [gone.clone(), gone]);

    // A bare check needs cases.
    let bare = |files: &mut BTreeMap<&str, String>| {
        edit(INV, "api = [\"unit:demo::ok\"]", "api = [\"unit\"]")(files);
        let none = "<testsuites name=\"nextest-run\" tests=\"0\">\n</testsuites>\n";
        files.insert("out/none.xml", none.to_owned());
    };
    let demo = Demo::new("p14-bare", false, bare);
    let report = demo.check(&[]).report(2);
    assert_eq!(gaps(&report)[0], owed("INCOMPLETE", &["no_evidence unit"]));
    let report = demo.check(&["--evidence", "unit=out/none.xml"]).report(2);
    let none = [
        owed("INCOMPLETE", &["no_cases unit"]),
        owed("INCOMPLETE", &["missing_required_id unit:demo::deny"]),
    ];
    assert_eq!(gaps(&report), none);
    assert_eq!(
        report["counts"],
        json!({"passed": 0, "failed": 0, "skipped": 0})
    );
    assert_eq!(report["obligations"][0]["evidence_method"], "direct");
    assert_eq!(demo.check(&WITH_PASS).report(0)["verdict"], "PASS");
}

#[test]
fn an_entry_names_cases_by_suffix_and_a_bare_check_judges_each_case_by_its_id() {
    // `x::demo::ok` also ends in `::demo::ok`, and `demo::ok` is skipped beside it.
    let shadow = junit("<skipped/>").replace(
        "<testcase name=\"deny\"",
        "<testcase name=\"demo::ok\" classname=\"x\"/>\n<testcase name=\"deny\"",
    );
    let demo = Demo::new("evid-02", false, |files| {
        // `unit:ok` names `demo::ok`, but `unit:eny` names no case: `demo::deny` does not end
        // in `::eny`.
        let surfaces = "api = [\"unit:ok\", \"unit:zz\", \"unit:aa\", \"unit:eny\"]\n\
                        shadow = [\"unit:demo::ok\", \"unit\"]\n";
        edit(INV, "api = [\"unit:demo::ok\"]\n", surfaces)(files);
        edit(INV, "worker = [\"unit:demo::deny\"]", "worker = [\"unit\"]")(files);
        files.insert("out/shadow.xml", shadow);
    });
    let check = |specs: &[&str], code| {
        let args: Vec<&str> = specs.iter().flat_map(|spec| ["--evidence", spec]).collect();
        demo.check(&args).report(code)
    };
    // The obligation takes its worst gap's verdict, and lists its gaps worst first, then by
    // ID. A bare check names each case by its full ID.
    let report = check(&["unit=out/fail.xml"], 2);
    let expected = [
        owed(
            "INCOMPLETE",
            &[
                "missing_required_id unit:aa",
                "missing_required_id unit:eny",
                "missing_required_id unit:zz",
                "failed_case unit:ok",
            ],
        ),
        owed("VIOLATION", &["failed_case unit:demo::ok"]),
        owed("VIOLATION", &["failed_case unit:demo::ok"]),
    ];
    assert_eq!(gaps(&report), expected);
    // Gaps of one ID and verdict are listed by code.
    let report = check(&["unit=out/shadow.xml"], 2);
    let expected = [
        owed(
            "INCOMPLETE",
            &[
                "missing_required_id unit:aa",
                "missing_required_id unit:eny",
                "ambiguous_locator unit:ok",
                "missing_required_id unit:zz",
            ],
        ),
        owed(
            "INCOMPLETE",
            &[
                "ambiguous_locator unit:demo::ok",
                "not_executed unit:demo::ok",
            ],
        ),
        owed("INCOMPLETE", &["not_executed unit:demo::ok"]),
    ];
    assert_eq!(gaps(&report), expected);
    // A conflict's overlap names the case by its full ID.
    let report = check(&["unit=out/pass.xml", "unit=out/fail.xml"], 2);
    assert_eq!(
        report["obligations"][0]["missing"][0],
        json!({"code": "contradictory_evidence", "id": "unit:ok"})
    );
    assert_eq!(
        report["obligations"][0]["overlap"],
        json!(["unit:demo::ok"])
    );
    assert_eq!(
        gaps(&report)[2],
        owed("CONFLICT", &["contradictory_evidence unit:demo::ok"])
    );
}

/// `go test -json -count=1` output of the package `ex/demo` passing `TestOk`.
const GO_PASS: &str = r#"{"Action":"start","Package":"ex/demo"}
{"Action":"run","Package":"ex/demo","Test":"TestOk"}
{"Action":"output","Package":"ex/demo","Test":"TestOk","Output":"=== RUN   TestOk\n"}
{"Action":"output","Package":"ex/demo","Test":"TestOk","Output":"--- PASS: TestOk (0.00s)\n"}
{"Action":"pass","Package":"ex/demo","Test":"TestOk","Elapsed":0}
{"Action":"output","Package":"ex/demo","Output":"PASS\n"}
{"Action":"output","Package":"ex/demo","Output":"ok  \tex/demo\t0.002s\n"}
{"Action":"pass","Package":"ex/demo","Elapsed":0.002}
"#;

/// The same package failing to build, as Go 1.24 and later report it.
const GO_BROKEN: &str = r##"
{"ImportPath":"ex/demo [ex/demo.test]","Action":"build-output","Output":"# ex/demo\n"}
{"ImportPath":"ex/demo [ex/demo.test]","Action":"build-fail"}
{"Action":"start","Package":"ex/demo"}
{"Action":"output","Package":"ex/demo","Output":"FAIL\tex/demo [build failed]\n"}
{"Action":"fail","Package":"ex/demo","Elapsed":0,"FailedBuild":"ex/demo [ex/demo.test]"}
"##;

/// A CrateLens v2 report with its gating and verdict.
fn lens(gating: bool, verdict: &str) -> String {
    let report = json!({"schema_version": 2, "gating": gating, "verdict": verdict, "findings": []});
    report.to_string()
}

/// The fixture with a `go-test` check `go` and a `cratelens-v2` check `arch`, both cited by
/// INV-001's `build` surface, and their outputs.
fn p15(files: &mut BTreeMap<&str, String>) {
    let checks = "\n[checks.go]\ncommand = [\"go\", \"test\", \"-json\", \"-count=1\", \"./...\"]\n\
        format = \"go-test\"\n\n\
        [checks.arch]\ncommand = [\"cratelens\", \"check\", \"--format\", \"json\"]\n\
        format = \"cratelens-v2\"\n";
    files.get_mut(PROJECT).unwrap().push_str(checks);
    let build = "build = [\"go:ex/demo::TestOk\", \"go:TestOk\", \"arch\"]\n";
    edit(
        INV,
        "[surface_checks]\n",
        &format!("[surface_checks]\n{build}"),
    )(files);
    files.insert("out/go.jsonl", GO_PASS.to_owned());
    files.insert("out/cached.jsonl", GO_PASS.replace("0.002s", "(cached)"));
    files.insert("out/broken.jsonl", GO_BROKEN.to_owned());
    files.insert("out/arch.json", lens(true, "PASS"));
    files.insert("out/observed.json", lens(false, "PASS"));
    files.insert("out/violation.json", lens(false, "VIOLATION"));
}

#[test]
fn p15_go_test_and_cratelens_outputs_are_read_as_cases() {
    let demo = Demo::new("p15", false, p15);
    let check = |go: &str, arch: &str, code| {
        let args = [&WITH_PASS[..], &["--evidence", go, "--evidence", arch]].concat();
        let report = demo.check(&args).report(code);
        let build = report["obligations"][1].clone();
        assert_eq!(build["id"], "INV-001/build");
        (report, build)
    };
    let (report, build) = check("go=out/go.jsonl", "arch=out/arch.json", 0);
    assert_eq!(
        report["counts"],
        json!({"passed": 4, "failed": 0, "skipped": 0})
    );
    assert_eq!(build["evidence"].as_array().unwrap().len(), 2);
    assert_eq!(build["evidence_method"], "direct");
    // Each obligation cites the inputs of the checks it names only.
    assert_eq!(report["obligations"][0]["evidence"], json!([PASS_SHA256]));

    let (_, build) = check("go=out/cached.jsonl", "arch=out/arch.json", 2);
    let cached = ["not_executed go:TestOk", "not_executed go:ex/demo::TestOk"];
    assert_eq!(
        gaps(&json!({"obligations": [build]})),
        [owed("INCOMPLETE", &cached)]
    );
    let (_, build) = check("go=out/go.jsonl", "arch=out/observed.json", 2);
    assert_eq!(
        build["missing"],
        json!([{"code": "not_executed", "id": "arch"}])
    );
    let (_, build) = check("go=out/go.jsonl", "arch=out/violation.json", 1);
    assert_eq!(
        build["missing"],
        json!([{"code": "failed_case", "id": "arch"}])
    );
    // Two CrateLens reports that disagree overlap on the bare check.
    let args = [
        &WITH_PASS[..],
        &[
            "--evidence",
            "go=out/go.jsonl",
            "--evidence",
            "arch=out/arch.json",
            "--evidence",
            "arch=out/violation.json",
        ],
    ]
    .concat();
    let build = demo.check(&args).report(2)["obligations"][1].clone();
    assert_eq!(
        build["missing"],
        json!([{"code": "contradictory_evidence", "id": "arch"}])
    );
    assert_eq!(build["overlap"], json!(["arch"]));
    // A package that failed with no failed test is one case that never passed.
    let (_, build) = check("go=out/broken.jsonl", "arch=out/arch.json", 2);
    let missing = [
        "missing_required_id go:TestOk",
        "missing_required_id go:ex/demo::TestOk",
    ];
    assert_eq!(
        gaps(&json!({"obligations": [build]})),
        [owed("INCOMPLETE", &missing)]
    );
    let bare = |files: &mut BTreeMap<&str, String>| {
        p15(files);
        edit(
            INV,
            "build = [\"go:ex/demo::TestOk\", \"go:TestOk\", \"arch\"]",
            "build = [\"go\"]",
        )(files);
    };
    let other = Demo::new("p15-bare", false, bare);
    let args = [&WITH_PASS[..], &["--evidence", "go=out/broken.jsonl"]].concat();
    let report = other.check(&args).report(2);
    assert_eq!(
        report["obligations"][1]["missing"],
        json!([{"code": "not_executed", "id": "go:ex/demo"}])
    );
    assert_eq!(
        report["counts"],
        json!({"passed": 2, "failed": 0, "skipped": 1})
    );

    // Malformed native output, in each format.
    write(
        &demo.dir.join("out/doctype.xml"),
        // Well-formed, with a DOCTYPE after the XML declaration.
        &junit("").replacen("?>\n", "?>\n<!DOCTYPE testsuites>\n", 1),
    );
    write(
        &demo.dir.join("out/text.jsonl"),
        &format!("FAIL\tex/demo [build failed]\n{GO_PASS}"),
    );
    write(
        &demo.dir.join("out/partial.json"),
        &lens(true, "PASS").replace(",\"gating\":true", ""),
    );
    for spec in [
        "unit=out/doctype.xml",
        "go=out/text.jsonl",
        "arch=out/partial.json",
        "unit=out/go.jsonl",
        "arch=out/pass.xml",
    ] {
        let reason = demo.check(&["--evidence", spec]).config_error();
        assert_eq!(reason, "an evidence input is malformed", "{spec}");
    }

    // A case of a `cratelens-v2` check cannot be cited or required.
    let cited = |files: &mut BTreeMap<&str, String>| {
        p15(files);
        edit(INV, "\"arch\"]", "\"arch:x\"]")(files);
    };
    let reason = fault("p15-case", cited, "invariants/INV-001.toml");
    assert!(
        reason.ends_with(": a check-list entry names a case of a cratelens-v2 check"),
        "{reason}"
    );
    let required = |files: &mut BTreeMap<&str, String>| {
        p15(files);
        edit(
            PROJECT,
            "format = \"cratelens-v2\"\n",
            "format = \"cratelens-v2\"\nrequired_ids = []\n",
        )(files);
    };
    let reason = fault("p15-required", required, "keelume.toml");
    assert_eq!(
        reason,
        "keelume.toml: a cratelens-v2 check has required_ids"
    );
    let named = edit(PROJECT, "[checks.unit]", "[checks.receipt]");
    let reason = fault("check-receipt", named, "keelume.toml");
    assert_eq!(reason, "keelume.toml: a check is named receipt");
}

const INV2: &str = ".keelume/invariants/INV-002.toml";
const DEC3: &str = ".keelume/decisions/DEC-0003.toml";

/// INV-002 in `status` at `revision`, citing `unit:demo::ok`.
fn second(status: &str, revision: u32) -> String {
    format!(
        "schema_version = 1\nid = \"INV-002\"\nrevision = {revision}\n\
         title = \"Demo requests are logged\"\nstatus = \"{status}\"\n\
         authority = \"demo owners\"\nbeneficiaries = [\"demo users\"]\n\
         statement = \"Every demo request is logged.\"\n\n\
         [surface_checks]\napi = [\"unit:demo::ok\"]\n"
    )
}

/// A receipt of `unit` for another tree than the fixture's, which credits nothing.
fn foreign() -> Value {
    receipt(&"0".repeat(40), &"0".repeat(40))
}

/// P16's `B`: Waived, with an active INV-002 and a receipt committed.
fn p16(files: &mut BTreeMap<&str, String>) {
    files.insert(INV2, second("active", 1));
    files.insert(STORED, foreign().to_string());
}

/// A change to the head side in the fixture's work tree.
type Change = fn(&Demo);

/// Writes `text` to the workspace-relative `path` in the fixture's work tree.
fn put(demo: &Demo, path: &str, text: &str) {
    write(&demo.dir.join(path), text);
}

/// P16 with `B` varied and the head side's root changed in the work tree: the report of
/// `check` with `pass`, which exits with `code`.
fn guarded(
    name: &str,
    vary: impl FnOnce(&mut BTreeMap<&str, String>),
    change: impl FnOnce(&Demo),
    code: i32,
) -> Value {
    let demo = Demo::new(name, true, |files| {
        p16(files);
        vary(files);
    });
    change(&demo);
    demo.check(&[&AS_OF[..], &WITH_PASS].concat()).report(code)
}

#[test]
fn p16_an_invariant_changed_beyond_its_exceptions_needs_a_live_amend_of_its_bound_digest() {
    // C: P06's `H`, its amend's digest taken without EXC-001; another decision on the amend
    // than a `withdraw` leaves it live.
    let approved = |demo: &Demo| {
        let approve = ruling("DEC-0003", "approve", "DEC-0002", None, &"0".repeat(64));
        put(demo, DEC3, &approve);
    };
    for (name, more) in [("p16", None), ("p16-approved", Some(approved))] {
        let report = guarded(
            name,
            |_| {},
            |demo| {
                let digest = bound(demo, INV, &raised());
                put(demo, INV, &raised());
                put(demo, DEC2, &amend(2, &digest));
                more.into_iter().for_each(|more| more(demo));
            },
            0,
        );
        assert_eq!(report["verdict"], "PASS", "{name}");
        let changes = report["governance_changes"].as_array().unwrap();
        let modified = json!({"id": "INV-001", "change": "modified"});
        assert!(changes.contains(&modified), "{name}: {changes:?}");
    }

    // N: no amend, or a stale one: binding the digest with EXC-001, the base side's, or the
    // base revision, or withdrawn.
    let cases: [(&str, Change); 5] = [
        ("p16-none", |_| {}),
        ("p16-exceptions", |demo| {
            put(demo, INV, &raised());
            put(demo, DEC2, &amend(2, &printed(demo, "INV-001")));
        }),
        ("p16-base", |demo| {
            let digest = bound(demo, INV, &demo_files(true)[INV]);
            put(demo, DEC2, &amend(2, &digest));
        }),
        ("p16-revision", |demo| {
            let digest = bound(demo, INV, &raised());
            put(demo, DEC2, &amend(1, &digest));
        }),
        ("p16-not-live", |demo| {
            let digest = bound(demo, INV, &raised());
            put(demo, DEC2, &amend(2, &digest));
            let withdraw = ruling("DEC-0003", "withdraw", "DEC-0002", None, &"0".repeat(64));
            put(demo, DEC3, &withdraw);
        }),
    ];
    for (name, decide) in cases {
        let change = |demo: &Demo| {
            decide(demo);
            put(demo, INV, &raised());
        };
        let report = guarded(name, |_| {}, change, 1);
        let found = ["unauthorized_change INV-001"];
        assert_eq!(codes(&report, "findings"), found, "{name}");
    }

    // SPEC G2: a check list is part of the bound digest, though its edit keeps the revision
    // (STORE-05), so the amend binds the same revision.
    let listed = || demo_files(true)[INV].replace("[\"unit:demo::deny\"]", "[\"unit\"]");
    let report = guarded("p16-list-n", |_| {}, |demo| put(demo, INV, &listed()), 1);
    let found = ["unauthorized_change INV-001"];
    assert_eq!(codes(&report, "findings"), found);
    let change = |demo: &Demo| {
        let digest = bound(demo, INV, &listed());
        put(demo, INV, &listed());
        put(demo, DEC2, &amend(1, &digest));
    };
    let report = guarded("p16-list", |_| {}, change, 0);
    assert_eq!(report["findings"], json!([]));
}

#[test]
fn p16_a_deleted_or_newly_withdrawn_invariant_needs_a_live_withdraw_instead() {
    let withdraw = |id: &str| ruling(id, "withdraw", "INV-002", None, &"0".repeat(64));
    let deleted = |demo: &Demo| fs::remove_file(demo.dir.join(INV2)).expect("INV-002 is on disk");
    let withdrawn = |demo: &Demo| put(demo, INV2, &second("withdrawn", 2));
    // C: deleting INV-002, or withdrawing it, with a live `withdraw`.
    let report = guarded(
        "p16-deleted",
        |_| {},
        |demo| {
            deleted(demo);
            put(demo, DEC2, &withdraw("DEC-0002"));
        },
        0,
    );
    let changes = json!([
        {"id": "DEC-0002", "change": "added"},
        {"id": "INV-002", "change": "deleted"},
    ]);
    assert_eq!(report["governance_changes"], changes);
    let change = |demo: &Demo| {
        withdrawn(demo);
        put(demo, DEC2, &withdraw("DEC-0002"));
    };
    let report = guarded("p16-withdraw", |_| {}, change, 0);
    assert_eq!(report["findings"], json!([]));

    // N: either unbacked, or withdrawn with a matching amend instead.
    let unauthorized = ["unauthorized_change INV-002"];
    let report = guarded("p16-deleted-n", |_| {}, deleted, 1);
    assert_eq!(codes(&report, "findings"), unauthorized);
    let report = guarded("p16-withdrawn-n", |_| {}, withdrawn, 1);
    assert_eq!(codes(&report, "findings"), unauthorized);
    let amended = |demo: &Demo| {
        let digest = bound(demo, INV2, &second("withdrawn", 2));
        put(
            demo,
            DEC2,
            &ruling("DEC-0002", "amend", "INV-002", Some(2), &digest),
        );
    };
    let report = guarded("p16-amended-n", |_| {}, amended, 1);
    assert_eq!(codes(&report, "findings"), unauthorized);

    // SPEC G5: a withdrawn INV-002 made active needs the amend of any other change; the
    // bound digest of an invariant without exceptions is the digest `status` prints.
    let inactive = |files: &mut BTreeMap<&str, String>| {
        files.insert(INV2, second("withdrawn", 1));
    };
    let reactivated = |demo: &Demo| put(demo, INV2, &second("active", 2));
    let report = guarded("p16-reactivated-n", inactive, reactivated, 1);
    assert_eq!(codes(&report, "findings"), unauthorized);
    let change = |demo: &Demo| {
        reactivated(demo);
        let digest = printed(demo, "INV-002");
        put(
            demo,
            DEC2,
            &ruling("DEC-0002", "amend", "INV-002", Some(2), &digest),
        );
    };
    let report = guarded("p16-reactivated", inactive, change, 0);
    assert_eq!(report["verdict"], "PASS");
    // An invariant withdrawn on both sides needs an amend for a change, not its earlier
    // `withdraw`.
    let retired = |files: &mut BTreeMap<&str, String>| {
        files.insert(INV2, second("withdrawn", 1));
        files.insert(DEC2, withdraw("DEC-0002"));
    };
    let retitled = || second("withdrawn", 2).replace("are logged", "are kept");
    let report = guarded(
        "p16-retired-n",
        retired,
        |demo| put(demo, INV2, &retitled()),
        1,
    );
    assert_eq!(codes(&report, "findings"), unauthorized);
    let change = |demo: &Demo| {
        put(demo, INV2, &retitled());
        let digest = printed(demo, "INV-002");
        put(
            demo,
            DEC3,
            &ruling("DEC-0003", "amend", "INV-002", Some(2), &digest),
        );
    };
    let report = guarded("p16-retired", retired, change, 0);
    assert_eq!(report["findings"], json!([]));
}

#[test]
fn p16_a_changed_keelume_toml_needs_a_live_amend_of_the_project() {
    // C: `keelume.toml` edited with an amend of `demo` binding the digest `status` prints. N: no
    // amend, one binding the base side's digest, or one of another target.
    for (name, amend, code) in [
        ("p16-project", Some(("demo", false)), 0),
        ("p16-project-none", None, 1),
        ("p16-project-stale", Some(("demo", true)), 1),
        ("p16-project-target", Some(("INV-001", false)), 1),
    ] {
        let change = |demo: &Demo| {
            let base = printed(demo, "demo");
            let project =
                demo_files(true)[PROJECT].replace("output", "timeout_seconds = 60\noutput");
            put(demo, PROJECT, &project);
            let head = printed(demo, "demo");
            if let Some((target, stale)) = amend {
                let digest = if stale { base } else { head };
                put(
                    demo,
                    DEC2,
                    &ruling("DEC-0002", "amend", target, None, &digest),
                );
            }
        };
        let report = guarded(name, |_| {}, change, code);
        let found: &[&str] = match code {
            0 => &[],
            _ => &["unauthorized_change demo"],
        };
        assert_eq!(codes(&report, "findings"), found, "{name}");
        let modified = json!({"id": "demo", "change": "modified"});
        let changes = report["governance_changes"].as_array().unwrap();
        assert!(changes.contains(&modified), "{name}: {changes:?}");
    }
}

#[test]
fn p16_a_renamed_project_needs_an_amend_of_its_new_id() {
    for (target, code) in [("demo2", 0), ("demo", 1)] {
        let change = |demo: &Demo| {
            let project = demo_files(true)[PROJECT].replace("id = \"demo\"", "id = \"demo2\"");
            put(demo, PROJECT, &project);
            let digest = printed(demo, "demo2");
            let amend = ruling("DEC-0002", "amend", target, None, &digest);
            put(demo, DEC2, &amend);
        };
        let report = guarded(&format!("p16-renamed-{target}"), |_| {}, change, code);
        let found: &[&str] = match code {
            0 => &[],
            _ => &["unauthorized_change demo2"],
        };
        assert_eq!(codes(&report, "findings"), found, "{target}");
    }
}

#[test]
fn p16_decisions_and_receipts_of_the_base_side_are_never_altered() {
    // N: DEC-0001 or a receipt committed at `B`, edited or deleted, even unused.
    let approved = |files: &mut BTreeMap<&str, String>| {
        let approve = ruling("DEC-0002", "approve", "demo", None, &"0".repeat(64));
        files.insert(DEC2, approve);
    };
    let edited = |demo: &Demo| {
        let decision = decision("DEC-0001", "2027-01-02", "2027-01-31");
        put(
            demo,
            DEC,
            &decision.replace("Planned maintenance", "Planned upgrade"),
        );
    };
    let report = guarded("p16-decision", |_| {}, edited, 1);
    assert_eq!(codes(&report, "findings"), ["decision_changed DEC-0001"]);
    let gone = |demo: &Demo| fs::remove_file(demo.dir.join(DEC2)).expect("DEC-0002 is on disk");
    let report = guarded("p16-decision-deleted", approved, gone, 1);
    assert_eq!(codes(&report, "findings"), ["decision_changed DEC-0002"]);
    let deleted = json!([{"id": "DEC-0002", "change": "deleted"}]);
    assert_eq!(report["governance_changes"], deleted);

    let changed = "evidence_changed EV-0123456789ab";
    let edited = |demo: &Demo| {
        let mut receipt = foreign();
        receipt["commit_sha"] = json!("1".repeat(40));
        put(demo, STORED, &receipt.to_string());
    };
    let report = guarded("p16-receipt", |_| {}, edited, 1);
    assert_eq!(codes(&report, "findings"), [changed]);
    let modified = json!([{"id": "EV-0123456789ab", "change": "modified"}]);
    assert_eq!(report["governance_changes"], modified);
    let gone = |demo: &Demo| fs::remove_file(demo.dir.join(STORED)).expect("it is on disk");
    let report = guarded("p16-receipt-deleted", |_| {}, gone, 1);
    assert_eq!(codes(&report, "findings"), [changed]);
    let deleted = json!([{"id": "EV-0123456789ab", "change": "deleted"}]);
    assert_eq!(report["governance_changes"], deleted);

    // C: a receipt in another layout, with CRLF line endings, is no change (SPEC G8).
    let laid_out = |demo: &Demo| {
        let text = serde_json::to_string_pretty(&foreign()).expect("JSON");
        put(demo, STORED, &text.replace('\n', "\r\n"));
    };
    let report = guarded("p16-receipt-layout", |_| {}, laid_out, 0);
    assert_eq!(report["governance_changes"], json!([]));
}

#[test]
fn exception_edits_and_additions_need_no_decision() {
    // SPEC G3: INV-001 changed only in its `[[exceptions]]`.
    let reworded = |demo: &Demo| {
        let text = demo_files(true)[INV].replace("Planned maintenance", "Planned upgrade");
        put(demo, INV, &text);
    };
    let report = guarded("guard-exceptions", |_| {}, reworded, 0);
    let modified = json!([{"id": "INV-001", "change": "modified"}]);
    assert_eq!(report["governance_changes"], modified);
    assert_eq!(report["findings"], json!([]));

    // SPEC G6: an INV, a DEC and an EV added.
    let added = |demo: &Demo| {
        let third = second("active", 1).replace("INV-002", "INV-003");
        put(demo, ".keelume/invariants/INV-003.toml", &third);
        let approve = ruling("DEC-0002", "approve", "demo", None, &"0".repeat(64));
        put(demo, DEC2, &approve);
        let mut receipt = foreign();
        receipt["id"] = json!("EV-00000000000a");
        put(
            demo,
            ".keelume/evidence/EV-00000000000a.json",
            &receipt.to_string(),
        );
    };
    let report = guarded("guard-added", |_| {}, added, 0);
    let changes = json!([
        {"id": "DEC-0002", "change": "added"},
        {"id": "EV-00000000000a", "change": "added"},
        {"id": "INV-003", "change": "added"},
    ]);
    assert_eq!(report["governance_changes"], changes);
    assert_eq!(report["findings"], json!([]));
}

/// Why `--run` refuses a head, which names no ref.
const UNCLEAN: &str = "--run needs the work tree or a clean checked-out HEAD";

/// `check --base B --format json --as-of 2027-01-15 --run` with more arguments.
fn with_run(demo: &Demo, more: &[&str]) -> Run {
    demo.check(&[&AS_OF[..], &["--run"], more].concat())
}

/// Takes what `emit.py` noted of its runs, one line each, which leaves none noted.
fn taken(demo: &Demo) -> String {
    let path = demo.dir.join("out/runs");
    let noted = fs::read_to_string(&path).unwrap_or_default();
    let _ = fs::remove_file(&path);
    // Python writes text with CRLF line endings on Windows.
    noted.replace("\r\n", "\n")
}

/// Rewrites `emit.py` on disk to run `body` once it noted its run.
fn reemit(demo: &Demo, body: &str) {
    write(&demo.dir.join("emit.py"), &emit(body));
}

/// The `--format markdown` report of the fixture with `pass`.
fn markdown_with_pass(demo: &Demo) -> String {
    let args = [&CHECK[..3], &["--format", "markdown"], &AS_OF, &WITH_PASS].concat();
    let run = demo.keelume(&args);
    assert_eq!((run.code, run.stderr.as_str()), (0, ""), "{run:?}");
    run.stdout
}

/// A file of a report directory.
fn reported(dir: &Path, name: &str) -> String {
    fs::read_to_string(dir.join(name)).expect("the report directory holds the file")
}

/// Why a report file or a receipt is not written (GEN-02).
const UNWRITTEN: &str = "a report file or a receipt cannot be written";

/// The names of the files in the `evidence/` directory of the root at `root`, sorted, none
/// without that directory.
fn receipts(root: &Path) -> Vec<String> {
    let entries = fs::read_dir(root.join("evidence")).into_iter().flatten();
    let mut names: Vec<String> = entries
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

#[test]
fn p11_run_runs_each_named_check_once_and_writes_the_reports() {
    let demo = Demo::new("p11", false, |_| {});
    // The run's output counts as the same bytes given by `--evidence` (R1.1), compared before
    // the run leaves its receipt.
    let supplied = demo.check(&[&AS_OF[..], &WITH_PASS].concat());
    let markdown = markdown_with_pass(&demo);
    let run = with_run(&demo, &["--report-dir", "out/r"]);
    let report = run.report(0);
    assert_eq!(taken(&demo), "emit.py\n");
    assert_eq!(run.stdout, supplied.stdout);
    assert_eq!(
        report["counts"],
        json!({"passed": 2, "failed": 0, "skipped": 0})
    );
    for obligation in report["obligations"].as_array().unwrap() {
        assert_eq!(obligation["evidence_method"], "direct");
        assert_eq!(obligation["evidence"], json!([PASS_SHA256]));
    }
    // R2.13: the `--format json` and `--format markdown` texts, in a directory created.
    let dir = demo.dir.join("out/r");
    assert_eq!(reported(&dir, "keelume-report.json"), run.stdout);
    assert_eq!(reported(&dir, "keelume-report.md"), markdown);
    // From now on the head side holds the run's receipt, of those bytes.
    assert_eq!(receipts(&demo.dir.join(".keelume")).len(), 1);
    let supplied = demo.check(&[&AS_OF[..], &WITH_PASS].concat());
    let markdown = markdown_with_pass(&demo);

    // T1b: started in `src/`, the command still runs at the top, and the report directory is
    // relative to the current directory.
    let args = [
        &CHECK[..],
        &AS_OF,
        &["--run", "--report-dir", "../out/t1b/nested"],
    ]
    .concat();
    let from_src = demo.scratch.keelume(&demo.dir.join("src"), &args, &[]);
    assert_eq!(from_src.stdout, supplied.stdout);
    assert_eq!(taken(&demo), "emit.py\n");
    let dir = demo.dir.join("out/t1b/nested");
    assert_eq!(reported(&dir, "keelume-report.json"), supplied.stdout);

    // Without `--run`, stdout follows `--format` and the files do not.
    let more = ["--report-dir", "out/r"];
    let args = [
        &CHECK[..3],
        &["--format", "text"],
        &AS_OF,
        &WITH_PASS,
        &more,
    ]
    .concat();
    let text = demo.keelume(&args);
    assert_eq!((text.code, text.stderr.as_str()), (0, ""), "{text:?}");
    assert!(!text.stdout.starts_with('{') && text.stdout != markdown);
    let dir = demo.dir.join("out/r");
    assert_eq!(reported(&dir, "keelume-report.json"), supplied.stdout);
    assert_eq!(reported(&dir, "keelume-report.md"), markdown);
    assert_eq!(taken(&demo), "");

    // R2.14: exit 3 writes no report, and a directory that cannot be written is exit 3.
    let refused = with_run(&demo, &["--head", "B", "--report-dir", "out/none"]);
    assert_eq!(refused.config_error(), UNCLEAN);
    assert!(fs::metadata(demo.dir.join("out/none")).is_err());
    let more = ["--report-dir", "out/pass.xml"];
    let reason = demo.check(&[&AS_OF[..], &WITH_PASS, &more].concat());
    assert_eq!(reason.config_error(), UNWRITTEN);

    // R1.7: Waived, nothing runs.
    let waived = Demo::new("p11-waived", true, |_| {});
    let report = with_run(&waived, &[]).report(0);
    for obligation in report["obligations"].as_array().unwrap() {
        assert_eq!(obligation["evidence_method"], "none");
    }
    assert_eq!(taken(&waived), "");
}

/// The receipt that a run of `unit` writes for the cases of `out/pass.xml`: pretty JSON with a
/// final newline, its fields in the order of REQUIREMENTS.md.
const PASS_RECEIPT: &str = r#"{
  "schema_version": 1,
  "id": "<id>",
  "check_id": "unit",
  "check_digest": "<check_digest>",
  "tree_sha": "<tree>",
  "execution_env": {
    "os": "<os>",
    "arch": "<arch>"
  },
  "raw_sha256": "<raw>",
  "commit_sha": "<commit>",
  "counts": {
    "passed": 2,
    "failed": 0,
    "skipped": 0
  },
  "results": [
    {
      "id": "demo::ok",
      "outcome": "pass"
    },
    {
      "id": "demo::deny",
      "outcome": "pass"
    }
  ]
}
"#;

/// The ID that STORE-04 gives a receipt of `unit` for the tree `tree` and the raw output `raw`
/// on this host, computed apart from Keelume: Python's `hashlib` over the compact JSON array of
/// its `check_id`, `check_digest`, `tree_sha`, `execution_env` and `raw_sha256`.
fn receipt_id(demo: &Demo, tree: &str, raw: &str) -> String {
    let script = "import hashlib, json, sys\n\
        check, digest, tree, os, arch, raw = sys.argv[1:]\n\
        named = [check, digest, tree, {\"os\": os, \"arch\": arch}, raw]\n\
        text = json.dumps(named, separators=(\",\", \":\"))\n\
        print(hashlib.sha256(text.encode()).hexdigest()[:12])\n";
    let (os, arch) = (env::consts::OS, env::consts::ARCH);
    let output = demo
        .scratch
        .command("python3", &demo.dir)
        .args(["-c", script, "unit", UNIT_DIGEST, tree, os, arch, raw])
        .output()
        .expect("python3 starts");
    assert!(output.status.success(), "{output:?}");
    let hex = String::from_utf8(output.stdout).expect("Python prints UTF-8");
    format!("EV-{}", hex.trim())
}

#[test]
fn p11_a_clean_run_writes_one_receipt_named_per_store_04_that_reruns_keep() {
    let demo = Demo::new("p11-receipt", false, |_| {});
    let root = demo.dir.join(".keelume");
    let report = with_run(&demo, &[]).report(0);
    assert_eq!(taken(&demo), "emit.py\n");
    let tree = report["tree_sha"].as_str().unwrap();
    let commit = demo.scratch.git(&demo.dir, &["rev-parse", "HEAD"]);
    let id = receipt_id(&demo, tree, PASS_SHA256);
    assert_eq!(receipts(&root), [format!("{id}.json")]);
    let path = root.join("evidence").join(format!("{id}.json"));
    let text = fs::read_to_string(&path).unwrap();
    let expected = PASS_RECEIPT
        .replace("<id>", &id)
        .replace("<check_digest>", UNIT_DIGEST)
        .replace("<tree>", tree)
        .replace("<os>", env::consts::OS)
        .replace("<arch>", env::consts::ARCH)
        .replace("<raw>", PASS_SHA256)
        .replace("<commit>", commit.trim());
    assert_eq!(text, expected);
    // The lock that guarded the write stays, empty.
    let lock = fs::metadata(root.join(".keelume.lock")).expect("the lock file stays");
    assert!(lock.is_file() && lock.len() == 0);

    // A rerun keeps the receipt as it is, though it was edited by hand to other counts in
    // another layout, which still decodes.
    let mut edited: Value = serde_json::from_str(&text).unwrap();
    edited["counts"]["passed"] = json!(9);
    let edited = edited.to_string();
    for kept in [&text, &edited] {
        write(&path, kept);
        assert_eq!(with_run(&demo, &[]).report(0)["verdict"], "PASS");
        assert_eq!(taken(&demo), "emit.py\n");
        assert_eq!(receipts(&root), [format!("{id}.json")]);
        assert_eq!(&fs::read_to_string(&path).unwrap(), kept);
    }
    assert_eq!(fs::metadata(root.join(".keelume.lock")).unwrap().len(), 0);
}

#[test]
fn p11_a_root_locked_elsewhere_is_a_configuration_error_after_10_s() {
    let demo = Demo::new("p11-lock", false, |_| {});
    let root = demo.dir.join(".keelume");
    let lock = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(root.join(".keelume.lock"))
        .expect("the lock file opens");
    lock.lock().expect("the test takes the lock");
    // Another thread of the test process holds it until it is told to let go.
    let (release, held) = mpsc::channel::<()>();
    let holder = thread::spawn(move || {
        let _ = held.recv();
        drop(lock);
    });
    // Readers never take the lock, nor does a run that leaves no receipt: one of a work tree
    // that is not clean writes its report files at once.
    assert_eq!(demo.check(&AS_OF).report(2)["verdict"], "INCOMPLETE");
    status(&demo, &["--format", "json"]).report(0);
    let source = demo.dir.join("src/a.rs");
    write(&source, "pub fn a() {}\n");
    let report = with_run(&demo, &["--report-dir", "out/dirty"]).report(0);
    assert_eq!(report["verdict"], "PASS");
    assert_eq!(taken(&demo), "emit.py\n");
    assert!(fs::metadata(demo.dir.join("out/dirty/keelume-report.json")).is_ok());
    demo.scratch
        .git(&demo.dir, &["checkout", "-q", "--", "src/a.rs"]);
    assert_eq!(receipts(&root), Vec::<String>::new());

    // A clean run waits 10 s for the lock, then exits 3 having written nothing.
    let start = Instant::now();
    let locked = with_run(&demo, &["--report-dir", "out/r"]);
    let elapsed = start.elapsed();
    release.send(()).expect("the holder waits");
    holder.join().expect("the holder lets go");
    assert_eq!(locked.config_error(), "the governance root is locked");
    assert_eq!(taken(&demo), "emit.py\n");
    assert_eq!(receipts(&root), Vec::<String>::new());
    assert!(fs::metadata(demo.dir.join("out/r")).is_err());
    // Once it is free, the run writes both. The locked run took that long and its wait, which
    // is 10 s and under 12 s on a host of any speed.
    let start = Instant::now();
    assert_eq!(with_run(&demo, &["--report-dir", "out/r"]).code, 0);
    let free = start.elapsed();
    assert!(elapsed >= Duration::from_secs(10), "{elapsed:?}");
    assert!(elapsed < free + Duration::from_secs(12), "{elapsed:?}");
    assert_eq!(receipts(&root).len(), 1);
    assert!(fs::metadata(demo.dir.join("out/r/keelume-report.md")).is_ok());
}

#[test]
fn a_root_that_cannot_take_a_receipt_is_a_configuration_error_writing_nothing() {
    let demo = Demo::new("receipt-unwritable", false, |_| {});
    let root = demo.dir.join(".keelume");
    let unwritable = "the governance root cannot be written";
    // A lock file that cannot be opened.
    fs::create_dir_all(root.join(".keelume.lock")).unwrap();
    let reason = with_run(&demo, &["--report-dir", "out/r"]).config_error();
    assert_eq!(reason, unwritable);
    assert!(fs::metadata(demo.dir.join("out/r")).is_err());
    fs::remove_dir(root.join(".keelume.lock")).unwrap();
    // An `evidence` that is not a directory: no report file is written either, nor is one
    // left under a temporary name.
    write(&root.join("evidence"), "");
    let reason = with_run(&demo, &["--report-dir", "out/r"]).config_error();
    assert_eq!(reason, UNWRITTEN);
    assert_eq!(fs::read_dir(demo.dir.join("out/r")).unwrap().count(), 0);
    fs::remove_file(root.join("evidence")).unwrap();
    // A report directory that cannot be written leaves no receipt, nor its temporary file.
    let reason = with_run(&demo, &["--report-dir", "out/pass.xml"]).config_error();
    assert_eq!(reason, UNWRITTEN);
    assert_eq!(receipts(&root), Vec::<String>::new());
    // Nor does a report file whose name a directory holds: the other one is not left alone.
    fs::create_dir_all(demo.dir.join("out/held/keelume-report.json")).unwrap();
    let reason = with_run(&demo, &["--report-dir", "out/held"]).config_error();
    assert_eq!(reason, UNWRITTEN);
    assert_eq!(fs::read_dir(demo.dir.join("out/held")).unwrap().count(), 1);
    assert_eq!(receipts(&root), Vec::<String>::new());
    assert_eq!(taken(&demo), "emit.py\nemit.py\nemit.py\nemit.py\n");
    assert_eq!(with_run(&demo, &[]).report(0)["verdict"], "PASS");
    assert_eq!(receipts(&root).len(), 1);
}

/// An `emit.py` body that prints a JUnit report of `demo::ok`, `demo::deny` and `count` more
/// passed cases, each of which adds about 60 bytes to the receipt, the first under a name that
/// is `pad` bytes longer.
fn many(count: usize, pad: usize) -> String {
    format!(
        "many = \"\".join(f'<testcase name=\"c{{i}}\" classname=\"demo\"/>' \
         for i in range({count}))\n\
         many = many.replace('c0\"', 'c0' + 'p' * {pad} + '\"', 1)\n\
         sys.stdout.write('<testsuites><testsuite name=\"demo\"><testcase name=\"ok\" \
         classname=\"demo\"/><testcase name=\"deny\" classname=\"demo\"/>' + many + \
         '</testsuite></testsuites>')\n"
    )
}

/// RUN-02: a receipt of exactly 4 MiB is written and read back. One a byte larger, which no
/// reader would take, is not due: the root stays readable, and that run takes no lock.
#[test]
fn a_receipt_over_4_mib_is_not_written() {
    const CASES: usize = 2_000;
    const LIMIT: u64 = 4 * 1024 * 1024;
    let demo = Demo::new("receipt-large", false, |files| {
        edit(PROJECT, "output = \"out/unit.xml\"\n", "")(files);
        files.insert("emit.py", emit(&many(CASES, 0)));
    });
    let root = demo.dir.join(".keelume");
    let sizes = || -> Vec<u64> {
        let size = |name: &String| {
            fs::metadata(root.join("evidence").join(name))
                .unwrap()
                .len()
        };
        receipts(&root).iter().map(size).collect()
    };
    let rerun = |pad: u64, note: &str| {
        write(&demo.dir.join("emit.py"), &emit(&many(CASES, pad as usize)));
        demo.scratch
            .git(&demo.dir, &["commit", "-q", "-a", "-m", note]);
        with_run(&demo, &[]).report(0)
    };
    with_run(&demo, &[]).report(0);
    // Every other field of a receipt keeps its length, so that one name sets the file's size.
    let room = LIMIT - sizes()[0];
    rerun(room, "a receipt of 4 MiB");
    assert!(
        sizes().len() == 2 && sizes().contains(&LIMIT),
        "{:?}",
        sizes()
    );
    assert_eq!(demo.check(&AS_OF).report(0)["counts"]["passed"], CASES + 2);
    // The lock file of the two receipts goes, to show that the next run does not make it.
    let lock = root.join(".keelume.lock");
    fs::remove_file(&lock).expect("the root's lock file is there");
    assert_eq!(rerun(room + 1, "a byte more")["verdict"], "PASS");
    assert_eq!(sizes().len(), 2);
    assert!(fs::metadata(&lock).is_err());
    assert_eq!(demo.check(&AS_OF).report(2)["verdict"], "INCOMPLETE");
    assert_eq!(taken(&demo), "emit.py\nemit.py\nemit.py\n");
}

#[cfg(unix)]
#[test]
fn a_run_killed_while_it_writes_a_receipt_leaves_no_receipt() {
    let demo = Demo::new("receipt-killed", false, |files| {
        edit(PROJECT, "output = \"out/unit.xml\"\n", "")(files);
        files.insert("emit.py", emit(&many(1000, 0)));
    });
    let root = demo.dir.join(".keelume");
    // The host stops Keelume once it writes past 16 blocks of 512 or 1,024 bytes, which only the
    // receipt does, as the command prints its report to a pipe: `SIGXFSZ` kills it, which leaves
    // a temporary file, or where a parent ignores that signal, the write fails and leaves none.
    let mut command = demo.scratch.command("sh", &demo.dir);
    let limited = "ulimit -c 0; ulimit -f 16; exec \"$0\" \"$@\"";
    command.args(["-c", limited, env!("CARGO_BIN_EXE_keelume")]);
    command.args([&CHECK[..], &AS_OF, &["--run"]].concat());
    let killed = command.output().expect("sh starts");
    assert_ne!(killed.status.code(), Some(0), "{killed:?}");
    let left = receipts(&root);
    assert!(left.iter().all(|name| name.ends_with(".tmp")), "{left:?}");
    // Readers never take what it left for a receipt, and the next run writes that receipt.
    assert_eq!(demo.check(&AS_OF).report(2)["verdict"], "INCOMPLETE");
    assert_eq!(with_run(&demo, &[]).report(0)["verdict"], "PASS");
    let written = receipts(&root);
    let written = written.iter().filter(|name| name.ends_with(".json"));
    assert_eq!(written.count(), 1);
    assert_eq!(demo.check(&AS_OF).report(0)["counts"]["passed"], 1002);
    assert_eq!(taken(&demo), "emit.py\nemit.py\n");
}

#[test]
fn p13_a_receipt_that_a_run_wrote_credits_without_a_run_and_is_reused_at_h2() {
    let demo = Demo::new("p13-written", false, |_| {});
    let compact = || status(&demo, &["--compact", "--format", "json"]).report(0);
    assert_eq!(compact()["pending_count"], 2);
    with_run(&demo, &[]).report(0);
    let [name] = &receipts(&demo.dir.join(".keelume"))[..] else {
        panic!("one receipt");
    };
    let id = name.strip_suffix(".json").unwrap();
    // Without `--run`, the receipt of `HEAD`'s commit credits directly, and `status` counts it.
    let method = |more: &[&str]| {
        let report = demo.check(&[&AS_OF[..], more].concat()).report(0);
        let added = json!([{"id": id, "change": "added"}]);
        assert_eq!(report["governance_changes"], added);
        for obligation in report["obligations"].as_array().unwrap() {
            assert_eq!(obligation["evidence"], json!([PASS_SHA256]));
        }
        report["obligations"][0]["evidence_method"].clone()
    };
    assert_eq!(method(&[]), "direct");
    assert_eq!(compact()["pending_count"], 0);
    // `H2` is another commit of `H`'s tree, which reads it on disk, and `H3` holds it.
    demo.scratch
        .git(&demo.dir, &["commit", "-q", "--allow-empty", "-m", "H2"]);
    assert_eq!(method(&[]), "reused");
    demo.scratch.git(&demo.dir, &["add", ".keelume/evidence"]);
    demo.scratch.git(&demo.dir, &["commit", "-q", "-m", "H3"]);
    assert_eq!(method(&["--head", "HEAD"]), "reused");
    assert_eq!(taken(&demo), "emit.py\n");
}

#[test]
fn a_run_leaves_a_receipt_only_without_a_code_on_a_clean_checkout() {
    let demo = Demo::new("receipt-clean", false, |_| {});
    let root = demo.dir.join(".keelume");
    let git = |args: &[&str]| demo.scratch.git(&demo.dir, args);
    let none = Vec::<String>::new();
    // R2.11: an entry the index hides, an unstaged edit or an untracked file leave the run
    // direct evidence, but no receipt.
    git(&["update-index", "--assume-unchanged", "src/a.rs"]);
    let report = with_run(&demo, &[]).report(2);
    assert_eq!(codes(&report, "findings"), ["hidden_index_entry src/a.rs"]);
    assert_eq!(report["obligations"][0]["evidence_method"], "direct");
    git(&["update-index", "--no-assume-unchanged", "src/a.rs"]);
    assert_eq!(receipts(&root), none);
    write(&demo.dir.join("src/a.rs"), "pub fn a() {}\n");
    assert_eq!(with_run(&demo, &[]).report(0)["verdict"], "PASS");
    git(&["checkout", "-q", "--", "src/a.rs"]);
    write(&demo.dir.join("src/n.rs"), "pub fn n() {}\n");
    assert_eq!(with_run(&demo, &[]).report(0)["verdict"], "PASS");
    fs::remove_file(demo.dir.join("src/n.rs")).unwrap();
    assert_eq!(receipts(&root), none);
    assert_eq!(taken(&demo), "emit.py\n".repeat(3));
    // The clean checkout gets one.
    assert_eq!(with_run(&demo, &[]).report(0)["verdict"], "PASS");
    assert_eq!(receipts(&root).len(), 1);

    // Each `emit.py` committed, so that the checkout is clean: a run that changes the work tree
    // or exits 1 leaves none.
    let commit = |body: &str| {
        reemit(&demo, body);
        git(&["commit", "-q", "-a", "-m", "emit"]);
    };
    commit(&format!("{COPY}open(\"src/n.rs\", \"w\").close()\n"));
    let report = with_run(&demo, &[]).report(2);
    assert_eq!(codes(&report, "findings"), ["tree_changed unit"]);
    fs::remove_file(demo.dir.join("src/n.rs")).unwrap();
    commit("sys.exit(1)\n");
    let report = with_run(&demo, &[]).report(2);
    assert_eq!(codes(&report, "findings"), ["command_failed unit"]);
    assert_eq!(receipts(&root).len(), 1);

    // R2.9: a failed case is a receipt too, which credits the failure without a run.
    commit("shutil.copy(\"out/fail.xml\", \"out/unit.xml\")\nsys.exit(100)\n");
    let failed = [
        owed("VIOLATION", &["failed_case unit:demo::ok"]),
        owed("PASS", &[]),
    ];
    assert_eq!(gaps(&with_run(&demo, &[]).report(1)), failed);
    let written = receipts(&root);
    assert_eq!(written.len(), 2);
    assert_eq!(gaps(&demo.check(&AS_OF).report(1)), failed);
    let tree = demo.check(&AS_OF).report(1)["tree_sha"].clone();
    let id = receipt_id(&demo, tree.as_str().unwrap(), FAIL_SHA256);
    let text = fs::read_to_string(root.join("evidence").join(format!("{id}.json"))).unwrap();
    let receipt: Value = serde_json::from_str(&text).unwrap();
    let counts = json!({"passed": 1, "failed": 1, "skipped": 0});
    assert_eq!(
        (&receipt["counts"], &receipt["results"][0]["outcome"]),
        (&counts, &json!("fail"))
    );
    assert_eq!(taken(&demo), "emit.py\n".repeat(4));
}

#[test]
fn p11_nothing_runs_for_another_head_or_once_the_judgment_holds_a_violation() {
    let demo = Demo::new("p11-n", false, |_| {});
    // An output that a run would delete first.
    let output = demo.dir.join("out/unit.xml");
    let stale = junit("<failure/>");
    write(&output, &stale);
    assert_eq!(with_run(&demo, &["--head", "B"]).config_error(), UNCLEAN);
    assert_eq!(fs::read_to_string(&output).unwrap(), stale);
    assert_eq!(taken(&demo), "");

    let added = BTreeMap::from([("src/.Keelume/x", "x\n".to_owned())]);
    demo.scratch
        .commit(&demo.dir, &added, "H adds a protected path");
    let report = with_run(&demo, &[]).report(2);
    assert_eq!(
        codes(&report, "findings"),
        ["protected_path src/.Keelume/x"]
    );
    let owed_both = [
        owed("INCOMPLETE", &["no_evidence unit:demo::ok"]),
        owed("INCOMPLETE", &["no_evidence unit:demo::deny"]),
    ];
    assert_eq!(gaps(&report), owed_both);
    assert_eq!(fs::read_to_string(&output).unwrap(), stale);
    assert_eq!(taken(&demo), "");
}

#[test]
fn p11_a_run_never_deletes_through_an_output_link_into_git() {
    let demo = Demo::new("p11-link", false, |_| {});
    fs::remove_dir_all(demo.dir.join("out")).expect("the outputs can be removed");
    let marker = demo.dir.join(".git/unit.xml");
    write(&marker, "kept\n");
    link(".git", &demo.dir.join("out"));
    // Git ignores the link, so the work tree stays clean: only the disk's links, which count
    // under `--run` for a commit head too, though its own tree has none, keep the run off.
    write(&demo.dir.join(".git/info/exclude"), "out\n");
    for head in ["WORKTREE", "HEAD"] {
        let reason = with_run(&demo, &["--head", head]).config_error();
        assert_eq!(reason, format!("keelume.toml: {LINK_FAULT}"), "{head}");
        assert_eq!(fs::read_to_string(&marker).unwrap(), "kept\n");
        assert!(fs::metadata(demo.dir.join(".git/runs")).is_err());
    }
    let at_head = demo.check(&[&AS_OF[..], &["--head", "HEAD"]].concat());
    assert_eq!(at_head.report(2)["verdict"], "INCOMPLETE");
    unlink(&demo.dir.join("out"));
}

#[test]
fn a_commit_head_runs_only_when_checked_out_and_clean() {
    let demo = Demo::new("run-head", false, |_| {});
    let git = |args: &[&str]| demo.scratch.git(&demo.dir, args);
    let commit = git(&["rev-parse", "HEAD"]);
    // R1.4: `HEAD` or any ref to its commit, clean but for ignored or locally ignored files.
    write(
        &demo.dir.join(".keelume-local.toml"),
        "ignore = [\"tmp\"]\n",
    );
    write(&demo.dir.join("tmp/x"), "scratch\n");
    for head in ["HEAD", commit.trim()] {
        assert_eq!(
            with_run(&demo, &["--head", head]).report(0)["verdict"],
            "PASS"
        );
        assert_eq!(taken(&demo), "emit.py\n", "{head}");
    }
    // Both leave the one receipt of that commit.
    let root = demo.dir.join(".keelume");
    let [name] = &receipts(&root)[..] else {
        panic!("one receipt");
    };
    let text = fs::read_to_string(root.join("evidence").join(name)).unwrap();
    let receipt: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(receipt["commit_sha"], commit.trim());
    // R1.3: another commit of the same tree, an unstaged edit, an untracked or staged file, or
    // an entry the index hides.
    let output = demo.dir.join("out/unit.xml");
    let stale = junit("<failure/>");
    let refused = |what: &str| {
        write(&output, &stale);
        let reason = with_run(&demo, &["--head", "HEAD"]).config_error();
        assert_eq!(reason, UNCLEAN, "{what}");
        assert_eq!(fs::read_to_string(&output).unwrap(), stale, "{what}");
        assert_eq!(taken(&demo), "", "{what}");
    };
    let twin = git(&["commit-tree", "HEAD^{tree}", "-p", "HEAD", "-m", "twin"]);
    write(&output, &stale);
    let reason = with_run(&demo, &["--head", twin.trim()]).config_error();
    assert_eq!(reason, UNCLEAN);
    assert_eq!(taken(&demo), "");
    let source = demo.dir.join("src/a.rs");
    write(&source, "pub fn a() {}\n");
    refused("unstaged");
    git(&["checkout", "-q", "--", "src/a.rs"]);
    write(&demo.dir.join("src/n.rs"), "pub fn n() {}\n");
    refused("untracked");
    git(&["add", "src/n.rs"]);
    refused("staged");
    git(&["rm", "-q", "-f", "src/n.rs"]);
    git(&["update-index", "--assume-unchanged", "src/a.rs"]);
    refused("hidden");
    git(&["update-index", "--no-assume-unchanged", "src/a.rs"]);
    // The work tree runs whatever it holds, leaving no receipt unless it is clean.
    write(&source, "pub fn a() {}\n");
    assert_eq!(with_run(&demo, &[]).report(0)["verdict"], "PASS");
    assert_eq!(taken(&demo), "emit.py\n");
    assert_eq!(receipts(&root).len(), 1);
}

/// P12's control: the fixture with `timeout_seconds = 5`.
fn p12(test: &str) -> Demo {
    let limit = edit(PROJECT, "junit\"\n", "junit\"\ntimeout_seconds = 5\n");
    Demo::new(test, false, limit)
}

/// A run ending in INCOMPLETE `code` for `unit`: the obligations stay owed and no receipt is
/// written.
fn incomplete(demo: &Demo, code: &str) {
    let root = demo.dir.join(".keelume");
    let before = receipts(&root);
    let report = with_run(demo, &[]).report(2);
    assert_eq!(codes(&report, "findings"), [format!("{code} unit")]);
    assert_eq!(report["findings"][0]["verdict"], "INCOMPLETE", "{code}");
    let owed_both = [
        owed("INCOMPLETE", &["no_evidence unit:demo::ok"]),
        owed("INCOMPLETE", &["no_evidence unit:demo::deny"]),
    ];
    assert_eq!(gaps(&report), owed_both, "{code}");
    assert_eq!(receipts(&root), before, "{code}");
}

/// An `emit.py` body that leaves a descendant holding its stdout for 8 s, 3 s past RUN-02's
/// bound, in the temp directory so that the scratch directory can go.
const LINGER: &str = "import subprocess\n\
    linger = \"import os, tempfile, time; os.chdir(tempfile.gettempdir()); time.sleep(8)\"\n\
    subprocess.Popen([sys.executable, \"-c\", linger], stdout=sys.stdout)\n";

/// An `emit.py` body that prints 5 MiB.
const LOUD: &str = "sys.stdout.write(\"x\" * (5 << 20))\n";

#[test]
fn p12_a_run_without_usable_evidence_credits_nothing() {
    let demo = p12("p12");
    assert_eq!(with_run(&demo, &[]).report(0)["verdict"], "PASS");
    assert_eq!(taken(&demo), "emit.py\n");
    // Its stderr goes nowhere, so a command that writes 1 MiB there never blocks on it.
    reemit(
        &demo,
        &format!("sys.stderr.write(\"x\" * (1 << 20))\n{COPY}"),
    );
    assert_eq!(with_run(&demo, &[]).report(0)["verdict"], "PASS");
    assert_eq!(taken(&demo), "emit.py\n");
    let empty = "open(\"out/unit.xml\", \"w\").close()\n";
    let garbled = "open(\"out/unit.xml\", \"w\").write(\"not xml\")\n";
    let cases = [
        ("command_failed", "sys.exit(1)\n".to_owned()),
        ("command_failed", format!("{COPY}sys.exit(1)\n")),
        ("command_failed", format!("{garbled}sys.exit(1)\n")),
        ("output_truncated", format!("{LOUD}{COPY}")),
        (
            "tree_changed",
            format!("{COPY}open(\"src/n.rs\", \"w\").close()\n"),
        ),
        // T10: the output a former run left is deleted before this one.
        ("not_run", String::new()),
        ("not_run", empty.to_owned()),
        ("not_run", garbled.to_owned()),
    ];
    for (code, body) in cases {
        fs::copy(demo.dir.join("out/pass.xml"), demo.dir.join("out/unit.xml")).unwrap();
        reemit(&demo, &body);
        let start = Instant::now();
        incomplete(&demo, code);
        assert!(start.elapsed() < Duration::from_secs(10), "{code}");
        assert_eq!(taken(&demo), "emit.py\n", "{code}");
        let _ = fs::remove_file(demo.dir.join("src/n.rs"));
    }

    // R2.9: a failed case outranks the nonzero exit that cargo-nextest gives it.
    reemit(
        &demo,
        "shutil.copy(\"out/fail.xml\", \"out/unit.xml\")\nsys.exit(100)\n",
    );
    let report = with_run(&demo, &[]).report(1);
    assert_eq!(report["findings"], json!([]));
    let failed = owed("VIOLATION", &["failed_case unit:demo::ok"]);
    assert_eq!(gaps(&report), [failed, owed("PASS", &[])]);

    // U2: an output that cannot be deleted leaves the command unrun.
    fs::remove_file(demo.dir.join("out/unit.xml")).unwrap();
    fs::create_dir_all(demo.dir.join("out/unit.xml/d")).unwrap();
    taken(&demo);
    incomplete(&demo, "not_run");
    assert_eq!(taken(&demo), "");
    assert!(fs::metadata(demo.dir.join("out/unit.xml/d")).is_ok_and(|m| m.is_dir()));
}

#[test]
fn p12_a_command_that_cannot_start_or_a_limit_out_of_range() {
    let missing = edit(PROJECT, "[\"python3\", \"emit.py\"]", "[\"nosuch\"]");
    let demo = Demo::new("p12-nosuch", false, missing);
    incomplete(&demo, "not_run");
    let limit = edit(PROJECT, "junit\"\n", "junit\"\ntimeout_seconds = 3601\n");
    let demo = Demo::new("p12-3601", false, limit);
    let reason = with_run(&demo, &[]).config_error();
    assert!(reason.starts_with("keelume.toml: "), "{reason}");
    assert_eq!(taken(&demo), "");
}

#[test]
fn an_empty_output_is_no_evidence_though_go_test_reads_it_as_no_cases() {
    let go = edit(PROJECT, "format = \"junit\"", "format = \"go-test\"");
    let demo = Demo::new("run-empty", false, go);
    // The same file given by `--evidence` decodes.
    write(&demo.dir.join("out/empty.jsonl"), "");
    let more = ["--evidence", "unit=out/empty.jsonl"];
    demo.check(&[&AS_OF[..], &more].concat()).report(2);
    reemit(&demo, "open(\"out/unit.xml\", \"w\").close()\n");
    incomplete(&demo, "not_run");
    assert_eq!(taken(&demo), "emit.py\n");
}

#[test]
fn p12_a_timeout_kills_the_command() {
    let demo = p12("p12-timeout");
    reemit(&demo, "import time\ntime.sleep(60)\n");
    let start = Instant::now();
    incomplete(&demo, "timeout");
    let elapsed = start.elapsed();
    assert!(elapsed >= Duration::from_secs(5), "{elapsed:?}");
    assert!(elapsed < Duration::from_secs(10), "{elapsed:?}");
}

#[test]
fn p12_a_descendant_holding_stdout_leaves_the_run_unreaped() {
    let demo = p12("p12-unreaped");
    reemit(&demo, &format!("{LINGER}{COPY}"));
    let start = Instant::now();
    incomplete(&demo, "unreaped");
    let elapsed = start.elapsed();
    assert!(elapsed >= Duration::from_secs(5), "{elapsed:?}");
    assert!(elapsed < Duration::from_secs(10), "{elapsed:?}");
    // Past 4 MiB, stdout is truncated, whoever still holds it; so is an output file, though
    // stdout stays open.
    reemit(&demo, &format!("{LINGER}{LOUD}{COPY}"));
    let start = Instant::now();
    incomplete(&demo, "output_truncated");
    let elapsed = start.elapsed();
    assert!(elapsed < Duration::from_secs(5), "{elapsed:?}");
    let large = "open(\"out/unit.xml\", \"w\").write(\"x\" * (5 << 20))\n";
    reemit(&demo, &format!("{LINGER}{large}"));
    let start = Instant::now();
    incomplete(&demo, "output_truncated");
    let elapsed = start.elapsed();
    assert!(elapsed >= Duration::from_secs(5), "{elapsed:?}");
    assert!(elapsed < Duration::from_secs(15), "{elapsed:?}");
}

#[cfg(unix)]
#[test]
fn p12_a_command_ended_by_a_signal_credits_nothing() {
    let demo = p12("p12-signal");
    reemit(
        &demo,
        "import os, signal\nos.kill(os.getpid(), signal.SIGTERM)\n",
    );
    incomplete(&demo, "signal");
    // Past 4 MiB the rest is drained, so no broken pipe ends a command that, unlike Python,
    // leaves `SIGPIPE` as it is.
    let piped = "import signal\nsignal.signal(signal.SIGPIPE, signal.SIG_DFL)\n";
    reemit(&demo, &format!("{piped}{LOUD}{COPY}"));
    incomplete(&demo, "output_truncated");
}

#[test]
fn a_command_reads_an_empty_stdin_whatever_keelume_was_given() {
    let demo = p12("t12");
    reemit(&demo, &format!("sys.stdin.read()\n{COPY}"));
    let mut command = demo
        .scratch
        .command(env!("CARGO_BIN_EXE_keelume"), &demo.dir);
    command.args([&CHECK[..], &AS_OF, &["--run"]].concat());
    command.stdin(Stdio::piped());
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut keelume = command.spawn().expect("the binary starts");
    // The test holds Keelume's stdin open until Keelume has ended.
    let held = keelume.stdin.take();
    let output = keelume.wait_with_output().expect("the binary ends");
    drop(held);
    // With that stdin, the command would wait for its end and time out.
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert_eq!(taken(&demo), "emit.py\n");
}

/// An `emit.py` body that pads `out/pass.xml` with spaces to the size in `out/size`.
const PADDED: &str = "data = open(\"out/pass.xml\", \"rb\").read()\n\
    padded = data + b\" \" * (int(open(\"out/size\").read()) - len(data))\n";

#[test]
fn evidence_of_4_mib_counts_and_one_byte_more_is_truncated() {
    // R1.12: without `output`, stdout is the evidence.
    let printed = format!("{PADDED}sys.stdout.buffer.write(padded)\n");
    let to_stdout = |files: &mut BTreeMap<&str, String>| {
        edit(PROJECT, "output = \"out/unit.xml\"\n", "")(files);
        files.insert("emit.py", emit(&printed));
    };
    let on_stdout = Demo::new("u1", false, to_stdout);
    let in_file = Demo::new("u1-file", false, |_| {});
    reemit(
        &in_file,
        &format!("{PADDED}open(\"out/unit.xml\", \"wb\").write(padded)\n"),
    );
    for demo in [&on_stdout, &in_file] {
        write(&demo.dir.join("out/size"), &(4 << 20).to_string());
        assert_eq!(with_run(demo, &[]).report(0)["verdict"], "PASS");
        // The receipt that the clean checkout of `on_stdout` got would credit the next run.
        let _ = fs::remove_dir_all(demo.dir.join(".keelume/evidence"));
        write(&demo.dir.join("out/size"), &((4 << 20) + 1).to_string());
        incomplete(demo, "output_truncated");
        assert_eq!(taken(demo), "emit.py\nemit.py\n");
    }
}

#[cfg(unix)]
#[test]
fn a_link_at_the_output_path_is_removed_and_its_target_kept() {
    let demo = Demo::new("u3", false, |_| {});
    let kept = junit("<failure/>");
    write(&demo.dir.join("out/kept.xml"), &kept);
    std::os::unix::fs::symlink("kept.xml", demo.dir.join("out/unit.xml")).unwrap();
    assert_eq!(with_run(&demo, &[]).report(0)["verdict"], "PASS");
    assert_eq!(
        fs::read_to_string(demo.dir.join("out/kept.xml")).unwrap(),
        kept
    );
    let output = fs::symlink_metadata(demo.dir.join("out/unit.xml")).unwrap();
    assert!(output.is_file());
}

/// The `emit.py` body of the run order fixture: each check, named by the last argument, copies
/// an output of its format to `out/<name>.out`.
const NAMED: &str = "name = sys.argv[-1]\n\
    shutil.copy(\"out/lens.json\" if name == \"lens\" else \"out/pass.xml\", f\"out/{name}.out\")\n";

#[test]
fn checks_run_one_at_a_time_in_byte_order_for_unwaived_obligations_only() {
    // INV-002 owes `alpha`, then `lens`, cited bare, then `Zeta`, which comes first in byte
    // order; `alpha` is declared first too. `lint` is named only by the withdrawn INV-003, and
    // `unit` only by the waived INV-001.
    let named = |files: &mut BTreeMap<&str, String>| {
        let project = files.get_mut(PROJECT).unwrap();
        for (name, format) in [
            ("alpha", "junit"),
            ("lens", "cratelens-v2"),
            ("Zeta", "junit"),
            ("lint", "junit"),
        ] {
            project.push_str(&format!(
                "\n[checks.{name}]\ncommand = [\"python3\", \"emit.py\", \"{name}\"]\n\
                 format = \"{format}\"\noutput = \"out/{name}.out\"\n"
            ));
        }
        let api = "api = [\"unit:demo::ok\"]";
        let owed = "api = [\"alpha:demo::ok\"]\nbuild = [\"lens\"]\nworker = [\"Zeta:demo::deny\"]";
        files.insert(INV2, second("active", 1).replace(api, owed));
        let withdrawn = second("withdrawn", 1).replace("INV-002", "INV-003");
        let withdrawn = withdrawn.replace(api, "api = [\"lint:demo::ok\"]");
        files.insert(".keelume/invariants/INV-003.toml", withdrawn);
        files.insert("emit.py", emit(NAMED));
        files.insert("out/lens.json", lens(true, "PASS"));
    };
    let demo = Demo::new("run-order", true, named);
    let order = "emit.py Zeta\nemit.py alpha\nemit.py lens\n";
    assert_eq!(with_run(&demo, &[]).report(0)["verdict"], "PASS");
    assert_eq!(taken(&demo), order);
    // Each run left a receipt of its own check, which credits without a run.
    assert_eq!(demo.check(&AS_OF).report(0)["verdict"], "PASS");
    // A run that holds a code leaves the other runs their receipts.
    reemit(
        &demo,
        &format!("{NAMED}sys.exit(1 if name == \"Zeta\" else 0)\n"),
    );
    demo.scratch
        .git(&demo.dir, &["commit", "-q", "-a", "-m", "Zeta fails"]);
    let report = with_run(&demo, &[]).report(2);
    assert_eq!(codes(&report, "findings"), ["command_failed Zeta"]);
    assert_eq!(receipts(&demo.dir.join(".keelume")).len(), 5);
    assert_eq!(taken(&demo), order);

    // A changed work tree voids every run, beside a run's own code.
    let exit = "sys.exit(1 if name == \"Zeta\" else 0)\n";
    reemit(
        &demo,
        &format!("{NAMED}open(\"src/n.rs\", \"w\").close()\n{exit}"),
    );
    let report = with_run(&demo, &[]).report(2);
    let found = [
        "command_failed Zeta",
        "tree_changed Zeta",
        "tree_changed alpha",
        "tree_changed lens",
    ];
    assert_eq!(codes(&report, "findings"), found);
    let owed_all = [
        owed("PASS", &[]),
        owed("PASS", &[]),
        owed("INCOMPLETE", &["no_evidence alpha:demo::ok"]),
        owed("INCOMPLETE", &["no_evidence lens"]),
        owed("INCOMPLETE", &["no_evidence Zeta:demo::deny"]),
    ];
    assert_eq!(gaps(&report), owed_all);
    assert_eq!(taken(&demo), order);
}

#[test]
fn supplied_evidence_counts_before_and_after_the_runs() {
    let demo = Demo::new("run-supplied", false, |_| {});
    // R1.13: a supplied failure is a VIOLATION, so nothing runs.
    let report = with_run(&demo, &["--evidence", "unit=out/fail.xml"]).report(1);
    assert_eq!(codes(&report, "findings"), Vec::<String>::new());
    assert_eq!(taken(&demo), "");
    // A supplied skip is judged beside the run's output, as if both were supplied before the
    // run left its receipt.
    let supplied = [
        "--evidence",
        "unit=out/skip.xml",
        "--evidence",
        "unit=out/pass.xml",
    ];
    let expected = demo.check(&[&AS_OF[..], &supplied].concat());
    let both = with_run(&demo, &["--evidence", "unit=out/skip.xml"]);
    assert_eq!((both.code, &both.stdout), (expected.code, &expected.stdout));
    assert_eq!(taken(&demo), "emit.py\n");

    // A changed work tree voids the runs' inputs only.
    reemit(&demo, &format!("{COPY}open(\"src/n.rs\", \"w\").close()\n"));
    let report = with_run(&demo, &["--evidence", "unit=out/pass.xml"]).report(2);
    assert_eq!(codes(&report, "findings"), ["tree_changed unit"]);
    assert_eq!(gaps(&report), [owed("PASS", &[]), owed("PASS", &[])]);
    assert_eq!(taken(&demo), "emit.py\n");

    // R1.14: an unconfigured checkout runs nothing.
    let bare = Demo::new("run-unconfigured", false, |files| {
        files.retain(|path, _| !path.starts_with(".keelume/"));
    });
    let report = with_run(&bare, &["--allow-unconfigured"]).report(0);
    assert_eq!(report["verdict"], "OBSERVED");
    assert_eq!(taken(&bare), "");
}

/// An `emit.py` body that rewords INV-001 of the root on disk: `KEELUME_DIR`, else `.keelume`.
const REWORD: &str = "import os\n\
    path = os.environ.get(\"KEELUME_DIR\", \".keelume\") + \"/invariants/INV-001.toml\"\n\
    text = open(path).read()\n\
    open(path, \"w\").write(text.replace(\"authorized\", \"checked\"))\n";

#[test]
fn a_run_that_changes_a_root_read_from_disk_credits_nothing() {
    let body = format!("{COPY}{REWORD}");
    let demo = Demo::new("run-policy", false, |files| {
        files.insert("emit.py", emit(&body));
    });
    let root = demo.dir.join(".keelume");
    let inv = demo.dir.join(INV);
    let original = demo_files(false)[INV].clone();
    // The product tree stays clean, yet the run leaves no receipt.
    let report = with_run(&demo, &[]).report(2);
    assert_eq!(codes(&report, "findings"), ["policy_changed unit"]);
    assert_eq!(receipts(&root), Vec::<String>::new());
    write(&inv, &original);
    // A commit head reads the in-repo root from its commit, whatever a run writes on disk, and
    // its receipt goes to the root on disk.
    let report = with_run(&demo, &["--head", "HEAD"]).report(0);
    assert_eq!(report["verdict"], "PASS");
    assert_eq!(receipts(&root).len(), 1);
    write(&inv, &original);
    // A root that no longer decodes has changed too.
    reemit(
        &demo,
        &format!("{COPY}open(\"{INV}\", \"w\").write(\"x\")\n"),
    );
    let report = with_run(&demo, &[]).report(2);
    assert_eq!(codes(&report, "findings"), ["policy_changed unit"]);
    write(&inv, &original);
    // A run that changes both reports both.
    reemit(
        &demo,
        &format!("{COPY}{REWORD}open(\"src/n.rs\", \"w\").close()\n"),
    );
    let report = with_run(&demo, &[]).report(2);
    let both = ["policy_changed unit", "tree_changed unit"];
    assert_eq!(codes(&report, "findings"), both);
    write(&inv, &original);

    // An external root is read from disk, for a commit head too.
    let external = Demo::new("run-policy-external", false, |files| {
        files.retain(|path, _| !path.starts_with(".keelume/"));
        files.insert("emit.py", emit(&body));
    });
    let root = external_root(&external);
    let args = [&CHECK[..], &AS_OF, &["--run", "--head", "HEAD"]].concat();
    let environment = [("KEELUME_DIR", root.as_path())];
    let run = external.scratch.keelume(&external.dir, &args, &environment);
    assert_eq!(codes(&run.report(2), "findings"), ["policy_changed unit"]);
    assert_eq!(receipts(&root), Vec::<String>::new());
}

/// The root of the fixture committed in another Git work tree, as `root/` of the scratch
/// repository `governance`, for a demo without `.keelume/`.
fn external_root(demo: &Demo) -> PathBuf {
    let governance = demo.scratch.repo("governance");
    let mut root_files = BTreeMap::new();
    for (path, text) in demo_files(false) {
        if let Some(path) = path.strip_prefix(".keelume/") {
            root_files.insert(path, text);
        }
    }
    let root = governance.join("root");
    demo.scratch.commit(&root, &root_files, "root");
    root
}

#[test]
fn runs_at_once_in_two_work_trees_keep_every_receipt_of_their_external_root() {
    let demo = Demo::new("receipt-external", false, |files| {
        files.retain(|path, _| !path.starts_with(".keelume/"));
    });
    let root = external_root(&demo);
    let environment = [("KEELUME_DIR", root.as_path())];
    let keelume = |dir: &Path, more: &[&str]| {
        let args = [&CHECK[..], &AS_OF, more].concat();
        demo.scratch.keelume(dir, &args, &environment)
    };
    // The receipt and the lock go to the external root, none to the product checkout, and the
    // receipt credits without a run.
    let report = keelume(&demo.dir, &["--run"]).report(0);
    assert_eq!(report["trust_tier"], "external-governance-dir");
    assert_eq!(receipts(&root).len(), 1);
    assert_eq!(fs::metadata(root.join(".keelume.lock")).unwrap().len(), 0);
    assert!(fs::metadata(demo.dir.join(".keelume")).is_err());
    let report = keelume(&demo.dir, &[]).report(0);
    assert_eq!(report["obligations"][0]["evidence_method"], "direct");
    assert_eq!(taken(&demo), "emit.py\n");

    // A linked work tree at `B` shares the root. Each round, both run at once with an output
    // of new bytes, so that each writes a receipt of its own while the other reads the root.
    let second = demo.scratch.0.join("second");
    let path = second.to_str().unwrap();
    let add = ["worktree", "add", "-q", "--detach", path, "B"];
    demo.scratch.git(&demo.dir, &add);
    let rounds = 4;
    for round in 0..rounds {
        let mut runs = Vec::new();
        for dir in [&demo.dir, &second] {
            let output = format!("{}<!-- round {round} -->\n", junit(""));
            write(&dir.join("out/pass.xml"), &output);
            let keelume = env!("CARGO_BIN_EXE_keelume");
            let mut command = demo.scratch.command(keelume, dir);
            command.args([&CHECK[..], &AS_OF, &["--run"]].concat());
            command.env("KEELUME_DIR", &root);
            command.stdout(Stdio::piped()).stderr(Stdio::piped());
            runs.push(command.spawn().expect("the binary starts"));
        }
        for run in runs {
            let output = run.wait_with_output().expect("the binary ends");
            assert_eq!(output.status.code(), Some(0), "{round}: {output:?}");
            assert!(output.stderr.is_empty(), "{round}: {output:?}");
        }
    }
    // Every receipt persists and decodes, and no temporary file remains.
    let names = receipts(&root);
    assert_eq!(names.len(), 1 + 2 * rounds, "{names:?}");
    let mut trees = std::collections::BTreeSet::new();
    for name in names {
        let text = fs::read_to_string(root.join("evidence").join(&name)).unwrap();
        let receipt: Value = serde_json::from_str(&text).expect("the receipt decodes");
        assert_eq!(format!("{}.json", receipt["id"].as_str().unwrap()), name);
        trees.insert(receipt["tree_sha"].as_str().unwrap().to_owned());
    }
    assert_eq!(trees.len(), 2);
    let report = keelume(&second, &[]).report(0);
    assert_eq!(report["obligations"][0]["evidence_method"], "direct");
}

#[test]
fn p11_nothing_runs_for_a_failed_case_that_a_worse_gap_beside_it_outranks() {
    let two = "api = [\"unit:demo::ok\"]\nworker = [\"unit:demo::deny\"]\n";
    let one = "api = [\"unit:demo::ok\", \"unit:demo::deny\"]\n";
    let demo = Demo::new("p11-outranked", false, |files| {
        edit(INV, two, one)(files);
        let both = "<testcase name=\"deny\" classname=\"demo\"/>";
        let skipped = "<testcase name=\"deny\" classname=\"demo\"><skipped/></testcase>";
        let mixed = junit("<failure/>").replace(both, skipped);
        files.insert("out/mixed.xml", mixed);
    });
    // The one obligation is INCOMPLETE, yet it holds a failed case, a VIOLATION.
    let output = demo.dir.join("out/unit.xml");
    let stale = junit("");
    write(&output, &stale);
    let report = with_run(&demo, &["--evidence", "unit=out/mixed.xml"]).report(2);
    let kept = ["not_executed unit:demo::deny", "failed_case unit:demo::ok"];
    assert_eq!(gaps(&report), [owed("INCOMPLETE", &kept)]);
    assert_eq!(fs::read_to_string(&output).unwrap(), stale);
    assert_eq!(taken(&demo), "");
    assert_eq!(receipts(&demo.dir.join(".keelume")), Vec::<String>::new());
}

/// An `emit.py` body that leaves a named pipe as the output. A descendant lets a reader of the
/// pipe go after 10 s, so that reading it fails a test where it would hang one.
#[cfg(unix)]
const PIPE: &str = "import os, subprocess\nos.mkfifo(\"out/unit.xml\")\n\
    hold = \"import os, time; os.open('out/unit.xml', os.O_RDWR); time.sleep(10)\"\n\
    subprocess.Popen([sys.executable, \"-c\", hold], stdout=subprocess.DEVNULL)\n";

#[cfg(unix)]
#[test]
fn an_output_that_is_no_regular_file_is_no_evidence_and_is_never_opened() {
    let demo = p12("run-pipe");
    reemit(&demo, PIPE);
    let start = Instant::now();
    incomplete(&demo, "not_run");
    let elapsed = start.elapsed();
    assert!(elapsed < Duration::from_secs(8), "{elapsed:?}");
}

/// RUN-01: where a regular file stands for the directory of an `output`, there is no output
/// to delete, so the command runs on every host; here it makes that directory.
#[test]
fn an_output_under_a_regular_file_is_absent_and_the_command_runs() {
    let body = "import os\nos.remove(\"out/dir\")\nos.mkdir(\"out/dir\")\n\
        shutil.copy(\"out/pass.xml\", \"out/dir/unit.xml\")\n";
    let demo = Demo::new("output-under-file", false, |files| {
        edit(PROJECT, "out/unit.xml", "out/dir/unit.xml")(files);
        files.insert("emit.py", emit(body));
    });
    write(&demo.dir.join("out/dir"), "a file\n");
    let report = with_run(&demo, &[]).report(0);
    assert_eq!(report["verdict"], "PASS");
    assert_eq!(taken(&demo), "emit.py\n");
}

#[test]
fn an_output_that_git_does_not_ignore_changes_the_tree() {
    let unignored = edit(
        PROJECT,
        "output = \"out/unit.xml\"",
        "output = \"src/unit.xml\"",
    );
    let demo = Demo::new("run-unignored", false, unignored);
    let copy = "shutil.copy(\"out/pass.xml\", \"src/unit.xml\")\n";
    reemit(&demo, copy);
    // The run leaves a file that the product tree did not hold.
    let report = with_run(&demo, &[]).report(2);
    assert_eq!(codes(&report, "findings"), ["tree_changed unit"]);
    assert_eq!(receipts(&demo.dir.join(".keelume")), Vec::<String>::new());
    // Once the tree holds the output before the run, the same bytes change nothing.
    assert_eq!(with_run(&demo, &[]).report(0)["verdict"], "PASS");
}

#[test]
fn checks_at_once_leave_whole_report_files() {
    let demo = Demo::new("report-at-once", false, |_| {});
    let alone = demo.check(&AS_OF).stdout;
    let with_pass = demo.check(&[&AS_OF[..], &WITH_PASS].concat()).stdout;
    // No receipt is due, so no lock is taken: each file is the report of one of the two.
    for round in 0..8 {
        let mut checks = Vec::new();
        for more in [&[][..], &WITH_PASS] {
            let keelume = env!("CARGO_BIN_EXE_keelume");
            let mut command = demo.scratch.command(keelume, &demo.dir);
            command.args([&CHECK[..], &AS_OF, more, &["--report-dir", "out/r"]].concat());
            command.stdout(Stdio::piped()).stderr(Stdio::piped());
            checks.push(command.spawn().expect("the binary starts"));
        }
        for check in checks {
            let output = check.wait_with_output().expect("the binary ends");
            assert!(output.stderr.is_empty(), "{round}: {output:?}");
        }
        let written = reported(&demo.dir.join("out/r"), "keelume-report.json");
        assert!(
            written == alone || written == with_pass,
            "{round}: {written}"
        );
        assert_eq!(fs::read_dir(demo.dir.join("out/r")).unwrap().count(), 2);
    }
}
