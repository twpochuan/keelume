//! Small Git checkout shared by the end-to-end tests.
use serde_json::Value;
use std::{
    env, fs,
    path::PathBuf,
    process::{self, Command, Output},
    sync::atomic::{AtomicUsize, Ordering},
};

pub(super) const CHECK: [&str; 5] = ["check", "--base", "B", "--format", "json"];
pub(super) const IMPACT: [&str; 5] = ["impact", "--base", "B", "--format", "json"];
pub(super) const PASS: [&str; 2] = ["--evidence", "unit=out/pass.xml"];
pub(super) const PROJECT: &str = ".keelume/keelume.toml";
pub(super) const INV: &str = ".keelume/invariants/INV-001.toml";

pub(super) const CONFIG: &str = r#"schema_version = 2
id = "demo"
[checks]
unit = "junit"
"#;

pub(super) const PROMISE: &str = r#"statement = "Serve authorized requests and reject all others."
[verify.api]
check = "unit"
cases = [["demo", "ok"], ["demo", "deny"]]
"#;

pub(super) fn junit(ok: &str) -> String {
    format!(
        r#"<testsuite>
  <testcase classname="demo" name="ok">{ok}</testcase>
  <testcase classname="demo" name="deny"/>
</testsuite>"#
    )
}

pub(super) struct Repo {
    pub path: PathBuf,
}

impl Repo {
    /// B is the accepted commit. Reports live under the ignored out/ directory.
    pub fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = env::temp_dir().join(format!("keelume-path-canary-{}-{n}", process::id()));
        fs::create_dir(&path).unwrap();
        let repo = Repo { path };
        repo.git(&["init", "-q"]);
        repo.write(".gitignore", "out/\n");
        repo.write(PROJECT, CONFIG);
        repo.write(INV, PROMISE);
        repo.write("out/pass.xml", &junit(""));
        repo.commit("Protect the API");
        repo.git(&["tag", "B"]);
        repo
    }

    pub(super) fn process(&self, program: &str) -> Command {
        let mut c = Command::new(program);
        c.current_dir(&self.path);
        for (key, _) in env::vars_os() {
            if key.to_string_lossy().starts_with("GIT_") {
                c.env_remove(key);
            }
        }
        c.env_remove("KEELUME_DIR")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", self.path.join("out/no-global-config"))
            .env("GIT_AUTHOR_NAME", "Keelume Test")
            .env("GIT_AUTHOR_EMAIL", "test@example.com")
            .env("GIT_COMMITTER_NAME", "Keelume Test")
            .env("GIT_COMMITTER_EMAIL", "test@example.com")
            .env("KEELUME_TEST_SECRET", "keelume-secret-canary")
            .env("USER", "keelume-user-canary")
            .env("USERNAME", "keelume-user-canary");
        c
    }

    pub fn git(&self, args: &[&str]) -> String {
        let out = self.process("git").args(args).output().unwrap();
        assert!(out.status.success(), "git {args:?}: {out:?}");
        String::from_utf8(out.stdout).unwrap().trim_end().to_owned()
    }

    pub fn write(&self, path: &str, text: &str) {
        let file = self.path.join(path);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(file, text).unwrap();
    }

    pub fn commit(&self, message: &str) -> String {
        self.git(&["add", "-A"]);
        self.git(&["commit", "-qm", message]);
        self.git(&["rev-parse", "HEAD"])
    }

    pub fn command(&self) -> Command {
        self.process(env!("CARGO_BIN_EXE_keelume"))
    }

    pub fn run(&self, code: i32, args: &[&str]) -> Output {
        Self::run_command(self.command(), code, args)
    }

    pub(super) fn run_command(mut command: Command, code: i32, args: &[&str]) -> Output {
        let out = command.args(args).output().unwrap();
        assert_eq!(out.status.code(), Some(code), "{args:?}: {out:?}");
        for stream in [&out.stdout, &out.stderr] {
            let text = std::str::from_utf8(stream).unwrap();
            for private in [
                "keelume-path-canary",
                "keelume-secret-canary",
                "keelume-user-canary",
            ] {
                assert!(!text.contains(private), "{text}");
            }
        }
        if code == 3 {
            assert!(out.stdout.is_empty());
            let diagnostic = std::str::from_utf8(&out.stderr).unwrap();
            assert!(diagnostic.starts_with("keelume: ") && diagnostic.lines().count() == 1);
        } else {
            assert!(out.stderr.is_empty());
        }
        out
    }

    pub fn json(&self, code: i32, args: &[&str]) -> Value {
        let out = self.run(code, args);
        let report: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(report["schema_version"], 3);
        report
    }

    pub fn check(&self, code: i32, extra: &[&str]) -> Value {
        self.json(code, &[&CHECK[..], extra].concat())
    }
}

impl Drop for Repo {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.path).unwrap();
    }
}
