//! Offline command-line contract of the compiled binary.

use std::{
    env,
    ffi::OsStr,
    fmt::Debug,
    fs,
    process::{self, Command, Output},
    thread,
};

fn invoke(args: &[impl AsRef<OsStr>], offline: bool) -> Output {
    let name = format!("cli-canary-{}-{:?}", process::id(), thread::current().id());
    let dir = env::temp_dir().join(name);
    fs::create_dir(&dir).unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_keelume"));
    command
        .current_dir(&dir)
        .args(args)
        .env("USER", "cli-canary")
        .env("USERNAME", "cli-canary")
        .env_remove("KEELUME_DIR");
    if offline {
        command
            .env("PATH", &dir)
            .env("KEELUME_DIR", dir.join("private"));
    } else {
        // Invalid invocations must fail before Git. A launch leaves the directory nonempty.
        command.env("GIT_TRACE", dir.join("git-started"));
    }
    let output = command.output().unwrap();
    fs::remove_dir(dir).expect("the command leaves the directory empty");
    output
}

fn page(args: &[&str]) -> String {
    let out = invoke(args, true);
    assert_eq!(out.status.code(), Some(0), "{args:?}: {out:?}");
    assert!(out.stderr.is_empty());
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(!text.contains("cli-canary"));
    text
}

fn help(args: &[&str]) -> String {
    let text = page(&[args, &["--help"]].concat());
    assert_eq!(text, page(&[args, &["-h"]].concat()));
    text
}

fn labels(page: &str) -> Vec<&str> {
    page.lines()
        .filter_map(|line| line.strip_prefix("  ")?.split_whitespace().next())
        .collect()
}

#[test]
fn offline_help_matches_the_public_command_syntax() {
    let overview = help(&[]);
    assert!(overview.contains("Usage: keelume <command> [options]"));
    assert!(overview.contains("keelume <command> --help"));
    assert!(overview.contains("--version for the version and target"));
    assert!(overview.contains(".keelume/keelume.toml"));
    assert!(overview.contains(".keelume/invariants/INV-*.toml"));
    let commands = labels(&overview);
    assert_eq!(commands, ["impact", "check"]);

    let mut public: Vec<_> = include_str!("../../../docs/REQUIREMENTS.md")
        .lines()
        .filter_map(|line| line.strip_prefix("keelume "))
        .filter(|line| line.starts_with(char::is_alphabetic))
        .collect();
    let mut actual = Vec::new();
    for command in commands {
        let page = help(&[command]);
        let usage = page
            .lines()
            .next()
            .unwrap()
            .strip_prefix("Usage: keelume ")
            .unwrap();
        assert_eq!(usage.split_whitespace().next(), Some(command));
        let flags: Vec<_> = usage
            .split_whitespace()
            .map(|s| s.trim_start_matches('['))
            .filter(|s| s.starts_with("--"))
            .collect();
        assert_eq!(labels(&page), flags);
        for (option, description) in [
            ("--head ", "Defaults to HEAD,"),
            ("--format ", "text summary (default)"),
        ] {
            assert!(page.lines().any(|line| {
                line.trim_start().starts_with(option) && line.contains(description)
            }));
        }
        actual.push(usage.to_owned());
    }
    public.sort_unstable();
    actual.sort_unstable();
    assert_eq!(actual, public);
}

#[test]
fn version_names_the_workspace_version() {
    let target = match (env::consts::OS, env::consts::ARCH) {
        ("macos", "aarch64") => "aarch64-apple-darwin",
        ("linux", "x86_64") if cfg!(target_env = "gnu") => "x86_64-unknown-linux-gnu",
        ("linux", "aarch64") if cfg!(target_env = "gnu") => "aarch64-unknown-linux-gnu",
        ("windows", "x86_64") if cfg!(target_env = "msvc") => "x86_64-pc-windows-msvc",
        _ => "unsupported",
    };
    let expected = format!("keelume {}\nTarget: {target}\n", env!("CARGO_PKG_VERSION"));
    for flag in ["--version", "-V"] {
        assert_eq!(page(&[flag]), expected);
    }
}

fn invalid(args: &[impl AsRef<OsStr> + Debug]) {
    let out = invoke(args, false);
    assert_eq!(out.status.code(), Some(3), "{args:?}");
    assert!(out.stdout.is_empty(), "{args:?}");
    assert_eq!(
        out.stderr, b"keelume: invalid arguments; see 'keelume --help'\n",
        "{args:?}"
    );
}

#[test]
fn invalid_invocations_are_configuration_errors_that_never_echo_arguments() {
    for args in [
        &[][..],
        &["private-canary"],
        &["help", "check"],
        &["--help", "extra-canary"],
        &["--version", "--help"],
        &["unknown", "-h"],
        &["check", "-h", "--help"],
        &["init"],
        &["status"],
        &["doctor"],
        &["decide"],
        &["review"],
        &["impact"],
        &["impact", "HEAD", "HEAD"],
        &["impact", "--base", "HEAD", "--evidence", "unit=private"],
        &["impact", "--base", "HEAD", "--evidence-map", "private"],
        &["check"],
        &["check", "--head", "HEAD"],
        &["check", "--base"],
        &["check", "--base", ""],
        &["check", "--base", "--help"],
    ] {
        invalid(args);
    }
    for extra in [
        &["--help"][..],
        &["--base", "HEAD"],
        &["--head", "A", "--head", "B"],
        &["--format", "json", "--format", "text"],
        &["--format", "markdown"],
        &["--run"],
        &["--compact"],
        &["--coverage"],
        &["--all-plans"],
        &["--no-auto-receipts"],
        &["--plan", "PLAN-001"],
        &["--wp", "WP-001"],
        &["--as-of", "2027-01-01"],
        &["--report-dir", "private"],
        &["--governance-dir", "private"],
        &["--explain-receipt", "private"],
        &["--evidence", "receipt=private"],
        &["--evidence", "private"],
        &["--evidence", "unit="],
        &["--evidence", "=private"],
        &["--evidence", "bad/id=private"],
        &["--evidence", "unit=private", "--evidence"],
        &[
            "--evidence",
            "unit=x",
            "--evidence-map",
            "one",
            "--evidence-map",
            "two",
        ],
    ] {
        invalid(&[&["check", "--base", "HEAD"][..], extra].concat());
    }
}

#[test]
fn a_map_without_evidence_is_rejected_before_git() {
    invalid(&[
        "check",
        "--base",
        "HEAD",
        "--evidence-map",
        "private-canary",
    ]);
}

#[cfg(any(unix, windows))]
#[test]
fn an_argument_that_is_not_unicode_is_a_configuration_error() {
    use std::ffi::OsString;
    #[cfg(unix)]
    let bad = <OsString as std::os::unix::ffi::OsStringExt>::from_vec(vec![0xff]);
    #[cfg(windows)]
    let bad = <OsString as std::os::windows::ffi::OsStringExt>::from_wide(&[0xd800]);
    invalid(&[&bad]);
    let mut args = ["check", "--base", "HEAD", "--evidence", "unit=private/"].map(OsString::from);
    args[4].push(bad);
    invalid(&args);
}
