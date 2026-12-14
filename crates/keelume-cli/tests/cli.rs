//! End-to-end checks of the compiled `keelume` binary.

use std::{
    ffi::OsStr,
    fs,
    process::{Command, Output},
};

const VERSION: &str = env!("CARGO_PKG_VERSION");
const INVALID_ARGUMENTS: &str = "keelume: invalid arguments; see 'keelume --help'\n";

const TARGET: &str = if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
    "aarch64-apple-darwin"
} else if cfg!(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_env = "gnu"
)) {
    "x86_64-unknown-linux-gnu"
} else if cfg!(all(
    target_os = "linux",
    target_arch = "aarch64",
    target_env = "gnu"
)) {
    "aarch64-unknown-linux-gnu"
} else if cfg!(all(
    target_os = "windows",
    target_arch = "x86_64",
    target_env = "msvc"
)) {
    "x86_64-pc-windows-msvc"
} else {
    "a platform without a native Keelume release"
};

/// Runs the binary and returns its exit code, stdout and stderr.
fn keelume<A: AsRef<OsStr>>(
    args: &[A],
    configure: impl FnOnce(&mut Command),
) -> (i32, String, String) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_keelume"));
    command.args(args);
    configure(&mut command);
    let Output {
        status,
        stdout,
        stderr,
    } = command.output().expect("the binary starts");
    let text = |bytes| String::from_utf8(bytes).expect("the output is UTF-8");
    (
        status.code().expect("the binary exits by itself"),
        text(stdout),
        text(stderr),
    )
}

fn run(args: &[&str]) -> (i32, String, String) {
    keelume(args, |_| {})
}

#[test]
fn help_lists_the_implemented_commands() {
    let (code, stdout, stderr) = run(&["--help"]);
    assert_eq!((code, stderr.as_str()), (0, ""));
    assert!(stdout.starts_with("Keelume checks project commitments"));
    assert!(stdout.contains("\nUsage: keelume <COMMAND>\n"));
    for command in [
        "init", "status", "check", "doctor", "impact", "review", "decide",
    ] {
        assert!(stdout.contains(&format!("\n  {command} ")), "{command}");
    }
    // Only `check` takes these flags.
    for flag in [
        " [--run] ",
        " [--report-dir DIR]\n",
        "[--no-auto-receipts]",
        "[--evidence-map FILE]",
    ] {
        assert_eq!(stdout.matches(flag).count(), 1, "{flag}");
    }
    let unshipped = ["diff", "spike", "hotfix", "release-check", "hook"];
    for command in unshipped {
        assert!(!stdout.contains(command), "{command}");
    }
    assert_eq!(run(&["-h"]), (0, stdout, String::new()));
}

#[test]
fn version_names_the_workspace_version() {
    let expected = (0, format!("keelume {VERSION}\n"), String::new());
    assert_eq!(run(&["--version"]), expected);
    assert_eq!(run(&["-V"]), expected);
}

#[test]
fn doctor_reports_the_version_the_native_target_and_git() {
    let (code, stdout, stderr) = run(&["doctor"]);
    assert_eq!((code, stderr.as_str()), (0, ""));
    let lines: Vec<&str> = stdout.lines().collect();
    let [version, target, git] = lines.as_slice() else {
        panic!("doctor prints exactly three lines, got {stdout:?}");
    };
    assert_eq!(*version, format!("Version: {VERSION}"));
    assert_eq!(*target, format!("Target: {TARGET}"));
    let number = git
        .strip_prefix("Git: ")
        .expect("the third line reports Git");
    assert!(number.starts_with(|c: char| c.is_ascii_digit()));
    assert!(number.chars().all(|c| c.is_ascii_digit() || c == '.'));
}

#[test]
fn doctor_fails_as_a_configuration_error_without_git() {
    let empty = concat!(env!("CARGO_TARGET_TMPDIR"), "/path-without-git");
    fs::create_dir_all(empty).expect("the scratch directory is writable");
    let outcome = keelume(&["doctor"], |command| {
        command.env("PATH", empty);
    });
    assert_eq!(
        outcome,
        (3, String::new(), "keelume: Git is unavailable\n".to_owned())
    );
}

#[test]
fn invalid_invocations_are_configuration_errors_that_never_echo_arguments() {
    let invocations: &[&[&str]] = &[
        &[],
        &["launch-canary"],
        &["doctor", "extra-canary"],
        &["--help", "extra-canary"],
        &["--version", "--help"],
        &["--governance-dir", "/private/canary"],
        &["DOCTOR"],
        &["impact", "HEAD"],
        &["init", "extra-canary"],
        &["init", "--in-repo", "--in-repo"],
        &["init", "--in-repo", "--governance-dir", "/private/canary"],
        &["init", "--governance-dir"],
        &["check", "extra-canary"],
        &["check", "--run", "--run"],
        &["check", "--run=yes"],
        &["check", "--no-auto-receipts", "--no-auto-receipts"],
        &["check", "--no-auto-receipts=yes"],
        &["status", "--no-auto-receipts"],
        &["impact", "HEAD", "HEAD", "--no-auto-receipts"],
        &["check", "--report-dir"],
        &["check", "--report-dir", ""],
        &["check", "--report-dir", "-canary"],
        &["check", "--report-dir", "a", "--report-dir", "b"],
        &["check", "--base"],
        &["check", "--base", "--allow-unconfigured"],
        &["check", "--base", ""],
        &["init", "--governance-dir", "-canary"],
        &["check", "--base", "HEAD", "--base", "HEAD"],
        &["check", "--format", "canary"],
        &["check", "--as-of", "2027-02-30"],
        &["check", "--as-of=2027-01-15"],
        &["check", "--compact"],
        &["check", "--evidence-map"],
        &["check", "--head", "HEAD", "--evidence-map", "canary"],
        &[
            "check",
            "--evidence-map",
            "one",
            "--evidence-map",
            "two",
            "--head",
            "HEAD",
            "--evidence",
            "unit=report.xml",
        ],
        &["check", "--evidence-map=canary"],
        &["status", "--evidence-map", "canary"],
        &["impact", "HEAD", "HEAD", "--evidence-map", "canary"],
        &["check", "--evidence"],
        &["check", "--evidence", "unit-canary"],
        &["check", "--evidence", "=out/canary.xml"],
        &["check", "--evidence", "unit="],
        &["check", "--evidence", "-canary="],
        &["check", "--evidence", "unit=x", "--evidence"],
        &["check", "--base", "--evidence", "unit=x"],
        &["check", "--format", "--evidence", "unit=x", "json"],
        &["status", "--evidence", "unit=out/canary.xml"],
        &["status", "--run"],
        &["status", "--report-dir", "x"],
        &["status", "extra-canary"],
        &["status", "--compact", "--compact"],
        &["status", "--role", "canary"],
        &["status", "--role", "Owner"],
        &["status", "--base", "HEAD"],
        &["status", "--allow-unconfigured"],
        &["status", "--format", "html"],
    ];
    for args in invocations {
        let expected = (3, String::new(), INVALID_ARGUMENTS.to_owned());
        assert_eq!(run(args), expected, "arguments: {args:?}");
    }
}

#[cfg(unix)]
#[test]
fn an_argument_that_is_not_unicode_is_a_configuration_error() {
    use std::os::unix::ffi::OsStrExt;
    let outcome = keelume(&[OsStr::from_bytes(b"\xff")], |_| {});
    assert_eq!(outcome, (3, String::new(), INVALID_ARGUMENTS.to_owned()));
    let evidence = ["check", "--evidence"].map(OsStr::new);
    let path = OsStr::from_bytes(b"unit=out/\xff.xml");
    let outcome = keelume(&[&evidence[..], &[path]].concat(), |_| {});
    assert_eq!(outcome, (3, String::new(), INVALID_ARGUMENTS.to_owned()));
}
