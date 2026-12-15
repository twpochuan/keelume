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
        "[--run]",
        "[--report-dir DIR]",
        "[--plan ID | --all-plans]",
        "[--no-auto-receipts]",
        "[--evidence-map FILE]",
        "[--explain-receipt PATH]",
    ] {
        assert_eq!(stdout.matches(flag).count(), 1, "{flag}");
    }
    let unshipped = ["diff", "spike", "hotfix", "release-check", "hook"];
    for command in unshipped {
        assert!(!stdout.contains(command), "{command}");
    }
    assert_eq!(run(&["-h"]), (0, stdout, String::new()));
}

fn offline(test: &str, args: &[&str]) -> (i32, String, String) {
    let dir = std::env::temp_dir().join(format!("help-canary-{}-{test}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let result = keelume(args, |command| {
        command
            .current_dir(&dir)
            .env("PATH", "")
            .env("KEELUME_DIR", dir.join("private"))
            .env("USER", "help-canary")
            .env("USERNAME", "help-canary");
    });
    fs::remove_dir(dir).expect("help leaves the directory empty");
    assert!(!result.1.contains("help-canary"), "{args:?}");
    result
}

fn offline_help(args: &[&str]) -> String {
    let invoke = |flag| offline("usage", &[args, &[flag]].concat());
    let (code, page, stderr) = invoke("--help");
    assert_eq!((code, stderr.as_str()), (0, ""), "{args:?}");
    assert_eq!(invoke("-h"), (0, page.clone(), String::new()), "{args:?}");
    page
}

// Preserve positional order and whole option groups, including choices and repetition.
fn syntax_groups(syntax: &str) -> Vec<&str> {
    let mut groups: Vec<_> = syntax.split(" [").collect();
    groups[1..].sort_unstable();
    groups
}

#[test]
fn offline_help_matches_the_public_command_syntax() {
    let overview = offline_help(&[]);
    for target in ["<COMMAND>", "init", "check"] {
        assert!(overview.contains(&format!("keelume {target} --help")));
    }
    // Ignore the summary beside each command and collect its indented syntax.
    let commands = overview.split_once("Commands:\n").unwrap().1;
    let mut listed: Vec<String> = Vec::new();
    for line in commands.split_once("\nOptions:").unwrap().0.lines() {
        if line.starts_with("   ") {
            let row = listed.last_mut().unwrap();
            row.push(' ');
            row.push_str(line.trim());
        } else if let Some(name) = line.split_whitespace().next() {
            listed.push(name.to_owned());
        }
    }
    let syntax = include_str!("../../../docs/REQUIREMENTS.md")
        .replace("\r\n", "\n")
        .split_once("\nkeelume.toml ")
        .unwrap()
        .0
        .replace("\n  ", " ")
        .replace("--format F]", "--format text|json|markdown]")
        .replace("--evidence SPEC]", "--evidence CHECK=PATH|receipt=PATH]");
    let mut pages = Vec::new();
    for row in syntax
        .lines()
        .filter_map(|line| line.strip_prefix("keelume "))
    {
        let name = row.split_whitespace().next().unwrap();
        if name.starts_with(['(', '<']) {
            continue;
        }
        let mut usage = row.to_owned();
        if !matches!(name, "init" | "doctor") {
            usage.push_str(" [--governance-dir DIR]");
        }
        let page = offline_help(&[name]);
        let synopsis = page
            .split_once("Usage: keelume ")
            .unwrap()
            .1
            .split("\n\n")
            .next()
            .unwrap()
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        assert_eq!(syntax_groups(&synopsis), syntax_groups(&usage), "{name}");
        pages.push(synopsis);
    }
    listed.sort_unstable();
    pages.sort_unstable();
    assert_eq!(listed, pages);
    let explain = "--explain-receipt";
    for args in [
        &["check", explain][..],
        &["check", explain, "ev", explain, "ev"],
        &["status", explain, "ev"],
    ] {
        let (code, out, err) = offline("explain", args);
        assert_eq!((code, out.as_str()), (3, ""));
        assert!(err.contains("invalid arguments"), "{err}");
    }
}

#[test]
fn invalid_help_forms_report_only_the_generic_error() {
    let invocations: &[&[&str]] = &[
        &["help"],
        &["help", "check"],
        &["--help", "check"],
        &["--help", "-h"],
        &["nosuch", "-h"],
        &["review", "-h", "-h"],
        &["check", "--help", "--run"],
        &["check", "--run", "--help"],
        &["check", "--evidence", "--help"],
        &["init", "--in-repo", "-h"],
        &["decide", "amend", "--help"],
        &["impact", "HEAD", "HEAD", "-h"],
        &["status", "--help", "--format", "json"],
        &["doctor", "-h", "extra-canary"],
        &["check", "--coverage", "--coverage"],
        &["check", "--all-plans"],
        &["check", "--all-plans", "--all-plans", "--wp", "WP-001"],
        &["status", "--all-plans"],
        &["status", "--coverage"],
        &["status", "--compact", "--coverage", "--coverage"],
        &["impact", "HEAD", "HEAD", "--coverage"],
    ];
    for args in invocations {
        let expected = (3, String::new(), INVALID_ARGUMENTS.to_owned());
        assert_eq!(offline("invalid", args), expected, "{args:?}");
    }
}

#[test]
fn review_rejects_conflicting_options_and_invalid_conclusions_before_git() {
    let review = [
        "review",
        "--wp",
        "WP-001",
        "--by",
        "reader",
        "--seat",
        "maintainer",
        "--requirement-coverage",
        "pass",
        "--verification-sufficiency",
        "fail",
    ];
    for extra in [
        &["--plan", "PLAN-001"][..],
        &["--spec-only", "--candidate", "HEAD"],
        &["--candidate", "HEAD", "--spec-only"],
        &["--wp", "WP-002"],
        &["--reason", "private-canary"],
    ] {
        let args = [&review[..], extra].concat();
        assert_eq!(
            run(&args),
            (3, String::new(), INVALID_ARGUMENTS.into()),
            "{args:?}"
        );
    }
    for index in [8, 10] {
        let mut bad = review;
        bad[index] = "unverified";
        assert_eq!(run(&bad), (3, String::new(), INVALID_ARGUMENTS.into()));
    }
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
        &["check", "--quick-run"],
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
