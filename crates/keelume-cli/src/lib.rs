mod adapters;
mod paths;

use keelume_model::wire::{Finding, Report, Verdict, Version1};
use std::{
    env,
    io::{self, Write},
    process::ExitCode,
};

const HELP: &str = "Keelume - project governance checks

Usage: keelume <command>

Commands:
  doctor       Check the native platform, executable and Git installation

Options:
  -h, --help       Print help
  -V, --version    Print version";

fn output(message: &str) -> Result<(), &'static str> {
    writeln!(io::stdout().lock(), "{message}").map_err(|_| "cannot write output")
}

fn doctor() -> Result<(), &'static str> {
    let abi = if cfg!(target_env = "gnu") {
        "gnu"
    } else if cfg!(target_env = "msvc") {
        "msvc"
    } else {
        ""
    };
    let os = env::consts::OS;
    let arch = env::consts::ARCH;
    let target = keelume_core::native_target(os, arch, abi).ok_or("unsupported native platform")?;
    paths::locate_executable().map_err(|_| "cannot locate executable")?;
    let open_vcs = adapters::vcs::registry("git").ok_or("missing git adapter")?;
    let checkout = env::current_dir().map_err(|_| "cannot locate working directory")?;
    let vcs = open_vcs(&checkout);
    vcs.probe().map_err(|_| "cannot query Git")?;
    let report = Report {
        schema_version: Version1,
        policy_digest: None,
        tree_sha: None,
        counts: None,
        commit_sha: None,
        base: None,
        head: None,
        verdict: Verdict::Observed,
        findings: vec![
            Finding {
                code: "target".into(),
                message: format!("Target: {}", target.triple()),
            },
            Finding {
                code: "executable".into(),
                message: "Executable: located".into(),
            },
            Finding {
                code: "git".into(),
                message: "Git: available".into(),
            },
        ],
    };
    let renderer = adapters::render::registry("text").ok_or("missing text renderer")?;
    output(
        &renderer
            .render(&report)
            .map_err(|_| "cannot render report")?,
    )
}

pub fn run() -> ExitCode {
    let mut args = env::args_os().skip(1);
    let first = args.next().unwrap_or_else(|| "--help".into());
    let result = match (first.to_str(), args.next()) {
        (Some("--help" | "-h"), None) => output(HELP),
        (Some("--version" | "-V"), None) => output(concat!("keelume ", env!("CARGO_PKG_VERSION"))),
        (Some("doctor"), None) => doctor(),
        _ => Err("invalid arguments; see 'keelume --help'"),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            let _ = writeln!(io::stderr().lock(), "keelume: {message}");
            ExitCode::from(3)
        }
    }
}
