//! The `keelume` command line: argument dispatch and the composition root for adapters.

mod adapters;

use adapters::{render::text, vcs::git::Git};
use std::{
    env,
    io::{self, Write},
    process::ExitCode,
};

const VERSION: &str = env!("CARGO_PKG_VERSION");

const HELP: &str = "\
Keelume checks project commitments, change scope and verification evidence.

Usage: keelume <COMMAND>

Commands:
  doctor         Report the Keelume version, the native target and the Git version

Options:
  -h, --help     Print help
  -V, --version  Print version";

/// The exit status of `CONFIG_ERROR`: invalid arguments, an unusable host, or output that
/// cannot be written.
const CONFIG_ERROR: u8 = 3;

/// Runs the command line and returns the process exit status.
pub fn run() -> ExitCode {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let args: Option<Vec<&str>> = args.iter().map(|arg| arg.to_str()).collect();
    let result = match args.as_deref() {
        Some(["-h" | "--help"]) => Ok(HELP.to_owned()),
        Some(["-V" | "--version"]) => Ok(format!("keelume {VERSION}")),
        Some(["doctor"]) => doctor(),
        _ => Err("invalid arguments; see 'keelume --help'".to_owned()),
    };
    let written = result.and_then(|text| {
        writeln!(io::stdout(), "{text}").map_err(|_| "cannot write output".to_owned())
    });
    match written {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            let _ = writeln!(io::stderr(), "keelume: {message}");
            ExitCode::from(CONFIG_ERROR)
        }
    }
}

fn doctor() -> Result<String, String> {
    let target_env = if cfg!(target_env = "gnu") {
        "gnu"
    } else if cfg!(target_env = "msvc") {
        "msvc"
    } else {
        ""
    };
    keelume_core::doctor(env::consts::OS, env::consts::ARCH, target_env, &Git)
        .map(|host| text::doctor(VERSION, &host))
        .map_err(|error| error.to_string())
}
