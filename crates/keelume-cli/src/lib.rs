//! Only explicit files and policy blobs from the two selected commits enter a comparison.

mod adapters;
mod args;
mod inputs;

use adapters::{
    render::report,
    store::{decode, files},
    vcs::git,
};
use args::{Command, Options};
use keelume_core::{evidence, impact};
use keelume_model::report::Verdict;
use std::{
    env,
    io::{self, Write},
    process::ExitCode,
};

pub fn run() -> ExitCode {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let args: Option<Vec<&str>> = args.iter().map(|arg| arg.to_str()).collect();
    let result = match args.as_deref().and_then(args::parse) {
        Some(Command::Help(text)) => Ok((text, 0)),
        Some(Command::Version) => Ok((version(), 0)),
        Some(Command::Compare(options)) => compare(options),
        None => Err("invalid arguments; see 'keelume --help'".to_owned()),
    };
    match result.and_then(|(text, code)| {
        writeln!(io::stdout(), "{text}")
            .map(|_| code)
            .map_err(|_| "cannot write output".to_owned())
    }) {
        Ok(code) => ExitCode::from(code),
        Err(message) => {
            let _ = writeln!(io::stderr(), "keelume: {message}");
            ExitCode::from(3)
        }
    }
}

fn version() -> String {
    let target_env = if cfg!(target_env = "gnu") {
        "gnu"
    } else if cfg!(target_env = "msvc") {
        "msvc"
    } else {
        ""
    };
    let target = keelume_model::triple(env::consts::OS, env::consts::ARCH, target_env)
        .unwrap_or("unsupported");
    format!("keelume {}\nTarget: {target}", env!("CARGO_PKG_VERSION"))
}

fn compare(options: Options) -> Result<(String, u8), String> {
    if env::var_os("KEELUME_DIR").is_some() {
        return Err("external policy is unsupported, unset KEELUME_DIR".into());
    }
    let base_sha = git::commit(&options.base).map_err(|e| format!("base: {e}"))?;
    let head_sha = if options.head == options.base {
        base_sha.clone()
    } else {
        git::commit(&options.head).map_err(|e| format!("head: {e}"))?
    };
    let read = |sha: &str| decode::policy(git::files(sha)?);
    let base = read(&base_sha).map_err(|e| format!("base: {e}"))?;
    let candidate;
    let head = if base_sha == head_sha {
        base.as_ref()
    } else {
        candidate = read(&head_sha).map_err(|e| format!("head: {e}"))?;
        candidate.as_ref()
    };
    let (change, requirements) = impact::compare(base_sha, head_sha, base.as_ref(), head)?;
    if !options.check {
        return Ok((report::impact(&change, options.json), 0));
    }

    let native = inputs::read(&options.evidence, head)?;
    let map = options
        .evidence_map
        .as_deref()
        .map(|path| inputs::verify_map(&files::map(path)?, &change.comparison.head_sha, &native))
        .transpose()?;
    let result = evidence::evaluate(change, requirements, native, map);
    let code = match result.verdict {
        Verdict::Pass => 0,
        Verdict::Violation => 1,
        Verdict::Incomplete | Verdict::Conflict => 2,
    };
    Ok((report::check(&result, options.json), code))
}
