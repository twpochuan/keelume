//! A check's command, run as a child process at the work tree top with an argument vector and
//! never through a shell (RUN-01, RUN-02). Only its exit and its evidence leave this module:
//! never what it prints.

use crate::adapters::store::{decode::MAX_BYTES, files};
use std::{
    fs,
    io::{self, ErrorKind, Read},
    path::Path,
    process::{Command, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

/// How long the child's standard output may stay open once the child has exited (RUN-02).
const GRACE: Duration = Duration::from_secs(5);

/// How often the child is asked whether it has exited.
const POLL: Duration = Duration::from_millis(10);

/// A run that may still count: whether its command exited 0, and its evidence, empty when it
/// left none.
pub(crate) struct Ran {
    pub(crate) success: bool,
    pub(crate) evidence: Vec<u8>,
}

/// Runs a check's `command` at the work tree `top` for at most `timeout` seconds, once the
/// `output` file it declares is deleted: that file is its evidence, else its standard output.
/// The child reads an empty standard input, its standard error goes nowhere and it inherits
/// Keelume's environment. `Err` holds the RUN-02 code of a run that counts for nothing, the
/// first that applies: `not_run` (it did not start), `timeout`, `signal`, `output_truncated`
/// (over 4 MiB), `unreaped`.
pub(crate) fn run(
    top: &Path,
    command: &[String],
    output: Option<&Path>,
    timeout: u64,
) -> Result<Ran, &'static str> {
    // A file left by an earlier run must not pass for this one's evidence. None is left where
    // the path is free or, as Unix alone tells apart, runs through a file.
    if let Some(Err(error)) = output.map(fs::remove_file)
        && !matches!(error.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory)
    {
        return Err("not_run");
    }
    // STORE-01 refuses an empty command.
    let mut child = Command::new(&command[0])
        .args(&command[1..])
        .current_dir(top)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "not_run")?;
    // A thread of its own reads the pipe, so that the child never blocks on it: it sends what
    // it kept, one byte past the limit at most, once the pipe closes or passes the limit, then
    // drains the rest. Nothing joins it, so a descendant that holds the pipe holds up nobody.
    let mut pipe = child.stdout.take().expect("standard output is piped");
    let (sender, kept) = mpsc::channel();
    thread::spawn(move || {
        let mut bytes = Vec::new();
        let _ = pipe
            .by_ref()
            .take(MAX_BYTES as u64 + 1)
            .read_to_end(&mut bytes);
        let _ = sender.send(bytes);
        let _ = io::copy(&mut pipe, &mut io::sink());
    });
    let deadline = Instant::now() + Duration::from_secs(timeout);
    let status = loop {
        match child.try_wait() {
            Ok(None) if Instant::now() < deadline => thread::sleep(POLL),
            Ok(Some(status)) => break status,
            // Only the direct child is killed. A descendant that holds its pipe keeps only the
            // reader thread, which ends with this process.
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("timeout");
            }
        }
    };
    // Unix gives no exit code to a child that a signal ended; Windows always gives one.
    if status.code().is_none() {
        return Err("signal");
    }
    // The pipe closes once the child and every descendant that holds it have exited.
    let stdout = kept.recv_timeout(GRACE).ok();
    let over = |bytes: &Vec<u8>| bytes.len() > MAX_BYTES;
    let (truncated, unreaped) = (stdout.as_ref().is_some_and(over), stdout.is_none());
    let evidence = match output {
        Some(path) => files::output(top, path),
        None => stdout.unwrap_or_default(),
    };
    if truncated || over(&evidence) {
        return Err("output_truncated");
    } else if unreaped {
        return Err("unreaped");
    }
    Ok(Ran {
        success: status.success(),
        evidence,
    })
}
