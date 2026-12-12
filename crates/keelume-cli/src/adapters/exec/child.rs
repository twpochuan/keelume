//! A check's command, run as a child process at the work tree top with an argument vector and
//! never through a shell (RUN-01, RUN-02). Only its exit and its evidence leave this module:
//! never what it prints.

use crate::adapters::store::{decode::MAX_BYTES, files};
use keelume_model::records::Check;
use std::{
    fs,
    io::{self, ErrorKind},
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

/// Returns the command's success flag and its evidence. Run at the work tree top once the
/// `output` file it declares is deleted: that file is its evidence, else its standard output.
/// The child reads an empty standard input, its standard error goes nowhere and it inherits
/// Keelume's environment. `Err` holds the RUN-02 code of a run that counts for nothing, the
/// first that applies: `not_run` (it did not start), `timeout`, `signal`, `output_truncated`
/// (over 4 MiB), `unreaped`.
pub(crate) fn run(top: &Path, check: &Check) -> Result<(bool, Vec<u8>), &'static str> {
    let output = check.output.as_ref().map(|path| top.join(path));
    // A file left by an earlier run must not pass for this one's evidence. None is left where
    // the path is free or, as Unix alone tells apart, runs through a file.
    if let Some(Err(error)) = output.as_ref().map(fs::remove_file)
        && !matches!(error.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory)
    {
        return Err("not_run");
    }
    // STORE-01 refuses an empty command.
    let mut child = Command::new(&check.command[0])
        .args(&check.command[1..])
        .current_dir(top)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "not_run")?;
    // stdout evidence can signal overflow early. For a file producer, discard all logs
    // but wait for EOF so a descendant holding the pipe still counts as unreaped.
    let capture = output.is_none();
    let mut pipe = child.stdout.take().expect("standard output is piped");
    let (sender, kept) = mpsc::channel();
    thread::spawn(move || {
        if capture {
            let _ = sender.send(files::bounded(&mut pipe).unwrap_or_default());
        }
        let _ = io::copy(&mut pipe, &mut io::sink());
        if !capture {
            let _ = sender.send(Vec::new());
        }
    });
    let timeout = check.timeout_seconds.map_or(300, u64::from);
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
    let unreaped = stdout.is_none();
    let evidence = match output {
        Some(path) => files::output(top, &path),
        None => stdout.unwrap_or_default(),
    };
    if evidence.len() > MAX_BYTES {
        return Err("output_truncated");
    } else if unreaped {
        return Err("unreaped");
    }
    Ok((status.success(), evidence))
}
