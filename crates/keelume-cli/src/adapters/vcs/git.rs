//! Read committed policy from the caller's repository without changing directories.

use crate::adapters::store::decode::MAX_BYTES;
use std::{
    io::{BufRead, BufReader, Write},
    process::{Command, Stdio},
};

type Files = Vec<(String, Vec<u8>)>;
const READ_ERROR: &str = "cannot read a policy blob from local Git objects";

fn git(args: &[&str]) -> Command {
    let mut command = Command::new("git");
    command
        .arg("--no-replace-objects")
        .env("GIT_NO_LAZY_FETCH", "1")
        // Older Git may try to fetch missing objects. An empty list denies every transport.
        .env("GIT_ALLOW_PROTOCOL", "")
        .args(args)
        .stdin(Stdio::null())
        .stderr(Stdio::null());
    command
}

fn text(args: &[&str], error: &str) -> Result<String, String> {
    let output = git(args).output().map_err(|_| "cannot run Git")?;
    if !output.status.success() {
        return Err(error.into());
    }
    String::from_utf8(output.stdout).map_err(|_| "Git returned non-UTF-8 text".into())
}

pub(crate) fn commit(reference: &str) -> Result<String, String> {
    const INVALID: &str = "the Git reference must name one local commit";
    if reference == "WORKTREE" {
        return Err("WORKTREE is unsupported, commit changes first".into());
    }
    // For :path or ref:path Git can treat the peeling suffix as part of a filename.
    if reference.contains(':') {
        return Err(INVALID.into());
    }
    let peeled = format!("{reference}^{{commit}}");
    let id = text(
        &["rev-parse", "--verify", "--end-of-options", &peeled],
        INVALID,
    )?;
    let id = id.trim_end();
    if !matches!(id.len(), 40 | 64) || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(INVALID.into());
    }
    Ok(id.to_owned())
}

pub(crate) fn files(commit: &str) -> Result<Files, String> {
    let listing = text(
        &["ls-tree", "--full-tree", "-rz", commit, "--", ".keelume"],
        "cannot read the committed policy tree",
    )?;
    if listing.is_empty() {
        return Ok(Vec::new());
    }

    let mut child = git(&["cat-file", "--batch=%(objecttype) %(objectsize)"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|_| "cannot run Git")?;
    let input = child.stdin.as_mut().expect("piped input");
    let mut output = BufReader::new(child.stdout.take().expect("piped output"));
    let read = |entry: &str| {
        let fields: Vec<_> = entry.splitn(4, [' ', '\t']).collect();
        let ["100644" | "100755", "blob", object, path] = fields[..] else {
            return Err("policy entries must be regular files".into());
        };
        let path = path
            .strip_prefix(".keelume/")
            .ok_or("the policy root must be a directory")?;
        Ok((path.to_owned(), blob(input, &mut output, object)?))
    };
    let files: Result<Files, String> = listing.split_terminator('\0').map(read).collect();
    // A rejected blob may still be streaming. Close the pipe and reap Git on every path.
    drop(output);
    let status = child.wait();
    let files = files?;
    if !status.is_ok_and(|s| s.success()) {
        return Err(READ_ERROR.into());
    }
    Ok(files)
}

/// One request per reply keeps both pipes moving even for large trees.
fn blob(
    input: &mut impl Write,
    output: &mut impl BufRead,
    object: &str,
) -> Result<Vec<u8>, String> {
    writeln!(input, "{object}").map_err(|_| READ_ERROR)?;
    let mut header = String::new();
    output.read_line(&mut header).map_err(|_| READ_ERROR)?;
    let size: usize = header
        .trim_end()
        .strip_prefix("blob ")
        .and_then(|size| size.parse().ok())
        .ok_or(READ_ERROR)?;
    if size > MAX_BYTES {
        return Err("a policy file is over 4 MiB".into());
    }
    let mut bytes = vec![0; size + 1];
    output.read_exact(&mut bytes).map_err(|_| READ_ERROR)?;
    bytes.pop(); // Git appends a newline even to a blob without a final newline.
    Ok(bytes)
}
