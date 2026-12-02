//! One owned update-ref child. EOF, nonzero exit and missing acknowledgments
//! do not prove no effect. Always settle the child before releasing our index
//! lock; the transaction caller then observes actual repository state.
use super::{effects::command_failure, error::SaveGitError};
use std::{
    io::{BufRead, BufReader, Read, Write},
    process::{Child, ChildStdin, Command, Stdio},
    sync::mpsc::{self, Receiver},
    thread::JoinHandle,
    time::{Duration, Instant},
};

pub(crate) struct RefSession {
    child: Child,
    input: Option<ChildStdin>,
    lines: Receiver<Result<String, std::io::Error>>,
    output_reader: Option<JoinHandle<()>>,
    error_reader: Option<JoinHandle<Vec<u8>>>,
    settled: bool,
    stderr: Vec<u8>,
}

impl RefSession {
    pub(crate) fn spawn(mut command: Command) -> Result<Self, SaveGitError> {
        let mut child = command
            .args(["update-ref", "--stdin"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| command_failure("ref spawn", e.to_string().as_bytes()))?;
        let input = child.stdin.take();
        let stdout = child.stdout.take().expect("piped stdout");
        let mut stderr = child.stderr.take().expect("piped stderr");
        let (send, lines) = mpsc::channel();
        let output_reader = std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                if send.send(line).is_err() {
                    break;
                }
            }
        });
        let error_reader = std::thread::spawn(move || {
            let mut bytes = Vec::new();
            let _ = stderr.read_to_end(&mut bytes);
            bytes
        });
        Ok(Self {
            child,
            input,
            lines,
            output_reader: Some(output_reader),
            error_reader: Some(error_reader),
            settled: false,
            stderr: Vec::new(),
        })
    }

    pub(crate) fn prepare(&mut self, before: &str, after: &str) -> Result<(), SaveGitError> {
        // No no-deref or additional verify HEAD: normal dereference protects
        // the actual HEAD and its target in one files-backend transaction.
        let prepared = self
            .exchange("start", "start: ok")
            .and_then(|_| self.send(&format!("update HEAD {after} {before}")))
            .and_then(|_| self.exchange("prepare", "prepare: ok"));
        if prepared.is_err() {
            self.terminate_and_wait();
        }
        prepared
    }

    fn send(&mut self, line: &str) -> Result<(), SaveGitError> {
        let input = self
            .input
            .as_mut()
            .ok_or_else(|| command_failure("ref input closed", &self.stderr))?;
        writeln!(input, "{line}")
            .and_then(|_| input.flush())
            .map_err(|e| command_failure("ref input", e.to_string().as_bytes()))
    }

    fn exchange(&mut self, line: &str, expected: &str) -> Result<(), SaveGitError> {
        self.send(line)?;
        match self.lines.recv_timeout(Duration::from_secs(30)) {
            Ok(Ok(actual)) if actual == expected => Ok(()),
            other => Err(command_failure(
                "ref acknowledgement",
                format!("expected {expected}; got {other:?}").as_bytes(),
            )),
        }
    }

    pub(crate) fn finish(&mut self, commit: bool) -> Result<(), SaveGitError> {
        let action = if commit { "commit" } else { "abort" };
        let ack = self.exchange(action, &format!("{action}: ok"));
        #[cfg(test)]
        let ack = if commit && LOSE_COMMIT_ACK.with(|fault| fault.replace(false)) && ack.is_ok() {
            Err(command_failure(
                "injected lost commit acknowledgement",
                b"ref may already be committed",
            ))
        } else {
            ack
        };
        self.input.take();
        if ack.is_err() {
            self.terminate_and_wait();
            return ack;
        }
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            match self.child.try_wait() {
                Ok(Some(status)) => {
                    self.settled = true;
                    self.collect();
                    return if status.success() {
                        Ok(())
                    } else {
                        Err(command_failure("ref exit", &self.stderr))
                    };
                }
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(10))
                }
                _ => {
                    self.terminate_and_wait();
                    return Err(command_failure("ref did not exit normally", &self.stderr));
                }
            }
        }
    }

    pub(crate) fn is_settled(&self) -> bool {
        self.settled
    }

    fn collect(&mut self) {
        if let Some(reader) = self.output_reader.take() {
            let _ = reader.join();
        }
        if let Some(reader) = self.error_reader.take() {
            self.stderr = reader.join().unwrap_or_default();
        }
    }

    pub(crate) fn terminate_and_wait(&mut self) {
        if !self.settled {
            self.input.take();
            let _ = self.child.kill();
            if self.child.wait().is_ok() {
                self.settled = true;
                self.collect();
            }
        }
    }
}

#[cfg(test)]
thread_local! { pub(crate) static LOSE_COMMIT_ACK: std::cell::Cell<bool> = const { std::cell::Cell::new(false) }; }

impl Drop for RefSession {
    fn drop(&mut self) {
        if !self.settled {
            let _ = self.finish(false);
            self.terminate_and_wait();
        }
    }
}
