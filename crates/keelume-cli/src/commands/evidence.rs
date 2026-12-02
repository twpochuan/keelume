use super::project;
use crate::{CliError, CommandLine, output, request};
use keelume_app::evidence::run::{EvidenceRunCancellation, VerificationRunRequestV1};
use serde_json::Value;

pub fn dispatch(command: &CommandLine) -> Result<Value, CliError> {
    match command.action.as_str() {
        "run" => controlled_run(command),
        "manifest-materialize" => output::value(keelume_app::evidence::materialize_manifest_json(
            project::application_roots(command)?,
            &request::read_bytes(command.request.as_ref())?,
        )?),
        "current" => {
            if command.request.is_some() {
                return Err(CliError::cli(
                    "unexpected_request",
                    "evidence current does not accept --request",
                ));
            }
            output::value(keelume_app::evidence::run::current(
                project::application_roots(command)?,
            )?)
        }
        "verification-plan" => output::value(keelume_app::evidence::run::prepare(
            project::application_roots(command)?,
            &request::read_bytes(command.request.as_ref())?,
        )?),
        _ => unreachable!("dispatch validated the supported Evidence action"),
    }
}

fn controlled_run(command: &CommandLine) -> Result<Value, CliError> {
    #[cfg(not(unix))]
    {
        let _ = command;
        Err(CliError::cli(
            "evidence_host_unsupported",
            "controlled Evidence requires supported Unix signal and pipe handling",
        ))
    }
    #[cfg(unix)]
    {
        let roots = project::application_roots(command)?;
        let request = VerificationRunRequestV1::from_json_v1(&request::read_bytes(
            command.request.as_ref(),
        )?)?;
        let signals = RunSignals::install()?;
        let cancellation = EvidenceRunCancellation::with_signal_flag(&RUN_CANCELLED);
        let result = keelume_app::evidence::run::execute(roots, request, &cancellation);
        // Restore before rendering, including an App error after a durable
        // claim. Restoration diagnostics never replace the original receipt.
        drop(signals);
        output::value(result?)
    }
}

#[cfg(unix)]
static RUN_CANCELLED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
#[cfg(unix)]
static SIGNAL_SCOPE_ACTIVE: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

#[cfg(unix)]
extern "C" fn cancel_run(_signal: libc::c_int) {
    // AtomicBool is lock-free on the supported Linux/macOS targets. No I/O,
    // allocation, locks, formatting or process work occurs in the handler.
    RUN_CANCELLED.store(true, std::sync::atomic::Ordering::Relaxed);
}

/// CLI-local RAII signal scope, never a reusable process-management service.
/// Ignore dispositions stay ignored. Custom handlers are not silently replaced
/// or called with an invented ABI; refuse before entering Application instead.
#[cfg(unix)]
struct RunSignals {
    previous: Vec<(libc::c_int, libc::sigaction)>,
}
#[cfg(unix)]
impl RunSignals {
    fn install() -> Result<Self, CliError> {
        use std::sync::atomic::Ordering;
        if SIGNAL_SCOPE_ACTIVE
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(CliError::cli(
                "evidence_signal_scope_busy",
                "another controlled run owns this process signal scope",
            ));
        }
        let mut scope = Self {
            previous: Vec::new(),
        };
        RUN_CANCELLED.store(false, Ordering::Release);
        for signal in [libc::SIGINT, libc::SIGTERM] {
            // SAFETY: sigaction initializes the complete supplied structure.
            let mut previous: libc::sigaction = unsafe { std::mem::zeroed() };
            if unsafe { libc::sigaction(signal, std::ptr::null(), &mut previous) } != 0 {
                return Err(CliError::io(
                    std::io::Error::last_os_error(),
                    "read previous Evidence signal disposition",
                ));
            }
            if previous.sa_sigaction == libc::SIG_IGN {
                continue;
            }
            if previous.sa_sigaction != libc::SIG_DFL {
                return Err(CliError::cli(
                    "evidence_signal_handler_in_use",
                    "a custom signal handler is already installed; it was preserved",
                ));
            }
            // SAFETY: all fields are initialized before installation and the
            // handler function has process lifetime and the expected C ABI.
            let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
            action.sa_sigaction = cancel_run as *const () as libc::sighandler_t;
            action.sa_flags = libc::SA_RESTART;
            if unsafe { libc::sigemptyset(&mut action.sa_mask) } != 0
                || unsafe { libc::sigaddset(&mut action.sa_mask, libc::SIGINT) } != 0
                || unsafe { libc::sigaddset(&mut action.sa_mask, libc::SIGTERM) } != 0
            {
                return Err(CliError::io(
                    std::io::Error::last_os_error(),
                    "prepare Evidence signal mask",
                ));
            }
            if unsafe { libc::sigaction(signal, &action, std::ptr::null_mut()) } != 0 {
                return Err(CliError::io(
                    std::io::Error::last_os_error(),
                    "install Evidence cancellation signal",
                ));
            }
            scope.previous.push((signal, previous));
        }
        Ok(scope)
    }
}
#[cfg(unix)]
impl Drop for RunSignals {
    fn drop(&mut self) {
        for (signal, previous) in self.previous.drain(..).rev() {
            // Do not overwrite a disposition installed by another component
            // after this scope began. Only our own handler is ours to restore.
            let mut current: libc::sigaction = unsafe { std::mem::zeroed() };
            if unsafe { libc::sigaction(signal, std::ptr::null(), &mut current) } != 0 {
                eprintln!(
                    "Evidence signal restoration could not inspect {signal}: {}",
                    std::io::Error::last_os_error()
                );
                continue;
            }
            if current.sa_sigaction == cancel_run as *const () as libc::sighandler_t
                && unsafe { libc::sigaction(signal, &previous, std::ptr::null_mut()) } != 0
            {
                eprintln!(
                    "Evidence signal restoration failed for {signal}: {}",
                    std::io::Error::last_os_error()
                );
            }
        }
        SIGNAL_SCOPE_ACTIVE.store(false, std::sync::atomic::Ordering::Release);
    }
}
