//! One invocation's controlled processes and live capture. No restored receipt
//! or raw path can create a launch capability. This is not a process sandbox.
use super::originals::{
    hash_file, hash_file_at_length, observe_inputs, open_material_directory, relative_path,
};
use crate::{error::AppError, mutation::FreshEvidenceClaim};
use keelume_engine::evidence::live_wire::{
    EvidenceCaptureLimitsV1, EvidenceCommandV1, EvidenceLaunchObservationV1,
    EvidenceProcessObservationV1, EvidenceStreamObservationV1,
};
use keelume_model::{RepoRelativePath, Sha256Digest, event::OperationKey};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    process::{Child, ChildStderr, ChildStdin, ChildStdout, Command, ExitStatus, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

/// Canonical run intent plus an invocation-local raw output destination.
/// A retry still resolves its original operation and can never spawn again.
pub struct VerificationRunRequestV1 {
    pub(crate) run: keelume_engine::evidence::live_wire::VerificationRunRequestV1,
    pub(crate) raw_output_directory: PathBuf,
}
impl VerificationRunRequestV1 {
    pub fn from_json_v1(bytes: &[u8]) -> Result<Self, AppError> {
        let mut value = keelume_model::canonical::parse_json_strict(bytes)?;
        let object = value
            .as_object_mut()
            .ok_or_else(|| failure("Evidence run request must be an object"))?;
        let raw_output_directory = object
            .remove("raw_output_directory")
            .and_then(|value| value.as_str().map(PathBuf::from))
            .ok_or_else(|| failure("raw_output_directory is required"))?;
        if !raw_output_directory.is_absolute() {
            return Err(failure("raw_output_directory must be absolute"));
        }
        Ok(Self {
            run: keelume_engine::evidence::live_wire::VerificationRunRequestV1::from_value(value)?,
            raw_output_directory,
        })
    }
}
/// One invocation owns the process sequence and captured observations. The
/// transaction owner alone appends phases and issues fresh launch capabilities.
pub fn execute(
    roots: crate::OpenRequest,
    input: VerificationRunRequestV1,
    cancellation: &EvidenceRunCancellation,
) -> Result<crate::AppOutput, AppError> {
    use crate::error::WriteObservation;
    use crate::mutation::{
        CurrentPlanMutationReceiptV2, EvidenceWriterPurpose, commit_evidence_claim,
        commit_evidence_phase, current_transaction_error, evidence_result, evidence_writer,
        existing_evidence_run, retain_current_receipt,
    };
    use crate::read_view::evidence::current_cut;
    use keelume_engine::attempt::live::AttemptEvidenceClaimKindV1;
    use keelume_engine::evidence::live_wire::{EvidenceNativeObservationV1, VerificationResultV1};
    let mut last_confirmed_receipt: Option<CurrentPlanMutationReceiptV2> = None;
    let mut created_raw_directories = Vec::new();
    let outcome = (|| -> Result<crate::AppOutput, AppError> {
        let request = input.run;
        let mut source =
            crate::planning::service::CurrentRecoveryAbortSourceV2::open(&roots.canonical_root)?;
        if existing_evidence_run(&mut source, &request, None)?.is_some() {
            let writer = evidence_writer(&mut source, EvidenceWriterPurpose::InitialOrLookup)?;
            let result =
                existing_evidence_run(&mut source, &request, Some(&writer))?.ok_or_else(|| {
                    current_transaction_error("existing Evidence operation disappeared")
                })?;
            source.authority.revalidate()?;
            source.view.check(&source.store)?;
            return Ok(result);
        }
        if cancellation.is_cancelled() {
            return Err(AppError::cli(
                "cancelled_before_claim",
                "no Evidence process or claim was started",
            ));
        }
        let authority = crate::binding::bind(request.project_id.clone(), &roots)?;
        let owners = source.view.initialized()?.clone();
        let record = owners
            .attempt
            .record(&request.attempt_id)
            .ok_or_else(|| AppError::cli("unknown_attempt", "Evidence Attempt is absent"))?;
        let candidate = record.fixed_candidate().ok_or_else(|| {
            AppError::cli("not_submitted", "Evidence requires the Submitted candidate")
        })?;
        let manifest = crate::evidence::originals::acquire_fixed_manifest(
            &authority,
            candidate.commit(),
            &request.manifest_path,
            Some(&request.manifest_digest),
        )?;
        let canonical = authority.canonical_root();
        let generation = owners.evidence.generation_id();
        let location = raw_location(canonical, &input.raw_output_directory)?;
        crate::read_view::evidence::require_private_evidence_destination(
            canonical,
            generation,
            &input.raw_output_directory,
        )?;
        if location.path != input.raw_output_directory {
            crate::read_view::evidence::require_private_evidence_destination(
                canonical,
                generation,
                &location.path,
            )?;
        }
        let (capture_directory, created) = create_capture_directory(canonical, location)?;
        created_raw_directories = created;
        let native = PreparedProcess::prepare(
            authority.implementation_root(),
            &capture_directory,
            "native",
            manifest.native(),
            manifest.native_limits(),
            None,
        )?;
        let mut writer = evidence_writer(&mut source, EvidenceWriterPurpose::InitialOrLookup)?;
        if let Some(result) = existing_evidence_run(&mut source, &request, Some(&writer))? {
            return Ok(result);
        }
        let owners = source.view.initialized()?.clone();
        let record = owners
            .attempt
            .record(&request.attempt_id)
            .ok_or_else(|| AppError::cli("unknown_attempt", "Evidence Attempt disappeared"))?;
        let facts = crate::attempt::current::qualified_facts(
            &source.store,
            &mut source.view,
            &owners,
            record.work_package_id(),
            Some(&request.attempt_id),
        )?;
        let obligations = facts.qualified.evidence_obligations(&facts.original)?;
        if request
            .selected_verification_ids
            .iter()
            .any(|id| !obligations.definitions().iter().any(|d| &d.id == id))
        {
            return Err(AppError::cli(
                "invalid_selection",
                "Evidence selection is outside the Approved obligations",
            ));
        }
        let cut = current_cut(&source.view, &owners)?;
        let admission = owners.attempt.evidence_claim_admission(
            source.view.source.profile(),
            &request.attempt_id,
            &request.actor_reference,
            AttemptEvidenceClaimKindV1::Native,
            &cut,
            &obligations,
            &facts.dependencies,
            &facts.findings,
        )?;
        let workspace = crate::attempt::git_probe::workspace_facts(&authority)?;
        let read_set_before = observe_inputs(&authority, manifest.read_set());
        authority.revalidate(keelume_git::RevalidationMode::PinnedHead)?;
        source.view.check(&source.store)?;
        if cancellation.is_cancelled() {
            return Err(AppError::cli(
                "cancelled_before_claim",
                "no Evidence process or claim was started",
            ));
        }
        let phase = owners.evidence.prepare_native_claim(
            source.view.source.profile(),
            &owners.roots(),
            &request,
            &manifest,
            &admission,
            &workspace,
            &read_set_before,
            native.launch(),
            native.binding(),
        )?;
        let (receipt, claim) = commit_evidence_claim(&mut source, &mut writer, &request, &phase)?;
        last_confirmed_receipt = Some(receipt);
        // Final workspace check and spawn share the writer with claim publication.
        // A failed check leaves the original claim pending; it never permits retry.
        authority.revalidate(keelume_git::RevalidationMode::PinnedHead)?;
        let running = native.spawn(claim, &request.operation_key())?;
        drop(writer);
        let capture = running.finish(cancellation);
        let native_observation = EvidenceNativeObservationV1 {
            process: capture.observation().clone(),
            read_set_before,
            read_set_after: observe_inputs(&authority, manifest.read_set()),
        };
        let native_phase_root = phase
            .next()
            .run(&request.operation_key())
            .expect("fresh native")
            .latest_phase_root()
            .clone();
        let binding = keelume_engine::evidence::live::VerificationRunV1::binding_for(
            &native_phase_root,
            &native_observation,
        )?;
        let adapter = if cancellation.is_cancelled() {
            Err(AppError::cli(
                "cancelled",
                "cancellation prevents a new adapter claim",
            ))
        } else if !keelume_engine::evidence::live::EvidenceCurrentV1::native_allows_adapter_claim(
            &native_observation,
        ) {
            Err(AppError::cli(
                "native_incomplete",
                "native capture cannot authorize an adapter",
            ))
        } else {
            capture
                .into_adapter_input(serde_json::json!({"run_binding_root":binding}))
                .and_then(|stdin| {
                    PreparedProcess::prepare(
                        authority.implementation_root(),
                        &capture_directory,
                        "adapter",
                        manifest.adapter(),
                        manifest.adapter_limits(),
                        Some(stdin),
                    )
                })
        };
        // native_observation and the prepared adapter input remain owned by
        // this invocation. Waiting creates no claim or spawn capability.
        let mut writer = evidence_writer(&mut source, EvidenceWriterPurpose::CapturedObservation)?;
        let prepared = adapter.and_then(|adapter| {
            // A new claim always uses fresh workspace and Attempt-specific facts.
            // This error path saves real native observations via canonical-only final.
            let authority = crate::binding::bind(request.project_id.clone(), &roots)?;
            let owners = source.view.initialized()?.clone();
            let record = owners
                .attempt
                .record(&request.attempt_id)
                .ok_or_else(|| AppError::cli("unknown_attempt", "adapter Attempt disappeared"))?;
            let facts = crate::attempt::current::qualified_facts(
                &source.store,
                &mut source.view,
                &owners,
                record.work_package_id(),
                Some(&request.attempt_id),
            )?;
            let obligations = facts.qualified.evidence_obligations(&facts.original)?;
            let cut = current_cut(&source.view, &owners)?;
            let admission = owners.attempt.evidence_claim_admission(
                source.view.source.profile(),
                &request.attempt_id,
                &request.actor_reference,
                AttemptEvidenceClaimKindV1::Adapter,
                &cut,
                &obligations,
                &facts.dependencies,
                &facts.findings,
            )?;
            let workspace = crate::attempt::git_probe::workspace_facts(&authority)?;
            authority.revalidate(keelume_git::RevalidationMode::PinnedHead)?;
            source.view.check(&source.store)?;
            if cancellation.is_cancelled() {
                return Err(AppError::cli(
                    "cancelled",
                    "cancellation prevents a new adapter claim",
                ));
            }
            let current_inputs = observe_inputs(&authority, manifest.read_set());
            let phase = owners.evidence.prepare_adapter_claim(
                source.view.source.profile(),
                &owners.roots(),
                &request,
                &native_phase_root,
                &native_observation,
                &admission,
                &workspace,
                &current_inputs,
                adapter.launch(),
                adapter.binding(),
            )?;
            Ok((adapter, phase, authority))
        });
        let (adapter, phase, adapter_authority) = match prepared {
            Ok(value) => value,
            Err(error) => {
                let owners = source.view.initialized()?;
                let phase = owners.evidence.prepare_final(
                    source.view.source.profile(),
                    &owners.roots(),
                    source.view.source.cut().last_sequence,
                    &request,
                    &native_phase_root,
                    Some(&native_observation),
                    None,
                    None,
                    None,
                    &format!("adapter_not_started: {error}"),
                )?;
                let receipt = commit_evidence_phase(&mut source, &mut writer, &request, &phase)?;
                return Ok(evidence_result(&receipt));
            }
        };
        let (receipt, claim) = commit_evidence_claim(&mut source, &mut writer, &request, &phase)?;
        last_confirmed_receipt = Some(receipt);
        adapter_authority.revalidate(keelume_git::RevalidationMode::PinnedHead)?;
        let running = adapter.spawn(claim, &request.operation_key())?;
        drop(writer);
        let mut capture = running.finish(cancellation);
        let parsed = capture
            .complete_stdout()
            .and_then(|bytes| VerificationResultV1::from_json(&bytes).map_err(Into::into));
        let (neutral, neutral_error) = match parsed {
            Ok(value) => (Some(value), None),
            Err(error) => (None, Some(error.to_string())),
        };
        // Retain the actual adapter capture and parser outcome until this
        // bounded acquisition succeeds or returns an unresolved observation.
        let mut writer = evidence_writer(&mut source, EvidenceWriterPurpose::CapturedObservation)?;
        let owners = source.view.initialized()?;
        let expected = phase
            .next()
            .run(&request.operation_key())
            .expect("fresh adapter")
            .latest_phase_root();
        let final_phase = owners.evidence.prepare_final(
            source.view.source.profile(),
            &owners.roots(),
            source.view.source.cut().last_sequence,
            &request,
            expected,
            None,
            Some(capture.observation()),
            neutral.as_ref(),
            neutral_error.as_deref(),
            "captured",
        )?;
        let receipt = commit_evidence_phase(&mut source, &mut writer, &request, &final_phase)?;
        Ok(evidence_result(&receipt))
    })();
    outcome.map_err(|error| {
        let error = with_raw_directory_effects(error, &created_raw_directories);
        // A later phase's confirmed receipt takes precedence. An ambiguous
        // later append stays ambiguous even when an earlier claim is known.
        if error.committed_response().is_some() {
            return error;
        }
        let observation = if matches!(
            error.write_observation(),
            Some(WriteObservation::MayHaveWritten)
        ) {
            WriteObservation::MayHaveWritten
        } else {
            WriteObservation::AppendConfirmed
        };
        retain_current_receipt(error, last_confirmed_receipt.as_ref(), observation)
    })
}

/// Existing fresh producer and held Application use the same exact policy and
/// output construction. Only the outer acquisition and observation time differ.
pub fn prepare(roots: crate::OpenRequest, bytes: &[u8]) -> Result<crate::AppOutput, AppError> {
    let input = crate::read_view::EvidenceRunPreparationV1::from_json_v1(bytes)?;
    let selection = input.selection()?;
    let mut source = crate::planning::service::CurrentPlanSourceV2::open(&roots)?;
    source.view.require_settled()?;
    let output = crate::read_view::evidence::prepare_from_source(&mut source, &input, &selection)?;
    source.ensure_current()?;
    Ok(crate::AppOutput::new(output))
}

/// Canonical execution facts only. Satisfaction is evaluated by verification-
/// plan with its current required obligations, inputs and evaluation time.
pub fn current(roots: crate::OpenRequest) -> Result<crate::AppOutput, AppError> {
    let source =
        crate::planning::service::CurrentRecoveryAbortSourceV2::open(&roots.canonical_root)?;
    let output = crate::read_view::evidence::current_output(&source.view)?;
    source.authority.revalidate()?;
    source.view.check(&source.store)?;
    Ok(crate::AppOutput::new(output))
}

/// A cooperative cancellation request for this invocation. It never asserts
/// that a child, its descendants, or external effects have stopped.
#[derive(Clone, Default)]
pub struct EvidenceRunCancellation {
    requested: Arc<AtomicBool>,
    signal: Option<&'static AtomicBool>,
}
impl EvidenceRunCancellation {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn with_signal_flag(signal: &'static AtomicBool) -> Self {
        Self {
            requested: Arc::new(AtomicBool::new(false)),
            signal: Some(signal),
        }
    }
    pub fn cancel(&self) {
        self.requested.store(true, Ordering::Release);
    }
    pub fn is_cancelled(&self) -> bool {
        self.requested.load(Ordering::Acquire)
            || self.signal.is_some_and(|flag| flag.load(Ordering::Acquire))
    }
}

fn failure(detail: impl Into<String>) -> AppError {
    AppError::cli("evidence_execution", detail)
}
fn digest(bytes: &[u8]) -> Sha256Digest {
    Sha256Digest::new(format!("sha256:{:x}", Sha256::digest(bytes))).expect("SHA256 encoding")
}
fn finish_digest(hash: Sha256) -> Sha256Digest {
    Sha256Digest::new(format!("sha256:{:x}", hash.finalize())).expect("SHA256 encoding")
}
fn unix_ms() -> Result<u64, String> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_millis()
        .try_into()
        .map_err(|_| "clock overflow".into())
}
pub(crate) fn tool_digest(path: &Path) -> Result<Sha256Digest, AppError> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // Open cannot wait for a peer on a substituted FIFO. The descriptor's
        // metadata is checked for a regular file before hashing below.
        options.custom_flags(libc::O_NONBLOCK);
    }
    let mut file = options
        .open(path)
        .map_err(|e| AppError::io("evidence_tool_open", path, e))?;
    hash_file(&mut file)
        .map(|(hash, _)| hash)
        .map_err(|e| AppError::io("evidence_tool_digest", path, e))
}
struct RawCaptureDirectory {
    location: RawLocation,
    directory: File,
}

/// Reuse the original directory descriptor across both captures. A changed input
/// alias cannot redirect the adapter after the native process has started.
fn create_capture_directory(
    canonical: &Path,
    location: RawLocation,
) -> Result<(RawCaptureDirectory, Vec<PathBuf>), AppError> {
    #[cfg(unix)]
    {
        use std::os::{fd::AsRawFd, unix::ffi::OsStrExt};
        let mut created = Vec::new();
        let outcome = (|| -> Result<File, AppError> {
            let actual = &location.path;
            let parent = actual
                .parent()
                .ok_or_else(|| failure("raw location lacks a parent"))?;
            let directory = if location.material_case.is_some() {
                material_raw_parent(canonical, &location, &mut created)?
            } else {
                // Existing legal external aliases keep their physical parent.
                // This route does not create missing external ancestors.
                open_material_directory(
                    Path::new("/"),
                    parent.strip_prefix("/").expect("absolute"),
                )?
            };
            location.revalidate()?;
            revalidate_raw_directory(&directory, parent)?;
            let name = std::ffi::CString::new(actual.file_name().expect("raw name").as_bytes())
                .map_err(|_| failure("raw directory name contains NUL"))?;
            if unsafe { libc::mkdirat(directory.as_raw_fd(), name.as_ptr(), 0o700) } != 0 {
                return Err(AppError::io(
                    "evidence_raw_directory",
                    actual,
                    io::Error::last_os_error(),
                ));
            }
            created.push(actual.clone());
            let leaf = open_material_directory(
                Path::new("/"),
                actual.strip_prefix("/").expect("absolute"),
            )?;
            revalidate_raw_directory(&leaf, actual)?;
            if location.material_case.is_some() {
                keelume_store::text_publication::verify_private_directory(&leaf, actual)
                    .map_err(|error| AppError::from(error).with_stage("evidence_raw_privacy"))?;
            }
            location.revalidate()?;
            Ok(leaf)
        })();
        let directory = outcome.map_err(|error| with_raw_directory_effects(error, &created))?;
        Ok((
            RawCaptureDirectory {
                location,
                directory,
            },
            created,
        ))
    }
    #[cfg(not(unix))]
    {
        let _ = (canonical, location);
        Err(failure("controlled capture requires a supported Unix host"))
    }
}

#[cfg(test)]
pub(crate) fn create_raw_directory(
    canonical: &Path,
    path: &Path,
) -> Result<Vec<PathBuf>, AppError> {
    let (_, created) = create_capture_directory(canonical, raw_location(canonical, path)?)?;
    Ok(created)
}

// Only the already-qualified canonical Evidence route reaches this creator.
// The authority directory must exist; no missing canonical root is reconstructed.
#[cfg(unix)]
fn material_raw_parent(
    canonical: &Path,
    location: &RawLocation,
    created: &mut Vec<PathBuf>,
) -> Result<File, AppError> {
    use std::os::{
        fd::{AsRawFd, FromRawFd},
        unix::ffi::OsStrExt,
    };
    let canonical =
        fs::canonicalize(canonical).map_err(|e| AppError::io("evidence_root", canonical, e))?;
    let mut named = canonical.join(".keelume");
    let parent = location.path.parent().expect("checked raw parent");
    let relative = parent
        .strip_prefix(&named)
        .map_err(|_| failure("raw material parent is outside canonical metadata"))?;
    let mut directory =
        open_material_directory(Path::new("/"), named.strip_prefix("/").expect("absolute"))?;
    for component in relative.components() {
        let std::path::Component::Normal(component) = component else {
            return Err(failure(
                "raw material parent contains a non-normal component",
            ));
        };
        let name = std::ffi::CString::new(component.as_bytes())
            .map_err(|_| failure("raw directory name contains NUL"))?;
        let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        let mut descriptor = unsafe { libc::openat(directory.as_raw_fd(), name.as_ptr(), flags) };
        let target = named.join(component);
        let mut newly_created = false;
        if descriptor < 0 {
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::NotFound {
                return Err(AppError::io("evidence_raw_parent_open", &target, error));
            }
            location.revalidate()?;
            revalidate_raw_directory(&directory, &named)?;
            if unsafe { libc::mkdirat(directory.as_raw_fd(), name.as_ptr(), 0o700) } == 0 {
                newly_created = true;
                created.push(target.clone());
            } else {
                let error = io::Error::last_os_error();
                if error.kind() != io::ErrorKind::AlreadyExists {
                    return Err(AppError::io("evidence_raw_parent_create", &target, error));
                }
            }
            descriptor = unsafe { libc::openat(directory.as_raw_fd(), name.as_ptr(), flags) };
            if descriptor < 0 {
                return Err(AppError::io(
                    "evidence_raw_parent_open",
                    &target,
                    io::Error::last_os_error(),
                ));
            }
        }
        // Successful openat gives this invocation one owned no-follow descriptor.
        let next = unsafe { File::from_raw_fd(descriptor) };
        if newly_created {
            keelume_store::text_publication::verify_private_directory(&next, &target)
                .map_err(|error| AppError::from(error).with_stage("evidence_raw_privacy"))?;
            revalidate_raw_directory(&next, &target)?;
        }
        directory = next;
        named = target;
    }
    Ok(directory)
}

#[cfg(unix)]
fn revalidate_raw_directory(directory: &File, path: &Path) -> Result<(), AppError> {
    use std::os::unix::fs::MetadataExt;
    let current = open_material_directory(
        Path::new("/"),
        path.strip_prefix("/").expect("absolute raw directory"),
    )?;
    let opened = directory
        .metadata()
        .map_err(|e| AppError::io("evidence_raw_identity", path, e))?;
    let named = current
        .metadata()
        .map_err(|e| AppError::io("evidence_raw_identity", path, e))?;
    if opened.dev() != named.dev() || opened.ino() != named.ino() {
        return Err(failure("raw directory identity changed"));
    }
    Ok(())
}

fn with_raw_directory_effects(error: AppError, created: &[PathBuf]) -> AppError {
    if created.is_empty() {
        return error;
    }
    error.with_cause(AppError::new(
        crate::error::AppErrorSource::Store,
        "evidence_raw_directories_created",
        serde_json::json!({"created_directories":created}),
        "These raw directories were created. No automatic cleanup was attempted; contents and process effects require their own observation.",
    ))
}

struct RawLocation {
    path: PathBuf,
    namespace_case: keelume_git::ReservedNameCaseObservationV1,
    material_case: Option<keelume_git::ReservedNameCaseObservationV1>,
}
impl RawLocation {
    fn revalidate(&self) -> Result<(), AppError> {
        self.namespace_case.revalidate()?;
        if let Some(observation) = &self.material_case {
            observation.revalidate()?;
        }
        Ok(())
    }
}

fn raw_location(canonical: &Path, path: &Path) -> Result<RawLocation, AppError> {
    if !path.is_absolute()
        || path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(failure(
            "raw execution location must be absolute without parent traversal",
        ));
    }
    let parent = path
        .parent()
        .ok_or_else(|| failure("raw location lacks a parent"))?;
    let name = path
        .file_name()
        .ok_or_else(|| failure("raw location lacks a name"))?;
    let actual_parent = match fs::canonicalize(parent) {
        Ok(actual) => actual,
        Err(error)
            if error.kind() == io::ErrorKind::NotFound
                && path
                    .components()
                    .any(|component| component.as_os_str() == ".keelume") =>
        {
            let canonical = fs::canonicalize(canonical)
                .map_err(|e| AppError::io("evidence_root", canonical, e))?;
            if !path.starts_with(&canonical) {
                return Err(AppError::io("evidence_raw_parent", parent, error));
            }
            // Prospective canonical material parents are qualified below, then
            // opened/created no-follow by the run owner. This is not permission
            // to create an external parent or to reconstruct authority.
            parent.to_owned()
        }
        Err(error) => return Err(AppError::io("evidence_raw_parent", parent, error)),
    };
    let actual = actual_parent.join(name);
    let namespace_path = RepoRelativePath::new(
        actual
            .strip_prefix("/")
            .expect("absolute")
            .to_str()
            .ok_or_else(|| failure("non-UTF8 raw location"))?,
    )?;
    let namespace_case =
        keelume_git::observe_keelume_namespace_case(Path::new("/"), &namespace_path)?;
    keelume_engine::evidence::live_policy::require_raw_namespace_case(
        namespace_case.fact(),
        namespace_case.aliases_keelume_namespace(),
    )?;
    let mut material_case = None;
    if actual.components().any(|c| c.as_os_str() == ".keelume")
        || path.components().any(|c| c.as_os_str() == ".keelume")
    {
        let canonical =
            fs::canonicalize(canonical).map_err(|e| AppError::io("evidence_root", canonical, e))?;
        let relative = actual
            .strip_prefix(&canonical)
            .map_err(|_| failure("raw metadata destination is outside the canonical root"))?;
        let relative = RepoRelativePath::new(
            relative
                .to_str()
                .ok_or_else(|| failure("non-UTF8 raw location"))?,
        )?;
        if path != actual {
            return Err(failure(
                "raw metadata destination must be a no-follow canonical evidence run directory",
            ));
        }
        let observation = keelume_git::observe_reserved_name_case(&canonical, &relative)?;
        keelume_engine::evidence::live_policy::require_material_raw_directory(
            &relative,
            observation.fact(),
        )?;
        material_case = Some(observation);
    }
    Ok(RawLocation {
        path: actual,
        namespace_case,
        material_case,
    })
}

fn raw_file(directory: &File, path: &Path, role: &str, stream: &str) -> Result<File, AppError> {
    #[cfg(unix)]
    {
        use std::os::fd::{AsRawFd, FromRawFd};
        let name = std::ffi::CString::new(format!("{role}.{stream}")).expect("fixed raw filename");
        let descriptor = unsafe {
            libc::openat(
                directory.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600,
            )
        };
        if descriptor < 0 {
            return Err(AppError::io(
                "evidence_raw_create",
                &path.join(format!("{role}.{stream}")),
                io::Error::last_os_error(),
            ));
        }
        Ok(unsafe { File::from_raw_fd(descriptor) })
    }
    #[cfg(not(unix))]
    {
        let _ = (directory, path, role, stream);
        Err(failure("controlled capture requires a supported Unix host"))
    }
}

/// Actual configured launch plus opened raw destinations, before any claim.
/// Its digest is bound into the one-use capability by the transaction shell.
pub(crate) struct PreparedProcess {
    role: String,
    command: Command,
    launch: EvidenceLaunchObservationV1,
    limits: EvidenceCaptureLimitsV1,
    binding: Sha256Digest,
    stdout: File,
    stderr: File,
    input: Option<AdapterInput>,
}
impl PreparedProcess {
    fn prepare(
        implementation: &Path,
        capture: &RawCaptureDirectory,
        role: &str,
        declaration: &EvidenceCommandV1,
        limits: &EvidenceCaptureLimitsV1,
        input: Option<AdapterInput>,
    ) -> Result<Self, AppError> {
        if !cfg!(unix) {
            return Err(failure(
                "controlled nonblocking capture requires a supported Unix host",
            ));
        }
        if !matches!(role, "native" | "adapter")
            || limits.timeout_ms == 0
            || limits.termination_grace_ms == 0
            || limits.drain_timeout_ms == 0
        {
            return Err(failure("invalid process role or zero time boundary"));
        }
        let total = limits
            .timeout_ms
            .checked_add(limits.termination_grace_ms)
            .and_then(|v| v.checked_add(limits.drain_timeout_ms))
            .ok_or_else(|| failure("capture time boundary overflow"))?;
        Instant::now()
            .checked_add(Duration::from_millis(total))
            .ok_or_else(|| failure("capture deadline overflow"))?;
        let declared_executable = Path::new(&declaration.executable);
        if !declared_executable.is_absolute() {
            return Err(failure("executable must be an absolute path"));
        }
        let executable = fs::canonicalize(declared_executable)
            .map_err(|e| AppError::io("evidence_executable", declared_executable, e))?;
        let executable_digest = tool_digest(&executable)?;
        if executable_digest != declaration.executable_digest {
            return Err(failure(
                "actual executable digest differs from the fixed manifest",
            ));
        }
        let cwd = relative_path(implementation, &declaration.cwd)?;
        if !cwd.is_dir() {
            return Err(failure("declared cwd is not a directory"));
        }
        if declaration.environment.iter().any(|(key, value)| {
            key.is_empty() || key.contains('=') || key.contains('\0') || value.contains('\0')
        }) {
            return Err(failure("invalid declared environment entry"));
        }
        let location = &capture.location;
        let raw_directory = &location.path;
        let capture_directory = &capture.directory;
        if location.material_case.is_some() {
            keelume_store::text_publication::verify_private_directory(
                capture_directory,
                raw_directory,
            )
            .map_err(|error| AppError::from(error).with_stage("evidence_raw_privacy"))?;
        }
        let mut command = Command::new(&executable);
        command
            .args(&declaration.argv)
            .current_dir(&cwd)
            .env_clear()
            .envs(&declaration.environment)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .stdin(if input.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            });
        // Read the configured Command, not expected manifest values. Child
        // self-report remains a separate observation with its own limitations.
        let launch = EvidenceLaunchObservationV1 {
            executable: command
                .get_program()
                .to_str()
                .ok_or_else(|| failure("non-UTF8 executable"))?
                .into(),
            argv: command
                .get_args()
                .map(|v| {
                    v.to_str()
                        .map(str::to_owned)
                        .ok_or_else(|| failure("non-UTF8 argument"))
                })
                .collect::<Result<_, _>>()?,
            cwd: command
                .get_current_dir()
                .and_then(Path::to_str)
                .ok_or_else(|| failure("non-UTF8 cwd"))?
                .into(),
            environment: command
                .get_envs()
                .map(|(key, value)| {
                    Ok((
                        key.to_str()
                            .ok_or_else(|| failure("non-UTF8 env key"))?
                            .to_owned(),
                        value
                            .and_then(|v| v.to_str())
                            .ok_or_else(|| failure("absent env value"))?
                            .to_owned(),
                    ))
                })
                .collect::<Result<BTreeMap<_, _>, AppError>>()?,
            executable_digest,
            pid: None,
            spawn_error: None,
        };
        let binding = digest(&keelume_model::canonicalize_json_value_v1(
            &serde_json::json!({
                "kind":"evidence_prepared_launch", "role":role, "launch":launch,
                "limits":limits, "stdin":input.as_ref().map(|value| &value.binding),
                "capture_location":raw_directory,
            }),
        )?);
        location.revalidate()?;
        #[cfg(unix)]
        revalidate_raw_directory(capture_directory, raw_directory)?;
        let stdout = raw_file(capture_directory, raw_directory, role, "stdout")?;
        let stderr = raw_file(capture_directory, raw_directory, role, "stderr")?;
        Ok(Self {
            role: role.into(),
            command,
            launch,
            limits: limits.clone(),
            binding,
            stdout,
            stderr,
            input,
        })
    }
    pub(crate) fn binding(&self) -> &Sha256Digest {
        &self.binding
    }
    pub(crate) fn launch(&self) -> &EvidenceLaunchObservationV1 {
        &self.launch
    }
    pub(crate) fn spawn(
        mut self,
        claim: FreshEvidenceClaim<'_>,
        operation: &OperationKey,
    ) -> Result<RunningProcess, AppError> {
        claim.consume_for(operation, &self.role, &self.binding)?;
        let started = Instant::now();
        let (started_unix_ms, clock_error) = match unix_ms() {
            Ok(ms) => (ms, None),
            Err(e) => (0, Some(e)),
        };
        let child = match tool_digest(Path::new(&self.launch.executable)) {
            Ok(actual) if actual == self.launch.executable_digest => match self.command.spawn() {
                Ok(child) => {
                    self.launch.pid = Some(child.id());
                    Some(child)
                }
                Err(error) => {
                    self.launch.spawn_error = Some(error.to_string());
                    None
                }
            },
            Ok(_) => {
                self.launch.spawn_error = Some("executable changed after durable claim".into());
                None
            }
            Err(error) => {
                self.launch.spawn_error =
                    Some(format!("pre-spawn executable observation: {error}"));
                None
            }
        };
        Ok(RunningProcess {
            prepared: self,
            child,
            started,
            started_unix_ms,
            clock_error,
        })
    }
}

/// Returned immediately after spawn; drop the Store writer before finish.
/// No drain thread or blocking Child::wait is ever created.
pub(crate) struct RunningProcess {
    prepared: PreparedProcess,
    child: Option<Child>,
    started: Instant,
    started_unix_ms: u64,
    clock_error: Option<String>,
}
struct CaptureSink {
    file: File,
    maximum: u64,
    observed: u64,
    retained: u64,
    eof: bool,
    error: Option<String>,
    exceeded: bool,
    hash: Sha256,
}
impl CaptureSink {
    fn new(file: File, maximum: u64) -> Self {
        Self {
            file,
            maximum,
            observed: 0,
            retained: 0,
            eof: false,
            error: None,
            exceeded: false,
            hash: Sha256::new(),
        }
    }
    fn drain<R: Read>(&mut self, pipe: &mut Option<R>) {
        let Some(reader) = pipe else {
            return;
        };
        let mut buffer = [0u8; 65536];
        match reader.read(&mut buffer) {
            Ok(0) => {
                self.eof = true;
                pipe.take();
            }
            Ok(count) => {
                self.observed = match self.observed.checked_add(count as u64) {
                    Some(value) => value,
                    None => {
                        self.error = Some("observed length overflow".into());
                        pipe.take();
                        return;
                    }
                };
                let keep = (self.maximum.saturating_sub(self.retained)).min(count as u64) as usize;
                if keep != 0 {
                    match self.file.write(&buffer[..keep]) {
                        Ok(written) => {
                            self.hash.update(&buffer[..written]);
                            self.retained += written as u64;
                            if written != keep {
                                self.error = Some("short raw capture write".into());
                            }
                        }
                        Err(error) => self.error = Some(error.to_string()),
                    }
                }
                self.exceeded |= keep != count;
                if self.error.is_some() || self.exceeded {
                    pipe.take();
                }
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) => {}
            Err(error) => {
                self.error = Some(error.to_string());
                pipe.take();
            }
        }
    }
    fn observation(&mut self) -> EvidenceStreamObservationV1 {
        if let Err(error) = self.file.sync_data() {
            self.error.get_or_insert(error.to_string());
        }
        let expected = finish_digest(self.hash.clone());
        match hash_file_at_length(&mut self.file, self.retained) {
            Ok((actual, length)) if actual == expected && length == self.retained => {}
            Ok(_) => {
                self.error
                    .get_or_insert("retained raw content changed".into());
            }
            Err(error) => {
                self.error.get_or_insert(error.to_string());
            }
        }
        EvidenceStreamObservationV1 {
            bytes_observed: self.observed,
            bytes_retained: self.retained,
            eof: self.eof,
            capture_error: self.error.clone(),
            limit_exceeded: self.exceeded,
            digest: expected,
            digest_scope: if self.eof && !self.exceeded && self.error.is_none() {
                "complete"
            } else {
                "retained_prefix"
            }
            .into(),
        }
    }
}
#[cfg(unix)]
fn nonblocking<T: std::os::fd::AsRawFd>(pipe: &T) -> io::Result<()> {
    let fd = pipe.as_raw_fd();
    // SAFETY: fd is borrowed from a live owned pipe; fcntl does not retain it.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the same live descriptor is used, preserving existing flags.
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
#[cfg(not(unix))]
fn nonblocking<T>(_pipe: &T) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "nonblocking capture unavailable",
    ))
}
#[cfg(unix)]
fn poll_pipes(
    stdout: &Option<ChildStdout>,
    stderr: &Option<ChildStderr>,
    stdin: &Option<ChildStdin>,
) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    let mut fds = [
        libc::pollfd {
            fd: stdout.as_ref().map_or(-1, AsRawFd::as_raw_fd),
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: stderr.as_ref().map_or(-1, AsRawFd::as_raw_fd),
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: stdin.as_ref().map_or(-1, AsRawFd::as_raw_fd),
            events: libc::POLLOUT,
            revents: 0,
        },
    ];
    // SAFETY: poll borrows the three initialized entries for this call only.
    let result = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, 10) };
    if result < 0 {
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
    if fds.iter().any(|fd| fd.revents & libc::POLLNVAL != 0) {
        return Err(io::Error::other("capture descriptor became invalid"));
    }
    Ok(())
}
#[cfg(not(unix))]
fn poll_pipes(
    _stdout: &Option<ChildStdout>,
    _stderr: &Option<ChildStderr>,
    _stdin: &Option<ChildStdin>,
) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "nonblocking capture unavailable",
    ))
}
fn signal(status: &ExitStatus) -> Option<i32> {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        status.signal()
    }
    #[cfg(not(unix))]
    {
        let _ = status;
        None
    }
}
fn note_error(current: &mut Option<String>, value: impl Into<String>) {
    let value = value.into();
    match current {
        Some(old) => {
            old.push_str("; ");
            old.push_str(&value);
        }
        None => *current = Some(value),
    }
}
impl RunningProcess {
    pub(crate) fn finish(mut self, cancellation: &EvidenceRunCancellation) -> LiveProcessCapture {
        let mut stdout = self.child.as_mut().and_then(|child| child.stdout.take());
        let mut stderr = self.child.as_mut().and_then(|child| child.stderr.take());
        let mut stdin = self.child.as_mut().and_then(|child| child.stdin.take());
        let mut out = CaptureSink::new(self.prepared.stdout, self.prepared.limits.max_stdout_bytes);
        let mut err = CaptureSink::new(self.prepared.stderr, self.prepared.limits.max_stderr_bytes);
        let mut input = self.prepared.input.map(InputPump::new);
        let mut observation_error = self.clock_error;
        for (result, sink) in [
            (stdout.as_ref().map(nonblocking).transpose(), &mut out),
            (stderr.as_ref().map(nonblocking).transpose(), &mut err),
        ] {
            if let Err(error) = result {
                sink.error = Some(error.to_string());
            }
        }
        if out.error.is_some() {
            stdout.take();
        }
        if err.error.is_some() {
            stderr.take();
        }
        if let Some(pipe) = stdin.as_ref() {
            if let Err(error) = nonblocking(pipe) {
                note_error(&mut observation_error, error.to_string());
                stdin.take();
                if let Some(input) = &mut input {
                    input.error = Some("stdin cannot be made nonblocking".into());
                }
            }
        }
        let timeout = self.started + Duration::from_millis(self.prepared.limits.timeout_ms);
        let mut deadline = timeout
            + Duration::from_millis(self.prepared.limits.termination_grace_ms)
            + Duration::from_millis(self.prepared.limits.drain_timeout_ms);
        let mut status = None;
        let mut stopped = None;
        let mut kill_attempted = false;
        if let Some(child) = self.child.as_mut() {
            loop {
                let now = Instant::now();
                if status.is_none() {
                    match child.try_wait() {
                        Ok(Some(value)) => {
                            status = Some(value);
                            deadline = deadline.min(
                                now + Duration::from_millis(self.prepared.limits.drain_timeout_ms),
                            );
                        }
                        Ok(None) => {}
                        Err(error) => {
                            if observation_error.is_none() {
                                observation_error = Some(error.to_string());
                            }
                            stopped.get_or_insert("capture_error");
                        }
                    }
                }
                if cancellation.is_cancelled() {
                    stopped.get_or_insert("cancelled");
                }
                if now >= timeout && status.is_none() {
                    stopped.get_or_insert("timed_out");
                }
                if out.error.is_some()
                    || err.error.is_some()
                    || out.exceeded
                    || err.exceeded
                    || input.as_ref().is_some_and(|input| input.error.is_some())
                    || observation_error.is_some()
                {
                    stopped.get_or_insert("capture_error");
                }
                if stopped.is_some() && !kill_attempted {
                    kill_attempted = true;
                    stdin.take();
                    if status.is_none() {
                        if let Err(error) = child.kill() {
                            note_error(
                                &mut observation_error,
                                format!("direct child kill: {error}"),
                            );
                        }
                    }
                    deadline = deadline.min(
                        now + Duration::from_millis(self.prepared.limits.termination_grace_ms)
                            + Duration::from_millis(self.prepared.limits.drain_timeout_ms),
                    );
                }
                if now >= deadline {
                    if stdout.is_some() {
                        out.error
                            .get_or_insert("stdout drain deadline elapsed without EOF".into());
                    }
                    if stderr.is_some() {
                        err.error
                            .get_or_insert("stderr drain deadline elapsed without EOF".into());
                    }
                    if status.is_none() {
                        note_error(
                            &mut observation_error,
                            "direct child was not observed reaped before the deadline",
                        );
                    }
                    break;
                }
                out.drain(&mut stdout);
                err.drain(&mut stderr);
                if let Some(input) = &mut input {
                    input.feed(&mut stdin);
                }
                if status.is_some() && stdout.is_none() && stderr.is_none() {
                    break;
                }
                if let Err(error) = poll_pipes(&stdout, &stderr, &stdin) {
                    if observation_error.is_none() {
                        observation_error = Some(error.to_string());
                    }
                    stopped.get_or_insert("capture_error");
                }
            }
        }
        drop(stdout);
        drop(stderr);
        drop(stdin);
        let stdin_complete = input
            .as_ref()
            .is_none_or(|input| input.complete && input.error.is_none());
        if let Some(error) = input.and_then(|input| input.error) {
            note_error(&mut observation_error, error);
        }
        if !stdin_complete {
            note_error(
                &mut observation_error,
                "adapter stdin was not completely delivered and verified",
            );
        }
        let stdout = out.observation();
        let stderr = err.observation();
        match tool_digest(Path::new(&self.prepared.launch.executable)) {
            Ok(after) if after == self.prepared.launch.executable_digest => {}
            Ok(_) => note_error(
                &mut observation_error,
                "executable digest changed after launch",
            ),
            Err(error) => note_error(
                &mut observation_error,
                format!("post-launch executable observation: {error}"),
            ),
        }
        let ended_unix_ms = match unix_ms() {
            Ok(value) => value,
            Err(error) => {
                note_error(&mut observation_error, error);
                0
            }
        };
        let termination = if self.prepared.launch.spawn_error.is_some() {
            "spawn_failed"
        } else if let Some(reason) = stopped {
            reason
        } else if observation_error.is_some()
            || stdout.capture_error.is_some()
            || stderr.capture_error.is_some()
            || stdout.limit_exceeded
            || stderr.limit_exceeded
        {
            "capture_error"
        } else if status.is_some() {
            "exited"
        } else {
            "unknown"
        };
        let observation = EvidenceProcessObservationV1 {
            schema_version: 1,
            kind: "evidence_process_observation".into(),
            role: self.prepared.role,
            launch: self.prepared.launch,
            started_unix_ms: self.started_unix_ms,
            ended_unix_ms,
            elapsed_ms: self
                .started
                .elapsed()
                .as_millis()
                .try_into()
                .unwrap_or(u64::MAX),
            termination: termination.into(),
            exit_code: status.as_ref().and_then(ExitStatus::code),
            signal: status.as_ref().and_then(signal),
            child_reaped: status.is_some(),
            termination_error: observation_error,
            stdin_complete,
            stdout,
            stderr,
        };
        LiveProcessCapture {
            observation,
            stdout: out.file,
            stderr: err.file,
        }
    }
}

pub(crate) struct LiveProcessCapture {
    observation: EvidenceProcessObservationV1,
    stdout: File,
    stderr: File,
}
fn verify_raw(file: &mut File, expected: &EvidenceStreamObservationV1) -> Result<(), AppError> {
    if expected.digest_scope != "complete"
        || !expected.eof
        || expected.capture_error.is_some()
        || expected.limit_exceeded
    {
        return Err(failure(
            "only complete live capture can be passed to the adapter",
        ));
    }
    let (actual, length) =
        hash_file_at_length(file, expected.bytes_retained).map_err(|e| failure(e.to_string()))?;
    if actual != expected.digest
        || length != expected.bytes_retained
        || length != expected.bytes_observed
    {
        return Err(failure(
            "same live raw handle differs from the recorded capture",
        ));
    }
    file.seek(SeekFrom::Start(0))
        .map_err(|e| failure(e.to_string()))?;
    Ok(())
}
impl LiveProcessCapture {
    pub(crate) fn observation(&self) -> &EvidenceProcessObservationV1 {
        &self.observation
    }
    pub(crate) fn complete_stdout(&mut self) -> Result<Vec<u8>, AppError> {
        verify_raw(&mut self.stdout, &self.observation.stdout)?;
        let length = self.observation.stdout.bytes_retained;
        let mut bytes = Vec::new();
        (&mut self.stdout)
            .take(
                length
                    .checked_add(1)
                    .ok_or_else(|| failure("capture length overflow"))?,
            )
            .read_to_end(&mut bytes)
            .map_err(|e| failure(e.to_string()))?;
        if bytes.len() as u64 != length || digest(&bytes) != self.observation.stdout.digest {
            return Err(failure("adapter stdout changed before parsing"));
        }
        Ok(bytes)
    }
    /// Consume the same live files; no path resolver or reconstructed raw handle
    /// exists. The pump verifies again while sending bytes, so a later change
    /// cannot become a successful adapter input observation.
    pub(crate) fn into_adapter_input(
        mut self,
        mut bindings: serde_json::Value,
    ) -> Result<AdapterInput, AppError> {
        verify_raw(&mut self.stdout, &self.observation.stdout)?;
        verify_raw(&mut self.stderr, &self.observation.stderr)?;
        let header = bindings
            .as_object_mut()
            .ok_or_else(|| failure("adapter header bindings must be an object"))?;
        header.insert("schema_version".into(), serde_json::json!(1));
        header.insert("kind".into(), serde_json::json!("evidence_adapter_input"));
        header.insert(
            "native".into(),
            serde_json::to_value(&self.observation).map_err(|e| failure(e.to_string()))?,
        );
        header.insert(
            "stdout_length".into(),
            serde_json::json!(self.observation.stdout.bytes_retained),
        );
        header.insert(
            "stderr_length".into(),
            serde_json::json!(self.observation.stderr.bytes_retained),
        );
        let mut header = keelume_model::canonicalize_json_value_v1(&bindings)?;
        header.push(b'\n');
        let binding = digest(&keelume_model::canonicalize_json_value_v1(
            &serde_json::json!({
                "kind":"evidence_adapter_input_binding", "header_digest":digest(&header),
                "stdout":self.observation.stdout, "stderr":self.observation.stderr,
            }),
        )?);
        Ok(AdapterInput {
            binding,
            header,
            header_offset: 0,
            files: [self.stdout, self.stderr],
            expected: [self.observation.stdout, self.observation.stderr],
            stage: 0,
            consumed: 0,
            hash: Sha256::new(),
        })
    }
}

/// One JSON header line, then exactly stdout_length raw bytes, then exactly
/// stderr_length raw bytes. Native exit status is in the header; nonzero native
/// output remains available to an eligible adapter for honest failure parsing.
pub(crate) struct AdapterInput {
    binding: Sha256Digest,
    header: Vec<u8>,
    header_offset: usize,
    files: [File; 2],
    expected: [EvidenceStreamObservationV1; 2],
    stage: usize,
    consumed: u64,
    hash: Sha256,
}
impl AdapterInput {
    fn read_next(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.header_offset < self.header.len() {
            let count = buffer.len().min(self.header.len() - self.header_offset);
            buffer[..count]
                .copy_from_slice(&self.header[self.header_offset..self.header_offset + count]);
            self.header_offset += count;
            return Ok(count);
        }
        while self.stage < 2 {
            let expected = &self.expected[self.stage];
            if self.consumed == expected.bytes_retained {
                if finish_digest(self.hash.clone()) != expected.digest
                    || self.files[self.stage].metadata()?.len() != expected.bytes_retained
                {
                    return Err(io::Error::other(
                        "native raw changed while streaming to adapter",
                    ));
                }
                self.stage += 1;
                self.consumed = 0;
                self.hash = Sha256::new();
                continue;
            }
            let maximum =
                (expected.bytes_retained - self.consumed).min(buffer.len() as u64) as usize;
            let count = self.files[self.stage].read(&mut buffer[..maximum])?;
            if count == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "native raw ended while streaming",
                ));
            }
            self.hash.update(&buffer[..count]);
            self.consumed += count as u64;
            return Ok(count);
        }
        Ok(0)
    }
}
struct InputPump {
    source: AdapterInput,
    buffer: Box<[u8; 65536]>,
    used: usize,
    offset: usize,
    complete: bool,
    error: Option<String>,
}
impl InputPump {
    fn new(source: AdapterInput) -> Self {
        Self {
            source,
            buffer: Box::new([0; 65536]),
            used: 0,
            offset: 0,
            complete: false,
            error: None,
        }
    }
    fn feed(&mut self, pipe: &mut Option<ChildStdin>) {
        if self.complete || self.error.is_some() {
            return;
        }
        if pipe.is_none() {
            self.error = Some("adapter stdin closed before complete delivery".into());
            return;
        }
        if self.offset == self.used {
            match self.source.read_next(self.buffer.as_mut()) {
                Ok(0) => {
                    self.complete = true;
                    pipe.take();
                    return;
                }
                Ok(count) => {
                    self.offset = 0;
                    self.used = count;
                }
                Err(error) => {
                    self.error = Some(error.to_string());
                    pipe.take();
                    return;
                }
            }
        }
        match pipe
            .as_mut()
            .expect("checked stdin")
            .write(&self.buffer[self.offset..self.used])
        {
            Ok(0) => {
                self.error = Some("zero-length adapter stdin write".into());
                pipe.take();
            }
            Ok(count) => self.offset += count,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) => {}
            Err(error) => {
                self.error = Some(error.to_string());
                pipe.take();
            }
        }
    }
}

#[cfg(all(test, unix))]
pub(crate) fn assert_capture_boundaries() {
    // This boundary witness supplies an actual Child directly to the existing
    // capture owner. It does not test or construct a fresh-claim capability;
    // the public fixture separately checks durable admission and spawn failure.
    fn capture(script: &str, maximum: u64, readonly_stdout: bool) -> LiveProcessCapture {
        let root = tempfile::tempdir().unwrap();
        let raw = root.path().join("raw");
        let (capture_directory, _) =
            create_capture_directory(root.path(), raw_location(root.path(), &raw).unwrap())
                .unwrap();
        let executable = fs::canonicalize("/bin/sh").unwrap();
        let declaration = EvidenceCommandV1 {
            executable: executable.to_str().unwrap().into(),
            argv: vec!["-c".into(), script.into()],
            cwd: ".".into(),
            environment: BTreeMap::new(),
            executable_digest: tool_digest(&executable).unwrap(),
            declared_version: "synthetic capture boundary; no version qualification".into(),
        };
        let limits = EvidenceCaptureLimitsV1 {
            max_stdout_bytes: maximum,
            max_stderr_bytes: maximum,
            timeout_ms: 2000,
            termination_grace_ms: 100,
            drain_timeout_ms: 50,
        };
        let mut prepared = PreparedProcess::prepare(
            root.path(),
            &capture_directory,
            "native",
            &declaration,
            &limits,
            None,
        )
        .unwrap();
        if readonly_stdout {
            // Real write failure on an owned read-only descriptor, not a
            // pre-filled error observation or a fake Child result.
            prepared.stdout = File::open(raw.join("native.stdout")).unwrap();
        }
        let started = Instant::now();
        let child = prepared.command.spawn().unwrap();
        prepared.launch.pid = Some(child.id());
        let result = RunningProcess {
            prepared,
            child: Some(child),
            started,
            started_unix_ms: unix_ms().unwrap(),
            clock_error: None,
        }
        .finish(&EvidenceRunCancellation::new());
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "finite child/capture deadlines failed to finish"
        );
        // Keep the files alive through verification; the captured descriptors
        // are only process-local evidence, never canonical admission inputs.
        assert!(result.observation().launch.pid.is_some());
        result
    }

    let held = capture(
        "(/bin/sleep 1) & printf native; printf stderr >&2",
        1024,
        false,
    );
    let observation = held.observation();
    assert_eq!(observation.exit_code, Some(0));
    assert!(observation.child_reaped);
    assert_eq!(observation.termination, "capture_error");
    assert!(!observation.stdout.eof);
    assert!(!observation.stderr.eof);
    assert!(
        observation
            .stdout
            .capture_error
            .as_ref()
            .unwrap()
            .contains("without EOF")
    );
    assert!(
        observation
            .stderr
            .capture_error
            .as_ref()
            .unwrap()
            .contains("without EOF")
    );
    assert_eq!(observation.stdout.digest_scope, "retained_prefix");
    assert_eq!(observation.stderr.digest_scope, "retained_prefix");

    let overflow = capture("printf 0123456789; printf abcdefghijkl >&2", 4, false);
    let observation = overflow.observation();
    assert_eq!(observation.termination, "capture_error");
    assert!(observation.stdout.limit_exceeded || observation.stderr.limit_exceeded);
    for stream in [&observation.stdout, &observation.stderr] {
        assert!(stream.bytes_retained <= 4);
        if stream.limit_exceeded {
            assert!(stream.bytes_observed > 4);
            assert_eq!(stream.bytes_retained, 4);
            assert_eq!(stream.digest_scope, "retained_prefix");
            assert!(!stream.eof);
        }
    }

    let failed_write = capture("printf actual-output", 1024, true);
    let observation = failed_write.observation();
    assert_eq!(observation.termination, "capture_error");
    assert!(observation.stdout.bytes_observed > 0);
    assert_eq!(observation.stdout.bytes_retained, 0);
    assert!(observation.stdout.capture_error.is_some());
    assert_eq!(observation.stdout.digest_scope, "retained_prefix");
    assert!(!observation.stdout.eof);
    assert!(!observation.stdout.limit_exceeded);
}
