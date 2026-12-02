//! Rebuildable availability: durable revocation precedes owner work; one bundle
//! rename activates availability, with no fallible publication work after success.
use crate::OpenRequest;
use crate::error::{AppError, AppErrorSource};
use keelume_engine::{
    ExecutionLeaseV1, HookContextReceiptV1, HookContextStateV1, LeaseService,
    RuntimeGenerationFactsV1,
};
use keelume_git::{CanonicalAuthority, WorkspaceAuthority};
use keelume_model::{GenerationId, NG_PROTOCOL};
use keelume_store::{Store, lock::RuntimeReadGuard};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

// Owner-local, opt-in intervals; no runtime policy or production tracing API.
#[cfg(test)]
thread_local! {
    static CURRENT_RUNTIME_CHECKS:
        std::cell::RefCell<Option<Vec<(&'static str, u128)>>> =
        const { std::cell::RefCell::new(None) };
}
#[cfg(test)]
pub(crate) fn enable_current_runtime_checks(enabled: bool) {
    CURRENT_RUNTIME_CHECKS.with(|rows| *rows.borrow_mut() = enabled.then(Vec::new));
}
#[cfg(test)]
pub(crate) fn take_current_runtime_checks() -> Vec<(&'static str, u128)> {
    CURRENT_RUNTIME_CHECKS.with(|rows| {
        rows.borrow_mut()
            .as_mut()
            .map(std::mem::take)
            .unwrap_or_default()
    })
}
#[cfg(test)]
struct CurrentRuntimeCheckTiming(&'static str, std::time::Instant);
#[cfg(test)]
impl CurrentRuntimeCheckTiming {
    fn start(call: &'static str) -> Option<Self> {
        CURRENT_RUNTIME_CHECKS.with(|rows| {
            rows.borrow()
                .is_some()
                .then(|| Self(call, std::time::Instant::now()))
        })
    }
}
#[cfg(test)]
impl Drop for CurrentRuntimeCheckTiming {
    fn drop(&mut self) {
        let elapsed = self.1.elapsed().as_nanos();
        CURRENT_RUNTIME_CHECKS.with(|rows| {
            if let Some(rows) = rows.borrow_mut().as_mut() {
                rows.push((self.0, elapsed));
            }
        });
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeNotNeeded {
    NoActiveAttempt,
    ControlledSave,
    PendingSave,
    LeaseUnavailable,
    MultipleActiveAttempts,
    FindingGate,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum RuntimePublication {
    Complete,
    NotNeeded { reason: RuntimeNotNeeded },
    RevokedOnly,
    Historical,
}

/// Activation and the later clock observation are independent facts. A rename
/// or its required readback can outlast the interval checked before activation.
impl RuntimePublication {
    pub(crate) fn original_grant_observation(
        self,
        grant: &keelume_engine::attempt::live::save::SaveOriginalGrantV1,
    ) -> Value {
        let observed_at_ms = current_time_ms()
            .ok()
            .and_then(|now| u64::try_from(now).ok());
        self.original_grant_observation_at(grant, observed_at_ms)
    }

    fn original_grant_observation_at(
        self,
        grant: &keelume_engine::attempt::live::save::SaveOriginalGrantV1,
        observed_at_ms: Option<u64>,
    ) -> Value {
        let status = match (self, observed_at_ms) {
            (Self::Complete, Some(now)) if grant.check_time(now).is_ok() => {
                "preserved_through_publication"
            }
            (Self::Complete, _) => "interval_unconfirmed_after_publication",
            _ => "grant_not_published",
        };
        serde_json::json!({"status":status, "observed_at_ms":observed_at_ms})
    }
}

#[derive(Debug)]
pub enum RuntimePublicationFailure {
    RecoveryRequired(AppError),
    VisibilityUnknown(AppError),
}
impl From<AppError> for RuntimePublicationFailure {
    fn from(error: AppError) -> Self {
        Self::RecoveryRequired(error)
    }
}
impl RuntimePublicationFailure {
    pub(crate) fn into_error(self) -> AppError {
        match self {
            Self::RecoveryRequired(error) => error,
            Self::VisibilityUnknown(error) => runtime_error(
                "runtime_visibility_unknown",
                "runtime availability could not be determined",
            )
            .with_stage("runtime_publication_visibility")
            .with_cause(error),
        }
    }
}

pub struct RevokedRuntime {
    root: PathBuf,
    token: String,
    workspace: RuntimeWorkspace,
    context: HookContextReceiptV1,
    // Captured before this barrier. Historical Exact never constructs this
    // capability, and a stale bundle cannot supply a previous pair.
    previous: Option<ObservedRuntime>,
    peers: Vec<PeerLease>,
    save_original: Option<SaveLeaseOriginal>,
    checked_local_original: Option<PeerLease>,
}

#[derive(Default)]
struct PreviousPublication {
    previous: Option<ObservedRuntime>,
    peers: Vec<PeerLease>,
    save_original: Option<SaveLeaseOriginal>,
    checked_local_original: Option<PeerLease>,
}

/// This record is never a runtime entry. Only the same verified durable Save
/// intent can consume it while the ordinary original lease remains unexpired.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SaveLeaseOriginal {
    fingerprint: String,
    intent_event: String,
    peer: PeerLease,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PeerLease {
    // The separate wire collection supplies this flag. Never encode an
    // unqualified original among a complete publication's eligible peers.
    #[serde(skip)]
    own_workspace_required: bool,
    workspace: RuntimeWorkspace,
    context: Value,
    lease: Value,
}

enum PeerQualification {
    Current(ObservedRuntime),
    RequiresOwnWorkspace(AppError),
}

impl PeerQualification {
    fn into_current(self) -> Result<ObservedRuntime, AppError> {
        match self {
            Self::Current(pair) => Ok(pair),
            Self::RequiresOwnWorkspace(reason) => Err(reason),
        }
    }
}

impl PeerLease {
    fn capture(
        workspace: RuntimeWorkspace,
        context: &HookContextReceiptV1,
        lease: &ExecutionLeaseV1,
    ) -> Result<Self, AppError> {
        Ok(Self {
            own_workspace_required: false,
            workspace,
            context: encode_value(context, "runtime_peer_context")?,
            lease: encode_value(lease, "runtime_peer_lease")?,
        })
    }

    fn pair(&self, source: &RuntimeGenerationFactsV1) -> Result<ObservedRuntime, AppError> {
        let context = LeaseService::decode_context_receipt_v1(&encode(
            &self.context,
            "runtime_peer_context",
        )?)
        .map_err(capsule_error)?;
        let lease = LeaseService::decode_lease_v1(&encode(&self.lease, "runtime_peer_lease")?)
            .map_err(capsule_error)?;
        LeaseService::validate_lease_context(source, &lease, &context).map_err(capsule_error)?;
        Ok(ObservedRuntime {
            context,
            lease: Some(lease),
        })
    }

    fn recorded_pair(
        &self,
        generation: &RuntimeGenerationFactsV1,
        source: &crate::read_view::acquisition::CurrentReadV2,
    ) -> Result<ObservedRuntime, AppError> {
        let pair = self.pair(generation)?;
        let lease = pair.lease.as_ref().expect("peer lease");
        let Some(record) = source.initialized()?.attempt.record(lease.attempt_id()) else {
            return Err(runtime_error("context_revoked", "peer Attempt is absent"));
        };
        if record.root() != lease.attempt_record_root()
            || record.implementer_reference() != lease.actor()
        {
            return Err(runtime_error(
                "context_revoked",
                "peer lease and current Attempt workspace or actor differ",
            ));
        }
        Ok(pair)
    }

    /// A complete publication already qualified this peer. If a fresh lease was
    /// issued after remount, its exact issue-time workspace must still be live and
    /// the checked workspace must independently match the original Attempt receipt.
    fn owner_pair(
        &self,
        generation: &RuntimeGenerationFactsV1,
        source: &crate::read_view::acquisition::CurrentReadV2,
    ) -> Result<ObservedRuntime, AppError> {
        let pair = self.recorded_pair(generation, source)?;
        let lease = pair.lease.as_ref().expect("peer lease");
        let record = source
            .initialized()?
            .attempt
            .record(lease.attempt_id())
            .expect("checked record");
        let identity = |root: &RuntimeRoot| keelume_model::workspace::FileIdentity {
            device: root.device,
            inode: root.inode,
        };
        if !record.matches_runtime_workspace(
            identity(&self.workspace.canonical),
            identity(&self.workspace.implementation),
        ) {
            let roots = OpenRequest {
                canonical_root: self.workspace.canonical.path.clone(),
                implementation_root: self.workspace.implementation.path.clone(),
            };
            let authority = crate::binding::bind(generation.project_id.clone(), &roots)?;
            let facts = crate::attempt::git_probe::workspace_facts(&authority)?;
            if !self
                .workspace
                .matches_issuance(&RuntimeWorkspace::from_authority(&authority)?)
                || !record.matches_runtime_workspace_facts(&facts)
                || &authority.binding().head != lease.workspace_head()
            {
                return Err(runtime_error(
                    "context_revoked",
                    "peer lease does not match its live issuance workspace and the Attempt receipt",
                ));
            }
            authority.revalidate(keelume_git::RevalidationMode::PinnedHead)?;
        }
        Ok(pair)
    }

    fn live_original(
        &self,
        generation: &RuntimeGenerationFactsV1,
        source: &crate::read_view::acquisition::CurrentReadV2,
        now: i64,
    ) -> Result<ObservedRuntime, AppError> {
        // An unqualified original can be retained while its checkout is
        // unavailable. Only qualify() may use it to construct an eligible pair.
        let previous = self.recorded_pair(generation, source)?;
        let lease = previous.lease.as_ref().expect("peer lease");
        LeaseService::validate_existing_lease_at(
            generation,
            lease,
            &previous.context,
            lease.actor(),
            now,
        )
        .map_err(capsule_error)?;
        Ok(previous)
    }
    /// Requalification borrows the transaction's checked owner cut. The peer's
    /// saved receipt and original clock interval are inputs, never fresh rights.
    fn requalify(
        &self,
        store: &Store,
        source: &mut crate::read_view::acquisition::CurrentReadV2,
    ) -> Result<ObservedRuntime, AppError> {
        self.qualify(store, source, None, None)?.into_current()
    }

    fn qualify(
        &self,
        store: &Store,
        source: &mut crate::read_view::acquisition::CurrentReadV2,
        local_authority: Option<&WorkspaceAuthority>,
        save: Option<&crate::attempt::save::PreparedSave>,
    ) -> Result<PeerQualification, AppError> {
        let generation = runtime_generation(store)?;
        let now = current_time_ms()?;
        let previous = self.live_original(&generation, source, now)?;
        let lease = previous.lease.as_ref().expect("peer lease");
        let pending = source
            .initialized()?
            .attempt
            .pending_save_for_workspace(lease.attempt_id());
        if pending && save.is_none() {
            // Keep the existing-lease read's public stage and retain the Save owner's cause.
            return Ok(PeerQualification::RequiresOwnWorkspace(
                pending_save_denial().with_stage("runtime_current_attempt"),
            ));
        }
        // The writer already bound its own physical roots and pinned HEAD.
        // Qualifying another checkout requires its separate Git observation.
        let discovered;
        let authority = if let Some(held) = local_authority {
            if !self
                .workspace
                .matches_issuance(&RuntimeWorkspace::from_authority(held)?)
            {
                return Err(runtime_error(
                    "runtime_workspace_mismatch",
                    "different predecessor workspace",
                ));
            }
            held
        } else {
            let roots = OpenRequest {
                canonical_root: store.root().as_path().to_owned(),
                implementation_root: self.workspace.implementation.path.clone(),
            };
            // A reachable original mount can still have temporarily unavailable
            // Git administration. The bind below owns that deferred outcome.
            self.workspace.validate_mount(&roots)?;
            discovered = match WorkspaceAuthority::bind_current(
                keelume_git::ProjectLocator {
                    project_id: generation.project_id.clone(),
                    canonical_root: roots.canonical_root,
                },
                roots.implementation_root,
            ) {
                Ok(authority) => authority,
                Err(error) => {
                    return Ok(PeerQualification::RequiresOwnWorkspace(
                        AppError::from(error).with_stage("runtime_peer_git_binding"),
                    ));
                }
            };
            &discovered
        };
        if !self
            .workspace
            .matches_issuance(&RuntimeWorkspace::from_authority(authority)?)
        {
            return Err(runtime_error(
                "runtime_workspace_mismatch",
                "the original peer issuance workspace changed",
            ));
        }
        let exact_save =
            save.is_some_and(|s| s.matches_recovery_lease(lease, &authority.binding().head));
        if pending && !exact_save {
            return Err(pending_save_denial());
        }
        if !exact_save && &authority.binding().head != lease.workspace_head() {
            return Err(runtime_error(
                "context_revoked",
                "peer workspace HEAD changed",
            ));
        }
        let capsule = crate::attempt::current::active_capsule(
            store,
            source,
            authority,
            lease.attempt_id(),
            lease.actor(),
        )?;
        let (facts, owner) = current_runtime_facts(source, &capsule)?;
        let revoked = revoked_context(&generation, Some(&previous.context))?;
        let context =
            LeaseService::current_from_facts(&revoked, &facts, &owner).map_err(capsule_error)?;
        let lease = LeaseService::preserve_for_facts_at(
            &generation,
            &facts,
            &context,
            &owner,
            capsule.workspace_head(),
            (&previous.context, lease),
            now,
        )
        .map_err(capsule_error)?;
        authority.revalidate(keelume_git::RevalidationMode::PinnedHead)?;
        LeaseService::validate_existing_lease_at(
            &generation,
            &lease,
            &context,
            lease.actor(),
            current_time_ms()?,
        )
        .map_err(capsule_error)?;
        Ok(PeerQualification::Current(ObservedRuntime {
            context,
            lease: Some(lease),
        }))
    }
}

fn pending_save_denial() -> AppError {
    runtime_error("context_revoked", "workspace has an unresolved Save")
        .with_stage("runtime_pending_save")
}

fn require_no_pending_save(
    source: &crate::read_view::acquisition::CurrentReadV2,
    attempt: &keelume_model::AttemptId,
) -> Result<(), AppError> {
    if source
        .initialized()?
        .attempt
        .pending_save_for_workspace(attempt)
    {
        return Err(pending_save_denial());
    }
    Ok(())
}

struct ObservedRuntime {
    context: HookContextReceiptV1,
    lease: Option<ExecutionLeaseV1>,
}
impl RevokedRuntime {
    pub fn context(&self) -> &HookContextReceiptV1 {
        &self.context
    }
}

/// Proof of a durable canonical-only revocation. Deliberately not a
/// RevokedRuntime: it cannot be passed to any writable bundle publisher.
pub(crate) struct RecoveryRevocation {
    root: PathBuf,
    token: String,
    canonical: RuntimeRoot,
    context: HookContextReceiptV1,
}

/// Rebuildable runtime binding, captured only from checked WorkspaceAuthority.
/// A hook checks paths and directory identities without discovering Git again.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RuntimeRoot {
    path: PathBuf,
    device: u64,
    inode: u64,
}
impl RuntimeRoot {
    fn validate(&self, requested: &Path) -> Result<(), AppError> {
        let normalized = fs::canonicalize(requested)
            .map_err(|e| AppError::io("runtime_workspace_binding", requested, e))?;
        let metadata = fs::metadata(&normalized)
            .map_err(|e| AppError::io("runtime_workspace_binding", &normalized, e))?;
        if normalized != self.path
            || !metadata.is_dir()
            || metadata.dev() != self.device
            || metadata.ino() != self.inode
        {
            return Err(runtime_error(
                "runtime_workspace_mismatch",
                "caller root does not match the published directory identity",
            )
            .with_stage("runtime_workspace_binding"));
        }
        Ok(())
    }
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RuntimeWorkspace {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    durable: Option<keelume_git::DurableRootBinding>,
    canonical: RuntimeRoot,
    implementation: RuntimeRoot,
}
impl RuntimeWorkspace {
    fn from_authority(authority: &WorkspaceAuthority) -> Result<Self, AppError> {
        let canonical = authority.canonical_root_identity();
        let implementation = authority.implementation_root_identity();
        Ok(Self {
            durable: authority.durable_binding()?,
            canonical: RuntimeRoot {
                path: authority.canonical_root().to_owned(),
                device: canonical.device,
                inode: canonical.inode,
            },
            implementation: RuntimeRoot {
                path: authority.implementation_root().to_owned(),
                device: implementation.device,
                inode: implementation.inode,
            },
        })
    }

    // An untagged publication retains only its exact original mount.
    fn matches_issuance(&self, observed: &Self) -> bool {
        self.canonical == observed.canonical
            && self.implementation == observed.implementation
            && self
                .durable
                .as_ref()
                .is_none_or(|pin| observed.durable.as_ref() == Some(pin))
    }

    fn validate_predecessor(&self, current: &Self) -> Result<bool, AppError> {
        let same_workspace = self.implementation.path == current.implementation.path;
        let same_mount = self.canonical.device == current.canonical.device
            && (!same_workspace || self.implementation.device == current.implementation.device);
        if self.canonical.path != current.canonical.path
            || self.canonical.inode != current.canonical.inode
            || (same_workspace && self.implementation.inode != current.implementation.inode)
        {
            return Err(reopen_error("the published workspace directory changed"));
        }
        if let Some(pin) = &self.durable {
            require_canonical_pin(&self.canonical, pin, current.durable.as_ref())?;
            if same_workspace
                && (Some(pin) != current.durable.as_ref()
                    || self.implementation.path != pin.implementation_root.path
                    || self.implementation.inode != pin.implementation_root.inode)
            {
                return Err(reopen_error(
                    "the published workspace or Git administration changed",
                ));
            }
        } else if !same_mount {
            return Err(reopen_error(
                "the untagged publication requires its original mount",
            ));
        }
        Ok(same_mount)
    }

    fn validate_mount(&self, roots: &OpenRequest) -> Result<(), AppError> {
        self.canonical.validate(&roots.canonical_root)?;
        self.implementation.validate(&roots.implementation_root)
    }

    fn validate(&self, roots: &OpenRequest) -> Result<(), AppError> {
        self.validate_mount(roots)?;
        if let Some(pin) = &self.durable {
            let physical = keelume_git::PhysicalRoots::observe(
                &roots.canonical_root,
                &roots.implementation_root,
            )?;
            if physical.durable_binding()?.as_ref() != Some(pin) {
                return Err(reopen_error(
                    "the published workspace or Git administration changed",
                ));
            }
            physical.revalidate()?;
        }
        Ok(())
    }
}

// A canonical-only operation can qualify the canonical checkout and Git
// administration while the former implementation worktree is unavailable.
fn require_canonical_pin(
    root: &RuntimeRoot,
    pin: &keelume_git::DurableRootBinding,
    observed: Option<&keelume_git::DurableRootBinding>,
) -> Result<(), AppError> {
    if root.path != pin.canonical_root.path
        || root.inode != pin.canonical_root.inode
        || observed.is_none_or(|live| {
            live.canonical_root != pin.canonical_root
                || live.canonical_git_dir != pin.canonical_git_dir
                || live.common_dir != pin.common_dir
        })
    {
        return Err(reopen_error(
            "the canonical checkout, Git directories or APFS volume changed",
        ));
    }
    Ok(())
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BarrierWire {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    save_original: Option<SaveLeaseOriginal>,
    schema_version: u64,
    protocol: String,
    generation_id: String,
    profile: Value,
    token: String,
    workspace: RuntimeWorkspace,
    revoked_context: Value,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    peers: Vec<PeerLease>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    deferred_peer_originals: Vec<PeerLease>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RecoveryBarrierWire {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    canonical_pin: Option<keelume_git::DurableRootBinding>,
    schema_version: u64,
    protocol: String,
    generation_id: String,
    profile: Value,
    kind: RecoveryBarrierKind,
    token: String,
    canonical: RuntimeRoot,
    revoked_context: Value,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    peers: Vec<PeerLease>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    deferred_peer_originals: Vec<PeerLease>,
}
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum RecoveryBarrierKind {
    CanonicalRevoked,
}
#[derive(Clone, Debug, Eq, PartialEq)]
enum BarrierBinding {
    Workspace(RuntimeWorkspace),
    CanonicalOnly(RuntimeRoot),
}
impl BarrierBinding {
    fn validate(&self, roots: &OpenRequest) -> Result<(), AppError> {
        match self {
            Self::Workspace(workspace) => workspace.validate(roots),
            Self::CanonicalOnly(canonical) => canonical.validate(&roots.canonical_root),
        }
    }
}
struct CheckedBarrier {
    canonical_pin: Option<keelume_git::DurableRootBinding>,
    save_original: Option<SaveLeaseOriginal>,
    peers: Vec<PeerLease>,
    source: RuntimeGenerationFactsV1,
    token: String,
    binding: BarrierBinding,
    context: HookContextReceiptV1,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BundleWire {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    peers: Vec<PeerLease>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    deferred_peer_originals: Vec<PeerLease>,
    schema_version: u64,
    protocol: String,
    generation_id: String,
    profile: Value,
    token: String,
    workspace: RuntimeWorkspace,
    context: Value,
    lease: Option<Value>,
    not_needed: Option<RuntimeNotNeeded>,
}
struct CheckedBundle {
    not_needed: Option<RuntimeNotNeeded>,
    peers: Vec<PeerLease>,
    source: RuntimeGenerationFactsV1,
    token: String,
    workspace: RuntimeWorkspace,
    context: HookContextReceiptV1,
    lease: Option<ExecutionLeaseV1>,
}

/// Keeps the runtime read lock through the caller's pure decision. Acquisition
/// independently checks canonical generation and supported owner completeness
/// with a read-only Store cut;
/// this is not the former runtime-only hot path and its cost is unmeasured.
pub(crate) struct RuntimeSnapshot {
    pub(crate) source: RuntimeGenerationFactsV1,
    _guard: RuntimeReadGuard,
    pub(crate) context: HookContextReceiptV1,
    pub(crate) lease: Option<ExecutionLeaseV1>,
    pub(crate) workspace_scopes: Option<keelume_engine::attempt::live::AttemptWorkspaceEditFactsV1>,
    pub(crate) declared_tool_exclusions: Option<Vec<keelume_model::RepoRelativePath>>,
}

#[cfg(test)]
pub(crate) fn revoke_current_owner(
    store: &Store,
    authority: &WorkspaceAuthority,
    lease: &keelume_store::lock::WriterLease,
    source: &crate::read_view::acquisition::CurrentReadV2,
) -> Result<RevokedRuntime, AppError> {
    // This test entry accepts a separately retained source, including a stale
    // pre-orphan observation. Admission must use its original dependencies.
    check_current_writer(store, lease)?;
    validate_bootstrap_source(source, &authority.binding().project_id)?;
    ensure_source_current(store, source)?;
    let mut current = crate::project_bootstrap::read::acquire(store)?;
    revoke_current_transaction(store, authority, lease, &mut current, true)
}

pub(crate) fn revoke_current_transaction(
    store: &Store,
    authority: &WorkspaceAuthority,
    lease: &keelume_store::lock::WriterLease,
    source: &mut crate::read_view::acquisition::CurrentReadV2,
    retain_peers: bool,
) -> Result<RevokedRuntime, AppError> {
    check_current_writer(store, lease)?;
    validate_bootstrap_source(source, &authority.binding().project_id)?;
    // Preparation below has no effects. Its successful path is guarded once
    // immediately before persist_barrier by persist_current_revocation.
    revoke_from_source(store, authority, source, retain_peers)
}

/// A Save intent changes the owner cut before revocation. Validate a deferred
/// predecessor while it can still prove its own original authority under this writer.
pub(crate) fn prepare_save_revocation(
    store: &Store,
    authority: &WorkspaceAuthority,
    writer: &keelume_store::lock::WriterLease,
    save: &crate::attempt::save::PreparedSave,
    source: &mut crate::read_view::acquisition::CurrentReadV2,
) -> Result<RevokedRuntime, AppError> {
    check_current_writer(store, writer)?;
    validate_bootstrap_source(source, &authority.binding().project_id)?;
    let revoked = prepare_current_revocation(store, authority, source, Some(save))?;
    if let Some(grant) = save.original_grant() {
        let original = revoked
            .checked_local_original
            .as_ref()
            .ok_or_else(original_grant_unavailable)?;
        let pair = original.pair(&runtime_generation(store)?)?;
        let lease = pair.lease.as_ref().expect("checked local lease");
        if !lease.matches_original_save_grant(grant)
            || !save.matches_original_lease(lease, &authority.binding().head)
        {
            return Err(original_grant_unavailable());
        }
    }
    Ok(revoked)
}

/// Select the same physical predecessor as the Save writer, before the caller
/// fixes its request. This read creates no barrier and grants no rights.
pub(crate) fn observe_save_original(
    store: &Store,
    source: &mut crate::read_view::acquisition::CurrentReadV2,
    authority: &WorkspaceAuthority,
    proposal: &keelume_engine::attempt::live::save::SaveBindingProposalV2,
    start_event: keelume_model::Sha256Digest,
    issued_at_ms: u64,
    expires_at_ms: u64,
) -> Result<keelume_engine::attempt::live::save::SaveOriginalGrantV1, AppError> {
    let _guard = RuntimeReadGuard::acquire(&store.root().authority_path())
        .map_err(|e| AppError::from(e).with_stage("runtime_read_lock"))?;
    let generation = runtime_generation(store)?;
    let workspace = RuntimeWorkspace::from_authority(authority)?;
    let prior = previous_for_workspace(
        store,
        authority,
        &workspace,
        &generation,
        source,
        None,
        true,
    )?;
    let original = prior
        .checked_local_original
        .ok_or_else(original_grant_unavailable)?;
    let pair = original.pair(&generation)?;
    let lease = pair.lease.as_ref().expect("checked local lease");
    let grant = keelume_engine::attempt::live::save::SaveOriginalGrantV1 {
        start_event,
        issued_at_ms,
        expires_at_ms,
        source_lease_root: lease.lease_root().clone(),
    };
    if !proposal.is_current_approval()
        || lease.attempt_id() != proposal.attempt_id()
        || lease.actor() != proposal.actor_reference()
        || lease.attempt_record_root() != proposal.original_attempt_record_root()
        || lease.workspace_head() != &authority.binding().head
        || !lease.matches_original_save_grant(&grant)
    {
        return Err(original_grant_unavailable());
    }
    Ok(grant)
}

fn original_grant_unavailable() -> AppError {
    runtime_error(
        "original_grant_unavailable",
        "Save requires the selected original grant on this Attempt and workspace",
    )
}

pub(crate) fn persist_save_revocation(
    store: &Store,
    authority: &WorkspaceAuthority,
    writer: &keelume_store::lock::WriterLease,
    save: &crate::attempt::save::PreparedSave,
    source: &crate::read_view::acquisition::CurrentReadV2,
    revoked: &mut RevokedRuntime,
) -> Result<(), AppError> {
    check_current_writer(store, writer)?;
    if revoked.workspace != RuntimeWorkspace::from_authority(authority)? {
        return Err(runtime_error(
            "runtime_workspace_mismatch",
            "Save revocation workspace changed",
        ));
    }
    let receipt = save.intent_receipt().ok_or_else(pending_save_denial)?;
    let fingerprint = save
        .recovery_fingerprint()
        .ok_or_else(pending_save_denial)?;
    if let Some(original) = &revoked.checked_local_original {
        let pair = original.pair(&runtime_generation(store)?)?;
        let lease = pair.lease.as_ref().expect("peer lease");
        if save.matches_recovery_lease(lease, &authority.binding().head) {
            revoked.save_original = Some(SaveLeaseOriginal {
                fingerprint: fingerprint.as_str().to_owned(),
                intent_event: receipt.event_digest.as_str().to_owned(),
                peer: original.clone(),
            });
        }
    }
    persist_current_revocation(store, authority, source, revoked)
}

fn check_current_writer(
    store: &Store,
    lease: &keelume_store::lock::WriterLease,
) -> Result<(), AppError> {
    let path = store.root().authority_path();
    let metadata = fs::symlink_metadata(&path)
        .map_err(|error| AppError::io("runtime_writer_identity", &path, error))?;
    let identity = lease.identity();
    if lease.generation_id() != store.generation_id()
        || !metadata.is_dir()
        || metadata.dev() != identity.st_dev
        || metadata.ino() != identity.st_ino
    {
        return Err(runtime_error(
            "writer_lease_mismatch",
            "current mutation does not hold this authority directory",
        ));
    }
    Ok(())
}

/// Recovery has canonical identity only. Do not inspect or reconstruct the old
/// implementation workspace, and never return a writable publication token.
#[cfg(test)]
pub(crate) fn revoke_current_recovery_abort(
    store: &Store,
    authority: &CanonicalAuthority,
    lease: &keelume_store::lock::WriterLease,
    source: &crate::read_view::acquisition::CurrentReadV2,
) -> Result<RecoveryRevocation, AppError> {
    revoke_current_canonical_target(store, authority, lease, source, None)
}

pub(crate) fn revoke_current_canonical_target(
    store: &Store,
    authority: &CanonicalAuthority,
    lease: &keelume_store::lock::WriterLease,
    source: &crate::read_view::acquisition::CurrentReadV2,
    affected: Option<&keelume_model::AttemptId>,
) -> Result<RecoveryRevocation, AppError> {
    check_current_writer(store, lease)?;
    validate_bootstrap_source(source, authority.project_id())?;
    authority.revalidate()?;
    ensure_source_current(store, source)?;
    let generation = runtime_generation(store)?;
    let (barrier_path, bundle_path) = runtime_paths(store.root().as_path());
    let current = keelume_git::PhysicalRoots::observe(
        authority.canonical_root(),
        authority.canonical_root(),
    )?;
    let canonical_pin = current.durable_binding()?;
    current.revalidate()?;
    let mut peers = Vec::new();
    let previous = match fs::read(&barrier_path) {
        Ok(bytes) => {
            let barrier = observed_barrier(store.root().as_path(), &bytes)?;
            LeaseService::validate_context_generation(&generation, &barrier.context)
                .map_err(capsule_error)?;
            let root = match &barrier.binding {
                BarrierBinding::Workspace(workspace) => &workspace.canonical,
                BarrierBinding::CanonicalOnly(root) => root,
            };
            let prior_pin = match &barrier.binding {
                BarrierBinding::Workspace(workspace) => workspace.durable.as_ref(),
                BarrierBinding::CanonicalOnly(_) => barrier.canonical_pin.as_ref(),
            };
            if let Some(pin) = prior_pin {
                require_canonical_pin(root, pin, canonical_pin.as_ref())?;
            } else {
                root.validate(authority.canonical_root())?;
            }
            let same_mount = root.device == authority.canonical_root_identity().device;
            // Decoding and pair comparison need no access to the old checkout.
            let (bundle, mut entries) = held_entries(&barrier, &bundle_path)?;
            let mut context = barrier.context;
            if let Some(bundle) = bundle {
                context = bundle.context;
                if let Some(lease) = bundle.lease {
                    entries.push(PeerLease::capture(bundle.workspace, &context, &lease)?);
                }
            }
            if same_mount && let Some(affected) = affected {
                for peer in entries {
                    let observed = peer.pair(&generation)?;
                    if observed.lease.as_ref().expect("peer lease").attempt_id() != affected {
                        peers.push(peer);
                    }
                }
            }
            LeaseService::validate_context_generation(&generation, &context)
                .map_err(capsule_error)?;
            Some(context)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            if bundle_path
                .try_exists()
                .map_err(|error| AppError::io("runtime_bundle_read", &bundle_path, error))?
            {
                return Err(runtime_error(
                    "runtime_barrier_missing",
                    "bundle without a revocation barrier",
                ));
            }
            None
        }
        Err(error) => return Err(AppError::io("runtime_barrier_read", &barrier_path, error)),
    };
    let context = revoked_context(&generation, previous.as_ref())?;
    let identity = authority.canonical_root_identity();
    let canonical = RuntimeRoot {
        path: authority.canonical_root().to_owned(),
        device: identity.device,
        inode: identity.inode,
    };
    canonical.validate(authority.canonical_root())?;
    let token = fresh_token()?;
    let version = peer_wire_version(&peers, 2, 4, 6);
    let (peers, deferred_peer_originals) = partition_peer_originals(peers);
    let barrier = RecoveryBarrierWire {
        canonical_pin,
        schema_version: version,
        peers,
        deferred_peer_originals,
        protocol: NG_PROTOCOL.to_owned(),
        generation_id: generation.generation_id.as_str().to_owned(),
        profile: serde_json::json!(crate::read_view::acquisition::current_profile()),
        kind: RecoveryBarrierKind::CanonicalRevoked,
        token: token.clone(),
        canonical: canonical.clone(),
        revoked_context: encode_value(&context, "runtime_barrier_encode")?,
    };
    authority.revalidate()?;
    ensure_source_current(store, source)?;
    persist_barrier(store, &encode(&barrier, "runtime_barrier_encode")?)?;
    Ok(RecoveryRevocation {
        root: store.root().as_path().to_owned(),
        token,
        canonical,
        context,
    })
}

pub(crate) fn confirm_current_recovery_abort(
    store: &Store,
    authority: &CanonicalAuthority,
    revoked: &RecoveryRevocation,
    source: &crate::read_view::acquisition::CurrentReadV2,
) -> Result<(), AppError> {
    authority.revalidate()?;
    validate_bootstrap_source(source, authority.project_id())?;
    revoked.canonical.validate(authority.canonical_root())?;
    let barrier = read_barrier(store.root().as_path())?;
    LeaseService::validate_context_generation(&runtime_generation(store)?, &barrier.context)
        .map_err(capsule_error)?;
    if revoked.root != store.root().as_path()
        || barrier.token != revoked.token
        || barrier.binding != BarrierBinding::CanonicalOnly(revoked.canonical.clone())
        || barrier.context != revoked.context
    {
        return Err(runtime_error(
            "runtime_revocation_mismatch",
            "recovery revocation was superseded",
        )
        .with_stage("runtime_recovery_binding"));
    }
    ensure_source_current(store, source)
}

pub fn revoke_before_owner(
    store: &Store,
    authority: &WorkspaceAuthority,
) -> Result<RevokedRuntime, AppError> {
    // Historical/current callers require a settled complete supported source.
    // Missing mutations instead borrow their actual under-writer owner facts.
    let mut source = verified_genesis_source(store, authority)?;
    revoke_from_source(store, authority, &mut source, false)
}

fn revoke_from_source(
    store: &Store,
    authority: &WorkspaceAuthority,
    source: &mut crate::read_view::acquisition::CurrentReadV2,
    retain_peers: bool,
) -> Result<RevokedRuntime, AppError> {
    let mut revoked = match prepare_current_revocation(store, authority, source, None) {
        Ok(revoked) => revoked,
        Err(error) => {
            // Preserve authority/source refusal precedence without repeating
            // these guards on the successful, still-effect-free path.
            authority.revalidate(keelume_git::RevalidationMode::PinnedHead)?;
            ensure_source_current(store, source)?;
            return Err(error);
        }
    };
    if !retain_peers {
        revoked.peers.clear();
        revoked.save_original = None;
    }
    persist_current_revocation(store, authority, source, &revoked)?;
    Ok(revoked)
}

// Preparation has no effects. Explicit issuance validates its complete owner
// result against this proposed barrier before revoking an existing context.
fn prepare_current_revocation(
    store: &Store,
    authority: &WorkspaceAuthority,
    source: &mut crate::read_view::acquisition::CurrentReadV2,
    save: Option<&crate::attempt::save::PreparedSave>,
) -> Result<RevokedRuntime, AppError> {
    let generation = runtime_generation(store)?;
    let workspace = RuntimeWorkspace::from_authority(authority)?;
    let prior = previous_for_workspace(
        store,
        authority,
        &workspace,
        &generation,
        source,
        save,
        save.is_some(),
    )?;
    let context = revoked_context(
        &generation,
        prior.previous.as_ref().map(|value| &value.context),
    )?;
    #[cfg(test)]
    let workspace_timing =
        CurrentRuntimeCheckTiming::start("revoke_from_source.workspace_validate");
    workspace.validate(&authority_roots(authority))?;
    #[cfg(test)]
    drop(workspace_timing);
    let token = fresh_token()?;
    Ok(RevokedRuntime {
        root: store.root().as_path().to_owned(),
        token,
        workspace,
        context,
        previous: prior.previous,
        peers: prior.peers,
        save_original: prior.save_original,
        checked_local_original: prior.checked_local_original,
    })
}

fn persist_current_revocation(
    store: &Store,
    authority: &WorkspaceAuthority,
    source: &crate::read_view::acquisition::CurrentReadV2,
    revoked: &RevokedRuntime,
) -> Result<(), AppError> {
    let (peers, deferred_peer_originals) = partition_peer_originals(revoked.peers.clone());
    let barrier = BarrierWire {
        save_original: revoked.save_original.clone(),
        schema_version: if revoked.save_original.is_some() {
            7
        } else {
            peer_wire_version(&revoked.peers, 1, 3, 5)
        },
        peers,
        deferred_peer_originals,
        protocol: NG_PROTOCOL.to_owned(),
        generation_id: store.generation_id().as_str().to_owned(),
        profile: serde_json::json!(crate::read_view::acquisition::current_profile()),
        token: revoked.token.clone(),
        workspace: revoked.workspace.clone(),
        revoked_context: encode_value(&revoked.context, "runtime_barrier_encode")?,
    };
    #[cfg(test)]
    let git_timing = CurrentRuntimeCheckTiming::start("revoke_from_source.authority_revalidate");
    authority.revalidate(keelume_git::RevalidationMode::PinnedHead)?;
    #[cfg(test)]
    drop(git_timing);
    ensure_source_current(store, source)?;
    persist_barrier(store, &encode(&barrier, "runtime_barrier_encode")?)
}

/// NG-004/NG-007 own explicit active publication and corrupt-runtime repair.
/// Refuse before changing an existing barrier or bundle.
pub(crate) fn revoke_for_publish(
    store: &Store,
    authority: &WorkspaceAuthority,
) -> Result<RevokedRuntime, AppError> {
    let _ = (store, authority);
    Err(AppError::not_yet_migrated(
        "NG-004/NG-007",
        "runtime::revoke_for_publish",
    ))
}
/// NG-004/NG-007 own live issuance. Refuse before revoking any other lease.
pub(crate) fn revoke_for_issue(
    store: &Store,
    authority: &WorkspaceAuthority,
) -> Result<(RevokedRuntime, HookContextReceiptV1), AppError> {
    let _ = (store, authority);
    Err(AppError::not_yet_migrated(
        "NG-004/NG-007",
        "runtime::revoke_for_issue",
    ))
}

fn revoked_context(
    source: &RuntimeGenerationFactsV1,
    previous: Option<&HookContextReceiptV1>,
) -> Result<HookContextReceiptV1, AppError> {
    if let Some(previous) = previous {
        LeaseService::validate_context_generation(source, previous)
            .map_err(|e| capsule_error(e).with_stage("runtime_revoke_gate"))?;
    }
    Ok(match previous {
        Some(current) if current.state() == HookContextStateV1::Current => {
            LeaseService::revoke(current)
                .map_err(|e| capsule_error(e).with_stage("runtime_revoke_gate"))?
        }
        Some(revoked) => revoked.clone(),
        None => LeaseService::bootstrap_revoked_for_generation(source)
            .map_err(|e| capsule_error(e).with_stage("runtime_revoke_gate"))?,
    })
}

/// Single temp/rename/directory-sync implementation for both barrier variants.
fn persist_barrier(store: &Store, bytes: &[u8]) -> Result<(), AppError> {
    let root = store.root().as_path().to_owned();
    let path = runtime_paths(&root).0;
    let parent = path.parent().expect("fixed runtime path");
    fs::create_dir_all(parent).map_err(|e| AppError::io("runtime_barrier_directory", parent, e))?;
    let temp = write_synced_temp(parent, bytes, "runtime_barrier_temp")?;
    fs::rename(&temp, &path).map_err(|e| AppError::io("runtime_barrier_rename", &path, e))?;
    fault("runtime_barrier_sync")?;
    // Persist the barrier and runtime directory ancestry before owner work.
    // Failure leaves revocation unconfirmed, never a permit to mutate.
    for directory in [
        parent.to_owned(),
        root.join(".keelume/.runtime"),
        root.join(".keelume"),
    ] {
        File::open(&directory)
            .and_then(|file| file.sync_all())
            .map_err(|e| AppError::io("runtime_barrier_sync", &directory, e))?;
    }
    Ok(())
}

pub fn publish_after_owner(
    store: &Store,
    authority: &WorkspaceAuthority,
    revoked: RevokedRuntime,
) -> Result<RuntimePublication, RuntimePublicationFailure> {
    validate_revocation(store, &revoked)?;
    if revoked.workspace != RuntimeWorkspace::from_authority(authority)? {
        return Err(runtime_error(
            "runtime_workspace_mismatch",
            "publication authority differs from revocation",
        )
        .into());
    }
    let source = verified_genesis_source(store, authority)?;
    LeaseService::validate_context_generation(&runtime_generation(store)?, revoked.context())
        .map_err(capsule_error)?;
    if revoked.context().state() != HookContextStateV1::Revoked {
        return Err(runtime_error(
            "runtime_bundle_corrupt",
            "genesis projection must remain revoked",
        )
        .into());
    }
    ensure_source_current(store, &source)?;
    let context = revoked.context().clone();
    publish_bundle(
        store,
        revoked,
        &context,
        None,
        RuntimePublication::NotNeeded {
            reason: RuntimeNotNeeded::NoActiveAttempt,
        },
    )
}

fn runtime_generation(store: &Store) -> Result<RuntimeGenerationFactsV1, AppError> {
    let keelume_model::declaration::DeclarationPayload::Project(project) =
        &store.project_artifact().payload
    else {
        return Err(runtime_error(
            "runtime_project_mismatch",
            "runtime source is not Project authority",
        ));
    };
    Ok(RuntimeGenerationFactsV1 {
        project_id: project.id.clone(),
        generation_id: store.generation_id().clone(),
    })
}

fn ensure_source_current(
    store: &Store,
    source: &crate::read_view::acquisition::CurrentReadV2,
) -> Result<(), AppError> {
    #[cfg(test)]
    let _source_timing = CurrentRuntimeCheckTiming::start("ensure_source_current.view_check");
    source.check(store)
}

fn validate_bootstrap_source(
    source: &crate::read_view::acquisition::CurrentReadV2,
    expected_project: &keelume_model::ProjectId,
) -> Result<(), AppError> {
    let state = &source.initialized()?.bootstrap;
    if &state.project().id != expected_project {
        return Err(runtime_error(
            "runtime_project_mismatch",
            "runtime source is another Project",
        ));
    }
    Ok(())
}

fn verified_genesis_source(
    store: &Store,
    authority: &WorkspaceAuthority,
) -> Result<crate::read_view::acquisition::CurrentReadV2, AppError> {
    #[cfg(test)]
    let git_timing =
        CurrentRuntimeCheckTiming::start("verified_genesis_source.authority_revalidate");
    authority.revalidate(keelume_git::RevalidationMode::PinnedHead)?;
    #[cfg(test)]
    drop(git_timing);
    let source = crate::project_bootstrap::read::acquire(store)?;
    validate_bootstrap_source(&source, &authority.binding().project_id)?;
    ensure_source_current(store, &source)?;
    Ok(source)
}

fn open_runtime_source(
    roots: &OpenRequest,
) -> Result<(Store, crate::read_view::acquisition::CurrentReadV2), AppError> {
    let (store, acquired) = Store::open_current_v2(
        keelume_store::StoreRoot::new(roots.canonical_root.clone()),
        &crate::read_view::acquisition::current_profile(),
    )?;
    let source = crate::project_bootstrap::read::qualify(&store, acquired)?;
    validate_bootstrap_source(&source, &runtime_generation(&store)?.project_id)?;
    ensure_source_current(&store, &source)?;
    Ok((store, source))
}

fn check_runtime_profile(value: &Value) -> Result<(), AppError> {
    let bytes = keelume_model::canonicalize_json_value_v1(value)?;
    let profile = keelume_model::current::profile::CurrentProfile::from_json(&bytes)?;
    if profile != crate::read_view::acquisition::current_profile() {
        return Err(runtime_error(
            "runtime_profile_mismatch",
            "runtime record has an incompatible current profile",
        ));
    }
    Ok(())
}

/// All gates, encoding and temp sync precede availability activation.
/// Caller holds the writer; readers cannot see an intermediate state.
pub(crate) fn publish_bundle(
    store: &Store,
    revoked: RevokedRuntime,
    context: &HookContextReceiptV1,
    lease: Option<&ExecutionLeaseV1>,
    publication: RuntimePublication,
) -> Result<RuntimePublication, RuntimePublicationFailure> {
    let source = crate::project_bootstrap::read::acquire(store)?;
    publish_bundle_from_source(store, revoked, context, lease, publication, &source, None)
}

pub(crate) enum CurrentPublicationTarget<'a> {
    Automatic,
    ControlledSave {
        actor: &'a keelume_model::DeclaredRef,
        attempt: &'a keelume_model::AttemptId,
        current_approval: bool,
    },
    Issue {
        actor: &'a keelume_model::DeclaredRef,
        attempt: &'a keelume_model::AttemptId,
        start_event: Option<&'a keelume_model::event::StoredEvent>,
        ttl_ms: u64,
    },
}

fn current_runtime_facts(
    source: &crate::read_view::acquisition::CurrentReadV2,
    capsule: &keelume_engine::capsule::current::CurrentExecutionCapsuleV1,
) -> Result<
    (
        keelume_engine::RuntimeContextFactsV1,
        keelume_engine::RuntimeAttemptLeaseFactsV1,
    ),
    AppError,
> {
    let owners = source.initialized()?;
    let record = owners
        .attempt
        .record(capsule.attempt_id())
        .ok_or_else(|| runtime_error("runtime_attempt_missing", "qualified Attempt is absent"))?;
    let cut =
        keelume_engine::attempt::live::AttemptCurrentCutV1::from_roots(
            source.source.profile(),
            source.source.cut().last_sequence,
            source.source.cut().last_digest.clone().ok_or_else(|| {
                runtime_error("invalid_authority", "initialized cut lacks digest")
            })?,
            &owners.roots(),
        )?;
    if &cut != capsule.cut() || record.root() != capsule.record_root() {
        return Err(runtime_error(
            "read_source_changed",
            "capsule differs from publication cut",
        ));
    }
    let generation = RuntimeGenerationFactsV1 {
        project_id: record.project_id().clone(),
        generation_id: record.generation_id().clone(),
    };
    let context = keelume_engine::RuntimeContextFactsV1 {
        source: generation.clone(),
        actor_reference: capsule.actor().clone(),
        role: keelume_engine::ExecutionRoleV1::Implementer,
        capsule_digest: capsule.capsule_digest().clone(),
        attempt_id: capsule.attempt_id().clone(),
        attempt_state: record.state(),
        active_root: capsule.active_root().clone(),
        attempt_state_root: Some(cut.attempt_root),
        attempt_record_root: Some(capsule.record_root().clone()),
        workspace_receipt_root: capsule.workspace_receipt_root().clone(),
        action_actor_reference: capsule.actor().clone(),
        action_context_digest: capsule.action_context_digest().clone(),
        actions: capsule.allowed_actions().to_vec(),
        // These are proven by the construction-closed Capsule producer, not
        // supplied by a request or copied from the previous lease.
        selected_plan_current: true,
        work_package_spec_current: true,
        workspace_identity_current: true,
    };
    let owner = keelume_engine::RuntimeAttemptLeaseFactsV1 {
        source: generation,
        attempt_id: record.id().clone(),
        state: record.state(),
        implementer_reference: record.implementer_reference().clone(),
        record_root: record.root().clone(),
        workspace_receipt_root: record.workspace().root().clone(),
        allowed_paths: record.allowed_paths().to_vec(),
    };
    Ok((context, owner))
}

fn issue_current_capsule(
    source: &crate::read_view::acquisition::CurrentReadV2,
    revoked: &RevokedRuntime,
    capsule: &keelume_engine::capsule::current::CurrentExecutionCapsuleV1,
    ttl_ms: u64,
    now: i64,
) -> Result<(HookContextReceiptV1, ExecutionLeaseV1), AppError> {
    let (facts, owner) = current_runtime_facts(source, capsule)?;
    let context = LeaseService::current_from_facts(revoked.context(), &facts, &owner)
        .map_err(capsule_error)?;
    let lease = LeaseService::issue_from_facts_at(
        &owner.source,
        &facts,
        &context,
        &owner,
        capsule.workspace_head(),
        ttl_ms,
        now,
    )
    .map_err(capsule_error)?;
    Ok((context, lease))
}

/// Explicit issuance/recovery shares Start's producer and Lease policy. Neither
/// invalid caller intent nor failed qualification may revoke another context.
pub(crate) fn issue_current_owner(
    store: &Store,
    authority: &WorkspaceAuthority,
    writer: &keelume_store::lock::WriterLease,
    source: &mut crate::read_view::acquisition::CurrentReadV2,
    actor: &keelume_model::DeclaredRef,
    attempt: &keelume_model::AttemptId,
    ttl_ms: u64,
) -> Result<Value, AppError> {
    check_current_writer(store, writer)?;
    source.require_settled()?;
    validate_bootstrap_source(source, &authority.binding().project_id)?;
    authority.revalidate(keelume_git::RevalidationMode::PinnedHead)?;
    source.check(store)?;
    require_no_pending_save(source, attempt)?;
    let capsule =
        crate::attempt::current::active_capsule(store, source, authority, attempt, actor)?;
    let mut revoked = prepare_current_revocation(store, authority, source, None)?;
    let peer_observations = qualify_peers(&mut revoked.peers, store, source)?;
    let (context, lease) =
        issue_current_capsule(source, &revoked, &capsule, ttl_ms, current_time_ms()?)?;
    let mut output = encode_value(
        &serde_json::json!({
            "context":context,"lease":lease,"runtime_authoritative":false,
            "publication":RuntimePublication::Complete,
        }),
        "hook_success_encoding",
    )?;
    if !peer_observations.is_empty() {
        output["other_workspaces"] = Value::Array(peer_observations);
    }
    persist_current_revocation(store, authority, source, &revoked)?;
    publish_bundle_from_source(
        store,
        revoked,
        &context,
        Some(&lease),
        RuntimePublication::Complete,
        source,
        Some(&capsule),
    )
    .map_err(RuntimePublicationFailure::into_error)?;
    Ok(output)
}

pub(crate) fn publish_current_owner(
    store: &Store,
    authority: &WorkspaceAuthority,
    revoked: RevokedRuntime,
    source: &mut crate::read_view::acquisition::CurrentReadV2,
    target: CurrentPublicationTarget<'_>,
) -> Result<(RuntimePublication, Vec<Value>, Option<Value>), RuntimePublicationFailure> {
    if revoked.workspace != RuntimeWorkspace::from_authority(authority)? {
        return Err(runtime_error(
            "runtime_workspace_mismatch",
            "publication authority differs from revocation",
        )
        .into());
    }
    #[cfg(test)]
    let git_timing = CurrentRuntimeCheckTiming::start("publish_current_owner.authority_revalidate");
    authority
        .revalidate(keelume_git::RevalidationMode::PinnedHead)
        .map_err(AppError::from)?;
    #[cfg(test)]
    drop(git_timing);
    validate_bootstrap_source(source, &authority.binding().project_id)?;
    let now = current_time_ms()?;
    let owners = source.initialized()?;
    let mut not_needed = RuntimeNotNeeded::NoActiveAttempt;
    let keep_saved = matches!(&target, CurrentPublicationTarget::ControlledSave {actor,attempt,current_approval:true} if
        revoked.previous.as_ref().and_then(|p|p.lease.as_ref()).is_some_and(|lease| &lease.actor()==actor && &lease.attempt_id()==attempt));
    let start_event = match &target {
        CurrentPublicationTarget::Issue { start_event, .. } => *start_event,
        _ => None,
    };
    let mut selected = match target {
        CurrentPublicationTarget::ControlledSave { .. } if !keep_saved => {
            not_needed = RuntimeNotNeeded::ControlledSave;
            None
        }
        CurrentPublicationTarget::Issue {
            actor,
            attempt,
            ttl_ms,
            ..
        } => Some((actor, attempt, Some(ttl_ms))),
        CurrentPublicationTarget::Automatic | CurrentPublicationTarget::ControlledSave { .. } => {
            revoked.previous.as_ref().and_then(|previous| {
                let lease = previous.lease.as_ref()?;
                let record = owners.attempt.record(lease.attempt_id())?;
                if record.state() != keelume_model::AttemptState::InProgress {
                    return None;
                }
                if LeaseService::validate_existing_lease_at(
                    &RuntimeGenerationFactsV1 {
                        project_id: record.project_id().clone(),
                        generation_id: record.generation_id().clone(),
                    },
                    lease,
                    &previous.context,
                    lease.actor(),
                    now,
                )
                .is_err()
                {
                    not_needed = RuntimeNotNeeded::LeaseUnavailable;
                    return None;
                }
                Some((lease.actor(), lease.attempt_id(), None))
            })
        }
    };
    if let Some((actor, attempt, ttl)) = selected
        && owners.attempt.pending_save_for_workspace(attempt)
    {
        if ttl.is_none() {
            return Err(pending_save_denial().into());
        }
        // The owner transition has committed. Verify its active context, then publish
        // only the revocation while this workspace still has unresolved Git effects.
        crate::attempt::current::active_capsule(store, source, authority, attempt, actor)?;
        not_needed = RuntimeNotNeeded::PendingSave;
        selected = None;
    }
    let (context, lease, capsule, publication) = if let Some((actor, attempt, ttl)) = selected {
        let capsule =
            crate::attempt::current::active_capsule(store, source, authority, attempt, actor)?;
        let (context, lease) = if let Some(ttl) = ttl {
            let (context, lease) = issue_current_capsule(source, &revoked, &capsule, ttl, now)?;
            let lease = match start_event {
                Some(event) => {
                    LeaseService::bind_start_publication(lease, event).map_err(capsule_error)?
                }
                None => lease,
            };
            (context, lease)
        } else {
            let (facts, owner) = current_runtime_facts(source, &capsule)?;
            let context = LeaseService::current_from_facts(revoked.context(), &facts, &owner)
                .map_err(capsule_error)?;
            let previous = revoked.previous.as_ref().expect("selected previous pair");
            let lease = LeaseService::preserve_for_facts_at(
                &owner.source,
                &facts,
                &context,
                &owner,
                capsule.workspace_head(),
                (
                    &previous.context,
                    previous.lease.as_ref().expect("selected lease"),
                ),
                now,
            )
            .map_err(capsule_error)?;
            (context, lease)
        };
        (
            context,
            Some(lease),
            Some(capsule),
            RuntimePublication::Complete,
        )
    } else {
        (
            revoked.context().clone(),
            None,
            None,
            RuntimePublication::NotNeeded { reason: not_needed },
        )
    };
    let mut revoked = revoked;
    let observations = qualify_peers(&mut revoked.peers, store, source)?;
    let issued_grant = lease.as_ref().filter(|_| start_event.is_some()).map(|lease| {
        serde_json::json!({
            "start_event":lease.start_event(), "issued_at_ms":lease.issued_at_ms(), "expires_at_ms":lease.expires_at_ms()
        })
    });
    publish_bundle_from_source(
        store,
        revoked,
        &context,
        lease.as_ref(),
        publication,
        source,
        capsule.as_ref(),
    )
    .map(|publication| (publication, observations, issued_grant))
}

fn publish_bundle_from_source(
    store: &Store,
    revoked: RevokedRuntime,
    context: &HookContextReceiptV1,
    lease: Option<&ExecutionLeaseV1>,
    publication: RuntimePublication,
    source: &crate::read_view::acquisition::CurrentReadV2,
    capsule: Option<&keelume_engine::capsule::current::CurrentExecutionCapsuleV1>,
) -> Result<RuntimePublication, RuntimePublicationFailure> {
    let (_, bundle_path) = runtime_paths(store.root().as_path());
    #[cfg(test)]
    let revocation_timing =
        CurrentRuntimeCheckTiming::start("publish_bundle_from_source.validate_revocation");
    let token = validate_revocation(store, &revoked)?;
    #[cfg(test)]
    drop(revocation_timing);
    let generation = runtime_generation(store)?;
    validate_bootstrap_source(&source, &generation.project_id)?;
    if lease.is_some() || context.state() != HookContextStateV1::Revoked {
        let Some(capsule) = capsule else {
            return Err(AppError::not_yet_migrated(
                "NG-004",
                "active publication requires current owner Capsule",
            )
            .into());
        };
        let lease = lease.ok_or_else(|| {
            runtime_error("runtime_bundle_corrupt", "current context lacks lease")
        })?;
        let (facts, owner) = current_runtime_facts(source, capsule)?;
        LeaseService::validate_existing_lease_for_facts_at(
            &generation,
            &facts,
            &owner,
            context,
            lease,
            capsule.workspace_head(),
            current_time_ms()?,
        )
        .map_err(capsule_error)?;
    }
    LeaseService::validate_context_generation(&generation, context).map_err(capsule_error)?;
    if context.generation() != revoked.context.generation() {
        return Err(runtime_error(
            "runtime_revocation_mismatch",
            "publication counter differs from barrier",
        )
        .into());
    }
    ensure_source_current(store, &source)?;
    let (peers, deferred_peer_originals) = partition_peer_originals(revoked.peers.clone());
    let wire = BundleWire {
        schema_version: peer_wire_version(&revoked.peers, 1, 2, 3),
        peers,
        deferred_peer_originals,
        protocol: NG_PROTOCOL.to_owned(),
        generation_id: generation.generation_id.as_str().to_owned(),
        profile: serde_json::json!(crate::read_view::acquisition::current_profile()),
        token,
        workspace: revoked.workspace.clone(),
        context: encode_value(context, "runtime_bundle_encode")?,
        lease: lease
            .map(|value| encode_value(value, "runtime_bundle_encode"))
            .transpose()?,
        not_needed: match publication {
            RuntimePublication::Complete => None,
            RuntimePublication::NotNeeded { reason } => Some(reason),
            RuntimePublication::RevokedOnly | RuntimePublication::Historical => {
                return Err(runtime_error(
                    "runtime_publication_kind",
                    "recovery-only result cannot publish a bundle",
                )
                .into());
            }
        },
    };
    let bytes = encode(&wire, "runtime_bundle_encode")?;
    decode_bundle(&bytes)?;
    // A post-durable failure before staging is distinct from an interrupted
    // activation that leaves an unowned temporary file in the workset.
    #[cfg(test)]
    fault("runtime_before_bundle_staging")?;
    let temp = write_synced_temp(
        bundle_path.parent().expect("fixed runtime path"),
        &bytes,
        "runtime_bundle_temp",
    )?;
    fault("runtime_before_activation")?;
    ensure_source_current(store, &source)?;
    if let Some(lease) = lease {
        let now = current_time_ms()?;
        #[cfg(test)]
        let now = if take_fault("expire_lease_before_activation") {
            lease.expires_at_ms()
        } else {
            now
        };
        if let Err(error) = LeaseService::validate_existing_lease_at(
            &generation,
            lease,
            context,
            lease.actor(),
            now,
        ) {
            fs::remove_file(&temp).map_err(|e| AppError::io("runtime_bundle_temp", &temp, e))?;
            return Err(capsule_error(error).into());
        }
    }
    match activate_bundle(&temp, &bundle_path) {
        Ok(()) => Ok(publication),
        Err(rename_error) => {
            // Err does not prove no effect. Exact readback is completed
            // availability; unreadable/matching availability is not RecoveryRequired.
            match read_activation(&bundle_path) {
                Ok(actual) if actual == bytes => Ok(publication),
                Ok(actual) => {
                    if decode_bundle(&actual)
                        .is_ok_and(|bundle| bundle.token == revoked.token && bundle.lease.is_some())
                    {
                        Err(RuntimePublicationFailure::VisibilityUnknown(AppError::io(
                            "runtime_activation_readback",
                            &bundle_path,
                            rename_error,
                        )))
                    } else {
                        Err(
                            AppError::io("runtime_activation_rename", &bundle_path, rename_error)
                                .into(),
                        )
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    Err(
                        AppError::io("runtime_activation_rename", &bundle_path, rename_error)
                            .into(),
                    )
                }
                Err(readback_error) => Err(RuntimePublicationFailure::VisibilityUnknown(
                    AppError::io("runtime_activation_readback", &bundle_path, readback_error)
                        .with_cause(AppError::io(
                            "runtime_activation_rename",
                            &bundle_path,
                            rename_error,
                        )),
                )),
            }
        }
    }
}

fn activate_bundle(temp: &Path, destination: &Path) -> std::io::Result<()> {
    #[cfg(test)]
    {
        if take_fault("runtime_rename_no_effect") {
            return Err(std::io::Error::other(
                "injected rename failure without effect",
            ));
        }
        if take_fault("runtime_rename_unreadable_result") {
            fail_next_at("runtime_readback_unreadable");
            return Err(std::io::Error::other(
                "injected indeterminate rename result",
            ));
        }
    }
    let result = fs::rename(temp, destination);
    #[cfg(test)]
    if result.is_ok() && take_fault("runtime_rename_error_after_effect") {
        // The real rename completed. Only its reported return value is faulted.
        return Err(std::io::Error::other("injected error after real rename"));
    }
    result
}

fn read_activation(path: &Path) -> std::io::Result<Vec<u8>> {
    #[cfg(test)]
    if take_fault("runtime_readback_unreadable") {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "injected unreadable activation readback",
        ));
    }
    fs::read(path)
}

fn validate_revocation(
    store: &Store,
    revoked: &RevokedRuntime,
) -> Result<String, RuntimePublicationFailure> {
    let barrier = read_barrier(store.root().as_path())
        .map_err(RuntimePublicationFailure::VisibilityUnknown)?;
    LeaseService::validate_context_generation(&runtime_generation(store)?, &barrier.context)
        .map_err(capsule_error)?;
    if revoked.root != store.root().as_path()
        || barrier.token != revoked.token
        || barrier.context != revoked.context
        || barrier.binding != BarrierBinding::Workspace(revoked.workspace.clone())
    {
        return Err(RuntimePublicationFailure::VisibilityUnknown(
            runtime_error(
                "runtime_revocation_mismatch",
                "publication requires this Store's current durable revocation",
            )
            .with_stage("runtime_bundle_binding"),
        ));
    }
    revoked.workspace.validate(&OpenRequest {
        canonical_root: revoked.workspace.canonical.path.clone(),
        implementation_root: revoked.workspace.implementation.path.clone(),
    })?;
    Ok(barrier.token)
}

pub(crate) fn acquire_snapshot(roots: &OpenRequest) -> Result<RuntimeSnapshot, AppError> {
    acquire_snapshot_for(roots, false, false)
}
pub(crate) fn acquire_workspace_snapshot(roots: &OpenRequest) -> Result<RuntimeSnapshot, AppError> {
    acquire_snapshot_for(roots, true, false)
}

pub(crate) fn acquire_tool_workspace_snapshot(
    roots: &OpenRequest,
) -> Result<RuntimeSnapshot, AppError> {
    acquire_snapshot_for(roots, true, true)
}

fn acquire_snapshot_for(
    roots: &OpenRequest,
    workspace_edit: bool,
    tool_edit: bool,
) -> Result<RuntimeSnapshot, AppError> {
    let guard = RuntimeReadGuard::acquire(&roots.canonical_root.join(".keelume"))
        .map_err(|e| AppError::from(e).with_stage("runtime_read_lock"))?;
    let (store, mut source) = open_runtime_source(roots)?;
    let generation = runtime_generation(&store)?;
    let (_, bundle_path) = runtime_paths(&roots.canonical_root);
    let barrier = read_barrier(&roots.canonical_root)?;
    LeaseService::validate_context_generation(&generation, &barrier.context)
        .map_err(capsule_error)?;
    let (bundle, peers) = held_entries(&barrier, &bundle_path)?;
    let mut bundle = if let Some(peer) = selected_peer(&peers, roots)? {
        if bundle.is_some() && !peer.own_workspace_required {
            peer.owner_pair(&generation, &source)?
        } else {
            peer.requalify(&store, &mut source)?
        }
    } else {
        barrier.binding.validate(roots)?;
        let bundle = bundle.ok_or_else(|| {
            runtime_error(
                "context_revoked",
                "no current publication for this workspace",
            )
        })?;
        bundle.workspace.validate(roots)?;
        ObservedRuntime {
            context: bundle.context,
            lease: bundle.lease,
        }
    };
    if let Some(lease) = &bundle.lease
        && lease.attempt_state_root() != source.initialized()?.attempt.root()
    {
        let peer = PeerLease::capture(
            RuntimeWorkspace::from_authority(&crate::binding::bind(
                generation.project_id.clone(),
                roots,
            )?)?,
            &bundle.context,
            lease,
        )?;
        bundle = peer.requalify(&store, &mut source)?;
    }
    if let Some(lease) = &bundle.lease {
        require_no_pending_save(&source, lease.attempt_id())?;
    }
    let workspace_scopes = if workspace_edit {
        bundle
            .lease
            .as_ref()
            .map(|lease| {
                let authority = crate::binding::bind(generation.project_id.clone(), roots)?;
                let facts = crate::attempt::git_probe::workspace_facts(&authority)?;
                let scopes = source
                    .initialized()?
                    .attempt
                    .workspace_edit_facts(lease.attempt_id(), &facts)?;
                authority.revalidate(keelume_git::RevalidationMode::PinnedHead)?;
                Ok::<_, AppError>(scopes)
            })
            .transpose()?
    } else {
        None
    };
    let declared_tool_exclusions = tool_edit
        .then(|| {
            crate::project_preferences::declared_tool_exclusions(
                &store,
                &source.source,
                source.initialized()?,
            )
        })
        .transpose()?;
    ensure_source_current(&store, &source)?;
    Ok(RuntimeSnapshot {
        declared_tool_exclusions,
        _guard: guard,
        source: generation,
        context: bundle.context,
        lease: bundle.lease,
        workspace_scopes,
    })
}
pub(crate) fn read_context_guarded(
    roots: &OpenRequest,
) -> Result<Option<HookContextReceiptV1>, AppError> {
    let _guard = RuntimeReadGuard::acquire(&roots.canonical_root.join(".keelume"))
        .map_err(|e| AppError::from(e).with_stage("runtime_read_lock"))?;
    read_context_at(roots)
}
fn authority_roots(authority: &WorkspaceAuthority) -> OpenRequest {
    OpenRequest {
        canonical_root: authority.canonical_root().to_owned(),
        implementation_root: authority.implementation_root().to_owned(),
    }
}
fn read_context_at(roots: &OpenRequest) -> Result<Option<HookContextReceiptV1>, AppError> {
    let (store, mut source) = open_runtime_source(roots)?;
    let generation = runtime_generation(&store)?;
    let (barrier_path, bundle_path) = runtime_paths(&roots.canonical_root);
    let context = if barrier_path
        .try_exists()
        .map_err(|e| AppError::io("runtime_barrier_read", &barrier_path, e))?
    {
        let barrier = read_barrier(&roots.canonical_root)?;
        LeaseService::validate_context_generation(&generation, &barrier.context)
            .map_err(capsule_error)?;
        let (bundle, peers) = held_entries(&barrier, &bundle_path)?;
        if let Some(peer) = selected_peer(&peers, roots)? {
            Some(
                if bundle.is_some() && !peer.own_workspace_required {
                    peer.owner_pair(&generation, &source)?
                } else {
                    peer.requalify(&store, &mut source)?
                }
                .context,
            )
        } else {
            barrier.binding.validate(roots)?;
            Some(bundle.map_or(barrier.context, |b| b.context))
        }
    } else {
        require_absent_bundle(&bundle_path)?;
        None
    };
    if let Some(attempt) = context.as_ref().and_then(HookContextReceiptV1::attempt_id) {
        require_no_pending_save(&source, attempt)?;
    }
    ensure_source_current(&store, &source)?;
    Ok(context)
}

fn require_absent_bundle(path: &Path) -> Result<(), AppError> {
    if path
        .try_exists()
        .map_err(|e| AppError::io("runtime_bundle_read", path, e))?
    {
        return Err(runtime_error(
            "runtime_barrier_missing",
            "bundle without a revocation barrier",
        ));
    }
    Ok(())
}

/// The durable barrier carries only unaffected entries for interrupted
/// publication. A matching bundle replaces that set with this cut's qualified
/// results. An old bundle can never restore its primary entry or any old peer.
fn held_entries(
    barrier: &CheckedBarrier,
    bundle_path: &Path,
) -> Result<(Option<CheckedBundle>, Vec<PeerLease>), AppError> {
    if matches!(barrier.binding, BarrierBinding::CanonicalOnly(_)) {
        return Ok((None, barrier.peers.clone()));
    }
    let bytes = match fs::read(bundle_path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok((None, barrier.peers.clone()));
        }
        Err(error) => return Err(AppError::io("runtime_bundle_read", bundle_path, error)),
    };
    let mut bundle = decode_bundle(&bytes)?;
    if bundle.source != barrier.source {
        return Err(runtime_error(
            "runtime_generation_mismatch",
            "bundle and barrier generations differ",
        ));
    }
    if bundle.token != barrier.token || matches!(barrier.binding, BarrierBinding::CanonicalOnly(_))
    {
        return Ok((None, barrier.peers.clone()));
    }
    validate_bundle_workspace(&bundle, barrier)?;
    let peers = std::mem::take(&mut bundle.peers);
    Ok((Some(bundle), peers))
}

#[cfg(test)]
fn checked_root(path: &Path) -> Result<RuntimeRoot, AppError> {
    let path =
        fs::canonicalize(path).map_err(|e| AppError::io("runtime_workspace_binding", path, e))?;
    let metadata =
        fs::metadata(&path).map_err(|e| AppError::io("runtime_workspace_binding", &path, e))?;
    Ok(RuntimeRoot {
        path,
        device: metadata.dev(),
        inode: metadata.ino(),
    })
}

fn selected_peer<'a>(
    peers: &'a [PeerLease],
    roots: &OpenRequest,
) -> Result<Option<&'a PeerLease>, AppError> {
    if peers.is_empty() {
        return Ok(None);
    }
    let path = fs::canonicalize(&roots.implementation_root)
        .map_err(|e| AppError::io("runtime_workspace_binding", &roots.implementation_root, e))?;
    let mut matching = peers
        .iter()
        .filter(|p| p.workspace.implementation.path == path);
    let selected = matching.next();
    if matching.next().is_some() {
        return Err(runtime_error(
            "runtime_bundle_corrupt",
            "multiple peer leases match this workspace",
        ));
    }
    if let Some(peer) = selected {
        peer.workspace.validate(roots)?;
    }
    Ok(selected)
}

fn previous_for_workspace(
    store: &Store,
    authority: &WorkspaceAuthority,
    workspace: &RuntimeWorkspace,
    generation: &RuntimeGenerationFactsV1,
    source: &mut crate::read_view::acquisition::CurrentReadV2,
    save: Option<&crate::attempt::save::PreparedSave>,
    qualify_local: bool,
) -> Result<PreviousPublication, AppError> {
    let (barrier_path, bundle_path) = runtime_paths(store.root().as_path());
    if !barrier_path
        .try_exists()
        .map_err(|e| AppError::io("runtime_barrier_read", &barrier_path, e))?
    {
        require_absent_bundle(&bundle_path)?;
        return Ok(PreviousPublication::default());
    }
    let barrier = read_barrier(store.root().as_path())?;
    LeaseService::validate_context_generation(generation, &barrier.context)
        .map_err(capsule_error)?;
    let same_mount = match &barrier.binding {
        BarrierBinding::Workspace(previous) => previous.validate_predecessor(workspace)?,
        BarrierBinding::CanonicalOnly(root) => {
            root.validate(&workspace.canonical.path)?;
            true
        }
    };
    let (bundle, mut peers) = held_entries(&barrier, &bundle_path)?;
    let complete = bundle.is_some();
    let mut checked_local_original = None;
    let saved = barrier.save_original.filter(|s| {
        source
            .source
            .cut()
            .last_digest
            .as_ref()
            .is_some_and(|d| d.as_str() == s.intent_event)
    });
    let mut remounted = !same_mount;
    // The caller's original may be in a peer slot while another author is
    // primary. Use its own pins to distinguish remount from replacement.
    for peer in &peers {
        if peer.workspace.implementation.path == workspace.implementation.path
            && !peer.workspace.matches_issuance(workspace)
        {
            remounted |= !peer.workspace.validate_predecessor(workspace)?;
        }
    }
    if remounted {
        let canonical = match &barrier.binding {
            BarrierBinding::Workspace(old) => &old.canonical,
            BarrierBinding::CanonicalOnly(old) => old,
        };
        if canonical == &workspace.canonical {
            if let Some(other) = &bundle
                && other.workspace.implementation.path != workspace.implementation.path
                && let Some(lease) = &other.lease
            {
                peers.push(PeerLease::capture(
                    other.workspace.clone(),
                    &other.context,
                    lease,
                )?);
            }
            // An implementation-only reattach withdraws rights from that
            // mount. Keep independently verified original peers, including
            // their original deadlines and any deferred qualification.
            peers.retain(|peer| {
                peer.workspace.implementation.path != workspace.implementation.path
                    && peer.workspace.canonical == workspace.canonical
                    && peer
                        .workspace
                        .validate(&OpenRequest {
                            canonical_root: workspace.canonical.path.clone(),
                            implementation_root: peer.workspace.implementation.path.clone(),
                        })
                        .is_ok()
            });
        } else {
            peers.clear();
        }
        return Ok(PreviousPublication {
            previous: Some(ObservedRuntime {
                context: bundle.map_or(barrier.context, |b| b.context),
                lease: None,
            }),
            peers,
            save_original: saved,
            checked_local_original: None,
        });
    }
    let mut previous = None;
    if let Some(bundle) = bundle {
        if bundle.workspace.matches_issuance(workspace) {
            if qualify_local && let Some(lease) = &bundle.lease {
                peers.push(PeerLease::capture(
                    bundle.workspace,
                    &bundle.context,
                    lease,
                )?);
            } else {
                previous = Some(ObservedRuntime {
                    context: bundle.context,
                    lease: bundle.lease,
                });
            }
        } else if let Some(lease) = bundle.lease {
            peers.push(PeerLease::capture(
                bundle.workspace,
                &bundle.context,
                &lease,
            )?);
        }
    }
    // A Save-scoped original is never visible to normal readers or authority
    // issuance. Ignore it unless this exact current intent is being completed.
    if let Some(proof) = &saved
        && proof.peer.workspace.matches_issuance(workspace)
        && save
            .and_then(|s| s.recovery_fingerprint())
            .is_some_and(|d| d.as_str() == proof.fingerprint)
    {
        let mut original = proof.peer.clone();
        original.own_workspace_required = true;
        peers.push(original);
    }
    if let Some(i) = peers
        .iter()
        .position(|entry| entry.workspace.matches_issuance(workspace))
    {
        if previous.is_some()
            || peers
                .iter()
                .skip(i + 1)
                .any(|p| p.workspace.matches_issuance(workspace))
        {
            return Err(runtime_error(
                "runtime_bundle_corrupt",
                "multiple entries for one workspace",
            ));
        }
        let peer = peers.remove(i);
        previous = if qualify_local || !complete || peer.own_workspace_required {
            // Every controlled Save needs a verified original that can survive revocation.
            // Dependencies acquired by the Capsule stay on the writer's cut
            // through the final source guard before barrier publication.
            let observed = peer
                .qualify(store, source, Some(authority), save)
                .and_then(PeerQualification::into_current)
                .ok();
            ensure_source_current(store, source)?;
            if observed.is_some() {
                checked_local_original = Some(peer);
            }
            observed
        } else {
            peer.owner_pair(generation, source).ok()
        };
    }
    Ok(PreviousPublication {
        previous: previous.or(Some(ObservedRuntime {
            context: barrier.context,
            lease: None,
        })),
        peers,
        save_original: saved,
        checked_local_original,
    })
}

fn qualify_peers(
    peers: &mut Vec<PeerLease>,
    store: &Store,
    source: &mut crate::read_view::acquisition::CurrentReadV2,
) -> Result<Vec<Value>, AppError> {
    let mut qualified = Vec::with_capacity(peers.len());
    let mut observations = Vec::with_capacity(peers.len());
    let generation = runtime_generation(store)?;
    for peer in peers.iter() {
        let path = &peer.workspace.implementation.path;
        // Once deferred, do not probe the other author's checkout again. Its
        // canonical owner and original deadline can still disqualify this input.
        let result = if peer.own_workspace_required {
            peer.live_original(&generation, source, current_time_ms()?)
                .map(|_| None)
        } else {
            peer.qualify(store, source, None, None)
                .map(|result| match result {
                    PeerQualification::Current(pair) => Some(pair),
                    PeerQualification::RequiresOwnWorkspace(_) => None,
                })
        };
        match result {
            Ok(Some(current)) => {
                let lease = current.lease.as_ref().expect("qualified peer");
                observations.push(serde_json::json!({"workspace":path,"attempt_id":lease.attempt_id(),
                    "actor_reference":lease.actor(),"issued_at_ms":lease.issued_at_ms(),"expires_at_ms":lease.expires_at_ms(),"status":"eligible"}));
                qualified.push(PeerLease::capture(
                    peer.workspace.clone(),
                    &current.context,
                    lease,
                )?);
            }
            Ok(None) => {
                let mut candidate = peer.clone();
                candidate.own_workspace_required = true;
                qualified.push(candidate);
                observations
                    .push(serde_json::json!({"workspace":path,"status":"own_workspace_required"}));
            }
            Err(error) => observations.push(
                serde_json::json!({"workspace":path,"status":"unavailable","reason":error.code()}),
            ),
        }
    }
    // A changed or invalid shared source is a whole-publication error.
    ensure_source_current(store, source)?;
    *peers = qualified;
    Ok(observations)
}

fn partition_peer_originals(entries: Vec<PeerLease>) -> (Vec<PeerLease>, Vec<PeerLease>) {
    entries
        .into_iter()
        .partition(|peer| !peer.own_workspace_required)
}

fn restore_peer_originals(mut peers: Vec<PeerLease>, deferred: Vec<PeerLease>) -> Vec<PeerLease> {
    peers.extend(deferred.into_iter().map(|mut peer| {
        peer.own_workspace_required = true;
        peer
    }));
    peers
}

fn peer_wire_version(peers: &[PeerLease], empty: u64, qualified: u64, own_workspace: u64) -> u64 {
    if peers.is_empty() {
        empty
    } else if peers.iter().any(|peer| peer.own_workspace_required) {
        own_workspace
    } else {
        qualified
    }
}

fn validate_bundle_workspace(
    bundle: &CheckedBundle,
    barrier: &CheckedBarrier,
) -> Result<(), AppError> {
    if bundle.source != barrier.source
        || bundle.context.generation() != barrier.context.generation()
        || barrier.binding != BarrierBinding::Workspace(bundle.workspace.clone())
    {
        return Err(runtime_error(
            "runtime_workspace_mismatch",
            "bundle does not match the revocation workspace",
        )
        .with_stage("runtime_workspace_binding"));
    }
    Ok(())
}

pub fn runtime_paths(project_root: &Path) -> (PathBuf, PathBuf) {
    let root = project_root.join(".keelume/.runtime/codex");
    (root.join("revocation.json"), root.join("bundle.json"))
}
// A canonical-only barrier has no workspace grant. Version 8 binds the immutable
// original v2 barrier by digest, preserving its token, bytes and withdrawn rights.
const CANONICAL_REOPEN_VERSION: u64 = 8;
const CLOSED_WORKSPACE_REOPEN_VERSION: u64 = 9;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReopenRequest {
    protocol: String,
    schema_version: u64,
    host: crate::host_config::HostV1,
    installed_executable: PathBuf,
    action: ReopenOperation,
    accepted_volume_uuid: Option<String>,
    confirmation: Option<CanonicalReopen>,
}
#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum ReopenOperation {
    Inspect,
    Confirm,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct CanonicalReopen {
    schema_version: u64,
    host: crate::host_config::HostV1,
    installed_executable: PathBuf,
    marker_digest: String,
    project: String,
    generation: String,
    cut: Value,
    barrier_digest: String,
    bundle_digest: Option<String>,
    original_root: RuntimeRoot,
    member_pin: keelume_git::DurableRootBinding,
}

fn reopen_error(message: &str) -> AppError {
    runtime_error("runtime_workspace_mismatch", message)
}

fn reopen_digest(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    format!("sha256:{:x}", Sha256::digest(bytes))
}

fn reopen_record_path(
    generation: &GenerationId,
    digest: &str,
    version: u64,
) -> Result<PathBuf, AppError> {
    if !matches!(
        version,
        CANONICAL_REOPEN_VERSION | CLOSED_WORKSPACE_REOPEN_VERSION
    ) {
        return Err(reopen_error("unsupported runtime reopening version"));
    }
    let barrier = keelume_model::Sha256Digest::new(digest.to_owned())?;
    Ok(Path::new(crate::installation::REOPEN_RECORDS)
        .join(&generation.as_str()[7..])
        .join(format!(
            "canonical-reopen-v{version}-{}.json",
            &barrier.as_str()[7..]
        )))
}

// Only the complete, untagged v1 pair published with no active Attempt can
// withdraw its obsolete workspace binding. Reuse normal wire, source, workspace
// and receipt validation rather than reconstructing a grant from JSON fields.
fn require_closed_workspace_pair(
    barrier: &CheckedBarrier,
    bytes: Option<&[u8]>,
) -> Result<(), AppError> {
    let old = decode_bundle(
        bytes.ok_or_else(|| reopen_error("the complete closed workspace bundle is missing"))?,
    )?;
    validate_bundle_workspace(&old, barrier)?;
    if old.token != barrier.token
        || old.context != barrier.context
        || old.context.state() != HookContextStateV1::Revoked
        || old.lease.is_some()
        || old.not_needed != Some(RuntimeNotNeeded::NoActiveAttempt)
        || !old.peers.is_empty()
        || old.workspace.durable.is_some()
        || !barrier.peers.is_empty()
        || barrier.save_original.is_some()
    {
        return Err(reopen_error(
            "the complete matching untagged no-active-Attempt pair is required",
        ));
    }
    Ok(())
}

impl CanonicalReopen {
    fn read(
        physical: &keelume_git::PhysicalRoots,
        generation: &RuntimeGenerationFactsV1,
        digest: &str,
        version: u64,
    ) -> Result<Option<Self>, AppError> {
        crate::installation::read_reopen_record(
            physical,
            &reopen_record_path(&generation.generation_id, digest, version)?,
        )?
        .map(|bytes| {
            let parsed = keelume_model::canonical::parse_json_strict(&bytes)?;
            let record: Self = serde_json::from_value(parsed)
                .map_err(|err| reopen_error(&format!("invalid canonical reopening: {err}")))?;
            if record.schema_version != version
                || record.barrier_digest != digest
                || record.project != generation.project_id.as_str()
                || record.generation != generation.generation_id.as_str()
            {
                return Err(reopen_error(
                    "canonical reopening does not cover the original barrier",
                ));
            }
            Ok(record)
        })
        .transpose()
    }

    fn validate_canonical(
        &self,
        canonical: &RuntimeRoot,
        physical: &keelume_git::PhysicalRoots,
    ) -> Result<RuntimeRoot, AppError> {
        if canonical != &self.original_root
            || canonical.path != self.member_pin.canonical_root.path
            || canonical.inode != self.member_pin.canonical_root.inode
        {
            return Err(reopen_error(
                "the old canonical root differs from its confirmed original",
            ));
        }
        let current = physical
            .durable_binding()?
            .ok_or_else(|| reopen_error("local APFS observation is unavailable"))?;
        if current.canonical_root != self.member_pin.canonical_root
            || current.canonical_git_dir != self.member_pin.canonical_git_dir
            || current.common_dir != self.member_pin.common_dir
        {
            return Err(reopen_error(
                "the confirmed canonical checkout or Git directories changed",
            ));
        }
        let identity = physical.canonical_root_identity();
        physical.revalidate()?;
        Ok(RuntimeRoot {
            path: canonical.path.clone(),
            device: identity.device,
            inode: identity.inode,
        })
    }
}

pub(crate) fn reopen_canonical_runtime(
    roots: OpenRequest,
    bytes: &[u8],
) -> Result<crate::AppOutput, AppError> {
    let value = keelume_model::canonical::parse_json_strict(bytes)?;
    let req: ReopenRequest = serde_json::from_value(value)
        .map_err(|e| AppError::cli("invalid_request", e.to_string()))?;
    if req.protocol != NG_PROTOCOL
        || req.schema_version != 1
        || !req.installed_executable.is_absolute()
    {
        return Err(AppError::cli(
            "invalid_request",
            "expected a version 1 runtime-binding request and an absolute installed executable",
        ));
    }
    let confirming = match (&req.action, &req.accepted_volume_uuid, &req.confirmation) {
        (ReopenOperation::Inspect, None, None) => false,
        (ReopenOperation::Confirm, Some(_), Some(_)) => true,
        _ => {
            return Err(AppError::cli(
                "invalid_request",
                "confirm needs both the inspected original and the explicit volume choice",
            ));
        }
    };
    crate::installation::with_recovery_member(
        req.host,
        &req.installed_executable,
        &roots,
        |marker, member, physical, legacy_device| {
            let (store, source) = open_runtime_source(&roots)?;
            let _reader = if confirming {
                None
            } else {
                Some(RuntimeReadGuard::acquire(&store.root().authority_path())?)
            };
            let _writer = if confirming {
                let (lease, _) = store.acquire_current_writer_with_source_v2(
                    source.source.profile(),
                    Some(&source.source),
                )?;
                check_current_writer(&store, &lease)?;
                Some(lease)
            } else {
                None
            };
            ensure_source_current(&store, &source)?;
            let generation = runtime_generation(&store)?;
            if !member.matches_generation(
                generation.project_id.as_str(),
                generation.generation_id.as_str(),
            ) {
                return Err(reopen_error(
                    "the installed member does not belong to this Project and generation",
                ));
            }
            let pin = physical.durable_binding()?.ok_or_else(|| {
                reopen_error("the current member has no qualified local APFS identity")
            })?;
            if let Some(confirmation) = &req.confirmation {
                if req.accepted_volume_uuid.as_ref() != Some(&pin.canonical_root.volume_uuid)
                    || confirmation.member_pin != pin
                    || confirmation.installed_executable != req.installed_executable
                    || confirmation.host != req.host
                    || confirmation.project != generation.project_id.as_str()
                    || confirmation.generation != generation.generation_id.as_str()
                {
                    return Err(reopen_error(
                        "the volume choice, installed member, Project or generation differs",
                    ));
                }
                if let Some(prior) = CanonicalReopen::read(
                    physical,
                    &generation,
                    &confirmation.barrier_digest,
                    confirmation.schema_version,
                )? {
                    if prior != *confirmation {
                        return Err(reopen_error("another decision covers this barrier"));
                    }
                    physical.revalidate()?;
                    crate::installation::sync_reopen_record(
                        physical,
                        &reopen_record_path(
                            &generation.generation_id,
                            &prior.barrier_digest,
                            prior.schema_version,
                        )?,
                    )?;
                    return Ok(crate::AppOutput::new(
                        serde_json::json!({"status":"already_confirmed","confirmation":prior}),
                    ));
                }
            }
            source.require_settled()?;
            let attempts = &source.initialized()?.attempt;
            if source.source.partial_tail().is_some()
                || attempts.pending_save_authority_contents().next().is_some()
                || attempts
                    .current_records()
                    .any(|a| a.state() == keelume_model::AttemptState::InProgress)
            {
                return Err(reopen_error(
                    "unsettled authority, pending Save or active Attempt requires its original recovery",
                ));
            }
            let barrier_bytes = crate::installation::read_binding_original(
                &roots.canonical_root,
                "revocation.json",
            )?
            .ok_or_else(|| reopen_error("the canonical revocation original is missing"))?;
            let barrier = decode_barrier(&barrier_bytes)?;
            LeaseService::validate_context_generation(&generation, &barrier.context)
                .map_err(capsule_error)?;
            let bundle =
                crate::installation::read_binding_original(&roots.canonical_root, "bundle.json")?;
            let (version, original) = match &barrier.binding {
                BarrierBinding::Workspace(workspace) => {
                    require_closed_workspace_pair(&barrier, bundle.as_deref())?;
                    if legacy_device != Some(workspace.canonical.device)
                        || workspace.implementation.device != workspace.canonical.device
                        || workspace.implementation.path != pin.implementation_root.path
                        || workspace.implementation.inode != pin.implementation_root.inode
                    {
                        return Err(reopen_error(
                            "the old complete workspace and original enrolled mount differ",
                        ));
                    }
                    (CLOSED_WORKSPACE_REOPEN_VERSION, &workspace.canonical)
                }
                BarrierBinding::CanonicalOnly(root) => {
                    // This barrier superseded the previous bundle; its token need not match.
                    if let Some(bytes) = &bundle {
                        let old = decode_bundle(bytes)?;
                        if old.source != generation || old.lease.is_some() || !old.peers.is_empty()
                        {
                            return Err(reopen_error(
                                "a foreign, granted or peer bundle requires its original recovery",
                            ));
                        }
                    }
                    (CANONICAL_REOPEN_VERSION, root)
                }
            };
            if barrier.canonical_pin.is_some()
                || barrier.source != generation
                || !barrier.peers.is_empty()
                || barrier.save_original.is_some()
                || barrier.context.state() != HookContextStateV1::Revoked
                || original.path != pin.canonical_root.path
                || original.inode != pin.canonical_root.inode
                || original.device == physical.canonical_root_identity().device
            {
                return Err(reopen_error(
                    "the canonical revocation is ambiguous, active, replaced or already local",
                ));
            }
            let observation = CanonicalReopen {
                schema_version: version,
                host: req.host,
                installed_executable: req.installed_executable.clone(),
                marker_digest: marker.to_owned(),
                project: generation.project_id.as_str().to_owned(),
                generation: generation.generation_id.as_str().to_owned(),
                cut: serde_json::json!(source.source.cut()),
                barrier_digest: reopen_digest(&barrier_bytes),
                bundle_digest: bundle.as_deref().map(reopen_digest),
                original_root: original.clone(),
                member_pin: pin,
            };
            physical.revalidate()?;
            ensure_source_current(&store, &source)?;
            match &req.confirmation {
                None => Ok(crate::AppOutput::new(serde_json::json!({
                "status":"volume_choice_required","historical_volume_uuid":"unrecorded","confirmation":observation}))),
                Some(confirmation) => {
                    if confirmation != &observation {
                        return Err(reopen_error(
                            "the inspected member, cut or runtime originals changed",
                        ));
                    }
                    let path = reopen_record_path(
                        &generation.generation_id,
                        &observation.barrier_digest,
                        observation.schema_version,
                    )?;
                    let encoded = encode(&observation, "canonical_reopen_encode")?;
                    crate::installation::publish_reopen_record(physical, &path, &encoded)?;
                    Ok(crate::AppOutput::new(
                        serde_json::json!({"status":"confirmed","confirmation":observation}),
                    ))
                }
            }
        },
    )
}

// Called for the original bytes by normal reads and by canonical-only
// mutation preparation. A matching confirmation changes no grants or tokens.
fn observed_barrier(canonical: &Path, bytes: &[u8]) -> Result<CheckedBarrier, AppError> {
    let mut barrier = decode_barrier(bytes)?;
    if let BarrierBinding::Workspace(workspace) = &barrier.binding
        && workspace.durable.is_none()
        && barrier.peers.is_empty()
        && barrier.save_original.is_none()
    {
        // First locate the exact decision from the trusted caller's canonical
        // checkout. Never touch a former implementation just to look for it.
        let canonical_physical = keelume_git::PhysicalRoots::observe(canonical, canonical)?;
        if let Some(record) = CanonicalReopen::read(
            &canonical_physical,
            &barrier.source,
            &reopen_digest(bytes),
            CLOSED_WORKSPACE_REOPEN_VERSION,
        )? {
            let bundle = crate::installation::read_binding_original(
                canonical_physical.canonical_root(),
                "bundle.json",
            )?
            .ok_or_else(|| reopen_error("the confirmed workspace bundle disappeared"))?;
            if record.bundle_digest.as_deref() != Some(&reopen_digest(&bundle))
                || record.original_root != workspace.canonical
                || workspace.implementation.path != record.member_pin.implementation_root.path
                || workspace.implementation.inode != record.member_pin.implementation_root.inode
                || workspace.implementation.device != workspace.canonical.device
            {
                return Err(reopen_error(
                    "the confirmed closed workspace originals differ",
                ));
            }
            require_closed_workspace_pair(&barrier, Some(&bundle))?;
            let physical =
                keelume_git::PhysicalRoots::observe(canonical, &workspace.implementation.path)?;
            if physical.durable_binding()?.as_ref() != Some(&record.member_pin) {
                return Err(reopen_error(
                    "the confirmed workspace, volume or Git administration changed",
                ));
            }
            let current = record.validate_canonical(&workspace.canonical, &physical)?;
            // Drop the old workspace availability entirely. Ordinary Start
            // must obtain its own current cut, checked checkout and new lease.
            barrier.binding = BarrierBinding::CanonicalOnly(current);
        }
        return Ok(barrier);
    }
    if let BarrierBinding::CanonicalOnly(root) = &mut barrier.binding {
        if root.path != canonical
            && fs::canonicalize(canonical)
                .map_err(|e| AppError::io("runtime_workspace_binding", canonical, e))?
                != root.path
        {
            return Err(reopen_error(
                "the barrier belongs to another canonical checkout",
            ));
        }
        if let Some(pin) = &barrier.canonical_pin {
            let physical = keelume_git::PhysicalRoots::observe(&root.path, &root.path)?;
            require_canonical_pin(root, pin, physical.durable_binding()?.as_ref())?;
            let device = physical.canonical_root_identity().device;
            physical.revalidate()?;
            if root.device != device {
                // This barrier already withdrew its primary right. Its peer
                // originals cannot survive a change of canonical mount.
                barrier.peers.clear();
                root.device = device;
            }
        } else if barrier.peers.is_empty() {
            let physical = keelume_git::PhysicalRoots::observe(&root.path, &root.path)?;
            if let Some(record) = CanonicalReopen::read(
                &physical,
                &barrier.source,
                &reopen_digest(bytes),
                CANONICAL_REOPEN_VERSION,
            )? {
                *root = record.validate_canonical(root, &physical)?;
            }
        }
    }
    Ok(barrier)
}

fn read_barrier(canonical: &Path) -> Result<CheckedBarrier, AppError> {
    let (path, _) = runtime_paths(canonical);
    let bytes = fs::read(&path).map_err(|e| AppError::io("runtime_barrier_read", &path, e))?;
    observed_barrier(canonical, &bytes)
}

fn decode_barrier(bytes: &[u8]) -> Result<CheckedBarrier, AppError> {
    #[derive(Deserialize)]
    struct Version {
        schema_version: u64,
    }
    let decode_error = |e: serde_json::Error| {
        runtime_error("runtime_barrier_corrupt", e.to_string()).with_stage("runtime_barrier_decode")
    };
    let value = keelume_model::canonical::parse_json_strict(bytes).map_err(|e| {
        runtime_error("runtime_barrier_corrupt", e.to_string()).with_stage("runtime_barrier_decode")
    })?;
    let version: Version = serde_json::from_value(value.clone()).map_err(decode_error)?;
    let (
        protocol,
        generation_id,
        token,
        binding,
        revoked_context,
        peers,
        save_original,
        canonical_pin,
    ) = match version.schema_version {
        1 | 3 | 5 | 7 => {
            let wire: BarrierWire = serde_json::from_value(value).map_err(decode_error)?;
            check_runtime_profile(&wire.profile)?;
            (
                wire.protocol,
                wire.generation_id,
                wire.token,
                BarrierBinding::Workspace(wire.workspace),
                wire.revoked_context,
                restore_peer_originals(wire.peers, wire.deferred_peer_originals),
                wire.save_original,
                None,
            )
        }
        2 | 4 | 6 => {
            let wire: RecoveryBarrierWire = serde_json::from_value(value).map_err(decode_error)?;
            check_runtime_profile(&wire.profile)?;
            (
                wire.protocol,
                wire.generation_id,
                wire.token,
                BarrierBinding::CanonicalOnly(wire.canonical),
                wire.revoked_context,
                restore_peer_originals(wire.peers, wire.deferred_peer_originals),
                None,
                wire.canonical_pin,
            )
        }
        _ => {
            return Err(runtime_error(
                "runtime_barrier_corrupt",
                "unknown revocation barrier version",
            ));
        }
    };
    if protocol != NG_PROTOCOL {
        return Err(runtime_error(
            "runtime_barrier_corrupt",
            "unsupported runtime protocol",
        ));
    }
    let generation_id = GenerationId::new(generation_id)
        .map_err(|_| runtime_error("runtime_barrier_corrupt", "invalid runtime generation"))?;
    let context = LeaseService::decode_context_receipt_v1(&encode(
        &revoked_context,
        "runtime_barrier_decode",
    )?)
    .map_err(|e| capsule_error(e).with_stage("runtime_barrier_decode"))?;
    let source = RuntimeGenerationFactsV1 {
        project_id: context.project_id().clone(),
        generation_id,
    };
    LeaseService::validate_context_generation(&source, &context).map_err(capsule_error)?;
    if !valid_token(&token) || context.state() != HookContextStateV1::Revoked {
        return Err(runtime_error(
            "runtime_barrier_corrupt",
            "invalid revocation barrier",
        ));
    }
    if let Some(original) = &save_original
        && (keelume_model::Sha256Digest::new(original.fingerprint.clone()).is_err()
            || keelume_model::Sha256Digest::new(original.intent_event.clone()).is_err())
    {
        return Err(runtime_error(
            "runtime_barrier_corrupt",
            "invalid Save original binding",
        ));
    }
    let expected_version = match &binding {
        BarrierBinding::Workspace(_) if save_original.is_some() => 7,
        BarrierBinding::Workspace(_) => peer_wire_version(&peers, 1, 3, 5),
        BarrierBinding::CanonicalOnly(_) => peer_wire_version(&peers, 2, 4, 6),
    };
    if version.schema_version != expected_version {
        return Err(runtime_error(
            "runtime_barrier_corrupt",
            "peer set differs from barrier version",
        ));
    }
    Ok(CheckedBarrier {
        canonical_pin,
        save_original,
        peers,
        source,
        token,
        binding,
        context,
    })
}
fn decode_bundle(bytes: &[u8]) -> Result<CheckedBundle, AppError> {
    let value = keelume_model::canonical::parse_json_strict(bytes).map_err(|e| {
        runtime_error("runtime_bundle_corrupt", e.to_string()).with_stage("runtime_bundle_decode")
    })?;
    let wire: BundleWire = serde_json::from_value(value).map_err(|e| {
        runtime_error("runtime_bundle_corrupt", e.to_string()).with_stage("runtime_bundle_decode")
    })?;
    check_runtime_profile(&wire.profile)?;
    if wire.protocol != NG_PROTOCOL {
        return Err(runtime_error(
            "runtime_bundle_corrupt",
            "unsupported runtime protocol",
        ));
    }
    let context =
        LeaseService::decode_context_receipt_v1(&encode(&wire.context, "runtime_bundle_decode")?)
            .map_err(|e| capsule_error(e).with_stage("runtime_bundle_decode"))?;
    let source = RuntimeGenerationFactsV1 {
        project_id: context.project_id().clone(),
        generation_id: GenerationId::new(wire.generation_id)
            .map_err(|_| runtime_error("runtime_bundle_corrupt", "invalid runtime generation"))?,
    };
    LeaseService::validate_context_generation(&source, &context).map_err(capsule_error)?;
    let lease = wire
        .lease
        .as_ref()
        .map(|value| {
            LeaseService::decode_lease_v1(&encode(value, "runtime_bundle_decode")?)
                .map_err(|e| capsule_error(e).with_stage("runtime_bundle_decode"))
        })
        .transpose()?;
    let pair_valid = match &lease {
        Some(lease) => {
            LeaseService::validate_lease_context(&source, lease, &context)
                .map_err(capsule_error)?;
            wire.not_needed.is_none()
        }
        None => wire.not_needed.is_some() && context.state() == HookContextStateV1::Revoked,
    };
    let peers = restore_peer_originals(wire.peers, wire.deferred_peer_originals);
    if wire.schema_version != peer_wire_version(&peers, 1, 2, 3)
        || !valid_token(&wire.token)
        || !pair_valid
    {
        return Err(runtime_error(
            "runtime_bundle_corrupt",
            "invalid bundle shape or checked pair binding",
        ));
    }
    Ok(CheckedBundle {
        not_needed: wire.not_needed,
        peers,
        source,
        token: wire.token,
        workspace: wire.workspace,
        context,
        lease,
    })
}
fn current_time_ms() -> Result<i64, AppError> {
    let millis = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| runtime_error("clock_error", "clock precedes UNIX epoch"))?
        .as_millis();
    i64::try_from(millis).map_err(|_| runtime_error("clock_error", "clock overflow"))
}

fn valid_token(token: &str) -> bool {
    token.len() == 64 && token.bytes().all(|byte| byte.is_ascii_hexdigit())
}
fn fresh_token() -> Result<String, AppError> {
    let mut bytes = [0u8; 32];
    File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut bytes))
        .map_err(|e| AppError::io("runtime_token", Path::new("/dev/urandom"), e))?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}
fn write_synced_temp(
    parent: &Path,
    bytes: &[u8],
    stage: &'static str,
) -> Result<PathBuf, AppError> {
    let temp = parent.join(format!(".keelume-runtime-{}.tmp", fresh_token()?));
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&temp)
        .map_err(|e| AppError::io(stage, &temp, e))?;
    file.write_all(bytes)
        .map_err(|e| AppError::io(stage, &temp, e))?;
    file.sync_all().map_err(|e| AppError::io(stage, &temp, e))?;
    Ok(temp)
}
fn encode<T: Serialize>(value: &T, stage: &str) -> Result<Vec<u8>, AppError> {
    serde_json::to_vec(value)
        .map_err(|e| runtime_error("runtime_encoding", e.to_string()).with_stage(stage))
}
fn encode_value<T: Serialize>(value: &T, stage: &str) -> Result<Value, AppError> {
    serde_json::to_value(value)
        .map_err(|e| runtime_error("runtime_encoding", e.to_string()).with_stage(stage))
}
pub fn capsule_error(error: keelume_engine::CapsuleErrorV1) -> AppError {
    error.into()
}
fn runtime_error(code: &str, detail: impl Into<String>) -> AppError {
    AppError::new(AppErrorSource::Codex, code, Value::Null, detail)
}
// One-shot and thread-local: faulting this caller cannot affect other tests.
#[cfg(test)]
thread_local! { static NEXT_FAULT: std::cell::Cell<Option<&'static str>> = const { std::cell::Cell::new(None) }; }
#[cfg(test)]
thread_local! { pub(crate) static RAW_COMPILATION_REUSES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; }
#[cfg(test)]
pub(crate) fn fail_next_at(stage: &'static str) {
    NEXT_FAULT.with(|fault| fault.set(Some(stage)));
}
#[cfg(test)]
fn take_fault(stage: &'static str) -> bool {
    NEXT_FAULT.with(|fault| {
        if fault.get() == Some(stage) {
            fault.set(None);
            true
        } else {
            false
        }
    })
}
fn fault(stage: &'static str) -> Result<(), AppError> {
    #[cfg(test)]
    if take_fault(stage) {
        return Err(
            runtime_error("injected_runtime_failure", "one-shot returning fault").with_stage(stage),
        );
    }
    let _ = stage;
    Ok(())
}

#[cfg(test)]
#[path = "runtime_tests.rs"]
mod tests;
