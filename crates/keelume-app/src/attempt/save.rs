//! Controlled-save acquisition and named Git effects. Attempt owns admission
//! and partial-state classification; this shell holds the Store writer.
use super::{current, git_probe};
use crate::{
    error::AppError,
    read_view::acquisition::{CurrentOwnersV2, CurrentReadV2},
};
use keelume_engine::attempt::live::{
    AttemptContinueOwnerFactsV1, AttemptCurrentCutV1, AttemptProgressOwnerFactsV1,
    PreparedAttemptCurrentV1,
    save::{
        PreparedSaveIntentV1, SaveAdmissionV1, SaveEffectV1, SaveExpectedStateV1,
        SavePreparationFactsV1, SaveProhibitionV1, SaveRecoveryStateV1,
        intent::{PreparedSaveIntentCommitV1, ResolvedPendingSaveV1, VerifiedOwnSaveIntentV1},
        request::AttemptSaveRequestV1,
    },
};
use keelume_git::{
    RevalidationMode, WorkspaceAuthority,
    candidate_save::{
        error::SaveGitError, objects::SaveCandidateObjectsV1, originals::SaveOriginalsV1,
        repository::SaveRepositoryV1,
    },
};
use keelume_model::{AttemptId, GitCommitId};
use keelume_store::{Store, lock::WriterLease};
use std::path::PathBuf;

fn observed<T>(result: Result<T, SaveGitError>) -> Result<T, AppError> {
    result.map_err(|e| AppError::cli("save_git_observation", e.to_string()))
}
fn object_probe_error(
    failure: keelume_git::candidate_save::effects::ObjectProbeFailure,
) -> AppError {
    use keelume_git::candidate_save::effects::ObjectProbeFailure;
    let (detail, observation) = match failure {
                ObjectProbeFailure::Permission => (
                    "Git object database access was denied. Check directory and file permissions before retrying the original Save.".to_owned(),
                    crate::error::WriteObservation::NotStarted,
                ),
                ObjectProbeFailure::Unavailable => (
                    "Save has not started. The Git repository environment, object inventory, or scratch capability could not be verified. Inspect the repository before retrying.".to_owned(),
                    crate::error::WriteObservation::NotStarted,
                ),
                ObjectProbeFailure::Unresolved(relative) => (
                    format!("The Save intent has not been recorded. Inspect the unresolved temporary probe at {relative} before retrying."),
                    crate::error::WriteObservation::MayHaveWritten,
                ),
            };
    AppError::cli("save_object_destination", detail)
        .with_stage("save_object_preflight")
        .with_write_observation(observation)
}

#[test]
fn save_preflight_distinguishes_permission_from_an_unverified_git_environment() {
    use keelume_git::candidate_save::effects::ObjectProbeFailure;
    let observation = object_probe_error(
        SaveGitError::EnvironmentChanged("/private/synthetic/source".to_owned()).into(),
    );
    let permission = object_probe_error(ObjectProbeFailure::Permission);
    assert!(observation.detail().contains("could not be verified"));
    assert!(!observation.detail().contains("/private/"));
    assert!(!observation.detail().contains("permission"));
    assert!(permission.detail().contains("access was denied"));
    assert_eq!(
        permission.write_observation(),
        Some(crate::error::WriteObservation::NotStarted)
    );
    assert_eq!(
        observation.write_observation(),
        permission.write_observation()
    );
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn now_ms() -> Result<u64, AppError> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| AppError::cli("clock_unavailable", e.to_string()))?
        .as_millis()
        .try_into()
        .map_err(|_| AppError::cli("clock_unavailable", "clock overflow"))
}

#[cfg(test)]
thread_local! {
    static EXPIRE_AT_CANONICAL: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static REMOVE_GUARD_BEFORE_CANONICAL: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
}
#[cfg(test)]
pub(crate) fn expire_at_canonical_once() {
    EXPIRE_AT_CANONICAL.with(|slot| slot.set(true));
}
#[cfg(test)]
pub(crate) fn remove_guard_before_canonical(path: PathBuf) {
    REMOVE_GUARD_BEFORE_CANONICAL.with(|slot| *slot.borrow_mut() = Some(path));
}

pub(crate) struct SaveOwners {
    owners: CurrentOwnersV2,
    current: current::QualifiedAttemptFacts,
    original: keelume_engine::work_package_spec::live::WorkPackageResolvedApprovalOriginalV1,
    successor: keelume_engine::work_package_spec::live::WorkPackageApprovedSuccessorV1,
    authority_originals:
        keelume_engine::work_package_spec::live::WorkPackageApprovedSuccessorOriginalsV1,
    cut: AttemptCurrentCutV1,
}
impl SaveOwners {
    fn facts(&self) -> AttemptContinueOwnerFactsV1<'_> {
        AttemptContinueOwnerFactsV1 {
            current: AttemptProgressOwnerFactsV1 {
                qualified: &self.current.qualified,
                original: &self.current.original,
                dependencies: &self.current.dependencies,
                findings: &self.current.findings,
            },
            before: &self.original,
            successor: &self.successor,
            authority_originals: &self.authority_originals,
        }
    }
}
fn owners(
    store: &Store,
    view: &mut CurrentReadV2,
    id: &AttemptId,
    fixed_authority: Option<&keelume_model::canonical::CanonicalPayload>,
) -> Result<SaveOwners, AppError> {
    view.require_settled()?;
    let owners = view.initialized()?.clone();
    let record = owners
        .attempt
        .record(id)
        .ok_or_else(|| AppError::cli("unknown_attempt", "save Attempt is absent"))?;
    let current =
        current::qualified_facts(store, view, &owners, record.work_package_id(), Some(id))?;
    let locator = record.effective_work_package_approval_original();
    let original = view.acquire_historical_work_package_approval_original(
        store,
        locator.provenance(),
        locator.approval_coordinate(),
        locator.source_cut(),
    )?;
    let successor = owners.work_package.approved_save_basis(
        &owners.planning,
        &current.qualified,
        &original,
        &current.original,
    )?;
    view.check(store)?;
    let cut =
        AttemptCurrentCutV1::from_roots(
            view.source.profile(),
            view.source.cut().last_sequence,
            view.source.cut().last_digest.clone().ok_or_else(|| {
                AppError::cli("invalid_authority", "save lacks initialized source")
            })?,
            &owners.roots(),
        )?;
    let authority_originals = if let Some(payload) = fixed_authority {
        // The own-intent cut may advance; its original C decision cannot.
        let read = owners
            .work_package
            .approved_successor_originals_read_set(payload)?;
        let before = view.acquire_historical_work_package_approval_original(
            store,
            read.before_provenance(),
            read.before_coordinate(),
            read.source_cut(),
        )?;
        let target = view.acquire_historical_work_package_approval_original(
            store,
            read.target_provenance(),
            read.target_coordinate(),
            read.source_cut(),
        )?;
        owners
            .work_package
            .restore_approved_successor_originals(read, &before, &target)?
    } else {
        owners.work_package.capture_approved_successor_originals(
            &owners.planning,
            &current.qualified,
            &original,
            &current.original,
            &successor,
            cut.sequence,
        )?
    };
    Ok(SaveOwners {
        owners,
        current,
        original,
        successor,
        authority_originals,
        cut,
    })
}

/// Caller-supplied cooperative observations, read afresh at each effect. These
/// files are not a registry, grant or authority store. Missing/unreadable input
/// refuses; declarations already observed in this call are never forgotten.
#[derive(Default)]
pub(crate) struct SaveGuardSources {
    files: Vec<PathBuf>,
    known: Vec<SaveProhibitionV1>,
}
impl SaveGuardSources {
    pub(crate) fn new(files: Vec<PathBuf>) -> Self {
        Self {
            files,
            known: Vec::new(),
        }
    }

    fn observe(&mut self) -> Result<&[SaveProhibitionV1], AppError> {
        for path in &self.files {
            let bytes = std::fs::read(path)
                .map_err(|e| AppError::cli("save_guard_unavailable", e.to_string()))?;
            let value = keelume_model::canonical::parse_json_strict(&bytes)?;
            let rows = value.as_array().ok_or_else(|| {
                AppError::cli("invalid_request", "prohibition source must be an array")
            })?;
            for row in rows {
                let row = SaveProhibitionV1::from_value(row)?;
                if !self.known.contains(&row) {
                    self.known.push(row);
                }
            }
        }
        Ok(&self.known)
    }
}

pub(crate) struct PreparedSave {
    owners: SaveOwners,
    repository: SaveRepositoryV1,
    originals: SaveOriginalsV1,
    candidate: SaveCandidateObjectsV1,
    expected: SaveExpectedStateV1,
    policy: PreparedSaveIntentV1,
    advance: Option<VerifiedOwnSaveIntentV1>,
}

/// Read the canonical recovery closure even when today's authorization expired.
/// Historical WorkPackage originals never substitute for current effect admission.
pub(crate) fn resolve_pending(
    store: &Store,
    view: &mut CurrentReadV2,
    key: &keelume_model::event::OperationKey,
) -> Result<Option<ResolvedPendingSaveV1>, AppError> {
    let owner = view.initialized()?.attempt.clone();
    let Some(read) = owner.pending_save_recovery_read_set(key)? else {
        return Ok(None);
    };
    let contents = view
        .attempt_originals
        .contents(store, &read.content_references())?;
    let proof = contents
        .iter()
        .find(|content| content.reference() == read.authority_reference())
        .ok_or_else(|| {
            AppError::cli(
                "recovery_required",
                "pending WorkPackage original is absent",
            )
        })?;
    let work_package = view.initialized()?.work_package.clone();
    let proof_read = work_package.approved_successor_originals_read_set(proof.payload())?;
    let before = view.acquire_historical_work_package_approval_original(
        store,
        proof_read.before_provenance(),
        proof_read.before_coordinate(),
        proof_read.source_cut(),
    )?;
    let target = view.acquire_historical_work_package_approval_original(
        store,
        proof_read.target_provenance(),
        proof_read.target_coordinate(),
        proof_read.source_cut(),
    )?;
    let proof = work_package.restore_approved_successor_originals(proof_read, &before, &target)?;
    let resolved = owner.resolve_pending_save(read, &contents, &proof)?;
    view.check(store)?;
    Ok(Some(resolved))
}

struct SaveContent {
    repository: SaveRepositoryV1,
    originals: SaveOriginalsV1,
    candidate: SaveCandidateObjectsV1,
    expected: SaveExpectedStateV1,
    fixed: keelume_engine::attempt::live::save::request::FixedSaveRequestV1,
    candidate_commit: GitCommitId,
    after: keelume_model::candidate_save::SaveIndexProjectionV1,
    state: Result<SaveRecoveryStateV1, keelume_engine::attempt::AttemptErrorV1>,
}
fn content(
    authority: &WorkspaceAuthority,
    request: AttemptSaveRequestV1,
    pending: Option<&ResolvedPendingSaveV1>,
) -> Result<SaveContent, AppError> {
    let repository = observed(SaveRepositoryV1::observe(authority))?;
    let package = request.originals().clone();
    let originals = if let Some(intent) = pending {
        let issued = intent.issued_repository_at(&git_probe::workspace_facts(authority)?);
        observed(repository.check_original_package_at_issuance(package, issued.as_ref()))?
    } else {
        observed(repository.check_original_package(package))?
    };
    let fixed = request.fix_intent()?;
    let changes = originals
        .paths()
        .iter()
        .map(|p| keelume_model::candidate_save::SavePathContentV1 {
            path: p.path.clone(),
            after: p.worktree.clone(),
        })
        .collect::<Vec<_>>();
    let candidate = observed(SaveCandidateObjectsV1::prepare(
        &originals,
        &changes,
        &fixed.commit_metadata(),
    ))?;
    let candidate_commit = GitCommitId::new(hex(&candidate.commit().object_id))?;
    let after = observed(originals.index().project_delta(candidate.delta()))?;
    let expected = SaveExpectedStateV1::from_facts(
        originals.head().raw_head.to_vec(),
        originals.head().symbolic_target.clone(),
        candidate.parent().to_vec(),
        candidate.commit().object_id.clone(),
        originals.index().projection(),
        &after,
    )?;
    let pin = observed(repository.observe_candidate_pin(&fixed.request().expected_effects().pin))?;
    let effects = observed(repository.observe_save_effects(originals.head()))?;
    let state = expected.classify(pin.as_deref(), &effects);

    fixed.request().check_effect_shape(
        candidate.tree_id(),
        originals.index().projection(),
        &after,
    )?;
    Ok(SaveContent {
        repository,
        originals,
        candidate,
        expected,
        fixed,
        candidate_commit,
        after,
        state,
    })
}

pub(crate) fn observe_missing(
    authority: &WorkspaceAuthority,
    request: AttemptSaveRequestV1,
) -> Result<serde_json::Value, AppError> {
    observe_git(authority, request, None)
}

fn observe_git(
    authority: &WorkspaceAuthority,
    request: AttemptSaveRequestV1,
    pending: Option<&ResolvedPendingSaveV1>,
) -> Result<serde_json::Value, AppError> {
    let content = content(authority, request, pending)?;
    authority.revalidate(RevalidationMode::PinnedHead)?;
    observed(content.repository.revalidate_environment())?;
    let state = match content.state {
        Ok(state) => serde_json::json!({"state":state}),
        Err(error) => serde_json::json!({"state":"refused","reason":error}),
    };
    Ok(
        serde_json::json!({"candidate_commit":content.candidate_commit,"git":state,
        "canonical_missing_proves_no_git_effects":false,"current_save_admission":"not_checked"}),
    )
}

/// Effects, present admission and completion are independent observations.
/// Policy failure after retirement/Abort does not erase visible Git effects.
pub(crate) fn observe_pending(
    store: &Store,
    view: &mut CurrentReadV2,
    authority: &WorkspaceAuthority,
    request: AttemptSaveRequestV1,
) -> Result<serde_json::Value, AppError> {
    let resolved = resolve_pending(store, view, &request.operation_key())?
        .ok_or_else(|| AppError::cli("recovery_required", "pending Save disappeared"))?;
    let git = match observe_git(authority, resolved.request().clone(), Some(&resolved)) {
        Ok(observed) => observed,
        Err(error) => serde_json::json!({"state":"unavailable","reason":error}),
    };
    let admission = (|| -> Result<(), AppError> {
        let owners = owners(
            store,
            view,
            request.proposal().attempt_id(),
            Some(resolved.authority_originals()),
        )?;
        let advance = owners.owners.attempt.check_save_intent_advance(
            view.source.profile(),
            &resolved,
            &owners.cut,
            &owners.owners.roots(),
        )?;
        let policy = owners
            .owners
            .attempt
            .restore_prepared_save_intent(&resolved)?;
        owners.owners.attempt.admit_save_effect(
            view.source.profile(),
            &policy,
            &advance,
            &owners.cut,
            &owners.owners.roots(),
            owners.facts(),
            now_ms()?,
            &[],
            SaveEffectV1::Canonical,
        )?;
        Ok(())
    })();
    view.check(store)?;
    let bound_to_grant = resolved
        .request()
        .authorization()
        .original_grant()
        .is_some();
    let mut admission = match admission {
        Ok(()) if bound_to_grant => serde_json::json!({"state":"policy_only_at_observation"}),
        Ok(()) => {
            serde_json::json!({"state":"eligible_at_observation","external_prohibitions":"not_supplied"})
        }
        Err(error) => serde_json::json!({"state":"refused","reason":error}),
    };
    if bound_to_grant {
        admission["local_predecessor"] = serde_json::json!("not_checked");
        admission["external_prohibitions"] = serde_json::json!("not_checked");
    }
    Ok(
        serde_json::json!({"intent_receipt":resolved.intent_receipt(),
        "candidate_commit":resolved.candidate_commit(),"observed_effects":git,
        "current_save_admission":admission,"saved_result":null,"write_authorized":false,"effect_checks_still_required":true}),
    )
}

pub(crate) fn prepare(
    store: &Store,
    view: &mut CurrentReadV2,
    authority: &WorkspaceAuthority,
    request: AttemptSaveRequestV1,
) -> Result<PreparedSave, AppError> {
    let command = keelume_engine::attempt::live::AttemptCurrentRequestV1::Save(request.clone());
    let pending = view.initialized()?.attempt.match_pending_save(&command)?;
    if pending.is_some() {
        let resolved = resolve_pending(store, view, &command.operation_key())?
            .expect("matched canonical pending");
        let owners = owners(
            store,
            view,
            request.proposal().attempt_id(),
            Some(resolved.authority_originals()),
        )?;
        let advance = owners.owners.attempt.check_save_intent_advance(
            view.source.profile(),
            &resolved,
            &owners.cut,
            &owners.owners.roots(),
        )?;
        let policy = owners
            .owners
            .attempt
            .restore_prepared_save_intent(&resolved)?;
        let content = content(authority, resolved.request().clone(), Some(&resolved))?;
        content.state?;
        if policy.candidate_commit() != &content.candidate_commit
            || policy.index_before() != content.originals.index().projection()
            || policy.index_after() != &content.after
            || policy.delta() != content.candidate.delta()
        {
            return Err(AppError::cli(
                "recovery_required",
                "pending Save differs from original Git package",
            ));
        }
        view.check(store)?;
        return Ok(PreparedSave {
            owners,
            repository: content.repository,
            originals: content.originals,
            candidate: content.candidate,
            expected: content.expected,
            policy,
            advance: Some(advance),
        });
    }
    let owners = owners(store, view, request.proposal().attempt_id(), None)?;
    let record = owners
        .owners
        .attempt
        .record(request.proposal().attempt_id())
        .expect("checked");
    let SaveContent {
        repository,
        originals,
        candidate,
        expected,
        fixed,
        candidate_commit,
        after,
        state,
    } = content(authority, request, None)?;
    state?;
    observed(repository.check_worktree(authority, originals.paths()))?;
    let policies = record.workset_policy().into_iter().collect::<Vec<_>>();
    let (workset, universe) = git_probe::observe_current_save_workset(
        store,
        &view.source,
        &owners.owners,
        authority,
        &repository,
        record.id(),
        record.original_delivery_base(),
        &policies,
    )?;
    let mut ancestry = Vec::new();
    let current_head = git_probe::head_commit(universe.accepted_head());
    for commit in record.required_ancestry_commits() {
        if !observed(repository.is_ancestor(&commit, &current_head))? {
            return Err(AppError::cli(
                "stale_base",
                "saved ancestry is not an ancestor of the current HEAD",
            ));
        }
        ancestry.push((
            commit,
            keelume_engine::attempt::workspace::AttemptAncestryObservationV1::Ancestor,
        ));
    }
    let raw = observed(repository.candidate_changed_paths(
        &originals,
        record.original_delivery_base(),
        candidate.delta(),
    ))?;
    let projected = workset.project_delivery_paths(
        record.id(),
        record.workset_policy(),
        authority.binding(),
        record.original_delivery_base(),
        &raw,
    )?;
    let mut selected = projected
        .as_ref()
        .map(|p| p.delivery_paths())
        .unwrap_or_else(|| raw.clone());
    selected.extend(originals.paths().iter().map(|p| p.path.clone()));
    selected.sort();
    selected.dedup();
    let paths = git_probe::observe_paths(authority, &universe, record.allowed_paths(), &selected)?;
    authority.validate_universe(&universe)?;
    let workspace = git_probe::workspace_facts(authority)?;
    let policy = owners.owners.attempt.prepare_save_intent(
        view.source.profile(),
        fixed,
        &owners.cut,
        owners.facts(),
        SavePreparationFactsV1 {
            authority_originals: &owners.authority_originals,
            workspace: &workspace,
            originals: originals.package(),
            index_before: originals.index().projection(),
            index_after: &after,
            candidate_tree: candidate.tree_id(),
            candidate_commit: &candidate_commit,
            candidate_delta: candidate.delta(),
            conversions: originals.conversions(),
            workset: &workset,
            raw_cumulative_paths: &raw,
            ancestry_commits: &ancestry,
            paths: &paths,
        },
    )?;
    view.check(store)?;
    observed(repository.revalidate_environment())?;
    Ok(PreparedSave {
        owners,
        repository,
        originals,
        candidate,
        expected,
        policy,
        advance: None,
    })
}

struct WriterSaveAdmission<'a> {
    _writer: &'a WriterLease,
    policy: SaveAdmissionV1<'a>,
}
impl PreparedSave {
    pub(crate) fn check_original_grant_time(&self) -> Result<(), AppError> {
        if let Some(grant) = self.original_grant() {
            grant.check_time(now_ms()?)?;
        }
        Ok(())
    }

    pub(crate) fn recovery_fingerprint(&self) -> Option<&keelume_model::Sha256Digest> {
        self.advance
            .as_ref()
            .map(|_| self.policy.request_fingerprint())
    }

    pub(crate) fn original_grant(
        &self,
    ) -> Option<&keelume_engine::attempt::live::save::SaveOriginalGrantV1> {
        self.policy.request().authorization().original_grant()
    }

    /// Only an engine-verified exact pending intent can use its original
    /// workspace binding as input to the final Save publication.
    pub(crate) fn matches_recovery_lease(
        &self,
        lease: &keelume_engine::ExecutionLeaseV1,
        observed_head: &keelume_model::GitHead,
    ) -> bool {
        self.advance.is_some() && self.matches_original_lease(lease, observed_head)
    }

    pub(crate) fn matches_original_lease(
        &self,
        lease: &keelume_engine::ExecutionLeaseV1,
        observed_head: &keelume_model::GitHead,
    ) -> bool {
        let request = self.policy.request();
        let proposal = request.proposal();
        proposal.is_current_approval()
            && proposal.project_id() == lease.project_id()
            && proposal.generation_id() == lease.generation_id()
            && proposal.attempt_id() == lease.attempt_id()
            && proposal.actor_reference() == lease.actor()
            && proposal.original_attempt_record_root() == lease.attempt_record_root()
            && &request.workspace_binding().head == lease.workspace_head()
            && (observed_head == lease.workspace_head()
                || self.advance.is_some()
                    && matches!((lease.workspace_head(), observed_head),
                    (keelume_model::GitHead::Branch { name: old, .. }, keelume_model::GitHead::Branch { name, commit })
                    if name == old && commit == self.policy.candidate_commit()))
    }

    pub(crate) fn intent_receipt(&self) -> Option<keelume_model::event::EventReceipt> {
        self.advance
            .as_ref()
            .map(VerifiedOwnSaveIntentV1::intent_receipt)
    }

    pub(crate) fn check_object_destination(&self) -> Result<(), AppError> {
        self.repository
            .probe_object_destination(&self.candidate)
            .map_err(object_probe_error)
    }

    pub(crate) fn prepare_intent_commit(
        &self,
        view: &CurrentReadV2,
        guards: &mut SaveGuardSources,
    ) -> Result<PreparedSaveIntentCommitV1, AppError> {
        Ok(view.initialized()?.attempt.prepare_save_intent_commit(
            view.source.profile(),
            &self.policy,
            view.source.roots(),
            self.owners.facts(),
            now_ms()?,
            guards.observe()?,
        )?)
    }

    pub(crate) fn acquire_own_intent(
        &mut self,
        store: &Store,
        view: &mut CurrentReadV2,
    ) -> Result<(), AppError> {
        let key = self.policy.request().operation_key();
        let pending = resolve_pending(store, view, &key)?.ok_or_else(|| {
            AppError::cli("recovery_required", "Save intent did not become pending")
        })?;
        let owners = owners(
            store,
            view,
            self.policy.request().proposal().attempt_id(),
            Some(pending.authority_originals()),
        )?;
        let advance = owners.owners.attempt.check_save_intent_advance(
            view.source.profile(),
            &pending,
            &owners.cut,
            &owners.owners.roots(),
        )?;
        self.advance = Some(advance);
        self.owners = owners;
        Ok(())
    }

    fn admit<'a>(
        &'a self,
        store: &Store,
        view: &'a CurrentReadV2,
        authority: &WorkspaceAuthority,
        writer: &'a WriterLease,
        guards: &mut SaveGuardSources,
        effect: SaveEffectV1,
    ) -> Result<WriterSaveAdmission<'a>, AppError> {
        view.check(store)?;
        authority.revalidate(RevalidationMode::PinnedHead)?;
        let prohibitions = guards.observe()?;
        let current = view.initialized()?;
        let roots = current.roots();
        let cut = AttemptCurrentCutV1::from_roots(
            view.source.profile(),
            view.source.cut().last_sequence,
            view.source
                .cut()
                .last_digest
                .clone()
                .ok_or_else(|| AppError::cli("invalid_authority", "Save cut lacks digest"))?,
            &roots,
        )?;
        let advance = self.advance.as_ref().ok_or_else(|| {
            AppError::cli("recovery_required", "Save has no committed own intent")
        })?;
        observed(
            self.repository
                .check_worktree(authority, self.originals.paths()),
        )?;
        let now = now_ms()?;
        #[cfg(test)]
        let now = if effect == SaveEffectV1::Canonical
            && EXPIRE_AT_CANONICAL.with(|slot| slot.replace(false))
        {
            self.original_grant()
                .expect("fixture requires an original grant")
                .expires_at_ms
        } else {
            now
        };
        let policy = current.attempt.admit_save_effect(
            view.source.profile(),
            &self.policy,
            advance,
            &cut,
            &roots,
            self.owners.facts(),
            now,
            prohibitions,
            effect,
        )?;
        Ok(WriterSaveAdmission {
            _writer: writer,
            policy,
        })
    }

    pub(crate) fn confirm_before_metadata_effect(
        &self,
        store: &Store,
        view: &CurrentReadV2,
        authority: &WorkspaceAuthority,
        writer: &WriterLease,
        guards: &mut SaveGuardSources,
    ) -> Result<(), AppError> {
        if self.advance.is_some() {
            self.admit(
                store,
                view,
                authority,
                writer,
                guards,
                SaveEffectV1::Objects,
            )?;
        } else {
            view.check(store)?;
            authority.revalidate(RevalidationMode::PinnedHead)?;
            view.initialized()?.attempt.check_save_intent_admission(
                view.source.profile(),
                &self.policy,
                view.source.roots(),
                self.owners.facts(),
                now_ms()?,
                guards.observe()?,
            )?;
            observed(
                self.repository
                    .check_worktree(authority, self.originals.paths()),
            )?;
        }
        observed(self.repository.revalidate_environment())?;
        self.check_original_grant_time()
    }

    pub(crate) fn confirm_canonical(
        &self,
        store: &Store,
        view: &CurrentReadV2,
        authority: &WorkspaceAuthority,
        writer: &WriterLease,
        guards: &mut SaveGuardSources,
    ) -> Result<(), AppError> {
        #[cfg(test)]
        REMOVE_GUARD_BEFORE_CANONICAL.with(|slot| {
            if let Some(path) = slot.borrow_mut().take() {
                std::fs::remove_file(path).unwrap();
            }
        });
        observed(self.repository.revalidate_environment())?;
        self.admit(
            store,
            view,
            authority,
            writer,
            guards,
            SaveEffectV1::Canonical,
        )?;
        Ok(())
    }

    /// Called after the coordinator's normal runtime revocation, before append.
    pub(crate) fn execute(
        &self,
        store: &Store,
        view: &CurrentReadV2,
        authority: &WorkspaceAuthority,
        writer: &WriterLease,
        guards: &mut SaveGuardSources,
    ) -> Result<(PreparedAttemptCurrentV1, WorkspaceAuthority), AppError> {
        let repo = &self.repository;
        let pin_name = &self.policy.request().expected_effects().pin;
        let state = self.expected.classify(
            observed(repo.observe_candidate_pin(pin_name))?.as_deref(),
            &observed(repo.observe_save_effects(self.originals.head()))?,
        )?;
        let complete = if state == SaveRecoveryStateV1::GitCompleteNeedsSync {
            self.admit(
                store,
                view,
                authority,
                writer,
                guards,
                SaveEffectV1::Canonical,
            )?;
            observed(repo.confirm_completed_save(
                self.originals.head(),
                self.originals.index(),
                &self.candidate,
                pin_name,
                authority,
                self.originals.paths(),
            ))?
        } else {
            self.admit(
                store,
                view,
                authority,
                writer,
                guards,
                SaveEffectV1::Objects,
            )?;
            let synced = if state == SaveRecoveryStateV1::NoPinBefore {
                observed(repo.write_candidate_objects(&self.candidate))?
            } else {
                observed(repo.sync_candidate_objects(&self.candidate))?
            };
            self.admit(store, view, authority, writer, guards, SaveEffectV1::Pin)?;
            observed(repo.create_candidate_pin(pin_name, &self.candidate, &synced))?;
            self.admit(store, view, authority, writer, guards, SaveEffectV1::Index)?;
            let mut held = observed(repo.prepare_index_ref(
                self.originals.head(),
                self.originals.index(),
                &self.candidate,
                pin_name,
                &synced,
            ))?;
            self.admit(store, view, authority, writer, guards, SaveEffectV1::Index)?;
            observed(held.install_index(authority, self.originals.paths()))?;
            self.admit(store, view, authority, writer, guards, SaveEffectV1::Branch)?;
            observed(held.commit_ref(authority, self.originals.paths()))?
        };
        let authority = complete.into_authority();
        let admitted = self.admit(
            store,
            view,
            &authority,
            writer,
            guards,
            SaveEffectV1::Canonical,
        )?;
        observed(repo.revalidate_environment())?;
        let staged = view.initialized()?.attempt.prepare_saved(
            view.source.profile(),
            &self.policy,
            &admitted.policy,
        )?;
        Ok((staged, authority))
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct OriginalInterval {
    pub(super) start_event: String,
    pub(super) issued_at_ms: u64,
    pub(super) expires_at_ms: u64,
}

/// The Save template and its verified owner cut stay together through the optional runtime read.
pub(super) struct SavePreparation {
    pub(super) source: crate::planning::service::CurrentPlanSourceV2,
    pub(super) original: Option<(
        keelume_engine::attempt::live::save::SaveBindingProposalV2,
        OriginalInterval,
    )>,
    pub(super) request: serde_json::Value,
}

/// Produce the full original template and exact authorization subject. It is
/// read-only and makes no assertion that a human declaration has been supplied.
pub(super) fn prepare_template(
    roots: crate::OpenRequest,
    bytes: &[u8],
) -> Result<SavePreparation, AppError> {
    use keelume_engine::attempt::live::save::{
        index_projection_root,
        request::{
            SaveCommitPlaceholderV1, SaveEffectsTemplateV1, SaveMetadataTemplateV1, candidate_pin,
        },
        select_supported_save_paths,
    };
    use keelume_model::{
        DeclaredRef, RepoRelativePath, Sha256Digest, candidate_save::SaveCommitMetadataV1,
    };
    use serde_json::{Value, json};
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Input {
        project_id: String,
        generation_id: String,
        operation_epoch: u64,
        operation_id: String,
        actor_reference: String,
        attempt_id: String,
        target_work_package_spec_ref: Value,
        paths: Vec<String>,
        metadata: Value,
    }
    let mut value = keelume_model::canonical::parse_json_strict(bytes)?;
    if value["protocol"] != keelume_model::NG_PROTOCOL
        || !matches!(value["schema_version"].as_u64(), Some(3 | 4 | 5))
    {
        return Err(AppError::cli(
            "invalid_request",
            "Save preparation requires keelume/1 schema 3, 4 or 5",
        ));
    }
    let grant_bound = value["schema_version"] == 5;
    let derived_identity = value["schema_version"] != 3;
    let fields = value.as_object_mut().expect("checked protocol/version");
    if derived_identity
        && ["project_id", "generation_id", "operation_epoch"]
            .iter()
            .any(|field| fields.contains_key(*field))
    {
        return Err(AppError::cli(
            "invalid_request",
            "Save preparation schema 4 derives Project/generation/epoch; omit those fields",
        ));
    }
    let original_interval = if grant_bound {
        Some(
            serde_json::from_value::<OriginalInterval>(
                fields.remove("original_grant").ok_or_else(|| {
                    AppError::cli(
                        "invalid_request",
                        "schema 5 requires the original issuance interval",
                    )
                })?,
            )
            .map_err(|error| AppError::cli("invalid_request", error.to_string()))?,
        )
    } else {
        None
    };
    fields.remove("protocol");
    fields.remove("schema_version");
    // Preserve the old strict input before acquiring a current source. The new
    // version acquires identity once; selected Attempt and target stay explicit.
    let legacy: Option<Input> = if derived_identity {
        None
    } else {
        Some(
            serde_json::from_value(std::mem::take(&mut value))
                .map_err(|error| AppError::cli("invalid_request", error.to_string()))?,
        )
    };
    let mut source = crate::planning::service::CurrentPlanSourceV2::open_for_save(&roots)?;
    let input = match legacy {
        Some(input) => input,
        None => {
            value["project_id"] = json!(source.authority.binding().project_id);
            value["generation_id"] = json!(source.store.generation_id());
            value["operation_epoch"] =
                json!(source.view.initialized()?.bootstrap.operation_epoch());
            serde_json::from_value::<Input>(value)
                .map_err(|error| AppError::cli("invalid_request", error.to_string()))?
        }
    };
    if input.project_id != source.authority.binding().project_id.as_str()
        || input.generation_id != source.store.generation_id().as_str()
    {
        return Err(AppError::cli(
            "generation_mismatch",
            "save preparation identity differs",
        ));
    }
    let id = AttemptId::new(input.attempt_id)?;
    let actor = DeclaredRef::new(input.actor_reference)?;
    let operation = Sha256Digest::new(input.operation_id)?;
    let epoch = keelume_model::OperationEpoch::new(input.operation_epoch)?;
    source.check_operation_epoch(epoch)?;
    let metadata = SaveMetadataTemplateV1::from_value(&input.metadata)?;
    let owners = owners(&source.store, &mut source.view, &id, None)?;
    if input.target_work_package_spec_ref != json!(owners.current.qualified.approved_ref()) {
        return Err(AppError::cli(
            "work_package_spec_not_current",
            "save target is not current qualified successor",
        ));
    }
    let proposal = owners.owners.attempt.save_binding_proposal(
        source.view.source.profile(),
        &owners.cut,
        &id,
        &actor,
        owners.facts(),
    )?;
    let mut paths = input
        .paths
        .into_iter()
        .map(RepoRelativePath::new)
        .collect::<Result<Vec<_>, _>>()?;
    paths.sort();
    paths.dedup();
    let repository = observed(SaveRepositoryV1::observe(&source.authority))?;
    let originals = observed(repository.observe_originals(&source.authority, &paths))?;
    let delta = select_supported_save_paths(
        originals.package(),
        originals.conversions(),
        originals.index().projection(),
    )?;
    let changes = originals
        .paths()
        .iter()
        .map(|p| keelume_model::candidate_save::SavePathContentV1 {
            path: p.path.clone(),
            after: p.worktree.clone(),
        })
        .collect::<Vec<_>>();
    // Only tree/index shape is used here; the final intent-bearing commit is
    // computed after the caller supplies its real authorization declaration.
    let shape = observed(SaveCandidateObjectsV1::prepare(
        &originals,
        &changes,
        &SaveCommitMetadataV1 {
            author: metadata.author.clone(),
            committer: metadata.committer.clone(),
            message: metadata.message.as_str().as_bytes().to_vec(),
        },
    ))?;
    if shape.delta() != delta {
        return Err(AppError::cli(
            "invalid_authority",
            "save shape differs from owner delta",
        ));
    }
    let record = owners.owners.attempt.record(&id).expect("checked");
    let raw = observed(repository.candidate_changed_paths(
        &originals,
        record.original_delivery_base(),
        &delta,
    ))?;
    let effects = SaveEffectsTemplateV1 {
        parent: GitCommitId::new(hex(shape.parent()))?,
        tree: shape.tree_id().to_vec().into(),
        before_index: index_projection_root(originals.index().projection())?,
        after_index: index_projection_root(&observed(originals.index().project_delta(&delta))?)?,
        pin: candidate_pin(source.store.generation_id(), epoch, &operation),
        branch: originals.head().symbolic_target.clone(),
        pin_after: SaveCommitPlaceholderV1::CandidateCommit,
        branch_after: SaveCommitPlaceholderV1::CandidateCommit,
    };
    let authorization = json!({"source_kind":"declared_human_authorization","schema_version":1,
        "original_text":null,"source_locator":null,"issuer_reference":null,
        "beneficiary_reference":actor,"subject":proposal.subject(epoch, operation.clone()),
        "permission":"save_observed_old_scope_only",
        "restrictions":{"original_text":null,"scope":"old_binding_only","content":"observed_worktree_only","authority":"save_only"},
        "valid_from_ms":null,"expires_at_ms":null});
    let request = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":3,"action":"save",
        "operation_epoch":epoch,"operation_id":operation,"proposal":proposal,"workspace_binding":source.authority.binding(),
        "save_authorization":authorization,"originals":originals.package(),"metadata":metadata,
        "expected_effects":effects,"raw_cumulative_paths":raw});
    Ok(SavePreparation {
        source,
        original: original_interval.map(|interval| (proposal, interval)),
        request,
    })
}
