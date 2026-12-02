//! Application selection for one exact-cut retirement preview.
//! H, completed operation visibility and current pending obligations are
//! separate inputs. No route publishes an incomplete physical preview.
use crate::error::AppError;
use crate::read_view::acquisition::{
    CurrentReadV2, CurrentRetirementAttemptSelectionV1, CurrentRetirementOwnerFactsV1,
    PreparedCurrentRetirementAttemptV1, current_attempt_event_contents_v1,
};
use keelume_engine::project_bootstrap::{BootstrapCurrentV2, OperationEpochStatus};
use keelume_model::artifact::ArtifactRef;
use keelume_model::canonical::ContentRefV1;
use keelume_model::current::CurrentEventEnvelopeV1;
use keelume_model::event::OperationAddress;
use keelume_model::{GenerationId, ProjectId, Sha256Digest};
use keelume_store::Store;
use keelume_store::current_state::{
    CurrentAcquisitionV2, CurrentRetainedHistorySeedV1, CurrentRetainedOperationsPreviewV1,
    CurrentRetainedOperationsReadV1, CurrentRetainedOperationsSelectionV1,
    CurrentRetirementBaseContentsPreviewV1, CurrentRetirementClosureV1,
    CurrentRetirementHistoryBoundaryV1, CurrentRetirementInventoryV1, ResolvedCurrentEventV1,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug)]
pub(crate) struct RetirementPreviewRequestV1 {
    pub(crate) project_id: ProjectId,
    pub(crate) generation_id: GenerationId,
    pub(crate) expected_read_prefix: Value,
    pub(crate) history_start_ordinal: u64,
    pub(crate) retired_through: u64,
}

impl RetirementPreviewRequestV1 {
    pub(crate) fn from_json(bytes: &[u8]) -> Result<Self, AppError> {
        #[derive(Deserialize, Serialize)]
        #[serde(deny_unknown_fields)]
        struct Raw {
            protocol: String,
            schema_version: u64,
            project_id: String,
            generation_id: String,
            expected_read_prefix: Value,
            history_start_ordinal: u64,
            retired_through: u64,
        }
        let value = keelume_model::canonical::parse_json_strict(bytes)
            .map_err(|error| invalid(error.to_string()))?;
        let raw: Raw =
            serde_json::from_value(value.clone()).map_err(|error| invalid(error.to_string()))?;
        if raw.protocol != keelume_model::NG_PROTOCOL
            || raw.schema_version != 1
            || !raw.expected_read_prefix.is_object()
            || serde_json::to_value(&raw).map_err(|error| invalid(error.to_string()))? != value
        {
            return Err(invalid(
                "retirement preview version or explicit fields differ",
            ));
        }
        Ok(Self {
            project_id: ProjectId::new(raw.project_id)
                .map_err(|error| invalid(error.to_string()))?,
            generation_id: GenerationId::new(raw.generation_id)
                .map_err(|error| invalid(error.to_string()))?,
            expected_read_prefix: raw.expected_read_prefix,
            history_start_ordinal: raw.history_start_ordinal,
            retired_through: raw.retired_through,
        })
    }

    fn check(&self, view: &CurrentReadV2) -> Result<(), AppError> {
        let owners = view.initialized()?;
        if self.project_id != owners.bootstrap.project().id {
            return Err(AppError::cli(
                "project_mismatch",
                "retirement preview Project differs",
            ));
        }
        if &self.generation_id != owners.bootstrap.generation_id() {
            return Err(AppError::cli(
                "generation_mismatch",
                "retirement preview generation differs",
            ));
        }
        if self.expected_read_prefix != json!(view.source.cut()) {
            return Err(AppError::cli(
                "read_source_changed",
                "retirement preview source cut changed",
            ));
        }
        Ok(())
    }
}

/// Internal semantic candidate, not an AC16/public preview or deletion permit.
/// The later physical inventory must subtract all required/planned closure and
/// add the previous committed cleanup before producing the plan and subject.
pub(crate) struct CurrentRetirementSelectionV1 {
    pub(crate) source: CurrentAcquisitionV2,
    pub(crate) inventory: CurrentRetirementInventoryV1,
    pub(crate) history: CurrentRetirementHistoryBoundaryV1,
    pub(crate) previous_history: Option<CurrentRetainedHistorySeedV1>,
    pub(crate) previous_catalog: CurrentRetainedOperationsReadV1,
    pub(crate) catalog: CurrentRetainedOperationsPreviewV1,
    pub(crate) base_contents: CurrentRetirementBaseContentsPreviewV1,
    pub(crate) target_bootstrap: BootstrapCurrentV2,
    pub(crate) owners: CurrentRetirementOwnerFactsV1,
    pub(crate) attempt: PreparedCurrentRetirementAttemptV1,
    pub(crate) required_closure: CurrentRetirementClosureV1,
    pub(crate) required_contents: Vec<ContentRefV1>,
    pub(crate) retired_contents: Vec<ContentRefV1>,
}

impl CurrentRetirementSelectionV1 {
    pub(crate) fn check(&self, store: &Store, view: &CurrentReadV2) -> Result<(), AppError> {
        if !self.source.shares_observation_with(&view.source) {
            return Err(AppError::cli(
                "read_source_changed",
                "retirement selection acquisition changed",
            ));
        }
        if let Some(previous) = &self.previous_history {
            store.check_current_retained_history_seed_v1(&view.source, previous)?;
        }
        store.check_current_retirement_inventory_v1(&view.source, &self.inventory)?;
        store.check_current_retirement_closure_v1(&view.source, &self.required_closure)?;
        store.check_current_retained_operations_read_v1(&view.source, &self.previous_catalog)?;
        store.check_current_retained_operations_preview_v1(&view.source, &self.catalog)?;
        store
            .check_current_retirement_base_contents_preview_v1(&view.source, &self.base_contents)?;
        view.check(store)
    }
}

#[derive(Default)]
struct ReferenceSet {
    contents: BTreeMap<Sha256Digest, ContentRefV1>,
    artifacts: BTreeMap<String, ArtifactRef>,
}

impl ReferenceSet {
    fn content(&mut self, reference: ContentRefV1) -> Result<(), AppError> {
        if let Some(previous) = self.contents.get(reference.digest()) {
            if previous != &reference {
                return Err(recovery(
                    "one retirement content digest has conflicting descriptors",
                ));
            }
        } else {
            self.contents.insert(reference.digest().clone(), reference);
        }
        Ok(())
    }

    fn artifact(&mut self, reference: ArtifactRef) -> Result<(), AppError> {
        if let Some(previous) = self.artifacts.get(&reference.path) {
            if previous != &reference {
                return Err(recovery(
                    "one retirement artifact path has conflicting identities",
                ));
            }
        } else {
            self.artifacts.insert(reference.path.clone(), reference);
        }
        Ok(())
    }
}

struct SelectionPass {
    history_before_sequence: u64,
    source_sequence: u64,
    seen: BTreeSet<OperationAddress>,
    required: ReferenceSet,
    retired: ReferenceSet,
    historical_required: Option<CurrentRetirementClosureV1>,
}

enum RetainedUse {
    History,
    Catalog,
    None,
}

impl SelectionPass {
    /// Reconcile all physical originals before selecting this page's subset.
    /// The shallow event handles below die with the page; only small Store
    /// observations and typed demands survive.
    fn observe_page(
        &mut self,
        store: &Store,
        view: &mut CurrentReadV2,
        target: &BootstrapCurrentV2,
        catalog: &mut CurrentRetainedOperationsSelectionV1,
        attempt: &mut CurrentRetirementAttemptSelectionV1,
        inventory: &mut CurrentRetirementInventoryV1,
        events: &[ResolvedCurrentEventV1],
        in_history: bool,
    ) -> Result<(), AppError> {
        store.observe_current_retirement_events_v1(&view.source, catalog, events)?;
        let mut retained = Vec::new();
        let mut copied = Vec::new();
        for event in events {
            // Store's same-address observation above compares the full event
            // digest with the already streamed history occurrence.
            if !in_history && self.seen.contains(&event.payload().operation_address) {
                continue;
            }
            let retained_use = self.observe(store, view, target, event, in_history)?;
            if let Some(closure) =
                crate::read_view::acquisition::current_retirement_event_closure_v1(
                    store,
                    &view.source,
                    event,
                )?
            {
                store.observe_current_retirement_inventory_closure_v1(
                    &view.source,
                    inventory,
                    &closure,
                )?;
                if !matches!(&retained_use, RetainedUse::None) {
                    if let Some(required) = &mut self.historical_required {
                        store.merge_current_retirement_closure_v1(
                            &view.source,
                            required,
                            closure,
                        )?;
                    } else {
                        self.historical_required = Some(closure);
                    }
                }
            }
            match retained_use {
                RetainedUse::History => retained.push(event.clone()),
                RetainedUse::Catalog => {
                    retained.push(event.clone());
                    copied.push(event.clone());
                }
                RetainedUse::None => {}
            }
        }
        if !copied.is_empty() {
            store.add_current_retained_operations_page_v1(&view.source, catalog, &copied)?;
        }
        if !retained.is_empty() {
            attempt.observe(store, view, &retained)?;
        }
        Ok(())
    }

    fn observe(
        &mut self,
        store: &Store,
        view: &mut CurrentReadV2,
        target: &BootstrapCurrentV2,
        event: &ResolvedCurrentEventV1,
        in_history: bool,
    ) -> Result<RetainedUse, AppError> {
        let address = &event.payload().operation_address;
        if !self.seen.insert(address.clone()) {
            return Err(recovery(
                "retirement selection encountered a duplicate operation address",
            ));
        }
        let public_retained = match address {
            OperationAddress::Public(key) => {
                match target.classify_operation_epoch(key.operation_epoch) {
                    OperationEpochStatus::Current | OperationEpochStatus::ClosedRetained => true,
                    OperationEpochStatus::Retired => false,
                    OperationEpochStatus::Future => {
                        return Err(recovery("historical operation has a future epoch"));
                    }
                }
            }
            // A claim or intent is not a completed public result. The current
            // Attempt and Evidence owners retain their pending obligations.
            OperationAddress::SaveIntent(_)
            | OperationAddress::EvidenceNativeClaim(_)
            | OperationAddress::EvidenceAdapterClaim(_) => false,
        };
        let suffix = event.event().sequence > self.history_before_sequence;
        if suffix && !in_history {
            return Err(recovery(
                "catalog original inside H suffix was absent from continuous history",
            ));
        }
        let envelope = CurrentEventEnvelopeV1::from_payload(&event.event().payload)?;
        if event.event().sequence == self.source_sequence {
            // B's source envelope is required even when C itself becomes a
            // retired operation and lies before H.
            self.required.content(envelope.body.clone())?;
        }
        if suffix || public_retained {
            self.required.content(envelope.body)?;
            for reference in &event.event().artifacts {
                self.required.artifact(reference.clone())?;
            }
            Ok(if suffix {
                RetainedUse::History
            } else {
                RetainedUse::Catalog
            })
        } else {
            self.retired.content(envelope.body)?;
            for reference in &event.event().artifacts {
                self.retired.artifact(reference.clone())?;
            }
            for reference in current_attempt_event_contents_v1(store, view, event)? {
                self.retired.content(reference)?;
            }
            Ok(RetainedUse::None)
        }
    }
}

/// One L-row history pass and one K-entry old-catalog pass, with bounded
/// metadata/body pages. Catalog originals come directly from the same verified
/// read; this selector does not repeat generic locator or lag-tail lookup.
/// The old cleanup difference is not a complete typed transitive closure index,
/// so retired originals are decoded too. U uncovered Attempt links may still
/// require the existing backward/forward reconstruction of their gaps.
pub(crate) fn select_current_retirement_v1(
    store: &Store,
    view: &mut CurrentReadV2,
    request: &RetirementPreviewRequestV1,
) -> Result<CurrentRetirementSelectionV1, AppError> {
    request.check(view)?;
    view.require_settled()?;
    let target_bootstrap = view.initialized()?.bootstrap.prepare_retention(
        view.initialized()?.bootstrap.root(),
        request.retired_through,
    )?;
    let previous_history = store.current_retained_history_seed_v1(&view.source)?;
    if previous_history
        .as_ref()
        .is_some_and(|previous| request.history_start_ordinal < previous.position().ordinal)
    {
        return Err(invalid(
            "history retention cannot move before the already retained floor",
        ));
    }
    let history = store.observe_current_retirement_history_boundary_v1(
        &view.source,
        request.history_start_ordinal,
    )?;
    let mut inventory = store.begin_current_retirement_inventory_v1(&view.source, &history)?;
    let mut pass = SelectionPass {
        history_before_sequence: history.before()?.sequence,
        source_sequence: view.source.cut().last_sequence,
        seen: BTreeSet::new(),
        required: ReferenceSet::default(),
        retired: ReferenceSet::default(),
        historical_required: None,
    };
    let mut catalog_selection = store.begin_current_retained_operations_v1(&view.source)?;
    let mut attempt_selection = CurrentRetirementAttemptSelectionV1::new(view)?;
    let mut after = None;
    loop {
        let page = store.read_current_history_page_v2(&view.source, after.as_ref(), 256)?;
        store.observe_current_retirement_inventory_events_v1(
            &view.source,
            &mut inventory,
            page.events(),
        )?;
        pass.observe_page(
            store,
            view,
            &target_bootstrap,
            &mut catalog_selection,
            &mut attempt_selection,
            &mut inventory,
            page.events(),
            true,
        )?;
        let next = page.continuation().cloned();
        if next.is_some() && next == after {
            return Err(recovery("retirement history continuation did not advance"));
        }
        after = next;
        if after.is_none() {
            break;
        }
    }
    let previous_catalog = store.read_current_retained_operations_v1(&view.source)?;
    for reference in previous_catalog.catalog_contents() {
        pass.retired.content(reference.clone())?;
    }
    for entry in previous_catalog.entries() {
        pass.retired.content(entry.original_event.clone())?;
    }
    let mut catalog_offset = 0;
    loop {
        let page = store.read_current_retained_operation_page_v1(
            &view.source,
            &previous_catalog,
            catalog_offset,
            256,
        )?;
        store.observe_current_retirement_inventory_events_v1(
            &view.source,
            &mut inventory,
            page.events(),
        )?;
        pass.observe_page(
            store,
            view,
            &target_bootstrap,
            &mut catalog_selection,
            &mut attempt_selection,
            &mut inventory,
            page.events(),
            false,
        )?;
        match page.next_offset() {
            None => break,
            Some(next) if next > catalog_offset => catalog_offset = next,
            Some(_) => return Err(recovery("retained catalog page did not advance")),
        }
    }
    let catalog = store.finish_current_retained_operations_v1(&view.source, catalog_selection)?;
    let attempt = attempt_selection.finish(store, view)?;
    for reference in &attempt.original_contents {
        pass.required.content(reference.clone())?;
    }
    let mut owners = view
        .initialized()?
        .retirement_owner_facts_v1(store.project_artifact())?;
    let bootstrap = owners
        .states
        .iter_mut()
        .find(|state| state.owner == keelume_model::current::profile::CurrentOwner::Bootstrap)
        .ok_or_else(|| recovery("retirement target lacks Bootstrap owner"))?;
    *bootstrap = target_bootstrap.owner_state()?;
    // Owner materialization can create content that has no file yet (for
    // example, a pending intent's event anchor). The preparation below protects
    // and accounts for those planned bytes before publishing the new base.
    for reference in &owners.artifacts {
        pass.required.artifact(reference.clone())?;
    }
    let base_contents = store.preview_current_retirement_base_contents_v1(
        &view.source,
        &owners.states,
        &owners.artifacts,
    )?;
    for reference in
        crate::read_view::acquisition::previous_attempt_retirement_contents_v1(store, view)?
    {
        pass.retired.content(reference)?;
    }
    let retired_contents: Vec<_> = pass.retired.contents.into_values().collect();
    let retired_artifacts: Vec<_> = pass.retired.artifacts.into_values().collect();
    let retired_closure = store.resolve_current_retirement_closure_v1(
        &view.source,
        &retired_contents,
        &retired_artifacts,
    )?;
    store.observe_current_retirement_inventory_closure_v1(
        &view.source,
        &mut inventory,
        &retired_closure,
    )?;
    let required_contents: Vec<_> = pass.required.contents.into_values().collect();
    let required_artifacts: Vec<_> = pass.required.artifacts.into_values().collect();
    let mut required_closure = store.resolve_current_retirement_closure_v1(
        &view.source,
        &required_contents,
        &required_artifacts,
    )?;
    if let Some(historical) = pass.historical_required {
        store.merge_current_retirement_closure_v1(
            &view.source,
            &mut required_closure,
            historical,
        )?;
    }
    let inventory = store.finish_current_retirement_inventory_v1(&view.source, inventory)?;
    let result = CurrentRetirementSelectionV1 {
        source: view.source.clone(),
        inventory,
        history,
        previous_history,
        previous_catalog,
        catalog,
        base_contents,
        target_bootstrap,
        owners,
        attempt,
        required_closure,
        required_contents,
        retired_contents,
    };
    result.check(store, view)?;
    Ok(result)
}

/// Exact versions needed by legal Attempt continuations and the actual HEAD/index.
/// Only keys and their Git sources survive acquisition; each blob is released
/// after hashing or the Store join. These observations confer no membership.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum RetirementGitSourceV1 {
    Commit(keelume_model::GitCommitId),
    Index,
}

struct RetirementGitDemandsV1 {
    universe: keelume_git::PathUniverse,
    head: keelume_model::GitCommitId,
    keys: BTreeSet<keelume_model::current::RetiredGitVersionKeyV1>,
    sources: BTreeMap<keelume_model::current::RetiredGitVersionKeyV1, RetirementGitSourceV1>,
}

impl RetirementGitDemandsV1 {
    fn acquire(
        authority: &keelume_git::WorkspaceAuthority,
        attempt: &keelume_engine::attempt::live::AttemptCurrentV2,
    ) -> Result<Self, AppError> {
        let universe = authority.scan_path_universe(keelume_git::RevalidationMode::PinnedHead)?;
        let head = match universe.accepted_head() {
            keelume_model::GitHead::Branch { commit, .. }
            | keelume_model::GitHead::Detached { commit } => commit.clone(),
        };
        let mut commits = attempt.retirement_delivery_bases_v1();
        commits.insert(head.clone());
        let mut sources = BTreeMap::new();
        for commit in commits {
            let mut reader = authority.read_file_versions(&universe, &commit)?;
            let paths: Vec<_> = reader
                .base_paths()
                .filter(|path| retirement_git_namespace(path))
                .filter(|path| reader.path_modes(path)[0] == Some(0o100644))
                .cloned()
                .collect();
            for path in paths {
                let object = reader
                    .read_base_path(&path)?
                    .ok_or_else(|| recovery("retirement Git tree member disappeared"))?;
                let key = retirement_git_key(&path, &object)?;
                sources
                    .entry(key)
                    .or_insert_with(|| RetirementGitSourceV1::Commit(commit.clone()));
            }
            if commit == head {
                for (path, mode) in universe.tracked() {
                    if *mode != 0o100644 || !retirement_git_namespace(path) {
                        continue;
                    }
                    let object = reader
                        .read_index_path(path)?
                        .ok_or_else(|| recovery("retirement Git index member disappeared"))?;
                    sources
                        .entry(retirement_git_key(path, &object)?)
                        .or_insert(RetirementGitSourceV1::Index);
                }
            }
            // Finish retains the Git freshness checks. Rename eligibility is
            // Engine projection policy; an exact D key grants no exemption.
            reader.finish()?;
        }
        authority.validate_universe(&universe)?;
        Ok(Self {
            universe,
            head,
            keys: sources.keys().cloned().collect(),
            sources,
        })
    }

    fn preview(
        &self,
        store: &Store,
        source: &CurrentAcquisitionV2,
        inventory: &CurrentRetirementInventoryV1,
        cleanup: &keelume_store::current_state::CurrentRetirementCleanupPreviewV1,
        previous: Option<keelume_store::current_state::CurrentRetiredGitVersionsReadV1>,
        authority: &keelume_git::WorkspaceAuthority,
    ) -> Result<keelume_store::current_state::CurrentRetiredGitVersionsPreviewV1, AppError> {
        authority.validate_universe(&self.universe)?;
        let mut selection = store.begin_current_retired_git_versions_v1(
            source, inventory, cleanup, &self.keys, previous,
        )?;
        let mut pending = BTreeMap::<RetirementGitSourceV1, Vec<_>>::new();
        for key in selection.pending_keys() {
            let origin = self
                .sources
                .get(key)
                .ok_or_else(|| recovery("retirement demanded key has no observed Git source"))?;
            pending.entry(origin.clone()).or_default().push(key.clone());
        }
        for (origin, keys) in pending {
            let commit = match &origin {
                RetirementGitSourceV1::Commit(commit) => commit,
                RetirementGitSourceV1::Index => &self.head,
            };
            let mut reader = authority.read_file_versions(&self.universe, commit)?;
            for key in keys {
                let object = match &origin {
                    RetirementGitSourceV1::Commit(_) => reader.read_base_path(&key.path)?,
                    RetirementGitSourceV1::Index => reader.read_index_path(&key.path)?,
                }
                .ok_or_else(|| recovery("retirement demanded Git version disappeared"))?;
                if retirement_git_key(&key.path, &object)? != key {
                    return Err(recovery("retirement demanded Git version changed"));
                }
                let bytes = object
                    .bytes
                    .as_deref()
                    .ok_or_else(|| recovery("retirement regular Git version has no bytes"))?;
                store.observe_current_retired_git_version_v1(&mut selection, &key, bytes)?;
            }
            // Finish retains the Git freshness checks. Rename eligibility is
            // Engine projection policy; an exact D key grants no exemption.
            reader.finish()?;
        }
        authority.validate_universe(&self.universe)?;
        Ok(store.preview_current_retired_git_versions_v1(selection)?)
    }
}

// Acquisition candidates only. Store proves canonical role and exact current
// bytes/cleanup membership; these prefixes never grant a canonical exemption.
fn retirement_git_namespace(path: &keelume_model::RepoRelativePath) -> bool {
    [
        ".keelume/content-v1/",
        ".keelume/current-v3/",
        ".keelume/segments-v1/",
        ".keelume/plans/",
        ".keelume/surveys/",
        ".keelume/work_packages/",
    ]
    .iter()
    .any(|prefix| path.as_str().starts_with(prefix))
}

fn retirement_git_key(
    path: &keelume_model::RepoRelativePath,
    object: &keelume_git::GitFileObject,
) -> Result<keelume_model::current::RetiredGitVersionKeyV1, AppError> {
    use sha2::{Digest, Sha256};
    if object.mode != 0o100644 {
        return Err(recovery(
            "retirement Git demand is not a regular canonical file",
        ));
    }
    let bytes = object
        .bytes
        .as_deref()
        .ok_or_else(|| recovery("retirement regular Git version has no bytes"))?;
    Ok(keelume_model::current::RetiredGitVersionKeyV1 {
        path: path.clone(),
        mode: object.mode,
        byte_length: bytes.len() as u64,
        raw_digest: Sha256Digest::new(format!("sha256:{:x}", Sha256::digest(bytes)))
            .map_err(|error| recovery(error.to_string()))?,
    })
}

/// Produce the complete read-only retirement subject from one current cut.
/// The returned declaration subject binds the immutable plan; disk capacity,
/// local inode observations and the as-yet absent E/request are not authority.
pub(crate) struct PreparedCurrentRetirementV1 {
    pub(crate) selection: CurrentRetirementSelectionV1,
    pub(crate) previous: Option<keelume_store::current_state::CurrentPreviousRetirementCleanupV1>,
    pub(crate) cleanup: keelume_store::current_state::CurrentRetirementCleanupPreviewV1,
    retired_versions: keelume_store::current_state::CurrentRetiredGitVersionsPreviewV1,
    universe: keelume_git::PathUniverse,
    pub(crate) plan_payload: keelume_model::canonical::CanonicalPayload,
    pub(crate) subject: keelume_engine::project_bootstrap::BootstrapRetirementSubjectV1,
    pub(crate) base: keelume_store::current_state::CurrentRetirementBasePreviewV1,
    layouts: BTreeMap<Sha256Digest, keelume_store::content::PlannedContentV1>,
    planned: Vec<ContentRefV1>,
}

impl PreparedCurrentRetirementV1 {
    pub(crate) fn check(
        &self,
        store: &Store,
        view: &CurrentReadV2,
        authority: &keelume_git::WorkspaceAuthority,
    ) -> Result<(), AppError> {
        authority.validate_universe(&self.universe)?;
        if self.retired_versions.cleanup_reference() != self.cleanup.reference() {
            return Err(recovery(
                "retired Git versions bind another cleanup candidate",
            ));
        }
        store
            .check_current_retired_git_versions_preview_v1(&view.source, &self.retired_versions)?;
        if let Some(previous) = &self.previous {
            store.check_previous_current_retirement_cleanup_v1(&view.source, previous)?;
        }
        store.check_current_retirement_cleanup_preview_v1(
            &view.source,
            &self.cleanup,
            &self.selection.inventory,
            &self.selection.required_closure,
            &self.planned,
        )?;
        self.selection.check(store, view)
    }
}

/// One typed preparation serves both the read-only projection and Missing
/// admission. It does not publish, rotate, reserve capacity or grant a writer.
fn prepare_current_retirement_v1(
    store: &Store,
    view: &mut CurrentReadV2,
    authority: &keelume_git::WorkspaceAuthority,
    request: &RetirementPreviewRequestV1,
) -> Result<PreparedCurrentRetirementV1, AppError> {
    use keelume_model::canonical::CanonicalPayload;
    use keelume_model::current::{
        CurrentRetirementOwnerContentV1, CurrentRetirementPlanV1, CurrentRetirementPlanV2,
        OwnerRoot,
    };
    use keelume_store::content::PlannedContentV1;
    request.check(view)?;
    let previous = store.observe_previous_current_retirement_cleanup_v1(&view.source)?;
    let previous_json = previous_cleanup_json(previous.as_ref());
    if let Some(previous) = &previous {
        store.check_previous_current_retirement_cleanup_v1(&view.source, previous)?;
        if !previous.is_complete() {
            view.check(store)?;
            return Err(AppError::new(
                crate::error::AppErrorSource::Store,
                "cleanup_pending",
                json!({"previous_cleanup":previous_json}),
                "the previous committed retirement still requires publication or cleanup",
            )
            .with_stage("retirement_preview"));
        }
    }

    let demands = RetirementGitDemandsV1::acquire(authority, &view.initialized()?.attempt)?;
    let prior_versions = store.read_current_retired_git_versions_v1(&view.source, &demands.keys)?;
    let mut selection = select_current_retirement_v1(store, view, request)?;
    // Previous D is input evidence, not permanent required content. Include
    // its verified originals in inventory so obsolete pages can retire.
    if let Some(prior) = &prior_versions {
        let closure = store.current_retired_git_versions_closure_v1(&view.source, prior)?;
        store.observe_current_retirement_inventory_closure_v1(
            &view.source,
            &mut selection.inventory,
            &closure,
        )?;
    }
    if let Some(previous) = &previous {
        store.observe_current_retirement_inventory_previous_cleanup_v1(
            &view.source,
            &mut selection.inventory,
            previous,
        )?;
    }
    let required = &selection.required_closure;
    let mut layouts = BTreeMap::new();
    for layout in selection.base_contents.planned_content_layouts() {
        insert_planned_content(&mut layouts, layout.clone())?;
    }
    // H's predecessor original must be protected before taking the cleanup
    // difference. It can coincide with a retiring old catalog original.
    if let Some(layout) = selection.history.original_content_layout() {
        insert_planned_content(&mut layouts, layout.clone())?;
    }
    for reference in selection.catalog.planned_contents() {
        insert_planned_content(
            &mut layouts,
            PlannedContentV1::from_single_chunk_reference(reference)?,
        )?;
    }
    for content in selection.owners.contents.iter().cloned().chain(
        selection
            .attempt
            .seeds
            .contents()
            .iter()
            .map(|content| content.as_current()),
    ) {
        let layout = PlannedContentV1::from_bytes(content.payload().as_bytes())?;
        if layout.reference() != content.reference() {
            return Err(recovery(
                "planned owner content bytes differ from their descriptor",
            ));
        }
        insert_planned_content(&mut layouts, layout)?;
    }
    let protected_contents: Vec<_> = layouts
        .values()
        .map(|layout| layout.reference().clone())
        .collect();
    let cleanup = store.preview_current_retirement_cleanup_v1(
        &view.source,
        &selection.inventory,
        required,
        &protected_contents,
    )?;

    let retired_versions = demands.preview(
        store,
        &view.source,
        &selection.inventory,
        &cleanup,
        prior_versions,
        authority,
    )?;
    for reference in retired_versions.content_references() {
        insert_planned_content(
            &mut layouts,
            PlannedContentV1::from_single_chunk_reference(reference)?,
        )?;
    }
    let protected_with_versions: Vec<_> = layouts
        .values()
        .map(|layout| layout.reference().clone())
        .collect();
    let final_cleanup = store.preview_current_retirement_cleanup_v1(
        &view.source,
        &selection.inventory,
        required,
        &protected_with_versions,
    )?;
    // D pages bind this C/H, so a previous retirement's page cannot normally
    // be reused here. Never ignore a changed difference or retain provisional
    // rows: it would mean the D join no longer names the final cleanup.
    if final_cleanup.reference() != retired_versions.cleanup_reference() {
        return Err(recovery(
            "retired Git versions changed their cleanup difference",
        ));
    }
    let cleanup = final_cleanup;

    if selection.owners.states.len() != selection.base_contents.owner_references().len() {
        return Err(recovery("retirement owner layout has another owner count"));
    }
    let owner_contents = selection
        .owners
        .states
        .iter()
        .zip(selection.base_contents.owner_references())
        .map(|(state, reference)| {
            CurrentRetirementOwnerContentV1::new(
                state.owner,
                state.state_version,
                state.root.clone(),
                reference.clone(),
            )
        })
        .collect::<Result<Vec<_>, _>>()?;
    let source_bootstrap = &view.initialized()?.bootstrap;
    let target_roots: Vec<_> = selection
        .owners
        .states
        .iter()
        .map(|state| OwnerRoot {
            owner: state.owner,
            root: state.root.clone(),
        })
        .collect();
    let plan = CurrentRetirementPlanV1::new(
        store.generation_id().clone(),
        view.source.profile().clone(),
        selection.base_contents.source(),
        selection.history.before()?,
        selection.history.position(),
        source_bootstrap.operation_epoch(),
        source_bootstrap.retired_through(),
        selection.target_bootstrap.retired_through(),
        view.source.roots().to_vec(),
        owner_contents,
        Some(selection.catalog.catalog_reference().clone()),
        cleanup.reference().clone(),
        CanonicalPayload::from_value(json!(selection.attempt.seeds.descriptor()))?,
    )?;
    let plan_payload = CurrentRetirementPlanV2::encode(&plan, retired_versions.reference())?;
    let plan_layout = PlannedContentV1::from_bytes(plan_payload.as_bytes())?;
    let plan_reference = plan_layout.reference().clone();
    let subject = keelume_engine::project_bootstrap::BootstrapRetirementSubjectV1::new(
        request.project_id.clone(),
        store.project_artifact().reference.clone(),
        view.source.profile().clone(),
        selection.base_contents.source(),
        selection.history.before()?,
        selection.history.position(),
        source_bootstrap.operation_epoch(),
        source_bootstrap.retired_through(),
        selection.target_bootstrap.retired_through(),
        view.source.roots().to_vec(),
        target_roots.clone(),
        plan_reference.clone(),
    )?;
    let base = store.preview_current_retirement_base_v1(
        &view.source,
        &selection.base_contents,
        &plan_reference,
        &selection.catalog,
        &selection.history,
    )?;
    if base.history_original_reference()
        != selection
            .history
            .original_content_layout()
            .map(PlannedContentV1::reference)
    {
        return Err(recovery(
            "B history original differs from the protected layout",
        ));
    }
    for reference in cleanup.content_references() {
        insert_planned_content(
            &mut layouts,
            PlannedContentV1::from_single_chunk_reference(reference)?,
        )?;
    }
    insert_planned_content(&mut layouts, plan_layout)?;
    let all_planned_contents: Vec<_> = layouts
        .values()
        .map(|layout| layout.reference().clone())
        .collect();
    // The plan/cleanup controls are outside their own difference. Recompute
    // that difference with every final planned ref to reject any collision,
    // rather than silently retaining a stale deletion set.
    store.check_current_retirement_cleanup_preview_v1(
        &view.source,
        &cleanup,
        &selection.inventory,
        required,
        &all_planned_contents,
    )?;
    if cleanup
        .files()
        .any(|file| file.path == base.relative_path())
    {
        return Err(recovery("cleanup includes the planned B control"));
    }

    let prepared = PreparedCurrentRetirementV1 {
        selection,
        previous,
        cleanup,
        retired_versions,
        universe: demands.universe,
        plan_payload,
        subject,
        base,
        layouts,
        planned: all_planned_contents,
    };
    prepared.check(store, view, authority)?;
    Ok(prepared)
}

pub fn preview_json(roots: crate::OpenRequest, bytes: &[u8]) -> Result<crate::AppOutput, AppError> {
    let request = RetirementPreviewRequestV1::from_json(bytes)?;
    let (store, mut view) =
        crate::read_view::acquisition::open_current_source(&roots.canonical_root)?;
    let authority = crate::binding::bind(request.project_id.clone(), &roots)?;
    let prepared = prepare_current_retirement_v1(&store, &mut view, &authority, &request)?;
    let PreparedCurrentRetirementV1 {
        selection,
        previous,
        cleanup,
        plan_payload,
        subject,
        base,
        layouts,
        retired_versions,
        ..
    } = &prepared;
    let required = &selection.required_closure;
    let previous_json = previous_cleanup_json(previous.as_ref());
    let plan_reference = subject.retention_plan();
    let subject_root = subject.root()?;
    let target_roots = subject.target_roots();
    let source_bootstrap = &view.initialized()?.bootstrap;

    let placements = layouts
        .values()
        .map(|layout| store.preview_content_placement_v1(layout))
        .collect::<Result<Vec<_>, _>>()?;
    let base_placement = store.preview_current_retirement_base_placement_v1(&view.source, &base)?;
    let space = store.observe_content_space_v1(&placements)?;
    let mut planned_precommit_bytes = base_placement.new_final_bytes();
    let mut reused_precommit_bytes = base_placement.reused_bytes();
    for placement in &placements {
        planned_precommit_bytes = add_bytes(planned_precommit_bytes, placement.new_final_bytes())?;
        reused_precommit_bytes = add_bytes(reused_precommit_bytes, placement.reused_bytes())?;
    }
    // Publication stages complete contents even when every final chunk exists.
    // Installing a chunk also writes one no-clobber temporary file. These are
    // source-derived logical-byte estimates, not a disk-space reservation.
    let content_staging_peak_bytes = layouts
        .values()
        .map(|layout| layout.reference().byte_length())
        .max()
        .unwrap_or(0);
    let publisher_temp_peak_bytes = placements
        .iter()
        .flat_map(|placement| placement.files().map(|file| file.byte_length))
        .max()
        .unwrap_or(0)
        .max(base.control_bytes().len() as u64);
    let precommit_additional_bytes_upper_bound = add_bytes(
        planned_precommit_bytes,
        add_bytes(content_staging_peak_bytes, publisher_temp_peak_bytes)?,
    )?;
    let mut reclaimable_bytes = 0;
    let mut reclaimable_existing_bytes = 0;
    let mut deletion_candidates = Vec::new();
    for file in cleanup.files() {
        reclaimable_bytes = add_bytes(reclaimable_bytes, file.byte_length)?;
        if !file.after_rotation {
            reclaimable_existing_bytes = add_bytes(reclaimable_existing_bytes, file.byte_length)?;
        }
        deletion_candidates.push(cleanup_file_json(file));
    }
    let available_bytes = space
        .filesystem_device()
        .filter(|device| {
            Some(*device) == selection.inventory.filesystem_device()
                && Some(*device) == base_placement.filesystem_device()
        })
        .and_then(|_| space.available_bytes());

    let mut required_files = BTreeMap::new();
    for file in required.files() {
        add_required_file(
            &mut required_files,
            file.path(),
            file.role(),
            file.raw_digest(),
            file.byte_length(),
            true,
        )?;
    }
    for file in selection
        .inventory
        .files()
        .filter(|file| file.history_required)
    {
        add_required_file(
            &mut required_files,
            file.path,
            file.role,
            file.raw_digest,
            file.byte_length,
            true,
        )?;
    }
    for placement in &placements {
        for file in placement.files() {
            add_required_file(
                &mut required_files,
                file.path,
                keelume_store::current_state::CurrentRetirementFileRoleV1::ContentChunk,
                file.raw_digest,
                file.byte_length,
                file.present,
            )?;
        }
    }
    add_required_file(
        &mut required_files,
        base.relative_path(),
        keelume_store::current_state::CurrentRetirementFileRoleV1::RetirementBase,
        base.transition().base_digest(),
        base.control_bytes().len() as u64,
        base_placement.reused_bytes() != 0,
    )?;
    let retained_operations = selection
        .catalog
        .entries()
        .map(|entry| json!({"address":entry.address,"original_event":entry.original_event}))
        .collect::<Vec<_>>();
    let result = json!({
        "kind":"retirement_preview",
        "subject":subject,
        "subject_root":subject_root,
        "plan_reference":plan_reference,
        "retention_plan":plan_payload.as_value(),
        "base":{"path":base.relative_path(),"transition":base.transition()},
        "profile":view.source.profile(),
        "source":selection.base_contents.source(),
        "source_roots":view.source.roots(),
        "target_roots":target_roots,
        "history_before":selection.history.before()?,
        "history_start":selection.history.position(),
        "history_start_ordinal":request.history_start_ordinal,
        "epochs":{
            "source_operation_epoch":source_bootstrap.operation_epoch(),
            "source_retired_through":source_bootstrap.retired_through(),
            "target_operation_epoch":selection.target_bootstrap.operation_epoch(),
            "retired_through":selection.target_bootstrap.retired_through()
        },
        "pending":selection.owners.pending_saves,
        "pending_evidence":selection.owners.pending_evidence,
        "retained_operations":retained_operations,
        "required_files_scope":"source_closure_and_precommit; E controls are derived at commit",
        "required_files":required_files.into_values().collect::<Vec<_>>(),
        "cleanup_reference":cleanup.reference(),
        "retired_versions":{
            "reference":retired_versions.reference(),
            "count":retired_versions.rows().len()
        },
        "deletion_candidates":deletion_candidates,
        "previous_cleanup":previous_json,
        "unproved_paths":selection.inventory.unproved_paths().collect::<Vec<_>>(),
        "pending_base_paths":selection.inventory.pending_base_paths().collect::<Vec<_>>(),
        "space":{
            "available_bytes":available_bytes,
            "planned_precommit_bytes":planned_precommit_bytes,
            "reused_precommit_bytes":reused_precommit_bytes,
            "content_staging_peak_bytes":content_staging_peak_bytes,
            "publisher_temp_peak_bytes":publisher_temp_peak_bytes,
            "precommit_additional_bytes_upper_bound":precommit_additional_bytes_upper_bound,
            "upper_bound_basis":"source-derived; sequential content and B publication, no retained temporary files; excludes E, rotation and other metadata",
            "overall_peak_bytes":Value::Null,
            "reclaimable_bytes":reclaimable_bytes,
            "reclaimable_existing_bytes":reclaimable_existing_bytes,
            "decision_bytes":Value::Null,
            "decision_envelope_max_bytes":1048576_u64,
            "measurement":"logical file bytes; excludes allocation blocks and directory overhead",
            "reservation":false
        }
    });

    store.check_content_placements_v1(&placements)?;
    store.check_current_retirement_base_placement_v1(&view.source, &base_placement)?;
    store.check_content_space_observation_v1(&space)?;
    prepared.check(&store, &view, &authority)?;
    Ok(crate::AppOutput::new(json!({
        "protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
        "project_id":request.project_id,"generation_id":store.generation_id(),
        "read_prefix":view.source.cut(),"result":result,
        "publication":"not_attempted","write_authorized":false
    })))
}

fn insert_planned_content(
    layouts: &mut BTreeMap<Sha256Digest, keelume_store::content::PlannedContentV1>,
    layout: keelume_store::content::PlannedContentV1,
) -> Result<(), AppError> {
    if let Some(previous) = layouts.get(layout.reference().digest()) {
        if previous.reference() != layout.reference() {
            return Err(recovery(
                "planned content digest has conflicting descriptors",
            ));
        }
    } else {
        layouts.insert(layout.reference().digest().clone(), layout);
    }
    Ok(())
}

fn add_bytes(left: u64, right: u64) -> Result<u64, AppError> {
    left.checked_add(right)
        .ok_or_else(|| recovery("retirement byte count overflow"))
}

fn file_role(role: keelume_store::current_state::CurrentRetirementFileRoleV1) -> &'static str {
    use keelume_store::current_state::CurrentRetirementFileRoleV1::*;
    match role {
        ContentChunk => "content_chunk",
        Artifact => "artifact",
        OrdinaryBase => "ordinary_base",
        RetirementBase => "retirement_base",
        RetirementAnchor => "retirement_anchor",
        SegmentData => "segment_data",
        SegmentSeal => "segment_seal",
        CurrentPointer => "current_pointer",
        SegmentHead => "segment_head",
    }
}

fn cleanup_file_json(
    file: keelume_store::current_state::CurrentRetirementCleanupFileV1<'_>,
) -> Value {
    json!({"path":file.path,"role":file_role(file.role),"raw_digest":file.raw_digest,
        "byte_length":file.byte_length,
        "availability":if file.after_rotation { "after_rotation" } else { "existing" }})
}

fn previous_cleanup_json(
    previous: Option<&keelume_store::current_state::CurrentPreviousRetirementCleanupV1>,
) -> Value {
    let Some(previous) = previous else {
        return json!({"kind":"none"});
    };
    let files = previous
        .files()
        .map(|observed| {
            let mut file = cleanup_file_json(observed.file);
            file["present"] = json!(observed.present);
            file["status"] = json!(match observed.present {
                Some(true) => "pending",
                Some(false) => "observed_absent",
                None => "unobserved",
            });
            file
        })
        .collect::<Vec<_>>();
    json!({"kind":"committed","publication_required":previous.publication_required(),
        "observed_complete":previous.is_complete(),"durability":"not_observed",
        "pending_count":previous.pending_count(),
        "absent_count":previous.done_count(),"source":previous.plan().source(),
        "cleanup_reference":previous.plan().cleanup(),"files":files})
}

fn add_required_file(
    files: &mut BTreeMap<String, Value>,
    path: &str,
    role: keelume_store::current_state::CurrentRetirementFileRoleV1,
    digest: &Sha256Digest,
    byte_length: u64,
    present: bool,
) -> Result<(), AppError> {
    let file = json!({"path":path,"role":file_role(role),"raw_digest":digest,
        "byte_length":byte_length,"present":present});
    if let Some(previous) = files.get(path) {
        if previous != &file {
            return Err(recovery(
                "required physical path has conflicting planned/source facts",
            ));
        }
    } else {
        files.insert(path.to_owned(), file);
    }
    Ok(())
}

/// The current protection set for cleanup is independent of the next retirement
/// selection. No epoch is opened, no new catalog/seed is prepared, and no history
/// floor changes while collecting these already-required live inputs.
pub(crate) fn current_cleanup_required_v1(
    store: &Store,
    view: &mut CurrentReadV2,
) -> Result<CurrentRetirementClosureV1, AppError> {
    view.require_settled()?;
    let mut references = ReferenceSet::default();
    // Cleanup protects the actual base and retained event inputs, not a new
    // encoding of the current owner. A tail intent's derived anchor need not
    // exist as a separate content file until a later base is published.
    for state in view.source.owner_states() {
        use keelume_model::current::profile::CurrentOwner;
        let contents = match state.owner {
            CurrentOwner::Attempt => {
                keelume_engine::attempt::live::AttemptCurrentV2::owner_content_references(state)?
            }
            CurrentOwner::Evidence => {
                keelume_engine::evidence::live::EvidenceCurrentV1::owner_content_references(state)?
            }
            CurrentOwner::Release => {
                keelume_engine::release::live::ReleaseCurrentV1::owner_content_references(state)?
            }
            _ => Vec::new(),
        };
        for reference in contents {
            references.content(reference)?;
        }
    }
    for artifact in view.initialized()?.dependencies(store.project_artifact())? {
        references.artifact(artifact)?;
    }
    let mut required = store.resolve_current_retirement_closure_v1(&view.source, &[], &[])?;
    // Even no demanded rows validates every current D page. Its current plan
    // and physical D closure stay protected throughout cleanup.
    if let Some(retired) =
        store.read_current_retired_git_versions_v1(&view.source, &BTreeSet::new())?
    {
        let closure = store.current_retired_git_versions_closure_v1(&view.source, &retired)?;
        store.merge_current_retirement_closure_v1(&view.source, &mut required, closure)?;
    }
    let mut seen = BTreeMap::new();
    let mut after = None;
    loop {
        let page = store.read_current_history_page_v2(&view.source, after.as_ref(), 256)?;
        observe_cleanup_required_page_v1(
            store,
            view,
            &mut references,
            &mut required,
            &mut seen,
            page.events(),
        )?;
        let next = page.continuation().cloned();
        if next.is_some() && next == after {
            return Err(recovery("cleanup history continuation did not advance"));
        }
        after = next;
        if after.is_none() {
            break;
        }
    }
    let catalog = store.read_current_retained_operations_v1(&view.source)?;
    for reference in catalog.catalog_contents() {
        references.content(reference.clone())?;
    }
    for entry in catalog.entries() {
        references.content(entry.original_event.clone())?;
    }
    let mut offset = 0;
    loop {
        let page =
            store.read_current_retained_operation_page_v1(&view.source, &catalog, offset, 256)?;
        observe_cleanup_required_page_v1(
            store,
            view,
            &mut references,
            &mut required,
            &mut seen,
            page.events(),
        )?;
        match page.next_offset() {
            None => break,
            Some(next) if next > offset => offset = next,
            Some(_) => return Err(recovery("cleanup catalog continuation did not advance")),
        }
    }
    for reference in
        crate::read_view::acquisition::previous_attempt_retirement_contents_v1(store, view)?
    {
        references.content(reference)?;
    }
    let contents: Vec<_> = references.contents.into_values().collect();
    let artifacts: Vec<_> = references.artifacts.into_values().collect();
    let physical =
        store.resolve_current_retirement_closure_v1(&view.source, &contents, &artifacts)?;
    store.merge_current_retirement_closure_v1(&view.source, &mut required, physical)?;
    store.check_current_retained_operations_read_v1(&view.source, &catalog)?;
    // Preserve the semantic reads through the physical-observation handoff.
    view.observe_retirement_cleanup_paths_v1(store, &mut required)?;
    view.check(store)?;
    store.check_current_retirement_closure_v1(&view.source, &required)?;
    Ok(required)
}

fn observe_cleanup_required_page_v1(
    store: &Store,
    view: &mut CurrentReadV2,
    references: &mut ReferenceSet,
    required: &mut CurrentRetirementClosureV1,
    seen: &mut BTreeMap<OperationAddress, Sha256Digest>,
    events: &[ResolvedCurrentEventV1],
) -> Result<(), AppError> {
    store.observe_current_retirement_closure_events_v1(&view.source, required, events)?;
    for event in events {
        if let Some(previous) = seen.insert(
            event.payload().operation_address.clone(),
            event.event().event_digest.clone(),
        ) {
            if previous != event.event().event_digest {
                return Err(recovery(
                    "cleanup retained operation has conflicting originals",
                ));
            }
            continue;
        }
        references.content(CurrentEventEnvelopeV1::from_payload(&event.event().payload)?.body)?;
        for reference in &event.event().artifacts {
            references.artifact(reference.clone())?;
        }
        for reference in current_attempt_event_contents_v1(store, view, event)? {
            references.content(reference)?;
        }
        if let Some(closure) = crate::read_view::acquisition::current_retirement_event_closure_v1(
            store,
            &view.source,
            event,
        )? {
            store.merge_current_retirement_closure_v1(&view.source, required, closure)?;
        }
    }
    Ok(())
}

pub(crate) fn prepare_execution_v1(
    store: &Store,
    view: &mut CurrentReadV2,
    authority: &keelume_git::WorkspaceAuthority,
    request: &keelume_engine::project_bootstrap::BootstrapRetirementRequestV1,
) -> Result<
    (
        PreparedCurrentRetirementV1,
        keelume_engine::project_bootstrap::PreparedBootstrapRetirementV1,
    ),
    AppError,
> {
    let subject = request.subject();
    let cut = view.source.cut();
    if subject.source().sequence != cut.last_sequence
        || subject.source().event_digest != cut.last_digest
        || subject.source().encoded_byte_count != cut.byte_boundary
        || subject.profile() != view.source.profile()
    {
        return Err(AppError::cli(
            "retirement_subject_stale",
            "retirement source cut differs",
        ));
    }
    let selector = RetirementPreviewRequestV1 {
        project_id: subject.project_id().clone(),
        generation_id: subject.generation_id().clone(),
        expected_read_prefix: json!(cut),
        history_start_ordinal: subject.history_start().ordinal,
        retired_through: subject.retired_through(),
    };
    let candidate = prepare_current_retirement_v1(store, view, authority, &selector)?;
    // None follows the checked previous cleanup observation in preparation;
    // it is never supplied by a request boolean.
    let owner = request.prepare(&view.initialized()?.bootstrap, &candidate.subject, None)?;
    Ok((candidate, owner))
}

pub(crate) struct PublishedCurrentRetirementV1 {
    pub(crate) base: keelume_store::current_state::CurrentRetirementBaseV1,
    contents: Vec<keelume_store::content::ContentPublicationV1>,
    catalog: keelume_store::current_state::PreparedCurrentRetainedCatalogV1,
    cleanup: keelume_store::current_state::PreparedCurrentRetirementCleanupV1,
    retired_versions: keelume_store::current_state::PreparedCurrentRetiredGitVersionsV1,
    universe: keelume_git::PathUniverse,
}
impl PublishedCurrentRetirementV1 {
    pub(crate) fn check(
        &self,
        store: &Store,
        source: &CurrentAcquisitionV2,
        authority: &keelume_git::WorkspaceAuthority,
    ) -> Result<(), AppError> {
        authority.validate_universe(&self.universe)?;
        store.check_prepared_current_retired_git_versions_v1(source, &self.retired_versions)?;
        store.check_content_publications_v1(&self.contents)?;
        store.check_prepared_current_retained_catalog_v1(source, &self.catalog)?;
        store.check_prepared_current_retirement_cleanup_v1(source, &self.cleanup)?;
        store.check_current_retirement_base_v1(&self.base)?;
        Ok(())
    }
}
impl PreparedCurrentRetirementV1 {
    pub(crate) fn publish(
        &self,
        store: &Store,
        lease: &keelume_store::lock::WriterLease,
        view: &mut CurrentReadV2,
        authority: &keelume_git::WorkspaceAuthority,
    ) -> Result<PublishedCurrentRetirementV1, AppError> {
        self.check(store, view, authority)?;
        // An absence observation cannot prove a durable deletion. Before a new
        // E, settle every page of the previous committed cleanup, including
        // already-missing rows. Preparation has already refused present rows.
        if let Some(previous) = &self.previous {
            let required = current_cleanup_required_v1(store, view)?;
            let outcome = store.execute_current_retirement_cleanup_v1(
                lease,
                &view.source,
                previous,
                &required,
            )?;
            if !outcome.is_complete() {
                return Err(AppError::new(
                    crate::error::AppErrorSource::Store,
                    "cleanup_pending",
                    cleanup_outcome_json(&outcome),
                    "previous retirement cleanup durability is incomplete",
                ));
            }
            self.check(store, view, authority)?;
        }
        // Publish the immutable manifest while the original inventory still
        // holds. B is the final new current-v3 file; never rebase the subject
        // onto the directory observations changed by that known publication.
        let cleanup = store.publish_current_retirement_cleanup_v1(
            lease,
            &view.source,
            &self.cleanup,
            &self.selection.inventory,
            &self.selection.required_closure,
            &self.planned,
        )?;
        let retired_versions = store.publish_current_retired_git_versions_v1(
            lease,
            &view.source,
            &self.retired_versions,
        )?;
        let mut contents = crate::read_view::acquisition::publish_current_contents(
            store,
            lease,
            &self.selection.owners.contents,
        )?;
        contents.extend(crate::attempt::originals::publish_contents(
            store,
            lease,
            self.selection.attempt.seeds.contents(),
        )?);
        let catalog = store.publish_current_retained_operations_preview_v1(
            lease,
            &view.source,
            &self.selection.catalog,
        )?;
        let plan_content = keelume_engine::attempt::live::AttemptContentV1::new(
            self.subject.retention_plan().clone(),
            self.plan_payload.clone(),
        )?;
        contents.extend(crate::attempt::originals::publish_contents(
            store,
            lease,
            std::slice::from_ref(&plan_content),
        )?);
        let base = store.prepare_current_retirement_base_preview_v1(
            lease,
            &view.source,
            &self.selection.owners.states,
            &self.selection.owners.artifacts,
            self.subject.retention_plan(),
            &catalog,
            &self.selection.history,
            &self.base,
        )?;
        let published = PublishedCurrentRetirementV1 {
            base,
            contents,
            catalog,
            cleanup,
            retired_versions,
            universe: self.universe.clone(),
        };
        published.check(store, &view.source, authority)?;
        Ok(published)
    }
}

pub(crate) fn cleanup_outcome_json(
    outcome: &keelume_store::current_state::CurrentRetirementCleanupOutcomeV1,
) -> Value {
    json!({
        "plan_reference":outcome.plan_reference,
        "decision_sequence":outcome.decision_sequence,
        "decision_digest":outcome.decision_digest,
        "total_pages":outcome.total_pages,"completed_pages":outcome.completed_pages,
        "total_rows":outcome.total_rows,"already_missing":outcome.already_missing,
        "unlinked_visible":outcome.unlinked_visible,"durable_done":outcome.durable_done,
        "remaining_present":outcome.remaining_present,"complete":outcome.is_complete(),
        "error":outcome.error.as_ref().map(|error| json!({
            "code":error.code.as_str(),"detail":error.detail,"path":error.path,
        })),
    })
}

/// A committed E and a completed cleanup are different outcomes. Preserve all
/// Store progress while making an incomplete cleanup a failed public command.
pub(crate) fn cleanup_completion_v1(
    outcome: &keelume_store::current_state::CurrentRetirementCleanupOutcomeV1,
) -> Result<Value, AppError> {
    let progress = cleanup_outcome_json(outcome);
    if outcome.is_complete() {
        return Ok(progress);
    }
    let mut error = AppError::new(
        crate::error::AppErrorSource::Store,
        "cleanup_pending",
        json!({"cleanup":progress}),
        "retirement is committed but cleanup is incomplete; recover with the same complete original",
    );
    if let Some(cause) = &outcome.error {
        error = error.with_cause(AppError::new(
            crate::error::AppErrorSource::Store,
            cause.code.as_str(),
            json!({"path":cause.path,"offset":cause.offset}),
            cause.detail.clone(),
        ));
    }
    Err(error)
}

pub(crate) fn locate_retirement_original_v1(
    store: &Store,
    source: &CurrentAcquisitionV2,
    request: &keelume_engine::project_bootstrap::BootstrapRetirementRequestV1,
) -> Result<Option<ResolvedCurrentEventV1>, AppError> {
    let address = OperationAddress::Public(request.operation_key());
    if source
        .retirement_membership_v1()
        .is_some_and(|membership| membership.decision_payload().operation_address == address)
    {
        // The latest real E is independently qualified by current membership.
        // Its own publication/locator failure must not erase its receipt.
        return Ok(store.read_current_retirement_decision_v1(source)?);
    }
    Ok(store.lookup_current_operation_v2(source, &address)?)
}

pub(crate) fn lookup_retirement_v1(
    store: &Store,
    view: &mut CurrentReadV2,
    request: &keelume_engine::project_bootstrap::BootstrapRetirementRequestV1,
) -> Result<Option<keelume_engine::project_bootstrap::BootstrapRetirementReceiptV1>, AppError> {
    if request.subject().generation_id() != store.generation_id() {
        return Err(AppError::cli(
            "generation_mismatch",
            "retirement belongs to another generation",
        ));
    }
    if request.subject().project_id() != &view.initialized()?.bootstrap.project().id {
        return Err(AppError::cli(
            "project_mismatch",
            "retirement belongs to another Project",
        ));
    }
    if view
        .initialized()?
        .attempt
        .has_pending_save(&request.operation_key())?
    {
        return Err(AppError::cli(
            "operation_conflict",
            "operation key belongs to a pending Save",
        ));
    }
    let Some(event) = locate_retirement_original_v1(store, &view.source, request)? else {
        request.probe_current_operation(&view.initialized()?.bootstrap, None)?;
        return Ok(None);
    };
    crate::read_view::acquisition::check_current_event_versions(event.event(), event.payload())?;
    let receipt = request
        .probe_current_operation(
            &view.initialized()?.bootstrap,
            Some((event.event(), event.payload())),
        )?
        .ok_or_else(|| recovery("located retirement did not produce its original receipt"))?;
    let qualification = (|| -> Result<(), AppError> {
        let event_base = store
            .read_current_retirement_event_base_v1(&view.source, &event)?
            .ok_or_else(|| recovery("retirement Exact lacks its named B"))?;
        let base = event_base.base();
        let subject = request.subject();
        if base.plan() != subject.retention_plan() || base.plan().byte_length() > 1024 * 1024 {
            return Err(recovery(
                "retirement Exact B plan differs from the original subject",
            ));
        }
        let content = view.attempt_originals.content(store, base.plan())?;
        let decoded_plan =
            keelume_model::current::CurrentRetirementPlan::from_json(content.payload().as_bytes())?;
        let plan = decoded_plan.core();
        if plan.generation_id() != subject.generation_id()
            || plan.profile() != subject.profile()
            || plan.source() != subject.source()
            || plan.source() != base.transition().source()
            || plan.history_before() != subject.history_before()
            || plan.history_start() != subject.history_start()
            || plan.source_operation_epoch() != subject.source_operation_epoch()
            || plan.source_retired_through() != subject.source_retired_through()
            || plan.retired_through() != subject.retired_through()
            || plan.source_roots() != subject.source_roots()
            || plan.source_roots() != base.source_payload().after_roots
            || event.payload().after_roots.as_slice() != subject.target_roots()
            || plan.retained_operations() != base.catalog_reference()
            || plan.owner_contents().len() != base.owner_states().len()
            || base.owner_references().len() != base.owner_states().len()
            || plan
                .owner_contents()
                .iter()
                .zip(base.owner_states().iter().zip(base.owner_references()))
                .any(|(record, (state, reference))| {
                    record.owner() != state.owner
                        || record.state_version() != state.state_version
                        || record.root() != &state.root
                        || record.content() != reference
                })
        {
            return Err(recovery(
                "retirement Exact plan/source/owners differ from B and its subject",
            ));
        }
        let closure = crate::read_view::acquisition::current_retirement_qualified_event_closure_v1(
            store,
            &view.source,
            &event,
            event_base,
        )?;
        store.check_current_retirement_closure_v1(&view.source, &closure)?;
        view.check(store)?;
        Ok(())
    })();
    qualification.map_err(|error| {
        error
            .with_write_observation(crate::error::WriteObservation::HistoricalMatch)
            .with_committed_response(
                json!(receipt),
                crate::error::CommittedPublication::RecoveryRequired,
            )
    })?;
    Ok(Some(receipt))
}

/// Read-only presence is explicitly separate from cleanup durability.
pub(crate) fn cleanup_observation_v1(
    store: &Store,
    view: &CurrentReadV2,
    request: &keelume_engine::project_bootstrap::BootstrapRetirementRequestV1,
) -> Result<Value, AppError> {
    let previous = store.observe_previous_current_retirement_cleanup_v1(&view.source)?;
    let applies = view
        .source
        .retirement_membership_v1()
        .is_some_and(|membership| {
            membership.decision_payload().operation_address
                == OperationAddress::Public(request.operation_key())
                && membership.plan() == request.subject().retention_plan()
        });
    let observation = json!({
        "applies_to_requested_decision":applies,
        "current":previous_cleanup_json(previous.as_ref()),
        "write_authorized":false,
    });
    if let Some(previous) = &previous {
        store.check_previous_current_retirement_cleanup_v1(&view.source, previous)?;
    }
    view.check(store)?;
    Ok(observation)
}

fn invalid(detail: impl Into<String>) -> AppError {
    AppError::cli("invalid_request", detail)
}

fn recovery(detail: impl Into<String>) -> AppError {
    AppError::cli("recovery_required", detail)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::read_view::acquisition::{acquire_current, open_current_source};
    use crate::test_support::planning::{digest_number, init_repo};
    use keelume_model::canonical::CanonicalPayload;
    use keelume_model::current::{CurrentRetirementOwnerContentV1, CurrentRetirementPlanV1};

    fn fixture() -> (tempfile::TempDir, Store) {
        let root = tempfile::tempdir().unwrap();
        init_repo(root.path());
        let request = json!({
            "protocol":keelume_model::NG_PROTOCOL,"schema_version":2,
            "generation_id":null,"operation_epoch":null,
            "operation_id":digest_number(988_000),
            "project":{"schema_version":1,"id":"PROJECT","name":"Retention selection"},
            "actor_reference":"retention-initializer","markdown_body":"# Project\n",
            "provenance":[],
        });
        crate::project_bootstrap::initialize(
            crate::OpenRequest {
                canonical_root: root.path().to_owned(),
                implementation_root: root.path().to_owned(),
            },
            crate::project_bootstrap::BootstrapRequest::from_json(
                &serde_json::to_vec(&request).unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
        for relative in [".keelume/plans", ".keelume/work_packages"] {
            std::fs::create_dir(root.path().join(relative)).unwrap();
        }
        let (store, _) = open_current_source(root.path()).unwrap();
        (root, store)
    }

    fn request(view: &CurrentReadV2, h: u64, r: u64) -> RetirementPreviewRequestV1 {
        RetirementPreviewRequestV1::from_json(
            &serde_json::to_vec(&json!({
                "protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
                "project_id":view.initialized().unwrap().bootstrap.project().id,
                "generation_id":view.source.cut().generation_id,
                "expected_read_prefix":view.source.cut(),
                "history_start_ordinal":h,"retired_through":r,
            }))
            .unwrap(),
        )
        .unwrap()
    }

    fn tree(root: &std::path::Path) -> BTreeMap<std::path::PathBuf, Vec<u8>> {
        fn collect(
            root: &std::path::Path,
            path: &std::path::Path,
            result: &mut BTreeMap<std::path::PathBuf, Vec<u8>>,
        ) {
            for entry in std::fs::read_dir(path).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    collect(root, &path, result);
                } else {
                    result.insert(
                        path.strip_prefix(root).unwrap().to_owned(),
                        std::fs::read(path).unwrap(),
                    );
                }
            }
        }
        let mut result = BTreeMap::new();
        collect(root, root, &mut result);
        result
    }

    #[test]
    fn selection_keeps_history_and_completed_epochs_distinct_without_writing() {
        let (root, store) = fixture();
        let before = tree(&root.path().join(".keelume"));
        let mut view = acquire_current(&store).unwrap();

        // H=0 already physically retains genesis; no catalog copy is needed.
        let all_history = request(&view, 0, 1);
        let suffix = select_current_retirement_v1(&store, &mut view, &all_history).unwrap();
        assert_eq!(suffix.catalog.entries().count(), 0);
        assert_eq!(suffix.history.before().unwrap().sequence, 0);
        assert!(!suffix.required_contents.is_empty());
        assert!(suffix.retired_contents.is_empty());

        // H after C needs a catalog copy only while epoch 1 remains queryable.
        let closed = request(&view, 1, 0);
        let first = select_current_retirement_v1(&store, &mut view, &closed).unwrap();
        let second = select_current_retirement_v1(&store, &mut view, &closed).unwrap();
        assert_eq!(first.catalog.entries().count(), 1);
        assert_eq!(
            first.catalog.catalog_reference(),
            second.catalog.catalog_reference()
        );
        assert_eq!(
            first.base_contents.owner_references(),
            second.base_contents.owner_references()
        );
        assert_eq!(first.target_bootstrap.operation_epoch().get(), 2);
        assert_eq!(first.target_bootstrap.retired_through(), 0);
        assert_eq!(first.attempt.seeds.descriptor().count(), 0);

        let retired = request(&view, 1, 1);
        let retired = select_current_retirement_v1(&store, &mut view, &retired).unwrap();
        assert_eq!(retired.catalog.entries().count(), 0);
        assert!(!retired.retired_contents.is_empty());
        // C's body remains required by B, even when its operation is retired.
        assert!(
            retired
                .retired_contents
                .iter()
                .all(|reference| retired.required_contents.contains(reference))
        );
        assert_eq!(tree(&root.path().join(".keelume")), before);

        let mut stale = closed.clone();
        stale.expected_read_prefix["last_sequence"] = json!(9999);
        assert_eq!(
            select_current_retirement_v1(&store, &mut view, &stale)
                .err()
                .unwrap()
                .code(),
            "read_source_changed"
        );
        let future = request(&view, 1, 2);
        assert!(select_current_retirement_v1(&store, &mut view, &future).is_err());
        let past_end = request(&view, 99, 0);
        assert!(select_current_retirement_v1(&store, &mut view, &past_end).is_err());
        assert_eq!(tree(&root.path().join(".keelume")), before);
    }

    #[test]
    fn preview_request_and_plan_require_exact_bounded_wire_fields() {
        let (_root, store) = fixture();
        let mut view = acquire_current(&store).unwrap();
        let input = json!({
            "protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
            "project_id":"PROJECT","generation_id":view.source.cut().generation_id,
            "expected_read_prefix":view.source.cut(),"history_start_ordinal":0,
            "retired_through":0,
        });
        for field in [
            "expected_read_prefix",
            "protocol",
            "history_start_ordinal",
            "retired_through",
        ] {
            let mut bad = input.clone();
            bad.as_object_mut().unwrap().remove(field);
            assert_eq!(
                RetirementPreviewRequestV1::from_json(&serde_json::to_vec(&bad).unwrap())
                    .unwrap_err()
                    .code(),
                "invalid_request"
            );
        }
        let mut bad = input.clone();
        bad["available_bytes"] = json!(10);
        assert!(RetirementPreviewRequestV1::from_json(&serde_json::to_vec(&bad).unwrap()).is_err());
        bad = input.clone();
        bad["protocol"] = json!("keelume-ng/2");
        assert!(RetirementPreviewRequestV1::from_json(&serde_json::to_vec(&bad).unwrap()).is_err());

        let selection = select_current_retirement_v1(
            &store,
            &mut view,
            &RetirementPreviewRequestV1::from_json(&serde_json::to_vec(&input).unwrap()).unwrap(),
        )
        .unwrap();
        let contents = selection
            .owners
            .states
            .iter()
            .zip(selection.base_contents.owner_references())
            .map(|(owner, content)| {
                CurrentRetirementOwnerContentV1::new(
                    owner.owner,
                    owner.state_version,
                    owner.root.clone(),
                    content.clone(),
                )
                .unwrap()
            })
            .collect();
        // This is a representation test; this dummy cleanup ref is neither
        // physical closure evidence nor a complete public preview.
        let cleanup = ContentRefV1::new(digest_number(988_001), 1).unwrap();
        let plan = CurrentRetirementPlanV1::new(
            store.generation_id().clone(),
            view.source.profile().clone(),
            selection.base_contents.source(),
            selection.history.before().unwrap(),
            selection.history.position(),
            view.initialized().unwrap().bootstrap.operation_epoch(),
            0,
            0,
            view.source.roots().to_vec(),
            contents,
            None,
            cleanup,
            CanonicalPayload::from_value(json!(selection.attempt.seeds.descriptor())).unwrap(),
        )
        .unwrap();
        let payload = plan.to_payload().unwrap();
        assert_eq!(
            CurrentRetirementPlanV1::from_json(payload.as_bytes()).unwrap(),
            plan
        );
        use keelume_model::current::{CurrentRetirementPlan, CurrentRetirementPlanV2};
        let decoded = CurrentRetirementPlan::from_json(payload.as_bytes()).unwrap();
        assert!(decoded.retired_versions().is_none());
        let d = keelume_model::canonical::ContentRefV1::new(
            keelume_model::Sha256Digest::new(format!("sha256:{}", "d".repeat(64))).unwrap(),
            12,
        )
        .unwrap();
        let v2 = CurrentRetirementPlanV2::new(plan.clone(), d.clone()).unwrap();
        let bytes = v2.to_payload().unwrap();
        let decoded = CurrentRetirementPlan::from_json(bytes.as_bytes()).unwrap();
        assert_eq!(decoded.core(), &plan);
        assert_eq!(decoded.retired_versions(), Some(&d));
        assert_eq!(decoded.to_payload().unwrap(), bytes);
        assert!(CurrentRetirementPlanV1::from_json(bytes.as_bytes()).is_err());
        let mut missing = bytes.as_value().clone();
        missing.as_object_mut().unwrap().remove("retired_versions");
        assert!(CurrentRetirementPlan::from_json(&serde_json::to_vec(&missing).unwrap()).is_err());
        let mut mixed = payload.as_value().clone();
        mixed["retired_versions"] = json!(d);
        assert!(CurrentRetirementPlan::from_json(&serde_json::to_vec(&mixed).unwrap()).is_err());
        for field in [
            "retained_operations",
            "cleanup",
            "source",
            "attempt_reconstruction_seeds_v1",
        ] {
            let mut bad = payload.as_value().clone();
            bad.as_object_mut().unwrap().remove(field);
            assert!(
                CurrentRetirementPlanV1::from_json(&serde_json::to_vec(&bad).unwrap()).is_err()
            );
        }
        let mut bad = payload.as_value().clone();
        bad["space"] = json!({"available_bytes":123});
        assert!(CurrentRetirementPlanV1::from_json(&serde_json::to_vec(&bad).unwrap()).is_err());
        let mut bad = payload.as_value().clone();
        bad["owner_contents"].as_array_mut().unwrap().pop();
        assert!(CurrentRetirementPlanV1::from_json(&serde_json::to_vec(&bad).unwrap()).is_err());
        let mut bad = payload.as_value().clone();
        bad["attempt_reconstruction_seeds_v1"] = json!("x".repeat(1024 * 1024));
        assert!(CurrentRetirementPlanV1::from_json(&serde_json::to_vec(&bad).unwrap()).is_err());
    }
    fn public_retirement_request(
        roots: &crate::OpenRequest,
        h: u64,
        r: u64,
        operation: u64,
    ) -> Vec<u8> {
        let (store, view) = open_current_source(&roots.canonical_root).unwrap();
        let selector = json!({
            "protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
            "project_id":"PROJECT","generation_id":store.generation_id(),
            "expected_read_prefix":view.source.cut(),
            "history_start_ordinal":h,"retired_through":r,
        });
        let preview = preview_json(roots.clone(), &serde_json::to_vec(&selector).unwrap()).unwrap();
        let candidate = &preview.as_json()["result"];
        serde_json::to_vec(&json!({
            "schema_version":1,"protocol":keelume_model::NG_PROTOCOL,
            "project_id":"PROJECT","generation_id":store.generation_id(),
            "operation_epoch":candidate["subject"]["source_operation_epoch"],
            "operation_id":digest_number(operation),
            "actor_reference":"retirement-declarant",
            "subject":candidate["subject"],
            "declaration":{"kind":"human","issuer_reference":"retirement-declarant",
                "subject_root":candidate["subject_root"],"source_reference":"fixture:retirement",
                "original_text":"Retire exactly this preview subject and its listed cleanup."},
        }))
        .unwrap()
    }

    #[test]
    fn public_retirement_exact_and_recovery_keep_original_receipt_across_epoch_closure() {
        let (root, _) = fixture();
        let roots = crate::OpenRequest {
            canonical_root: root.path().to_owned(),
            implementation_root: root.path().to_owned(),
        };
        let original = public_retirement_request(&roots, 1, 1, 988_020);
        let before = tree(&root.path().join(".keelume"));
        // Recovery cannot turn Missing into a new admission or E.
        assert_eq!(
            crate::recovery::mutation::retirement(roots.clone(), &original)
                .unwrap_err()
                .code(),
            "retirement_not_committed"
        );
        assert_eq!(tree(&root.path().join(".keelume")), before);

        crate::mutation::stop_after_retirement_publication_once();
        let interrupted = crate::project_bootstrap::retire(roots.clone(), &original).unwrap_err();
        assert_eq!(interrupted.code(), "injected_failure", "{interrupted:?}");
        let receipt =
            serde_json::to_value(interrupted.committed_response().unwrap()).unwrap()["receipt"]
                .clone();
        assert_eq!(receipt["next_operation_epoch"], 2);
        assert_eq!(receipt["retired_through"], 1);
        let (_, cut) = open_current_source(root.path()).unwrap();
        let sequence = cut.source.cut().last_sequence;
        assert_eq!(sequence, 2);
        let paused = tree(&root.path().join(".keelume"));

        let exact = crate::planning::api::query_operation_json(roots.clone(), &original).unwrap();
        assert_eq!(exact.as_json()["outcome"], "exact");
        assert_eq!(exact.as_json()["receipt"], receipt);
        assert_eq!(
            exact.as_json()["cleanup"]["applies_to_requested_decision"],
            true
        );
        assert_eq!(
            exact.as_json()["cleanup"]["current"]["durability"],
            "not_observed"
        );
        assert!(
            exact.as_json()["cleanup"]["current"]["pending_count"]
                .as_u64()
                .unwrap()
                > 0
        );
        assert_eq!(tree(&root.path().join(".keelume")), paused);

        let repeated = crate::project_bootstrap::retire(roots.clone(), &original).unwrap();
        assert_eq!(repeated.as_json()["receipt"], receipt);
        assert_eq!(repeated.as_json()["publication"]["status"], "historical");
        assert_eq!(tree(&root.path().join(".keelume")), paused);

        let (store, view) = open_current_source(root.path()).unwrap();
        let next_preview = json!({
            "protocol":keelume_model::NG_PROTOCOL,"schema_version":1,"project_id":"PROJECT",
            "generation_id":store.generation_id(),"expected_read_prefix":view.source.cut(),
            "history_start_ordinal":1,"retired_through":2,
        });
        assert_eq!(
            preview_json(roots.clone(), &serde_json::to_vec(&next_preview).unwrap())
                .unwrap_err()
                .code(),
            "cleanup_pending",
        );
        let resumed = crate::recovery::mutation::retirement(roots.clone(), &original).unwrap();
        assert_eq!(resumed.as_json()["receipt"], receipt);
        assert_eq!(resumed.as_json()["cleanup"]["complete"], true);
        assert_eq!(resumed.as_json()["cleanup"]["error"], Value::Null);
        assert_eq!(
            resumed.as_json()["cleanup"]["durable_done"],
            resumed.as_json()["cleanup"]["total_rows"],
        );
        assert_eq!(
            open_current_source(root.path())
                .unwrap()
                .1
                .source
                .cut()
                .last_sequence,
            sequence
        );
        let recovered = crate::recovery::mutation::retirement(roots.clone(), &original).unwrap();
        assert_eq!(recovered.as_json()["receipt"], receipt);
        assert_eq!(recovered.as_json()["cleanup"]["complete"], true);
        assert_eq!(recovered.as_json()["cleanup"]["unlinked_visible"], 0);
        let second = public_retirement_request(&roots, 1, 2, 988_021);
        let delivered = crate::project_bootstrap::retire(roots.clone(), &second).unwrap();
        assert_eq!(delivered.as_json()["cleanup"]["complete"], true);
        assert_eq!(delivered.as_json()["receipt"]["next_operation_epoch"], 3);
        let stable = tree(&root.path().join(".keelume"));
        // E1 is retained by H but may not revive its superseded deletion list.
        let old = crate::recovery::mutation::retirement(roots.clone(), &original).unwrap();
        assert_eq!(old.as_json()["receipt"], receipt);
        assert_eq!(old.as_json()["cleanup_execution"], "not_current_decision");
        assert_eq!(
            old.as_json()["cleanup"]["applies_to_requested_decision"],
            false
        );
        assert_eq!(tree(&root.path().join(".keelume")), stable);
        assert_eq!(
            open_current_source(root.path())
                .unwrap()
                .1
                .source
                .cut()
                .last_sequence,
            3
        );
    }
    #[test]
    fn cleanup_failure_projection_preserves_progress_without_success() {
        use keelume_store::current_state::CurrentRetirementCleanupOutcomeV1;
        // These are the public Store result shapes from interrupted unlink and
        // final-source failure. Physical fault execution belongs to Store's
        // direct cleanup witnesses; this checks the App/CLI result boundary.
        for (code, completed_pages, unlinked, durable_done, remaining) in [
            (keelume_store::StoreErrorCode::Io, 0, 1, 0, 1),
            (keelume_store::StoreErrorCode::ReadSourceChanged, 1, 2, 2, 0),
        ] {
            let outcome = CurrentRetirementCleanupOutcomeV1 {
                plan_reference: ContentRefV1::new(digest_number(988_030), 1).unwrap(),
                decision_sequence: 2,
                decision_digest: digest_number(988_031),
                total_pages: 1,
                completed_pages,
                total_rows: 2,
                already_missing: 0,
                unlinked_visible: unlinked,
                durable_done,
                remaining_present: remaining,
                error: Some(keelume_store::StoreError {
                    code,
                    path: Some(".keelume/fixture".into()),
                    offset: None,
                    detail: "injected Store observation".into(),
                }),
            };
            let error = cleanup_completion_v1(&outcome).unwrap_err();
            assert_eq!(error.code(), "cleanup_pending");
            assert_eq!(error.object()["cleanup"]["complete"], false);
            assert_eq!(error.object()["cleanup"]["unlinked_visible"], unlinked);
            assert_eq!(error.object()["cleanup"]["durable_done"], durable_done);
            assert_eq!(error.object()["cleanup"]["remaining_present"], remaining);
            assert_eq!(error.object()["cleanup"]["error"]["code"], code.as_str());
            assert_eq!(
                serde_json::to_value(&error).unwrap()["cause"]["code"],
                code.as_str()
            );
        }
        let incomplete = CurrentRetirementCleanupOutcomeV1 {
            plan_reference: ContentRefV1::new(digest_number(988_030), 1).unwrap(),
            decision_sequence: 2,
            decision_digest: digest_number(988_031),
            total_pages: 1,
            completed_pages: 0,
            total_rows: 2,
            already_missing: 0,
            unlinked_visible: 1,
            durable_done: 1,
            remaining_present: 1,
            error: None,
        };
        assert_eq!(
            cleanup_completion_v1(&incomplete).unwrap_err().code(),
            "cleanup_pending"
        );
    }
}
