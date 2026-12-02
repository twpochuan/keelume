//! Common transient source frame. All owner preparation must use this source.

use keelume_engine::attempt::live::{
    AttemptContinueOwnerFactsV1, AttemptCurrentActionV1, AttemptCurrentRequestV1, AttemptCurrentV2,
    AttemptProgressOwnerFactsV1, AttemptReplayOwnerFactsV1, AttemptReviewOwnerFactsV1,
    AttemptStartOwnerFactsV1,
};
use keelume_engine::finding::live::{FindingCurrentV1, FindingRecordRequestV1};
use keelume_engine::planning::draft::PlanningCurrentV2;
use keelume_engine::project_bootstrap::{BootstrapCurrentV2, PreparedProjectBootstrapV1};
use keelume_engine::review::ReviewCurrentV2;
use keelume_engine::work_package_spec::live::{
    DecodedWorkPackageCurrentBaseV2, WorkPackageApprovalOriginalFactsReadV1,
    WorkPackageCurrentCoordinateV2, WorkPackageCurrentV2, WorkPackageQualifiedApprovalV1,
    WorkPackageResolvedApprovalOriginalV1,
};
use keelume_git::{RevalidationMode, WorkspaceAuthority};
use keelume_model::NG_AUTHORITY_OS_MISC_NAMES;
use keelume_model::artifact::{ArtifactRef, PublishedArtifact};
use keelume_model::canonical::CanonicalPayload;
use keelume_model::current::{
    CurrentEventPayload, OwnerRoot, OwnerState,
    profile::{CurrentOwner, CurrentProfile},
};
use keelume_model::declaration::DeclarationPayload;
use keelume_model::event::StoredEvent;
use keelume_store::current_state::{
    CurrentAcquisitionV2, CurrentArtifactInspectionV2, CurrentArtifactPathInspectionV2,
    CurrentDirectoryEntryKindV2, CurrentDirectoryInspectionV2,
};
use keelume_store::{Store, StoreRoot};
use serde_json::Value;
use std::sync::Arc;

use super::{FreshnessObservation, GitReadObservation, ReadSource, ReadVersion};
use crate::{
    OpenRequest, binding,
    error::{AppError, AppErrorSource},
};

impl ReadVersion {
    pub(crate) fn from_current(
        authority: &WorkspaceAuthority,
        source: &CurrentAcquisitionV2,
    ) -> Result<Self, AppError> {
        let (event, payload) = source
            .checked_tail()
            .last()
            .or_else(|| source.base_event().zip(source.base_payload()))
            .ok_or_else(|| changed("initialized current source lacks an anchor"))?;
        if event.sequence != source.cut().last_sequence
            || Some(&event.event_digest) != source.cut().last_digest.as_ref()
        {
            return Err(changed("current source anchor does not match its cut"));
        }
        payload.validate()?;
        payload.validate_event_identity(event)?;
        Ok(Self {
            project_id: authority.binding().project_id.clone(),
            prefix: ReadSource::Current(super::CurrentReadSourceV2 {
                validation: "current_v3",
                canonical_root: authority.canonical_root().to_owned(),
                profile: source.profile().clone(),
                cut: source.cut().clone(),
                operation_address: payload.operation_address.clone(),
            }),
            git: GitReadObservation::from_authority(authority),
        })
    }

    pub(crate) fn check_current_successor(
        &self,
        store: &Store,
        view: &CurrentReadV2,
        authority: &WorkspaceAuthority,
    ) -> Result<FreshnessObservation, AppError> {
        let ReadSource::Current(previous) = &self.prefix else {
            return Err(changed("cannot refresh an aggregate view as current-v2"));
        };
        let source = &view.source;
        if previous.cut.generation_id != source.cut().generation_id
            || previous.profile != *source.profile()
            || previous.canonical_root != authority.canonical_root()
            || previous.cut.last_sequence > source.cut().last_sequence
            || previous.cut.byte_boundary > source.cut().byte_boundary
        {
            return Err(changed("current source generation/profile/prefix changed"));
        }
        // A complete same-version match proves continuity of the freshly checked
        // head's sequence, digest and address. It does not audit lookup-only
        // locator/catalog integrity or global operation uniqueness/history.
        // Different versions still resolve the previous anchor. Retain conversion
        // errors until after lookup and final guards to preserve error precedence.
        let current = Self::from_current(authority, source);
        if current.as_ref().ok() != Some(self) {
            let event = store
                .lookup_current_operation_v2(source, &previous.operation_address)?
                .ok_or_else(|| changed("previous current anchor is absent"))?;
            if event.event().sequence != previous.cut.last_sequence
                || Some(&event.event().event_digest) != previous.cut.last_digest.as_ref()
            {
                return Err(changed("previous current anchor was replaced"));
            }
            store.check_resolved_current_event_v1(source, &event)?;
        }
        authority.revalidate(RevalidationMode::PinnedHead)?;
        view.check(store)?;
        self.classify_current(current?)
    }
}

// Nonpersistent test/benchmark observations, not authority or a public API.
#[cfg(test)]
#[derive(Default, Debug, serde::Serialize)]
pub(crate) struct CurrentReadDiagnostics {
    pub(crate) full_acquisitions: usize,
    pub(crate) current_v2_acquisitions: usize,
    pub(crate) current_v2_continued_events: usize,
    pub(crate) fallbacks: Vec<(&'static str, Option<String>)>,
    phase_ns: Vec<(&'static str, u128)>,
}
#[cfg(test)]
thread_local! {
    static CURRENT_READ_DIAGNOSTICS: std::cell::RefCell<CurrentReadDiagnostics> =
        std::cell::RefCell::new(CurrentReadDiagnostics::default());
}
#[cfg(test)]
pub(crate) fn take_current_diagnostics() -> CurrentReadDiagnostics {
    CURRENT_READ_DIAGNOSTICS.with(|value| std::mem::take(&mut *value.borrow_mut()))
}
// Test-build timing only: each entry is an actual, non-overlapping acquisition
// phase (including a failed phase), not a production trace or an authority fact.
#[cfg(test)]
struct CurrentReadTiming(&'static str, std::time::Instant);
#[cfg(test)]
impl CurrentReadTiming {
    fn start(phase: &'static str) -> Self {
        Self(phase, std::time::Instant::now())
    }
}
#[cfg(test)]
impl Drop for CurrentReadTiming {
    fn drop(&mut self) {
        CURRENT_READ_DIAGNOSTICS.with(|value| {
            value
                .borrow_mut()
                .phase_ns
                .push((self.0, self.1.elapsed().as_nanos()));
        });
    }
}
impl GitReadObservation {
    fn from_authority(authority: &WorkspaceAuthority) -> Self {
        Self {
            binding: authority.binding().clone(),
            canonical_root_identity: authority.canonical_root_identity(),
            implementation_root_identity: authority.implementation_root_identity(),
            implementation_git_dir: authority.implementation_git_dir().to_owned(),
            implementation_git_dir_identity: authority.implementation_git_dir_identity(),
            common_dir_identity: authority.repository().common_dir_identity,
        }
    }
}

impl ReadVersion {
    /// Acquire only the common source prerequisites. This does not claim that
    /// Evidence, Release, or other unrequested domain families were prepared.
    pub fn acquire(_roots: OpenRequest) -> Result<Self, AppError> {
        Err(crate::compile::aggregate_profile_error())
    }

    pub fn refresh(&self) -> Result<Self, AppError> {
        if matches!(self.prefix, ReadSource::Current(_)) {
            return match self.freshness()? {
                FreshnessObservation::Unchanged => Ok(self.clone()),
                FreshnessObservation::NewSuffix { current }
                | FreshnessObservation::GitChanged { current } => Ok(current),
                FreshnessObservation::Unavailable { error } => Err(error),
            };
        }
        Err(crate::compile::aggregate_profile_error())
    }

    /// Observe the current source while preserving this immutable version.
    pub fn observe_freshness(&self) -> FreshnessObservation {
        match self.freshness() {
            Ok(observation) => observation,
            Err(error) => FreshnessObservation::Unavailable { error },
        }
    }

    pub(crate) fn roots(&self) -> OpenRequest {
        OpenRequest {
            canonical_root: self.prefix.canonical_root().to_owned(),
            implementation_root: self.git.binding.implementation_root.as_str().into(),
        }
    }

    fn freshness(&self) -> Result<FreshnessObservation, AppError> {
        if matches!(self.prefix, ReadSource::Current(_)) {
            let roots = self.roots();
            let (store, view) = open_current_source(&roots.canonical_root)?;
            view.require_settled()?;
            let authority =
                binding::bind(view.initialized()?.bootstrap.project().id.clone(), &roots)?;
            authority.revalidate(RevalidationMode::PinnedHead)?;
            view.check(&store)?;
            return self.check_current_successor(&store, &view, &authority);
        }
        Err(crate::compile::aggregate_profile_error())
    }

    fn classify_current(&self, current: ReadVersion) -> Result<FreshnessObservation, AppError> {
        if current.project_id != self.project_id {
            return Err(changed("the acquired Project changed"));
        }
        if !self.git.same_identity(&current.git) {
            return Err(AppError::new(
                AppErrorSource::Git,
                "root_identity_changed",
                Value::Null,
                "a bound worktree or Git directory identity changed",
            )
            .with_stage("read_view_freshness"));
        }
        if current.git != self.git {
            return Ok(FreshnessObservation::GitChanged { current });
        }
        if !current.prefix.same_coordinate(&self.prefix) {
            return Ok(FreshnessObservation::NewSuffix { current });
        }
        Ok(FreshnessObservation::Unchanged)
    }
}

pub(crate) fn changed(detail: &str) -> AppError {
    AppError::new(
        AppErrorSource::Store,
        "read_source_changed",
        Value::Null,
        detail,
    )
    .with_stage("read_view_acquisition")
}

/// The sole public profile. Neither discovery nor a caller-provided vector can
/// add an owner; incompatible profiles fail before domain decoding or Exact.
pub(crate) fn current_profile() -> CurrentProfile {
    CurrentProfile::product()
}

fn current_owner_state_version(owner: CurrentOwner) -> u64 {
    match owner {
        CurrentOwner::Bootstrap => BootstrapCurrentV2::SUPPORTED_CURRENT_VERSION,
        CurrentOwner::Planning => PlanningCurrentV2::SUPPORTED_CURRENT_VERSION,
        CurrentOwner::Review => keelume_engine::review::CURRENT_REVIEW_STATE_VERSION,
        CurrentOwner::WorkPackage => WorkPackageCurrentV2::SUPPORTED_CURRENT_FORMAT.0,
        CurrentOwner::Attempt => AttemptCurrentV2::SUPPORTED_CURRENT_VERSION,
        CurrentOwner::Finding => FindingCurrentV1::SUPPORTED_CURRENT_VERSION,
        CurrentOwner::Evidence => {
            keelume_engine::evidence::live::EvidenceCurrentV1::SUPPORTED_CURRENT_VERSION
        }
        CurrentOwner::Release => {
            keelume_engine::release::live::ReleaseCurrentV1::SUPPORTED_CURRENT_VERSION
        }
    }
}

fn check_current_owner_versions(states: &[OwnerState]) -> Result<(), AppError> {
    let (_, work_package_encoding) = WorkPackageCurrentV2::SUPPORTED_CURRENT_FORMAT;
    if !states
        .iter()
        .map(|state| (state.owner, state.state_version))
        .eq(current_profile()
            .enabled_owners
            .into_iter()
            .map(|owner| (owner, current_owner_state_version(owner))))
        || states
            .iter()
            .find(|state| state.owner == CurrentOwner::WorkPackage)
            .is_none_or(|state| {
                state
                    .payload
                    .as_value()
                    .get("work_package_encoding")
                    .and_then(Value::as_str)
                    != Some(work_package_encoding)
            })
    {
        return Err(current_invalid(
            "incompatible current owner versions or WorkPackage encoding",
        ));
    }
    Ok(())
}

fn check_current_payload_versions(payload: &CurrentEventPayload) -> Result<(), AppError> {
    if payload.profile != current_profile() || payload.payload_version != 3 {
        return Err(current_invalid("incompatible located current profile"));
    }
    if payload.route.as_str() == keelume_model::current::CURRENT_RETIREMENT_ROUTE {
        // A retirement carries references, not ordinary owner deltas. This
        // checks the public format only; Store must qualify E and compare the
        // complete vector against its exact B before installing owner states.
        payload.validate()?;
        if payload.deltas.len() != payload.after_roots.len()
            || payload
                .deltas
                .iter()
                .zip(&payload.after_roots)
                .any(|(delta, root)| {
                    delta.owner != root.owner
                        || delta.delta_version != 1
                        || delta.payload.as_value()
                            != &serde_json::json!({
                                "kind":"retirement_state_reference",
                                "state_version":current_owner_state_version(root.owner),
                                "root":root.root,
                            })
                })
        {
            return Err(current_invalid("incompatible retirement state references"));
        }
        return Ok(());
    }
    let (_, work_package_encoding) = WorkPackageCurrentV2::SUPPORTED_CURRENT_FORMAT;
    for delta in &payload.deltas {
        let version = match delta.owner {
            CurrentOwner::Review => keelume_engine::review::CURRENT_REVIEW_DELTA_VERSION,
            owner => current_owner_state_version(owner),
        };
        if delta.delta_version != version
            || (delta.owner == CurrentOwner::WorkPackage
                && delta
                    .payload
                    .as_value()
                    .get("work_package_encoding")
                    .and_then(Value::as_str)
                    != Some(work_package_encoding))
        {
            return Err(current_invalid(
                "incompatible current delta version or WorkPackage encoding",
            ));
        }
    }
    Ok(())
}

pub(crate) fn check_current_event_versions(
    event: &StoredEvent,
    payload: &CurrentEventPayload,
) -> Result<(), AppError> {
    payload.validate()?;
    payload.validate_event_identity(event)?;
    check_current_payload_versions(payload)
}

/// App coordination for delivered current routes. The corresponding Engine
/// owner still decodes the complete request and validates its own transition.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CurrentRouteV2 {
    PlanCandidate(keelume_engine::planning::draft::PlanCandidateRouteV1),
    PlanReview(keelume_engine::review::PlanReviewRouteV1),
    PlanDecision(keelume_engine::planning::draft::PlanDecisionRouteV1),
    IssueRecord,
    IssueChange,
    WorkPackageCandidate(keelume_engine::work_package_spec::live::WorkPackageCandidateRouteV1),
    WorkPackageReview(keelume_engine::work_package_spec::live::WorkPackageReviewRouteV1),
    AttemptStart,
    AttemptCheckpoint,
    AttemptContinue,
    AttemptSave,
    AttemptSaveIntent,
    AttemptSubmit,
    AttemptReview,
    AttemptResume,
    AttemptAbort,
    FindingRecord,
    FindingLinkCorrective,
    FindingResolve,
    FindingInvalidate,
    FindingCloseByHuman,
    FindingReopenByHuman,
    EvidenceRun,
    ReleaseReconcile,
    HistoryRetire,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CurrentRouteReactionV2 {
    None,
    ObservePlanFrozen,
    SelectPlan,
}

impl CurrentRouteV2 {
    pub(crate) fn from_wire(route: &str) -> Option<Self> {
        use keelume_engine::planning::draft::{
            PlanCandidateRouteV1 as P, PlanDecisionRouteV1 as D,
        };
        use keelume_engine::review::PlanReviewRouteV1 as R;
        use keelume_engine::work_package_spec::live::{
            WorkPackageCandidateRouteV1 as T, WorkPackageReviewRouteV1 as U,
        };
        Some(match route {
            "plan_save_draft" => Self::PlanCandidate(P::SaveDraft),
            "plan_freeze" => Self::PlanCandidate(P::Freeze),
            "plan_revise" => Self::PlanCandidate(P::ReviseFrozen),
            "plan_review_record" => Self::PlanReview(R::Record),
            "plan_review_correct" => Self::PlanReview(R::Correct),
            "plan_approve" => Self::PlanDecision(D::PlanApprove),
            "plan_select" => Self::PlanDecision(D::PlanSelect),
            "issue_record" => Self::IssueRecord,
            "issue_change" => Self::IssueChange,
            "work_package_save_draft" => Self::WorkPackageCandidate(T::SaveDraft),
            "work_package_freeze" => Self::WorkPackageCandidate(T::Freeze),
            "work_package_revise_frozen" => Self::WorkPackageCandidate(T::ReviseFrozen),
            "work_package_approve" => Self::WorkPackageCandidate(T::Approve),
            "work_package_review_record" => Self::WorkPackageReview(U::Record),
            "work_package_review_correct" => Self::WorkPackageReview(U::Correct),
            "attempt_start" => Self::AttemptStart,
            "attempt_checkpoint" => Self::AttemptCheckpoint,
            "attempt_continue" => Self::AttemptContinue,
            "attempt_save" => Self::AttemptSave,
            "attempt_save_intent" => Self::AttemptSaveIntent,
            "attempt_submit" => Self::AttemptSubmit,
            "attempt_review" => Self::AttemptReview,
            "attempt_resume" => Self::AttemptResume,
            "attempt_abort" => Self::AttemptAbort,
            "finding_record" => Self::FindingRecord,
            "finding_link_corrective" => Self::FindingLinkCorrective,
            "finding_resolve" => Self::FindingResolve,
            "finding_invalidate" => Self::FindingInvalidate,
            "finding_close_by_human" => Self::FindingCloseByHuman,
            "finding_reopen_by_human" => Self::FindingReopenByHuman,
            "evidence.run" => Self::EvidenceRun,
            "release_reconcile" => Self::ReleaseReconcile,
            keelume_model::current::CURRENT_RETIREMENT_ROUTE => Self::HistoryRetire,
            _ => return None,
        })
    }

    pub(crate) fn as_str(self) -> &'static str {
        use keelume_engine::planning::draft::{
            PlanCandidateRouteV1 as P, PlanDecisionRouteV1 as D,
        };
        use keelume_engine::review::PlanReviewRouteV1 as R;
        use keelume_engine::work_package_spec::live::{
            WorkPackageCandidateRouteV1 as T, WorkPackageReviewRouteV1 as U,
        };
        match self {
            Self::PlanCandidate(P::SaveDraft) => "plan_save_draft",
            Self::PlanCandidate(P::Freeze) => "plan_freeze",
            Self::PlanCandidate(P::ReviseFrozen) => "plan_revise",
            Self::PlanReview(R::Record) => "plan_review_record",
            Self::PlanReview(R::Correct) => "plan_review_correct",
            Self::PlanDecision(D::PlanApprove) => "plan_approve",
            Self::PlanDecision(D::PlanSelect) => "plan_select",
            Self::IssueRecord => "issue_record",
            Self::IssueChange => "issue_change",
            Self::WorkPackageCandidate(T::SaveDraft) => "work_package_save_draft",
            Self::WorkPackageCandidate(T::Freeze) => "work_package_freeze",
            Self::WorkPackageCandidate(T::ReviseFrozen) => "work_package_revise_frozen",
            Self::WorkPackageCandidate(T::Approve) => "work_package_approve",
            Self::WorkPackageReview(U::Record) => "work_package_review_record",
            Self::WorkPackageReview(U::Correct) => "work_package_review_correct",
            Self::AttemptStart => "attempt_start",
            Self::AttemptCheckpoint => "attempt_checkpoint",
            Self::AttemptContinue => "attempt_continue",
            Self::AttemptSave => "attempt_save",
            Self::AttemptSaveIntent => "attempt_save_intent",
            Self::AttemptSubmit => "attempt_submit",
            Self::AttemptReview => "attempt_review",
            Self::AttemptResume => "attempt_resume",
            Self::AttemptAbort => "attempt_abort",
            Self::FindingRecord => "finding_record",
            Self::FindingLinkCorrective => "finding_link_corrective",
            Self::FindingResolve => "finding_resolve",
            Self::FindingInvalidate => "finding_invalidate",
            Self::FindingCloseByHuman => "finding_close_by_human",
            Self::FindingReopenByHuman => "finding_reopen_by_human",
            Self::EvidenceRun => "evidence.run",
            Self::ReleaseReconcile => "release_reconcile",
            Self::HistoryRetire => keelume_model::current::CURRENT_RETIREMENT_ROUTE,
        }
    }

    /// The exact ordered owner delta set required by this route, not a diff
    /// of root values. Both current replay and stage-local original demand use
    /// it to select necessary owners; a missing required delta is not a no-op.
    pub(crate) fn delta_owners(self) -> &'static [CurrentOwner] {
        use keelume_engine::planning::draft::{
            PlanCandidateRouteV1 as P, PlanDecisionRouteV1 as D,
        };
        use keelume_engine::review::PlanReviewRouteV1 as R;
        use keelume_engine::work_package_spec::live::{
            WorkPackageCandidateRouteV1 as T, WorkPackageReviewRouteV1 as U,
        };
        match self {
            Self::PlanCandidate(P::SaveDraft)
            | Self::PlanDecision(D::PlanApprove)
            | Self::IssueRecord
            | Self::IssueChange => &[CurrentOwner::Planning],
            Self::PlanCandidate(P::Freeze | P::ReviseFrozen) => {
                &[CurrentOwner::Planning, CurrentOwner::Review]
            }
            Self::PlanReview(R::Record | R::Correct) => &[CurrentOwner::Review],
            Self::PlanDecision(D::PlanSelect) => {
                &[CurrentOwner::Planning, CurrentOwner::WorkPackage]
            }
            Self::WorkPackageCandidate(T::SaveDraft | T::Freeze | T::ReviseFrozen | T::Approve)
            | Self::WorkPackageReview(U::Record | U::Correct) => &[CurrentOwner::WorkPackage],
            Self::AttemptStart
            | Self::AttemptContinue
            | Self::AttemptSave
            | Self::AttemptSaveIntent
            | Self::AttemptCheckpoint
            | Self::AttemptSubmit
            | Self::AttemptReview
            | Self::AttemptResume
            | Self::AttemptAbort => &[CurrentOwner::Attempt],
            Self::FindingRecord
            | Self::FindingLinkCorrective
            | Self::FindingResolve
            | Self::FindingInvalidate
            | Self::FindingCloseByHuman
            | Self::FindingReopenByHuman => &[CurrentOwner::Finding],
            Self::EvidenceRun => &[CurrentOwner::Evidence],
            Self::ReleaseReconcile => &[CurrentOwner::Release],
            Self::HistoryRetire => &[
                CurrentOwner::Bootstrap,
                CurrentOwner::Planning,
                CurrentOwner::Review,
                CurrentOwner::WorkPackage,
                CurrentOwner::Attempt,
                CurrentOwner::Finding,
                CurrentOwner::Evidence,
                CurrentOwner::Release,
            ],
        }
    }

    pub(crate) fn reaction(self) -> CurrentRouteReactionV2 {
        use keelume_engine::planning::draft::{
            PlanCandidateRouteV1 as P, PlanDecisionRouteV1 as D,
        };
        use keelume_engine::review::PlanReviewRouteV1 as R;
        use keelume_engine::work_package_spec::live::{
            WorkPackageCandidateRouteV1 as T, WorkPackageReviewRouteV1 as U,
        };
        match self {
            Self::PlanCandidate(P::Freeze | P::ReviseFrozen) => {
                CurrentRouteReactionV2::ObservePlanFrozen
            }
            Self::PlanDecision(D::PlanSelect) => CurrentRouteReactionV2::SelectPlan,
            Self::PlanCandidate(P::SaveDraft)
            | Self::PlanReview(R::Record | R::Correct)
            | Self::PlanDecision(D::PlanApprove)
            | Self::IssueRecord
            | Self::IssueChange
            | Self::WorkPackageCandidate(T::SaveDraft | T::Freeze | T::ReviseFrozen | T::Approve)
            | Self::WorkPackageReview(U::Record | U::Correct)
            | Self::AttemptStart
            | Self::AttemptContinue
            | Self::AttemptSave
            | Self::AttemptSaveIntent
            | Self::AttemptCheckpoint
            | Self::AttemptSubmit
            | Self::AttemptReview
            | Self::AttemptResume
            | Self::AttemptAbort
            | Self::FindingRecord
            | Self::FindingLinkCorrective
            | Self::FindingResolve
            | Self::FindingInvalidate
            | Self::FindingCloseByHuman
            | Self::FindingReopenByHuman
            | Self::EvidenceRun
            | Self::ReleaseReconcile
            | Self::HistoryRetire => CurrentRouteReactionV2::None,
        }
    }

    pub(crate) fn query_owner(self) -> &'static str {
        match self {
            Self::PlanCandidate(_) | Self::PlanDecision(_) => "planning",
            Self::IssueRecord | Self::IssueChange => "issue",
            Self::PlanReview(_) => "plan_review",
            Self::WorkPackageCandidate(_) | Self::WorkPackageReview(_) => "work_package",
            Self::AttemptStart
            | Self::AttemptContinue
            | Self::AttemptSave
            | Self::AttemptSaveIntent
            | Self::AttemptCheckpoint
            | Self::AttemptSubmit
            | Self::AttemptReview
            | Self::AttemptResume
            | Self::AttemptAbort => "attempt",
            Self::FindingRecord
            | Self::FindingLinkCorrective
            | Self::FindingResolve
            | Self::FindingInvalidate
            | Self::FindingCloseByHuman
            | Self::FindingReopenByHuman => "finding",
            Self::EvidenceRun => "evidence",
            Self::ReleaseReconcile => "release",
            Self::HistoryRetire => "project_bootstrap",
        }
    }
}

#[derive(Clone)]
pub(crate) struct CurrentOwnersV2 {
    pub(crate) bootstrap: BootstrapCurrentV2,
    pub(crate) planning: PlanningCurrentV2,
    pub(crate) review: ReviewCurrentV2,
    pub(crate) work_package: WorkPackageCurrentV2,
    pub(crate) attempt: AttemptCurrentV2,
    pub(crate) finding: FindingCurrentV1,
    pub(crate) evidence: keelume_engine::evidence::live::EvidenceCurrentV1,
    pub(crate) release: keelume_engine::release::live::ReleaseCurrentV1,
}

impl CurrentOwnersV2 {
    pub(crate) fn roots(&self) -> Vec<OwnerRoot> {
        vec![
            OwnerRoot {
                owner: CurrentOwner::Bootstrap,
                root: self.bootstrap.root().clone(),
            },
            OwnerRoot {
                owner: CurrentOwner::Planning,
                root: self.planning.root().as_digest().clone(),
            },
            OwnerRoot {
                owner: CurrentOwner::Review,
                root: self.review.root().clone(),
            },
            OwnerRoot {
                owner: CurrentOwner::WorkPackage,
                root: self.work_package.root().clone(),
            },
            OwnerRoot {
                owner: CurrentOwner::Attempt,
                root: self.attempt.root().clone(),
            },
            OwnerRoot {
                owner: CurrentOwner::Finding,
                root: self.finding.root().clone(),
            },
            OwnerRoot {
                owner: CurrentOwner::Evidence,
                root: self.evidence.root().clone(),
            },
            OwnerRoot {
                owner: CurrentOwner::Release,
                root: self.release.root().clone(),
            },
        ]
    }
    pub(crate) fn owner_states(&self) -> Result<Vec<OwnerState>, AppError> {
        self.owner_states_with_contents().map(|(states, _)| states)
    }
    pub(crate) fn owner_states_with_contents(
        &self,
    ) -> Result<
        (
            Vec<OwnerState>,
            Vec<keelume_model::current::CurrentContentV1>,
        ),
        AppError,
    > {
        let (attempt, attempt_contents) = self.attempt.owner_state_with_contents()?;
        let (evidence, evidence_contents) = self.evidence.owner_state_with_contents()?;
        let (release, release_contents) = self.release.owner_state_with_contents()?;
        let mut contents = attempt_contents
            .iter()
            .map(|content| content.as_current())
            .collect::<Vec<_>>();
        contents.extend(evidence_contents);
        contents.extend(release_contents);
        let states = vec![
            self.bootstrap.owner_state()?,
            self.planning.owner_state()?,
            self.review.owner_state()?,
            self.work_package.owner_state()?,
            attempt,
            self.finding.owner_state()?,
            evidence,
            release,
        ];
        Ok((states, contents))
    }
    pub(crate) fn dependencies(
        &self,
        project: &PublishedArtifact,
    ) -> Result<Vec<ArtifactRef>, AppError> {
        let mut dependencies = self.planning.dependencies();
        dependencies.extend(self.work_package.dependencies());
        // WorkPackage retains complete historical approval facts. Pending Save's
        // originals and anchor remain in Attempt contents, not raw dependencies.
        dependencies.push(project.reference.clone());
        unique_artifact_references(dependencies)
    }
}

impl CurrentOwnersV2 {
    /// Join already checked originals at one owner cut. Current and tail consumers
    /// share this passive projection; Planning alone interprets Issue consequences.
    fn issue_owner_facts(
        &self,
        sequence: u64,
        demand: &keelume_engine::planning::draft::IssueReadDemandV1,
        mut commitments: Vec<keelume_engine::planning::draft::IssueCommitmentFactsV1>,
    ) -> Result<
        (
            Vec<keelume_engine::planning::draft::IssueCommitmentFactsV1>,
            Vec<keelume_engine::planning::draft::IssueReferenceFactsV1>,
        ),
        AppError,
    > {
        use keelume_engine::planning::draft::{
            IssueAttemptLinkObservationV1, IssueCommitmentFactsV1, IssueCommitmentTargetV1,
            IssueReferenceV1,
        };
        for target in &demand.commitments {
            if commitments.iter().any(|facts| facts.target() == target) {
                continue;
            }
            let facts = match target {
                IssueCommitmentTargetV1::Plan { .. } => {
                    self.planning.issue_plan_target_facts(target)?
                }
                IssueCommitmentTargetV1::WorkPackageSpec { .. } => self
                    .work_package
                    .issue_target_facts(&self.planning, target)?,
                IssueCommitmentTargetV1::Attempt { attempt_id, .. } => {
                    if let Some(record) = self.attempt.record(attempt_id) {
                        let locator = record.effective_work_package_approval_original();
                        if locator.source_cut() >= sequence {
                            return Err(AppError::cli(
                                "read_source_changed",
                                "Issue Attempt original lies outside the owner source cut",
                            ));
                        }
                        let read = self.work_package.approval_original_facts_from_provenance(
                            locator.provenance(),
                            locator.approval_coordinate(),
                            locator.source_cut(),
                        )?;
                        let original = self.work_package.resolve_approval_original_facts(read)?;
                        let work_package = self
                            .work_package
                            .issue_original_commitment_facts(&self.planning, &original)?;
                        IssueCommitmentFactsV1::with_attempt_observation(
                            work_package,
                            IssueAttemptLinkObservationV1 {
                                project_id: record.project_id().clone(),
                                generation_id: record.generation_id().clone(),
                                attempt_owner_root: self.attempt.root().clone(),
                                attempt_id: record.id().clone(),
                                current_attempt_id: self
                                    .attempt
                                    .current_for_work_package(record.work_package_id())
                                    .map(|current| current.id().clone()),
                                work_package_spec_ref: record.work_package_spec_ref().clone(),
                                record_root: record.root().clone(),
                                binding_root: record.binding_root().clone(),
                                state: record.state(),
                                submission_root: record
                                    .submission_record()
                                    .map(|row| row.root().clone()),
                                candidate_root: record
                                    .fixed_candidate()
                                    .map(|row| row.root().clone()),
                            },
                        )?
                    } else {
                        None
                    }
                }
            };
            if let Some(facts) = facts {
                commitments.push(facts);
            }
        }
        let references = demand
            .references
            .iter()
            .map(|reference| {
                let facts = match reference {
                    IssueReferenceV1::Finding { .. } => self
                        .finding
                        .issue_reference_facts(&self.planning, reference)?,
                    IssueReferenceV1::PlanReviewFinding { .. } => self
                        .review
                        .issue_reference_facts(&self.planning, reference)?,
                    IssueReferenceV1::WorkPackageReviewFinding { .. } => self
                        .work_package
                        .issue_reference_facts(&self.planning, reference)?,
                };
                Ok::<_, AppError>(facts)
            })
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .flatten()
            .collect();
        Ok((commitments, references))
    }

    #[cfg(test)]
    pub(crate) fn issue_gate_at_owner_cut(
        &self,
        sequence: u64,
        target: &keelume_engine::planning::draft::IssueGateTargetV1,
        commitments: Vec<keelume_engine::planning::draft::IssueCommitmentFactsV1>,
    ) -> Result<keelume_engine::planning::draft::IssueGateOutcomeV1, AppError> {
        let demand = self.planning.issue_gate_demand(target)?;
        let (commitments, references) = self.issue_owner_facts(sequence, &demand, commitments)?;
        let facts = keelume_engine::planning::draft::IssueGateFactsV1::new(commitments, references);
        Ok(self.planning.issue_gate(target, &facts)?)
    }
}

/// Each owner encoder remains responsible for its complete facts. This is a
/// semantic preparation, not proof that a candidate deletion set is complete.
pub(crate) struct CurrentRetirementOwnerFactsV1 {
    pub(crate) states: Vec<OwnerState>,
    pub(crate) contents: Vec<keelume_model::current::CurrentContentV1>,
    pub(crate) artifacts: Vec<ArtifactRef>,
    pub(crate) pending_saves:
        Vec<keelume_engine::attempt::live::save::intent::PendingSaveSummaryV1>,
    pub(crate) pending_evidence: Vec<serde_json::Value>,
}

impl CurrentOwnersV2 {
    pub(crate) fn retirement_owner_facts_v1(
        &self,
        project: &PublishedArtifact,
    ) -> Result<CurrentRetirementOwnerFactsV1, AppError> {
        let (states, contents) = self.owner_states_with_contents()?;
        let artifacts = self.dependencies(project)?;
        let mut pending_saves = Vec::new();
        let mut after = None;
        loop {
            let page = self.attempt.pending_saves_after(after.as_ref(), 256)?;
            if page.is_empty() {
                break;
            }
            after = page.last().map(|row| row.operation.clone());
            let complete = page.len() < 256;
            pending_saves.extend(page);
            if complete {
                break;
            }
        }
        Ok(CurrentRetirementOwnerFactsV1 {
            states,
            contents,
            artifacts,
            pending_saves,
            pending_evidence: self
                .evidence
                .pending_runs()
                .map(|run| run.as_json())
                .collect::<Result<Vec<_>, _>>()?,
        })
    }
}

fn acquire_exact_dependency(
    store: &Store,
    source: &CurrentAcquisitionV2,
    dependencies: &mut Vec<CurrentArtifactInspectionV2>,
    reference: &ArtifactRef,
) -> Result<Arc<PublishedArtifact>, AppError> {
    if let Some(observation) = dependencies
        .iter()
        .find(|row| row.reference().path == reference.path)
    {
        if observation.reference() != reference {
            return Err(current_invalid(
                "one necessary artifact path has conflicting identities",
            ));
        }
        return observation.shared_artifact().ok_or_else(|| {
            current_invalid(format!(
                "necessary operation artifact is absent: {}",
                reference.path,
            ))
        });
    }
    let observation = store.inspect_current_artifact_v2(source, reference)?;
    let artifact = observation.shared_artifact().ok_or_else(|| {
        current_invalid(format!(
            "necessary operation artifact is absent: {}",
            reference.path
        ))
    })?;
    dependencies.push(observation);
    Ok(artifact)
}

#[derive(Default)]
pub(crate) struct IssueOriginalsV1 {
    paths: Vec<CurrentArtifactPathInspectionV2>,
    events: Vec<keelume_store::current_state::CurrentResolvedEventObservationV1>,
    event_pins: Vec<(
        keelume_model::event::OperationAddress,
        keelume_model::Sha256Digest,
    )>,
    approved: Vec<CurrentArtifactInspectionV2>,
}

impl IssueOriginalsV1 {
    pub(crate) fn projection<'a>(
        &mut self,
        store: &Store,
        source: &CurrentAcquisitionV2,
        planning: &'a PlanningCurrentV2,
        anchor: &keelume_model::PlanRef,
        demand: &keelume_engine::planning::draft::IssueReadDemandV1,
    ) -> Result<keelume_engine::planning::draft::PlanningIssueProjectionV1<'a>, AppError> {
        let mut projection = planning.issue_projection(anchor, demand);
        while let Some(input) = projection.next_approved_input() {
            let artifact = self.approved_dependency(store, source, input)?;
            projection.supply_approved_endpoint(artifact)?;
        }
        while let Some(reference) = projection.next_original() {
            let path = format!(
                ".keelume/plans/{}/revisions/{}.md",
                reference.plan_id.as_str(),
                reference.revision.get()
            );
            let located = store.inspect_current_artifact_path_v2(source, &path)?;
            let artifact = located.artifact().ok_or_else(|| {
                current_invalid(format!(
                    "necessary historical Frozen original is absent: {path}"
                ))
            })?;
            let publication = artifact
                .plan_candidate_publication
                .as_ref()
                .ok_or_else(|| {
                    current_invalid("historical Frozen original lacks its publication address")
                })?;
            let address = keelume_model::event::OperationAddress::Public(
                keelume_model::event::OperationKey {
                    generation_id: artifact.reference.generation_id.clone(),
                    operation_epoch: publication.operation_epoch,
                    operation_id: publication.operation_id.clone(),
                },
            );
            let original = store
                .lookup_current_operation_v2(source, &address)?
                .ok_or_else(|| {
                    current_invalid("necessary historical Frozen publication is absent")
                })?;
            projection.supply_original(original.event(), original.payload(), artifact)?;
            self.event_pins.push((
                original.payload().operation_address.clone(),
                original.event().event_digest.clone(),
            ));
            self.events
                .push(store.observe_resolved_current_event_v1(source, &original)?);
            self.paths.push(located);
        }
        Ok(projection)
    }

    fn approved_dependency(
        &mut self,
        store: &Store,
        source: &CurrentAcquisitionV2,
        reference: &ArtifactRef,
    ) -> Result<Arc<PublishedArtifact>, AppError> {
        acquire_exact_dependency(store, source, &mut self.approved, reference)
    }

    pub(crate) fn facts_at_cut(
        &mut self,
        store: &Store,
        source: &CurrentAcquisitionV2,
        owners: &CurrentOwnersV2,
        sequence: u64,
        demand: keelume_engine::planning::draft::IssueReadDemandV1,
        mut commitments: Vec<keelume_engine::planning::draft::IssueCommitmentFactsV1>,
        supplied: Option<(
            &keelume_model::PlanId,
            &keelume_engine::planning::draft::PlanningIssueProjectionV1<'_>,
        )>,
    ) -> Result<
        (
            Vec<keelume_engine::planning::draft::IssueCommitmentFactsV1>,
            Vec<keelume_engine::planning::draft::IssueReferenceFactsV1>,
        ),
        AppError,
    > {
        use keelume_engine::planning::draft::IssueCommitmentTargetV1;
        self.acquire_plan_facts(
            store,
            source,
            &owners.planning,
            &demand,
            &mut commitments,
            supplied,
        )?;
        let (mut commitments, references) =
            owners.issue_owner_facts(sequence, &demand, commitments)?;
        if let Some(selection) = owners.planning.selection() {
            let selected = selection.selected_plan();
            let needs_history = demand.commitments.iter().any(|target| {
                matches!(target, IssueCommitmentTargetV1::Plan { reference, .. }
                    if reference.plan_id == selected.plan_id && reference.revision < selected.revision)
            });
            let mut derived = commitments
                .iter_mut()
                .filter(|fact| !matches!(fact.target(), IssueCommitmentTargetV1::Plan { .. }))
                .peekable();
            if needs_history && derived.peek().is_some() {
                let projection =
                    self.projection(store, source, &owners.planning, selected, &demand)?;
                let plan = projection.issue_plan_commitment_facts(selected)?;
                for fact in derived {
                    fact.apply_selected_plan_lineage(&plan)?;
                }
            }
        }
        Ok((commitments, references))
    }

    fn acquire_plan_facts(
        &mut self,
        store: &Store,
        source: &CurrentAcquisitionV2,
        planning: &PlanningCurrentV2,
        demand: &keelume_engine::planning::draft::IssueReadDemandV1,
        commitments: &mut Vec<keelume_engine::planning::draft::IssueCommitmentFactsV1>,
        supplied: Option<(
            &keelume_model::PlanId,
            &keelume_engine::planning::draft::PlanningIssueProjectionV1<'_>,
        )>,
    ) -> Result<(), AppError> {
        use keelume_engine::planning::draft::IssueCommitmentTargetV1;
        let mut projections = std::collections::BTreeMap::new();
        for target in &demand.commitments {
            if commitments.iter().any(|facts| facts.target() == target) {
                continue;
            }
            if let IssueCommitmentTargetV1::Plan { reference, .. } = target {
                let projection = if let Some((_, projection)) =
                    supplied.filter(|(id, _)| *id == &reference.plan_id)
                {
                    projection
                } else {
                    match projections.entry(reference.plan_id.clone()) {
                        std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
                        std::collections::btree_map::Entry::Vacant(entry) => entry
                            .insert(self.projection(store, source, planning, reference, demand)?),
                    }
                };
                let facts = match projection.issue_plan_target_facts(target) {
                    Ok(facts) => facts,
                    Err(original_error) => {
                        let Some(approved) = planning.approved(reference) else {
                            return Err(original_error.into());
                        };
                        let artifact =
                            self.approved_dependency(store, source, approved.artifact_reference())?;
                        let original = planning.resolve_approved(reference, artifact)?;
                        let facts =
                            projection.issue_plan_commitment_facts_with_original(&original)?;
                        (facts.target() == target).then_some(facts)
                    }
                };
                if let Some(facts) = facts {
                    commitments.push(facts);
                }
            }
        }
        Ok(())
    }
}
pub(crate) struct CurrentReadV2 {
    pub(crate) source: CurrentAcquisitionV2,
    pub(crate) owners: Option<CurrentOwnersV2>,
    dependencies: Vec<CurrentArtifactInspectionV2>,
    pub(crate) attempt_originals: crate::attempt::originals::AttemptOriginalsV1,
    pub(crate) current_originals: CurrentContentOriginalsV1,
    artifact_namespace: Option<CurrentDirectoryInspectionV2>,
    plan_namespace: CurrentDirectoryInspectionV2,
    plan_frontiers: Vec<CurrentArtifactPathInspectionV2>,
    pub(crate) issue_originals: IssueOriginalsV1,
    work_package_namespace: CurrentDirectoryInspectionV2,
    work_package_frontiers: Vec<CurrentArtifactPathInspectionV2>,
    unsettled: Vec<ArtifactRef>,
}

/// Immutable content shared by the owners of one acquired reading. This is
/// physical transport, not an Evidence/Release policy or a cross-operation cache.
#[derive(Default)]
pub(crate) struct CurrentContentOriginalsV1 {
    contents: std::collections::BTreeMap<
        keelume_model::Sha256Digest,
        keelume_model::current::CurrentContentV1,
    >,
    reads: Vec<keelume_store::content::ContentReadV1>,
    publications: Vec<keelume_store::content::ContentPublicationV1>,
}

impl CurrentContentOriginalsV1 {
    pub(crate) fn content(
        &mut self,
        store: &Store,
        reference: &keelume_model::canonical::ContentRefV1,
    ) -> Result<keelume_model::current::CurrentContentV1, AppError> {
        if let Some(content) = self.contents.get(reference.digest()) {
            if content.reference() != reference {
                return Err(current_invalid(
                    "one current content digest has conflicting descriptors",
                ));
            }
            return Ok(content.clone());
        }
        let mut reader = store.read_content_v1(reference)?;
        let mut bytes = Vec::new();
        while let Some(chunk) = reader.next_chunk()? {
            bytes
                .try_reserve(chunk.unverified_bytes().len())
                .map_err(|_| {
                    AppError::cli("input_allocation", "current content allocation failed")
                })?;
            bytes.extend_from_slice(chunk.unverified_bytes());
        }
        let read = reader.finish()?;
        let payload = keelume_model::canonical::CanonicalPayload::new(bytes)?;
        let content = keelume_model::current::CurrentContentV1::new(reference.clone(), payload)?;
        self.reads.push(read);
        self.contents
            .insert(reference.digest().clone(), content.clone());
        Ok(content)
    }

    pub(crate) fn contents(
        &mut self,
        store: &Store,
        references: &[keelume_model::canonical::ContentRefV1],
    ) -> Result<Vec<keelume_model::current::CurrentContentV1>, AppError> {
        let mut unique = std::collections::BTreeMap::new();
        for reference in references {
            let content = self.content(store, reference)?;
            unique.insert(reference.digest().clone(), content);
        }
        Ok(unique.into_values().collect())
    }

    pub(crate) fn check(&self, store: &Store) -> Result<(), AppError> {
        store.check_content_reads_v1(&self.reads)?;
        store.check_content_publications_v1(&self.publications)?;
        Ok(())
    }

    /// Retain only immutable byte observations across a confirmed append.
    /// Owner semantics and event membership are checked at their actual cut.
    pub(crate) fn after_append(
        mut self,
        publications: Vec<keelume_store::content::ContentPublicationV1>,
    ) -> Self {
        self.publications.extend(publications);
        self
    }
}

pub(crate) fn publish_current_contents(
    store: &Store,
    writer: &keelume_store::lock::WriterLease,
    contents: &[keelume_model::current::CurrentContentV1],
) -> Result<Vec<keelume_store::content::ContentPublicationV1>, AppError> {
    let mut unique = std::collections::BTreeMap::new();
    for content in contents {
        if let Some(previous) = unique.insert(content.reference().digest(), content) {
            if previous.reference() != content.reference()
                || previous.payload() != content.payload()
            {
                return Err(current_invalid(
                    "one published content identity has conflicting bytes",
                ));
            }
        }
    }
    let mut publications = Vec::with_capacity(unique.len());
    for content in unique.into_values() {
        let mut bytes = content.payload().as_bytes();
        let publication = store
            .publish_content_v1(writer, content.reference(), &mut bytes)
            .map_err(|error| {
                let facts = serde_json::json!({
                    "canonical_append_started":false,
                    "content_effects_may_exist":error.effects_may_exist(),
                    "completed_chunks":error.completed_chunks(),
                    "staging_directory":error.staging_directory(),
                    "cleanup_error":error.cleanup_error().map(ToString::to_string),
                });
                let cause = AppError::from(error.into_error());
                AppError::new(
                    cause.source_kind(),
                    cause.code().to_owned(),
                    facts,
                    cause.detail().to_owned(),
                )
                .with_stage("current_content_publication")
                .with_write_observation(crate::error::WriteObservation::NotStarted)
                .with_cause(cause)
            })?;
        publications.push(publication);
    }
    Ok(publications)
}

fn load_approved_successor(
    source: &CurrentAcquisitionV2,
    owners: &CurrentOwnersV2,
    qualified: &WorkPackageQualifiedApprovalV1,
    before: &WorkPackageResolvedApprovalOriginalV1,
    target: &WorkPackageResolvedApprovalOriginalV1,
    source_cut: u64,
) -> Result<keelume_engine::work_package_spec::live::WorkPackageApprovedSuccessorV1, AppError> {
    if source_cut > source.cut().last_sequence {
        return Err(current_invalid(
            "WorkPackage successor lies outside the semantic source cut",
        ));
    }
    Ok(owners
        .work_package
        .approved_successor(&owners.planning, qualified, before, target)?)
}

impl CurrentReadV2 {
    pub(crate) fn acquire_approved_successor(
        &self,
        store: &Store,
        qualified: &WorkPackageQualifiedApprovalV1,
        before: &WorkPackageResolvedApprovalOriginalV1,
        target: &WorkPackageResolvedApprovalOriginalV1,
    ) -> Result<keelume_engine::work_package_spec::live::WorkPackageApprovedSuccessorV1, AppError>
    {
        let successor = load_approved_successor(
            &self.source,
            self.initialized()?,
            qualified,
            before,
            target,
            self.source.cut().last_sequence,
        )?;
        self.check(store)?;
        Ok(successor)
    }
    /// Resolve the exact original behind a current qualification. WorkPackage rechecks
    /// that qualification against these same acquired owners; the returned
    /// original does not replace admission or the caller's final freshness check.
    pub(crate) fn acquire_qualified_work_package_approval_original(
        &mut self,
        store: &Store,
        qualified: &WorkPackageQualifiedApprovalV1,
    ) -> Result<WorkPackageResolvedApprovalOriginalV1, AppError> {
        let read_set = {
            let owners = self.initialized()?;
            owners.work_package.current_approval_original_facts(
                &owners.planning,
                qualified,
                self.source.cut().last_sequence,
            )?
        };
        self.resolve_work_package_approval_original_read_set(store, read_set)
    }

    /// Restore historical facts, never current qualification. The caller must
    /// obtain all three inputs from one Attempt-checked durable binding:
    /// its exact provenance, approval coordinate, and original source cut.
    /// A later continuation uses its effective binding, not necessarily the
    /// first Start. Parsing supplied provenance alone establishes no binding.
    pub(crate) fn acquire_historical_work_package_approval_original(
        &mut self,
        store: &Store,
        provenance: &CanonicalPayload,
        approval_coordinate: &WorkPackageCurrentCoordinateV2,
        source_cut: u64,
    ) -> Result<WorkPackageResolvedApprovalOriginalV1, AppError> {
        if source_cut >= self.source.cut().last_sequence {
            return Err(current_invalid(
                "historical binding source cut is outside this acquired source",
            ));
        }
        let read_set = self
            .initialized()?
            .work_package
            .approval_original_facts_from_provenance(provenance, approval_coordinate, source_cut)?;
        self.resolve_work_package_approval_original_read_set(store, read_set)
    }

    fn resolve_work_package_approval_original_read_set(
        &mut self,
        store: &Store,
        read_set: WorkPackageApprovalOriginalFactsReadV1,
    ) -> Result<WorkPackageResolvedApprovalOriginalV1, AppError> {
        let owners = self
            .owners
            .as_ref()
            .ok_or_else(|| current_invalid("Project genesis has not committed"))?;
        let original =
            resolve_work_package_approval_original_facts(&owners.work_package, read_set)?;
        self.check(store)?;
        Ok(original)
    }

    pub(crate) fn acquire_issue_projection<'a>(
        &mut self,
        store: &Store,
        planning: &'a PlanningCurrentV2,
        anchor: &keelume_model::PlanRef,
        demand: &keelume_engine::planning::draft::IssueReadDemandV1,
    ) -> Result<keelume_engine::planning::draft::PlanningIssueProjectionV1<'a>, AppError> {
        self.issue_originals
            .projection(store, &self.source, planning, anchor, demand)
    }

    /// Retain an operation-specific original's same-cut guard through the
    /// caller's final freshness check, including before the durable append.
    pub(crate) fn acquire_dependency(
        &mut self,
        store: &Store,
        reference: &ArtifactRef,
    ) -> Result<Arc<PublishedArtifact>, AppError> {
        acquire_exact_dependency(store, &self.source, &mut self.dependencies, reference)
    }

    pub(crate) fn dependency_references(&self) -> Vec<ArtifactRef> {
        self.dependencies
            .iter()
            .chain(&self.issue_originals.approved)
            .map(|row| row.reference().clone())
            .chain(self.issue_originals.paths.iter().map(|path| {
                path.artifact()
                    .expect("joined historical Plan")
                    .reference
                    .clone()
            }))
            .collect()
    }

    pub(crate) fn issue_event_pins(
        &self,
    ) -> &[(
        keelume_model::event::OperationAddress,
        keelume_model::Sha256Digest,
    )] {
        &self.issue_originals.event_pins
    }

    pub(crate) fn reinspect_issue_events(
        &mut self,
        store: &Store,
        pins: &[(
            keelume_model::event::OperationAddress,
            keelume_model::Sha256Digest,
        )],
    ) -> Result<(), AppError> {
        if pins.is_empty() {
            return Ok(());
        }
        let addresses = pins
            .iter()
            .map(|(address, _)| address.clone())
            .collect::<Vec<_>>();
        let resolved = store
            .lookup_current_operations_v2(&self.source, &addresses)?
            .into_iter()
            .zip(pins)
            .map(|(row, (address, digest))| {
                row?.filter(|r| {
                    &r.event().event_digest == digest && &r.payload().operation_address == address
                })
                .ok_or_else(|| {
                    current_invalid(
                        "prepared Issue publication was absent or replaced during rollover",
                    )
                })
            })
            .collect::<Result<Vec<_>, AppError>>()?;
        self.issue_originals
            .events
            .extend(store.observe_resolved_current_events_v1(&self.source, &resolved)?);
        self.issue_originals.event_pins.extend_from_slice(pins);
        Ok(())
    }

    /// Reacquire every prepared dependency against this source. Only exact
    /// references cross the rollover; no prior source guard is transferred.
    pub(crate) fn reinspect_dependencies(
        &mut self,
        store: &Store,
        references: &[ArtifactRef],
    ) -> Result<(), AppError> {
        let observations = store.inspect_current_artifacts_v2(&self.source, references)?;
        for (reference, observation) in references.iter().zip(observations) {
            let observation = observation?;
            if observation.artifact().is_none() {
                return Err(current_invalid(format!(
                    "necessary operation artifact is absent: {}",
                    reference.path
                )));
            }
            if let Some(index) = self
                .dependencies
                .iter()
                .position(|row| row.reference() == reference)
            {
                self.dependencies[index] = observation;
            } else {
                self.dependencies.push(observation);
            }
        }
        Ok(())
    }

    pub(crate) fn initialized(&self) -> Result<&CurrentOwnersV2, AppError> {
        self.owners
            .as_ref()
            .ok_or_else(|| current_invalid("Project genesis has not committed"))
    }
    pub(crate) fn check(&self, store: &Store) -> Result<(), AppError> {
        self.attempt_originals.check(store, &self.source)?;
        if !self.issue_originals.events.is_empty() {
            store.check_resolved_current_event_observations_v1(
                &self.source,
                &self.issue_originals.events,
            )?;
        }
        self.current_originals.check(store)?;
        store.check_current_observations_v2(
            &self.source,
            [&self.plan_namespace, &self.work_package_namespace]
                .into_iter()
                .chain(self.artifact_namespace.iter()),
            self.plan_frontiers
                .iter()
                .chain(&self.work_package_frontiers)
                .chain(&self.issue_originals.paths),
            self.dependencies
                .iter()
                .chain(&self.issue_originals.approved),
        )?;
        Ok(())
    }
    /// Transfer the exact already-observed namespace/frontier/dependency guards
    /// into the cleanup executor's effect-aware final bracket. Missing frontier
    /// guards remain necessary even when no required file shares their parent.
    pub(crate) fn observe_retirement_cleanup_paths_v1(
        &self,
        store: &Store,
        closure: &mut keelume_store::current_state::CurrentRetirementClosureV1,
    ) -> Result<(), AppError> {
        store.observe_current_retirement_closure_paths_v1(
            &self.source,
            closure,
            [&self.plan_namespace, &self.work_package_namespace]
                .into_iter()
                .chain(self.artifact_namespace.iter()),
            self.plan_frontiers
                .iter()
                .chain(&self.work_package_frontiers)
                .chain(&self.issue_originals.paths),
            self.dependencies
                .iter()
                .chain(&self.issue_originals.approved),
        )?;
        Ok(())
    }

    pub(crate) fn unsettled(&self) -> &[ArtifactRef] {
        &self.unsettled
    }
    pub(crate) fn require_settled(&self) -> Result<(), AppError> {
        if !self.unsettled.is_empty() {
            return Err(current_invalid(
                "unsettled Plan/WorkPackage publication requires its complete original request",
            ));
        }
        Ok(())
    }
    pub(crate) fn require_matching_publication(
        &self,
        expected: &ArtifactRef,
    ) -> Result<(), AppError> {
        match self.unsettled.as_slice() {
            [] => Ok(()),
            [actual] if actual == expected => Ok(()),
            _ => Err(AppError::cli(
                "operation_conflict",
                "unsettled publication differs from the complete original request",
            )),
        }
    }
    pub(crate) fn materialize(
        &self,
        store: &Store,
        lease: &keelume_store::lock::WriterLease,
    ) -> Result<(), AppError> {
        if !self.source.rollover_due() {
            return Ok(());
        }
        let owners = self.initialized()?;
        self.check(store)?;
        let (states, contents) = owners.owner_states_with_contents()?;
        let publications = publish_current_contents(store, lease, &contents)?;
        store.check_content_publications_v1(&publications)?;
        store.rollover_current_v2(
            lease,
            &self.source,
            &states,
            &owners.dependencies(store.project_artifact())?,
        )?;
        Ok(())
    }
}

pub(crate) fn initial_current_owners(
    prepared: &PreparedProjectBootstrapV1,
) -> Result<CurrentOwnersV2, AppError> {
    let bootstrap = prepared.current_state()?;
    let planning = PlanningCurrentV2::empty(
        bootstrap.project().clone(),
        prepared.generation_id().clone(),
    )?;
    let review = ReviewCurrentV2::empty(
        bootstrap.project().id.clone(),
        prepared.generation_id().clone(),
    )?;
    let work_package = WorkPackageCurrentV2::empty(
        bootstrap.project().clone(),
        prepared.generation_id().clone(),
    )?;
    let profile = current_profile();
    let attempt = AttemptCurrentV2::empty(
        &profile,
        bootstrap.project().clone(),
        prepared.generation_id().clone(),
    )?;
    let finding = FindingCurrentV1::empty(
        &profile,
        bootstrap.project().clone(),
        prepared.generation_id().clone(),
    )?;
    let evidence = keelume_engine::evidence::live::EvidenceCurrentV1::empty(
        &profile,
        bootstrap.project().clone(),
        prepared.generation_id().clone(),
    )?;
    let release = keelume_engine::release::live::ReleaseCurrentV1::empty(
        &profile,
        bootstrap.project().clone(),
        prepared.generation_id().clone(),
    )?;
    Ok(CurrentOwnersV2 {
        bootstrap,
        planning,
        review,
        work_package,
        attempt,
        finding,
        evidence,
        release,
    })
}

pub(crate) fn current_genesis_payload(
    prepared: &PreparedProjectBootstrapV1,
) -> Result<CurrentEventPayload, AppError> {
    let owners = initial_current_owners(prepared)?;
    Ok(prepared.current_payload_with_owners(
        &current_profile(),
        &[
            owners.planning.owner_state()?,
            owners.review.owner_state()?,
            owners.work_package.owner_state()?,
            owners.attempt.owner_state()?,
            owners.finding.owner_state()?,
            owners.evidence.owner_state_with_contents()?.0,
            owners.release.owner_state_with_contents()?.0,
        ],
    )?)
}

fn current_invalid(detail: impl Into<String>) -> AppError {
    AppError::new(
        AppErrorSource::Engine,
        "recovery_required",
        Value::Null,
        detail.into(),
    )
}

fn observe_plan_namespace(
    store: &Store,
    source: &CurrentAcquisitionV2,
    owners: Option<&CurrentOwnersV2>,
    namespace: CurrentDirectoryInspectionV2,
) -> Result<
    (
        CurrentDirectoryInspectionV2,
        Vec<CurrentArtifactPathInspectionV2>,
        Vec<ArtifactRef>,
    ),
    AppError,
> {
    let mut ids = Vec::new();
    for entry in namespace.entries().unwrap_or(&[]) {
        if entry.kind() == CurrentDirectoryEntryKindV2::File
            && NG_AUTHORITY_OS_MISC_NAMES.contains(&entry.name())
        {
            // Keep the complete observation. Known IDs remain in the owner's
            // frontier union, so a file cannot replace an authoritative ID.
            continue;
        }
        if entry.kind() != CurrentDirectoryEntryKindV2::Directory {
            return Err(current_invalid(
                "Plan namespace contains a non-directory ID",
            ));
        }
        ids.push(keelume_model::PlanId::new(entry.name())?);
    }
    let empty;
    let planning = match owners {
        Some(owners) => &owners.planning,
        None => {
            let DeclarationPayload::Project(project) = &store.project_artifact().payload else {
                return Err(current_invalid("generation authority is not Project"));
            };
            empty = PlanningCurrentV2::empty(project.clone(), store.generation_id().clone())?;
            &empty
        }
    };
    let mut observations = Vec::new();
    let mut unsettled = Vec::new();
    let frontiers = planning.publication_frontiers(&ids)?;
    let paths = frontiers
        .iter()
        .map(|frontier| {
            format!(
                ".keelume/plans/{}/revisions/{}.md",
                frontier.plan_id.as_str(),
                frontier.revision.get()
            )
        })
        .collect::<Vec<_>>();
    let inspected = store.inspect_current_artifact_paths_v2(source, &paths)?;
    for (frontier, observation) in frontiers.iter().zip(inspected) {
        let observation = observation?;
        if let Some(reference) =
            planning.observe_publication_frontier(frontier, observation.artifact())?
        {
            unsettled.push(reference);
        }
        observations.push(observation);
    }
    Ok((namespace, observations, unsettled))
}

fn observe_work_package_namespace(
    store: &Store,
    source: &CurrentAcquisitionV2,
    owners: Option<&CurrentOwnersV2>,
    namespace: CurrentDirectoryInspectionV2,
) -> Result<
    (
        CurrentDirectoryInspectionV2,
        Vec<CurrentArtifactPathInspectionV2>,
        Vec<ArtifactRef>,
    ),
    AppError,
> {
    let mut ids = Vec::new();
    for entry in namespace.entries().unwrap_or(&[]) {
        if entry.kind() == CurrentDirectoryEntryKindV2::File
            && NG_AUTHORITY_OS_MISC_NAMES.contains(&entry.name())
        {
            // This filters observed IDs, never facts or the owner's known IDs.
            continue;
        }
        if entry.kind() != CurrentDirectoryEntryKindV2::Directory {
            return Err(current_invalid(
                "WorkPackage namespace contains a non-directory ID",
            ));
        }
        ids.push(keelume_model::WorkPackageId::new(entry.name())?);
    }
    let empty;
    let work_package = match owners {
        Some(owners) => &owners.work_package,
        None => {
            let DeclarationPayload::Project(project) = &store.project_artifact().payload else {
                return Err(current_invalid("generation authority is not Project"));
            };
            empty = WorkPackageCurrentV2::empty(project.clone(), store.generation_id().clone())?;
            &empty
        }
    };
    let mut observations = Vec::new();
    let mut unsettled = Vec::new();
    let frontiers = work_package.publication_frontiers(&ids)?;
    let paths = frontiers
        .iter()
        .map(|frontier| {
            format!(
                ".keelume/work_packages/{}/revisions/{}.md",
                frontier.work_package_id.as_str(),
                frontier.revision.get()
            )
        })
        .collect::<Vec<_>>();
    let inspected = store.inspect_current_artifact_paths_v2(source, &paths)?;
    for (frontier, observation) in frontiers.iter().zip(inspected) {
        let observation = observation?;
        if let Some(reference) =
            work_package.observe_publication_frontier(frontier, observation.artifact())?
        {
            unsettled.push(reference);
        }
        observations.push(observation);
    }
    Ok((namespace, observations, unsettled))
}

fn observe_current_namespaces(
    store: &Store,
    source: &CurrentAcquisitionV2,
    owners: Option<&CurrentOwnersV2>,
) -> Result<
    (
        CurrentDirectoryInspectionV2,
        Vec<CurrentArtifactPathInspectionV2>,
        CurrentDirectoryInspectionV2,
        Vec<CurrentArtifactPathInspectionV2>,
        Vec<ArtifactRef>,
    ),
    AppError,
> {
    let paths = vec![
        ".keelume/plans".to_owned(),
        ".keelume/work_packages".to_owned(),
    ];
    let mut inspected = store
        .inspect_current_directories_v2(source, &paths)?
        .into_iter();
    let (plan_namespace, plan_frontiers, mut unsettled) = observe_plan_namespace(
        store,
        source,
        owners,
        inspected.next().expect("Plan namespace observation slot")?,
    )?;
    let (work_package_namespace, work_package_frontiers, work_package_unsettled) =
        observe_work_package_namespace(
            store,
            source,
            owners,
            inspected
                .next()
                .expect("WorkPackage namespace observation slot")?,
        )?;
    unsettled.extend(work_package_unsettled);
    Ok((
        plan_namespace,
        plan_frontiers,
        work_package_namespace,
        work_package_frontiers,
        unsettled,
    ))
}

/// The first pure phase restores each non-Attempt owner once and selects
/// pending Save originals from the complete retained WorkPackage facts. The second
/// phase resolves them through the same WorkPackage policy used by live operations.
pub(crate) struct PreparedCurrentOwnerRestoreV1<'a> {
    project_artifact: &'a PublishedArtifact,
    base_sequence: u64,
    attempt_state: &'a OwnerState,
    bootstrap: BootstrapCurrentV2,
    planning: PlanningCurrentV2,
    review: ReviewCurrentV2,
    work_package: WorkPackageCurrentV2,
    finding: FindingCurrentV1,
    evidence: keelume_engine::evidence::live::EvidenceCurrentV1,
    release: keelume_engine::release::live::ReleaseCurrentV1,
    authorities: Vec<SaveAuthorityOriginalReadV1>,
    anchors: Vec<keelume_engine::attempt::live::save::intent::SaveIntentAnchorV1>,
}
pub(crate) fn prepare_current_owner_facts<'a>(
    project_artifact: &'a PublishedArtifact,
    base_sequence: u64,
    states: &'a [OwnerState],
    artifacts: Vec<Arc<PublishedArtifact>>,
    work_package_base: DecodedWorkPackageCurrentBaseV2<'_>,
    attempt_contents: &[keelume_engine::attempt::live::AttemptContentV1],
    current_contents: &[keelume_model::current::CurrentContentV1],
) -> Result<PreparedCurrentOwnerRestoreV1<'a>, AppError> {
    check_current_owner_versions(states)?;
    let DeclarationPayload::Project(project) = &project_artifact.payload else {
        return Err(current_invalid("generation authority is not Project"));
    };
    let [
        bootstrap,
        planning,
        review,
        work_package,
        attempt,
        finding,
        evidence,
        release,
    ] = states
    else {
        return Err(current_invalid("current base has an incomplete owner set"));
    };
    if bootstrap.owner != CurrentOwner::Bootstrap
        || planning.owner != CurrentOwner::Planning
        || review.owner != CurrentOwner::Review
        || work_package.owner != CurrentOwner::WorkPackage
        || attempt.owner != CurrentOwner::Attempt
        || finding.owner != CurrentOwner::Finding
        || evidence.owner != CurrentOwner::Evidence
        || release.owner != CurrentOwner::Release
        || base_sequence == 0
    {
        return Err(current_invalid(
            "current base has an unordered owner set or empty coordinate",
        ));
    }
    let bootstrap = BootstrapCurrentV2::from_owner_state(project_artifact, bootstrap)?;
    let (planning_artifacts, work_package_artifacts): (Vec<_>, Vec<_>) = artifacts
        .into_iter()
        .partition(|artifact| matches!(&artifact.payload, DeclarationPayload::Plan(_)));
    let planning = PlanningCurrentV2::from_owner_state(
        project,
        &project_artifact.reference.generation_id,
        base_sequence,
        planning,
        planning_artifacts,
    )?;
    let review = ReviewCurrentV2::from_owner_state(&planning, base_sequence, review)?;
    if !std::ptr::eq(work_package_base.source_state(), work_package)
        && work_package_base.source_state() != work_package
    {
        return Err(current_invalid(
            "decoded WorkPackage base differs from its joined owner source",
        ));
    }
    let work_package = work_package_base.restore(
        project,
        &project_artifact.reference.generation_id,
        base_sequence,
        work_package_artifacts,
    )?;
    work_package.validate_selection(&planning)?;
    let profile = current_profile();
    let finding = FindingCurrentV1::from_owner_state(
        &profile,
        project,
        &project_artifact.reference.generation_id,
        base_sequence,
        finding,
    )?;
    let evidence = keelume_engine::evidence::live::EvidenceCurrentV1::from_owner_state(
        &profile,
        project,
        &project_artifact.reference.generation_id,
        base_sequence,
        evidence,
        current_contents,
    )?;
    let release = keelume_engine::release::live::ReleaseCurrentV1::from_owner_state(
        &profile,
        project,
        &project_artifact.reference.generation_id,
        base_sequence,
        release,
        current_contents,
    )?;
    let contents = attempt_content_map(attempt_contents)?;
    let mut anchors = Vec::new();
    for reference in AttemptCurrentV2::owner_save_intent_anchor_references(attempt)? {
        let original = attempt_content(&contents, &reference)?;
        let read = keelume_store::current_state::RetainedCurrentEventReadV1::from_bytes(
            &project_artifact.reference.generation_id,
            &profile,
            original.as_bytes(),
        )?;
        let body = attempt_content(&contents, read.body_reference())?;
        let (event, payload) = read.resolve_body(body.as_bytes())?;
        anchors.push(
            keelume_engine::attempt::live::save::intent::SaveIntentAnchorV1::from_event(
                &profile, &event, &payload,
            )?,
        );
    }
    let mut authorities = Vec::new();
    for reference in AttemptCurrentV2::owner_save_authority_references(attempt)? {
        let read = SaveAuthorityOriginalReadV1::new(
            &work_package,
            attempt_content(&contents, &reference)?,
        )?;
        if read.read.source_cut() >= base_sequence {
            return Err(current_invalid(
                "pending Save authority does not precede the base",
            ));
        }
        authorities.push(read);
    }
    Ok(PreparedCurrentOwnerRestoreV1 {
        project_artifact,
        base_sequence,
        attempt_state: attempt,
        bootstrap,
        planning,
        review,
        work_package,
        finding,
        evidence,
        release,
        authorities,
        anchors,
    })
}

/// Complete owner restoration using the checked WorkPackage facts and same-source
/// Attempt contents. No historical artifact or live Store lookup is needed.
pub(crate) fn restore_current_owner_facts(
    prepared: PreparedCurrentOwnerRestoreV1<'_>,
    attempt_contents: &[keelume_engine::attempt::live::AttemptContentV1],
) -> Result<CurrentOwnersV2, AppError> {
    let PreparedCurrentOwnerRestoreV1 {
        project_artifact,
        base_sequence,
        attempt_state,
        bootstrap,
        planning,
        review,
        work_package,
        finding,
        evidence,
        release,
        authorities,
        anchors,
    } = prepared;
    let proofs = authorities
        .into_iter()
        .map(|read| Ok(read.resolve(&work_package)?.proof))
        .collect::<Result<Vec<_>, AppError>>()?;
    let DeclarationPayload::Project(project) = &project_artifact.payload else {
        return Err(current_invalid("generation authority is not Project"));
    };
    let attempt = AttemptCurrentV2::from_owner_state_with_save_intents(
        &current_profile(),
        project,
        &project_artifact.reference.generation_id,
        base_sequence,
        attempt_state,
        attempt_contents,
        &anchors,
        &proofs,
        keelume_engine::attempt::live::AttemptHistoryFactsV1::new(&work_package),
    )?;
    Ok(CurrentOwnersV2 {
        bootstrap,
        planning,
        review,
        work_package,
        attempt,
        finding,
        evidence,
        release,
    })
}

fn unique_artifact_references(references: Vec<ArtifactRef>) -> Result<Vec<ArtifactRef>, AppError> {
    let mut unique = std::collections::BTreeMap::new();
    for reference in references {
        if let Some(previous) = unique.insert(reference.path.clone(), reference.clone()) {
            if previous != reference {
                return Err(current_invalid(
                    "one closure artifact path has conflicting identities",
                ));
            }
        }
    }
    Ok(unique.into_values().collect())
}

type AttemptContentMapV1<'a> = std::collections::BTreeMap<
    keelume_model::Sha256Digest,
    &'a keelume_engine::attempt::live::AttemptContentV1,
>;
fn attempt_content_map(
    contents: &[keelume_engine::attempt::live::AttemptContentV1],
) -> Result<AttemptContentMapV1<'_>, AppError> {
    let mut map = std::collections::BTreeMap::new();
    for content in contents {
        if let Some(old) = map.insert(content.reference().digest().clone(), content) {
            if old.reference() != content.reference() || old.payload() != content.payload() {
                return Err(current_invalid("conflicting pending Save originals"));
            }
        }
    }
    Ok(map)
}
fn attempt_content<'a>(
    contents: &AttemptContentMapV1<'a>,
    reference: &keelume_model::canonical::ContentRefV1,
) -> Result<&'a CanonicalPayload, AppError> {
    contents
        .get(reference.digest())
        .copied()
        .filter(|content| content.reference() == reference)
        .map(|content| content.payload())
        .ok_or_else(|| current_invalid("necessary pending Save original is absent or differs"))
}

/// Validate the same retained WorkPackage originals and exact authority cut used by
/// live restoration. This does not grant current eligibility or write rights.
pub(crate) fn validate_save_authority_originals(
    work_package: &WorkPackageCurrentV2,
    intent: &keelume_engine::attempt::live::save::intent::AttemptSaveIntentReadV1,
    payload: &CanonicalPayload,
) -> Result<(), AppError> {
    let read = SaveAuthorityOriginalReadV1::new(work_package, payload)?;
    if read.read.source_cut() != intent.proposal().authority_cut().sequence {
        return Err(current_invalid(
            "Save intent authority belongs to another cut",
        ));
    }
    read.resolve(work_package)?;
    Ok(())
}

struct SaveAuthorityOriginalReadV1 {
    read: keelume_engine::work_package_spec::live::WorkPackageApprovedSuccessorOriginalsReadV1,
    before: WorkPackageApprovalOriginalFactsReadV1,
    target: WorkPackageApprovalOriginalFactsReadV1,
}
struct SaveAuthorityOriginalsV1 {
    proof: keelume_engine::work_package_spec::live::WorkPackageApprovedSuccessorOriginalsV1,
    before: WorkPackageResolvedApprovalOriginalV1,
    target: WorkPackageResolvedApprovalOriginalV1,
}
impl SaveAuthorityOriginalReadV1 {
    fn new(
        work_package: &WorkPackageCurrentV2,
        payload: &CanonicalPayload,
    ) -> Result<Self, AppError> {
        let read = work_package.approved_successor_originals_read_set(payload)?;
        let before = work_package.approval_original_facts_from_provenance(
            read.before_provenance(),
            read.before_coordinate(),
            read.source_cut(),
        )?;
        let target = work_package.approval_original_facts_from_provenance(
            read.target_provenance(),
            read.target_coordinate(),
            read.source_cut(),
        )?;
        Ok(Self {
            read,
            before,
            target,
        })
    }
    fn resolve(
        self,
        work_package: &WorkPackageCurrentV2,
    ) -> Result<SaveAuthorityOriginalsV1, AppError> {
        let before = resolve_work_package_approval_original_facts(work_package, self.before)?;
        let target = resolve_work_package_approval_original_facts(work_package, self.target)?;
        let proof =
            work_package.restore_approved_successor_originals(self.read, &before, &target)?;
        Ok(SaveAuthorityOriginalsV1 {
            proof,
            before,
            target,
        })
    }
}

/// Resolve exact originals from the supplied WorkPackage owner. Tail callers pass
/// the actual pre-event owner, never the final acquired-cut owner.
fn resolve_work_package_approval_original_facts(
    work_package: &WorkPackageCurrentV2,
    read_set: WorkPackageApprovalOriginalFactsReadV1,
) -> Result<WorkPackageResolvedApprovalOriginalV1, AppError> {
    Ok(work_package.resolve_approval_original_facts(read_set)?)
}

fn resolve_current_qualified_work_package_original(
    source: &CurrentAcquisitionV2,
    owners: &CurrentOwnersV2,
    work_package_id: &keelume_model::WorkPackageId,
    source_cut: u64,
) -> Result<
    (
        WorkPackageQualifiedApprovalV1,
        WorkPackageResolvedApprovalOriginalV1,
    ),
    AppError,
> {
    let qualified = owners
        .work_package
        .qualified_approval(&owners.planning, work_package_id)?
        .ok_or_else(|| current_invalid("WorkPackage is not qualified at the event's source cut"))?;
    if source_cut > source.cut().last_sequence {
        return Err(current_invalid(
            "WorkPackage original source cut is outside the acquired source",
        ));
    }
    let read_set = owners.work_package.current_approval_original_facts(
        &owners.planning,
        &qualified,
        source_cut,
    )?;
    let original = resolve_work_package_approval_original_facts(&owners.work_package, read_set)?;
    Ok((qualified, original))
}

fn load_current_dependency(
    store: &Store,
    source: &CurrentAcquisitionV2,
    reference: &ArtifactRef,
    loaded: &mut std::collections::BTreeMap<String, Arc<PublishedArtifact>>,
    observations: &mut Vec<CurrentArtifactInspectionV2>,
) -> Result<Arc<PublishedArtifact>, AppError> {
    if let Some(artifact) = loaded.get(&reference.path) {
        if artifact.reference != *reference {
            return Err(current_invalid(
                "one necessary artifact path has conflicting identities",
            ));
        }
        return Ok(Arc::clone(artifact));
    }
    let observation = store.inspect_current_artifact_v2(source, reference)?;
    let artifact = observation.shared_artifact().ok_or_else(|| {
        current_invalid(format!(
            "necessary current artifact is absent: {}",
            reference.path
        ))
    })?;
    loaded.insert(reference.path.clone(), Arc::clone(&artifact));
    observations.push(observation);
    Ok(artifact)
}

fn load_current_dependencies(
    store: &Store,
    source: &CurrentAcquisitionV2,
    references: &[ArtifactRef],
    loaded: &mut std::collections::BTreeMap<String, Arc<PublishedArtifact>>,
    observations: &mut Vec<CurrentArtifactInspectionV2>,
) -> Result<Vec<Arc<PublishedArtifact>>, AppError> {
    let mut scheduled = std::collections::BTreeSet::new();
    let needed: Vec<_> = references
        .iter()
        .filter(|reference| {
            !loaded.contains_key(&reference.path) && scheduled.insert(reference.path.clone())
        })
        .cloned()
        .collect();
    let mut inspected = store
        .inspect_current_artifacts_v2(source, &needed)?
        .into_iter();
    let mut artifacts = Vec::with_capacity(references.len());
    for reference in references {
        if let Some(artifact) = loaded.get(&reference.path) {
            if artifact.reference != *reference {
                return Err(current_invalid(
                    "one necessary artifact path has conflicting identities",
                ));
            }
            artifacts.push(Arc::clone(artifact));
            continue;
        }
        let observation = inspected
            .next()
            .expect("one observation for each first unloaded path")?;
        let artifact = observation.shared_artifact().ok_or_else(|| {
            current_invalid(format!(
                "necessary current artifact is absent: {}",
                reference.path,
            ))
        })?;
        loaded.insert(reference.path.clone(), Arc::clone(&artifact));
        observations.push(observation);
        artifacts.push(artifact);
    }
    Ok(artifacts)
}

fn check_current_profile(
    store: &Store,
    source: &CurrentAcquisitionV2,
) -> Result<Option<CurrentDirectoryInspectionV2>, AppError> {
    if source.profile() != &current_profile() {
        return Err(current_invalid("incompatible current owner profile"));
    }
    // Version incompatibility is not a corrupt same-version base and must not
    // fall through to previous-base recovery or historical Exact.
    if !source.owner_states().is_empty() {
        check_current_owner_versions(source.owner_states())?;
    }
    if let Some(event) = source.base_event() {
        let payload = source
            .base_payload()
            .ok_or_else(|| current_invalid("current base anchor lacks its resolved payload"))?;
        if payload.route.as_str() == keelume_model::current::CURRENT_RETIREMENT_ROUTE {
            let membership = source.retirement_membership_v1().ok_or_else(|| {
                current_invalid("retirement anchor lacks qualified B/E membership")
            })?;
            if membership.decision_event() != event || membership.decision_payload() != payload {
                return Err(current_invalid(
                    "retirement anchor differs from qualified B/E",
                ));
            }
        }
        check_current_event_versions(event, payload)?;
    }
    for (_, payload) in source.checked_tail() {
        check_current_payload_versions(payload)?;
    }
    if source
        .additional_artifact_roots()
        .any(|path| path != ".keelume/plans" && path != ".keelume/work_packages")
    {
        return Err(current_invalid(
            "current profile contains an unsupported artifact family",
        ));
    }
    // Preserve the raw count and its existing empty-directory source guard.
    // Nonempty artifacts need one shallow observation before owner restoration;
    // its complete entry guards travel with the qualified view.
    if source.artifact_entries() == 0 {
        return Ok(None);
    }
    let observation = store
        .inspect_current_directories_v2(source, &[".keelume/artifacts".to_owned()])?
        .pop()
        .expect("one artifacts namespace observation slot")?;
    if observation.entries().is_none_or(|entries| {
        entries.iter().any(|entry| {
            entry.kind() != CurrentDirectoryEntryKindV2::File
                || !NG_AUTHORITY_OS_MISC_NAMES.contains(&entry.name())
        })
    }) {
        return Err(current_invalid(
            "current profile contains an unsupported artifact family",
        ));
    }
    Ok(Some(observation))
}

// Only rejection by an owner while decoding the base permits the bounded
// previous-base recovery. Physical acquisition failures are never retried here.
enum BaseRestoreError {
    OwnerRejected(AppError),
    Acquisition(AppError),
}

impl BaseRestoreError {
    fn into_error(self) -> AppError {
        match self {
            Self::OwnerRejected(error) | Self::Acquisition(error) => error,
        }
    }
}

fn restore_current_base(
    store: &Store,
    source: &CurrentAcquisitionV2,
    loaded: &mut std::collections::BTreeMap<String, Arc<PublishedArtifact>>,
    dependencies: &mut Vec<CurrentArtifactInspectionV2>,
    attempt_originals: &mut crate::attempt::originals::AttemptOriginalsV1,
    current_originals: &mut CurrentContentOriginalsV1,
) -> Result<Option<CurrentOwnersV2>, BaseRestoreError> {
    use BaseRestoreError::{Acquisition, OwnerRejected};
    let owners = match source.owner_states() {
        [] if source.base_event().is_none() => None,
        [
            bootstrap,
            planning,
            review,
            work_package,
            attempt,
            finding,
            evidence,
            release,
        ] if bootstrap.owner == CurrentOwner::Bootstrap
            && planning.owner == CurrentOwner::Planning
            && review.owner == CurrentOwner::Review
            && work_package.owner == CurrentOwner::WorkPackage
            && attempt.owner == CurrentOwner::Attempt
            && finding.owner == CurrentOwner::Finding
            && evidence.owner == CurrentOwner::Evidence
            && release.owner == CurrentOwner::Release =>
        {
            let base = source.base_event().ok_or_else(|| {
                OwnerRejected(current_invalid(
                    "current owner base has no canonical anchor",
                ))
            })?;
            let mut references = PlanningCurrentV2::required_artifacts(planning)
                .map_err(|error| OwnerRejected(error.into()))?;
            let work_package_base = WorkPackageCurrentV2::decode_owner_state(work_package)
                .map_err(|error| OwnerRejected(error.into()))?;
            references.extend(
                work_package_base
                    .required_artifacts()
                    .map_err(|error| OwnerRejected(error.into()))?,
            );
            let artifacts =
                load_current_dependencies(store, source, &references, loaded, dependencies)
                    .map_err(Acquisition)?;
            let attempt_references = AttemptCurrentV2::owner_content_references(attempt)
                .map_err(|error| OwnerRejected(error.into()))?;
            let attempt_contents = attempt_originals
                .contents(store, &attempt_references)
                .map_err(Acquisition)?;
            let mut current_references =
                keelume_engine::evidence::live::EvidenceCurrentV1::owner_content_references(
                    evidence,
                )
                .map_err(|error| OwnerRejected(error.into()))?;
            current_references.extend(
                keelume_engine::release::live::ReleaseCurrentV1::owner_content_references(release)
                    .map_err(|error| OwnerRejected(error.into()))?,
            );
            let current_contents = current_originals
                .contents(store, &current_references)
                .map_err(Acquisition)?;
            let prepared = prepare_current_owner_facts(
                store.project_artifact(),
                base.sequence,
                source.owner_states(),
                artifacts,
                work_package_base,
                &attempt_contents,
                &current_contents,
            )
            .map_err(OwnerRejected)?;
            Some(restore_current_owner_facts(prepared, &attempt_contents).map_err(OwnerRejected)?)
        }
        _ => {
            return Err(OwnerRejected(current_invalid(
                "current base has an incomplete or unordered owner set",
            )));
        }
    };
    Ok(owners)
}

/// Prepare the explicit Attempt reconstruction basis for one target. The
/// common current-seed path does no B restoration. A miss restores the latest
/// real B once per same-cut loader through the existing complete owner path,
/// including pending Save anchors and WorkPackage historical authority originals.
pub(crate) fn prepare_attempt_retirement_boundary_v1(
    store: &Store,
    source: &CurrentAcquisitionV2,
    current_attempt: &AttemptCurrentV2,
    target: &keelume_store::current_state::ResolvedCurrentEventV1,
    originals: &mut crate::attempt::originals::AttemptOriginalsV1,
) -> Result<crate::attempt::originals::AttemptReconstructionBasisV1, AppError> {
    use crate::attempt::originals::AttemptReconstructionBasisV1 as Basis;

    if let Some(seed) =
        current_attempt.current_event_seed(source.profile(), target.event(), target.payload())?
    {
        return Ok(Basis::Current(seed));
    }
    Ok(
        match acquire_attempt_retirement_boundary_v1(store, source, originals)? {
            Some(boundary) => Basis::Boundary(boundary),
            None => Basis::Originals,
        },
    )
}

/// Restore the complete B once; additional seed pages and records stay lazy.
pub(crate) fn acquire_attempt_retirement_boundary_v1(
    store: &Store,
    source: &CurrentAcquisitionV2,
    originals: &mut crate::attempt::originals::AttemptOriginalsV1,
) -> Result<Option<Arc<crate::attempt::originals::AttemptRetirementBoundaryV1>>, AppError> {
    if let Some(boundary) = originals.retirement_boundary_v1(source)? {
        return Ok(Some(boundary));
    }
    let Some(membership) = source.retirement_membership_v1() else {
        return Ok(None);
    };
    store.check_current_v2(source)?;
    if source.profile() != &current_profile() {
        return Err(current_invalid(
            "Attempt retirement boundary has an incompatible owner profile",
        ));
    }
    if membership.plan().byte_length() > 1024 * 1024 {
        return Err(current_invalid(
            "retirement plan exceeds its control descriptor bound",
        ));
    }
    let plan = originals.content(store, membership.plan())?;
    let descriptor = plan
        .payload()
        .as_value()
        .get(keelume_engine::attempt::live::retirement::PLAN_FIELD)
        .ok_or_else(|| current_invalid("retirement plan lacks its Attempt seed descriptor"))?;
    let seeds =
        keelume_engine::attempt::live::retirement::AttemptRetirementSeedsDescriptorV1::from_value(
            descriptor,
        )?;
    let states = membership.boundary_owner_states();
    let owner_references = membership.boundary_owner_references();
    check_current_owner_versions(states)?;
    let [_, planning, _, work_package, attempt, _, evidence, release] = states else {
        return Err(current_invalid(
            "Attempt retirement boundary has an incomplete owner set",
        ));
    };
    if owner_references.len() != states.len() {
        return Err(current_invalid(
            "retirement owner states and content references differ",
        ));
    }
    let attempt_reference = owner_references[4].clone();
    let base_sequence = membership.decision_event().sequence;
    let mut loaded = std::collections::BTreeMap::new();
    let mut dependencies = Vec::new();
    let mut references = PlanningCurrentV2::required_artifacts(planning)?;
    let work_package_base = WorkPackageCurrentV2::decode_owner_state(work_package)?;
    references.extend(work_package_base.required_artifacts()?);
    let artifacts =
        load_current_dependencies(store, source, &references, &mut loaded, &mut dependencies)?;
    let attempt_references = AttemptCurrentV2::owner_content_references(attempt)?;
    let attempt_contents = originals.retirement_contents_v1(store, &attempt_references)?;
    let mut neutral_originals = CurrentContentOriginalsV1::default();
    let mut neutral_references =
        keelume_engine::evidence::live::EvidenceCurrentV1::owner_content_references(evidence)?;
    neutral_references.extend(
        keelume_engine::release::live::ReleaseCurrentV1::owner_content_references(release)?,
    );
    let neutral_contents = neutral_originals.contents(store, &neutral_references)?;
    let prepared = prepare_current_owner_facts(
        store.project_artifact(),
        base_sequence,
        states,
        artifacts,
        work_package_base,
        &attempt_contents,
        &neutral_contents,
    )?;
    let restored = restore_current_owner_facts(prepared, &attempt_contents)?;
    if restored.roots().as_slice() != membership.decision_payload().after_roots.as_slice() {
        return Err(current_invalid(
            "restored retirement owners differ from their exact decision",
        ));
    }
    // Same-cut inner contents are shared with lazily requested historical seeds.
    // Pending authorities resolve from this complete B owner's retained facts.
    originals.check(store, source)?;
    neutral_originals.check(store)?;
    store.check_current_observations_v2(
        source,
        std::iter::empty(),
        std::iter::empty(),
        &dependencies,
    )?;
    let boundary = originals.retain_retirement_boundary_v1(
        source,
        attempt_reference,
        restored.attempt,
        restored.work_package,
        dependencies,
        seeds,
    )?;
    Ok(Some(boundary))
}

pub(crate) struct PreparedCurrentRetirementAttemptV1 {
    pub(crate) seeds: keelume_engine::attempt::live::retirement::PreparedAttemptRetirementSeedsV1,
    /// Existing request/transition/Save-inner refs. The physical closure resolver
    /// must check these before preview succeeds; they are not planned new bytes.
    pub(crate) original_contents: Vec<keelume_model::canonical::ContentRefV1>,
}

/// Small same-acquisition demand set. Completed public events and continuous
/// history stages are supplied by the selector; this type does not choose H or
/// epoch policy, retain event bodies, or turn an intent into a completed result.
pub(crate) struct CurrentRetirementAttemptSelectionV1 {
    source: CurrentAcquisitionV2,
    links: std::collections::BTreeMap<
        keelume_engine::attempt::live::AttemptRecordLinkV1,
        Option<keelume_engine::attempt::live::AttemptRecordLinkV1>,
    >,
    original_contents: std::collections::BTreeMap<
        keelume_model::Sha256Digest,
        keelume_model::canonical::ContentRefV1,
    >,
    observations: Vec<keelume_store::current_state::CurrentResolvedEventObservationV1>,
}

impl CurrentRetirementAttemptSelectionV1 {
    pub(crate) fn new(view: &CurrentReadV2) -> Result<Self, AppError> {
        let owners = view.initialized()?;
        if owners.roots().as_slice() != view.source.roots() {
            return Err(current_invalid(
                "retirement owners differ from the source cut",
            ));
        }
        Ok(Self {
            source: view.source.clone(),
            links: Default::default(),
            original_contents: Default::default(),
            observations: Vec::new(),
        })
    }

    fn check_view(&self, view: &CurrentReadV2) -> Result<(), AppError> {
        if !self.source.shares_observation_with(&view.source)
            || view.initialized()?.roots().as_slice() != view.source.roots()
        {
            return Err(changed(
                "Attempt retention demands belong to another acquisition",
            ));
        }
        Ok(())
    }

    pub(crate) fn observe(
        &mut self,
        store: &Store,
        view: &mut CurrentReadV2,
        retained: &[keelume_store::current_state::ResolvedCurrentEventV1],
    ) -> Result<(), AppError> {
        use keelume_engine::attempt::live::AttemptEventReadV1;
        use keelume_model::event::OperationAddress;
        self.check_view(view)?;
        let observations = store.observe_resolved_current_events_v1(&view.source, retained)?;
        for event in retained {
            for reference in current_attempt_event_contents_v1(store, view, event)? {
                if let Some(previous) = self.original_contents.get(reference.digest()) {
                    if previous != &reference {
                        return Err(current_invalid(
                            "retained Attempt original descriptor conflict",
                        ));
                    }
                } else {
                    self.original_contents
                        .insert(reference.digest().clone(), reference);
                }
            }
            if matches!(
                event.payload().operation_address,
                OperationAddress::Public(_)
            ) && event.payload().route.as_str()
                != keelume_model::current::CURRENT_RETIREMENT_ROUTE
                && event.payload().route.as_str() != "project_init"
                && event
                    .payload()
                    .deltas
                    .iter()
                    .any(|d| d.owner == CurrentOwner::Attempt)
            {
                let link = view.initialized()?.attempt.event_record_link(
                    view.source.profile(),
                    event.event(),
                    event.payload(),
                )?;
                let read =
                    AttemptEventReadV1::from_payload(view.source.profile(), event.payload())?;
                let predecessor = read.predecessor().cloned();
                if let Some(previous) = self.links.insert(link, predecessor.clone())
                    && previous != predecessor
                {
                    return Err(current_invalid("retained Attempt predecessor changed"));
                }
            }
        }
        self.observations.extend(observations);
        Ok(())
    }

    pub(crate) fn finish(
        self,
        store: &Store,
        view: &mut CurrentReadV2,
    ) -> Result<PreparedCurrentRetirementAttemptV1, AppError> {
        use keelume_model::event::{OperationAddress, OperationKey};
        self.check_view(view)?;
        let source = &view.source;
        let attempt = &view
            .owners
            .as_ref()
            .expect("checked initialized owners")
            .attempt;
        let work_package = &view
            .owners
            .as_ref()
            .expect("checked initialized owners")
            .work_package;
        let mut uncovered = Vec::new();
        for (target, predecessor) in &self.links {
            if attempt.record_seed(target)?.is_some() {
                continue;
            }
            if let Some(link) = predecessor {
                if link.coordinate().sequence() >= target.coordinate().sequence() {
                    return Err(current_invalid(
                        "retained Attempt predecessor does not precede target",
                    ));
                }
                if !self.links.contains_key(link) && attempt.record_seed(link)?.is_none() {
                    uncovered.push((target.clone(), link.clone()));
                }
            }
        }
        let originals = &mut view.attempt_originals;
        if !uncovered.is_empty() {
            acquire_attempt_retirement_boundary_v1(store, source, originals)?;
        }
        let mut seeds = std::collections::BTreeMap::new();
        let mut needed = std::collections::BTreeSet::new();
        for (target, predecessor) in uncovered {
            // At the prior retirement T may have been the complete B record,
            // requiring no subset for P. After T advances, preserve that exact
            // T seed rather than requiring a P original already lawfully gone.
            if let Some(seed) = originals.retirement_record_seed_v1(store, source, &target)? {
                seeds.insert(seed.link(), seed);
            } else {
                needed.insert(predecessor);
            }
        }
        let mut needed = needed.into_iter().collect::<Vec<_>>();
        // Reuse an already reduced prefix per Attempt and encode each unique
        // required link once. Different links may still share lineage bytes.
        needed.sort_by_key(|link| link.coordinate().sequence());
        for link in needed {
            if seeds.contains_key(&link) {
                continue;
            }
            if let Some(seed) = originals.retirement_record_seed_v1(store, source, &link)? {
                seeds.insert(seed.link(), seed);
                continue;
            }
            let address = OperationAddress::Public(OperationKey {
                generation_id: attempt.generation_id().clone(),
                operation_epoch: link.coordinate().operation_epoch(),
                operation_id: link.coordinate().operation_id().clone(),
            });
            let original = store
                .lookup_current_operation_v2(source, &address)?
                .ok_or_else(|| {
                    current_invalid("required Attempt predecessor has no retained seed or original")
                })?;
            if attempt.event_record_link(source.profile(), original.event(), original.payload())?
                != link
            {
                return Err(current_invalid(
                    "required Attempt predecessor differs from its original",
                ));
            }
            let basis = prepare_attempt_retirement_boundary_v1(
                store, source, attempt, &original, originals,
            )?;
            let (_, historical) =
                originals.reconstruct(store, source, attempt, &original, &basis, work_package)?;
            if historical.link() != link {
                return Err(current_invalid("reconstructed Attempt predecessor differs"));
            }
            seeds.insert(historical.link(), historical.seed().clone());
        }
        let seeds = seeds.into_values().collect::<Vec<_>>();
        let prepared = attempt.prepare_retirement_record_seeds_v1(source.profile(), &seeds)?;
        originals.check(store, source)?;
        store.check_resolved_current_event_observations_v1(source, &self.observations)?;
        Ok(PreparedCurrentRetirementAttemptV1 {
            seeds: prepared,
            original_contents: self.original_contents.into_values().collect(),
        })
    }
}

/// All typed Attempt contents reachable from the previous committed B/plan.
/// They are finite cleanup candidates, never a retained-result exception set.
/// Older originals may already be below the installed floor, so L/K alone
/// cannot discover these dependencies. State and page bodies are dropped as
/// soon as their references are extracted; no old seed is restored wholesale.
pub(crate) fn previous_attempt_retirement_contents_v1(
    store: &Store,
    view: &mut CurrentReadV2,
) -> Result<Vec<keelume_model::canonical::ContentRefV1>, AppError> {
    use keelume_engine::attempt::live::retirement::{
        AttemptRetirementSeedPageV1, AttemptRetirementSeedsDescriptorV1, PLAN_FIELD,
    };
    let source = &view.source;
    let Some(membership) = source.retirement_membership_v1() else {
        return Ok(Vec::new());
    };
    let mut references = std::collections::BTreeMap::new();
    let mut add = |reference: keelume_model::canonical::ContentRefV1| -> Result<(), AppError> {
        if let Some(previous) = references.get(reference.digest()) {
            if previous != &reference {
                return Err(current_invalid(
                    "previous Attempt retirement content descriptor conflict",
                ));
            }
        } else {
            references.insert(reference.digest().clone(), reference);
        }
        Ok(())
    };
    for state in membership.boundary_owner_states() {
        let refs = match state.owner {
            CurrentOwner::Attempt => AttemptCurrentV2::owner_content_references(state)?,
            CurrentOwner::Evidence => {
                keelume_engine::evidence::live::EvidenceCurrentV1::owner_content_references(state)?
            }
            CurrentOwner::Release => {
                keelume_engine::release::live::ReleaseCurrentV1::owner_content_references(state)?
            }
            _ => Vec::new(),
        };
        for reference in refs {
            add(reference)?;
        }
    }
    if membership.plan().byte_length() > 1024 * 1024 {
        return Err(current_invalid(
            "previous retirement plan exceeds its control bound",
        ));
    }
    let plan = view.attempt_originals.content(store, membership.plan())?;
    let descriptor = AttemptRetirementSeedsDescriptorV1::from_value(
        plan.payload().as_value().get(PLAN_FIELD).ok_or_else(|| {
            current_invalid("previous retirement plan lacks Attempt seed descriptor")
        })?,
    )?;
    let source_sequence = membership.source_cut().sequence;
    if descriptor.count() > source_sequence {
        return Err(current_invalid(
            "previous Attempt seed count exceeds its source cut",
        ));
    }
    add(membership.plan().clone())?;
    drop(plan);
    let mut bucket_id = 0;
    let mut seen_pages = std::collections::BTreeSet::new();
    while let Some(bucket) = descriptor.bucket(bucket_id) {
        let mut next = bucket.first().cloned();
        let mut count = 0_u64;
        let mut previous_link = None;
        while let Some(reference) = next {
            if reference.byte_length() > 4 * 1024 * 1024
                || !seen_pages.insert(reference.digest().clone())
            {
                return Err(current_invalid(
                    "previous Attempt seed page is oversized or cyclic",
                ));
            }
            let content = view.attempt_originals.content(store, &reference)?;
            let page = AttemptRetirementSeedPageV1::from_content(&content)?;
            add(reference)?;
            drop(content);
            for entry in page.entries() {
                if count >= bucket.count()
                    || entry.link().coordinate().sequence() > source_sequence
                    || AttemptRetirementSeedsDescriptorV1::bucket_for(entry.link())? != bucket_id
                    || previous_link
                        .as_ref()
                        .is_some_and(|previous| previous >= entry.link())
                {
                    return Err(current_invalid(
                        "previous Attempt seed bucket identity/order/count differs",
                    ));
                }
                let content = view
                    .attempt_originals
                    .content(store, entry.state_reference())?;
                let state = entry.owner_state(&content)?;
                add(entry.state_reference().clone())?;
                for reference in AttemptCurrentV2::owner_content_references(&state)? {
                    add(reference)?;
                }
                previous_link = Some(entry.link().clone());
                count += 1;
            }
            next = page.next().cloned();
        }
        if count != bucket.count() {
            return Err(current_invalid(
                "previous Attempt seed bucket is incomplete",
            ));
        }
        bucket_id += 1;
    }
    view.attempt_originals.check(store, source)?;
    Ok(references.into_values().collect())
}

#[cfg(test)]
thread_local! {
    static RETIREMENT_EVENT_SEMANTIC_HANDOFF: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

/// One-shot fault injection at the semantic-to-physical observation handoff.
/// This slot and the callback invocation do not exist in production builds.
#[cfg(test)]
pub(crate) fn set_retirement_event_semantic_handoff_for_test(hook: impl FnOnce() + 'static) {
    RETIREMENT_EVENT_SEMANTIC_HANDOFF.with(|slot| {
        let previous = slot.borrow_mut().replace(Box::new(hook));
        assert!(
            previous.is_none(),
            "retirement handoff hook is already armed"
        );
    });
}

/// Historical E needs its exact B decoder closure and semantic owner inputs.
/// This deliberately does not follow the old catalog pages, seed descriptor or
/// cleanup targets: Exact restores B's owners, while the newest B alone supplies
/// the live retained catalog and historical-record reconstruction seeds. A source
/// event which is itself E is an original/body input, not a recursive B demand.
pub(crate) fn current_retirement_event_closure_v1(
    store: &Store,
    source: &CurrentAcquisitionV2,
    event: &keelume_store::current_state::ResolvedCurrentEventV1,
) -> Result<Option<keelume_store::current_state::CurrentRetirementClosureV1>, AppError> {
    if event.payload().route.as_str() != keelume_model::current::CURRENT_RETIREMENT_ROUTE {
        return Ok(None);
    }
    let Some(event_base) = store.read_current_retirement_event_base_v1(source, event)? else {
        return Ok(None);
    };
    Ok(Some(current_retirement_qualified_event_closure_v1(
        store, source, event, event_base,
    )?))
}

pub(crate) fn current_retirement_qualified_event_closure_v1(
    store: &Store,
    source: &CurrentAcquisitionV2,
    event: &keelume_store::current_state::ResolvedCurrentEventV1,
    event_base: keelume_store::current_state::CurrentRetirementEventBaseV1,
) -> Result<keelume_store::current_state::CurrentRetirementClosureV1, AppError> {
    let base = event_base.base();
    if keelume_model::current::CurrentEventEnvelopeV1::from_payload(&event.event().payload)?
        .retirement()
        != Some(base.transition())
    {
        return Err(current_invalid(
            "qualified B belongs to another retirement event",
        ));
    }
    let states = base.owner_states();
    check_current_owner_versions(states)?;
    let [_, planning, _, work_package, attempt, _, evidence, release] = states else {
        return Err(current_invalid(
            "historical retirement has an incomplete owner set",
        ));
    };
    let mut loaded = std::collections::BTreeMap::new();
    let mut observations = Vec::new();
    let mut artifacts = PlanningCurrentV2::required_artifacts(planning)?;
    let work_package_base = WorkPackageCurrentV2::decode_owner_state(work_package)?;
    artifacts.extend(work_package_base.required_artifacts()?);
    let current_artifacts =
        load_current_dependencies(store, source, &artifacts, &mut loaded, &mut observations)?;
    let mut contents = AttemptCurrentV2::owner_content_references(attempt)?;
    // Only small read guards survive this helper. Do not cache a complete
    // historical owner or its content bodies in the current view's loader.
    let mut originals = crate::attempt::originals::AttemptOriginalsV1::default();
    let attempt_contents = originals.contents(store, &contents)?;
    let mut neutral_originals = CurrentContentOriginalsV1::default();
    let mut neutral_references =
        keelume_engine::evidence::live::EvidenceCurrentV1::owner_content_references(evidence)?;
    neutral_references.extend(
        keelume_engine::release::live::ReleaseCurrentV1::owner_content_references(release)?,
    );
    let neutral_contents = neutral_originals.contents(store, &neutral_references)?;
    contents.extend(neutral_references);
    let prepared = prepare_current_owner_facts(
        store.project_artifact(),
        event.event().sequence,
        states,
        current_artifacts,
        work_package_base,
        &attempt_contents,
        &neutral_contents,
    )?;
    let restored = restore_current_owner_facts(prepared, &attempt_contents)?;
    if restored.roots().as_slice() != event.payload().after_roots.as_slice() {
        return Err(current_invalid(
            "historical retirement owner roots differ from exact E",
        ));
    }
    drop(restored);
    drop(attempt_contents);
    #[cfg(test)]
    if let Some(hook) = RETIREMENT_EVENT_SEMANTIC_HANDOFF.with(|slot| slot.borrow_mut().take()) {
        hook();
    }
    let typed = store.resolve_current_retirement_closure_v1(source, &contents, &artifacts)?;
    let mut closure = store.into_current_retirement_base_closure_v1(source, event_base)?;
    store.merge_current_retirement_closure_v1(source, &mut closure, typed)?;
    // Keep the semantic read's source observations until the smaller physical
    // closure has taken over; a second read must not silently adopt a new inode.
    originals.check(store, source)?;
    neutral_originals.check(store)?;
    store.check_current_observations_v2(
        source,
        std::iter::empty(),
        std::iter::empty(),
        &observations,
    )?;
    Ok(closure)
}

/// Typed inner references of one physical original. This can also discover a
/// retired candidate's inputs; reading them grants no retained-result status.
/// Request metadata is released immediately after extracting its typed refs.
pub(crate) fn current_attempt_event_contents_v1(
    store: &Store,
    view: &mut CurrentReadV2,
    event: &keelume_store::current_state::ResolvedCurrentEventV1,
) -> Result<Vec<keelume_model::canonical::ContentRefV1>, AppError> {
    use keelume_engine::attempt::live::AttemptEventReadV1;
    use keelume_engine::attempt::live::save::intent::AttemptSaveIntentReadV1;
    use keelume_model::event::OperationAddress;
    let payload = event.payload();
    if payload.route.as_str() == "release_reconcile" {
        return Ok(
            keelume_engine::release::live::ReleaseEventReadV1::from_payload(
                view.source.profile(),
                payload,
            )?
            .content_references(),
        );
    }
    if payload.route.as_str() == "evidence.run" {
        let demand = keelume_engine::evidence::live::EvidenceEventReadV1::from_payload(
            view.source.profile(),
            payload,
        )?;
        let mut references = demand.content_references();
        let contents = view.current_originals.contents(store, &references)?;
        references.extend(demand.additional_content_references(&contents)?);
        return Ok(references);
    }
    if payload.route.as_str() == keelume_model::current::CURRENT_RETIREMENT_ROUTE
        || payload.route.as_str() == "project_init"
    {
        return Ok(Vec::new());
    }
    match &payload.operation_address {
        OperationAddress::Public(_)
            if payload
                .deltas
                .iter()
                .any(|d| d.owner == CurrentOwner::Attempt) =>
        {
            let read = AttemptEventReadV1::from_payload(view.source.profile(), payload)?;
            let request = view
                .attempt_originals
                .content(store, read.request_reference())?;
            let mut references = read.content_references();
            references.extend(read.request_content_references(request.payload())?);
            Ok(references)
        }
        OperationAddress::SaveIntent(_) => {
            let read = AttemptSaveIntentReadV1::from_payload(view.source.profile(), payload)?;
            let request = view
                .attempt_originals
                .content(store, read.request_reference())?;
            let mut references = read.content_references();
            references.extend(read.request_content_references(request.payload())?);
            Ok(references)
        }
        _ => Ok(Vec::new()),
    }
}

/// Compatibility wrapper for bounded callers and direct behavior witnesses.
/// Production retirement selection feeds pages into the small demand collector.
pub(crate) fn prepare_current_retirement_attempt_v1(
    store: &Store,
    view: &mut CurrentReadV2,
    retained: &[keelume_store::current_state::ResolvedCurrentEventV1],
) -> Result<PreparedCurrentRetirementAttemptV1, AppError> {
    let mut selection = CurrentRetirementAttemptSelectionV1::new(view)?;
    selection.observe(store, view, retained)?;
    selection.finish(store, view)
}

fn continue_current(
    store: &Store,
    source: CurrentAcquisitionV2,
    artifact_namespace: Option<CurrentDirectoryInspectionV2>,
    mut owners: Option<CurrentOwnersV2>,
    mut loaded: std::collections::BTreeMap<String, Arc<PublishedArtifact>>,
    mut dependencies: Vec<CurrentArtifactInspectionV2>,
    mut attempt_originals: crate::attempt::originals::AttemptOriginalsV1,
    mut current_originals: CurrentContentOriginalsV1,
) -> Result<CurrentReadV2, AppError> {
    let project_artifact = store.project_artifact();
    let mut issue_originals = IssueOriginalsV1::default();
    for (event, payload) in source.checked_tail() {
        #[cfg(test)]
        CURRENT_READ_DIAGNOSTICS.with(|value| value.borrow_mut().current_v2_continued_events += 1);
        let previous_roots = owners.as_ref().map(CurrentOwnersV2::roots);
        payload.validate_against(&current_profile(), previous_roots.as_deref())?;
        if owners.is_none() {
            let request =
                keelume_engine::BootstrapInitRequest::from_project_artifact(project_artifact)?;
            let prepared = request.prepare()?;
            let expected = current_genesis_payload(&prepared)?;
            prepared.completed_receipt_with_payload(event, payload, project_artifact, &expected)?;
            let mut initial = initial_current_owners(&prepared)?;
            let mut bootstrap = None;
            BootstrapCurrentV2::apply_genesis_delta(&mut bootstrap, project_artifact, payload)?;
            initial.bootstrap =
                bootstrap.ok_or_else(|| current_invalid("genesis lacks Bootstrap result"))?;
            owners = Some(initial);
        } else {
            let current = owners.as_mut().expect("initialized above");
            let route = CurrentRouteV2::from_wire(payload.route.as_str())
                .ok_or_else(|| current_invalid("current tail contains an undelivered route"))?;
            if route == CurrentRouteV2::HistoryRetire {
                return Err(current_invalid(
                    "retirement must be installed through its qualified B/E, never an ordinary tail reducer",
                ));
            }
            let expected_owners = route.delta_owners();
            if !payload
                .deltas
                .iter()
                .map(|row| row.owner)
                .eq(expected_owners.iter().copied())
            {
                return Err(current_invalid(
                    "current route lacks its exact joined owner delta set",
                ));
            }
            let before_roots = current.roots();
            let before_planning = current.planning.clone();
            if expected_owners.contains(&CurrentOwner::Planning) {
                let demand = current.planning.committed_event_read(event, payload)?;
                let primary = demand
                    .primary_reference()
                    .map(|reference| {
                        load_current_dependency(
                            store,
                            &source,
                            reference,
                            &mut loaded,
                            &mut dependencies,
                        )
                    })
                    .transpose()?;
                let prepared = demand.resolve_primary(primary)?;
                let approval = prepared
                    .approval_reference()
                    .map(|reference| {
                        load_current_dependency(
                            store,
                            &source,
                            reference,
                            &mut loaded,
                            &mut dependencies,
                        )
                    })
                    .transpose()?;
                current.planning = prepared.fold(approval)?;
            }
            if expected_owners.contains(&CurrentOwner::Review) {
                current.review =
                    current
                        .review
                        .apply_committed_delta(&current.planning, event, payload)?;
            }
            if expected_owners.contains(&CurrentOwner::WorkPackage) {
                let (artifact, context) = if route.reaction() == CurrentRouteReactionV2::SelectPlan
                {
                    let selected = current.planning.selected_approved()?;
                    let context =
                        keelume_engine::work_package_spec::WorkPackageSpecPlanContextV1::from_selected_current(
                            &selected,
                            selected.approval().artifact()?,
                            project_artifact,
                        )?;
                    (None, Some(context))
                } else if matches!(route, CurrentRouteV2::WorkPackageReview(_)) {
                    (None, None)
                } else {
                    let [reference] = event.artifacts.as_slice() else {
                        return Err(current_invalid(
                            "WorkPackage publication requires one actual artifact",
                        ));
                    };
                    (
                        Some(load_current_dependency(
                            store,
                            &source,
                            reference,
                            &mut loaded,
                            &mut dependencies,
                        )?),
                        None,
                    )
                };
                current.work_package = current.work_package.apply_committed_delta(
                    &before_planning,
                    &current.planning,
                    event,
                    payload,
                    artifact,
                    context.as_ref(),
                )?;
            }
            // These routes change only their own owner. Qualification and
            // originals come from this event's actual pre-event owner vector,
            // although physical lookup is guarded by the complete acquisition.
            if route == CurrentRouteV2::AttemptSaveIntent {
                let profile = current_profile();
                let demand =
                    keelume_engine::attempt::live::save::intent::AttemptSaveIntentReadV1::from_payload(
                        &profile, payload,
                    )?;
                let contents = attempt_originals.contents(store, &demand.content_references())?;
                let content_map = attempt_content_map(&contents)?;
                let authority_read = SaveAuthorityOriginalReadV1::new(
                    &current.work_package,
                    attempt_content(&content_map, demand.authority_reference())?,
                )?;
                let source_cut = event
                    .sequence
                    .checked_sub(1)
                    .ok_or_else(|| current_invalid("Save intent event has no predecessor"))?;
                if authority_read.read.source_cut() != source_cut {
                    return Err(current_invalid(
                        "Save intent authority belongs to another cut",
                    ));
                }
                let authority = authority_read.resolve(&current.work_package)?;
                let resolved = demand.resolve(&contents, &authority.proof)?;
                let qualified = current
                    .work_package
                    .qualified_approval(
                        &current.planning,
                        &demand.proposal().target().work_package_id,
                    )?
                    .ok_or_else(|| {
                        current_invalid("Save intent target is not qualified at its original cut")
                    })?;
                let upstream = qualified
                    .required_upstream_work_package_ids()?
                    .iter()
                    .map(|id| {
                        current
                            .work_package
                            .qualified_approval(&current.planning, id)?
                            .ok_or_else(|| {
                                current_invalid("Save intent dependency is not qualified")
                            })
                    })
                    .collect::<Result<Vec<_>, AppError>>()?;
                let findings = current.finding.attempt_facts(
                    &profile,
                    &current.planning,
                    &qualified,
                    &authority.target,
                    &current.attempt,
                    Some(demand.proposal().attempt_id()),
                )?;
                if source_cut > source.cut().last_sequence {
                    return Err(current_invalid(
                        "Save intent approval lies outside its acquired source",
                    ));
                }
                let successor = current.work_package.approved_save_basis(
                    &current.planning,
                    &qualified,
                    &authority.before,
                    &authority.target,
                )?;
                current.attempt = current.attempt.apply_save_intent_event(
                    &profile,
                    event,
                    payload,
                    &resolved,
                    &before_roots,
                    AttemptContinueOwnerFactsV1 {
                        current: AttemptProgressOwnerFactsV1 {
                            qualified: &qualified,
                            original: &authority.target,
                            dependencies: &upstream,
                            findings: &findings,
                        },
                        before: &authority.before,
                        successor: &successor,
                        authority_originals: &authority.proof,
                    },
                )?;
            } else if matches!(
                route,
                CurrentRouteV2::AttemptStart
                    | CurrentRouteV2::AttemptContinue
                    | CurrentRouteV2::AttemptSave
                    | CurrentRouteV2::AttemptCheckpoint
                    | CurrentRouteV2::AttemptSubmit
                    | CurrentRouteV2::AttemptReview
                    | CurrentRouteV2::AttemptResume
                    | CurrentRouteV2::AttemptAbort
            ) {
                let originals = attempt_originals.event(store, source.profile(), payload)?;
                let request = originals.request().clone();
                if request.route() != route.as_str() {
                    return Err(current_invalid(
                        "Attempt request differs from its current route",
                    ));
                }
                let profile = current_profile();
                if let AttemptCurrentRequestV1::Start(start) = &request {
                    let source_cut = event.sequence.checked_sub(1).ok_or_else(|| {
                        current_invalid("Attempt event lacks its pre-event coordinate")
                    })?;
                    let (qualified, original) = resolve_current_qualified_work_package_original(
                        &source,
                        current,
                        &start.work_package_spec_ref().work_package_id,
                        source_cut,
                    )?;
                    let upstream = qualified
                        .required_upstream_work_package_ids()?
                        .iter()
                        .map(|work_package| {
                            current
                                .work_package
                                .qualified_approval(&current.planning, work_package)?
                                .ok_or_else(|| current_invalid(
                                    "Attempt dependency is not qualified at the event's source cut",
                                ))
                        })
                        .collect::<Result<Vec<_>, AppError>>()?;
                    let predecessor_original = start
                        .predecessor()
                        .map(|continuation| {
                            let predecessor = current
                                .attempt
                                .record(continuation.predecessor_id())
                                .ok_or_else(|| current_invalid("Attempt predecessor is absent"))?;
                            if predecessor.root() != continuation.predecessor_record_root() {
                                return Err(current_invalid("Attempt predecessor record changed"));
                            }
                            let locator = predecessor.effective_work_package_approval_original();
                            if locator.source_cut() >= source_cut {
                                return Err(current_invalid(
                                    "Attempt predecessor source cut is not historical",
                                ));
                            }
                            let read_set = current
                                .work_package
                                .approval_original_facts_from_provenance(
                                    locator.provenance(),
                                    locator.approval_coordinate(),
                                    locator.source_cut(),
                                )?;
                            resolve_work_package_approval_original_facts(
                                &current.work_package,
                                read_set,
                            )
                        })
                        .transpose()?;
                    let ancestry = if start.implementation_successor_from().is_some() {
                        Some(
                            current
                                .work_package
                                .approved_ancestry_originals(
                                    predecessor_original.as_ref().ok_or_else(|| {
                                        current_invalid("D predecessor original is absent")
                                    })?,
                                    &original,
                                )?
                                .ok_or_else(|| {
                                    current_invalid("D target is not an Approved descendant")
                                })?,
                        )
                    } else {
                        None
                    };
                    let cut = keelume_engine::attempt::live::AttemptCurrentCutV1::from_roots(
                        &profile,
                        source_cut,
                        event
                            .previous_digest
                            .clone()
                            .ok_or_else(|| current_invalid("Start lacks predecessor digest"))?,
                        &before_roots,
                    )?;
                    let accepted_successor = ancestry
                        .as_ref()
                        .map(|ancestry| {
                            let predecessor = current
                                .attempt
                                .record(start.predecessor().expect("D mode").predecessor_id())
                                .ok_or_else(|| current_invalid("D predecessor is absent"))?;
                            Ok::<_, AppError>(current.finding.accepted_successor_start_facts(
                                &profile,
                                &cut,
                                &current.planning,
                                &qualified,
                                &original,
                                &current.attempt,
                                predecessor,
                                predecessor_original.as_ref().expect("D original"),
                                ancestry,
                            )?)
                        })
                        .transpose()?;
                    let finding_facts = if let Some(accepted) = &accepted_successor {
                        accepted.findings().clone()
                    } else {
                        current.finding.attempt_facts(
                            &profile,
                            &current.planning,
                            &qualified,
                            &original,
                            &current.attempt,
                            start.predecessor().map(|row| row.predecessor_id()),
                        )?
                    };
                    current.attempt = current.attempt.apply_current_event(
                        &profile,
                        event,
                        payload,
                        &originals,
                        &before_roots,
                        Some(AttemptReplayOwnerFactsV1::Start(AttemptStartOwnerFactsV1 {
                            qualified: &qualified,
                            original: &original,
                            predecessor_original: predecessor_original.as_ref(),
                            ancestry: ancestry.as_ref(),
                            accepted_successor: accepted_successor.as_ref(),
                            dependencies: &upstream,
                            findings: &finding_facts,
                        })),
                    )?;
                } else if matches!(
                    request,
                    AttemptCurrentRequestV1::Progress(_)
                        | AttemptCurrentRequestV1::Review(_)
                        | AttemptCurrentRequestV1::Resume(_)
                ) {
                    let record = current
                        .attempt
                        .record(request.attempt_id())
                        .ok_or_else(|| current_invalid("progress Attempt is absent"))?;
                    let work_package_id = record.work_package_id().clone();
                    let source_cut = event
                        .sequence
                        .checked_sub(1)
                        .ok_or_else(|| current_invalid("progress event has no predecessor"))?;
                    let (qualified, original) = resolve_current_qualified_work_package_original(
                        &source,
                        current,
                        &work_package_id,
                        source_cut,
                    )?;
                    let upstream = qualified
                        .required_upstream_work_package_ids()?
                        .iter()
                        .map(|id| {
                            current
                                .work_package
                                .qualified_approval(&current.planning, id)?
                                .ok_or_else(|| {
                                    current_invalid("progress dependency is not qualified")
                                })
                        })
                        .collect::<Result<Vec<_>, AppError>>()?;
                    let findings = current.finding.attempt_facts(
                        &profile,
                        &current.planning,
                        &qualified,
                        &original,
                        &current.attempt,
                        Some(request.attempt_id()),
                    )?;
                    let continuation =
                        if matches!(request.action(), AttemptCurrentActionV1::Continue) {
                            let locator = record.effective_work_package_approval_original();
                            let read_set = current
                                .work_package
                                .approval_original_facts_from_provenance(
                                    locator.provenance(),
                                    locator.approval_coordinate(),
                                    locator.source_cut(),
                                )?;
                            let before = resolve_work_package_approval_original_facts(
                                &current.work_package,
                                read_set,
                            )?;
                            let successor = load_approved_successor(
                                &source, current, &qualified, &before, &original, source_cut,
                            )?;
                            let authority_originals =
                                current.work_package.capture_approved_successor_originals(
                                    &current.planning,
                                    &qualified,
                                    &before,
                                    &original,
                                    &successor,
                                    source_cut,
                                )?;
                            Some((before, successor, authority_originals))
                        } else {
                            None
                        };
                    // Tail replay uses its retained observation at the actual
                    // pre-event cut. Cold Accepted state uses closed-cycle proof.
                    let review_original = if matches!(request, AttemptCurrentRequestV1::Review(_)) {
                        originals.review_original()?
                    } else {
                        None
                    };
                    let review_obligations = review_original
                        .as_ref()
                        .and_then(|review| review.evidence())
                        .map(|_| qualified.evidence_obligations(&original))
                        .transpose()?;
                    let review_evaluation = match (
                        review_original
                            .as_ref()
                            .and_then(|review| review.evidence()),
                        review_obligations.as_ref(),
                    ) {
                        (Some(receipt), Some(obligations)) => {
                            let cut =
                                keelume_engine::attempt::live::AttemptCurrentCutV1::from_roots(
                                    &profile,
                                    source_cut,
                                    event.previous_digest.clone().ok_or_else(|| {
                                        current_invalid("Review event lacks predecessor digest")
                                    })?,
                                    &before_roots,
                                )?;
                            Some(current.evidence.evaluate_review_replay(
                                &profile,
                                &cut,
                                obligations,
                                &current.attempt,
                                request.attempt_id(),
                                receipt.observation(),
                            )?)
                        }
                        _ => None,
                    };
                    let owner_facts = AttemptProgressOwnerFactsV1 {
                        qualified: &qualified,
                        original: &original,
                        dependencies: &upstream,
                        findings: &findings,
                    };
                    current.attempt = current.attempt.apply_current_event(
                        &profile,
                        event,
                        payload,
                        &originals,
                        &before_roots,
                        Some(match &request {
                            AttemptCurrentRequestV1::Review(_) => {
                                AttemptReplayOwnerFactsV1::Review(AttemptReviewOwnerFactsV1 {
                                    current: owner_facts,
                                    evidence: review_evaluation.as_ref().map(|e| e.attempt_facts()),
                                })
                            }
                            AttemptCurrentRequestV1::Resume(_) => {
                                AttemptReplayOwnerFactsV1::Resume(owner_facts)
                            }
                            _ => match continuation.as_ref() {
                                Some((before, successor, authority_originals)) => {
                                    let facts = AttemptContinueOwnerFactsV1 {
                                        current: owner_facts,
                                        before,
                                        successor,
                                        authority_originals,
                                    };
                                    AttemptReplayOwnerFactsV1::Continue(facts)
                                }
                                None => AttemptReplayOwnerFactsV1::Progress(owner_facts),
                            },
                        }),
                    )?;
                } else {
                    current.attempt = current.attempt.apply_current_event(
                        &profile,
                        event,
                        payload,
                        &originals,
                        &before_roots,
                        None,
                    )?;
                }
            } else if route == CurrentRouteV2::EvidenceRun {
                let profile = current_profile();
                let demand = keelume_engine::evidence::live::EvidenceEventReadV1::from_payload(
                    &profile, payload,
                )?;
                let mut contents =
                    current_originals.contents(store, &demand.content_references())?;
                contents.extend(
                    current_originals
                        .contents(store, &demand.additional_content_references(&contents)?)?,
                );
                let resolved = demand.resolve(&contents)?;
                let request = resolved.request(&current.evidence)?;
                let next = if let Some(kind) = resolved.claim_kind() {
                    let record = current
                        .attempt
                        .record(&request.attempt_id)
                        .ok_or_else(|| current_invalid("Evidence claim Attempt is absent"))?;
                    let source_cut = event
                        .sequence
                        .checked_sub(1)
                        .ok_or_else(|| current_invalid("Evidence claim lacks predecessor"))?;
                    let (qualified, original) = resolve_current_qualified_work_package_original(
                        &source,
                        current,
                        record.work_package_id(),
                        source_cut,
                    )?;
                    let upstream = qualified
                        .required_upstream_work_package_ids()?
                        .iter()
                        .map(|id| {
                            current
                                .work_package
                                .qualified_approval(&current.planning, id)?
                                .ok_or_else(|| {
                                    current_invalid("Evidence dependency is not qualified at claim")
                                })
                        })
                        .collect::<Result<Vec<_>, AppError>>()?;
                    let findings = current.finding.attempt_facts(
                        &profile,
                        &current.planning,
                        &qualified,
                        &original,
                        &current.attempt,
                        Some(&request.attempt_id),
                    )?;
                    let obligations = qualified.evidence_obligations(&original)?;
                    let cut = keelume_engine::attempt::live::AttemptCurrentCutV1::from_roots(
                        &profile,
                        source_cut,
                        event
                            .previous_digest
                            .clone()
                            .ok_or_else(|| current_invalid("Evidence claim has no prior digest"))?,
                        &before_roots,
                    )?;
                    let admission = current.attempt.evidence_claim_admission(
                        &profile,
                        &request.attempt_id,
                        &request.actor_reference,
                        kind,
                        &cut,
                        &obligations,
                        &upstream,
                        &findings,
                    )?;
                    current.evidence.apply_current_event(
                        &profile,
                        event,
                        payload,
                        &resolved,
                        &before_roots,
                        Some(&admission),
                    )?
                } else {
                    current.evidence.apply_current_event(
                        &profile,
                        event,
                        payload,
                        &resolved,
                        &before_roots,
                        None,
                    )?
                };
                current.evidence = next;
            } else if route == CurrentRouteV2::ReleaseReconcile {
                let profile = current_profile();
                let demand = keelume_engine::release::live::ReleaseEventReadV1::from_payload(
                    &profile, payload,
                )?;
                let contents = current_originals.contents(store, &demand.content_references())?;
                let resolved = demand.resolve(&contents)?;
                let sequence = event
                    .sequence
                    .checked_sub(1)
                    .ok_or_else(|| current_invalid("Release event lacks predecessor"))?;
                let digest = event
                    .previous_digest
                    .clone()
                    .ok_or_else(|| current_invalid("Release event lacks predecessor digest"))?;
                let read = current.release.snapshot_read(
                    &profile,
                    sequence,
                    digest.clone(),
                    &before_roots,
                    &current.planning,
                    &current.work_package,
                    &current.attempt,
                )?;
                let originals = read
                    .work_packages()
                    .iter()
                    .map(|row| {
                        row.qualified()
                            .map(|_| {
                                resolve_current_qualified_work_package_original(
                                    &source,
                                    current,
                                    row.work_package_id(),
                                    sequence,
                                )
                                .map(|(_, original)| original)
                            })
                            .transpose()
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                let obligations = read
                    .work_packages()
                    .iter()
                    .zip(&originals)
                    .map(|(row, original)| {
                        row.qualified()
                            .zip(original.as_ref())
                            .map(|(q, o)| q.evidence_read_obligations(o))
                            .transpose()
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                let observations = resolved.snapshot().evidence_observations()?;
                let cut = keelume_engine::attempt::live::AttemptCurrentCutV1::from_roots(
                    &profile,
                    sequence,
                    digest,
                    &before_roots,
                )?;
                let evaluations = read
                    .work_packages()
                    .iter()
                    .enumerate()
                    .map(|(i, row)| {
                        let observation = observations
                            .iter()
                            .find(|o| o.work_package_id() == row.work_package_id());
                        match (
                            row.accepted_attempt_id(),
                            obligations[i].as_ref(),
                            observation,
                        ) {
                            (Some(id), Some(required), Some(observed)) => {
                                Ok(Some(current.evidence.evaluate_review_replay(
                                    &profile,
                                    &cut,
                                    required,
                                    &current.attempt,
                                    id,
                                    observed.observation(),
                                )?))
                            }
                            (_, _, None) => Ok(None),
                            _ => Err(current_invalid(
                                "Release observation lacks matching WorkPackage/Attempt originals",
                            )),
                        }
                    })
                    .collect::<Result<Vec<_>, AppError>>()?;
                let assessments = read
                    .work_packages()
                    .iter()
                    .enumerate()
                    .map(
                        |(i, row)| keelume_engine::release::live::ReleaseWorkPackageAssessmentV1 {
                            work_package_id: row.work_package_id(),
                            obligations: obligations[i].as_ref(),
                            evidence: evaluations[i].as_ref(),
                        },
                    )
                    .collect::<Vec<_>>();
                let work_package_originals = read
                    .work_packages()
                    .iter()
                    .zip(&originals)
                    .filter_map(|(row, o)| row.qualified().zip(o.as_ref()))
                    .collect::<Vec<_>>();
                let findings = current.finding.release_facts(
                    &profile,
                    &current.planning,
                    &current.work_package,
                    &work_package_originals,
                    &current.attempt,
                )?;
                let issue_target = keelume_engine::planning::draft::IssueGateTargetV1::Release {
                    plan: read.plan_ref().clone(),
                    work_packages: work_package_originals
                        .iter()
                        .map(|(qualified, _)| qualified.approved_ref().clone())
                        .collect(),
                };
                let issue_commitments = obligations
                    .iter()
                    .flatten()
                    .map(|obligations| {
                        current
                            .work_package
                            .issue_commitment_facts(&current.planning, obligations)
                            .map_err(AppError::from)
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                let issue_demand = current.planning.issue_gate_demand(&issue_target)?;
                let (commitments, references) = issue_originals.facts_at_cut(
                    store,
                    &source,
                    current,
                    sequence,
                    issue_demand,
                    issue_commitments,
                    None,
                )?;
                let issue_gate = current.planning.issue_gate(
                    &issue_target,
                    &keelume_engine::planning::draft::IssueGateFactsV1::new(
                        commitments,
                        references,
                    ),
                )?;
                let snapshot = current.release.snapshot(
                    &read,
                    &assessments,
                    &findings,
                    &issue_gate,
                    resolved.snapshot().evaluation_time_ms(),
                )?;
                current.release = current
                    .release
                    .apply_committed(&profile, event, payload, &resolved, &snapshot)?;
            } else if matches!(
                route,
                CurrentRouteV2::FindingLinkCorrective
                    | CurrentRouteV2::FindingResolve
                    | CurrentRouteV2::FindingInvalidate
                    | CurrentRouteV2::FindingCloseByHuman
                    | CurrentRouteV2::FindingReopenByHuman
            ) {
                let request_value = payload.deltas[0]
                    .payload
                    .as_value()
                    .get("change")
                    .and_then(|change| change.get("request"))
                    .ok_or_else(|| current_invalid("Finding change lacks its complete request"))?;
                let request = keelume_engine::finding::live::FindingChangeRequestV1::from_value(
                    request_value.clone(),
                )?;
                if request.route() != route.as_str() {
                    return Err(current_invalid("Finding change differs from its route"));
                }
                let source_cut = event
                    .sequence
                    .checked_sub(1)
                    .ok_or_else(|| current_invalid("Finding change lacks predecessor"))?;
                let context = if request.action.requires_work_package_original() {
                    Some(resolve_current_qualified_work_package_original(
                        &source,
                        current,
                        &request.work_package_id,
                        source_cut,
                    )?)
                } else {
                    None
                };
                current.finding = current.finding.apply_committed_change(
                    &current_profile(),
                    &before_roots,
                    &current.planning,
                    &current.work_package,
                    context.as_ref().map(|(q, _)| q),
                    context.as_ref().map(|(_, original)| original),
                    &current.attempt,
                    event,
                    payload,
                )?;
            } else if route == CurrentRouteV2::FindingRecord {
                let request_value = payload.deltas[0]
                    .payload
                    .as_value()
                    .get("record")
                    .and_then(|record| record.get("request"))
                    .ok_or_else(|| current_invalid("Finding delta lacks its complete request"))?;
                let request = FindingRecordRequestV1::from_value(request_value.clone())?;
                let source_cut = event.sequence.checked_sub(1).ok_or_else(|| {
                    current_invalid("Finding event lacks its pre-event coordinate")
                })?;
                let (qualified, original) = resolve_current_qualified_work_package_original(
                    &source,
                    current,
                    &request.work_package_id,
                    source_cut,
                )?;
                current.finding = current.finding.apply_committed_delta(
                    &current_profile(),
                    &before_roots,
                    &current.planning,
                    &qualified,
                    &original,
                    &current.attempt,
                    event,
                    payload,
                )?;
            }
        }
        if owners.as_ref().map(CurrentOwnersV2::roots).as_deref()
            != Some(payload.after_roots.as_slice())
        {
            return Err(current_invalid(
                "owner continuation differs from its complete committed vector",
            ));
        }
    }
    if owners
        .as_ref()
        .map(CurrentOwnersV2::roots)
        .unwrap_or_default()
        != source.roots()
    {
        return Err(current_invalid(
            "reduced owners differ from the acquired current cut",
        ));
    }
    if owners.is_none() {
        keelume_engine::BootstrapInitRequest::from_project_artifact(project_artifact)?
            .prepare()?
            .validate_orphan(project_artifact)?;
    }
    let (plan_namespace, plan_frontiers, work_package_namespace, work_package_frontiers, unsettled) =
        observe_current_namespaces(store, &source, owners.as_ref())?;
    let view = CurrentReadV2 {
        source,
        owners,
        dependencies,
        attempt_originals,
        current_originals,
        artifact_namespace,
        plan_namespace,
        plan_frontiers,
        issue_originals,
        work_package_namespace,
        work_package_frontiers,
        unsettled,
    };
    view.check(store)?;
    Ok(view)
}

pub(crate) fn qualify_current(
    store: &Store,
    source: CurrentAcquisitionV2,
) -> Result<CurrentReadV2, AppError> {
    let artifact_namespace = check_current_profile(store, &source)?;
    let fallback = source.base_event().is_some() && !source.used_previous_base();
    let partial = source.partial_tail().is_some();
    let mut dependencies = Vec::new();
    let mut loaded = std::collections::BTreeMap::new();
    let mut attempt_originals = crate::attempt::originals::AttemptOriginalsV1::default();
    let mut current_originals = CurrentContentOriginalsV1::default();
    match restore_current_base(
        store,
        &source,
        &mut loaded,
        &mut dependencies,
        &mut attempt_originals,
        &mut current_originals,
    ) {
        Ok(owners) => continue_current(
            store,
            source,
            artifact_namespace,
            owners,
            loaded,
            dependencies,
            attempt_originals,
            current_originals,
        ),
        Err(BaseRestoreError::OwnerRejected(original)) if fallback => {
            if let Some(observation) = &artifact_namespace {
                store.check_current_directory_v2(&source, observation)?;
            } else {
                store.check_current_v2(&source)?;
            }
            let previous = if partial {
                store.inspect_previous_current_recovery_v2(&current_profile())
            } else {
                store.acquire_previous_current_v2(&current_profile())
            }
            .map_err(|error| original.with_cause(error.into()))?;
            if previous.cut() != source.cut() || previous.partial_tail() != source.partial_tail() {
                return Err(changed(
                    "previous base recovery did not retain the original source cut",
                ));
            }
            if let Some(observation) = &artifact_namespace {
                store.check_current_directory_v2(&source, observation)?;
            } else {
                store.check_current_v2(&source)?;
            }
            let artifact_namespace = check_current_profile(store, &previous)?;
            let mut dependencies = Vec::new();
            let mut loaded = std::collections::BTreeMap::new();
            let mut attempt_originals = crate::attempt::originals::AttemptOriginalsV1::default();
            let mut current_originals = CurrentContentOriginalsV1::default();
            let owners = restore_current_base(
                store,
                &previous,
                &mut loaded,
                &mut dependencies,
                &mut attempt_originals,
                &mut current_originals,
            )
            .map_err(BaseRestoreError::into_error)?;
            continue_current(
                store,
                previous,
                artifact_namespace,
                owners,
                loaded,
                dependencies,
                attempt_originals,
                current_originals,
            )
        }
        Err(error) => Err(error.into_error()),
    }
}

pub(crate) fn acquire_current(store: &Store) -> Result<CurrentReadV2, AppError> {
    #[cfg(test)]
    CURRENT_READ_DIAGNOSTICS.with(|value| value.borrow_mut().current_v2_acquisitions += 1);
    #[cfg(test)]
    let physical = CurrentReadTiming::start("current_physical_acquisition");
    let source = store.acquire_current_v2(&current_profile())?;
    #[cfg(test)]
    drop(physical);
    #[cfg(test)]
    let _qualification = CurrentReadTiming::start("current_owner_qualification");
    qualify_current(store, source)
}

pub(crate) fn open_current_source(
    canonical_root: &std::path::Path,
) -> Result<(Store, CurrentReadV2), AppError> {
    #[cfg(test)]
    CURRENT_READ_DIAGNOSTICS.with(|value| value.borrow_mut().current_v2_acquisitions += 1);
    #[cfg(test)]
    let physical = CurrentReadTiming::start("current_physical_open");
    let (store, source) = Store::open_current_v2(
        StoreRoot::new(canonical_root.to_owned()),
        &current_profile(),
    )?;
    #[cfg(test)]
    drop(physical);
    #[cfg(test)]
    let _qualification = CurrentReadTiming::start("current_owner_qualification");
    let view = qualify_current(&store, source)?;
    Ok((store, view))
}

/// Consume the append's physical source if it is still current. Postcommit
/// intervention may have changed it after the actual receipt was completed;
/// only stale observations use the original fresh physical acquisition path.
/// Owner/profile/event qualification remains with the caller.
pub(crate) fn acquire_postcommit_source(
    store: &Store,
    source: Option<CurrentAcquisitionV2>,
) -> Result<CurrentAcquisitionV2, AppError> {
    if let Some(source) = source {
        match store.check_current_v2(&source) {
            Ok(()) => return Ok(source),
            Err(error) if error.code == keelume_store::StoreErrorCode::ReadSourceChanged => {}
            Err(error) => return Err(error.into()),
        }
    }
    let source = store.acquire_current_v2(&current_profile())?;
    #[cfg(test)]
    CURRENT_READ_DIAGNOSTICS.with(|value| value.borrow_mut().current_v2_acquisitions += 1);
    Ok(source)
}

/// Reuse the owner's actual completed state. This verifies necessary artifacts
/// at the resulting cut but does not execute its reducer for a second time.
pub(crate) fn current_after_commit(
    store: &Store,
    owners: CurrentOwnersV2,
    event: &StoredEvent,
    source: Option<CurrentAcquisitionV2>,
    attempt_originals: crate::attempt::originals::AttemptOriginalsV1,
    current_originals: CurrentContentOriginalsV1,
) -> Result<CurrentReadV2, AppError> {
    let source = acquire_postcommit_source(store, source)?;
    let artifact_namespace = check_current_profile(store, &source)?;
    if source.cut().last_sequence != event.sequence
        || source.cut().last_digest.as_ref() != Some(&event.event_digest)
        || owners.roots() != source.roots()
    {
        return Err(current_invalid(
            "postcommit current cut differs from the actual owner-completed event",
        ));
    }
    let mut observations = Vec::new();
    let mut loaded = std::collections::BTreeMap::new();
    let references = owners.dependencies(store.project_artifact())?;
    load_current_dependencies(store, &source, &references, &mut loaded, &mut observations)?;
    let (plan_namespace, plan_frontiers, work_package_namespace, work_package_frontiers, unsettled) =
        observe_current_namespaces(store, &source, Some(&owners))?;
    let view = CurrentReadV2 {
        source,
        owners: Some(owners),
        dependencies: observations,
        attempt_originals,
        current_originals,
        artifact_namespace,
        plan_namespace,
        plan_frontiers,
        issue_originals: IssueOriginalsV1::default(),
        work_package_namespace,
        work_package_frontiers,
        unsettled,
    };
    view.check(store)?;
    Ok(view)
}
