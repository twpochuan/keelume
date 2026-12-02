//! New-generation Attempt owner.
//!
//! Start, checkpoint, Submit and Abort. These values do not issue or renew leases.
//! Cold restoration checks retained owner facts; committed Start replay also
//! requires WorkPackage/Finding facts qualified at that event's original prefix.

use super::workspace::{
    AttemptCanonicalFactsV1, AttemptCanonicalPathFactsV1, AttemptCanonicalProjectionV1,
    AttemptInventoryFactsV1, AttemptPathObservationV1, AttemptWorksetObservationsV1,
    RepositoryCheck,
};
use super::{
    AttemptBaselineInventoryV1, AttemptErrorCodeV1 as Code, AttemptErrorV1 as Error,
    AttemptStatsV1, AttemptWorksetV1, AttemptWorkspaceReceiptV1, live_wire as wire, roots,
};
use crate::identity::DeclaredParticipantBasisV1;
use crate::work_package_spec::live::{
    WorkPackageCurrentCoordinateV2, WorkPackageQualificationKindV1, WorkPackageQualifiedApprovalV1,
    WorkPackageResolvedApprovalOriginalV1,
};
use keelume_model::artifact::ArtifactRef;
use keelume_model::canonical::{CanonicalJson, CanonicalPayload, ContentRefV1};
use keelume_model::current::{
    CurrentEventPayload, OwnerDelta, OwnerRoot, OwnerState,
    profile::{CurrentOwner, CurrentProfile},
};
use keelume_model::event::{EventReceipt, StoredEvent};
use keelume_model::path::{PathClass, PathRule, PathTargetKind};
use keelume_model::workspace::CapsuleWorkspaceFactsV1;
use keelume_model::{
    AttemptId, AttemptState, DeclarationState, DeclaredContributionRoleV1,
    DeclaredContributionTargetV1, DeclaredContributionV1, DeclaredRef, FindingId, GenerationId,
    GitCommitId, ObjectRef, PlanRef, Project, ProjectId, RepoRelativePath, Sha256Digest,
    ValidatedText, WorkPackageId, WorkPackageSpecRef, WorkspaceBinding,
};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

#[path = "live_continue.rs"]
mod continuation;
#[path = "live_progress.rs"]
mod progress;
#[path = "live_retirement.rs"]
pub mod retirement;
#[path = "live_save.rs"]
pub mod save;

pub(super) const ENCODING: &str = "attempt_current_facts_v4";

pub(super) fn invalid(detail: impl Into<String>) -> Error {
    failure(Code::CorruptAttemptEvent, detail)
}

fn failure(code: Code, detail: impl Into<String>) -> Error {
    Error {
        schema_version: 1,
        code,
        object: None,
        detail: detail.into(),
    }
}

/// Only repeat an exact path the participant already has in their approved
/// scope, or the fixed public preferences filename. A tree grant does not
/// disclose its observed children. The total includes all tracked changes.
fn dirty_start(changes: &[RepoRelativePath], allowed: &[RepoRelativePath]) -> Error {
    let names = changes
        .iter()
        .filter(|path| {
            path.as_str() == ".keelume/materials/preferences.toml"
                || (allowed.contains(path)
                    && path.as_str().split('/').all(|part| {
                        !part.starts_with('.')
                            && !part.eq_ignore_ascii_case("private-projects")
                            && !part.to_ascii_lowercase().starts_with("keelume-herdr-")
                    }))
        })
        .map(RepoRelativePath::as_str)
        .take(3)
        .map(|path| {
            let mut label = String::from("\"");
            for ch in path.chars() {
                let escaped = ch.escape_debug();
                if label.len() + escaped.clone().map(char::len_utf8).sum::<usize>() > 156 {
                    label.push('…');
                    break;
                }
                label.extend(escaped);
            }
            label.push('"');
            label
        })
        .collect::<Vec<_>>();
    let sample = if names.is_empty() {
        String::new()
    } else {
        format!(" (showing {})", names.join(", "))
    };
    failure(
        Code::DirtyStart,
        format!(
            "Start requires clean tracked paths. Found {} changed{sample}. Inspect git status --short and commit or preserve your intended edits before retrying Start.",
            changes.len()
        ),
    )
}

#[cfg(test)]
#[test]
fn dirty_start_limits_and_escapes_public_path_samples() {
    let paths = [
        ".KeElUmE/materials/work/private-case-name",
        ".KEELUME-LOCAL/work/private-owner",
        "nested/.Git/private-ref",
        ".keelume/materials/preferences.toml",
        "src/line\nbreak",
        &format!("src/{}", "◆".repeat(120)),
        "fourth-ordinary-file",
        ".cpb/private-record",
        ".project/private-record",
        "copy/keelume/private-projects/private-location",
        &format!("older/keelume-herdr-{}/private-capture", "a".repeat(64)),
        "src/undeclared-private-name",
    ]
    .map(|p| RepoRelativePath::new(p).unwrap());
    let mut allowed = paths[..paths.len() - 1].to_vec();
    allowed.push(RepoRelativePath::new("src").unwrap());
    let error = dirty_start(&paths, &allowed);
    assert_eq!(error.code, Code::DirtyStart);
    assert!(error.detail.contains("12 changed"));
    assert!(error.detail.contains(".keelume/materials/preferences.toml"));
    assert!(error.detail.contains(r"src/line\nbreak"));
    assert!(error.detail.contains('…'));
    assert!(!error.detail.contains('\n'));
    assert!(!error.detail.contains("private-"));
    assert!(!error.detail.contains("fourth-ordinary-file"));
    let restricted = dirty_start(&paths[7..], &allowed);
    assert!(restricted.detail.contains("5 changed"));
    assert!(!restricted.detail.contains("showing"));
    assert!(!restricted.detail.contains("private-"));
    assert!(error.detail.len() < 500);
}

pub(super) fn value<T: Serialize>(item: &T) -> Result<Value, Error> {
    serde_json::to_value(item).map_err(|error| invalid(error.to_string()))
}

pub(super) fn rooted<T: Serialize>(
    item: &T,
    root_field: &str,
    domain: &str,
) -> Result<Sha256Digest, Error> {
    let mut body = value(item)?;
    let object = body
        .as_object_mut()
        .ok_or_else(|| invalid("root preimage is not an object"))?;
    if object.remove(root_field).is_none() {
        return Err(invalid("root preimage lacks its root field"));
    }
    object.insert("domain".to_owned(), json!(domain));
    roots::digest(&body)
}

pub(super) fn ordered<T: Ord>(items: &[T]) -> bool {
    items.windows(2).all(|pair| pair[0] < pair[1])
}

fn normalized_paths(items: &[RepoRelativePath]) -> Vec<RepoRelativePath> {
    let mut paths = items.to_vec();
    paths.sort();
    paths.dedup();
    paths
}

fn require_supported_profile(profile: &CurrentProfile) -> Result<(), Error> {
    profile
        .validate()
        .map_err(|error| invalid(error.to_string()))?;
    if profile != &CurrentProfile::product() {
        return Err(invalid("unsupported Attempt current profile"));
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AttemptFindingActionV1 {
    Start,
    Checkpoint,
    Submit,
    Continue,
    WriteLease,
    EvidenceNativeClaim,
    EvidenceAdapterClaim,
    Resume,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AttemptApplicableFindingV1 {
    pub(crate) finding_id: FindingId,
    pub(crate) record_root: Sha256Digest,
    pub(crate) blocked_actions: Vec<AttemptFindingActionV1>,
    pub(crate) reviewer_origin: Option<AttemptReviewerFindingOriginV1>,
    pub(crate) review_reference_required: bool,
    pub(crate) pass_disposition_required: bool,
    pub(crate) correction_lineage_root: Option<Sha256Digest>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AttemptFindingFactsV1 {
    pub(crate) schema_version: u64,
    pub(crate) project_id: ProjectId,
    pub(crate) generation_id: GenerationId,
    pub(crate) finding_root: Sha256Digest,
    pub(crate) work_package_id: WorkPackageId,
    pub(crate) attempt_id: Option<AttemptId>,
    pub(crate) binding_root: Option<Sha256Digest>,
    pub(crate) work_package_qualification_root: Sha256Digest,
    pub(crate) applicable: Vec<AttemptApplicableFindingV1>,
}

impl AttemptApplicableFindingV1 {
    pub fn finding_id(&self) -> &FindingId {
        &self.finding_id
    }
    pub fn record_root(&self) -> &Sha256Digest {
        &self.record_root
    }
    pub fn pass_disposition_required(&self) -> bool {
        self.pass_disposition_required
    }
    pub fn review_reference_required(&self) -> bool {
        self.review_reference_required
    }
    pub fn correction_lineage_root(&self) -> Option<&Sha256Digest> {
        self.correction_lineage_root.as_ref()
    }
}

impl AttemptFindingFactsV1 {
    /// Complete owner-produced V, in the same order used by Review admission.
    /// Reading these facts neither constructs facts nor admits a disposition.
    pub fn applicable(&self) -> &[AttemptApplicableFindingV1] {
        &self.applicable
    }
    pub fn finding_root(&self) -> &Sha256Digest {
        &self.finding_root
    }
    pub fn attempt_id(&self) -> Option<&AttemptId> {
        self.attempt_id.as_ref()
    }
}

/// Ordinary observed/requested cut values, not a current-read capability.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AttemptCurrentCutV1 {
    pub sequence: u64,
    pub event_digest: Sha256Digest,
    pub planning_root: Sha256Digest,
    pub work_package_root: Sha256Digest,
    pub attempt_root: Sha256Digest,
    pub finding_root: Sha256Digest,
}

impl AttemptCurrentCutV1 {
    /// Strict structural decoder; it does not establish a current-read capability.
    pub fn from_value(value: &Value) -> Result<Self, Error> {
        wire::cut(value)
    }

    pub fn from_roots(
        profile: &CurrentProfile,
        sequence: u64,
        event_digest: Sha256Digest,
        owner_roots: &[OwnerRoot],
    ) -> Result<Self, Error> {
        require_supported_profile(profile)?;
        keelume_model::current::check_roots(profile, owner_roots)
            .map_err(|error| invalid(error.to_string()))?;
        let get = |owner| {
            owner_roots
                .iter()
                .find(|row| row.owner == owner)
                .map(|row| row.root.clone())
                .ok_or_else(|| invalid("missing Attempt prerequisite owner"))
        };
        if sequence == 0 {
            return Err(invalid("Attempt requires an initialized prefix"));
        }
        Ok(Self {
            sequence,
            event_digest,
            planning_root: get(CurrentOwner::Planning)?,
            work_package_root: get(CurrentOwner::WorkPackage)?,
            attempt_root: get(CurrentOwner::Attempt)?,
            finding_root: get(CurrentOwner::Finding)?,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AttemptCurrentActionV1 {
    Start,
    Checkpoint,
    Submit,
    Continue,
    Save,
    Review,
    Resume,
    Abort,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AttemptAbortModeV1 {
    Normal,
    CanonicalOnlyRecovery,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AttemptCurrentContinuationV1 {
    pub(super) predecessor_id: AttemptId,
    pub(super) predecessor_record_root: Sha256Digest,
}

impl AttemptCurrentContinuationV1 {
    pub fn predecessor_id(&self) -> &AttemptId {
        &self.predecessor_id
    }

    pub fn predecessor_record_root(&self) -> &Sha256Digest {
        &self.predecessor_record_root
    }
}

/// Named by the outgoing primary on Start, before an unavailable host needs a substitute.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(super) struct RecoveryAppointment {
    pub(super) delegate_reference: DeclaredRef,
    pub(super) source_reference: ValidatedText,
    pub(super) statement: ValidatedText,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(super) struct HandoffStart {
    pub(super) recovery_appointment: Option<RecoveryAppointment>,
    pub(super) withdrawal_operation_id: Option<Sha256Digest>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(super) struct ReceiverAssignment {
    pub(super) receiver_reference: DeclaredRef,
    pub(super) saved_commit: GitCommitId,
    pub(super) source_reference: ValidatedText,
    pub(super) statement: ValidatedText,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AttemptStartRequestV1 {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) handoff: Option<HandoffStart>,
    pub(super) protocol: String,
    pub(super) schema_version: u64,
    pub(super) action: AttemptCurrentActionV1,
    pub(super) project_id: ProjectId,
    pub(super) generation_id: GenerationId,
    pub(super) operation_id: Sha256Digest,
    pub(super) operation_epoch: keelume_model::OperationEpoch,
    pub(super) attempt_id: AttemptId,
    pub(super) work_package_spec_ref: WorkPackageSpecRef,
    pub(super) actor_reference: DeclaredRef,
    pub(super) implementer_reference: DeclaredRef,
    pub(super) expected: AttemptCurrentCutV1,
    pub(super) workspace_binding: WorkspaceBinding,
    pub(super) expected_delivery_base: GitCommitId,
    pub(super) continue_from: Option<AttemptCurrentContinuationV1>,
    pub(super) implementation_successor_from: Option<AttemptCurrentContinuationV1>,
    pub(super) statement: ValidatedText,
}

impl AttemptStartRequestV1 {
    pub fn work_package_spec_ref(&self) -> &WorkPackageSpecRef {
        &self.work_package_spec_ref
    }

    pub fn implementer_reference(&self) -> &DeclaredRef {
        &self.implementer_reference
    }

    pub fn workspace_binding(&self) -> &WorkspaceBinding {
        &self.workspace_binding
    }

    pub fn expected_delivery_base(&self) -> &GitCommitId {
        &self.expected_delivery_base
    }

    pub fn continue_from(&self) -> Option<&AttemptCurrentContinuationV1> {
        self.continue_from.as_ref()
    }

    pub fn implementation_successor_from(&self) -> Option<&AttemptCurrentContinuationV1> {
        self.implementation_successor_from.as_ref()
    }

    /// The explicit predecessor for workspace/ancestry acquisition in either mode.
    pub fn predecessor(&self) -> Option<&AttemptCurrentContinuationV1> {
        self.continue_from
            .as_ref()
            .or(self.implementation_successor_from.as_ref())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AttemptAbortRequestV1 {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) assignment: Option<ReceiverAssignment>,
    pub(super) protocol: String,
    pub(super) schema_version: u64,
    pub(super) action: AttemptCurrentActionV1,
    pub(super) project_id: ProjectId,
    pub(super) generation_id: GenerationId,
    pub(super) operation_id: Sha256Digest,
    pub(super) operation_epoch: keelume_model::OperationEpoch,
    pub(super) attempt_id: AttemptId,
    pub(super) actor_reference: DeclaredRef,
    pub(super) expected: AttemptCurrentCutV1,
    pub(super) expected_record_root: Sha256Digest,
    pub(super) mode: AttemptAbortModeV1,
    pub(super) reason: ValidatedText,
}

impl AttemptAbortRequestV1 {
    pub fn mode(&self) -> AttemptAbortModeV1 {
        self.mode
    }

    pub fn expected_record_root(&self) -> &Sha256Digest {
        &self.expected_record_root
    }
}

/// Checkpoint additions are declarations, not authentication or review credit.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum AttemptProgressContentV1 {
    Checkpoint {
        summary: ValidatedText,
        unfinished_responsibilities: Vec<ValidatedText>,
        evidence_limits: Vec<ValidatedText>,
        contributions: Vec<DeclaredContributionV1>,
    },
    Submit {
        statement: ValidatedText,
    },
    Continue {
        target_work_package_spec_ref: WorkPackageSpecRef,
        expected_successor_root: Sha256Digest,
        statement: ValidatedText,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AttemptProgressRequestV1 {
    pub(super) protocol: String,
    pub(super) schema_version: u64,
    pub(super) project_id: ProjectId,
    pub(super) generation_id: GenerationId,
    pub(super) operation_id: Sha256Digest,
    pub(super) operation_epoch: keelume_model::OperationEpoch,
    pub(super) attempt_id: AttemptId,
    pub(super) actor_reference: DeclaredRef,
    pub(super) expected: AttemptCurrentCutV1,
    pub(super) expected_record_root: Sha256Digest,
    pub(super) expected_binding_root: Sha256Digest,
    pub(super) workspace_binding: WorkspaceBinding,
    #[serde(flatten)]
    pub(super) content: AttemptProgressContentV1,
}

impl AttemptProgressRequestV1 {
    pub fn action(&self) -> AttemptCurrentActionV1 {
        match self.content {
            AttemptProgressContentV1::Checkpoint { .. } => AttemptCurrentActionV1::Checkpoint,
            AttemptProgressContentV1::Submit { .. } => AttemptCurrentActionV1::Submit,
            AttemptProgressContentV1::Continue { .. } => AttemptCurrentActionV1::Continue,
        }
    }

    pub fn workspace_binding(&self) -> &WorkspaceBinding {
        &self.workspace_binding
    }

    pub fn content(&self) -> &AttemptProgressContentV1 {
        &self.content
    }
}

/// Caller dispositions are intent. Finding supplies the complete applicable set;
/// Attempt binds every row to this Review's candidate and review basis.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AttemptReviewDispositionV1 {
    Open,
    Resolved,
    NotApplicable,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AttemptReviewFindingDispositionV1 {
    pub(super) finding_id: FindingId,
    pub(super) finding_record_root: Sha256Digest,
    pub(super) correction_lineage_root: Option<Sha256Digest>,
    pub(super) disposition: AttemptReviewDispositionV1,
}
impl AttemptReviewFindingDispositionV1 {
    pub fn finding_id(&self) -> &FindingId {
        &self.finding_id
    }
    pub fn finding_record_root(&self) -> &Sha256Digest {
        &self.finding_record_root
    }
    pub fn correction_lineage_root(&self) -> Option<&Sha256Digest> {
        self.correction_lineage_root.as_ref()
    }
    pub fn disposition(&self) -> AttemptReviewDispositionV1 {
        self.disposition
    }
}

/// Finding-produced provenance of a genuine independently admitted reviewer
/// Finding. There is no public constructor or caller-side deserializer.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AttemptReviewerFindingOriginV1 {
    pub(crate) attempt_id: AttemptId,
    pub(crate) binding_root: Sha256Digest,
    pub(crate) submission_root: Sha256Digest,
    pub(crate) candidate_root: Sha256Digest,
    pub(crate) review_basis_root: Sha256Digest,
    pub(crate) reviewer_reference: DeclaredRef,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AttemptReviewEvidenceSelectorV1 {
    pub(super) manifest_path: RepoRelativePath,
    pub(super) manifest_digest: Sha256Digest,
}
impl AttemptReviewEvidenceSelectorV1 {
    pub fn manifest_path(&self) -> &RepoRelativePath {
        &self.manifest_path
    }
    pub fn manifest_digest(&self) -> &Sha256Digest {
        &self.manifest_digest
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AttemptReviewRequestV1 {
    pub(super) protocol: String,
    pub(super) schema_version: u64,
    pub(super) action: AttemptCurrentActionV1,
    pub(super) project_id: ProjectId,
    pub(super) generation_id: GenerationId,
    pub(super) operation_id: Sha256Digest,
    pub(super) operation_epoch: keelume_model::OperationEpoch,
    pub(super) attempt_id: AttemptId,
    pub(super) actor_reference: DeclaredRef,
    pub(super) reviewer_reference: DeclaredRef,
    pub(super) expected: AttemptCurrentCutV1,
    pub(super) expected_record_root: Sha256Digest,
    pub(super) expected_binding_root: Sha256Digest,
    pub(super) expected_submission_root: Sha256Digest,
    pub(super) expected_candidate_root: Sha256Digest,
    pub(super) expected_review_basis_root: Sha256Digest,
    pub(super) expected_evidence_root: Option<Sha256Digest>,
    pub(super) evidence_selector: Option<AttemptReviewEvidenceSelectorV1>,
    pub(super) verdict: keelume_model::ReviewVerdict,
    pub(super) findings: Vec<AttemptReviewFindingDispositionV1>,
    pub(super) statement: ValidatedText,
}
impl AttemptReviewRequestV1 {
    pub fn verdict(&self) -> keelume_model::ReviewVerdict {
        self.verdict
    }
    pub fn reviewer_reference(&self) -> &DeclaredRef {
        &self.reviewer_reference
    }
    pub fn expected(&self) -> &AttemptCurrentCutV1 {
        &self.expected
    }
    pub fn binding_root(&self) -> &Sha256Digest {
        &self.expected_binding_root
    }
    pub fn submission_root(&self) -> &Sha256Digest {
        &self.expected_submission_root
    }
    pub fn candidate_root(&self) -> &Sha256Digest {
        &self.expected_candidate_root
    }
    pub fn review_basis_root(&self) -> &Sha256Digest {
        &self.expected_review_basis_root
    }
    pub fn evidence_selector(&self) -> Option<&AttemptReviewEvidenceSelectorV1> {
        self.evidence_selector.as_ref()
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AttemptResumeRequestV1 {
    pub(super) protocol: String,
    pub(super) schema_version: u64,
    pub(super) action: AttemptCurrentActionV1,
    pub(super) project_id: ProjectId,
    pub(super) generation_id: GenerationId,
    pub(super) operation_id: Sha256Digest,
    pub(super) operation_epoch: keelume_model::OperationEpoch,
    pub(super) attempt_id: AttemptId,
    pub(super) actor_reference: DeclaredRef,
    pub(super) expected: AttemptCurrentCutV1,
    pub(super) expected_record_root: Sha256Digest,
    pub(super) expected_binding_root: Sha256Digest,
    pub(super) expected_review_root: Sha256Digest,
    pub(super) statement: ValidatedText,
}

/// Both live Review and Resume observe one workset. Only PASS and Resume
/// require it to be clean at the exact submitted HEAD.
pub struct AttemptPostreviewWorkspaceFactsV1 {
    pub workspace: CapsuleWorkspaceFactsV1,
    pub workset: AttemptWorksetObservationsV1,
    pub final_head: keelume_model::GitHead,
}

#[derive(Clone, Copy)]
pub struct AttemptReviewOwnerFactsV1<'a> {
    pub current: AttemptProgressOwnerFactsV1<'a>,
    pub evidence: Option<&'a AttemptEvidenceFactsV1<'a>>,
}

/// Immutable, owner-produced Evidence assessment, not a caller's PASS boolean.
/// Original-cut replay re-evaluates this observation through Evidence and checks
/// the entire assessment. Cold restore checks its bound committed original.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AttemptReviewEvidenceReceiptV1 {
    pub(super) evaluation: CanonicalPayload,
    pub(super) observation: CanonicalPayload,
    pub(super) evaluation_root: Sha256Digest,
}
impl AttemptReviewEvidenceReceiptV1 {
    pub fn evaluation(&self) -> &CanonicalPayload {
        &self.evaluation
    }
    pub fn observation(&self) -> &CanonicalPayload {
        &self.observation
    }
    pub fn evaluation_root(&self) -> &Sha256Digest {
        &self.evaluation_root
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AttemptReviewRecordV1 {
    pub(super) request: AttemptReviewRequestV1,
    pub(super) previous_coordinate: AttemptCurrentCoordinateV1,
    pub(super) participant_basis_root: Sha256Digest,
    pub(super) work_package_source: AttemptWorkPackageApprovalSourceV1,
    pub(super) findings: AttemptFindingFactsV1,
    pub(super) workspace: AttemptWorkspaceReceiptV1,
    pub(super) workset: AttemptWorksetV1,
    pub(super) evidence: Option<AttemptReviewEvidenceReceiptV1>,
    pub(super) root: Sha256Digest,
}
impl AttemptReviewRecordV1 {
    pub fn request(&self) -> &AttemptReviewRequestV1 {
        &self.request
    }
    pub fn root(&self) -> &Sha256Digest {
        &self.root
    }
    pub fn evidence(&self) -> Option<&AttemptReviewEvidenceReceiptV1> {
        self.evidence.as_ref()
    }
    pub fn finding_dispositions(&self) -> &[AttemptReviewFindingDispositionV1] {
        &self.request.findings
    }
    pub fn coordinate(&self) -> Result<AttemptCurrentCoordinateV1, Error> {
        Ok(AttemptCurrentCoordinateV1 {
            operation_epoch: self.request.operation_epoch,
            operation_id: self.request.operation_id.clone(),
            sequence: self
                .request
                .expected
                .sequence
                .checked_add(1)
                .ok_or_else(|| invalid("postreview sequence overflow"))?,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AttemptResumeRecordV1 {
    pub(super) request: AttemptResumeRequestV1,
    pub(super) previous_coordinate: AttemptCurrentCoordinateV1,
    pub(super) participant_basis_root: Sha256Digest,
    pub(super) work_package_source: AttemptWorkPackageApprovalSourceV1,
    pub(super) findings: AttemptFindingFactsV1,
    pub(super) workspace: AttemptWorkspaceReceiptV1,
    pub(super) workset: AttemptWorksetV1,
    pub(super) root: Sha256Digest,
}
impl AttemptResumeRecordV1 {
    pub fn request(&self) -> &AttemptResumeRequestV1 {
        &self.request
    }
    pub fn root(&self) -> &Sha256Digest {
        &self.root
    }
    pub fn coordinate(&self) -> Result<AttemptCurrentCoordinateV1, Error> {
        Ok(AttemptCurrentCoordinateV1 {
            operation_epoch: self.request.operation_epoch,
            operation_id: self.request.operation_id.clone(),
            sequence: self
                .request
                .expected
                .sequence
                .checked_add(1)
                .ok_or_else(|| invalid("postreview sequence overflow"))?,
        })
    }
}

/// Each closed cycle contains one Submit, one CR and its one actual Resume.
/// Serialize only their semantic commitments in the record-root preimage.
/// Current transport retains the unique original content references separately.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct AttemptClosedReviewCycleV1 {
    pub(super) submission: Arc<AttemptProgressRecordV1>,
    pub(super) candidate: Arc<AttemptFixedCandidateV1>,
    pub(super) review: Arc<AttemptReviewRecordV1>,
    pub(super) resume: Arc<AttemptResumeRecordV1>,
    pub(super) submission_content: AttemptContentV1,
    pub(super) review_content: AttemptContentV1,
    pub(super) resume_content: AttemptContentV1,
    pub(super) root: Sha256Digest,
}
impl Serialize for AttemptClosedReviewCycleV1 {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        json!({"submission_root":self.submission.root,"candidate_root":self.candidate.root,
            "review_root":self.review.root,"resume_root":self.resume.root,
            "submission_content":self.submission_content.reference(),
            "review_content":self.review_content.reference(),"resume_content":self.resume_content.reference(),
            "root":self.root})
            .serialize(serializer)
    }
}

/// A borrowed exact Accepted result for Finding/Release consumers. Its producer
/// checks the actual terminal state; no request or JSON can construct this view.
pub struct AttemptAcceptedReviewV1<'a> {
    record: &'a AttemptCurrentRecordV1,
    review: &'a AttemptReviewRecordV1,
}
impl AttemptAcceptedReviewV1<'_> {
    pub fn record(&self) -> &AttemptCurrentRecordV1 {
        self.record
    }
    pub fn review(&self) -> &AttemptReviewRecordV1 {
        self.review
    }
    pub fn submission(&self) -> &AttemptProgressRecordV1 {
        self.record
            .submission
            .as_ref()
            .expect("validated Accepted Submit")
    }
    pub fn submission_coordinate(&self) -> Result<AttemptCurrentCoordinateV1, Error> {
        progress::coordinate(&self.submission().request)
    }
    pub fn candidate(&self) -> &AttemptFixedCandidateV1 {
        self.record
            .current_candidate
            .as_ref()
            .expect("validated Accepted candidate")
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(untagged)]
pub enum AttemptCurrentRequestV1 {
    Start(AttemptStartRequestV1),
    Progress(AttemptProgressRequestV1),
    Save(save::request::AttemptSaveRequestV1),
    Review(AttemptReviewRequestV1),
    Resume(AttemptResumeRequestV1),
    Abort(AttemptAbortRequestV1),
}

impl AttemptCurrentRequestV1 {
    pub fn operation_epoch(&self) -> keelume_model::OperationEpoch {
        match self {
            Self::Start(request) => request.operation_epoch,
            Self::Progress(request) => request.operation_epoch,
            Self::Save(request) => request.operation_epoch(),
            Self::Review(request) => request.operation_epoch,
            Self::Resume(request) => request.operation_epoch,
            Self::Abort(request) => request.operation_epoch,
        }
    }

    pub fn from_json(input: &[u8]) -> Result<Self, Error> {
        let parsed = keelume_model::canonical::parse_json_strict(input)
            .map_err(|error| invalid(error.to_string()))?;
        wire::request(&parsed)
    }

    pub fn project_id(&self) -> &ProjectId {
        match self {
            Self::Start(request) => &request.project_id,
            Self::Progress(request) => &request.project_id,
            Self::Save(request) => request.proposal().project_id(),
            Self::Review(request) => &request.project_id,
            Self::Resume(request) => &request.project_id,
            Self::Abort(request) => &request.project_id,
        }
    }

    pub fn generation_id(&self) -> &GenerationId {
        match self {
            Self::Start(request) => &request.generation_id,
            Self::Progress(request) => &request.generation_id,
            Self::Save(request) => request.proposal().generation_id(),
            Self::Review(request) => &request.generation_id,
            Self::Resume(request) => &request.generation_id,
            Self::Abort(request) => &request.generation_id,
        }
    }

    pub fn operation_key(&self) -> keelume_model::event::OperationKey {
        keelume_model::event::OperationKey {
            generation_id: self.generation_id().clone(),
            operation_epoch: self.operation_epoch(),
            operation_id: self.operation_id().clone(),
        }
    }
    pub fn operation_id(&self) -> &Sha256Digest {
        match self {
            Self::Start(request) => &request.operation_id,
            Self::Progress(request) => &request.operation_id,
            Self::Save(request) => request.operation_id(),
            Self::Review(request) => &request.operation_id,
            Self::Resume(request) => &request.operation_id,
            Self::Abort(request) => &request.operation_id,
        }
    }

    pub fn attempt_id(&self) -> &AttemptId {
        match self {
            Self::Start(request) => &request.attempt_id,
            Self::Progress(request) => &request.attempt_id,
            Self::Save(request) => request.proposal().attempt_id(),
            Self::Review(request) => &request.attempt_id,
            Self::Resume(request) => &request.attempt_id,
            Self::Abort(request) => &request.attempt_id,
        }
    }

    pub fn actor_reference(&self) -> &DeclaredRef {
        match self {
            Self::Start(request) => &request.actor_reference,
            Self::Progress(request) => &request.actor_reference,
            Self::Save(request) => request.proposal().actor_reference(),
            Self::Review(request) => &request.actor_reference,
            Self::Resume(request) => &request.actor_reference,
            Self::Abort(request) => &request.actor_reference,
        }
    }

    pub fn expected(&self) -> &AttemptCurrentCutV1 {
        match self {
            Self::Start(request) => &request.expected,
            Self::Progress(request) => &request.expected,
            Self::Save(request) => request.proposal().authority_cut(),
            Self::Review(request) => &request.expected,
            Self::Resume(request) => &request.expected,
            Self::Abort(request) => &request.expected,
        }
    }

    pub fn action(&self) -> AttemptCurrentActionV1 {
        match self {
            Self::Start(_) => AttemptCurrentActionV1::Start,
            Self::Progress(request) => request.action(),
            Self::Save(_) => AttemptCurrentActionV1::Save,
            Self::Review(_) => AttemptCurrentActionV1::Review,
            Self::Resume(_) => AttemptCurrentActionV1::Resume,
            Self::Abort(_) => AttemptCurrentActionV1::Abort,
        }
    }

    pub fn route(&self) -> &'static str {
        match self {
            Self::Start(_) => "attempt_start",
            Self::Progress(request) => match request.content {
                AttemptProgressContentV1::Checkpoint { .. } => "attempt_checkpoint",
                AttemptProgressContentV1::Submit { .. } => "attempt_submit",
                AttemptProgressContentV1::Continue { .. } => "attempt_continue",
            },
            Self::Save(_) => "attempt_save",
            Self::Review(_) => "attempt_review",
            Self::Resume(_) => "attempt_resume",
            Self::Abort(_) => "attempt_abort",
        }
    }

    pub fn event_action(&self) -> &'static str {
        match self {
            Self::Start(_) => "keelume.attempt.started.v1",
            Self::Progress(request) => match request.content {
                AttemptProgressContentV1::Checkpoint { .. } => "keelume.attempt.checkpointed.v1",
                AttemptProgressContentV1::Submit { .. } => "keelume.attempt.submitted.v1",
                AttemptProgressContentV1::Continue { .. } => "keelume.attempt.continued.v1",
            },
            Self::Save(_) => "keelume.attempt.saved.v1",
            Self::Review(_) => "keelume.attempt.reviewed.v2",
            Self::Resume(_) => "keelume.attempt.resumed.v1",
            Self::Abort(_) => "keelume.attempt.aborted.v1",
        }
    }

    pub fn semantic_json(&self) -> Result<CanonicalJson, Error> {
        let bytes = keelume_model::canonicalize_json_value_v1(&value(self)?)
            .map_err(|error| invalid(error.to_string()))?;
        CanonicalJson::new(bytes).map_err(|error| invalid(error.to_string()))
    }

    pub fn fingerprint(&self) -> Result<Sha256Digest, Error> {
        roots::digest(&json!({
            "domain": "keelume.attempt.request.v1",
            "request": self,
        }))
    }
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct AttemptCurrentCoordinateV1 {
    pub(super) operation_epoch: keelume_model::OperationEpoch,
    pub(super) operation_id: Sha256Digest,
    pub(super) sequence: u64,
}

impl AttemptCurrentCoordinateV1 {
    pub fn operation_epoch(&self) -> keelume_model::OperationEpoch {
        self.operation_epoch
    }
    pub fn operation_id(&self) -> &Sha256Digest {
        &self.operation_id
    }

    pub fn sequence(&self) -> u64 {
        self.sequence
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AttemptWorkPackageApprovalSourceV1 {
    pub(super) project_id: ProjectId,
    pub(super) generation_id: GenerationId,
    pub(super) approved_ref: WorkPackageSpecRef,
    pub(super) artifact: ArtifactRef,
    pub(super) approval_coordinate: WorkPackageCurrentCoordinateV2,
    pub(super) approval_receipt: EventReceipt,
    pub(super) origin_plan_ref: PlanRef,
    pub(super) selected_plan_ref: PlanRef,
    pub(super) selection_coordinate: WorkPackageCurrentCoordinateV2,
    pub(super) selection_occurrence_root: Sha256Digest,
    pub(super) qualification_kind: WorkPackageQualificationKindV1,
    pub(super) qualification_root: Sha256Digest,
    pub(super) planning_root: Sha256Digest,
    pub(super) work_package_root: Sha256Digest,
    pub(super) work_package_participant_basis_root: Sha256Digest,
    pub(super) provenance: CanonicalPayload,
    pub(super) source_cut: u64,
    pub(super) source_root: Sha256Digest,
}

impl AttemptWorkPackageApprovalSourceV1 {
    /// Prerequisite preparation only; not Start admission or a write permit.
    pub fn prepare(
        qualified: &WorkPackageQualifiedApprovalV1,
        original: &WorkPackageResolvedApprovalOriginalV1,
        source_cut: u64,
    ) -> Result<Self, Error> {
        let record = original.record();
        if record.candidate().state != DeclarationState::Approved
            || record.reference() != qualified.approved_ref()
            || record.artifact_reference() != qualified.artifact_reference()
            || record.coordinate() != qualified.approval_coordinate()
            || record.plan_ref() != qualified.origin_plan_ref()
            || original.provenance() != qualified.start_provenance()
        {
            return Err(failure(
                Code::WorkPackageSpecNotCurrent,
                "qualified WorkPackage and exact original approval differ",
            ));
        }
        let mut source = Self {
            project_id: qualified.project_id().clone(),
            generation_id: qualified.generation_id().clone(),
            approved_ref: qualified.approved_ref().clone(),
            artifact: qualified.artifact_reference().clone(),
            approval_coordinate: qualified.approval_coordinate().clone(),
            approval_receipt: original.approval_receipt().clone(),
            origin_plan_ref: qualified.origin_plan_ref().clone(),
            selected_plan_ref: qualified.selected_plan_ref().clone(),
            selection_coordinate: qualified.selection_coordinate().clone(),
            selection_occurrence_root: qualified.selection_occurrence_root().clone(),
            qualification_kind: qualified.kind(),
            qualification_root: qualified.qualification_root().clone(),
            planning_root: qualified.planning_root().clone(),
            work_package_root: qualified.work_package_root().clone(),
            work_package_participant_basis_root: record.participant_basis().root().clone(),
            provenance: original.provenance().clone(),
            source_cut,
            source_root: Sha256Digest::zero(),
        };
        source.source_root = rooted(
            &source,
            "source_root",
            "keelume.attempt.work_package-approval-source.v1",
        )?;
        source.validate()?;
        Ok(source)
    }

    fn validate_original(
        &self,
        original: &WorkPackageResolvedApprovalOriginalV1,
    ) -> Result<(), Error> {
        let record = original.record();
        if record.candidate().state != DeclarationState::Approved
            || record.reference() != &self.approved_ref
            || record.artifact_reference() != &self.artifact
            || record.coordinate() != &self.approval_coordinate
            || record.plan_ref() != &self.origin_plan_ref
            || record.participant_basis().generation_id() != &self.generation_id
            || record.participant_basis().root() != &self.work_package_participant_basis_root
            || original.approval_receipt() != &self.approval_receipt
            || original.provenance() != &self.provenance
        {
            return Err(failure(
                Code::WorkPackageSpecNotCurrent,
                "effective binding original differs",
            ));
        }
        Ok(())
    }

    pub(super) fn validate(&self) -> Result<(), Error> {
        let receipt = &self.approval_receipt;
        if self.source_cut == 0
            || self.approval_coordinate.sequence() > self.source_cut
            || self.selection_coordinate.sequence() > self.source_cut
            || receipt.protocol != keelume_model::NG_PROTOCOL
            || receipt.generation_id != self.generation_id
            || receipt.operation_id != *self.approval_coordinate.operation_id()
            || receipt.sequence != self.approval_coordinate.sequence()
            || self.artifact.protocol != keelume_model::NG_PROTOCOL
            || self.artifact.generation_id != self.generation_id
            || rooted(
                self,
                "source_root",
                "keelume.attempt.work_package-approval-source.v1",
            )? != self.source_root
        {
            return Err(invalid("invalid retained WorkPackage approval source"));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AttemptCurrentBindingV1 {
    pub(super) sequence: u64,
    pub(super) introduced_at: AttemptCurrentCoordinateV1,
    pub(super) previous_binding_root: Option<Sha256Digest>,
    pub(super) work_package_source: AttemptWorkPackageApprovalSourceV1,
    pub(super) allowed_paths: Vec<RepoRelativePath>,
    pub(super) workset_policy: Option<keelume_model::WorksetPolicyV1>,
    pub(super) workspace: AttemptWorkspaceReceiptV1,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) continuation: Option<AttemptBindingContinuationV1>,
    pub(super) root: Sha256Digest,
}

/// Evidence for one new binding, not a second copy of every checkpoint or state.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(super) struct AttemptBindingContinuationV1 {
    pub(super) progress: AttemptProgressRecordV1,
    pub(super) work_package_participants: DeclaredParticipantBasisV1,
    pub(super) authority_originals: CanonicalPayload,
    pub(super) saved_candidate_count: u64,
}

/// An original locator belonging to one specific durable binding.
/// Reading it never restores current qualification.
pub struct AttemptBindingWorkPackageApprovalOriginalV1<'a> {
    binding: &'a AttemptCurrentBindingV1,
}

impl AttemptBindingWorkPackageApprovalOriginalV1<'_> {
    /// Validate the effective contract through its owning Attempt rules.
    pub fn validate_original(
        &self,
        original: &WorkPackageResolvedApprovalOriginalV1,
    ) -> Result<(), Error> {
        self.binding
            .work_package_source
            .validate_original(original)?;
        if self.binding.allowed_paths
            != normalized_paths(&original.record().candidate().allowed_paths)
            || self.binding.workset_policy.as_ref()
                != original.record().candidate().workset_policy.as_ref()
        {
            return Err(invalid(
                "binding contract differs from its exact WorkPackage original",
            ));
        }
        Ok(())
    }

    pub fn provenance(&self) -> &CanonicalPayload {
        &self.binding.work_package_source.provenance
    }

    pub fn approval_coordinate(&self) -> &WorkPackageCurrentCoordinateV2 {
        &self.binding.work_package_source.approval_coordinate
    }

    pub fn source_cut(&self) -> u64 {
        self.binding.work_package_source.source_cut
    }

    pub fn binding_introduced_at(&self) -> &AttemptCurrentCoordinateV1 {
        &self.binding.introduced_at
    }

    pub fn binding_root(&self) -> &Sha256Digest {
        &self.binding.root
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AttemptSavedCandidateV1 {
    pub(super) candidate_root: Sha256Digest,
    pub(super) commit: GitCommitId,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AttemptFixedCandidateV1 {
    pub(super) base_commit: GitCommitId,
    pub(super) commit: GitCommitId,
    pub(super) changed_paths: Vec<RepoRelativePath>,
    pub(super) canonical_projection: Option<AttemptCanonicalProjectionV1>,
    pub(super) participant_basis_root: Sha256Digest,
    pub(super) findings: AttemptFindingFactsV1,
    pub(super) root: Sha256Digest,
}

impl AttemptFixedCandidateV1 {
    pub fn base_commit(&self) -> &GitCommitId {
        &self.base_commit
    }

    pub fn commit(&self) -> &GitCommitId {
        &self.commit
    }

    pub fn changed_paths(&self) -> &[RepoRelativePath] {
        &self.changed_paths
    }

    pub fn root(&self) -> &Sha256Digest {
        &self.root
    }
}

/// Only the necessary saved-generation original stages are retained.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(super) struct RecordedCanonicalFactsV1 {
    pub(super) source: super::workspace::AttemptCanonicalSourceV2,
    pub(super) source_revalidated: bool,
    pub(super) base_commit: GitCommitId,
    pub(super) head_commit: GitCommitId,
    pub(super) paths: BTreeMap<RepoRelativePath, AttemptCanonicalPathFactsV1>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) segmented_stages: Option<Box<[super::workspace::AttemptCanonicalSegmentStageV1; 4]>>,
}

impl RecordedCanonicalFactsV1 {
    fn capture(facts: &AttemptCanonicalFactsV1) -> Result<Self, Error> {
        use super::workspace::{
            AttemptCanonicalSourceV2 as S, capture_canonical_stages,
            capture_legacy_generation_paths,
        };
        let (paths, segmented_stages) = match &facts.source {
            S::Legacy(_) => (
                capture_legacy_generation_paths(facts)
                    .ok_or_else(|| invalid("missing saved-generation original"))?,
                None,
            ),
            S::Segmented(_) | S::Retirement { .. } => (
                BTreeMap::new(),
                Some(
                    capture_canonical_stages(facts, &[])
                        .ok_or_else(|| invalid("missing saved-generation segmented closure"))?,
                ),
            ),
        };
        Ok(Self {
            source: facts.source.clone(),
            source_revalidated: facts.source_revalidated,
            base_commit: facts.base_commit.clone(),
            head_commit: facts.head_commit.clone(),
            paths,
            segmented_stages,
        })
    }

    fn validate(
        &self,
        generation: &GenerationId,
        binding: &keelume_model::WorkspaceBinding,
    ) -> Result<(), Error> {
        use super::workspace::AttemptCanonicalSourceV2 as S;
        match (&self.source, &self.segmented_stages) {
            (S::Legacy(_), None) if self.paths.len() == 3 => {
                super::workspace::validate_saved_generation_baseline(
                    generation,
                    binding,
                    &AttemptCanonicalFactsV1 {
                        source: self.source.clone(),
                        source_revalidated: self.source_revalidated,
                        base_commit: self.base_commit.clone(),
                        head_commit: self.head_commit.clone(),
                        paths: self.paths.clone(),
                        retirements: None,
                    },
                )?;
            }
            (S::Segmented(source) | S::Retirement { source, .. }, Some(stages))
                if self.paths.is_empty()
                    && self.source.has_valid_format()
                    && self.source.matches_project(&binding.project_id)
                    && self.source_revalidated
                    && &source.generation_id == generation
                    && source.canonical_root == binding.canonical_root
                    && self.base_commit == binding.base_commit
                    && &self.head_commit == super::workspace::head_commit(&binding.head)
                    && super::workspace::validate_segmented_stages(source, stages) => {}
            _ => return Err(invalid("invalid saved-generation observations")),
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum RecordedPathKindV1 {
    Absent,
    RegularFile,
    Other,
}

impl RecordedPathKindV1 {
    fn capture(kind: PathTargetKind) -> Self {
        match kind {
            PathTargetKind::Absent => Self::Absent,
            PathTargetKind::RegularFile => Self::RegularFile,
            PathTargetKind::Other => Self::Other,
        }
    }

    fn observation(self) -> PathTargetKind {
        match self {
            Self::Absent => PathTargetKind::Absent,
            Self::RegularFile => PathTargetKind::RegularFile,
            Self::Other => PathTargetKind::Other,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(super) struct RecordedPathV1 {
    pub(super) path: RepoRelativePath,
    pub(super) class: Option<PathClass>,
    pub(super) initial: RecordedPathKindV1,
    pub(super) currently_ignored: Option<bool>,
    pub(super) boundary: RecordedPathKindV1,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(super) struct AttemptPredecessorPolicyEvidenceV1 {
    pub(super) workset: AttemptWorksetV1,
    pub(super) cumulative_paths: Vec<RepoRelativePath>,
    pub(super) cumulative_projection: Option<AttemptCanonicalProjectionV1>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(super) struct AttemptStartEvidenceV1 {
    pub(super) baseline: AttemptBaselineInventoryV1,
    pub(super) workset: AttemptWorksetV1,
    pub(super) generation_baseline: RecordedCanonicalFactsV1,
    pub(super) saved_ancestry_commits: Vec<GitCommitId>,
    pub(super) raw_cumulative_paths: Vec<RepoRelativePath>,
    pub(super) predecessor_policy: Option<AttemptPredecessorPolicyEvidenceV1>,
    pub(super) cumulative_paths: Vec<RepoRelativePath>,
    pub(super) cumulative_projection: Option<AttemptCanonicalProjectionV1>,
    pub(super) paths: Vec<RecordedPathV1>,
    pub(super) gitlink_roots: Vec<RepoRelativePath>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(super) struct AttemptAbortRecordV1 {
    pub(super) request: AttemptAbortRequestV1,
    pub(super) workspace: Option<AttemptWorkspaceReceiptV1>,
    pub(super) previous_last_coordinate: AttemptCurrentCoordinateV1,
    pub(super) previous_state: AttemptState,
}

/// One current checkpoint or submission, not a mirror of the event history.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AttemptProgressRecordV1 {
    pub(super) request: AttemptProgressRequestV1,
    pub(super) previous_last_coordinate: AttemptCurrentCoordinateV1,
    pub(super) previous_participants: DeclaredParticipantBasisV1,
    pub(super) work_package_source: AttemptWorkPackageApprovalSourceV1,
    pub(super) findings: AttemptFindingFactsV1,
    pub(super) workspace: AttemptWorkspaceReceiptV1,
    pub(super) workset: AttemptWorksetV1,
    pub(super) ancestry_commits: Vec<GitCommitId>,
    pub(super) raw_cumulative_paths: Vec<RepoRelativePath>,
    pub(super) cumulative_paths: Vec<RepoRelativePath>,
    pub(super) cumulative_projection: Option<AttemptCanonicalProjectionV1>,
    pub(super) paths: Vec<RecordedPathV1>,
    pub(super) gitlink_roots: Vec<RepoRelativePath>,
    pub(super) root: Sha256Digest,
}

impl AttemptProgressRecordV1 {
    pub fn checkpoint_context(&self) -> Option<AttemptCheckpointContextV1> {
        let AttemptProgressContentV1::Checkpoint {
            summary,
            unfinished_responsibilities,
            evidence_limits,
            ..
        } = &self.request.content
        else {
            return None;
        };
        Some(AttemptCheckpointContextV1 {
            attempt_id: self.request.attempt_id.clone(),
            operation_id: self.request.operation_id.clone(),
            checkpoint_root: self.root.clone(),
            summary: summary.clone(),
            unfinished_responsibilities: unfinished_responsibilities.clone(),
            evidence_limits: evidence_limits.clone(),
        })
    }

    pub fn request(&self) -> &AttemptProgressRequestV1 {
        &self.request
    }
    pub fn workspace(&self) -> &AttemptWorkspaceReceiptV1 {
        &self.workspace
    }
    pub fn workset(&self) -> &AttemptWorksetV1 {
        &self.workset
    }
    pub fn root(&self) -> &Sha256Digest {
        &self.root
    }
}

/// A bounded presentation of the actual retained checkpoint. Contributions and
/// workspace originals remain in their owners; this is not another history.
#[derive(Clone, Debug, Serialize)]
pub struct AttemptCheckpointContextV1 {
    attempt_id: AttemptId,
    operation_id: Sha256Digest,
    checkpoint_root: Sha256Digest,
    summary: ValidatedText,
    unfinished_responsibilities: Vec<ValidatedText>,
    evidence_limits: Vec<ValidatedText>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AttemptCurrentRecordV1 {
    pub(super) start_request: AttemptStartRequestV1,
    pub(super) start_evidence: AttemptStartEvidenceV1,
    pub(super) start_findings: AttemptFindingFactsV1,
    pub(super) state: AttemptState,
    pub(super) lineage_attempt_ids: Vec<AttemptId>,
    pub(super) bindings: Vec<AttemptCurrentBindingV1>,
    pub(super) work_package_participants: DeclaredParticipantBasisV1,
    pub(super) starting_participants: DeclaredParticipantBasisV1,
    pub(super) participant_basis: DeclaredParticipantBasisV1,
    pub(super) saved_candidates: Vec<AttemptSavedCandidateV1>,
    pub(super) contribution_steps: Vec<AttemptContributionStepV1>,
    pub(super) controlled_saves: Vec<save::AttemptSaveRecordV1>,
    pub(super) latest_checkpoint: Option<AttemptProgressRecordV1>,
    pub(super) submission: Option<AttemptProgressRecordV1>,
    pub(super) current_candidate: Option<AttemptFixedCandidateV1>,
    #[serde(serialize_with = "serialize_active_review")]
    pub(super) active_review: Option<Arc<AttemptReviewRecordV1>>,
    pub(super) closed_review_cycles: Vec<AttemptClosedReviewCycleV1>,
    pub(super) abort: Option<AttemptAbortRecordV1>,
    pub(super) last_coordinate: AttemptCurrentCoordinateV1,
    pub(super) root: Sha256Digest,
}

impl AttemptCurrentRecordV1 {
    pub fn project_id(&self) -> &ProjectId {
        &self.start_request.project_id
    }

    pub fn generation_id(&self) -> &GenerationId {
        &self.start_request.generation_id
    }

    pub fn id(&self) -> &AttemptId {
        &self.start_request.attempt_id
    }

    pub fn work_package_id(&self) -> &WorkPackageId {
        &self.start_request.work_package_spec_ref.work_package_id
    }

    pub fn work_package_spec_ref(&self) -> &WorkPackageSpecRef {
        &self.binding().work_package_source.approved_ref
    }

    pub fn state(&self) -> AttemptState {
        self.state
    }

    pub fn binding_root(&self) -> &Sha256Digest {
        &self.binding().root
    }

    pub fn root(&self) -> &Sha256Digest {
        &self.root
    }

    pub fn implementer_reference(&self) -> &DeclaredRef {
        &self.start_request.implementer_reference
    }

    /// Retained current state, not a fresh eligibility or workspace decision.
    /// Keep the effective binding and unfinished work readable after termination.
    pub fn as_json(&self) -> Value {
        json!({
            "attempt_id":self.id(),"work_package_id":self.work_package_id(),"state":self.state,
            "record_root":self.root,"implementer_reference":self.implementer_reference(),
            "delivery_base":self.original_delivery_base(),"baseline_root":self.baseline().root,
            "binding":self.binding(),"lineage_attempt_ids":self.lineage_attempt_ids,
            "bindings":self.bindings,
            "participant_basis":self.participant_basis,"saved_candidates":self.saved_candidates,
            "candidate":self.current_candidate,"last_coordinate":self.last_coordinate,
            "checkpoint":self.latest_checkpoint.as_ref().map(|row| json!({
                "request":row.request(),"root":row.root()
            })),
            "submission":self.submission.as_ref().map(|row| json!({
                "request":row.request(),"root":row.root()
            })),
            "active_review":self.active_review.as_deref(),
            "closed_review_cycles":self.closed_review_cycles,
            "review_basis_root":self.review_basis_root().expect("validated review basis"),
            "abort":self.abort
        })
    }

    pub fn participant_basis(&self) -> &DeclaredParticipantBasisV1 {
        &self.participant_basis
    }

    pub fn original_delivery_base(&self) -> &GitCommitId {
        &self.start_request.expected_delivery_base
    }

    pub fn baseline(&self) -> &AttemptBaselineInventoryV1 {
        &self.start_evidence.baseline
    }

    pub fn lineage_attempt_ids(&self) -> &[AttemptId] {
        &self.lineage_attempt_ids
    }

    /// Original delivery ancestry plus every genuinely retained saved candidate.
    pub fn required_ancestry_commits(&self) -> Vec<GitCommitId> {
        let mut commits = vec![self.original_delivery_base().clone()];
        commits.extend(self.start_evidence.saved_ancestry_commits.iter().cloned());
        commits.extend(
            self.saved_candidates
                .iter()
                .map(|saved| saved.commit.clone()),
        );
        commits.extend(
            self.bindings.iter().skip(1).map(|binding| {
                super::workspace::head_commit(&binding.workspace.binding.head).clone()
            }),
        );
        commits.extend(
            self.closed_review_cycles
                .iter()
                .map(|cycle| cycle.candidate.commit.clone()),
        );
        if let Some(candidate) = &self.current_candidate {
            commits.push(candidate.commit.clone());
        }
        commits.sort();
        commits.dedup();
        commits
    }

    /// Compare a checked peer checkout to the current Attempt receipt, including
    /// its branch. Lease validity and the peer's issue-time mount belong to runtime.
    pub fn matches_runtime_workspace_facts(
        &self,
        workspace: &keelume_model::workspace::CapsuleWorkspaceFactsV1,
    ) -> bool {
        super::workspace::workspace_identity_difference(self.workspace(), workspace).is_none()
    }

    pub fn matches_runtime_workspace(
        &self,
        canonical: keelume_model::workspace::FileIdentity,
        implementation: keelume_model::workspace::FileIdentity,
    ) -> bool {
        let bound = self.workspace();
        bound.canonical_root_identity == canonical
            && bound.implementation_root_identity == implementation
    }

    pub fn fixed_candidate(&self) -> Option<&AttemptFixedCandidateV1> {
        self.current_candidate.as_ref()
    }

    pub fn submission_record(&self) -> Option<&AttemptProgressRecordV1> {
        self.submission.as_ref()
    }

    pub fn latest_checkpoint(&self) -> Option<&AttemptProgressRecordV1> {
        self.latest_checkpoint.as_ref()
    }

    pub fn candidate_root(&self) -> Option<&Sha256Digest> {
        self.current_candidate
            .as_ref()
            .map(|candidate| &candidate.root)
    }

    /// Preserve declared scope across continuations and the exact paths of
    /// already fixed submissions in this Attempt.
    pub fn recorded_delivery_paths(&self) -> impl Iterator<Item = &RepoRelativePath> {
        self.bindings
            .iter()
            .flat_map(|binding| binding.allowed_paths.iter())
            .chain(
                self.closed_review_cycles
                    .iter()
                    .flat_map(|cycle| cycle.candidate.changed_paths()),
            )
            .chain(
                self.current_candidate
                    .iter()
                    .flat_map(|candidate| candidate.changed_paths()),
            )
    }

    pub fn allowed_paths(&self) -> &[RepoRelativePath] {
        &self.binding().allowed_paths
    }

    pub fn workset_policy(&self) -> Option<&keelume_model::WorksetPolicyV1> {
        self.binding().workset_policy.as_ref()
    }

    pub fn workspace(&self) -> &AttemptWorkspaceReceiptV1 {
        &self.binding().workspace
    }

    /// Initial binding of this Attempt; ancestor Attempts remain in the owner.
    pub fn origin_work_package_approval_original(
        &self,
    ) -> AttemptBindingWorkPackageApprovalOriginalV1<'_> {
        AttemptBindingWorkPackageApprovalOriginalV1 {
            binding: self.bindings.first().expect("validated nonempty bindings"),
        }
    }

    /// The old source for the next continuation is this effective binding,
    /// not the initial binding.
    pub fn effective_work_package_approval_original(
        &self,
    ) -> AttemptBindingWorkPackageApprovalOriginalV1<'_> {
        AttemptBindingWorkPackageApprovalOriginalV1 {
            binding: self.binding(),
        }
    }

    pub(super) fn binding(&self) -> &AttemptCurrentBindingV1 {
        self.bindings.last().expect("validated nonempty bindings")
    }
}

#[derive(Clone, Debug)]
pub struct AttemptCurrentV2 {
    pub(super) project: Project,
    pub(super) generation_id: GenerationId,
    pub(super) records: BTreeMap<AttemptId, Arc<AttemptCurrentRecordV1>>,
    pub(super) current_by_work_package: BTreeMap<WorkPackageId, AttemptId>,
    pub(super) pending_saves:
        BTreeMap<keelume_model::event::OperationKey, save::intent::PendingSaveV1>,
    pub(super) root: Sha256Digest,
}

/// Acquisition-local access to one already restored WorkPackage closure. This carries
/// neither current qualification nor a persistent authority/cache of its own.
#[derive(Clone, Copy)]
pub struct AttemptHistoryFactsV1<'a> {
    work_package: &'a crate::work_package_spec::live::WorkPackageCurrentV2,
}

impl<'a> AttemptHistoryFactsV1<'a> {
    pub fn new(work_package: &'a crate::work_package_spec::live::WorkPackageCurrentV2) -> Self {
        Self { work_package }
    }

    fn validate_owner(&self, project: &Project, generation: &GenerationId) -> Result<(), Error> {
        if self.work_package.project() != project || self.work_package.generation_id() != generation
        {
            return Err(invalid(
                "historical WorkPackage facts belong to another owner identity",
            ));
        }
        Ok(())
    }

    fn resolve_original(
        &self,
        provenance: &CanonicalPayload,
        coordinate: &WorkPackageCurrentCoordinateV2,
        source_cut: u64,
    ) -> Result<WorkPackageResolvedApprovalOriginalV1, Error> {
        let read = self
            .work_package
            .approval_original_facts_from_provenance(provenance, coordinate, source_cut)
            .map_err(|error| invalid(error.to_string()))?;
        self.work_package
            .resolve_approval_original_facts(read)
            .map_err(|error| invalid(error.to_string()))
    }

    fn resolve_source(
        &self,
        source: &AttemptWorkPackageApprovalSourceV1,
    ) -> Result<WorkPackageResolvedApprovalOriginalV1, Error> {
        let original = self.resolve_original(
            &source.provenance,
            &source.approval_coordinate,
            source.source_cut,
        )?;
        source.validate_original(&original)?;
        Ok(original)
    }

    fn restore_successor(
        &self,
        payload: &CanonicalPayload,
    ) -> Result<
        (
            crate::work_package_spec::live::WorkPackageApprovedSuccessorOriginalsV1,
            WorkPackageResolvedApprovalOriginalV1,
            WorkPackageResolvedApprovalOriginalV1,
        ),
        Error,
    > {
        let read = self
            .work_package
            .approved_successor_originals_read_set(payload)
            .map_err(|error| invalid(error.to_string()))?;
        let before = self.resolve_original(
            read.before_provenance(),
            read.before_coordinate(),
            read.source_cut(),
        )?;
        let target = self.resolve_original(
            read.target_provenance(),
            read.target_coordinate(),
            read.source_cut(),
        )?;
        let proof = self
            .work_package
            .restore_approved_successor_originals(read, &before, &target)
            .map_err(|error| invalid(error.to_string()))?;
        Ok((proof, before, target))
    }

    fn validate_record(
        &self,
        record: &AttemptCurrentRecordV1,
        predecessor: Option<&AttemptCurrentRecordV1>,
    ) -> Result<(), Error> {
        for pair in record.bindings.windows(2) {
            let (before_binding, binding) = (&pair[0], &pair[1]);
            let continuation = binding
                .continuation
                .as_ref()
                .ok_or_else(|| invalid("historical Continue proof is absent"))?;
            let (proof, before, target) =
                self.restore_successor(&continuation.authority_originals)?;
            AttemptBindingWorkPackageApprovalOriginalV1 {
                binding: before_binding,
            }
            .validate_original(&before)?;
            AttemptBindingWorkPackageApprovalOriginalV1 { binding }.validate_original(&target)?;
            let AttemptProgressContentV1::Continue {
                expected_successor_root,
                ..
            } = &continuation.progress.request.content
            else {
                return Err(invalid("historical binding does not belong to Continue"));
            };
            let cut = &continuation.progress.request.expected;
            if proof.before_ref() == proof.target_ref()
                || proof.source_cut() != cut.sequence
                || proof.planning_root() != &cut.planning_root
                || proof.work_package_root() != &cut.work_package_root
                || proof.successor_root() != expected_successor_root
                || proof.before_ref() != &before_binding.work_package_source.approved_ref
                || proof.target_ref() != &binding.work_package_source.approved_ref
            {
                return Err(invalid(
                    "historical Continue differs from its WorkPackage-owned relation",
                ));
            }
        }
        for saved in &record.controlled_saves {
            saved.validate_history(record, *self)?;
        }
        if record.start_request.implementation_successor_from.is_some() {
            let previous =
                predecessor.ok_or_else(|| invalid("D historical predecessor is absent"))?;
            let before = self.resolve_source(&previous.binding().work_package_source)?;
            previous
                .effective_work_package_approval_original()
                .validate_original(&before)?;
            let target = self.resolve_source(&record.bindings[0].work_package_source)?;
            record
                .origin_work_package_approval_original()
                .validate_original(&target)?;
            let ancestry = self
                .work_package
                .approved_ancestry_originals(&before, &target)
                .map_err(|error| invalid(error.to_string()))?
                .ok_or_else(|| invalid("D historical target is not an Approved descendant"))?;
            if previous.work_package_spec_ref() == target.record().reference()
                || !ancestry.matches_originals(&before, &target)
            {
                return Err(invalid(
                    "D historical endpoints differ from their exact relationship",
                ));
            }
        }
        Ok(())
    }
}

/// Ordinary App/Git observations; not an admission or a filesystem capability.
pub struct AttemptStartWorkspaceFactsV1 {
    pub workspace: CapsuleWorkspaceFactsV1,
    /// Pinned workspace-base stages, separate from the original-delivery range.
    pub generation_baseline: AttemptCanonicalFactsV1,
    /// Canonical stages here use expected_delivery_base when projection is enabled.
    pub workset: AttemptWorksetObservationsV1,
    pub continuation: Option<super::start::AttemptContinuationFactsV1>,
}

/// Named same-cut owner results, not a permit or a replacement for their producers.
#[derive(Clone, Copy)]
pub struct AttemptStartOwnerFactsV1<'a> {
    pub qualified: &'a WorkPackageQualifiedApprovalV1,
    pub original: &'a WorkPackageResolvedApprovalOriginalV1,
    pub predecessor_original: Option<&'a WorkPackageResolvedApprovalOriginalV1>,
    pub ancestry: Option<&'a crate::work_package_spec::live::WorkPackageApprovedAncestryV1<'a>>,
    pub accepted_successor: Option<&'a AttemptAcceptedSuccessorStartFactsV1>,
    pub dependencies: &'a [WorkPackageQualifiedApprovalV1],
    pub findings: &'a AttemptFindingFactsV1,
}

/// Finding alone constructs this acquisition-local D witness. It has no wire or root.
pub struct AttemptAcceptedSuccessorStartFactsV1 {
    findings: AttemptFindingFactsV1,
    cut: AttemptCurrentCutV1,
    predecessor_id: AttemptId,
    predecessor_record_root: Sha256Digest,
    predecessor_binding_root: Sha256Digest,
    target_qualification_root: Sha256Digest,
    target_ref: WorkPackageSpecRef,
}

impl AttemptAcceptedSuccessorStartFactsV1 {
    pub(crate) fn from_finding_owner(
        findings: AttemptFindingFactsV1,
        cut: AttemptCurrentCutV1,
        predecessor: &AttemptCurrentRecordV1,
        target: &WorkPackageQualifiedApprovalV1,
    ) -> Self {
        Self {
            findings,
            cut,
            predecessor_id: predecessor.id().clone(),
            predecessor_record_root: predecessor.root().clone(),
            predecessor_binding_root: predecessor.binding_root().clone(),
            target_qualification_root: target.qualification_root().clone(),
            target_ref: target.approved_ref().clone(),
        }
    }
    pub fn findings(&self) -> &AttemptFindingFactsV1 {
        &self.findings
    }
}

/// All inputs are results from the same current cut, not caller permission bits.
#[derive(Clone, Copy)]
pub struct AttemptProgressOwnerFactsV1<'a> {
    pub qualified: &'a WorkPackageQualifiedApprovalV1,
    pub original: &'a WorkPackageResolvedApprovalOriginalV1,
    pub dependencies: &'a [WorkPackageQualifiedApprovalV1],
    pub findings: &'a AttemptFindingFactsV1,
}

#[derive(Clone, Copy)]
pub struct AttemptContinueOwnerFactsV1<'a> {
    pub current: AttemptProgressOwnerFactsV1<'a>,
    pub before: &'a WorkPackageResolvedApprovalOriginalV1,
    pub successor: &'a crate::work_package_spec::live::WorkPackageApprovedSuccessorV1,
    pub authority_originals:
        &'a crate::work_package_spec::live::WorkPackageApprovedSuccessorOriginalsV1,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AttemptEvidenceClaimKindV1 {
    Native,
    Adapter,
}

/// Evidence-owner conclusion consumed by Attempt, not constructible by App.
/// The provider borrows the exact WorkPackage obligations rather than copying policy.
#[derive(Debug)]
pub struct AttemptEvidenceFactsV1<'a> {
    pub(crate) cut: AttemptCurrentCutV1,
    pub(crate) evidence_root: Sha256Digest,
    pub(crate) evaluation_time_ms: u64,
    pub(crate) obligations:
        &'a crate::work_package_spec::live::WorkPackageEvidenceObligationsV1<'a>,
    pub(crate) attempt_id: AttemptId,
    pub(crate) record_root: Sha256Digest,
    pub(crate) binding_root: Sha256Digest,
    pub(crate) submission_root: Sha256Digest,
    pub(crate) fixed_candidate_root: Sha256Digest,
    pub(crate) satisfied: bool,
    pub(crate) evaluation_root: Sha256Digest,
    pub(crate) manifest_digest: Sha256Digest,
    pub(crate) evaluation: CanonicalPayload,
    pub(crate) replay_observation: CanonicalPayload,
}
impl AttemptEvidenceFactsV1<'_> {
    pub fn attempt_id(&self) -> &AttemptId {
        &self.attempt_id
    }
    pub fn record_root(&self) -> &Sha256Digest {
        &self.record_root
    }
    pub fn binding_root(&self) -> &Sha256Digest {
        &self.binding_root
    }
    pub fn satisfied(&self) -> bool {
        self.satisfied
    }
    pub fn evaluation_root(&self) -> &Sha256Digest {
        &self.evaluation_root
    }
    pub fn evaluation_time_ms(&self) -> u64 {
        self.evaluation_time_ms
    }
    pub fn cut(&self) -> &AttemptCurrentCutV1 {
        &self.cut
    }
    pub fn evidence_root(&self) -> &Sha256Digest {
        &self.evidence_root
    }
    pub fn obligation_binding_root(&self) -> &Sha256Digest {
        self.obligations.binding_root()
    }
}

/// Attempt-owned permission to admit one particular kind of Evidence claim.
/// Not a spawn capability, ordinary eligibility, lease, or wire proof.
#[derive(Debug)]
pub struct AttemptEvidenceClaimAdmissionV1<'a> {
    record: &'a AttemptCurrentRecordV1,
    submission: &'a AttemptProgressRecordV1,
    candidate: &'a AttemptFixedCandidateV1,
    kind: AttemptEvidenceClaimKindV1,
    cut: AttemptCurrentCutV1,
    work_package_source: AttemptWorkPackageApprovalSourceV1,
    obligation_binding_root: Sha256Digest,
    root: Sha256Digest,
}

impl AttemptEvidenceClaimAdmissionV1<'_> {
    pub fn record(&self) -> &AttemptCurrentRecordV1 {
        self.record
    }
    pub fn submission(&self) -> &AttemptProgressRecordV1 {
        self.submission
    }
    pub fn candidate(&self) -> &AttemptFixedCandidateV1 {
        self.candidate
    }
    pub fn kind(&self) -> AttemptEvidenceClaimKindV1 {
        self.kind
    }
    pub fn cut(&self) -> &AttemptCurrentCutV1 {
        &self.cut
    }
    pub fn root(&self) -> &Sha256Digest {
        &self.root
    }
    pub fn work_package_source(&self) -> &AttemptWorkPackageApprovalSourceV1 {
        &self.work_package_source
    }
    pub fn obligation_binding_root(&self) -> &Sha256Digest {
        &self.obligation_binding_root
    }
    pub fn validate_workspace(&self, workspace: &CapsuleWorkspaceFactsV1) -> Result<(), Error> {
        if let Some(code) =
            super::workspace::workspace_identity_difference(self.record.workspace(), workspace)
        {
            return Err(failure(code, "Evidence claim workspace identity changed"));
        }
        if super::workspace::head_commit(&workspace.binding.head) != self.candidate.commit() {
            return Err(failure(
                Code::StaleBase,
                "Evidence claim requires the submitted candidate HEAD",
            ));
        }
        Ok(())
    }
}

/// Same-cut governance eligibility only. Application still checks live workspace
/// identity/ancestry; Lease owns issuance and time. There is no wire constructor.
pub struct AttemptCurrentEligibilityV1<'a> {
    record: &'a AttemptCurrentRecordV1,
    latest_checkpoint: Option<&'a AttemptProgressRecordV1>,
    cut: AttemptCurrentCutV1,
    selected_plan: PlanRef,
    qualification_root: Sha256Digest,
    root: Sha256Digest,
}

impl AttemptCurrentEligibilityV1<'_> {
    pub fn latest_checkpoint(&self) -> Option<&AttemptProgressRecordV1> {
        self.latest_checkpoint
    }

    pub fn record(&self) -> &AttemptCurrentRecordV1 {
        self.record
    }
    pub fn cut(&self) -> &AttemptCurrentCutV1 {
        &self.cut
    }
    pub fn selected_plan(&self) -> &PlanRef {
        &self.selected_plan
    }
    pub fn qualification_root(&self) -> &Sha256Digest {
        &self.qualification_root
    }
    pub fn root(&self) -> &Sha256Digest {
        &self.root
    }

    /// Physical and branch identity remain Attempt policy. Normal commit
    /// advancement is not a new binding; live ancestry is observed by App.
    pub fn validate_workspace(&self, workspace: &CapsuleWorkspaceFactsV1) -> Result<(), Error> {
        if let Some(code) =
            super::workspace::workspace_identity_difference(self.record.workspace(), workspace)
        {
            return Err(failure(code, "current Attempt workspace identity changed"));
        }
        Ok(())
    }
}

pub enum AttemptReplayOwnerFactsV1<'a> {
    Start(AttemptStartOwnerFactsV1<'a>),
    Progress(AttemptProgressOwnerFactsV1<'a>),
    Continue(AttemptContinueOwnerFactsV1<'a>),
    Review(AttemptReviewOwnerFactsV1<'a>),
    Resume(AttemptProgressOwnerFactsV1<'a>),
}

/// App observes this once for the complete original-delivery range.
pub struct AttemptProgressWorkspaceFactsV1 {
    pub workspace: CapsuleWorkspaceFactsV1,
    pub workset: AttemptWorksetObservationsV1,
    pub ancestry_commits: Vec<(GitCommitId, super::workspace::AttemptAncestryObservationV1)>,
    pub cumulative_changed_paths: Vec<RepoRelativePath>,
    pub paths: Vec<AttemptPathObservationV1>,
    pub final_head: keelume_model::GitHead,
}

pub(super) enum AttemptTransitionFactsV1 {
    Start(
        AttemptCurrentBindingV1,
        AttemptStartEvidenceV1,
        AttemptFindingFactsV1,
        DeclaredParticipantBasisV1,
    ),
    Progress(AttemptProgressRecordV1),
    Continue(AttemptCurrentBindingV1),
    Save(save::AttemptSaveRecordV1),
    Review(AttemptReviewRecordV1),
    Resume(AttemptResumeRecordV1),
    Abort(Option<AttemptWorkspaceReceiptV1>),
}

/// Necessary current participation facts, not retained historical requests.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(super) struct AttemptContributionStepV1 {
    pub(super) action: AttemptCurrentActionV1,
    pub(super) coordinate: AttemptCurrentCoordinateV1,
    pub(super) previous_coordinate: AttemptCurrentCoordinateV1,
    pub(super) previous_participant_root: Sha256Digest,
    pub(super) content_root: Sha256Digest,
    pub(super) additions: Vec<DeclaredContributionV1>,
    pub(super) participant_root: Sha256Digest,
    pub(super) saved_candidate_count: u64,
    pub(super) saved_candidate: Option<AttemptSavedCandidateV1>,
}

/// Whole-content identity checked by Engine; physical source guards remain in App/Store.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AttemptContentV1 {
    reference: ContentRefV1,
    payload: Arc<CanonicalPayload>,
}
impl AttemptContentV1 {
    pub fn new(reference: ContentRefV1, payload: CanonicalPayload) -> Result<Self, Error> {
        if reference.byte_length() != payload.as_bytes().len() as u64
            || reference.digest().as_str()
                != format!("sha256:{:x}", Sha256::digest(payload.as_bytes()))
        {
            return Err(invalid(
                "Attempt content differs from its complete descriptor",
            ));
        }
        Ok(Self {
            reference,
            payload: Arc::new(payload),
        })
    }
    pub fn reference(&self) -> &ContentRefV1 {
        &self.reference
    }
    pub fn payload(&self) -> &CanonicalPayload {
        &self.payload
    }
    /// Owner-neutral transport preserving the already checked immutable bytes.
    pub fn as_current(&self) -> keelume_model::current::CurrentContentV1 {
        keelume_model::current::CurrentContentV1::from_shared(
            self.reference.clone(),
            Arc::clone(&self.payload),
        )
        .expect("Attempt content retains its checked descriptor length")
    }
    pub(super) fn shared_payload(&self) -> Arc<CanonicalPayload> {
        Arc::clone(&self.payload)
    }
    pub(super) fn capture(value: Value) -> Result<Self, Error> {
        let payload = CanonicalPayload::from_value(value).map_err(|e| invalid(e.to_string()))?;
        let digest = Sha256Digest::new(format!("sha256:{:x}", Sha256::digest(payload.as_bytes())))
            .map_err(|e| invalid(e.to_string()))?;
        let reference = ContentRefV1::new(digest, payload.as_bytes().len() as u64)
            .map_err(|e| invalid(e.to_string()))?;
        Ok(Self {
            reference,
            payload: Arc::new(payload),
        })
    }
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct AttemptRecordLinkV1 {
    pub(super) attempt_id: AttemptId,
    pub(super) coordinate: AttemptCurrentCoordinateV1,
    pub(super) record_root: Sha256Digest,
}
impl AttemptRecordLinkV1 {
    pub fn attempt_id(&self) -> &AttemptId {
        &self.attempt_id
    }
    pub fn coordinate(&self) -> &AttemptCurrentCoordinateV1 {
        &self.coordinate
    }
    pub fn record_root(&self) -> &Sha256Digest {
        &self.record_root
    }
    pub(super) fn of(record: &AttemptCurrentRecordV1) -> Self {
        Self {
            attempt_id: record.id().clone(),
            coordinate: record.last_coordinate.clone(),
            record_root: record.root.clone(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct AttemptEventReadV1 {
    pub(super) delta: OwnerDelta,
    pub(super) request_reference: ContentRefV1,
    pub(super) transition_reference: ContentRefV1,
    pub(super) predecessor: Option<AttemptRecordLinkV1>,
    pub(super) record_root: Sha256Digest,
}
impl AttemptEventReadV1 {
    pub fn from_payload(
        profile: &CurrentProfile,
        payload: &CurrentEventPayload,
    ) -> Result<Self, Error> {
        require_supported_profile(profile)?;
        payload.validate().map_err(|e| invalid(e.to_string()))?;
        let keelume_model::current::BeforeRoots::Initialized(before) = &payload.before_roots else {
            return Err(invalid("Attempt cannot initialize a generation"));
        };
        payload
            .validate_against(profile, Some(before))
            .map_err(|e| invalid(e.to_string()))?;
        let [delta] = payload.deltas.as_slice() else {
            return Err(invalid("unexpected Attempt delta set"));
        };
        if delta.owner != CurrentOwner::Attempt
            || delta.delta_version != AttemptCurrentV2::SUPPORTED_CURRENT_VERSION
        {
            return Err(invalid("unexpected Attempt delta owner/version"));
        }
        let body = wire::object(
            delta.payload.as_value(),
            &[
                "encoding",
                "request_ref",
                "transition_ref",
                "predecessor",
                "record_root",
            ],
        )?;
        if body["encoding"] != json!("attempt_transition_v4") {
            return Err(invalid("unsupported Attempt transition encoding"));
        }
        Ok(Self {
            delta: delta.clone(),
            request_reference: wire::content_reference(&body["request_ref"])?,
            transition_reference: wire::content_reference(&body["transition_ref"])?,
            predecessor: wire::record_link(&body["predecessor"])?,
            record_root: wire::digest(&body["record_root"])?,
        })
    }
    pub fn content_references(&self) -> Vec<ContentRefV1> {
        vec![
            self.request_reference.clone(),
            self.transition_reference.clone(),
        ]
    }
    pub fn request_reference(&self) -> &ContentRefV1 {
        &self.request_reference
    }
    pub fn predecessor(&self) -> Option<&AttemptRecordLinkV1> {
        self.predecessor.as_ref()
    }
    pub fn request_content_references(
        &self,
        metadata: &CanonicalPayload,
    ) -> Result<Vec<ContentRefV1>, Error> {
        if self.request_reference.byte_length() != metadata.as_bytes().len() as u64
            || self.request_reference.digest().as_str()
                != format!("sha256:{:x}", Sha256::digest(metadata.as_bytes()))
        {
            return Err(invalid(
                "Attempt request metadata differs from its declared content",
            ));
        }
        wire::request_content_references(metadata.as_value())
    }
    pub fn resolve(&self, contents: &[AttemptContentV1]) -> Result<ResolvedAttemptEventV1, Error> {
        let contents = wire::ContentMap::new(contents)?;
        let metadata = wire::content(&self.request_reference, &contents)?;
        let request = wire::resolve_request(metadata.as_value(), &contents)?;
        let transition = wire::shared_content(&self.transition_reference, &contents)?;
        Ok(ResolvedAttemptEventV1 {
            read: self.clone(),
            request,
            transition,
        })
    }
}

#[derive(Clone, Debug)]
pub struct ResolvedAttemptEventV1 {
    pub(super) read: AttemptEventReadV1,
    pub(super) request: AttemptCurrentRequestV1,
    pub(super) transition: Arc<CanonicalPayload>,
}
impl ResolvedAttemptEventV1 {
    pub fn request(&self) -> &AttemptCurrentRequestV1 {
        &self.request
    }
    pub fn predecessor(&self) -> Option<&AttemptRecordLinkV1> {
        self.read.predecessor()
    }
    /// Typed retained observation for original-prefix replay. This accessor
    /// does not qualify the event or supply current decision authority.
    pub fn review_original(&self) -> Result<Option<AttemptReviewRecordV1>, Error> {
        match &self.request {
            AttemptCurrentRequestV1::Review(request) => {
                wire::review_transition(request, self.transition.as_value()).map(Some)
            }
            _ => Ok(None),
        }
    }
}

/// A checked exact record and only its necessary Attempt lineage. This carries
/// no event receipt, whole-owner historical root, eligibility or write authority.
#[derive(Clone)]
pub struct AttemptRecordSeedV1 {
    record: Arc<AttemptCurrentRecordV1>,
    lineage: BTreeMap<AttemptId, Arc<AttemptCurrentRecordV1>>,
}
impl AttemptRecordSeedV1 {
    pub fn coordinate(&self) -> &AttemptCurrentCoordinateV1 {
        &self.record.last_coordinate
    }
    pub fn record(&self) -> &AttemptCurrentRecordV1 {
        &self.record
    }
    pub fn link(&self) -> AttemptRecordLinkV1 {
        AttemptRecordLinkV1::of(&self.record)
    }
}

/// A checked then-record bound to the complete original event. A record seed
/// alone cannot manufacture this event binding or its receipt.
#[derive(Clone)]
pub struct AttemptHistoricalRecordV1 {
    seed: AttemptRecordSeedV1,
    event_digest: Sha256Digest,
    delta: OwnerDelta,
}
impl AttemptHistoricalRecordV1 {
    pub fn coordinate(&self) -> &AttemptCurrentCoordinateV1 {
        self.seed.coordinate()
    }
    pub fn record(&self) -> &AttemptCurrentRecordV1 {
        self.seed.record()
    }
    pub fn link(&self) -> AttemptRecordLinkV1 {
        self.seed.link()
    }
    pub fn seed(&self) -> &AttemptRecordSeedV1 {
        &self.seed
    }
}

pub struct PreparedAttemptCurrentV1 {
    next: AttemptCurrentV2,
    request: AttemptCurrentRequestV1,
    delta: OwnerDelta,
    first_result: CanonicalPayload,
    request_fingerprint: Sha256Digest,
    contents: Vec<AttemptContentV1>,
    originals: ResolvedAttemptEventV1,
}

impl PreparedAttemptCurrentV1 {
    pub fn contents(&self) -> &[AttemptContentV1] {
        &self.contents
    }
    pub fn next(&self) -> &AttemptCurrentV2 {
        &self.next
    }

    pub fn request(&self) -> &AttemptCurrentRequestV1 {
        &self.request
    }

    pub fn delta(&self) -> &OwnerDelta {
        &self.delta
    }

    pub fn first_result(&self) -> &CanonicalPayload {
        &self.first_result
    }

    pub fn request_fingerprint(&self) -> &Sha256Digest {
        &self.request_fingerprint
    }

    pub fn into_next(self) -> AttemptCurrentV2 {
        self.next
    }

    /// Bind the sealed preparation to the actual durable event. This does not
    /// re-admit the operation against a newer WorkPackage, Finding or workspace cut.
    pub fn completed(
        &self,
        profile: &CurrentProfile,
        event: &StoredEvent,
        payload: &CurrentEventPayload,
    ) -> Result<(AttemptCurrentV2, EventReceipt), Error> {
        let request = self.originals.request.clone();
        let record = self
            .next
            .record(request.attempt_id())
            .ok_or_else(|| invalid("prepared Attempt is absent"))?;
        self.next
            .check_event_record(profile, event, payload, &self.originals, record)?;
        if request != self.request
            || self.next.record(request.attempt_id()) != Some(record)
            || payload.deltas.as_slice() != [self.delta.clone()]
            || payload.first_result != self.first_result
            || payload.request_fingerprint != self.request_fingerprint
            || attempt_root(&payload.after_roots)? != self.next.root()
        {
            return Err(invalid(
                "durable Attempt event differs from sealed preparation",
            ));
        }
        Ok((self.next.clone(), EventReceipt::from(event)))
    }
}

impl AttemptCurrentV2 {
    pub const SUPPORTED_CURRENT_VERSION: u64 = 4;
    pub fn empty(
        profile: &CurrentProfile,
        project: Project,
        generation_id: GenerationId,
    ) -> Result<Self, Error> {
        require_supported_profile(profile)?;
        let mut state = Self {
            project,
            generation_id,
            records: BTreeMap::new(),
            current_by_work_package: BTreeMap::new(),
            pending_saves: BTreeMap::new(),
            root: Sha256Digest::zero(),
        };
        state.root = state.compute_root()?;
        Ok(state)
    }

    pub fn project(&self) -> &Project {
        &self.project
    }

    pub fn generation_id(&self) -> &GenerationId {
        &self.generation_id
    }

    pub fn root(&self) -> &Sha256Digest {
        &self.root
    }

    pub fn record(&self, id: &AttemptId) -> Option<&AttemptCurrentRecordV1> {
        self.records.get(id).map(Arc::as_ref)
    }

    pub fn current_for_work_package(
        &self,
        work_package: &WorkPackageId,
    ) -> Option<&AttemptCurrentRecordV1> {
        self.current_by_work_package
            .get(work_package)
            .and_then(|id| self.record(id))
    }

    /// Latest retained record for each WorkPackage, including terminal work. This
    /// selection is not an eligibility decision or a runtime capability.
    pub fn current_records(&self) -> impl Iterator<Item = &AttemptCurrentRecordV1> {
        self.current_by_work_package
            .values()
            .filter_map(|id| self.record(id))
    }

    /// Unfinished work remains in its original Attempt; continuation does not
    /// duplicate it or silently discard it when the new Attempt has no checkpoint.
    pub fn latest_lineage_checkpoint(&self, id: &AttemptId) -> Option<&AttemptProgressRecordV1> {
        self.record(id)?
            .lineage_attempt_ids
            .iter()
            .rev()
            .find_map(|id| self.record(id)?.latest_checkpoint.as_ref())
    }

    /// Actual retained Accepted state; current Evidence/Release eligibility is separate.
    pub fn accepted_record(
        &self,
        reference: &WorkPackageSpecRef,
    ) -> Option<&AttemptCurrentRecordV1> {
        self.records
            .values()
            .map(Arc::as_ref)
            .filter(|record| {
                record.state == AttemptState::Accepted
                    && record.work_package_spec_ref() == reference
            })
            .max_by_key(|record| record.last_coordinate.sequence)
    }

    pub fn owner_state(&self) -> Result<OwnerState, Error> {
        self.owner_state_with_contents().map(|(state, _)| state)
    }

    /// One materialization produces the owner wire and every content it names.
    /// Callers publishing a base must keep this pair together; producing them
    /// separately would encode each complete retained record twice.
    pub fn owner_state_with_contents(&self) -> Result<(OwnerState, Vec<AttemptContentV1>), Error> {
        let mut contents = Vec::new();
        let records = self
            .records
            .values()
            .map(|record| wire::current_record(record, &mut contents))
            .collect::<Result<Vec<_>, _>>()?;
        let payload =
            CanonicalPayload::from_value(json!({ "encoding":ENCODING,"project_id":self.project.id,
            "generation_id":self.generation_id,"records":records,
            "pending_saves":self.pending_saves.values().map(|p|p.current_fact()).collect::<Result<Vec<_>,_>>()? }))
            .map_err(|e| invalid(e.to_string()))?;
        let state = OwnerState {
            owner: CurrentOwner::Attempt,
            state_version: Self::SUPPORTED_CURRENT_VERSION,
            root: self.root.clone(),
            payload,
        };
        for pending in self.pending_saves.values() {
            contents.extend(pending.contents()?);
        }
        let mut unique = BTreeMap::new();
        for item in contents {
            unique
                .entry(item.reference().digest().clone())
                .or_insert(item);
        }
        Ok((state, unique.into_values().collect()))
    }

    pub fn owner_content_references(state: &OwnerState) -> Result<Vec<ContentRefV1>, Error> {
        if state.owner != CurrentOwner::Attempt
            || state.state_version != Self::SUPPORTED_CURRENT_VERSION
        {
            return Err(invalid("unsupported Attempt owner/version"));
        }
        let fields = wire::object(
            state.payload.as_value(),
            &[
                "encoding",
                "project_id",
                "generation_id",
                "records",
                "pending_saves",
            ],
        )?;
        if fields["encoding"] != json!(ENCODING) {
            return Err(invalid("unsupported Attempt current encoding"));
        }
        let mut unique = BTreeMap::new();
        for record in wire::array(&fields["records"])? {
            for reference in wire::current_record_references(record)? {
                unique
                    .entry(reference.digest().clone())
                    .or_insert(reference);
            }
        }
        for pending in wire::array(&fields["pending_saves"])? {
            for reference in save::intent::base_references(pending)? {
                unique
                    .entry(reference.digest().clone())
                    .or_insert(reference);
            }
        }
        Ok(unique.into_values().collect())
    }

    pub fn owner_save_intent_anchor_references(
        state: &OwnerState,
    ) -> Result<Vec<ContentRefV1>, Error> {
        Self::owner_content_references(state)?;
        wire::array(&state.payload.as_value()["pending_saves"])?
            .iter()
            .map(save::intent::base_anchor_reference)
            .collect()
    }

    pub fn owner_save_authority_references(state: &OwnerState) -> Result<Vec<ContentRefV1>, Error> {
        Self::owner_content_references(state)?;
        wire::array(&state.payload.as_value()["pending_saves"])?
            .iter()
            .map(save::intent::base_authority_reference)
            .collect()
    }

    pub fn from_owner_state(
        profile: &CurrentProfile,
        project: &Project,
        generation_id: &GenerationId,
        cut: u64,
        state: &OwnerState,
        contents: &[AttemptContentV1],
        history: AttemptHistoryFactsV1<'_>,
    ) -> Result<Self, Error> {
        Self::from_owner_state_with_save_intents(
            profile,
            project,
            generation_id,
            cut,
            state,
            contents,
            &[],
            &[],
            history,
        )
    }

    pub fn from_owner_state_with_save_intents(
        profile: &CurrentProfile,
        project: &Project,
        generation_id: &GenerationId,
        cut: u64,
        state: &OwnerState,
        contents: &[AttemptContentV1],
        anchors: &[save::intent::SaveIntentAnchorV1],
        authority_originals: &[crate::work_package_spec::live::WorkPackageApprovedSuccessorOriginalsV1],
        history: AttemptHistoryFactsV1<'_>,
    ) -> Result<Self, Error> {
        history.validate_owner(project, generation_id)?;
        let all_contents = contents;
        require_supported_profile(profile)?;
        if cut == 0
            || state.owner != CurrentOwner::Attempt
            || state.state_version != Self::SUPPORTED_CURRENT_VERSION
        {
            return Err(invalid("unsupported Attempt owner/version"));
        }
        let object = wire::object(
            state.payload.as_value(),
            &[
                "encoding",
                "project_id",
                "generation_id",
                "records",
                "pending_saves",
            ],
        )?;
        if object["encoding"] != json!(ENCODING)
            || object["project_id"] != json!(project.id)
            || object["generation_id"] != json!(generation_id)
        {
            return Err(invalid("Attempt owner identity/encoding mismatch"));
        }
        let contents = wire::ContentMap::new(contents)?;
        let mut records = Vec::new();
        let mut previous_id: Option<AttemptId> = None;
        for item in wire::array(&object["records"])? {
            let request = wire::start_request(&item["start_request"])?;
            if previous_id
                .as_ref()
                .is_some_and(|id| id >= &request.attempt_id)
            {
                return Err(invalid("Attempt records are not ordered and unique"));
            }
            previous_id = Some(request.attempt_id.clone());
            records.push((request.expected.sequence, request, item));
        }

        let mut result = Self::empty(profile, project.clone(), generation_id.clone())?;
        records.sort_by_key(|(sequence, _, _)| *sequence);
        let mut coordinates = BTreeSet::new();
        let mut operations = BTreeSet::new();
        for (_, request, value) in records {
            let predecessor = result.predecessor(&request)?;
            let record = wire::restore_current_record(value, &contents, predecessor)?;
            result.validate_record(&record)?;
            history.validate_record(&record, predecessor)?;
            if record.last_coordinate.sequence > cut {
                return Err(invalid(
                    "Attempt state contains a record beyond its source cut",
                ));
            }
            result.validate_lineage(&record, RepositoryCheck::Recorded)?;
            if !coordinates.insert(record.bindings[0].introduced_at.sequence)
                || !operations.insert((
                    record.start_request.operation_epoch,
                    record.start_request.operation_id.clone(),
                ))
            {
                return Err(invalid("duplicate Attempt start coordinate/operation"));
            }
            if let Some(abort) = &record.abort {
                let sequence = abort
                    .request
                    .expected
                    .sequence
                    .checked_add(1)
                    .ok_or_else(|| invalid("Abort sequence overflow"))?;
                if !coordinates.insert(sequence)
                    || !operations.insert((
                        abort.request.operation_epoch,
                        abort.request.operation_id.clone(),
                    ))
                {
                    return Err(invalid("duplicate Attempt abort coordinate/operation"));
                }
            }
            for step in &record.contribution_steps {
                if !coordinates.insert(step.coordinate.sequence)
                    || !operations.insert((
                        step.coordinate.operation_epoch,
                        step.coordinate.operation_id.clone(),
                    ))
                {
                    return Err(invalid(
                        "duplicate Attempt contribution coordinate/operation",
                    ));
                }
            }
            result
                .current_by_work_package
                .insert(record.work_package_id().clone(), record.id().clone());
            result.records.insert(record.id().clone(), Arc::new(record));
        }

        // Current scope consistency only. Cold restoration does not re-admit
        // historical Start requests against today's WorkPackage/Finding state.
        let active = result
            .current_by_work_package
            .values()
            .filter_map(|id| result.record(id))
            .filter(|record| record.state == AttemptState::InProgress)
            .collect::<Vec<_>>();
        for (index, left) in active.iter().enumerate() {
            for right in active.iter().skip(index + 1) {
                RepositoryCheck::Recorded.check_scope_pair(left, right)?;
            }
        }
        let mut previous_key = None;
        for row in wire::array(&object["pending_saves"])? {
            let pending = save::intent::restore_pending(
                &result,
                profile,
                cut,
                row,
                all_contents,
                anchors,
                authority_originals,
            )?;
            if !coordinates.insert(pending.intent_sequence()?)
                || previous_key
                    .as_ref()
                    .is_some_and(|key| key >= pending.key())
                || result
                    .retains_operation(pending.key().operation_epoch, &pending.key().operation_id)
            {
                return Err(invalid(
                    "pending Save keys are not unique or overlap completed operations",
                ));
            }
            previous_key = Some(pending.key().clone());
            result.pending_saves.insert(pending.key().clone(), pending);
        }
        result.root = result.compute_root()?;
        if result.root != state.root {
            return Err(invalid("Attempt owner root mismatch"));
        }
        Ok(result)
    }

    fn compute_root(&self) -> Result<Sha256Digest, Error> {
        let records = self
            .records
            .iter()
            .map(|(id, record)| json!({"attempt_id": id, "record_root": record.root}))
            .collect::<Vec<_>>();
        roots::digest(&json!({
            "domain": "keelume.attempt.owner.v2",
            "project_id": self.project.id,
            "generation_id": self.generation_id,
            "records": records,
            "pending_saves":self.pending_saves.values().map(|p|json!({"operation":p.key(),"pending_root":p.root()})).collect::<Vec<_>>(),
        }))
    }

    /// Validate the located historical event and its retained record, not
    /// today's eligibility. Its full prefix was qualified by acquisition.
    fn check_event_record(
        &self,
        profile: &CurrentProfile,
        event: &StoredEvent,
        payload: &CurrentEventPayload,
        originals: &ResolvedAttemptEventV1,
        record: &AttemptCurrentRecordV1,
    ) -> Result<(), Error> {
        require_supported_profile(profile)?;
        payload
            .validate()
            .map_err(|error| invalid(error.to_string()))?;
        let keelume_model::current::BeforeRoots::Initialized(before) = &payload.before_roots else {
            return Err(invalid("Attempt cannot initialize a generation"));
        };
        payload
            .validate_against(profile, Some(before))
            .map_err(|error| invalid(error.to_string()))?;
        if payload.deltas.len() != 1
            || payload.deltas[0].owner != CurrentOwner::Attempt
            || payload.deltas[0].delta_version != Self::SUPPORTED_CURRENT_VERSION
        {
            return Err(invalid("unexpected Attempt delta set/version"));
        }
        let decoded = AttemptEventReadV1::from_payload(profile, payload)?;
        if decoded.delta != originals.read.delta || record.root != decoded.record_root {
            return Err(invalid(
                "Attempt resolved content/record belongs to another event",
            ));
        }
        let request = originals.request.clone();
        self.validate_record(record)?;
        let sequence = event
            .sequence
            .checked_sub(1)
            .ok_or_else(|| invalid("Attempt event has no predecessor"))?;
        let observed = AttemptCurrentCutV1::from_roots(
            profile,
            sequence,
            event
                .previous_digest
                .clone()
                .ok_or_else(|| invalid("Attempt event has no predecessor digest"))?,
            before,
        )?;
        let retained = match &request {
            AttemptCurrentRequestV1::Start(_) => {
                AttemptCurrentRequestV1::Start(record.start_request.clone())
            }
            AttemptCurrentRequestV1::Progress(progress) => {
                let retained = match progress.action() {
                    AttemptCurrentActionV1::Checkpoint => record.latest_checkpoint.as_ref(),
                    AttemptCurrentActionV1::Submit => record.submission.as_ref(),
                    AttemptCurrentActionV1::Continue => record
                        .binding()
                        .continuation
                        .as_ref()
                        .map(|row| &row.progress),
                    _ => None,
                }
                .ok_or_else(|| invalid("Attempt event lacks its progress original"))?;
                AttemptCurrentRequestV1::Progress(retained.request.clone())
            }
            AttemptCurrentRequestV1::Save(save) => {
                record
                    .controlled_saves
                    .last()
                    .ok_or_else(|| invalid("Save event lacks retained proof"))?
                    .check_request(save)?;
                request.clone()
            }
            AttemptCurrentRequestV1::Review(request) => AttemptCurrentRequestV1::Review(
                record
                    .review_for_request(request)
                    .ok_or_else(|| invalid("Review event lacks original"))?
                    .request
                    .clone(),
            ),
            AttemptCurrentRequestV1::Resume(request) => AttemptCurrentRequestV1::Resume(
                record
                    .resume_for_request(request)
                    .ok_or_else(|| invalid("Resume event lacks original"))?
                    .request
                    .clone(),
            ),
            AttemptCurrentRequestV1::Abort(_) => AttemptCurrentRequestV1::Abort(
                record
                    .abort
                    .as_ref()
                    .ok_or_else(|| invalid("Attempt event lacks its Abort original"))?
                    .request
                    .clone(),
            ),
        };
        let source_matches = if matches!(request, AttemptCurrentRequestV1::Save(_)) {
            record
                .controlled_saves
                .last()
                .ok_or_else(|| invalid("Saved final lacks intent provenance"))?
                .matches_final_before(profile, &observed, before)?
        } else {
            request.expected() == &observed
        };
        if event.schema_version != 1
            || event.protocol != keelume_model::NG_PROTOCOL
            || event.generation_id != self.generation_id
            || request.project_id() != &self.project.id
            || request.generation_id() != &self.generation_id
            || !source_matches
            || event.sequence < 2
            || payload.operation_address
                != keelume_model::event::OperationAddress::Public(request.operation_key())
            || &event.operation_id != request.operation_id()
            || &event.actor != request.actor_reference()
            || event.action.as_str() != request.event_action()
            || event.subjects
                != vec![ObjectRef::Attempt {
                    attempt_id: request.attempt_id().clone(),
                }]
            || !event.artifacts.is_empty()
            || payload.route.as_str() != request.route()
            || payload.request_fingerprint != request.fingerprint()?
            || retained != request
            || record.id() != request.attempt_id()
            || record.last_coordinate.operation_epoch != request.operation_epoch()
            || record.last_coordinate.operation_id != event.operation_id
            || record.last_coordinate.sequence != event.sequence
            || payload.first_result
                != attempt_result(&request, &record, attempt_root(&payload.after_roots)?)?
        {
            return Err(invalid(
                "Attempt event differs from its original request/record/result",
            ));
        }
        for old in before {
            if old.owner != CurrentOwner::Attempt
                && !payload.after_roots.iter().any(|new| new == old)
            {
                return Err(invalid("Attempt event changes an unrelated owner"));
            }
        }
        Ok(())
    }

    pub fn requires_operation_originals(
        &self,
        profile: &CurrentProfile,
        request: &AttemptCurrentRequestV1,
        event: Option<(&StoredEvent, &CurrentEventPayload)>,
    ) -> Result<bool, Error> {
        require_supported_profile(profile)?;
        if request.project_id() != &self.project.id
            || request.generation_id() != &self.generation_id
        {
            return Err(failure(
                Code::ProjectMismatch,
                "Attempt lookup identity differs",
            ));
        }
        let Some((event, payload)) = event else {
            if self.has_matching_pending_save(request)? {
                return Err(failure(
                    Code::IllegalTransition,
                    "Save is PendingRecovery, not Missing or completed Exact",
                ));
            }
            if self.retains_operation(request.operation_epoch(), request.operation_id()) {
                return Err(invalid(
                    "known Attempt operation lacks its located original",
                ));
            }
            return Ok(false);
        };
        payload
            .validate()
            .map_err(|error| invalid(error.to_string()))?;
        if &payload.profile != profile {
            return Err(invalid("Attempt operation has an incompatible profile"));
        }
        if payload.operation_address
            != keelume_model::event::OperationAddress::Public(request.operation_key())
            || &event.operation_id != request.operation_id()
            || payload.route.as_str() != request.route()
            || payload.request_fingerprint != request.fingerprint()?
        {
            return Err(failure(
                Code::OperationConflict,
                "operation belongs to another request",
            ));
        }
        Ok(true)
    }

    pub fn lookup_operation(
        &self,
        profile: &CurrentProfile,
        request: &AttemptCurrentRequestV1,
        event: Option<(
            &StoredEvent,
            &CurrentEventPayload,
            &ResolvedAttemptEventV1,
            &AttemptHistoricalRecordV1,
        )>,
    ) -> Result<Option<(CanonicalPayload, EventReceipt)>, Error> {
        if !self.requires_operation_originals(
            profile,
            request,
            event.map(|(event, payload, _, _)| (event, payload)),
        )? {
            return Ok(None);
        }
        let Some((event, payload, originals, historical)) = event else {
            return Err(invalid("located Attempt originals are absent"));
        };
        self.check_historical_event(profile, event, payload, originals, historical)?;
        if originals.request() != request {
            return Err(failure(
                Code::OperationConflict,
                "complete Attempt request differs",
            ));
        }
        Ok(Some((
            payload.first_result.clone(),
            EventReceipt::from(event),
        )))
    }

    pub fn history_conclusion(
        &self,
        profile: &CurrentProfile,
        event: &StoredEvent,
        payload: &CurrentEventPayload,
        originals: &ResolvedAttemptEventV1,
        historical: &AttemptHistoricalRecordV1,
    ) -> Result<Value, Error> {
        self.check_historical_event(profile, event, payload, originals, historical)?;
        let request = originals.request();
        let record = historical.record();
        if let AttemptCurrentRequestV1::Save(saved) = request {
            return Ok(json!({
                "request_summary":{"action":"save","operation_id":saved.operation_id(),
                    "proposal":saved.proposal(),"request_fingerprint":payload.request_fingerprint},
                "result":payload.first_result,"record":record.as_json(),
                "authority":"historical_conclusion","originals":"retained_in_canonical_content"
            }));
        }
        Ok(json!({"request":request,"record":record,"authority":"historical_conclusion"}))
    }

    fn transition_predecessor(
        &self,
        originals: &ResolvedAttemptEventV1,
    ) -> Result<Option<&AttemptCurrentRecordV1>, Error> {
        let previous = match originals.request() {
            AttemptCurrentRequestV1::Start(request) => self.predecessor(request)?,
            request => Some(
                self.record(request.attempt_id())
                    .ok_or_else(|| invalid("Attempt predecessor is absent"))?,
            ),
        };
        if previous.map(AttemptRecordLinkV1::of).as_ref() != originals.predecessor() {
            return Err(invalid(
                "Attempt direct predecessor differs from the actual record",
            ));
        }
        Ok(previous)
    }

    /// Select only a same-coordinate, same-root record already checked in this
    /// owner. A newer record is not a reconstruction of an older result.
    pub fn record_seed(
        &self,
        link: &AttemptRecordLinkV1,
    ) -> Result<Option<AttemptRecordSeedV1>, Error> {
        let Some(record) = self.records.get(link.attempt_id()) else {
            return Ok(None);
        };
        if record.last_coordinate != *link.coordinate() {
            return Ok(None);
        }
        if record.root != *link.record_root() {
            return Err(invalid(
                "same-coordinate Attempt seed has another record root",
            ));
        }
        let mut lineage = BTreeMap::new();
        for id in &record.lineage_attempt_ids {
            let member = self
                .records
                .get(id)
                .ok_or_else(|| invalid("Attempt seed lacks its retained lineage"))?;
            if member.project_id() != &self.project.id
                || member.generation_id() != &self.generation_id
                || lineage.insert(id.clone(), Arc::clone(member)).is_some()
            {
                return Err(invalid("Attempt seed lineage identity differs"));
            }
        }
        if lineage.get(record.id()) != Some(record) {
            return Err(invalid("Attempt seed lineage omits its exact target"));
        }
        Ok(Some(AttemptRecordSeedV1 {
            record: Arc::clone(record),
            lineage,
        }))
    }

    /// Encode a necessary boundary using the existing owner-state/content
    /// format. Its recomputed subset root is not the historical whole-owner root.
    /// The caller must retain and source-bind this output through canonical B/E.
    pub fn record_seed_state(
        &self,
        profile: &CurrentProfile,
        seed: &AttemptRecordSeedV1,
    ) -> Result<(OwnerState, Vec<AttemptContentV1>), Error> {
        if seed.record.project_id() != &self.project.id
            || seed.record.generation_id() != &self.generation_id
        {
            return Err(invalid("Attempt seed belongs to another owner"));
        }
        let mut subset = Self::empty(profile, self.project.clone(), self.generation_id.clone())?;
        subset.records = seed.lineage.clone();
        subset.current_by_work_package.insert(
            seed.record.work_package_id().clone(),
            seed.record.id().clone(),
        );
        subset.root = subset.compute_root()?;
        subset.owner_state_with_contents()
    }

    /// Decode only owner semantics. This establishes neither canonical catalog
    /// membership nor historical event authority; App must bind the source reads.
    pub fn restore_record_seed(
        profile: &CurrentProfile,
        project: &Project,
        generation_id: &GenerationId,
        cut: u64,
        link: &AttemptRecordLinkV1,
        state: &OwnerState,
        contents: &[AttemptContentV1],
        history: AttemptHistoryFactsV1<'_>,
    ) -> Result<AttemptRecordSeedV1, Error> {
        let subset = Self::from_owner_state(
            profile,
            project,
            generation_id,
            cut,
            state,
            contents,
            history,
        )?;
        let seed = subset
            .record_seed(link)?
            .ok_or_else(|| invalid("Attempt boundary does not contain the exact record seed"))?;
        if !subset.pending_saves.is_empty() || subset.records.len() != seed.lineage.len() {
            return Err(invalid("Attempt boundary contains unrelated owner facts"));
        }
        Ok(seed)
    }

    /// Typed complete-event coordinate; it does not prove record restoration.
    pub fn event_record_link(
        &self,
        profile: &CurrentProfile,
        event: &StoredEvent,
        payload: &CurrentEventPayload,
    ) -> Result<AttemptRecordLinkV1, Error> {
        let read = AttemptEventReadV1::from_payload(profile, payload)?;
        payload
            .validate_event_identity(event)
            .map_err(|error| invalid(error.to_string()))?;
        let keelume_model::event::OperationAddress::Public(operation) = &payload.operation_address
        else {
            return Err(invalid("Attempt completed event has a nonpublic address"));
        };
        let [ObjectRef::Attempt { attempt_id }] = event.subjects.as_slice() else {
            return Err(invalid("Attempt completed event has another subject"));
        };
        if event.generation_id != self.generation_id {
            return Err(invalid(
                "Attempt completed event belongs to another generation",
            ));
        }
        Ok(AttemptRecordLinkV1 {
            attempt_id: attempt_id.clone(),
            coordinate: AttemptCurrentCoordinateV1 {
                operation_epoch: operation.operation_epoch,
                operation_id: event.operation_id.clone(),
                sequence: event.sequence,
            },
            record_root: read.record_root,
        })
    }

    /// Exact current selection still requires complete original validation.
    pub fn current_event_seed(
        &self,
        profile: &CurrentProfile,
        event: &StoredEvent,
        payload: &CurrentEventPayload,
    ) -> Result<Option<AttemptRecordSeedV1>, Error> {
        self.record_seed(&self.event_record_link(profile, event, payload)?)
    }

    /// Bind an exact seed to the complete original target. This does not assert
    /// Store membership or admit the old operation against today's policy.
    pub fn bind_record_seed(
        &self,
        profile: &CurrentProfile,
        event: &StoredEvent,
        payload: &CurrentEventPayload,
        originals: &ResolvedAttemptEventV1,
        seed: &AttemptRecordSeedV1,
    ) -> Result<AttemptHistoricalRecordV1, Error> {
        self.check_event_record(profile, event, payload, originals, seed.record())?;
        wire::check_record_transition(originals, seed.record())?;
        let predecessor = self.seed_event_predecessor(seed, originals.request())?;
        if predecessor.as_ref() != originals.predecessor()
            || predecessor
                .as_ref()
                .is_some_and(|previous| previous.coordinate.sequence >= event.sequence)
        {
            return Err(invalid(
                "Attempt target seed differs from its original predecessor",
            ));
        }
        Ok(AttemptHistoricalRecordV1 {
            seed: seed.clone(),
            event_digest: event.event_digest.clone(),
            delta: originals.read.delta.clone(),
        })
    }

    fn seed_event_predecessor(
        &self,
        seed: &AttemptRecordSeedV1,
        request: &AttemptCurrentRequestV1,
    ) -> Result<Option<AttemptRecordLinkV1>, Error> {
        let record = seed.record();
        let (coordinate, record_root) = match request {
            AttemptCurrentRequestV1::Start(start) => {
                let Some(requested) = start.predecessor() else {
                    return Ok(None);
                };
                let previous = seed
                    .lineage
                    .get(&requested.predecessor_id)
                    .ok_or_else(|| invalid("Start seed lacks its exact predecessor"))?;
                if previous.root != requested.predecessor_record_root {
                    return Err(invalid("Start seed predecessor root differs"));
                }
                return Ok(Some(AttemptRecordLinkV1::of(previous)));
            }
            AttemptCurrentRequestV1::Progress(progress) => {
                let proof = match progress.action() {
                    AttemptCurrentActionV1::Checkpoint => record.latest_checkpoint.as_ref(),
                    AttemptCurrentActionV1::Submit => record.submission.as_ref(),
                    AttemptCurrentActionV1::Continue => record
                        .binding()
                        .continuation
                        .as_ref()
                        .map(|binding| &binding.progress),
                    _ => None,
                }
                .ok_or_else(|| invalid("Attempt seed lacks its progress original"))?;
                (
                    proof.previous_last_coordinate.clone(),
                    progress.expected_record_root.clone(),
                )
            }
            AttemptCurrentRequestV1::Save(saved) => {
                let proof = record
                    .controlled_saves
                    .last()
                    .ok_or_else(|| invalid("Attempt seed lacks its Save original"))?;
                (
                    proof.previous_coordinate().clone(),
                    saved.proposal().original_attempt_record_root().clone(),
                )
            }
            AttemptCurrentRequestV1::Review(review) => {
                let proof = record
                    .review_for_request(review)
                    .ok_or_else(|| invalid("Review seed lacks original"))?;
                (
                    proof.previous_coordinate.clone(),
                    review.expected_record_root.clone(),
                )
            }
            AttemptCurrentRequestV1::Resume(resume) => {
                let proof = record
                    .resume_for_request(resume)
                    .ok_or_else(|| invalid("Resume seed lacks original"))?;
                (
                    proof.previous_coordinate.clone(),
                    resume.expected_record_root.clone(),
                )
            }
            AttemptCurrentRequestV1::Abort(abort) => {
                let proof = record
                    .abort
                    .as_ref()
                    .ok_or_else(|| invalid("Attempt seed lacks its Abort original"))?;
                (
                    proof.previous_last_coordinate.clone(),
                    abort.expected_record_root.clone(),
                )
            }
        };
        Ok(Some(AttemptRecordLinkV1 {
            attempt_id: record.id().clone(),
            coordinate,
            record_root,
        }))
    }

    pub fn reconstruct_event(
        &self,
        profile: &CurrentProfile,
        event: &StoredEvent,
        payload: &CurrentEventPayload,
        originals: &ResolvedAttemptEventV1,
        previous: Option<&AttemptRecordSeedV1>,
        history: AttemptHistoryFactsV1<'_>,
    ) -> Result<AttemptHistoricalRecordV1, Error> {
        require_supported_profile(profile)?;
        history.validate_owner(&self.project, &self.generation_id)?;
        if previous.map(AttemptRecordSeedV1::link).as_ref() != originals.predecessor()
            || previous.is_some_and(|p| p.coordinate().sequence >= event.sequence)
        {
            return Err(invalid(
                "historical Attempt closure has a missing or nonpreceding record",
            ));
        }
        // This state contains only the target's necessary lineage. Its root is
        // never presented as the historical whole-owner root.
        let mut context = Self::empty(profile, self.project.clone(), self.generation_id.clone())?;
        if let Some(previous) = previous {
            context.records = previous.lineage.clone();
            context.current_by_work_package.insert(
                previous.record.work_package_id().clone(),
                previous.record.id().clone(),
            );
        }
        let before = context.transition_predecessor(originals)?;
        let facts = wire::transition(originals, before)?;
        let record = match (originals.request.clone(), facts) {
            (
                AttemptCurrentRequestV1::Start(request),
                AttemptTransitionFactsV1::Start(binding, evidence, findings, participants),
            ) => context.reduce_start(
                request,
                binding,
                evidence,
                findings,
                participants,
                RepositoryCheck::Recorded,
            )?,
            (
                AttemptCurrentRequestV1::Progress(_),
                AttemptTransitionFactsV1::Progress(progress),
            ) => context.reduce_progress(progress)?,
            (AttemptCurrentRequestV1::Progress(_), AttemptTransitionFactsV1::Continue(binding)) => {
                context.reduce_continue(binding, RepositoryCheck::Recorded)?
            }
            (AttemptCurrentRequestV1::Save(_), AttemptTransitionFactsV1::Save(saved)) => {
                context.reduce_save(saved)?
            }
            (
                AttemptCurrentRequestV1::Abort(request),
                AttemptTransitionFactsV1::Abort(workspace),
            ) => context.reduce_abort(request, workspace)?,
            (AttemptCurrentRequestV1::Review(_), AttemptTransitionFactsV1::Review(review)) => {
                context.reduce_review(review)?
            }
            (AttemptCurrentRequestV1::Resume(_), AttemptTransitionFactsV1::Resume(resume)) => {
                context.reduce_resume(resume, RepositoryCheck::Recorded)?
            }
            _ => return Err(invalid("historical Attempt variant differs")),
        };
        history.validate_record(
            &record,
            record
                .start_request
                .predecessor()
                .and_then(|requested| context.record(&requested.predecessor_id)),
        )?;
        self.check_event_record(profile, event, payload, originals, &record)?;
        let record = Arc::new(record);
        context
            .records
            .insert(record.id().clone(), Arc::clone(&record));
        Ok(AttemptHistoricalRecordV1 {
            seed: AttemptRecordSeedV1 {
                record,
                lineage: context.records,
            },
            event_digest: event.event_digest.clone(),
            delta: originals.read.delta.clone(),
        })
    }

    fn check_historical_event(
        &self,
        profile: &CurrentProfile,
        event: &StoredEvent,
        payload: &CurrentEventPayload,
        originals: &ResolvedAttemptEventV1,
        historical: &AttemptHistoricalRecordV1,
    ) -> Result<(), Error> {
        if historical.event_digest != event.event_digest
            || historical.delta != originals.read.delta
            || historical.coordinate().sequence != event.sequence
        {
            return Err(invalid(
                "historical Attempt result belongs to another original event",
            ));
        }
        self.check_event_record(profile, event, payload, originals, historical.record())
    }

    fn check_cut(
        &self,
        profile: &CurrentProfile,
        request: &AttemptCurrentRequestV1,
        observed: &AttemptCurrentCutV1,
    ) -> Result<(), Error> {
        require_supported_profile(profile)?;
        if request.project_id() != &self.project.id
            || request.generation_id() != &self.generation_id
        {
            return Err(failure(
                Code::ProjectMismatch,
                "Attempt request identity mismatch",
            ));
        }
        if observed.sequence == 0
            || request.expected() != observed
            || observed.attempt_root != self.root
        {
            return Err(failure(Code::StaleStateRoot, "Attempt request cut changed"));
        }
        if self.pending_saves.contains_key(&request.operation_key())
            || self.retains_operation(request.operation_epoch(), request.operation_id())
        {
            return Err(failure(
                Code::OperationConflict,
                "operation already retained; resolve Exact through the original event",
            ));
        }
        Ok(())
    }

    // Current contribution facts retain identities even when their detailed
    // checkpoint proof has been replaced. Epoch policy owns retired results.
    fn retains_operation(
        &self,
        epoch: keelume_model::OperationEpoch,
        operation: &Sha256Digest,
    ) -> bool {
        self.records.values().any(|record| {
            (record.start_request.operation_epoch == epoch
                && &record.start_request.operation_id == operation)
                || record.contribution_steps.iter().any(|step| {
                    step.coordinate.operation_epoch == epoch
                        && &step.coordinate.operation_id == operation
                })
                || record
                    .controlled_saves
                    .iter()
                    .any(|save| save.operation_epoch() == epoch && save.operation_id() == operation)
                || [
                    record.latest_checkpoint.as_ref(),
                    record.submission.as_ref(),
                ]
                .into_iter()
                .flatten()
                .any(|progress| {
                    progress.request.operation_epoch == epoch
                        && &progress.request.operation_id == operation
                })
                || record.active_review.as_ref().is_some_and(|review| {
                    review.request.operation_epoch == epoch
                        && &review.request.operation_id == operation
                })
                || record.closed_review_cycles.iter().any(|cycle| {
                    (cycle.review.request.operation_epoch == epoch
                        && &cycle.review.request.operation_id == operation)
                        || (cycle.resume.request.operation_epoch == epoch
                            && &cycle.resume.request.operation_id == operation)
                })
                || record.abort.as_ref().is_some_and(|abort| {
                    abort.request.operation_epoch == epoch
                        && &abort.request.operation_id == operation
                })
        })
    }

    fn source_and_dependencies(
        &self,
        request: &AttemptStartRequestV1,
        qualified: &WorkPackageQualifiedApprovalV1,
        original: &WorkPackageResolvedApprovalOriginalV1,
        dependencies: &[WorkPackageQualifiedApprovalV1],
    ) -> Result<AttemptWorkPackageApprovalSourceV1, Error> {
        if qualified.project_id() != &self.project.id
            || qualified.generation_id() != &self.generation_id
            || qualified.approved_ref() != &request.work_package_spec_ref
            || qualified.planning_root() != &request.expected.planning_root
            || qualified.work_package_root() != &request.expected.work_package_root
            || !qualified.in_selected_frontier()
        {
            return Err(failure(
                Code::WorkPackageSpecNotCurrent,
                "WorkPackage is not qualified at Start cut",
            ));
        }
        self.check_dependencies(qualified, dependencies)?;
        AttemptWorkPackageApprovalSourceV1::prepare(qualified, original, request.expected.sequence)
    }

    pub(crate) fn check_dependencies(
        &self,
        qualified: &WorkPackageQualifiedApprovalV1,
        dependencies: &[WorkPackageQualifiedApprovalV1],
    ) -> Result<(), Error> {
        let required = qualified
            .required_upstream_work_package_ids()
            .map_err(|error| failure(Code::UpstreamAuthority, error.to_string()))?;
        if required.len() != dependencies.len() {
            return Err(failure(
                Code::DependencyNotAccepted,
                "required upstream qualification set is incomplete",
            ));
        }
        for (work_package, dependency) in required.iter().zip(dependencies) {
            if &dependency.approved_ref().work_package_id != work_package
                || dependency.project_id() != &self.project.id
                || dependency.generation_id() != &self.generation_id
                || dependency.planning_root() != qualified.planning_root()
                || dependency.work_package_root() != qualified.work_package_root()
            {
                return Err(failure(
                    Code::DependencyNotAccepted,
                    "upstream qualifications do not belong to this cut",
                ));
            }
            let accepted = self
                .current_for_work_package(work_package)
                .filter(|record| record.state() == AttemptState::Accepted)
                .ok_or_else(|| {
                    failure(
                        Code::DependencyNotAccepted,
                        format!("no Accepted Attempt for required upstream {work_package}"),
                    )
                })?;
            self.require_same_approval(accepted, dependency)?;
        }
        Ok(())
    }

    /// Same approval identity, not equality with a historical selection root.
    pub fn require_same_approval(
        &self,
        record: &AttemptCurrentRecordV1,
        qualified: &WorkPackageQualifiedApprovalV1,
    ) -> Result<(), Error> {
        let source = &record.binding().work_package_source;
        if record.project_id() != qualified.project_id()
            || record.generation_id() != qualified.generation_id()
            || &source.approved_ref != qualified.approved_ref()
            || &source.artifact != qualified.artifact_reference()
            || &source.approval_coordinate != qualified.approval_coordinate()
        {
            return Err(failure(
                Code::WorkPackageSpecNotCurrent,
                "current WorkPackage qualification does not name the effective approval",
            ));
        }
        Ok(())
    }

    fn validate_predecessor_original(
        &self,
        request: &AttemptStartRequestV1,
        original: Option<&WorkPackageResolvedApprovalOriginalV1>,
    ) -> Result<(), Error> {
        match (self.predecessor(request)?, original) {
            (None, None) => Ok(()),
            (Some(previous), Some(original)) => previous
                .effective_work_package_approval_original()
                .validate_original(original),
            _ => Err(invalid(
                "continuation requires exactly its effective original",
            )),
        }
    }

    fn validate_start_mode_facts(
        &self,
        request: &AttemptStartRequestV1,
        owners: AttemptStartOwnerFactsV1<'_>,
    ) -> Result<(), Error> {
        self.validate_predecessor_original(request, owners.predecessor_original)?;
        if request.implementation_successor_from.is_none() {
            if owners.ancestry.is_some() || owners.accepted_successor.is_some() {
                return Err(invalid("ordinary Start cannot consume D admission facts"));
            }
            return Ok(());
        }
        let previous = self
            .predecessor(request)?
            .ok_or_else(|| invalid("D predecessor is absent"))?;
        let before = owners
            .predecessor_original
            .ok_or_else(|| invalid("D predecessor original is absent"))?;
        let ancestry = owners
            .ancestry
            .ok_or_else(|| invalid("D Approved ancestry is absent"))?;
        let witness = owners
            .accepted_successor
            .ok_or_else(|| invalid("D Finding admission is absent"))?;
        if previous.work_package_spec_ref() == owners.qualified.approved_ref()
            || !ancestry.matches_originals(before, owners.original)
            || !ancestry.matches_qualified_target(owners.qualified, owners.original)
            || witness.cut != request.expected
            || witness.predecessor_id != *previous.id()
            || witness.predecessor_record_root != *previous.root()
            || witness.predecessor_binding_root != *previous.binding_root()
            || witness.target_qualification_root != *owners.qualified.qualification_root()
            || witness.target_ref != *owners.qualified.approved_ref()
            || witness.findings() != owners.findings
        {
            return Err(failure(
                Code::ContinuationMismatch,
                "D facts differ from the exact Accepted predecessor and qualified target",
            ));
        }
        Ok(())
    }

    pub fn prepare_start(
        &self,
        profile: &CurrentProfile,
        request: AttemptStartRequestV1,
        observed: &AttemptCurrentCutV1,
        owners: AttemptStartOwnerFactsV1<'_>,
        facts: &AttemptStartWorkspaceFactsV1,
    ) -> Result<PreparedAttemptCurrentV1, Error> {
        let command = AttemptCurrentRequestV1::Start(request.clone());
        self.check_cut(profile, &command, observed)?;
        let source = self.source_and_dependencies(
            &request,
            owners.qualified,
            owners.original,
            owners.dependencies,
        )?;
        self.validate_start_mode_facts(&request, owners)?;
        if facts.workspace.binding != request.workspace_binding
            || facts.workset.initial.accepted_head != request.workspace_binding.head
            || facts.workset.final_inventory.accepted_head != request.workspace_binding.head
        {
            return Err(failure(
                Code::WorkspaceIdentityMismatch,
                "Start workspace changed",
            ));
        }
        self.require_distinct_writer(&request.implementer_reference, &request.attempt_id)?;
        let predecessor = self.predecessor(&request)?;
        let baseline = match predecessor {
            Some(record) => record.start_evidence.baseline.clone(),
            None => super::workspace::baseline(&facts.workset.final_inventory)?,
        };
        let target_policy = owners.original.record().candidate().workset_policy.as_ref();
        let workset = facts.workset.workset_with_policy(
            &request.attempt_id,
            predecessor.map(|record| &record.start_evidence.baseline),
            target_policy,
            &request.workspace_binding,
        )?;
        if !workset.tracked_changes.is_empty() {
            return Err(dirty_start(
                &workset.tracked_changes,
                &owners.original.record().candidate().allowed_paths,
            ));
        }
        let mut evidence = AttemptStartEvidenceV1 {
            baseline,
            workset,
            generation_baseline: RecordedCanonicalFactsV1::capture(&facts.generation_baseline)?,
            saved_ancestry_commits: Vec::new(),
            raw_cumulative_paths: Vec::new(),
            predecessor_policy: None,
            cumulative_paths: Vec::new(),
            cumulative_projection: None,
            paths: Vec::new(),
            gitlink_roots: Vec::new(),
        };
        match (predecessor, facts.continuation.as_ref()) {
            (None, None) => {}
            (Some(previous), Some(continuation)) => {
                if continuation.continue_from != *previous.id()
                    || continuation.saved_commits.iter().any(|(_, result)| {
                        *result != super::workspace::AttemptAncestryObservationV1::Ancestor
                    })
                {
                    return Err(failure(
                        Code::ContinuationMismatch,
                        "continuation ancestry failed",
                    ));
                }
                evidence.saved_ancestry_commits = continuation
                    .saved_commits
                    .iter()
                    .map(|(commit, _)| commit.clone())
                    .collect();
                evidence.raw_cumulative_paths =
                    normalized_paths(&continuation.cumulative_changed_paths);
                evidence.cumulative_projection = facts.workset.project_delivery_paths(
                    &request.attempt_id,
                    target_policy,
                    &request.workspace_binding,
                    previous.original_delivery_base(),
                    &evidence.raw_cumulative_paths,
                )?;
                evidence.cumulative_paths = evidence
                    .cumulative_projection
                    .as_ref()
                    .map(AttemptCanonicalProjectionV1::delivery_paths)
                    .unwrap_or_else(|| evidence.raw_cumulative_paths.clone());
                let old_workset = if previous.workset_policy() == target_policy {
                    evidence.workset.clone()
                } else {
                    facts.workset.workset_with_policy(
                        &request.attempt_id,
                        Some(&previous.start_evidence.baseline),
                        previous.workset_policy(),
                        &request.workspace_binding,
                    )?
                };
                let old_projection = if previous.workset_policy() == target_policy {
                    evidence.cumulative_projection.clone()
                } else {
                    facts.workset.project_delivery_paths(
                        &request.attempt_id,
                        previous.workset_policy(),
                        &request.workspace_binding,
                        previous.original_delivery_base(),
                        &evidence.raw_cumulative_paths,
                    )?
                };
                let old_paths = old_projection
                    .as_ref()
                    .map(AttemptCanonicalProjectionV1::delivery_paths)
                    .unwrap_or_else(|| evidence.raw_cumulative_paths.clone());
                let mut expected_paths = evidence.cumulative_paths.clone();
                expected_paths.extend(old_paths.iter().cloned());
                let expected_paths = normalized_paths(&expected_paths);
                if !continuation
                    .paths
                    .iter()
                    .map(|row| &row.path)
                    .eq(expected_paths.iter())
                {
                    return Err(invalid(
                        "continuation path observations do not cover both policies",
                    ));
                }
                evidence.predecessor_policy = Some(AttemptPredecessorPolicyEvidenceV1 {
                    workset: old_workset,
                    cumulative_paths: old_paths,
                    cumulative_projection: old_projection,
                });
                evidence.paths = continuation
                    .paths
                    .iter()
                    .map(|path| {
                        let inventory = &facts.workset.final_inventory;
                        let class = if inventory.tracked.contains_key(&path.path) {
                            Some(PathClass::Tracked)
                        } else if inventory.untracked.contains(&path.path) {
                            Some(PathClass::Untracked)
                        } else if inventory.ignored.contains(&path.path) {
                            Some(PathClass::Ignored)
                        } else {
                            None
                        };
                        RecordedPathV1 {
                            path: path.path.clone(),
                            class,
                            initial: RecordedPathKindV1::capture(path.initial),
                            currently_ignored: path.currently_ignored,
                            boundary: RecordedPathKindV1::capture(path.boundary),
                        }
                    })
                    .collect();
                evidence.gitlink_roots = facts
                    .workset
                    .final_inventory
                    .gitlinks
                    .iter()
                    .cloned()
                    .collect();
            }
            _ => {
                return Err(failure(
                    Code::ContinuationMismatch,
                    "continuation observations differ",
                ));
            }
        }
        let mut binding = AttemptCurrentBindingV1 {
            sequence: 1,
            introduced_at: start_coordinate(&request)?,
            previous_binding_root: None,
            work_package_source: source,
            allowed_paths: normalized_paths(&owners.original.record().candidate().allowed_paths),
            workset_policy: target_policy.cloned(),
            workspace: super::workspace::workspace_receipt(&facts.workspace, &request.attempt_id)?,
            continuation: None,
            root: Sha256Digest::zero(),
        };
        binding.root = rooted(&binding, "root", "keelume.attempt.binding.v2")?;
        let record = self.reduce_start(
            request,
            binding,
            evidence,
            owners.findings.clone(),
            owners.original.record().participant_basis().clone(),
            RepositoryCheck::Admission,
        )?;
        self.stage(command, record)
    }

    pub fn prepare_abort(
        &self,
        profile: &CurrentProfile,
        request: AttemptAbortRequestV1,
        observed: &AttemptCurrentCutV1,
        workspace: Option<&CapsuleWorkspaceFactsV1>,
    ) -> Result<PreparedAttemptCurrentV1, Error> {
        let command = AttemptCurrentRequestV1::Abort(request.clone());
        self.check_cut(profile, &command, observed)?;
        // Enforce current admission before withdrawal. Historical replay still
        // validates previously recorded assignments under their original rules.
        if let Some(assignment) = &request.assignment
            && self.assignable_saved_head(&request.attempt_id) != Some(&assignment.saved_commit)
        {
            return Err(failure(
                Code::IllegalTransition,
                "receiver assignment needs a saved candidate or checkpoint covering the latest required ancestry",
            ));
        }
        let workspace = workspace
            .map(|facts| super::workspace::workspace_receipt(facts, &request.attempt_id))
            .transpose()?;
        let record = self.reduce_abort(request, workspace)?;
        self.stage(command, record)
    }

    fn predecessor(
        &self,
        request: &AttemptStartRequestV1,
    ) -> Result<Option<&AttemptCurrentRecordV1>, Error> {
        match (
            self.current_for_work_package(&request.work_package_spec_ref.work_package_id),
            request.continue_from.as_ref(),
            request.implementation_successor_from.as_ref(),
        ) {
            (None, None, None) => Ok(None),
            (Some(previous), Some(requested), None)
                if previous.state == AttemptState::Aborted
                    && previous.id() == &requested.predecessor_id
                    && previous.root() == &requested.predecessor_record_root =>
            {
                Ok(Some(previous))
            }
            (Some(previous), None, Some(requested))
                if previous.state == AttemptState::Accepted
                    && previous.id() == &requested.predecessor_id
                    && previous.root() == &requested.predecessor_record_root =>
            {
                Ok(Some(previous))
            }
            (Some(previous), None, None) if previous.state == AttemptState::Aborted => {
                Err(failure(
                    Code::ContinuationRequired,
                    "the latest Aborted Attempt must be continued explicitly",
                ))
            }
            _ => Err(failure(
                Code::ContinuationMismatch,
                "Start mode does not name its unique current predecessor",
            )),
        }
    }

    fn reduce_start(
        &self,
        request: AttemptStartRequestV1,
        binding: AttemptCurrentBindingV1,
        evidence: AttemptStartEvidenceV1,
        findings: AttemptFindingFactsV1,
        work_package_participants: DeclaredParticipantBasisV1,
        check: RepositoryCheck,
    ) -> Result<AttemptCurrentRecordV1, Error> {
        if self.records.contains_key(&request.attempt_id)
            || request.actor_reference != request.implementer_reference
            || request.action != AttemptCurrentActionV1::Start
        {
            return Err(failure(
                Code::IllegalTransition,
                "invalid Start identity/actor",
            ));
        }
        let predecessor = self.predecessor(&request)?;
        let mut lineage_attempt_ids = predecessor
            .map(|record| record.lineage_attempt_ids.clone())
            .unwrap_or_default();
        lineage_attempt_ids.push(request.attempt_id.clone());
        let mut saved_candidates = predecessor
            .map(|record| record.saved_candidates.clone())
            .unwrap_or_default();
        if let Some(fixed) = predecessor.and_then(|record| record.current_candidate.as_ref()) {
            saved_candidates.push(AttemptSavedCandidateV1 {
                candidate_root: fixed.root.clone(),
                commit: fixed.commit.clone(),
            });
        }

        let starting_participants = predecessor
            .map(|record| record.participant_basis.clone())
            .unwrap_or_else(|| work_package_participants.clone());
        let mut record = AttemptCurrentRecordV1 {
            last_coordinate: start_coordinate(&request)?,
            start_request: request,
            start_evidence: evidence,
            start_findings: findings,
            state: AttemptState::InProgress,
            lineage_attempt_ids,
            bindings: vec![binding],
            participant_basis: starting_participants.clone(),
            work_package_participants,
            starting_participants,
            saved_candidates,
            controlled_saves: Vec::new(),
            contribution_steps: Vec::new(),
            latest_checkpoint: None,
            submission: None,
            current_candidate: None,
            active_review: None,
            closed_review_cycles: Vec::new(),
            abort: None,
            root: Sha256Digest::zero(),
        };
        record.participant_basis = DeclaredParticipantBasisV1::extend(
            self.generation_id.clone(),
            Some(&record.starting_participants),
            participant_content_root(&record)?,
            start_contributions(&record),
        )
        .map_err(invalid)?;
        record.root = rooted(&record, "root", "keelume.attempt.record.v1")?;
        self.validate_record(&record)?;
        self.validate_lineage(&record, check)?;
        for id in self.current_by_work_package.values() {
            if let Some(active) = self.record(id)
                && active.state == AttemptState::InProgress
            {
                check.check_scope_pair(active, &record)?;
            }
        }
        Ok(record)
    }

    /// Each contributing operation acquired a HEAD containing all previously
    /// required commits. Only the newest such HEAD can cover the entire lineage.
    fn assignable_saved_head(&self, attempt: &AttemptId) -> Option<&GitCommitId> {
        let record = self.record(attempt)?;
        let saved = &record.saved_candidates.last()?.commit;
        let (owner, step) = record.lineage_attempt_ids.iter().rev().find_map(|id| {
            let owner = self.record(id)?;
            Some((owner, owner.contribution_steps.last()?))
        })?;
        let head = match step.action {
            AttemptCurrentActionV1::Save | AttemptCurrentActionV1::Checkpoint => {
                &step.saved_candidate.as_ref()?.commit
            }
            AttemptCurrentActionV1::Continue => {
                super::workspace::head_commit(&owner.binding().workspace.binding.head)
            }
            AttemptCurrentActionV1::Submit => {
                &owner
                    .submission_for_coordinate(&step.coordinate)?
                    .workset
                    .head
            }
            _ => return None,
        };
        (head == saved).then_some(saved)
    }

    fn withdrawal_allowed(
        record: &AttemptCurrentRecordV1,
        request: &AttemptAbortRequestV1,
    ) -> bool {
        let outgoing = record.implementer_reference();
        let Some(assignment) = &request.assignment else {
            return &request.actor_reference == outgoing;
        };
        let delegate = record
            .start_request
            .handoff
            .as_ref()
            .and_then(|h| h.recovery_appointment.as_ref());
        let authorized = &request.actor_reference == outgoing
            || (request.mode == AttemptAbortModeV1::CanonicalOnlyRecovery
                && delegate.is_some_and(|a| a.delegate_reference == request.actor_reference));
        // A dirty working tree or an asserted commit can never be handed out
        // as acquired work. The receiver must open a genuinely recorded HEAD.
        let saved = record
            .saved_candidates
            .last()
            .is_some_and(|c| c.commit == assignment.saved_commit)
            || record
                .latest_checkpoint()
                .is_some_and(|p| p.workset().head == assignment.saved_commit);
        authorized
            && saved
            && &assignment.receiver_reference != outgoing
            && record.state() == AttemptState::InProgress
    }

    fn reduce_abort(
        &self,
        request: AttemptAbortRequestV1,
        workspace: Option<AttemptWorkspaceReceiptV1>,
    ) -> Result<AttemptCurrentRecordV1, Error> {
        let previous = self
            .record(&request.attempt_id)
            .ok_or_else(|| failure(Code::IllegalTransition, "Abort Attempt is missing"))?;
        if !(previous.state == AttemptState::InProgress
            || (request.mode == AttemptAbortModeV1::CanonicalOnlyRecovery
                && matches!(
                    previous.state,
                    AttemptState::ReviewPending | AttemptState::ChangesRequested
                )))
            || previous.root != request.expected_record_root
            || !Self::withdrawal_allowed(previous, &request)
            || request.action != AttemptCurrentActionV1::Abort
            || self
                .current_for_work_package(previous.work_package_id())
                .map(|record| record.id())
                != Some(previous.id())
        {
            return Err(failure(
                Code::IllegalTransition,
                "Abort target/actor/root differs",
            ));
        }
        validate_abort_workspace(previous, &request, workspace.as_ref())?;
        let mut next = previous.clone();
        next.state = AttemptState::Aborted;
        next.last_coordinate = AttemptCurrentCoordinateV1 {
            operation_id: request.operation_id.clone(),
            operation_epoch: request.operation_epoch,
            sequence: request
                .expected
                .sequence
                .checked_add(1)
                .ok_or_else(|| invalid("Abort sequence overflow"))?,
        };
        if next.last_coordinate.sequence <= previous.last_coordinate.sequence {
            return Err(invalid("Abort does not follow its Attempt"));
        }
        next.abort = Some(AttemptAbortRecordV1 {
            request,
            workspace,
            previous_last_coordinate: previous.last_coordinate.clone(),
            previous_state: previous.state,
        });
        next.root = rooted(&next, "root", "keelume.attempt.record.v1")?;
        self.validate_record(&next)?;
        Ok(next)
    }

    fn validate_record(&self, record: &AttemptCurrentRecordV1) -> Result<(), Error> {
        if record.project_id() != &self.project.id
            || record.generation_id() != &self.generation_id
            || record.bindings.is_empty()
            || record.start_request.protocol != keelume_model::NG_PROTOCOL
            || record.start_request.schema_version
                != (if record.start_request.handoff.is_some() {
                    4
                } else {
                    3
                })
            || record.start_request.action != AttemptCurrentActionV1::Start
            || record.start_request.actor_reference != record.start_request.implementer_reference
        {
            return Err(invalid("unsupported or inconsistent Attempt record"));
        }
        let request = &record.start_request;
        let binding = &record.bindings[0];
        let source = &binding.work_package_source;
        source.validate()?;
        if binding.sequence != 1
            || binding.previous_binding_root.is_some()
            || binding.continuation.is_some()
            || binding.introduced_at != start_coordinate(request)?
            || source.source_cut != request.expected.sequence
            || source.project_id != request.project_id
            || source.generation_id != request.generation_id
            || source.approved_ref != request.work_package_spec_ref
            || source.planning_root != request.expected.planning_root
            || source.work_package_root != request.expected.work_package_root
            || binding.workspace.binding != request.workspace_binding
            || request.workspace_binding.project_id != request.project_id
            || !ordered(&binding.allowed_paths)
            || rooted(binding, "root", "keelume.attempt.binding.v2")? != binding.root
            || roots::workspace_receipt_root(&binding.workspace)? != binding.workspace.root
        {
            return Err(invalid("invalid initial Attempt binding"));
        }
        validate_start_evidence(record)?;
        check_findings(record)?;
        if record.work_package_participants.generation_id() != &self.generation_id
            || record.work_package_participants.root()
                != &source.work_package_participant_basis_root
        {
            return Err(invalid("target WorkPackage participant basis differs"));
        }
        continuation::validate_bindings(record)?;
        let (progress_coordinate, progress_state) = progress::validate_current_progress(record)?;
        match (&record.abort, record.state) {
            (
                None,
                AttemptState::InProgress
                | AttemptState::ReviewPending
                | AttemptState::ChangesRequested
                | AttemptState::Accepted,
            ) => {
                if record.last_coordinate != progress_coordinate || record.state != progress_state {
                    return Err(invalid(
                        "Attempt state/coordinate differs from its latest action",
                    ));
                }
            }
            (Some(abort), AttemptState::Aborted) => {
                let abort_request = &abort.request;
                if abort_request.protocol != keelume_model::NG_PROTOCOL
                    || abort_request.schema_version
                        != (if abort_request.assignment.is_some() {
                            3
                        } else {
                            2
                        })
                    || abort_request.action != AttemptCurrentActionV1::Abort
                    || abort_request.project_id != request.project_id
                    || abort_request.generation_id != request.generation_id
                    || abort_request.attempt_id != request.attempt_id
                    || record.last_coordinate.operation_epoch != abort_request.operation_epoch
                    || record.last_coordinate.operation_id != abort_request.operation_id
                    || record.last_coordinate.sequence
                        != abort_request
                            .expected
                            .sequence
                            .checked_add(1)
                            .ok_or_else(|| invalid("Abort sequence overflow"))?
                    || abort_request.expected.sequence < binding.introduced_at.sequence
                    || abort.previous_last_coordinate.sequence < binding.introduced_at.sequence
                    || abort.previous_last_coordinate.sequence > abort_request.expected.sequence
                {
                    return Err(invalid("invalid retained Abort"));
                }
                let mut before = record.clone();
                before.abort = None;
                before.state = abort.previous_state;
                before.last_coordinate = abort.previous_last_coordinate.clone();
                before.root = rooted(&before, "root", "keelume.attempt.record.v1")?;
                if before.root != abort_request.expected_record_root
                    || !Self::withdrawal_allowed(&before, abort_request)
                {
                    return Err(invalid("Abort predecessor root mismatch"));
                }
                if !(before.state == AttemptState::InProgress
                    || (abort_request.mode == AttemptAbortModeV1::CanonicalOnlyRecovery
                        && matches!(
                            before.state,
                            AttemptState::ReviewPending | AttemptState::ChangesRequested
                        )))
                {
                    return Err(invalid("Abort predecessor state is not abortable"));
                }
                // Recheck the reconstructed current record, not just its hash.
                // There is one Abort at most; `before.abort` is already None.
                self.validate_record(&before)?;
                validate_abort_workspace(&before, abort_request, abort.workspace.as_ref())?;
            }
            _ => return Err(invalid("Attempt state has no delivered producer")),
        }
        if rooted(record, "root", "keelume.attempt.record.v1")? != record.root {
            return Err(invalid("Attempt record root mismatch"));
        }
        Ok(())
    }

    fn validate_lineage(
        &self,
        record: &AttemptCurrentRecordV1,
        check: RepositoryCheck,
    ) -> Result<(), Error> {
        let predecessor = self.predecessor(&record.start_request)?;
        match predecessor {
            None => {
                if record.lineage_attempt_ids != vec![record.id().clone()]
                    || record.starting_participants.root()
                        != &record.bindings[0]
                            .work_package_source
                            .work_package_participant_basis_root
                    || record.starting_participants != record.work_package_participants
                    || record.original_delivery_base()
                        != &record.start_request.workspace_binding.base_commit
                    || record.original_delivery_base()
                        != super::workspace::head_commit(
                            &record.start_request.workspace_binding.head,
                        )
                    || !record.start_evidence.saved_ancestry_commits.is_empty()
                    || !record.start_evidence.raw_cumulative_paths.is_empty()
                    || record.start_evidence.predecessor_policy.is_some()
                    || !record.start_evidence.cumulative_paths.is_empty()
                    || record.start_evidence.cumulative_projection.is_some()
                    || !record.start_evidence.paths.is_empty()
                    || !record.start_evidence.gitlink_roots.is_empty()
                    || record.start_evidence.baseline.accepted_head
                        != record.start_request.workspace_binding.head
                    || record.saved_candidates.len()
                        != record
                            .contribution_steps
                            .iter()
                            .filter(|s| s.saved_candidate.is_some())
                            .count()
                {
                    return Err(failure(
                        Code::ContinuationMismatch,
                        "invalid initial lineage",
                    ));
                }
            }
            Some(previous) => {
                let mut lineage = previous.lineage_attempt_ids.clone();
                lineage.push(record.id().clone());
                let required_commits = previous.required_ancestry_commits();
                let mut inherited_saved = previous.saved_candidates.clone();
                if let Some(fixed) = &previous.current_candidate {
                    inherited_saved.push(AttemptSavedCandidateV1 {
                        candidate_root: fixed.root.clone(),
                        commit: fixed.commit.clone(),
                    });
                }
                let withdrawal = previous.abort.as_ref().and_then(|a| {
                    a.request
                        .assignment
                        .as_ref()
                        .map(|grant| (&a.request, grant))
                });
                let selected = record
                    .start_request
                    .handoff
                    .as_ref()
                    .and_then(|h| h.withdrawal_operation_id.as_ref());
                let transferred = match (withdrawal, selected) {
                    (Some((abort, grant)), Some(op))
                        if record.start_request.continue_from.is_some()
                            && op == &abort.operation_id
                            && record.implementer_reference() == &grant.receiver_reference
                            && super::workspace::head_commit(
                                &record.start_request.workspace_binding.head,
                            ) == &grant.saved_commit
                            && super::workspace::same_handoff_repository(
                                check,
                                previous.workspace(),
                                &record.bindings[0].workspace,
                            )
                            && record.start_request.work_package_spec_ref()
                                == previous.work_package_spec_ref() =>
                    {
                        true
                    }
                    (None, None) => false,
                    _ => {
                        return Err(failure(
                            Code::ContinuationMismatch,
                            "receiver, saved HEAD, work or original withdrawal differ",
                        ));
                    }
                };
                if record.lineage_attempt_ids != lineage
                    || record.original_delivery_base() != previous.original_delivery_base()
                    || (record.start_request.continue_from.is_some()
                        && !transferred
                        && record.implementer_reference() != previous.implementer_reference())
                    || record.work_package_id() != previous.work_package_id()
                    || (record.start_request.continue_from.is_some()
                        && record.start_findings.binding_root.as_ref()
                            != Some(previous.binding_root()))
                    || record.start_evidence.baseline != previous.start_evidence.baseline
                    || !record.saved_candidates.starts_with(&inherited_saved)
                    || record.saved_candidates.len()
                        != inherited_saved.len()
                            + record
                                .contribution_steps
                                .iter()
                                .filter(|s| s.saved_candidate.is_some())
                                .count()
                    || record.starting_participants != previous.participant_basis
                    || record.start_evidence.saved_ancestry_commits != required_commits
                    || previous.last_coordinate.sequence
                        >= record.bindings[0].introduced_at.sequence
                {
                    return Err(failure(
                        Code::ContinuationMismatch,
                        "continuation discarded its predecessor",
                    ));
                }
                let observed = workspace_observation(record.workspace());
                if record.start_request.continue_from.is_some()
                    && !transferred
                    && super::workspace::workspace_identity_difference(
                        previous.workspace(),
                        &observed,
                    )
                    .is_some()
                {
                    return Err(failure(
                        Code::WorkspaceIdentityMismatch,
                        "continue_from changed workspace identity",
                    ));
                }
                super::workspace::require_clean_workset(
                    &record.start_evidence.workset,
                    record.id(),
                )?;
                let old = record
                    .start_evidence
                    .predecessor_policy
                    .as_ref()
                    .ok_or_else(|| invalid("continuation lacks predecessor policy evidence"))?;
                validate_workset(record, &old.workset, previous.workset_policy())?;
                super::workspace::require_clean_workset(&old.workset, record.id())?;
                validate_projection(
                    record,
                    previous.workset_policy(),
                    &old.cumulative_paths,
                    old.cumulative_projection.as_ref(),
                )?;
                authorize_recorded_paths(record, previous.allowed_paths(), &old.cumulative_paths)?;
            }
        }
        Ok(())
    }

    fn stage(
        &self,
        request: AttemptCurrentRequestV1,
        record: AttemptCurrentRecordV1,
    ) -> Result<PreparedAttemptCurrentV1, Error> {
        let request_fingerprint = request.fingerprint()?;
        let previous = match &request {
            AttemptCurrentRequestV1::Start(start) => self.predecessor(start)?,
            _ => self.record(request.attempt_id()),
        };
        let (delta, contents, originals) = wire::stage_transition(&request, &record, previous)?;
        let mut next = self.clone();
        next.current_by_work_package
            .insert(record.work_package_id().clone(), record.id().clone());
        next.records
            .insert(record.id().clone(), Arc::new(record.clone()));
        if matches!(request, AttemptCurrentRequestV1::Save(_)) {
            next.pending_saves
                .remove(&request.operation_key())
                .ok_or_else(|| invalid("Saved final has no pending operation"))?;
        }
        next.root = next.compute_root()?;
        let first_result = attempt_result(&request, &record, &next.root)?;
        Ok(PreparedAttemptCurrentV1 {
            next,
            request,
            delta,
            first_result,
            request_fingerprint,
            contents,
            originals,
        })
    }

    /// Replays only against the complete actual prefix roots. Start requires
    /// qualification/originals produced at that prefix, never from stored source.
    pub fn apply_current_event(
        &self,
        profile: &CurrentProfile,
        event: &StoredEvent,
        payload: &CurrentEventPayload,
        originals: &ResolvedAttemptEventV1,
        before_roots: &[OwnerRoot],
        authority: Option<AttemptReplayOwnerFactsV1<'_>>,
    ) -> Result<Self, Error> {
        require_supported_profile(profile)?;
        payload
            .validate()
            .map_err(|error| invalid(error.to_string()))?;
        payload
            .validate_against(profile, Some(before_roots))
            .map_err(|error| invalid(error.to_string()))?;
        if payload.deltas.len() != 1
            || payload.deltas[0].owner != CurrentOwner::Attempt
            || payload.deltas[0].delta_version != Self::SUPPORTED_CURRENT_VERSION
        {
            return Err(invalid("unexpected Attempt event delta set/version"));
        }
        let decoded = AttemptEventReadV1::from_payload(profile, payload)?;
        if decoded.delta != originals.read.delta {
            return Err(invalid("Attempt originals belong to another event"));
        }
        let request = originals.request.clone();
        let previous = self.transition_predecessor(originals)?;
        let supplied = wire::transition(originals, previous)?;
        let previous_digest = event
            .previous_digest
            .clone()
            .ok_or_else(|| invalid("Attempt event lacks its initialized predecessor"))?;
        let sequence = event
            .sequence
            .checked_sub(1)
            .ok_or_else(|| invalid("Attempt event sequence underflow"))?;
        let observed =
            AttemptCurrentCutV1::from_roots(profile, sequence, previous_digest, before_roots)?;
        match (&request, &supplied) {
            (AttemptCurrentRequestV1::Save(request), AttemptTransitionFactsV1::Save(saved)) => {
                self.check_save_final_cut(profile, request, saved, &observed, before_roots)?
            }
            _ => self.check_cut(profile, &request, &observed)?,
        }
        if event.schema_version != 1
            || event.protocol != keelume_model::NG_PROTOCOL
            || event.generation_id != self.generation_id
            || payload.operation_address
                != keelume_model::event::OperationAddress::Public(request.operation_key())
            || &event.operation_id != request.operation_id()
            || &event.actor != request.actor_reference()
            || event.action.as_str() != request.event_action()
            || event.subjects
                != vec![ObjectRef::Attempt {
                    attempt_id: request.attempt_id().clone(),
                }]
            || !event.artifacts.is_empty()
            || payload.route.as_str() != request.route()
            || payload.request_fingerprint != request.fingerprint()?
        {
            return Err(invalid("Attempt event header/request mismatch"));
        }

        let rebuilt = match (request.clone(), supplied) {
            (
                AttemptCurrentRequestV1::Start(start),
                AttemptTransitionFactsV1::Start(
                    binding,
                    evidence,
                    findings,
                    work_package_participants,
                ),
            ) => {
                let Some(AttemptReplayOwnerFactsV1::Start(owners)) = authority else {
                    return Err(invalid("Start replay lacks original-cut owner facts"));
                };
                let source = self.source_and_dependencies(
                    &start,
                    owners.qualified,
                    owners.original,
                    owners.dependencies,
                )?;
                self.validate_start_mode_facts(&start, owners)?;
                if binding.work_package_source != source
                    || binding.allowed_paths
                        != normalized_paths(&owners.original.record().candidate().allowed_paths)
                    || binding.workset_policy != owners.original.record().candidate().workset_policy
                    || &findings != owners.findings
                    || &work_package_participants != owners.original.record().participant_basis()
                {
                    return Err(invalid(
                        "Start replay differs from original-cut owner facts",
                    ));
                }
                self.reduce_start(
                    start,
                    binding,
                    evidence,
                    findings,
                    work_package_participants,
                    RepositoryCheck::Recorded,
                )?
            }
            (AttemptCurrentRequestV1::Save(request), AttemptTransitionFactsV1::Save(saved)) => {
                if authority.is_some() {
                    return Err(invalid(
                        "Saved final uses its checked pending intent, not newly qualified owner facts",
                    ));
                }
                saved.check_request(&request)?;
                self.reduce_save(saved)?
            }
            (
                AttemptCurrentRequestV1::Abort(request),
                AttemptTransitionFactsV1::Abort(workspace),
            ) => {
                if authority.is_some() {
                    return Err(invalid(
                        "Abort does not consume WorkPackage/Finding admission",
                    ));
                }
                self.reduce_abort(request, workspace)?
            }
            (
                AttemptCurrentRequestV1::Progress(request),
                AttemptTransitionFactsV1::Continue(binding),
            ) => {
                let Some(AttemptReplayOwnerFactsV1::Continue(owners)) = authority else {
                    return Err(invalid("Continue replay lacks original-cut owner facts"));
                };
                self.replay_continue(&request, &binding, owners)?
            }
            (
                AttemptCurrentRequestV1::Progress(request),
                AttemptTransitionFactsV1::Progress(progress),
            ) => {
                let Some(AttemptReplayOwnerFactsV1::Progress(owners)) = authority else {
                    return Err(invalid("progress replay lacks original-cut owner facts"));
                };
                let previous = self.progress_subject(&request)?;
                let source = self.progress_source(previous, &request.expected, owners)?;
                if progress.work_package_source != source || &progress.findings != owners.findings {
                    return Err(invalid("progress differs from original-cut facts"));
                }
                self.reduce_progress(progress)?
            }
            (
                AttemptCurrentRequestV1::Review(request),
                AttemptTransitionFactsV1::Review(review),
            ) => {
                let Some(AttemptReplayOwnerFactsV1::Review(owners)) = authority else {
                    return Err(invalid("Review replay lacks original-cut owner facts"));
                };
                let previous = self
                    .record(&request.attempt_id)
                    .ok_or_else(|| invalid("Review replay Attempt is absent"))?;
                let time = review
                    .evidence
                    .as_ref()
                    .map(|receipt| {
                        receipt.evaluation.as_value()["evaluation_time_ms"]
                            .as_u64()
                            .ok_or_else(|| invalid("Review evidence time is absent"))
                    })
                    .transpose()?
                    .unwrap_or(0);
                let (source, evidence) = self.review_owner_facts(
                    previous,
                    &request,
                    &observed,
                    before_roots,
                    owners,
                    time,
                )?;
                if source != review.work_package_source
                    || owners.current.findings != &review.findings
                    || evidence != review.evidence
                {
                    return Err(invalid(
                        "Review differs from original-cut policy and observations",
                    ));
                }
                self.reduce_review(review)?
            }
            (
                AttemptCurrentRequestV1::Resume(request),
                AttemptTransitionFactsV1::Resume(resume),
            ) => {
                let Some(AttemptReplayOwnerFactsV1::Resume(owners)) = authority else {
                    return Err(invalid("Resume replay lacks original-cut owner facts"));
                };
                let previous = self
                    .record(&request.attempt_id)
                    .ok_or_else(|| invalid("Resume replay Attempt is absent"))?;
                if self.progress_source(previous, &observed, owners)? != resume.work_package_source
                    || owners.findings != &resume.findings
                {
                    return Err(invalid("Resume differs from original-cut owner facts"));
                }
                self.reduce_resume(resume, RepositoryCheck::Recorded)?
            }
            _ => return Err(invalid("Attempt transition variant differs from request")),
        };
        self.check_event_record(profile, event, payload, originals, &rebuilt)?;
        let prepared = self.stage(request, rebuilt)?;
        let mut after_roots = before_roots.to_vec();
        let after_attempt = after_roots
            .iter_mut()
            .find(|row| row.owner == CurrentOwner::Attempt)
            .ok_or_else(|| invalid("missing Attempt root"))?;
        after_attempt.root = prepared.next.root.clone();
        if payload.after_roots != after_roots
            || payload.deltas[0] != prepared.delta
            || payload.first_result != prepared.first_result
            || payload.request_fingerprint != prepared.request_fingerprint
        {
            return Err(invalid(
                "Attempt event outcome differs from the owner reducer",
            ));
        }
        Ok(prepared.next)
    }
}

fn attempt_root(roots: &[OwnerRoot]) -> Result<&Sha256Digest, Error> {
    roots
        .iter()
        .find(|row| row.owner == CurrentOwner::Attempt)
        .map(|row| &row.root)
        .ok_or_else(|| invalid("missing Attempt root"))
}

fn attempt_result(
    request: &AttemptCurrentRequestV1,
    record: &AttemptCurrentRecordV1,
    root: &Sha256Digest,
) -> Result<CanonicalPayload, Error> {
    let mut result = json!({
        "protocol":keelume_model::NG_PROTOCOL,"schema_version":1,"action":request.action(),
        "operation_epoch":request.operation_epoch(),"operation_id":request.operation_id(),"attempt_id":record.id(),"state":record.state,
        "record_root":record.root,"binding_root":record.binding_root(),"attempt_root":root,
    });
    if let AttemptCurrentRequestV1::Save(_) = request {
        result["saved_candidate"] = value(
            &record
                .controlled_saves
                .last()
                .ok_or_else(|| invalid("Save result lacks its candidate"))?
                .candidate_ref(),
        )?;
        result["ordinary_write_authorized"] = json!(false);
    }
    CanonicalPayload::from_value(result).map_err(|error| invalid(error.to_string()))
}

pub(super) fn start_coordinate(
    request: &AttemptStartRequestV1,
) -> Result<AttemptCurrentCoordinateV1, Error> {
    Ok(AttemptCurrentCoordinateV1 {
        operation_id: request.operation_id.clone(),
        operation_epoch: request.operation_epoch,
        sequence: request
            .expected
            .sequence
            .checked_add(1)
            .ok_or_else(|| invalid("Start sequence overflow"))?,
    })
}

fn implementer_contribution(request: &AttemptStartRequestV1) -> DeclaredContributionV1 {
    DeclaredContributionV1 {
        declared_reference: request.implementer_reference.clone(),
        role: DeclaredContributionRoleV1::Implementer,
        source_operation_epoch: request.operation_epoch,
        source_operation_id: request.operation_id.clone(),
        target: DeclaredContributionTargetV1::Attempt {
            attempt_id: request.attempt_id.clone(),
        },
    }
}

fn start_contributions(record: &AttemptCurrentRecordV1) -> Vec<DeclaredContributionV1> {
    let mut additions = record.work_package_participants.participants().to_vec();
    additions.push(implementer_contribution(&record.start_request));
    additions
}

fn participant_content_root(record: &AttemptCurrentRecordV1) -> Result<Sha256Digest, Error> {
    roots::digest(&json!({
        "domain": "keelume.attempt.start-content.v1",
        "request": record.start_request,
        "binding_root": record.bindings[0].root,
        "evidence": record.start_evidence,
        "findings": record.start_findings,
        "starting_participant_root": record.starting_participants.root(),
        "target_work_package_participant_root": record.work_package_participants.root(),
        "lineage_attempt_ids": record.lineage_attempt_ids,
    }))
}

fn check_findings(record: &AttemptCurrentRecordV1) -> Result<(), Error> {
    let facts = &record.start_findings;
    let source = &record.bindings[0].work_package_source;
    let (attempt_id, binding_root, action) = match &record.start_request.continue_from {
        Some(predecessor) => (
            Some(&predecessor.predecessor_id),
            facts.binding_root.as_ref(),
            AttemptFindingActionV1::Continue,
        ),
        None => (None, None, AttemptFindingActionV1::Start),
    };
    if facts.schema_version != 2
        || facts.project_id != *record.project_id()
        || facts.generation_id != *record.generation_id()
        || facts.work_package_id != *record.work_package_id()
        || facts.finding_root != record.start_request.expected.finding_root
        || facts.work_package_qualification_root != source.qualification_root
        || facts.attempt_id.as_ref() != attempt_id
        || (action == AttemptFindingActionV1::Start && facts.binding_root.is_some())
        || (action == AttemptFindingActionV1::Continue && binding_root.is_none())
        || !facts
            .applicable
            .windows(2)
            .all(|pair| pair[0].finding_id < pair[1].finding_id)
        || facts.applicable.iter().any(|finding| {
            !ordered(&finding.blocked_actions) || finding.blocked_actions.contains(&action)
        })
    {
        return Err(failure(
            Code::UpstreamAuthority,
            "Finding facts block or mismatch Start",
        ));
    }
    Ok(())
}

fn validate_workset(
    record: &AttemptCurrentRecordV1,
    workset: &AttemptWorksetV1,
    policy: Option<&keelume_model::WorksetPolicyV1>,
) -> Result<(), Error> {
    if roots::workset_root(workset)? != workset.root
        || workset.attempt_id != *record.id()
        || workset.workset_policy.as_ref() != policy
        || &workset.head
            != super::workspace::head_commit(&record.start_request.workspace_binding.head)
        || !workset.tracked_changes.is_empty()
        || !ordered(&workset.untracked_added)
        || !ordered(&workset.ignored_added)
    {
        return Err(invalid("invalid Start workset"));
    }
    Ok(())
}

fn validate_projection(
    record: &AttemptCurrentRecordV1,
    policy: Option<&keelume_model::WorksetPolicyV1>,
    paths: &[RepoRelativePath],
    projection: Option<&AttemptCanonicalProjectionV1>,
) -> Result<(), Error> {
    let evidence = &record.start_evidence;
    if !ordered(paths) {
        return Err(invalid("cumulative paths are not ordered and unique"));
    }
    match (
        projection,
        policy.and_then(|policy| policy.canonical_projection),
    ) {
        (Some(projection), Some(version)) => {
            if projection.version != version
                || projection.source != evidence.generation_baseline.source
                || projection.raw_changed_paths != evidence.raw_cumulative_paths
                || !projection.validate(
                    record.original_delivery_base(),
                    &evidence.workset.head,
                    paths,
                )
            {
                return Err(invalid(
                    "continuation projection differs from its original range/cut",
                ));
            }
        }
        (None, version) => {
            if paths != evidence.raw_cumulative_paths.as_slice()
                || (record.start_request.predecessor().is_some() && version.is_some())
            {
                return Err(invalid(
                    "continuation lacks its exact cumulative projection",
                ));
            }
        }
        _ => return Err(invalid("projection has no declared policy")),
    }
    Ok(())
}

fn validate_start_evidence(record: &AttemptCurrentRecordV1) -> Result<(), Error> {
    let evidence = &record.start_evidence;
    let binding = &record.bindings[0];
    let request = &record.start_request;
    validate_workset(record, &evidence.workset, binding.workset_policy.as_ref())?;
    if roots::baseline_inventory_root(&evidence.baseline)? != evidence.baseline.root
        || !ordered(&evidence.saved_ancestry_commits)
        || !ordered(&evidence.raw_cumulative_paths)
        || !ordered(&evidence.gitlink_roots)
    {
        return Err(invalid("invalid Start baseline/range"));
    }
    let canonical = &evidence.generation_baseline;
    if !canonical.source.matches_project(record.project_id())
        || canonical.source.sequence() != request.expected.sequence
        || canonical.source.event_digest() != Some(&request.expected.event_digest)
    {
        return Err(invalid(
            "saved-generation observations belong to another cut",
        ));
    }
    canonical.validate(record.generation_id(), &request.workspace_binding)?;
    validate_projection(
        record,
        binding.workset_policy.as_ref(),
        &evidence.cumulative_paths,
        evidence.cumulative_projection.as_ref(),
    )?;
    let mut needed = evidence.cumulative_paths.clone();
    if let Some(old) = &evidence.predecessor_policy {
        needed.extend(old.cumulative_paths.iter().cloned());
    }
    let needed = normalized_paths(&needed);
    if !evidence.paths.iter().map(|row| &row.path).eq(needed.iter()) {
        return Err(invalid(
            "recorded path facts do not exactly cover both policy projections",
        ));
    }
    authorize_recorded_paths(record, &binding.allowed_paths, &evidence.cumulative_paths)
}

fn authorize_recorded_paths(
    record: &AttemptCurrentRecordV1,
    allowed: &[RepoRelativePath],
    expected: &[RepoRelativePath],
) -> Result<(), Error> {
    let evidence = &record.start_evidence;
    let mut inventory = AttemptInventoryFactsV1 {
        accepted_head: record.start_request.workspace_binding.head.clone(),
        index_stamp: evidence.baseline.index_stamp,
        tracked: BTreeMap::new(),
        untracked: BTreeSet::new(),
        ignored: BTreeSet::new(),
        gitlinks: evidence.gitlink_roots.iter().cloned().collect(),
    };
    let mut observations = Vec::new();
    for path in expected {
        let position = evidence
            .paths
            .binary_search_by(|row| row.path.cmp(path))
            .map_err(|_| invalid("missing cumulative path observation"))?;
        let row = &evidence.paths[position];
        match row.class {
            Some(PathClass::Tracked) => {
                inventory.tracked.insert(row.path.clone(), 0o100644);
            }
            Some(PathClass::Untracked) => {
                inventory.untracked.insert(row.path.clone());
            }
            Some(PathClass::Ignored) => {
                inventory.ignored.insert(row.path.clone());
            }
            None => {}
            Some(PathClass::Prospective) => {
                return Err(invalid("Prospective is not an inventory observation"));
            }
        }
        observations.push(AttemptPathObservationV1 {
            path: row.path.clone(),
            initial: row.initial.observation(),
            currently_ignored: row.currently_ignored,
            boundary: row.boundary.observation(),
        });
    }
    super::workspace::authorize_scope_paths(
        record.id(),
        allowed,
        &inventory,
        expected,
        &observations,
        &mut AttemptStatsV1::default(),
    )
}

fn workspace_observation(receipt: &AttemptWorkspaceReceiptV1) -> CapsuleWorkspaceFactsV1 {
    CapsuleWorkspaceFactsV1 {
        binding: receipt.binding.clone(),
        canonical_root_identity: receipt.canonical_root_identity,
        implementation_root_identity: receipt.implementation_root_identity,
        implementation_git_dir: receipt.implementation_git_dir.as_str().to_owned(),
        implementation_git_dir_identity: receipt.implementation_git_dir_identity,
        common_dir_identity: receipt.common_dir_identity,
        durable_mount: receipt.durable_mount.clone(),
    }
}

fn validate_abort_workspace(
    previous: &AttemptCurrentRecordV1,
    request: &AttemptAbortRequestV1,
    workspace: Option<&AttemptWorkspaceReceiptV1>,
) -> Result<(), Error> {
    match (request.mode, workspace) {
        (AttemptAbortModeV1::CanonicalOnlyRecovery, None) => Ok(()),
        (AttemptAbortModeV1::Normal, Some(receipt)) => {
            if roots::workspace_receipt_root(receipt)? != receipt.root {
                return Err(invalid("Abort workspace receipt root mismatch"));
            }
            match super::workspace::workspace_identity_difference(
                previous.workspace(),
                &workspace_observation(receipt),
            ) {
                None => Ok(()),
                Some(code) => Err(failure(code, "normal Abort workspace identity changed")),
            }
        }
        _ => Err(invalid("Abort mode and workspace observations differ")),
    }
}

fn check_scope_pair(
    left: &AttemptCurrentRecordV1,
    right: &AttemptCurrentRecordV1,
) -> Result<(), Error> {
    RepositoryCheck::Admission.check_scope_pair(left, right)
}

impl RepositoryCheck {
    fn check_scope_pair(
        self,
        left: &AttemptCurrentRecordV1,
        right: &AttemptCurrentRecordV1,
    ) -> Result<(), Error> {
        // Resume reacquires the reservation without replacing the binding. Its
        // recorded v4 observation also dates the comparison during restoration.
        let check = if self == Self::Recorded
            && [left, right].iter().any(|record| {
                record.closed_review_cycles.last().is_some_and(|cycle| {
                    Self::for_recorded_receipt(&cycle.resume.workspace) == Self::Admission
                })
            }) {
            Self::Admission
        } else {
            self
        };
        let rules = right
            .allowed_paths()
            .iter()
            .cloned()
            .map(PathRule::Tree)
            .collect::<Vec<_>>();
        let mut stats = AttemptStatsV1::default();
        let mut conflict = None;
        super::start::visit_active_scope(
            left.id(),
            check.reserved(left.workspace(), right.workspace()),
            left.allowed_paths(),
            &rules,
            &mut stats,
            &mut conflict,
        )?;
        if conflict.is_some() {
            return Err(failure(
                Code::PathCollision,
                "active Attempt scopes overlap",
            ));
        }
        Ok(())
    }
}

fn submission_review_basis(
    record: &AttemptCurrentRecordV1,
    submission: &AttemptProgressRecordV1,
    candidate: &AttemptFixedCandidateV1,
) -> Result<Sha256Digest, Error> {
    roots::digest(&json!({"domain":"keelume.attempt.review-basis.v1",
        "project_id":record.project_id(),"generation_id":record.generation_id(),
        "attempt_id":record.id(),"binding_root":submission.request.expected_binding_root,
        "submission_root":submission.root,"candidate_root":candidate.root,
        "participant_basis_root":candidate.participant_basis_root}))
}

fn serialize_active_review<S: serde::Serializer>(
    review: &Option<Arc<AttemptReviewRecordV1>>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    review.as_deref().serialize(serializer)
}

impl AttemptCurrentRecordV1 {
    pub fn review_basis_root(&self) -> Result<Option<Sha256Digest>, Error> {
        self.submission
            .as_ref()
            .zip(self.current_candidate.as_ref())
            .map(|(submission, candidate)| submission_review_basis(self, submission, candidate))
            .transpose()
    }

    pub fn active_review(&self) -> Option<&AttemptReviewRecordV1> {
        self.active_review.as_deref()
    }

    pub(crate) fn current_coordinate(&self) -> &AttemptCurrentCoordinateV1 {
        &self.last_coordinate
    }

    pub fn accepted_review(&self) -> Option<AttemptAcceptedReviewV1<'_>> {
        if self.state != AttemptState::Accepted {
            return None;
        }
        let review = self.active_review.as_deref()?;
        (review.request.verdict == keelume_model::ReviewVerdict::Pass).then_some(
            AttemptAcceptedReviewV1 {
                record: self,
                review,
            },
        )
    }

    pub(crate) fn reviewer_finding_origin(
        &self,
        binding_root: &Sha256Digest,
        candidate_root: &Sha256Digest,
        reviewer_reference: &DeclaredRef,
    ) -> Result<Option<AttemptReviewerFindingOriginV1>, Error> {
        let active = self
            .submission
            .as_ref()
            .zip(self.current_candidate.as_ref());
        let historical = self
            .closed_review_cycles
            .iter()
            .map(|cycle| (cycle.submission.as_ref(), cycle.candidate.as_ref()));
        for (submission, candidate) in active.into_iter().chain(historical) {
            if &submission.request.expected_binding_root == binding_root
                && &candidate.root == candidate_root
            {
                return Ok(Some(AttemptReviewerFindingOriginV1 {
                    attempt_id: self.id().clone(),
                    binding_root: binding_root.clone(),
                    submission_root: submission.root.clone(),
                    candidate_root: candidate.root.clone(),
                    review_basis_root: submission_review_basis(self, submission, candidate)?,
                    reviewer_reference: reviewer_reference.clone(),
                }));
            }
        }
        Ok(None)
    }

    /// Only an admitted exact CR can establish this lineage. This returns a
    /// provenance root; Finding still owns whether the correction is applicable.
    pub(crate) fn correction_review_root(
        &self,
        id: &FindingId,
        version: &Sha256Digest,
    ) -> Option<&Sha256Digest> {
        self.active_review
            .iter()
            .map(Arc::as_ref)
            .chain(
                self.closed_review_cycles
                    .iter()
                    .rev()
                    .map(|cycle| cycle.review.as_ref()),
            )
            .find(|review| {
                review.request.verdict == keelume_model::ReviewVerdict::ChangesRequested
                    && review.request.findings.iter().any(|finding| {
                        &finding.finding_id == id
                            && &finding.finding_record_root == version
                            && finding.disposition == AttemptReviewDispositionV1::Open
                    })
            })
            .map(|review| &review.root)
    }

    pub(super) fn submission_for_request(
        &self,
        request: &AttemptProgressRequestV1,
    ) -> Option<&AttemptProgressRecordV1> {
        self.submission
            .as_ref()
            .into_iter()
            .chain(
                self.closed_review_cycles
                    .iter()
                    .map(|cycle| cycle.submission.as_ref()),
            )
            .find(|submission| &submission.request == request)
    }

    pub(super) fn submission_for_coordinate(
        &self,
        coordinate: &AttemptCurrentCoordinateV1,
    ) -> Option<&AttemptProgressRecordV1> {
        self.submission
            .as_ref()
            .into_iter()
            .chain(
                self.closed_review_cycles
                    .iter()
                    .map(|cycle| cycle.submission.as_ref()),
            )
            .find(|submission| {
                progress::coordinate(&submission.request).ok().as_ref() == Some(coordinate)
            })
    }

    pub(super) fn review_for_request(
        &self,
        request: &AttemptReviewRequestV1,
    ) -> Option<&AttemptReviewRecordV1> {
        self.active_review
            .iter()
            .map(Arc::as_ref)
            .chain(
                self.closed_review_cycles
                    .iter()
                    .map(|cycle| cycle.review.as_ref()),
            )
            .find(|review| &review.request == request)
    }

    pub(super) fn resume_for_request(
        &self,
        request: &AttemptResumeRequestV1,
    ) -> Option<&AttemptResumeRecordV1> {
        self.closed_review_cycles
            .iter()
            .map(|cycle| cycle.resume.as_ref())
            .find(|resume| &resume.request == request)
    }
}

fn postreview_source_binding<'a>(
    record: &'a AttemptCurrentRecordV1,
    source: &AttemptWorkPackageApprovalSourceV1,
    cut: &AttemptCurrentCutV1,
    binding_root: &Sha256Digest,
) -> Result<&'a AttemptCurrentBindingV1, Error> {
    source.validate()?;
    let index = record
        .bindings
        .iter()
        .position(|binding| &binding.root == binding_root)
        .ok_or_else(|| invalid("postreview binding is absent"))?;
    let binding = &record.bindings[index];
    let approval = &binding.work_package_source;
    if binding.introduced_at.sequence > cut.sequence
        || record
            .bindings
            .get(index + 1)
            .is_some_and(|next| next.introduced_at.sequence <= cut.sequence)
        || source.project_id != *record.project_id()
        || source.generation_id != *record.generation_id()
        || source.approved_ref != approval.approved_ref
        || source.artifact != approval.artifact
        || source.approval_coordinate != approval.approval_coordinate
        || source.approval_receipt != approval.approval_receipt
        || source.origin_plan_ref != approval.origin_plan_ref
        || source.work_package_participant_basis_root
            != approval.work_package_participant_basis_root
        || source.source_cut != cut.sequence
        || source.planning_root != cut.planning_root
        || source.work_package_root != cut.work_package_root
    {
        return Err(invalid(
            "postreview source differs from its actual effective approval/cut",
        ));
    }
    Ok(binding)
}

fn check_postreview_workspace(
    record: &AttemptCurrentRecordV1,
    binding: &AttemptCurrentBindingV1,
    candidate: &AttemptFixedCandidateV1,
    workspace: &AttemptWorkspaceReceiptV1,
    workset: &AttemptWorksetV1,
    clean: bool,
) -> Result<(), Error> {
    if roots::workspace_receipt_root(workspace)? != workspace.root
        || super::workspace::workspace_identity_difference(
            &binding.workspace,
            &workspace_observation(workspace),
        )
        .is_some()
        || roots::workset_root(workset)? != workset.root
        || workset.attempt_id != *record.id()
        || workset.workset_policy != binding.workset_policy
        || &workset.head != super::workspace::head_commit(&workspace.binding.head)
    {
        return Err(invalid("postreview workspace/workset identity differs"));
    }
    if clean {
        if workset.head != candidate.commit {
            return Err(failure(
                Code::StaleBase,
                "postreview requires the submitted candidate HEAD",
            ));
        }
        super::workspace::require_clean_workset(workset, record.id())?;
    }
    Ok(())
}

fn check_review_findings(
    record: &AttemptCurrentRecordV1,
    review: &AttemptReviewRecordV1,
    binding: &AttemptCurrentBindingV1,
) -> Result<(), Error> {
    let request = &review.request;
    progress::check_finding_basis(
        record,
        binding,
        &request.expected,
        &review.work_package_source.qualification_root,
        &review.findings,
    )?;
    let passing = request.verdict == keelume_model::ReviewVerdict::Pass;
    if !request
        .findings
        .windows(2)
        .all(|pair| pair[0].finding_id < pair[1].finding_id)
    {
        return Err(failure(
            Code::UpstreamAuthority,
            "Review dispositions are not ordered and unique",
        ));
    }
    // Both sets are ordered. One merge checks B <= D_review <= V without
    // trimming the complete V or repeatedly scanning it for each disposition.
    let mut dispositions = request.findings.iter().peekable();
    let mut has_required = false;
    for actual in &review.findings.applicable {
        let required = if passing {
            actual.pass_disposition_required
        } else {
            actual.review_reference_required
        };
        has_required |= required;
        if dispositions
            .peek()
            .is_some_and(|d| d.finding_id < actual.finding_id)
        {
            return Err(failure(
                Code::UpstreamAuthority,
                "Review adds a non-applicable Finding",
            ));
        }
        let Some(disposition) = dispositions.next_if(|d| d.finding_id == actual.finding_id) else {
            if required {
                return Err(failure(
                    Code::UpstreamAuthority,
                    "Review omits a required Finding",
                ));
            }
            continue;
        };
        if actual.record_root != disposition.finding_record_root
            || actual.correction_lineage_root != disposition.correction_lineage_root
            || (passing && required && disposition.disposition == AttemptReviewDispositionV1::Open)
            || (!passing
                && (!required
                    || disposition.disposition != AttemptReviewDispositionV1::Open
                    || actual.reviewer_origin.is_none()))
        {
            return Err(failure(
                Code::UpstreamAuthority,
                "Review Finding version/disposition/lineage differs",
            ));
        }
    }
    if dispositions.next().is_some() || (!passing && !has_required) {
        return Err(failure(
            Code::UpstreamAuthority,
            "Review adds a non-applicable Finding or CR lacks a required origin",
        ));
    }
    Ok(())
}

fn check_review_evidence(
    record: &AttemptCurrentRecordV1,
    review: &AttemptReviewRecordV1,
) -> Result<(), Error> {
    let request = &review.request;
    match (
        request.verdict,
        &review.evidence,
        &request.evidence_selector,
        &request.expected_evidence_root,
    ) {
        (keelume_model::ReviewVerdict::ChangesRequested, None, None, None) => Ok(()),
        (
            keelume_model::ReviewVerdict::Pass,
            Some(receipt),
            Some(selector),
            Some(evidence_root),
        ) => {
            let evaluation = receipt.evaluation.as_value();
            let observation = receipt.observation.as_value();
            if roots::digest(evaluation)? != receipt.evaluation_root
                || evaluation["domain"] != json!("keelume.evidence.evaluation.v1")
                || evaluation["source_cut"] != value(&request.expected)?
                || evaluation["evidence_root"] != json!(evidence_root)
                || evaluation["attempt_id"] != json!(record.id())
                || evaluation["record_root"] != json!(request.expected_record_root)
                || evaluation["binding_root"] != json!(request.expected_binding_root)
                || evaluation["submission_root"] != json!(request.expected_submission_root)
                || evaluation["fixed_candidate_root"] != json!(request.expected_candidate_root)
                || evaluation["manifest_digest"] != json!(selector.manifest_digest)
                || evaluation["satisfied"] != json!(true)
                || !evaluation["obligations"]
                    .as_array()
                    .is_some_and(|rows| !rows.is_empty())
                || observation["kind"] != json!("evidence_review_observation")
                || observation["schema_version"] != json!(1)
                || observation["manifest_digest"] != evaluation["manifest_digest"]
                || observation["evaluation_time_ms"] != evaluation["evaluation_time_ms"]
                || observation["current_inputs"] != evaluation["current_inputs"]
            {
                return Err(invalid(
                    "Accepted review lacks its complete bound Evidence assessment",
                ));
            }
            Ok(())
        }
        _ => Err(invalid(
            "Review verdict and Evidence receipt/selector differ",
        )),
    }
}

pub(super) fn validate_review_record(
    record: &AttemptCurrentRecordV1,
    submission: &AttemptProgressRecordV1,
    candidate: &AttemptFixedCandidateV1,
    review: &AttemptReviewRecordV1,
) -> Result<(), Error> {
    let request = &review.request;
    let binding = postreview_source_binding(
        record,
        &review.work_package_source,
        &request.expected,
        &request.expected_binding_root,
    )?;
    if request.protocol != keelume_model::NG_PROTOCOL
        || request.schema_version != 3
        || request.action != AttemptCurrentActionV1::Review
        || request.project_id != *record.project_id()
        || request.generation_id != *record.generation_id()
        || request.attempt_id != *record.id()
        || request.actor_reference != request.reviewer_reference
        || request.expected_binding_root != submission.request.expected_binding_root
        || request.expected_submission_root != submission.root
        || request.expected_candidate_root != candidate.root
        || request.expected_review_basis_root
            != submission_review_basis(record, submission, candidate)?
        || review.participant_basis_root != candidate.participant_basis_root
        || review.previous_coordinate != progress::coordinate(&submission.request)?
        || review.previous_coordinate.sequence > request.expected.sequence
        || review.coordinate()?.sequence <= review.previous_coordinate.sequence
        || rooted(review, "root", "keelume.attempt.review.v2")? != review.root
    {
        return Err(invalid(
            "Review identity, candidate or actual predecessor differs",
        ));
    }
    let participants = progress::progress_participants(submission)?;
    if participants.root() != &candidate.participant_basis_root
        || crate::identity::declared_reference_is_excluded(
            record.generation_id(),
            &request.reviewer_reference,
            &[&participants],
            &[record.implementer_reference().clone()],
        )
        .map_err(invalid)?
    {
        return Err(failure(
            Code::IllegalTransition,
            "declared reviewer participated in the fixed candidate",
        ));
    }
    check_review_findings(record, review, binding)?;
    check_review_evidence(record, review)?;
    check_postreview_workspace(
        record,
        binding,
        candidate,
        &review.workspace,
        &review.workset,
        request.verdict == keelume_model::ReviewVerdict::Pass,
    )
}

pub(super) fn validate_resume_record(
    record: &AttemptCurrentRecordV1,
    candidate: &AttemptFixedCandidateV1,
    review: &AttemptReviewRecordV1,
    resume: &AttemptResumeRecordV1,
) -> Result<(), Error> {
    let request = &resume.request;
    let binding = postreview_source_binding(
        record,
        &resume.work_package_source,
        &request.expected,
        &request.expected_binding_root,
    )?;
    if request.protocol != keelume_model::NG_PROTOCOL
        || request.schema_version != 2
        || request.action != AttemptCurrentActionV1::Resume
        || request.project_id != *record.project_id()
        || request.generation_id != *record.generation_id()
        || request.attempt_id != *record.id()
        || request.actor_reference != *record.implementer_reference()
        || request.expected_binding_root != review.request.expected_binding_root
        || request.expected_review_root != review.root
        || review.request.verdict != keelume_model::ReviewVerdict::ChangesRequested
        || resume.previous_coordinate != review.coordinate()?
        || resume.previous_coordinate.sequence > request.expected.sequence
        || resume.participant_basis_root != candidate.participant_basis_root
        || rooted(resume, "root", "keelume.attempt.resume.v1")? != resume.root
    {
        return Err(invalid("Resume identity, CR or actual predecessor differs"));
    }
    progress::check_current_findings(
        record,
        binding,
        &request.expected,
        &resume.work_package_source.qualification_root,
        &resume.findings,
        AttemptFindingActionV1::Resume,
    )?;
    check_postreview_workspace(
        record,
        binding,
        candidate,
        &resume.workspace,
        &resume.workset,
        true,
    )
}

impl AttemptCurrentV2 {
    pub fn prepare_review(
        &self,
        profile: &CurrentProfile,
        request: AttemptReviewRequestV1,
        observed: &AttemptCurrentCutV1,
        before_roots: &[OwnerRoot],
        owners: AttemptReviewOwnerFactsV1<'_>,
        workspace: &AttemptPostreviewWorkspaceFactsV1,
        evaluation_time_ms: u64,
    ) -> Result<PreparedAttemptCurrentV1, Error> {
        let command = AttemptCurrentRequestV1::Review(request.clone());
        self.check_cut(profile, &command, observed)?;
        keelume_model::current::check_roots(profile, before_roots)
            .map_err(|e| invalid(e.to_string()))?;
        let actual_cut = AttemptCurrentCutV1::from_roots(
            profile,
            observed.sequence,
            observed.event_digest.clone(),
            before_roots,
        )?;
        if &actual_cut != observed {
            return Err(invalid("Review before-owner vector differs"));
        }
        let previous = self
            .record(&request.attempt_id)
            .ok_or_else(|| failure(Code::IllegalTransition, "Review Attempt is absent"))?;
        let (source, evidence) = self.review_owner_facts(
            previous,
            &request,
            observed,
            before_roots,
            owners,
            evaluation_time_ms,
        )?;
        let (workspace, workset) = self.observe_postreview_workspace(previous, workspace)?;
        let mut review = AttemptReviewRecordV1 {
            request,
            previous_coordinate: previous.last_coordinate.clone(),
            participant_basis_root: previous.participant_basis.root().clone(),
            work_package_source: source,
            findings: owners.current.findings.clone(),
            workspace,
            workset,
            evidence,
            root: Sha256Digest::zero(),
        };
        review.root = rooted(&review, "root", "keelume.attempt.review.v2")?;
        let next = self.reduce_review(review)?;
        self.stage(command, next)
    }

    fn review_owner_facts(
        &self,
        previous: &AttemptCurrentRecordV1,
        request: &AttemptReviewRequestV1,
        observed: &AttemptCurrentCutV1,
        before_roots: &[OwnerRoot],
        owners: AttemptReviewOwnerFactsV1<'_>,
        evaluation_time_ms: u64,
    ) -> Result<
        (
            AttemptWorkPackageApprovalSourceV1,
            Option<AttemptReviewEvidenceReceiptV1>,
        ),
        Error,
    > {
        let source = self.progress_source(previous, observed, owners.current)?;
        let evidence = match (request.verdict, owners.evidence) {
            (keelume_model::ReviewVerdict::ChangesRequested, None) => None,
            (keelume_model::ReviewVerdict::Pass, Some(facts)) => {
                source.validate_original(facts.obligations.original())?;
                let actual_evidence = before_roots
                    .iter()
                    .find(|row| row.owner == CurrentOwner::Evidence)
                    .ok_or_else(|| invalid("Review has no Evidence before-root"))?;
                if facts.cut != *observed
                    || facts.evidence_root != actual_evidence.root
                    || request.expected_evidence_root.as_ref() != Some(&facts.evidence_root)
                    || facts.evaluation_time_ms != evaluation_time_ms
                    || facts.attempt_id != *previous.id()
                    || facts.record_root != previous.root
                    || facts.binding_root != *previous.binding_root()
                    || facts.submission_root != request.expected_submission_root
                    || facts.fixed_candidate_root != request.expected_candidate_root
                    || request
                        .evidence_selector
                        .as_ref()
                        .map(|selector| &selector.manifest_digest)
                        != Some(&facts.manifest_digest)
                    || !facts.satisfied
                    || facts.obligations.qualified().qualification_root()
                        != owners.current.qualified.qualification_root()
                {
                    return Err(failure(
                        Code::UpstreamAuthority,
                        "PASS lacks fresh same-cut Evidence obligations",
                    ));
                }
                Some(AttemptReviewEvidenceReceiptV1 {
                    evaluation: facts.evaluation.clone(),
                    observation: facts.replay_observation.clone(),
                    evaluation_root: facts.evaluation_root.clone(),
                })
            }
            _ => {
                return Err(failure(
                    Code::UpstreamAuthority,
                    "Review evidence admission differs from verdict",
                ));
            }
        };
        Ok((source, evidence))
    }

    pub fn prepare_resume(
        &self,
        profile: &CurrentProfile,
        request: AttemptResumeRequestV1,
        observed: &AttemptCurrentCutV1,
        owners: AttemptProgressOwnerFactsV1<'_>,
        workspace: &AttemptPostreviewWorkspaceFactsV1,
    ) -> Result<PreparedAttemptCurrentV1, Error> {
        let command = AttemptCurrentRequestV1::Resume(request.clone());
        self.check_cut(profile, &command, observed)?;
        let previous = self
            .record(&request.attempt_id)
            .ok_or_else(|| failure(Code::IllegalTransition, "Resume Attempt is absent"))?;
        self.require_distinct_writer(previous.implementer_reference(), previous.id())?;
        let work_package_source = self.progress_source(previous, observed, owners)?;
        let (workspace, workset) = self.observe_postreview_workspace(previous, workspace)?;
        let mut resume = AttemptResumeRecordV1 {
            request,
            previous_coordinate: previous.last_coordinate.clone(),
            participant_basis_root: previous.participant_basis.root().clone(),
            work_package_source,
            findings: owners.findings.clone(),
            workspace,
            workset,
            root: Sha256Digest::zero(),
        };
        resume.root = rooted(&resume, "root", "keelume.attempt.resume.v1")?;
        let next = self.reduce_resume(resume, RepositoryCheck::Admission)?;
        self.stage(command, next)
    }

    fn observe_postreview_workspace(
        &self,
        record: &AttemptCurrentRecordV1,
        facts: &AttemptPostreviewWorkspaceFactsV1,
    ) -> Result<(AttemptWorkspaceReceiptV1, AttemptWorksetV1), Error> {
        if facts.final_head != facts.workspace.binding.head {
            return Err(failure(
                Code::StaleBase,
                "HEAD changed during postreview observation",
            ));
        }
        let workspace = super::workspace::workspace_receipt(&facts.workspace, record.id())?;
        let workset = facts.workset.workset_with_policy(
            record.id(),
            Some(&record.start_evidence.baseline),
            record.workset_policy(),
            &facts.workspace.binding,
        )?;
        Ok((workspace, workset))
    }

    fn reduce_review(
        &self,
        review: AttemptReviewRecordV1,
    ) -> Result<AttemptCurrentRecordV1, Error> {
        let request = &review.request;
        let previous = self
            .record(&request.attempt_id)
            .ok_or_else(|| failure(Code::IllegalTransition, "Review Attempt is absent"))?;
        if previous.state != AttemptState::ReviewPending
            || previous.root != request.expected_record_root
            || previous.binding_root() != &request.expected_binding_root
            || previous.active_review.is_some()
            || self
                .current_for_work_package(previous.work_package_id())
                .map(AttemptCurrentRecordV1::id)
                != Some(previous.id())
        {
            return Err(failure(
                Code::IllegalTransition,
                "Review requires the exact current ReviewPending",
            ));
        }
        let submission = previous
            .submission
            .as_ref()
            .ok_or_else(|| invalid("Review lacks Submit"))?;
        let candidate = previous
            .current_candidate
            .as_ref()
            .ok_or_else(|| invalid("Review lacks candidate"))?;
        validate_review_record(previous, submission, candidate, &review)?;
        let mut next = previous.clone();
        next.state = match request.verdict {
            keelume_model::ReviewVerdict::Pass => AttemptState::Accepted,
            keelume_model::ReviewVerdict::ChangesRequested => AttemptState::ChangesRequested,
        };
        next.last_coordinate = review.coordinate()?;
        next.active_review = Some(Arc::new(review));
        next.root = rooted(&next, "root", "keelume.attempt.record.v1")?;
        self.validate_record(&next)?;
        Ok(next)
    }

    fn reduce_resume(
        &self,
        resume: AttemptResumeRecordV1,
        check: RepositoryCheck,
    ) -> Result<AttemptCurrentRecordV1, Error> {
        let request = &resume.request;
        let previous = self
            .record(&request.attempt_id)
            .ok_or_else(|| failure(Code::IllegalTransition, "Resume Attempt is absent"))?;
        if previous.state != AttemptState::ChangesRequested
            || previous.root != request.expected_record_root
            || previous.binding_root() != &request.expected_binding_root
            || self
                .current_for_work_package(previous.work_package_id())
                .map(AttemptCurrentRecordV1::id)
                != Some(previous.id())
        {
            return Err(failure(
                Code::IllegalTransition,
                "Resume requires the exact current CR",
            ));
        }
        let review = previous
            .active_review
            .as_ref()
            .ok_or_else(|| invalid("Resume lacks CR"))?;
        let candidate = previous
            .current_candidate
            .as_ref()
            .ok_or_else(|| invalid("Resume lacks candidate"))?;
        validate_resume_record(previous, candidate, review, &resume)?;
        let mut next = previous.clone();
        let cycle = wire::close_review_cycle(
            Arc::new(
                next.submission
                    .take()
                    .ok_or_else(|| invalid("Resume lacks Submit"))?,
            ),
            Arc::new(
                next.current_candidate
                    .take()
                    .ok_or_else(|| invalid("Resume lacks candidate"))?,
            ),
            next.active_review
                .take()
                .ok_or_else(|| invalid("Resume lacks CR"))?,
            Arc::new(resume),
        )?;
        next.last_coordinate = cycle.resume.coordinate()?;
        next.closed_review_cycles.push(cycle);
        next.state = AttemptState::InProgress;
        next.root = rooted(&next, "root", "keelume.attempt.record.v1")?;
        self.validate_record(&next)?;
        for other in self.current_records() {
            if other.id() != next.id() && other.state == AttemptState::InProgress {
                check.check_scope_pair(other, &next)?;
            }
        }
        Ok(next)
    }
}

/// Same-cut, bounded scope facts for an ordinary workspace edit. Only the
/// current Attempt owner can construct these facts from its validated state.
#[derive(Clone, Debug)]
pub struct AttemptWorkspaceEditFactsV1 {
    generation_id: GenerationId,
    attempt_id: AttemptId,
    actor: DeclaredRef,
    state_root: Sha256Digest,
    record_root: Sha256Digest,
    implementation_root: keelume_model::workspace::FileIdentity,
    common_dir: keelume_model::workspace::FileIdentity,
    others: Vec<(AttemptId, bool, Vec<RepoRelativePath>)>,
}
impl AttemptWorkspaceEditFactsV1 {
    pub(crate) fn authorize(
        &self,
        request: &keelume_model::workspace::WorkspaceEditV1,
        lease_attempt: &AttemptId,
        lease_state_root: &Sha256Digest,
        lease_record_root: &Sha256Digest,
        implementation_root: keelume_model::workspace::FileIdentity,
        common_dir: keelume_model::workspace::FileIdentity,
        affected: &[RepoRelativePath],
    ) -> Result<(), Error> {
        if self.generation_id != request.generation_id
            || self.attempt_id != request.attempt_id
            || self.actor != request.actor_reference
            || lease_attempt != &self.attempt_id
            || lease_state_root != &self.state_root
            || lease_record_root != &self.record_root
            || self.implementation_root != implementation_root
            || self.common_dir != common_dir
        {
            return Err(failure(
                Code::IllegalTransition,
                "workspace edit binding changed",
            ));
        }
        let rules = affected
            .iter()
            .cloned()
            .map(PathRule::Tree)
            .collect::<Vec<_>>();
        let mut stats = AttemptStatsV1::default();
        let mut conflict = None;
        for (id, same_repository, paths) in &self.others {
            super::start::visit_active_scope(
                id,
                *same_repository,
                paths,
                &rules,
                &mut stats,
                &mut conflict,
            )?;
        }
        if conflict.is_some() {
            return Err(failure(
                Code::PathCollision,
                "workspace effect intersects another InProgress scope",
            ));
        }
        Ok(())
    }
}
impl AttemptCurrentV2 {
    fn require_distinct_writer(
        &self,
        actor: &keelume_model::DeclaredRef,
        attempt: &AttemptId,
    ) -> Result<(), Error> {
        if self.current_records().any(|other| {
            other.id() != attempt
                && other.state() == AttemptState::InProgress
                && other.implementer_reference() == actor
        }) {
            return Err(failure(
                Code::IllegalTransition,
                "primary writer already has an active Attempt",
            ));
        }
        Ok(())
    }

    pub fn workspace_edit_facts(
        &self,
        id: &AttemptId,
        workspace: &CapsuleWorkspaceFactsV1,
    ) -> Result<AttemptWorkspaceEditFactsV1, Error> {
        let record = self
            .record(id)
            .ok_or_else(|| failure(Code::IllegalTransition, "workspace Attempt is absent"))?;
        if record.state() != AttemptState::InProgress
            || self
                .current_for_work_package(record.work_package_id())
                .map(|r| r.id())
                != Some(id)
        {
            return Err(failure(
                Code::IllegalTransition,
                "workspace edit requires the current InProgress Attempt",
            ));
        }
        if let Some(code) =
            super::workspace::workspace_identity_difference(record.workspace(), workspace)
        {
            return Err(failure(code, "workspace edit Attempt identity changed"));
        }
        let current_workspace = super::workspace::workspace_receipt(workspace, id)?;
        Ok(AttemptWorkspaceEditFactsV1 {
            generation_id: self.generation_id.clone(),
            attempt_id: id.clone(),
            actor: record.implementer_reference().clone(),
            state_root: self.root.clone(),
            record_root: record.root().clone(),
            implementation_root: workspace.implementation_root_identity,
            common_dir: workspace.common_dir_identity,
            others: self
                .current_records()
                .filter(|other| other.id() != id && other.state() == AttemptState::InProgress)
                .map(|other| {
                    (
                        other.id().clone(),
                        super::workspace::same_scope_repository(
                            other.workspace(),
                            &current_workspace,
                        ),
                        other.allowed_paths().to_vec(),
                    )
                })
                .collect(),
        })
    }
}

/// Synthetic same-cut owner facts isolate overlap policy; the App family obtains
/// real current facts, and this witness does not claim concurrent host execution.
#[cfg(test)]
#[test]
fn workspace_edit_scope_bounds_reservation_by_repository() {
    use keelume_model::workspace::{FileIdentity, WorkspaceEditActionV1, WorkspaceEditV1};
    let digest = Sha256Digest::new(format!("sha256:{}", "1".repeat(64))).unwrap();
    let root = FileIdentity {
        device: 7,
        inode: 10,
    };
    let common = FileIdentity {
        device: 7,
        inode: 20,
    };
    let path = |value: &str| RepoRelativePath::new(value).unwrap();
    let request = WorkspaceEditV1 {
        generation_id: GenerationId::new(digest.as_str()).unwrap(),
        attempt_id: AttemptId::new("EDITOR").unwrap(),
        actor_reference: DeclaredRef::new("worker/editor").unwrap(),
        operation_id: digest.clone(),
        path: path("src/nested/file.txt"),
        action: WorkspaceEditActionV1::Create {
            text: "text".into(),
        },
    };
    let reservation = path("src/nested/.keelume-text-exact-stage");
    let mut scopes = AttemptWorkspaceEditFactsV1 {
        generation_id: request.generation_id.clone(),
        attempt_id: request.attempt_id.clone(),
        actor: request.actor_reference.clone(),
        state_root: digest.clone(),
        record_root: digest.clone(),
        implementation_root: root,
        common_dir: common,
        others: vec![(
            AttemptId::new("OTHER").unwrap(),
            true,
            vec![reservation.clone()],
        )],
    };
    let authorize = |facts: &AttemptWorkspaceEditFactsV1, affected: &[RepoRelativePath]| {
        facts.authorize(
            &request,
            &request.attempt_id,
            &digest,
            &digest,
            root,
            common,
            affected,
        )
    };
    authorize(&scopes, &[request.path.clone()]).unwrap();
    let effects = [request.path.clone(), reservation];
    assert_eq!(
        authorize(&scopes, &effects).unwrap_err().code,
        Code::PathCollision
    );
    scopes.others[0].1 = false;
    authorize(&scopes, &effects).unwrap();
    scopes.others[0].1 = true;
    scopes.others[0].2 = vec![path("src/nested/sibling.txt")];
    authorize(&scopes, &effects).unwrap();
}
