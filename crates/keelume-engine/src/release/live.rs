//! Declared-reference Release current owner. Reading and confirmation do not
//! publish approval; reconciliation consumes a fresh complete owner snapshot.
use super::{ReleaseErrorCodeV1 as Code, ReleaseErrorV1 as Error, live_wire as wire};
use crate::attempt::live::{AttemptCurrentV2, AttemptReviewEvidenceSelectorV1};
use crate::evidence::live_policy::EvidenceEvaluationV1;
use crate::finding::live::FindingReleaseFactsV1;
use crate::planning::draft::{IssueGateOutcomeV1, IssueGateTargetV1, PlanningCurrentV2};
use crate::work_package_spec::live::{
    WorkPackageCurrentV2, WorkPackageEvidenceObligationsV1, WorkPackageQualifiedApprovalV1,
};
use keelume_model::canonical::{CanonicalPayload, ContentRefV1};
use keelume_model::current::profile::{CurrentOwner, CurrentProfile};
use keelume_model::current::{
    BeforeRoots, CurrentContentV1, CurrentEventPayload, OwnerDelta, OwnerRoot, OwnerState,
};
use keelume_model::event::{EventReceipt, OperationAddress, OperationKey, StoredEvent};
use keelume_model::{
    AttemptId, DeclaredRef, GenerationId, GitCommitId, ObjectRef, OperationEpoch, PlanRef, Project,
    ProjectId, Sha256Digest, ValidatedText, WorkPackageId,
};
use serde::{Serialize, Serializer};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

pub const ROUTE: &str = "release_reconcile";
pub const ACTION: &str = "release_reconciled";
pub(super) fn invalid(detail: impl Into<String>) -> Error {
    failure(Code::InvalidEvent, detail)
}
fn failure(code: Code, detail: impl Into<String>) -> Error {
    Error {
        schema_version: 1,
        code,
        object: None,
        detail: detail.into(),
    }
}
pub(super) fn checked<T, E: std::fmt::Display>(r: Result<T, E>) -> Result<T, Error> {
    r.map_err(|e| invalid(e.to_string()))
}
pub(super) fn profile(p: &CurrentProfile) -> Result<(), Error> {
    checked(p.validate())?;
    if p != &CurrentProfile::product() {
        return Err(invalid("Release requires the complete product profile"));
    }
    Ok(())
}
pub(super) fn hash(v: &Value) -> Result<Sha256Digest, Error> {
    let bytes = checked(keelume_model::canonicalize_json_value_v1(v))?;
    checked(Sha256Digest::new(format!(
        "sha256:{:x}",
        Sha256::digest(bytes)
    )))
}
pub(super) fn root_of(roots: &[OwnerRoot], owner: CurrentOwner) -> Result<&Sha256Digest, Error> {
    roots
        .iter()
        .find(|r| r.owner == owner)
        .map(|r| &r.root)
        .ok_or_else(|| invalid("Release owner root is absent"))
}
pub(super) fn content(payload: Arc<CanonicalPayload>) -> Result<CurrentContentV1, Error> {
    let digest = checked(Sha256Digest::new(format!(
        "sha256:{:x}",
        Sha256::digest(payload.as_bytes())
    )))?;
    let reference = checked(ContentRefV1::new(digest, payload.as_bytes().len() as u64))?;
    checked(CurrentContentV1::from_shared(reference, payload))
}
pub(super) fn payload(v: Value) -> Result<Arc<CanonicalPayload>, Error> {
    checked(CanonicalPayload::from_value(v)).map(Arc::new)
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ReleaseCurrentCutV1 {
    pub(super) sequence: u64,
    pub(super) event_digest: Sha256Digest,
    pub(super) owner_roots: Vec<OwnerRoot>,
}
impl ReleaseCurrentCutV1 {
    pub fn from_roots(
        p: &CurrentProfile,
        sequence: u64,
        event_digest: Sha256Digest,
        roots: &[OwnerRoot],
    ) -> Result<Self, Error> {
        profile(p)?;
        checked(keelume_model::current::check_roots(p, roots))?;
        if sequence == 0 {
            return Err(invalid("Release source cut is uninitialized"));
        }
        Ok(Self {
            sequence,
            event_digest,
            owner_roots: roots.to_vec(),
        })
    }
    pub fn sequence(&self) -> u64 {
        self.sequence
    }
    pub fn event_digest(&self) -> &Sha256Digest {
        &self.event_digest
    }
    pub fn owner_roots(&self) -> &[OwnerRoot] {
        &self.owner_roots
    }
}

/// Request-local acquisition plan. It cannot be decoded from caller JSON or
/// reused at a different cut; it is neither a cache nor a readiness conclusion.
pub struct ReleaseSnapshotReadV1 {
    cut: ReleaseCurrentCutV1,
    project_id: ProjectId,
    generation_id: GenerationId,
    plan_ref: PlanRef,
    selection_root: Sha256Digest,
    plan_approval: Value,
    requirements: Vec<keelume_model::RequirementClaim>,
    work_package_applicability: crate::work_package_spec::live::WorkPackageCurrentApplicabilityV1,
    work_packages: Vec<ReleaseWorkPackageReadV1>,
}
pub struct ReleaseWorkPackageReadV1 {
    work_package_id: WorkPackageId,
    qualification: Option<WorkPackageQualifiedApprovalV1>,
    accepted: Option<ReleaseAcceptedSourceV1>,
    dependency_error: Option<String>,
    acceptance_error: Option<String>,
}
#[derive(Clone, Debug, Serialize)]
struct ReleaseAcceptedSourceV1 {
    attempt_id: AttemptId,
    record_root: Sha256Digest,
    binding_root: Sha256Digest,
    submission_root: Sha256Digest,
    candidate_root: Sha256Digest,
    candidate_commit: GitCommitId,
    participant_basis_root: Sha256Digest,
    review_root: Sha256Digest,
    pass_reviewer: DeclaredRef,
    production_references: Vec<DeclaredRef>,
    selector: AttemptReviewEvidenceSelectorV1,
}
impl ReleaseSnapshotReadV1 {
    pub fn cut(&self) -> &ReleaseCurrentCutV1 {
        &self.cut
    }
    pub fn work_packages(&self) -> &[ReleaseWorkPackageReadV1] {
        &self.work_packages
    }
    pub fn plan_ref(&self) -> &PlanRef {
        &self.plan_ref
    }
}
impl ReleaseWorkPackageReadV1 {
    pub fn work_package_id(&self) -> &WorkPackageId {
        &self.work_package_id
    }
    pub fn qualified(&self) -> Option<&WorkPackageQualifiedApprovalV1> {
        self.qualification.as_ref()
    }
    pub fn accepted_attempt_id(&self) -> Option<&AttemptId> {
        self.accepted.as_ref().map(|s| &s.attempt_id)
    }
    pub fn candidate_commit(&self) -> Option<&GitCommitId> {
        self.accepted.as_ref().map(|s| &s.candidate_commit)
    }
    pub fn evidence_selector(&self) -> Option<&AttemptReviewEvidenceSelectorV1> {
        self.accepted.as_ref().map(|s| &s.selector)
    }
}
pub struct ReleaseWorkPackageAssessmentV1<'a> {
    pub work_package_id: &'a WorkPackageId,
    pub obligations: Option<&'a WorkPackageEvidenceObligationsV1<'a>>,
    pub evidence: Option<&'a EvidenceEvaluationV1<'a>>,
}

/// A complete immutable reading; deserialization is private to the owner.
/// Its retained clock is useful for held views, never a fresh mutation permit.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReleaseCurrentSnapshotV1 {
    pub(super) payload: Arc<CanonicalPayload>,
    pub(super) cut: ReleaseCurrentCutV1,
    pub(super) project_id: ProjectId,
    pub(super) generation_id: GenerationId,
    pub(super) plan_ref: PlanRef,
    pub(super) evaluation_time_ms: u64,
    pub(super) basis_root: Sha256Digest,
    pub(super) snapshot_root: Sha256Digest,
    pub(super) ready: bool,
    pub(super) production_references: Vec<DeclaredRef>,
    pub(super) pass_reviewers: Vec<DeclaredRef>,
}
impl Serialize for ReleaseCurrentSnapshotV1 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.payload.as_value().serialize(s)
    }
}
impl ReleaseCurrentSnapshotV1 {
    pub fn as_json(&self) -> &Value {
        self.payload.as_value()
    }
    /// Complete canonical JSON from this immutable reading, not a fresh permit.
    pub fn as_bytes(&self) -> &[u8] {
        self.payload.as_bytes()
    }
    pub fn project_id(&self) -> &ProjectId {
        &self.project_id
    }
    pub fn generation_id(&self) -> &GenerationId {
        &self.generation_id
    }
    pub fn selected_plan(&self) -> &PlanRef {
        &self.plan_ref
    }
    pub fn production_references(&self) -> &[DeclaredRef] {
        &self.production_references
    }
    pub fn pass_reviewers(&self) -> &[DeclaredRef] {
        &self.pass_reviewers
    }
    pub fn cut(&self) -> &ReleaseCurrentCutV1 {
        &self.cut
    }
    pub fn evaluation_time_ms(&self) -> u64 {
        self.evaluation_time_ms
    }
    pub fn release_basis_root(&self) -> &Sha256Digest {
        &self.basis_root
    }
    pub fn snapshot_root(&self) -> &Sha256Digest {
        &self.snapshot_root
    }
    pub fn ready_for_reconciliation(&self) -> bool {
        self.ready
    }
    pub fn evidence_observations(&self) -> Result<Vec<ReleaseEvidenceObservationV1>, Error> {
        wire::evidence_observations(self.payload.as_value())
    }
}
pub struct ReleaseEvidenceObservationV1 {
    pub(super) work_package_id: WorkPackageId,
    pub(super) attempt_id: AttemptId,
    pub(super) evaluation: CanonicalPayload,
    pub(super) observation: CanonicalPayload,
    pub(super) evaluation_root: Sha256Digest,
}
impl ReleaseEvidenceObservationV1 {
    pub fn work_package_id(&self) -> &WorkPackageId {
        &self.work_package_id
    }
    pub fn attempt_id(&self) -> &AttemptId {
        &self.attempt_id
    }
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
pub struct ReleaseReviewConfirmationV1 {
    pub(super) protocol: String,
    pub(super) schema_version: u64,
    pub(super) kind: String,
    pub(super) project_id: ProjectId,
    pub(super) generation_id: GenerationId,
    pub(super) reviewer_reference: DeclaredRef,
    pub(super) release_basis_root: Sha256Digest,
    pub(super) observed_snapshot_root: Sha256Digest,
    pub(super) statement: ValidatedText,
}
impl ReleaseReviewConfirmationV1 {
    pub fn from_json(bytes: &[u8]) -> Result<Self, Error> {
        wire::review(&checked(keelume_model::canonical::parse_json_strict(
            bytes,
        ))?)
    }
    pub fn root(&self) -> Result<Sha256Digest, Error> {
        hash(&json!({"domain":"keelume.release.review-confirmation.v1","review":self}))
    }
    pub fn reviewer_reference(&self) -> &DeclaredRef {
        &self.reviewer_reference
    }
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ReleaseHumanApprovalV1 {
    pub(super) protocol: String,
    pub(super) schema_version: u64,
    pub(super) kind: String,
    pub(super) project_id: ProjectId,
    pub(super) generation_id: GenerationId,
    pub(super) issuer_reference: DeclaredRef,
    pub(super) release_basis_root: Sha256Digest,
    pub(super) observed_snapshot_root: Sha256Digest,
    pub(super) review_confirmation_root: Sha256Digest,
    pub(super) statement: ValidatedText,
    pub(super) source_reference: ValidatedText,
    pub(super) original_text: String,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ReleaseReconcileRequestV1 {
    pub(super) protocol: String,
    pub(super) schema_version: u64,
    pub(super) kind: String,
    pub(super) project_id: ProjectId,
    pub(super) generation_id: GenerationId,
    pub(super) operation_epoch: OperationEpoch,
    pub(super) operation_id: Sha256Digest,
    pub(super) actor_reference: DeclaredRef,
    pub(super) expected: ReleaseCurrentCutV1,
    pub(super) release_basis_root: Sha256Digest,
    // One exact original per observed root, shared by both declarations.
    pub(super) observed_snapshots: Vec<ReleaseCurrentSnapshotV1>,
    pub(super) review: ReleaseReviewConfirmationV1,
    pub(super) human_approval: ReleaseHumanApprovalV1,
}
impl ReleaseReconcileRequestV1 {
    pub fn from_json(bytes: &[u8]) -> Result<Self, Error> {
        wire::request(&checked(keelume_model::canonical::parse_json_strict(
            bytes,
        ))?)
    }
    pub fn from_value(v: &Value) -> Result<Self, Error> {
        wire::request(v)
    }
    pub fn project_id(&self) -> &ProjectId {
        &self.project_id
    }
    pub fn generation_id(&self) -> &GenerationId {
        &self.generation_id
    }
    pub fn operation_epoch(&self) -> OperationEpoch {
        self.operation_epoch
    }
    pub fn operation_id(&self) -> &Sha256Digest {
        &self.operation_id
    }
    pub fn actor_reference(&self) -> &DeclaredRef {
        &self.actor_reference
    }
    pub fn expected(&self) -> &ReleaseCurrentCutV1 {
        &self.expected
    }
    pub fn route(&self) -> &'static str {
        ROUTE
    }
    pub fn request_digest(&self) -> Result<Sha256Digest, Error> {
        hash(&json!({"domain":"keelume.release.request.v1","request":self}))
    }
    pub fn operation_key(&self) -> OperationKey {
        OperationKey {
            generation_id: self.generation_id.clone(),
            operation_epoch: self.operation_epoch,
            operation_id: self.operation_id.clone(),
        }
    }
}

impl ReleaseCurrentV1 {
    /// One real selected Plan and its complete WorkPackage set. This plan is bounded to
    /// this exact owner vector; consumers cannot omit an inconvenient WorkPackage.
    pub fn snapshot_read(
        &self,
        p: &CurrentProfile,
        sequence: u64,
        event_digest: Sha256Digest,
        before_roots: &[OwnerRoot],
        planning: &PlanningCurrentV2,
        work_packages: &WorkPackageCurrentV2,
        attempts: &AttemptCurrentV2,
    ) -> Result<ReleaseSnapshotReadV1, Error> {
        let cut = ReleaseCurrentCutV1::from_roots(p, sequence, event_digest, before_roots)?;
        let selected = checked(planning.selected_approved())?;
        if selected.project().id != self.project.id
            || selected.generation_id() != &self.generation_id
            || root_of(before_roots, CurrentOwner::Planning)? != planning.root().as_digest()
            || root_of(before_roots, CurrentOwner::WorkPackage)? != work_packages.root()
            || root_of(before_roots, CurrentOwner::Attempt)? != attempts.root()
            || root_of(before_roots, CurrentOwner::Release)? != self.root()
        {
            return Err(invalid(
                "Release read owners differ from the actual source cut",
            ));
        }
        let plan = checked(selected.approval().candidate())?;
        let ids: BTreeSet<WorkPackageId> =
            checked(work_packages.selected_work_package_ids(planning))?
                .iter()
                .cloned()
                .collect();
        if ids.is_empty() || plan.requirements.is_empty() {
            return Err(invalid(
                "Release Plan has no complete WorkPackage/requirement inventory",
            ));
        }
        let qualifications = ids
            .iter()
            .map(|id| {
                Ok((
                    id.clone(),
                    checked(work_packages.qualified_approval(planning, id))?,
                ))
            })
            .collect::<Result<BTreeMap<_, _>, Error>>()?;
        let mut rows = Vec::new();
        for id in ids {
            let qualification = qualifications.get(&id).expect("same inventory").clone();
            let mut dependency_error = None;
            // The Attempt owner selects one current record, including terminal
            // failures. Historical Accepted records never supply a fallback.
            let current = attempts.current_for_work_package(&id);
            let mut acceptance_error = match current {
                None => Some("current_attempt_missing".to_owned()),
                Some(record) if record.state() != keelume_model::AttemptState::Accepted => Some(
                    format!("current_attempt_not_accepted: {:?}", record.state()),
                ),
                Some(_) => None,
            };
            let accepted = if let Some(qualified) = &qualification {
                let required = checked(qualified.required_upstream_work_package_ids())?;
                let dependencies = required
                    .iter()
                    .filter_map(|id| qualifications.get(id).and_then(Clone::clone))
                    .collect::<Vec<_>>();
                dependency_error = attempts
                    .check_dependencies(qualified, &dependencies)
                    .err()
                    .map(|e| e.to_string());
                let accepted = current
                    .filter(|record| record.state() == keelume_model::AttemptState::Accepted)
                    .and_then(
                        |record| match attempts.require_same_approval(record, qualified) {
                            Ok(()) => Some(record),
                            Err(error) => {
                                acceptance_error =
                                    Some(format!("current_attempt_approval_not_current: {error}"));
                                None
                            }
                        },
                    );
                if let Some(record) = accepted {
                    let accepted = record
                        .accepted_review()
                        .ok_or_else(|| invalid("Accepted lacks its genuine PASS/Submit"))?;
                    let selector = accepted
                        .review()
                        .request()
                        .evidence_selector()
                        .ok_or_else(|| invalid("Accepted PASS lacks its exact Evidence selector"))?
                        .clone();
                    let refs = record
                        .participant_basis()
                        .participants()
                        .iter()
                        .map(|r| r.declared_reference.clone())
                        .collect::<BTreeSet<_>>()
                        .into_iter()
                        .collect();
                    Some(ReleaseAcceptedSourceV1 {
                        attempt_id: record.id().clone(),
                        record_root: record.root().clone(),
                        binding_root: record.binding_root().clone(),
                        submission_root: accepted.submission().root().clone(),
                        candidate_root: accepted.candidate().root().clone(),
                        candidate_commit: accepted.candidate().commit().clone(),
                        participant_basis_root: record.participant_basis().root().clone(),
                        review_root: accepted.review().root().clone(),
                        pass_reviewer: accepted.review().request().reviewer_reference().clone(),
                        production_references: refs,
                        selector,
                    })
                } else {
                    None
                }
            } else {
                None
            };
            rows.push(ReleaseWorkPackageReadV1 {
                work_package_id: id,
                qualification,
                accepted,
                dependency_error,
                acceptance_error,
            });
        }
        Ok(ReleaseSnapshotReadV1 {
            cut,
            project_id: self.project.id.clone(),
            generation_id: self.generation_id.clone(),
            plan_ref: selected.approval().reference(),
            selection_root: selected.selection().occurrence_root().clone(),
            plan_approval: json!({"reference":selected.approval().reference(),"artifact":selected.approval().artifact_reference(),
                "coordinate":selected.approval().coordinate(),"candidate_root":selected.approval().candidate_content_root()}),
            requirements: plan.requirements.clone(),
            work_package_applicability: checked(work_packages.current_applicability(planning))?,
            work_packages: rows,
        })
    }

    pub fn snapshot(
        &self,
        read: &ReleaseSnapshotReadV1,
        assessments: &[ReleaseWorkPackageAssessmentV1<'_>],
        findings: &FindingReleaseFactsV1,
        issues: &IssueGateOutcomeV1,
        evaluation_time_ms: u64,
    ) -> Result<ReleaseCurrentSnapshotV1, Error> {
        if read.project_id != self.project.id
            || read.generation_id != self.generation_id
            || root_of(&read.cut.owner_roots, CurrentOwner::Release)? != self.root()
            || findings.project_id() != &read.project_id
            || findings.generation_id() != &read.generation_id
            || findings.planning_root() != root_of(&read.cut.owner_roots, CurrentOwner::Planning)?
            || findings.work_package_root()
                != root_of(&read.cut.owner_roots, CurrentOwner::WorkPackage)?
            || findings.attempt_root() != root_of(&read.cut.owner_roots, CurrentOwner::Attempt)?
            || findings.finding_root() != root_of(&read.cut.owner_roots, CurrentOwner::Finding)?
            || findings.selected_plan() != &read.plan_ref
            || issues.project_id() != &read.project_id
            || issues.generation_id() != &read.generation_id
            || issues.planning_root() != root_of(&read.cut.owner_roots, CurrentOwner::Planning)?
            || issues.target_plan_ref() != &read.plan_ref
            || !matches!(issues.target(), IssueGateTargetV1::Release { plan, work_packages }
                if plan == &read.plan_ref
                    && work_packages.iter().eq(read.work_packages.iter().filter_map(|row|
                        row.qualified().map(WorkPackageQualifiedApprovalV1::approved_ref))))
            || assessments.len() != read.work_packages.len()
        {
            return Err(invalid(
                "Release assessment lacks the complete same-cut owner inputs",
            ));
        }
        let mut rows = Vec::new();
        let mut observations = Vec::new();
        let mut production = BTreeSet::new();
        let mut reviewers = BTreeSet::new();
        let mut ready_by_work_package = BTreeMap::new();
        let mut acceptance_by_work_package =
            BTreeMap::<WorkPackageId, Vec<keelume_model::AcceptanceCriterion>>::new();
        let mut verifications_by_work_package =
            BTreeMap::<WorkPackageId, Vec<keelume_model::VerificationDefinition>>::new();
        for (row, assessment) in read.work_packages.iter().zip(assessments) {
            if assessment.work_package_id != &row.work_package_id {
                return Err(invalid(
                    "Release assessments are not the exact sorted WorkPackage set",
                ));
            }
            let mut reasons = Vec::new();
            let mut evidence_basis = None;
            let mut verification_rows = Vec::new();
            match (&row.qualification, assessment.obligations) {
                (None, None) => reasons.push("work_package_not_currently_qualified".to_owned()),
                (Some(q), Some(obligations))
                    if obligations.qualified().qualification_root() == q.qualification_root()
                        && obligations.qualified().start_provenance() == q.start_provenance() =>
                {
                    acceptance_by_work_package.insert(
                        row.work_package_id.clone(),
                        obligations.acceptance().to_vec(),
                    );
                    verifications_by_work_package.insert(
                        row.work_package_id.clone(),
                        obligations.definitions().to_vec(),
                    );
                    if let Some(source) = &row.accepted {
                        production.extend(source.production_references.iter().cloned());
                        reviewers.insert(source.pass_reviewer.clone());
                        let evaluation = assessment.evidence.ok_or_else(|| {
                            invalid("Accepted Release row lacks its fresh Evidence assessment")
                        })?;
                        let facts = evaluation.attempt_facts();
                        let expected_cut =
                            checked(crate::attempt::live::AttemptCurrentCutV1::from_roots(
                                &CurrentProfile::product(),
                                read.cut.sequence,
                                read.cut.event_digest.clone(),
                                &read.cut.owner_roots,
                            ))?;
                        if facts.cut != expected_cut
                            || facts.evaluation_time_ms != evaluation_time_ms
                            || facts.evidence_root
                                != *root_of(&read.cut.owner_roots, CurrentOwner::Evidence)?
                            || facts.attempt_id != source.attempt_id
                            || facts.record_root != source.record_root
                            || facts.binding_root != source.binding_root
                            || facts.submission_root != source.submission_root
                            || facts.fixed_candidate_root != source.candidate_root
                            || facts.manifest_digest != *source.selector.manifest_digest()
                            || facts.obligations.binding_root() != obligations.binding_root()
                        {
                            return Err(invalid(
                                "Release Evidence does not bind the exact Accepted row, obligations and fresh observation",
                            ));
                        }
                        evidence_basis = Some(checked(evaluation.decision_basis_root())?);
                        verification_rows=evaluation.obligations().iter().map(|v|json!({
                            "verification_id":v.verification_id(),"status":v.status(),"satisfied":v.satisfied()})).collect();
                        observations.push(json!({"work_package_id":row.work_package_id,"attempt_id":source.attempt_id,
                            "evaluation":facts.evaluation,"observation":facts.replay_observation,"evaluation_root":facts.evaluation_root}));
                        if !evaluation.satisfied() {
                            reasons.push("evidence_not_satisfied".to_owned());
                        }
                    } else {
                        if assessment.evidence.is_some() {
                            return Err(invalid(
                                "Release Evidence has no genuine Accepted producer",
                            ));
                        }
                        reasons.push(row.acceptance_error.clone().ok_or_else(|| {
                            invalid("Release current selection lacks its refusal reason")
                        })?);
                    }
                }
                _ => {
                    return Err(invalid(
                        "Release WorkPackage obligations differ from the qualified original",
                    ));
                }
            }
            if row.qualification.is_none() && assessment.evidence.is_some() {
                return Err(invalid(
                    "unqualified WorkPackage cannot supply Release Evidence",
                ));
            }
            if let Some(reason) = &row.dependency_error {
                reasons.push(format!("dependency_not_accepted: {reason}"));
            }
            let ready = reasons.is_empty();
            ready_by_work_package.insert(row.work_package_id.clone(), ready);
            rows.push(json!({"work_package_id":row.work_package_id,
                "qualification":row.qualification.as_ref().map(|q|json!({"approved_ref":q.approved_ref(),
                    "qualification_root":q.qualification_root(),"selection_occurrence_root":q.selection_occurrence_root(),
                    "approval_coordinate":q.approval_coordinate(),"artifact":q.artifact_reference()})),
                "accepted":row.accepted,"evidence_decision_basis_root":evidence_basis,"verifications":verification_rows,
                "ready":ready,"block_reasons":reasons}));
        }
        let mut requirements = Vec::new();
        for requirement in &read.requirements {
            let acceptance = acceptance_by_work_package
                .get(&requirement.owner_work_package_id)
                .into_iter()
                .flatten()
                .filter(|a| a.requirement_ids.contains(&requirement.id))
                .map(|a| a.id.clone())
                .collect::<Vec<_>>();
            let verifications = verifications_by_work_package
                .get(&requirement.owner_work_package_id)
                .into_iter()
                .flatten()
                .filter(|v| v.acceptance_ids.iter().any(|a| acceptance.contains(a)))
                .map(|v| v.id.clone())
                .collect::<Vec<_>>();
            let ready = ready_by_work_package
                .get(&requirement.owner_work_package_id)
                .copied()
                .unwrap_or(false)
                && !acceptance.is_empty()
                && !verifications.is_empty();
            requirements.push(
                json!({"requirement":requirement,"acceptance_ids":acceptance,
                "verification_ids":verifications,"ready":ready}),
            );
        }
        let ready = ready_by_work_package.values().all(|v| *v)
            && requirements.iter().all(|r| r["ready"] == json!(true))
            && findings.release_allowed()
            && issues.is_clear();
        let basis = json!({"selected_plan":read.plan_ref,"selection_occurrence_root":read.selection_root,
            "plan_approval":read.plan_approval,"work_packages":rows,"requirements":requirements,
            "finding_facts":findings,"finding_release_allowed":findings.release_allowed(),"issue_gate":issues,"production_references":production,"pass_reviewers":reviewers,"ready":ready});
        let basis_root = hash(
            &json!({"domain":"keelume.release.basis.v2","project_id":read.project_id,
            "generation_id":read.generation_id,"basis":basis}),
        )?;
        let mut body = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":2,"kind":"release_current_snapshot",
            "project_id":read.project_id,"generation_id":read.generation_id,"cut":read.cut,
            "evaluation_time_ms":evaluation_time_ms,"basis":basis,"release_basis_root":basis_root,
            "observations":{"work_package_applicability":read.work_package_applicability,"evidence":observations}});
        let snapshot_root = hash(&json!({"domain":"keelume.release.snapshot.v2","snapshot":body}))?;
        body["snapshot_root"] = json!(snapshot_root);
        wire::snapshot(payload(body)?)
    }

    /// Compose the existing writer request from already confirmed declarations.
    /// Originals retain their own observed roots; fresh time never rebinds them.
    pub fn reconcile_preparation(
        &self,
        p: &CurrentProfile,
        snapshot: &ReleaseCurrentSnapshotV1,
        epoch: OperationEpoch,
        input: &Value,
    ) -> Result<ReleaseReconcileRequestV1, Error> {
        let o = wire::object(
            input,
            &[
                "protocol",
                "schema_version",
                "kind",
                "operation_id",
                "actor_reference",
                "review",
                "human_approval",
                "observed_snapshots",
            ],
        )?;
        if o["protocol"] != json!(keelume_model::NG_PROTOCOL)
            || o["schema_version"] != json!(1)
            || o["kind"] != json!("release_reconcile_preparation")
        {
            return Err(invalid("unsupported Release reconciliation preparation"));
        }
        let originals = wire::array(&o["observed_snapshots"])?;
        if !(1..=2).contains(&originals.len()) {
            return Err(invalid(
                "Release preparation needs one or two selected originals",
            ));
        }
        let mut selected = BTreeMap::new();
        for original in originals {
            let snapshot = wire::snapshot(payload(original.clone())?)?;
            if let Some(previous) =
                selected.insert(snapshot.snapshot_root.clone(), snapshot.clone())
            {
                if previous.as_bytes() != snapshot.as_bytes() {
                    return Err(invalid(
                        "Release original bytes differ for one snapshot root",
                    ));
                }
            }
        }
        let request = wire::request(&json!({
            "protocol":keelume_model::NG_PROTOCOL, "schema_version":2,
            "kind":"release_reconcile", "project_id":self.project.id,
            "generation_id":self.generation_id, "operation_epoch":epoch,
            "operation_id":o["operation_id"], "actor_reference":o["actor_reference"],
            "expected":snapshot.cut(), "release_basis_root":snapshot.release_basis_root(),
            "review":o["review"], "human_approval":o["human_approval"],
            "observed_snapshots":selected.into_values().collect::<Vec<_>>()
        }))?;
        // Same owner policy as the writer, including fresh Evidence/readiness,
        // exclusions, human issuer and exact coverage of both original subjects.
        profile(p)?;
        self.check_snapshot_identity(snapshot)?;
        self.validate_fresh_reconciliation(&request, snapshot)?;
        Ok(request)
    }

    pub fn review_confirmation(
        &self,
        snapshot: &ReleaseCurrentSnapshotV1,
        reviewer: DeclaredRef,
        statement: ValidatedText,
    ) -> Result<ReleaseReviewConfirmationV1, Error> {
        self.check_snapshot_identity(snapshot)?;
        if !snapshot.ready {
            return Err(failure(
                Code::ReleaseIncomplete,
                "Release snapshot is incomplete",
            ));
        }
        if snapshot.production_references.contains(&reviewer)
            || snapshot.pass_reviewers.contains(&reviewer)
        {
            return Err(failure(
                Code::ReviewerNotFresh,
                "release reviewer participated in the included accepted work",
            ));
        }
        Ok(ReleaseReviewConfirmationV1 {
            protocol: keelume_model::NG_PROTOCOL.into(),
            schema_version: 1,
            kind: "release_review_confirmation".into(),
            project_id: self.project.id.clone(),
            generation_id: self.generation_id.clone(),
            reviewer_reference: reviewer,
            release_basis_root: snapshot.basis_root.clone(),
            observed_snapshot_root: snapshot.snapshot_root.clone(),
            statement,
        })
    }
    fn check_snapshot_identity(&self, snapshot: &ReleaseCurrentSnapshotV1) -> Result<(), Error> {
        if snapshot.project_id != self.project.id || snapshot.generation_id != self.generation_id {
            return Err(invalid(
                "Release snapshot belongs to another generation/Project",
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug)]
pub struct ReleaseCurrentRecordV1 {
    pub(super) request: Arc<ReleaseReconcileRequestV1>,
    pub(super) snapshot: Arc<ReleaseCurrentSnapshotV1>,
    pub(super) sequence: u64,
    pub(super) previous_root: Sha256Digest,
    pub(super) record_root: Sha256Digest,
    pub(super) request_content: CurrentContentV1,
    pub(super) snapshot_content: CurrentContentV1,
}
impl ReleaseCurrentRecordV1 {
    pub fn request(&self) -> &ReleaseReconcileRequestV1 {
        &self.request
    }
    pub fn snapshot(&self) -> &ReleaseCurrentSnapshotV1 {
        &self.snapshot
    }
    pub fn root(&self) -> &Sha256Digest {
        &self.record_root
    }
    pub fn sequence(&self) -> u64 {
        self.sequence
    }
    pub fn as_json(&self) -> Value {
        json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,"kind":"release_current_record",
            "request":self.request.as_ref(),"snapshot":self.snapshot.as_ref(),"sequence":self.sequence,
            "previous_release_root":self.previous_root,"record_root":self.record_root})
    }
    pub(super) fn descriptor(&self) -> Value {
        json!({"sequence":self.sequence,"previous_release_root":self.previous_root,
            "request":self.request_content.reference(),"snapshot":self.snapshot_content.reference(),"record_root":self.record_root})
    }
}
#[derive(Clone, Debug)]
pub struct ReleaseCurrentV1 {
    project: Project,
    generation_id: GenerationId,
    records: BTreeMap<OperationKey, Arc<ReleaseCurrentRecordV1>>,
    root: Sha256Digest,
}
pub struct PreparedReleaseCurrentV1 {
    next: ReleaseCurrentV1,
    record: Arc<ReleaseCurrentRecordV1>,
    delta: OwnerDelta,
    first_result: CanonicalPayload,
    before_roots: Vec<OwnerRoot>,
    contents: Vec<CurrentContentV1>,
}
pub struct ReleaseEventReadV1 {
    pub(super) descriptor: Value,
    pub(super) references: Vec<ContentRefV1>,
}
pub struct ResolvedReleaseEventV1 {
    pub(super) record: Arc<ReleaseCurrentRecordV1>,
}
impl ReleaseEventReadV1 {
    pub fn from_payload(p: &CurrentProfile, event: &CurrentEventPayload) -> Result<Self, Error> {
        profile(p)?;
        checked(event.validate())?;
        if &event.profile != p
            || event.route.as_str() != ROUTE
            || event.deltas.len() != 1
            || event.deltas[0].owner != CurrentOwner::Release
            || event.deltas[0].delta_version != 2
        {
            return Err(invalid("unsupported Release event/current delta"));
        }
        let d = wire::object(event.deltas[0].payload.as_value(), &["kind", "record"])?;
        if d["kind"] != json!("release_current_append") {
            return Err(invalid("unsupported Release delta kind"));
        }
        let references = wire::record_references(&d["record"])?;
        Ok(Self {
            descriptor: d["record"].clone(),
            references,
        })
    }
    pub fn content_references(&self) -> Vec<ContentRefV1> {
        self.references.clone()
    }
    pub fn resolve(&self, contents: &[CurrentContentV1]) -> Result<ResolvedReleaseEventV1, Error> {
        Ok(ResolvedReleaseEventV1 {
            record: Arc::new(wire::record(
                &self.descriptor,
                &wire::Contents::new(contents)?,
            )?),
        })
    }
}
impl ResolvedReleaseEventV1 {
    pub fn request(&self) -> &ReleaseReconcileRequestV1 {
        self.record.request()
    }
    pub fn snapshot(&self) -> &ReleaseCurrentSnapshotV1 {
        self.record.snapshot()
    }
    pub fn record(&self) -> &ReleaseCurrentRecordV1 {
        &self.record
    }
}
fn empty_root(project: &ProjectId, generation: &GenerationId) -> Result<Sha256Digest, Error> {
    hash(
        &json!({"domain":"keelume.release.empty.v1","project_id":project,"generation_id":generation}),
    )
}
fn record_root(record: &ReleaseCurrentRecordV1) -> Result<Sha256Digest, Error> {
    hash(
        &json!({"domain":"keelume.release.record.v1","sequence":record.sequence,"previous_release_root":record.previous_root,
        "request":record.request_content.reference(),"snapshot":record.snapshot_content.reference()}),
    )
}
fn appended_root(record: &ReleaseCurrentRecordV1) -> Result<Sha256Digest, Error> {
    hash(
        &json!({"domain":"keelume.release.append.v1","previous_root":record.previous_root,"record_root":record.record_root}),
    )
}
// These declared originals prove their exact content and semantic binding, not
// that a person actually read them. Fresh decision eligibility is checked below.
pub(super) fn validate_observed_snapshots(
    request: &ReleaseReconcileRequestV1,
) -> Result<(), Error> {
    let originals = &request.observed_snapshots;
    if !(1..=2).contains(&originals.len())
        || !originals
            .windows(2)
            .all(|pair| pair[0].snapshot_root < pair[1].snapshot_root)
    {
        return Err(invalid(
            "Release observed snapshots must be one or two sorted unique originals",
        ));
    }
    let required = [
        request.review.observed_snapshot_root.clone(),
        request.human_approval.observed_snapshot_root.clone(),
    ]
    .into_iter()
    .collect::<BTreeSet<_>>();
    if required.len() != originals.len()
        || originals
            .iter()
            .any(|original| !required.contains(&original.snapshot_root))
    {
        return Err(invalid(
            "Release observed snapshots must exactly cover both declared roots",
        ));
    }
    for (root, code) in [
        (
            &request.review.observed_snapshot_root,
            Code::ReviewConfirmationMismatch,
        ),
        (
            &request.human_approval.observed_snapshot_root,
            Code::HumanApprovalMismatch,
        ),
    ] {
        let original = originals
            .iter()
            .find(|original| &original.snapshot_root == root)
            .ok_or_else(|| {
                failure(
                    code,
                    "Release decision lacks its observed snapshot original",
                )
            })?;
        if original.project_id != request.project_id
            || original.generation_id != request.generation_id
            || original.basis_root != request.release_basis_root
        {
            return Err(failure(
                code,
                "Release observed snapshot belongs to another Project, generation or semantic basis",
            ));
        }
    }
    Ok(())
}
fn validate_decision(
    request: &ReleaseReconcileRequestV1,
    snapshot: &ReleaseCurrentSnapshotV1,
) -> Result<(), Error> {
    validate_observed_snapshots(request)?;
    let review = &request.review;
    let human = &request.human_approval;
    if request.project_id != snapshot.project_id
        || request.generation_id != snapshot.generation_id
        || request.expected != snapshot.cut
        || request.release_basis_root != snapshot.basis_root
    {
        return Err(failure(
            Code::StaleBasis,
            "Release request differs from its fresh snapshot/basis",
        ));
    }
    if !snapshot.ready {
        return Err(failure(
            Code::ReleaseIncomplete,
            "fresh Release requirements are not satisfied",
        ));
    }
    if review.project_id != request.project_id
        || review.generation_id != request.generation_id
        || review.release_basis_root != snapshot.basis_root
    {
        return Err(failure(
            Code::ReviewConfirmationMismatch,
            "review binds another Release basis",
        ));
    }
    if snapshot
        .production_references
        .contains(&review.reviewer_reference)
        || snapshot.pass_reviewers.contains(&review.reviewer_reference)
        || review.reviewer_reference == human.issuer_reference
    {
        return Err(failure(
            Code::ReviewerNotFresh,
            "Release reviewer is excluded by accepted participation, PASS review or human approval",
        ));
    }
    if human.project_id != request.project_id
        || human.generation_id != request.generation_id
        || human.release_basis_root != snapshot.basis_root
        || human.review_confirmation_root != review.root()?
        || request.actor_reference != human.issuer_reference
        || human.original_text.trim().is_empty()
    {
        return Err(failure(
            Code::HumanApprovalMismatch,
            "final publication requires the exact human approval issuer and review binding",
        ));
    }
    // Both observed roots have checked originals with this semantic basis. A
    // fresh clock may change the writer snapshot without rewriting either root.
    Ok(())
}
pub(super) fn validate_record(record: &ReleaseCurrentRecordV1) -> Result<(), Error> {
    validate_decision(&record.request, &record.snapshot)?;
    if record.sequence
        != record
            .request
            .expected
            .sequence
            .checked_add(1)
            .ok_or_else(|| invalid("Release sequence overflow"))?
        || record.previous_root
            != *root_of(&record.request.expected.owner_roots, CurrentOwner::Release)?
        || record_root(record)? != record.record_root
    {
        return Err(invalid("Release record lacks its exact preceding cut/root"));
    }
    Ok(())
}
fn first_result(record: &ReleaseCurrentRecordV1) -> Result<CanonicalPayload, Error> {
    checked(CanonicalPayload::from_value(
        json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
        "kind":"release_current_receipt","project_id":record.request.project_id,"generation_id":record.request.generation_id,
        "operation_epoch":record.request.operation_epoch,"operation_id":record.request.operation_id,"sequence":record.sequence,
        "record_root":record.record_root,"release_root":appended_root(record)?,
        "release_basis_root":record.snapshot.basis_root,"decision_snapshot_root":record.snapshot.snapshot_root,
        "evaluation_time_ms":record.snapshot.evaluation_time_ms,"review_confirmation_root":record.request.review.root()?,
        "human_approval_root":hash(&json!({"domain":"keelume.release.human-approval.v1","approval":record.request.human_approval}))?}),
    ))
}
impl ReleaseCurrentV1 {
    pub const SUPPORTED_CURRENT_VERSION: u64 = 2;
    pub fn empty(
        p: &CurrentProfile,
        project: Project,
        generation_id: GenerationId,
    ) -> Result<Self, Error> {
        profile(p)?;
        let root = empty_root(&project.id, &generation_id)?;
        Ok(Self {
            project,
            generation_id,
            records: BTreeMap::new(),
            root,
        })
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
    pub fn records(&self) -> impl Iterator<Item = &ReleaseCurrentRecordV1> {
        self.records.values().map(Arc::as_ref)
    }
    pub fn latest(&self) -> Option<&ReleaseCurrentRecordV1> {
        self.records().max_by_key(|r| r.sequence)
    }
    pub fn owner_state(&self) -> Result<OwnerState, Error> {
        self.owner_state_with_contents().map(|p| p.0)
    }
    pub fn owner_state_with_contents(&self) -> Result<(OwnerState, Vec<CurrentContentV1>), Error> {
        let mut records = self.records().collect::<Vec<_>>();
        records.sort_by_key(|r| r.sequence);
        let mut contents = BTreeMap::new();
        for record in &records {
            for c in [&record.request_content, &record.snapshot_content] {
                contents
                    .entry(c.reference().digest().clone())
                    .or_insert_with(|| c.clone());
            }
        }
        let body = checked(CanonicalPayload::from_value(
            json!({"schema_version":2,"kind":"release_current",
            "project_id":self.project.id,"generation_id":self.generation_id,
            "records":records.iter().map(|r|r.descriptor()).collect::<Vec<_>>()}),
        ))?;
        Ok((
            OwnerState {
                owner: CurrentOwner::Release,
                state_version: 2,
                root: self.root.clone(),
                payload: body,
            },
            contents.into_values().collect(),
        ))
    }
    pub fn owner_content_references(state: &OwnerState) -> Result<Vec<ContentRefV1>, Error> {
        super::live_retirement::owner_content_references(state)
    }
    pub fn from_owner_state(
        p: &CurrentProfile,
        project: &Project,
        generation: &GenerationId,
        cut: u64,
        state: &OwnerState,
        contents: &[CurrentContentV1],
    ) -> Result<Self, Error> {
        profile(p)?;
        let base = wire::base(state)?;
        if cut == 0
            || base["project_id"] != json!(project.id)
            || base["generation_id"] != json!(generation)
        {
            return Err(invalid("Release base identity/cut mismatch"));
        }
        let mut result = Self::empty(p, project.clone(), generation.clone())?;
        let mut last = 0;
        let contents = wire::Contents::new(contents)?;
        for descriptor in wire::array(&base["records"])? {
            let record = wire::record(descriptor, &contents)?;
            if record.sequence <= last || record.sequence > cut {
                return Err(invalid(
                    "Release base chronology exceeds or duplicates its cut",
                ));
            }
            last = record.sequence;
            result = result.append(Arc::new(record))?;
        }
        if result.owner_state()? != *state {
            return Err(invalid(
                "Release base differs from its exact checked original chain",
            ));
        }
        Ok(result)
    }
    fn append(&self, record: Arc<ReleaseCurrentRecordV1>) -> Result<Self, Error> {
        validate_record(&record)?;
        if record.request.project_id != self.project.id
            || record.request.generation_id != self.generation_id
            || record.previous_root != self.root
            || self.records.contains_key(&record.request.operation_key())
        {
            return Err(invalid(
                "Release append identity, predecessor or operation differs",
            ));
        }
        let mut next = self.clone();
        next.root = appended_root(&record)?;
        next.records.insert(record.request.operation_key(), record);
        Ok(next)
    }
    // One admission policy for the read-only envelope and the durable writer.
    // Preparation does not construct an append, clone retained history or issue a receipt.
    fn validate_fresh_reconciliation(
        &self,
        request: &ReleaseReconcileRequestV1,
        snapshot: &ReleaseCurrentSnapshotV1,
    ) -> Result<(), Error> {
        validate_decision(request, snapshot)?;
        if root_of(&snapshot.cut.owner_roots, CurrentOwner::Release)? != self.root() {
            return Err(failure(
                Code::StaleState,
                "Release owner changed before reconciliation",
            ));
        }
        if self.records.contains_key(&request.operation_key()) {
            return Err(failure(
                Code::OperationConflict,
                "Release operation already exists; use original Exact",
            ));
        }
        Ok(())
    }
    /// Caller must acquire this snapshot at the current writer decision time.
    /// Exact is resolved before this path; a held reading is not a fresh permit.
    pub fn prepare(
        &self,
        p: &CurrentProfile,
        request: &ReleaseReconcileRequestV1,
        snapshot: &ReleaseCurrentSnapshotV1,
    ) -> Result<PreparedReleaseCurrentV1, Error> {
        profile(p)?;
        self.check_snapshot_identity(snapshot)?;
        let request = wire::request(&json!(request))?;
        self.validate_fresh_reconciliation(&request, snapshot)?;
        let request_content = content(payload(json!(request))?)?;
        let snapshot_content = content(Arc::clone(&snapshot.payload))?;
        let mut record = ReleaseCurrentRecordV1 {
            request: Arc::new(request),
            snapshot: Arc::new(snapshot.clone()),
            sequence: snapshot
                .cut
                .sequence
                .checked_add(1)
                .ok_or_else(|| invalid("Release sequence overflow"))?,
            previous_root: self.root.clone(),
            record_root: self.root.clone(),
            request_content,
            snapshot_content,
        };
        record.record_root = record_root(&record)?;
        let record = Arc::new(record);
        let next = self.append(Arc::clone(&record))?;
        let delta = OwnerDelta {
            owner: CurrentOwner::Release,
            delta_version: 2,
            payload: checked(CanonicalPayload::from_value(
                json!({"kind":"release_current_append","record":record.descriptor()}),
            ))?,
        };
        Ok(PreparedReleaseCurrentV1 {
            next,
            first_result: first_result(&record)?,
            before_roots: snapshot.cut.owner_roots.clone(),
            contents: vec![
                record.request_content.clone(),
                record.snapshot_content.clone(),
            ],
            record,
            delta,
        })
    }
    fn check_event(
        &self,
        p: &CurrentProfile,
        event: &StoredEvent,
        body: &CurrentEventPayload,
        original: &ResolvedReleaseEventV1,
    ) -> Result<(), Error> {
        profile(p)?;
        checked(body.validate_event_identity(event))?;
        let BeforeRoots::Initialized(before) = &body.before_roots else {
            return Err(invalid("Release cannot initialize a generation"));
        };
        checked(body.validate_against(p, Some(before)))?;
        let read = ReleaseEventReadV1::from_payload(p, body)?;
        let record = &original.record;
        validate_record(record)?;
        let request = &record.request;
        if read.descriptor != record.descriptor()
            || event.protocol != keelume_model::NG_PROTOCOL
            || event.schema_version != 1
            || event.generation_id != self.generation_id
            || request.project_id != self.project.id
            || request.generation_id != self.generation_id
            || event.sequence != record.sequence
            || event.previous_digest.as_ref() != Some(&request.expected.event_digest)
            || before != &request.expected.owner_roots
            || event.operation_id != request.operation_id
            || event.actor != request.actor_reference
            || event.action.as_str() != ACTION
            || body.operation_address != OperationAddress::Public(request.operation_key())
            || body.request_fingerprint != request.request_digest()?
            || !event.artifacts.is_empty()
            || event.subjects
                != vec![ObjectRef::PlanRevision {
                    plan_id: record.snapshot.plan_ref.plan_id.clone(),
                    revision: record.snapshot.plan_ref.revision,
                }]
            || body.first_result != first_result(record)?
            || root_of(&body.after_roots, CurrentOwner::Release)? != &appended_root(record)?
        {
            return Err(invalid(
                "Release original event does not bind its exact request, snapshot and receipt",
            ));
        }
        for root in before {
            if root.owner != CurrentOwner::Release
                && root_of(&body.after_roots, root.owner)? != &root.root
            {
                return Err(invalid("Release event changes another owner"));
            }
        }
        Ok(())
    }
    pub fn lookup_operation(
        &self,
        p: &CurrentProfile,
        request: &ReleaseReconcileRequestV1,
        event: Option<(&StoredEvent, &CurrentEventPayload, &ResolvedReleaseEventV1)>,
    ) -> Result<Option<(CanonicalPayload, EventReceipt)>, Error> {
        profile(p)?;
        let request = wire::request(&json!(request))?;
        if request.project_id != self.project.id || request.generation_id != self.generation_id {
            return Err(invalid(
                "Release lookup belongs to another generation/Project",
            ));
        }
        let Some((event, body, original)) = event else {
            if self.records.contains_key(&request.operation_key()) {
                return Err(invalid(
                    "known Release operation lacks its retained original",
                ));
            }
            return Ok(None);
        };
        if body.operation_address != OperationAddress::Public(request.operation_key())
            || body.route.as_str() != ROUTE
            || body.request_fingerprint != request.request_digest()?
            || original.request() != &request
        {
            return Err(failure(
                Code::OperationConflict,
                "Release operation has different semantics",
            ));
        }
        self.check_event(p, event, body, original)?;
        Ok(Some((body.first_result.clone(), EventReceipt::from(event))))
    }
    pub fn apply_committed(
        &self,
        p: &CurrentProfile,
        event: &StoredEvent,
        body: &CurrentEventPayload,
        original: &ResolvedReleaseEventV1,
        replayed_snapshot: &ReleaseCurrentSnapshotV1,
    ) -> Result<Self, Error> {
        self.check_event(p, event, body, original)?;
        if original.snapshot().payload.as_ref() != replayed_snapshot.payload.as_ref() {
            return Err(invalid(
                "Release tail differs from original-cut single-policy evaluation",
            ));
        }
        let prepared = self.prepare(p, original.request(), replayed_snapshot)?;
        if prepared.delta != body.deltas[0] || prepared.first_result != body.first_result {
            return Err(invalid(
                "Release tail differs from its original complete transition",
            ));
        }
        Ok(prepared.next)
    }
    pub fn history_conclusion(
        &self,
        p: &CurrentProfile,
        event: &StoredEvent,
        body: &CurrentEventPayload,
        original: &ResolvedReleaseEventV1,
    ) -> Result<Value, Error> {
        self.check_event(p, event, body, original)?;
        Ok(
            json!({"kind":"release_current_history","record":original.record.as_json(),"receipt":EventReceipt::from(event),
            "authority":"historical_conclusion","current_eligibility":"not_evaluated"}),
        )
    }
    pub fn current(&self, snapshot: &ReleaseCurrentSnapshotV1) -> Result<Value, Error> {
        self.check_snapshot_identity(snapshot)?;
        Ok(
            json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":1,"kind":"release_current_read",
            "snapshot":snapshot,"latest":self.latest().map(|r|r.as_json()),
            "current_reconciliation":self.latest().is_some_and(|r|r.snapshot.basis_root==snapshot.basis_root&&snapshot.ready),
            "release_root":self.root,"write_authorized":false}),
        )
    }
}
impl PreparedReleaseCurrentV1 {
    pub fn next(&self) -> &ReleaseCurrentV1 {
        &self.next
    }
    pub fn request(&self) -> &ReleaseReconcileRequestV1 {
        self.record.request()
    }
    pub fn record(&self) -> &ReleaseCurrentRecordV1 {
        &self.record
    }
    pub fn delta(&self) -> &OwnerDelta {
        &self.delta
    }
    pub fn first_result(&self) -> &CanonicalPayload {
        &self.first_result
    }
    pub fn contents(&self) -> &[CurrentContentV1] {
        &self.contents
    }
    pub fn event_action(&self) -> ValidatedText {
        ValidatedText::new(ACTION).expect("fixed Release action")
    }
    pub fn event_subjects(&self) -> Vec<ObjectRef> {
        vec![ObjectRef::PlanRevision {
            plan_id: self.record.snapshot.plan_ref.plan_id.clone(),
            revision: self.record.snapshot.plan_ref.revision,
        }]
    }
    pub fn completed(
        &self,
        p: &CurrentProfile,
        event: &StoredEvent,
        body: &CurrentEventPayload,
    ) -> Result<(ReleaseCurrentV1, EventReceipt), Error> {
        let original = ResolvedReleaseEventV1 {
            record: Arc::clone(&self.record),
        };
        self.next.check_event(p, event, body, &original)?;
        checked(body.validate_against(p, Some(&self.before_roots)))?;
        if body.deltas.as_slice() != [self.delta.clone()]
            || body.first_result != self.first_result
            || root_of(&body.after_roots, CurrentOwner::Release)? != self.next.root()
        {
            return Err(invalid("durable Release differs from sealed preparation"));
        }
        Ok((self.next.clone(), EventReceipt::from(event)))
    }
}
