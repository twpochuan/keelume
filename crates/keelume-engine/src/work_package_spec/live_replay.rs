//! Pure live WorkPackage fold. Every event is admitted at its original prefix.
use super::live::*;
use super::live_current_facts::{direct_approval_value, selection_value};
use super::live_plan_facts::WorkPackagePlanFactsTableV4;
use super::live_policy::WorkPackageCandidateCoverageV1;
use super::{
    WorkPackageSpecErrorCodeV1 as Code, WorkPackageSpecErrorV1 as Error,
    WorkPackageSpecPlanContextV1,
};
use keelume_model::artifact::{PublishedArtifact, WorkPackageCandidatePublicationBindingV1};
use keelume_model::canonical::CanonicalJson;
use keelume_model::declaration::DeclarationPayload;
use keelume_model::event::{EventReceipt, OperationAddress, StoredEvent};
use keelume_model::{
    DeclarationState, GenerationId, PlanRef, Project, Sha256Digest, WorkPackageId,
    WorkPackageSpecRef,
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

pub(super) const WORK_PACKAGE_ENCODING: &str = "work_package_track_facts_v8";

pub(super) fn require_work_package_encoding(value: &Value) -> Result<(), Error> {
    if value.get("work_package_encoding").and_then(Value::as_str) != Some(WORK_PACKAGE_ENCODING) {
        return Err(invalid("unsupported WorkPackage current content encoding"));
    }
    Ok(())
}

// One retained-original BaselineApproved walk serves D and existing Finding policy.
impl WorkPackageCurrentV2 {
    pub fn qualified_approved_descends(
        &self,
        qualified: &WorkPackageQualifiedApprovalV1,
        target: &WorkPackageResolvedApprovalOriginalV1,
        ancestor: &WorkPackageSpecRef,
        ancestor_coordinate: &WorkPackageCurrentCoordinateV2,
        ancestor_artifact: &keelume_model::artifact::ArtifactRef,
    ) -> Result<bool, Error> {
        if qualified.work_package_root() != &self.root
            || qualified.project_id() != &self.project.id
            || qualified.generation_id() != &self.generation_id
            || target.provenance() != qualified.start_provenance()
            || target.record().reference() != qualified.approved_ref()
            || target.record().coordinate() != qualified.approval_coordinate()
            || ancestor.work_package_id != qualified.approved_ref().work_package_id
        {
            return Err(invalid(
                "Approved ancestry inputs do not share one qualified WorkPackage cut",
            ));
        }
        let track = self
            .work_packages
            .get(&ancestor.work_package_id)
            .ok_or_else(|| invalid("Approved ancestry WorkPackage is absent"))?;
        let before = track
            .originals
            .get(&ancestor_coordinate.sequence())
            .ok_or_else(|| invalid("Approved ancestry original is absent"))?;
        if before.metadata().candidate_ref != *ancestor
            || before.metadata().coordinate != *ancestor_coordinate
            || before.metadata().artifact != *ancestor_artifact
            || before.metadata().route != WorkPackageCandidateRouteV1::Approve
            || before.metadata().state != DeclarationState::Approved
            || before.receipt.is_none()
        {
            return Err(invalid(
                "Approved ancestry original differs from its exact locator",
            ));
        }
        let target_original = track
            .originals
            .get(&target.record().coordinate().sequence())
            .ok_or_else(|| invalid("Approved ancestry target is absent"))?;
        if target_original.metadata().candidate_ref != *target.record().reference()
            || target_original.metadata().coordinate != *target.record().coordinate()
            || target_original.metadata().route != WorkPackageCandidateRouteV1::Approve
            || target_original.metadata().state != DeclarationState::Approved
            || target_original.receipt.is_none()
            || target_original.metadata().artifact != *target.record().artifact_reference()
            || target_original.record.participant_basis.content_root()
                != target.record().candidate_content_root()
        {
            return Err(invalid(
                "Approved ancestry target differs from its qualified original",
            ));
        }
        self.retained_approved_descends(track, before, target_original)
    }

    /// Both endpoints must be complete originals in this WorkPackage acquisition.
    /// Self is a relationship; strict successor and Accepted policies are consumers' work.
    pub fn approved_ancestry_originals<'a>(
        &'a self,
        before: &'a WorkPackageResolvedApprovalOriginalV1,
        target: &'a WorkPackageResolvedApprovalOriginalV1,
    ) -> Result<Option<WorkPackageApprovedAncestryV1<'a>>, Error> {
        if before.record().reference().work_package_id
            != target.record().reference().work_package_id
        {
            return Err(invalid(
                "Approved ancestry endpoints belong to different WorkPackages",
            ));
        }
        let old = self.retained_approved_original(before)?;
        let new = self.retained_approved_original(target)?;
        let track = self
            .work_packages
            .get(&before.record().reference().work_package_id)
            .ok_or_else(|| invalid("Approved ancestry WorkPackage is absent"))?;
        if !self.retained_approved_descends(track, old, new)? {
            return Ok(None);
        }
        Ok(Some(WorkPackageApprovedAncestryV1 {
            project_id: &self.project.id,
            generation_id: &self.generation_id,
            work_package_root: &self.root,
            before,
            target,
        }))
    }

    fn retained_approved_original<'a>(
        &'a self,
        original: &WorkPackageResolvedApprovalOriginalV1,
    ) -> Result<&'a WorkPackageOriginalCandidateFactsV1, Error> {
        let record = original.record();
        if record.candidate().state != DeclarationState::Approved
            || record.participant_basis().generation_id() != &self.generation_id
            || record.plan_basis().project_id != self.project.id
        {
            return Err(invalid(
                "Approved original identity differs from this WorkPackage owner",
            ));
        }
        let retained = self
            .work_packages
            .get(&record.reference().work_package_id)
            .and_then(|track| track.originals.get(&record.coordinate().sequence()))
            .ok_or_else(|| invalid("Approved ancestry original is absent"))?;
        if retained.metadata().route != WorkPackageCandidateRouteV1::Approve
            || retained.metadata().state != DeclarationState::Approved
            || retained.metadata() != record.metadata()
            || retained.record.participant_basis.content_root() != record.candidate_content_root()
            || retained.receipt.as_ref() != Some(original.approval_receipt())
            || retained.record.value() != record.value()
        {
            return Err(invalid(
                "Approved ancestry original differs from its exact retained facts",
            ));
        }
        validate_original_receipt(
            original.approval_receipt(),
            &self.generation_id,
            record.coordinate(),
        )?;
        let expected = super::live_applicability::current_direct_approval(
            self.original_approval_proof(original.provenance(), original.source_cut)?,
            &self.plan_facts,
            &self.project.id,
            &self.generation_id,
            &record.reference().work_package_id,
            original.source_cut,
        )?;
        let actual = current_direct_proof(
            retained.metadata(),
            &retained.record.participant_basis,
            &retained.record.plan_basis,
        )?;
        if !super::live_current_facts::same_direct_approval_original(&expected, &actual) {
            return Err(invalid(
                "Approved ancestry provenance differs from its retained original",
            ));
        }
        Ok(retained)
    }

    fn retained_approved_descends(
        &self,
        track: &WorkPackageCurrentTrackV2,
        before: &WorkPackageOriginalCandidateFactsV1,
        target: &WorkPackageOriginalCandidateFactsV1,
    ) -> Result<bool, Error> {
        let ancestor = &before.metadata().candidate_ref;
        let ancestor_coordinate = &before.metadata().coordinate;
        let mut current = target;
        loop {
            let receipt = current
                .receipt
                .as_ref()
                .ok_or_else(|| invalid("Approved ancestry named predecessor lacks its receipt"))?;
            validate_original_receipt(
                receipt,
                &self.generation_id,
                &current.metadata().coordinate,
            )?;
            if current.metadata().candidate_ref == *ancestor {
                return Ok(current.metadata().coordinate == *ancestor_coordinate
                    && current.record.participant_basis.content_root()
                        == before.record.participant_basis.content_root());
            }
            if current.metadata().coordinate.sequence() <= ancestor_coordinate.sequence() {
                return Ok(false);
            }
            let Some(next) = original_lineage_sources(
                &current.record.value(),
                current.metadata(),
                &self.project,
                &self.generation_id,
            )?
            .into_iter()
            .find(|row| matches!(row.role, WorkPackageApprovalLineageRoleV1::BaselineApproved)) else {
                return Ok(false);
            };
            let source = track
                .originals
                .get(&next.coordinate.sequence())
                .ok_or_else(|| invalid("Approved ancestry named predecessor is absent"))?;
            if source.receipt.is_none()
                || source.metadata().coordinate != next.coordinate
                || source.metadata().candidate_ref != next.reference
                || source.metadata().route != WorkPackageCandidateRouteV1::Approve
                || source.metadata().state != DeclarationState::Approved
                || source.record.participant_basis.content_root() != &next.candidate_root
                || source.metadata().coordinate.sequence()
                    >= current.metadata().coordinate.sequence()
            {
                return Err(invalid("Approved ancestry named predecessor differs"));
            }
            current = source;
        }
    }
}

// Narrow consumers check the same record format as restoration without
// expanding its facts or acquiring retired candidate/support originals.
fn current_record_header(value: &Value) -> Result<&serde_json::Map<String, Value>, Error> {
    let row = super::live_codec::object(
        value,
        &[
            "work_package_encoding",
            "behavior_facts",
            "metadata",
            "participant_basis",
            "coverage",
            "sources",
            "plan_basis",
            "evolution",
            "inherited_findings",
            "reviews",
            "reviewer_occupancy",
        ],
    )?;
    require_work_package_encoding(value)?;
    Ok(row)
}

pub(super) fn current_record_value(row: &CurrentWorkPackageRecordV2) -> Value {
    json!({"work_package_encoding":WORK_PACKAGE_ENCODING,"metadata":row.metadata,
        "participant_basis":row.participant_basis,"behavior_facts":row.coverage.facts.current_value(),
        "coverage":super::live_policy::coverage_value(&row.coverage),
        "sources":super::live_evolution::source_rows_value(&row.sources,Some(&row.coverage.facts.plan_sources)),"plan_basis":row.plan_basis.current_value(),
        "evolution":row.evolution.as_ref().map(super::live_evolution::evolution_value),
        "inherited_findings":row.inherited_findings,"reviews":row.reviews,"reviewer_occupancy":row.reviewer_occupancy})
}
fn current_approved_value(row: &CurrentWorkPackageApprovedV2) -> Value {
    json!({"work_package_encoding":WORK_PACKAGE_ENCODING,"metadata":row.metadata,"participant_basis":row.participant_basis,
        "sources":super::live_evolution::source_set_value(&row.sources),"plan_basis":row.plan_basis.current_value()})
}

/// Canonical fields of this constructor only, never unvalidated source bytes.
/// The semantic preimage excludes only committed receipt fields. In particular this
/// is not a semantic seal: cold restoration still performs all its checks.
pub(super) struct CanonicalWorkPackageTrackFieldsV7 {
    direct_approvals: Vec<u8>,
    domain: Vec<u8>,
    generation_id: Vec<u8>,
    head: Vec<u8>,
    latest_approval: Vec<u8>,
    originals: Vec<u8>,
    original_payload: Vec<u8>,
    project_id: Vec<u8>,
    reviewed: Vec<u8>,
    work_package_id: Vec<u8>,
    track_version: Vec<u8>,
}

impl CanonicalWorkPackageTrackFieldsV7 {
    pub(super) fn new(
        project: &keelume_model::ProjectId,
        generation: &GenerationId,
        work_package: &WorkPackageId,
        head: Value,
        reviewed: Value,
        latest_approval: Value,
        direct_approvals: Value,
        originals: Value,
        original_payload: Value,
    ) -> Result<Self, Error> {
        // Canonical field envelopes preserve the original first-error order.
        Ok(Self {
            direct_approvals: Self::field("direct_approvals", direct_approvals)?,
            domain: Self::field("domain", json!("keelume/current/work_package-track/v8"))?,
            generation_id: Self::field("generation_id", json!(generation))?,
            head: Self::field("head", head)?,
            latest_approval: Self::field("latest_approval", latest_approval)?,
            originals: Self::field("originals", originals)?,
            original_payload: Self::field("originals", original_payload)?,
            project_id: Self::field("project_id", json!(project))?,
            reviewed: Self::field("reviewed", reviewed)?,
            work_package_id: Self::field("work_package_id", json!(work_package))?,
            track_version: Self::field("track_version", json!(8))?,
        })
    }

    fn field(key: &str, value: Value) -> Result<Vec<u8>, Error> {
        #[cfg(test)]
        let _work = super::live_policy::WorkPackageRootWorkScope::enter(
            super::live_policy::WorkPackageRootWorkKind::Track,
        );
        let mut field = serde_json::Map::new();
        field.insert(key.into(), value);
        // Keep the field envelope so canonical failures retain their original
        // JsonPointer prefix. No escaping or number policy is duplicated here.
        super::live_codec::bytes(&Value::Object(field))
    }

    fn object(fields: &[&[u8]]) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.push(b'{');
        for (index, field) in fields.iter().enumerate() {
            if index != 0 {
                bytes.push(b',');
            }
            // Every private field is one object produced by the canonical
            // encoder above, including its two enclosing braces.
            bytes.extend_from_slice(&field[1..field.len() - 1]);
        }
        bytes.push(b'}');
        bytes
    }

    pub(super) fn preimage(&self) -> Vec<u8> {
        Self::object(&[
            &self.direct_approvals,
            &self.domain,
            &self.generation_id,
            &self.head,
            &self.latest_approval,
            &self.originals,
            &self.project_id,
            &self.reviewed,
            &self.track_version,
            &self.work_package_id,
        ])
    }

    pub(super) fn payload(&self, digest: &Sha256Digest) -> Result<Box<[u8]>, Error> {
        let track_digest = Self::field("track_digest", json!(digest))?;
        Ok(Self::object(&[
            &self.direct_approvals,
            &self.head,
            &self.latest_approval,
            &self.original_payload,
            &self.reviewed,
            &track_digest,
            &self.work_package_id,
        ])
        .into_boxed_slice())
    }
}

/// A complete immutable track. Its canonical bytes are constructed only from
/// these typed fields; sharing a track never exposes a mutable record or byte
/// buffer. Candidate and review reducers replace the complete track.
#[derive(Debug)]
pub(super) struct WorkPackageCurrentTrackV2 {
    head: Arc<CurrentWorkPackageRecordV2>,
    reviewed: Option<Arc<CurrentWorkPackageRecordV2>>,
    latest_approval: Option<CurrentWorkPackageApprovedV2>,
    direct_approvals: Vec<WorkPackageDirectApprovalV2>,
    originals: BTreeMap<u64, Arc<WorkPackageOriginalCandidateFactsV1>>,
    digest: Sha256Digest,
    plan_facts: WorkPackagePlanFactsTableV4,
    canonical_bytes: Box<[u8]>,
}

impl WorkPackageCurrentTrackV2 {
    fn new(
        head: Arc<CurrentWorkPackageRecordV2>,
        reviewed: Option<Arc<CurrentWorkPackageRecordV2>>,
        latest_approval: Option<CurrentWorkPackageApprovedV2>,
        direct_approvals: Vec<WorkPackageDirectApprovalV2>,
        originals: BTreeMap<u64, Arc<WorkPackageOriginalCandidateFactsV1>>,
    ) -> Result<Arc<Self>, Error> {
        let work_package_id = &head.reference().work_package_id;
        if reviewed
            .as_ref()
            .is_some_and(|row| &row.reference().work_package_id != work_package_id)
            || latest_approval
                .as_ref()
                .is_some_and(|row| &row.reference().work_package_id != work_package_id)
            || direct_approvals
                .iter()
                .any(|row| &row.approved_ref.work_package_id != work_package_id)
        {
            return Err(invalid("current WorkPackage record crosses track identity"));
        }
        if !direct_approvals.windows(2).all(|pair| {
            (&pair[0].plan_ref.plan_id, pair[0].plan_ref.revision)
                < (&pair[1].plan_ref.plan_id, pair[1].plan_ref.revision)
        }) {
            return Err(invalid(
                "sealed track direct approvals are duplicated or unordered",
            ));
        }
        let mut plan_facts = WorkPackagePlanFactsTableV4::default();
        super::live_current_facts::record_facts(&mut plan_facts, &head)?;
        if let Some(row) = &reviewed {
            super::live_current_facts::record_facts(&mut plan_facts, row)?;
        }
        if let Some(row) = &latest_approval {
            super::live_current_facts::approval_facts(&mut plan_facts, row)?;
        }
        for proof in &direct_approvals {
            plan_facts.intern(Arc::clone(&proof.plan_basis.facts))?;
        }
        for original in originals.values() {
            original.collect_plan_facts(&mut plan_facts)?;
        }
        let fields = CanonicalWorkPackageTrackFieldsV7::new(
            &head.plan_basis.project_id,
            &head.plan_basis.plan_artifact.generation_id,
            work_package_id,
            current_record_value(&head),
            json!(reviewed.as_deref().map(current_record_value)),
            json!(latest_approval.as_ref().map(current_approved_value)),
            json!(
                direct_approvals
                    .iter()
                    .map(direct_approval_value)
                    .collect::<Vec<_>>()
            ),
            json!(
                originals
                    .values()
                    .map(|row| row.record.value())
                    .collect::<Vec<_>>()
            ),
            json!(
                originals
                    .values()
                    .map(|row| row.value())
                    .collect::<Vec<_>>()
            ),
        )?;
        // The temporary complete preimage is released before building the
        // persistent object. Original semantics and receipt-bearing payload are
        // deliberately separate; the latter is bound by the Store publication.
        let digest = {
            let preimage = fields.preimage();
            let root = crate::compile::sha256(&preimage);
            #[cfg(test)]
            {
                let _work = super::live_policy::WorkPackageRootWorkScope::enter(
                    super::live_policy::WorkPackageRootWorkKind::Track,
                );
                super::live_policy::observe_work_package_hash(1, 1, preimage.len());
            }
            root
        };
        let canonical_bytes = fields.payload(&digest)?;
        Ok(Arc::new(Self {
            head,
            reviewed,
            latest_approval,
            direct_approvals,
            originals,
            digest,
            plan_facts,
            canonical_bytes,
        }))
    }

    pub(super) fn head(&self) -> &CurrentWorkPackageRecordV2 {
        &self.head
    }

    pub(super) fn reviewed(&self) -> Option<&CurrentWorkPackageRecordV2> {
        self.reviewed.as_deref()
    }

    pub(super) fn latest_approval(&self) -> Option<&CurrentWorkPackageApprovedV2> {
        self.latest_approval.as_ref()
    }

    pub(super) fn direct_approvals(&self) -> &[WorkPackageDirectApprovalV2] {
        &self.direct_approvals
    }

    pub(super) fn with_head(&self, head: CurrentWorkPackageRecordV2) -> Result<Arc<Self>, Error> {
        if head.reference() != self.head.reference() {
            return Err(invalid(
                "WorkPackage review replacement changed its candidate reference",
            ));
        }
        Self::new(
            Arc::new(head),
            self.reviewed.clone(),
            self.latest_approval.clone(),
            self.direct_approvals.clone(),
            self.originals.clone(),
        )
    }
}

/// Exact WorkPackage3 persistence in canonical key order. Sealed facts and tracks
/// contribute original bytes; root calculation uses their verified digests.
fn emit_current_state(
    work_packages: &BTreeMap<WorkPackageId, Arc<WorkPackageCurrentTrackV2>>,
    plan_facts: &WorkPackagePlanFactsTableV4,
    selection: Option<&WorkPackageCurrentSelectionV2>,
    decision_authority: &super::live_decision::WorkPackageDecisionAuthorityV2,
    mut emit: impl FnMut(&[u8]) -> Result<(), Error>,
) -> Result<(), Error> {
    emit(b"{\"decision_authority\":")?;
    emit(&super::live_codec::bytes(&json!(decision_authority))?)?;
    emit(b",\"plan_facts\":[")?;
    for (index, facts) in plan_facts.entries().enumerate() {
        if index != 0 {
            emit(b",")?;
        }
        emit(facts.canonical_entry())?;
    }
    emit(b"]")?;
    emit(b",\"selection\":")?;
    emit(&super::live_codec::bytes(&json!(
        selection.map(selection_value)
    ))?)?;
    emit(b",\"work_package_encoding\":")?;
    emit(&super::live_codec::bytes(&json!(WORK_PACKAGE_ENCODING))?)?;
    emit(b",\"work_packages\":[")?;
    for (index, (work_package, track)) in work_packages.iter().enumerate() {
        if work_package != &track.head.reference().work_package_id {
            return Err(invalid(
                "current WorkPackage map key differs from its sealed track",
            ));
        }
        if index != 0 {
            emit(b",")?;
        }
        emit(&track.canonical_bytes)?;
    }
    emit(b"]}")
}

/// Cold restoration compares every independently re-encoded typed byte with
/// the original. This is not the owner semantic root and is not a hot-prefix pass.
fn require_exact_current_state(
    work_packages: &BTreeMap<WorkPackageId, Arc<WorkPackageCurrentTrackV2>>,
    plan_facts: &WorkPackagePlanFactsTableV4,
    selection: Option<&WorkPackageCurrentSelectionV2>,
    decision_authority: &super::live_decision::WorkPackageDecisionAuthorityV2,
    expected: &[u8],
) -> Result<(), Error> {
    let mut remaining = expected;
    emit_current_state(
        work_packages,
        plan_facts,
        selection,
        decision_authority,
        |chunk| {
            remaining = remaining
                .strip_prefix(chunk)
                .ok_or_else(|| invalid("current WorkPackage base root or exact payload differs"))?;
            Ok(())
        },
    )?;
    if !remaining.is_empty() {
        return Err(invalid(
            "current WorkPackage base root or exact payload differs",
        ));
    }
    Ok(())
}

fn validate_current_metadata(
    project: &Project,
    generation: &GenerationId,
    cut: u64,
    row: &WorkPackageCurrentMetadataV2,
) -> Result<(), Error> {
    if row.coordinate.sequence > cut
        || row.selection_coordinate.sequence >= row.coordinate.sequence
        || row.artifact.protocol != keelume_model::NG_PROTOCOL
        || row.artifact.generation_id != *generation
        || row.artifact.path
            != format!(
                ".keelume/work_packages/{}/revisions/{}.md",
                row.candidate_ref.work_package_id.as_str(),
                row.candidate_ref.revision.get()
            )
        || row.previous.as_ref().is_some_and(|previous| {
            previous.work_package_id != row.candidate_ref.work_package_id
                || previous.revision.get().checked_add(1) != Some(row.candidate_ref.revision.get())
        })
        || (row.previous.is_none()
            && (row.candidate_ref.revision.get() != 1
                || row.route != WorkPackageCandidateRouteV1::SaveDraft))
    {
        return Err(invalid(
            "current WorkPackage metadata has a wrong original coordinate, predecessor or artifact identity",
        ));
    }
    if let Some(approval) = &row.approval {
        let declared = row.approval_declaration.as_ref().ok_or_else(|| {
            invalid("current Approved WorkPackage lacks its admitted decision original")
        })?;
        if row.previous.as_ref() != Some(&approval.reviewed_frozen_ref)
            || declared.reviewed_frozen_ref != approval.reviewed_frozen_ref
            || declared.finding_batch_root != approval.finding_batch_root
            || match &declared.decision {
                DeclaredWorkPackageDecisionV1::Human { original, .. } => &original.subject_root,
                DeclaredWorkPackageDecisionV1::Delegated { subject_root, .. } => subject_root,
            } != &approval.decision_subject_root
        {
            return Err(invalid(
                "current WorkPackage approval conclusion differs from its original reviewed subject",
            ));
        }
    }
    for grant in row
        .approval
        .iter()
        .filter_map(|approval| approval.resolved_grant.as_ref())
        .chain(
            row.baseline_change
                .iter()
                .filter_map(|change| change.resolved_grant.as_ref()),
        )
    {
        if grant.project_id != project.id
            || grant.work_package_id != row.candidate_ref.work_package_id
            || grant.plan_ref != row.plan_ref
        {
            return Err(invalid(
                "current WorkPackage decision grant identity differs",
            ));
        }
    }
    Ok(())
}

/// Normalized owner semantics, with no acquired artifact or event dependency.
#[derive(Clone, Debug)]
struct WorkPackageRecordFactsV1 {
    metadata: WorkPackageCurrentMetadataV2,
    participant_basis: crate::identity::DeclaredParticipantBasisV1,
    coverage: WorkPackageCandidateCoverageV1,
    sources: Vec<WorkPackageCommitmentSourceV1>,
    plan_basis: super::live_applicability::WorkPackagePlanBasisV2,
    evolution: Option<WorkPackageEvolutionV1>,
    inherited_findings: Vec<WorkPackageProjectedFindingV2>,
    reviews: Vec<WorkPackageReviewRecordV1>,
    reviewer_occupancy: Vec<(
        super::WorkPackageSpecReviewSlotV1,
        keelume_model::DeclaredRef,
    )>,
}

impl WorkPackageRecordFactsV1 {
    fn from_record(record: &CurrentWorkPackageRecordV2) -> Self {
        Self {
            metadata: record.metadata.clone(),
            participant_basis: record.participant_basis.clone(),
            coverage: record.coverage.clone(),
            sources: record.sources.clone(),
            plan_basis: record.plan_basis.clone(),
            evolution: record.evolution.clone(),
            inherited_findings: record.inherited_findings.clone(),
            reviews: record.reviews.clone(),
            reviewer_occupancy: record.reviewer_occupancy.clone(),
        }
    }

    fn into_record(self, artifact: Arc<PublishedArtifact>) -> CurrentWorkPackageRecordV2 {
        CurrentWorkPackageRecordV2 {
            artifact,
            metadata: self.metadata,
            participant_basis: self.participant_basis,
            coverage: self.coverage,
            sources: self.sources,
            plan_basis: self.plan_basis,
            evolution: self.evolution,
            inherited_findings: self.inherited_findings,
            reviews: self.reviews,
            reviewer_occupancy: self.reviewer_occupancy,
        }
    }

    fn value(&self) -> Value {
        json!({"work_package_encoding":WORK_PACKAGE_ENCODING,"metadata":self.metadata,
            "participant_basis":self.participant_basis,"behavior_facts":self.coverage.facts.current_value(),
            "coverage":super::live_policy::coverage_value(&self.coverage),
            "sources":super::live_evolution::source_rows_value(&self.sources,Some(&self.coverage.facts.plan_sources)),
            "plan_basis":self.plan_basis.current_value(),
            "evolution":self.evolution.as_ref().map(super::live_evolution::evolution_value),
            "inherited_findings":self.inherited_findings,"reviews":self.reviews,
            "reviewer_occupancy":self.reviewer_occupancy})
    }
}

fn restore_record_facts(
    project: &Project,
    generation: &GenerationId,
    table: &WorkPackagePlanFactsTableV4,
    cut: u64,
    value: &Value,
) -> Result<WorkPackageRecordFactsV1, Error> {
    use super::live_codec::{array, bytes, object};
    let row = current_record_header(value)?;
    let metadata = super::live_wire::current_metadata(&row["metadata"])?;
    validate_current_metadata(project, generation, cut, &metadata)?;
    let participant_basis =
        crate::identity::DeclaredParticipantBasisV1::from_json(&bytes(&row["participant_basis"])?)
            .map_err(invalid)?;
    let facts =
        super::live_basis::WorkPackageBehaviorFactsV1::from_value(&row["behavior_facts"], table)?;
    let sources = super::live_evolution::current_sources(&row["sources"], Arc::clone(&facts))?;
    let plan_basis = super::live_applicability::WorkPackagePlanBasisV2::from_current_value(
        &row["plan_basis"],
        table,
        &project.id,
        generation,
        &metadata.candidate_ref.work_package_id,
    )?;
    let evolution = if row["evolution"].is_null() {
        None
    } else {
        Some(super::live_evolution::current_evolution(
            &row["evolution"],
            table,
            generation,
            &project.id,
            &metadata.candidate_ref.work_package_id,
            metadata.coordinate.sequence - 1,
            Arc::clone(&facts),
            &sources,
        )?)
    };
    let coverage = super::live_policy::current_coverage(
        &row["coverage"],
        facts,
        evolution.as_ref(),
        metadata.correspondence.as_ref(),
    )?;
    let inherited_findings = array(&row["inherited_findings"])?
        .iter()
        .map(|value| {
            let row = object(value, &["open", "original_interaction_dependents"])?;
            Ok(WorkPackageProjectedFindingV2 {
                open: super::live_review_wire::current_open_finding(&row["open"])?,
                original_interaction_dependents: array(&row["original_interaction_dependents"])?
                    .iter()
                    .map(super::live_review_wire::key)
                    .collect::<Result<Vec<_>, _>>()?,
            })
        })
        .collect::<Result<Vec<_>, Error>>()?;
    let reviews = array(&row["reviews"])?
        .iter()
        .map(super::live_review_wire::current_review)
        .collect::<Result<Vec<_>, _>>()?;
    let reviewer_occupancy = array(&row["reviewer_occupancy"])?
        .iter()
        .map(|value| {
            let row = array(value)?;
            if row.len() != 2 {
                return Err(invalid(
                    "current WorkPackage reviewer occupancy must contain a slot/reference pair",
                ));
            }
            Ok((
                super::live_review_wire::slot(&row[0])?,
                super::live_codec::reference(&row[1])?,
            ))
        })
        .collect::<Result<Vec<_>, Error>>()?;
    Ok(WorkPackageRecordFactsV1 {
        metadata,
        participant_basis,
        coverage,
        sources,
        plan_basis,
        evolution,
        inherited_findings,
        reviews,
        reviewer_occupancy,
    })
}

fn restore_current_record(
    project: &Project,
    generation: &GenerationId,
    table: &WorkPackagePlanFactsTableV4,
    cut: u64,
    value: &Value,
    artifact: Arc<PublishedArtifact>,
) -> Result<CurrentWorkPackageRecordV2, Error> {
    let record =
        restore_record_facts(project, generation, table, cut, value)?.into_record(artifact);
    validate_current_record(project, generation, cut, &record)?;
    Ok(record)
}

/// Original candidate semantics survive event retirement. A committed receipt
/// is stored separately because its event digest includes this owner's root.
/// The Store's exact base publication binds these bytes; the semantic root is
/// not an independent proof of historical ledger membership.
#[derive(Clone, Debug)]
pub(super) struct WorkPackageOriginalCandidateFactsV1 {
    record: WorkPackageRecordFactsV1,
    receipt: Option<EventReceipt>,
}

impl WorkPackageApprovalOriginalRecordV1 {
    fn from_original(original: Arc<WorkPackageOriginalCandidateFactsV1>) -> Result<Self, Error> {
        let candidate = original.candidate();
        let markdown_body = original.markdown()?.to_owned();
        Ok(Self {
            original,
            candidate,
            markdown_body,
        })
    }

    pub fn candidate(&self) -> &keelume_model::WorkPackageSpecRevision {
        &self.candidate
    }
    pub fn reference(&self) -> &WorkPackageSpecRef {
        &self.original.record.metadata.candidate_ref
    }
    pub fn artifact_reference(&self) -> &keelume_model::artifact::ArtifactRef {
        &self.original.record.metadata.artifact
    }
    pub fn markdown_body(&self) -> &str {
        &self.markdown_body
    }
    pub fn coordinate(&self) -> &WorkPackageCurrentCoordinateV2 {
        &self.original.record.metadata.coordinate
    }
    pub fn plan_ref(&self) -> &PlanRef {
        &self.original.record.metadata.plan_ref
    }
    pub fn participant_basis(&self) -> &crate::identity::DeclaredParticipantBasisV1 {
        &self.original.record.participant_basis
    }
    pub fn candidate_content_root(&self) -> &Sha256Digest {
        self.participant_basis().content_root()
    }
    pub fn risk(&self) -> &super::WorkPackageSpecRiskDeclarationV1 {
        &self.original.record.metadata.risk
    }
    pub fn milestone_bindings(&self) -> &[super::MilestoneVerificationBindingDraftV1] {
        &self.original.record.metadata.milestone_bindings
    }
    pub(super) fn metadata(&self) -> &WorkPackageCurrentMetadataV2 {
        &self.original.record.metadata
    }
    pub(super) fn plan_basis(&self) -> &super::live_applicability::WorkPackagePlanBasisV2 {
        &self.original.record.plan_basis
    }
    pub(super) fn coverage(&self) -> &WorkPackageCandidateCoverageV1 {
        &self.original.record.coverage
    }
    fn value(&self) -> Value {
        self.original.record.value()
    }
}

impl WorkPackageOriginalCandidateFactsV1 {
    pub(super) fn metadata(&self) -> &WorkPackageCurrentMetadataV2 {
        &self.record.metadata
    }

    fn from_record(record: &CurrentWorkPackageRecordV2) -> Self {
        let mut facts = WorkPackageRecordFactsV1::from_record(record);
        // A candidate's original never includes later review mutations.
        facts.reviews.clear();
        facts.reviewer_occupancy.clear();
        Self {
            record: facts,
            receipt: None,
        }
    }

    fn value(&self) -> Value {
        json!({"record":self.record.value(),"receipt":self.receipt})
    }

    fn candidate(&self) -> keelume_model::WorkPackageSpecRevision {
        let mut candidate = self.record.coverage.facts.candidate.clone();
        if self.record.metadata.route == WorkPackageCandidateRouteV1::Approve
            && self.record.evolution.is_some()
        {
            candidate.revision = self.record.metadata.candidate_ref.revision;
            candidate.state = self.record.metadata.state;
        }
        candidate
    }

    fn markdown(&self) -> Result<&str, Error> {
        let mut sources = self
            .record
            .sources
            .iter()
            .filter(|source| source.key == json!({"kind":"work_package_markdown"}));
        let body = sources
            .next()
            .and_then(|source| source.content.literal_value())
            .and_then(Value::as_str)
            .ok_or_else(|| {
                invalid("WorkPackage original lacks its complete Markdown source facts")
            })?;
        if sources.next().is_some() {
            return Err(invalid(
                "WorkPackage original duplicates its Markdown source facts",
            ));
        }
        Ok(body)
    }

    fn collect_plan_facts(&self, table: &mut WorkPackagePlanFactsTableV4) -> Result<(), Error> {
        let record = &self.record;
        table.intern(Arc::clone(record.coverage.facts.plan_sources.plan()))?;
        table.intern(Arc::clone(&record.plan_basis.facts))?;
        super::live_current_facts::source_facts(table, &record.sources)?;
        if let Some(evolution) = &record.evolution {
            super::live_current_facts::source_facts(
                table,
                &evolution.commitment_delta.before_sources,
            )?;
            super::live_current_facts::source_facts(
                table,
                &evolution.commitment_delta.after_sources,
            )?;
            for impact in &evolution.interactions {
                for endpoint in [impact.before.as_ref(), impact.after.as_ref()]
                    .into_iter()
                    .flatten()
                {
                    for basis in [&endpoint.guarantee, &endpoint.full_basis] {
                        if let Some(facts) = basis.plan_facts() {
                            table.intern(Arc::clone(facts))?;
                        }
                    }
                }
            }
        }
        Ok(())
    }

    fn validate(
        &self,
        project: &Project,
        generation: &GenerationId,
        cut: u64,
    ) -> Result<(), Error> {
        let record = &self.record;
        let metadata = &record.metadata;
        validate_current_metadata(project, generation, cut, metadata)?;
        let candidate = self.candidate();
        let content = WorkPackageCandidateContentV2 {
            candidate: &candidate,
            risk: &metadata.risk,
            milestone_bindings: &metadata.milestone_bindings,
            markdown_body: self.markdown()?,
            evolution: metadata.correspondence.as_ref(),
        };
        let root =
            super::live_wire::content_root(generation, &project.id, &metadata.plan_ref, content)?;
        let semantic = CanonicalJson::new(
            crate::Compiler::semantic_projection(&DeclarationPayload::WorkPackageSpec(
                candidate.clone(),
            ))
            .map_err(|error| invalid(error.to_string()))?,
        )
        .map_err(|error| invalid(error.to_string()))?;
        if !matches!(
            metadata.state,
            DeclarationState::Frozen | DeclarationState::Approved
        ) || !matches!(
            (metadata.state, metadata.route),
            (
                DeclarationState::Frozen,
                WorkPackageCandidateRouteV1::Freeze | WorkPackageCandidateRouteV1::ReviseFrozen
            ) | (
                DeclarationState::Approved,
                WorkPackageCandidateRouteV1::Approve
            )
        ) || metadata.approval.is_some() != (metadata.state == DeclarationState::Approved)
            || metadata.approval_declaration.is_some()
                != (metadata.state == DeclarationState::Approved)
            || candidate.work_package_id != metadata.candidate_ref.work_package_id
            || candidate.revision != metadata.candidate_ref.revision
            || candidate.state != metadata.state
            || candidate.behavior_contract.is_none()
            || candidate.semantic_inventory.is_some()
            || metadata.artifact.semantic_digest != crate::compile::sha256(semantic.as_bytes())
            || metadata.artifact.content_digest != super::live_policy::digest(&json!(candidate))?
            || record.participant_basis.generation_id() != generation
            || record.participant_basis.content_root() != &root
            || record.participant_basis.previous_root().is_some() != metadata.previous.is_some()
            || record.coverage.risk
                != super::state::normalize_risk(metadata.risk.clone(), &candidate)?
            || record.coverage.semantic_digest != metadata.artifact.semantic_digest
            || record.plan_basis.plan_ref != metadata.plan_ref
            || record.plan_basis.facts.root() != record.coverage.facts.plan_sources.plan().root()
            || !record.plan_basis.present
            || record.evolution.is_some() != metadata.correspondence.is_some()
            || !record.reviews.is_empty()
            || !record.reviewer_occupancy.is_empty()
        {
            return Err(invalid(
                "WorkPackage retained original candidate semantics differ",
            ));
        }
        if metadata.route == WorkPackageCandidateRouteV1::Approve
            && record.evolution.is_some()
            && (record.coverage.facts.candidate.state != DeclarationState::Frozen
                || metadata.previous.as_ref().is_none_or(|previous| {
                    previous.work_package_id != record.coverage.facts.candidate.work_package_id
                        || previous.revision != record.coverage.facts.candidate.revision
                }))
        {
            return Err(invalid(
                "WorkPackage original lost its reviewed Frozen coverage facts",
            ));
        }
        let author = keelume_model::DeclaredContributionV1 {
            declared_reference: metadata.author_reference.clone(),
            role: keelume_model::DeclaredContributionRoleV1::Preparer,
            source_operation_epoch: metadata.coordinate.operation_epoch,
            source_operation_id: metadata.coordinate.operation_id.clone(),
            target: keelume_model::DeclaredContributionTargetV1::CandidateContent {
                content_root: root.clone(),
            },
        };
        if metadata.route != WorkPackageCandidateRouteV1::Approve
            && !record.participant_basis.participants().contains(&author)
            || record
                .participant_basis
                .participants()
                .iter()
                .any(|contribution| {
                    contribution.source_operation_epoch == metadata.coordinate.operation_epoch
                        && contribution.source_operation_id == metadata.coordinate.operation_id
                        && (metadata.route == WorkPackageCandidateRouteV1::Approve
                            || contribution.target != author.target)
                })
            || !record
                .inherited_findings
                .windows(2)
                .all(|pair| pair[0].open.finding.finding_root < pair[1].open.finding.finding_root)
            || record.inherited_findings.iter().any(|row| {
                row.open.finding.source_candidate_ref.work_package_id
                    != metadata.candidate_ref.work_package_id
                    || row.open.finding.source_candidate_ref.revision
                        >= metadata.candidate_ref.revision
                    || !record
                        .coverage
                        .required_slots
                        .contains(&row.open.disposition_slot)
            })
        {
            return Err(invalid(
                "WorkPackage original participation or Finding facts differ",
            ));
        }
        if let Some(evolution) = &record.evolution {
            let reviewed_root = metadata
                .approval_declaration
                .as_ref()
                .map_or(&root, |approval| &approval.reviewed_candidate_root);
            let mut comparison = super::live_basis::WorkPackageFactsPairEq::default();
            if !comparison.same_rows(&evolution.commitment_delta.after_sources, &record.sources)?
                || evolution.lineage["target_candidate_root"] != json!(reviewed_root)
                || evolution.previous_frozen.work_package_id
                    != metadata.candidate_ref.work_package_id
            {
                return Err(invalid(
                    "WorkPackage original evolution target or source facts differ",
                ));
            }
        }
        if let Some(receipt) = &self.receipt {
            validate_original_receipt(receipt, generation, &metadata.coordinate)?;
        }
        Ok(())
    }

    fn from_value(
        project: &Project,
        generation: &GenerationId,
        table: &WorkPackagePlanFactsTableV4,
        cut: u64,
        value: &Value,
    ) -> Result<Self, Error> {
        use super::live_codec::{digest, number, object, string};
        let value = object(value, &["record", "receipt"])?;
        let record = restore_record_facts(project, generation, table, cut, &value["record"])?;
        let row = object(
            &value["receipt"],
            &[
                "protocol",
                "generation_id",
                "operation_id",
                "sequence",
                "draft_digest",
                "event_digest",
            ],
        )?;
        let receipt = EventReceipt {
            protocol: string(&row["protocol"])?.to_owned(),
            generation_id: GenerationId::new(string(&row["generation_id"])?)
                .map_err(|error| invalid(error.to_string()))?,
            operation_id: digest(&row["operation_id"])?,
            sequence: number(&row["sequence"])?,
            draft_digest: digest(&row["draft_digest"])?,
            event_digest: digest(&row["event_digest"])?,
        };
        let result = Self {
            record,
            receipt: Some(receipt),
        };
        result.validate(project, generation, cut)?;
        Ok(result)
    }
}

pub(super) fn validate_original_receipt(
    receipt: &EventReceipt,
    generation: &GenerationId,
    coordinate: &WorkPackageCurrentCoordinateV2,
) -> Result<(), Error> {
    if receipt.protocol != keelume_model::NG_PROTOCOL
        || &receipt.generation_id != generation
        || receipt.operation_id != coordinate.operation_id
        || receipt.sequence != coordinate.sequence
    {
        return Err(invalid(
            "WorkPackage original receipt differs from its admitted candidate coordinate",
        ));
    }
    Ok(())
}

/// All Approved originals remain addressable by active bindings and carry.
/// Frozen originals are retained only as the current endpoint, an approval's
/// reviewed source, or a named comparison endpoint. Drafts are never retained.
fn retained_original_sequences(
    head: &CurrentWorkPackageRecordV2,
    originals: &BTreeMap<u64, Arc<WorkPackageOriginalCandidateFactsV1>>,
) -> Result<BTreeSet<u64>, Error> {
    let by_revision = originals
        .values()
        .map(|row| {
            (
                row.metadata().candidate_ref.revision,
                row.metadata().coordinate.sequence,
            )
        })
        .collect::<BTreeMap<_, _>>();
    let mut necessary = BTreeSet::new();
    let mut add_lineage = |evolution: Option<&WorkPackageEvolutionV1>| -> Result<(), Error> {
        if let Some(evolution) = evolution {
            for name in ["baseline_approved", "previous_frozen"] {
                if !evolution.lineage[name].is_null() {
                    necessary.insert(
                        super::live_codec::coordinate(&evolution.lineage[name]["coordinate"])?
                            .sequence,
                    );
                }
            }
        }
        Ok(())
    };
    add_lineage(head.evolution.as_ref())?;
    for original in originals
        .values()
        .filter(|row| row.metadata().state == DeclarationState::Approved)
    {
        add_lineage(original.record.evolution.as_ref())?;
    }
    if head.candidate().state == DeclarationState::Frozen {
        necessary.insert(head.coordinate().sequence);
    }
    for original in originals
        .values()
        .filter(|row| row.metadata().state == DeclarationState::Approved)
    {
        necessary.insert(original.metadata().coordinate.sequence);
        let previous = original.metadata().previous.as_ref().ok_or_else(|| {
            invalid("WorkPackage original approval lacks its reviewed predecessor")
        })?;
        let frozen = by_revision.get(&previous.revision).ok_or_else(|| {
            invalid("WorkPackage original approval lost its reviewed Frozen facts")
        })?;
        necessary.insert(*frozen);
    }
    Ok(necessary)
}

fn validate_original_closure(
    project: &Project,
    generation: &GenerationId,
    head: &CurrentWorkPackageRecordV2,
    originals: &BTreeMap<u64, Arc<WorkPackageOriginalCandidateFactsV1>>,
    direct_approvals: &[WorkPackageDirectApprovalV2],
) -> Result<(), Error> {
    if originals.keys().copied().collect::<BTreeSet<_>>()
        != retained_original_sequences(head, originals)?
    {
        return Err(invalid(
            "WorkPackage retained original closure is incomplete or contains unnecessary endpoints",
        ));
    }
    validate_current_lineage_originals(head, originals)?;
    let by_revision = originals
        .values()
        .map(|row| (row.metadata().candidate_ref.revision, row))
        .collect::<BTreeMap<_, _>>();
    let mut previous_coordinate = None;
    let mut previous_approval = None;
    let mut latest_by_plan = BTreeMap::new();
    for original in by_revision.values() {
        let metadata = original.metadata();
        if previous_coordinate.is_some_and(|sequence| sequence >= metadata.coordinate.sequence) {
            return Err(invalid(
                "WorkPackage original revisions disagree with their event order",
            ));
        }
        previous_coordinate = Some(metadata.coordinate.sequence);
        if metadata.state == DeclarationState::Approved {
            if metadata
                .correspondence
                .as_ref()
                .and_then(|row| row.baseline_approved.as_ref())
                != previous_approval
            {
                return Err(invalid(
                    "WorkPackage retained approval chain skips or changes its preceding Approved original",
                ));
            }
            previous_approval = Some(&metadata.candidate_ref);
            latest_by_plan.insert(
                (&metadata.plan_ref.plan_id, metadata.plan_ref.revision),
                metadata.coordinate.sequence,
            );
        }
    }
    if latest_by_plan.len() != direct_approvals.len() {
        return Err(invalid(
            "WorkPackage retained originals and direct approval Plan set differ",
        ));
    }
    let mut operations = BTreeSet::new();
    let mut revisions = BTreeSet::new();
    for (sequence, original) in originals {
        let metadata = original.metadata();
        if *sequence != metadata.coordinate.sequence
            || metadata.coordinate.sequence > head.coordinate().sequence
            || metadata.candidate_ref.work_package_id != head.reference().work_package_id
            || metadata.candidate_ref.revision > head.reference().revision
            || !operations.insert((
                metadata.coordinate.operation_epoch,
                &metadata.coordinate.operation_id,
            ))
            || !revisions.insert(metadata.candidate_ref.revision)
            || original
                .record
                .participant_basis
                .participants()
                .iter()
                .any(|participant| !head.participant_basis.participants().contains(participant))
        {
            return Err(invalid(
                "WorkPackage original identity, ordering or source cut differs",
            ));
        }
        if metadata.candidate_ref == *head.reference()
            && original.record.value()
                != WorkPackageOriginalCandidateFactsV1::from_record(head)
                    .record
                    .value()
        {
            return Err(invalid(
                "WorkPackage current head differs from its original candidate facts",
            ));
        }
        if metadata.state != DeclarationState::Approved {
            continue;
        }
        let declaration = metadata.approval_declaration.as_ref().ok_or_else(|| {
            invalid("WorkPackage retained approval lacks its original declaration")
        })?;
        let frozen = metadata
            .previous
            .as_ref()
            .and_then(|previous| by_revision.get(&previous.revision))
            .ok_or_else(|| {
                invalid("WorkPackage retained approval lost its reviewed Frozen facts")
            })?;
        if frozen.metadata().state != DeclarationState::Frozen
            || frozen.metadata().coordinate.sequence >= metadata.coordinate.sequence
            || metadata.approval.as_ref().is_none_or(|approval| {
                approval.reviewed_frozen_ref != frozen.metadata().candidate_ref
            })
            || declaration.reviewed_candidate_root
                != *frozen.record.participant_basis.content_root()
            || declaration.reviewed_participant_basis_root
                != *frozen.record.participant_basis.root()
            || declaration.reviewed_coverage_root != *frozen.record.coverage.root()
            || metadata.author_reference != frozen.metadata().author_reference
            || metadata.plan_ref != frozen.metadata().plan_ref
            || metadata.risk != frozen.metadata().risk
            || metadata.milestone_bindings != frozen.metadata().milestone_bindings
            || metadata.correspondence != frozen.metadata().correspondence
            || metadata.baseline_change.is_none()
                && (metadata.selection_coordinate != frozen.metadata().selection_coordinate
                    || metadata.selection_event_digest != frozen.metadata().selection_event_digest
                    || metadata.selection_occurrence_root
                        != frozen.metadata().selection_occurrence_root)
            || !super::live_evolution::same_evolution_originals(
                original.record.evolution.as_ref(),
                frozen.record.evolution.as_ref(),
            )?
        {
            return Err(invalid(
                "WorkPackage retained approval differs from its actual reviewed Frozen original",
            ));
        }
        original
            .record
            .participant_basis
            .validate_successor(
                Some(&frozen.record.participant_basis),
                generation,
                original.record.participant_basis.content_root(),
                &[],
            )
            .map_err(invalid)?;
        let old_candidate = frozen.candidate();
        let old = WorkPackageCandidateContentV2 {
            candidate: &old_candidate,
            risk: &frozen.metadata().risk,
            milestone_bindings: &frozen.metadata().milestone_bindings,
            markdown_body: frozen.markdown()?,
            evolution: frozen.metadata().correspondence.as_ref(),
        };
        candidate_transition(
            Some(old),
            WorkPackageCandidateRouteV1::Approve,
            &original.candidate(),
            original.markdown()?,
        )?;
        original_plan_dependencies(project, generation, original, originals)?;
    }
    for proof in direct_approvals {
        if latest_by_plan.get(&(&proof.plan_ref.plan_id, proof.plan_ref.revision))
            != Some(&proof.coordinate.sequence)
        {
            return Err(invalid(
                "WorkPackage direct approval is not its Plan's latest original",
            ));
        }
        let original = originals
            .get(&proof.coordinate.sequence)
            .ok_or_else(|| invalid("WorkPackage direct approval has no retained original"))?;
        let actual = current_direct_proof(
            original.metadata(),
            &original.record.participant_basis,
            &original.record.plan_basis,
        )?;
        if !super::live_current_facts::same_direct_approval_original(proof, &actual) {
            return Err(invalid(
                "WorkPackage direct approval differs from its retained original facts",
            ));
        }
    }
    Ok(())
}

fn add_lineage_plan_dependency(
    dependencies: &mut Vec<(PlanRef, Sha256Digest)>,
    record: &Value,
    target_coordinate: &WorkPackageCurrentCoordinateV2,
    endpoint: &WorkPackageApprovalLineageOriginalV1,
    metadata: &WorkPackageCurrentMetadataV2,
    participants: &crate::identity::DeclaredParticipantBasisV1,
    source: &Value,
) -> Result<(), Error> {
    let expected_state = match endpoint.role {
        WorkPackageApprovalLineageRoleV1::BaselineApproved => DeclarationState::Approved,
        WorkPackageApprovalLineageRoleV1::PreviousFrozen => DeclarationState::Frozen,
    };
    if metadata.coordinate != endpoint.coordinate
        || metadata.coordinate.sequence >= target_coordinate.sequence
        || metadata.candidate_ref != endpoint.reference
        || metadata.state != expected_state
        || participants.content_root() != &endpoint.candidate_root
    {
        return Err(invalid(
            "WorkPackage lineage original differs from its named endpoint",
        ));
    }
    let evolution = &record["evolution"];
    match endpoint.role {
        WorkPackageApprovalLineageRoleV1::BaselineApproved => {
            let before = &evolution["commitment_delta"]["before_sources"];
            if before["facts"] != source["behavior_facts"] || before["rows"] != source["sources"] {
                return Err(invalid(
                    "WorkPackage baseline copied facts differ from their original",
                ));
            }
            add_original_plan_dependency(dependencies, &metadata.plan_ref, &before["facts"])?;
        }
        WorkPackageApprovalLineageRoleV1::PreviousFrozen => {
            if evolution["lineage"]["source_selection"]
                != json!({
                    "coordinate":metadata.selection_coordinate,
                    "occurrence_root":metadata.selection_occurrence_root
                })
            {
                return Err(invalid(
                    "WorkPackage previous Frozen selection original differs",
                ));
            }
            let previous = &evolution["previous_interaction_facts"];
            if !previous.is_null() {
                if previous != &source["behavior_facts"] {
                    return Err(invalid(
                        "WorkPackage previous interaction facts differ from their Frozen original",
                    ));
                }
                add_original_plan_dependency(dependencies, &metadata.plan_ref, previous)?;
            }
        }
    }
    Ok(())
}

/// A pending candidate uses the same original endpoints and copied comparison
/// policy as approval restoration, without pretending it is Approved.
fn validate_current_lineage_originals(
    head: &CurrentWorkPackageRecordV2,
    originals: &BTreeMap<u64, Arc<WorkPackageOriginalCandidateFactsV1>>,
) -> Result<(), Error> {
    let Some(evolution) = &head.evolution else {
        return Ok(());
    };
    let record = current_record_value(head);
    let participants = head
        .metadata
        .approval_declaration
        .as_ref()
        .map_or(head.participant_basis.root(), |approval| {
            &approval.reviewed_participant_basis_root
        });
    if evolution.lineage["target_selection"]
        != json!({
            "coordinate":head.metadata.selection_coordinate,
            "occurrence_root":head.metadata.selection_occurrence_root
        })
        || evolution.lineage["cumulative_participant_basis_root"] != json!(participants)
        || evolution.lineage["baseline_approved"].is_null()
            && (record["evolution"]["commitment_delta"]["before_sources"]["facts"] != Value::Null
                || record["evolution"]["commitment_delta"]["before_sources"]["rows"]
                    != json!({"plan_sources":null,"work_package_sources":[]}))
    {
        return Err(invalid(
            "WorkPackage current lineage target or baseline source facts differ",
        ));
    }
    let mut dependencies = Vec::new();
    for (name, role) in [
        (
            "baseline_approved",
            WorkPackageApprovalLineageRoleV1::BaselineApproved,
        ),
        (
            "previous_frozen",
            WorkPackageApprovalLineageRoleV1::PreviousFrozen,
        ),
    ] {
        let value = &evolution.lineage[name];
        if value.is_null() {
            if name == "baseline_approved"
                && head
                    .metadata
                    .correspondence
                    .as_ref()
                    .is_some_and(|declared| declared.baseline_approved.is_none())
            {
                continue;
            }
            return Err(invalid(
                "WorkPackage current lineage lost its declared original endpoint",
            ));
        }
        let endpoint = WorkPackageApprovalLineageOriginalV1 {
            role,
            reference: super::live_review_wire::work_package_ref(&value["reference"])?,
            coordinate: super::live_codec::coordinate(&value["coordinate"])?,
            candidate_root: super::live_codec::digest(&value["candidate_root"])?,
        };
        if endpoint.reference.work_package_id != head.reference().work_package_id
            || endpoint.reference.revision >= head.reference().revision
            || name == "baseline_approved"
                && head
                    .metadata
                    .correspondence
                    .as_ref()
                    .and_then(|declared| declared.baseline_approved.as_ref())
                    != Some(&endpoint.reference)
        {
            return Err(invalid(
                "WorkPackage current lineage original reference differs",
            ));
        }
        let source = originals
            .get(&endpoint.coordinate.sequence)
            .ok_or_else(|| invalid("WorkPackage current lineage original facts are absent"))?;
        add_lineage_plan_dependency(
            &mut dependencies,
            &record,
            head.coordinate(),
            &endpoint,
            source.metadata(),
            &source.record.participant_basis,
            &source.record.value(),
        )?;
    }
    Ok(())
}

fn original_plan_dependencies(
    project: &Project,
    generation: &GenerationId,
    original: &WorkPackageOriginalCandidateFactsV1,
    originals: &BTreeMap<u64, Arc<WorkPackageOriginalCandidateFactsV1>>,
) -> Result<Vec<(PlanRef, Sha256Digest)>, Error> {
    let record = original.record.value();
    let metadata = original.metadata();
    let mut dependencies = Vec::new();
    add_original_plan_dependency(
        &mut dependencies,
        &metadata.plan_ref,
        &record["behavior_facts"],
    )?;
    for endpoint in original_lineage_sources(&record, metadata, project, generation)? {
        let source = originals
            .get(&endpoint.coordinate.sequence)
            .ok_or_else(|| invalid("WorkPackage retained lineage endpoint is absent"))?;
        add_lineage_plan_dependency(
            &mut dependencies,
            &record,
            &metadata.coordinate,
            &endpoint,
            source.metadata(),
            &source.record.participant_basis,
            &source.record.value(),
        )?;
    }
    Ok(dependencies)
}

fn validate_current_record(
    project: &Project,
    generation: &GenerationId,
    cut: u64,
    record: &CurrentWorkPackageRecordV2,
) -> Result<(), Error> {
    validate_current_metadata(project, generation, cut, &record.metadata)?;
    let DeclarationPayload::WorkPackageSpec(candidate) = &record.artifact.payload else {
        return Err(invalid(
            "current WorkPackage dependency is not a WorkPackage artifact",
        ));
    };
    let semantic = CanonicalJson::new(
        crate::Compiler::semantic_projection(&record.artifact.payload)
            .map_err(|error| invalid(error.to_string()))?,
    )
    .map_err(|error| invalid(error.to_string()))?;
    let content_root = super::live_wire::content_root(
        generation,
        &project.id,
        record.plan_ref(),
        record.content(),
    )?;
    // Metadata retains the original declaration and its request fingerprint;
    // coverage carries the same risk in canonical flag order.
    let normalized_risk = super::state::normalize_risk(record.metadata.risk.clone(), candidate)?;
    // Approved evolution carries the actually reviewed Frozen coverage. Its
    // facts may differ only in the formal successor revision/state, not body.
    let mut fact_candidate = record.coverage.facts.candidate.clone();
    if record.metadata.route == WorkPackageCandidateRouteV1::Approve && record.evolution.is_some() {
        if fact_candidate.state != DeclarationState::Frozen
            || record.metadata.previous.as_ref().is_none_or(|previous| {
                previous.work_package_id != fact_candidate.work_package_id
                    || previous.revision != fact_candidate.revision
            })
        {
            return Err(invalid(
                "Approved coverage does not retain its reviewed Frozen facts",
            ));
        }
        fact_candidate.revision = candidate.revision;
        fact_candidate.state = candidate.state;
    }
    if record.artifact.reference != record.metadata.artifact
        || fact_candidate != *candidate
        || record.content().reference() != record.metadata.candidate_ref
        || candidate.state != record.metadata.state
        || candidate.behavior_contract.is_none()
        || candidate.semantic_inventory.is_some()
        || record.artifact.semantic_json != semantic
        || record.artifact.reference.semantic_digest != crate::compile::sha256(semantic.as_bytes())
        || record.artifact.reference.content_digest
            != super::live_policy::digest(&json!(candidate))?
        || record
            .artifact
            .work_package_candidate_publication
            .as_ref()
            .is_none_or(|binding| {
                binding.operation_epoch != record.coordinate().operation_epoch
                    || binding.operation_id != record.coordinate().operation_id
                    || binding.request_digest != record.metadata.request_fingerprint
            })
        || record.artifact.plan_candidate_publication.is_some()
        || record.artifact.project_init.is_some()
        || record.participant_basis.generation_id() != generation
        || record.participant_basis.content_root() != &content_root
        || record.participant_basis.previous_root().is_some() != record.metadata.previous.is_some()
        || record.coverage.risk != normalized_risk
        || record.coverage.semantic_digest != record.artifact.reference.semantic_digest
        || record.plan_basis.plan_ref != record.metadata.plan_ref
        || record.plan_basis.facts.root() != record.coverage.facts.plan_sources.plan().root()
        || !record.plan_basis.present
        || record.evolution.is_some() != record.metadata.correspondence.is_some()
        || !record.sources.iter().any(|source| {
            source.key == json!({"kind":"work_package_markdown"})
                && source.content.literal_value() == Some(&json!(record.artifact.markdown_body))
        })
    {
        return Err(invalid(
            "current WorkPackage artifact, participation, coverage or original Plan basis differs",
        ));
    }
    let author = keelume_model::DeclaredContributionV1 {
        declared_reference: record.metadata.author_reference.clone(),
        role: keelume_model::DeclaredContributionRoleV1::Preparer,
        source_operation_epoch: record.coordinate().operation_epoch,
        source_operation_id: record.coordinate().operation_id.clone(),
        target: keelume_model::DeclaredContributionTargetV1::CandidateContent {
            content_root: content_root.clone(),
        },
    };
    if record.metadata.route != WorkPackageCandidateRouteV1::Approve
        && !record.participant_basis.participants().contains(&author)
        || record
            .participant_basis
            .participants()
            .iter()
            .any(|contribution| {
                contribution.source_operation_epoch == record.coordinate().operation_epoch
                    && contribution.source_operation_id == record.coordinate().operation_id
                    && (record.metadata.route == WorkPackageCandidateRouteV1::Approve
                        || contribution.target != author.target)
            })
    {
        return Err(invalid(
            "current WorkPackage cumulative author/contribution binding differs",
        ));
    }
    if let Some(evolution) = &record.evolution {
        let reviewed_root = record
            .metadata
            .approval_declaration
            .as_ref()
            .map_or(&content_root, |approval| &approval.reviewed_candidate_root);
        let mut target_pair = super::live_basis::WorkPackageFactsPairEq::default();
        if !target_pair.same_rows(&evolution.commitment_delta.after_sources, &record.sources)?
            || evolution.lineage["target_candidate_root"] != json!(reviewed_root)
            || evolution.previous_frozen.work_package_id
                != record.metadata.candidate_ref.work_package_id
        {
            return Err(invalid(
                "current WorkPackage evolution target/source facts differ",
            ));
        }
    }
    if !record
        .inherited_findings
        .windows(2)
        .all(|pair| pair[0].open.finding.finding_root < pair[1].open.finding.finding_root)
        || record.inherited_findings.iter().any(|row| {
            row.open.finding.source_candidate_ref.work_package_id
                != record.reference().work_package_id
                || row.open.finding.source_candidate_ref.revision >= record.reference().revision
                || !record
                    .coverage
                    .required_slots
                    .contains(&row.open.disposition_slot)
        })
        || !record
            .reviews
            .windows(2)
            .all(|pair| pair[0].conclusion.slot < pair[1].conclusion.slot)
        || !record
            .reviewer_occupancy
            .windows(2)
            .all(|pair| pair[0] < pair[1])
    {
        return Err(invalid(
            "current WorkPackage Findings, conclusions or occupancy are duplicated, unordered or outside their candidate",
        ));
    }
    for (slot, reviewer) in &record.reviewer_occupancy {
        if !record.coverage.required_slots.contains(slot)
            || record
                .reviewer_occupancy
                .iter()
                .any(|(other_slot, other)| other == reviewer && other_slot != slot)
            || crate::identity::declared_reference_is_excluded(
                generation,
                reviewer,
                &[&record.participant_basis],
                &[],
            )
            .map_err(invalid)?
        {
            return Err(invalid(
                "current WorkPackage reviewer occupancy violates its admitted independence basis",
            ));
        }
    }
    let mut operations = BTreeSet::new();
    let mut sequences = BTreeSet::new();
    for review in &record.reviews {
        let saved = &review.conclusion;
        if record.candidate().state != DeclarationState::Frozen
            || !record.coverage.required_slots.contains(&saved.slot)
            || saved.candidate_ref != *record.reference()
            || &saved.candidate_root != record.candidate_content_root()
            || &saved.participant_basis_root != record.participant_basis.root()
            || &saved.coverage_root != record.coverage.root()
            || saved.sequence <= record.coordinate().sequence
            || saved.sequence > cut
            || !operations.insert((saved.operation_epoch, saved.operation_id.clone()))
            || !sequences.insert(saved.sequence)
            || !record
                .reviewer_occupancy
                .contains(&(saved.slot, saved.reviewer_reference.clone()))
        {
            return Err(invalid(
                "current WorkPackage review conclusion differs from its exact candidate, packet or event cut",
            ));
        }
        super::live_review::validate_saved_current_review(generation, &record.coverage, review)?;
    }
    record.projected_findings()?;
    Ok(())
}

fn restore_current_approval(
    project: &Project,
    generation: &GenerationId,
    table: &WorkPackagePlanFactsTableV4,
    cut: u64,
    value: &Value,
) -> Result<CurrentWorkPackageApprovedV2, Error> {
    use super::live_codec::{bytes, object};
    let row = object(
        value,
        &[
            "work_package_encoding",
            "metadata",
            "participant_basis",
            "sources",
            "plan_basis",
        ],
    )?;
    require_work_package_encoding(value)?;
    let metadata = super::live_wire::current_metadata(&row["metadata"])?;
    validate_current_metadata(project, generation, cut, &metadata)?;
    let participant_basis =
        crate::identity::DeclaredParticipantBasisV1::from_json(&bytes(&row["participant_basis"])?)
            .map_err(invalid)?;
    let sources = super::live_evolution::current_source_set(&row["sources"], table)?;
    let plan_basis = super::live_applicability::WorkPackagePlanBasisV2::from_current_value(
        &row["plan_basis"],
        table,
        &project.id,
        generation,
        &metadata.candidate_ref.work_package_id,
    )?;
    if metadata.state != DeclarationState::Approved
        || participant_basis.generation_id() != generation
        || participant_basis.previous_root().is_none()
        || plan_basis.plan_ref != metadata.plan_ref
        || !plan_basis.present
        || sources
            .iter()
            .filter_map(|source| source.content.plan_facts())
            .any(|facts| facts.root() != plan_basis.facts.root())
    {
        return Err(invalid(
            "latest WorkPackage approval baseline has wrong state, participation or Plan basis",
        ));
    }
    Ok(CurrentWorkPackageApprovedV2 {
        metadata,
        artifact: None,
        participant_basis,
        sources,
        plan_basis,
    })
}

pub(super) fn current_direct_proof(
    metadata: &WorkPackageCurrentMetadataV2,
    participant_basis: &crate::identity::DeclaredParticipantBasisV1,
    plan_basis: &super::live_applicability::WorkPackagePlanBasisV2,
) -> Result<WorkPackageDirectApprovalV2, Error> {
    Ok(WorkPackageDirectApprovalV2 {
        approved_ref: metadata.candidate_ref.clone(),
        artifact: metadata.artifact.clone(),
        coordinate: metadata.coordinate.clone(),
        candidate_root: participant_basis.content_root().clone(),
        participant_basis_root: participant_basis.root().clone(),
        plan_ref: metadata.plan_ref.clone(),
        selection_coordinate: metadata.selection_coordinate.clone(),
        selection_occurrence_root: metadata.selection_occurrence_root.clone(),
        selection_event_digest: metadata.selection_event_digest.clone(),
        request_fingerprint: metadata.request_fingerprint.clone(),
        approval: metadata.approval.clone().ok_or_else(|| {
            invalid("direct WorkPackage proof lacks an actual approval conclusion")
        })?,
        plan_basis: plan_basis.clone(),
    })
}

fn original_candidate_record(payload: &keelume_model::current::CurrentEventPayload) -> &Value {
    &payload.deltas[0].payload.as_value()["record"]
}

fn original_work_package_after_root(
    payload: &keelume_model::current::CurrentEventPayload,
) -> Result<&Sha256Digest, Error> {
    payload
        .after_roots
        .iter()
        .find(|row| row.owner == keelume_model::current::profile::CurrentOwner::WorkPackage)
        .map(|row| &row.root)
        .ok_or_else(|| invalid("WorkPackage original lacks its after root"))
}

fn original_lineage_endpoint(
    value: &Value,
    role: WorkPackageApprovalLineageRoleV1,
    metadata: &WorkPackageCurrentMetadataV2,
) -> Result<WorkPackageApprovalLineageOriginalV1, Error> {
    let row = super::live_codec::object(value, &["reference", "candidate_root", "coordinate"])?;
    let reference = super::live_review_wire::work_package_ref(&row["reference"])?;
    let coordinate = super::live_codec::coordinate(&row["coordinate"])?;
    let reviewed = metadata
        .previous
        .as_ref()
        .ok_or_else(|| invalid("Approved WorkPackage original lacks its reviewed predecessor"))?;
    if reference.work_package_id != metadata.candidate_ref.work_package_id
        || reference.revision >= reviewed.revision
        || coordinate.sequence >= metadata.coordinate.sequence
    {
        return Err(invalid(
            "WorkPackage original lineage crosses its WorkPackage or source cut",
        ));
    }
    Ok(WorkPackageApprovalLineageOriginalV1 {
        role,
        reference,
        candidate_root: super::live_codec::digest(&row["candidate_root"])?,
        coordinate,
    })
}

fn original_lineage_sources(
    record: &Value,
    metadata: &WorkPackageCurrentMetadataV2,
    project: &Project,
    generation: &GenerationId,
) -> Result<Vec<WorkPackageApprovalLineageOriginalV1>, Error> {
    use super::live_codec::{digest, object};
    if record["evolution"].is_null() {
        if metadata.correspondence.is_some() {
            return Err(invalid("WorkPackage original lost its declared evolution"));
        }
        return Ok(Vec::new());
    }
    let correspondence = metadata
        .correspondence
        .as_ref()
        .ok_or_else(|| invalid("WorkPackage original has undeclared evolution"))?;
    let approval = metadata
        .approval_declaration
        .as_ref()
        .ok_or_else(|| invalid("WorkPackage original lacks its approval declaration"))?;
    let evolution = object(
        &record["evolution"],
        &[
            "previous_frozen",
            "lineage",
            "lineage_root",
            "commitment_delta",
            "previous_interaction_facts",
            "interactions",
            "carried",
        ],
    )?;
    let lineage = object(
        &evolution["lineage"],
        &[
            "algorithm",
            "generation_id",
            "project_id",
            "baseline_approved",
            "previous_frozen",
            "target_candidate_root",
            "cumulative_participant_basis_root",
            "source_selection",
            "target_selection",
            "before_sources_root",
            "previous_sources_root",
            "target_sources_root",
        ],
    )?;
    if lineage["algorithm"] != "keelume.work_package.evolution-lineage.v3"
        || lineage["generation_id"] != json!(generation)
        || lineage["project_id"] != json!(project.id)
        || super::live_policy::digest(&evolution["lineage"])? != digest(&evolution["lineage_root"])?
        || lineage["target_candidate_root"] != json!(approval.reviewed_candidate_root)
        || lineage["cumulative_participant_basis_root"]
            != json!(approval.reviewed_participant_basis_root)
        || lineage["target_selection"]
            != json!({
                "coordinate":metadata.selection_coordinate,
                "occurrence_root":metadata.selection_occurrence_root
            })
    {
        return Err(invalid(
            "WorkPackage original evolution identity or target differs",
        ));
    }
    let baseline = if lineage["baseline_approved"].is_null() {
        None
    } else {
        Some(original_lineage_endpoint(
            &lineage["baseline_approved"],
            WorkPackageApprovalLineageRoleV1::BaselineApproved,
            metadata,
        )?)
    };
    if correspondence.baseline_approved.as_ref()
        != baseline.as_ref().map(|source| &source.reference)
    {
        return Err(invalid("WorkPackage original evolution baseline differs"));
    }
    let previous = original_lineage_endpoint(
        &lineage["previous_frozen"],
        WorkPackageApprovalLineageRoleV1::PreviousFrozen,
        metadata,
    )?;
    if evolution["previous_frozen"] != json!(previous.reference)
        || baseline.as_ref().is_some_and(|source| {
            (source.coordinate.operation_epoch == previous.coordinate.operation_epoch
                && source.coordinate.operation_id == previous.coordinate.operation_id)
                || source.coordinate.sequence == previous.coordinate.sequence
        })
    {
        return Err(invalid(
            "WorkPackage original lineage endpoints differ or overlap",
        ));
    }
    let delta = object(
        &evolution["commitment_delta"],
        &["before_sources", "changed_before", "changed_after", "root"],
    )?;
    let before = object(&delta["before_sources"], &["facts", "rows"])?;
    if baseline.is_none()
        && (!before["facts"].is_null()
            || before["rows"] != json!({"plan_sources":null,"work_package_sources":[]}))
    {
        return Err(invalid(
            "WorkPackage original has sources without an Approved baseline",
        ));
    }
    let mut sources = Vec::new();
    if let Some(baseline) = baseline {
        sources.push(baseline);
    }
    sources.push(previous);
    Ok(sources)
}

fn add_original_plan_dependency(
    dependencies: &mut Vec<(PlanRef, Sha256Digest)>,
    reference: &PlanRef,
    facts: &Value,
) -> Result<(), Error> {
    let facts = super::live_codec::object(
        facts,
        &[
            "candidate",
            "plan_sources",
            "objective_risk",
            "interaction_roots",
        ],
    )?;
    let sources = super::live_codec::object(&facts["plan_sources"], &["facts_ref", "source_ids"])?;
    let root = super::live_codec::digest(&sources["facts_ref"])?;
    if let Some((_, existing)) = dependencies.iter().find(|(plan, _)| plan == reference) {
        if existing != &root {
            return Err(invalid(
                "one original Plan reference has conflicting facts roots",
            ));
        }
    } else {
        dependencies.push((reference.clone(), root));
    }
    if dependencies.len() > 3 {
        return Err(invalid(
            "WorkPackage original exceeds its finite Plan dependency closure",
        ));
    }
    Ok(())
}

impl WorkPackageApprovalOriginalReadSetV1<'_> {
    fn record_value(&self) -> &Value {
        original_candidate_record(&self.payload)
    }
}

fn direct_method_baseline_matches(
    before: &WorkPackageApprovalOriginalRecordV1,
    baseline: &Value,
) -> bool {
    baseline["reference"] == json!(before.reference())
        && baseline["coordinate"] == json!(before.coordinate())
        && baseline["candidate_root"] == json!(before.candidate_content_root())
}

fn direct_method_source_ids(
    candidate: &keelume_model::WorkPackageSpecRevision,
    markdown: &str,
    sources: &[WorkPackageCommitmentSourceV1],
) -> Result<[Sha256Digest; 2], Error> {
    let expected = [
        (
            json!({"kind":"work_package_obligation","obligation":{"kind":"formal","key":{"kind":"review_scope"}}}),
            json!({"in_scope":candidate.in_scope,"out_of_scope":candidate.out_of_scope,
                "allowed_paths":candidate.allowed_paths,"workset_policy":candidate.workset_policy}),
            json!({"kind":"formal","key":{"kind":"review_scope"}}),
        ),
        (
            json!({"kind":"work_package_markdown"}),
            json!(markdown),
            json!({"kind":"formal","key":{"kind":"review_outcome"}}),
        ),
    ];
    let mut ids = Vec::new();
    for (key, content, review_key) in expected {
        let mut found = sources.iter().filter(|source| source.key == key);
        let source = found
            .next()
            .ok_or_else(|| invalid("direct reviewed method lacks a complete method source"))?;
        if found.next().is_some()
            || !source.relevant
            || source.content.literal_value() != Some(&content)
            || source.review_keys != vec![review_key]
        {
            return Err(invalid(
                "direct reviewed method source differs from its complete original",
            ));
        }
        ids.push(source.id.clone());
    }
    Ok([ids.remove(0), ids.remove(0)])
}

fn direct_method_changed_sources(
    before: &WorkPackageApprovalOriginalRecordV1,
    target: &keelume_model::WorkPackageSpecRevision,
    markdown: &str,
    evolution: &WorkPackageEvolutionV1,
) -> Result<(Vec<Sha256Digest>, Vec<Sha256Digest>), Error> {
    let delta = &evolution.commitment_delta;
    let old_ids = direct_method_source_ids(
        before.candidate(),
        before.markdown_body(),
        &delta.before_sources,
    )?;
    let new_ids = direct_method_source_ids(target, markdown, &delta.after_sources)?;
    let mut changed_before = Vec::new();
    let mut changed_after = Vec::new();
    for (index, changed) in [
        before.candidate().in_scope != target.in_scope,
        before.markdown_body() != markdown,
    ]
    .into_iter()
    .enumerate()
    {
        if changed {
            changed_before.push(old_ids[index].clone());
            changed_after.push(new_ids[index].clone());
        }
    }
    changed_before.sort();
    changed_after.sort();
    if changed_before.is_empty()
        || delta.changed_before != changed_before
        || delta.changed_after != changed_after
    {
        return Err(invalid(
            "direct reviewed method delta is not exactly the changed method sources",
        ));
    }
    Ok((changed_before, changed_after))
}

fn direct_method_correspondence_covers(
    correspondence: &WorkPackageEvolutionRequestV1,
    changed_before: &[Sha256Digest],
    changed_after: &[Sha256Digest],
) -> bool {
    let mut before = BTreeSet::new();
    let mut after = BTreeSet::new();
    for group in &correspondence.equivalences {
        if group.before_sources.is_empty() || group.after_sources.is_empty() {
            return false;
        }
        for id in &group.before_sources {
            if !changed_before.contains(id) || !before.insert(id.clone()) {
                return false;
            }
        }
        for id in &group.after_sources {
            if !changed_after.contains(id) || !after.insert(id.clone()) {
                return false;
            }
        }
    }
    before.into_iter().collect::<Vec<_>>() == changed_before
        && after.into_iter().collect::<Vec<_>>() == changed_after
}

pub(super) fn direct_method_preparation_checks(
    before: &WorkPackageApprovalOriginalRecordV1,
    target: &keelume_model::WorkPackageSpecRevision,
    markdown: &str,
    evolution: Option<&WorkPackageEvolutionV1>,
    correspondence: Option<&WorkPackageEvolutionRequestV1>,
) -> Vec<Value> {
    let Some(evolution) = evolution else {
        return vec![
            json!({"condition":"direct_baseline_and_method_sources","status":"not_established","field_path":"/evolution"}),
        ];
    };
    let baseline_matches =
        direct_method_baseline_matches(before, &evolution.lineage["baseline_approved"])
            && correspondence
                .is_some_and(|row| row.baseline_approved.as_ref() == Some(before.reference()));
    let mut rows = vec![
        json!({"condition":"exact_direct_baseline","status":if baseline_matches {"matched"} else {"mismatch"},"field_path":"/evolution/baseline_approved"}),
    ];
    if !baseline_matches {
        // Sources compiled against another baseline cannot be compared as ours.
        rows.push(json!({"condition":"complete_method_sources_and_correspondence","status":"not_observed","field_path":"/evolution"}));
        return rows;
    }
    match direct_method_changed_sources(before, target, markdown, evolution) {
        Ok((changed_before, changed_after)) => {
            rows.push(json!({"condition":"complete_method_sources","status":"matched","field_path":null}));
            let status = match correspondence {
                Some(row) if row.equivalences.is_empty() => "not_established",
                Some(row) if direct_method_correspondence_covers(row, &changed_before, &changed_after) => "matched",
                Some(_) => "mismatch",
                None => "not_established",
            };
            rows.push(json!({"condition":"declared_correspondence_members","status":status,"field_path":"/evolution/equivalences"}));
        }
        Err(error) => rows.push(json!({"condition":"complete_method_sources","status":"mismatch","field_path":"/evolution/commitment_delta","reason":error.detail})),
    }
    rows
}

impl WorkPackageCurrentV2 {
    /// Read-only comparison for a real record. It never creates an Approved
    /// endpoint; the caller supplies the effective Attempt's checked original.
    pub fn continuation_requirements_for_record(
        &self,
        planning: &crate::planning::draft::PlanningCurrentV2,
        reference: &WorkPackageSpecRef,
        before: &WorkPackageResolvedApprovalOriginalV1,
    ) -> Result<Value, Error> {
        let row = self
            .record(reference)
            .ok_or_else(|| invalid("continuation diagnostic candidate is absent"))?;
        let selected = planning
            .selected_approved()
            .map_err(|error| invalid(&error.to_string()))?;
        super::live_applicability::continuation_requirements(
            before,
            super::live_applicability::ContinuationCandidate {
                candidate: row.candidate(),
                markdown: &row.artifact.markdown_body,
                risk: &row.metadata.risk,
                coverage: &row.coverage,
                milestone_bindings: &row.metadata.milestone_bindings,
                plan: &row.plan_basis,
                evolution: row.evolution.as_ref(),
                correspondence: row.metadata.correspondence.as_ref(),
                candidate_root: row.candidate_content_root(),
                source: "persisted_record",
            },
            &selected.approval().reference(),
        )
    }

    pub(super) fn original_approved_successor(
        &self,
        before: &WorkPackageResolvedApprovalOriginalV1,
        target: &WorkPackageResolvedApprovalOriginalV1,
        source_cut: u64,
    ) -> Result<WorkPackageApprovedSuccessorV1, Error> {
        use super::live_codec::{bytes, digest};
        self.retained_approved_original(before)?;
        self.retained_approved_original(target)?;
        self.original_approval_proof(before.provenance(), source_cut)?;
        self.original_approval_proof(target.provenance(), source_cut)?;
        let provenance = target.provenance().as_value();
        let qualification = &provenance["qualification"];
        if qualification["in_selected_frontier"] != json!(true) {
            return Err(invalid(
                "Approved successor target was outside its original frontier",
            ));
        }
        let selected_plan = PlanRef::from_json_v1(&bytes(&qualification["selected_plan"])?)
            .map_err(|error| invalid(error.to_string()))?;
        let current = before.record().reference() == target.record().reference();
        let (basis, approved_lineage) = if current {
            if before.record().coordinate() != target.record().coordinate()
                || before.record().artifact_reference() != target.record().artifact_reference()
                || before.record().candidate_content_root()
                    != target.record().candidate_content_root()
                || before.approval_receipt() != target.approval_receipt()
                || before.provenance().as_value()["qualification"]["selected_plan"]
                    != qualification["selected_plan"]
            {
                return Err(invalid(
                    "current Save requires one immutable approval in the selected Plan",
                ));
            }
            (
                WorkPackageApprovedSuccessorBasisV1::CurrentApproval,
                vec![before.record().coordinate().clone()],
            )
        } else if before.record().candidate().allowed_paths
            != target.record().candidate().allowed_paths
        {
            self.check_scope_only_original_endpoints(&selected_plan, before, target)?;
            let mut read = self.original_scope_lineage_read(before, target, source_cut)?;
            while read.next_coordinate().is_some() {
                read = self.advance_scope_only_successor_facts(read)?;
            }
            let scope = read.finish()?;
            (
                WorkPackageApprovedSuccessorBasisV1::MechanicalScopeOnly,
                scope.approved_lineage,
            )
        } else {
            self.check_direct_reviewed_method_original_endpoints(&selected_plan, before, target)?;
            (
                self.direct_reviewed_method_basis(before, target)?,
                vec![before.record().coordinate().clone()],
            )
        };
        Ok(WorkPackageApprovedSuccessorV1 {
            schema_version: if current { 2 } else { 1 },
            basis,
            project_id: self.project.id.clone(),
            generation_id: self.generation_id.clone(),
            work_package_root: digest(&qualification["work_package_root"])?,
            qualification_root: digest(&provenance["qualification_root"])?,
            selected_plan,
            plan_facts_root: target.record().plan_basis().facts.root().clone(),
            before_ref: before.record().reference().clone(),
            before_coordinate: before.record().coordinate().clone(),
            before_candidate_root: before.record().candidate_content_root().clone(),
            target_ref: target.record().reference().clone(),
            target_coordinate: target.record().coordinate().clone(),
            target_candidate_root: target.record().candidate_content_root().clone(),
            approved_lineage,
        })
    }

    fn direct_reviewed_method_basis(
        &self,
        before: &WorkPackageResolvedApprovalOriginalV1,
        target: &WorkPackageResolvedApprovalOriginalV1,
    ) -> Result<WorkPackageApprovedSuccessorBasisV1, Error> {
        let old = before.record();
        let new = target.record();
        let baseline = original_lineage_sources(
            &new.value(),
            new.metadata(),
            &self.project,
            &self.generation_id,
        )?
        .into_iter()
        .find(|row| matches!(row.role, WorkPackageApprovalLineageRoleV1::BaselineApproved))
        .ok_or_else(|| invalid("direct reviewed method lacks an Approved baseline"))?;
        if !direct_method_baseline_matches(
            old,
            &json!({
                "reference":baseline.reference,"coordinate":baseline.coordinate,"candidate_root":baseline.candidate_root
            }),
        ) {
            return Err(invalid(
                "direct reviewed method requires its exact direct Approved baseline",
            ));
        }
        let evolution = new
            .original
            .record
            .evolution
            .as_ref()
            .ok_or_else(|| invalid("direct reviewed method lacks its reviewed evolution"))?;
        let correspondence = new
            .metadata()
            .correspondence
            .as_ref()
            .ok_or_else(|| invalid("direct reviewed method lacks reviewed correspondence"))?;
        let approval = new
            .metadata()
            .approval_declaration
            .as_ref()
            .ok_or_else(|| invalid("direct reviewed method lacks its Approved declaration"))?;
        let basis = approval
            .evolution_basis
            .as_ref()
            .ok_or_else(|| invalid("direct reviewed method lacks Approved dispositions"))?;
        if correspondence.baseline_approved.as_ref() != Some(old.reference())
            || basis.lineage_root != evolution.lineage_root
            || basis.commitment_delta_root != evolution.commitment_delta.root
            || new.metadata().previous.as_ref() != Some(&approval.reviewed_frozen_ref)
        {
            return Err(invalid(
                "direct reviewed method approval basis differs from reviewed originals",
            ));
        }
        let (changed_before, changed_after) =
            direct_method_changed_sources(old, new.candidate(), new.markdown_body(), evolution)?;
        if basis.commitment_dispositions.len() != correspondence.equivalences.len()
            || !direct_method_correspondence_covers(correspondence, &changed_before, &changed_after)
        {
            return Err(invalid(
                "direct reviewed method delta is not exactly the changed method sources",
            ));
        }
        let mut covered_before = BTreeSet::new();
        let mut covered_after = BTreeSet::new();
        for disposition in &basis.commitment_dispositions {
            if disposition.relation != WorkPackageCommitmentRelationV1::Equivalent
                || disposition.before_sources.is_empty()
                || disposition.after_sources.is_empty()
                || !correspondence.equivalences.iter().any(|group| {
                    group.before_sources == disposition.before_sources
                        && group.after_sources == disposition.after_sources
                        && group.reason == disposition.reason
                })
            {
                return Err(invalid(
                    "direct reviewed method disposition was not reviewed as Equivalent",
                ));
            }
            for id in &disposition.before_sources {
                if !changed_before.contains(id) || !covered_before.insert(id.clone()) {
                    return Err(invalid(
                        "direct reviewed method has an extra or duplicate before member",
                    ));
                }
            }
            for id in &disposition.after_sources {
                if !changed_after.contains(id) || !covered_after.insert(id.clone()) {
                    return Err(invalid(
                        "direct reviewed method has an extra or duplicate after member",
                    ));
                }
            }
        }
        if covered_before.into_iter().collect::<Vec<_>>() != changed_before
            || covered_after.into_iter().collect::<Vec<_>>() != changed_after
        {
            return Err(invalid(
                "direct reviewed method dispositions omit changed method sources",
            ));
        }
        Ok(WorkPackageApprovedSuccessorBasisV1::DirectReviewedMethod {
            baseline_approved: old.reference().clone(),
            reviewed_frozen_ref: approval.reviewed_frozen_ref.clone(),
            lineage_root: basis.lineage_root.clone(),
            commitment_delta_root: basis.commitment_delta_root.clone(),
            satisfaction_root: basis.satisfaction_root.clone(),
            correspondence: correspondence.clone(),
            commitment_dispositions: basis.commitment_dispositions.clone(),
        })
    }

    pub fn capture_approved_successor_originals(
        &self,
        planning: &crate::planning::draft::PlanningCurrentV2,
        qualified: &WorkPackageQualifiedApprovalV1,
        before: &WorkPackageResolvedApprovalOriginalV1,
        target: &WorkPackageResolvedApprovalOriginalV1,
        successor: &WorkPackageApprovedSuccessorV1,
        source_cut: u64,
    ) -> Result<WorkPackageApprovedSuccessorOriginalsV1, Error> {
        let current =
            self.qualified_approval(planning, &qualified.approved_ref().work_package_id)?;
        if current
            .as_ref()
            .map(WorkPackageQualifiedApprovalV1::start_provenance)
            != Some(qualified.start_provenance())
            || !qualified.in_selected_frontier()
            || source_cut != target.source_cut
            || !successor.matches_originals(before, target, qualified)
        {
            return Err(invalid(
                "C originals do not belong to the checked current successor",
            ));
        }
        self.original_approval_proof(before.provenance(), source_cut)?;
        self.original_approval_proof(target.provenance(), source_cut)?;
        let payload = super::live_codec::payload(&json!({
            "schema_version":successor.basis_version(),"domain":if successor.basis_version()==2 {"keelume.work_package.current-approved-save-originals.v2"}else{"keelume.work_package.approved-successor-originals.v1"},
            "project_id":self.project.id,"generation_id":self.generation_id,"source_cut":source_cut,
            "before":{"provenance":before.provenance(),"receipt":before.approval_receipt()},
            "target":{"provenance":target.provenance(),"receipt":target.approval_receipt()},
            "successor":successor,
        }))?;
        Ok(WorkPackageApprovedSuccessorOriginalsV1 {
            payload,
            source_cut,
            planning_root: qualified.planning_root().clone(),
            successor: successor.clone(),
            successor_root: successor.root()?,
        })
    }

    pub fn approved_successor_originals_read_set(
        &self,
        payload: &keelume_model::canonical::CanonicalPayload,
    ) -> Result<WorkPackageApprovedSuccessorOriginalsReadV1, Error> {
        use super::live_codec::{coordinate, number, object};
        let row = object(
            payload.as_value(),
            &[
                "schema_version",
                "domain",
                "project_id",
                "generation_id",
                "source_cut",
                "before",
                "target",
                "successor",
            ],
        )?;
        let source_cut = number(&row["source_cut"])?;
        let current = row["successor"]["basis"]["kind"] == "current_approval";
        if row["schema_version"] != json!(if current { 2 } else { 1 })
            || row["domain"]
                != (if current {
                    "keelume.work_package.current-approved-save-originals.v2"
                } else {
                    "keelume.work_package.approved-successor-originals.v1"
                })
            || row["project_id"] != json!(self.project.id)
            || row["generation_id"] != json!(self.generation_id)
            || source_cut == 0
        {
            return Err(invalid("C original dependency identity differs"));
        }
        let before = object(&row["before"], &["provenance", "receipt"])?;
        let target = object(&row["target"], &["provenance", "receipt"])?;
        let before_provenance = super::live_codec::payload(&before["provenance"])?;
        let target_provenance = super::live_codec::payload(&target["provenance"])?;
        let before_coordinate = coordinate(
            &self.original_approval_proof(&before_provenance, source_cut)?["coordinate"],
        )?;
        let target_coordinate = coordinate(
            &self.original_approval_proof(&target_provenance, source_cut)?["coordinate"],
        )?;
        Ok(WorkPackageApprovedSuccessorOriginalsReadV1 {
            payload: payload.clone(),
            source_cut,
            before_provenance,
            target_provenance,
            before_coordinate,
            target_coordinate,
        })
    }

    pub fn restore_approved_successor_originals(
        &self,
        read: WorkPackageApprovedSuccessorOriginalsReadV1,
        before: &WorkPackageResolvedApprovalOriginalV1,
        target: &WorkPackageResolvedApprovalOriginalV1,
    ) -> Result<WorkPackageApprovedSuccessorOriginalsV1, Error> {
        let row = read.payload.as_value();
        if before.provenance() != &read.before_provenance
            || target.provenance() != &read.target_provenance
            || before.record().coordinate() != &read.before_coordinate
            || target.record().coordinate() != &read.target_coordinate
            || row["before"]["receipt"] != json!(before.approval_receipt())
            || row["target"]["receipt"] != json!(target.approval_receipt())
        {
            return Err(invalid(
                "C original locators differ from the resolved originals",
            ));
        }
        let successor = self.original_approved_successor(before, target, read.source_cut)?;
        if json!(successor) != row["successor"] {
            return Err(invalid(
                "C successor differs from its complete original relation",
            ));
        }
        let planning_root = super::live_codec::digest(
            &read.target_provenance.as_value()["qualification"]["planning_root"],
        )?;
        let successor_root = successor.root()?;
        Ok(WorkPackageApprovedSuccessorOriginalsV1 {
            payload: read.payload,
            source_cut: read.source_cut,
            planning_root,
            successor,
            successor_root,
        })
    }

    /// Preserve only selectors and the checked relation. The actual Approved
    /// originals and Plan facts remain owned by WorkPackage's current closure.
    pub fn capture_scope_only_successor_originals(
        &self,
        planning: &crate::planning::draft::PlanningCurrentV2,
        qualified: &WorkPackageQualifiedApprovalV1,
        before: &WorkPackageResolvedApprovalOriginalV1,
        target: &WorkPackageResolvedApprovalOriginalV1,
        successor: &WorkPackageScopeOnlySuccessorV1,
        source_cut: u64,
    ) -> Result<WorkPackageScopeOnlySuccessorOriginalsV1, Error> {
        let current =
            self.qualified_approval(planning, &qualified.approved_ref().work_package_id)?;
        if current
            .as_ref()
            .map(WorkPackageQualifiedApprovalV1::start_provenance)
            != Some(qualified.start_provenance())
            || !qualified.in_selected_frontier()
            || !successor.matches_originals(before, target, qualified)
        {
            return Err(invalid(
                "Save originals do not belong to the checked current successor",
            ));
        }
        self.original_approval_proof(before.provenance(), source_cut)?;
        self.original_approval_proof(target.provenance(), source_cut)?;
        let payload = super::live_codec::payload(&json!({
            "schema_version":1, "domain":"keelume.work_package.scope-only-originals.v1",
            "project_id":self.project.id, "generation_id":self.generation_id,
            "source_cut":source_cut,
            "before":{"provenance":before.provenance(),"receipt":before.approval_receipt()},
            "target":{"provenance":target.provenance(),"receipt":target.approval_receipt()},
            "successor":successor,
        }))?;
        Ok(WorkPackageScopeOnlySuccessorOriginalsV1 {
            payload,
            source_cut,
            planning_root: qualified.planning_root().clone(),
            successor: successor.clone(),
            successor_root: successor.root()?,
        })
    }

    /// Decode dependency locators, without treating them as a policy result.
    pub fn scope_only_successor_originals_read_set(
        &self,
        payload: &keelume_model::canonical::CanonicalPayload,
    ) -> Result<WorkPackageScopeOnlySuccessorOriginalsReadV1, Error> {
        use super::live_codec::{coordinate, number, object};
        let row = object(
            payload.as_value(),
            &[
                "schema_version",
                "domain",
                "project_id",
                "generation_id",
                "source_cut",
                "before",
                "target",
                "successor",
            ],
        )?;
        let source_cut = number(&row["source_cut"])?;
        if row["schema_version"] != json!(1)
            || row["domain"] != "keelume.work_package.scope-only-originals.v1"
            || row["project_id"] != json!(self.project.id)
            || row["generation_id"] != json!(self.generation_id)
            || source_cut == 0
        {
            return Err(invalid("Save original dependency identity differs"));
        }
        let before = object(&row["before"], &["provenance", "receipt"])?;
        let target = object(&row["target"], &["provenance", "receipt"])?;
        let before_provenance = super::live_codec::payload(&before["provenance"])?;
        let target_provenance = super::live_codec::payload(&target["provenance"])?;
        let before_coordinate = coordinate(
            &self.original_approval_proof(&before_provenance, source_cut)?["coordinate"],
        )?;
        let target_coordinate = coordinate(
            &self.original_approval_proof(&target_provenance, source_cut)?["coordinate"],
        )?;
        Ok(WorkPackageScopeOnlySuccessorOriginalsReadV1 {
            payload: payload.clone(),
            source_cut,
            before_provenance,
            target_provenance,
            before_coordinate,
            target_coordinate,
        })
    }

    /// Recheck the original endpoint policy and genuine retained lineage even
    /// after selection/WorkPackage changes. This does not restore current readiness.
    pub fn restore_scope_only_successor_originals(
        &self,
        read: WorkPackageScopeOnlySuccessorOriginalsReadV1,
        before: &WorkPackageResolvedApprovalOriginalV1,
        target: &WorkPackageResolvedApprovalOriginalV1,
    ) -> Result<WorkPackageScopeOnlySuccessorOriginalsV1, Error> {
        use super::live_codec::{bytes, digest};
        let row = read.payload.as_value();
        if before.provenance() != &read.before_provenance
            || target.provenance() != &read.target_provenance
            || before.record().coordinate() != &read.before_coordinate
            || target.record().coordinate() != &read.target_coordinate
            || row["before"]["receipt"] != json!(before.approval_receipt())
            || row["target"]["receipt"] != json!(target.approval_receipt())
        {
            return Err(invalid(
                "Save original locators differ from the resolved originals",
            ));
        }
        for original in [before, target] {
            let retained = self.approval_original_facts_from_provenance(
                original.provenance(),
                original.record().coordinate(),
                read.source_cut,
            )?;
            if retained.original.receipt.as_ref() != Some(original.approval_receipt())
                || retained.original.record.value() != original.record().value()
            {
                return Err(invalid(
                    "Save originals are absent from the retained WorkPackage closure",
                ));
            }
        }
        let qualification = &read.target_provenance.as_value()["qualification"];
        if qualification["in_selected_frontier"] != json!(true) {
            return Err(invalid(
                "Save target was not in its original selected frontier",
            ));
        }
        let selected_plan = PlanRef::from_json_v1(&bytes(&qualification["selected_plan"])?)
            .map_err(|error| invalid(error.to_string()))?;
        self.check_scope_only_original_endpoints(&selected_plan, before, target)?;
        let mut lineage = self.original_scope_lineage_read(before, target, read.source_cut)?;
        while lineage.next_coordinate().is_some() {
            lineage = self.advance_scope_only_successor_facts(lineage)?;
        }
        let successor = lineage.finish()?;
        if json!(successor) != row["successor"] {
            return Err(invalid(
                "Save successor differs from its complete original relation",
            ));
        }
        let planning_root = digest(&qualification["planning_root"])?;
        let successor_root = successor.root()?;
        Ok(WorkPackageScopeOnlySuccessorOriginalsV1 {
            payload: read.payload,
            source_cut: read.source_cut,
            planning_root,
            successor,
            successor_root,
        })
    }

    pub(super) fn scope_only_successor_lineage(
        &self,
        qualified: &WorkPackageQualifiedApprovalV1,
        before: &WorkPackageResolvedApprovalOriginalV1,
        target: &WorkPackageResolvedApprovalOriginalV1,
    ) -> Result<WorkPackageScopeOnlySuccessorReadV1, Error> {
        if qualified.work_package_root() != &self.root
            || target.provenance() != qualified.start_provenance()
        {
            return Err(invalid("scope-only lineage qualification differs"));
        }
        self.original_scope_lineage_read(
            before,
            target,
            target
                .record()
                .coordinate()
                .sequence()
                .max(qualified.selection_coordinate().sequence()),
        )
    }

    fn original_scope_lineage_read(
        &self,
        before: &WorkPackageResolvedApprovalOriginalV1,
        target: &WorkPackageResolvedApprovalOriginalV1,
        source_cut: u64,
    ) -> Result<WorkPackageScopeOnlySuccessorReadV1, Error> {
        use super::live_codec::{bytes, digest};
        self.original_approval_proof(target.provenance(), source_cut)?;
        let provenance = target.provenance().as_value();
        let qualification = &provenance["qualification"];
        let selected_plan = PlanRef::from_json_v1(&bytes(&qualification["selected_plan"])?)
            .map_err(|error| invalid(error.to_string()))?;
        let old = before.record();
        let new = target.record();
        let next = original_lineage_sources(
            &new.value(),
            new.metadata(),
            &self.project,
            &self.generation_id,
        )?
        .into_iter()
        .find(|source| {
            matches!(
                source.role,
                WorkPackageApprovalLineageRoleV1::BaselineApproved
            )
        })
        .ok_or_else(|| invalid("scope-only target has no Approved predecessor"))?;
        Ok(WorkPackageScopeOnlySuccessorReadV1 {
            acquisition_root: self.root.clone(),
            conclusion: WorkPackageScopeOnlySuccessorV1 {
                project_id: self.project.id.clone(),
                generation_id: self.generation_id.clone(),
                work_package_root: digest(&qualification["work_package_root"])?,
                qualification_root: digest(&provenance["qualification_root"])?,
                selected_plan,
                plan_facts_root: new.plan_basis().facts.root().clone(),
                before_ref: old.reference().clone(),
                before_coordinate: old.coordinate().clone(),
                before_candidate_root: old.candidate_content_root().clone(),
                target_ref: new.reference().clone(),
                target_coordinate: new.coordinate().clone(),
                target_candidate_root: new.candidate_content_root().clone(),
                approved_lineage: Vec::new(),
            },
            next: Some(next),
            source_cut: new.coordinate().sequence() - 1,
        })
    }

    /// Consume only the next named original. Intermediate content need not be
    /// scope-only: the final endpoint comparison already checked that policy.
    pub fn advance_scope_only_successor(
        &self,
        read: WorkPackageScopeOnlySuccessorReadV1,
        event: &StoredEvent,
        payload: &keelume_model::current::CurrentEventPayload,
    ) -> Result<WorkPackageScopeOnlySuccessorReadV1, Error> {
        let (payload, metadata, participants) =
            self.decode_original_candidate(event, payload, read.source_cut)?;
        self.advance_scope_only_successor_original(
            read,
            &metadata,
            &participants,
            original_candidate_record(&payload),
        )
    }

    fn advance_scope_only_successor_original(
        &self,
        mut read: WorkPackageScopeOnlySuccessorReadV1,
        metadata: &WorkPackageCurrentMetadataV2,
        participants: &crate::identity::DeclaredParticipantBasisV1,
        record: &Value,
    ) -> Result<WorkPackageScopeOnlySuccessorReadV1, Error> {
        if read.acquisition_root != self.root
            || read.conclusion.project_id != self.project.id
            || read.conclusion.generation_id != self.generation_id
        {
            return Err(invalid(
                "scope-only lineage belongs to another WorkPackage cut",
            ));
        }
        let expected = read
            .next
            .take()
            .ok_or_else(|| invalid("scope-only lineage is already complete"))?;
        if metadata.coordinate != expected.coordinate
            || metadata.coordinate.sequence > read.source_cut
            || metadata.candidate_ref != expected.reference
            || metadata.route != WorkPackageCandidateRouteV1::Approve
            || metadata.state != DeclarationState::Approved
            || participants.content_root() != &expected.candidate_root
        {
            return Err(invalid(
                "scope-only lineage original differs from its named endpoint",
            ));
        }
        read.conclusion
            .approved_lineage
            .push(metadata.coordinate.clone());
        if metadata.candidate_ref == read.conclusion.before_ref {
            if metadata.coordinate != read.conclusion.before_coordinate
                || participants.content_root() != &read.conclusion.before_candidate_root
            {
                return Err(invalid(
                    "scope-only lineage reached a different original approval",
                ));
            }
        } else {
            read.next = Some(
                original_lineage_sources(record, metadata, &self.project, &self.generation_id)?
                    .into_iter()
                    .find(|source| {
                        matches!(
                            source.role,
                            WorkPackageApprovalLineageRoleV1::BaselineApproved
                        )
                    })
                    .ok_or_else(|| {
                        invalid("scope-only lineage does not reach the binding approval")
                    })?,
            );
        }
        read.source_cut = metadata.coordinate.sequence - 1;
        Ok(read)
    }

    fn original_approval_proof<'a>(
        &self,
        provenance: &'a keelume_model::canonical::CanonicalPayload,
        source_cut: u64,
    ) -> Result<&'a Value, Error> {
        use super::live_codec::{bytes, coordinate, digest, object};
        let envelope = object(
            provenance.as_value(),
            &["schema_version", "qualification", "qualification_root"],
        )?;
        let original = object(
            &envelope["qualification"],
            &[
                "domain",
                "project_id",
                "generation_id",
                "planning_root",
                "work_package_root",
                "selected_plan",
                "selection_coordinate",
                "selection_occurrence_root",
                "in_selected_frontier",
                "kind",
                "approval",
            ],
        )?;
        if envelope["schema_version"].as_u64() != Some(1)
            || original["domain"] != "keelume.work_package.qualified-approval.v1"
            || original["project_id"] != json!(self.project.id)
            || original["generation_id"] != json!(self.generation_id)
            || super::live_policy::digest(&envelope["qualification"])?
                != digest(&envelope["qualification_root"])?
            || !matches!(
                original["kind"].as_str(),
                Some("direct_approved" | "carried_unchanged")
            )
        {
            return Err(invalid(
                "WorkPackage approval provenance identity or root differs",
            ));
        }
        digest(&original["planning_root"])?;
        digest(&original["work_package_root"])?;
        digest(&original["selection_occurrence_root"])?;
        PlanRef::from_json_v1(&bytes(&original["selected_plan"])?)
            .map_err(|error| invalid(error.to_string()))?;
        original["in_selected_frontier"]
            .as_bool()
            .ok_or_else(|| invalid("WorkPackage approval provenance frontier must be boolean"))?;
        let selection = coordinate(&original["selection_coordinate"])?;
        let approval = coordinate(&original["approval"]["coordinate"])?;
        if selection.sequence > source_cut || approval.sequence > source_cut {
            return Err(invalid(
                "WorkPackage approval provenance exceeds its original source cut",
            ));
        }
        // The complete direct proof is decoded only after its exact Plan
        // facts are present. This parser never constructs a qualification.
        Ok(&original["approval"])
    }

    fn decode_original_candidate<'a>(
        &self,
        event: &StoredEvent,
        payload: &'a keelume_model::current::CurrentEventPayload,
        source_cut: u64,
    ) -> Result<
        (
            &'a keelume_model::current::CurrentEventPayload,
            WorkPackageCurrentMetadataV2,
            crate::identity::DeclaredParticipantBasisV1,
        ),
        Error,
    > {
        use super::live_codec::{array, bytes, digest, object};
        let payload = self.checked_current_payload(event, payload)?;
        if event.sequence > source_cut {
            return Err(invalid("WorkPackage original event exceeds its source cut"));
        }
        let [delta] = payload.deltas.as_slice() else {
            return Err(invalid(
                "WorkPackage original requires exactly one WorkPackage delta",
            ));
        };
        if delta.owner != keelume_model::current::profile::CurrentOwner::WorkPackage
            || delta.delta_version != 8
        {
            return Err(invalid(
                "unsupported WorkPackage original owner or delta version",
            ));
        }
        let value = delta.payload.as_value();
        require_work_package_encoding(value)?;
        let outer = object(
            value,
            &[
                "work_package_encoding",
                "kind",
                "record",
                "observed_revocations",
                "transition",
            ],
        )?;
        if outer["kind"] != "candidate" {
            return Err(invalid(
                "WorkPackage original is not a candidate publication",
            ));
        }
        let transition = object(&outer["transition"], &["plan_facts", "track_changes"])?;
        array(&transition["plan_facts"])?;
        array(&transition["track_changes"])?;
        super::live_decision::revocations(&outer["observed_revocations"])?;
        let row = current_record_header(&outer["record"])?;
        let metadata = super::live_wire::current_metadata(&row["metadata"])?;
        validate_current_metadata(
            &self.project,
            &self.generation_id,
            event.sequence,
            &metadata,
        )?;
        self.validate_candidate_event_header(event, &payload, &metadata)?;
        if !array(&row["reviews"])?.is_empty() || !array(&row["reviewer_occupancy"])?.is_empty() {
            return Err(invalid(
                "WorkPackage original candidate contains later review state",
            ));
        }
        let participants = crate::identity::DeclaredParticipantBasisV1::from_json(&bytes(
            &row["participant_basis"],
        )?)
        .map_err(invalid)?;
        if participants.generation_id() != &self.generation_id
            || participants.previous_root().is_some() != metadata.previous.is_some()
        {
            return Err(invalid(
                "WorkPackage original participant identity or predecessor differs",
            ));
        }
        let coverage_root = digest(&row["coverage"]["coverage_root"])?;
        if payload.first_result
            != current_candidate_result_parts(
                &self.project.id,
                &self.generation_id,
                original_work_package_after_root(&payload)?,
                &metadata,
                &participants,
                &coverage_root,
            )?
        {
            return Err(invalid(
                "WorkPackage original first result differs from its record",
            ));
        }
        Ok((payload, metadata, participants))
    }

    /// Rechecks current qualification before planning its exact originals.
    /// All events/artifacts must come from the same guarded Store acquisition.
    pub fn current_approval_original_read_set<'a>(
        &self,
        planning: &crate::planning::draft::PlanningCurrentV2,
        qualified: &WorkPackageQualifiedApprovalV1,
        event: &'a StoredEvent,
        payload: &keelume_model::current::CurrentEventPayload,
        source_cut: u64,
    ) -> Result<WorkPackageApprovalOriginalReadSetV1<'a>, Error> {
        let current = self
            .qualified_approval(planning, &qualified.approved_ref().work_package_id)?
            .ok_or_else(|| invalid("WorkPackage no longer has the requested qualification"))?;
        if current.start_provenance() != qualified.start_provenance() {
            return Err(invalid(
                "WorkPackage qualification belongs to another joined cut",
            ));
        }
        self.approval_original_read_set_from_provenance(
            qualified.start_provenance(),
            event,
            payload,
            source_cut,
        )
    }

    /// Parses a checked original Start/binding's provenance, never current
    /// qualification. The Attempt owner must bind these exact bytes and the
    /// source cut to its genuine original record.
    pub fn approval_original_read_set_from_provenance<'a>(
        &self,
        provenance: &keelume_model::canonical::CanonicalPayload,
        event: &'a StoredEvent,
        payload: &keelume_model::current::CurrentEventPayload,
        source_cut: u64,
    ) -> Result<WorkPackageApprovalOriginalReadSetV1<'a>, Error> {
        let proof = self.original_approval_proof(provenance, source_cut)?;
        let (payload, metadata, participants) =
            self.decode_original_candidate(event, payload, source_cut)?;
        if metadata.route != WorkPackageCandidateRouteV1::Approve
            || metadata.state != DeclarationState::Approved
            || proof["approved_ref"] != json!(metadata.candidate_ref)
            || proof["artifact"] != json!(metadata.artifact)
            || proof["coordinate"] != json!(metadata.coordinate)
            || proof["plan_ref"] != json!(metadata.plan_ref)
            || proof["request_fingerprint"] != json!(metadata.request_fingerprint)
            || proof["candidate_root"] != json!(participants.content_root())
            || proof["participant_basis_root"] != json!(participants.root())
        {
            return Err(invalid(
                "WorkPackage original event differs from the named approval",
            ));
        }
        let lineage = original_lineage_sources(
            original_candidate_record(&payload),
            &metadata,
            &self.project,
            &self.generation_id,
        )?;
        Ok(WorkPackageApprovalOriginalReadSetV1 {
            event,
            payload: payload.clone(),
            metadata,
            provenance: provenance.clone(),
            work_package_root: self.root.clone(),
            source_cut,
            lineage,
        })
    }

    /// The two named lineage events supply only their original endpoint
    /// headers and copied facts. Their evolution and artifacts are not read.
    pub fn approval_original_plan_inputs<'a>(
        &self,
        read_set: WorkPackageApprovalOriginalReadSetV1<'a>,
        lineage_events: &[(&StoredEvent, &keelume_model::current::CurrentEventPayload)],
    ) -> Result<WorkPackageApprovalOriginalPlanInputsV1<'a>, Error> {
        if read_set.work_package_root != self.root || lineage_events.len() != read_set.lineage.len()
        {
            return Err(invalid(
                "WorkPackage original read set or lineage input set differs",
            ));
        }
        let record = read_set.record_value();
        let mut plan_dependencies = Vec::new();
        add_original_plan_dependency(
            &mut plan_dependencies,
            &read_set.metadata.plan_ref,
            &record["behavior_facts"],
        )?;
        for dependency in &read_set.lineage {
            let (event, payload) = lineage_events
                .iter()
                .find(|(event, _)| {
                    event.sequence == dependency.coordinate.sequence
                        && event.operation_id == dependency.coordinate.operation_id
                })
                .ok_or_else(|| invalid("a named WorkPackage lineage event is absent"))?;
            let (payload, metadata, participants) =
                self.decode_original_candidate(event, payload, read_set.event.sequence - 1)?;
            add_lineage_plan_dependency(
                &mut plan_dependencies,
                record,
                &read_set.metadata.coordinate,
                dependency,
                &metadata,
                &participants,
                original_candidate_record(&payload),
            )?;
        }
        Ok(WorkPackageApprovalOriginalPlanInputsV1 {
            read_set,
            plan_dependencies,
        })
    }

    /// Restores one original approval without applying it to today's state.
    /// Contexts must be resolved from the named historical Planning approvals
    /// under the same Store acquisition as the original events and artifact.
    pub fn resolve_approval_original(
        &self,
        inputs: WorkPackageApprovalOriginalPlanInputsV1<'_>,
        artifact: Arc<PublishedArtifact>,
        contexts: &[WorkPackageSpecPlanContextV1],
    ) -> Result<WorkPackageResolvedApprovalOriginalV1, Error> {
        if inputs.read_set.work_package_root != self.root
            || contexts.len() != inputs.plan_dependencies.len()
        {
            return Err(invalid(
                "WorkPackage original state or Plan context set differs",
            ));
        }
        let mut table = WorkPackagePlanFactsTableV4::default();
        for (reference, expected_root) in &inputs.plan_dependencies {
            let context = contexts
                .iter()
                .find(|context| context.plan_ref() == reference)
                .ok_or_else(|| invalid("an exact original Plan context is absent"))?;
            if context.project != self.project
                || context.provenance.artifact_ref().generation_id != self.generation_id
            {
                return Err(invalid(
                    "WorkPackage original Plan context identity differs",
                ));
            }
            let facts = self.plan_facts.from_context(context)?;
            if facts.root() != expected_root {
                return Err(invalid(
                    "WorkPackage original Plan facts differ from their declared root",
                ));
            }
            table.intern(facts)?;
        }
        let record = Arc::new(restore_current_record(
            &self.project,
            &self.generation_id,
            &table,
            inputs.read_set.event.sequence,
            inputs.read_set.record_value(),
            artifact,
        )?);
        let expected = super::live_applicability::current_direct_approval(
            self.original_approval_proof(&inputs.read_set.provenance, inputs.read_set.source_cut)?,
            &table,
            &self.project.id,
            &self.generation_id,
            &record.reference().work_package_id,
            inputs.read_set.source_cut,
        )?;
        let actual = current_direct_proof(
            &record.metadata,
            &record.participant_basis,
            &record.plan_basis,
        )?;
        if !super::live_current_facts::same_direct_approval_original(&expected, &actual) {
            return Err(invalid(
                "restored WorkPackage original differs from the complete approval proof",
            ));
        }
        if inputs.read_set.payload.first_result
            != current_candidate_result_parts(
                &self.project.id,
                &self.generation_id,
                original_work_package_after_root(&inputs.read_set.payload)?,
                &record.metadata,
                &record.participant_basis,
                record.coverage.root(),
            )?
        {
            return Err(invalid(
                "restored WorkPackage original differs from its first result",
            ));
        }
        let approval_receipt = EventReceipt::from(inputs.read_set.event);
        let context = contexts
            .iter()
            .find(|context| context.plan_ref() == record.plan_ref())
            .ok_or_else(|| invalid("original approval Plan context is absent"))?;
        let verification_bindings =
            super::context::WorkPackageOriginalVerificationBindingsV1::from_original(
                context,
                record.candidate(),
                &record.metadata.milestone_bindings,
            )?;
        let mut original = WorkPackageOriginalCandidateFactsV1::from_record(&record);
        original.receipt = Some(approval_receipt.clone());
        let record = WorkPackageApprovalOriginalRecordV1::from_original(Arc::new(original))?;
        Ok(WorkPackageResolvedApprovalOriginalV1 {
            record,
            approval_receipt,
            source_cut: inputs.read_set.source_cut,
            provenance: inputs.read_set.provenance,
            verification_bindings,
        })
    }
}

impl WorkPackageCurrentV2 {
    /// Only called after the original StoredEvent, its complete staged payload
    /// and after-root have been checked. Adding provenance cannot change the
    /// pre-append semantic root or manufacture an Exact operation result.
    fn with_committed_original_receipt(
        &self,
        event: &StoredEvent,
        payload: &keelume_model::current::CurrentEventPayload,
    ) -> Result<Self, Error> {
        let Some((work_package_id, track)) = self.work_packages.iter().find(|(_, track)| {
            track
                .originals
                .get(&event.sequence)
                .is_some_and(|original| {
                    original.metadata().coordinate.operation_id == event.operation_id
                        && original
                            .metadata()
                            .coordinate
                            .matches_public_operation(&self.generation_id, payload)
                })
        }) else {
            return Ok(self.clone());
        };
        let mut originals = track.originals.clone();
        let original = originals
            .get_mut(&event.sequence)
            .expect("named original present");
        let receipt = EventReceipt::from(event);
        validate_original_receipt(
            &receipt,
            &self.generation_id,
            &original.metadata().coordinate,
        )?;
        if original
            .receipt
            .as_ref()
            .is_some_and(|previous| previous != &receipt)
        {
            return Err(invalid(
                "WorkPackage original receipt replacement differs from committed provenance",
            ));
        }
        Arc::make_mut(original).receipt = Some(receipt);
        // Re-encode only the changed physical payload; do not hash unchanged
        // semantic facts a second time merely to attach the committed receipt.
        let canonical_bytes = super::live_codec::bytes(&json!({
            "work_package_id":work_package_id,"track_digest":track.digest,
            "head":current_record_value(&track.head),
            "reviewed":track.reviewed.as_deref().map(current_record_value),
            "latest_approval":track.latest_approval.as_ref().map(current_approved_value),
            "direct_approvals":track.direct_approvals.iter().map(direct_approval_value).collect::<Vec<_>>(),
            "originals":originals.values().map(|row| row.value()).collect::<Vec<_>>(),
        }))?.into_boxed_slice();
        let retained = Arc::new(WorkPackageCurrentTrackV2 {
            head: Arc::clone(&track.head),
            reviewed: track.reviewed.clone(),
            latest_approval: track.latest_approval.clone(),
            direct_approvals: track.direct_approvals.clone(),
            originals,
            digest: track.digest.clone(),
            plan_facts: track.plan_facts.clone(),
            canonical_bytes,
        });
        let mut next = self.clone();
        next.work_packages.insert(work_package_id.clone(), retained);
        Ok(next)
    }

    /// Recheck today's joined qualification, then use WorkPackage-owned originals.
    /// The read plan is acquisition-local and never grants current readiness.
    pub fn current_approval_original_facts(
        &self,
        planning: &crate::planning::draft::PlanningCurrentV2,
        qualified: &WorkPackageQualifiedApprovalV1,
        source_cut: u64,
    ) -> Result<WorkPackageApprovalOriginalFactsReadV1, Error> {
        let current = self
            .qualified_approval(planning, &qualified.approved_ref().work_package_id)?
            .ok_or_else(|| invalid("WorkPackage no longer has the requested qualification"))?;
        if current.start_provenance() != qualified.start_provenance() {
            return Err(invalid(
                "WorkPackage qualification belongs to another joined cut",
            ));
        }
        self.approval_original_facts_from_provenance(
            qualified.start_provenance(),
            qualified.approval_coordinate(),
            source_cut,
        )
    }

    /// Attempt owns authentication of the original binding and its source cut.
    /// These bytes select an original; they never restore current qualification.
    pub fn approval_original_facts_from_provenance(
        &self,
        provenance: &keelume_model::canonical::CanonicalPayload,
        approval_coordinate: &WorkPackageCurrentCoordinateV2,
        source_cut: u64,
    ) -> Result<WorkPackageApprovalOriginalFactsReadV1, Error> {
        let proof = self.original_approval_proof(provenance, source_cut)?;
        let reference = super::live_review_wire::work_package_ref(&proof["approved_ref"])?;
        let coordinate = super::live_codec::coordinate(&proof["coordinate"])?;
        if &coordinate != approval_coordinate {
            return Err(invalid(
                "WorkPackage original provenance differs from the binding approval coordinate",
            ));
        }
        let track = self
            .work_packages
            .get(&reference.work_package_id)
            .ok_or_else(|| invalid("WorkPackage original approval track is absent"))?;
        let original = track
            .originals
            .get(&coordinate.sequence)
            .ok_or_else(|| invalid("WorkPackage original approval facts are absent"))?;
        if original.metadata().coordinate != coordinate
            || original.metadata().candidate_ref != reference
            || original.metadata().state != DeclarationState::Approved
            || original.metadata().route != WorkPackageCandidateRouteV1::Approve
            || original.receipt.is_none()
        {
            return Err(invalid(
                "WorkPackage original facts differ from the named committed approval",
            ));
        }
        let expected = super::live_applicability::current_direct_approval(
            proof,
            &self.plan_facts,
            &self.project.id,
            &self.generation_id,
            &reference.work_package_id,
            source_cut,
        )?;
        let actual = current_direct_proof(
            original.metadata(),
            &original.record.participant_basis,
            &original.record.plan_basis,
        )?;
        if !super::live_current_facts::same_direct_approval_original(&expected, &actual) {
            return Err(invalid(
                "WorkPackage retained original differs from the complete named approval",
            ));
        }
        let plan_dependencies = original_plan_dependencies(
            &self.project,
            &self.generation_id,
            original,
            &track.originals,
        )?;
        Ok(WorkPackageApprovalOriginalFactsReadV1 {
            original: Arc::clone(original),
            provenance: provenance.clone(),
            work_package_root: self.root.clone(),
            source_cut,
            plan_dependencies,
        })
    }

    /// Resolve complete original facts from this checked WorkPackage owner. Current
    /// head/reviewed artifacts remain acquisition inputs; retired originals do not.
    pub fn resolve_approval_original_facts(
        &self,
        read: WorkPackageApprovalOriginalFactsReadV1,
    ) -> Result<WorkPackageResolvedApprovalOriginalV1, Error> {
        if read.work_package_root != self.root {
            return Err(invalid("WorkPackage original facts belong to another cut"));
        }
        for (reference, expected_root) in &read.plan_dependencies {
            let facts = self.plan_facts.resolve(expected_root)?;
            if facts.plan_ref != *reference
                || facts.project_id != self.project.id
                || facts.generation_id != self.generation_id
            {
                return Err(invalid(
                    "WorkPackage original retained Plan facts identity differs",
                ));
            }
        }
        let original = &read.original;
        let expected = super::live_applicability::current_direct_approval(
            self.original_approval_proof(&read.provenance, read.source_cut)?,
            &self.plan_facts,
            &self.project.id,
            &self.generation_id,
            &original.metadata().candidate_ref.work_package_id,
            read.source_cut,
        )?;
        let actual = current_direct_proof(
            original.metadata(),
            &original.record.participant_basis,
            &original.record.plan_basis,
        )?;
        if !super::live_current_facts::same_direct_approval_original(&expected, &actual) {
            return Err(invalid(
                "WorkPackage retained facts differ from their complete original approval",
            ));
        }
        let approval_receipt = original
            .receipt
            .clone()
            .ok_or_else(|| invalid("WorkPackage original approval lacks committed provenance"))?;
        validate_original_receipt(
            &approval_receipt,
            &self.generation_id,
            &original.metadata().coordinate,
        )?;
        let record = WorkPackageApprovalOriginalRecordV1::from_original(Arc::clone(original))?;
        let binding_ids = original
            .metadata()
            .milestone_bindings
            .iter()
            .map(|binding| binding.definition_id.clone())
            .collect::<Vec<_>>();
        let definitions = original
            .record
            .plan_basis
            .facts
            .verification_definition_contents(&binding_ids)?;
        let verification_bindings =
            super::context::WorkPackageOriginalVerificationBindingsV1::from_definitions(
                record.candidate(),
                &original.metadata().milestone_bindings,
                &definitions,
            )?;
        Ok(WorkPackageResolvedApprovalOriginalV1 {
            record,
            approval_receipt,
            source_cut: read.source_cut,
            provenance: read.provenance,
            verification_bindings,
        })
    }

    /// Follow one genuine retained Approved endpoint. Each step strictly
    /// reduces the source cut, including when intermediate content differs.
    pub fn advance_scope_only_successor_facts(
        &self,
        read: WorkPackageScopeOnlySuccessorReadV1,
    ) -> Result<WorkPackageScopeOnlySuccessorReadV1, Error> {
        let expected = read
            .next
            .as_ref()
            .ok_or_else(|| invalid("scope-only lineage is already complete"))?;
        let original = self
            .work_packages
            .get(&expected.reference.work_package_id)
            .and_then(|track| track.originals.get(&expected.coordinate.sequence))
            .ok_or_else(|| invalid("scope-only original approval facts are absent"))?;
        if original.receipt.is_none() {
            return Err(invalid(
                "scope-only original approval lacks committed provenance",
            ));
        }
        self.advance_scope_only_successor_original(
            read,
            original.metadata(),
            &original.record.participant_basis,
            &original.record.value(),
        )
    }
}

fn decode_current_state(state: &keelume_model::current::OwnerState) -> Result<&Value, Error> {
    if state.owner != keelume_model::current::profile::CurrentOwner::WorkPackage
        || state.state_version != 8
    {
        return Err(invalid("unsupported WorkPackage current owner state"));
    }
    let value = state.payload.as_value();
    super::live_codec::object(
        value,
        &[
            "work_package_encoding",
            "plan_facts",
            "work_packages",
            "selection",
            "decision_authority",
        ],
    )?;
    require_work_package_encoding(value)?;
    Ok(value)
}

impl DecodedWorkPackageCurrentBaseV2<'_> {
    pub fn source_state(&self) -> &keelume_model::current::OwnerState {
        self.source
    }

    pub fn required_artifacts(&self) -> Result<Vec<keelume_model::artifact::ArtifactRef>, Error> {
        WorkPackageCurrentV2::required_artifacts_from_decoded(self.value)
    }

    pub fn restore(
        self,
        project: &Project,
        generation: &GenerationId,
        cut: u64,
        artifacts: Vec<Arc<PublishedArtifact>>,
    ) -> Result<WorkPackageCurrentV2, Error> {
        WorkPackageCurrentV2::from_decoded_owner_state(
            project,
            generation,
            cut,
            self.source,
            self.value,
            artifacts,
        )
    }
}

impl WorkPackageCurrentV2 {
    /// A narrow presentation of retained historical conclusions. The event
    /// was physically verified by Store; retired WorkPackage bodies are not acquired.
    pub fn history_conclusion(
        &self,
        event: &StoredEvent,
        payload: &keelume_model::current::CurrentEventPayload,
    ) -> Result<Value, Error> {
        let payload = self.checked_current_payload(event, payload)?;
        let delta = payload
            .deltas
            .iter()
            .find(|row| row.owner == keelume_model::current::profile::CurrentOwner::WorkPackage)
            .ok_or_else(|| invalid("historical WorkPackage event has no WorkPackage delta"))?;
        if delta.delta_version != 8 {
            return Err(invalid("unsupported historical WorkPackage delta"));
        }
        let value = delta.payload.as_value();
        require_work_package_encoding(value)?;
        match value.get("kind").and_then(Value::as_str) {
            Some("candidate") => {
                let outer = super::live_codec::object(
                    value,
                    &[
                        "work_package_encoding",
                        "kind",
                        "record",
                        "observed_revocations",
                        "transition",
                    ],
                )?;
                let record = current_record_header(&outer["record"])?;
                let metadata = super::live_wire::current_metadata(&record["metadata"])?;
                validate_current_metadata(
                    &self.project,
                    &self.generation_id,
                    event.sequence,
                    &metadata,
                )?;
                if !metadata
                    .coordinate
                    .matches_public_operation(&self.generation_id, &payload)
                    || metadata.coordinate.operation_id != event.operation_id
                    || metadata.coordinate.sequence != event.sequence
                    || metadata.request_fingerprint != payload.request_fingerprint
                    || metadata.actor_reference != event.actor
                    || event.artifacts.as_slice() != [metadata.artifact.clone()]
                {
                    return Err(invalid(
                        "historical WorkPackage metadata differs from its event",
                    ));
                }
                Ok(
                    json!({"kind":"work_package_candidate","coordinate":metadata.coordinate,"candidate_ref":metadata.candidate_ref,"state":metadata.state,
                    "artifact":metadata.artifact,"previous":metadata.previous,"plan_ref":metadata.plan_ref,
                    "author_reference":metadata.author_reference,"risk":metadata.risk,"correspondence":metadata.correspondence,
                    "approval":metadata.approval,"approval_declaration":metadata.approval_declaration,
                    "baseline_change":metadata.baseline_change,"observed_revocations":outer["observed_revocations"]}),
                )
            }
            Some("review") => {
                let row = super::live_codec::object(
                    value,
                    &["work_package_encoding", "kind", "record", "transition"],
                )?;
                let review = super::live_review_wire::current_review(&row["record"])?;
                self.validate_review_event_header(event, &payload, &review)?;
                let saved = &review.conclusion;
                Ok(
                    json!({"kind":"work_package_review","operation_epoch":saved.operation_epoch,"candidate_ref":saved.candidate_ref,"slot":saved.slot,
                    "reviewer_reference":saved.reviewer_reference,"verdict":saved.verdict,"summary":saved.summary,
                    "passed_obligations":saved.passed_obligations,"predecessor_dispositions":saved.predecessor_dispositions,
                    "supporting_originals":saved.supporting_originals,"review_strategy":saved.review_strategy,
                    "previous_result_root":saved.previous_result_root,"correction_reason":saved.correction_reason,
                    "result":review.result}),
                )
            }
            Some("selection") => {
                let row = super::live_codec::object(
                    value,
                    &[
                        "work_package_encoding",
                        "kind",
                        "selection",
                        "summary",
                        "transition",
                    ],
                )?;
                super::live_current_facts::historical_selection_summary(
                    &row["summary"],
                    event,
                    &payload,
                )
            }
            _ => Err(invalid("unsupported WorkPackage history conclusion")),
        }
    }

    pub fn publication_frontiers(
        &self,
        observed_ids: &[WorkPackageId],
    ) -> Result<Vec<WorkPackageSpecRef>, Error> {
        self.work_packages
            .keys()
            .cloned()
            .chain(observed_ids.iter().cloned())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .map(|work_package_id| {
                let revision = self
                    .latest(&work_package_id)
                    .map(|row| {
                        row.reference()
                            .revision
                            .get()
                            .checked_add(1)
                            .ok_or_else(|| invalid("WorkPackage publication revision overflow"))
                    })
                    .transpose()?
                    .unwrap_or(1);
                Ok(WorkPackageSpecRef {
                    work_package_id,
                    revision: keelume_model::Revision::new(revision)
                        .map_err(|error| invalid(error.to_string()))?,
                })
            })
            .collect()
    }
    pub fn observe_publication_frontier(
        &self,
        frontier: &WorkPackageSpecRef,
        artifact: Option<&PublishedArtifact>,
    ) -> Result<Option<keelume_model::artifact::ArtifactRef>, Error> {
        let Some(artifact) = artifact else {
            return Ok(None);
        };
        let DeclarationPayload::WorkPackageSpec(candidate) = &artifact.payload else {
            return Err(invalid(
                "WorkPackage publication frontier contains another declaration family",
            ));
        };
        if artifact.reference.protocol != keelume_model::NG_PROTOCOL
            || artifact.reference.generation_id != self.generation_id
            || artifact.reference.path
                != format!(
                    ".keelume/work_packages/{}/revisions/{}.md",
                    frontier.work_package_id.as_str(),
                    frontier.revision.get()
                )
            || candidate.work_package_id != frontier.work_package_id
            || candidate.revision != frontier.revision
            || artifact.work_package_candidate_publication.is_none()
            || artifact.plan_candidate_publication.is_some()
            || artifact.project_init.is_some()
        {
            return Err(invalid(
                "unsettled WorkPackage publication does not bind its exact frontier",
            ));
        }
        Ok(Some(artifact.reference.clone()))
    }

    pub fn approval_preparation(
        &self,
        planning: &crate::planning::draft::PlanningCurrentV2,
        reference: &WorkPackageSpecRef,
    ) -> Result<Value, Error> {
        self.approval_preparation_output(planning, reference, None)
    }

    pub fn approval_preparation_with_request(
        &self,
        planning: &crate::planning::draft::PlanningCurrentV2,
        reference: &WorkPackageSpecRef,
        request: &WorkPackageCandidateRequestV1,
    ) -> Result<Value, Error> {
        if request.route != WorkPackageCandidateRouteV1::Approve
            || request.previous.as_ref() != Some(reference)
            || request.expected_work_package_root != self.root
            || &request.expected_planning_root != planning.root().as_digest()
        {
            return Err(invalid(
                "approval proposal differs from the requested current Frozen cut",
            ));
        }
        self.approval_preparation_output(planning, reference, Some(request))
    }

    fn approval_preparation_output(
        &self,
        planning: &crate::planning::draft::PlanningCurrentV2,
        reference: &WorkPackageSpecRef,
        proposal: Option<&WorkPackageCandidateRequestV1>,
    ) -> Result<Value, Error> {
        let row = self
            .record(reference)
            .ok_or_else(|| invalid("necessary Frozen WorkPackage is absent"))?;
        let readiness = self.review_readiness(planning, reference)?;
        if row.candidate().state != DeclarationState::Frozen
            || !readiness.current_revision
            || !readiness.current_selection
        {
            return Err(invalid(
                "approval preparation requires the current Frozen WorkPackage and exact selected Plan occurrence",
            ));
        }
        let candidate = approval_candidate(row)?;
        let mut request = json!({"protocol":keelume_model::NG_PROTOCOL,"schema_version":2,"generation_id":self.generation_id,"project_id":self.project.id,
            "operation_epoch":null,"operation_id":null,"route":"work_package_approve","actor_reference":null,"author_reference":row.metadata.author_reference,
            "confirmation":{"actor_reference":null,"statement":null},"expected_planning_root":planning.root(),"expected_work_package_root":self.root,
            "workspace_binding_digest":row.metadata.workspace_binding_digest,"plan_ref":row.metadata.plan_ref,"selection_event_digest":row.metadata.selection_event_digest,
            "previous":reference,"candidate":candidate,"risk":row.metadata.risk,"milestone_bindings":row.metadata.milestone_bindings,
            "markdown_body":row.artifact.markdown_body,"additional_contributions":[],
            "approval":{"reviewed_frozen_ref":reference,"reviewed_candidate_root":row.candidate_content_root(),"reviewed_participant_basis_root":row.participant_basis.root(),
                "reviewed_coverage_root":row.coverage.root(),"finding_batch_root":readiness.finding_batch_root,"decision":null,"observed_revocations":[]}});
        if let Some(declared) = &row.metadata.correspondence {
            request["evolution"] = json!(declared);
        }
        if let Some(evolution) = &row.evolution {
            let satisfaction = row
                .review_policy(None)?
                .satisfaction_facts(reference, row.candidate_content_root())?;
            request["approval"]["evolution_basis"] = json!({"lineage_root":evolution.lineage_root,"commitment_delta_root":evolution.commitment_delta.root,
                "satisfaction_root":satisfaction["root"],"commitment_dispositions":[]});
        }
        let mut output = super::live_basis::WorkPackageFactOutputV2::default();
        if let Some(evolution) = &row.evolution {
            output.collect_evolution(evolution)?;
        }
        self.collect_applicability(&mut output)?;
        output.seal();
        let evolution = row
            .evolution
            .as_ref()
            .map(|row| super::live_evolution::evolution_presentation(row, &mut output))
            .transpose()?;
        let preparation = json!({"readiness":readiness,"evolution":evolution,"request_template":request,"complete":false,"write_authorized":false,
            "limitations":["supply the actual human decision or applicable grant original; template bindings are not authority",
                "commitment dispositions and Frozen Plan baseline changes require exact actual decisions, never template inference"]});
        let mut facts = match proposal {
            Some(proposal) => {
                json!({"request":proposal,"decision_subject_root":proposal.approval_subject_root()?,
                "preparation":preparation,"complete":true,"write_authorized":false})
            }
            None => preparation,
        };
        facts["current_applicability"] = self.current_applicability_in(planning, &output)?;
        Ok(output.finish(facts))
    }

    pub fn baseline_change_preparation(
        &self,
        planning: &crate::planning::draft::PlanningCurrentV2,
        plan: &PublishedArtifact,
        project: &PublishedArtifact,
        value: &Value,
    ) -> Result<Value, Error> {
        self.prepare_baseline_change_facts(planning, plan, project, value)?
            .bundle(planning)
    }

    pub fn prepare_baseline_change_facts(
        &self,
        planning: &crate::planning::draft::PlanningCurrentV2,
        plan: &PublishedArtifact,
        project: &PublishedArtifact,
        value: &Value,
    ) -> Result<WorkPackageBaselineChangePreparationV2, Error> {
        self.validate_selection(planning)?;
        let mut candidate = value.clone();
        let declaration = candidate
            .as_object_mut()
            .ok_or_else(|| invalid("rebase proposal must be an object"))?
            .remove("baseline_change")
            .ok_or_else(|| invalid("baseline_change slot is absent"))?;
        let change = super::live_codec::object(
            &declaration,
            &["bindings", "decision", "observed_revocations"],
        )?;
        let request =
            WorkPackageCandidateRequestV1::from_json(&super::live_codec::bytes(&candidate)?)?;
        let selected = planning
            .selected_approved()
            .map_err(|error| invalid(error.to_string()))?;
        let context =
            WorkPackageSpecPlanContextV1::from_selected_current(&selected, plan, project)?;
        let receipt = planning
            .retained_selection_receipt()
            .map_err(|error| invalid(error.to_string()))?;
        if request.generation_id != self.generation_id
            || request.project_id != self.project.id
            || request.plan_ref != *context.plan_ref()
            || request.selection_event_digest != receipt.event_digest
            || request.expected_work_package_root != self.root
            || &request.expected_planning_root != planning.root().as_digest()
        {
            return Err(invalid(
                "baseline-change preparation differs from the exact current Project/selection/owner cut",
            ));
        }
        let old = self
            .latest(&request.candidate.work_package_id)
            .ok_or_else(|| invalid("Frozen predecessor is absent"))?;
        let participants = crate::identity::DeclaredParticipantBasisV1::extend(
            self.generation_id.clone(),
            Some(&old.participant_basis),
            request.candidate_content_root()?,
            request.declared_additions()?,
        )
        .map_err(|error| Error::live(Code::ParticipantSuccessorRequired, error))?;
        let readiness = self.review_readiness(planning, old.reference())?;
        // Reuse complete known originals before the rebase consumer can seal
        // replacement facts. Defer any facts error to that consumer so its
        // existing Frozen-successor and selection-lineage refusals stay first.
        let retained_facts = self.plan_facts.from_context(&context);
        let _ = context.facts.set(retained_facts);
        let (bindings, facts) = super::live_rebase::current_bindings(
            self,
            &context,
            &request,
            &participants,
            &readiness.finding_batch_root,
        )?;
        if !change["bindings"].is_null() && change["bindings"] != json!(bindings) {
            return Err(invalid(
                "supplied baseline-change bindings are stale or differ",
            ));
        }
        candidate["baseline_change"] = declaration;
        candidate["baseline_change"]["bindings"] = json!(bindings);
        Ok(WorkPackageBaselineChangePreparationV2 {
            previous: self.clone(),
            planning_root: planning.root().as_digest().clone(),
            request: candidate,
            bindings,
            facts,
        })
    }
    pub fn decode_owner_state(
        state: &keelume_model::current::OwnerState,
    ) -> Result<DecodedWorkPackageCurrentBaseV2<'_>, Error> {
        Ok(DecodedWorkPackageCurrentBaseV2 {
            source: state,
            value: decode_current_state(state)?,
        })
    }

    pub fn required_artifacts(
        state: &keelume_model::current::OwnerState,
    ) -> Result<Vec<keelume_model::artifact::ArtifactRef>, Error> {
        Self::decode_owner_state(state)?.required_artifacts()
    }

    fn required_artifacts_from_decoded(
        value: &Value,
    ) -> Result<Vec<keelume_model::artifact::ArtifactRef>, Error> {
        use super::live_codec::{array, object};
        let mut dependencies = BTreeMap::new();
        for value in array(&value["work_packages"])? {
            let track = object(
                value,
                &[
                    "work_package_id",
                    "track_digest",
                    "head",
                    "reviewed",
                    "latest_approval",
                    "direct_approvals",
                    "originals",
                ],
            )?;
            for name in ["head", "reviewed"] {
                if name == "reviewed" && track[name].is_null() {
                    continue;
                }
                let record = current_record_header(&track[name])?;
                let metadata = super::live_wire::current_metadata(&record["metadata"])?;
                if dependencies
                    .insert(metadata.artifact.path.clone(), metadata.artifact)
                    .is_some()
                {
                    return Err(invalid("duplicate necessary WorkPackage dependency"));
                }
            }
        }
        Ok(dependencies.into_values().collect())
    }

    pub fn from_owner_state(
        project: &Project,
        generation: &GenerationId,
        cut: u64,
        state: &keelume_model::current::OwnerState,
        artifacts: Vec<Arc<PublishedArtifact>>,
    ) -> Result<Self, Error> {
        if cut == 0 {
            return Err(invalid("WorkPackage current base has no actual event cut"));
        }
        Self::decode_owner_state(state)?.restore(project, generation, cut, artifacts)
    }

    fn from_decoded_owner_state(
        project: &Project,
        generation: &GenerationId,
        cut: u64,
        state: &keelume_model::current::OwnerState,
        value: &Value,
        artifacts: Vec<Arc<PublishedArtifact>>,
    ) -> Result<Self, Error> {
        use super::live_codec::{array, object, string};
        if cut == 0 {
            return Err(invalid("WorkPackage current base has no actual event cut"));
        }
        let mut acquired = BTreeMap::new();
        for artifact in artifacts {
            if acquired
                .insert(artifact.reference.path.clone(), artifact)
                .is_some()
            {
                return Err(invalid("duplicate acquired WorkPackage dependency"));
            }
        }
        let plan_facts =
            WorkPackagePlanFactsTableV4::from_value(&value["plan_facts"], &project.id, generation)?;
        let mut work_packages = BTreeMap::new();
        let mut previous_id: Option<WorkPackageId> = None;
        for value in array(&value["work_packages"])? {
            let raw = object(
                value,
                &[
                    "work_package_id",
                    "track_digest",
                    "head",
                    "reviewed",
                    "latest_approval",
                    "direct_approvals",
                    "originals",
                ],
            )?;
            let work_package = WorkPackageId::new(string(&raw["work_package_id"])?)
                .map_err(|error| invalid(error.to_string()))?;
            if previous_id
                .as_ref()
                .is_some_and(|previous| previous >= &work_package)
            {
                return Err(invalid(
                    "current WorkPackage tracks are duplicated or unordered",
                ));
            }
            previous_id = Some(work_package.clone());
            let mut read_record =
                |value: &Value| -> Result<Arc<CurrentWorkPackageRecordV2>, Error> {
                    let raw = current_record_header(value)?;
                    let metadata = super::live_wire::current_metadata(&raw["metadata"])?;
                    if metadata.candidate_ref.work_package_id != work_package {
                        return Err(invalid("current WorkPackage record crosses track identity"));
                    }
                    let artifact = acquired.remove(&metadata.artifact.path).ok_or_else(|| {
                        invalid("necessary current WorkPackage artifact was not acquired")
                    })?;
                    restore_current_record(project, generation, &plan_facts, cut, value, artifact)
                        .map(Arc::new)
                };
            let head = read_record(&raw["head"])?;
            let reviewed = if raw["reviewed"].is_null() {
                None
            } else {
                Some(read_record(&raw["reviewed"])?)
            };
            let mut latest_approval = if raw["latest_approval"].is_null() {
                None
            } else {
                Some(restore_current_approval(
                    project,
                    generation,
                    &plan_facts,
                    cut,
                    &raw["latest_approval"],
                )?)
            };
            let direct_approvals = array(&raw["direct_approvals"])?
                .iter()
                .map(|value| {
                    super::live_applicability::current_direct_approval(
                        value,
                        &plan_facts,
                        &project.id,
                        generation,
                        &work_package,
                        cut,
                    )
                })
                .collect::<Result<Vec<_>, _>>()?;
            if !direct_approvals.windows(2).all(|pair| {
                (&pair[0].plan_ref.plan_id, pair[0].plan_ref.revision)
                    < (&pair[1].plan_ref.plan_id, pair[1].plan_ref.revision)
            }) || direct_approvals.iter().any(|proof| {
                proof.approved_ref.revision > head.reference().revision
                    || proof.coordinate.sequence > head.coordinate().sequence
            }) || latest_approval.is_some() != !direct_approvals.is_empty()
                || (head.candidate().state == DeclarationState::Frozen && reviewed.is_some())
                || reviewed.as_ref().is_some_and(|row| {
                    row.candidate().state != DeclarationState::Frozen
                        || row.reference().revision >= head.reference().revision
                        || row.coordinate().sequence >= head.coordinate().sequence
                })
            {
                return Err(invalid(
                    "current WorkPackage endpoint or direct-approval retention is inconsistent",
                ));
            }
            if let Some(approved) = &mut latest_approval {
                let expected_proof = current_direct_proof(
                    &approved.metadata,
                    &approved.participant_basis,
                    &approved.plan_basis,
                )?;
                if approved.reference().work_package_id != work_package
                    || approved.reference().revision > head.reference().revision
                    || direct_approvals
                        .iter()
                        .max_by_key(|row| row.approved_ref.revision)
                        .map(|row| &row.approved_ref)
                        != Some(approved.reference())
                    || !direct_approvals.iter().any(|proof| {
                        super::live_current_facts::same_direct_approval_original(
                            proof,
                            &expected_proof,
                        )
                    })
                    || approved
                        .participant_basis
                        .participants()
                        .iter()
                        .any(|participant| {
                            !head.participant_basis.participants().contains(participant)
                        })
                {
                    return Err(invalid(
                        "current WorkPackage latest approval baseline differs from retained direct proof or cumulative participants",
                    ));
                }
                if approved.reference() == head.reference() {
                    // Both endpoints have been strictly decoded. Compare their
                    // single compact facts/rows, not each expanded projection.
                    // This is exact same-endpoint identity, not evolution Eq.
                    if approved.metadata != head.metadata
                        || approved.participant_basis != head.participant_basis
                        || raw["latest_approval"]["sources"]["facts"]
                            != raw["head"]["behavior_facts"]
                        || raw["latest_approval"]["sources"]["rows"] != raw["head"]["sources"]
                        || !approved
                            .plan_basis
                            .same_complete_original_endpoint(&head.plan_basis)
                    {
                        return Err(invalid(
                            "current Approved head differs from its retained baseline",
                        ));
                    }
                    approved.artifact = Some(head.artifact.clone());
                }
                if head.candidate().state != DeclarationState::Frozen {
                    let frozen = reviewed.as_ref().ok_or_else(|| invalid("Approved/Draft continuation lacks its necessary reviewed Frozen endpoint"))?;
                    if approved
                        .metadata
                        .approval
                        .as_ref()
                        .map(|row| &row.reviewed_frozen_ref)
                        != Some(frozen.reference())
                    {
                        return Err(invalid(
                            "retained Frozen endpoint is not the latest approval's exact reviewed source",
                        ));
                    }
                    approved
                        .participant_basis
                        .validate_successor(
                            Some(&frozen.participant_basis),
                            generation,
                            approved.participant_basis.content_root(),
                            &[],
                        )
                        .map_err(invalid)?;
                }
            } else if reviewed.is_some() || head.candidate().state == DeclarationState::Approved {
                return Err(invalid(
                    "current WorkPackage has an unsupported Frozen/Approved baseline without direct approval",
                ));
            }
            if head.candidate().state == DeclarationState::Approved
                && latest_approval.as_ref().map(|row| row.reference()) != Some(head.reference())
            {
                return Err(invalid(
                    "Approved WorkPackage head is not the latest direct approval",
                ));
            }
            let mut originals = BTreeMap::new();
            let mut previous_original = None;
            for value in array(&raw["originals"])? {
                let original = Arc::new(WorkPackageOriginalCandidateFactsV1::from_value(
                    project,
                    generation,
                    &plan_facts,
                    cut,
                    value,
                )?);
                let sequence = original.metadata().coordinate.sequence;
                if previous_original.is_some_and(|previous| previous >= sequence) {
                    return Err(invalid(
                        "WorkPackage original candidates are duplicated or unordered",
                    ));
                }
                previous_original = Some(sequence);
                originals.insert(sequence, original);
            }
            validate_original_closure(project, generation, &head, &originals, &direct_approvals)?;
            let track = WorkPackageCurrentTrackV2::new(
                head,
                reviewed,
                latest_approval,
                direct_approvals,
                originals,
            )?;
            if super::live_codec::digest(&raw["track_digest"])? != track.digest {
                return Err(invalid(
                    "WorkPackage track digest differs from its complete normalized original",
                ));
            }
            work_packages.insert(work_package, track);
        }
        if !acquired.is_empty() {
            return Err(invalid(
                "unexpected WorkPackage artifact was acquired outside necessary current dependencies",
            ));
        }
        let mut original_operations = BTreeSet::new();
        let mut original_sequences = BTreeSet::new();
        for original in work_packages
            .values()
            .flat_map(|track| track.originals.values())
        {
            if !original_operations.insert((
                original.metadata().coordinate.operation_epoch,
                &original.metadata().coordinate.operation_id,
            )) || !original_sequences.insert(original.metadata().coordinate.sequence)
            {
                return Err(invalid(
                    "WorkPackage retained originals duplicate a global event coordinate",
                ));
            }
        }
        let selection = super::live_applicability::current_selection(
            &value["selection"],
            &plan_facts,
            &project.id,
            generation,
            cut,
        )?;
        if selection.is_none() && !work_packages.is_empty() {
            return Err(invalid(
                "WorkPackage candidates cannot precede genuine Plan selection",
            ));
        }
        if let Some(selection) = &selection {
            for proof in selection
                .decisions
                .iter()
                .filter_map(|row| row.proof.as_ref())
            {
                if work_packages
                    .get(&proof.approved_ref.work_package_id)
                    .is_none_or(|track| {
                        track.head.reference().revision < proof.approved_ref.revision
                            || !track.direct_approvals.iter().any(|latest| {
                                latest.plan_ref == proof.plan_ref
                                    && latest.approved_ref.revision >= proof.approved_ref.revision
                            })
                    })
                {
                    return Err(invalid(
                        "fixed WorkPackage selection proof has no retained direct-approval lineage",
                    ));
                }
                let original = work_packages
                    .get(&proof.approved_ref.work_package_id)
                    .and_then(|track| track.originals.get(&proof.coordinate.sequence))
                    .ok_or_else(|| {
                        invalid("fixed WorkPackage selection proof lost its exact original")
                    })?;
                let actual = current_direct_proof(
                    original.metadata(),
                    &original.record.participant_basis,
                    &original.record.plan_basis,
                )?;
                if !super::live_current_facts::same_direct_approval_original(proof, &actual) {
                    return Err(invalid(
                        "fixed WorkPackage selection proof differs from its exact retained original",
                    ));
                }
            }
        }
        let decision_authority =
            super::live_decision::WorkPackageDecisionAuthorityV2::from_current_value(
                &value["decision_authority"],
                &project.id,
                cut,
            )?;
        let result = Self {
            project: project.clone(),
            generation_id: generation.clone(),
            plan_facts,
            work_packages,
            selection,
            decision_authority,
            root: state.root.clone(),
        };
        result
            .plan_facts
            .require_exact(&result.referenced_plan_facts()?.roots().cloned().collect())?;
        require_exact_current_state(
            &result.work_packages,
            &result.plan_facts,
            result.selection.as_ref(),
            &result.decision_authority,
            state.payload.as_bytes(),
        )?;
        if result.calculate_root()? != state.root {
            return Err(invalid(
                "current WorkPackage base root or exact payload differs",
            ));
        }
        Ok(result)
    }
}

impl CurrentWorkPackageRecordV2 {
    pub(super) fn collect_presentation(
        &self,
        output: &mut super::live_basis::WorkPackageFactOutputV2,
    ) -> Result<(), Error> {
        output.collect_coverage(&self.coverage)?;
        output.collect_sources(&self.sources)?;
        output.collect_plan_basis(&self.plan_basis)?;
        if let Some(evolution) = &self.evolution {
            output.collect_evolution(evolution)?;
        }
        Ok(())
    }

    pub(super) fn presentation(
        &self,
        output: &mut super::live_basis::WorkPackageFactOutputV2,
    ) -> Result<Value, Error> {
        Ok(
            json!({"metadata":self.metadata,"participant_basis":self.participant_basis,
            "coverage":super::live_policy::coverage_presentation(&self.coverage, output)?,
            "sources":output.sources(&self.sources)?,"plan_basis":output.plan_basis(&self.plan_basis)?,
            "evolution":self.evolution.as_ref().map(|row| super::live_evolution::evolution_presentation(row, output)).transpose()?,
            "inherited_findings":self.inherited_findings,"reviews":self.reviews,"reviewer_occupancy":self.reviewer_occupancy,
            "candidate":self.candidate(),"markdown_body":self.artifact.markdown_body}),
        )
    }
}
impl CurrentWorkPackageApprovedV2 {
    pub(super) fn collect_presentation(
        &self,
        output: &mut super::live_basis::WorkPackageFactOutputV2,
    ) -> Result<(), Error> {
        output.collect_sources(&self.sources)?;
        output.collect_plan_basis(&self.plan_basis)
    }

    pub(super) fn presentation(
        &self,
        output: &mut super::live_basis::WorkPackageFactOutputV2,
    ) -> Result<Value, Error> {
        Ok(
            json!({"metadata":self.metadata,"participant_basis":self.participant_basis,
            "sources":output.sources(&self.sources)?,"plan_basis":output.plan_basis(&self.plan_basis)?}),
        )
    }
}
impl WorkPackageCurrentV2 {
    /// The single current state/delta format supported by this owner.
    /// This compatibility marker does not validate or qualify an owner state.
    pub const SUPPORTED_CURRENT_FORMAT: (u64, &'static str) = (8, WORK_PACKAGE_ENCODING);

    pub(super) fn calculate_root(&self) -> Result<Sha256Digest, Error> {
        super::live_policy::digest(&json!({
            "domain":"keelume/current/work_package/v8","state_version":8,"work_package_encoding":WORK_PACKAGE_ENCODING,
            "project":self.project,"generation_id":self.generation_id,
            "plan_facts":self.plan_facts.roots().collect::<Vec<_>>(),
            "selection":self.selection.as_ref().map(selection_value),
            "decision_authority":self.decision_authority,
            "tracks":self.work_packages.iter().map(|(work_package,track)| json!({"work_package_id":work_package,"track_digest":track.digest})).collect::<Vec<_>>()
        }))
    }
    fn referenced_plan_facts(&self) -> Result<WorkPackagePlanFactsTableV4, Error> {
        let mut result = WorkPackagePlanFactsTableV4::default();
        for track in self.work_packages.values() {
            for facts in track.plan_facts.entries() {
                result.intern(Arc::clone(facts))?;
            }
        }
        if let Some(selection) = &self.selection {
            super::live_current_facts::selection_facts(&mut result, selection)?;
        }
        Ok(result)
    }
    pub(super) fn reconcile_plan_facts(&mut self) -> Result<(), Error> {
        self.plan_facts = self.referenced_plan_facts()?;
        Ok(())
    }
    pub(super) fn transition_value(&self, before: &Self) -> Value {
        json!({"plan_facts":self.plan_facts.new_entries_value(&before.plan_facts),
            "track_changes":self.work_packages.iter().filter(|(work_package,track)| before.work_packages.get(*work_package).is_none_or(|old| old.digest!=track.digest))
                .map(|(work_package,track)| json!({"work_package_id":work_package,"before":before.work_packages.get(work_package).map(|old| &old.digest),"after":track.digest})).collect::<Vec<_>>()})
    }
    pub fn empty(project: Project, generation_id: GenerationId) -> Result<Self, Error> {
        let mut result = Self {
            project,
            generation_id,
            plan_facts: WorkPackagePlanFactsTableV4::default(),
            work_packages: BTreeMap::new(),
            selection: None,
            decision_authority: super::live_decision::WorkPackageDecisionAuthorityV2::default(),
            root: crate::compile::sha256(b""),
        };
        result.root = result.calculate_root()?;
        Ok(result)
    }
    pub fn owner_state(&self) -> Result<keelume_model::current::OwnerState, Error> {
        let mut bytes = Vec::new();
        emit_current_state(
            &self.work_packages,
            &self.plan_facts,
            self.selection.as_ref(),
            &self.decision_authority,
            |chunk| {
                bytes.extend_from_slice(chunk);
                Ok(())
            },
        )?;
        let payload = keelume_model::canonical::CanonicalPayload::new(bytes)
            .map_err(|error| Error::live(Code::InvalidRequest, error.to_string()))?;
        Ok(keelume_model::current::OwnerState {
            owner: keelume_model::current::profile::CurrentOwner::WorkPackage,
            state_version: 8,
            root: self.root.clone(),
            payload,
        })
    }
    pub fn dependencies(&self) -> Vec<keelume_model::artifact::ArtifactRef> {
        let mut rows = BTreeMap::new();
        for track in self.work_packages.values() {
            rows.insert(
                track.head.metadata.artifact.path.clone(),
                track.head.metadata.artifact.clone(),
            );
            if let Some(row) = &track.reviewed {
                rows.insert(
                    row.metadata.artifact.path.clone(),
                    row.metadata.artifact.clone(),
                );
            }
        }
        rows.into_values().collect()
    }
    /// Check the joined current selection without building a public
    /// applicability projection or deriving any new qualification.
    pub fn validate_selection(
        &self,
        planning: &crate::planning::draft::PlanningCurrentV2,
    ) -> Result<(), Error> {
        if planning.project() != &self.project || planning.generation_id() != &self.generation_id {
            return Err(invalid("WorkPackage/Planning current identity differs"));
        }
        match (&self.selection, planning.selection()) {
            (None, None) => Ok(()),
            (Some(work_package), Some(plan))
                if &work_package.selected_plan == plan.selected_plan()
                    && &work_package.occurrence_root == plan.occurrence_root()
                    && work_package.coordinate.sequence == plan.coordinate().sequence()
                    && work_package.coordinate.operation_epoch
                        == plan.coordinate().operation_epoch()
                    && &work_package.coordinate.operation_id
                        == plan.coordinate().operation_id() =>
            {
                Ok(())
            }
            _ => Err(invalid(
                "WorkPackage applicability and Planning do not share the exact current selection cut",
            )),
        }
    }
    pub fn approval_dependency(
        &self,
        work_package: &WorkPackageId,
    ) -> Result<&keelume_model::artifact::ArtifactRef, Error> {
        self.latest_approved(work_package)
            .map(CurrentWorkPackageApprovedV2::artifact_reference)
            .ok_or_else(|| invalid("WorkPackage has no latest direct Approved baseline"))
    }
    pub fn resolve_approved(
        &self,
        work_package: &WorkPackageId,
        artifact: Arc<PublishedArtifact>,
    ) -> Result<CurrentWorkPackageApprovedV2, Error> {
        let mut row = self
            .latest_approved(work_package)
            .cloned()
            .ok_or_else(|| invalid("WorkPackage has no latest direct Approved baseline"))?;
        if artifact.reference != row.metadata.artifact {
            return Err(invalid(
                "operation-specific Approved WorkPackage dependency differs",
            ));
        }
        row.artifact = Some(artifact);
        let content = row.content()?;
        if content.candidate.state != DeclarationState::Approved
            || content.reference() != row.metadata.candidate_ref
            || super::live_wire::content_root(
                &self.generation_id,
                &self.project.id,
                &row.metadata.plan_ref,
                content,
            )? != *row.participant_basis.content_root()
            || row
                .artifact()?
                .work_package_candidate_publication
                .as_ref()
                .is_none_or(|binding| {
                    binding.operation_epoch != row.metadata.coordinate.operation_epoch
                        || binding.operation_id != row.metadata.coordinate.operation_id
                        || binding.request_digest != row.metadata.request_fingerprint
                })
        {
            return Err(invalid(
                "operation-specific Approved WorkPackage original does not match retained authority facts",
            ));
        }
        Ok(row)
    }
}

fn invalid(detail: impl Into<String>) -> Error {
    Error::live(Code::InvalidTransition, detail)
}

impl WorkPackageCurrentV2 {
    /// Operation-specific old Approved body is needed only by the objective
    /// outside-frontier maintenance proof, not by ordinary current reads.
    pub fn candidate_source_dependency(
        &self,
        context: &WorkPackageSpecPlanContextV1,
        request: &WorkPackageCandidateRequestV1,
    ) -> Result<Option<&keelume_model::artifact::ArtifactRef>, Error> {
        if context.coverage.frontier.iter().any(|row| {
            row.work_package_id == request.candidate.work_package_id
                && row.class == crate::FrontierClassV1::Current
        }) {
            return Ok(None);
        }
        self.approval_dependency(&request.candidate.work_package_id)
            .map(Some)
    }

    /// App resolves the operation locator before Missing and repeats that lookup
    /// under the writer cut. There is no completed-operation vector here.
    pub fn prepare_candidate(
        &self,
        planning: &crate::planning::draft::PlanningCurrentV2,
        plan: &PublishedArtifact,
        project: &PublishedArtifact,
        request: &WorkPackageCandidateRequestV1,
        observation: WorkPackageAdmissionObservationV1,
        approved_source: Option<&CurrentWorkPackageApprovedV2>,
    ) -> Result<PreparedWorkPackageCurrentV2, Error> {
        self.validate_selection(planning)?;
        if observation.observed_at_unix_ms.is_some() != request.requires_decision_time() {
            return Err(invalid(
                "WorkPackage approval and baseline change require the actual App-observed admission time",
            ));
        }
        if request.generation_id != self.generation_id
            || request.project_id != self.project.id
            || observation.workspace_binding.project_id != self.project.id
        {
            return Err(Error::live(
                Code::BasisMismatch,
                "WorkPackage generation or Project differs",
            ));
        }
        if request.expected_work_package_root != self.root
            || &request.expected_planning_root != planning.root().as_digest()
        {
            return Err(Error::live(
                Code::StaleStateRoot,
                "WorkPackage or Planning root is stale",
            ));
        }
        if request.workspace_binding_digest
            != super::roots::workspace_binding_digest(&observation.workspace_binding)?
        {
            return Err(Error::live(
                Code::WorkspaceAuthority,
                "WorkPackage workspace binding differs from observed binding",
            ));
        }
        if observation.prefix_sequence == 0
            || observation.prefix_sequence.checked_add(1).is_none()
            || self.work_packages.values().any(|track| {
                track.head.coordinate().sequence > observation.prefix_sequence
                    || (track.head.coordinate().operation_epoch == request.operation_epoch
                        && track.head.coordinate().operation_id == request.operation_id)
                    || track.head.reviews.iter().any(|review| {
                        review.conclusion.sequence > observation.prefix_sequence
                            || (review.conclusion.operation_epoch == request.operation_epoch
                                && review.conclusion.operation_id == request.operation_id)
                    })
            })
        {
            return Err(Error::live(
                Code::OperationConflict,
                "invalid writer cut or retained operation; resolve the actual original first",
            ));
        }
        let selected = planning
            .selected_approved()
            .map_err(|error| Error::live(Code::PlanProvenanceMismatch, error.to_string()))?;
        let context =
            WorkPackageSpecPlanContextV1::from_selected_current(&selected, plan, project)?;
        let selection = planning
            .retained_selection_receipt()
            .map_err(|error| Error::live(Code::PlanProvenanceMismatch, error.to_string()))?;
        if context.plan_ref() != &request.plan_ref
            || selection.event_digest != request.selection_event_digest
            || selection.sequence > observation.prefix_sequence
        {
            return Err(Error::live(
                Code::PlanProvenanceMismatch,
                "WorkPackage selection occurrence differs from original admission cut",
            ));
        }
        let previous = self.latest(&request.candidate.work_package_id);
        validate_publication_previous(
            request,
            previous.map(|row| {
                (
                    row.content(),
                    row.plan_ref(),
                    &row.metadata.selection_event_digest,
                )
            }),
        )?;
        let previous_policy = previous.map(|row| row.review_policy(None)).transpose()?;
        let previous_satisfactions = previous_policy
            .as_ref()
            .map(|policy| policy.effective_satisfactions())
            .transpose()?;
        let previous_readiness = previous
            .zip(previous_policy.as_ref())
            .zip(previous_satisfactions.as_deref())
            .map(|((row, policy), satisfactions)| {
                let current_selection = self.selection.as_ref().is_some_and(|selection| {
                    selection.selected_plan == row.metadata.plan_ref
                        && selection.coordinate == row.metadata.selection_coordinate
                        && selection.occurrence_root == row.metadata.selection_occurrence_root
                });
                self.review_subject(row).readiness(
                    policy,
                    satisfactions,
                    true,
                    current_selection,
                    &self.root,
                    planning.root().as_digest(),
                )
            })
            .transpose()?;
        let has_current_changes_requested = previous.is_some_and(|row| {
            row.reviews.iter().any(|review| {
                review.conclusion.verdict == keelume_model::ReviewVerdict::ChangesRequested
                    && !review.result.open_findings.is_empty()
            })
        });
        validate_candidate_findings(
            request,
            previous_readiness.as_ref(),
            has_current_changes_requested,
        )?;
        let approval = if request.route == WorkPackageCandidateRouteV1::Approve {
            let old = previous.expect("Frozen transition checked");
            let readiness = previous_readiness
                .as_ref()
                .expect("Frozen readiness derived");
            let policy = previous_policy.as_ref().expect("Frozen policy derived");
            let satisfactions = previous_satisfactions
                .as_deref()
                .expect("Frozen satisfactions derived");
            validate_approval_subject(
                request,
                &self.review_subject(old),
                &old.metadata.author_reference,
                readiness,
            )?;
            let satisfaction = policy.satisfaction_facts_for(
                old.reference(),
                old.candidate_content_root(),
                satisfactions,
            )?;
            super::live_decision::validate_evolution_approval_facts(
                request,
                old.evolution.as_ref(),
                old.metadata.correspondence.as_ref(),
                &super::live_codec::digest(&satisfaction["root"])?,
            )?;
            let review_result_roots = if old.evolution.is_some() {
                let mut roots = satisfactions
                    .iter()
                    .map(|row| row.source_result_root.clone())
                    .collect::<Vec<_>>();
                roots.extend(old.reviews.iter().map(|row| row.result.result_root.clone()));
                roots.sort();
                roots.dedup();
                roots
            } else {
                old.coverage
                    .required_slots
                    .iter()
                    .map(|slot| {
                        policy
                            .current_review(*slot)
                            .map(|review| review.result.result_root.clone())
                            .ok_or_else(|| {
                                invalid("ready WorkPackage lacks an actual required review result")
                            })
                    })
                    .collect::<Result<Vec<_>, _>>()?
            };
            Some(WorkPackageApprovalDecisionV1 {
                reviewed_frozen_ref: old.reference().clone(),
                decision_subject_root: request.approval_subject_root()?,
                review_result_roots,
                finding_batch_root: readiness.finding_batch_root.clone(),
                resolved_grant: super::live_decision::resolve_decision_facts(
                    &self.decision_authority,
                    request,
                    &observation,
                )?,
            })
        } else {
            None
        };
        super::state::validate_candidate_workset_binding(
            &request.candidate,
            &observation.workspace_binding,
        )?;
        let maintenance = super::live_evolution::current_maintenance_permit(
            self,
            &context,
            request,
            approved_source,
        )?;
        let mut coverage = super::live_policy::compile(
            &context,
            &request.candidate,
            &request.risk,
            &request.milestone_bindings,
            maintenance.as_ref(),
            Some(&self.plan_facts),
        )?;
        let participant_basis = crate::identity::DeclaredParticipantBasisV1::extend(
            self.generation_id.clone(),
            previous.map(|row| &row.participant_basis),
            request.candidate_content_root()?,
            request.declared_additions()?,
        )
        .map_err(|error| Error::live(Code::ParticipantSuccessorRequired, error))?;
        let baseline_change = if request.baseline_change.is_some() {
            let readiness = previous_readiness
                .as_ref()
                .ok_or_else(|| invalid("baseline change lacks Frozen readiness"))?;
            let (bindings, _) = super::live_rebase::current_bindings(
                self,
                &context,
                request,
                &participant_basis,
                &readiness.finding_batch_root,
            )?;
            Some(super::live_rebase::admit_current(
                self,
                request,
                &observation,
                bindings,
            )?)
        } else {
            None
        };
        let evolution = if request.route == WorkPackageCandidateRouteV1::Approve {
            let old = previous.expect("Frozen transition checked");
            if old.evolution.is_some() {
                coverage = old.coverage.clone();
            }
            old.evolution.clone()
        } else {
            super::live_evolution::build_current(
                self,
                &context,
                request,
                &participant_basis,
                &mut coverage,
            )?
        };
        let semantic_json = CanonicalJson::new(
            crate::Compiler::semantic_projection(&DeclarationPayload::WorkPackageSpec(
                request.candidate.clone(),
            ))
            .map_err(|error| Error::live(Code::CanonicalizationFailure, error.to_string()))?,
        )
        .map_err(|error| Error::live(Code::CanonicalizationFailure, error.to_string()))?;
        validate_semantic_revision(
            request,
            previous.map(CurrentWorkPackageRecordV2::content),
            &semantic_json,
        )?;
        let sources = super::live_evolution::sources(&context, request, &coverage)?;
        let plan_basis = super::live_applicability::WorkPackagePlanBasisV2::from_facts(
            Arc::clone(coverage.facts.plan_sources.plan()),
            &request.candidate.work_package_id,
        );
        let mut inherited_findings = previous
            .map(CurrentWorkPackageRecordV2::projected_findings)
            .transpose()?
            .unwrap_or_default();
        for row in &mut inherited_findings {
            row.open.disposition_slot = super::live_satisfaction::inherited_slot(
                row.open.disposition_slot,
                &coverage.required_slots,
            );
        }
        Ok(PreparedWorkPackageCurrentV2 {
            previous: self.clone(),
            request: request.clone(),
            observation,
            participant_basis,
            coverage,
            sources,
            plan_basis,
            evolution,
            semantic_json,
            approval,
            baseline_change,
            inherited_findings,
        })
    }
}

impl WorkPackageBaselineChangePreparationV2 {
    pub fn request(&self) -> &Value {
        &self.request
    }

    pub fn bundle(
        &self,
        planning: &crate::planning::draft::PlanningCurrentV2,
    ) -> Result<Value, Error> {
        self.bundle_output(planning, None)
    }

    pub fn complete_bundle(
        &self,
        planning: &crate::planning::draft::PlanningCurrentV2,
        prepared: &PreparedWorkPackageCurrentV2,
    ) -> Result<Value, Error> {
        if prepared.previous.root != self.previous.root
            || prepared.request.expected_work_package_root != self.previous.root
            || prepared.request.expected_planning_root != self.planning_root
            || prepared.baseline_change.as_ref().map(|row| &row.bindings) != Some(&self.bindings)
        {
            return Err(invalid(
                "complete baseline-change proposal differs from the prepared cut or bindings",
            ));
        }
        self.bundle_output(planning, Some(prepared))
    }

    fn bundle_output(
        &self,
        planning: &crate::planning::draft::PlanningCurrentV2,
        prepared: Option<&PreparedWorkPackageCurrentV2>,
    ) -> Result<Value, Error> {
        if &self.planning_root != planning.root().as_digest() {
            return Err(invalid(
                "baseline-change presentation Planning cut differs from preparation",
            ));
        }
        let mut output = super::live_basis::WorkPackageFactOutputV2::default();
        self.facts.collect(&mut output)?;
        self.previous.collect_applicability(&mut output)?;
        if let Some(prepared) = prepared {
            prepared.collect_commitment_preparation(&mut output)?;
        }
        output.seal();
        let preparation = json!({"request":self.request,"bindings":self.bindings,"facts":self.facts.presentation(&output)?,
            "complete":false,"write_authorized":false,
            "limitations":["facts-only bindings are not a decision, admission, approval, Attempt or lease",
                "same PlanRef with another occurrence is stale, not a declared baseline-change exit"]});
        let mut facts = match prepared {
            Some(prepared) => json!({"request":prepared.request,
                "decision_subject_root":prepared.request.baseline_change_subject_root()?,
                "preparation":preparation,"commitments":prepared.commitment_preparation_in(&mut output)?,
                "complete":true,"write_authorized":false}),
            None => preparation,
        };
        facts["current_applicability"] =
            self.previous.current_applicability_in(planning, &output)?;
        Ok(output.finish(facts))
    }
}

/// Mechanical evidence only. The caller must still resolve the selected method,
/// work-specific consent, existing commitments and any required recorded judgment.
#[derive(Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
enum ProposalStructuralStatus {
    First,
    RelevantChange,
    NoRelevantChange,
    Unknown,
}

#[derive(Debug, serde::Serialize)]
struct ProposalStructuralNode {
    status: ProposalStructuralStatus,
    basis: &'static str,
}

enum ProposalStructuralFacts<'a> {
    NoApprovedPredecessor,
    Compared {
        wp_fields_changed: bool,
        binding_contents_changed: Option<bool>,
        plan_responsibility: Option<&'a str>,
        markdown_changed: bool,
        plan_sources_changed: bool,
    },
}

impl ProposalStructuralNode {
    fn classify(facts: ProposalStructuralFacts<'_>) -> Self {
        use ProposalStructuralStatus::*;
        let ProposalStructuralFacts::Compared {
            wp_fields_changed,
            binding_contents_changed,
            plan_responsibility,
            markdown_changed,
            plan_sources_changed,
        } = facts
        else {
            return Self {
                status: First,
                basis: "no_approved_predecessor",
            };
        };
        let (status, basis) = if wp_fields_changed {
            (RelevantChange, "work_package_commitment_fields_changed")
        } else if binding_contents_changed == Some(true) {
            (RelevantChange, "milestone_verification_contents_changed")
        } else {
            match plan_responsibility {
                Some("changed") => (RelevantChange, "plan_responsibility_changed"),
                Some("same_endpoint" | "unchanged") if markdown_changed => (
                    NoRelevantChange,
                    "markdown_changed_without_structural_change",
                ),
                Some("same_endpoint" | "unchanged") if plan_sources_changed => (
                    NoRelevantChange,
                    "plan_sources_changed_without_responsibility_change",
                ),
                Some("same_endpoint" | "unchanged") => (NoRelevantChange, "no_structural_change"),
                _ => (Unknown, "plan_responsibility_unresolved"),
            }
        };
        Self { status, basis }
    }
}

impl PreparedWorkPackageCurrentV2 {
    pub fn bind_artifact(
        &self,
        artifact: Arc<PublishedArtifact>,
    ) -> Result<StagedWorkPackageCurrentV2, Error> {
        let request = &self.request;
        if artifact.payload != self.declaration()
            || artifact.semantic_json != self.semantic_json
            || artifact.markdown_body != request.markdown_body
        {
            return Err(Error::live(
                Code::ArtifactMismatch,
                "artifact differs from the complete admitted WorkPackage publication",
            ));
        }
        let selection = self
            .previous
            .selection
            .as_ref()
            .ok_or_else(|| invalid("prepared WorkPackage lost its actual selection"))?;
        let record = CurrentWorkPackageRecordV2 {
            artifact: Arc::clone(&artifact),
            metadata: WorkPackageCurrentMetadataV2 {
                artifact: artifact.reference.clone(),
                coordinate: WorkPackageCurrentCoordinateV2 {
                    operation_epoch: request.operation_epoch,
                    operation_id: request.operation_id.clone(),
                    sequence: self
                        .observation
                        .prefix_sequence
                        .checked_add(1)
                        .ok_or_else(|| invalid("WorkPackage sequence overflow"))?,
                },
                candidate_ref: request.candidate_ref(),
                state: request.candidate.state,
                route: request.route,
                previous: request.previous.clone(),
                request_fingerprint: request.request_digest()?,
                actor_reference: request.actor_reference.clone(),
                author_reference: request.author_reference.clone(),
                workspace_binding_digest: request.workspace_binding_digest.clone(),
                plan_ref: request.plan_ref.clone(),
                selection_coordinate: selection.coordinate.clone(),
                selection_occurrence_root: selection.occurrence_root.clone(),
                selection_event_digest: request.selection_event_digest.clone(),
                risk: request.risk.clone(),
                milestone_bindings: request.milestone_bindings.clone(),
                correspondence: request.evolution.clone(),
                approval: self.approval.clone(),
                approval_declaration: request.approval.clone(),
                baseline_change: self.baseline_change.clone(),
            },
            participant_basis: self.participant_basis.clone(),
            coverage: self.coverage.clone(),
            sources: self.sources.clone(),
            plan_basis: self.plan_basis.clone(),
            evolution: self.evolution.clone(),
            inherited_findings: self.inherited_findings.clone(),
            reviews: Vec::new(),
            reviewer_occupancy: Vec::new(),
        };
        validate_current_record(
            &self.previous.project,
            &self.previous.generation_id,
            record.coordinate().sequence,
            &record,
        )?;
        let checked = Arc::new(record);
        let observed_revocations = request
            .approval
            .as_ref()
            .map(|row| row.observed_revocations.as_slice())
            .or_else(|| {
                request
                    .baseline_change
                    .as_ref()
                    .map(|row| row.observed_revocations.as_slice())
            })
            .unwrap_or_default();
        let next = self
            .previous
            .reduce_candidate(Arc::clone(&checked), observed_revocations)?;
        let delta = keelume_model::current::OwnerDelta {
            owner: keelume_model::current::profile::CurrentOwner::WorkPackage,
            delta_version: 8,
            payload: super::live_codec::payload(
                &json!({"work_package_encoding":WORK_PACKAGE_ENCODING,"kind":"candidate","record":current_record_value(&checked),"observed_revocations":observed_revocations,
                    "transition":next.transition_value(&self.previous)}),
            )?,
        };
        let first_result = current_candidate_result(&next, &checked)?;
        Ok(StagedWorkPackageCurrentV2 {
            previous: self.previous.clone(),
            next,
            planning_root: request.expected_planning_root.clone(),
            record: checked,
            observation: self.observation.clone(),
            delta,
            first_result,
        })
    }
    pub fn request(&self) -> &WorkPackageCandidateRequestV1 {
        &self.request
    }
    pub fn observation(&self) -> &WorkPackageAdmissionObservationV1 {
        &self.observation
    }
    pub fn declaration(&self) -> DeclarationPayload {
        DeclarationPayload::WorkPackageSpec(self.request.candidate.clone())
    }
    pub fn semantic_json(&self) -> &CanonicalJson {
        &self.semantic_json
    }
    pub fn markdown_body(&self) -> &str {
        &self.request.markdown_body
    }
    pub fn coverage(&self) -> &super::live_policy::WorkPackageCandidateCoverageV1 {
        &self.coverage
    }
    pub fn publication_binding(&self) -> Result<WorkPackageCandidatePublicationBindingV1, Error> {
        Ok(WorkPackageCandidatePublicationBindingV1 {
            operation_epoch: self.request.operation_epoch,
            operation_id: self.request.operation_id.clone(),
            request_digest: self.request.request_digest()?,
        })
    }
    /// Conditional content facts only; no future Approved reference is made.
    pub fn continuation_requirements(
        &self,
        planning: &crate::planning::draft::PlanningCurrentV2,
        before: &WorkPackageResolvedApprovalOriginalV1,
    ) -> Result<Value, Error> {
        if &self.request.expected_planning_root != planning.root().as_digest() {
            return Err(invalid(
                "continuation diagnostic differs from its prepared Planning cut",
            ));
        }
        let selected = planning
            .selected_approved()
            .map_err(|error| invalid(&error.to_string()))?;
        super::live_applicability::continuation_requirements(
            before,
            super::live_applicability::ContinuationCandidate {
                candidate: &self.request.candidate,
                markdown: &self.request.markdown_body,
                risk: &self.request.risk,
                coverage: &self.coverage,
                milestone_bindings: &self.request.milestone_bindings,
                plan: &self.plan_basis,
                evolution: self.evolution.as_ref(),
                correspondence: self.request.evolution.as_ref(),
                candidate_root: self.participant_basis.content_root(),
                source: "proposed_request",
            },
            &selected.approval().reference(),
        )
    }

    fn assessment_proposal(&self) -> AssessmentProposal<'_> {
        AssessmentProposal {
            previous: &self.previous,
            request: &self.request,
            participant_basis: &self.participant_basis,
            plan_basis: &self.plan_basis,
            evolution: self.evolution.as_ref(),
        }
    }

    pub fn assessment_subject(
        &self,
        comparison: &Value,
    ) -> Result<WorkPackageAssessmentSubjectV1, Error> {
        self.assessment_proposal().assessment_subject(comparison)
    }

    pub fn proposal_comparison(&self) -> Result<Value, Error> {
        self.assessment_proposal().proposal_comparison()
    }
}

/// Read the proposal from the admitted or published originals without granting
/// publication authority or rewriting the original writer's expected roots.
struct AssessmentProposal<'a> {
    previous: &'a WorkPackageCurrentV2,
    request: &'a WorkPackageCandidateRequestV1,
    participant_basis: &'a crate::identity::DeclaredParticipantBasisV1,
    plan_basis: &'a super::live_applicability::WorkPackagePlanBasisV2,
    evolution: Option<&'a WorkPackageEvolutionV1>,
}

impl WorkPackageCurrentV2 {
    /// The App has resolved this complete writer's original operation receipt.
    /// Continue only while that same publication is still the selected Draft.
    pub fn saved_draft_assessment(
        &self,
        planning: &crate::planning::draft::PlanningCurrentV2,
        workspace_binding_digest: &Sha256Digest,
        request: &WorkPackageCandidateRequestV1,
    ) -> Result<(Value, WorkPackageAssessmentSubjectV1), Error> {
        self.validate_selection(planning)?;
        let row = self
            .latest(&request.candidate.work_package_id)
            .ok_or_else(|| invalid("saved assessment Draft is absent"))?;
        if request.route != WorkPackageCandidateRouteV1::SaveDraft
            || row.metadata.route != request.route
            || row.metadata.state != DeclarationState::Draft
            || row.reference() != &request.candidate_ref()
            || row.metadata.request_fingerprint != request.request_digest()?
            || row.coordinate().operation_id != request.operation_id
            || row.coordinate().operation_epoch != request.operation_epoch
            || row.candidate() != request.candidate()
            || row.artifact.markdown_body != request.markdown_body
        {
            return Err(Error::live(
                Code::StaleStateRoot,
                "assessment no longer names the current exact saved Draft",
            ));
        }
        if &request.expected_planning_root != planning.root().as_digest()
            || &request.workspace_binding_digest != workspace_binding_digest
            || planning
                .retained_selection_receipt()
                .map_err(|e| Error::live(Code::PlanProvenanceMismatch, e.to_string()))?
                .event_digest
                != request.selection_event_digest
            || !self.selection.as_ref().is_some_and(|selection| {
                selection.selected_plan == row.metadata.plan_ref
                    && selection.coordinate == row.metadata.selection_coordinate
                    && selection.occurrence_root == row.metadata.selection_occurrence_root
            })
        {
            return Err(Error::live(
                Code::BasisMismatch,
                "saved assessment Draft Plan selection or workspace has changed",
            ));
        }
        let proposal = AssessmentProposal {
            previous: self,
            request,
            participant_basis: &row.participant_basis,
            plan_basis: &row.plan_basis,
            evolution: row.evolution.as_ref(),
        };
        let comparison = proposal.proposal_comparison()?;
        let subject = proposal.assessment_subject(&comparison)?;
        Ok((comparison, subject))
    }
}
impl WorkPackageAssessmentSubjectV1 {
    fn has_structural_trigger(&self) -> bool {
        matches!(
            self.node["status"].as_str(),
            Some("first" | "relevant_change")
        )
    }

    pub fn policy_node_possible(&self) -> bool {
        self.has_structural_trigger() || self.node["status"] == "unknown"
    }

    pub fn policy_commission_applies(&self, policy: Option<bool>) -> bool {
        policy == Some(true) && self.has_structural_trigger()
    }

    pub fn changed_support(&self) -> bool {
        self.has_support() && !self.unchanged_formal_support()
    }

    /// A separately grounded commission can proceed without resolving the policy trigger.
    pub fn independent_commission_observation(&self) -> WorkPackageAssessmentObservationV1 {
        use WorkPackageAssessmentObservationV1 as Action;
        if self.has_support() && self.unchanged_formal_support() {
            Action::Recorded
        } else if !self.has_support() && self.has_prior_support() {
            Action::Prior
        } else {
            Action::Current
        }
    }

    pub fn assessment_decision(
        &self,
        policy: Option<bool>,
        method: WorkPackageAssessmentMethodV1,
    ) -> WorkPackageAssessmentDecisionV1 {
        use WorkPackageAssessmentMethodV1 as Method;
        use WorkPackageAssessmentObservationV1 as Action;
        let required = if policy == Some(false)
            || self.node["status"] == "no_relevant_change"
            || method == Method::DisabledOrUnspecified
        {
            Some(false)
        } else if self.policy_commission_applies(policy) && method == Method::Selected {
            Some(true)
        } else {
            None
        };
        let uncertain = required.is_none() && policy.is_none();
        // Complete current support can satisfy content without authorizing another commission.
        let current_supported =
            self.has_support() && self.has_structural_trigger() && method == Method::Selected;
        let observation = if uncertain && !current_supported {
            Action::PolicyIndeterminate
        } else if required == Some(true)
            || (uncertain && current_supported)
            || self.changed_support()
        {
            Action::Current
        } else if policy == Some(true)
            && self.policy_node_possible()
            && method == Method::Unavailable
        {
            Action::MethodUnavailable
        } else if policy == Some(true)
            && method == Method::Selected
            && self.node["status"] == "unknown"
        {
            Action::NodeIndeterminate
        } else if self.has_support() {
            Action::Recorded
        } else if self.has_prior_support() {
            Action::Prior
        } else {
            Action::NotRequired
        };
        WorkPackageAssessmentDecisionV1 {
            required,
            observation,
        }
    }

    pub fn support_for_method(
        &self,
        method_digest: &Sha256Digest,
    ) -> Result<Option<&keelume_model::WorkPackageAssessmentSupportV1>, &'static str> {
        let Some(support) = self.support() else {
            return Ok(None);
        };
        if !self.authors_valid() {
            return Err(
                "assessment author conflicts with a known participant or disposition lacks a declared preparer",
            );
        }
        if support
            .applicability
            .as_ref()
            .is_some_and(|a| &a.subject_digest != self.digest())
        {
            return Err("applicability statement names another subject");
        }
        for report in support.reports() {
            let prior = self.prior().and_then(|p| {
                p.reports()
                    .find(|r| r.material.path == report.material.path)
            });
            if prior.is_some_and(|original| original != report) {
                return Err(
                    "the Approved predecessor's exact Report cannot be reassigned to a new author, method, source or subject",
                );
            }
            if &report.method_digest != method_digest {
                return Err("assessment declaration names another method original");
            }
            if &report.subject_digest != self.digest()
                && (support.applicability.is_none() || prior != Some(report))
            {
                return Err(
                    "changed subject requires the actual Approved predecessor's report and a named applicability statement for this proposal",
                );
            }
        }
        Ok(Some(support))
    }
}

impl AssessmentProposal<'_> {
    /// The assessed semantics omit the support being attached and purely lifecycle coordinates.
    /// The actual Approved original, Project, generation and selected Plan distinguish other work.
    fn assessment_subject(
        &self,
        comparison: &Value,
    ) -> Result<super::live::WorkPackageAssessmentSubjectV1, Error> {
        if comparison["candidate_content_root"] != json!(self.participant_basis.content_root())
            || comparison["structural_node"].get("status").is_none()
        {
            return Err(invalid(
                "assessment comparison does not name the prepared candidate",
            ));
        }
        let request = self.request;
        let candidate = &request.candidate;
        let support = candidate
            .behavior_contract
            .as_ref()
            .and_then(|c| c.assessment_support.clone());
        let mut semantic = json!(candidate);
        let declaration = semantic
            .as_object_mut()
            .ok_or_else(|| invalid("assessment subject lacks its candidate object"))?;
        declaration.shift_remove("revision");
        declaration.shift_remove("state");
        declaration["behavior_contract"]
            .as_object_mut()
            .ok_or_else(|| invalid("assessment subject requires a live behavior contract"))?
            .shift_remove("assessment_support");
        let track = self.previous.work_packages.get(&candidate.work_package_id);
        let approved = track.and_then(|track| track.latest_approval());
        let predecessor = approved.map(|r| json!({"reference":r.reference(),"candidate_root":r.participant_basis.content_root(),"artifact":r.artifact_reference()}));
        let prior = match (track, approved) {
            (Some(track), Some(approved)) => {
                let original = track
                    .originals
                    .get(&approved.metadata.coordinate.sequence)
                    .ok_or_else(|| invalid("assessment lacks the actual Approved original"))?;
                if original.metadata().artifact != *approved.artifact_reference()
                    || original.metadata().candidate_ref != *approved.reference()
                    || original.record.participant_basis.content_root()
                        != approved.participant_basis.content_root()
                {
                    return Err(invalid(
                        "assessment predecessor differs from the Approved original",
                    ));
                }
                original
                    .record
                    .coverage
                    .facts
                    .candidate
                    .behavior_contract
                    .as_ref()
                    .and_then(|c| c.assessment_support.clone())
            }
            _ => None,
        };
        let digest = super::live_policy::digest(
            &json!({"algorithm":"keelume.work_package.assessment-subject.v1", "project_id":request.project_id,"generation_id":request.generation_id,"plan_ref":request.plan_ref, "approved_predecessor":predecessor,"candidate":semantic,"risk":request.risk,"milestone_bindings":request.milestone_bindings,"markdown_body":request.markdown_body}),
        )?;
        let authors_valid = support.as_ref().is_none_or(|s| {
            let participants = self.participant_basis.participants();
            s.reports().all(|report| {
                report.author_reference != s.disposition.author_reference
                    && report.author_reference != request.actor_reference
                    && !participants
                        .iter()
                        .any(|p| p.declared_reference == report.author_reference)
            }) && participants.iter().any(|p| {
                p.declared_reference == s.disposition.author_reference
                    && p.role == keelume_model::DeclaredContributionRoleV1::Preparer
            })
        });
        let previous_fixed = request
            .previous
            .as_ref()
            .and_then(|reference| self.previous.record(reference))
            .filter(|record| {
                matches!(
                    record.candidate().state,
                    keelume_model::DeclarationState::Frozen
                        | keelume_model::DeclarationState::Approved
                )
            })
            .and_then(|record| {
                record
                    .candidate()
                    .behavior_contract
                    .as_ref()?
                    .assessment_support
                    .as_ref()
            });
        let unchanged_formal_support = support.as_ref().is_some_and(|current| {
            Some(current) == previous_fixed || Some(current) == prior.as_ref()
        });
        Ok(super::live::WorkPackageAssessmentSubjectV1 {
            digest,
            candidate_root: self.participant_basis.content_root().clone(),
            node: comparison["structural_node"].clone(),
            support,
            prior,
            authors_valid,
            unchanged_formal_support,
        })
    }

    /// Compare the proposal to this track's latest Approved, using the same
    /// checked facts as admission. This read view makes no assessment decision.
    fn proposal_comparison(&self) -> Result<Value, Error> {
        let target = self.request.candidate();
        let root = self.participant_basis.content_root();
        let track = self.previous.work_packages.get(&target.work_package_id);
        let Some((track, approved)) =
            track.and_then(|track| Some((track, track.latest_approval()?)))
        else {
            return Ok(
                json!({"candidate_content_root":root,"baseline_approved":null,"changes":null,
                        "structural_node":ProposalStructuralNode::classify(ProposalStructuralFacts::NoApprovedPredecessor)}),
            );
        };
        let mut baseline = json!({
            "reference":approved.reference(),"coordinate":approved.metadata.coordinate,
            "candidate_root":approved.participant_basis.content_root()
        });
        let evolution = self.evolution.ok_or_else(|| {
            invalid("proposal comparison lacks the Approved commitment comparison")
        })?;
        if evolution.lineage["baseline_approved"] != baseline {
            return Err(invalid(
                "proposal comparison differs from the actual Approved baseline",
            ));
        }
        let original = track
            .originals
            .get(&approved.metadata.coordinate.sequence)
            .ok_or_else(|| invalid("proposal comparison lacks its retained Approved original"))?;
        // For an evolved approval the coverage carries the reviewed Frozen
        // declaration. Approval preserves its content and only changes state
        // and revision, which are deliberately absent from these field paths.
        let before = &original.record.coverage.facts.candidate;
        let metadata = original.metadata();
        if metadata.candidate_ref != *approved.reference()
            || metadata.coordinate != approved.metadata.coordinate
            || metadata.state != DeclarationState::Approved
            || metadata.artifact != *approved.artifact_reference()
            || original.record.participant_basis.content_root()
                != approved.participant_basis.content_root()
        {
            return Err(invalid(
                "proposal comparison retained the wrong Approved original",
            ));
        }
        let mut changed_fields = [
            ("/candidate/goal", before.goal != target.goal),
            ("/candidate/in_scope", before.in_scope != target.in_scope),
            (
                "/candidate/out_of_scope",
                before.out_of_scope != target.out_of_scope,
            ),
            (
                "/candidate/allowed_paths",
                before.allowed_paths != target.allowed_paths,
            ),
            (
                "/candidate/workset_policy",
                before.workset_policy != target.workset_policy,
            ),
            (
                "/candidate/owned_requirements",
                before.owned_requirements != target.owned_requirements,
            ),
            (
                "/candidate/integration_outcome",
                before.integration_outcome != target.integration_outcome,
            ),
            (
                "/candidate/acceptance",
                before.acceptance != target.acceptance,
            ),
            (
                "/candidate/verifications",
                before.verifications != target.verifications,
            ),
            (
                "/candidate/behavior_contract",
                match (&before.behavior_contract, &target.behavior_contract) {
                    (Some(old), Some(new)) if old.assessment_support != new.assessment_support => {
                        let mut comparable = old.clone();
                        comparable.assessment_support = new.assessment_support.clone();
                        comparable != *new
                    }
                    (old, new) => old != new,
                },
            ),
            (
                "/candidate/stop_conditions",
                before.stop_conditions != target.stop_conditions,
            ),
            ("/risk", metadata.risk != self.request.risk),
        ]
        .into_iter()
        .filter_map(|(path, changed)| changed.then_some(path))
        .collect::<Vec<_>>();

        // Use only changed source IDs from the owner's existing delta. Derived
        // review obligations can change when a single original field changes.
        let delta = &evolution.commitment_delta;
        let mut plan_sources_changed = false;
        let mut markdown_changed = false;
        for (sources, changed) in [
            (&delta.before_sources, &delta.changed_before),
            (&delta.after_sources, &delta.changed_after),
        ] {
            for id in changed {
                let index = sources
                    .binary_search_by(|row| row.id.cmp(id))
                    .map_err(|_| {
                        invalid("changed commitment source is absent from its endpoint")
                    })?;
                match sources[index].key["kind"].as_str() {
                    Some("plan") => plan_sources_changed = true,
                    Some("work_package_markdown") => markdown_changed = true,
                    Some("work_package_obligation") => {}
                    _ => return Err(invalid("unrecognized WorkPackage commitment source kind")),
                }
            }
        }
        baseline["artifact"] = json!(approved.artifact_reference());
        baseline["plan_ref"] = json!(approved.metadata.plan_ref);
        let responsibility = self.proposal_plan_responsibility(&approved.plan_basis)?;
        let wp_fields_changed = !changed_fields.is_empty();
        let bindings_differ = metadata.milestone_bindings != self.request.milestone_bindings;
        if bindings_differ {
            changed_fields.push("/milestone_bindings");
        }
        // The declared binding list includes Plan-namespaced locators. Compare
        // the same definition-to-Verification contents as the original owner
        // only when neither an ordinary field nor the Plan has proved a node.
        let binding_contents_changed = if bindings_differ
            && !wp_fields_changed
            && responsibility["status"] != "changed"
        {
            let original = Self::proposal_bindings(
                &approved.plan_basis,
                before,
                &metadata.milestone_bindings,
            )?;
            let proposed =
                Self::proposal_bindings(self.plan_basis, target, &self.request.milestone_bindings)?;
            Some(original != proposed)
        } else {
            None
        };
        let node = ProposalStructuralNode::classify(ProposalStructuralFacts::Compared {
            wp_fields_changed,
            binding_contents_changed,
            plan_responsibility: responsibility["status"].as_str(),
            markdown_changed,
            plan_sources_changed,
        });
        let mut changes = json!({"request_fields":changed_fields,"plan_sources_changed":plan_sources_changed,
            "plan_responsibility":responsibility,"markdown_changed":markdown_changed});
        if let Some(changed) = binding_contents_changed {
            changes["milestone_binding_contents_changed"] = json!(changed);
        }
        Ok(
            json!({"candidate_content_root":root,"baseline_approved":baseline,"structural_node":node,"changes":changes}),
        )
    }

    fn proposal_bindings(
        plan: &super::live_applicability::WorkPackagePlanBasisV2,
        candidate: &keelume_model::WorkPackageSpecRevision,
        bindings: &[super::MilestoneVerificationBindingDraftV1],
    ) -> Result<super::context::WorkPackageOriginalVerificationBindingsV1, Error> {
        let ids = bindings
            .iter()
            .map(|row| row.definition_id.clone())
            .collect::<Vec<_>>();
        let definitions = plan.facts.verification_definition_contents(&ids)?;
        super::context::WorkPackageOriginalVerificationBindingsV1::from_definitions(
            candidate,
            bindings,
            &definitions,
        )
    }

    fn proposal_plan_responsibility(
        &self,
        before: &super::live_applicability::WorkPackagePlanBasisV2,
    ) -> Result<Value, Error> {
        let after = self.plan_basis;
        if before.same_complete_original_endpoint(after) {
            // Exact input identity makes a cross-endpoint comparison unnecessary.
            // It does not classify an otherwise unobserved source or responsibility.
            return Ok(json!({"status":"same_endpoint"}));
        }
        let work_package = &self.request.candidate().work_package_id;
        let stored = self.previous.selection.as_ref().and_then(|selection| {
            let i = selection
                .decisions
                .binary_search_by(|row| row.work_package_id.cmp(work_package))
                .ok()?;
            selection.decisions[i].comparison.as_ref()
        });
        let computed;
        let comparison = match stored {
            Some(pair)
                if before.same_complete_original_endpoint(&pair.before)
                    && after.same_complete_original_endpoint(&pair.after) =>
            {
                pair
            }
            _ => {
                computed = super::live_plan_comparison::WorkPackagePlanComparisonV3::new(
                    before.clone(),
                    after.clone(),
                    work_package,
                )?;
                &computed
            }
        };
        let mut result = json!({"status":comparison.status,"comparison_root":comparison.root()});
        if comparison.status == "unknown" {
            result["reason"] = comparison.current_value()["reason"].take();
        }
        Ok(result)
    }
}

impl PreparedWorkPackageCurrentV2 {
    pub fn commitment_preparation_bundle(&self) -> Result<Value, Error> {
        let mut output = super::live_basis::WorkPackageFactOutputV2::default();
        self.collect_commitment_preparation(&mut output)?;
        output.seal();
        let facts = self.commitment_preparation_in(&mut output)?;
        Ok(output.finish(facts))
    }

    pub fn commitment_preparation_bundle_with_applicability(
        &self,
        planning: &crate::planning::draft::PlanningCurrentV2,
    ) -> Result<Value, Error> {
        if &self.request.expected_planning_root != planning.root().as_digest() {
            return Err(invalid(
                "commitment preparation Planning cut differs from admitted staging",
            ));
        }
        let mut output = super::live_basis::WorkPackageFactOutputV2::default();
        self.collect_commitment_preparation(&mut output)?;
        self.previous.collect_applicability(&mut output)?;
        output.seal();
        let mut facts = self.commitment_preparation_in(&mut output)?;
        facts["current_applicability"] =
            self.previous.current_applicability_in(planning, &output)?;
        Ok(output.finish(facts))
    }

    pub(super) fn collect_commitment_preparation(
        &self,
        output: &mut super::live_basis::WorkPackageFactOutputV2,
    ) -> Result<(), Error> {
        output.collect_coverage(&self.coverage)?;
        if let Some(evolution) = &self.evolution {
            output.collect_evolution(evolution)?;
        }
        Ok(())
    }

    pub(super) fn commitment_preparation_in(
        &self,
        output: &mut super::live_basis::WorkPackageFactOutputV2,
    ) -> Result<Value, Error> {
        Ok(
            json!({"candidate_ref":self.request.candidate_ref(),"candidate_content_root":self.participant_basis.content_root(),
            "coverage":super::live_policy::coverage_presentation(&self.coverage, output)?,
            "evolution":self.evolution.as_ref().map(|row| super::live_evolution::evolution_presentation(row, output)).transpose()?,
            "write_authorized":false,"limitations":["derived preparation is not review, human commitment disposition, approval, Start or lease"]}),
        )
    }
}

impl WorkPackageCurrentV2 {
    /// Sole candidate state transition used by staging and committed recovery.
    /// It validates saved endpoint invariants, never today's decision clock or
    /// historical supporting originals.
    fn reduce_candidate(
        &self,
        record: Arc<CurrentWorkPackageRecordV2>,
        revocations: &[WorkPackageGrantRevocationV1],
    ) -> Result<Self, Error> {
        let metadata = &record.metadata;
        let previous = self.latest(&record.reference().work_package_id);
        let selected = self
            .selection
            .as_ref()
            .ok_or_else(|| invalid("WorkPackage candidate lacks its genuine selection cut"))?;
        if metadata.previous.as_ref() != previous.map(CurrentWorkPackageRecordV2::reference)
            || metadata.selection_coordinate != selected.coordinate
            || metadata.selection_occurrence_root != selected.occurrence_root
            || metadata.plan_ref != selected.selected_plan
            || selected.coordinate.sequence >= metadata.coordinate.sequence
            || !record.reviews.is_empty()
            || !record.reviewer_occupancy.is_empty()
            || self.work_packages.values().any(|track| {
                track.head.coordinate().sequence >= metadata.coordinate.sequence
                    || (track.head.coordinate().operation_epoch
                        == metadata.coordinate.operation_epoch
                        && track.head.coordinate().operation_id == metadata.coordinate.operation_id)
                    || track.head.reviews.iter().any(|review| {
                        review.conclusion.sequence >= metadata.coordinate.sequence
                            || (review.conclusion.operation_epoch
                                == metadata.coordinate.operation_epoch
                                && review.conclusion.operation_id
                                    == metadata.coordinate.operation_id)
                    })
            })
        {
            return Err(invalid(
                "WorkPackage candidate delta is not the next exact current candidate/selection cut",
            ));
        }
        candidate_transition(
            previous.map(CurrentWorkPackageRecordV2::content),
            metadata.route,
            record.candidate(),
            &record.artifact.markdown_body,
        )?;
        let additions = record
            .participant_basis
            .participants()
            .iter()
            .filter(|row| {
                row.source_operation_epoch == metadata.coordinate.operation_epoch
                    && row.source_operation_id == metadata.coordinate.operation_id
            })
            .cloned()
            .collect::<Vec<_>>();
        record
            .participant_basis
            .validate_successor(
                previous.map(CurrentWorkPackageRecordV2::participant_basis),
                &self.generation_id,
                record.candidate_content_root(),
                &additions,
            )
            .map_err(invalid)?;
        let mut inherited = previous
            .map(CurrentWorkPackageRecordV2::projected_findings)
            .transpose()?
            .unwrap_or_default();
        for row in &mut inherited {
            row.open.disposition_slot = super::live_satisfaction::inherited_slot(
                row.open.disposition_slot,
                &record.coverage.required_slots,
            );
        }
        if inherited != record.inherited_findings {
            return Err(invalid(
                "WorkPackage candidate delta loses or changes an unresolved original Finding projection",
            ));
        }
        if let Some(old) = previous {
            if matches!(
                metadata.route,
                WorkPackageCandidateRouteV1::Freeze | WorkPackageCandidateRouteV1::Approve
            ) && (metadata.plan_ref != old.metadata.plan_ref
                || metadata.risk != old.metadata.risk
                || metadata.milestone_bindings != old.metadata.milestone_bindings
                || metadata.correspondence != old.metadata.correspondence)
            {
                return Err(invalid(
                    "committed WorkPackage publication changed preserved Frozen/approval content facts",
                ));
            }
            if matches!(
                metadata.route,
                WorkPackageCandidateRouteV1::ReviseFrozen | WorkPackageCandidateRouteV1::Approve
            ) && metadata.baseline_change.is_none()
                && (metadata.plan_ref != old.metadata.plan_ref
                    || metadata.selection_coordinate != old.metadata.selection_coordinate
                    || metadata.selection_event_digest != old.metadata.selection_event_digest
                    || metadata.selection_occurrence_root != old.metadata.selection_occurrence_root)
            {
                return Err(invalid(
                    "committed Frozen WorkPackage silently changed its selected Plan occurrence",
                ));
            }
            if metadata.route == WorkPackageCandidateRouteV1::Approve
                && (metadata.author_reference != old.metadata.author_reference
                    || !super::live_evolution::same_evolution_originals(
                        record.evolution.as_ref(),
                        old.evolution.as_ref(),
                    )?
                    || metadata
                        .approval_declaration
                        .as_ref()
                        .is_none_or(|approval| {
                            approval.reviewed_candidate_root != *old.candidate_content_root()
                                || &approval.reviewed_participant_basis_root
                                    != old.participant_basis.root()
                                || &approval.reviewed_coverage_root != old.coverage.root()
                        }))
            {
                return Err(invalid(
                    "committed WorkPackage approval differs from its actual reviewed Frozen endpoint",
                ));
            }
        }
        if metadata.correspondence.as_ref().is_some_and(|declared| {
            declared.baseline_approved.as_ref()
                != self
                    .latest_approved(&record.reference().work_package_id)
                    .map(CurrentWorkPackageApprovedV2::reference)
        }) || (metadata.correspondence.is_none()
            && self
                .latest_approved(&record.reference().work_package_id)
                .is_some())
        {
            return Err(invalid(
                "committed WorkPackage evolution differs from the exact latest Approved baseline",
            ));
        }
        let mut next = self.clone();
        let mut latest_approval = self
            .latest_approved(&record.reference().work_package_id)
            .cloned();
        if let Some(approved) = &mut latest_approval {
            approved.artifact = None;
        }
        let old_track = self.work_packages.get(&record.reference().work_package_id);
        let reviewed = match record.candidate().state {
            DeclarationState::Frozen => None,
            DeclarationState::Approved => Some(
                old_track
                    .ok_or_else(|| invalid("Approved WorkPackage lacks its Frozen track"))?
                    .head
                    .clone(),
            ),
            DeclarationState::Draft => old_track.and_then(|track| track.reviewed.clone()),
            _ => return Err(invalid("unsupported committed WorkPackage state")),
        };
        let mut direct_approvals = old_track
            .map(|track| track.direct_approvals.clone())
            .unwrap_or_default();
        if record.candidate().state == DeclarationState::Approved {
            let approved = CurrentWorkPackageApprovedV2 {
                metadata: metadata.clone(),
                artifact: Some(Arc::clone(&record.artifact)),
                participant_basis: record.participant_basis.clone(),
                sources: record.sources.clone(),
                plan_basis: record.plan_basis.clone(),
            };
            let proof = current_direct_proof(
                &approved.metadata,
                &approved.participant_basis,
                &approved.plan_basis,
            )?;
            direct_approvals.retain(|old| old.plan_ref != proof.plan_ref);
            direct_approvals.push(proof);
            direct_approvals.sort_by(|left, right| {
                (&left.plan_ref.plan_id, left.plan_ref.revision)
                    .cmp(&(&right.plan_ref.plan_id, right.plan_ref.revision))
            });
            latest_approval = Some(approved);
        }
        let grant = metadata
            .approval
            .as_ref()
            .and_then(|row| row.resolved_grant.as_ref())
            .or_else(|| {
                metadata
                    .baseline_change
                    .as_ref()
                    .and_then(|row| row.resolved_grant.as_ref())
            });
        if metadata.approval.is_none()
            && metadata.baseline_change.is_none()
            && !revocations.is_empty()
        {
            return Err(invalid(
                "non-decision WorkPackage delta carries grant revocations",
            ));
        }
        if metadata
            .approval_declaration
            .as_ref()
            .is_some_and(|row| row.observed_revocations != revocations)
        {
            return Err(invalid(
                "WorkPackage approval revocations differ from its retained actual declaration",
            ));
        }
        next.decision_authority = self.decision_authority.with_committed_facts(
            metadata.coordinate.operation_epoch,
            &metadata.coordinate.operation_id,
            metadata.coordinate.sequence,
            grant,
            revocations,
        )?;
        let mut originals = old_track
            .map(|track| track.originals.clone())
            .unwrap_or_default();
        if matches!(
            record.candidate().state,
            DeclarationState::Frozen | DeclarationState::Approved
        ) {
            originals.insert(
                record.coordinate().sequence,
                Arc::new(WorkPackageOriginalCandidateFactsV1::from_record(&record)),
            );
        }
        let necessary = retained_original_sequences(&record, &originals)?;
        if necessary
            .iter()
            .any(|sequence| !originals.contains_key(sequence))
        {
            return Err(invalid(
                "WorkPackage candidate lost a necessary original lineage endpoint",
            ));
        }
        originals.retain(|sequence, _| necessary.contains(sequence));
        next.work_packages.insert(
            record.reference().work_package_id.clone(),
            WorkPackageCurrentTrackV2::new(
                record,
                reviewed,
                latest_approval,
                direct_approvals,
                originals,
            )?,
        );
        next.reconcile_plan_facts()?;
        next.root = next.calculate_root()?;
        Ok(next)
    }
}

fn current_candidate_result(
    state: &WorkPackageCurrentV2,
    record: &CurrentWorkPackageRecordV2,
) -> Result<keelume_model::canonical::CanonicalPayload, Error> {
    current_candidate_result_parts(
        &state.project.id,
        &state.generation_id,
        &state.root,
        &record.metadata,
        &record.participant_basis,
        record.coverage.root(),
    )
}

fn current_candidate_result_parts(
    project: &keelume_model::ProjectId,
    generation: &GenerationId,
    work_package_root: &Sha256Digest,
    metadata: &WorkPackageCurrentMetadataV2,
    participants: &crate::identity::DeclaredParticipantBasisV1,
    coverage_root: &Sha256Digest,
) -> Result<keelume_model::canonical::CanonicalPayload, Error> {
    super::live_codec::payload(
        &json!({"owner":"work_package","protocol":keelume_model::NG_PROTOCOL,"schema_version":2,
        "generation_id":generation,"project_id":project,"operation_epoch":metadata.coordinate.operation_epoch,"operation_id":metadata.coordinate.operation_id,"route":metadata.route,
        "candidate_ref":metadata.candidate_ref,"candidate_content_root":participants.content_root(),"participant_basis_root":participants.root(),
        "coverage_root":coverage_root,"request_digest":metadata.request_fingerprint,"artifact":metadata.artifact,"work_package_root":work_package_root}),
    )
}

fn require_current_profile(
    profile: &keelume_model::current::profile::CurrentProfile,
) -> Result<(), Error> {
    if profile != &keelume_model::current::profile::CurrentProfile::product() {
        return Err(invalid("unsupported current WorkPackage profile"));
    }
    Ok(())
}
pub(super) fn current_candidate_route(route: WorkPackageCandidateRouteV1) -> &'static str {
    match route {
        WorkPackageCandidateRouteV1::SaveDraft => "work_package_save_draft",
        WorkPackageCandidateRouteV1::Freeze => "work_package_freeze",
        WorkPackageCandidateRouteV1::ReviseFrozen => "work_package_revise_frozen",
        WorkPackageCandidateRouteV1::Approve => "work_package_approve",
    }
}
impl WorkPackageCurrentV2 {
    pub(super) fn checked_current_payload<'a>(
        &self,
        event: &StoredEvent,
        payload: &'a keelume_model::current::CurrentEventPayload,
    ) -> Result<&'a keelume_model::current::CurrentEventPayload, Error> {
        use keelume_model::current::BeforeRoots;
        payload
            .validate()
            .map_err(|error| invalid(error.to_string()))?;
        require_current_profile(&payload.profile)?;
        payload
            .validate_event_identity(event)
            .map_err(|error| invalid(error.to_string()))?;
        if !matches!(&payload.operation_address, OperationAddress::Public(_)) {
            return Err(invalid(
                "WorkPackage events require a complete public operation key",
            ));
        }
        let BeforeRoots::Initialized(_) = &payload.before_roots else {
            return Err(invalid(
                "WorkPackage event cannot initialize the generation",
            ));
        };
        if event.protocol != keelume_model::NG_PROTOCOL
            || event.schema_version != 1
            || event.generation_id != self.generation_id
            || event.sequence < 2
            || event.previous_digest.is_none()
        {
            return Err(invalid(
                "WorkPackage event header differs from the actual current generation",
            ));
        }
        Ok(payload)
    }

    /// One WorkPackage dispatcher for base+tail and cold/recovery continuation.
    /// Prepared completion reuses its result only after exact event binding;
    /// mismatches use this dispatcher for the original refusal classification.
    /// Unchanged owners are checked by App's complete same-event root vector.
    pub fn apply_committed_delta(
        &self,
        before_planning: &crate::planning::draft::PlanningCurrentV2,
        after_planning: &crate::planning::draft::PlanningCurrentV2,
        event: &StoredEvent,
        payload: &keelume_model::current::CurrentEventPayload,
        artifact: Option<Arc<PublishedArtifact>>,
        selected_context: Option<&WorkPackageSpecPlanContextV1>,
    ) -> Result<Self, Error> {
        use keelume_model::current::{BeforeRoots, profile::CurrentOwner};
        self.validate_selection(before_planning)?;
        let payload = self.checked_current_payload(event, payload)?;
        let BeforeRoots::Initialized(before) = &payload.before_roots else {
            unreachable!("checked initialized WorkPackage event")
        };
        if before
            .iter()
            .find(|row| row.owner == CurrentOwner::WorkPackage)
            .map(|row| &row.root)
            != Some(&self.root)
            || before
                .iter()
                .find(|row| row.owner == CurrentOwner::Planning)
                .map(|row| &row.root)
                != Some(before_planning.root().as_digest())
            || payload
                .after_roots
                .iter()
                .find(|row| row.owner == CurrentOwner::Planning)
                .map(|row| &row.root)
                != Some(after_planning.root().as_digest())
        {
            return Err(invalid(
                "WorkPackage event does not continue the exact joined Planning/WorkPackage cut",
            ));
        }
        let delta = payload
            .deltas
            .iter()
            .find(|row| row.owner == CurrentOwner::WorkPackage)
            .ok_or_else(|| invalid("committed WorkPackage delta is absent"))?;
        if delta.delta_version != 8 {
            return Err(invalid("unsupported WorkPackage delta version"));
        }
        let value = delta.payload.as_value();
        require_work_package_encoding(value)?;
        let transition =
            super::live_codec::object(&value["transition"], &["plan_facts", "track_changes"])?;
        let next = match value.get("kind").and_then(Value::as_str) {
            Some("candidate") => {
                if before_planning != after_planning
                    || selected_context.is_some()
                    || !payload
                        .deltas
                        .iter()
                        .map(|row| row.owner)
                        .eq([CurrentOwner::WorkPackage])
                {
                    return Err(invalid(
                        "WorkPackage candidate event has unexpected joined effects",
                    ));
                }
                let row = super::live_codec::object(
                    value,
                    &[
                        "work_package_encoding",
                        "kind",
                        "record",
                        "observed_revocations",
                        "transition",
                    ],
                )?;
                let artifact = artifact.ok_or_else(|| {
                    invalid("WorkPackage candidate event lacks its actual artifact dependency")
                })?;
                let mut table = self.plan_facts.clone();
                let mut previous = None;
                for entry in super::live_codec::array(&transition["plan_facts"])? {
                    let root = super::live_codec::digest(&entry["facts_root"])?;
                    if previous.as_ref().is_some_and(|old| old >= &root) {
                        return Err(invalid("delta Plan facts are duplicated or unordered"));
                    }
                    previous = Some(root);
                    table.add_delta(entry, &self.project.id, &self.generation_id)?;
                }
                let record = Arc::new(restore_current_record(
                    &self.project,
                    &self.generation_id,
                    &table,
                    event.sequence,
                    &row["record"],
                    artifact,
                )?);
                self.validate_candidate_event_header(event, &payload, &record.metadata)?;
                let revocations = super::live_decision::revocations(&row["observed_revocations"])?;
                let next = self.reduce_candidate(Arc::clone(&record), &revocations)?;
                if payload.first_result != current_candidate_result(&next, &record)? {
                    return Err(invalid(
                        "WorkPackage candidate first result differs from its committed delta",
                    ));
                }
                next
            }
            Some("review") => {
                if artifact.is_some()
                    || selected_context.is_some()
                    || before_planning != after_planning
                    || !payload
                        .deltas
                        .iter()
                        .map(|row| row.owner)
                        .eq([CurrentOwner::WorkPackage])
                {
                    return Err(invalid(
                        "WorkPackage review event has unexpected artifacts or joined effects",
                    ));
                }
                let row = super::live_codec::object(
                    value,
                    &["work_package_encoding", "kind", "record", "transition"],
                )?;
                let review = super::live_review_wire::current_review(&row["record"])?;
                self.validate_review_event_header(event, &payload, &review)?;
                let next = self.reduce_review(&review)?;
                if payload.first_result
                    != super::live_review::current_review_result(&next, &review)?
                {
                    return Err(invalid(
                        "WorkPackage review first result differs from its committed conclusion",
                    ));
                }
                next
            }
            Some("selection") => {
                if artifact.is_some()
                    || payload.route.as_str() != "plan_select"
                    || !payload
                        .deltas
                        .iter()
                        .map(|row| row.owner)
                        .eq([CurrentOwner::Planning, CurrentOwner::WorkPackage])
                {
                    return Err(invalid(
                        "WorkPackage selection effect is not joined to the exact Plan selection event",
                    ));
                }
                super::live_codec::object(
                    value,
                    &[
                        "work_package_encoding",
                        "kind",
                        "selection",
                        "summary",
                        "transition",
                    ],
                )?;
                let selected = after_planning
                    .selection()
                    .ok_or_else(|| invalid("committed Plan selection is absent"))?;
                if selected.coordinate().sequence() != event.sequence
                    || selected.coordinate().operation_epoch()
                        != payload.operation_address.operation().operation_epoch
                    || selected.coordinate().operation_id() != &event.operation_id
                {
                    return Err(invalid(
                        "WorkPackage selection delta has a different original event coordinate",
                    ));
                }
                let staged = self.prepare_selection(
                    before_planning,
                    after_planning,
                    selected_context.ok_or_else(|| {
                        invalid(
                            "WorkPackage selection lacks the real selected Approved Plan context",
                        )
                    })?,
                )?;
                if staged.delta != *delta {
                    return Err(invalid(
                        "WorkPackage selection delta differs from its actual fixed before-cut sources",
                    ));
                }
                staged.next
            }
            _ => return Err(invalid("unknown WorkPackage current delta kind")),
        };
        if value["transition"] != next.transition_value(self) {
            return Err(invalid(
                "WorkPackage delta facts additions or changed-track before/after bindings differ",
            ));
        }
        if payload
            .after_roots
            .iter()
            .find(|row| row.owner == CurrentOwner::WorkPackage)
            .map(|row| &row.root)
            != Some(&next.root)
        {
            return Err(invalid(
                "committed WorkPackage delta does not yield its promised owner root",
            ));
        }
        next.validate_selection(after_planning)?;
        next.with_committed_original_receipt(event, &payload)
    }

    fn validate_candidate_event_header(
        &self,
        event: &StoredEvent,
        payload: &keelume_model::current::CurrentEventPayload,
        metadata: &WorkPackageCurrentMetadataV2,
    ) -> Result<(), Error> {
        use keelume_model::current::profile::CurrentOwner;
        if event.action.as_str() != ACTION
            || !metadata
                .coordinate
                .matches_public_operation(&self.generation_id, payload)
            || event.operation_id != metadata.coordinate.operation_id
            || event.sequence != metadata.coordinate.sequence
            || event.actor != metadata.actor_reference
            || payload.request_fingerprint != metadata.request_fingerprint
            || payload.route.as_str() != current_candidate_route(metadata.route)
            || !payload
                .deltas
                .iter()
                .map(|row| row.owner)
                .eq([CurrentOwner::WorkPackage])
            || event.subjects
                != [keelume_model::ObjectRef::WorkPackageSpecRevision {
                    work_package_id: metadata.candidate_ref.work_package_id.clone(),
                    revision: metadata.candidate_ref.revision,
                }]
            || event.artifacts.as_slice() != [metadata.artifact.clone()]
        {
            return Err(invalid(
                "committed WorkPackage candidate header, coordinate, original or dependency differs",
            ));
        }
        Ok(())
    }

    /// Compare sealed staging with an already strictly decoded actual payload.
    /// The complete joined vector is bound by App; this owner additionally
    /// checks its WorkPackage transition and the unchanged, exact Planning endpoint.
    /// CurrentEventPayload validation requires every enabled owner and forbids
    /// changing an unrelated owner root without its own delta.
    pub(super) fn matches_staged_work_package_payload(
        &self,
        planning: &crate::planning::draft::PlanningCurrentV2,
        next: &WorkPackageCurrentV2,
        payload: &keelume_model::current::CurrentEventPayload,
        delta: &keelume_model::current::OwnerDelta,
        first_result: &keelume_model::canonical::CanonicalPayload,
    ) -> bool {
        use keelume_model::current::{BeforeRoots, profile::CurrentOwner};
        let BeforeRoots::Initialized(before) = &payload.before_roots else {
            return false;
        };
        payload.deltas.as_slice() == std::slice::from_ref(delta)
            && &payload.first_result == first_result
            && before.iter().all(|row| match row.owner {
                CurrentOwner::WorkPackage => row.root == self.root,
                CurrentOwner::Planning => &row.root == planning.root().as_digest(),
                _ => true,
            })
            && payload.after_roots.iter().all(|row| match row.owner {
                CurrentOwner::WorkPackage => row.root == next.root,
                CurrentOwner::Planning => &row.root == planning.root().as_digest(),
                _ => true,
            })
    }

    /// The located original supplies the first result. No retired candidate or
    /// review input is read, and no historical Missing admission is repeated.
    pub fn lookup_operation(
        &self,
        request: &WorkPackageCandidateRequestV1,
        event: Option<(&StoredEvent, &keelume_model::current::CurrentEventPayload)>,
    ) -> Result<Option<(keelume_model::canonical::CanonicalPayload, EventReceipt)>, Error> {
        if request.generation_id != self.generation_id || request.project_id != self.project.id {
            return Err(Error::live(
                Code::BasisMismatch,
                "WorkPackage lookup generation or Project differs",
            ));
        }
        let Some((event, payload)) = event else {
            return Ok(None);
        };
        let payload = self.checked_current_payload(event, payload)?;
        if !matches!(&payload.operation_address, OperationAddress::Public(key) if key == &request.operation_key())
            || event.operation_id != request.operation_id
            || payload.request_fingerprint != request.request_digest()?
            || payload.route.as_str() != current_candidate_route(request.route)
        {
            return Err(Error::live(
                Code::OperationConflict,
                "operation belongs to different complete WorkPackage candidate semantics",
            ));
        }
        let delta = payload
            .deltas
            .iter()
            .find(|row| row.owner == keelume_model::current::profile::CurrentOwner::WorkPackage)
            .ok_or_else(|| invalid("located WorkPackage candidate lacks its owner delta"))?;
        if delta.delta_version != 8 {
            return Err(invalid(
                "located WorkPackage candidate has an unsupported delta version",
            ));
        }
        let value = delta.payload.as_value();
        require_work_package_encoding(value)?;
        let row = super::live_codec::object(
            value,
            &[
                "work_package_encoding",
                "kind",
                "record",
                "observed_revocations",
                "transition",
            ],
        )?;
        if row["kind"] != "candidate" {
            return Err(Error::live(
                Code::OperationConflict,
                "operation belongs to another WorkPackage route",
            ));
        }
        let record = current_record_header(&row["record"])?;
        let metadata = super::live_wire::current_metadata(&record["metadata"])?;
        self.validate_candidate_event_header(event, &payload, &metadata)?;
        let value = payload.first_result.as_value();
        let result = super::live_codec::object(
            value,
            &[
                "owner",
                "protocol",
                "schema_version",
                "generation_id",
                "project_id",
                "operation_epoch",
                "operation_id",
                "route",
                "candidate_ref",
                "candidate_content_root",
                "participant_basis_root",
                "coverage_root",
                "request_digest",
                "artifact",
                "work_package_root",
            ],
        )?;
        let after = payload
            .after_roots
            .iter()
            .find(|row| row.owner == keelume_model::current::profile::CurrentOwner::WorkPackage)
            .ok_or_else(|| invalid("located WorkPackage result lacks its after root"))?;
        if result["owner"] != "work_package"
            || result["protocol"] != keelume_model::NG_PROTOCOL
            || result["schema_version"] != 2
            || result["generation_id"] != json!(self.generation_id)
            || result["project_id"] != json!(self.project.id)
            || result["operation_epoch"] != json!(request.operation_epoch)
            || result["operation_id"] != json!(request.operation_id)
            || result["route"] != json!(request.route)
            || result["candidate_ref"] != json!(request.candidate_ref())
            || result["candidate_ref"] != json!(metadata.candidate_ref)
            || result["candidate_content_root"] != json!(request.candidate_content_root()?)
            || result["request_digest"] != json!(payload.request_fingerprint)
            || result["artifact"] != json!(metadata.artifact)
            || result["work_package_root"] != json!(after.root)
        {
            return Err(invalid(
                "located WorkPackage first result differs from its actual original request/event",
            ));
        }
        super::live_codec::digest(&result["participant_basis_root"])?;
        super::live_codec::digest(&result["coverage_root"])?;
        Ok(Some((
            payload.first_result.clone(),
            EventReceipt::from(event),
        )))
    }
}

impl StagedWorkPackageCurrentV2 {
    pub fn completed(
        &self,
        planning: &crate::planning::draft::PlanningCurrentV2,
        event: &StoredEvent,
        payload: &keelume_model::current::CurrentEventPayload,
    ) -> Result<(WorkPackageCurrentV2, EventReceipt), Error> {
        if event.sequence
            != self
                .observation
                .prefix_sequence
                .checked_add(1)
                .ok_or_else(|| invalid("WorkPackage sequence overflow"))?
            || event.previous_digest.as_ref() != Some(&self.observation.prefix_event_digest)
        {
            return Err(invalid(
                "committed WorkPackage event differs from the actual prepared writer cut",
            ));
        }
        if planning.root().as_digest() != &self.planning_root {
            return Err(invalid(
                "WorkPackage completion Planning endpoint differs from admitted staging",
            ));
        }
        self.previous.validate_selection(planning)?;
        self.next.validate_selection(planning)?;
        let payload = self.previous.checked_current_payload(event, payload)?;
        self.previous
            .validate_candidate_event_header(event, &payload, &self.record.metadata)?;
        if !self.previous.matches_staged_work_package_payload(
            planning,
            &self.next,
            &payload,
            &self.delta,
            &self.first_result,
        ) {
            // Preserve the original reducer's precise refusal when present.
            // A different but independently valid event is still not this
            // admitted staging and must never become a successful completion.
            self.previous.apply_committed_delta(
                planning,
                planning,
                event,
                payload,
                Some(Arc::clone(&self.record.artifact)),
                None,
            )?;
            return Err(invalid(
                "committed WorkPackage event differs from the complete staged candidate",
            ));
        }
        Ok((
            self.next.with_committed_original_receipt(event, &payload)?,
            EventReceipt::from(event),
        ))
    }
    pub fn next(&self) -> &WorkPackageCurrentV2 {
        &self.next
    }
    pub fn delta(&self) -> &keelume_model::current::OwnerDelta {
        &self.delta
    }
    pub fn first_result(&self) -> &keelume_model::canonical::CanonicalPayload {
        &self.first_result
    }
    pub fn record(&self) -> &CurrentWorkPackageRecordV2 {
        &self.record
    }
    pub fn event_action(&self) -> keelume_model::ValidatedText {
        keelume_model::ValidatedText::new(ACTION).expect("fixed WorkPackage action")
    }
    pub fn event_subjects(&self) -> Vec<keelume_model::ObjectRef> {
        vec![keelume_model::ObjectRef::WorkPackageSpecRevision {
            work_package_id: self.record.reference().work_package_id.clone(),
            revision: self.record.reference().revision,
        }]
    }
}

fn validate_publication_previous(
    request: &WorkPackageCandidateRequestV1,
    previous: Option<(WorkPackageCandidateContentV2<'_>, &PlanRef, &Sha256Digest)>,
) -> Result<(), Error> {
    if request.previous.as_ref() != previous.map(|(content, _, _)| content.reference()).as_ref() {
        return Err(Error::live(
            Code::RevisionLineageMismatch,
            "WorkPackage predecessor is not the exact latest revision",
        ));
    }
    candidate_transition(
        previous.map(|(content, _, _)| content),
        request.route,
        &request.candidate,
        &request.markdown_body,
    )?;
    if let Some((old, plan, selection)) = previous {
        if matches!(
            request.route,
            WorkPackageCandidateRouteV1::Freeze | WorkPackageCandidateRouteV1::Approve
        ) && (plan != &request.plan_ref
            || old.risk != &request.risk
            || old.milestone_bindings != request.milestone_bindings
            || old.evolution != request.evolution.as_ref())
        {
            return Err(invalid(
                "Freeze and approval must preserve Plan context, risk and milestone bindings",
            ));
        }
        if matches!(
            request.route,
            WorkPackageCandidateRouteV1::ReviseFrozen | WorkPackageCandidateRouteV1::Approve
        ) && request.baseline_change.is_none()
            && (plan != &request.plan_ref || selection != &request.selection_event_digest)
        {
            return Err(invalid(
                "Frozen correction/approval cannot silently rebase its selected Plan occurrence",
            ));
        }
    }
    Ok(())
}

fn validate_candidate_findings(
    request: &WorkPackageCandidateRequestV1,
    readiness: Option<&WorkPackageReviewReadinessV1>,
    has_current_changes_requested: bool,
) -> Result<(), Error> {
    if readiness.is_some_and(|readiness| {
        readiness
            .open_findings
            .iter()
            .flat_map(|row| &row.finding.required_risk_flags)
            .any(|flag| !request.risk.flags.contains(flag))
    }) {
        return Err(Error::live(
            Code::ReviewCoverageMismatch,
            "WorkPackage candidate omits a risk flag required by an actual unresolved Finding",
        ));
    }
    if request.route == WorkPackageCandidateRouteV1::ReviseFrozen
        && request.baseline_change.is_none()
        && !has_current_changes_requested
    {
        return Err(Error::live(
            Code::OpenReviewFinding,
            "Frozen correction requires an actual current completed review with an open Finding; missing other slots do not block correction",
        ));
    }
    Ok(())
}

fn validate_approval_subject(
    request: &WorkPackageCandidateRequestV1,
    old: &super::live_review::WorkPackageReviewSubjectV2<'_>,
    author: &keelume_model::DeclaredRef,
    readiness: &WorkPackageReviewReadinessV1,
) -> Result<(), Error> {
    if &request.author_reference != author || !request.additional_contributions.is_empty() {
        return Err(invalid(
            "approval must preserve the reviewed author and cannot add unreviewed production participants",
        ));
    }
    if !readiness.ready {
        return Err(Error::live(
            Code::MissingRequiredReview,
            "WorkPackage approval requires all actual required slots PASS and no open Finding on this current Frozen candidate",
        ));
    }
    let declared = request
        .approval
        .as_ref()
        .ok_or_else(|| invalid("WorkPackage approval bindings are absent"))?;
    if declared.reviewed_frozen_ref != old.content.reference()
        || &declared.reviewed_candidate_root != old.candidate_root
        || &declared.reviewed_participant_basis_root != old.participants.root()
        || &declared.reviewed_coverage_root != old.coverage.root()
        || declared.finding_batch_root != readiness.finding_batch_root
    {
        return Err(Error::live(
            Code::ApprovalMismatch,
            "WorkPackage approval differs from the exact reviewed Frozen candidate/participants/coverage/Findings",
        ));
    }
    Ok(())
}

fn validate_semantic_revision(
    request: &WorkPackageCandidateRequestV1,
    previous: Option<WorkPackageCandidateContentV2<'_>>,
    semantic: &CanonicalJson,
) -> Result<(), Error> {
    if request.route != WorkPackageCandidateRouteV1::ReviseFrozen
        || request.baseline_change.is_some()
    {
        return Ok(());
    }
    let old = previous.ok_or_else(|| invalid("Frozen revision lacks its predecessor"))?;
    let old_semantic = CanonicalJson::new(
        crate::Compiler::semantic_projection(&DeclarationPayload::WorkPackageSpec(
            old.candidate.clone(),
        ))
        .map_err(|error| Error::live(Code::CanonicalizationFailure, error.to_string()))?,
    )
    .map_err(|error| Error::live(Code::CanonicalizationFailure, error.to_string()))?;
    if &old_semantic == semantic
        && old.risk == &request.risk
        && old.milestone_bindings == request.milestone_bindings
        && old.evolution == request.evolution.as_ref()
    {
        return Err(Error::live(
            Code::SemanticUnchanged,
            "Frozen correction requires a real semantic, risk or responsibility-binding change",
        ));
    }
    Ok(())
}

fn candidate_transition(
    previous: Option<WorkPackageCandidateContentV2<'_>>,
    route: WorkPackageCandidateRouteV1,
    candidate: &keelume_model::WorkPackageSpecRevision,
    body: &str,
) -> Result<(), Error> {
    let next = previous.map_or(Some(1), |row| row.candidate.revision.get().checked_add(1));
    if next != Some(candidate.revision.get()) {
        return Err(Error::live(
            Code::RevisionMismatch,
            "WorkPackage candidate is not the next revision",
        ));
    }
    match route {
        WorkPackageCandidateRouteV1::SaveDraft => {
            if candidate.state != DeclarationState::Draft
                || previous.is_some_and(|row| {
                    !matches!(
                        row.candidate.state,
                        DeclarationState::Draft | DeclarationState::Approved
                    )
                })
            {
                return Err(invalid(
                    "save-draft requires first Draft, latest Draft, or an explicit Approved successor",
                ));
            }
        }
        WorkPackageCandidateRouteV1::Freeze => {
            let previous = previous.ok_or_else(|| invalid("Freeze requires the latest Draft"))?;
            let mut expected = previous.candidate.clone();
            expected.revision = candidate.revision;
            expected.state = DeclarationState::Frozen;
            if previous.candidate.state != DeclarationState::Draft
                || expected != *candidate
                || previous.markdown_body != body
            {
                return Err(invalid(
                    "Freeze must preserve the complete latest Draft candidate and Markdown",
                ));
            }
        }
        WorkPackageCandidateRouteV1::ReviseFrozen => {
            if candidate.state != DeclarationState::Frozen
                || previous.is_none_or(|row| row.candidate.state != DeclarationState::Frozen)
            {
                return Err(invalid(
                    "revise-frozen requires the latest Frozen predecessor and a new Frozen candidate",
                ));
            }
        }
        WorkPackageCandidateRouteV1::Approve => {
            let previous = previous
                .ok_or_else(|| invalid("approval requires the latest Frozen WorkPackage"))?;
            let mut expected = previous.candidate.clone();
            expected.revision = candidate.revision;
            expected.state = DeclarationState::Approved;
            if previous.candidate.state != DeclarationState::Frozen
                || expected != *candidate
                || previous.markdown_body != body
            {
                return Err(invalid(
                    "approval must preserve the complete latest Frozen candidate and Markdown",
                ));
            }
        }
    }
    Ok(())
}

impl WorkPackageCurrentV2 {
    /// Exact current selection membership, distinct from execution frontier and
    /// from the availability of an Approved WorkPackage qualification.
    pub fn selected_work_package_ids<'a>(
        &'a self,
        planning: &crate::planning::draft::PlanningCurrentV2,
    ) -> Result<&'a [WorkPackageId], Error> {
        self.validate_selection(planning)?;
        self.selection
            .as_ref()
            .map(|selection| selection.target_work_package_ids.as_slice())
            .ok_or_else(|| invalid("WorkPackage membership requires a current selection"))
    }
}

// Shared by the public approval template and the Issue read preview. The normal
// transition validator remains the owner of what approval may preserve/change.
fn approval_candidate(
    row: &CurrentWorkPackageRecordV2,
) -> Result<keelume_model::WorkPackageSpecRevision, Error> {
    let mut candidate = row.candidate().clone();
    candidate.revision = keelume_model::Revision::new(
        row.reference()
            .revision
            .get()
            .checked_add(1)
            .ok_or_else(|| invalid("WorkPackage revision overflow"))?,
    )
    .map_err(|error| invalid(error.to_string()))?;
    candidate.state = DeclarationState::Approved;
    candidate_transition(
        Some(row.content()),
        WorkPackageCandidateRouteV1::Approve,
        &candidate,
        &row.artifact.markdown_body,
    )?;
    Ok(candidate)
}

fn issue_work_package_members(
    candidate: &keelume_model::WorkPackageSpecRevision,
    sources: &[WorkPackageCommitmentSourceV1],
    plan_sources: &[crate::planning::coverage::PlanCommitmentSourceV1],
) -> Result<Vec<crate::planning::draft::IssueCommitmentMemberV1>, Error> {
    use crate::planning::draft::{IssueCommitmentMemberKindV1 as Kind, IssueCommitmentMemberV1};
    let mut members = Vec::new();
    for source in sources {
        let key = &source.key["obligation"];
        let kind = if source.key["kind"] == "work_package_obligation"
            && key["kind"] == "formal"
            && key["key"]["kind"] == "review_acceptance"
        {
            let acceptance = candidate
                .acceptance
                .iter()
                .find(|row| key["key"]["acceptance_id"] == json!(row.id))
                .ok_or_else(|| {
                    invalid("WorkPackage Issue source has no exact acceptance member")
                })?;
            Kind::Acceptance {
                acceptance_id: acceptance.id.clone(),
                requirement_ids: acceptance.requirement_ids.clone(),
            }
        } else {
            Kind::Other
        };
        members.push(IssueCommitmentMemberV1 {
            id: source.id.clone(),
            kind,
        });
    }
    for source in plan_sources {
        let reference = &source.key["source_ref"];
        if source.key["kind"] != "responsibility_source" || reference["kind"] != "requirement" {
            continue;
        }
        let Some(requirement_id) = candidate
            .owned_requirements
            .iter()
            .find(|id| reference["requirement_id"] == json!(id))
        else {
            continue;
        };
        let owner_work_package_id = keelume_model::WorkPackageId::new(super::live_codec::string(
            &source.content["content"]["owner_work_package_id"],
        )?)
        .map_err(|error| invalid(error.to_string()))?;
        members.push(IssueCommitmentMemberV1 {
            id: source.id.clone(),
            kind: Kind::Requirement {
                requirement_id: requirement_id.clone(),
                owner_work_package_id,
            },
        });
    }
    members.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(members)
}

fn issue_work_package_correspondence(
    approval: Option<&WorkPackageApprovalV1>,
    before_target: Option<crate::planning::draft::IssueCommitmentTargetV1>,
    after_target: &crate::planning::draft::IssueCommitmentTargetV1,
) -> Result<Vec<crate::planning::draft::IssueCommitmentCorrespondenceV1>, Error> {
    use crate::planning::draft::{
        IssueCommitmentCorrespondenceV1, IssueCommitmentRelationV1 as Relation,
    };
    approval
        .and_then(|row| row.evolution_basis.as_ref())
        .into_iter()
        .flat_map(|basis| &basis.commitment_dispositions)
        .map(|row| {
            if before_target.is_none() && !row.before_sources.is_empty() {
                return Err(invalid(
                    "WorkPackage Issue correspondence lacks its exact Approved baseline",
                ));
            }
            Ok(IssueCommitmentCorrespondenceV1 {
                before_target: before_target.clone(),
                after_target: after_target.clone(),
                before: row.before_sources.clone(),
                after: row.after_sources.clone(),
                relation: match row.relation {
                    WorkPackageCommitmentRelationV1::Equivalent => Relation::Equivalent,
                    WorkPackageCommitmentRelationV1::Change => Relation::Change,
                    WorkPackageCommitmentRelationV1::Remove => Relation::Remove,
                    WorkPackageCommitmentRelationV1::Add => Relation::Add,
                },
            })
        })
        .collect()
}

struct IssueWorkPackageLineageV1 {
    ancestry: Vec<WorkPackageSpecRef>,
    endpoints: Vec<crate::planning::draft::IssueCommitmentSourceEndpointV1>,
    correspondence: Vec<crate::planning::draft::IssueCommitmentCorrespondenceV1>,
}

impl WorkPackageCurrentV2 {
    // Follow admitted predecessor/baseline edges; a revision number is only an
    // index into real originals, never evidence of ancestry.
    fn issue_lineage(
        &self,
        first: &WorkPackageSpecRef,
    ) -> Result<IssueWorkPackageLineageV1, Error> {
        use crate::planning::draft::{IssueCommitmentSourceEndpointV1, IssueCommitmentTargetV1};
        let track = self
            .work_packages
            .get(&first.work_package_id)
            .ok_or_else(|| invalid("WorkPackage Issue lineage has no retained WorkPackage"))?;
        let originals = track
            .originals
            .values()
            .map(|row| (row.metadata().candidate_ref.revision.get(), row.as_ref()))
            .collect::<BTreeMap<_, _>>();
        let mut pending = vec![first.clone()];
        let mut seen = BTreeSet::new();
        let mut result = IssueWorkPackageLineageV1 {
            ancestry: Vec::new(),
            endpoints: Vec::new(),
            correspondence: Vec::new(),
        };
        while let Some(reference) = pending.pop() {
            if reference.work_package_id != first.work_package_id {
                return Err(invalid(
                    "WorkPackage Issue lineage changes WorkPackage identity",
                ));
            }
            if !seen.insert(reference.revision.get()) {
                continue;
            }
            let (candidate, metadata, basis, sources, plan_basis) =
                if let Some(row) = self.record(&reference) {
                    (
                        row.candidate().clone(),
                        &row.metadata,
                        &row.participant_basis,
                        &row.sources,
                        &row.plan_basis,
                    )
                } else if let Some(original) = originals.get(&reference.revision.get()) {
                    let row = &original.record;
                    (
                        original.candidate(),
                        &row.metadata,
                        &row.participant_basis,
                        &row.sources,
                        &row.plan_basis,
                    )
                } else {
                    // A recorded predecessor is navigable even after its full
                    // endpoint is retired; no source identity is invented for it.
                    result.ancestry.push(reference);
                    continue;
                };
            if metadata.candidate_ref != reference {
                return Err(invalid("WorkPackage Issue original reference differs"));
            }
            let target = IssueCommitmentTargetV1::WorkPackageSpec {
                plan: metadata.plan_ref.clone(),
                reference: reference.clone(),
                candidate_root: basis.content_root().clone(),
            };
            result.endpoints.push(IssueCommitmentSourceEndpointV1 {
                target: target.clone(),
                sources: issue_work_package_members(
                    &candidate,
                    sources,
                    plan_basis.facts.sources()?,
                )?,
            });
            let baseline = metadata
                .correspondence
                .as_ref()
                .and_then(|row| row.baseline_approved.as_ref());
            let before_target = if metadata
                .approval_declaration
                .as_ref()
                .and_then(|row| row.evolution_basis.as_ref())
                .is_some()
            {
                baseline
                    .map(|baseline| {
                        let original = originals
                            .get(&baseline.revision.get())
                            .filter(|row| {
                                row.metadata().candidate_ref == *baseline
                                    && row.metadata().state == DeclarationState::Approved
                            })
                            .ok_or_else(|| {
                                invalid("WorkPackage Issue correspondence original is unavailable")
                            })?;
                        Ok::<_, Error>(IssueCommitmentTargetV1::WorkPackageSpec {
                            plan: original.metadata().plan_ref.clone(),
                            reference: baseline.clone(),
                            candidate_root: original
                                .record
                                .participant_basis
                                .content_root()
                                .clone(),
                        })
                    })
                    .transpose()?
            } else {
                None
            };
            let correspondence_target = if let Some(approval) = &metadata.approval {
                let declaration = metadata.approval_declaration.as_ref().ok_or_else(|| {
                    invalid("WorkPackage Issue promotion lacks its reviewed approval declaration")
                })?;
                // The owner has checked that Approved preserves this exact
                // reviewed Frozen. Keep the change endpoint on that original,
                // so a later correction remains distinguishable from promotion.
                IssueCommitmentTargetV1::WorkPackageSpec {
                    plan: metadata.plan_ref.clone(),
                    reference: approval.reviewed_frozen_ref.clone(),
                    candidate_root: declaration.reviewed_candidate_root.clone(),
                }
            } else {
                target.clone()
            };
            result
                .correspondence
                .extend(issue_work_package_correspondence(
                    metadata.approval_declaration.as_ref(),
                    before_target,
                    &correspondence_target,
                )?);
            // LIFO: visit the real immediate predecessor before the cumulative
            // baseline edge. Missing endpoints never become invented sources.
            if let Some(baseline) = baseline {
                pending.push(baseline.clone());
            }
            if let Some(approval) = &metadata.approval {
                pending.push(approval.reviewed_frozen_ref.clone());
            }
            if let Some(previous) = &metadata.previous {
                pending.push(previous.clone());
            }
            result.ancestry.push(reference);
        }
        Ok(result)
    }

    fn issue_work_package_facts(
        &self,
        planning: &crate::planning::draft::PlanningCurrentV2,
        target: crate::planning::draft::IssueCommitmentTargetV1,
        origin: crate::planning::draft::IssueCommitmentOriginV1,
        candidate: &keelume_model::WorkPackageSpecRevision,
        own_members: Vec<crate::planning::draft::IssueCommitmentMemberV1>,
        mut lineage: IssueWorkPackageLineageV1,
    ) -> Result<crate::planning::draft::IssueCommitmentFactsV1, Error> {
        use crate::planning::draft::{
            IssueCommitmentFactsV1, IssueCommitmentMemberKindV1 as Kind,
            IssueCommitmentSourceEndpointV1,
        };
        self.validate_selection(planning)?;
        let selected = self
            .selection
            .as_ref()
            .ok_or_else(|| invalid("WorkPackage Issue facts lack the actual Plan selection"))?;
        let plan = planning
            .issue_plan_commitment_facts(&selected.selected_plan)
            .map_err(|error| invalid(error.to_string()))?;
        let mut sources = own_members
            .iter()
            .filter(|member| !matches!(&member.kind, Kind::Requirement { .. } | Kind::Goal))
            .cloned()
            .collect::<Vec<_>>();
        sources.extend(
            plan.sources
                .iter()
                .filter(|member| {
                    matches!(&member.kind, Kind::Requirement { owner_work_package_id, .. }
                if owner_work_package_id == &candidate.work_package_id)
                })
                .cloned(),
        );
        let endpoint = IssueCommitmentSourceEndpointV1 {
            target: target.clone(),
            sources: own_members,
        };
        if !lineage.endpoints.contains(&endpoint) {
            lineage.endpoints.push(endpoint);
        }
        lineage.endpoints.extend(plan.source_endpoints);
        lineage.correspondence.extend(plan.correspondence);
        let reference = WorkPackageSpecRef {
            work_package_id: candidate.work_package_id.clone(),
            revision: candidate.revision,
        };
        if !lineage.ancestry.contains(&reference) {
            lineage.ancestry.insert(0, reference);
        }
        Ok(IssueCommitmentFactsV1 {
            project_id: self.project.id.clone(),
            generation_id: self.generation_id.clone(),
            planning_root: planning.root().as_digest().clone(),
            owner_root: self.root.clone(),
            target,
            origin,
            plan: selected.selected_plan.clone(),
            plan_ancestry: plan.plan_ancestry,
            work_package_ancestry: lineage.ancestry,
            sources,
            source_endpoints: lineage.endpoints,
            correspondence: lineage.correspondence,
        })
    }

    /// Resolve a caller-selected exact WorkPackage reference through the
    /// existing commitment-facts policy. No latest target is substituted.
    pub fn issue_facts_for_reference(
        &self,
        planning: &crate::planning::draft::PlanningCurrentV2,
        reference: &WorkPackageSpecRef,
    ) -> Result<Option<crate::planning::draft::IssueCommitmentFactsV1>, Error> {
        use crate::planning::draft::IssueCommitmentTargetV1;
        let target = if let Some(row) = self.record(reference) {
            Some(IssueCommitmentTargetV1::WorkPackageSpec {
                plan: row.plan_ref().clone(),
                reference: reference.clone(),
                candidate_root: row.candidate_content_root().clone(),
            })
        } else {
            self.work_packages
                .get(&reference.work_package_id)
                .and_then(|track| {
                    track
                        .originals
                        .values()
                        .find(|original| original.record.metadata.candidate_ref == *reference)
                })
                .map(|original| IssueCommitmentTargetV1::WorkPackageSpec {
                    plan: original.record.metadata.plan_ref.clone(),
                    reference: reference.clone(),
                    candidate_root: original.record.participant_basis.content_root().clone(),
                })
        };
        if let Some(target) = target {
            return self.issue_target_facts(planning, &target);
        }
        // The existing owner can expose the proposed approval endpoint of its
        // current Frozen candidate. Return it only for the caller's exact ref.
        let Some(frozen) = self
            .latest(&reference.work_package_id)
            .filter(|row| row.candidate().state == DeclarationState::Frozen)
        else {
            return Ok(None);
        };
        Ok(self.issue_approval_preparation_facts(planning, frozen.reference())?
            .filter(|facts| matches!(facts.target(), IssueCommitmentTargetV1::WorkPackageSpec { reference: actual, .. } if actual == reference)))
    }

    pub fn issue_target_facts(
        &self,
        planning: &crate::planning::draft::PlanningCurrentV2,
        target: &crate::planning::draft::IssueCommitmentTargetV1,
    ) -> Result<Option<crate::planning::draft::IssueCommitmentFactsV1>, Error> {
        use crate::planning::draft::{IssueCommitmentOriginV1, IssueCommitmentTargetV1};
        self.validate_selection(planning)?;
        let IssueCommitmentTargetV1::WorkPackageSpec {
            plan,
            reference,
            candidate_root,
        } = target
        else {
            return Ok(None);
        };
        if let Some(row) = self.record(reference).filter(|row| {
            row.candidate().state == DeclarationState::Frozen
                && row.plan_ref() == plan
                && row.candidate_content_root() == candidate_root
        }) {
            let members = issue_work_package_members(
                row.candidate(),
                &row.sources,
                row.plan_basis.facts.sources()?,
            )?;
            return self
                .issue_work_package_facts(
                    planning,
                    target.clone(),
                    IssueCommitmentOriginV1::Committed,
                    row.candidate(),
                    members,
                    self.issue_lineage(reference)?,
                )
                .map(Some);
        }
        let Some(original) = self
            .work_packages
            .get(&reference.work_package_id)
            .and_then(|track| {
                track.originals.values().find(|original| {
                    let row = &original.record;
                    row.metadata.candidate_ref == *reference
                        && row.metadata.plan_ref == *plan
                        && matches!(
                            (row.metadata.state, row.metadata.route),
                            (
                                DeclarationState::Frozen,
                                WorkPackageCandidateRouteV1::Freeze
                                    | WorkPackageCandidateRouteV1::ReviseFrozen
                            ) | (
                                DeclarationState::Approved,
                                WorkPackageCandidateRouteV1::Approve
                            )
                        )
                        && row.participant_basis.content_root() == candidate_root
                        && original.receipt.is_some()
                })
            })
        else {
            let Some(frozen) = self
                .latest(&reference.work_package_id)
                .filter(|row| row.candidate().state == DeclarationState::Frozen)
            else {
                return Ok(None);
            };
            let readiness = self.review_readiness(planning, frozen.reference())?;
            if !readiness.current_revision || !readiness.current_selection {
                return Ok(None);
            }
            return Ok(self
                .issue_approval_preparation_facts(planning, frozen.reference())?
                .filter(|facts| &facts.target == target));
        };
        let row = &original.record;
        // Frozen originals remain in the existing retained closure when an
        // approval names them, even after a later Frozen replaces `reviewed`.
        // Resolve that exact original without broadening its retention policy.
        validate_original_receipt(
            original
                .receipt
                .as_ref()
                .ok_or_else(|| invalid("WorkPackage Issue original lacks its committed receipt"))?,
            &self.generation_id,
            &row.metadata.coordinate,
        )?;
        let candidate = original.candidate();
        let members =
            issue_work_package_members(&candidate, &row.sources, row.plan_basis.facts.sources()?)?;
        self.issue_work_package_facts(
            planning,
            target.clone(),
            IssueCommitmentOriginV1::Committed,
            &candidate,
            members,
            self.issue_lineage(reference)?,
        )
        .map(Some)
    }

    pub fn issue_original_commitment_facts(
        &self,
        planning: &crate::planning::draft::PlanningCurrentV2,
        original: &WorkPackageResolvedApprovalOriginalV1,
    ) -> Result<crate::planning::draft::IssueCommitmentFactsV1, Error> {
        self.retained_approved_original(original)?;
        let record = original.record();
        let target = crate::planning::draft::IssueCommitmentTargetV1::WorkPackageSpec {
            plan: record.plan_ref().clone(),
            reference: record.reference().clone(),
            candidate_root: record.candidate_content_root().clone(),
        };
        self.issue_target_facts(planning, &target)?
            .ok_or_else(|| invalid("WorkPackage Issue facts lost the checked Approved original"))
    }

    pub fn issue_commitment_facts(
        &self,
        planning: &crate::planning::draft::PlanningCurrentV2,
        obligations: &WorkPackageEvidenceObligationsV1<'_>,
    ) -> Result<crate::planning::draft::IssueCommitmentFactsV1, Error> {
        let qualified = obligations.qualified();
        if qualified.project_id() != &self.project.id
            || qualified.generation_id() != &self.generation_id
            || qualified.work_package_root() != &self.root
            || qualified.planning_root() != planning.root().as_digest()
        {
            return Err(invalid(
                "WorkPackage Issue qualification is from another owner cut",
            ));
        }
        self.issue_original_commitment_facts(planning, obligations.original())
    }

    /// Read preview only: a changed commitment needs its actual complete
    /// approval.evolution_basis.commitment_dispositions before a gate conclusion.
    pub fn issue_approval_preparation_facts(
        &self,
        planning: &crate::planning::draft::PlanningCurrentV2,
        frozen: &WorkPackageSpecRef,
    ) -> Result<Option<crate::planning::draft::IssueCommitmentFactsV1>, Error> {
        use crate::planning::draft::{IssueCommitmentOriginV1, IssueCommitmentTargetV1};
        let row = self.record(frozen).ok_or_else(|| {
            invalid("WorkPackage Issue approval preview lacks its Frozen original")
        })?;
        let readiness = self.review_readiness(planning, frozen)?;
        if row.candidate().state != DeclarationState::Frozen
            || !readiness.current_revision
            || !readiness.current_selection
        {
            return Err(invalid(
                "WorkPackage Issue approval preview requires the current Frozen selection",
            ));
        }
        if row.evolution.as_ref().is_some_and(|evolution| {
            !evolution.commitment_delta.changed_before.is_empty()
                || !evolution.commitment_delta.changed_after.is_empty()
        }) {
            return Ok(None);
        }
        let candidate = approval_candidate(row)?;
        let reference = WorkPackageSpecRef {
            work_package_id: candidate.work_package_id.clone(),
            revision: candidate.revision,
        };
        let root = super::live_wire::content_root(
            &self.generation_id,
            &self.project.id,
            row.plan_ref(),
            WorkPackageCandidateContentV2 {
                candidate: &candidate,
                ..row.content()
            },
        )?;
        let target = IssueCommitmentTargetV1::WorkPackageSpec {
            plan: row.plan_ref().clone(),
            reference: reference.clone(),
            candidate_root: root.clone(),
        };
        let origin = IssueCommitmentOriginV1::WorkPackageApprovalPreview {
            previous_work_package_root: self.root.clone(),
            frozen: frozen.clone(),
            candidate: reference,
            candidate_root: root,
        };
        let members =
            issue_work_package_members(&candidate, &row.sources, row.plan_basis.facts.sources()?)?;
        self.issue_work_package_facts(
            planning,
            target,
            origin,
            &candidate,
            members,
            self.issue_lineage(frozen)?,
        )
        .map(Some)
    }
}

impl PreparedWorkPackageCurrentV2 {
    /// Facts from the real pure approval preparation, before artifact binding or
    /// append. This has neither a committed receipt nor an Approved state.
    pub fn issue_commitment_facts(
        &self,
        planning: &crate::planning::draft::PlanningCurrentV2,
    ) -> Result<crate::planning::draft::IssueCommitmentFactsV1, Error> {
        use crate::planning::draft::{IssueCommitmentOriginV1, IssueCommitmentTargetV1};
        if self.request.route != WorkPackageCandidateRouteV1::Approve
            || self.approval.is_none()
            || self.request.expected_work_package_root != self.previous.root
            || &self.request.expected_planning_root != planning.root().as_digest()
        {
            return Err(invalid(
                "WorkPackage Issue facts require the exact prepared approval cut",
            ));
        }
        let reference = self.request.candidate_ref();
        let root = self.participant_basis.content_root().clone();
        let target = IssueCommitmentTargetV1::WorkPackageSpec {
            plan: self.request.plan_ref.clone(),
            reference: reference.clone(),
            candidate_root: root.clone(),
        };
        let previous = self.request.previous.as_ref().ok_or_else(|| {
            invalid("prepared WorkPackage Issue facts lack the Frozen predecessor")
        })?;
        let origin = IssueCommitmentOriginV1::PreparedWorkPackageApproval {
            previous_work_package_root: self.previous.root.clone(),
            frozen: previous.clone(),
            candidate: reference,
            candidate_root: root,
        };
        let mut lineage = self.previous.issue_lineage(previous)?;
        let before_target = self
            .request
            .evolution
            .as_ref()
            .and_then(|row| row.baseline_approved.as_ref())
            .map(|baseline| {
                let original = self
                    .previous
                    .latest_approved(&baseline.work_package_id)
                    .filter(|row| row.reference() == baseline)
                    .ok_or_else(|| {
                        invalid("prepared WorkPackage Issue correspondence baseline differs")
                    })?;
                Ok::<_, Error>(IssueCommitmentTargetV1::WorkPackageSpec {
                    plan: original.metadata.plan_ref.clone(),
                    reference: baseline.clone(),
                    candidate_root: original.participant_basis.content_root().clone(),
                })
            })
            .transpose()?;
        let approval = self.request.approval.as_ref().ok_or_else(|| {
            invalid("prepared WorkPackage Issue correspondence lacks its approval declaration")
        })?;
        let correspondence_target = IssueCommitmentTargetV1::WorkPackageSpec {
            plan: self.request.plan_ref.clone(),
            reference: previous.clone(),
            candidate_root: approval.reviewed_candidate_root.clone(),
        };
        lineage
            .correspondence
            .extend(issue_work_package_correspondence(
                Some(approval),
                before_target,
                &correspondence_target,
            )?);
        let members = issue_work_package_members(
            &self.request.candidate,
            &self.sources,
            self.plan_basis.facts.sources()?,
        )?;
        self.previous.issue_work_package_facts(
            planning,
            target,
            origin,
            &self.request.candidate,
            members,
            lineage,
        )
    }
}
