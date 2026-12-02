//! Strict current Release originals. No legacy request or authority fallback.
use super::ReleaseErrorV1 as Error;
use super::live::*;
use keelume_model::canonical::{CanonicalPayload, ContentRefV1};
use keelume_model::current::profile::{CurrentOwner, CurrentProfile};
use keelume_model::current::{CurrentContentV1, OwnerRoot, OwnerState};
use keelume_model::{
    AttemptId, DeclaredRef, GenerationId, GitCommitId, OperationEpoch, PlanRef, ProjectId,
    RepoRelativePath, Sha256Digest, ValidatedText, WorkPackageId, WorkPackageSpecRef,
};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

pub(super) fn object<'a>(v: &'a Value, names: &[&str]) -> Result<&'a Map<String, Value>, Error> {
    let o = v
        .as_object()
        .ok_or_else(|| invalid("Release value is not an object"))?;
    if o.len() != names.len() || names.iter().any(|n| !o.contains_key(*n)) {
        return Err(invalid("unknown or missing current Release field"));
    }
    Ok(o)
}
pub(super) fn array(v: &Value) -> Result<&[Value], Error> {
    v.as_array()
        .map(Vec::as_slice)
        .ok_or_else(|| invalid("Release array required"))
}
fn string(v: &Value) -> Result<&str, Error> {
    v.as_str().ok_or_else(|| invalid("Release text required"))
}
fn number(v: &Value) -> Result<u64, Error> {
    v.as_u64()
        .ok_or_else(|| invalid("Release unsigned integer required"))
}
fn boolean(v: &Value) -> Result<bool, Error> {
    v.as_bool()
        .ok_or_else(|| invalid("Release boolean required"))
}
fn digest(v: &Value) -> Result<Sha256Digest, Error> {
    checked(Sha256Digest::new(string(v)?))
}
fn declared(v: &Value) -> Result<DeclaredRef, Error> {
    checked(DeclaredRef::new(string(v)?))
}
fn text(v: &Value) -> Result<ValidatedText, Error> {
    checked(ValidatedText::new(string(v)?))
}
fn plan(v: &Value) -> Result<PlanRef, Error> {
    checked(PlanRef::from_json_v1(&checked(
        keelume_model::canonicalize_json_value_v1(v),
    )?))
}
fn specification(v: &Value) -> Result<WorkPackageSpecRef, Error> {
    checked(WorkPackageSpecRef::from_json_v1(&checked(
        keelume_model::canonicalize_json_value_v1(v),
    )?))
}
fn nullable_digest(v: &Value) -> Result<Option<Sha256Digest>, Error> {
    if v.is_null() {
        Ok(None)
    } else {
        digest(v).map(Some)
    }
}
fn header(o: &Map<String, Value>, kind: &str) -> Result<(), Error> {
    let version = match kind {
        "release_reconcile" | "release_current_snapshot" => 2,
        _ => 1,
    };
    if o["protocol"] != json!(keelume_model::NG_PROTOCOL)
        || o["schema_version"] != json!(version)
        || o["kind"] != json!(kind)
    {
        return Err(invalid("unsupported current Release protocol/version/kind"));
    }
    Ok(())
}
fn declared_set(v: &Value) -> Result<Vec<DeclaredRef>, Error> {
    let rows = array(v)?
        .iter()
        .map(declared)
        .collect::<Result<Vec<_>, _>>()?;
    if !rows.windows(2).all(|p| p[0] < p[1]) {
        return Err(invalid(
            "Release declared references are not sorted and unique",
        ));
    }
    Ok(rows)
}
pub(super) fn cut(v: &Value) -> Result<ReleaseCurrentCutV1, Error> {
    let o = object(v, &["sequence", "event_digest", "owner_roots"])?;
    let mut roots = Vec::new();
    for v in array(&o["owner_roots"])? {
        let o = object(v, &["owner", "root"])?;
        let owner = match string(&o["owner"])? {
            "bootstrap" => CurrentOwner::Bootstrap,
            "planning" => CurrentOwner::Planning,
            "review" => CurrentOwner::Review,
            "work_package" => CurrentOwner::WorkPackage,
            "attempt" => CurrentOwner::Attempt,
            "finding" => CurrentOwner::Finding,
            "evidence" => CurrentOwner::Evidence,
            "release" => CurrentOwner::Release,
            _ => return Err(invalid("unknown Release cut owner")),
        };
        roots.push(OwnerRoot {
            owner,
            root: digest(&o["root"])?,
        });
    }
    ReleaseCurrentCutV1::from_roots(
        &CurrentProfile::product(),
        number(&o["sequence"])?,
        digest(&o["event_digest"])?,
        &roots,
    )
}
pub(super) fn review(v: &Value) -> Result<ReleaseReviewConfirmationV1, Error> {
    let o = object(
        v,
        &[
            "protocol",
            "schema_version",
            "kind",
            "project_id",
            "generation_id",
            "reviewer_reference",
            "release_basis_root",
            "observed_snapshot_root",
            "statement",
        ],
    )?;
    header(o, "release_review_confirmation")?;
    Ok(ReleaseReviewConfirmationV1 {
        protocol: keelume_model::NG_PROTOCOL.into(),
        schema_version: 1,
        kind: "release_review_confirmation".into(),
        project_id: checked(ProjectId::new(string(&o["project_id"])?))?,
        generation_id: checked(GenerationId::new(string(&o["generation_id"])?))?,
        reviewer_reference: declared(&o["reviewer_reference"])?,
        release_basis_root: digest(&o["release_basis_root"])?,
        observed_snapshot_root: digest(&o["observed_snapshot_root"])?,
        statement: text(&o["statement"])?,
    })
}
fn human(v: &Value) -> Result<ReleaseHumanApprovalV1, Error> {
    let o = object(
        v,
        &[
            "protocol",
            "schema_version",
            "kind",
            "project_id",
            "generation_id",
            "issuer_reference",
            "release_basis_root",
            "observed_snapshot_root",
            "review_confirmation_root",
            "statement",
            "source_reference",
            "original_text",
        ],
    )?;
    header(o, "human_release_approval")?;
    let original_text = string(&o["original_text"])?.to_owned();
    if original_text.trim().is_empty() {
        return Err(invalid(
            "human approval requires its complete original text",
        ));
    }
    Ok(ReleaseHumanApprovalV1 {
        protocol: keelume_model::NG_PROTOCOL.into(),
        schema_version: 1,
        kind: "human_release_approval".into(),
        project_id: checked(ProjectId::new(string(&o["project_id"])?))?,
        generation_id: checked(GenerationId::new(string(&o["generation_id"])?))?,
        issuer_reference: declared(&o["issuer_reference"])?,
        release_basis_root: digest(&o["release_basis_root"])?,
        observed_snapshot_root: digest(&o["observed_snapshot_root"])?,
        review_confirmation_root: digest(&o["review_confirmation_root"])?,
        statement: text(&o["statement"])?,
        source_reference: text(&o["source_reference"])?,
        original_text,
    })
}
pub(super) fn request(v: &Value) -> Result<ReleaseReconcileRequestV1, Error> {
    let o = object(
        v,
        &[
            "protocol",
            "schema_version",
            "kind",
            "project_id",
            "generation_id",
            "operation_epoch",
            "operation_id",
            "actor_reference",
            "expected",
            "release_basis_root",
            "observed_snapshots",
            "review",
            "human_approval",
        ],
    )?;
    header(o, "release_reconcile")?;
    let originals = array(&o["observed_snapshots"])?;
    if !(1..=2).contains(&originals.len()) {
        return Err(invalid(
            "Release requires one or two observed snapshot originals",
        ));
    }
    let observed_snapshots = originals
        .iter()
        .map(|value| snapshot(payload(value.clone())?))
        .collect::<Result<Vec<_>, Error>>()?;
    let request = ReleaseReconcileRequestV1 {
        protocol: keelume_model::NG_PROTOCOL.into(),
        schema_version: 2,
        kind: "release_reconcile".into(),
        project_id: checked(ProjectId::new(string(&o["project_id"])?))?,
        generation_id: checked(GenerationId::new(string(&o["generation_id"])?))?,
        operation_epoch: checked(OperationEpoch::new(number(&o["operation_epoch"])?))?,
        operation_id: digest(&o["operation_id"])?,
        actor_reference: declared(&o["actor_reference"])?,
        expected: cut(&o["expected"])?,
        release_basis_root: digest(&o["release_basis_root"])?,
        observed_snapshots,
        review: review(&o["review"])?,
        human_approval: human(&o["human_approval"])?,
    };
    validate_observed_snapshots(&request)?;
    Ok(request)
}

pub(super) fn evidence_observations(v: &Value) -> Result<Vec<ReleaseEvidenceObservationV1>, Error> {
    let observations = object(
        &v["observations"],
        &["work_package_applicability", "evidence"],
    )?;
    array(&observations["evidence"])?
        .iter()
        .map(|v| {
            let o = object(
                v,
                &[
                    "work_package_id",
                    "attempt_id",
                    "evaluation",
                    "observation",
                    "evaluation_root",
                ],
            )?;
            Ok(ReleaseEvidenceObservationV1 {
                work_package_id: checked(WorkPackageId::new(string(&o["work_package_id"])?))?,
                attempt_id: checked(AttemptId::new(string(&o["attempt_id"])?))?,
                evaluation: checked(CanonicalPayload::from_value(o["evaluation"].clone()))?,
                observation: checked(CanonicalPayload::from_value(o["observation"].clone()))?,
                evaluation_root: digest(&o["evaluation_root"])?,
            })
        })
        .collect()
}
pub(super) fn snapshot(payload: Arc<CanonicalPayload>) -> Result<ReleaseCurrentSnapshotV1, Error> {
    let o = object(
        payload.as_value(),
        &[
            "protocol",
            "schema_version",
            "kind",
            "project_id",
            "generation_id",
            "cut",
            "evaluation_time_ms",
            "basis",
            "release_basis_root",
            "observations",
            "snapshot_root",
        ],
    )?;
    header(o, "release_current_snapshot")?;
    let project_id = checked(ProjectId::new(string(&o["project_id"])?))?;
    let generation_id = checked(GenerationId::new(string(&o["generation_id"])?))?;
    let cut = cut(&o["cut"])?;
    let time = number(&o["evaluation_time_ms"])?;
    let b = object(
        &o["basis"],
        &[
            "selected_plan",
            "selection_occurrence_root",
            "plan_approval",
            "work_packages",
            "requirements",
            "finding_facts",
            "finding_release_allowed",
            "issue_gate",
            "production_references",
            "pass_reviewers",
            "ready",
        ],
    )?;
    let plan_ref = plan(&b["selected_plan"])?;
    digest(&b["selection_occurrence_root"])?;
    let approval = object(
        &b["plan_approval"],
        &["reference", "artifact", "coordinate", "candidate_root"],
    )?;
    if plan(&approval["reference"])? != plan_ref {
        return Err(invalid("Release Plan proof differs"));
    }
    checked(keelume_model::artifact::ArtifactRef::from_json(&checked(
        keelume_model::canonicalize_json_value_v1(&approval["artifact"]),
    )?))?;
    digest(&approval["candidate_root"])?;
    let mut work_package_ids = BTreeSet::new();
    let mut approved_refs = Vec::new();
    let mut production = BTreeSet::new();
    let mut reviewers = BTreeSet::new();
    let mut accepted = BTreeMap::new();
    let mut work_packages_ready = true;
    let work_packages = array(&b["work_packages"])?;
    if work_packages.is_empty() {
        return Err(invalid("Release snapshot omits its WorkPackage inventory"));
    }
    for value in work_packages {
        let row = object(
            value,
            &[
                "work_package_id",
                "qualification",
                "accepted",
                "evidence_decision_basis_root",
                "verifications",
                "ready",
                "block_reasons",
            ],
        )?;
        let id = checked(WorkPackageId::new(string(&row["work_package_id"])?))?;
        if !work_package_ids.insert(id.clone()) {
            return Err(invalid("Release snapshot repeats a WorkPackage"));
        }
        let reasons = array(&row["block_reasons"])?;
        for r in reasons {
            string(r)?;
        }
        let ready = boolean(&row["ready"])?;
        if ready != reasons.is_empty() {
            return Err(invalid(
                "Release WorkPackage result differs from its recorded reasons",
            ));
        }
        work_packages_ready &= ready;
        let evidence_basis = nullable_digest(&row["evidence_decision_basis_root"])?;
        if !row["qualification"].is_null() {
            let q = object(
                &row["qualification"],
                &[
                    "approved_ref",
                    "qualification_root",
                    "selection_occurrence_root",
                    "approval_coordinate",
                    "artifact",
                ],
            )?;
            let approved_ref = specification(&q["approved_ref"])?;
            if approved_ref.work_package_id != id {
                return Err(invalid("Release WorkPackage approval subject differs"));
            }
            approved_refs.push(approved_ref);
            digest(&q["qualification_root"])?;
            digest(&q["selection_occurrence_root"])?;
        }
        if !row["accepted"].is_null() {
            let a = object(
                &row["accepted"],
                &[
                    "attempt_id",
                    "record_root",
                    "binding_root",
                    "submission_root",
                    "candidate_root",
                    "candidate_commit",
                    "participant_basis_root",
                    "review_root",
                    "pass_reviewer",
                    "production_references",
                    "selector",
                ],
            )?;
            let attempt = checked(AttemptId::new(string(&a["attempt_id"])?))?;
            for n in [
                "record_root",
                "binding_root",
                "submission_root",
                "candidate_root",
                "participant_basis_root",
                "review_root",
            ] {
                digest(&a[n])?;
            }
            checked(GitCommitId::new(string(&a["candidate_commit"])?))?;
            reviewers.insert(declared(&a["pass_reviewer"])?);
            production.extend(declared_set(&a["production_references"])?);
            let selector = object(&a["selector"], &["manifest_path", "manifest_digest"])?;
            checked(RepoRelativePath::new(string(&selector["manifest_path"])?))?;
            digest(&selector["manifest_digest"])?;
            accepted.insert(id.clone(), (attempt, a, evidence_basis.clone()));
        } else if evidence_basis.is_some() || ready {
            return Err(invalid(
                "Release row claims Evidence/readiness without Accepted",
            ));
        }
        let mut ids = BTreeSet::new();
        for v in array(&row["verifications"])? {
            let v = object(v, &["verification_id", "status", "satisfied"])?;
            if !ids.insert(checked(keelume_model::VerificationId::new(string(
                &v["verification_id"],
            )?))?) {
                return Err(invalid("Release verification is duplicated"));
            }
            string(&v["status"])?;
            boolean(&v["satisfied"])?;
        }
        if ready && (row["qualification"].is_null() || evidence_basis.is_none() || ids.is_empty()) {
            return Err(invalid(
                "ready Release row lacks a complete approval/Evidence result",
            ));
        }
    }
    let requirements = array(&b["requirements"])?;
    if requirements.is_empty() {
        return Err(invalid("Release snapshot omits its requirements"));
    }
    let mut requirement_ids = BTreeSet::new();
    let mut requirements_ready = true;
    for v in requirements {
        let r = object(
            v,
            &["requirement", "acceptance_ids", "verification_ids", "ready"],
        )?;
        let req = object(
            &r["requirement"],
            &["id", "title", "kind", "owner_work_package_id"],
        )?;
        let id = checked(keelume_model::RequirementId::new(string(&req["id"])?))?;
        if !requirement_ids.insert(id)
            || !work_package_ids.contains(&checked(WorkPackageId::new(string(
                &req["owner_work_package_id"],
            )?))?)
        {
            return Err(invalid(
                "Release requirement owner is absent or requirement duplicated",
            ));
        }
        text(&req["title"])?;
        string(&req["kind"])?;
        let ac = array(&r["acceptance_ids"])?;
        let vs = array(&r["verification_ids"])?;
        for a in ac {
            checked(keelume_model::AcceptanceId::new(string(a)?))?;
        }
        for id in vs {
            checked(keelume_model::VerificationId::new(string(id)?))?;
        }
        let ready = boolean(&r["ready"])?;
        requirements_ready &= ready;
        if ready && (ac.is_empty() || vs.is_empty()) {
            return Err(invalid(
                "ready Release requirement lacks its exact coverage mapping",
            ));
        }
    }
    let production_references = declared_set(&b["production_references"])?;
    let pass_reviewers = declared_set(&b["pass_reviewers"])?;
    if production_references != production.into_iter().collect::<Vec<_>>()
        || pass_reviewers != reviewers.into_iter().collect::<Vec<_>>()
    {
        return Err(invalid(
            "Release exclusion union differs from its Accepted sources",
        ));
    }
    let issues =
        checked(crate::planning::draft::IssueGateOutcomeV1::from_retained_value(&b["issue_gate"]))?;
    if issues.project_id() != &project_id
        || issues.generation_id() != &generation_id
        || issues.planning_root() != root_of(&cut.owner_roots, CurrentOwner::Planning)?
        || issues.target_plan_ref() != &plan_ref
        || !matches!(issues.target(), crate::planning::draft::IssueGateTargetV1::Release { plan, work_packages }
            if plan == &plan_ref && work_packages.iter().eq(approved_refs.iter()))
    {
        return Err(invalid(
            "Release Issue conclusion differs from its exact original cut",
        ));
    }
    let ready = boolean(&b["ready"])?;
    if ready
        != (work_packages_ready
            && requirements_ready
            && boolean(&b["finding_release_allowed"])?
            && issues.is_clear())
    {
        return Err(invalid(
            "Release readiness differs from its recorded owner conclusions",
        ));
    }
    let evidence = evidence_observations(payload.as_value())?;
    if evidence.len() != accepted.len() {
        return Err(invalid(
            "Release snapshot omits an Accepted Evidence observation",
        ));
    }
    let mut seen = BTreeSet::new();
    for e in &evidence {
        if !seen.insert(e.work_package_id.clone()) {
            return Err(invalid("Release Evidence observation is duplicated"));
        }
        let (attempt, a, basis) = accepted
            .get(&e.work_package_id)
            .ok_or_else(|| invalid("Release Evidence has no Accepted source"))?;
        let evaluation = e.evaluation.as_value();
        if &e.attempt_id != attempt
            || hash(evaluation)? != e.evaluation_root
            || evaluation["attempt_id"] != json!(attempt)
            || evaluation["record_root"] != a["record_root"]
            || evaluation["binding_root"] != a["binding_root"]
            || evaluation["submission_root"] != a["submission_root"]
            || evaluation["fixed_candidate_root"] != a["candidate_root"]
            || evaluation["manifest_digest"] != a["selector"]["manifest_digest"]
            || evaluation["evaluation_time_ms"] != json!(time)
            || evaluation["source_cut"]
                != json!(checked(
                    crate::attempt::live::AttemptCurrentCutV1::from_roots(
                        &CurrentProfile::product(),
                        cut.sequence,
                        cut.event_digest.clone(),
                        &cut.owner_roots
                    )
                )?)
            || evaluation["evidence_root"]
                != json!(root_of(&cut.owner_roots, CurrentOwner::Evidence)?)
            || Some(checked(
                crate::evidence::live_policy::retained_decision_basis_root(&e.evaluation),
            )?) != *basis
        {
            return Err(invalid(
                "Release retained Evidence differs from its original assessment/source",
            ));
        }
        let observation = e.observation.as_value();
        if observation["manifest_digest"] != evaluation["manifest_digest"]
            || observation["current_inputs"] != evaluation["current_inputs"]
            || observation["evaluation_time_ms"] != evaluation["evaluation_time_ms"]
            || observation["kind"] != json!("evidence_review_observation")
            || observation["schema_version"] != json!(1)
        {
            return Err(invalid("Release retained replay observation differs"));
        }
    }
    let basis_root = digest(&o["release_basis_root"])?;
    if basis_root
        != hash(
            &json!({"domain":"keelume.release.basis.v2","project_id":project_id,"generation_id":generation_id,"basis":o["basis"]}),
        )?
    {
        return Err(invalid("Release semantic basis root differs"));
    }
    let snapshot_root = digest(&o["snapshot_root"])?;
    let mut preimage = payload.as_value().clone();
    preimage
        .as_object_mut()
        .expect("checked snapshot")
        .remove("snapshot_root");
    if snapshot_root != hash(&json!({"domain":"keelume.release.snapshot.v2","snapshot":preimage}))?
    {
        return Err(invalid("Release snapshot root differs"));
    }
    Ok(ReleaseCurrentSnapshotV1 {
        payload,
        cut,
        project_id,
        generation_id,
        plan_ref,
        evaluation_time_ms: time,
        basis_root,
        snapshot_root,
        ready,
        production_references,
        pass_reviewers,
    })
}

pub(super) struct Contents<'a> {
    by_digest: BTreeMap<Sha256Digest, &'a CurrentContentV1>,
}
impl<'a> Contents<'a> {
    pub(super) fn new(contents: &'a [CurrentContentV1]) -> Result<Self, Error> {
        let mut by_digest = BTreeMap::<Sha256Digest, &CurrentContentV1>::new();
        for c in contents {
            if c.reference().byte_length() != c.payload().as_bytes().len() as u64
                || c.reference().digest().as_str()
                    != format!("sha256:{:x}", Sha256::digest(c.payload().as_bytes()))
            {
                return Err(invalid("Release content digest/length differs"));
            }
            if by_digest
                .insert(c.reference().digest().clone(), c)
                .is_some_and(|old| old.reference() != c.reference() || old.payload() != c.payload())
            {
                return Err(invalid("Release content descriptor conflict"));
            }
        }
        Ok(Self { by_digest })
    }
    fn get(&self, r: &ContentRefV1) -> Result<&'a CurrentContentV1, Error> {
        let c = self
            .by_digest
            .get(r.digest())
            .copied()
            .ok_or_else(|| invalid("necessary Release content is missing"))?;
        if c.reference() != r {
            return Err(invalid("Release content descriptor differs"));
        }
        Ok(c)
    }
}
pub(super) fn record_references(v: &Value) -> Result<Vec<ContentRefV1>, Error> {
    let o = object(
        v,
        &[
            "sequence",
            "previous_release_root",
            "request",
            "snapshot",
            "record_root",
        ],
    )?;
    Ok(vec![
        checked(ContentRefV1::from_value(o["request"].clone()))?,
        checked(ContentRefV1::from_value(o["snapshot"].clone()))?,
    ])
}
pub(super) fn record(v: &Value, contents: &Contents<'_>) -> Result<ReleaseCurrentRecordV1, Error> {
    let refs = record_references(v)?;
    let o = v.as_object().expect("checked descriptor");
    let request_content = contents.get(&refs[0])?.clone();
    let snapshot_content = contents.get(&refs[1])?.clone();
    let r = ReleaseCurrentRecordV1 {
        request: Arc::new(request(request_content.payload().as_value())?),
        snapshot: Arc::new(snapshot(snapshot_content.shared_payload())?),
        sequence: number(&o["sequence"])?,
        previous_root: digest(&o["previous_release_root"])?,
        record_root: digest(&o["record_root"])?,
        request_content,
        snapshot_content,
    };
    validate_record(&r)?;
    Ok(r)
}
pub(super) fn base(state: &OwnerState) -> Result<&Map<String, Value>, Error> {
    if state.owner != CurrentOwner::Release || state.state_version != 2 {
        return Err(invalid("unsupported Release owner state"));
    }
    let o = object(
        state.payload.as_value(),
        &[
            "schema_version",
            "kind",
            "project_id",
            "generation_id",
            "records",
        ],
    )?;
    if o["schema_version"] != json!(2) || o["kind"] != json!("release_current") {
        return Err(invalid("unsupported Release base kind/version"));
    }
    Ok(o)
}
