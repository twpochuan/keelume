//! The single current applicability/satisfaction policy used by all consumers.
use super::EvidenceErrorV1 as Error;
use super::live::{EvidenceCurrentV1, VerificationRunV1, hash, profile};
use super::live_wire::{
    EvidenceInputBindingV1, EvidenceInputObservationV1, EvidenceTestObservationV1,
    EvidenceVerificationSelectionV1, VerificationManifestV1, invalid,
};
use crate::attempt::live::{AttemptCurrentCutV1, AttemptCurrentV2, AttemptEvidenceFactsV1};
use crate::work_package_spec::live::WorkPackageEvidenceObligationsV1;
use keelume_model::current::profile::CurrentProfile;
use keelume_model::event::OperationKey;
use keelume_model::{AttemptId, Sha256Digest, VerificationDefinition, VerificationId};
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

/// Select the live source of a fixed declared input. Candidate blob acquisition
/// remains mandatory for both roots; this classification grants no write access.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EvidenceInputRootV1 {
    Implementation,
    CanonicalMaterials,
}

pub fn input_root(path: &keelume_model::RepoRelativePath) -> Result<EvidenceInputRootV1, Error> {
    use keelume_model::materials::{MaterialKindV1 as Kind, MaterialPathClassV1 as Class};
    match crate::materials::classify_material_path(path) {
        Class::Outside if !path.as_str().split('/').any(|part| part == ".keelume") => {
            Ok(EvidenceInputRootV1::Implementation)
        }
        Class::Item(
            Kind::Draft | Kind::Work | Kind::Report | Kind::Preferences | Kind::Evidence,
        ) if !crate::materials::is_git_control_path(path) => {
            Ok(EvidenceInputRootV1::CanonicalMaterials)
        }
        _ => Err(invalid(
            "Evidence input enters a protected or non-file material namespace",
        )),
    }
}

/// The run's raw namespace is separate from command cwd and declared inputs.
pub fn require_material_raw_directory(
    path: &keelume_model::RepoRelativePath,
    reserved_name_case: keelume_model::materials::MaterialReservedNameCaseV1,
) -> Result<(), Error> {
    use keelume_model::materials::{MaterialKindV1, MaterialPathClassV1};
    if !matches!(
        crate::materials::classify_material_path(path),
        MaterialPathClassV1::Item(MaterialKindV1::Evidence)
    ) {
        return Err(invalid(
            "raw metadata destination must name a material evidence run directory",
        ));
    }
    crate::materials::require_non_git_control_path(path, reserved_name_case)
        .map_err(|error| invalid(error.to_string()))
}

pub fn require_raw_namespace_case(
    namespace_case: keelume_model::materials::MaterialReservedNameCaseV1,
    aliases_namespace: bool,
) -> Result<(), Error> {
    use keelume_model::materials::MaterialReservedNameCaseV1;
    if aliases_namespace {
        return Err(invalid(
            "raw output aliases the protected Keelume namespace",
        ));
    }
    match namespace_case {
        MaterialReservedNameCaseV1::NotRequired | MaterialReservedNameCaseV1::Sensitive => Ok(()),
        MaterialReservedNameCaseV1::Insensitive => Err(invalid(
            "raw output aliases the protected Keelume namespace",
        )),
        MaterialReservedNameCaseV1::Unknown => Err(invalid("raw output namespace case is unknown")),
        MaterialReservedNameCaseV1::NoReservedNameMatch
        | MaterialReservedNameCaseV1::ReservedNameMatch => Err(invalid(
            "raw output namespace observation has the wrong family",
        )),
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct EvidenceObligationEvaluationV1 {
    verification_id: VerificationId,
    selected_run: Option<OperationKey>,
    native_claim_sequence: Option<u64>,
    status: String,
    satisfied: bool,
    reasons: Vec<String>,
    missing_prerequisites: Vec<VerificationId>,
}
impl EvidenceObligationEvaluationV1 {
    pub fn verification_id(&self) -> &VerificationId {
        &self.verification_id
    }
    pub fn satisfied(&self) -> bool {
        self.satisfied
    }
    pub fn status(&self) -> &str {
        &self.status
    }
}
#[derive(Debug, Serialize)]
pub struct EvidenceEvaluationV1<'a> {
    schema_version: u64,
    kind: &'static str,
    evaluation_time_ms: u64,
    source_cut: AttemptCurrentCutV1,
    evidence_root: Sha256Digest,
    obligation_binding_root: Sha256Digest,
    fixed_candidate_root: Sha256Digest,
    obligations: Vec<EvidenceObligationEvaluationV1>,
    satisfied: bool,
    evaluation_root: Sha256Digest,
    #[serde(skip)]
    facts: AttemptEvidenceFactsV1<'a>,
}
impl<'a> EvidenceEvaluationV1<'a> {
    pub fn as_json(&self) -> Result<Value, Error> {
        serde_json::to_value(self).map_err(|e| invalid(e.to_string()))
    }
    pub fn root(&self) -> &Sha256Digest {
        &self.evaluation_root
    }
    pub fn satisfied(&self) -> bool {
        self.satisfied
    }
    pub fn attempt_facts(&self) -> &AttemptEvidenceFactsV1<'a> {
        &self.facts
    }
    pub fn obligations(&self) -> &[EvidenceObligationEvaluationV1] {
        &self.obligations
    }
    /// Semantic policy result without the observation clock or source cut.
    /// Chosen runs, time-dependent verdicts and all other bindings remain.
    pub fn decision_basis_root(&self) -> Result<Sha256Digest, Error> {
        retained_decision_basis_root(&self.facts.evaluation)
    }
}

/// Shared by live reading and strict retained Release-original validation.
/// This function does not grant freshness or validate a caller-made verdict.
pub(crate) fn retained_decision_basis_root(
    evaluation: &keelume_model::canonical::CanonicalPayload,
) -> Result<Sha256Digest, Error> {
    let source = evaluation
        .as_value()
        .as_object()
        .ok_or_else(|| invalid("Evidence decision basis requires an evaluation object"))?;
    const FIELDS: &[&str] = &[
        "domain",
        "source_cut",
        "evidence_root",
        "evaluation_time_ms",
        "obligation_binding_root",
        "coverage_root",
        "attempt_id",
        "record_root",
        "binding_root",
        "submission_root",
        "fixed_candidate_root",
        "manifest_digest",
        "current_inputs",
        "obligations",
        "satisfied",
    ];
    if source.len() != FIELDS.len()
        || FIELDS.iter().any(|key| !source.contains_key(*key))
        || source["domain"] != json!("keelume.evidence.evaluation.v1")
        || !source["evaluation_time_ms"].is_u64()
        || !source["source_cut"].is_object()
    {
        return Err(invalid("unsupported retained Evidence evaluation preimage"));
    }
    let mut basis = source.clone();
    basis.remove("source_cut");
    basis.remove("evaluation_time_ms");
    hash(&json!({"domain":"keelume.evidence.decision-basis.v1","evaluation":basis}))
}
pub(super) fn inputs_match(
    expected: &[EvidenceInputBindingV1],
    observed: &[EvidenceInputObservationV1],
) -> bool {
    if expected.len() != observed.len() {
        return false;
    }
    let mut map = BTreeMap::new();
    for row in observed {
        if row.error.is_some() || map.insert(&row.path, row).is_some() {
            return false;
        }
    }
    expected.iter().all(|e| {
        map.get(&e.path).is_some_and(|o| {
            o.digest.as_ref() == Some(&e.digest) && o.byte_length == Some(e.byte_length)
        })
    })
}
fn execution_result(
    run: &VerificationRunV1,
    current_inputs_match: bool,
    now: u64,
) -> Result<(String, Vec<String>), Error> {
    let mut reasons = Vec::new();
    if !current_inputs_match {
        reasons.push("current fixed-candidate inputs differ or are unobserved".into());
    }
    let Some(native) = run.native_observation() else {
        reasons.push("latest compatible native claim has no saved observation".into());
        return Ok(("unknown".into(), reasons));
    };
    if !native.process.child_reaped && native.process.termination != "spawn_failed" {
        reasons.push("native termination remains unknown".into());
        return Ok(("unknown".into(), reasons));
    }
    if !native.process.successful_exit() {
        reasons.push("native process did not complete successfully with complete capture".into());
    }
    if !inputs_match(run.manifest().read_set(), &native.read_set_before)
        || !inputs_match(run.manifest().read_set(), &native.read_set_after)
    {
        reasons.push("native before/after read set does not match the fixed manifest".into());
    }
    let Some(adapter) = run.adapter_observation() else {
        reasons.push("latest compatible run has no saved adapter observation".into());
        return Ok((
            if run.phase() == "final" {
                "unsatisfied"
            } else {
                "unknown"
            }
            .into(),
            reasons,
        ));
    };
    if !adapter.child_reaped && adapter.termination != "spawn_failed" {
        reasons.push("adapter termination remains unknown".into());
        return Ok(("unknown".into(), reasons));
    }
    if !adapter.successful_exit() {
        reasons.push("adapter process did not complete successfully with complete capture".into());
    }
    let Some(neutral) = run.neutral_observation() else {
        reasons.push("adapter did not produce one valid neutral observation".into());
        return Ok(("unsatisfied".into(), reasons));
    };
    if run.run_binding_root()?.as_ref() != Some(&neutral.run_binding_root)
        || neutral.native_stdout_digest != native.process.stdout.digest
        || neutral.native_stderr_digest != native.process.stderr.digest
    {
        reasons.push("neutral observation is bound to another run or native output".into());
    }
    for (observed, declared, source) in [
        (
            &neutral.native_version,
            &run.manifest().native().declared_version,
            "native_self_report",
        ),
        (
            &neutral.adapter_version,
            &run.manifest().adapter().declared_version,
            "adapter_self_report",
        ),
    ] {
        if observed.status != "observed"
            || observed.value.as_ref() != Some(declared)
            || observed.source != source
        {
            reasons.push(format!(
                "{source} version is missing, caller-only or differs from declaration"
            ));
        }
    }
    let start = native.process.started_unix_ms;
    let end = adapter.ended_unix_ms;
    if native.process.ended_unix_ms < start
        || adapter.started_unix_ms < native.process.ended_unix_ms
        || end < adapter.started_unix_ms
        || end > now
    {
        reasons.push(
            "process time observations are inconsistent with the fresh evaluation time".into(),
        );
    }
    if run.phase() != "final" || !run.completion_known() {
        reasons.push("run completion is not established".into());
    }
    Ok((
        if reasons.is_empty() {
            "satisfied"
        } else {
            "unsatisfied"
        }
        .into(),
        reasons,
    ))
}
// Request-local indexes borrow immutable definitions and observed tests. They
// never choose runs, grant freshness or discard repeated observations.
struct ObligationClasses<'a> {
    groups: BTreeMap<super::EvidenceClassV1, Vec<&'a VerificationId>>,
    invalid: BTreeSet<&'a VerificationId>,
}
impl<'a> ObligationClasses<'a> {
    fn new(
        definitions: &'a [VerificationDefinition],
        selected: &BTreeMap<VerificationId, &EvidenceVerificationSelectionV1>,
    ) -> Self {
        let mut groups = BTreeMap::<_, Vec<_>>::new();
        let mut invalid = BTreeSet::new();
        for definition in definitions {
            let class = selected
                .get(&definition.id)
                .filter(|selection| {
                    let valid = super::compiler::validate_class(
                        definition.tier,
                        selection.class,
                        &definition.id,
                    )
                    .is_ok();
                    if !valid {
                        invalid.insert(&definition.id);
                    }
                    valid
                })
                .map(|selection| selection.class)
                .unwrap_or_else(|| super::policy::default_class(definition.tier));
            groups.entry(class).or_default().push(&definition.id);
        }
        Self { groups, invalid }
    }
    fn prerequisites(&self, selection: &EvidenceVerificationSelectionV1) -> Vec<VerificationId> {
        let mut prerequisites = selection.prerequisites.clone();
        for (class, ids) in &self.groups {
            if super::policy::prerequisite(*class, selection.class) {
                prerequisites.extend(ids.iter().map(|id| (*id).clone()));
            }
        }
        prerequisites.sort();
        prerequisites.dedup();
        prerequisites
    }
}
struct TestOccurrences<'a> {
    first: &'a EvidenceTestObservationV1,
    repeated: bool,
}
struct RunAssessment<'a> {
    common: (String, Vec<String>),
    tests: BTreeMap<&'a VerificationId, BTreeMap<&'a str, TestOccurrences<'a>>>,
}
fn assess_run(
    run: &VerificationRunV1,
    current_inputs_match: bool,
    now: u64,
) -> Result<RunAssessment<'_>, Error> {
    let common = execution_result(run, current_inputs_match, now)?;
    let mut tests = BTreeMap::<_, BTreeMap<_, TestOccurrences<'_>>>::new();
    if common.0 != "unknown" {
        if let Some(neutral) = run.neutral_observation() {
            for test in &neutral.tests {
                tests
                    .entry(&test.verification_id)
                    .or_default()
                    .entry(test.test_id.as_str())
                    .and_modify(|seen| seen.repeated = true)
                    .or_insert(TestOccurrences {
                        first: test,
                        repeated: false,
                    });
            }
        }
    }
    Ok(RunAssessment { common, tests })
}
fn obligation_result(
    run: &VerificationRunV1,
    selection: &EvidenceVerificationSelectionV1,
    assessment: &RunAssessment<'_>,
    now: u64,
) -> (String, Vec<String>) {
    let (status, mut reasons) = assessment.common.clone();
    if status == "unknown" {
        return (status, reasons);
    }
    let (Some(native), Some(adapter), Some(_)) = (
        run.native_observation(),
        run.adapter_observation(),
        run.neutral_observation(),
    ) else {
        return (status, reasons);
    };
    let tests = assessment.tests.get(&selection.verification_id);
    for id in &selection.test_ids {
        if tests
            .and_then(|tests| tests.get(id.as_str()))
            .is_none_or(|seen| {
                seen.repeated || seen.first.termination != "passed" || seen.first.assertions == 0
            })
        {
            reasons.push(format!("test {id} lacks exactly one nonzero terminal PASS"));
        }
    }
    let required = selection
        .test_ids
        .iter()
        .map(String::as_str)
        .collect::<BTreeSet<_>>();
    if tests.is_some_and(|tests| tests.keys().any(|id| !required.contains(id))) {
        reasons.push("neutral observation includes an undeclared test in this obligation".into());
    }
    if selection
        .max_age_ms
        .is_some_and(|max| now.saturating_sub(adapter.ended_unix_ms) > max)
    {
        reasons.push("evidence has expired at this evaluation time".into());
    }
    if selection
        .resample_after_unix_ms
        .is_some_and(|minimum| native.process.started_unix_ms < minimum)
    {
        reasons.push("fixed policy requires a later sample".into());
    }
    (
        if reasons.is_empty() {
            "satisfied"
        } else {
            "unsatisfied"
        }
        .into(),
        reasons,
    )
}
fn resolve(
    id: &VerificationId,
    base: &BTreeMap<VerificationId, bool>,
    edges: &BTreeMap<VerificationId, Vec<VerificationId>>,
    visiting: &mut BTreeSet<VerificationId>,
    memo: &mut BTreeMap<VerificationId, bool>,
) -> bool {
    if let Some(result) = memo.get(id) {
        return *result;
    }
    if !base.get(id).copied().unwrap_or(false) || !visiting.insert(id.clone()) {
        return false;
    }
    let result = edges
        .get(id)
        .into_iter()
        .flatten()
        .all(|p| resolve(p, base, edges, visiting, memo));
    visiting.remove(id);
    memo.insert(id.clone(), result);
    result
}
// Compatibility is independent of capture completion and verdict. Ordering is
// the first native claim at this source cut, even when finals arrive out of order.
fn latest_compatible_runs<'a>(
    current: &'a EvidenceCurrentV1,
    attempt_id: &AttemptId,
    binding_root: &Sha256Digest,
    candidate_root: &Sha256Digest,
    submission_root: &Sha256Digest,
    manifest_digest: &Sha256Digest,
) -> BTreeMap<VerificationId, &'a VerificationRunV1> {
    let mut chosen: BTreeMap<VerificationId, &VerificationRunV1> = BTreeMap::new();
    for run in current.runs().filter(|r| {
        r.request().attempt_id == *attempt_id
            && r.request().expected_binding_root == *binding_root
            && r.request().expected_fixed_candidate_root == *candidate_root
            && r.submission_root() == submission_root
            && r.request().manifest_digest == *manifest_digest
    }) {
        for id in &run.request().selected_verification_ids {
            if chosen
                .get(id)
                .is_none_or(|old| old.native_claim_sequence() < run.native_claim_sequence())
            {
                chosen.insert(id.clone(), run);
            }
        }
    }
    chosen
}

impl EvidenceCurrentV1 {
    /// All facts belong to one acquired cut. Time is supplied by App once at the
    /// actual decision, never taken from a caller's request or an old event.
    pub fn evaluate<'a>(
        &self,
        p: &CurrentProfile,
        cut: &AttemptCurrentCutV1,
        obligations: &'a WorkPackageEvidenceObligationsV1<'a>,
        attempts: &AttemptCurrentV2,
        attempt_id: &AttemptId,
        manifest: &VerificationManifestV1,
        current_inputs: &[EvidenceInputObservationV1],
        evaluation_time_ms: u64,
    ) -> Result<EvidenceEvaluationV1<'a>, Error> {
        profile(p)?;
        let qualified = obligations.qualified();
        let attempt = attempts
            .record(attempt_id)
            .ok_or_else(|| invalid("Evidence evaluation lacks its actual Attempt"))?;
        attempts
            .require_same_approval(attempt, qualified)
            .map_err(|e| invalid(e.to_string()))?;
        let candidate = attempt
            .fixed_candidate()
            .ok_or_else(|| invalid("Evidence evaluation lacks a fixed submitted candidate"))?;
        let submission = attempt
            .submission_record()
            .ok_or_else(|| invalid("Evidence evaluation lacks its true Submit"))?;
        if attempts.root() != &cut.attempt_root
            || attempts.generation_id() != &self.generation_id
            || qualified.generation_id() != &self.generation_id
            || qualified.project_id() != &self.project.id
            || qualified.planning_root() != &cut.planning_root
            || qualified.work_package_root() != &cut.work_package_root
            || qualified.approved_ref() != attempt.work_package_spec_ref()
            || cut.sequence == 0
            || self.runs().any(|r| r.latest_sequence() > cut.sequence)
        {
            return Err(invalid(
                "Evidence evaluation inputs do not share one qualified source cut",
            ));
        }
        let selected: BTreeMap<_, _> = manifest
            .verifications()
            .iter()
            .map(|v| (v.verification_id.clone(), v))
            .collect();
        let classes = ObligationClasses::new(obligations.definitions(), &selected);
        let current_inputs_match = inputs_match(manifest.read_set(), current_inputs);
        // One compatible-run pass, then one common execution assessment per
        // selected run in this evaluation. No retained cross-operation cache.
        let chosen = latest_compatible_runs(
            self,
            attempt_id,
            attempt.binding_root(),
            candidate.root(),
            submission.root(),
            manifest.digest(),
        );
        let mut assessed: BTreeMap<OperationKey, RunAssessment<'_>> = BTreeMap::new();
        let mut rows = Vec::new();
        let mut edges = BTreeMap::new();
        // The required set is borrowed from WorkPackage. Observed tests cannot remove B.
        for definition in obligations.definitions() {
            let mut row = EvidenceObligationEvaluationV1 {
                verification_id: definition.id.clone(),
                selected_run: None,
                native_claim_sequence: None,
                status: "missing".into(),
                satisfied: false,
                reasons: Vec::new(),
                missing_prerequisites: Vec::new(),
            };
            let Some(selection) = selected.get(&definition.id).copied() else {
                row.reasons
                    .push("approved obligation has no fixed manifest mapping".into());
                rows.push(row);
                continue;
            };
            edges.insert(definition.id.clone(), classes.prerequisites(selection));
            if classes.invalid.contains(&definition.id) {
                row.status = "unsatisfied".into();
                row.reasons.push(
                    "fixed manifest class does not match the approved verification tier".into(),
                );
                rows.push(row);
                continue;
            }
            // Compatibility deliberately does not inspect verdict or capture
            // presence. A newer unknown run therefore shadows an older PASS.
            if let Some(run) = chosen.get(&definition.id).copied() {
                row.selected_run = Some(run.request().operation_key());
                row.native_claim_sequence = Some(run.native_claim_sequence());
                let key = run.request().operation_key();
                if !assessed.contains_key(&key) {
                    assessed.insert(
                        key.clone(),
                        assess_run(run, current_inputs_match, evaluation_time_ms)?,
                    );
                }
                let common = assessed
                    .get(&key)
                    .expect("run was assessed in this evaluation");
                let (status, reasons) =
                    obligation_result(run, selection, common, evaluation_time_ms);
                row.status = status;
                row.reasons = reasons;
                row.satisfied = row.status == "satisfied";
            } else {
                row.reasons.push(
                    "no compatible run for this approved obligation and intended candidate".into(),
                );
            }
            rows.push(row);
        }
        let base: BTreeMap<_, _> = rows
            .iter()
            .map(|r| (r.verification_id.clone(), r.satisfied))
            .collect();
        let mut memo = BTreeMap::new();
        for row in &rows {
            resolve(
                &row.verification_id,
                &base,
                &edges,
                &mut BTreeSet::new(),
                &mut memo,
            );
        }
        for row in &mut rows {
            row.missing_prerequisites = edges
                .get(&row.verification_id)
                .into_iter()
                .flatten()
                .filter(|id| !memo.get(*id).copied().unwrap_or(false))
                .cloned()
                .collect();
            if !row.missing_prerequisites.is_empty() {
                row.satisfied = false;
                if row.status == "satisfied" {
                    row.status = "unsatisfied".into();
                }
                row.reasons
                    .push("required prerequisite evidence is not satisfied".into());
            }
        }
        let satisfied = !rows.is_empty() && rows.iter().all(|r| r.satisfied);
        let evaluation = keelume_model::canonical::CanonicalPayload::from_value(
            json!({"domain":"keelume.evidence.evaluation.v1","source_cut":cut,"evidence_root":self.root,
            "evaluation_time_ms":evaluation_time_ms,"obligation_binding_root":obligations.binding_root(),"coverage_root":obligations.coverage_root(),
            "attempt_id":attempt_id,"record_root":attempt.root(),"binding_root":attempt.binding_root(),"submission_root":submission.root(),
            "fixed_candidate_root":candidate.root(),"manifest_digest":manifest.digest(),"current_inputs":current_inputs,"obligations":rows,"satisfied":satisfied}),
        ).map_err(|e| invalid(e.to_string()))?;
        let evaluation_root = super::live_wire::digest(evaluation.as_bytes())?;
        // The manifest original already belongs to the retained Evidence run.
        // Review keeps its digest and the actual observation, not another copy.
        let replay_observation = keelume_model::canonical::CanonicalPayload::from_value(json!({
            "schema_version":1,"kind":"evidence_review_observation",
            "manifest_digest":manifest.digest(),"current_inputs":current_inputs,
            "evaluation_time_ms":evaluation_time_ms
        }))
        .map_err(|e| invalid(e.to_string()))?;
        let facts = AttemptEvidenceFactsV1 {
            cut: cut.clone(),
            evidence_root: self.root.clone(),
            evaluation_time_ms,
            obligations,
            attempt_id: attempt_id.clone(),
            record_root: attempt.root().clone(),
            binding_root: attempt.binding_root().clone(),
            submission_root: submission.root().clone(),
            fixed_candidate_root: candidate.root().clone(),
            satisfied,
            evaluation_root: evaluation_root.clone(),
            manifest_digest: manifest.digest().clone(),
            evaluation,
            replay_observation,
        };
        Ok(EvidenceEvaluationV1 {
            schema_version: 1,
            kind: "evidence_evaluation",
            evaluation_time_ms,
            source_cut: cut.clone(),
            evidence_root: self.root.clone(),
            obligation_binding_root: obligations.binding_root().clone(),
            fixed_candidate_root: candidate.root().clone(),
            obligations: rows,
            satisfied,
            evaluation_root,
            facts,
        })
    }
}

impl EvidenceCurrentV1 {
    /// Original-prefix replay only. The retained observation is never a fresh
    /// live-review permit. The manifest comes from an actual retained run,
    /// and the normal single evaluation policy recomputes the entire result.
    pub fn evaluate_review_replay<'a>(
        &self,
        p: &CurrentProfile,
        cut: &AttemptCurrentCutV1,
        obligations: &'a WorkPackageEvidenceObligationsV1<'a>,
        attempts: &AttemptCurrentV2,
        attempt_id: &AttemptId,
        observation: &keelume_model::canonical::CanonicalPayload,
    ) -> Result<EvidenceEvaluationV1<'a>, Error> {
        let v = observation.as_value();
        let fields = v
            .as_object()
            .ok_or_else(|| invalid("Review observation is not an object"))?;
        let names = [
            "schema_version",
            "kind",
            "manifest_digest",
            "current_inputs",
            "evaluation_time_ms",
        ];
        if fields.len() != names.len()
            || names.iter().any(|name| !fields.contains_key(*name))
            || v["schema_version"] != json!(1)
            || v["kind"] != json!("evidence_review_observation")
        {
            return Err(invalid("unsupported retained Review observation"));
        }
        let manifest_digest = Sha256Digest::new(
            v["manifest_digest"]
                .as_str()
                .ok_or_else(|| invalid("Review manifest digest is absent"))?,
        )
        .map_err(|e| invalid(e.to_string()))?;
        let time = v["evaluation_time_ms"]
            .as_u64()
            .ok_or_else(|| invalid("Review evaluation time is absent"))?;
        let inputs: Vec<EvidenceInputObservationV1> =
            serde_json::from_value(v["current_inputs"].clone())
                .map_err(|e| invalid(e.to_string()))?;
        let attempt = attempts
            .record(attempt_id)
            .ok_or_else(|| invalid("Review replay Attempt is absent"))?;
        let submission = attempt
            .submission_record()
            .ok_or_else(|| invalid("Review replay Submit is absent"))?;
        let candidate = attempt
            .fixed_candidate()
            .ok_or_else(|| invalid("Review replay candidate is absent"))?;
        let manifest = self
            .runs()
            .find(|run| {
                run.request().attempt_id == *attempt_id
                    && run.request().expected_binding_root == *attempt.binding_root()
                    && run.request().expected_fixed_candidate_root == *candidate.root()
                    && run.submission_root() == submission.root()
                    && run.manifest().digest() == &manifest_digest
                    && run.latest_sequence() <= cut.sequence
            })
            .map(|run| run.manifest())
            .ok_or_else(|| invalid("accepted Review lacks its retained original manifest/run"))?;
        self.evaluate(
            p,
            cut,
            obligations,
            attempts,
            attempt_id,
            manifest,
            &inputs,
            time,
        )
    }
}

#[cfg(test)]
use super::live::{ContentMap, ManifestReads, Phase, PhaseData, capture, value};
#[cfg(test)]
use super::live_wire::{
    EvidenceLaunchObservationV1, EvidenceNativeObservationV1, EvidenceProcessObservationV1,
    VerificationResultV1, VerificationRunRequestV1,
};
#[cfg(test)]
use keelume_model::current::CurrentContentV1;
#[cfg(test)]
use keelume_model::{GenerationId, Project};

#[cfg(test)]
fn selection_test_d(n: u8) -> Sha256Digest {
    Sha256Digest::new(format!("sha256:{}", format!("{n:02x}").repeat(32))).unwrap()
}

// Literal, owner-local policy inputs. append_phase checks the real phase
// links and retained bytes; this is not WorkPackage/Attempt claim admission, a
// process run, or a substitute for the App controlled-run witnesses.
#[cfg(test)]
fn selection_test_manifest(native_version: &str) -> VerificationManifestV1 {
    let command = |version: &str| {
        json!({
            "executable":"/fixture/tool","argv":[],"cwd":".","environment":{},
            "executable_digest":selection_test_d(20),"declared_version":version
        })
    };
    let limits = json!({"max_stdout_bytes":1024,"max_stderr_bytes":1024,
        "timeout_ms":100,"termination_grace_ms":10,"drain_timeout_ms":10});
    VerificationManifestV1::from_json(
        &serde_json::to_vec(&json!({
            "protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
            "kind":"controlled_verification_manifest",
            "native":command(native_version),"adapter":command("adapter-1"),
            "native_limits":limits,"adapter_limits":limits,
            "read_set":[{"path":"src/fixture.rs","digest":selection_test_d(21),"byte_length":1}],
            "verifications":[{"verification_id":"V-A","test_ids":["native-A"],
                "class":"targeted","max_age_ms":null,"resample_after_unix_ms":null,
                "prerequisites":[]}]
        }))
        .unwrap(),
    )
    .unwrap()
}

#[cfg(test)]
fn selection_test_append(
    current: &mut EvidenceCurrentV1,
    phase: Phase,
    mut contents: Vec<CurrentContentV1>,
) {
    let content = capture(value(&phase).unwrap()).unwrap();
    contents.push(content.clone());
    current
        .append_phase(
            phase,
            content,
            &ContentMap::verified(&contents),
            &mut ManifestReads::default(),
        )
        .unwrap();
}

#[cfg(test)]
fn selection_test_claim(
    current: &mut EvidenceCurrentV1,
    manifest: &VerificationManifestV1,
    sequence: u64,
    operation: u8,
) -> OperationKey {
    let cut = json!({"sequence":sequence - 1,"event_digest":selection_test_d(2),
        "planning_root":selection_test_d(3),"work_package_root":selection_test_d(4),"attempt_root":selection_test_d(5),"finding_root":selection_test_d(6)});
    let request = VerificationRunRequestV1::from_value(json!({
        "protocol":keelume_model::NG_PROTOCOL,"schema_version":1,"kind":"evidence_run",
        "generation_id":current.generation_id(),"project_id":current.project().id,
        "operation_epoch":1,"operation_id":selection_test_d(operation),"actor_reference":"fixture-worker",
        "attempt_id":"A1","expected":cut,"expected_evidence_root":current.root(),
        "expected_record_root":selection_test_d(7),"expected_binding_root":selection_test_d(8),
        "expected_fixed_candidate_root":selection_test_d(9),"manifest_path":"fixture.json",
        "manifest_digest":manifest.digest(),"selected_verification_ids":["V-A"]
    })).unwrap();
    let key = request.operation_key();
    let request_content = capture(value(&request).unwrap()).unwrap();
    let manifest_content = capture(json!({"schema_version":1,
        "kind":"evidence_manifest_source",
        "source":std::str::from_utf8(manifest.source_bytes()).unwrap()}))
    .unwrap();
    let launch = EvidenceLaunchObservationV1 {
        executable: manifest.native().executable.clone(),
        argv: vec![],
        // The manifest cwd is relative; prepared launches retain its absolute resolution.
        cwd: "/fixture".into(),
        environment: BTreeMap::new(),
        executable_digest: selection_test_d(20),
        pid: None,
        spawn_error: None,
    };
    selection_test_append(
        current,
        Phase {
            schema_version: 1,
            kind: "evidence_phase".into(),
            operation: key.clone(),
            sequence,
            previous_phase: None,
            data: PhaseData::NativeClaim {
                request: request_content.reference().clone(),
                manifest: manifest_content.reference().clone(),
                admission_root: selection_test_d(22),
                admission_cut: cut,
                submission_root: selection_test_d(10),
                obligation_binding_root: selection_test_d(11),
                candidate_commit: "1".repeat(40),
                launch,
                launch_binding_root: selection_test_d(23),
            },
        },
        vec![request_content, manifest_content],
    );
    key
}

#[cfg(test)]
fn selection_test_complete(
    current: &mut EvidenceCurrentV1,
    key: &OperationKey,
    adapter_sequence: u64,
    passed: bool,
) {
    let stream = json!({"bytes_observed":0,"bytes_retained":0,"eof":true,
        "capture_error":null,"limit_exceeded":false,
        "digest":super::live_wire::digest(b"").unwrap(),"digest_scope":"complete"});
    let process = |role: &str, start: u64, exit: i32| {
        let value = json!({"schema_version":1,"kind":"evidence_process_observation","role":role,
            "launch":{"executable":"/fixture/tool","argv":[],"cwd":"/fixture","environment":{},
                "executable_digest":selection_test_d(20),"pid":1,"spawn_error":null},
            "started_unix_ms":start,"ended_unix_ms":start + 1,"elapsed_ms":1,
            "termination":"exited","exit_code":exit,"signal":null,"child_reaped":true,
            "termination_error":null,"stdin_complete":true,"stdout":stream,"stderr":stream});
        let process: EvidenceProcessObservationV1 = serde_json::from_value(value).unwrap();
        process.validate().unwrap();
        process
    };
    let observed = vec![EvidenceInputObservationV1 {
        path: "src/fixture.rs".into(),
        digest: Some(selection_test_d(21)),
        byte_length: Some(1),
        error: None,
    }];
    let native = EvidenceNativeObservationV1 {
        process: process("native", 100, if passed { 0 } else { 7 }),
        read_set_before: observed.clone(),
        read_set_after: observed,
    };
    let run = current.run(key).unwrap();
    let binding = VerificationRunV1::binding_for(run.claim_root(), &native).unwrap();
    let mut launch = process("adapter", 102, 0).launch;
    launch.pid = None;
    let phase = Phase {
        schema_version: 1,
        kind: "evidence_phase".into(),
        operation: key.clone(),
        sequence: adapter_sequence,
        previous_phase: Some(run.latest_phase_root().clone()),
        data: PhaseData::AdapterClaim {
            admission_root: selection_test_d(24),
            admission_cut: json!({"sequence":adapter_sequence - 1,"event_digest":selection_test_d(2),
                "planning_root":selection_test_d(3),"work_package_root":selection_test_d(4),"attempt_root":selection_test_d(5),"finding_root":selection_test_d(6)}),
            native,
            launch,
            launch_binding_root: selection_test_d(25),
        },
    };
    selection_test_append(current, phase, vec![]);
    let run = current.run(key).unwrap();
    let native = run.native_observation().unwrap();
    let neutral = VerificationResultV1::from_json(&serde_json::to_vec(&json!({
        "protocol":keelume_model::NG_PROTOCOL,"schema_version":1,"kind":"neutral_evidence_observation",
        "run_binding_root":binding,"native_stdout_digest":native.process.stdout.digest,
        "native_stderr_digest":native.process.stderr.digest,
        "native_version":{"status":"observed","value":run.manifest().native().declared_version,
            "source":"native_self_report"},
        "adapter_version":{"status":"observed","value":"adapter-1","source":"adapter_self_report"},
        "tests":[{"verification_id":"V-A","test_id":"native-A",
            "termination":if passed {"passed"} else {"failed"},"assertions":1}],
        "limitations":["Literal policy-core observation; no process was launched"]
    })).unwrap()).unwrap();
    let final_phase = Phase {
        schema_version: 1,
        kind: "evidence_phase".into(),
        operation: key.clone(),
        sequence: adapter_sequence + 1,
        previous_phase: Some(run.latest_phase_root().clone()),
        data: PhaseData::Final {
            native: None,
            adapter: Some(process("adapter", 102, 0)),
            neutral: Some(neutral),
            neutral_error: None,
            reason: "fixture captured".into(),
        },
    };
    selection_test_append(current, final_phase, vec![]);
}

#[cfg(test)]
fn selection_test_empty() -> EvidenceCurrentV1 {
    let project =
        Project::from_json_v1(br#"{"schema_version":1,"id":"P","name":"Policy fixture"}"#).unwrap();
    EvidenceCurrentV1::empty(
        &CurrentProfile::product(),
        project,
        GenerationId::new(selection_test_d(1).as_str()).unwrap(),
    )
    .unwrap()
}

#[cfg(test)]
#[test]
fn newer_claim_failure_wins_when_older_pass_final_arrives_last() {
    let manifest = selection_test_manifest("native-1");
    let mut current = selection_test_empty();
    let older = selection_test_claim(&mut current, &manifest, 2, 30);
    let newer = selection_test_claim(&mut current, &manifest, 3, 31);
    selection_test_complete(&mut current, &newer, 4, false);
    selection_test_complete(&mut current, &older, 6, true);
    let a = current.run(&older).unwrap();
    let b = current.run(&newer).unwrap();
    assert!(a.native_claim_sequence() < b.native_claim_sequence());
    assert!(a.latest_sequence() > b.latest_sequence());
    assert_eq!(a.phase(), "final");
    assert_eq!(b.phase(), "final");
    let selection = &manifest.verifications()[0];
    let old_result = assess_run(a, true, 200).unwrap();
    assert_eq!(
        obligation_result(a, selection, &old_result, 200).0,
        "satisfied"
    );

    let selected = latest_compatible_runs(
        &current,
        &AttemptId::new("A1").unwrap(),
        &selection_test_d(8),
        &selection_test_d(9),
        &selection_test_d(10),
        manifest.digest(),
    );
    assert_eq!(selected.len(), 1);
    let actual = selected.get(&selection.verification_id).unwrap();
    assert_eq!(actual.request().operation_key(), newer);
    assert_eq!(actual.native_claim_sequence(), 3);
    let result = assess_run(actual, true, 200).unwrap();
    assert_eq!(
        obligation_result(actual, selection, &result, 200).0,
        "unsatisfied"
    );
}

#[cfg(test)]
#[test]
fn newer_same_scope_unknown_shadows_pass_but_incompatible_manifest_does_not() {
    let manifest = selection_test_manifest("native-1");
    let mut current = selection_test_empty();
    let older = selection_test_claim(&mut current, &manifest, 2, 30);
    let unknown = selection_test_claim(&mut current, &manifest, 3, 31);
    selection_test_complete(&mut current, &older, 6, true);
    let old = current.run(&older).unwrap();
    let selection = &manifest.verifications()[0];
    let old_result = assess_run(old, true, 200).unwrap();
    assert_eq!(
        obligation_result(old, selection, &old_result, 200).0,
        "satisfied"
    );
    let new = current.run(&unknown).unwrap();
    assert_eq!(new.request().manifest_digest, old.request().manifest_digest);
    assert_eq!(
        new.request().expected_binding_root,
        old.request().expected_binding_root
    );
    assert_eq!(
        new.request().expected_fixed_candidate_root,
        old.request().expected_fixed_candidate_root
    );
    assert_eq!(new.submission_root(), old.submission_root());
    assert!(new.native_observation().is_none());
    assert!(new.pending());

    for add_incompatible in [false, true] {
        if add_incompatible {
            // Actual command-version/manifest difference, not the absence
            // of capture, makes this still-later claim incompatible.
            let different = selection_test_manifest("native-2");
            assert_ne!(different.digest(), manifest.digest());
            selection_test_claim(&mut current, &different, 8, 32);
        }
        let selected = latest_compatible_runs(
            &current,
            &AttemptId::new("A1").unwrap(),
            &selection_test_d(8),
            &selection_test_d(9),
            &selection_test_d(10),
            manifest.digest(),
        );
        assert_eq!(selected.len(), 1);
        let actual = selected.get(&selection.verification_id).unwrap();
        assert_eq!(actual.request().operation_key(), unknown);
        assert_eq!(actual.native_claim_sequence(), 3);
        let result = assess_run(actual, true, 200).unwrap();
        assert_eq!(
            obligation_result(actual, selection, &result, 200).0,
            "unknown"
        );
    }
}

#[cfg(test)]
#[test]
fn obligation_class_groups_preserve_missing_invalid_and_explicit_prerequisites() {
    use super::EvidenceClassV1 as Class;
    use keelume_model::{ValidatedText, VerificationTier as Tier};
    let definitions = [
        ("V-A", Tier::Targeted),
        ("V-B", Tier::Targeted),
        ("V-C", Tier::Regression),
        ("V-D", Tier::Runtime),
        ("V-E", Tier::Runtime),
    ]
    .into_iter()
    .map(|(id, tier)| VerificationDefinition {
        id: VerificationId::new(id).unwrap(),
        acceptance_ids: vec![],
        tier,
        procedure: ValidatedText::new("literal policy witness").unwrap(),
    })
    .collect::<Vec<_>>();
    let selections = [
        ("V-A", Class::Targeted),
        ("V-C", Class::Packaging),
        ("V-D", Class::Runtime),
        ("V-E", Class::Packaging),
    ]
    .into_iter()
    .map(|(id, class)| EvidenceVerificationSelectionV1 {
        verification_id: VerificationId::new(id).unwrap(),
        test_ids: vec!["one".into()],
        class,
        max_age_ms: None,
        resample_after_unix_ms: None,
        prerequisites: if id == "V-D" {
            vec![
                VerificationId::new("V-A").unwrap(),
                VerificationId::new("V-X").unwrap(),
            ]
        } else {
            vec![]
        },
    })
    .collect::<Vec<_>>();
    let selected = selections
        .iter()
        .map(|selection| (selection.verification_id.clone(), selection))
        .collect();
    let classes = ObligationClasses::new(&definitions, &selected);
    assert_eq!(
        classes.invalid.iter().copied().collect::<Vec<_>>(),
        vec![&definitions[2].id]
    );
    // No missing mapping may erase B from another obligation's prerequisites.
    let ids = |selection: &EvidenceVerificationSelectionV1| {
        classes
            .prerequisites(selection)
            .into_iter()
            .map(|id| id.as_str().to_owned())
            .collect::<Vec<_>>()
    };
    assert!(ids(&selections[0]).is_empty());
    // An invalid target retains its existing edges and remains independently invalid.
    assert_eq!(ids(&selections[1]), ["V-A", "V-B", "V-C", "V-D"]);
    assert_eq!(ids(&selections[2]), ["V-A", "V-B", "V-C", "V-X"]);
    assert_eq!(ids(&selections[3]), ["V-A", "V-B", "V-C", "V-D"]);
}

#[cfg(test)]
#[test]
fn indexed_test_observations_preserve_duplicates_scope_and_reason_order() {
    use std::sync::Arc;
    let manifest = selection_test_manifest("native-1");
    let mut current = selection_test_empty();
    let key = selection_test_claim(&mut current, &manifest, 2, 30);
    selection_test_complete(&mut current, &key, 3, true);
    let mut run = current.run(&key).unwrap().clone();
    let phase = Arc::make_mut(&mut run.phases.last_mut().unwrap().0);
    let PhaseData::Final {
        neutral: Some(neutral),
        ..
    } = &mut phase.data
    else {
        panic!("fixture must have its final neutral observation")
    };
    let passed = neutral.tests[0].clone();
    let mut foreign = passed.clone();
    foreign.verification_id = VerificationId::new("V-B").unwrap();
    foreign.test_id = "foreign".into();
    neutral.tests.push(foreign);
    let selection = &manifest.verifications()[0];
    assert_eq!(
        obligation_result(&run, selection, &assess_run(&run, true, 200).unwrap(), 200),
        ("satisfied".into(), vec![])
    );
    let phase = Arc::make_mut(&mut run.phases.last_mut().unwrap().0);
    let PhaseData::Final {
        neutral: Some(neutral),
        ..
    } = &mut phase.data
    else {
        unreachable!()
    };
    neutral.tests.push(passed.clone());
    neutral.tests.push(passed.clone());
    let mut extra = passed.clone();
    extra.test_id = "extra".into();
    neutral.tests.push(extra);
    let mut zero = passed;
    zero.test_id = "zero".into();
    zero.assertions = 0;
    neutral.tests.push(zero);
    let mut selection = selection.clone();
    selection.test_ids = vec!["missing".into(), "native-A".into(), "zero".into()];
    selection.max_age_ms = Some(50);
    selection.resample_after_unix_ms = Some(101);
    assert_eq!(
        obligation_result(&run, &selection, &assess_run(&run, true, 200).unwrap(), 200),
        (
            "unsatisfied".into(),
            vec![
                "test missing lacks exactly one nonzero terminal PASS".into(),
                "test native-A lacks exactly one nonzero terminal PASS".into(),
                "test zero lacks exactly one nonzero terminal PASS".into(),
                "neutral observation includes an undeclared test in this obligation".into(),
                "evidence has expired at this evaluation time".into(),
                "fixed policy requires a later sample".into(),
            ]
        )
    );
}

#[cfg(test)]
#[test]
fn restore_shares_only_identical_manifest_originals_and_fresh_keeps_typed_input() {
    use std::sync::Arc;
    let manifest = selection_test_manifest("native-1");
    let different = selection_test_manifest("native-2");
    let mut current = selection_test_empty();
    let first = selection_test_claim(&mut current, &manifest, 2, 30);
    let second = selection_test_claim(&mut current, &manifest, 3, 31);
    let third = selection_test_claim(&mut current, &different, 4, 32);
    let (state, contents) = current.owner_state_with_contents().unwrap();
    assert_eq!(current.owner_state().unwrap(), state);
    let restore = |originals: &[CurrentContentV1]| {
        EvidenceCurrentV1::from_owner_state(
            &CurrentProfile::product(),
            current.project(),
            current.generation_id(),
            4,
            &state,
            originals,
        )
    };
    let restored = restore(&contents).unwrap();
    assert_eq!(restored.root(), current.root());
    assert_eq!(restored.owner_state().unwrap(), state);
    assert!(Arc::ptr_eq(
        &restored.run(&first).unwrap().manifest,
        &restored.run(&second).unwrap().manifest,
    ));
    assert!(!Arc::ptr_eq(
        &restored.run(&first).unwrap().manifest,
        &restored.run(&third).unwrap().manifest,
    ));
    let first_run = current.run(&first).unwrap();
    let missing = contents
        .iter()
        .filter(|content| content.reference() != first_run.manifest_content.reference())
        .cloned()
        .collect::<Vec<_>>();
    assert!(restore(&missing).is_err());
    assert!(ManifestReads::generated(&first_run.manifest_content, &different).is_err());
    let mut manifests = ManifestReads::generated(&first_run.manifest_content, &manifest).unwrap();
    let mut fresh = selection_test_empty();
    fresh
        .append_phase(
            (*first_run.phases[0].0).clone(),
            first_run.phases[0].1.clone(),
            &ContentMap::verified(&contents),
            &mut manifests,
        )
        .unwrap();
    assert!(std::ptr::eq(
        fresh.run(&first).unwrap().manifest().verifications(),
        manifest.verifications(),
    ));
    // A typed hit does not replace the second claim's content or request checks.
    let second_run = current.run(&second).unwrap();
    let missing = [
        second_run.request_content.clone(),
        second_run.phases[0].1.clone(),
    ];
    assert!(
        fresh
            .append_phase(
                (*second_run.phases[0].0).clone(),
                second_run.phases[0].1.clone(),
                &ContentMap::verified(&missing),
                &mut manifests,
            )
            .is_err()
    );
    let mut wrong_request = second_run.request().clone();
    wrong_request.manifest_digest = different.digest().clone();
    let wrong_content = capture(value(&wrong_request).unwrap()).unwrap();
    let mut wrong_phase = (*second_run.phases[0].0).clone();
    let PhaseData::NativeClaim { request, .. } = &mut wrong_phase.data else {
        unreachable!()
    };
    *request = wrong_content.reference().clone();
    let phase_content = capture(value(&wrong_phase).unwrap()).unwrap();
    let originals = [
        wrong_content,
        second_run.manifest_content.clone(),
        phase_content.clone(),
    ];
    assert!(
        fresh
            .append_phase(
                wrong_phase,
                phase_content,
                &ContentMap::verified(&originals),
                &mut manifests,
            )
            .is_err()
    );
}
