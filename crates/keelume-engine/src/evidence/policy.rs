use std::collections::BTreeMap;

use crate::work_package_spec::WorkPackageSpecSemanticRevisionV1;
use keelume_model::declaration::DeclarationPayload;
use keelume_model::{
    AcceptanceCriterion, AttemptId, DeclarationState, EvidenceResult, GitCommitId, Sha256Digest,
    VerificationDefinition, VerificationId, VerificationTier, WorkPackageId, WorkPackageSpecRef,
};

use super::{
    EvidenceClassV1, EvidenceErrorCodeV1, EvidenceErrorObjectV1, EvidenceErrorV1,
    EvidenceHermeticityV1, EvidencePlanBlockReasonV1, EvidencePrerequisiteEdgeV1,
    EvidenceRecordSummaryV1, EvidenceReuseDecisionV1, EvidenceReuseReasonV1, EvidenceReuseStatusV1,
    EvidenceStatsV1, EvidenceVerificationPlanV1, EvidenceVerificationStepStateV1,
    EvidenceVerificationStepV1, EvidenceWorkPackageFactsV1, checked_inc, roots,
};

// All authority and input acquisition happens in query before this decision boundary.
#[allow(clippy::too_many_arguments)]
pub(super) fn select_candidate(
    verification_id: &VerificationId,
    records: &[(u64, EvidenceRecordSummaryV1)],
    work_package_id: &WorkPackageId,
    obligation_root: &Sha256Digest,
    policy_root: &Sha256Digest,
    read_set_root: &Sha256Digest,
    environment_root: &Sha256Digest,
    toolchain_root: &Sha256Digest,
    stats: &mut EvidenceStatsV1,
) -> Result<EvidenceReuseDecisionV1, EvidenceErrorV1> {
    let mut candidates = records
        .iter()
        .filter(|(_, record)| &record.verification_id == verification_id)
        .collect::<Vec<_>>();
    candidates.sort_by_key(|(sequence, _)| *sequence);
    if candidates.is_empty() {
        return fresh(verification_id, EvidenceReuseReasonV1::Missing);
    }
    let pass = candidates
        .iter()
        .rev()
        .filter(|(_, record)| record.result == EvidenceResult::Pass)
        .copied()
        .collect::<Vec<_>>();
    if pass.is_empty() {
        return fresh(verification_id, EvidenceReuseReasonV1::Result);
    }
    let mut first_reason = None;
    for (_, record) in pass {
        stats.reuse_candidates_seen = checked_inc(stats.reuse_candidates_seen)?;
        let reason = compare_candidate(
            record,
            work_package_id,
            obligation_root,
            policy_root,
            read_set_root,
            environment_root,
            toolchain_root,
            stats,
        )?;
        if let Some(reason) = reason {
            first_reason.get_or_insert(reason);
        } else {
            let mut decision = EvidenceReuseDecisionV1 {
                schema_version: 1,
                verification_id: verification_id.clone(),
                status: EvidenceReuseStatusV1::Reusable,
                reason: EvidenceReuseReasonV1::CompatibleHermeticPass,
                record_root: Some(record.record_root.clone()),
                decision_root: Sha256Digest::zero(),
            };
            decision.decision_root = roots::decision(&decision)?;
            return Ok(decision);
        }
    }
    fresh(
        verification_id,
        first_reason.unwrap_or(EvidenceReuseReasonV1::Definition),
    )
}

#[allow(clippy::too_many_arguments)]
fn compare_candidate(
    manifest: &EvidenceRecordSummaryV1,
    work_package_id: &WorkPackageId,
    obligation_root: &Sha256Digest,
    policy_root: &Sha256Digest,
    read_set_root: &Sha256Digest,
    environment_root: &Sha256Digest,
    toolchain_root: &Sha256Digest,
    stats: &mut EvidenceStatsV1,
) -> Result<Option<EvidenceReuseReasonV1>, EvidenceErrorV1> {
    stats.reuse_field_comparisons = checked_inc(stats.reuse_field_comparisons)?;
    if manifest.hermeticity != EvidenceHermeticityV1::Hermetic
        || !manifest.external_input_roots.is_empty()
    {
        return Ok(Some(EvidenceReuseReasonV1::NonHermetic));
    }
    stats.reuse_field_comparisons = checked_inc(stats.reuse_field_comparisons)?;
    if &manifest.work_package_id != work_package_id || &manifest.obligation_root != obligation_root
    {
        return Ok(Some(EvidenceReuseReasonV1::Definition));
    }
    stats.reuse_field_comparisons = checked_inc(stats.reuse_field_comparisons)?;
    if &manifest.policy_root != policy_root {
        return Ok(Some(EvidenceReuseReasonV1::Policy));
    }
    stats.reuse_field_comparisons = checked_inc(stats.reuse_field_comparisons)?;
    if &manifest.read_set_root != read_set_root {
        return Ok(Some(EvidenceReuseReasonV1::InputClosure));
    }
    stats.reuse_field_comparisons = checked_inc(stats.reuse_field_comparisons)?;
    if &manifest.environment_root != environment_root {
        return Ok(Some(EvidenceReuseReasonV1::Environment));
    }
    stats.reuse_field_comparisons = checked_inc(stats.reuse_field_comparisons)?;
    if &manifest.toolchain_root != toolchain_root {
        return Ok(Some(EvidenceReuseReasonV1::Toolchain));
    }
    Ok(None)
}

pub(super) fn fresh(
    verification_id: &VerificationId,
    reason: EvidenceReuseReasonV1,
) -> Result<EvidenceReuseDecisionV1, EvidenceErrorV1> {
    let mut decision = EvidenceReuseDecisionV1 {
        schema_version: 1,
        verification_id: verification_id.clone(),
        status: EvidenceReuseStatusV1::FreshRequired,
        reason,
        record_root: None,
        decision_root: Sha256Digest::zero(),
    };
    decision.decision_root = roots::decision(&decision)?;
    Ok(decision)
}

pub(super) fn default_class(tier: VerificationTier) -> EvidenceClassV1 {
    match tier {
        VerificationTier::Targeted => EvidenceClassV1::Targeted,
        VerificationTier::Regression => EvidenceClassV1::Regression,
        VerificationTier::Runtime => EvidenceClassV1::Runtime,
    }
}

pub(super) fn prerequisite(from: EvidenceClassV1, to: EvidenceClassV1) -> bool {
    matches!(
        (from, to),
        (
            EvidenceClassV1::Structural | EvidenceClassV1::Targeted,
            EvidenceClassV1::Regression | EvidenceClassV1::Runtime | EvidenceClassV1::Packaging
        ) | (
            EvidenceClassV1::Regression,
            EvidenceClassV1::Runtime | EvidenceClassV1::Packaging
        ) | (EvidenceClassV1::Runtime, EvidenceClassV1::Packaging)
    )
}

// Owner-private read gate: checked before reading the WorkPackageSpec artifact.
pub(super) fn query_binding<'a>(
    work_package_id: &WorkPackageId,
    attempt_id: &AttemptId,
    facts: EvidenceWorkPackageFactsV1<'a>,
) -> Result<(&'a WorkPackageSpecSemanticRevisionV1, &'a GitCommitId), EvidenceErrorV1> {
    if facts.attempt_project_id != facts.work_package_spec_project_id {
        return Err(upstream());
    }
    let record = facts.attempt.ok_or_else(|| attempt_not_fixed(attempt_id))?;
    let attempt = record.attempt();
    if !matches!(
        attempt.state,
        keelume_model::AttemptState::ReviewPending | keelume_model::AttemptState::Accepted
    ) || attempt.work_package_spec.work_package_id != *work_package_id
        || &attempt.id != attempt_id
        || &attempt.project_id != facts.attempt_project_id
    {
        return Err(attempt_not_fixed(attempt_id));
    }
    let fixed = record
        .fixed_diff()
        .as_ref()
        .ok_or_else(|| attempt_not_fixed(attempt_id))?;
    let implementation_commit = attempt
        .implementation_commit
        .as_ref()
        .ok_or_else(|| attempt_not_fixed(attempt_id))?;
    if fixed.implementation_commit() != implementation_commit
        || fixed.work_package_spec_ref() != &attempt.work_package_spec
        || record.fixed_diff_root().as_ref() != Some(fixed.root())
    {
        return Err(attempt_not_fixed(attempt_id));
    }
    let revision = facts.work_package_spec.ok_or_else(upstream)?;
    let spec_record = revision.record();
    if spec_record.state() != DeclarationState::Approved
        || spec_record.work_package_spec_ref() != &attempt.work_package_spec
        || revision.project_id() != facts.work_package_spec_project_id
        || !revision.is_latest_approved()
    {
        return Err(upstream());
    }
    Ok((revision, implementation_commit))
}

pub(super) struct QuerySpecification {
    pub(super) definitions: Vec<VerificationDefinition>,
    pub(super) acceptance: Vec<AcceptanceCriterion>,
    pub(super) semantic_witness_roots: BTreeMap<VerificationId, Vec<Sha256Digest>>,
    pub(super) plan_dependencies:
        BTreeMap<VerificationId, crate::work_package_spec::VerificationPlanDependencyV1>,
}

// Payload and witness eligibility must precede environment acquisition.
pub(super) fn query_specification(
    payload: DeclarationPayload,
    revision: &WorkPackageSpecSemanticRevisionV1,
) -> Result<QuerySpecification, EvidenceErrorV1> {
    let DeclarationPayload::WorkPackageSpec(work_package_spec) = payload else {
        return Err(upstream());
    };
    let semantic_witness_roots = revision.roots().clone();
    Ok(QuerySpecification {
        definitions: work_package_spec.verifications,
        acceptance: work_package_spec.acceptance,
        semantic_witness_roots,
        plan_dependencies: revision.plan_dependencies().clone(),
    })
}

// The query loop supplies one decision for each class entry.
pub(super) fn assemble_plan(
    work_package_id: &WorkPackageId,
    work_package_spec_ref: WorkPackageSpecRef,
    classes: &BTreeMap<VerificationId, EvidenceClassV1>,
    decisions: &BTreeMap<VerificationId, EvidenceReuseDecisionV1>,
    mut stats: EvidenceStatsV1,
) -> Result<EvidenceVerificationPlanV1, EvidenceErrorV1> {
    let mut ordered_ids = classes.keys().cloned().collect::<Vec<_>>();
    ordered_ids.sort_by(|left, right| {
        (classes[left].rank(), left.as_str().as_bytes())
            .cmp(&(classes[right].rank(), right.as_str().as_bytes()))
    });
    let mut edges = Vec::new();
    for from in &ordered_ids {
        for to in &ordered_ids {
            if prerequisite(classes[from], classes[to]) {
                stats.prerequisite_edges_emitted = checked_inc(stats.prerequisite_edges_emitted)?;
                edges.push(EvidencePrerequisiteEdgeV1 {
                    from: from.clone(),
                    to: to.clone(),
                });
            }
        }
    }
    edges.sort_by(|left, right| {
        (
            left.from().as_str().as_bytes(),
            left.to().as_str().as_bytes(),
        )
            .cmp(&(
                right.from().as_str().as_bytes(),
                right.to().as_str().as_bytes(),
            ))
    });
    let mut steps = Vec::new();
    for verification_id in &ordered_ids {
        let mut blockers = edges
            .iter()
            .filter(|edge| edge.to() == verification_id)
            .filter_map(|edge| {
                let decision = &decisions[edge.from()];
                (decision.status() != EvidenceReuseStatusV1::Reusable).then(|| edge.from().clone())
            })
            .collect::<Vec<_>>();
        blockers.sort_by(|left, right| left.as_str().as_bytes().cmp(right.as_str().as_bytes()));
        blockers.dedup();
        let decision = &decisions[verification_id];
        let state = if blockers.is_empty() {
            match decision.status() {
                EvidenceReuseStatusV1::Reusable => {
                    let record_root =
                        decision.record_root().as_ref().cloned().ok_or_else(|| {
                            EvidenceErrorV1::store(EvidenceErrorCodeV1::InvalidEvent)
                        })?;
                    EvidenceVerificationStepStateV1::Reusable { record_root }
                }
                EvidenceReuseStatusV1::FreshRequired => {
                    EvidenceVerificationStepStateV1::FreshRequired {
                        reason: decision.reason(),
                    }
                }
            }
        } else {
            EvidenceVerificationStepStateV1::Blocked {
                reason: EvidencePlanBlockReasonV1::PrerequisiteUnsatisfied,
                blocker_step_ids: blockers,
            }
        };
        stats.plan_steps_emitted = checked_inc(stats.plan_steps_emitted)?;
        steps.push(EvidenceVerificationStepV1 {
            verification_id: verification_id.clone(),
            class: classes[verification_id],
            state,
        });
    }
    let mut plan = EvidenceVerificationPlanV1 {
        schema_version: 1,
        work_package_id: work_package_id.clone(),
        work_package_spec_ref,
        steps,
        prerequisite_edges: edges,
        plan_root: Sha256Digest::zero(),
        stats,
    };
    plan.plan_root = roots::plan(&plan)?;
    plan.stats.finish()?;
    Ok(plan)
}

fn upstream() -> EvidenceErrorV1 {
    EvidenceErrorV1::store(EvidenceErrorCodeV1::UpstreamError)
}

fn attempt_not_fixed(attempt_id: &AttemptId) -> EvidenceErrorV1 {
    EvidenceErrorV1::new(
        EvidenceErrorCodeV1::AttemptNotFixed,
        Some(EvidenceErrorObjectV1::Attempt(
            attempt_id.as_str().to_owned(),
        )),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evidence::EvidenceErrorCodeV1;
    use keelume_model::{EvidenceId, GitCommitId, ProjectId, Revision, WorkPackageSpecRef};

    fn manifest() -> EvidenceRecordSummaryV1 {
        let root = Sha256Digest::zero();
        let work_package_id = WorkPackageId::new("T-1").unwrap();
        EvidenceRecordSummaryV1 {
            schema_version: None,
            dependency_basis: None,
            evidence_id: EvidenceId::new("E-1").unwrap(),
            attempt_id: AttemptId::new("A-1").unwrap(),
            fixed_diff_root: root.clone(),
            manifest_root: root.clone(),
            project_id: ProjectId::new("P-1").unwrap(),
            work_package_id: work_package_id.clone(),
            verification_id: VerificationId::new("V-1").unwrap(),
            class: EvidenceClassV1::Targeted,
            work_package_spec_ref: WorkPackageSpecRef {
                work_package_id,
                revision: Revision::new(1).unwrap(),
            },
            work_package_spec_artifact_raw_digest: root.clone(),
            work_package_spec_semantic_digest: root.clone(),
            obligation_root: root.clone(),
            semantic_witness_roots: vec![],
            procedure_digest: root.clone(),
            implementation_commit: GitCommitId::new("1".repeat(40)).unwrap(),
            read_entries: vec![],
            read_set_root: root.clone(),
            external_input_roots: vec![],
            environment_root: root.clone(),
            toolchain_root: root.clone(),
            policy_root: root.clone(),
            hermeticity: EvidenceHermeticityV1::Hermetic,
            result: EvidenceResult::Pass,
            record_root: root,
        }
    }

    #[test]
    fn descriptor_dependency_dispatch_preserves_legacy_absence() {
        use super::super::model::PlanDependencyBasisV1;
        use crate::work_package_spec::VerificationPlanDependencyV1::Known;
        use keelume_model::canonical::CanonicalPayload;
        let legacy = manifest();
        let bytes = legacy.encode_payload().unwrap();
        assert_eq!(
            EvidenceRecordSummaryV1::decode_payload(&bytes)
                .unwrap()
                .encode_payload()
                .unwrap(),
            bytes
        );
        let legacy_json = serde_json::to_value(&legacy).unwrap();
        assert!(legacy_json.get("schema_version").is_none());
        assert!(legacy_json.get("dependency_basis").is_none());
        let mut modern = legacy.clone();
        modern.schema_version = Some(2);
        modern.dependency_basis =
            PlanDependencyBasisV1::from_projection(&Known(roots::digest(b"dependencies")));
        assert_eq!(
            EvidenceRecordSummaryV1::decode_payload(&modern.encode_payload().unwrap()).unwrap(),
            modern
        );
        let decode = |value: serde_json::Value| {
            EvidenceRecordSummaryV1::decode_payload(
                &CanonicalPayload::new(keelume_model::canonicalize_json_value_v1(&value).unwrap())
                    .unwrap(),
            )
        };
        for (version, basis) in [
            (None, Some(serde_json::Value::Null)),
            (
                None,
                Some(serde_json::to_value(&modern.dependency_basis).unwrap()),
            ),
            (Some(serde_json::json!(1)), None),
            (Some(serde_json::Value::Null), None),
            (Some(serde_json::json!(2)), None),
            (Some(serde_json::json!(2)), Some(serde_json::Value::Null)),
            (
                Some(serde_json::json!(3)),
                Some(serde_json::to_value(&modern.dependency_basis).unwrap()),
            ),
            (
                Some(serde_json::json!(2)),
                Some(serde_json::json!({"schema_version":2,"root":Sha256Digest::zero()})),
            ),
        ] {
            let mut value = legacy_json.clone();
            if let Some(version) = version {
                value["schema_version"] = version;
            }
            if let Some(basis) = basis {
                value["dependency_basis"] = basis;
            }
            assert!(decode(value).is_err());
        }
    }

    #[test]
    fn compatibility_precedence_and_checked_comparison_counts() {
        use EvidenceReuseReasonV1::*;
        let root = Sha256Digest::zero();
        let changed = Sha256Digest::new(format!("sha256:{}", "1".repeat(64))).unwrap();
        let work_package_id = WorkPackageId::new("T-1").unwrap();
        // Each suffix has simultaneous mismatches: only the first applicable reason wins.
        for (first_mismatch, expected, comparisons) in [
            (0, Some(NonHermetic), 1),
            (1, Some(Definition), 2),
            (2, Some(Policy), 3),
            (3, Some(InputClosure), 4),
            (4, Some(Environment), 5),
            (5, Some(Toolchain), 6),
            (6, None, 6),
        ] {
            let mut candidate = manifest();
            if first_mismatch == 0 {
                candidate.hermeticity = EvidenceHermeticityV1::NonHermetic;
            }
            for (index, field) in [
                &mut candidate.obligation_root,
                &mut candidate.policy_root,
                &mut candidate.read_set_root,
                &mut candidate.environment_root,
                &mut candidate.toolchain_root,
            ]
            .into_iter()
            .enumerate()
            {
                if index + 1 >= first_mismatch {
                    *field = changed.clone();
                }
            }
            let mut stats = EvidenceStatsV1::default();
            assert_eq!(
                compare_candidate(
                    &candidate,
                    &work_package_id,
                    &root,
                    &root,
                    &root,
                    &root,
                    &root,
                    &mut stats
                )
                .unwrap(),
                expected
            );
            assert_eq!(stats.reuse_field_comparisons, comparisons);
        }
        // External inputs independently disqualify a nominally hermetic manifest, even
        // with a work_package mismatch. The checked counter fails before either decision.
        let mut candidate = manifest();
        candidate.external_input_roots.push(changed);
        candidate.work_package_id = WorkPackageId::new("T-2").unwrap();
        let mut stats = EvidenceStatsV1::default();
        assert_eq!(
            compare_candidate(
                &candidate,
                &work_package_id,
                &root,
                &root,
                &root,
                &root,
                &root,
                &mut stats
            )
            .unwrap(),
            Some(NonHermetic)
        );
        assert_eq!(stats.reuse_field_comparisons, 1);
        candidate.external_input_roots.clear();
        assert_eq!(
            compare_candidate(
                &candidate,
                &work_package_id,
                &root,
                &root,
                &root,
                &root,
                &root,
                &mut stats
            )
            .unwrap(),
            Some(Definition)
        );
        assert_eq!(stats.reuse_field_comparisons, 3);
        stats.reuse_field_comparisons = u64::MAX;
        assert_eq!(
            compare_candidate(
                &candidate,
                &work_package_id,
                &root,
                &root,
                &root,
                &root,
                &root,
                &mut stats
            )
            .unwrap_err()
            .code,
            EvidenceErrorCodeV1::StatsOverflow
        );
        assert_eq!(stats.reuse_field_comparisons, u64::MAX);
    }
}
