//! Pure review-result rules shared by preparation, replay, reducer and gate.
//! Callers supply checked candidate/packet facts; this leaf never loads authority.
use super::{
    WorkPackageSpecErrorCodeV1, WorkPackageSpecErrorV1, WorkPackageSpecObjectKeyV1, model::*, roots,
};
use keelume_model::{ActorRef, Sha256Digest};
use std::collections::{BTreeMap, BTreeSet};

pub(super) fn validate_shape(
    next: &WorkPackageSpecReviewResultV1,
) -> Result<(), WorkPackageSpecErrorV1> {
    let valid = match (&next.correction_reason, &next.previous_result_root) {
        (None, None) => next.sequence == 1,
        (Some(_), Some(_)) => next.sequence > 1,
        _ => false,
    };
    if !valid || roots::result_root(next)? != next.result_root {
        return Err(WorkPackageSpecErrorV1::local(
            WorkPackageSpecErrorCodeV1::ReviewChainBroken,
            None,
        ));
    }
    Ok(())
}

pub(super) fn validate_transition(
    previous: Option<&WorkPackageSpecReviewResultV1>,
    next: &WorkPackageSpecReviewResultV1,
) -> Result<(), WorkPackageSpecErrorV1> {
    validate_shape(next)?;
    let fail = |code| WorkPackageSpecErrorV1::local(code, None);
    if next.correction_reason.is_none() {
        return if previous.is_none() {
            Ok(())
        } else {
            Err(WorkPackageSpecErrorV1::local(
                WorkPackageSpecErrorCodeV1::ReviewChainTerminal,
                Some(WorkPackageSpecObjectKeyV1::Result(Some(json_value(
                    &previous.expect("present").result_root,
                )))),
            ))
        };
    }
    let prior = previous.ok_or_else(|| fail(WorkPackageSpecErrorCodeV1::ReviewChainBroken))?;
    if next.reviewer != prior.reviewer
        || next.review_identity.is_some() != prior.review_identity.is_some()
        || next.review_source.is_some() != prior.review_source.is_some()
        || next
            .review_source
            .as_ref()
            .zip(prior.review_source.as_ref())
            .is_some_and(|(next, prior)| {
                crate::identity::executor_relation_v3(next.executor(), prior.executor())
                    != crate::identity::ExecutorRelationV3::Same
            })
    {
        return Err(fail(WorkPackageSpecErrorCodeV1::ReviewerIdentityReuse));
    }
    if next.candidate_root != prior.candidate_root
        || next.review_coverage_root != prior.review_coverage_root
        || next.packet_root != prior.packet_root
        || next.slot != prior.slot
        || next.previous_result_root.as_ref() != Some(&prior.result_root)
        || prior.sequence.checked_add(1) != Some(next.sequence)
    {
        return Err(fail(WorkPackageSpecErrorCodeV1::ReviewChainBroken));
    }
    // Ordering, reason and sequence are not changes of judgment.
    let passes = |r: &WorkPackageSpecReviewResultV1| {
        r.passed_obligations
            .iter()
            .map(json_bytes)
            .collect::<BTreeSet<_>>()
    };
    let findings = |r: &WorkPackageSpecReviewResultV1| {
        r.findings.iter().map(json_bytes).collect::<BTreeSet<_>>()
    };
    if passes(next) == passes(prior) && findings(next) == findings(prior) {
        return Err(fail(WorkPackageSpecErrorCodeV1::ReviewDispositionMismatch));
    }
    Ok(())
}

pub(super) fn build_result(
    matrix: &super::WorkPackageSpecReviewCoverageV1,
    packet: &super::WorkPackageSpecReviewPacketV1,
    reviewer: &ActorRef,
    draft: &super::WorkPackageSpecReviewResultDraftV1,
) -> Result<WorkPackageSpecReviewResultV1, WorkPackageSpecErrorV1> {
    let obligation_index = packet
        .obligations
        .iter()
        .map(|item| (item.key.clone(), item.obligation_root.clone()))
        .collect::<BTreeMap<_, _>>();
    let mut passed_obligations = Vec::new();
    for key in &draft.passed_obligations {
        let root = obligation_index
            .get(key)
            .ok_or_else(|| disposition_error(&packet.packet_root))?;
        passed_obligations.push(ObligationRootRowV1 {
            obligation_key: key.clone(),
            obligation_root: root.clone(),
        });
    }
    passed_obligations.sort_by_cached_key(json_bytes);
    if has_duplicate_by(&passed_obligations, |item| json_bytes(&item.obligation_key)) {
        return Err(disposition_error(&packet.packet_root));
    }
    let mut findings = Vec::new();
    for draft in &draft.findings {
        if obligation_index.get(&draft.obligation_key) != Some(&draft.obligation_root)
            || has_duplicate_by(&draft.required_risk_flags, json_bytes)
        {
            return Err(disposition_error(&packet.packet_root));
        }
        let mut required_risk_flags = draft.required_risk_flags.clone();
        required_risk_flags.sort_by_cached_key(json_bytes);
        let mut finding = WorkPackageReviewFindingV1 {
            candidate_root: matrix.candidate.candidate_root.clone(),
            review_coverage_root: matrix.review_coverage_root.clone(),
            packet_root: packet.packet_root.clone(),
            slot: packet.slot,
            reviewer: reviewer.clone(),
            obligation_key: draft.obligation_key.clone(),
            obligation_root: draft.obligation_root.clone(),
            severity: draft.severity,
            summary: draft.summary.clone(),
            required_risk_flags,
            finding_root: Sha256Digest::zero(),
        };
        finding.finding_root = roots::finding_root(&finding)?;
        findings.push(finding);
    }
    findings.sort_by_cached_key(|item| json_bytes(&item.finding_root));
    if has_duplicate_by(&findings, |item| json_bytes(&item.finding_root)) {
        return Err(disposition_error(&packet.packet_root));
    }
    let mut result = WorkPackageSpecReviewResultV1 {
        review_source: None,
        review_identity: draft.review_identity.clone(),
        candidate_root: matrix.candidate.candidate_root.clone(),
        review_coverage_root: matrix.review_coverage_root.clone(),
        packet_root: packet.packet_root.clone(),
        slot: packet.slot,
        reviewer: reviewer.clone(),
        sequence: 1,
        previous_result_root: None,
        correction_reason: None,
        passed_obligations,
        findings,
        result_root: Sha256Digest::zero(),
        event_digest: None,
    };
    result.result_root = roots::result_root(&result)?;
    Ok(result)
}

pub(crate) fn validate_disposition(
    packet: &super::WorkPackageSpecReviewPacketV1,
    result: &super::WorkPackageSpecReviewResultV1,
) -> Result<(), WorkPackageSpecErrorV1> {
    let expected = packet
        .obligations
        .iter()
        .map(|item| (item.key.clone(), item.obligation_root.clone()))
        .collect::<BTreeMap<_, _>>();
    let mut actual = BTreeSet::new();
    for pass in &result.passed_obligations {
        if expected.get(&pass.obligation_key) != Some(&pass.obligation_root)
            || !actual.insert(pass.obligation_key.clone())
        {
            return Err(disposition_error(&packet.packet_root));
        }
    }
    for finding in &result.findings {
        if finding.candidate_root != result.candidate_root
            || finding.review_coverage_root != result.review_coverage_root
            || finding.packet_root != result.packet_root
            || finding.slot != result.slot
            || finding.reviewer != result.reviewer
            || expected.get(&finding.obligation_key) != Some(&finding.obligation_root)
            || !actual.insert(finding.obligation_key.clone())
            || finding
                .required_risk_flags
                .windows(2)
                .any(|flags| json_bytes(&flags[0]) >= json_bytes(&flags[1]))
            || roots::finding_root(finding)? != finding.finding_root
        {
            return Err(disposition_error(&packet.packet_root));
        }
    }
    if actual != expected.keys().cloned().collect() {
        return Err(disposition_error(&packet.packet_root));
    }
    Ok(())
}

/// Candidate-local identity and slot policy. Source acquisition remains in App;
/// preparation, replay, carry and gate consume the same pure comparisons.
#[derive(Clone, Copy)]
pub(super) struct ReviewAuthor<'a> {
    actor: &'a ActorRef,
    legacy: Option<&'a crate::identity::ReviewIdentityV2>,
    modern: Option<&'a crate::identity::ReviewIdentityV3>,
}

impl<'a> ReviewAuthor<'a> {
    pub(super) fn result(result: &'a WorkPackageSpecReviewResultV1) -> Self {
        Self {
            actor: &result.reviewer,
            legacy: result.review_identity.as_ref(),
            modern: result.review_source.as_ref(),
        }
    }
    pub(super) fn satisfaction(value: &'a WorkPackageSpecReviewSatisfactionV1) -> Self {
        Self {
            actor: &value.reviewer,
            legacy: value.review_identity.as_ref(),
            modern: value.review_source.as_ref(),
        }
    }
    pub(super) fn independent_of(self, candidate: &WorkPackageSpecCandidateV1) -> bool {
        match (&candidate.participant_basis, self.modern) {
            (Some(basis), Some(source)) => {
                self.legacy.is_none()
                    && source.reviewer() == self.actor
                    && basis.independence_of(source.executor())
                        == crate::identity::ExecutorRelationV3::Different
            }
            (None, None) => {
                crate::identity::independent(self.actor, &candidate.preparer, self.legacy)
            }
            _ => false,
        }
    }
    pub(super) fn distinct_from(self, other: Self) -> bool {
        match (self.modern, other.modern) {
            (Some(a), Some(b)) => {
                crate::identity::executor_relation_v3(a.executor(), b.executor())
                    == crate::identity::ExecutorRelationV3::Different
            }
            (None, None) => {
                crate::identity::executor_key(self.actor, self.legacy)
                    != crate::identity::executor_key(other.actor, other.legacy)
            }
            _ => false,
        }
    }
}

pub(super) fn validate_identity(
    matrix: &super::WorkPackageSpecReviewCoverageV1,
    results: &BTreeMap<(Sha256Digest, Sha256Digest), WorkPackageSpecReviewResultV1>,
    result: &WorkPackageSpecReviewResultV1,
) -> Result<(), WorkPackageSpecErrorV1> {
    let author = ReviewAuthor::result(result);
    if !author.independent_of(&matrix.candidate) {
        return Err(WorkPackageSpecErrorV1::local(
            WorkPackageSpecErrorCodeV1::ReviewerIsPreparer,
            Some(WorkPackageSpecObjectKeyV1::Result(Some(json_value(
                &result.reviewer,
            )))),
        ));
    }
    if results.values().any(|other| {
        other.candidate_root == result.candidate_root
            && other.slot != result.slot
            && !author.distinct_from(ReviewAuthor::result(other))
    }) || matrix.carried.iter().any(|other| {
        other.slot != result.slot && !author.distinct_from(ReviewAuthor::satisfaction(other))
    }) {
        return Err(WorkPackageSpecErrorV1::local(
            WorkPackageSpecErrorCodeV1::ReviewerIdentityReuse,
            Some(WorkPackageSpecObjectKeyV1::Result(Some(json_value(
                &result.reviewer,
            )))),
        ));
    }
    if let Some(basis) = &matrix.candidate.participant_basis {
        let source = result.review_source.as_ref().ok_or_else(|| {
            WorkPackageSpecErrorV1::upstream("work_package_review_source_required")
        })?;
        let packet_index = matrix
            .packets
            .iter()
            .position(|p| p.packet_root == result.packet_root)
            .ok_or_else(|| disposition_error(&result.packet_root))?;
        if result.review_identity.is_some()
            || !source.validates(
                "work_package_spec",
                &result.reviewer,
                &result.candidate_root,
                basis,
                &roots::review_disposition_digest(result)?,
                Some(&result.review_coverage_root),
                Some(packet_index as u64),
            )
            || results.values().any(|other| {
                other.candidate_root == result.candidate_root
                    && (other.review_source.is_none()
                        || other.review_coverage_root != result.review_coverage_root)
            })
        {
            return Err(WorkPackageSpecErrorV1::upstream(
                "work_package_review_source_binding",
            ));
        }
        return Ok(());
    }
    if let Some(identity) = &result.review_identity {
        identity
            .validate_binding(
                &result.reviewer,
                &matrix.candidate.preparer,
                "work_package_spec",
                &serde_json::json!({
                    "candidate_root":result.candidate_root,
                    "review_coverage_root":result.review_coverage_root,
                    "packet_root":result.packet_root, "slot":result.slot,
                    "sequence":result.sequence, "previous_result_root":result.previous_result_root,
                    "correction_reason":result.correction_reason,
                    "passed_obligations":result.passed_obligations, "findings":result.findings,
                }),
            )
            .map_err(WorkPackageSpecErrorV1::upstream)?;
    }
    let versioned = result.review_identity.is_some();
    if matrix
        .carried
        .iter()
        .any(|r| r.review_identity.is_some() != versioned)
        || results.values().any(|r| {
            r.candidate_root == result.candidate_root
                && (r.review_identity.is_some() != versioned
                    || r.review_coverage_root != result.review_coverage_root)
        })
    {
        return Err(WorkPackageSpecErrorV1::upstream(
            "review_identity_mixed_candidate",
        ));
    }
    Ok(())
}

/// Approval observations may add contributors after Frozen. Check the actual
/// accepted review sources against the successor basis, including carry.
pub(super) fn validate_approval_participants(
    basis: Option<&crate::identity::ParticipantBasisV3>,
    reviewers: &[crate::identity::ReviewIdentityV3],
) -> Result<(), WorkPackageSpecErrorV1> {
    if reviewers.iter().any(|source| {
        basis.is_none_or(|basis| {
            basis.independence_of(source.executor())
                != crate::identity::ExecutorRelationV3::Different
        })
    }) {
        return Err(WorkPackageSpecErrorV1::local(
            WorkPackageSpecErrorCodeV1::ReviewerIsPreparer,
            None,
        ));
    }
    Ok(())
}

fn disposition_error(packet_root: &Sha256Digest) -> WorkPackageSpecErrorV1 {
    WorkPackageSpecErrorV1::local(
        WorkPackageSpecErrorCodeV1::ReviewDispositionMismatch,
        Some(WorkPackageSpecObjectKeyV1::Packet(Some(json_value(
            packet_root,
        )))),
    )
}
pub(super) fn json_value<T: serde::Serialize>(value: &T) -> serde_json::Value {
    serde_json::to_value(value).expect("validated value serializes")
}
pub(super) fn json_bytes<T: serde::Serialize>(value: &T) -> Vec<u8> {
    keelume_model::canonicalize_json_value_v1(&json_value(value))
        .expect("validated value canonicalizes")
}
pub(super) fn has_duplicate_by<T, F>(values: &[T], mut key: F) -> bool
where
    F: FnMut(&T) -> Vec<u8>,
{
    let mut seen = std::collections::BTreeSet::new();
    values.iter().any(|item| !seen.insert(key(item)))
}
