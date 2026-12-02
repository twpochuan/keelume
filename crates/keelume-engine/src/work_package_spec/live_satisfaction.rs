//! Effective WorkPackage review satisfaction from saved originals, never from readiness
//! booleans. Both review admission and candidate evolution consume this layer.
use super::live::*;
use super::{
    WorkPackageSpecErrorCodeV1 as Code, WorkPackageSpecErrorV1 as Error,
    WorkPackageSpecReviewSlotV1 as Slot,
};
use keelume_model::{Sha256Digest, WorkPackageSpecRef};
use serde_json::{Value, json};
use std::collections::BTreeSet;

fn invalid(detail: &str) -> Error {
    Error::live(Code::ReviewCoverageMismatch, detail)
}
pub(super) fn inherited_slot(slot: Slot, required: &[Slot]) -> Slot {
    if required.contains(&slot) {
        slot
    } else {
        Slot::DecompositionPrimary
    }
}
pub(super) fn validate_strategy_facts(
    evolution: Option<&WorkPackageEvolutionV1>,
    request: &WorkPackageReviewRequestV1,
) -> Result<(), Error> {
    let Some(strategy) = &request.review_strategy else {
        if evolution.is_some() {
            return Err(invalid(
                "evolved candidate requires an explicit full or delta review strategy",
            ));
        }
        return Ok(());
    };
    if strategy.mode == WorkPackageReviewModeV1::Delta && evolution.is_none() {
        return Err(invalid(
            "delta review requires actual owner-derived carry candidates",
        ));
    }
    let impacts = evolution
        .map(|evolution| evolution.interactions.as_slice())
        .unwrap_or_default();
    let mut seen = BTreeSet::new();
    for disposition in &strategy.interaction_dispositions {
        let impact = impacts
            .iter()
            .find(|impact| impact.impact_root == disposition.impact_root)
            .ok_or_else(|| {
                invalid("interaction judgment is outside this exact candidate packet")
            })?;
        if !seen.insert(disposition.impact_root.clone())
            || (disposition.judgment == WorkPackageInteractionJudgmentV1::Local
                && !impact.guarantee_equal)
        {
            return Err(invalid(
                "duplicate interaction judgment or local assertion across a changed common guarantee",
            ));
        }
    }
    if seen.len() != impacts.len() {
        return Err(invalid(
            "review strategy omits a complete changed interaction input",
        ));
    }
    Ok(())
}

/// Exact saved slot conclusions and projected open-Finding dependencies. These
/// are policy inputs, not a caller-created replay, readiness or approval token.
pub(super) struct WorkPackageReviewPolicyV2<'a> {
    pub(super) coverage: &'a super::live_policy::WorkPackageCandidateCoverageV1,
    pub(super) evolution: Option<&'a WorkPackageEvolutionV1>,
    pub(super) reviews: Vec<&'a WorkPackageReviewRecordV1>,
    pub(super) findings: Vec<WorkPackageReviewOpenFindingV1>,
    pub(super) interaction_blocked: Vec<Value>,
    pub(super) fresh_sources: Vec<(
        (keelume_model::OperationEpoch, Sha256Digest),
        WorkPackageSatisfactionSourceV2,
    )>,
}
impl WorkPackageReviewPolicyV2<'_> {
    pub(super) fn current_review(&self, slot: Slot) -> Option<&WorkPackageReviewRecordV1> {
        self.reviews
            .iter()
            .copied()
            .find(|review| review.conclusion.slot == slot)
    }
    fn strategy_at_slot<'a>(
        &'a self,
        slot: Slot,
        pending: Option<&'a WorkPackageReviewRequestV1>,
    ) -> Option<&'a WorkPackageReviewStrategyV1> {
        match pending.filter(|request| request.slot == slot) {
            Some(request) => request.review_strategy.as_ref(),
            None => self
                .current_review(slot)
                .and_then(|review| review.conclusion.review_strategy.as_ref()),
        }
    }
    pub(super) fn carry_judgments_allow(
        &self,
        carry: &WorkPackageLiveSatisfactionV1,
        pending: Option<&WorkPackageReviewRequestV1>,
    ) -> bool {
        carry.required_interaction_judgments.iter().all(|root| {
            self.strategy_at_slot(carry.slot, pending)
                .is_some_and(|strategy| {
                    strategy.interaction_dispositions.iter().any(|row| {
                        &row.impact_root == root
                            && row.judgment == WorkPackageInteractionJudgmentV1::Local
                    })
                })
                && !self.coverage.required_slots.iter().any(|slot| {
                    self.strategy_at_slot(*slot, pending)
                        .is_some_and(|strategy| {
                            strategy.interaction_dispositions.iter().any(|row| {
                                &row.impact_root == root
                                    && row.judgment != WorkPackageInteractionJudgmentV1::Local
                            })
                        })
                })
        })
    }
    pub(super) fn submission_carries(
        &self,
        request: &WorkPackageReviewRequestV1,
        predecessors: &[WorkPackageReviewOpenFindingV1],
    ) -> Result<Vec<WorkPackageLiveSatisfactionV1>, Error> {
        validate_strategy_facts(self.evolution, request)?;
        if !request
            .review_strategy
            .as_ref()
            .is_some_and(|strategy| strategy.mode == WorkPackageReviewModeV1::Delta)
        {
            return Ok(Vec::new());
        }
        Ok(self
            .evolution
            .iter()
            .flat_map(|evolution| &evolution.carried)
            .filter(|carry| {
                carry.slot == request.slot
                    && carry.reviewer_reference == request.reviewer_reference
                    && !self.interaction_blocked.contains(&carry.obligation_key)
                    && !predecessors
                        .iter()
                        .any(|open| open.finding.obligation_key == carry.obligation_key)
                    && self.carry_judgments_allow(carry, Some(request))
            })
            .cloned()
            .collect())
    }
    pub(super) fn effective_satisfactions(
        &self,
    ) -> Result<Vec<WorkPackageLiveSatisfactionV1>, Error> {
        let mut result = Vec::new();
        let obligations = super::live_evolution::assignments(self.coverage);
        for slot in &self.coverage.required_slots {
            let current = self.current_review(*slot);
            for obligation in obligations
                .iter()
                .filter(|obligation| obligation.required_slots.contains(slot))
            {
                if self.findings.iter().any(|open| {
                    open.disposition_slot == *slot && open.finding.obligation_key == obligation.key
                }) {
                    continue;
                }
                if let Some(review) = current.filter(|review| {
                    review.conclusion.passed_obligations.iter().any(|pass| {
                        pass.obligation_key == obligation.key
                            && pass.obligation_root == obligation.obligation_root
                    })
                }) {
                    let source = self
                        .fresh_sources
                        .iter()
                        .find(|(operation, _)| {
                            operation
                                == &(
                                    review.conclusion.operation_epoch,
                                    review.conclusion.operation_id.clone(),
                                )
                        })
                        .map(|(_, source)| source.clone())
                        .ok_or_else(|| {
                            invalid("fresh satisfaction lacks its exact admitted event source")
                        })?;
                    result.push(WorkPackageLiveSatisfactionV1 {
                        obligation_key: obligation.key.clone(),
                        obligation_root: obligation.obligation_root.clone(),
                        slot: *slot,
                        reviewer_reference: review.conclusion.reviewer_reference.clone(),
                        source_candidate_ref: review.conclusion.candidate_ref.clone(),
                        source_candidate_root: review.conclusion.candidate_root.clone(),
                        source_packet_root: review.conclusion.packet_root.clone(),
                        source_result_root: review.result.result_root.clone(),
                        source,
                        mode: super::WorkPackageSpecSatisfactionModeV1::Fresh,
                        required_interaction_judgments: Vec::new(),
                    });
                    continue;
                }
                if current.is_some_and(|review| {
                    !review
                        .conclusion
                        .review_strategy
                        .as_ref()
                        .is_some_and(|strategy| strategy.mode == WorkPackageReviewModeV1::Delta)
                }) {
                    continue;
                }
                if let Some(carry) = self
                    .evolution
                    .iter()
                    .flat_map(|evolution| &evolution.carried)
                    .find(|carry| {
                        carry.slot == *slot
                            && carry.obligation_key == obligation.key
                            && carry.obligation_root == obligation.obligation_root
                            && !self.interaction_blocked.contains(&carry.obligation_key)
                            && current.is_none_or(|review| {
                                review.conclusion.reviewer_reference == carry.reviewer_reference
                            })
                            && self.carry_judgments_allow(carry, None)
                    })
                {
                    result.push(carry.clone());
                }
            }
        }
        Ok(result)
    }
    pub(super) fn satisfaction_facts(
        &self,
        reference: &WorkPackageSpecRef,
        candidate_root: &Sha256Digest,
    ) -> Result<Value, Error> {
        let satisfactions = self.effective_satisfactions()?;
        self.satisfaction_facts_for(reference, candidate_root, &satisfactions)
    }
    pub(super) fn satisfaction_facts_for(
        &self,
        reference: &WorkPackageSpecRef,
        candidate_root: &Sha256Digest,
        satisfactions: &[WorkPackageLiveSatisfactionV1],
    ) -> Result<Value, Error> {
        let mut unsatisfied = Vec::new();
        for obligation in super::live_evolution::assignments(self.coverage) {
            for slot in &self.coverage.required_slots {
                if obligation.required_slots.contains(slot)
                    && !satisfactions.iter().any(|row| {
                        row.slot == *slot
                            && row.obligation_key == obligation.key
                            && row.obligation_root == obligation.obligation_root
                    })
                {
                    unsatisfied.push(json!({"obligation_key":obligation.key,"obligation_root":obligation.obligation_root,"slot":slot}));
                }
            }
        }
        let judgments = self.coverage.required_slots.iter().filter_map(|slot| self.current_review(*slot)).map(|review| {
            json!({"slot":review.conclusion.slot,"reviewer_reference":review.conclusion.reviewer_reference,"result_root":review.result.result_root,"strategy":review.conclusion.review_strategy})
        }).collect::<Vec<_>>();
        let root = super::live_policy::digest(
            &json!({"algorithm":"keelume.work_package.effective-satisfaction.v1",
            "candidate_ref":reference,"candidate_root":candidate_root,"lineage_root":self.evolution.map(|row| &row.lineage_root),
            "satisfactions":satisfactions,"unsatisfied_assignments":unsatisfied,"saved_interaction_judgments":judgments}),
        )?;
        Ok(
            json!({"root":root,"satisfactions":satisfactions,"unsatisfied_assignments":unsatisfied,"saved_interaction_judgments":judgments}),
        )
    }
}

impl CurrentWorkPackageRecordV2 {
    pub(super) fn projected_findings(&self) -> Result<Vec<WorkPackageProjectedFindingV2>, Error> {
        let mut result = Vec::new();
        for slot in &self.coverage.required_slots {
            if let Some(current) = self.current_review(*slot) {
                for open in &current.result.open_findings {
                    if open.disposition_slot != *slot {
                        return Err(invalid(
                            "saved WorkPackage Finding occupies a different slot",
                        ));
                    }
                    let original_interaction_dependents = if let Some(original) = self
                        .inherited_findings
                        .iter()
                        .find(|row| row.open.finding.finding_root == open.finding.finding_root)
                    {
                        if original.open.finding != open.finding {
                            return Err(invalid(
                                "saved inherited WorkPackage Finding original differs",
                            ));
                        }
                        original.original_interaction_dependents.clone()
                    } else if open.finding.source_candidate_ref == *self.reference()
                        && open.finding.source_candidate_root == *self.candidate_content_root()
                    {
                        super::live_evolution::interaction_finding_dependents_facts(
                            self.content(),
                            &self.coverage,
                            &open.finding.obligation_key,
                        )
                    } else {
                        return Err(invalid(
                            "unresolved WorkPackage Finding has no retained original dependency projection",
                        ));
                    };
                    result.push(WorkPackageProjectedFindingV2 {
                        open: open.clone(),
                        original_interaction_dependents,
                    });
                }
            } else {
                result.extend(
                    self.inherited_findings
                        .iter()
                        .filter(|row| row.open.disposition_slot == *slot)
                        .cloned(),
                );
            }
        }
        result.sort_by(|left, right| {
            left.open
                .finding
                .finding_root
                .cmp(&right.open.finding.finding_root)
        });
        if result
            .windows(2)
            .any(|pair| pair[0].open.finding.finding_root == pair[1].open.finding.finding_root)
        {
            return Err(invalid(
                "duplicate unresolved WorkPackage Finding across slots",
            ));
        }
        Ok(result)
    }

    pub(super) fn review_policy(
        &self,
        pending: Option<&WorkPackageReviewRequestV1>,
    ) -> Result<WorkPackageReviewPolicyV2<'_>, Error> {
        let projected = self.projected_findings()?;
        let mut interaction_blocked = Vec::new();
        for row in &projected {
            interaction_blocked.extend(row.original_interaction_dependents.clone());
            interaction_blocked.extend(
                super::live_evolution::interaction_finding_dependents_facts(
                    self.content(),
                    &self.coverage,
                    &row.open.finding.obligation_key,
                ),
            );
        }
        if let Some(request) = pending {
            for finding in &request.findings {
                interaction_blocked.extend(
                    super::live_evolution::interaction_finding_dependents_facts(
                        self.content(),
                        &self.coverage,
                        &finding.obligation_key,
                    ),
                );
            }
        }
        let reviews = self.reviews.iter().collect::<Vec<_>>();
        let fresh_sources = self
            .reviews
            .iter()
            .map(|review| {
                (
                    (
                        review.conclusion.operation_epoch,
                        review.conclusion.operation_id.clone(),
                    ),
                    WorkPackageSatisfactionSourceV2::Current {
                        source_coordinate: WorkPackageCurrentCoordinateV2 {
                            operation_epoch: review.conclusion.operation_epoch,
                            operation_id: review.conclusion.operation_id.clone(),
                            sequence: review.conclusion.sequence,
                        },
                    },
                )
            })
            .collect();
        Ok(WorkPackageReviewPolicyV2 {
            coverage: &self.coverage,
            evolution: self.evolution.as_ref(),
            reviews,
            findings: projected.into_iter().map(|row| row.open).collect(),
            interaction_blocked,
            fresh_sources,
        })
    }
}
