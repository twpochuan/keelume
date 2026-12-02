//! Current checkpoint and Submit policy, sharing the Start owner's scope and
//! dependency rules. Retained observations are replay data, never live permits.

use super::*;

impl AttemptCurrentV2 {
    pub fn evidence_claim_admission<'a>(
        &'a self,
        profile: &CurrentProfile,
        id: &AttemptId,
        actor: &DeclaredRef,
        kind: AttemptEvidenceClaimKindV1,
        cut: &AttemptCurrentCutV1,
        obligations: &crate::work_package_spec::live::WorkPackageEvidenceObligationsV1<'_>,
        dependencies: &[WorkPackageQualifiedApprovalV1],
        findings: &AttemptFindingFactsV1,
    ) -> Result<AttemptEvidenceClaimAdmissionV1<'a>, Error> {
        require_supported_profile(profile)?;
        let record = self
            .record(id)
            .ok_or_else(|| failure(Code::IllegalTransition, "Evidence claim Attempt is absent"))?;
        if record.state != AttemptState::ReviewPending
            || actor != record.implementer_reference()
            || cut.sequence == 0
            || cut.attempt_root != self.root
            || self
                .current_for_work_package(record.work_package_id())
                .map(AttemptCurrentRecordV1::id)
                != Some(id)
        {
            return Err(failure(
                Code::IllegalTransition,
                "Evidence claim requires the current implementer's ReviewPending Attempt",
            ));
        }
        let submission = record
            .submission
            .as_ref()
            .ok_or_else(|| invalid("ReviewPending has no genuine Submit"))?;
        let candidate = record
            .fixed_candidate()
            .ok_or_else(|| invalid("ReviewPending has no fixed candidate"))?;
        let qualified = obligations.qualified();
        self.qualify_current(record, cut, qualified, dependencies)?;
        let work_package_source = AttemptWorkPackageApprovalSourceV1::prepare(
            qualified,
            obligations.original(),
            cut.sequence,
        )?;
        let action = match kind {
            AttemptEvidenceClaimKindV1::Native => AttemptFindingActionV1::EvidenceNativeClaim,
            AttemptEvidenceClaimKindV1::Adapter => AttemptFindingActionV1::EvidenceAdapterClaim,
        };
        check_current_findings(
            record,
            record.binding(),
            cut,
            qualified.qualification_root(),
            findings,
            action,
        )?;
        let root = roots::digest(&json!({
            "domain":"keelume.attempt.evidence-claim-admission.v1",
            "kind":kind,"cut":cut,"record_root":record.root(),
            "binding_root":record.binding_root(),"submission_root":submission.root(),
            "fixed_candidate_root":candidate.root(),"work_package_source":work_package_source,
            "obligation_binding_root":obligations.binding_root(),"findings":findings
        }))?;
        Ok(AttemptEvidenceClaimAdmissionV1 {
            record,
            submission,
            candidate,
            kind,
            cut: cut.clone(),
            work_package_source,
            obligation_binding_root: obligations.binding_root().clone(),
            root,
        })
    }

    pub fn current_eligibility(
        &self,
        profile: &CurrentProfile,
        id: &AttemptId,
        cut: &AttemptCurrentCutV1,
        qualified: &WorkPackageQualifiedApprovalV1,
        dependencies: &[WorkPackageQualifiedApprovalV1],
        findings: &AttemptFindingFactsV1,
    ) -> Result<AttemptCurrentEligibilityV1<'_>, Error> {
        require_supported_profile(profile)?;
        let record = self
            .record(id)
            .ok_or_else(|| failure(Code::IllegalTransition, "Attempt is absent"))?;
        if record.state != AttemptState::InProgress
            || cut.sequence == 0
            || cut.attempt_root != self.root
            || self
                .current_for_work_package(record.work_package_id())
                .map(AttemptCurrentRecordV1::id)
                != Some(id)
        {
            return Err(failure(
                Code::IllegalTransition,
                "Attempt is not current InProgress",
            ));
        }
        self.qualify_current(record, cut, qualified, dependencies)?;
        check_current_findings(
            record,
            record.binding(),
            cut,
            qualified.qualification_root(),
            findings,
            AttemptFindingActionV1::WriteLease,
        )?;
        for other in self
            .current_by_work_package
            .values()
            .filter_map(|id| self.record(id))
        {
            if other.id() != record.id() && other.state == AttemptState::InProgress {
                check_scope_pair(other, record)?;
            }
        }
        let root = roots::digest(&json!({"domain":"keelume.attempt.current-eligibility.v1",
            "cut":cut,"record_root":record.root(),"binding_root":record.binding_root(),
            "qualification_root":qualified.qualification_root(),"findings":findings}))?;
        Ok(AttemptCurrentEligibilityV1 {
            record,
            latest_checkpoint: self.latest_lineage_checkpoint(id),
            cut: cut.clone(),
            selected_plan: qualified.selected_plan_ref().clone(),
            qualification_root: qualified.qualification_root().clone(),
            root,
        })
    }

    fn qualify_current(
        &self,
        record: &AttemptCurrentRecordV1,
        cut: &AttemptCurrentCutV1,
        qualified: &WorkPackageQualifiedApprovalV1,
        dependencies: &[WorkPackageQualifiedApprovalV1],
    ) -> Result<(), Error> {
        self.require_same_approval(record, qualified)?;
        if qualified.planning_root() != &cut.planning_root
            || qualified.work_package_root() != &cut.work_package_root
            || !qualified.in_selected_frontier()
        {
            return Err(failure(
                Code::WorkPackageSpecNotCurrent,
                "Attempt qualification is not current",
            ));
        }
        self.check_dependencies(qualified, dependencies)
    }

    pub(super) fn progress_subject(
        &self,
        request: &AttemptProgressRequestV1,
    ) -> Result<&AttemptCurrentRecordV1, Error> {
        let record = self
            .record(&request.attempt_id)
            .ok_or_else(|| failure(Code::IllegalTransition, "Attempt is absent"))?;
        if record.state != AttemptState::InProgress
            || record.root != request.expected_record_root
            || record.binding_root() != &request.expected_binding_root
            || record.implementer_reference() != &request.actor_reference
            || self
                .current_for_work_package(record.work_package_id())
                .map(AttemptCurrentRecordV1::id)
                != Some(record.id())
        {
            return Err(failure(
                Code::IllegalTransition,
                "progress target/actor/binding changed",
            ));
        }
        Ok(record)
    }

    pub(super) fn progress_source(
        &self,
        record: &AttemptCurrentRecordV1,
        cut: &AttemptCurrentCutV1,
        owners: AttemptProgressOwnerFactsV1<'_>,
    ) -> Result<AttemptWorkPackageApprovalSourceV1, Error> {
        let qualified = owners.qualified;
        self.qualify_current(record, cut, qualified, owners.dependencies)?;
        // The original approval is stable; its qualification provenance is not.
        // A legitimate Plan switch changes that provenance without rebinding.
        AttemptWorkPackageApprovalSourceV1::prepare(qualified, owners.original, cut.sequence)
    }

    pub fn prepare_progress(
        &self,
        profile: &CurrentProfile,
        request: AttemptProgressRequestV1,
        observed: &AttemptCurrentCutV1,
        owners: AttemptProgressOwnerFactsV1<'_>,
        facts: &AttemptProgressWorkspaceFactsV1,
    ) -> Result<PreparedAttemptCurrentV1, Error> {
        if request.action() == AttemptCurrentActionV1::Continue {
            return Err(invalid("Continue requires its own successor admission"));
        }
        let command = AttemptCurrentRequestV1::Progress(request.clone());
        self.check_cut(profile, &command, observed)?;
        let previous = self.progress_subject(&request)?;
        let source = self.progress_source(previous, observed, owners)?;
        let progress = Self::capture_progress(previous, request, source, owners.findings, facts)?;
        let next = self.reduce_progress(progress)?;
        self.stage(command, next)
    }

    pub(super) fn capture_progress(
        previous: &AttemptCurrentRecordV1,
        request: AttemptProgressRequestV1,
        source: AttemptWorkPackageApprovalSourceV1,
        findings: &AttemptFindingFactsV1,
        facts: &AttemptProgressWorkspaceFactsV1,
    ) -> Result<AttemptProgressRecordV1, Error> {
        if facts.workspace.binding != request.workspace_binding
            || facts.final_head != request.workspace_binding.head
            || facts.workset.initial.accepted_head != facts.final_head
            || facts.workset.final_inventory.accepted_head != facts.final_head
            || facts.ancestry_commits.iter().any(|(_, result)| {
                *result != super::super::workspace::AttemptAncestryObservationV1::Ancestor
            })
        {
            return Err(failure(
                Code::StaleBase,
                "progress workspace or saved ancestry changed",
            ));
        }
        let workset = facts.workset.workset_with_policy(
            previous.id(),
            Some(&previous.start_evidence.baseline),
            previous.workset_policy(),
            &request.workspace_binding,
        )?;
        let raw = normalized_paths(&facts.cumulative_changed_paths);
        let projection = facts.workset.project_delivery_paths(
            previous.id(),
            previous.workset_policy(),
            &request.workspace_binding,
            previous.original_delivery_base(),
            &raw,
        )?;
        let cumulative = projection
            .as_ref()
            .map(AttemptCanonicalProjectionV1::delivery_paths)
            .unwrap_or_else(|| raw.clone());
        let inventory = &facts.workset.final_inventory;
        let mut progress = AttemptProgressRecordV1 {
            request,
            previous_last_coordinate: previous.last_coordinate.clone(),
            previous_participants: previous.participant_basis.clone(),
            work_package_source: source,
            findings: findings.clone(),
            workspace: super::super::workspace::workspace_receipt(&facts.workspace, previous.id())?,
            workset,
            ancestry_commits: facts
                .ancestry_commits
                .iter()
                .map(|(commit, _)| commit.clone())
                .collect(),
            raw_cumulative_paths: raw,
            cumulative_paths: cumulative,
            cumulative_projection: projection,
            paths: facts
                .paths
                .iter()
                .map(|row| RecordedPathV1 {
                    path: row.path.clone(),
                    class: if inventory.tracked.contains_key(&row.path) {
                        Some(PathClass::Tracked)
                    } else if inventory.untracked.contains(&row.path) {
                        Some(PathClass::Untracked)
                    } else if inventory.ignored.contains(&row.path) {
                        Some(PathClass::Ignored)
                    } else {
                        None
                    },
                    initial: RecordedPathKindV1::capture(row.initial),
                    currently_ignored: row.currently_ignored,
                    boundary: RecordedPathKindV1::capture(row.boundary),
                })
                .collect(),
            gitlink_roots: inventory.gitlinks.iter().cloned().collect(),
            root: keelume_model::Sha256Digest::zero(),
        };
        progress.root = rooted(&progress, "root", "keelume.attempt.progress.v1")?;
        Ok(progress)
    }

    pub(super) fn reduce_progress(
        &self,
        progress: AttemptProgressRecordV1,
    ) -> Result<AttemptCurrentRecordV1, Error> {
        let previous = self.progress_subject(&progress.request)?;
        if progress.previous_last_coordinate != previous.last_coordinate
            || progress.previous_participants != previous.participant_basis
            || progress.ancestry_commits != previous.required_ancestry_commits()
        {
            return Err(invalid("progress did not retain the actual predecessor"));
        }
        validate_progress(previous, &progress)?;
        let mut next = previous.clone();
        next.participant_basis = progress_participants(&progress)?;
        next.contribution_steps.push(contribution_step(
            previous,
            progress.request.action(),
            coordinate(&progress.request)?,
            progress.root.clone(),
            progress_additions(&progress.request)?,
            &next.participant_basis,
            (progress.request.action() == AttemptCurrentActionV1::Checkpoint).then(|| {
                AttemptSavedCandidateV1 {
                    candidate_root: progress.root.clone(),
                    commit: progress.workset.head.clone(),
                }
            }),
        ));
        next.last_coordinate = coordinate(&progress.request)?;
        match progress.request.content {
            AttemptProgressContentV1::Checkpoint { .. } => {
                next.saved_candidates.push(AttemptSavedCandidateV1 {
                    candidate_root: progress.root.clone(),
                    commit: progress.workset.head.clone(),
                });
                next.latest_checkpoint = Some(progress);
            }
            AttemptProgressContentV1::Submit { .. } => {
                next.current_candidate = Some(fixed_candidate(&next, &progress)?);
                next.submission = Some(progress);
                next.state = AttemptState::ReviewPending;
            }
            AttemptProgressContentV1::Continue { .. } => {
                return Err(invalid("Continue requires its own successor reducer"));
            }
        }
        next.root = rooted(&next, "root", "keelume.attempt.record.v1")?;
        self.validate_record(&next)?;
        Ok(next)
    }
}

pub(super) fn coordinate(
    request: &AttemptProgressRequestV1,
) -> Result<AttemptCurrentCoordinateV1, Error> {
    Ok(AttemptCurrentCoordinateV1 {
        operation_epoch: request.operation_epoch,
        operation_id: request.operation_id.clone(),
        sequence: request
            .expected
            .sequence
            .checked_add(1)
            .ok_or_else(|| invalid("progress sequence overflow"))?,
    })
}

pub(super) fn progress_additions(
    request: &AttemptProgressRequestV1,
) -> Result<Vec<DeclaredContributionV1>, Error> {
    let mut additions = match &request.content {
        AttemptProgressContentV1::Checkpoint { contributions, .. } => contributions.clone(),
        AttemptProgressContentV1::Submit { .. } => Vec::new(),
        AttemptProgressContentV1::Continue { .. } => {
            return Err(invalid(
                "Continue participants require target WorkPackage originals",
            ));
        }
    };
    if additions.iter().any(|row| {
        row.source_operation_epoch != request.operation_epoch
            || row.source_operation_id != request.operation_id
            || row.target
                != (DeclaredContributionTargetV1::Attempt {
                    attempt_id: request.attempt_id.clone(),
                })
    }) {
        return Err(invalid(
            "checkpoint contribution belongs to another operation/Attempt",
        ));
    }
    additions.push(DeclaredContributionV1 {
        declared_reference: request.actor_reference.clone(),
        role: DeclaredContributionRoleV1::Implementer,
        source_operation_epoch: request.operation_epoch,
        source_operation_id: request.operation_id.clone(),
        target: DeclaredContributionTargetV1::Attempt {
            attempt_id: request.attempt_id.clone(),
        },
    });
    Ok(additions)
}

pub(super) fn progress_participants(
    progress: &AttemptProgressRecordV1,
) -> Result<DeclaredParticipantBasisV1, Error> {
    DeclaredParticipantBasisV1::extend(
        progress.request.generation_id.clone(),
        Some(&progress.previous_participants),
        progress.root.clone(),
        progress_additions(&progress.request)?,
    )
    .map_err(invalid)
}

pub(super) fn contribution_step(
    previous: &AttemptCurrentRecordV1,
    action: AttemptCurrentActionV1,
    coordinate: AttemptCurrentCoordinateV1,
    content_root: Sha256Digest,
    additions: Vec<DeclaredContributionV1>,
    participants: &DeclaredParticipantBasisV1,
    saved_candidate: Option<AttemptSavedCandidateV1>,
) -> AttemptContributionStepV1 {
    AttemptContributionStepV1 {
        action,
        coordinate,
        previous_coordinate: previous.last_coordinate.clone(),
        previous_participant_root: previous.participant_basis.root().clone(),
        content_root,
        additions,
        participant_root: participants.root().clone(),
        saved_candidate_count: previous.saved_candidates.len() as u64,
        saved_candidate,
    }
}

fn fixed_candidate(
    record: &AttemptCurrentRecordV1,
    progress: &AttemptProgressRecordV1,
) -> Result<AttemptFixedCandidateV1, Error> {
    let mut fixed = AttemptFixedCandidateV1 {
        base_commit: record.original_delivery_base().clone(),
        commit: progress.workset.head.clone(),
        changed_paths: progress.cumulative_paths.clone(),
        canonical_projection: progress.cumulative_projection.clone(),
        participant_basis_root: progress_participants(progress)?.root().clone(),
        findings: progress.findings.clone(),
        root: keelume_model::Sha256Digest::zero(),
    };
    fixed.root = rooted(&fixed, "root", "keelume.attempt.fixed-candidate.v1")?;
    Ok(fixed)
}

fn validate_progress(
    record: &AttemptCurrentRecordV1,
    progress: &AttemptProgressRecordV1,
) -> Result<(), Error> {
    let request = &progress.request;
    let source = &progress.work_package_source;
    let binding_index = record
        .bindings
        .iter()
        .position(|binding| binding.root == request.expected_binding_root)
        .ok_or_else(|| invalid("progress binding is absent"))?;
    let binding = &record.bindings[binding_index];
    if binding.introduced_at.sequence > request.expected.sequence
        || record
            .bindings
            .get(binding_index + 1)
            .is_some_and(|next| next.introduced_at.sequence <= request.expected.sequence)
    {
        return Err(invalid(
            "progress did not use the binding active at its source cut",
        ));
    }
    let source_binding = if request.action() == AttemptCurrentActionV1::Continue {
        record
            .bindings
            .get(binding_index + 1)
            .ok_or_else(|| invalid("Continue has no resulting binding"))?
    } else {
        binding
    };
    source.validate()?;
    if request.protocol != keelume_model::NG_PROTOCOL
        || request.schema_version
            != (if request.action() == AttemptCurrentActionV1::Continue {
                3
            } else {
                2
            })
        || request.project_id != *record.project_id()
        || request.generation_id != *record.generation_id()
        || request.attempt_id != *record.id()
        || request.actor_reference != *record.implementer_reference()
        || progress.previous_last_coordinate.sequence < record.bindings[0].introduced_at.sequence
        || progress.previous_last_coordinate.sequence > request.expected.sequence
        || (progress.previous_last_coordinate.operation_epoch == request.operation_epoch
            && progress.previous_last_coordinate.operation_id == request.operation_id)
        || progress.previous_participants.generation_id() != record.generation_id()
        || progress.workspace.binding != request.workspace_binding
        || roots::workspace_receipt_root(&progress.workspace)? != progress.workspace.root
        || super::super::workspace::workspace_identity_difference(
            &binding.workspace,
            &workspace_observation(&progress.workspace),
        )
        .is_some()
        || source.project_id != *record.project_id()
        || source.generation_id != *record.generation_id()
        || source.approved_ref != source_binding.work_package_source.approved_ref
        || source.artifact != source_binding.work_package_source.artifact
        || source.approval_coordinate != source_binding.work_package_source.approval_coordinate
        || source.approval_receipt != source_binding.work_package_source.approval_receipt
        || source.origin_plan_ref != source_binding.work_package_source.origin_plan_ref
        || source.work_package_participant_basis_root
            != source_binding
                .work_package_source
                .work_package_participant_basis_root
        || source.source_cut != request.expected.sequence
        || source.planning_root != request.expected.planning_root
        || source.work_package_root != request.expected.work_package_root
        || !ordered(&progress.ancestry_commits)
        || !progress
            .ancestry_commits
            .contains(record.original_delivery_base())
        || rooted(progress, "root", "keelume.attempt.progress.v1")? != progress.root
    {
        return Err(invalid(
            "invalid retained progress identity/source/predecessor",
        ));
    }
    let findings = &progress.findings;
    let action = match request.content {
        AttemptProgressContentV1::Checkpoint { .. } => AttemptFindingActionV1::Checkpoint,
        AttemptProgressContentV1::Submit { .. } => AttemptFindingActionV1::Submit,
        AttemptProgressContentV1::Continue { .. } => AttemptFindingActionV1::Continue,
    };
    check_current_findings(
        record,
        binding,
        &request.expected,
        &source.qualification_root,
        findings,
        action,
    )?;
    let workset = &progress.workset;
    if roots::workset_root(workset)? != workset.root
        || workset.attempt_id != *record.id()
        || workset.workset_policy != binding.workset_policy
        || &workset.head != super::super::workspace::head_commit(&request.workspace_binding.head)
        || !ordered(&workset.tracked_changes)
        || !ordered(&workset.untracked_added)
        || !ordered(&workset.ignored_added)
        || !ordered(&progress.raw_cumulative_paths)
        || !ordered(&progress.cumulative_paths)
        || !ordered(&progress.gitlink_roots)
    {
        return Err(invalid("invalid progress workset"));
    }
    match (
        binding
            .workset_policy
            .as_ref()
            .and_then(|policy| policy.canonical_projection),
        progress.cumulative_projection.as_ref(),
    ) {
        (Some(version), Some(projection))
            if projection.version == version
                && projection.source.generation_id() == record.generation_id()
                && projection.source.matches_project(record.project_id())
                && projection.source.sequence() == request.expected.sequence
                && projection.source.event_digest() == Some(&request.expected.event_digest)
                && projection.raw_changed_paths == progress.raw_cumulative_paths
                && projection.validate(
                    record.original_delivery_base(),
                    &workset.head,
                    &progress.cumulative_paths,
                ) => {}
        (None, None) if progress.raw_cumulative_paths == progress.cumulative_paths => {}
        _ => {
            return Err(invalid(
                "progress projection differs from its exact cut/range",
            ));
        }
    }
    if matches!(
        request.action(),
        AttemptCurrentActionV1::Submit | AttemptCurrentActionV1::Continue
    ) {
        super::super::workspace::require_clean_workset(workset, record.id())?;
        if request.action() == AttemptCurrentActionV1::Submit
            && (workset.head == *record.original_delivery_base()
                || progress.cumulative_paths.is_empty())
        {
            return Err(failure(
                Code::EmptyFixedDiff,
                "Submit requires a nonempty cumulative delivery",
            ));
        }
    }
    let mut expected = progress.cumulative_paths.clone();
    expected.extend(super::super::workspace::paths_for(workset));
    let expected = normalized_paths(&expected);
    if !progress
        .paths
        .iter()
        .map(|row| &row.path)
        .eq(expected.iter())
    {
        return Err(invalid(
            "progress path observations do not cover the complete range/workset",
        ));
    }
    authorize_paths(record, &binding.allowed_paths, progress, &expected)?;
    if request.action() != AttemptCurrentActionV1::Continue {
        progress_participants(progress)?;
    }
    Ok(())
}

pub(super) fn check_finding_basis(
    record: &AttemptCurrentRecordV1,
    binding: &AttemptCurrentBindingV1,
    cut: &AttemptCurrentCutV1,
    qualification: &Sha256Digest,
    findings: &AttemptFindingFactsV1,
) -> Result<(), Error> {
    if findings.schema_version != 2
        || findings.project_id != *record.project_id()
        || findings.generation_id != *record.generation_id()
        || findings.work_package_id != *record.work_package_id()
        || findings.attempt_id.as_ref() != Some(record.id())
        || findings.binding_root.as_ref() != Some(&binding.root)
        || findings.finding_root != cut.finding_root
        || &findings.work_package_qualification_root != qualification
        || !findings
            .applicable
            .windows(2)
            .all(|rows| rows[0].finding_id < rows[1].finding_id)
        || findings
            .applicable
            .iter()
            .any(|finding| !ordered(&finding.blocked_actions))
    {
        return Err(failure(
            Code::UpstreamAuthority,
            "Finding facts mismatch the current binding/cut",
        ));
    }
    Ok(())
}

pub(super) fn check_current_findings(
    record: &AttemptCurrentRecordV1,
    binding: &AttemptCurrentBindingV1,
    cut: &AttemptCurrentCutV1,
    qualification: &Sha256Digest,
    findings: &AttemptFindingFactsV1,
    action: AttemptFindingActionV1,
) -> Result<(), Error> {
    check_finding_basis(record, binding, cut, qualification, findings)?;
    if findings
        .applicable
        .iter()
        .any(|finding| finding.blocked_actions.contains(&action))
    {
        return Err(failure(
            Code::UpstreamAuthority,
            "Finding facts block the current action",
        ));
    }
    Ok(())
}

fn authorize_paths(
    record: &AttemptCurrentRecordV1,
    allowed_paths: &[RepoRelativePath],
    progress: &AttemptProgressRecordV1,
    paths: &[RepoRelativePath],
) -> Result<(), Error> {
    authorize_recorded_paths(
        record,
        allowed_paths,
        &progress.workspace,
        &progress.gitlink_roots,
        &progress.paths,
        paths,
    )
}

pub(super) fn authorize_recorded_paths(
    record: &AttemptCurrentRecordV1,
    allowed_paths: &[RepoRelativePath],
    workspace: &AttemptWorkspaceReceiptV1,
    gitlink_roots: &[RepoRelativePath],
    recorded_paths: &[RecordedPathV1],
    paths: &[RepoRelativePath],
) -> Result<(), Error> {
    let mut inventory = AttemptInventoryFactsV1 {
        accepted_head: workspace.binding.head.clone(),
        index_stamp: record.start_evidence.baseline.index_stamp,
        tracked: BTreeMap::new(),
        untracked: BTreeSet::new(),
        ignored: BTreeSet::new(),
        gitlinks: gitlink_roots.iter().cloned().collect(),
    };
    let mut observations = Vec::new();
    for row in recorded_paths {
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
                return Err(invalid("Prospective is not an inventory fact"));
            }
        }
        observations.push(AttemptPathObservationV1 {
            path: row.path.clone(),
            initial: row.initial.observation(),
            currently_ignored: row.currently_ignored,
            boundary: row.boundary.observation(),
        });
    }
    super::super::workspace::authorize_scope_paths(
        record.id(),
        allowed_paths,
        &inventory,
        paths,
        &observations,
        &mut AttemptStatsV1::default(),
    )
}

pub(super) fn validate_current_progress(
    record: &AttemptCurrentRecordV1,
) -> Result<(AttemptCurrentCoordinateV1, AttemptState), Error> {
    validate_contribution_steps(record)
}

pub(super) fn retained_ancestry(
    record: &AttemptCurrentRecordV1,
    count: usize,
    before_sequence: u64,
) -> Vec<GitCommitId> {
    let mut commits = vec![record.original_delivery_base().clone()];
    commits.extend(record.start_evidence.saved_ancestry_commits.iter().cloned());
    commits.extend(
        record
            .bindings
            .iter()
            .skip(1)
            .filter(|binding| binding.introduced_at.sequence < before_sequence)
            .map(|binding| {
                super::super::workspace::head_commit(&binding.workspace.binding.head).clone()
            }),
    );
    commits.extend(
        record
            .saved_candidates
            .iter()
            .take(count)
            .map(|saved| saved.commit.clone()),
    );
    commits.extend(
        record
            .closed_review_cycles
            .iter()
            .filter(|cycle| {
                coordinate(&cycle.submission.request).is_ok_and(|at| at.sequence < before_sequence)
            })
            .map(|cycle| cycle.candidate.commit.clone()),
    );
    commits.sort();
    commits.dedup();
    commits
}

/// One chronological walk reconstructs participation, saved boundaries and the
/// lifecycle gaps between Submit and the next contribution. Replaced checkpoint
/// bodies stay retired; all Submit/CR/Resume originals remain necessary facts.
pub(super) fn validate_contribution_steps(
    record: &AttemptCurrentRecordV1,
) -> Result<(AttemptCurrentCoordinateV1, AttemptState), Error> {
    let mut participants = DeclaredParticipantBasisV1::extend(
        record.generation_id().clone(),
        Some(&record.starting_participants),
        participant_content_root(record)?,
        start_contributions(record),
    )
    .map_err(invalid)?;
    let additions_count = record
        .contribution_steps
        .iter()
        .filter(|s| s.saved_candidate.is_some())
        .count();
    let mut saved_count = record
        .saved_candidates
        .len()
        .checked_sub(additions_count)
        .ok_or_else(|| invalid("saved facts omit contribution boundaries"))?;
    let mut saved_roots = BTreeSet::new();
    if record
        .saved_candidates
        .iter()
        .any(|saved| !saved_roots.insert(&saved.candidate_root))
    {
        return Err(invalid("duplicate saved candidate reference"));
    }
    let mut at = start_coordinate(&record.start_request)?;
    let mut state = AttemptState::InProgress;
    let mut operations = BTreeSet::new();
    operations.insert((at.operation_epoch, at.operation_id.clone()));
    let mut cycles = BTreeMap::new();
    let mut previous_cycle = 0;
    for cycle in &record.closed_review_cycles {
        let submitted = coordinate(&cycle.submission.request)?;
        if submitted.sequence <= previous_cycle
            || cycles.insert(submitted, cycle).is_some()
            || rooted(cycle, "root", "keelume.attempt.closed-review-cycle.v1")? != cycle.root
        {
            return Err(invalid(
                "closed cycles are duplicated, unordered or corrupt",
            ));
        }
        previous_cycle = cycle.resume.coordinate()?.sequence;
    }
    if record.controlled_saves.windows(2).any(|pair| {
        pair[0].coordinate().map(|at| at.sequence).ok()
            >= pair[1].coordinate().map(|at| at.sequence).ok()
    }) {
        return Err(invalid("controlled saves are not chronologically ordered"));
    }
    let mut used_cycles = BTreeSet::new();
    let mut used_bindings = BTreeSet::new();
    let mut used_saves = BTreeSet::new();
    let mut used_checkpoint = false;
    let mut used_submission = false;
    for step in &record.contribution_steps {
        if state != AttemptState::InProgress
            || step.previous_coordinate != at
            || step.coordinate.sequence <= at.sequence
            || step.coordinate.sequence > record.last_coordinate.sequence
            || step.previous_participant_root != *participants.root()
            || step.saved_candidate_count != saved_count as u64
            || !operations.insert((
                step.coordinate.operation_epoch,
                step.coordinate.operation_id.clone(),
            ))
        {
            return Err(invalid(
                "current contribution lost its state or actual predecessor",
            ));
        }
        let mandatory = DeclaredContributionV1 {
            declared_reference: record.implementer_reference().clone(),
            role: DeclaredContributionRoleV1::Implementer,
            source_operation_epoch: step.coordinate.operation_epoch,
            source_operation_id: step.coordinate.operation_id.clone(),
            target: DeclaredContributionTargetV1::Attempt {
                attempt_id: record.id().clone(),
            },
        };
        if !step.additions.contains(&mandatory) {
            return Err(invalid("contribution step lacks its implementer"));
        }
        let check_progress = |proof: &AttemptProgressRecordV1| -> Result<(), Error> {
            validate_progress(record, proof)?;
            if coordinate(&proof.request)? != step.coordinate
                || proof.root != step.content_root
                || proof.previous_participants != participants
                || proof.previous_last_coordinate != at
                || proof.ancestry_commits
                    != retained_ancestry(record, saved_count, step.coordinate.sequence)
                || progress_additions(&proof.request)? != step.additions
            {
                return Err(invalid(
                    "retained progress differs from its chronological contribution",
                ));
            }
            Ok(())
        };
        match step.action {
            AttemptCurrentActionV1::Checkpoint => {
                if step.additions.iter().any(|row| {
                    row.source_operation_epoch != step.coordinate.operation_epoch
                        || row.source_operation_id != step.coordinate.operation_id
                        || row.target != mandatory.target
                }) {
                    return Err(invalid(
                        "checkpoint contribution belongs to another operation",
                    ));
                }
                if let Some(proof) = record.latest_checkpoint.as_ref().filter(|proof| {
                    coordinate(&proof.request).ok().as_ref() == Some(&step.coordinate)
                }) {
                    check_progress(proof)?;
                    used_checkpoint = true;
                }
            }
            AttemptCurrentActionV1::Submit => {
                let proof = record
                    .submission_for_coordinate(&step.coordinate)
                    .ok_or_else(|| {
                        invalid("Submit contribution lacks its exact retained original")
                    })?;
                check_progress(proof)?;
            }
            AttemptCurrentActionV1::Continue => {
                let binding = record
                    .bindings
                    .iter()
                    .find(|binding| binding.introduced_at == step.coordinate)
                    .ok_or_else(|| invalid("Continue contribution lacks its binding"))?;
                let continuation = binding
                    .continuation
                    .as_ref()
                    .ok_or_else(|| invalid("Continue binding lacks its original"))?;
                let proof = &continuation.progress;
                validate_progress(record, proof)?;
                if proof.previous_participants != participants
                    || proof.previous_last_coordinate != at
                    || proof.ancestry_commits
                        != retained_ancestry(record, saved_count, step.coordinate.sequence)
                    || continuation.saved_candidate_count != saved_count as u64
                    || binding.root != step.content_root
                    || continuation::additions(binding)? != step.additions
                    || !used_bindings.insert(binding.introduced_at.clone())
                {
                    return Err(invalid("Continue contribution differs from its binding"));
                }
            }
            AttemptCurrentActionV1::Save => {
                let saved = record
                    .controlled_saves
                    .iter()
                    .find(|saved| saved.coordinate().ok().as_ref() == Some(&step.coordinate))
                    .ok_or_else(|| invalid("Save contribution lacks its original"))?;
                saved.validate(record)?;
                if saved.previous_participants() != &participants
                    || saved.previous_coordinate() != &at
                    || saved.ancestry()
                        != retained_ancestry(record, saved_count, step.coordinate.sequence)
                    || saved.saved_count()? != saved_count
                    || saved.candidate_ref().candidate_root != step.content_root
                    || saved.additions() != step.additions
                    || !used_saves.insert(step.coordinate.clone())
                {
                    return Err(invalid("Save contribution differs from its saved fact"));
                }
            }
            _ => return Err(invalid("unsupported current contribution producer")),
        }
        let saves = matches!(
            step.action,
            AttemptCurrentActionV1::Checkpoint | AttemptCurrentActionV1::Save
        );
        if saves != step.saved_candidate.is_some() {
            return Err(invalid("contribution saved boundary is missing or surplus"));
        }
        if let Some(saved) = &step.saved_candidate {
            if saved.candidate_root != step.content_root
                || record.saved_candidates.get(saved_count) != Some(saved)
            {
                return Err(invalid("contribution saved boundary differs"));
            }
            saved_count += 1;
        }
        participants = DeclaredParticipantBasisV1::extend(
            record.generation_id().clone(),
            Some(&participants),
            step.content_root.clone(),
            step.additions.clone(),
        )
        .map_err(invalid)?;
        if participants.root() != &step.participant_root {
            return Err(invalid("contribution participant result differs"));
        }
        at = step.coordinate.clone();
        if step.action == AttemptCurrentActionV1::Submit {
            let submission = record
                .submission_for_coordinate(&at)
                .expect("checked Submit");
            let candidate = fixed_candidate(record, submission)?;
            state = AttemptState::ReviewPending;
            if let Some(cycle) = cycles.get(&at) {
                if cycle.candidate.as_ref() != &candidate || !used_cycles.insert(at.clone()) {
                    return Err(invalid(
                        "closed cycle candidate differs from original Submit",
                    ));
                }
                validate_review_record(record, submission, &candidate, &cycle.review)?;
                validate_resume_record(record, &candidate, &cycle.review, &cycle.resume)?;
                for lifecycle in [cycle.review.coordinate()?, cycle.resume.coordinate()?] {
                    if lifecycle.sequence <= at.sequence
                        || lifecycle.sequence > record.last_coordinate.sequence
                        || !operations
                            .insert((lifecycle.operation_epoch, lifecycle.operation_id.clone()))
                    {
                        return Err(invalid("closed cycle lifecycle chronology differs"));
                    }
                    at = lifecycle;
                }
                state = AttemptState::InProgress;
            } else {
                if record.submission.as_ref() != Some(submission)
                    || record.current_candidate.as_ref() != Some(&candidate)
                    || used_submission
                {
                    return Err(invalid("active Submit differs from its exact candidate"));
                }
                used_submission = true;
                if let Some(review) = &record.active_review {
                    validate_review_record(record, submission, &candidate, review)?;
                    let reviewed = review.coordinate()?;
                    if reviewed.sequence <= at.sequence
                        || reviewed.sequence > record.last_coordinate.sequence
                        || !operations
                            .insert((reviewed.operation_epoch, reviewed.operation_id.clone()))
                    {
                        return Err(invalid("active Review chronology differs"));
                    }
                    at = reviewed;
                    state = match review.request.verdict {
                        keelume_model::ReviewVerdict::Pass => AttemptState::Accepted,
                        keelume_model::ReviewVerdict::ChangesRequested => {
                            AttemptState::ChangesRequested
                        }
                    };
                }
            }
        }
    }
    if participants != record.participant_basis
        || saved_count != record.saved_candidates.len()
        || used_cycles.len() != record.closed_review_cycles.len()
        || used_bindings.len() + 1 != record.bindings.len()
        || used_saves.len() != record.controlled_saves.len()
        || used_checkpoint != record.latest_checkpoint.is_some()
        || used_submission != record.submission.is_some()
        || record.submission.is_some() != record.current_candidate.is_some()
        || (record.active_review.is_some() && !used_submission)
    {
        return Err(invalid(
            "chronology omits retained contribution, cycle or active proof",
        ));
    }
    Ok((at, state))
}
