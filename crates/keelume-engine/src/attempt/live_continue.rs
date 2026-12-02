//! Approved continuation. WorkPackage owns both closed successor bases; Attempt owns
//! old-scope work, participation, workspace and conflict admission.
use super::*;

impl AttemptCurrentV2 {
    fn continue_source(
        &self,
        request: &AttemptProgressRequestV1,
        owners: AttemptContinueOwnerFactsV1<'_>,
    ) -> Result<AttemptWorkPackageApprovalSourceV1, Error> {
        let previous = self.progress_subject(request)?;
        let AttemptProgressContentV1::Continue {
            target_work_package_spec_ref,
            expected_successor_root,
            ..
        } = &request.content
        else {
            return Err(invalid("expected Continue request"));
        };
        if previous.work_package_spec_ref() == target_work_package_spec_ref {
            return Err(failure(
                Code::WorkPackageSpecNotCurrent,
                "Save-only current approval cannot create a Continue binding",
            ));
        }
        self.scope_successor_source(
            previous,
            &request.expected,
            target_work_package_spec_ref,
            expected_successor_root,
            owners,
        )
    }

    // Save and Continue share WorkPackage's successor proof, not their workspace or
    // authorization premises. In particular the old binding need not still
    // qualify for an ordinary write lease.
    pub(super) fn scope_successor_source(
        &self,
        previous: &AttemptCurrentRecordV1,
        cut: &AttemptCurrentCutV1,
        target: &WorkPackageSpecRef,
        expected_successor_root: &Sha256Digest,
        owners: AttemptContinueOwnerFactsV1<'_>,
    ) -> Result<AttemptWorkPackageApprovalSourceV1, Error> {
        let facts = owners.current;
        previous
            .binding()
            .work_package_source
            .validate_original(owners.before)?;
        if previous.allowed_paths()
            != normalized_paths(&owners.before.record().candidate().allowed_paths)
            || previous.workset_policy()
                != owners.before.record().candidate().workset_policy.as_ref()
            || previous.workset_policy()
                != facts.original.record().candidate().workset_policy.as_ref()
            || facts.qualified.selected_plan_ref()
                != &previous.binding().work_package_source.selected_plan_ref
            || facts.qualified.project_id() != previous.project_id()
            || facts.qualified.generation_id() != previous.generation_id()
            || facts.qualified.planning_root() != &cut.planning_root
            || facts.qualified.work_package_root() != &cut.work_package_root
            || !facts.qualified.in_selected_frontier()
            || target != facts.qualified.approved_ref()
            || !owners
                .successor
                .matches_originals(owners.before, facts.original, facts.qualified)
            || !owners.authority_originals.matches_originals(
                owners.before,
                facts.original,
                facts.qualified,
                owners.successor,
            )
            || owners.authority_originals.source_cut() != cut.sequence
            || &owners
                .successor
                .root()
                .map_err(|error| invalid(error.to_string()))?
                != expected_successor_root
        {
            return Err(failure(
                Code::WorkPackageSpecNotCurrent,
                "Approved successor differs from its current originals",
            ));
        }
        self.check_dependencies(facts.qualified, facts.dependencies)?;
        AttemptWorkPackageApprovalSourceV1::prepare(facts.qualified, facts.original, cut.sequence)
    }

    pub fn prepare_continue(
        &self,
        profile: &CurrentProfile,
        request: AttemptProgressRequestV1,
        observed: &AttemptCurrentCutV1,
        owners: AttemptContinueOwnerFactsV1<'_>,
        facts: &AttemptProgressWorkspaceFactsV1,
    ) -> Result<PreparedAttemptCurrentV1, Error> {
        let command = AttemptCurrentRequestV1::Progress(request.clone());
        self.check_cut(profile, &command, observed)?;
        let source = self.continue_source(&request, owners)?;
        let previous = self.progress_subject(&request)?;
        let progress =
            Self::capture_progress(previous, request, source, owners.current.findings, facts)?;
        let binding = continuation_binding(previous, progress, owners)?;
        let next = self.reduce_continue(binding, RepositoryCheck::Admission)?;
        self.stage(command, next)
    }

    pub(super) fn replay_continue(
        &self,
        request: &AttemptProgressRequestV1,
        supplied: &AttemptCurrentBindingV1,
        owners: AttemptContinueOwnerFactsV1<'_>,
    ) -> Result<AttemptCurrentRecordV1, Error> {
        let source = self.continue_source(request, owners)?;
        let previous = self.progress_subject(request)?;
        let progress = &supplied
            .continuation
            .as_ref()
            .ok_or_else(|| invalid("Continue lacks evidence"))?
            .progress;
        if &progress.request != request
            || progress.work_package_source != source
            || &progress.findings != owners.current.findings
        {
            return Err(invalid("Continue differs from original-cut facts"));
        }
        let binding = continuation_binding(previous, progress.clone(), owners)?;
        if &binding != supplied {
            return Err(invalid(
                "Continue binding differs from WorkPackage-owned successor",
            ));
        }
        self.reduce_continue(binding, RepositoryCheck::Recorded)
    }

    pub(super) fn reduce_continue(
        &self,
        binding: AttemptCurrentBindingV1,
        check: RepositoryCheck,
    ) -> Result<AttemptCurrentRecordV1, Error> {
        let evidence = binding
            .continuation
            .as_ref()
            .ok_or_else(|| invalid("Continue lacks evidence"))?;
        let progress = &evidence.progress;
        let previous = self.progress_subject(&progress.request)?;
        if progress.previous_last_coordinate != previous.last_coordinate
            || progress.previous_participants != previous.participant_basis
            || progress.ancestry_commits != previous.required_ancestry_commits()
            || evidence.saved_candidate_count != previous.saved_candidates.len() as u64
        {
            return Err(invalid("Continue did not retain its actual predecessor"));
        }
        let mut next = previous.clone();
        next.participant_basis = participants(&binding)?;
        next.contribution_steps.push(progress::contribution_step(
            previous,
            AttemptCurrentActionV1::Continue,
            binding.introduced_at.clone(),
            binding.root.clone(),
            additions(&binding)?,
            &next.participant_basis,
            None,
        ));
        next.last_coordinate = binding.introduced_at.clone();
        next.bindings.push(binding);
        next.root = rooted(&next, "root", "keelume.attempt.record.v1")?;
        self.validate_record(&next)?;
        for other in self.current_records() {
            if other.id() != next.id() && other.state() == AttemptState::InProgress {
                check.check_scope_pair(other, &next)?;
            }
        }
        Ok(next)
    }
}

fn continuation_binding(
    previous: &AttemptCurrentRecordV1,
    progress: AttemptProgressRecordV1,
    owners: AttemptContinueOwnerFactsV1<'_>,
) -> Result<AttemptCurrentBindingV1, Error> {
    let original = owners.current.original.record();
    let mut binding = AttemptCurrentBindingV1 {
        sequence: previous
            .binding()
            .sequence
            .checked_add(1)
            .ok_or_else(|| invalid("binding sequence overflow"))?,
        introduced_at: progress::coordinate(&progress.request)?,
        previous_binding_root: Some(previous.binding_root().clone()),
        work_package_source: progress.work_package_source.clone(),
        allowed_paths: normalized_paths(&original.candidate().allowed_paths),
        workset_policy: original.candidate().workset_policy.clone(),
        workspace: progress.workspace.clone(),
        continuation: Some(AttemptBindingContinuationV1 {
            progress,
            work_package_participants: original.participant_basis().clone(),
            authority_originals: owners.authority_originals.to_payload().clone(),
            saved_candidate_count: previous.saved_candidates.len() as u64,
        }),
        root: keelume_model::Sha256Digest::zero(),
    };
    binding.root = rooted(&binding, "root", "keelume.attempt.binding.v2")?;
    Ok(binding)
}

pub(super) fn additions(
    binding: &AttemptCurrentBindingV1,
) -> Result<Vec<DeclaredContributionV1>, Error> {
    let evidence = binding
        .continuation
        .as_ref()
        .ok_or_else(|| invalid("Continue lacks participants"))?;
    let request = &evidence.progress.request;
    let mut additions = evidence.work_package_participants.participants().to_vec();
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

pub(super) fn participants(
    binding: &AttemptCurrentBindingV1,
) -> Result<DeclaredParticipantBasisV1, Error> {
    let evidence = binding
        .continuation
        .as_ref()
        .ok_or_else(|| invalid("Continue lacks participants"))?;
    DeclaredParticipantBasisV1::extend(
        evidence.progress.request.generation_id.clone(),
        Some(&evidence.progress.previous_participants),
        binding.root.clone(),
        additions(binding)?,
    )
    .map_err(invalid)
}

pub(super) fn validate_bindings(record: &AttemptCurrentRecordV1) -> Result<(), Error> {
    for pair in record.bindings.windows(2) {
        let (before, binding) = (&pair[0], &pair[1]);
        let evidence = binding
            .continuation
            .as_ref()
            .ok_or_else(|| invalid("added binding lacks Continue producer"))?;
        let progress = &evidence.progress;
        let request = &progress.request;
        let AttemptProgressContentV1::Continue {
            target_work_package_spec_ref,
            expected_successor_root,
            ..
        } = &request.content
        else {
            return Err(invalid("binding producer is not Continue"));
        };
        binding.work_package_source.validate()?;
        if binding.sequence
            != before
                .sequence
                .checked_add(1)
                .ok_or_else(|| invalid("binding sequence overflow"))?
            || binding.previous_binding_root.as_ref() != Some(&before.root)
            || request.expected_binding_root != before.root
            || binding.introduced_at != progress::coordinate(request)?
            || binding.introduced_at.sequence <= before.introduced_at.sequence
            || binding.work_package_source != progress.work_package_source
            || binding.work_package_source.approved_ref != *target_work_package_spec_ref
            || binding.work_package_source.approved_ref == before.work_package_source.approved_ref
            || binding.work_package_source.approved_ref.work_package_id != *record.work_package_id()
            || binding.work_package_source.selected_plan_ref
                != before.work_package_source.selected_plan_ref
            || binding.workset_policy != before.workset_policy
            || !ordered(&binding.allowed_paths)
            || binding.allowed_paths.is_empty()
            || binding.workspace != progress.workspace
            || evidence.work_package_participants.root()
                != &binding
                    .work_package_source
                    .work_package_participant_basis_root
            || evidence.work_package_participants.generation_id() != record.generation_id()
            || rooted(binding, "root", "keelume.attempt.binding.v2")? != binding.root
            || roots::digest(
                &json!({"domain":"keelume.work_package.approved-successor.v1",
                    "conclusion":evidence.authority_originals.as_value()["successor"]}),
            )? != *expected_successor_root
        {
            return Err(invalid("invalid retained Continue binding chain"));
        }
        // This checks binding structure only. All historical acquisition paths
        // also restore the compact originals through the WorkPackage owner.
    }
    Ok(())
}
