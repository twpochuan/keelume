use keelume_model::artifact::ArtifactRef;
use keelume_model::declaration::DeclarationPayload;
use keelume_model::{
    DeclarationState, PlanRef, ProjectId, Revision, Sha256Digest, validate_declaration_transition,
};
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::{Compiler, compile::sha256};

use super::{
    PlanRevisionRecord, PlanningCommand, PlanningError, PlanningErrorCode, PlanningState,
    PlanningStateRoot, SurveyRevisionRecord, SurveyRevisionRef,
};

#[derive(Clone, Debug)]
pub(crate) enum ValidatedTransition {
    Survey {
        transition: &'static str,
        previous: Option<SurveyRevisionRef>,
        candidate: SurveyRevisionRef,
        state: DeclarationState,
        semantic_digest: Sha256Digest,
    },
    Plan {
        transition: &'static str,
        previous: Option<PlanRef>,
        candidate: PlanRef,
        state: DeclarationState,
        semantic_digest: Sha256Digest,
        participant_basis: Option<crate::identity::ParticipantBasisV3>,
    },
    Selection {
        previous_selection: Option<PlanRef>,
        selected_plan: PlanRef,
    },
}

impl ValidatedTransition {
    pub(crate) fn semantic_digest(&self) -> Option<&Sha256Digest> {
        match self {
            Self::Survey {
                semantic_digest, ..
            }
            | Self::Plan {
                semantic_digest, ..
            } => Some(semantic_digest),
            Self::Selection { .. } => None,
        }
    }
}

pub(crate) fn initial_state(project_id: ProjectId) -> Result<PlanningState, PlanningError> {
    let mut state = PlanningState {
        project_id,
        surveys: Default::default(),
        plans: Default::default(),
        selected_plan: None,
        root: PlanningStateRoot(sha256(b"")),
    };
    state.root = state_root(&state)?;
    Ok(state)
}

pub(crate) fn validate_command(
    state: &PlanningState,
    command: &PlanningCommand,
) -> Result<ValidatedTransition, PlanningError> {
    match command {
        PlanningCommand::SaveSurveyDraft {
            previous,
            candidate,
            ..
        } => {
            require_project(state, &candidate.project_id)?;
            if candidate.state != DeclarationState::Draft {
                return Err(illegal("Survey revisions must remain Draft"));
            }
            let records = state.surveys.get(&candidate.id);
            let transition = match (records, previous) {
                (None, None) => {
                    require_first_revision(candidate.revision)?;
                    "create_draft"
                }
                (Some(records), Some(previous)) => {
                    let latest = records.last().expect("stored revision list is non-empty");
                    if &latest.reference != previous || previous.survey_id != candidate.id {
                        return Err(PlanningError::new(
                            PlanningErrorCode::NotLatestDraft,
                            "survey previous ref is not the latest Draft",
                        ));
                    }
                    if latest.state != DeclarationState::Draft {
                        return Err(PlanningError::new(
                            PlanningErrorCode::NotLatestDraft,
                            "survey latest revision is not Draft",
                        ));
                    }
                    require_next_revision(previous.revision, candidate.revision)?;
                    "revise_draft"
                }
                (None, Some(_)) | (Some(_), None) => {
                    return Err(PlanningError::new(
                        PlanningErrorCode::UnknownPreviousRevision,
                        "survey previous ref does not match existing history",
                    ));
                }
            };
            Ok(ValidatedTransition::Survey {
                transition,
                previous: previous.clone(),
                candidate: SurveyRevisionRef {
                    survey_id: candidate.id.clone(),
                    revision: candidate.revision,
                },
                state: candidate.state,
                semantic_digest: semantic_digest(DeclarationPayload::Survey(candidate.clone()))?,
            })
        }
        PlanningCommand::SavePlanDraft {
            previous,
            candidate,
            ..
        } => {
            require_project(state, &candidate.project_id)?;
            if candidate.state != DeclarationState::Draft {
                return Err(illegal("SavePlanDraft candidate must be Draft"));
            }
            let records = state.plans.get(&candidate.id);
            let transition = match (records, previous) {
                (None, None) => {
                    require_first_revision(candidate.revision)?;
                    "create_draft"
                }
                (Some(records), Some(previous)) => {
                    let latest = records.last().expect("stored revision list is non-empty");
                    if &latest.reference != previous || previous.plan_id != candidate.id {
                        return Err(PlanningError::new(
                            PlanningErrorCode::NotLatestDraft,
                            "plan previous ref is not the latest revision",
                        ));
                    }
                    if !matches!(
                        latest.state,
                        DeclarationState::Draft | DeclarationState::Approved
                    ) {
                        return Err(PlanningError::new(
                            PlanningErrorCode::NotLatestDraft,
                            "plan latest revision is neither Draft nor Approved",
                        ));
                    }
                    require_next_revision(previous.revision, candidate.revision)?;
                    "revise_draft"
                }
                (None, Some(_)) | (Some(_), None) => {
                    return Err(PlanningError::new(
                        PlanningErrorCode::UnknownPreviousRevision,
                        "plan previous ref does not match existing history",
                    ));
                }
            };
            Ok(plan_transition(
                transition,
                previous.clone(),
                candidate,
                semantic_digest(DeclarationPayload::Plan(candidate.clone()))?,
            ))
        }
        PlanningCommand::FreezePlan {
            previous,
            candidate,
            ..
        } => {
            require_project(state, &candidate.project_id)?;
            let latest = latest_plan(state, previous, PlanningErrorCode::NotLatestDraft)?;
            if latest.state != DeclarationState::Draft {
                return Err(PlanningError::new(
                    PlanningErrorCode::NotLatestDraft,
                    "FreezePlan previous revision is not the latest Draft",
                ));
            }
            require_same_plan(previous, candidate)?;
            require_next_revision(previous.revision, candidate.revision)?;
            validate_declaration_transition(latest.state, candidate.state)
                .map_err(|error| illegal(error.to_string()))?;
            let digest = semantic_digest(DeclarationPayload::Plan(candidate.clone()))?;
            require_semantic_equal(&latest.semantic_digest, &digest)?;
            validate_present_responsibilities(candidate)?;
            Ok(plan_transition(
                "freeze",
                Some(previous.clone()),
                candidate,
                digest,
            ))
        }
        PlanningCommand::ReviseFrozenPlan {
            authorization,
            candidate,
            ..
        } => {
            require_project(state, &candidate.project_id)?;
            let previous = authorization.previous_frozen();
            let latest = latest_plan(state, previous, PlanningErrorCode::NotLatestFrozen)?;
            if latest.state != DeclarationState::Frozen {
                return Err(PlanningError::new(
                    PlanningErrorCode::NotLatestFrozen,
                    "correction previous revision is not the latest Frozen candidate",
                ));
            }
            require_same_plan(previous, candidate)?;
            require_next_revision(previous.revision, candidate.revision)?;
            if candidate.state != DeclarationState::Frozen {
                return Err(illegal("corrected Plan candidate must remain Frozen"));
            }
            if &latest.semantic_digest != authorization.previous_semantic_digest() {
                return Err(PlanningError::new(
                    PlanningErrorCode::PublicationRequired,
                    "correction authorization does not bind the previous semantic digest",
                ));
            }
            let digest = semantic_digest(DeclarationPayload::Plan(candidate.clone()))?;
            if &digest != authorization.replacement_semantic_digest() {
                return Err(PlanningError::new(
                    PlanningErrorCode::PublicationRequired,
                    "correction authorization does not bind the replacement semantic digest",
                ));
            }
            if digest == latest.semantic_digest {
                return Err(PlanningError::new(
                    PlanningErrorCode::CandidateCorrectionUnchanged,
                    "Frozen correction must change the semantic projection",
                ));
            }
            validate_present_responsibilities(candidate)?;
            Ok(plan_transition(
                "revise_frozen",
                Some(previous.clone()),
                candidate,
                digest,
            ))
        }
        PlanningCommand::ApprovePlan {
            authorization,
            candidate,
            ..
        } => {
            require_project(state, &candidate.project_id)?;
            let previous = authorization.reviewed_frozen();
            let latest = latest_plan(state, previous, PlanningErrorCode::NotLatestFrozen)?;
            if latest.state != DeclarationState::Frozen {
                return Err(PlanningError::new(
                    PlanningErrorCode::NotLatestFrozen,
                    "approval subject is not the latest Frozen candidate",
                ));
            }
            require_same_plan(previous, candidate)?;
            require_next_revision(previous.revision, candidate.revision)?;
            validate_declaration_transition(latest.state, candidate.state)
                .map_err(|error| illegal(error.to_string()))?;
            let digest = semantic_digest(DeclarationPayload::Plan(candidate.clone()))?;
            require_semantic_equal(&latest.semantic_digest, &digest)?;
            if &digest != authorization.candidate_semantic_digest() {
                return Err(PlanningError::new(
                    PlanningErrorCode::PublicationRequired,
                    "approval authorization does not bind the candidate semantic digest",
                ));
            }
            validate_present_responsibilities(candidate)?;
            Ok(plan_transition(
                "approve",
                Some(previous.clone()),
                candidate,
                digest,
            ))
        }
        PlanningCommand::SupersedePlan {
            authorization,
            candidate,
            ..
        } => {
            require_project(state, &candidate.project_id)?;
            let previous = authorization.previous_approved();
            if state.selected_plan.as_ref() == Some(previous) {
                return Err(PlanningError::new(
                    PlanningErrorCode::SelectedSupersession,
                    "selected Plan must be switched before it can be superseded",
                ));
            }
            let latest = latest_plan(state, previous, PlanningErrorCode::PublicationRequired)?;
            if latest.state != DeclarationState::Approved {
                return Err(PlanningError::new(
                    PlanningErrorCode::PublicationRequired,
                    "supersession subject is not the latest Approved Plan",
                ));
            }
            require_same_plan(previous, candidate)?;
            require_next_revision(previous.revision, candidate.revision)?;
            validate_declaration_transition(latest.state, candidate.state)
                .map_err(|error| illegal(error.to_string()))?;
            let digest = semantic_digest(DeclarationPayload::Plan(candidate.clone()))?;
            require_semantic_equal(&latest.semantic_digest, &digest)?;
            if &digest != authorization.candidate_semantic_digest() {
                return Err(PlanningError::new(
                    PlanningErrorCode::PublicationRequired,
                    "supersession authorization does not bind the candidate semantic digest",
                ));
            }
            validate_present_responsibilities(candidate)?;
            Ok(plan_transition(
                "supersede",
                Some(previous.clone()),
                candidate,
                digest,
            ))
        }
        PlanningCommand::SelectPlan {
            previous_selection,
            selected_plan,
        } => {
            if &state.selected_plan != previous_selection {
                return Err(PlanningError::new(
                    PlanningErrorCode::SelectionConflict,
                    "previous_selection does not equal the current exact PlanRef",
                ));
            }
            let records = state.plans.get(&selected_plan.plan_id).ok_or_else(|| {
                PlanningError::new(
                    PlanningErrorCode::UnknownSelection,
                    "selected Plan ID is unknown",
                )
            })?;
            let record = records
                .last()
                .filter(|record| &record.reference == selected_plan)
                .ok_or_else(|| {
                    PlanningError::new(
                        PlanningErrorCode::UnknownSelection,
                        "selected PlanRef is not the latest revision",
                    )
                })?;
            if record.state != DeclarationState::Approved {
                return Err(PlanningError::new(
                    PlanningErrorCode::SelectionNotApproved,
                    "selected PlanRef is not Approved",
                ));
            }
            Ok(ValidatedTransition::Selection {
                previous_selection: previous_selection.clone(),
                selected_plan: selected_plan.clone(),
            })
        }
    }
}

fn validate_present_responsibilities(
    candidate: &keelume_model::PlanRevision,
) -> Result<(), PlanningError> {
    // Legacy replay retains absence. Present contracts must never replay as
    // complete unless the same Planning owner validates their entire universe.
    if candidate.responsibility_contract.is_some() {
        crate::CoverageCompiler::validate_responsibility_contract(candidate).map_err(|error| {
            PlanningError::new(PlanningErrorCode::ResponsibilityContract, error.to_string())
        })?;
    }
    Ok(())
}

pub(crate) fn apply_transition(
    state: &PlanningState,
    transition: &ValidatedTransition,
    artifact: Option<ArtifactRef>,
) -> Result<PlanningState, PlanningError> {
    let mut next = state.clone();
    match transition {
        ValidatedTransition::Survey {
            previous,
            candidate,
            state,
            semantic_digest,
            ..
        } => {
            let artifact = require_artifact(artifact)?;
            next.surveys
                .entry(candidate.survey_id.clone())
                .or_default()
                .push(SurveyRevisionRecord {
                    reference: candidate.clone(),
                    state: *state,
                    artifact,
                    semantic_digest: semantic_digest.clone(),
                    previous: previous.clone(),
                });
        }
        ValidatedTransition::Plan {
            previous,
            candidate,
            state,
            semantic_digest,
            participant_basis,
            ..
        } => {
            let artifact = require_artifact(artifact)?;
            next.plans
                .entry(candidate.plan_id.clone())
                .or_default()
                .push(PlanRevisionRecord {
                    declared: None,
                    declared_approval: None,
                    reference: candidate.clone(),
                    state: *state,
                    artifact,
                    semantic_digest: semantic_digest.clone(),
                    previous: previous.clone(),
                    participant_basis: participant_basis.clone(),
                });
        }
        ValidatedTransition::Selection { selected_plan, .. } => {
            if artifact.is_some() {
                return Err(PlanningError::new(
                    PlanningErrorCode::InvalidEvent,
                    "selection transition cannot carry an artifact",
                ));
            }
            next.selected_plan = Some(selected_plan.clone());
        }
    }
    next.root = state_root(&next)?;
    Ok(next)
}

pub(crate) fn state_root(state: &PlanningState) -> Result<PlanningStateRoot, PlanningError> {
    state_root_from_rows(
        &state.project_id,
        state.selected_plan.as_ref(),
        state.plans.values().flatten(),
        state.surveys.values().flatten(),
    )
}

/// The original complete revision preimage, streamed one row at a time. This
/// removes the second all-history JSON tree, not the O(revision rows) hash cost.
/// Ordering is checked, but completeness still needs an independent owner root;
/// neither this arithmetic nor a caller-supplied row grants read/write authority.
pub(super) fn state_root_from_rows<'a>(
    project_id: &ProjectId,
    selected_plan: Option<&PlanRef>,
    plans: impl IntoIterator<Item = &'a PlanRevisionRecord>,
    surveys: impl IntoIterator<Item = &'a SurveyRevisionRecord>,
) -> Result<PlanningStateRoot, PlanningError> {
    let mut hash = Sha256::new();
    hash.update(b"{\"algorithm\":\"keelume-planning-state-v1\",\"plans\":[");
    let mut previous = None;
    for row in plans {
        let key = (&row.reference.plan_id, row.reference.revision);
        if let Some(prior) = previous {
            if prior >= key {
                return Err(root_order_error());
            }
            hash.update(b",");
        }
        // Legacy rows keep their exact preimage. A modern row uses an explicit
        // domain without rewriting earlier immutable revisions in mixed history.
        let value = if row.declared_approval.is_some() {
            json!({"algorithm":"keelume.plan.approved-revision.v1", "revision":row})
        } else if row.declared.is_some() {
            json!({"algorithm":"keelume.plan.revision.v1", "revision":row})
        } else if row.participant_basis.is_some() {
            json!({"algorithm":"keelume-planning-revision-v3", "revision":row})
        } else {
            json!(row)
        };
        hash.update(root_bytes(&value)?);
        previous = Some(key);
    }
    hash.update(b"],\"project_id\":");
    hash.update(root_bytes(&json!(project_id))?);
    hash.update(b",\"selected_plan\":");
    hash.update(root_bytes(&json!(selected_plan))?);
    hash.update(b",\"surveys\":[");
    let mut previous = None;
    for row in surveys {
        if let Some(prior) = previous {
            if prior >= &row.reference {
                return Err(root_order_error());
            }
            hash.update(b",");
        }
        hash.update(root_bytes(&json!({
            "artifact": row.artifact,
            "previous": row.previous,
            "reference": row.reference,
            "semantic_digest": row.semantic_digest,
            "state": row.state,
        }))?);
        previous = Some(&row.reference);
    }
    hash.update(b"]}");
    Ok(PlanningStateRoot(
        Sha256Digest::new(format!("sha256:{:x}", hash.finalize())).map_err(|error| {
            PlanningError::new(PlanningErrorCode::ResultingRootMismatch, error.to_string())
        })?,
    ))
}

fn root_bytes(value: &serde_json::Value) -> Result<Vec<u8>, PlanningError> {
    keelume_model::canonicalize_json_value_v1(value).map_err(|error| {
        PlanningError::new(PlanningErrorCode::ResultingRootMismatch, error.to_string())
    })
}

/// One complete-candidate gate for live Frozen publication and replay. In
/// particular, responsibility completeness alone does not prove graph validity.
pub(super) fn require_complete_declared_candidate<'a>(
    project: &'a keelume_model::Project,
    candidate: &'a keelume_model::PlanRevision,
) -> Result<crate::planning::coverage::CheckedCoverageV1<'a>, PlanningError> {
    use crate::planning::coverage::CoverageCompiler;
    if candidate.project_id != project.id {
        return Err(PlanningError::new(
            PlanningErrorCode::ProjectMismatch,
            "candidate does not belong to the canonical Project",
        ));
    }
    CoverageCompiler::validate_responsibility_contract(candidate).map_err(|error| {
        PlanningError::new(PlanningErrorCode::ResponsibilityContract, error.to_string())
    })?;
    CoverageCompiler::checked(project, candidate)
        .map_err(|error| PlanningError::new(PlanningErrorCode::CoverageFailure, error.to_string()))
}

pub(super) fn declared_state_root(
    project: &keelume_model::Project,
    generation: &keelume_model::GenerationId,
    state: &PlanningState,
) -> Result<PlanningStateRoot, PlanningError> {
    Ok(PlanningStateRoot(super::codec::declared_digest(&json!({
        "algorithm":"keelume.plan.state.v1", "protocol":keelume_model::NG_PROTOCOL,
        "generation_id":generation, "project":project, "revisions_root":state_root(state)?,
    }))?))
}

/// Shared candidate-content transition checks; no review or write authority.
pub(super) fn candidate_transition(
    project: &keelume_model::Project,
    previous: Option<&PlanRevisionRecord>,
    route: super::PlanCandidateRouteV1,
    candidate: &keelume_model::PlanRevision,
    markdown_body: &str,
) -> Result<(), PlanningError> {
    let previous = previous
        .map(PlanRevisionRecord::declared_content)
        .transpose()?;
    candidate_content_transition(
        project,
        previous.map(|(candidate, body, _)| (candidate, body)),
        route,
        candidate,
        markdown_body,
    )
}

pub(super) fn candidate_content_transition(
    project: &keelume_model::Project,
    previous: Option<(&keelume_model::PlanRevision, &str)>,
    route: super::PlanCandidateRouteV1,
    candidate: &keelume_model::PlanRevision,
    markdown_body: &str,
) -> Result<(), PlanningError> {
    use super::PlanCandidateRouteV1 as Route;
    if candidate.project_id != project.id {
        return Err(PlanningError::new(
            PlanningErrorCode::ProjectMismatch,
            "canonical Project mismatch",
        ));
    }
    match route {
        Route::SaveDraft => {
            if candidate.state != DeclarationState::Draft
                || previous.is_some_and(|(row, _)| {
                    !matches!(
                        row.state,
                        DeclarationState::Draft | DeclarationState::Approved
                    )
                })
            {
                return Err(PlanningError::new(
                    PlanningErrorCode::NotLatestDraft,
                    "save requires Draft and the actual latest Draft or Approved predecessor",
                ));
            }
        }
        Route::Freeze => {
            let (old, old_body) = previous.ok_or_else(|| {
                PlanningError::new(
                    PlanningErrorCode::NotLatestDraft,
                    "Freeze requires saved Draft",
                )
            })?;
            if old.state != DeclarationState::Draft || candidate.state != DeclarationState::Frozen {
                return Err(PlanningError::new(
                    PlanningErrorCode::NotLatestDraft,
                    "Freeze requires latest Draft to Frozen",
                ));
            }
            let mut promoted = old.clone();
            promoted.revision = candidate.revision;
            promoted.state = DeclarationState::Frozen;
            if promoted != *candidate || old_body != markdown_body {
                return Err(PlanningError::new(
                    PlanningErrorCode::SemanticTransitionChanged,
                    "Freeze must preserve the complete saved candidate and Markdown",
                ));
            }
            require_complete_declared_candidate(project, candidate)?;
        }
        Route::ReviseFrozen => {
            let (old, _) = previous.ok_or_else(|| {
                PlanningError::new(
                    PlanningErrorCode::NotLatestFrozen,
                    "revise requires saved Frozen",
                )
            })?;
            if old.state != DeclarationState::Frozen || candidate.state != DeclarationState::Frozen
            {
                return Err(PlanningError::new(
                    PlanningErrorCode::NotLatestFrozen,
                    "revise requires latest Frozen to Frozen",
                ));
            }
            require_complete_declared_candidate(project, candidate)?;
            // Meaningful change also includes typed correspondence. The full
            // request gate below checks that; orphan recognition has no request.
        }
    }
    Ok(())
}

/// The common save/freeze/revise policy, including the actual predecessor and
/// cumulative contribution successor. Authorization is checked by the caller.
pub(super) fn prepare_declared_revision(
    project: &keelume_model::Project,
    previous: Option<&PlanRevisionRecord>,
    request: &super::PlanCandidateRequestV1,
) -> Result<super::DeclaredPlanRevisionV1, PlanningError> {
    use super::PlanCandidateRouteV1 as Route;
    if request.project_id != project.id || request.candidate.project_id != project.id {
        return Err(PlanningError::new(
            PlanningErrorCode::ProjectMismatch,
            "canonical Project mismatch",
        ));
    }
    let prior = match previous {
        None => {
            if request.previous.is_some()
                || request.route != Route::SaveDraft
                || request.candidate.revision.get() != 1
            {
                return Err(PlanningError::new(
                    PlanningErrorCode::UnknownPreviousRevision,
                    "first candidate must be Draft revision 1 with null previous",
                ));
            }
            None
        }
        Some(record) => {
            if request.previous.as_ref() != Some(&record.reference)
                || request.candidate.id != record.reference.plan_id
            {
                return Err(PlanningError::new(
                    PlanningErrorCode::UnknownPreviousRevision,
                    "previous must identify the actual latest candidate",
                ));
            }
            if record.reference.revision.get().checked_add(1)
                != Some(request.candidate.revision.get())
            {
                return Err(PlanningError::new(
                    PlanningErrorCode::RevisionGap,
                    "candidate revision must advance exactly once",
                ));
            }
            Some(record.declared_content()?)
        }
    };
    candidate_transition(
        project,
        previous,
        request.route,
        &request.candidate,
        &request.markdown_body,
    )?;
    if matches!(request.route, Route::Freeze | Route::ReviseFrozen) {
        let old = previous
            .and_then(|row| row.declared.as_ref())
            .ok_or_else(|| {
                PlanningError::new(
                    PlanningErrorCode::GenerationMismatch,
                    "Freeze/revise require a genuine declared candidate predecessor",
                )
            })?;
        if request.route == Route::Freeze
            && old.request.commitment_correspondence != request.commitment_correspondence
        {
            return Err(PlanningError::new(
                PlanningErrorCode::SemanticTransitionChanged,
                "Freeze must preserve the exact saved commitment correspondence",
            ));
        }
        if request.route == Route::ReviseFrozen {
            let before = Compiler::semantic_projection(&DeclarationPayload::Plan(
                old.request.candidate.clone(),
            ))
            .map_err(|error| {
                PlanningError::new(PlanningErrorCode::InvalidRequest, error.to_string())
            })?;
            let after =
                Compiler::semantic_projection(&DeclarationPayload::Plan(request.candidate.clone()))
                    .map_err(|error| {
                        PlanningError::new(PlanningErrorCode::InvalidRequest, error.to_string())
                    })?;
            if before == after
                && old.request.commitment_correspondence == request.commitment_correspondence
            {
                return Err(PlanningError::new(
                    PlanningErrorCode::CandidateCorrectionUnchanged,
                    "normal revision must change candidate semantics or typed commitment correspondence",
                ));
            }
            let basis = request.revision_basis.as_ref().ok_or_else(|| {
                PlanningError::new(
                    PlanningErrorCode::RevisionAuthorizationRequired,
                    "revision review bindings are required",
                )
            })?;
            if &basis.participant_basis_root != old.participant_basis.root() {
                return Err(PlanningError::new(
                    PlanningErrorCode::ParticipantSuccessorRequired,
                    "revision must bind the actual predecessor participation root",
                ));
            }
        }
    }
    let candidate_root = request.candidate_content_root()?;
    let participant_basis = crate::identity::DeclaredParticipantBasisV1::extend(
        request.generation_id.clone(),
        prior.map(|(_, _, basis)| basis),
        candidate_root.clone(),
        request.declared_additions()?,
    )
    .map_err(|error| PlanningError::new(PlanningErrorCode::ParticipantSuccessorRequired, error))?;
    Ok(super::DeclaredPlanRevisionV1 {
        request: request.clone(),
        candidate_root,
        participant_basis,
    })
}

fn root_order_error() -> PlanningError {
    PlanningError::new(
        PlanningErrorCode::ResultingRootMismatch,
        "Planning root rows must be strictly ordered by owner ID and revision",
    )
}

#[test]
fn streamed_planning_root_preserves_complete_revision_preimage() {
    use keelume_model::{PlanId, SurveyId};
    let digest = sha256(b"row identity");
    let artifact = ArtifactRef {
        protocol: keelume_model::NG_PROTOCOL.to_owned(),
        generation_id: keelume_model::GenerationId::new(format!("sha256:{}", "1".repeat(64)))
            .unwrap(),
        path: "plans/a\"quoted\\path.md".into(),
        raw_digest: digest.clone(),
        content_digest: sha256(b"content"),
        semantic_digest: digest.clone(),
    };
    let reference = |id: &str, revision| PlanRef {
        plan_id: PlanId::new(id).unwrap(),
        revision: Revision::new(revision).unwrap(),
    };
    let mut state = initial_state(ProjectId::new("P-ROOT").unwrap()).unwrap();
    // Independent legacy oracle materializes the old full JSON tree. This test
    // protects root arithmetic, not validity of synthetic declarations/events.
    let legacy = |state: &PlanningState| {
        PlanningStateRoot(sha256(
            &root_bytes(&json!({
                "algorithm": "keelume-planning-state-v1",
                "plans": state.plans.values().flatten().collect::<Vec<_>>(),
                "project_id": state.project_id,
                "selected_plan": state.selected_plan,
                "surveys": state.surveys.values().flatten().collect::<Vec<_>>(),
            }))
            .unwrap(),
        ))
    };
    assert_eq!(state_root(&state).unwrap(), legacy(&state));
    for id in ["P-2", "P-10", "P-1"] {
        let records = (1..=12)
            .map(|revision| PlanRevisionRecord {
                declared: None,
                declared_approval: None,
                reference: reference(id, revision),
                state: if revision == 3 {
                    DeclarationState::Approved
                } else {
                    DeclarationState::Draft
                },
                artifact: artifact.clone(),
                semantic_digest: digest.clone(),
                previous: (revision > 1).then(|| reference(id, revision - 1)),
                participant_basis: None,
            })
            .collect();
        state.plans.insert(PlanId::new(id).unwrap(), records);
    }
    for id in ["S-2", "S-10"] {
        let survey = SurveyId::new(id).unwrap();
        state.surveys.insert(
            survey.clone(),
            (1..=2)
                .map(|revision| SurveyRevisionRecord {
                    reference: SurveyRevisionRef {
                        survey_id: survey.clone(),
                        revision: Revision::new(revision).unwrap(),
                    },
                    state: DeclarationState::Draft,
                    artifact: artifact.clone(),
                    semantic_digest: digest.clone(),
                    previous: (revision > 1).then(|| SurveyRevisionRef {
                        survey_id: survey.clone(),
                        revision: Revision::new(revision - 1).unwrap(),
                    }),
                })
                .collect(),
        );
    }
    assert_eq!(state_root(&state).unwrap(), legacy(&state));
    // A selected approved revision remains independent of a later Draft.
    state.selected_plan = Some(reference("P-1", 3));
    let expected = legacy(&state);
    let mut visits = 0;
    assert_eq!(
        state_root_from_rows(
            &state.project_id,
            state.selected_plan.as_ref(),
            state.plans.values().flatten().inspect(|_| visits += 1),
            state.surveys.values().flatten(),
        )
        .unwrap(),
        expected
    );
    assert_eq!(visits, 36);
    let first = &state.plans.values().next().unwrap()[0];
    for plans in [
        vec![first, first],
        state.plans.values().flatten().rev().collect(),
    ] {
        assert_eq!(
            state_root_from_rows(
                &state.project_id,
                state.selected_plan.as_ref(),
                plans,
                state.surveys.values().flatten(),
            )
            .unwrap_err()
            .code,
            PlanningErrorCode::ResultingRootMismatch
        );
    }
    let first_survey = &state.surveys.values().next().unwrap()[0];
    for surveys in [
        vec![first_survey, first_survey],
        state.surveys.values().flatten().rev().collect(),
    ] {
        assert_eq!(
            state_root_from_rows(
                &state.project_id,
                state.selected_plan.as_ref(),
                state.plans.values().flatten(),
                surveys,
            )
            .unwrap_err()
            .code,
            PlanningErrorCode::ResultingRootMismatch
        );
    }
    assert_ne!(
        state_root_from_rows(
            &state.project_id,
            state.selected_plan.as_ref(),
            state.plans.values().map(|rows| rows.last().unwrap()),
            state.surveys.values().flatten(),
        )
        .unwrap(),
        expected
    );
    state.selected_plan = Some(reference("P-1", 4));
    assert_eq!(state_root(&state).unwrap(), legacy(&state));
    assert_ne!(state_root(&state).unwrap(), expected);
}

fn plan_transition(
    transition: &'static str,
    previous: Option<PlanRef>,
    candidate: &keelume_model::PlanRevision,
    semantic_digest: Sha256Digest,
) -> ValidatedTransition {
    ValidatedTransition::Plan {
        transition,
        previous,
        candidate: PlanRef {
            plan_id: candidate.id.clone(),
            revision: candidate.revision,
        },
        state: candidate.state,
        semantic_digest,
        participant_basis: None,
    }
}

/// The same predecessor/author preservation check serves preparation and
/// historical replay. No owner may validate only a self-consistent basis root.
pub(super) enum ParticipantInput {
    Legacy,
    Observed(Vec<keelume_model::ParticipantV3>),
}

pub(super) fn participant_predecessor<'a>(
    state: &'a PlanningState,
    transition: &ValidatedTransition,
) -> Option<&'a PlanRevisionRecord> {
    let ValidatedTransition::Plan { previous, .. } = transition else {
        return None;
    };
    previous.as_ref().and_then(|reference| {
        state
            .plans
            .get(&reference.plan_id)
            .and_then(|rows| rows.iter().find(|row| &row.reference == reference))
    })
}

pub(super) fn bind_participants(
    state: &PlanningState,
    transition: &mut ValidatedTransition,
    actor: &keelume_model::ActorRef,
    command: &PlanningCommand,
    input: ParticipantInput,
    legacy_authors: Option<&[keelume_model::ActorRef]>,
) -> Result<(), PlanningError> {
    let predecessor = participant_predecessor(state, transition);
    let ValidatedTransition::Plan {
        participant_basis, ..
    } = transition
    else {
        return if matches!(input, ParticipantInput::Legacy) {
            Ok(())
        } else {
            Err(illegal("participants require a Plan revision"))
        };
    };
    let prior_basis = predecessor.and_then(|record| record.participant_basis.as_ref());
    // Review authenticates the predecessor, never the new publication's basis.
    // Check this on both preparation and replay so a caller cannot relabel a
    // bounded legacy certificate as a modern approval/revision.
    let review_controlled = matches!(
        command,
        PlanningCommand::ReviseFrozenPlan { .. } | PlanningCommand::ApprovePlan { .. }
    );
    if let Some(proof) = super::codec::command_review_provenance(command) {
        proof.validate_participants(prior_basis).map_err(illegal)?;
    } else if review_controlled && prior_basis.is_some() {
        return Err(illegal("review_participant_basis_mismatch"));
    }
    let mut observations = match input {
        ParticipantInput::Legacy => {
            if prior_basis.is_some() {
                return Err(illegal("participant_successor_required"));
            }
            *participant_basis = None;
            return Ok(());
        }
        ParticipantInput::Observed(rows) => rows,
    };
    if predecessor.is_some() && prior_basis.is_none() {
        // Only a completed original fold supplies these actors. Derived index
        // rows are not a source of legacy authors: this first bridge needs Full.
        let authors = legacy_authors
            .filter(|rows| !rows.is_empty())
            .ok_or_else(|| illegal("participant_legacy_origins_required"))?;
        for author in authors {
            if !observations.iter().any(|row| {
                row.actor == *author && row.role == keelume_model::ParticipantRoleV3::Preparer
            }) {
                let executor = observations
                    .iter()
                    .find(|row| row.actor == *author && row.executor.is_some())
                    .and_then(|row| row.executor.clone());
                observations.push(keelume_model::ParticipantV3 {
                    actor: author.clone(),
                    role: keelume_model::ParticipantRoleV3::Preparer,
                    executor,
                });
            }
        }
    }
    let expected = crate::identity::ParticipantBasisV3::extend(
        prior_basis,
        super::codec::participant_content_root(command)?,
        actor,
        observations,
    )
    .map_err(|code| PlanningError::new(PlanningErrorCode::InvalidEvent, code))?;
    *participant_basis = Some(expected);
    Ok(())
}

fn semantic_digest(payload: DeclarationPayload) -> Result<Sha256Digest, PlanningError> {
    let bytes = Compiler::semantic_projection(&payload).map_err(|error| {
        PlanningError::new(
            PlanningErrorCode::SemanticTransitionChanged,
            error.to_string(),
        )
    })?;
    Ok(sha256(&bytes))
}

fn latest_plan<'a>(
    state: &'a PlanningState,
    reference: &PlanRef,
    code: PlanningErrorCode,
) -> Result<&'a PlanRevisionRecord, PlanningError> {
    state
        .plans
        .get(&reference.plan_id)
        .and_then(|records| records.last())
        .filter(|record| &record.reference == reference)
        .ok_or_else(|| PlanningError::new(code, "PlanRef is not the latest revision"))
}

fn require_project(state: &PlanningState, project_id: &ProjectId) -> Result<(), PlanningError> {
    if &state.project_id == project_id {
        Ok(())
    } else {
        Err(PlanningError::new(
            PlanningErrorCode::ProjectMismatch,
            "candidate project_id does not match PlanningState",
        ))
    }
}

fn require_same_plan(
    previous: &PlanRef,
    candidate: &keelume_model::PlanRevision,
) -> Result<(), PlanningError> {
    if previous.plan_id == candidate.id {
        Ok(())
    } else {
        Err(PlanningError::new(
            PlanningErrorCode::UnknownPreviousRevision,
            "candidate and previous Plan IDs differ",
        ))
    }
}

fn require_first_revision(revision: Revision) -> Result<(), PlanningError> {
    if revision.get() == 1 {
        Ok(())
    } else {
        Err(PlanningError::new(
            PlanningErrorCode::RevisionGap,
            "first revision must be 1",
        ))
    }
}

fn require_next_revision(previous: Revision, candidate: Revision) -> Result<(), PlanningError> {
    if previous.get().checked_add(1) == Some(candidate.get()) {
        Ok(())
    } else {
        Err(PlanningError::new(
            PlanningErrorCode::RevisionGap,
            "candidate revision must equal previous + 1",
        ))
    }
}

fn require_semantic_equal(
    previous: &Sha256Digest,
    candidate: &Sha256Digest,
) -> Result<(), PlanningError> {
    if previous == candidate {
        Ok(())
    } else {
        Err(PlanningError::new(
            PlanningErrorCode::SemanticTransitionChanged,
            "lifecycle transition changed the commitment semantic projection",
        ))
    }
}

fn require_artifact(artifact: Option<ArtifactRef>) -> Result<ArtifactRef, PlanningError> {
    artifact.ok_or_else(|| {
        PlanningError::new(
            PlanningErrorCode::InvalidEvent,
            "declaration transition requires exactly one artifact",
        )
    })
}

fn illegal(detail: impl Into<String>) -> PlanningError {
    PlanningError::new(PlanningErrorCode::IllegalTransition, detail)
}

fn decision_error(detail: impl Into<String>) -> PlanningError {
    PlanningError::new(PlanningErrorCode::InvalidRequest, detail)
}

pub(super) fn validate_decision_transport(
    transport: super::PlanDecisionTransportV1,
    maker: &keelume_model::DeclaredRef,
    courier: &keelume_model::DeclaredRef,
    permitted: Option<&[keelume_model::DeclaredRef]>,
) -> Result<(), PlanningError> {
    use super::PlanDecisionTransportV1 as Transport;
    if (transport == Transport::Direct) != (maker == courier)
        || (transport == Transport::Relayed
            && permitted.is_some_and(|refs| !refs.contains(courier)))
    {
        return Err(decision_error(
            "declared direct/relayed decision or original courier restriction differs",
        ));
    }
    Ok(())
}

pub(super) fn validate_plan_human_decision(
    original: &super::DeclaredHumanPlanDecisionV1,
    subject: &Sha256Digest,
    courier: &keelume_model::DeclaredRef,
) -> Result<(), PlanningError> {
    if &original.subject_root != subject {
        return Err(decision_error(
            "human original does not bind this complete decision subject",
        ));
    }
    validate_decision_transport(
        if &original.actor_reference == courier {
            super::PlanDecisionTransportV1::Direct
        } else {
            super::PlanDecisionTransportV1::Relayed
        },
        &original.actor_reference,
        courier,
        original.permitted_couriers.as_deref(),
    )
}

pub(super) fn validate_commitment_dispositions(
    request: &super::PlanDecisionRequestV1,
    delta: &super::PlanCommitmentDeltaV1,
    baseline: Option<(&PlanRef, &Sha256Digest)>,
    reviewed_correspondence: Option<&[super::PlanCommitmentCorrespondenceV1]>,
) -> Result<(), PlanningError> {
    use super::PlanCommitmentRelationV1 as Relation;
    let dispositions = match request {
        super::PlanDecisionRequestV1::Approval(row) => &row.commitment_dispositions,
        super::PlanDecisionRequestV1::Selection(row) => &row.commitment_dispositions,
    };
    let mut seen_before = std::collections::BTreeSet::new();
    let mut seen_after = std::collections::BTreeSet::new();
    for (index, row) in dispositions.iter().enumerate() {
        for id in &row.before_sources {
            if !delta
                .before_sources
                .sources
                .iter()
                .any(|source| &source.id == id)
                || !seen_before.insert(id.clone())
            {
                return Err(decision_error(
                    "unknown or multiply disposed before commitment source",
                ));
            }
        }
        for id in &row.after_sources {
            if !delta
                .after_sources
                .sources
                .iter()
                .any(|source| &source.id == id)
                || !seen_after.insert(id.clone())
            {
                return Err(decision_error(
                    "unknown or multiply disposed after commitment source",
                ));
            }
        }
        let shape_valid = match row.relation {
            Relation::Equivalent | Relation::Change => {
                !row.before_sources.is_empty() && !row.after_sources.is_empty()
            }
            Relation::Remove => !row.before_sources.is_empty() && row.after_sources.is_empty(),
            Relation::Add => row.before_sources.is_empty() && !row.after_sources.is_empty(),
        };
        if !shape_valid
            || (!row
                .before_sources
                .iter()
                .any(|id| delta.changed_before.contains(id))
                && !row
                    .after_sources
                    .iter()
                    .any(|id| delta.changed_after.contains(id)))
        {
            return Err(decision_error(
                "disposition relation/member shape is invalid or contains no actual changed source",
            ));
        }
        if row.relation == Relation::Equivalent {
            let (baseline_ref, baseline_root) = baseline.ok_or_else(|| {
                decision_error("equivalence requires an actual Approved baseline")
            })?;
            let reviewed = reviewed_correspondence
                .unwrap_or_default()
                .iter()
                .any(|mapping| {
                    &mapping.baseline_approved == baseline_ref
                        && &mapping.baseline_candidate_root == baseline_root
                        && mapping.equivalences.iter().any(|group| {
                            group.before_sources == row.before_sources
                                && group.after_sources == row.after_sources
                                && group.reason == row.reason
                        })
                });
            if !reviewed {
                return Err(decision_error(
                    "Equivalent members/baseline/reason were not present in this reviewed Frozen candidate",
                ));
            }
        }
        let subject = match request {
            super::PlanDecisionRequestV1::Approval(value) => {
                value.disposition_subject_root(index)?
            }
            super::PlanDecisionRequestV1::Selection(value) => {
                value.disposition_subject_root(index)?
            }
        };
        if let Some(human) = &row.human_decision {
            validate_plan_human_decision(human, &subject, request.actor_reference())?;
        } else if row.relation != Relation::Equivalent
            && baseline.is_some()
            && !matches!(
                request.decision(),
                super::DeclaredPlanDecisionV1::Human { .. }
            )
        {
            return Err(decision_error(
                "changed Approved commitments require an exact human decision, including additions",
            ));
        }
    }
    if !delta
        .changed_before
        .iter()
        .all(|id| seen_before.contains(id))
        || !delta.changed_after.iter().all(|id| seen_after.contains(id))
    {
        return Err(decision_error(
            "complete cumulative commitment delta is not disposed",
        ));
    }
    Ok(())
}

pub(super) fn resolve_plan_decision(
    request: &super::PlanDecisionRequestV1,
    observation: &super::PlanAdmissionObservationV1,
    authority: &super::PlanDecisionAuthorityV2,
) -> Result<Option<super::PlanDecisionGrantV1>, PlanningError> {
    use super::{DeclaredPlanDecisionV1 as Decision, PlanDecisionGrantSourceV1 as Source};
    let mut known = authority.grants.values().cloned().collect::<Vec<_>>();
    let resolved = match request.decision() {
        Decision::Human {
            transport,
            original,
        } => {
            validate_plan_human_decision(
                original,
                &request.decision_subject_root()?,
                request.actor_reference(),
            )?;
            validate_decision_transport(
                *transport,
                &original.actor_reference,
                request.actor_reference(),
                original.permitted_couriers.as_deref(),
            )?;
            None
        }
        Decision::Delegated {
            transport,
            decision_maker_reference,
            subject_root,
            grant,
            ..
        } => {
            if subject_root != &request.decision_subject_root()? {
                return Err(decision_error(
                    "delegated decision does not bind this exact complete subject",
                ));
            }
            let resolved = match grant {
                Source::Inline { grant } => grant.clone(),
                Source::Recorded {
                    operation_epoch,
                    operation_id,
                    grant_root,
                } => {
                    let occurrence = authority
                        .occurrences
                        .get(operation_epoch)
                        .and_then(|rows| rows.get(operation_id))
                        .ok_or_else(|| {
                            decision_error(
                                "recorded grant operation is not in the completed original prefix",
                            )
                        })?;
                    let saved = authority
                        .grants
                        .get(&occurrence.grant_root)
                        .ok_or_else(|| {
                            decision_error("recorded operation contains no grant original")
                        })?;
                    if &occurrence.grant_root != grant_root || &saved.root()? != grant_root {
                        return Err(decision_error("recorded grant root differs"));
                    }
                    saved.clone()
                }
            };
            if known
                .iter()
                .any(|old| old.grant_id == resolved.grant_id && old != &resolved)
            {
                return Err(decision_error(
                    "grant ID is already bound to a different complete original",
                ));
            }
            let target = request.target();
            if &resolved.project_id != request.project_id()
                || resolved.plan_id != target.plan_id
                || &resolved.delegate_reference != decision_maker_reference
                || !resolved.allowed_operations.contains(&request.route())
                || resolved
                    .maximum_revision
                    .is_some_and(|limit| target.revision > limit)
                || resolved
                    .not_before_unix_ms
                    .is_some_and(|start| observation.observed_at_unix_ms < start)
                || resolved
                    .expires_at_unix_ms
                    .is_some_and(|end| observation.observed_at_unix_ms >= end)
            {
                return Err(decision_error(
                    "grant is not applicable to the exact Project/Plan/operation/delegate/revision/time",
                ));
            }
            validate_decision_transport(
                *transport,
                decision_maker_reference,
                request.actor_reference(),
                resolved.permitted_couriers.as_deref(),
            )?;
            if !known.contains(&resolved) {
                known.push(resolved.clone());
            }
            Some(resolved)
        }
    };
    let mut new_roots = std::collections::BTreeSet::new();
    for revoked in &request.envelope().observed_revocations {
        if !new_roots.insert(revoked.grant_root.clone()) {
            return Err(decision_error("duplicate observed grant revocation"));
        }
        let mut issuer = None;
        for grant in &known {
            if grant.root()? == revoked.grant_root {
                issuer = Some(&grant.issuer_reference);
                break;
            }
        }
        let issuer = issuer.ok_or_else(|| {
            decision_error("revocation does not identify a retained exact grant original")
        })?;
        if &revoked.original.actor_reference != issuer {
            return Err(decision_error(
                "revocation decision maker differs from the original grant issuer",
            ));
        }
        validate_plan_human_decision(
            &revoked.original,
            &revoked.subject_root()?,
            request.actor_reference(),
        )?;
    }
    if let Some(grant) = &resolved {
        let root = grant.root()?;
        let revoked_now = request
            .envelope()
            .observed_revocations
            .iter()
            .any(|revoked| {
                revoked.grant_root == root
                    && revoked.effective_at_unix_ms <= observation.observed_at_unix_ms
            });
        let revoked_previously = authority.revocations.iter().any(|revoked| {
            revoked.grant_root == root
                && revoked.effective_at_unix_ms <= observation.observed_at_unix_ms
        });
        if revoked_now || revoked_previously {
            return Err(decision_error(
                "the exact grant has an observed effective revocation",
            ));
        }
    }
    Ok(resolved)
}
