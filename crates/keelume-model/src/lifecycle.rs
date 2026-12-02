use crate::{AttemptState, DeclarationState, ErrorCode, FindingState, ModelError};

/// Validates exactly the declaration-state edges defined by the V1 local matrix.
pub fn validate_declaration_transition(
    from: DeclarationState,
    to: DeclarationState,
) -> Result<(), ModelError> {
    let legal = matches!(
        (from, to),
        (DeclarationState::Draft, DeclarationState::Frozen)
            | (DeclarationState::Frozen, DeclarationState::Approved)
            | (DeclarationState::Approved, DeclarationState::Superseded)
    );
    transition_result(legal, declaration_name(from), declaration_name(to))
}

/// Validates exactly the attempt-state edges defined by the V1 local matrix.
pub fn validate_attempt_transition(from: AttemptState, to: AttemptState) -> Result<(), ModelError> {
    let legal = matches!(
        (from, to),
        (AttemptState::InProgress, AttemptState::ReviewPending)
            | (AttemptState::ReviewPending, AttemptState::ChangesRequested)
            | (AttemptState::ReviewPending, AttemptState::Accepted)
            | (AttemptState::ChangesRequested, AttemptState::InProgress)
            | (AttemptState::InProgress, AttemptState::Aborted)
            | (AttemptState::ChangesRequested, AttemptState::Aborted)
    );
    transition_result(legal, attempt_name(from), attempt_name(to))
}

/// Validates exactly the finding-state edges defined by the V1 local matrix.
pub fn validate_finding_transition(from: FindingState, to: FindingState) -> Result<(), ModelError> {
    let legal = matches!(
        (from, to),
        (FindingState::Open, FindingState::Deferred)
            | (FindingState::Open, FindingState::Resolved)
            | (FindingState::Open, FindingState::Invalidated)
            | (FindingState::Open, FindingState::Promoted)
            | (FindingState::Deferred, FindingState::Open)
    );
    transition_result(legal, finding_name(from), finding_name(to))
}

fn transition_result(legal: bool, from: &str, to: &str) -> Result<(), ModelError> {
    if legal {
        Ok(())
    } else {
        Err(ModelError::new(
            ErrorCode::IllegalTransition,
            format!("illegal local lifecycle transition from {from} to {to}"),
        ))
    }
}

const fn declaration_name(state: DeclarationState) -> &'static str {
    match state {
        DeclarationState::Draft => "draft",
        DeclarationState::Frozen => "frozen",
        DeclarationState::Approved => "approved",
        DeclarationState::Superseded => "superseded",
    }
}

const fn attempt_name(state: AttemptState) -> &'static str {
    match state {
        AttemptState::InProgress => "in_progress",
        AttemptState::ReviewPending => "review_pending",
        AttemptState::ChangesRequested => "changes_requested",
        AttemptState::Accepted => "accepted",
        AttemptState::Aborted => "aborted",
    }
}

const fn finding_name(state: FindingState) -> &'static str {
    match state {
        FindingState::Open => "open",
        FindingState::Deferred => "deferred",
        FindingState::Resolved => "resolved",
        FindingState::Invalidated => "invalidated",
        FindingState::Promoted => "promoted",
    }
}
