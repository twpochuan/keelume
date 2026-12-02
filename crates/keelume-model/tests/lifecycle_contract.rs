use keelume_model::*;

#[test]
fn lifecycle_matrix_is_exact() {
    let declarations = [
        DeclarationState::Draft,
        DeclarationState::Frozen,
        DeclarationState::Approved,
        DeclarationState::Superseded,
    ];
    let declaration_names = ["draft", "frozen", "approved", "superseded"];
    let legal_declarations = [(0, 1), (1, 2), (2, 3)];
    assert_exact_matrix(
        &declarations,
        &declaration_names,
        &legal_declarations,
        validate_declaration_transition,
    );

    let attempts = [
        AttemptState::InProgress,
        AttemptState::ReviewPending,
        AttemptState::ChangesRequested,
        AttemptState::Accepted,
        AttemptState::Aborted,
    ];
    let attempt_names = [
        "in_progress",
        "review_pending",
        "changes_requested",
        "accepted",
        "aborted",
    ];
    let legal_attempts = [(0, 1), (1, 2), (1, 3), (2, 0), (0, 4), (2, 4)];
    assert_exact_matrix(
        &attempts,
        &attempt_names,
        &legal_attempts,
        validate_attempt_transition,
    );

    let findings = [
        FindingState::Open,
        FindingState::Deferred,
        FindingState::Resolved,
        FindingState::Invalidated,
        FindingState::Promoted,
    ];
    let finding_names = ["open", "deferred", "resolved", "invalidated", "promoted"];
    let legal_findings = [(0, 1), (0, 2), (0, 3), (0, 4), (1, 0)];
    assert_exact_matrix(
        &findings,
        &finding_names,
        &legal_findings,
        validate_finding_transition,
    );
}

fn assert_exact_matrix<T: Copy + std::fmt::Debug>(
    states: &[T],
    names: &[&str],
    legal_edges: &[(usize, usize)],
    validate: impl Fn(T, T) -> Result<(), ModelError>,
) {
    for (from_index, from) in states.iter().copied().enumerate() {
        for (to_index, to) in states.iter().copied().enumerate() {
            let expected = legal_edges.contains(&(from_index, to_index));
            match validate(from, to) {
                Ok(()) => assert!(expected, "unexpected legal edge {from:?} -> {to:?}"),
                Err(error) => {
                    assert!(!expected, "expected legal edge {from:?} -> {to:?}: {error}");
                    assert_eq!(error.code, ErrorCode::IllegalTransition);
                    assert_eq!(error.path.as_str(), "");
                    assert!(error.detail.contains(names[from_index]));
                    assert!(error.detail.contains(names[to_index]));
                }
            }
        }
    }
}
