mod support;

use keelume_engine::{
    ClaimKey, CoverageCompiler, CoverageErrorCodeV1, CoverageErrorV1, CoverageObjectKeyV1,
    CoverageObligationKeyV1, WorkPackageBasisV1,
};
use keelume_model::{DeclarationState, Milestone, MilestoneId, RequirementId};

use support::{
    data::{corpus, edge, milestone, project, requirement, text, work_package},
    input,
};

#[test]
fn coverage_negative_contract() {
    basis_truth_table_and_all_incident_edges();
    exact_error_precedence_and_objects();
    canonical_subject_is_reorder_invariant();
}

fn basis_truth_table_and_all_incident_edges() {
    let proof = CoverageCompiler::compile(input(DeclarationState::Draft)).unwrap();
    let a = proof
        .work_packages
        .iter()
        .find(|row| row.work_package_id == work_package("A"))
        .unwrap();
    assert_eq!(
        a.basis,
        WorkPackageBasisV1::RequirementOwned {
            requirement_ids: vec![RequirementId::new("R-A").unwrap()]
        }
    );
    assert_eq!(
        a.source_claims
            .iter()
            .map(|source| source.key.clone())
            .collect::<Vec<_>>(),
        vec![
            ClaimKey::Requirement {
                requirement_id: RequirementId::new("R-A").unwrap()
            },
            ClaimKey::WorkPackage {
                work_package_id: work_package("A")
            },
        ]
    );
    assert!(!proof.obligations.iter().any(|item| item.key
        == CoverageObligationKeyV1::IntegrationOutcomeRequired {
            work_package_id: work_package("A")
        }));
    let integration = proof
        .work_packages
        .iter()
        .find(|row| row.work_package_id == work_package("I"))
        .unwrap();
    let WorkPackageBasisV1::IntegrationShaped {
        incident_dependencies,
    } = &integration.basis
    else {
        panic!("I must be integration-shaped")
    };
    assert_eq!(incident_dependencies.len(), 2);
    assert!(incident_dependencies.contains(&ClaimKey::Dependency {
        upstream_work_package_id: work_package("A"),
        downstream_work_package_id: work_package("I")
    }));
    assert!(incident_dependencies.contains(&ClaimKey::Dependency {
        upstream_work_package_id: work_package("I"),
        downstream_work_package_id: work_package("D")
    }));
    assert_eq!(integration.source_claims.len(), 3);
    assert_eq!(
        proof
            .obligations
            .iter()
            .filter(|item| item.key
                == CoverageObligationKeyV1::IntegrationOutcomeRequired {
                    work_package_id: work_package("I")
                })
            .count(),
        1
    );

    for (edges, expected, owned_work_package, owned_requirement) in [
        (
            vec![edge("A", "I", "incoming")],
            ClaimKey::Dependency {
                upstream_work_package_id: work_package("A"),
                downstream_work_package_id: work_package("I"),
            },
            work_package("D"),
            RequirementId::new("R-D").unwrap(),
        ),
        (
            vec![edge("I", "D", "outgoing")],
            ClaimKey::Dependency {
                upstream_work_package_id: work_package("I"),
                downstream_work_package_id: work_package("D"),
            },
            work_package("A"),
            RequirementId::new("R-A").unwrap(),
        ),
    ] {
        let mut candidate = corpus(DeclarationState::Frozen);
        candidate.execution_dependencies = edges;
        let proof = CoverageCompiler::compile(keelume_engine::CoverageInputV1 {
            project: project(),
            candidate,
        })
        .unwrap();
        let row = proof
            .work_packages
            .iter()
            .find(|row| row.work_package_id == work_package("I"))
            .unwrap();
        assert_eq!(
            row.basis,
            WorkPackageBasisV1::IntegrationShaped {
                incident_dependencies: vec![expected]
            }
        );

        let owned_without_edge = proof
            .work_packages
            .iter()
            .find(|row| row.work_package_id == owned_work_package)
            .unwrap();
        assert_eq!(
            owned_without_edge.basis,
            WorkPackageBasisV1::RequirementOwned {
                requirement_ids: vec![owned_requirement.clone()]
            }
        );
        assert_eq!(
            owned_without_edge
                .source_claims
                .iter()
                .map(|source| source.key.clone())
                .collect::<Vec<_>>(),
            vec![
                ClaimKey::Requirement {
                    requirement_id: owned_requirement
                },
                ClaimKey::WorkPackage {
                    work_package_id: owned_work_package.clone()
                },
            ]
        );
        assert!(!proof.obligations.iter().any(|item| item.key
            == CoverageObligationKeyV1::IntegrationOutcomeRequired {
                work_package_id: owned_work_package.clone()
            }));
    }

    let mut isolated = corpus(DeclarationState::Draft);
    isolated.execution_dependencies.clear();
    assert_error(
        CoverageCompiler::compile(keelume_engine::CoverageInputV1 {
            project: project(),
            candidate: isolated,
        }),
        CoverageErrorCodeV1::UnaccountableWorkPackage,
        Some(CoverageObjectKeyV1::WorkPackage {
            work_package_id: work_package("I"),
        }),
        "unaccountable_work_package:{\"kind\":\"work_package\",\"work_package_id\":\"I\"}",
        r#"{"code":"unaccountable_work_package","detail":"unaccountable_work_package:{\"kind\":\"work_package\",\"work_package_id\":\"I\"}","object":{"kind":"work_package","work_package_id":"I"}}"#,
    );

    let json = serde_json::to_string(&proof).unwrap();
    assert!(!json.contains("\"closed\""));
    assert!(!json.contains("\"verified\""));
    assert!(!json.contains("\"discharged\""));
    assert_eq!(proof.definitions.len(), 1);
    assert!(proof.definitions[0].discharge_required);
}

fn exact_error_precedence_and_objects() {
    let mut wrong_project = project();
    wrong_project.id = keelume_model::ProjectId::new("OTHER").unwrap();
    assert_error(
        CoverageCompiler::compile(keelume_engine::CoverageInputV1 {
            project: wrong_project,
            candidate: corpus(DeclarationState::Draft),
        }),
        CoverageErrorCodeV1::ProjectMismatch,
        Some(CoverageObjectKeyV1::Project),
        r#"project_mismatch:{"kind":"project"}"#,
        r#"{"code":"project_mismatch","detail":"project_mismatch:{\"kind\":\"project\"}","object":{"kind":"project"}}"#,
    );

    let mut plan = corpus(DeclarationState::Superseded);
    assert_plan_error(
        plan.clone(),
        CoverageErrorCodeV1::UnsupportedCandidateState,
        r#"unsupported_candidate_state:{"kind":"plan","plan_id":"P1"}"#,
        r#"{"code":"unsupported_candidate_state","detail":"unsupported_candidate_state:{\"kind\":\"plan\",\"plan_id\":\"P1\"}","object":{"kind":"plan","plan_id":"P1"}}"#,
    );
    plan.state = DeclarationState::Draft;
    plan.observable_success.clear();
    assert_plan_error(
        plan,
        CoverageErrorCodeV1::EmptyObservableSuccess,
        r#"empty_observable_success:{"kind":"plan","plan_id":"P1"}"#,
        r#"{"code":"empty_observable_success","detail":"empty_observable_success:{\"kind\":\"plan\",\"plan_id\":\"P1\"}","object":{"kind":"plan","plan_id":"P1"}}"#,
    );
    let mut plan = corpus(DeclarationState::Draft);
    plan.non_goals.clear();
    assert_plan_error(
        plan,
        CoverageErrorCodeV1::EmptyNonGoals,
        r#"empty_non_goals:{"kind":"plan","plan_id":"P1"}"#,
        r#"{"code":"empty_non_goals","detail":"empty_non_goals:{\"kind\":\"plan\",\"plan_id\":\"P1\"}","object":{"kind":"plan","plan_id":"P1"}}"#,
    );
    let mut plan = corpus(DeclarationState::Draft);
    plan.requirements.clear();
    assert_plan_error(
        plan,
        CoverageErrorCodeV1::EmptyRequirements,
        r#"empty_requirements:{"kind":"plan","plan_id":"P1"}"#,
        r#"{"code":"empty_requirements","detail":"empty_requirements:{\"kind\":\"plan\",\"plan_id\":\"P1\"}","object":{"kind":"plan","plan_id":"P1"}}"#,
    );
    let mut plan = corpus(DeclarationState::Draft);
    plan.requirements.push(plan.requirements[0].clone());
    assert_error_for(
        plan,
        CoverageErrorCodeV1::DuplicateRequirementId,
        CoverageObjectKeyV1::Requirement {
            requirement_id: RequirementId::new("R-A").unwrap(),
        },
        r#"duplicate_requirement_id:{"kind":"requirement","requirement_id":"R-A"}"#,
        r#"{"code":"duplicate_requirement_id","detail":"duplicate_requirement_id:{\"kind\":\"requirement\",\"requirement_id\":\"R-A\"}","object":{"kind":"requirement","requirement_id":"R-A"}}"#,
    );
    let mut plan = corpus(DeclarationState::Draft);
    plan.milestones.clear();
    assert_plan_error(
        plan,
        CoverageErrorCodeV1::EmptyMilestones,
        r#"empty_milestones:{"kind":"plan","plan_id":"P1"}"#,
        r#"{"code":"empty_milestones","detail":"empty_milestones:{\"kind\":\"plan\",\"plan_id\":\"P1\"}","object":{"kind":"plan","plan_id":"P1"}}"#,
    );
    let mut plan = corpus(DeclarationState::Draft);
    plan.milestones.push(plan.milestones[0].clone());
    assert_error_for(
        plan,
        CoverageErrorCodeV1::DuplicateMilestoneId,
        CoverageObjectKeyV1::Milestone {
            milestone_id: milestone("M1"),
        },
        r#"duplicate_milestone_id:{"kind":"milestone","milestone_id":"M1"}"#,
        r#"{"code":"duplicate_milestone_id","detail":"duplicate_milestone_id:{\"kind\":\"milestone\",\"milestone_id\":\"M1\"}","object":{"kind":"milestone","milestone_id":"M1"}}"#,
    );
    let mut plan = corpus(DeclarationState::Draft);
    plan.milestones[0].work_package_ids.clear();
    assert_error_for(
        plan,
        CoverageErrorCodeV1::EmptyMilestoneWorkPackages,
        CoverageObjectKeyV1::Milestone {
            milestone_id: milestone("M1"),
        },
        r#"empty_milestone_work_packages:{"kind":"milestone","milestone_id":"M1"}"#,
        r#"{"code":"empty_milestone_work_packages","detail":"empty_milestone_work_packages:{\"kind\":\"milestone\",\"milestone_id\":\"M1\"}","object":{"kind":"milestone","milestone_id":"M1"}}"#,
    );
    let mut plan = corpus(DeclarationState::Draft);
    plan.milestones[0].exit_conditions.clear();
    assert_error_for(
        plan,
        CoverageErrorCodeV1::EmptyMilestoneExitConditions,
        CoverageObjectKeyV1::Milestone {
            milestone_id: milestone("M1"),
        },
        r#"empty_milestone_exit_conditions:{"kind":"milestone","milestone_id":"M1"}"#,
        r#"{"code":"empty_milestone_exit_conditions","detail":"empty_milestone_exit_conditions:{\"kind\":\"milestone\",\"milestone_id\":\"M1\"}","object":{"kind":"milestone","milestone_id":"M1"}}"#,
    );
    let mut plan = corpus(DeclarationState::Draft);
    plan.milestones[0]
        .exit_conditions
        .push(text("CLI is installable"));
    assert_error_for(
        plan,
        CoverageErrorCodeV1::DuplicateMilestoneExitCondition,
        CoverageObjectKeyV1::Milestone {
            milestone_id: milestone("M1"),
        },
        r#"duplicate_milestone_exit_condition:{"kind":"milestone","milestone_id":"M1"}"#,
        r#"{"code":"duplicate_milestone_exit_condition","detail":"duplicate_milestone_exit_condition:{\"kind\":\"milestone\",\"milestone_id\":\"M1\"}","object":{"kind":"milestone","milestone_id":"M1"}}"#,
    );
    let mut plan = corpus(DeclarationState::Draft);
    plan.requirements.push(requirement("R-X", "X", "X"));
    assert_error_for(
        plan,
        CoverageErrorCodeV1::WorkPackageWithoutMilestone,
        CoverageObjectKeyV1::WorkPackage {
            work_package_id: work_package("X"),
        },
        r#"work_package_without_milestone:{"kind":"work_package","work_package_id":"X"}"#,
        r#"{"code":"work_package_without_milestone","detail":"work_package_without_milestone:{\"kind\":\"work_package\",\"work_package_id\":\"X\"}","object":{"kind":"work_package","work_package_id":"X"}}"#,
    );
    let mut plan = corpus(DeclarationState::Draft);
    plan.milestones[0].work_package_ids.push(work_package("A"));
    assert_error_for(
        plan,
        CoverageErrorCodeV1::DuplicateWorkPackageBinding,
        CoverageObjectKeyV1::WorkPackage {
            work_package_id: work_package("A"),
        },
        r#"duplicate_work_package_binding:{"kind":"work_package","work_package_id":"A"}"#,
        r#"{"code":"duplicate_work_package_binding","detail":"duplicate_work_package_binding:{\"kind\":\"work_package\",\"work_package_id\":\"A\"}","object":{"kind":"work_package","work_package_id":"A"}}"#,
    );
    let mut plan = corpus(DeclarationState::Draft);
    plan.execution_dependencies.push(edge("A", "X", "unknown"));
    assert_error_for(
        plan,
        CoverageErrorCodeV1::UnknownDependencyWorkPackage,
        CoverageObjectKeyV1::Dependency {
            upstream_work_package_id: work_package("A"),
            downstream_work_package_id: work_package("X"),
        },
        r#"unknown_dependency_work_package:{"downstream_work_package_id":"X","kind":"dependency","upstream_work_package_id":"A"}"#,
        r#"{"code":"unknown_dependency_work_package","detail":"unknown_dependency_work_package:{\"downstream_work_package_id\":\"X\",\"kind\":\"dependency\",\"upstream_work_package_id\":\"A\"}","object":{"downstream_work_package_id":"X","kind":"dependency","upstream_work_package_id":"A"}}"#,
    );
    let mut plan = corpus(DeclarationState::Draft);
    plan.execution_dependencies.push(edge("A", "A", "loop"));
    assert_error_for(
        plan,
        CoverageErrorCodeV1::DependencySelfLoop,
        CoverageObjectKeyV1::Dependency {
            upstream_work_package_id: work_package("A"),
            downstream_work_package_id: work_package("A"),
        },
        r#"dependency_self_loop:{"downstream_work_package_id":"A","kind":"dependency","upstream_work_package_id":"A"}"#,
        r#"{"code":"dependency_self_loop","detail":"dependency_self_loop:{\"downstream_work_package_id\":\"A\",\"kind\":\"dependency\",\"upstream_work_package_id\":\"A\"}","object":{"downstream_work_package_id":"A","kind":"dependency","upstream_work_package_id":"A"}}"#,
    );
    let mut plan = corpus(DeclarationState::Draft);
    plan.execution_dependencies
        .push(edge("A", "I", "duplicate"));
    assert_error_for(
        plan,
        CoverageErrorCodeV1::DuplicateDependencyEdge,
        CoverageObjectKeyV1::Dependency {
            upstream_work_package_id: work_package("A"),
            downstream_work_package_id: work_package("I"),
        },
        r#"duplicate_dependency_edge:{"downstream_work_package_id":"I","kind":"dependency","upstream_work_package_id":"A"}"#,
        r#"{"code":"duplicate_dependency_edge","detail":"duplicate_dependency_edge:{\"downstream_work_package_id\":\"I\",\"kind\":\"dependency\",\"upstream_work_package_id\":\"A\"}","object":{"downstream_work_package_id":"I","kind":"dependency","upstream_work_package_id":"A"}}"#,
    );
    let mut plan = corpus(DeclarationState::Draft);
    plan.execution_dependencies.push(edge("D", "A", "cycle"));
    assert_error_for(
        plan,
        CoverageErrorCodeV1::DependencyCycle,
        CoverageObjectKeyV1::Plan {
            plan_id: keelume_model::PlanId::new("P1").unwrap(),
        },
        r#"dependency_cycle:{"kind":"plan","plan_id":"P1"}"#,
        r#"{"code":"dependency_cycle","detail":"dependency_cycle:{\"kind\":\"plan\",\"plan_id\":\"P1\"}","object":{"kind":"plan","plan_id":"P1"}}"#,
    );
    let mut plan = corpus(DeclarationState::Draft);
    plan.selected_frontier.push(work_package("I"));
    assert_error_for(
        plan,
        CoverageErrorCodeV1::DuplicateFrontierWorkPackage,
        CoverageObjectKeyV1::FrontierWorkPackage {
            work_package_id: work_package("I"),
        },
        r#"duplicate_frontier_work_package:{"kind":"frontier_work_package","work_package_id":"I"}"#,
        r#"{"code":"duplicate_frontier_work_package","detail":"duplicate_frontier_work_package:{\"kind\":\"frontier_work_package\",\"work_package_id\":\"I\"}","object":{"kind":"frontier_work_package","work_package_id":"I"}}"#,
    );
    let mut plan = corpus(DeclarationState::Draft);
    plan.selected_frontier.push(work_package("X"));
    assert_error_for(
        plan,
        CoverageErrorCodeV1::UnknownFrontierWorkPackage,
        CoverageObjectKeyV1::FrontierWorkPackage {
            work_package_id: work_package("X"),
        },
        r#"unknown_frontier_work_package:{"kind":"frontier_work_package","work_package_id":"X"}"#,
        r#"{"code":"unknown_frontier_work_package","detail":"unknown_frontier_work_package:{\"kind\":\"frontier_work_package\",\"work_package_id\":\"X\"}","object":{"kind":"frontier_work_package","work_package_id":"X"}}"#,
    );
    let mut plan = corpus(DeclarationState::Draft);
    plan.execution_dependencies.clear();
    assert_error_for(
        plan,
        CoverageErrorCodeV1::UnaccountableWorkPackage,
        CoverageObjectKeyV1::WorkPackage {
            work_package_id: work_package("I"),
        },
        r#"unaccountable_work_package:{"kind":"work_package","work_package_id":"I"}"#,
        r#"{"code":"unaccountable_work_package","detail":"unaccountable_work_package:{\"kind\":\"work_package\",\"work_package_id\":\"I\"}","object":{"kind":"work_package","work_package_id":"I"}}"#,
    );

    let mut precedence = corpus(DeclarationState::Draft);
    precedence.non_goals.clear();
    precedence.milestones.clear();
    assert_plan_error(
        precedence,
        CoverageErrorCodeV1::EmptyNonGoals,
        r#"empty_non_goals:{"kind":"plan","plan_id":"P1"}"#,
        r#"{"code":"empty_non_goals","detail":"empty_non_goals:{\"kind\":\"plan\",\"plan_id\":\"P1\"}","object":{"kind":"plan","plan_id":"P1"}}"#,
    );

    let canonicalization = CoverageErrorV1 {
        code: CoverageErrorCodeV1::CanonicalizationFailure,
        object: None,
        detail: "canonicalization_failure".to_owned(),
    };
    assert_error_value(
        &canonicalization,
        CoverageErrorCodeV1::CanonicalizationFailure,
        None,
        "canonicalization_failure",
        r#"{"code":"canonicalization_failure","detail":"canonicalization_failure","object":null}"#,
    );
    let upstream = CoverageErrorV1 {
        code: CoverageErrorCodeV1::UpstreamContractViolation,
        object: None,
        detail: "upstream_contract_violation:invalid_work_package_spec".to_owned(),
    };
    assert_error_value(
        &upstream,
        CoverageErrorCodeV1::UpstreamContractViolation,
        None,
        "upstream_contract_violation:invalid_work_package_spec",
        r#"{"code":"upstream_contract_violation","detail":"upstream_contract_violation:invalid_work_package_spec","object":null}"#,
    );
}

fn canonical_subject_is_reorder_invariant() {
    let mut first = corpus(DeclarationState::Draft);
    first
        .requirements
        .extend([first.requirements[0].clone(), first.requirements[1].clone()]);
    let mut second = first.clone();
    second.requirements.reverse();
    assert_reordered_error(
        first,
        second,
        CoverageErrorCodeV1::DuplicateRequirementId,
        CoverageObjectKeyV1::Requirement {
            requirement_id: RequirementId::new("R-A").unwrap(),
        },
        r#"duplicate_requirement_id:{"kind":"requirement","requirement_id":"R-A"}"#,
        r#"{"code":"duplicate_requirement_id","detail":"duplicate_requirement_id:{\"kind\":\"requirement\",\"requirement_id\":\"R-A\"}","object":{"kind":"requirement","requirement_id":"R-A"}}"#,
    );

    let mut first = corpus(DeclarationState::Draft);
    first.milestones.push(Milestone {
        id: MilestoneId::new("M0").unwrap(),
        title: text("zero"),
        outcome: text("zero"),
        exit_conditions: vec![text("done")],
        work_package_ids: Vec::new(),
    });
    first.milestones.push(Milestone {
        id: MilestoneId::new("M9").unwrap(),
        title: text("nine"),
        outcome: text("nine"),
        exit_conditions: vec![text("done")],
        work_package_ids: Vec::new(),
    });
    let mut second = first.clone();
    second.milestones.reverse();
    assert_reordered_error(
        first,
        second,
        CoverageErrorCodeV1::EmptyMilestoneWorkPackages,
        CoverageObjectKeyV1::Milestone {
            milestone_id: milestone("M0"),
        },
        r#"empty_milestone_work_packages:{"kind":"milestone","milestone_id":"M0"}"#,
        r#"{"code":"empty_milestone_work_packages","detail":"empty_milestone_work_packages:{\"kind\":\"milestone\",\"milestone_id\":\"M0\"}","object":{"kind":"milestone","milestone_id":"M0"}}"#,
    );

    let mut first = corpus(DeclarationState::Draft);
    first
        .selected_frontier
        .extend([work_package("Z"), work_package("X")]);
    let mut second = first.clone();
    second.selected_frontier.reverse();
    assert_reordered_error(
        first,
        second,
        CoverageErrorCodeV1::UnknownFrontierWorkPackage,
        CoverageObjectKeyV1::FrontierWorkPackage {
            work_package_id: work_package("X"),
        },
        r#"unknown_frontier_work_package:{"kind":"frontier_work_package","work_package_id":"X"}"#,
        r#"{"code":"unknown_frontier_work_package","detail":"unknown_frontier_work_package:{\"kind\":\"frontier_work_package\",\"work_package_id\":\"X\"}","object":{"kind":"frontier_work_package","work_package_id":"X"}}"#,
    );

    let mut first = corpus(DeclarationState::Draft);
    first.execution_dependencies.clear();
    first.milestones[0]
        .work_package_ids
        .extend([work_package("X"), work_package("Z")]);
    let mut second = first.clone();
    second.milestones[0].work_package_ids.reverse();
    assert_reordered_error(
        first,
        second,
        CoverageErrorCodeV1::UnaccountableWorkPackage,
        CoverageObjectKeyV1::WorkPackage {
            work_package_id: work_package("I"),
        },
        r#"unaccountable_work_package:{"kind":"work_package","work_package_id":"I"}"#,
        r#"{"code":"unaccountable_work_package","detail":"unaccountable_work_package:{\"kind\":\"work_package\",\"work_package_id\":\"I\"}","object":{"kind":"work_package","work_package_id":"I"}}"#,
    );

    let mut first = corpus(DeclarationState::Draft);
    first.milestones[0]
        .work_package_ids
        .extend([work_package("X"), work_package("Y")]);
    first.execution_dependencies.extend([
        edge("D", "A", "first cycle"),
        edge("X", "Y", "second cycle out"),
        edge("Y", "X", "second cycle back"),
    ]);
    let mut second = first.clone();
    second.execution_dependencies.reverse();
    assert_reordered_error(
        first,
        second,
        CoverageErrorCodeV1::DependencyCycle,
        CoverageObjectKeyV1::Plan {
            plan_id: keelume_model::PlanId::new("P1").unwrap(),
        },
        r#"dependency_cycle:{"kind":"plan","plan_id":"P1"}"#,
        r#"{"code":"dependency_cycle","detail":"dependency_cycle:{\"kind\":\"plan\",\"plan_id\":\"P1\"}","object":{"kind":"plan","plan_id":"P1"}}"#,
    );

    let mut multi_exit = corpus(DeclarationState::Draft);
    multi_exit.milestones[0]
        .exit_conditions
        .push(text("Binary runs"));
    let proof = CoverageCompiler::compile(keelume_engine::CoverageInputV1 {
        project: project(),
        candidate: multi_exit.clone(),
    })
    .unwrap();
    assert_eq!(proof.definitions.len(), 2);
    assert_eq!(
        proof
            .obligations
            .iter()
            .filter(|item| matches!(
                item.key,
                CoverageObligationKeyV1::MilestoneVerificationRequired { .. }
            ))
            .count(),
        2
    );
    multi_exit.milestones[0].exit_conditions.reverse();
    let reordered = CoverageCompiler::compile(keelume_engine::CoverageInputV1 {
        project: project(),
        candidate: multi_exit,
    })
    .unwrap();
    assert_eq!(proof.coverage_root, reordered.coverage_root);
}

fn assert_reordered_error(
    first: keelume_model::PlanRevision,
    second: keelume_model::PlanRevision,
    code: CoverageErrorCodeV1,
    object: CoverageObjectKeyV1,
    expected_detail: &str,
    expected_wire: &str,
) {
    let first = CoverageCompiler::compile(keelume_engine::CoverageInputV1 {
        project: project(),
        candidate: first,
    })
    .unwrap_err();
    let second = CoverageCompiler::compile(keelume_engine::CoverageInputV1 {
        project: project(),
        candidate: second,
    })
    .unwrap_err();
    assert_error_value(
        &first,
        code,
        Some(object.clone()),
        expected_detail,
        expected_wire,
    );
    assert_error_value(&second, code, Some(object), expected_detail, expected_wire);
}

fn assert_plan_error(
    candidate: keelume_model::PlanRevision,
    code: CoverageErrorCodeV1,
    expected_detail: &str,
    expected_wire: &str,
) {
    assert_error_for(
        candidate,
        code,
        CoverageObjectKeyV1::Plan {
            plan_id: keelume_model::PlanId::new("P1").unwrap(),
        },
        expected_detail,
        expected_wire,
    );
}

fn assert_error_for(
    candidate: keelume_model::PlanRevision,
    code: CoverageErrorCodeV1,
    object: CoverageObjectKeyV1,
    expected_detail: &str,
    expected_wire: &str,
) {
    assert_error(
        CoverageCompiler::compile(keelume_engine::CoverageInputV1 {
            project: project(),
            candidate,
        }),
        code,
        Some(object),
        expected_detail,
        expected_wire,
    );
}

fn assert_error(
    result: Result<keelume_engine::CoverageProofV1, CoverageErrorV1>,
    code: CoverageErrorCodeV1,
    object: Option<CoverageObjectKeyV1>,
    expected_detail: &str,
    expected_wire: &str,
) {
    let error = result.unwrap_err();
    assert_error_value(&error, code, object, expected_detail, expected_wire);
}

fn assert_error_value(
    error: &CoverageErrorV1,
    code: CoverageErrorCodeV1,
    object: Option<CoverageObjectKeyV1>,
    expected_detail: &str,
    expected_wire: &str,
) {
    assert_eq!(error.code, code);
    assert_eq!(error.object, object);
    assert_eq!(error.detail, expected_detail);
    assert_eq!(error.to_canonical_json_v1(), expected_wire.as_bytes());
}

#[test]
fn responsibility_v2_rejects_wrong_provider_subset_scope_and_order() {
    use serde_json::{Value, json};
    let mut legal = json!(support::data::with_responsibilities(corpus(
        DeclarationState::Draft
    )));
    legal["responsibility_contract"]["version"] = json!(2);
    legal["responsibility_contract"]["definitions"][0]["required_support"] =
        json!({"kind":"work_packages","work_package_ids":["I"]});
    legal["responsibility_contract"]["guarantee_uses"] = json!([{
        "consumer_work_package_id":"I","consumer_definition":"goal","provider_work_package_id":"A","provider_definition":"remaining",
        "source_refs":[{"kind":"requirement","requirement_id":"R-A"},{"kind":"requirement","requirement_id":"R-D"}]}]);
    let document = json!({"kind":"other","locator":"fixture://normative","observed_digest":format!("sha256:{}","a".repeat(64))});
    legal["sources"] = json!([document]);
    legal["responsibility_contract"]["source_document_roles"] =
        json!([{"source":document,"purpose":"normative","source_refs":[{"kind":"goal"}]}]);
    let compile = |value: &Value| {
        let candidate = keelume_model::PlanRevision::from_json_v1(
            &keelume_model::canonicalize_json_value_v1(value).unwrap(),
        )
        .unwrap();
        CoverageCompiler::compile(keelume_engine::CoverageInputV1 {
            project: project(),
            candidate,
        })
    };
    compile(&legal).unwrap();
    for (name, pointer, value) in [
        (
            "provider owner",
            "/responsibility_contract/guarantee_uses/0/provider_work_package_id",
            json!("D"),
        ),
        (
            "consumer scope",
            "/responsibility_contract/guarantee_uses/0/consumer_work_package_id",
            json!("D"),
        ),
        (
            "wrong definition subset",
            "/responsibility_contract/guarantee_uses/0/source_refs",
            json!([{"kind":"goal"}]),
        ),
        (
            "empty subset",
            "/responsibility_contract/guarantee_uses/0/source_refs",
            json!([]),
        ),
        (
            "duplicate subset",
            "/responsibility_contract/guarantee_uses/0/source_refs",
            json!([{"kind":"requirement","requirement_id":"R-A"},{"kind":"requirement","requirement_id":"R-A"}]),
        ),
        (
            "unordered subset",
            "/responsibility_contract/guarantee_uses/0/source_refs",
            json!([{"kind":"requirement","requirement_id":"R-D"},{"kind":"requirement","requirement_id":"R-A"}]),
        ),
        (
            "unknown definition",
            "/responsibility_contract/guarantee_uses/0/consumer_definition",
            json!("missing"),
        ),
        (
            "background with binding",
            "/responsibility_contract/source_document_roles/0/purpose",
            json!("background"),
        ),
        (
            "normative without binding",
            "/responsibility_contract/source_document_roles/0/source_refs",
            json!([]),
        ),
        (
            "foreign original",
            "/responsibility_contract/source_document_roles/0/source/locator",
            json!("fixture://other"),
        ),
    ] {
        let mut bad = legal.clone();
        *bad.pointer_mut(pointer).unwrap() = value;
        assert_eq!(
            compile(&bad).unwrap_err().code,
            CoverageErrorCodeV1::InvalidResponsibilityContract,
            "{name}"
        );
    }
    let mut duplicate = legal.clone();
    let row = duplicate["responsibility_contract"]["guarantee_uses"][0].clone();
    duplicate["responsibility_contract"]["guarantee_uses"]
        .as_array_mut()
        .unwrap()
        .push(row);
    assert_eq!(
        compile(&duplicate).unwrap_err().code,
        CoverageErrorCodeV1::InvalidResponsibilityContract
    );
}
