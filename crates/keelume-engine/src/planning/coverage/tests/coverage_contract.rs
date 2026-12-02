mod support;

use keelume_engine::{
    ClaimKey, CoverageCompiler, CoverageErrorCodeV1, CoverageLensV1, CoverageNodeKeyV1,
    CoverageObjectKeyV1, CoverageObligationKeyV1, FrontierClassV1, WorkPackageBasisV1,
};
use keelume_model::{DeclarationState, MilestoneId, PlanId, Sha256Digest, WorkPackageId};
use sha2::{Digest, Sha256};

use support::{
    data::{milestone, requirement_id, work_package},
    input,
};

#[test]
fn responsibility_contract_is_complete_precise_and_legacy_preserving() {
    use keelume_model::{
        PlanResponsibilitySourceV1 as Source, PlanResponsibilitySupportV1 as Support,
    };
    let legacy_input = input(DeclarationState::Frozen);
    let legacy = CoverageCompiler::compile(legacy_input.clone()).unwrap();
    assert!(legacy.responsibility_definitions.is_none());
    let mut modern = legacy_input.clone();
    modern.candidate = support::data::with_responsibilities(modern.candidate);
    let proof = CoverageCompiler::compile(modern.clone()).unwrap();
    let definitions = proof.responsibility_definitions.as_ref().unwrap();
    assert_eq!(definitions.len(), 2);
    assert_eq!(
        proof.definitions, legacy.definitions,
        "legacy milestone preimages stay intact"
    );
    assert_ne!(proof.plan_claim_root, legacy.plan_claim_root);
    let local = definitions
        .iter()
        .find(|d| d.source_refs == vec![Source::Goal])
        .unwrap();
    let global = definitions
        .iter()
        .find(|d| d.source_refs != vec![Source::Goal])
        .unwrap();
    assert_eq!(local.scope, vec![work_package("A")]);
    assert_eq!(
        global.scope,
        vec![work_package("A"), work_package("D"), work_package("I")]
    );
    // Independent original preimages and public shape: transient exact facts
    // must neither renamespace old identifiers nor enter serialized proofs.
    let digest = |value: serde_json::Value| {
        Sha256Digest::new(format!(
            "sha256:{:x}",
            Sha256::digest(keelume_model::canonicalize_json_value_v1(&value).unwrap())
        ))
        .unwrap()
    };
    let local_id = digest(serde_json::json!({
        "algorithm":"keelume-plan-responsibility-definition-id-v1",
        "plan_id":"P1", "id":"goal",
    }));
    assert_eq!(local.id, local_id);
    assert_eq!(
        local.root,
        digest(serde_json::json!({
            "algorithm":"keelume-plan-responsibility-definition-root-v1", "definition_id":local_id,
            "sources":[{"source_ref":{"kind":"goal"},"content":{"goal":"Ship the CLI"}}],
            "owner_work_package_id":"A", "required_support":{"kind":"work_packages","work_package_ids":[]}, "scope":["A"],
        }))
    );
    assert_eq!(
        serde_json::to_value(local).unwrap(),
        serde_json::json!({
            "id":local.id,"root":local.root,"owner_work_package_id":"A",
            "required_support":{"kind":"work_packages","work_package_ids":[]},
            "source_refs":[{"kind":"goal"}],"scope":["A"],
        })
    );
    let mut changed = modern.clone();
    changed.candidate.goal = support::data::text("Changed goal");
    changed.candidate.revision = keelume_model::Revision::new(2).unwrap();
    let later = CoverageCompiler::compile(changed).unwrap();
    let later_defs = later.responsibility_definitions.unwrap();
    assert_ne!(
        later_defs.iter().find(|d| d.id == local.id).unwrap().root,
        local.root
    );
    assert_eq!(
        later_defs.iter().find(|d| d.id == global.id).unwrap().root,
        global.root
    );
    let mut reordered = modern.clone();
    reordered
        .candidate
        .responsibility_contract
        .as_mut()
        .unwrap()
        .definitions
        .reverse();
    for d in &mut reordered
        .candidate
        .responsibility_contract
        .as_mut()
        .unwrap()
        .definitions
    {
        d.source_refs.reverse();
    }
    reordered.candidate.revision = keelume_model::Revision::new(9).unwrap();
    assert_eq!(
        CoverageCompiler::compile(reordered).unwrap().coverage_root,
        proof.coverage_root
    );
    for case in 0..6 {
        let mut bad = modern.clone();
        let contract = bad.candidate.responsibility_contract.as_mut().unwrap();
        match case {
            0 => {
                contract.definitions.remove(0);
            }
            1 => {
                contract.definitions[1].source_refs.push(Source::Goal);
            }
            2 => {
                contract.definitions[0].owner_work_package_id = work_package("unknown");
            }
            3 => {
                contract.definitions[1].required_support = Support::WorkPackages {
                    work_package_ids: vec![],
                };
            }
            4 => {
                contract.definitions[0]
                    .source_refs
                    .push(Source::Requirement {
                        requirement_id: requirement_id("unknown"),
                    });
            }
            5 => {
                contract.definitions[0].required_support = Support::WorkPackages {
                    work_package_ids: vec![work_package("D"), work_package("D")],
                };
            }
            _ => unreachable!(),
        }
        assert_eq!(
            CoverageCompiler::compile(bad).unwrap_err().code,
            CoverageErrorCodeV1::InvalidResponsibilityContract,
            "{case}"
        );
    }
    // A source cannot silently vanish when the Plan grows.
    let mut grown = modern;
    grown
        .candidate
        .constraints
        .push(support::data::text("New independent constraint"));
    assert!(CoverageCompiler::compile(grown).is_err());
}

#[test]
fn coverage_contract() {
    literal_vectors_are_spec_owned();
    exact_closed_wire_tables();

    let draft = CoverageCompiler::compile(input(DeclarationState::Draft)).unwrap();
    let frozen = CoverageCompiler::compile(input(DeclarationState::Frozen)).unwrap();
    let approved = CoverageCompiler::compile(input(DeclarationState::Approved)).unwrap();
    assert_eq!(draft.schema_version, 1);
    assert_eq!(draft.algorithm, "keelume-coverage-v1");
    assert_eq!(draft.candidate.original_state, DeclarationState::Draft);
    assert_eq!(frozen.candidate.original_state, DeclarationState::Frozen);
    assert_eq!(
        approved.candidate.original_state,
        DeclarationState::Approved
    );
    assert_eq!(draft.plan_semantic_digest, frozen.plan_semantic_digest);
    assert_eq!(draft.plan_claim_root, frozen.plan_claim_root);
    assert_eq!(draft.coverage_root, frozen.coverage_root);
    assert_eq!(frozen.coverage_root, approved.coverage_root);
    let mut later_revision = input(DeclarationState::Frozen);
    later_revision.candidate.revision = keelume_model::Revision::new(2).unwrap();
    let later_revision = CoverageCompiler::compile(later_revision).unwrap();
    assert_eq!(later_revision.candidate.revision.get(), 2);
    assert_eq!(
        draft.plan_semantic_digest,
        later_revision.plan_semantic_digest
    );
    assert_eq!(draft.plan_claim_root, later_revision.plan_claim_root);
    assert_eq!(draft.coverage_root, later_revision.coverage_root);
    assert_eq!(draft.work_packages.len(), 3);
    assert_eq!(draft.requirements.len(), 2);
    assert_eq!(draft.milestones.len(), 1);
    assert_eq!(draft.execution_dependencies.len(), 2);
    assert_eq!(draft.frontier.len(), 3);
    assert_eq!(draft.definitions.len(), 1);
    assert_eq!(
        draft.definitions[0].id.as_str(),
        "sha256:9ef795bef1b7b74651471c9d352a0908cef936a154aad63074bd787caf5698bb"
    );
    let repeated = CoverageCompiler::compile(input(DeclarationState::Draft)).unwrap();
    assert_eq!(draft, repeated);
}

fn literal_vectors_are_spec_owned() {
    let definition = r#"{"algorithm":"keelume-milestone-verification-definition-id-v1","milestone_id":"M1","statement":"CLI is installable"}"#;
    assert_digest(
        definition,
        "sha256:9ef795bef1b7b74651471c9d352a0908cef936a154aad63074bd787caf5698bb",
    );
    let coverage = r#"{"algorithm":"keelume-coverage-root-v1","definitions":[{"id":"sha256:9ef795bef1b7b74651471c9d352a0908cef936a154aad63074bd787caf5698bb","root":"sha256:7777777777777777777777777777777777777777777777777777777777777777"}],"dependency_rows":[],"frontier":[{"root":"sha256:8888888888888888888888888888888888888888888888888888888888888888","work_package_id":"T1"}],"goal_contract_root":"sha256:1111111111111111111111111111111111111111111111111111111111111111","milestone_rows":[{"milestone_id":"M1","root":"sha256:5555555555555555555555555555555555555555555555555555555555555555"}],"obligations":[{"key":{"definition_id":"sha256:9ef795bef1b7b74651471c9d352a0908cef936a154aad63074bd787caf5698bb","kind":"milestone_verification_required"},"root":"sha256:9999999999999999999999999999999999999999999999999999999999999999"}],"plan_claim_root":"sha256:2222222222222222222222222222222222222222222222222222222222222222","plan_id":"P1","plan_semantic_digest":"sha256:3333333333333333333333333333333333333333333333333333333333333333","project_id":"PRJ","requirement_rows":[{"requirement_id":"R1","root":"sha256:4444444444444444444444444444444444444444444444444444444444444444"}],"work_package_rows":[{"root":"sha256:6666666666666666666666666666666666666666666666666666666666666666","work_package_id":"T1"}],"topological_work_packages":["T1"]}"#;
    assert_digest(
        coverage,
        "sha256:445f4bdaaa6a99226c422ab7a5e11b23a2587650f8e5d55a29086f310a03bd0c",
    );
    let work_package_node = r#"{"algorithm":"keelume-coverage-node-root-v1","key":{"kind":"work_package_basis","work_package_id":"A"},"sources":[{"key":{"kind":"requirement","requirement_id":"R-A"},"root":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"},{"key":{"kind":"work_package","work_package_id":"A"},"root":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}],"value":{"basis":{"kind":"requirement_owned","requirement_ids":["R-A"]},"milestone_id":"M1","work_package_id":"A"}}"#;
    assert_digest(
        work_package_node,
        "sha256:f17be5fea4cba91f3f2493d846cba60e61972d76be5d3e85a8379678cc22b646",
    );
    let obligation = r#"{"algorithm":"keelume-coverage-node-root-v1","key":{"kind":"review_work_package_basis","work_package_id":"A"},"sources":[{"key":{"kind":"requirement","requirement_id":"R-A"},"root":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"},{"key":{"kind":"work_package","work_package_id":"A"},"root":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}],"value":{"lens":"decomposition","subject_root":"sha256:f17be5fea4cba91f3f2493d846cba60e61972d76be5d3e85a8379678cc22b646"}}"#;
    assert_digest(
        obligation,
        "sha256:d7ca136e4a53e2024718001ba354f8ffd932ec492018caee5017cce5c9e5f6c1",
    );
}

fn exact_closed_wire_tables() {
    let digest = Sha256Digest::new(format!("sha256:{}", "1".repeat(64))).unwrap();
    let node_cases = vec![
        (
            CoverageNodeKeyV1::GoalContract,
            r#"{"kind":"goal_contract"}"#.to_owned(),
        ),
        (
            CoverageNodeKeyV1::Requirement {
                requirement_id: requirement_id("R"),
            },
            r#"{"kind":"requirement","requirement_id":"R"}"#.to_owned(),
        ),
        (
            CoverageNodeKeyV1::WorkPackageBasis { work_package_id: work_package("T") },
            r#"{"kind":"work_package_basis","work_package_id":"T"}"#.to_owned(),
        ),
        (
            CoverageNodeKeyV1::Milestone {
                milestone_id: milestone("M"),
            },
            r#"{"kind":"milestone","milestone_id":"M"}"#.to_owned(),
        ),
        (
            CoverageNodeKeyV1::Dependency {
                upstream_work_package_id: work_package("A"),
                downstream_work_package_id: work_package("B"),
            },
            r#"{"downstream_work_package_id":"B","kind":"dependency","upstream_work_package_id":"A"}"#.to_owned(),
        ),
        (
            CoverageNodeKeyV1::FrontierWorkPackage { work_package_id: work_package("T") },
            r#"{"kind":"frontier_work_package","work_package_id":"T"}"#.to_owned(),
        ),
        (
            CoverageNodeKeyV1::MilestoneVerificationDefinition {
                definition_id: digest.clone(),
            },
            format!(
                r#"{{"definition_id":"{}","kind":"milestone_verification_definition"}}"#,
                digest.as_str()
            ),
        ),
    ];
    for (actual, expected) in node_cases {
        assert_eq!(actual.to_canonical_json_v1(), expected.as_bytes());
    }
    assert_wire(
        WorkPackageBasisV1::RequirementOwned {
            requirement_ids: vec![requirement_id("R")],
        }
        .to_canonical_json_v1(),
        r#"{"kind":"requirement_owned","requirement_ids":["R"]}"#,
    );
    assert_wire(
        WorkPackageBasisV1::IntegrationShaped {
            incident_dependencies: vec![ClaimKey::Dependency {
                upstream_work_package_id: work_package("A"),
                downstream_work_package_id: work_package("B"),
            }],
        }
        .to_canonical_json_v1(),
        r#"{"incident_dependencies":[{"downstream_work_package_id":"B","kind":"dependency","upstream_work_package_id":"A"}],"kind":"integration_shaped"}"#,
    );
    assert_wire(
        FrontierClassV1::Current.to_canonical_json_v1(),
        r#""current""#,
    );
    assert_wire(
        FrontierClassV1::FutureBounded.to_canonical_json_v1(),
        r#""future_bounded""#,
    );
    assert_wire(
        CoverageLensV1::Coverage.to_canonical_json_v1(),
        r#""coverage""#,
    );
    assert_wire(
        CoverageLensV1::Decomposition.to_canonical_json_v1(),
        r#""decomposition""#,
    );
    assert_wire(
        CoverageLensV1::Verification.to_canonical_json_v1(),
        r#""verification""#,
    );

    let obligation_cases = vec![
        (
            CoverageObligationKeyV1::ReviewGoalContract,
            r#"{"kind":"review_goal_contract"}"#.to_owned(),
        ),
        (
            CoverageObligationKeyV1::ReviewRequirement {
                requirement_id: requirement_id("R"),
            },
            r#"{"kind":"review_requirement","requirement_id":"R"}"#.to_owned(),
        ),
        (
            CoverageObligationKeyV1::ReviewWorkPackageBasis { work_package_id: work_package("T") },
            r#"{"kind":"review_work_package_basis","work_package_id":"T"}"#.to_owned(),
        ),
        (
            CoverageObligationKeyV1::ReviewMilestone {
                milestone_id: milestone("M"),
            },
            r#"{"kind":"review_milestone","milestone_id":"M"}"#.to_owned(),
        ),
        (
            CoverageObligationKeyV1::ReviewDependency {
                upstream_work_package_id: work_package("A"),
                downstream_work_package_id: work_package("B"),
            },
            r#"{"downstream_work_package_id":"B","kind":"review_dependency","upstream_work_package_id":"A"}"#
                .to_owned(),
        ),
        (
            CoverageObligationKeyV1::ReviewFrontierWorkPackage { work_package_id: work_package("T") },
            r#"{"kind":"review_frontier_work_package","work_package_id":"T"}"#.to_owned(),
        ),
        (
            CoverageObligationKeyV1::IntegrationOutcomeRequired { work_package_id: work_package("T") },
            r#"{"kind":"integration_outcome_required","work_package_id":"T"}"#.to_owned(),
        ),
        (
            CoverageObligationKeyV1::WorkPackageSpecRequired { work_package_id: work_package("T") },
            r#"{"kind":"work_package_spec_required","work_package_id":"T"}"#.to_owned(),
        ),
        (
            CoverageObligationKeyV1::MilestoneVerificationRequired {
                definition_id: digest.clone(),
            },
            format!(
                r#"{{"definition_id":"{}","kind":"milestone_verification_required"}}"#,
                digest.as_str()
            ),
        ),
    ];
    for (actual, expected) in obligation_cases {
        assert_wire(actual.to_canonical_json_v1(), &expected);
    }

    let object_cases = vec![
        (
            CoverageObjectKeyV1::Project,
            r#"{"kind":"project"}"#.to_owned(),
        ),
        (
            CoverageObjectKeyV1::Plan {
                plan_id: PlanId::new("P").unwrap(),
            },
            r#"{"kind":"plan","plan_id":"P"}"#.to_owned(),
        ),
        (
            CoverageObjectKeyV1::Requirement {
                requirement_id: requirement_id("R"),
            },
            r#"{"kind":"requirement","requirement_id":"R"}"#.to_owned(),
        ),
        (
            CoverageObjectKeyV1::Milestone {
                milestone_id: MilestoneId::new("M").unwrap(),
            },
            r#"{"kind":"milestone","milestone_id":"M"}"#.to_owned(),
        ),
        (
            CoverageObjectKeyV1::WorkPackage {
                work_package_id: WorkPackageId::new("T").unwrap(),
            },
            r#"{"kind":"work_package","work_package_id":"T"}"#.to_owned(),
        ),
        (
            CoverageObjectKeyV1::Dependency {
                upstream_work_package_id: work_package("A"),
                downstream_work_package_id: work_package("B"),
            },
            r#"{"downstream_work_package_id":"B","kind":"dependency","upstream_work_package_id":"A"}"#.to_owned(),
        ),
        (
            CoverageObjectKeyV1::FrontierWorkPackage { work_package_id: work_package("T") },
            r#"{"kind":"frontier_work_package","work_package_id":"T"}"#.to_owned(),
        ),
        (
            CoverageObjectKeyV1::Definition {
                definition_id: digest.clone(),
            },
            format!(
                r#"{{"definition_id":"{}","kind":"definition"}}"#,
                digest.as_str()
            ),
        ),
    ];
    for (actual, expected) in object_cases {
        assert_wire(actual.to_canonical_json_v1(), &expected);
    }

    let error_codes = [
        (
            CoverageErrorCodeV1::ProjectMismatch,
            r#""project_mismatch""#,
        ),
        (
            CoverageErrorCodeV1::UnsupportedCandidateState,
            r#""unsupported_candidate_state""#,
        ),
        (
            CoverageErrorCodeV1::EmptyObservableSuccess,
            r#""empty_observable_success""#,
        ),
        (CoverageErrorCodeV1::EmptyNonGoals, r#""empty_non_goals""#),
        (
            CoverageErrorCodeV1::EmptyRequirements,
            r#""empty_requirements""#,
        ),
        (
            CoverageErrorCodeV1::DuplicateRequirementId,
            r#""duplicate_requirement_id""#,
        ),
        (
            CoverageErrorCodeV1::EmptyMilestones,
            r#""empty_milestones""#,
        ),
        (
            CoverageErrorCodeV1::DuplicateMilestoneId,
            r#""duplicate_milestone_id""#,
        ),
        (
            CoverageErrorCodeV1::EmptyMilestoneWorkPackages,
            r#""empty_milestone_work_packages""#,
        ),
        (
            CoverageErrorCodeV1::EmptyMilestoneExitConditions,
            r#""empty_milestone_exit_conditions""#,
        ),
        (
            CoverageErrorCodeV1::DuplicateMilestoneExitCondition,
            r#""duplicate_milestone_exit_condition""#,
        ),
        (
            CoverageErrorCodeV1::WorkPackageWithoutMilestone,
            r#""work_package_without_milestone""#,
        ),
        (
            CoverageErrorCodeV1::DuplicateWorkPackageBinding,
            r#""duplicate_work_package_binding""#,
        ),
        (
            CoverageErrorCodeV1::UnknownDependencyWorkPackage,
            r#""unknown_dependency_work_package""#,
        ),
        (
            CoverageErrorCodeV1::DependencySelfLoop,
            r#""dependency_self_loop""#,
        ),
        (
            CoverageErrorCodeV1::DuplicateDependencyEdge,
            r#""duplicate_dependency_edge""#,
        ),
        (
            CoverageErrorCodeV1::DependencyCycle,
            r#""dependency_cycle""#,
        ),
        (
            CoverageErrorCodeV1::DuplicateFrontierWorkPackage,
            r#""duplicate_frontier_work_package""#,
        ),
        (
            CoverageErrorCodeV1::UnknownFrontierWorkPackage,
            r#""unknown_frontier_work_package""#,
        ),
        (
            CoverageErrorCodeV1::UnaccountableWorkPackage,
            r#""unaccountable_work_package""#,
        ),
        (
            CoverageErrorCodeV1::CanonicalizationFailure,
            r#""canonicalization_failure""#,
        ),
        (
            CoverageErrorCodeV1::UpstreamContractViolation,
            r#""upstream_contract_violation""#,
        ),
    ];
    for (code, expected) in error_codes {
        assert_wire(code.to_canonical_json_v1(), expected);
    }
}

fn assert_digest(bytes: &str, expected: &str) {
    assert_eq!(
        format!("sha256:{:x}", Sha256::digest(bytes.as_bytes())),
        expected
    );
}

fn assert_wire(actual: Vec<u8>, expected: &str) {
    assert_eq!(actual, expected.as_bytes());
}
