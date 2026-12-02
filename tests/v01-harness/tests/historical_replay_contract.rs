use keelume_engine::{ActiveSelection, ClaimKey, CompilationInput, Engine};
use keelume_model::{
    AcceptanceCriterion, AcceptanceId, AcceptanceScenario, DeclarationState, ExecutionDependency,
    Milestone, MilestoneId, ModelSchemaVersion, PlanId, PlanRef, PlanRevision, Project, ProjectId,
    RepoRelativePath, RequirementClaim, RequirementId, RequirementKind, Revision, ValidatedText,
    VerificationDefinition, VerificationId, VerificationTier, WorkPackageId, WorkPackageSpecRef,
    WorkPackageSpecRevision,
};
use keelume_v01_harness::legacy::{
    LegacyCaseCount, LegacyError, fixture_root, load_manifest, manifest_path,
    validate_legacy_collection,
};
use std::fs;

// Independently pinned synthetic archive entries.
const EXPECTED: &[(&str, &str)] = &[
    (
        "examples/tasks/ExampleA/reviews/001.md",
        "982265a7b71956d0e4d81b1a1a31383a4db3e66f6f03a44f3e798b167cd35979",
    ),
    (
        "examples/tasks/ExampleA/spec-reviews/001.md",
        "8e53947acdec7b0afff4f2626322b6f49d360f043f73198bd9d6f6ae456958e7",
    ),
    (
        "examples/tasks/ExampleA/spec-reviews/002.md",
        "de49e18b8f8b31ad17c34fae90412fd7278734e57698fc53f2b4b69b9c625b4b",
    ),
    (
        "examples/tasks/ExampleB/reviews/001.md",
        "4f34855222a591a5273480a67326801fd1761ac6129b7759a0321c9ab2c118d3",
    ),
    (
        "examples/tasks/ExampleB/reviews/002.md",
        "539d9b9190682f92528229b764382a7994efbc892f394a0d5213559687bf8b74",
    ),
    (
        "examples/tasks/ExampleB/spec-reviews/001.md",
        "be6d29dd8aa8c224a25c240c6b691a98be9533c3d97db03e2f88963536eee746",
    ),
    (
        "examples/tasks/ExampleC/reviews/001.md",
        "13ee76cf3f6f1b346524f2a72bb5470863a1affa725afa3c073a934cfbfd3dad",
    ),
    (
        "examples/tasks/ExampleC/reviews/002.md",
        "1fe0eeb228402132d3ec5b117eb50150257ce505b0b858131cec7bf5ae51ec72",
    ),
    (
        "examples/tasks/ExampleC/spec-reviews/001.md",
        "ac4ea9f7c4869112ec3817631a56bab9303194c8c6456d0f54d5ead03d4a3640",
    ),
    (
        "examples/tasks/ExampleC/spec-reviews/002.md",
        "53c61ed0fd626323ea7c4de4eee4a94d8e34851dd8e0a072d064ceb72471ea08",
    ),
];

#[test]
fn fixed_archive_integrity_is_independent_of_live_owner_replay() {
    assert_fixed_archive_integrity();
}

fn assert_fixed_archive_integrity() {
    let manifest = load_manifest(&manifest_path()).expect("load fixed legacy manifest");
    let counts = validate_legacy_collection(&fixture_root(), &manifest, EXPECTED)
        .expect("fixed legacy collection must validate");
    assert_eq!(
        counts.cases.get("ExampleA"),
        Some(&LegacyCaseCount {
            review_obligations: 3,
            expensive_reverification: 1,
        })
    );
    assert_eq!(
        counts.cases.get("ExampleB"),
        Some(&LegacyCaseCount {
            review_obligations: 3,
            expensive_reverification: 2,
        })
    );
    assert_eq!(
        counts.cases.get("ExampleC"),
        Some(&LegacyCaseCount {
            review_obligations: 4,
            expensive_reverification: 2,
        })
    );
    assert_eq!(counts.total_review_obligations(), 10);
    assert_eq!(counts.total_expensive_reverification(), 5);

    let mut wrong_source = manifest.clone();
    wrong_source.source.commit = "0000000000000000000000000000000000000000".to_owned();
    assert_eq!(
        validate_legacy_collection(&fixture_root(), &wrong_source, EXPECTED),
        Err(LegacyError::Source)
    );

    let mut extra = manifest.clone();
    extra.artifacts.push(extra.artifacts[0].clone());
    extra.artifacts.last_mut().unwrap().path = "examples/tasks/ExampleA/reviews/999.md".to_owned();
    assert_eq!(
        validate_legacy_collection(&fixture_root(), &extra, EXPECTED),
        Err(LegacyError::ArtifactSet)
    );

    let mut duplicate = manifest.clone();
    duplicate.artifacts.push(duplicate.artifacts[0].clone());
    assert_eq!(
        validate_legacy_collection(&fixture_root(), &duplicate, EXPECTED),
        Err(LegacyError::ArtifactSet)
    );

    let mut missing = manifest.clone();
    missing.artifacts.pop();
    assert_eq!(
        validate_legacy_collection(&fixture_root(), &missing, EXPECTED),
        Err(LegacyError::ArtifactSet)
    );

    let temp = tempfile::tempdir().expect("temporary tamper fixture");
    copy_tree(&fixture_root(), temp.path());
    let tampered = temp.path().join(&manifest.artifacts[0].path);
    fs::write(&tampered, b"tampered legacy report\n").expect("tamper vendored report copy");
    assert_eq!(
        validate_legacy_collection(temp.path(), &manifest, EXPECTED),
        Err(LegacyError::Digest(manifest.artifacts[0].path.clone()))
    );
}

#[test]
fn dependency_edge_replay() {
    let baseline = compilation_input(false);
    let engine = Engine::from_input(baseline).expect("compile edge-free source");
    let comparison = engine
        .compare(compilation_input(true))
        .expect("compare dependency amendment");
    let mut expected = vec![
        ClaimKey::ActiveRoot,
        ClaimKey::PlanRoot,
        ClaimKey::Dependency {
            upstream_work_package_id: work_package("U"),
            downstream_work_package_id: work_package("D"),
        },
        ClaimKey::WorkPackageDependencyContext {
            work_package_id: work_package("D"),
        },
        ClaimKey::WorkPackageSpecRoot {
            work_package_id: work_package("D"),
        },
    ];
    expected.sort_by_cached_key(ClaimKey::to_canonical_json_v1);
    assert_eq!(comparison.impact.direct_changed, expected);
    assert_eq!(comparison.impact.affected, expected);
    assert_eq!(comparison.candidate.selected_work_package_specs.len(), 3);
    assert_eq!(comparison.candidate.stats.work_packages_indexed, 3);
    assert_eq!(comparison.candidate.stats.dependency_edges_indexed, 1);
}

fn compilation_input(with_edge: bool) -> CompilationInput {
    let requirements = ["U", "D", "X"]
        .into_iter()
        .map(|name| RequirementClaim {
            id: RequirementId::new(format!("R-{name}")).expect("requirement id"),
            title: text(format!("Requirement {name}")),
            kind: RequirementKind::Governance,
            owner_work_package_id: work_package(name),
        })
        .collect::<Vec<_>>();
    let work_package_ids = ["U", "D", "X"]
        .into_iter()
        .map(work_package)
        .collect::<Vec<_>>();
    let plan = PlanRevision {
        schema_version: ModelSchemaVersion::V1,
        id: PlanId::new("PLAN").expect("Plan id"),
        project_id: ProjectId::new("P").expect("Project id"),
        revision: Revision::new(1).expect("Plan revision"),
        state: DeclarationState::Approved,
        goal: text("Deliver dependency amendment"),
        observable_success: vec![text("The exact edge is compiled")],
        non_goals: vec![text("Do not add a meta WorkPackage")],
        constraints: vec![text("Use the production compiler")],
        assumptions: vec![text("Typed declarations are fixed")],
        unacceptable_failures: vec![text("Unrelated WorkPackage invalidation")],
        requirements,
        milestones: vec![Milestone {
            id: MilestoneId::new("M").expect("milestone id"),
            title: text("Dependency delivery"),
            outcome: text("The graph is compiled"),
            exit_conditions: vec![text("The direct impact is exact")],
            work_package_ids: work_package_ids.clone(),
        }],
        execution_dependencies: if with_edge {
            vec![ExecutionDependency {
                upstream_work_package_id: work_package("U"),
                downstream_work_package_id: work_package("D"),
                intent: text("U feeds D"),
            }]
        } else {
            Vec::new()
        },
        responsibility_contract: None,
        selected_frontier: vec![work_package("D")],
        sources: Vec::new(),
    };
    let work_package_specs = ["U", "D", "X"]
        .into_iter()
        .map(work_package_spec)
        .collect::<Vec<_>>();
    CompilationInput {
        project: Some(Project {
            schema_version: ModelSchemaVersion::V1,
            id: ProjectId::new("P").expect("Project id"),
            name: text("Dependency fixture"),
        }),
        surveys: Vec::new(),
        plans: vec![plan],
        work_package_specs,
        selection: ActiveSelection {
            selected_plan: Some(PlanRef {
                plan_id: PlanId::new("PLAN").expect("Plan id"),
                revision: Revision::new(1).expect("Plan revision"),
            }),
            work_package_specs: work_package_ids
                .into_iter()
                .map(|work_package_id| WorkPackageSpecRef {
                    work_package_id,
                    revision: Revision::new(1).expect("WorkPackageSpec revision"),
                })
                .collect(),
        },
    }
}

fn work_package_spec(name: &str) -> WorkPackageSpecRevision {
    WorkPackageSpecRevision {
        workset_policy: None,
        schema_version: ModelSchemaVersion::V1,
        work_package_id: work_package(name),
        revision: Revision::new(1).expect("WorkPackageSpec revision"),
        state: DeclarationState::Approved,
        goal: text(format!("Deliver {name}")),
        in_scope: vec![text(format!("Implement {name}"))],
        out_of_scope: vec![text("Do not implement another WorkPackage")],
        allowed_paths: vec![RepoRelativePath::new(format!("src/{name}.rs")).expect("allowed path")],
        owned_requirements: vec![RequirementId::new(format!("R-{name}")).expect("requirement id")],
        integration_outcome: None,
        acceptance: vec![AcceptanceCriterion {
            id: AcceptanceId::new(format!("AC-{name}")).expect("acceptance id"),
            requirement_ids: vec![RequirementId::new(format!("R-{name}")).expect("requirement id")],
            scenario: AcceptanceScenario::Success,
            statement: text(format!("{name} is observable")),
        }],
        verifications: vec![VerificationDefinition {
            id: VerificationId::new(format!("V-{name}")).expect("verification id"),
            acceptance_ids: vec![AcceptanceId::new(format!("AC-{name}")).expect("acceptance id")],
            tier: VerificationTier::Targeted,
            procedure: text(format!("Verify {name}")),
        }],
        behavior_contract: None,
        semantic_inventory: None,
        stop_conditions: vec![text(format!("Stop if {name} conflicts"))],
    }
}

fn work_package(name: &str) -> WorkPackageId {
    WorkPackageId::new(name).expect("WorkPackage id")
}

fn text(value: impl Into<String>) -> ValidatedText {
    ValidatedText::new(value).expect("validated text")
}

fn copy_tree(source: &std::path::Path, target: &std::path::Path) {
    for entry in walkdir(source) {
        let relative = entry.strip_prefix(source).expect("fixture relative path");
        let destination = target.join(relative);
        if entry.is_dir() {
            fs::create_dir_all(&destination).expect("create fixture directory");
        } else {
            fs::create_dir_all(destination.parent().expect("fixture parent"))
                .expect("create fixture parent");
            fs::copy(&entry, &destination).expect("copy fixture file");
        }
    }
}

fn walkdir(root: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut pending = vec![root.to_path_buf()];
    let mut entries = Vec::new();
    while let Some(path) = pending.pop() {
        entries.push(path.clone());
        if path.is_dir() {
            let mut children = fs::read_dir(&path)
                .expect("read fixture directory")
                .map(|entry| entry.expect("fixture entry").path())
                .collect::<Vec<_>>();
            children.sort();
            pending.extend(children.into_iter().rev());
        }
    }
    entries
}
