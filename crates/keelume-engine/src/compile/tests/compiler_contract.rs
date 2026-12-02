mod support;

use keelume_engine::{ClaimKey, CompilationInput, Compiler, Engine, EngineErrorCode};
use keelume_model::artifact::{ArtifactRef, PublishedArtifact};
use keelume_model::canonical::CanonicalJson;
use keelume_model::declaration::DeclarationPayload;
use keelume_model::{
    AcceptanceId, DeclarationState, OpaqueLocator, Revision, SemanticDecisionId,
    SemanticDecisionV1, SemanticInteractionId, SemanticInteractionV1, SemanticInventoryV1,
    SemanticMaterialEffectV1, SemanticPartitionId, SemanticPartitionV1, SourceKind, SourceRef,
    VerificationId,
};

#[test]
fn artifact_input_preserves_declarations_and_rejects_mismatch_without_mutation() {
    let expected = support::base_input();
    let mut input = CompilationInput::new(expected.selection.clone());
    let payloads = std::iter::once(DeclarationPayload::Project(
        expected.project.clone().unwrap(),
    ))
    .chain(
        expected
            .surveys
            .iter()
            .cloned()
            .map(DeclarationPayload::Survey),
    )
    .chain(expected.plans.iter().cloned().map(DeclarationPayload::Plan))
    .chain(
        expected
            .work_package_specs
            .iter()
            .cloned()
            .map(DeclarationPayload::WorkPackageSpec),
    );
    for payload in payloads {
        let semantic = Compiler::semantic_projection(&payload).unwrap();
        input
            .append_artifact(candidate_artifact(payload, semantic))
            .unwrap();
    }
    assert_eq!(input, expected);
    assert_eq!(
        Compiler::compile(input.clone()).unwrap(),
        Compiler::compile(expected).unwrap()
    );

    let before = input.clone();
    let mut changed_project = support::project();
    changed_project.name = support::text("must not overwrite accepted candidate values");
    let error = input
        .append_artifact(candidate_artifact(
            DeclarationPayload::Project(changed_project),
            b"{}".to_vec(),
        ))
        .unwrap_err();
    assert_eq!(error.code, EngineErrorCode::SemanticProjectionMismatch);
    assert_eq!(
        error.detail,
        "semantic projection differs for candidate.json"
    );
    assert_eq!(input, before);
}

fn candidate_artifact(payload: DeclarationPayload, semantic: Vec<u8>) -> PublishedArtifact {
    // Deliberately no source bytes or fresh Store proof: this API only checks semantics.
    let digest = keelume_model::Sha256Digest::new(format!("sha256:{}", "0".repeat(64))).unwrap();
    PublishedArtifact {
        work_package_candidate_publication: None,
        plan_candidate_publication: None,
        project_init: None,
        reference: ArtifactRef {
            protocol: keelume_model::NG_PROTOCOL.to_owned(),
            generation_id: keelume_model::GenerationId::new(format!("sha256:{}", "1".repeat(64)))
                .unwrap(),
            path: "candidate.json".to_owned(),
            raw_digest: digest.clone(),
            content_digest: digest.clone(),
            semantic_digest: digest,
        },
        payload,
        semantic_json: CanonicalJson::new(semantic).unwrap(),
        markdown_body: String::new(),
    }
}

#[test]
fn compact_history_excludes_external_markdown_and_keeps_compiler_refusals() {
    let input = support::base_input();
    let payload = DeclarationPayload::Project(input.project.clone().unwrap());
    let semantic = Compiler::semantic_projection(&payload).unwrap();
    let mut first = candidate_artifact(payload, semantic);
    first.markdown_body = "First external Markdown".to_owned();
    let mut second = first.clone();
    second.markdown_body = "Changed external Markdown".to_owned();
    let mut old = input.clone();
    old.append_artifact(first).unwrap();
    let mut new = input.clone();
    new.append_artifact(second).unwrap();
    let old = Engine::from_input(old).unwrap().into_current().unwrap();
    let new = Engine::from_input(new).unwrap().into_current().unwrap();
    assert!(!old.compare(&new).history_changed);
    assert_eq!(old.history_fingerprint(), new.history_fingerprint());

    let mut duplicate = input.clone();
    duplicate.plans.push(duplicate.plans[0].clone());
    assert_eq!(
        Engine::from_input(duplicate).unwrap_err().code,
        EngineErrorCode::DuplicateDeclaration
    );
    let mut foreign = input;
    foreign.surveys[0].project_id = keelume_model::ProjectId::new("OTHER").unwrap();
    assert_eq!(
        Engine::from_input(foreign).unwrap_err().code,
        EngineErrorCode::ProjectMismatch
    );
}

#[test]
fn compiler_contract() {
    const PROJECT_SEMANTIC: &[u8] = br#"{"algorithm":"keelume-declaration-semantic-v1","kind":"project","value":{"id":"P","name":"Demo","schema_version":1}}"#;
    const PROJECT_CONTENT: &[u8] = br#"{"id":"P","name":"Demo","schema_version":1}"#;
    const PROJECT_PREIMAGE: &[u8] = br#"{"algorithm":"keelume-claim-root-v1","content_digest":"sha256:57d6828172c8fc7c6bcb3cb7a69e19b19fc94af9510a5cd161fe0b758211bf9d","dependencies":[],"key":{"kind":"project"}}"#;
    const PLAN_SEMANTIC: &[u8] = br#"{"algorithm":"keelume-declaration-semantic-v1","kind":"plan_revision","value":{"assumptions":["Typed input"],"constraints":["Deterministic"],"execution_dependencies":[{"downstream_work_package_id":"D","intent":"feeds","upstream_work_package_id":"U"}],"goal":"Deliver demo","id":"PLAN","milestones":[{"exit_conditions":["All claims compile"],"id":"M1","outcome":"Compiled","title":"Core","work_package_ids":["D","U","X"]}],"non_goals":["No daemon"],"observable_success":["Observable"],"project_id":"P","requirements":[{"id":"R-D","kind":"governance","owner_work_package_id":"D","title":"Downstream"},{"id":"R-U","kind":"governance","owner_work_package_id":"U","title":"Upstream"},{"id":"R-X","kind":"governance","owner_work_package_id":"X","title":"Unrelated"}],"selected_frontier":["D"],"unacceptable_failures":["False completion"]}}"#;
    const U_SPEC_SEMANTIC: &[u8] = br#"{"algorithm":"keelume-declaration-semantic-v1","kind":"work_package_spec_revision","value":{"acceptance":[{"id":"A-U","requirement_ids":["R-U"],"scenario":"success","statement":"U succeeds"}],"allowed_paths":["src/U.rs"],"goal":"Deliver U","in_scope":["U scope"],"integration_outcome":null,"out_of_scope":["U excluded"],"owned_requirements":["R-U"],"semantic_inventory":null,"stop_conditions":["stop U"],"verifications":[{"acceptance_ids":["A-U"],"id":"V-U","procedure":"verify U","tier":"targeted"}],"work_package_id":"U"}}"#;
    const D_SPEC_SEMANTIC: &[u8] = br#"{"algorithm":"keelume-declaration-semantic-v1","kind":"work_package_spec_revision","value":{"acceptance":[{"id":"A-D","requirement_ids":["R-D"],"scenario":"success","statement":"D succeeds"}],"allowed_paths":["src/D.rs"],"goal":"Deliver D","in_scope":["D scope"],"integration_outcome":null,"out_of_scope":["D excluded"],"owned_requirements":["R-D"],"semantic_inventory":null,"stop_conditions":["stop D"],"verifications":[{"acceptance_ids":["A-D"],"id":"V-D","procedure":"verify D","tier":"targeted"}],"work_package_id":"D"}}"#;

    let bytes =
        Compiler::semantic_projection(&DeclarationPayload::Project(support::project())).unwrap();
    assert_eq!(bytes, PROJECT_SEMANTIC);
    assert_eq!(
        support::digest(PROJECT_SEMANTIC),
        "sha256:062a381ea2b3f340e7abd5bae4a5f55600fe9183679c882aaa1e3eb9860ddef9"
    );
    assert_eq!(
        support::digest(PROJECT_CONTENT),
        "sha256:57d6828172c8fc7c6bcb3cb7a69e19b19fc94af9510a5cd161fe0b758211bf9d"
    );
    assert_eq!(
        support::digest(PROJECT_PREIMAGE),
        "sha256:0b8882121ccd4f5fbfc7d6885453e5a9793b0383a320126b8fbf57809d390050"
    );

    let input = support::base_input();
    let compiled = Compiler::compile(input.clone()).unwrap();
    let selected_plan = input
        .plans
        .iter()
        .find(|plan| plan.revision == Revision::new(1).unwrap())
        .unwrap();
    let selected_u = input
        .work_package_specs
        .iter()
        .find(|spec| {
            spec.work_package_id == support::work_package("U")
                && spec.revision == Revision::new(1).unwrap()
        })
        .unwrap();
    let selected_d = input
        .work_package_specs
        .iter()
        .find(|spec| {
            spec.work_package_id == support::work_package("D")
                && spec.revision == Revision::new(1).unwrap()
        })
        .unwrap();
    assert_eq!(
        Compiler::semantic_projection(&DeclarationPayload::Plan(selected_plan.clone())).unwrap(),
        PLAN_SEMANTIC
    );
    assert_eq!(
        support::digest(PLAN_SEMANTIC),
        "sha256:dfe5c0481185f51b17b9315399bd648413e12e65051d87020bf69123881f6972"
    );
    assert_eq!(
        Compiler::semantic_projection(&DeclarationPayload::WorkPackageSpec(selected_u.clone()))
            .unwrap(),
        U_SPEC_SEMANTIC
    );
    assert_eq!(
        support::digest(U_SPEC_SEMANTIC),
        "sha256:9f886f65b20b29e44b24d2503a39bccc80cd5e3ee57587ac454aa2e9b134e871"
    );
    assert_eq!(
        Compiler::semantic_projection(&DeclarationPayload::WorkPackageSpec(selected_d.clone()))
            .unwrap(),
        D_SPEC_SEMANTIC
    );
    assert_eq!(
        support::digest(D_SPEC_SEMANTIC),
        "sha256:b0526bd11b96eebabbb0cbfb01f597b6be4cdf8ae177cfbb2c3a934bf8c0e168"
    );
    let mut high = selected_d.clone();
    high.semantic_inventory = Some(SemanticInventoryV1::Applicable {
        decisions: vec![
            SemanticDecisionV1 {
                id: SemanticDecisionId::new("SD-B").unwrap(),
                statement: support::text("Second decision"),
                material_effects: vec![SemanticMaterialEffectV1::Gate],
                partitions: vec![SemanticPartitionV1 {
                    id: SemanticPartitionId::new("SP-B").unwrap(),
                    statement: support::text("Second partition"),
                    acceptance_ids: vec![AcceptanceId::new("A-D").unwrap()],
                }],
            },
            SemanticDecisionV1 {
                id: SemanticDecisionId::new("SD-A").unwrap(),
                statement: support::text("Unicode é decision"),
                material_effects: vec![
                    SemanticMaterialEffectV1::Eligibility,
                    SemanticMaterialEffectV1::Authority,
                ],
                partitions: vec![SemanticPartitionV1 {
                    id: SemanticPartitionId::new("SP-A").unwrap(),
                    statement: support::text("First partition"),
                    acceptance_ids: vec![AcceptanceId::new("A-D").unwrap()],
                }],
            },
        ],
        interactions: vec![SemanticInteractionV1 {
            id: SemanticInteractionId::new("SI-A").unwrap(),
            statement: support::text("Selected interaction"),
            participant_partition_ids: vec![
                SemanticPartitionId::new("SP-B").unwrap(),
                SemanticPartitionId::new("SP-A").unwrap(),
            ],
            verification_ids: vec![VerificationId::new("V-D").unwrap()],
        }],
        interaction_selection_rationale: support::text("Only material pair"),
    });
    const HIGH_SPEC_SEMANTIC: &[u8] = r#"{"algorithm":"keelume-declaration-semantic-v1","kind":"work_package_spec_revision","value":{"acceptance":[{"id":"A-D","requirement_ids":["R-D"],"scenario":"success","statement":"D succeeds"}],"allowed_paths":["src/D.rs"],"goal":"Deliver D","in_scope":["D scope"],"integration_outcome":null,"out_of_scope":["D excluded"],"owned_requirements":["R-D"],"semantic_inventory":{"decisions":[{"id":"SD-A","material_effects":["authority","eligibility"],"partitions":[{"acceptance_ids":["A-D"],"id":"SP-A","statement":"First partition"}],"statement":"Unicode é decision"},{"id":"SD-B","material_effects":["gate"],"partitions":[{"acceptance_ids":["A-D"],"id":"SP-B","statement":"Second partition"}],"statement":"Second decision"}],"interaction_selection_rationale":"Only material pair","interactions":[{"id":"SI-A","participant_partition_ids":["SP-A","SP-B"],"statement":"Selected interaction","verification_ids":["V-D"]}],"kind":"applicable"},"stop_conditions":["stop D"],"verifications":[{"acceptance_ids":["A-D"],"id":"V-D","procedure":"verify D","tier":"targeted"}],"work_package_id":"D"}}"#.as_bytes();
    assert_eq!(
        Compiler::semantic_projection(&DeclarationPayload::WorkPackageSpec(high.clone())).unwrap(),
        HIGH_SPEC_SEMANTIC
    );
    assert_eq!(
        support::digest(HIGH_SPEC_SEMANTIC),
        "sha256:49721b30ba8adf2c5b5e2957fca75ca91b9fadb6bd9146ee0087820eb8b84479"
    );
    high.revision = Revision::new(99).unwrap();
    high.state = DeclarationState::Draft;
    assert_eq!(
        Compiler::semantic_projection(&DeclarationPayload::WorkPackageSpec(high)).unwrap(),
        HIGH_SPEC_SEMANTIC,
        "revision and lifecycle state stay outside semantic identity"
    );
    for (key, expected) in [
        (
            ClaimKey::PlanRoot,
            "sha256:3bf29e5cfe812b46acdcab5e6c576382f44d70bc174f116724679338ed5fc589",
        ),
        (
            ClaimKey::Dependency {
                upstream_work_package_id: support::work_package("U"),
                downstream_work_package_id: support::work_package("D"),
            },
            "sha256:5e37d58e5a3976820be7573ee9e321e0d59e982c976d085da0a5a4605694e87b",
        ),
        (
            ClaimKey::WorkPackageDependencyContext {
                work_package_id: support::work_package("D"),
            },
            "sha256:112f3fdaf707b93e04a4f09a80c9b7ec673ef7d775019c62a8f358f6a490d7e4",
        ),
        (
            ClaimKey::WorkPackageSpecRoot {
                work_package_id: support::work_package("U"),
            },
            "sha256:2dee9ed4527bde431c1d6d7bca6e84d94d41b4408fd47356c5303421045ab5ea",
        ),
        (
            ClaimKey::WorkPackageSpecRoot {
                work_package_id: support::work_package("D"),
            },
            "sha256:6179292a7caaa39cffb5aa2f6ab4242da612966eceed5492e635f14fc33fd337",
        ),
        (
            ClaimKey::ActiveRoot,
            "sha256:abe205575886fd55d4f84493dbac13c5747eb0f663f22995f9572cabaa116859",
        ),
    ] {
        assert_eq!(compiled.graph.node(&key).unwrap().root.as_str(), expected);
    }
    let project = compiled.graph.node(&ClaimKey::Project).unwrap();
    assert_eq!(
        project.content_digest.as_str(),
        support::digest(PROJECT_CONTENT)
    );
    assert_eq!(
        project.root.as_str(),
        "sha256:0b8882121ccd4f5fbfc7d6885453e5a9793b0383a320126b8fbf57809d390050"
    );
    assert_eq!(compiled.stats.work_packages_indexed, 3);
    assert_eq!(compiled.stats.dependency_edges_indexed, 1);
    assert_eq!(compiled.stats.tarjan_node_visits, 3);
    assert_eq!(compiled.stats.tarjan_edge_inspections, 1);
    assert_eq!(compiled.stats.topo_node_pops, 3);
    assert_eq!(compiled.stats.topo_edge_inspections, 1);
    assert_eq!(
        compiled.topological_work_packages,
        vec![
            support::work_package("U"),
            support::work_package("D"),
            support::work_package("X")
        ]
    );

    let mut reordered = input.clone();
    reordered.plans.reverse();
    reordered.work_package_specs.reverse();
    reordered.selection.work_package_specs.reverse();
    reordered.plans[0].sources.push(SourceRef {
        kind: SourceKind::File,
        locator: OpaqueLocator::new("history-only.md").unwrap(),
        observed_digest: None,
    });
    assert_eq!(
        Compiler::compile(reordered).unwrap().active_root,
        compiled.active_root,
        "input order and SourceRef cannot change semantic roots"
    );

    let mut duplicate = input.clone();
    duplicate.plans.push(duplicate.plans[1].clone());
    assert_eq!(
        Compiler::compile(duplicate).unwrap_err().code,
        EngineErrorCode::DuplicateDeclaration
    );

    let mut cycle = input.clone();
    let selected = cycle
        .plans
        .iter_mut()
        .find(|plan| plan.revision == Revision::new(1).unwrap())
        .unwrap();
    selected
        .execution_dependencies
        .push(keelume_model::ExecutionDependency {
            upstream_work_package_id: support::work_package("D"),
            downstream_work_package_id: support::work_package("U"),
            intent: support::text("cycle"),
        });
    assert_eq!(
        Compiler::compile(cycle).unwrap_err().code,
        EngineErrorCode::DependencyCycle
    );

    let mut non_approved = input;
    non_approved
        .plans
        .iter_mut()
        .find(|plan| plan.revision == Revision::new(1).unwrap())
        .unwrap()
        .state = DeclarationState::Draft;
    assert_eq!(
        Compiler::compile(non_approved).unwrap_err().code,
        EngineErrorCode::UnknownOrNonApprovedSelection
    );
}
