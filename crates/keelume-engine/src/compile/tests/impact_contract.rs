mod support;

use keelume_engine::{ClaimKey, Compiler, Engine};
use keelume_model::{
    DeclarationState, OpaqueLocator, PlanRevision, Revision, SourceKind, SourceRef,
};

#[test]
fn compact_comparison_preserves_full_typed_history_semantics() {
    let mut baseline = support::base_input();
    baseline.plans[0].sources = vec![
        SourceRef {
            kind: SourceKind::File,
            locator: OpaqueLocator::new("one.md").unwrap(),
            observed_digest: None,
        },
        SourceRef {
            kind: SourceKind::File,
            locator: OpaqueLocator::new("two.md").unwrap(),
            observed_digest: None,
        },
    ];
    let mut cases = vec![("identity", baseline.clone(), false, false)];
    let mut candidate = baseline.clone();
    candidate.plans.reverse();
    candidate.work_package_specs.reverse();
    cases.push(("outer declaration order", candidate, false, false));
    let mut candidate = baseline.clone();
    candidate.selection.work_package_specs.reverse();
    cases.push(("selection order", candidate, true, false));
    let mut candidate = baseline.clone();
    candidate.selection.work_package_specs[2].revision = Revision::new(2).unwrap();
    cases.push(("selection revision", candidate, true, false));
    let mut candidate = baseline.clone();
    candidate.plans[0].sources[0].locator = OpaqueLocator::new("changed.md").unwrap();
    cases.push(("SourceRef locator", candidate, false, true));
    let mut candidate = baseline.clone();
    candidate.plans[0].sources[0].observed_digest =
        Some(keelume_model::Sha256Digest::new(support::digest(b"source bytes")).unwrap());
    cases.push(("SourceRef digest", candidate, false, true));
    let mut candidate = baseline.clone();
    candidate.plans[0].sources.reverse();
    cases.push(("nested SourceRef order", candidate, false, true));
    let mut candidate = baseline.clone();
    candidate.surveys[0].body = support::text("new inactive survey text");
    cases.push(("inactive Survey content", candidate, false, true));
    let mut candidate = baseline.clone();
    let mut additional = candidate.plans[0].clone();
    additional.revision = Revision::new(3).unwrap();
    candidate.plans.push(additional);
    cases.push(("inactive Plan addition", candidate, false, true));
    let mut candidate = baseline.clone();
    candidate.plans[0].state = DeclarationState::Draft;
    cases.push(("inactive state", candidate, false, true));
    let mut candidate = baseline.clone();
    selected_plan_mut(&mut candidate).requirements.reverse();
    cases.push(("nested requirement order", candidate, false, true));
    let mut candidate = baseline.clone();
    candidate.project.as_mut().unwrap().name = support::text("renamed project");
    cases.push(("Project content", candidate, false, true));
    let mut candidate = baseline.clone();
    selected_spec_mut(&mut candidate, "U", 1).goal = support::text("changed active goal");
    cases.push(("active WorkPackageSpec content", candidate, false, true));

    let full = Engine::from_input(baseline).unwrap();
    let current = full.clone().into_current().unwrap();
    for (name, input, selection_changed, history_changed) in cases {
        // Legacy comparison still checks full typed equality independently of
        // the compact fingerprint, while both paths share graph traversal.
        let expected = full.compare(input.clone()).unwrap().impact;
        assert_eq!(expected.selection_changed, selection_changed, "{name}");
        assert_eq!(expected.history_changed, history_changed, "{name}");
        let candidate = Engine::from_input(input).unwrap();
        assert_eq!(full.compare_compiled(&candidate), expected, "{name}");
        let candidate = candidate.into_current().unwrap();
        assert_eq!(current.compare(&candidate), expected, "{name}");
    }
}

#[test]
fn compact_compilation_retains_only_selected_declarations() {
    let input = support::base_input();
    let full = Engine::from_input(input.clone()).unwrap();
    let expected = full.compiled().clone();
    let current = full.into_current().unwrap();
    assert_eq!(current.graph(), &expected.graph);
    assert_eq!(current.active_root(), &expected.active_root);
    assert_eq!(current.selection(), &input.selection);
    assert_eq!(
        current.selected_work_package_specs(),
        expected.selected_work_package_specs
    );
    assert_eq!(
        current.topological_work_packages(),
        expected.topological_work_packages
    );
    assert_eq!(current.frontier(), expected.frontier);
    assert_eq!(current.stats(), &expected.stats);
    assert_eq!(current.project(), input.project.as_ref().unwrap());
    assert_eq!(current.plan(), Some(&input.plans[1]));
    assert_eq!(current.work_package_specs().len(), 3);
    assert!(
        current
            .work_package_specs()
            .iter()
            .all(|spec| spec.revision.get() == 1)
    );

    let mut more_history = input.clone();
    for revision in 3..103 {
        let mut plan = input.plans[0].clone();
        plan.revision = Revision::new(revision).unwrap();
        more_history.plans.push(plan);
        let mut work_package = input.work_package_specs[0].clone();
        work_package.revision = Revision::new(revision).unwrap();
        more_history.work_package_specs.push(work_package);
    }
    let expanded = Engine::from_input(more_history)
        .unwrap()
        .into_current()
        .unwrap();
    assert_eq!(current.graph(), expanded.graph());
    assert_eq!(current.project(), expanded.project());
    assert_eq!(current.plan(), expanded.plan());
    assert_eq!(current.work_package_specs(), expanded.work_package_specs());
    assert_ne!(
        current.history_fingerprint(),
        expanded.history_fingerprint()
    );

    let mut unselected = input;
    unselected.selection.selected_plan = None;
    unselected.selection.work_package_specs.clear();
    let unselected = Engine::from_input(unselected)
        .unwrap()
        .into_current()
        .unwrap();
    assert!(unselected.plan().is_none());
    assert!(unselected.work_package_specs().is_empty());
    assert!(unselected.selected_work_package_specs().is_empty());
    assert_eq!(unselected.project(), current.project());
}

#[test]
fn impact_contract() {
    let baseline = support::base_input();
    let engine = Engine::from_input(baseline.clone()).unwrap();
    let edge_expected = edge_change_keys();

    let mut intent_change = baseline.clone();
    selected_plan_mut(&mut intent_change).execution_dependencies[0].intent =
        support::text("changed intent");
    assert_impact(&engine, intent_change, &edge_expected, false, true);

    let mut remove_edge = baseline.clone();
    selected_plan_mut(&mut remove_edge)
        .execution_dependencies
        .clear();
    assert_impact(&engine, remove_edge.clone(), &edge_expected, false, true);
    let edge_free = Engine::from_input(remove_edge).unwrap();
    let add = edge_free.compare(baseline.clone()).unwrap();
    assert_eq!(add.impact.direct_changed, edge_expected);
    assert_eq!(add.impact.affected, edge_expected);

    let mut spec_change = baseline.clone();
    selected_spec_mut(&mut spec_change, "U", 1).goal = support::text("Deliver U changed");
    let spec_expected = vec![
        ClaimKey::ActiveRoot,
        ClaimKey::WorkPackageDependencyContext {
            work_package_id: support::work_package("D"),
        },
        ClaimKey::WorkPackageOutcome {
            work_package_id: support::work_package("U"),
        },
        ClaimKey::WorkPackageSpecRoot {
            work_package_id: support::work_package("D"),
        },
        ClaimKey::WorkPackageSpecRoot {
            work_package_id: support::work_package("U"),
        },
    ];
    assert_impact(&engine, spec_change, &canonical(spec_expected), false, true);

    let mut identity_switch = baseline.clone();
    let selected = identity_switch
        .selection
        .work_package_specs
        .iter_mut()
        .find(|reference| reference.work_package_id == support::work_package("U"))
        .unwrap();
    selected.revision = Revision::new(2).unwrap();
    let identity = engine.compare(identity_switch).unwrap();
    assert!(identity.impact.direct_changed.is_empty());
    assert!(identity.impact.affected.is_empty());
    assert!(identity.impact.selection_changed);
    assert!(!identity.impact.history_changed);
    assert_eq!(
        identity.impact.old_active_root,
        identity.impact.new_active_root
    );

    let mut history_only = baseline;
    history_only.plans[0].state = DeclarationState::Draft;
    let history = engine.compare(history_only).unwrap();
    assert!(history.impact.direct_changed.is_empty());
    assert!(history.impact.affected.is_empty());
    assert!(!history.impact.selection_changed);
    assert!(history.impact.history_changed);

    for fan_out in [false, true] {
        let compiled = Compiler::compile(support::large_input(1_000, fan_out)).unwrap();
        assert_eq!(compiled.stats.work_packages_indexed, 1_000);
        assert_eq!(compiled.stats.dependency_edges_indexed, 999);
        assert_eq!(compiled.stats.tarjan_node_visits, 1_000);
        assert_eq!(compiled.stats.tarjan_edge_inspections, 999);
        assert_eq!(compiled.stats.topo_node_pops, 1_000);
        assert_eq!(compiled.stats.topo_edge_inspections, 999);
        assert_eq!(compiled.stats.claims_emitted, compiled.graph.nodes.len());
        assert_eq!(
            compiled.stats.claim_dependency_edges_emitted,
            compiled.graph.dependency_edge_count()
        );
    }
}

fn assert_impact(
    engine: &Engine,
    input: keelume_engine::CompilationInput,
    expected: &[ClaimKey],
    selection_changed: bool,
    history_changed: bool,
) {
    let comparison = engine.compare(input).unwrap();
    assert_eq!(comparison.impact.direct_changed, expected);
    assert_eq!(comparison.impact.affected, expected);
    assert_eq!(comparison.impact.selection_changed, selection_changed);
    assert_eq!(comparison.impact.history_changed, history_changed);
    assert_eq!(
        comparison.impact.stats.claim_keys_compared,
        engine
            .compiled()
            .graph
            .nodes
            .keys()
            .chain(comparison.candidate.graph.nodes.keys())
            .collect::<std::collections::BTreeSet<_>>()
            .len()
    );
    assert_eq!(comparison.impact.stats.queue_pops, expected.len());
    assert_eq!(
        comparison.impact.stats.reverse_claims_visited,
        expected.len()
    );
    assert_eq!(
        comparison.impact.stats.old_reverse_edges_examined,
        forward_edge_count(engine.compiled(), expected)
    );
    assert_eq!(
        comparison.impact.stats.new_reverse_edges_examined,
        forward_edge_count(&comparison.candidate, expected)
    );
}

fn forward_edge_count(compiled: &keelume_engine::CompiledProject, visited: &[ClaimKey]) -> usize {
    let visited = visited.iter().collect::<std::collections::BTreeSet<_>>();
    compiled
        .graph
        .nodes
        .values()
        .flat_map(|node| &node.dependencies)
        .filter(|dependency| visited.contains(dependency))
        .count()
}

fn edge_change_keys() -> Vec<ClaimKey> {
    canonical(vec![
        ClaimKey::ActiveRoot,
        ClaimKey::PlanRoot,
        ClaimKey::Dependency {
            upstream_work_package_id: support::work_package("U"),
            downstream_work_package_id: support::work_package("D"),
        },
        ClaimKey::WorkPackageDependencyContext {
            work_package_id: support::work_package("D"),
        },
        ClaimKey::WorkPackageSpecRoot {
            work_package_id: support::work_package("D"),
        },
    ])
}

fn canonical(mut keys: Vec<ClaimKey>) -> Vec<ClaimKey> {
    keys.sort_by_cached_key(ClaimKey::to_canonical_json_v1);
    keys
}

fn selected_plan_mut(input: &mut keelume_engine::CompilationInput) -> &mut PlanRevision {
    input
        .plans
        .iter_mut()
        .find(|plan| plan.revision == Revision::new(1).unwrap())
        .unwrap()
}

fn selected_spec_mut<'a>(
    input: &'a mut keelume_engine::CompilationInput,
    work_package: &str,
    revision: u64,
) -> &'a mut keelume_model::WorkPackageSpecRevision {
    input
        .work_package_specs
        .iter_mut()
        .find(|spec| {
            spec.work_package_id == support::work_package(work_package)
                && spec.revision == Revision::new(revision).unwrap()
        })
        .unwrap()
}
