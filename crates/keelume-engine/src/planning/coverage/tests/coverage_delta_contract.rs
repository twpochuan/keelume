mod support;

use std::collections::BTreeSet;

use keelume_engine::{CoverageCompiler, CoverageObligationKeyV1};
use keelume_model::DeclarationState;

use support::{
    data::{milestone, requirement_id, text, work_package},
    input,
};

#[test]
fn coverage_delta_contract() {
    let definition = CoverageCompiler::compile(input(DeclarationState::Draft))
        .unwrap()
        .definitions[0]
        .id
        .clone();
    let review_definition = CoverageObligationKeyV1::MilestoneVerificationRequired {
        definition_id: definition,
    };

    let mut changed = input(DeclarationState::Draft);
    changed.candidate.requirements[0].title = text("Prepare changed input");
    assert_delta(
        changed,
        set([
            CoverageObligationKeyV1::ReviewRequirement {
                requirement_id: requirement_id("R-A"),
            },
            CoverageObligationKeyV1::ReviewWorkPackageBasis {
                work_package_id: work_package("A"),
            },
            CoverageObligationKeyV1::ReviewMilestone {
                milestone_id: milestone("M1"),
            },
            review_definition.clone(),
        ]),
    );

    let mut changed = input(DeclarationState::Draft);
    changed.candidate.execution_dependencies[0].intent = text("prepare changed");
    assert_delta(
        changed,
        set([
            CoverageObligationKeyV1::ReviewDependency {
                upstream_work_package_id: work_package("A"),
                downstream_work_package_id: work_package("I"),
            },
            CoverageObligationKeyV1::ReviewWorkPackageBasis {
                work_package_id: work_package("I"),
            },
            CoverageObligationKeyV1::ReviewMilestone {
                milestone_id: milestone("M1"),
            },
            CoverageObligationKeyV1::IntegrationOutcomeRequired {
                work_package_id: work_package("I"),
            },
            review_definition.clone(),
        ]),
    );

    let mut changed = input(DeclarationState::Draft);
    changed.candidate.execution_dependencies[1].intent = text("deliver changed");
    assert_delta(
        changed,
        set([
            CoverageObligationKeyV1::ReviewDependency {
                upstream_work_package_id: work_package("I"),
                downstream_work_package_id: work_package("D"),
            },
            CoverageObligationKeyV1::ReviewWorkPackageBasis {
                work_package_id: work_package("I"),
            },
            CoverageObligationKeyV1::ReviewMilestone {
                milestone_id: milestone("M1"),
            },
            CoverageObligationKeyV1::IntegrationOutcomeRequired {
                work_package_id: work_package("I"),
            },
            review_definition,
        ]),
    );

    let mut changed = input(DeclarationState::Draft);
    changed.candidate.selected_frontier = vec![work_package("A"), work_package("I")];
    assert_delta(
        changed,
        set([
            CoverageObligationKeyV1::ReviewFrontierWorkPackage {
                work_package_id: work_package("A"),
            },
            CoverageObligationKeyV1::WorkPackageSpecRequired {
                work_package_id: work_package("A"),
            },
        ]),
    );

    let mut reordered = input(DeclarationState::Draft);
    reordered.candidate.execution_dependencies.reverse();
    reordered.candidate.milestones[0]
        .exit_conditions
        .push(text("Binary runs"));
    let old = reordered.clone();
    reordered.candidate.milestones[0].exit_conditions.reverse();
    let comparison = CoverageCompiler::compare(old, reordered).unwrap();
    assert!(comparison.direct_changed.is_empty());
    assert!(comparison.affected.is_empty());
}

fn assert_delta(new: keelume_engine::CoverageInputV1, expected: BTreeSet<CoverageObligationKeyV1>) {
    let comparison = CoverageCompiler::compare(input(DeclarationState::Draft), new).unwrap();
    assert_eq!(
        comparison
            .direct_changed
            .into_iter()
            .collect::<BTreeSet<_>>(),
        expected
    );
    assert_eq!(
        comparison.affected.into_iter().collect::<BTreeSet<_>>(),
        expected
    );
}

fn set<const N: usize>(items: [CoverageObligationKeyV1; N]) -> BTreeSet<CoverageObligationKeyV1> {
    items.into_iter().collect()
}

#[test]
fn coverage_work_probe_observes_real_producers_and_distinct_roots() {
    use keelume_engine::planning::coverage::{CoverageWorkCounts, CoverageWorkProbe};
    let input = keelume_engine::CoverageInputV1 {
        project: support::data::project(),
        candidate: support::data::with_responsibilities(support::data::corpus(
            DeclarationState::Draft,
        )),
    };
    let probe = CoverageWorkProbe::start().expect("one same-thread probe");
    assert!(CoverageWorkProbe::start().is_none());
    let first = CoverageCompiler::commitment_sources(input.clone()).unwrap();
    assert_eq!(
        probe.snapshot().totals,
        CoverageWorkCounts {
            compile_started: 1,
            compile_completed: 1,
            proof_started: 1,
            proof_completed: 1,
            endpoint_started: 1,
            endpoint_completed: 1,
        }
    );
    let mut changed = input.clone();
    changed.candidate.goal = text("Ship a different complete CLI");
    let second = CoverageCompiler::commitment_sources(changed.clone()).unwrap();
    assert_ne!(first.root(), second.root());
    let endpoints = probe.snapshot();
    assert_eq!(
        endpoints.inputs.len(),
        1,
        "same labels do not erase distinct output roots"
    );
    assert_eq!(endpoints.inputs[0].coverage_roots.len(), 2);
    assert_eq!(endpoints.inputs[0].endpoint_roots.len(), 2);
    CoverageCompiler::compare(input.clone(), changed).unwrap();
    let compared = probe.snapshot();
    assert_eq!(
        compared.totals.compile_started,
        endpoints.totals.compile_started
    );
    assert_eq!(
        compared.totals.compile_completed,
        endpoints.totals.compile_completed
    );
    assert_eq!(
        compared.totals.endpoint_started,
        endpoints.totals.endpoint_started
    );
    assert_eq!(
        compared.totals.endpoint_completed,
        endpoints.totals.endpoint_completed
    );
    assert_eq!(
        compared.totals.proof_started,
        endpoints.totals.proof_started + 2
    );
    assert_eq!(
        compared.totals.proof_completed,
        endpoints.totals.proof_completed + 2
    );
    let mut invalid = input;
    invalid.project.id = keelume_model::ProjectId::new("OTHER").unwrap();
    assert!(CoverageCompiler::compile(invalid).is_err());
    let failed = probe.snapshot();
    assert_eq!(
        failed.totals.compile_started,
        compared.totals.compile_started + 1
    );
    assert_eq!(
        failed.totals.compile_completed,
        compared.totals.compile_completed
    );
    assert_eq!(failed.totals.proof_started, compared.totals.proof_started);
    assert_eq!(
        failed.totals.endpoint_started,
        compared.totals.endpoint_started
    );
    assert!(!failed.overflowed);
    drop(probe);
    let next = CoverageWorkProbe::start().expect("Drop releases only this observation");
    assert_eq!(next.snapshot().totals, CoverageWorkCounts::default());
    assert!(next.snapshot().inputs.is_empty());
}

#[test]
fn responsibility_v2_relations_change_semantic_sources_and_existing_review_basis() {
    use serde_json::{Value, json};
    let mut before = json!(support::data::with_responsibilities(support::data::corpus(
        DeclarationState::Draft
    )));
    before["responsibility_contract"]["version"] = json!(2);
    before["responsibility_contract"]["guarantee_uses"] = json!([]);
    before["responsibility_contract"]["source_document_roles"] = json!([]);
    let mut after = before.clone();
    after["responsibility_contract"]["guarantee_uses"] = json!([{
        "consumer_work_package_id":"A","consumer_definition":"goal","provider_work_package_id":"A","provider_definition":"remaining",
        "source_refs":[{"kind":"requirement","requirement_id":"R-A"}]}]);
    let input = |value: &Value| keelume_engine::CoverageInputV1 {
        project: support::data::project(),
        candidate: keelume_model::PlanRevision::from_json_v1(
            &keelume_model::canonicalize_json_value_v1(value).unwrap(),
        )
        .unwrap(),
    };
    let a = CoverageCompiler::compile(input(&before)).unwrap();
    let b = CoverageCompiler::compile(input(&after)).unwrap();
    assert_ne!(a.plan_semantic_digest, b.plan_semantic_digest);
    let old = a.responsibility_definitions.as_ref().unwrap();
    let new = b.responsibility_definitions.as_ref().unwrap();
    for definition in old {
        let other = new.iter().find(|row| row.id == definition.id).unwrap();
        assert_ne!(
            definition.root, other.root,
            "both existing definition review bases include the declared relation"
        );
    }
    let old_sources = CoverageCompiler::commitment_sources(input(&before)).unwrap();
    let new_sources = CoverageCompiler::commitment_sources(input(&after)).unwrap();
    let added = new_sources
        .sources()
        .iter()
        .filter(|row| !old_sources.sources().iter().any(|old| old.id == row.id))
        .collect::<Vec<_>>();
    assert_eq!(added.len(), 1);
    assert_eq!(added[0].key["kind"], "guarantee_use");
    assert_eq!(
        added[0].content["sources"][0]["content"],
        after["requirements"][0]
    );
    let keys =
        CoverageCompiler::commitment_review_obligations(input(&after), &[added[0].id.clone()])
            .unwrap();
    assert_eq!(keys.len(), 2);
    assert!(
        keys.iter()
            .all(|key| matches!(key, CoverageObligationKeyV1::ResponsibilityRequired { .. }))
    );
    let changed = CoverageCompiler::compare(input(&before), input(&after)).unwrap();
    assert!(keys.iter().all(|key| changed.direct_changed.contains(key)));
    let document = json!({"kind":"other","locator":"fixture://purpose","observed_digest":format!("sha256:{}","b".repeat(64))});
    let mut normative = after.clone();
    normative["sources"] = json!([document]);
    normative["responsibility_contract"]["source_document_roles"] = json!([{"source":document,"purpose":"normative","source_refs":[{"kind":"requirement","requirement_id":"R-A"}]}]);
    let sources = CoverageCompiler::commitment_sources(input(&normative)).unwrap();
    let purpose = sources
        .sources()
        .iter()
        .find(|row| row.key["kind"] == "source_purpose")
        .unwrap();
    assert_eq!(purpose.content["declaration"]["source"], document);
    let keys =
        CoverageCompiler::commitment_review_obligations(input(&normative), &[purpose.id.clone()])
            .unwrap();
    assert_eq!(keys.len(), 2);
    assert_ne!(
        b.plan_semantic_digest,
        CoverageCompiler::compile(input(&normative))
            .unwrap()
            .plan_semantic_digest
    );
}
