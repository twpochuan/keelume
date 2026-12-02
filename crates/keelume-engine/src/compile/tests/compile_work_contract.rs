//! Actual compiler entry count; App's separate witness measures I/O and handoff.
#[path = "support.rs"]
mod support;

use super::COMPILE_INVOCATIONS;
use crate::compile::engine::Engine;

#[test]
fn from_input_compiles_once_with_linear_graph_work() {
    let input = support::large_input(1_000, false);
    COMPILE_INVOCATIONS.with(|count| count.set(0));
    let engine = Engine::from_input(input).expect("compile explicit in-memory chain");
    assert_eq!(COMPILE_INVOCATIONS.with(|count| count.get()), 1);
    let stats = &engine.compiled().stats;
    assert_eq!(stats.work_packages_indexed, 1_000);
    assert_eq!(stats.dependency_edges_indexed, 999);
    assert_eq!(stats.tarjan_node_visits, 1_000);
    assert_eq!(stats.tarjan_edge_inspections, 999);
    assert_eq!(stats.topo_node_pops, 1_000);
    assert_eq!(stats.topo_edge_inspections, 999);
}

#[test]
fn checked_and_compact_comparisons_do_not_compile_again() {
    let input = support::base_input();
    let mut changed = input.clone();
    changed.plans[0].goal = support::text("different inactive history");
    COMPILE_INVOCATIONS.with(|count| count.set(0));
    let old = Engine::from_input(input).unwrap();
    let new = Engine::from_input(changed).unwrap();
    assert_eq!(COMPILE_INVOCATIONS.with(|count| count.get()), 2);
    let expected = old.compare_compiled(&new);
    for _ in 0..3 {
        assert_eq!(old.compare_compiled(&new), expected);
    }
    let old = old.into_current().unwrap();
    let new = new.into_current().unwrap();
    for _ in 0..3 {
        assert_eq!(old.compare(&new), expected);
    }
    assert!(expected.history_changed);
    assert_eq!(COMPILE_INVOCATIONS.with(|count| count.get()), 2);
}

#[test]
fn compact_spec_storage_releases_historical_vector_capacity() {
    let mut input = support::base_input();
    let small = Engine::from_input(input.clone())
        .unwrap()
        .into_current()
        .unwrap();
    for revision in 3..103 {
        let mut historical = input.work_package_specs[0].clone();
        historical.revision = keelume_model::Revision::new(revision).unwrap();
        input.work_package_specs.push(historical);
    }
    let grown = Engine::from_input(input).unwrap().into_current().unwrap();
    assert_eq!(grown.work_package_specs, small.work_package_specs);
    assert_eq!(
        grown.work_package_specs.capacity(),
        small.work_package_specs.capacity()
    );
}

#[test]
fn recompile_reuses_only_complete_identical_input() {
    let engine = Engine::from_input(support::base_input()).unwrap();
    let input = engine.compiled().input.clone();
    COMPILE_INVOCATIONS.with(|count| count.set(0));
    let (reused, hit) = engine.clone().recompile(input.clone()).unwrap();
    assert!(hit);
    assert_eq!(reused.compiled(), engine.compiled());
    assert_eq!(COMPILE_INVOCATIONS.with(|count| count.get()), 0);

    let mut variants = Vec::new();
    let mut changed = input.clone();
    changed.project.as_mut().unwrap().name = support::text("changed project");
    variants.push(changed);
    let mut changed = input.clone();
    changed.surveys[0].body = support::text("changed inactive survey");
    variants.push(changed);
    let mut changed = input.clone();
    changed
        .plans
        .iter_mut()
        .find(|plan| plan.state == keelume_model::DeclarationState::Superseded)
        .unwrap()
        .goal = support::text("changed inactive plan");
    variants.push(changed);
    let mut changed = input.clone();
    changed
        .work_package_specs
        .iter_mut()
        .find(|spec| spec.state == keelume_model::DeclarationState::Superseded)
        .unwrap()
        .goal = support::text("changed inactive work_package");
    variants.push(changed);
    let mut changed = input.clone();
    changed.selection.work_package_specs.pop();
    variants.push(changed);
    let mut invalid = input.clone();
    invalid
        .work_package_specs
        .push(input.work_package_specs[0].clone());
    variants.push(invalid);
    for changed in variants {
        let expected = Engine::from_input(changed.clone()).map(|engine| engine.current);
        COMPILE_INVOCATIONS.with(|count| count.set(0));
        let actual = engine.clone().recompile(changed).map(|(engine, hit)| {
            assert!(!hit);
            engine.current
        });
        match (actual, expected) {
            (Ok(actual), Ok(expected)) => assert_eq!(actual, expected),
            (Err(actual), Err(expected)) => {
                assert_eq!(actual.code, expected.code);
                assert_eq!(actual.detail, expected.detail);
            }
            (actual, expected) => panic!("compiler result differs: {actual:?} / {expected:?}"),
        }
        assert_eq!(COMPILE_INVOCATIONS.with(|count| count.get()), 1);
    }
}

#[test]
fn borrowed_declarations_share_only_exact_successful_semantics() {
    use super::{Compiler, DeclarationBatch, SEMANTIC_PROJECTIONS, sha256};
    use keelume_model::{
        artifact::{ArtifactRef, PublishedArtifact},
        canonical::CanonicalJson,
        declaration::DeclarationPayload as Payload,
    };
    let input = Engine::from_input(support::base_input())
        .unwrap()
        .into_input();
    let mut artifacts = input
        .project
        .iter()
        .cloned()
        .map(Payload::Project)
        .chain(input.surveys.iter().cloned().map(Payload::Survey))
        .chain(input.plans.iter().cloned().map(Payload::Plan))
        .chain(
            input
                .work_package_specs
                .iter()
                .cloned()
                .map(Payload::WorkPackageSpec),
        )
        .enumerate()
        .map(|(index, payload)| {
            let bytes = Compiler::semantic_projection(&payload).unwrap();
            let digest = sha256(&bytes);
            PublishedArtifact {
                work_package_candidate_publication: None,
                plan_candidate_publication: None,
                project_init: None,
                reference: ArtifactRef {
                    protocol: keelume_model::NG_PROTOCOL.to_owned(),
                    generation_id: keelume_model::GenerationId::new(format!(
                        "sha256:{}",
                        "1".repeat(64)
                    ))
                    .unwrap(),
                    path: format!("declaration-{index:04}.md"),
                    raw_digest: digest.clone(),
                    content_digest: digest.clone(),
                    semantic_digest: digest,
                },
                payload,
                semantic_json: CanonicalJson::new(bytes).unwrap(),
                markdown_body: String::new(),
            }
        })
        .collect::<Vec<_>>();
    let plain = Engine::from_input(input.clone()).unwrap();
    let expected_inventory = plain.declaration_semantic_inventory().unwrap().into_owned();
    let batch = DeclarationBatch::new(&artifacts).unwrap();
    SEMANTIC_PROJECTIONS.with(|count| count.set(0));
    // Model a consumer visiting only its references before complete compilation.
    for artifact in artifacts.iter().step_by(2) {
        assert_eq!(
            batch.semantic_digest(&artifact.reference.path).unwrap(),
            artifact.reference.semantic_digest
        );
    }
    let prepared = batch.prepare_compilation(input.selection.clone()).unwrap();
    assert_eq!(
        SEMANTIC_PROJECTIONS.with(|count| count.get()),
        artifacts.len()
    );
    let checked = Engine::from_prepared(prepared).unwrap();
    assert_eq!(checked.compiled(), plain.compiled());
    assert_eq!(
        checked.declaration_semantic_inventory().unwrap().as_ref(),
        &expected_inventory
    );
    for artifact in &artifacts {
        batch.semantic_digest(&artifact.reference.path).unwrap();
    }
    assert_eq!(
        SEMANTIC_PROJECTIONS.with(|count| count.get()),
        artifacts.len()
    );
    assert_eq!(
        checked.clone().into_current().unwrap(),
        plain.clone().into_current().unwrap()
    );

    let (same, reused) = checked
        .clone()
        .recompile_prepared(batch.prepare_compilation(input.selection.clone()).unwrap())
        .unwrap();
    assert!(reused);
    assert_eq!(
        same.declaration_semantic_inventory().unwrap().as_ref(),
        &expected_inventory
    );
    drop(batch);
    // Same path and self-reported digests cannot retain proof after payload drift.
    let Payload::Project(project) = &mut artifacts[0].payload else {
        panic!("project first")
    };
    project.name = support::text("changed immutable source");
    let changed = DeclarationBatch::new(&artifacts).unwrap();
    let error = changed
        .semantic_digest(&artifacts[0].reference.path)
        .unwrap_err();
    assert_eq!(
        error.code,
        crate::EngineErrorCode::SemanticProjectionMismatch
    );
    let mut original = input.clone();
    let error = original.append_artifact(artifacts[0].clone()).unwrap_err();
    assert_eq!(
        error.code,
        crate::EngineErrorCode::SemanticProjectionMismatch
    );
    assert_eq!(original, input);
    assert!(
        changed
            .prepare_compilation(input.selection.clone())
            .is_err()
    );
    assert!(DeclarationBatch::new([&artifacts[1], &artifacts[1]]).is_err());
    drop(changed);

    let bytes = Compiler::semantic_projection(&artifacts[0].payload).unwrap();
    artifacts[0].semantic_json = CanonicalJson::new(bytes).unwrap();
    let changed = DeclarationBatch::new(&artifacts).unwrap();
    let (updated, reused) = checked
        .clone()
        .recompile_prepared(
            changed
                .prepare_compilation(input.selection.clone())
                .unwrap(),
        )
        .unwrap();
    assert!(!reused);
    assert_ne!(
        updated.declaration_semantic_inventory().unwrap().as_ref(),
        &expected_inventory
    );
    assert_eq!(
        checked.declaration_semantic_inventory().unwrap().as_ref(),
        &expected_inventory
    );
    // Ordinary mutable-input callers retain their own complete computation.
    let mut changed_input = input;
    changed_input.surveys[0].body = support::text("new inactive survey");
    let expected = changed_input.semantic_inventory().unwrap();
    let (updated, reused) = checked.recompile(changed_input).unwrap();
    assert!(!reused);
    assert_eq!(
        updated.declaration_semantic_inventory().unwrap().as_ref(),
        &expected
    );
}
