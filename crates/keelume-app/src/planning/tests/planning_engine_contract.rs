use crate::test_support::planning as support;

use keelume_engine::{ActiveSelection, CompilationInput, Compiler, Engine};
use keelume_model::declaration::DeclarationPayload;
use keelume_model::{DeclarationState, ModelSchemaVersion, PlanRef, Project};

#[test]
fn source_ref_only_revision_has_zero_semantic_impact() {
    let project = Project {
        schema_version: ModelSchemaVersion::V1,
        id: support::project_id(),
        name: support::text("Planning fixture"),
    };
    let old = support::plan(
        "SOURCE",
        1,
        DeclarationState::Approved,
        "Same",
        Some(support::source("thread:old", Some('1'))),
        Some("TS"),
    );
    let new = support::plan(
        "SOURCE",
        2,
        DeclarationState::Approved,
        "Same",
        Some(support::source("thread:new", Some('2'))),
        Some("TS"),
    );
    assert_eq!(
        Compiler::semantic_projection(&DeclarationPayload::Plan(old.clone())).unwrap(),
        Compiler::semantic_projection(&DeclarationPayload::Plan(new.clone())).unwrap()
    );
    let engine = Engine::from_input(CompilationInput {
        project: Some(project.clone()),
        surveys: vec![],
        plans: vec![old.clone(), new.clone()],
        work_package_specs: vec![],
        selection: ActiveSelection {
            selected_plan: Some(PlanRef {
                plan_id: old.id.clone(),
                revision: old.revision,
            }),
            work_package_specs: vec![],
        },
    })
    .unwrap();
    let comparison = engine
        .compare(CompilationInput {
            project: Some(project),
            surveys: vec![],
            plans: vec![old, new.clone()],
            work_package_specs: vec![],
            selection: ActiveSelection {
                selected_plan: Some(PlanRef {
                    plan_id: new.id,
                    revision: new.revision,
                }),
                work_package_specs: vec![],
            },
        })
        .unwrap();
    assert!(comparison.impact.direct_changed.is_empty());
    assert!(comparison.impact.affected.is_empty());
    assert!(comparison.impact.selection_changed);
}
