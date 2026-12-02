use std::fmt::Write;

use keelume_model::{Sha256Digest, canonicalize_json_value_v1};
use serde::Serialize;
use serde_json::json;

use crate::{
    compile::graph::{ClaimKey, CompiledProject, sha256},
    error::{EngineError, model_error},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProjectionKind {
    ActiveSummary,
    CommitmentGraph,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GeneratedProjection {
    pub kind: ProjectionKind,
    pub source_digest: Sha256Digest,
    pub active_root: Sha256Digest,
    pub media_type: String,
    pub bytes: Vec<u8>,
}

pub(crate) fn generate(
    compiled: &CompiledProject,
    kind: ProjectionKind,
) -> Result<GeneratedProjection, EngineError> {
    let mut selected_specs = compiled.selected_work_package_specs.clone();
    selected_specs.sort_by(|left, right| {
        (&left.work_package_id, left.revision).cmp(&(&right.work_package_id, right.revision))
    });
    let source_bytes = canonicalize_json_value_v1(&json!({
        "active_root": compiled.active_root,
        "algorithm": "keelume-projection-source-v1",
        "selected_plan": compiled.selected_plan,
        "selected_work_package_specs": selected_specs,
    }))
    .map_err(model_error)?;
    let source_digest = sha256(&source_bytes);
    let mut markdown = active_summary(compiled, &source_digest)?;
    if kind == ProjectionKind::CommitmentGraph {
        markdown.push_str("\n## Claims\n\n");
        for key in compiled.graph.keys_in_canonical_order() {
            let node = compiled.graph.node(&key).expect("known graph key");
            writeln!(
                markdown,
                "- `{}` — `{}`",
                String::from_utf8(key.to_canonical_json_v1()).expect("canonical JSON is UTF-8"),
                node.root.as_str()
            )
            .expect("writing into String cannot fail");
            if node.dependencies.is_empty() {
                markdown.push_str("  - Dependencies: None\n");
            } else {
                for dependency in &node.dependencies {
                    let dependency_node = compiled
                        .graph
                        .node(dependency)
                        .expect("validated dependency");
                    writeln!(
                        markdown,
                        "  - `{}` — `{}`",
                        String::from_utf8(dependency.to_canonical_json_v1())
                            .expect("canonical JSON is UTF-8"),
                        dependency_node.root.as_str()
                    )
                    .expect("writing into String cannot fail");
                }
            }
        }
    }
    Ok(GeneratedProjection {
        kind,
        source_digest,
        active_root: compiled.active_root.clone(),
        media_type: "text/markdown; charset=utf-8".to_owned(),
        bytes: markdown.into_bytes(),
    })
}

fn active_summary(
    compiled: &CompiledProject,
    source_digest: &Sha256Digest,
) -> Result<String, EngineError> {
    let project = compiled
        .input
        .project
        .as_ref()
        .expect("compiled Project exists");
    let mut output = String::from("<!-- generated: non-authoritative -->\n# Active Summary\n\n");
    writeln!(output, "- Project: `{}`", project.id.as_str())
        .expect("writing into String cannot fail");
    writeln!(
        output,
        "- Projection source digest: `{}`",
        source_digest.as_str()
    )
    .expect("writing into String cannot fail");
    writeln!(output, "- Active root: `{}`", compiled.active_root.as_str())
        .expect("writing into String cannot fail");

    output.push_str("\n## Selected Plan\n\n");
    if let Some(reference) = &compiled.selected_plan {
        let root = &compiled
            .graph
            .node(&ClaimKey::PlanRoot)
            .expect("selected Plan root")
            .root;
        writeln!(
            output,
            "- `{}@{}` — `{}`",
            reference.plan_id.as_str(),
            reference.revision.get(),
            root.as_str()
        )
        .expect("writing into String cannot fail");
    } else {
        output.push_str("- None\n");
    }

    output.push_str("\n## Frontier\n\n");
    if compiled.frontier.is_empty() {
        output.push_str("- None\n");
    } else {
        for work_package in &compiled.frontier {
            writeln!(output, "- `{}`", work_package.as_str())
                .expect("writing into String cannot fail");
        }
    }

    let selected_plan = compiled.selected_plan.as_ref().and_then(|reference| {
        compiled
            .input
            .plans
            .iter()
            .find(|plan| plan.id == reference.plan_id && plan.revision == reference.revision)
    });
    output.push_str("\n## Requirements\n\n");
    if let Some(plan) = selected_plan {
        if plan.requirements.is_empty() {
            output.push_str("- None\n");
        } else {
            let mut requirements = plan.requirements.iter().collect::<Vec<_>>();
            requirements.sort_by_key(|item| &item.id);
            for requirement in requirements {
                writeln!(
                    output,
                    "- `{}` — {} (owner `{}`)",
                    requirement.id.as_str(),
                    requirement.title.as_str(),
                    requirement.owner_work_package_id.as_str()
                )
                .expect("writing into String cannot fail");
            }
        }
    } else {
        output.push_str("- None\n");
    }

    output.push_str("\n## Milestones\n\n");
    if let Some(plan) = selected_plan {
        if plan.milestones.is_empty() {
            output.push_str("- None\n");
        } else {
            for milestone in &plan.milestones {
                writeln!(
                    output,
                    "- `{}` — {}",
                    milestone.id.as_str(),
                    milestone.outcome.as_str()
                )
                .expect("writing into String cannot fail");
                output.push_str("  - Exit conditions: ");
                if milestone.exit_conditions.is_empty() {
                    output.push_str("None\n");
                } else {
                    let mut values = milestone
                        .exit_conditions
                        .iter()
                        .map(|value| value.as_str())
                        .collect::<Vec<_>>();
                    values.sort_unstable();
                    writeln!(output, "{}", values.join("; "))
                        .expect("writing into String cannot fail");
                }
                output.push_str("  - WorkPackages: ");
                if milestone.work_package_ids.is_empty() {
                    output.push_str("None\n");
                } else {
                    let mut work_packages = milestone
                        .work_package_ids
                        .iter()
                        .map(|work_package| work_package.as_str())
                        .collect::<Vec<_>>();
                    work_packages.sort_unstable();
                    writeln!(output, "{}", work_packages.join(", "))
                        .expect("writing into String cannot fail");
                }
            }
        }
    } else {
        output.push_str("- None\n");
    }

    output.push_str("\n## Selected WorkPackage Specs\n\n");
    if compiled.selected_work_package_specs.is_empty() {
        output.push_str("- None\n");
    } else {
        for reference in &compiled.selected_work_package_specs {
            let spec = compiled
                .input
                .work_package_specs
                .iter()
                .find(|spec| {
                    spec.work_package_id == reference.work_package_id
                        && spec.revision == reference.revision
                })
                .expect("selected WorkPackageSpec exists");
            let root = &compiled
                .graph
                .node(&ClaimKey::WorkPackageSpecRoot {
                    work_package_id: reference.work_package_id.clone(),
                })
                .expect("selected WorkPackageSpec root")
                .root;
            writeln!(
                output,
                "- `{}@{}` — `{}` — {}",
                reference.work_package_id.as_str(),
                reference.revision.get(),
                root.as_str(),
                spec.goal.as_str()
            )
            .expect("writing into String cannot fail");
        }
    }
    Ok(output)
}
