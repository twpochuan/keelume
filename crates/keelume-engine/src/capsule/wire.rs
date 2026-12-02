use keelume_model::{PlanRef, Sha256Digest, WorkPackageSpecRef, canonicalize_json_value_v1};
use serde::Deserialize;
use serde_json::Value;

use super::{
    CapsuleErrorCodeV1, CapsuleErrorV1, CapsuleSectionKeyV1, ExecutionObjectKeyV1, SectionQueryV1,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireSectionReference {
    mode: String,
    query: WireSectionQuery,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireSectionQuery {
    plan_ref: Value,
    section: String,
    section_root: String,
    #[serde(deserialize_with = "required_option")]
    work_package_spec_ref: Option<Value>,
}

fn required_option<'de, D>(deserializer: D) -> Result<Option<Value>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<Value>::deserialize(deserializer)
}

pub(super) fn decode_section_reference(bytes: &[u8]) -> Result<SectionQueryV1, CapsuleErrorV1> {
    let wire = serde_json::from_slice::<WireSectionReference>(bytes)
        .map_err(|_| invalid_reference(None))?;
    if wire.mode != "reference" {
        return Err(invalid_reference(None));
    }
    let section = decode_section(&wire.query.section)?;
    let plan_ref = decode_plan_ref(&wire.query.plan_ref, section)?;
    let work_package_spec_ref = wire
        .query
        .work_package_spec_ref
        .as_ref()
        .map(|value| decode_work_package_spec_ref(value, section))
        .transpose()?;
    let plan_section = matches!(
        section,
        CapsuleSectionKeyV1::PlanGoal | CapsuleSectionKeyV1::PlanNonGoals
    );
    if plan_section == work_package_spec_ref.is_some() {
        return Err(invalid_reference(Some(section)));
    }
    let section_root =
        Sha256Digest::new(wire.query.section_root).map_err(|_| invalid_reference(Some(section)))?;
    Ok(SectionQueryV1 {
        plan_ref,
        section,
        section_root,
        work_package_spec_ref,
    })
}

fn decode_plan_ref(value: &Value, section: CapsuleSectionKeyV1) -> Result<PlanRef, CapsuleErrorV1> {
    let bytes = canonicalize_json_value_v1(value).map_err(|_| invalid_reference(Some(section)))?;
    PlanRef::from_json_v1(&bytes).map_err(|_| invalid_reference(Some(section)))
}

fn decode_work_package_spec_ref(
    value: &Value,
    section: CapsuleSectionKeyV1,
) -> Result<WorkPackageSpecRef, CapsuleErrorV1> {
    let bytes = canonicalize_json_value_v1(value).map_err(|_| invalid_reference(Some(section)))?;
    WorkPackageSpecRef::from_json_v1(&bytes).map_err(|_| invalid_reference(Some(section)))
}

fn decode_section(value: &str) -> Result<CapsuleSectionKeyV1, CapsuleErrorV1> {
    match value {
        "plan_goal" => Ok(CapsuleSectionKeyV1::PlanGoal),
        "plan_non_goals" => Ok(CapsuleSectionKeyV1::PlanNonGoals),
        "work_package_outcome" => Ok(CapsuleSectionKeyV1::WorkPackageOutcome),
        "work_package_in_scope" => Ok(CapsuleSectionKeyV1::WorkPackageInScope),
        "work_package_out_of_scope" => Ok(CapsuleSectionKeyV1::WorkPackageOutOfScope),
        "acceptance" => Ok(CapsuleSectionKeyV1::Acceptance),
        "stop_conditions" => Ok(CapsuleSectionKeyV1::StopConditions),
        "allowed_paths" => Ok(CapsuleSectionKeyV1::AllowedPaths),
        "workset_policy" => Ok(CapsuleSectionKeyV1::WorksetPolicy),
        _ => Err(invalid_reference(None)),
    }
}

fn invalid_reference(section: Option<CapsuleSectionKeyV1>) -> CapsuleErrorV1 {
    CapsuleErrorV1::local(
        CapsuleErrorCodeV1::InvalidSectionReference,
        Some(ExecutionObjectKeyV1::Section { section }),
    )
}
