use crate::{CliError, CommandLine, output, request};
use keelume_app::materials::{MaterialsDiscardRequestV1, MaterialsWriteRequestV1};
use serde_json::Value;

pub fn dispatch(command: &CommandLine) -> Result<Value, CliError> {
    if command.action == "permission" {
        let roots = super::project::application_roots(command)?;
        let bytes = request::read_bytes(command.request.as_ref())?;
        return output::value(keelume_app::project::material_permission(roots, &bytes)?);
    }
    if command.action == "work-prepare" {
        let roots = super::project::application_roots(command)?;
        let bytes = request::read_bytes(command.request.as_ref())?;
        return output::value(keelume_app::project::prepare_local_rework(roots, &bytes)?);
    }
    if command.options.project_root.is_some() || command.options.implementation_root.is_some() {
        if matches!(command.action.as_str(), "write" | "inspect") {
            let bytes = request::read_bytes(command.request.as_ref())?;
            if serde_json::from_slice::<Value>(&bytes)
                .is_ok_and(|value| value["schema_version"] == 8)
            {
                let roots = super::project::application_roots(command)?;
                return output::value(keelume_app::project::publish_local_rework(
                    roots,
                    &bytes,
                    command.action == "inspect",
                )?);
            }
        }
        if command.action == "read" {
            let bytes = request::read_bytes(command.request.as_ref())?;
            if serde_json::from_slice::<Value>(&bytes).is_ok_and(|v| v["schema_version"] == 2) {
                let roots = super::project::application_roots(command)?;
                return output::value(keelume_app::project::read_material(roots, &bytes)?);
            }
            if serde_json::from_slice::<Value>(&bytes)
                .is_ok_and(|value| value["schema_version"] == 3)
            {
                let roots = super::project::application_roots(command)?;
                let intent = keelume_app::materials::recipient_read_intent(&bytes)?;
                let pending = || {
                    CliError::cli(
                        "disclosure_pending",
                        "the current private Project and confirmed recipient selection must match",
                    )
                };
                let result =
                    keelume_app::project::privacy(roots, &intent).map_err(|_| pending())?;
                if result.as_json()["kind"] != "recipient_excerpt" {
                    return Err(pending());
                }
                return output::value(result);
            }
        }
        return Err(CliError::cli(
            "unexpected_root",
            "use the Project and implementation roots with the matching ordinary material request",
        ));
    }
    let bytes = request::read_bytes(command.request.as_ref())?;
    let result = match command.action.as_str() {
        "read" => keelume_app::materials::read_from_json(&bytes),
        "write" => {
            return Err(CliError::cli(
                "materials_project_required",
                "publish new materials with the Project's prepared request and roots; recover an earlier publication with its original compatible installation",
            ));
        }
        "inspect" => keelume_app::materials::inspect(MaterialsWriteRequestV1::from_json(&bytes)?),
        "discard" => {
            keelume_app::materials::discard(MaterialsDiscardRequestV1::from_json_v1(&bytes)?)
        }
        _ => unreachable!("dispatch validated the materials action"),
    }?;
    output::value(result)
}
