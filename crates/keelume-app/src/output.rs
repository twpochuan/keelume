//! Stable JSON response encoding at the Application/consumer boundary.
use crate::error::AppError;
use serde_json::Value;

pub fn response_line_v1(value: &Value) -> Result<String, AppError> {
    // Native accounting is a non-authoritative observation, not a governance
    // digest preimage. Preserve its finite JSON decimals through presentation;
    // every other response retains the canonical V1 number restrictions.
    let bytes = if named_observation_response_v1(value) {
        serde_json::to_vec(value).map_err(|_| {
            AppError::cli("output_encoding", "native observation JSON encoding failed")
        })?
    } else {
        keelume_model::canonicalize_json_value_v1(value)?
    };
    String::from_utf8(bytes)
        .map_err(|error| AppError::cli("output_encoding", error.to_string()))
        .map(|mut text| {
            text.push('\n');
            text
        })
}

// Presentation shape only, shared with saved-display source selection. It
// does not authenticate the envelope or confer authority on its contents.
fn named_observation_response_v1(value: &Value) -> bool {
    let group = value["command"]["group"].as_str();
    matches!(group, Some("codex" | "claude"))
        && value["command"]["action"] == "observe"
        && value["schema_version"] == 1
        && value["ok"] == true
        && value["data"]["protocol"] == keelume_model::NG_PROTOCOL
        && matches!(
            (
                value["data"]["kind"].as_str(),
                value["data"]["schema_version"].as_u64()
            ),
            (Some("native_observation"), Some(1)) | (Some("herdr_observation"), Some(1 | 2))
        )
        && value["data"]["host"].as_str() == group
        && value["data"]["reports"].is_array()
        && value["data"]["authority"] == false
        && value["data"]["authentication"] == false
        && value["data"]["write_authorized"] == false
        && value["data"]["canonical_receipt"] == false
        && value["data"]["pass"] == false
        && value["data"]["executed"] == false
}

/// Display intent for one string in a caller-retained public JSON response.
/// This type contains no project selector or owner authority input.
pub struct SavedObservationDisplayRequestV1 {
    observation_file: String,
    pointer: String,
    max_utf8_bytes: usize,
    continuation: Option<SavedObservationContinuationV1>,
}

#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct SavedObservationContinuationV1 {
    observation_file: String,
    observation_sha256: String,
    observation_byte_length: u64,
    pointer: String,
    next_utf8_byte: u64,
}

impl SavedObservationDisplayRequestV1 {
    pub fn from_json_v1(bytes: &[u8]) -> Result<Self, AppError> {
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Input {
            protocol: String,
            schema_version: u64,
            observation_file: String,
            pointer: String,
            max_utf8_bytes: u64,
            continuation: Value,
        }
        let value = keelume_model::canonical::parse_json_strict(bytes)?;
        if value.get("continuation").is_none() {
            return Err(AppError::cli(
                "invalid_request",
                "continuation must be explicit null or the returned object",
            ));
        }
        let input: Input = serde_json::from_value(value)
            .map_err(|error| AppError::cli("invalid_request", error.to_string()))?;
        let max_utf8_bytes = usize::try_from(input.max_utf8_bytes)
            .map_err(|_| AppError::cli("invalid_request", "page size cannot be represented"))?;
        if input.protocol != keelume_model::NG_PROTOCOL
            || input.schema_version != 1
            || !std::path::Path::new(&input.observation_file).is_absolute()
            || max_utf8_bytes < 4
            || !keelume_model::JsonPointer::is_valid(&input.pointer)
        {
            return Err(AppError::cli(
                "invalid_request",
                "display requires keelume/1 schema 1, an absolute observation_file, an exact JSON pointer and max_utf8_bytes >= 4",
            ));
        }
        let continuation = if input.continuation.is_null() {
            None
        } else {
            let cursor: SavedObservationContinuationV1 = serde_json::from_value(input.continuation)
                .map_err(|error| AppError::cli("invalid_request", error.to_string()))?;
            keelume_model::Sha256Digest::new(cursor.observation_sha256.clone())?;
            Some(cursor)
        };
        Ok(Self {
            observation_file: input.observation_file,
            pointer: input.pointer,
            max_utf8_bytes,
            continuation,
        })
    }

    pub fn observation_file(&self) -> &str {
        &self.observation_file
    }
}

/// Pure presentation of the supplied bytes. No authority decoding, source
/// acquisition, live clock, filesystem access or admission happens here.
pub fn display_observation_v1(
    request: SavedObservationDisplayRequestV1,
    original: &[u8],
) -> Result<crate::AppOutput, AppError> {
    use serde_json::json;
    use sha2::{Digest, Sha256};
    let observation_sha256 = format!("sha256:{:x}", Sha256::digest(original));
    let observation_byte_length = original.len() as u64;
    if request.continuation.as_ref().is_some_and(|cursor| {
        cursor.observation_file != request.observation_file
            || cursor.observation_sha256 != observation_sha256
            || cursor.observation_byte_length != observation_byte_length
            || cursor.pointer != request.pointer
    }) {
        return Err(AppError::cli(
            "observation_source_changed",
            "the continuation names different saved bytes, file or pointer; explicitly start a new reading",
        ));
    }
    let observation = keelume_model::canonical::parse_json_strict(original)?;
    let group = observation["command"]["group"].as_str();
    let action = observation["command"]["action"].as_str();
    let native_observation = named_observation_response_v1(&observation);
    if observation["schema_version"] != 1
        || observation["ok"] != true
        || !observation["data"].is_object()
        || !(native_observation
            || matches!(
                (group, action),
                (
                    Some("context"),
                    Some("capsule" | "section" | "execution-handoff" | "review-handoff")
                ) | (Some("workspace" | "materials"), Some("read"))
            ))
    {
        return Err(AppError::cli(
            "unsupported_saved_observation",
            "display accepts a saved successful context, workspace-read, materials-read or named native/Herdr-observe JSON response; raw native captures are not accepted and origin is not authenticated",
        ));
    }
    let text = observation
        .pointer(&request.pointer)
        .and_then(Value::as_str)
        .ok_or_else(|| {
            AppError::cli(
                "invalid_display_reference",
                "the exact pointer must identify an existing string in the saved response",
            )
        })?;
    let start = request
        .continuation
        .as_ref()
        .map(|cursor| usize::try_from(cursor.next_utf8_byte))
        .transpose()
        .map_err(|_| {
            AppError::cli(
                "invalid_display_continuation",
                "byte position cannot be represented",
            )
        })?
        .unwrap_or(0);
    if !text.is_char_boundary(start)
        || (request.continuation.is_some() && (start == 0 || start >= text.len()))
    {
        return Err(AppError::cli(
            "invalid_display_continuation",
            "continuation must name an interior UTF-8 boundary of the same string",
        ));
    }
    let mut end = start.saturating_add(request.max_utf8_bytes).min(text.len());
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    let complete = end == text.len();
    let next_request = (!complete).then(|| {
        json!({
            "protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
            "observation_file":request.observation_file,"pointer":request.pointer,
            "max_utf8_bytes":request.max_utf8_bytes,
            "continuation":SavedObservationContinuationV1 {
                observation_file:request.observation_file.clone(),
                observation_sha256:observation_sha256.clone(),
                observation_byte_length,pointer:request.pointer.clone(),next_utf8_byte:end as u64,
            }
        })
    });
    Ok(crate::AppOutput::new(json!({
        "protocol":keelume_model::NG_PROTOCOL,"schema_version":1,
        "kind":"saved_observation_text_page","reading":"saved_observation",
        "reference_base":"saved_cli_response","observation_file":request.observation_file,
        "observation_sha256":observation_sha256,"observation_byte_length":observation_byte_length,
        "command":observation["command"],"pointer":request.pointer,"source_utf8_bytes":text.len(),
        "text":&text[start..end],"complete":complete,"next_request":next_request,
        "authority":false,"write_authorized":false,"currentness":"not_observed"
    })))
}

#[cfg(test)]
#[test]
fn native_fractional_output_preserves_values_without_relaxing_canonical_encoding() {
    use serde_json::json;
    let response = json!({"schema_version":1,"ok":true,
        "command":{"group":"claude","action":"observe"},
        "data":{"protocol":"keelume/1","schema_version":1,"kind":"native_observation",
            "host":"claude","reports":[],"authority":false,"authentication":false,
            "write_authorized":false,"canonical_receipt":false,"pass":false,"executed":false,
            "accounting":[{"total_cost_usd":13.772441000000006,"model_cost_usd":0.00125}]}});
    let line = response_line_v1(&response).unwrap();
    assert!(line.ends_with('\n'));
    assert_eq!(serde_json::from_str::<Value>(&line).unwrap(), response);
    // The same value remains inadmissible to the canonical model encoder.
    let error = keelume_model::canonicalize_json_value_v1(&response).unwrap_err();
    assert_eq!(error.code.as_str(), "unsupported_number");

    let mut failed = response.clone();
    failed["ok"] = json!(false);
    assert_eq!(
        response_line_v1(&failed).unwrap_err().code(),
        "unsupported_number"
    );
    let mut authority = response.clone();
    authority["data"]["authority"] = json!(true);
    assert_eq!(
        response_line_v1(&authority).unwrap_err().code(),
        "unsupported_number"
    );
    let mut other_route = response;
    other_route["command"] = json!({"group":"status","action":"project"});
    assert_eq!(
        response_line_v1(&other_route).unwrap_err().code(),
        "unsupported_number"
    );
}

#[cfg(test)]
#[test]
fn saved_named_observations_keep_historical_reading_and_current_core_response() {
    use serde_json::json;
    for (kind, version) in [
        ("native_observation", 1),
        ("herdr_observation", 1),
        ("herdr_observation", 2),
    ] {
        let envelope = json!({"schema_version":1,"ok":true,"command":{"group":"codex","action":"observe"},
            "data":{"protocol":"keelume/1","schema_version":version,"kind":kind,"host":"codex","reports":[],
                "authority":false,"authentication":false,"write_authorized":false,"canonical_receipt":false,"pass":false,"executed":false,
                "text":"Complete original🙂\n"}});
        let bytes = response_line_v1(&envelope).unwrap().into_bytes();
        let request=SavedObservationDisplayRequestV1::from_json_v1(&serde_json::to_vec(&json!({
            "protocol":"keelume/1","schema_version":1,"observation_file":"/original/saved-response.json",
            "pointer":"/data/text","max_utf8_bytes":1000,"continuation":null})).unwrap()).unwrap();
        let result = display_observation_v1(request, &bytes).unwrap();
        assert_eq!(result.as_json()["text"], "Complete original🙂\n");
        assert_eq!(result.as_json()["authority"], false);
        let mut unknown = envelope;
        unknown["data"]["schema_version"] = json!(99);
        assert!(!named_observation_response_v1(&unknown));
    }
}
