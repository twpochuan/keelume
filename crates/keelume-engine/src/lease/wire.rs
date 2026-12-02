use std::collections::BTreeSet;

use serde_json::Value;

use crate::{CapsuleErrorCodeV1, CapsuleErrorV1};

use super::{ExecutionLeaseV1, model};
use super::{HookContextReceiptV1, HookContextStateV1, context::context_error};

const RECEIPT_KEYS: [&str; 12] = [
    "action_context_digest",
    "active_root",
    "attempt_id",
    "attempt_record_root",
    "attempt_state_root",
    "generation",
    "generation_id",
    "protocol",
    "project_id",
    "receipt_root",
    "schema_version",
    "state",
];

const LEASE_KEYS: [&str; 20] = [
    "action_context_digest",
    "active_root",
    "actor",
    "allowed_rules",
    "attempt_id",
    "attempt_record_root",
    "attempt_state_root",
    "capsule_digest",
    "context_generation",
    "context_receipt_root",
    "expires_at_ms",
    "generation_id",
    "project_id",
    "protocol",
    "issued_at_ms",
    "lease_root",
    "protected_rules",
    "schema_version",
    "workspace_head",
    "workspace_receipt_root",
];

pub(super) fn decode_context_receipt(bytes: &[u8]) -> Result<HookContextReceiptV1, CapsuleErrorV1> {
    let value: Value = keelume_model::canonical::parse_json_strict(bytes)
        .map_err(|_| context_error(CapsuleErrorCodeV1::ContextReceiptCorrupt, None))?;
    let object = value
        .as_object()
        .ok_or_else(|| context_error(CapsuleErrorCodeV1::ContextReceiptCorrupt, None))?;
    let actual = object.keys().map(String::as_str).collect::<BTreeSet<_>>();
    let expected = RECEIPT_KEYS.into_iter().collect::<BTreeSet<_>>();
    if actual != expected
        || object.get("schema_version").and_then(Value::as_u64) != Some(1)
        || object.get("protocol").and_then(Value::as_str) != Some(keelume_model::NG_PROTOCOL)
    {
        return Err(context_error(
            CapsuleErrorCodeV1::ContextReceiptCorrupt,
            None,
        ));
    }
    let project_id =
        keelume_model::ProjectId::new(string(object, "project_id")?).map_err(|_| corrupt(None))?;
    let generation = object
        .get("generation")
        .and_then(Value::as_u64)
        .ok_or_else(|| corrupt(None))?;
    let state = match string(object, "state")? {
        "current" => HookContextStateV1::Current,
        "revoked" => HookContextStateV1::Revoked,
        _ => return Err(corrupt(None)),
    };
    let receipt_root = digest(object, "receipt_root")?;
    let receipt = HookContextReceiptV1 {
        schema_version: keelume_model::ModelSchemaVersion::V1,
        protocol: keelume_model::NG_PROTOCOL,
        generation_id: keelume_model::GenerationId::new(string(object, "generation_id")?)
            .map_err(|_| corrupt(Some(receipt_root.clone())))?,
        project_id,
        generation,
        state,
        attempt_id: optional_string(object, "attempt_id")?
            .map(keelume_model::AttemptId::new)
            .transpose()
            .map_err(|_| corrupt(Some(receipt_root.clone())))?,
        active_root: optional_digest(object, "active_root")?,
        attempt_state_root: optional_digest(object, "attempt_state_root")?,
        attempt_record_root: optional_digest(object, "attempt_record_root")?,
        action_context_digest: optional_digest(object, "action_context_digest")?,
        receipt_root,
    };
    receipt.verify()?;
    Ok(receipt)
}

pub(super) fn decode_lease(bytes: &[u8]) -> Result<ExecutionLeaseV1, CapsuleErrorV1> {
    let value: Value = keelume_model::canonical::parse_json_strict(bytes)
        .map_err(|_| model::corrupt_lease(None))?;
    let object = value
        .as_object()
        .ok_or_else(|| model::corrupt_lease(None))?;
    let version = object.get("schema_version").and_then(Value::as_u64);
    let mut keys = LEASE_KEYS.to_vec();
    if version == Some(2) {
        keys.push("start_event");
    }
    require_keys(object, &keys).map_err(|_| model::corrupt_lease(None))?;
    if !matches!(version, Some(1 | 2))
        || object.get("protocol").and_then(Value::as_str) != Some(keelume_model::NG_PROTOCOL)
    {
        return Err(model::corrupt_lease(None));
    }
    let lease_root = lease_digest(object, "lease_root", None)?;
    let start_event = if version == Some(2) {
        Some(lease_digest(
            object,
            "start_event",
            Some(lease_root.clone()),
        )?)
    } else {
        None
    };
    let actor = keelume_model::DeclaredRef::new(lease_string(object, "actor", &lease_root)?)
        .map_err(|_| model::corrupt_lease(Some(lease_root.clone())))?;
    let workspace_head = parse_head(object.get("workspace_head"), Some(lease_root.clone()))?;
    let allowed_rules = parse_rules(object.get("allowed_rules"), Some(lease_root.clone()))?;
    let protected_rules = parse_rules(object.get("protected_rules"), Some(lease_root.clone()))?;
    let lease = ExecutionLeaseV1 {
        schema_version: version.expect("checked lease version"),
        start_event,
        protocol: keelume_model::NG_PROTOCOL,
        generation_id: keelume_model::GenerationId::new(lease_string(
            object,
            "generation_id",
            &lease_root,
        )?)
        .map_err(|_| model::corrupt_lease(Some(lease_root.clone())))?,
        project_id: keelume_model::ProjectId::new(lease_string(object, "project_id", &lease_root)?)
            .map_err(|_| model::corrupt_lease(Some(lease_root.clone())))?,
        actor,
        attempt_id: keelume_model::AttemptId::new(lease_string(object, "attempt_id", &lease_root)?)
            .map_err(|_| model::corrupt_lease(Some(lease_root.clone())))?,
        capsule_digest: lease_digest(object, "capsule_digest", Some(lease_root.clone()))?,
        action_context_digest: lease_digest(
            object,
            "action_context_digest",
            Some(lease_root.clone()),
        )?,
        active_root: lease_digest(object, "active_root", Some(lease_root.clone()))?,
        attempt_state_root: lease_digest(object, "attempt_state_root", Some(lease_root.clone()))?,
        attempt_record_root: lease_digest(object, "attempt_record_root", Some(lease_root.clone()))?,
        workspace_receipt_root: lease_digest(
            object,
            "workspace_receipt_root",
            Some(lease_root.clone()),
        )?,
        workspace_head,
        context_generation: object
            .get("context_generation")
            .and_then(Value::as_u64)
            .ok_or_else(|| model::corrupt_lease(Some(lease_root.clone())))?,
        context_receipt_root: lease_digest(
            object,
            "context_receipt_root",
            Some(lease_root.clone()),
        )?,
        allowed_rules,
        protected_rules,
        issued_at_ms: nonnegative_i64(object, "issued_at_ms", &lease_root)?,
        expires_at_ms: nonnegative_i64(object, "expires_at_ms", &lease_root)?,
        lease_root,
    };
    lease.verify()?;
    Ok(lease)
}

fn string<'a>(
    object: &'a serde_json::Map<String, Value>,
    key: &str,
) -> Result<&'a str, CapsuleErrorV1> {
    object
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| corrupt(None))
}

fn optional_string<'a>(
    object: &'a serde_json::Map<String, Value>,
    key: &str,
) -> Result<Option<&'a str>, CapsuleErrorV1> {
    match object.get(key) {
        Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => Ok(Some(value)),
        _ => Err(corrupt(None)),
    }
}

fn digest(
    object: &serde_json::Map<String, Value>,
    key: &str,
) -> Result<keelume_model::Sha256Digest, CapsuleErrorV1> {
    keelume_model::Sha256Digest::new(string(object, key)?).map_err(|_| corrupt(None))
}

fn optional_digest(
    object: &serde_json::Map<String, Value>,
    key: &str,
) -> Result<Option<keelume_model::Sha256Digest>, CapsuleErrorV1> {
    optional_string(object, key)?
        .map(keelume_model::Sha256Digest::new)
        .transpose()
        .map_err(|_| corrupt(None))
}

fn corrupt(root: Option<keelume_model::Sha256Digest>) -> CapsuleErrorV1 {
    context_error(CapsuleErrorCodeV1::ContextReceiptCorrupt, root)
}

fn require_keys(object: &serde_json::Map<String, Value>, expected: &[&str]) -> Result<(), ()> {
    let actual = object.keys().map(String::as_str).collect::<BTreeSet<_>>();
    let expected = expected.iter().copied().collect::<BTreeSet<_>>();
    (actual == expected).then_some(()).ok_or(())
}

fn lease_string<'a>(
    object: &'a serde_json::Map<String, Value>,
    key: &str,
    root: &keelume_model::Sha256Digest,
) -> Result<&'a str, CapsuleErrorV1> {
    object
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| model::corrupt_lease(Some(root.clone())))
}

fn lease_digest(
    object: &serde_json::Map<String, Value>,
    key: &str,
    root: Option<keelume_model::Sha256Digest>,
) -> Result<keelume_model::Sha256Digest, CapsuleErrorV1> {
    let value = object
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| model::corrupt_lease(root.clone()))?;
    keelume_model::Sha256Digest::new(value).map_err(|_| model::corrupt_lease(root))
}

fn nonnegative_i64(
    object: &serde_json::Map<String, Value>,
    key: &str,
    root: &keelume_model::Sha256Digest,
) -> Result<i64, CapsuleErrorV1> {
    object
        .get(key)
        .and_then(Value::as_i64)
        .filter(|value| *value >= 0)
        .ok_or_else(|| model::corrupt_lease(Some(root.clone())))
}

fn parse_head(
    value: Option<&Value>,
    root: Option<keelume_model::Sha256Digest>,
) -> Result<keelume_model::GitHead, CapsuleErrorV1> {
    let object = value
        .and_then(Value::as_object)
        .ok_or_else(|| model::corrupt_lease(root.clone()))?;
    let kind = object
        .get("kind")
        .and_then(Value::as_str)
        .ok_or_else(|| model::corrupt_lease(root.clone()))?;
    let commit = object
        .get("commit")
        .and_then(Value::as_str)
        .ok_or_else(|| model::corrupt_lease(root.clone()))?;
    let commit =
        keelume_model::GitCommitId::new(commit).map_err(|_| model::corrupt_lease(root.clone()))?;
    match kind {
        "detached" => {
            require_keys(object, &["commit", "kind"]).map_err(|_| model::corrupt_lease(root))?;
            Ok(keelume_model::GitHead::Detached { commit })
        }
        "branch" => {
            require_keys(object, &["commit", "kind", "name"])
                .map_err(|_| model::corrupt_lease(root.clone()))?;
            let name = object
                .get("name")
                .and_then(Value::as_str)
                .ok_or_else(|| model::corrupt_lease(root.clone()))?;
            Ok(keelume_model::GitHead::Branch {
                name: keelume_model::ValidatedText::new(name)
                    .map_err(|_| model::corrupt_lease(root))?,
                commit,
            })
        }
        _ => Err(model::corrupt_lease(root)),
    }
}

fn parse_rules(
    value: Option<&Value>,
    root: Option<keelume_model::Sha256Digest>,
) -> Result<Vec<keelume_model::path::PathRule>, CapsuleErrorV1> {
    value
        .and_then(Value::as_array)
        .ok_or_else(|| model::corrupt_lease(root.clone()))?
        .iter()
        .map(|value| {
            let object = value
                .as_object()
                .ok_or_else(|| model::corrupt_lease(root.clone()))?;
            require_keys(object, &["kind", "path"])
                .map_err(|_| model::corrupt_lease(root.clone()))?;
            if object.get("kind").and_then(Value::as_str) != Some("tree") {
                return Err(model::corrupt_lease(root.clone()));
            }
            let path = object
                .get("path")
                .and_then(Value::as_str)
                .ok_or_else(|| model::corrupt_lease(root.clone()))?;
            Ok(keelume_model::path::PathRule::Tree(
                keelume_model::RepoRelativePath::new(path)
                    .map_err(|_| model::corrupt_lease(root.clone()))?,
            ))
        })
        .collect()
}
