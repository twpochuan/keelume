use serde::Serialize;
use serde_json::{Map, Value};
use sha2::{Digest as _, Sha256};

use crate::{CapsuleErrorCodeV1, CapsuleErrorV1};

use super::{ExecutionLeaseV1, HookContextReceiptV1, HookDecisionV1};

pub(super) fn context_receipt_root(
    receipt: &HookContextReceiptV1,
) -> Result<keelume_model::Sha256Digest, CapsuleErrorV1> {
    let mut fields = object(receipt)?;
    fields.remove("schema_version");
    fields.remove("receipt_root");
    fields.insert(
        "algorithm".into(),
        Value::String("keelume-hook-context-receipt-root-v1".into()),
    );
    digest(Value::Object(fields))
}

pub(super) fn lease_root(
    lease: &ExecutionLeaseV1,
) -> Result<keelume_model::Sha256Digest, CapsuleErrorV1> {
    let mut fields = object(lease)?;
    fields.remove("schema_version");
    fields.remove("lease_root");
    fields.insert(
        "algorithm".into(),
        Value::String("keelume-execution-lease-root-v1".into()),
    );
    digest(Value::Object(fields))
}

pub(super) fn decision_root(
    decision: &HookDecisionV1,
) -> Result<keelume_model::Sha256Digest, CapsuleErrorV1> {
    let mut fields = object(decision)?;
    fields.remove("schema_version");
    fields.remove("decision_root");
    fields.insert(
        "algorithm".into(),
        Value::String("keelume-hook-decision-root-v1".into()),
    );
    digest(Value::Object(fields))
}

pub(super) fn canonical<T: Serialize>(value: &T) -> Result<Vec<u8>, CapsuleErrorV1> {
    let value = serde_json::to_value(value)
        .map_err(|_| CapsuleErrorV1::local(CapsuleErrorCodeV1::CanonicalizationFailure, None))?;
    keelume_model::canonicalize_json_value_v1(&value)
        .map_err(|_| CapsuleErrorV1::local(CapsuleErrorCodeV1::CanonicalizationFailure, None))
}

fn object<T: Serialize>(value: &T) -> Result<Map<String, Value>, CapsuleErrorV1> {
    serde_json::to_value(value)
        .map_err(|_| CapsuleErrorV1::local(CapsuleErrorCodeV1::CanonicalizationFailure, None))?
        .as_object()
        .cloned()
        .ok_or_else(|| CapsuleErrorV1::local(CapsuleErrorCodeV1::CanonicalizationFailure, None))
}

fn digest(value: Value) -> Result<keelume_model::Sha256Digest, CapsuleErrorV1> {
    let bytes = keelume_model::canonicalize_json_value_v1(&value)
        .map_err(|_| CapsuleErrorV1::local(CapsuleErrorCodeV1::CanonicalizationFailure, None))?;
    keelume_model::Sha256Digest::new(format!("sha256:{:x}", Sha256::digest(bytes)))
        .map_err(|_| CapsuleErrorV1::local(CapsuleErrorCodeV1::CanonicalizationFailure, None))
}
