mod vectors;

use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

#[test]
fn spec_owned_capsule_boundary_vectors() {
    let mut full: Value = serde_json::from_slice(vectors::CAPSULE_PREIMAGE).unwrap();
    let statement = "é".repeat(16_000);
    full["sections"]["acceptance"]["value"][0]["statement"] = json!(statement);
    let section = json!({
        "algorithm": "keelume-execution-capsule-section-root-v1",
        "plan_ref": {"plan_id": "P-1", "revision": 1},
        "section": "acceptance",
        "work_package_spec_ref": {"revision": 1, "work_package_id": "CPBN-010"},
        "value": full["sections"]["acceptance"]["value"],
    });
    let section_root = independent_digest(&section);
    assert_eq!(
        section_root,
        "sha256:5a670785f94d347b66c64a71ef57027f465909449bfca5c27a68d88ad9d9d9eb"
    );
    full["sections"]["acceptance"]["section_root"] = json!(section_root);
    let full_digest = independent_digest(&full);
    assert_eq!(
        full_digest,
        "sha256:93d21a23c273fc15e246aabecc464de21f58082deab510a82f0e912de5d0ef78"
    );
    assert_eq!(published_bytes(&full, &full_digest).len(), 34671);

    let mut reference = full;
    reference["sections"]["acceptance"] = json!({
        "mode": "reference",
        "query": {
            "plan_ref": {"plan_id": "P-1", "revision": 1},
            "section": "acceptance",
            "section_root": section_root,
            "work_package_spec_ref": {"revision": 1, "work_package_id": "CPBN-010"},
        }
    });
    let reference_digest = independent_digest(&reference);
    assert_eq!(
        reference_digest,
        "sha256:2eedc1dd77adba06ca6b57a2bfe2659dd0859bdb777ae625d0df1026500b9832"
    );
    assert_eq!(published_bytes(&reference, &reference_digest).len(), 2728);
}

fn published_bytes(preimage: &Value, digest: &str) -> Vec<u8> {
    let mut value = preimage.clone();
    value.as_object_mut().unwrap().remove("algorithm");
    value["schema_version"] = json!(1);
    value["capsule_digest"] = json!(digest);
    independent_canonical(&value)
}

fn independent_digest(value: &Value) -> String {
    format!("sha256:{:x}", Sha256::digest(independent_canonical(value)))
}

fn independent_canonical(value: &Value) -> Vec<u8> {
    fn encode(value: &Value, output: &mut String) {
        match value {
            Value::Null => output.push_str("null"),
            Value::Bool(value) => output.push_str(if *value { "true" } else { "false" }),
            Value::Number(value) => output.push_str(&value.to_string()),
            Value::String(value) => output.push_str(&serde_json::to_string(value).unwrap()),
            Value::Array(values) => {
                output.push('[');
                for (index, value) in values.iter().enumerate() {
                    if index != 0 {
                        output.push(',');
                    }
                    encode(value, output);
                }
                output.push(']');
            }
            Value::Object(values) => {
                output.push('{');
                let mut values = values.iter().collect::<Vec<_>>();
                values.sort_by(|(left, _), (right, _)| left.as_bytes().cmp(right.as_bytes()));
                for (index, (key, value)) in values.into_iter().enumerate() {
                    if index != 0 {
                        output.push(',');
                    }
                    output.push_str(&serde_json::to_string(key).unwrap());
                    output.push(':');
                    encode(value, output);
                }
                output.push('}');
            }
        }
    }
    let mut output = String::new();
    encode(value, &mut output);
    output.into_bytes()
}
