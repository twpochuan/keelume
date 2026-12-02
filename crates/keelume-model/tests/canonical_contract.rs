use keelume_model::canonical::{
    CANONICAL_CONTROL_MAX_BYTES, CANONICAL_PAGE_MAX_BYTES, CANONICAL_SEGMENT_MAX_BYTES,
    CONTENT_CHUNK_BYTES, CanonicalJson, CanonicalPayload, ContentRefV1, parse_json_strict,
};
use keelume_model::{ErrorCode, ModelValue, Project, Sha256Digest, canonicalize_json_value_v1};
use proptest::prelude::*;
use serde_json::{Map, Number, Value};

const NESTED_ORDER_EXPECTED: &[u8] = br#"{"a":{"a":"x","b":true},"m":[3,null,false],"z":0}"#;
const PROJECT_V1_EXPECTED: &[u8] = br#"{"id":"CPBN","name":"CPB Next","schema_version":1}"#;
const ESCAPE_UTF8_EXPECTED: &str = r#"{"s":"line\n\"✻\""}"#;
const REJECT_FLOAT_CODE: ErrorCode = ErrorCode::UnsupportedNumber;
const REJECT_FLOAT_PATH: &str = "/n";

#[test]
fn strict_json_rejects_duplicate_decoded_keys_at_every_container_depth() {
    for bytes in [
        br#"{"a":1,"a":2}"#.as_slice(),
        br#"{"a":null,"a":null}"#,
        br#"{"outer":{"a":1,"a":2}}"#,
        br#"[{"a":1,"a":2}]"#,
        br#"{"outer":[{"inner":{"a":1,"a":2}}]}"#,
        br#"{"\u0061":1,"a":2}"#,
    ] {
        let error = parse_json_strict(bytes).expect_err("duplicate key must fail");
        assert_eq!(error.code, ErrorCode::InvalidJson);
        assert_eq!(error.path.as_str(), "");
        assert!(error.detail.contains("duplicate JSON object key"));
    }
}

#[test]
fn strict_json_preserves_distinct_objects_and_json_value_kinds() {
    for bytes in [
        b"null".as_slice(),
        b"true",
        b"false",
        b"0",
        b"-9223372036854775808",
        b"18446744073709551615",
        b"\"\\u273b\\n\\u0061\"",
        b"[]",
        b"{}",
        b" \n\t {\"a\" : 1} \r\n",
        br#"{"a":1,"A":2}"#,
        br#"{"left":{"key":1},"right":{"key":2},"array":[{"key":3},{"key":4}]}"#,
        br#"[null,true,false,1,-2,"text",[],{}]"#,
    ] {
        assert_eq!(
            parse_json_strict(bytes).expect("valid unique-key JSON"),
            serde_json::from_slice::<Value>(bytes).unwrap(),
        );
    }
}

#[test]
fn strict_json_rejects_malformed_or_trailing_input() {
    for bytes in [
        b"".as_slice(),
        b" \t\n",
        b"{",
        br#"{"a":}"#,
        br#"{"a":1,}"#,
        b"[1,]",
        b"01",
        b"NaN",
        b"1e9999",
        b"{} []",
        b"null true",
        b"{}\0",
        b"{\"\xff\":0}",
    ] {
        let error = parse_json_strict(bytes).expect_err("invalid JSON must fail");
        assert_eq!(error.code, ErrorCode::InvalidJson);
        assert_eq!(error.path.as_str(), "");
    }
}

#[test]
fn strict_json_parsing_does_not_replace_canonical_number_validation() {
    let value = parse_json_strict(br#"{"n":1.5}"#).expect("finite JSON number");
    assert_eq!(value["n"].as_f64(), Some(1.5));
    let error = canonicalize_json_value_v1(&value).unwrap_err();
    assert_eq!(error.code, ErrorCode::UnsupportedNumber);
    assert_eq!(error.path.as_str(), "/n");
}

#[test]
fn shared_canonical_values_preserve_bytes_and_error_class() {
    let bytes = br#"{"a":[1,null],"z":true}"#;
    let json = CanonicalJson::new(bytes.to_vec()).unwrap();
    let payload = CanonicalPayload::new(bytes.to_vec()).unwrap();
    let value: Value = serde_json::from_slice(bytes).unwrap();
    let encoded = CanonicalPayload::from_value(value.clone()).unwrap();
    assert_eq!(json.as_bytes(), bytes);
    assert_eq!(payload.as_bytes(), bytes);
    assert_eq!(encoded, payload);
    assert_eq!(payload.as_value(), &value);
    assert_eq!(serde_json::to_vec(&payload).unwrap(), bytes);
    let mut detached = payload.value();
    detached["a"] = Value::Null;
    assert_eq!(payload.as_bytes(), bytes);
    assert_eq!(payload.as_value(), &value);
    assert_eq!(serde_json::to_vec(&payload).unwrap(), bytes);

    // preserve_order must not retain insertion order inside a sealed payload.
    // Include nested objects, array members and Unicode keys; arrays keep
    // their original element order.
    let unordered =
        parse_json_strict(r#"{"z":{"é":1,"a":2},"a":[{"◇":3,"a":4},2,{"z":5,"a":6}]}"#.as_bytes())
            .unwrap();
    let expected = r#"{"a":[{"a":4,"◇":3},2,{"a":6,"z":5}],"z":{"a":2,"é":1}}"#.as_bytes();
    assert_ne!(serde_json::to_vec(&unordered).unwrap(), expected);
    let encoded = CanonicalPayload::from_value(unordered).unwrap();
    let original = CanonicalPayload::new(expected.to_vec()).unwrap();
    assert_eq!(encoded, original);
    assert_eq!(encoded.as_value(), original.as_value());
    assert_eq!(encoded.value(), original.value());
    assert_eq!(encoded.as_bytes(), expected);
    for serialized in [
        serde_json::to_vec(&encoded).unwrap(),
        serde_json::to_vec(encoded.as_value()).unwrap(),
        serde_json::to_vec(&encoded.value()).unwrap(),
    ] {
        assert_eq!(serialized, expected);
    }

    assert_eq!(
        CanonicalJson::new(b"[]".to_vec()).unwrap().as_bytes(),
        b"[]"
    );
    let array = CanonicalPayload::new(b"[]".to_vec()).unwrap_err();
    assert_eq!(
        CanonicalPayload::from_value(Value::Array(vec![])).unwrap_err(),
        array
    );
    assert_eq!(array.code, ErrorCode::InvalidCanonicalPayload);
    assert_eq!(array.path.as_str(), "");
    assert_eq!(
        array.detail,
        "event payload must be a top-level JSON object"
    );
    assert_eq!(
        array.to_string(),
        "invalid_canonical_payload: event payload must be a top-level JSON object"
    );
    for invalid in [
        b"".as_slice(),
        b"{",
        b"{ }",
        br#"{"z":1,"a":2}"#,
        br#"{"n":1.5}"#,
        br#"{"a":1,"a":1}"#,
        br#"{"outer":{"a":1,"a":1}}"#,
    ] {
        for error in [
            CanonicalJson::new(invalid.to_vec()).unwrap_err(),
            CanonicalPayload::new(invalid.to_vec()).unwrap_err(),
        ] {
            assert_eq!(error.code.as_str(), "invalid_canonical_payload");
            assert_eq!(error.path.as_str(), "");
        }
    }
    assert_eq!(
        CanonicalJson::new(b"{ }".to_vec()).unwrap_err().detail,
        "JSON input is not Canonical JSON V1"
    );
    assert_eq!(
        CanonicalPayload::new(b"{ }".to_vec()).unwrap_err().detail,
        "event payload is not Canonical JSON V1"
    );
}

#[test]
fn canonical_error_paths_and_first_error_preserve_complete_diagnostics() {
    let detail = "canonical JSON V1 does not support floating-point numbers";
    for (value, pointer) in [
        (serde_json::json!(1.5), ""),
        (serde_json::json!([{"a/b": [{"~": 1.5}]}]), "/0/a~1b/0/~0"),
        (serde_json::json!({"": {"~ /": [0, 1.5]}}), "//~0 ~1/1"),
        // The first rejected leaf follows canonical key order, then array order.
        (serde_json::json!({"z": 2.5, "a/": [0, 1.5, 3.5]}), "/a~1/1"),
        (serde_json::json!({"z": 2.5, "": 1.5}), "/"),
    ] {
        let error = canonicalize_json_value_v1(&value).unwrap_err();
        assert_eq!(
            CanonicalPayload::from_value(value.clone()).unwrap_err(),
            error
        );
        assert_eq!(error.code, ErrorCode::UnsupportedNumber);
        assert_eq!(error.path.as_str(), pointer);
        assert_eq!(error.detail, detail);
        let display = if pointer.is_empty() {
            format!("unsupported_number: {detail}")
        } else {
            format!("unsupported_number at {pointer}: {detail}")
        };
        assert_eq!(error.to_string(), display);
        assert_eq!(
            serde_json::to_value(&error).unwrap(),
            serde_json::json!({"code":"unsupported_number","path":pointer,"detail":detail})
        );
        let bytes = serde_json::to_vec(&value).unwrap();
        let mut wrapped = vec![CanonicalJson::new(bytes.clone()).unwrap_err()];
        if value.is_object() {
            wrapped.push(CanonicalPayload::new(bytes).unwrap_err());
        }
        for error in wrapped {
            assert_eq!(error.code, ErrorCode::InvalidCanonicalPayload);
            assert_eq!(error.path.as_str(), "");
            assert_eq!(error.detail, display);
            assert_eq!(
                error.to_string(),
                format!("invalid_canonical_payload: {display}")
            );
        }
    }
}

fn nested_order_value(reverse: bool) -> Value {
    let mut inner = Map::new();
    if reverse {
        inner.insert("a".into(), Value::String("x".into()));
        inner.insert("b".into(), Value::Bool(true));
    } else {
        inner.insert("b".into(), Value::Bool(true));
        inner.insert("a".into(), Value::String("x".into()));
    }

    let entries = [
        ("z", Value::Number(Number::from(0))),
        ("a", Value::Object(inner)),
        (
            "m",
            Value::Array(vec![
                Value::Number(Number::from(3)),
                Value::Null,
                Value::Bool(false),
            ]),
        ),
    ];
    let mut outer = Map::new();
    if reverse {
        for (key, value) in entries.into_iter().rev() {
            outer.insert(key.into(), value);
        }
    } else {
        for (key, value) in entries {
            outer.insert(key.into(), value);
        }
    }
    Value::Object(outer)
}

#[test]
fn canonical_json_v1_vectors() {
    let nested_forward =
        canonicalize_json_value_v1(&nested_order_value(false)).expect("nested vector");
    let nested_reverse =
        canonicalize_json_value_v1(&nested_order_value(true)).expect("reverse vector");
    assert_eq!(nested_forward, NESTED_ORDER_EXPECTED);
    assert_eq!(nested_reverse, NESTED_ORDER_EXPECTED);
    assert_eq!(nested_forward, nested_reverse);

    let project = Project::from_json_v1(br#"{"schema_version":1,"name":"CPB Next","id":"CPBN"}"#)
        .expect("project vector must decode");
    assert_eq!(
        project.to_canonical_json_v1().expect("project vector"),
        PROJECT_V1_EXPECTED
    );

    let mut escaped = Map::new();
    escaped.insert("s".into(), Value::String("line\n\"✻\"".into()));
    assert_eq!(
        canonicalize_json_value_v1(&Value::Object(escaped)).expect("escape vector"),
        ESCAPE_UTF8_EXPECTED.as_bytes(),
    );

    let mut float = Map::new();
    float.insert(
        "n".into(),
        Value::Number(Number::from_f64(1.0).expect("finite float")),
    );
    let error = canonicalize_json_value_v1(&Value::Object(float)).expect_err("float must fail");
    assert_eq!(error.code, REJECT_FLOAT_CODE);
    assert_eq!(error.path.as_str(), REJECT_FLOAT_PATH);
}

#[test]
fn canonical_string_number_and_unicode_boundaries() {
    let mut object = Map::new();
    object.insert("✻".into(), Value::Number(Number::from(u64::MAX)));
    object.insert("é".into(), Value::Number(Number::from(i64::MIN)));
    object.insert(
        "a".into(),
        Value::String("/\u{0008}\t\n\u{000c}\r\u{0000}\u{001f}✻".into()),
    );
    let bytes =
        canonicalize_json_value_v1(&Value::Object(object)).expect("boundary canonical JSON");
    assert_eq!(
        bytes,
        r#"{"a":"/\b\t\n\f\r\u0000\u001f✻","é":-9223372036854775808,"✻":18446744073709551615}"#
            .as_bytes(),
    );
    assert!(!bytes.ends_with(b"\n"));
    assert!(!bytes.starts_with(&[0xef, 0xbb, 0xbf]));
}

proptest! {
    #[test]
    fn canonical_object_order_is_independent_of_insertion(
        values in prop::collection::btree_map("[a-z]{1,4}", any::<i64>(), 0..20)
    ) {
        let mut forward = Map::new();
        for (key, value) in &values {
            forward.insert(key.clone(), Value::Number(Number::from(*value)));
        }
        let mut reverse = Map::new();
        for (key, value) in values.iter().rev() {
            reverse.insert(key.clone(), Value::Number(Number::from(*value)));
        }
        prop_assert_eq!(
            canonicalize_json_value_v1(&Value::Object(forward)).unwrap(),
            canonicalize_json_value_v1(&Value::Object(reverse)).unwrap(),
        );
    }
}

// Independent pre-A+B encoder oracle. Keep this test-only traversal separate
// from the production encoder/comparison destination; matching two calls into
// the same changed traversal would not protect its grammar or error order.
type LegacyError = (ErrorCode, String, String);

fn observed_error(error: keelume_model::ModelError) -> LegacyError {
    (error.code, error.path.as_str().to_owned(), error.detail)
}

fn legacy_canonical_v1(value: &Value) -> Result<Vec<u8>, LegacyError> {
    let mut bytes = Vec::new();
    legacy_encode_value(value, &mut bytes)?;
    Ok(bytes)
}

#[test]
fn canonical_comparison_preserves_complete_encoding_and_first_error() {
    use keelume_model::canonical::canonical_json_value_matches_v1;
    for value in [
        Value::Null,
        serde_json::json!(false),
        serde_json::json!([i64::MIN, u64::MAX, [], {}]),
        nested_order_value(false),
        nested_order_value(true),
        serde_json::json!({"✻": "\u{0000}\u{001f}/\u{0008}\t\n\u{000c}\r\"\\é"}),
    ] {
        let old = legacy_canonical_v1(&value).unwrap();
        assert_eq!(canonicalize_json_value_v1(&value).unwrap(), old);
        assert!(canonical_json_value_matches_v1(&value, &old).unwrap());
        assert!(!canonical_json_value_matches_v1(&value, &old[..old.len() - 1]).unwrap());
        let mut longer = old.clone();
        longer.push(b' ');
        assert!(!canonical_json_value_matches_v1(&value, &longer).unwrap());
        let mut changed = old;
        changed[0] ^= 1;
        assert!(!canonical_json_value_matches_v1(&value, &changed).unwrap());
    }
    for bytes in [
        b" {\"a\":1}".as_slice(),
        br#"{"a":1,"a":1}"#,
        br#"{"z":1,"a":2}"#,
        br#"{"\u0061":1}"#,
        b"{\"a\":1}\n",
    ] {
        let value: Value = serde_json::from_slice(bytes).unwrap();
        assert!(!canonical_json_value_matches_v1(&value, bytes).unwrap());
        assert_ne!(legacy_canonical_v1(&value).unwrap(), bytes);
    }
    for value in [
        serde_json::json!(1.5),
        serde_json::json!([{"a/b": [{"~": 1.5}]}]),
        serde_json::json!({"z": 2.5, "a/": [0, 1.5]}),
        parse_json_strict(br#"{"z":1.5,"a":{"~":2.5}}"#).unwrap(),
    ] {
        let expected = legacy_canonical_v1(&value).unwrap_err();
        assert_eq!(
            observed_error(canonicalize_json_value_v1(&value).unwrap_err()),
            expected
        );
        // A known mismatch must not hide a later, higher-priority encoder error.
        for bytes in [b"".as_slice(), b"x", b"{}", b"[]"] {
            assert_eq!(
                observed_error(canonical_json_value_matches_v1(&value, bytes).unwrap_err()),
                expected
            );
        }
    }
}

fn canonical_values() -> impl Strategy<Value = Value> {
    prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::Bool),
        any::<i64>().prop_map(|value| Value::Number(value.into())),
        any::<u64>().prop_map(|value| Value::Number(value.into())),
        any::<String>().prop_map(Value::String),
    ]
    .prop_recursive(4, 128, 8, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..8).prop_map(Value::Array),
            prop::collection::vec((any::<String>(), inner), 0..8)
                .prop_map(|entries| Value::Object(entries.into_iter().collect())),
        ]
    })
}

proptest! {
    #[test]
    fn canonical_encoding_and_comparison_match_independent_v1_oracle(value in canonical_values()) {
        let expected = legacy_canonical_v1(&value).unwrap();
        prop_assert_eq!(canonicalize_json_value_v1(&value).unwrap(), &expected[..]);
        prop_assert!(keelume_model::canonical::canonical_json_value_matches_v1(&value, &expected).unwrap());
        let mut longer = expected.clone();
        longer.push(b'\n');
        prop_assert!(!keelume_model::canonical::canonical_json_value_matches_v1(&value, &longer).unwrap());
        prop_assert!(!keelume_model::canonical::canonical_json_value_matches_v1(
            &value, &expected[..expected.len() - 1]).unwrap());
    }
}

fn legacy_encode_value(value: &Value, output: &mut Vec<u8>) -> Result<(), LegacyError> {
    match value {
        Value::Null => output.extend_from_slice(b"null"),
        Value::Bool(boolean) => output.extend_from_slice(if *boolean { b"true" } else { b"false" }),
        Value::Number(number) => {
            if let Some(integer) = number.as_i64() {
                output.extend_from_slice(integer.to_string().as_bytes());
            } else if let Some(integer) = number.as_u64() {
                output.extend_from_slice(integer.to_string().as_bytes());
            } else {
                return Err((
                    ErrorCode::UnsupportedNumber,
                    String::new(),
                    "canonical JSON V1 does not support floating-point numbers".into(),
                ));
            }
        }
        Value::String(string) => legacy_encode_string(string, output),
        Value::Array(values) => {
            output.push(b'[');
            for (index, item) in values.iter().enumerate() {
                if index != 0 {
                    output.push(b',');
                }
                // Successful encoding has no diagnostic path to construct.
                legacy_encode_value(item, output)
                    .map_err(|(code, path, detail)| (code, format!("/{index}{path}"), detail))?;
            }
            output.push(b']');
        }
        Value::Object(object) => {
            output.push(b'{');
            let mut entries = object.iter().collect::<Vec<_>>();
            entries.sort_unstable_by(|(left, _), (right, _)| left.as_bytes().cmp(right.as_bytes()));
            for (index, (key, item)) in entries.into_iter().enumerate() {
                if index != 0 {
                    output.push(b',');
                }
                legacy_encode_string(key, output);
                output.push(b':');
                legacy_encode_value(item, output).map_err(|(code, path, detail)| {
                    let token = key.replace('~', "~0").replace('/', "~1");
                    (code, format!("/{token}{path}"), detail)
                })?;
            }
            output.push(b'}');
        }
    }
    Ok(())
}

fn legacy_encode_string(value: &str, output: &mut Vec<u8>) {
    output.push(b'"');
    for character in value.chars() {
        match character {
            '"' => output.extend_from_slice(br#"\""#),
            '\\' => output.extend_from_slice(br#"\\"#),
            '\u{0008}' => output.extend_from_slice(br#"\b"#),
            '\t' => output.extend_from_slice(br#"\t"#),
            '\n' => output.extend_from_slice(br#"\n"#),
            '\u{000c}' => output.extend_from_slice(br#"\f"#),
            '\r' => output.extend_from_slice(br#"\r"#),
            control if control <= '\u{001f}' => {
                let escaped = format!("\\u{:04x}", control as u32);
                output.extend_from_slice(escaped.as_bytes());
            }
            other => {
                let mut buffer = [0; 4];
                output.extend_from_slice(other.encode_utf8(&mut buffer).as_bytes());
            }
        }
    }
    output.push(b'"');
}

const EMPTY_CONTENT_SHA256: &str =
    "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const DECLARED_CONTENT_SHA256: &str =
    "sha256:1111111111111111111111111111111111111111111111111111111111111111";

#[test]
fn content_ref_derives_chunks_without_overflow_and_checks_ordinals() {
    assert_eq!(CONTENT_CHUNK_BYTES, 4_194_304);
    assert_eq!(CANONICAL_CONTROL_MAX_BYTES, 1_048_576);
    assert_eq!(CANONICAL_PAGE_MAX_BYTES, 4_194_304);
    assert_eq!(CANONICAL_SEGMENT_MAX_BYTES, 16_777_216);
    let chunk = CONTENT_CHUNK_BYTES;
    for (length, count, final_length) in [
        (0, 0, None),
        (1, 1, Some(1)),
        (chunk - 1, 1, Some(chunk - 1)),
        (chunk, 1, Some(chunk)),
        (chunk + 1, 2, Some(1)),
        (2 * chunk, 2, Some(chunk)),
        (u64::MAX, 1_u64 << 42, Some(chunk - 1)),
    ] {
        let digest = if length == 0 {
            EMPTY_CONTENT_SHA256
        } else {
            DECLARED_CONTENT_SHA256
        };
        let content = ContentRefV1::new(Sha256Digest::new(digest).unwrap(), length).unwrap();
        assert_eq!(content.digest().as_str(), digest);
        assert_eq!(content.byte_length(), length);
        assert_eq!(content.chunk_bytes(), chunk);
        assert_eq!(content.chunk_count(), count);
        if let Some(final_length) = final_length {
            assert_eq!(content.chunk_length(count - 1).unwrap(), final_length);
        }
        if count > 1 {
            assert_eq!(content.chunk_length(0).unwrap(), chunk);
            assert_eq!(content.chunk_length(count - 2).unwrap(), chunk);
        }
        for invalid in [count, u64::MAX] {
            assert_eq!(
                content.chunk_length(invalid).unwrap_err().code,
                ErrorCode::InvalidWireShape
            );
        }
        assert_eq!(
            ContentRefV1::from_json(&content.to_canonical_json_v1().unwrap()).unwrap(),
            content
        );
    }
    let wrong_empty =
        ContentRefV1::new(Sha256Digest::new(DECLARED_CONTENT_SHA256).unwrap(), 0).unwrap_err();
    assert_eq!(wrong_empty.code, ErrorCode::InvalidDigest);
    assert_eq!(wrong_empty.path.as_str(), "/digest");
    // Model checks the descriptor, not bytes. Only the empty-content case has
    // a known digest here; nonempty content requires full reader verification.
    assert!(ContentRefV1::new(Sha256Digest::new(EMPTY_CONTENT_SHA256).unwrap(), 1).is_ok());
}

#[test]
fn content_ref_wire_requires_exact_fields_and_consistent_values() {
    let wire = serde_json::json!({
        "version": 1,
        "digest": DECLARED_CONTENT_SHA256,
        "byte_length": 4_194_305,
        "chunk_bytes": 4_194_304,
        "chunk_count": 2
    });
    let content = ContentRefV1::from_value(wire.clone()).unwrap();
    assert_eq!(serde_json::to_value(&content).unwrap(), wire);
    assert_eq!(
        ContentRefV1::from_json(&serde_json::to_vec(&wire).unwrap()).unwrap(),
        content
    );
    for field in [
        "version",
        "digest",
        "byte_length",
        "chunk_bytes",
        "chunk_count",
    ] {
        let mut missing = wire.clone();
        missing.as_object_mut().unwrap().remove(field);
        assert_eq!(
            ContentRefV1::from_value(missing).unwrap_err().code,
            ErrorCode::InvalidWireShape,
            "missing {field}"
        );
    }
    let mut unknown = wire.clone();
    unknown["extra"] = Value::Null;
    assert_eq!(
        ContentRefV1::from_value(unknown).unwrap_err().code,
        ErrorCode::InvalidWireShape
    );
    for field in ["version", "byte_length", "chunk_bytes", "chunk_count"] {
        for bad in [
            Value::Null,
            serde_json::json!(true),
            serde_json::json!("1"),
            serde_json::json!(-1),
            serde_json::json!(1.0),
        ] {
            let mut invalid = wire.clone();
            invalid[field] = bad;
            assert_eq!(
                ContentRefV1::from_value(invalid).unwrap_err().code,
                ErrorCode::InvalidWireShape,
                "wrong type for {field}"
            );
        }
    }
    for (field, bad, expected) in [
        (
            "version",
            serde_json::json!(0),
            ErrorCode::UnsupportedSchema,
        ),
        (
            "version",
            serde_json::json!(2),
            ErrorCode::UnsupportedSchema,
        ),
        ("digest", serde_json::json!(7), ErrorCode::InvalidWireShape),
        (
            "digest",
            serde_json::json!("invalid"),
            ErrorCode::InvalidDigest,
        ),
        (
            "byte_length",
            serde_json::json!(0),
            ErrorCode::InvalidDigest,
        ),
        (
            "byte_length",
            serde_json::json!(1),
            ErrorCode::InvalidWireShape,
        ),
        (
            "chunk_bytes",
            serde_json::json!(0),
            ErrorCode::InvalidWireShape,
        ),
        (
            "chunk_bytes",
            serde_json::json!(4_194_303),
            ErrorCode::InvalidWireShape,
        ),
        (
            "chunk_bytes",
            serde_json::json!(4_194_305),
            ErrorCode::InvalidWireShape,
        ),
        (
            "chunk_count",
            serde_json::json!(0),
            ErrorCode::InvalidWireShape,
        ),
        (
            "chunk_count",
            serde_json::json!(1),
            ErrorCode::InvalidWireShape,
        ),
        (
            "chunk_count",
            serde_json::json!(3),
            ErrorCode::InvalidWireShape,
        ),
        (
            "chunk_count",
            serde_json::json!(u64::MAX),
            ErrorCode::InvalidWireShape,
        ),
    ] {
        let mut invalid = wire.clone();
        invalid[field] = bad;
        assert_eq!(
            ContentRefV1::from_value(invalid).unwrap_err().code,
            expected
        );
    }
    for invalid in [
        Value::Null,
        serde_json::json!(true),
        serde_json::json!("content"),
        serde_json::json!([1, DECLARED_CONTENT_SHA256, 4_194_305, 4_194_304, 2]),
    ] {
        assert_eq!(
            ContentRefV1::from_value(invalid).unwrap_err().code,
            ErrorCode::InvalidWireShape
        );
    }
}

#[test]
fn content_ref_raw_input_uses_duplicate_rejecting_json_boundary() {
    let content =
        ContentRefV1::new(Sha256Digest::new(DECLARED_CONTENT_SHA256).unwrap(), 1).unwrap();
    let json = serde_json::to_string(&content).unwrap();
    for extra_key in ["version", r"\u0076ersion"] {
        let duplicate = format!(r#"{{"{extra_key}":1,{}"#, &json[1..]);
        assert_eq!(
            ContentRefV1::from_json(duplicate.as_bytes())
                .unwrap_err()
                .code,
            ErrorCode::InvalidJson
        );
    }
    assert_eq!(
        ContentRefV1::from_json(format!("{json} true").as_bytes())
            .unwrap_err()
            .code,
        ErrorCode::InvalidJson
    );
}
