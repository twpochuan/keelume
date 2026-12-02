#[test]
fn submitted_original_transport_preserves_bytes_and_rejects_invalid_lengths_and_encoding() {
    use crate::review::input::original_bytes;
    use serde_json::json;
    use sha2::{Digest, Sha256};

    // These are transport facts, not a complete review request or review proof.
    let input = json!({"supporting_originals": [
        {"encoding": "hex", "byte_length": 5, "content_hex": "00ff0d0a61",
         "content_digest": format!("sha256:{:x}", Sha256::digest([0,255,13,10,97]))},
        {"encoding": "hex", "byte_length": 0, "content_hex": "",
         "content_digest": format!("sha256:{:x}", Sha256::digest([]))}
    ]});
    assert_eq!(
        original_bytes(&input).unwrap(),
        vec![vec![0, 255, 13, 10, 97], vec![]]
    );
    let mut wrong_digest = input.clone();
    wrong_digest["supporting_originals"][0]["content_digest"] =
        input["supporting_originals"][1]["content_digest"].clone();
    let error = original_bytes(&wrong_digest).unwrap_err();
    assert_eq!(error.code(), "invalid_request");
    assert!(error.to_string().contains("raw SHA256 differs"));

    for invalid in [
        json!(null),
        json!({"supporting_originals": null}),
        json!({"supporting_originals": [{"encoding":"hex", "content_hex":"00"}]}),
        json!({"supporting_originals": [{"encoding":"hex", "byte_length":-1, "content_hex":""}]}),
        json!({"supporting_originals": [{"encoding":"hex", "byte_length":u64::MAX, "content_hex":""}]}),
        json!({"supporting_originals": [{"encoding":"hex", "byte_length":1, "content_hex":"0"}]}),
        json!({"supporting_originals": [{"encoding":"hex", "byte_length":0, "content_hex":"00"}]}),
        json!({"supporting_originals": [{"encoding":"hex", "byte_length":1, "content_hex":"FF"}]}),
        json!({"supporting_originals": [{"encoding":"hex", "byte_length":1, "content_hex":" 0"}]}),
        json!({"supporting_originals": [{"encoding":"hex", "byte_length":1, "content_hex":"é"}]}),
        json!({"supporting_originals": [{"encoding":"hex", "byte_length":1, "content_hex":"0g"}]}),
        json!({"supporting_originals": [{"encoding":"base64", "byte_length":1, "content_hex":"00"}]}),
    ] {
        assert!(
            original_bytes(&invalid).is_err(),
            "accepted invalid transport: {invalid}"
        );
    }
}
