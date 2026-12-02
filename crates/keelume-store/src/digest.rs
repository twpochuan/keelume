//! Canonical SHA-256 byte encoding.

pub(crate) fn sha256(bytes: &[u8]) -> keelume_model::Sha256Digest {
    use sha2::{Digest, Sha256};

    let bytes = Sha256::digest(bytes);
    let mut encoded = String::with_capacity(71);
    encoded.push_str("sha256:");
    for byte in bytes {
        use std::fmt::Write;
        write!(&mut encoded, "{byte:02x}").expect("writing into String cannot fail");
    }
    keelume_model::Sha256Digest::new(encoded).expect("SHA-256 encoder emits valid lexical bytes")
}
