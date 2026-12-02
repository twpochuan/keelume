//! Repository-format checksum operations. Index checksum covers the raw body,
//! unlike object hashing, which also covers an object header.

use super::error::SaveGitError;
use keelume_model::candidate_save::{SaveObjectFormatV1, SaveObjectKindV1};
use sha2::Digest;

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub(crate) fn parse_hex(text: &str, width: usize) -> Result<Vec<u8>, SaveGitError> {
    if text.len() != width * 2
        || !text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(SaveGitError::EnvironmentChanged("invalid object ID".into()));
    }
    Ok(text
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            u8::from_str_radix(std::str::from_utf8(pair).expect("ASCII"), 16).expect("hex pair")
        })
        .collect())
}

pub(crate) fn checksum(format: SaveObjectFormatV1, bytes: &[u8]) -> Vec<u8> {
    match format {
        SaveObjectFormatV1::Sha1 => sha1::Sha1::digest(bytes).to_vec(),
        SaveObjectFormatV1::Sha256 => sha2::Sha256::digest(bytes).to_vec(),
    }
}

pub(crate) fn object_id(
    format: SaveObjectFormatV1,
    kind: SaveObjectKindV1,
    bytes: &[u8],
) -> Vec<u8> {
    let header = format!("{} {}\0", kind.git_name(), bytes.len());
    match format {
        SaveObjectFormatV1::Sha1 => {
            let mut hash = sha1::Sha1::new();
            hash.update(header.as_bytes());
            hash.update(bytes);
            hash.finalize().to_vec()
        }
        SaveObjectFormatV1::Sha256 => {
            let mut hash = sha2::Sha256::new();
            hash.update(header.as_bytes());
            hash.update(bytes);
            hash.finalize().to_vec()
        }
    }
}
