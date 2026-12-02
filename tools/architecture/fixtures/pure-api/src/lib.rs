//! Finite Clippy API-guard witness; never executed or linked into the product.

pub fn explicit_facts(contents: &str, observed_at: i64) -> (usize, i64) {
    (contents.len(), observed_at)
}

#[cfg(feature = "impure")]
pub fn forbidden_observations() {
    let _ = std::fs::read_to_string("unused");
    let _ = std::fs::canonicalize("unused");
    let _ = std::process::Command::new("unused");
    let _ = std::env::var("KEELUME_PURE_API_UNUSED");
    let _ = std::time::SystemTime::now();
}
