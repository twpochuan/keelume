pub const ENVIRONMENT: &str = env!("KEELUME_FIXTURE_VALUE");
pub const BYTES: &[u8] = include_bytes!("payload.txt");
pub mod a {
    pub fn f() {}
}
