//! Canonical Keelume data shared by the core and the CLI. This crate performs no I/O.

pub mod records;
pub mod report;

/// The release triple for Rust's `target_os`, `target_arch` and `target_env` names.
pub fn triple(os: &str, arch: &str, env: &str) -> Option<&'static str> {
    match (os, arch, env) {
        ("macos", "aarch64", "") => Some("aarch64-apple-darwin"),
        ("linux", "x86_64", "gnu") => Some("x86_64-unknown-linux-gnu"),
        ("linux", "aarch64", "gnu") => Some("aarch64-unknown-linux-gnu"),
        ("windows", "x86_64", "msvc") => Some("x86_64-pc-windows-msvc"),
        _ => None,
    }
}

/// What `keelume doctor` establishes about the host.
pub struct HostReport {
    pub target: &'static str,
    pub git_version: String,
}

#[cfg(test)]
mod tests {
    use super::triple;

    #[test]
    fn each_release_platform_resolves_to_its_triple() {
        assert_eq!(triple("macos", "aarch64", ""), Some("aarch64-apple-darwin"));
        assert_eq!(
            triple("linux", "x86_64", "gnu"),
            Some("x86_64-unknown-linux-gnu")
        );
        assert_eq!(
            triple("linux", "aarch64", "gnu"),
            Some("aarch64-unknown-linux-gnu")
        );
        assert_eq!(
            triple("windows", "x86_64", "msvc"),
            Some("x86_64-pc-windows-msvc")
        );
    }

    #[test]
    fn platforms_without_an_archive_do_not_resolve() {
        assert_eq!(triple("macos", "x86_64", ""), None);
        assert_eq!(triple("linux", "x86_64", "musl"), None);
        assert_eq!(triple("windows", "x86_64", "gnu"), None);
        assert_eq!(triple("windows", "aarch64", "msvc"), None);
    }
}
