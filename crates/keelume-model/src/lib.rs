//! Canonical Keelume data shared by the core and the CLI. This crate performs no I/O.

pub mod records;
pub mod report;

/// A platform that has a native Keelume release archive.
pub enum NativeTarget {
    MacArm64,
    LinuxX64,
    LinuxArm64,
    WindowsX64,
}

impl NativeTarget {
    /// Resolves Rust's `target_os`, `target_arch` and `target_env` names.
    pub fn from_host(os: &str, arch: &str, env: &str) -> Option<Self> {
        match (os, arch, env) {
            ("macos", "aarch64", "") => Some(Self::MacArm64),
            ("linux", "x86_64", "gnu") => Some(Self::LinuxX64),
            ("linux", "aarch64", "gnu") => Some(Self::LinuxArm64),
            ("windows", "x86_64", "msvc") => Some(Self::WindowsX64),
            _ => None,
        }
    }

    /// The Rust target triple that names this platform's release archive.
    pub fn triple(&self) -> &'static str {
        match self {
            Self::MacArm64 => "aarch64-apple-darwin",
            Self::LinuxX64 => "x86_64-unknown-linux-gnu",
            Self::LinuxArm64 => "aarch64-unknown-linux-gnu",
            Self::WindowsX64 => "x86_64-pc-windows-msvc",
        }
    }
}

/// What `keelume doctor` establishes about the host.
pub struct HostReport {
    pub target: NativeTarget,
    pub git_version: String,
}

#[cfg(test)]
mod tests {
    use super::NativeTarget;

    fn triple(os: &str, arch: &str, env: &str) -> Option<&'static str> {
        NativeTarget::from_host(os, arch, env).map(|target| target.triple())
    }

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
