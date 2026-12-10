#![no_std]

extern crate alloc;

pub mod ports;

use keelume_model::NativeTarget;

/// Resolve the release target from Rust's operating system, architecture and ABI.
pub fn native_target(os: &str, arch: &str, abi: &str) -> Option<NativeTarget> {
    match (os, arch, abi) {
        ("macos", "aarch64", "") => Some(NativeTarget::MacArm64),
        ("linux", "x86_64", "gnu") => Some(NativeTarget::LinuxX64),
        ("linux", "aarch64", "gnu") => Some(NativeTarget::LinuxArm64),
        ("windows", "x86_64", "msvc") => Some(NativeTarget::WindowsX64),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::native_target;

    #[test]
    fn release_targets_have_their_archive_triples() {
        for (os, arch, abi, triple) in [
            ("macos", "aarch64", "", "aarch64-apple-darwin"),
            ("linux", "x86_64", "gnu", "x86_64-unknown-linux-gnu"),
            ("linux", "aarch64", "gnu", "aarch64-unknown-linux-gnu"),
            ("windows", "x86_64", "msvc", "x86_64-pc-windows-msvc"),
        ] {
            assert_eq!(native_target(os, arch, abi).unwrap().triple(), triple);
        }
    }

    #[test]
    fn unsupported_targets_have_no_archive() {
        for (os, arch, abi) in [
            ("macos", "x86_64", ""),
            ("linux", "aarch64", "musl"),
            ("windows", "x86_64", "gnu"),
        ] {
            assert!(native_target(os, arch, abi).is_none());
        }
    }
}
