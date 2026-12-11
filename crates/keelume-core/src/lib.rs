//! Keelume's judgments over facts supplied by the caller. This crate performs no I/O.

pub mod check;
pub mod evidence;
mod guard;
pub mod ports;
pub mod root;

use keelume_model::{HostReport, NativeTarget};
use ports::Vcs;
use std::fmt;

/// Why `keelume doctor` cannot vouch for the host.
pub enum DoctorError {
    UnsupportedPlatform,
    GitUnavailable,
}

impl fmt::Display for DoctorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::UnsupportedPlatform => "this platform has no native Keelume release",
            Self::GitUnavailable => "Git is unavailable",
        })
    }
}

/// Checks that the host is a supported native platform with a working Git.
pub fn doctor(os: &str, arch: &str, env: &str, vcs: &dyn Vcs) -> Result<HostReport, DoctorError> {
    let target = NativeTarget::from_host(os, arch, env).ok_or(DoctorError::UnsupportedPlatform)?;
    let git_version = vcs.version().ok_or(DoctorError::GitUnavailable)?;
    Ok(HostReport {
        target,
        git_version,
    })
}

#[cfg(test)]
mod tests {
    use super::{doctor, ports::Vcs};

    struct FakeVcs(Option<&'static str>);

    impl Vcs for FakeVcs {
        fn version(&self) -> Option<String> {
            self.0.map(str::to_owned)
        }
    }

    fn outcome(os: &str, vcs: Option<&'static str>) -> Result<(&'static str, String), String> {
        doctor(os, "x86_64", "gnu", &FakeVcs(vcs))
            .map(|host| (host.target.triple(), host.git_version))
            .map_err(|error| error.to_string())
    }

    #[test]
    fn a_supported_host_with_git_is_reported() {
        assert_eq!(
            outcome("linux", Some("2.47.1")),
            Ok(("x86_64-unknown-linux-gnu", "2.47.1".to_owned()))
        );
    }

    #[test]
    fn an_unsupported_platform_outranks_a_missing_git() {
        let expected = Err("this platform has no native Keelume release".to_owned());
        assert_eq!(outcome("freebsd", Some("2.47.1")), expected);
        assert_eq!(outcome("freebsd", None), expected);
    }

    #[test]
    fn a_host_without_git_is_refused() {
        assert_eq!(outcome("linux", None), Err("Git is unavailable".to_owned()));
    }
}
