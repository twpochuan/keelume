//! Keelume's judgments over facts supplied by the caller. This crate performs no I/O.

pub mod check;
pub mod evidence;
mod guard;
pub mod root;

use keelume_model::{HostReport, triple};

/// Checks that the host is a supported native platform with a working Git.
pub fn doctor(
    os: &str,
    arch: &str,
    env: &str,
    git: Option<String>,
) -> Result<HostReport, &'static str> {
    let target = triple(os, arch, env).ok_or("this platform has no native Keelume release")?;
    let git_version = git.ok_or("Git is unavailable")?;
    Ok(HostReport {
        target,
        git_version,
    })
}

#[cfg(test)]
mod tests {
    use super::doctor;

    fn outcome(os: &str, vcs: Option<&'static str>) -> Result<(&'static str, String), String> {
        doctor(os, "x86_64", "gnu", vcs.map(str::to_owned))
            .map(|host| (host.target, host.git_version))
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
