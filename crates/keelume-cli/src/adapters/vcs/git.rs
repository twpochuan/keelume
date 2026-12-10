//! Git, run as a child process.

use keelume_core::ports::Vcs;
use std::process::Command;

pub(crate) struct Git;

impl Vcs for Git {
    fn version(&self) -> Option<String> {
        let output = Command::new("git").arg("--version").output().ok()?;
        if !output.status.success() {
            return None;
        }
        parse_version(&String::from_utf8_lossy(&output.stdout))
    }
}

/// Keeps only the dotted number from a banner such as `git version 2.47.1.windows.1`,
/// so that nothing else the tool prints can reach Keelume's output.
fn parse_version(banner: &str) -> Option<String> {
    let rest = banner.strip_prefix("git version ")?;
    let end = rest
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(rest.len());
    let number = rest[..end].trim_end_matches('.');
    (!number.is_empty()).then(|| number.to_owned())
}

#[cfg(test)]
mod tests {
    use super::parse_version;

    #[test]
    fn keeps_the_dotted_number_from_real_banners() {
        for (banner, number) in [
            ("git version 2.47.1\n", "2.47.1"),
            ("git version 2.39.5 (Apple Git-154)\n", "2.39.5"),
            ("git version 2.47.1.windows.1\n", "2.47.1"),
        ] {
            assert_eq!(parse_version(banner).as_deref(), Some(number));
        }
    }

    #[test]
    fn rejects_output_that_is_not_a_git_banner() {
        for banner in ["", "git version \n", "git version next\n", "hg 6.8\n"] {
            assert_eq!(parse_version(banner), None);
        }
    }
}
