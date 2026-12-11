//! Plain-text output.

use keelume_model::HostReport;

pub(crate) fn doctor(version: &str, host: &HostReport) -> String {
    format!(
        "Version: {version}\nTarget: {}\nGit: {}",
        host.target.triple(),
        host.git_version
    )
}

#[cfg(test)]
mod tests {
    use keelume_model::{HostReport, NativeTarget};

    #[test]
    fn doctor_lists_version_target_and_git() {
        let host = HostReport {
            target: NativeTarget::LinuxArm64,
            git_version: "2.47.1".to_owned(),
        };
        assert_eq!(
            super::doctor("2.0.0", &host),
            "Version: 2.0.0\nTarget: aarch64-unknown-linux-gnu\nGit: 2.47.1"
        );
    }
}
