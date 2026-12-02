use super::*;
use keelume_model::{RepoRelativePath, Sha256Digest};

impl EvidenceCompiler {
    /// Construct a Git observation, not evidence authority. App supplies the bytes
    /// from the selected object; complete capture/replay validates its use and bindings.
    pub fn observed_blob(
        path: RepoRelativePath,
        mode: u32,
        object_id: String,
        bytes: &[u8],
    ) -> Result<EvidenceInputEntryV1, EvidenceErrorV1> {
        if !matches!(mode, 0o100644 | 0o100755 | 0o120000)
            || object_id.len() != 40
            || !object_id
                .bytes()
                .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
        {
            return Err(EvidenceErrorV1::new(
                EvidenceErrorCodeV1::GitObjectMismatch,
                Some(EvidenceErrorObjectV1::Input(path.as_str().to_owned())),
            ));
        }
        Ok(EvidenceInputEntryV1 {
            path,
            git_mode: mode,
            git_object_id: object_id,
            content_digest: roots::digest(bytes),
        })
    }

    pub fn persisted_blob_matches(entry: &EvidenceInputEntryV1, bytes: &[u8]) -> bool {
        roots::digest(bytes) == entry.content_digest
    }

    /// Validate each process output before the next process is invoked.
    pub fn probe_text(
        success: bool,
        stdout: &[u8],
        stderr: &[u8],
    ) -> Result<String, EvidenceErrorV1> {
        if !success || !stderr.is_empty() {
            return Err(environment_failed());
        }
        let value = std::str::from_utf8(stdout).map_err(|_| environment_failed())?;
        let value = value.strip_suffix('\n').unwrap_or(value);
        if value.is_empty() || value.ends_with('\n') || value.contains('\0') {
            return Err(environment_failed());
        }
        Ok(value.to_owned())
    }

    pub fn observed_environment(
        operating_system: String,
        architecture: String,
        git_version: String,
        cargo_version: String,
        rust: &str,
    ) -> Result<(EvidenceEnvironmentV1, EvidenceToolchainV1), EvidenceErrorV1> {
        let mut release = None;
        let mut host = None;
        let mut llvm = None;
        for line in rust.lines() {
            if let Some(value) = line.strip_prefix("release: ") {
                release = Some(value.to_owned());
            } else if let Some(value) = line.strip_prefix("host: ") {
                host = Some(value.to_owned());
            } else if let Some(value) = line.strip_prefix("LLVM version: ") {
                llvm = Some(value.to_owned());
            }
        }
        Ok((
            EvidenceEnvironmentV1 {
                operating_system,
                architecture,
                declared_environment: Vec::new(),
            },
            EvidenceToolchainV1 {
                git_version,
                rust_release: release.ok_or_else(environment_failed)?,
                rust_host: host.ok_or_else(environment_failed)?,
                rust_llvm: llvm.ok_or_else(environment_failed)?,
                cargo_version,
            },
        ))
    }

    pub fn capture_read_set(
        declaration: &EvidenceInputDeclarationV1,
        entries: &[EvidenceInputEntryV1],
    ) -> Result<Sha256Digest, EvidenceErrorV1> {
        let external = declaration
            .external_inputs
            .iter()
            .map(roots::external_input)
            .collect::<Result<Vec<_>, _>>()?;
        let entries = entries
            .iter()
            .map(roots::input_entry)
            .collect::<Result<Vec<_>, _>>()?;
        roots::read_set(&entries, &external)
    }

    pub fn environment_roots(
        environment: &EvidenceEnvironmentV1,
        toolchain: &EvidenceToolchainV1,
    ) -> Result<(Sha256Digest, Sha256Digest), EvidenceErrorV1> {
        Ok((
            roots::environment(environment)?,
            roots::toolchain(toolchain)?,
        ))
    }

    pub fn capture_input_closure(
        obligation: &EvidenceVerificationObligationV1,
        read_set: &Sha256Digest,
        environment: &EvidenceEnvironmentV1,
        toolchain: &EvidenceToolchainV1,
    ) -> Result<Sha256Digest, EvidenceErrorV1> {
        let (environment, toolchain) = Self::environment_roots(environment, toolchain)?;
        roots::input_closure(
            obligation.obligation_root(),
            read_set,
            &environment,
            &toolchain,
            &roots::policy()?,
        )
    }
}

impl EvidenceStatsV1 {
    pub fn record_git_path(&mut self) -> Result<(), EvidenceErrorV1> {
        self.git_paths_resolved = checked_inc(self.git_paths_resolved)?;
        Ok(())
    }
    pub fn record_blob(&mut self, byte_count: u64) -> Result<(), EvidenceErrorV1> {
        self.git_blobs_hashed = checked_inc(self.git_blobs_hashed)?;
        self.input_bytes_hashed = checked_add(self.input_bytes_hashed, byte_count)?;
        Ok(())
    }
}

fn environment_failed() -> EvidenceErrorV1 {
    EvidenceErrorV1::new(
        EvidenceErrorCodeV1::EnvironmentProbeFailed,
        Some(EvidenceErrorObjectV1::Environment("host".to_owned())),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn observed_values_are_checked_without_io_or_authority_constructors() {
        let entry = EvidenceCompiler::observed_blob(
            RepoRelativePath::new("src/a.rs").unwrap(),
            0o100644,
            "1".repeat(40),
            b"abc",
        )
        .unwrap();
        assert_eq!(
            entry.content_digest().as_str(),
            "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert!(EvidenceCompiler::persisted_blob_matches(&entry, b"abc"));
        assert!(!EvidenceCompiler::persisted_blob_matches(&entry, b"abd"));
        for (mode, id) in [
            (0o160000, "1".repeat(40)),
            (0o100644, "A".repeat(40)),
            (0o100644, "1".repeat(39)),
        ] {
            assert_eq!(
                EvidenceCompiler::observed_blob(
                    RepoRelativePath::new("src/a.rs").unwrap(),
                    mode,
                    id,
                    b"abc"
                )
                .unwrap_err()
                .code,
                EvidenceErrorCodeV1::GitObjectMismatch
            );
        }
        for (success, stdout, stderr) in [
            (false, &b"v1"[..], &b""[..]),
            (true, &b"v1"[..], &b"warning"[..]),
            (true, &b"v1\n\n"[..], &b""[..]),
            (true, &b"v\0"[..], &b""[..]),
        ] {
            assert_eq!(
                EvidenceCompiler::probe_text(success, stdout, stderr)
                    .unwrap_err()
                    .code,
                EvidenceErrorCodeV1::EnvironmentProbeFailed
            );
        }
        assert_eq!(
            EvidenceCompiler::probe_text(true, b"v1\n", b"").unwrap(),
            "v1"
        );
        let mut stats = EvidenceStatsV1 {
            git_blobs_hashed: 2,
            input_bytes_hashed: u64::MAX,
            ..EvidenceStatsV1::default()
        };
        assert_eq!(
            stats.record_blob(1).unwrap_err().code,
            EvidenceErrorCodeV1::StatsOverflow
        );
        assert_eq!(stats.git_blobs_hashed, 3);
        assert_eq!(stats.input_bytes_hashed, u64::MAX);
    }
}
