use crate::error::{AppError, AppErrorSource, EvidenceAcquisitionError};
use std::{collections::BTreeMap, process::Command};

use keelume_model::{GitCommitId, RepoRelativePath};

use keelume_engine::evidence::{
    EvidenceErrorCodeV1, EvidenceErrorV1, EvidenceInputEntryV1, EvidenceStatsV1,
};

/// Observations from one Evidence acquisition, tied to exactly one repository.
/// Only immutable tree/blob facts are shared, never an entry's validity result.
/// Callers retain their complete ordered traversal and final freshness checks.
pub(crate) struct PersistedInputs<'a> {
    repository_root: &'a std::path::Path,
    trees: BTreeMap<(GitCommitId, RepoRelativePath), (u32, String)>,
    blobs: BTreeMap<String, keelume_model::Sha256Digest>,
}

impl<'a> PersistedInputs<'a> {
    pub(crate) fn new(repository_root: &'a std::path::Path) -> Self {
        Self {
            repository_root,
            trees: BTreeMap::new(),
            blobs: BTreeMap::new(),
        }
    }

    pub(crate) fn validate_persisted(
        &mut self,
        commit: &GitCommitId,
        entries: &[EvidenceInputEntryV1],
        stats: &mut EvidenceStatsV1,
    ) -> Result<(), EvidenceAcquisitionError> {
        for entry in entries {
            let key = (commit.clone(), entry.path().clone());
            if !self.trees.contains_key(&key) {
                stats.record_git_path()?;
                let output = Command::new("git")
                    .arg("-C")
                    .arg(self.repository_root)
                    .args([
                        "ls-tree",
                        "-z",
                        "--full-tree",
                        commit.as_str(),
                        "--",
                        entry.path().as_str(),
                    ])
                    .output()
                    .map_err(|error| {
                        EvidenceAcquisitionError::from(EvidenceErrorV1::store(
                            EvidenceErrorCodeV1::InvalidEvent,
                        ))
                        .with_cause(AppError::git_io(
                            "evidence_persisted_git_spawn",
                            self.repository_root,
                            error,
                        ))
                    })?;
                if !output.status.success() {
                    return Err(process_failure(
                        EvidenceErrorV1::store(EvidenceErrorCodeV1::InvalidEvent),
                        &output,
                    ));
                }
                let rows = output
                    .stdout
                    .split(|byte| *byte == 0)
                    .filter(|row| !row.is_empty())
                    .collect::<Vec<_>>();
                if rows.len() != 1 {
                    return Err(EvidenceErrorV1::store(EvidenceErrorCodeV1::InvalidEvent).into());
                }
                let tab = rows[0]
                    .iter()
                    .position(|byte| *byte == b'\t')
                    .ok_or_else(|| EvidenceErrorV1::store(EvidenceErrorCodeV1::InvalidEvent))?;
                let meta = std::str::from_utf8(&rows[0][..tab])
                    .map_err(|_| EvidenceErrorV1::store(EvidenceErrorCodeV1::InvalidEvent))?;
                let path = std::str::from_utf8(&rows[0][tab + 1..])
                    .map_err(|_| EvidenceErrorV1::store(EvidenceErrorCodeV1::InvalidEvent))?;
                let fields = meta.split(' ').collect::<Vec<_>>();
                if fields.len() != 3 || path != entry.path().as_str() || fields[1] != "blob" {
                    return Err(EvidenceErrorV1::store(EvidenceErrorCodeV1::InvalidEvent).into());
                }
                let mode = u32::from_str_radix(fields[0], 8)
                    .map_err(|_| EvidenceErrorV1::store(EvidenceErrorCodeV1::InvalidEvent))?;
                self.trees.insert(key.clone(), (mode, fields[2].to_owned()));
            }
            let (mode, object_id) = &self.trees[&key];
            if *mode != entry.git_mode() || object_id != entry.git_object_id() {
                return Err(EvidenceErrorV1::store(EvidenceErrorCodeV1::InvalidEvent).into());
            }
            let hashed_bytes = if !self.blobs.contains_key(object_id) {
                let blob = Command::new("git")
                    .arg("-C")
                    .arg(self.repository_root)
                    .args(["cat-file", "blob", object_id.as_str()])
                    .output()
                    .map_err(|error| {
                        EvidenceAcquisitionError::from(EvidenceErrorV1::store(
                            EvidenceErrorCodeV1::InvalidEvent,
                        ))
                        .with_cause(AppError::git_io(
                            "evidence_persisted_git_spawn",
                            self.repository_root,
                            error,
                        ))
                    })?;
                if !blob.status.success() {
                    return Err(process_failure(
                        EvidenceErrorV1::store(EvidenceErrorCodeV1::InvalidEvent),
                        &blob,
                    ));
                }
                // The Engine remains the sole owner of the content digest.
                let observed = keelume_engine::evidence::EvidenceCompiler::observed_blob(
                    entry.path().clone(),
                    *mode,
                    object_id.clone(),
                    &blob.stdout,
                )
                .map_err(|_| EvidenceErrorV1::store(EvidenceErrorCodeV1::InvalidEvent))?;
                self.blobs
                    .insert(object_id.clone(), observed.content_digest().clone());
                Some(blob.stdout.len() as u64)
            } else {
                None
            };
            if &self.blobs[object_id] != entry.content_digest() {
                return Err(EvidenceErrorV1::store(EvidenceErrorCodeV1::InvalidEvent).into());
            }
            if let Some(bytes) = hashed_bytes {
                stats.record_blob(bytes)?;
            }
        }
        Ok(())
    }
}

fn process_failure(
    domain: EvidenceErrorV1,
    output: &std::process::Output,
) -> EvidenceAcquisitionError {
    EvidenceAcquisitionError::from(domain).with_cause(
        AppError::new(
            AppErrorSource::Git,
            "command_failed",
            serde_json::json!({"exit_code": output.status.code()}),
            String::from_utf8_lossy(&output.stderr).into_owned(),
        )
        .with_stage("evidence_git_command"),
    )
}
