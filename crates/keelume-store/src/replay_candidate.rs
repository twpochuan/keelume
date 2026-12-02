//! Untrusted replay-cache candidate data; never a verified authority view.

use keelume_model::artifact::ArtifactRef;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum AuthorityFileKindV1 {
    File,
    Directory,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AuthorityFileStampV1 {
    pub(crate) changed_ns: u64,
    pub(crate) device_id: u64,
    pub(crate) file_kind: AuthorityFileKindV1,
    pub(crate) inode: u64,
    pub(crate) length: u64,
    pub(crate) modified_ns: u64,
    pub(crate) relative_path: String,
}

#[derive(Clone, Debug)]
pub(crate) struct ReplayCandidate {
    pub(crate) generation_id: keelume_model::GenerationId,
    pub(crate) authority_file_stamps: Vec<AuthorityFileStampV1>,
    pub(crate) referenced_artifacts: BTreeMap<String, ArtifactRef>,
}

impl ReplayCandidate {
    pub(crate) fn authority_file_stamps(&self) -> &[AuthorityFileStampV1] {
        &self.authority_file_stamps
    }
}
