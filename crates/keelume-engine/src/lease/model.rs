use keelume_model::path::PathRule;
use keelume_model::{
    AttemptId, DeclaredRef, GenerationId, GitHead, NG_PROTOCOL, ProjectId, Sha256Digest,
};
use serde::Serialize;

use crate::{CapsuleErrorCodeV1, CapsuleErrorV1, ExecutionObjectKeyV1};

use super::roots;

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ExecutionLeaseV1 {
    pub(super) schema_version: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) start_event: Option<Sha256Digest>,
    pub(super) protocol: &'static str,
    pub(super) generation_id: GenerationId,
    pub(super) project_id: ProjectId,
    pub(super) actor: DeclaredRef,
    pub(super) attempt_id: AttemptId,
    pub(super) capsule_digest: Sha256Digest,
    pub(super) action_context_digest: Sha256Digest,
    pub(super) active_root: Sha256Digest,
    pub(super) attempt_state_root: Sha256Digest,
    pub(super) attempt_record_root: Sha256Digest,
    pub(super) workspace_receipt_root: Sha256Digest,
    pub(super) workspace_head: GitHead,
    pub(super) context_generation: u64,
    pub(super) context_receipt_root: Sha256Digest,
    pub(super) allowed_rules: Vec<PathRule>,
    pub(super) protected_rules: Vec<PathRule>,
    pub(super) issued_at_ms: i64,
    pub(super) expires_at_ms: i64,
    pub(super) lease_root: Sha256Digest,
}

impl ExecutionLeaseV1 {
    pub fn protocol(&self) -> &'static str {
        self.protocol
    }

    pub fn generation_id(&self) -> &GenerationId {
        &self.generation_id
    }

    pub fn project_id(&self) -> &ProjectId {
        &self.project_id
    }

    pub fn actor(&self) -> &DeclaredRef {
        &self.actor
    }

    pub fn attempt_id(&self) -> &AttemptId {
        &self.attempt_id
    }

    pub fn start_event(&self) -> Option<&Sha256Digest> {
        self.start_event.as_ref()
    }

    pub(super) fn with_start_event(
        mut self,
        event: Option<Sha256Digest>,
    ) -> Result<Self, CapsuleErrorV1> {
        if let Some(event) = event {
            self.schema_version = 2;
            self.start_event = Some(event);
            self.lease_root = roots::lease_root(&self)?;
        }
        Ok(self)
    }

    pub fn capsule_digest(&self) -> &Sha256Digest {
        &self.capsule_digest
    }

    pub fn action_context_digest(&self) -> &Sha256Digest {
        &self.action_context_digest
    }

    pub fn active_root(&self) -> &Sha256Digest {
        &self.active_root
    }

    pub fn attempt_state_root(&self) -> &Sha256Digest {
        &self.attempt_state_root
    }

    pub fn attempt_record_root(&self) -> &Sha256Digest {
        &self.attempt_record_root
    }

    pub fn workspace_receipt_root(&self) -> &Sha256Digest {
        &self.workspace_receipt_root
    }

    pub fn workspace_head(&self) -> &GitHead {
        &self.workspace_head
    }

    pub const fn context_generation(&self) -> u64 {
        self.context_generation
    }

    pub fn context_receipt_root(&self) -> &Sha256Digest {
        &self.context_receipt_root
    }

    pub fn allowed_rules(&self) -> &[PathRule] {
        &self.allowed_rules
    }

    pub fn protected_rules(&self) -> &[PathRule] {
        &self.protected_rules
    }

    pub const fn issued_at_ms(&self) -> i64 {
        self.issued_at_ms
    }

    pub const fn expires_at_ms(&self) -> i64 {
        self.expires_at_ms
    }

    pub fn lease_root(&self) -> &Sha256Digest {
        &self.lease_root
    }

    pub(super) fn verify(&self) -> Result<(), CapsuleErrorV1> {
        let valid_ttl = self.issued_at_ms >= 0
            && self.expires_at_ms > self.issued_at_ms
            && self.expires_at_ms - self.issued_at_ms <= 300_000;
        if self.schema_version != (if self.start_event.is_some() { 2 } else { 1 })
            || self.protocol != NG_PROTOCOL
            || self.context_generation == 0
            || !valid_ttl
            || !rules_sorted_unique(&self.allowed_rules)
            || self.protected_rules != protected_rules()
            || roots::lease_root(self)? != self.lease_root
        {
            return Err(corrupt_lease(Some(self.lease_root.clone())));
        }
        Ok(())
    }
}

pub(super) fn protected_rules() -> Vec<PathRule> {
    vec![
        PathRule::Tree(
            keelume_model::RepoRelativePath::new(".keelume").expect("literal path is valid"),
        ),
        PathRule::Tree(
            keelume_model::RepoRelativePath::new(".git").expect("literal path is valid"),
        ),
    ]
}

pub(super) fn rules_sorted_unique(rules: &[PathRule]) -> bool {
    rules
        .windows(2)
        .all(|pair| rule_path(&pair[0]) < rule_path(&pair[1]))
        && rules.iter().all(|rule| matches!(rule, PathRule::Tree(_)))
}

pub(super) fn rule_path(rule: &PathRule) -> &keelume_model::RepoRelativePath {
    match rule {
        PathRule::Exact(path) | PathRule::Tree(path) => path,
    }
}

pub(super) fn corrupt_lease(root: Option<Sha256Digest>) -> CapsuleErrorV1 {
    CapsuleErrorV1::local(
        CapsuleErrorCodeV1::CorruptLease,
        Some(ExecutionObjectKeyV1::Lease { lease_root: root }),
    )
}
