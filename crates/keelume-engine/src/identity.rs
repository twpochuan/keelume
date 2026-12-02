//! Pure review identity policy and durable compatibility facts.
//!
//! The V2 section preserves the bounded governor's exact Codex-only contract;
//! it is not the new host-neutral protocol or permission to issue a write lease.
//! Source acquisition belongs to Application, never replay or this leaf.

use std::collections::BTreeSet;

use keelume_model::{ActorId, ActorRef, Sha256Digest, canonicalize_json_value_v1};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

/// New-generation declared production basis. This is a deterministic set of
/// declarations, not native authentication, cognitive independence or a lease.
/// Owners supply the actual predecessor, pre-participation content root and
/// admitted additions at their transaction cut; callers cannot choose an empty
/// predecessor instead of the owner's recorded history.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct DeclaredParticipantBasisV1 {
    protocol: String,
    schema_version: u64,
    generation_id: keelume_model::GenerationId,
    previous_root: Option<Sha256Digest>,
    content_root: Sha256Digest,
    participants: Vec<keelume_model::DeclaredContributionV1>,
    root: Sha256Digest,
}

impl DeclaredParticipantBasisV1 {
    /// Only adds complete rows. Empty input is a valid set operation, not proof
    /// that an owner's mandatory author/implementer was recorded. Exact request
    /// retries are resolved by the owner before constructing another successor.
    pub fn extend(
        generation_id: keelume_model::GenerationId,
        previous: Option<&Self>,
        content_root: Sha256Digest,
        additions: Vec<keelume_model::DeclaredContributionV1>,
    ) -> Result<Self, &'static str> {
        if previous.is_some_and(|basis| basis.generation_id != generation_id) {
            return Err("declared_participant_generation_mismatch");
        }
        let mut participants = previous.map_or_else(Vec::new, |basis| basis.participants.clone());
        participants.extend(additions);
        let mut rows = Vec::with_capacity(participants.len());
        for row in participants {
            let bytes = canonicalize_json_value_v1(&json!(&row))
                .map_err(|_| "declared_participant_canonicalization")?;
            keelume_model::DeclaredContributionV1::from_json_v1(&bytes)
                .map_err(|_| "declared_participant_shape")?;
            rows.push((bytes, row));
        }
        rows.sort_by(|left, right| left.0.cmp(&right.0));
        rows.dedup_by(|left, right| left.0 == right.0);
        let participants = rows.into_iter().map(|(_, row)| row).collect::<Vec<_>>();
        let previous_root = previous.map(|basis| basis.root.clone());
        let root = declared_participant_root(
            &generation_id,
            &previous_root,
            &content_root,
            &participants,
        )?;
        Ok(Self {
            protocol: keelume_model::NG_PROTOCOL.to_owned(),
            schema_version: 2,
            generation_id,
            previous_root,
            content_root,
            participants,
            root,
        })
    }

    pub fn generation_id(&self) -> &keelume_model::GenerationId {
        &self.generation_id
    }
    pub fn previous_root(&self) -> Option<&Sha256Digest> {
        self.previous_root.as_ref()
    }
    pub fn content_root(&self) -> &Sha256Digest {
        &self.content_root
    }
    pub fn participants(&self) -> &[keelume_model::DeclaredContributionV1] {
        &self.participants
    }
    pub fn root(&self) -> &Sha256Digest {
        &self.root
    }

    /// Shape/root decoding alone cannot establish lineage. Validate against the
    /// owner's actual prior state and decoded command additions, never values
    /// selected from this record to make it validate itself.
    pub fn validate_successor(
        &self,
        actual_previous: Option<&Self>,
        generation_id: &keelume_model::GenerationId,
        content_root: &Sha256Digest,
        additions: &[keelume_model::DeclaredContributionV1],
    ) -> Result<(), &'static str> {
        let expected = Self::extend(
            generation_id.clone(),
            actual_previous,
            content_root.clone(),
            additions.to_vec(),
        )?;
        if &expected != self {
            return Err("declared_participant_transition_mismatch");
        }
        Ok(())
    }

    /// Decode original bytes strictly. This does not authenticate declarations,
    /// establish completeness or validate their owner transition.
    pub fn from_json(bytes: &[u8]) -> Result<Self, &'static str> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Raw {
            protocol: String,
            schema_version: u64,
            generation_id: String,
            previous_root: Value,
            content_root: String,
            participants: Vec<Value>,
            root: String,
        }
        let value = keelume_model::canonical::parse_json_strict(bytes)
            .map_err(|_| "declared_participant_shape")?;
        // Value's Serde decoder otherwise permits a missing field as Null.
        if !value
            .as_object()
            .is_some_and(|object| object.contains_key("previous_root"))
        {
            return Err("declared_participant_shape");
        }
        let raw: Raw = serde_json::from_value(value).map_err(|_| "declared_participant_shape")?;
        if raw.protocol != keelume_model::NG_PROTOCOL || raw.schema_version != 2 {
            return Err("declared_participant_version");
        }
        let digest = |value| Sha256Digest::new(value).map_err(|_| "declared_participant_digest");
        let generation_id = keelume_model::GenerationId::new(raw.generation_id)
            .map_err(|_| "declared_participant_digest")?;
        let previous_root = match raw.previous_root {
            Value::Null => None,
            Value::String(value) => Some(digest(value)?),
            _ => return Err("declared_participant_shape"),
        };
        let content_root = digest(raw.content_root)?;
        let root = digest(raw.root)?;
        let mut participants = Vec::with_capacity(raw.participants.len());
        let mut previous_bytes: Option<Vec<u8>> = None;
        for value in raw.participants {
            let bytes =
                canonicalize_json_value_v1(&value).map_err(|_| "declared_participant_shape")?;
            if previous_bytes
                .as_ref()
                .is_some_and(|previous| previous >= &bytes)
            {
                return Err("declared_participant_order");
            }
            participants.push(
                keelume_model::DeclaredContributionV1::from_json_v1(&bytes)
                    .map_err(|_| "declared_participant_shape")?,
            );
            previous_bytes = Some(bytes);
        }
        if declared_participant_root(&generation_id, &previous_root, &content_root, &participants)?
            != root
        {
            return Err("declared_participant_root_mismatch");
        }
        Ok(Self {
            protocol: raw.protocol,
            schema_version: 2,
            generation_id,
            previous_root,
            content_root,
            participants,
            root,
        })
    }
}

fn declared_participant_root(
    generation_id: &keelume_model::GenerationId,
    previous_root: &Option<Sha256Digest>,
    content_root: &Sha256Digest,
    participants: &[keelume_model::DeclaredContributionV1],
) -> Result<Sha256Digest, &'static str> {
    let bytes = canonicalize_json_value_v1(&json!({
        "algorithm": "keelume-declared-participant-basis-v2",
        "protocol": keelume_model::NG_PROTOCOL,
        "schema_version": 2,
        "generation_id": generation_id,
        "previous_root": previous_root,
        "content_root": content_root,
        "participants": participants,
    }))
    .map_err(|_| "declared_participant_canonicalization")?;
    Ok(bytes_digest(&bytes))
}

/// Exact declared-reference exclusion only. Owners supply their actual fixed
/// production bases and additional exclusions (for example other occupied
/// slots, or included PASS reviewers and the release approver). This leaf does
/// not choose roles/slots, infer aliases, read sources or grant independence.
/// Review/courier observations never create production rows automatically.
pub fn declared_reference_is_excluded(
    generation_id: &keelume_model::GenerationId,
    reference: &keelume_model::DeclaredRef,
    participant_bases: &[&DeclaredParticipantBasisV1],
    owner_exclusions: &[keelume_model::DeclaredRef],
) -> Result<bool, &'static str> {
    // Check every input before reporting a match, so mixed generations cannot
    // be hidden by an early matching reference.
    if participant_bases
        .iter()
        .any(|basis| basis.generation_id() != generation_id)
    {
        return Err("declared_participant_generation_mismatch");
    }
    Ok(participant_bases.iter().any(|basis| {
        basis
            .participants()
            .iter()
            .any(|row| &row.declared_reference == reference)
    }) || owner_exclusions
        .iter()
        .any(|excluded| excluded == reference))
}

/// Relationship between source-qualified observations. Unknown never satisfies
/// independence. Namespace/model/ActorRef differences alone are not proof.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExecutorRelationV3 {
    Same,
    Different,
    Unknown,
}

pub fn executor_relation_v3(
    left: &keelume_model::ExecutorFactsV3,
    right: &keelume_model::ExecutorFactsV3,
) -> ExecutorRelationV3 {
    use ExecutorRelationV3::*;
    if left.schema_version != 3 || right.schema_version != 3 {
        return Unknown;
    }
    // An exact qualified key remains the same executor even when presented by
    // a different ActorRef or host display alias.
    if left.executor == right.executor {
        return Same;
    }
    if left.executor.qualification_domain != right.executor.qualification_domain
        || conflicting_source_keys(left, right)
    {
        return Unknown;
    }
    // The shared domain is a source producer's assertion of comparable,
    // injective executor keys. App must not accept it from request JSON.
    Different
}

fn conflicting_source_keys(
    left: &keelume_model::ExecutorFactsV3,
    right: &keelume_model::ExecutorFactsV3,
) -> bool {
    left.executor != right.executor
        && (left.actor == right.actor
            || (left.executor.qualification_domain == right.executor.qualification_domain
                && left.executor.namespace == right.executor.namespace
                && (left.context_id == right.context_id
                    || left.source.relative_path == right.source.relative_path)))
}

/// Candidate-local participation, sealed before the candidate/review root.
/// Owners retain applicable predecessors; this leaf never reads an owner state,
/// native log, environment variable, Store or callback.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ParticipantBasisV3 {
    schema_version: u64,
    previous_root: Option<Sha256Digest>,
    content_root: Sha256Digest,
    participants: Vec<keelume_model::ParticipantV3>,
    root: Sha256Digest,
}

impl ParticipantBasisV3 {
    /// New verified facts augment, never silently replace, known participation.
    /// An unresolved inherited row remains a blocker even if a caller omits it.
    pub fn extend(
        previous: Option<&Self>,
        content_root: Sha256Digest,
        actor: &ActorRef,
        observations: Vec<keelume_model::ParticipantV3>,
    ) -> Result<Self, &'static str> {
        if !observations
            .iter()
            .any(|row| &row.actor == actor && row.executor.is_some())
        {
            return Err("participant_actor_source_required");
        }
        let mut participants = previous.map_or_else(Vec::new, |basis| basis.participants.clone());
        participants.extend(observations);
        let mut rows = Vec::with_capacity(participants.len());
        for row in participants {
            if let Some(facts) = &row.executor {
                if facts.schema_version != 3 || facts.actor != row.actor {
                    return Err("participant_actor_mismatch");
                }
            }
            let bytes = canonicalize_json_value_v1(&json!(&row))
                .map_err(|_| "participant_canonicalization")?;
            // Public Rust values receive the same shape checks as replay.
            keelume_model::ParticipantV3::from_json_v3(&bytes).map_err(|_| "participant_shape")?;
            rows.push((bytes, row));
        }
        rows.sort_by(|a, b| a.0.cmp(&b.0));
        rows.dedup_by(|a, b| a.0 == b.0);
        let participants = rows.into_iter().map(|(_, row)| row).collect::<Vec<_>>();
        let previous_root = previous.map(|basis| basis.root.clone());
        let root = participant_root(&previous_root, &content_root, &participants)?;
        Ok(Self {
            schema_version: 3,
            previous_root,
            content_root,
            participants,
            root,
        })
    }

    pub fn root(&self) -> &Sha256Digest {
        &self.root
    }
    pub fn participants(&self) -> &[keelume_model::ParticipantV3] {
        &self.participants
    }
    pub fn content_root(&self) -> &Sha256Digest {
        &self.content_root
    }

    pub fn previous_root(&self) -> Option<&Sha256Digest> {
        self.previous_root.as_ref()
    }

    /// Owner replay supplies the actual predecessor and pre-participant content,
    /// not references taken from this record. Decoding a self-consistent root
    /// alone cannot prove that a transition retained its known authors.
    pub fn validate_successor(
        &self,
        previous: Option<&Self>,
        content_root: &Sha256Digest,
        actor: &ActorRef,
    ) -> Result<(), &'static str> {
        let expected = Self::extend(
            previous,
            content_root.clone(),
            actor,
            self.participants.clone(),
        )?;
        if &expected != self {
            return Err("participant_transition_mismatch");
        }
        Ok(())
    }

    pub fn independence_of(&self, reviewer: &keelume_model::ExecutorFactsV3) -> ExecutorRelationV3 {
        let mut relationship = ExecutorRelationV3::Different;
        // Conflicting observations of one actor/context remain unresolved;
        // neither alias is allowed to supply a new independent executor.
        for (index, left) in self.participants.iter().enumerate() {
            for right in &self.participants[index + 1..] {
                if let (Some(a), Some(b)) = (&left.executor, &right.executor) {
                    if conflicting_source_keys(a, b) {
                        relationship = ExecutorRelationV3::Unknown;
                    }
                }
            }
        }
        for participant in &self.participants {
            match participant
                .executor
                .as_ref()
                .map(|facts| executor_relation_v3(reviewer, facts))
            {
                Some(ExecutorRelationV3::Same) => return ExecutorRelationV3::Same,
                Some(ExecutorRelationV3::Different) => {}
                _ => relationship = ExecutorRelationV3::Unknown,
            }
        }
        relationship
    }

    /// Decode durable facts without acquiring today's native files. The caller
    /// must still check the predecessor/event transition, not merely this root.
    pub fn from_json(value: Value) -> Result<Self, &'static str> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Raw {
            schema_version: u64,
            previous_root: Value,
            content_root: String,
            participants: Vec<Value>,
            root: String,
        }
        let raw: Raw = serde_json::from_value(value).map_err(|_| "participant_shape")?;
        if raw.schema_version != 3 || raw.participants.is_empty() {
            return Err("participant_shape");
        }
        let digest = |value| Sha256Digest::new(value).map_err(|_| "participant_digest");
        let previous_root = match raw.previous_root {
            Value::Null => None,
            Value::String(value) => Some(digest(value)?),
            _ => return Err("participant_shape"),
        };
        let content_root = digest(raw.content_root)?;
        let root = digest(raw.root)?;
        let mut participants = Vec::new();
        let mut previous_bytes: Option<Vec<u8>> = None;
        for value in raw.participants {
            let bytes = canonicalize_json_value_v1(&value).map_err(|_| "participant_shape")?;
            if previous_bytes
                .as_ref()
                .is_some_and(|previous| previous >= &bytes)
            {
                return Err("participant_order");
            }
            let row = keelume_model::ParticipantV3::from_json_v3(&bytes)
                .map_err(|_| "participant_shape")?;
            if row
                .executor
                .as_ref()
                .is_some_and(|facts| facts.actor != row.actor)
            {
                return Err("participant_actor_mismatch");
            }
            participants.push(row);
            previous_bytes = Some(bytes);
        }
        if participant_root(&previous_root, &content_root, &participants)? != root {
            return Err("participant_root_mismatch");
        }
        Ok(Self {
            schema_version: 3,
            previous_root,
            content_root,
            participants,
            root,
        })
    }
}

fn participant_root(
    previous: &Option<Sha256Digest>,
    content: &Sha256Digest,
    participants: &[keelume_model::ParticipantV3],
) -> Result<Sha256Digest, &'static str> {
    let bytes = canonicalize_json_value_v1(&json!({
        "algorithm": "keelume-participant-basis-v3",
        "previous_root": previous, "content_root": content, "participants": participants,
    }))
    .map_err(|_| "participant_canonicalization")?;
    Ok(bytes_digest(&bytes))
}

/// Source-qualified modern result provenance. Application admits the original
/// final statement before constructing these facts for a Missing operation;
/// historical decoding never opens native files or grants a lease.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ReviewIdentityV3 {
    schema_version: u64,
    executor: keelume_model::ExecutorFactsV3,
    transmitter: ActorRef,
    owner_kind: String,
    candidate_root: Sha256Digest,
    participant_basis_root: Sha256Digest,
    disposition_digest: Sha256Digest,
    review_coverage_root: Option<Sha256Digest>,
    packet_index: Option<u64>,
}

impl ReviewIdentityV3 {
    /// Observations, not a request-facing trusted-facts escape hatch. The same
    /// strict decoder serves admitted observations and immutable replay.
    pub fn from_json(value: Value) -> Result<Self, &'static str> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Raw {
            schema_version: u64,
            executor: Value,
            transmitter: Value,
            owner_kind: String,
            candidate_root: String,
            participant_basis_root: String,
            disposition_digest: String,
            review_coverage_root: Value,
            packet_index: Value,
        }
        let raw: Raw = serde_json::from_value(value).map_err(|_| "review_identity_shape")?;
        let digest = |value| Sha256Digest::new(value).map_err(|_| "review_identity_digest");
        let review_coverage_root = match raw.review_coverage_root {
            Value::Null => None,
            Value::String(value) => Some(digest(value)?),
            _ => return Err("review_identity_shape"),
        };
        let packet_index = match raw.packet_index {
            Value::Null => None,
            value => Some(value.as_u64().ok_or("review_identity_shape")?),
        };
        let executor = keelume_model::ExecutorFactsV3::from_json_v3(
            &canonicalize_json_value_v1(&raw.executor).map_err(|_| "review_identity_shape")?,
        )
        .map_err(|_| "review_identity_shape")?;
        let packet_owner = matches!(raw.owner_kind.as_str(), "plan" | "work_package_spec");
        if raw.schema_version != 3
            || executor.source.record_line < 2
            || !matches!(
                raw.owner_kind.as_str(),
                "plan" | "work_package_spec" | "attempt" | "finding" | "release"
            )
            || packet_owner != review_coverage_root.is_some()
            || packet_owner != packet_index.is_some()
        {
            return Err("review_identity_shape");
        }
        Ok(Self {
            schema_version: 3,
            executor,
            transmitter: actor(&raw.transmitter)?,
            owner_kind: raw.owner_kind,
            candidate_root: digest(raw.candidate_root)?,
            participant_basis_root: digest(raw.participant_basis_root)?,
            disposition_digest: digest(raw.disposition_digest)?,
            review_coverage_root,
            packet_index,
        })
    }

    pub fn executor(&self) -> &keelume_model::ExecutorFactsV3 {
        &self.executor
    }
    pub fn reviewer(&self) -> &ActorRef {
        &self.executor.actor
    }
    pub fn transmitter(&self) -> &ActorRef {
        &self.transmitter
    }

    /// Exact native statement expected by App. It does not include its own
    /// report digest/result root, avoiding circular source commitments.
    pub fn statement(&self) -> Value {
        json!({"schema_version":3,"reviewer":self.reviewer(),"transmitter":self.transmitter,
            "owner_kind":self.owner_kind,"candidate_root":self.candidate_root,
            "participant_basis_root":self.participant_basis_root,"disposition_digest":self.disposition_digest,
            "review_coverage_root":self.review_coverage_root,"packet_index":self.packet_index})
    }

    pub(crate) fn validates(
        &self,
        kind: &str,
        reviewer: &ActorRef,
        candidate: &Sha256Digest,
        participants: &ParticipantBasisV3,
        disposition: &Sha256Digest,
        coverage: Option<&Sha256Digest>,
        packet_index: Option<u64>,
    ) -> bool {
        self.owner_kind == kind
            && self.reviewer() == reviewer
            && &self.candidate_root == candidate
            && &self.participant_basis_root == participants.root()
            && &self.disposition_digest == disposition
            && self.review_coverage_root.as_ref() == coverage
            && self.packet_index == packet_index
    }
}

/// Claimed durable facts. Decoding does not authenticate a live submission:
/// every missing-operation producer must additionally call source admission.
/// No lease consumer accepts this type.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ReviewIdentityV2 {
    schema_version: u64,
    source: CodexReviewSourceV2,
    reviewer: ActorRef,
    submitter: ActorRef,
    excluded_executor_ids: Vec<String>,
    binding_digest: Sha256Digest,
    kind: String,
    binding: Value,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CodexReviewSourceV2 {
    pub relative_path: String,
    pub final_line: u64,
    pub metadata_digest: String,
    pub report_digest: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireIdentity {
    schema_version: u64,
    source: CodexReviewSourceV2,
    reviewer: Value,
    submitter: Value,
    excluded_executor_ids: Vec<String>,
    binding_digest: String,
    kind: String,
    binding: Value,
}

impl ReviewIdentityV2 {
    pub fn from_json(value: Value) -> Result<Self, &'static str> {
        let raw: WireIdentity =
            serde_json::from_value(value).map_err(|_| "review_identity_shape")?;
        let facts = Self {
            schema_version: raw.schema_version,
            source: raw.source,
            kind: raw.kind,
            binding: raw.binding,
            reviewer: actor(&raw.reviewer)?,
            submitter: actor(&raw.submitter)?,
            excluded_executor_ids: raw.excluded_executor_ids,
            binding_digest: Sha256Digest::new(raw.binding_digest)
                .map_err(|_| "review_identity_binding")?,
        };
        facts.validate_shape()?;
        Ok(facts)
    }

    pub fn reviewer(&self) -> &ActorRef {
        &self.reviewer
    }
    pub fn submitter(&self) -> &ActorRef {
        &self.submitter
    }

    pub(crate) fn reviews_basis(
        &self,
        kind: &str,
        candidate: &Sha256Digest,
        coverage: &Sha256Digest,
    ) -> bool {
        self.kind == kind
            && self.binding.get("candidate_root").and_then(Value::as_str)
                == Some(candidate.as_str())
            && self
                .binding
                .get("review_coverage_root")
                .and_then(Value::as_str)
                == Some(coverage.as_str())
    }

    pub fn executor_id(&self) -> &str {
        self.reviewer
            .agent_id
            .as_ref()
            .expect("validated child mapping")
            .as_str()
    }

    pub(crate) fn validate_shape(&self) -> Result<(), &'static str> {
        if !matches!(self.kind.as_str(), "plan" | "work_package_spec" | "attempt")
            || !self.binding.is_object()
            || binding_digest(&self.kind, &self.binding)? != self.binding_digest
            || self.schema_version != 2
            || self.submitter.agent_id.is_some()
            || self.reviewer.session_id != self.submitter.session_id
            || self.reviewer.agent_id.is_none()
            || self.reviewer.agent_id.as_ref() == Some(&self.reviewer.session_id)
            || self.source.final_line < 2
            || self.source.relative_path.starts_with('/')
            || self
                .source
                .relative_path
                .split('/')
                .any(|part| part.is_empty() || part == "." || part == "..")
            || !self.source.relative_path.ends_with(".jsonl")
            || Sha256Digest::new(self.source.metadata_digest.clone()).is_err()
            || Sha256Digest::new(self.source.report_digest.clone()).is_err()
        {
            return Err("review_identity_shape");
        }
        let mut seen = BTreeSet::new();
        for id in &self.excluded_executor_ids {
            if ActorId::new(id.clone()).is_err() || !seen.insert(id) || id == self.executor_id() {
                return Err("review_identity_exclusions");
            }
        }
        if !self
            .excluded_executor_ids
            .iter()
            .any(|id| id == self.submitter.session_id.as_str())
            || self
                .excluded_executor_ids
                .windows(2)
                .any(|pair| pair[0] >= pair[1])
        {
            return Err("review_identity_exclusions");
        }
        Ok(())
    }

    pub(crate) fn validate_binding(
        &self,
        reviewer: &ActorRef,
        owner: &ActorRef,
        kind: &str,
        binding: &Value,
    ) -> Result<(), &'static str> {
        self.validate_shape()?;
        if &self.reviewer != reviewer
            || !self.independent_of(owner)
            || self.kind != kind
            || &self.binding != binding
            || self.binding_digest != binding_digest(kind, binding)?
        {
            return Err("review_identity_binding");
        }
        Ok(())
    }

    pub(crate) fn independent_of(&self, owner: &ActorRef) -> bool {
        let owner_id = owner
            .agent_id
            .as_ref()
            .unwrap_or(&owner.session_id)
            .as_str();
        self.executor_id() != owner_id
            && self.executor_id() != owner.session_id.as_str()
            && self.excluded_executor_ids.iter().any(|id| id == owner_id)
    }
}

pub fn binding_digest(kind: &str, binding: &Value) -> Result<Sha256Digest, &'static str> {
    let bytes = canonicalize_json_value_v1(&json!({
        "algorithm": "keelume-codex-review-binding-v2", "kind": kind, "binding": binding,
    }))
    .map_err(|_| "review_identity_canonicalization")?;
    Ok(bytes_digest(&bytes))
}

pub(crate) fn bytes_digest(bytes: &[u8]) -> Sha256Digest {
    Sha256Digest::new(format!("sha256:{:x}", Sha256::digest(bytes))).expect("SHA-256")
}

fn actor(value: &Value) -> Result<ActorRef, &'static str> {
    let bytes = canonicalize_json_value_v1(value).map_err(|_| "review_identity_actor")?;
    ActorRef::from_json_v1(&bytes).map_err(|_| "review_identity_actor")
}

pub(crate) fn independent(
    reviewer: &ActorRef,
    owner: &ActorRef,
    identity: Option<&ReviewIdentityV2>,
) -> bool {
    match identity {
        Some(facts) => facts.reviewer() == reviewer && facts.independent_of(owner),
        None => reviewer.session_id != owner.session_id,
    }
}

pub(crate) fn executor_key<'a>(
    reviewer: &'a ActorRef,
    identity: Option<&'a ReviewIdentityV2>,
) -> &'a str {
    identity.map_or(reviewer.session_id.as_str(), ReviewIdentityV2::executor_id)
}

// Planning persists this leaf data without depending on Review's policy types.
// V2 bytes stay unchanged. V3 keeps the participant basis and the actual
// original sources selected by Review, including sources of carried results.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(crate) struct PlanReviewSourceV3 {
    pub result_root: Sha256Digest,
    pub identity: ReviewIdentityV3,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(crate) struct PlanReviewProvenanceV3 {
    pub frozen_ref: keelume_model::PlanRef,
    pub candidate_semantic_digest: Sha256Digest,
    pub workspace_binding_digest: Sha256Digest,
    pub candidate_root: Sha256Digest,
    pub review_coverage_root: Sha256Digest,
    pub participant_basis_root: Sha256Digest,
    pub sources: Vec<PlanReviewSourceV3>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(untagged)]
pub(crate) enum PlanReviewProvenance {
    BoundedV2(PlanReviewProvenanceV2),
    ModernV3(PlanReviewProvenanceV3),
}

impl From<PlanReviewProvenanceV2> for PlanReviewProvenance {
    fn from(proof: PlanReviewProvenanceV2) -> Self {
        Self::BoundedV2(proof)
    }
}

impl PlanReviewProvenance {
    pub fn version(&self) -> u64 {
        match self {
            Self::BoundedV2(_) => 2,
            Self::ModernV3(_) => 3,
        }
    }
    pub fn frozen_ref(&self) -> &keelume_model::PlanRef {
        match self {
            Self::BoundedV2(p) => &p.frozen_ref,
            Self::ModernV3(p) => &p.frozen_ref,
        }
    }
    pub fn candidate_semantic_digest(&self) -> &Sha256Digest {
        match self {
            Self::BoundedV2(p) => &p.candidate_semantic_digest,
            Self::ModernV3(p) => &p.candidate_semantic_digest,
        }
    }
    pub fn workspace_binding_digest(&self) -> &Sha256Digest {
        match self {
            Self::BoundedV2(p) => &p.workspace_binding_digest,
            Self::ModernV3(p) => &p.workspace_binding_digest,
        }
    }
    pub fn review_coverage_root(&self) -> &Sha256Digest {
        match self {
            Self::BoundedV2(p) => &p.review_coverage_root,
            Self::ModernV3(p) => &p.review_coverage_root,
        }
    }
    pub fn participant_basis_root(&self) -> Option<&Sha256Digest> {
        match self {
            Self::BoundedV2(_) => None,
            Self::ModernV3(p) => Some(&p.participant_basis_root),
        }
    }
    pub fn validate(&self) -> Result<(), &'static str> {
        match self {
            Self::BoundedV2(p) => p.validate(),
            Self::ModernV3(p) => p.validate(),
        }
    }
    pub fn validate_participants(
        &self,
        basis: Option<&ParticipantBasisV3>,
    ) -> Result<(), &'static str> {
        if self.participant_basis_root() != basis.map(ParticipantBasisV3::root) {
            return Err("review_participant_basis_mismatch");
        }
        if let (Self::ModernV3(proof), Some(basis)) = (self, basis) {
            if proof.sources.iter().any(|source| {
                basis.independence_of(source.identity.executor()) != ExecutorRelationV3::Different
            }) {
                return Err("reviewer_identity_unproven");
            }
        }
        Ok(())
    }
    pub fn from_json(version: u64, value: Value) -> Result<Self, &'static str> {
        match version {
            2 => PlanReviewProvenanceV2::from_json(value).map(Self::BoundedV2),
            3 => PlanReviewProvenanceV3::from_json(value).map(Self::ModernV3),
            _ => Err("review_provenance_version"),
        }
    }
}

impl PlanReviewProvenanceV3 {
    fn validate(&self) -> Result<(), &'static str> {
        if self.sources.is_empty()
            || self
                .sources
                .windows(2)
                .any(|pair| pair[0].result_root >= pair[1].result_root)
            || self
                .sources
                .iter()
                .any(|source| source.identity.owner_kind != "plan")
        {
            return Err("review_provenance_sources");
        }
        Ok(())
    }

    fn from_json(value: Value) -> Result<Self, &'static str> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Raw {
            frozen_ref: Value,
            candidate_semantic_digest: String,
            workspace_binding_digest: String,
            candidate_root: String,
            review_coverage_root: String,
            participant_basis_root: String,
            sources: Vec<RawSource>,
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct RawSource {
            result_root: String,
            identity: Value,
        }
        let raw: Raw = serde_json::from_value(value).map_err(|_| "review_provenance_shape")?;
        let digest = |s| Sha256Digest::new(s).map_err(|_| "review_provenance_digest");
        let proof = Self {
            frozen_ref: keelume_model::PlanRef::from_json_v1(
                &canonicalize_json_value_v1(&raw.frozen_ref)
                    .map_err(|_| "review_provenance_shape")?,
            )
            .map_err(|_| "review_provenance_shape")?,
            candidate_semantic_digest: digest(raw.candidate_semantic_digest)?,
            workspace_binding_digest: digest(raw.workspace_binding_digest)?,
            candidate_root: digest(raw.candidate_root)?,
            review_coverage_root: digest(raw.review_coverage_root)?,
            participant_basis_root: digest(raw.participant_basis_root)?,
            sources: raw
                .sources
                .into_iter()
                .map(|s| {
                    Ok(PlanReviewSourceV3 {
                        result_root: digest(s.result_root)?,
                        identity: ReviewIdentityV3::from_json(s.identity)?,
                    })
                })
                .collect::<Result<Vec<_>, &'static str>>()?,
        };
        proof.validate()?;
        Ok(proof)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(crate) struct PlanReviewSourceV2 {
    pub result_root: Sha256Digest,
    pub identity: ReviewIdentityV2,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PlanReviewProvenanceV2 {
    pub(crate) frozen_ref: keelume_model::PlanRef,
    pub(crate) candidate_semantic_digest: Sha256Digest,
    pub(crate) workspace_binding_digest: Sha256Digest,
    pub(crate) candidate_root: Sha256Digest,
    pub(crate) review_coverage_root: Sha256Digest,
    pub(crate) sources: Vec<PlanReviewSourceV2>,
}

impl PlanReviewProvenanceV2 {
    pub(crate) fn validate(&self) -> Result<(), &'static str> {
        if self.sources.is_empty()
            || self
                .sources
                .windows(2)
                .any(|pair| pair[0].result_root >= pair[1].result_root)
        {
            return Err("review_provenance_sources");
        }
        for source in &self.sources {
            source.identity.validate_shape()?;
            if source.identity.kind != "plan" {
                return Err("review_provenance_kind");
            }
        }
        Ok(())
    }

    pub(crate) fn from_json(value: Value) -> Result<Self, &'static str> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Raw {
            frozen_ref: Value,
            candidate_semantic_digest: String,
            workspace_binding_digest: String,
            candidate_root: String,
            review_coverage_root: String,
            sources: Vec<RawSource>,
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct RawSource {
            result_root: String,
            identity: Value,
        }
        let raw: Raw = serde_json::from_value(value).map_err(|_| "review_provenance_shape")?;
        let digest = |s| Sha256Digest::new(s).map_err(|_| "review_provenance_digest");
        let proof = Self {
            frozen_ref: keelume_model::PlanRef::from_json_v1(
                &canonicalize_json_value_v1(&raw.frozen_ref)
                    .map_err(|_| "review_provenance_shape")?,
            )
            .map_err(|_| "review_provenance_shape")?,
            candidate_semantic_digest: digest(raw.candidate_semantic_digest)?,
            workspace_binding_digest: digest(raw.workspace_binding_digest)?,
            candidate_root: digest(raw.candidate_root)?,
            review_coverage_root: digest(raw.review_coverage_root)?,
            sources: raw
                .sources
                .into_iter()
                .map(|source| {
                    Ok(PlanReviewSourceV2 {
                        result_root: digest(source.result_root)?,
                        identity: ReviewIdentityV2::from_json(source.identity)?,
                    })
                })
                .collect::<Result<Vec<_>, &'static str>>()?,
        };
        proof.validate()?;
        Ok(proof)
    }
}
