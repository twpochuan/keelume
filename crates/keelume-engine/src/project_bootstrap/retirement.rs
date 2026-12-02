//! One exact-cut retirement declaration in the existing Bootstrap owner.
//!
//! Declared references are cooperative statements, not authentication. Version 1
//! supports only an unconditional declaration for one exact subject: it does not
//! parse free-text conditions, implement expiry, issue reusable grants, or borrow
//! Plan/Save authority. App must qualify source/Git/closure and actual cleanup
//! observations under the writer; these pure values do not establish membership.

use keelume_model::artifact::ArtifactRef;
use keelume_model::canonical::{CanonicalPayload, ContentRefV1, parse_json_strict};
use keelume_model::current::profile::{CurrentOwner, CurrentProfile};
use keelume_model::current::{
    BeforeRoots, CurrentEventEnvelopeV1, CurrentEventPayload, OwnerDelta, OwnerRoot, OwnerState,
    check_roots,
};
use keelume_model::event::{EventReceipt, OperationAddress, OperationKey, StoredEvent};
use keelume_model::{
    CanonicalEventCutV1, CanonicalSegmentPositionV1, DeclaredRef, GenerationId, NG_PROTOCOL,
    ObjectRef, OperationEpoch, ProjectId, Sha256Digest, ValidatedText, canonicalize_json_value_v1,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{
    BootstrapCurrentV2, ProjectBootstrapErrorCodeV1 as Code, ProjectBootstrapErrorV1 as Error,
};

use super::policy::{COMPLETE_OWNER_VERSIONS, supports_complete_profile};

const ACTION: &str = "keelume.history.retired.v1";

/// Complete preview subject. Its constructor checks representation only.
/// The plan is the immutable closure/deletion original, excluding this later
/// request and declaration so that neither B nor the plan points to future E.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct BootstrapRetirementSubjectV1 {
    project_id: ProjectId,
    project_artifact: ArtifactRef,
    profile: CurrentProfile,
    source: CanonicalEventCutV1,
    history_before: CanonicalEventCutV1,
    history_start: CanonicalSegmentPositionV1,
    source_operation_epoch: OperationEpoch,
    source_retired_through: u64,
    retired_through: u64,
    source_roots: Vec<OwnerRoot>,
    target_roots: Vec<OwnerRoot>,
    retention_plan: ContentRefV1,
}

impl BootstrapRetirementSubjectV1 {
    pub fn new(
        project_id: ProjectId,
        project_artifact: ArtifactRef,
        profile: CurrentProfile,
        source: CanonicalEventCutV1,
        history_before: CanonicalEventCutV1,
        history_start: CanonicalSegmentPositionV1,
        source_operation_epoch: OperationEpoch,
        source_retired_through: u64,
        retired_through: u64,
        source_roots: Vec<OwnerRoot>,
        target_roots: Vec<OwnerRoot>,
        retention_plan: ContentRefV1,
    ) -> Result<Self, Error> {
        let subject = Self {
            project_id,
            project_artifact,
            profile,
            source,
            history_before,
            history_start,
            source_operation_epoch,
            source_retired_through,
            retired_through,
            source_roots,
            target_roots,
            retention_plan,
        };
        subject.validate()?;
        Ok(subject)
    }

    pub fn from_json(bytes: &[u8]) -> Result<Self, Error> {
        Self::from_value(parse_json_strict(bytes).map_err(invalid)?)
    }

    fn from_value(value: Value) -> Result<Self, Error> {
        let raw: RawSubject = serde_json::from_value(value).map_err(invalid)?;
        Self::new(
            ProjectId::new(raw.project_id).map_err(invalid)?,
            ArtifactRef::from_json(
                &canonicalize_json_value_v1(&raw.project_artifact).map_err(invalid)?,
            )
            .map_err(invalid)?,
            CurrentProfile::from_json(&canonicalize_json_value_v1(&raw.profile).map_err(invalid)?)
                .map_err(invalid)?,
            raw.source.checked()?,
            raw.history_before.checked()?,
            CanonicalSegmentPositionV1 {
                ordinal: raw.history_start.ordinal,
                byte_boundary: raw.history_start.byte_boundary,
            },
            OperationEpoch::new(raw.source_operation_epoch).map_err(invalid)?,
            raw.source_retired_through,
            raw.retired_through,
            raw.source_roots
                .into_iter()
                .map(RawRoot::checked)
                .collect::<Result<_, _>>()?,
            raw.target_roots
                .into_iter()
                .map(RawRoot::checked)
                .collect::<Result<_, _>>()?,
            ContentRefV1::from_value(raw.retention_plan).map_err(invalid)?,
        )
    }

    fn validate(&self) -> Result<(), Error> {
        check_roots(&self.profile, &self.source_roots).map_err(invalid)?;
        check_roots(&self.profile, &self.target_roots).map_err(invalid)?;
        let c = &self.source;
        let h = &self.history_before;
        if !supports_complete_profile(&self.profile)
            || self.project_artifact.protocol != NG_PROTOCOL
            || self.project_artifact.path != ".keelume/project.md"
            || c.sequence == 0
            || c.sequence == u64::MAX
            || c.event_digest.is_none()
            || c.encoded_byte_count == 0
            || h.sequence > c.sequence
            || h.encoded_byte_count > c.encoded_byte_count
            || (h.sequence == c.sequence && h != c)
            || self.history_start.byte_boundary != 0
            || (h.sequence == 0
                && (h.event_digest.is_some()
                    || h.encoded_byte_count != 0
                    || self.history_start.ordinal != 0))
            || (h.sequence != 0
                && (h.event_digest.is_none()
                    || h.encoded_byte_count == 0
                    || self.history_start.ordinal == 0))
            || self.source_retired_through >= self.source_operation_epoch.get()
            || self.retired_through < self.source_retired_through
            || self.retired_through > self.source_operation_epoch.get()
        {
            return Err(invalid("invalid complete retirement subject"));
        }
        Ok(())
    }

    pub fn root(&self) -> Result<Sha256Digest, Error> {
        self.validate()?;
        digest(json!({"domain":"keelume/bootstrap/retirement-subject/v1", "subject":self}))
    }
    pub fn project_id(&self) -> &ProjectId {
        &self.project_id
    }
    pub fn generation_id(&self) -> &GenerationId {
        &self.project_artifact.generation_id
    }
    pub fn project_artifact(&self) -> &ArtifactRef {
        &self.project_artifact
    }
    pub fn profile(&self) -> &CurrentProfile {
        &self.profile
    }
    pub fn source(&self) -> &CanonicalEventCutV1 {
        &self.source
    }
    pub fn history_before(&self) -> &CanonicalEventCutV1 {
        &self.history_before
    }
    pub fn history_start(&self) -> &CanonicalSegmentPositionV1 {
        &self.history_start
    }
    pub fn source_operation_epoch(&self) -> OperationEpoch {
        self.source_operation_epoch
    }
    pub fn source_retired_through(&self) -> u64 {
        self.source_retired_through
    }
    pub fn retired_through(&self) -> u64 {
        self.retired_through
    }
    pub fn source_roots(&self) -> &[OwnerRoot] {
        &self.source_roots
    }
    pub fn target_roots(&self) -> &[OwnerRoot] {
        &self.target_roots
    }
    pub fn retention_plan(&self) -> &ContentRefV1 {
        &self.retention_plan
    }
}

/// No native identity, registry or reusable token is implied. Complete originals
/// remain exact text; a source reference does not authenticate their author.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DeclaredBootstrapRetirementV1 {
    Human {
        issuer_reference: DeclaredRef,
        subject_root: Sha256Digest,
        source_reference: ValidatedText,
        original_text: String,
    },
    Delegated {
        issuer_reference: DeclaredRef,
        delegate_reference: DeclaredRef,
        subject_root: Sha256Digest,
        source_reference: ValidatedText,
        original_text: String,
        delegation_source_reference: ValidatedText,
        delegation_original_text: String,
    },
}

impl DeclaredBootstrapRetirementV1 {
    fn from_value(value: Value) -> Result<Self, Error> {
        let raw: RawDeclaration = serde_json::from_value(value).map_err(invalid)?;
        let reference = |value| DeclaredRef::new(value).map_err(invalid);
        let text = |value| ValidatedText::new(value).map_err(invalid);
        Ok(match raw {
            RawDeclaration::Human {
                issuer_reference,
                subject_root,
                source_reference,
                original_text,
            } => {
                check_original(&original_text)?;
                Self::Human {
                    issuer_reference: reference(issuer_reference)?,
                    subject_root: Sha256Digest::new(subject_root).map_err(invalid)?,
                    source_reference: text(source_reference)?,
                    original_text,
                }
            }
            RawDeclaration::Delegated {
                issuer_reference,
                delegate_reference,
                subject_root,
                source_reference,
                original_text,
                delegation_source_reference,
                delegation_original_text,
            } => {
                check_original(&original_text)?;
                check_original(&delegation_original_text)?;
                Self::Delegated {
                    issuer_reference: reference(issuer_reference)?,
                    delegate_reference: reference(delegate_reference)?,
                    subject_root: Sha256Digest::new(subject_root).map_err(invalid)?,
                    source_reference: text(source_reference)?,
                    original_text,
                    delegation_source_reference: text(delegation_source_reference)?,
                    delegation_original_text,
                }
            }
        })
    }

    fn check(&self, actor: &DeclaredRef, subject: &Sha256Digest) -> Result<(), Error> {
        let (decision_actor, expected) = match self {
            Self::Human {
                issuer_reference,
                subject_root,
                ..
            } => (issuer_reference, subject_root),
            Self::Delegated {
                delegate_reference,
                subject_root,
                ..
            } => (delegate_reference, subject_root),
        };
        if actor != decision_actor || subject != expected {
            return Err(Error::new(
                Code::RetirementAuthorityMismatch,
                "declared issuer/delegate or exact retirement subject differs",
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BootstrapRetirementRequestV1 {
    actor_reference: DeclaredRef,
    operation_id: Sha256Digest,
    subject: BootstrapRetirementSubjectV1,
    declaration: DeclaredBootstrapRetirementV1,
}

impl BootstrapRetirementRequestV1 {
    pub fn from_json(bytes: &[u8]) -> Result<Self, Error> {
        let raw: RawRequest =
            serde_json::from_value(parse_json_strict(bytes).map_err(invalid)?).map_err(invalid)?;
        if raw.schema_version != 1 || raw.protocol != NG_PROTOCOL {
            return Err(invalid(
                "retirement requires schema_version 1 and keelume/1",
            ));
        }
        let subject = BootstrapRetirementSubjectV1::from_value(raw.subject)?;
        if GenerationId::new(raw.generation_id).map_err(invalid)? != *subject.generation_id()
            || ProjectId::new(raw.project_id).map_err(invalid)? != subject.project_id
            || OperationEpoch::new(raw.operation_epoch).map_err(invalid)?
                != subject.source_operation_epoch
        {
            return Err(invalid(
                "retirement envelope differs from its complete subject",
            ));
        }
        let value = Self {
            actor_reference: DeclaredRef::new(raw.actor_reference).map_err(invalid)?,
            operation_id: Sha256Digest::new(raw.operation_id).map_err(invalid)?,
            subject,
            declaration: DeclaredBootstrapRetirementV1::from_value(raw.declaration)?,
        };
        value
            .declaration
            .check(&value.actor_reference, &value.subject.root()?)?;
        Ok(value)
    }

    pub fn subject(&self) -> &BootstrapRetirementSubjectV1 {
        &self.subject
    }
    pub fn operation_id(&self) -> &Sha256Digest {
        &self.operation_id
    }
    pub fn actor_reference(&self) -> &DeclaredRef {
        &self.actor_reference
    }
    pub fn declaration(&self) -> &DeclaredBootstrapRetirementV1 {
        &self.declaration
    }
    pub fn operation_key(&self) -> OperationKey {
        OperationKey {
            generation_id: self.subject.generation_id().clone(),
            operation_epoch: self.subject.source_operation_epoch,
            operation_id: self.operation_id.clone(),
        }
    }
    pub fn canonical_request(&self) -> Result<CanonicalPayload, Error> {
        payload(json!({
            "schema_version":1, "protocol":NG_PROTOCOL,
            "project_id":self.subject.project_id, "generation_id":self.subject.generation_id(),
            "operation_epoch":self.subject.source_operation_epoch, "operation_id":self.operation_id,
            "actor_reference":self.actor_reference, "subject":self.subject,
            "declaration":self.declaration,
        }))
    }
    pub fn request_fingerprint(&self) -> Result<Sha256Digest, Error> {
        digest(json!({"domain":"keelume/bootstrap/retirement-request/v1",
            "request":self.canonical_request()?.as_value()}))
    }

    fn check_identity(&self, current: &BootstrapCurrentV2) -> Result<(), Error> {
        if current.generation_id() != self.subject.generation_id() {
            return Err(Error::new(
                Code::GenerationMismatch,
                "retirement generation differs",
            ));
        }
        if current.project().id != self.subject.project_id {
            return Err(Error::new(
                Code::ProjectMismatch,
                "retirement Project differs",
            ));
        }
        Ok(())
    }

    /// Only a still-Missing operation uses admission. actual_subject and the
    /// named unfinished item must come from App's checked current B/E, plan and
    /// actual source-bound cleanup observations, never CLI booleans. That
    /// producer is a separate integration obligation; None is not proof by itself.
    pub fn prepare(
        &self,
        current: &BootstrapCurrentV2,
        actual_subject: &BootstrapRetirementSubjectV1,
        unfinished_cleanup: Option<&OperationKey>,
    ) -> Result<PreparedBootstrapRetirementV1, Error> {
        self.check_identity(current)?;
        current.require_current_operation_epoch(self.subject.source_operation_epoch)?;
        self.declaration
            .check(&self.actor_reference, &self.subject.root()?)?;
        if actual_subject != &self.subject
            || current.root() != &self.subject.source_roots[0].root
            || current.retired_through() != self.subject.source_retired_through
        {
            return Err(Error::new(
                Code::RetirementSubjectStale,
                "retirement preview no longer matches the exact current source",
            ));
        }
        if unfinished_cleanup.is_some() {
            return Err(Error::new(
                Code::RetirementCleanupPending,
                "finish the named previous retirement cleanup before another retirement",
            ));
        }
        self.expected_transition(current)
    }

    fn expected_transition(
        &self,
        current: &BootstrapCurrentV2,
    ) -> Result<PreparedBootstrapRetirementV1, Error> {
        self.check_identity(current)?;
        self.subject.validate()?;
        // Only these explicit historical facts are substituted. The immutable
        // Project/provenance remains the independently decoded Bootstrap genesis.
        let source = current.at_retirement_source(
            self.subject.source_operation_epoch,
            self.subject.source_retired_through,
        )?;
        if source.root() != &self.subject.source_roots[0].root {
            return Err(replay("retirement original Bootstrap source root differs"));
        }
        let next = source.prepare_retention(source.root(), self.subject.retired_through)?;
        if next.root() != &self.subject.target_roots[0].root {
            return Err(replay("retirement target Bootstrap root differs"));
        }
        Ok(PreparedBootstrapRetirementV1 {
            request: self.clone(),
            next,
        })
    }

    /// A Store-qualified retained E is checked before epoch classification.
    /// Missing in an old epoch cannot reopen an operation or grant cleanup.
    pub fn probe_current_operation(
        &self,
        current: &BootstrapCurrentV2,
        located: Option<(&StoredEvent, &CurrentEventPayload)>,
    ) -> Result<Option<BootstrapRetirementReceiptV1>, Error> {
        self.check_identity(current)?;
        if let Some((event, logical)) = located {
            return self.completed_receipt(current, event, logical).map(Some);
        }
        current.require_current_operation_epoch(self.subject.source_operation_epoch)?;
        Ok(None)
    }

    /// Exact validates the original declaration and result, not fresh admission
    /// at a later cut. Store must separately prove canonical original membership
    /// and retained source bindings; installation must check the actual C/B/E.
    /// Sibling owners must validate their own compacted states and roots. App/Store
    /// must match each named reference to that exact B's owner/version/root;
    /// an arbitrary B digest in an otherwise matching E is not qualified here.
    pub fn completed_receipt(
        &self,
        current: &BootstrapCurrentV2,
        event: &StoredEvent,
        logical: &CurrentEventPayload,
    ) -> Result<BootstrapRetirementReceiptV1, Error> {
        self.check_identity(current)?;
        let envelope = CurrentEventEnvelopeV1::from_payload(&event.payload).map_err(replay)?;
        envelope.validate_event_identity(event).map_err(replay)?;
        logical.validate().map_err(replay)?;
        logical.validate_event_identity(event).map_err(replay)?;
        if logical.operation_address != OperationAddress::Public(self.operation_key()) {
            return Err(replay(
                "located retirement has another complete operation key",
            ));
        }
        if logical.request_fingerprint != self.request_fingerprint()? {
            return Err(Error::new(
                Code::OperationConflict,
                "retirement operation has another complete request",
            ));
        }
        let prepared = self.expected_transition(current)?;
        let transition = envelope
            .retirement()
            .ok_or_else(|| replay("retirement E lacks its C/B transition"))?;
        let body = logical.to_body_payload().map_err(replay)?;
        let rebuilt = CurrentEventEnvelopeV1::new_retirement(
            logical,
            ContentRefV1::new(
                crate::compile::sha256(body.as_bytes()),
                body.as_bytes().len() as u64,
            )
            .map_err(replay)?,
            transition.clone(),
        )
        .map_err(replay)?;
        let expected = prepared.current_payload()?;
        if event.schema_version != 1
            || event.protocol != NG_PROTOCOL
            || event.actor != self.actor_reference
            || event.action != prepared.event_action()
            || event.subjects != prepared.event_subjects()
            || event.artifacts.as_slice() != std::slice::from_ref(&self.subject.project_artifact)
            || transition.source() != &self.subject.source
            || rebuilt != envelope
            || logical != &expected
            || current.operation_epoch() < prepared.next.operation_epoch()
            || current.retired_through() < prepared.next.retired_through()
            || (current.operation_epoch() == prepared.next.operation_epoch()
                && current.root() != prepared.next.root())
        {
            return Err(replay(
                "retirement original event, complete result or current progression differs",
            ));
        }
        Ok(BootstrapRetirementReceiptV1 {
            schema_version: 1,
            protocol: NG_PROTOCOL,
            owner: "project_bootstrap",
            project_id: self.subject.project_id.clone(),
            operation: self.operation_key(),
            subject_root: self.subject.root()?,
            event: EventReceipt::from(event),
            commitment_root: prepared.next.root().clone(),
            next_operation_epoch: prepared.next.operation_epoch(),
            retired_through: prepared.next.retired_through(),
        })
    }
}

#[derive(Clone, Debug)]
pub struct PreparedBootstrapRetirementV1 {
    request: BootstrapRetirementRequestV1,
    next: BootstrapCurrentV2,
}

impl PreparedBootstrapRetirementV1 {
    pub fn request(&self) -> &BootstrapRetirementRequestV1 {
        &self.request
    }
    pub fn next_bootstrap(&self) -> &BootstrapCurrentV2 {
        &self.next
    }
    pub fn owner_state(&self) -> Result<OwnerState, Error> {
        self.next.owner_state()
    }
    pub fn event_action(&self) -> ValidatedText {
        ValidatedText::new(ACTION).expect("fixed action")
    }
    pub fn event_subjects(&self) -> Vec<ObjectRef> {
        vec![ObjectRef::Project {
            project_id: self.request.subject.project_id.clone(),
        }]
    }
    pub fn event_artifacts(&self) -> Vec<ArtifactRef> {
        vec![self.request.subject.project_artifact.clone()]
    }
    pub fn first_result(&self) -> Result<CanonicalPayload, Error> {
        payload(json!({
            "schema_version":1, "owner":"project_bootstrap",
            "request":self.request.canonical_request()?.as_value(),
            "subject_root":self.request.subject.root()?,
            "operation_epoch":self.next.operation_epoch(),
            "retired_through":self.next.retired_through(), "commitment_root":self.next.root(),
        }))
    }
    /// Bounded references to the states in this E envelope's exact B digest.
    /// delta_version 1 identifies the retirement reference, not an ordinary
    /// owner delta. Store/App must check every owner/version/root against B;
    /// these markers neither carry full state nor establish B membership.
    /// Ordinary owner reducers must never consume this named retirement route.
    pub fn current_payload(&self) -> Result<CurrentEventPayload, Error> {
        let subject = &self.request.subject;
        subject.validate()?;
        let deltas = subject
            .target_roots
            .iter()
            .zip(COMPLETE_OWNER_VERSIONS)
            .map(|(root, (owner, state_version))| {
                Ok(OwnerDelta {
                    owner,
                    delta_version: 1,
                    payload: payload(json!({
                        "kind":"retirement_state_reference",
                        "state_version":state_version,
                        "root":root.root,
                    }))?,
                })
            })
            .collect::<Result<Vec<_>, Error>>()?;
        let logical = CurrentEventPayload {
            payload_version: 3,
            profile: subject.profile.clone(),
            operation_address: OperationAddress::Public(self.request.operation_key()),
            route: ValidatedText::new(keelume_model::current::CURRENT_RETIREMENT_ROUTE)
                .expect("fixed route"),
            request_fingerprint: self.request.request_fingerprint()?,
            before_roots: BeforeRoots::Initialized(subject.source_roots.clone()),
            after_roots: subject.target_roots.clone(),
            deltas,
            first_result: self.first_result()?,
        };
        logical.validate().map_err(replay)?;
        Ok(logical)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct BootstrapRetirementReceiptV1 {
    schema_version: u64,
    protocol: &'static str,
    owner: &'static str,
    project_id: ProjectId,
    operation: OperationKey,
    subject_root: Sha256Digest,
    event: EventReceipt,
    commitment_root: Sha256Digest,
    next_operation_epoch: OperationEpoch,
    retired_through: u64,
}
impl BootstrapRetirementReceiptV1 {
    pub fn event(&self) -> &EventReceipt {
        &self.event
    }
    pub fn operation(&self) -> &OperationKey {
        &self.operation
    }
    pub fn subject_root(&self) -> &Sha256Digest {
        &self.subject_root
    }
    pub fn commitment_root(&self) -> &Sha256Digest {
        &self.commitment_root
    }
    pub fn next_operation_epoch(&self) -> OperationEpoch {
        self.next_operation_epoch
    }
    pub fn retired_through(&self) -> u64 {
        self.retired_through
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRequest {
    schema_version: u64,
    protocol: String,
    generation_id: String,
    project_id: String,
    operation_epoch: u64,
    operation_id: String,
    actor_reference: String,
    subject: Value,
    declaration: Value,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSubject {
    project_id: String,
    project_artifact: Value,
    profile: Value,
    source: RawCut,
    history_before: RawCut,
    history_start: RawPosition,
    source_operation_epoch: u64,
    source_retired_through: u64,
    retired_through: u64,
    source_roots: Vec<RawRoot>,
    target_roots: Vec<RawRoot>,
    retention_plan: Value,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCut {
    sequence: u64,
    event_digest: Value,
    encoded_byte_count: u64,
}
impl RawCut {
    fn checked(self) -> Result<CanonicalEventCutV1, Error> {
        Ok(CanonicalEventCutV1 {
            sequence: self.sequence,
            event_digest: if self.event_digest.is_null() {
                None
            } else {
                Some(
                    Sha256Digest::new(
                        self.event_digest
                            .as_str()
                            .ok_or_else(|| invalid("cut digest must be string or explicit null"))?,
                    )
                    .map_err(invalid)?,
                )
            },
            encoded_byte_count: self.encoded_byte_count,
        })
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPosition {
    ordinal: u64,
    byte_boundary: u64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRoot {
    owner: CurrentOwner,
    root: String,
}
impl RawRoot {
    fn checked(self) -> Result<OwnerRoot, Error> {
        Ok(OwnerRoot {
            owner: self.owner,
            root: Sha256Digest::new(self.root).map_err(invalid)?,
        })
    }
}
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum RawDeclaration {
    Human {
        issuer_reference: String,
        subject_root: String,
        source_reference: String,
        original_text: String,
    },
    Delegated {
        issuer_reference: String,
        delegate_reference: String,
        subject_root: String,
        source_reference: String,
        original_text: String,
        delegation_source_reference: String,
        delegation_original_text: String,
    },
}

fn check_original(text: &str) -> Result<(), Error> {
    if text.contains('\0') || text.chars().all(char::is_whitespace) {
        return Err(invalid(
            "complete nonempty retirement declaration original is required",
        ));
    }
    Ok(())
}
fn digest(value: Value) -> Result<Sha256Digest, Error> {
    Ok(crate::compile::sha256(
        &canonicalize_json_value_v1(&value).map_err(invalid)?,
    ))
}
fn payload(value: Value) -> Result<CanonicalPayload, Error> {
    CanonicalPayload::from_value(value).map_err(invalid)
}
fn invalid(error: impl std::fmt::Display) -> Error {
    Error::new(Code::InvalidRequest, error.to_string())
}
fn replay(error: impl std::fmt::Display) -> Error {
    Error::new(Code::ReplayMismatch, error.to_string())
}
