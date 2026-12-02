//! Current-format wire values. Owner semantics and roots remain in Engine.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::Arc;

use crate::canonical::{CanonicalPayload, ContentRefV1, parse_json_strict};
use crate::event::{OperationAddress, StoredEvent};
use crate::{ErrorCode, ModelError, Sha256Digest, ValidatedText};

/// The committed physical transition has one explicit wire route.
pub const CURRENT_RETIREMENT_ROUTE: &str = "history_retire";

/// Shared current-format profile values. No event or domain record dependency.
pub mod profile {
    use serde::{Deserialize, Serialize};

    use crate::canonical::parse_json_strict;
    use crate::{ErrorCode, ModelError};

    #[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
    #[serde(rename_all = "snake_case")]
    pub enum CurrentOwner {
        Bootstrap,
        Planning,
        Review,
        WorkPackage,
        Attempt,
        Finding,
        Evidence,
        Release,
    }

    #[derive(Clone, Debug, Eq, PartialEq, Serialize)]
    pub struct CurrentProfile {
        pub state_format: u64,
        pub enabled_owners: Vec<CurrentOwner>,
    }

    impl CurrentProfile {
        /// Complete product owner set. Individual owners validate their own
        /// state versions and semantics; this is only the shared wire profile.
        pub fn product() -> Self {
            Self {
                state_format: 3,
                enabled_owners: vec![
                    CurrentOwner::Bootstrap,
                    CurrentOwner::Planning,
                    CurrentOwner::Review,
                    CurrentOwner::WorkPackage,
                    CurrentOwner::Attempt,
                    CurrentOwner::Finding,
                    CurrentOwner::Evidence,
                    CurrentOwner::Release,
                ],
            }
        }

        pub fn bootstrap() -> Self {
            Self {
                state_format: 3,
                enabled_owners: vec![CurrentOwner::Bootstrap],
            }
        }

        pub fn validate(&self) -> Result<(), ModelError> {
            if self.state_format != 3
                || self.enabled_owners.is_empty()
                || !self.enabled_owners.windows(2).all(|pair| pair[0] < pair[1])
            {
                return Err(invalid("unsupported or unordered current profile"));
            }
            Ok(())
        }

        pub fn from_json(bytes: &[u8]) -> Result<Self, ModelError> {
            let raw: RawProfile = serde_json::from_value(parse_json_strict(bytes)?)
                .map_err(|error| invalid(error.to_string()))?;
            raw.checked()
        }
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    pub(super) struct RawProfile {
        state_format: u64,
        enabled_owners: Vec<CurrentOwner>,
    }

    impl RawProfile {
        pub(super) fn checked(self) -> Result<CurrentProfile, ModelError> {
            let value = CurrentProfile {
                state_format: self.state_format,
                enabled_owners: self.enabled_owners,
            };
            value.validate()?;
            Ok(value)
        }
    }

    fn invalid(detail: impl Into<String>) -> ModelError {
        ModelError::new(ErrorCode::InvalidWireShape, detail)
    }
}

use self::profile::{CurrentOwner, CurrentProfile, RawProfile};

/// Owner-neutral content transport. The constructor checks representation and
/// length, not digest identity, canonical membership or domain authority.
/// Store and the consuming owner must validate the actual bytes against the
/// descriptor. Clones share immutable bytes within their acquisition lifetime.
#[derive(Clone, Debug)]
pub struct CurrentContentV1 {
    reference: ContentRefV1,
    payload: Arc<CanonicalPayload>,
}

impl CurrentContentV1 {
    pub fn new(reference: ContentRefV1, payload: CanonicalPayload) -> Result<Self, ModelError> {
        Self::from_shared(reference, Arc::new(payload))
    }

    /// Preserve an already acquired immutable payload without copying bytes.
    /// As with `new`, digest and owner validation remain the consumer's work.
    pub fn from_shared(
        reference: ContentRefV1,
        payload: Arc<CanonicalPayload>,
    ) -> Result<Self, ModelError> {
        if reference.byte_length() != payload.as_bytes().len() as u64 {
            return Err(invalid(
                "current content length differs from its descriptor",
            ));
        }
        Ok(Self { reference, payload })
    }

    pub fn reference(&self) -> &ContentRefV1 {
        &self.reference
    }

    pub fn payload(&self) -> &CanonicalPayload {
        &self.payload
    }

    pub fn shared_payload(&self) -> Arc<CanonicalPayload> {
        Arc::clone(&self.payload)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct OwnerRoot {
    pub owner: CurrentOwner,
    pub root: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", content = "roots", rename_all = "snake_case")]
pub enum BeforeRoots {
    Uninitialized,
    Initialized(Vec<OwnerRoot>),
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct OwnerDelta {
    pub owner: CurrentOwner,
    pub delta_version: u64,
    pub payload: CanonicalPayload,
}

/// Opaque materialized owner state, not semantic validation or authority.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct OwnerState {
    pub owner: CurrentOwner,
    pub state_version: u64,
    pub root: Sha256Digest,
    pub payload: CanonicalPayload,
}

impl OwnerState {
    pub fn from_json(bytes: &[u8]) -> Result<Self, ModelError> {
        Self::from_value(parse_json_strict(bytes)?)
    }

    /// Checks an already parsed owner wire value through the same raw schema
    /// and validation as `from_json`. Raw documents still require strict parsing.
    pub fn from_value(value: Value) -> Result<Self, ModelError> {
        let raw: RawOwnerState =
            serde_json::from_value(value).map_err(|error| invalid(error.to_string()))?;
        if raw.state_version == 0 {
            return Err(invalid("owner state version must be positive"));
        }
        Ok(Self {
            owner: raw.owner,
            state_version: raw.state_version,
            root: Sha256Digest::new(raw.root)?,
            payload: opaque(raw.payload)?,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CurrentEventPayload {
    pub payload_version: u64,
    pub profile: CurrentProfile,
    pub operation_address: OperationAddress,
    pub route: ValidatedText,
    pub request_fingerprint: Sha256Digest,
    pub before_roots: BeforeRoots,
    pub after_roots: Vec<OwnerRoot>,
    pub deltas: Vec<OwnerDelta>,
    pub first_result: CanonicalPayload,
}

/// Small canonical current-event wire. The referenced body contains the
/// complete deltas and first result; physical content verification is Store's
/// responsibility. This representation alone establishes no event membership.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CurrentEventEnvelopeV1 {
    wire_version: u64,
    payload_version: u64,
    pub profile: CurrentProfile,
    pub operation_address: OperationAddress,
    pub route: ValidatedText,
    pub request_fingerprint: Sha256Digest,
    pub before_roots: BeforeRoots,
    pub after_roots: Vec<OwnerRoot>,
    pub body: ContentRefV1,
    #[serde(skip_serializing_if = "Option::is_none")]
    retirement: Option<CurrentRetirementTransitionV1>,
}

/// Physical C -> B binding carried by the later retirement event E. B is
/// addressed by its own bytes and contains C, never a reference to future E.
/// This value proves neither the base's contents nor maintenance permission.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CurrentRetirementTransitionV1 {
    source: crate::CanonicalEventCutV1,
    base_digest: Sha256Digest,
}

impl CurrentRetirementTransitionV1 {
    pub fn new(
        source: crate::CanonicalEventCutV1,
        base_digest: Sha256Digest,
    ) -> Result<Self, ModelError> {
        if source.sequence == 0
            || source.sequence == u64::MAX
            || source.event_digest.is_none()
            || source.encoded_byte_count == 0
        {
            return Err(invalid(
                "retirement requires a nonempty, appendable source cut",
            ));
        }
        Ok(Self {
            source,
            base_digest,
        })
    }

    pub fn source(&self) -> &crate::CanonicalEventCutV1 {
        &self.source
    }

    pub fn base_digest(&self) -> &Sha256Digest {
        &self.base_digest
    }

    fn from_value(value: Value) -> Result<Self, ModelError> {
        let raw: RawRetirementTransition =
            serde_json::from_value(value).map_err(|error| invalid(error.to_string()))?;
        Self::new(
            crate::CanonicalEventCutV1 {
                sequence: raw.source.sequence,
                event_digest: raw.source.event_digest.map(Sha256Digest::new).transpose()?,
                encoded_byte_count: raw.source.encoded_byte_count,
            },
            Sha256Digest::new(raw.base_digest)?,
        )
    }
}

/// Decoded content only. It is moved into a logical payload after the envelope
/// and referenced bytes have been checked, never substituted into StoredEvent.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CurrentEventBodyV1 {
    deltas: Vec<OwnerDelta>,
    first_result: CanonicalPayload,
}

impl CurrentEventBodyV1 {
    pub fn from_payload(payload: &CanonicalPayload) -> Result<Self, ModelError> {
        let raw = RawCurrentEventBody::deserialize(payload.as_value())
            .map_err(|error| invalid(error.to_string()))?;
        Self::from_raw(raw)
    }

    pub fn from_json(bytes: &[u8]) -> Result<Self, ModelError> {
        let value = parse_json_strict(bytes)?;
        if !value.is_object() || !crate::canonical::canonical_json_value_matches_v1(&value, bytes)?
        {
            return Err(invalid(
                "current event body must use canonical object bytes",
            ));
        }
        let raw = serde_json::from_value(value).map_err(|error| invalid(error.to_string()))?;
        Self::from_raw(raw)
    }

    fn from_raw(raw: RawCurrentEventBody) -> Result<Self, ModelError> {
        Ok(Self {
            deltas: raw
                .deltas
                .into_iter()
                .map(|delta| {
                    Ok(OwnerDelta {
                        owner: delta.owner,
                        delta_version: delta.delta_version,
                        payload: opaque(delta.payload)?,
                    })
                })
                .collect::<Result<_, ModelError>>()?,
            first_result: opaque(raw.first_result)?,
        })
    }
}

impl CurrentEventEnvelopeV1 {
    /// Binds a declaration of the body representation, not proof of its bytes.
    pub fn new(payload: &CurrentEventPayload, body: ContentRefV1) -> Result<Self, ModelError> {
        payload.validate()?;
        Ok(Self {
            wire_version: 1,
            payload_version: 3,
            profile: payload.profile.clone(),
            operation_address: payload.operation_address.clone(),
            route: payload.route.clone(),
            request_fingerprint: payload.request_fingerprint.clone(),
            before_roots: payload.before_roots.clone(),
            after_roots: payload.after_roots.clone(),
            body,
            retirement: None,
        })
    }

    pub fn new_retirement(
        payload: &CurrentEventPayload,
        body: ContentRefV1,
        transition: CurrentRetirementTransitionV1,
    ) -> Result<Self, ModelError> {
        let mut envelope = Self::new(payload, body)?;
        envelope.retirement = Some(transition);
        envelope.validate()?;
        Ok(envelope)
    }

    pub fn retirement(&self) -> Option<&CurrentRetirementTransitionV1> {
        self.retirement.as_ref()
    }

    pub fn from_payload(payload: &CanonicalPayload) -> Result<Self, ModelError> {
        if payload
            .as_value()
            .get("retirement")
            .is_some_and(Value::is_null)
        {
            return Err(invalid("an absent retirement transition must be omitted"));
        }
        let raw = RawCurrentEventEnvelope::deserialize(payload.as_value())
            .map_err(|error| invalid(error.to_string()))?;
        let value = Self {
            wire_version: raw.wire_version,
            payload_version: raw.payload_version,
            profile: raw.profile.checked()?,
            operation_address: OperationAddress::from_value(raw.operation_address)?,
            route: ValidatedText::new(raw.route)?,
            request_fingerprint: Sha256Digest::new(raw.request_fingerprint)?,
            before_roots: match raw.before_roots {
                RawBeforeRoots::Uninitialized => BeforeRoots::Uninitialized,
                RawBeforeRoots::Initialized(roots) => BeforeRoots::Initialized(
                    roots
                        .into_iter()
                        .map(RawOwnerRoot::checked)
                        .collect::<Result<_, _>>()?,
                ),
            },
            after_roots: raw
                .after_roots
                .into_iter()
                .map(RawOwnerRoot::checked)
                .collect::<Result<_, _>>()?,
            body: ContentRefV1::from_value(raw.body)?,
            retirement: raw
                .retirement
                .map(CurrentRetirementTransitionV1::from_value)
                .transpose()?,
        };
        value.validate()?;
        Ok(value)
    }

    pub fn to_payload(&self) -> Result<CanonicalPayload, ModelError> {
        self.validate()?;
        opaque(serde_json::to_value(self).map_err(|error| invalid(error.to_string()))?)
    }

    pub fn validate(&self) -> Result<(), ModelError> {
        if self.wire_version != 1 || self.payload_version != 3 {
            return Err(invalid("unsupported current event envelope version"));
        }
        if self.retirement.is_some() && self.route.as_str() != CURRENT_RETIREMENT_ROUTE {
            return Err(invalid(
                "retirement metadata belongs only to its named transition",
            ));
        }
        check_roots(&self.profile, &self.after_roots)?;
        if let BeforeRoots::Initialized(roots) = &self.before_roots {
            check_roots(&self.profile, roots)?;
        } else if self.retirement.is_some() {
            return Err(invalid("retirement cannot initialize a generation"));
        }
        Ok(())
    }

    /// Physical envelope continuity only; resolve_body also checks complete
    /// logical delta coverage before any owner consumes the event.
    pub fn validate_against(
        &self,
        profile: &CurrentProfile,
        previous: Option<&[OwnerRoot]>,
    ) -> Result<(), ModelError> {
        self.validate()?;
        let matches = match (&self.before_roots, previous) {
            (BeforeRoots::Uninitialized, None) => true,
            (BeforeRoots::Initialized(actual), Some(expected)) => actual == expected,
            _ => false,
        };
        if &self.profile != profile || !matches {
            return Err(invalid(
                "event envelope does not continue the acquired root vector",
            ));
        }
        Ok(())
    }

    pub fn validate_event_identity(&self, event: &StoredEvent) -> Result<(), ModelError> {
        let operation = self.operation_address.operation();
        if operation.generation_id != event.generation_id
            || operation.operation_id != event.operation_id
        {
            return Err(invalid(
                "current operation address differs from its event header",
            ));
        }
        if let Some(transition) = &self.retirement {
            let source = transition.source();
            if source.sequence.checked_add(1) != Some(event.sequence)
                || source.event_digest != event.previous_digest
            {
                return Err(invalid(
                    "retirement event does not immediately follow its source cut",
                ));
            }
        }
        Ok(())
    }

    pub fn resolve_body(
        &self,
        body: CurrentEventBodyV1,
    ) -> Result<CurrentEventPayload, ModelError> {
        self.validate()?;
        let payload = CurrentEventPayload {
            payload_version: self.payload_version,
            profile: self.profile.clone(),
            operation_address: self.operation_address.clone(),
            route: self.route.clone(),
            request_fingerprint: self.request_fingerprint.clone(),
            before_roots: self.before_roots.clone(),
            after_roots: self.after_roots.clone(),
            deltas: body.deltas,
            first_result: body.first_result,
        };
        payload.validate()?;
        Ok(payload)
    }
}

impl CurrentEventPayload {
    /// One canonical body for every current event, including small events.
    pub fn to_body_payload(&self) -> Result<CanonicalPayload, ModelError> {
        self.validate()?;
        #[derive(Serialize)]
        struct Body<'a> {
            deltas: &'a [OwnerDelta],
            first_result: &'a CanonicalPayload,
        }
        opaque(
            serde_json::to_value(Body {
                deltas: &self.deltas,
                first_result: &self.first_result,
            })
            .map_err(|error| invalid(error.to_string()))?,
        )
    }

    pub fn from_json(bytes: &[u8]) -> Result<Self, ModelError> {
        Self::from_raw(decode(bytes)?)
    }

    /// Checks a sealed canonical payload through the same raw schema and
    /// current-format validation as original-byte decoding.
    pub fn from_payload(payload: &CanonicalPayload) -> Result<Self, ModelError> {
        let raw = RawCurrentEventPayload::deserialize(payload.as_value())
            .map_err(|error| invalid(error.to_string()))?;
        Self::from_raw(raw)
    }

    fn from_raw(raw: RawCurrentEventPayload) -> Result<Self, ModelError> {
        let value = Self {
            payload_version: raw.payload_version,
            profile: raw.profile.checked()?,
            operation_address: OperationAddress::from_value(raw.operation_address)?,
            route: ValidatedText::new(raw.route)?,
            request_fingerprint: Sha256Digest::new(raw.request_fingerprint)?,
            before_roots: match raw.before_roots {
                RawBeforeRoots::Uninitialized => BeforeRoots::Uninitialized,
                RawBeforeRoots::Initialized(roots) => BeforeRoots::Initialized(
                    roots
                        .into_iter()
                        .map(RawOwnerRoot::checked)
                        .collect::<Result<_, _>>()?,
                ),
            },
            after_roots: raw
                .after_roots
                .into_iter()
                .map(RawOwnerRoot::checked)
                .collect::<Result<_, _>>()?,
            deltas: raw
                .deltas
                .into_iter()
                .map(|delta| {
                    Ok(OwnerDelta {
                        owner: delta.owner,
                        delta_version: delta.delta_version,
                        payload: opaque(delta.payload)?,
                    })
                })
                .collect::<Result<_, ModelError>>()?,
            first_result: opaque(raw.first_result)?,
        };
        value.validate()?;
        Ok(value)
    }

    pub fn to_payload(&self) -> Result<CanonicalPayload, ModelError> {
        self.validate()?;
        opaque(serde_json::to_value(self).map_err(|error| invalid(error.to_string()))?)
    }

    pub fn validate(&self) -> Result<(), ModelError> {
        self.profile.validate()?;
        if self.payload_version != 3 {
            return Err(invalid("unsupported committed payload version"));
        }
        check_roots(&self.profile, &self.after_roots)?;
        if self.deltas.is_empty()
            || !self
                .deltas
                .windows(2)
                .all(|pair| pair[0].owner < pair[1].owner)
            || self.deltas.iter().any(|delta| {
                delta.delta_version == 0 || !self.profile.enabled_owners.contains(&delta.owner)
            })
        {
            return Err(invalid(
                "missing, duplicate, unordered or unsupported owner delta",
            ));
        }
        match &self.before_roots {
            BeforeRoots::Uninitialized => {
                if !self.deltas.iter().map(|delta| delta.owner).eq(self
                    .profile
                    .enabled_owners
                    .iter()
                    .copied())
                {
                    return Err(invalid("genesis must initialize every enabled owner"));
                }
            }
            BeforeRoots::Initialized(roots) => {
                check_roots(&self.profile, roots)?;
                for (before, after) in roots.iter().zip(&self.after_roots) {
                    if before.root != after.root
                        && !self.deltas.iter().any(|delta| delta.owner == before.owner)
                    {
                        return Err(invalid("owner root changed without its delta"));
                    }
                }
            }
        }
        Ok(())
    }

    pub fn validate_against(
        &self,
        profile: &CurrentProfile,
        previous: Option<&[OwnerRoot]>,
    ) -> Result<(), ModelError> {
        self.validate()?;
        if &self.profile != profile {
            return Err(invalid("committed payload has an incompatible profile"));
        }
        let matches = match (&self.before_roots, previous) {
            (BeforeRoots::Uninitialized, None) => true,
            (BeforeRoots::Initialized(actual), Some(expected)) => actual == expected,
            _ => false,
        };
        if !matches {
            return Err(invalid(
                "committed delta does not continue the acquired root vector",
            ));
        }
        Ok(())
    }

    pub fn validate_event_identity(&self, event: &StoredEvent) -> Result<(), ModelError> {
        let operation = self.operation_address.operation();
        if operation.generation_id != event.generation_id
            || operation.operation_id != event.operation_id
        {
            return Err(invalid(
                "current operation address differs from its event header",
            ));
        }
        Ok(())
    }
}

pub fn check_roots(profile: &CurrentProfile, roots: &[OwnerRoot]) -> Result<(), ModelError> {
    profile.validate()?;
    if !roots
        .iter()
        .map(|row| row.owner)
        .eq(profile.enabled_owners.iter().copied())
    {
        return Err(invalid(
            "root vector must exactly cover the ordered enabled owners",
        ));
    }
    Ok(())
}

fn invalid(detail: impl Into<String>) -> ModelError {
    ModelError::new(ErrorCode::InvalidWireShape, detail)
}

fn opaque(value: Value) -> Result<CanonicalPayload, ModelError> {
    CanonicalPayload::from_value(value)
}

fn decode<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, ModelError> {
    serde_json::from_value(parse_json_strict(bytes)?).map_err(|error| invalid(error.to_string()))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawOwnerRoot {
    owner: CurrentOwner,
    root: String,
}

impl RawOwnerRoot {
    fn checked(self) -> Result<OwnerRoot, ModelError> {
        Ok(OwnerRoot {
            owner: self.owner,
            root: Sha256Digest::new(self.root)?,
        })
    }
}

#[derive(Deserialize)]
#[serde(
    tag = "kind",
    content = "roots",
    rename_all = "snake_case",
    deny_unknown_fields
)]
enum RawBeforeRoots {
    Uninitialized,
    Initialized(Vec<RawOwnerRoot>),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawOwnerDelta {
    owner: CurrentOwner,
    delta_version: u64,
    payload: Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawOwnerState {
    owner: CurrentOwner,
    state_version: u64,
    root: String,
    payload: Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCurrentEventPayload {
    payload_version: u64,
    profile: RawProfile,
    operation_address: Value,
    route: String,
    request_fingerprint: String,
    before_roots: RawBeforeRoots,
    after_roots: Vec<RawOwnerRoot>,
    deltas: Vec<RawOwnerDelta>,
    first_result: Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCurrentEventEnvelope {
    wire_version: u64,
    payload_version: u64,
    profile: RawProfile,
    operation_address: Value,
    route: String,
    request_fingerprint: String,
    before_roots: RawBeforeRoots,
    after_roots: Vec<RawOwnerRoot>,
    body: Value,
    #[serde(default)]
    retirement: Option<Value>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRetirementTransition {
    source: RawRetirementSource,
    base_digest: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRetirementSource {
    sequence: u64,
    event_digest: Option<String>,
    encoded_byte_count: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCurrentEventBody {
    deltas: Vec<RawOwnerDelta>,
    first_result: Value,
}

/// Physical content binding of one target owner. Owner decoding still belongs
/// to Engine; this representation cannot establish semantic completeness.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CurrentRetirementOwnerContentV1 {
    owner: CurrentOwner,
    state_version: u64,
    root: Sha256Digest,
    content: ContentRefV1,
}
impl CurrentRetirementOwnerContentV1 {
    pub fn new(
        owner: CurrentOwner,
        state_version: u64,
        root: Sha256Digest,
        content: ContentRefV1,
    ) -> Result<Self, ModelError> {
        if state_version == 0 {
            return Err(invalid("retirement owner content version is zero"));
        }
        Ok(Self {
            owner,
            state_version,
            root,
            content,
        })
    }
    pub fn owner(&self) -> CurrentOwner {
        self.owner
    }
    pub fn state_version(&self) -> u64 {
        self.state_version
    }
    pub fn root(&self) -> &Sha256Digest {
        &self.root
    }
    pub fn content(&self) -> &ContentRefV1 {
        &self.content
    }
}

/// B's bounded plan envelope. The referenced physical cleanup codec belongs to
/// Store; epoch admission and owner seed semantics remain their Engine owners.
/// This envelope contains neither B's digest nor any future E/request.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CurrentRetirementPlanV1 {
    encoding: &'static str,
    schema_version: u64,
    generation_id: crate::GenerationId,
    profile: CurrentProfile,
    source: crate::CanonicalEventCutV1,
    history_before: crate::CanonicalEventCutV1,
    history_start: crate::CanonicalSegmentPositionV1,
    source_operation_epoch: crate::OperationEpoch,
    source_retired_through: u64,
    retired_through: u64,
    source_roots: Vec<OwnerRoot>,
    owner_contents: Vec<CurrentRetirementOwnerContentV1>,
    retained_operations: Option<ContentRefV1>,
    cleanup: ContentRefV1,
    attempt_reconstruction_seeds_v1: CanonicalPayload,
}
impl CurrentRetirementPlanV1 {
    pub fn new(
        generation_id: crate::GenerationId,
        profile: CurrentProfile,
        source: crate::CanonicalEventCutV1,
        history_before: crate::CanonicalEventCutV1,
        history_start: crate::CanonicalSegmentPositionV1,
        source_operation_epoch: crate::OperationEpoch,
        source_retired_through: u64,
        retired_through: u64,
        source_roots: Vec<OwnerRoot>,
        owner_contents: Vec<CurrentRetirementOwnerContentV1>,
        retained_operations: Option<ContentRefV1>,
        cleanup: ContentRefV1,
        attempt_reconstruction_seeds_v1: CanonicalPayload,
    ) -> Result<Self, ModelError> {
        let plan = Self {
            encoding: "current_retirement_plan_v1",
            schema_version: 1,
            generation_id,
            profile,
            source,
            history_before,
            history_start,
            source_operation_epoch,
            source_retired_through,
            retired_through,
            source_roots,
            owner_contents,
            retained_operations,
            cleanup,
            attempt_reconstruction_seeds_v1,
        };
        plan.to_payload()?;
        Ok(plan)
    }

    pub fn from_json(bytes: &[u8]) -> Result<Self, ModelError> {
        if bytes.len() > 1024 * 1024 {
            return Err(invalid("retirement plan exceeds its control byte bound"));
        }
        let value = parse_json_strict(bytes)?;
        let raw: RawRetirementPlanV1 =
            serde_json::from_value(value.clone()).map_err(|e| invalid(e.to_string()))?;
        if raw.encoding != "current_retirement_plan_v1" || raw.schema_version != 1 {
            return Err(invalid("unsupported retirement plan encoding/version"));
        }
        let plan = Self::new(
            crate::GenerationId::new(raw.generation_id)?,
            raw.profile.checked()?,
            retirement_plan_cut(raw.source)?,
            retirement_plan_cut(raw.history_before)?,
            crate::CanonicalSegmentPositionV1 {
                ordinal: raw.history_start.ordinal,
                byte_boundary: raw.history_start.byte_boundary,
            },
            crate::OperationEpoch::new(raw.source_operation_epoch)?,
            raw.source_retired_through,
            raw.retired_through,
            raw.source_roots
                .into_iter()
                .map(RawOwnerRoot::checked)
                .collect::<Result<_, _>>()?,
            raw.owner_contents
                .into_iter()
                .map(|owner| {
                    CurrentRetirementOwnerContentV1::new(
                        owner.owner,
                        owner.state_version,
                        Sha256Digest::new(owner.root)?,
                        ContentRefV1::from_value(owner.content)?,
                    )
                })
                .collect::<Result<_, ModelError>>()?,
            if raw.retained_operations.is_null() {
                None
            } else {
                Some(ContentRefV1::from_value(raw.retained_operations)?)
            },
            ContentRefV1::from_value(raw.cleanup)?,
            CanonicalPayload::from_value(raw.attempt_reconstruction_seeds_v1)?,
        )?;
        if serde_json::to_value(&plan).map_err(|e| invalid(e.to_string()))? != value {
            return Err(invalid("retirement plan omits a required explicit field"));
        }
        Ok(plan)
    }

    pub fn to_payload(&self) -> Result<CanonicalPayload, ModelError> {
        check_roots(&self.profile, &self.source_roots)?;
        if !self.owner_contents.iter().map(|o| o.owner).eq(self
            .profile
            .enabled_owners
            .iter()
            .copied())
            || self.owner_contents.iter().any(|o| o.state_version == 0)
        {
            return Err(invalid(
                "retirement plan must bind every ordered target owner",
            ));
        }
        let c = &self.source;
        let h = &self.history_before;
        if c.sequence == 0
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
        {
            return Err(invalid("retirement plan source/history coordinates differ"));
        }
        let payload = CanonicalPayload::from_value(
            serde_json::to_value(self).map_err(|e| invalid(e.to_string()))?,
        )?;
        if payload.as_bytes().len() > 1024 * 1024 {
            return Err(invalid("retirement plan exceeds its control byte bound"));
        }
        Ok(payload)
    }

    pub fn generation_id(&self) -> &crate::GenerationId {
        &self.generation_id
    }
    pub fn profile(&self) -> &CurrentProfile {
        &self.profile
    }
    pub fn source(&self) -> &crate::CanonicalEventCutV1 {
        &self.source
    }
    pub fn history_before(&self) -> &crate::CanonicalEventCutV1 {
        &self.history_before
    }
    pub fn history_start(&self) -> &crate::CanonicalSegmentPositionV1 {
        &self.history_start
    }
    pub fn source_operation_epoch(&self) -> crate::OperationEpoch {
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
    pub fn owner_contents(&self) -> &[CurrentRetirementOwnerContentV1] {
        &self.owner_contents
    }
    pub fn retained_operations(&self) -> Option<&ContentRefV1> {
        self.retained_operations.as_ref()
    }
    pub fn cleanup(&self) -> &ContentRefV1 {
        &self.cleanup
    }
    pub fn attempt_reconstruction_seeds_v1(&self) -> &CanonicalPayload {
        &self.attempt_reconstruction_seeds_v1
    }
}

/// Explicit successor of the V1 envelope. The additional reference contains
/// exact retired Git versions, not deletion admission or proof of cleanup.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CurrentRetirementPlanV2 {
    core: CurrentRetirementPlanV1,
    retired_versions: ContentRefV1,
}

impl CurrentRetirementPlanV2 {
    pub fn new(
        core: CurrentRetirementPlanV1,
        retired_versions: ContentRefV1,
    ) -> Result<Self, ModelError> {
        let plan = Self {
            core,
            retired_versions,
        };
        plan.to_payload()?;
        Ok(plan)
    }

    pub fn core(&self) -> &CurrentRetirementPlanV1 {
        &self.core
    }
    pub fn retired_versions(&self) -> &ContentRefV1 {
        &self.retired_versions
    }

    pub fn to_payload(&self) -> Result<CanonicalPayload, ModelError> {
        Self::encode(&self.core, &self.retired_versions)
    }

    /// Encode a V2 plan from its validated immutable V1 core, checking the V2 bound.
    pub fn encode(
        core: &CurrentRetirementPlanV1,
        retired_versions: &ContentRefV1,
    ) -> Result<CanonicalPayload, ModelError> {
        let mut value = serde_json::to_value(core).map_err(|e| invalid(e.to_string()))?;
        value["encoding"] = Value::from("current_retirement_plan_v2");
        value["schema_version"] = Value::from(2);
        value["retired_versions"] =
            serde_json::to_value(retired_versions).map_err(|e| invalid(e.to_string()))?;
        let payload = CanonicalPayload::from_value(value)?;
        if payload.as_bytes().len() as u64 > crate::canonical::CANONICAL_CONTROL_MAX_BYTES {
            return Err(invalid("retirement plan exceeds its control byte bound"));
        }
        Ok(payload)
    }
}

/// V1 explicitly carries no retired-version evidence; decoding never upgrades
/// it or supplies an empty V2 reference on its behalf.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CurrentRetirementPlan {
    V1(CurrentRetirementPlanV1),
    V2(CurrentRetirementPlanV2),
}

impl CurrentRetirementPlan {
    pub fn from_json(bytes: &[u8]) -> Result<Self, ModelError> {
        if bytes.len() as u64 > crate::canonical::CANONICAL_CONTROL_MAX_BYTES {
            return Err(invalid("retirement plan exceeds its control byte bound"));
        }
        let mut value = parse_json_strict(bytes)?;
        match (
            value.get("encoding").and_then(Value::as_str),
            value.get("schema_version").and_then(Value::as_u64),
        ) {
            (Some("current_retirement_plan_v1"), Some(1)) => {
                Ok(Self::V1(CurrentRetirementPlanV1::from_json(bytes)?))
            }
            (Some("current_retirement_plan_v2"), Some(2)) => {
                let reference = value
                    .as_object_mut()
                    .and_then(|v| v.remove("retired_versions"))
                    .ok_or_else(|| invalid("V2 retirement plan requires retired_versions"))?;
                let reference = ContentRefV1::from_value(reference)?;
                value["encoding"] = Value::from("current_retirement_plan_v1");
                value["schema_version"] = Value::from(1);
                let core = CurrentRetirementPlanV1::from_json(
                    &serde_json::to_vec(&value).map_err(|e| invalid(e.to_string()))?,
                )?;
                Ok(Self::V2(CurrentRetirementPlanV2::new(core, reference)?))
            }
            _ => Err(invalid("unsupported retirement plan encoding/version")),
        }
    }

    pub fn core(&self) -> &CurrentRetirementPlanV1 {
        match self {
            Self::V1(core) => core,
            Self::V2(plan) => plan.core(),
        }
    }
    pub fn retired_versions(&self) -> Option<&ContentRefV1> {
        match self {
            Self::V1(_) => None,
            Self::V2(plan) => Some(plan.retired_versions()),
        }
    }
    pub fn to_payload(&self) -> Result<CanonicalPayload, ModelError> {
        match self {
            Self::V1(core) => core.to_payload(),
            Self::V2(plan) => plan.to_payload(),
        }
    }
}

/// Small cross-layer observations. These values have no membership or unlink
/// authority. Store checks their physical representation; Engine owns their use.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct RetiredGitVersionKeyV1 {
    pub path: crate::RepoRelativePath,
    pub mode: u32,
    pub byte_length: u64,
    pub raw_digest: Sha256Digest,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RetiredGitVersionRoleV1 {
    ContentChunk,
    Artifact,
    OrdinaryBase,
    RetirementBase,
    RetirementAnchor,
    SegmentData,
    SegmentSeal,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct RetiredGitFileV1 {
    pub byte_length: u64,
    pub raw_digest: Sha256Digest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct RetiredGitSegmentPrefixV1 {
    pub start: crate::CanonicalSegmentStartV1,
    pub through: crate::CanonicalEventCutV1,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct RetiredGitVersionV1 {
    pub key: RetiredGitVersionKeyV1,
    pub role: RetiredGitVersionRoleV1,
    pub retired_file: RetiredGitFileV1,
    pub segment_prefix: Option<RetiredGitSegmentPrefixV1>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct RetiredGitVersionsBindingV1 {
    pub generation_id: crate::GenerationId,
    pub project_id: crate::ProjectId,
    pub profile: CurrentProfile,
    pub source: crate::CanonicalEventCutV1,
    pub history_before: crate::CanonicalEventCutV1,
    pub history_start: crate::CanonicalSegmentPositionV1,
}

impl RetiredGitVersionsBindingV1 {
    pub fn from_plan(project_id: crate::ProjectId, plan: &CurrentRetirementPlanV1) -> Self {
        Self {
            generation_id: plan.generation_id().clone(),
            project_id,
            profile: plan.profile().clone(),
            source: plan.source().clone(),
            history_before: plan.history_before().clone(),
            history_start: plan.history_start().clone(),
        }
    }
}

fn retirement_plan_cut(raw: RawRetirementSource) -> Result<crate::CanonicalEventCutV1, ModelError> {
    Ok(crate::CanonicalEventCutV1 {
        sequence: raw.sequence,
        event_digest: raw.event_digest.map(Sha256Digest::new).transpose()?,
        encoded_byte_count: raw.encoded_byte_count,
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRetirementOwnerContentV1 {
    owner: CurrentOwner,
    state_version: u64,
    root: String,
    content: Value,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRetirementPlanPositionV1 {
    ordinal: u64,
    byte_boundary: u64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRetirementPlanV1 {
    encoding: String,
    schema_version: u64,
    generation_id: String,
    profile: RawProfile,
    source: RawRetirementSource,
    history_before: RawRetirementSource,
    history_start: RawRetirementPlanPositionV1,
    source_operation_epoch: u64,
    source_retired_through: u64,
    retired_through: u64,
    source_roots: Vec<RawOwnerRoot>,
    owner_contents: Vec<RawRetirementOwnerContentV1>,
    retained_operations: Value,
    cleanup: Value,
    attempt_reconstruction_seeds_v1: Value,
}
