use std::collections::BTreeMap;

use keelume_model::artifact::{ArtifactRef, ProjectInitBinding, PublishedArtifact};
use keelume_model::canonical::{CanonicalJson, CanonicalPayload};
use keelume_model::current::{
    BeforeRoots, CurrentEventPayload, OwnerDelta, OwnerRoot,
    profile::{CurrentOwner, CurrentProfile},
};
use keelume_model::declaration::DeclarationPayload;
use keelume_model::event::{EventReceipt, StoredEvent};
use keelume_model::{
    DeclaredRef, GenerationId, NG_PROTOCOL, ObjectRef, ProjectId, Sha256Digest, ValidatedText,
    canonicalize_json_value_v1,
};
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::Compiler;

use super::{
    BootstrapCurrentV2, BootstrapInitRequest, OperationEpochStatus,
    ProjectBootstrapErrorCodeV1 as Code, ProjectBootstrapErrorV1 as Error,
    ProjectBootstrapReceiptV1,
};

const ACTION: &str = "keelume.project.initialized.v1";
const ARTIFACT_PATH: &str = ".keelume/project.md";

// The complete carrier contract is owned here and shared by genesis and
// retirement composition. This table does not interpret sibling state policy.
pub(super) const COMPLETE_OWNER_VERSIONS: [(CurrentOwner, u64); 8] = [
    (
        CurrentOwner::Bootstrap,
        BootstrapCurrentV2::SUPPORTED_CURRENT_VERSION,
    ),
    (CurrentOwner::Planning, 6),
    (CurrentOwner::Review, 3),
    (CurrentOwner::WorkPackage, 8),
    (CurrentOwner::Attempt, 4),
    (CurrentOwner::Finding, 4),
    (CurrentOwner::Evidence, 1),
    (CurrentOwner::Release, 2),
];

pub(super) fn supports_complete_profile(profile: &CurrentProfile) -> bool {
    profile == &CurrentProfile::product()
}

/// Checked bootstrap declaration values; not a Store draft or fresh workspace proof.
/// Raw genesis wire and receipt constructors remain inside this owner.
#[derive(Clone, Debug)]
pub struct PreparedProjectBootstrapV1 {
    request: BootstrapInitRequest,
    generation_id: GenerationId,
    semantic_json: CanonicalJson,
}

impl BootstrapInitRequest {
    /// Deterministic namespace identity, not an authorization or a receipt.
    pub fn generation_id(&self) -> Result<GenerationId, Error> {
        let seed = canonicalize_json_value_v1(&json!({
            "algorithm": "keelume-generation-v1",
            "protocol": NG_PROTOCOL,
            "project_id": self.project.id,
            "operation_id": self.operation_id,
        }))
        .map_err(|error| Error::new(Code::InvalidRequest, error.to_string()))?;
        GenerationId::new(format!("sha256:{:x}", Sha256::digest(&seed)))
            .map_err(|error| Error::new(Code::InvalidRequest, error.to_string()))
    }

    pub fn validate_initial_snapshot(
        &self,
        events: &[StoredEvent],
        references: &BTreeMap<String, ArtifactRef>,
        orphans: &[ArtifactRef],
        artifact: &ArtifactRef,
    ) -> Result<(), Error> {
        if events.len() != 1
            || references.len() != 1
            || references.get(ARTIFACT_PATH) != Some(artifact)
            || !orphans.is_empty()
        {
            return Err(replay(
                "fresh replay did not produce exactly one referenced Project genesis",
            ));
        }
        Ok(())
    }

    pub fn validate_project_binding(&self, project_id: &ProjectId) -> Result<(), Error> {
        if project_id != &self.project.id {
            return Err(Error::new(
                Code::ProjectMismatch,
                "WorkspaceBinding Project ID does not match bootstrap Project",
            ));
        }
        Ok(())
    }

    pub fn prepare(&self) -> Result<PreparedProjectBootstrapV1, Error> {
        let payload = DeclarationPayload::Project(self.project.clone());
        let semantic = Compiler::semantic_projection(&payload)
            .map_err(|error| Error::new(Code::InvalidRequest, error.to_string()))?;
        let semantic_json = CanonicalJson::new(semantic)
            .map_err(|error| Error::new(Code::Store, error.to_string()))?;
        Ok(PreparedProjectBootstrapV1 {
            request: self.clone(),
            generation_id: self.generation_id()?,
            semantic_json,
        })
    }
}

impl PreparedProjectBootstrapV1 {
    /// Explicit cleanup is separate from init Exact and never creates preferences.
    pub fn prepare_default_preferences_discard(
        &self,
        current: Option<&BootstrapCurrentV2>,
        project: &PublishedArtifact,
        facts: &keelume_model::materials::TextPublicationDiscardFactsV1,
    ) -> Result<keelume_model::materials::TextPublicationDiscardEffectV1, Error> {
        self.validate_orphan(project)?;
        if let Some(current) = current {
            self.validate_current_genesis(current, project)?;
        }
        let footprint = self.default_preferences_footprint(
            facts.footprint.root_identity,
            facts.footprint.root_volume_uuid.as_deref(),
        )?;
        if footprint != facts.footprint
            || facts.cleanup_safety
                != keelume_model::materials::TextPublicationCleanupSafetyV1::FixedItemsObserved
        {
            return Err(Error::new(
                Code::InvalidRequest,
                "default cleanup requires exact safe inspection",
            ));
        }
        Ok(keelume_model::materials::TextPublicationDiscardEffectV1 {
            footprint,
            observed_binding: facts.observed_binding.clone(),
        })
    }

    /// Complete original request for the explicitly named initialization effect.
    pub fn canonical_initialization_request(&self) -> Result<CanonicalPayload, Error> {
        self.request.canonical_request()
    }

    pub fn default_preferences_text() -> &'static str {
        include_str!("../../../../integrations/preferences.template.toml")
    }

    pub fn default_preferences_footprint(
        &self,
        root_identity: keelume_model::workspace::FileIdentity,
        root_volume_uuid: Option<&str>,
    ) -> Result<keelume_model::materials::TextPublicationFootprintV1, Error> {
        let original = self.request.canonical_request()?;
        let digest = crate::compile::sha256(original.as_bytes());
        crate::materials::text_publication_footprint(
            keelume_model::materials::TextPublicationOwnerV1::Materials,
            root_identity,
            root_volume_uuid,
            self.operation_id(),
            &digest,
            &keelume_model::RepoRelativePath::new(".keelume/materials/preferences.toml")
                .expect("fixed preferences path"),
        )
        .map_err(|error| Error::new(Code::InvalidRequest, error.to_string()))
    }

    /// Only an uncommitted matching bootstrap can create a missing default.
    /// Historical genesis and any existing value produce no preference effect.
    pub fn prepare_default_preferences(
        &self,
        current: Option<&BootstrapCurrentV2>,
        project: &PublishedArtifact,
        facts: &keelume_model::materials::TextPublicationFactsV1,
    ) -> Result<Option<keelume_model::materials::TextPublicationEffectV1>, Error> {
        if let Some(current) = current {
            self.validate_current_genesis(current, project)?;
            return Ok(None);
        }
        self.validate_orphan(project)?;
        let footprint = self.default_preferences_footprint(
            facts.target.root_identity,
            facts.root_volume_uuid.as_deref(),
        )?;
        if facts.target.path != footprint.target {
            return Err(Error::new(
                Code::InvalidRequest,
                "default preferences target differs",
            ));
        }
        if !matches!(
            facts.target.state,
            keelume_model::workspace::TextTargetStateV1::Absent
        ) {
            return Ok(None);
        }
        crate::materials::prepare_text_publication_effect(
            footprint,
            facts,
            Self::default_preferences_text(),
        )
        .map(Some)
        .map_err(|error| Error::new(Code::InvalidRequest, error.to_string()))
    }

    /// Check whether init epoch 1 still permits an original-result lookup.
    /// Retired init has no unresolved effect to recover. Validate its surviving
    /// Project/genesis facts before reporting retirement, without consulting an
    /// old locator or reconstructing a historical result. Pending initialization
    /// still needs the ordinary orphan probe.
    pub fn require_init_operation_lookup(
        &self,
        generation_id: &GenerationId,
        current: Option<&BootstrapCurrentV2>,
        project: &PublishedArtifact,
    ) -> Result<(), Error> {
        if generation_id != &self.generation_id {
            return Err(Error::new(
                Code::GenerationMismatch,
                "request belongs to another governance generation",
            ));
        }
        if let Some(current) = current {
            if current.classify_operation_epoch(self.request.operation_epoch())
                == OperationEpochStatus::Retired
            {
                self.validate_current_genesis(current, project)?;
                return Err(Error::new(
                    Code::OperationRetired,
                    "init epoch 1 is retired; its historical outcome is not inferred",
                ));
            }
        }
        Ok(())
    }

    fn validate_current_genesis(
        &self,
        current: &BootstrapCurrentV2,
        project: &PublishedArtifact,
    ) -> Result<(), Error> {
        let original = BootstrapInitRequest::from_project_artifact(project)
            .map_err(|error| replay(format!("invalid current Project binding: {error}")))?
            .prepare()?;
        if original.generation_id != self.generation_id
            || !original.artifact_matches(project)
            || !current.has_same_genesis(&original.current_state()?)
        {
            return Err(replay(
                "current Bootstrap genesis differs from its Project initialization binding",
            ));
        }
        Ok(())
    }

    /// Owner admission over an already checked current cut. Locator absence
    /// alone is never permission to initialize an existing semantic state.
    pub fn probe_current_operation(
        &self,
        generation_id: &GenerationId,
        current: Option<&BootstrapCurrentV2>,
        located: Option<(&StoredEvent, &CurrentEventPayload)>,
        project: &PublishedArtifact,
    ) -> Result<Option<ProjectBootstrapReceiptV1>, Error> {
        self.probe_current_operation_with_payload(
            generation_id,
            current,
            located,
            project,
            &self.current_payload()?,
        )
    }

    /// Sibling owner semantics are checked by the explicit App composition;
    /// this owner still checks its entire original genesis request and receipt.
    pub fn probe_current_operation_with_payload(
        &self,
        generation_id: &GenerationId,
        current: Option<&BootstrapCurrentV2>,
        located: Option<(&StoredEvent, &CurrentEventPayload)>,
        project: &PublishedArtifact,
        expected: &CurrentEventPayload,
    ) -> Result<Option<ProjectBootstrapReceiptV1>, Error> {
        self.require_init_operation_lookup(generation_id, current, project)?;
        if let Some((event, payload)) = located {
            let receipt = self.completed_receipt_with_payload(event, payload, project, expected)?;
            let genesis = self.current_state()?;
            if current.is_none_or(|state| !state.has_same_genesis(&genesis)) {
                return Err(replay(
                    "exact genesis is not reflected in the acquired current state",
                ));
            }
            return Ok(Some(receipt));
        }
        if let Some(current) = current {
            self.validate_current_genesis(current, project)?;
            // The generation seed and Project binding identify this init key.
            // Its missing retained receipt is corruption, not a new operation
            // in a closed epoch and not permission to initialize again.
            return Err(replay(
                "initialized Project is missing its retained init operation receipt",
            ));
        }
        self.validate_orphan(project)?;
        Ok(None)
    }

    /// Read-only owner lookup on one fully acquired cut. Missing is only an
    /// identifiable Project orphan for this exact initialization request.
    pub fn probe_operation(
        &self,
        generation_id: &GenerationId,
        events: &[StoredEvent],
        references: &BTreeMap<String, ArtifactRef>,
        orphans: &[ArtifactRef],
        project: &PublishedArtifact,
    ) -> Result<Option<ProjectBootstrapReceiptV1>, Error> {
        if generation_id != &self.generation_id {
            return Err(Error::new(
                Code::GenerationMismatch,
                "request belongs to another governance generation",
            ));
        }
        if events
            .iter()
            .any(|event| event.action != self.event_action())
        {
            return Err(Error::new(
                Code::OwnerNotMigrated,
                "authority contains an event whose owner is not yet migrated",
            ));
        }
        if let Some(event) = events
            .iter()
            .find(|event| event.operation_id == self.request.operation_id)
        {
            let payload = CurrentEventPayload::from_json(event.payload.as_bytes())
                .map_err(|error| replay(format!("invalid bootstrap event payload: {error}")))?;
            let receipt = self.completed_receipt(event, &payload, project)?;
            self.request.validate_initial_snapshot(
                events,
                references,
                orphans,
                receipt.artifact(),
            )?;
            return Ok(Some(receipt));
        }
        self.require_empty_ledger(events)?;
        let reference = self
            .orphan_reference(orphans)?
            .ok_or_else(|| replay("bootstrap Project binding is missing"))?;
        if &project.reference != reference || !references.is_empty() {
            return Err(replay("bootstrap orphan is not the acquired Project"));
        }
        self.validate_orphan(project)?;
        Ok(None)
    }

    pub const fn protocol(&self) -> &'static str {
        NG_PROTOCOL
    }
    pub fn generation_id(&self) -> &GenerationId {
        &self.generation_id
    }
    pub fn project_init(&self) -> ProjectInitBinding {
        self.request.project_init()
    }
    pub fn declaration(&self) -> DeclarationPayload {
        DeclarationPayload::Project(self.request.project.clone())
    }
    pub fn semantic_json(&self) -> &CanonicalJson {
        &self.semantic_json
    }
    pub fn markdown_body(&self) -> &str {
        &self.request.markdown_body
    }
    pub fn operation_id(&self) -> &Sha256Digest {
        &self.request.operation_id
    }
    pub fn operation_key(&self) -> keelume_model::event::OperationKey {
        keelume_model::event::OperationKey {
            generation_id: self.generation_id.clone(),
            operation_epoch: self.request.operation_epoch(),
            operation_id: self.request.operation_id.clone(),
        }
    }

    pub fn actor_reference(&self) -> &DeclaredRef {
        &self.request.actor_reference
    }
    pub fn event_action(&self) -> ValidatedText {
        ValidatedText::new(ACTION).expect("bootstrap action is valid text")
    }
    pub fn event_subjects(&self) -> Vec<ObjectRef> {
        vec![ObjectRef::Project {
            project_id: self.request.project.id.clone(),
        }]
    }

    pub fn event_payload(&self) -> Result<CanonicalPayload, Error> {
        self.current_payload()?
            .to_payload()
            .map_err(|error| replay(error.to_string()))
    }

    pub fn current_state(&self) -> Result<BootstrapCurrentV2, Error> {
        BootstrapCurrentV2::from_request(&self.request)
    }

    pub fn request_fingerprint(&self) -> Result<Sha256Digest, Error> {
        let bytes = canonicalize_json_value_v1(&json!({
            "domain": "keelume/request/bootstrap/v3",
            "route": "project_init",
            "generation_id": self.generation_id,
            "request": self.request.canonical_request()?,
        }))
        .map_err(|error| replay(error.to_string()))?;
        Ok(crate::compile::sha256(&bytes))
    }

    pub fn current_payload(&self) -> Result<CurrentEventPayload, Error> {
        let state = self.current_state()?;
        let owner = state.owner_state()?;
        Ok(CurrentEventPayload {
            payload_version: 3,
            profile: CurrentProfile::bootstrap(),
            operation_address: keelume_model::event::OperationAddress::Public(
                keelume_model::event::OperationKey {
                    generation_id: self.generation_id.clone(),
                    operation_epoch: self.request.operation_epoch(),
                    operation_id: self.request.operation_id.clone(),
                },
            ),
            route: ValidatedText::new("project_init").expect("fixed route"),
            request_fingerprint: self.request_fingerprint()?,
            before_roots: BeforeRoots::Uninitialized,
            after_roots: vec![OwnerRoot {
                owner: CurrentOwner::Bootstrap,
                root: owner.root,
            }],
            deltas: vec![OwnerDelta {
                owner: CurrentOwner::Bootstrap,
                delta_version: BootstrapCurrentV2::SUPPORTED_CURRENT_VERSION,
                payload: owner.payload,
            }],
            first_result: state.first_result()?,
        })
    }

    pub fn require_empty_ledger(&self, events: &[StoredEvent]) -> Result<(), Error> {
        if !events.is_empty() {
            return Err(Error::new(
                Code::AuthorityNotEmpty,
                "Project bootstrap requires an empty event ledger",
            ));
        }
        Ok(())
    }

    /// Join explicit sibling initial states, without interpreting their policy.
    /// This format constructor does not choose or enable a public profile.
    /// Format 3 accepts only the complete eight-owner carrier.
    pub fn current_payload_with_owners(
        &self,
        profile: &CurrentProfile,
        siblings: &[keelume_model::current::OwnerState],
    ) -> Result<CurrentEventPayload, Error> {
        let versions: Vec<_> = siblings
            .iter()
            .map(|state| (state.owner, state.state_version))
            .collect();
        let supported = supports_complete_profile(profile)
            && versions.as_slice() == &COMPLETE_OWNER_VERSIONS[1..];
        if !supported {
            return Err(replay(
                "unsupported complete initial owner/version combination",
            ));
        }
        let mut payload = self.current_payload()?;
        payload.profile = profile.clone();
        for sibling in siblings {
            if sibling.owner == CurrentOwner::Bootstrap {
                return Err(replay("unsupported or duplicated initial sibling owner"));
            }
            payload.after_roots.push(OwnerRoot {
                owner: sibling.owner,
                root: sibling.root.clone(),
            });
            payload.deltas.push(OwnerDelta {
                owner: sibling.owner,
                delta_version: sibling.state_version,
                payload: sibling.payload.clone(),
            });
        }
        payload
            .validate()
            .map_err(|error| replay(error.to_string()))?;
        Ok(payload)
    }

    /// Only selects the existing required read; it does not approve orphan contents.
    pub fn orphan_reference<'a>(
        &self,
        orphans: &'a [ArtifactRef],
    ) -> Result<Option<&'a ArtifactRef>, Error> {
        match orphans {
            [] => Ok(None),
            [reference]
                if reference.path == ARTIFACT_PATH
                    && reference.protocol == NG_PROTOCOL
                    && reference.generation_id == self.generation_id =>
            {
                Ok(Some(reference))
            }
            _ => Err(Error::new(
                Code::UnrelatedOrphan,
                "empty ledger contains unrelated or multiple orphan declarations",
            )),
        }
    }

    pub fn validate_orphan(&self, artifact: &PublishedArtifact) -> Result<(), Error> {
        if self.artifact_matches(artifact) {
            Ok(())
        } else {
            Err(Error::new(
                Code::ProjectConflict,
                "orphan Project artifact differs from the bootstrap request",
            ))
        }
    }

    /// Validate the read shape before the caller performs the existing artifact read.
    pub fn completed_artifact<'a>(
        &self,
        event: &'a StoredEvent,
        payload: &CurrentEventPayload,
    ) -> Result<&'a ArtifactRef, Error> {
        self.completed_artifact_with_payload(event, payload, &self.current_payload()?)
    }

    pub fn completed_artifact_with_payload<'a>(
        &self,
        event: &'a StoredEvent,
        payload: &CurrentEventPayload,
        expected: &CurrentEventPayload,
    ) -> Result<&'a ArtifactRef, Error> {
        expected
            .validate()
            .map_err(|error| replay(error.to_string()))?;
        let mut own = expected.clone();
        own.profile = CurrentProfile::bootstrap();
        own.after_roots
            .retain(|row| row.owner == CurrentOwner::Bootstrap);
        own.deltas
            .retain(|row| row.owner == CurrentOwner::Bootstrap);
        if own != self.current_payload()? {
            return Err(replay(
                "joined genesis changed the complete Bootstrap contract",
            ));
        }
        if event.protocol != NG_PROTOCOL
            || event.generation_id != self.generation_id
            || event.schema_version != 1
            || event.operation_id != self.request.operation_id
            || event.sequence != 1
            || event.previous_digest.is_some()
            || event.actor != self.request.actor_reference
            || event.action != self.event_action()
            || event.subjects != self.event_subjects()
        {
            return Err(conflict(
                "operation_id is not bound to this exact Project genesis request",
            ));
        }
        payload
            .validate()
            .map_err(|error| replay(format!("invalid bootstrap event payload: {error}")))?;
        if payload != expected {
            return Err(conflict(
                "operation_id is not bound to this exact Project genesis request",
            ));
        }
        payload
            .validate_event_identity(event)
            .map_err(|error| replay(format!("invalid bootstrap event identity: {error}")))?;
        let Some(reference) = event.artifacts.first() else {
            return Err(conflict(
                "completed bootstrap event has no Project artifact",
            ));
        };
        if event.artifacts.len() != 1 {
            return Err(conflict(
                "completed bootstrap event does not have exactly one artifact",
            ));
        }
        if reference.path != ARTIFACT_PATH
            || reference.protocol != NG_PROTOCOL
            || reference.generation_id != self.generation_id
        {
            return Err(conflict(
                "completed bootstrap event has an unrelated Project artifact",
            ));
        }
        Ok(reference)
    }

    /// Reconstruct only a completely checked genesis receipt, never raw wire state.
    pub fn completed_receipt(
        &self,
        event: &StoredEvent,
        payload: &CurrentEventPayload,
        published: &PublishedArtifact,
    ) -> Result<ProjectBootstrapReceiptV1, Error> {
        self.completed_receipt_with_payload(event, payload, published, &self.current_payload()?)
    }

    pub fn completed_receipt_with_payload(
        &self,
        event: &StoredEvent,
        payload: &CurrentEventPayload,
        published: &PublishedArtifact,
        expected: &CurrentEventPayload,
    ) -> Result<ProjectBootstrapReceiptV1, Error> {
        let reference = self.completed_artifact_with_payload(event, payload, expected)?;
        if &published.reference != reference || !self.artifact_matches(published) {
            return Err(conflict(
                "operation_id is not bound to this exact Project genesis request",
            ));
        }
        Ok(ProjectBootstrapReceiptV1::new(
            self.request.project.id.clone(),
            reference.clone(),
            EventReceipt::from(event),
            self.project_only_root()?,
        ))
    }

    pub fn validate_publication_receipt(
        &self,
        verified: &ProjectBootstrapReceiptV1,
        artifact: &ArtifactRef,
        receipt: &EventReceipt,
    ) -> Result<(), Error> {
        if verified.protocol() != NG_PROTOCOL
            || verified.generation_id() != &self.generation_id
            || verified.event() != receipt
            || verified.artifact() != artifact
        {
            return Err(replay(
                "fresh replay receipt differs from the publication receipt",
            ));
        }
        Ok(())
    }

    fn artifact_matches(&self, published: &PublishedArtifact) -> bool {
        published.reference.path == ARTIFACT_PATH
            && published.reference.protocol == NG_PROTOCOL
            && published.reference.generation_id == self.generation_id
            && published.project_init.as_ref() == Some(&self.project_init())
            && published.payload == self.declaration()
            && published.semantic_json == self.semantic_json
            && published.markdown_body == self.request.markdown_body
    }

    fn project_only_root(&self) -> Result<Sha256Digest, Error> {
        Ok(self.current_state()?.root().clone())
    }
}

fn conflict(detail: impl Into<String>) -> Error {
    Error::new(Code::OperationConflict, detail)
}
fn replay(detail: impl Into<String>) -> Error {
    Error::new(Code::ReplayMismatch, detail)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    #[test]
    fn bootstrap_request_requires_complete_new_typed_wire() {
        let valid = request_value("# P", "actor-a", 1);
        let request = decode_request(&valid);
        assert_eq!(request.protocol(), NG_PROTOCOL);
        assert_eq!(request.actor_reference().as_str(), "actor-a");
        assert!(request.provenance().is_empty());
        assert_eq!(request.markdown_body(), "# P");
        assert_eq!(request.canonical_request().unwrap().value(), valid);
        for key in [
            "schema_version",
            "protocol",
            "generation_id",
            "operation_epoch",
            "operation_id",
            "project",
            "actor_reference",
            "markdown_body",
            "provenance",
        ] {
            let mut missing = valid.clone();
            missing.as_object_mut().unwrap().remove(key);
            assert_invalid(&missing);
        }
        for key in ["actor", "source", "locator", "proof"] {
            let mut unknown = valid.clone();
            unknown[key] = Value::Null;
            assert_invalid(&unknown);
        }
        for (pointer, value) in [
            ("/schema_version", json!(1)),
            ("/operation_epoch", json!(1)),
            ("/protocol", json!("keelume-ng/2")),
            ("/protocol", Value::Null),
            ("/generation_id", json!(digest(1))),
            ("/generation_id", json!(false)),
            ("/operation_id", json!("invalid")),
            ("/operation_id", Value::Null),
            ("/project/schema_version", json!(2)),
            ("/project/id", json!("bad/id")),
            ("/project/name", Value::Null),
            ("/actor_reference", json!("A/B/C/D")),
            (
                "/actor_reference",
                json!({"session_id":"A","agent_id":null}),
            ),
            ("/markdown_body", json!(" \n\t")),
            ("/markdown_body", json!("\u{0}")),
            ("/markdown_body", Value::Null),
            ("/provenance", Value::Null),
            ("/provenance", json!({})),
        ] {
            let mut changed = valid.clone();
            *changed.pointer_mut(pointer).unwrap() = value;
            assert_invalid(&changed);
        }
        let mut source = valid.clone();
        source["provenance"] = json!([{
            "kind":"other", "locator":"handoff:source", "observed_digest":null
        }]);
        assert_eq!(decode_request(&source).provenance().len(), 1);
        source["provenance"][0]["proof"] = json!("retired");
        assert_invalid(&source);
        source["provenance"][0]
            .as_object_mut()
            .unwrap()
            .remove("proof");
        source["provenance"][0]
            .as_object_mut()
            .unwrap()
            .remove("observed_digest");
        assert_invalid(&source);
        let mut unknown_project = valid;
        unknown_project["project"]["authority"] = json!(true);
        assert_invalid(&unknown_project);
    }

    #[test]
    fn bootstrap_request_rejects_duplicate_keys_before_value_normalization() {
        let mut value = request_value("# P", "actor-a", 1);
        value["provenance"] = json!([{
            "kind":"other", "locator":"handoff:source", "observed_digest":null
        }]);
        let encoded = serde_json::to_string(&value).unwrap();
        for (needle, replacement) in [
            ("\"protocol\":", "\"protocol\":\"keelume/1\",\"protocol\":"),
            (
                "\"generation_id\":",
                "\"generation_id\":null,\"generation_id\":",
            ),
            ("\"id\":\"P\"", "\"id\":\"P\",\"id\":\"P\""),
            ("\"id\":\"P\"", "\"id\":\"P\",\"\\u0069d\":\"P\""),
            (
                "\"locator\":\"handoff:source\"",
                "\"locator\":\"handoff:source\",\"locator\":\"handoff:source\"",
            ),
        ] {
            let duplicate = encoded.replacen(needle, replacement, 1);
            assert_ne!(duplicate, encoded);
            let error = BootstrapInitRequest::from_json(duplicate.as_bytes()).unwrap_err();
            assert_eq!(error.code, Code::InvalidRequest);
            assert!(error.detail.contains("duplicate JSON object key"));
        }
    }

    #[test]
    fn bootstrap_generation_seed_and_complete_equality_are_separate() {
        let value = request_value("# P", "actor-a", 1);
        let request = decode_request(&value);
        let generation = request.generation_id().unwrap();
        assert_eq!(
            generation.as_str(),
            "sha256:f26b05aae6ff37cf9db8697e50b1372bfede9d74526cc46bc8ed99bd26369c8a",
        );
        assert_eq!(
            BootstrapInitRequest::from_json(request.canonical_request().unwrap().as_bytes())
                .unwrap(),
            request,
        );
        for (pointer, changed) in [
            ("/actor_reference", json!("actor-b")),
            ("/markdown_body", json!("# P\n")),
            ("/markdown_body", json!("# P\r\n")),
            ("/project/name", json!("Renamed")),
            (
                "/provenance",
                json!([{
                    "kind":"other", "locator":"handoff:source", "observed_digest":null
                }]),
            ),
        ] {
            let mut other = value.clone();
            *other.pointer_mut(pointer).unwrap() = changed;
            let other = decode_request(&other);
            assert_ne!(other, request);
            assert_eq!(other.generation_id().unwrap(), generation);
        }
        for (pointer, changed) in [
            ("/project/id", json!("Q")),
            ("/operation_id", json!(digest(2))),
        ] {
            let mut other = value.clone();
            *other.pointer_mut(pointer).unwrap() = changed;
            assert_ne!(decode_request(&other).generation_id().unwrap(), generation);
        }
        let mut ordered = value;
        ordered["provenance"] = json!([
            {"kind":"other","locator":"first","observed_digest":null},
            {"kind":"other","locator":"second","observed_digest":null}
        ]);
        let first = decode_request(&ordered);
        ordered["provenance"].as_array_mut().unwrap().reverse();
        let reversed = decode_request(&ordered);
        assert_ne!(first, reversed);
        assert_eq!(
            first.generation_id().unwrap(),
            reversed.generation_id().unwrap()
        );
    }

    #[test]
    fn completed_receipt_and_current_reduction_bind_the_complete_request() {
        let request = request("# P", "actor-a", 1);
        let prepared = request.prepare().unwrap();
        let (published, event) = stored_genesis(&prepared);
        let payload = CurrentEventPayload::from_payload(&event.payload).unwrap();
        let reference = published.reference.clone();
        let receipt = prepared
            .completed_receipt(&event, &payload, &published)
            .unwrap();
        let event_receipt = EventReceipt::from(&event);
        assert_eq!(receipt.protocol(), NG_PROTOCOL);
        assert_eq!(receipt.generation_id(), prepared.generation_id());
        assert_eq!(receipt.owner(), "project_bootstrap");
        assert_eq!(published.markdown_body, "# P");
        prepared
            .validate_publication_receipt(&receipt, &reference, &event_receipt)
            .unwrap();
        let delta = prepared.current_payload().unwrap();
        let mut current = None;
        BootstrapCurrentV2::apply_committed_delta(&mut current, &published, &delta).unwrap();
        let state = current.as_ref().unwrap();
        assert_eq!(state, &prepared.current_state().unwrap());
        assert_eq!(state.root(), receipt.commitment_root());
        assert_eq!(
            BootstrapCurrentV2::from_owner_state(&published, &state.owner_state().unwrap())
                .unwrap(),
            *state
        );
        assert_eq!(
            prepared
                .probe_current_operation(
                    prepared.generation_id(),
                    Some(state),
                    Some((&event, &payload)),
                    &published
                )
                .unwrap(),
            Some(receipt.clone())
        );
        let mut repeated = current.clone();
        assert!(
            BootstrapCurrentV2::apply_committed_delta(&mut repeated, &published, &delta).is_err()
        );
        let mut provenance_changed = request_value("# P", "actor-a", 1);
        provenance_changed["provenance"] =
            json!([{"kind":"other","locator":"handoff:source","observed_digest":null}]);
        for other in [
            self::request("# other", "actor-a", 1),
            self::request("# P\n", "actor-a", 1),
            self::request("# P", "actor-b", 1),
            self::request("# P", "actor-a", 9),
            decode_request(&provenance_changed),
        ] {
            assert_eq!(
                other
                    .prepare()
                    .unwrap()
                    .completed_receipt(&event, &payload, &published)
                    .unwrap_err()
                    .code,
                Code::OperationConflict
            );
        }
        assert_ne!(
            decode_request(&provenance_changed)
                .prepare()
                .unwrap()
                .current_state()
                .unwrap()
                .root(),
            state.root()
        );
        let mut wrong_receipt = event_receipt.clone();
        wrong_receipt.generation_id = GenerationId::new(digest(9).as_str()).unwrap();
        assert_eq!(
            prepared
                .validate_publication_receipt(&receipt, &reference, &wrong_receipt)
                .unwrap_err()
                .code,
            Code::ReplayMismatch
        );
        let mut wrong_reference = published.clone();
        wrong_reference.reference.raw_digest = digest(9);
        assert_eq!(
            prepared
                .completed_receipt(&event, &payload, &wrong_reference)
                .unwrap_err()
                .code,
            Code::OperationConflict
        );
        assert_eq!(
            prepared
                .validate_publication_receipt(&receipt, &wrong_reference.reference, &event_receipt)
                .unwrap_err()
                .code,
            Code::ReplayMismatch
        );
        let mut wrong_semantic = published.clone();
        wrong_semantic.semantic_json = CanonicalJson::new(b"{}".to_vec()).unwrap();
        assert_eq!(
            prepared
                .completed_receipt(&event, &payload, &wrong_semantic)
                .unwrap_err()
                .code,
            Code::OperationConflict
        );

        let mutations: &[fn(&mut CurrentEventPayload)] = &[
            |value| value.profile.state_format = 1,
            |value| value.route = ValidatedText::new("other.route").unwrap(),
            |value| value.after_roots[0].root = digest(9),
            |value| value.deltas.clear(),
            |value| value.deltas[0].delta_version = 2,
            |value| value.deltas[0].payload = CanonicalPayload::new(b"{}".to_vec()).unwrap(),
            |value| value.first_result = CanonicalPayload::new(b"{}".to_vec()).unwrap(),
        ];
        for mutation in mutations {
            let mut bad = delta.clone();
            mutation(&mut bad);
            let mut state = None;
            assert!(
                BootstrapCurrentV2::apply_committed_delta(&mut state, &published, &bad).is_err()
            );
            assert!(state.is_none());
        }
        let mut fake = prepared.current_state().unwrap().owner_state().unwrap();
        fake.root = digest(9);
        assert!(BootstrapCurrentV2::from_owner_state(&published, &fake).is_err());
        let mut fake = prepared.current_state().unwrap().owner_state().unwrap();
        fake.payload = CanonicalPayload::new(canonicalize_json_value_v1(&json!({"project":request.project(),"provenance":[{"kind":"other","locator":"fabricated","observed_digest":null}]})).unwrap()).unwrap();
        assert!(BootstrapCurrentV2::from_owner_state(&published, &fake).is_err());
    }

    #[test]
    fn bootstrap_composer_rejects_retired_and_incomplete_owner_profiles() {
        let prepared = request("# P", "actor-a", 1).prepare().unwrap();
        assert!(
            prepared
                .current_payload_with_owners(&CurrentProfile::bootstrap(), &[])
                .is_err()
        );
        let mut profile = CurrentProfile {
            state_format: 2,
            enabled_owners: vec![
                CurrentOwner::Bootstrap,
                CurrentOwner::Planning,
                CurrentOwner::Review,
                CurrentOwner::WorkPackage,
            ],
        };
        // Previously supported four-owner carriers remain unsupported, even
        // with a current outer format. No sibling policy is exercised here.
        let siblings: Vec<_> = [
            CurrentOwner::Planning,
            CurrentOwner::Review,
            CurrentOwner::WorkPackage,
        ]
        .into_iter()
        .enumerate()
        .map(|(index, owner)| keelume_model::current::OwnerState {
            owner,
            state_version: 2,
            root: digest(20 + index as u64),
            payload: CanonicalPayload::new(format!("{{\"carrier\":{index}}}").into_bytes())
                .unwrap(),
        })
        .collect();
        for state_format in [2, 3] {
            profile.state_format = state_format;
            for (planning_version, work_package_version) in [(2, 2), (2, 3), (2, 4), (2, 5), (3, 6)]
            {
                let mut carriers = siblings.clone();
                carriers[0].state_version = planning_version;
                carriers[2].state_version = work_package_version;
                assert!(
                    prepared
                        .current_payload_with_owners(&profile, &carriers)
                        .is_err()
                );
            }
        }
    }

    #[test]
    fn bootstrap_composer_carries_complete_eight_owner_initialization() {
        let prepared = request("# P", "actor-a", 1).prepare().unwrap();
        let own = prepared.current_payload().unwrap();
        let profile = CurrentProfile {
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
        };
        // Opaque carrier witnesses, not sibling semantic qualification.
        let siblings: Vec<_> = [
            (CurrentOwner::Planning, 6),
            (CurrentOwner::Review, 3),
            (CurrentOwner::WorkPackage, 8),
            (CurrentOwner::Attempt, 4),
            (CurrentOwner::Finding, 4),
            (CurrentOwner::Evidence, 1),
            (CurrentOwner::Release, 2),
        ]
        .into_iter()
        .enumerate()
        .map(
            |(index, (owner, state_version))| keelume_model::current::OwnerState {
                owner,
                state_version,
                root: digest(30 + index as u64),
                payload: CanonicalPayload::new(format!("{{\"carrier\":{index}}}").into_bytes())
                    .unwrap(),
            },
        )
        .collect();
        let joined = prepared
            .current_payload_with_owners(&profile, &siblings)
            .unwrap();
        assert_eq!(joined.payload_version, 3);
        assert_eq!(joined.profile, profile);
        assert_eq!(joined.route, own.route);
        assert_eq!(joined.request_fingerprint, own.request_fingerprint);
        assert_eq!(joined.before_roots, own.before_roots);
        assert_eq!(joined.first_result, own.first_result);
        assert_eq!(joined.after_roots[0], own.after_roots[0]);
        assert_eq!(joined.deltas[0], own.deltas[0]);
        assert_eq!(joined.after_roots.len(), 8);
        assert_eq!(joined.deltas.len(), 8);
        for (index, sibling) in siblings.iter().enumerate() {
            assert_eq!(joined.after_roots[index + 1].owner, sibling.owner);
            assert_eq!(joined.after_roots[index + 1].root, sibling.root);
            assert_eq!(joined.deltas[index + 1].owner, sibling.owner);
            assert_eq!(
                joined.deltas[index + 1].delta_version,
                sibling.state_version
            );
            assert_eq!(joined.deltas[index + 1].payload, sibling.payload);
        }
        assert_eq!(
            CurrentEventPayload::from_payload(&joined.to_payload().unwrap()).unwrap(),
            joined
        );
        for index in 0..siblings.len() {
            for version in [
                siblings[index].state_version - 1,
                siblings[index].state_version + 1,
            ] {
                let mut bad = siblings.clone();
                bad[index].state_version = version;
                assert!(
                    prepared
                        .current_payload_with_owners(&profile, &bad)
                        .is_err()
                );
            }
        }
        let mut duplicate = siblings.clone();
        duplicate[1] = duplicate[0].clone();
        let mut reordered = siblings.clone();
        reordered.swap(3, 4);
        let mut bootstrap_duplicate = siblings.clone();
        bootstrap_duplicate[0].owner = CurrentOwner::Bootstrap;
        let mut overlong = siblings.clone();
        overlong.push(siblings[4].clone());
        for bad in [
            vec![],
            siblings[..4].to_vec(),
            duplicate,
            reordered,
            bootstrap_duplicate,
            overlong,
        ] {
            assert!(
                prepared
                    .current_payload_with_owners(&profile, &bad)
                    .is_err()
            );
        }
        let mut old_format = profile.clone();
        old_format.state_format = 2;
        let mut previous_profile = profile.clone();
        previous_profile.enabled_owners.truncate(6);
        let mut incomplete_profile = profile.clone();
        incomplete_profile.enabled_owners.pop();
        let mut unordered_profile = profile.clone();
        unordered_profile.enabled_owners.swap(1, 2);
        for bad in [
            old_format,
            previous_profile,
            incomplete_profile,
            unordered_profile,
            CurrentProfile::bootstrap(),
        ] {
            assert!(
                prepared
                    .current_payload_with_owners(&bad, &siblings)
                    .is_err()
            );
        }
    }

    #[test]
    fn bootstrap_orphan_requires_full_initialization_binding_and_original_body() {
        let prepared = request("# P", "actor-a", 1).prepare().unwrap();
        let (published, event) = stored_genesis(&prepared);
        assert!(prepared.require_empty_ledger(&[]).is_ok());
        assert_eq!(
            prepared.require_empty_ledger(&[event]).unwrap_err().code,
            Code::AuthorityNotEmpty,
        );
        let references = [published.reference.clone()];
        assert_eq!(
            prepared.orphan_reference(&references).unwrap(),
            Some(&references[0]),
        );
        assert!(prepared.validate_orphan(&published).is_ok());
        let mutations: &[fn(&mut PublishedArtifact)] = &[
            |value| value.project_init = None,
            |value| value.project_init.as_mut().unwrap().operation_id = digest(9),
            |value| {
                value.project_init.as_mut().unwrap().actor_reference =
                    DeclaredRef::new("other").unwrap()
            },
            |value| {
                value.project_init.as_mut().unwrap().provenance.push(
                    keelume_model::SourceRef::from_json_v1(
                        br#"{"kind":"other","locator":"handoff:source","observed_digest":null}"#,
                    )
                    .unwrap(),
                )
            },
            |value| value.markdown_body.push('\n'),
            |value| value.reference.protocol = "keelume-ng/2".to_owned(),
            |value| value.reference.generation_id = GenerationId::new(digest(9).as_str()).unwrap(),
            |value| value.semantic_json = CanonicalJson::new(b"{}".to_vec()).unwrap(),
            |value| {
                if let DeclarationPayload::Project(project) = &mut value.payload {
                    project.name = ValidatedText::new("changed").unwrap();
                }
            },
        ];
        for mutation in mutations {
            let mut changed = published.clone();
            mutation(&mut changed);
            assert_eq!(
                prepared.validate_orphan(&changed).unwrap_err().code,
                Code::ProjectConflict,
            );
        }
        let mut cross_generation = published.reference;
        cross_generation.generation_id = GenerationId::new(digest(9).as_str()).unwrap();
        assert_eq!(
            prepared
                .orphan_reference(&[cross_generation])
                .unwrap_err()
                .code,
            Code::UnrelatedOrphan,
        );
    }

    #[test]
    fn bootstrap_completed_receipt_rejects_foreign_envelope_and_legacy_payload() {
        let prepared = request("# P", "actor-a", 1).prepare().unwrap();
        let (published, event) = stored_genesis(&prepared);
        let payload = CurrentEventPayload::from_payload(&event.payload).unwrap();
        let mutations: &[fn(&mut StoredEvent)] = &[
            |value| value.protocol = "keelume-ng/2".to_owned(),
            |value| value.generation_id = GenerationId::new(digest(9).as_str()).unwrap(),
            |value| value.schema_version = 2,
            |value| value.sequence = 2,
            |value| value.previous_digest = Some(digest(9)),
            |value| value.actor = DeclaredRef::new("other").unwrap(),
            |value| value.action = ValidatedText::new("other.action").unwrap(),
            |value| value.subjects.clear(),
            |value| value.artifacts.clear(),
            |value| value.artifacts.push(value.artifacts[0].clone()),
            |value| {
                value.artifacts[0].generation_id = GenerationId::new(digest(9).as_str()).unwrap()
            },
        ];
        for mutation in mutations {
            let mut changed = event.clone();
            mutation(&mut changed);
            assert_eq!(
                prepared
                    .completed_receipt(&changed, &payload, &published)
                    .unwrap_err()
                    .code,
                Code::OperationConflict,
            );
        }
        let mut legacy = event;
        legacy.payload = CanonicalPayload::new(br#"{"project_id":"P"}"#.to_vec()).unwrap();
        // The legacy full-acquisition boundary still owns inline wire decoding.
        // Current completion receives an already resolved event/payload pair.
        assert_eq!(
            prepared
                .probe_operation(
                    prepared.generation_id(),
                    std::slice::from_ref(&legacy),
                    &BTreeMap::from([(
                        published.reference.path.clone(),
                        published.reference.clone(),
                    )]),
                    &[],
                    &published,
                )
                .unwrap_err()
                .code,
            Code::ReplayMismatch,
        );
    }

    // Plain owner inputs with synthetic digests, not a Store/hash-chain witness.
    fn stored_genesis(prepared: &PreparedProjectBootstrapV1) -> (PublishedArtifact, StoredEvent) {
        let reference = ArtifactRef {
            protocol: NG_PROTOCOL.to_owned(),
            generation_id: prepared.generation_id().clone(),
            path: ARTIFACT_PATH.to_owned(),
            raw_digest: digest(2),
            content_digest: digest(3),
            semantic_digest: digest(4),
        };
        let published = PublishedArtifact {
            reference: reference.clone(),
            work_package_candidate_publication: None,
            plan_candidate_publication: None,
            project_init: Some(prepared.project_init()),
            payload: prepared.declaration(),
            semantic_json: prepared.semantic_json().clone(),
            markdown_body: prepared.markdown_body().to_owned(),
        };
        let event = StoredEvent {
            schema_version: 1,
            protocol: NG_PROTOCOL.to_owned(),
            generation_id: prepared.generation_id().clone(),
            sequence: 1,
            previous_digest: None,
            operation_id: prepared.operation_id().clone(),
            draft_digest: digest(5),
            event_digest: digest(6),
            actor: prepared.actor_reference().clone(),
            action: prepared.event_action(),
            subjects: prepared.event_subjects(),
            artifacts: vec![reference],
            payload: prepared.event_payload().unwrap(),
        };
        (published, event)
    }

    fn request(markdown: &str, actor: &str, operation: u64) -> BootstrapInitRequest {
        decode_request(&request_value(markdown, actor, operation))
    }

    fn request_value(markdown: &str, actor: &str, operation: u64) -> Value {
        json!({
            "schema_version": 2,
            "protocol": NG_PROTOCOL,
            "generation_id": null,
            "operation_epoch": null,
            "operation_id": digest(operation),
            "project": {"schema_version":1, "id":"P", "name":"P"},
            "actor_reference": actor,
            "markdown_body": markdown,
            "provenance": [],
        })
    }

    fn decode_request(value: &Value) -> BootstrapInitRequest {
        BootstrapInitRequest::from_json(&serde_json::to_vec(value).unwrap()).unwrap()
    }

    fn assert_invalid(value: &Value) {
        assert_eq!(
            BootstrapInitRequest::from_json(&serde_json::to_vec(value).unwrap())
                .unwrap_err()
                .code,
            Code::InvalidRequest,
        );
    }

    fn digest(value: u64) -> Sha256Digest {
        Sha256Digest::new(format!("sha256:{value:064x}")).unwrap()
    }

    fn retirement_fixture() -> (
        BootstrapCurrentV2,
        super::super::BootstrapRetirementSubjectV1,
        Value,
    ) {
        let init = request("# Retirement declaration", "fixture/initiator", 900)
            .prepare()
            .unwrap();
        let current = init.current_state().unwrap();
        let (project, _) = stored_genesis(&init);
        let next = current.prepare_retention(current.root(), 1).unwrap();
        // Direct owner observations: no sibling payload or Store membership
        // is fabricated to exercise Bootstrap's reference-only carrier.
        let mut source_roots = vec![OwnerRoot {
            owner: CurrentOwner::Bootstrap,
            root: current.root().clone(),
        }];
        source_roots.extend(COMPLETE_OWNER_VERSIONS[1..].iter().enumerate().map(
            |(index, (owner, _))| OwnerRoot {
                owner: *owner,
                root: digest(100 + index as u64),
            },
        ));
        let mut target_roots = source_roots.clone();
        target_roots[0].root = next.root().clone();
        let subject = super::super::BootstrapRetirementSubjectV1::new(
            current.project().id.clone(),
            project.reference,
            CurrentProfile {
                state_format: 3,
                enabled_owners: source_roots.iter().map(|row| row.owner).collect(),
            },
            keelume_model::CanonicalEventCutV1 {
                sequence: 10,
                event_digest: Some(digest(501)),
                encoded_byte_count: 5000,
            },
            keelume_model::CanonicalEventCutV1 {
                sequence: 5,
                event_digest: Some(digest(502)),
                encoded_byte_count: 2500,
            },
            keelume_model::CanonicalSegmentPositionV1 {
                ordinal: 2,
                byte_boundary: 0,
            },
            current.operation_epoch(),
            current.retired_through(),
            1,
            source_roots,
            target_roots,
            keelume_model::canonical::ContentRefV1::new(digest(600), 50).unwrap(),
        )
        .unwrap();
        let value = json!({
            "schema_version":1, "protocol":NG_PROTOCOL,
            "generation_id":current.generation_id(), "project_id":current.project().id,
            "operation_epoch":1, "operation_id":digest(901), "actor_reference":"human/owner",
            "subject":subject,
            "declaration":{
                "kind":"human", "issuer_reference":"human/owner",
                "subject_root":subject.root().unwrap(),
                "source_reference":"conversation/decision-1",
                "original_text":"Retire exactly this preview.\n",
            },
        });
        (current, subject, value)
    }

    fn retirement_request(value: &Value) -> super::super::BootstrapRetirementRequestV1 {
        super::super::BootstrapRetirementRequestV1::from_json(&serde_json::to_vec(value).unwrap())
            .unwrap()
    }

    fn retirement_event(
        prepared: &super::super::PreparedBootstrapRetirementV1,
        logical: &CurrentEventPayload,
        source: &keelume_model::CanonicalEventCutV1,
    ) -> StoredEvent {
        use keelume_model::current::{CurrentEventEnvelopeV1, CurrentRetirementTransitionV1};
        // Direct owner observations only: these coordinates/digests do not
        // claim Store membership, physical encoding or a durable retirement.
        let body = logical.to_body_payload().unwrap();
        let body_ref = keelume_model::canonical::ContentRefV1::new(
            crate::compile::sha256(body.as_bytes()),
            body.as_bytes().len() as u64,
        )
        .unwrap();
        StoredEvent {
            schema_version: 1,
            protocol: NG_PROTOCOL.into(),
            generation_id: prepared.request().operation_key().generation_id,
            sequence: source.sequence + 1,
            previous_digest: source.event_digest.clone(),
            operation_id: prepared.request().operation_key().operation_id,
            draft_digest: digest(903),
            actor: prepared.request().actor_reference().clone(),
            action: prepared.event_action(),
            subjects: prepared.event_subjects(),
            artifacts: prepared.event_artifacts(),
            payload: CurrentEventEnvelopeV1::new_retirement(
                logical,
                body_ref,
                CurrentRetirementTransitionV1::new(source.clone(), digest(902)).unwrap(),
            )
            .unwrap()
            .to_payload()
            .unwrap(),
            event_digest: digest(904),
        }
    }

    #[test]
    fn retirement_declaration_is_exact_typed_text_and_not_another_owners_grant() {
        use super::super::BootstrapRetirementRequestV1;
        let (_, subject, value) = retirement_fixture();
        let original = retirement_request(&value);
        assert_eq!(original.canonical_request().unwrap().as_value(), &value);
        let mut delegated = value.clone();
        delegated["actor_reference"] = json!("agent/worker");
        delegated["declaration"] = json!({
            "kind":"delegated", "issuer_reference":"human/owner",
            "delegate_reference":"agent/worker", "subject_root":subject.root().unwrap(),
            "source_reference":"conversation/delegate-decision",
            "original_text":"Execute this exact subject.\n",
            "delegation_source_reference":"conversation/delegation",
            "delegation_original_text":"I delegate this exact retirement to agent/worker.\n",
        });
        let delegated = retirement_request(&delegated);
        assert_ne!(
            delegated.request_fingerprint().unwrap(),
            original.request_fingerprint().unwrap()
        );
        let mut changed = value.clone();
        changed["declaration"]["original_text"] = json!("Retire exactly this preview.\n\n");
        assert_ne!(
            retirement_request(&changed).request_fingerprint().unwrap(),
            original.request_fingerprint().unwrap()
        );
        let mut wrong_actor = value.clone();
        wrong_actor["actor_reference"] = json!("human/other");
        assert_eq!(
            BootstrapRetirementRequestV1::from_json(&serde_json::to_vec(&wrong_actor).unwrap())
                .unwrap_err()
                .code,
            Code::RetirementAuthorityMismatch
        );
        let mut wrong_subject = value.clone();
        wrong_subject["declaration"]["subject_root"] = json!(digest(999));
        assert_eq!(
            BootstrapRetirementRequestV1::from_json(&serde_json::to_vec(&wrong_subject).unwrap())
                .unwrap_err()
                .code,
            Code::RetirementAuthorityMismatch
        );
        let mut missing_epoch = value.clone();
        missing_epoch
            .as_object_mut()
            .unwrap()
            .remove("operation_epoch");
        let mut foreign_grant = value.clone();
        foreign_grant["declaration"]["grant"] = json!({"kind":"plan", "grant_root":digest(999)});
        let mut bad_reference = value.clone();
        bad_reference["actor_reference"] = json!(" human/owner");
        for bad in [missing_epoch, foreign_grant, bad_reference] {
            assert!(
                BootstrapRetirementRequestV1::from_json(&serde_json::to_vec(&bad).unwrap())
                    .is_err()
            );
        }
        let mut duplicate = serde_json::to_string(&value).unwrap();
        duplicate.insert_str(1, "\"schema_version\":1,");
        assert!(BootstrapRetirementRequestV1::from_json(duplicate.as_bytes()).is_err());
    }

    #[test]
    fn retirement_admission_requires_the_observed_cut_and_no_unfinished_cleanup() {
        let (current, subject, value) = retirement_fixture();
        let request = retirement_request(&value);
        let prepared = request.prepare(&current, &subject, None).unwrap();
        assert_eq!(prepared.next_bootstrap().operation_epoch().get(), 2);
        assert_eq!(prepared.next_bootstrap().retired_through(), 1);
        assert_eq!(current.operation_epoch().get(), 1);
        assert_eq!(
            request
                .prepare(&current, &subject, Some(&request.operation_key()))
                .unwrap_err()
                .code,
            Code::RetirementCleanupPending
        );
        let mut changed = serde_json::to_value(&subject).unwrap();
        changed["source"]["encoded_byte_count"] = json!(5001);
        let observed = super::super::BootstrapRetirementSubjectV1::from_json(
            &serde_json::to_vec(&changed).unwrap(),
        )
        .unwrap();
        assert_eq!(
            request.prepare(&current, &observed, None).unwrap_err().code,
            Code::RetirementSubjectStale
        );
        let logical = prepared.current_payload().unwrap();
        assert_eq!(logical.after_roots.as_slice(), subject.target_roots());
        assert_eq!(logical.deltas.len(), 8);
        assert_eq!(logical.deltas[0].delta_version, 1);
        assert_eq!(
            logical.deltas[0].payload.as_value(),
            &json!({
                "kind":"retirement_state_reference",
                "state_version":BootstrapCurrentV2::SUPPORTED_CURRENT_VERSION,
                "root":prepared.next_bootstrap().root(),
            }),
        );
        assert_eq!(
            logical.deltas[1].payload.as_value(),
            &json!({
                "kind":"retirement_state_reference",
                "state_version":6,
                "root":subject.target_roots()[1].root,
            }),
        );
    }

    #[test]
    fn retained_retirement_exact_checks_the_original_before_retired_epoch_refusal() {
        let (current, subject, value) = retirement_fixture();
        let request = retirement_request(&value);
        let prepared = request.prepare(&current, &subject, None).unwrap();
        let logical = prepared.current_payload().unwrap();
        let event = retirement_event(&prepared, &logical, subject.source());
        let later = prepared
            .next_bootstrap()
            .prepare_retention(prepared.next_bootstrap().root(), 2)
            .unwrap();
        assert_eq!(
            request
                .probe_current_operation(&later, None)
                .unwrap_err()
                .code,
            Code::OperationRetired
        );
        let receipt = request
            .probe_current_operation(&later, Some((&event, &logical)))
            .unwrap()
            .unwrap();
        assert_eq!(receipt.event(), &EventReceipt::from(&event));
        assert_eq!(receipt.next_operation_epoch().get(), 2);
        assert_eq!(receipt.retired_through(), 1);
        let mut changed_request = value;
        changed_request["declaration"]["original_text"] = json!("A different complete original.");
        assert_eq!(
            retirement_request(&changed_request)
                .completed_receipt(&later, &event, &logical)
                .unwrap_err()
                .code,
            Code::OperationConflict
        );
        let mut wrong_result = logical.clone();
        wrong_result.first_result = CanonicalPayload::from_value(json!({})).unwrap();
        let wrong_event = retirement_event(&prepared, &wrong_result, subject.source());
        assert_eq!(
            request
                .completed_receipt(&later, &wrong_event, &wrong_result)
                .unwrap_err()
                .code,
            Code::ReplayMismatch
        );
        // Re-encode each body/envelope so these negatives test the complete
        // reference contract, not just a stale content digest.
        for (field, changed) in [
            ("kind", json!("ordinary_owner_state")),
            ("state_version", json!(999)),
            ("root", json!(digest(999))),
        ] {
            let mut wrong_marker = logical.clone();
            let mut marker = wrong_marker.deltas[1].payload.as_value().clone();
            marker[field] = changed;
            wrong_marker.deltas[1].payload = CanonicalPayload::from_value(marker).unwrap();
            let wrong_event = retirement_event(&prepared, &wrong_marker, subject.source());
            assert_eq!(
                request
                    .completed_receipt(&later, &wrong_event, &wrong_marker)
                    .unwrap_err()
                    .code,
                Code::ReplayMismatch
            );
        }
        // This sibling root did not change, so generic changed-owner coverage
        // accepts the smaller body. Retirement Exact must still require its row.
        let mut missing_marker = logical.clone();
        missing_marker.deltas.remove(1);
        assert!(missing_marker.validate().is_ok());
        let wrong_event = retirement_event(&prepared, &missing_marker, subject.source());
        assert_eq!(
            request
                .completed_receipt(&later, &wrong_event, &missing_marker)
                .unwrap_err()
                .code,
            Code::ReplayMismatch
        );
        let mut wrong_source = subject.source().clone();
        wrong_source.encoded_byte_count += 1;
        let wrong_event = retirement_event(&prepared, &logical, &wrong_source);
        assert_eq!(
            request
                .completed_receipt(&later, &wrong_event, &logical)
                .unwrap_err()
                .code,
            Code::ReplayMismatch
        );
    }

    #[test]
    fn operation_retirement_is_monotonic_and_preserves_genesis_identity() {
        use super::super::OperationEpochStatus as Status;
        use keelume_model::OperationEpoch;
        let prepared = request("# Epochs", "actor", 92).prepare().unwrap();
        let state = prepared.current_state().unwrap();
        let epoch = |n| OperationEpoch::new(n).unwrap();
        assert_eq!(state.operation_epoch(), epoch(1));
        let closed = state.prepare_retention(state.root(), 0).unwrap();
        let retired = closed.prepare_retention(closed.root(), 1).unwrap();
        assert_eq!(
            closed.classify_operation_epoch(epoch(1)),
            Status::ClosedRetained
        );
        for (requested, status, admission) in [
            (1, Status::Retired, Err(Code::OperationRetired)),
            (2, Status::ClosedRetained, Err(Code::EpochClosed)),
            (3, Status::Current, Ok(())),
            (4, Status::Future, Err(Code::OperationEpochFuture)),
        ] {
            assert_eq!(retired.classify_operation_epoch(epoch(requested)), status);
            assert_eq!(
                retired
                    .require_current_operation_epoch(epoch(requested))
                    .map_err(|error| error.code),
                admission,
            );
        }
        assert!(retired.prepare_retention(retired.root(), 0).is_err());
        assert!(retired.prepare_retention(retired.root(), 4).is_err());
        assert!(retired.prepare_retention(state.root(), 2).is_err());
        assert_ne!(state.root(), closed.root());
        assert_ne!(closed.root(), retired.root());
        assert!(retired.has_same_genesis(&state));

        let (artifact, event) = stored_genesis(&prepared);
        let payload = CurrentEventPayload::from_payload(&event.payload).unwrap();
        let original_receipt = prepared
            .completed_receipt(&event, &payload, &artifact)
            .unwrap();
        let conflicting = request("# Epochs", "other-actor", 92).prepare().unwrap();
        for retained in [&state, &closed] {
            prepared
                .require_init_operation_lookup(prepared.generation_id(), Some(retained), &artifact)
                .unwrap();
            assert_eq!(
                prepared
                    .probe_current_operation(
                        prepared.generation_id(),
                        Some(retained),
                        Some((&event, &payload)),
                        &artifact,
                    )
                    .unwrap(),
                Some(original_receipt.clone()),
            );
            assert_eq!(
                conflicting
                    .probe_current_operation(
                        prepared.generation_id(),
                        Some(retained),
                        Some((&event, &payload)),
                        &artifact,
                    )
                    .unwrap_err()
                    .code,
                Code::OperationConflict,
            );
            assert_eq!(
                prepared
                    .probe_current_operation(
                        prepared.generation_id(),
                        Some(retained),
                        None,
                        &artifact,
                    )
                    .unwrap_err()
                    .code,
                Code::ReplayMismatch,
            );
        }
        assert_eq!(
            prepared
                .require_init_operation_lookup(prepared.generation_id(), Some(&retired), &artifact)
                .unwrap_err()
                .code,
            Code::OperationRetired,
        );
        assert_eq!(
            prepared.operation_key().operation_epoch,
            OperationEpoch::INITIAL
        );
        assert_eq!(retired.operation_epoch(), epoch(3));
        for located in [None, Some((&event, &payload))] {
            for queried in [&prepared, &conflicting] {
                assert_eq!(
                    queried
                        .probe_current_operation(
                            prepared.generation_id(),
                            Some(&retired),
                            located,
                            &artifact,
                        )
                        .unwrap_err()
                        .code,
                    Code::OperationRetired,
                );
            }
        }
        prepared
            .require_init_operation_lookup(prepared.generation_id(), None, &artifact)
            .unwrap();
        assert!(
            prepared
                .probe_current_operation(prepared.generation_id(), None, None, &artifact)
                .unwrap()
                .is_none()
        );
        let foreign = request("# Epochs", "actor", 93).prepare().unwrap();
        for current in [&closed, &retired] {
            assert_eq!(
                foreign
                    .probe_current_operation(
                        prepared.generation_id(),
                        Some(current),
                        None,
                        &artifact,
                    )
                    .unwrap_err()
                    .code,
                Code::GenerationMismatch,
            );
            assert_eq!(
                foreign
                    .require_init_operation_lookup(
                        prepared.generation_id(),
                        Some(current),
                        &artifact,
                    )
                    .unwrap_err()
                    .code,
                Code::GenerationMismatch,
            );
        }
        let mut other_genesis = request_value("# Epochs", "actor", 92);
        other_genesis["project"]["name"] = json!("Other genesis");
        let inconsistent = decode_request(&other_genesis)
            .prepare()
            .unwrap()
            .current_state()
            .unwrap();
        let inconsistent = inconsistent
            .prepare_retention(inconsistent.root(), 1)
            .unwrap();
        assert_eq!(
            prepared
                .require_init_operation_lookup(
                    prepared.generation_id(),
                    Some(&inconsistent),
                    &artifact,
                )
                .unwrap_err()
                .code,
            Code::ReplayMismatch,
        );
        assert_eq!(
            prepared
                .probe_current_operation(
                    prepared.generation_id(),
                    Some(&inconsistent),
                    None,
                    &artifact,
                )
                .unwrap_err()
                .code,
            Code::ReplayMismatch,
        );
        let restored =
            BootstrapCurrentV2::from_owner_state(&artifact, &retired.owner_state().unwrap())
                .unwrap();
        assert_eq!(restored, retired);
        let mut corrupt = retired.owner_state().unwrap();
        let mut payload = corrupt.payload.as_value().clone();
        payload["retired_through"] = json!(0);
        corrupt.payload = CanonicalPayload::from_value(payload).unwrap();
        assert!(BootstrapCurrentV2::from_owner_state(&artifact, &corrupt).is_err());
        // Plain owner facts observe admission, retained Exact and status lookup
        // selection. They do not prove public retirement, physical deletion,
        // named pending exceptions or permission to retire real data.
    }
}
