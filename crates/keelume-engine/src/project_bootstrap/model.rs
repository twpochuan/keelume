use keelume_model::artifact::{ArtifactRef, ProjectInitBinding, PublishedArtifact};
use keelume_model::canonical::{CanonicalPayload, parse_json_strict};
use keelume_model::event::EventReceipt;
use keelume_model::{
    DeclaredRef, GenerationId, NG_PROTOCOL, OperationEpoch, Project, ProjectId, Sha256Digest,
    SourceRef, canonicalize_json_value_v1,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{ProjectBootstrapErrorCodeV1, ProjectBootstrapErrorV1};

/// The complete new-generation init request, with an explicitly null wire generation.
/// Protocol and null generation are fixed by decoding, not caller-supplied authority.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BootstrapInitRequest {
    pub(super) project: Project,
    pub(super) markdown_body: String,
    pub(super) actor_reference: DeclaredRef,
    pub(super) operation_id: Sha256Digest,
    pub(super) provenance: Vec<SourceRef>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawBootstrapInitRequest {
    schema_version: u64,
    protocol: String,
    generation_id: Value,
    operation_epoch: Value,
    operation_id: String,
    project: Value,
    actor_reference: String,
    markdown_body: String,
    provenance: Vec<Value>,
}

impl BootstrapInitRequest {
    /// Reconstruct the declared original input from observed Project bytes.
    /// This grants no authority: callers still probe the complete acquired cut.
    pub fn from_project_artifact(
        project: &PublishedArtifact,
    ) -> Result<Self, ProjectBootstrapErrorV1> {
        let keelume_model::declaration::DeclarationPayload::Project(value) = &project.payload
        else {
            return Err(invalid_request("bootstrap artifact is not a Project"));
        };
        let initial = project
            .project_init
            .as_ref()
            .ok_or_else(|| invalid_request("Project lacks its initialization binding"))?;
        Self::from_json(
            &serde_json::to_vec(&json!({
                "schema_version": 2,
                "protocol": project.reference.protocol,
                "generation_id": null,
                "operation_epoch": null,
                "operation_id": initial.operation_id,
                "project": value,
                "actor_reference": initial.actor_reference,
                "markdown_body": project.markdown_body,
                "provenance": initial.provenance,
            }))
            .map_err(|error| invalid_request(error.to_string()))?,
        )
    }

    pub fn from_json(bytes: &[u8]) -> Result<Self, ProjectBootstrapErrorV1> {
        let value = parse_json_strict(bytes).map_err(|error| invalid_request(error.to_string()))?;
        let raw: RawBootstrapInitRequest =
            serde_json::from_value(value).map_err(|error| invalid_request(error.to_string()))?;
        if raw.schema_version != 2 || raw.protocol != NG_PROTOCOL {
            return Err(invalid_request(
                "bootstrap requires schema_version 2 and keelume/1",
            ));
        }
        if !raw.generation_id.is_null() {
            return Err(invalid_request(
                "bootstrap generation_id must be explicitly null",
            ));
        }
        if !raw.operation_epoch.is_null() {
            return Err(invalid_request(
                "bootstrap operation_epoch must be explicitly null",
            ));
        }
        let project = canonicalize_json_value_v1(&raw.project)
            .and_then(|bytes| Project::from_json_v1(&bytes))
            .map_err(|error| invalid_request(format!("project: {error}")))?;
        let actor_reference = DeclaredRef::new(raw.actor_reference)
            .map_err(|error| invalid_request(format!("actor_reference: {error}")))?;
        let operation_id = Sha256Digest::new(raw.operation_id)
            .map_err(|error| invalid_request(format!("operation_id: {error}")))?;
        let provenance = raw
            .provenance
            .into_iter()
            .enumerate()
            .map(|(index, value)| {
                canonicalize_json_value_v1(&value)
                    .and_then(|bytes| SourceRef::from_json_v1(&bytes))
                    .map_err(|error| invalid_request(format!("provenance[{index}]: {error}")))
            })
            .collect::<Result<Vec<_>, _>>()?;
        if raw.markdown_body.contains('\0') {
            return Err(invalid_request("Project Markdown contains NUL"));
        }
        if raw.markdown_body.chars().all(char::is_whitespace) {
            return Err(invalid_request(
                "Project Markdown must contain non-whitespace content",
            ));
        }
        Ok(Self {
            project,
            markdown_body: raw.markdown_body,
            actor_reference,
            operation_id,
            provenance,
        })
    }

    pub const fn protocol(&self) -> &'static str {
        NG_PROTOCOL
    }

    pub fn project(&self) -> &Project {
        &self.project
    }

    pub fn markdown_body(&self) -> &str {
        &self.markdown_body
    }

    pub fn actor_reference(&self) -> &DeclaredRef {
        &self.actor_reference
    }

    pub fn operation_id(&self) -> &Sha256Digest {
        &self.operation_id
    }

    /// Init always belongs to epoch 1, including query after later retirement.
    pub const fn operation_epoch(&self) -> OperationEpoch {
        OperationEpoch::INITIAL
    }

    pub fn provenance(&self) -> &[SourceRef] {
        &self.provenance
    }

    /// Complete semantic request encoding; never substitutes a derived generation
    /// for the original required null and never normalizes Markdown content.
    pub fn canonical_request(&self) -> Result<CanonicalPayload, ProjectBootstrapErrorV1> {
        let bytes = canonicalize_json_value_v1(&json!({
            "schema_version": 2,
            "protocol": NG_PROTOCOL,
            "generation_id": null,
            "operation_epoch": null,
            "operation_id": self.operation_id,
            "project": self.project,
            "actor_reference": self.actor_reference,
            "markdown_body": self.markdown_body,
            "provenance": self.provenance,
        }))
        .map_err(|error| invalid_request(error.to_string()))?;
        CanonicalPayload::new(bytes).map_err(|error| invalid_request(error.to_string()))
    }

    pub(super) fn project_init(&self) -> ProjectInitBinding {
        ProjectInitBinding {
            operation_id: self.operation_id.clone(),
            actor_reference: self.actor_reference.clone(),
            provenance: self.provenance.clone(),
        }
    }
}

fn invalid_request(detail: impl Into<String>) -> ProjectBootstrapErrorV1 {
    ProjectBootstrapErrorV1::new(ProjectBootstrapErrorCodeV1::InvalidRequest, detail)
}

/// Owner-checked Project-only genesis result, including its original event receipt.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ProjectBootstrapReceiptV1 {
    schema_version: u64,
    protocol: &'static str,
    generation_id: GenerationId,
    owner: &'static str,
    project_id: ProjectId,
    artifact: ArtifactRef,
    event: EventReceipt,
    commitment_root: Sha256Digest,
}

impl ProjectBootstrapReceiptV1 {
    pub(crate) fn new(
        project_id: ProjectId,
        artifact: ArtifactRef,
        event: EventReceipt,
        commitment_root: Sha256Digest,
    ) -> Self {
        Self {
            schema_version: 1,
            protocol: NG_PROTOCOL,
            generation_id: event.generation_id.clone(),
            owner: "project_bootstrap",
            project_id,
            artifact,
            event,
            commitment_root,
        }
    }

    pub const fn schema_version(&self) -> u64 {
        self.schema_version
    }

    pub const fn protocol(&self) -> &'static str {
        self.protocol
    }

    pub fn generation_id(&self) -> &GenerationId {
        &self.generation_id
    }

    pub const fn owner(&self) -> &'static str {
        self.owner
    }

    pub fn project_id(&self) -> &ProjectId {
        &self.project_id
    }

    pub fn artifact(&self) -> &ArtifactRef {
        &self.artifact
    }

    pub fn event(&self) -> &EventReceipt {
        &self.event
    }

    pub fn commitment_root(&self) -> &Sha256Digest {
        &self.commitment_root
    }
}
